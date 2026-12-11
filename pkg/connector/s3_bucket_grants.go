package connector

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamTypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/conductorone/baton-aws/internal/awspolicy"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	grantSdk "github.com/conductorone/baton-sdk/pkg/types/grant"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// s3WriteEntitlement is the static entitlement every bucket carries when
	// sync-s3-bucket-grants is on.
	s3WriteEntitlement = "write"

	// s3GrantsPageSize is how many grants one Grants call returns.
	s3GrantsPageSize = 500

	// s3GrantsManagedPolicyCacheKeyPrefix is deliberately not the key iam_policy
	// uses: that cache can hold "" for a document it was not allowed to read, and
	// an empty document here would silently read as "grants nothing".
	s3GrantsManagedPolicyCacheKeyPrefix = "aws-connector-s3-grants-managed-policy:"
)

// s3BucketResourceTypeWithGrants is the s3_bucket resource type when
// sync-s3-bucket-grants is on: entitlements come from StaticEntitlements, so only
// the per-resource Entitlements call is skipped.
func s3BucketResourceTypeWithGrants() *v2.ResourceType {
	return &v2.ResourceType{
		Id:          resourceTypeS3Bucket.Id,
		DisplayName: resourceTypeS3Bucket.DisplayName,
		Annotations: annotations.New(
			&v2.SkipEntitlements{},
			&v2.OptInRequired{},
			capabilityPermissions(
				"s3:ListAllMyBuckets",
				"s3:GetBucketPolicy",
				"iam:GetAccountAuthorizationDetails",
				"iam:GetPolicy",
				"iam:GetPolicyVersion",
			),
		),
	}
}

var _ connectorbuilder.StaticEntitlementSyncerV2 = (*s3BucketResourceType)(nil)

// enableGrants switches the syncer to the write entitlement and grants.
func (o *s3BucketResourceType) enableGrants(loader *s3GrantsLoader) {
	o.grants = loader
	o.writeEntitlement = true
	o.resourceType = s3BucketResourceTypeWithGrants()
}

// s3BucketBuilderForCapabilities returns the grants-capable syncer without a
// loader, only to declare the superset of capabilities.
func s3BucketBuilderForCapabilities() *s3BucketResourceType {
	o := s3BucketBuilder(nil, "")
	o.writeEntitlement = true
	o.resourceType = s3BucketResourceTypeWithGrants()
	return o
}

// StaticEntitlements declares the one entitlement every bucket carries. It is
// empty when grants are off, which keeps that configuration's behavior unchanged.
// It does not need the policy loader, so capabilities generation can declare it.
func (o *s3BucketResourceType) StaticEntitlements(_ context.Context, _ resourceSdk.SyncOpAttrs) ([]*v2.Entitlement, *resourceSdk.SyncOpResults, error) {
	if !o.writeEntitlement {
		return nil, nil, nil
	}
	return []*v2.Entitlement{
		v2.Entitlement_builder{
			// No DisplayName or Description: the SDK falls back to the bucket's.
			// No GrantableTo: the grants are read-only (policy text, not access
			// C1 can request or revoke).
			Slug:    s3WriteEntitlement,
			Purpose: v2.Entitlement_PURPOSE_VALUE_PERMISSION,
		}.Build(),
	}, nil, nil
}

// bucketGrants emits a write grant for every principal of the bucket's account
// whose policy text allows s3:PutObject or s3:DeleteObject on its objects.
func (o *s3BucketResourceType) bucketGrants(ctx context.Context, resource *v2.Resource, opts resourceSdk.SyncOpAttrs) ([]*v2.Grant, *resourceSdk.SyncOpResults, error) {
	if o.grants == nil {
		return nil, nil, nil
	}
	profile := resource.GetProfile().AsMap()
	accountID, _ := profile[s3BucketAccountIDProfileField].(string)
	bucketName, _ := profile[s3BucketNameProfileField].(string)
	bucketARN := resource.GetId().GetResource()
	if accountID == "" || bucketName == "" || bucketARN == "" {
		return nil, nil, fmt.Errorf("baton-aws: s3 bucket resource %q is missing its account id or name", bucketARN)
	}
	parsed, err := arn.Parse(bucketARN)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-aws: s3 bucket resource id %q is not an ARN: %w", bucketARN, err)
	}

	bucket := awspolicy.Bucket{Partition: parsed.Partition, Name: bucketName, AccountID: accountID}
	status, _ := profile[s3BucketPolicyStatusProfileField].(string)
	switch status {
	case s3BucketPolicyStatusPresent:
		doc, _ := profile[s3BucketPolicyDocumentProfileField].(string)
		bucket.Policy, err = awspolicy.ParseDocument(doc)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-aws: bucket %s policy: %w", bucketName, err)
		}
	case s3BucketPolicyStatusNone:
		// No bucket policy: identity policies alone decide.
	case s3BucketPolicyStatusUnavailable:
		// The policy could not be read: evaluate identity policies only. Grants
		// that only the bucket policy gives are missed and its Deny statements are
		// not applied.
		ctxzap.Extract(ctx).Debug("baton-aws: bucket policy unavailable, evaluating identity policies only",
			zap.String("bucket", bucketName), zap.String("account_id", accountID))
	default:
		return nil, nil, fmt.Errorf("baton-aws: bucket %s has unknown bucket_policy_status %q, so write grants cannot be computed", bucketName, status)
	}

	data, err := o.grants.policies(ctx, opts, accountID)
	if err != nil {
		return nil, nil, err
	}

	l := ctxzap.Extract(ctx)
	// The grant's entitlement carries only the bucket's identity: the full
	// resource embeds the profile and policy document, which can push a
	// ListGrants response past gRPC's 4 MiB limit. The syncer reads only the
	// entitlement resource's Id (and ParentResourceId for a fallback fetch).
	target := &v2.Resource{Id: resource.GetId(), ParentResourceId: resource.GetParentResourceId()}
	// The page token is the key (type|ARN) of the last principal of the previous
	// page; principals are sorted by that key, so the next page resumes after it.
	after := opts.PageToken.Token
	var grants []*v2.Grant
	nextToken, lastKey := "", ""
	for _, p := range data.principals {
		key := p.resourceType.GetId() + "|" + p.identity.ARN
		if after != "" && !s3GrantKeyAfter(p.resourceType.GetId(), p.identity.ARN, after) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, fmt.Errorf("baton-aws: s3 bucket grants for %s canceled: %w", bucketName, err)
		}
		// Prefilter: no Allow that could match a write action, in the identity
		// policies (cached per principal) or the bucket policy naming it.
		if !p.mayWrite && !p.identity.MayWriteByBucketPolicy(bucket) {
			continue
		}
		res := p.identity.EvaluateWriteObjects(bucket)
		if !res.Writable {
			continue
		}
		if res.Truncated {
			l.Debug("baton-aws: s3 write evaluation hit its search bound, reporting the grant",
				zap.String("principal", p.identity.ARN), zap.String("bucket", bucketName))
		}
		principalID, err := resourceSdk.NewResourceID(p.resourceType, p.identity.ARN)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-aws: building principal resource id for %s: %w", p.identity.ARN, err)
		}
		if len(grants) == s3GrantsPageSize {
			// A further grant exists: the page is full and the token is its last key.
			nextToken = lastKey
			break
		}
		lastKey = key
		grantOpts := []grantSdk.GrantOption{grantSdk.WithAnnotation(&v2.GrantImmutable{})}
		// Role grants expand through the role's assignment entitlement, so the
		// identities that can assume the role show up as having access. Group
		// members are evaluated one by one, so groups are not expanded.
		if p.resourceType.GetId() == resourceTypeRole.GetId() {
			if expansion := policyGrantExpansion(principalID); expansion != nil {
				grantOpts = append(grantOpts, grantSdk.WithAnnotation(expansion))
			}
		}
		// Emitted for every matching principal whatever types this run syncs: the
		// SDK's ingest filter (scheduledResourceTypeExists) drops grants whose
		// principal type the run doesn't schedule, so a run that leaves out
		// iam_user, role or group simply carries no grants for it.
		grants = append(grants, grantSdk.NewGrant(target, s3WriteEntitlement, principalID, grantOpts...))
	}
	return grants, &resourceSdk.SyncOpResults{NextPageToken: nextToken}, nil
}

// s3GrantKeyAfter reports whether (resourceType, arn) sorts after the page token
// key, in the principals' sort order: resource type, then ARN.
func s3GrantKeyAfter(resourceType, arn, token string) bool {
	tokenType, tokenARN, _ := strings.Cut(token, "|")
	if resourceType != tokenType {
		return resourceType > tokenType
	}
	return arn > tokenARN
}

// s3GrantsIAMAPI is the subset of the IAM client the policy loader calls.
type s3GrantsIAMAPI interface {
	GetAccountAuthorizationDetails(ctx context.Context, params *iam.GetAccountAuthorizationDetailsInput, optFns ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error)
	GetPolicy(ctx context.Context, params *iam.GetPolicyInput, optFns ...func(*iam.Options)) (*iam.GetPolicyOutput, error)
	GetPolicyVersion(ctx context.Context, params *iam.GetPolicyVersionInput, optFns ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error)
}

// s3GrantPrincipal is one IAM user, role or group with its policies.
type s3GrantPrincipal struct {
	resourceType *v2.ResourceType
	identity     awspolicy.Identity
	// mayWrite is the identity-policy prefilter, computed once per principal when
	// the account is built.
	mayWrite bool
}

// s3AccountPolicies is every principal of one account with its policies resolved,
// sorted by resource type then ARN.
type s3AccountPolicies struct {
	principals []s3GrantPrincipal
}

// s3GrantsLoader builds each account's s3AccountPolicies once and shares it
// between the Grants calls of all that account's buckets.
//
// Why two levels: in Lambda mode each connector RPC is its own invocation, and
// consecutive calls of one sync can land in different processes or containers,
// concurrently, with no shared memory. The session store (scoped per sync by the
// SDK) is what persists between them, so the account is kept there in a compact
// form (only the statements that can match s3:PutObject or s3:DeleteObject) and
// the in-memory entry is only a fast path for a warm process. Without a session
// store (disabled or absent) it falls back to memory alone. A new SyncID reloads;
// entries are per-call pointers, so data from two syncs is never mixed, and
// concurrent builders of one account write identical data.
//
// A cold invocation costs one manifest read, about ceil(size/4 MB) chunk reads
// (the store's per-value limit; chunks are cut well below it) and a full decode.
// Chunks left behind by racing builds are keyed by build ID and never read once
// a newer manifest is written; they live only until the sync ends, because the
// SDK's connector Cleanup clears the session store for the sync at its end.
type s3GrantsLoader struct {
	// iamFor returns the IAM client for an account: the connector's own client for
	// the calling account, the cross-account client for a member account.
	iamFor func(ctx context.Context, accountID string) (s3GrantsIAMAPI, error)

	mu      sync.Mutex
	syncID  string
	entries map[string]*s3AccountEntry

	sessionDisabledLog sync.Once
}

// loadSession reads the account from the session store. A disabled or absent
// store is a miss; any other store error fails the load.
func (l *s3GrantsLoader) loadSession(ctx context.Context, ss sessions.SessionStore, accountID string) (*s3AccountPolicies, bool, error) {
	if ss == nil {
		return nil, false, nil
	}
	data, found, err := readS3AccountSession(ctx, ss, accountID)
	if s3SessionDisabled(err) {
		l.logSessionDisabled(ctx)
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return data, found, nil
}

// storeSession shares a freshly built account with the other invocations of the
// sync. Chunks go first and the manifest last, so a reader never sees a manifest
// without its chunks.
func (l *s3GrantsLoader) storeSession(ctx context.Context, ss sessions.SessionStore, accountID string, compact []s3CompactPrincipal) error {
	if ss == nil {
		return nil
	}
	err := writeS3AccountSession(ctx, ss, accountID, compact)
	if s3SessionDisabled(err) {
		l.logSessionDisabled(ctx)
		return nil
	}
	if err != nil {
		return err
	}
	return nil
}

func (l *s3GrantsLoader) logSessionDisabled(ctx context.Context) {
	l.sessionDisabledLog.Do(func() {
		ctxzap.Extract(ctx).Debug("baton-aws: session store is disabled, s3 grants policies are cached in memory only")
	})
}

type s3AccountEntry struct {
	mu   sync.Mutex
	data *s3AccountPolicies
}

func newS3GrantsLoader(iamClient *iam.Client, factory *AWSClientFactory, clients s3ClientProvider) *s3GrantsLoader {
	return &s3GrantsLoader{
		iamFor: func(ctx context.Context, accountID string) (s3GrantsIAMAPI, error) {
			callingAccountID, _, err := clients.callingIdentity(ctx)
			if err != nil {
				return nil, fmt.Errorf("baton-aws: resolving the calling account for s3 bucket grants: %w", err)
			}
			if accountID == callingAccountID {
				if iamClient == nil {
					return nil, fmt.Errorf("baton-aws: no iam client available")
				}
				return iamClient, nil
			}
			c, err := factory.GetIAMClient(ctx, accountID)
			if err != nil {
				return nil, fmt.Errorf("baton-aws: GetIAMClient failed for account %s: %w", accountID, err)
			}
			return c, nil
		},
	}
}

// policies returns the account's principals, loading them on first use. A failed
// load is not cached: the next caller retries, and every caller sees the error.
func (l *s3GrantsLoader) policies(ctx context.Context, opts resourceSdk.SyncOpAttrs, accountID string) (*s3AccountPolicies, error) {
	l.mu.Lock()
	if l.entries == nil || l.syncID != opts.SyncID {
		l.entries = map[string]*s3AccountEntry{}
		l.syncID = opts.SyncID
	}
	e, ok := l.entries[accountID]
	if !ok {
		e = &s3AccountEntry{}
		l.entries[accountID] = e
	}
	l.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.data != nil {
		return e.data, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if data, found, err := l.loadSession(ctx, opts.Session, accountID); err != nil {
		return nil, err
	} else if found {
		e.data = data
		return data, nil
	}
	api, err := l.iamFor(ctx, accountID)
	if err != nil {
		return nil, err
	}
	full, err := loadS3AccountPolicies(ctx, api, opts.Session, accountID)
	if err != nil {
		return nil, err
	}
	// Keep only the compact form, in memory and in the store: the full policy
	// documents of a large account are not needed once the statements that can
	// match a write action are extracted, and results are identical.
	compact := compactS3Account(full)
	if err := l.storeSession(ctx, opts.Session, accountID, compact); err != nil {
		return nil, err
	}
	data, err := expandS3Account(compact)
	if err != nil {
		return nil, fmt.Errorf("baton-aws: rebuilding s3 grants policies for account %s: %w", accountID, err)
	}
	e.data = data
	return data, nil
}

// s3AuthDetails is the paginated GetAccountAuthorizationDetails result.
type s3AuthDetails struct {
	users    []iamTypes.UserDetail
	roles    []iamTypes.RoleDetail
	groups   []iamTypes.GroupDetail
	policies []iamTypes.ManagedPolicyDetail
}

// loadS3AccountPolicies reads every user, role, group and customer managed policy
// of one account. Any API error, AccessDenied included, fails the load: a partial
// picture would turn missing grants into revocations.
func loadS3AccountPolicies(ctx context.Context, api s3GrantsIAMAPI, ss sessions.SessionStore, accountID string) (*s3AccountPolicies, error) {
	var details s3AuthDetails
	var marker *string
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out, err := api.GetAccountAuthorizationDetails(ctx, &iam.GetAccountAuthorizationDetailsInput{
			Filter: []iamTypes.EntityType{
				iamTypes.EntityTypeUser,
				iamTypes.EntityTypeRole,
				iamTypes.EntityTypeGroup,
				iamTypes.EntityTypeLocalManagedPolicy,
			},
			Marker: marker,
		})
		if err != nil {
			return nil, wrapAWSError(fmt.Errorf("baton-aws: iam.GetAccountAuthorizationDetails failed for account %s: %w", accountID, err))
		}
		details.users = append(details.users, out.UserDetailList...)
		details.roles = append(details.roles, out.RoleDetailList...)
		details.groups = append(details.groups, out.GroupDetailList...)
		details.policies = append(details.policies, out.Policies...)
		if !out.IsTruncated {
			break
		}
		if awsSdk.ToString(out.Marker) == "" {
			return nil, fmt.Errorf("baton-aws: iam.GetAccountAuthorizationDetails for account %s is truncated without a marker", accountID)
		}
		marker = out.Marker
	}

	arns := awsManagedARNsToFetch(details)
	raws, err := loadManagedPolicyDocuments(ctx, api, ss, accountID, arns)
	if err != nil {
		return nil, err
	}
	awsManaged := make(map[string]*awspolicy.Document, len(raws))
	for policyARN, raw := range raws {
		doc, err := awspolicy.ParseDocument(raw)
		if err != nil {
			return nil, fmt.Errorf("baton-aws: managed policy %s: %w", policyARN, err)
		}
		awsManaged[policyARN] = doc
	}
	fetch := func(policyARN string) (*awspolicy.Document, error) {
		doc, ok := awsManaged[policyARN]
		if !ok {
			return nil, fmt.Errorf("baton-aws: managed policy %s was not loaded", policyARN)
		}
		return doc, nil
	}
	return buildS3AccountPolicies(accountID, details, fetch)
}

// awsManagedARNsToFetch lists, sorted and deduplicated, the AWS-managed policy
// ARNs the principals attach or use as a boundary: those not among the account's
// own customer managed policies. It mirrors what buildS3AccountPolicies asks for.
func awsManagedARNsToFetch(details s3AuthDetails) []string {
	local := make(map[string]struct{}, len(details.policies))
	for _, p := range details.policies {
		local[awsSdk.ToString(p.Arn)] = struct{}{}
	}
	seen := map[string]struct{}{}
	add := func(policyARN string) {
		if policyARN == "" || !isAWSManagedPolicyARN(policyARN) {
			return
		}
		if _, ok := local[policyARN]; ok {
			return
		}
		seen[policyARN] = struct{}{}
	}
	addAttached := func(as []iamTypes.AttachedPolicy) {
		for _, a := range as {
			add(awsSdk.ToString(a.PolicyArn))
		}
	}
	addBoundary := func(b *iamTypes.AttachedPermissionsBoundary) {
		if b != nil {
			add(awsSdk.ToString(b.PermissionsBoundaryArn))
		}
	}
	for _, g := range details.groups {
		addAttached(g.AttachedManagedPolicies)
	}
	for _, u := range details.users {
		addAttached(u.AttachedManagedPolicies)
		addBoundary(u.PermissionsBoundary)
	}
	for _, r := range details.roles {
		addAttached(r.AttachedManagedPolicies)
		addBoundary(r.PermissionsBoundary)
	}
	out := make([]string, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// wrapManagedPolicyReadError wraps the raw AWS error of op (the IAM call that
// read policyARN, a managed policy attached to a principal). IAM's NoSuchEntity
// would otherwise become codes.NotFound, which the syncer treats as a non-fatal
// warning, silently dropping every bucket grant that policy contributes. A policy
// attached to a principal must exist, so it fails the sync instead.
func wrapManagedPolicyReadError(op, policyARN string, err error) error {
	var noSuchEntity *iamTypes.NoSuchEntityException
	if errors.As(err, &noSuchEntity) {
		// A status error cannot carry %w; the message keeps the AWS text and request ID.
		return status.Errorf(codes.FailedPrecondition, "baton-aws: %s: policy %s attached to a principal could not be read: %v", op, policyARN, err)
	}
	return wrapAWSError(fmt.Errorf("baton-aws: %s failed for %s: %w", op, policyARN, err))
}

// fetchManagedPolicyDocument reads the default version of an AWS-managed policy.
func fetchManagedPolicyDocument(ctx context.Context, api s3GrantsIAMAPI, policyARN string) (string, error) {
	pol, err := api.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: awsSdk.String(policyARN)})
	if err != nil {
		return "", wrapManagedPolicyReadError("iam.GetPolicy", policyARN, err)
	}
	if pol.Policy == nil {
		return "", fmt.Errorf("baton-aws: iam.GetPolicy returned no policy for %s", policyARN)
	}
	ver, err := api.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{
		PolicyArn: awsSdk.String(policyARN),
		VersionId: pol.Policy.DefaultVersionId,
	})
	if err != nil {
		return "", wrapManagedPolicyReadError("iam.GetPolicyVersion", policyARN, err)
	}
	if ver.PolicyVersion == nil {
		return "", fmt.Errorf("baton-aws: iam.GetPolicyVersion returned no version for %s", policyARN)
	}
	doc, err := awspolicy.DecodePolicyDocument(awsSdk.ToString(ver.PolicyVersion.Document))
	if err != nil {
		return "", fmt.Errorf("baton-aws: decoding managed policy %s: %w", policyARN, err)
	}
	return doc, nil
}

// buildS3AccountPolicies resolves each principal's policies: inline, attached
// managed (customer managed from details, anything else through fetchManaged),
// the groups' policies for a user, and the permissions boundary. It makes no AWS
// calls itself.
func buildS3AccountPolicies(
	accountID string,
	details s3AuthDetails,
	fetchManaged func(policyARN string) (*awspolicy.Document, error),
) (*s3AccountPolicies, error) {
	local := make(map[string]*awspolicy.Document, len(details.policies))
	for _, p := range details.policies {
		policyARN := awsSdk.ToString(p.Arn)
		var raw *string
		for _, v := range p.PolicyVersionList {
			if v.IsDefaultVersion {
				raw = v.Document
				break
			}
		}
		if raw == nil {
			return nil, fmt.Errorf("baton-aws: managed policy %s has no default version in the account authorization details", policyARN)
		}
		doc, err := awspolicy.ParseDocument(awsSdk.ToString(raw))
		if err != nil {
			return nil, fmt.Errorf("baton-aws: managed policy %s: %w", policyARN, err)
		}
		local[policyARN] = doc
	}

	managed := func(policyARN string) (*awspolicy.Document, error) {
		if doc, ok := local[policyARN]; ok {
			return doc, nil
		}
		if !isAWSManagedPolicyARN(policyARN) {
			return nil, fmt.Errorf("baton-aws: attached policy %s is not in the account authorization details", policyARN)
		}
		return fetchManaged(policyARN)
	}
	resolve := func(inline []iamTypes.PolicyDetail, attached []iamTypes.AttachedPolicy) ([]*awspolicy.Document, error) {
		docs := make([]*awspolicy.Document, 0, len(inline)+len(attached))
		for _, p := range inline {
			doc, err := awspolicy.ParseDocument(awsSdk.ToString(p.PolicyDocument))
			if err != nil {
				return nil, fmt.Errorf("baton-aws: inline policy %s: %w", awsSdk.ToString(p.PolicyName), err)
			}
			docs = append(docs, doc)
		}
		for _, a := range attached {
			doc, err := managed(awsSdk.ToString(a.PolicyArn))
			if err != nil {
				return nil, err
			}
			docs = append(docs, doc)
		}
		return docs, nil
	}
	boundary := func(b *iamTypes.AttachedPermissionsBoundary) (*awspolicy.Document, error) {
		if b == nil || awsSdk.ToString(b.PermissionsBoundaryArn) == "" {
			return nil, nil
		}
		return managed(awsSdk.ToString(b.PermissionsBoundaryArn))
	}

	groupDocs := make(map[string][]*awspolicy.Document, len(details.groups))
	var out s3AccountPolicies
	for _, g := range details.groups {
		docs, err := resolve(g.GroupPolicyList, g.AttachedManagedPolicies)
		if err != nil {
			return nil, err
		}
		groupDocs[awsSdk.ToString(g.GroupName)] = docs
		out.principals = append(out.principals, s3GrantPrincipal{
			resourceType: resourceTypeIAMGroup,
			identity:     awspolicy.Identity{ARN: awsSdk.ToString(g.Arn), AccountID: accountID, Policies: docs},
		})
	}
	for _, u := range details.users {
		docs, err := resolve(u.UserPolicyList, u.AttachedManagedPolicies)
		if err != nil {
			return nil, err
		}
		for _, groupName := range u.GroupList {
			gd, ok := groupDocs[groupName]
			if !ok {
				return nil, fmt.Errorf("baton-aws: user %s belongs to group %s, which is not in the account authorization details", awsSdk.ToString(u.Arn), groupName)
			}
			docs = append(docs, gd...)
		}
		b, err := boundary(u.PermissionsBoundary)
		if err != nil {
			return nil, err
		}
		out.principals = append(out.principals, s3GrantPrincipal{
			resourceType: resourceTypeIAMUser,
			identity:     awspolicy.Identity{ARN: awsSdk.ToString(u.Arn), AccountID: accountID, IsUser: true, Policies: docs, Boundary: b},
		})
	}
	for _, r := range details.roles {
		docs, err := resolve(r.RolePolicyList, r.AttachedManagedPolicies)
		if err != nil {
			return nil, err
		}
		b, err := boundary(r.PermissionsBoundary)
		if err != nil {
			return nil, err
		}
		out.principals = append(out.principals, s3GrantPrincipal{
			resourceType: resourceTypeRole,
			identity:     awspolicy.Identity{ARN: awsSdk.ToString(r.Arn), AccountID: accountID, Policies: docs, Boundary: b},
		})
	}
	for i := range out.principals {
		out.principals[i].mayWrite = out.principals[i].identity.MayWriteByIdentityPolicy()
	}
	sort.SliceStable(out.principals, func(i, j int) bool {
		a, b := out.principals[i], out.principals[j]
		if a.resourceType.GetId() != b.resourceType.GetId() {
			return a.resourceType.GetId() < b.resourceType.GetId()
		}
		return a.identity.ARN < b.identity.ARN
	})
	return &out, nil
}
