package connector

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamTypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/conductorone/baton-aws/internal/awspolicy"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	grantsAcct = "111111111111"
	grantsTest = "arn:aws:s3:::data"
)

func grantsPolicy(effect, action, resource string) string {
	return `{"Version":"2012-10-17","Statement":[{"Effect":"` + effect + `","Action":` + action + `,"Resource":` + resource + `}]}`
}

func inlinePolicy(name, doc string) iamTypes.PolicyDetail {
	// IAM returns documents URL-encoded.
	return iamTypes.PolicyDetail{PolicyName: awsSdk.String(name), PolicyDocument: awsSdk.String(url.PathEscape(doc))}
}

type fakeGrantsIAM struct {
	mu      sync.Mutex
	pages   []*iam.GetAccountAuthorizationDetailsOutput
	calls   int
	err     error
	managed map[string]string
	fetched []string
	// policyErr, when set, is returned by GetPolicy.
	policyErr error
	// versionErr, when set, is returned by GetPolicyVersion.
	versionErr error
}

func (f *fakeGrantsIAM) GetAccountAuthorizationDetails(_ context.Context, in *iam.GetAccountAuthorizationDetailsInput, _ ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	idx := 0
	if in.Marker != nil {
		idx = 1
	}
	return f.pages[idx], nil
}

func (f *fakeGrantsIAM) GetPolicy(_ context.Context, in *iam.GetPolicyInput, _ ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fetched = append(f.fetched, awsSdk.ToString(in.PolicyArn))
	if f.policyErr != nil {
		return nil, f.policyErr
	}
	return &iam.GetPolicyOutput{Policy: &iamTypes.Policy{DefaultVersionId: awsSdk.String("v1")}}, nil
}

func (f *fakeGrantsIAM) GetPolicyVersion(_ context.Context, in *iam.GetPolicyVersionInput, _ ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	if f.versionErr != nil {
		return nil, f.versionErr
	}
	doc := f.managed[awsSdk.ToString(in.PolicyArn)]
	return &iam.GetPolicyVersionOutput{PolicyVersion: &iamTypes.PolicyVersion{Document: awsSdk.String(url.PathEscape(doc))}}, nil
}

func fixtureDetails() []*iam.GetAccountAuthorizationDetailsOutput {
	const (
		customARN   = "arn:aws:iam::111111111111:policy/put-data"
		boundaryARN = "arn:aws:iam::111111111111:policy/boundary-read"
		awsARN      = "arn:aws:iam::aws:policy/AmazonS3FullAccess"
	)
	page1 := &iam.GetAccountAuthorizationDetailsOutput{
		IsTruncated: true,
		Marker:      awsSdk.String("m1"),
		GroupDetailList: []iamTypes.GroupDetail{{
			Arn: awsSdk.String("arn:aws:iam::111111111111:group/writers"), GroupName: awsSdk.String("writers"),
			GroupPolicyList: []iamTypes.PolicyDetail{inlinePolicy("p", grantsPolicy("Allow", `"s3:PutObject"`, `"arn:aws:s3:::data/*"`))},
		}},
		UserDetailList: []iamTypes.UserDetail{
			{Arn: awsSdk.String("arn:aws:iam::111111111111:user/in-group"), UserName: awsSdk.String("in-group"), GroupList: []string{"writers"}},
			{Arn: awsSdk.String("arn:aws:iam::111111111111:user/nobody"), UserName: awsSdk.String("nobody")},
			{
				Arn: awsSdk.String("arn:aws:iam::111111111111:user/bounded"), UserName: awsSdk.String("bounded"),
				AttachedManagedPolicies: []iamTypes.AttachedPolicy{{PolicyArn: awsSdk.String(awsARN)}},
				PermissionsBoundary:     &iamTypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: awsSdk.String(boundaryARN)},
			},
		},
	}
	page2 := &iam.GetAccountAuthorizationDetailsOutput{
		RoleDetailList: []iamTypes.RoleDetail{
			{Arn: awsSdk.String("arn:aws:iam::111111111111:role/app"), RoleName: awsSdk.String("app"),
				AttachedManagedPolicies: []iamTypes.AttachedPolicy{{PolicyArn: awsSdk.String(customARN)}}},
			{Arn: awsSdk.String("arn:aws:iam::111111111111:role/named"), RoleName: awsSdk.String("named")},
		},
		Policies: []iamTypes.ManagedPolicyDetail{
			{Arn: awsSdk.String(customARN), PolicyVersionList: []iamTypes.PolicyVersion{
				{IsDefaultVersion: false, Document: awsSdk.String(url.PathEscape(grantsPolicy("Allow", `"s3:GetObject"`, `"*"`)))},
				{IsDefaultVersion: true, Document: awsSdk.String(url.PathEscape(grantsPolicy("Allow", `"s3:DeleteObject"`, `"arn:aws:s3:::data/tmp/*"`)))},
			}},
			{Arn: awsSdk.String(boundaryARN), PolicyVersionList: []iamTypes.PolicyVersion{
				{IsDefaultVersion: true, Document: awsSdk.String(url.PathEscape(grantsPolicy("Allow", `"s3:GetObject"`, `"*"`)))},
			}},
		},
	}
	return []*iam.GetAccountAuthorizationDetailsOutput{page1, page2}
}

func fixtureIAM() *fakeGrantsIAM {
	return &fakeGrantsIAM{
		pages:   fixtureDetails(),
		managed: map[string]string{"arn:aws:iam::aws:policy/AmazonS3FullAccess": grantsPolicy("Allow", `"s3:*"`, `"*"`)},
	}
}

func bucketResource(t *testing.T, status, policy string) *v2.Resource {
	t.Helper()
	profile := map[string]any{
		s3BucketNameProfileField:         "data",
		s3BucketARNProfileField:          grantsTest,
		s3BucketAccountIDProfileField:    grantsAcct,
		s3BucketPolicyStatusProfileField: status,
	}
	if policy != "" {
		profile[s3BucketPolicyDocumentProfileField] = policy
	}
	r, err := resourceSdk.NewResource("data", resourceTypeS3Bucket, grantsTest, resourceSdk.WithResourceProfile(profile))
	require.NoError(t, err)
	return r
}

func grantPrincipals(grants []*v2.Grant) []string {
	var out []string
	for _, g := range grants {
		out = append(out, g.GetPrincipal().GetId().GetResourceType()+" "+g.GetPrincipal().GetId().GetResource())
	}
	return out
}

func newGrantsSyncer(api s3GrantsIAMAPI) *s3BucketResourceType {
	o := s3BucketBuilder(nil, "")
	o.enableGrants(&s3GrantsLoader{iamFor: func(context.Context, string) (s3GrantsIAMAPI, error) { return api, nil }})
	return o
}

func TestS3BucketGrantsPerAccountCombination(t *testing.T) {
	api := fixtureIAM()
	o := newGrantsSyncer(api)
	// The bucket policy allows role "named" and user "nobody" by exact ARN, and
	// denies user "bounded" (which has s3:* from an AWS-managed policy but a
	// boundary allowing only GetObject).
	bp := `{"Statement":[
	  {"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::111111111111:role/named","arn:aws:iam::111111111111:user/nobody"]},"Action":"s3:PutObject","Resource":"arn:aws:s3:::data/*"},
	  {"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::111111111111:user/bounded"},"Action":"s3:*","Resource":"arn:aws:s3:::data/*"}
	]}`
	grants, _, err := o.Grants(context.Background(), bucketResource(t, s3BucketPolicyStatusPresent, bp), resourceSdk.SyncOpAttrs{SyncID: "s1"})
	require.NoError(t, err)
	require.Equal(t, []string{
		"group arn:aws:iam::111111111111:group/writers",    // group inline policy
		"iam_user arn:aws:iam::111111111111:user/in-group", // via group membership
		"iam_user arn:aws:iam::111111111111:user/nobody",   // bucket policy names the user
		"role arn:aws:iam::111111111111:role/app",          // customer managed default version (DeleteObject)
		"role arn:aws:iam::111111111111:role/named",        // bucket policy names the role
	}, grantPrincipals(grants))
	// bounded is absent: its boundary caps the identity policy at GetObject, and
	// the bucket policy denies it as well.
	for _, g := range grants {
		require.Equal(t, "s3_bucket:"+grantsTest+":write", g.GetEntitlement().GetId())
	}

	// Roles expand through their assignment entitlement; users and groups do not.
	for _, g := range grants {
		expandable := false
		for _, a := range g.GetAnnotations() {
			if a.MessageIs(&v2.GrantExpandable{}) {
				expandable = true
				ge := &v2.GrantExpandable{}
				require.NoError(t, a.UnmarshalTo(ge))
				require.Equal(t, []string{"role:" + g.GetPrincipal().GetId().GetResource() + ":assignment"}, ge.GetEntitlementIds())
			}
		}
		require.Equal(t, g.GetPrincipal().GetId().GetResourceType() == "role", expandable, g.GetPrincipal().GetId().GetResource())
	}

	// One build serves every bucket of the account; the AWS-managed policy is
	// fetched once.
	_, _, err = o.Grants(context.Background(), bucketResource(t, s3BucketPolicyStatusNone, ""), resourceSdk.SyncOpAttrs{SyncID: "s1"})
	require.NoError(t, err)
	require.Equal(t, 2, api.calls)
	require.Len(t, api.fetched, 1)
}

func TestS3BucketGrantsUnavailablePolicyUsesIdentityPoliciesOnly(t *testing.T) {
	o := newGrantsSyncer(fixtureIAM())
	grants, _, err := o.Grants(context.Background(), bucketResource(t, s3BucketPolicyStatusUnavailable, ""), resourceSdk.SyncOpAttrs{SyncID: "s1"})
	require.NoError(t, err)
	// Same as the "none" case: identity policies decide.
	want, _, err := o.Grants(context.Background(), bucketResource(t, s3BucketPolicyStatusNone, ""), resourceSdk.SyncOpAttrs{SyncID: "s1"})
	require.NoError(t, err)
	require.NotEmpty(t, grants)
	require.Equal(t, grantPrincipals(want), grantPrincipals(grants))
}

func TestS3BucketGrantsUnknownPolicyStatusFails(t *testing.T) {
	o := newGrantsSyncer(fixtureIAM())
	for _, st := range []string{"", "bogus"} {
		_, _, err := o.Grants(context.Background(), bucketResource(t, st, ""), resourceSdk.SyncOpAttrs{SyncID: "s1"})
		require.ErrorContains(t, err, "unknown bucket_policy_status")
	}
}

func TestS3BucketGrantsReadOnlyPrincipalNeverGranted(t *testing.T) {
	api := &fakeGrantsIAM{pages: []*iam.GetAccountAuthorizationDetailsOutput{{
		RoleDetailList: []iamTypes.RoleDetail{
			{Arn: awsSdk.String("arn:aws:iam::111111111111:role/reader"), RolePolicyList: []iamTypes.PolicyDetail{inlinePolicy("r", grantsPolicy("Allow", `"s3:Get*"`, `"*"`))}},
			{Arn: awsSdk.String("arn:aws:iam::111111111111:role/writer"), RolePolicyList: []iamTypes.PolicyDetail{inlinePolicy("w", grantsPolicy("Allow", `"s3:PutObject"`, `"*"`))}},
		},
	}}}
	o := newGrantsSyncer(api)
	grants, _, err := o.Grants(context.Background(), bucketResource(t, s3BucketPolicyStatusNone, ""), resourceSdk.SyncOpAttrs{SyncID: "s1"})
	require.NoError(t, err)
	require.Equal(t, []string{"role arn:aws:iam::111111111111:role/writer"}, grantPrincipals(grants))
}

func TestS3BucketGrantsLoaderDoesNotCacheFailure(t *testing.T) {
	api := fixtureIAM()
	api.err = errors.New("boom")
	o := newGrantsSyncer(api)
	res := bucketResource(t, s3BucketPolicyStatusNone, "")
	_, _, err := o.Grants(context.Background(), res, resourceSdk.SyncOpAttrs{SyncID: "s1"})
	require.ErrorContains(t, err, "baton-aws: iam.GetAccountAuthorizationDetails failed for account "+grantsAcct)

	api.err = nil
	grants, _, err := o.Grants(context.Background(), res, resourceSdk.SyncOpAttrs{SyncID: "s1"})
	require.NoError(t, err)
	require.NotEmpty(t, grants)

	// A new sync rebuilds.
	before := api.calls
	_, _, err = o.Grants(context.Background(), res, resourceSdk.SyncOpAttrs{SyncID: "s2"})
	require.NoError(t, err)
	require.Greater(t, api.calls, before)
}

func TestS3BucketGrantsConcurrentCallsBuildOnce(t *testing.T) {
	api := fixtureIAM()
	o := newGrantsSyncer(api)
	res := bucketResource(t, s3BucketPolicyStatusNone, "")
	type result struct {
		grants []string
		err    error
	}
	results := make([]result, 8)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g, _, err := o.Grants(context.Background(), res, resourceSdk.SyncOpAttrs{SyncID: "s1"})
			results[i] = result{grants: grantPrincipals(g), err: err}
		}()
	}
	wg.Wait()
	for _, r := range results {
		require.NoError(t, r.err)
		require.Equal(t, results[0].grants, r.grants)
	}
	require.Equal(t, 2, api.calls) // two pages, one build
}

func TestS3BucketGrantsOffKeepsBaseBehavior(t *testing.T) {
	o := s3BucketBuilder(nil, "")
	require.Same(t, resourceTypeS3Bucket, o.ResourceType(context.Background()))
	ents, _, err := o.StaticEntitlements(context.Background(), resourceSdk.SyncOpAttrs{})
	require.NoError(t, err)
	require.Empty(t, ents)
	grants, _, err := o.Grants(context.Background(), bucketResource(t, s3BucketPolicyStatusNone, ""), resourceSdk.SyncOpAttrs{})
	require.NoError(t, err)
	require.Empty(t, grants)

	ann := annotations.Annotations(o.ResourceType(context.Background()).GetAnnotations())
	require.True(t, ann.Contains(&v2.OptInRequired{}))
	require.True(t, ann.Contains(&v2.SkipEntitlementsAndGrants{}))
	require.False(t, ann.Contains(&v2.SkipEntitlements{}))
	perms := &v2.CapabilityPermissions{}
	_, err = ann.Pick(perms)
	require.NoError(t, err)
	var names []string
	for _, p := range perms.GetPermissions() {
		names = append(names, p.GetPermission())
	}
	require.ElementsMatch(t, []string{"s3:ListAllMyBuckets", "s3:GetBucketPolicy"}, names)
}

// A bucket-policy Allow naming a user by exact ARN grants it despite a
// permissions boundary (the same-account user bypass), while a bucket-policy
// Deny naming a user with an identity Allow removes the grant.
func TestS3BucketGrantsBucketPolicyVersusBoundaryAndDeny(t *testing.T) {
	const boundaryARN = "arn:aws:iam::111111111111:policy/boundary-read"
	api := &fakeGrantsIAM{pages: []*iam.GetAccountAuthorizationDetailsOutput{{
		UserDetailList: []iamTypes.UserDetail{
			{
				Arn: awsSdk.String("arn:aws:iam::111111111111:user/limited"), UserName: awsSdk.String("limited"),
				PermissionsBoundary: &iamTypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: awsSdk.String(boundaryARN)},
			},
			{
				Arn: awsSdk.String("arn:aws:iam::111111111111:user/denied"), UserName: awsSdk.String("denied"),
				UserPolicyList: []iamTypes.PolicyDetail{inlinePolicy("w", grantsPolicy("Allow", `"s3:PutObject"`, `"*"`))},
			},
		},
		Policies: []iamTypes.ManagedPolicyDetail{{Arn: awsSdk.String(boundaryARN), PolicyVersionList: []iamTypes.PolicyVersion{
			{IsDefaultVersion: true, Document: awsSdk.String(url.PathEscape(grantsPolicy("Allow", `"s3:GetObject"`, `"*"`)))},
		}}},
	}}}
	o := newGrantsSyncer(api)
	bp := `{"Statement":[
	  {"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:user/limited"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::data/*"},
	  {"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::111111111111:user/denied"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::data/*"}
	]}`
	grants, _, err := o.Grants(context.Background(), bucketResource(t, s3BucketPolicyStatusPresent, bp), resourceSdk.SyncOpAttrs{SyncID: "s1"})
	require.NoError(t, err)
	require.Equal(t, []string{"iam_user arn:aws:iam::111111111111:user/limited"}, grantPrincipals(grants))
}

func TestS3BucketGrantsOnDeclaresWriteEntitlement(t *testing.T) {
	o := newGrantsSyncer(fixtureIAM())
	rt := o.ResourceType(context.Background())
	require.Equal(t, "s3_bucket", rt.GetId())
	var skipEnts, skipBoth bool
	for _, a := range rt.GetAnnotations() {
		skipEnts = skipEnts || a.MessageIs(&v2.SkipEntitlements{})
		skipBoth = skipBoth || a.MessageIs(&v2.SkipEntitlementsAndGrants{})
	}
	require.True(t, skipEnts)
	require.False(t, skipBoth)

	ents, _, err := o.StaticEntitlements(context.Background(), resourceSdk.SyncOpAttrs{})
	require.NoError(t, err)
	require.Len(t, ents, 1)
	require.Equal(t, "write", ents[0].GetSlug())
	require.Equal(t, v2.Entitlement_PURPOSE_VALUE_PERMISSION, ents[0].GetPurpose())
	// Read-only, named after the bucket by the SDK fallback.
	require.Empty(t, ents[0].GetGrantableTo())
	require.Empty(t, ents[0].GetDisplayName())
	require.Empty(t, ents[0].GetDescription())

	grants, _, err := o.Grants(context.Background(), bucketResource(t, s3BucketPolicyStatusNone, ""), resourceSdk.SyncOpAttrs{SyncID: "s1"})
	require.NoError(t, err)
	require.NotEmpty(t, grants)
	for _, g := range grants {
		ann := annotations.Annotations(g.GetAnnotations())
		require.True(t, ann.Contains(&v2.GrantImmutable{}))
	}
}

func TestS3BucketGrantsPaging(t *testing.T) {
	const n = 1234
	principals := make([]*v2.ResourceId, 0, n)
	var users []iamTypes.UserDetail
	for i := 0; i < n; i++ {
		arnStr := fmt.Sprintf("arn:aws:iam::111111111111:user/u%05d", i)
		users = append(users, iamTypes.UserDetail{
			Arn:            awsSdk.String(arnStr),
			UserPolicyList: []iamTypes.PolicyDetail{inlinePolicy("w", grantsPolicy("Allow", `"s3:PutObject"`, `"*"`))},
		})
		principals = append(principals, &v2.ResourceId{ResourceType: "iam_user", Resource: arnStr})
	}
	api := &fakeGrantsIAM{pages: []*iam.GetAccountAuthorizationDetailsOutput{{UserDetailList: users}, {}}}
	o := newGrantsSyncer(api)
	res := bucketResource(t, s3BucketPolicyStatusNone, "")

	seen := map[string]int{}
	token, pages := "", 0
	for {
		grants, out, err := o.Grants(context.Background(), res, resourceSdk.SyncOpAttrs{SyncID: "s1", PageToken: pagination.Token{Token: token}})
		require.NoError(t, err)
		require.LessOrEqual(t, len(grants), s3GrantsPageSize)
		for _, g := range grants {
			seen[g.GetPrincipal().GetId().GetResource()]++
		}
		pages++
		token = out.NextPageToken
		if token == "" {
			break
		}
		require.Len(t, grants, s3GrantsPageSize)
	}
	require.Equal(t, 3, pages)
	require.Len(t, seen, n)
	for _, p := range principals {
		require.Equal(t, 1, seen[p.GetResource()])
	}
}

func TestS3BucketGrantsPolicyNoSuchEntityFailsSync(t *testing.T) {
	const policyARN = "arn:aws:iam::aws:policy/AmazonS3FullAccess"
	for op, set := range map[string]func(*fakeGrantsIAM, error){
		"iam.GetPolicy":        func(f *fakeGrantsIAM, e error) { f.policyErr = e },
		"iam.GetPolicyVersion": func(f *fakeGrantsIAM, e error) { f.versionErr = e },
	} {
		t.Run(op, func(t *testing.T) {
			api := fixtureIAM()
			set(api, &iamTypes.NoSuchEntityException{Message: awsSdk.String("policy not found")})
			o := newGrantsSyncer(api)
			_, _, err := o.Grants(context.Background(), bucketResource(t, s3BucketPolicyStatusNone, ""), resourceSdk.SyncOpAttrs{SyncID: "s1"})
			require.Error(t, err)
			require.NotEqual(t, codes.NotFound, status.Code(err))
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			require.ErrorContains(t, err, "baton-aws: "+op+": policy "+policyARN+" attached to a principal could not be read")
			require.Equal(t, 1, strings.Count(err.Error(), policyARN), "the policy ARN appears once")
		})
	}
}

func TestWrapManagedPolicyReadErrorOtherErrorsKeepChainAndPrefixOnce(t *testing.T) {
	cause := errors.New("boom")
	err := wrapManagedPolicyReadError("iam.GetPolicy", "arn:aws:iam::aws:policy/X", cause)
	require.ErrorIs(t, err, cause)
	require.Equal(t, 1, strings.Count(err.Error(), "baton-aws:"))
	require.Contains(t, err.Error(), "iam.GetPolicy failed for arn:aws:iam::aws:policy/X")
}

func TestS3BucketGrantsMissingGroupFails(t *testing.T) {
	_, err := buildS3AccountPolicies(grantsAcct, s3AuthDetails{
		users: []iamTypes.UserDetail{{Arn: awsSdk.String("arn:aws:iam::111111111111:user/u"), GroupList: []string{"gone"}}},
	}, nil)
	require.ErrorContains(t, err, "group gone")
}

func TestS3BucketGrantsPrefilterMatchesUnfilteredEvaluation(t *testing.T) {
	o := newGrantsSyncer(fixtureIAM())
	bp := `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:role/named"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::data/*"}]}`
	grants, _, err := o.Grants(context.Background(), bucketResource(t, s3BucketPolicyStatusPresent, bp), resourceSdk.SyncOpAttrs{SyncID: "s1"})
	require.NoError(t, err)

	doc, err := awspolicy.ParseDocument(bp)
	require.NoError(t, err)
	data, err := o.grants.policies(context.Background(), resourceSdk.SyncOpAttrs{SyncID: "s1"}, grantsAcct)
	require.NoError(t, err)
	var want []string
	for _, p := range data.principals {
		if p.identity.EvaluateWriteObjects(awspolicy.Bucket{Partition: "aws", Name: "data", AccountID: grantsAcct, Policy: doc}).Writable {
			want = append(want, p.resourceType.GetId()+" "+p.identity.ARN)
		}
	}
	require.ElementsMatch(t, want, grantPrincipals(grants))
}

func TestS3BucketGrantsCarrySlimBucketTarget(t *testing.T) {
	o := newGrantsSyncer(fixtureIAM())
	bp := `{"Statement":[{"Sid":"` + strings.Repeat("x", 20*1024) +
		`","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:role/named"},` +
		`"Action":"s3:PutObject","Resource":"arn:aws:s3:::data/*"}]}`
	res := bucketResource(t, s3BucketPolicyStatusPresent, bp)
	require.Greater(t, proto.Size(res), 20*1024)
	grants, _, err := o.Grants(context.Background(), res, resourceSdk.SyncOpAttrs{SyncID: "s1"})
	require.NoError(t, err)
	require.NotEmpty(t, grants)
	for _, g := range grants {
		require.Less(t, proto.Size(g), 2*1024)
		require.Equal(t, grantsTest, g.GetEntitlement().GetResource().GetId().GetResource())
		require.Equal(t, resourceTypeS3Bucket.GetId(), g.GetEntitlement().GetResource().GetId().GetResourceType())
		require.Nil(t, g.GetEntitlement().GetResource().GetProfile())
	}
}

// The grants flag alone enables the write entitlement and grants.
func TestS3BucketGrantsFlagEnablesGrants(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		connector := &AWS{
			syncS3BucketGrants: enabled,
			partition:          "aws",
			globalRegion:       "us-east-1",
			iamClient:          &iam.Client{},
			awsClientFactory:   &AWSClientFactory{},
		}
		found := false
		for _, syncer := range connector.ResourceSyncers(context.Background()) {
			if b, ok := syncer.(*s3BucketResourceType); ok {
				found = true
				require.Equal(t, enabled, b.writeEntitlement)
				require.Equal(t, enabled, b.grants != nil)
			}
		}
		require.True(t, found, "the s3_bucket syncer is always registered")
	}
}
