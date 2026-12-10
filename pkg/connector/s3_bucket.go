package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3Types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/conductorone/baton-aws/internal/awspolicy"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const (
	// s3BucketsPageSize bounds how many buckets one List page covers. Every bucket
	// costs a GetBucketPolicy call, so a smaller page keeps a single page's latency
	// (and the work repeated if a page is retried) bounded.
	s3BucketsPageSize = 100

	// Profile keys. policy_document is the same key iam_policy and inline_policy
	// use, so every policy-bearing resource exposes its document under one name.
	// The S3 text is normalized (see canonicalPolicyJSON); the IAM types keep
	// AWS's text.
	s3BucketNameProfileField           = "aws_bucket_name"
	s3BucketARNProfileField            = "aws_bucket_arn"
	s3BucketAccountIDProfileField      = "aws_account_id"
	s3BucketRegionProfileField         = "aws_region"
	s3BucketPolicyStatusProfileField   = "bucket_policy_status"
	s3BucketPolicyDocumentProfileField = "policy_document"
	// s3BucketAnyPrincipalWriteProfileField is only set when sync-s3-bucket-grants
	// is on, as the string "true" or "false" so campaigns can filter on it.
	s3BucketAnyPrincipalWriteProfileField = "bucket_policy_allows_any_principal_write"

	// bucket_policy_status separates "this bucket has no policy" from "the
	// connector could not read the policy", which would otherwise both arrive as a
	// missing policy_document and read as "nothing grants access here".
	s3BucketPolicyStatusPresent     = "present"
	s3BucketPolicyStatusNone        = "none"
	s3BucketPolicyStatusUnavailable = "unavailable"

	s3BucketRegionHeader = "x-amz-bucket-region"

	// s3PolicyReadConcurrency bounds the GetBucketPolicy calls in flight for one
	// page. S3's control plane throttles with SlowDown, which the SDK retries.
	s3PolicyReadConcurrency = 8
)

// s3BucketAPI is the subset of the S3 client the bucket syncer calls.
type s3BucketAPI interface {
	ListBuckets(ctx context.Context, params *s3.ListBucketsInput, optFns ...func(*s3.Options)) (*s3.ListBucketsOutput, error)
	GetBucketPolicy(ctx context.Context, params *s3.GetBucketPolicyInput, optFns ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error)
}

// s3ClientProvider resolves S3 clients and the account they act in.
//
// accountID is empty for the connector's own (calling) account and set for an
// Organizations member account reached through the cross-account role. S3 is
// regional: GetBucketPolicy sent to any region other than the bucket's answers
// 301 PermanentRedirect and the Go SDK does not follow it, so policy reads need
// a client for the bucket's own region.
type s3ClientProvider interface {
	client(ctx context.Context, accountID string, region string) (s3BucketAPI, error)
	// callingIdentity returns the connector's own account ID and the partition
	// its credentials belong to, as AWS reports them.
	callingIdentity(ctx context.Context) (accountID string, partition string, err error)
}

// bucketScope is the account one List call syncs. Named fields keep the member
// account (which picks the client) apart from the owning account (which every
// bucket is attributed to), two strings that are easy to swap.
type bucketScope struct {
	// memberAccountID is "" for the connector's own account.
	memberAccountID string
	// accountID owns the buckets: the member account, or the calling account.
	accountID string
	// partition is taken from the caller's ARN, never from configuration, so a
	// bucket's resource ID cannot change when a region setting is added later.
	partition string
	parent    *v2.ResourceId
}

type s3BucketResourceType struct {
	resourceType  *v2.ResourceType
	clients       s3ClientProvider
	defaultRegion string

	// writeEntitlement is set when the static write entitlement is declared.
	writeEntitlement bool
	// grants is set when sync-s3-bucket-grants is on; see s3_bucket_grants.go.
	grants *s3GrantsLoader

	// policyTally counts, per account and sync, how many buckets were listed and
	// how many had an unreadable policy, across the account's pages. Entries are
	// removed when the account's last page is tallied.
	policyTallyMu sync.Mutex
	policyTally   map[string]*bucketPolicyTally
}

// bucketPolicyTally is one account's running bucket counts within a sync.
type bucketPolicyTally struct {
	total       int
	unavailable int
}

func s3BucketBuilder(clients s3ClientProvider, defaultRegion string) *s3BucketResourceType {
	return &s3BucketResourceType{
		resourceType:  resourceTypeS3Bucket,
		clients:       clients,
		defaultRegion: defaultRegion,
	}
}

func (o *s3BucketResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return o.resourceType
}

// List syncs the general purpose buckets owned by one account: the calling
// account when parentId is nil, otherwise the member account it names.
// Directory buckets (S3 Express One Zone) are a separate API and not synced.
func (o *s3BucketResourceType) List(ctx context.Context, parentId *v2.ResourceId, opts resourceSdk.SyncOpAttrs) ([]*v2.Resource, *resourceSdk.SyncOpResults, error) {
	bag := &pagination.Bag{}
	if err := bag.Unmarshal(opts.PageToken.Token); err != nil {
		return nil, nil, err
	}
	if bag.Current() == nil {
		bag.Push(pagination.PageState{ResourceTypeID: resourceTypeS3Bucket.Id})
	}

	// Role chaining cannot cross partitions, so member accounts share the
	// caller's partition.
	callingAccountID, partition, err := o.clients.callingIdentity(ctx)
	if err != nil {
		return nil, nil, err
	}
	scope := bucketScope{
		memberAccountID: parentId.GetResource(),
		accountID:       parentId.GetResource(),
		partition:       partition,
		parent:          parentId,
	}
	if scope.accountID == "" {
		// Top level, like the calling account's IAM users and roles. The connector
		// cannot see C1's effective resource-type list, so a parent that depends
		// on account_iam being synced could dangle when only s3_bucket is.
		scope.accountID = callingAccountID
	}
	accountID := scope.accountID

	listClient, err := o.clients.client(ctx, scope.memberAccountID, o.defaultRegion)
	if err != nil {
		return nil, nil, wrapAWSError(fmt.Errorf("baton-aws: failed to build S3 client for account %s: %w", accountID, err))
	}

	input := &s3.ListBucketsInput{MaxBuckets: awsSdk.Int32(s3BucketsPageSize)}
	if token := bag.PageToken(); token != "" {
		input.ContinuationToken = awsSdk.String(token)
	}

	// A listing failure fails the page rather than being skipped: a completed
	// snapshot that silently omitted an account's buckets would read as every one
	// of them having been deleted.
	resp, err := listClient.ListBuckets(ctx, input)
	if err != nil {
		return nil, nil, wrapAWSError(fmt.Errorf("baton-aws: s3.ListBuckets failed for account %s: %w", accountID, err))
	}

	// An entry without a name cannot be addressed or given an ARN, so it is
	// skipped rather than failing the page.
	buckets := make([]s3Types.Bucket, 0, len(resp.Buckets))
	for _, bucket := range resp.Buckets {
		if awsSdk.ToString(bucket.Name) == "" {
			ctxzap.Extract(ctx).Debug("baton-aws: skipping s3.ListBuckets entry with no name",
				zap.String("account_id", accountID))
			continue
		}
		buckets = append(buckets, bucket)
	}

	rv, unavailable, err := o.bucketResources(ctx, scope, buckets)
	if err != nil {
		return nil, nil, err
	}

	next := awsSdk.ToString(resp.ContinuationToken)
	o.tallyPolicyStatuses(ctx, opts.SyncID, accountID, len(rv), unavailable, next == "")
	if next == "" {
		return rv, nil, nil
	}
	token, err := bag.NextToken(next)
	if err != nil {
		return nil, nil, err
	}
	return rv, &resourceSdk.SyncOpResults{NextPageToken: token}, nil
}

// bucketResources reads every bucket's policy and builds the page's resources.
// Each bucket costs one GetBucketPolicy call with no batch alternative, so the
// reads run with bounded concurrency; results keep ListBuckets order. The first
// failure cancels the remaining reads and fails the page.
func (o *s3BucketResourceType) bucketResources(
	ctx context.Context,
	scope bucketScope,
	buckets []s3Types.Bucket,
) ([]*v2.Resource, int, error) {
	// errgroup cancels the remaining reads on the first failure and returns that
	// failure, not the cancellations it caused.
	g, readCtx := errgroup.WithContext(ctx)
	g.SetLimit(s3PolicyReadConcurrency)

	results := make([]*v2.Resource, len(buckets))
	statuses := make([]string, len(buckets))
	for i, bucket := range buckets {
		if readCtx.Err() != nil {
			break
		}
		g.Go(func() error {
			name := awsSdk.ToString(bucket.Name)
			policy, err := o.readBucketPolicy(readCtx, scope, name, awsSdk.ToString(bucket.BucketRegion))
			if err != nil {
				return err
			}
			if policy.gone {
				return nil
			}
			res, err := o.bucketResource(scope, name, bucket.CreationDate, policy)
			if err != nil {
				return err
			}
			results[i] = res
			statuses[i] = policy.status
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, 0, err
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}

	rv := make([]*v2.Resource, 0, len(results))
	unavailable := 0
	for i, res := range results {
		if res == nil {
			continue
		}
		rv = append(rv, res)
		if statuses[i] == s3BucketPolicyStatusUnavailable {
			unavailable++
		}
	}
	return rv, unavailable, nil
}

// tallyPolicyStatuses adds one page's counts to the account's running tally and,
// on the account's last page, logs once when every one of its buckets was
// unavailable. A role missing s3:GetBucketPolicy looks, bucket by bucket,
// exactly like buckets that deny reading their policy, so this is the only hint
// that the permission is missing. Info, not Warn: it can be legitimate.
func (o *s3BucketResourceType) tallyPolicyStatuses(ctx context.Context, syncID, accountID string, total, unavailable int, lastPage bool) {
	key := syncID + "/" + accountID
	o.policyTallyMu.Lock()
	if o.policyTally == nil {
		o.policyTally = map[string]*bucketPolicyTally{}
	}
	t := o.policyTally[key]
	if t == nil {
		t = &bucketPolicyTally{}
		o.policyTally[key] = t
	}
	t.total += total
	t.unavailable += unavailable
	done := *t
	if lastPage {
		delete(o.policyTally, key)
	}
	o.policyTallyMu.Unlock()

	if lastPage && done.total > 0 && done.unavailable == done.total {
		ctxzap.Extract(ctx).Info("baton-aws: no bucket policy in this account could be read (every bucket is unavailable); s3:GetBucketPolicy is likely missing on the role for this account",
			zap.String("account_id", accountID),
			zap.Int("buckets", done.total),
		)
	}
}

// bucketPolicyResult is what reading one bucket's policy produced.
type bucketPolicyResult struct {
	status   string
	document string
	// region is the region the policy was read from: the listed region, the
	// region S3 redirected to, or the default region when none was listed.
	region string
	// gone is set when the bucket was deleted between listing and the read.
	gone bool
}

// readBucketPolicy fetches a bucket's policy from the bucket's own region.
//
// These degrade instead of failing:
//   - NoSuchBucketPolicy: the bucket has no policy.
//   - AccessDenied: an explicit deny in the bucket policy, an SCP or a VPC
//     endpoint policy can block s3:GetBucketPolicy even for an administrator.
//     A role missing s3:GetBucketPolicy altogether also lands here, for every
//     bucket; List logs once for an account whose buckets are all unavailable.
//   - MethodNotAllowed: S3's answer when the caller is not in the owner account.
//   - NoSuchBucket: deleted since it was listed; it is left out of the page.
//
// Throttling, 5xx and anything unexpected fail the page, so a sync never
// records "no policy" on the strength of an error.
func (o *s3BucketResourceType) readBucketPolicy(ctx context.Context, scope bucketScope, bucket, region string) (bucketPolicyResult, error) {
	accountID := scope.accountID
	l := ctxzap.Extract(ctx).With(zap.String("bucket", bucket), zap.String("account_id", accountID))

	if region == "" {
		region = o.defaultRegion
	}
	out, err := o.getBucketPolicy(ctx, scope, bucket, region)

	// ListBuckets reports each bucket's region, so a redirect is not expected; if
	// one arrives anyway, S3 names the right region in a header and the read is
	// retried there once.
	if err != nil && hasAWSErrorCode(err, s3PermanentRedirectCodes) {
		redirectRegion := s3RedirectRegion(err)
		if redirectRegion == "" || redirectRegion == region {
			return bucketPolicyResult{}, wrapAWSError(fmt.Errorf("baton-aws: s3.GetBucketPolicy for bucket %s in account %s was redirected without a usable region: %w", bucket, accountID, err))
		}
		l.Debug("baton-aws: bucket policy read was redirected to the bucket's region",
			zap.String("listed_region", region),
			zap.String("bucket_region", redirectRegion),
		)
		region = redirectRegion
		out, err = o.getBucketPolicy(ctx, scope, bucket, region)
	}

	switch {
	case err == nil:
		doc := awsSdk.ToString(out.Policy)
		if doc == "" {
			return bucketPolicyResult{status: s3BucketPolicyStatusNone, region: region}, nil
		}
		return bucketPolicyResult{status: s3BucketPolicyStatusPresent, document: canonicalPolicyJSON(doc), region: region}, nil
	case hasAWSErrorCode(err, s3NoSuchBucketPolicyCodes):
		return bucketPolicyResult{status: s3BucketPolicyStatusNone, region: region}, nil
	case hasAWSErrorCode(err, s3NoSuchBucketCodes):
		l.Debug("baton-aws: skipping bucket deleted after it was listed", zap.Error(err))
		return bucketPolicyResult{gone: true}, nil
	case isAccessDeniedError(err) || hasAWSErrorCode(err, s3MethodNotAllowedCodes):
		l.Debug("baton-aws: bucket policy is unavailable", zap.Error(err))
		return bucketPolicyResult{status: s3BucketPolicyStatusUnavailable, region: region}, nil
	default:
		return bucketPolicyResult{}, wrapAWSError(fmt.Errorf("baton-aws: s3.GetBucketPolicy failed for bucket %s in account %s: %w", bucket, accountID, err))
	}
}

func (o *s3BucketResourceType) getBucketPolicy(ctx context.Context, scope bucketScope, bucket, region string) (*s3.GetBucketPolicyOutput, error) {
	c, err := o.clients.client(ctx, scope.memberAccountID, region)
	if err != nil {
		return nil, wrapAWSError(fmt.Errorf("baton-aws: failed to build S3 client for account %s in %s: %w", scope.accountID, region, err))
	}
	// ExpectedBucketOwner makes S3 refuse the read if the name now belongs to a
	// different account (a deleted name can be re-created by anyone), instead of
	// attributing another account's policy to this bucket.
	return c.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{
		Bucket:              awsSdk.String(bucket),
		ExpectedBucketOwner: awsSdk.String(scope.accountID),
	})
}

func (o *s3BucketResourceType) bucketResource(
	scope bucketScope,
	name string,
	createdAt *time.Time,
	policy bucketPolicyResult,
) (*v2.Resource, error) {
	bucketARN := s3BucketARN(scope.partition, name)
	profile := map[string]any{
		s3BucketNameProfileField:         name,
		s3BucketARNProfileField:          bucketARN,
		s3BucketAccountIDProfileField:    scope.accountID,
		s3BucketRegionProfileField:       policy.region,
		s3BucketPolicyStatusProfileField: policy.status,
	}
	if policy.document != "" {
		profile[s3BucketPolicyDocumentProfileField] = policy.document
	}
	if o.grants != nil {
		switch policy.status {
		case s3BucketPolicyStatusNone:
			profile[s3BucketAnyPrincipalWriteProfileField] = "false"
		case s3BucketPolicyStatusPresent:
			doc, err := awspolicy.ParseDocument(policy.document)
			if err != nil {
				return nil, fmt.Errorf("baton-aws: bucket %s policy: %w", name, err)
			}
			anyWrite, err := awspolicy.AnyPrincipalCanWrite(doc, scope.partition, name)
			if err != nil {
				return nil, fmt.Errorf("baton-aws: bucket %s policy: %w", name, err)
			}
			profile[s3BucketAnyPrincipalWriteProfileField] = strconv.FormatBool(anyWrite)
		}
	}

	opts := []resourceSdk.ResourceOption{
		resourceSdk.WithResourceProfile(profile),
		resourceSdk.WithParentResourceID(scope.parent),
	}
	if createdAt != nil && !createdAt.IsZero() {
		opts = append(opts, resourceSdk.WithResourceCreatedAt(*createdAt))
	}
	return resourceSdk.NewResource(name, resourceTypeS3Bucket, bucketARN, opts...)
}

// s3Region is the region S3 listing calls are sent to; see s3DefaultRegion.
func (c *AWS) s3Region() string {
	return s3DefaultRegion(c.globalRegion, c.baseConfig.Region, c.partition)
}

// canonicalPolicyJSON returns the policy with object keys sorted and no
// insignificant whitespace. S3 does not return a stored policy's keys in a
// stable order, so the raw text can differ between syncs for an unchanged
// policy, which C1 would read as a change every sync. Numbers keep their exact
// text and characters are not HTML-escaped. A document that is not valid JSON
// is returned unchanged rather than dropped.
func canonicalPolicyJSON(doc string) string {
	if !json.Valid([]byte(doc)) {
		return doc
	}
	dec := json.NewDecoder(strings.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return doc
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return doc
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// s3DefaultRegion is the region ListBuckets is sent to and the fallback for a
// bucket whose region S3 did not report. global-region is optional, and
// without it the SDK takes the region from the environment (AWS_REGION, the
// shared config), which is what every other client in this connector uses.
// S3 clients always set an explicit region, so an empty one has to be resolved
// here or every S3 call fails with "Invalid region". The last resort is the
// partition's own global region.
func s3DefaultRegion(globalRegion, environmentRegion, partition string) string {
	switch {
	case globalRegion != "":
		return globalRegion
	case environmentRegion != "":
		return environmentRegion
	case partition == "aws-cn":
		return "cn-north-1"
	default:
		return "us-east-1"
	}
}

// s3BucketARN is the bucket's resource id. Bucket names are unique within a
// partition at any point in time, and this ARN is the exact string bucket and
// identity policies use to reference the bucket.
func s3BucketARN(partition, name string) string {
	return arn.ARN{Partition: partition, Service: "s3", Resource: name}.String()
}

func (o *s3BucketResourceType) Entitlements(_ context.Context, _ *v2.Resource, _ resourceSdk.SyncOpAttrs) ([]*v2.Entitlement, *resourceSdk.SyncOpResults, error) {
	return nil, nil, nil
}

func (o *s3BucketResourceType) Grants(ctx context.Context, resource *v2.Resource, opts resourceSdk.SyncOpAttrs) ([]*v2.Grant, *resourceSdk.SyncOpResults, error) {
	return o.bucketGrants(ctx, resource, opts)
}

// S3 models few of its errors as types (NoSuchBucketPolicy is not one), so these
// are matched by code through hasAWSErrorCode.
var (
	s3NoSuchBucketPolicyCodes = map[string]struct{}{"NoSuchBucketPolicy": {}}
	s3NoSuchBucketCodes       = map[string]struct{}{"NoSuchBucket": {}}
	s3MethodNotAllowedCodes   = map[string]struct{}{"MethodNotAllowed": {}}
	s3PermanentRedirectCodes  = map[string]struct{}{"PermanentRedirect": {}}
)

// s3RedirectRegion returns the region S3 named in a redirect response, or "".
func s3RedirectRegion(err error) string {
	var respErr *smithyhttp.ResponseError
	if !errors.As(err, &respErr) || respErr.Response == nil || respErr.Response.Response == nil {
		return ""
	}
	return respErr.Response.Header.Get(s3BucketRegionHeader)
}

// awsS3ClientProvider builds S3 clients from the connector's credentials. Clients
// are cached per (account, region) for the life of the process.
type awsS3ClientProvider struct {
	aws     *AWS
	factory *AWSClientFactory

	mu           sync.Mutex
	callingByRgn map[string]*s3.Client
}

func newAWSS3ClientProvider(aws *AWS, factory *AWSClientFactory) *awsS3ClientProvider {
	return &awsS3ClientProvider{
		aws:          aws,
		factory:      factory,
		callingByRgn: make(map[string]*s3.Client),
	}
}

func (p *awsS3ClientProvider) client(ctx context.Context, accountID string, region string) (s3BucketAPI, error) {
	if accountID != "" {
		return p.factory.GetS3Client(ctx, accountID, region)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.callingByRgn[region]; ok {
		return c, nil
	}
	// The calling config is built once for the global region; S3 only needs the
	// same credentials signed for another region, so it is copied rather than
	// re-assumed per region.
	base, err := p.aws.getCallingConfig(ctx, p.aws.globalRegion)
	if err != nil {
		return nil, err
	}
	cfg := base.Copy()
	cfg.Region = region
	c := s3.NewFromConfig(cfg)
	p.callingByRgn[region] = c
	return c, nil
}

func (p *awsS3ClientProvider) callingIdentity(ctx context.Context) (string, string, error) {
	identity, err := p.aws.callerIdentity(ctx)
	if err != nil {
		return "", "", err
	}
	callerARN, err := arn.Parse(awsSdk.ToString(identity.Arn))
	if err != nil {
		return "", "", fmt.Errorf("baton-aws: sts.GetCallerIdentity returned an unparseable ARN %q: %w", awsSdk.ToString(identity.Arn), err)
	}
	if callerARN.Partition == "" {
		return "", "", fmt.Errorf("baton-aws: sts.GetCallerIdentity returned an ARN with no partition: %q", awsSdk.ToString(identity.Arn))
	}
	return awsSdk.ToString(identity.Account), callerARN.Partition, nil
}
