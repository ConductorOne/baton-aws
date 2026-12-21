package connector

import (
	"context"
	"fmt"
	"sync/atomic"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	awsOrgs "github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

// accountIAMResourceType represents the IAM resources for an AWS account.
// Registered when AWS Organizations is enabled and Identity Center is off,
// or when both are on plus the cross-account IAM flag.
type accountIAMResourceType struct {
	resourceType     *v2.ResourceType
	orgClient        *awsOrgs.Client
	awsClientFactory *AWSClientFactory
	aws              *AWS
	syncSecrets      bool

	// pagesWithSkips and pagesNoneAccepted sample the per-page skip warnings (see
	// logSkippedAccounts). Each page that skipped accounts increments exactly one of them:
	// pagesNoneAccepted when the page gets the role-misconfiguration hint, pagesWithSkips
	// otherwise. Keeping them apart means the first hint page is logged even after other
	// skip pages, and each Warn's total_occurrences counts only the pages that got the same
	// message. accountsAssumed counts the member accounts that accepted the role so far in
	// the sync: the role name is a single config value, so once any account accepts it the
	// hint no longer applies. All three are reset on the first page of each sync. This is
	// best-effort: it assumes one sync per connector instance at a time, and a process that
	// serves pages without seeing a sync's first page (such as a reused Lambda instance)
	// keeps counting from an earlier sync.
	pagesWithSkips    atomic.Int64
	pagesNoneAccepted atomic.Int64
	accountsAssumed   atomic.Int64
}

func (o *accountIAMResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return o.resourceType
}

func (o *accountIAMResourceType) List(ctx context.Context, _ *v2.ResourceId, opts resourceSdk.SyncOpAttrs) ([]*v2.Resource, *resourceSdk.SyncOpResults, error) {
	bag := &pagination.Bag{}
	err := bag.Unmarshal(opts.PageToken.Token)
	if err != nil {
		return nil, nil, err
	}

	if bag.Current() == nil {
		// First page of a sync (a resumed sync carries a token): restart the sampling.
		o.pagesWithSkips.Store(0)
		o.pagesNoneAccepted.Store(0)
		o.accountsAssumed.Store(0)
		bag.Push(pagination.PageState{
			ResourceTypeID: resourceTypeAccountIam.Id,
		})
	}

	listAccountsInput := &awsOrgs.ListAccountsInput{}
	if bag.PageToken() != "" {
		listAccountsInput.NextToken = awsSdk.String(bag.PageToken())
	}

	resp, err := o.orgClient.ListAccounts(ctx, listAccountsInput)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-aws: listAccounts failed: %w", err)
	}

	identity, err := o.aws.callerIdentity(ctx)
	if err != nil {
		return nil, nil, err
	}

	rv, pageNames, err := o.buildAccountPage(ctx, opts.Session, identity, resp.Accounts)
	if err != nil {
		return nil, nil, err
	}

	rememberOrgAccountNames(ctx, opts.Session, pageNames)

	if resp.NextToken != nil {
		token, err := bag.NextToken(*resp.NextToken)
		if err != nil {
			return rv, nil, err
		}
		return rv, &resourceSdk.SyncOpResults{NextPageToken: token}, nil
	}

	return rv, nil, nil
}

// buildAccountPage probes and builds the resources for one page of member accounts, and
// reports the accounts it skipped. It returns the account names by ID for
// rememberOrgAccountNames.
func (o *accountIAMResourceType) buildAccountPage(
	ctx context.Context,
	ss sessions.SessionStore,
	identity *sts.GetCallerIdentityOutput,
	accounts []types.Account,
) ([]*v2.Resource, map[string]string, error) {
	rv := make([]*v2.Resource, 0, len(accounts))
	pageNames := make(map[string]string, len(accounts))
	var tally assumeRoleProbeTally
	for _, account := range accounts {
		childForIam, outcome, err := o.parseAssumeRole(ctx, ss, identity, account)
		if err != nil {
			return nil, nil, err
		}

		accountID := awsSdk.ToString(account.Id)
		accountName := awsSdk.ToString(account.Name)
		tally.record(outcome, accountID)
		pageNames[accountID] = accountName

		annos := &v2.V1Identifier{
			Id: accountID,
		}
		profile := accountProfile(ctx, account)

		if o.aws != nil && o.aws.syncResourceTags {
			tags, err := fetchAccountTags(ctx, o.orgClient, accountID)
			if err != nil {
				return nil, nil, err
			}
			profile[tagsProfileField] = tags
		}

		userResource, err := resourceSdk.NewAppResource(
			accountName,
			resourceTypeAccountIam,
			accountID,
			nil,
			resourceSdk.WithResourceProfile(profile),
			resourceSdk.WithAnnotation(annos),
			resourceSdk.WithAnnotation(childForIam...),
		)
		if err != nil {
			return nil, nil, err
		}

		rv = append(rv, userResource)
	}

	o.accountsAssumed.Add(int64(tally.assumed))
	o.logSkippedAccounts(ctx, &tally)
	return rv, pageNames, nil
}

// logSkippedAccounts emits a Warn for a page that skipped accounts, naming the accounts
// that page skipped so support can see which accounts lost their IAM sync. It is sampled
// per sync (1st, 10th and 100th skip page, then every 1000th), because a large organization
// can produce one such page per 20 accounts on every sync, so the accounts on unsampled
// pages appear only in the per-account Debug lines; total_occurrences carries the scale.
// A page that refused accounts while no account in the sync has accepted the role yet
// gets the role-misconfiguration hint instead, sampled on its own counter so it is not
// lost behind earlier pages with ordinary refusals. Every skip is also logged at Debug, per
// account, by classifyAssumeRoleSkip.
func (o *accountIAMResourceType) logSkippedAccounts(ctx context.Context, tally *assumeRoleProbeTally) {
	if len(tally.refused) == 0 && len(tally.regionDisabled) == 0 && len(tally.skippedEarlier) == 0 {
		return
	}
	noneAccepted := tally.noneAssumed() && o.accountsAssumed.Load() == 0
	counter := &o.pagesWithSkips
	if noneAccepted {
		counter = &o.pagesNoneAccepted
	}
	count := counter.Add(1)
	if !shouldLogSampled(count) {
		return
	}

	msg := "baton-aws: skipping IAM sync for member accounts that refused the configured cross-account role " +
		"or have STS disabled in this region; their IAM users, roles, groups and policies are not synced"
	if noneAccepted {
		// STS answers AccessDenied identically for a role that is absent, one that does not
		// trust the caller, and one whose name is simply wrong, so a single refusal cannot
		// be told apart from a correct one. No account in the sync accepting the role so far
		// is the strongest signal available that the cause is configuration; one acceptance
		// proves the name is right. It is not proof either way: the first page may hold a
		// single account an SCP or trust policy legitimately refuses.
		msg = "baton-aws: no member account in this sync has accepted the configured cross-account role so far; " +
			"the refused accounts' IAM users, roles, groups and policies are not synced. This may mean " +
			"iam-assume-role-name is wrong or the connector's sts:AssumeRole policy does not cover that role"
	}

	ctxzap.Extract(ctx).Warn(msg,
		zap.String("role_name", o.awsClientFactory.config.IamAssumeRoleName),
		zap.Strings("refused_account_ids", tally.refused),
		zap.Strings("region_disabled_account_ids", tally.regionDisabled),
		zap.Strings("previously_skipped_account_ids", tally.skippedEarlier),
		zap.Int("accounts_assumed_on_page", tally.assumed),
		zap.Int64("total_occurrences", count),
	)
}

func (o *accountIAMResourceType) Entitlements(ctx context.Context, resource *v2.Resource, _ resourceSdk.SyncOpAttrs) ([]*v2.Entitlement, *resourceSdk.SyncOpResults, error) {
	return nil, nil, nil
}

func (o *accountIAMResourceType) Grants(ctx context.Context, resource *v2.Resource, _ resourceSdk.SyncOpAttrs) ([]*v2.Grant, *resourceSdk.SyncOpResults, error) {
	return nil, nil, nil
}

// assumeRoleProbeOutcome reports what parseAssumeRole did for one account. It is only
// meaningful when parseAssumeRole returns a nil error; callers must check the error first.
type assumeRoleProbeOutcome int

const (
	// assumeRoleProbeNotAttempted: the calling account itself, or a suspended or closing
	// account. Neither is evidence about the role configuration.
	assumeRoleProbeNotAttempted assumeRoleProbeOutcome = iota
	assumeRoleProbeAssumed
	// assumeRoleProbeDenied: STS refused the role (AccessDenied). This is the only outcome
	// that can point at a misconfigured role name or policy.
	assumeRoleProbeDenied
	// assumeRoleProbeRegionDisabled: STS is not activated for the account in this region.
	// The account is skipped, but this says nothing about the role, so it must not count
	// toward the none-assumed signal.
	assumeRoleProbeRegionDisabled
	// assumeRoleProbeSkippedEarlier: the session store already holds a skip decision for
	// the account, stored by an earlier probe in this sync (a failed attempt of this page,
	// or the trust scan) after a definitive refusal. It counts toward the none-assumed
	// signal like a refusal, so the hint survives when another caller probed first.
	assumeRoleProbeSkippedEarlier
)

// assumeRoleProbeTally collects probe outcomes across one page of accounts.
type assumeRoleProbeTally struct {
	assumed        int
	refused        []string
	regionDisabled []string
	skippedEarlier []string
}

func (t *assumeRoleProbeTally) record(outcome assumeRoleProbeOutcome, accountID string) {
	switch outcome {
	case assumeRoleProbeAssumed:
		t.assumed++
	case assumeRoleProbeDenied:
		t.refused = append(t.refused, accountID)
	case assumeRoleProbeRegionDisabled:
		t.regionDisabled = append(t.regionDisabled, accountID)
	case assumeRoleProbeSkippedEarlier:
		t.skippedEarlier = append(t.skippedEarlier, accountID)
	case assumeRoleProbeNotAttempted:
	}
}

// noneAssumed reports whether at least one account refused the role and none on the page
// accepted it. Region-disabled, inactive and calling accounts are ignored: they say nothing
// about the role.
func (t *assumeRoleProbeTally) noneAssumed() bool {
	return len(t.refused)+len(t.skippedEarlier) > 0 && t.assumed == 0
}

// isInactiveAccountStatus reports whether an Organizations account status means the account
// cannot be assumed into. Only the explicit inactive values count: an empty or unrecognized
// status is probed like an active account, so a change in what the API returns can never
// silently skip every account.
func isInactiveAccountStatus(status types.AccountStatus) bool {
	return status == types.AccountStatusSuspended || status == types.AccountStatusPendingClosure
}

// parseAssumeRole probes whether the configured role can be assumed in a member account
// and, if so, declares the IAM child resource types to crawl there.
//
// An account is skipped (no child types, so it contributes no IAM users, roles, groups or
// policies) without a probe when it is the calling account or is suspended or closing.
// After a probe, it is skipped only when STS gives a definitive per-account refusal — see
// isSkippableAssumeRoleError. Every other failure is returned and fails the page: an
// account with no IAM children reads downstream as every principal in it having lost
// their access, so a throttle or outage must not be allowed to produce one on a green sync.
func (o *accountIAMResourceType) parseAssumeRole(
	ctx context.Context,
	ss sessions.SessionStore,
	identity *sts.GetCallerIdentityOutput,
	account types.Account,
) ([]proto.Message, assumeRoleProbeOutcome, error) {
	accountID := awsSdk.ToString(account.Id)

	if awsSdk.ToString(identity.Account) == accountID {
		return nil, assumeRoleProbeNotAttempted, nil
	}

	// Suspended and closing accounts cannot be assumed into; probing them would only add a
	// warning for an expected outcome and hide the ones that matter.
	if isInactiveAccountStatus(account.Status) {
		ctxzap.Extract(ctx).Debug("baton-aws: skipping IAM sync for inactive account in Organizations",
			zap.String("account_id", accountID),
			zap.String("account_status", string(account.Status)),
		)
		return nil, assumeRoleProbeNotAttempted, nil
	}

	// The trust scan shares this decision: it reads the stored answer, so the roles synced
	// here and the principals the scan reads come from the same accounts. A stored decision
	// is followed without probing. With a nil store the decision is made and not stored.
	decision, err := readAccountAssume(ctx, ss, accountID)
	if err != nil {
		return nil, assumeRoleProbeNotAttempted, err
	}
	if decision == "" {
		_, assumeErr := o.awsClientFactory.GetIAMClient(ctx, accountID)
		next := assumeOK
		if assumeErr != nil {
			if !isSkippableAssumeRoleError(assumeErr) {
				// Nothing is stored, so the retried page probes the account again.
				// getConfig's error already names the role ARN, which carries the account ID.
				return nil, assumeRoleProbeNotAttempted, wrapAWSError(assumeErr)
			}
			next = assumeSkip
		}
		// If another caller stored a different decision first, it holds.
		decision, err = storeAccountAssume(ctx, ss, accountID, next)
		if err != nil {
			return nil, assumeRoleProbeNotAttempted, err
		}
		if decision == assumeSkip && assumeErr != nil {
			return nil, classifyAssumeRoleSkip(ctx, account, assumeErr), nil
		}
	}
	if decision == assumeSkip {
		ctxzap.Extract(ctx).Debug("baton-aws: skipping IAM sync for account in Organizations",
			zap.String("account_id", accountID),
			zap.String("account_name", awsSdk.ToString(account.Name)),
			zap.String("reason", "an earlier probe in this sync refused the role"),
		)
		return nil, assumeRoleProbeSkippedEarlier, nil
	}

	childResourceTypes := []proto.Message{
		&v2.ChildResourceType{
			ResourceTypeId: resourceTypeIAMUser.Id,
		},
		&v2.ChildResourceType{
			ResourceTypeId: resourceTypeRole.Id,
		},
		&v2.ChildResourceType{
			ResourceTypeId: resourceTypeIAMGroup.Id,
		},
		&v2.ChildResourceType{
			ResourceTypeId: resourceTypeIAMPolicy.Id,
		},
	}
	if o.syncSecrets {
		childResourceTypes = append(childResourceTypes, &v2.ChildResourceType{
			ResourceTypeId: resourceTypeSecret.Id,
		})
	}
	// Every assumable member account is announced as an S3 parent, without
	// first checking that the role may list buckets. A denied listing then
	// fails the sync and C1 keeps its prior state; skipping the account
	// instead would make every bucket it synced before read as deleted.
	// Always announced: the syncer drops the child when s3_bucket isn't in
	// the run's effective list, which in service mode comes from C1, not
	// ConnectorOpts. Only accounts that reach this point (assumable) get it.
	childResourceTypes = append(childResourceTypes, &v2.ChildResourceType{
		ResourceTypeId: resourceTypeS3Bucket.Id,
	})
	return childResourceTypes, assumeRoleProbeAssumed, nil
}

// classifyAssumeRoleSkip maps a skippable AssumeRole refusal to its outcome and logs it at
// Debug with the account. The default-level signal is the sampled per-page summary written
// by logSkippedAccounts, so this Debug line is the only record of every skipped account.
func classifyAssumeRoleSkip(ctx context.Context, account types.Account, err error) assumeRoleProbeOutcome {
	code := awsErrorCode(err)
	ctxzap.Extract(ctx).Debug("baton-aws: skipping IAM sync for account in Organizations",
		zap.String("account_id", awsSdk.ToString(account.Id)),
		zap.String("account_name", awsSdk.ToString(account.Name)),
		zap.String("error_code", code),
		zap.Error(err),
	)
	if code == errCodeRegionDisabled {
		return assumeRoleProbeRegionDisabled
	}
	return assumeRoleProbeDenied
}

// shouldLogSampled reports whether the count-th occurrence of a recurring warning should be
// logged: the 1st, 10th and 100th, then every 1000th.
func shouldLogSampled(count int64) bool {
	return count == 1 || count == 10 || count == 100 || count%1000 == 0
}

func accountIAMBuilder(
	orgClient *awsOrgs.Client,
	awsClientFactory *AWSClientFactory,
	aws *AWS,
	syncSecrets bool,
) *accountIAMResourceType {
	return &accountIAMResourceType{
		resourceType:     resourceTypeAccountIam,
		orgClient:        orgClient,
		awsClientFactory: awsClientFactory,
		aws:              aws,
		syncSecrets:      syncSecrets,
	}
}
