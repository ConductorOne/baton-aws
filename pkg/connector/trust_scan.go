package connector

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	awsOrgs "github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// accountParents says which account resource the sync emits, so the scan can
// set the parent of an ARN-form identity provider or an account principal.
// resourceType is nil when the sync emits no account resources (single-account
// mode). ids holds the accounts that have an account resource and whose roles
// the scan read. read holds the accounts whose roles the scan read, with or
// without an account resource. name gives the known name of an account, or an
// empty string. Both read and name can be nil.
type accountParents struct {
	resourceType *v2.ResourceType
	ids          map[string]bool
	read         map[string]bool
	name         func(accountID string) string
}

// scanResult holds the distinct principals that the trust policies name.
type scanResult struct {
	services          []serviceRef
	providers         []scannedProvider
	accountPrincipals []scannedAccountPrincipal
}

// scannedAccountPrincipal is an account root principal with the data that the
// resource needs. parentType is nil when the principal has no parent: the
// account is not read by the sync, or the sync emits no account resources.
// synced says whether the scan reads the roles of the account.
type scannedAccountPrincipal struct {
	accountPrincipalRef
	parentType *v2.ResourceType
	name       string
	synced     bool
}

// scannedProvider is an identity provider with the account that is its parent.
// parentAccountID is empty when the provider has no parent.
type scannedProvider struct {
	providerRef
	parentType      *v2.ResourceType
	parentAccountID string
}

// trustAccumulator collects the distinct services and providers from trust
// policy documents, one document at a time, so the scan does not keep every
// document in memory.
type trustAccumulator struct {
	services          map[string]serviceRef
	providers         map[string]providerRef
	accountPrincipals map[string]accountPrincipalRef
}

func newTrustAccumulator() *trustAccumulator {
	return &trustAccumulator{
		services:          map[string]serviceRef{},
		providers:         map[string]providerRef{},
		accountPrincipals: map[string]accountPrincipalRef{},
	}
}

// add reads one trust policy document of a role. rolePartition is the partition
// of the role ARN, which a bare account ID takes. The root form and the bare
// form of one account must give one account principal, in the partition of the
// role. The grants use the same value, so the IDs match. A service name and a bare
// provider name are lower case, so the display name does not depend on the page
// order.
func (a *trustAccumulator) add(doc, rolePartition string) error {
	tp, err := extractTrustPrincipalsByKind(doc)
	if err != nil {
		return err
	}
	services, providers, _ := classifyServiceAndProviders(tp)
	for _, s := range services {
		if _, ok := a.services[s.id]; !ok {
			a.services[s.id] = s
		}
	}
	for _, p := range providers {
		if _, ok := a.providers[p.id]; !ok {
			a.providers[p.id] = p
		}
	}
	// Only principals that can use sts:AssumeRole count, so the action pairing
	// of assumeRoleAWS applies.
	for _, v := range tp.assumeRoleAWS {
		if ref, ok := accountPrincipalID(v, rolePartition); ok {
			if _, seen := a.accountPrincipals[ref.id]; !seen {
				a.accountPrincipals[ref.id] = ref
			}
		}
	}
	return nil
}

// result sets the parents and sorts the output by ID.
func (a *trustAccumulator) result(parents accountParents) scanResult {
	var rv scanResult
	for _, s := range a.services {
		rv.services = append(rv.services, s)
	}
	sort.Slice(rv.services, func(i, j int) bool { return rv.services[i].id < rv.services[j].id })
	for _, p := range a.providers {
		sp := scannedProvider{providerRef: p}
		if parents.resourceType != nil && p.accountID != "" && parents.ids[p.accountID] {
			sp.parentType = parents.resourceType
			sp.parentAccountID = p.accountID
		}
		rv.providers = append(rv.providers, sp)
	}
	sort.Slice(rv.providers, func(i, j int) bool { return rv.providers[i].id < rv.providers[j].id })
	for _, ref := range a.accountPrincipals {
		sp := scannedAccountPrincipal{
			accountPrincipalRef: ref,
			synced:              parents.read[ref.accountID],
		}
		if parents.resourceType != nil && parents.ids[ref.accountID] {
			sp.parentType = parents.resourceType
		}
		if parents.name != nil {
			sp.name = parents.name(ref.accountID)
		}
		rv.accountPrincipals = append(rv.accountPrincipals, sp)
	}
	sort.Slice(rv.accountPrincipals, func(i, j int) bool { return rv.accountPrincipals[i].id < rv.accountPrincipals[j].id })
	return rv
}

// trustScanSource reads the trust policies of the accounts that the role List
// reads, one account page at a time. The account set is the same as the one of
// the role List:
//   - the account of the caller, read with the connector's own IAM client
//     (the role List with no parent, role.go List);
//   - when cross-account IAM is on (shouldSyncCrossAccountIAM), every account of
//     ListAccounts that the connector can assume into (the account_iam children,
//     account_iam.go parseAssumeRole), read with GetIAMClient (the role List with
//     an account_iam parent, role.go List).
//
// An account that the connector cannot assume into is skipped, as the account_iam
// and role types skip it (account_iam.go parseAssumeRole), so the scan reads the
// same accounts as they do. The skip rule is in assumeSkipsAccount: the account is
// skipped only when AWS answers with a permanent error code. A network error, a
// throttle code, or an HTTP 5xx fails the page, so the SDK retries it.
// A ListRoles failure fails the page, as it fails the role List. A trust policy
// that cannot be parsed fails the page too, so the sync fails and C1 keeps the
// previous data.
type trustScanSource struct {
	crossAccount bool
	orgsEnabled  bool
	// needOwnAccount makes the plan read the caller account even when the sync
	// has no Organizations mode. Account principals need it to tell the own
	// account from an external one.
	needOwnAccount bool

	ownIAM        iam.ListRolesAPIClient
	orgs          awsOrgs.ListAccountsAPIClient
	callerAccount func(ctx context.Context) (string, error)
	iamForAccount func(ctx context.Context, accountID string) (iam.ListRolesAPIClient, error)

	// readers is the number of resource types that read each page. The cache drops
	// a page when all of them have read it. Zero means the three types
	// service_principal, identity_provider and account_principal.
	// If a sync selects only some of the types, a page is never read by all of
	// them. Its cached page then stays until the next sync ID. maxPages bounds the
	// memory of such pages.
	readers int

	// maxPages is the largest number of pages the cache holds. Zero means
	// maxCachedScanPages. A page scanned while the cache is full is not stored.
	// A later reader of its token scans it again, so only the AWS call count grows.
	maxPages int

	mu     sync.Mutex
	syncID string
	plan   *trustScanPlan

	// pages caches the result of each page of the current sync, by page token, so
	// the types share one pass of ListRoles. Only the current sync ID is kept.
	pagesSyncID string
	pages       map[string]*cachedScanPage
}

// maxCachedScanPages is the default limit of cached pages. A page holds only the
// parsed names of one ListRoles page (at most 100 roles), so 1024 pages is a few
// MB. That covers a large organization when one type reads all its pages before
// the other type starts.
const maxCachedScanPages = 1024

// cachedScanPage is the result of one page and the readers that have taken it.
type cachedScanPage struct {
	result scanResult
	next   string
	seen   map[string]bool
}

func newTrustScanSource(c *AWS) *trustScanSource {
	return &trustScanSource{
		crossAccount:   c.shouldSyncCrossAccountIAM(),
		orgsEnabled:    c.orgsEnabled,
		needOwnAccount: c.trustGrantScope.accountPrincipals,
		readers:        3,
		ownIAM:         c.iamClient,
		orgs:           c.orgClient,
		callerAccount: func(ctx context.Context) (string, error) {
			stsClient, err := c.getSTSClient(ctx)
			if err != nil {
				return "", fmt.Errorf("baton-aws: getSTSClient failed: %w", err)
			}
			identity, err := stsClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
			if err != nil {
				return "", wrapAWSError(fmt.Errorf("baton-aws: sts.GetCallerIdentity failed: %w", err))
			}
			return awsSdk.ToString(identity.Account), nil
		},
		iamForAccount: func(ctx context.Context, accountID string) (iam.ListRolesAPIClient, error) {
			return c.awsClientFactory.GetIAMClient(ctx, accountID)
		},
	}
}

// trustScanPlan is the account list of one sync. It holds account IDs only, no
// trust policy. others is sorted, so a page token that names an account stays
// valid if a resumed sync builds the plan again.
type trustScanPlan struct {
	ownID        string
	others       []string
	parentType   *v2.ResourceType
	assumeFailed map[string]bool
	// names holds the account names that the plan read from ListAccounts. It is
	// empty when the sync does not list accounts.
	names map[string]string
}

// planFor builds the account list once for each sync. The lock is not held while
// the plan is built (STS and ListAccounts calls). Two callers can build it twice
// at the same time. The first plan stored is the one both use.
func (s *trustScanSource) planFor(ctx context.Context, ss sessions.SessionStore, syncID string) (*trustScanPlan, error) {
	s.mu.Lock()
	if s.plan != nil && s.syncID == syncID {
		plan := s.plan
		s.mu.Unlock()
		return plan, nil
	}
	s.mu.Unlock()

	plan, err := s.buildPlan(ctx, ss)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.plan != nil && s.syncID == syncID {
		return s.plan, nil
	}
	s.syncID = syncID
	s.plan = plan
	return plan, nil
}

func (s *trustScanSource) buildPlan(ctx context.Context, ss sessions.SessionStore) (*trustScanPlan, error) {
	plan := &trustScanPlan{assumeFailed: map[string]bool{}, names: map[string]string{}}
	if s.crossAccount || s.orgsEnabled || s.needOwnAccount {
		ownID, err := s.callerAccount(ctx)
		if err != nil {
			return nil, err
		}
		plan.ownID = ownID
	}
	switch {
	case s.crossAccount:
		plan.parentType = resourceTypeAccountIam
		seen := map[string]bool{plan.ownID: true}
		err := s.listAccountNames(ctx, plan, func(id string) {
			if seen[id] {
				return
			}
			seen[id] = true
			plan.others = append(plan.others, id)
		})
		if err != nil {
			return nil, err
		}
		sort.Strings(plan.others)
		rememberOrgAccountNames(ctx, ss, plan.names)
	case s.orgsEnabled:
		// Organizations and Identity Center without cross-account IAM: only the
		// account of the caller has roles, and it has an account resource.
		plan.parentType = resourceTypeAccount
		if s.needOwnAccount {
			// Account principals need the same name on every page. The account
			// type already lists accounts in this mode (organizations:ListAccounts),
			// so this adds no permission. Without it the name would depend on the
			// order in which other syncers fill the session cache.
			if err := s.listAccountNames(ctx, plan, nil); err != nil {
				return nil, err
			}
			rememberOrgAccountNames(ctx, ss, plan.names)
		}
	}
	return plan, nil
}

// listAccountNames reads ListAccounts into plan.names. It calls onAccount, when
// not nil, with the ID of each account.
func (s *trustScanSource) listAccountNames(ctx context.Context, plan *trustScanPlan, onAccount func(id string)) error {
	paginator := awsOrgs.NewListAccountsPaginator(s.orgs, &awsOrgs.ListAccountsInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return wrapAWSError(fmt.Errorf("baton-aws: listAccounts failed for trust scan: %w", err))
		}
		for _, account := range page.Accounts {
			id := awsSdk.ToString(account.Id)
			if name := awsSdk.ToString(account.Name); id != "" && name != "" {
				plan.names[id] = name
			}
			if id != "" && onAccount != nil {
				onAccount(id)
			}
		}
	}
	return nil
}

// next returns the account after current: the first other account when current
// is the caller account, else the first other account after current in ID order.
func (p *trustScanPlan) next(current string) (string, bool) {
	if current == p.ownID {
		if len(p.others) == 0 {
			return "", false
		}
		return p.others[0], true
	}
	i := sort.SearchStrings(p.others, current)
	if i < len(p.others) && p.others[i] == current {
		i++
	}
	if i >= len(p.others) {
		return "", false
	}
	return p.others[i], true
}

// assumeSkipsAccount reports whether an error of the assume role call means that
// the account is skipped. The account is skipped only when AWS answered with a
// permanent error code: an smithy.APIError is in the chain (AccessDenied,
// RegionDisabledException, InvalidClientTokenId, or an unknown 4xx code) and
// wrapAWSError does not map it to Unavailable or DeadlineExceeded. Those two codes
// are the only ones that baton-sdk retries (pkg/retry/retry.go), so they are the
// temporary errors (throttle codes, HTTP 5xx).
//
// A network error is not a skip. It has no AWS error code (DNS failure, connection
// reset, TLS error, i/o timeout, or "exceeded maximum number of attempts" that wraps
// one), so the account may well be reachable. The page fails and the SDK retries it,
// so a short outage cannot drop the accounts and providers that only that account
// names. A canceled or expired context is not a skip either.
func assumeSkipsAccount(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	code := status.Code(wrapAWSError(err))
	if code == codes.Unavailable || code == codes.DeadlineExceeded {
		return false
	}
	var apiErr smithy.APIError
	return errors.As(err, &apiErr)
}

// client returns the IAM client of an account. It returns a nil client and no error
// when AWS answers the assume role call with a permanent error code (see
// assumeSkipsAccount): the account is skipped for the whole sync, as account_iam and
// the role List skip it. Any other error fails the page. A network error, which has
// no AWS error code, is returned as Unavailable, so the SDK retries the page. A
// canceled context is returned as it is.
//
// The answer for an account is the same for the whole sync, so the parent of a
// provider does not depend on the page order. A working client comes from the cache
// of the client factory. A skip comes from the assumeFailed memo of the plan.
func (s *trustScanSource) client(ctx context.Context, plan *trustScanPlan, accountID string) (iam.ListRolesAPIClient, error) {
	if accountID == plan.ownID {
		return s.ownIAM, nil
	}
	s.mu.Lock()
	skipped := plan.assumeFailed[accountID]
	s.mu.Unlock()
	if skipped {
		return nil, nil
	}
	// The lock is not held during the assume role call. Two callers can assume the
	// same account at the same time. The client factory caches the working client.
	client, err := s.iamForAccount(ctx, accountID)
	if err != nil {
		if assumeSkipsAccount(ctx, err) {
			ctxzap.Extract(ctx).Debug("baton-aws: skipping account in trust scan",
				zap.String("accountId", accountID), zap.Error(err))
			s.mu.Lock()
			plan.assumeFailed[accountID] = true
			s.mu.Unlock()
			return nil, nil
		}
		wrapped := wrapAWSError(fmt.Errorf("baton-aws: failed to get IAM client of account %s for trust scan: %w", accountID, err))
		// A transport error has no AWS error code, so wrapAWSError leaves it as
		// Unknown. Report it as Unavailable so the SDK retries the page.
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) &&
			status.Code(wrapped) == codes.Unknown {
			return nil, status.Error(codes.Unavailable, wrapped.Error())
		}
		return nil, wrapped
	}
	return client, nil
}

// scanned says whether the scan reads the account and the sync emits an account
// resource for it. Only then does a provider of that account get the parent.
func (s *trustScanSource) scanned(ctx context.Context, plan *trustScanPlan, accountID string) (bool, error) {
	if plan.parentType == nil {
		return false, nil
	}
	return s.read(ctx, plan, accountID)
}

// read says whether the scan reads the roles of the account: the caller account,
// or another account that the sync lists and can assume into. An account that client
// skips is not read. A temporary assume error is returned, so the page fails.
func (s *trustScanSource) read(ctx context.Context, plan *trustScanPlan, accountID string) (bool, error) {
	if accountID == "" {
		return false, nil
	}
	if accountID == plan.ownID {
		return true, nil
	}
	i := sort.SearchStrings(plan.others, accountID)
	if i >= len(plan.others) || plan.others[i] != accountID {
		return false, nil
	}
	client, err := s.client(ctx, plan, accountID)
	if err != nil {
		return false, err
	}
	return client != nil, nil
}

// page returns one page of the scan for a reader (a resource type). The types
// read the same token sequence, so the first reader scans a page and the others
// take the cached result: ListRoles runs once for each page of a sync. A page
// that fails is not cached. The cache keeps only the current sync ID, and drops a
// page when every reader has taken it.
func (s *trustScanSource) page(ctx context.Context, ss sessions.SessionStore, syncID, reader, pageToken string) (scanResult, string, error) {
	s.mu.Lock()
	if s.pagesSyncID != syncID || s.pages == nil {
		s.pagesSyncID = syncID
		s.pages = map[string]*cachedScanPage{}
	}
	if c, ok := s.pages[pageToken]; ok {
		result, next := c.result, c.next
		s.take(pageToken, c, reader)
		s.mu.Unlock()
		return result, next, nil
	}
	s.mu.Unlock()

	result, next, err := s.scanPage(ctx, ss, syncID, pageToken)
	if err != nil {
		return scanResult{}, "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pagesSyncID != syncID {
		// A newer sync started while this page was read. Do not cache it.
		return result, next, nil
	}
	c, ok := s.pages[pageToken]
	if !ok {
		limit := s.maxPages
		if limit == 0 {
			limit = maxCachedScanPages
		}
		if len(s.pages) >= limit {
			// The cache is full. Return the result and let a later reader scan it again.
			return result, next, nil
		}
		c = &cachedScanPage{result: result, next: next, seen: map[string]bool{}}
		s.pages[pageToken] = c
	}
	s.take(pageToken, c, reader)
	return c.result, c.next, nil
}

// take marks the page as read by reader, and drops it when all readers have read
// it. The caller holds s.mu.
func (s *trustScanSource) take(pageToken string, c *cachedScanPage, reader string) {
	c.seen[reader] = true
	readers := s.readers
	if readers == 0 {
		readers = 3
	}
	if len(c.seen) >= readers {
		delete(s.pages, pageToken)
	}
}

// scanPage scans one account, or one ListRoles page of it. pageToken is empty for
// the first page. The next token names the account and role marker to read
// next, and is empty after the last page.
func (s *trustScanSource) scanPage(ctx context.Context, ss sessions.SessionStore, syncID, pageToken string) (scanResult, string, error) {
	plan, err := s.planFor(ctx, ss, syncID)
	if err != nil {
		return scanResult{}, "", err
	}

	bag := &pagination.Bag{}
	if err := bag.Unmarshal(pageToken); err != nil {
		return scanResult{}, "", fmt.Errorf("baton-aws: invalid trust scan page token: %w", err)
	}
	account, marker := plan.ownID, ""
	if cur := bag.Current(); cur != nil {
		account, marker = cur.ResourceID, cur.Token
	}

	nextAccount := func() (string, error) {
		id, ok := plan.next(account)
		if !ok {
			return "", nil
		}
		return marshalScanState(id, "")
	}

	// A token can name an account that is not in the plan: the account left the
	// organization between pages, or the plan was built again after a resume. The
	// scan then moves to the next account in ID order.
	known := account == plan.ownID
	if !known {
		i := sort.SearchStrings(plan.others, account)
		known = i < len(plan.others) && plan.others[i] == account
	}
	var client iam.ListRolesAPIClient
	if known {
		client, err = s.client(ctx, plan, account)
		if err != nil {
			return scanResult{}, "", err
		}
	} else {
		ctxzap.Extract(ctx).Debug("baton-aws: trust scan token names an account that is not in the plan, moving to the next account",
			zap.String("accountId", account))
	}
	if client == nil {
		token, err := nextAccount()
		return scanResult{}, token, err
	}

	input := &iam.ListRolesInput{}
	if marker != "" {
		input.Marker = awsSdk.String(marker)
	}
	resp, err := client.ListRoles(ctx, input)
	if err != nil {
		return scanResult{}, "", wrapAWSError(fmt.Errorf("baton-aws: iam.ListRoles failed for trust scan: %w", err))
	}

	acc := newTrustAccumulator()
	for _, role := range resp.Roles {
		if role.AssumeRolePolicyDocument == nil {
			continue
		}
		if err := acc.add(awsSdk.ToString(role.AssumeRolePolicyDocument), partitionOfARN(awsSdk.ToString(role.Arn))); err != nil {
			return scanResult{}, "", fmt.Errorf("baton-aws: failed to parse trust policy of role %s in account %s: %w",
				awsSdk.ToString(role.Arn), account, err)
		}
	}

	parents := accountParents{
		resourceType: plan.parentType,
		ids:          map[string]bool{},
		read:         map[string]bool{},
		name: func(accountID string) string {
			if name := plan.names[accountID]; name != "" {
				return name
			}
			name, _ := getCachedAccountName(ctx, ss, accountID)
			return name
		},
	}
	for _, p := range acc.providers {
		if p.accountID == "" {
			continue
		}
		ok, err := s.scanned(ctx, plan, p.accountID)
		if err != nil {
			return scanResult{}, "", err
		}
		if ok {
			parents.ids[p.accountID] = true
		}
	}
	for _, p := range acc.accountPrincipals {
		read, err := s.read(ctx, plan, p.accountID)
		if err != nil {
			return scanResult{}, "", err
		}
		if read {
			parents.read[p.accountID] = true
		}
		ok, err := s.scanned(ctx, plan, p.accountID)
		if err != nil {
			return scanResult{}, "", err
		}
		if ok {
			parents.ids[p.accountID] = true
		}
	}
	result := acc.result(parents)

	if resp.IsTruncated && resp.Marker != nil {
		token, err := marshalScanState(account, awsSdk.ToString(resp.Marker))
		return result, token, err
	}
	token, err := nextAccount()
	return result, token, err
}

func marshalScanState(account, marker string) (string, error) {
	bag := &pagination.Bag{}
	bag.Push(pagination.PageState{ResourceTypeID: "trust_scan_account", ResourceID: account, Token: marker})
	token, err := bag.Marshal()
	if err != nil {
		return "", fmt.Errorf("baton-aws: failed to marshal trust scan page token: %w", err)
	}
	return token, nil
}
