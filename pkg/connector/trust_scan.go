package connector

import (
	"context"
	"errors"
	"fmt"
	"sort"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	awsOrgs "github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	"github.com/conductorone/baton-sdk/pkg/session"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// accountParents says which account resource the sync emits, so the scan can
// set the parent of an ARN-form identity provider or an account principal.
// resourceType is nil when the sync emits no account resources. ids holds the
// accounts that have an account resource and whose roles the scan read. read
// holds the accounts whose roles the scan read. name gives the known name of an
// account, or an empty string. Both read and name can be nil.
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
// resource needs. parentType is nil when the account has no account resource.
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
// of the role ARN, which a bare account ID takes, so the root form and the bare
// form of one account give one principal. A service name and a bare provider name
// are lower case, so the display name does not depend on the page order.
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
	// Only principals that can use sts:AssumeRole count.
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
// reads, one account page at a time: the caller account, and, when cross-account
// IAM is on, every account of ListAccounts that the connector can assume into.
//
// The plan, the skip decisions and the page results live in the session store,
// so any process that serves a page of the sync sees the same state. The store
// is cleared at the end of the sync. A ListRoles failure fails the page. A trust
// policy that cannot be parsed also fails the page, so the sync fails and C1
// keeps the previous data.
type trustScanSource struct {
	crossAccount bool
	orgsEnabled  bool
	// needOwnAccount makes the plan read the caller account even without
	// Organizations, so account principals can tell the own account from another.
	needOwnAccount bool

	ownIAM        iam.ListRolesAPIClient
	orgs          awsOrgs.ListAccountsAPIClient
	callerAccount func(ctx context.Context) (string, error)
	iamForAccount func(ctx context.Context, accountID string) (iam.ListRolesAPIClient, error)
}

const (
	trustScanPlanKey       = "trust_scan:plan"
	trustScanSkipKeyPrefix = "trust_scan:skip:"
	trustScanPageKeyPrefix = "trust_scan:page:"
)

func newTrustScanSource(c *AWS) *trustScanSource {
	return &trustScanSource{
		crossAccount:   c.shouldSyncCrossAccountIAM(),
		orgsEnabled:    c.orgsEnabled,
		needOwnAccount: c.trustGrantScope.accountPrincipals,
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

// trustScanPlan is the account list of one sync, stored as JSON. It holds account
// IDs only. Others is sorted, so a page token that names an account stays valid
// if the plan is built again. ParentType is the ID of the account resource type,
// or empty when the sync emits no account resources.
type trustScanPlan struct {
	OwnID      string   `json:"own_id"`
	Others     []string `json:"others,omitempty"`
	ParentType string   `json:"parent_type,omitempty"`
	// Names holds the account names that ListAccounts returned.
	Names map[string]string `json:"names,omitempty"`
}

func (p *trustScanPlan) parentResourceType() *v2.ResourceType {
	rt, _ := parentTypeByID(p.ParentType)
	return rt
}

// parentTypeByID maps a stored parent type ID to the account resource type. An
// empty ID means no parent.
func parentTypeByID(id string) (*v2.ResourceType, error) {
	switch id {
	case "":
		return nil, nil
	case resourceTypeAccountIam.Id:
		return resourceTypeAccountIam, nil
	case resourceTypeAccount.Id:
		return resourceTypeAccount, nil
	default:
		return nil, fmt.Errorf("baton-aws: stored trust scan data has unknown parent type %q", id)
	}
}

// planFor returns the plan of the sync. It builds the plan once and stores it.
func (s *trustScanSource) planFor(ctx context.Context, ss sessions.SessionStore) (*trustScanPlan, error) {
	if ss == nil {
		return nil, errTrustScanNoStore
	}
	plan, err := getOrSetCache(ctx, ss, trustScanPlanKey, func() (trustScanPlan, error) {
		p, err := s.buildPlan(ctx, ss)
		if err != nil {
			return trustScanPlan{}, err
		}
		return *p, nil
	})
	if err != nil {
		return nil, err
	}
	return &plan, nil
}

func (s *trustScanSource) buildPlan(ctx context.Context, ss sessions.SessionStore) (*trustScanPlan, error) {
	plan := &trustScanPlan{Names: map[string]string{}}
	if s.crossAccount || s.orgsEnabled || s.needOwnAccount {
		ownID, err := s.callerAccount(ctx)
		if err != nil {
			return nil, err
		}
		plan.OwnID = ownID
	}
	switch {
	case s.crossAccount:
		plan.ParentType = resourceTypeAccountIam.Id
		seen := map[string]bool{plan.OwnID: true}
		err := s.listAccountNames(ctx, plan, func(id string) {
			if !seen[id] {
				seen[id] = true
				plan.Others = append(plan.Others, id)
			}
		})
		if err != nil {
			return nil, err
		}
		sort.Strings(plan.Others)
	case s.orgsEnabled:
		// Organizations without cross-account IAM: only the caller account has
		// roles, and it has an account resource.
		plan.ParentType = resourceTypeAccount.Id
		if s.needOwnAccount {
			// The name of an account principal must not depend on the order in
			// which other syncers fill the session store.
			if err := s.listAccountNames(ctx, plan, nil); err != nil {
				return nil, err
			}
		}
	}
	if len(plan.Names) > 0 {
		rememberOrgAccountNames(ctx, ss, plan.Names)
	}
	return plan, nil
}

// listAccountNames reads ListAccounts into plan.Names. It calls onAccount, when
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
				plan.Names[id] = name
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
	if current == p.OwnID {
		if len(p.Others) == 0 {
			return "", false
		}
		return p.Others[0], true
	}
	i := sort.SearchStrings(p.Others, current)
	if i < len(p.Others) && p.Others[i] == current {
		i++
	}
	if i >= len(p.Others) {
		return "", false
	}
	return p.Others[i], true
}

// assumeSkipsAccount reports whether an assume role error means the account is
// skipped. Only a permanent AWS error code skips it. A network error, a throttle
// code, an HTTP 5xx and a canceled context do not, so the page fails and is retried.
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

// client returns the IAM client of an account, or nil when the account is skipped
// (see assumeSkipsAccount). A skip is stored for the sync, so every page and every
// process gives the same answer. A temporary error is not stored. A network error
// is returned as Unavailable, so the SDK retries the page.
func (s *trustScanSource) client(ctx context.Context, ss sessions.SessionStore, plan *trustScanPlan, accountID string) (iam.ListRolesAPIClient, error) {
	if accountID == plan.OwnID {
		return s.ownIAM, nil
	}
	skipped, err := trustScanIsSkipped(ctx, ss, accountID)
	if err != nil {
		return nil, err
	}
	if skipped {
		return nil, nil
	}
	return s.loadClient(ctx, ss, accountID)
}

// loadClient assumes into an account that has no stored skip decision. It
// returns a nil client when the account is skipped, and stores the skip.
func (s *trustScanSource) loadClient(ctx context.Context, ss sessions.SessionStore, accountID string) (iam.ListRolesAPIClient, error) {
	client, err := s.iamForAccount(ctx, accountID)
	if err != nil {
		if assumeSkipsAccount(ctx, err) {
			ctxzap.Extract(ctx).Debug("baton-aws: skipping account in trust scan",
				zap.String("accountId", accountID), zap.Error(err))
			if err := trustScanSetSkipped(ctx, ss, accountID); err != nil {
				return nil, err
			}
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

// errTrustScanNoStore is returned when the trust scan has no session store. The
// plan, the skip decisions and the page results live in the store, so the scan
// cannot run without it.
var errTrustScanNoStore = errors.New("baton-aws: trust scan requires a session store")

func trustScanIsSkipped(ctx context.Context, ss sessions.SessionStore, accountID string) (bool, error) {
	if ss == nil {
		return false, errTrustScanNoStore
	}
	skipped, found, err := session.GetJSON[bool](ctx, ss, trustScanSkipKeyPrefix+accountID)
	if err != nil {
		return false, fmt.Errorf("baton-aws: reading the trust scan skip of account %s failed: %w", accountID, err)
	}
	return found && skipped, nil
}

// trustScanSkipped reads the stored skip decisions of the accounts with one
// store read. The result holds the accounts that are skipped.
func trustScanSkipped(ctx context.Context, ss sessions.SessionStore, accountIDs []string) (map[string]bool, error) {
	if ss == nil {
		return nil, errTrustScanNoStore
	}
	rv := map[string]bool{}
	if len(accountIDs) == 0 {
		return rv, nil
	}
	keys := make([]string, 0, len(accountIDs))
	for _, id := range accountIDs {
		keys = append(keys, trustScanSkipKeyPrefix+id)
	}
	stored, err := session.GetManyJSON[bool](ctx, ss, keys)
	if err != nil {
		return nil, fmt.Errorf("baton-aws: reading the trust scan skips failed: %w", err)
	}
	for _, id := range accountIDs {
		if stored[trustScanSkipKeyPrefix+id] {
			rv[id] = true
		}
	}
	return rv, nil
}

func trustScanSetSkipped(ctx context.Context, ss sessions.SessionStore, accountID string) error {
	if ss == nil {
		return errTrustScanNoStore
	}
	if err := session.SetJSON(ctx, ss, trustScanSkipKeyPrefix+accountID, true); err != nil {
		return fmt.Errorf("baton-aws: storing the trust scan skip of account %s failed: %w", accountID, err)
	}
	return nil
}

// read says whether the scan reads the roles of the account: the caller account,
// or another account of the plan that the connector can assume into. A temporary
// assume error is returned, so the page fails. skipped holds the stored skip
// decisions that scanPage read for the page.
func (s *trustScanSource) read(ctx context.Context, ss sessions.SessionStore, plan *trustScanPlan, accountID string, skipped map[string]bool) (bool, error) {
	if accountID == "" {
		return false, nil
	}
	if accountID == plan.OwnID {
		return true, nil
	}
	i := sort.SearchStrings(plan.Others, accountID)
	if i >= len(plan.Others) || plan.Others[i] != accountID {
		return false, nil
	}
	if skipped[accountID] {
		return false, nil
	}
	client, err := s.loadClient(ctx, ss, accountID)
	if err != nil {
		return false, err
	}
	return client != nil, nil
}

// page returns one page of the scan. The types read the same token sequence, so
// the result is stored under the page token: the first reader scans, the others
// read it. A failed page is not stored. A store error fails the page.
func (s *trustScanSource) page(ctx context.Context, ss sessions.SessionStore, pageToken string) (scanResult, string, error) {
	if ss == nil {
		return scanResult{}, "", errTrustScanNoStore
	}
	stored, err := getOrSetCache(ctx, ss, trustScanPageKeyPrefix+pageToken, func() (storedScanPage, error) {
		result, next, err := s.scanPage(ctx, ss, pageToken)
		if err != nil {
			return storedScanPage{}, err
		}
		return newStoredScanPage(result, next), nil
	})
	if err != nil {
		return scanResult{}, "", err
	}
	result, err := stored.result()
	if err != nil {
		return scanResult{}, "", err
	}
	return result, stored.Next, nil
}

// storedScanPage is a page result as stored in the session store.
type storedScanPage struct {
	Services  []storedService  `json:"services,omitempty"`
	Providers []storedProvider `json:"providers,omitempty"`
	Accounts  []storedAccount  `json:"accounts,omitempty"`
	Next      string           `json:"next,omitempty"`
}

type storedAccount struct {
	ID         string `json:"id"`
	AccountID  string `json:"account_id"`
	Partition  string `json:"partition"`
	ParentType string `json:"parent_type,omitempty"`
	Name       string `json:"name,omitempty"`
	Synced     bool   `json:"synced,omitempty"`
}

type storedService struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type storedProvider struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	ARN             string `json:"arn,omitempty"`
	Name            string `json:"name"`
	AccountID       string `json:"account_id,omitempty"`
	ParentType      string `json:"parent_type,omitempty"`
	ParentAccountID string `json:"parent_account_id,omitempty"`
}

func newStoredScanPage(r scanResult, next string) storedScanPage {
	out := storedScanPage{Next: next}
	for _, s := range r.services {
		out.Services = append(out.Services, storedService{ID: s.id, Name: s.name})
	}
	for _, p := range r.providers {
		sp := storedProvider{
			ID: p.id, Kind: p.kind, ARN: p.arn, Name: p.name, AccountID: p.accountID,
			ParentAccountID: p.parentAccountID,
		}
		if p.parentType != nil {
			sp.ParentType = p.parentType.GetId()
		}
		out.Providers = append(out.Providers, sp)
	}
	for _, a := range r.accountPrincipals {
		sa := storedAccount{ID: a.id, AccountID: a.accountID, Partition: a.partition, Name: a.name, Synced: a.synced}
		if a.parentType != nil {
			sa.ParentType = a.parentType.GetId()
		}
		out.Accounts = append(out.Accounts, sa)
	}
	return out
}

func (p storedScanPage) result() (scanResult, error) {
	var rv scanResult
	for _, sa := range p.Accounts {
		rt, err := parentTypeByID(sa.ParentType)
		if err != nil {
			return scanResult{}, err
		}
		rv.accountPrincipals = append(rv.accountPrincipals, scannedAccountPrincipal{
			accountPrincipalRef: accountPrincipalRef{id: sa.ID, accountID: sa.AccountID, partition: sa.Partition},
			parentType:          rt,
			name:                sa.Name,
			synced:              sa.Synced,
		})
	}
	for _, s := range p.Services {
		rv.services = append(rv.services, serviceRef{id: s.ID, name: s.Name})
	}
	for _, sp := range p.Providers {
		rt, err := parentTypeByID(sp.ParentType)
		if err != nil {
			return scanResult{}, err
		}
		rv.providers = append(rv.providers, scannedProvider{
			providerRef:     providerRef{id: sp.ID, kind: sp.Kind, arn: sp.ARN, name: sp.Name, accountID: sp.AccountID},
			parentType:      rt,
			parentAccountID: sp.ParentAccountID,
		})
	}
	return rv, nil
}

// scanPage scans one account, or one ListRoles page of it. pageToken is empty for
// the first page. The next token names the account and role marker to read
// next, and is empty after the last page.
func (s *trustScanSource) scanPage(ctx context.Context, ss sessions.SessionStore, pageToken string) (scanResult, string, error) {
	plan, err := s.planFor(ctx, ss)
	if err != nil {
		return scanResult{}, "", err
	}

	bag := &pagination.Bag{}
	if err := bag.Unmarshal(pageToken); err != nil {
		return scanResult{}, "", fmt.Errorf("baton-aws: invalid trust scan page token: %w", err)
	}
	account, marker := plan.OwnID, ""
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
	known := account == plan.OwnID
	if !known {
		i := sort.SearchStrings(plan.Others, account)
		known = i < len(plan.Others) && plan.Others[i] == account
	}
	var client iam.ListRolesAPIClient
	if known {
		client, err = s.client(ctx, ss, plan, account)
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

	// A trust policy that cannot be parsed fails the page, so the sync fails and
	// C1 keeps the previous data.
	acc := newTrustAccumulator()
	for _, role := range resp.Roles {
		if role.AssumeRolePolicyDocument == nil {
			ctxzap.Extract(ctx).Debug("baton-aws: role has no trust policy, skipping in trust scan",
				zap.String("role_arn", awsSdk.ToString(role.Arn)))
			continue
		}
		if err := acc.add(awsSdk.ToString(role.AssumeRolePolicyDocument), partitionOfARN(awsSdk.ToString(role.Arn))); err != nil {
			return scanResult{}, "", fmt.Errorf("baton-aws: failed to parse trust policy of role %s in account %s: %w", awsSdk.ToString(role.Arn), account, err)
		}
	}

	// Read the stored skip decisions of the accounts that the page needs with one
	// store read: the provider and principal accounts of the plan other than the
	// caller account.
	var checkIDs []string
	queued := map[string]bool{}
	queue := func(id string) {
		if id == "" || id == plan.OwnID || queued[id] {
			return
		}
		queued[id] = true
		checkIDs = append(checkIDs, id)
	}
	for _, p := range acc.providers {
		queue(p.accountID)
	}
	for _, p := range acc.accountPrincipals {
		queue(p.accountID)
	}
	skipped, err := trustScanSkipped(ctx, ss, checkIDs)
	if err != nil {
		return scanResult{}, "", err
	}

	parents := accountParents{
		resourceType: plan.parentResourceType(),
		ids:          map[string]bool{},
		read:         map[string]bool{},
		name: func(accountID string) string {
			if name := plan.Names[accountID]; name != "" {
				return name
			}
			name, _ := getCachedAccountName(ctx, ss, accountID)
			return name
		},
	}
	// Each account is decided once, even when many providers and principals
	// name it.
	decided := map[string]bool{}
	readOK := map[string]bool{}
	decide := func(accountID string, isPrincipal bool) error {
		if accountID == "" {
			return nil
		}
		if !decided[accountID] {
			decided[accountID] = true
			read, err := s.read(ctx, ss, plan, accountID, skipped)
			if err != nil {
				return err
			}
			if read && plan.ParentType != "" {
				parents.ids[accountID] = true
			}
			if read {
				readOK[accountID] = true
			}
		}
		if isPrincipal && readOK[accountID] {
			parents.read[accountID] = true
		}
		return nil
	}
	for _, p := range acc.providers {
		if err := decide(p.accountID, false); err != nil {
			return scanResult{}, "", err
		}
	}
	for _, p := range acc.accountPrincipals {
		if err := decide(p.accountID, true); err != nil {
			return scanResult{}, "", err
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
