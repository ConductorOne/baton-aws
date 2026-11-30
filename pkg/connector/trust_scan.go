package connector

import (
	"context"
	"fmt"
	"sort"
	"sync"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	awsOrgs "github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
)

// scannedAccount is one account whose roles the scan reads, with the trust
// policy document of each role.
type scannedAccount struct {
	id       string
	trustDoc []string
}

// accountParents says which account resource the sync emits, so the scan can
// set the parent of an ARN-form identity provider. resourceType is nil when the
// sync emits no account resources (single-account mode). ids holds the
// accounts that have an account resource and whose roles the scan read.
type accountParents struct {
	resourceType *v2.ResourceType
	ids          map[string]bool
}

// scanResult holds the distinct principals that the trust policies name.
type scanResult struct {
	services  []serviceRef
	providers []scannedProvider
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
	services  map[string]serviceRef
	providers map[string]providerRef
}

func newTrustAccumulator() *trustAccumulator {
	return &trustAccumulator{
		services:  map[string]serviceRef{},
		providers: map[string]providerRef{},
	}
}

// add reads one trust policy document. The first spelling of a service name
// stays as its display name.
func (a *trustAccumulator) add(doc string) error {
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
	return rv
}

// scanTrust is the pure part of the scan. It reads the trust policies of the
// scanned accounts and returns each distinct service and identity provider
// once. A document that cannot be parsed is passed to onError and skipped.
func scanTrust(accounts []scannedAccount, parents accountParents, onError func(accountID string, err error)) scanResult {
	acc := newTrustAccumulator()
	for _, account := range accounts {
		for _, doc := range account.trustDoc {
			if err := acc.add(doc); err != nil && onError != nil {
				onError(account.id, err)
			}
		}
	}
	return acc.result(parents)
}

// listRolesTrust pages through iam:ListRoles and adds the trust policy of each
// role to the accumulator.
func listRolesTrust(ctx context.Context, client iam.ListRolesAPIClient, accountID string, acc *trustAccumulator) error {
	l := ctxzap.Extract(ctx)
	paginator := iam.NewListRolesPaginator(client, &iam.ListRolesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return wrapAWSError(fmt.Errorf("baton-aws: iam.ListRoles failed for trust scan: %w", err))
		}
		for _, role := range page.Roles {
			if role.AssumeRolePolicyDocument == nil {
				continue
			}
			if err := acc.add(awsSdk.ToString(role.AssumeRolePolicyDocument)); err != nil {
				l.Warn("baton-aws: failed to parse trust policy, skipping it in the trust scan",
					zap.String("account_id", accountID),
					zap.String("role_arn", awsSdk.ToString(role.Arn)),
					zap.Error(err),
				)
			}
		}
	}
	return nil
}

// trustScanSource is the thin wrapper around the AWS calls. It reads the same
// accounts as the role List: every account that the connector can assume into
// when cross-account IAM is on, and the account of the caller otherwise.
type trustScanSource struct {
	aws *AWS
}

func (s *trustScanSource) scan(ctx context.Context) (scanResult, error) {
	c := s.aws
	l := ctxzap.Extract(ctx)
	acc := newTrustAccumulator()
	parents := accountParents{ids: map[string]bool{}}

	needOwnID := c.shouldSyncCrossAccountIAM() || c.orgsEnabled
	var ownID string
	if needOwnID {
		stsClient, err := c.getSTSClient(ctx)
		if err != nil {
			return scanResult{}, fmt.Errorf("baton-aws: getSTSClient failed: %w", err)
		}
		identity, err := stsClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		if err != nil {
			return scanResult{}, wrapAWSError(fmt.Errorf("baton-aws: sts.GetCallerIdentity failed: %w", err))
		}
		ownID = awsSdk.ToString(identity.Account)
	}

	// The account of the caller is always scanned: the role List reads it with
	// the connector's own IAM client.
	if err := listRolesTrust(ctx, c.iamClient, ownID, acc); err != nil {
		return scanResult{}, err
	}

	switch {
	case c.shouldSyncCrossAccountIAM():
		parents.resourceType = resourceTypeAccountIam
		paginator := awsOrgs.NewListAccountsPaginator(c.orgClient, &awsOrgs.ListAccountsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return scanResult{}, wrapAWSError(fmt.Errorf("baton-aws: listAccounts failed for trust scan: %w", err))
			}
			for _, account := range page.Accounts {
				id := awsSdk.ToString(account.Id)
				if id == ownID {
					parents.ids[id] = true
					continue
				}
				client, err := c.awsClientFactory.GetIAMClient(ctx, id)
				if err != nil {
					l.Info("baton-aws: skipping account in trust scan", zap.String("accountId", id), zap.Error(err))
					continue
				}
				if err := listRolesTrust(ctx, client, id, acc); err != nil {
					return scanResult{}, err
				}
				parents.ids[id] = true
			}
		}
	case c.orgsEnabled:
		// Organizations and Identity Center without cross-account IAM: only the
		// account of the caller has roles, and it has an account resource.
		parents.resourceType = resourceTypeAccount
		parents.ids[ownID] = true
	}

	return acc.result(parents), nil
}

// trustScanCache runs the scan once for each sync and shares the result with
// the builders of every type that comes from the scan. The SDK calls List once
// for each type, so without the cache the scan would run more than once. A
// failed scan is not cached.
type trustScanCache struct {
	mu     sync.Mutex
	load   func(ctx context.Context) (scanResult, error)
	syncID string
	result *scanResult
}

func newTrustScanCache(load func(ctx context.Context) (scanResult, error)) *trustScanCache {
	return &trustScanCache{load: load}
}

func (c *trustScanCache) get(ctx context.Context, syncID string) (scanResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.result != nil && c.syncID == syncID {
		return *c.result, nil
	}
	rv, err := c.load(ctx)
	if err != nil {
		return scanResult{}, err
	}
	c.syncID = syncID
	c.result = &rv
	return rv, nil
}
