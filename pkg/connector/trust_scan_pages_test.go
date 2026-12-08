package connector

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamTypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	awsOrgs "github.com/aws/aws-sdk-go-v2/service/organizations"
	orgTypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const testReader = "service_principal"

// fakeListRoles answers ListRoles by marker: pages[""] is the first page.
type fakeListRoles struct {
	pages map[string]iam.ListRolesOutput
	calls int
	err   error
}

func (f *fakeListRoles) ListRoles(_ context.Context, in *iam.ListRolesInput, _ ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	page, ok := f.pages[awsSdk.ToString(in.Marker)]
	if !ok {
		return nil, errors.New("unexpected ListRoles marker")
	}
	return &page, nil
}

type fakeListAccounts struct{ ids []string }

func (f *fakeListAccounts) ListAccounts(_ context.Context, _ *awsOrgs.ListAccountsInput, _ ...func(*awsOrgs.Options)) (*awsOrgs.ListAccountsOutput, error) {
	out := &awsOrgs.ListAccountsOutput{}
	for _, id := range f.ids {
		out.Accounts = append(out.Accounts, orgTypes.Account{Id: awsSdk.String(id)})
	}
	return out, nil
}

func rolesPage(marker string, docs ...string) iam.ListRolesOutput {
	out := iam.ListRolesOutput{}
	for _, d := range docs {
		out.Roles = append(out.Roles, iamTypes.Role{AssumeRolePolicyDocument: awsSdk.String(d)})
	}
	if marker != "" {
		out.IsTruncated = true
		out.Marker = awsSdk.String(marker)
	}
	return out
}

func onePage(docs ...string) *fakeListRoles {
	return &fakeListRoles{pages: map[string]iam.ListRolesOutput{"": rolesPage("", docs...)}}
}

// scanHarness builds a trustScanSource over fake clients.
type scanHarness struct {
	src       *trustScanSource
	accounts  map[string]*fakeListRoles // clients by account ID, the caller account too
	assumeErr map[string]error
	assumed   map[string]int
}

func newScanHarness(ownID string, crossAccount, orgs bool, orgAccountIDs []string, clients map[string]*fakeListRoles) *scanHarness {
	h := &scanHarness{accounts: clients, assumeErr: map[string]error{}, assumed: map[string]int{}}
	h.src = &trustScanSource{
		crossAccount:  crossAccount,
		orgsEnabled:   orgs,
		ownIAM:        clients[ownID],
		orgs:          &fakeListAccounts{ids: orgAccountIDs},
		callerAccount: func(context.Context) (string, error) { return ownID, nil },
		iamForAccount: func(_ context.Context, id string) (iam.ListRolesAPIClient, error) {
			h.assumed[id]++
			if err := h.assumeErr[id]; err != nil {
				return nil, err
			}
			c, ok := h.accounts[id]
			if !ok {
				return nil, errors.New("no client")
			}
			return c, nil
		},
	}
	return h
}

type scanPage struct {
	result scanResult
	token  string
}

// drive reads every page of one sync and returns them in order.
func (h *scanHarness) drive(t *testing.T, syncID string) []scanPage {
	t.Helper()
	var pages []scanPage
	token := ""
	for i := 0; i < 50; i++ {
		res, next, err := h.src.page(context.Background(), nil, syncID, testReader, token)
		require.NoError(t, err)
		pages = append(pages, scanPage{res, next})
		if next == "" {
			return pages
		}
		token = next
	}
	t.Fatal("scan did not end")
	return nil
}

func providerByID(pages []scanPage) map[string]scannedProvider {
	m := map[string]scannedProvider{}
	for _, p := range pages {
		for _, pr := range p.result.providers {
			m[pr.id] = pr
		}
	}
	return m
}

func serviceIDs(pages []scanPage) []string {
	seen := map[string]bool{}
	var ids []string
	for _, p := range pages {
		for _, s := range p.result.services {
			if !seen[s.id] {
				seen[s.id] = true
				ids = append(ids, s.id)
			}
		}
	}
	return ids
}

func TestTrustScanSingleAccountMode(t *testing.T) {
	lambda := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	saml := trustDoc(t, fedStmt("sts:AssumeRoleWithSAML", samlARN))
	own := onePage(lambda, saml)
	h := newScanHarness("", false, false, nil, map[string]*fakeListRoles{"": own})
	pages := h.drive(t, "s1")
	require.Len(t, pages, 1)
	assert.Equal(t, []string{"service:lambda.amazonaws.com"}, serviceIDs(pages))
	got := providerByID(pages)
	require.Len(t, got, 1)
	for _, p := range got {
		assert.Nil(t, p.parentType, "single-account mode has no account resource")
	}
	assert.Empty(t, h.assumed, "no cross-account client is built")
}

func TestTrustScanCrossAccountSkipsUnassumableAccount(t *testing.T) {
	lambda := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	ec2 := trustDoc(t, svcStmt("sts:AssumeRole", "ec2.amazonaws.com"))
	// The caller account is in the Organizations list. testOtherAcct cannot be assumed.
	h := newScanHarness(testRoleAcct, true, true,
		[]string{testRoleAcct, testPeerAcct, testOtherAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(lambda), testPeerAcct: onePage(ec2)})
	h.assumeErr[testOtherAcct] = stsAccessDenied()

	pages := h.drive(t, "s1")
	require.Len(t, pages, 3, "own account, then one page for each other account")
	assert.ElementsMatch(t, []string{"service:lambda.amazonaws.com", "service:ec2.amazonaws.com"}, serviceIDs(pages))
	assert.Empty(t, pages[2].result.services, "the unassumable account gives an empty page, not an error")
	assert.Empty(t, pages[2].token)
	assert.Equal(t, 1, h.assumed[testOtherAcct], "the failed account is tried once for the sync")
	assert.Equal(t, 1, h.assumed[testPeerAcct])
}

func TestTrustScanCrossAccountListRolesFailureFailsThePage(t *testing.T) {
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(), testPeerAcct: {err: errors.New("AccessDenied")}})
	_, next, err := h.src.page(context.Background(), nil, "s1", testReader, "")
	require.NoError(t, err)
	require.NotEmpty(t, next)
	_, _, err = h.src.page(context.Background(), nil, "s1", testReader, next)
	require.Error(t, err, "a ListRoles error fails the page, as it fails the role List")
}

func TestTrustScanOrganizationsWithoutCrossAccountIAM(t *testing.T) {
	saml := trustDoc(t, fedStmt("sts:AssumeRoleWithSAML", samlARN, otherSAMLARN))
	h := newScanHarness(testRoleAcct, false, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(saml)})
	pages := h.drive(t, "s1")
	require.Len(t, pages, 1, "only the caller account is scanned")
	got := providerByID(pages)
	own := got[mustProviderID(t, samlARN)]
	require.NotNil(t, own.parentType)
	assert.Equal(t, resourceTypeAccount.Id, own.parentType.Id)
	assert.Equal(t, testRoleAcct, own.parentAccountID)
	other := got[mustProviderID(t, otherSAMLARN)]
	assert.Nil(t, other.parentType, "an account that is not scanned gives no parent")
	assert.Empty(t, h.assumed)
}

func mustProviderID(t *testing.T, value string) string {
	t.Helper()
	ref, ok := identityProviderID(value)
	require.True(t, ok)
	return ref.id
}

func TestTrustScanProviderParentDoesNotDependOnPageOrder(t *testing.T) {
	// The caller account trusts a provider of the peer account, and the peer
	// account trusts it too. The parent must be the same on both pages.
	doc := trustDoc(t, fedStmt("sts:AssumeRoleWithWebIdentity", peerOIDCARN))
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct, testOtherAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(doc), testPeerAcct: onePage(doc)})
	h.assumeErr[testOtherAcct] = stsAccessDenied()
	pages := h.drive(t, "s1")
	id := mustProviderID(t, peerOIDCARN)
	for i, p := range pages {
		for _, pr := range p.result.providers {
			if pr.id != id {
				continue
			}
			require.NotNil(t, pr.parentType, "page %d", i)
			assert.Equal(t, resourceTypeAccountIam.Id, pr.parentType.Id)
			assert.Equal(t, testPeerAcct, pr.parentAccountID)
		}
	}

	// A provider of the unassumable account gets no parent on any page.
	unscanned := trustDoc(t, fedStmt("sts:AssumeRoleWithSAML", otherSAMLARN))
	h2 := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct, testOtherAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(unscanned), testPeerAcct: onePage(unscanned)})
	h2.assumeErr[testOtherAcct] = stsAccessDenied()
	for i, p := range h2.drive(t, "s1") {
		for _, pr := range p.result.providers {
			assert.Nil(t, pr.parentType, "page %d", i)
		}
	}
}

func TestTrustScanPagesAcrossAccountsAndListRolesPages(t *testing.T) {
	lambda := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	ec2 := trustDoc(t, svcStmt("sts:AssumeRole", "ec2.amazonaws.com"))
	s3 := trustDoc(t, svcStmt("sts:AssumeRole", "s3.amazonaws.com"))
	peer := &fakeListRoles{pages: map[string]iam.ListRolesOutput{
		"":   rolesPage("m1", ec2),
		"m1": rolesPage("", s3),
	}}
	h := newScanHarness(testRoleAcct, true, true, []string{testPeerAcct, testRoleAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(lambda), testPeerAcct: peer})
	pages := h.drive(t, "s1")
	require.Len(t, pages, 3, "own account, then two ListRoles pages of the peer account")
	assert.Equal(t, 2, peer.calls)
	assert.Equal(t, []string{"service:lambda.amazonaws.com"}, serviceIDs(pages[:1]))
	assert.Equal(t, []string{"service:ec2.amazonaws.com"}, serviceIDs(pages[1:2]))
	assert.Equal(t, []string{"service:s3.amazonaws.com"}, serviceIDs(pages[2:3]))
	assert.NotEmpty(t, pages[0].token)
	assert.NotEmpty(t, pages[1].token)
	assert.Empty(t, pages[2].token)

	// A resumed sync builds the plan again and continues from the token.
	h.src.plan = nil
	res, _, err := h.src.page(context.Background(), nil, "s2", testReader, pages[1].token)
	require.NoError(t, err)
	assert.Equal(t, []string{"service:s3.amazonaws.com"}, serviceIDs([]scanPage{{result: res}}))
}

func TestTrustScanSameServiceInTwoAccounts(t *testing.T) {
	lambda := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(lambda), testPeerAcct: onePage(lambda)})
	pages := h.drive(t, "s1")
	require.Len(t, pages, 2)
	// Each page emits the service. The SDK keeps one resource for each ID.
	for i, p := range pages {
		require.Len(t, p.result.services, 1, "page %d", i)
		assert.Equal(t, "service:lambda.amazonaws.com", p.result.services[0].id)
	}
	assert.Len(t, serviceIDs(pages), 1)
}

// newTestPage builds a ListRoles page with one role in the account and the
// partition for each trust document.
func newTestPage(partition, acct string, docs ...string) iam.ListRolesOutput {
	out := iam.ListRolesOutput{}
	for i, d := range docs {
		out.Roles = append(out.Roles, iamTypes.Role{
			Arn:                      awsSdk.String("arn:" + partition + ":iam::" + acct + ":role/r" + string(rune('a'+i))),
			AssumeRolePolicyDocument: awsSdk.String(d),
		})
	}
	return out
}

func TestTrustScanParseErrorFailsThePage(t *testing.T) {
	good := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	roles := onePage(good, "not json")
	page := roles.pages[""]
	page.Roles[1].Arn = awsSdk.String("arn:aws:iam::111111111111:role/bad")
	roles.pages[""] = page
	h := newScanHarness("111111111111", true, false, nil, map[string]*fakeListRoles{"111111111111": roles})
	res, next, err := h.src.page(context.Background(), nil, "sync", testReader, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "arn:aws:iam::111111111111:role/bad")
	assert.Contains(t, err.Error(), "in account 111111111111")
	assert.Empty(t, next)
	assert.Empty(t, res.services)
	assert.Empty(t, res.providers)
}

// A permanent AWS error code skips the account, as account_iam does. A network
// error, a temporary code (Unavailable or DeadlineExceeded), and a canceled
// context fail the page.
func TestTrustScanAssumeErrorClassification(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantSkip bool
	}{
		{"access denied", stsAccessDenied(), true},
		{"access denied exception", &smithy.GenericAPIError{Code: errCodeAccessDeniedException, Message: "denied"}, true},
		{"region disabled", wrapAsOperationError(sts.ServiceID, "AssumeRole",
			&smithy.GenericAPIError{Code: "RegionDisabledException", Message: "STS is not activated in this region"}), true},
		{"invalid client token", wrapAsOperationError(sts.ServiceID, "AssumeRole",
			&smithy.GenericAPIError{Code: "InvalidClientTokenId", Message: "bad token"}), true},
		{"unknown 4xx code", wrapAsOperationError(sts.ServiceID, "AssumeRole",
			&smithy.GenericAPIError{Code: "SomethingNew", Message: "boom"}), true},
		{"plain i/o timeout", errors.New("dial tcp: i/o timeout"), false},
		{"net op error", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, false},
		{"retries exhausted on net error", wrapAsOperationError(sts.ServiceID, "AssumeRole",
			fmt.Errorf("exceeded maximum number of attempts, 3, https response error: %w",
				&net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")})), false},
		{"503 without api error", wrapAsOperationError(sts.ServiceID, "AssumeRole",
			&smithyhttp.ResponseError{
				Response: &smithyhttp.Response{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}},
				Err:      errors.New("service unavailable"),
			}), false},
		{"throttling", wrapAsOperationError(sts.ServiceID, "AssumeRole",
			&smithy.GenericAPIError{Code: "Throttling", Message: "rate exceeded"}), false},
		{"deadline exceeded", context.DeadlineExceeded, false},
		{"context canceled", context.Canceled, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
				map[string]*fakeListRoles{testRoleAcct: onePage()})
			h.assumeErr[testPeerAcct] = tc.err
			_, next, err := h.src.page(context.Background(), nil, "s1", testReader, "")
			require.NoError(t, err)
			require.NotEmpty(t, next)
			_, next, err = h.src.page(context.Background(), nil, "s1", testReader, next)
			if tc.wantSkip {
				require.NoError(t, err)
				assert.Empty(t, next)
				return
			}
			require.Error(t, err)
			assert.Empty(t, next)
		})
	}
}

// A network error has no AWS error code. It fails the page as Unavailable, so the
// SDK retries it, and the account is not memoized as skipped.
func TestTrustScanNetworkAssumeErrorMapsToUnavailable(t *testing.T) {
	errs := map[string]error{
		"plain":   errors.New("dial tcp: i/o timeout"),
		"net op":  &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no such host")},
		"retries": wrapAsOperationError(sts.ServiceID, "AssumeRole", fmt.Errorf("exceeded maximum number of attempts, 3: %w", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("reset")})),
		"http503": wrapAsOperationError(sts.ServiceID, "AssumeRole", &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}}, Err: errors.New("unavailable")}),
	}
	for name, e := range errs {
		t.Run(name, func(t *testing.T) {
			h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
				map[string]*fakeListRoles{testRoleAcct: onePage()})
			h.assumeErr[testPeerAcct] = e
			plan := &trustScanPlan{ownID: testRoleAcct, others: []string{testPeerAcct}, assumeFailed: map[string]bool{}}
			client, err := h.src.client(context.Background(), plan, testPeerAcct)
			require.Error(t, err)
			assert.Nil(t, client)
			assert.Equal(t, codes.Unavailable, status.Code(err))
			assert.Empty(t, plan.assumeFailed)
		})
	}
}

// A throttled assume call fails the page with a code that the SDK retries.
func TestTrustScanTemporaryAssumeErrorMapsToUnavailable(t *testing.T) {
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage()})
	h.assumeErr[testPeerAcct] = wrapAsOperationError(sts.ServiceID, "AssumeRole",
		&smithy.GenericAPIError{Code: "Throttling", Message: "rate exceeded"})
	_, next, err := h.src.page(context.Background(), nil, "s1", testReader, "")
	require.NoError(t, err)
	_, _, err = h.src.page(context.Background(), nil, "s1", testReader, next)
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

// With a canceled context the assume error is returned, and the account is not
// memoized as skipped.
func TestTrustScanCanceledContextIsNotASkip(t *testing.T) {
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage()})
	h.assumeErr[testPeerAcct] = stsAccessDenied()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	plan := &trustScanPlan{ownID: testRoleAcct, others: []string{testPeerAcct}, assumeFailed: map[string]bool{}}
	client, err := h.src.client(ctx, plan, testPeerAcct)
	require.Error(t, err)
	assert.Nil(t, client)
	assert.Empty(t, plan.assumeFailed)
}

// An ARN provider in a skipped account gets no parent and does not fail the page
// of another account.
func TestTrustScanProviderInSkippedAccountHasNoParentAndNoError(t *testing.T) {
	doc := trustDoc(t, fedStmt("sts:AssumeRoleWithWebIdentity", peerOIDCARN))
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(doc)})
	h.assumeErr[testPeerAcct] = wrapAsOperationError(sts.ServiceID, "AssumeRole",
		&smithy.GenericAPIError{Code: "RegionDisabledException", Message: "off"})
	pages := h.drive(t, "s1")
	got := providerByID(pages)[mustProviderID(t, peerOIDCARN)]
	assert.Nil(t, got.parentType)
}

// A temporary assume error in the account of a provider fails the page of the
// account that names it, so a short outage cannot change the parent.
func TestTrustScanProviderParentLookupReturnsTemporaryAssumeError(t *testing.T) {
	doc := trustDoc(t, fedStmt("sts:AssumeRoleWithWebIdentity", peerOIDCARN))
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(doc)})
	h.assumeErr[testPeerAcct] = wrapAsOperationError(sts.ServiceID, "AssumeRole",
		&smithy.GenericAPIError{Code: "Throttling", Message: "rate exceeded"})
	_, _, err := h.src.page(context.Background(), nil, "s1", testReader, "")
	require.Error(t, err)
}

// The memo of an AccessDenied is reused: the account is tried once for the sync.
func TestTrustScanAccessDeniedMemoIsReusedOnLaterPages(t *testing.T) {
	doc := trustDoc(t, fedStmt("sts:AssumeRoleWithWebIdentity", peerOIDCARN))
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct, testOtherAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(doc)})
	h.assumeErr[testPeerAcct] = stsAccessDenied()
	h.assumeErr[testOtherAcct] = stsAccessDenied()
	pages := h.drive(t, "s1")
	require.Len(t, pages, 3)
	assert.Equal(t, 1, h.assumed[testPeerAcct], "own page and own-account provider lookup, then the page of the account")
	assert.Equal(t, 1, h.assumed[testOtherAcct])
}

func TestTrustScanBuildersAlwaysRegistered(t *testing.T) {
	for _, scope := range []trustGrantScope{{}, {servicePrincipals: true}, {identityProviders: true}, {accountPrincipals: true}, allTrustGrants} {
		c := &AWS{iamClient: &iam.Client{}, trustGrantScope: scope}
		got := map[string]bool{}
		for _, s := range c.ResourceSyncers(context.Background()) {
			got[s.ResourceType(context.Background()).GetId()] = true
		}
		assert.True(t, got[resourceTypeServicePrincipal.Id], "scope %+v", scope)
		assert.True(t, got[resourceTypeIdentityProvider.Id], "scope %+v", scope)
		assert.True(t, got[resourceTypeAccountPrincipal.Id], "scope %+v", scope)
	}
}

func TestServicePrincipalProfileUsesServicePrefix(t *testing.T) {
	rv, err := servicePrincipalResources([]serviceRef{{id: "service:lambda.amazonaws.com", name: "lambda.amazonaws.com"}})
	require.NoError(t, err)
	require.Len(t, rv, 1)
	profile := rv[0].GetProfile().AsMap()
	assert.Equal(t, "lambda", profile["aws_service_prefix"])
	assert.Equal(t, "lambda.amazonaws.com", profile["aws_service_principal"])
	assert.NotContains(t, profile, "service_name")
}

// The three types read the same token sequence. ListRoles runs once for each page.
func TestTrustScanPageCacheSharesPagesBetweenTypes(t *testing.T) {
	lambda := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	ec2 := trustDoc(t, svcStmt("sts:AssumeRole", "ec2.amazonaws.com"))
	peer := &fakeListRoles{pages: map[string]iam.ListRolesOutput{
		"":   rolesPage("m1", ec2),
		"m1": rolesPage(""),
	}}
	own := onePage(lambda)
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: own, testPeerAcct: peer})

	var first, second, third []scanPage
	for _, run := range []struct {
		reader string
		out    *[]scanPage
	}{{"service_principal", &first}, {"identity_provider", &second}, {"account_principal", &third}} {
		token := ""
		for i := 0; i < 10; i++ {
			res, next, err := h.src.page(context.Background(), nil, "s1", run.reader, token)
			require.NoError(t, err)
			*run.out = append(*run.out, scanPage{res, next})
			if next == "" {
				break
			}
			token = next
		}
	}
	assert.Equal(t, first, second)
	assert.Equal(t, first, third)
	assert.Len(t, first, 3)
	assert.Equal(t, 1, own.calls)
	assert.Equal(t, 2, peer.calls, "one call for each page, not one for each of the three types")
	assert.Empty(t, h.src.pages, "a page is dropped when the three types have read it")
}

func TestTrustScanPageCacheKeepsOnlyCurrentSyncAndSkipsFailures(t *testing.T) {
	lambda := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	own := onePage(lambda)
	h := newScanHarness("", false, false, nil, map[string]*fakeListRoles{"": own})
	_, _, err := h.src.page(context.Background(), nil, "s1", "service_principal", "")
	require.NoError(t, err)
	require.Len(t, h.src.pages, 1)
	_, _, err = h.src.page(context.Background(), nil, "s2", "service_principal", "")
	require.NoError(t, err)
	assert.Equal(t, "s2", h.src.pagesSyncID)
	assert.Len(t, h.src.pages, 1, "the page of the old sync is gone")
	assert.Equal(t, 2, own.calls)

	failing := &fakeListRoles{err: errors.New("boom")}
	h = newScanHarness("", false, false, nil, map[string]*fakeListRoles{"": failing})
	_, _, err = h.src.page(context.Background(), nil, "s1", "service_principal", "")
	require.Error(t, err)
	assert.Empty(t, h.src.pages, "a failed page is not cached")
	failing.err = nil
	failing.pages = map[string]iam.ListRolesOutput{"": rolesPage("")}
	_, _, err = h.src.page(context.Background(), nil, "s1", "service_principal", "")
	require.NoError(t, err)
	assert.Equal(t, 2, failing.calls)
}

func TestTrustScanInvalidPageTokenHasPrefix(t *testing.T) {
	h := newScanHarness("", false, false, nil, map[string]*fakeListRoles{"": onePage()})
	_, _, err := h.src.page(context.Background(), nil, "s1", testReader, "not a token")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "baton-aws: invalid trust scan page token")
}

// A token for an account that is not in the plan moves the scan to the next account.
func TestTrustScanTokenForUnknownAccountMovesOn(t *testing.T) {
	ec2 := trustDoc(t, svcStmt("sts:AssumeRole", "ec2.amazonaws.com"))
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(), testPeerAcct: onePage(ec2)})
	token, err := marshalScanState("000000000001", "")
	require.NoError(t, err)
	res, next, err := h.src.page(context.Background(), nil, "s1", testReader, token)
	require.NoError(t, err)
	assert.Empty(t, res.services)
	assert.Equal(t, testPeerAcct, mustScanAccount(t, next))
}

func mustScanAccount(t *testing.T, token string) string {
	t.Helper()
	bag := &pagination.Bag{}
	require.NoError(t, bag.Unmarshal(token))
	return bag.Current().ResourceID
}

// readAll reads every page of one sync as one reader, and returns them in order.
func (h *scanHarness) readAll(t *testing.T, syncID, reader string) []scanPage {
	t.Helper()
	var pages []scanPage
	token := ""
	for i := 0; i < 50; i++ {
		res, next, err := h.src.page(context.Background(), nil, syncID, reader, token)
		require.NoError(t, err)
		pages = append(pages, scanPage{res, next})
		if next == "" {
			return pages
		}
		token = next
	}
	t.Fatal("scan did not end")
	return nil
}

// With a small limit, pages past the limit are not cached. A second reader scans
// them again and gets equal results. Pages under the limit are still shared.
func TestTrustScanPageCacheLimitSkipsPagesAndKeepsResults(t *testing.T) {
	lambda := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	ec2 := trustDoc(t, svcStmt("sts:AssumeRole", "ec2.amazonaws.com"))
	peer := &fakeListRoles{pages: map[string]iam.ListRolesOutput{
		"":   rolesPage("m1", ec2),
		"m1": rolesPage(""),
	}}
	own := onePage(lambda)
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: own, testPeerAcct: peer})
	h.src.maxPages = 1

	first := h.readAll(t, "s1", "service_principal")
	assert.Len(t, h.src.pages, 1, "only one page fits in the cache")
	second := h.readAll(t, "s1", "identity_provider")
	assert.Equal(t, first, second)
	assert.Len(t, first, 3)
	assert.Equal(t, 1, own.calls, "the first page was cached, so the second reader shared it")
	assert.Equal(t, 4, peer.calls, "the two pages past the limit were scanned again")
	// The shared page was dropped after both readers took it. The second reader then
	// stored one page that no later reader takes. The limit bounds it.
	assert.LessOrEqual(t, len(h.src.pages), h.src.maxPages)
}

// Three readers (PR 3): a page is kept until all three have read it, and the limit applies.
func TestTrustScanPageCacheLimitWithThreeReaders(t *testing.T) {
	lambda := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	own := &fakeListRoles{pages: map[string]iam.ListRolesOutput{
		"":   rolesPage("m1", lambda),
		"m1": rolesPage(""),
	}}
	h := newScanHarness(testRoleAcct, false, false, nil, map[string]*fakeListRoles{testRoleAcct: own})
	h.src.readers = 3
	h.src.maxPages = 1

	a := h.readAll(t, "s1", "a")
	b := h.readAll(t, "s1", "b")
	c := h.readAll(t, "s1", "c")
	assert.Equal(t, a, b)
	assert.Equal(t, a, c)
	assert.Equal(t, 4, own.calls, "page one is shared by three readers; page two is scanned by each")
	assert.LessOrEqual(t, len(h.src.pages), h.src.maxPages)
}

// A sync that selects only some types leaves pages in the cache. The limit bounds them.
func TestTrustScanPageCacheLimitBoundsUnreadPages(t *testing.T) {
	lambda := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	own := &fakeListRoles{pages: map[string]iam.ListRolesOutput{
		"":   rolesPage("m1", lambda),
		"m1": rolesPage("m2", lambda),
		"m2": rolesPage(""),
	}}
	h := newScanHarness(testRoleAcct, false, false, nil, map[string]*fakeListRoles{testRoleAcct: own})
	h.src.maxPages = 2

	h.readAll(t, "s1", "service_principal")
	assert.Len(t, h.src.pages, 2)
}
