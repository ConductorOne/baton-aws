package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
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
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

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
	ss        *memorySessionStore
}

func newScanHarness(ownID string, crossAccount, orgs bool, orgAccountIDs []string, clients map[string]*fakeListRoles) *scanHarness {
	h := &scanHarness{accounts: clients, assumeErr: map[string]error{}, assumed: map[string]int{}, ss: newMemorySessionStore()}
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
		res, next, err := h.src.page(context.Background(), h.ss, token)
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
	_, next, err := h.src.page(context.Background(), h.ss, "")
	require.NoError(t, err)
	require.NotEmpty(t, next)
	_, _, err = h.src.page(context.Background(), h.ss, next)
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
	h.ss = newMemorySessionStore()
	res, _, err := h.src.page(context.Background(), h.ss, pages[1].token)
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

// Only a definitive refusal of the member-account role (AccessDenied or
// RegionDisabledException) skips the account, the same rule account_iam uses. Every
// other error, including an invalid calling credential, an unrecognized code, a network
// error, a throttle and a canceled context, fails the page and stores no decision.
func TestTrustScanAssumeErrorClassification(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantSkip bool
	}{
		{"access denied", stsAccessDenied(), true},
		// AccessDeniedException is the code non-STS services use; STS refuses a role with
		// AccessDenied, so this is not a definitive refusal of the member-account role.
		{"access denied exception", &smithy.GenericAPIError{Code: errCodeAccessDeniedException, Message: "denied"}, false},
		{"region disabled", wrapAsOperationError(sts.ServiceID, "AssumeRole",
			&smithy.GenericAPIError{Code: "RegionDisabledException", Message: "STS is not activated in this region"}), true},
		{"invalid client token", wrapAsOperationError(sts.ServiceID, "AssumeRole",
			&smithy.GenericAPIError{Code: "InvalidClientTokenId", Message: "bad token"}), false},
		{"unknown 4xx code", wrapAsOperationError(sts.ServiceID, "AssumeRole",
			&smithy.GenericAPIError{Code: "SomethingNew", Message: "boom"}), false},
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
			_, next, err := h.src.page(context.Background(), h.ss, "")
			require.NoError(t, err)
			require.NotEmpty(t, next)
			_, next, err = h.src.page(context.Background(), h.ss, next)
			if tc.wantSkip {
				require.NoError(t, err)
				assert.Empty(t, next)
				return
			}
			require.Error(t, err)
			assert.Empty(t, next)
			assert.Empty(t, storedDecision(t, h.ss, testPeerAcct), "a failed page stores no decision")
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
			plan := &trustScanPlan{OwnID: testRoleAcct, Others: []string{testPeerAcct}}
			client, err := h.src.client(context.Background(), h.ss, plan, testPeerAcct)
			require.Error(t, err)
			assert.Nil(t, client)
			assert.Equal(t, codes.Unavailable, status.Code(err))
			assertNoSkipStored(t, h.ss, testPeerAcct)
		})
	}
}

// A throttled assume call fails the page with a code that the SDK retries.
func TestTrustScanTemporaryAssumeErrorMapsToUnavailable(t *testing.T) {
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage()})
	h.assumeErr[testPeerAcct] = wrapAsOperationError(sts.ServiceID, "AssumeRole",
		&smithy.GenericAPIError{Code: "Throttling", Message: "rate exceeded"})
	_, next, err := h.src.page(context.Background(), h.ss, "")
	require.NoError(t, err)
	_, _, err = h.src.page(context.Background(), h.ss, next)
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
	plan := &trustScanPlan{OwnID: testRoleAcct, Others: []string{testPeerAcct}}
	client, err := h.src.client(ctx, h.ss, plan, testPeerAcct)
	require.Error(t, err)
	assert.Nil(t, client)
	assertNoSkipStored(t, h.ss, testPeerAcct)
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
	_, _, err := h.src.page(context.Background(), h.ss, "")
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

// twoProcesses returns two trustScanSource values over the same fake accounts and
// one shared store, as two processes of one sync would be.
func twoProcesses(own, peer *fakeListRoles) (*scanHarness, *scanHarness) {
	a := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: own, testPeerAcct: peer})
	b := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: own, testPeerAcct: peer})
	b.ss = a.ss
	return a, b
}

// The plan is built once for a sync, whichever instance serves the page.
func TestTrustScanPlanIsBuiltOncePerSync(t *testing.T) {
	a, b := twoProcesses(onePage(), onePage())
	var listed int
	a.src.orgs = countingListAccounts{inner: a.src.orgs, n: &listed}
	b.src.orgs = countingListAccounts{inner: b.src.orgs, n: &listed}
	_, _, err := a.src.page(context.Background(), a.ss, "")
	require.NoError(t, err)
	token, err := marshalScanState(testPeerAcct, "")
	require.NoError(t, err)
	_, _, err = b.src.page(context.Background(), b.ss, token)
	require.NoError(t, err)
	assert.Equal(t, 1, listed, "ListAccounts runs once for the sync")
}

type countingListAccounts struct {
	inner awsOrgs.ListAccountsAPIClient
	n     *int
}

func (c countingListAccounts) ListAccounts(ctx context.Context, in *awsOrgs.ListAccountsInput, o ...func(*awsOrgs.Options)) (*awsOrgs.ListAccountsOutput, error) {
	*c.n++
	return c.inner.ListAccounts(ctx, in, o...)
}

// A page that one type stored is reused by the other two types, even from another instance.
func TestTrustScanPageIsSharedThroughTheStore(t *testing.T) {
	lambda := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	ec2 := trustDoc(t, svcStmt("sts:AssumeRole", "ec2.amazonaws.com"))
	peer := &fakeListRoles{pages: map[string]iam.ListRolesOutput{
		"":   rolesPage("m1", ec2),
		"m1": rolesPage(""),
	}}
	own := onePage(lambda)
	a, b := twoProcesses(own, peer)
	first := a.readAll(t)
	second := b.readAll(t)
	third := a.readAll(t)
	assert.Equal(t, first, second)
	assert.Equal(t, first, third)
	assert.Len(t, first, 3)
	assert.Equal(t, 1, own.calls)
	assert.Equal(t, 2, peer.calls, "one ListRoles call for each page, not one for each of the three types")
}

// A skipped account stays skipped for the whole sync, in every instance.
func TestTrustScanSkipIsSharedThroughTheStore(t *testing.T) {
	a, b := twoProcesses(onePage(), onePage())
	a.assumeErr[testPeerAcct] = stsAccessDenied()
	_ = a.readAll(t)
	assert.Equal(t, 1, a.assumed[testPeerAcct])
	// Another instance does not try the account. A working client would give a different answer.
	b.ss = a.ss
	pages := b.readAll(t)
	assert.Equal(t, 0, b.assumed[testPeerAcct], "the stored skip is used")
	assert.Empty(t, pages[len(pages)-1].result.services)
}

// A temporary error is not stored as a skip.
func TestTrustScanTemporaryErrorIsNotStored(t *testing.T) {
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(), testPeerAcct: onePage()})
	h.assumeErr[testPeerAcct] = wrapAsOperationError(sts.ServiceID, "AssumeRole",
		&smithy.GenericAPIError{Code: "Throttling", Message: "rate exceeded"})
	_, next, err := h.src.page(context.Background(), h.ss, "")
	require.NoError(t, err)
	_, _, err = h.src.page(context.Background(), h.ss, next)
	require.Error(t, err)
	assertNoSkipStored(t, h.ss, testPeerAcct)
	delete(h.assumeErr, testPeerAcct)
	_, _, err = h.src.page(context.Background(), h.ss, next)
	require.NoError(t, err, "the account is tried again after the temporary error")
}

// A failed page is not stored, so a later reader scans it again.
func TestTrustScanFailedPageIsNotStored(t *testing.T) {
	failing := &fakeListRoles{err: errors.New("boom")}
	h := newScanHarness("", false, false, nil, map[string]*fakeListRoles{"": failing})
	_, _, err := h.src.page(context.Background(), h.ss, "")
	require.Error(t, err)
	_, ok, _ := h.ss.Get(context.Background(), trustScanPageKeyPrefix)
	assert.False(t, ok)
	failing.err = nil
	failing.pages = map[string]iam.ListRolesOutput{"": rolesPage("")}
	_, _, err = h.src.page(context.Background(), h.ss, "")
	require.NoError(t, err)
	assert.Equal(t, 2, failing.calls)
}

// A store error fails the page. It does not fall back to a direct scan.
func TestTrustScanStoreErrorFailsThePage(t *testing.T) {
	own := onePage()
	h := newScanHarness("", false, false, nil, map[string]*fakeListRoles{"": own})
	_, _, err := h.src.page(context.Background(), &failingSessionStore{}, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Session Storage")
	assert.Zero(t, own.calls)
}

// Without a store the page fails. The scan keeps its plan, skips and page
// results in the store, so it does not run without one.
func TestTrustScanNilStoreFailsThePage(t *testing.T) {
	own := onePage()
	h := newScanHarness("", false, false, nil, map[string]*fakeListRoles{"": own})
	_, _, err := h.src.page(context.Background(), nil, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trust scan requires a session store")
	assert.Zero(t, own.calls)

	_, _, err = h.src.scanPage(context.Background(), nil, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trust scan requires a session store")
}

// countingSessionStore counts the reads of the skip keys.
type countingSessionStore struct {
	*memorySessionStore
	skipGets     int
	skipGetManys int
}

func (c *countingSessionStore) Get(ctx context.Context, key string, opt ...sessions.SessionStoreOption) ([]byte, bool, error) {
	if strings.HasPrefix(key, accountAssumeKeyPrefix) {
		c.skipGets++
	}
	return c.memorySessionStore.Get(ctx, key, opt...)
}

func (c *countingSessionStore) GetMany(ctx context.Context, keys []string, opt ...sessions.SessionStoreOption) (map[string][]byte, []string, error) {
	for _, k := range keys {
		if strings.HasPrefix(k, accountAssumeKeyPrefix) {
			c.skipGetManys++
			break
		}
	}
	return c.memorySessionStore.GetMany(ctx, keys, opt...)
}

// A page with providers of several accounts reads the skip keys with one batched
// read, and an account with no stored decision goes through the client once.
func TestTrustScanPageReadsSkipKeysInOneBatch(t *testing.T) {
	ownOIDCARN := "arn:aws:iam::" + testRoleAcct + ":oidc-provider/own.example.com"
	peerSAMLARN := "arn:aws:iam::" + testPeerAcct + ":saml-provider/Peer"
	doc := trustDoc(t, fedStmt("sts:AssumeRoleWithWebIdentity", peerOIDCARN, ownOIDCARN))
	doc2 := trustDoc(t, fedStmt("sts:AssumeRoleWithSAML", peerSAMLARN, otherSAMLARN))
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct, testOtherAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(doc, doc2), testPeerAcct: onePage(), testOtherAcct: onePage()})
	h.assumeErr[testOtherAcct] = stsAccessDenied()
	store := &countingSessionStore{memorySessionStore: newMemorySessionStore()}

	_, _, err := h.src.scanPage(context.Background(), store, "")
	require.NoError(t, err)
	assert.Equal(t, 1, store.skipGetManys)
	assert.Equal(t, 2, store.skipGets, "one read before each of the two writes")
	assert.Equal(t, 1, h.assumed[testPeerAcct])
	assert.Equal(t, 1, h.assumed[testOtherAcct])

	// The decisions are stored: the next page does not assume into either account.
	_, _, err = h.src.scanPage(context.Background(), store, "")
	require.NoError(t, err)
	assert.Equal(t, 1, h.assumed[testOtherAcct])
	assert.Equal(t, 1, h.assumed[testPeerAcct])
}

// A role with no trust policy is skipped.
func TestTrustScanRoleWithoutTrustPolicyIsSkipped(t *testing.T) {
	lambda := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	page := rolesPage("", lambda)
	page.Roles = append(page.Roles, iamTypes.Role{Arn: awsSdk.String("arn:aws:iam::111111111111:role/none")})
	h := newScanHarness("", false, false, nil, map[string]*fakeListRoles{"": {pages: map[string]iam.ListRolesOutput{"": page}}})
	res, _, err := h.src.page(context.Background(), h.ss, "")
	require.NoError(t, err)
	assert.Equal(t, []string{"service:lambda.amazonaws.com"}, serviceIDs([]scanPage{{result: res}}))
}

// A page result survives the JSON round trip with no loss.
func TestTrustScanPageRoundTrip(t *testing.T) {
	in := scanResult{
		services: []serviceRef{{id: "service:lambda.amazonaws.com", name: "lambda.amazonaws.com"}},
		providers: []scannedProvider{
			{providerRef: providerRef{id: "p1", kind: "oidc", arn: "arn:aws:iam::222222222222:oidc-provider/x", name: "x", accountID: testPeerAcct},
				parentType: resourceTypeAccountIam, parentAccountID: testPeerAcct},
			{providerRef: providerRef{id: "p2", kind: "saml", name: "okta"}},
		},
	}
	in.accountPrincipals = []scannedAccountPrincipal{
		{accountPrincipalRef: accountPrincipalRef{id: "arn:aws:iam::222222222222:root", accountID: testPeerAcct},
			parentType: resourceTypeAccount, name: "peer", synced: true},
		{accountPrincipalRef: accountPrincipalRef{id: "arn:aws:iam::333333333333:root", accountID: "333333333333"}},
	}
	data, err := json.Marshal(newStoredScanPage(in, "next"))
	require.NoError(t, err)
	var stored storedScanPage
	require.NoError(t, json.Unmarshal(data, &stored))
	out, err := stored.result()
	require.NoError(t, err)
	assert.Equal(t, "next", stored.Next)
	assert.Equal(t, in.services, out.services)
	require.Len(t, out.providers, 2)
	assert.Equal(t, in.providers[0].providerRef, out.providers[0].providerRef)
	assert.Equal(t, resourceTypeAccountIam.Id, out.providers[0].parentType.Id)
	assert.Equal(t, testPeerAcct, out.providers[0].parentAccountID)
	assert.Nil(t, out.providers[1].parentType)
	require.Len(t, out.accountPrincipals, 2)
	assert.Equal(t, in.accountPrincipals[0].accountPrincipalRef, out.accountPrincipals[0].accountPrincipalRef)
	assert.Equal(t, resourceTypeAccount.Id, out.accountPrincipals[0].parentType.Id)
	assert.Equal(t, "peer", out.accountPrincipals[0].name)
	assert.True(t, out.accountPrincipals[0].synced)
	assert.Nil(t, out.accountPrincipals[1].parentType)
}

func TestTrustScanInvalidPageTokenHasPrefix(t *testing.T) {
	h := newScanHarness("", false, false, nil, map[string]*fakeListRoles{"": onePage()})
	_, _, err := h.src.page(context.Background(), h.ss, "not a token")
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
	res, next, err := h.src.page(context.Background(), h.ss, token)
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

func assertNoSkipStored(t *testing.T, ss *memorySessionStore, accountID string) {
	t.Helper()
	_, ok, _ := ss.Get(context.Background(), accountAssumeKeyPrefix+accountID)
	assert.False(t, ok, "no decision is stored for account %s", accountID)
}

// readAll reads every page of one sync through the given store.
func (h *scanHarness) readAll(t *testing.T) []scanPage {
	t.Helper()
	return h.drive(t, "")
}

// A trust policy that cannot be parsed fails the page. The error names the role
// and the account, and the page is not stored.
func TestTrustScanParseErrorFailsThePage(t *testing.T) {
	good := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	const own = "111111111111"
	const badArn = "arn:aws:iam::111111111111:role/bad"
	scan := func(t *testing.T, roles ...iamTypes.Role) (*scanHarness, scanResult, error) {
		t.Helper()
		page := iam.ListRolesOutput{Roles: roles}
		fake := &fakeListRoles{pages: map[string]iam.ListRolesOutput{"": page}}
		h := newScanHarness(own, true, false, nil, map[string]*fakeListRoles{own: fake})
		res, _, err := h.src.page(context.Background(), h.ss, "")
		return h, res, err
	}
	role := func(arn string, doc *string) iamTypes.Role {
		return iamTypes.Role{Arn: awsSdk.String(arn), AssumeRolePolicyDocument: doc}
	}
	str := awsSdk.String

	t.Run("one bad role among good roles fails the page and stores nothing", func(t *testing.T) {
		h, _, err := scan(t,
			role("arn:aws:iam::111111111111:role/a", str(good)),
			role(badArn, str("not json")),
			role("arn:aws:iam::111111111111:role/c", str(good)))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse trust policy of role "+badArn+" in account "+own)
		require.NotNil(t, errors.Unwrap(err), "the parse error is wrapped")
		assert.NotEqual(t, codes.Unavailable, status.Code(err), "a parse error is not temporary")
		for k := range h.ss.data {
			assert.NotContains(t, k, trustScanPageKeyPrefix, "a failed page is not stored")
		}
	})

	t.Run("a role with no policy document is not an error", func(t *testing.T) {
		_, res, err := scan(t, role("arn:aws:iam::111111111111:role/a", nil), role("arn:aws:iam::111111111111:role/b", str(good)))
		require.NoError(t, err)
		require.Len(t, res.services, 1)
		assert.Equal(t, "service:lambda.amazonaws.com", res.services[0].id)
	})
}

// Account principals and providers of the same page share one batched skip read,
// and each account goes through the client once.
func TestTrustScanPageBatchesSkipKeysForAccountPrincipals(t *testing.T) {
	peerRoot := "arn:aws:iam::" + testPeerAcct + ":root"
	otherRoot := "arn:aws:iam::" + testOtherAcct + ":root"
	doc := trustDoc(t, allowStmt("sts:AssumeRole", map[string]any{"AWS": []string{peerRoot, otherRoot}}))
	doc2 := trustDoc(t, fedStmt("sts:AssumeRoleWithWebIdentity", peerOIDCARN))
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct, testOtherAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(doc, doc2), testPeerAcct: onePage(), testOtherAcct: onePage()})
	h.assumeErr[testOtherAcct] = stsAccessDenied()
	store := &countingSessionStore{memorySessionStore: newMemorySessionStore()}

	res, _, err := h.src.scanPage(context.Background(), store, "")
	require.NoError(t, err)
	assert.Equal(t, 1, store.skipGetManys)
	assert.Equal(t, 2, store.skipGets, "one read before each of the two writes")
	assert.Equal(t, 1, h.assumed[testPeerAcct])
	assert.Equal(t, 1, h.assumed[testOtherAcct])
	assert.Len(t, res.accountPrincipals, 2)
}

// setFailingSessionStore reads from the memory store and fails every write.
type setFailingSessionStore struct {
	*memorySessionStore
}

func (s *setFailingSessionStore) Set(context.Context, string, []byte, ...sessions.SessionStoreOption) error {
	return errors.New("store write failed")
}

func storedAssume(t *testing.T, ss sessions.SessionStore, accountID string) string {
	t.Helper()
	decision, err := readAccountAssume(context.Background(), ss, accountID)
	require.NoError(t, err)
	return decision
}

// With no stored decision, a permanent assume error and an ok decision that
// another caller stores first, the page fails as Unavailable with the real
// assume error in the message. The stored decision stays ok.
func TestTrustScanLoadClientRaceKeepsAssumeError(t *testing.T) {
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(), testPeerAcct: onePage()})
	assume := stsAccessDenied()
	h.src.iamForAccount = func(ctx context.Context, id string) (iam.ListRolesAPIClient, error) {
		// Another caller stores ok after the first read and before the skip write.
		_, err := storeAccountAssume(ctx, h.ss, id, assumeOK)
		require.NoError(t, err)
		return nil, assume
	}
	client, err := h.src.loadClient(context.Background(), h.ss, testPeerAcct, "")
	require.Error(t, err)
	assert.Nil(t, client)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Contains(t, err.Error(), testPeerAcct)
	assert.Contains(t, err.Error(), errCodeAccessDenied)
	assert.NotContains(t, err.Error(), "%!")
	assert.Equal(t, assumeOK, storedAssume(t, h.ss, testPeerAcct))
}

// With ok already stored, an assume error does not store a skip. The page fails
// as Unavailable through the generic path, and the decision stays ok.
func TestTrustScanLoadClientStoredOKNeverSkips(t *testing.T) {
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(), testPeerAcct: onePage()})
	_, err := storeAccountAssume(context.Background(), h.ss, testPeerAcct, assumeOK)
	require.NoError(t, err)
	h.assumeErr[testPeerAcct] = stsAccessDenied()

	client, err := h.src.loadClient(context.Background(), h.ss, testPeerAcct, assumeOK)
	require.Error(t, err)
	assert.Nil(t, client)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Contains(t, err.Error(), testPeerAcct)
	assert.Equal(t, assumeOK, storedAssume(t, h.ss, testPeerAcct))
}

// A store write error is returned in both branches that store a decision.
func TestTrustScanLoadClientStoreWriteErrorIsReturned(t *testing.T) {
	t.Run("ok after assume success", func(t *testing.T) {
		h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
			map[string]*fakeListRoles{testRoleAcct: onePage(), testPeerAcct: onePage()})
		store := &setFailingSessionStore{newMemorySessionStore()}
		client, err := h.src.loadClient(context.Background(), store, testPeerAcct, "")
		require.Error(t, err)
		assert.Nil(t, client)
		assert.Contains(t, err.Error(), "store write failed")
		assert.Contains(t, err.Error(), testPeerAcct)
	})
	t.Run("skip after permanent assume error", func(t *testing.T) {
		h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
			map[string]*fakeListRoles{testRoleAcct: onePage(), testPeerAcct: onePage()})
		h.assumeErr[testPeerAcct] = stsAccessDenied()
		store := &setFailingSessionStore{newMemorySessionStore()}
		client, err := h.src.loadClient(context.Background(), store, testPeerAcct, "")
		require.Error(t, err)
		assert.Nil(t, client)
		assert.Contains(t, err.Error(), "store write failed")
		assert.Contains(t, err.Error(), testPeerAcct)
		assert.Empty(t, storedAssume(t, store, testPeerAcct))
	})
}
