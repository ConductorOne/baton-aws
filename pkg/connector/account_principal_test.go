package connector

import (
	"context"
	"os"
	"sort"
	"testing"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	awsOrgs "github.com/aws/aws-sdk-go-v2/service/organizations"
	orgTypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rootARN(acct string) string      { return "arn:aws:iam::" + acct + ":root" }
func rootARNIn(p, acct string) string { return "arn:" + p + ":iam::" + acct + ":root" }

func rootDoc(t *testing.T, action string, principals ...string) string {
	t.Helper()
	return trustDoc(t, allowStmt(action, awsPrincipal(principals...)))
}

// namedOrgs lists accounts with names, so the plan can read the names.
type namedOrgs struct{ accounts map[string]string }

func (f *namedOrgs) ListAccounts(_ context.Context, _ *awsOrgs.ListAccountsInput, _ ...func(*awsOrgs.Options)) (*awsOrgs.ListAccountsOutput, error) {
	out := &awsOrgs.ListAccountsOutput{}
	ids := make([]string, 0, len(f.accounts))
	for id := range f.accounts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		out.Accounts = append(out.Accounts, orgTypes.Account{Id: awsSdk.String(id), Name: awsSdk.String(f.accounts[id])})
	}
	return out, nil
}

func principalsByID(pages []scanPage) (map[string]scannedAccountPrincipal, int) {
	m := map[string]scannedAccountPrincipal{}
	total := 0
	for _, p := range pages {
		for _, ap := range p.result.accountPrincipals {
			m[ap.id] = ap
			total++
		}
	}
	return m, total
}

func TestAccountPrincipalID(t *testing.T) {
	tests := []struct {
		name, value, partition, want string
		ok                           bool
	}{
		{"root", rootARN(testPeerAcct), "aws", rootARN(testPeerAcct), true},
		{"bare", testPeerAcct, "aws", rootARN(testPeerAcct), true},
		{"bare takes the role partition", testPeerAcct, "aws-cn", rootARNIn("aws-cn", testPeerAcct), true},
		{"bare in govcloud", testPeerAcct, "aws-us-gov", rootARNIn("aws-us-gov", testPeerAcct), true},
		{"root keeps its own partition", rootARNIn("aws-cn", testPeerAcct), "aws", rootARNIn("aws-cn", testPeerAcct), true},
		{"bare with spaces", " " + testPeerAcct + " ", "aws", rootARN(testPeerAcct), true},
		{"empty partition falls back", testPeerAcct, "", rootARN(testPeerAcct), true},
		{"role ARN", "arn:aws:iam::" + testPeerAcct + ":role/x", "aws", "", false},
		{"short number", "12345", "aws", "", false},
		{"letters", "11111111111a", "aws", "", false},
		{"wildcard", "arn:aws:iam::*:root", "aws", "", false},
		{"sts root", "arn:aws:sts::" + testPeerAcct + ":root", "aws", "", false},
		{"empty", "", "aws", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ref, ok := accountPrincipalID(tt.value, tt.partition)
			assert.Equal(t, tt.ok, ok)
			if ok {
				assert.Equal(t, tt.want, ref.id)
			}
		})
	}
}

func TestClassifyAccountPrincipals(t *testing.T) {
	tp := trustPrincipals{assumeRoleAWS: []string{rootARN(testPeerAcct), testPeerAcct, " " + testPeerAcct, "*"}}
	refs, skips := classifyTrustPrincipals(tp, "aws", true)
	require.Len(t, refs, 1, ":root and the bare ID of one account give one ref")
	assert.Equal(t, "account_principal", refs[0].resourceType.Id)
	assert.Equal(t, rootARN(testPeerAcct), refs[0].id)
	assert.Equal(t, skipCounts{Wildcard: 1}, skips)

	refs, skips = classifyTrustPrincipals(tp, "aws", false)
	assert.Empty(t, refs, "opt-in off: no ref")
	assert.Equal(t, skipCounts{Wildcard: 1, Unsupported: 3}, skips, "opt-in off: counted as before")
}

func TestGrantsForAccountPrincipals(t *testing.T) {
	doc := trustDoc(t,
		allowStmt("sts:AssumeRole", awsPrincipal(rootARN(testPeerAcct), testPeerAcct, testOtherAcct)),
		allowStmt("sts:AssumeRoleWithSAML", awsPrincipal(rootARN("333333333333"))),
	)
	scope := trustGrantScope{accountPrincipals: true}
	role := testRole(t)
	grants, skips := grantsForTrust(role, parseTP(t, doc), scope)
	assert.Equal(t, []string{
		"account_principal=" + rootARN(testPeerAcct),
		"account_principal=" + rootARN(testOtherAcct),
	}, principalIDs(grants))
	assert.Zero(t, skips.total())
	for _, g := range grants {
		assert.Equal(t, roleAssignmentEntitlement, g.GetEntitlement().GetId()[len(g.GetEntitlement().GetId())-len(roleAssignmentEntitlement):])
		assert.Empty(t, g.GetAnnotations(), "no GrantExpandable")
	}

	t.Run("opt-in off", func(t *testing.T) {
		grants, skips := grantsForTrust(role, parseTP(t, doc), trustGrantScope{})
		assert.Empty(t, grants)
		assert.Equal(t, 3, skips.Unsupported, ":root and bare IDs still counted as unsupported (SAML-only root is not in assumeRoleAWS)")
	})

	t.Run("pairing", func(t *testing.T) {
		d := rootDoc(t, "sts:AssumeRoleWithSAML", rootARN(testPeerAcct))
		assert.Empty(t, grantIDsFor(t, d, allTrustGrants))
	})

	t.Run("bare ID takes the partition of the role", func(t *testing.T) {
		cnRole, err := newRoleResourceForTest("arn:aws-cn:iam::" + testRoleAcct + ":role/target")
		require.NoError(t, err)
		grants, _ := grantsForTrust(cnRole, parseTP(t, rootDoc(t, "sts:AssumeRole", testPeerAcct)), scope)
		assert.Equal(t, []string{"account_principal=" + rootARNIn("aws-cn", testPeerAcct)}, principalIDs(grants))
	})
}

func TestAccountPrincipalResources(t *testing.T) {
	rs, err := accountPrincipalResources([]scannedAccountPrincipal{
		{accountPrincipalRef: accountPrincipalRef{id: rootARN(testPeerAcct), accountID: testPeerAcct}, parentType: resourceTypeAccountIam, name: "prod", synced: true},
		{accountPrincipalRef: accountPrincipalRef{id: rootARN(testOtherAcct), accountID: testOtherAcct}},
		{accountPrincipalRef: accountPrincipalRef{id: rootARN("333333333333"), accountID: "333333333333"}, name: "vendor"},
		{accountPrincipalRef: accountPrincipalRef{id: rootARN("444444444444"), accountID: "444444444444"}, synced: true},
	})
	require.NoError(t, err)
	require.Len(t, rs, 4)

	r := rs[0]
	assert.Equal(t, "prod (root)", r.GetDisplayName())
	assert.Equal(t, "account_principal", r.GetId().GetResourceType())
	assert.Equal(t, "account_iam", r.GetParentResourceId().GetResourceType())
	assert.Equal(t, testPeerAcct, r.GetParentResourceId().GetResource())
	ut := userTraitOf(t, r)
	assert.Equal(t, v2.UserTrait_ACCOUNT_TYPE_SYSTEM, ut.GetAccountType())
	assert.Equal(t, v2.Status_RESOURCE_STATUS_ENABLED, resourceSdk.GetStatus(r).GetStatus())
	assert.Equal(t, rootARN(testPeerAcct), ut.GetLogin())
	assert.Empty(t, ut.GetEmails())
	prof := resourceSdk.GetProfile(r).AsMap()
	assert.Equal(t, testPeerAcct, prof["aws_account_id"])
	assert.Equal(t, "prod", prof["aws_account_name"])
	assert.Equal(t, "root", prof["aws_principal_kind"])
	assert.Equal(t, true, prof["aws_account_synced"])

	assert.Equal(t, testOtherAcct+" (external)", rs[1].GetDisplayName())
	assert.Nil(t, rs[1].GetParentResourceId())
	assert.NotContains(t, resourceSdk.GetProfile(rs[1]).AsMap(), "aws_account_name")
	assert.Equal(t, false, resourceSdk.GetProfile(rs[1]).AsMap()["aws_account_synced"])
	assert.Equal(t, "vendor (external)", rs[2].GetDisplayName())
	assert.Equal(t, "444444444444 (root)", rs[3].GetDisplayName(), "synced, no name: falls back to the ID")
}

func TestAccountPrincipalTypeIsOptInUser(t *testing.T) {
	var optIn, skip, child bool
	for _, a := range resourceTypeAccountPrincipal.GetAnnotations() {
		switch {
		case a.MessageIs(&v2.OptInRequired{}):
			optIn = true
		case a.MessageIs(&v2.SkipEntitlementsAndGrants{}):
			skip = true
		case a.MessageIs(&v2.ChildResourceType{}):
			child = true
		}
	}
	assert.True(t, optIn)
	assert.True(t, skip)
	assert.False(t, child)
	assert.Equal(t, []v2.ResourceType_Trait{v2.ResourceType_TRAIT_USER}, resourceTypeAccountPrincipal.GetTraits())
	for _, file := range []string{"account.go", "account_iam.go"} {
		b, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.NotContains(t, string(b), "resourceTypeAccountPrincipal", file, "no ChildResourceType on the account types")
	}
}

func accountScan(t *testing.T, crossAccount, orgs bool, ownID string, org map[string]string, clients map[string]*fakeListRoles) []scanPage {
	t.Helper()
	h := newScanHarness(ownID, crossAccount, orgs, nil, clients)
	h.src.orgs = &namedOrgs{accounts: org}
	h.src.needOwnAccount = true
	return h.drive(t, "s1")
}

func TestScanAccountPrincipalsAccountIAMMode(t *testing.T) {
	org := map[string]string{testRoleAcct: "main", testPeerAcct: "prod", "333333333333": "unused"}
	clients := map[string]*fakeListRoles{
		testRoleAcct:   onePage(rootDoc(t, "sts:AssumeRole", rootARN(testPeerAcct), testOtherAcct, rootARN(testRoleAcct))),
		testPeerAcct:   onePage(rootDoc(t, "sts:AssumeRole", testPeerAcct)),
		"333333333333": onePage(),
	}
	pages := accountScan(t, true, true, testRoleAcct, org, clients)
	m, total := principalsByID(pages)
	require.Len(t, m, 3, "only the three named accounts, not the 3 synced ones")
	assert.Equal(t, 4, total, "peer account is named on 2 roles of 2 pages: emitted again on a later page")

	peer := m[rootARN(testPeerAcct)]
	assert.Equal(t, resourceTypeAccountIam, peer.parentType)
	assert.True(t, peer.synced)
	assert.Equal(t, "prod", peer.name)

	own := m[rootARN(testRoleAcct)]
	assert.Equal(t, resourceTypeAccountIam, own.parentType, "own account in Organizations mode gets its parent")
	assert.Equal(t, "main", own.name)

	ext := m[rootARN(testOtherAcct)]
	assert.Nil(t, ext.parentType, "external account: no parent")
	assert.False(t, ext.synced)
	assert.Empty(t, ext.name)
}

func TestScanAccountPrincipalsAccountMode(t *testing.T) {
	clients := map[string]*fakeListRoles{testRoleAcct: onePage(rootDoc(t, "sts:AssumeRole", testRoleAcct, rootARN(testPeerAcct)))}
	pages := accountScan(t, false, true, testRoleAcct, map[string]string{testRoleAcct: "main"}, clients)
	m, _ := principalsByID(pages)
	require.Len(t, m, 2)
	assert.Equal(t, resourceTypeAccount, m[rootARN(testRoleAcct)].parentType)
	assert.True(t, m[rootARN(testRoleAcct)].synced)
	assert.Nil(t, m[rootARN(testPeerAcct)].parentType, "roles of the peer account are not read in this mode")
	assert.False(t, m[rootARN(testPeerAcct)].synced)
}

func TestScanAccountPrincipalsSingleAccountMode(t *testing.T) {
	clients := map[string]*fakeListRoles{testRoleAcct: onePage(rootDoc(t, "sts:AssumeRole", rootARN(testRoleAcct), testPeerAcct))}
	pages := accountScan(t, false, false, testRoleAcct, nil, clients)
	m, _ := principalsByID(pages)
	require.Len(t, m, 2)
	own := m[rootARN(testRoleAcct)]
	assert.Nil(t, own.parentType, "no account resource in single-account mode")
	assert.True(t, own.synced, "the own account is read")
	assert.Nil(t, m[rootARN(testPeerAcct)].parentType)
	assert.False(t, m[rootARN(testPeerAcct)].synced)
}

// The display name of the own account does not depend on the session cache, so
// it does not depend on the order of the resource types.
func TestScanAccountPrincipalsNameIgnoresSessionCache(t *testing.T) {
	for _, alias := range []string{"", "my-alias"} {
		t.Run("alias="+alias, func(t *testing.T) {
			clients := map[string]*fakeListRoles{testRoleAcct: onePage(rootDoc(t, "sts:AssumeRole", rootARN(testRoleAcct), testPeerAcct))}
			h := newScanHarness(testRoleAcct, false, false, nil, clients)
			h.src.orgs = &namedOrgs{}
			h.src.needOwnAccount = true
			if alias != "" {
				setCachedAccountName(context.Background(), h.ss, testRoleAcct, alias)
				setCachedAccountName(context.Background(), h.ss, testPeerAcct, "peer-alias")
			}
			m, _ := principalsByID(h.drive(t, "s1"))
			own := m[rootARN(testRoleAcct)]
			assert.Empty(t, own.name, "no ListAccounts name: the display name falls back to the ID")
			assert.Equal(t, testRoleAcct+" (root)", accountPrincipalDisplayName(own.name, own.accountID, own.synced))
			peer := m[rootARN(testPeerAcct)]
			assert.Equal(t, testPeerAcct+" (external)", accountPrincipalDisplayName(peer.name, peer.accountID, peer.synced))
		})
	}
}

func TestScanAccountPrincipalsUnreachableAccountIsExternal(t *testing.T) {
	clients := map[string]*fakeListRoles{testRoleAcct: onePage(rootDoc(t, "sts:AssumeRole", rootARN(testPeerAcct)))}
	h := newScanHarness(testRoleAcct, true, true, nil, clients)
	h.src.orgs = &namedOrgs{accounts: map[string]string{testRoleAcct: "main", testPeerAcct: "prod"}}
	h.src.needOwnAccount = true
	h.assumeErr[testPeerAcct] = stsAccessDenied()
	pages := h.drive(t, "s1")
	m, _ := principalsByID(pages)
	p := m[rootARN(testPeerAcct)]
	assert.Nil(t, p.parentType, "the connector cannot assume into the account")
	assert.False(t, p.synced)
	assert.Equal(t, "prod", p.name, "a name from ListAccounts is still used")
}

func TestScanAccountPrincipalsPartitions(t *testing.T) {
	for _, partition := range []string{"aws-cn", "aws-us-gov"} {
		t.Run(partition, func(t *testing.T) {
			own := newTestPage(partition, testRoleAcct, rootDoc(t, "sts:AssumeRole", testPeerAcct, rootARNIn(partition, testOtherAcct)))
			clients := map[string]*fakeListRoles{testRoleAcct: {pages: map[string]iam.ListRolesOutput{"": own}}}
			pages := accountScan(t, false, false, testRoleAcct, nil, clients)
			m, _ := principalsByID(pages)
			require.Len(t, m, 2)
			assert.Contains(t, m, rootARNIn(partition, testPeerAcct), "bare ID takes the role partition")
			assert.Contains(t, m, rootARNIn(partition, testOtherAcct))
			assert.Equal(t, testPeerAcct, m[rootARNIn(partition, testPeerAcct)].accountID)
		})
	}
}

func TestRootAndBareAccountInAWSCNGiveOnePrincipalAndGrant(t *testing.T) {
	const partition = "aws-cn"
	doc := rootDoc(t, "sts:AssumeRole", rootARNIn(partition, testPeerAcct), testPeerAcct)
	want := rootARNIn(partition, testPeerAcct)

	own := newTestPage(partition, testRoleAcct, doc)
	clients := map[string]*fakeListRoles{testRoleAcct: {pages: map[string]iam.ListRolesOutput{"": own}}}
	m, total := principalsByID(accountScan(t, false, false, testRoleAcct, nil, clients))
	require.Len(t, m, 1)
	assert.Equal(t, 1, total, "one account principal in the scan")
	assert.Contains(t, m, want)

	role, err := newRoleResourceForTest("arn:" + partition + ":iam::" + testRoleAcct + ":role/target")
	require.NoError(t, err)
	grants, _ := grantsForTrust(role, parseTP(t, doc), trustGrantScope{accountPrincipals: true})
	assert.Equal(t, []string{"account_principal=" + want}, principalIDs(grants), "one grant")
}

func TestScanAccountPrincipalsPairingAndWildcards(t *testing.T) {
	clients := map[string]*fakeListRoles{testRoleAcct: onePage(
		rootDoc(t, "sts:AssumeRoleWithSAML", rootARN(testPeerAcct)),
		rootDoc(t, "sts:AssumeRole", "*", "arn:aws:iam::*:root"),
	)}
	m, _ := principalsByID(accountScan(t, false, false, testRoleAcct, nil, clients))
	assert.Empty(t, m)
}

func TestScanAccountPrincipalsEachOnceAcrossListRolesPages(t *testing.T) {
	clients := map[string]*fakeListRoles{testRoleAcct: {pages: map[string]iam.ListRolesOutput{
		"":   rolesPage("m1", rootDoc(t, "sts:AssumeRole", rootARN(testPeerAcct))),
		"m1": rolesPage("", rootDoc(t, "sts:AssumeRole", testPeerAcct, rootARN(testOtherAcct))),
	}}}
	pages := accountScan(t, false, false, testRoleAcct, nil, clients)
	for _, p := range pages {
		seen := map[string]bool{}
		for _, ap := range p.result.accountPrincipals {
			assert.False(t, seen[ap.id], "one resource for each principal in a page")
			seen[ap.id] = true
		}
	}
	m, _ := principalsByID(pages)
	assert.Len(t, m, 2)
}

func TestScanRoleAndUserARNsInExternalAccountsStillEmitted(t *testing.T) {
	doc := trustDoc(t, allowStmt("sts:AssumeRole", awsPrincipal(
		"arn:aws:iam::"+testOtherAcct+":role/vendor",
		"arn:aws:iam::"+testOtherAcct+":user/vendor",
		rootARN(testOtherAcct),
	)))
	ids := grantIDsFor(t, doc, allTrustGrants)
	assert.Equal(t, []string{
		"account_principal=" + rootARN(testOtherAcct),
		"iam_user=arn:aws:iam::" + testOtherAcct + ":user/vendor",
		"role=arn:aws:iam::" + testOtherAcct + ":role/vendor",
	}, ids, "no account filter on role and user ARNs")
}

func TestScanAccountPrincipalsOptInOffNoOwnAccountCall(t *testing.T) {
	clients := map[string]*fakeListRoles{testRoleAcct: onePage()}
	h := newScanHarness(testRoleAcct, false, false, nil, clients)
	called := 0
	h.src.callerAccount = func(context.Context) (string, error) { called++; return testRoleAcct, nil }
	h.drive(t, "s1")
	assert.Zero(t, called, "single-account scan without account principals makes no STS call")
}

func newRoleResourceForTest(roleARN string) (*v2.Resource, error) {
	return resourceSdk.NewRoleResource("target", resourceTypeRole, roleARN, nil)
}

func userTraitOf(t *testing.T, r *v2.Resource) *v2.UserTrait {
	t.Helper()
	ut, err := resourceSdk.GetUserTrait(r)
	require.NoError(t, err)
	return ut
}

// In Organizations mode without cross-account IAM the plan reads ListAccounts
// for names only. The name must be the same on every page and must not depend
// on the session cache, which the test leaves empty (nil store).
func TestScanAccountPrincipalsOrgsModeNamesOnEveryPage(t *testing.T) {
	d1 := rootDoc(t, "sts:AssumeRole", testRoleAcct)
	d2 := rootDoc(t, "sts:AssumeRole", rootARN(testRoleAcct), rootARN(testPeerAcct))
	d3 := rootDoc(t, "sts:AssumeRole", testRoleAcct)
	own := &fakeListRoles{pages: map[string]iam.ListRolesOutput{
		"":   rolesPage("m1", d1),
		"m1": rolesPage("m2", d2),
		"m2": rolesPage("", d3),
	}}
	clients := map[string]*fakeListRoles{testRoleAcct: own}
	org := map[string]string{testRoleAcct: "main", testPeerAcct: "prod"}
	pages := accountScan(t, false, true, testRoleAcct, org, clients)
	require.Len(t, pages, 3)

	for i, p := range pages {
		for _, ap := range p.result.accountPrincipals {
			if ap.accountID == testRoleAcct {
				assert.Equal(t, "main", ap.name, "page %d: the own account name is known", i)
				assert.Equal(t, "main (root)", accountPrincipalDisplayName(ap.name, ap.accountID, ap.synced), "page %d", i)
				assert.Equal(t, resourceTypeAccount, ap.parentType)
			}
			if ap.accountID == testPeerAcct {
				assert.Equal(t, "prod (external)", accountPrincipalDisplayName(ap.name, ap.accountID, ap.synced), "page %d", i)
			}
		}
	}
	m, total := principalsByID(pages)
	require.Len(t, m, 2)
	assert.Equal(t, 4, total, "the own account is named on every page")

	// A second sync gives the same names.
	again := accountScan(t, false, true, testRoleAcct, org, clients)
	m2, _ := principalsByID(again)
	assert.Equal(t, m[rootARN(testRoleAcct)].name, m2[rootARN(testRoleAcct)].name)
}

// With account principals off, Organizations mode without cross-account IAM
// does not call ListAccounts in the trust scan, as before.
func TestScanOrgsModeNoListAccountsWhenAccountPrincipalsOff(t *testing.T) {
	clients := map[string]*fakeListRoles{testRoleAcct: onePage(rootDoc(t, "sts:AssumeRole", testRoleAcct))}
	h := newScanHarness(testRoleAcct, false, true, nil, clients)
	counter := &countingOrgs{}
	h.src.orgs = counter
	h.drive(t, "s1")
	assert.Zero(t, counter.calls)
}

type countingOrgs struct{ calls int }

func (c *countingOrgs) ListAccounts(context.Context, *awsOrgs.ListAccountsInput, ...func(*awsOrgs.Options)) (*awsOrgs.ListAccountsOutput, error) {
	c.calls++
	return &awsOrgs.ListAccountsOutput{}, nil
}

// A temporary assume error fails the page, so a short outage cannot make the
// account external.
func TestScanAccountPrincipalsTemporaryAssumeErrorFailsThePage(t *testing.T) {
	clients := map[string]*fakeListRoles{testRoleAcct: onePage(rootDoc(t, "sts:AssumeRole", rootARN(testPeerAcct)))}
	h := newScanHarness(testRoleAcct, true, true, nil, clients)
	h.src.orgs = &namedOrgs{accounts: map[string]string{testRoleAcct: "main", testPeerAcct: "prod"}}
	h.src.needOwnAccount = true
	h.assumeErr[testPeerAcct] = wrapAsOperationError(sts.ServiceID, "AssumeRole",
		&smithy.GenericAPIError{Code: "Throttling", Message: "rate exceeded"})
	_, _, err := h.src.page(context.Background(), h.ss, "")
	require.Error(t, err, "a temporary assume error must not decide that the account is external")
}

// A permanent assume error other than AccessDenied skips the account: the account
// principal is external and the sync does not fail.
func TestScanAccountPrincipalsPermanentAssumeErrorIsExternal(t *testing.T) {
	clients := map[string]*fakeListRoles{testRoleAcct: onePage(rootDoc(t, "sts:AssumeRole", rootARN(testPeerAcct)))}
	h := newScanHarness(testRoleAcct, true, true, nil, clients)
	h.src.orgs = &namedOrgs{accounts: map[string]string{testRoleAcct: "main", testPeerAcct: "prod"}}
	h.src.needOwnAccount = true
	h.assumeErr[testPeerAcct] = wrapAsOperationError(sts.ServiceID, "AssumeRole",
		&smithy.GenericAPIError{Code: "RegionDisabledException", Message: "off"})
	m, _ := principalsByID(h.drive(t, "s1"))
	p := m[rootARN(testPeerAcct)]
	assert.Nil(t, p.parentType)
	assert.False(t, p.synced)
}
