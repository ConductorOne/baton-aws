package connector

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	samlARN      = "arn:aws:iam::" + testRoleAcct + ":saml-provider/Okta"
	oidcARN      = "arn:aws:iam::" + testRoleAcct + ":oidc-provider/token.actions.githubusercontent.com"
	peerOIDCARN  = "arn:aws:iam::" + testPeerAcct + ":oidc-provider/example.com/oidc"
	otherSAMLARN = "arn:aws:iam::" + testOtherAcct + ":saml-provider/Vendor"
)

func svcStmt(action any, services ...string) map[string]any {
	return allowStmt(action, map[string]any{"Service": services})
}

func fedStmt(action any, federated ...string) map[string]any {
	return allowStmt(action, map[string]any{"Federated": federated})
}

func parseTP(t *testing.T, doc string) trustPrincipals {
	t.Helper()
	tp, err := extractTrustPrincipalsByKind(doc)
	require.NoError(t, err)
	return tp
}

func grantIDsFor(t *testing.T, doc string, scope trustGrantScope) []string {
	t.Helper()
	grants, _ := grantsForTrust(testRole(t), parseTP(t, doc), scope)
	return principalIDs(grants)
}

func TestGrantsForTrustServiceAndProviderKinds(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want []string
	}{
		{
			name: "service string",
			doc:  trustDoc(t, allowStmt("sts:AssumeRole", map[string]any{"Service": "lambda.amazonaws.com"})),
			want: []string{"service_principal=service:lambda.amazonaws.com"},
		},
		{
			name: "service list",
			doc:  trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com", "ec2.amazonaws.com")),
			want: []string{"service_principal=service:ec2.amazonaws.com", "service_principal=service:lambda.amazonaws.com"},
		},
		{
			name: "mixed Service and AWS in one statement",
			doc: trustDoc(t, allowStmt("sts:AssumeRole", map[string]any{
				"Service": "lambda.amazonaws.com",
				"AWS":     "arn:aws:iam::" + testPeerAcct + ":role/peer",
			})),
			want: []string{
				"role=arn:aws:iam::" + testPeerAcct + ":role/peer",
				"service_principal=service:lambda.amazonaws.com",
			},
		},
		{
			name: "SAML ARN",
			doc:  trustDoc(t, fedStmt("sts:AssumeRoleWithSAML", samlARN)),
			want: []string{"identity_provider=" + samlARN},
		},
		{
			name: "OIDC ARN",
			doc:  trustDoc(t, fedStmt("sts:AssumeRoleWithWebIdentity", oidcARN)),
			want: []string{"identity_provider=" + oidcARN},
		},
		{
			name: "bare OIDC name",
			doc:  trustDoc(t, fedStmt("sts:AssumeRoleWithWebIdentity", "cognito-identity.amazonaws.com")),
			want: []string{"identity_provider=federated:cognito-identity.amazonaws.com"},
		},
		{
			name: "Federated list",
			doc:  trustDoc(t, fedStmt("sts:AssumeRoleWithWebIdentity", oidcARN, "accounts.google.com")),
			want: []string{"identity_provider=" + oidcARN, "identity_provider=federated:accounts.google.com"},
		},
		{
			name: "mixed AWS and Federated in separate statements",
			doc: trustDoc(t,
				allowStmt("sts:AssumeRole", awsPrincipal("arn:aws:iam::"+testPeerAcct+":user/u")),
				fedStmt("sts:AssumeRoleWithSAML", samlARN),
			),
			want: []string{"iam_user=arn:aws:iam::" + testPeerAcct + ":user/u", "identity_provider=" + samlARN},
		},
		{
			name: "Service with only WithSAML gives no grant",
			doc:  trustDoc(t, svcStmt("sts:AssumeRoleWithSAML", "lambda.amazonaws.com")),
			want: nil,
		},
		{
			name: "Service with only WithWebIdentity gives no grant",
			doc:  trustDoc(t, svcStmt("sts:AssumeRoleWithWebIdentity", "lambda.amazonaws.com")),
			want: nil,
		},
		{
			name: "SAML provider with only sts:AssumeRole gives no grant",
			doc:  trustDoc(t, fedStmt("sts:AssumeRole", samlARN)),
			want: nil,
		},
		{
			name: "SAML provider with WithWebIdentity gives no grant",
			doc:  trustDoc(t, fedStmt("sts:AssumeRoleWithWebIdentity", samlARN)),
			want: nil,
		},
		{
			name: "OIDC ARN with WithSAML gives no grant",
			doc:  trustDoc(t, fedStmt("sts:AssumeRoleWithSAML", oidcARN)),
			want: nil,
		},
		{
			name: "bare name with WithSAML gives no grant",
			doc:  trustDoc(t, fedStmt("sts:AssumeRoleWithSAML", "cognito-identity.amazonaws.com")),
			want: nil,
		},
		{
			name: "case variants of one service give one grant",
			doc: trustDoc(t,
				svcStmt("sts:AssumeRole", "Lambda.amazonaws.com"),
				svcStmt("sts:AssumeRole", "lambda.amazonaws.com"),
			),
			want: []string{"service_principal=service:lambda.amazonaws.com"},
		},
		{
			name: "wildcard service is skipped",
			doc:  trustDoc(t, svcStmt("sts:AssumeRole", "*")),
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, grantIDsFor(t, tt.doc, allTrustGrants))
		})
	}
}

func TestGrantsForTrustServiceAndProviderShape(t *testing.T) {
	doc := trustDoc(t,
		svcStmt("sts:AssumeRole", "lambda.amazonaws.com"),
		fedStmt("sts:AssumeRoleWithSAML", samlARN),
	)
	role := testRole(t)
	grants, _ := grantsForTrust(role, parseTP(t, doc), allTrustGrants)
	require.Len(t, grants, 2)
	for _, g := range grants {
		assert.True(t, strings.HasSuffix(g.GetEntitlement().GetId(), ":"+roleAssignmentEntitlement), g.GetEntitlement().GetId())
		assert.Empty(t, g.GetAnnotations(), "no GrantExpandable")
		assert.Equal(t, role.GetId().GetResource(), g.GetEntitlement().GetResource().GetId().GetResource())
	}
}

func TestGrantsForTrustOptInGating(t *testing.T) {
	doc := trustDoc(t,
		svcStmt("sts:AssumeRole", "lambda.amazonaws.com"),
		fedStmt("sts:AssumeRoleWithSAML", samlARN),
		allowStmt("sts:AssumeRole", awsPrincipal("arn:aws:iam::"+testPeerAcct+":user/u")),
	)
	roleUser := "iam_user=arn:aws:iam::" + testPeerAcct + ":user/u"

	assert.Equal(t, []string{roleUser}, grantIDsFor(t, doc, trustGrantScope{}), "both off")
	assert.Equal(t, []string{roleUser, "service_principal=service:lambda.amazonaws.com"},
		grantIDsFor(t, doc, trustGrantScope{servicePrincipals: true}), "only service")
	assert.Equal(t, []string{roleUser, "identity_provider=" + samlARN},
		grantIDsFor(t, doc, trustGrantScope{identityProviders: true}), "only provider")
	assert.Len(t, grantIDsFor(t, doc, allTrustGrants), 3)
}

func TestIdentityProviderID(t *testing.T) {
	ref, ok := identityProviderID(" " + samlARN + " ")
	require.True(t, ok)
	assert.Equal(t, samlARN, ref.id)
	assert.Equal(t, providerKindSAML, ref.kind)
	assert.Equal(t, "Okta", ref.name)
	assert.Equal(t, testRoleAcct, ref.accountID)

	ref, ok = identityProviderID("Cognito-Identity.amazonaws.com")
	require.True(t, ok)
	assert.Equal(t, "federated:cognito-identity.amazonaws.com", ref.id)
	assert.Equal(t, providerKindOIDC, ref.kind)
	assert.Empty(t, ref.accountID)

	for _, bad := range []string{"", "*", "arn:aws:iam::" + testRoleAcct + ":role/x", "arn:aws:s3:::bucket", "arn:bad"} {
		_, ok := identityProviderID(bad)
		assert.False(t, ok, bad)
	}
}

func TestServicePrincipalID(t *testing.T) {
	id, ok := servicePrincipalID(" Lambda.amazonaws.com ")
	require.True(t, ok)
	assert.Equal(t, "service:lambda.amazonaws.com", id)
	_, ok = servicePrincipalID("")
	assert.False(t, ok)
	_, ok = servicePrincipalID("*.amazonaws.com")
	assert.False(t, ok)
}

func scanDocs(t *testing.T, docs ...string) []string { t.Helper(); return docs }

func TestScanTrustDedupeAcrossRolesAndAccounts(t *testing.T) {
	lambda := trustDoc(t, svcStmt("sts:AssumeRole", "lambda.amazonaws.com"))
	lambdaUpper := trustDoc(t, svcStmt("sts:AssumeRole", "Lambda.amazonaws.com"))
	accounts := []scannedAccount{
		{id: testRoleAcct, trustDoc: scanDocs(t, lambda, lambda, lambda, trustDoc(t, fedStmt("sts:AssumeRoleWithSAML", samlARN)))},
		{id: testPeerAcct, trustDoc: scanDocs(t, lambdaUpper, lambda, trustDoc(t, fedStmt("sts:AssumeRoleWithSAML", samlARN)))},
	}
	res, err := scanTrust(accounts, accountParents{})
	require.NoError(t, err)
	require.Len(t, res.services, 1, "one resource for 5 roles in 2 accounts and case variants")
	assert.Equal(t, "service:lambda.amazonaws.com", res.services[0].id)
	assert.Equal(t, "lambda.amazonaws.com", res.services[0].name, "display name is the lower-case name")
	require.Len(t, res.providers, 1)
}

func TestScanTrustCaseVariantsMatchGrantIDs(t *testing.T) {
	doc := trustDoc(t, svcStmt("sts:AssumeRole", "Lambda.amazonaws.com"))
	doc2 := trustDoc(t, svcStmt("sts:AssumeRole", "LAMBDA.amazonaws.com"))
	res, err := scanTrust([]scannedAccount{{id: testRoleAcct, trustDoc: []string{doc, doc2}}}, accountParents{})
	require.NoError(t, err)
	require.Len(t, res.services, 1)
	assert.Equal(t, "lambda.amazonaws.com", res.services[0].name, "display name is the lower-case name")
	resources, _, err := servicePrincipalResources(res.services)
	require.NoError(t, err)
	require.Len(t, resources, 1)

	for _, d := range []string{doc, doc2} {
		ids := grantIDsFor(t, d, allTrustGrants)
		require.Len(t, ids, 1)
		assert.Equal(t, "service_principal="+resources[0].GetId().GetResource(), ids[0])
	}
}

func TestScanTrustProviderParents(t *testing.T) {
	docs := []string{trustDoc(t,
		fedStmt("sts:AssumeRoleWithSAML", samlARN, otherSAMLARN),
		fedStmt("sts:AssumeRoleWithWebIdentity", peerOIDCARN, "cognito-identity.amazonaws.com"),
	)}
	accounts := []scannedAccount{{id: testRoleAcct, trustDoc: docs}}

	t.Run("account_iam mode", func(t *testing.T) {
		parents := accountParents{
			resourceType: resourceTypeAccountIam,
			ids:          map[string]bool{testRoleAcct: true, testPeerAcct: true},
		}
		m := scanByID(t, accounts, parents)
		require.Len(t, m, 4)
		assert.Equal(t, resourceTypeAccountIam, m[samlARN].parentType)
		assert.Equal(t, testRoleAcct, m[samlARN].parentAccountID)
		assert.Equal(t, testPeerAcct, m[peerOIDCARN].parentAccountID, "provider of another synced account")
		assert.Nil(t, m[otherSAMLARN].parentType, "provider in an unsynced account is emitted with no parent")
		assert.Nil(t, m["federated:cognito-identity.amazonaws.com"].parentType, "bare name has no parent")
	})

	t.Run("account mode", func(t *testing.T) {
		parents := accountParents{resourceType: resourceTypeAccount, ids: map[string]bool{testRoleAcct: true}}
		m := scanByID(t, accounts, parents)
		assert.Equal(t, resourceTypeAccount, m[samlARN].parentType)
		assert.Nil(t, m[peerOIDCARN].parentType)
	})

	t.Run("single-account mode", func(t *testing.T) {
		m := scanByID(t, accounts, accountParents{})
		require.Len(t, m, 4)
		for id, p := range m {
			assert.Nil(t, p.parentType, id)
		}
	})
}

func TestIdentityProviderResources(t *testing.T) {
	providers := []scannedProvider{
		{providerRef: providerRef{id: samlARN, kind: providerKindSAML, arn: samlARN, name: "Okta", accountID: testRoleAcct},
			parentType: resourceTypeAccountIam, parentAccountID: testRoleAcct},
		{providerRef: providerRef{id: "federated:accounts.google.com", kind: providerKindOIDC, name: "accounts.google.com"}},
	}
	resources, _, err := identityProviderResources(providers)
	require.NoError(t, err)
	require.Len(t, resources, 2)

	assert.Equal(t, samlARN, resources[0].GetId().GetResource())
	assert.Equal(t, resourceTypeIdentityProvider.Id, resources[0].GetId().GetResourceType())
	require.NotNil(t, resources[0].GetParentResourceId())
	assert.Equal(t, resourceTypeAccountIam.Id, resources[0].GetParentResourceId().GetResourceType())
	assert.Equal(t, testRoleAcct, resources[0].GetParentResourceId().GetResource())
	assert.Nil(t, resources[1].GetParentResourceId())

	// Every grant principal ID matches an emitted resource ID.
	emitted := map[string]bool{}
	for _, r := range resources {
		emitted["identity_provider="+r.GetId().GetResource()] = true
	}
	doc := trustDoc(t,
		fedStmt("sts:AssumeRoleWithSAML", samlARN),
		fedStmt("sts:AssumeRoleWithWebIdentity", "Accounts.Google.com"),
	)
	for _, id := range grantIDsFor(t, doc, allTrustGrants) {
		assert.True(t, emitted[id], id)
	}
}

func TestServicePrincipalResources(t *testing.T) {
	resources, _, err := servicePrincipalResources([]serviceRef{{id: "service:lambda.amazonaws.com", name: "lambda.amazonaws.com"}})
	require.NoError(t, err)
	require.Len(t, resources, 1)
	r := resources[0]
	assert.Equal(t, "service_principal", r.GetId().GetResourceType())
	assert.Nil(t, r.GetParentResourceId())
	assert.Equal(t, "lambda.amazonaws.com", r.GetDisplayName())
}

func TestNewTypesAreOptInAndNotChildren(t *testing.T) {
	for _, rt := range []*v2.ResourceType{resourceTypeServicePrincipal, resourceTypeIdentityProvider} {
		var optIn, skip bool
		for _, a := range rt.GetAnnotations() {
			switch {
			case a.MessageIs(&v2.OptInRequired{}):
				optIn = true
			case a.MessageIs(&v2.SkipEntitlementsAndGrants{}):
				skip = true
			}
		}
		assert.True(t, optIn, rt.Id)
		assert.True(t, skip, rt.Id)
		assert.Equal(t, []v2.ResourceType_Trait{v2.ResourceType_TRAIT_APP}, rt.GetTraits())
	}
	// account.go and account_iam.go must not add child types for the new types.
	for _, file := range []string{"account.go", "account_iam.go"} {
		b, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.NotContains(t, string(b), "resourceTypeServicePrincipal", file)
		assert.NotContains(t, string(b), "resourceTypeIdentityProvider", file)
	}
}

func TestCapabilitiesFileMatchesBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the connector")
	}
	root, err := filepath.Abs("../..")
	require.NoError(t, err)
	bin := filepath.Join(t.TempDir(), "connector")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "./cmd/baton-aws")
	build.Dir = root
	out, err := build.CombinedOutput()
	require.NoError(t, err, string(out))

	run := exec.CommandContext(t.Context(), bin, "capabilities")
	run.Dir = root
	got, err := run.Output()
	require.NoError(t, err)
	want, err := os.ReadFile(filepath.Join(root, "baton_capabilities.json"))
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got), "regenerate baton_capabilities.json")
}

func scanByID(t *testing.T, accounts []scannedAccount, parents accountParents) map[string]scannedProvider {
	t.Helper()
	res, err := scanTrust(accounts, parents)
	require.NoError(t, err)
	m := map[string]scannedProvider{}
	for _, p := range res.providers {
		m[p.id] = p
	}
	return m
}

func TestScanTrustNamesDoNotDependOnPageOrder(t *testing.T) {
	svcA := trustDoc(t, svcStmt("sts:AssumeRole", "EC2.amazonaws.com"))
	svcB := trustDoc(t, svcStmt("sts:AssumeRole", "ec2.amazonaws.com"))
	provA := trustDoc(t, fedStmt("sts:AssumeRoleWithWebIdentity", "Cognito-Identity.amazonaws.com"))
	provB := trustDoc(t, fedStmt("sts:AssumeRoleWithWebIdentity", "cognito-identity.amazonaws.com"))
	for _, order := range [][]string{{svcA, svcB, provA, provB}, {svcB, svcA, provB, provA}} {
		res, err := scanTrust([]scannedAccount{{id: testRoleAcct, trustDoc: order}}, accountParents{})
		require.NoError(t, err)
		require.Len(t, res.services, 1)
		assert.Equal(t, "service:ec2.amazonaws.com", res.services[0].id)
		assert.Equal(t, "ec2.amazonaws.com", res.services[0].name)
		require.Len(t, res.providers, 1)
		assert.Equal(t, "federated:cognito-identity.amazonaws.com", res.providers[0].id)
		assert.Equal(t, "cognito-identity.amazonaws.com", res.providers[0].name)
	}
}

func TestScanTrustParseErrorFailsTheScan(t *testing.T) {
	_, err := scanTrust([]scannedAccount{{id: testRoleAcct, trustDoc: []string{"not json"}}}, accountParents{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), testRoleAcct)
}
