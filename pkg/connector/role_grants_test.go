package connector

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"sync"
	"testing"
	"time"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	iamTypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const (
	testRoleAcct  = "111111111111"
	testPeerAcct  = "222222222222"
	testOtherAcct = "999999999999"
)

func trustDoc(t *testing.T, statements ...map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": statements})
	require.NoError(t, err)
	return url.QueryEscape(string(b))
}

func allowStmt(action any, principal any) map[string]any {
	return map[string]any{"Effect": "Allow", "Action": action, "Principal": principal}
}

func awsPrincipal(arns ...string) map[string]any {
	return map[string]any{"AWS": arns}
}

func testRole(t *testing.T) *v2.Resource {
	t.Helper()
	r, err := resourceSdk.NewRoleResource("target", resourceTypeRole,
		"arn:aws:iam::"+testRoleAcct+":role/target", nil)
	require.NoError(t, err)
	return r
}

func principalIDs(grants []*v2.Grant) []string {
	var out []string
	for _, g := range grants {
		out = append(out, g.GetPrincipal().GetId().GetResourceType()+"="+g.GetPrincipal().GetId().GetResource())
	}
	sort.Strings(out)
	return out
}

func TestHasAssumeRoleAction(t *testing.T) {
	tests := []struct {
		name    string
		actions Action
		want    bool
	}{
		{"AssumeRole", Action{"sts:AssumeRole"}, true},
		{"AssumeRoleWithSAML", Action{"sts:AssumeRoleWithSAML"}, true},
		{"AssumeRoleWithWebIdentity", Action{"sts:AssumeRoleWithWebIdentity"}, true},
		{"service wildcard", Action{"sts:*"}, true},
		{"global wildcard", Action{"*"}, true},
		{"prefix wildcard", Action{"sts:AssumeRole*"}, true},
		{"short prefix wildcard", Action{"sts:Assume*"}, true},
		{"question mark", Action{"sts:AssumeRol?"}, true},
		{"lower case", Action{"sts:assumerole"}, true},
		{"upper case", Action{"STS:ASSUMEROLE"}, true},
		{"mixed list", Action{"sts:TagSession", "sts:AssumeRole"}, true},
		{"wildcard in the middle", Action{"sts:*Role"}, true},
		{"tag session only", Action{"sts:TagSession"}, false},
		{"other service wildcard", Action{"s3:*"}, false},
		{"set context only", Action{"sts:SetSourceIdentity"}, false},
		{"question mark too short", Action{"sts:AssumeRo?"}, false},
		{"empty", Action{}, false},
		{"empty string", Action{""}, false},
		{"nil", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, hasAssumeRoleAction(tt.actions))
		})
	}
}

func TestExtractTrustPrincipalsByKind_DocumentShapes(t *testing.T) {
	user := "arn:aws:iam::" + testRoleAcct + ":user/alice"

	t.Run("single object statement", func(t *testing.T) {
		b, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": allowStmt("sts:*", awsPrincipal(user))})
		tp, err := extractTrustPrincipalsByKind(url.QueryEscape(string(b)))
		require.NoError(t, err)
		assert.Equal(t, []string{user}, tp.aws)
	})
	t.Run("deny is ignored", func(t *testing.T) {
		deny := allowStmt("sts:AssumeRole", awsPrincipal(user))
		deny["Effect"] = "Deny"
		tp, err := extractTrustPrincipalsByKind(trustDoc(t, deny))
		require.NoError(t, err)
		assert.Empty(t, tp.aws)
	})
	t.Run("tag session only gives nothing", func(t *testing.T) {
		tp, err := extractTrustPrincipalsByKind(trustDoc(t, allowStmt("sts:TagSession", awsPrincipal(user))))
		require.NoError(t, err)
		assert.Empty(t, tp.aws)
	})
	t.Run("no action gives nothing", func(t *testing.T) {
		tp, err := extractTrustPrincipalsByKind(trustDoc(t, map[string]any{"Effect": "Allow", "Principal": awsPrincipal(user)}))
		require.NoError(t, err)
		assert.Empty(t, tp.aws)
	})
	t.Run("bare star principal gives nothing", func(t *testing.T) {
		tp, err := extractTrustPrincipalsByKind(trustDoc(t, allowStmt("sts:AssumeRole", "*")))
		require.NoError(t, err)
		assert.Empty(t, tp.aws)
	})
	t.Run("AWS star principal is returned", func(t *testing.T) {
		tp, err := extractTrustPrincipalsByKind(trustDoc(t, allowStmt("sts:AssumeRole", map[string]any{"AWS": "*"})))
		require.NoError(t, err)
		assert.Equal(t, []string{"*"}, tp.aws)
	})
}

func TestExtractTrustPrincipalsByKind_ActionPairing(t *testing.T) {
	user := "arn:aws:iam::" + testRoleAcct + ":user/alice"
	tests := []struct {
		name      string
		action    any
		wantGrant bool // the AWS principal is in assumeRoleAWS
	}{
		{"AssumeRole", "sts:AssumeRole", true},
		{"SAML only", "sts:AssumeRoleWithSAML", false},
		{"WebIdentity only", "sts:AssumeRoleWithWebIdentity", false},
		{"AssumeRoleWith glob", "sts:AssumeRoleWith*", false},
		{"service glob", "sts:*", true},
		{"global glob", "*", true},
		{"AssumeRole glob", "sts:AssumeRole*", true},
		{"other case", "STS:assumerole", true},
		{"SAML and AssumeRole", []string{"sts:AssumeRoleWithSAML", "sts:AssumeRole"}, true},
		{"tag session only", "sts:TagSession", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tp, err := extractTrustPrincipalsByKind(trustDoc(t, allowStmt(tt.action, awsPrincipal(user))))
			require.NoError(t, err)
			if tt.wantGrant {
				assert.Equal(t, []string{user}, tp.assumeRoleAWS)
			} else {
				assert.Empty(t, tp.assumeRoleAWS)
			}
		})
	}

	t.Run("NHI classifier still sees all three actions", func(t *testing.T) {
		for _, action := range []string{"sts:AssumeRole", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentity"} {
			tp, err := extractTrustPrincipalsByKind(trustDoc(t, allowStmt(action, awsPrincipal(user))))
			require.NoError(t, err)
			assert.Equal(t, []string{user}, tp.aws, action)
		}
	})

	t.Run("Federated principals pair with their own action", func(t *testing.T) {
		saml := "arn:aws:iam::" + testRoleAcct + ":saml-provider/idp"
		oidc := "arn:aws:iam::" + testRoleAcct + ":oidc-provider/example.com"
		tp, err := extractTrustPrincipalsByKind(trustDoc(t,
			allowStmt("sts:AssumeRoleWithSAML", map[string]any{"Federated": saml}),
			allowStmt("sts:AssumeRoleWithWebIdentity", map[string]any{"Federated": oidc}),
		))
		require.NoError(t, err)
		assert.Equal(t, []string{saml}, tp.samlFederated)
		assert.Equal(t, []string{oidc}, tp.webIdentityFederated)
		assert.ElementsMatch(t, []string{saml, oidc}, tp.federated)
		assert.Empty(t, tp.assumeRoleAWS)
	})

	t.Run("Service principals pair with AssumeRole", func(t *testing.T) {
		svc := map[string]any{"Service": "lambda.amazonaws.com"}
		tp, err := extractTrustPrincipalsByKind(trustDoc(t, allowStmt("sts:AssumeRole", svc)))
		require.NoError(t, err)
		assert.Equal(t, []string{"lambda.amazonaws.com"}, tp.assumeRoleService)
	})
}

func TestClassifyTrustPrincipals(t *testing.T) {
	roleArn := "arn:aws:iam::" + testRoleAcct + ":role/peer"
	peerRole := "arn:aws:iam::" + testPeerAcct + ":role/team/dev"
	peerUser := "arn:aws:iam::" + testPeerAcct + ":user/bob"
	otherRole := "arn:aws:iam::" + testOtherAcct + ":role/vendor"
	otherUser := "arn:aws:iam::" + testOtherAcct + ":user/vendor"

	tests := []struct {
		name      string
		aws       []string
		wantIDs   []string
		wantSkips skipCounts
	}{
		{"role in the role account", []string{roleArn}, []string{"role=" + roleArn}, skipCounts{}},
		{"role and user in another account", []string{peerRole, peerUser}, []string{"iam_user=" + peerUser, "role=" + peerRole}, skipCounts{}},
		{"role and user in an account the sync does not read", []string{otherRole, otherUser},
			[]string{"iam_user=" + otherUser, "role=" + otherRole}, skipCounts{}},
		{"role ARN with a path", []string{"arn:aws:iam::" + testRoleAcct + ":role/a/b/c"},
			[]string{"role=arn:aws:iam::" + testRoleAcct + ":role/a/b/c"}, skipCounts{}},
		{"wildcards", []string{"*", "arn:aws:iam::*:role/x", "arn:aws:iam::" + testRoleAcct + ":role/*"}, nil, skipCounts{Wildcard: 3}},
		{"root and bare account id are unsupported", []string{"arn:aws:iam::" + testPeerAcct + ":root", testPeerAcct}, nil, skipCounts{Unsupported: 2}},
		{"assumed role and not an ARN are unsupported", []string{"arn:aws:sts::" + testRoleAcct + ":assumed-role/x/y", "bogus"}, nil, skipCounts{Unsupported: 2}},
		{"empty strings are ignored", []string{"", "  "}, nil, skipCounts{}},
		{"duplicates collapse", []string{peerRole, peerRole, " " + peerRole}, []string{"role=" + peerRole}, skipCounts{}},
		{"mixed", []string{roleArn, otherRole, "*", testPeerAcct},
			[]string{"role=" + roleArn, "role=" + otherRole}, skipCounts{Wildcard: 1, Unsupported: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			refs, skips := classifyTrustPrincipals(trustPrincipals{assumeRoleAWS: tt.aws}, "aws", false)
			var ids []string
			for _, r := range refs {
				ids = append(ids, r.resourceType.Id+"="+r.id)
			}
			sort.Strings(ids)
			assert.Equal(t, tt.wantIDs, ids)
			assert.Equal(t, tt.wantSkips, skips)
		})
	}
}

func TestGrantsForTrust_Golden(t *testing.T) {
	role := testRole(t)
	peer := "arn:aws:iam::" + testRoleAcct + ":role/peer"
	peerUser := "arn:aws:iam::" + testPeerAcct + ":user/bob"
	other := "arn:aws:iam::" + testOtherAcct + ":role/vendor"
	tests := []struct {
		name       string
		doc        string
		wantIDs    []string
		wantSkips  skipCounts
		wantExpand []string
	}{
		{"exact action", trustDoc(t, allowStmt("sts:AssumeRole", awsPrincipal(peer, peerUser, other))),
			[]string{"iam_user=" + peerUser, "role=" + peer, "role=" + other}, skipCounts{}, []string{peer, other}},
		{"D7 wildcard action", trustDoc(t, allowStmt("sts:*", awsPrincipal(peer))),
			[]string{"role=" + peer}, skipCounts{}, []string{peer}},
		{"D7 global wildcard", trustDoc(t, allowStmt([]string{"*"}, awsPrincipal(peerUser))),
			[]string{"iam_user=" + peerUser}, skipCounts{}, nil},
		{"D7 mixed case", trustDoc(t, allowStmt("STS:assumerole", awsPrincipal(peer))),
			[]string{"role=" + peer}, skipCounts{}, []string{peer}},
		{"tag session only", trustDoc(t, allowStmt("sts:TagSession", awsPrincipal(peer))), nil, skipCounts{}, nil},
		{"two statements dedupe", trustDoc(t,
			allowStmt("sts:AssumeRole", awsPrincipal(peer)), allowStmt("sts:TagSession", awsPrincipal(peer)),
			allowStmt("sts:AssumeRole", awsPrincipal(peer))),
			[]string{"role=" + peer}, skipCounts{}, []string{peer}},
		{"all skipped", trustDoc(t, allowStmt("sts:AssumeRole", awsPrincipal("*", testOtherAcct))),
			nil, skipCounts{Wildcard: 1, Unsupported: 1}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tp, err := extractTrustPrincipalsByKind(tt.doc)
			require.NoError(t, err)
			grants, skips := grantsForTrust(role, tp, trustGrantScope{})
			assert.Equal(t, tt.wantIDs, principalIDs(grants))
			assert.Equal(t, tt.wantSkips, skips)

			var expand []string
			for _, g := range grants {
				assert.Equal(t, roleAssignmentEntitlement, g.GetEntitlement().GetId()[len(g.GetEntitlement().GetId())-len(roleAssignmentEntitlement):])
				assert.Equal(t, role.GetId().GetResource(), g.GetEntitlement().GetResource().GetId().GetResource())
				for _, a := range g.GetAnnotations() {
					ge := &v2.GrantExpandable{}
					if a.MessageIs(ge) {
						require.NoError(t, a.UnmarshalTo(ge))
						require.Len(t, ge.GetEntitlementIds(), 1)
						expand = append(expand, g.GetPrincipal().GetId().GetResource())
						assert.Equal(t, "role:"+g.GetPrincipal().GetId().GetResource()+":assignment", ge.GetEntitlementIds()[0])
					}
				}
			}
			sort.Strings(expand)
			assert.Equal(t, tt.wantExpand, expand)
		})
	}
}

func TestNHIClassification_BeforeAfter(t *testing.T) {
	cross := "arn:aws:iam::" + testOtherAcct + ":role/x"
	tests := []struct {
		name   string
		action any
		want   string
	}{
		{"exact (unchanged)", "sts:AssumeRole", "aws.role.cross_account"},
		{"prefix wildcard (unchanged)", "sts:AssumeRole*", "aws.role.cross_account"},
		{"sts star (was aws.role)", "sts:*", "aws.role.cross_account"},
		{"star (was aws.role)", "*", "aws.role.cross_account"},
		{"lower case (was aws.role)", "sts:assumerole", "aws.role.cross_account"},
		{"tag session (unchanged)", "sts:TagSession", "aws.role"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := trustDoc(t, allowStmt(tt.action, awsPrincipal(cross)))
			role := newTestIAMRole(testRoleAcct, doc)
			_, detail := classifyRoleNHI(context.Background(), role)
			assert.Equal(t, tt.want, detail)
		})
	}
}

func TestSyncSkips_IndependentTotalsPerSync(t *testing.T) {
	core, logs := newLogRecorder()
	ctx := ctxWithLogger(zap.New(core))
	s := &syncSkips{}

	s.forSync("a").record(ctx, skipCounts{Wildcard: 2})
	s.forSync("a").record(ctx, skipCounts{Wildcard: 1})
	assert.Equal(t, skipCounts{Wildcard: 3}, s.forSync("a").totals)
	s.forSync("b").record(ctx, skipCounts{Unsupported: 1})
	assert.Equal(t, skipCounts{Unsupported: 1}, s.forSync("b").totals, "sync b starts from zero")
	// Sync b has its own first Info line.
	last := logs.All()[logs.Len()-1]
	assert.Equal(t, zapcore.InfoLevel, last.Level)
	assert.EqualValues(t, 0, last.ContextMap()[skipWildcard])
	assert.EqualValues(t, 1, last.ContextMap()[skipUnsupported])
	assert.EqualValues(t, 1, last.ContextMap()["roles_seen"])
}

func TestSkipTracker(t *testing.T) {
	core, logs := newLogRecorder()
	ctx := ctxWithLogger(zap.New(core))
	now := time.Unix(1000, 0)
	tr := newSkipTracker()
	tr.now = func() time.Time { return now }

	tr.record(ctx, skipCounts{})
	assert.Equal(t, 0, logs.Len(), "no skips, no log")

	tr.record(ctx, skipCounts{Unsupported: 2, Wildcard: 1})
	require.Equal(t, 1, logs.Len(), "first skip logs")
	assert.Equal(t, "baton-aws: skipped trust principals", logs.All()[0].Message)

	tr.record(ctx, skipCounts{Unsupported: 1})
	require.Equal(t, 2, logs.Len(), "rate limited at Info, logged at Debug")
	assert.Equal(t, zapcore.DebugLevel, logs.All()[1].Level)
	assert.EqualValues(t, 3, logs.All()[1].ContextMap()[skipUnsupported], "Debug line has the latest totals")

	now = now.Add(skipLogInterval + time.Second)
	tr.record(ctx, skipCounts{Unsupported: 1})
	require.Equal(t, 3, logs.Len())
	assert.Equal(t, zapcore.InfoLevel, logs.All()[2].Level)
	f := logs.All()[2].ContextMap()
	assert.EqualValues(t, 1, f[skipWildcard])
	assert.EqualValues(t, 4, f[skipUnsupported])
}

func TestRoleAssignmentGrantableTo(t *testing.T) {
	ids := make([]string, 0, len(roleAssignmentGrantableTo))
	for _, rt := range roleAssignmentGrantableTo {
		ids = append(ids, rt.Id)
	}
	assert.Equal(t, []string{
		resourceTypeIAMUser.Id, resourceTypeRole.Id, resourceTypeIAMGroup.Id, resourceTypeSSOUser.Id,
		resourceTypeServicePrincipal.Id, resourceTypeIdentityProvider.Id, resourceTypeAccountPrincipal.Id,
	}, ids)
}

func ctxWithLogger(l *zap.Logger) context.Context {
	return ctxzap.ToContext(context.Background(), l)
}

func newTestIAMRole(accountID, trustDocument string) iamTypes.Role {
	return iamTypes.Role{
		Arn:                      awsSdk.String("arn:aws:iam::" + accountID + ":role/target"),
		Path:                     awsSdk.String("/"),
		RoleName:                 awsSdk.String("target"),
		AssumeRolePolicyDocument: awsSdk.String(trustDocument),
	}
}

// logRecorder is a minimal zapcore.Core that keeps every entry in memory.
type logRecorder struct {
	mu      *sync.Mutex
	entries *[]recordedEntry
	fields  []zapcore.Field
}

type recordedEntry struct {
	Message string
	Level   zapcore.Level
	fields  []zapcore.Field
}

func (e recordedEntry) ContextMap() map[string]any {
	enc := zapcore.NewMapObjectEncoder()
	for _, f := range e.fields {
		f.AddTo(enc)
	}
	return enc.Fields
}

type recordedLogs struct {
	mu      *sync.Mutex
	entries *[]recordedEntry
}

func (r *recordedLogs) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(*r.entries)
}

func (r *recordedLogs) All() []recordedEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedEntry(nil), *r.entries...)
}

func newLogRecorder() (zapcore.Core, *recordedLogs) {
	mu := &sync.Mutex{}
	entries := &[]recordedEntry{}
	return &logRecorder{mu: mu, entries: entries}, &recordedLogs{mu: mu, entries: entries}
}

func (c *logRecorder) Enabled(l zapcore.Level) bool { return l >= zapcore.DebugLevel }
func (c *logRecorder) With(f []zapcore.Field) zapcore.Core {
	return &logRecorder{mu: c.mu, entries: c.entries, fields: append(append([]zapcore.Field(nil), c.fields...), f...)}
}
func (c *logRecorder) Check(e zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if c.Enabled(e.Level) {
		return ce.AddCore(e, c)
	}
	return ce
}
func (c *logRecorder) Write(e zapcore.Entry, f []zapcore.Field) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	*c.entries = append(*c.entries, recordedEntry{Message: e.Message, Level: e.Level, fields: append(append([]zapcore.Field(nil), c.fields...), f...)})
	return nil
}
func (c *logRecorder) Sync() error { return nil }

func TestGrantsForTrust_FailingPrincipalKeepsOthers(t *testing.T) {
	role := testRole(t)
	good := "arn:aws:iam::" + testPeerAcct + ":role/good"
	bad := "arn:aws:iam::" + testPeerAcct + ":role/bad"
	good2 := "arn:aws:iam::" + testPeerAcct + ":user/good2"
	tp := trustPrincipals{assumeRoleAWS: []string{good, bad, good2}}

	newID := func(rt *v2.ResourceType, id any) (*v2.ResourceId, error) {
		if id == bad {
			return nil, errors.New("injected failure")
		}
		return resourceSdk.NewResourceID(rt, id)
	}
	grants, skips := grantsForTrustWith(role, tp, trustGrantScope{}, newID)
	assert.Equal(t, []string{"iam_user=" + good2, "role=" + good}, principalIDs(grants))
	assert.Equal(t, skipCounts{Unsupported: 1}, skips)
}

func TestGrantsForTrust_RolePrincipalInAnotherAccountGivesGrant(t *testing.T) {
	role := testRole(t)
	elsewhere := "arn:aws:iam::" + testOtherAcct + ":role/vendor"
	tp := trustPrincipals{assumeRoleAWS: []string{elsewhere}}

	grants, skips := grantsForTrust(role, tp, trustGrantScope{})
	assert.Equal(t, []string{"role=" + elsewhere}, principalIDs(grants))
	assert.Equal(t, skipCounts{}, skips)
	require.Len(t, grants, 1)
	ge := &v2.GrantExpandable{}
	require.Len(t, grants[0].GetAnnotations(), 1)
	require.True(t, grants[0].GetAnnotations()[0].MessageIs(ge), "role principals keep GrantExpandable")
}
