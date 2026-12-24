package awspolicy

import (
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	testAccount = "111111111111"
	testRole    = "arn:aws:iam::111111111111:role/app"
	testUser    = "arn:aws:iam::111111111111:user/alice"
)

func mustDoc(t testing.TB, s string) *Document {
	t.Helper()
	d, err := ParseDocument(s)
	require.NoError(t, err)
	return d
}

func stmt(effect, action, resource string) string {
	return `{"Effect":"` + effect + `","Action":` + action + `,"Resource":` + resource + `}`
}

func policy(stmts ...string) string {
	out := `{"Version":"2012-10-17","Statement":[`
	for i, s := range stmts {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out + `]}`
}

func TestCanWriteObjectsIdentityPolicies(t *testing.T) {
	const put = `"s3:PutObject"`
	tests := []struct {
		name   string
		bucket string
		stmts  []string
		want   bool
	}{
		{"allow bucket objects", "b", []string{stmt("Allow", put, `"arn:aws:s3:::b/*"`)}, true},
		{"deny subtree leaves other keys", "b", []string{stmt("Allow", put, `"arn:aws:s3:::b/*"`), stmt("Deny", put, `"arn:aws:s3:::b/logs/*"`)}, true},
		{"deny a? leaves abc", "b", []string{stmt("Allow", put, `"arn:aws:s3:::b/a*"`), stmt("Deny", put, `"arn:aws:s3:::b/a?"`)}, true},
		{"b* matches bucket b2", "b2", []string{stmt("Allow", put, `"arn:aws:s3:::b*"`)}, true},
		{"bare bucket ARN is not an object", "b", []string{stmt("Allow", put, `"arn:aws:s3:::b"`)}, false},
		{"b* with deny b2/* on b2", "b2", []string{stmt("Allow", put, `"arn:aws:s3:::b*"`), stmt("Deny", put, `"arn:aws:s3:::b2/*"`)}, false},
		{"NotResource b/* on b", "b", []string{`{"Effect":"Allow","Action":"s3:PutObject","NotResource":"arn:aws:s3:::b/*"}`}, false},
		{"allow b/* deny NotResource b/logs/*", "b", []string{stmt("Allow", put, `"arn:aws:s3:::b/*"`), `{"Effect":"Deny","Action":"s3:PutObject","NotResource":"arn:aws:s3:::b/logs/*"}`}, true},
		{"NotResource b/logs/*", "b", []string{`{"Effect":"Allow","Action":"s3:PutObject","NotResource":"arn:aws:s3:::b/logs/*"}`}, true},
		{"s3:* minus PutObject leaves DeleteObject", "b", []string{stmt("Allow", `"s3:*"`, `"arn:aws:s3:::b/*"`), stmt("Deny", put, `"arn:aws:s3:::b/*"`)}, true},
		{"s3:Put* minus PutObject", "b", []string{stmt("Allow", `"s3:Put*"`, `"arn:aws:s3:::b/*"`), stmt("Deny", put, `"arn:aws:s3:::b/*"`)}, false},
		{"NotAction s3:Get* on *", "b", []string{`{"Effect":"Allow","NotAction":["s3:Get*"],"Resource":"*"}`}, true},
		{"NotAction s3:* on *", "b", []string{`{"Effect":"Allow","NotAction":"s3:*","Resource":"*"}`}, false},
		{"action is case insensitive", "b", []string{stmt("Allow", `"S3:putobject"`, `"arn:aws:s3:::b/*"`)}, true},
		{"bucket name is case sensitive", "b", []string{stmt("Allow", put, `"arn:aws:s3:::B/*"`)}, false},
		{"read only", "b", []string{stmt("Allow", `["s3:GetObject","s3:List*"]`, `"*"`)}, false},
		{"resource star", "b", []string{stmt("Allow", put, `"*"`)}, true},
		{"resource list", "b", []string{stmt("Allow", put, `["arn:aws:s3:::x/*","arn:aws:s3:::b/k"]`)}, true},
		{"deny whole bucket", "b", []string{stmt("Allow", `"s3:*"`, `"*"`), stmt("Deny", `"s3:*"`, `"arn:aws:s3:::b/*"`)}, false},
		{"deny every key but allow only that key", "b", []string{stmt("Allow", put, `"arn:aws:s3:::b/a"`), stmt("Deny", put, `"arn:aws:s3:::b/a*"`)}, false},
		{"allow variable over-reports", "b", []string{stmt("Allow", put, `"arn:aws:s3:::b/${aws:username}/*"`)}, true},
		{"variable in other bucket does not match", "b", []string{stmt("Allow", put, `"arn:aws:s3:::x/${aws:username}/*"`)}, false},
		{"deny variable does not apply", "b", []string{stmt("Allow", put, `"arn:aws:s3:::b/*"`), stmt("Deny", put, `"arn:aws:s3:::b/${aws:username}/*"`)}, true},
		{"deny with variable entry keeps literal entry", "b", []string{stmt("Allow", `"s3:*"`, `"*"`), stmt("Deny", `"s3:*"`, `["arn:aws:s3:::b/*","arn:aws:s3:::b/${aws:username}/*"]`)}, false},
		{"deny NotResource with variable does not apply", "b", []string{stmt("Allow", put, `"*"`), `{"Effect":"Deny","Action":"s3:PutObject",` +
			`"NotResource":["arn:aws:s3:::x/*","arn:aws:s3:::x/${aws:username}/*"]}`}, true},
		{"conditional allow counts", "b", []string{`{"Effect":"Allow","Action":"s3:PutObject","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"true"}}}`}, true},
		{"conditional deny ignored", "b", []string{stmt("Allow", put, `"*"`), `{"Effect":"Deny","Action":"s3:PutObject","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}`}, true},
		{"question mark prefix", "b", []string{stmt("Allow", put, `"arn:aws:s3:::?/*"`)}, true},
		{"key must be non-empty", "b", []string{stmt("Allow", put, `"arn:aws:s3:::b/"`)}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id := Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{mustDoc(t, policy(tt.stmts...))}}
			got := id.canWrite(Bucket{Partition: "aws", Name: tt.bucket, AccountID: testAccount})
			require.Equal(t, tt.want, got)
		})
	}
}

func TestCanWriteObjectsCombination(t *testing.T) {
	const put = `"s3:PutObject"`
	allowAll := mustDoc(t, policy(stmt("Allow", `"s3:*"`, `"*"`)))
	bucket := func(pol string) Bucket {
		b := Bucket{Partition: "aws", Name: "b", AccountID: testAccount}
		if pol != "" {
			b.Policy = mustDoc(t, pol)
		}
		return b
	}
	bp := func(effect, principal, action, resource string) string {
		return policy(`{"Effect":"` + effect + `","Principal":` + principal + `,"Action":` + action + `,"Resource":` + resource + `}`)
	}

	bareRole := Identity{ARN: testRole, AccountID: testAccount}
	roleAll := Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{allowAll}}
	tests := []struct {
		name string
		id   Identity
		b    Bucket
		want bool
	}{
		{"no policies", bareRole, bucket(""), false},
		{"bucket policy names role", bareRole, bucket(bp("Allow", `{"AWS":"`+testRole+`"}`, put, `"arn:aws:s3:::b/*"`)), true},
		{"bucket policy names other role", bareRole, bucket(bp("Allow", `{"AWS":"arn:aws:iam::111111111111:role/other"}`, put, `"arn:aws:s3:::b/*"`)), false},
		{"bucket policy account root is not recognized", bareRole, bucket(bp("Allow", `{"AWS":"arn:aws:iam::111111111111:root"}`, put, `"arn:aws:s3:::b/*"`)), false},
		{"bucket policy star is not recognized", bareRole, bucket(bp("Allow", `"*"`, put, `"arn:aws:s3:::b/*"`)), false},
		{"bucket policy service is not recognized", bareRole, bucket(bp("Allow", `{"Service":"x.amazonaws.com"}`, put, `"arn:aws:s3:::b/*"`)), false},
		{"bucket deny star", roleAll, bucket(bp("Deny", `"*"`, `"s3:*"`, `"arn:aws:s3:::b/*"`)), false},
		{"bucket deny AWS star", roleAll, bucket(bp("Deny", `{"AWS":"*"}`, `"s3:*"`, `"arn:aws:s3:::b/*"`)), false},
		{"bucket deny account root", roleAll, bucket(bp("Deny", `{"AWS":"arn:aws:iam::111111111111:root"}`, `"s3:*"`, `"arn:aws:s3:::b/*"`)), false},
		{"bucket deny exact arn", roleAll, bucket(bp("Deny", `{"AWS":["`+testRole+`"]}`, `"s3:*"`, `"arn:aws:s3:::b/*"`)), false},
		{"bucket deny other principal", roleAll, bucket(bp("Deny", `{"AWS":"arn:aws:iam::111111111111:role/other"}`, `"s3:*"`, `"arn:aws:s3:::b/*"`)), true},
		{"bucket deny scoped to a prefix", roleAll, bucket(bp("Deny", `"*"`, `"s3:*"`, `"arn:aws:s3:::b/x/*"`)), true},
		{"boundary blocks identity allow", Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{allowAll},
			Boundary: mustDoc(t, policy(stmt("Allow", `"s3:GetObject"`, `"*"`)))}, bucket(""), false},
		{"boundary allows identity allow", Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{allowAll},
			Boundary: mustDoc(t, policy(stmt("Allow", `"s3:Put*"`, `"arn:aws:s3:::b/*"`)))}, bucket(""), true},
		{"boundary deny", Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{allowAll},
			Boundary: mustDoc(t, policy(stmt("Allow", `"s3:*"`, `"*"`), stmt("Deny", `"s3:*"`, `"arn:aws:s3:::b/*"`)))}, bucket(""), false},
		{"boundary limits role bucket allow", Identity{ARN: testRole, AccountID: testAccount,
			Boundary: mustDoc(t, policy(stmt("Allow", `"s3:GetObject"`, `"*"`)))},
			bucket(bp("Allow", `{"AWS":"`+testRole+`"}`, put, `"arn:aws:s3:::b/*"`)), false},
		{"boundary does not limit user bucket allow", Identity{ARN: testUser, AccountID: testAccount, IsUser: true,
			Boundary: mustDoc(t, policy(stmt("Allow", `"s3:GetObject"`, `"*"`)))},
			bucket(bp("Allow", `{"AWS":"`+testUser+`"}`, put, `"arn:aws:s3:::b/*"`)), true},
		{"identity deny beats bucket allow", Identity{ARN: testUser, AccountID: testAccount, IsUser: true,
			Policies: []*Document{mustDoc(t, policy(stmt("Deny", `"s3:*"`, `"*"`)))}},
			bucket(bp("Allow", `{"AWS":"`+testUser+`"}`, put, `"arn:aws:s3:::b/*"`)), false},
		{"cross account bucket", Identity{ARN: testRole, AccountID: "222222222222", Policies: []*Document{allowAll}}, bucket(""), false},
		{"deny split across policies", Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{
			mustDoc(t, policy(stmt("Allow", `"s3:*"`, `"arn:aws:s3:::b/*"`))),
			mustDoc(t, policy(stmt("Deny", `"s3:*"`, `"arn:aws:s3:::b/*"`))),
		}}, bucket(""), false},
		{"aws-cn partition", Identity{ARN: "arn:aws-cn:iam::111111111111:role/app", AccountID: testAccount,
			Policies: []*Document{mustDoc(t, policy(stmt("Allow", `"s3:*"`, `"arn:aws-cn:s3:::b/*"`)))}},
			Bucket{Partition: "aws-cn", Name: "b", AccountID: testAccount}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.id.canWrite(tt.b))
		})
	}
}

func TestParseDocument(t *testing.T) {
	t.Run("single statement object and string forms", func(t *testing.T) {
		d := mustDoc(t, `{"Statement":{"Effect":"Allow","Action":"s3:PutObject","Resource":"*","Principal":"*"}}`)
		require.Len(t, d.Statements, 1)
		require.Equal(t, []string{"s3:PutObject"}, d.Statements[0].Actions)
		require.True(t, d.Statements[0].Principal.Any)
	})
	t.Run("url encoded", func(t *testing.T) {
		raw := policy(stmt("Allow", `"s3:PutObject"`, `"*"`))
		d := mustDoc(t, url.PathEscape(raw))
		require.Len(t, d.Statements, 1)
	})
	t.Run("empty condition is not a condition", func(t *testing.T) {
		d := mustDoc(t, `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{}}]}`)
		require.False(t, d.Statements[0].HasCondition)
	})
	t.Run("errors", func(t *testing.T) {
		for _, bad := range []string{`{}`, `{"Statement":[{"Effect":"Maybe"}]}`, `{"Statement":"x"}`, `not json`, `{"Statement":[{"Effect":"Allow","Action":1}]}`} {
			_, err := ParseDocument(bad)
			require.Error(t, err, bad)
		}
	})
}

func TestKeyQueryBounded(t *testing.T) {
	// A pathological pattern set must terminate.
	var globs []string
	for i := 0; i < 12; i++ {
		globs = append(globs, "arn:aws:s3:::b/*a*b*c*d*e*f*g*h")
	}
	q := keyQuery{prefix: "arn:aws:s3:::b/", require: [][]keySet{{{globs: globs}}}}
	require.True(t, q.exists())
}

func TestEvaluateWriteObjectsTruncated(t *testing.T) {
	old := maxSearchStates
	maxSearchStates = 2
	t.Cleanup(func() { maxSearchStates = old })

	// The deny covers every key the allow does, so the exact answer is false; the
	// truncated search over-reports.
	id := Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{mustDoc(t, policy(
		stmt("Allow", `"s3:PutObject"`, `"arn:aws:s3:::b/a*b*c*d*e*f*g*h"`),
		stmt("Deny", `"s3:PutObject"`, `"arn:aws:s3:::b/*a*b*c*d*e*f*g*h"`),
	))}}
	res := id.EvaluateWriteObjects(Bucket{Partition: "aws", Name: "b", AccountID: testAccount})
	require.True(t, res.Writable)
	require.True(t, res.Truncated)

	maxSearchStates = old
	res = id.EvaluateWriteObjects(Bucket{Partition: "aws", Name: "b", AccountID: testAccount})
	require.False(t, res.Writable)
	require.False(t, res.Truncated)
}

func TestEvaluateWriteObjectsManyAllowGlobsUnderDeny(t *testing.T) {
	for _, count := range []int{9, 10} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			globs := make([]string, 0, count)
			for i := 0; i < count; i++ {
				globs = append(globs, `"arn:aws:s3:::data/`+strconv.Itoa(i)+`/*/tmp/*.log"`)
			}
			id := Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{mustDoc(t, policy(
				stmt("Allow", `"s3:PutObject"`, "["+strings.Join(globs, ",")+"]"),
			))}}
			bk := Bucket{Partition: "aws", Name: "data", AccountID: testAccount, Policy: mustDoc(t, policy(
				`{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::data/*"}`))}

			start := time.Now()
			res := id.EvaluateWriteObjects(bk)
			elapsed := time.Since(start)

			require.False(t, res.Writable)
			require.False(t, res.Truncated)
			// Generous bound: it only has to catch a product blow-up.
			require.Less(t, elapsed, 2*time.Second)
			t.Logf("evaluated %d allow globs in %s", count, elapsed)
		})
	}
}

func TestMayWritePrefilter(t *testing.T) {
	get := Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{mustDoc(t, policy(stmt("Allow", `"s3:Get*"`, `"*"`)))}}
	require.False(t, get.MayWriteByIdentityPolicy())
	put := Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{mustDoc(t, policy(stmt("Allow", `"s3:Put*"`, `"*"`)))}}
	require.True(t, put.MayWriteByIdentityPolicy())
	notAct := Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{mustDoc(t, policy(`{"Effect":"Allow","NotAction":"s3:Get*","Resource":"*"}`))}}
	require.True(t, notAct.MayWriteByIdentityPolicy())
	denyOnly := Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{mustDoc(t, policy(stmt("Deny", `"s3:*"`, `"*"`)))}}
	require.False(t, denyOnly.MayWriteByIdentityPolicy())

	b := Bucket{Partition: "aws", Name: "b", AccountID: testAccount, Policy: mustDoc(t, policy(
		`{"Effect":"Allow","Principal":{"AWS":"`+testRole+`"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::b/*"}`))}
	require.True(t, get.MayWriteByBucketPolicy(b))
	require.False(t, get.MayWriteByBucketPolicy(Bucket{Partition: "aws", Name: "b", AccountID: testAccount}))
}

// canWrite and exists are test conveniences over the production entry points.
func (i Identity) canWrite(b Bucket) bool { return i.EvaluateWriteObjects(b).Writable }

func (q keyQuery) exists() bool {
	budget := maxSearchStates
	found, _ := q.search(&budget)
	return found
}

func BenchmarkEvaluateWriteObjects(b *testing.B) {
	var stmts []string
	for _, n := range []string{"alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta"} {
		stmts = append(stmts, stmt("Allow", `["s3:PutObject","s3:DeleteObject"]`, `["arn:aws:s3:::logs-`+n+`","arn:aws:s3:::logs-`+n+`/*"]`))
	}
	stmts = append(stmts,
		stmt("Deny", `"s3:*"`, `"arn:aws:s3:::other-*/private/*"`),
		stmt("Deny", `"s3:DeleteObject"`, `"arn:aws:s3:::logs-alpha/keep/*"`),
		stmt("Allow", `"s3:PutObject"`, `"arn:aws:s3:::target/uploads/*"`),
	)
	id := Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{mustDoc(b, policy(stmts...))}}
	bk := Bucket{Partition: "aws", Name: "target", AccountID: testAccount}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = id.EvaluateWriteObjects(bk)
	}
}

func TestAnyPrincipalCanWrite(t *testing.T) {
	star := func(effect, action, resource, extra string) string {
		return `{"Effect":"` + effect + `","Principal":"*","Action":` + action + `,"Resource":` + resource + extra + `}`
	}
	const objs = `"arn:aws:s3:::b/*"`
	tests := []struct {
		name string
		doc  string
		want bool
	}{
		{"allow star put", policy(star("Allow", `"s3:PutObject"`, objs, "")), true},
		{"allow star with deny star", policy(star("Allow", `"s3:PutObject"`, objs, ""), star("Deny", `"s3:PutObject"`, objs, "")), false},
		{"allow AWS star with condition", policy(`{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:DeleteObject","Resource":` + objs +
			`,"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}}`), true},
		{"exact ARN principals only", policy(`{"Effect":"Allow","Principal":{"AWS":"` + testRole + `"},"Action":"s3:PutObject","Resource":` + objs + `}`), false},
		{"service principal", policy(`{"Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:PutObject","Resource":` + objs + `}`), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := AnyPrincipalCanWrite(mustDoc(t, tt.doc), "aws", "b")
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

// Each Allow (and boundary) glob below is covered by the one bucket-wide Deny, so
// nothing is writable, however many other Deny and boundary globs there are.
func TestEvaluateWriteObjectsCoveredByOneDeny(t *testing.T) {
	// patterns returns a JSON Resource list of P(from..to).
	patterns := func(from, to int) string {
		var globs []string
		for n := from; n <= to; n++ {
			globs = append(globs, `"arn:aws:s3:::data/*/x`+strconv.Itoa(n)+`/*/tmp/*.log"`)
		}
		return "[" + strings.Join(globs, ",") + "]"
	}
	tests := []struct {
		name, allow, boundary, extraDeny string
		// deny is the covering Deny's resource; empty means the whole bucket.
		deny string
	}{
		{name: "allow all, many denies", allow: `"*"`, extraDeny: patterns(1, 8)},
		{name: "allow all arns, many denies", allow: `"arn:aws:s3:::*"`, extraDeny: patterns(1, 8)},
		{name: "allow all, many boundary globs", allow: `"*"`, boundary: patterns(1, 12)},
		{name: "many allows, many denies", allow: patterns(1, 10), extraDeny: patterns(11, 22)},
		// Not decidable from the text alone: needs the one-Deny search.
		{name: "suffix deny", allow: patterns(1, 10), extraDeny: patterns(11, 22), deny: "arn:aws:s3:::data/*.log"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id := Identity{ARN: testRole, AccountID: testAccount, Policies: []*Document{mustDoc(t, policy(
				stmt("Allow", `"s3:*"`, tt.allow),
			))}}
			if tt.boundary != "" {
				id.Boundary = mustDoc(t, policy(stmt("Allow", `"s3:*"`, tt.boundary)))
			}
			deny := tt.deny
			if deny == "" {
				deny = "arn:aws:s3:::data/*"
			}
			denies := []string{`{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"` + deny + `"}`}
			if tt.extraDeny != "" {
				denies = append(denies, `{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":`+tt.extraDeny+`}`)
			}
			bk := Bucket{Partition: "aws", Name: "data", AccountID: testAccount, Policy: mustDoc(t, policy(denies...))}

			start := time.Now()
			res := id.EvaluateWriteObjects(bk)
			elapsed := time.Since(start)
			t.Logf("writable=%t truncated=%t in %s", res.Writable, res.Truncated, elapsed)

			require.False(t, res.Writable)
			require.False(t, res.Truncated)
			require.Less(t, elapsed, 200*time.Millisecond)
		})
	}
}
