package awspolicy

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGlobMayMatchUnder(t *testing.T) {
	const p = "arn:aws:s3:::b/"
	tests := []struct {
		glob string
		want bool
	}{
		{"arn:aws:s3:::b*", true},
		{"arn:aws:s3:::b/*", true},
		{"arn:aws:s3:::b/a", true},
		{"arn:aws:s3:::b/?", true},
		{"arn:aws:s3:::b/", false},
		{"arn:aws:s3:::b", false},
		{"arn:aws:s3:::b?", false},
		{"arn:aws:s3:::b?*", true},
		{"arn:aws:s3:::b2/*", false},
		{"arn:aws:s3:::B/*", false},
		{"*", true},
		{"arn:aws:s3:::*", true},
		{"arn:aws:s3:::*/x", true},
		{"arn:aws:s3:::?/*", true},
		{"arn:aws:s3:::??/*", true},
		{"arn:aws:s3:::?", false},
		{"arn:aws:s3:::bb/*", false},
		{"arn:aws-cn:s3:::b/*", false},
		{"arn:*:s3:::b/*", true},
		{"arn:aws:s3:::b/*/", true},
		{"arn:aws:s3:::", false},
		{"", false},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, globMayMatchUnder(tt.glob, p), tt.glob)
	}
	require.False(t, globMayMatchUnder("arn:aws:s3:::b/*", "arn:aws-cn:s3:::b/"))
}

func TestBucketFilterAndPrefilterProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(42)) //nolint:gosec // deterministic test data
	buckets := []string{"alpha", "beta", "alphabet"}
	pick := func(xs []string) string { return xs[rng.Intn(len(xs))] }
	randGlob := func() string {
		sb := "arn:aws:s3:::"
		switch rng.Intn(6) {
		case 0:
			return "*"
		case 1:
			sb += "*"
		case 2:
			sb += pick(buckets)[:1+rng.Intn(3)] + "*"
		case 3:
			sb += "?" + pick(buckets)[1:]
		default:
			sb += pick(buckets)
		}
		switch rng.Intn(6) {
		case 0:
		case 1:
			sb += "/*"
		case 2:
			sb += "/a*"
		case 3:
			sb += "/${aws:username}/*"
		case 4:
			sb += "/?"
		default:
			sb += "/" + pick([]string{"a", "ab", "b/c", "*/x"})
		}
		return sb
	}
	actions := []string{`"s3:PutObject"`, `"s3:DeleteObject"`, `"s3:*"`, `"s3:Put*"`, `"s3:Get*"`, `"*"`, `["s3:PutObject","s3:GetObject"]`}
	notActions := []string{`"s3:Get*"`, `"s3:PutObject"`, `"s3:Delete*"`}
	globList := func() string {
		n := 1 + rng.Intn(2)
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, `"`+randGlob()+`"`)
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	randStmt := func(bucketPolicy bool) string {
		effect := pick([]string{"Allow", "Deny"})
		var s string
		if rng.Intn(5) == 0 {
			s = `"NotAction":` + pick(notActions)
		} else {
			s = `"Action":` + pick(actions)
		}
		if rng.Intn(4) == 0 {
			s += `,"NotResource":` + globList()
		} else {
			s += `,"Resource":` + globList()
		}
		if bucketPolicy {
			s += `,"Principal":` + pick([]string{`"*"`, `{"AWS":"` + testRole + `"}`, `{"AWS":"` + testUser + `"}`})
		}
		return `{"Effect":"` + effect + `",` + s + `}`
	}
	randDoc := func(bucketPolicy bool, maxStmts int) *Document {
		n := 1 + rng.Intn(maxStmts)
		var ss []string
		for i := 0; i < n; i++ {
			ss = append(ss, randStmt(bucketPolicy))
		}
		return mustDoc(t, policy(ss...))
	}

	const iterations = 20000
	writable := 0
	for it := 0; it < iterations; it++ {
		id := Identity{ARN: testRole, AccountID: testAccount, IsUser: rng.Intn(2) == 0}
		if id.IsUser {
			id.ARN = testUser
		}
		id.Policies = []*Document{randDoc(false, 3)}
		if rng.Intn(4) == 0 {
			id.Boundary = randDoc(false, 2)
		}
		b := Bucket{Partition: "aws", Name: pick(buckets), AccountID: testAccount}
		if rng.Intn(2) == 0 {
			b.Policy = randDoc(true, 3)
		}

		disableBucketFilter = true
		want := id.EvaluateWriteObjects(b)
		disableBucketFilter = false
		got := id.EvaluateWriteObjects(b)
		require.Equal(t, want, got, "iteration %d", it)

		if got.Writable {
			writable++
			require.True(t, id.MayWriteByIdentityPolicy() || id.MayWriteByBucketPolicy(b), "prefilter said no, iteration %d", it)
		}
	}
	require.Greater(t, writable, iterations/20, "generator should produce writable cases")
}
