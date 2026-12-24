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

// TestSplitSearchMatchesProductProperty checks that searching the globs of
// require[0] one by one gives the same answer as one product search.
func TestSplitSearchMatchesProductProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(7)) //nolint:gosec // deterministic test data
	const prefix = "arn:aws:s3:::b/"
	suffixes := []string{"*", "a*", "*a", "?", "??", "a/b", "*/x", "ab", "b*"}
	randSet := func() keySet {
		if rng.Intn(10) == 0 {
			return keySet{all: true}
		}
		var globs []string
		for i := 1 + rng.Intn(3); i > 0; i-- {
			globs = append(globs, prefix+suffixes[rng.Intn(len(suffixes))])
		}
		return keySet{globs: globs, complement: rng.Intn(5) == 0}
	}
	randSets := func(minSets, maxSets int) []keySet {
		var out []keySet
		for i := minSets + rng.Intn(maxSets-minSets+1); i > 0; i-- {
			out = append(out, randSet())
		}
		return out
	}

	found := 0
	for it := 0; it < 5000; it++ {
		q := keyQuery{prefix: prefix, require: [][]keySet{randSets(1, 3)}, forbid: randSets(0, 2)}
		if rng.Intn(3) == 0 {
			q.require = append(q.require, randSets(0, 2))
		}
		wantBudget, gotBudget := maxSearchStates, maxSearchStates
		want, wantTrunc := q.searchOne(&wantBudget)
		got, gotTrunc := q.search(&gotBudget)
		require.False(t, wantTrunc, "iteration %d", it)
		require.False(t, gotTrunc, "iteration %d", it)
		require.Equal(t, want, got, "iteration %d", it)
		if got {
			found++
		}
	}
	require.Greater(t, found, 500)
	require.Less(t, found, 4500)
}

// TestSplitSearchManyDeniesAndBoundariesProperty compares search with one product
// search on queries with many forbidden globs and a boundary union of many globs,
// over a small alphabet so both stay exact.
func TestSplitSearchManyDeniesAndBoundariesProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(11)) //nolint:gosec // deterministic test data
	const prefix = "arn:aws:s3:::b/"
	suffixes := []string{"*", "a*", "b*", "*a", "*b", "a/*", "b/*", "?", "??", "?*", "a", "ab", "*/a", "a*b", "*a*"}
	randSet := func() keySet {
		var globs []string
		for i := 1 + rng.Intn(3); i > 0; i-- {
			globs = append(globs, prefix+suffixes[rng.Intn(len(suffixes))])
		}
		return keySet{globs: globs, complement: rng.Intn(12) == 0}
	}
	randSets := func(minSets, maxSets int) []keySet {
		var out []keySet
		for i := minSets + rng.Intn(maxSets-minSets+1); i > 0; i-- {
			out = append(out, randSet())
		}
		return out
	}

	iterations := 1000
	if testing.Short() {
		iterations = 200
	}
	found := 0
	for it := 0; it < iterations; it++ {
		q := keyQuery{prefix: prefix, require: [][]keySet{randSets(1, 3), randSets(1, 3)}, forbid: randSets(1, 5)}
		wantBudget, gotBudget := 1000000, 1000000
		want, wantTrunc := q.searchOne(&wantBudget)
		got, gotTrunc := q.search(&gotBudget)
		require.False(t, wantTrunc, "iteration %d", it)
		require.False(t, gotTrunc, "iteration %d", it)
		require.Equal(t, want, got, "iteration %d: %+v", it, q)
		if got {
			found++
		}
	}
	require.Greater(t, found, iterations/20)
	require.Less(t, found, iterations*19/20)
}
