package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamTypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/conductorone/baton-aws/internal/awspolicy"
	"github.com/conductorone/baton-sdk/pkg/session"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"github.com/stretchr/testify/require"
	"slices"
)

// disabledSessionStore stands in for the SDK's NoOpSessionStore.
type disabledSessionStore struct{ failingSessionStore }

func (d *disabledSessionStore) Get(context.Context, string, ...sessions.SessionStoreOption) ([]byte, bool, error) {
	return nil, false, fmt.Errorf("%w: operation Get is not supported", session.ErrSessionStoreDisabled)
}

func (d *disabledSessionStore) GetMany(context.Context, []string, ...sessions.SessionStoreOption) (map[string][]byte, []string, error) {
	return nil, nil, fmt.Errorf("%w: operation GetMany is not supported", session.ErrSessionStoreDisabled)
}

func (d *disabledSessionStore) Set(context.Context, string, []byte, ...sessions.SessionStoreOption) error {
	return fmt.Errorf("%w: operation Set is not supported", session.ErrSessionStoreDisabled)
}

func (d *disabledSessionStore) SetMany(context.Context, map[string][]byte, ...sessions.SessionStoreOption) error {
	return fmt.Errorf("%w: operation SetMany is not supported", session.ErrSessionStoreDisabled)
}

// sessionFake is memorySessionStore with the real stores' GetMany contract: a key
// that is absent is left out of the result, and "unprocessed" only means a key
// the store did not get to (never here).
type sessionFake struct{ *memorySessionStore }

func newSessionFake() *sessionFake { return &sessionFake{newMemorySessionStore()} }

func (s *sessionFake) GetMany(ctx context.Context, keys []string, o ...sessions.SessionStoreOption) (map[string][]byte, []string, error) {
	got, _, err := s.memorySessionStore.GetMany(ctx, keys, o...)
	return got, nil, err
}

// s3CountingSessionStore counts the calls that reach the store.
type s3CountingSessionStore struct {
	*sessionFake
	gets, sets int
}

func (c *s3CountingSessionStore) Get(ctx context.Context, k string, o ...sessions.SessionStoreOption) ([]byte, bool, error) {
	c.gets++
	return c.sessionFake.Get(ctx, k, o...)
}

func (c *s3CountingSessionStore) GetMany(ctx context.Context, k []string, o ...sessions.SessionStoreOption) (map[string][]byte, []string, error) {
	c.gets++
	return c.sessionFake.GetMany(ctx, k, o...)
}

func (c *s3CountingSessionStore) SetMany(ctx context.Context, v map[string][]byte, o ...sessions.SessionStoreOption) error {
	c.sets++
	return c.sessionFake.SetMany(ctx, v, o...)
}

// failIfCalledLoader fails the test when the loader goes to IAM.
func failIfCalledLoader(t *testing.T) *s3GrantsLoader {
	return &s3GrantsLoader{iamFor: func(context.Context, string) (s3GrantsIAMAPI, error) {
		t.Fatalf("IAM must not be called on a session store hit")
		return nil, nil
	}}
}

func sessionGrantsFor(t *testing.T, loader *s3GrantsLoader, ss sessions.SessionStore, policy string) []string {
	t.Helper()
	o := s3BucketBuilder(nil, "")
	o.enableGrants(loader)
	status := s3BucketPolicyStatusNone
	if policy != "" {
		status = s3BucketPolicyStatusPresent
	}
	grants, _, err := o.Grants(context.Background(), bucketResource(t, status, policy), resourceSdk.SyncOpAttrs{SyncID: "s1", Session: ss})
	require.NoError(t, err)
	return grantPrincipals(grants)
}

func TestS3GrantsSessionStoreHitMakesNoIAMCalls(t *testing.T) {
	ss := newSessionFake()
	api := fixtureIAM()
	builder := &s3GrantsLoader{iamFor: func(context.Context, string) (s3GrantsIAMAPI, error) { return api, nil }}
	want := sessionGrantsFor(t, builder, ss, "")
	require.NotEmpty(t, want)
	require.Equal(t, 2, api.calls)

	// A fresh loader stands for another invocation: empty memory, same store.
	got := sessionGrantsFor(t, failIfCalledLoader(t), ss, "")
	require.Equal(t, want, got)
}

func TestS3GrantsMemoryHitSkipsSessionStore(t *testing.T) {
	ss := &s3CountingSessionStore{sessionFake: newSessionFake()}
	api := fixtureIAM()
	loader := &s3GrantsLoader{iamFor: func(context.Context, string) (s3GrantsIAMAPI, error) { return api, nil }}
	sessionGrantsFor(t, loader, ss, "")
	gets, sets := ss.gets, ss.sets
	sessionGrantsFor(t, loader, ss, "")
	require.Equal(t, gets, ss.gets)
	require.Equal(t, sets, ss.sets)
}

func TestS3GrantsSessionMissingChunkRebuilds(t *testing.T) {
	ss := newSessionFake()
	api := fixtureIAM()
	loader := &s3GrantsLoader{iamFor: func(context.Context, string) (s3GrantsIAMAPI, error) { return api, nil }}
	want := sessionGrantsFor(t, loader, ss, "")
	for k := range ss.data {
		if k != s3AccountManifestKey(grantsAcct) && len(k) > 6 && k[len(k)-2:] == ":0" {
			delete(ss.data, k)
		}
	}
	api2 := fixtureIAM()
	loader2 := &s3GrantsLoader{iamFor: func(context.Context, string) (s3GrantsIAMAPI, error) { return api2, nil }}
	require.Equal(t, want, sessionGrantsFor(t, loader2, ss, ""))
	require.Equal(t, 2, api2.calls)
}

func TestS3GrantsDisabledSessionStoreFallsBackToMemory(t *testing.T) {
	api := fixtureIAM()
	loader := &s3GrantsLoader{iamFor: func(context.Context, string) (s3GrantsIAMAPI, error) { return api, nil }}
	ss := &disabledSessionStore{}
	got := sessionGrantsFor(t, loader, ss, "")
	require.NotEmpty(t, got)
	require.Equal(t, got, sessionGrantsFor(t, loader, ss, ""))
	require.Equal(t, 2, api.calls) // built once, memory only
	require.Empty(t, api.fetched[1:], "managed policy fetched at most once")
}

func TestS3GrantsSessionStoreErrorFailsClosed(t *testing.T) {
	api := fixtureIAM()
	loader := &s3GrantsLoader{iamFor: func(context.Context, string) (s3GrantsIAMAPI, error) { return api, nil }}
	o := s3BucketBuilder(nil, "")
	o.enableGrants(loader)
	_, _, err := o.Grants(context.Background(), bucketResource(t, s3BucketPolicyStatusNone, ""),
		resourceSdk.SyncOpAttrs{SyncID: "s1", Session: &failingSessionStore{}})
	require.ErrorContains(t, err, "session store")
	require.Zero(t, api.calls)
}

// principalsForRoundTrip returns the fixture account as built, and after a trip
// through the stored form.
func roundTripAccount(t *testing.T, data *s3AccountPolicies, target int) *s3AccountPolicies {
	t.Helper()
	chunks, err := chunkS3Account(compactS3Account(data), target)
	require.NoError(t, err)
	var all []s3CompactPrincipal
	for _, c := range chunks {
		raw, err := json.Marshal(c)
		require.NoError(t, err)
		var back []s3CompactPrincipal
		require.NoError(t, json.Unmarshal(raw, &back))
		all = append(all, back...)
	}
	out, err := expandS3Account(all)
	require.NoError(t, err)
	return out
}

func writableSet(data *s3AccountPolicies, b awspolicy.Bucket) []string {
	var out []string
	for _, p := range data.principals {
		if !p.mayWrite && !p.identity.MayWriteByBucketPolicy(b) {
			continue
		}
		if res := p.identity.EvaluateWriteObjects(b); res.Writable {
			out = append(out, fmt.Sprintf("%s %s truncated=%v", p.resourceType.GetId(), p.identity.ARN, res.Truncated))
		}
	}
	return out
}

func TestS3CompactFormRoundTripKeepsFixtureGrants(t *testing.T) {
	data, err := loadS3AccountPolicies(context.Background(), fixtureIAM(), nil, grantsAcct)
	require.NoError(t, err)
	back := roundTripAccount(t, data, 1) // one principal per chunk
	require.Len(t, back.principals, len(data.principals))
	for i := range data.principals {
		require.Equal(t, data.principals[i].mayWrite, back.principals[i].mayWrite, data.principals[i].identity.ARN)
	}

	bp := `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:role/named"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::data/*"},` +
		`{"Effect":"Deny","Principal":"*","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::data/tmp/*"}]}`
	doc, err := awspolicy.ParseDocument(bp)
	require.NoError(t, err)
	for _, name := range []string{"data", "other", "tmp"} {
		for _, pol := range []*awspolicy.Document{nil, doc} {
			b := awspolicy.Bucket{Partition: "aws", Name: name, AccountID: grantsAcct, Policy: pol}
			require.Equal(t, writableSet(data, b), writableSet(back, b), "bucket %s policy=%v", name, pol != nil)
		}
	}
}

// TestS3CompactFormRoundTripRandomPolicies compares random identities, with
// boundaries, before and after the compact form.
func TestS3CompactFormRoundTripRandomPolicies(t *testing.T) {
	rng := rand.New(rand.NewSource(7)) //nolint:gosec // deterministic test data
	actions := []string{"s3:PutObject", "s3:DeleteObject", "s3:*", "s3:Put*", "*", "s3:GetObject", "ec2:*", "S3:putobject"}
	resources := []string{"*", "arn:aws:s3:::data/*", "arn:aws:s3:::data/tmp/*", "arn:aws:s3:::data/${aws:username}/*", "arn:aws:s3:::other/*", "arn:aws:s3:::data"}
	pick := func(xs []string) []string {
		n := 1 + rng.Intn(2)
		out := make([]string, n)
		for i := range out {
			out[i] = xs[rng.Intn(len(xs))]
		}
		return out
	}
	randDoc := func() *awspolicy.Document {
		d := &awspolicy.Document{}
		for i, n := 0, 1+rng.Intn(4); i < n; i++ {
			st := awspolicy.Statement{Allow: rng.Intn(3) > 0, HasCondition: rng.Intn(4) == 0}
			if rng.Intn(4) == 0 {
				st.NotActions = pick(actions)
			} else {
				st.Actions = pick(actions)
			}
			if rng.Intn(4) == 0 {
				st.NotResources = pick(resources)
			} else {
				st.Resources = pick(resources)
			}
			d.Statements = append(d.Statements, st)
		}
		return d
	}
	data := &s3AccountPolicies{}
	for i := 0; i < 400; i++ {
		id := awspolicy.Identity{ARN: fmt.Sprintf("arn:aws:iam::%s:user/u%03d", grantsAcct, i), AccountID: grantsAcct, IsUser: rng.Intn(2) == 0}
		for j, n := 0, rng.Intn(3); j < n; j++ {
			id.Policies = append(id.Policies, randDoc())
		}
		if rng.Intn(2) == 0 {
			id.Boundary = randDoc()
		}
		rt := resourceTypeIAMUser
		if !id.IsUser {
			rt = resourceTypeRole
		}
		data.principals = append(data.principals, s3GrantPrincipal{resourceType: rt, identity: id, mayWrite: id.MayWriteByIdentityPolicy()})
	}
	back := roundTripAccount(t, data, 4096)
	for _, name := range []string{"data", "other"} {
		bp := awspolicy.Bucket{Partition: "aws", Name: name, AccountID: grantsAcct, Policy: randDoc()}
		for i := range bp.Policy.Statements {
			bp.Policy.Statements[i].Principal = awspolicy.Principal{Present: true, Any: true}
		}
		for _, b := range []awspolicy.Bucket{{Partition: "aws", Name: name, AccountID: grantsAcct}, bp} {
			want := writableSet(data, b)
			require.Equal(t, want, writableSet(back, b), "bucket %s", name)
		}
	}
}

func TestS3AccountChunking(t *testing.T) {
	data := &s3AccountPolicies{}
	for i := 0; i < 6000; i++ {
		id := awspolicy.Identity{
			ARN: fmt.Sprintf("arn:aws:iam::%s:role/r%05d", grantsAcct, i), AccountID: grantsAcct,
			Policies: []*awspolicy.Document{{Statements: []awspolicy.Statement{{Allow: true, Actions: []string{"s3:PutObject"}, Resources: []string{fmt.Sprintf("arn:aws:s3:::bucket-%05d/*", i)}}}}},
		}
		data.principals = append(data.principals, s3GrantPrincipal{resourceType: resourceTypeRole, identity: id, mayWrite: true})
	}
	chunks, err := chunkS3Account(compactS3Account(data), 100_000)
	require.NoError(t, err)
	require.Greater(t, len(chunks), 1)
	for _, c := range chunks {
		require.LessOrEqual(t, len(c), 100_000+400)
		require.True(t, json.Valid(c))
	}

	// Through the store at the real chunk size, with a store that holds many.
	ss := newSessionFake()
	require.NoError(t, writeS3AccountSession(context.Background(), ss, grantsAcct, compactS3Account(data)))
	got, found, err := readS3AccountSession(context.Background(), ss, grantsAcct)
	require.NoError(t, err)
	require.True(t, found)
	require.Len(t, got.principals, 6000)
	for i, p := range got.principals {
		require.Equal(t, data.principals[i].identity.ARN, p.identity.ARN)
		require.True(t, p.mayWrite)
	}
	for k, v := range ss.data {
		require.Less(t, len(v), sessions.MaxSessionStoreSizeLimit/2, k)
	}
}

func TestS3AccountChunkingManyChunksThroughStore(t *testing.T) {
	data := &s3AccountPolicies{}
	for i := 0; i < 50; i++ {
		id := awspolicy.Identity{ARN: fmt.Sprintf("arn:aws:iam::%s:user/u%02d", grantsAcct, i), AccountID: grantsAcct, IsUser: true}
		data.principals = append(data.principals, s3GrantPrincipal{resourceType: resourceTypeIAMUser, identity: id})
	}
	chunks, err := chunkS3Account(compactS3Account(data), 1)
	require.NoError(t, err)
	require.Len(t, chunks, 50)
	// Principals without S3-relevant statements are kept.
	back := roundTripAccount(t, data, 1)
	require.Len(t, back.principals, 50)
	require.True(t, slices.IsSortedFunc(back.principals, func(a, b s3GrantPrincipal) int {
		if a.identity.ARN < b.identity.ARN {
			return -1
		}
		return 1
	}))
}

func TestLoadManagedPolicyDocumentsFetchesOnlyMissing(t *testing.T) {
	const a, b, c = "arn:aws:iam::aws:policy/A", "arn:aws:iam::aws:policy/B", "arn:aws:iam::aws:policy/C"
	docA := grantsPolicy("Allow", `"s3:*"`, `"*"`)
	ss := newSessionFake()
	require.NoError(t, session.SetJSON(context.Background(), ss, s3GrantsManagedPolicyCacheKeyPrefix+a, docA))
	api := &fakeGrantsIAM{managed: map[string]string{
		a: "SHOULD-NOT-BE-READ", b: grantsPolicy("Allow", `"s3:GetObject"`, `"*"`), c: grantsPolicy("Deny", `"s3:*"`, `"*"`),
	}}
	got, err := loadManagedPolicyDocuments(context.Background(), api, ss, grantsAcct, []string{a, b, c})
	require.NoError(t, err)
	require.Equal(t, docA, got[a])
	require.Len(t, got, 3)
	require.ElementsMatch(t, []string{b, c}, api.fetched)

	// What was fetched is now stored: nothing is fetched again.
	api2 := &fakeGrantsIAM{}
	got2, err := loadManagedPolicyDocuments(context.Background(), api2, ss, grantsAcct, []string{a, b, c})
	require.NoError(t, err)
	require.Equal(t, got, got2)
	require.Empty(t, api2.fetched)
}

func TestLoadManagedPolicyDocumentsDisabledStoreFetchesAll(t *testing.T) {
	const a = "arn:aws:iam::aws:policy/A"
	api := &fakeGrantsIAM{managed: map[string]string{a: grantsPolicy("Allow", `"s3:*"`, `"*"`)}}
	got, err := loadManagedPolicyDocuments(context.Background(), api, &disabledSessionStore{}, grantsAcct, []string{a})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, []string{a}, api.fetched)
}

// corruptSessionRebuilds seeds the store from a first build, applies corrupt to
// it, and requires a fresh loader to rebuild from IAM (two calls) to the same
// grants, without failing.
func corruptSessionRebuilds(t *testing.T, corrupt func(ss *sessionFake)) {
	t.Helper()
	ss := newSessionFake()
	api := fixtureIAM()
	loader := &s3GrantsLoader{iamFor: func(context.Context, string) (s3GrantsIAMAPI, error) { return api, nil }}
	want := sessionGrantsFor(t, loader, ss, "")
	require.NotEmpty(t, want)
	corrupt(ss)
	api2 := fixtureIAM()
	loader2 := &s3GrantsLoader{iamFor: func(context.Context, string) (s3GrantsIAMAPI, error) { return api2, nil }}
	require.Equal(t, want, sessionGrantsFor(t, loader2, ss, ""))
	require.GreaterOrEqual(t, api2.calls, 1, "rebuilt from IAM")
}

func firstChunkKey(t *testing.T, ss *sessionFake) string {
	t.Helper()
	for k := range ss.data {
		if strings.HasPrefix(k, "s3grants:acct:"+grantsAcct+":chunk:") {
			return k
		}
	}
	t.Fatal("no chunk stored")
	return ""
}

func TestS3GrantsSessionCorruptManifestRebuilds(t *testing.T) {
	corruptSessionRebuilds(t, func(ss *sessionFake) { ss.data[s3AccountManifestKey(grantsAcct)] = []byte("not json") })
}

func TestS3GrantsSessionUnknownFormatRebuilds(t *testing.T) {
	corruptSessionRebuilds(t, func(ss *sessionFake) {
		ss.data[s3AccountManifestKey(grantsAcct)] = []byte(`{"v":99,"b":"x","n":1}`)
	})
}

func TestS3GrantsSessionCorruptChunkRebuilds(t *testing.T) {
	corruptSessionRebuilds(t, func(ss *sessionFake) { ss.data[firstChunkKey(t, ss)] = []byte(`{"not":"an array"}`) })
}

func TestS3GrantsSessionUnknownPrincipalTypeRebuilds(t *testing.T) {
	corruptSessionRebuilds(t, func(ss *sessionFake) {
		k := firstChunkKey(t, ss)
		ss.data[k] = []byte(strings.ReplaceAll(string(ss.data[k]), `"t":"iam_user"`, `"t":"mystery"`))
		require.Contains(t, string(ss.data[k]), "mystery")
	})
}

func TestS3GrantsSessionErrorNamesAccount(t *testing.T) {
	_, _, err := readS3AccountSession(context.Background(), &failingSessionStore{}, grantsAcct)
	require.ErrorContains(t, err, "baton-aws: session store: reading manifest for account "+grantsAcct)
	require.NotContains(t, err.Error(), "Session Storage")
}

func TestLoadManagedPolicyDocumentsBadCachedDocumentIsRefetched(t *testing.T) {
	const a, b = "arn:aws:iam::aws:policy/A", "arn:aws:iam::aws:policy/B"
	good := grantsPolicy("Allow", `"s3:*"`, `"*"`)
	ss := newSessionFake()
	ss.data[s3GrantsManagedPolicyCacheKeyPrefix+a] = []byte(`12`)          // not a JSON string
	ss.data[s3GrantsManagedPolicyCacheKeyPrefix+b] = []byte(`"{not json"`) // a string, not a policy
	api := &fakeGrantsIAM{managed: map[string]string{a: good, b: good}}
	got, err := loadManagedPolicyDocuments(context.Background(), api, ss, grantsAcct, []string{a, b})
	require.NoError(t, err)
	require.Equal(t, map[string]string{a: good, b: good}, got)
	require.ElementsMatch(t, []string{a, b}, api.fetched)
}

// paddedAccountDetails builds one account with roles whose policies carry many
// statements that cannot match a write action, plus one that can.
func paddedAccountDetails(acct string, roles, pad int) []*iam.GetAccountAuthorizationDetailsOutput {
	var sts []string
	for i := 0; i < pad; i++ {
		switch i % 3 {
		case 0:
			sts = append(sts, fmt.Sprintf(`{"Effect":"Allow","Action":["ec2:Describe*","ec2:RunInstances"],"Resource":"arn:aws:ec2:*:%s:instance/i-%d"}`, acct, i))
		case 1:
			sts = append(sts, fmt.Sprintf(`{"Effect":"Allow","Action":"iam:Get*","Resource":"arn:aws:iam::%s:user/u%d"}`, acct, i))
		default:
			sts = append(sts, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data-%d/*"}`, i))
		}
	}
	padding := strings.Join(sts, ",")
	var rl []iamTypes.RoleDetail
	for r := 0; r < roles; r++ {
		doc := `{"Version":"2012-10-17","Statement":[` + padding + `,{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::data/*"}]}`
		if r%2 == 1 {
			doc = `{"Version":"2012-10-17","Statement":[` + padding + `]}`
		}
		rl = append(rl, iamTypes.RoleDetail{
			Arn: awsSdk.String(fmt.Sprintf("arn:aws:iam::%s:role/r%d", acct, r)), RoleName: awsSdk.String(fmt.Sprintf("r%d", r)),
			RolePolicyList: []iamTypes.PolicyDetail{inlinePolicy("p", doc)},
		})
	}
	return []*iam.GetAccountAuthorizationDetailsOutput{{RoleDetailList: rl}}
}

func policySize(t *testing.T, data *s3AccountPolicies) (int, int) {
	t.Helper()
	var size, statements int
	for _, p := range data.principals {
		docs := append([]*awspolicy.Document{p.identity.Boundary}, p.identity.Policies...)
		for _, d := range docs {
			if d == nil {
				continue
			}
			b, err := json.Marshal(d)
			require.NoError(t, err)
			size += len(b)
			statements += len(d.Statements)
		}
	}
	return size, statements
}

func TestS3GrantsLoaderRetainsOnlyFilteredPolicies(t *testing.T) {
	const roles, pad = 20, 60
	accts := []string{"111111111111", "222222222222", "333333333333"}
	apis := map[string]*fakeGrantsIAM{}
	for _, a := range accts {
		apis[a] = &fakeGrantsIAM{pages: paddedAccountDetails(a, roles, pad)}
	}
	loader := &s3GrantsLoader{iamFor: func(_ context.Context, a string) (s3GrantsIAMAPI, error) { return apis[a], nil }}
	opts := resourceSdk.SyncOpAttrs{SyncID: "s1"}
	for _, a := range accts {
		kept, err := loader.policies(context.Background(), opts, a)
		require.NoError(t, err)
		full, err := loadS3AccountPolicies(context.Background(), apis[a], nil, a)
		require.NoError(t, err)

		keptSize, keptStmts := policySize(t, kept)
		fullSize, fullStmts := policySize(t, full)
		t.Logf("account %s: retained %d bytes / %d statements, unfiltered %d bytes / %d statements", a, keptSize, keptStmts, fullSize, fullStmts)
		require.Equal(t, roles/2, keptStmts, "only the write-relevant statement of each writing role is kept")
		require.Equal(t, roles*pad+roles/2, fullStmts)
		require.Less(t, keptSize*10, fullSize)

		pol, err := awspolicy.ParseDocument(`{"Statement":[]}`)
		require.NoError(t, err)
		for _, bucket := range []string{"data", "other"} {
			b := awspolicy.Bucket{Partition: "aws", Name: bucket, AccountID: a, Policy: pol}
			got := writableSet(kept, b)
			require.Equal(t, writableSet(full, b), got, bucket)
			if bucket == "data" {
				require.Len(t, got, roles/2)
			}
		}
	}
}
