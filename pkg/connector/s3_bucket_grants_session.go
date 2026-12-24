package connector

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"

	"github.com/conductorone/baton-aws/internal/awspolicy"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/session"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
)

const (
	// s3AccountSessionFormat is bumped when the compact form changes, so a store
	// written by another version reads as a miss.
	s3AccountSessionFormat = 1

	// s3AccountChunkTargetBytes is the JSON size each chunk is cut at. The store
	// takes ~4 MB per value; this stays far below it.
	s3AccountChunkTargetBytes = 1 << 20

	// s3AccountChunkReadBatch is how many chunk keys one GetMany asks for. The
	// store cuts each GetMany response at sessions.MaxSessionStoreSizeLimit (~4 MB)
	// and returns the rest as unprocessed keys; in hosted mode the SDK's
	// MemorySessionCache turns any unprocessed key into an error instead of
	// retrying. Chunks are up to s3AccountChunkTargetBytes (1 MiB, a little more
	// when one principal alone is bigger), so 3 of them stay under the cap.
	s3AccountChunkReadBatch = 3
)

// Compile-time guard: a full batch of chunks must fit in one store response. It
// fails to build if the chunk size or the batch grows past the cap.
const _ = uint(sessions.MaxSessionStoreSizeLimit - s3AccountChunkTargetBytes*s3AccountChunkReadBatch)

func s3AccountManifestKey(accountID string) string {
	return fmt.Sprintf("s3grants:acct:%s:manifest", accountID)
}

// Chunk keys carry the build id, so a reader never mixes chunks of two builds
// that raced and cut the principals at different places.
func s3AccountChunkKey(accountID, buildID string, i int) string {
	return fmt.Sprintf("s3grants:acct:%s:chunk:%s:%d", accountID, buildID, i)
}

// s3AccountManifest is written last, after every chunk it names.
type s3AccountManifest struct {
	Format  int    `json:"v"`
	BuildID string `json:"b"`
	Chunks  int    `json:"n"`
}

// s3CompactStatement is a policy statement reduced to what the evaluator reads
// for identity and boundary documents (no Principal element).
type s3CompactStatement struct {
	Allow        bool     `json:"a,omitempty"`
	Actions      []string `json:"ac,omitempty"`
	NotActions   []string `json:"na,omitempty"`
	Resources    []string `json:"r,omitempty"`
	NotResources []string `json:"nr,omitempty"`
	HasCondition bool     `json:"c,omitempty"`
}

// s3CompactPrincipal is the stored form of an s3GrantPrincipal: only the
// statements that could match s3:PutObject or s3:DeleteObject survive, merged
// into one identity document (the evaluator unions identity documents).
type s3CompactPrincipal struct {
	Type      string               `json:"t"`
	ARN       string               `json:"arn"`
	AccountID string               `json:"acct"`
	IsUser    bool                 `json:"u,omitempty"`
	Policy    []s3CompactStatement `json:"p,omitempty"`
	// Boundary is nil when the principal has no boundary: a present boundary
	// with no relevant statements still denies everything, so it must stay
	// distinguishable.
	Boundary *[]s3CompactStatement `json:"b,omitempty"`
}

func compactStatements(docs ...*awspolicy.Document) []s3CompactStatement {
	var out []s3CompactStatement
	for _, d := range docs {
		if d == nil {
			continue
		}
		for _, st := range d.Statements {
			if !st.MayMatchWriteAction() {
				continue
			}
			out = append(out, s3CompactStatement{
				Allow: st.Allow, Actions: st.Actions, NotActions: st.NotActions,
				Resources: st.Resources, NotResources: st.NotResources, HasCondition: st.HasCondition,
			})
		}
	}
	return out
}

func expandStatements(cs []s3CompactStatement) *awspolicy.Document {
	doc := &awspolicy.Document{Statements: make([]awspolicy.Statement, 0, len(cs))}
	for _, c := range cs {
		doc.Statements = append(doc.Statements, awspolicy.Statement{
			Allow: c.Allow, Actions: c.Actions, NotActions: c.NotActions,
			Resources: c.Resources, NotResources: c.NotResources, HasCondition: c.HasCondition,
		})
	}
	return doc
}

func compactPrincipal(p s3GrantPrincipal) s3CompactPrincipal {
	c := s3CompactPrincipal{
		Type:      p.resourceType.GetId(),
		ARN:       p.identity.ARN,
		AccountID: p.identity.AccountID,
		IsUser:    p.identity.IsUser,
		Policy:    compactStatements(p.identity.Policies...),
	}
	if p.identity.Boundary != nil {
		b := compactStatements(p.identity.Boundary)
		if b == nil {
			b = []s3CompactStatement{}
		}
		c.Boundary = &b
	}
	return c
}

func s3ResourceTypeByID(id string) (*v2.ResourceType, error) {
	switch id {
	case resourceTypeIAMUser.GetId():
		return resourceTypeIAMUser, nil
	case resourceTypeIAMGroup.GetId():
		return resourceTypeIAMGroup, nil
	case resourceTypeRole.GetId():
		return resourceTypeRole, nil
	}
	return nil, fmt.Errorf("baton-aws: stored s3 grants principal has unknown resource type %q", id)
}

func (c s3CompactPrincipal) expand() (s3GrantPrincipal, error) {
	rt, err := s3ResourceTypeByID(c.Type)
	if err != nil {
		return s3GrantPrincipal{}, err
	}
	id := awspolicy.Identity{ARN: c.ARN, AccountID: c.AccountID, IsUser: c.IsUser}
	if len(c.Policy) > 0 {
		id.Policies = []*awspolicy.Document{expandStatements(c.Policy)}
	}
	if c.Boundary != nil {
		id.Boundary = expandStatements(*c.Boundary)
	}
	return s3GrantPrincipal{resourceType: rt, identity: id, mayWrite: id.MayWriteByIdentityPolicy()}, nil
}

// compactS3Account converts a built account to its stored form (expandS3Account
// converts back). Evaluation results are identical, and the stored form is far
// smaller than the full policy documents.
func compactS3Account(data *s3AccountPolicies) []s3CompactPrincipal {
	out := make([]s3CompactPrincipal, 0, len(data.principals))
	for _, p := range data.principals {
		out = append(out, compactPrincipal(p))
	}
	return out
}

func expandS3Account(cs []s3CompactPrincipal) (*s3AccountPolicies, error) {
	out := &s3AccountPolicies{principals: make([]s3GrantPrincipal, 0, len(cs))}
	for _, c := range cs {
		p, err := c.expand()
		if err != nil {
			return nil, err
		}
		out.principals = append(out.principals, p)
	}
	return out, nil
}

// chunkS3Account cuts the principals (already in sort order) into JSON arrays of
// about s3AccountChunkTargetBytes each.
func chunkS3Account(cs []s3CompactPrincipal, target int) ([]json.RawMessage, error) {
	var chunks []json.RawMessage
	var cur []byte
	flush := func() {
		if cur != nil {
			chunks = append(chunks, json.RawMessage(append(cur, ']')))
			cur = nil
		}
	}
	for _, c := range cs {
		b, err := json.Marshal(c)
		if err != nil {
			return nil, fmt.Errorf("baton-aws: encoding s3 grants principal %s: %w", c.ARN, err)
		}
		if cur != nil && len(cur)+len(b)+1 > target {
			flush()
		}
		if cur == nil {
			cur = append(cur, '[')
		} else {
			cur = append(cur, ',')
		}
		cur = append(cur, b...)
	}
	flush()
	return chunks, nil
}

// s3SessionDisabled reports whether err says the connector runs without a
// session store.
func s3SessionDisabled(err error) bool {
	return errors.Is(err, session.ErrSessionStoreDisabled)
}

// readS3AccountSession loads an account from the session store. found is false
// when the entry cannot be used (absent, written by another format version,
// missing a chunk, or undecodable): the caller rebuilds from IAM, which is always
// correct, so unreadable cached data is never worth failing a sync over. Only
// real store errors are returned.
func readS3AccountSession(ctx context.Context, ss sessions.SessionStore, accountID string) (*s3AccountPolicies, bool, error) {
	l := ctxzap.Extract(ctx)
	miss := func(reason string, err error) (*s3AccountPolicies, bool, error) {
		l.Debug("baton-aws: stored s3 grants policies are unusable, rebuilding from IAM",
			zap.String("account_id", accountID), zap.String("reason", reason), zap.Error(err))
		return nil, false, nil
	}
	manifestKey := s3AccountManifestKey(accountID)
	raw, found, err := ss.Get(ctx, manifestKey)
	if err != nil {
		return nil, false, fmt.Errorf("baton-aws: session store: reading manifest for account %s: %w", accountID, err)
	}
	if !found {
		return nil, false, nil
	}
	var m s3AccountManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return miss("manifest does not decode", err)
	}
	if m.Format != s3AccountSessionFormat || m.Chunks < 0 {
		return miss("manifest has an unknown format", nil)
	}
	keys := make([]string, m.Chunks)
	for i := range keys {
		keys[i] = s3AccountChunkKey(accountID, m.BuildID, i)
	}
	got, err := getS3SessionChunks(ctx, ss, keys)
	if err != nil {
		return nil, false, fmt.Errorf("baton-aws: session store: reading chunks for account %s: %w", accountID, err)
	}
	var all []s3CompactPrincipal
	for _, k := range keys {
		b, ok := got[k]
		if !ok {
			return miss("a chunk is missing", nil)
		}
		var chunk []s3CompactPrincipal
		if err := json.Unmarshal(b, &chunk); err != nil {
			return miss("a chunk does not decode", err)
		}
		all = append(all, chunk...)
	}
	data, err := expandS3Account(all)
	if err != nil {
		return miss("a stored principal is not usable", err)
	}
	return data, true, nil
}

// getS3SessionChunks reads the chunk keys s3AccountChunkReadBatch at a time, so
// no response can pass the store's size cap (see s3AccountChunkReadBatch).
func getS3SessionChunks(ctx context.Context, ss sessions.SessionStore, keys []string) (map[string][]byte, error) {
	all := make(map[string][]byte, len(keys))
	for start := 0; start < len(keys); start += s3AccountChunkReadBatch {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		end := min(start+s3AccountChunkReadBatch, len(keys))
		got, err := session.UnrollGetMany[[]byte](ctx, ss, keys[start:end])
		if err != nil {
			return nil, err
		}
		maps.Copy(all, got)
	}
	return all, nil
}

// writeS3AccountSession stores the chunks, then the manifest that names them.
func writeS3AccountSession(ctx context.Context, ss sessions.SessionStore, accountID string, compact []s3CompactPrincipal) error {
	chunks, err := chunkS3Account(compact, s3AccountChunkTargetBytes)
	if err != nil {
		return err
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("baton-aws: generating s3 grants build id: %w", err)
	}
	buildID := hex.EncodeToString(nonce[:])
	items := make(map[string]json.RawMessage, len(chunks))
	for i, c := range chunks {
		items[s3AccountChunkKey(accountID, buildID, i)] = c
	}
	if err := session.SetManyJSON(ctx, ss, items); err != nil {
		return fmt.Errorf("baton-aws: session store: writing chunks for account %s: %w", accountID, err)
	}
	err = session.SetJSON(ctx, ss, s3AccountManifestKey(accountID), s3AccountManifest{
		Format: s3AccountSessionFormat, BuildID: buildID, Chunks: len(chunks),
	})
	if err != nil {
		return fmt.Errorf("baton-aws: session store: writing manifest for account %s: %w", accountID, err)
	}
	return nil
}

// loadManagedPolicyDocuments returns the document of each AWS-managed policy
// ARN, as raw JSON. It reads the session store (UnrollGetMany sends at most 100
// keys per call; the largest AWS-managed document is about 150 KB and the 100
// largest together about 1.6 MB, under the store's 4 MB response cap), fetches
// only the missing ones from
// IAM, and stores what it fetched. A disabled or absent store
// means everything comes from IAM. A cached document that does not parse counts
// as missing and is fetched again. accountID only labels errors and logs.
func loadManagedPolicyDocuments(ctx context.Context, api s3GrantsIAMAPI, ss sessions.SessionStore, accountID string, arns []string) (map[string]string, error) {
	out := make(map[string]string, len(arns))
	if len(arns) == 0 {
		return out, nil
	}
	useStore := ss != nil
	if useStore {
		keys := make([]string, len(arns))
		for i, a := range arns {
			keys[i] = s3GrantsManagedPolicyCacheKeyPrefix + a
		}
		got, err := session.UnrollGetMany[[]byte](ctx, ss, keys)
		switch {
		case s3SessionDisabled(err):
			useStore = false
		case err != nil:
			return nil, fmt.Errorf("baton-aws: session store: reading managed policies for account %s: %w", accountID, err)
		default:
			for _, a := range arns {
				b, ok := got[s3GrantsManagedPolicyCacheKeyPrefix+a]
				if !ok {
					continue
				}
				var raw string
				if err := json.Unmarshal(b, &raw); err != nil {
					ctxzap.Extract(ctx).Debug("baton-aws: stored managed policy does not decode, fetching it from IAM",
						zap.String("account_id", accountID), zap.String("policy_arn", a), zap.Error(err))
					continue
				}
				if _, err := awspolicy.ParseDocument(raw); err != nil {
					ctxzap.Extract(ctx).Debug("baton-aws: stored managed policy does not parse, fetching it from IAM",
						zap.String("account_id", accountID), zap.String("policy_arn", a), zap.Error(err))
					continue
				}
				out[a] = raw
			}
		}
	}
	fetched := map[string]string{}
	for _, a := range arns {
		if _, ok := out[a]; ok {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw, err := fetchManagedPolicyDocument(ctx, api, a)
		if err != nil {
			return nil, err
		}
		out[a] = raw
		fetched[s3GrantsManagedPolicyCacheKeyPrefix+a] = raw
	}
	if useStore && len(fetched) > 0 {
		if err := session.SetManyJSON(ctx, ss, fetched); err != nil && !s3SessionDisabled(err) {
			return nil, fmt.Errorf("baton-aws: session store: writing managed policies for account %s: %w", accountID, err)
		}
	}
	return out, nil
}
