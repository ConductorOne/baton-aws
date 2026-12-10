package connector

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/conductorone/baton-aws/internal/awspolicy"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/session"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
)

const (
	// s3AccountSessionFormat is bumped when the compact form changes, so a store
	// written by another version reads as a miss.
	s3AccountSessionFormat = 1

	// s3AccountChunkTargetBytes is the JSON size each chunk is cut at. The store
	// takes ~4 MB per value; this stays far below it.
	s3AccountChunkTargetBytes = 1 << 20
)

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

// compactS3Account converts a built account to its stored form and back; the
// session store holds the former. Evaluation results are identical.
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
// on a miss, a format mismatch or a missing chunk (all rebuild).
func readS3AccountSession(ctx context.Context, ss sessions.SessionStore, accountID string) (*s3AccountPolicies, bool, error) {
	m, found, err := session.GetJSON[s3AccountManifest](ctx, ss, s3AccountManifestKey(accountID))
	if err != nil {
		return nil, false, err
	}
	if !found || m.Format != s3AccountSessionFormat || m.Chunks < 0 {
		return nil, false, nil
	}
	keys := make([]string, m.Chunks)
	for i := range keys {
		keys[i] = s3AccountChunkKey(accountID, m.BuildID, i)
	}
	got, err := session.GetManyJSON[[]s3CompactPrincipal](ctx, ss, keys)
	if err != nil {
		return nil, false, err
	}
	var all []s3CompactPrincipal
	for _, k := range keys {
		chunk, ok := got[k]
		if !ok {
			return nil, false, nil
		}
		all = append(all, chunk...)
	}
	data, err := expandS3Account(all)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// writeS3AccountSession stores the chunks, then the manifest that names them.
func writeS3AccountSession(ctx context.Context, ss sessions.SessionStore, accountID string, data *s3AccountPolicies) error {
	chunks, err := chunkS3Account(compactS3Account(data), s3AccountChunkTargetBytes)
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
		return err
	}
	return session.SetJSON(ctx, ss, s3AccountManifestKey(accountID), s3AccountManifest{
		Format: s3AccountSessionFormat, BuildID: buildID, Chunks: len(chunks),
	})
}

// loadManagedPolicyDocuments returns the document of each AWS-managed policy
// ARN, as raw JSON. It reads the session store in one batch, fetches only the
// missing ones from IAM, and stores what it fetched. A disabled or absent store
// means everything comes from IAM.
func loadManagedPolicyDocuments(ctx context.Context, api s3GrantsIAMAPI, ss sessions.SessionStore, arns []string) (map[string]string, error) {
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
		got, err := session.GetManyJSON[string](ctx, ss, keys)
		switch {
		case s3SessionDisabled(err):
			useStore = false
		case err != nil:
			return nil, fmt.Errorf("baton-aws: Session Storage reading operation failed: %w", err)
		default:
			for _, a := range arns {
				if raw, ok := got[s3GrantsManagedPolicyCacheKeyPrefix+a]; ok {
					out[a] = raw
				}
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
			return nil, fmt.Errorf("baton-aws: Session Storage writing operation failed: %w", err)
		}
	}
	return out, nil
}
