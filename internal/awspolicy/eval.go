package awspolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// maxSearchStates is the number of product states one evaluation may visit,
// shared by all its searches. Policies are short, so this is only a guard; when it
// is used up the query reports "a key exists" (over-report) and flags the result
// as truncated instead of failing.
// It is a variable so tests can lower it.
var maxSearchStates = 50000

// disableBucketFilter turns off the bucket-relevance filter. Tests use it to
// check that the filter never changes a result.
var disableBucketFilter = false

// Actions the evaluator decides on.
const (
	ActionPutObject    = "s3:PutObject"
	ActionDeleteObject = "s3:DeleteObject"
)

var writeActions = []string{ActionPutObject, ActionDeleteObject}

// Principal is a bucket policy Principal element.
type Principal struct {
	// Present is false when the statement has no Principal element.
	Present bool
	// NotPrincipal is set for a NotPrincipal element. It is not evaluated.
	NotPrincipal bool
	// Any is set for "*" or {"AWS": "*"}.
	Any bool
	// AWS holds the AWS principal values (ARNs or bare account IDs).
	AWS []string
}

// Statement is one policy statement, reduced to what the evaluator reads.
type Statement struct {
	Allow        bool
	Actions      []string
	NotActions   []string
	Resources    []string
	NotResources []string
	Principal    Principal
	// HasCondition is set when the statement has a non-empty Condition block.
	// A conditional Allow counts as allowing; a conditional Deny is not applied.
	HasCondition bool
}

// Document is a parsed policy document.
type Document struct {
	Statements []Statement
}

type rawStatement struct {
	Effect       string          `json:"Effect"`
	Action       json.RawMessage `json:"Action"`
	NotAction    json.RawMessage `json:"NotAction"`
	Resource     json.RawMessage `json:"Resource"`
	NotResource  json.RawMessage `json:"NotResource"`
	Principal    json.RawMessage `json:"Principal"`
	NotPrincipal json.RawMessage `json:"NotPrincipal"`
	Condition    json.RawMessage `json:"Condition"`
}

// ParseDocument parses a policy document. URL-encoded documents, as IAM returns
// them, are decoded first.
func ParseDocument(raw string) (*Document, error) {
	decoded, err := DecodePolicyDocument(raw)
	if err != nil {
		return nil, fmt.Errorf("baton-aws: decoding policy document: %w", err)
	}
	var top struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(decoded), &top); err != nil {
		return nil, fmt.Errorf("baton-aws: parsing policy document: %w", err)
	}
	if len(top.Statement) == 0 {
		return nil, errors.New("baton-aws: policy document has no Statement")
	}

	var rawStatements []rawStatement
	switch firstByte(top.Statement) {
	case '[':
		if err := json.Unmarshal(top.Statement, &rawStatements); err != nil {
			return nil, fmt.Errorf("baton-aws: parsing policy statements: %w", err)
		}
	case '{':
		var one rawStatement
		if err := json.Unmarshal(top.Statement, &one); err != nil {
			return nil, fmt.Errorf("baton-aws: parsing policy statement: %w", err)
		}
		rawStatements = []rawStatement{one}
	default:
		return nil, errors.New("baton-aws: policy Statement must be an object or an array")
	}

	doc := &Document{}
	for _, rs := range rawStatements {
		st, err := rs.toStatement()
		if err != nil {
			return nil, err
		}
		doc.Statements = append(doc.Statements, st)
	}
	return doc, nil
}

func (rs rawStatement) toStatement() (Statement, error) {
	var st Statement
	switch rs.Effect {
	case "Allow":
		st.Allow = true
	case "Deny":
	default:
		return st, fmt.Errorf("baton-aws: policy statement has unknown Effect %q", rs.Effect)
	}
	var err error
	if st.Actions, err = stringList(rs.Action); err != nil {
		return st, fmt.Errorf("baton-aws: policy Action: %w", err)
	}
	if st.NotActions, err = stringList(rs.NotAction); err != nil {
		return st, fmt.Errorf("baton-aws: policy NotAction: %w", err)
	}
	if st.Resources, err = stringList(rs.Resource); err != nil {
		return st, fmt.Errorf("baton-aws: policy Resource: %w", err)
	}
	if st.NotResources, err = stringList(rs.NotResource); err != nil {
		return st, fmt.Errorf("baton-aws: policy NotResource: %w", err)
	}
	if st.Principal, err = parsePrincipal(rs.Principal, rs.NotPrincipal); err != nil {
		return st, err
	}
	st.HasCondition = hasConditionBlock(rs.Condition)
	return st, nil
}

func firstByte(b json.RawMessage) byte {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			return c
		}
	}
	return 0
}

// stringList reads a JSON value that is either a string or an array of strings.
func stringList(raw json.RawMessage) ([]string, error) {
	switch firstByte(raw) {
	case 0:
		return nil, nil
	case '"':
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
		return []string{s}, nil
	case '[':
		var l []string
		if err := json.Unmarshal(raw, &l); err != nil {
			return nil, err
		}
		return l, nil
	default:
		if string(raw) == "null" {
			return nil, nil
		}
		return nil, errors.New("expected a string or an array of strings")
	}
}

func hasConditionBlock(raw json.RawMessage) bool {
	if firstByte(raw) != '{' {
		return false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		// Unreadable: assume it is a condition rather than lose it.
		return true
	}
	return len(m) > 0
}

func parsePrincipal(principal, notPrincipal json.RawMessage) (Principal, error) {
	var p Principal
	if firstByte(notPrincipal) != 0 && string(notPrincipal) != "null" {
		p.NotPrincipal = true
		return p, nil
	}
	switch firstByte(principal) {
	case 0:
		return p, nil
	case '"':
		var s string
		if err := json.Unmarshal(principal, &s); err != nil {
			return p, fmt.Errorf("baton-aws: policy Principal: %w", err)
		}
		p.Present = true
		p.Any = s == "*"
		return p, nil
	case '{':
		var m map[string]json.RawMessage
		if err := json.Unmarshal(principal, &m); err != nil {
			return p, fmt.Errorf("baton-aws: policy Principal: %w", err)
		}
		p.Present = true
		if awsRaw, ok := m["AWS"]; ok {
			l, err := stringList(awsRaw)
			if err != nil {
				return p, fmt.Errorf("baton-aws: policy Principal AWS: %w", err)
			}
			for _, v := range l {
				if v == "*" {
					p.Any = true
				}
			}
			p.AWS = l
		}
		return p, nil
	default:
		return p, errors.New("baton-aws: policy Principal must be a string or an object")
	}
}

// globMatchFold reports whether s matches the glob pattern ('*' any sequence, '?'
// any one character), ignoring case. It is used for IAM action names.
func globMatchFold(pattern, s string) bool {
	return globMatch([]rune(strings.ToLower(pattern)), []rune(strings.ToLower(s)))
}

func globMatch(p, s []rune) bool {
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi++
			si++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// actionApplies reports whether the statement's Action/NotAction covers action.
func (st Statement) actionApplies(action string) bool {
	if len(st.Actions) > 0 {
		for _, a := range st.Actions {
			if globMatchFold(a, action) {
				return true
			}
		}
		return false
	}
	if len(st.NotActions) > 0 {
		for _, a := range st.NotActions {
			if globMatchFold(a, action) {
				return false
			}
		}
		return true
	}
	return false
}

// keySet is a set of object ARNs, expressed as globs: the union of globs, its
// complement, or every ARN.
type keySet struct {
	all        bool
	globs      []string
	complement bool
}

var policyVariable = regexp.MustCompile(`\$\{[^}]*\}`)

// keySet converts the statement's resource scope into a keySet. ok is false when
// the statement cannot contribute: it names no resource, or it is a Deny whose
// scope reduces to nothing certain.
//
// Policy variables are not resolved. An Allow with a variable in Resource has the
// variable replaced by '*', which matches a superset of what the variable can
// expand to; an Allow with a variable in NotResource matches every key. Both
// over-report. A Deny with variables in Resource drops only the entries that
// carry a variable and keeps the literal ones (if none remain the Deny does not
// apply), so one variable entry does not disable the whole Deny.
func (st Statement) keySet() (keySet, bool) {
	allow := st.Allow
	switch {
	case len(st.Resources) > 0:
		globs := make([]string, 0, len(st.Resources))
		for _, r := range st.Resources {
			if policyVariable.MatchString(r) {
				if !allow {
					continue
				}
				r = policyVariable.ReplaceAllString(r, "*")
			}
			globs = append(globs, r)
		}
		if len(globs) == 0 {
			return keySet{}, false
		}
		return keySet{globs: globs}, true
	case len(st.NotResources) > 0:
		for _, r := range st.NotResources {
			if policyVariable.MatchString(r) {
				if !allow {
					// A Deny's NotResource is a complement: dropping a variable
					// entry would widen the Deny to keys it may not cover, so when
					// any entry has a variable the complement is uncertain and the
					// Deny is treated as not applying.
					return keySet{}, false
				}
				return keySet{all: true}, true
			}
		}
		return keySet{globs: st.NotResources, complement: true}, true
	default:
		return keySet{}, false
	}
}

// globMayMatchUnder reports whether some object ARN with a non-empty key under
// prefix (which ends in '/') matches the glob: the glob must be compatible with
// the prefix and still be able to consume at least one more character. A glob
// that matches only the bare prefix is not compatible.
func globMayMatchUnder(glob, prefix string) bool {
	n := compileGlob(glob)
	states := n.start()
	for _, r := range prefix {
		states = n.step(states, r)
	}
	// A live state before the end still has a token left, and every token can
	// consume at least one character, so a non-empty key can finish the match.
	for i := 0; i < len(n.toks); i++ {
		if states[i] {
			return true
		}
	}
	return false
}

// relevantTo returns the key set restricted to what can matter for objects under
// prefix. ok is false when no object of the bucket can be in the set. Complements
// and "all" sets are always kept.
func (ks keySet) relevantTo(prefix string) (keySet, bool) {
	if ks.all || ks.complement || disableBucketFilter {
		return ks, true
	}
	var kept []string
	for _, g := range ks.globs {
		if globMayMatchUnder(g, prefix) {
			kept = append(kept, g)
		}
	}
	if len(kept) == 0 {
		return keySet{}, false
	}
	return keySet{globs: kept}, true
}

// keyQuery asks whether some object key of a bucket lies in every require union
// and in no forbid set.
type keyQuery struct {
	// prefix is the object ARN up to and including the '/' before the key.
	prefix string
	// require holds unions: the key must be in at least one set of each union. An
	// empty union is unsatisfiable.
	require [][]keySet
	forbid  []keySet
}

type globToken struct {
	kind byte // 'l' literal, '?' any one, '*' any sequence
	r    rune
}

type globNFA struct{ toks []globToken }

func compileGlob(p string) globNFA {
	var n globNFA
	for _, r := range p {
		switch r {
		case '*':
			n.toks = append(n.toks, globToken{kind: '*'})
		case '?':
			n.toks = append(n.toks, globToken{kind: '?'})
		default:
			n.toks = append(n.toks, globToken{kind: 'l', r: r})
		}
	}
	return n
}

// closure adds the states reachable by skipping '*' tokens.
func (n globNFA) closure(states []bool) {
	for i := 0; i < len(n.toks); i++ {
		if states[i] && n.toks[i].kind == '*' {
			states[i+1] = true
		}
	}
}

func (n globNFA) start() []bool {
	s := make([]bool, len(n.toks)+1)
	s[0] = true
	n.closure(s)
	return s
}

func (n globNFA) step(states []bool, c rune) []bool {
	next := make([]bool, len(states))
	for i, on := range states {
		if !on || i >= len(n.toks) {
			continue
		}
		switch t := n.toks[i]; t.kind {
		case '*':
			next[i] = true
		case '?':
			next[i+1] = true
		default:
			if t.r == c {
				next[i+1] = true
			}
		}
	}
	n.closure(next)
	return next
}

func (n globNFA) accepting(states []bool) bool { return states[len(n.toks)] }

// search reports whether a non-empty key satisfies the query, and whether the
// answer is only "found" because the state budget ran out (truncated). budget is
// the number of states left; every search of one evaluation draws from it.
//
// A key is in a union exactly when it is in one of its globs, so the query holds
// exactly when it holds for one choice of a glob from the first require union
// (the Allows) and, when there is something to forbid, one from each other union
// (the boundary). Each choice is searched on its own, which keeps the products
// small. A choice whose keys all fall in one forbidden glob is skipped without
// searching it against all of them together. An exact hit wins over a truncated
// one.
func (q keyQuery) search(budget *int) (bool, bool) {
	if len(q.require) == 0 {
		return q.searchOne(budget)
	}
	var forbid []keySet
	for _, ks := range q.forbid {
		forbid = append(forbid, ks.parts()...)
	}
	// Try the forbidden sets most likely to cover a choice first.
	sort.SliceStable(forbid, func(i, j int) bool { return forbid[i].patternLen() < forbid[j].patternLen() })

	choice := make([][]keySet, len(q.require))
	var found, truncated bool
	// walk fills choice from union i on and reports whether to stop.
	var walk func(i int) bool
	walk = func(i int) bool {
		if i == len(q.require) {
			qq := q
			qq.require = choice
			f, trunc := qq.searchChoice(forbid, budget)
			found = f && !trunc
			truncated = truncated || trunc
			return found || (trunc && *budget <= 0)
		}
		if i > 0 && len(forbid) == 0 {
			choice[i] = q.require[i]
			return walk(i + 1)
		}
		for _, ks := range q.require[i] {
			for _, part := range ks.parts() {
				choice[i] = []keySet{part}
				if walk(i + 1) {
					return true
				}
			}
		}
		return false
	}
	walk(0)
	if found {
		return true, false
	}
	return truncated, truncated
}

// searchChoice searches one choice of globs. forbid is q.forbid split into single
// globs.
func (q keyQuery) searchChoice(forbid []keySet, budget *int) (bool, bool) {
	// Cheap checks on the literal text before the first wildcard: every key
	// starts with known.
	known := q.prefix
	for _, u := range q.require {
		if len(u) != 1 {
			continue
		}
		head := u[0].literalHead()
		switch {
		case strings.HasPrefix(head, known):
			known = head
		case !strings.HasPrefix(known, head):
			// Two required globs start differently: no key is in both.
			return false, false
		}
	}
	for _, f := range forbid {
		if f.coversPrefix(known) {
			return false, false
		}
	}
	// With one forbidden set the full search below is already this check.
	if len(forbid) > 1 {
		for i := range forbid {
			qq := q
			qq.forbid = forbid[i : i+1]
			found, trunc := qq.searchOne(budget)
			if trunc {
				break
			}
			// Only a complete search that finds nothing proves coverage.
			if !found {
				return false, false
			}
		}
	}
	return q.searchOne(budget)
}

// parts splits a union of globs into one set per glob. A complement or "all" set
// cannot be split.
func (ks keySet) parts() []keySet {
	if ks.all || ks.complement {
		return []keySet{ks}
	}
	parts := make([]keySet, 0, len(ks.globs))
	for _, g := range ks.globs {
		parts = append(parts, keySet{globs: []string{g}})
	}
	return parts
}

// patternLen is the length of a single-glob set's pattern, 0 for other sets.
func (ks keySet) patternLen() int {
	if ks.all || ks.complement || len(ks.globs) != 1 {
		return 0
	}
	return len(ks.globs[0])
}

// literalHead is the text every ARN of a single-glob set starts with, "" for
// other sets.
func (ks keySet) literalHead() string {
	if ks.all || ks.complement || len(ks.globs) != 1 {
		return ""
	}
	g := ks.globs[0]
	if i := strings.IndexAny(g, "*?"); i >= 0 {
		return g[:i]
	}
	return g
}

// coversPrefix reports, from the text alone, that every ARN starting with prefix
// is in the set: the set is "all", or one glob of the form literal+"*" whose
// literal starts prefix. false means unknown.
func (ks keySet) coversPrefix(prefix string) bool {
	if ks.all {
		return true
	}
	if ks.complement || len(ks.globs) != 1 {
		return false
	}
	g := ks.globs[0]
	head := ks.literalHead()
	return len(head) < len(g) && strings.Trim(g[len(head):], "*") == "" && strings.HasPrefix(prefix, head)
}

// searchOne is search without the split into choices. It explores the
// product of all the globs' NFAs breadth first over an alphabet made of every
// literal in the patterns plus one character no pattern mentions, with a visited
// set, so the answer is exact set algebra and does not depend on pattern text.
func (q keyQuery) searchOne(budget *int) (bool, bool) {
	for _, u := range q.require {
		if len(u) == 0 {
			return false, false
		}
	}

	// Index every glob once.
	type setRef struct {
		all        bool
		complement bool
		idx        []int
	}
	var nfas []globNFA
	lits := map[rune]struct{}{}
	index := func(ks keySet) setRef {
		ref := setRef{all: ks.all, complement: ks.complement}
		for _, g := range ks.globs {
			for _, r := range g {
				lits[r] = struct{}{}
			}
			ref.idx = append(ref.idx, len(nfas))
			nfas = append(nfas, compileGlob(g))
		}
		return ref
	}
	require := make([][]setRef, len(q.require))
	for i, u := range q.require {
		for _, ks := range u {
			require[i] = append(require[i], index(ks))
		}
	}
	forbid := make([]setRef, 0, len(q.forbid))
	for _, ks := range q.forbid {
		forbid = append(forbid, index(ks))
	}
	for _, r := range q.prefix {
		lits[r] = struct{}{}
	}

	alphabet := make([]rune, 0, len(lits)+1)
	for r := range lits {
		alphabet = append(alphabet, r)
	}
	sort.Slice(alphabet, func(i, j int) bool { return alphabet[i] < alphabet[j] })
	fresh := rune(0xE000)
	for {
		if _, used := lits[fresh]; !used {
			break
		}
		fresh++
	}
	alphabet = append(alphabet, fresh)

	contains := func(ref setRef, state [][]bool) bool {
		if ref.all {
			return true
		}
		in := false
		for _, i := range ref.idx {
			if nfas[i].accepting(state[i]) {
				in = true
				break
			}
		}
		return in != ref.complement
	}
	satisfied := func(state [][]bool) bool {
		for _, u := range require {
			ok := false
			for _, ref := range u {
				if contains(ref, state) {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
		for _, ref := range forbid {
			if contains(ref, state) {
				return false
			}
		}
		return true
	}
	encode := func(state [][]bool) string {
		var buf []byte
		for _, s := range state {
			for _, on := range s {
				if on {
					buf = append(buf, '1')
				} else {
					buf = append(buf, '0')
				}
			}
			buf = append(buf, '|')
		}
		return string(buf)
	}

	init := make([][]bool, len(nfas))
	for i, n := range nfas {
		init[i] = n.start()
	}
	for _, r := range q.prefix {
		for i, n := range nfas {
			init[i] = n.step(init[i], r)
		}
	}

	visited := map[string]struct{}{encode(init): {}}
	queue := [][][]bool{init}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, c := range alphabet {
			next := make([][]bool, len(nfas))
			for i, n := range nfas {
				next[i] = n.step(cur[i], c)
			}
			// next is reached by consuming at least one key character.
			if satisfied(next) {
				return true, false
			}
			k := encode(next)
			if _, seen := visited[k]; seen {
				continue
			}
			if *budget <= 0 {
				return true, true
			}
			*budget--
			visited[k] = struct{}{}
			queue = append(queue, next)
		}
	}
	return false, false
}

// Identity is an IAM user or role with the policies that apply to it.
type Identity struct {
	// ARN is the user or role ARN.
	ARN string
	// AccountID is the account that owns the identity.
	AccountID string
	// IsUser is true for an IAM user, false for a role.
	IsUser bool
	// Policies are the identity-based policies: inline, attached managed, and for
	// a user its groups'.
	Policies []*Document
	// Boundary is the permissions boundary, nil when there is none.
	Boundary *Document
}

// Bucket is the bucket whose objects are asked about.
type Bucket struct {
	Partition string
	Name      string
	AccountID string
	// Policy is the bucket policy, nil when there is none or it was not read.
	Policy *Document
}

func (b Bucket) objectPrefix() string {
	return "arn:" + b.Partition + ":s3:::" + b.Name + "/"
}

// rootARN returns the account root ARN in the identity's partition.
func (i Identity) rootARN() string {
	parts := strings.SplitN(i.ARN, ":", 6)
	if len(parts) < 2 {
		return ""
	}
	return "arn:" + parts[1] + ":iam::" + i.AccountID + ":root"
}

// denyApplies reports whether a bucket policy Deny's Principal covers the identity.
func (i Identity) denyApplies(p Principal) bool {
	if !p.Present || p.NotPrincipal {
		return false
	}
	if p.Any {
		return true
	}
	root := i.rootARN()
	for _, v := range p.AWS {
		if v == i.ARN || (root != "" && v == root) || (i.AccountID != "" && v == i.AccountID) {
			return true
		}
	}
	return false
}

// allowNames reports whether a bucket policy Allow names the identity by its
// exact ARN. Account roots, "*", services and other accounts are not recognized.
func (i Identity) allowNames(p Principal) bool {
	if !p.Present || p.NotPrincipal {
		return false
	}
	for _, v := range p.AWS {
		if v == i.ARN {
			return true
		}
	}
	return false
}

// WriteResult is the outcome of EvaluateWriteObjects.
type WriteResult struct {
	Writable bool
	// Truncated is set when the answer is Writable only because the key search hit
	// its state bound and over-reported.
	Truncated bool
}

// EvaluateWriteObjects reports whether the identity's policy text allows s3:PutObject
// or s3:DeleteObject on at least one object of the bucket. It is not effective
// access: SCPs, RCPs, session policies, VPC endpoint policies, KMS, ACLs, access
// points and Block Public Access are not considered, and Condition blocks are
// not evaluated.
//
// Same-account only: an identity in another account than the bucket's never
// reports true. An action is allowed when the identity policies or a bucket
// policy Allow that names the identity's exact ARN allow it, and the permissions
// boundary allows it (a bucket policy Allow naming an IAM user bypasses the
// boundary), and no unconditional Deny in the identity policies, the boundary or
// the applicable bucket policy statements covers the same key. The sets of keys
// are compared as sets, not as pattern text.
// Truncated in the result flags an over-report from the key search bound.
func (i Identity) EvaluateWriteObjects(b Bucket) WriteResult {
	if i.AccountID == "" || b.AccountID == "" || i.AccountID != b.AccountID {
		return WriteResult{}
	}
	var res WriteResult
	budget := maxSearchStates
	for _, action := range writeActions {
		w, trunc := i.canDo(b, action, &budget)
		if w {
			if !trunc {
				return WriteResult{Writable: true}
			}
			res = WriteResult{Writable: true, Truncated: true}
		}
	}
	return res
}

// writeActionMayMatch reports whether an Allow statement's Action/NotAction could
// cover s3:PutObject or s3:DeleteObject.
func writeActionMayMatch(st Statement) bool {
	if !st.Allow {
		return false
	}
	for _, a := range writeActions {
		if st.actionApplies(a) {
			return true
		}
	}
	return false
}

// MayWriteByIdentityPolicy is a cheap prefilter: false means no identity policy
// of the identity has an Allow whose Action or NotAction could match
// s3:PutObject or s3:DeleteObject, so no bucket can be writable through them. It
// never says false when EvaluateWriteObjects could report true from the identity
// policies.
func (i Identity) MayWriteByIdentityPolicy() bool {
	for _, doc := range i.Policies {
		if doc == nil {
			continue
		}
		for _, st := range doc.Statements {
			if writeActionMayMatch(st) {
				return true
			}
		}
	}
	return false
}

// MayWriteByBucketPolicy is the bucket policy half of the prefilter: true when the
// bucket policy has an Allow naming the identity whose action could match.
func (i Identity) MayWriteByBucketPolicy(b Bucket) bool {
	if b.Policy == nil {
		return false
	}
	for _, st := range b.Policy.Statements {
		if writeActionMayMatch(st) && i.allowNames(st.Principal) {
			return true
		}
	}
	return false
}

func (i Identity) canDo(b Bucket, action string, budget *int) (bool, bool) {
	var identityAllow, boundaryAllow, bucketAllow, deny []keySet
	prefix := b.objectPrefix()

	collect := func(doc *Document, allowDst *[]keySet, bucketPolicy bool) {
		if doc == nil {
			return
		}
		for _, st := range doc.Statements {
			if !st.actionApplies(action) {
				continue
			}
			if st.Allow {
				if bucketPolicy && !i.allowNames(st.Principal) {
					continue
				}
				if ks, ok := st.keySet(); ok {
					if ks, ok = ks.relevantTo(prefix); ok {
						*allowDst = append(*allowDst, ks)
					}
				}
				continue
			}
			if st.HasCondition {
				continue
			}
			if bucketPolicy && !i.denyApplies(st.Principal) {
				continue
			}
			if ks, ok := st.keySet(); ok {
				if ks, ok = ks.relevantTo(prefix); ok {
					deny = append(deny, ks)
				}
			}
		}
	}
	for _, doc := range i.Policies {
		collect(doc, &identityAllow, false)
	}
	collect(i.Boundary, &boundaryAllow, false)
	collect(b.Policy, &bucketAllow, true)

	q := keyQuery{prefix: prefix, forbid: deny}
	withBoundary := func(allow []keySet) keyQuery {
		qq := q
		qq.require = [][]keySet{allow}
		if i.Boundary != nil {
			qq.require = append(qq.require, boundaryAllow)
		}
		return qq
	}

	if len(identityAllow) > 0 {
		found, trunc := withBoundary(identityAllow).search(budget)
		if found {
			return true, trunc
		}
	}
	if len(bucketAllow) > 0 {
		if i.IsUser {
			// A bucket policy Allow naming an IAM user is not limited by the
			// user's permissions boundary.
			qq := q
			qq.require = [][]keySet{bucketAllow}
			return qq.search(budget)
		}
		return withBoundary(bucketAllow).search(budget)
	}
	return false, false
}

// AnyPrincipalCanWrite reports whether the bucket policy alone allows a principal
// matching "*" or {"AWS": "*"} to s3:PutObject or s3:DeleteObject on at least one
// object key of the bucket, after subtracting the unconditional Deny statements
// of the same policy that apply to "*". Conditional Allows count, like the
// per-identity evaluation. Identity policies, boundaries and every other
// control are not considered. Statements with NotPrincipal never count as Allow
// and a Deny with NotPrincipal is not applied.
func AnyPrincipalCanWrite(doc *Document, partition, bucket string) (bool, error) {
	if doc == nil {
		return false, nil
	}
	if bucket == "" {
		return false, errors.New("baton-aws: bucket name is required")
	}
	b := Bucket{Partition: partition, Name: bucket}
	prefix := b.objectPrefix()
	budget := maxSearchStates
	for _, action := range writeActions {
		var allow, deny []keySet
		for _, st := range doc.Statements {
			if !st.actionApplies(action) || !st.Principal.Present || st.Principal.NotPrincipal || !st.Principal.Any {
				continue
			}
			if !st.Allow && st.HasCondition {
				continue
			}
			ks, ok := st.keySet()
			if !ok {
				continue
			}
			if ks, ok = ks.relevantTo(prefix); !ok {
				continue
			}
			if st.Allow {
				allow = append(allow, ks)
			} else {
				deny = append(deny, ks)
			}
		}
		if len(allow) == 0 {
			continue
		}
		q := keyQuery{prefix: prefix, forbid: deny, require: [][]keySet{allow}}
		if found, _ := q.search(&budget); found {
			return true, nil
		}
	}
	return false, nil
}

// MayMatchWriteAction reports whether the statement's Action or NotAction could
// cover s3:PutObject or s3:DeleteObject, for an Allow or a Deny alike. The
// evaluator ignores every other statement of an identity or boundary document.
func (st Statement) MayMatchWriteAction() bool {
	for _, a := range writeActions {
		if st.actionApplies(a) {
			return true
		}
	}
	return false
}
