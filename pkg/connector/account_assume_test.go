package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/session"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// assumeSetup connects the account sync and the trust scan to one session store.
// The sync assumes through stsFake, and the scan assumes through the harness.
type assumeSetup struct {
	h       *scanHarness
	iam     *accountIAMResourceType
	stsFake *fakeSTSClient
	ss      sessions.SessionStore
}

func newAssumeSetup(t *testing.T, stsErr error) *assumeSetup {
	t.Helper()
	fake := &fakeSTSClient{expiresIn: time.Hour}
	if stsErr != nil {
		fake = &fakeSTSClient{errAfter: 1, err: stsErr}
	}
	h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
		map[string]*fakeListRoles{testRoleAcct: onePage(), testPeerAcct: onePage()})
	return &assumeSetup{
		h:       h,
		iam:     &accountIAMResourceType{awsClientFactory: newTestFactory(t, fake)},
		stsFake: fake,
		ss:      h.ss,
	}
}

// syncAccount runs the account sync decision for the peer account.
func (a *assumeSetup) syncAccount(t *testing.T, ss sessions.SessionStore) []string {
	t.Helper()
	identity := &sts.GetCallerIdentityOutput{Account: awsSdk.String(testRoleAcct)}
	children, err := a.iam.parseAssumeRole(context.Background(), ss, identity, types.Account{Id: awsSdk.String(testPeerAcct)})
	require.NoError(t, err)
	var ids []string
	for _, c := range children {
		ids = append(ids, c.(*v2.ChildResourceType).GetResourceTypeId())
	}
	return ids
}

// scanPeer reads the scan page of the peer account.
func (a *assumeSetup) scanPeer(t *testing.T) (scanResult, string, error) {
	t.Helper()
	token, err := marshalScanState(testPeerAcct, "")
	require.NoError(t, err)
	return a.h.src.page(context.Background(), a.ss, token)
}

func storedDecision(t *testing.T, ss sessions.SessionStore, accountID string) string {
	t.Helper()
	d, found, err := session.GetJSON[string](context.Background(), ss, accountAssumeKey(accountID))
	require.NoError(t, err)
	if !found {
		return ""
	}
	return d
}

func netErr() error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
}

func TestAccountAssumeSyncOKThenScanUsesIt(t *testing.T) {
	a := newAssumeSetup(t, nil)
	assert.NotEmpty(t, a.syncAccount(t, a.ss))
	assert.Equal(t, assumeOK, storedDecision(t, a.ss, testPeerAcct))

	_, next, err := a.scanPeer(t)
	require.NoError(t, err)
	assert.Empty(t, next)
	assert.Equal(t, assumeOK, storedDecision(t, a.ss, testPeerAcct))
}

// AccessDenied and RegionDisabledException of the sync give a stored skip, and
// the scan follows it without assuming.
func TestAccountAssumeSyncErrorThenScanSkips(t *testing.T) {
	regionDisabled := wrapAsOperationError(sts.ServiceID, "AssumeRole",
		&smithy.GenericAPIError{Code: "RegionDisabledException", Message: "STS is not activated"})
	for name, e := range map[string]error{"access denied": stsAccessDenied(), "region disabled": regionDisabled} {
		t.Run(name, func(t *testing.T) {
			a := newAssumeSetup(t, e)
			assert.Empty(t, a.syncAccount(t, a.ss))
			assert.Equal(t, assumeSkip, storedDecision(t, a.ss, testPeerAcct))

			res, next, err := a.scanPeer(t)
			require.NoError(t, err)
			assert.Empty(t, next)
			assert.Empty(t, res.services)
			assert.Zero(t, a.h.assumed[testPeerAcct], "the scan does not assume into a skipped account")
		})
	}
}

// Any other error of the sync skips the account for the sync listing only and
// stores nothing. The scan then assumes again and decides with the same rule.
func TestAccountAssumeSyncThrottleThenScanAssumesAgain(t *testing.T) {
	throttle := wrapAsOperationError(sts.ServiceID, "AssumeRole", &smithy.GenericAPIError{Code: "Throttling", Message: "rate exceeded"})

	t.Run("scan succeeds", func(t *testing.T) {
		a := newAssumeSetup(t, throttle)
		assert.Empty(t, a.syncAccount(t, a.ss), "the sync skips the account for itself")
		assert.Empty(t, storedDecision(t, a.ss, testPeerAcct))

		_, next, err := a.scanPeer(t)
		require.NoError(t, err)
		assert.Empty(t, next)
		assert.Equal(t, 1, a.h.assumed[testPeerAcct])
		assert.Equal(t, assumeOK, storedDecision(t, a.ss, testPeerAcct))
	})
	t.Run("scan throttled", func(t *testing.T) {
		a := newAssumeSetup(t, throttle)
		assert.Empty(t, a.syncAccount(t, a.ss))
		a.h.assumeErr[testPeerAcct] = throttle

		_, _, err := a.scanPeer(t)
		require.Error(t, err)
		assert.Equal(t, codes.Unavailable, status.Code(err))
		assert.Empty(t, storedDecision(t, a.ss, testPeerAcct))
	})
	t.Run("network error", func(t *testing.T) {
		a := newAssumeSetup(t, netErr())
		assert.Empty(t, a.syncAccount(t, a.ss))
		assert.Empty(t, storedDecision(t, a.ss, testPeerAcct))
	})
}

// The scan fails the page on a throttle and stores nothing. The sync that follows
// succeeds and stores ok.
func TestAccountAssumeScanThrottleThenSyncSucceeds(t *testing.T) {
	a := newAssumeSetup(t, nil)
	a.h.assumeErr[testPeerAcct] = wrapAsOperationError(sts.ServiceID, "AssumeRole",
		&smithy.GenericAPIError{Code: "Throttling", Message: "rate exceeded"})
	_, _, err := a.scanPeer(t)
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, status.Code(err)) // wrapAWSError maps the throttle code
	assert.Empty(t, storedDecision(t, a.ss, testPeerAcct))

	assert.NotEmpty(t, a.syncAccount(t, a.ss))
	assert.Equal(t, assumeOK, storedDecision(t, a.ss, testPeerAcct))
}

func TestAssumeErrorIsPermanentSkip(t *testing.T) {
	apiErr := func(code string) error {
		return wrapAsOperationError(sts.ServiceID, "AssumeRole", &smithy.GenericAPIError{Code: code, Message: "m"})
	}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"AccessDenied", apiErr("AccessDenied"), true},
		{"AccessDeniedException", apiErr("AccessDeniedException"), true},
		{"RegionDisabledException", apiErr("RegionDisabledException"), true},
		{"Throttling", apiErr("Throttling"), false},
		{"503 response error", wrapAsOperationError(sts.ServiceID, "AssumeRole", &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}},
			Err:      errors.New("service unavailable"),
		}), false},
		{"network error", netErr(), false},
		{"InvalidClientTokenId", apiErr("InvalidClientTokenId"), false},
		{"unknown 4xx code", apiErr("SomethingNew"), false},
		{"context canceled", context.Canceled, false},
		{"nil", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, assumeErrorIsPermanentSkip(tc.err))
		})
	}
}

func TestAccountAssumeScanSkipThenSyncSkipsWithoutAssuming(t *testing.T) {
	a := newAssumeSetup(t, nil)
	a.h.assumeErr[testPeerAcct] = stsAccessDenied()
	_, _, err := a.scanPeer(t)
	require.NoError(t, err)
	assert.Equal(t, assumeSkip, storedDecision(t, a.ss, testPeerAcct))

	assert.Empty(t, a.syncAccount(t, a.ss))
	assert.Zero(t, a.stsFake.callCount(), "the sync does not assume into a skipped account")
}

func TestAccountAssumeScanOKThenSyncEmits(t *testing.T) {
	// The fake STS fails, so an emit proves the sync did not assume again.
	a := newAssumeSetup(t, stsAccessDenied())
	_, _, err := a.scanPeer(t)
	require.NoError(t, err)
	assert.Equal(t, assumeOK, storedDecision(t, a.ss, testPeerAcct))

	assert.NotEmpty(t, a.syncAccount(t, a.ss))
	assert.Zero(t, a.stsFake.callCount())
	assert.Equal(t, assumeOK, storedDecision(t, a.ss, testPeerAcct))
}

// A temporary scan error stores nothing and fails the page. The sync then decides
// with its own rule and the scan follows it.
func TestAccountAssumeScanTemporaryErrorThenSyncDecides(t *testing.T) {
	a := newAssumeSetup(t, stsAccessDenied())
	a.h.assumeErr[testPeerAcct] = netErr()
	_, _, err := a.scanPeer(t)
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Empty(t, storedDecision(t, a.ss, testPeerAcct))

	assert.Empty(t, a.syncAccount(t, a.ss))
	assert.Equal(t, assumeSkip, storedDecision(t, a.ss, testPeerAcct))

	res, next, err := a.scanPeer(t)
	require.NoError(t, err)
	assert.Empty(t, next)
	assert.Empty(t, res.services)
	assert.Equal(t, 1, a.h.assumed[testPeerAcct], "the retry follows the stored skip")
}

// When the sync emitted the account, the scan never skips it and never changes
// the decision, even if its own assume call fails.
func TestAccountAssumeStoredOKScanClientFailureFailsThePage(t *testing.T) {
	for name, e := range map[string]error{"access denied": stsAccessDenied(), "network": netErr()} {
		t.Run(name, func(t *testing.T) {
			a := newAssumeSetup(t, nil)
			assert.NotEmpty(t, a.syncAccount(t, a.ss))
			a.h.assumeErr[testPeerAcct] = e

			_, next, err := a.scanPeer(t)
			require.Error(t, err)
			assert.Empty(t, next)
			assert.Equal(t, assumeOK, storedDecision(t, a.ss, testPeerAcct))
			if name == "network" {
				assert.Equal(t, codes.Unavailable, status.Code(err))
			}
		})
	}
}

// The sync gives the same resources and log with and without a store.
func TestAccountAssumeSyncSameWithAndWithoutStore(t *testing.T) {
	for name, e := range map[string]error{"success": nil, "error": stsAccessDenied()} {
		t.Run(name, func(t *testing.T) {
			run := func(ss sessions.SessionStore) ([]string, []string) {
				a := newAssumeSetup(t, e)
				var buf bytes.Buffer
				core := zapcore.NewCore(zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()), zapcore.AddSync(&buf), zapcore.InfoLevel)
				ctx := ctxzap.ToContext(context.Background(), zap.New(core))
				identity := &sts.GetCallerIdentityOutput{Account: awsSdk.String(testRoleAcct)}
				children, err := a.iam.parseAssumeRole(ctx, ss, identity, types.Account{Id: awsSdk.String(testPeerAcct)})
				require.NoError(t, err)
				var ids, msgs []string
				for _, c := range children {
					ids = append(ids, c.(*v2.ChildResourceType).GetResourceTypeId())
				}
				for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
					if line == "" {
						continue
					}
					var entry struct{ Level, Msg string }
					require.NoError(t, json.Unmarshal([]byte(line), &entry))
					msgs = append(msgs, entry.Level+" "+entry.Msg)
				}
				return ids, msgs
			}
			idsNil, logsNil := run(nil)
			idsStore, logsStore := run(newMemorySessionStore())
			assert.Equal(t, idsNil, idsStore)
			assert.Equal(t, logsNil, logsStore)
			if e == nil {
				assert.NotEmpty(t, idsNil)
				assert.Empty(t, logsNil)
			} else {
				assert.Empty(t, idsNil)
				assert.Equal(t, []string{"warn Failed to assume role", "info Skipping account in Organizations"}, logsNil)
			}
		})
	}
}

// The caller account needs no decision.
func TestAccountAssumeCallerAccountStoresNothing(t *testing.T) {
	a := newAssumeSetup(t, nil)
	identity := &sts.GetCallerIdentityOutput{Account: awsSdk.String(testRoleAcct)}
	children, err := a.iam.parseAssumeRole(context.Background(), a.ss, identity, types.Account{Id: awsSdk.String(testRoleAcct)})
	require.NoError(t, err)
	assert.Empty(t, children)
	assert.Empty(t, storedDecision(t, a.ss, testRoleAcct))
}

// A stored decision is not overwritten by a different one.
func TestStoreAccountAssumeKeepsStoredDecision(t *testing.T) {
	ss := newMemorySessionStore()
	d, err := storeAccountAssume(context.Background(), ss, testPeerAcct, assumeOK)
	require.NoError(t, err)
	assert.Equal(t, assumeOK, d)
	d, err = storeAccountAssume(context.Background(), ss, testPeerAcct, assumeSkip)
	require.NoError(t, err)
	assert.Equal(t, assumeOK, d)
	assert.Equal(t, assumeOK, storedDecision(t, ss, testPeerAcct))

	d, err = storeAccountAssume(context.Background(), nil, testPeerAcct, assumeSkip)
	require.NoError(t, err)
	assert.Equal(t, assumeSkip, d, "a nil store returns the decision as given")
}

// The account principal path reads the same decision: a stored skip gives an
// external account principal with no assume call, a stored ok gives a synced one.
func TestAccountAssumeAccountPrincipalFollowsStoredDecision(t *testing.T) {
	peerRoot := "arn:aws:iam::" + testPeerAcct + ":root"
	doc := trustDoc(t, allowStmt("sts:AssumeRole", map[string]any{"AWS": []string{peerRoot}}))
	for decision, wantSynced := range map[string]bool{assumeSkip: false, assumeOK: true} {
		t.Run(decision, func(t *testing.T) {
			h := newScanHarness(testRoleAcct, true, true, []string{testRoleAcct, testPeerAcct},
				map[string]*fakeListRoles{testRoleAcct: onePage(doc), testPeerAcct: onePage()})
			h.assumeErr[testPeerAcct] = stsAccessDenied()
			require.NoError(t, session.SetJSON(context.Background(), h.ss, accountAssumeKey(testPeerAcct), decision))

			res, _, err := h.src.scanPage(context.Background(), h.ss, "")
			require.NoError(t, err)
			require.Len(t, res.accountPrincipals, 1)
			assert.Equal(t, wantSynced, res.accountPrincipals[0].synced)
			assert.Zero(t, h.assumed[testPeerAcct])
			assert.Equal(t, decision, storedDecision(t, h.ss, testPeerAcct))
		})
	}
}

// racingStore stores an ok decision right after the first read of the key, as
// if another caller decided between the read and the write.
type racingStore struct {
	*memorySessionStore
	key   string
	reads int
}

func (r *racingStore) Get(ctx context.Context, key string, opt ...sessions.SessionStoreOption) ([]byte, bool, error) {
	val, ok, err := r.memorySessionStore.Get(ctx, key, opt...)
	if key == r.key {
		r.reads++
		if r.reads == 1 {
			if err := session.SetJSON(ctx, r.memorySessionStore, key, assumeOK); err != nil {
				return nil, false, err
			}
		}
	}
	return val, ok, err
}

// When the own assume fails but another caller stored ok first, the account is
// emitted and no skip is logged.
func TestAccountAssumeSyncRaceStoredOKWinsWithoutSkipLog(t *testing.T) {
	a := newAssumeSetup(t, stsAccessDenied())
	store := &racingStore{memorySessionStore: newMemorySessionStore(), key: accountAssumeKey(testPeerAcct)}
	var buf bytes.Buffer
	core := zapcore.NewCore(zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()), zapcore.AddSync(&buf), zapcore.InfoLevel)
	ctx := ctxzap.ToContext(context.Background(), zap.New(core))
	identity := &sts.GetCallerIdentityOutput{Account: awsSdk.String(testRoleAcct)}

	children, err := a.iam.parseAssumeRole(ctx, store, identity, types.Account{Id: awsSdk.String(testPeerAcct)})
	require.NoError(t, err)
	assert.NotEmpty(t, children)
	assert.Equal(t, assumeOK, storedDecision(t, store, testPeerAcct))
	assert.NotContains(t, buf.String(), "Skipping account in Organizations")
}
