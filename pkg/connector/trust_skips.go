package connector

import (
	"context"
	"sync"
	"time"

	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
)

// Skip reasons for trust principals that do not become a grant.
const (
	skipWildcard    = "wildcard"
	skipUnsupported = "unsupported"
)

// skipCounts counts skipped trust principals by reason.
type skipCounts struct {
	Wildcard    int
	Unsupported int
}

func (c *skipCounts) add(o skipCounts) {
	c.Wildcard += o.Wildcard
	c.Unsupported += o.Unsupported
}

func (c skipCounts) total() int {
	return c.Wildcard + c.Unsupported
}

// skipLogInterval limits how often the running Info total is written.
const skipLogInterval = 30 * time.Second

// skipTracker adds up skips over one sync. The SDK has no hook at the end of
// the grants phase, so the totals cannot be written once at the end. Instead:
// the first skip of a sync and then at most one skip per interval are logged at
// Info as `baton-aws: skipped trust principals`. Every other change of the
// totals is logged at Debug with the same fields, so the final totals are in
// the Debug log. The Info line can be older than the final totals.
type skipTracker struct {
	mu         sync.Mutex
	totals     skipCounts
	loggedAt   time.Time
	infoLogged bool
	interval   time.Duration
	now        func() time.Time
	rolesSeen  int
	rolesSkips int
}

func newSkipTracker() *skipTracker {
	return &skipTracker{interval: skipLogInterval, now: time.Now}
}

func (t *skipTracker) record(ctx context.Context, counts skipCounts) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rolesSeen++
	if counts.total() == 0 {
		return
	}
	t.rolesSkips++
	t.totals.add(counts)
	now := t.now()
	fields := []zap.Field{
		zap.Int(skipWildcard, t.totals.Wildcard),
		zap.Int(skipUnsupported, t.totals.Unsupported),
		zap.Int("roles_with_skips", t.rolesSkips),
		zap.Int("roles_seen", t.rolesSeen),
	}
	l := ctxzap.Extract(ctx)
	if !t.infoLogged || now.Sub(t.loggedAt) >= t.interval {
		t.infoLogged = true
		t.loggedAt = now
		l.Info("baton-aws: skipped trust principals", fields...)
		return
	}
	l.Debug("baton-aws: skipped trust principals", fields...)
}

// syncSkips keeps the skip tracker of the current sync. A connector process can
// run more than one sync, so a new sync ID starts a new tracker.
type syncSkips struct {
	mu      sync.Mutex
	syncID  string
	tracker *skipTracker
}

func (s *syncSkips) forSync(syncID string) *skipTracker {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tracker == nil || s.syncID != syncID {
		s.syncID = syncID
		s.tracker = newSkipTracker()
	}
	return s.tracker
}
