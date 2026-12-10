package connector

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/smithy-go"
	"github.com/conductorone/baton-sdk/pkg/session"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
)

// The sync that lists the roles of a member account and the trust scan that
// reads their trust policies share one assume decision per account. A role and
// the principals in its trust policy then come from the same set of accounts.
// The decision is stored in the session store, so every page and every process
// of the sync sees the same answer. An account is skipped for the sync only on
// AccessDenied or RegionDisabledException. The scan retries any other assume
// error. account_iam skips the account for its own listing on other errors, but
// it does not store that decision.
const (
	accountAssumeKeyPrefix = "account_assume:"
	assumeOK               = "ok"
	assumeSkip             = "skip"

	errCodeRegionDisabledException = "RegionDisabledException"
)

func accountAssumeKey(accountID string) string {
	return accountAssumeKeyPrefix + accountID
}

// readAccountAssume returns the stored decision of an account: assumeOK,
// assumeSkip, or an empty string when none is stored. A nil store has no decision.
func readAccountAssume(ctx context.Context, ss sessions.SessionStore, accountID string) (string, error) {
	if ss == nil {
		return "", nil
	}
	decision, found, err := session.GetJSON[string](ctx, ss, accountAssumeKey(accountID))
	if err != nil {
		return "", fmt.Errorf("baton-aws: reading the assume decision of account %s failed: %w", accountID, err)
	}
	if !found {
		return "", nil
	}
	return decision, nil
}

// readAccountAssumes reads the stored decisions of the accounts with one store
// read. The result has an entry for each account that has a decision.
func readAccountAssumes(ctx context.Context, ss sessions.SessionStore, accountIDs []string) (map[string]string, error) {
	rv := map[string]string{}
	if ss == nil || len(accountIDs) == 0 {
		return rv, nil
	}
	keys := make([]string, 0, len(accountIDs))
	for _, id := range accountIDs {
		keys = append(keys, accountAssumeKey(id))
	}
	stored, err := session.GetManyJSON[string](ctx, ss, keys)
	if err != nil {
		return nil, fmt.Errorf("baton-aws: reading the assume decisions failed: %w", err)
	}
	for _, id := range accountIDs {
		if d := stored[accountAssumeKey(id)]; d != "" {
			rv[id] = d
		}
	}
	return rv, nil
}

// storeAccountAssume stores a decision and returns the decision that holds. If a
// different decision is already stored, the stored one is kept and returned. The
// check is a read before the write: it is best effort and not a lock. With a nil
// store nothing is stored and the decision is returned as given.
func storeAccountAssume(ctx context.Context, ss sessions.SessionStore, accountID, decision string) (string, error) {
	if ss == nil {
		return decision, nil
	}
	existing, err := readAccountAssume(ctx, ss, accountID)
	if err != nil {
		return "", err
	}
	if existing != "" {
		return existing, nil
	}
	if err := session.SetJSON(ctx, ss, accountAssumeKey(accountID), decision); err != nil {
		return "", fmt.Errorf("baton-aws: storing the assume decision of account %s failed: %w", accountID, err)
	}
	return decision, nil
}

// assumeErrorIsPermanentSkip reports whether an assume role error means the
// account is skipped for the whole sync. Only the AWS error codes AccessDenied,
// AccessDeniedException and RegionDisabledException do. A throttle, an HTTP 5xx,
// a network error, any other 4xx code and a canceled context do not: the caller
// retries them. Both callers use this rule, so the stored decision does not
// depend on which of them reaches the account first. A later change is expected
// to replace this function with a wider classifier.
func assumeErrorIsPermanentSkip(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.ErrorCode() {
	case errCodeAccessDenied, errCodeAccessDeniedException, errCodeRegionDisabledException:
		return true
	}
	return false
}
