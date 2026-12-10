package connector

import (
	"context"
	"fmt"

	"github.com/conductorone/baton-sdk/pkg/session"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
)

// The sync that lists the roles of a member account and the trust scan that
// reads their trust policies share one assume decision per account. A role and
// the principals in its trust policy then come from the same set of accounts.
// The decision is stored in the session store, so every page and every process
// of the sync sees the same answer.
const (
	accountAssumeKeyPrefix = "account_assume:"
	assumeOK               = "ok"
	assumeSkip             = "skip"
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
