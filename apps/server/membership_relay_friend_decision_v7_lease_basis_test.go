package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
	"pawtalk/server/internal/relaypolicy"
)

func TestFriendDecisionV7LeaseBasisRejectsUnsignedAndExpiredOrigin(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	now := time.UnixMilli(1800000000000)
	current := relaypolicy.FriendDecisionHead{RequesterID: strings.Repeat("a", 64),
		RequestID: strings.Repeat("b", 64), RequestDigest: strings.Repeat("c", 64),
		RecipientID: strings.Repeat("d", 64), CurrentDeviceID: strings.Repeat("e", 64),
		Epoch: 1, Phase: "ACTIVE", HeadDigest: strings.Repeat("f", 64)}
	for _, raw := range []json.RawMessage{nil, json.RawMessage(`{"recipientDeviceId":"` + strings.Repeat("e", 64) + `","expiresAtMs":1800000030000}`)} {
		if _, _, err := readCurrentFriendDecisionV7LeaseBasis(t.Context(), tx,
			relaypolicy.FriendCodeScope{RelayID: strings.Repeat("1", 64), GenerationID: strings.Repeat("2", 64)},
			current, raw, json.RawMessage(`{}`), current.CurrentDeviceID, strings.Repeat("3", 64), now); err == nil {
			t.Fatal("unsigned origin opened a historical holder lease")
		}
	}
	current.Phase = "CLOSED"
	if _, _, err := readCurrentFriendDecisionV7LeaseBasis(t.Context(), tx,
		relaypolicy.FriendCodeScope{}, current, nil, nil, current.CurrentDeviceID, strings.Repeat("3", 64), now); err == nil {
		t.Fatal("closed decision opened a historical holder lease")
	}
}

func TestFriendDecisionV7GrantCommitmentChangesWithHolderAndNonce(t *testing.T) {
	grant, holder, nonce := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	first, err := friendDecisionV7GrantCommitment(grant, holder, nonce)
	if err != nil || len(first) != 64 {
		t.Fatalf("commitment: %q %v", first, err)
	}
	second, err := friendDecisionV7GrantCommitment(grant, holder, nonce)
	if err != nil || second != first {
		t.Fatal("same exact grant commitment changed")
	}
	for _, candidate := range [][3]string{
		{strings.Repeat("4", 64), holder, nonce}, {grant, strings.Repeat("4", 64), nonce},
		{grant, holder, strings.Repeat("4", 64)},
	} {
		changed, err := friendDecisionV7GrantCommitment(candidate[0], candidate[1], candidate[2])
		if err != nil || changed == first {
			t.Fatal("grant commitment leaked stable binding")
		}
	}
	if _, err := friendDecisionV7GrantCommitment(grant, holder, "bad"); err == nil {
		t.Fatal("invalid nonce admitted to grant commitment")
	}
}
