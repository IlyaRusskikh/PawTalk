package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"pawtalk/server/internal/relaypolicy"
)

func TestWindowsRelayResetWorkerFixture(t *testing.T) {
	args := os.Args
	if len(args) < 6 || args[2] != "--" {
		t.Skip("private Windows Manager reset integration child")
	}
	mode, root, room := args[3], args[4], args[5]
	if _, err := os.Stat(filepath.Join(root, "windows-reset-worker-fixture-only")); err != nil {
		t.Fatal("disposable fixture marker required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	if mode == "run" && len(args) == 8 {
		handle, err := strconv.ParseUint(args[6], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if err := runWindowsRelayResetWorker(ctx, root, room, args[7], windows.Handle(handle),
			func(windows.Handle, bool) bool { return true }, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	store, err := openMembershipStore(filepath.Join(room, membershipDatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	project, relayID := "pawtalk-012345abcdef", strings.Repeat("a", 64)
	prior := relayHostBinding{Project: project, RelayID: relayID, Generation: strings.Repeat("b", 64)}
	target := relayHostBinding{Project: project, RelayID: relayID, Generation: strings.Repeat("8", 64)}
	old, current := startupRelayAuthority(store, prior), startupRelayAuthority(store, target)
	head, err := planRelayGenesis(ctx, current.scope, strings.Repeat("9", 64))
	if err != nil {
		t.Fatal(err)
	}
	profile := strings.Repeat("e", 64)
	switch mode {
	case "seed":
		tx, err := store.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		genesis := testRelayAuthorityGenesis(t, &relaySessionTestFixture{store: store}, old)
		now := time.Now()
		mutation := func(ctx context.Context, tx *sql.Tx) error {
			return relaypolicy.IssueGrant(ctx, tx, now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
				relaypolicy.GrantRequest{ID: "prior-operator-grant", ProfileID: profile, Source: relaypolicy.OperatorGrant,
					ExpiresAt: now.Add(time.Hour)})
		}
		previous, err := old.plan(ctx, genesis, strings.Repeat("6", 64), mutation)
		if err != nil {
			t.Fatal(err)
		}
		if err := old.commitPrepared(ctx, genesis, previous, mutation); err != nil {
			t.Fatal(err)
		}
		if _, err := relaypolicy.ActiveGrantExpiry(ctx, store.db, time.Now().UnixMilli(), profile, "prior-operator-grant"); err != nil {
			t.Fatal("prior grant did not authorize before reset:", err)
		}
		data, err := json.Marshal([]relayHostAuthorityHead{previous, head})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println(string(data))
	case "verify":
		if actual, err := current.readStartupHead(ctx); err != nil || actual != head {
			t.Fatalf("new generation head: %+v, %v", actual, err)
		}
		if _, err := old.readStartupHead(ctx); err == nil {
			t.Fatal("prior generation still authorizes startup")
		}
		if _, err := relaypolicy.ActiveGrantExpiry(ctx, store.db, time.Now().UnixMilli(), profile, "prior-operator-grant"); err == nil {
			t.Fatal("prior grant still authorizes")
		}
	default:
		t.Fatal("unknown fixture mode")
	}
}
