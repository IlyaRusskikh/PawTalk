package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestFriendEventFenceLiveBracketsHostWithProtectedReads(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	binding := relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	scope := relayCommunityAuthorityScope{Project: binding.Project, ServerID: strings.Repeat("d", 32),
		CutoverDigest: strings.Repeat("e", 64), RelayID: binding.RelayID, GenerationID: binding.Generation}
	head := relayHostAuthorityHead{Revision: 10, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("1", 64)}
	lineage := &relayFriendDecisionHostLineage{
		PredecessorHead: relayHostAuthorityHead{Revision: 8, Operation: strings.Repeat("2", 64), Digest: strings.Repeat("3", 64)},
		TransitionHead:  relayHostAuthorityHead{Revision: 9, Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)},
		ApprovalDigest:  strings.Repeat("6", 64)}
	state := friendEventFenceProtectedRead{FrozenHeadDigest: strings.Repeat("a", 64),
		CurrentHeadDigest: strings.Repeat("b", 64), AudienceDigest: strings.Repeat("c", 64),
		Phase: "COMPLETE", ReceiptCount: 2, ReceiptsRoot: strings.Repeat("d", 64),
		EvidenceDigest: strings.Repeat("e", 64)}
	for _, tc := range []struct {
		name          string
		changeAtRead  int
		replayBegin   bool
		replayFinish  bool
		wantReads     int
		wantExchanges int
		wantOK        bool
	}{
		{"stable", 0, false, false, 3, 2, true},
		{"changed-after-challenge", 2, false, false, 2, 1, false},
		{"changed-after-receipt", 3, false, false, 3, 2, false},
		{"replayed-challenge", 0, true, false, 1, 1, false},
		{"replayed-finish", 0, false, true, 2, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads, exchanges := 0, 0
			read := func() (friendEventFenceProtectedRead, error) {
				reads++
				copy := state
				if reads == tc.changeAtRead {
					copy.ReceiptsRoot = strings.Repeat("0", 64)
				}
				return copy, nil
			}
			exchange := func(_ context.Context, raw []byte) ([]byte, error) {
				exchanges++
				var outer struct {
					Operation string                    `json:"operation"`
					Request   friendEventFenceLiveFrame `json:"request"`
				}
				if json.Unmarshal(raw, &outer) != nil {
					return nil, errors.New("bad request")
				}
				if exchanges == 1 {
					if outer.Operation != friendEventFenceLiveBeginOperation {
						return nil, errors.New("wrong begin operation")
					}
					want, err := outer.Request.mac(key, false)
					if err != nil || want != outer.Request.MAC || reads != 1 {
						return nil, errors.New("begin before protected read")
					}
					response := friendEventFenceLiveBeginResponse{Version: 1, Nonce: outer.Request.Nonce,
						Challenge: strings.Repeat("2", 64), ExpiresAtMS: outer.Request.IssuedAtMS + 4000}
					response.MAC, err = response.mac(key, outer.Request)
					if err != nil {
						return nil, err
					}
					if tc.replayBegin {
						response.Nonce = strings.Repeat("0", 64)
					}
					return json.Marshal(response)
				}
				if outer.Operation != friendEventFenceLiveFinishOperation || reads != 2 {
					return nil, errors.New("finish before second protected read")
				}
				want, err := outer.Request.mac(key, true)
				if err != nil || want != outer.Request.MAC || outer.Request.EvidenceDigest != state.EvidenceDigest {
					return nil, errors.New("bad finish proof")
				}
				response := friendEventFenceLiveFinishResponse{Version: 1, Nonce: outer.Request.Nonce,
					Challenge: outer.Request.Challenge, EvidenceDigest: outer.Request.EvidenceDigest}
				response.MAC, err = response.mac(key, outer.Request)
				if err != nil {
					return nil, err
				}
				if tc.replayFinish {
					response.EvidenceDigest = strings.Repeat("0", 64)
				}
				return json.Marshal(response)
			}
			got, err := exchangeFriendEventFenceLiveProtected(t.Context(), binding, scope, head, lineage,
				strings.Repeat("7", 64), strings.Repeat("8", 64), strings.Repeat("9", 64), key,
				func() time.Time { return time.UnixMilli(1800000000000) }, read, exchange)
			if (err == nil) != tc.wantOK || reads != tc.wantReads || exchanges != tc.wantExchanges ||
				(tc.wantOK && got != state) || (!tc.wantOK && got != (friendEventFenceProtectedRead{})) {
				t.Fatalf("result=%+v err=%v reads=%d exchanges=%d", got, err, reads, exchanges)
			}
		})
	}
	incomplete := state
	incomplete.Phase = "PENDING"
	incomplete.ReceiptCount = 0
	if got, err := exchangeFriendEventFenceLiveProtected(t.Context(), binding, scope, head, lineage,
		strings.Repeat("7", 64), strings.Repeat("8", 64), strings.Repeat("9", 64), key,
		func() time.Time { return time.UnixMilli(1800000000000) },
		func() (friendEventFenceProtectedRead, error) { return incomplete, nil },
		func(context.Context, []byte) ([]byte, error) { t.Fatal("PENDING reached Host"); return nil, nil }); err == nil || got != (friendEventFenceProtectedRead{}) {
		t.Fatal("incomplete event endorsed", err, got)
	}
	// A lost finish response does not turn a Relay or Host acknowledgement into
	// durable evidence. The caller must obtain a fresh Host challenge while the
	// protected signed evidence stays byte-for-byte identical.
	reads, begins, finishes := 0, 0, 0
	nonces := make(map[string]bool)
	read := func() (friendEventFenceProtectedRead, error) {
		reads++
		return state, nil
	}
	exchange := func(_ context.Context, raw []byte) ([]byte, error) {
		var outer struct {
			Operation string                    `json:"operation"`
			Request   friendEventFenceLiveFrame `json:"request"`
		}
		if json.Unmarshal(raw, &outer) != nil {
			return nil, errors.New("bad retry frame")
		}
		if outer.Operation == friendEventFenceLiveBeginOperation {
			begins++
			if nonces[outer.Request.Nonce] {
				return nil, errors.New("reused begin nonce")
			}
			nonces[outer.Request.Nonce] = true
			response := friendEventFenceLiveBeginResponse{Version: 1, Nonce: outer.Request.Nonce,
				Challenge: strings.Repeat("2", 64), ExpiresAtMS: outer.Request.IssuedAtMS + 4000}
			var err error
			response.MAC, err = response.mac(key, outer.Request)
			if err != nil {
				return nil, err
			}
			return json.Marshal(response)
		}
		if outer.Operation != friendEventFenceLiveFinishOperation || outer.Request.EvidenceDigest != state.EvidenceDigest {
			return nil, errors.New("changed retry evidence")
		}
		finishes++
		if finishes == 1 {
			return nil, errors.New("finish response lost")
		}
		response := friendEventFenceLiveFinishResponse{Version: 1, Nonce: outer.Request.Nonce,
			Challenge: outer.Request.Challenge, EvidenceDigest: outer.Request.EvidenceDigest}
		var err error
		response.MAC, err = response.mac(key, outer.Request)
		if err != nil {
			return nil, err
		}
		return json.Marshal(response)
	}
	call := func() (friendEventFenceProtectedRead, error) {
		return exchangeFriendEventFenceLiveProtected(t.Context(), binding, scope, head, lineage,
			strings.Repeat("7", 64), strings.Repeat("8", 64), strings.Repeat("9", 64), key,
			func() time.Time { return time.UnixMilli(1800000000000) }, read, exchange)
	}
	if got, err := call(); err == nil || got != (friendEventFenceProtectedRead{}) ||
		reads != 2 || begins != 1 || finishes != 1 {
		t.Fatalf("lost finish accepted: result=%+v err=%v reads=%d begins=%d finishes=%d",
			got, err, reads, begins, finishes)
	}
	if got, err := call(); err != nil || got != state || reads != 5 || begins != 2 || finishes != 2 {
		t.Fatalf("fresh retry failed: result=%+v err=%v reads=%d begins=%d finishes=%d",
			got, err, reads, begins, finishes)
	}
}

func TestFriendEventFenceLiveReadTransactionDoesNotSpanHostExchange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `CREATE TABLE evidence (digest TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO evidence VALUES (?)`, strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	key[0] = 1
	binding := relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	scope := relayCommunityAuthorityScope{Project: binding.Project, ServerID: strings.Repeat("d", 32),
		CutoverDigest: strings.Repeat("e", 64), RelayID: binding.RelayID, GenerationID: binding.Generation}
	head := relayHostAuthorityHead{Revision: 10, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("1", 64)}
	lineage := &relayFriendDecisionHostLineage{
		PredecessorHead: relayHostAuthorityHead{Revision: 8, Operation: strings.Repeat("2", 64), Digest: strings.Repeat("3", 64)},
		TransitionHead:  relayHostAuthorityHead{Revision: 9, Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)},
		ApprovalDigest:  strings.Repeat("6", 64)}
	reads := 0
	read := func() (friendEventFenceProtectedRead, error) {
		reads++
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return friendEventFenceProtectedRead{}, err
		}
		defer tx.Rollback()
		var digest string
		if err := tx.QueryRowContext(ctx, `SELECT digest FROM evidence`).Scan(&digest); err != nil {
			return friendEventFenceProtectedRead{}, err
		}
		if err := tx.Commit(); err != nil {
			return friendEventFenceProtectedRead{}, err
		}
		return friendEventFenceProtectedRead{FrozenHeadDigest: strings.Repeat("a", 64),
			CurrentHeadDigest: strings.Repeat("b", 64), AudienceDigest: strings.Repeat("c", 64),
			Phase: "COMPLETE", ReceiptCount: 1, ReceiptsRoot: strings.Repeat("d", 64),
			EvidenceDigest: digest}, nil
	}
	exchange := func(_ context.Context, raw []byte) ([]byte, error) {
		var outer struct {
			Operation string                    `json:"operation"`
			Request   friendEventFenceLiveFrame `json:"request"`
		}
		if json.Unmarshal(raw, &outer) != nil || outer.Operation != friendEventFenceLiveBeginOperation || reads != 1 {
			return nil, errors.New("unexpected Host exchange")
		}
		// With the sole DB connection, this write only succeeds if the read
		// transaction was closed before the Host round trip.
		if _, err := db.ExecContext(ctx, `UPDATE evidence SET digest=?`, strings.Repeat("0", 64)); err != nil {
			return nil, err
		}
		response := friendEventFenceLiveBeginResponse{Version: 1, Nonce: outer.Request.Nonce,
			Challenge: strings.Repeat("2", 64), ExpiresAtMS: outer.Request.IssuedAtMS + 4000}
		var err error
		response.MAC, err = response.mac(key, outer.Request)
		if err != nil {
			return nil, err
		}
		return json.Marshal(response)
	}
	got, err := exchangeFriendEventFenceLiveProtected(ctx, binding, scope, head, lineage,
		strings.Repeat("7", 64), strings.Repeat("8", 64), strings.Repeat("9", 64), key,
		func() time.Time { return time.UnixMilli(1800000000000) }, read, exchange)
	if err == nil || got != (friendEventFenceProtectedRead{}) || reads != 2 || ctx.Err() != nil {
		t.Fatalf("changed SQL evidence accepted or blocked: result=%+v err=%v reads=%d ctx=%v", got, err, reads, ctx.Err())
	}
}
