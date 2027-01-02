package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"
)

const friendEventFenceLiveBeginOperation = "friend-event-fence-host-read-begin-v7"
const friendEventFenceLiveFinishOperation = "friend-event-fence-host-read-finish-v7"

type exchangeFriendEventFenceHost func(context.Context, []byte) ([]byte, error)

func friendEventFenceLiveReply(raw []byte, names ...string) (map[string]json.RawMessage, error) {
	if len(raw) < 2 || len(raw) > friendEventFenceHostFrameLimit {
		return nil, errFriendEventFenceHostRead
	}
	object, err := decodeRelayDenyPolicyObject(raw, names...)
	if err != nil {
		return nil, errFriendEventFenceHostRead
	}
	return object, nil
}

func friendEventFenceMACMatches(given, want string) bool {
	if !validHexID(given, 64) || !validHexID(want, 64) {
		return false
	}
	left, leftErr := hex.DecodeString(given)
	right, rightErr := hex.DecodeString(want)
	return leftErr == nil && rightErr == nil && hmac.Equal(left, right)
}

// The live pinned Server owns the generation lease and reads schema-5 SQL.
// No second broker or unscoped installed child is opened. The room effect
// fence excludes local authority transitions, while each SQL transaction is
// released before contacting Host. The Host independently checks the pinned
// process, CLEAN7 lineage and broker-ready status on both exchanges.
func (gate *relayAuthorityGate) observeFriendEventFenceLive(ctx context.Context,
	communityScope relayCommunityAuthorityScope, lineage *relayFriendDecisionHostLineage,
	requesterID, requestID, eventDigest string,
	exchange exchangeFriendEventFenceHost) (friendEventFenceProtectedRead, error) {
	var denied friendEventFenceProtectedRead
	if gate == nil || gate.authority.protocol != 7 || gate.runtime == nil ||
		gate.runtime.store == nil || gate.runtime.store.db != gate.authority.db ||
		gate.runtime.scope != gate.authority.scope || gate.runtime.authorityUncertain ||
		gate.secret == [32]byte{} || gate.clock == nil || exchange == nil ||
		!communityScope.valid() || communityScope.Project != gate.project ||
		communityScope.RelayID != gate.authority.scope.RelayID ||
		communityScope.GenerationID != gate.authority.scope.GenerationID ||
		!validHexID(requesterID, 64) || !validHexID(requestID, 64) ||
		!validHexID(eventDigest, 64) {
		return denied, errFriendEventFenceHostRead
	}
	held, observed, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return denied, errFriendEventFenceHostRead
	}
	defer release()
	if !lineage.valid(observed.head) {
		return denied, errFriendEventFenceHostRead
	}
	read := func() (friendEventFenceProtectedRead, error) {
		var result friendEventFenceProtectedRead
		err := gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
			if verifyCommunityDisclosureScopeSnapshot(ctx, tx, communityScope) != nil ||
				gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observed) != nil {
				return errFriendEventFenceHostRead
			}
			var readErr error
			result, readErr = inspectFriendEventFenceProtectedRead(ctx, tx,
				gate.authority.scope, requesterID, requestID, eventDigest, gate.clock())
			if readErr != nil || gate.authority.verifyHost(ctx, tx, gate.runtime,
				gate.project, observed) != nil {
				return errFriendEventFenceHostRead
			}
			return nil
		})
		if err != nil {
			return denied, errFriendEventFenceHostRead
		}
		return result, nil
	}
	return exchangeFriendEventFenceLiveProtected(held, gate.runtime.hostBinding(gate.project),
		communityScope, observed.head, lineage, requesterID, requestID, eventDigest,
		gate.secret, gate.clock, read, exchange)
}

// Every Host round trip is bracketed by a fresh protected SQL read. This
// helper permits the sequencing and replay rules to be tested independently
// of the room's native Host transport; the production caller supplies only
// the fenced SQL reader above.
func exchangeFriendEventFenceLiveProtected(ctx context.Context, binding relayHostBinding,
	scope relayCommunityAuthorityScope, head relayHostAuthorityHead,
	lineage *relayFriendDecisionHostLineage, requesterID, requestID, eventDigest string,
	secret [32]byte, clock func() time.Time,
	read func() (friendEventFenceProtectedRead, error),
	exchange exchangeFriendEventFenceHost) (friendEventFenceProtectedRead, error) {
	return exchangeFriendEventFenceLiveProtectedNonce(ctx, binding, scope, head, lineage,
		requesterID, requestID, eventDigest, "", secret, clock, read, exchange)
}

func exchangeFriendEventFenceLiveProtectedNonce(ctx context.Context, binding relayHostBinding,
	scope relayCommunityAuthorityScope, head relayHostAuthorityHead,
	lineage *relayFriendDecisionHostLineage, requesterID, requestID, eventDigest, clientNonce string,
	secret [32]byte, clock func() time.Time,
	read func() (friendEventFenceProtectedRead, error),
	exchange exchangeFriendEventFenceHost) (friendEventFenceProtectedRead, error) {
	var denied friendEventFenceProtectedRead
	if ctx == nil || clock == nil || read == nil || exchange == nil ||
		secret == [32]byte{} || !lineage.valid(head) ||
		(clientNonce != "" && !validHexID(clientNonce, 64)) {
		return denied, errFriendEventFenceHostRead
	}
	first, err := read()
	if err != nil {
		return denied, err
	}
	if first.Phase != "COMPLETE" || first.ReceiptCount < 1 {
		return denied, errFriendEventFenceHostRead
	}
	if clientNonce == "" {
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil || random == [32]byte{} {
			return denied, errFriendEventFenceHostRead
		}
		clientNonce = hex.EncodeToString(random[:])
	}
	issued := clock().UnixMilli()
	if issued <= 0 || issued > relayHostSafeInteger-5000 {
		return denied, errFriendEventFenceHostRead
	}
	begin := friendEventFenceLiveFrame{Version: 1, Binding: binding,
		Scope: scope, Head: head, Lineage: lineage,
		RequesterID: requesterID, RequestID: requestID, EventDigest: eventDigest,
		Nonce: clientNonce, IssuedAtMS: issued, ExpiresAtMS: issued + 5000}
	begin.MAC, err = begin.mac(secret, false)
	if err != nil {
		return denied, errFriendEventFenceHostRead
	}
	wire, err := json.Marshal(struct {
		Operation string                    `json:"operation"`
		Request   friendEventFenceLiveFrame `json:"request"`
	}{friendEventFenceLiveBeginOperation, begin})
	if err != nil || len(wire) > friendEventFenceHostFrameLimit {
		return denied, errFriendEventFenceHostRead
	}
	reply, err := exchange(ctx, wire)
	if err != nil {
		return denied, errFriendEventFenceHostRead
	}
	if _, err := friendEventFenceLiveReply(reply, "version", "nonce", "challenge", "expiresAtMs", "mac"); err != nil {
		return denied, err
	}
	var challenge friendEventFenceLiveBeginResponse
	if json.Unmarshal(reply, &challenge) != nil {
		return denied, errFriendEventFenceHostRead
	}
	canonical, _ := json.Marshal(challenge)
	want, err := challenge.mac(secret, begin)
	if err != nil || !bytes.Equal(canonical, reply) ||
		!friendEventFenceMACMatches(challenge.MAC, want) ||
		clock().UnixMilli() >= challenge.ExpiresAtMS {
		return denied, errFriendEventFenceHostRead
	}
	second, err := read()
	if err != nil || second != first {
		return denied, errFriendEventFenceHostRead
	}
	finish := begin
	finish.ExpiresAtMS, finish.Challenge = challenge.ExpiresAtMS, challenge.Challenge
	finish.DecisionHeadDigest, finish.CurrentDecisionHeadDigest = first.FrozenHeadDigest, first.CurrentHeadDigest
	finish.AudienceDigest, finish.Phase = first.AudienceDigest, first.Phase
	count := first.ReceiptCount
	finish.ReceiptCount = &count
	finish.ReceiptsRoot, finish.EvidenceDigest = first.ReceiptsRoot, first.EvidenceDigest
	finish.MAC, err = finish.mac(secret, true)
	if err != nil {
		return denied, errFriendEventFenceHostRead
	}
	wire, err = json.Marshal(struct {
		Operation string                    `json:"operation"`
		Request   friendEventFenceLiveFrame `json:"request"`
	}{friendEventFenceLiveFinishOperation, finish})
	if err != nil || len(wire) > friendEventFenceHostFrameLimit ||
		clock().UnixMilli() >= challenge.ExpiresAtMS {
		return denied, errFriendEventFenceHostRead
	}
	reply, err = exchange(ctx, wire)
	if err != nil {
		return denied, errFriendEventFenceHostRead
	}
	if _, err := friendEventFenceLiveReply(reply, "version", "nonce", "challenge", "evidenceDigest", "mac"); err != nil {
		return denied, err
	}
	var receipt friendEventFenceLiveFinishResponse
	if json.Unmarshal(reply, &receipt) != nil {
		return denied, errFriendEventFenceHostRead
	}
	canonical, _ = json.Marshal(receipt)
	want, err = receipt.mac(secret, finish)
	if err != nil || !bytes.Equal(canonical, reply) ||
		!friendEventFenceMACMatches(receipt.MAC, want) ||
		clock().UnixMilli() >= challenge.ExpiresAtMS {
		return denied, errFriendEventFenceHostRead
	}
	third, err := read()
	if err != nil || third != first {
		return denied, errFriendEventFenceHostRead
	}
	return third, nil
}
