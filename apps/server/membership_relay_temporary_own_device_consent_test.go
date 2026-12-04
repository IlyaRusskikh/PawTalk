package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTemporaryOwnDeviceConsentRequiresTwoCurrentDeviceVotes(t *testing.T) {
	left, leftKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	right, rightKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	at := time.UnixMilli(1_800_000_000_000)
	initial := temporaryOwnDeviceConsentOffer{
		RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64),
		ProfileID: strings.Repeat("c", 64), RosterHead: strings.Repeat("d", 64),
		DeviceIDs:        [2]string{strings.Repeat("e", 64), strings.Repeat("f", 64)},
		WitnessRevisions: [2]int64{2, 1}, PermissionExpiresMS: at.Add(2 * time.Minute).UnixMilli(),
	}
	state := &temporaryOwnDeviceConsents{maximum: 2}
	offer, err := state.prepare(initial, at)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := state.prepare(initial, at.Add(time.Second))
	if err != nil || replayed != offer {
		t.Fatalf("same current pair got different terms: %v", err)
	}
	if digest, err := offer.computedDigest(); err != nil || digest != offer.Digest {
		t.Fatalf("digest mismatch: %v", err)
	}
	actorKey := [2]ed25519.PrivateKey{leftKey, rightKey}
	publicKey := [2]ed25519.PublicKey{left, right}
	published := 0
	activeWitness := true
	failPublication := false
	publish := func(got temporaryOwnDeviceConsentOffer) error {
		if got != offer {
			t.Fatal("publisher received different terms")
		}
		if failPublication {
			return errors.New("injected authority write failure")
		}
		published++
		return nil
	}
	signedVote := func(proposal temporaryOwnDeviceConsentOffer, device, key int, when time.Time) (bool, error) {
		t.Helper()
		actor, peer := proposal.DeviceIDs[device], proposal.DeviceIDs[1-device]
		frame, err := temporaryOwnDeviceConsentFrame(proposal.Digest, actor)
		if err != nil {
			t.Fatal(err)
		}
		signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(actorKey[key], frame))
		return state.confirm(proposal.ProfileID, actor, peer, proposal.Digest, signature, when,
			func(current temporaryOwnDeviceConsentOffer) (ed25519.PublicKey, error) {
				if current != proposal || !activeWitness {
					return nil, errRelayDirectRouteDenied
				}
				return publicKey[device], nil
			}, publish)
	}
	if active, err := signedVote(offer, 0, 0, at.Add(-time.Millisecond)); active || !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("accepted vote after clock rollback: %v", err)
	}
	for range 2 {
		if active, err := signedVote(offer, 0, 0, at); active || err != nil || published != 0 {
			t.Fatalf("repeat first vote must not publish: active=%v err=%v", active, err)
		}
	}
	if active, err := signedVote(offer, 1, 0, at); active || !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("accepted signature from wrong device: %v", err)
	}
	activeWitness = false
	if active, err := signedVote(offer, 1, 1, at); active || !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("accepted vote after losing a witness: %v", err)
	}
	activeWitness, failPublication = true, true
	if active, err := signedVote(offer, 1, 1, at); active || err == nil || published != 0 {
		t.Fatalf("failed grant write looked active: active=%v err=%v", active, err)
	}
	failPublication = false
	if active, err := signedVote(offer, 1, 1, at); !active || err != nil || published != 1 {
		t.Fatalf("second current device did not publish once: active=%v err=%v", active, err)
	}
	if active, err := signedVote(offer, 1, 1, at); active || !errors.Is(err, errRelayDirectRouteDenied) || published != 1 {
		t.Fatalf("published consent was replayable: %v", err)
	}

	fresh, err := state.prepare(initial, at)
	if err != nil || fresh.Digest == offer.Digest {
		t.Fatalf("spent challenge was reused: %v", err)
	}
	if active, err := signedVote(fresh, 0, 0, at); active || err != nil {
		t.Fatalf("new vote failed: %v", err)
	}
	for range 2 {
		if err := state.revoke(initial.ProfileID, fresh.DeviceIDs[0], fresh.DeviceIDs[1], fresh.Digest, at, func(pending bool) error {
			if !pending {
				t.Fatal("wanted the exact pending proposal or its cancellation")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if active, err := signedVote(fresh, 1, 1, at); active || !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("revoked proposal was reusable: %v", err)
	}
}

func TestTemporaryOwnDeviceConsentBoundsAndRetiresOffers(t *testing.T) {
	at := time.UnixMilli(1_800_000_000_000)
	terms := temporaryOwnDeviceConsentOffer{
		RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64),
		ProfileID: strings.Repeat("c", 64), RosterHead: strings.Repeat("d", 64),
		DeviceIDs:        [2]string{strings.Repeat("e", 64), strings.Repeat("f", 64)},
		WitnessRevisions: [2]int64{1, 1}, PermissionExpiresMS: at.Add(3 * time.Minute).UnixMilli(),
	}
	state := &temporaryOwnDeviceConsents{maximum: 1}
	original, err := state.prepare(terms, at)
	if err != nil {
		t.Fatal(err)
	}
	other := terms
	other.ProfileID = strings.Repeat("6", 64)
	if _, err := state.prepare(other, at); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("live quota was exceeded: %v", err)
	}
	terms.WitnessRevisions[1]++
	changed, err := state.prepare(terms, at)
	if err != nil || changed.Digest == original.Digest || changed.Nonce == original.Nonce {
		t.Fatalf("changed witness kept its predecessor challenge: %v", err)
	}
	other.PermissionExpiresMS = time.UnixMilli(changed.ChallengeExpiresAtMS).Add(500 * time.Millisecond).UnixMilli()
	afterExpiry, err := state.prepare(other, time.UnixMilli(changed.ChallengeExpiresAtMS))
	if err != nil || afterExpiry.ChallengeExpiresAtMS != other.PermissionExpiresMS {
		t.Fatalf("expired offer not recycled or challenge not capped by grant: %v", err)
	}
}

func TestTemporaryOwnDeviceConsentControlRejectsSuppliedAuthority(t *testing.T) {
	peer := strings.Repeat("a", 64)
	digest := strings.Repeat("b", 64)
	requestID := strings.Repeat("c", 64)
	signature := base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	for _, body := range []string{
		`{"op":"prepareTemporaryOwnDeviceConsent","peerDeviceId":"` + peer + `"}`,
		`{"op":"confirmTemporaryOwnDeviceConsent","peerDeviceId":"` + peer + `","digest":"` + digest + `","signature":"` + signature + `"}`,
		`{"op":"revokeTemporaryOwnDeviceConsent","peerDeviceId":"` + peer + `","digest":"` + digest + `","requestId":"` + requestID + `"}`,
	} {
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(body)); err != nil {
			t.Fatalf("rejected supported control shape: %v", err)
		}
		for _, attribute := range []string{`"grantId":"claimed"`, `"rosterHead":"claimed"`, `"profileId":"claimed"`} {
			if _, err := readRelayMailboxHTTPRequest(strings.NewReader(body[:len(body)-1] + "," + attribute + "}")); err == nil {
				t.Fatal("control parsed injected authority")
			}
		}
	}
}
