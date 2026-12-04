package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"sync"
	"time"
)

const temporaryOwnDeviceChallengeTTL = time.Minute

// Offers belong to one volatile Relay. They hold no delivery authority.
// The caller publishes both directions in one host-fenced transaction.
type temporaryOwnDeviceConsentOffer struct {
	RelayID              string    `json:"relayId"`
	GenerationID         string    `json:"generationId"`
	ProfileID            string    `json:"profileId"`
	DeviceIDs            [2]string `json:"deviceIds"`
	RosterHead           string    `json:"rosterHead"`
	WitnessRevisions     [2]int64  `json:"witnessRevisions"`
	PermissionRevisions  [2]int64  `json:"permissionRevisions"`
	Nonce                string    `json:"nonce"`
	ChallengeExpiresAtMS int64     `json:"challengeExpiresAtMs"`
	PermissionExpiresMS  int64     `json:"permissionExpiresAtMs"`
	Digest               string    `json:"digest"`
}

func (offer temporaryOwnDeviceConsentOffer) validTerms(now int64) bool {
	if !validHexID(offer.RelayID, 64) || !validHexID(offer.GenerationID, 64) ||
		!validHexID(offer.ProfileID, 64) || !validHexID(offer.RosterHead, 64) ||
		!validHexID(offer.DeviceIDs[0], 64) || !validHexID(offer.DeviceIDs[1], 64) ||
		offer.DeviceIDs[0] >= offer.DeviceIDs[1] ||
		offer.PermissionExpiresMS <= now || offer.PermissionExpiresMS > relayHostSafeInteger {
		return false
	}
	for i := range offer.DeviceIDs {
		if offer.WitnessRevisions[i] <= 0 || offer.WitnessRevisions[i] > relayHostSafeInteger ||
			offer.PermissionRevisions[i] < 0 || offer.PermissionRevisions[i] >= relayHostSafeInteger {
			return false
		}
	}
	return true
}

func (offer temporaryOwnDeviceConsentOffer) computedDigest() (string, error) {
	number := func(value int64) string { return strconv.FormatInt(value, 10) }
	return relayDirectConsentDigest("pawtalk-temporary-own-device-consent-v1", offer.RelayID, offer.GenerationID,
		offer.ProfileID, offer.DeviceIDs[0], offer.DeviceIDs[1], offer.RosterHead,
		number(offer.WitnessRevisions[0]), number(offer.WitnessRevisions[1]),
		number(offer.PermissionRevisions[0]), number(offer.PermissionRevisions[1]), offer.Nonce,
		number(offer.ChallengeExpiresAtMS), number(offer.PermissionExpiresMS))
}

func temporaryOwnDeviceConsentFrame(digest, actor string) ([]byte, error) {
	if !validHexID(digest, 64) || !validHexID(actor, 64) {
		return nil, errRelayDirectRouteDenied
	}
	return signatureFrame("pawtalk-temporary-own-device-confirm-v1", digest, actor)
}

type temporaryOwnDeviceConsentProposal struct {
	offer     temporaryOwnDeviceConsentOffer
	createdMS int64
	votes     [2]bool
}

type temporaryOwnDeviceConsents struct {
	mu        sync.Mutex
	offers    map[[3]string]temporaryOwnDeviceConsentProposal
	cancelled map[[4]string]int64
	maximum   int
}

func temporaryOwnDeviceConsentKey(profile, actor, peer string) ([3]string, int, bool) {
	if !validHexID(profile, 64) || !validHexID(actor, 64) || !validHexID(peer, 64) || actor == peer {
		return [3]string{}, 0, false
	}
	if actor < peer {
		return [3]string{profile, actor, peer}, 0, true
	}
	return [3]string{profile, peer, actor}, 1, true
}

func (state *temporaryOwnDeviceConsents) prepare(terms temporaryOwnDeviceConsentOffer, now time.Time) (temporaryOwnDeviceConsentOffer, error) {
	key, _, ok := temporaryOwnDeviceConsentKey(terms.ProfileID, terms.DeviceIDs[0], terms.DeviceIDs[1])
	at := now.UnixMilli()
	if !ok || !terms.validTerms(at) || terms.Nonce != "" || terms.Digest != "" || terms.ChallengeExpiresAtMS != 0 {
		return temporaryOwnDeviceConsentOffer{}, errRelayDirectRouteDenied
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	for old, proposal := range state.offers {
		if proposal.offer.ChallengeExpiresAtMS <= at {
			delete(state.offers, old)
		}
	}
	for old, expiresAt := range state.cancelled {
		if expiresAt <= at {
			delete(state.cancelled, old)
		}
	}
	if previous, found := state.offers[key]; found {
		if at < previous.createdMS {
			return temporaryOwnDeviceConsentOffer{}, errRelayDirectRouteDenied
		}
		candidate := terms
		candidate.Nonce, candidate.Digest = previous.offer.Nonce, previous.offer.Digest
		candidate.ChallengeExpiresAtMS = previous.offer.ChallengeExpiresAtMS
		if candidate == previous.offer {
			return previous.offer, nil
		}
	} else if len(state.offers)+len(state.cancelled) >= state.maximum {
		return temporaryOwnDeviceConsentOffer{}, errRelayDirectRouteDenied
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return temporaryOwnDeviceConsentOffer{}, err
	}
	terms.Nonce = hex.EncodeToString(nonce[:])
	terms.ChallengeExpiresAtMS = min(now.Add(temporaryOwnDeviceChallengeTTL).UnixMilli(), terms.PermissionExpiresMS)
	digest, err := terms.computedDigest()
	if err != nil {
		return temporaryOwnDeviceConsentOffer{}, err
	}
	terms.Digest = digest
	if state.offers == nil {
		state.offers = make(map[[3]string]temporaryOwnDeviceConsentProposal)
	}
	state.offers[key] = temporaryOwnDeviceConsentProposal{offer: terms, createdMS: at}
	return terms, nil
}

// A signed vote never supplies the terms or grants. The caller must fence
// the current actor, roster and both exact enrollment witnesses in verify,
// and recheck them inside the atomic publisher on the second vote.
func (state *temporaryOwnDeviceConsents) confirm(profile, actor, peer, digest, signature string, now time.Time,
	verify func(temporaryOwnDeviceConsentOffer) (ed25519.PublicKey, error),
	publish func(temporaryOwnDeviceConsentOffer) error,
) (bool, error) {
	key, index, ok := temporaryOwnDeviceConsentKey(profile, actor, peer)
	frame, err := temporaryOwnDeviceConsentFrame(digest, actor)
	signatureBytes, signatureErr := decodeFixed(signature, ed25519.SignatureSize)
	if !ok || err != nil || signatureErr != nil || verify == nil || publish == nil {
		return false, errRelayDirectRouteDenied
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	proposal, found := state.offers[key]
	at := now.UnixMilli()
	if !found || proposal.offer.Digest != digest || at < proposal.createdMS || at >= proposal.offer.ChallengeExpiresAtMS {
		return false, errRelayDirectRouteDenied
	}
	publicKey, err := verify(proposal.offer)
	if err != nil {
		return false, err
	}
	if len(publicKey) != ed25519.PublicKeySize || !ed25519.Verify(publicKey, frame, signatureBytes) {
		return false, errRelayDirectRouteDenied
	}
	if proposal.votes[1-index] {
		if err := publish(proposal.offer); err != nil {
			return false, err
		}
		delete(state.offers, key)
		return true, nil
	}
	proposal.votes[index] = true
	state.offers[key] = proposal
	return false, nil
}

// Serialize explicit revocation with confirmation so an outstanding first
// vote cannot activate after a successful revocation.
func (state *temporaryOwnDeviceConsents) revoke(profile, actor, peer, digest string, now time.Time,
	revokePermissions func(bool) error,
) error {
	key, _, ok := temporaryOwnDeviceConsentKey(profile, actor, peer)
	if !ok || !validHexID(digest, 64) || revokePermissions == nil {
		return errRelayDirectRouteDenied
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	proposal, found := state.offers[key]
	pending := found && proposal.offer.Digest == digest
	cancelledKey := [4]string{key[0], key[1], key[2], digest}
	if err := revokePermissions(pending || state.cancelled[cancelledKey] > now.UnixMilli()); err != nil {
		return err
	}
	if pending {
		delete(state.offers, key)
		if proposal.offer.ChallengeExpiresAtMS > now.UnixMilli() {
			if state.cancelled == nil {
				state.cancelled = make(map[[4]string]int64)
			}
			state.cancelled[cancelledKey] = proposal.offer.ChallengeExpiresAtMS
		}
	}
	return nil
}
