package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayConsentReceiptUnchanged = errors.New("unchanged Relay consent receipt")

func (mailbox relayDeviceMailbox) consentReceiptHTTPEnabled() bool {
	return mailbox.consentPreKeyHTTPEnabled() && mailbox.directConsent.consentReceipt
}

func (mailbox relayDeviceMailbox) consentReceiptHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error) error {
	if !mailbox.consentReceiptHTTPEnabled() || !validHexID(request.digest, 64) {
		return errRelayDirectRouteDenied
	}
	publish := request.op == "publishConsentReceipt"
	var ciphertext []byte
	if publish {
		if len(request.ciphertext) > base64.StdEncoding.EncodedLen(relaypolicy.ConsentSignalReceiptLimit) {
			return errRelayDirectRouteDenied
		}
		var err error
		ciphertext, err = decodeRelayMailboxCiphertext(request.ciphertext)
		if err != nil || len(ciphertext) < 2 || len(ciphertext) > relaypolicy.ConsentSignalReceiptLimit {
			return errRelayDirectRouteDenied
		}
	}
	gate := mailbox.gate
	scope := gate.authority.scope
	publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var deadline time.Time
	work := func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		actor, sessionExpiry, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		if err != nil {
			return err
		}
		terms, err := mailbox.resolveDirectConsentTerms(ctx, tx, request, actor)
		if err != nil {
			return err
		}
		now := gate.clock()
		status, err := mailbox.readDirectConsentStatus(ctx, tx, now, terms, request.digest, actor)
		if err != nil || !status.Active {
			return errRelayDirectRouteDenied
		}
		retained := actor
		if publish {
			retained = terms.route.First
			if actor == retained {
				retained = terms.route.Second
			}
		}
		sibling, collection, err := mailbox.consentPreKeyEndpoints(ctx, tx, now, request.digest, retained, terms)
		if err != nil || (publish && sibling != actor) {
			return errRelayDirectRouteDenied
		}
		attempt := collection.AttemptID
		if mailbox.temporarySiblingStore() != nil && collection.TemporaryWitnesses != nil && !collection.Alternate {
			attempt, err = temporarySiblingPreKeyAttempt(scope, retained.Device, sibling.Device, request.digest)
			if err != nil {
				return err
			}
		}
		if err := requireConsentReceiptAllocationAttempt(ctx, tx, scope, request.digest, attempt, retained, sibling); err != nil {
			return err
		}
		present, err := relayStrictRouteTablePresent(ctx, tx, relaypolicy.ConsentSignalReceiptTable)
		if err != nil || !present {
			return errRelayDirectRouteDenied
		}
		deadline = time.UnixMilli(min(sessionExpiry, status.ExpiresAtMS, collection.ExpiresAtMS))
		if !deadline.After(now) {
			return errRelayDirectRouteDenied
		}
		if publish {
			inserted, storedExpiry, err := relaypolicy.StoreConsentSignalReceipt(ctx, tx, scope, request.digest, ciphertext, status.ExpiresAtMS)
			if errors.Is(err, relaypolicy.ErrSignalPreKeyDenied) {
				return errRelayDirectRouteDenied
			}
			if err == nil && !inserted {
				deadline = earlierRelayDeadline(deadline, time.UnixMilli(storedExpiry))
				return errRelayConsentReceiptUnchanged
			}
			return err
		}
		var storedExpiry int64
		ciphertext, storedExpiry, err = relaypolicy.ReadConsentSignalReceipt(ctx, tx, scope, request.digest)
		if err != nil {
			return err
		}
		if ciphertext != nil {
			deadline = earlierRelayDeadline(deadline, time.UnixMilli(storedExpiry))
		}
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	}
	if publish {
		operation, err := randomHex(32)
		if err != nil {
			return err
		}
		if _, err := gate.changeObserved(held, observation, operation, work); err != nil &&
			(!errors.Is(err, errRelayConsentReceiptUnchanged) || gate.runtime.authorityUncertain) {
			return err
		}
	} else if err := gate.authorityTransaction(held, work); err != nil {
		return err
	}
	handoff, cancel := context.WithTimeout(held, deadline.Sub(gate.clock()))
	defer cancel()
	return relayMailboxHandoff(handoff, controller, func() error {
		if publish {
			return reply(map[string]bool{"ok": true})
		}
		return reply(struct {
			Ciphertext []byte `json:"ciphertext"`
		}{ciphertext})
	})
}

func requireConsentReceiptAllocation(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, digest string,
	collection relaySiblingCollection, retained, sibling relayDirectRoutePairParticipant,
) error {
	return requireConsentReceiptAllocationAttempt(ctx, tx, scope, digest, collection.AttemptID, retained, sibling)
}

func requireConsentReceiptAllocationAttempt(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, digest, attempt string,
	retained, sibling relayDirectRoutePairParticipant,
) error {
	spent, err := relaypolicy.HasConsentSignalPreKeyAllocation(ctx, tx, scope, consentSignalPreKeyAllocation(digest, attempt, retained, sibling))
	if err != nil || !spent {
		return errRelayDirectRouteDenied
	}
	return nil
}

func consentSignalPreKeyAllocation(digest, attempt string, retained, sibling relayDirectRoutePairParticipant) relaypolicy.ConsentSignalPreKeyClaim {
	return relaypolicy.ConsentSignalPreKeyClaim{
		ConsentDigest: digest, AttemptID: attempt,
		RequesterID: retained.Device.ProfileID, RequesterDeviceID: retained.Device.DeviceID,
		RequesterGrantID: retained.GrantID, RequesterRosterHead: retained.RosterHead,
		RecipientID: sibling.Device.ProfileID, RecipientDeviceID: sibling.Device.DeviceID,
		RecipientGrantID: sibling.GrantID, RecipientRosterHead: sibling.RosterHead,
	}
}

// Match the exact temporary sibling bootstrap attempt in the native Client.
// Every field after the domain is a fixed lowercase hex identifier, so Go and
// JSON.stringify encode this array identically.
func temporarySiblingPreKeyAttempt(scope relaypolicy.FriendCodeScope, initiator, recipient relayDirectRoutePairDevice, digest string) (string, error) {
	fields := []string{scope.RelayID, scope.GenerationID, initiator.ProfileID, initiator.DeviceID,
		recipient.ProfileID, recipient.DeviceID, digest}
	for _, id := range fields {
		if !validHexID(id, 64) {
			return "", errRelayDirectRouteDenied
		}
	}
	frame, err := json.Marshal(append([]string{"pawtalk-temporary-sibling-prekey-claim-v1"}, fields...))
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(frame)
	return hex.EncodeToString(hash[:]), nil
}
