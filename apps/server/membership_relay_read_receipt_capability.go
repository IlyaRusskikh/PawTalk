package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayReadReceiptCapabilityDomain = "pawtalk-friends-device-capability-v1"
	relayReadReceiptCapabilityName   = "friends-read-receipt-v1"
	relayReadReceiptLifetimeMS       = int64(5 * 60_000)
)

type relayReadReceiptCapabilityProof struct {
	Version         int    `json:"version"`
	Feature         string `json:"feature"`
	ProfileID       string `json:"profileId"`
	DeviceID        string `json:"deviceId"`
	RosterHead      string `json:"rosterHead"`
	SignalPublicKey string `json:"signalPublicKey"`
	RelayID         string `json:"relayId"`
	GenerationID    string `json:"generationId"`
	IssuedAtMS      int64  `json:"issuedAtMs"`
	ExpiresAtMS     int64  `json:"expiresAtMs"`
	Signature       string `json:"signature"`
}

func (mailbox relayDeviceMailbox) readReceiptCapabilityHTTPEnabled() bool {
	return mailbox.directConsentIssueHTTPEnabled() && mailbox.consentSignalIdentityHTTPEnabled() && mailbox.directConsent.readReceiptCapability
}

func (mailbox relayDeviceMailbox) deviceCapabilityFeature(op, feature string) bool {
	switch op {
	case "publishReadReceiptCapability", "getReadReceiptCapability":
		return feature == relayReadReceiptCapabilityName && mailbox.readReceiptCapabilityHTTPEnabled()
	case "publishStandbyCapability", "getStandbyCapability":
		return validRelayStandbyCapability(feature) && mailbox.standbyCapabilityHTTPEnabled()
	case "publishFileGalleryCapability", "getFileGalleryCapability":
		return feature == relayFileGalleryCapabilityName && mailbox.fileGalleryCapabilityHTTPEnabled()
	default:
		return false
	}
}

func parseRelayReadReceiptCapabilityProof(raw json.RawMessage) (relayReadReceiptCapabilityProof, error) {
	var proof relayReadReceiptCapabilityProof
	err := readRelayDeviceCapabilityFields(raw, relayDeviceCapabilityFields(&proof))
	return proof, err
}

func relayDeviceCapabilityFields(proof *relayReadReceiptCapabilityProof) map[string]any {
	return map[string]any{
		"version": &proof.Version, "feature": &proof.Feature, "profileId": &proof.ProfileID, "deviceId": &proof.DeviceID,
		"rosterHead": &proof.RosterHead, "signalPublicKey": &proof.SignalPublicKey, "relayId": &proof.RelayID,
		"generationId": &proof.GenerationID, "issuedAtMs": &proof.IssuedAtMS, "expiresAtMs": &proof.ExpiresAtMS, "signature": &proof.Signature,
	}
}

func readRelayDeviceCapabilityFields(raw json.RawMessage, fields map[string]any) error {
	if len(raw) < 2 || len(raw) > 1024 {
		return errRelayDirectRouteDenied
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return errRelayDirectRouteDenied
	}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		target := fields[name]
		if err != nil || !ok || target == nil || decoder.Decode(target) != nil {
			return errRelayDirectRouteDenied
		}
		delete(fields, name)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || len(fields) != 0 {
		return errRelayDirectRouteDenied
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errRelayDirectRouteDenied
	}
	return nil
}

func verifyRelayDeviceCapability(proof relayReadReceiptCapabilityProof, feature string, scope relaypolicy.FriendCodeScope, roster storedRelayRoster, nowMS int64, bindings ...string) error {
	if proof.Version != 1 || proof.Feature != feature || proof.RelayID != scope.RelayID ||
		proof.GenerationID != scope.GenerationID || proof.ProfileID != roster.profileID || proof.RosterHead != roster.head || roster.quarantined ||
		proof.IssuedAtMS <= 0 || proof.IssuedAtMS > nowMS || proof.ExpiresAtMS <= nowMS || proof.ExpiresAtMS > relayHostSafeInteger ||
		proof.ExpiresAtMS-proof.IssuedAtMS > relayReadReceiptLifetimeMS || proof.ExpiresAtMS > roster.proof.Record.ExpiresMS {
		return errRelayDirectRouteDenied
	}
	signal, err := decodeFixed(proof.SignalPublicKey, 33)
	if err != nil || signal[0] != 0x05 {
		return errRelayDirectRouteDenied
	}
	fields := []string{relayReadReceiptCapabilityDomain, "1", proof.Feature, proof.ProfileID, proof.DeviceID, proof.RosterHead,
		proof.SignalPublicKey, proof.RelayID, proof.GenerationID, strconv.FormatInt(proof.IssuedAtMS, 10), strconv.FormatInt(proof.ExpiresAtMS, 10)}
	frame, err := signatureFrame(append(fields, bindings...)...)
	if err != nil {
		return err
	}
	for _, device := range roster.proof.Record.Devices {
		if device.DeviceID == proof.DeviceID {
			key, err := decodeFixed(device.DeviceKey, ed25519.PublicKeySize)
			if err != nil {
				return errRelayDirectRouteDenied
			}
			_, err = signedRelayRosterDigest(key, frame, proof.Signature)
			return err
		}
	}
	return errRelayDirectRouteDenied
}

func requireRelayReadReceiptCapabilitySchema(ctx context.Context, tx *sql.Tx) error {
	present, err := relayStrictRouteTablePresent(ctx, tx, relaypolicy.ReadReceiptCapabilityTable)
	if err != nil {
		return err
	}
	if !present {
		return errRelayDirectRouteDenied
	}
	return nil
}

func (mailbox relayDeviceMailbox) publishDeviceCapabilityHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	gate, proof := mailbox.gate, request.readReceiptCapabilityProof
	if !mailbox.deviceCapabilityFeature(request.op, proof.Feature) || binding == [32]byte{} {
		return errRelayDirectRouteDenied
	}
	scope := gate.authority.scope
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var deadline time.Time
	var galleryObservedAt int64
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayDirectSend)
		if err != nil || session.Claim.ProfileID != proof.ProfileID || session.Claim.DeviceID != proof.DeviceID || session.Claim.RosterHead != proof.RosterHead {
			return errRelayDirectRouteDenied
		}
		roster, err := loadRelayRoster(ctx, tx, scope, proof.ProfileID)
		now := gate.clock()
		if err != nil {
			return errRelayDirectRouteDenied
		}
		gallery := proof.Feature == relayFileGalleryCapabilityName
		if gallery {
			if err := requireRelayFileGalleryCapabilitySchema(ctx, tx); err != nil {
				return err
			}
			if err := verifyRelayFileGallerySignalIdentity(ctx, tx, scope, proof, roster, now); err != nil {
				return err
			}
			galleryObservedAt = now.UnixMilli()
			if err := observeRelayFileGalleryClock(ctx, tx, scope, galleryObservedAt); err != nil {
				return err
			}
		}
		if verifyRelayDeviceCapability(proof, proof.Feature, scope, roster, now.UnixMilli()) != nil {
			if gallery {
				// Commit the authenticated clock observation but deny publication.
				return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
			}
			return errRelayDirectRouteDenied
		}
		if !gallery {
			if err := requireRelayDeviceCapabilitySchema(ctx, tx, proof.Feature); err != nil {
				return err
			}
		}
		store := storeRelayReadReceiptCapability
		if validRelayStandbyCapability(proof.Feature) {
			store = storeRelayStandbyCapability
		} else if gallery {
			store = storeRelayFileGalleryCapability
		}
		if err := store(ctx, tx, scope, proof, now.UnixMilli(), gate.authority.maxRows); err != nil {
			return err
		}
		deadline = earlierRelayDeadline(time.UnixMilli(session.ExpiresMS), time.UnixMilli(proof.ExpiresAtMS))
		if !gate.clock().Before(deadline) {
			return errRelayDirectRouteDenied
		}
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	if galleryObservedAt != 0 && (deadline.IsZero() || gate.clock().UnixMilli() < galleryObservedAt) {
		return errRelayDirectRouteDenied
	}
	return finishRelayReadReceiptCapability(held, controller, deadline.Sub(gate.clock()), func() error {
		return reply(map[string]bool{"ok": true})
	})
}

func storeRelayReadReceiptCapability(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	proof relayReadReceiptCapabilityProof, nowMS int64, maxRows int,
) error {
	return storeSingleRelayDeviceCapability(ctx, tx, scope, proof, nowMS, maxRows, relaypolicy.ReadReceiptCapabilityTable)
}

func storeRelayFileGalleryCapability(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	proof relayReadReceiptCapabilityProof, nowMS int64, maxRows int,
) error {
	return storeSingleRelayDeviceCapability(ctx, tx, scope, proof, nowMS, maxRows, relayFileGalleryCapabilityTable)
}

func storeSingleRelayDeviceCapability(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	proof relayReadReceiptCapabilityProof, nowMS int64, maxRows int, table string,
) error {
	// Callers select only their fixed, separate feature table.
	table = "main." + table
	encoded, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	// Keep an expired publication until all older issues must also be expired.
	// Otherwise an older, longer-lived signed proof could replace its successor.
	if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+`
		WHERE relay_id=? AND generation_id=? AND (issued_at_ms<=? OR (profile_id=? AND roster_head<>?))`,
		scope.RelayID, scope.GenerationID, nowMS-relayReadReceiptLifetimeMS, proof.ProfileID, proof.RosterHead); err != nil {
		return err
	}
	var prior string
	err = tx.QueryRowContext(ctx, `SELECT proof FROM `+table+`
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND device_id=?`, scope.RelayID, scope.GenerationID, proof.ProfileID, proof.DeviceID).Scan(&prior)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table+` WHERE relay_id=? AND generation_id=?`,
			scope.RelayID, scope.GenerationID).Scan(&count); err != nil {
			return err
		}
		if count >= maxRows {
			return errRelayDirectRouteDenied
		}
	case err != nil:
		return err
	case prior == string(encoded):
		return nil
	default:
		previous, err := parseRelayReadReceiptCapabilityProof(json.RawMessage(prior))
		if err != nil || previous.IssuedAtMS >= proof.IssuedAtMS {
			return errRelayDirectRouteDenied
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO `+table+`
		(relay_id,generation_id,profile_id,device_id,roster_head,issued_at_ms,expires_at_ms,proof) VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT (relay_id,generation_id,profile_id,device_id) DO UPDATE SET
		roster_head=excluded.roster_head,issued_at_ms=excluded.issued_at_ms,expires_at_ms=excluded.expires_at_ms,proof=excluded.proof`,
		scope.RelayID, scope.GenerationID, proof.ProfileID, proof.DeviceID, proof.RosterHead, proof.IssuedAtMS, proof.ExpiresAtMS, string(encoded))
	return err
}

func (mailbox relayDeviceMailbox) getDeviceCapabilityHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	feature := request.capabilityFeature
	if request.op == "getReadReceiptCapability" {
		feature = relayReadReceiptCapabilityName
	} else if request.op == "getFileGalleryCapability" {
		feature = relayFileGalleryCapabilityName
	}
	if !mailbox.deviceCapabilityFeature(request.op, feature) || !validHexID(request.digest, 64) {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	scope := gate.authority.scope
	publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var proof *relayReadReceiptCapabilityProof
	var deadline time.Time
	var galleryObservedAt int64
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		actor, sessionEnds, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		if err != nil {
			return err
		}
		terms, err := mailbox.resolveDirectConsentTerms(ctx, tx, request, actor)
		if err != nil {
			return err
		}
		if feature == relayStandbyTextCapability {
			offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, request.digest)
			if err != nil || !mailbox.candidateConsentEnabled() || !strings.HasPrefix(offer.Key.RequestID, relayCandidateConsentOfferPrefix) {
				return errRelayDirectRouteDenied
			}
		}
		now := gate.clock()
		if feature == relayFileGalleryCapabilityName {
			if err := requireRelayFileGalleryCapabilitySchema(ctx, tx); err != nil {
				return err
			}
			galleryObservedAt = now.UnixMilli()
			if err := observeRelayFileGalleryClock(ctx, tx, scope, galleryObservedAt); err != nil {
				return err
			}
		}
		status, err := mailbox.readDirectConsentStatus(ctx, tx, now, terms, request.digest, actor)
		if err != nil || !status.Active {
			if err == nil && feature == relayFileGalleryCapabilityName {
				// Remember an authenticated consent expiry even though it
				// no longer authorizes any gallery proof response.
				return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
			}
			return errRelayDirectRouteDenied
		}
		peer := terms.route.Second
		if actor == peer {
			peer = terms.route.First
		}
		roster, err := loadRelayRoster(ctx, tx, scope, peer.Device.ProfileID)
		if err != nil || roster.quarantined || roster.head != peer.RosterHead {
			return errRelayDirectRouteDenied
		}
		if feature != relayFileGalleryCapabilityName {
			if err := requireRelayDeviceCapabilitySchema(ctx, tx, feature); err != nil {
				return err
			}
		}
		deadline = earlierRelayDeadline(time.UnixMilli(sessionEnds), earlierRelayDeadline(time.UnixMilli(status.ExpiresAtMS),
			time.UnixMilli(roster.proof.Record.ExpiresMS)))
		var raw string
		if validRelayStandbyCapability(feature) {
			err = tx.QueryRowContext(ctx, `SELECT proof FROM main.relay_standby_capabilities
				WHERE relay_id=? AND generation_id=? AND profile_id=? AND device_id=? AND roster_head=? AND expires_at_ms>? AND feature=?`,
				scope.RelayID, scope.GenerationID, peer.Device.ProfileID, peer.Device.DeviceID, peer.RosterHead, now.UnixMilli(), feature).Scan(&raw)
		} else {
			table := relaypolicy.ReadReceiptCapabilityTable
			if feature == relayFileGalleryCapabilityName {
				table = relayFileGalleryCapabilityTable
			}
			err = tx.QueryRowContext(ctx, `SELECT proof FROM main.`+table+`
				WHERE relay_id=? AND generation_id=? AND profile_id=? AND device_id=? AND roster_head=? AND expires_at_ms>?`,
				scope.RelayID, scope.GenerationID, peer.Device.ProfileID, peer.Device.DeviceID, peer.RosterHead, now.UnixMilli()).Scan(&raw)
		}
		if err == nil {
			parsed, err := parseRelayReadReceiptCapabilityProof(json.RawMessage(raw))
			if err != nil || parsed.DeviceID != peer.Device.DeviceID || verifyRelayDeviceCapability(parsed, feature, scope, roster, now.UnixMilli()) != nil {
				return errRelayDirectRouteDenied
			}
			if feature == relayFileGalleryCapabilityName {
				if err := verifyRelayFileGallerySignalIdentity(ctx, tx, scope, parsed, roster, now); err != nil {
					return err
				}
			}
			proof = &parsed
			deadline = earlierRelayDeadline(deadline, time.UnixMilli(parsed.ExpiresAtMS))
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	if galleryObservedAt != 0 && (deadline.IsZero() || gate.clock().UnixMilli() < galleryObservedAt) {
		return errRelayDirectRouteDenied
	}
	return finishRelayReadReceiptCapability(held, controller, deadline.Sub(gate.clock()), func() error {
		return reply(struct {
			Proof *relayReadReceiptCapabilityProof `json:"proof"`
		}{proof})
	})
}

func finishRelayReadReceiptCapability(ctx context.Context, controller *http.ResponseController, remaining time.Duration, send func() error) error {
	if remaining <= 0 {
		return errRelayDirectRouteDenied
	}
	handoff, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	return relayMailboxHandoff(handoff, controller, send)
}
