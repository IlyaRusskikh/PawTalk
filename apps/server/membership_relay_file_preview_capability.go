package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayFilePreviewCapabilityName   = "friends-file-preview-v5"
	relayFilePreviewCapabilityHeader = "PawTalk-File-Preview-Capability"
	relayFilePreviewCapabilityTable  = "relay_file_preview_capabilities"
)

type relayFilePreviewCapabilityProof struct {
	relayReadReceiptCapabilityProof
	ConsentDigest string `json:"consentDigest"`
	RouteRevision int64  `json:"routeRevision"`
	Supported     *bool  `json:"supported"`
}

func parseRelayFilePreviewProof(raw json.RawMessage) (relayFilePreviewCapabilityProof, error) {
	var proof relayFilePreviewCapabilityProof
	fields := relayDeviceCapabilityFields(&proof.relayReadReceiptCapabilityProof)
	fields["consentDigest"], fields["routeRevision"], fields["supported"] = &proof.ConsentDigest, &proof.RouteRevision, &proof.Supported
	if err := readRelayDeviceCapabilityFields(raw, fields); err != nil || proof.Feature != relayFilePreviewCapabilityName ||
		!validHexID(proof.ConsentDigest, 64) || proof.RouteRevision <= 0 || proof.RouteRevision > relayHostSafeInteger || proof.Supported == nil {
		return relayFilePreviewCapabilityProof{}, errRelayDirectRouteDenied
	}
	return proof, nil
}

func (mailbox relayDeviceMailbox) filePreviewCapabilityHTTPEnabled() bool {
	return mailbox.fileGalleryCapabilityHTTPEnabled() && mailbox.directConsent.filePreviewCapability
}

func requireRelayFilePreviewCapabilitySchema(ctx context.Context, tx *sql.Tx) error {
	present, err := relayStrictRouteTablePresent(ctx, tx, relayFilePreviewCapabilityTable)
	if err != nil || !present {
		return errRelayDirectRouteDenied
	}
	tables := []string{relayFilePreviewCapabilityTable}
	if err := verifyRelayWriteBoundary(ctx, tx, tables, false); err != nil {
		return err
	}
	return verifyRelayWriteBoundary(ctx, tx, tables, true)
}

func ensureRelayFilePreviewCapabilitySchema(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope) error {
	// Like gallery proofs, these are derived capabilities, scoped to one
	// generation and inert unless the local policy and live consent allow them.
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_file_preview_capabilities (
		relay_id TEXT NOT NULL CHECK (length(relay_id)=64), generation_id TEXT NOT NULL CHECK (length(generation_id)=64),
		consent_digest TEXT NOT NULL CHECK (length(consent_digest)=64), device_id TEXT NOT NULL CHECK (length(device_id)=64),
		issued_at_ms INTEGER NOT NULL CHECK (issued_at_ms>0),
		proof TEXT NOT NULL CHECK (length(CAST(proof AS BLOB)) BETWEEN 2 AND 1024 AND json_valid(proof)),
		PRIMARY KEY (relay_id,generation_id,consent_digest,device_id)
	) STRICT, WITHOUT ROWID`); err != nil {
		return err
	}
	if err := requireRelayFilePreviewCapabilitySchema(ctx, tx); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM main.relay_file_preview_capabilities WHERE relay_id<>? OR generation_id<>?`, scope.RelayID, scope.GenerationID)
	return err
}

func storeRelayFilePreviewProof(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, proof relayFilePreviewCapabilityProof,
	nowMS int64, maxRows int,
) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM main.relay_file_preview_capabilities WHERE relay_id=? AND generation_id=? AND issued_at_ms<=?`,
		scope.RelayID, scope.GenerationID, nowMS-relayReadReceiptLifetimeMS); err != nil {
		return err
	}
	encoded, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	key := []any{scope.RelayID, scope.GenerationID, proof.ConsentDigest, proof.DeviceID}
	var prior string
	var issued int64
	err = tx.QueryRowContext(ctx, `SELECT proof,issued_at_ms FROM main.relay_file_preview_capabilities
		WHERE relay_id=? AND generation_id=? AND consent_digest=? AND device_id=?`, key...).Scan(&prior, &issued)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM main.relay_file_preview_capabilities WHERE relay_id=? AND generation_id=?`,
			scope.RelayID, scope.GenerationID).Scan(&count); err != nil {
			return err
		}
		if count >= maxRows {
			return errRelayDirectRouteDenied
		}
	case err != nil:
		return err
	case issued == proof.IssuedAtMS && prior == string(encoded):
		return nil
	case issued >= proof.IssuedAtMS:
		return errRelayDirectRouteDenied
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_file_preview_capabilities
		(relay_id,generation_id,consent_digest,device_id,issued_at_ms,proof) VALUES (?,?,?,?,?,?)
		ON CONFLICT(relay_id,generation_id,consent_digest,device_id) DO UPDATE SET issued_at_ms=excluded.issued_at_ms,proof=excluded.proof`,
		append(key, proof.IssuedAtMS, string(encoded))...)
	return err
}

func verifyRelayFilePreviewProof(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, proof relayFilePreviewCapabilityProof,
	device relayDirectRoutePairParticipant, digest string, revision, expiresAtMS int64, now time.Time,
) error {
	if proof.ConsentDigest != digest || proof.RouteRevision != revision || proof.ExpiresAtMS > expiresAtMS ||
		proof.ProfileID != device.Device.ProfileID || proof.DeviceID != device.Device.DeviceID || proof.RosterHead != device.RosterHead {
		return errRelayDirectRouteDenied
	}
	roster, err := loadRelayRoster(ctx, tx, scope, proof.ProfileID)
	base := proof.relayReadReceiptCapabilityProof
	if err != nil || verifyRelayFileGallerySignalIdentity(ctx, tx, scope, base, roster, now) != nil {
		return errRelayDirectRouteDenied
	}
	return verifyRelayDeviceCapability(base, relayFilePreviewCapabilityName, scope, roster, now.UnixMilli(),
		digest, strconv.FormatInt(revision, 10), strconv.FormatBool(*proof.Supported))
}

func (mailbox relayDeviceMailbox) filePreviewCapabilityHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	if !mailbox.filePreviewCapabilityHTTPEnabled() {
		return errRelayDirectRouteDenied
	}
	publish := request.op == "publishFilePreviewCapability"
	var supplied relayFilePreviewCapabilityProof
	if publish {
		var err error
		supplied, err = parseRelayFilePreviewProof(request.preKeyProof)
		if err != nil {
			return err
		}
		request.digest = supplied.ConsentDigest
	}
	return mailbox.directConsentRefreshReadHTTP(ctx, controller, binding, credential, reply,
		func(ctx context.Context, tx *sql.Tx, publisher relayDirectConsentPublisher, now time.Time, actor relayDirectRoutePairParticipant) (any, time.Time, error) {
			scope := publisher.gate.authority.scope
			terms, err := mailbox.resolveDirectConsentTerms(ctx, tx, request, actor)
			if err != nil || requireRelayFileGalleryCapabilitySchema(ctx, tx) != nil || requireRelayFilePreviewCapabilitySchema(ctx, tx) != nil {
				return nil, time.Time{}, errRelayDirectRouteDenied
			}
			if err := observeRelayFileGalleryClock(ctx, tx, scope, now.UnixMilli()); err != nil {
				return nil, time.Time{}, err
			}
			status, err := mailbox.readDirectConsentStatus(ctx, tx, now, terms, request.digest, actor)
			if err != nil || !status.Active {
				// A denied request still seals this authenticated clock observation.
				return nil, time.Time{}, err
			}
			if publish {
				// The receiving device signs the incoming direction, which the
				// sender independently observes as its outgoing revision.
				if err := verifyRelayFilePreviewProof(ctx, tx, scope, supplied, actor, request.digest, status.ReceiveRevision, status.ExpiresAtMS, now); err != nil {
					return nil, time.Time{}, err
				}
				err := storeRelayFilePreviewProof(ctx, tx, scope, supplied, now.UnixMilli(), mailbox.gate.authority.maxRows)
				return map[string]bool{"ok": true}, time.UnixMilli(supplied.ExpiresAtMS), err
			}
			peer := terms.route.First
			if peer == actor {
				peer = terms.route.Second
			}
			var raw string
			err = tx.QueryRowContext(ctx, `SELECT proof FROM main.relay_file_preview_capabilities
				WHERE relay_id=? AND generation_id=? AND consent_digest=? AND device_id=?`,
				scope.RelayID, scope.GenerationID, request.digest, peer.Device.DeviceID).Scan(&raw)
			result := struct {
				Proof *relayFilePreviewCapabilityProof `json:"proof"`
			}{}
			deadline := time.UnixMilli(status.ExpiresAtMS)
			if errors.Is(err, sql.ErrNoRows) {
				return result, deadline, nil
			}
			if err != nil {
				return nil, time.Time{}, err
			}
			proof, err := parseRelayFilePreviewProof(json.RawMessage(raw))
			if err != nil {
				return nil, time.Time{}, err
			}
			if *proof.Supported && verifyRelayFilePreviewProof(ctx, tx, scope, proof, peer, request.digest, status.SendRevision, status.ExpiresAtMS, now) == nil {
				result.Proof = &proof
				deadline = time.UnixMilli(proof.ExpiresAtMS)
			}
			return result, deadline, nil
		})
}
