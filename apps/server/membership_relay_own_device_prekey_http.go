package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func (mailbox relayDeviceMailbox) ownDeviceSyncPreKeyEnabled() bool {
	gate, policy := mailbox.gate, mailbox.signalPreKeys
	return gate != nil && gate.runtime != nil && gate.runtime.ownDeviceSync &&
		policy != nil && policy.maxTotal > 0 && policy.maxPerDevice > 0
}

func (mailbox relayDeviceMailbox) handleOwnDeviceSyncPreKeyHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error) error {
	if !mailbox.ownDeviceSyncPreKeyEnabled() {
		return errRelaySessionDenied
	}
	content := request.op == "publishOwnDeviceContentPreKey" || request.op == "claimOwnDeviceContentPreKey"
	if content && !mailbox.gate.runtime.ownDeviceContent {
		return errRelaySessionDenied
	}
	mailbox.ownDeviceContent = content
	if request.op == "publishOwnDeviceSyncPreKey" || request.op == "publishOwnDeviceContentPreKey" {
		proof, err := readRelaySignalPreKeyProof(request.preKeyProof)
		if err != nil {
			return err
		}
		required := relayOwnDeviceReceive
		if content {
			required = relayOwnDeviceContentReceive
		}
		return mailbox.publishSignalPreKeyForScope(ctx, binding, credential, required, proof, func(handoff context.Context) error {
			return relayMailboxHandoff(handoff, controller, func() error { return reply(map[string]bool{"ok": true}) })
		})
	}
	return mailbox.claimOwnDeviceSyncPreKey(ctx, request, binding, credential, func(handoff context.Context, proof *relaySignalPreKeyProof) error {
		return relayMailboxHandoff(handoff, controller, func() error {
			return reply(struct {
				Proof *relaySignalPreKeyProof `json:"proof"`
			}{Proof: proof})
		})
	})
}

func ownDeviceSignalPreKeyClaimDigest(permission relayOwnDevicePermission) string {
	domain := "pawtalk/own-device/ordinary-prekey/v1"
	if permission.Content {
		domain = "pawtalk/own-device/content-prekey/v1"
	}
	frame := fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%d", domain,
		permission.ProfileID, permission.SenderDevice, permission.RecipientDevice, permission.RosterHead, permission.Revision)
	digest := sha256.Sum256([]byte(frame))
	return hex.EncodeToString(digest[:])
}

func (mailbox relayDeviceMailbox) claimOwnDeviceSyncPreKey(ctx context.Context, request relayMailboxHTTPRequest, binding [32]byte,
	credential string, send func(context.Context, *relaySignalPreKeyProof) error) error {
	if !validHexID(request.senderDeviceID, 64) || !validHexID(request.recipientDeviceID, 64) ||
		request.senderDeviceID == request.recipientDeviceID || !validHexID(request.attemptID, 64) ||
		request.routeRevision <= 0 || request.routeRevision > relayHostSafeInteger {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	scope := gate.authority.scope
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return err
	}

	var proof *relaySignalPreKeyProof
	var deadline time.Time
	started := gate.clock()
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		required := relayOwnDeviceSend
		if mailbox.ownDeviceContent {
			required = relayOwnDeviceContentSend
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, required)
		if err != nil || session.Claim.DeviceID != request.senderDeviceID {
			return errRelaySessionDenied
		}
		now := gate.clock()
		permission, err := readRelayOwnDevicePermissionForPurpose(ctx, tx, scope, session.Claim.ProfileID,
			request.senderDeviceID, request.recipientDeviceID, mailbox.ownDeviceContent)
		if err != nil || permission.Revision != request.routeRevision || permission.RosterHead != session.Claim.RosterHead ||
			permission.GrantID != session.GrantID {
			return errRelaySessionDenied
		}
		if _, err := gate.runtime.ownDeviceRoster(ctx, tx, scope, permission, now); err != nil {
			return err
		}
		roster, err := loadRelayRoster(ctx, tx, scope, permission.ProfileID)
		if err != nil {
			return err
		}
		claim, err := relaypolicy.ClaimOwnDeviceSignalPreKeyChecked(ctx, tx, scope, now, relaypolicy.ConsentSignalPreKeyClaim{
			ConsentDigest: ownDeviceSignalPreKeyClaimDigest(permission), AttemptID: request.attemptID,
			RequesterID: permission.ProfileID, RequesterDeviceID: permission.SenderDevice,
			RequesterGrantID: permission.GrantID, RequesterRosterHead: permission.RosterHead,
			RecipientID: permission.ProfileID, RecipientDeviceID: permission.RecipientDevice,
			RecipientGrantID: permission.GrantID, RecipientRosterHead: permission.RosterHead, ConsentExpiresAtMS: permission.ExpiresMS,
		}, gate.checkNewGrantWork(ctx, tx, started))
		if err != nil {
			return err
		}
		if claim.Publication.Proof != "" {
			identity, err := readRelaySignalIdentity(ctx, tx, scope, permission.ProfileID, permission.RecipientDevice)
			if err != nil || verifyRelaySignalIdentity(identity, roster, now) != nil {
				return errRelaySessionDenied
			}
			published, err := readClaimedRelaySignalPreKey(scope, roster, claim.Publication, now)
			if err != nil || published.SignalPublicKey != identity.SignalPublicKey {
				return errRelaySessionDenied
			}
			proof = &published
		}
		deadline = time.UnixMilli(min(session.ExpiresMS, claim.ExpiresAtMS))
		if latest := gate.clock(); latest.Before(now) || !latest.Before(deadline) {
			return errRelaySessionDenied
		}
		if !claim.Inserted {
			return errRelaySignalPreKeyClaimUnchanged
		}
		return chargeRelayNewContact(ctx, session.Claim.ProfileID, session.Claim.DeviceID)
	})
	if err != nil && (!errors.Is(err, errRelaySignalPreKeyClaimUnchanged) || gate.runtime.authorityUncertain) {
		return err
	}
	handoff, cancel := context.WithTimeout(held, deadline.Sub(gate.clock()))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, proof); err != nil {
		return err
	}
	return handoff.Err()
}
