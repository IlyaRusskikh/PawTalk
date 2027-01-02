package main

import (
	"context"
	"database/sql"
	"net/http"
	"time"
)

type relayOwnDeviceSyncAuthorityReply struct {
	RosterHead      string                   `json:"rosterHead"`
	RouteRevision   int64                    `json:"routeRevision"`
	ExpiresAtMS     int64                    `json:"expiresAtMs"`
	PeerSignalProof relaySignalIdentityProof `json:"peerSignalProof"`
}

// Only the separately authorized content purpose exposes the exact pair
// commitment. Legacy own-device lookup keeps its original wire shape.
type relayOwnDeviceContentAuthorityReply struct {
	relayOwnDeviceSyncAuthorityReply
	ApprovalDigest      string   `json:"approvalDigest"`
	ApprovalOperation   string   `json:"approvalOperation"`
	ApprovalRevision    int64    `json:"approvalRevision"`
	PermissionRevisions [2]int64 `json:"permissionRevisions"`
}

// The qualified lane already needs a live, independently granted device
// session. These calls cannot create permissions or issue a session.
func (mailbox relayDeviceMailbox) handleOwnDeviceSyncAuthorityHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error) error {
	gate := mailbox.gate
	content := request.op == "lookupOwnDeviceContent" || request.op == "publishOwnDeviceContentIdentity"
	if gate == nil || gate.runtime == nil || !gate.runtime.ownDeviceSync || !request.scopes.ownDevice() ||
		content != request.scopes.ownDeviceContent() || content && !gate.runtime.ownDeviceContent {
		return errRelaySessionDenied
	}
	if request.op == "publishOwnDeviceSyncIdentity" || request.op == "publishOwnDeviceContentIdentity" {
		if err := mailbox.publishSignalIdentityForScope(ctx, binding, credential, request.scopes,
			request.rosterHead, request.signalPublicKey, request.signature); err != nil {
			return err
		}
		return reply(map[string]bool{"ok": true})
	}
	if !validHexID(request.senderDeviceID, 64) || !validHexID(request.recipientDeviceID, 64) ||
		request.senderDeviceID == request.recipientDeviceID {
		return errRelaySessionDenied
	}

	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var result relayOwnDeviceSyncAuthorityReply
	var contentResult relayOwnDeviceContentAuthorityReply
	var deadline int64
	authorizedSession := false
	if request.terminalOwnDeviceLookup {
		defer func() {
			if authorizedSession {
				gate.runtime.discardCredential(credential)
			}
		}()
	}
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, request.scopes)
		if err != nil {
			return err
		}
		// Only the matching live own-device credential and TLS exporter can
		// retire this entry when the request declares the connection terminal.
		authorizedSession = true
		local, peer := request.senderDeviceID, request.recipientDeviceID
		if request.scopes == relayOwnDeviceReceive || request.scopes == relayOwnDeviceContentReceive {
			local, peer = peer, local
		}
		if session.Claim.DeviceID != local {
			return errRelaySessionDenied
		}
		scope := gate.authority.scope
		permission, err := readRelayOwnDevicePermissionForPurpose(ctx, tx, scope, session.Claim.ProfileID,
			request.senderDeviceID, request.recipientDeviceID, content)
		if err != nil || permission.RosterHead != session.Claim.RosterHead {
			return errRelaySessionDenied
		}
		localGrant := permission.GrantID
		if content && request.scopes == relayOwnDeviceContentReceive {
			reverse, reverseErr := readRelayOwnDevicePermissionForPurpose(ctx, tx, scope,
				permission.ProfileID, permission.RecipientDevice, permission.SenderDevice, true)
			if reverseErr != nil || reverse.Revoked || reverse.RosterHead != permission.RosterHead {
				return errRelaySessionDenied
			}
			localGrant = reverse.GrantID
		}
		if localGrant != session.GrantID {
			return errRelaySessionDenied
		}
		if _, err := gate.runtime.ownDeviceRoster(ctx, tx, scope, permission, gate.clock()); err != nil {
			return err
		}
		if content {
			key := relayPermanentOwnDevicePairKey{profile: permission.ProfileID,
				devices: [2]string{permission.SenderDevice, permission.RecipientDevice}}
			if key.devices[0] > key.devices[1] {
				key.devices[0], key.devices[1] = key.devices[1], key.devices[0]
			}
			pair, pairErr := readRelayOwnDeviceContentPair(ctx, tx, scope, key)
			if pairErr != nil || pair.revokeOperation != "" ||
				(pair.permissions[0] != permission && pair.permissions[1] != permission) ||
				!validHexID(pair.digest, 64) || !validHexID(pair.issueOperation, 64) {
				return errRelaySessionDenied
			}
			contentResult.ApprovalDigest = pair.digest
			contentResult.ApprovalOperation = pair.issueOperation
			contentResult.ApprovalRevision = pair.permissions[0].Revision
			contentResult.PermissionRevisions = [2]int64{pair.permissions[0].Revision, pair.permissions[1].Revision}
		}
		stored, err := loadRelayRoster(ctx, tx, scope, permission.ProfileID)
		if err != nil {
			return err
		}
		proof, err := readRelaySignalIdentity(ctx, tx, scope, permission.ProfileID, peer)
		if err != nil || verifyRelaySignalIdentity(proof, stored, gate.clock()) != nil {
			return errRelaySessionDenied
		}
		result = relayOwnDeviceSyncAuthorityReply{RosterHead: permission.RosterHead, RouteRevision: permission.Revision,
			ExpiresAtMS: permission.ExpiresMS, PeerSignalProof: proof}
		if content {
			contentResult.relayOwnDeviceSyncAuthorityReply = result
		}
		deadline = min(session.ExpiresMS, permission.ExpiresMS)
		return nil
	})
	if err != nil {
		return err
	}
	remaining := time.UnixMilli(deadline).Sub(gate.clock())
	if remaining <= 0 {
		return errRelaySessionDenied
	}
	handoff, cancel := context.WithTimeout(held, remaining)
	defer cancel()
	return relayMailboxHandoff(handoff, controller, func() error {
		if content {
			return reply(contentResult)
		}
		return reply(result)
	})
}
