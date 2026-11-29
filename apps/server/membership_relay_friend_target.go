package main

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayFriendTargetRequest struct {
	RecipientID, RecipientDeviceID, RequestID, FriendCode string
	KnownRevision                                         int64
	KnownHead                                             string
}

type relayFriendTargetReply struct {
	PeerDeviceID      string             `json:"peerDeviceId"`
	IssuedNotBeforeMS int64              `json:"issuedNotBeforeMs"`
	ExpiresAtMS       int64              `json:"expiresAtMs"`
	Roster            relayRosterProof   `json:"roster"`
	Chain             []relayRosterProof `json:"chain"`
}

func (mailbox relayDeviceMailbox) friendTargetHTTPEnabled() bool {
	return mailbox.gate != nil && mailbox.friendRequests != nil && mailbox.friendRequests.issuance != nil &&
		mailbox.friendRequests.maxTTL > 0 && mailbox.signalPreKeys != nil
}

func (mailbox relayDeviceMailbox) friendTarget(ctx context.Context, binding [32]byte, credential string,
	input relayFriendTargetRequest, send func(context.Context, relayFriendTargetReply) error) error {
	if !mailbox.friendTargetHTTPEnabled() || binding == [32]byte{} || send == nil ||
		!validHexID(input.RecipientID, 64) || !validHexID(input.RequestID, 64) || len(input.FriendCode) != 43 ||
		(input.RecipientDeviceID != "" && !validHexID(input.RecipientDeviceID, 64)) ||
		input.KnownRevision < 0 || input.KnownRevision > maxRosterNumber ||
		(input.KnownRevision == 0 && input.KnownHead != "") ||
		(input.KnownRevision > 0 && !validHexID(input.KnownHead, 64)) {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	scope := gate.authority.scope
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	started := gate.clock()
	var reply relayFriendTargetReply
	var handoffUntil time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil {
			return err
		}
		if input.RecipientID == session.Claim.ProfileID {
			return errRelaySessionDenied
		}
		roster, err := loadRelayRoster(ctx, tx, scope, input.RecipientID)
		if err != nil {
			return err
		}
		if roster.quarantined || roster.proof.Record.ExpiresMS <= started.UnixMilli() {
			return errRelayRosterDenied
		}
		window, err := relaypolicy.ReadFriendTarget(ctx, tx, scope, started, relaypolicy.SignalPreKeyClaim{
			RequesterID: session.Claim.ProfileID, RequesterDeviceID: session.Claim.DeviceID, RequesterGrantID: session.GrantID,
			RecipientID: input.RecipientID, RecipientDeviceID: input.RecipientDeviceID,
			RecipientRosterHead: roster.head, RequestID: input.RequestID, FriendCode: input.FriendCode,
		})
		if err != nil {
			return err
		}
		device := window.RecipientDeviceID
		if device == "" {
			device = input.RecipientDeviceID
			if device == "" {
				// Verification of a signed roster requires its writer to
				// be among the currently authorized device entries.
				device = roster.proof.Approval.WriterDevice
			}
		}
		if !slices.ContainsFunc(roster.proof.Record.Devices, func(entry relayRosterDevice) bool {
			return entry.DeviceID == device
		}) {
			return errRelayRosterDenied
		}
		chain, err := friendTargetRosterChain(ctx, tx, scope, roster, input.KnownRevision, input.KnownHead)
		if err != nil {
			return err
		}
		expiresMS := min(window.ExpiresAtMS, roster.proof.Record.ExpiresMS, mailbox.friendRequests.requestDeadline(started).UnixMilli())
		reply = relayFriendTargetReply{PeerDeviceID: device, IssuedNotBeforeMS: window.IssuedNotBeforeMS,
			ExpiresAtMS: expiresMS, Roster: roster.proof, Chain: chain}
		handoffUntil = time.UnixMilli(min(session.ExpiresMS, expiresMS))
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	now := gate.clock()
	if now.Before(started) || !now.Before(handoffUntil) {
		return errRelaySessionDenied
	}
	handoff, cancel := context.WithTimeout(held, handoffUntil.Sub(now))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, reply); err != nil {
		return err
	}
	return handoff.Err()
}

func friendTargetRosterChain(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	roster storedRelayRoster, revision int64, head string) ([]relayRosterProof, error) {
	switch {
	case revision == 0, revision == roster.proof.Record.Revision && head == roster.head:
		return []relayRosterProof{}, nil
	case revision < roster.proof.Record.Revision:
		return loadFriendRosterChain(ctx, tx, scope, roster, revision, head)
	default:
		return nil, errRelayRosterDenied
	}
}
