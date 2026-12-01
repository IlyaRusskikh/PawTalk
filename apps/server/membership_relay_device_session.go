package main

import (
	"context"
	"database/sql"

	"pawtalk/server/internal/relaypolicy"
)

// The wire payload deliberately has no TLS exporter. The device must derive
// that binding locally from the TLS connection that carried this challenge.
type relayDeviceChallenge struct {
	RelayID      string            `json:"relayId"`
	GenerationID string            `json:"generationId"`
	RuntimeID    string            `json:"runtimeId"`
	ProfileID    string            `json:"profileId"`
	DeviceID     string            `json:"deviceId"`
	RosterHead   string            `json:"rosterHead"`
	Scopes       relayRequestScope `json:"scopes"`
	Nonce        string            `json:"nonce"`
	IssuedMS     int64             `json:"issuedMs"`
	ExpiresMS    int64             `json:"expiresMs"`
}

func (challenge relaySessionChallenge) deviceChallenge() relayDeviceChallenge {
	return relayDeviceChallenge{
		RelayID: challenge.Scope.RelayID, GenerationID: challenge.Scope.GenerationID, RuntimeID: challenge.RuntimeID,
		ProfileID: challenge.Claim.ProfileID, DeviceID: challenge.Claim.DeviceID, RosterHead: challenge.Claim.RosterHead,
		Scopes: challenge.Claim.Scopes, Nonce: challenge.Nonce, IssuedMS: challenge.IssuedMS, ExpiresMS: challenge.ExpiresMS,
	}
}

func (gate *relayAuthorityGate) beginDeviceSession(ctx context.Context, binding [32]byte,
	claim relaySessionClaim) (relayDeviceChallenge, error) {
	if gate == nil || binding == [32]byte{} || !claim.valid() {
		return relayDeviceChallenge{}, errRelaySessionDenied
	}
	var challenge relaySessionChallenge
	err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		authority, err := gate.runtime.checkAuthority(ctx, tx, claim, claim.Scopes, relaySessionGrantSelection{}, gate.clock())
		if err != nil {
			return err
		}
		grant := ""
		if gate.runtime.authorizeSelected != nil && !claim.Scopes.ownDevice() {
			grant = authority.GrantID
		}
		challenge, err = gate.runtime.beginWithGrant(claim, binding, grant)
		return err
	})
	if err != nil {
		if challenge.Nonce != "" {
			gate.runtime.discardChallenge(challenge.Nonce)
		}
		return relayDeviceChallenge{}, err
	}
	return challenge.deviceChallenge(), nil
}

// Responding with credentials is permitted only after the current host state
// and the exact device proof were checked in the same writer snapshot.
func (gate *relayAuthorityGate) finishDeviceSession(ctx context.Context, binding [32]byte, nonce, signature string) (string, error) {
	credential, _, err := gate.finishDeviceSessionWithEntry(ctx, binding, nonce, signature)
	return credential, err
}

func (gate *relayAuthorityGate) finishDeviceSessionWithEntry(ctx context.Context, binding [32]byte, nonce, signature string,
) (string, relaySessionEntry, error) {
	if gate == nil || binding == [32]byte{} {
		return "", relaySessionEntry{}, errRelaySessionDenied
	}
	proof, err := decodeRelaySessionProof(nonce, signature)
	if err != nil {
		return "", relaySessionEntry{}, err
	}
	var credential string
	var entry relaySessionEntry
	err = gate.withCurrentCommitted(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		credential, entry, err = gate.runtime.finishProof(ctx, tx, nonce, proof, binding)
		return err
	}, func() {
		gate.recordGrantActivity(entry.Claim.ProfileID, entry.GrantID, relaypolicy.GrantActivity{ConnectedMS: entry.IssuedMS})
	})
	if err != nil {
		if credential != "" {
			gate.runtime.discardCredential(credential)
		}
		return "", relaySessionEntry{}, err
	}
	return credential, entry, nil
}
