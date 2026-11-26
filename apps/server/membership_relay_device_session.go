package main

import (
	"context"
	"crypto/tls"
	"database/sql"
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

func (gate *relayAuthorityGate) beginDeviceSession(ctx context.Context, conn *tls.Conn,
	claim relaySessionClaim) (relayDeviceChallenge, error) {
	if gate == nil || !claim.valid() {
		return relayDeviceChallenge{}, errRelaySessionDenied
	}
	binding, err := relayConnectionBinding(conn)
	if err != nil {
		return relayDeviceChallenge{}, err
	}
	var challenge relaySessionChallenge
	err = gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := gate.runtime.checkAuthority(ctx, tx, claim, claim.Scopes, gate.clock()); err != nil {
			return err
		}
		var err error
		challenge, err = gate.runtime.begin(claim, binding)
		return err
	})
	if err != nil {
		if challenge.Nonce != "" {
			gate.runtime.mu.Lock()
			delete(gate.runtime.pending, challenge.Nonce)
			gate.runtime.mu.Unlock()
		}
		return relayDeviceChallenge{}, err
	}
	return challenge.deviceChallenge(), nil
}

// Responding with credentials is permitted only after the current host state
// and the exact device proof were checked in the same writer snapshot.
func (gate *relayAuthorityGate) finishDeviceSession(ctx context.Context, conn *tls.Conn, nonce, signature string) (string, error) {
	if gate == nil {
		return "", errRelaySessionDenied
	}
	binding, err := relayConnectionBinding(conn)
	if err != nil {
		return "", err
	}
	proof, err := decodeRelaySessionProof(nonce, signature)
	if err != nil {
		return "", err
	}
	var credential string
	err = gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		credential, err = gate.runtime.finishProof(ctx, tx, nonce, proof, binding)
		return err
	})
	if err != nil {
		if credential != "" {
			gate.runtime.discardCredential(credential)
		}
		return "", err
	}
	return credential, nil
}
