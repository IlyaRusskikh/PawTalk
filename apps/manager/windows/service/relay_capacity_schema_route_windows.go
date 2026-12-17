//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"

	"golang.org/x/sys/windows"
)

// The native SCM lane may reach this route only after the explicit rebound,
// Host identity, and schema journal all exist. It never creates those objects.
func handleWindowsRelayNativeSchemaCall(ctx context.Context, session *windowsRelayCommunityAuthoritySession,
	request []byte, live func() bool, root string, owner *windows.SID, artifactSHA string) ([]byte, error) {
	if session == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() || owner == nil {
		return nil, errWindowsRelayCapacitySchemaWire
	}
	if bytes.Equal(request, []byte(`{"operation":"schema-challenge"}`)) {
		_, _, phase, ok := openWindowsRelayCapacitySchemaScope(root, owner, session.binding,
			session.runtimeID, artifactSHA)
		if !ok {
			return nil, errWindowsRelayCapacitySchemaWire
		}
		reply, err := session.issueWindowsRelaySchemaChallenge(ctx, request, live)
		if err != nil {
			return nil, err
		}
		var challenge windowsRelaySchemaChallenge
		if json.Unmarshal(reply, &challenge) != nil ||
			(phase == "VIRGIN" && challenge.State != "ABSENT") ||
			(phase == "SCHEMA_PREPARED" && challenge.State != "EMPTY") {
			session.mu.Lock()
			session.schemaNonce = ""
			session.mu.Unlock()
			return nil, errWindowsRelayCapacitySchemaWire
		}
		return reply, nil
	}
	claim, err := session.consumeWindowsRelaySchemaRequest(ctx, request, live)
	if err != nil {
		return nil, errWindowsRelayCapacitySchemaWire
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, root)
	if err != nil {
		return nil, errWindowsRelayCapacitySchemaWire
	}
	journal, rebound, phase, ok := openWindowsRelayCapacitySchemaScope(root, owner, claim.binding,
		claim.request.RuntimeInstanceID, artifactSHA)
	if !ok || rebound.Activation.OperationID != claim.request.OperationID ||
		(claim.request.Kind == "SCHEMA_PREPARE" && phase != "VIRGIN") ||
		(claim.request.Kind == "SCHEMA_CONFIRM" && phase != "SCHEMA_PREPARED") {
		_ = lease.close()
		return nil, errWindowsRelayCapacitySchemaWire
	}
	currentF := func(record windowsRelayCapacitySchemaRecord) bool {
		if ctx.Err() != nil || !live() {
			return false
		}
		dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
		if err != nil {
			return false
		}
		defer dir.close()
		snapshot, err := dir.readHostVerifiedSnapshot(root)
		if err != nil {
			return false
		}
		view, err := qualifyWindowsRelayNativeFloorSnapshot(snapshot)
		if err != nil || view.floor.Project != record.Project ||
			view.floor.Authority.RelayID != record.RelayID ||
			view.floor.Authority.Generation != record.Generation ||
			view.floor.Authority.Pending != nil || view.floor.Authority.GenesisAvailable != nil ||
			view.floor.Authority.Quarantined != nil || view.floor.Authority.Reset != nil {
			return false
		}
		head := view.floor.Authority.Committed
		return strconv.FormatUint(head.Revision, 10) == record.FRevision &&
			head.Operation == record.FOperation && head.Digest == record.FDigest
	}
	schemaState := func(record windowsRelayCapacitySchemaRecord) bool {
		observation, valid := windowsRelaySchemaObservationFromRaw(claim.observationRaw)
		if !valid || ctx.Err() != nil || !live() ||
			observation.revision != record.FRevision || observation.operation != record.FOperation ||
			observation.digest != record.FDigest {
			return false
		}
		if claim.request.Kind == "SCHEMA_PREPARE" {
			return observation.state == "ABSENT"
		}
		return observation.state == "EMPTY"
	}
	record, applyErr := applyWindowsRelaySchemaClaim(journal, lease, claim, currentF, schemaState)
	closeErr := lease.close()
	if applyErr != nil || closeErr != nil || ctx.Err() != nil || !live() {
		return nil, errWindowsRelayCapacitySchemaWire
	}
	return session.signWindowsRelaySchemaResult(ctx, claim, record, live)
}
