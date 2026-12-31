//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

func windowsRelayDenyTransitionPending(request windowsRelayDenyTransitionRequest) map[string]any {
	var change any
	if request.Change != nil {
		change = map[string]any{"profileId": request.Change.ProfileID,
			"expectedRevision": request.Change.ExpectedRevision, "banned": request.Change.Banned,
			"changedAtMs": request.Change.ChangedAtMS}
	}
	return map[string]any{"generation": request.Generation, "head": windowsRelayDenyPolicyHeadMap(request.Successor),
		"policyDigest": request.PolicyDigest, "change": change}
}

func windowsRelayDenyTransitionSamePending(value any, request windowsRelayDenyTransitionRequest) bool {
	actual, err := json.Marshal(value)
	want, wantErr := json.Marshal(windowsRelayDenyTransitionPending(request))
	return err == nil && wantErr == nil && string(actual) == string(want)
}

func windowsRelayDenyTransitionOperation(request windowsRelayDenyTransitionRequest) (string, error) {
	change, err := request.Change.fields()
	if err != nil {
		return "", err
	}
	fields := []string{request.Project, request.RelayID, request.Generation, request.Action,
		request.PolicyDigest}
	fields = append(fields, request.Predecessor.fields()...)
	fields = append(fields, request.Successor.fields()...)
	fields = append(fields, change...)
	frame, err := windowsRelayHostFrame("pawtalk/windows/native-relay-deny-policy-operation/v1", fields)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(frame)
	return hex.EncodeToString(digest[:16]), nil
}

// The signed v3 request is still only a proposal. Under the pinned child,
// session fence, Host operation lock and native F lock, the Host checks both
// protected states before advancing either. A failed intermediate write leaves
// an exact, retryable pending state and never grants delivery.
func (session *windowsRelayCommunityAuthoritySession) nativeDenyPolicyTransition(ctx context.Context,
	wire []byte, live func() bool, root string, owner *windows.SID) ([]byte, error) {
	if session == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() ||
		owner == nil || !owner.IsValid() {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	session.denyTransitionStage.Store(1)
	if session.schemaInFlight {
		return []byte(`{"operation":"capacity-busy"}`), nil
	}
	session.policySnapshot.Store(nil)
	if !session.issued || session.secret == [32]byte{} || !live() {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	request, fields, err := verifyWindowsRelayDenyTransitionRequest(wire, session.binding, session.secret, time.Now())
	if err != nil {
		return nil, err
	}
	stage := uint32(100)
	if request.Action == "finalize" {
		stage = 200
	}
	session.denyTransitionStage.Store(stage + 1)
	operation, err := windowsRelayDenyTransitionOperation(request)
	if err != nil {
		return nil, err
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, root)
	if err != nil {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.denyTransitionStage.Store(stage + 2)
	defer lease.close()
	if !windowsRelayCapacityAllowsFTransitionLocked(lease, request.Project, owner) {
		if denial := windowsRelayCapacityRestartFTransitionDenialLocked(lease, request, session.runtimeID, owner); denial != 0 {
			session.denyTransitionStage.Store(stage + 20 + denial)
			return nil, errWindowsRelayCapacityDenyPolicy
		}
	}
	dir, err := openWindowsRelayFloorDirectoryExistingProtected(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(root)
	if err != nil {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	floor, err := relayfloor.Decode(snapshot.raw)
	if err != nil || floor.MinimumProtocol < 3 || floor.MinimumProtocol > 6 ||
		floor.Project != request.Project ||
		floor.Authority.RelayID != request.RelayID || floor.Authority.Generation != request.Generation ||
		floor.Authority.GenesisAvailable != nil || floor.Authority.Quarantined != nil || floor.Authority.Reset != nil {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.denyTransitionStage.Store(stage + 3)
	predecessor, successor := request.Predecessor.floor(), request.Successor.floor()
	if floor.Authority.Committed != predecessor &&
		!(request.Action == "finalize" && floor.Authority.Committed == successor && floor.Authority.Pending == nil) {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	if floor.Authority.Pending != nil && *floor.Authority.Pending != successor {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	if request.Action == "prepare" && floor.Authority.Pending != nil &&
		floor.Authority.Committed != predecessor {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.denyTransitionStage.Store(stage*10 + 31)
	document, err := readWindowsRelayDenyPolicyDocument(lease, request.Project, request.RelayID, request.Generation)
	if err != nil {
		return nil, err
	}
	defer clear(document.key[:])
	session.denyTransitionStage.Store(stage + 4)
	policyHead, valid := windowsRelayDenyPolicyHead(document.state["head"])
	if !valid || policyHead != request.Predecessor {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	rows, digest, err := document.projectedRows(request.Change)
	if err != nil || digest != request.PolicyDigest {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.denyTransitionStage.Store(stage + 5)
	pending := document.state["pending"]
	if pending != nil && !windowsRelayDenyTransitionSamePending(pending, request) {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	if request.Action == "prepare" {
		if pending == nil {
			if floor.Authority.Pending != nil || snapshot.state != windowsRelayFloorClean {
				return nil, errWindowsRelayCapacityDenyPolicy
			}
			document.state["pending"] = windowsRelayDenyTransitionPending(request)
			if !live() || ctx.Err() != nil || time.Now().UnixMilli() >= request.ExpiresAtMS ||
				document.save(lease, owner) != nil {
				return nil, errWindowsRelayCapacityDenyPolicy
			}
		}
	} else if pending == nil || floor.Authority.Pending == nil && floor.Authority.Committed != successor {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.denyTransitionStage.Store(stage + 6)
	kind := relayfloor.Prepare
	if request.Action == "finalize" {
		kind = relayfloor.Finalize
	}
	command := relayfloor.Command{Kind: kind, Project: request.Project, RelayID: request.RelayID,
		Generation: request.Generation, Head: predecessor, Successor: successor}
	if !live() || ctx.Err() != nil || time.Now().UnixMilli() >= request.ExpiresAtMS {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	err = dir.applyHostLifecycleHeld(lease, root, operation, command, sha256.Sum256(snapshot.raw),
		func() (func(), error) {
			if !live() || ctx.Err() != nil || time.Now().UnixMilli() >= request.ExpiresAtMS {
				return nil, errWindowsRelayCapacityDenyPolicy
			}
			return func() {}, nil
		})
	if err != nil {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.denyTransitionStage.Store(stage + 7)
	if request.Action == "finalize" {
		document.state["head"] = windowsRelayDenyPolicyHeadMap(request.Successor)
		document.state["rows"] = rows
		document.state["pending"] = nil
		if !live() || ctx.Err() != nil || document.save(lease, owner) != nil {
			return nil, errWindowsRelayCapacityDenyPolicy
		}
	}
	session.denyTransitionStage.Store(stage + 8)
	if !live() || ctx.Err() != nil || time.Now().UnixMilli() >= request.ExpiresAtMS {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	status := "prepared"
	if request.Action == "finalize" {
		status = "finalized"
	}
	mac, err := windowsRelayHostFrameMAC(session.secret, windowsRelayDenyTransitionResponseDomain,
		append(fields, status))
	if err != nil {
		return nil, errors.Join(errWindowsRelayCapacityDenyPolicy, err)
	}
	return json.Marshal(struct {
		Version int    `json:"version"`
		Status  string `json:"status"`
		MAC     string `json:"mac"`
	}{1, status, hex.EncodeToString(mac)})
}
