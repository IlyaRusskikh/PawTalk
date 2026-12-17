//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"

	"golang.org/x/sys/windows"
)

// Rebinding is an explicit continuation after native F cutover and a
// controlled Community-only SCM restart. A retained request cannot silently
// adopt a later process; a new runtime must be qualified by the operator path.
var errWindowsRelayCapacityRuntimeRebound = errors.New("Windows Relay capacity runtime rebound is unavailable")

const windowsRelayCapacityRuntimeReboundFile = "relay-capacity-runtime-rebound.v1.json"

type windowsRelayCapacityRuntimeRebound struct {
	SchemaVersion        string                          `json:"schemaVersion"`
	Phase                string                          `json:"phase"`
	PreviousIntentDigest string                          `json:"previousIntentDigest"`
	ServerArtifactSHA256 string                          `json:"serverArtifactSHA256"`
	Activation           windowsRelayCapacityFirstIntent `json:"activation"`
	RecordDigest         string                          `json:"recordDigest"`
}

type windowsRelayCapacityReboundPermit struct {
	control string
	owner   string
	record  windowsRelayCapacityRuntimeRebound
	spent   atomic.Bool
}

func windowsRelayCapacityRuntimeReboundDigest(record windowsRelayCapacityRuntimeRebound) string {
	record.RecordDigest = ""
	raw, _ := json.Marshal(record)
	hash := sha256.Sum256(append([]byte("pawtalk/relay-capacity/runtime-rebound/v1\x00"), raw...))
	return hex.EncodeToString(hash[:])
}

func windowsRelayCapacitySameActivationExceptRuntime(previous, next windowsRelayCapacityFirstIntent) bool {
	previous.RuntimeID, next.RuntimeID = "", ""
	previous.PreviousIntentDigest, next.PreviousIntentDigest = "", ""
	previous.RecordDigest, next.RecordDigest = "", ""
	return previous == next
}

func readWindowsRelayCapacityRuntimeRebound(control string, owner *windows.SID) (windowsRelayCapacityRuntimeRebound, error) {
	prior, err := readWindowsRelayCapacityOperatorIntent(control, owner)
	if err != nil {
		return windowsRelayCapacityRuntimeRebound{}, errWindowsRelayCapacityRuntimeRebound
	}
	raw, err := windowsRelayCapacityReadProtected(filepath.Join(control, windowsRelayCapacityRuntimeReboundFile), owner, 2048)
	if err != nil {
		return windowsRelayCapacityRuntimeRebound{}, errWindowsRelayCapacityRuntimeRebound
	}
	var record windowsRelayCapacityRuntimeRebound
	if json.Unmarshal(raw, &record) != nil || record.SchemaVersion != "1" || record.Phase != "RUNTIME_REBOUND" ||
		record.PreviousIntentDigest != prior.RecordDigest ||
		record.ServerArtifactSHA256 != prior.ServerArtifactSHA256 ||
		record.RecordDigest != windowsRelayCapacityRuntimeReboundDigest(record) {
		return windowsRelayCapacityRuntimeRebound{}, errWindowsRelayCapacityRuntimeRebound
	}
	effective, valid := windowsRelayCapacityCanonicalActivation(record.Activation)
	if !valid || effective != record.Activation || effective.RuntimeID == prior.Activation.RuntimeID ||
		effective.PreviousIntentDigest != prior.RecordDigest ||
		!windowsRelayCapacitySameActivationExceptRuntime(prior.Activation, effective) {
		return windowsRelayCapacityRuntimeRebound{}, errWindowsRelayCapacityRuntimeRebound
	}
	first, err := windowsRelayCapacityReadFirstIntent(control, effective.Project, owner)
	if err != nil || first != effective {
		return windowsRelayCapacityRuntimeRebound{}, errWindowsRelayCapacityRuntimeRebound
	}
	canonical, _ := json.Marshal(record)
	if !bytes.Equal(raw, canonical) {
		return windowsRelayCapacityRuntimeRebound{}, errWindowsRelayCapacityRuntimeRebound
	}
	return record, nil
}

// This is only a negative first-rebound fence. The callbacks must still
// authenticate native F and the exact pinned Server; artifact presence does
// not grant authority.
func windowsRelayCapacityNativeCutoverEvidence(control string) bool {
	for _, name := range []string{windowsRelayHostCutoverFilename, windowsRelayFloorLineageFilename,
		windowsRelayFloorKeyDirectory} {
		if _, err := os.Lstat(filepath.Join(control, name)); err != nil {
			return false
		}
	}
	return true
}

func windowsRelayCapacityRuntimeReboundNativeArtifacts(control string) bool {
	if !windowsRelayCapacityNativeCutoverEvidence(control) {
		return false
	}
	for _, name := range []string{"relay-capacity.key", "relay-capacity-policy.journal", "relay-capacity-head.journal",
		"relay-capacity-authority-anchor.journal"} {
		if _, err := os.Lstat(filepath.Join(control, name)); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	for _, name := range []string{windowsRelayCapacityIdentityRoot, windowsRelayCapacitySchemaRoot,
		"pawtalk-relay-capacity-witness", "pawtalk-relay-capacity-command"} {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(control), name)); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

// Caller holds operation.lock, has an explicit current operator continuation,
// and supplies fresh predicates for the pinned native Server, its artifact,
// current F and an ABSENT S/C snapshot. No callback may infer authority from
// the retained pre-cutover request alone or perform Server IPC under the lock.
func prepareWindowsRelayCapacityRuntimeReboundForOwner(lease *windowsRelayHostOperationLease,
	owner *windows.SID, requested windowsRelayCapacityFirstIntent, serverArtifactSHA256 string,
	authorizedContinuation, verifiedNativeFAndAbsent func(windowsRelayCapacityRuntimeRebound) bool) (*windowsRelayCapacityReboundPermit, error) {
	if lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() ||
		authorizedContinuation == nil || verifiedNativeFAndAbsent == nil {
		return nil, errWindowsRelayCapacityRuntimeRebound
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if _, local := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayCapacityIdentityRoot); !local {
		return nil, errWindowsRelayCapacityRuntimeRebound
	}
	if err != nil || !current.User.Sid.Equals(owner) ||
		!windowsRelayCapacityRuntimeReboundNativeArtifacts(lease.control) {
		return nil, errWindowsRelayCapacityRuntimeRebound
	}
	prior, err := readWindowsRelayCapacityOperatorIntent(lease.control, owner)
	requested.PreviousIntentDigest = prior.RecordDigest
	effective, valid := windowsRelayCapacityCanonicalActivation(requested)
	if err != nil || !valid || serverArtifactSHA256 != prior.ServerArtifactSHA256 ||
		effective.RuntimeID == prior.Activation.RuntimeID ||
		!windowsRelayCapacitySameActivationExceptRuntime(prior.Activation, effective) {
		return nil, errWindowsRelayCapacityRuntimeRebound
	}
	record := windowsRelayCapacityRuntimeRebound{SchemaVersion: "1", Phase: "RUNTIME_REBOUND",
		PreviousIntentDigest: prior.RecordDigest, ServerArtifactSHA256: serverArtifactSHA256,
		Activation: effective}
	record.RecordDigest = windowsRelayCapacityRuntimeReboundDigest(record)
	if !authorizedContinuation(record) || !verifiedNativeFAndAbsent(record) {
		return nil, errWindowsRelayCapacityRuntimeRebound
	}
	path := filepath.Join(lease.control, windowsRelayCapacityRuntimeReboundFile)
	firstPath := filepath.Join(lease.control, windowsRelayCapacityFirstIntentFile)
	for _, candidate := range []string{firstPath, path} {
		if _, err := os.Lstat(candidate); !errors.Is(err, os.ErrNotExist) {
			return nil, errWindowsRelayCapacityRuntimeRebound
		}
	}
	firstRaw, _ := json.Marshal(effective)
	if err := windowsRelayCapacityCreateProtected(firstPath, owner, firstRaw); err != nil ||
		windowsRelayCapacityFlushControl(lease) != nil {
		return nil, errWindowsRelayCapacityRuntimeRebound
	}
	raw, _ := json.Marshal(record)
	if err := windowsRelayCapacityCreateProtected(path, owner, raw); err != nil ||
		windowsRelayCapacityFlushControl(lease) != nil {
		return nil, errWindowsRelayCapacityRuntimeRebound
	}
	stored, err := readWindowsRelayCapacityRuntimeRebound(lease.control, owner)
	if err != nil || stored != record || !authorizedContinuation(record) || !verifiedNativeFAndAbsent(record) ||
		windowsRelayCapacityFlushControl(lease) != nil {
		return nil, errWindowsRelayCapacityRuntimeRebound
	}
	return &windowsRelayCapacityReboundPermit{control: lease.control, owner: owner.String(), record: record}, nil
}
