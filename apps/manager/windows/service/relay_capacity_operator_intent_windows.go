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

// This protected record is evidence of an operator request, never authority
// to open Relay or automatically continue an interrupted activation.
var errWindowsRelayCapacityOperatorIntent = errors.New("Windows Relay capacity operator intent is unavailable")

const windowsRelayCapacityOperatorIntentFile = "relay-capacity-operator-intent.v1.json"

type windowsRelayCapacityOperatorIntent struct {
	SchemaVersion        string                          `json:"schemaVersion"`
	Phase                string                          `json:"phase"`
	ServerArtifactSHA256 string                          `json:"serverArtifactSHA256"`
	Activation           windowsRelayCapacityFirstIntent `json:"activation"`
	RecordDigest         string                          `json:"recordDigest"`
}

type windowsRelayCapacityOperatorPermit struct {
	control string
	owner   string
	record  windowsRelayCapacityOperatorIntent
	spent   atomic.Bool
}

func windowsRelayCapacityOperatorDigest(record windowsRelayCapacityOperatorIntent) string {
	record.RecordDigest = ""
	raw, _ := json.Marshal(record)
	hash := sha256.Sum256(append([]byte("pawtalk/relay-capacity/operator-intent/v1\x00"), raw...))
	return hex.EncodeToString(hash[:])
}

func windowsRelayCapacityCanonicalActivation(activation windowsRelayCapacityFirstIntent) (windowsRelayCapacityFirstIntent, bool) {
	activation.SchemaVersion = "1"
	activation.RecordDigest = ""
	if !windowsRelayFloorProject.MatchString(activation.Project) ||
		!windowsRelayLaunchHex(activation.RelayID, 64) || !windowsRelayLaunchHex(activation.Generation, 64) ||
		!windowsRelayLaunchHex(activation.RuntimeID, 64) || !validWindowsRelayCapacityDecimal(activation.FRevision) ||
		!windowsRelayLaunchHex(activation.FOperation, 64) || !windowsRelayLaunchHex(activation.FDigest, 64) ||
		!windowsRelayLaunchHex(activation.OperationID, 64) ||
		(activation.PreviousIntentDigest != "" && !windowsRelayLaunchHex(activation.PreviousIntentDigest, 64)) {
		return windowsRelayCapacityFirstIntent{}, false
	}
	activation.RecordDigest = windowsRelayCapacityFirstIntentDigest(activation)
	return activation, true
}

func readWindowsRelayCapacityOperatorIntent(control string, owner *windows.SID) (windowsRelayCapacityOperatorIntent, error) {
	if owner == nil || !owner.IsValid() {
		return windowsRelayCapacityOperatorIntent{}, errWindowsRelayCapacityOperatorIntent
	}
	raw, err := windowsRelayCapacityReadProtected(filepath.Join(control, windowsRelayCapacityOperatorIntentFile), owner, 2048)
	if err != nil {
		return windowsRelayCapacityOperatorIntent{}, errWindowsRelayCapacityOperatorIntent
	}
	var record windowsRelayCapacityOperatorIntent
	if json.Unmarshal(raw, &record) != nil || record.SchemaVersion != "1" || record.Phase != "OPERATOR_REQUESTED" ||
		!windowsRelayLaunchHex(record.ServerArtifactSHA256, 64) {
		return windowsRelayCapacityOperatorIntent{}, errWindowsRelayCapacityOperatorIntent
	}
	activation, valid := windowsRelayCapacityCanonicalActivation(record.Activation)
	if !valid || activation != record.Activation || activation.PreviousIntentDigest != "" ||
		record.RecordDigest != windowsRelayCapacityOperatorDigest(record) {
		return windowsRelayCapacityOperatorIntent{}, errWindowsRelayCapacityOperatorIntent
	}
	canonical, _ := json.Marshal(record)
	if !bytes.Equal(canonical, raw) {
		return windowsRelayCapacityOperatorIntent{}, errWindowsRelayCapacityOperatorIntent
	}
	return record, nil
}

func windowsRelayCapacityOperatorFreshArtifacts(control string) bool {
	paths := []string{
		windowsRelayCapacityFirstIntentFile,
		windowsRelayCapacityRuntimeReboundFile,
		windowsRelayHostCutoverFilename,
		windowsRelayFloorLineageFilename,
		windowsRelayFloorKeyDirectory,
		"relay-capacity.key",
		"relay-capacity-policy.journal",
		"relay-capacity-head.journal",
		"relay-capacity-authority-anchor.journal",
	}
	for _, name := range paths {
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

// Caller holds the installed Host operation lock and supplies current
// elevated-operator and exact pinned live-Server predicates. Existing intent
// is reusable only after a fresh explicit authorization of the same request.
func prepareWindowsRelayCapacityOperatorIntentForOwner(lease *windowsRelayHostOperationLease,
	owner *windows.SID, requested windowsRelayCapacityFirstIntent, serverArtifactSHA256 string,
	authorizedOperator func(windowsRelayCapacityFirstIntent) bool,
	verifiedLive func(windowsRelayCapacityFirstIntent, string) bool,
	progress ...func(uint32)) (*windowsRelayCapacityOperatorPermit, error) {
	mark := func(stage uint32) {
		if len(progress) == 1 && progress[0] != nil {
			progress[0](stage)
		}
	}
	if lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() ||
		authorizedOperator == nil || verifiedLive == nil {
		return nil, errWindowsRelayCapacityOperatorIntent
	}
	activation, valid := windowsRelayCapacityCanonicalActivation(requested)
	if !valid || activation.PreviousIntentDigest != "" || !windowsRelayLaunchHex(serverArtifactSHA256, 64) ||
		!authorizedOperator(activation) || !verifiedLive(activation, serverArtifactSHA256) {
		return nil, errWindowsRelayCapacityOperatorIntent
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !current.User.Sid.Equals(owner) {
		return nil, errWindowsRelayCapacityOperatorIntent
	}
	if _, local := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayCapacityIdentityRoot); !local {
		return nil, errWindowsRelayCapacityOperatorIntent
	}
	// This initial phase cannot resume across a native F cutover or any
	// capacity publication. A later phase requires a separate exact recovery
	// protocol; it must not be inferred from a retained operator request.
	if !windowsRelayCapacityOperatorFreshArtifacts(lease.control) {
		return nil, errWindowsRelayCapacityOperatorIntent
	}
	mark(25)
	record := windowsRelayCapacityOperatorIntent{SchemaVersion: "1", Phase: "OPERATOR_REQUESTED",
		ServerArtifactSHA256: serverArtifactSHA256, Activation: activation}
	record.RecordDigest = windowsRelayCapacityOperatorDigest(record)
	path := filepath.Join(lease.control, windowsRelayCapacityOperatorIntentFile)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		raw, _ := json.Marshal(record)
		if err := windowsRelayCapacityCreateProtected(path, owner, raw); err != nil {
			return nil, errWindowsRelayCapacityOperatorIntent
		}
		mark(26)
		if windowsRelayCapacityFlushControl(lease) != nil {
			return nil, errWindowsRelayCapacityOperatorIntent
		}
		mark(27)
	} else if err != nil {
		return nil, errWindowsRelayCapacityOperatorIntent
	}
	stored, err := readWindowsRelayCapacityOperatorIntent(lease.control, owner)
	if err != nil || stored != record {
		return nil, errWindowsRelayCapacityOperatorIntent
	}
	mark(28)
	if !authorizedOperator(activation) || !verifiedLive(activation, serverArtifactSHA256) {
		return nil, errWindowsRelayCapacityOperatorIntent
	}
	mark(29)
	// An earlier attempt may have left a readable file after its directory
	// flush failed. A retry must prove durability before issuing a permit.
	if err := windowsRelayCapacityFlushControl(lease); err != nil {
		return nil, errWindowsRelayCapacityOperatorIntent
	}
	mark(30)
	return &windowsRelayCapacityOperatorPermit{control: lease.control, owner: owner.String(), record: record}, nil
}
