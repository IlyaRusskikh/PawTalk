//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacityCommandWire = errors.New("Windows Relay capacity command exchange is unavailable")

const windowsRelayCapacityPollDomain = "pawtalk/relay-capacity/windows-poll-response/v1"

type windowsRelayCapacityPollRequest struct {
	Operation string `json:"operation"`
	Nonce     string `json:"nonce"`
}

type windowsRelayCapacityPollResponse struct {
	Operation         string          `json:"operation"`
	Nonce             string          `json:"nonce"`
	RuntimeInstanceID string          `json:"runtimeInstanceID"`
	Phase             string          `json:"phase"`
	CommandDigest     string          `json:"commandDigest"`
	Command           json.RawMessage `json:"command"`
	MAC               string          `json:"mac"`
}

func windowsRelayCapacityPollResponseFields(response windowsRelayCapacityPollResponse) []string {
	return []string{response.Operation, response.Nonce, response.RuntimeInstanceID,
		response.Phase, response.CommandDigest}
}

func windowsRelayCapacityPollCommand(records []map[string]any, runtime string,
	currentF func(map[string]any) bool, currentPolicy func(map[string]any) bool) (string, map[string]any, string, error) {
	if len(records) == 0 {
		return "IDLE", nil, windowsRelayCapacityZeroDigest, nil
	}
	last := records[len(records)-1]
	phase := windowsRelayCapacityRecordString(last, "phase")
	if phase == "RESTART_CLOSED" {
		// The retired P1 OPEN belongs to another process. Until the operator
		// publishes P2 DRAIN, the successor has no command to execute.
		old, ok := last["command"].(map[string]any)
		if !ok || windowsRelayCapacityRecordString(last, "restartRuntimeInstanceID") != runtime ||
			currentF == nil || !currentF(map[string]any{
			"relayID":           windowsRelayCapacityRecordString(old, "relayID"),
			"relayGeneration":   windowsRelayCapacityRecordString(old, "relayGeneration"),
			"hostAuthorityHead": windowsRelayCapacityRecordString(last, "restartFHead"),
		}) {
			return "", nil, "", errWindowsRelayCapacityCommandWire
		}
		return "IDLE", nil, windowsRelayCapacityZeroDigest, nil
	}
	command, ok := last["command"].(map[string]any)
	digest, digestErr := windowsRelayCapacityCommandDigest(command)
	if !ok || windowsRelayCapacityRecordString(command, "runtimeInstanceID") != runtime ||
		digestErr != nil || digest != windowsRelayCapacityRecordString(last, "commandDigest") || currentF == nil {
		return "", nil, "", errWindowsRelayCapacityCommandWire
	}
	freshF := currentF(command)
	if phase == "OPEN_CONFIRMED" && windowsRelayCapacityRecordString(command, "desiredState") == "OPEN" &&
		!freshF {
		// The exact former OPEN is no longer authorized by Host F. Send an
		// authenticated IDLE so Server drains Relay but keeps its capacity
		// worker alive to receive a separately verified successor command.
		return "IDLE", nil, windowsRelayCapacityZeroDigest, nil
	}
	if !freshF {
		return "", nil, "", errWindowsRelayCapacityCommandWire
	}
	switch phase {
	case "DRAIN_INTENT", "DRAINED", "POLICY_COMMITTED":
		if windowsRelayCapacityRecordString(command, "desiredState") != "DRAIN" {
			return "", nil, "", errWindowsRelayCapacityCommandWire
		}
	case "OPEN_INTENT", "OPEN_CONFIRMED":
		if windowsRelayCapacityRecordString(command, "desiredState") != "OPEN" ||
			currentPolicy == nil || !currentPolicy(command) {
			return "", nil, "", errWindowsRelayCapacityCommandWire
		}
	default:
		return "", nil, "", errWindowsRelayCapacityCommandWire
	}
	return phase, command, digest, nil
}

func windowsRelayCapacityCommandCurrentF(root, control, project string, command map[string]any) bool {
	dir, err := openWindowsRelayFloorDirectoryReadOnly(control, windowsRelayFloorControlSecurity)
	if err != nil {
		return false
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(root)
	if err != nil {
		return false
	}
	view, err := qualifyWindowsRelayNativeFloorSnapshot(snapshot)
	if err != nil || view.floor.Project != project || view.floor.Authority.Pending != nil || view.floor.Authority.GenesisAvailable != nil ||
		view.floor.Authority.Quarantined != nil || view.floor.Authority.Reset != nil {
		return false
	}
	return view.floor.Authority.RelayID == windowsRelayCapacityRecordString(command, "relayID") &&
		view.floor.Authority.Generation == windowsRelayCapacityRecordString(command, "relayGeneration") &&
		view.floor.Authority.Committed.Digest == windowsRelayCapacityRecordString(command, "hostAuthorityHead")
}

// A poll returns a command descriptor, never a capacity proof. The Server
// must independently qualify OPEN through the Host proof route before use.
func handleWindowsRelayNativeCommandPoll(ctx context.Context, session *windowsRelayCommunityAuthoritySession,
	raw []byte, live func() bool, root string, owner *windows.SID, artifactSHA string,
	active ...*windowsRelayPinnedCommunitySession) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || session == nil || live == nil || !live() ||
		owner == nil || !owner.IsValid() || len(raw) > windowsRelayFrameLimit || rejectDuplicateJSON(raw) != nil {
		return nil, errWindowsRelayCapacityCommandWire
	}
	var request windowsRelayCapacityPollRequest
	if json.Unmarshal(raw, &request) != nil || request.Operation != "capacity-poll" ||
		!windowsRelayCapacityRecordHex(request.Nonce, false) {
		return nil, errWindowsRelayCapacityCommandWire
	}
	canonical, _ := json.Marshal(request)
	if !bytes.Equal(raw, canonical) {
		return nil, errWindowsRelayCapacityCommandWire
	}
	session.mu.Lock()
	issued, native, runtime, binding, secret := session.issued, session.genesis == "", session.runtimeID, session.binding, session.secret
	session.mu.Unlock()
	if !issued || !native || secret == [32]byte{} {
		return nil, errWindowsRelayCapacityCommandWire
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, root)
	if err != nil {
		return nil, errWindowsRelayCapacityCommandWire
	}
	defer lease.close()
	_, _, phase, ok := readWindowsRelayCapacitySchemaScope(root, owner, binding, runtime, artifactSHA)
	staleConfirmedOnly := false
	if !ok || phase != "SCHEMA_CONFIRMED" {
		if len(active) != 1 || !windowsRelayCapacitySuccessorScopeLocked(lease, root, owner,
			binding, runtime, artifactSHA, active[0], session) {
			if len(active) != 1 {
				return nil, errWindowsRelayCapacityCommandWire
			}
			if windowsRelayCapacityStaleConfirmedPollScopeLocked(lease, root, owner,
				binding, runtime, artifactSHA, active[0], session) {
				staleConfirmedOnly = true
			} else if !windowsRelayCapacityLiveRefreshPollScopeLocked(lease, root, owner,
				binding, runtime, artifactSHA, active[0], session) {
				return nil, errWindowsRelayCapacityCommandWire
			}
		}
	}
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, binding.Project, owner)
	if err != nil {
		return nil, errWindowsRelayCapacityCommandWire
	}
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, owner)
	if err != nil {
		// Only a still-unused first-command witness distinguishes a planned
		// uninitialized journal from loss of an established high-water.
		commandRoot, valid := windowsRelayCapacityProtectedRoot(control, windowsRelayCapacityCommandRoot)
		marker := filepath.Join(filepath.Dir(control), windowsRelayCapacitySchemaRoot, windowsRelayCapacityCommandVirgin)
		if !valid {
			return nil, errWindowsRelayCapacityCommandWire
		}
		if _, rootErr := os.Lstat(commandRoot); !errors.Is(rootErr, os.ErrNotExist) {
			return nil, errWindowsRelayCapacityCommandWire
		}
		virgin, markerErr := windowsRelayCapacityReadProtected(marker, owner, 32)
		if markerErr != nil || len(virgin) != 32 || bytes.Equal(virgin, make([]byte, 32)) {
			return nil, errWindowsRelayCapacityCommandWire
		}
	}
	var records []map[string]any
	if journal != nil {
		defer clear(journal.key[:])
		records, err = journal.readLocked()
		if err != nil {
			return nil, errWindowsRelayCapacityCommandWire
		}
		marker := filepath.Join(filepath.Dir(control), windowsRelayCapacitySchemaRoot, windowsRelayCapacityCommandVirgin)
		if len(records) != 0 {
			if _, markerErr := os.Lstat(marker); !errors.Is(markerErr, os.ErrNotExist) {
				return nil, errWindowsRelayCapacityCommandWire
			}
		}
	}
	selected, command, digest, err := windowsRelayCapacityPollCommand(records, runtime,
		func(command map[string]any) bool {
			return windowsRelayCapacityCommandCurrentF(root, control, binding.Project, command)
		},
		func(command map[string]any) bool { return journal != nil && journal.policyMatches(command) })
	if err != nil {
		return nil, errWindowsRelayCapacityCommandWire
	}
	if staleConfirmedOnly && (selected != "IDLE" || command != nil) {
		return nil, errWindowsRelayCapacityCommandWire
	}
	response := windowsRelayCapacityPollResponse{Operation: "capacity-command", Nonce: request.Nonce,
		RuntimeInstanceID: runtime, Phase: selected, CommandDigest: digest}
	if command != nil {
		response.Command, err = json.Marshal(command)
		if err != nil {
			return nil, errWindowsRelayCapacityCommandWire
		}
	}
	session.mu.Lock()
	stillIssued := session.issued && session.genesis == "" && session.runtimeID == runtime && session.binding == binding &&
		session.secret == secret
	session.mu.Unlock()
	if !stillIssued || ctx.Err() != nil || !live() {
		return nil, errWindowsRelayCapacityCommandWire
	}
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityPollDomain,
		windowsRelayCapacityPollResponseFields(response))
	if err != nil {
		return nil, errWindowsRelayCapacityCommandWire
	}
	response.MAC = hex.EncodeToString(mac)
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > windowsRelayFrameLimit {
		return nil, errWindowsRelayCapacityCommandWire
	}
	return encoded, nil
}
