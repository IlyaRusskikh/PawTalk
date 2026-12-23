//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacityDrainedWire = errors.New("Windows Relay capacity drain acknowledgement is unavailable")

const windowsRelayCapacityDrainedRequestDomain = "pawtalk/relay-capacity/windows-drained-request/v1"
const windowsRelayCapacityDrainedResponseDomain = "pawtalk/relay-capacity/windows-drained-response/v1"

type windowsRelayCapacityDrainedFrame struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	CommandRevision   string `json:"commandRevision"`
	CommandDigest     string `json:"commandDigest"`
	OperationID       string `json:"operationID"`
	State             string `json:"state"`
	MAC               string `json:"mac"`
}

func windowsRelayCapacityDrainedFields(frame windowsRelayCapacityDrainedFrame) []string {
	return []string{frame.Operation, frame.Nonce, frame.RuntimeInstanceID,
		frame.CommandRevision, frame.CommandDigest, frame.OperationID, frame.State}
}

// Only the pinned Server process may report its own completed drain. This
// durable DRAINED transition cannot grant OPEN and never publishes a policy.
func handleWindowsRelayNativeDrained(ctx context.Context, session *windowsRelayCommunityAuthoritySession,
	raw []byte, live func() bool, root string, owner *windows.SID, artifactSHA string,
	active ...*windowsRelayPinnedCommunitySession) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || session == nil || live == nil || !live() ||
		owner == nil || !owner.IsValid() || len(raw) > windowsRelayFrameLimit || rejectDuplicateJSON(raw) != nil {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	var request windowsRelayCapacityDrainedFrame
	if json.Unmarshal(raw, &request) != nil || request.Operation != "capacity-drained" || request.State != "CLOSED" ||
		!windowsRelayCapacityRecordHex(request.Nonce, false) ||
		!windowsRelayCapacityRecordHex(request.CommandDigest, false) ||
		!windowsRelayCapacityRecordHex(request.OperationID, false) ||
		!windowsRelayCapacityRecordHex(request.MAC, false) {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	canonical, _ := json.Marshal(request)
	if !bytes.Equal(raw, canonical) {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	session.mu.Lock()
	issued, native, runtime, binding, secret := session.issued, session.genesis == "", session.runtimeID, session.binding, session.secret
	session.mu.Unlock()
	if !issued || !native || secret == [32]byte{} || request.RuntimeInstanceID != runtime {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	want, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityDrainedRequestDomain,
		windowsRelayCapacityDrainedFields(request))
	claimed, decodeErr := hex.DecodeString(request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(claimed, want) {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, root)
	if err != nil {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	defer lease.close()
	_, _, phase, ok := readWindowsRelayCapacitySchemaScope(root, owner, binding, runtime, artifactSHA)
	if !ok || phase != "SCHEMA_CONFIRMED" {
		if len(active) != 1 || !windowsRelayCapacitySuccessorScopeLocked(lease, root, owner,
			binding, runtime, artifactSHA, active[0], session) {
			if len(active) != 1 || !windowsRelayCapacityLiveRefreshPollScopeLocked(lease, root,
				owner, binding, runtime, artifactSHA, active[0], session) {
				return nil, errWindowsRelayCapacityDrainedWire
			}
		}
	}
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, binding.Project, owner)
	if err != nil {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, owner)
	if err != nil {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) == 0 {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	selected, command, digest, err := windowsRelayCapacityPollCommand(records, runtime,
		func(command map[string]any) bool {
			return windowsRelayCapacityCommandCurrentF(root, control, binding.Project, command)
		}, nil)
	if err != nil || (selected != "DRAIN_INTENT" && selected != "DRAINED" && selected != "POLICY_COMMITTED") ||
		request.CommandDigest != digest ||
		request.CommandRevision != windowsRelayCapacityRecordString(command, "commandRevision") ||
		request.OperationID != windowsRelayCapacityRecordString(command, "operationID") {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	stillCurrent := func() bool {
		session.mu.Lock()
		matched := session.issued && session.genesis == "" && session.runtimeID == runtime &&
			session.binding == binding && session.secret == secret
		session.mu.Unlock()
		return matched && live() && ctx.Err() == nil &&
			windowsRelayCapacityCommandCurrentF(root, control, binding.Project, command)
	}
	if !stillCurrent() {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	// An operator may commit the policy after an earlier DRAINED receipt while
	// Server is retrying the same acknowledgement. The exact closed command
	// remains safe to acknowledge; this response never grants OPEN.
	if selected == "DRAIN_INTENT" {
		last := records[len(records)-1]
		_, err = journal.appendLocked(lease, "DRAINED", command,
			windowsRelayCapacityRecordString(last, "observedServerRevision"),
			windowsRelayCapacityRecordString(last, "observedServerDigest"), nil,
			func(phase string, candidate map[string]any) bool {
				return phase == "DRAINED" && windowsRelayCapacitySameCommand(candidate, command) && stillCurrent()
			})
		if err != nil {
			return nil, errWindowsRelayCapacityDrainedWire
		}
	}
	if !stillCurrent() {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	response := request
	response.Operation = "capacity-drained-accepted"
	response.MAC = ""
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityDrainedResponseDomain,
		windowsRelayCapacityDrainedFields(response))
	if err != nil {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	response.MAC = hex.EncodeToString(mac)
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > windowsRelayFrameLimit {
		return nil, errWindowsRelayCapacityDrainedWire
	}
	return encoded, nil
}
