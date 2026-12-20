//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/windows"
)

// A successor can never reuse the predecessor's one-use resource intent.
// The new intent binds the exact closed C transition before any handles are
// duplicated into the successor process.
func windowsRelayRestartResourcesIntentPath(control, runtime string) (string, string, bool) {
	root, ok := windowsRelayCapacityProtectedRoot(control, windowsRelayResourcesRoot)
	if !ok || !windowsRelayCapacityRecordHex(runtime, false) {
		return "", "", false
	}
	return root, filepath.Join(root, "relay-restart-resources-"+runtime+".intent"), true
}

func writeWindowsRelayRestartResourcesIntent(lease *windowsRelayHostOperationLease, owner *windows.SID,
	request windowsRelayRestartResourcesRequest, binding windowsRelayWorkerBinding,
	stateBinding, closedDigest string, f windowsRelaySchemaObservation, targetPID uint32) error {
	if lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() || targetPID == 0 ||
		request.Operation != "capacity-restart-resources" ||
		!windowsRelayCapacityRecordHex(request.RuntimeInstanceID, false) ||
		!windowsRelayCapacityRecordHex(request.Nonce, false) ||
		!windowsRelayCapacityRecordHex(request.SessionNonce, false) ||
		!windowsRelayCapacityRecordHex(request.PlanDigest, false) ||
		!windowsRelayCapacityRecordHex(request.RestartIntentDigest, false) ||
		!windowsRelayCapacityRecordHex(stateBinding, false) ||
		!windowsRelayCapacityRecordHex(closedDigest, false) || f.state != "POPULATED" ||
		!validWindowsRelayCapacityDecimal(f.revision) ||
		!windowsRelayCapacityRecordHex(f.operation, false) ||
		!windowsRelayCapacityRecordHex(f.digest, false) {
		return errWindowsRelayCapacityResources
	}
	root, path, ok := windowsRelayRestartResourcesIntentPath(lease.control, request.RuntimeInstanceID)
	if !ok {
		return errWindowsRelayCapacityResources
	}
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		if windowsRelayCapacityCreateRoot(root, owner) != nil || windowsRelayCapacityFlushControl(lease) != nil {
			return errWindowsRelayCapacityResources
		}
	} else if err != nil {
		return errWindowsRelayCapacityResources
	}
	if handle, err := windowsRelayCapacityOpenProtected(root, owner, true, false); err != nil {
		return errWindowsRelayCapacityResources
	} else {
		_ = windows.CloseHandle(handle)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errWindowsRelayCapacityResources
	}
	record := map[string]string{
		"schemaVersion": "1", "project": binding.Project,
		"relayID": binding.RelayID, "relayGeneration": binding.Generation,
		"runtimeInstanceID": request.RuntimeInstanceID, "sessionNonce": request.SessionNonce,
		"nonce": request.Nonce, "planDigest": request.PlanDigest,
		"restartIntentDigest": request.RestartIntentDigest, "restartClosedDigest": closedDigest,
		"stateBinding": stateBinding, "targetPID": strconv.FormatUint(uint64(targetPID), 10),
		"fRevision": f.revision, "fOperation": f.operation, "fDigest": f.digest,
	}
	raw, err := json.Marshal(record)
	if err != nil || windowsRelayCapacityCreateProtected(path, owner, raw) != nil ||
		windowsRelayCapacityFlushRoot(root, owner) != nil {
		return errWindowsRelayCapacityResources
	}
	return nil
}

func writeWindowsRelayRestartResourcesClaim(lease *windowsRelayHostOperationLease, owner *windows.SID,
	runtime, offerDigest string) error {
	if lease == nil || lease.file == 0 || owner == nil ||
		!windowsRelayCapacityRecordHex(offerDigest, false) {
		return errWindowsRelayCapacityResources
	}
	root, path, ok := windowsRelayRestartResourcesIntentPath(lease.control, runtime)
	if !ok {
		return errWindowsRelayCapacityResources
	}
	if _, err := windowsRelayCapacityReadProtected(path, owner, 2048); err != nil {
		return errWindowsRelayCapacityResources
	}
	claim := path + ".claimed"
	if _, err := os.Lstat(claim); errors.Is(err, os.ErrNotExist) {
		if windowsRelayCapacityCreateProtected(claim, owner, []byte(offerDigest)) != nil ||
			windowsRelayCapacityFlushRoot(root, owner) != nil {
			return errWindowsRelayCapacityResources
		}
		return nil
	} else if err != nil {
		return errWindowsRelayCapacityResources
	}
	stored, err := windowsRelayCapacityReadProtected(claim, owner, 64)
	if err != nil || string(stored) != offerDigest || windowsRelayCapacityFlushRoot(root, owner) != nil {
		return errWindowsRelayCapacityResources
	}
	return nil
}

func windowsRelayRestartResourcesIntentMatches(lease *windowsRelayHostOperationLease, owner *windows.SID,
	request windowsRelayRestartResourcesRequest, binding windowsRelayWorkerBinding,
	stateBinding, closedDigest string, f windowsRelaySchemaObservation, targetPID uint32,
	offerDigest string) bool {
	if lease == nil || lease.file == 0 || owner == nil || targetPID == 0 {
		return false
	}
	_, path, ok := windowsRelayRestartResourcesIntentPath(lease.control, request.RuntimeInstanceID)
	if !ok {
		return false
	}
	raw, err := windowsRelayCapacityReadProtected(path, owner, 2048)
	if err != nil || !windowsRelayCapacityJournalCanonical(raw) {
		return false
	}
	var record map[string]any
	if json.Unmarshal(raw, &record) != nil || !windowsRelayCapacityExactFields(record,
		[]string{"schemaVersion", "project", "relayID", "relayGeneration", "runtimeInstanceID",
			"sessionNonce", "nonce", "planDigest", "restartIntentDigest", "restartClosedDigest",
			"stateBinding", "targetPID", "fRevision", "fOperation", "fDigest"}) {
		return false
	}
	for _, expected := range []struct{ field, value string }{
		{"schemaVersion", "1"}, {"project", binding.Project}, {"relayID", binding.RelayID},
		{"relayGeneration", binding.Generation}, {"runtimeInstanceID", request.RuntimeInstanceID},
		{"sessionNonce", request.SessionNonce}, {"nonce", request.Nonce},
		{"planDigest", request.PlanDigest}, {"restartIntentDigest", request.RestartIntentDigest},
		{"restartClosedDigest", closedDigest}, {"stateBinding", stateBinding},
		{"targetPID", strconv.FormatUint(uint64(targetPID), 10)},
		{"fRevision", f.revision}, {"fOperation", f.operation}, {"fDigest", f.digest},
	} {
		if windowsRelayCapacityRecordString(record, expected.field) != expected.value {
			return false
		}
	}
	if offerDigest == "" {
		return true
	}
	claimed, err := windowsRelayCapacityReadProtected(path+".claimed", owner, 64)
	return err == nil && string(claimed) == offerDigest
}

type windowsRelayRestartResourcesRequest struct {
	Operation           string `json:"operation"`
	Nonce               string `json:"nonce"`
	RuntimeInstanceID   string `json:"runtimeInstanceID"`
	SessionNonce        string `json:"sessionNonce"`
	RestartIntentDigest string `json:"restartIntentDigest"`
	PlanDigest          string `json:"planDigest"`
	MAC                 string `json:"mac"`
}
