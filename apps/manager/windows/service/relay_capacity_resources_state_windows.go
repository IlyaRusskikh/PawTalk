//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
)

const windowsRelayResourcesRoot = "pawtalk-relay-capacity-resources"

type windowsRelayScopedResourceOffer struct {
	target      windows.Handle
	payload     windows.Handle
	checkpoint  *windowsRelayCheckpointLaunch
	remote      [4]windows.Handle
	request     windowsRelayResourcesRequest
	f           windowsRelaySchemaObservation
	offer       []byte
	offerDigest string
	claimed     bool
	created     time.Time
}

func windowsRelayResourcesIntentPath(control, runtime string) (string, string, bool) {
	root, ok := windowsRelayCapacityProtectedRoot(control, windowsRelayResourcesRoot)
	if !ok || !windowsRelayCapacityRecordHex(runtime, false) {
		return "", "", false
	}
	return root, filepath.Join(root, "relay-resources-"+runtime+".intent"), true
}

// The first protected intent is a durable one-use witness. A lost response or
// Host crash must never mint fresh remote handles for this process epoch.
func writeWindowsRelayResourcesIntent(lease *windowsRelayHostOperationLease, owner *windows.SID,
	request windowsRelayResourcesRequest, binding windowsRelayWorkerBinding,
	stateBinding string, f windowsRelaySchemaObservation, targetPID uint32) error {
	if lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() ||
		targetPID == 0 || !windowsRelayCapacityRecordHex(request.RuntimeInstanceID, false) ||
		!windowsRelayCapacityRecordHex(request.Nonce, false) ||
		!windowsRelayCapacityRecordHex(request.PlanDigest, false) ||
		!windowsRelayCapacityRecordHex(stateBinding, false) || f.state != "EMPTY" ||
		!windowsRelayCapacityRecordHex(f.operation, false) ||
		!windowsRelayCapacityRecordHex(f.digest, false) {
		return errWindowsRelayCapacityResources
	}
	if _, ok := windowsRelayCapacityRecordDecimal(f.revision, true); !ok {
		return errWindowsRelayCapacityResources
	}
	root, path, ok := windowsRelayResourcesIntentPath(lease.control, request.RuntimeInstanceID)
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
	record := map[string]string{"schemaVersion": "1", "project": binding.Project,
		"relayID": binding.RelayID, "relayGeneration": binding.Generation,
		"runtimeInstanceID": request.RuntimeInstanceID, "sessionNonce": request.SessionNonce,
		"nonce": request.Nonce, "planDigest": request.PlanDigest,
		"stateBinding": stateBinding, "targetPID": strconv.FormatUint(uint64(targetPID), 10),
		"fRevision": f.revision, "fOperation": f.operation, "fDigest": f.digest}
	raw, err := json.Marshal(record)
	if err != nil || windowsRelayCapacityCreateProtected(path, owner, raw) != nil ||
		windowsRelayCapacityFlushRoot(root, owner) != nil {
		return errWindowsRelayCapacityResources
	}
	return nil
}

func writeWindowsRelayResourcesClaim(lease *windowsRelayHostOperationLease, owner *windows.SID,
	runtime, offerDigest string) error {
	root, path, ok := windowsRelayResourcesIntentPath(lease.control, runtime)
	if lease == nil || lease.file == 0 || owner == nil || !ok ||
		!windowsRelayCapacityRecordHex(offerDigest, false) {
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
	if err != nil || string(stored) != offerDigest {
		return errWindowsRelayCapacityResources
	}
	// An earlier write may have succeeded while the directory flush failed.
	// An exact retry must establish directory durability before confirming.
	if windowsRelayCapacityFlushRoot(root, owner) != nil {
		return errWindowsRelayCapacityResources
	}
	return nil
}

func windowsRelayResourcesClaimedForProcess(lease *windowsRelayHostOperationLease,
	owner *windows.SID, runtime string, binding windowsRelayWorkerBinding,
	stateBinding, sessionNonce, planDigest string, f windowsRelaySchemaObservation, targetPID uint32) bool {
	if lease == nil || lease.file == 0 || owner == nil || targetPID == 0 {
		return false
	}
	_, path, ok := windowsRelayResourcesIntentPath(lease.control, runtime)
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
			"sessionNonce", "nonce", "planDigest", "stateBinding", "targetPID", "fRevision", "fOperation", "fDigest"}) ||
		windowsRelayCapacityRecordString(record, "schemaVersion") != "1" ||
		windowsRelayCapacityRecordString(record, "project") != binding.Project ||
		windowsRelayCapacityRecordString(record, "relayID") != binding.RelayID ||
		windowsRelayCapacityRecordString(record, "relayGeneration") != binding.Generation ||
		windowsRelayCapacityRecordString(record, "runtimeInstanceID") != runtime ||
		windowsRelayCapacityRecordString(record, "sessionNonce") != sessionNonce ||
		windowsRelayCapacityRecordString(record, "planDigest") != planDigest ||
		windowsRelayCapacityRecordString(record, "stateBinding") != stateBinding ||
		windowsRelayCapacityRecordString(record, "fRevision") != f.revision ||
		windowsRelayCapacityRecordString(record, "fOperation") != f.operation ||
		windowsRelayCapacityRecordString(record, "fDigest") != f.digest ||
		windowsRelayCapacityRecordString(record, "targetPID") != strconv.FormatUint(uint64(targetPID), 10) ||
		!windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(record, "nonce"), false) {
		return false
	}
	claimed, err := windowsRelayCapacityReadProtected(path+".claimed", owner, 64)
	return err == nil && windowsRelayCapacityRecordHex(string(claimed), false)
}
