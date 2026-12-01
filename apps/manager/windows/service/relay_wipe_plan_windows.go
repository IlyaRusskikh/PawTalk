package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

var errWindowsRelayWipePlan = errors.New("exact stopped Windows Relay wipe scope could not be verified")

const windowsRelayWipeFloorLimit = 4096

type windowsRelayWipePreflight struct {
	Status             string `json:"status"`
	ExecutionAvailable bool   `json:"executionAvailable"`
}

func qualifyWindowsRelayRecoveryDiagnostics(ctx context.Context, fence windows.Handle, request windowsRelayInstalledPlanRequest,
	offer windowsRelayResetOffer, authorizeControl, authorizeRoom func(windows.Handle) bool,
) (windowsRelayWipePreflight, error) {
	if err := qualifyWindowsRelayResetOffer(request, offer, authorizeControl, authorizeRoom); err != nil {
		return windowsRelayWipePreflight{}, err
	}
	unavailable := windowsRelayWipePreflight{Status: "unavailable"}
	if offer.Mode != "new" {
		return unavailable, nil
	}
	reply, err := decodeWindowsRelayInstalledPlan(request, offer.Plan)
	if err != nil {
		return unavailable, nil
	}
	serial, err := strconv.ParseUint(offer.Room.VolumeSerial, 16, 32)
	index, indexErr := strconv.ParseUint(offer.Room.FileIndex, 16, 64)
	if err != nil || indexErr != nil {
		return unavailable, nil
	}
	controlPath := filepath.Join(request.Root, "var", "lib", "pawtalk-manager")
	floorPath := filepath.Join(controlPath, "relay-recovery-floor.json")
	floor, err := readWindowsRelayPlanFile(floorPath, windowsRelayWipeFloorLimit, authorizeControl)
	if err != nil {
		return unavailable, nil
	}
	scope := windowsRelayWipeScope{
		Project: reply.Project, Volume: reply.Volume, RestoreOperation: offer.RestoreOperation,
		RelayID: reply.RelayID, Generation: reply.Generation, StateBinding: reply.InstalledSHA256,
		Room: windowsRelayRetirementIdentity{Volume: uint32(serial), File: index},
	}
	if !scope.readCommittedHead(floor) {
		return unavailable, nil
	}
	floorDigest := sha256.Sum256(floor)
	verify := func(ctx context.Context, expected windowsRelayWipeScope) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, err := readWindowsRelayPlanFile(floorPath, windowsRelayWipeFloorLimit, authorizeControl)
		if err != nil || sha256.Sum256(current) != floorDigest {
			return errWindowsRelayWipePlan
		}
		installed, err := readWindowsRelayPlanFile(filepath.Join(controlPath, "installed.json"), 4*1024*1024, authorizeControl)
		digest := sha256.Sum256(installed)
		if err != nil || expected != scope || hex.EncodeToString(digest[:]) != scope.StateBinding {
			return errWindowsRelayWipePlan
		}
		return nil
	}
	if _, err := inspectWindowsRelayWipePlan(ctx, request.Root, fence, scope, verify, authorizeControl, authorizeRoom); err != nil {
		return unavailable, nil
	}
	return windowsRelayWipePreflight{Status: "stopped-scope-verified"}, nil
}

type windowsRelayWipeScope struct {
	Project, Volume, RestoreOperation string
	RelayID, Generation, StateBinding string
	HeadRevision                      int64
	HeadOperation, HeadDigest         string
	Room                              windowsRelayRetirementIdentity
}

func (scope *windowsRelayWipeScope) readCommittedHead(encoded []byte) bool {
	floor, err := windowsRelayPlanJSONObject(encoded)
	var project string
	var minimumProtocol uint16
	if err != nil || len(floor) != 4 || string(floor["schema"]) != "2" ||
		!windowsRelayPlanString(floor["project"], &project) || project != scope.Project ||
		json.Unmarshal(floor["minimumProtocol"], &minimumProtocol) != nil || minimumProtocol == 0 {
		return false
	}
	authority, err := windowsRelayPlanJSONObject(floor["authority"])
	var relayID, generation string
	if err != nil || len(authority) != 5 || string(authority["pending"]) != "null" || string(authority["quarantined"]) != "true" ||
		!windowsRelayPlanString(authority["relayId"], &relayID) || relayID != scope.RelayID ||
		!windowsRelayPlanString(authority["generation"], &generation) || generation != scope.Generation {
		return false
	}
	head, err := windowsRelayPlanJSONObject(authority["committed"])
	return err == nil && len(head) == 3 && json.Unmarshal(head["revision"], &scope.HeadRevision) == nil &&
		windowsRelayPlanString(head["operation"], &scope.HeadOperation) &&
		windowsRelayPlanString(head["digest"], &scope.HeadDigest) && scope.valid()
}

func (scope windowsRelayWipeScope) valid() bool {
	return strings.HasPrefix(scope.Project, "pawtalk-") &&
		windowsRelayLaunchHex(strings.TrimPrefix(scope.Project, "pawtalk-"), 12) &&
		validWindowsRelayPlanVolume(scope.Project, scope.Volume) && scope.Room.File != 0 &&
		(scope.Volume == scope.Project && scope.RestoreOperation == "" ||
			scope.Volume != scope.Project && windowsRelayLaunchHex(scope.RestoreOperation, 64)) &&
		windowsRelayLaunchHex(scope.RelayID, 64) && windowsRelayLaunchHex(scope.Generation, 64) &&
		windowsRelayLaunchHex(scope.StateBinding, 64) && scope.HeadRevision > 0 && scope.HeadRevision < 1<<53-1 &&
		windowsRelayLaunchHex(scope.HeadOperation, 64) && windowsRelayLaunchHex(scope.HeadDigest, 64)
}

type windowsRelayWipePlan struct {
	Scope                    windowsRelayWipeScope
	Control, Fence, Database windowsRelayRetirementIdentity
	Attachments, Broker      windowsRelayRetirementIdentity
}

func (plan windowsRelayWipePlan) digest() string {
	encoded, err := json.Marshal(plan)
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(append([]byte("pawtalk-windows-relay-wipe-plan-v1:"), encoded...))
	return hex.EncodeToString(digest[:])
}

// Inspect the exact room and generation while the caller owns the enrolled
// stopped fence. verifyCurrent must recheck the complete scope against trusted
// installed-plan and Host authority evidence. This grants no permission to
// write SQLite or to retire anything.
func inspectWindowsRelayWipePlan(ctx context.Context, root string, fence windows.Handle, scope windowsRelayWipeScope,
	verifyCurrent func(context.Context, windowsRelayWipeScope) error, authorizeControl, authorizeRoom func(windows.Handle) bool,
) (windowsRelayWipePlan, error) {
	failed := windowsRelayWipePlan{}
	local, safe := windowsRelayLocalLaunchPath(root)
	if !safe || local != root || !scope.valid() || verifyCurrent == nil || authorizeControl == nil || authorizeRoom == nil ||
		!windowsRelayRetirementFence(root, fence) {
		return failed, errWindowsRelayWipePlan
	}
	if err := ctx.Err(); err != nil {
		return failed, err
	}
	if err := verifyCurrent(ctx, scope); err != nil {
		return failed, err
	}
	var heldFence windows.Handle
	self := windows.CurrentProcess()
	if err := windows.DuplicateHandle(self, fence, self, &heldFence, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return failed, err
	}
	defer windows.CloseHandle(heldFence)

	controlPath := filepath.Join(root, "var", "lib", "pawtalk-manager")
	roomPath := filepath.Join(root, "var", "lib", "pawtalk-data", scope.Volume)
	controlDirs, err := pinWindowsRelayLaunchDirectories(controlPath)
	if err != nil {
		return failed, err
	}
	defer controlDirs.close()
	roomDirs, err := pinWindowsRelayLaunchDirectories(roomPath)
	if err != nil {
		return failed, err
	}
	defer roomDirs.close()
	control, room := controlDirs[len(controlDirs)-1], roomDirs[len(roomDirs)-1]
	roomIdentity, err := windowsRelayRetirementObject(room, true)
	if err != nil || roomIdentity != scope.Room || !authorizeRoom(room) || !authorizeControl(control) {
		return failed, errors.Join(errWindowsRelayWipePlan, err)
	}
	owner, ownerDirs, err := pinWindowsRelayRestoreOwner(roomPath, scope.Project, authorizeRoom)
	if err != nil {
		return failed, err
	}
	defer ownerDirs.close()
	defer owner.Close()
	if scope.RestoreOperation != "" {
		marker, markerDirs, err := pinWindowsRelayRestoreMarker(controlPath, roomPath, room, scope.Project, scope.RestoreOperation, authorizeControl)
		if err != nil {
			return failed, err
		}
		defer markerDirs.close()
		defer marker.Close()
	}
	database, databaseDirs, err := pinWindowsRelayPlanFile(filepath.Join(roomPath, "membership-v2.sqlite"), authorizeRoom)
	if err != nil {
		return failed, err
	}
	defer databaseDirs.close()
	defer database.Close()

	plan := windowsRelayWipePlan{Scope: scope}
	for _, file := range []struct {
		handle    windows.Handle
		directory bool
		identity  *windowsRelayRetirementIdentity
	}{
		{control, true, &plan.Control},
		{heldFence, false, &plan.Fence},
		{windows.Handle(database.Fd()), false, &plan.Database},
	} {
		*file.identity, err = windowsRelayRetirementObject(file.handle, file.directory)
		if err != nil {
			return failed, err
		}
	}
	if plan.Fence.Volume != plan.Control.Volume || plan.Database.Volume != scope.Room.Volume {
		return failed, errWindowsRelayWipePlan
	}

	for _, slot := range []struct {
		parent   windows.Handle
		name     string
		volume   uint32
		identity *windowsRelayRetirementIdentity
	}{
		{room, "relay-payload-" + scope.RelayID + "-" + scope.Generation, scope.Room.Volume, &plan.Attachments},
		{control, windowsRelayBrokerLeaf(scope.RelayID, scope.Generation, scope.Volume), plan.Control.Volume, &plan.Broker},
	} {
		handle, identity, err := windowsRelayRetirementDirectory(slot.parent, slot.name, 0)
		if err != nil {
			return failed, err
		}
		if handle != 0 {
			defer windows.CloseHandle(handle)
			if identity.Volume != slot.volume {
				return failed, errWindowsRelayWipePlan
			}
		}
		*slot.identity = identity
	}
	if !windowsRelayRetirementFence(root, heldFence) ||
		(plan.Attachments.File != 0 && plan.Attachments == plan.Broker) {
		return failed, errWindowsRelayWipePlan
	}
	if err := verifyCurrent(ctx, scope); err != nil {
		return failed, err
	}
	if err := ctx.Err(); err != nil {
		return failed, err
	}
	return plan, nil
}
