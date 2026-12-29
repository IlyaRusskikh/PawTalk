//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
	"pawtalk/manager-host/relayfloor"
)

// This is permission to launch Community with Relay closed, not a reset result.
// It is immutable for one operation and never authorizes a Relay grant.
type windowsRelayProtectedCommunityHandoff struct {
	Schema           int                            `json:"schema"`
	Project          string                         `json:"project"`
	RelayID          string                         `json:"relayId"`
	Previous         string                         `json:"previousGeneration"`
	Generation       string                         `json:"generation"`
	Operation        string                         `json:"operationId"`
	Proposal         string                         `json:"proposal"`
	InstalledSHA256  string                         `json:"installedSHA256"`
	ServerSHA256     string                         `json:"serverSHA256"`
	Volume           string                         `json:"volume"`
	Room             windowsRelayRetirementIdentity `json:"room"`
	Head             windowsRelayDenyTransitionHead `json:"head"`
	PolicyDigest     string                         `json:"policyDigest"`
	RetirementDigest string                         `json:"retirementDigest"`
	FloorSHA256      string                         `json:"floorSHA256"`
}

func (record windowsRelayProtectedCommunityHandoff) valid() bool {
	return record.Schema == 1 && strings.HasPrefix(record.Project, "pawtalk-") &&
		windowsRelayLaunchHex(strings.TrimPrefix(record.Project, "pawtalk-"), 12) &&
		windowsRelayLaunchHex(record.RelayID, 64) && windowsRelayLaunchHex(record.Previous, 64) &&
		windowsRelayLaunchHex(record.Generation, 64) && record.Generation != record.Previous &&
		windowsRelayLaunchHex(record.Operation, 64) && windowsRelayLaunchHex(record.Proposal, 64) &&
		windowsRelayLaunchHex(record.InstalledSHA256, 64) && windowsRelayLaunchHex(record.ServerSHA256, 64) &&
		validWindowsRelayPlanVolume(record.Project, record.Volume) && record.Room.File != 0 && record.Head.valid() &&
		record.Head.Revision == 1 && record.Head.Operation == record.Operation &&
		windowsRelayLaunchHex(record.PolicyDigest, 64) && windowsRelayLaunchHex(record.RetirementDigest, 64) &&
		windowsRelayLaunchHex(record.FloorSHA256, 64)
}

func decodeWindowsRelayProtectedCommunityHandoff(raw []byte) (windowsRelayProtectedCommunityHandoff, error) {
	var denied windowsRelayProtectedCommunityHandoff
	if len(raw) == 0 || len(raw) > 2048 || rejectDuplicateJSON(raw) != nil ||
		!windowsRelayResetExactObject(raw, "schema", "project", "relayId", "previousGeneration", "generation",
			"operationId", "proposal", "installedSHA256", "serverSHA256", "volume", "room", "head",
			"policyDigest", "retirementDigest", "floorSHA256") {
		return denied, errWindowsRelayProtectedReset
	}
	var record windowsRelayProtectedCommunityHandoff
	if json.Unmarshal(raw, &record) != nil || !record.valid() {
		return denied, errWindowsRelayProtectedReset
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, canonical) {
		return denied, errWindowsRelayProtectedReset
	}
	return record, nil
}

func readWindowsRelayProtectedCommunityHandoff(root, operation string) (windowsRelayProtectedCommunityHandoff, error) {
	var denied windowsRelayProtectedCommunityHandoff
	if !windowsRelayLaunchHex(operation, 64) || !windowsRelayExistingParkRoot(root) {
		return denied, errWindowsRelayProtectedReset
	}
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	raw, err := readWindowsRelayPlanFile(filepath.Join(control, "relay-reset-community-handoff-v1.json"),
		2048, windowsRelayFloorControlSecurity)
	if err != nil {
		return denied, errWindowsRelayProtectedReset
	}
	marker, err := decodeWindowsRelayProtectedCommunityHandoff(raw)
	if err != nil || marker.Operation != operation {
		return denied, errWindowsRelayProtectedReset
	}
	installed, err := readWindowsRelayPlanFile(filepath.Join(control, "installed.json"), 4*1024*1024,
		windowsRelayRegistrationAnchorSecurity)
	installedHash := sha256.Sum256(installed)
	if err != nil || hex.EncodeToString(installedHash[:]) != marker.InstalledSHA256 {
		return denied, errWindowsRelayProtectedReset
	}
	fields, err := windowsRelayPlanJSONObject(installed)
	var project, volume string
	if err != nil || !windowsRelayPlanString(fields["project"], &project) ||
		!windowsRelayPlanString(fields["volume"], &volume) ||
		project != marker.Project || volume != marker.Volume {
		return denied, errWindowsRelayProtectedReset
	}
	room := filepath.Join(root, "var", "lib", "pawtalk-data", marker.Volume)
	parents, err := pinWindowsRelayLaunchDirectories(room)
	if err != nil {
		return denied, errWindowsRelayProtectedReset
	}
	defer parents.close()
	identity, err := windowsRelayRetirementObject(parents[len(parents)-1], true)
	if err != nil || identity != marker.Room {
		return denied, errWindowsRelayProtectedReset
	}
	floorRaw, err := readWindowsRelayPlanFile(filepath.Join(control, windowsRelayFloorFilename),
		windowsRelayFloorMaxBytes, windowsRelayFloorControlSecurity)
	floorHash := sha256.Sum256(floorRaw)
	if err != nil || hex.EncodeToString(floorHash[:]) != marker.FloorSHA256 {
		return denied, errWindowsRelayProtectedReset
	}
	floor, err := relayfloor.Decode(floorRaw)
	if err != nil || floor.MinimumProtocol < 3 || floor.Project != marker.Project ||
		floor.Authority.RelayID != marker.RelayID || floor.Authority.Generation != marker.Generation ||
		floor.Authority.Committed != marker.Head.floor() || floor.Authority.Pending != nil ||
		floor.Authority.Reset != nil || floor.Authority.Quarantined == nil || !*floor.Authority.Quarantined {
		return denied, errWindowsRelayProtectedReset
	}
	return marker, nil
}

const windowsRelayProtectedCommunityArgument = "relay-reset-community-v1"

func windowsRelayRequestedProtectedCommunity(root string, args []string) (string, error) {
	for _, arg := range args {
		if !strings.HasPrefix(strings.ToLower(arg), "relay-reset-community") {
			continue
		}
		if len(args) != 3 || args[1] != windowsRelayProtectedCommunityArgument ||
			!strings.EqualFold(args[0], serviceName("server", root)) || !windowsRelayLaunchHex(args[2], 64) {
			return "", errWindowsRelayProtectedReset
		}
		return args[2], nil
	}
	return "", nil
}

// LocalService retains the ordinary enrolled park fence and checks the
// SYSTEM-published handoff before it can launch a Community-only child.
func openWindowsRelayProtectedCommunityFence(root, operation string) (windows.Handle, func(), error) {
	local, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	token := windows.GetCurrentProcessToken()
	user, userErr := token.GetTokenUser()
	system, service, sidErr := windowsRelayEnrollmentSIDs(root)
	if err != nil || userErr != nil || sidErr != nil || !user.User.Sid.Equals(local) ||
		!windowsRelayTokenHasServiceSID(token, service) {
		return 0, nil, errWindowsRelayProtectedReset
	}
	enrollment, fence, err := openWindowsRelayEnrolledPark(root, system, service)
	if err != nil {
		return 0, nil, errWindowsRelayProtectedReset
	}
	closeScope := func() { windows.CloseHandle(fence); windows.CloseHandle(enrollment) }
	if _, err := readWindowsRelayProtectedCommunityHandoff(root, operation); err != nil {
		closeScope()
		return 0, nil, errWindowsRelayProtectedReset
	}
	return fence, closeScope, nil
}

func requestWindowsRelayProtectedCommunity(service windowsRelayParkSCM, launcher, root, operation string) error {
	if !windowsRelayLaunchHex(operation, 64) {
		return errWindowsRelayProtectedReset
	}
	config, err := stoppedWindowsRelayParkConfig(service, launcher, root)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	if _, err := readWindowsRelayProtectedCommunityHandoff(root, operation); err != nil {
		return errWindowsRelayProtectedReset
	}
	latest, err := stoppedWindowsRelayParkConfig(service, launcher, root)
	if err != nil || latest.SidType != config.SidType {
		return errWindowsRelayProtectedReset
	}
	return service.Start(windowsRelayProtectedCommunityArgument, operation)
}

// Called only by the SYSTEM supervisor after the stopped reset transaction has
// released its exclusive fence and Community-only bridge preflight succeeded.
func startWindowsRelayProtectedCommunity(root, operation string) error {
	if _, err := localWindowsRelaySystem(); err != nil {
		return errWindowsRelayProtectedReset
	}
	if _, err := readWindowsRelayProtectedCommunityHandoff(root, operation); err != nil {
		return errWindowsRelayProtectedReset
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS|windows.SERVICE_START)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	return requestWindowsRelayProtectedCommunity(service, executable(), root, operation)
}

// The caller holds operation.lock, the stopped SCM fence, and an exact
// retirement receipt. The Host and policy are requalified after the one-shot
// Server has exited; no Community start is permitted by a partial transition.
func publishWindowsRelayProtectedCommunityHandoffHeld(ctx context.Context, lease *windowsRelayHostOperationLease,
	root string, fence windows.Handle, owner *windows.SID, runtimeID string,
	confirmed windowsRelayProtectedResetScope, retirementDigest string) error {
	if ctx == nil || ctx.Err() != nil || lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() ||
		!windowsRelayRetirementFence(root, fence) || !windowsRelayLaunchHex(retirementDigest, 64) {
		return errWindowsRelayProtectedReset
	}
	scope, retired, _, phase, err := qualifyWindowsRelayProtectedResetResumeHeld(ctx, lease, root, fence, owner, runtimeID)
	if err != nil || phase != windowsRelayProtectedResetCommitted || scope != confirmed || retired.Generation != scope.Generation {
		return errWindowsRelayProtectedReset
	}
	dir, err := openWindowsRelayFloorDirectoryExistingProtected(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(root)
	if err != nil || snapshot.state != windowsRelayFloorClean {
		return errWindowsRelayProtectedReset
	}
	floor, err := relayfloor.Decode(snapshot.raw)
	if err != nil || floor.Authority.Generation != scope.Generation || !scope.matchesFloor(&floor, relayfloor.CommitReset) {
		return errWindowsRelayProtectedReset
	}
	consentRaw, err := readWindowsRelayPlanFileWithControlShare(filepath.Join(lease.control, "relay-reset-operation.json"),
		windowsRelayRetirementLimit, func(h windows.Handle) bool { return windowsRelayFloorKeySecurity(h, owner, false) }, true)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	decision, err := readWindowsRelayProtectedResetRecordHeld(lease, owner, consentRaw, runtimeID)
	if err != nil || decision.Proposal != scope.Proposal || decision.Head != scope.Head {
		return errWindowsRelayProtectedReset
	}
	installed, err := decodeWindowsRelayInstalledPlan(decision.Request, decision.Offer.Plan)
	if err != nil || installed.Project != scope.Project || installed.RelayID != scope.RelayID ||
		installed.Generation != scope.PreviousGeneration {
		return errWindowsRelayProtectedReset
	}
	floorHash := sha256.Sum256(snapshot.raw)
	marker := windowsRelayProtectedCommunityHandoff{Schema: 1, Project: scope.Project, RelayID: scope.RelayID,
		Previous: scope.PreviousGeneration, Generation: scope.Generation, Operation: scope.Head.Operation,
		Proposal: scope.Proposal, InstalledSHA256: installed.InstalledSHA256, ServerSHA256: installed.ServerSHA256,
		Volume: installed.Volume, Room: retired.Room, Head: scope.Head, PolicyDigest: scope.PolicyDigest,
		RetirementDigest: retirementDigest, FloorSHA256: hex.EncodeToString(floorHash[:])}
	if !marker.valid() {
		return errWindowsRelayProtectedReset
	}
	raw, err := json.Marshal(marker)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	path := filepath.Join(lease.control, "relay-reset-community-handoff-v1.json")
	replace := false
	if previous, err := readWindowsRelayPlanFileWithControlShare(path, 2048, windowsRelayFloorControlSecurity, true); err == nil {
		if bytes.Equal(previous, raw) {
			return nil
		}
		if !qualifyWindowsRelayPriorHandoffReplacementHeld(lease, owner, scope, previous) {
			return errWindowsRelayProtectedReset
		}
		replace = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return errWindowsRelayProtectedReset
	}
	// Match the protected control tree: administrators and SYSTEM may write,
	// LocalService may only read this exact Community-only admission.
	security, err := windows.SecurityDescriptorFromString("O:SYD:P(A;;GA;;;BA)(A;;GA;;;SY)(A;;GRGX;;;LS)")
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [16]byte{} {
		return errWindowsRelayProtectedReset
	}
	temp := filepath.Join(lease.control, ".relay-reset-community-handoff-"+hex.EncodeToString(nonce[:])+".tmp")
	defer os.Remove(temp)
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: security}
	handle, err := windows.CreateFile(wide(temp), windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
		0, &attrs, windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	file := os.NewFile(uintptr(handle), temp)
	if !windowsRelayFloorControlSecurity(handle) {
		file.Close()
		return errWindowsRelayProtectedReset
	}
	count, writeErr := file.Write(raw)
	if writeErr == nil && count == len(raw) {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	if writeErr != nil || closeErr != nil || count != len(raw) || windowsRelayCapacityFlushControl(lease) != nil ||
		windows.MoveFileEx(wide(temp), wide(path), flags) != nil ||
		windowsRelayCapacityFlushControl(lease) != nil {
		return errors.Join(errWindowsRelayProtectedReset, writeErr, closeErr)
	}
	stored, err := readWindowsRelayPlanFileWithControlShare(path, 2048, windowsRelayFloorControlSecurity, true)
	if err != nil || !bytes.Equal(stored, raw) {
		return errWindowsRelayProtectedReset
	}
	return nil
}
