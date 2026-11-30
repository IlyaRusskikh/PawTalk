package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const windowsRelayResetProposalTimeout = 12 * time.Second

var errWindowsRelayResetPlan = errors.New("Windows Relay generation reset proposal could not be verified")

type windowsRelayResetProposal struct {
	Proposal           string `json:"proposal"`
	Mode               string `json:"mode"`
	PreviousGeneration string `json:"previousGeneration"`
}

type windowsRelayResetOffer struct {
	windowsRelayResetProposal
	Plan             json.RawMessage `json:"plan"`
	RestoreOperation string          `json:"restoreOperation"`
	Room             struct {
		VolumeSerial string `json:"volumeSerial"`
		FileIndex    string `json:"fileIndex"`
	} `json:"room"`
}

func (owner *windowsRelayResidentOwner) inspectResetProposal(ctx context.Context) []byte {
	if owner.requireInstalledStartAvailable(ctx) != nil {
		return nil
	}
	root, local := windowsRelayLocalLaunchPath(owner.root)
	if !local || !windowsRelayExistingParkRoot(root) {
		return nil
	}
	system, err := localWindowsRelaySystem()
	if err != nil {
		return nil
	}
	request, err := newWindowsRelayInstalledPlanRequest(root)
	if err != nil {
		return nil
	}
	var proposal windowsRelayResetProposal
	err = withStoppedWindowsRelayRecovery(ctx, root, system, func(fence windows.Handle) error {
		return withShippedWindowsRelayWorker(base(), func(script string, env []string) error {
			inherited, err := duplicateWindowsRelayRecoveryFence(fence)
			if err != nil {
				return err
			}
			defer windows.CloseHandle(inherited)
			command := python(ctx, script, "--inspect-reset-plan", root, strconv.FormatUint(uint64(inherited), 10))
			command.Dir, command.Env = base(), env
			command.SysProcAttr.AdditionalInheritedHandles = []syscall.Handle{syscall.Handle(inherited)}
			proposal, err = exchangeWindowsRelayResetProposal(command, request, func(offer windowsRelayResetOffer) error {
				return qualifyWindowsRelayResetOffer(request, offer, windowsRelayRegistrationAnchorSecurity, windowsRelayPlanDataOwnerSecurity)
			})
			return err
		})
	})
	if err != nil || ctx.Err() != nil || owner.requireInstalledStartAvailable(ctx) != nil {
		return nil
	}
	encoded, err := json.Marshal(proposal)
	if err != nil {
		return nil
	}
	return encoded
}

func exchangeWindowsRelayResetProposal(command *exec.Cmd, request windowsRelayInstalledPlanRequest,
	qualify func(windowsRelayResetOffer) error) (windowsRelayResetProposal, error) {
	denied := windowsRelayResetProposal{}
	input, err := command.StdinPipe()
	if err != nil {
		return denied, err
	}
	defer input.Close()
	output, err := command.StdoutPipe()
	if err != nil {
		return denied, err
	}
	defer output.Close()
	command.WaitDelay = time.Second
	if err := command.Start(); err != nil {
		return denied, err
	}
	defer func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	raw, err := json.Marshal(request)
	if err != nil || writeWindowsRelayWorkerFrame(input, raw) != nil {
		return denied, errWindowsRelayResetPlan
	}
	enc, err := readWindowsRelayWorkerFrame(output)
	if err != nil {
		return denied, errors.Join(errWindowsRelayResetPlan, err)
	}
	fields, err := windowsRelayPlanJSONObject(enc)
	if err != nil || len(fields) != 6 {
		return denied, errWindowsRelayResetPlan
	}
	for _, key := range []string{"proposal", "mode", "previousGeneration", "plan", "restoreOperation", "room"} {
		if _, present := fields[key]; !present {
			return denied, errWindowsRelayResetPlan
		}
	}
	room, err := windowsRelayPlanJSONObject(fields["room"])
	var offer windowsRelayResetOffer
	if err != nil || len(room) != 2 || json.Unmarshal(enc, &offer) != nil ||
		!windowsRelayPlanString(fields["restoreOperation"], &offer.RestoreOperation) ||
		!windowsRelayLaunchHex(offer.Proposal, 64) || !windowsRelayLaunchHex(offer.PreviousGeneration, 64) ||
		!windowsRelayLaunchHex(offer.Room.VolumeSerial, 8) || !windowsRelayLaunchHex(offer.Room.FileIndex, 16) ||
		(offer.Mode != "new" && offer.Mode != "resume") {
		return denied, errWindowsRelayResetPlan
	}
	if err := qualify(offer); err != nil {
		return denied, errors.Join(errWindowsRelayResetPlan, err)
	}
	if err := writeWindowsRelayWorkerFrame(input, []byte("qualified")); err != nil {
		return denied, errors.Join(errWindowsRelayResetPlan, err)
	}
	_ = input.Close()
	var trailing [1]byte
	if count, err := output.Read(trailing[:]); count != 0 || err != io.EOF {
		return denied, errWindowsRelayResetPlan
	}
	if err := command.Wait(); err != nil {
		return denied, errors.Join(errWindowsRelayResetPlan, err)
	}
	return offer.windowsRelayResetProposal, nil
}

func qualifyWindowsRelayResetOffer(request windowsRelayInstalledPlanRequest, offer windowsRelayResetOffer,
	readOnly, volumeOwner func(windows.Handle) bool) error {
	reply, err := decodeWindowsRelayInstalledPlan(request, offer.Plan)
	if err != nil || reply.Genesis != "" || (offer.Mode == "new" && offer.PreviousGeneration != reply.Generation) ||
		(reply.Project == reply.Volume && offer.RestoreOperation != "") ||
		(reply.Project != reply.Volume && !windowsRelayLaunchHex(offer.RestoreOperation, 64)) {
		return errWindowsRelayResetPlan
	}
	plan, err := qualifyWindowsRelayInstalledPlan(request.Root, reply, readOnly, volumeOwner)
	if err != nil {
		return err
	}
	directories, err := pinWindowsRelayLaunchDirectories(plan.dataDir)
	if err != nil {
		return err
	}
	defer directories.close()
	room := directories[len(directories)-1]
	var info windows.ByHandleFileInformation
	if !volumeOwner(room) || windows.GetFileInformationByHandle(room, &info) != nil ||
		offer.Room.VolumeSerial != fmt.Sprintf("%08x", info.VolumeSerialNumber) ||
		offer.Room.FileIndex != fmt.Sprintf("%016x", uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow)) {
		return errWindowsRelayResetPlan
	}
	if offer.RestoreOperation != "" {
		control := filepath.Join(request.Root, "var", "lib", "pawtalk-manager")
		marker, parents, err := pinWindowsRelayRestoreMarker(control, plan.dataDir, room, reply.Project, offer.RestoreOperation, readOnly)
		if err != nil {
			return err
		}
		defer parents.close()
		defer marker.Close()
	}
	return nil
}
