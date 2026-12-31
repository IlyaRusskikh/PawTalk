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
	Proposal           string                          `json:"proposal"`
	Mode               string                          `json:"mode"`
	PreviousGeneration string                          `json:"previousGeneration"`
	ResetProtocol      int                             `json:"resetProtocol,omitempty"`
	PreviousHead       *windowsRelayDenyTransitionHead `json:"previousHead,omitempty"`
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

type windowsRelayRecoveryDiagnostics struct {
	windowsRelayResetProposal
	WipePreflight windowsRelayWipePreflight `json:"wipePreflight"`
}

func (owner *windowsRelayResidentOwner) inspectResetProposal(ctx context.Context) []byte {
	if owner.requireInstalledStartAvailable(ctx) != nil {
		return nil
	}
	var diagnostics windowsRelayRecoveryDiagnostics
	err := withInstalledWindowsRelayResetChild(ctx, owner.root, false, func(root string, fence windows.Handle, command *exec.Cmd) error {
		request, err := newWindowsRelayInstalledPlanRequest(root)
		if err != nil {
			return err
		}
		var selected windowsRelayResetOffer
		diagnostics.windowsRelayResetProposal, err = exchangeWindowsRelayResetProposal(command, request, func(offer windowsRelayResetOffer) error {
			diagnostics.WipePreflight, err = qualifyWindowsRelayRecoveryDiagnostics(ctx, fence, request, offer,
				windowsRelayRegistrationAnchorSecurity, windowsRelayPlanDataOwnerSecurity)
			selected = offer
			return err
		})
		if err != nil {
			return err
		}
		if proposal, protected, checkErr := qualifyWindowsRelayProtectedResetProposal(ctx, root, fence, request, selected); checkErr != nil {
			return checkErr
		} else if protected {
			diagnostics.windowsRelayResetProposal = proposal
			diagnostics.WipePreflight = windowsRelayWipePreflight{Status: "unavailable"}
		}
		return err
	})
	if err != nil || ctx.Err() != nil || owner.requireInstalledStartAvailable(ctx) != nil {
		return nil
	}
	encoded, err := json.Marshal(diagnostics)
	if err != nil {
		return nil
	}
	return encoded
}

// Mutating mode is reserved for an installed supervisor that can also start
// the qualified stopped Server reset peer. It has no operator RPC or UI.
func withInstalledWindowsRelayResetChild(ctx context.Context, root string, drive bool,
	run func(string, windows.Handle, *exec.Cmd) error) error {
	root, local := windowsRelayLocalLaunchPath(root)
	if !local || !windowsRelayExistingParkRoot(root) {
		return errWindowsRelayResetPlan
	}
	system, err := localWindowsRelaySystem()
	if err != nil {
		return err
	}
	return withStoppedWindowsRelayRecovery(ctx, root, system, func(fence windows.Handle) error {
		return withShippedWindowsRelayWorker(base(), func(script string, env []string) error {
			return withWindowsRelayResetChildHandles(fence, drive, func(inherited, supervisor windows.Handle) error {
				args := []string{"--inspect-reset-plan", root, strconv.FormatUint(uint64(inherited), 10)}
				handles := []syscall.Handle{syscall.Handle(inherited)}
				if drive {
					args[0] = "--drive-reset"
					args = append(args, strconv.FormatUint(uint64(supervisor), 10))
					handles = append(handles, syscall.Handle(supervisor))
				}
				command := python(ctx, script, args...)
				command.Dir, command.Env = base(), env
				command.SysProcAttr.AdditionalInheritedHandles = handles
				defer func() {
					if command.Process != nil && command.ProcessState == nil {
						_ = command.Process.Kill()
						_ = command.Wait()
					}
				}()
				return run(root, fence, command)
			})
		})
	})
}

func withWindowsRelayResetChildHandles(fence windows.Handle, drive bool, use func(windows.Handle, windows.Handle) error) error {
	inherited, err := duplicateWindowsRelayRecoveryFence(fence)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(inherited)
	var supervisor windows.Handle
	if drive {
		supervisor, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, true, windows.GetCurrentProcessId())
		if err != nil {
			return err
		}
		defer windows.CloseHandle(supervisor)
	}
	return use(inherited, supervisor)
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
	offer, err := readWindowsRelayResetOffer(input, output, request, qualify)
	if err != nil {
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

func readWindowsRelayResetOffer(input io.Writer, output io.Reader, request windowsRelayInstalledPlanRequest,
	qualify func(windowsRelayResetOffer) error) (windowsRelayResetOffer, error) {
	var denied windowsRelayResetOffer
	raw, err := json.Marshal(request)
	if err != nil || writeWindowsRelayWorkerFrame(input, raw) != nil {
		return denied, errWindowsRelayResetPlan
	}
	enc, err := readWindowsRelayWorkerFrame(output)
	if err != nil {
		return denied, err
	}
	fields, err := windowsRelayPlanJSONObject(enc)
	if err != nil || (len(fields) != 6 && len(fields) != 8) {
		return denied, errWindowsRelayResetPlan
	}
	for _, key := range []string{"proposal", "mode", "previousGeneration", "plan", "restoreOperation", "room"} {
		if _, present := fields[key]; !present {
			return denied, errWindowsRelayResetPlan
		}
	}
	if len(fields) == 8 && (!windowsRelayResetExactObject(fields["previousHead"], "revision", "operation", "digest") ||
		fields["resetProtocol"] == nil) {
		return denied, errWindowsRelayResetPlan
	}
	room, err := windowsRelayPlanJSONObject(fields["room"])
	var offer windowsRelayResetOffer
	if err != nil || len(room) != 2 || json.Unmarshal(enc, &offer) != nil ||
		(len(fields) == 6 && (offer.ResetProtocol != 0 || offer.PreviousHead != nil)) ||
		(len(fields) == 8 && ((offer.ResetProtocol != 4 && offer.ResetProtocol != 5) ||
			offer.PreviousHead == nil || !offer.PreviousHead.valid())) ||
		!windowsRelayPlanString(fields["restoreOperation"], &offer.RestoreOperation) ||
		!windowsRelayLaunchHex(offer.Proposal, 64) || !windowsRelayLaunchHex(offer.PreviousGeneration, 64) ||
		!windowsRelayLaunchHex(offer.Room.VolumeSerial, 8) || !windowsRelayLaunchHex(offer.Room.FileIndex, 16) ||
		(offer.Mode != "new" && offer.Mode != "resume") {
		return denied, errWindowsRelayResetPlan
	}
	if err := qualify(offer); err != nil {
		return denied, errors.Join(errWindowsRelayResetPlan, err)
	}
	return offer, nil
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
