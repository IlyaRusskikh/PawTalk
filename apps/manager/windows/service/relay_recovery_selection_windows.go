package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

var errWindowsRelayRecoverySelection = errors.New("Windows Relay recovery selection could not be verified")

// Internal host operation. Only LocalSystem can read the enrolled fence and
// keep it across the stopped service check, detached proof and pointer commit.
func selectWindowsRelayRecoveredCommunity(ctx context.Context, root, operation string) error {
	return withWindowsRelayRecoveryWorker(ctx, root, operation, "--select-recovered-room", func(ctx context.Context, root string, command *exec.Cmd) error {
		request, err := newWindowsRelayInstalledPlanRequest(root)
		if err != nil {
			return err
		}
		return exchangeWindowsRelayRecoverySelection(command, request, func(offer windowsRelaySelectionOffer, manifest []byte) error {
			return verifyWindowsRelaySelectionOffer(ctx, request, offer, manifest)
		})
	})
}

func publishWindowsRetiredRelayRoom(ctx context.Context, root, operation string) error {
	return withWindowsRelayRecoveryWorker(ctx, root, operation, "--publish-retired-room", func(_ context.Context, _ string, command *exec.Cmd) error {
		var output windowsRelayPlanOutput
		command.Stdout = &output
		command.WaitDelay = time.Second
		if err := command.Run(); err != nil || output.data.String() != "pawtalk-windows-recovery-pair-v1\n" {
			return errors.Join(errWindowsRelayRecoverySelection, err)
		}
		return nil
	})
}

func withWindowsRelayRecoveryWorker(ctx context.Context, root, operation, action string,
	run func(context.Context, string, *exec.Cmd) error) error {
	root, local := windowsRelayLocalLaunchPath(root)
	if !local || !windowsRelayLaunchHex(operation, 32) || !windowsRelayExistingParkRoot(root) {
		return errWindowsRelayRecoverySelection
	}
	system, err := localWindowsRelaySystem()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 310*time.Second)
	defer cancel()
	return withStoppedWindowsRelayRecovery(ctx, root, system, func(fence windows.Handle) error {
		return withShippedWindowsRelayWorker(base(), func(script string, env []string) error {
			inherited, err := duplicateWindowsRelayRecoveryFence(fence)
			if err != nil {
				return err
			}
			defer windows.CloseHandle(inherited)
			command := python(ctx, script, action, root, operation, strconv.FormatUint(uint64(inherited), 10))
			command.Dir, command.Env = base(), env
			command.SysProcAttr.AdditionalInheritedHandles = []syscall.Handle{syscall.Handle(inherited)}
			return run(ctx, root, command)
		})
	})
}

func withStoppedWindowsRelayRecovery(ctx context.Context, root string, system *windows.SID, use func(windows.Handle) error) error {
	registration, err := acquireWindowsRelayRegistration(ctx, root)
	if err != nil {
		return err
	}
	defer registration.close()
	serviceSID, err := windowsRelayParkServiceSID(root)
	if err != nil {
		return err
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	launcher := executable()
	if _, err := stoppedWindowsRelayParkConfig(service, launcher, root); err != nil {
		return err
	}
	enrollment, fence, err := openWindowsRelayEnrolledPark(root, system, serviceSID)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(enrollment)
	defer windows.CloseHandle(fence)
	if _, err := stoppedWindowsRelayParkConfig(service, launcher, root); err != nil {
		return err
	}
	// Python holds Manager operation.lock. Release the registration interlock
	// before entering it. All enrolled Server launch lanes still need the fence.
	if err := registration.close(); err != nil {
		return err
	}
	return use(fence)
}

type windowsRelaySelectionOffer struct {
	Plan            json.RawMessage `json:"plan"`
	SourceVolume    string          `json:"sourceVolume"`
	Volume          string          `json:"volume"`
	Token           string          `json:"token"`
	Operation       string          `json:"operation"`
	AuthorityDigest string          `json:"authorityDigest"`
	SQLiteDigest    string          `json:"sqliteDigest"`
	Revision        int64           `json:"revision"`
}

func exchangeWindowsRelayRecoverySelection(command *exec.Cmd, request windowsRelayInstalledPlanRequest,
	verify func(windowsRelaySelectionOffer, []byte) error) error {
	input, err := command.StdinPipe()
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := command.StdoutPipe()
	if err != nil {
		return err
	}
	defer output.Close()
	if err := command.Start(); err != nil {
		return err
	}
	defer func() {
		if command.ProcessState == nil {
			command.Process.Kill()
			command.Wait()
		}
	}()
	requestJSON, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if err := writeWindowsRelayWorkerFrame(input, requestJSON); err != nil {
		return err
	}
	encoded, err := readWindowsRelayWorkerFrame(output)
	if err != nil {
		return errors.Join(errWindowsRelayRecoverySelection, err)
	}
	fields, err := windowsRelayPlanJSONObject(encoded)
	if err != nil || len(fields) != 8 {
		return errors.Join(errWindowsRelayRecoverySelection, err)
	}
	var offer windowsRelaySelectionOffer
	if err := json.Unmarshal(encoded, &offer); err != nil {
		return errors.Join(errWindowsRelayRecoverySelection, err)
	}
	var length uint32
	if err := binary.Read(output, binary.BigEndian, &length); err != nil || length == 0 || length > windowsRelayRecoveryManifestLimit {
		return errors.Join(errWindowsRelayRecoverySelection, err)
	}
	manifest := make([]byte, length)
	if _, err := io.ReadFull(output, manifest); err != nil {
		return errors.Join(errWindowsRelayRecoverySelection, err)
	}
	if err := verify(offer, manifest); err != nil {
		// Let the worker remove its staging file before this operation returns.
		if writeWindowsRelayWorkerFrame(input, []byte("denied")) == nil {
			input.Close()
			var trailing [1]byte
			if count, readErr := output.Read(trailing[:]); count == 0 && readErr == io.EOF {
				command.Wait()
			}
		}
		return err
	}
	if err := writeWindowsRelayWorkerFrame(input, []byte("verified")); err != nil {
		return err
	}
	input.Close()
	var trailing [1]byte
	if count, err := output.Read(trailing[:]); count != 0 || err != io.EOF {
		return errors.Join(errWindowsRelayRecoverySelection, err)
	}
	return command.Wait()
}

func verifyWindowsRelaySelectionOffer(ctx context.Context, request windowsRelayInstalledPlanRequest, offer windowsRelaySelectionOffer, manifest []byte) error {
	reply, err := decodeWindowsRelayInstalledPlan(request, offer.Plan)
	if err != nil || !validWindowsRelayPlanVolume(reply.Project, offer.SourceVolume) ||
		!validWindowsRelayPlanVolume(reply.Project, offer.Volume) || offer.Volume == offer.SourceVolume || offer.Volume == reply.Project ||
		(reply.Volume != offer.SourceVolume && reply.Volume != offer.Volume) || offer.Revision <= 0 ||
		!windowsRelayLaunchHex(offer.Token, 64) || !windowsRelayLaunchHex(offer.Operation, 64) ||
		!windowsRelayLaunchHex(offer.AuthorityDigest, 64) || !windowsRelayLaunchHex(offer.SQLiteDigest, 64) {
		return errors.Join(errWindowsRelayRecoverySelection, err)
	}
	journal, err := pinWindowsRelayEnrollmentJournal(request.Root, false)
	if err != nil {
		return err
	}
	defer journal.close()
	if err := requireWindowsRelayCompletedEnrollment(journal, reply.Project); err != nil {
		return err
	}
	plan, err := qualifyWindowsRelayInstalledPlan(request.Root, reply, windowsRelayRegistrationAnchorSecurity, windowsRelayPlanDataOwnerSecurity)
	if err != nil {
		return err
	}
	if reply.Volume == offer.Volume {
		operation, err := windowsRelayCommunityRecoveryOperation(request.Root)
		if err != nil || operation != offer.Token {
			return errors.Join(errWindowsRelayRecoverySelection, err)
		}
		plan.dataDir = filepath.Join(filepath.Dir(plan.dataDir), offer.SourceVolume)
	}
	stage := filepath.Join(request.Root, "var", "lib", "pawtalk-manager", "relay-select-"+request.Nonce+".sqlite")
	snapshot, parents, err := pinWindowsRelayPlanFile(stage, windowsRelayRegistrationAnchorSecurity)
	if err != nil {
		return err
	}
	defer parents.close()
	defer snapshot.Close()
	candidate := filepath.Join(filepath.Dir(plan.dataDir), offer.Volume)
	return verifyWindowsRelayRecoveryCandidate(ctx, plan, candidate, windowsRelayRecoveryVerification{
		archiveSQLite: snapshot.Name(), restoreOperation: offer.Token, revision: offer.Revision, operation: offer.Operation,
		authorityDigest: offer.AuthorityDigest, sqliteDigest: offer.SQLiteDigest, manifest: manifest,
	})
}
