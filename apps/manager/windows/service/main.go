//go:build windows

// Stable Windows launcher/SCM protocol 1. Policy lives in the shared Manager.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$`)

func executable() string {
	p, e := os.Executable()
	if e != nil {
		panic(e)
	}
	p, e = filepath.Abs(p)
	if e != nil {
		panic(e)
	}
	return p
}
func base() string { return filepath.Dir(executable()) }

func windowsManagerBootstrapScript() string {
	return filepath.Join(base(), "bootstrap", "manager", "pawtalkctl")
}

func defaultRoot() string {
	programData, e := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if e != nil {
		panic(e)
	}
	return filepath.Join(programData, "PawTalk")
}
func serviceName(kind, root string) string {
	hash := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(root))))
	return "PawTalk" + map[string]string{"server": "Server", "manager": "Manager"}[kind] + "-" + hex.EncodeToString(hash[:4])
}

func pointer(root, name string) (string, error) {
	data, e := os.ReadFile(filepath.Join(root, "opt", "pawtalk-manager", name+".json"))
	if e != nil {
		return "", e
	}
	var p struct {
		Version string `json:"version"`
	}
	if e = json.Unmarshal(data, &p); e != nil {
		return "", e
	}
	if !versionPattern.MatchString(p.Version) {
		return "", errors.New("invalid Manager pointer")
	}
	return filepath.Join(root, "opt", "pawtalk-manager", "versions", p.Version, "manager", "pawtalkctl"), nil
}

func python(ctx context.Context, script string, args ...string) *exec.Cmd {
	command := exec.CommandContext(ctx, filepath.Join(base(), "runtime", "python.exe"), append([]string{"-B", "-X", "utf8", "-I", script}, args...)...)
	// The GUI tray is not the host protocol executable. Python must always call
	// the companion console host for protection, DPAPI and service commands.
	command.Env = append(os.Environ(), "PAWTALK_MANAGER_HOST="+filepath.Join(base(), "pawtalkctl.exe"), "PYTHONUTF8=1", "PYTHONDONTWRITEBYTECODE=1")
	// Console output still follows the host's pipes/terminal, but the embedded
	// runtime must never create an additional installer console window.
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return command
}

func selected(root string) (string, error) {
	return selectWindowsManagerRuntime(root, windowsManagerSelfTest)
}

func windowsManagerSelfTest(script string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	output, err := python(ctx, script, "--self-test").Output()
	return err == nil && strings.TrimSpace(string(output)) == "PawTalk manager protocol 1 OK"
}

var errWindowsManagerPointerFenced = errors.New("retained Relay recovery evidence requires the installed Windows Manager")

func requireWindowsManagerPointerSelection(root string) error {
	found, err := windowsRetainedRelayRecoveryEvidence(root)
	if err != nil {
		return err
	}
	if found {
		return errWindowsManagerPointerFenced
	}
	return nil
}

func windowsRetainedRelayRecoveryEvidence(root string) (bool, error) {
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	// Match release.has_relay_recovery_evidence in the Python Manager.
	for _, name := range []string{
		"relay-deny-policy-activated-v1.json",
		"relay-deny-policy-v1.json",
		"relay-deny-policy-key-v1",
		"relay-recovery-floor.json",
		"relay-host-authority-cutover-v1.json",
		windowsRelayFloorKeyDirectory,
		windowsRelayFloorLineageFilename,
		"relay-community-only-bridge-v1.json",
		"relay-recovery-provisioned.json",
		"relay-final-checkpoint.sqlite",
		"relay-reset-operation.json",
		"relay-reset-protected-scope.json",
		"relay-reset-community-handoff-v1.json",
		"relay-restore-receipt.json",
		"relay-capacity.key",
		windowsRelayCapacityOperatorIntentFile,
		windowsRelayCapacityRuntimeReboundFile,
		windowsRelayCapacityFirstIntentFile,
		"relay-capacity-policy.journal",
		"relay-capacity-head.journal",
		"relay-capacity-authority-anchor.journal",
	} {
		if _, err := os.Lstat(filepath.Join(control, name)); err == nil {
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("check retained Relay recovery evidence: %w", err)
		}
	}
	// Capacity witness, command and Host identity roots live beside the
	// control directory so a Server backup cannot restore them. Even an empty
	// root is a partial migration and must fence historical Manager selection.
	for _, name := range []string{
		"pawtalk-relay-capacity-witness",
		"pawtalk-relay-capacity-command",
		"pawtalk-relay-capacity-schema",
		"pawtalk-host-identity",
	} {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(control), name)); err == nil {
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("check retained Relay recovery evidence: %w", err)
		}
	}
	return false, nil
}

func selectWindowsManagerRuntime(root string, selfTest func(string) bool) (string, error) {
	if err := requireWindowsManagerPointerSelection(root); err != nil {
		return "", err
	}
	script, e := pointer(root, "current")
	if os.IsNotExist(e) {
		if _, err := os.Stat(filepath.Join(root, "var", "lib", "pawtalk-manager", "installed.json")); os.IsNotExist(err) {
			return windowsManagerBootstrapScript(), nil
		}
	}
	if e == nil && selfTest(script) {
		if err := requireWindowsManagerPointerSelection(root); err != nil {
			return "", err
		}
		return script, nil
	}
	previous, err := pointer(root, "previous")
	if err == nil {
		if err := requireWindowsManagerPointerSelection(root); err != nil {
			return "", err
		}
		if selfTest(previous) {
			if err := requireWindowsManagerPointerSelection(root); err != nil {
				return "", err
			}
			directory := filepath.Join(root, "opt", "pawtalk-manager")
			data, readErr := os.ReadFile(filepath.Join(directory, "previous.json"))
			if readErr == nil {
				_ = os.WriteFile(filepath.Join(directory, ".fallback.json"), data, 0600)
				_ = os.Rename(filepath.Join(directory, ".fallback.json"), filepath.Join(directory, "current.json"))
			}
		}
	}
	return "", errors.New("Manager unavailable; attempted fallback, operation cancelled; server remains independent")
}

func launch(ctx context.Context, root string, args []string, job windows.Handle, stdio bool) error {
	return launchWithObservedJob(ctx, root, args, job, stdio, nil)
}

func launchWithObservedJob(ctx context.Context, root string, args []string, job windows.Handle, stdio bool, onStart func(windows.Handle)) error {
	return launchWithServerFence(ctx, root, args, job, stdio, onStart, 0)
}

func launchWithServerFence(ctx context.Context, root string, args []string, job windows.Handle, stdio bool, onStart func(windows.Handle),
	fence windows.Handle) error {
	recovery := controllerCommand(args) == "run-recovered-community" ||
		controllerCommand(args) == "run-protected-reset-community"
	if recovery != (fence != 0) || recovery && (stdio || job == 0 || len(args) != 2 || !windowsRelayLaunchHex(args[1], 64)) {
		return errWindowsRelayCommunityRecovery
	}
	var inherited windows.Handle
	if recovery {
		var err error
		inherited, err = duplicateWindowsRelayRecoveryFence(fence)
		if err != nil {
			return err
		}
		defer func() {
			if inherited != 0 {
				windows.CloseHandle(inherited)
			}
		}()
		args = append(slices.Clone(args), strconv.FormatUint(uint64(inherited), 10))
	}
	var script string
	var e error
	// Windows UI and services use the same shipped, protected controller. Full
	// Windows updates replace it through the verified installer; a historical
	// shared bundle must not silently put the old settings/update policy back.
	if bootstrapCommand(args) {
		script, e = windowsManagerBootstrapScript(), nil
	} else {
		script, e = selected(root)
	}
	if e != nil {
		return e
	}
	command := python(ctx, script, append([]string{"--root", root}, args...)...)
	if controllerCommand(args) == "tui" && windows.GetCurrentProcessToken().IsElevated() {
		request, done, err := createTerminalEvents(root)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(done)
		defer windows.CloseHandle(request)
		defer windows.SetEvent(done)
		command.Env = append(command.Env, "PAWTALK_TUI_CLOSE_EVENT="+terminalEvent(root, "Close"))
	}
	if stdio {
		command.Stdin = os.Stdin
		command.Stdout = os.Stdout
		command.Stderr = os.Stderr
	}
	if !stdio {
		command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if inherited != 0 {
			command.SysProcAttr.AdditionalInheritedHandles = []syscall.Handle{syscall.Handle(inherited)}
		}
	}
	if !stdio && job != 0 && (recovery || len(args) == 1 && args[0] == "run-server") {
		return runWindowsServerJobCommandObserved(ctx, command, job, func(child windows.Handle) {
			if inherited != 0 {
				windows.CloseHandle(inherited)
				inherited = 0
			}
			if onStart != nil {
				onStart(child)
			}
		})
	}
	if e = command.Start(); e != nil {
		return e
	}
	if job != 0 {
		process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(command.Process.Pid))
		if err == nil {
			err = windows.AssignProcessToJobObject(job, process)
			windows.CloseHandle(process)
		}
		if err != nil {
			_ = command.Process.Kill()
			_ = command.Wait()
			return err
		}
	}
	return command.Wait()
}

type service struct{ kind, root string }

func (s *service) Execute(args []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	var snapshots windowsRelayJobSnapshots
	var recovery windowsRelayRecoveredCommunityLaunch
	command := []string{"run-server"}
	if s.kind == "server" {
		var err error
		recovery.operation, err = windowsRelayRequestedCommunityRecovery(s.root, args)
		if err != nil {
			status <- svc.Status{State: svc.StartPending, WaitHint: 30000}
			return false, 1
		}
		postreset, resetErr := windowsRelayRequestedProtectedCommunity(s.root, args)
		if resetErr != nil || postreset != "" && recovery.operation != "" {
			status <- svc.Status{State: svc.StartPending, WaitHint: 30000}
			return false, 1
		}
		if postreset != "" {
			recovery.operation, recovery.postreset = postreset, true
		}
		if recovery.operation != "" {
			if recovery.postreset {
				command = []string{"run-protected-reset-community", recovery.operation}
			} else {
				command = []string{"run-recovered-community", recovery.operation}
			}
		}
	}
	return s.executeWithJobSnapshots(args, requests, status, func(ctx context.Context, root string, job windows.Handle) error {
		return launchWithServerFence(ctx, root, command, job, false, func(child windows.Handle) {
			snapshots.start(ctx, root, child, job)
		}, recovery.fence)
	}, runWindowsRelayParkWrapper, &snapshots, acquireWindowsRelayRegistration, &recovery)
}

func (s *service) execute(args []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status,
	runServer func(context.Context, string, windows.Handle) error,
	park func(context.Context, string, string, func()) error,
) (specific bool, code uint32) {
	return s.executeWithJobSnapshots(args, requests, status, runServer, park, &windowsRelayJobSnapshots{}, nil, nil)
}

func (s *service) executeWithJobSnapshots(args []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status,
	runServer func(context.Context, string, windows.Handle) error,
	park func(context.Context, string, string, func()) error,
	snapshots *windowsRelayJobSnapshots,
	acquireRegistration func(context.Context, string) (*windowsRelayRegistrationLease, error),
	recovery *windowsRelayRecoveredCommunityLaunch,
) (specific bool, code uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: 30000}
	var registration *windowsRelayRegistrationLease
	if s.kind == "server" {
		name, err := windowsRelayRequestedPark(s.root, args)
		if err != nil {
			return false, 1
		}
		if name != "" {
			return executeWindowsRelayPark(s.root, name, requests, status, park)
		}
		if acquireRegistration != nil {
			registration, err = acquireRegistration(context.Background(), s.root)
			if err != nil {
				return false, 1
			}
			defer registration.close()
		}
		if recovery != nil && recovery.operation != "" {
			open := openWindowsRelayRecoveredCommunityFence
			if recovery.postreset {
				open = openWindowsRelayProtectedCommunityFence
			}
			fence, closeScope, err := open(s.root, recovery.operation)
			if err != nil {
				return false, 1
			}
			recovery.fence = fence
			defer closeScope()
		} else {
			fence, err := openWindowsRelayCommunityFence(s.root)
			if err != nil {
				return false, 1
			}
			if fence != 0 {
				// Keep the shared launch fence until after the Job has closed.
				defer windows.CloseHandle(fence)
			}
		}
	}
	job, e := windows.CreateJobObject(nil, nil)
	if e != nil {
		return false, 1
	}
	defer windows.CloseHandle(job)
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, e = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); e != nil {
		return false, 1
	}
	if registration != nil {
		// Do not hold registration across the child's runtime or SCM Stop.
		// Enrollment separately requires a live snapshot of this wrapper's Job.
		if err := registration.close(); err != nil {
			return false, 1
		}
	}
	if s.kind == "server" {
		defer func() {
			if err := drainWindowsServerJob(job, 9*time.Second); err != nil {
				code = 1
			}
		}()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer snapshots.close()
	var resident *windowsRelayResident
	if s.kind == "manager" {
		resident = openWindowsRelayResident(ctx, s.root)
		if resident != nil {
			defer resident.close()
		}
	}
	stopFile := filepath.Join(s.root, "var", "log", "pawtalk", "stop-server")
	if s.kind == "server" {
		_ = os.Remove(stopFile)
	}
	done := make(chan error, 1)
	go func() {
		if s.kind == "server" {
			done <- runServer(ctx, s.root, job)
			return
		}
		updates := time.NewTicker(10 * time.Minute)
		defer updates.Stop()
		health := time.NewTicker(time.Minute)
		defer health.Stop()
		checks := desktopCheckRequests(ctx, s.root)
		_ = launch(ctx, s.root, []string{"health"}, job, false)
		_ = launch(ctx, s.root, []string{"periodic"}, job, false)
		lastCheck := time.Now()
		for {
			select {
			case <-ctx.Done():
				done <- nil
				return
			case <-updates.C:
				_ = launch(ctx, s.root, []string{"periodic"}, job, false)
				lastCheck = time.Now()
			case <-checks:
				if time.Since(lastCheck) > 30*time.Second {
					_ = launch(ctx, s.root, []string{"periodic"}, job, false)
					lastCheck = time.Now()
				}
			case <-health.C:
				_ = launch(ctx, s.root, []string{"health"}, job, false)
			}
		}
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case <-done:
			return false, 1
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 30000}
				var managedStop *windowsRelayManagedLaunch
				if s.kind == "server" {
					_ = os.WriteFile(stopFile, []byte("stop"), 0600)
				} else {
					if resident != nil {
						managedStop = resident.owner.beginShutdown()
					}
					cancel()
				}
				deadline := time.NewTimer(20 * time.Second)
				defer deadline.Stop()
				select {
				case err := <-done:
					if s.kind == "server" && err != nil {
						return false, 1
					}
				case <-deadline.C:
					cancel()
					if s.kind == "server" || managedStop != nil {
						// A timeout is not a positive drain acknowledgement.
						return false, 1
					}
					return false, 0
				}
				if managedStop != nil {
					select {
					case <-managedStop.done:
						if state, err := managedStop.wait(context.Background()); state != windowsRelayManagedStopDrained || err != nil {
							return false, 1
						}
					case <-deadline.C:
						return false, 1
					}
				}
				return false, 0
			}
		}
	}
}

func control(action, root string) (result error) {
	pieces := strings.SplitN(action, "-", 2)
	if len(pieces) != 2 || (pieces[1] != "server" && pieces[1] != "manager") {
		return errors.New("invalid service operation")
	}
	kind := pieces[1]
	var checkedCommunityStart bool
	if kind == "server" {
		switch pieces[0] {
		case "install", "start", "stop", "uninstall":
			if err := requireWindowsOrdinaryServerAdmission(root); err != nil {
				return errors.Join(errWindowsRelayManagedControl, err)
			}
			registration, err := acquireWindowsRelayRegistration(context.Background(), root)
			if err != nil {
				// Preserve idempotent legacy cleanup if both the enrollment
				// record and the Server registration are absent.
				if errors.Is(err, errWindowsRelayRegistrationMissing) && (pieces[0] == "stop" || pieces[0] == "uninstall") &&
					requireWindowsOrdinaryServerAdmission(root) == nil && !serviceExists("server", root) {
					return nil
				}
				return err
			}
			defer func() { result = errors.Join(result, registration.close()) }()
			if err := requireWindowsOrdinaryServerAdmission(root); err != nil {
				return errors.Join(errWindowsRelayManagedControl, err)
			}
			if pieces[0] == "start" {
				checkedCommunityStart, err = prepareWindowsOrdinaryServerStart(root, windowsCommunityStartPreflight)
				if err != nil {
					return err
				}
			}
		}
	}
	if pieces[0] == "install" {
		programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
		if err != nil {
			return err
		}
		absolute, err := filepath.Abs(root)
		if err != nil {
			return err
		}
		if !strings.EqualFold(filepath.Dir(absolute), programData) {
			return errors.New("service data root must be a direct child of protected ProgramData")
		}
	}
	name := serviceName(kind, root)
	connection, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer connection.Disconnect()
	s, e := connection.OpenService(name)
	if pieces[0] == "install" {
		if e == nil {
			defer s.Close()
			cfg, err := s.Config()
			if err != nil {
				return err
			}
			if !strings.HasPrefix(strings.ToLower(cfg.BinaryPathName), strings.ToLower(syscall.EscapeArg(executable())+" --service ")) {
				return errors.New("service ownership mismatch")
			}
			if kind == "server" {
				if cfg.SidType == windows.SERVICE_SID_TYPE_NONE {
					status, err := s.Query()
					if err != nil {
						return err
					}
					if status.State == svc.Stopped {
						absoluteRoot, err := filepath.Abs(root)
						if err != nil || verifyWindowsServerSCMRegistration(cfg, executable(), absoluteRoot) != nil {
							return errWindowsRelayServiceConfiguration
						}
						return enableWindowsServerServiceSID(s)
					}
				}
			}
			return nil
		}
		if !errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return e
		}
		account := ""
		if kind == "server" {
			account = "NT AUTHORITY\\LocalService"
		}
		s, e = connection.CreateService(name, executable(), mgr.Config{StartType: mgr.StartAutomatic, ServiceStartName: account, DisplayName: "PawTalk " + kind, Description: "PawTalk permanent server / maintenance"}, "--service", kind, root)
		if e != nil {
			return e
		}
		defer s.Close()
		if kind == "server" {
			if e = enableWindowsServerServiceSID(s); e != nil {
				_ = s.Delete()
				return e
			}
		}
		if e = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 10 * time.Second}, {Type: mgr.ServiceRestart, Delay: 30 * time.Second}, {Type: mgr.ServiceRestart, Delay: time.Minute}}, 86400); e != nil {
			return e
		}
		return s.SetRecoveryActionsOnNonCrashFailures(true)
	}
	if errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) && (pieces[0] == "uninstall" || pieces[0] == "stop") {
		return nil
	}
	if errors.Is(e, windows.ERROR_SERVICE_MARKED_FOR_DELETE) && (pieces[0] == "uninstall" || pieces[0] == "stop") {
		return awaitServiceRemoval(connection, name)
	}
	if e != nil {
		return e
	}
	if pieces[0] == "uninstall" {
		err := s.Delete()
		_ = s.Close() // Holding our handle itself prevents SCM from removing it.
		if err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return err
		}
		return awaitServiceRemoval(connection, name)
	}
	defer s.Close()
	switch pieces[0] {
	case "status":
		status, err := s.Query()
		if err != nil {
			return err
		}
		if status.State != svc.Running {
			return errors.New("service stopped")
		}
		return nil
	case "start":
		if checkedCommunityStart {
			// Preflight only authorizes the current host's controller. Confirm
			// SCM would run that host for this root before changing the service.
			config, err := s.Config()
			if err != nil {
				return errors.Join(errWindowsCommunityStartUnverified, err)
			}
			absoluteRoot, err := filepath.Abs(root)
			if err != nil {
				return err
			}
			if err := verifyWindowsServerSCMRegistration(config, executable(), absoluteRoot); err != nil {
				return errors.Join(errWindowsCommunityStartUnverified, err)
			}
		}
		if err := windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_AUTO_START, windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil); err != nil {
			return err
		}
		status, err := s.Query()
		if err != nil {
			return err
		}
		if status.State == svc.Running || status.State == svc.StartPending {
			return nil
		}
		return s.Start()
	case "stop":
		// SCM cannot cancel queued recovery actions. Disable before a consistent
		// backup/restore, then re-enable only when start is explicitly requested.
		if err := windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_DISABLED, windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil); err != nil {
			return err
		}
		// SERVICE_STOPPED may precede process teardown. Wait for the old host
		// to release Python/runtime files before a reinstall replaces its tree.
		var process *serviceProcess
		defer func() {
			if process != nil {
				process.close()
			}
		}()
		query := func() (svc.Status, error) {
			status, err := s.Query()
			if err == nil && process == nil && status.ProcessId != 0 {
				process, err = observeServiceProcess(status.ProcessId)
			}
			return status, err
		}
		if err := waitServiceStopped(query, func() error { _, err := s.Control(svc.Stop); return err }, 40*time.Second); err != nil {
			return err
		}
		if process == nil {
			return nil
		}
		return process.wait(10 * time.Second)
	}
	return errors.New("unknown service action")
}

func enableWindowsServerServiceSID(service *mgr.Service) error {
	if service == nil {
		return errWindowsRelayServiceConfiguration
	}
	sidType := uint32(windows.SERVICE_SID_TYPE_UNRESTRICTED)
	if err := windows.ChangeServiceConfig2(service.Handle, windows.SERVICE_CONFIG_SERVICE_SID_INFO,
		(*byte)(unsafe.Pointer(&sidType))); err != nil {
		return err
	}
	config, err := service.Config()
	if err != nil || config.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED {
		return errors.Join(errWindowsRelayServiceConfiguration, err)
	}
	return nil
}

func waitServiceStopped(query func() (svc.Status, error), stop func() error, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	requested := false
	for {
		status, err := query()
		if err != nil {
			return err
		}
		if status.State == svc.Stopped {
			return nil
		}
		// SCM rejects controls during startup and pending transitions. A freshly
		// started legacy service must reach an accepting state before migration.
		if !requested && (status.State == svc.Running || status.State == svc.Paused) && status.Accepts&svc.AcceptStop != 0 {
			err = stop()
			if err == nil {
				requested = true
			} else if !errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return err
			}
		}
		if !time.Now().Before(deadline) {
			return errors.New("service stop timed out")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func awaitServiceRemoval(connection *mgr.Mgr, name string) error {
	return waitServiceGone(func() error {
		service, err := connection.OpenService(name)
		if err == nil {
			_ = service.Close()
		}
		return err
	}, 40*time.Second)
}

func waitServiceGone(probe func() error, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := probe()
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		if err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("service deletion timed out")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func verify(args []string) error {
	if len(args) != 0 {
		return errors.New("verification uses a private stdin pipe")
	}
	var value struct {
		PublicKey string
		Payload   []byte
		Signature []byte
	}
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 65537))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&value); e != nil {
		return e
	}
	var extra any
	if e := decoder.Decode(&extra); e != io.EOF {
		return errors.New("trailing verification data")
	}
	if len(value.PublicKey) > 8192 || len(value.Payload) > 16384 || len(value.Signature) != ed25519.SignatureSize {
		return errors.New("invalid verification input")
	}
	block, _ := pem.Decode([]byte(value.PublicKey))
	if block == nil {
		return errors.New("invalid public key")
	}
	public, e := x509.ParsePKIXPublicKey(block.Bytes)
	if e != nil {
		return e
	}
	ed, ok := public.(ed25519.PublicKey)
	if !ok {
		return errors.New("Ed25519 required")
	}
	if !ed25519.Verify(ed, value.Payload, value.Signature) {
		return errors.New("invalid signature")
	}
	return nil
}

func main() {
	if len(os.Args) == 5 && os.Args[1] == "--desktop-broker" {
		if desktopBroker(os.Args[2], os.Args[3], os.Args[4]) != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--desktop-check" {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]bool{"accepted": signalDesktopCheck(os.Args[2])})
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--desktop-status" {
		_ = json.NewEncoder(os.Stdout).Encode(desktopStatus(os.Args[2]))
		return
	}
	if code, handled := installerCommand(os.Args[1:]); handled {
		os.Exit(code)
	}
	if isTrayExecutable() {
		os.Exit(trayMain(os.Args[1:]))
	}
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "--elevate" {
		quoted := make([]string, 0, len(args)-1)
		for _, arg := range args[1:] {
			quoted = append(quoted, syscall.EscapeArg(arg))
		}
		verb, _ := windows.UTF16PtrFromString("runas")
		file, _ := windows.UTF16PtrFromString(executable())
		parameters, _ := windows.UTF16PtrFromString(strings.Join(quoted, " "))
		if e := windows.ShellExecute(0, verb, file, parameters, nil, windows.SW_SHOWNORMAL); e != nil {
			fmt.Fprintln(os.Stderr, "Unable to elevate Manager:", e)
			os.Exit(1)
		}
		return
	}
	pause := len(args) > 0 && args[0] == "--pause"
	if pause {
		args = args[1:]
	}
	var err error
	if len(args) > 0 && args[0] == "verify" {
		err = verify(args[1:])
	} else if len(args) == 1 && (args[0] == "seal-credential" || args[0] == "unseal-credential") {
		err = credentialCommand(args[0] == "unseal-credential")
	} else if len(args) == 2 && args[0] == "validate-install-removal" {
		err = validateInstallRemoval(args[1])
	} else if len(args) == 2 && args[0] == "purge-data" {
		err = purgeData(args[1])
	} else if len(args) == 2 && args[0] == "uninstall-services" {
		err = uninstallServices(args[1])
	} else if len(args) == 2 && args[0] == "protect" {
		err = protectRoot(args[1])
	} else if len(args) == 2 && args[0] == "close-tray" {
		err = closeTray(args[1])
	} else if len(args) == 2 && args[0] == "protect-install" {
		err = protectInstall(args[1])
	} else if len(args) == 2 && args[0] == "secure-tree" {
		err = secureTree(args[1])
	} else if len(args) == 2 && args[0] == "publish-desktop-status" {
		err = publishDesktopStatus(args[1], os.Stdin)
	} else if len(args) == 2 && args[0] == "relay-runtime-status" {
		var observation string
		observation, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayObserveRuntime, "")
		if err == nil {
			_, err = fmt.Fprintln(os.Stdout, observation)
		}
	} else if len(args) == 2 && args[0] == "relay-operations-status" {
		var observation string
		observation, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayObserveOperations, "")
		if err == nil {
			_, err = fmt.Fprintln(os.Stdout, observation)
		}
	} else if len(args) == 2 && args[0] == "relay-operator-native" {
		var input []byte
		input, err = io.ReadAll(io.LimitReader(os.Stdin, windowsRelayOperatorCommandLimit+1))
		if err == nil {
			var result string
			result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayAssignOperator, string(input))
			if err == nil {
				_, err = fmt.Fprintln(os.Stdout, result)
			}
		}
	} else if len(args) == 2 && args[0] == "relay-capacity-prepare-native" {
		var input []byte
		input, err = io.ReadAll(io.LimitReader(os.Stdin, windowsRelayOperatorCommandLimit+1))
		if err == nil {
			var result string
			result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayPrepareCapacity, string(input))
			if err == nil {
				_, err = fmt.Fprintln(os.Stdout, result)
			}
		}
	} else if len(args) == 2 && (args[0] == "relay-community-disclosure-arm-native" ||
		args[0] == "relay-community-disclosure-migrate-native") {
		var input []byte
		input, err = io.ReadAll(io.LimitReader(os.Stdin, 1025))
		if err == nil {
			var result string
			result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayArmCommunityDisclosure, string(input))
			if err == nil {
				_, err = fmt.Fprintln(os.Stdout, result)
			}
		}
	} else if len(args) == 2 && args[0] == "relay-community-disclosure-bundle-native" {
		var result string
		result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayReadCommunityDisclosureBundle, "")
		if err != nil {
			err = errors.New(string(windowsCommunityDisclosureBundleTransportFailed))
		} else if bundle, reason := windowsCommunityDisclosureBundleCLIResult(result); reason != "" {
			err = errors.New(string(reason))
		} else {
			_, err = fmt.Fprintln(os.Stdout, bundle)
		}
	} else if len(args) == 2 && (args[0] == "relay-preaccept-migrate-native" ||
		args[0] == "relay-decision-migrate-native" || args[0] == "relay-successor-prekey-migrate-native") {
		action := windowsRelayMigratePreaccept
		if args[0] == "relay-decision-migrate-native" {
			action = windowsRelayMigrateDecision
		} else if args[0] == "relay-successor-prekey-migrate-native" {
			action = windowsRelayMigrateSuccessorPrekey
		}
		var result string
		result, err = requestWindowsRelayRecoveryAction(args[1], action, "")
		if err == nil {
			_, err = fmt.Fprintln(os.Stdout, result)
		}
	} else if len(args) == 2 && args[0] == "relay-capacity-continue-native" {
		var input []byte
		input, err = io.ReadAll(io.LimitReader(os.Stdin, windowsRelayOperatorCommandLimit+1))
		if err == nil {
			var result string
			result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayContinueCapacity, string(input))
			if err == nil {
				_, err = fmt.Fprintln(os.Stdout, result)
			}
		}
	} else if len(args) == 2 && args[0] == "relay-capacity-select-plan-native" {
		var input []byte
		input, err = io.ReadAll(io.LimitReader(os.Stdin, windowsRelayCapacitySelectCommandLimit+1))
		if err == nil {
			var result string
			result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelaySelectCapacityPlan, string(input))
			if err == nil {
				_, err = fmt.Fprintln(os.Stdout, result)
			}
		}
	} else if len(args) == 2 && args[0] == "relay-capacity-commit-first-policy-native" {
		var input []byte
		input, err = io.ReadAll(io.LimitReader(os.Stdin, windowsRelayOperatorCommandLimit+1))
		if err == nil {
			var result string
			result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayCommitFirstCapacityPolicy, string(input))
			if err == nil {
				_, err = fmt.Fprintln(os.Stdout, result)
			}
		}
	} else if len(args) == 2 && args[0] == "relay-capacity-begin-first-open-native" {
		var input []byte
		input, err = io.ReadAll(io.LimitReader(os.Stdin, windowsRelayOperatorCommandLimit+1))
		if err == nil {
			var result string
			result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayBeginFirstCapacityOpen, string(input))
			if err == nil {
				_, err = fmt.Fprintln(os.Stdout, result)
			}
		}
	} else if len(args) == 2 && args[0] == "relay-capacity-commit-successor-policy-native" {
		var input []byte
		input, err = io.ReadAll(io.LimitReader(os.Stdin, windowsRelayOperatorCommandLimit+1))
		if err == nil {
			var result string
			result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayCommitSuccessorCapacityPolicy, string(input))
			if err == nil {
				_, err = fmt.Fprintln(os.Stdout, result)
			}
		}
	} else if len(args) == 2 && args[0] == "relay-capacity-begin-successor-open-native" {
		var input []byte
		input, err = io.ReadAll(io.LimitReader(os.Stdin, windowsRelayOperatorCommandLimit+1))
		if err == nil {
			var result string
			result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayBeginSuccessorCapacityOpen, string(input))
			if err == nil {
				_, err = fmt.Fprintln(os.Stdout, result)
			}
		}
	} else if len(args) == 2 && args[0] == "relay-capacity-cutover-status" {
		var result string
		result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayObserveCapacityCutover, "")
		if err == nil {
			_, err = fmt.Fprintln(os.Stdout, result)
		}
	} else if len(args) == 2 && args[0] == "relay-intake-native" {
		var input []byte
		input, err = io.ReadAll(io.LimitReader(os.Stdin, windowsRelayInventoryCursorLimit+1))
		if err == nil {
			var result string
			result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayControlIntake, string(input))
			if err == nil {
				_, err = fmt.Fprintln(os.Stdout, result)
			}
		}
	} else if len(args) == 2 && args[0] == "relay-grant-inventory-native" {
		var cursor []byte
		cursor, err = io.ReadAll(io.LimitReader(os.Stdin, windowsRelayInventoryCursorLimit+1))
		if err == nil && !validWindowsRelayInventoryCursor(string(cursor)) {
			err = errWindowsRelayRecoveryOperator
		}
		if err == nil {
			var page string
			page, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayObserveInventory, string(cursor))
			if err == nil {
				_, err = fmt.Fprintln(os.Stdout, page)
			}
		}
	} else if len(args) == 2 && args[0] == "relay-reset-proposal" {
		var proposal string
		proposal, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayReadResetProposal, "")
		if err == nil {
			_, err = fmt.Fprintln(os.Stdout, proposal)
		}
	} else if len(args) == 2 && args[0] == "relay-reset-progress-protected" {
		var progress string
		progress, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayReadProtectedResetProgress, "")
		if err == nil {
			_, err = fmt.Fprintln(os.Stdout, progress)
		}
	} else if len(args) == 3 && args[0] == "relay-reset-confirm-protected" && args[2] == "--yes" {
		var input []byte
		input, err = io.ReadAll(io.LimitReader(os.Stdin, windowsRelayOperatorCommandLimit+1))
		if err == nil {
			var result string
			result, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayConfirmProtectedReset, string(input))
			if err == nil {
				_, err = fmt.Fprintln(os.Stdout, result)
			}
		}
	} else if len(args) == 2 && args[0] == "start-recovered-community" {
		err = startWindowsRelayRecoveredCommunity(args[1])
	} else if len(args) == 3 && args[0] == "select-recovered-community" {
		err = selectWindowsRelayRecoveredCommunity(context.Background(), args[1], args[2])
	} else if len(args) == 3 && args[0] == "publish-retired-relay-room" {
		err = publishWindowsRetiredRelayRoom(context.Background(), args[1], args[2])
	} else if len(args) == 4 && args[0] == "recover-relay-room" && args[3] == "--yes" {
		err = requestWindowsRelayRecovery(args[1], args[2])
		if err == nil {
			err = json.NewEncoder(os.Stdout).Encode(map[string]string{"status": "selected", "checkpointOperation": args[2]})
		}
	} else if len(args) == 3 && args[0] == "checkpoint-relay-room" && args[2] == "--yes" {
		var operation string
		operation, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayCaptureRoom, "")
		if operation != "" {
			status := "published"
			if err != nil {
				status = "retired"
			}
			err = errors.Join(err, json.NewEncoder(os.Stdout).Encode(map[string]string{"status": status, "checkpointOperation": operation}))
		}
	} else if len(args) == 4 && args[0] == "publish-relay-room-checkpoint" && args[3] == "--yes" {
		var operation string
		operation, err = requestWindowsRelayRecoveryAction(args[1], windowsRelayPublishRoom, args[2])
		if err == nil {
			err = json.NewEncoder(os.Stdout).Encode(map[string]string{"status": "published", "checkpointOperation": operation})
		}
	} else if len(args) == 3 && args[0] == "--console-service" && (args[1] == "server" || args[1] == "manager") {
		requests := make(chan svc.ChangeRequest, 1)
		status := make(chan svc.Status, 8)
		done := make(chan uint32, 1)
		go func() { _, code := (&service{args[1], args[2]}).Execute(nil, requests, status); done <- code }()
		go func() { _, _ = bufio.NewReader(os.Stdin).ReadByte(); requests <- svc.ChangeRequest{Cmd: svc.Stop} }()
		if code := <-done; code != 0 {
			err = errors.New("foreground service exited")
		}
	} else if len(args) == 3 && args[0] == "--service" {
		err = svc.Run(serviceName(args[1], args[2]), &service{args[1], args[2]})
	} else if len(args) == 2 && (strings.HasSuffix(args[0], "-server") || strings.HasSuffix(args[0], "-manager")) {
		err = control(args[0], args[1])
	} else {
		root := defaultRoot()
		if len(args) >= 2 && args[0] == "--root" {
			root = args[1]
			args = args[2:]
		} else {
			switch controllerCommand(args) {
			case "tui", "relay-grant-inventory":
				root = registeredDataRoot(root)
			}
		}
		err = launch(context.Background(), root, args, 0, true)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "PawTalk operation failed:", err)
	}
	if pause {
		fmt.Print("Press Enter to close / Нажмите Enter для закрытия: ")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	if err != nil {
		os.Exit(1)
	}
}
