package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var errWindowsRelayEnrollmentAuthority = errors.New("Windows Relay enrollment authority is not current")

// The resident LocalSystem owner supplies an intent from current installed
// authority and keeps its authorization valid for the duration of the call.
// A repeated intent can finish registration after the drained Job and
// protected launch fence are both recorded. Earlier interruptions remain
// closed since the exact previous Job cannot be recovered from its PID.
func enrollWindowsRelayRegistration(ctx context.Context, root string, intent windowsRelayEnrollmentJournalIdentity, authorized func() bool) (result error) {
	authorizedNow := func() bool { return ctx.Err() == nil && authorized != nil && authorized() }
	root, ok := windowsRelayLocalLaunchPath(root)
	if !ok || !windowsRelayExistingParkRoot(root) || !authorizedNow() || intent.WrapperPID != 0 || intent.WrapperCreated != 0 {
		return errWindowsRelayEnrollmentAuthority
	}
	if _, err := localWindowsRelaySystem(); err != nil {
		return err
	}
	lease, err := acquireWindowsRelayRegistration(ctx, root)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lease.close()) }()
	if !authorizedNow() {
		return errWindowsRelayEnrollmentAuthority
	}
	if err := resumeWindowsRelayEnrollmentFinish(root, intent, authorizedNow); !errors.Is(err, errWindowsRelayEnrollmentJournalAbsent) {
		return err
	}
	if err := requireWindowsOrdinaryServerAdmission(root); err != nil {
		return err
	}
	if _, err := windows.GetFileAttributes(wide(windowsRelayParkFencePath(root))); !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return errors.Join(errWindowsRelayEnrollmentInvalid, err)
	}
	observationCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	previous, err := observeRegisteredWindowsRelayJob(observationCtx, root)
	cancel()
	if err != nil {
		return err
	}
	defer previous.close()
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(previous.wrapper, &created, &exited, &kernel, &user); err != nil {
		return err
	}
	intent.WrapperPID = previous.wrapperPID
	intent.WrapperCreated = uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	if !intent.valid() || !authorizedNow() {
		return errWindowsRelayEnrollmentAuthority
	}
	journal, err := pinWindowsRelayEnrollmentJournal(root, true)
	if err != nil {
		return err
	}
	defer journal.close()
	if _, err := journal.read(intent); !errors.Is(err, errWindowsRelayEnrollmentJournalAbsent) {
		return errors.Join(errWindowsRelayEnrollmentJournalTransition, err)
	}

	launcher := executable()
	paths, err := pinWindowsRelayLaunchDirectories(filepath.Dir(launcher))
	if err != nil {
		return err
	}
	defer paths.close()
	service, err := openWindowsRelayEnrollmentService(root, windows.SERVICE_STOP)
	if err != nil {
		return err
	}
	defer service.Close()
	config, err := service.Config()
	if err != nil {
		return err
	}
	if err := verifyWindowsServerSCMRegistration(config, launcher, root); err != nil {
		return err
	}
	status, err := service.Query()
	if err != nil || status.State != svc.Running || status.ProcessId != previous.wrapperPID || !windowsRelayProcessAlive(previous.wrapper) {
		return errors.Join(errWindowsRelayEnrollmentDrain, err)
	}

	steps := []windowsRelayEnrollmentStep{
		{phase: windowsRelayEnrollmentPrepared},
		{phase: windowsRelayEnrollmentMarkerPublished, apply: func() error {
			return publishWindowsRelayEnrollmentMarker(root, authorizedNow)
		}},
		{phase: windowsRelayEnrollmentWrapperStopped, apply: func() error {
			return stopWindowsRelayEnrollmentWrapper(service, root, previous, authorizedNow)
		}},
		{phase: windowsRelayEnrollmentFenceCreated, apply: func() error {
			return publishWindowsRelayFirstLaunchFence(root, previous, authorizedNow)
		}},
		{phase: windowsRelayEnrollmentEnrolled, apply: func() error {
			return finishWindowsRelayEnrollmentRegistration(service, launcher, root, authorizedNow)
		}},
	}
	return runWindowsRelayEnrollmentSteps(steps, authorizedNow, func(phase windowsRelayEnrollmentPhase) error {
		return journal.append(intent, phase, authorizedNow)
	})
}

func openWindowsRelayEnrollmentService(root string, extraAccess uint32) (*mgr.Service, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(manager)
	name := serviceName("server", root)
	handle, err := windows.OpenService(manager, wide(name),
		windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS|windows.SERVICE_CHANGE_CONFIG|extraAccess)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: name, Handle: handle}, nil
}

func readWindowsRelayEnrollmentFinish(journal *windowsRelayEnrollmentJournal,
	intent windowsRelayEnrollmentJournalIdentity) (windowsRelayEnrollmentJournalIdentity, windowsRelayEnrollmentPhase, error) {
	first, err := journal.readPhase(windowsRelayEnrollmentPhaseFiles[0], windowsRelayEnrollmentPrepared)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		// The initial path still scans the entire journal before appending.
		return intent, "", errWindowsRelayEnrollmentJournalAbsent
	}
	if err != nil {
		return intent, "", err
	}
	intent.WrapperPID = first.WrapperPID
	intent.WrapperCreated = first.WrapperCreated
	phase, err := journal.read(intent)
	if phase == windowsRelayEnrollmentFenceCreated && errors.Is(err, errWindowsRelayEnrollmentJournalUnfinished) {
		return intent, phase, nil
	}
	return intent, phase, err
}

// The owner holds the registration interlock and supplies current authority
// for this same intent. A durable fence is checked separately from the journal
// and opened exclusively before completing a safely drained registration.
func resumeWindowsRelayEnrollmentFinish(root string, intent windowsRelayEnrollmentJournalIdentity, authorized func() bool) error {
	journal, err := pinWindowsRelayEnrollmentJournal(root, false)
	if err != nil {
		return err
	}
	defer journal.close()
	intent, phase, err := readWindowsRelayEnrollmentFinish(journal, intent)
	if err != nil {
		return err
	}
	if !authorized() {
		return errWindowsRelayEnrollmentAuthority
	}
	system, err := localWindowsRelaySystem()
	if err != nil {
		return err
	}
	serviceSID, err := windowsRelayParkServiceSID(root)
	if err != nil {
		return err
	}
	marker, fence, err := openWindowsRelayEnrolledPark(root, system, serviceSID)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(marker)
	defer windows.CloseHandle(fence)
	launcher := executable()
	paths, err := pinWindowsRelayLaunchDirectories(filepath.Dir(launcher))
	if err != nil {
		return err
	}
	defer paths.close()
	service, err := openWindowsRelayEnrollmentService(root, 0)
	if err != nil {
		return err
	}
	defer service.Close()
	if phase == windowsRelayEnrollmentEnrolled {
		if _, err := stoppedWindowsRelayParkConfig(service, launcher, root); err != nil {
			return err
		}
		if !authorized() {
			return errWindowsRelayEnrollmentAuthority
		}
		return verifyWindowsRelayEnrollmentRecoveryDisabled(service)
	}
	steps := []windowsRelayEnrollmentStep{{phase: windowsRelayEnrollmentEnrolled, apply: func() error {
		return finishWindowsRelayEnrollmentRegistration(service, launcher, root, authorized)
	}}}
	return runWindowsRelayEnrollmentSteps(steps, authorized, func(phase windowsRelayEnrollmentPhase) error {
		return journal.append(intent, phase, authorized)
	})
}

type windowsRelayEnrollmentStep struct {
	phase windowsRelayEnrollmentPhase
	apply func() error
}

func runWindowsRelayEnrollmentSteps(steps []windowsRelayEnrollmentStep, authorized func() bool, record func(windowsRelayEnrollmentPhase) error) error {
	for _, step := range steps {
		if !authorized() {
			return errWindowsRelayEnrollmentAuthority
		}
		if step.apply != nil {
			if err := step.apply(); err != nil {
				return fmt.Errorf("Windows Relay enrollment %s: %w", step.phase, err)
			}
		}
		if !authorized() {
			return errWindowsRelayEnrollmentAuthority
		}
		if err := record(step.phase); err != nil {
			return fmt.Errorf("Windows Relay enrollment %s: %w", step.phase, err)
		}
	}
	return nil
}

func windowsRelayEnrollmentStartType(service *mgr.Service, startType uint32) error {
	return windows.ChangeServiceConfig(service.Handle, windows.SERVICE_NO_CHANGE, startType, windows.SERVICE_NO_CHANGE,
		nil, nil, nil, nil, nil, nil, nil)
}

func stopWindowsRelayEnrollmentWrapper(service *mgr.Service, root string, previous *windowsRelayObservedPreviousJob, authorized func() bool) error {
	query := func() (svc.Status, error) {
		if !authorized() {
			return svc.Status{}, errWindowsRelayEnrollmentAuthority
		}
		status, err := service.Query()
		if err != nil {
			return status, err
		}
		return status, verifyWindowsRelayEnrollmentStopStatus(status, previous.wrapperPID, func() bool {
			return windowsRelayProcessAlive(previous.wrapper)
		})
	}
	if _, err := query(); err != nil {
		return err
	}
	if err := windowsRelayEnrollmentStartType(service, windows.SERVICE_DISABLED); err != nil {
		return err
	}
	if err := waitServiceStopped(query, func() error {
		status, err := query()
		if err != nil {
			return err
		}
		if status.State != svc.Running && status.State != svc.Paused || status.Accepts&svc.AcceptStop == 0 {
			return windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL
		}
		_, err = service.Control(svc.Stop)
		return err
	}, 40*time.Second); err != nil {
		return err
	}
	if err := (&serviceProcess{handle: previous.wrapper}).wait(10 * time.Second); err != nil {
		return errors.Join(errWindowsRelayEnrollmentDrain, err)
	}
	return previous.requireDrained(root)
}

func verifyWindowsRelayEnrollmentStopStatus(status svc.Status, expectedPID uint32, alive func() bool) error {
	switch status.State {
	case svc.Stopped, svc.StopPending:
		// SCM does not guarantee a valid PID during or after a stop.
		// The pinned process and Job still must prove their own drain.
		return nil
	case svc.Running, svc.Paused, svc.PausePending, svc.ContinuePending:
		if status.ProcessId == expectedPID && alive() {
			return nil
		}
	}
	return errWindowsRelayEnrollmentDrain
}

func finishWindowsRelayEnrollmentRegistration(service *mgr.Service, launcher, root string, authorized func() bool) error {
	config, err := service.Config()
	if err != nil {
		return err
	}
	if err := verifyWindowsServerSCMRegistration(config, launcher, root); err != nil {
		return err
	}
	status, err := service.Query()
	if err != nil || status.State != svc.Stopped || status.ProcessId != 0 {
		return errors.Join(errWindowsRelayEnrollmentDrain, err)
	}
	if config.StartType == windows.SERVICE_DEMAND_START {
		if err := verifyWindowsRelayServiceConfig(config, launcher, root); err != nil {
			return err
		}
		return verifyWindowsRelayEnrollmentRecoveryDisabled(service)
	}
	if config.StartType != windows.SERVICE_DISABLED {
		return errWindowsRelayServiceConfiguration
	}
	switch config.SidType {
	case windows.SERVICE_SID_TYPE_NONE:
		if !authorized() {
			return errWindowsRelayEnrollmentAuthority
		}
		sidType := uint32(windows.SERVICE_SID_TYPE_UNRESTRICTED)
		if err := windows.ChangeServiceConfig2(service.Handle, windows.SERVICE_CONFIG_SERVICE_SID_INFO, (*byte)(unsafe.Pointer(&sidType))); err != nil {
			return err
		}
	case windows.SERVICE_SID_TYPE_UNRESTRICTED, windows.SERVICE_SID_TYPE_RESTRICTED:
	default:
		return errWindowsRelayServiceConfiguration
	}
	if !authorized() {
		return errWindowsRelayEnrollmentAuthority
	}
	if err := service.ResetRecoveryActions(); err != nil {
		return err
	}
	if err := verifyWindowsRelayEnrollmentRecoveryDisabled(service); err != nil {
		return err
	}
	if !authorized() {
		return errWindowsRelayEnrollmentAuthority
	}
	if err := windowsRelayEnrollmentStartType(service, windows.SERVICE_DEMAND_START); err != nil {
		return err
	}
	_, err = stoppedWindowsRelayParkConfig(service, launcher, root)
	return err
}

func verifyWindowsRelayEnrollmentRecoveryDisabled(service *mgr.Service) error {
	actions, err := service.RecoveryActions()
	if err != nil || len(actions) != 0 {
		return errors.Join(errWindowsRelayServiceConfiguration, err)
	}
	return nil
}

func requireWindowsRelayCompletedEnrollment(journal *windowsRelayEnrollmentJournal, project string) error {
	// The journal proves the one-time transition of this installation. The
	// live authority independently authorizes each later Relay generation.
	first, err := journal.readPhase(windowsRelayEnrollmentPhaseFiles[0], windowsRelayEnrollmentPrepared)
	if err != nil {
		return err
	}
	if first.Project != project {
		return errWindowsRelayEnrollmentJournalIdentity
	}
	_, err = journal.read(first.windowsRelayEnrollmentJournalIdentity)
	return err
}
