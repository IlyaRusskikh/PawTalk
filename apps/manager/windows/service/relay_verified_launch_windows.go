package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var errWindowsRelayLaunchPlan = errors.New("Windows Relay qualified launch plan was rejected")

// Supplied only by the LocalSystem lease owner after qualifying the installed
// release. A nil source lets the runner park the exact LocalService wrapper.
// The trusted argument builder receives the inherited bootstrap handle.
type windowsRelayVerifiedLaunchPlan struct {
	root, serverImage, workDir string
	imageSHA256                [sha256.Size]byte
	parked                     *windowsRelayParkedSource
	serverArgs                 func(windows.Handle) []string
	environment                []string
	binding                    windowsRelayWorkerBinding
	genesis, stateBinding      string
	payload                    windows.Handle
	checkpoint                 *windowsRelayCheckpointLaunch
	brokerRoom                 string // exact room of an explicitly selected embedded broker policy
	checkpointLimits           windowsRelayCheckpointLimits
	terminal                   *windowsRelayTerminalCapture
	releaseStartup             func() error
	releaseCapabilities        func()
	f7PhysicalPrelaunch        bool
}

func windowsRelayLaunchHex(value string, size int) bool {
	if len(value) != size {
		return false
	}
	bytes, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(bytes) == value
}

func (plan windowsRelayVerifiedLaunchPlan) validInputs() bool {
	return filepath.IsAbs(plan.root) && filepath.IsAbs(plan.serverImage) && filepath.IsAbs(plan.workDir) &&
		plan.imageSHA256 != ([sha256.Size]byte{}) &&
		plan.serverArgs != nil && plan.environment != nil && strings.HasPrefix(plan.binding.Project, "pawtalk-") &&
		windowsRelayLaunchHex(strings.TrimPrefix(plan.binding.Project, "pawtalk-"), 12) &&
		windowsRelayLaunchHex(plan.binding.RelayID, 64) && windowsRelayLaunchHex(plan.binding.Generation, 64) &&
		windowsRelayLaunchHex(plan.binding.RuntimeID, 32) && windowsRelayLaunchHex(plan.stateBinding, 64) &&
		(plan.genesis == "" || windowsRelayLaunchHex(plan.genesis, 64))
}

func (plan windowsRelayVerifiedLaunchPlan) valid() bool {
	return plan.validInputs() && plan.parked != nil && plan.parked.alive() &&
		strings.EqualFold(filepath.Clean(plan.root), plan.parked.root)
}

func (plan windowsRelayVerifiedLaunchPlan) scopedBootstrap() ([]byte, error) {
	return json.Marshal(struct {
		windowsRelayWorkerBinding
		Genesis      string `json:"genesis"`
		Policy       string `json:"policy"`
		StateBinding string `json:"stateBinding"`
	}{plan.binding, plan.genesis, "pawtalk-relay-v1", plan.stateBinding})
}

func windowsRelayManagedEnvironment(values []string) ([]uint16, error) {
	namesAndValues := make([]string, 0, len(values)+1)
	for _, value := range values {
		name, _, _ := strings.Cut(value, "=")
		if !strings.EqualFold(name, "PAWTALK_MANAGED_STDIN") {
			namesAndValues = append(namesAndValues, value)
		}
	}
	namesAndValues = append(namesAndValues, "PAWTALK_MANAGED_STDIN=true")
	slices.SortFunc(namesAndValues, func(a, b string) int { return strings.Compare(strings.ToUpper(a), strings.ToUpper(b)) })
	var block []uint16
	for _, value := range namesAndValues {
		encoded, err := windows.UTF16FromString(value)
		if err != nil || value == "" {
			return nil, errors.Join(errWindowsRelayLaunchPlan, err)
		}
		block = append(block, encoded...)
	}
	return append(block, 0), nil
}

func runWindowsRelayVerifiedLaunch(ctx context.Context, plan windowsRelayVerifiedLaunchPlan) (result error) {
	if !plan.validInputs() {
		return errWindowsRelayLaunchPlan
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	scope, err := plan.scopedBootstrap()
	if err != nil {
		return err
	}
	environment, err := windowsRelayManagedEnvironment(plan.environment)
	if err != nil {
		return err
	}
	if _, err := localWindowsRelaySystem(); err != nil {
		return errWindowsRelayPeer
	}
	root := filepath.Clean(plan.root)
	enrollment, err := pinWindowsRelayEnrollmentJournal(root, false)
	if err != nil {
		return err
	}
	defer enrollment.close()
	if err := requireWindowsRelayCompletedEnrollment(enrollment, plan.binding.Project); err != nil {
		return err
	}
	account, err := windowsRelayParkServiceSID(root)
	if err != nil {
		return errWindowsRelayPeer
	}
	image, err := openWindowsRelayVerifiedImage(plan.serverImage, plan.imageSHA256)
	if err != nil {
		return err
	}
	defer image.Close()
	workDirectories, err := pinWindowsRelayLaunchDirectories(plan.workDir)
	if err != nil {
		return err
	}
	defer workDirectories.close()
	script, err := shippedWindowsRelayWorker(base())
	if err != nil {
		return err
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:SYD:P(A;;GA;;;SY)")
	if err != nil {
		return err
	}
	if plan.payload != 0 && (!windowsRelayLaunchPayloadScope(plan.payload, plan.binding) ||
		!windowsRelayLaunchPayloadMatches(plan.payload, descriptor, account)) {
		return errWindowsRelayLaunchPlan
	}
	if plan.checkpoint != nil && (plan.terminal == nil || !plan.checkpointLimits.valid() ||
		!plan.checkpoint.matches(root, plan.binding, descriptor, account)) {
		return errWindowsRelayCheckpointLaunch
	}
	if plan.brokerRoom != "" {
		if plan.checkpoint == nil || plan.payload == 0 || plan.checkpoint.broker != 0 {
			return errWindowsRelayCheckpointLaunch
		}
		if err := plan.checkpoint.openBroker(root, plan.brokerRoom, plan.binding, descriptor, account); err != nil {
			return err
		}
	} else if plan.checkpoint != nil && plan.checkpoint.broker != 0 {
		return errWindowsRelayCheckpointLaunch
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if plan.parked == nil {
		plan.parked, err = parkWindowsRelaySCMSource(ctx, root)
		if err != nil {
			return err
		}
		defer func() {
			if parkErr := plan.parked.close(); parkErr != nil {
				result = errors.Join(result, parkErr)
			}
		}()
	}
	if !plan.valid() || !plan.parked.claimed.CompareAndSwap(false, true) {
		return errWindowsRelayPeer
	}
	serviceName := serviceName("server", root)
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(manager)
	handle, err := windows.OpenService(manager, wide(serviceName), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	registered := &mgr.Service{Name: serviceName, Handle: handle}
	defer registered.Close()
	if _, err := qualifiedWindowsRelayParkConfig(registered, executable(), root); err != nil {
		return err
	}
	sourceMatches := func() bool {
		status, err := registered.Query()
		return err == nil && (status.State == svc.Running || status.State == svc.StartPending) &&
			status.ProcessId == plan.parked.pid && plan.parked.alive()
	}
	if !sourceMatches() {
		return errWindowsRelayPeer
	}
	source := plan.parked.server
	live := func() bool { return windowsRelayProcessAlive(source) && sourceMatches() }
	if !windowsRelayMatchesImage(source, executable()) || !live() {
		return errWindowsRelayPeer
	}
	var token windows.Token
	if err := windows.OpenProcessToken(source, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &token); err != nil {
		return err
	}
	defer token.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !live() {
		return errWindowsRelayPeer
	}
	child, err := createWindowsRelaySuspendedChildWithCheckpoint(image.Name(), plan.serverArgs, plan.workDir,
		&environment[0], token, descriptor, plan.payload, account, true, plan.checkpoint)
	if err != nil {
		return err
	}
	defer func() {
		if stopErr := closeWindowsRelayVerifiedChild(child); stopErr != nil {
			result = errors.Join(result, stopErr)
		}
	}()
	if !windowsRelayMatchesImage(child.process.Process, image.Name()) {
		return errWindowsRelayPeer
	}
	// The expected image has been mapped into the suspended child. Keep its
	// content pinned throughout the run and release the startup directory locks.
	image.directories.close()
	workDirectories.close()
	enrollment.close()
	if err := duplicateWindowsRelayParkFence(plan.parked.fence, child.process.Process); err != nil {
		return err
	}
	if plan.releaseStartup != nil {
		if err := plan.releaseStartup(); err != nil {
			return err
		}
	}
	return serveWindowsRelayChildWithTerminal(ctx, child, plan.binding, scope, live, func() (*windowsRelayHostPipe, error) {
		return newWindowsRelayHostPipe(root, child.process.Process)
	}, func(ctx context.Context, handles []string) *exec.Cmd {
		return python(ctx, script, append([]string{root}, handles...)...)
	}, root, plan.terminal)
}

func closeWindowsRelayVerifiedChild(child *windowsRelaySuspendedChild) error {
	// Release the exact Job handle even on an unproven drain so the kernel's
	// kill-on-last-close rule remains effective.
	defer child.close()
	return drainWindowsRelayVerifiedChild(child, 9*time.Second)
}

func windowsRelayLaunchPayloadScope(payload windows.Handle, binding windowsRelayWorkerBinding) bool {
	var path [32768]uint16
	n, err := windows.GetFinalPathNameByHandle(payload, &path[0], uint32(len(path)), 0)
	return err == nil && n != 0 && n < uint32(len(path)) &&
		filepath.Base(windows.UTF16ToString(path[:n])) == "relay-payload-"+binding.RelayID+"-"+binding.Generation
}

func windowsRelayMatchesImage(process windows.Handle, expected string) bool {
	var path [32768]uint16
	n := uint32(len(path))
	return windows.QueryFullProcessImageName(process, 0, &path[0], &n) == nil && n != 0 && n < uint32(len(path)) &&
		strings.EqualFold(windows.UTF16ToString(path[:n]), filepath.Clean(expected))
}

type windowsRelayLaunchDirectories []windows.Handle

func (directories *windowsRelayLaunchDirectories) close() {
	for index := len(*directories) - 1; index >= 0; index-- {
		_ = windows.CloseHandle((*directories)[index])
	}
	*directories = nil
}

func windowsRelayLocalLaunchPath(path string) (string, bool) {
	if !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 {
		return "", false
	}
	path = filepath.Clean(path)
	return path, windows.GetDriveType(wide(filepath.VolumeName(path)+`\`)) == windows.DRIVE_FIXED
}

func windowsRelayFinalLaunchPath(handle windows.Handle, expected string, directory bool) (string, bool) {
	var info windows.ByHandleFileInformation
	var resolved [32768]uint16
	n, err := windows.GetFinalPathNameByHandle(handle, &resolved[0], uint32(len(resolved)), 0)
	if err != nil || n < 7 || n >= uint32(len(resolved)) ||
		windows.GetFileInformationByHandle(handle, &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory || (!directory && info.NumberOfLinks != 1) {
		return "", false
	}
	canonical, local := strings.CutPrefix(windows.UTF16ToString(resolved[:n]), `\\?\`)
	return canonical, local && strings.EqualFold(canonical, expected)
}

// Open each ordinary directory from the volume root down, without sharing
// deletion or writes during path qualification and suspended process creation.
func pinWindowsRelayLaunchDirectories(path string) (windowsRelayLaunchDirectories, error) {
	return pinWindowsRelayLaunchDirectoriesWithControlWriteShare(path, false)
}

// Host operations must flush their final control directory while it remains
// pinned. Share writes only there; ancestors and launch paths stay read-only,
// and no pin permits deletion or replacement.
func pinWindowsRelayLaunchDirectoriesWithControlWriteShare(path string, controlWriteShare bool) (windowsRelayLaunchDirectories, error) {
	path, local := windowsRelayLocalLaunchPath(path)
	if !local {
		return nil, errWindowsRelayLaunchPlan
	}
	var components []string
	for current := path; ; current = filepath.Dir(current) {
		components = append(components, current)
		if filepath.Dir(current) == current {
			break
		}
	}
	var directories windowsRelayLaunchDirectories
	qualified := false
	defer func() {
		if !qualified {
			directories.close()
		}
	}()
	for index := len(components) - 1; index >= 0; index-- {
		name, err := windows.UTF16PtrFromString(components[index])
		if err != nil {
			return nil, errWindowsRelayLaunchPlan
		}
		// The Manager also uses these pins to verify directory owners and DACLs.
		share := uint32(windows.FILE_SHARE_READ)
		if controlWriteShare && index == 0 {
			share |= windows.FILE_SHARE_WRITE
		}
		handle, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, share, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return nil, err
		}
		directories = append(directories, handle)
		if _, exact := windowsRelayFinalLaunchPath(handle, components[index], true); !exact {
			return nil, errWindowsRelayLaunchPlan
		}
	}
	qualified = true
	return directories, nil
}

type windowsRelayVerifiedImage struct {
	*os.File
	directories windowsRelayLaunchDirectories
}

func (image *windowsRelayVerifiedImage) Close() error {
	defer image.directories.close()
	return image.File.Close()
}

// Retain the verified file with read sharing until the child has stopped.
func openWindowsRelayVerifiedImage(path string, expected [sha256.Size]byte) (*windowsRelayVerifiedImage, error) {
	path, local := windowsRelayLocalLaunchPath(path)
	if !local {
		return nil, errWindowsRelayLaunchPlan
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, errWindowsRelayLaunchPlan
	}
	directories, err := pinWindowsRelayLaunchDirectories(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	owned := false
	defer func() {
		if !owned {
			directories.close()
		}
	}()
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var file *os.File
	defer func() {
		if !owned {
			if file == nil {
				_ = windows.CloseHandle(handle)
			} else {
				_ = file.Close()
			}
		}
	}()
	canonical, exact := windowsRelayFinalLaunchPath(handle, path, false)
	var filesystem [16]uint16
	kind, kindErr := windows.GetFileType(handle)
	if !exact || kindErr != nil || kind != windows.FILE_TYPE_DISK ||
		windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))) != nil ||
		windows.UTF16ToString(filesystem[:]) != "NTFS" {
		return nil, errWindowsRelayLaunchPlan
	}
	file = os.NewFile(uintptr(handle), canonical)
	if file == nil {
		return nil, errWindowsRelayLaunchPlan
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return nil, err
	}
	if [sha256.Size]byte(hash.Sum(nil)) != expected {
		return nil, errWindowsRelayLaunchPlan
	}
	owned = true
	return &windowsRelayVerifiedImage{File: file, directories: directories}, nil
}

// This lifecycle also runs with the existing same-account native fixtures.
// Production uses only its registered, token-verified constructors above.
func runWindowsRelayChild(ctx context.Context, child *windowsRelaySuspendedChild, binding windowsRelayWorkerBinding, scope []byte,
	sourceLive func() bool, bind func() (*windowsRelayHostPipe, error), command func(context.Context, []string) *exec.Cmd) error {
	result := serveWindowsRelayChild(ctx, child, binding, scope, sourceLive, bind, command)
	if err := drainWindowsRelayVerifiedChild(child, 9*time.Second); err != nil {
		return errors.Join(result, err)
	}
	return result
}

func serveWindowsRelayChild(ctx context.Context, child *windowsRelaySuspendedChild, binding windowsRelayWorkerBinding, scope []byte,
	sourceLive func() bool, bind func() (*windowsRelayHostPipe, error), command func(context.Context, []string) *exec.Cmd) error {
	return serveWindowsRelayChildWithTerminal(ctx, child, binding, scope, sourceLive, bind, command, "", nil)
}

func serveWindowsRelayChildWithTerminal(ctx context.Context, child *windowsRelaySuspendedChild, binding windowsRelayWorkerBinding, scope []byte,
	sourceLive func() bool, bind func() (*windowsRelayHostPipe, error), command func(context.Context, []string) *exec.Cmd,
	root string, terminal *windowsRelayTerminalCapture) error {
	startupCancellation := func() error {
		cause := context.Cause(ctx)
		if child.stopInput != 0 && cause == errWindowsRelayManagedStopRequested {
			return errors.Join(cause, errWindowsRelayGracefulStopUnproven)
		}
		return cause
	}
	if ctx.Err() != nil {
		return startupCancellation()
	}
	if !sourceLive() {
		return errWindowsRelayPeer
	}
	host, err := bind()
	if err != nil {
		return err
	}
	serving := false
	defer func() {
		if !serving {
			host.close()
		}
	}()
	var secret [32]byte
	defer clear(secret[:])
	if _, err := rand.Read(secret[:]); err != nil {
		return err
	}
	workerContext := ctx
	stopStartup := func() bool { return true }
	if child.stopInput != 0 {
		// Preserve authority during a requested graceful stop, including
		// cleanup calls from the exact child. Startup remains cancellable.
		var cancel context.CancelFunc
		workerContext, cancel = context.WithCancel(context.WithoutCancel(ctx))
		defer cancel()
		stopStartup = context.AfterFunc(ctx, cancel)
	}
	var authorityMu sync.Mutex
	authorityLost := false
	observeAuthorityStop := func() {
		authorityMu.Lock()
		defer authorityMu.Unlock()
		if windowsRelayProcessAlive(child.process.Process) {
			authorityLost = true
		}
	}
	worker, err := startWindowsRelayAuthorityWorkerWithLoss(workerContext, host.process, binding, secret, command, observeAuthorityStop)
	stopStartup()
	if err != nil {
		if ctx.Err() != nil && (child.stopInput != 0 || errors.Is(err, ctx.Err())) {
			return startupCancellation()
		}
		return err
	}
	defer worker.stop()
	if ctx.Err() != nil {
		return startupCancellation()
	}
	if !sourceLive() || worker.context.Err() != nil || !windowsRelayProcessAlive(child.process.Process) {
		return errWindowsRelayPeer
	}
	serving = true
	done := make(chan error, 1)
	go func() {
		done <- host.serveWithLoss(worker.context, func(call context.Context, request []byte, peerLive func() bool) ([]byte, error) {
			return worker.exchange(call, request, func() bool { return sourceLive() && peerLive() })
		}, observeAuthorityStop)
	}()
	defer func() {
		worker.cancel()
		if serving {
			<-done
		}
	}()
	if err := child.resumeWithScope(host.name, secret, scope); err != nil {
		return err
	}
	var requests <-chan windowsRelayCheckpointRequest
	var observations <-chan windowsRelayRuntimeStatusRequest
	if terminal == nil {
		clear(secret[:])
	} else {
		requests = terminal.requests
		observations = terminal.status
	}
	gracefulStop := func(ctx context.Context) error {
		grace, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		return stopWindowsRelayChildGracefully(grace, child, sourceLive, func() bool {
			authorityMu.Lock()
			defer authorityMu.Unlock()
			return !authorityLost && (worker.context.Err() == nil || !windowsRelayProcessAlive(child.process.Process))
		})
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case request := <-observations:
			var reply []byte
			if sourceLive() && worker.context.Err() == nil && ctx.Err() == nil {
				call, cancel := context.WithTimeout(request.ctx, windowsRelayRuntimeStatusTimeout)
				cancelOnStop := context.AfterFunc(ctx, cancel)
				reply = observeWindowsRelayChildRuntime(call, host, binding, terminal.stateBinding, secret, request.observation, request.cursor)
				cancelOnStop()
				cancel()
				if !sourceLive() || worker.context.Err() != nil || ctx.Err() != nil {
					reply = nil
				}
			}
			request.reply <- reply
		case request := <-requests:
			capture, cancel := context.WithTimeout(ctx, 30*time.Second)
			stopWithCaller := context.AfterFunc(request.ctx, cancel)
			operation, err := runWindowsRelayCheckpointWorker(capture, root, terminal, child.process.Process, binding, secret,
				func() error { return gracefulStop(capture) })
			stopWithCaller()
			cancel()
			request.reply <- windowsRelayCheckpointResult{operation: operation, err: err}
			if err != nil {
				return errors.Join(errWindowsRelayCheckpointWorker, err)
			}
			return errWindowsRelayManagedStopRequested
		case <-ctx.Done():
			if child.stopInput != 0 && context.Cause(ctx) == errWindowsRelayManagedStopRequested {
				if err := gracefulStop(context.WithoutCancel(ctx)); err != nil {
					return errors.Join(errWindowsRelayManagedStopRequested, err)
				}
			}
			return context.Cause(ctx)
		case err := <-done:
			serving = false
			if child.stopInput != 0 && context.Cause(ctx) == errWindowsRelayManagedStopRequested {
				return errors.Join(errWindowsRelayManagedStopRequested, errWindowsRelayGracefulStopUnproven, err)
			}
			if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return context.Cause(ctx)
			}
			if windowsRelayProcessAlive(child.process.Process) {
				if err != nil {
					return err
				}
				return errWindowsRelayPeer
			}
			var code uint32
			if windows.GetExitCodeProcess(child.process.Process, &code) != nil || code != 0 {
				return fmt.Errorf("Windows Relay Server exited with code %d", code)
			}
			return nil
		case <-ticker.C:
			if !sourceLive() {
				return errWindowsRelayPeer
			}
		}
	}
}
