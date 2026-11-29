package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type fixtureRelayParkSCM struct {
	config      mgr.Config
	status      svc.Status
	configReads int
	queryReads  int
	args        []string
	startCalls  int
	startErr    error
	onConfig    func()
	onQuery     func()
}

func (service *fixtureRelayParkSCM) Config() (mgr.Config, error) {
	service.configReads++
	if service.onConfig != nil {
		service.onConfig()
	}
	return service.config, nil
}

func (service *fixtureRelayParkSCM) Query() (svc.Status, error) {
	service.queryReads++
	if service.onQuery != nil {
		service.onQuery()
	}
	return service.status, nil
}

func (service *fixtureRelayParkSCM) Start(args ...string) error {
	service.startCalls++
	service.args = slices.Clone(args)
	return service.startErr
}

func fixtureStoppedRelaySCM(t *testing.T) (*fixtureRelayParkSCM, string, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "PawTalk Test")
	launcher := filepath.Join(t.TempDir(), "PawTalk Manager.exe")
	return &fixtureRelayParkSCM{config: mgr.Config{
		ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: windows.SERVICE_DEMAND_START,
		ServiceStartName: "NT AUTHORITY\\LocalService", BinaryPathName: windows.ComposeCommandLine([]string{launcher, "--service", "server", root}),
		SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, status: svc.Status{State: svc.Stopped}}, launcher, root
}

func TestWindowsRelaySCMHandoffStartsOnlyExactProvisionedServer(t *testing.T) {
	for _, scenario := range []string{"unrestricted", "restricted", "disabled", "automatic", "no-sid", "cancelled",
		"concurrent-start", "startup-type-changed", "sid-type-changed", "wrong-account", "wrong-image", "running", "exiting"} {
		t.Run(scenario, func(t *testing.T) {
			service, launcher, root := fixtureStoppedRelaySCM(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			startCalls := 0
			wantError := errWindowsRelayPark
			switch scenario {
			case "unrestricted":
				startCalls, wantError = 1, nil
			case "restricted":
				service.config.SidType = windows.SERVICE_SID_TYPE_RESTRICTED
				startCalls, wantError = 1, nil
			case "disabled":
				service.config.StartType = windows.SERVICE_DISABLED
			case "automatic":
				service.config.StartType = windows.SERVICE_AUTO_START
			case "no-sid":
				service.config.SidType = windows.SERVICE_SID_TYPE_NONE
				wantError = errWindowsRelayServiceConfiguration
			case "cancelled":
				service.onQuery = func() {
					if service.queryReads == 2 {
						cancel()
					}
				}
			case "concurrent-start":
				service.startErr = windows.ERROR_SERVICE_ALREADY_RUNNING
				startCalls, wantError = 1, service.startErr
			case "startup-type-changed":
				service.onConfig = func() {
					if service.configReads == 2 {
						service.config.StartType = windows.SERVICE_AUTO_START
					}
				}
			case "sid-type-changed":
				service.onConfig = func() {
					if service.configReads == 2 {
						service.config.SidType = windows.SERVICE_SID_TYPE_RESTRICTED
					}
				}
			case "wrong-account":
				service.config.ServiceStartName = "LocalSystem"
				wantError = errWindowsRelayServiceConfiguration
			case "wrong-image":
				service.config.BinaryPathName = windows.ComposeCommandLine([]string{launcher + ".other", "--service", "server", root})
				wantError = errWindowsRelayServiceConfiguration
			case "running":
				service.status = svc.Status{State: svc.Running, ProcessId: 500}
			case "exiting":
				service.status = svc.Status{State: svc.Stopped, ProcessId: 500}
			}
			config, err := startWindowsRelayParkedService(ctx, service, launcher, root, fixtureRelayParkName)
			if !errors.Is(err, wantError) || service.startCalls != startCalls {
				t.Fatalf("Start calls = %d, err = %v; want %d, %v", service.startCalls, err, startCalls, wantError)
			}
			if startCalls != 0 && !slices.Equal(service.args, []string{windowsRelayParkArgument, fixtureRelayParkName}) {
				t.Fatalf("SCM start arguments drifted: %v", service.args)
			}
			if err == nil && (service.configReads != 2 || service.queryReads != 2 ||
				config.SidType != service.config.SidType || config.StartType != windows.SERVICE_DEMAND_START) {
				t.Fatalf("start did not return the rechecked registration: %+v", config)
			}
		})
	}
}

func fixtureRelaySCMFence(t *testing.T, root string, owner, service *windows.SID) {
	t.Helper()
	path := windowsRelayParkFencePath(root)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:" + owner.String() + "D:P(A;;FA;;;" + owner.String() + ")(A;;FR;;;" + service.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ, 0, &security, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	windows.CloseHandle(handle)
}

func TestWindowsRelaySCMHandoffRequiresExistingExclusiveFence(t *testing.T) {
	root := t.TempDir()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	service, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	if fence, err := openWindowsRelaySCMFence(root, user.User.Sid, service); !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) || fence != 0 {
		t.Fatalf("parking creates or accepts a missing fence: %v", err)
	}
	fixtureRelaySCMFence(t, root, user.User.Sid, service)
	shared, err := openWindowsRelayCommunityFence(root)
	if err != nil || shared == 0 {
		t.Fatalf("ordinary fixture could not open the shared fence: %v", err)
	}
	if fence, err := openWindowsRelaySCMFence(root, user.User.Sid, service); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || fence != 0 {
		windows.CloseHandle(shared)
		t.Fatalf("ordinary launch did not exclude parking: %v", err)
	}
	windows.CloseHandle(shared)
	exclusive, err := openWindowsRelaySCMFence(root, user.User.Sid, service)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(exclusive)
	if shared, err := openWindowsRelayCommunityFence(root); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || shared != 0 {
		t.Fatalf("parking did not exclude an ordinary launch: %v", err)
	}
}

func TestWindowsRelaySCMHandoffFixtureProcess(t *testing.T) {
	if len(os.Args) != 5 || os.Args[2] != "--" {
		return
	}
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	service, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ready := false
	err = windowsRelayParkClient(ctx, os.Args[3], func(pipe windows.Handle) bool {
		return windowsRelayParkPipeSecurity(pipe, owner.User.Sid, service)
	}, func() { ready = true })
	if err == nil || ready != (os.Args[4] == "ready") {
		t.Fatalf("unexpected readiness or lease loss: %t, %v", ready, err)
	}
}

func TestWindowsRelaySCMHandoffPinsNamedPipeProcessAndLifetime(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")(A;;0x00120183;;;LS)")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"ready", "foreign"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			root := t.TempDir()
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				t.Fatal(err)
			}
			address := windowsRelayParkPrefix + hex.EncodeToString(nonce[:])
			security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
			pipe, err := windows.CreateNamedPipe(wide(address),
				windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
				windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 16, 16, 1000, &security)
			if err != nil {
				t.Fatal(err)
			}
			var fence, process windows.Handle
			var command *exec.Cmd
			defer func() {
				_ = finishWindowsRelayPark(nil, process, pipe, fence)
				if command != nil && command.Process != nil {
					if err := command.Wait(); err != nil {
						t.Errorf("fixture parked process did not exit cleanly: %v", err)
					}
				}
			}()
			if err := os.MkdirAll(filepath.Dir(windowsRelayParkFencePath(root)), 0700); err != nil {
				t.Fatal(err)
			}
			fence, err = openFixtureExclusiveRelayFence(root)
			if err != nil {
				t.Fatal(err)
			}
			command = exec.CommandContext(ctx, executable(), "-test.run=^TestWindowsRelaySCMHandoffFixtureProcess$", "--", address, mode)
			command.Stdout = os.Stdout
			command.Stderr = os.Stderr
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			process, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(command.Process.Pid))
			if err != nil {
				t.Fatal(err)
			}
			expected := process
			if mode == "foreign" {
				expected = windows.CurrentProcess()
			}
			source, err := acceptWindowsRelayPark(ctx, ctx, root, expected, pipe, fence)
			if mode == "foreign" {
				if source != nil || !errors.Is(err, errWindowsRelayPark) {
					t.Fatalf("foreign named-pipe client accepted: %v", err)
				}
				return
			}
			if err != nil || source == nil || !source.alive() || source.pid != uint32(command.Process.Pid) {
				t.Fatalf("qualified fixture could not park: %v", err)
			}
			process, pipe, fence = 0, 0, 0
			if err := source.close(); err != nil || source.alive() {
				t.Fatalf("parked lease remained live or returned an error: %v", err)
			}
			if err := source.close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
