package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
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
	config   mgr.Config
	status   svc.Status
	changes  []string
	args     []string
	startErr error
	onStart  func()
	onEnable func()
}

func (service *fixtureRelayParkSCM) Config() (mgr.Config, error) { return service.config, nil }
func (service *fixtureRelayParkSCM) Query() (svc.Status, error)  { return service.status, nil }

func (service *fixtureRelayParkSCM) Start(args ...string) error {
	service.args = slices.Clone(args)
	service.changes = append(service.changes, "start")
	if service.onStart != nil {
		service.onStart()
	}
	return service.startErr
}

func (service *fixtureRelayParkSCM) setSIDType(value uint32) error {
	service.changes = append(service.changes, fmt.Sprintf("sid:%d", value))
	service.config.SidType = value
	return nil
}

func (service *fixtureRelayParkSCM) setStartType(value uint32) error {
	service.changes = append(service.changes, fmt.Sprintf("type:%d", value))
	service.config.StartType = value
	if value == windows.SERVICE_DEMAND_START && service.onEnable != nil {
		service.onEnable()
	}
	return nil
}

func fixtureStoppedRelaySCM(t *testing.T) (*fixtureRelayParkSCM, string, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "PawTalk Test")
	launcher := filepath.Join(t.TempDir(), "PawTalk Manager.exe")
	return &fixtureRelayParkSCM{config: mgr.Config{
		ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: windows.SERVICE_DISABLED,
		ServiceStartName: "NT AUTHORITY\\LocalService", BinaryPathName: windows.ComposeCommandLine([]string{launcher, "--service", "server", root}),
	}, status: svc.Status{State: svc.Stopped}}, launcher, root
}

func TestWindowsRelaySCMHandoffTemporarilyEnablesOnlyExactStoppedServer(t *testing.T) {
	for _, scenario := range []string{"disabled", "enabled", "cancelled", "concurrent-start", "competing-reconfigure", "wrong-image", "running", "exiting"} {
		t.Run(scenario, func(t *testing.T) {
			service, launcher, root := fixtureStoppedRelaySCM(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var want []string
			ok := false
			switch scenario {
			case "disabled":
				want, ok = []string{"sid:1", "type:3", "start", "type:4"}, true
			case "enabled":
				service.config.StartType = windows.SERVICE_AUTO_START
				service.config.SidType = windows.SERVICE_SID_TYPE_RESTRICTED
				want, ok = []string{"start"}, true
			case "cancelled":
				service.onEnable = cancel
				want = []string{"sid:1", "type:3", "type:4"}
			case "concurrent-start":
				service.startErr = windows.ERROR_SERVICE_ALREADY_RUNNING
				want = []string{"sid:1", "type:3", "start", "type:4"}
			case "competing-reconfigure":
				service.onStart = func() { service.config.StartType = windows.SERVICE_AUTO_START }
				want = []string{"sid:1", "type:3", "start"}
			case "wrong-image":
				service.config.BinaryPathName = windows.ComposeCommandLine([]string{launcher + ".other", "--service", "server", root})
			case "running":
				service.status = svc.Status{State: svc.Running, ProcessId: 500}
			case "exiting":
				service.status = svc.Status{State: svc.Stopped, ProcessId: 500}
			}
			started, err := startWindowsRelayParkedService(ctx, service, launcher, root, fixtureRelayParkName)
			if (err == nil) != ok || started != (ok || scenario == "competing-reconfigure") || !slices.Equal(service.changes, want) {
				t.Fatalf("start=%t, err=%v, changes=%v, want %v", started, err, service.changes, want)
			}
			if slices.Contains(want, "start") && !slices.Equal(service.args, []string{windowsRelayParkArgument, fixtureRelayParkName}) {
				t.Fatalf("SCM start arguments drifted: %v", service.args)
			}
			wantType := uint32(windows.SERVICE_DISABLED)
			if scenario == "enabled" || scenario == "competing-reconfigure" {
				wantType = windows.SERVICE_AUTO_START
			}
			if service.config.StartType != wantType {
				t.Fatalf("startup type changed: %d", service.config.StartType)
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
