package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "serve" && os.Args[2] == windowsRelayInstalledServeCommand {
		os.Exit(checkWindowsRelayInstalledChild(os.Args[3:]))
	}
	os.Exit(m.Run())
}

// Test-only executable entry. Distinct exit codes identify the failed check
// even when native managed stdio is redirected to NUL.
func checkWindowsRelayInstalledChild(args []string) int {
	if len(args) != 4 {
		return 10
	}
	value, err := strconv.ParseUint(args[0], 10, 64)
	var binding windowsRelayWorkerBinding
	if err != nil || value == 0 || !filepath.IsAbs(args[1]) || json.Unmarshal([]byte(args[2]), &binding) != nil {
		return 11
	}
	pipe := os.NewFile(uintptr(value), "relay-test-bootstrap")
	if pipe == nil {
		return 12
	}
	defer pipe.Close()
	frame, err := io.ReadAll(io.LimitReader(pipe, windowsRelayBootstrapBufferSize+1))
	prefix := windowsRelayBrokerBootstrapPrefixSize
	if err != nil || len(frame) < prefix+2 || string(frame[:8]) != "PTRLYW05" ||
		int(binary.BigEndian.Uint16(frame[prefix:prefix+2])) != len(frame)-prefix-2 {
		return 13
	}
	var scope struct {
		windowsRelayWorkerBinding
		Genesis      string `json:"genesis"`
		Policy       string `json:"policy"`
		StateBinding string `json:"stateBinding"`
	}
	installed, err := os.ReadFile(filepath.Join(args[1], "var/lib/pawtalk-manager/installed.json"))
	digest := sha256.Sum256(installed)
	if err != nil || json.Unmarshal(frame[prefix+2:], &scope) != nil || scope.windowsRelayWorkerBinding != binding ||
		scope.Genesis != args[3] || scope.Policy != "pawtalk-relay-v1" || scope.StateBinding != hex.EncodeToString(digest[:]) {
		return 14
	}
	lookup := func(offset int) windows.Handle {
		return windows.Handle(binary.BigEndian.Uint64(frame[offset : offset+8]))
	}
	if _, err := windows.GetProcessId(lookup(8)); err != nil {
		return 15
	}
	if kind, err := windows.GetFileType(lookup(72)); err != nil || kind != windows.FILE_TYPE_PIPE {
		return 16
	}
	data := filepath.Join(args[1], "var/lib/pawtalk-data/pawtalk-012345abcdef-restore-123456abcdef")
	control := filepath.Join(args[1], "var/lib/pawtalk-manager")
	for offset, path := range map[int]string{
		64: filepath.Join(data, "relay-payload-"+binding.RelayID+"-"+binding.Generation),
		80: filepath.Join(control, "relay-checkpoint-stage-"+binding.RuntimeID),
		88: filepath.Join(control, windowsRelayBrokerLeaf(binding.RelayID, binding.Generation, filepath.Base(data))),
	} {
		if _, ok := windowsRelayFinalLaunchPath(lookup(offset), path, true); !ok {
			return offset
		}
	}
	systemRoot, err := windows.GetWindowsDirectory()
	workDir := filepath.Join(args[1], "opt/pawtalk-server/1.2.3")
	if err != nil || len(os.Environ()) != 9 {
		return 17
	}
	for name, want := range map[string]string{
		"SystemRoot": systemRoot, "WINDIR": systemRoot, "PAWTALK_MANAGED_STDIN": "true",
		"PAWTALK_PUBLIC_IP": "127.0.0.1", "PAWTALK_PORT": "18080", "PAWTALK_CHAT_MAX_MB": "24",
		"PAWTALK_UPDATE_PROXY": "false",
		"PAWTALK_DATA_DIR":     data, "PAWTALK_LIVEKIT_EXECUTABLE": filepath.Join(workDir, "livekit-server.exe"),
	} {
		if os.Getenv(name) != want {
			return 18
		}
	}
	return 0
}

func TestWindowsRelayInstalledBridgeQualifiesAndPassesNativeBootstrap(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	owner, access := fixtureWindowsRelayInstalledStart(t, true, true, image)
	snapshot, err := access.inspect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	access.policy = &windowsRelayInstalledLaunchPolicy{
		archiveSHA256: snapshot.archiveSHA256, serverSHA256: snapshot.imageSHA256, liveKitSHA256: snapshot.liveKitSHA256,
		publicIP: netip.MustParseAddr("127.0.0.1"), port: 18080, chatMaxMB: 24,
		checkpointLimits: windowsRelayCheckpointLimits{AttachmentLimit: 5, TotalLimit: 1 << 20, BrokerLimit: 1 << 18},
	}
	var descriptor *windows.SECURITY_DESCRIPTOR
	access.capabilities = func(plan windowsRelayQualifiedInstalledPlan, sid, _ *windows.SID) (windows.Handle, *windowsRelayCheckpointLaunch, error) {
		// Use the fixture owner's ACL. Production requires LocalSystem plus
		// the exact parked service SID before reaching the same native helpers.
		descriptor, err = windows.SecurityDescriptorFromString("O:" + sid.String() + "D:P(A;;GA;;;" + sid.String() + ")")
		if err != nil {
			return 0, nil, err
		}
		payload, err := openWindowsRelayInstalledPayload(plan, descriptor, sid, nil)
		if err != nil {
			return 0, nil, err
		}
		checkpoint, err := openWindowsRelayCheckpointLaunch(plan.root, plan.binding, descriptor, nil)
		if err != nil {
			_ = windows.CloseHandle(payload)
			return 0, nil, err
		}
		return payload, checkpoint, err
	}
	access.launch = func(ctx context.Context, plan windowsRelayVerifiedLaunchPlan) (*windowsRelayManagedLaunch, error) {
		return superviseWindowsRelayManagedLaunch(ctx, func(ctx context.Context) error {
			defer plan.releaseCapabilities()
			defer plan.releaseStartup()
			lockCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
			defer cancel()
			lease, err := lockFixtureWindowsRelayRegistration(lockCtx, plan.root)
			if lease != nil {
				_ = lease.close()
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				return fmt.Errorf("registration not held at launch: %w", err)
			}
			return exerciseWindowsRelayInstalledChild(plan, descriptor)
		}), nil
	}
	for _, alter := range []func(*windowsRelayInstalledLaunchPolicy){
		func(policy *windowsRelayInstalledLaunchPolicy) { policy.archiveSHA256 = snapshot.stateBinding },
		func(policy *windowsRelayInstalledLaunchPolicy) { policy.serverSHA256 = snapshot.liveKitSHA256 },
		func(policy *windowsRelayInstalledLaunchPolicy) { policy.liveKitSHA256 = snapshot.imageSHA256 },
	} {
		wrong := *access.policy
		alter(&wrong)
		denied := access
		denied.policy = &wrong
		denied.capabilities = func(windowsRelayQualifiedInstalledPlan, *windows.SID, *windows.SID) (windows.Handle, *windowsRelayCheckpointLaunch, error) {
			t.Fatal("unapproved artifact reached native capability preparation")
			return 0, nil, nil
		}
		if err := owner.startInstalledWith(t.Context(), denied); !errors.Is(err, errWindowsRelayInstalledLaunchPolicyUnavailable) {
			t.Fatalf("unapproved artifact misclassified: %v", err)
		}
	}
	if err := owner.startInstalledWith(t.Context(), access); err != nil {
		t.Fatal(err)
	}
	select {
	case <-owner.run.launch.done:
	case <-time.After(20 * time.Second):
		t.Fatal("qualified launch timed out")
	}
	if err := owner.run.launch.err; err != nil {
		t.Fatal(err)
	}
	lockCtx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	lease, err := lockFixtureWindowsRelayRegistration(lockCtx, owner.root)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
}

func exerciseWindowsRelayInstalledChild(plan windowsRelayVerifiedLaunchPlan, descriptor *windows.SECURITY_DESCRIPTOR) error {
	if err := plan.checkpoint.openBroker(plan.root, plan.brokerRoom, plan.binding, descriptor, nil); err != nil {
		return fmt.Errorf("open exact broker capability: %w", err)
	}
	environment, err := windowsRelayManagedEnvironment(plan.environment)
	if err != nil {
		return fmt.Errorf("encode child environment: %w", err)
	}
	child, err := createWindowsRelaySuspendedChildWithCheckpoint(plan.serverImage, plan.serverArgs, plan.workDir, &environment[0],
		0, descriptor, plan.payload, nil, true, plan.checkpoint)
	if err != nil {
		return fmt.Errorf("create suspended child: %w", err)
	}
	defer child.close()
	if err := plan.releaseStartup(); err != nil {
		return err
	}
	controlDir := filepath.Join(plan.root, "var", "lib", "pawtalk-manager")
	temporary := filepath.Join(controlDir, "fixture-host-anchor.tmp")
	if err := os.WriteFile(temporary, []byte("synthetic anchor"), 0600); err != nil {
		return fmt.Errorf("stage temporary Host Anchor after startup: %w", err)
	}
	if err := os.Rename(temporary, filepath.Join(controlDir, "fixture-host-anchor.json")); err != nil {
		return fmt.Errorf("publish Host Anchor after startup: %w", err)
	}
	liveKit := filepath.Join(plan.workDir, "livekit-server.exe")
	handle, err := windows.CreateFile(wide(liveKit), windows.GENERIC_WRITE, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		if err == nil {
			windows.CloseHandle(handle)
		}
		return fmt.Errorf("LiveKit image must stay pinned after startup: %v", err)
	}
	scope, err := plan.scopedBootstrap()
	if err != nil {
		return err
	}
	if err := child.resumeWithScope(windowsRelayPipePrefix+"0123456789abcdef0123456789abcdef", [32]byte{1}, scope); err != nil {
		return fmt.Errorf("resume child with exact scope: %w", err)
	}
	if status, err := windows.WaitForSingleObject(child.process.Process, 10000); err != nil || status != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("fixture process wait status %d: %w", status, err)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(child.process.Process, &code); err != nil || code != 0 {
		return fmt.Errorf("fixture process exit code %d: %w", code, err)
	}
	return nil
}
