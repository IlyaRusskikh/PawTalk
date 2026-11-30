package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayCheckpointDuplexHasByteSemantics(t *testing.T) {
	descriptor := checkpointFixtureDescriptor(t)
	parent, handle, err := openWindowsRelayCheckpointDuplex(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	peer := os.NewFile(uintptr(handle), "checkpoint peer")
	defer peer.Close()
	for _, stream := range []*os.File{parent, peer} {
		if err := stream.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	for _, direction := range [][2]*os.File{{parent, peer}, {peer, parent}} {
		if _, err := direction[0].Write([]byte{1, 2, 3, 4, 5, 6}); err != nil {
			t.Fatal(err)
		}
		var header [2]byte
		var payload [4]byte
		if _, err := io.ReadFull(direction[1], header[:]); err != nil || header != [2]byte{1, 2} {
			t.Fatalf("header=%v err=%v", header, err)
		}
		if _, err := io.ReadFull(direction[1], payload[:]); err != nil || payload != [4]byte{3, 4, 5, 6} {
			t.Fatalf("body=%v err=%v", payload, err)
		}
	}
}

func TestWindowsRelayCheckpointLaunchInheritsExactCapabilities(t *testing.T) {
	exe := os.Getenv("PAWTALK_TEST_RELAY_CHECKPOINT_BOOTSTRAP_EXE")
	if exe == "" {
		t.Skip("requires a disposable compiled Server checkpoint test binary")
	}
	if !filepath.IsAbs(exe) || filepath.Base(exe) != "pawtalk-relay-checkpoint-server.exe" {
		t.Fatal("invalid checkpoint test executable")
	}
	root := windowsRelayQualifiedTestDirectory(t)
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	if err := os.MkdirAll(control, 0700); err != nil {
		t.Fatal(err)
	}
	plan := windowsRelayVerifiedLaunchPlan{
		binding: windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
			Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)},
		stateBinding: strings.Repeat("d", 64),
	}
	descriptor := checkpointFixtureDescriptor(t)
	checkpoint, err := openWindowsRelayCheckpointLaunch(root, plan.binding, descriptor, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer checkpoint.close()
	if err := os.Rename(checkpoint.path, checkpoint.path+"-substitute"); err == nil {
		t.Fatal("staging name could be moved while the original directory was pinned")
	}
	if err := os.WriteFile(filepath.Join(checkpoint.path, "sentinel"), []byte("checkpoint fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	scope, err := plan.scopedBootstrap()
	if err != nil {
		t.Fatal(err)
	}
	child, err := createWindowsRelaySuspendedChildWithCheckpoint(exe, func(handle windows.Handle) []string {
		return []string{"-test.run=^TestWindowsRelayCheckpointBootstrapManagerFixture$", "--",
			strconv.FormatUint(uint64(handle), 10), checkpoint.path}
	}, root, nil, 0, descriptor, 0, nil, true, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer child.close()
	if checkpoint.peer != 0 {
		t.Fatal("Manager retained a copy of the Server endpoint")
	}
	if err := child.resumeWithScope(windowsRelayPipePrefix+strings.Repeat("f", 32), [32]byte{1}, scope); err != nil {
		t.Fatal(err)
	}
	if err := checkpoint.parent.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := checkpoint.parent.Write([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 3)
	if _, err := io.ReadFull(checkpoint.parent, reply); err != nil || !bytes.Equal(reply, []byte{4, 5, 6}) {
		t.Fatalf("compiled Server did not use its inherited endpoint: %v %v", reply, err)
	}
	if state, err := windows.WaitForSingleObject(child.process.Process, 5000); state != windows.WAIT_OBJECT_0 || err != nil {
		t.Fatalf("checkpoint test Server did not exit: %d %v", state, err)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(child.process.Process, &code); code != 0 || err != nil {
		t.Fatalf("checkpoint test Server exit: %d %v", code, err)
	}
}

func checkpointFixtureDescriptor(t *testing.T) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	return descriptor
}
