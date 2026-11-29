package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Windows Manager cohort may launch this compiled Server test binary to
// exercise both sides of the inherited launch channel in real child processes.
func TestWindowsRelayBootstrapNativeChild(t *testing.T) {
	if len(os.Args) < 6 || os.Args[len(os.Args)-5] != "--" {
		return
	}
	args := os.Args[len(os.Args)-4:]
	var handles [2]windows.Handle
	for i := range handles {
		value, err := strconv.ParseUint(args[i], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		handles[i] = windows.Handle(value)
	}
	parent, err := strconv.ParseUint(args[2], 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(args[3]) != "launch-report" {
		t.Fatal("invalid isolated fixture output")
	}
	if stdin, _ := windows.GetStdHandle(windows.STD_INPUT_HANDLE); stdin == handles[0] {
		t.Fatal("Relay bootstrap unexpectedly uses stdin")
	}
	_ = windows.SetEvent(handles[1])
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := readWindowsRelayBootstrap(handles[0], user.User.Sid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(bootstrap.manager)
	defer clear(bootstrap.secret[:])
	if pid, err := windows.GetProcessId(bootstrap.manager); err != nil || pid != uint32(parent) {
		t.Fatalf("Manager launch capability points to PID %d, expected %d: %v", pid, parent, err)
	}
	if state, err := windows.WaitForSingleObject(bootstrap.manager, 0); err != nil || state != uint32(windows.WAIT_TIMEOUT) {
		t.Fatalf("Manager launch capability is not live: %d, %v", state, err)
	}
	nonce, err := hex.DecodeString(strings.TrimPrefix(bootstrap.pipe, relayWindowsPipePrefix))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(args[3], append(nonce, bootstrap.secret[:]...), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRelayBootstrapConsumesOneProtectedInheritedFrame(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	owner := user.User.Sid
	descriptor, err := windows.SecurityDescriptorFromString("O:" + owner.String() + "D:P(A;;GA;;;" + owner.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		length  int
		allowed bool
	}{
		{"single-frame", 64, true},
		{"short", 63, false},
		{"trailing", 65, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			current := windows.CurrentProcess()
			var manager windows.Handle
			if err := windows.DuplicateHandle(current, current, current, &manager,
				windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, true, 0); err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(manager)
			attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
				InheritHandle: 1, SecurityDescriptor: descriptor}
			var read, write windows.Handle
			if err := windows.CreatePipe(&read, &write, &attributes, 256); err != nil {
				t.Fatal(err)
			}
			var frame [65]byte
			copy(frame[:8], "PTRLYW01")
			binary.BigEndian.PutUint64(frame[8:16], uint64(manager))
			for i := 16; i < 32; i++ {
				frame[i] = 0xab
			}
			frame[32] = 42
			var size uint32
			err := windows.WriteFile(write, frame[:test.length], &size, nil)
			windows.CloseHandle(write)
			if err != nil || int(size) != test.length {
				windows.CloseHandle(read)
				t.Fatalf("bootstrap fixture write: %d, %v", size, err)
			}
			bootstrap, err := readWindowsRelayBootstrap(read, owner)
			if !test.allowed {
				if !errors.Is(err, errRelayHostObservationDenied) {
					t.Fatalf("malformed inherited bootstrap was accepted: %v", err)
				}
				return
			}
			if err != nil || bootstrap.manager != manager || bootstrap.secret != ([32]byte{42}) ||
				bootstrap.pipe != relayWindowsPipePrefix+strings.Repeat("ab", 16) {
				t.Fatalf("inherited launch capability did not decode: %v", err)
			}
			pid, err := windows.GetProcessId(bootstrap.manager)
			if err != nil || pid != uint32(os.Getpid()) {
				t.Fatalf("wrong retained Manager capability: %d, %v", pid, err)
			}
			if relayWindowsHandleInherited(manager) {
				t.Fatal("retained Manager capability remains inheritable")
			}
		})
	}
}
