package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The native Manager fixture runs this in its resumed test Server process.
func TestWindowsRelayCheckpointBootstrapManagerFixture(t *testing.T) {
	if len(os.Args) < 3 || os.Args[2] != "--" {
		return
	}
	if len(os.Args) != 5 {
		t.Fatal("invalid checkpoint bootstrap fixture arguments")
	}
	value, err := strconv.ParseUint(os.Args[3], 10, 64)
	if err != nil || uint64(windows.Handle(value)) != value {
		t.Fatal("invalid fixture bootstrap handle")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	capability, err := readWindowsRelayScopedBootstrap(windows.Handle(value), user.User.Sid)
	if err != nil {
		t.Fatal(err)
	}
	defer capability.close()

	var resolved [32768]uint16
	length, err := windows.GetFinalPathNameByHandle(capability.checkpointStage, &resolved[0], uint32(len(resolved)), 0)
	if err != nil || length == 0 || length >= uint32(len(resolved)) {
		t.Fatalf("invalid checkpoint stage handle: %v", err)
	}
	stage, local := strings.CutPrefix(windows.UTF16ToString(resolved[:length]), `\\?\`)
	if !local || !strings.EqualFold(stage, filepath.Clean(os.Args[4])) {
		t.Fatal("Manager supplied a different checkpoint directory")
	}
	body, err := os.ReadFile(filepath.Join(stage, "sentinel"))
	if err != nil || !bytes.Equal(body, []byte("checkpoint fixture\n")) {
		t.Fatalf("unexpected checkpoint stage sentinel: %v", err)
	}
	channel := os.NewFile(uintptr(capability.checkpointPipe), "fixture checkpoint pipe")
	if channel == nil {
		t.Fatal("missing checkpoint pipe")
	}
	capability.checkpointPipe = 0
	defer channel.Close()
	if err := channel.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var request [3]byte
	if _, err := io.ReadFull(channel, request[:]); err != nil || request != [3]byte{1, 2, 3} {
		t.Fatalf("unexpected private checkpoint frame: %v", err)
	}
	if n, err := channel.Write([]byte{4, 5, 6}); err != nil || n != 3 {
		t.Fatalf("write checkpoint fixture reply: %d %v", n, err)
	}
}

func windowsCheckpointBootstrapFixtureFrame(manager, pipe, stage windows.Handle, metadata []byte) []byte {
	wire := make([]byte, 90, 90+len(metadata))
	copy(wire, "PTRLYW04")
	binary.BigEndian.PutUint64(wire[8:16], uint64(manager))
	wire[16], wire[32] = 1, 42
	binary.BigEndian.PutUint64(wire[72:80], uint64(pipe))
	binary.BigEndian.PutUint64(wire[80:88], uint64(stage))
	binary.BigEndian.PutUint16(wire[88:90], uint16(len(metadata)))
	return append(wire, metadata...)
}

func TestWindowsRelayCheckpointBootstrapCanonicalFrame(t *testing.T) {
	metadata := windowsScopedRelayBootstrapFixtureMetadata()
	raw, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	wire := windowsCheckpointBootstrapFixtureFrame(1, 2, 3, raw)
	if got, err := decodeWindowsRelayScopedBootstrap(wire); err != nil || got != metadata {
		t.Fatalf("canonical V4 frame rejected: %v", err)
	}
	for _, malformed := range [][]byte{wire[:89], wire[:len(wire)-1], append(append([]byte(nil), wire...), 0)} {
		if _, err := decodeWindowsRelayScopedBootstrap(malformed); !errors.Is(err, errRelayHostObservationDenied) {
			t.Fatalf("noncanonical V4 length accepted: %v", err)
		}
	}
}

func windowsCheckpointBootstrapFixtureSecurity(t *testing.T, owner *windows.SID, extra string) *windows.SecurityAttributes {
	t.Helper()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + owner.String() + "D:P(A;;GA;;;" + owner.String() + ")" + extra)
	if err != nil {
		t.Fatal(err)
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1, SecurityDescriptor: descriptor}
}

func windowsCheckpointBootstrapFixturePipe(t *testing.T, owner *windows.SID, extra string,
	pipeMode, clientFlags uint32) (windows.Handle, windows.Handle) {
	t.Helper()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(`\\.\pipe\PawTalk.Checkpoint.Test.` + hex.EncodeToString(nonce[:]))
	if err != nil {
		t.Fatal(err)
	}
	security := windowsCheckpointBootstrapFixtureSecurity(t, owner, extra)
	server, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		pipeMode|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 100, security)
	if err != nil {
		t.Fatal(err)
	}
	client, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, security, windows.OPEN_EXISTING, clientFlags, 0)
	if err != nil {
		windows.CloseHandle(server)
		t.Fatal(err)
	}
	return server, client
}

func TestWindowsRelayCheckpointBootstrapClaimsExactCapabilities(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	metadata := windowsScopedRelayBootstrapFixtureMetadata()
	raw, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name           string
		extraACL       string
		message        bool
		synchronous    bool
		useServer      bool
		wrongPeer      bool
		stageFile      bool
		stageAlias     bool
		bootstrapAlias bool
		valid          bool
	}{
		{name: "qualified", valid: true},
		{name: "nonprivate pipe ACL", extraACL: "(A;;GR;;;BU)"},
		{name: "message pipe", message: true},
		{name: "synchronous client", synchronous: true},
		{name: "server end", useServer: true},
		{name: "different Manager process", wrongPeer: true},
		{name: "regular file stage", stageFile: true},
		{name: "checkpoint handles alias", stageAlias: true},
		{name: "bootstrap handle aliases checkpoint pipe", bootstrapAlias: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner := user.User.Sid
			security := windowsCheckpointBootstrapFixtureSecurity(t, owner, "")
			var manager windows.Handle
			if test.wrongPeer {
				manager, err = windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, true, uint32(os.Getppid()))
			} else {
				current := windows.CurrentProcess()
				err = windows.DuplicateHandle(current, current, current, &manager,
					windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, true, 0)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if relayWindowsHandleInherited(manager) {
					_ = windows.CloseHandle(manager)
				}
			}()
			pipeMode, clientFlags := uint32(windows.PIPE_TYPE_BYTE), uint32(windows.FILE_FLAG_OVERLAPPED)
			if test.message {
				pipeMode = windows.PIPE_TYPE_MESSAGE
			}
			if test.synchronous {
				clientFlags = 0
			}
			server, client := windowsCheckpointBootstrapFixturePipe(t, owner, test.extraACL, pipeMode, clientFlags)
			defer windows.CloseHandle(server)
			defer func() {
				if relayWindowsHandleInherited(client) {
					_ = windows.CloseHandle(client)
				}
			}()
			stagePath := t.TempDir()
			if test.stageFile {
				file, err := os.CreateTemp(stagePath, "not-directory")
				if err != nil {
					t.Fatal(err)
				}
				stagePath = file.Name()
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
			}
			path, err := windows.UTF16PtrFromString(stagePath)
			if err != nil {
				t.Fatal(err)
			}
			stage, err := windows.CreateFile(path, windows.GENERIC_READ, windows.FILE_SHARE_READ,
				security, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if relayWindowsHandleInherited(stage) {
					_ = windows.CloseHandle(stage)
				}
			}()
			var read, write windows.Handle
			if err := windows.CreatePipe(&read, &write, security, 4096); err != nil {
				t.Fatal(err)
			}
			pipeValue, stageValue := client, stage
			switch {
			case test.useServer:
				pipeValue = server
			case test.stageAlias:
				stageValue = client
			case test.bootstrapAlias:
				pipeValue = read
			}
			wire := windowsCheckpointBootstrapFixtureFrame(manager, pipeValue, stageValue, raw)
			var written uint32
			err = windows.WriteFile(write, wire, &written, nil)
			_ = windows.CloseHandle(write)
			if err != nil || int(written) != len(wire) {
				_ = windows.CloseHandle(read)
				t.Fatalf("write V4 fixture: %d, %v", written, err)
			}
			got, err := readWindowsRelayScopedBootstrap(read, owner)
			defer got.close()
			if !test.valid {
				if !errors.Is(err, errRelayHostObservationDenied) || !relayWindowsHandleInherited(client) ||
					!relayWindowsHandleInherited(stage) {
					t.Fatalf("invalid capabilities were adopted: %v", err)
				}
				return
			}
			if err != nil || got.metadata != metadata || got.checkpointPipe != client || got.checkpointStage != stage ||
				relayWindowsHandleInherited(client) || relayWindowsHandleInherited(stage) || relayWindowsHandleInherited(manager) {
				t.Fatalf("V4 checkpoint handles were not claimed securely: %v", err)
			}
			got.close()
			for _, handle := range []windows.Handle{client, stage} {
				if _, err := windows.GetFileType(handle); !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
					t.Fatalf("claimed checkpoint handle still open: %v", err)
				}
			}
		})
	}
}
