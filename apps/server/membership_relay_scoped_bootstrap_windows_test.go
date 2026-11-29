package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func windowsScopedRelayBootstrapFixtureMetadata() relayWindowsScopedBootstrapMetadata {
	return relayWindowsScopedBootstrapMetadata{
		relayHostBinding: relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
			Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)},
		Genesis: strings.Repeat("d", 64), Policy: "pawtalk-relay-v1", StateBinding: strings.Repeat("e", 64),
	}
}

func windowsScopedRelayBootstrapFixtureFrame(manager windows.Handle, raw []byte) []byte {
	wire := make([]byte, 74, 74+len(raw))
	copy(wire, "PTRLYW03")
	binary.BigEndian.PutUint64(wire[8:16], uint64(manager))
	wire[16], wire[32] = 1, 42
	binary.BigEndian.PutUint16(wire[72:74], uint16(len(raw)))
	return append(wire, raw...)
}

func TestWindowsRelayScopedBootstrapCanonicalMetadata(t *testing.T) {
	valid := windowsScopedRelayBootstrapFixtureMetadata()
	encoded, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	parse := func(data []byte) (relayWindowsScopedBootstrapMetadata, error) {
		return decodeWindowsRelayScopedBootstrap(windowsScopedRelayBootstrapFixtureFrame(0, data))
	}
	if got, err := parse(encoded); err != nil || got != valid {
		t.Fatalf("canonical scoped metadata rejected: %v", err)
	}
	withoutGenesis := valid
	withoutGenesis.Genesis = ""
	withoutGenesisBytes, _ := json.Marshal(withoutGenesis)
	if got, err := parse(withoutGenesisBytes); err != nil || got != withoutGenesis {
		t.Fatalf("explicit empty genesis rejected: %v", err)
	}
	for _, test := range []struct{ name, json string }{
		{"duplicate", `{"project":"pawtalk-012345abcdef",` + string(encoded[1:])},
		{"extra", `{"limit":5,` + string(encoded[1:])},
		{"missing genesis", strings.Replace(string(withoutGenesisBytes), `"genesis":"",`, "", 1)},
		{"wrong policy", strings.Replace(string(encoded), "pawtalk-relay-v1", "pawtalk-relay-v2", 1)},
		{"malformed state binding", strings.Replace(string(encoded), valid.StateBinding, strings.ToUpper(valid.StateBinding), 1)},
		{"malformed genesis", strings.Replace(string(encoded), valid.Genesis, "not-a-genesis", 1)},
		{"wrong key spelling", strings.Replace(string(encoded), `"stateBinding"`, `"StateBinding"`, 1)},
		{"escaped key", strings.Replace(string(encoded), `"stateBinding"`, `"state\u0042inding"`, 1)},
		{"whitespace", string(encoded) + " "},
		{"oversized", strings.Repeat("x", 2049)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parse([]byte(test.json)); !errors.Is(err, errRelayHostObservationDenied) {
				t.Fatalf("noncanonical metadata accepted: %v", err)
			}
		})
	}
	wire := windowsScopedRelayBootstrapFixtureFrame(0, encoded)
	for _, bad := range [][]byte{wire[:73], wire[:len(wire)-1], append(wire, 0)} {
		if _, err := decodeWindowsRelayScopedBootstrap(bad); !errors.Is(err, errRelayHostObservationDenied) {
			t.Fatalf("mismatched scoped frame length accepted: %v", err)
		}
	}
}

func TestWindowsRelayScopedBootstrapConsumesOnlyQualifiedCapability(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	owner := user.User.Sid
	valid := windowsScopedRelayBootstrapFixtureMetadata()
	encoded, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name             string
		aclSuffix        string
		legacy           bool
		closedByReceiver bool
	}{
		{name: "scoped", closedByReceiver: true},
		{name: "old receiver denies V3", legacy: true, closedByReceiver: true},
		{name: "extra ACE", aclSuffix: "(A;;GR;;;BU)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			current := windows.CurrentProcess()
			var manager windows.Handle
			if err := windows.DuplicateHandle(current, current, current, &manager,
				windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, true, 0); err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(manager)
			descriptor, err := windows.SecurityDescriptorFromString("O:" + owner.String() + "D:P(A;;GA;;;" + owner.String() + ")" + test.aclSuffix)
			if err != nil {
				t.Fatal(err)
			}
			attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
				InheritHandle: 1, SecurityDescriptor: descriptor}
			wire := windowsScopedRelayBootstrapFixtureFrame(manager, encoded)
			var read, write windows.Handle
			if err := windows.CreatePipe(&read, &write, &attributes, uint32(len(wire)+1)); err != nil {
				t.Fatal(err)
			}
			var count uint32
			err = windows.WriteFile(write, wire, &count, nil)
			_ = windows.CloseHandle(write)
			if err != nil || int(count) != len(wire) {
				_ = windows.CloseHandle(read)
				t.Fatalf("write scoped fixture frame: %d, %v", count, err)
			}
			if !test.closedByReceiver {
				defer windows.CloseHandle(read)
			}
			if test.legacy {
				if _, err := readWindowsRelayBootstrap(read, owner); !errors.Is(err, errRelayHostObservationDenied) {
					t.Fatalf("legacy receiver accepted scoped bootstrap: %v", err)
				}
				return
			}
			got, err := readWindowsRelayScopedBootstrap(read, owner)
			if test.aclSuffix != "" {
				if !errors.Is(err, errRelayHostObservationDenied) || !relayWindowsHandleInherited(manager) {
					t.Fatalf("weak source consumed manager capability: %v", err)
				}
				return
			}
			defer clear(got.secret[:])
			if err != nil || got.metadata != valid || got.manager != manager || got.payload != 0 || got.secret != ([32]byte{42}) ||
				relayWindowsHandleInherited(manager) {
				t.Fatalf("scoped bootstrap did not retain only the qualified data and handles: %v", err)
			}
		})
	}
}

// The Manager native fixture invokes this helper in its exact suspended test
// child. Both processes use the ephemeral test account as the expected owner.
func TestWindowsRelayScopedBootstrapNativeChild(t *testing.T) {
	if len(os.Args) < 3 || os.Args[2] != "--" {
		return
	}
	if len(os.Args) != 6 {
		t.Fatal("invalid scoped launch fixture arguments")
	}
	handle, err := strconv.ParseUint(os.Args[3], 10, 64)
	if err != nil || uint64(windows.Handle(handle)) != handle {
		t.Fatal("invalid fixture bootstrap handle")
	}
	parent, err := strconv.ParseUint(os.Args[4], 10, 32)
	if err != nil || parent <= 1 {
		t.Fatal("invalid fixture manager PID")
	}
	raw, err := base64.RawURLEncoding.DecodeString(os.Args[5])
	if err != nil {
		t.Fatal("invalid expected launch metadata")
	}
	expected, err := decodeWindowsRelayScopedBootstrap(windowsScopedRelayBootstrapFixtureFrame(0, raw))
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := readQualifiedWindowsRelayScopedBootstrap(windows.Handle(handle), user.User.Sid, expected)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(bootstrap.secret[:])
	defer windows.CloseHandle(bootstrap.manager)
	if bootstrap.payload != 0 {
		defer windows.CloseHandle(bootstrap.payload)
	}
	pid, err := windows.GetProcessId(bootstrap.manager)
	if err != nil || pid != uint32(parent) || bootstrap.metadata != expected || relayWindowsHandleInherited(bootstrap.manager) {
		t.Fatalf("scoped child received an unexpected manager or metadata: %v", err)
	}
}
