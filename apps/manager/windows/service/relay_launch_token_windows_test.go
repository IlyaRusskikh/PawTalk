package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const windowsRelayFixtureServiceSID = "S-1-5-80-101-102-103-104-105"
const windowsRelayFixtureDefaultDACL = "D:(A;;GA;;;SY)(A;;GA;;;" + windowsRelayFixtureServiceSID + ")(A;;RC;;;OW)"

func setWindowsRelayFixtureDefaultDACL(t *testing.T, token windows.Token, sddl string) {
	t.Helper()
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil {
		t.Fatalf("invalid test DACL: %v", err)
	}
	defaults := windowsTokenDefaultDACL{acl: acl}
	if err := windows.SetTokenInformation(token, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&defaults)),
		uint32(unsafe.Sizeof(defaults))); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(descriptor)
}

func TestWindowsRelayThreadDefaultsRequireRestrictedOwnerRights(t *testing.T) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	service, err := windows.StringToSid(windowsRelayFixtureServiceSID)
	if err != nil {
		t.Fatal(err)
	}
	var original windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE, &original); err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	var token windows.Token
	if err := windows.DuplicateTokenEx(original, windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_IMPERSONATE,
		nil, windows.SecurityImpersonation, windows.TokenImpersonation, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	const systemAndService = "D:(A;;GA;;;SY)(A;;GA;;;" + windowsRelayFixtureServiceSID + ")"
	const ownerRead = "(A;;RC;;;OW)"
	for _, test := range []struct {
		name, dacl string
		allowed    bool
	}{
		{"explicit service and limited owner", systemAndService + ownerRead, true},
		{"missing service", "D:(A;;GA;;;SY)" + ownerRead, false},
		{"missing System", "D:(A;;GA;;;" + windowsRelayFixtureServiceSID + ")" + ownerRead, false},
		{"zero System mask", "D:(A;;0x0;;;SY)(A;;GA;;;" + windowsRelayFixtureServiceSID + ")" + ownerRead, false},
		{"zero service mask", "D:(A;;GA;;;SY)(A;;0x0;;;" + windowsRelayFixtureServiceSID + ")" + ownerRead, false},
		{"read-only service mask", "D:(A;;GA;;;SY)(A;;RC;;;" + windowsRelayFixtureServiceSID + ")" + ownerRead, false},
		{"object-specific System mask", "D:(A;;0x001fffff;;;SY)(A;;GA;;;" + windowsRelayFixtureServiceSID + ")" + ownerRead, false},
		{"implicit owner write rights", systemAndService, false},
		{"explicit owner write rights", systemAndService + "(A;;RCWD;;;OW)", false},
		{"shared LocalService", systemAndService + ownerRead + "(A;;GA;;;LS)", false},
		{"all services", systemAndService + ownerRead + "(A;;GA;;;S-1-5-80-0)", false},
		{"inherited-only owner rights", systemAndService + "(A;OIIO;RC;;;OW)", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			setWindowsRelayFixtureDefaultDACL(t, token, test.dacl)
			err := verifyWindowsRelayThreadDefaults(token, service, system)
			if test.allowed && err != nil || !test.allowed && !errors.Is(err, errWindowsRelayThreadIsolation) {
				t.Fatalf("default token ACL qualification = %v, want accepted=%v", err, test.allowed)
			}
		})
	}
}

func TestWindowsRelayPrimaryTokenPreparationLeavesSourceDefaultsUnchanged(t *testing.T) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	service, err := windows.StringToSid(windowsRelayFixtureServiceSID)
	if err != nil {
		t.Fatal(err)
	}
	var processToken windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE, &processToken); err != nil {
		t.Fatal(err)
	}
	defer processToken.Close()
	var source windows.Token
	const sourceRights = windows.TOKEN_DUPLICATE | windows.TOKEN_QUERY | windows.TOKEN_ADJUST_DEFAULT
	if err := windows.DuplicateTokenEx(processToken, sourceRights, nil, windows.SecurityImpersonation, windows.TokenPrimary, &source); err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	setWindowsRelayFixtureDefaultDACL(t, source, "D:(A;;GA;;;SY)")
	allServices, err := windows.StringToSid("S-1-5-80-0")
	if err != nil {
		t.Fatal(err)
	}
	if token, err := prepareWindowsRelayPrimaryToken(source, allServices, system); !errors.Is(err, errWindowsRelayThreadIsolation) {
		if token != 0 {
			token.Close()
		}
		t.Fatalf("the launch token accepted a shared service SID: %v", err)
	}
	child, err := prepareWindowsRelayPrimaryToken(source, service, system)
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	if windowsRelayFixtureTokenID(t, child) == windowsRelayFixtureTokenID(t, source) {
		t.Fatal("the launcher must use a private token for the child")
	}
	if err := verifyWindowsRelayThreadDefaults(child, service, system); err != nil {
		t.Fatal(err)
	}
	if err := verifyWindowsRelayThreadDefaults(source, service, system); !errors.Is(err, errWindowsRelayThreadIsolation) {
		t.Fatalf("the source token's original defaults were unexpectedly qualified: %v", err)
	}
	tokenType, err := windowsRelayFixtureTokenType(child)
	if err != nil || tokenType != windows.TokenPrimary {
		t.Fatalf("child token type = %d, %v", tokenType, err)
	}
}

func windowsRelayFixtureTokenType(token windows.Token) (uint32, error) {
	var value, size uint32
	err := windows.GetTokenInformation(token, windows.TokenType, (*byte)(unsafe.Pointer(&value)), uint32(unsafe.Sizeof(value)), &size)
	return value, err
}

func windowsRelayFixtureTokenID(t *testing.T, token windows.Token) string {
	t.Helper()
	// TOKEN_STATISTICS starts with the kernel's per-token LUID.
	var statistics [128]byte
	var size uint32
	if err := windows.GetTokenInformation(token, windows.TokenStatistics, &statistics[0], uint32(len(statistics)), &size); err != nil || size < 8 {
		t.Fatalf("token identity unavailable: %v", err)
	}
	return hex.EncodeToString(statistics[:8])
}

func TestWindowsRelayThreadDefaultsNativeChild(t *testing.T) {
	parentToken := os.Getenv("PAWTALK_TEST_RELAY_PARENT_TOKEN")
	if parentToken == "" {
		return
	}
	var primary windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT, &primary); err != nil {
		t.Fatal(err)
	}
	defer primary.Close()
	if windowsRelayFixtureTokenID(t, primary) == parentToken {
		t.Fatal("fixture refuses to modify a token shared with its parent")
	}
	setWindowsRelayFixtureDefaultDACL(t, primary, windowsRelayFixtureDefaultDACL)
	// An elevated runner may use Administrators as its token's default owner.
	// Create the fixture with the exact current user as owner; changing the
	// owner afterward is correctly denied by the restricted thread DACL.
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	security, err := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + windowsRelayFixtureDefaultDACL)
	if err != nil {
		t.Fatal(err)
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: security}
	createThread := windows.NewLazySystemDLL("kernel32.dll").NewProc("CreateThread")
	entry := windows.NewCallback(func(uintptr) uintptr { return 0 })
	var tid uint32
	thread, _, err := createThread.Call(uintptr(unsafe.Pointer(&attributes)), 0, entry, 0,
		windows.CREATE_SUSPENDED, uintptr(unsafe.Pointer(&tid)))
	runtime.KeepAlive(security)
	if thread == 0 {
		t.Fatal(err)
	}
	defer windows.CloseHandle(windows.Handle(thread))
	fmt.Println(tid)
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
	if count, err := windows.ResumeThread(windows.Handle(thread)); err != nil || count != 1 {
		t.Fatalf("fixture thread did not resume: %d, %v", count, err)
	}
	if state, err := windows.WaitForSingleObject(windows.Handle(thread), 3000); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("fixture thread did not exit: %d, %v", state, err)
	}
}

func TestWindowsRelayNativeThreadDeniesSameAccountControl(t *testing.T) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if user.User.Sid.Equals(system) {
		t.Skip("same-account rights check requires the ordinary unprivileged Windows test account")
	}
	withoutDebugPrivilege(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, executable(), "-test.run=^TestWindowsRelayThreadDefaultsNativeChild$")
	child.Env = append(os.Environ(), "PAWTALK_TEST_RELAY_PARENT_TOKEN="+windowsRelayFixtureTokenID(t, windows.GetCurrentProcessToken()))
	child.Stderr = os.Stderr
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			cancel()
			_ = child.Wait()
		}
	}()
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	tid, err := strconv.ParseUint(strings.TrimSpace(line), 10, 32)
	if err != nil {
		t.Fatalf("isolated child did not publish its fixture thread: %q", line)
	}
	ownerView, err := windows.OpenThread(windows.READ_CONTROL, false, uint32(tid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(ownerView)
	descriptor, err := windows.GetSecurityInfo(ownerView, windows.SE_KERNEL_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.Equals(user.User.Sid) {
		t.Fatalf("native fixture did not exercise the same-account owner: %v", err)
	}
	for _, requested := range []uint32{windows.WRITE_DAC, windows.THREAD_SET_CONTEXT, windows.THREAD_SUSPEND_RESUME} {
		if handle, err := windows.OpenThread(requested, false, uint32(tid)); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			if err == nil {
				windows.CloseHandle(handle)
			}
			t.Fatalf("same-account owner unexpectedly obtained thread access %#x: %v", requested, err)
		}
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
}
