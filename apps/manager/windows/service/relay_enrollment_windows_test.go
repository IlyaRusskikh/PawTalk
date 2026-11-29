package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func fixtureWindowsRelayEnrollmentSIDs(t *testing.T) (*windows.SID, *windows.SID) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	service, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid, service
}

func writeFixtureWindowsRelayEnrollment(t *testing.T, root, body string, owner, service *windows.SID, inherited bool) {
	t.Helper()
	path := windowsRelayEnrollmentPath(root)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:" + owner.String() + "D:P" +
		"(A;;FA;;;" + owner.String() + ")(A;;FR;;;" + service.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_WRITE|windows.WRITE_DAC, 0, &security, windows.CREATE_NEW, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	var wrote uint32
	if err := windows.WriteFile(handle, []byte(body), &wrote, nil); err != nil || wrote != uint32(len(body)) {
		t.Fatalf("fixture record write = %d, %v", wrote, err)
	}
	if inherited {
		dacl, _, err := descriptor.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWindowsRelayEnrollmentReadsOnlyExactProtectedMarker(t *testing.T) {
	owner, service := fixtureWindowsRelayEnrollmentSIDs(t)
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"missing-tree", "missing-record", "valid", "wrong-owner", "wrong-reader", "unprotected-dacl",
		"empty", "bad-body", "extra-body", "hard-link", "directory", "sharing-denial", "invalid-parent"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			path := windowsRelayEnrollmentPath(root)
			body := windowsRelayEnrollmentRecord
			expectedOwner, expectedService := owner, service
			switch scenario {
			case "wrong-owner":
				expectedOwner = system
				if owner.Equals(system) {
					expectedOwner = service
				}
			case "wrong-reader":
				expectedService = system
				if owner.Equals(system) {
					expectedService, err = windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
					if err != nil {
						t.Fatal(err)
					}
				}
			case "empty":
				body = ""
			case "bad-body":
				body = "x" + body[1:]
			case "extra-body":
				body = strings.TrimSuffix(body, "\n") + "\r\n"
			}
			switch scenario {
			case "missing-tree":
			case "missing-record":
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
			case "invalid-parent":
				if err := os.WriteFile(filepath.Join(root, "var"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.MkdirAll(path, 0700); err != nil {
					t.Fatal(err)
				}
			default:
				writeFixtureWindowsRelayEnrollment(t, root, body, owner, service, scenario == "unprotected-dacl")
			}
			switch scenario {
			case "hard-link":
				if err := os.Link(path, path+".other"); err != nil {
					t.Fatal(err)
				}
			case "sharing-denial":
				handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer windows.CloseHandle(handle)
			}
			calls := 0
			present, err := readWindowsRelayEnrollment(root, func(string) (*windows.SID, *windows.SID, error) {
				calls++
				return expectedOwner, expectedService, nil
			})
			switch scenario {
			case "missing-tree", "missing-record":
				if present || err != nil || calls != 0 {
					t.Fatalf("legacy absence = %t, error %v, SID lookups %d", present, err, calls)
				}
			case "valid":
				if !present || err != nil || calls != 1 {
					t.Fatalf("exact marker = %t, error %v, SID lookups %d", present, err, calls)
				}
			default:
				if present || !errors.Is(err, errWindowsRelayEnrollmentInvalid) {
					t.Fatalf("unsafe marker = %t, error %v", present, err)
				}
			}
		})
	}
}

func TestWindowsRelayEnrollmentRejectsOrdinaryWrapperAndSCMWrites(t *testing.T) {
	root := t.TempDir()
	path := windowsRelayEnrollmentPath(root)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"start-server", "install-server"} {
		if err := control(action, root); !errors.Is(err, errWindowsRelayEnrollmentInvalid) {
			t.Fatalf("%s did not deny before SCM access: %v", action, err)
		}
	}
	name := serviceName("server", root)
	_, status, done := startFixtureSCMServer(t, root, []string{name}, rejectFixtureCommunity, rejectFixturePark)
	requireFixtureSCMEvent(t, status, svc.Status{State: svc.StartPending, WaitHint: 30000})
	requireFixtureSCMEvent(t, done, uint32(1))

	parkCalls := make(chan struct{}, 1)
	_, status, done = startFixtureSCMServer(t, root, []string{name, windowsRelayParkArgument, fixtureRelayParkName},
		rejectFixtureCommunity, func(context.Context, string, string, func()) error {
			parkCalls <- struct{}{}
			return errWindowsRelayPark
		})
	requireFixtureSCMEvent(t, status, svc.Status{State: svc.StartPending, WaitHint: 30000})
	requireFixtureSCMEvent(t, parkCalls, struct{}{})
	requireFixtureSCMEvent(t, done, uint32(1))
}
