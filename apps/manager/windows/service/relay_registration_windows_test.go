package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func fixtureWindowsRelayRegistrationRoot(t *testing.T) string {
	t.Helper()
	root := windowsRelayQualifiedTestDirectory(t)
	if err := os.WriteFile(windowsRelayRegistrationPath(root), []byte(windowsRelayRegistrationRootMarker), 0600); err != nil {
		t.Fatal(err)
	}
	return root
}

func lockFixtureWindowsRelayRegistration(ctx context.Context, root string) (*windowsRelayRegistrationLease, error) {
	return lockWindowsRelayRegistrationFile(ctx, root, func(windows.Handle) bool { return true })
}

func TestWindowsRelayRegistrationAnchorAcceptsOnlyReadOnlyACEExpansion(t *testing.T) {
	const ownerAndWriters = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	const effectiveRead = "(A;;0x1200a9;;;LS)"
	const inheritedRead = "(A;OICIIO;GRGX;;;LS)"
	for _, test := range []struct {
		name, sddl string
		directory, want bool
	}{
		{"direct-read", ownerAndWriters + "(A;OICI;GRGX;;;LS)", false, true},
		{"split-read", ownerAndWriters + effectiveRead + inheritedRead, false, true},
		{"inherited-write", ownerAndWriters + effectiveRead + "(A;OICIIO;GW;;;LS)", false, false},
		{"foreign-extra", ownerAndWriters + effectiveRead + "(A;OICIIO;GRGX;;;BU)", false, false},
		{"extra-applicable", ownerAndWriters + effectiveRead + "(A;OICI;GRGX;;;LS)", false, false},
		{"directory-direct-read", ownerAndWriters + "(A;OICI;GRGX;;;LS)", true, true},
		{"directory-split-read", ownerAndWriters + effectiveRead + inheritedRead, true, true},
		{"directory-noninheritable-admin", "O:BAD:P(A;;FA;;;SY)(A;OICI;FA;;;BA)" + effectiveRead + inheritedRead, true, false},
		{"directory-inherited-write", ownerAndWriters + effectiveRead + "(A;OICIIO;GW;;;LS)", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			descriptor, err := windows.SecurityDescriptorFromString(test.sddl)
			if err != nil {
				t.Fatal(err)
			}
			got := windowsRelayRegistrationDescriptorSecurity(descriptor)
			if test.directory {
				got = windowsRelayReadOnlyDescriptorSecurity(descriptor, true)
			}
			if got != test.want {
				t.Fatalf("qualified = %t, want %t", got, test.want)
			}
		})
	}
}

func TestWindowsRelayRegistrationLocksExactInstallationAndBoundsWait(t *testing.T) {
	root := fixtureWindowsRelayRegistrationRoot(t)
	held, err := lockFixtureWindowsRelayRegistration(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	defer held.close()
	if marker, err := os.ReadFile(windowsRelayRegistrationPath(root)); err != nil || string(marker) != windowsRelayRegistrationRootMarker {
		t.Fatalf("byte lock interfered with reading root ownership marker: %v", err)
	}
	if handle, err := windows.CreateFile(wide(windowsRelayRegistrationPath(root)), windows.DELETE|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		if err == nil {
			windows.CloseHandle(handle)
		}
		t.Fatalf("registration anchor could be overwritten or deleted while locked: %v", err)
	}
	other := fixtureWindowsRelayRegistrationRoot(t)
	otherLease, err := lockFixtureWindowsRelayRegistration(t.Context(), other)
	if err != nil {
		t.Fatal(err)
	}
	if err := otherLease.close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if lease, err := lockFixtureWindowsRelayRegistration(ctx, root); !errors.Is(err, context.DeadlineExceeded) {
		if lease != nil {
			_ = lease.close()
		}
		t.Fatalf("same installation lock was not bounded: %v", err)
	}
	if err := held.close(); err != nil {
		t.Fatal(err)
	}
	lease, err := lockFixtureWindowsRelayRegistration(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRelayRegistrationRequiresExistingTrustedAnchor(t *testing.T) {
	for _, variant := range []string{"absent", "wrong-body", "hard-link", "untrusted"} {
		t.Run(variant, func(t *testing.T) {
			root := windowsRelayQualifiedTestDirectory(t)
			path := windowsRelayRegistrationPath(root)
			want := errWindowsRelayRegistration
			if variant == "absent" {
				want = errWindowsRelayRegistrationMissing
			} else {
				marker := windowsRelayRegistrationRootMarker
				if variant == "wrong-body" {
					marker = "x" + marker[1:]
				}
				if err := os.WriteFile(path, []byte(marker), 0600); err != nil {
					t.Fatal(err)
				}
				if variant == "hard-link" {
					if err := os.Link(path, path+".alias"); err != nil {
						t.Fatal(err)
					}
				}
			}
			lease, err := lockWindowsRelayRegistrationFile(t.Context(), root, func(windows.Handle) bool { return variant != "untrusted" })
			if lease != nil {
				_ = lease.close()
			}
			if !errors.Is(err, want) {
				t.Fatalf("invalid registration anchor accepted: %v", err)
			}
			if variant == "absent" {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("acquisition attempted to create the ownership anchor: %v", err)
				}
			}
		})
	}
}

func TestWindowsRelayRegistrationFixtureProcess(t *testing.T) {
	if len(os.Args) != 5 || os.Args[2] != "--" {
		return
	}
	lease, err := lockFixtureWindowsRelayRegistration(t.Context(), os.Args[3])
	if err != nil {
		t.Fatal(err)
	}
	defer lease.close()
	if err := os.WriteFile(os.Args[4], []byte("held"), 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(12 * time.Second)
}

func TestWindowsRelayRegistrationReleasesAfterOwnerProcessExit(t *testing.T) {
	root := fixtureWindowsRelayRegistrationRoot(t)
	ready := filepath.Join(t.TempDir(), "ready")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, executable(), "-test.run=^TestWindowsRelayRegistrationFixtureProcess$", "--", root, ready)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(15 * time.Millisecond):
		}
	}
	wait, stop := context.WithTimeout(ctx, 80*time.Millisecond)
	if lease, err := lockFixtureWindowsRelayRegistration(wait, root); !errors.Is(err, context.DeadlineExceeded) {
		stop()
		if lease != nil {
			_ = lease.close()
		}
		t.Fatalf("another process bypassed the lock: %v", err)
	}
	stop()
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err == nil {
		t.Fatal("fixture owner should have exited forcibly")
	}
	lease, err := lockFixtureWindowsRelayRegistration(ctx, root)
	if err != nil {
		t.Fatalf("kernel did not release the exited owner's lock: %v", err)
	}
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRelayRegistrationWrapperChecksEnrollmentAfterWait(t *testing.T) {
	root := fixtureWindowsRelayRegistrationRoot(t)
	held, err := lockFixtureWindowsRelayRegistration(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	defer held.close()
	attempted := make(chan struct{})
	status := make(chan svc.Status, 4)
	done := make(chan uint32, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	go func() {
		_, code := (&service{"server", root}).executeWithJobSnapshots([]string{serviceName("server", root)},
			make(chan svc.ChangeRequest), status, rejectFixtureCommunity, rejectFixturePark, &windowsRelayJobSnapshots{},
			func(context.Context, string) (*windowsRelayRegistrationLease, error) {
				close(attempted)
				return lockFixtureWindowsRelayRegistration(ctx, root)
			}, nil)
		done <- code
	}()
	requireFixtureSCMEvent(t, status, svc.Status{State: svc.StartPending, WaitHint: 30000})
	requireFixtureSCMEvent(t, attempted, struct{}{})
	select {
	case code := <-done:
		t.Fatalf("wrapper bypassed the held registration: %d", code)
	default:
	}
	path := windowsRelayEnrollmentPath(root)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := held.close(); err != nil {
		t.Fatal(err)
	}
	requireFixtureSCMEvent(t, done, uint32(1))
	for _, operation := range []string{"stop-server", "uninstall-server"} {
		if err := control(operation, root); !errors.Is(err, errWindowsRelayManagedControl) ||
			!errors.Is(err, errWindowsRelayEnrollmentInvalid) {
			t.Fatalf("%s did not reject the uncertain managed state before SCM access: %v", operation, err)
		}
	}
}

func TestWindowsRelayRegistrationWrapperStopsWhileControlOwnsLock(t *testing.T) {
	root := fixtureWindowsRelayRegistrationRoot(t)
	stopFile := filepath.Join(root, "var", "log", "pawtalk", "stop-server")
	if err := os.MkdirAll(filepath.Dir(stopFile), 0700); err != nil {
		t.Fatal(err)
	}
	status := make(chan svc.Status, 4)
	requests := make(chan svc.ChangeRequest, 2)
	done := make(chan uint32, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	run := func(context.Context, string, windows.Handle) error {
		ticker := time.NewTicker(15 * time.Millisecond)
		defer ticker.Stop()
		for {
			if _, err := os.Stat(stopFile); err == nil {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
		}
	}
	go func() {
		_, code := (&service{"server", root}).executeWithJobSnapshots([]string{serviceName("server", root)},
			requests, status, run, rejectFixturePark, &windowsRelayJobSnapshots{},
			func(context.Context, string) (*windowsRelayRegistrationLease, error) {
				return lockFixtureWindowsRelayRegistration(ctx, root)
			}, nil)
		done <- code
	}()
	requireFixtureSCMEvent(t, status, svc.Status{State: svc.StartPending, WaitHint: 30000})
	requireFixtureSCMEvent(t, status, svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown})
	held, err := lockFixtureWindowsRelayRegistration(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer held.close()
	requests <- svc.ChangeRequest{Cmd: svc.Stop}
	requireFixtureSCMEvent(t, status, svc.Status{State: svc.StopPending, WaitHint: 30000})
	requireFixtureSCMEvent(t, done, uint32(0))
}
