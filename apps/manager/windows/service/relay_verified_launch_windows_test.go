package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func windowsRelayQualifiedTestDirectory(t *testing.T) string {
	t.Helper()
	var path [32768]uint16
	n, err := windows.GetLongPathName(wide(t.TempDir()), &path[0], uint32(len(path)))
	if err != nil || n == 0 || n >= uint32(len(path)) {
		t.Fatalf("resolve fixture directory: %v", err)
	}
	return windows.UTF16ToString(path[:n])
}

func TestWindowsRelayQualifiedLaunchPinsVerifiedImage(t *testing.T) {
	path := filepath.Join(windowsRelayQualifiedTestDirectory(t), "server.exe")
	content := []byte("isolated image fixture")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	if image, err := openWindowsRelayVerifiedImage(path, sha256.Sum256(nil)); !errors.Is(err, errWindowsRelayLaunchPlan) {
		if image != nil {
			image.Close()
		}
		t.Fatalf("mismatched image accepted: %v", err)
	}
	image, err := openWindowsRelayVerifiedImage(path, sha256.Sum256(content))
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	write, err := os.OpenFile(path, os.O_WRONLY, 0)
	if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		if write != nil {
			write.Close()
		}
		t.Fatalf("pinned image could be opened for modification: %v", err)
	}
	parent, err := windows.CreateFile(wide(filepath.Dir(path)), windows.DELETE, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		if err == nil {
			windows.CloseHandle(parent)
		}
		t.Fatalf("parent directory could be opened for rename while verifying the image: %v", err)
	}
	if err := image.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("now released"), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRelayQualifiedLaunchRejectsImageAliases(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	target := filepath.Join(root, "release")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	content := []byte("verified release fixture")
	digest := sha256.Sum256(content)
	path := filepath.Join(target, "server.exe")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	image, err := openWindowsRelayVerifiedImage(path, digest)
	if err != nil {
		t.Fatalf("regular fixture image failed qualification: %v", err)
	}
	if err := image.Close(); err != nil {
		t.Fatal(err)
	}
	t.Run("hard link", func(t *testing.T) {
		alias := filepath.Join(root, "alias.exe")
		if err := os.Link(path, alias); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(alias) })
		if image, err := openWindowsRelayVerifiedImage(path, digest); !errors.Is(err, errWindowsRelayLaunchPlan) {
			if image != nil {
				image.Close()
			}
			t.Fatalf("multiply linked image accepted: %v", err)
		}
	})
	t.Run("directory junction", func(t *testing.T) {
		alias := filepath.Join(root, "redirect")
		if output, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", alias, target).CombinedOutput(); err != nil {
			t.Fatalf("create fixture junction: %v (%s)", err, output)
		}
		t.Cleanup(func() { _ = os.Remove(alias) })
		if image, err := openWindowsRelayVerifiedImage(filepath.Join(alias, "server.exe"), digest); !errors.Is(err, errWindowsRelayLaunchPlan) {
			if image != nil {
				image.Close()
			}
			t.Fatalf("image reached through a junction was accepted: %v", err)
		}
	})
}

func TestWindowsRelayQualifiedLaunchFixtureProcess(t *testing.T) {
	if len(os.Args) != 6 || os.Args[2] != "--" {
		return
	}
	switch os.Args[3] {
	case "server":
		if os.Getenv("PAWTALK_FIXTURE_LAUNCH_SCOPE") != "qualified" || os.Getenv("PAWTALK_FIXTURE_EXCLUDED_SCOPE") != "" {
			t.Fatal("child did not receive the exact qualified launch environment")
		}
		handle, err := strconv.ParseUint(os.Args[4], 10, 64)
		if err != nil || handle == 0 {
			t.Fatal("invalid bootstrap handle")
		}
		bootstrap := os.NewFile(uintptr(handle), "private bootstrap")
		frame, err := io.ReadAll(io.LimitReader(bootstrap, 65))
		bootstrap.Close()
		if err != nil || len(frame) != 64 || string(frame[:8]) != windowsRelayBootstrapMagic {
			t.Fatal("missing private bootstrap")
		}
		clear(frame)
		if err := os.WriteFile(os.Args[5], nil, 0600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(8 * time.Second)
	case "ready", "deny":
		frame, err := readWindowsRelayWorkerFrame(os.Stdin)
		if err != nil || len(frame) <= 32 {
			t.Fatal("missing authority worker bootstrap")
		}
		clear(frame)
		if err := writeWindowsRelayWorkerFrame(os.Stdout, []byte(os.Args[3])); err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, os.Stdin)
	}
}

func TestWindowsRelayQualifiedLaunchOwnsChildLifetime(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	binding := windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("5", 32)}
	imagePath := filepath.Join(windowsRelayQualifiedTestDirectory(t), "server.exe")
	fixture, err := os.ReadFile(executable())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(imagePath, fixture, 0600); err != nil {
		t.Fatal(err)
	}
	image, err := openWindowsRelayVerifiedImage(imagePath, sha256.Sum256(fixture))
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	t.Setenv("PAWTALK_FIXTURE_EXCLUDED_SCOPE", "manager-only")
	environment := utf16.Encode([]rune("PAWTALK_FIXTURE_LAUNCH_SCOPE=qualified\x00SystemRoot=" + os.Getenv("SystemRoot") + "\x00\x00"))
	const helper = "-test.run=^TestWindowsRelayQualifiedLaunchFixtureProcess$"
	for _, test := range []struct {
		name, worker string
		want         error
	}{
		{"worker-denies-before-child-resumes", "deny", errWindowsRelayPeer},
		{"cancel-stops-resumed-child", "ready", context.Canceled},
		{"loss-of-parked-source-stops-child", "ready", errWindowsRelayPeer},
	} {
		t.Run(test.name, func(t *testing.T) {
			work := windowsRelayQualifiedTestDirectory(t)
			report := filepath.Join(work, "resumed")
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			directories, err := pinWindowsRelayLaunchDirectories(work)
			if err != nil {
				t.Fatal(err)
			}
			defer directories.close()
			// The same-account fixture exercises the real native primitives
			// without modifying an installed SCM server or reading its token.
			child, err := createWindowsRelaySuspendedChild(image.Name(), func(handle windows.Handle) []string {
				return []string{helper, "--", "server", strconv.FormatUint(uint64(handle), 10), report}
			}, work, &environment[0], descriptor)
			if err != nil {
				t.Fatal(err)
			}
			defer child.close()
			if !windowsRelayMatchesImage(child.process.Process, image.Name()) ||
				windowsRelayMatchesImage(child.process.Process, filepath.Join(work, "foreign.exe")) {
				t.Fatal("suspended process image check did not bind the actual executable")
			}
			directories.close()
			var source atomic.Bool
			source.Store(true)
			done := make(chan error, 1)
			go func() {
				done <- runWindowsRelayChild(ctx, child, binding, nil, source.Load, func() (*windowsRelayHostPipe, error) {
					return bindWindowsRelayHostPipe(child.process.Process, descriptor)
				}, func(ctx context.Context, handles []string) *exec.Cmd {
					return exec.CommandContext(ctx, executable(), append([]string{helper, "--", test.worker}, handles...)...)
				})
			}()
			var returned error
			if test.worker == "ready" {
				wait := time.NewTicker(15 * time.Millisecond)
				defer wait.Stop()
				for {
					if _, err := os.Stat(report); err == nil {
						break
					}
					select {
					case err := <-done:
						t.Fatalf("launch returned before the child processed its bootstrap: %v", err)
					case <-ctx.Done():
						<-done
						t.Fatal("child never processed its bootstrap")
					case <-wait.C:
					}
				}
				if errors.Is(test.want, context.Canceled) {
					cancel()
				} else {
					source.Store(false)
				}
			}
			returned = <-done
			if !errors.Is(returned, test.want) || windowsRelayProcessAlive(child.process.Process) {
				t.Fatalf("qualified launch returned %v (want %v), child live: %v",
					returned, test.want, windowsRelayProcessAlive(child.process.Process))
			}
			if test.worker == "deny" {
				if _, err := os.Stat(report); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("worker denial let the child resume: %v", err)
				}
			}
		})
	}
}

func TestWindowsRelayQualifiedLaunchScopedBootstrapInterop(t *testing.T) {
	exe := os.Getenv("PAWTALK_TEST_RELAY_SERVER_BOOTSTRAP_EXE")
	if exe == "" {
		t.Skip("requires a disposable compiled Server test executable")
	}
	if !filepath.IsAbs(exe) || filepath.Base(exe) != "pawtalk-relay-bootstrap-server.exe" {
		t.Fatal("invalid isolated Server test executable")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	plan := windowsRelayVerifiedLaunchPlan{
		binding: windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
			Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("1", 32)},
		genesis: strings.Repeat("c", 64), stateBinding: strings.Repeat("d", 64),
	}
	metadata, err := plan.scopedBootstrap()
	if err != nil {
		t.Fatal(err)
	}
	const helper = "-test.run=^TestWindowsRelayScopedBootstrapNativeChild$"
	for _, test := range []struct {
		name        string
		wire        []byte
		wantSuccess bool
	}{
		{"authorized scope", metadata, true},
		{"surplus field", append([]byte(`{"unexpected":false,`), metadata[1:]...), false},
		{"different qualified state", bytes.Replace(metadata, []byte(plan.stateBinding), []byte(strings.Repeat("e", 64)), 1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			child, err := createWindowsRelaySuspendedChild(exe, func(handle windows.Handle) []string {
				return []string{helper, "--", strconv.FormatUint(uint64(handle), 10), strconv.Itoa(os.Getpid()),
					base64.RawURLEncoding.EncodeToString(metadata)}
			}, windowsRelayQualifiedTestDirectory(t), nil, descriptor)
			if err != nil {
				t.Fatal(err)
			}
			defer child.close()
			defer windows.TerminateProcess(child.process.Process, 1)
			if err := child.resumeWithScope(windowsRelayPipePrefix+strings.Repeat("1", 32), [32]byte{1}, test.wire); err != nil {
				t.Fatal(err)
			}
			if err := (&serviceProcess{handle: child.process.Process}).wait(6 * time.Second); err != nil {
				t.Fatal(err)
			}
			var code uint32
			if err := windows.GetExitCodeProcess(child.process.Process, &code); err != nil || (code == 0) != test.wantSuccess {
				t.Fatalf("Server child exited with code %d, success required %t: %v", code, test.wantSuccess, err)
			}
		})
	}
}
