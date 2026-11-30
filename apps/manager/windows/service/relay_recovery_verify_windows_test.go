package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayRecoveryVerificationProcess(t *testing.T) {
	if len(os.Args) != 13 || os.Args[2] != "--" {
		return
	}
	behavior := os.Args[3]
	args := os.Args[4:]
	handle, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil {
		os.Exit(2)
	}
	if _, err := windows.GetSecurityInfo(windows.Handle(handle), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		os.Exit(6)
	}
	directory := os.NewFile(uintptr(handle), "inherited-relay-candidate")
	names, err := directory.Readdirnames(-1)
	if err != nil || directory.Close() != nil || !reflect.DeepEqual(names, []string{"ciphertext"}) {
		os.Exit(3)
	}
	manifest, err := io.ReadAll(io.LimitReader(os.Stdin, 3))
	if err != nil || string(manifest) != "[]" || !filepath.IsAbs(args[1]) ||
		args[2] != filepath.Join(args[1], "retired.sqlite") ||
		!reflect.DeepEqual(args[3:9], []string{strings.Repeat("a", 64), strings.Repeat("b", 64), "4",
			strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64)}) {
		os.Exit(4)
	}
	fmt.Print(windowsRelayRecoveryVerified)
	if behavior == "extra" {
		fmt.Print("extra\n")
	}
	if behavior == "failed" {
		os.Exit(5)
	}
	os.Exit(0)
}

func TestWindowsRelayRecoveryVerificationTransfersExactDirectory(t *testing.T) {
	candidate := t.TempDir()
	binding := windowsRelayWorkerBinding{RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64)}
	payload := filepath.Join(candidate, "relay-payload-"+binding.RelayID+"-"+binding.Generation)
	if err := os.Mkdir(payload, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "ciphertext"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	canonical, err := filepath.EvalSymlinks(payload)
	if err != nil {
		t.Fatal(err)
	}
	candidate = filepath.Dir(canonical)
	directories, err := pinWindowsRelayLaunchDirectories(canonical)
	if err != nil {
		t.Fatal(err)
	}
	defer directories.close()
	for _, handle := range directories[len(directories)-2:] {
		if _, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION); err != nil {
			t.Fatalf("could not qualify candidate directory ACL: %v", err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := windowsRelayRecoveryVerification{
		archiveSQLite: filepath.Join(candidate, "retired.sqlite"), revision: 4,
		operation: strings.Repeat("c", 64), authorityDigest: strings.Repeat("d", 64), sqliteDigest: strings.Repeat("e", 64),
		manifest: []byte("[]"),
	}
	for _, behavior := range []string{"exact", "extra", "failed"} {
		t.Run(behavior, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, exe, "-test.run=^TestWindowsRelayRecoveryVerificationProcess$", "--", behavior)
			err := exchangeWindowsRelayRecoveryVerification(command, directories[len(directories)-1], candidate, binding, checkpoint)
			if (err == nil) != (behavior == "exact") {
				t.Fatalf("unexpected worker verification result: %v", err)
			}
		})
	}
}
