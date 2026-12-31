//go:build windows

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The shipped Python inspector and native Go frame exchange must release
// operation.lock before Go's callback. The offered scope is synthetic here;
// installed SYSTEM image/F qualification is a separate acceptance gate.
func TestWindowsProtectedResetPythonGoOfferReleasesOperationLock(t *testing.T) {
	python := os.Getenv("PAWTALK_TEST_RELAY_AUTHORITY_PYTHON")
	if python == "" {
		t.Skip("set PAWTALK_TEST_RELAY_AUTHORITY_PYTHON to the native Python executable")
	}
	moduleRoot, err := filepath.Abs(filepath.Join("..", "..", "linux"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	inspector := `import contextlib,pathlib,sys,types
sys.path.insert(0,sys.argv[2])
from pawtalk_manager import relay_host_worker as w,native
root=pathlib.Path(sys.argv[1])
controller=types.SimpleNamespace(directory=root,relay_recovery=types.SimpleNamespace(lock_file=root/'operation.lock',_require_admin=lambda:None))
w.Controller=lambda _:controller
w.read_relay_recovery_floor=lambda _: {'minimumProtocol':3}
@contextlib.contextmanager
def fence(*_): yield 1
native._inherited_recovery_fence=fence
@contextlib.contextmanager
def offer(_controller,_stopped,request):
    yield {'proposal':'a'*64,'mode':'new','previousGeneration':'b'*64,'plan':request,
           'restoreOperation':'','room':{'volumeSerial':'c'*8,'fileIndex':'d'*16}},{}
w._windows_protected_reset_offer_locked=offer
w._inspect_reset_plan(str(root),1,sys.stdin.buffer,sys.stdout.buffer)
`
	command := exec.CommandContext(ctx, python, "-B", "-I", "-c", inspector, root, moduleRoot)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	request := windowsRelayInstalledPlanRequest{Schema: "pawtalk-windows-relay-plan-v1",
		Nonce: strings.Repeat("1", 32), Root: root, RuntimeID: strings.Repeat("2", 32)}
	proposal, err := exchangeWindowsRelayResetProposal(command, request, func(offer windowsRelayResetOffer) error {
		if offer.Mode != "new" || offer.PreviousGeneration != strings.Repeat("b", 64) {
			return errWindowsRelayProtectedReset
		}
		probe := `import sys
sys.path.insert(0,sys.argv[2])
from pawtalk_manager.config import lock
from pathlib import Path
with lock(Path(sys.argv[1])/'operation.lock',timeout=0): pass
`
		result := exec.CommandContext(ctx, python, "-B", "-I", "-c", probe, root, moduleRoot)
		if output, err := result.CombinedOutput(); err != nil {
			t.Logf("native callback could not acquire the released operation lock: %s", output)
			return errWindowsRelayProtectedReset
		}
		return nil
	})
	if err != nil || proposal.Mode != "new" {
		t.Fatalf("protected Python/Go plan handshake failed: %v, %s", err, stderr.String())
	}
}

// Exercise the real Python inspector frame and Go decoder for both schema2
// offers. This checks transport and lock handoff; installed SYSTEM acceptance
// remains a separate test environment requirement.
func TestWindowsProtectedResetSchema2PythonGoWire(t *testing.T) {
	python := os.Getenv("PAWTALK_TEST_RELAY_AUTHORITY_PYTHON")
	if python == "" {
		t.Skip("set PAWTALK_TEST_RELAY_AUTHORITY_PYTHON")
	}
	moduleRoot, err := filepath.Abs(filepath.Join("..", "..", "linux"))
	if err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []string{"4", "5"} {
		t.Run(protocol, func(t *testing.T) {
			root := t.TempDir()
			if resolved, err := filepath.EvalSymlinks(root); err == nil {
				root = resolved
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			inspector := `import contextlib,pathlib,sys,types
sys.path.insert(0,sys.argv[2])
from pawtalk_manager import relay_host_worker as w,native
root=pathlib.Path(sys.argv[1]); protocol=int(sys.argv[3])
controller=types.SimpleNamespace(directory=root,relay_recovery=types.SimpleNamespace(lock_file=root/'operation.lock',_require_admin=lambda:None))
w.Controller=lambda _:controller
w.read_relay_recovery_floor=lambda _: {'minimumProtocol':protocol}
@contextlib.contextmanager
def fence(*_): yield 1
native._inherited_recovery_fence=fence
@contextlib.contextmanager
def offer(_controller,_stopped,request):
    yield {'proposal':'a'*64,'mode':'new','previousGeneration':'b'*64,'plan':request,
           'restoreOperation':'','room':{'volumeSerial':'c'*8,'fileIndex':'d'*16},
           'resetProtocol':protocol,'previousHead':{'revision':7,'operation':'e'*64,'digest':'f'*64}},{}
w._windows_protected_reset_offer_locked=offer
w._inspect_reset_plan(str(root),1,sys.stdin.buffer,sys.stdout.buffer)
`
			command := exec.CommandContext(ctx, python, "-B", "-I", "-c", inspector, root, moduleRoot, protocol)
			var stderr bytes.Buffer
			command.Stderr = &stderr
			request := windowsRelayInstalledPlanRequest{Schema: "pawtalk-windows-relay-plan-v1",
				Nonce: strings.Repeat("1", 32), Root: root, RuntimeID: strings.Repeat("2", 32)}
			_, err := exchangeWindowsRelayResetProposal(command, request, func(offer windowsRelayResetOffer) error {
				if offer.ResetProtocol != int(protocol[0]-'0') || offer.PreviousHead == nil ||
					offer.PreviousHead.Revision != 7 || offer.PreviousHead.Operation != strings.Repeat("e", 64) ||
					offer.PreviousHead.Digest != strings.Repeat("f", 64) {
					return errWindowsRelayProtectedReset
				}
				return nil
			})
			if err != nil {
				t.Fatalf("%v: %s", err, stderr.String())
			}
		})
	}
}
