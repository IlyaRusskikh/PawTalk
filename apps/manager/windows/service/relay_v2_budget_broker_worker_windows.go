//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// A one-shot W05 worker has separate bootstrap and JSON pipes. A receipt is
// accepted only after the child exits successfully and the SCM source remains
// the same parked, fenced process.
func exchangeWindowsRelayV2BudgetBrokerChild(ctx context.Context, child *windowsRelaySuspendedChild,
	request []byte) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || child == nil || child.stopInput == 0 || child.workerOutput == 0 ||
		len(request) < 2 || len(request) > windowsRelayV2BudgetFrameLimit || request[len(request)-1] != '\n' {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	current := windows.CurrentProcess()
	var write, read windows.Handle
	if err := windows.DuplicateHandle(current, child.stopInput, current, &write, 0, false,
		windows.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	if err := windows.DuplicateHandle(current, child.workerOutput, current, &read, 0, false,
		windows.DUPLICATE_SAME_ACCESS); err != nil {
		windows.CloseHandle(write)
		return nil, errWindowsRelayV2BudgetPolicy
	}
	_ = windows.CloseHandle(child.stopInput)
	child.stopInput = 0
	_ = windows.CloseHandle(child.workerOutput)
	child.workerOutput = 0
	type result struct {
		response []byte
		err      error
	}
	done := make(chan result, 1)
	go func() {
		input := os.NewFile(uintptr(write), "relay-v2-broker-input")
		output := os.NewFile(uintptr(read), "relay-v2-broker-output")
		defer output.Close()
		written, err := input.Write(request)
		closeErr := input.Close()
		if err != nil || closeErr != nil || written != len(request) {
			done <- result{err: errWindowsRelayV2BudgetPolicy}
			return
		}
		response, err := io.ReadAll(io.LimitReader(output, windowsRelayV2BudgetFrameLimit+1))
		if err != nil || len(response) > windowsRelayV2BudgetFrameLimit || len(response) < 2 ||
			response[len(response)-1] != '\n' {
			done <- result{err: errWindowsRelayV2BudgetPolicy}
			return
		}
		done <- result{response: response}
	}()
	select {
	case answer := <-done:
		return answer.response, answer.err
	case <-ctx.Done():
		child.close() // close the Job and stop a worker that did not finish its pipe exchange
		return nil, errWindowsRelayV2BudgetPolicy
	}
}

// The caller owns a qualified, fresh installed plan, its pins and the parked
// SCM source. It must keep the Host F7 PREPARED marker until this exact receipt
// is verified. This helper consumes one checkpoint capability and one parked
// source claim; it never FINALIZEs Host authority or starts user Relay.
func runWindowsRelayStoppedV2BudgetBrokerWorker(ctx context.Context, plan windowsRelayVerifiedLaunchPlan,
	pins *windowsRelayInstalledStartPins, verifyStopped func() error,
	head, successor windowsRelayAuthorityHead, operation string, policy map[string]any,
	maxEnvelopeBytes string, receiptDigest *string) (result error) {
	var dataDir, liveKit string
	for _, value := range plan.environment {
		if path, ok := strings.CutPrefix(value, "PAWTALK_DATA_DIR="); ok {
			dataDir = path
		}
		if path, ok := strings.CutPrefix(value, "PAWTALK_LIVEKIT_EXECUTABLE="); ok {
			liveKit = path
		}
	}
	if receiptDigest == nil || ctx == nil || ctx.Err() != nil || verifyStopped == nil || verifyStopped() != nil ||
		!plan.valid() || plan.genesis != "" || plan.brokerRoom == "" ||
		!strings.EqualFold(dataDir, plan.brokerRoom) ||
		!strings.EqualFold(liveKit, filepath.Join(plan.workDir, "livekit-server.exe")) ||
		plan.checkpoint == nil || plan.payload == 0 || plan.checkpoint.broker != 0 ||
		pins == nil || pins.server == nil || pins.server.Fd() == 0 || pins.installed == nil ||
		pins.ownerFile == nil || len(pins.volume) == 0 ||
		!strings.EqualFold(pins.server.Name(), plan.serverImage) ||
		!strings.EqualFold(pins.ownerFile.Name(), plan.brokerRoom+".owner") ||
		!strings.EqualFold(pins.installed.Name(), filepath.Join(plan.root, "var", "lib", "pawtalk-manager", "installed.json")) ||
		!head.valid() || !successor.valid() || successor.Revision != head.Revision+1 ||
		successor.Operation != operation || !plan.parked.claimed.CompareAndSwap(false, true) {
		return errWindowsRelayV2BudgetPolicy
	}
	root := filepath.Clean(plan.root)
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	defer windows.CloseServiceHandle(manager)
	name := serviceName("server", root)
	serviceHandle, err := windows.OpenService(manager, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	registered := &mgr.Service{Name: name, Handle: serviceHandle}
	defer registered.Close()
	if _, err := qualifiedWindowsRelayParkConfig(registered, executable(), root); err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	sourceLive := func() bool {
		status, err := registered.Query()
		return err == nil && (status.State == svc.Running || status.State == svc.StartPending) &&
			status.ProcessId == plan.parked.pid && plan.parked.alive()
	}
	source := plan.parked.server
	if !sourceLive() || !windowsRelayMatchesImage(source, executable()) {
		return errWindowsRelayV2BudgetPolicy
	}
	var token windows.Token
	if err := windows.OpenProcessToken(source, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &token); err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	defer token.Close()
	account, err := windowsRelayParkServiceSID(root)
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:SYD:P(A;;GA;;;SY)")
	if err != nil || !plan.checkpoint.matches(root, plan.binding, descriptor, account) ||
		!windowsRelayLaunchPayloadScope(plan.payload, plan.binding) ||
		!windowsRelayLaunchPayloadMatches(plan.payload, descriptor, account) {
		return errWindowsRelayV2BudgetPolicy
	}
	if err := plan.checkpoint.openBroker(root, plan.brokerRoom, plan.binding, descriptor, account); err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	image, err := openWindowsRelayVerifiedImage(plan.serverImage, plan.imageSHA256)
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	defer image.Close()
	workDirectories, err := pinWindowsRelayLaunchDirectories(plan.workDir)
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	defer workDirectories.close()
	scope, err := plan.scopedBootstrap()
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	environment, err := windowsRelayManagedEnvironment(plan.environment)
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	binding, err := json.Marshal(plan.binding)
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	call, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	child, err := createWindowsRelaySuspendedChildWithCheckpointOutput(image.Name(),
		func(handle windows.Handle) []string {
			return []string{"serve", "relay-v2-budget-broker-worker", strconv.FormatUint(uint64(handle), 10),
				root, string(binding)}
		}, plan.workDir, &environment[0], token, descriptor, plan.payload, account, plan.checkpoint)
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	defer child.close()
	if !windowsRelayMatchesImage(child.process.Process, image.Name()) || !sourceLive() ||
		verifyStopped() != nil || duplicateWindowsRelayParkFence(plan.parked.fence, child.process.Process) != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	var nonce, secret [32]byte
	var bootstrapSecret [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return errWindowsRelayV2BudgetPolicy
	}
	if _, err := rand.Read(secret[:]); err != nil || secret == [32]byte{} {
		return errWindowsRelayV2BudgetPolicy
	}
	defer clear(secret[:])
	if _, err := rand.Read(bootstrapSecret[:]); err != nil || bootstrapSecret == [32]byte{} {
		return errWindowsRelayV2BudgetPolicy
	}
	defer clear(bootstrapSecret[:])
	request, err := makeWindowsRelayV2BudgetBrokerRequest(plan.binding, head, successor, operation,
		hex.EncodeToString(nonce[:]), policy, maxEnvelopeBytes, secret)
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	if err := child.resumeWithScope(windowsRelayPipePrefix+hex.EncodeToString(nonce[:16]), bootstrapSecret,
		scope); err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	response, err := exchangeWindowsRelayV2BudgetBrokerChild(call, child, request)
	if err != nil || !sourceLive() || verifyStopped() != nil || call.Err() != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	if state, err := windows.WaitForSingleObject(child.process.Process, 5000); err != nil || state != windows.WAIT_OBJECT_0 {
		return errWindowsRelayV2BudgetPolicy
	}
	var exit uint32
	if err := windows.GetExitCodeProcess(child.process.Process, &exit); err != nil || exit != 0 {
		return errWindowsRelayV2BudgetPolicy
	}
	if checked, err := verifyWindowsRelayV2BudgetBrokerResponse(request, response, secret); err != nil || checked != successor {
		return errWindowsRelayV2BudgetPolicy
	}
	digest := sha256.Sum256(response)
	*receiptDigest = hex.EncodeToString(digest[:])
	return nil
}
