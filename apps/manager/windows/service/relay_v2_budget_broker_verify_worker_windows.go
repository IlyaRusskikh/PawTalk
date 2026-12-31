//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// The stopped verifier runs before a live Relay lease. It consumes one W05
// checkpoint capability and one parked SCM source, opens only a bounded copy
// of broker state in the Server worker, and never starts the user Relay.
func runWindowsRelayStoppedV2BudgetBrokerVerifyWorker(ctx context.Context, plan windowsRelayVerifiedLaunchPlan,
	pins *windowsRelayInstalledStartPins, verifyStopped func() error,
	head windowsRelayAuthorityHead, policy map[string]any,
	maxEnvelopeBytes, expectedPhysicalDigest string, manifestDigest *string) (result error) {
	var dataDir, liveKit string
	for _, value := range plan.environment {
		if path, ok := strings.CutPrefix(value, "PAWTALK_DATA_DIR="); ok {
			dataDir = path
		}
		if path, ok := strings.CutPrefix(value, "PAWTALK_LIVEKIT_EXECUTABLE="); ok {
			liveKit = path
		}
	}
	if manifestDigest == nil || ctx == nil || ctx.Err() != nil || verifyStopped == nil || verifyStopped() != nil ||
		!plan.valid() || plan.genesis != "" || plan.brokerRoom == "" ||
		!strings.EqualFold(dataDir, plan.brokerRoom) ||
		!strings.EqualFold(liveKit, filepath.Join(plan.workDir, "livekit-server.exe")) ||
		plan.checkpoint == nil || plan.payload == 0 || plan.checkpoint.broker != 0 ||
		pins == nil || pins.server == nil || pins.server.Fd() == 0 || pins.installed == nil ||
		pins.ownerFile == nil || len(pins.volume) == 0 ||
		!strings.EqualFold(pins.server.Name(), plan.serverImage) ||
		!strings.EqualFold(pins.ownerFile.Name(), plan.brokerRoom+".owner") ||
		!strings.EqualFold(pins.installed.Name(), filepath.Join(plan.root, "var", "lib", "pawtalk-manager", "installed.json")) ||
		!head.valid() || !windowsRelayLaunchHex(expectedPhysicalDigest, 64) ||
		!plan.parked.claimed.CompareAndSwap(false, true) {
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
			return []string{"serve", "relay-v2-budget-broker-verify", strconv.FormatUint(uint64(handle), 10),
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
	request, err := makeWindowsRelayV2BrokerVerifyRequest(plan.binding, head, hex.EncodeToString(nonce[:]),
		policy, maxEnvelopeBytes, expectedPhysicalDigest, secret)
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
	checked, err := verifyWindowsRelayV2BrokerVerifyResponse(request, response, secret)
	if err != nil || !windowsRelayLaunchHex(checked, 64) {
		return errWindowsRelayV2BudgetPolicy
	}
	*manifestDigest = checked
	return nil
}
