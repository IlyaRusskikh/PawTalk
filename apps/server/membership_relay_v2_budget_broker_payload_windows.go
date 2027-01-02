//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

// A direct path is never sufficient to open the installed Windows broker.
// The SCM must transfer the same scoped W05 handles used by ordinary Relay.
func openStoppedRelayV2BrokerPayload(string, relayHostBinding) (string, func(), error) {
	return "", nil, errRelayHostObservationDenied
}

// Arguments after relay-v2-budget-broker-worker are the inherited W05 handle,
// installed root and exact binding. The signed F7 policy remains on stdin.
func runStandaloneRelayV2BudgetBrokerWorker(args []string) error {
	return runWindowsRelayV2BudgetScopedWorker(args, runStandaloneRelayV2BudgetBrokerWorkerWithPayload)
}

func runStandaloneRelayV2BrokerVerifyWorker(args []string) error {
	return runWindowsRelayV2BudgetScopedWorker(args, runStandaloneRelayV2BrokerVerifyWorkerWithPayload)
}

func runStandaloneRelayF7LeaseMarkerBrokerVerifyWorker(args []string) error {
	return runWindowsRelayV2BudgetScopedWorker(args, runStandaloneRelayF7LeaseMarkerBrokerVerifyWorkerWithPayload)
}

func runWindowsRelayV2BudgetScopedWorker(args []string, worker func(relayV2BudgetOpenPayload) error) error {
	if len(args) != 3 || os.Getenv("PAWTALK_MANAGED_STDIN") != "true" {
		return errRelayHostObservationDenied
	}
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || !filepath.IsAbs(args[1]) || filepath.Clean(args[1]) != args[1] ||
		!strings.EqualFold(filepath.Dir(args[1]), programData) {
		return errRelayHostObservationDenied
	}
	value, err := strconv.ParseUint(args[0], 10, 64)
	inherited := windows.Handle(value)
	if err != nil || value == 0 || uint64(inherited) != value || strconv.FormatUint(value, 10) != args[0] {
		return errRelayHostObservationDenied
	}
	binding, err := parseRelayStartupBinding(args[2])
	if err != nil {
		return errRelayHostObservationDenied
	}
	room, root := stateDir(), args[1]
	if !filepath.IsAbs(room) || filepath.Clean(room) != room {
		return errRelayHostObservationDenied
	}
	owner, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return errRelayHostObservationDenied
	}
	bootstrap, err := readWindowsRelayScopedBootstrap(inherited, owner)
	if err != nil {
		return err
	}
	defer bootstrap.close()
	snapshot, err := pinWindowsRelayInstalledSnapshot(root, room, binding.Project, verifyWindowsRelayInstalledFileSecurity)
	if err != nil {
		return err
	}
	defer snapshot.close()
	expected := relayWindowsScopedBootstrapMetadata{relayHostBinding: binding, Genesis: "",
		Policy: relayWindowsScopedBootstrapPolicy, StateBinding: snapshot.digest}
	if bootstrap.metadata != expected || bootstrap.payload == 0 || bootstrap.brokerDirectory == 0 {
		return errRelayHostObservationDenied
	}
	if err := preflightWindowsRelayDispatchCapabilities(snapshot, root, room, owner, &bootstrap); err != nil {
		return err
	}
	artifacts, err := pinWindowsRelayDispatchArtifacts(snapshot, root, verifyWindowsRelayInstalledFileSecurity)
	if err != nil {
		return err
	}
	defer artifacts.close()
	open := func(dataDir string, requested relayHostBinding) (string, func(), error) {
		if dataDir != room || requested != binding {
			return "", nil, errRelayHostObservationDenied
		}
		lease, err := openWindowsRelayBrokerLease(root, room, binding, bootstrap.brokerDirectory, owner)
		if err != nil {
			return "", nil, err
		}
		return lease.path, lease.close, nil
	}
	return worker(open)
}
