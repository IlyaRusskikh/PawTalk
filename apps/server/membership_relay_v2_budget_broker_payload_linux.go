//go:build linux

package main

import "pawtalk/server/internal/relaypolicy"

func openStoppedRelayV2BrokerPayload(dataDir string, binding relayHostBinding) (string, func(), error) {
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	payload, err := openLinuxStandaloneRelayPayload(dataDir, scope)
	if err != nil {
		return "", nil, err
	}
	return payload.brokerDir, payload.close, nil
}

func runStandaloneRelayV2BudgetBrokerWorker(args []string) error {
	if len(args) != 0 {
		return errRelayServerAuthorityMismatch
	}
	return runStandaloneRelayV2BudgetBrokerWorkerWithPayload(openStoppedRelayV2BrokerPayload)
}

func runStandaloneRelayV2BrokerVerifyWorker(args []string) error {
	if len(args) != 0 {
		return errRelayServerAuthorityMismatch
	}
	return runStandaloneRelayV2BrokerVerifyWorkerWithPayload(openStoppedRelayV2BrokerPayload)
}

func runStandaloneRelayF7LeaseMarkerBrokerVerifyWorker(args []string) error {
	if len(args) != 0 {
		return errRelayServerAuthorityMismatch
	}
	return runStandaloneRelayF7LeaseMarkerBrokerVerifyWorkerWithPayload(openStoppedRelayV2BrokerPayload)
}
