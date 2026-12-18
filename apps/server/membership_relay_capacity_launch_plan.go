package main

import (
	"bytes"
	"encoding/json"
)

type relayCapacityLaunchPlan struct {
	limits        map[string]any
	plan          map[string]any
	brokerBudgets map[string]any
	runtime       string
	session       string
}

// Matches only the same Host-confirmed policy. A successful comparison still
// does not open Relay; the current F/S/C and installed artifact gates remain.
func (launch *relayCapacityLaunchPlan) matchesHost(proof *relayCapacityProofContent, hostPlan map[string]any) bool {
	if launch == nil || proof == nil || relayCapacityString(proof.record, "minimumRelayCapacityProtocol") != "2" ||
		validateRelayCapacityOperatorPlan(hostPlan, proof.limits) != nil {
		return false
	}
	localPlan, e1 := json.Marshal(launch.plan)
	remotePlan, e2 := json.Marshal(hostPlan)
	localLimits, e3 := json.Marshal(launch.limits)
	remoteLimits, e4 := json.Marshal(proof.limits)
	return e1 == nil && e2 == nil && e3 == nil && e4 == nil &&
		bytes.Equal(localPlan, remotePlan) && bytes.Equal(localLimits, remoteLimits)
}
