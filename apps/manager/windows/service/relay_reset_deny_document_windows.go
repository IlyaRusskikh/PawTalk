//go:build windows

package main

import (
	"encoding/json"
)

// These transitions operate on an already authenticated Host document. The
// caller must save and read it back while holding operation.lock, the native
// floor witness and the stopped-room fence. In particular, stage must be
// durable before STAGE_RESET and commit follows the exact COMMIT_RESET.
func (document *windowsRelayDenyPolicyDocument) stageGenerationReset(
	previousGeneration, generation string, previousHead, head windowsRelayDenyTransitionHead,
	policyDigest string) (bool, error) {
	if document == nil || !windowsRelayLaunchHex(previousGeneration, 64) ||
		!windowsRelayLaunchHex(generation, 64) || previousGeneration == generation ||
		!previousHead.valid() || !head.valid() || head.Revision != 1 ||
		previousHead.Operation == head.Operation || !windowsRelayLaunchHex(policyDigest, 64) ||
		document.state["generation"] != previousGeneration {
		return false, errWindowsRelayCapacityDenyPolicy
	}
	current, valid := windowsRelayDenyPolicyHead(document.state["head"])
	rows, digest, err := document.projectedRows(nil)
	if !valid || current != previousHead || err != nil || digest != policyDigest {
		return false, errWindowsRelayCapacityDenyPolicy
	}
	pending := map[string]any{"generation": generation, "head": windowsRelayDenyPolicyHeadMap(head),
		"policyDigest": policyDigest, "change": nil}
	if document.state["pending"] != nil {
		actual, actualErr := json.Marshal(document.state["pending"])
		want, wantErr := json.Marshal(pending)
		if actualErr != nil || wantErr != nil || string(actual) != string(want) {
			return false, errWindowsRelayCapacityDenyPolicy
		}
		return false, nil
	}
	document.state["pending"] = pending
	document.rows = rows
	return true, nil
}

func (document *windowsRelayDenyPolicyDocument) commitGenerationReset(
	previousGeneration, generation string, previousHead, head windowsRelayDenyTransitionHead,
	policyDigest string) (bool, error) {
	if document == nil || !windowsRelayLaunchHex(previousGeneration, 64) ||
		!windowsRelayLaunchHex(generation, 64) || previousGeneration == generation ||
		!previousHead.valid() || !head.valid() || head.Revision != 1 ||
		previousHead.Operation == head.Operation || !windowsRelayLaunchHex(policyDigest, 64) {
		return false, errWindowsRelayCapacityDenyPolicy
	}
	rows, digest, err := document.projectedRows(nil)
	if err != nil || digest != policyDigest {
		return false, errWindowsRelayCapacityDenyPolicy
	}
	current, valid := windowsRelayDenyPolicyHead(document.state["head"])
	if !valid {
		return false, errWindowsRelayCapacityDenyPolicy
	}
	if document.state["generation"] == generation && current == head && document.state["pending"] == nil {
		return false, nil
	}
	if document.state["generation"] != previousGeneration || current != previousHead {
		return false, errWindowsRelayCapacityDenyPolicy
	}
	if document.state["pending"] == nil {
		return false, errWindowsRelayCapacityDenyPolicy
	}
	staged, err := document.stageGenerationReset(previousGeneration, generation, previousHead, head, policyDigest)
	if err != nil || staged {
		// A commit cannot invent the durable staging record after the Host
		// floor crossed the generation boundary.
		return false, errWindowsRelayCapacityDenyPolicy
	}
	document.state["generation"] = generation
	document.state["head"] = windowsRelayDenyPolicyHeadMap(head)
	document.state["rows"] = rows
	document.state["pending"] = nil
	return true, nil
}
