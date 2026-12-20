//go:build windows

package main

import (
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"pawtalk/manager-host/relayfloor"
)

const windowsRelayDenyTransitionRequestDomain = "pawtalk-relay-host-deny-policy-transition-request-v1"
const windowsRelayDenyTransitionResponseDomain = "pawtalk-relay-host-deny-policy-transition-response-v1"

type windowsRelayDenyTransitionHead struct {
	Revision  uint64 `json:"revision"`
	Operation string `json:"operation"`
	Digest    string `json:"digest"`
}

func (head windowsRelayDenyTransitionHead) floor() relayfloor.Head {
	return relayfloor.Head{Revision: head.Revision, Operation: head.Operation, Digest: head.Digest}
}

func (head windowsRelayDenyTransitionHead) valid() bool {
	return head.Revision > 0 && head.Revision <= windowsRelayHostMaxSafeInteger &&
		windowsRelayLaunchHex(head.Operation, 64) && windowsRelayLaunchHex(head.Digest, 64)
}

func (head windowsRelayDenyTransitionHead) fields() []string {
	return []string{strconv.FormatUint(head.Revision, 10), head.Operation, head.Digest}
}

type windowsRelayDenyTransitionChange struct {
	ProfileID        string `json:"profileId"`
	ExpectedRevision uint64 `json:"expectedRevision"`
	Banned           bool   `json:"banned"`
	ChangedAtMS      uint64 `json:"changedAtMs"`
}

func (change *windowsRelayDenyTransitionChange) fields() ([]string, error) {
	if change == nil {
		return []string{"unchanged"}, nil
	}
	if !windowsRelayLaunchHex(change.ProfileID, 64) ||
		change.ExpectedRevision >= windowsRelayHostMaxSafeInteger ||
		change.ChangedAtMS == 0 || change.ChangedAtMS > windowsRelayHostMaxSafeInteger {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	action := "lift"
	if change.Banned {
		action = "ban"
	}
	return []string{"moderate", change.ProfileID, strconv.FormatUint(change.ExpectedRevision, 10),
		action, strconv.FormatUint(change.ChangedAtMS, 10)}, nil
}

type windowsRelayDenyTransitionRequest struct {
	windowsRelayWorkerBinding
	Nonce        string                            `json:"nonce"`
	Version      int                               `json:"version"`
	IssuedAtMS   int64                             `json:"issuedAtMs"`
	ExpiresAtMS  int64                             `json:"expiresAtMs"`
	MAC          string                            `json:"mac"`
	Action       string                            `json:"action"`
	Predecessor  windowsRelayDenyTransitionHead    `json:"predecessor"`
	Successor    windowsRelayDenyTransitionHead    `json:"successor"`
	PolicyDigest string                            `json:"policyDigest"`
	Change       *windowsRelayDenyTransitionChange `json:"change"`
}

func verifyWindowsRelayDenyTransitionRequest(wire []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, now time.Time) (windowsRelayDenyTransitionRequest, []string, error) {
	var denied windowsRelayDenyTransitionRequest
	if secret == [32]byte{} || len(wire) == 0 || len(wire) > windowsRelayFrameLimit ||
		rejectDuplicateJSON(wire) != nil {
		return denied, nil, errWindowsRelayCapacityDenyPolicy
	}
	envelope, err := windowsRelayPlanJSONObject(wire)
	if err != nil || len(envelope) != 2 || string(envelope["operation"]) != `"deny-policy-transition"` {
		return denied, nil, errWindowsRelayCapacityDenyPolicy
	}
	object, err := windowsRelayPlanJSONObject(envelope["request"])
	if err != nil || len(object) != 14 {
		return denied, nil, errWindowsRelayCapacityDenyPolicy
	}
	for _, key := range []string{"project", "relayId", "generation", "runtimeId", "nonce", "version",
		"issuedAtMs", "expiresAtMs", "mac", "action", "predecessor", "successor", "policyDigest", "change"} {
		if len(object[key]) == 0 {
			return denied, nil, errWindowsRelayCapacityDenyPolicy
		}
	}
	for _, key := range []string{"predecessor", "successor"} {
		head, err := windowsRelayPlanJSONObject(object[key])
		if err != nil || len(head) != 3 || len(head["revision"]) == 0 ||
			len(head["operation"]) == 0 || len(head["digest"]) == 0 {
			return denied, nil, errWindowsRelayCapacityDenyPolicy
		}
	}
	if string(object["change"]) != "null" {
		change, err := windowsRelayPlanJSONObject(object["change"])
		if err != nil || len(change) != 4 {
			return denied, nil, errWindowsRelayCapacityDenyPolicy
		}
	}
	if json.Unmarshal(envelope["request"], &denied) != nil || denied.windowsRelayWorkerBinding != binding ||
		denied.Version != 1 || !windowsRelayLaunchHex(denied.Nonce, 64) ||
		!windowsRelayLaunchHex(denied.MAC, 64) || !windowsRelayLaunchHex(denied.PolicyDigest, 64) ||
		(denied.Action != "prepare" && denied.Action != "finalize") ||
		!denied.Predecessor.valid() || !denied.Successor.valid() ||
		denied.Predecessor.Revision >= windowsRelayHostMaxSafeInteger ||
		denied.Successor.Revision != denied.Predecessor.Revision+1 ||
		denied.Successor.Operation == denied.Predecessor.Operation ||
		denied.IssuedAtMS <= 0 || denied.ExpiresAtMS <= denied.IssuedAtMS ||
		denied.ExpiresAtMS-denied.IssuedAtMS > 5000 ||
		now.UnixMilli() < denied.IssuedAtMS || now.UnixMilli() >= denied.ExpiresAtMS {
		return windowsRelayDenyTransitionRequest{}, nil, errWindowsRelayCapacityDenyPolicy
	}
	changeFields, err := denied.Change.fields()
	if err != nil {
		return windowsRelayDenyTransitionRequest{}, nil, err
	}
	fields := []string{binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID,
		denied.Nonce, "1", strconv.FormatInt(denied.IssuedAtMS, 10), strconv.FormatInt(denied.ExpiresAtMS, 10),
		denied.PolicyDigest, denied.Action}
	fields = append(fields, denied.Predecessor.fields()...)
	fields = append(fields, denied.Successor.fields()...)
	fields = append(fields, changeFields...)
	want, err := windowsRelayHostFrameMAC(secret, windowsRelayDenyTransitionRequestDomain, fields)
	actual, decodeErr := hex.DecodeString(denied.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, actual) {
		return windowsRelayDenyTransitionRequest{}, nil, errWindowsRelayCapacityDenyPolicy
	}
	return denied, fields, nil
}
