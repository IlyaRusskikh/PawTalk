//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
)

func windowsCommunityGuardLiveInstance(raw []byte, record windowsCommunityDisclosureRecord,
	binding windowsRelayWorkerBinding) string {
	if len(raw) == 0 || len(raw) > windowsRelayRuntimeStatusLimit || rejectDuplicateJSON(raw) != nil || record.Committed == nil {
		return ""
	}
	if !windowsRelayMigrationExactObject(raw, "binding", "stateBinding", "head", "sample") {
		return ""
	}
	var shape struct {
		Sample json.RawMessage `json:"sample"`
	}
	if json.Unmarshal(raw, &shape) != nil || !windowsRelayMigrationExactObject(shape.Sample,
		"scope", "head", "runtimeId", "instance") {
		return ""
	}
	var envelope struct {
		Binding windowsRelayWorkerBinding `json:"binding"`
		Sample  struct {
			Scope     windowsCommunityDisclosureScope `json:"scope"`
			Head      windowsCommunityDisclosureHead  `json:"head"`
			RuntimeID string                          `json:"runtimeId"`
			Instance  string                          `json:"instance"`
		} `json:"sample"`
	}
	if json.Unmarshal(raw, &envelope) != nil || envelope.Binding != binding ||
		envelope.Sample.Scope != record.Scope || envelope.Sample.Head != *record.Committed ||
		envelope.Sample.RuntimeID != binding.RuntimeID || !windowsRelayLaunchHex(envelope.Sample.Instance, 64) {
		return ""
	}
	return envelope.Sample.Instance
}

// These fixed codes are the complete diagnostic surface of the private
// operator bundle action. They never include a scope, path, key, or worker
// error. The ordinary Relay and Community authorization paths are unchanged.
type windowsCommunityDisclosureBundleReason string

const (
	windowsCommunityDisclosureBundleHostUnavailable    windowsCommunityDisclosureBundleReason = "B38_BUNDLE_HOST_UNAVAILABLE"
	windowsCommunityDisclosureBundleRuntimeUnavailable windowsCommunityDisclosureBundleReason = "B38_BUNDLE_RUNTIME_UNAVAILABLE"
	windowsCommunityDisclosureBundleArmed              windowsCommunityDisclosureBundleReason = "B38_BUNDLE_ARMED"
	windowsCommunityDisclosureBundleNotClean           windowsCommunityDisclosureBundleReason = "B38_BUNDLE_NOT_CLEAN"
	windowsCommunityDisclosureBundleRuntimeMismatch    windowsCommunityDisclosureBundleReason = "B38_BUNDLE_RUNTIME_MISMATCH"
	windowsCommunityDisclosureBundleScopeMismatch      windowsCommunityDisclosureBundleReason = "B38_BUNDLE_SCOPE_MISMATCH"
	windowsCommunityDisclosureBundleProjectionFailed   windowsCommunityDisclosureBundleReason = "B38_BUNDLE_PROJECTION_FAILED"
	windowsCommunityDisclosureBundleIssuerFailed       windowsCommunityDisclosureBundleReason = "B38_BUNDLE_ISSUER_FAILED"
	windowsCommunityDisclosureBundleTransportFailed    windowsCommunityDisclosureBundleReason = "B38_BUNDLE_TRANSPORT_FAILED"
	windowsCommunityDisclosureBundleInvalidResponse    windowsCommunityDisclosureBundleReason = "B38_BUNDLE_INVALID_RESPONSE"
)

var windowsCommunityDisclosureBundleHostReasons = []windowsCommunityDisclosureBundleReason{
	windowsCommunityDisclosureBundleHostUnavailable,
	windowsCommunityDisclosureBundleRuntimeUnavailable,
	windowsCommunityDisclosureBundleArmed,
	windowsCommunityDisclosureBundleNotClean,
	windowsCommunityDisclosureBundleRuntimeMismatch,
	windowsCommunityDisclosureBundleScopeMismatch,
	windowsCommunityDisclosureBundleProjectionFailed,
	windowsCommunityDisclosureBundleIssuerFailed,
}

func windowsCommunityDisclosureBundleStateReason(record windowsCommunityDisclosureRecord,
	binding windowsRelayWorkerBinding) windowsCommunityDisclosureBundleReason {
	if record.Phase == "armed" {
		return windowsCommunityDisclosureBundleArmed
	}
	if record.Phase != "clean" || record.Committed == nil || record.Pending != nil {
		return windowsCommunityDisclosureBundleNotClean
	}
	if record.RuntimeID != binding.RuntimeID {
		return windowsCommunityDisclosureBundleRuntimeMismatch
	}
	if record.Scope.Project != binding.Project || record.Scope.RelayID != binding.RelayID ||
		record.Scope.GenerationID != binding.Generation {
		return windowsCommunityDisclosureBundleScopeMismatch
	}
	return ""
}

func windowsCommunityDisclosureBundleFailure(reason windowsCommunityDisclosureBundleReason) []byte {
	for _, allowed := range windowsCommunityDisclosureBundleHostReasons {
		if reason == allowed {
			encoded, _ := json.Marshal(struct {
				Status string                                 `json:"status"`
				Reason windowsCommunityDisclosureBundleReason `json:"reason"`
			}{"unavailable", reason})
			return encoded
		}
	}
	return nil
}

func (owner *windowsRelayResidentOwner) communityDisclosureBundleDiagnostic(ctx context.Context) []byte {
	bundle, reason := owner.communityDisclosureBundleWithReason(ctx)
	if reason != "" {
		return windowsCommunityDisclosureBundleFailure(reason)
	}
	return bundle
}

func windowsCommunityDisclosureBundleCLIResult(raw string) (string, windowsCommunityDisclosureBundleReason) {
	for _, reason := range windowsCommunityDisclosureBundleHostReasons {
		if raw == string(windowsCommunityDisclosureBundleFailure(reason)) {
			return "", reason
		}
	}
	encoded := []byte(raw)
	if len(encoded) == 0 || len(encoded) > windowsRelayRuntimeStatusLimit || rejectDuplicateJSON(encoded) != nil ||
		!windowsRelayMigrationExactObject(encoded, "version", "scope", "publicKey", "issuerKeyId") {
		return "", windowsCommunityDisclosureBundleInvalidResponse
	}
	var bundle struct {
		Version     int                             `json:"version"`
		Scope       windowsCommunityDisclosureScope `json:"scope"`
		PublicKey   string                          `json:"publicKey"`
		IssuerKeyID string                          `json:"issuerKeyId"`
	}
	if json.Unmarshal(encoded, &bundle) != nil || bundle.Version != 1 {
		return "", windowsCommunityDisclosureBundleInvalidResponse
	}
	public, err := base64.RawURLEncoding.DecodeString(bundle.PublicKey)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return "", windowsCommunityDisclosureBundleInvalidResponse
	}
	expected, err := windowsCommunityDisclosurePublicBundle(bundle.Scope, ed25519.PublicKey(public))
	if err != nil || !bytes.Equal(expected, encoded) {
		return "", windowsCommunityDisclosureBundleInvalidResponse
	}
	return raw, ""
}
