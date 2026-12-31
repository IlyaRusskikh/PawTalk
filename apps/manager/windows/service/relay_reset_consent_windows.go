package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/windows"
)

// The stopped Host worker persists this operation before returning it. The
// supervisor must check its exact scope before retiring old payloads or
// starting a Server reset peer. This check is deliberately independent of the
// worker's own validation: a changed offer or installed image fails closed.
type windowsRelayResetConsent struct {
	Schema             int                             `json:"schema"`
	ResetProtocol      int                             `json:"resetProtocol,omitempty"`
	PreviousHead       *windowsRelayDenyTransitionHead `json:"previousHead,omitempty"`
	Project            string                          `json:"project"`
	Volume             string                          `json:"volume"`
	Image              string                          `json:"image"`
	PreviousRelayID    string                          `json:"previousRelayId"`
	PreviousGeneration string                          `json:"previousGeneration"`
	RelayID            string                          `json:"relayId"`
	Generation         string                          `json:"generation"`
	RestoreOperation   string                          `json:"restoreOperation,omitempty"`
	Resume             bool                            `json:"resume"`
	Head               struct {
		Revision  int64  `json:"revision"`
		Operation string `json:"operation"`
		Digest    string `json:"digest"`
	} `json:"head"`
	WindowsConsent struct {
		Proposal string `json:"proposal"`
		Witness  struct {
			Installed string `json:"installed"`
			Server    string `json:"server"`
			Room      struct {
				VolumeSerial string `json:"volumeSerial"`
				FileIndex    string `json:"fileIndex"`
			} `json:"room"`
			Fence struct {
				VolumeSerial string `json:"volumeSerial"`
				FileIndex    string `json:"fileIndex"`
			} `json:"fence"`
		} `json:"witness"`
	} `json:"windowsConsent"`
}

func qualifyWindowsRelayResetConsent(request windowsRelayInstalledPlanRequest, offer windowsRelayResetOffer,
	fence windows.Handle, raw []byte, readers ...func(windows.Handle) bool) (windowsRelayRetirementScope, [sha256.Size]byte, error) {
	denied := windowsRelayRetirementScope{}
	var noDigest [sha256.Size]byte
	readOnly := windowsRelayRegistrationAnchorSecurity
	if len(readers) > 1 {
		return denied, noDigest, errWindowsRelayResetPlan
	}
	if len(readers) == 1 {
		readOnly = readers[0]
	}
	if readOnly == nil {
		return denied, noDigest, errWindowsRelayResetPlan
	}
	plan, err := decodeWindowsRelayInstalledPlan(request, offer.Plan)
	if err != nil || len(raw) == 0 || len(raw) > windowsRelayRetirementLimit {
		return denied, noDigest, errWindowsRelayResetPlan
	}
	fields, err := windowsRelayPlanJSONObject(raw)
	if err != nil || (len(fields) != 11 && len(fields) != 12 && len(fields) != 13 && len(fields) != 14) {
		return denied, noDigest, errWindowsRelayResetPlan
	}
	for _, key := range []string{"schema", "project", "volume", "image", "previousRelayId", "previousGeneration", "relayId", "generation", "head", "resume", "windowsConsent"} {
		if _, ok := fields[key]; !ok {
			return denied, noDigest, errWindowsRelayResetPlan
		}
	}
	if _, ok := fields["restoreOperation"]; ok {
		if len(fields) != 12 && len(fields) != 14 {
			return denied, noDigest, errWindowsRelayResetPlan
		}
	}
	if len(fields) == 12 || len(fields) == 14 {
		if _, ok := fields["restoreOperation"]; !ok {
			return denied, noDigest, errWindowsRelayResetPlan
		}
	}
	for _, shape := range []struct {
		raw  json.RawMessage
		keys []string
	}{
		{fields["head"], []string{"revision", "operation", "digest"}},
		{fields["windowsConsent"], []string{"proposal", "witness"}},
	} {
		if !windowsRelayResetExactObject(shape.raw, shape.keys...) {
			return denied, noDigest, errWindowsRelayResetPlan
		}
	}
	consentFields, _ := windowsRelayPlanJSONObject(fields["windowsConsent"])
	witnessFields, err := windowsRelayPlanJSONObject(consentFields["witness"])
	if err != nil || !windowsRelayResetExactObject(consentFields["witness"], "fence", "room", "installed", "server") ||
		!windowsRelayResetExactObject(witnessFields["fence"], "volumeSerial", "fileIndex") ||
		!windowsRelayResetExactObject(witnessFields["room"], "volumeSerial", "fileIndex") {
		return denied, noDigest, errWindowsRelayResetPlan
	}
	var consent windowsRelayResetConsent
	installed, installedErr := readWindowsRelayPlanFile(filepath.Join(request.Root, "var", "lib", "pawtalk-manager", "installed.json"),
		4*1024*1024, readOnly)
	installedFields, installedShapeErr := windowsRelayPlanJSONObject(installed)
	var installedImage string
	imageOK := installedShapeErr == nil && windowsRelayPlanString(installedFields["image"], &installedImage)
	if json.Unmarshal(raw, &consent) != nil || consent.Resume ||
		!windowsRelayResetConsentProtocolMatches(consent, offer, fields) ||
		consent.Project != plan.Project || consent.Volume != plan.Volume ||
		installedErr != nil || !imageOK || consent.Image != installedImage ||
		consent.PreviousRelayID != plan.RelayID || consent.PreviousGeneration != offer.PreviousGeneration ||
		consent.RelayID != plan.RelayID || consent.RestoreOperation != offer.RestoreOperation ||
		!windowsRelayLaunchHex(consent.Generation, 64) || consent.Generation == consent.PreviousGeneration ||
		consent.Head.Revision < 0 || !windowsRelayLaunchHex(consent.Head.Operation, 64) ||
		!windowsRelayLaunchHex(consent.Head.Digest, 64) || !windowsRelayLaunchHex(consent.WindowsConsent.Proposal, 64) ||
		(offer.Mode == "new" && consent.WindowsConsent.Proposal != offer.Proposal) ||
		consent.WindowsConsent.Witness.Room != offer.Room ||
		consent.WindowsConsent.Witness.Installed != plan.InstalledSHA256 ||
		consent.WindowsConsent.Witness.Server != plan.ServerSHA256 {
		return denied, noDigest, errWindowsRelayResetPlan
	}
	fenceIdentity, err := windowsRelayRetirementObject(fence, false)
	if err != nil || consent.WindowsConsent.Witness.Fence.VolumeSerial != fmt.Sprintf("%08x", fenceIdentity.Volume) ||
		consent.WindowsConsent.Witness.Fence.FileIndex != fmt.Sprintf("%016x", fenceIdentity.File) {
		return denied, noDigest, errWindowsRelayResetPlan
	}
	roomVolume, errVolume := strconv.ParseUint(offer.Room.VolumeSerial, 16, 32)
	roomFile, errFile := strconv.ParseUint(offer.Room.FileIndex, 16, 64)
	var serverDigest [sha256.Size]byte
	count, errDigest := hex.Decode(serverDigest[:], []byte(plan.ServerSHA256))
	scope := windowsRelayRetirementScope{
		Project: consent.Project, Volume: consent.Volume, Proposal: consent.WindowsConsent.Proposal,
		Operation: consent.Head.Operation, PreviousRelayID: consent.PreviousRelayID,
		PreviousGeneration: consent.PreviousGeneration, RelayID: consent.RelayID,
		Generation: consent.Generation, RestoreOperation: consent.RestoreOperation,
		Room: windowsRelayRetirementIdentity{Volume: uint32(roomVolume), File: roomFile},
	}
	if errVolume != nil || errFile != nil || errDigest != nil || count != len(serverDigest) || !scope.valid() {
		return denied, noDigest, errWindowsRelayResetPlan
	}
	return scope, serverDigest, nil
}

func windowsRelayResetExactObject(raw json.RawMessage, keys ...string) bool {
	fields, err := windowsRelayPlanJSONObject(raw)
	if err != nil || len(fields) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := fields[key]; !ok {
			return false
		}
	}
	return true
}

func windowsRelayResetConsentProtocolMatches(consent windowsRelayResetConsent,
	offer windowsRelayResetOffer, fields map[string]json.RawMessage) bool {
	if offer.ResetProtocol == 0 {
		return consent.Schema == 1 && consent.ResetProtocol == 0 && consent.PreviousHead == nil &&
			offer.PreviousHead == nil && fields["resetProtocol"] == nil && fields["previousHead"] == nil
	}
	return (offer.ResetProtocol >= 4 && offer.ResetProtocol <= 6) && consent.Schema == 2 &&
		consent.ResetProtocol == offer.ResetProtocol && offer.PreviousHead != nil &&
		consent.PreviousHead != nil && *consent.PreviousHead == *offer.PreviousHead &&
		windowsRelayResetExactObject(fields["previousHead"], "revision", "operation", "digest") &&
		fields["resetProtocol"] != nil
}
