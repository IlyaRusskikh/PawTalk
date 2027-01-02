//go:build windows

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"time"
)

const windowsFriendDecisionHolderLeaseDomain = "pawtalk-friend-decision-holder-lease-v1"

type windowsFriendDecisionLeaseHolder struct {
	DeviceID        string `json:"deviceId"`
	DeviceKey       string `json:"deviceKey"`
	RosterHead      string `json:"rosterHead"`
	SignalPublicKey string `json:"signalPublicKey"`
	GrantCommitment string `json:"grantCommitment"`
}

type windowsFriendDecisionLeaseBudget struct {
	AudienceCount             int   `json:"audienceCount"`
	MaxCapabilitiesPerRequest int64 `json:"maxCapabilitiesPerRequest"`
	MaxEventsPerCapability    int64 `json:"maxEventsPerCapability"`
	MaxEnvelopeBytes          int64 `json:"maxEnvelopeBytes"`
	MaxReservedBytes          int64 `json:"maxReservedBytes"`
	MaxCapabilityLifetimeMS   int64 `json:"maxCapabilityLifetimeMs"`
}

func (budget windowsFriendDecisionLeaseBudget) valid() bool {
	return budget.AudienceCount >= 1 && budget.AudienceCount <= 17 &&
		budget.MaxCapabilitiesPerRequest == int64(3+2*budget.AudienceCount) &&
		budget.MaxEventsPerCapability >= 16 && budget.MaxEventsPerCapability <= 64 &&
		budget.MaxEnvelopeBytes >= 3072 && budget.MaxEnvelopeBytes <= 65536 &&
		budget.MaxReservedBytes >= budget.MaxCapabilitiesPerRequest*budget.MaxEnvelopeBytes*budget.MaxEventsPerCapability &&
		budget.MaxReservedBytes <= 1<<30 && budget.MaxCapabilityLifetimeMS >= 1 &&
		budget.MaxCapabilityLifetimeMS <= 900000
}

func (budget windowsFriendDecisionLeaseBudget) fields() []string {
	return []string{strconv.Itoa(budget.AudienceCount),
		strconv.FormatInt(budget.MaxCapabilitiesPerRequest, 10),
		strconv.FormatInt(budget.MaxEventsPerCapability, 10),
		strconv.FormatInt(budget.MaxEnvelopeBytes, 10),
		strconv.FormatInt(budget.MaxReservedBytes, 10),
		strconv.FormatInt(budget.MaxCapabilityLifetimeMS, 10)}
}

type windowsFriendDecisionHolderLease struct {
	Schema           int                              `json:"schema"`
	Scope            windowsCommunityDisclosureScope  `json:"scope"`
	Head             windowsRelayAuthorityHead        `json:"head"`
	Lineage          windowsFriendDecisionLineage     `json:"lineage"`
	Decision         windowsFriendDecisionHead        `json:"decision"`
	Holder           windowsFriendDecisionLeaseHolder `json:"holder"`
	Budget           windowsFriendDecisionLeaseBudget `json:"budget"`
	CapabilityDigest string                           `json:"capabilityDigest"`
	ClientNonce      string                           `json:"clientNonce"`
	IssuedAtMS       int64                            `json:"issuedAtMs"`
	ExpiresAtMS      int64                            `json:"expiresAtMs"`
	IssuerKeyID      string                           `json:"issuerKeyId"`
	Signature        string                           `json:"signature"`
}

func windowsFriendDecisionHolderLeaseFrame(a windowsFriendDecisionHolderLease) ([]byte, error) {
	d, h := a.Decision, a.Holder
	if a.Schema != 1 || !a.Head.valid() || !a.Lineage.valid(a.Head) || !d.valid() || !a.Budget.valid() ||
		d.Phase != "ACTIVE" || !windowsRelayFloorProject.MatchString(a.Scope.Project) ||
		!windowsRelayLaunchHex(a.Scope.ServerID, 32) || !windowsRelayLaunchHex(a.Scope.CutoverDigest, 64) ||
		!windowsRelayLaunchHex(a.Scope.RelayID, 64) || !windowsRelayLaunchHex(a.Scope.GenerationID, 64) ||
		!windowsRelayLaunchHex(h.DeviceID, 64) || !windowsRelayLaunchHex(h.RosterHead, 64) ||
		!windowsRelayLaunchHex(h.GrantCommitment, 64) || !windowsRelayLaunchHex(a.CapabilityDigest, 64) ||
		!windowsRelayLaunchHex(a.ClientNonce, 64) || !windowsRelayLaunchHex(a.IssuerKeyID, 64) ||
		a.IssuedAtMS < 1 || a.ExpiresAtMS > 1<<53-1 || a.ExpiresAtMS <= a.IssuedAtMS ||
		a.ExpiresAtMS-a.IssuedAtMS > 30000 {
		return nil, errWindowsFriendDecisionHost
	}
	device, err := base64.RawURLEncoding.Strict().DecodeString(h.DeviceKey)
	if err != nil || len(device) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(device) != h.DeviceKey {
		return nil, errWindowsFriendDecisionHost
	}
	deviceDigest := sha256.Sum256(device)
	if hex.EncodeToString(deviceDigest[:]) != h.DeviceID {
		return nil, errWindowsFriendDecisionHost
	}
	signal, err := base64.RawURLEncoding.Strict().DecodeString(h.SignalPublicKey)
	if err != nil || len(signal) != 33 || signal[0] != 0x05 ||
		base64.RawURLEncoding.EncodeToString(signal) != h.SignalPublicKey {
		return nil, errWindowsFriendDecisionHost
	}
	fields := []string{a.Scope.Project, a.Scope.ServerID, a.Scope.CutoverDigest,
		a.Scope.RelayID, a.Scope.GenerationID, strconv.FormatUint(a.Head.Revision, 10),
		a.Head.Operation, a.Head.Digest}
	fields = append(fields, a.Lineage.fields()...)
	fields = append(fields, d.RequesterID, d.RequestID, d.FriendRequestDigest,
		d.RecipientID, d.CurrentDeviceID, strconv.Itoa(d.Epoch), d.HeadDigest,
		d.Phase, d.PendingDigest, d.AckDigest, strconv.FormatInt(d.ClosedAtMS, 10),
		h.DeviceID, h.DeviceKey, h.RosterHead, h.SignalPublicKey, h.GrantCommitment)
	fields = append(fields, a.Budget.fields()...)
	fields = append(fields, a.CapabilityDigest, a.ClientNonce, strconv.FormatInt(a.IssuedAtMS, 10),
		strconv.FormatInt(a.ExpiresAtMS, 10), a.IssuerKeyID)
	return windowsRelayHostFrame(windowsFriendDecisionHolderLeaseDomain, fields)
}

// Signing is pure. A caller must separately prove current Host authority, holder
// identity, route, grant, and approved budget before using this for a live lease.
func signWindowsFriendDecisionHolderLease(a windowsFriendDecisionHolderLease, seed []byte,
	now time.Time) (windowsFriendDecisionHolderLease, error) {
	if len(seed) != ed25519.SeedSize || now.UnixMilli() < a.IssuedAtMS ||
		now.UnixMilli() >= a.ExpiresAtMS {
		return windowsFriendDecisionHolderLease{}, errWindowsFriendDecisionHost
	}
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	public := private.Public().(ed25519.PublicKey)
	keyDigest := sha256.Sum256(public)
	a.IssuerKeyID = hex.EncodeToString(keyDigest[:])
	frame, err := windowsFriendDecisionHolderLeaseFrame(a)
	if err != nil {
		return windowsFriendDecisionHolderLease{}, err
	}
	a.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
	return a, nil
}
