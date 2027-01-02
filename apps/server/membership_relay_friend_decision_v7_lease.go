package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"strconv"
	"time"
)

const friendDecisionV7HolderLeaseDomain = "pawtalk-friend-decision-holder-lease-v1"
const friendDecisionV7HolderLeaseMaxLifetime = 30 * time.Second

type relayFriendDecisionV7LeaseHolder struct {
	DeviceID        string `json:"deviceId"`
	DeviceKey       string `json:"deviceKey"`
	RosterHead      string `json:"rosterHead"`
	SignalPublicKey string `json:"signalPublicKey"`
	GrantCommitment string `json:"grantCommitment"`
}

// Approved separately by Host policy. A lease does not itself allocate these
// slots; the durable capability and queue ledger enforces them at issue/send.
type relayFriendDecisionV7LeaseBudget struct {
	AudienceCount             int   `json:"audienceCount"`
	MaxCapabilitiesPerRequest int64 `json:"maxCapabilitiesPerRequest"`
	MaxEventsPerCapability    int64 `json:"maxEventsPerCapability"`
	MaxEnvelopeBytes          int64 `json:"maxEnvelopeBytes"`
	MaxReservedBytes          int64 `json:"maxReservedBytes"`
	MaxCapabilityLifetimeMS   int64 `json:"maxCapabilityLifetimeMs"`
}

func (budget relayFriendDecisionV7LeaseBudget) valid() bool {
	return budget.AudienceCount >= 1 && budget.AudienceCount <= 17 &&
		budget.MaxCapabilitiesPerRequest == int64(3+2*budget.AudienceCount) &&
		budget.MaxEventsPerCapability >= 16 && budget.MaxEventsPerCapability <= 64 &&
		budget.MaxEnvelopeBytes >= 3072 && budget.MaxEnvelopeBytes <= 65536 &&
		budget.MaxReservedBytes >= budget.MaxCapabilitiesPerRequest*budget.MaxEnvelopeBytes*budget.MaxEventsPerCapability &&
		budget.MaxReservedBytes <= 1<<30 &&
		budget.MaxCapabilityLifetimeMS >= 1 && budget.MaxCapabilityLifetimeMS <= 900000
}

func (budget relayFriendDecisionV7LeaseBudget) fields() []string {
	return []string{strconv.Itoa(budget.AudienceCount),
		strconv.FormatInt(budget.MaxCapabilitiesPerRequest, 10),
		strconv.FormatInt(budget.MaxEventsPerCapability, 10),
		strconv.FormatInt(budget.MaxEnvelopeBytes, 10),
		strconv.FormatInt(budget.MaxReservedBytes, 10),
		strconv.FormatInt(budget.MaxCapabilityLifetimeMS, 10)}
}

// Type-neutral: neither an event kind nor an event digest is in the artifact.
// The bearer remains with the requester; only its exact digest is signed.
type relayFriendDecisionV7HolderLease struct {
	Schema           int                              `json:"schema"`
	Scope            relayCommunityAuthorityScope     `json:"scope"`
	Head             relayHostAuthorityHead           `json:"head"`
	Lineage          relayFriendDecisionHostLineage   `json:"lineage"`
	Decision         friendDecisionVerifyHead         `json:"decision"`
	Holder           relayFriendDecisionV7LeaseHolder `json:"holder"`
	Budget           relayFriendDecisionV7LeaseBudget `json:"budget"`
	CapabilityDigest string                           `json:"capabilityDigest"`
	ClientNonce      string                           `json:"clientNonce"`
	IssuedAtMS       int64                            `json:"issuedAtMs"`
	ExpiresAtMS      int64                            `json:"expiresAtMs"`
	IssuerKeyID      string                           `json:"issuerKeyId"`
	Signature        string                           `json:"signature"`
}

func (lease relayFriendDecisionV7HolderLease) frame() ([]byte, error) {
	d, holder := lease.Decision, lease.Holder
	if lease.Schema != 1 || !lease.Scope.valid() || !lease.Head.valid() || !lease.Budget.valid() ||
		!lease.Lineage.valid(lease.Head) || d.Phase != "ACTIVE" || d.Epoch < 1 || d.Epoch > 17 ||
		d.PendingDigest != "" || d.AckDigest != "" || d.ClosedAtMS != 0 ||
		!validHexID(d.RequesterID, 64) || !validHexID(d.RequestID, 64) ||
		!validHexID(d.FriendRequestDigest, 64) || !validHexID(d.RecipientID, 64) ||
		!validHexID(d.CurrentDeviceID, 64) || !validHexID(d.HeadDigest, 64) ||
		!validHexID(holder.DeviceID, 64) || !validHexID(holder.RosterHead, 64) ||
		!validHexID(holder.GrantCommitment, 64) || !validHexID(lease.CapabilityDigest, 64) ||
		!validHexID(lease.ClientNonce, 64) || !validHexID(lease.IssuerKeyID, 64) ||
		lease.IssuedAtMS <= 0 || lease.IssuedAtMS > relayHostSafeInteger ||
		lease.ExpiresAtMS <= lease.IssuedAtMS || lease.ExpiresAtMS > relayHostSafeInteger ||
		lease.ExpiresAtMS-lease.IssuedAtMS > friendDecisionV7HolderLeaseMaxLifetime.Milliseconds() ||
		d.RequesterID == d.RecipientID {
		return nil, errFriendDecisionHostClient
	}
	if _, err := friendEventFencePublicKey(holder.DeviceKey, holder.DeviceID); err != nil {
		return nil, errFriendDecisionHostClient
	}
	signal, err := base64.RawURLEncoding.Strict().DecodeString(holder.SignalPublicKey)
	if err != nil || len(signal) != 33 || signal[0] != 0x05 ||
		base64.RawURLEncoding.EncodeToString(signal) != holder.SignalPublicKey {
		return nil, errFriendDecisionHostClient
	}
	fields := []string{friendDecisionV7HolderLeaseDomain,
		lease.Scope.Project, lease.Scope.ServerID, lease.Scope.CutoverDigest,
		lease.Scope.RelayID, lease.Scope.GenerationID,
		strconv.FormatInt(lease.Head.Revision, 10), lease.Head.Operation, lease.Head.Digest}
	fields = append(fields, lease.Lineage.fields()...)
	fields = append(fields, d.RequesterID, d.RequestID, d.FriendRequestDigest,
		d.RecipientID, d.CurrentDeviceID, strconv.Itoa(d.Epoch), d.HeadDigest,
		d.Phase, d.PendingDigest, d.AckDigest, strconv.FormatInt(d.ClosedAtMS, 10),
		holder.DeviceID, holder.DeviceKey, holder.RosterHead, holder.SignalPublicKey,
		holder.GrantCommitment)
	fields = append(fields, lease.Budget.fields()...)
	fields = append(fields, lease.CapabilityDigest, lease.ClientNonce,
		strconv.FormatInt(lease.IssuedAtMS, 10), strconv.FormatInt(lease.ExpiresAtMS, 10), lease.IssuerKeyID)
	return signatureFrame(fields...)
}

func (lease relayFriendDecisionV7HolderLease) verifySignature(public ed25519.PublicKey,
	nowMS int64) bool {
	if len(public) != ed25519.PublicKeySize || lease.IssuerKeyID != publicKeyID(public) ||
		nowMS < lease.IssuedAtMS || nowMS >= lease.ExpiresAtMS {
		return false
	}
	frame, err := lease.frame()
	if err != nil {
		return false
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(lease.Signature)
	return err == nil && len(signature) == ed25519.SignatureSize &&
		base64.RawURLEncoding.EncodeToString(signature) == lease.Signature &&
		ed25519.Verify(public, frame, signature)
}
