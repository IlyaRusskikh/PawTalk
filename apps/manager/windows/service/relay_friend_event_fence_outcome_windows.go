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

const windowsFriendEventFenceOutcomeDomain = "pawtalk-friend-event-fence-outcome-v1"

type windowsFriendEventFenceOutcome struct {
	Schema                    int                             `json:"schema"`
	Scope                     windowsCommunityDisclosureScope `json:"scope"`
	Head                      windowsRelayAuthorityHead       `json:"head"`
	Lineage                   windowsFriendDecisionLineage    `json:"lineage"`
	RequesterID               string                          `json:"requesterId"`
	RequestID                 string                          `json:"requestId"`
	EventDigest               string                          `json:"eventDigest"`
	DecisionHeadDigest        string                          `json:"decisionHeadDigest"`
	CurrentDecisionHeadDigest string                          `json:"currentDecisionHeadDigest"`
	AudienceDigest            string                          `json:"audienceDigest"`
	AudienceCount             int                             `json:"audienceCount"`
	ReceiptCount              int                             `json:"receiptCount"`
	ReceiptsRoot              string                          `json:"receiptsRoot"`
	EvidenceDigest            string                          `json:"evidenceDigest"`
	ClientNonce               string                          `json:"clientNonce"`
	IssuedAtMS                int64                           `json:"issuedAtMs"`
	ExpiresAtMS               int64                           `json:"expiresAtMs"`
	IssuerKeyID               string                          `json:"issuerKeyId"`
	Signature                 string                          `json:"signature"`
}

func windowsFriendEventFenceOutcomeFrame(outcome windowsFriendEventFenceOutcome) ([]byte, error) {
	if outcome.Schema != 1 || !outcome.Head.valid() || !outcome.Lineage.valid(outcome.Head) ||
		!windowsRelayFloorProject.MatchString(outcome.Scope.Project) ||
		!windowsRelayLaunchHex(outcome.Scope.ServerID, 32) ||
		!windowsRelayLaunchHex(outcome.Scope.CutoverDigest, 64) ||
		!windowsRelayLaunchHex(outcome.Scope.RelayID, 64) ||
		!windowsRelayLaunchHex(outcome.Scope.GenerationID, 64) ||
		outcome.AudienceCount < 1 || outcome.AudienceCount > 17 ||
		outcome.ReceiptCount != outcome.AudienceCount || outcome.IssuedAtMS < 1 ||
		outcome.ExpiresAtMS <= outcome.IssuedAtMS || outcome.ExpiresAtMS > 1<<53-1 ||
		outcome.ExpiresAtMS-outcome.IssuedAtMS > 30000 {
		return nil, errWindowsFriendEventFence
	}
	for _, value := range []string{outcome.RequesterID, outcome.RequestID, outcome.EventDigest,
		outcome.DecisionHeadDigest, outcome.CurrentDecisionHeadDigest, outcome.AudienceDigest,
		outcome.ReceiptsRoot, outcome.EvidenceDigest, outcome.ClientNonce, outcome.IssuerKeyID} {
		if !windowsRelayLaunchHex(value, 64) {
			return nil, errWindowsFriendEventFence
		}
	}
	fields := []string{outcome.Scope.Project, outcome.Scope.ServerID, outcome.Scope.CutoverDigest,
		outcome.Scope.RelayID, outcome.Scope.GenerationID,
		strconv.FormatUint(outcome.Head.Revision, 10), outcome.Head.Operation, outcome.Head.Digest}
	fields = append(fields, outcome.Lineage.fields()...)
	fields = append(fields, outcome.RequesterID, outcome.RequestID, outcome.EventDigest,
		outcome.DecisionHeadDigest, outcome.CurrentDecisionHeadDigest, outcome.AudienceDigest,
		strconv.Itoa(outcome.AudienceCount), strconv.Itoa(outcome.ReceiptCount),
		outcome.ReceiptsRoot, outcome.EvidenceDigest,
		outcome.ClientNonce, strconv.FormatInt(outcome.IssuedAtMS, 10),
		strconv.FormatInt(outcome.ExpiresAtMS, 10), outcome.IssuerKeyID)
	return windowsRelayHostFrame(windowsFriendEventFenceOutcomeDomain, fields)
}

// The caller must have verified the one-use Server worker response against a
// live CLEAN8 Host, current broker, policy, and pinned process immediately
// before signing. This codec cannot turn a transport ACK into a receipt.
func signWindowsFriendEventFenceOutcome(proof windowsFriendEventFenceFrame,
	seed []byte, now time.Time) (windowsFriendEventFenceOutcome, error) {
	var denied windowsFriendEventFenceOutcome
	if len(seed) != ed25519.SeedSize || !proof.validBase() || proof.Phase != "COMPLETE" ||
		proof.ReceiptCount == nil || *proof.ReceiptCount < 1 || *proof.ReceiptCount > 17 ||
		now.UnixMilli() < proof.IssuedAtMS || now.UnixMilli() >= proof.ExpiresAtMS {
		return denied, errWindowsFriendEventFence
	}
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	public := private.Public().(ed25519.PublicKey)
	keyID := sha256.Sum256(public)
	outcome := windowsFriendEventFenceOutcome{Schema: 1, Scope: proof.Scope, Head: proof.Head,
		Lineage: proof.Lineage, RequesterID: proof.RequesterID, RequestID: proof.RequestID,
		EventDigest: proof.EventDigest, DecisionHeadDigest: proof.DecisionHeadDigest,
		CurrentDecisionHeadDigest: proof.CurrentDecisionHeadDigest,
		AudienceDigest:            proof.AudienceDigest, AudienceCount: *proof.ReceiptCount,
		ReceiptCount: *proof.ReceiptCount,
		ReceiptsRoot: proof.ReceiptsRoot, EvidenceDigest: proof.EvidenceDigest,
		ClientNonce: proof.Nonce, IssuedAtMS: now.UnixMilli(),
		ExpiresAtMS: min(proof.ExpiresAtMS, now.UnixMilli()+30000),
		IssuerKeyID: hex.EncodeToString(keyID[:])}
	frame, err := windowsFriendEventFenceOutcomeFrame(outcome)
	if err != nil {
		return denied, err
	}
	outcome.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
	return outcome, nil
}
