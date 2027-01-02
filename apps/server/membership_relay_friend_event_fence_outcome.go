package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strconv"
)

var errFriendEventFenceOutcome = errors.New("friend event fence outcome unavailable")

const friendEventFenceOutcomeDomain = "pawtalk-friend-event-fence-outcome-v1"

// Only a Host issuer may sign this result after a protected COMPLETE read.
// Transport ACKs cannot be converted into this application outcome.
type friendEventFenceOutcome struct {
	Schema                    int                             `json:"schema"`
	Scope                     relayCommunityAuthorityScope    `json:"scope"`
	Head                      relayHostAuthorityHead          `json:"head"`
	Lineage                   *relayFriendDecisionHostLineage `json:"lineage"`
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

func (outcome friendEventFenceOutcome) frame() ([]byte, error) {
	if outcome.Schema != 1 || !outcome.Scope.valid() || !outcome.Head.valid() ||
		!outcome.Lineage.valid(outcome.Head) || outcome.AudienceCount < 1 ||
		outcome.AudienceCount > 17 || outcome.ReceiptCount != outcome.AudienceCount ||
		outcome.IssuedAtMS < 1 || outcome.ExpiresAtMS <= outcome.IssuedAtMS ||
		outcome.ExpiresAtMS-outcome.IssuedAtMS > 30000 || outcome.ExpiresAtMS > relayHostSafeInteger {
		return nil, errFriendEventFenceOutcome
	}
	for _, value := range []string{outcome.RequesterID, outcome.RequestID, outcome.EventDigest,
		outcome.DecisionHeadDigest, outcome.CurrentDecisionHeadDigest, outcome.AudienceDigest,
		outcome.ReceiptsRoot, outcome.EvidenceDigest, outcome.ClientNonce, outcome.IssuerKeyID} {
		if !validHexID(value, 64) {
			return nil, errFriendEventFenceOutcome
		}
	}
	fields := []string{friendEventFenceOutcomeDomain, outcome.Scope.Project, outcome.Scope.ServerID,
		outcome.Scope.CutoverDigest, outcome.Scope.RelayID, outcome.Scope.GenerationID,
		strconv.FormatInt(outcome.Head.Revision, 10), outcome.Head.Operation, outcome.Head.Digest}
	fields = append(fields, outcome.Lineage.fields()...)
	fields = append(fields, outcome.RequesterID, outcome.RequestID, outcome.EventDigest,
		outcome.DecisionHeadDigest, outcome.CurrentDecisionHeadDigest, outcome.AudienceDigest,
		strconv.Itoa(outcome.AudienceCount), strconv.Itoa(outcome.ReceiptCount),
		outcome.ReceiptsRoot, outcome.EvidenceDigest,
		outcome.ClientNonce, strconv.FormatInt(outcome.IssuedAtMS, 10),
		strconv.FormatInt(outcome.ExpiresAtMS, 10), outcome.IssuerKeyID)
	return signatureFrame(fields...)
}

func (outcome friendEventFenceOutcome) verify(public ed25519.PublicKey, nowMS int64) bool {
	if len(public) != ed25519.PublicKeySize || publicKeyID(public) != outcome.IssuerKeyID ||
		nowMS < outcome.IssuedAtMS || nowMS >= outcome.ExpiresAtMS {
		return false
	}
	frame, err := outcome.frame()
	if err != nil {
		return false
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(outcome.Signature)
	return err == nil && len(signature) == ed25519.SignatureSize &&
		base64.RawURLEncoding.EncodeToString(signature) == outcome.Signature &&
		ed25519.Verify(public, frame, signature)
}
