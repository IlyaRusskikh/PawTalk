package main

import (
	"encoding/hex"
	"strconv"
)

const friendEventFenceLiveBeginRequestDomain = "pawtalk-relay-friend-event-fence-live-begin-request-v1"
const friendEventFenceLiveBeginResponseDomain = "pawtalk-relay-friend-event-fence-live-begin-response-v1"
const friendEventFenceLiveFinishRequestDomain = "pawtalk-relay-friend-event-fence-live-finish-request-v1"
const friendEventFenceLiveFinishResponseDomain = "pawtalk-relay-friend-event-fence-live-finish-response-v1"

type friendEventFenceLiveFrame struct {
	Version                   int                             `json:"version"`
	Binding                   relayHostBinding                `json:"binding"`
	Scope                     relayCommunityAuthorityScope    `json:"scope"`
	Head                      relayHostAuthorityHead          `json:"head"`
	Lineage                   *relayFriendDecisionHostLineage `json:"lineage"`
	RequesterID               string                          `json:"requesterId"`
	RequestID                 string                          `json:"requestId"`
	EventDigest               string                          `json:"eventDigest"`
	Nonce                     string                          `json:"nonce"`
	IssuedAtMS                int64                           `json:"issuedAtMs"`
	ExpiresAtMS               int64                           `json:"expiresAtMs"`
	Challenge                 string                          `json:"challenge,omitempty"`
	DecisionHeadDigest        string                          `json:"decisionHeadDigest,omitempty"`
	CurrentDecisionHeadDigest string                          `json:"currentDecisionHeadDigest,omitempty"`
	AudienceDigest            string                          `json:"audienceDigest,omitempty"`
	Phase                     string                          `json:"phase,omitempty"`
	ReceiptCount              *int                            `json:"receiptCount,omitempty"`
	ReceiptsRoot              string                          `json:"receiptsRoot,omitempty"`
	EvidenceDigest            string                          `json:"evidenceDigest,omitempty"`
	MAC                       string                          `json:"mac"`
}

func (frame friendEventFenceLiveFrame) baseFields() ([]string, error) {
	base := friendEventFenceHostFrame{Version: frame.Version, Binding: frame.Binding,
		Scope: frame.Scope, Head: frame.Head, Lineage: frame.Lineage,
		RequesterID: frame.RequesterID, RequestID: frame.RequestID,
		EventDigest: frame.EventDigest, Nonce: frame.Nonce,
		IssuedAtMS: frame.IssuedAtMS, ExpiresAtMS: frame.ExpiresAtMS}
	return base.fields(false)
}

func (frame friendEventFenceLiveFrame) fields(finish bool) ([]string, error) {
	fields, err := frame.baseFields()
	if err != nil {
		return nil, errFriendEventFenceHostRead
	}
	if !finish {
		if frame.Challenge != "" || frame.DecisionHeadDigest != "" ||
			frame.CurrentDecisionHeadDigest != "" || frame.AudienceDigest != "" ||
			frame.Phase != "" || frame.ReceiptCount != nil || frame.ReceiptsRoot != "" ||
			frame.EvidenceDigest != "" {
			return nil, errFriendEventFenceHostRead
		}
		return fields, nil
	}
	if !validHexID(frame.Challenge, 64) {
		return nil, errFriendEventFenceHostRead
	}
	base := friendEventFenceHostFrame{Version: frame.Version, Binding: frame.Binding,
		Scope: frame.Scope, Head: frame.Head, Lineage: frame.Lineage,
		RequesterID: frame.RequesterID, RequestID: frame.RequestID,
		EventDigest: frame.EventDigest, Nonce: frame.Nonce,
		IssuedAtMS: frame.IssuedAtMS, ExpiresAtMS: frame.ExpiresAtMS,
		DecisionHeadDigest:        frame.DecisionHeadDigest,
		CurrentDecisionHeadDigest: frame.CurrentDecisionHeadDigest,
		AudienceDigest:            frame.AudienceDigest, Phase: frame.Phase,
		ReceiptCount: frame.ReceiptCount, ReceiptsRoot: frame.ReceiptsRoot,
		EvidenceDigest: frame.EvidenceDigest}
	full, err := base.fields(true)
	if err != nil {
		return nil, errFriendEventFenceHostRead
	}
	return append(append(fields, frame.Challenge), full[len(fields):]...), nil
}

func (frame friendEventFenceLiveFrame) mac(secret [32]byte, finish bool) (string, error) {
	if secret == [32]byte{} {
		return "", errFriendEventFenceHostRead
	}
	fields, err := frame.fields(finish)
	if err != nil {
		return "", errFriendEventFenceHostRead
	}
	domain := friendEventFenceLiveBeginRequestDomain
	if finish {
		domain = friendEventFenceLiveFinishRequestDomain
	}
	proof, err := relayHostMAC(secret, append([]string{domain}, fields...)...)
	if err != nil {
		return "", errFriendEventFenceHostRead
	}
	return hex.EncodeToString(proof), nil
}

type friendEventFenceLiveBeginResponse struct {
	Version     int    `json:"version"`
	Nonce       string `json:"nonce"`
	Challenge   string `json:"challenge"`
	ExpiresAtMS int64  `json:"expiresAtMs"`
	MAC         string `json:"mac"`
}

func (response friendEventFenceLiveBeginResponse) fields(begin friendEventFenceLiveFrame) ([]string, error) {
	base, err := begin.fields(false)
	if err != nil || response.Version != 1 || response.Nonce != begin.Nonce ||
		!validHexID(response.Challenge, 64) ||
		response.ExpiresAtMS <= begin.IssuedAtMS ||
		response.ExpiresAtMS > begin.ExpiresAtMS {
		return nil, errFriendEventFenceHostRead
	}
	return append(base, response.Challenge, strconv.FormatInt(response.ExpiresAtMS, 10)), nil
}

func (response friendEventFenceLiveBeginResponse) mac(secret [32]byte,
	begin friendEventFenceLiveFrame) (string, error) {
	fields, err := response.fields(begin)
	if err != nil || secret == [32]byte{} {
		return "", errFriendEventFenceHostRead
	}
	proof, err := relayHostMAC(secret, append([]string{friendEventFenceLiveBeginResponseDomain}, fields...)...)
	if err != nil {
		return "", errFriendEventFenceHostRead
	}
	return hex.EncodeToString(proof), nil
}

type friendEventFenceLiveFinishResponse struct {
	Version        int    `json:"version"`
	Nonce          string `json:"nonce"`
	Challenge      string `json:"challenge"`
	EvidenceDigest string `json:"evidenceDigest"`
	MAC            string `json:"mac"`
}

func (response friendEventFenceLiveFinishResponse) mac(secret [32]byte,
	finish friendEventFenceLiveFrame) (string, error) {
	fields, err := finish.fields(true)
	if err != nil || secret == [32]byte{} || response.Version != 1 ||
		response.Nonce != finish.Nonce || response.Challenge != finish.Challenge ||
		response.EvidenceDigest != finish.EvidenceDigest {
		return "", errFriendEventFenceHostRead
	}
	proof, err := relayHostMAC(secret,
		append([]string{friendEventFenceLiveFinishResponseDomain}, fields...)...)
	if err != nil {
		return "", errFriendEventFenceHostRead
	}
	return hex.EncodeToString(proof), nil
}
