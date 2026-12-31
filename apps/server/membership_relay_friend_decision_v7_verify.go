package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"

	"pawtalk/server/internal/relaypolicy"
)

type relayFriendDecisionV7Transfer struct {
	Version             int                             `json:"version"`
	OriginProtocol      int                             `json:"originProtocol"`
	PredecessorProtocol int                             `json:"predecessorProtocol"`
	Scope               relayFriendDecisionGenesisScope `json:"scope"`
	FromEpoch           int                             `json:"fromEpoch"`
	ToEpoch             int                             `json:"toEpoch"`
	FromDeviceID        string                          `json:"fromDeviceId"`
	ToDeviceID          string                          `json:"toDeviceId"`
	ToDeviceKey         string                          `json:"toDeviceKey"`
	RosterHead          string                          `json:"rosterHead"`
	Predecessor         string                          `json:"predecessor"`
	IssuedAtMS          int64                           `json:"issuedAtMs"`
	ExpiresAtMS         int64                           `json:"expiresAtMs"`
	Signature           string                          `json:"signature"`
}

type relayFriendDecisionV7Genesis struct {
	Version         int                             `json:"version"`
	OriginProtocol  int                             `json:"originProtocol"`
	Scope           relayFriendDecisionGenesisScope `json:"scope"`
	HolderDeviceID  string                          `json:"holderDeviceId"`
	HolderDeviceKey string                          `json:"holderDeviceKey"`
	RosterHead      string                          `json:"rosterHead"`
	IssuedAtMS      int64                           `json:"issuedAtMs"`
	ExpiresAtMS     int64                           `json:"expiresAtMs"`
	Signature       string                          `json:"signature"`
}

func verifyFriendDecisionV7Genesis(raw json.RawMessage, pending relaypolicy.FriendDecisionHead,
	roster storedRelayRoster, nowMS, untilMS int64) (string, error) {
	if len(raw) < 2 || len(raw) > 2048 || pending.Phase != "PENDING" ||
		pending.Epoch != 0 || roster.quarantined || nowMS <= 0 || nowMS >= untilMS {
		return "", errRelaySessionDenied
	}
	object, err := decodeRelayDenyPolicyObject(raw, "version", "originProtocol", "scope",
		"holderDeviceId", "holderDeviceKey", "rosterHead", "issuedAtMs", "expiresAtMs", "signature")
	if err != nil {
		return "", errRelaySessionDenied
	}
	if _, err := decodeRelayDenyPolicyObject(object["scope"], "localProfileId", "peerProfileId",
		"requestId", "requestDigest"); err != nil {
		return "", errRelaySessionDenied
	}
	var proof relayFriendDecisionV7Genesis
	if json.Unmarshal(raw, &proof) != nil || proof.Version != 2 || proof.OriginProtocol != 7 ||
		proof.Scope != (relayFriendDecisionGenesisScope{LocalProfileID: pending.RecipientID,
			PeerProfileID: pending.RequesterID, RequestID: pending.RequestID,
			RequestDigest: pending.RequestDigest}) ||
		proof.HolderDeviceID != pending.CurrentDeviceID || proof.RosterHead != roster.head ||
		proof.IssuedAtMS <= 0 || proof.IssuedAtMS > nowMS || proof.ExpiresAtMS <= nowMS ||
		proof.ExpiresAtMS > untilMS || proof.ExpiresAtMS <= proof.IssuedAtMS {
		return "", errRelaySessionDenied
	}
	canonical, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(canonical, raw) {
		return "", errRelaySessionDenied
	}
	if !slices.ContainsFunc(roster.proof.Record.Devices, func(device relayRosterDevice) bool {
		return device.DeviceID == proof.HolderDeviceID && device.DeviceKey == proof.HolderDeviceKey
	}) {
		return "", errRelaySessionDenied
	}
	key, err := friendEventFencePublicKey(proof.HolderDeviceKey, proof.HolderDeviceID)
	if err != nil {
		return "", errRelaySessionDenied
	}
	scopeJSON, _ := json.Marshal([]string{proof.Scope.LocalProfileID, proof.Scope.PeerProfileID,
		proof.Scope.RequestID, proof.Scope.RequestDigest})
	frame, err := relayFriendDecisionV7Frame("genesis", 0, string(scopeJSON),
		proof.HolderDeviceID, proof.HolderDeviceKey, proof.RosterHead,
		strconv.FormatInt(proof.IssuedAtMS, 10), strconv.FormatInt(proof.ExpiresAtMS, 10))
	if err != nil || !friendEventFenceVerifySignature(key, frame, proof.Signature) {
		return "", errRelaySessionDenied
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

type relayFriendDecisionV7RequesterAck struct {
	Version             int    `json:"version"`
	OriginProtocol      int    `json:"originProtocol"`
	PredecessorProtocol int    `json:"predecessorProtocol"`
	Kind                string `json:"kind"`
	RequestID           string `json:"requestId"`
	RequestDigest       string `json:"requestDigest"`
	IntentDigest        string `json:"intentDigest"`
	FromEpoch           int    `json:"fromEpoch"`
	ToEpoch             int    `json:"toEpoch"`
	FromDeviceID        string `json:"fromDeviceId"`
	ToDeviceID          string `json:"toDeviceId"`
	Predecessor         string `json:"predecessor"`
	IssuedAtMS          int64  `json:"issuedAtMs"`
	Signature           string `json:"signature"`
}

type relayFriendDecisionV7Confirmation struct {
	Version             int                             `json:"version"`
	OriginProtocol      int                             `json:"originProtocol"`
	PredecessorProtocol int                             `json:"predecessorProtocol"`
	Scope               relayFriendDecisionGenesisScope `json:"scope"`
	TransferDigest      string                          `json:"transferDigest"`
	RequesterAckDigest  string                          `json:"requesterAckDigest"`
	DeviceID            string                          `json:"deviceId"`
	IssuedAtMS          int64                           `json:"issuedAtMs"`
	Signature           string                          `json:"signature"`
}

type relayFriendDecisionV7Closure struct {
	Version             int                             `json:"version"`
	OriginProtocol      int                             `json:"originProtocol"`
	PredecessorProtocol int                             `json:"predecessorProtocol"`
	Scope               relayFriendDecisionGenesisScope `json:"scope"`
	Epoch               int                             `json:"epoch"`
	DeviceID            string                          `json:"deviceId"`
	Predecessor         string                          `json:"predecessor"`
	IssuedAtMS          int64                           `json:"issuedAtMs"`
	Signature           string                          `json:"signature"`
}

func verifyFriendDecisionV7Closure(raw json.RawMessage, current relaypolicy.FriendDecisionHead,
	roster storedRelayRoster, predecessorProtocol int, nowMS, untilMS int64) (string, error) {
	if len(raw) < 2 || len(raw) > 2048 || (predecessorProtocol != 6 && predecessorProtocol != 7) ||
		current.Phase != "ACTIVE" || current.Epoch < 1 || current.Epoch > 17 ||
		current.PendingDigest != "" || current.AckDigest != "" || current.ClosedAtMS != 0 ||
		roster.quarantined || nowMS <= 0 || nowMS >= untilMS {
		return "", errRelaySessionDenied
	}
	object, err := decodeRelayDenyPolicyObject(raw, "version", "originProtocol", "predecessorProtocol",
		"scope", "epoch", "deviceId", "predecessor", "issuedAtMs", "signature")
	if err != nil {
		return "", errRelaySessionDenied
	}
	if _, err := decodeRelayDenyPolicyObject(object["scope"], "localProfileId", "peerProfileId",
		"requestId", "requestDigest"); err != nil {
		return "", errRelaySessionDenied
	}
	var proof relayFriendDecisionV7Closure
	if json.Unmarshal(raw, &proof) != nil || proof.Version != 2 || proof.OriginProtocol != 7 ||
		proof.PredecessorProtocol != predecessorProtocol ||
		proof.Scope != (relayFriendDecisionGenesisScope{LocalProfileID: current.RecipientID,
			PeerProfileID: current.RequesterID, RequestID: current.RequestID,
			RequestDigest: current.RequestDigest}) ||
		proof.Epoch != current.Epoch || proof.DeviceID != current.CurrentDeviceID ||
		proof.Predecessor != current.HeadDigest || proof.IssuedAtMS <= 0 ||
		proof.IssuedAtMS > nowMS || proof.IssuedAtMS >= untilMS {
		return "", errRelaySessionDenied
	}
	canonical, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(canonical, raw) {
		return "", errRelaySessionDenied
	}
	index := slices.IndexFunc(roster.proof.Record.Devices, func(device relayRosterDevice) bool {
		return device.DeviceID == proof.DeviceID
	})
	if index < 0 || roster.head == "" {
		return "", errRelaySessionDenied
	}
	key, err := friendEventFencePublicKey(roster.proof.Record.Devices[index].DeviceKey, proof.DeviceID)
	if err != nil {
		return "", errRelaySessionDenied
	}
	scopeJSON, _ := json.Marshal([]string{proof.Scope.LocalProfileID, proof.Scope.PeerProfileID,
		proof.Scope.RequestID, proof.Scope.RequestDigest})
	frame, err := relayFriendDecisionV7Frame("close", predecessorProtocol, string(scopeJSON),
		strconv.Itoa(proof.Epoch), proof.DeviceID, proof.Predecessor,
		strconv.FormatInt(proof.IssuedAtMS, 10))
	if err != nil || !friendEventFenceVerifySignature(key, frame, proof.Signature) {
		return "", errRelaySessionDenied
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func verifyFriendDecisionV7Transfer(raw json.RawMessage, current relaypolicy.FriendDecisionHead,
	roster storedRelayRoster, predecessorProtocol int, nowMS, untilMS int64,
) (relayFriendDecisionV7Transfer, string, error) {
	var denied relayFriendDecisionV7Transfer
	if len(raw) < 2 || len(raw) > 2048 || (predecessorProtocol != 6 && predecessorProtocol != 7) ||
		current.Phase != "ACTIVE" || current.Epoch < 1 || current.Epoch >= 17 ||
		current.PendingDigest != "" || current.AckDigest != "" || current.ClosedAtMS != 0 ||
		roster.quarantined || nowMS <= 0 || nowMS >= untilMS {
		return denied, "", errRelaySessionDenied
	}
	object, err := decodeRelayDenyPolicyObject(raw, "version", "originProtocol", "predecessorProtocol",
		"scope", "fromEpoch", "toEpoch", "fromDeviceId", "toDeviceId", "toDeviceKey",
		"rosterHead", "predecessor", "issuedAtMs", "expiresAtMs", "signature")
	if err != nil {
		return denied, "", errRelaySessionDenied
	}
	if _, err := decodeRelayDenyPolicyObject(object["scope"], "localProfileId", "peerProfileId",
		"requestId", "requestDigest"); err != nil {
		return denied, "", errRelaySessionDenied
	}
	var proof relayFriendDecisionV7Transfer
	if json.Unmarshal(raw, &proof) != nil || proof.Version != 2 || proof.OriginProtocol != 7 ||
		proof.PredecessorProtocol != predecessorProtocol ||
		proof.Scope != (relayFriendDecisionGenesisScope{LocalProfileID: current.RecipientID,
			PeerProfileID: current.RequesterID, RequestID: current.RequestID,
			RequestDigest: current.RequestDigest}) ||
		proof.FromEpoch != current.Epoch || proof.ToEpoch != current.Epoch+1 ||
		proof.FromDeviceID != current.CurrentDeviceID || proof.ToDeviceID == proof.FromDeviceID ||
		proof.RosterHead != roster.head || proof.Predecessor != current.HeadDigest ||
		proof.IssuedAtMS <= 0 || proof.IssuedAtMS > nowMS || proof.ExpiresAtMS <= nowMS ||
		proof.ExpiresAtMS > untilMS || proof.ExpiresAtMS <= proof.IssuedAtMS {
		return denied, "", errRelaySessionDenied
	}
	canonical, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(canonical, raw) {
		return denied, "", errRelaySessionDenied
	}
	from := slices.IndexFunc(roster.proof.Record.Devices, func(device relayRosterDevice) bool {
		return device.DeviceID == proof.FromDeviceID
	})
	to := slices.IndexFunc(roster.proof.Record.Devices, func(device relayRosterDevice) bool {
		return device.DeviceID == proof.ToDeviceID && device.DeviceKey == proof.ToDeviceKey
	})
	if from < 0 || to < 0 {
		return denied, "", errRelaySessionDenied
	}
	fromKey, err := friendEventFencePublicKey(roster.proof.Record.Devices[from].DeviceKey, proof.FromDeviceID)
	if err != nil {
		return denied, "", errRelaySessionDenied
	}
	if _, err := friendEventFencePublicKey(proof.ToDeviceKey, proof.ToDeviceID); err != nil {
		return denied, "", errRelaySessionDenied
	}
	scopeJSON, _ := json.Marshal([]string{proof.Scope.LocalProfileID, proof.Scope.PeerProfileID,
		proof.Scope.RequestID, proof.Scope.RequestDigest})
	frame, err := relayFriendDecisionV7Frame("transfer", predecessorProtocol, string(scopeJSON),
		strconv.Itoa(proof.FromEpoch), strconv.Itoa(proof.ToEpoch), proof.FromDeviceID,
		proof.ToDeviceID, proof.ToDeviceKey, proof.RosterHead, proof.Predecessor,
		strconv.FormatInt(proof.IssuedAtMS, 10), strconv.FormatInt(proof.ExpiresAtMS, 10))
	if err != nil || !friendEventFenceVerifySignature(fromKey, frame, proof.Signature) {
		return denied, "", errRelaySessionDenied
	}
	sum := sha256.Sum256(raw)
	return proof, hex.EncodeToString(sum[:]), nil
}

func verifyFriendDecisionV7RequesterAck(raw json.RawMessage, transfer relayFriendDecisionV7Transfer,
	transferDigest, requesterRoot string, nowMS int64) (string, error) {
	if len(raw) < 2 || len(raw) > 2048 || !validHexID(transferDigest, 64) {
		return "", errRelaySessionDenied
	}
	if _, err := decodeRelayDenyPolicyObject(raw, "version", "originProtocol", "predecessorProtocol",
		"kind", "requestId", "requestDigest", "intentDigest", "fromEpoch", "toEpoch",
		"fromDeviceId", "toDeviceId", "predecessor", "issuedAtMs", "signature"); err != nil {
		return "", errRelaySessionDenied
	}
	var proof relayFriendDecisionV7RequesterAck
	if json.Unmarshal(raw, &proof) != nil || proof.Version != 2 || proof.OriginProtocol != 7 ||
		proof.PredecessorProtocol != transfer.PredecessorProtocol || proof.Kind != "handoff-ack" ||
		proof.RequestID != transfer.Scope.RequestID || proof.RequestDigest != transfer.Scope.RequestDigest ||
		proof.IntentDigest != transferDigest || proof.FromEpoch != transfer.FromEpoch ||
		proof.ToEpoch != transfer.ToEpoch || proof.FromDeviceID != transfer.FromDeviceID ||
		proof.ToDeviceID != transfer.ToDeviceID || proof.Predecessor != transfer.Predecessor ||
		proof.IssuedAtMS < transfer.IssuedAtMS || proof.IssuedAtMS > nowMS ||
		proof.IssuedAtMS >= transfer.ExpiresAtMS {
		return "", errRelaySessionDenied
	}
	canonical, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(canonical, raw) {
		return "", errRelaySessionDenied
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(requesterRoot)
	if err != nil || len(key) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(key) != requesterRoot {
		return "", errRelaySessionDenied
	}
	frame, err := relayFriendDecisionV7AckFrame(proof.PredecessorProtocol,
		proof.RequestID, proof.RequestDigest, proof.IntentDigest, strconv.Itoa(proof.FromEpoch),
		strconv.Itoa(proof.ToEpoch), proof.FromDeviceID, proof.ToDeviceID,
		proof.Predecessor, strconv.FormatInt(proof.IssuedAtMS, 10))
	if err != nil || !friendEventFenceVerifySignature(key, frame, proof.Signature) {
		return "", errRelaySessionDenied
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func verifyFriendDecisionV7Confirmation(raw json.RawMessage, transfer relayFriendDecisionV7Transfer,
	transferDigest, ackDigest string, nowMS int64) (string, error) {
	if len(raw) < 2 || len(raw) > 2048 || !validHexID(transferDigest, 64) ||
		!validHexID(ackDigest, 64) {
		return "", errRelaySessionDenied
	}
	object, err := decodeRelayDenyPolicyObject(raw, "version", "originProtocol", "predecessorProtocol",
		"scope", "transferDigest", "requesterAckDigest", "deviceId", "issuedAtMs", "signature")
	if err != nil {
		return "", errRelaySessionDenied
	}
	if _, err := decodeRelayDenyPolicyObject(object["scope"], "localProfileId", "peerProfileId",
		"requestId", "requestDigest"); err != nil {
		return "", errRelaySessionDenied
	}
	var proof relayFriendDecisionV7Confirmation
	if json.Unmarshal(raw, &proof) != nil || proof.Version != 2 || proof.OriginProtocol != 7 ||
		proof.PredecessorProtocol != transfer.PredecessorProtocol || proof.Scope != transfer.Scope ||
		proof.TransferDigest != transferDigest || proof.RequesterAckDigest != ackDigest ||
		proof.DeviceID != transfer.ToDeviceID || proof.IssuedAtMS < transfer.IssuedAtMS ||
		proof.IssuedAtMS > nowMS || proof.IssuedAtMS >= transfer.ExpiresAtMS {
		return "", errRelaySessionDenied
	}
	canonical, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(canonical, raw) {
		return "", errRelaySessionDenied
	}
	key, err := friendEventFencePublicKey(transfer.ToDeviceKey, transfer.ToDeviceID)
	if err != nil {
		return "", errRelaySessionDenied
	}
	scopeJSON, _ := json.Marshal([]string{proof.Scope.LocalProfileID, proof.Scope.PeerProfileID,
		proof.Scope.RequestID, proof.Scope.RequestDigest})
	frame, err := relayFriendDecisionV7Frame("confirm", proof.PredecessorProtocol, string(scopeJSON),
		proof.TransferDigest, proof.RequesterAckDigest, proof.DeviceID,
		strconv.FormatInt(proof.IssuedAtMS, 10))
	if err != nil || !friendEventFenceVerifySignature(key, frame, proof.Signature) {
		return "", errRelaySessionDenied
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
