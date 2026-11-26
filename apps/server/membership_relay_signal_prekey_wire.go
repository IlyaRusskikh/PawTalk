package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relaySignalPreKeyDomain = "pawtalk-friends-signal-prekey-v1"

type relaySignalPreKeyProof struct {
	Version               int    `json:"version"`
	RelayID               string `json:"relayId"`
	GenerationID          string `json:"generationId"`
	ProfileID             string `json:"profileId"`
	DeviceID              string `json:"deviceId"`
	RosterHead            string `json:"rosterHead"`
	ExpiresAtMS           int64  `json:"expiresAtMs"`
	RegistrationID        uint32 `json:"registrationId"`
	SignalPublicKey       string `json:"signalPublicKey"`
	SignedPreKeyID        uint32 `json:"signedPreKeyId"`
	SignedPreKeyPublic    string `json:"signedPreKeyPublic"`
	SignedPreKeySignature string `json:"signedPreKeySignature"`
	ECPreKeyID            uint32 `json:"ecPreKeyId"`
	ECPreKeyPublic        string `json:"ecPreKeyPublic"`
	PQPreKeyID            uint32 `json:"pqPreKeyId"`
	PQPreKeyPublic        string `json:"pqPreKeyPublic"`
	PQPreKeySignature     string `json:"pqPreKeySignature"`
	Classification        string `json:"classification"`
	Signature             string `json:"signature"`
}

func readRelaySignalPreKeyProof(raw []byte) (relaySignalPreKeyProof, error) {
	var proof relaySignalPreKeyProof
	if len(raw) > relaypolicy.MaxSignalPreKeyProofBytes {
		return proof, errRelaySessionDenied
	}
	fields := map[string]any{
		"version": &proof.Version, "relayId": &proof.RelayID, "generationId": &proof.GenerationID,
		"profileId": &proof.ProfileID, "deviceId": &proof.DeviceID, "rosterHead": &proof.RosterHead,
		"expiresAtMs": &proof.ExpiresAtMS, "registrationId": &proof.RegistrationID, "signalPublicKey": &proof.SignalPublicKey,
		"signedPreKeyId": &proof.SignedPreKeyID, "signedPreKeyPublic": &proof.SignedPreKeyPublic,
		"signedPreKeySignature": &proof.SignedPreKeySignature, "ecPreKeyId": &proof.ECPreKeyID,
		"ecPreKeyPublic": &proof.ECPreKeyPublic, "pqPreKeyId": &proof.PQPreKeyID,
		"pqPreKeyPublic": &proof.PQPreKeyPublic, "pqPreKeySignature": &proof.PQPreKeySignature,
		"classification": &proof.Classification, "signature": &proof.Signature,
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	open, err := decoder.Token()
	if err != nil || open != json.Delim('{') {
		return proof, errRelaySessionDenied
	}
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		target := fields[name]
		var value json.RawMessage
		if err != nil || !ok || target == nil || decoder.Decode(&value) != nil ||
			bytes.Equal(value, []byte("null")) || json.Unmarshal(value, target) != nil {
			return proof, errRelaySessionDenied
		}
		delete(fields, name)
	}
	closeToken, err := decoder.Token()
	if err != nil || closeToken != json.Delim('}') || len(fields) != 0 {
		return proof, errRelaySessionDenied
	}
	if _, err := decoder.Token(); err != io.EOF {
		return proof, errRelaySessionDenied
	}
	return proof, nil
}

func relaySignalPreKeyFrame(proof relaySignalPreKeyProof) ([]byte, error) {
	id := func(value uint32) string { return strconv.FormatUint(uint64(value), 10) }
	return signatureFrame(relaySignalPreKeyDomain, strconv.Itoa(proof.Version), proof.RelayID, proof.GenerationID,
		proof.ProfileID, proof.DeviceID, proof.RosterHead, strconv.FormatInt(proof.ExpiresAtMS, 10), id(proof.RegistrationID),
		proof.SignalPublicKey, id(proof.SignedPreKeyID), proof.SignedPreKeyPublic, proof.SignedPreKeySignature,
		id(proof.ECPreKeyID), proof.ECPreKeyPublic, id(proof.PQPreKeyID), proof.PQPreKeyPublic, proof.PQPreKeySignature,
		proof.Classification)
}

// Verify only the PawTalk publication signature and exact roster binding
// here. The Signal library owns its internal key validation and signatures.
func verifyRelaySignalPreKey(proof relaySignalPreKeyProof, roster storedRelayRoster, now time.Time) error {
	if proof.Version != 1 || proof.Classification != "ordinary" || proof.RegistrationID > 0x3fff ||
		!validHexID(proof.RelayID, 64) || !validHexID(proof.GenerationID, 64) ||
		!validHexID(proof.ProfileID, 64) || !validHexID(proof.DeviceID, 64) || !validHexID(proof.RosterHead, 64) ||
		roster.quarantined || proof.ProfileID != roster.profileID || proof.RosterHead != roster.head ||
		now.UnixMilli() <= 0 || proof.ExpiresAtMS <= now.UnixMilli() || proof.ExpiresAtMS > relayHostSafeInteger ||
		proof.ExpiresAtMS > roster.proof.Record.ExpiresMS {
		return errRelaySessionDenied
	}
	for _, field := range []struct {
		value  string
		size   int
		prefix byte
	}{
		{proof.SignalPublicKey, 33, 0x05}, {proof.SignedPreKeyPublic, 33, 0x05}, {proof.ECPreKeyPublic, 33, 0x05},
		{proof.PQPreKeyPublic, 1569, 0x08}, {proof.SignedPreKeySignature, 64, 0}, {proof.PQPreKeySignature, 64, 0},
	} {
		raw, err := decodeFixed(field.value, field.size)
		if err != nil || (field.prefix != 0 && raw[0] != field.prefix) {
			return errRelaySessionDenied
		}
	}
	frame, err := relaySignalPreKeyFrame(proof)
	if err != nil {
		return err
	}
	for _, device := range roster.proof.Record.Devices {
		if device.DeviceID == proof.DeviceID {
			key, err := decodeFixed(device.DeviceKey, 32)
			if err != nil || publicKeyID(key) != proof.DeviceID {
				return errRelaySessionDenied
			}
			_, err = signedRelayRosterDigest(key, frame, proof.Signature)
			return err
		}
	}
	return errRelaySessionDenied
}
