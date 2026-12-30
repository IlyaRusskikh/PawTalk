package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"

	"pawtalk/server/internal/relaypolicy"
)

type relayFriendRequestCommitment struct {
	Version           int    `json:"version"`
	RelayID           string `json:"relayId"`
	GenerationID      string `json:"generationId"`
	RequestID         string `json:"requestId"`
	RequestDigest     string `json:"requestDigest"`
	RequesterID       string `json:"requesterId"`
	RequesterRoot     string `json:"requesterRoot"`
	RecipientID       string `json:"recipientId"`
	RecipientDeviceID string `json:"recipientDeviceId"`
	ExpiresAtMS       int64  `json:"expiresAtMs"`
	Signature         string `json:"signature"`
}

func verifyRelayFriendRequestCommitment(raw json.RawMessage, scope relaypolicy.FriendCodeScope,
	requesterID, recipientID, recipientDeviceID, requestID string, expiresAtMS int64,
) (relayFriendRequestCommitment, string, error) {
	denied := relayFriendRequestCommitment{}
	if len(raw) == 0 || len(raw) > 2048 {
		return denied, "", errRelaySessionDenied
	}
	if _, err := decodeRelayDenyPolicyObject(raw, "version", "relayId", "generationId", "requestId",
		"requestDigest", "requesterId", "requesterRoot", "recipientId", "recipientDeviceId",
		"expiresAtMs", "signature"); err != nil {
		return denied, "", errRelaySessionDenied
	}
	var proof relayFriendRequestCommitment
	if json.Unmarshal(raw, &proof) != nil || proof.Version != 1 ||
		proof.RelayID != scope.RelayID || proof.GenerationID != scope.GenerationID ||
		proof.RequestID != requestID || proof.RequesterID != requesterID ||
		proof.RecipientID != recipientID || proof.RecipientDeviceID != recipientDeviceID ||
		proof.ExpiresAtMS != expiresAtMS || expiresAtMS <= 0 || expiresAtMS > relayHostSafeInteger ||
		!validHexID(proof.RequestDigest, 64) {
		return denied, "", errRelaySessionDenied
	}
	root, err := base64.RawURLEncoding.Strict().DecodeString(proof.RequesterRoot)
	if err != nil || len(root) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(root) != proof.RequesterRoot {
		return denied, "", errRelaySessionDenied
	}
	profileFrame, err := signatureFrame("pawtalk-friends-profile-id-v1", proof.RequesterRoot)
	if err != nil || publicKeyID(profileFrame) != requesterID {
		return denied, "", errRelaySessionDenied
	}
	frame, err := signatureFrame("pawtalk-friends-preaccept-request-commitment-v1",
		proof.RelayID, proof.GenerationID, proof.RequestID, proof.RequestDigest,
		proof.RequesterID, proof.RequesterRoot, proof.RecipientID, proof.RecipientDeviceID,
		strconv.FormatInt(proof.ExpiresAtMS, 10))
	if err != nil {
		return denied, "", errRelaySessionDenied
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(proof.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize ||
		base64.RawURLEncoding.EncodeToString(signature) != proof.Signature ||
		!ed25519.Verify(root, frame, signature) {
		return denied, "", errRelaySessionDenied
	}
	digest := sha256.New()
	_, _ = digest.Write(frame)
	_, _ = digest.Write(signature)
	return proof, hex.EncodeToString(digest.Sum(nil)), nil
}
