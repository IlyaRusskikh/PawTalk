package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"strconv"
	"time"
)

// The Host supplies this client-facing artifact only after an exact CLEAN
// observation. Its signature format and pinned verification key are deliberately
// supplied by the Host/Client qualification contract, not chosen by the Server.
// Stock HTTP wiring has no Host issuer or verifier and remains closed.
type relayCommunityClientAttestation struct {
	Schema        int                          `json:"schema"`
	Scope         relayCommunityAuthorityScope `json:"scope"`
	Head          relayCommunityAuthorityHead  `json:"head"`
	RequestDigest string                       `json:"requestDigest"`
	ProofNonce    string                       `json:"proofNonce"`
	ExpiresAtMS   int64                        `json:"expiresAtMs"`
	IssuerKeyID   string                       `json:"issuerKeyId"`
	Signature     string                       `json:"signature"`
}

// This only checks structural binding. The injected Host verifier must check
// the cryptographic signature against the independently pinned issuer.
func (artifact relayCommunityClientAttestation) binds(scope relayCommunityAuthorityScope,
	head relayCommunityAuthorityHead, proof relayCommonCommunityProof, now time.Time,
) bool {
	return artifact.Schema == 1 && artifact.Scope == scope && artifact.Head == head &&
		artifact.RequestDigest == proof.RequestDigest && artifact.ProofNonce == proof.Nonce &&
		validHexID(artifact.RequestDigest, 64) && validHexID(artifact.ProofNonce, 64) &&
		validHexID(artifact.IssuerKeyID, 64) && len(artifact.Signature) == 86 &&
		artifact.ExpiresAtMS > now.UnixMilli() && artifact.ExpiresAtMS <= proof.ExpiresAtMS &&
		artifact.ExpiresAtMS <= now.Add(5*time.Second).UnixMilli()
}

func (artifact relayCommunityClientAttestation) bindsStored(scope relayCommunityAuthorityScope,
	proof relayCommonCommunityStoredProof, now time.Time) bool {
	return artifact.Schema == 1 && artifact.Scope == scope && artifact.Head == proof.AuthorityHead &&
		artifact.RequestDigest == proof.RequestDigest && artifact.ProofNonce == proof.Nonce &&
		validHexID(artifact.RequestDigest, 64) && validHexID(artifact.ProofNonce, 64) &&
		validHexID(artifact.IssuerKeyID, 64) && len(artifact.Signature) == 86 &&
		artifact.ExpiresAtMS > now.UnixMilli() && artifact.ExpiresAtMS <= proof.ExpiresAtMS &&
		artifact.ExpiresAtMS <= now.Add(5*time.Second).UnixMilli()
}

func (artifact relayCommunityClientAttestation) frame() ([]byte, error) {
	if artifact.Schema != 1 || !artifact.Scope.valid() || !artifact.Head.valid() ||
		!validHexID(artifact.RequestDigest, 64) || !validHexID(artifact.ProofNonce, 64) ||
		!validHexID(artifact.IssuerKeyID, 64) || artifact.ExpiresAtMS <= 0 {
		return nil, errRelayCommonCommunityDenied
	}
	return signatureFrame("pawtalk-community-disclosure-client-attestation-v1",
		artifact.Scope.Project, artifact.Scope.ServerID, artifact.Scope.CutoverDigest,
		artifact.Scope.RelayID, artifact.Scope.GenerationID,
		strconv.FormatInt(artifact.Head.Sequence, 10), artifact.Head.OperationID, artifact.Head.AuthorityDigest,
		artifact.RequestDigest, artifact.ProofNonce, strconv.FormatInt(artifact.ExpiresAtMS, 10), artifact.IssuerKeyID)
}

func (artifact relayCommunityClientAttestation) verifySignature(public ed25519.PublicKey) bool {
	if len(public) != ed25519.PublicKeySize || artifact.IssuerKeyID != publicKeyID(public) {
		return false
	}
	frame, err := artifact.frame()
	if err != nil {
		return false
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(artifact.Signature)
	return err == nil && len(signature) == ed25519.SignatureSize && ed25519.Verify(public, frame, signature)
}
