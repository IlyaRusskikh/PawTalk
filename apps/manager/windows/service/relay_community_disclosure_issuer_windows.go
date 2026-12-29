//go:build windows

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsCommunityDisclosureIssuer = errors.New("Windows Community disclosure Host issuer unavailable")

const windowsCommunityDisclosureIssuerRoot = "pawtalk-community-disclosure-issuer"
const windowsCommunityDisclosureIssuerSeed = "issuer.seed"

type windowsCommunityDisclosureAttestation struct {
	Schema        int                             `json:"schema"`
	Scope         windowsCommunityDisclosureScope `json:"scope"`
	Head          windowsCommunityDisclosureHead  `json:"head"`
	RequestDigest string                          `json:"requestDigest"`
	ProofNonce    string                          `json:"proofNonce"`
	ExpiresAtMS   int64                           `json:"expiresAtMs"`
	IssuerKeyID   string                          `json:"issuerKeyId"`
	Signature     string                          `json:"signature"`
}

func windowsCommunityDisclosureAttestationFrame(artifact windowsCommunityDisclosureAttestation) ([]byte, error) {
	if artifact.Schema != 1 || !strings.HasPrefix(artifact.Scope.Project, "pawtalk-") ||
		!windowsRelayLaunchHex(strings.TrimPrefix(artifact.Scope.Project, "pawtalk-"), 12) ||
		!windowsRelayLaunchHex(artifact.Scope.ServerID, 32) ||
		!windowsRelayLaunchHex(artifact.Scope.CutoverDigest, 64) ||
		!windowsRelayLaunchHex(artifact.Scope.RelayID, 64) ||
		!windowsRelayLaunchHex(artifact.Scope.GenerationID, 64) ||
		artifact.Head.Sequence < 1 || artifact.Head.Sequence > 9007199254740991 ||
		!windowsRelayLaunchHex(artifact.Head.OperationID, 64) ||
		!windowsRelayLaunchHex(artifact.Head.AuthorityDigest, 64) ||
		!windowsRelayLaunchHex(artifact.RequestDigest, 64) ||
		!windowsRelayLaunchHex(artifact.ProofNonce, 64) || !windowsRelayLaunchHex(artifact.IssuerKeyID, 64) ||
		artifact.ExpiresAtMS < 1 || artifact.ExpiresAtMS > 9007199254740991 {
		return nil, errWindowsCommunityDisclosureIssuer
	}
	fields := []string{"pawtalk-community-disclosure-client-attestation-v1",
		artifact.Scope.Project, artifact.Scope.ServerID, artifact.Scope.CutoverDigest,
		artifact.Scope.RelayID, artifact.Scope.GenerationID,
		strconv.FormatInt(artifact.Head.Sequence, 10), artifact.Head.OperationID, artifact.Head.AuthorityDigest,
		artifact.RequestDigest, artifact.ProofNonce, strconv.FormatInt(artifact.ExpiresAtMS, 10), artifact.IssuerKeyID}
	frame := make([]byte, 0, 1024)
	for _, field := range fields {
		if len(field) > 4096 {
			return nil, errWindowsCommunityDisclosureIssuer
		}
		frame = binary.BigEndian.AppendUint32(frame, uint32(len(field)))
		frame = append(frame, field...)
	}
	return frame, nil
}

func windowsCommunityDisclosureSign(request windowsCommunityDisclosureHostRequest, seed []byte,
	now time.Time) (windowsCommunityDisclosureAttestation, error) {
	var denied windowsCommunityDisclosureAttestation
	if request.Action != "observe" || request.Head == nil || !request.valid(windowsRelayWorkerBinding{
		Project: request.Scope.Project, RelayID: request.Scope.RelayID,
		Generation: request.Scope.GenerationID, RuntimeID: request.RuntimeID}, now.UnixMilli()) ||
		len(seed) != ed25519.SeedSize {
		return denied, errWindowsCommunityDisclosureIssuer
	}
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	public := private.Public().(ed25519.PublicKey)
	keyID := sha256.Sum256(public)
	artifact := windowsCommunityDisclosureAttestation{Schema: 1, Scope: request.Scope, Head: *request.Head,
		RequestDigest: request.RequestDigest, ProofNonce: request.ProofNonce,
		ExpiresAtMS: request.ExpiresAtMS, IssuerKeyID: hex.EncodeToString(keyID[:])}
	frame, err := windowsCommunityDisclosureAttestationFrame(artifact)
	if err != nil {
		return denied, err
	}
	artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
	if now.UnixMilli() >= request.ExpiresAtMS {
		return denied, errWindowsCommunityDisclosureIssuer
	}
	return artifact, nil
}

func windowsCommunityDisclosureReadIssuer(control string, owner *windows.SID) ([]byte, error) {
	root, ok := windowsRelayCapacityProtectedRoot(control, windowsCommunityDisclosureIssuerRoot)
	if !ok || owner == nil || !owner.IsValid() {
		return nil, errWindowsCommunityDisclosureIssuer
	}
	handle, err := windowsRelayCapacityOpenProtected(root, owner, true, false)
	if err != nil {
		return nil, errWindowsCommunityDisclosureIssuer
	}
	defer windows.CloseHandle(handle)
	seed, err := windowsRelayCapacityReadProtected(filepath.Join(root, windowsCommunityDisclosureIssuerSeed), owner, ed25519.SeedSize)
	if err != nil || len(seed) != ed25519.SeedSize {
		clear(seed)
		return nil, errWindowsCommunityDisclosureIssuer
	}
	return seed, nil
}

// Explicit provisioning precedes the one-use arm. A partial issuer root is
// retained as recovery evidence and cannot be silently replaced. Once the
// authority journal exists, no new key can be generated for that generation.
func windowsCommunityDisclosureProvisionIssuer(lease *windowsRelayHostOperationLease,
	owner *windows.SID) error {
	if lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() {
		return errWindowsCommunityDisclosureIssuer
	}
	root, valid := windowsRelayCapacityProtectedRoot(lease.control, windowsCommunityDisclosureIssuerRoot)
	journalRoot, journalValid := windowsRelayCapacityProtectedRoot(lease.control, windowsCommunityDisclosureJournalRoot)
	if !valid || !journalValid {
		return errWindowsCommunityDisclosureIssuer
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		return errWindowsCommunityDisclosureIssuer
	}
	if _, err := os.Lstat(journalRoot); !errors.Is(err, os.ErrNotExist) {
		return errWindowsCommunityDisclosureIssuer
	}
	var seed [ed25519.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return errWindowsCommunityDisclosureIssuer
	}
	defer clear(seed[:])
	if windowsRelayCapacityCreateRoot(root, owner) != nil ||
		windowsRelayCapacityFlushControl(lease) != nil ||
		windowsRelayCapacityCreateProtected(filepath.Join(root, windowsCommunityDisclosureIssuerSeed), owner, seed[:]) != nil ||
		windowsRelayCapacityFlushRoot(root, owner) != nil {
		return errWindowsCommunityDisclosureIssuer
	}
	return nil
}

func (request windowsCommunityDisclosureHostRequest) observeResponse(secret [32]byte,
	artifact windowsCommunityDisclosureAttestation) ([]byte, error) {
	if request.Action != "observe" || request.Head == nil || secret == [32]byte{} ||
		artifact.Scope != request.Scope || artifact.Head != *request.Head ||
		artifact.RequestDigest != request.RequestDigest || artifact.ProofNonce != request.ProofNonce ||
		artifact.ExpiresAtMS != request.ExpiresAtMS {
		return nil, errWindowsCommunityDisclosureIssuer
	}
	frame, err := windowsCommunityDisclosureAttestationFrame(artifact)
	if err != nil {
		return nil, err
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(artifact.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, errWindowsCommunityDisclosureIssuer
	}
	hash := sha256.New()
	_, _ = hash.Write(frame)
	_, _ = hash.Write(signature)
	fields := []string{request.Action, request.Scope.Project, request.Scope.ServerID,
		request.Scope.CutoverDigest, request.Scope.RelayID, request.Scope.GenerationID,
		request.RuntimeID, request.Nonce, strconv.FormatInt(request.Head.Sequence, 10),
		request.Head.OperationID, request.Head.AuthorityDigest, request.RequestDigest,
		request.ProofNonce, strconv.FormatInt(request.IssuedAtMS, 10),
		strconv.FormatInt(request.ExpiresAtMS, 10), hex.EncodeToString(hash.Sum(nil))}
	mac, err := windowsRelayHostFrameMAC(secret,
		"pawtalk-community-disclosure-host-observe-response-v2", fields)
	if err != nil {
		return nil, errWindowsCommunityDisclosureIssuer
	}
	return json.Marshal(struct {
		Schema      int                                   `json:"schema"`
		Action      string                                `json:"action"`
		Nonce       string                                `json:"nonce"`
		Attestation windowsCommunityDisclosureAttestation `json:"attestation"`
		MAC         string                                `json:"mac"`
	}{3, "observe", request.Nonce, artifact, hex.EncodeToString(mac)})
}
