//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"pawtalk/manager-host/relayfloor"
)

var errWindowsFriendDecisionHost = errors.New("Windows Host friend decision freshness is unavailable")

const windowsFriendDecisionRequestDomain = "pawtalk-relay-friend-decision-host-observe-request-v1"
const windowsFriendDecisionResponseDomain = "pawtalk-relay-friend-decision-host-observe-response-v1"
const windowsFriendDecisionAttestationDomain = "pawtalk-friend-decision-host-attestation-v1"

func windowsFriendDecisionObserveOperation(raw []byte) bool {
	return bytes.HasPrefix(raw, []byte(`{"operation":"friend-decision-observe",`)) ||
		bytes.HasPrefix(raw, []byte(`{"operation":"friend-decision-observe-v6",`)) ||
		bytes.HasPrefix(raw, []byte(`{"operation":"friend-decision-observe-v7",`)) ||
		bytes.HasPrefix(raw, []byte(`{"operation":"friend-decision-observe-v8",`))
}

func windowsFriendDecisionHostDomains(version int) (string, string, string, bool) {
	if version == 1 {
		return windowsFriendDecisionRequestDomain, windowsFriendDecisionResponseDomain, windowsFriendDecisionAttestationDomain, true
	}
	if version == 2 {
		return "pawtalk-relay-friend-decision-host-observe-request-v2", "pawtalk-relay-friend-decision-host-observe-response-v2", "pawtalk-friend-decision-host-attestation-v2", true
	}
	if version == 3 {
		return "pawtalk-relay-friend-decision-host-observe-request-v3", "pawtalk-relay-friend-decision-host-observe-response-v3", "pawtalk-friend-decision-host-attestation-v3", true
	}
	if version == 4 {
		return "pawtalk-relay-friend-decision-host-observe-request-v4", "pawtalk-relay-friend-decision-host-observe-response-v4", "pawtalk-friend-decision-host-attestation-v4", true
	}
	return "", "", "", false
}

type windowsFriendDecisionLineage struct {
	PredecessorHead windowsRelayAuthorityHead `json:"predecessorHead"`
	TransitionHead  windowsRelayAuthorityHead `json:"transitionHead"`
	ApprovalDigest  string                    `json:"approvalDigest"`
}

func (lineage windowsFriendDecisionLineage) valid(current windowsRelayAuthorityHead) bool {
	return lineage.PredecessorHead.valid() && lineage.TransitionHead.valid() &&
		windowsRelayLaunchHex(lineage.ApprovalDigest, 64) &&
		lineage.PredecessorHead.Revision < 1<<53-1 &&
		lineage.TransitionHead.Revision == lineage.PredecessorHead.Revision+1 &&
		lineage.TransitionHead.Operation != lineage.PredecessorHead.Operation &&
		current.Revision >= lineage.TransitionHead.Revision
}

func (lineage windowsFriendDecisionLineage) fields() []string {
	return []string{strconv.FormatUint(lineage.PredecessorHead.Revision, 10),
		lineage.PredecessorHead.Operation, lineage.PredecessorHead.Digest,
		strconv.FormatUint(lineage.TransitionHead.Revision, 10),
		lineage.TransitionHead.Operation, lineage.TransitionHead.Digest, lineage.ApprovalDigest}
}

func windowsFriendDecisionSameLineage(a, b *windowsFriendDecisionLineage) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

type windowsFriendDecisionHead struct {
	RequesterID         string `json:"requesterId"`
	RequestID           string `json:"requestId"`
	FriendRequestDigest string `json:"friendRequestDigest"`
	RecipientID         string `json:"recipientId"`
	CurrentDeviceID     string `json:"currentDeviceId"`
	Epoch               int    `json:"epoch"`
	HeadDigest          string `json:"headDigest"`
	Phase               string `json:"phase"`
	PendingDigest       string `json:"pendingDigest"`
	AckDigest           string `json:"ackDigest"`
	ClosedAtMS          int64  `json:"closedAtMs"`
}

func (head windowsFriendDecisionHead) valid() bool {
	if !windowsRelayLaunchHex(head.RequesterID, 64) || !windowsRelayLaunchHex(head.RequestID, 64) ||
		!windowsRelayLaunchHex(head.FriendRequestDigest, 64) || !windowsRelayLaunchHex(head.RecipientID, 64) ||
		!windowsRelayLaunchHex(head.CurrentDeviceID, 64) || !windowsRelayLaunchHex(head.HeadDigest, 64) ||
		head.RequesterID == head.RecipientID || head.Epoch < 0 || head.Epoch > 17 ||
		head.ClosedAtMS < 0 || head.ClosedAtMS > 1<<53-1 {
		return false
	}
	switch head.Phase {
	case "PENDING":
		return head.Epoch == 0 && head.PendingDigest == "" && head.AckDigest == "" && head.ClosedAtMS == 0
	case "ACTIVE":
		return head.Epoch > 0 && head.PendingDigest == "" && head.AckDigest == "" && head.ClosedAtMS == 0
	case "TRANSFERRING":
		return head.Epoch > 0 && windowsRelayLaunchHex(head.PendingDigest, 64) &&
			(head.AckDigest == "" || windowsRelayLaunchHex(head.AckDigest, 64)) && head.ClosedAtMS == 0
	case "CLOSED":
		return head.Epoch > 0 && head.PendingDigest == "" && head.AckDigest == "" && head.ClosedAtMS > 0
	default:
		return false
	}
}

type windowsFriendDecisionObserveRequest struct {
	Version             int                             `json:"version"`
	Binding             windowsRelayWorkerBinding       `json:"binding"`
	Scope               windowsCommunityDisclosureScope `json:"scope"`
	Head                windowsRelayAuthorityHead       `json:"head"`
	Lineage             *windowsFriendDecisionLineage   `json:"lineage,omitempty"`
	RequesterID         string                          `json:"requesterId"`
	RequestID           string                          `json:"requestId"`
	FriendRequestDigest string                          `json:"friendRequestDigest"`
	ClientNonce         string                          `json:"clientNonce"`
	Nonce               string                          `json:"nonce"`
	IssuedAtMS          int64                           `json:"issuedAtMs"`
	ExpiresAtMS         int64                           `json:"expiresAtMs"`
	MAC                 string                          `json:"mac"`
}

func (request windowsFriendDecisionObserveRequest) fields() []string {
	fields := []string{request.Binding.Project, request.Binding.RelayID,
		request.Binding.Generation, request.Binding.RuntimeID,
		request.Scope.ServerID, request.Scope.CutoverDigest,
		strconv.FormatUint(request.Head.Revision, 10), request.Head.Operation, request.Head.Digest}
	if (request.Version == 3 || request.Version == 4) && request.Lineage != nil {
		fields = append(fields, request.Lineage.fields()...)
	}
	return append(fields,
		request.RequesterID, request.RequestID, request.FriendRequestDigest,
		request.ClientNonce, request.Nonce,
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10))
}

func (request windowsFriendDecisionObserveRequest) valid(binding windowsRelayWorkerBinding, now int64) bool {
	_, _, _, known := windowsFriendDecisionHostDomains(request.Version)
	return known && ((request.Version == 3 || request.Version == 4) &&
		(request.Lineage == nil || request.Lineage.valid(request.Head)) ||
		request.Version < 3 && request.Lineage == nil) && request.Binding == binding &&
		request.Scope.Project == binding.Project && request.Scope.RelayID == binding.RelayID &&
		request.Scope.GenerationID == binding.Generation &&
		windowsRelayLaunchHex(request.Scope.ServerID, 32) &&
		windowsRelayLaunchHex(request.Scope.CutoverDigest, 64) && request.Head.valid() &&
		windowsRelayLaunchHex(request.RequesterID, 64) && windowsRelayLaunchHex(request.RequestID, 64) &&
		windowsRelayLaunchHex(request.FriendRequestDigest, 64) &&
		windowsRelayLaunchHex(request.ClientNonce, 64) && windowsRelayLaunchHex(request.Nonce, 64) &&
		windowsRelayLaunchHex(request.MAC, 64) && request.IssuedAtMS > 0 &&
		request.IssuedAtMS <= now && now < request.ExpiresAtMS &&
		request.ExpiresAtMS <= 1<<53-1 && request.ExpiresAtMS-request.IssuedAtMS <= 5000
}

type windowsFriendDecisionObserveEnvelope struct {
	Operation string                              `json:"operation"`
	Request   windowsFriendDecisionObserveRequest `json:"request"`
}

func decodeWindowsFriendDecisionObserve(raw []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, now time.Time) (windowsFriendDecisionObserveRequest, error) {
	var denied windowsFriendDecisionObserveRequest
	if len(raw) == 0 || len(raw) > 4096 || secret == [32]byte{} || rejectDuplicateJSON(raw) != nil {
		return denied, errWindowsFriendDecisionHost
	}
	var envelope windowsFriendDecisionObserveEnvelope
	if json.Unmarshal(raw, &envelope) != nil ||
		(envelope.Request.Version == 1 && envelope.Operation != "friend-decision-observe") ||
		(envelope.Request.Version == 2 && envelope.Operation != "friend-decision-observe-v6") ||
		(envelope.Request.Version == 3 && envelope.Operation != "friend-decision-observe-v7") ||
		(envelope.Request.Version == 4 && envelope.Operation != "friend-decision-observe-v8") ||
		!envelope.Request.valid(binding, now.UnixMilli()) {
		return denied, errWindowsFriendDecisionHost
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, raw) {
		return denied, errWindowsFriendDecisionHost
	}
	actual, _ := hex.DecodeString(envelope.Request.MAC)
	requestDomain, _, _, _ := windowsFriendDecisionHostDomains(envelope.Request.Version)
	want, err := windowsRelayHostFrameMAC(secret, requestDomain, envelope.Request.fields())
	if err != nil || !hmac.Equal(actual, want) {
		return denied, errWindowsFriendDecisionHost
	}
	return envelope.Request, nil
}

type windowsFriendDecisionAttestation struct {
	Schema      int                             `json:"schema"`
	Scope       windowsCommunityDisclosureScope `json:"scope"`
	Head        windowsRelayAuthorityHead       `json:"head"`
	Lineage     *windowsFriendDecisionLineage   `json:"lineage,omitempty"`
	Decision    windowsFriendDecisionHead       `json:"decision"`
	ClientNonce string                          `json:"clientNonce"`
	ExpiresAtMS int64                           `json:"expiresAtMs"`
	IssuerKeyID string                          `json:"issuerKeyId"`
	Signature   string                          `json:"signature"`
}

func windowsFriendDecisionAttestationFrame(artifact windowsFriendDecisionAttestation) ([]byte, error) {
	_, _, domain, known := windowsFriendDecisionHostDomains(artifact.Schema)
	if !known || !artifact.Head.valid() || !artifact.Decision.valid() ||
		((artifact.Schema == 3 || artifact.Schema == 4) &&
			(artifact.Lineage == nil || !artifact.Lineage.valid(artifact.Head)) ||
			artifact.Schema < 3 && artifact.Lineage != nil) ||
		!windowsRelayFloorProject.MatchString(artifact.Scope.Project) ||
		!windowsRelayLaunchHex(artifact.Scope.ServerID, 32) ||
		!windowsRelayLaunchHex(artifact.Scope.CutoverDigest, 64) ||
		!windowsRelayLaunchHex(artifact.Scope.RelayID, 64) ||
		!windowsRelayLaunchHex(artifact.Scope.GenerationID, 64) ||
		!windowsRelayLaunchHex(artifact.ClientNonce, 64) ||
		!windowsRelayLaunchHex(artifact.IssuerKeyID, 64) ||
		artifact.ExpiresAtMS < 1 || artifact.ExpiresAtMS > 1<<53-1 {
		return nil, errWindowsFriendDecisionHost
	}
	d := artifact.Decision
	fields := []string{domain,
		artifact.Scope.Project, artifact.Scope.ServerID, artifact.Scope.CutoverDigest,
		artifact.Scope.RelayID, artifact.Scope.GenerationID,
		strconv.FormatUint(artifact.Head.Revision, 10), artifact.Head.Operation, artifact.Head.Digest}
	if artifact.Schema == 3 || artifact.Schema == 4 {
		fields = append(fields, artifact.Lineage.fields()...)
	}
	fields = append(fields,
		d.RequesterID, d.RequestID, d.FriendRequestDigest, d.RecipientID, d.CurrentDeviceID,
		strconv.Itoa(d.Epoch), d.HeadDigest, d.Phase, d.PendingDigest, d.AckDigest,
		strconv.FormatInt(d.ClosedAtMS, 10), artifact.ClientNonce,
		strconv.FormatInt(artifact.ExpiresAtMS, 10), artifact.IssuerKeyID)
	frame := make([]byte, 0, 2048)
	for _, field := range fields {
		if len(field) > 4096 {
			return nil, errWindowsFriendDecisionHost
		}
		frame = binary.BigEndian.AppendUint32(frame, uint32(len(field)))
		frame = append(frame, field...)
	}
	return frame, nil
}

func signWindowsFriendDecisionAttestation(request windowsFriendDecisionObserveRequest,
	decision windowsFriendDecisionHead, seed []byte, now time.Time) (windowsFriendDecisionAttestation, error) {
	var denied windowsFriendDecisionAttestation
	if len(seed) != ed25519.SeedSize || !decision.valid() ||
		decision.RequesterID != request.RequesterID || decision.RequestID != request.RequestID ||
		decision.FriendRequestDigest != request.FriendRequestDigest ||
		!request.valid(request.Binding, now.UnixMilli()) {
		return denied, errWindowsFriendDecisionHost
	}
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	public := private.Public().(ed25519.PublicKey)
	keyID := sha256.Sum256(public)
	artifact := windowsFriendDecisionAttestation{Schema: request.Version, Scope: request.Scope, Head: request.Head,
		Lineage:  request.Lineage,
		Decision: decision, ClientNonce: request.ClientNonce, ExpiresAtMS: request.ExpiresAtMS,
		IssuerKeyID: hex.EncodeToString(keyID[:])}
	frame, err := windowsFriendDecisionAttestationFrame(artifact)
	if err != nil {
		return denied, err
	}
	artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
	if now.UnixMilli() >= request.ExpiresAtMS {
		return denied, errWindowsFriendDecisionHost
	}
	return artifact, nil
}

func windowsFriendDecisionObserveResponse(request windowsFriendDecisionObserveRequest,
	artifact windowsFriendDecisionAttestation, secret [32]byte) ([]byte, error) {
	if secret == [32]byte{} || artifact.Scope != request.Scope || artifact.Head != request.Head ||
		!windowsFriendDecisionResponseLineageValid(request, artifact) ||
		artifact.ClientNonce != request.ClientNonce || artifact.ExpiresAtMS != request.ExpiresAtMS {
		return nil, errWindowsFriendDecisionHost
	}
	_, responseDomain, _, known := windowsFriendDecisionHostDomains(request.Version)
	if !known || artifact.Schema != request.Version {
		return nil, errWindowsFriendDecisionHost
	}
	proof, err := windowsRelayHostFrameMAC(secret, responseDomain,
		append(request.fields(), artifact.Signature))
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	return json.Marshal(struct {
		Version     int                              `json:"version"`
		Nonce       string                           `json:"nonce"`
		Attestation windowsFriendDecisionAttestation `json:"attestation"`
		MAC         string                           `json:"mac"`
	}{request.Version, request.Nonce, artifact, hex.EncodeToString(proof)})
}

func windowsFriendDecisionResponseLineageValid(request windowsFriendDecisionObserveRequest,
	artifact windowsFriendDecisionAttestation) bool {
	if (request.Version == 3 || request.Version == 4) && request.Lineage == nil {
		return artifact.Lineage != nil && artifact.Lineage.valid(request.Head)
	}
	return windowsFriendDecisionSameLineage(artifact.Lineage, request.Lineage)
}

func windowsFriendDecisionHostSnapshotsUnchanged(before, after windowsRelayFloorSnapshot,
	beforePolicy, afterPolicy []byte) bool {
	if before.state != windowsRelayFloorClean || after.state != windowsRelayFloorClean ||
		len(before.records) == 0 || len(after.records) == 0 ||
		!bytes.Equal(before.raw, after.raw) ||
		before.records[len(before.records)-1].Sequence != after.records[len(after.records)-1].Sequence ||
		before.records[len(before.records)-1].MAC != after.records[len(after.records)-1].MAC ||
		!bytes.Equal(beforePolicy, afterPolicy) {
		return false
	}
	return true
}

func (owner *windowsRelayResidentOwner) handleFriendDecisionObserveHost(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool) ([]byte, error) {
	if owner == nil || active == nil || active.session == nil || ctx == nil || ctx.Err() != nil ||
		live == nil || !live() {
		return nil, errWindowsFriendDecisionHost
	}
	session := active.session
	session.mu.Lock()
	issued, binding, secret := session.issued, session.binding, session.secret
	session.mu.Unlock()
	if !issued || secret == [32]byte{} {
		return nil, errWindowsFriendDecisionHost
	}
	request, err := decodeWindowsFriendDecisionObserve(raw, binding, secret, time.Now())
	if err != nil || !live() {
		return nil, errWindowsFriendDecisionHost
	}
	if request.Version == 3 && !windowsRelayV2BudgetFinalizeQualified ||
		request.Version == 4 && !windowsRelayF7LeaseMarkerStartupQualified {
		// Neither issuer may outpace its exact stopped migration and native gates.
		return nil, errWindowsFriendDecisionHost
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	defer lease.close()
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(owner.root)
	floor, decodeErr := relayfloor.Decode(snapshot.raw)
	if err != nil || decodeErr != nil || snapshot.state != windowsRelayFloorClean ||
		floor.MinimumProtocol != request.Version+4 || floor.Project != binding.Project ||
		floor.Authority.RelayID != binding.RelayID || floor.Authority.Generation != binding.Generation ||
		floor.Authority.Pending != nil || floor.Authority.Quarantined != nil ||
		floor.Authority.Reset != nil || floor.Authority.GenesisAvailable != nil ||
		floor.Authority.Committed != windowsRelayMigrationFloorHead(request.Head) {
		return nil, errWindowsFriendDecisionHost
	}
	var hostLineage *windowsFriendDecisionLineage
	if request.Version == 3 || request.Version == 4 {
		key, err := readWindowsRelayFloorHostKey(dir, owner.root)
		if err != nil {
			return nil, errWindowsFriendDecisionHost
		}
		defer clear(key[:])
		marker, markerErr := readWindowsRelayV2BudgetMarkerHeld(lease, key)
		checkpoint, checkpointErr := readWindowsRelayV2BrokerCheckpointHeld(lease, key)
		if markerErr != nil || checkpointErr != nil || marker == nil || checkpoint == nil ||
			!windowsRelayV2BudgetEvidenceInLineage(snapshot, *marker) ||
			!windowsRelayV2BrokerCheckpointMatchesMarker(*checkpoint, *marker) ||
			!active.consumeWindowsRelayV2BrokerStatus(binding, request.Head, checkpoint.PhysicalDigest) ||
			active.host == nil || !active.host.matchesPinnedProcess() {
			return nil, errWindowsFriendDecisionHost
		}
		if request.Version == 4 {
			f7Marker, markerErr := readWindowsRelayProtocolMigrationMarkerHeld(lease,
				windowsRelayF7LeaseMarkerMigration, key)
			if markerErr != nil || f7Marker == nil || f7Marker.F7Budget == nil ||
				!windowsRelayMigrationEvidenceInLineage(snapshot, *f7Marker) ||
				verifyWindowsRelayProtocolMigrationEvidenceHeld(lease, dir, owner.root,
					snapshot, floor) != nil {
				return nil, errWindowsFriendDecisionHost
			}
		}
		derived := windowsFriendDecisionLineage{PredecessorHead: marker.Predecessor,
			TransitionHead: marker.Successor, ApprovalDigest: marker.ApprovalDigest}
		if !derived.valid(request.Head) ||
			request.Lineage != nil && !windowsFriendDecisionSameLineage(request.Lineage, &derived) {
			return nil, errWindowsFriendDecisionHost
		}
		hostLineage = &derived
	}
	policy, err := readWindowsRelayDenyPolicyDocument(lease, binding.Project,
		binding.RelayID, binding.Generation)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	defer clear(policy.key[:])
	if policy.state["pending"] != nil || !windowsRelayMigrationPolicyMatches(policy.state["head"], request.Head) {
		return nil, errWindowsFriendDecisionHost
	}
	policyRaw, err := policy.encode()
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	identity, err := localWindowsRelaySystem()
	if err != nil || !live() {
		return nil, errWindowsFriendDecisionHost
	}
	decision, err := active.verifyFriendDecisionSnapshot(ctx, request)
	if err != nil || !live() || ctx.Err() != nil || time.Now().UnixMilli() >= request.ExpiresAtMS {
		return nil, errWindowsFriendDecisionHost
	}
	freshFloor, err := dir.readHostVerifiedSnapshot(owner.root)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	freshPolicy, err := readWindowsRelayDenyPolicyDocument(lease, binding.Project,
		binding.RelayID, binding.Generation)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	defer clear(freshPolicy.key[:])
	freshPolicyRaw, err := freshPolicy.encode()
	if err != nil || !windowsFriendDecisionHostSnapshotsUnchanged(snapshot, freshFloor,
		policyRaw, freshPolicyRaw) || !live() || ctx.Err() != nil {
		return nil, errWindowsFriendDecisionHost
	}
	seed, err := windowsCommunityDisclosureReadIssuer(lease.control, identity)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	defer clear(seed)
	// The v3/v4 proof names the Host-retained marker, never an unverified Server
	// claim. The request MAC remains bound to its original canonical fields.
	signedRequest := request
	if request.Version == 3 || request.Version == 4 {
		signedRequest.Lineage = hostLineage
	}
	artifact, err := signWindowsFriendDecisionAttestation(signedRequest, decision, seed, time.Now())
	if err != nil || !live() || ctx.Err() != nil || time.Now().UnixMilli() >= request.ExpiresAtMS {
		return nil, errWindowsFriendDecisionHost
	}
	return windowsFriendDecisionObserveResponse(request, artifact, secret)
}
