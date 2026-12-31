package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var errWindowsRelayCommunityAuthority = errors.New("ordinary Community Relay authority session is unavailable")

// The session key belongs to this exact pinned SCM child and worker lifetime.
// It is the existing authority transport secret, never the Host witness key.
type windowsRelayCommunityAuthoritySession struct {
	mu                      sync.Mutex
	runtimeID               string
	binding                 windowsRelayWorkerBinding
	genesis                 string
	native                  bool
	disclosure              *windowsCommunityDisclosureBootPlan
	disclosureIssuerKey     string
	friendDecisionIssuerKey string
	disclosureMigrationID   string
	secret                  [32]byte
	issued                  bool
	capacityNonce           string
	capacityObservedNonce   string
	capacityIssued          time.Time
	capacityObserved        []byte // RAM only; never authorizes OPEN or reset.
	capacitySequence        uint64
	capacitySeenAt          time.Time
	capacityChanged         chan struct{}
	capacitySnapshot        atomic.Pointer[windowsRelayCapacitySignedSnapshot]
	capacityWitness         atomic.Pointer[windowsRelayCapacityWitness]
	populatedSnapshot       atomic.Pointer[windowsRelayCapacityPopulatedSnapshot]
	policySnapshot          atomic.Pointer[windowsRelayCapacityPolicySnapshot]
	planRouteStage          atomic.Uint32
	resourceRouteStage      atomic.Uint32
	denyTransitionStage     atomic.Uint32
	denyCapabilityStage     atomic.Uint32
	schemaNonce             string
	schemaDigest            string
	schemaIssued            time.Time
	schemaInFlight          bool
	exchange                func(context.Context, []byte, func() bool) ([]byte, error)
}

const windowsRelayCapacityObservationDomain = "pawtalk/windows/ordinary-capacity-observation/v1\x00"

func windowsRelayCapacityObservationMAC(secret [32]byte, nonce string, observation []byte) string {
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(windowsRelayCapacityObservationDomain))
	_, _ = mac.Write([]byte(nonce))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(observation)
	return hex.EncodeToString(mac.Sum(nil))
}

type windowsRelayCapacityObservationFrame struct {
	Operation   string          `json:"operation"`
	Nonce       string          `json:"nonce"`
	Observation json.RawMessage `json:"observation"`
	MAC         string          `json:"mac"`
}

type windowsRelayCapacitySignedSnapshot struct {
	sequence uint64
	seenAt   time.Time
	f        windowsRelaySchemaObservation
}

// A completed observation publishes its F and policy proof together. A new
// challenge or policy refresh may temporarily clear the live working slots;
// this bounded witness remains usable only with a fresh Host floor recheck.
type windowsRelayCapacityWitness struct {
	snapshot *windowsRelayCapacitySignedSnapshot
	policy   *windowsRelayCapacityPolicySnapshot
}

func validWindowsRelayCapacityObservation(raw []byte, binding windowsRelayWorkerBinding) bool {
	if len(raw) == 0 || len(raw) > windowsRelayFrameLimit || rejectDuplicateJSON(raw) != nil {
		return false
	}
	fields, err := windowsRelayPlanJSONObject(raw)
	version := string(fields["wireVersion"])
	if err != nil || version != `"2"` && version != `"3"` ||
		version == `"2"` && len(fields) != 5 || version == `"3"` &&
		(len(fields) != 6 || !validWindowsRelayCapacityBrokerBudgets(fields["brokerBudgets"])) {
		return false
	}
	for _, key := range []string{"wireVersion", "f", "schema", "s", "c"} {
		if len(fields[key]) == 0 {
			return false
		}
	}
	var f struct {
		Revision  string `json:"revision"`
		Operation string `json:"operation"`
		Digest    string `json:"digest"`
	}
	fFields, err := windowsRelayPlanJSONObject(fields["f"])
	if err != nil || len(fFields) != 3 || json.Unmarshal(fields["f"], &f) != nil ||
		!windowsRelayLaunchHex(f.Operation, 64) || !windowsRelayLaunchHex(f.Digest, 64) || !validWindowsRelayCapacityDecimal(f.Revision) {
		return false
	}
	sMissing, cMissing := bytes.Equal(fields["s"], []byte("null")), bytes.Equal(fields["c"], []byte("null"))
	if sMissing != cMissing {
		return false
	}
	if !sMissing {
		if string(fields["schema"]) != `"POPULATED"` {
			return false
		}
		sFields, sErr := windowsRelayPlanJSONObject(fields["s"])
		cFields, cErr := windowsRelayPlanJSONObject(fields["c"])
		if sErr != nil || cErr != nil || len(sFields) != 8 || len(cFields) != 3 {
			return false
		}
		var s struct {
			RelayID         string `json:"relayID"`
			RelayGeneration string `json:"relayGeneration"`
		}
		if json.Unmarshal(fields["s"], &s) != nil || s.RelayID != binding.RelayID || s.RelayGeneration != binding.Generation {
			return false
		}
		for _, key := range []string{"schemaVersion", "hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "capacityRevision", "policyDigest", "capacityHeadDigest"} {
			if len(sFields[key]) == 0 {
				return false
			}
		}
		for _, key := range []string{"commandRevision", "commandDigest", "command"} {
			if len(cFields[key]) == 0 {
				return false
			}
		}
		var projection map[string]string
		var highWater struct {
			CommandRevision string          `json:"commandRevision"`
			CommandDigest   string          `json:"commandDigest"`
			Command         json.RawMessage `json:"command"`
		}
		if json.Unmarshal(fields["s"], &projection) != nil || json.Unmarshal(fields["c"], &highWater) != nil ||
			projection["schemaVersion"] != "1" || !windowsRelayLaunchHex(highWater.CommandDigest, 64) ||
			!windowsRelayLaunchHex(projection["hostAuthorityID"], 64) || !windowsRelayLaunchHex(projection["authorityEpoch"], 64) ||
			!windowsRelayLaunchHex(projection["policyDigest"], 64) || !windowsRelayLaunchHex(projection["capacityHeadDigest"], 64) ||
			projection["relayID"] != binding.RelayID || projection["relayGeneration"] != binding.Generation ||
			!validWindowsRelayCapacityDecimal(projection["capacityRevision"]) || !validWindowsRelayCapacityDecimal(highWater.CommandRevision) {
			return false
		}
		commandFields, err := windowsRelayPlanJSONObject(highWater.Command)
		if err != nil || len(commandFields) != len(windowsRelayCapacityCommandFields) {
			return false
		}
		var command map[string]string
		var exact map[string]any
		if json.Unmarshal(highWater.Command, &command) != nil || json.Unmarshal(highWater.Command, &exact) != nil ||
			command["commandRevision"] != highWater.CommandRevision {
			return false
		}
		canonicalCommand, err := windowsRelayCapacityCommandBytes(exact)
		if err != nil || !bytes.Equal(canonicalCommand, highWater.Command) {
			return false
		}
		for _, key := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "capacityRevision", "policyDigest"} {
			if command[key] != projection[key] {
				return false
			}
		}
		for _, key := range []string{"operationID", "hostAuthorityHead", "runtimeInstanceID", "sessionNonce"} {
			if !windowsRelayLaunchHex(command[key], 64) {
				return false
			}
		}
		// C can legitimately name a historical F while the current F has
		// advanced for the next policy. Parsing retains that signed Server
		// fact only; authorization must separately prove the old head is an
		// ancestor and match the current Host F before using this snapshot.
		if !validWindowsRelayCapacityDecimal(command["capacityRevision"]) {
			return false
		}
		digest, err := windowsRelayCapacityCommandDigest(exact)
		if err != nil || highWater.CommandDigest != digest {
			return false
		}
	}
	if sMissing && string(fields["schema"]) != `"ABSENT"` && string(fields["schema"]) != `"EMPTY"` {
		return false
	}
	return true
}

func validWindowsRelayCapacityDecimal(value string) bool {
	if value == "" || value[0] == '0' || len(value) > 16 {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	return err == nil && parsed > 0 && parsed <= 1<<53-1
}

func newWindowsRelayCommunityAuthoritySession(runtimeID string, binding windowsRelayWorkerBinding, genesis string,
	exchange func(context.Context, []byte, func() bool) ([]byte, error)) (*windowsRelayCommunityAuthoritySession, error) {
	if !windowsRelayLaunchHex(runtimeID, 64) || !strings.HasPrefix(binding.Project, "pawtalk-") ||
		!windowsRelayLaunchHex(strings.TrimPrefix(binding.Project, "pawtalk-"), 12) ||
		!windowsRelayLaunchHex(binding.RuntimeID, 32) ||
		!windowsRelayLaunchHex(binding.RelayID, 64) || !windowsRelayLaunchHex(binding.Generation, 64) ||
		(genesis != "" && !windowsRelayLaunchHex(genesis, 64)) || exchange == nil {
		return nil, errWindowsRelayCommunityAuthority
	}
	session := &windowsRelayCommunityAuthoritySession{runtimeID: runtimeID, binding: binding, genesis: genesis,
		capacityChanged: make(chan struct{}), exchange: exchange}
	if _, err := rand.Read(session.secret[:]); err != nil || session.secret == [32]byte{} {
		return nil, errWindowsRelayCommunityAuthority
	}
	return session, nil
}

func (session *windowsRelayCommunityAuthoritySession) clear() {
	if session != nil {
		session.mu.Lock()
		defer session.mu.Unlock()
		clear(session.secret[:])
		session.disclosureIssuerKey = ""
		session.friendDecisionIssuerKey = ""
		session.disclosureMigrationID = ""
		clear(session.capacityObserved)
		session.capacityObserved = nil
		session.capacitySnapshot.Store(nil)
		session.capacityWitness.Store(nil)
		session.populatedSnapshot.Store(nil)
		session.policySnapshot.Store(nil)
		if session.capacityChanged != nil {
			close(session.capacityChanged)
			session.capacityChanged = nil
		}
		session.capacityNonce = ""
		session.capacityObservedNonce = ""
		session.schemaNonce = ""
		session.schemaDigest = ""
		session.schemaInFlight = false
	}
}

func (session *windowsRelayCommunityAuthoritySession) handle(ctx context.Context, request []byte, live func() bool) ([]byte, error) {
	if session == nil || ctx == nil || ctx.Err() != nil || !live() {
		return nil, errWindowsRelayCommunityAuthority
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.secret == [32]byte{} {
		return nil, errWindowsRelayCommunityAuthority
	}
	bootstrap, _ := json.Marshal(struct {
		Operation         string `json:"operation"`
		RuntimeInstanceID string `json:"runtimeInstanceID"`
	}{"bootstrap", session.runtimeID})
	if bytes.Equal(request, bootstrap) {
		if session.issued {
			return nil, errWindowsRelayCommunityAuthority
		}
		version := "1"
		if session.native {
			version = "2"
		}
		reply, err := json.Marshal(struct {
			SchemaVersion                           string                              `json:"schemaVersion"`
			RuntimeInstanceID                       string                              `json:"runtimeInstanceID"`
			Binding                                 windowsRelayWorkerBinding           `json:"binding"`
			Genesis                                 string                              `json:"genesis"`
			Native                                  bool                                `json:"native,omitempty"`
			Secret                                  string                              `json:"secret"`
			CommunityDisclosure                     *windowsCommunityDisclosureBootPlan `json:"communityDisclosure,omitempty"`
			CommunityDisclosureIssuerPublicKey      string                              `json:"communityDisclosureIssuerPublicKey,omitempty"`
			FriendDecisionIssuerPublicKey           string                              `json:"friendDecisionIssuerPublicKey,omitempty"`
			CommunityDisclosureMigrationOperationID string                              `json:"communityDisclosureMigrationOperationId,omitempty"`
		}{version, session.runtimeID, session.binding, session.genesis, session.native,
			hex.EncodeToString(session.secret[:]), session.disclosure,
			session.disclosureIssuerKey, session.friendDecisionIssuerKey, session.disclosureMigrationID})
		if err != nil || !live() {
			return nil, errWindowsRelayCommunityAuthority
		}
		session.issued = true
		return reply, nil
	}
	// Other requests use the established signed Host contract. A bootstrap
	// shape with a foreign nonce is never forwarded to the authority worker.
	if bytes.Contains(request, []byte(`"operation":"bootstrap"`)) {
		return nil, errWindowsRelayCommunityAuthority
	}
	if !session.issued {
		return nil, errWindowsRelayCommunityAuthority
	}
	if bytes.Equal(request, []byte(`{"operation":"capacity-challenge"}`)) {
		// A schema claim may be performing a durable Host write after releasing
		// session.mu. A new observation must not replace its session binding.
		if session.schemaInFlight {
			return []byte(`{"operation":"capacity-busy"}`), nil
		}
		var nonce [32]byte
		if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
			return nil, errWindowsRelayCommunityAuthority
		}
		session.capacityNonce = hex.EncodeToString(nonce[:])
		session.capacityObservedNonce = ""
		session.capacityIssued = time.Now()
		clear(session.capacityObserved)
		session.capacityObserved = nil
		session.capacitySnapshot.Store(nil)
		session.populatedSnapshot.Store(nil)
		session.schemaNonce = ""
		session.schemaDigest = ""
		session.schemaInFlight = false
		if !live() || ctx.Err() != nil {
			session.capacityNonce = ""
			return nil, errWindowsRelayCommunityAuthority
		}
		return json.Marshal(struct {
			Operation string `json:"operation"`
			Nonce     string `json:"nonce"`
			RuntimeID string `json:"runtimeID"`
		}{"capacity-challenge", session.capacityNonce, session.runtimeID})
	}
	var frame windowsRelayCapacityObservationFrame
	if len(request) <= windowsRelayFrameLimit && rejectDuplicateJSON(request) == nil && json.Unmarshal(request, &frame) == nil && frame.Operation == "capacity-observe" {
		canonical, _ := json.Marshal(frame)
		if !bytes.Equal(canonical, request) || session.capacityNonce == "" || frame.Nonce != session.capacityNonce ||
			time.Since(session.capacityIssued) < 0 || time.Since(session.capacityIssued) > 5*time.Second ||
			!live() {
			return nil, errWindowsRelayCommunityAuthority
		}
		// Consume before checking the payload: no second candidate may use the
		// same challenge after a malformed or foreign observation.
		session.capacityNonce = ""
		if !validWindowsRelayCapacityObservation(frame.Observation, session.binding) ||
			!hmac.Equal([]byte(frame.MAC), []byte(windowsRelayCapacityObservationMAC(session.secret, frame.Nonce, frame.Observation))) {
			return nil, errWindowsRelayCommunityAuthority
		}
		if !live() {
			return nil, errWindowsRelayCommunityAuthority
		}
		session.capacityObserved = bytes.Clone(frame.Observation)
		session.capacityObservedNonce = frame.Nonce
		session.capacitySequence++
		session.capacitySeenAt = time.Now()
		observed, valid := windowsRelaySchemaObservationFromRaw(session.capacityObserved)
		if valid {
			if policy := session.policySnapshot.Load(); policy != nil &&
				(policy.f.revision != observed.revision || policy.f.operation != observed.operation ||
					policy.f.digest != observed.digest) {
				session.policySnapshot.Store(nil)
			}
			snapshot := &windowsRelayCapacitySignedSnapshot{
				sequence: session.capacitySequence, seenAt: session.capacitySeenAt, f: observed}
			session.capacitySnapshot.Store(snapshot)
			session.capacityWitness.Store(&windowsRelayCapacityWitness{
				snapshot: snapshot, policy: session.policySnapshot.Load()})
			session.populatedSnapshot.Store(nil)
		} else {
			session.policySnapshot.Store(nil)
			session.capacitySnapshot.Store(nil)
			session.capacityWitness.Store(nil)
			session.populatedSnapshot.Store(windowsRelayCapacityParsePopulatedSnapshot(
				session.capacityObserved, session.binding, session.capacitySequence, session.capacitySeenAt))
		}
		close(session.capacityChanged)
		session.capacityChanged = make(chan struct{})
		return json.Marshal(struct {
			Operation string `json:"operation"`
			Nonce     string `json:"nonce"`
		}{"capacity-observed", frame.Nonce})
	}
	if bytes.Contains(request, []byte("capacity-")) {
		return nil, errWindowsRelayCommunityAuthority
	}
	reply, err := session.exchange(ctx, request, live)
	if err != nil {
		return nil, err
	}
	if windowsRelayIsDenyCapability(request) {
		proof, err := verifyWindowsRelayCapacityLegacyPolicyReply(request, reply, session.binding,
			session.secret, time.Now().UnixMilli())
		if err != nil {
			session.policySnapshot.Store(nil)
			return nil, errWindowsRelayCommunityAuthority
		}
		if proof != nil {
			session.policySnapshot.Store(proof)
		} else {
			session.policySnapshot.Store(nil)
		}
	}
	return reply, nil
}
