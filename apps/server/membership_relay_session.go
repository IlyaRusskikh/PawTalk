package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var (
	errRelaySessionDenied   = errors.New("relay session denied")
	errRelaySessionCapacity = errors.New("relay session capacity reached")
)

const relaySessionTokenPrefix = "ptrel1."

type relayRequestScope uint8

const (
	relayRequestSubmit relayRequestScope = 1 << iota
	relayRequestReceive
	relayDirectSend
	relayDirectReceive
	relayOwnDeviceSend
	relayOwnDeviceReceive
	relayOwnDeviceContentSend
	relayOwnDeviceContentReceive
)

func (scope relayRequestScope) valid() bool {
	return scope.ownDevice() || scope != 0 && scope&^(relayRequestSubmit|relayRequestReceive|relayDirectSend|relayDirectReceive) == 0
}

func (scope relayRequestScope) ownDevice() bool {
	return scope == relayOwnDeviceSend || scope == relayOwnDeviceReceive ||
		scope == relayOwnDeviceContentSend || scope == relayOwnDeviceContentReceive
}

func (scope relayRequestScope) ownDeviceContent() bool {
	return scope == relayOwnDeviceContentSend || scope == relayOwnDeviceContentReceive
}

type relaySessionClaim struct {
	ProfileID  string
	DeviceID   string
	RosterHead string
	Scopes     relayRequestScope
}

func (claim relaySessionClaim) valid() bool {
	return validHexID(claim.ProfileID, 64) && validHexID(claim.DeviceID, 64) &&
		validHexID(claim.RosterHead, 64) && claim.Scopes.valid()
}

type relaySessionChallenge struct {
	Scope            relaypolicy.FriendCodeScope
	RuntimeID        string
	Claim            relaySessionClaim
	Nonce            string
	IssuedMS         int64
	ExpiresMS        int64
	binding          [32]byte // local TLS exporter; the client derives its own copy
	admissionGrantID string   // Optional grant observed at begin, held only by the server.
}

func (challenge relaySessionChallenge) frame() ([]byte, error) {
	return signatureFrame("pawtalk-relay-device-session-prototype-v1", challenge.Scope.RelayID,
		challenge.Scope.GenerationID, challenge.RuntimeID, challenge.Claim.ProfileID,
		challenge.Claim.DeviceID, challenge.Claim.RosterHead, strconv.Itoa(int(challenge.Claim.Scopes)),
		challenge.Nonce, strconv.FormatInt(challenge.IssuedMS, 10), strconv.FormatInt(challenge.ExpiresMS, 10),
		hex.EncodeToString(challenge.binding[:]))
}

type relaySessionAuthority struct {
	Scope     relaypolicy.FriendCodeScope
	GrantID   string
	DeviceKey [ed25519.PublicKeySize]byte
	Allowed   relayRequestScope
	ExpiresMS int64
}

// The authoritative adapter verifies host generation, exact device and roster
// head, active grants and applicable operation scopes using the caller's
// writer snapshot. Issuing a session cannot grant a target or admit a request.
type authorizeRelaySession func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope,
	relaySessionClaim, relayRequestScope, time.Time) (relaySessionAuthority, error)

// A selection is derived inside the runtime. In particular the V1 challenge
// and claim have no client-controlled grant selection.
type relaySessionGrantSelection struct {
	issuedGrantID string
}

type authorizeSelectedRelaySession func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope,
	relaySessionClaim, relayRequestScope, relaySessionGrantSelection, time.Time) (relaySessionAuthority, error)

func relayConnectionBinding(conn *tls.Conn) ([32]byte, error) {
	if conn == nil {
		return [32]byte{}, errRelaySessionDenied
	}
	return relayTLSStateBinding(conn.ConnectionState())
}

func relayTLSStateBinding(state tls.ConnectionState) ([32]byte, error) {
	var binding [32]byte
	if !state.HandshakeComplete {
		return binding, errRelaySessionDenied
	}
	exported, err := state.ExportKeyingMaterial("EXPORTER-PawTalk-Relay-Session-v1", nil, len(binding))
	if err != nil || len(exported) != len(binding) {
		return binding, errRelaySessionDenied
	}
	copy(binding[:], exported)
	clear(exported)
	return binding, nil
}

type relaySessionLimits struct {
	MaxPending   int
	MaxActive    int
	ChallengeTTL time.Duration
	SessionTTL   time.Duration
}

type relaySessionEntry struct {
	Claim     relaySessionClaim
	GrantID   string
	Binding   [32]byte
	DeviceKey [ed25519.PublicKeySize]byte
	IssuedMS  int64
	ExpiresMS int64
}

type relayResolvedSession struct {
	Claim     relaySessionClaim
	GrantID   string
	ExpiresMS int64
}

type relaySessionRuntime struct {
	store                  *membershipStore
	authorityUncertain     bool // guarded by the store effect fence
	mu                     sync.Mutex
	scope                  relaypolicy.FriendCodeScope
	id                     string
	hostProject            string
	limits                 relaySessionLimits
	maxCombinedConnections int64 // qualified Host cap; zero for existing owners
	clock                  func() time.Time
	authorize              authorizeRelaySession
	authorizeSelected      authorizeSelectedRelaySession // Optional verified owner policy, set before serving.
	ownDeviceSync          bool                          // qualified owner sets before serving; disabled by default
	ownDeviceContent       bool                          // content transport remains closed until installed qualification
	closed                 bool
	lastMS                 int64
	pending                map[string]relaySessionChallenge
	active                 map[[sha256.Size]byte]relaySessionEntry
}

func newRelaySessionRuntime(store *membershipStore, scope relaypolicy.FriendCodeScope, limits relaySessionLimits, clock func() time.Time,
	authorize authorizeRelaySession) (*relaySessionRuntime, error) {
	return newBoundRelaySessionRuntime(store, scope, limits, clock, authorize, nil)
}

// The binding identifies the launch Manager provisioned. Operations still
// require a fresh verified observation over the private authority transport.
func newManagedRelaySessionRuntime(store *membershipStore, binding relayHostBinding, limits relaySessionLimits,
	clock func() time.Time, authorize authorizeRelaySession) (*relaySessionRuntime, error) {
	if !binding.valid() {
		return nil, errRelaySessionDenied
	}
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	session, err := newBoundRelaySessionRuntime(store, scope, limits, clock, authorize, &binding)
	if err != nil {
		return nil, err
	}
	// This can only be true in the disposable, separately tagged installed
	// Windows QA binary. Ordinary Server builds never enable content transfer.
	if relayStockOwnDeviceContentNativeQualified {
		session.ownDeviceSync, session.ownDeviceContent = true, true
	}
	return session, nil
}

func newBoundRelaySessionRuntime(store *membershipStore, scope relaypolicy.FriendCodeScope, limits relaySessionLimits, clock func() time.Time,
	authorize authorizeRelaySession, binding *relayHostBinding) (*relaySessionRuntime, error) {
	if store == nil || store.db == nil || !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) ||
		limits.MaxPending <= 0 || limits.MaxActive <= 0 || limits.ChallengeTTL.Milliseconds() <= 0 ||
		limits.SessionTTL.Milliseconds() <= 0 || clock == nil || authorize == nil {
		return nil, errRelaySessionDenied
	}
	var id, project string
	if binding == nil {
		var err error
		id, err = randomHex(16)
		if err != nil {
			return nil, err
		}
	} else {
		id, project = binding.RuntimeID, binding.Project
	}
	return &relaySessionRuntime{store: store, scope: scope, id: id, hostProject: project, limits: limits, clock: clock, authorize: authorize,
		pending: make(map[string]relaySessionChallenge), active: make(map[[sha256.Size]byte]relaySessionEntry)}, nil
}

// The runtime never resumes on an older wall-clock sample. In particular,
// advancing past a deadline and then rolling the wall clock back cannot
// revive an expired challenge or credential. Call with mu held.
func (runtime *relaySessionRuntime) nowLocked() time.Time {
	now := runtime.clock().Truncate(time.Millisecond)
	ms := now.UnixMilli()
	if ms <= 0 || ms < runtime.lastMS {
		return time.Time{}
	}
	runtime.lastMS = ms
	return now
}

func (runtime *relaySessionRuntime) stop() {
	fence := runtime.store.relayEffectFence()
	fence.Lock()
	defer fence.Unlock()
	runtime.stopFenced()
}

// The caller already holds the shared Relay effect fence.
func (runtime *relaySessionRuntime) stopFenced() {
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	runtime.closed = true
	clear(runtime.pending)
	clear(runtime.active)
}

func (runtime *relaySessionRuntime) begin(claim relaySessionClaim, binding [32]byte) (relaySessionChallenge, error) {
	return runtime.beginWithGrant(claim, binding, "")
}

func (runtime *relaySessionRuntime) beginWithGrant(claim relaySessionClaim, binding [32]byte, admissionGrantID string) (relaySessionChallenge, error) {
	if !claim.valid() || binding == [32]byte{} || (claim.Scopes.ownDevice() && !runtime.ownDeviceSync) ||
		(claim.Scopes.ownDeviceContent() && !runtime.ownDeviceContent) {
		return relaySessionChallenge{}, errRelaySessionDenied
	}
	nonce, err := randomHex(32)
	if err != nil {
		return relaySessionChallenge{}, err
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	now := runtime.nowLocked()
	nowMS := now.UnixMilli()
	if runtime.closed || nowMS <= 0 {
		return relaySessionChallenge{}, errRelaySessionDenied
	}
	for key, challenge := range runtime.pending {
		if challenge.ExpiresMS <= nowMS {
			delete(runtime.pending, key)
		} else if challenge.binding == binding {
			return relaySessionChallenge{}, errRelaySessionCapacity
		}
	}
	if _, exists := runtime.pending[nonce]; exists || len(runtime.pending) >= runtime.limits.MaxPending {
		return relaySessionChallenge{}, errRelaySessionCapacity
	}
	if runtime.maxCombinedConnections > 0 {
		for key, session := range runtime.active {
			if session.ExpiresMS <= nowMS {
				delete(runtime.active, key)
			}
		}
		if int64(len(runtime.pending))+int64(len(runtime.active)) >= runtime.maxCombinedConnections {
			return relaySessionChallenge{}, errRelaySessionCapacity
		}
	}
	challenge := relaySessionChallenge{Scope: runtime.scope, RuntimeID: runtime.id, Claim: claim,
		Nonce: nonce, IssuedMS: nowMS, ExpiresMS: now.Add(runtime.limits.ChallengeTTL).UnixMilli(),
		binding: binding, admissionGrantID: admissionGrantID}
	runtime.pending[nonce] = challenge
	return challenge, nil
}

func (runtime *relaySessionRuntime) checkAuthority(ctx context.Context, tx membershipIdentityQuery, claim relaySessionClaim,
	scope relayRequestScope, selection relaySessionGrantSelection, now time.Time) (relaySessionAuthority, error) {
	var authority relaySessionAuthority
	var err error
	if claim.Scopes.ownDevice() {
		if !runtime.ownDeviceSync || scope != claim.Scopes ||
			(scope.ownDeviceContent() && !runtime.ownDeviceContent) {
			return relaySessionAuthority{}, errRelaySessionDenied
		}
		authority, err = runtime.authorizeOwnDeviceSession(ctx, tx, runtime.scope, claim, scope, now)
	} else if runtime.authorizeSelected != nil {
		authority, err = runtime.authorizeSelected(ctx, tx, runtime.scope, claim, scope, selection, now)
		if err == nil && authority.GrantID == "" {
			return relaySessionAuthority{}, errRelaySessionDenied
		}
	} else {
		authority, err = runtime.authorize(ctx, tx, runtime.scope, claim, scope, now)
	}
	if err != nil {
		return relaySessionAuthority{}, err
	}
	if authority.Scope != runtime.scope || authority.Allowed&scope != scope ||
		authority.DeviceKey == [ed25519.PublicKeySize]byte{} || authority.ExpiresMS <= now.UnixMilli() {
		return relaySessionAuthority{}, errRelaySessionDenied
	}
	return authority, nil
}

func decodeRelaySessionProof(nonce, encodedSignature string) ([]byte, error) {
	if !validHexID(nonce, 64) || len(encodedSignature) != 86 {
		return nil, errRelaySessionDenied
	}
	signature, err := decodeFixed(encodedSignature, ed25519.SignatureSize)
	if err != nil {
		return nil, errRelaySessionDenied
	}
	return signature, nil
}

// Finish authenticates possession of the exact currently authorized device key.
// An invalid proof never issues credentials, and a concurrent valid proof can
// redeem the challenge only once.
func (runtime *relaySessionRuntime) finish(ctx context.Context, tx *sql.Tx, nonce, encodedSignature string,
	binding [32]byte) (string, error) {
	signature, err := decodeRelaySessionProof(nonce, encodedSignature)
	if err != nil {
		return "", err
	}
	credential, _, err := runtime.finishProof(ctx, tx, nonce, signature, binding)
	return credential, err
}

func (runtime *relaySessionRuntime) finishProof(ctx context.Context, tx *sql.Tx, nonce string, signature []byte,
	binding [32]byte) (string, relaySessionEntry, error) {
	if tx == nil || binding == [32]byte{} {
		return "", relaySessionEntry{}, errRelaySessionDenied
	}
	runtime.mu.Lock()
	challenge, found := runtime.pending[nonce]
	now := runtime.nowLocked()
	runtime.mu.Unlock()
	if !found || challenge.binding != binding || now.UnixMilli() < challenge.IssuedMS || now.UnixMilli() >= challenge.ExpiresMS {
		return "", relaySessionEntry{}, errRelaySessionDenied
	}
	authority, err := runtime.checkAuthority(ctx, tx, challenge.Claim, challenge.Claim.Scopes, relaySessionGrantSelection{}, now)
	if err != nil {
		return "", relaySessionEntry{}, err
	}
	if challenge.admissionGrantID != "" && authority.GrantID != challenge.admissionGrantID {
		return "", relaySessionEntry{}, errRelaySessionDenied
	}
	frame, err := challenge.frame()
	if err != nil || !ed25519.Verify(authority.DeviceKey[:], frame, signature) {
		return "", relaySessionEntry{}, errRelaySessionDenied
	}
	token, secret, err := randomToken()
	if err != nil {
		return "", relaySessionEntry{}, err
	}
	digest := sha256.Sum256(secret)
	clear(secret)

	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	now = runtime.nowLocked()
	nowMS := now.UnixMilli()
	if runtime.closed || runtime.pending[nonce] != challenge || nowMS < challenge.IssuedMS ||
		nowMS >= challenge.ExpiresMS || nowMS >= authority.ExpiresMS || ctx.Err() != nil {
		return "", relaySessionEntry{}, errRelaySessionDenied
	}
	for key, entry := range runtime.active {
		if entry.ExpiresMS <= nowMS {
			delete(runtime.active, key)
		}
	}
	if _, exists := runtime.active[digest]; exists || len(runtime.active) >= runtime.limits.MaxActive {
		return "", relaySessionEntry{}, errRelaySessionCapacity
	}
	delete(runtime.pending, nonce)
	entry := relaySessionEntry{Claim: challenge.Claim, GrantID: authority.GrantID, Binding: binding, DeviceKey: authority.DeviceKey,
		IssuedMS: nowMS, ExpiresMS: min(authority.ExpiresMS, now.Add(runtime.limits.SessionTTL).UnixMilli())}
	runtime.active[digest] = entry
	return relaySessionTokenPrefix + token, entry, nil
}

func (runtime *relaySessionRuntime) discardChallenge(nonce string) {
	runtime.mu.Lock()
	delete(runtime.pending, nonce)
	runtime.mu.Unlock()
}

func (runtime *relaySessionRuntime) discardCredential(credential string) {
	if !strings.HasPrefix(credential, relaySessionTokenPrefix) {
		return
	}
	secret, err := decodeFixed(credential[len(relaySessionTokenPrefix):], 32)
	if err != nil {
		return
	}
	digest := sha256.Sum256(secret)
	clear(secret)
	runtime.mu.Lock()
	delete(runtime.active, digest)
	runtime.mu.Unlock()
}

// releaseCredential retires only the bearer issued on this TLS connection.
// The HTTP adapter accepts release after the connection's earlier requests
// complete, so retiring this entry cannot grant a new operation.
func (runtime *relaySessionRuntime) releaseCredential(credential string, binding [32]byte) bool {
	if binding == [32]byte{} || len(credential) != len(relaySessionTokenPrefix)+43 ||
		!strings.HasPrefix(credential, relaySessionTokenPrefix) {
		return false
	}
	secret, err := decodeFixed(credential[len(relaySessionTokenPrefix):], 32)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(secret)
	clear(secret)
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	entry, found := runtime.active[digest]
	if !found || runtime.closed || entry.Binding != binding {
		return false
	}
	delete(runtime.active, digest)
	return true
}

func (runtime *relaySessionRuntime) resolve(ctx context.Context, tx *sql.Tx, credential string,
	binding [32]byte, required relayRequestScope) (relaySessionClaim, error) {
	session, err := runtime.resolveAuthorized(ctx, tx, credential, binding, required)
	return session.Claim, err
}

// resolveAuthorized only authorizes the requested isolated operation in the supplied
// snapshot. The adapter must hold generation fencing through the operation
// and independently check the addressed request, target and device policy.
func (runtime *relaySessionRuntime) resolveAuthorized(ctx context.Context, tx *sql.Tx, credential string,
	binding [32]byte, required relayRequestScope) (relayResolvedSession, error) {
	if tx == nil || !required.valid() || len(credential) != len(relaySessionTokenPrefix)+43 ||
		!strings.HasPrefix(credential, relaySessionTokenPrefix) || binding == [32]byte{} {
		return relayResolvedSession{}, errRelaySessionDenied
	}
	secret, err := decodeFixed(credential[len(relaySessionTokenPrefix):], 32)
	if err != nil {
		return relayResolvedSession{}, errRelaySessionDenied
	}
	digest := sha256.Sum256(secret)
	clear(secret)

	runtime.mu.Lock()
	entry, found := runtime.active[digest]
	now := runtime.nowLocked()
	runtime.mu.Unlock()
	if !found || entry.Binding != binding || entry.Claim.Scopes&required != required ||
		now.UnixMilli() < entry.IssuedMS || now.UnixMilli() >= entry.ExpiresMS {
		return relayResolvedSession{}, errRelaySessionDenied
	}
	authority, err := runtime.checkAuthority(ctx, tx, entry.Claim, required, relaySessionGrantSelection{issuedGrantID: entry.GrantID}, now)
	if err != nil {
		return relayResolvedSession{}, err
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	nowMS := runtime.nowLocked().UnixMilli()
	if runtime.closed || runtime.active[digest] != entry || authority.DeviceKey != entry.DeviceKey ||
		authority.GrantID != entry.GrantID ||
		nowMS < entry.IssuedMS || nowMS >= entry.ExpiresMS || nowMS >= authority.ExpiresMS || ctx.Err() != nil {
		return relayResolvedSession{}, errRelaySessionDenied
	}
	claim := entry.Claim
	claim.Scopes = required
	return relayResolvedSession{Claim: claim, GrantID: entry.GrantID, ExpiresMS: min(entry.ExpiresMS, authority.ExpiresMS)}, nil
}
