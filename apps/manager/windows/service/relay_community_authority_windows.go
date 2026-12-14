package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
)

var errWindowsRelayCommunityAuthority = errors.New("ordinary Community Relay authority session is unavailable")

// The session key belongs to this exact pinned SCM child and worker lifetime.
// It is the existing authority transport secret, never the Host witness key.
type windowsRelayCommunityAuthoritySession struct {
	mu        sync.Mutex
	runtimeID string
	binding   windowsRelayWorkerBinding
	genesis   string
	secret    [32]byte
	issued    bool
	exchange  func(context.Context, []byte, func() bool) ([]byte, error)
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
	session := &windowsRelayCommunityAuthoritySession{runtimeID: runtimeID, binding: binding, genesis: genesis, exchange: exchange}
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
		reply, err := json.Marshal(struct {
			SchemaVersion     string                    `json:"schemaVersion"`
			RuntimeInstanceID string                    `json:"runtimeInstanceID"`
			Binding           windowsRelayWorkerBinding `json:"binding"`
			Genesis           string                    `json:"genesis"`
			Secret            string                    `json:"secret"`
		}{"1", session.runtimeID, session.binding, session.genesis, hex.EncodeToString(session.secret[:])})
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
	return session.exchange(ctx, request, live)
}
