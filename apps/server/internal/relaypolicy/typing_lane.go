package relaypolicy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// TypingLane is a process-local, one-shot rendezvous. Its caller must verify
// both device credentials and the current exact direct route before using it.
// No instance is restored from the Relay database or broker.
type TypingLane struct {
	mu      sync.Mutex
	entries map[TypingAddress]*typingWaiter
	now     func() time.Time
	limit   int
}

type TypingAddress struct {
	Relay, Generation, Conversation, SenderProfile, SenderDevice, ReceiverProfile, ReceiverDevice string
	RouteRevision                                                                                 int64
}

type TypingPulse struct {
	Ciphertext []byte
	Challenge  string
	EnvelopeID string
}

type typingWaiter struct {
	challenge string
	until     time.Time
	result    chan TypingPulse
}

var ErrTypingUnavailable = errors.New("live typing unavailable")

func NewTypingLane(limit int, now func() time.Time) *TypingLane {
	return &TypingLane{entries: make(map[TypingAddress]*typingWaiter), limit: limit, now: now}
}

// Register returns a challenge and a single-use receive function. The caller
// must not expose the receive function to another device or another Relay.
func (l *TypingLane) Register(address TypingAddress) (string, func(context.Context) (TypingPulse, error), error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", nil, err
	}
	return l.RegisterWithChallenge(address, hex.EncodeToString(random[:]))
}

// RegisterWithChallenge accepts an unpredictable short-lived challenge made by
// the receiving device. The Relay sees it only as a transport rendezvous key.
func (l *TypingLane) RegisterWithChallenge(address TypingAddress, challenge string) (string, func(context.Context) (TypingPulse, error), error) {
	if l == nil || l.now == nil || l.limit <= 0 || !address.valid() || len(challenge) != 32 {
		return "", nil, ErrTypingUnavailable
	}
	for _, c := range challenge {
		if c < '0' || c > '9' && c < 'a' || c > 'f' {
			return "", nil, ErrTypingUnavailable
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for key, entry := range l.entries {
		if !entry.until.After(l.now()) {
			delete(l.entries, key)
		}
	}
	if len(l.entries) >= l.limit || l.entries[address] != nil {
		return "", nil, ErrTypingUnavailable
	}
	entry := &typingWaiter{challenge: challenge, until: l.now().Add(4 * time.Second), result: make(chan TypingPulse, 1)}
	l.entries[address] = entry
	return challenge, func(ctx context.Context) (TypingPulse, error) {
		defer l.remove(address, entry)
		deadline, cancel := context.WithDeadline(ctx, entry.until)
		defer cancel()
		select {
		case pulse := <-entry.result:
			if deadline.Err() != nil || !l.now().Before(entry.until) {
				clear(pulse.Ciphertext)
				return TypingPulse{}, ErrTypingUnavailable
			}
			return pulse, nil
		case <-deadline.Done():
			return TypingPulse{}, ErrTypingUnavailable
		}
	}, nil
}

// Deliver never retains a pulse without a live, exact receiver registration.
// A failed handoff is discarded and must never be retried.
func (l *TypingLane) Deliver(address TypingAddress, challenge, envelopeID string, ciphertext []byte) error {
	if l == nil || l.now == nil || !address.valid() || len(ciphertext) == 0 || len(ciphertext) > 4096 || len(envelopeID) != 64 {
		return ErrTypingUnavailable
	}
	for _, c := range envelopeID {
		if c < '0' || c > '9' && c < 'a' || c > 'f' {
			return ErrTypingUnavailable
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.entries[address]
	if entry == nil || !l.now().Before(entry.until) || challenge != entry.challenge {
		return ErrTypingUnavailable
	}
	delete(l.entries, address)
	entry.result <- TypingPulse{Ciphertext: append([]byte(nil), ciphertext...), Challenge: challenge, EnvelopeID: envelopeID}
	return nil
}

// Lookup exposes only the live receiver challenge for the exact address. The
// caller authenticates the sender and rechecks the route before calling it.
func (l *TypingLane) Lookup(address TypingAddress) (string, error) {
	if l == nil || l.now == nil || !address.valid() {
		return "", ErrTypingUnavailable
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.entries[address]
	if entry == nil || !l.now().Before(entry.until) {
		return "", ErrTypingUnavailable
	}
	return entry.challenge, nil
}

func (l *TypingLane) remove(address TypingAddress, entry *typingWaiter) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries[address] == entry {
		delete(l.entries, address)
	}
	// Deliver removes the map entry before buffering the copied pulse. If a
	// canceled waiter selected its deadline, no caller owns that buffer.
	select {
	case pulse := <-entry.result:
		clear(pulse.Ciphertext)
	default:
	}
}

func (a TypingAddress) valid() bool {
	if a.RouteRevision <= 0 || a.RouteRevision > 1<<53-1 {
		return false
	}
	for _, value := range []string{a.Relay, a.Generation, a.Conversation, a.SenderProfile, a.SenderDevice, a.ReceiverProfile, a.ReceiverDevice} {
		if len(value) != 64 {
			return false
		}
		for _, c := range value {
			if c < '0' || c > '9' && c < 'a' || c > 'f' {
				return false
			}
		}
	}
	return a.SenderProfile != a.ReceiverProfile
}
