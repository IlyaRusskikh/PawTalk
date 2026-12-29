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
}

type TypingPulse struct {
	Ciphertext []byte
	Challenge  string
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
	if l == nil || l.now == nil || l.limit <= 0 || !address.valid() {
		return "", nil, ErrTypingUnavailable
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", nil, err
	}
	challenge := hex.EncodeToString(random[:])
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
			if !l.now().Before(entry.until) {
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
func (l *TypingLane) Deliver(address TypingAddress, challenge string, ciphertext []byte) error {
	if l == nil || !address.valid() || len(ciphertext) == 0 || len(ciphertext) > 4096 {
		return ErrTypingUnavailable
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.entries[address]
	if entry == nil || !l.now().Before(entry.until) || challenge != entry.challenge {
		return ErrTypingUnavailable
	}
	delete(l.entries, address)
	entry.result <- TypingPulse{Ciphertext: append([]byte(nil), ciphertext...), Challenge: challenge}
	return nil
}

func (l *TypingLane) remove(address TypingAddress, entry *typingWaiter) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries[address] == entry {
		delete(l.entries, address)
	}
}

func (a TypingAddress) valid() bool {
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
