package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

const temporaryRelayReplyBytes = 256

type temporaryRelayBootstrap struct {
	Binding relayHostBinding `json:"binding"`
	Genesis string           `json:"genesis"`
	Secret  string           `json:"secret"`
}

type temporaryRelayReady struct {
	RelayID    string `json:"relayId,omitempty"`
	Generation string `json:"generation,omitempty"`
	Storage    string `json:"storage"`
}

func readTemporaryRelayBootstrap(raw []byte) (temporaryRelayBootstrap, bool) {
	var result temporaryRelayBootstrap
	var binding json.RawMessage
	if len(raw) > 1024 || decodeRelayEnrollmentObject(bytes.NewReader(raw), map[string]any{
		"binding": &binding, "genesis": &result.Genesis, "secret": &result.Secret,
	}) != nil || decodeRelayEnrollmentObject(bytes.NewReader(binding), map[string]any{
		"project": &result.Binding.Project, "relayId": &result.Binding.RelayID,
		"generation": &result.Binding.Generation, "runtimeId": &result.Binding.RuntimeID,
	}) != nil {
		return temporaryRelayBootstrap{}, false
	}
	secret, err := result.readSecret()
	clear(secret[:])
	if err != nil {
		return temporaryRelayBootstrap{}, false
	}
	return result, true
}

// The existing private selfhost pipes carry one Host exchange at a time.
// An ambiguous or malformed reply permanently closes the Relay control path.
// The parent lifetime signal remains independent so Community can stay online.
type temporaryRelayControl struct {
	output *json.Encoder
	write  sync.Mutex
	slot   chan struct{}

	mu         sync.Mutex
	pending    chan relayHostObservationResponse
	broken     chan struct{}
	parentDone chan struct{}
}

func newTemporaryRelayControl(input io.Reader, output *json.Encoder) *temporaryRelayControl {
	control := &temporaryRelayControl{output: output, slot: make(chan struct{}, 1),
		broken: make(chan struct{}), parentDone: make(chan struct{})}
	go control.read(input)
	return control
}

func (control *temporaryRelayControl) failLocked() {
	select {
	case <-control.broken:
	default:
		close(control.broken)
	}
}

func (control *temporaryRelayControl) fail() {
	control.mu.Lock()
	defer control.mu.Unlock()
	control.failLocked()
}

func (control *temporaryRelayControl) read(input io.Reader) {
	defer close(control.parentDone)
	defer control.fail()
	reader := bufio.NewReaderSize(input, temporaryRelayReplyBytes)
	first := true
	for {
		raw, err := reader.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				control.fail()
				continue
			}
			return
		}
		if first {
			first = false
			// The initial JSON decoder leaves the approval's line delimiter.
			if len(bytes.TrimSpace(raw)) == 0 {
				continue
			}
		}
		reply, err := decodeRelayHostReply(raw)
		control.mu.Lock()
		if err != nil || control.pending == nil {
			control.failLocked()
		} else {
			control.pending <- reply
			control.pending = nil
		}
		control.mu.Unlock()
	}
}

func (control *temporaryRelayControl) encode(value any) error {
	control.write.Lock()
	defer control.write.Unlock()
	return control.output.Encode(value)
}

func (control *temporaryRelayControl) exchange(ctx context.Context, kind string, request any, expires int64) (relayHostObservationResponse, error) {
	denied := relayHostObservationResponse{}
	select {
	case control.slot <- struct{}{}:
		defer func() { <-control.slot }()
	case <-ctx.Done():
		return denied, ctx.Err()
	case <-control.broken:
		return denied, errRelayHostObservationDenied
	}
	control.mu.Lock()
	select {
	case <-control.broken:
		control.mu.Unlock()
		return denied, errRelayHostObservationDenied
	default:
	}
	if ctx.Err() != nil || time.Now().UnixMilli() >= expires {
		control.mu.Unlock()
		return denied, errRelayHostObservationDenied
	}
	response := make(chan relayHostObservationResponse, 1)
	control.pending = response
	control.mu.Unlock()

	if err := control.encode(map[string]any{"relayHost": map[string]any{"kind": kind, "request": request}}); err != nil {
		control.fail()
		return denied, errRelayHostObservationDenied
	}
	// Consume the exact outstanding reply despite an early caller disconnect,
	// within both the signed Host window and the caller's absolute deadline.
	deadline := time.UnixMilli(expires)
	if callerDeadline, ok := ctx.Deadline(); ok && callerDeadline.Before(deadline) {
		deadline = callerDeadline
	}
	timer := time.NewTimer(max(0, time.Until(deadline)))
	defer timer.Stop()
	select {
	case value := <-response:
		select {
		case <-control.broken:
			return denied, errRelayHostObservationDenied
		default:
		}
		now := time.Now()
		if ctx.Err() == nil && now.Before(deadline) && now.UnixMilli() < expires {
			return value, nil
		}
	case <-timer.C:
		control.fail()
	case <-control.broken:
	}
	return denied, errRelayHostObservationDenied
}

func (control *temporaryRelayControl) observe(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
	return control.exchange(ctx, "observe", request, request.ExpiresAtMS)
}

func (control *temporaryRelayControl) genesis(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
	return control.exchange(ctx, "genesis", request, request.ExpiresAtMS)
}

func (control *temporaryRelayControl) transition(ctx context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
	return control.exchange(ctx, "transition", request, request.ExpiresAtMS)
}

func (bootstrap temporaryRelayBootstrap) readSecret() ([32]byte, error) {
	var secret [32]byte
	if !bootstrap.Binding.valid() || !validHexID(bootstrap.Genesis, 64) || !validHexID(bootstrap.Secret, 64) {
		return secret, errRelayHostObservationDenied
	}
	_, err := hex.Decode(secret[:], []byte(bootstrap.Secret))
	if err != nil || secret == ([32]byte{}) {
		return [32]byte{}, errRelayHostObservationDenied
	}
	return secret, nil
}
