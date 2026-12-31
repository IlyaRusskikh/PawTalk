package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayResetWorkerLimit = 4096

const relayResetDenyPolicyProtocol = 3

var errRelayResetWorkerProtocol = errors.New("invalid local Relay reset exchange")

type relayResetWorkerInput struct {
	Binding            relayHostBinding            `json:"binding"`
	PreviousRelayID    string                      `json:"previousRelayId"`
	PreviousGeneration string                      `json:"previousGeneration"`
	Head               relayHostAuthorityHead      `json:"head"`
	Nonce              string                      `json:"nonce"`
	Key                string                      `json:"key"`
	RestoreOperation   string                      `json:"restoreOperation,omitempty"`
	RetirementDigest   string                      `json:"retirementDigest,omitempty"`
	DenyPolicy         *relayResetWorkerDenyPolicy `json:"denyPolicy,omitempty"`
}

type relayResetWorkerDenyPolicy struct {
	Protocol     int                    `json:"protocol"`
	PreviousHead relayHostAuthorityHead `json:"previousHead"`
	PolicyDigest string                 `json:"policyDigest"`
}

func (config relayResetWorkerInput) denyPolicyPlan() (relayDenyPolicyResetPlan, bool) {
	if config.DenyPolicy == nil {
		return relayDenyPolicyResetPlan{}, false
	}
	policy := config.DenyPolicy
	plan := relayDenyPolicyResetPlan{
		Binding: config.Binding, Previous: relaypolicy.FriendCodeScope{
			RelayID: config.PreviousRelayID, GenerationID: config.PreviousGeneration,
		},
		PreviousHead: policy.PreviousHead, Head: config.Head, WorkerNonce: config.Nonce,
		PolicyDigest: policy.PolicyDigest, Protocol: policy.Protocol,
	}
	return plan, (policy.Protocol == relayResetDenyPolicyProtocol || policy.Protocol == 4 || policy.Protocol == 5 || policy.Protocol == 6) && plan.valid()
}

type relayResetWorkerFrame struct {
	Operation string          `json:"operation"`
	MAC       string          `json:"mac,omitempty"`
	Request   json.RawMessage `json:"request,omitempty"`
}

type relayResetWorkerPipe struct {
	input  *bufio.Reader
	output io.Writer
}

func (wire *relayResetWorkerPipe) configuration(ctx context.Context) (relayResetWorkerInput, [32]byte, error) {
	var config relayResetWorkerInput
	var noKey [32]byte
	data, err := wire.read(ctx)
	if err != nil {
		return config, noKey, err
	}
	if json.Unmarshal(data, &config) != nil {
		return relayResetWorkerInput{}, noKey, errRelayResetWorkerProtocol
	}
	encoded, err := json.Marshal(config)
	if err != nil || !bytes.Equal(data, encoded) || !validHexID(config.Nonce, 64) || !validHexID(config.Key, 64) ||
		(config.RestoreOperation != "" && !validHexID(config.RestoreOperation, 64)) ||
		(config.RetirementDigest != "" && !validHexID(config.RetirementDigest, 64)) ||
		!validRelayResetScope(config.Binding, relaypolicy.FriendCodeScope{
			RelayID: config.PreviousRelayID, GenerationID: config.PreviousGeneration,
		}, config.Head) {
		return relayResetWorkerInput{}, noKey, errRelayResetWorkerProtocol
	}
	key, err := hex.DecodeString(config.Key)
	if err != nil || [32]byte(key) == noKey {
		return relayResetWorkerInput{}, noKey, errRelayResetWorkerProtocol
	}
	if _, valid := config.denyPolicyPlan(); config.DenyPolicy != nil && !valid {
		return relayResetWorkerInput{}, noKey, errRelayResetWorkerProtocol
	}
	config.Key = ""
	return config, [32]byte(key), nil
}

func (wire *relayResetWorkerPipe) receipt(ctx context.Context, config relayResetWorkerInput, secret [32]byte, operation string) error {
	binding := config.Binding
	fields := []string{
		"pawtalk-relay-reset-" + operation + "-v1",
		binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID, config.Nonce,
		config.PreviousRelayID, config.PreviousGeneration, strconv.FormatInt(config.Head.Revision, 10),
		config.Head.Operation, config.Head.Digest,
	}
	if config.RestoreOperation != "" {
		fields = append(fields, config.RestoreOperation)
	}
	if config.RetirementDigest != "" {
		fields = append(fields, "windows-ntfs-retirement", config.RetirementDigest)
	}
	if config.DenyPolicy != nil {
		policy := config.DenyPolicy
		fields = append(fields, "relay-deny-policy", strconv.Itoa(policy.Protocol))
		fields = appendRelayDenyHead(fields, policy.PreviousHead)
		fields = append(fields, policy.PolicyDigest)
	}
	mac, err := relayHostMAC(secret, fields...)
	if err != nil {
		return err
	}
	return wire.write(ctx, relayResetWorkerFrame{Operation: operation, MAC: hex.EncodeToString(mac)})
}

func (wire *relayResetWorkerPipe) commit(ctx context.Context, store *membershipStore, config relayResetWorkerInput,
	secret [32]byte, restoredSource *relayResetSource) error {
	if config.DenyPolicy != nil {
		return errRelayResetWorkerProtocol
	}
	if err := wire.receipt(ctx, config, secret, "isolated"); err != nil {
		return err
	}
	ready, err := wire.read(ctx)
	if err != nil {
		return err
	}
	if !bytes.Equal(ready, []byte(`{"ready":true}`)) {
		return errRelayResetWorkerProtocol
	}
	exchange := func(ctx context.Context, request relayHostResetRequest) (relayHostObservationResponse, error) {
		return wire.exchange(ctx, "reset", request)
	}
	observe := func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
		return wire.exchange(ctx, "observe", request)
	}
	previous := relaypolicy.FriendCodeScope{RelayID: config.PreviousRelayID, GenerationID: config.PreviousGeneration}
	if restoredSource == nil {
		err = coordinateRelayGenerationReset(ctx, store, config.Binding, previous, config.Head, secret, time.Now, exchange, observe)
	} else {
		err = coordinateRelayRestoredGenerationReset(ctx, store, config.Binding, previous, config.Head, *restoredSource, secret, time.Now, exchange, observe)
	}
	if err != nil {
		return err
	}
	return wire.receipt(ctx, config, secret, "complete")
}

func (wire *relayResetWorkerPipe) exchange(ctx context.Context, operation string, request any) (relayHostObservationResponse, error) {
	encoded, err := json.Marshal(request)
	if err != nil {
		return relayHostObservationResponse{}, err
	}
	if err := wire.write(ctx, relayResetWorkerFrame{Operation: operation, Request: encoded}); err != nil {
		return relayHostObservationResponse{}, err
	}
	reply, err := wire.read(ctx)
	if err != nil {
		return relayHostObservationResponse{}, err
	}
	if bytes.Equal(reply, []byte(`{"denied":true}`)) {
		return relayHostObservationResponse{}, errRelayHostObservationDenied
	}
	return decodeRelayHostReply(reply)
}

func (wire *relayResetWorkerPipe) read(ctx context.Context) ([]byte, error) {
	return relayResetPipeIO(ctx, func() ([]byte, error) {
		line, err := wire.input.ReadSlice('\n')
		if err != nil || len(line) < 2 || len(line) > relayResetWorkerLimit {
			return nil, errRelayResetWorkerProtocol
		}
		return bytes.Clone(line[:len(line)-1]), nil
	})
}

func (wire *relayResetWorkerPipe) write(ctx context.Context, frame relayResetWorkerFrame) error {
	line, err := json.Marshal(frame)
	if err != nil || len(line) >= relayResetWorkerLimit {
		return errRelayResetWorkerProtocol
	}
	line = append(line, '\n')
	_, err = relayResetPipeIO(ctx, func() ([]byte, error) {
		count, err := wire.output.Write(line)
		if err == nil && count != len(line) {
			err = io.ErrShortWrite
		}
		return nil, err
	})
	return err
}

// Only one line operation may be outstanding at a time. After cancellation
// the worker exits; it never reuses the pipe or waits on the blocked peer.
func relayResetPipeIO(ctx context.Context, work func() ([]byte, error)) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	done := make(chan result, 1)
	go func() {
		data, err := work()
		done <- result{data: data, err: err}
	}()
	select {
	case output := <-done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return output.data, output.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
