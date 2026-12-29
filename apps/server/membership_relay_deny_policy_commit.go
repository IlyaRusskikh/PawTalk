package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"time"
)

const (
	relayDenyPolicyCommit = "deny-policy-reset-commit"
	relayDenyPolicySeeded = "deny-policy-reset-seeded"
	relayDenyPolicyFinal  = "deny-policy-reset-finalize"
)

type relayDenyPolicyCommitRequest struct {
	relayDenyPolicyRequest
	PreviousGeneration string                 `json:"previousGeneration"`
	PreviousHead       relayHostAuthorityHead `json:"previousHead"`
	Head               relayHostAuthorityHead `json:"head"`
	WorkerNonce        string                 `json:"workerNonce"`
	PolicyDigest       string                 `json:"policyDigest"`
}

func (authority relayAuthorityDatabase) stoppedDenyPolicySource(ctx context.Context, config relayResetWorkerInput,
	plan relayDenyPolicyResetPlan) (*relayResetSource, error) {
	// An issued worker must never adopt or reseed a target from the volume.
	// Inspect only its predecessor here; the verified projection is required
	// again after paging and immediately before the SQL write.
	source, err := authority.inspectRestoredResetSource(ctx, plan.Head)
	if err != nil {
		// A protected target uses a policy-aware genesis head, so the legacy
		// pristine-target inspector can reject an already committed target.
		// At this point only its scope is observed. Full rows and head are
		// authenticated after the fresh Host ready receipt and page exchange.
		target, probeErr := authority.hasDenyPolicyResetTargetScope(ctx)
		if probeErr != nil || !target {
			return nil, err
		}
		source = relayResetSource{scope: authority.scope, found: true, committed: true}
	}
	if !source.committed && config.RestoreOperation == "" && source.found && source.scope != plan.Previous {
		return nil, errRelayDenyPolicyWire
	}
	if config.RestoreOperation != "" {
		return &source, nil
	}
	return nil, nil
}

// commitDenyPolicyReset is the negotiated, stopped worker counterpart. The
// caller must already hold its exact runtime and old-payload isolation lease
// and supply the source checked before retiring any imported payloads. The
// legacy worker never calls this path.
func (wire *relayResetWorkerPipe) commitDenyPolicyReset(ctx context.Context, authority relayAuthorityDatabase,
	config relayResetWorkerInput, plan relayDenyPolicyResetPlan, secret [32]byte, source *relayResetSource, clock func() time.Time,
) error {
	_, bounded := ctx.Deadline()
	negotiated, valid := config.denyPolicyPlan()
	if !bounded || ctx.Err() != nil || !authority.valid() || !valid || negotiated.normalized() != plan.normalized() || secret == [32]byte{} || clock == nil ||
		config.Binding != plan.Binding || config.PreviousRelayID != plan.Previous.RelayID ||
		config.PreviousGeneration != plan.Previous.GenerationID || config.Head != plan.Head || config.Nonce != plan.WorkerNonce ||
		authority.scope.RelayID != plan.Binding.RelayID || authority.scope.GenerationID != plan.Binding.Generation ||
		(source == nil) != (config.RestoreOperation == "") {
		return errRelayDenyPolicyWire
	}
	if err := wire.receipt(ctx, config, secret, "isolated"); err != nil {
		return err
	}
	ready, err := wire.read(ctx)
	if err != nil {
		return err
	}
	if !bytes.Equal(ready, []byte(`{"ready":true}`)) {
		return errRelayDenyPolicyWire
	}
	projection, err := readRelayDenyPolicyProjection(ctx, plan, secret, authority.maxRows, clock, wire.exchangeDenyPolicy)
	if err != nil {
		return err
	}
	before, err := authority.inspectRestoredDenyPolicyResetSource(ctx, plan, projection)
	if err != nil {
		return err
	}
	if (source != nil && *source != before) ||
		(source == nil && !before.committed && before.found && before.scope != plan.Previous) {
		return errRelayDenyPolicyWire
	}
	request, fields, err := wire.requestDenyPolicyCommit(ctx, plan, secret, clock)
	if err != nil {
		return err
	}
	seedCtx, cancel := context.WithDeadline(ctx, request.deadline)
	defer cancel()
	checkPermit := func() error {
		if !request.current(seedCtx, clock) {
			return errRelayDenyPolicyWire
		}
		return nil
	}
	writeSource := source
	if before.committed {
		// The exact target was already committed by a prior one-shot worker.
		// Recheck it transactionally under this fresh permit and regenerate
		// only the seeded proof. A restore source no longer exists to clear.
		writeSource = nil
	}
	if err := authority.resetGenerationWithDenyPolicyPermit(seedCtx, plan, writeSource, checkPermit, projection); err != nil {
		return err
	}
	after, err := authority.inspectRestoredDenyPolicyResetSource(seedCtx, plan, projection)
	if err != nil {
		return err
	}
	if !after.committed || checkPermit() != nil {
		return errRelayDenyPolicyWire
	}
	mac, err := relayHostMAC(secret, append([]string{relayDenyPolicyDomainPrefix + relayDenyPolicySeeded + "-v1"}, fields...)...)
	if err != nil {
		return err
	}
	if err := wire.write(seedCtx, relayResetWorkerFrame{Operation: "seeded", MAC: hex.EncodeToString(mac)}); err != nil {
		return err
	}
	reply, err := wire.read(ctx)
	if err != nil {
		return err
	}
	return verifyDenyPolicyCommitReply(secret, relayDenyPolicyFinal, fields, reply)
}

func (wire *relayResetWorkerPipe) exchangeDenyPolicy(ctx context.Context, data []byte) ([]byte, error) {
	// The bytes are the typed envelope produced locally by callRelayDenyPolicy.
	var frame relayResetWorkerFrame
	if err := json.Unmarshal(data, &frame); err != nil {
		return nil, err
	}
	if err := wire.write(ctx, frame); err != nil {
		return nil, err
	}
	return wire.read(ctx)
}

func (wire *relayResetWorkerPipe) requestDenyPolicyCommit(ctx context.Context, plan relayDenyPolicyResetPlan, secret [32]byte,
	clock func() time.Time,
) (relayDenyPolicyRequest, []string, error) {
	request, err := newRelayDenyPolicyRequest(plan.Binding, clock)
	if err != nil {
		return relayDenyPolicyRequest{}, nil, err
	}
	fields := append(request.fields(), plan.PolicyDigest, plan.Previous.GenerationID)
	fields = appendRelayDenyHead(fields, plan.PreviousHead)
	fields = appendRelayDenyHead(fields, plan.Head)
	fields = append(fields, plan.WorkerNonce)
	mac, err := relayDenyPolicyMAC(secret, relayDenyPolicyCommit, "request", fields)
	if err != nil {
		return relayDenyPolicyRequest{}, nil, err
	}
	request.MAC = hex.EncodeToString(mac)
	body := relayDenyPolicyCommitRequest{relayDenyPolicyRequest: request, PreviousGeneration: plan.Previous.GenerationID,
		PreviousHead: plan.PreviousHead, Head: plan.Head, WorkerNonce: plan.WorkerNonce, PolicyDigest: plan.PolicyDigest}
	reply, err := callRelayDenyPolicy(ctx, request, relayDenyPolicyCommit, body, clock, wire.exchangeDenyPolicy)
	if err != nil {
		return relayDenyPolicyRequest{}, nil, err
	}
	if err := verifyDenyPolicyCommitReply(secret, relayDenyPolicyCommit+"-response", fields, reply); err != nil {
		return relayDenyPolicyRequest{}, nil, err
	}
	if !request.current(ctx, clock) {
		return relayDenyPolicyRequest{}, nil, errRelayDenyPolicyWire
	}
	return request, fields, nil
}

func verifyDenyPolicyCommitReply(secret [32]byte, operation string, fields []string, reply []byte) error {
	object, err := decodeRelayDenyPolicyObject(reply, "version", "mac")
	if err != nil || !bytes.Equal(object["version"], []byte("1")) {
		return errRelayDenyPolicyWire
	}
	var proof string
	if err := json.Unmarshal(object["mac"], &proof); err != nil || !validHexID(proof, 64) {
		return errRelayDenyPolicyWire
	}
	actual, err := hex.DecodeString(proof)
	if err != nil {
		return errRelayDenyPolicyWire
	}
	expected, err := relayHostMAC(secret, append([]string{relayDenyPolicyDomainPrefix + operation + "-v1"}, fields...)...)
	if err != nil || !hmac.Equal(actual, expected) {
		return errRelayDenyPolicyWire
	}
	return nil
}
