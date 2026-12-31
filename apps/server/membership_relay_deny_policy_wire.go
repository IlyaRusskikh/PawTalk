package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"
	"unicode/utf8"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayDenyPolicyVersion      = 1
	relayDenyPolicyPageSize     = 16
	relayDenyPolicyDiscovery    = "deny-policy-capabilities"
	relayDenyPolicyResetPage    = "deny-policy-reset-page"
	relayDenyPolicyUnavailable  = "unavailable"
	relayDenyPolicyAvailable    = "available"
	relayDenyPolicyDomainPrefix = "pawtalk-relay-host-"
)

var errRelayDenyPolicyWire = errors.New("unverified local Relay deny policy exchange")
var errRelayDenyPolicyTransport = errors.New("local Relay deny policy transport unavailable")

// The transport requires an authenticated local Manager peer and owns framing
// and cancellation. The same payload fits both Host transports and the reset
// worker's bounded JSON-line transport.
type exchangeRelayDenyPolicy func(context.Context, []byte) ([]byte, error)

type relayDenyPolicyRequest struct {
	relayHostBinding
	Nonce       string `json:"nonce"`
	Version     int    `json:"version"`
	IssuedAtMS  int64  `json:"issuedAtMs"`
	ExpiresAtMS int64  `json:"expiresAtMs"`
	MAC         string `json:"mac"`
	deadline    time.Time
}

func (request relayDenyPolicyRequest) fields() []string {
	return []string{request.Project, request.RelayID, request.Generation, request.RuntimeID, request.Nonce,
		strconv.Itoa(request.Version), strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10)}
}

func appendRelayDenyHead(fields []string, head relayHostAuthorityHead) []string {
	return append(fields, strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest)
}

func newRelayDenyPolicyRequest(binding relayHostBinding, clock func() time.Time) (relayDenyPolicyRequest, error) {
	now := clock().UnixMilli()
	if now <= 0 || now > relayHostSafeInteger-relayHostObservationMaxMillis {
		return relayDenyPolicyRequest{}, errRelayDenyPolicyWire
	}
	nonce, err := randomHex(32)
	if err != nil {
		return relayDenyPolicyRequest{}, err
	}
	return relayDenyPolicyRequest{relayHostBinding: binding, Version: relayDenyPolicyVersion, Nonce: nonce,
		IssuedAtMS: now, ExpiresAtMS: now + relayHostObservationMaxMillis,
		deadline: time.Now().Add(relayHostObservationMaxMillis * time.Millisecond)}, nil
}

// Verify the deployed Manager's authenticated "unavailable" response. This
// is compatibility evidence only and deliberately cannot authorize reset.
type relayDenyPolicyCapability struct {
	Available    bool
	PolicyDigest string
	observation  verifiedRelayHostObservation
}

func queryRelayDenyPolicyCapability(ctx context.Context, binding relayHostBinding, head relayHostAuthorityHead,
	secret [32]byte, clock func() time.Time, exchange exchangeRelayDenyPolicy,
) (relayDenyPolicyCapability, error) {
	denied := relayDenyPolicyCapability{}
	if !binding.valid() || !head.valid() || secret == [32]byte{} || clock == nil || exchange == nil || ctx.Err() != nil {
		return denied, errRelayDenyPolicyWire
	}
	request, err := newRelayDenyPolicyRequest(binding, clock)
	if err != nil {
		return denied, err
	}
	fields := appendRelayDenyHead(request.fields(), head)
	mac, err := relayDenyPolicyMAC(secret, relayDenyPolicyDiscovery, "request", fields)
	if err != nil {
		return denied, err
	}
	request.MAC = hex.EncodeToString(mac)
	body := struct {
		relayDenyPolicyRequest
		Head relayHostAuthorityHead `json:"head"`
	}{request, head}
	reply, err := callRelayDenyPolicy(ctx, request, relayDenyPolicyDiscovery, body, clock, exchange)
	if err != nil {
		return denied, err
	}
	object, err := decodeRelayDenyPolicyObject(reply, "version", "status", "mac")
	if err != nil {
		object, err = decodeRelayDenyPolicyObject(reply, "version", "status", "policyDigest", "mac")
		if err != nil {
			return denied, err
		}
	}
	var status string
	if !bytes.Equal(object["version"], []byte("1")) || json.Unmarshal(object["status"], &status) != nil {
		return denied, errRelayDenyPolicyWire
	}
	switch status {
	case relayDenyPolicyUnavailable:
		if object["policyDigest"] != nil {
			return denied, errRelayDenyPolicyWire
		}
	case relayDenyPolicyAvailable:
		if json.Unmarshal(object["policyDigest"], &denied.PolicyDigest) != nil ||
			!validHexID(denied.PolicyDigest, 64) {
			return relayDenyPolicyCapability{}, errRelayDenyPolicyWire
		}
		denied.Available = true
		fields = append(fields, status, denied.PolicyDigest)
	default:
		return relayDenyPolicyCapability{}, errRelayDenyPolicyWire
	}
	if !denied.Available {
		fields = append(fields, status)
	}
	if err := verifyRelayDenyPolicyMAC(secret, relayDenyPolicyDiscovery, fields, object["mac"]); err != nil {
		return relayDenyPolicyCapability{}, err
	}
	if !request.current(ctx, clock) {
		return relayDenyPolicyCapability{}, errRelayDenyPolicyWire
	}
	if denied.Available {
		denied.observation = verifiedRelayHostObservation{binding: binding, head: head,
			issuedAtMS: request.IssuedAtMS, expiresAtMS: request.ExpiresAtMS, deadline: request.deadline}
	}
	return denied, nil
}

// Legacy deployment evidence remains explicit; an available v3 answer must
// never be silently accepted by a caller that cannot enforce the v3 protocol.
func verifyUnavailableRelayDenyPolicyBridge(ctx context.Context, binding relayHostBinding, head relayHostAuthorityHead,
	secret [32]byte, clock func() time.Time, exchange exchangeRelayDenyPolicy,
) error {
	result, err := queryRelayDenyPolicyCapability(ctx, binding, head, secret, clock, exchange)
	if err != nil || result.Available {
		return errRelayDenyPolicyWire
	}
	return nil
}

// The plan must come from the independent stopped Manager, never from the
// writable Server volume. The old and target snapshots are scoped to one
// stable Relay. Merely verifying pages grants no reset permit.
type relayDenyPolicyResetPlan struct {
	Binding      relayHostBinding
	Previous     relaypolicy.FriendCodeScope
	PreviousHead relayHostAuthorityHead
	Head         relayHostAuthorityHead
	WorkerNonce  string
	PolicyDigest string
	Protocol     int // zero retains the v3 test/legacy contract
}

func (plan relayDenyPolicyResetPlan) protocol() int {
	if plan.Protocol == 0 {
		return 3
	}
	return plan.Protocol
}

func (plan relayDenyPolicyResetPlan) normalized() relayDenyPolicyResetPlan {
	plan.Protocol = plan.protocol()
	return plan
}

func (plan relayDenyPolicyResetPlan) valid() bool {
	return plan.Binding.valid() && plan.Previous.RelayID == plan.Binding.RelayID &&
		(plan.protocol() == 3 || plan.protocol() == 4 || plan.protocol() == 5 || plan.protocol() == 6) &&
		validHexID(plan.Previous.GenerationID, 64) && plan.Previous.GenerationID != plan.Binding.Generation &&
		plan.PreviousHead.valid() && plan.Head.valid() && plan.Head.Revision == 1 &&
		plan.Head.Operation != plan.PreviousHead.Operation && validHexID(plan.WorkerNonce, 64) && validHexID(plan.PolicyDigest, 64)
}

type relayDenyPolicyRow struct {
	ProfileID   string
	Banned      bool
	Revision    int64
	ChangedAtMS int64
}

type verifiedRelayDenyPolicyProjection struct {
	plan relayDenyPolicyResetPlan
	rows []relayDenyPolicyRow
}

type relayDenyPolicyPageRequest struct {
	relayDenyPolicyRequest
	PreviousGeneration string                 `json:"previousGeneration"`
	PreviousHead       relayHostAuthorityHead `json:"previousHead"`
	Head               relayHostAuthorityHead `json:"head"`
	WorkerNonce        string                 `json:"workerNonce"`
	PolicyDigest       string                 `json:"policyDigest"`
	AfterProfileID     *string                `json:"afterProfileId"`
}

func readRelayDenyPolicyProjection(ctx context.Context, plan relayDenyPolicyResetPlan, secret [32]byte,
	maxRows int, clock func() time.Time, exchange exchangeRelayDenyPolicy,
) (verifiedRelayDenyPolicyProjection, error) {
	var denied verifiedRelayDenyPolicyProjection
	_, bounded := ctx.Deadline()
	if !bounded || ctx.Err() != nil || !plan.valid() || secret == [32]byte{} || clock == nil || exchange == nil ||
		maxRows < 1 || maxRows > relayStartupMaxAuthorityRows {
		return denied, errRelayDenyPolicyWire
	}
	rows := make([]relayDenyPolicyRow, 0)
	digest := sha256.New()
	digest.Write([]byte("["))
	var after string
	for {
		page, canonical, next, err := fetchRelayDenyPolicyPage(ctx, plan, after, secret, clock, exchange)
		if err != nil {
			return denied, err
		}
		if len(page) > maxRows-len(rows) || len(page) == 0 && after != "" {
			return denied, errRelayDenyPolicyWire
		}
		if len(page) != 0 {
			if len(rows) != 0 {
				digest.Write([]byte(","))
			}
			digest.Write(canonical[1 : len(canonical)-1])
		}
		rows = append(rows, page...)
		if next == "" {
			break
		}
		if len(rows) == maxRows {
			return denied, errRelayDenyPolicyWire
		}
		after = next
	}
	digest.Write([]byte("]"))
	if ctx.Err() != nil || hex.EncodeToString(digest.Sum(nil)) != plan.PolicyDigest {
		return denied, errRelayDenyPolicyWire
	}
	return verifiedRelayDenyPolicyProjection{plan: plan, rows: rows}, nil
}

func fetchRelayDenyPolicyPage(ctx context.Context, plan relayDenyPolicyResetPlan, after string, secret [32]byte,
	clock func() time.Time, exchange exchangeRelayDenyPolicy,
) ([]relayDenyPolicyRow, []byte, string, error) {
	request, err := newRelayDenyPolicyRequest(plan.Binding, clock)
	if err != nil {
		return nil, nil, "", err
	}
	fields := append(request.fields(), plan.PolicyDigest, plan.Previous.GenerationID)
	fields = appendRelayDenyHead(fields, plan.PreviousHead)
	fields = appendRelayDenyHead(fields, plan.Head)
	fields = append(fields, plan.WorkerNonce, after)
	mac, err := relayDenyPolicyMAC(secret, relayDenyPolicyResetPage, "request", fields)
	if err != nil {
		return nil, nil, "", err
	}
	request.MAC = hex.EncodeToString(mac)
	body := relayDenyPolicyPageRequest{relayDenyPolicyRequest: request, PreviousGeneration: plan.Previous.GenerationID,
		PreviousHead: plan.PreviousHead, Head: plan.Head, WorkerNonce: plan.WorkerNonce, PolicyDigest: plan.PolicyDigest}
	if after != "" {
		body.AfterProfileID = &after
	}
	reply, err := callRelayDenyPolicy(ctx, request, relayDenyPolicyResetPage, body, clock, exchange)
	if err != nil {
		return nil, nil, "", err
	}
	object, err := decodeRelayDenyPolicyObject(reply, "version", "rows", "nextAfterProfileId", "mac")
	if err != nil || !bytes.Equal(object["version"], []byte("1")) {
		return nil, nil, "", errRelayDenyPolicyWire
	}
	rows, canonical, err := decodeRelayDenyPolicyRows(object["rows"], after)
	if err != nil {
		return nil, nil, "", err
	}
	var next string
	if !bytes.Equal(object["nextAfterProfileId"], []byte("null")) {
		if json.Unmarshal(object["nextAfterProfileId"], &next) != nil || len(rows) != relayDenyPolicyPageSize ||
			next != rows[len(rows)-1].ProfileID {
			return nil, nil, "", errRelayDenyPolicyWire
		}
	}
	if err := verifyRelayDenyPolicyMAC(secret, relayDenyPolicyResetPage, append(fields, next, string(canonical)), object["mac"]); err != nil {
		return nil, nil, "", err
	}
	if !request.current(ctx, clock) {
		return nil, nil, "", errRelayDenyPolicyWire
	}
	return rows, canonical, next, nil
}

func (request relayDenyPolicyRequest) current(ctx context.Context, clock func() time.Time) bool {
	now := clock().UnixMilli()
	return now >= request.IssuedAtMS && now < request.ExpiresAtMS && ctx.Err() == nil && time.Now().Before(request.deadline)
}

func callRelayDenyPolicy(ctx context.Context, request relayDenyPolicyRequest, operation string, body any,
	clock func() time.Time, exchange exchangeRelayDenyPolicy,
) ([]byte, error) {
	started := clock().UnixMilli()
	if started < request.IssuedAtMS || started >= request.ExpiresAtMS || ctx.Err() != nil || !time.Now().Before(request.deadline) {
		return nil, errRelayDenyPolicyWire
	}
	callCtx, cancel := context.WithDeadline(ctx, request.deadline)
	defer cancel()
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	wire, err := json.Marshal(relayResetWorkerFrame{Operation: operation, Request: encoded})
	if err != nil || len(wire) >= relayResetWorkerLimit {
		return nil, errRelayDenyPolicyWire
	}
	reply, err := exchange(callCtx, wire)
	if err != nil {
		return nil, err
	}
	after := clock().UnixMilli()
	if callCtx.Err() != nil || after < started || after >= request.ExpiresAtMS {
		return nil, errRelayDenyPolicyWire
	}
	return reply, nil
}

func relayDenyPolicyMAC(secret [32]byte, operation, kind string, fields []string) ([]byte, error) {
	domain := relayDenyPolicyDomainPrefix + operation + "-" + kind + "-v1"
	return relayHostMAC(secret, append([]string{domain}, fields...)...)
}

func verifyRelayDenyPolicyMAC(secret [32]byte, operation string, fields []string, value json.RawMessage) error {
	var encoded string
	if json.Unmarshal(value, &encoded) != nil || !validHexID(encoded, 64) {
		return errRelayDenyPolicyWire
	}
	proof, err := hex.DecodeString(encoded)
	if err != nil {
		return errRelayDenyPolicyWire
	}
	want, err := relayDenyPolicyMAC(secret, operation, "response", fields)
	if err != nil || !hmac.Equal(proof, want) {
		return errRelayDenyPolicyWire
	}
	return nil
}

func decodeRelayDenyPolicyObject(data []byte, fields ...string) (map[string]json.RawMessage, error) {
	if len(data) == 0 || len(data) >= relayResetWorkerLimit || !utf8.Valid(data) {
		return nil, errRelayDenyPolicyWire
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return nil, errRelayDenyPolicyWire
	}
	object := make(map[string]json.RawMessage, len(fields))
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		var value json.RawMessage
		if err != nil || !ok || object[key] != nil || len(object) >= len(fields) || decoder.Decode(&value) != nil {
			return nil, errRelayDenyPolicyWire
		}
		object[key] = value
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') || len(object) != len(fields) {
		return nil, errRelayDenyPolicyWire
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errRelayDenyPolicyWire
	}
	for _, field := range fields {
		if object[field] == nil {
			return nil, errRelayDenyPolicyWire
		}
	}
	return object, nil
}

func decodeRelayDenyPolicyRows(data json.RawMessage, after string) ([]relayDenyPolicyRow, []byte, error) {
	var encoded []json.RawMessage
	if json.Unmarshal(data, &encoded) != nil || encoded == nil || len(encoded) > relayDenyPolicyPageSize {
		return nil, nil, errRelayDenyPolicyWire
	}
	rows := make([]relayDenyPolicyRow, 0, len(encoded))
	var canonical bytes.Buffer
	canonical.WriteByte('[')
	for _, value := range encoded {
		var row relayDenyPolicyRow
		var cells []json.RawMessage
		if json.Unmarshal(value, &cells) != nil || len(cells) != 4 ||
			json.Unmarshal(cells[0], &row.ProfileID) != nil || !validHexID(row.ProfileID, 64) || row.ProfileID <= after ||
			json.Unmarshal(cells[1], &row.Banned) != nil || !bytes.Equal(cells[1], []byte(strconv.FormatBool(row.Banned))) ||
			json.Unmarshal(cells[2], &row.Revision) != nil || row.Revision <= 0 || row.Revision > relayHostSafeInteger ||
			json.Unmarshal(cells[3], &row.ChangedAtMS) != nil || row.ChangedAtMS <= 0 || row.ChangedAtMS > relayHostSafeInteger {
			return nil, nil, errRelayDenyPolicyWire
		}
		projection, err := json.Marshal([4]any{row.ProfileID, row.Banned, row.Revision, row.ChangedAtMS})
		if err != nil {
			return nil, nil, err
		}
		if len(rows) != 0 {
			canonical.WriteByte(',')
		}
		canonical.Write(projection)
		rows = append(rows, row)
		after = row.ProfileID
	}
	canonical.WriteByte(']')
	return rows, canonical.Bytes(), nil
}
