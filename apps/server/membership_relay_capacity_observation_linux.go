//go:build linux

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// relayCapacityObservedHost is the only neutral-client composition that sends
// a fresh exact Server snapshot with each capacity proof request. Its store and
// scope are fixed at construction. Only the opt-in installed managed starter
// constructs it; the ordinary production entry point still selects no owner.
type relayCapacityObservedHost struct {
	client *relayCapacityNeutralClient
	store  *membershipStore
	scope  relaypolicy.FriendCodeScope
}

func newRelayCapacityObservedHost(client *relayCapacityNeutralClient, store *membershipStore,
	scope relaypolicy.FriendCodeScope) (*relayCapacityObservedHost, error) {
	if client == nil || store == nil || store.db == nil ||
		!validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) {
		return nil, errRelayCapacityNeutral
	}
	return &relayCapacityObservedHost{client: client, store: store, scope: scope}, nil
}

func (host *relayCapacityObservedHost) poll(ctx context.Context) (*relayCapacityCommand, error) {
	if host == nil {
		return nil, errRelayCapacityNeutral
	}
	return host.client.poll(ctx)
}

func (host *relayCapacityObservedHost) acknowledgeDrained(ctx context.Context, command *relayCapacityCommand) error {
	if host == nil {
		return errRelayCapacityNeutral
	}
	return host.client.acknowledgeDrained(ctx, command)
}

func (host *relayCapacityObservedHost) getCapacity(ctx context.Context, command *relayCapacityCommand,
	localF relayHostAuthorityHead, priorProjection []byte, clock func() time.Time) (*relayCapacityProofContent, error) {
	if host == nil || host.client == nil || host.store == nil || len(priorProjection) == 0 {
		// The first S genesis requires a separate Host-witnessed initializer.
		return nil, errRelayCapacityNeutral
	}
	nonce, observation, err := host.client.currentObservation(ctx, host.store, host.scope)
	if err != nil {
		return nil, err
	}
	f := observation["f"].(map[string]any)
	if f["revision"] != strconv.FormatInt(localF.Revision, 10) ||
		f["operation"] != localF.Operation || f["digest"] != localF.Digest {
		return nil, errRelayCapacityNeutral
	}
	observedS, ok := observation["s"].(map[string]any)
	if !ok || observation["c"] == nil {
		return nil, errRelayCapacityNeutral
	}
	rawS, err := json.Marshal(observedS)
	if err != nil || !bytes.Equal(rawS, priorProjection) {
		return nil, errRelayCapacityNeutral
	}
	return host.client.getCapacityWithObservation(ctx, command, localF, priorProjection, clock, nonce, observation)
}

// bootstrapCapacity obtains an exact one-use Host proof for absent S/C. The
// caller must still qualify policy and commit the first projection with F in
// one SQLite transaction; this method never opens the Relay.
func (host *relayCapacityObservedHost) bootstrapCapacity(ctx context.Context, command *relayCapacityCommand,
	localF relayHostAuthorityHead, clock func() time.Time) (*relayCapacityProofContent, error) {
	if host == nil || host.client == nil || host.store == nil || command == nil ||
		relayCapacityString(command.record, "capacityRevision") != "1" {
		return nil, errRelayCapacityNeutral
	}
	nonce, observation, err := host.client.currentObservation(ctx, host.store, host.scope)
	if err != nil {
		return nil, err
	}
	f := observation["f"].(map[string]any)
	if f["revision"] != strconv.FormatInt(localF.Revision, 10) ||
		f["operation"] != localF.Operation || f["digest"] != localF.Digest ||
		observation["s"] != nil || observation["c"] != nil {
		return nil, errRelayCapacityNeutral
	}
	return host.client.bootstrapCapacity(ctx, command, localF, clock, nonce, observation)
}

// readRelayCapacityBrokerBudgetObservation verifies both physical budgets in
// the same SQLite snapshot as F. Partial rows cannot authorize a first policy.
func readRelayCapacityBrokerBudgetObservation(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope) (map[string]any, error) {
	var device relaypolicy.DeviceMailboxBrokerBudget
	deviceErr := tx.QueryRowContext(ctx, `SELECT stream_id,max_records,max_bytes,payload_overhead_bytes,marker_bytes
		FROM main.relay_device_mailbox_broker_budget WHERE relay_id=? AND generation_id=?`,
		scope.RelayID, scope.GenerationID).Scan(&device.StreamID, &device.MaxRecords, &device.MaxBytes,
		&device.PayloadOverheadBytes, &device.MarkerBytes)
	var first relaypolicy.FirstContactBrokerBudget
	firstErr := tx.QueryRowContext(ctx, `SELECT max_envelope_bytes,max_reserved_bytes,max_reservations,
		max_retained_reservations,resolutions FROM main.relay_first_contact_broker_budget
		WHERE relay_id=? AND generation_id=?`, scope.RelayID, scope.GenerationID).
		Scan(&first.MaxEnvelopeBytes, &first.MaxReservedBytes, &first.MaxReservations,
			&first.MaxRetainedReservations, &first.Resolutions)
	if (deviceErr != nil && !errors.Is(deviceErr, sql.ErrNoRows)) ||
		(firstErr != nil && !errors.Is(firstErr, sql.ErrNoRows)) ||
		(deviceErr == nil) != (firstErr == nil) {
		return nil, errRelayCapacityNeutral
	}
	if deviceErr != nil {
		return map[string]any{"state": "ABSENT"}, nil
	}
	devicePinned, deviceErr := relaypolicy.InspectDeviceMailboxBrokerBudget(ctx, tx, scope, device)
	firstPinned, firstErr := relaypolicy.InspectFirstContactBrokerBudget(ctx, tx, scope, first)
	if deviceErr != nil || firstErr != nil || !devicePinned || !firstPinned ||
		first.MaxEnvelopeBytes > relayBrokerEnvelopeCeiling ||
		first.MaxEnvelopeBytes > device.MaxBytes-device.PayloadOverheadBytes {
		return nil, errRelayCapacityNeutral
	}
	if _, _, err := first.Capacity(device.PayloadOverheadBytes, device.MarkerBytes); err != nil {
		return nil, errRelayCapacityNeutral
	}
	resolutions := "0"
	if first.Resolutions {
		resolutions = "1"
	}
	return map[string]any{"state": "PINNED", "device": map[string]any{
		"streamID": device.StreamID, "maxRecords": strconv.FormatInt(device.MaxRecords, 10),
		"maxBytes":             strconv.FormatInt(device.MaxBytes, 10),
		"payloadOverheadBytes": strconv.FormatInt(device.PayloadOverheadBytes, 10),
		"markerBytes":          strconv.FormatInt(device.MarkerBytes, 10)},
		"firstContact": map[string]any{
			"maxEnvelopeBytes":        strconv.FormatInt(first.MaxEnvelopeBytes, 10),
			"maxReservedBytes":        strconv.FormatInt(first.MaxReservedBytes, 10),
			"maxReservations":         strconv.FormatInt(first.MaxReservations, 10),
			"maxRetainedReservations": strconv.FormatInt(first.MaxRetainedReservations, 10),
			"resolutions":             resolutions}}, nil
}

// readRelayCapacityObservation reads exact F, budgets and S/C in one SQLite snapshot.
// A missing S row is represented explicitly; the Host decides whether its
// independent journal permits first genesis or requires quarantine.
func readRelayCapacityObservation(ctx context.Context, store *membershipStore,
	scope relaypolicy.FriendCodeScope) (map[string]any, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || store.db == nil ||
		!validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) {
		return nil, errRelayCapacityNeutral
	}
	transaction, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	defer transaction.Rollback()
	authority := relayAuthorityDatabase{db: store.db, scope: scope, maxRows: relayStartupMaxAuthorityRows}
	f, err := authority.current(ctx, transaction)
	if err != nil || !f.valid() {
		return nil, errRelayCapacityNeutral
	}
	brokerBudgets, err := readRelayCapacityBrokerBudgetObservation(ctx, transaction, scope)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	stored, exists, err := readRelayCapacityProjectionTx(ctx, transaction)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	var s, c any
	if exists {
		projection, err := decodeRelayCapacityProjection(stored.projection)
		if err != nil || relayCapacityString(projection, "relayID") != scope.RelayID ||
			relayCapacityString(projection, "relayGeneration") != scope.GenerationID {
			return nil, errRelayCapacityNeutral
		}
		command, err := decodeRelayCapacityCommand(stored.command)
		if err != nil || command.digest != stored.digest || command.revision != stored.revision {
			return nil, errRelayCapacityNeutral
		}
		s = projection
		c = map[string]any{"commandRevision": strconv.FormatUint(stored.revision, 10),
			"commandDigest": stored.digest, "command": command.record}
	}
	if err := transaction.Commit(); err != nil {
		return nil, errRelayCapacityNeutral
	}
	return map[string]any{"f": map[string]any{"revision": strconv.FormatInt(f.Revision, 10),
		"operation": f.Operation, "digest": f.Digest}, "s": s, "c": c,
		"brokerBudgets": brokerBudgets}, nil
}

// currentObservation reads a fresh Server snapshot after a Host challenge.
// The Host must issue one fresh challenge for this runtime/session and check
// its own durable C phase. Before first S, Server has no independently stored
// Host authority ID/epoch; the signed challenge is only a scope tag that Host
// must compare to its current installed identity. This RAM observation cannot
// authorize OPEN or prove that Server state remains frozen after this call.
func (client *relayCapacityNeutralClient) currentObservation(ctx context.Context, store *membershipStore,
	scope relaypolicy.FriendCodeScope) (string, map[string]any, error) {
	if client == nil || ctx == nil || ctx.Err() != nil {
		return "", nil, errRelayCapacityNeutral
	}
	base := map[string]any{"commandRevision": "0", "commandDigest": relayCapacityZeroDigest,
		"operationID": relayCapacityZeroDigest, "state": "NONE"}
	challengeRequest := map[string]any{"kind": "OBSERVE_CHALLENGE"}
	for key, value := range base {
		challengeRequest[key] = value
	}
	challenge, err := client.exchange(ctx, challengeRequest)
	if err != nil || relayCapacityString(challenge, "kind") != "CHALLENGE" ||
		relayCapacityString(challenge, "sessionNonce") != client.session ||
		relayCapacityString(challenge, "commandRevision") != "0" ||
		relayCapacityString(challenge, "commandDigest") != relayCapacityZeroDigest ||
		relayCapacityString(challenge, "operationID") != relayCapacityZeroDigest ||
		relayCapacityString(challenge, "state") != "NONE" ||
		!relayCapacityHex(relayCapacityString(challenge, "observationNonce"), false) {
		return "", nil, errRelayCapacityNeutral
	}
	if empty, ok := challenge["command"].(map[string]any); !ok || len(empty) != 0 {
		return "", nil, errRelayCapacityNeutral
	}
	observedScope, ok := challenge["observationScope"].(map[string]any)
	if !ok || !relayCapacityFields(observedScope, []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration"}) ||
		!relayCapacityHex(relayCapacityString(observedScope, "hostAuthorityID"), false) ||
		!relayCapacityHex(relayCapacityString(observedScope, "authorityEpoch"), false) ||
		relayCapacityString(observedScope, "relayID") != scope.RelayID ||
		relayCapacityString(observedScope, "relayGeneration") != scope.GenerationID {
		return "", nil, errRelayCapacityNeutral
	}
	observation, err := readRelayCapacityObservation(ctx, store, scope)
	if err != nil {
		return "", nil, err
	}
	if stored, ok := observation["s"].(map[string]any); ok {
		for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration"} {
			if stored[field] != observedScope[field] {
				return "", nil, errRelayCapacityNeutral
			}
		}
	}
	observation["scope"] = observedScope
	return relayCapacityString(challenge, "observationNonce"), observation, nil
}

func (client *relayCapacityNeutralClient) observeCurrent(ctx context.Context, store *membershipStore,
	scope relaypolicy.FriendCodeScope) error {
	nonce, observation, err := client.currentObservation(ctx, store, scope)
	if err != nil {
		return err
	}
	base := map[string]any{"commandRevision": "0", "commandDigest": relayCapacityZeroDigest,
		"operationID": relayCapacityZeroDigest, "state": "NONE"}
	request := map[string]any{"kind": "OBSERVE", "observationNonce": nonce,
		"observation": observation}
	for key, value := range base {
		request[key] = value
	}
	response, err := client.exchangeDomain(ctx, request, relayCapacityNeutralObservationDomain)
	if err != nil || relayCapacityString(response, "kind") != "OBSERVED" ||
		relayCapacityString(response, "sessionNonce") != client.session ||
		relayCapacityString(response, "commandRevision") != "0" ||
		relayCapacityString(response, "commandDigest") != relayCapacityZeroDigest ||
		relayCapacityString(response, "operationID") != relayCapacityZeroDigest ||
		relayCapacityString(response, "state") != "NONE" {
		return errRelayCapacityNeutral
	}
	if empty, ok := response["command"].(map[string]any); !ok || len(empty) != 0 {
		return errRelayCapacityNeutral
	}
	return nil
}
