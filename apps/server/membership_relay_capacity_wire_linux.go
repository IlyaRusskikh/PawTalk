//go:build linux

package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// Host capacity wire client used by the installed Relay startup path.
// Its ephemeral socket key is separate from the Host H/P/M record MAC key.
const (
	relayCapacityNeutralMount              = "/run/pawtalk/relay-capacity"
	relayCapacityNeutralFrameLimit         = 4096
	relayCapacityNeutralCallLimit          = 5 * time.Second
	relayCapacityNeutralRequestDomain      = "pawtalk/relay-capacity/control-request/v1"
	relayCapacityNeutralResponseDomain     = "pawtalk/relay-capacity/control-response/v1"
	relayCapacityNeutralObservationDomain  = "pawtalk/relay-capacity/observation-request/v1"
	relayCapacityNeutralQualifiedDomain    = "pawtalk/relay-capacity/qualified-request/v1"
	relayCapacityNeutralBootstrapDomain    = "pawtalk/relay-capacity/bootstrap-request/v1"
	relayCapacityNeutralSchemaDomain       = "pawtalk/relay-capacity/schema-request/v1"
	relayCapacityNeutralOperatorPlanDomain = "pawtalk/relay-capacity/operator-plan-request/v1"
	relayCapacityNeutralIntakePauseDomain  = "pawtalk/relay-capacity/intake-pause-request/v1"
	relayCapacityNeutralRestartFDomain     = "pawtalk/relay-capacity/restart-f-request/v1"
)

var errRelayCapacityNeutral = errors.New("unqualified neutral Relay capacity channel")
var relayCapacityNeutralRequestFields = []string{"wireVersion", "kind", "runtimeInstanceID", "requestNonce", "commandRevision", "commandDigest", "sessionNonce", "operationID", "state", "mac"}
var relayCapacityNeutralResponseFields = []string{"wireVersion", "kind", "runtimeInstanceID", "requestNonce", "commandRevision", "commandDigest", "sessionNonce", "operationID", "state", "command", "mac"}
var relayCapacityNeutralProofResponseFields = []string{"wireVersion", "kind", "runtimeInstanceID", "requestNonce", "commandRevision", "commandDigest", "sessionNonce", "operationID", "state", "command", "proof", "mac"}
var relayCapacityNeutralOperatorPlanResponseFields = []string{"wireVersion", "kind", "runtimeInstanceID", "requestNonce", "commandRevision", "commandDigest", "sessionNonce", "operationID", "state", "command", "operatorPlan", "operatorPlanDigest", "policyDigest", "mac"}
var relayCapacityNeutralIntakePauseResponseFields = []string{"wireVersion", "kind", "runtimeInstanceID", "requestNonce", "commandRevision", "commandDigest", "sessionNonce", "operationID", "state", "command", "pausedIngress", "fDigest", "sDigest", "cDigest", "policyDigest", "mac"}
var relayCapacityNeutralRestartFResponseFields = []string{"wireVersion", "kind", "runtimeInstanceID", "requestNonce", "commandRevision", "commandDigest", "sessionNonce", "operationID", "state", "command", "restart", "mac"}
var relayCapacityNeutralChallengeResponseFields = []string{"wireVersion", "kind", "runtimeInstanceID", "requestNonce", "commandRevision", "commandDigest", "sessionNonce", "operationID", "state", "command", "observationNonce", "observationScope", "mac"}
var relayCapacityNeutralSchemaResponseFields = []string{"wireVersion", "kind", "runtimeInstanceID", "sessionNonce", "requestNonce", "operationID", "state", "fRevision", "fOperation", "fDigest", "ddlDigest", "preparedDigest", "recordDigest", "mac"}

type relayCapacityNeutralClient struct {
	socket      string
	key         [32]byte
	runtime     string
	session     string
	composeHost bool
}

func newRelayCapacityNeutralClient(socketPath string, transportKey [32]byte, runtimeInstanceID, sessionNonce string) (*relayCapacityNeutralClient, error) {
	if !filepath.IsAbs(socketPath) || transportKey == [32]byte{} ||
		!relayCapacityHex(runtimeInstanceID, false) || !relayCapacityHex(sessionNonce, false) {
		return nil, errRelayCapacityNeutral
	}
	return &relayCapacityNeutralClient{socket: socketPath, key: transportKey, runtime: runtimeInstanceID, session: sessionNonce}, nil
}

// loadRelayCapacityNeutralClient checks a Host-owned mount. Installed Compose
// startup additionally requires a read-only mount and the exact root peer.
// This loads only the short-lived transport secret, never a Host policy MAC key.
func loadRelayCapacityNeutralClient(mount, runtimeInstanceID, sessionNonce string) (*relayCapacityNeutralClient, error) {
	if !relayCapacityHex(runtimeInstanceID, false) || !relayCapacityHex(sessionNonce, false) {
		return nil, errRelayCapacityNeutral
	}
	socket, key, err := readRelayCapacityNeutralMount(mount)
	if err != nil {
		return nil, err
	}
	return newRelayCapacityNeutralClient(socket, key, runtimeInstanceID, sessionNonce)
}

func readRelayCapacityNeutralMount(mount string) (string, [32]byte, error) {
	if !filepath.IsAbs(mount) || filepath.Clean(mount) != mount {
		return "", [32]byte{}, errRelayCapacityNeutral
	}
	fd, err := unix.Open(mount, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", [32]byte{}, errRelayCapacityNeutral
	}
	defer unix.Close(fd)
	var directory unix.Stat_t
	if unix.Fstat(fd, &directory) != nil || directory.Mode&unix.S_IFMT != unix.S_IFDIR ||
		directory.Uid != 0 || directory.Gid != 65532 || directory.Mode&0777 != 0750 {
		return "", [32]byte{}, errRelayCapacityNeutral
	}
	keyFD, err := unix.Openat(fd, "runtime.key", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", [32]byte{}, errRelayCapacityNeutral
	}
	file := os.NewFile(uintptr(keyFD), "runtime.key")
	defer file.Close()
	var keyInfo unix.Stat_t
	if unix.Fstat(keyFD, &keyInfo) != nil || keyInfo.Mode&unix.S_IFMT != unix.S_IFREG ||
		keyInfo.Uid != 0 || keyInfo.Gid != 65532 || keyInfo.Mode&0777 != 0640 || keyInfo.Nlink != 1 || keyInfo.Size != 32 {
		return "", [32]byte{}, errRelayCapacityNeutral
	}
	var key [32]byte
	if _, err := io.ReadFull(file, key[:]); err != nil {
		return "", [32]byte{}, errRelayCapacityNeutral
	}
	var endpoint unix.Stat_t
	if unix.Fstatat(fd, "capacity.sock", &endpoint, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		endpoint.Mode&unix.S_IFMT != unix.S_IFSOCK || endpoint.Uid != 0 ||
		endpoint.Gid != 65532 || endpoint.Mode&0777 != 0660 {
		return "", [32]byte{}, errRelayCapacityNeutral
	}
	return filepath.Join(mount, "capacity.sock"), key, nil
}

func relayCapacityNeutralSigned(payload map[string]any, key [32]byte, domain string) (map[string]any, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	signed := make(map[string]any, len(payload)+1)
	for name, value := range payload {
		signed[name] = value
	}
	signed["mac"] = hex.EncodeToString(relayCapacityMAC(key, domain, raw))
	return signed, nil
}

func relayCapacityNeutralVerify(record map[string]any, key [32]byte) error {
	fields := relayCapacityNeutralResponseFields
	if relayCapacityString(record, "kind") == "PROOF" {
		fields = relayCapacityNeutralProofResponseFields
	} else if relayCapacityString(record, "kind") == "OPERATOR_PLAN" {
		fields = relayCapacityNeutralOperatorPlanResponseFields
	} else if relayCapacityString(record, "kind") == "INTAKE_PAUSE" {
		fields = relayCapacityNeutralIntakePauseResponseFields
	} else if relayCapacityString(record, "kind") == "RESTART_F" {
		fields = relayCapacityNeutralRestartFResponseFields
	} else if relayCapacityString(record, "kind") == "CHALLENGE" {
		fields = relayCapacityNeutralChallengeResponseFields
	} else if relayCapacityString(record, "kind") == "SCHEMA_PREPARED" ||
		relayCapacityString(record, "kind") == "SCHEMA_CONFIRMED" {
		fields = relayCapacityNeutralSchemaResponseFields
	}
	if !relayCapacityFields(record, fields) {
		return errRelayCapacityNeutral
	}
	provided, err := hex.DecodeString(relayCapacityString(record, "mac"))
	if err != nil || len(provided) != 32 || !relayCapacityHex(relayCapacityString(record, "mac"), false) {
		return errRelayCapacityNeutral
	}
	payload, err := relayCapacityPayload(record, "mac")
	if err != nil || !hmac.Equal(provided, relayCapacityMAC(key, relayCapacityNeutralResponseDomain, payload)) {
		return errRelayCapacityNeutral
	}
	return nil
}

// getCapacity fetches one Host-attested content snapshot for an exact OPEN C.
// The transport authenticates the current Host response and fresh nonce first;
// the proof codec then checks links and S continuity. This does not persist S,
// authorize OPEN, or qualify the Host's independent P/H/M/F records by itself.
func (client *relayCapacityNeutralClient) getCapacity(ctx context.Context, command *relayCapacityCommand,
	localF relayHostAuthorityHead, priorProjection []byte, clock func() time.Time) (*relayCapacityProofContent, error) {
	// Kept for isolated proof-codec fixtures. A real Host rejects GET without
	// one-use observation evidence; managed composition uses observedHost.
	return client.getCapacityRequest(ctx, command, localF, priorProjection, clock, "", nil, false)
}

func (client *relayCapacityNeutralClient) getCapacityWithObservation(ctx context.Context,
	command *relayCapacityCommand, localF relayHostAuthorityHead, priorProjection []byte,
	clock func() time.Time, observationNonce string, observation map[string]any) (*relayCapacityProofContent, error) {
	if !relayCapacityHex(observationNonce, false) ||
		!relayCapacityFields(observation, []string{"scope", "f", "s", "c", "brokerBudgets"}) {
		return nil, errRelayCapacityNeutral
	}
	return client.getCapacityRequest(ctx, command, localF, priorProjection, clock, observationNonce, observation, false)
}

// bootstrapCapacity requests a Host proof for the single first S/C genesis.
// It uses a separate MAC domain and cannot be substituted for ordinary GET.
func (client *relayCapacityNeutralClient) bootstrapCapacity(ctx context.Context,
	command *relayCapacityCommand, localF relayHostAuthorityHead, clock func() time.Time,
	observationNonce string, observation map[string]any) (*relayCapacityProofContent, error) {
	if command == nil || !relayCapacityHex(observationNonce, false) ||
		!relayCapacityFields(observation, []string{"scope", "f", "s", "c", "brokerBudgets"}) ||
		observation["s"] != nil || observation["c"] != nil ||
		relayCapacityString(command.record, "capacityRevision") != "1" {
		return nil, errRelayCapacityNeutral
	}
	return client.getCapacityRequest(ctx, command, localF, nil, clock, observationNonce, observation, true)
}

// getOperatorPlan returns a Host-scoped v2 operator choice. The transport MAC
// authenticates the exact response; the caller must also hold a qualified
// GET_CAPACITY proof for the same current OPEN command and policy digest.
func (client *relayCapacityNeutralClient) getOperatorPlan(ctx context.Context,
	command *relayCapacityCommand, proof *relayCapacityProofContent,
	observationNonce string, observation map[string]any) (map[string]any, error) {
	if client == nil || command == nil || proof == nil || ctx == nil || ctx.Err() != nil ||
		!relayCapacityHex(observationNonce, false) ||
		!relayCapacityFields(observation, []string{"scope", "f", "s", "c", "brokerBudgets"}) ||
		relayCapacityString(proof.record, "minimumRelayCapacityProtocol") != "2" ||
		relayCapacityString(proof.record, "policyDigest") != relayCapacityString(command.record, "policyDigest") ||
		relayCapacityString(command.record, "desiredState") != "OPEN" ||
		relayCapacityString(command.record, "runtimeInstanceID") != client.runtime ||
		relayCapacityString(command.record, "sessionNonce") != client.session {
		return nil, errRelayCapacityNeutral
	}
	response, err := client.exchangeDomain(ctx, map[string]any{
		"kind": "GET_OPERATOR_PLAN", "commandRevision": relayCapacityString(command.record, "commandRevision"),
		"commandDigest": command.digest, "operationID": relayCapacityString(command.record, "operationID"),
		"state": "OPEN", "observationNonce": observationNonce, "observation": observation,
	}, relayCapacityNeutralOperatorPlanDomain)
	if err != nil || relayCapacityString(response, "kind") != "OPERATOR_PLAN" ||
		relayCapacityString(response, "commandRevision") != relayCapacityString(command.record, "commandRevision") ||
		relayCapacityString(response, "commandDigest") != command.digest ||
		relayCapacityString(response, "operationID") != relayCapacityString(command.record, "operationID") ||
		relayCapacityString(response, "sessionNonce") != client.session ||
		relayCapacityString(response, "state") != "OPEN" ||
		relayCapacityString(response, "policyDigest") != relayCapacityString(proof.record, "policyDigest") {
		return nil, errRelayCapacityNeutral
	}
	empty, ok := response["command"].(map[string]any)
	if !ok || len(empty) != 0 {
		return nil, errRelayCapacityNeutral
	}
	plan, ok := response["operatorPlan"].(map[string]any)
	if !ok {
		return nil, errRelayCapacityNeutral
	}
	limits := proof.limits
	if err := validateRelayCapacityOperatorPlan(plan, limits); err != nil {
		return nil, errRelayCapacityNeutral
	}
	budgets, ok := observation["brokerBudgets"].(map[string]any)
	if !ok || relayCapacityString(budgets, "state") != "PINNED" {
		return nil, errRelayCapacityNeutral
	}
	budgetRaw, err := json.Marshal(budgets)
	if err != nil || relayCapacityString(plan, "brokerBudgetDigest") !=
		relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", budgetRaw) {
		return nil, errRelayCapacityNeutral
	}
	raw, err := json.Marshal(plan)
	if err != nil || relayCapacityString(response, "operatorPlanDigest") !=
		relayCapacityDigest("pawtalk/relay-capacity/operator-plan/v1", raw) {
		return nil, errRelayCapacityNeutral
	}
	return plan, nil
}

// getIntakePause asks the exact Host to attest the current supervised intake
// state. Its response is never cached: checkpoint capture also checks the
// Server's own paused ingress under the local effect fence.
func (client *relayCapacityNeutralClient) getIntakePause(ctx context.Context,
	command *relayCapacityCommand, observationNonce string, observation map[string]any) error {
	if client == nil || command == nil || ctx == nil || ctx.Err() != nil ||
		!relayCapacityHex(observationNonce, false) ||
		!relayCapacityFields(observation, []string{"scope", "f", "s", "c", "brokerBudgets"}) ||
		relayCapacityString(command.record, "desiredState") != "OPEN" ||
		relayCapacityString(command.record, "runtimeInstanceID") != client.runtime ||
		relayCapacityString(command.record, "sessionNonce") != client.session {
		return errRelayCapacityNeutral
	}
	f, fok := observation["f"].(map[string]any)
	s, sok := observation["s"].(map[string]any)
	c, cok := observation["c"].(map[string]any)
	if !fok || !sok || !cok ||
		relayCapacityString(f, "digest") != relayCapacityString(command.record, "hostAuthorityHead") ||
		relayCapacityString(c, "commandDigest") != command.digest ||
		relayCapacityString(s, "policyDigest") != relayCapacityString(command.record, "policyDigest") {
		return errRelayCapacityNeutral
	}
	response, err := client.exchangeDomain(ctx, map[string]any{
		"kind": "GET_INTAKE_PAUSE", "commandRevision": relayCapacityString(command.record, "commandRevision"),
		"commandDigest": command.digest, "operationID": relayCapacityString(command.record, "operationID"),
		"state": "OPEN", "observationNonce": observationNonce, "observation": observation,
	}, relayCapacityNeutralIntakePauseDomain)
	if err != nil || relayCapacityString(response, "kind") != "INTAKE_PAUSE" ||
		relayCapacityString(response, "commandRevision") != relayCapacityString(command.record, "commandRevision") ||
		relayCapacityString(response, "commandDigest") != command.digest ||
		relayCapacityString(response, "operationID") != relayCapacityString(command.record, "operationID") ||
		relayCapacityString(response, "sessionNonce") != client.session ||
		relayCapacityString(response, "state") != "OPEN" ||
		relayCapacityString(response, "pausedIngress") != "1" ||
		relayCapacityString(response, "fDigest") != relayCapacityString(f, "digest") ||
		relayCapacityString(response, "sDigest") != relayCapacityString(s, "capacityHeadDigest") ||
		relayCapacityString(response, "cDigest") != relayCapacityString(c, "commandDigest") ||
		relayCapacityString(response, "policyDigest") != relayCapacityString(s, "policyDigest") {
		return errRelayCapacityNeutral
	}
	empty, ok := response["command"].(map[string]any)
	if !ok || len(empty) != 0 {
		return errRelayCapacityNeutral
	}
	return nil
}

func (client *relayCapacityNeutralClient) getCapacityRequest(ctx context.Context, command *relayCapacityCommand,
	localF relayHostAuthorityHead, priorProjection []byte, clock func() time.Time,
	observationNonce string, observation map[string]any, bootstrap bool) (*relayCapacityProofContent, error) {
	if client == nil || command == nil || clock == nil {
		return nil, errRelayCapacityNeutral
	}
	commandRaw, err := json.Marshal(command.record)
	checked, checkErr := decodeRelayCapacityCommand(commandRaw)
	if checkErr != nil || checked.digest != command.digest || checked.revision != command.revision ||
		!localF.valid() ||
		relayCapacityString(command.record, "hostAuthorityHead") != localF.Digest ||
		relayCapacityString(command.record, "desiredState") != "OPEN" ||
		relayCapacityString(command.record, "runtimeInstanceID") != client.runtime ||
		relayCapacityString(command.record, "sessionNonce") != client.session {
		return nil, errRelayCapacityNeutral
	}
	request := map[string]any{
		"kind": "GET_CAPACITY", "commandRevision": relayCapacityString(command.record, "commandRevision"),
		"commandDigest": command.digest, "operationID": relayCapacityString(command.record, "operationID"),
		"state": "OPEN",
	}
	domain := relayCapacityNeutralRequestDomain
	if bootstrap {
		request["kind"] = "BOOTSTRAP_CAPACITY"
		domain = relayCapacityNeutralBootstrapDomain
	}
	if observation != nil {
		request["observationNonce"] = observationNonce
		request["observation"] = observation
		if !bootstrap {
			domain = relayCapacityNeutralQualifiedDomain
		}
	}
	response, err := client.exchangeDomain(ctx, request, domain)
	if err != nil || relayCapacityString(response, "kind") != "PROOF" ||
		relayCapacityString(response, "commandRevision") != relayCapacityString(command.record, "commandRevision") ||
		relayCapacityString(response, "commandDigest") != command.digest ||
		relayCapacityString(response, "sessionNonce") != client.session ||
		relayCapacityString(response, "operationID") != relayCapacityString(command.record, "operationID") ||
		relayCapacityString(response, "state") != "OPEN" {
		return nil, errRelayCapacityNeutral
	}
	empty, ok := response["command"].(map[string]any)
	if !ok || len(empty) != 0 {
		return nil, errRelayCapacityNeutral
	}
	proof, ok := response["proof"].(map[string]any)
	if !ok {
		return nil, errRelayCapacityNeutral
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	now := clock().UnixMilli()
	if now <= 0 {
		return nil, errRelayCapacityNeutral
	}
	qualified, err := decodeRelayCapacityProofContent(raw, command,
		relayCapacityString(response, "requestNonce"), priorProjection, uint64(now))
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	if relayCapacityString(qualified.record, "currentFRevision") != strconv.FormatInt(localF.Revision, 10) ||
		relayCapacityString(qualified.record, "currentFOperation") != localF.Operation ||
		relayCapacityString(qualified.record, "currentFHead") != localF.Digest {
		return nil, errRelayCapacityNeutral
	}
	return qualified, nil
}

func (client *relayCapacityNeutralClient) exchange(ctx context.Context, payload map[string]any) (map[string]any, error) {
	return client.exchangeDomain(ctx, payload, relayCapacityNeutralRequestDomain)
}

func (client *relayCapacityNeutralClient) exchangeDomain(ctx context.Context, payload map[string]any, domain string) (map[string]any, error) {
	if client == nil || client.key == [32]byte{} || ctx == nil || ctx.Err() != nil {
		return nil, errRelayCapacityNeutral
	}
	var requestNonce [32]byte
	if _, err := rand.Read(requestNonce[:]); err != nil {
		return nil, errRelayCapacityNeutral
	}
	nonce := hex.EncodeToString(requestNonce[:])
	payload["wireVersion"] = "1"
	payload["runtimeInstanceID"] = client.runtime
	payload["sessionNonce"] = client.session
	payload["requestNonce"] = nonce
	request, err := relayCapacityNeutralSigned(payload, client.key, domain)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(request)
	if err != nil || len(raw) == 0 || len(raw) > relayCapacityNeutralFrameLimit {
		return nil, errRelayCapacityNeutral
	}
	call, cancel := context.WithTimeout(ctx, relayCapacityNeutralCallLimit)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(call, "unix", client.socket)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	defer connection.Close()
	if client.composeHost {
		unixConnection, ok := connection.(*net.UnixConn)
		if !ok || !(relayHostUnixTransport{composeHost: true}).matchesPeer(unixConnection) {
			return nil, errRelayCapacityNeutral
		}
	}
	stopCancellation := context.AfterFunc(call, func() { _ = connection.Close() })
	defer stopCancellation()
	deadline, ok := call.Deadline()
	if !ok || connection.SetDeadline(deadline) != nil {
		return nil, errRelayCapacityNeutral
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	frame = append(frame, raw...)
	if written, err := connection.Write(frame); err != nil || written != len(frame) {
		return nil, errRelayCapacityNeutral
	}
	var header [4]byte
	if _, err := io.ReadFull(connection, header[:]); err != nil {
		return nil, errRelayCapacityNeutral
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > relayCapacityNeutralFrameLimit {
		return nil, errRelayCapacityNeutral
	}
	responseRaw := make([]byte, length)
	if _, err := io.ReadFull(connection, responseRaw); err != nil {
		return nil, errRelayCapacityNeutral
	}
	response, err := decodeRelayCapacityRecord(responseRaw)
	if err != nil || relayCapacityNeutralVerify(response, client.key) != nil ||
		relayCapacityString(response, "wireVersion") != "1" ||
		relayCapacityString(response, "runtimeInstanceID") != client.runtime ||
		relayCapacityString(response, "requestNonce") != nonce {
		return nil, errRelayCapacityNeutral
	}
	return response, nil
}

func (client *relayCapacityNeutralClient) poll(ctx context.Context) (*relayCapacityCommand, error) {
	response, err := client.exchange(ctx, map[string]any{
		"kind": "POLL", "commandRevision": "0", "commandDigest": relayCapacityZeroDigest,
		"operationID": relayCapacityZeroDigest, "state": "NONE",
	})
	if err != nil {
		return nil, err
	}
	kind := relayCapacityString(response, "kind")
	if kind == "IDLE" {
		command, ok := response["command"].(map[string]any)
		if !ok || len(command) != 0 || relayCapacityString(response, "commandRevision") != "0" ||
			relayCapacityString(response, "commandDigest") != relayCapacityZeroDigest ||
			relayCapacityString(response, "sessionNonce") != client.session ||
			relayCapacityString(response, "operationID") != relayCapacityZeroDigest ||
			relayCapacityString(response, "state") != "NONE" {
			return nil, errRelayCapacityNeutral
		}
		return nil, nil
	}
	if kind != "COMMAND" {
		return nil, errRelayCapacityNeutral
	}
	commandRecord, ok := response["command"].(map[string]any)
	if !ok || relayCapacityString(response, "sessionNonce") != client.session {
		return nil, errRelayCapacityNeutral
	}
	commandRaw, err := json.Marshal(commandRecord)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	command, err := decodeRelayCapacityCommand(commandRaw)
	if err != nil || relayCapacityString(command.record, "runtimeInstanceID") != client.runtime ||
		relayCapacityString(command.record, "sessionNonce") != client.session ||
		relayCapacityString(response, "commandDigest") != command.digest ||
		relayCapacityString(response, "commandRevision") != relayCapacityString(command.record, "commandRevision") ||
		relayCapacityString(response, "operationID") != relayCapacityString(command.record, "operationID") ||
		relayCapacityString(response, "state") != relayCapacityString(command.record, "desiredState") {
		return nil, errRelayCapacityNeutral
	}
	return command, nil
}

func (client *relayCapacityNeutralClient) acknowledgeDrained(ctx context.Context, command *relayCapacityCommand) error {
	if command == nil || relayCapacityString(command.record, "desiredState") != "DRAIN" ||
		relayCapacityString(command.record, "runtimeInstanceID") != client.runtime ||
		relayCapacityString(command.record, "sessionNonce") != client.session {
		return errRelayCapacityNeutral
	}
	response, err := client.exchange(ctx, map[string]any{
		"kind": "DRAINED", "commandRevision": relayCapacityString(command.record, "commandRevision"),
		"commandDigest": command.digest, "operationID": relayCapacityString(command.record, "operationID"),
		"state": "CLOSED",
	})
	if err != nil || relayCapacityString(response, "kind") != "ACCEPTED" ||
		relayCapacityString(response, "commandRevision") != relayCapacityString(command.record, "commandRevision") ||
		relayCapacityString(response, "commandDigest") != command.digest ||
		relayCapacityString(response, "sessionNonce") != client.session ||
		relayCapacityString(response, "operationID") != relayCapacityString(command.record, "operationID") ||
		relayCapacityString(response, "state") != "CLOSED" {
		return errRelayCapacityNeutral
	}
	result, ok := response["command"].(map[string]any)
	if !ok || len(result) != 0 {
		return errRelayCapacityNeutral
	}
	return nil
}
