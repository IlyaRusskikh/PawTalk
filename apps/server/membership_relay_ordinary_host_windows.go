package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayWindowsCapacityBusy = errors.New("Windows Relay Host capacity operation is in progress")

func waitRelayWindowsCapacityBusy(ctx context.Context) {
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

type relayWindowsOrdinaryAuthoritySession struct {
	client                         *relayWindowsCapacityClient
	binding                        relayHostBinding
	genesis                        string
	native                         bool
	disclosure                     *communityDisclosureLaunchPlan
	disclosureIssuerPublicKey      string
	friendDecisionIssuerPublicKey  string
	disclosureMigrationOperationID string
	disclosureScope                relayCommunityAuthorityScope
	secret                         [32]byte
	policyProof                    relayDenyPolicyCapability
}

type relayWindowsOrdinaryBootstrap struct {
	SchemaVersion                           string                         `json:"schemaVersion"`
	RuntimeInstanceID                       string                         `json:"runtimeInstanceID"`
	Binding                                 relayHostBinding               `json:"binding"`
	Genesis                                 string                         `json:"genesis"`
	Native                                  bool                           `json:"native,omitempty"`
	Secret                                  string                         `json:"secret"`
	CommunityDisclosure                     *communityDisclosureLaunchPlan `json:"communityDisclosure,omitempty"`
	CommunityDisclosureIssuerPublicKey      string                         `json:"communityDisclosureIssuerPublicKey,omitempty"`
	CommunityDisclosureMigrationOperationID string                         `json:"communityDisclosureMigrationOperationId,omitempty"`
	FriendDecisionIssuerPublicKey           string                         `json:"friendDecisionIssuerPublicKey,omitempty"`
}

func decodeRelayWindowsOrdinaryBootstrap(reply []byte, runtimeID string) (relayWindowsOrdinaryBootstrap, [32]byte, error) {
	var response relayWindowsOrdinaryBootstrap
	var secret [32]byte
	if len(reply) == 0 || len(reply) > relayWindowsFrameLimit ||
		json.Unmarshal(reply, &response) != nil ||
		!(response.SchemaVersion == "1" && !response.Native || response.SchemaVersion == "2" && response.Native) ||
		response.RuntimeInstanceID != runtimeID || !response.Binding.valid() ||
		(response.Native && response.Genesis != "") ||
		(response.Genesis != "" && !validHexID(response.Genesis, 64)) ||
		(response.CommunityDisclosure != nil && (!response.Native ||
			response.CommunityDisclosure.OperationID == nil ||
			!validHexID(*response.CommunityDisclosure.OperationID, 64) ||
			!response.CommunityDisclosure.Scope.valid() ||
			response.CommunityDisclosure.Scope.Project != response.Binding.Project ||
			response.CommunityDisclosure.Scope.RelayID != response.Binding.RelayID ||
			response.CommunityDisclosure.Scope.GenerationID != response.Binding.Generation)) ||
		(response.CommunityDisclosureIssuerPublicKey != "" && !response.Native) ||
		(response.FriendDecisionIssuerPublicKey != "" && !response.Native) ||
		(response.CommunityDisclosureMigrationOperationID != "" && (!response.Native ||
			!validHexID(response.CommunityDisclosureMigrationOperationID, 64) ||
			response.CommunityDisclosure != nil)) ||
		!validHexID(response.Secret, 64) {
		return relayWindowsOrdinaryBootstrap{}, [32]byte{}, errRelayHostObservationDenied
	}
	if response.CommunityDisclosureIssuerPublicKey != "" {
		if _, err := decodeFixed(response.CommunityDisclosureIssuerPublicKey, 32); err != nil {
			return relayWindowsOrdinaryBootstrap{}, [32]byte{}, errRelayHostObservationDenied
		}
	}
	if response.FriendDecisionIssuerPublicKey != "" {
		if _, err := decodeFixed(response.FriendDecisionIssuerPublicKey, 32); err != nil {
			return relayWindowsOrdinaryBootstrap{}, [32]byte{}, errRelayHostObservationDenied
		}
	}
	canonical, err := json.Marshal(response)
	if err != nil || !bytes.Equal(canonical, reply) {
		return relayWindowsOrdinaryBootstrap{}, [32]byte{}, errRelayHostObservationDenied
	}
	decoded, err := hex.DecodeString(response.Secret)
	if err != nil || len(decoded) != 32 {
		return relayWindowsOrdinaryBootstrap{}, [32]byte{}, errRelayHostObservationDenied
	}
	copy(secret[:], decoded)
	clear(decoded)
	if secret == [32]byte{} {
		return relayWindowsOrdinaryBootstrap{}, [32]byte{}, errRelayHostObservationDenied
	}
	return response, secret, nil
}

func (session *relayWindowsOrdinaryAuthoritySession) close() {
	if session != nil {
		clear(session.secret[:])
		session.policyProof = relayDenyPolicyCapability{}
		session.client.close()
	}
}

// The same pinned SCM service and protected Host discovery carry the existing
// signed authority contract. An explicit one-use operator genesis can install
// F before observation; this does not create S/C or qualify a Relay owner.
func openRelayWindowsOrdinaryAuthoritySession(ctx context.Context, root string) (*relayWindowsOrdinaryAuthoritySession, error) {
	client, err := openRelayWindowsCapacityClient(root)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			client.close()
		}
	}()
	request, _ := json.Marshal(struct {
		Operation         string `json:"operation"`
		RuntimeInstanceID string `json:"runtimeInstanceID"`
	}{"bootstrap", client.discovery.runtimeID})
	reply, err := client.exchangeFrame(ctx, request)
	if err != nil || !client.discovery.current() {
		return nil, errRelayHostObservationDenied
	}
	response, secret, err := decodeRelayWindowsOrdinaryBootstrap(reply, client.discovery.runtimeID)
	if err != nil {
		return nil, errRelayHostObservationDenied
	}
	session := &relayWindowsOrdinaryAuthoritySession{client: client, binding: response.Binding, genesis: response.Genesis,
		native: response.Native, disclosure: response.CommunityDisclosure,
		disclosureIssuerPublicKey:      response.CommunityDisclosureIssuerPublicKey,
		friendDecisionIssuerPublicKey:  response.FriendDecisionIssuerPublicKey,
		disclosureMigrationOperationID: response.CommunityDisclosureMigrationOperationID}
	session.secret = secret
	keep = true
	return session, nil
}

func (session *relayWindowsOrdinaryAuthoritySession) observe(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
	return session.exchange(ctx, "observe", request)
}

func (session *relayWindowsOrdinaryAuthoritySession) initializeGenesis(ctx context.Context, store *membershipStore) error {
	if session == nil || session.genesis == "" {
		return nil
	}
	return verifyOrInitializeRelayStartup(ctx, store, session.binding, session.genesis, session.secret,
		time.Now, session.observe, func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			return session.exchange(ctx, "genesis", request)
		})
}

func (session *relayWindowsOrdinaryAuthoritySession) exchangeDenyPolicy(ctx context.Context, request []byte) ([]byte, error) {
	if session == nil || session.client == nil || session.secret == [32]byte{} {
		return nil, errRelayDenyPolicyWire
	}
	reply, err := session.client.exchangeFrame(ctx, request)
	if errors.Is(err, errRelayWindowsCapacityWire) {
		return nil, fmt.Errorf("%w: %w", errRelayDenyPolicyTransport, err)
	}
	if err == nil && bytes.Equal(reply, []byte(`{"operation":"capacity-busy"}`)) {
		return nil, fmt.Errorf("%w: %w", errRelayDenyPolicyTransport, errRelayWindowsCapacityBusy)
	}
	return reply, err
}

// V2 observation identifies the established authority protocol. A Host that
// refuses it must return a fresh authenticated v3 capability matching the
// current SQL policy digest. Neither path opens DM or grants a Relay owner.
func (session *relayWindowsOrdinaryAuthoritySession) verifyOrdinaryAuthority(ctx context.Context,
	store *membershipStore) (bool, error) {
	if session == nil || store == nil {
		return false, errRelayHostObservationDenied
	}
	if err := verifyRelayStartupAuthority(ctx, store, session.binding, session.secret,
		time.Now, session.observe); err == nil {
		return false, nil
	}
	if err := session.verifyOrdinaryDenyPolicy(ctx, store); err != nil {
		return false, err
	}
	return true, nil
}

func (session *relayWindowsOrdinaryAuthoritySession) verifyOrdinaryDenyPolicy(ctx context.Context,
	store *membershipStore) error {
	if session == nil || store == nil || session.secret == [32]byte{} || !session.binding.valid() {
		return errRelayDenyPolicyWire
	}
	authority := startupRelayAuthority(store, session.binding)
	head, err := authority.readStartupHead(ctx)
	if err != nil {
		return err
	}
	capability, err := queryRelayDenyPolicyCapability(ctx, session.binding, head, session.secret,
		time.Now, session.exchangeDenyPolicy)
	if errors.Is(err, errRelayWindowsCapacityBusy) {
		return err
	}
	if err != nil || !capability.Available {
		return errRelayDenyPolicyWire
	}
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := authority.current(ctx, tx)
	if err != nil || current != head {
		return errRelayDenyPolicyWire
	}
	_, digest, err := readRelayDenyPolicyRows(ctx, tx, authority.maxRows)
	if err != nil || digest != capability.PolicyDigest ||
		!capability.observation.matches(session.binding, authority.scope, current, time.Now()) {
		return errRelayDenyPolicyWire
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// This proof is bound to the exact Host session, F and short deadline.
	// Cutover can reuse it while fresh; Host independently verifies current
	// policy and F before writing the negative legacy marker.
	session.policyProof = capability
	return nil
}

const relayWindowsCapacityObservationDomain = "pawtalk/windows/ordinary-capacity-observation/v1\x00"

func relayWindowsCapacityObservationMAC(secret [32]byte, nonce string, observation []byte) string {
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(relayWindowsCapacityObservationDomain))
	_, _ = mac.Write([]byte(nonce))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(observation)
	return hex.EncodeToString(mac.Sum(nil))
}

// readRelayWindowsCapacityObservation reads F and S/C in one read-only SQLite
// transaction. Missing S/C remains explicit and never authorizes genesis.
func readRelayWindowsCapacityObservation(ctx context.Context, store *membershipStore, binding relayHostBinding) ([]byte, error) {
	return readRelayWindowsCapacityObservationMode(ctx, store, binding, false)
}

// The proof variant reads broker budgets in the same SQLite snapshot as F/S/C.
// Ordinary schema observations retain the v2 format for the existing cutover.
func readRelayWindowsCapacityProofObservation(ctx context.Context, store *membershipStore,
	binding relayHostBinding) ([]byte, error) {
	return readRelayWindowsCapacityObservationMode(ctx, store, binding, true)
}

func readRelayWindowsCapacityObservationMode(ctx context.Context, store *membershipStore,
	binding relayHostBinding, withBudgets bool) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || store.db == nil || !binding.valid() {
		return nil, errRelayHostObservationDenied
	}
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, errRelayHostObservationDenied
	}
	defer tx.Rollback()
	authority := relayAuthorityDatabase{db: store.db, scope: scope, maxRows: relayStartupMaxAuthorityRows}
	f, err := authority.current(ctx, tx)
	if err != nil || !f.valid() {
		return nil, errRelayHostObservationDenied
	}
	var budgets map[string]any
	if withBudgets {
		budgets, err = readRelayCapacityBrokerBudgetObservation(ctx, tx, scope)
		if err != nil || relayCapacityString(budgets, "state") != "PINNED" {
			return nil, errRelayHostObservationDenied
		}
	}
	schema, stored, err := readRelayCapacitySchemaSnapshotTx(ctx, tx)
	if err != nil {
		return nil, errRelayHostObservationDenied
	}
	var s, c any
	if schema == relayCapacitySchemaPopulated {
		projection, err := decodeRelayCapacityProjection(stored.projection)
		command, commandErr := decodeRelayCapacityCommand(stored.command)
		if err != nil || commandErr != nil || command.digest != stored.digest || command.revision != stored.revision ||
			relayCapacityString(projection, "relayID") != binding.RelayID ||
			relayCapacityString(projection, "relayGeneration") != binding.Generation {
			return nil, errRelayHostObservationDenied
		}
		s = projection
		c = map[string]any{"commandRevision": strconv.FormatUint(stored.revision, 10), "commandDigest": stored.digest, "command": command.record}
	}
	if tx.Commit() != nil {
		return nil, errRelayHostObservationDenied
	}
	version := "2"
	if withBudgets {
		version = "3"
	}
	var observation []byte
	if withBudgets {
		observation, err = json.Marshal(struct {
			WireVersion   string                   `json:"wireVersion"`
			F             any                      `json:"f"`
			Schema        relayCapacitySchemaState `json:"schema"`
			S             any                      `json:"s"`
			C             any                      `json:"c"`
			BrokerBudgets map[string]any           `json:"brokerBudgets"`
		}{version, map[string]any{"revision": strconv.FormatInt(f.Revision, 10), "operation": f.Operation, "digest": f.Digest},
			schema, s, c, budgets})
	} else {
		observation, err = json.Marshal(struct {
			WireVersion string                   `json:"wireVersion"`
			F           any                      `json:"f"`
			Schema      relayCapacitySchemaState `json:"schema"`
			S           any                      `json:"s"`
			C           any                      `json:"c"`
		}{version, map[string]any{"revision": strconv.FormatInt(f.Revision, 10), "operation": f.Operation, "digest": f.Digest}, schema, s, c})
	}
	if err != nil || len(observation) > relayWindowsFrameLimit-512 {
		return nil, errRelayHostObservationDenied
	}
	return observation, nil
}

// observeCapacity submits a one-use Host challenge and the exact database
// snapshot. Its receipt is diagnostic only; it cannot be used for OPEN/reset.
func (session *relayWindowsOrdinaryAuthoritySession) observeCapacity(ctx context.Context, store *membershipStore) error {
	if session == nil {
		return errRelayHostObservationDenied
	}
	pinned, err := relayWindowsCapacityBudgetsPinned(ctx, store, session.binding)
	if err != nil {
		return err
	}
	_, err = session.observeCapacityNonceMode(ctx, store, pinned)
	return err
}

func relayWindowsCapacityBudgetsPinned(ctx context.Context, store *membershipStore,
	binding relayHostBinding) (bool, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || store.db == nil || !binding.valid() {
		return false, errRelayHostObservationDenied
	}
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, errRelayHostObservationDenied
	}
	defer tx.Rollback()
	deviceTable, deviceErr := relayResetTableExists(ctx, tx, "relay_device_mailbox_broker_budget")
	firstTable, firstErr := relayResetTableExists(ctx, tx, "relay_first_contact_broker_budget")
	if deviceErr != nil || firstErr != nil || deviceTable != firstTable {
		return false, errRelayHostObservationDenied
	}
	if !deviceTable {
		if tx.Commit() != nil {
			return false, errRelayHostObservationDenied
		}
		return false, nil
	}
	budgets, err := readRelayCapacityBrokerBudgetObservation(ctx, tx,
		relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation})
	if err != nil || tx.Commit() != nil {
		return false, errRelayHostObservationDenied
	}
	return relayCapacityString(budgets, "state") == "PINNED", nil
}

// The nonce identifies this one fresh, signed Server snapshot to a later
// capacity proof request on the same exact-process Host session.
func (session *relayWindowsOrdinaryAuthoritySession) observeCapacityNonce(ctx context.Context,
	store *membershipStore) (string, error) {
	return session.observeCapacityNonceMode(ctx, store, false)
}

func (session *relayWindowsOrdinaryAuthoritySession) observeCapacityNonceMode(ctx context.Context,
	store *membershipStore, withBudgets bool) (string, error) {
	if session == nil || session.client == nil || session.secret == [32]byte{} || !session.binding.valid() {
		return "", errRelayHostObservationDenied
	}
	challenge, err := session.client.exchangeFrame(ctx, []byte(`{"operation":"capacity-challenge"}`))
	if err == nil && bytes.Equal(challenge, []byte(`{"operation":"capacity-busy"}`)) {
		return "", errRelayWindowsCapacityBusy
	}
	var ticket struct {
		Operation string `json:"operation"`
		Nonce     string `json:"nonce"`
		RuntimeID string `json:"runtimeID"`
	}
	if err != nil || json.Unmarshal(challenge, &ticket) != nil || ticket.Operation != "capacity-challenge" ||
		ticket.RuntimeID != session.client.discovery.runtimeID || !validHexID(ticket.Nonce, 64) {
		return "", errRelayHostObservationDenied
	}
	canonical, _ := json.Marshal(ticket)
	if !bytes.Equal(canonical, challenge) {
		return "", errRelayHostObservationDenied
	}
	var observation []byte
	if withBudgets {
		observation, err = readRelayWindowsCapacityProofObservation(ctx, store, session.binding)
	} else {
		observation, err = readRelayWindowsCapacityObservation(ctx, store, session.binding)
	}
	if err != nil {
		return "", err
	}
	request, err := json.Marshal(struct {
		Operation   string          `json:"operation"`
		Nonce       string          `json:"nonce"`
		Observation json.RawMessage `json:"observation"`
		MAC         string          `json:"mac"`
	}{
		"capacity-observe", ticket.Nonce, observation, relayWindowsCapacityObservationMAC(session.secret, ticket.Nonce, observation)})
	if err != nil || len(request) > relayWindowsFrameLimit {
		return "", errRelayHostObservationDenied
	}
	reply, err := session.client.exchangeFrame(ctx, request)
	var receipt struct {
		Operation string `json:"operation"`
		Nonce     string `json:"nonce"`
	}
	if err != nil || json.Unmarshal(reply, &receipt) != nil || receipt.Operation != "capacity-observed" || receipt.Nonce != ticket.Nonce {
		return "", errRelayHostObservationDenied
	}
	canonical, _ = json.Marshal(receipt)
	if !bytes.Equal(canonical, reply) {
		return "", errRelayHostObservationDenied
	}
	return ticket.Nonce, nil
}

func (session *relayWindowsOrdinaryAuthoritySession) exchange(ctx context.Context, operation string, request any) (relayHostObservationResponse, error) {
	if session == nil || session.client == nil || !session.binding.valid() || session.secret == [32]byte{} {
		return relayHostObservationResponse{}, errRelayHostObservationDenied
	}
	body, err := json.Marshal(struct {
		Operation string `json:"operation"`
		Request   any    `json:"request"`
	}{operation, request})
	if err != nil {
		return relayHostObservationResponse{}, errRelayHostObservationDenied
	}
	reply, err := session.client.exchangeFrame(ctx, body)
	if err != nil {
		return relayHostObservationResponse{}, errRelayHostObservationDenied
	}
	return decodeRelayHostReply(reply)
}

func relayWindowsOrdinaryRoot(roomDir string) (string, bool) {
	room, err := filepath.Abs(roomDir)
	if err != nil || room != filepath.Clean(roomDir) || filepath.Base(room) == "." {
		return "", false
	}
	root := room
	for range 4 {
		root = filepath.Dir(root)
	}
	return root, strings.EqualFold(filepath.Join(root, "var", "lib", "pawtalk-data"), filepath.Dir(room))
}

func startWindowsOrdinaryRelayAuthorityObservation(ctx context.Context, store *membershipStore, roomDir string) func() {
	return startWindowsOrdinaryRelayAuthorityObservationWithLifecycle(ctx,
		&protectedRuntime{store: store}, nil, roomDir)
}

func startWindowsOrdinaryRelayAuthorityObservationWithLifecycle(ctx context.Context,
	runtime *protectedRuntime, lifecycle *relayLifecycleHTTP, roomDir string) func() {
	if runtime == nil {
		return func() {}
	}
	store := runtime.store
	if os.Getenv("PAWTALK_MANAGED_STDIN") != "true" || store == nil || store.db == nil {
		return func() {}
	}
	root, ok := relayWindowsOrdinaryRoot(roomDir)
	if !ok {
		log.Print("DM Relay Host observation pending: CAPACITY_ROOM_ROOT_UNVERIFIED")
		return func() {}
	}
	checkCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		lastPending := ""
		for checkCtx.Err() == nil {
			session, err := openRelayWindowsOrdinaryAuthoritySession(checkCtx, root)
			verified := false
			transitionStarted := false
			claimedResources := false
			schemaStage := "WAIT_CAPACITY"
			pending := "CAPACITY_BOOTSTRAP_UNVERIFIED"
			if err == nil {
				var resources relayWindowsTransferredResources
				var selected *relayCapacityLaunchPlan
				var stateBinding string
				budgetPinned := false
				var protocol3 bool
				pending = "CAPACITY_GENESIS_UNVERIFIED"
				err = session.initializeGenesis(checkCtx, store)
				if err == nil {
					pending = "CAPACITY_AUTHORITY_UNVERIFIED"
					protocol3, err = session.verifyOrdinaryAuthority(checkCtx, store)
				}
				if err == nil {
					pending = "CAPACITY_OBSERVATION_UNVERIFIED"
					err = session.observeCapacity(checkCtx, store)
				}
				if err == nil {
					verified = true
					pending = "CAPACITY_SESSION_REQUALIFYING"
					log.Print("DM Relay Host authority verified for ordinary Community; Relay remains closed without capacity and storage qualification.")
					planFailureLast := time.Time{}
					budgetBootstrapLast := time.Time{}
					// The signed wait is only an operator-triggered signal. Each
					// first schema transition starts with a new F+ABSENT observe
					// and separate Host PREPARE/CONFIRM challenges. No startup DDL.
					for checkCtx.Err() == nil {
						if session.native && selected == nil {
							candidate, planErr := session.readCapacityLaunchPlan(checkCtx)
							if planErr == nil {
								selected = candidate
								log.Print("DM Relay selected Host plan verified for the pinned Windows process; Relay remains closed.")
								budgetCtx, cancelBudget := context.WithTimeout(checkCtx, 20*time.Second)
								budgetPinned, err = relayWindowsCapacityBudgetsPinned(budgetCtx, store, session.binding)
								cancelBudget()
								if err != nil {
									schemaStage = "BROKER_BUDGET_UNVERIFIED"
									break
								}
								log.Print("DM Relay Windows broker budget observation completed; Relay remains closed.")
								if budgetPinned {
									// Established policy requires a distinct retired-predecessor
									// permit, exact F renewal and new scoped resources.
									if lifecycle == nil {
										log.Print("DM Relay broker budgets already pinned; managed owner recovery remains closed.")
									} else {
										resources, stateBinding, err = restartWindowsCapacityManaged(checkCtx,
											store, session, selected, root, roomDir)
										if err != nil {
											transitionStarted = true
											schemaStage = "RESTART_CLOSED"
											break
										}
										claimedResources = true
									}
								} else {
									claimCtx, cancelClaim := context.WithTimeout(checkCtx, 30*time.Second)
									resources, stateBinding, err = session.claimCapacityResources(claimCtx,
										store, selected, root, roomDir)
									cancelClaim()
									if err != nil {
										transitionStarted = true
										schemaStage = "RESOURCE_CLAIM"
										break
									}
									claimedResources = true
								}
							} else if time.Since(planFailureLast) >= 10*time.Second {
								planFailureLast = time.Now()
								log.Printf("DM Relay selected Host plan unavailable: %v; Relay remains closed.", planErr)
							}
						}
						if claimedResources && !budgetPinned {
							bootstrapErr := bootstrapWindowsSelectedBrokerBudgets(checkCtx, store, session, selected,
								resources, stateBinding, root, roomDir)
							if bootstrapErr == nil {
								budgetPinned = true
								log.Print("DM Relay broker budgets pinned under the exact Host plan; Relay remains closed pending owner qualification.")
								if err = session.observeCapacity(checkCtx, store); err != nil {
									break
								}
							} else if time.Since(budgetBootstrapLast) >= 10*time.Second {
								budgetBootstrapLast = time.Now()
								log.Printf("DM Relay closed broker budget bootstrap unavailable: %v", bootstrapErr)
							}
						}
						if claimedResources && budgetPinned && lifecycle != nil {
							transitionStarted = true
							schemaStage = "MANAGED_OWNER"
							err = runWindowsRelayCapacityManaged(checkCtx, runtime, lifecycle,
								session, selected, resources, stateBinding, root, roomDir)
							break
						}
						operationID, cutover, waitErr := session.waitCapacityAction(checkCtx)
						if waitErr != nil {
							if errors.Is(waitErr, errRelayWindowsCapacityBusy) {
								waitRelayWindowsCapacityBusy(checkCtx)
								continue
							}
							pending = "CAPACITY_WAIT_UNVERIFIED"
							err = waitErr
							break
						}
						if cutover != nil {
							transitionStarted = true
							schemaStage = "CUTOVER_QUIESCE"
							if !relayWindowsCapacityQuiesceDispatchReady {
								err = errRelayHostObservationDenied
								break
							}
							lease, quiesceErr := session.quiesceCapacityCutoverWithExchange(checkCtx, store,
								cutover, protocol3, session.client.discovery.runtimeID, session.client.exchangeFrame)
							if lease != nil {
								// The Host may have durably retired the Python writer.
								// Keep the room fence locked through SCM shutdown, even if
								// the reply was lost. Process exit destroys this mutex.
								log.Print("DM Relay Host cutover is waiting for old Community process shutdown; Relay remains closed.")
								_ = quiesceErr
								<-checkCtx.Done()
								break
							}
							err = quiesceErr
							break
						}
						if operationID == "" {
							timer := time.NewTimer(500 * time.Millisecond)
							select {
							case <-checkCtx.Done():
								timer.Stop()
							case <-timer.C:
							}
							// Legacy Community uses the same pinned runtime. Keep
							// furnishing fresh signed F+ABSENT observations after an
							// operator action; idle itself carries no authority.
							if checkCtx.Err() == nil {
								if protocol3 {
									err = session.verifyOrdinaryDenyPolicy(checkCtx, store)
									if err != nil {
										if errors.Is(err, errRelayWindowsCapacityBusy) {
											waitRelayWindowsCapacityBusy(checkCtx)
											continue
										}
										pending = "CAPACITY_DENY_REFRESH_UNVERIFIED"
										break
									}
								}
								err = session.observeCapacity(checkCtx, store)
								if err != nil {
									if errors.Is(err, errRelayWindowsCapacityBusy) {
										waitRelayWindowsCapacityBusy(checkCtx)
										continue
									}
									pending = "CAPACITY_OBSERVATION_REFRESH_UNVERIFIED"
									break
								}
							}
							continue
						}
						transitionStarted = true
						schemaStage = "SCHEMA_PREPARE"
						permit, prepareErr := session.prepareCapacitySchema(checkCtx, store, operationID)
						if prepareErr != nil {
							err = prepareErr
							break
						}
						schemaStage = "SCHEMA_COMMIT"
						if err = store.consumeRelayWindowsCapacitySchemaPermit(checkCtx, permit); err != nil {
							break
						}
						schemaStage = "SCHEMA_CONFIRM"
						if err = session.confirmCapacitySchema(checkCtx, store, permit); err != nil {
							break
						}
						log.Print("DM Relay capacity schema confirmed by Host; Relay remains closed without capacity and storage qualification.")
						// Keep this exact authenticated process channel alive so
						// subsequent S/C observations can be compared with Host C.
						// A reconnect requalifies F; the confirmed schema cannot
						// be advertised as a new first-schema activation.
						transitionStarted = false
						schemaStage = "WAIT_CAPACITY"
						continue
					}
				}
				resources.close()
				session.close()
			}
			if err == nil {
				return
			}
			if checkCtx.Err() == nil && verified && (transitionStarted || claimedResources) {
				log.Print("DM Relay Host schema transition stopped at ", schemaStage,
					"; Relay remains closed: ", err)
				return
			}
			// The Host may retire an idle pinned session after spending the
			// one-use genesis floor. Reconnect and verify the replacement plan,
			// authority and F from scratch. A started transition must never be
			// retried as an idle observation.
			if checkCtx.Err() == nil {
				if session == nil {
					if stage, ok := err.(relayWindowsCapacityStage); ok {
						pending = stage.Error()
					}
				}
				if pending != lastPending {
					log.Print("DM Relay Host observation pending: ", pending)
					lastPending = pending
				}
			}
			timer := time.NewTimer(2 * time.Second)
			select {
			case <-checkCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
	return func() { cancel(); <-done }
}
