package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type relayWindowsOrdinaryAuthoritySession struct {
	client  *relayWindowsCapacityClient
	binding relayHostBinding
	genesis string
	secret  [32]byte
}

type relayWindowsOrdinaryBootstrap struct {
	SchemaVersion     string           `json:"schemaVersion"`
	RuntimeInstanceID string           `json:"runtimeInstanceID"`
	Binding           relayHostBinding `json:"binding"`
	Genesis           string           `json:"genesis"`
	Secret            string           `json:"secret"`
}

func decodeRelayWindowsOrdinaryBootstrap(reply []byte, runtimeID string) (relayWindowsOrdinaryBootstrap, [32]byte, error) {
	var response relayWindowsOrdinaryBootstrap
	var secret [32]byte
	if len(reply) == 0 || len(reply) > relayWindowsFrameLimit ||
		json.Unmarshal(reply, &response) != nil || response.SchemaVersion != "1" ||
		response.RuntimeInstanceID != runtimeID || !response.Binding.valid() ||
		(response.Genesis != "" && !validHexID(response.Genesis, 64)) ||
		!validHexID(response.Secret, 64) {
		return relayWindowsOrdinaryBootstrap{}, [32]byte{}, errRelayHostObservationDenied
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
		session.client.close()
	}
}

// The same pinned SCM process and protected Host discovery carry the existing
// signed authority contract. This is observation only: the installed launch
// still has no qualified policy, storage lease or first Host-witnessed S/C.
func openRelayWindowsOrdinaryAuthoritySession(ctx context.Context, root string) (*relayWindowsOrdinaryAuthoritySession, error) {
	client, err := openRelayWindowsCapacityClient(root)
	if err != nil {
		return nil, errRelayHostObservationDenied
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
	session := &relayWindowsOrdinaryAuthoritySession{client: client, binding: response.Binding, genesis: response.Genesis}
	session.secret = secret
	keep = true
	return session, nil
}

func (session *relayWindowsOrdinaryAuthoritySession) observe(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
	return session.exchange(ctx, "observe", request)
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
	if os.Getenv("PAWTALK_MANAGED_STDIN") != "true" || store == nil || store.db == nil {
		return func() {}
	}
	root, ok := relayWindowsOrdinaryRoot(roomDir)
	if !ok {
		return func() {}
	}
	checkCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for checkCtx.Err() == nil {
			session, err := openRelayWindowsOrdinaryAuthoritySession(checkCtx, root)
			if err == nil {
				err = verifyRelayStartupAuthority(checkCtx, store, session.binding, session.secret,
					time.Now, session.observe)
				session.close()
			}
			if err == nil {
				log.Print("DM Relay Host authority verified for ordinary Community; Relay remains closed without capacity and storage qualification.")
				return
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
