package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

type relayNativeFirstContactAttempt struct {
	requestID string
	digest    string
}

// The real mailbox processes both requests. The fixture discards only the
// first successful application reply after durable reservation/publication.
type relayFirstContactLostReply struct {
	next     http.Handler
	mu       sync.Mutex
	attempts []relayNativeFirstContactAttempt
}

func (fixture *relayFirstContactLostReply) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, relayMailboxRequestLimit+1))
	if err != nil || len(raw) > relayMailboxRequestLimit {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	defer clear(raw)
	r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(raw))
	request, err := readRelayMailboxHTTPRequest(bytes.NewReader(raw))
	if err != nil || request.op != "submitDeviceFriend" {
		fixture.next.ServeHTTP(w, r)
		return
	}
	packet, err := decodeRelayMailboxCiphertext(request.ciphertext)
	if err != nil {
		fixture.next.ServeHTTP(w, r)
		return
	}
	digest := sha256.Sum256(packet)
	clear(packet)
	fixture.mu.Lock()
	drop := len(fixture.attempts) == 0
	fixture.attempts = append(fixture.attempts, relayNativeFirstContactAttempt{request.requestID, hex.EncodeToString(digest[:])})
	fixture.mu.Unlock()
	reply := &relayFirstContactFixtureResponse{ResponseWriter: w, drop: drop}
	fixture.next.ServeHTTP(reply, r)
	if reply.discard {
		panic(http.ErrAbortHandler)
	}
}

type relayFirstContactFixtureResponse struct {
	http.ResponseWriter
	drop, discard bool
}

func (response *relayFirstContactFixtureResponse) Unwrap() http.ResponseWriter {
	return response.ResponseWriter
}

func (response *relayFirstContactFixtureResponse) WriteHeader(status int) {
	response.discard = response.drop && status == http.StatusOK
	if !response.discard {
		response.ResponseWriter.WriteHeader(status)
	}
}

func (response *relayFirstContactFixtureResponse) Write(chunk []byte) (int, error) {
	if response.discard {
		return len(chunk), nil
	}
	return response.ResponseWriter.Write(chunk)
}

func runRelayFirstContactElectronNativeHTTPS(t *testing.T, ctx context.Context, electron string,
	broker relaySignalQualificationBroker, lost *relayFirstContactLostReply, fixture map[string]any) {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "client", "windows", "tests", "dm-first-contact-relay-native.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"senderStorageKey", "recipientStorageKey"} {
		var key [32]byte
		if _, err := rand.Read(key[:]); err != nil {
			t.Fatal(err)
		}
		fixture[field] = b64.EncodeToString(key[:])
		clear(key[:])
	}
	input, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(input)
	command := exec.CommandContext(ctx, electron, path)
	hideWindow(command)
	command.Env = append(os.Environ(), "PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY="+t.TempDir())
	command.Stdin = bytes.NewReader(input)
	var diagnostics bytes.Buffer
	command.Stderr = &diagnostics
	output, err := command.Output()
	if err != nil {
		t.Fatalf("native first-contact Relay sender failed: %v\n%s", err, diagnostics.String())
	}
	var result struct {
		RequestID        string `json:"requestId"`
		CiphertextDigest string `json:"ciphertextDigest"`
		ReceiptDigest    string `json:"receiptDigest"`
	}
	if err := json.Unmarshal(output, &result); err != nil || !validHexID(result.RequestID, 64) ||
		!validHexID(result.CiphertextDigest, 64) || result.ReceiptDigest != result.CiphertextDigest {
		t.Fatal("native first-contact receipt did not bind the committed ciphertext")
	}
	lost.mu.Lock()
	attempts := append([]relayNativeFirstContactAttempt(nil), lost.attempts...)
	lost.mu.Unlock()
	for _, attempt := range attempts {
		if attempt.requestID != result.RequestID || attempt.digest != result.CiphertextDigest {
			t.Fatal("native first-contact retry changed its request ID or ciphertext")
		}
	}
	if len(attempts) != 2 {
		t.Fatalf("expected one retry after the missing acknowledgement, got %d attempts", len(attempts))
	}
	packets, err := broker.verifiedPackets(ctx)
	if err != nil || len(packets) != 1 || countRelayPacketDigest(packets, result.CiphertextDigest) != 1 {
		t.Fatalf("expected one committed copy of the original request, got %d broker packets: %v", len(packets), err)
	}
	t.Log("native SQLCipher reopened after a lost Relay response: same Signal first-contact packet and one durable recipient receipt")
}
