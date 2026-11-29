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

// The real mailbox processes both submissions. The fixture discards only the
// first successful submit reply after publication and the first receipt
// acknowledgement before that request can enter the mailbox.
type relayFirstContactLostReply struct {
	next             http.Handler
	mu               sync.Mutex
	attempts         []relayNativeFirstContactAttempt
	acknowledgements []relayNativeFirstContactAttempt
	resolved         []relayNativeFirstContactAttempt
	resolutionACKs   []relayNativeFirstContactAttempt
	fetches          int
	identityReads    int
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
	if err != nil {
		fixture.next.ServeHTTP(w, r)
		return
	}
	switch request.op {
	case "acknowledgeFriendResolution":
		fixture.mu.Lock()
		fixture.resolutionACKs = append(fixture.resolutionACKs, relayNativeFirstContactAttempt{request.requestID, request.digest})
		fixture.mu.Unlock()
	case "acknowledgeFriend":
		fixture.mu.Lock()
		drop := len(fixture.acknowledgements) == 0
		fixture.acknowledgements = append(fixture.acknowledgements, relayNativeFirstContactAttempt{request.requestID, request.digest})
		fixture.mu.Unlock()
		if drop {
			panic(http.ErrAbortHandler)
		}
	case "fetchFriend", "getFriendIdentity":
		fixture.mu.Lock()
		if request.op == "fetchFriend" {
			fixture.fetches++
		} else {
			fixture.identityReads++
		}
		fixture.mu.Unlock()
	}
	if request.op != "submitDeviceFriend" && request.op != "submitFriendResolution" {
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
	attempt := relayNativeFirstContactAttempt{request.requestID, hex.EncodeToString(digest[:])}
	fixture.mu.Lock()
	if request.op == "submitFriendResolution" {
		fixture.resolved = append(fixture.resolved, attempt)
		fixture.mu.Unlock()
		fixture.next.ServeHTTP(w, r)
		return
	}
	drop := len(fixture.attempts) == 0
	fixture.attempts = append(fixture.attempts, attempt)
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
		ReceiptDigest    string `json:"receiptDigest"`
		ResolutionDigest string `json:"resolutionDigest"`
	}
	if err := json.Unmarshal(output, &result); err != nil || !validHexID(result.RequestID, 64) ||
		!validHexID(result.ReceiptDigest, 64) || !validHexID(result.ResolutionDigest, 64) ||
		result.ReceiptDigest == result.ResolutionDigest {
		t.Fatal("native first-contact receipt did not bind the committed ciphertext")
	}
	lost.mu.Lock()
	attempts := append([]relayNativeFirstContactAttempt(nil), lost.attempts...)
	acknowledgements := append([]relayNativeFirstContactAttempt(nil), lost.acknowledgements...)
	resolutions := append([]relayNativeFirstContactAttempt(nil), lost.resolved...)
	resolutionACKs := append([]relayNativeFirstContactAttempt(nil), lost.resolutionACKs...)
	fetches, identityReads := lost.fetches, lost.identityReads
	lost.mu.Unlock()
	for _, attempt := range attempts {
		if attempt.requestID != result.RequestID || attempt.digest != result.ReceiptDigest {
			t.Fatal("native first-contact retry changed its request ID or ciphertext")
		}
	}
	if len(attempts) != 2 {
		t.Fatalf("expected one retry after the missing acknowledgement, got %d attempts", len(attempts))
	}
	if len(acknowledgements) != 2 || fetches != 1 || identityReads != 1 {
		t.Fatalf("recipient receipt replay changed inbox work: acknowledgements=%d fetches=%d identity=%d",
			len(acknowledgements), fetches, identityReads)
	}
	for _, acknowledgement := range acknowledgements {
		if acknowledgement.requestID != result.RequestID || acknowledgement.digest != result.ReceiptDigest {
			t.Fatal("native first-contact receipt replay changed its request ID or digest")
		}
	}
	wantResolution := relayNativeFirstContactAttempt{result.RequestID, result.ResolutionDigest}
	if len(resolutions) != 1 || resolutions[0] != wantResolution || len(resolutionACKs) == 0 {
		t.Fatalf("acceptance responses=%d, acknowledgements=%d", len(resolutions), len(resolutionACKs))
	}
	for _, acknowledgement := range resolutionACKs {
		if acknowledgement != wantResolution {
			t.Fatal("native acceptance acknowledgement did not match the addressed encrypted response")
		}
	}
	packets, err := broker.verifiedPackets(ctx)
	if err != nil || len(packets) != 2 || countRelayPacketDigest(packets, result.ReceiptDigest) != 1 ||
		countRelayPacketDigest(packets, result.ResolutionDigest) != 1 {
		t.Fatalf("expected one committed copy of the request and acceptance, got %d broker packets: %v", len(packets), err)
	}
	t.Log("native sender retransmitted the original Signal packet after a lost reply; native receiver reopened SQLCipher and retried its exact durable receipt without refetching")
	t.Log("native history accepted the request, sender committed and acknowledged the encrypted acceptance, and both profiles retained it after reopening")
}
