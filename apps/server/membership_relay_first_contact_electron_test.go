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
	bilateralConsent bool
	mu               sync.Mutex
	attempts         []relayNativeFirstContactAttempt
	acknowledgements []relayNativeFirstContactAttempt
	resolved         []relayNativeFirstContactAttempt
	resolutionACKs   []relayNativeFirstContactAttempt
	fetches          int
	identityReads    int
	halfConfirmed    string
	consentReplies   []bool
	directSubmits    []int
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
	case "confirmDirectConsent", "submit":
		if fixture.bilateralConsent {
			fixture.observeConsentTraffic(w, r, request.op)
			return
		}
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

func (fixture *relayFirstContactLostReply) observeConsentTraffic(w http.ResponseWriter, r *http.Request, op string) {
	reply := &relayFirstContactFixtureResponse{ResponseWriter: w}
	fixture.next.ServeHTTP(reply, r)
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if op == "submit" {
		fixture.directSubmits = append(fixture.directSubmits, reply.status)
		return
	}
	var body struct{ Committed *bool }
	if reply.status != http.StatusOK || json.Unmarshal(reply.body.Bytes(), &body) != nil || body.Committed == nil {
		return
	}
	fixture.consentReplies = append(fixture.consentReplies, *body.Committed)
	if len(fixture.consentReplies) == 1 && !*body.Committed {
		// This test-only barrier orders the first ordinary attempt after the
		// real Relay has durably recorded its first consent.
		_ = os.WriteFile(fixture.halfConfirmed, []byte{1}, 0o600)
	}
}

type relayFirstContactFixtureResponse struct {
	http.ResponseWriter
	drop, discard bool
	status        int
	body          bytes.Buffer
}

func (response *relayFirstContactFixtureResponse) Unwrap() http.ResponseWriter {
	return response.ResponseWriter
}

func (response *relayFirstContactFixtureResponse) WriteHeader(status int) {
	response.status = status
	response.discard = response.drop && status == http.StatusOK
	if !response.discard {
		response.ResponseWriter.WriteHeader(status)
	}
}

func (response *relayFirstContactFixtureResponse) Write(chunk []byte) (int, error) {
	response.body.Write(chunk)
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
	directory := t.TempDir()
	if lost.bilateralConsent {
		lost.mu.Lock()
		lost.halfConfirmed = filepath.Join(directory, "half-confirmed")
		lost.mu.Unlock()
	}
	command.Env = append(os.Environ(), "PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY="+directory)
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
		DirectDigest     string `json:"directDigest"`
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
	consentReplies := append([]bool(nil), lost.consentReplies...)
	directSubmits := append([]int(nil), lost.directSubmits...)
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
	wantPackets := 2
	if lost.bilateralConsent {
		wantPackets++
		if len(consentReplies) < 2 || consentReplies[0] || !consentReplies[len(consentReplies)-1] ||
			len(directSubmits) != 2 || directSubmits[0] != http.StatusForbidden || directSubmits[1] != http.StatusOK {
			t.Fatalf("bilateral consent or ordinary traffic not enforced: confirmation replies=%v, submit statuses=%v", consentReplies, directSubmits)
		}
		if !validHexID(result.DirectDigest, 64) || countRelayPacketDigest(packets, result.DirectDigest) != 1 {
			t.Fatal("post-consent DM did not reach the broker exactly once")
		}
		t.Log("ordinary native DM was denied after one confirmation and reached the exact recipient with the established Signal session after both")
	}
	if err != nil || len(packets) != wantPackets || countRelayPacketDigest(packets, result.ReceiptDigest) != 1 ||
		countRelayPacketDigest(packets, result.ResolutionDigest) != 1 {
		t.Fatalf("expected one committed copy of the request and acceptance, got %d broker packets: %v", len(packets), err)
	}
	t.Log("native sender retransmitted the original Signal packet after a lost reply; native receiver reopened SQLCipher and retried its exact durable receipt without refetching")
	t.Log("native history accepted the request, sender committed and acknowledged the encrypted acceptance, and both profiles retained it after reopening")
}
