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
	"time"
)

type relayNativeFirstContactAttempt struct {
	requestID string
	digest    string
}

type relayNativeHistoryPacket struct {
	envelopeID, recipientID, recipientDeviceID, digest string
	routeRevision                                      int64
}

type relayNativeInteractiveReceipt struct {
	EnvelopeID     string `json:"envelopeId"`
	SenderDeviceID string `json:"senderDeviceId"`
	Digest         string `json:"digest"`
}

type relayNativeResolutionTransfer struct {
	request, response [sha256.Size]byte
	status            int
}

// The real mailbox processes both submissions. The fixture injects reply loss
// to exercise durable retries through the native client's ordinary workers.
type relayFirstContactLostReply struct {
	next                 http.Handler
	bilateralConsent     bool
	revokeConsent        bool
	selectionRevocation  bool
	historyDirect        bool
	historyRecovery      bool
	standbyOutage        bool
	historyFiles         bool
	recoverAfterExpiry   bool
	historyInteractive   bool
	interactiveSibling   bool
	sessionRuntime       *relaySessionRuntime
	peakSessions         int
	historyProfile       string
	directory            string
	mu                   sync.Mutex
	attempts             []relayNativeFirstContactAttempt
	acknowledgements     []relayNativeFirstContactAttempt
	resolved             []relayNativeFirstContactAttempt
	resolutionACKs       []relayNativeFirstContactAttempt
	retryResolution      bool
	resolutionTransfers  []relayNativeResolutionTransfer
	resolutionACKLost    bool
	fetches              int
	identityReads        int
	halfConfirmed        string
	consentReplies       []bool
	confirmedDigest      string
	blockedReceipt       func(relayMailboxHTTPRequest, string) bool
	blockedReceiptCount  int
	recoveryLookups      []string
	recoveryIssuance     int
	offlineRequests      int
	directSubmits        []int
	historyPackets       []relayNativeHistoryPacket
	interactiveSender    relaySessionClientExpectation
	interactiveReader    relaySessionClientExpectation
	firstInteractive     relayNativeHistoryPacket
	lostReceipt          relayNativeHistoryPacket
	replayedReceipt      relayNativeHistoryPacket
	replayedReceiptCount int
	prematureRetry       int
	prematureACK         int
	firstInteractiveACKs int
	busyOperations       []string
	reservation          relayAttachmentV2HTTPReply
	attachmentBytes      int64
	attachmentUploads    int
	attachmentDownloads  int
	attachmentPremature  int
	attachmentSender     relaySessionClientExpectation
	attachmentEnvelope   string
	invalidations        []relayNativeFirstContactAttempt
	invalidateStatus     []int
}

func (fixture *relayFirstContactLostReply) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if fixture.interactiveSibling {
		defer func() {
			fixture.sessionRuntime.mu.Lock()
			active := len(fixture.sessionRuntime.active)
			fixture.sessionRuntime.mu.Unlock()
			fixture.mu.Lock()
			if active > fixture.peakSessions {
				fixture.peakSessions = active
			}
			fixture.mu.Unlock()
		}()
	}
	if (fixture.historyRecovery || fixture.standbyOutage) && fixture.markerExists("relay-offline") {
		fixture.mu.Lock()
		fixture.offlineRequests++
		if fixture.offlineRequests == 1 {
			_ = os.WriteFile(filepath.Join(fixture.directory, "offline-hit"), []byte{1}, 0o600)
		}
		fixture.mu.Unlock()
		_ = writeRelayMailboxHTTP(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
		return
	}
	if r.Method != http.MethodPost {
		if fixture.historyFiles && (r.Method == http.MethodPut || r.Method == http.MethodPatch) {
			fixture.mu.Lock()
			fixture.attachmentUploads++
			fixture.mu.Unlock()
		}
		// The raw upload is owned entirely by the real handler, including
		// Expect/Continue, the request body and its protected file handoff.
		fixture.next.ServeHTTP(w, r)
		return
	}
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
	if request.op == "lookupDirectConsent" && fixture.markerExists("relay-lookup-timeout") {
		_ = os.WriteFile(filepath.Join(fixture.directory, "relay-lookup-timeout-hit"), []byte{1}, 0o600)
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
		return
	}
	if fixture.historyFiles && (request.op == "fetchAttachment" || request.op == "submit" || request.op == "acknowledge") &&
		!fixture.markerExists("attachment-requested") {
		fixture.mu.Lock()
		fixture.attachmentPremature++
		fixture.mu.Unlock()
	}
	switch request.op {
	case "pending":
		if fixture.historyFiles && !fixture.recoverAfterExpiry && fixture.markerExists("attachment-requested") {
			fixture.hideSelectedAttachmentFromSweep(w, r)
			return
		}
	case "issueDirectConsent", "lookupDirectConsent":
		if fixture.historyRecovery && fixture.markerExists("advance-clock") {
			fixture.observeConsentTraffic(w, r, request)
			return
		}
	case "invalidateDirectConsent":
		if fixture.revokeConsent {
			fixture.observeInvalidation(w, r, request)
			return
		}
	case "confirmDirectConsent", "submit", "submitWithAttachments":
		if fixture.bilateralConsent {
			fixture.observeConsentTraffic(w, r, request)
			return
		}
	case "reserveAttachmentV2":
		if fixture.historyFiles {
			reply := &relayFirstContactFixtureResponse{ResponseWriter: w}
			fixture.next.ServeHTTP(reply, r)
			var result relayAttachmentV2HTTPReply
			if reply.status == http.StatusOK && json.Unmarshal(reply.body.Bytes(), &result) == nil && result.RouteRevision == request.routeRevision {
				fixture.mu.Lock()
				fixture.reservation = result
				fixture.attachmentBytes = request.ciphertextBytes
				fixture.attachmentEnvelope = request.envelopeID
				fixture.mu.Unlock()
			}
			return
		}
	case "fetchAttachment":
		if fixture.historyFiles {
			fixture.mu.Lock()
			fixture.attachmentDownloads++
			fixture.mu.Unlock()
		}
		// The control message was JSON; its successful response streams raw
		// verified ciphertext. Pass it through without a reply interceptor.
		fixture.next.ServeHTTP(w, r)
		return
	case "fetchFriendResolution":
		if fixture.retryResolution {
			fixture.mu.Lock()
			retried := len(fixture.resolutionTransfers) >= 2
			fixture.mu.Unlock()
			if !retried {
				// Delay handing off the committed resolution until its sender
				// has retried the lost broker acceptance response.
				_ = writeRelayMailboxHTTP(w, http.StatusForbidden, map[string]string{"error": "unavailable"})
				return
			}
		}
	case "acknowledgeFriendResolution":
		fixture.mu.Lock()
		drop := fixture.retryResolution && len(fixture.resolutionACKs) == 0
		fixture.resolutionACKs = append(fixture.resolutionACKs, relayNativeFirstContactAttempt{request.requestID, request.digest})
		fixture.mu.Unlock()
		if drop {
			reply := &relayFirstContactFixtureResponse{ResponseWriter: w, drop: true}
			fixture.next.ServeHTTP(reply, r)
			if reply.discard {
				fixture.mu.Lock()
				fixture.resolutionACKLost = true
				fixture.mu.Unlock()
				panic(http.ErrAbortHandler)
			}
			return
		}
	case "acknowledge":
		if fixture.historyInteractive {
			fixture.mu.Lock()
			if request.envelopeID == fixture.firstInteractive.envelopeID && request.digest == fixture.firstInteractive.digest &&
				request.senderID == fixture.interactiveSender.ProfileID && request.senderDeviceID == fixture.interactiveSender.DeviceID {
				fixture.firstInteractiveACKs++
				if fixture.replayedReceiptCount == 0 {
					fixture.prematureACK++
				}
			}
			fixture.mu.Unlock()
		}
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
		if fixture.interactiveSibling {
			reply := &relayFirstContactFixtureResponse{ResponseWriter: w}
			fixture.next.ServeHTTP(reply, r)
			if reply.status == http.StatusServiceUnavailable {
				fixture.mu.Lock()
				fixture.busyOperations = append(fixture.busyOperations, request.op)
				fixture.mu.Unlock()
			}
		} else {
			fixture.next.ServeHTTP(w, r)
		}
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
		drop := fixture.retryResolution && len(fixture.resolved) == 0
		fixture.resolved = append(fixture.resolved, attempt)
		fixture.mu.Unlock()
		if !fixture.retryResolution {
			fixture.next.ServeHTTP(w, r)
			return
		}
		reply := &relayFirstContactFixtureResponse{ResponseWriter: w, drop: drop}
		fixture.next.ServeHTTP(reply, r)
		fixture.mu.Lock()
		fixture.resolutionTransfers = append(fixture.resolutionTransfers,
			relayNativeResolutionTransfer{request: sha256.Sum256(raw), response: sha256.Sum256(reply.body.Bytes()), status: reply.status})
		fixture.mu.Unlock()
		if reply.discard {
			panic(http.ErrAbortHandler)
		}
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

func (fixture *relayFirstContactLostReply) hideSelectedAttachmentFromSweep(w http.ResponseWriter, r *http.Request) {
	// Let the real handler check authorization and produce the cursor. Hide
	// only the original from listing so this fixture requires the exact fetch.
	reply := &relayFirstContactBufferedPage{relayFirstContactFixtureResponse{ResponseWriter: w, drop: true}}
	fixture.next.ServeHTTP(reply, r)
	if !reply.discard {
		return
	}
	var page struct {
		Items []struct {
			SenderID     string `json:"senderId"`
			SenderDevice string `json:"senderDeviceId"`
			EnvelopeID   string `json:"envelopeId"`
			ExpiresAtMS  int64  `json:"expiresAtMs"`
		} `json:"items"`
		NextCursor *string `json:"nextCursor"`
	}
	if json.Unmarshal(reply.body.Bytes(), &page) != nil || page.Items == nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	fixture.mu.Lock()
	sender, envelope := fixture.attachmentSender, fixture.attachmentEnvelope
	fixture.mu.Unlock()
	items := page.Items[:0]
	for _, item := range page.Items {
		if item.SenderID != sender.ProfileID || item.SenderDevice != sender.DeviceID || item.EnvelopeID != envelope {
			items = append(items, item)
		}
	}
	page.Items = items
	_ = writeRelayMailboxHTTP(w, http.StatusOK, page)
}

type relayFirstContactBufferedPage struct {
	relayFirstContactFixtureResponse
}

func (reply *relayFirstContactBufferedPage) FlushError() error {
	if reply.discard {
		return nil
	}
	return http.NewResponseController(reply.ResponseWriter).Flush()
}

func (fixture *relayFirstContactLostReply) markerExists(name string) bool {
	_, err := os.Stat(filepath.Join(fixture.directory, name))
	return err == nil
}

func (fixture *relayFirstContactLostReply) observeInvalidation(w http.ResponseWriter, r *http.Request, request relayMailboxHTTPRequest) {
	fixture.mu.Lock()
	drop := len(fixture.invalidations) == 0
	fixture.invalidations = append(fixture.invalidations, relayNativeFirstContactAttempt{request.requestID, request.digest})
	fixture.mu.Unlock()
	reply := &relayFirstContactFixtureResponse{ResponseWriter: w, drop: drop}
	fixture.next.ServeHTTP(reply, r)
	fixture.mu.Lock()
	fixture.invalidateStatus = append(fixture.invalidateStatus, reply.status)
	fixture.mu.Unlock()
	if reply.discard {
		panic(http.ErrAbortHandler)
	}
}

func (fixture *relayFirstContactLostReply) observeConsentTraffic(w http.ResponseWriter, r *http.Request, request relayMailboxHTTPRequest) {
	if fixture.blockedReceipt != nil && request.op == "submit" {
		fixture.mu.Lock()
		blocked := fixture.blockedReceipt(request, fixture.confirmedDigest)
		if blocked {
			fixture.blockedReceiptCount++
		}
		fixture.mu.Unlock()
		if blocked {
			_ = writeRelayMailboxHTTP(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
			return
		}
	}
	advanced := fixture.historyRecovery && fixture.markerExists("advance-clock")
	drop := false
	if fixture.historyInteractive && request.op == "submit" {
		fixture.mu.Lock()
		firstReceipt := request.envelopeID == fixture.firstInteractive.envelopeID &&
			request.recipientID == fixture.interactiveSender.ProfileID && request.recipientDeviceID == fixture.interactiveSender.DeviceID
		if firstReceipt && fixture.lostReceipt.envelopeID != "" && !fixture.markerExists("interactive-recipient-reopened") {
			fixture.prematureRetry++
			fixture.mu.Unlock()
			_ = writeRelayMailboxHTTP(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
			return
		}
		drop = firstReceipt && fixture.lostReceipt.envelopeID == ""
		fixture.mu.Unlock()
	}
	reply := &relayFirstContactFixtureResponse{ResponseWriter: w, drop: drop}
	fixture.next.ServeHTTP(reply, r)
	marker := ""
	defer func() {
		if marker != "" {
			_ = os.WriteFile(filepath.Join(fixture.directory, marker), []byte{1}, 0o600)
		}
		if reply.discard {
			panic(http.ErrAbortHandler)
		}
	}()
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if advanced && (request.op == "issueDirectConsent" || request.op == "confirmDirectConsent") {
		fixture.recoveryIssuance++
	}
	if request.op == "issueDirectConsent" {
		return
	}
	if request.op == "lookupDirectConsent" {
		var status relayDirectConsentHTTPStatus
		if reply.status == http.StatusOK && json.Unmarshal(reply.body.Bytes(), &status) == nil && status.Active {
			fixture.recoveryLookups = append(fixture.recoveryLookups, request.digest)
		}
		return
	}
	if request.op == "submit" || request.op == "submitWithAttachments" {
		fixture.directSubmits = append(fixture.directSubmits, reply.status)
		if fixture.historyDirect && reply.status == http.StatusOK {
			packet, err := decodeRelayMailboxCiphertext(request.ciphertext)
			if err == nil {
				digest := sha256.Sum256(packet)
				clear(packet)
				observed := relayNativeHistoryPacket{request.envelopeID,
					request.recipientID, request.recipientDeviceID, hex.EncodeToString(digest[:]), request.routeRevision}
				fixture.historyPackets = append(fixture.historyPackets, observed)
				if fixture.historyInteractive && request.op == "submit" {
					if fixture.firstInteractive.envelopeID == "" && request.recipientID == fixture.interactiveReader.ProfileID &&
						request.recipientDeviceID == fixture.interactiveReader.DeviceID {
						fixture.firstInteractive = observed
					}
					if reply.discard {
						fixture.lostReceipt = observed
						marker = "interactive-receipt-lost"
					} else if observed.envelopeID == fixture.lostReceipt.envelopeID &&
						observed.recipientID == fixture.interactiveSender.ProfileID && observed.recipientDeviceID == fixture.interactiveSender.DeviceID {
						fixture.replayedReceipt = observed
						fixture.replayedReceiptCount++
						marker = "interactive-receipt-replayed"
					}
				}
			}
		}
		return
	}
	var body struct{ Committed *bool }
	if reply.status != http.StatusOK || json.Unmarshal(reply.body.Bytes(), &body) != nil || body.Committed == nil {
		return
	}
	fixture.consentReplies = append(fixture.consentReplies, *body.Committed)
	if *body.Committed && fixture.confirmedDigest == "" {
		fixture.confirmedDigest = request.digest
	}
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
	fields := []string{"senderStorageKey", "recipientStorageKey"}
	if fixture["sibling"] != nil && os.Getenv("PAWTALK_QUALIFY_FIRST_CONTACT_OWN_BOOTSTRAP") == "1" {
		fields = append(fields, "siblingStorageKey")
	}
	for _, field := range fields {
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
	directory := lost.directory
	if directory == "" {
		directory = t.TempDir()
	}
	if lost.bilateralConsent {
		lost.mu.Lock()
		lost.directory = directory
		lost.halfConfirmed = filepath.Join(directory, "half-confirmed")
		if lost.historyInteractive {
			lost.interactiveSender = fixture["sender"].(relayMailboxHTTPClientDevice).Expected
			lost.interactiveReader = fixture["recipient"].(relayMailboxHTTPClientDevice).Expected
		}
		if lost.historyFiles {
			lost.attachmentSender = fixture["sender"].(relayMailboxHTTPClientDevice).Expected
		}
		lost.mu.Unlock()
	}
	command.Env = append(os.Environ(), "PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY="+directory)
	command.Stdin = bytes.NewReader(input)
	var diagnostics bytes.Buffer
	command.Stderr = &diagnostics
	output, err := command.Output()
	if err != nil {
		lost.mu.Lock()
		defer lost.mu.Unlock()
		t.Fatalf("native first-contact Relay sender failed: %v (confirmations=%v, submits=%v, busy=%v, peakSessions=%d/%d, invalidations=%v, restored=%d, offline=%d)\n%s",
			err, lost.consentReplies, lost.directSubmits, lost.busyOperations, lost.peakSessions,
			lost.sessionRuntime.limits.MaxActive, lost.invalidateStatus, len(lost.recoveryLookups), lost.offlineRequests, diagnostics.String())
	}
	if os.Getenv("PAWTALK_QUALIFY_AUTO_STANDBY_TEXT") == "1" {
		markers := [][]byte{[]byte("EAR15_TEST_ONLY_SELECTED_B_AFTER_A_DOWN"), []byte("EAR15_TEST_ONLY_STALE_A_RECOVERY_DENIED")}
		if os.Getenv("PAWTALK_QUALIFY_EXACT_AUTO_STANDBY_TEXT") == "1" {
			markers = [][]byte{[]byte("EAR15_EXACT_AUTO_B_FROM_GUARDED_LOOKUP_TIMEOUT"),
				[]byte("EAR15_EXACT_AUTO_STAYS_B_WITHOUT_TWO_AUTHENTICATED_A_OBSERVATIONS")}
		}
		for _, marker := range markers {
			if !bytes.Contains(diagnostics.Bytes(), marker) {
				t.Fatalf("test-only standby selector phase was not observed: %s", marker)
			}
		}
		if os.Getenv("PAWTALK_QUALIFY_EXACT_AUTO_STANDBY_TEXT") == "1" {
			t.Log("Windows Electron staged exact new text on B after Go A timed out during guarded lookup")
		} else {
			t.Log("test-only selector chose exact authorized B after A failed and refused stale A after transport recovered")
		}
	}
	if os.Getenv("PAWTALK_QUALIFY_TWO_SIDED_PAW") == "1" {
		prefix := []byte("PAW_TWO_SIDED_RESULT ")
		var framed []byte
		for _, line := range bytes.Split(output, []byte{10}) {
			if result, ok := bytes.CutPrefix(line, prefix); ok {
				if framed != nil {
					t.Fatal("duplicate asserted Paw first-trust result")
				}
				framed = result
			}
		}
		if framed == nil {
			t.Fatal("missing asserted Paw first-trust result")
		}
		output = framed
	}
	var result struct {
		RequestID                       string                          `json:"requestId"`
		ReceiptDigest                   string                          `json:"receiptDigest"`
		ResolutionDigest                string                          `json:"resolutionDigest"`
		DirectDigest                    string                          `json:"directDigest"`
		AttachmentBytes                 int64                           `json:"attachmentBytes"`
		TwoSidedPaw                     bool                            `json:"twoSidedPaw"`
		InteractiveObjects              int                             `json:"interactiveObjects"`
		InteractiveReceipts             []relayNativeInteractiveReceipt `json:"interactiveReceipts"`
		InteractiveSiblingPreconditions bool                            `json:"interactiveSiblingPreconditions"`
		LifecycleControl                struct {
			SignedGenesis        bool `json:"signedGenesis"`
			ExactLiveResponse    bool `json:"exactLiveResponse"`
			RestartDenied        bool `json:"restartDenied"`
			MissingAuthorPending bool `json:"missingAuthorPending"`
		} `json:"lifecycleControl"`
		PeerClosure struct {
			SignedGenesis        bool `json:"signedGenesis"`
			BlockedAuthorApplied bool `json:"blockedAuthorApplied"`
			RestartRetained      bool `json:"restartRetained"`
			OrdinaryDenied       bool `json:"ordinaryDenied"`
		} `json:"peerClosure"`
	}
	if err := json.Unmarshal(output, &result); err != nil || !validHexID(result.RequestID, 64) ||
		!validHexID(result.ReceiptDigest, 64) || !validHexID(result.ResolutionDigest, 64) ||
		result.ReceiptDigest == result.ResolutionDigest {
		t.Fatal("native first-contact receipt did not bind the committed ciphertext")
	}
	if os.Getenv("PAWTALK_QUALIFY_PEER_CLOSURE") == "1" {
		if !result.PeerClosure.SignedGenesis || !result.PeerClosure.BlockedAuthorApplied ||
			!result.PeerClosure.RestartRetained || !result.PeerClosure.OrdinaryDenied {
			t.Fatal("native post-block control did not commit the peer author watermark across SQLCipher reopen")
		}
		t.Log("two native profiles imported signed genesis, then a post-block Signal closure crossed the separate pinned Relay ticket and survived protected restart")
		return
	}
	if os.Getenv("PAWTALK_QUALIFY_LIFECYCLE_FRESHNESS") == "1" {
		if !result.LifecycleControl.SignedGenesis || !result.LifecycleControl.ExactLiveResponse ||
			!result.LifecycleControl.RestartDenied || !result.LifecycleControl.MissingAuthorPending {
			t.Fatal("native lifecycle control did not prove signed genesis, live response, and restart denial")
		}
		return
	}
	if os.Getenv("PAWTALK_QUALIFY_INTERACTIVE_SIBLING") == "1" && !result.InteractiveSiblingPreconditions {
		t.Fatal("three independent native profiles did not establish the interactive sibling prerequisites")
	}
	if os.Getenv("PAWTALK_QUALIFY_TWO_SIDED_PAW") == "1" {
		if !result.TwoSidedPaw {
			t.Fatal("joined two-sided Paw scope was not exercised")
		}
		t.Log("ordinary sender Paw verified card and explicitly queued, ordinary recipient Paw accepted exact request and later reopened the verified first text")
	}
	lost.mu.Lock()
	attempts := append([]relayNativeFirstContactAttempt(nil), lost.attempts...)
	acknowledgements := append([]relayNativeFirstContactAttempt(nil), lost.acknowledgements...)
	resolutions := append([]relayNativeFirstContactAttempt(nil), lost.resolved...)
	resolutionACKs := append([]relayNativeFirstContactAttempt(nil), lost.resolutionACKs...)
	resolutionTransfers := append([]relayNativeResolutionTransfer(nil), lost.resolutionTransfers...)
	resolutionACKLost := lost.resolutionACKLost
	fetches, identityReads := lost.fetches, lost.identityReads
	consentReplies := append([]bool(nil), lost.consentReplies...)
	directSubmits := append([]int(nil), lost.directSubmits...)
	historyPackets := append([]relayNativeHistoryPacket(nil), lost.historyPackets...)
	lostReceipt, replayedReceipt := lost.lostReceipt, lost.replayedReceipt
	replayCount, earlyRetry, earlyACK := lost.replayedReceiptCount, lost.prematureRetry, lost.prematureACK
	firstACKs := lost.firstInteractiveACKs
	reservation, attachmentBytes := lost.reservation, lost.attachmentBytes
	attachmentEnvelope := lost.attachmentEnvelope
	uploads, downloads := lost.attachmentUploads, lost.attachmentDownloads
	prematureAttachment := lost.attachmentPremature
	invalidations := append([]relayNativeFirstContactAttempt(nil), lost.invalidations...)
	invalidateStatus := append([]int(nil), lost.invalidateStatus...)
	confirmedDigest := lost.confirmedDigest
	recoveryLookups := append([]string(nil), lost.recoveryLookups...)
	recoveryIssuance, offlineRequests := lost.recoveryIssuance, lost.offlineRequests
	peakSessions := lost.peakSessions
	lost.mu.Unlock()
	if os.Getenv("PAWTALK_QUALIFY_INTERACTIVE_SIBLING") == "1" {
		t.Logf("first Relay peak active sessions=%d, fixture limit=%d, temporary production limit=64 with 30-second TTL",
			peakSessions, lost.sessionRuntime.limits.MaxActive)
	}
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
	wantResolutions := 1
	if lost.retryResolution {
		wantResolutions = 2
		if len(resolutionTransfers) != 2 || resolutionTransfers[0].status != http.StatusOK ||
			resolutionTransfers[0] != resolutionTransfers[1] || !resolutionACKLost || len(resolutionACKs) != 2 {
			t.Fatalf("expected byte-identical reverse submit and acceptance and an exact ACK retry: transfers=%d, ACKs=%d", len(resolutionTransfers), len(resolutionACKs))
		}
		t.Log("native acceptance retried the exact encrypted response and original broker sequence, then retried the durable ACK")
	}
	if len(resolutions) != wantResolutions || len(resolutionACKs) == 0 {
		t.Fatalf("acceptance responses=%d, acknowledgements=%d", len(resolutions), len(resolutionACKs))
	}
	for _, resolution := range resolutions {
		if resolution != wantResolution {
			t.Fatal("native acceptance retry did not match the addressed encrypted response")
		}
	}
	for _, acknowledgement := range resolutionACKs {
		if acknowledgement != wantResolution {
			t.Fatal("native acceptance acknowledgement did not match the addressed encrypted response")
		}
	}
	var packets map[string]string
	if !lost.interactiveSibling {
		// This reader rejects cleanup markers by design. The combined fixture
		// runs maintenance while its client continues with later categories.
		packets, err = broker.verifiedPackets(ctx)
	}
	wantPackets := 2
	if os.Getenv("PAWTALK_QUALIFY_FIRST_CONTACT_OWN_BOOTSTRAP") == "1" {
		// The authorized sibling handshake commits one packet in each direction.
		wantPackets += 2
	}
	if os.Getenv("PAWTALK_QUALIFY_POST_ACCEPT_CANDIDATE") == "1" {
		// A separate opaque rendezvous crosses the original carrier before
		// both exact devices confirm the candidate temporary room.
		wantPackets++
	}
	if lost.historyInteractive {
		wantPackets += 10
		if lost.interactiveSibling {
			// The exact A→B2 consent adds two original Signal roots, two
			// B2→A device receipts and A's own signed lifecycle origin.
			wantPackets += 5
		}
		if result.InteractiveObjects != 2 || len(consentReplies) < 2 || consentReplies[0] || !consentReplies[len(consentReplies)-1] {
			t.Fatal("native interactive objects were not confirmed across both current devices")
		}
		sender := fixture["sender"].(relayMailboxHTTPClientDevice).Expected
		recipient := fixture["recipient"].(relayMailboxHTTPClientDevice).Expected
		type direction struct{ envelopeID, recipientDeviceID string }
		unique := make(map[direction]relayNativeHistoryPacket)
		events := make(map[string]relayNativeHistoryPacket)
		interactiveIDs := make(map[string]bool, len(result.InteractiveReceipts))
		for _, receipt := range result.InteractiveReceipts {
			interactiveIDs[receipt.EnvelopeID] = true
		}
		for _, packet := range historyPackets {
			// This combined scenario also bootstraps the sibling through the
			// same broker. Only the exact five protected interactive receipts
			// identify authored E and their reverse device receipts.
			if !interactiveIDs[packet.envelopeID] {
				continue
			}
			if !validHexID(packet.envelopeID, 64) || packet.routeRevision != 1 ||
				!((packet.recipientID == sender.ProfileID && packet.recipientDeviceID == sender.DeviceID) ||
					(packet.recipientID == recipient.ProfileID && packet.recipientDeviceID == recipient.DeviceID)) {
				t.Fatal("interactive packet left its exact route or device pair")
			}
			key := direction{packet.envelopeID, packet.recipientDeviceID}
			if previous, ok := unique[key]; ok && previous != packet {
				t.Fatal("an interactive retry changed its addressed packet")
			}
			unique[key] = packet
			if _, seen := events[packet.envelopeID]; !seen {
				events[packet.envelopeID] = packet
			}
		}
		if len(unique) != 10 || len(events) != 5 || len(result.InteractiveReceipts) != 5 {
			t.Fatalf("expected five interactive events with one reverse receipt each, got packets=%d events=%d protected receipts=%d",
				len(unique), len(events), len(result.InteractiveReceipts))
		}
		for _, committed := range result.InteractiveReceipts {
			event, exists := events[committed.EnvelopeID]
			if !exists || committed.SenderDeviceID == event.recipientDeviceID {
				t.Fatal("protected receipt did not name a distinct reverse device")
			}
			delete(events, committed.EnvelopeID)
			receipt, exists := unique[direction{committed.EnvelopeID, committed.SenderDeviceID}]
			if !exists || receipt.digest != committed.Digest || event.digest == receipt.digest ||
				// The three-client fixture runs production cleanup while moving
				// categories. Earlier acknowledged broker bytes may be gone;
				// unique records above are captured from exact successful submits.
				(os.Getenv("PAWTALK_QUALIFY_INTERACTIVE_SIBLING") != "1" &&
					(countRelayPacketDigest(packets, event.digest) != 1 || countRelayPacketDigest(packets, receipt.digest) != 1)) {
				t.Fatal("protected device receipt did not match the exact reverse broker packet")
			}
		}
		if lostReceipt.envelopeID == "" || lostReceipt != replayedReceipt || replayCount != 1 || earlyRetry != 0 || earlyACK != 0 || firstACKs != 1 {
			t.Fatalf("expected one exact interactive receipt retry after reopening before acknowledging inbound: replay=%d early retry=%d ACKs=%d early ACKs=%d",
				replayCount, earlyRetry, firstACKs, earlyACK)
		}
		t.Log("native Paw poll vote and close plus checklist mark projected on both devices after SQLCipher reopen")
		t.Log("five native encrypted event receipts matched protected sender delivery state; one exact receipt replay followed a lost reply and recipient reopen")
	} else if lost.recoverAfterExpiry {
		wantPackets += 5
		sender := fixture["sender"].(relayMailboxHTTPClientDevice).Expected
		recipient := fixture["recipient"].(relayMailboxHTTPClientDevice).Expected
		if prematureAttachment != 0 || !lost.markerExists("attachment-requested") || len(historyPackets) != 5 ||
			result.AttachmentBytes <= 1024*1024 || attachmentBytes != result.AttachmentBytes+16 || uploads < 4 || downloads == 0 {
			t.Fatalf("expected an expired original, recovery request and renewed delivery: packets=%d uploads=%d downloads=%d premature=%d", len(historyPackets), uploads, downloads, prematureAttachment)
		}
		original, request := historyPackets[0], historyPackets[1]
		if original.envelopeID == request.envelopeID || original.envelopeID == attachmentEnvelope || request.envelopeID == attachmentEnvelope ||
			original.recipientID != recipient.ProfileID || original.recipientDeviceID != recipient.DeviceID ||
			request.recipientID != sender.ProfileID || request.recipientDeviceID != sender.DeviceID {
			t.Fatal("recovery did not use an independent packet addressed to the original sender device")
		}
		want := map[[2]string]string{
			{original.envelopeID, recipient.DeviceID}: recipient.ProfileID,
			{request.envelopeID, sender.DeviceID}:     sender.ProfileID,
			{request.envelopeID, recipient.DeviceID}:  recipient.ProfileID,
			{attachmentEnvelope, recipient.DeviceID}:  recipient.ProfileID,
			{attachmentEnvelope, sender.DeviceID}:     sender.ProfileID,
		}
		for _, item := range historyPackets {
			key := [2]string{item.envelopeID, item.recipientDeviceID}
			if expected, exists := want[key]; !exists || expected != item.recipientID ||
				countRelayPacketDigest(packets, item.digest) != 1 {
				t.Fatal("recovery packet or receipt did not match the exact addressed Relay copy")
			}
			delete(want, key)
		}
		t.Log("native Paw requested an expired original once, received the renewed copy, and saved the exact file using Signal, SQLite and HTTPS")
	} else if lost.historyDirect {
		wantSubmits := 2
		candidateRelay, _ := fixture["candidateRelay"].(map[string]any)
		if lost.historyProfile == "profile" {
			wantSubmits++
		}
		if candidateRelay != nil {
			wantSubmits++
		}
		if os.Getenv("PAWTALK_QUALIFY_POST_ACCEPT_CANDIDATE") == "1" {
			wantSubmits++
		}
		wantPackets += wantSubmits
		sender := fixture["sender"].(relayMailboxHTTPClientDevice).Expected
		recipient := fixture["recipient"].(relayMailboxHTTPClientDevice).Expected
		if len(consentReplies) < 2 || consentReplies[0] || !consentReplies[len(consentReplies)-1] ||
			len(directSubmits) != wantSubmits || len(historyPackets) != wantSubmits {
			t.Fatalf("expected two-sided history traffic after consent: confirmations=%v, submits=%v, packets=%+v",
				consentReplies, directSubmits, historyPackets)
		}
		for _, status := range directSubmits {
			if status != http.StatusOK {
				t.Fatalf("protected history submission returned %d", status)
			}
		}
		message, receipt := historyPackets[0], historyPackets[1]
		if !validHexID(message.envelopeID, 64) || receipt.envelopeID != message.envelopeID || message.digest == receipt.digest ||
			message.recipientID != recipient.ProfileID || message.recipientDeviceID != recipient.DeviceID ||
			receipt.recipientID != sender.ProfileID || receipt.recipientDeviceID != sender.DeviceID ||
			countRelayPacketDigest(packets, message.digest) != 1 || countRelayPacketDigest(packets, receipt.digest) != 1 {
			t.Fatal("history message or authenticated receipt did not match the exact addressed broker packet")
		}
		if lost.historyProfile == "profile" {
			profile := historyPackets[2]
			if !validHexID(profile.envelopeID, 64) || profile.envelopeID == message.envelopeID || profile.routeRevision != 1 ||
				profile.recipientID != recipient.ProfileID || profile.recipientDeviceID != recipient.DeviceID ||
				countRelayPacketDigest(packets, profile.digest) != 1 {
				t.Fatal("expected one addressed profile packet under the established consent")
			}
			t.Log("native Paw exchanged the exact protected profile without altering recipient history or unread state")
		}
		if os.Getenv("PAWTALK_QUALIFY_POST_ACCEPT_CANDIDATE") == "1" {
			proposal := historyPackets[2]
			if !validHexID(proposal.envelopeID, 64) || proposal.envelopeID == message.envelopeID ||
				proposal.routeRevision != 1 || proposal.recipientID != recipient.ProfileID ||
				proposal.recipientDeviceID != recipient.DeviceID || countRelayPacketDigest(packets, proposal.digest) != 1 {
				t.Fatal("expected one private-room rendezvous over the existing exact E2EE carrier")
			}
		}
		if lost.historyProfile == "profile-incomplete" {
			t.Log("native Paw did not publish a profile while a current roster device lacked consent")
		}
		if candidateRelay != nil {
			proposal := historyPackets[3]
			if !validHexID(proposal.envelopeID, 64) || proposal.envelopeID == message.envelopeID ||
				proposal.envelopeID == historyPackets[2].envelopeID || proposal.routeRevision != 1 ||
				proposal.recipientID != recipient.ProfileID || proposal.recipientDeviceID != recipient.DeviceID ||
				countRelayPacketDigest(packets, proposal.digest) != 1 {
				t.Fatal("expected the signed candidate to cross A as one opaque addressed Signal ciphertext")
			}
			if offlineRequests == 0 && os.Getenv("PAWTALK_QUALIFY_EXACT_AUTO_STANDBY_TEXT") != "1" {
				t.Fatal("fixture did not refuse A traffic during standby delivery")
			}
			t.Log("native Paw confirmed B on both exact devices and kept A selected")
			t.Log("native Paw reopened both protected stores after the primary leases and invitation expired, then sent and acknowledged on B while A remained unavailable")
			t.Log("A kept its existing ciphertext and receipt; local B access removal and opt-out refused credential exchange")
		}
		if lost.historyRecovery && (message.routeRevision != 1 || receipt.routeRevision != 1) {
			t.Fatalf("restored message and receipt did not carry the first confirmed route revision: message=%d, receipt=%d",
				message.routeRevision, receipt.routeRevision)
		}
		if lost.historyFiles {
			if prematureAttachment != 0 || !lost.markerExists("attachment-requested") {
				t.Fatalf("attachment transferred or acknowledged before explicit request: %d", prematureAttachment)
			}
			if attachmentEnvelope != message.envelopeID || result.AttachmentBytes <= 1024*1024 || attachmentBytes != result.AttachmentBytes+16 ||
				reservation.RouteRevision != 1 || reservation.State != "reserved" || !validHexID(reservation.ObjectID, 64) ||
				uploads < 2 || downloads == 0 || receipt.routeRevision != 1 {
				t.Fatalf("attachment did not exercise the fenced large transfer and receipt: plaintext=%d ciphertext=%d revision=%d uploads=%d downloads=%d receipt revision=%d",
					result.AttachmentBytes, attachmentBytes, reservation.RouteRevision, uploads, downloads, receipt.routeRevision)
			}
			t.Log("native Friends deferred the attachment until explicitly requested, fetched it by address without a fresh listing, saved identical bytes, reopened both histories and verified delivery")
		} else {
			t.Log("native Friends conversation sent text, recipient history saved it, and sender history verified the device-delivered receipt")
		}
	} else if lost.bilateralConsent {
		wantPackets++
		wantSubmits := 2
		if lost.revokeConsent {
			wantSubmits = 3
		}
		if len(consentReplies) < 2 || consentReplies[0] || !consentReplies[len(consentReplies)-1] ||
			len(directSubmits) != wantSubmits || directSubmits[0] != http.StatusForbidden || directSubmits[1] != http.StatusOK ||
			(lost.revokeConsent && directSubmits[2] != http.StatusForbidden) {
			t.Fatalf("bilateral consent or ordinary traffic not enforced: confirmation replies=%v, submit statuses=%v", consentReplies, directSubmits)
		}
		if !validHexID(result.DirectDigest, 64) || countRelayPacketDigest(packets, result.DirectDigest) != 1 {
			t.Fatal("post-consent DM did not reach the broker exactly once")
		}
		t.Log("ordinary native DM was denied after one confirmation and reached the exact recipient with the established Signal session after both")
	}
	if lost.revokeConsent {
		if len(invalidations) != 2 || !validHexID(invalidations[0].requestID, 64) || !validHexID(invalidations[0].digest, 64) ||
			invalidations[0] != invalidations[1] || len(invalidateStatus) != 2 ||
			invalidateStatus[0] != http.StatusOK || invalidateStatus[1] != http.StatusOK {
			t.Fatalf("expected an exact successful revocation retry, attempts=%d statuses=%v", len(invalidations), invalidateStatus)
		}
		if lost.selectionRevocation {
			t.Log("native selection opt-out revoked both Relay directions; reselecting the route did not revive it and the exact invalidation settled after reopen")
		} else {
			t.Log("native block revoked both Relay directions; after a lost reply and storage reopen the exact invalidation settled and prior direct traffic was denied")
		}
	}
	if lost.historyRecovery {
		if !validHexID(confirmedDigest, 64) || len(recoveryLookups) < 2 || recoveryIssuance != 0 || offlineRequests == 0 {
			t.Fatalf("expected lookup-only recovery and real Relay outage: active lookups=%d, issue/confirm=%d, offline requests=%d",
				len(recoveryLookups), recoveryIssuance, offlineRequests)
		}
		for _, digest := range recoveryLookups {
			if digest != confirmedDigest {
				t.Fatal("restored active route used a different consent digest")
			}
		}
		t.Log("both native histories restored the original active consent after first-contact expiry and delivered the text queued during outage")
	}
	receiptCount, resolutionCount := countRelayPacketDigest(packets, result.ReceiptDigest), countRelayPacketDigest(packets, result.ResolutionDigest)
	// This three-client scenario deliberately runs the normal ACK cleanup
	// while transferring two categories. Earlier first-contact bytes may have
	// been removed from the live broker after exact retry/ACK checks above.
	if err != nil || (!lost.interactiveSibling && (len(packets) != wantPackets || receiptCount != 1 || resolutionCount != 1)) {
		t.Fatalf("expected one committed copy of the request and acceptance, got %d/%d broker packets, receipt=%d, resolution=%d: %v",
			len(packets), wantPackets, receiptCount, resolutionCount, err)
	}
	t.Log("native sender retransmitted the original Signal packet after a lost reply; native receiver reopened SQLCipher and retried its exact durable receipt without refetching")
	t.Log("native history accepted the request, sender committed and acknowledged the encrypted acceptance, and both profiles retained it after reopening")
}
