//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// One native process owns two independent SQLCipher/Signal profiles and
// transports their exact protected control pages over this Go Host-v4 Relay.
// This does not enable production withdrawal or certify historical fanout.
func TestOpaqueFriendDecisionPagesNativePinnedHostV4HTTPS(t *testing.T) {
	electron := nativeRelayElectron(t)
	var baseline []dm10WireShape
	for _, kind := range []string{"shorten", "withdraw"} {
		t.Run(kind, func(t *testing.T) {
			var mu sync.Mutex
			var transcript []dm10WireShape
			runOpaqueFriendHTTPWorldWithHook(t, kind, nil, nil, true,
				func(mailbox relayDeviceMailbox, fixture *relayDirectRouteTestFixture) {
					mailbox.gate.runtime.limits.ChallengeTTL = 10 * time.Second
					ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
					defer cancel()
					stock := newRelayMailboxHTTPHandler(mailbox, 8)
					server, certificate := newRelayAttachmentHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						body, _ := io.ReadAll(io.LimitReader(r.Body, 70<<10))
						r.Body = io.NopCloser(bytes.NewReader(body))
						var request struct {
							Op         string `json:"op"`
							Ciphertext string `json:"ciphertext"`
						}
						_ = json.Unmarshal(body, &request)
						observed := &dm10ObservedResponse{ResponseWriter: w}
						stock.ServeHTTP(observed, r)
						shape := dm10WireShape{op: request.Op, requestBytes: len(body), status: observed.status,
							responseBytes: observed.bytes, control: observed.Header().Get("PawTalk-Preaccept-Control") == "1"}
						if request.Ciphertext != "" {
							ciphertext, err := base64.StdEncoding.Strict().DecodeString(request.Ciphertext)
							if err != nil || len(ciphertext) == 0 {
								t.Error("invalid native Signal ciphertext")
							} else {
								shape.ciphertextBytes = len(ciphertext)
								shape.signalType = ciphertext[0]
							}
						}
						mu.Lock()
						transcript = append(transcript, shape)
						mu.Unlock()
					}))
					fingerprint := sha256.Sum256(certificate.Certificate[0])
					pkcs8 := func(key ed25519.PrivateKey) string {
						der, err := x509.MarshalPKCS8PrivateKey(key)
						if err != nil {
							t.Fatal(err)
						}
						return base64.StdEncoding.EncodeToString(der)
					}
					party := func(profile, device string, signer testMemberSigner) map[string]any {
						roster, err := loadRelayRoster(ctx, fixture.store.db, fixture.scope, profile)
						if err != nil {
							t.Fatal(err)
						}
						return map[string]any{"profileId": profile, "deviceId": device, "rosterHead": roster.head,
							"rootKey": pkcs8(signer.root), "deviceKey": pkcs8(signer.device)}
					}
					input, err := json.Marshal(map[string]any{
						"dialOrigin": server.URL, "origin": "https://relay.pawtalk.net",
						"certPem":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
						"fingerprint": hex.EncodeToString(fingerprint[:]), "relayId": fixture.scope.RelayID,
						"generationId": fixture.scope.GenerationID, "nowMs": fixture.now.UnixMilli(),
						"expiresAtMs": fixture.now.Add(40 * time.Second).UnixMilli(),
						"requestId":   strings.Repeat("1", 64),
						"sender":      party(fixture.permission.SenderID, fixture.permission.SenderDeviceID, fixture.senderSigner),
						"recipient":   party(fixture.permission.RecipientID, fixture.permission.RecipientDeviceID, fixture.recipientSigner),
					})
					if err != nil {
						t.Fatal(err)
					}
					defer clear(input)
					script, err := filepath.Abs(filepath.Join("..", "client", "windows", "tests", "friends-preaccept-continuation-native.cjs"))
					if err != nil {
						t.Fatal(err)
					}
					command := exec.CommandContext(ctx, electron, script, t.TempDir(), kind, "2", "--go-live")
					hideWindow(command)
					command.Env = os.Environ()
					command.Stdin = bytes.NewReader(input)
					output, err := command.CombinedOutput()
					if err != nil {
						t.Fatalf("native control pages: %v\n%s", err, output)
					}
					var result struct {
						Kind         string `json:"kind"`
						Version      string `json:"version"`
						ControlPages int    `json:"controlPages"`
					}
					if json.Unmarshal(bytes.TrimSpace(output), &result) != nil || result.Kind != kind || result.Version != "2" || result.ControlPages < 3 {
						t.Fatalf("incomplete native control receipt: %s", output)
					}
					t.Logf("native Host-v4 control pages: %d", result.ControlPages)
				})
			if baseline == nil {
				baseline = transcript
			} else if !slices.Equal(baseline, transcript) {
				t.Fatalf("Relay-visible control transcript differs: first=%v, %s=%v", baseline, kind, transcript)
			}
		})
	}
}

type dm10WireShape struct {
	op                                                   string
	requestBytes, responseBytes, status, ciphertextBytes int
	signalType                                           byte
	control                                              bool
}

type dm10ObservedResponse struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *dm10ObservedResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *dm10ObservedResponse) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *dm10ObservedResponse) Write(p []byte) (int, error) {
	w.bytes += len(p)
	return w.ResponseWriter.Write(p)
}
