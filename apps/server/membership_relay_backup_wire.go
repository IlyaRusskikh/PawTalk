package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"strconv"
	"time"
)

const (
	relayCheckpointRequestLimit   = 4096
	relayCheckpointReleaseLimit   = 128
	relayCheckpointReplyMACSize   = sha256.Size
	relayCheckpointWireFrameLimit = 1 << 20
	// Go and Python can sample adjacent Windows clock ticks on the same host.
	relayCheckpointClockLeadMS          = 5
	relayCheckpointTerminalRequest byte = 2
	relayCheckpointTerminalAck     byte = 3
)

var errRelayCheckpointWireDenied = errors.New("private Relay checkpoint capture denied")

type relayCheckpointDuplex interface {
	io.Reader
	io.Writer
	SetDeadline(time.Time) error
}

type relayCheckpointChallenge struct {
	Nonce string `json:"nonce"`
	MAC   string `json:"mac"`
}

type relayCheckpointWireRequest struct {
	Nonce string `json:"nonce"`
	relaySQLiteCheckpointRequest
	IssuedAtMS     int64  `json:"issuedAtMs"`
	ExpiresAtMS    int64  `json:"expiresAtMs"`
	MaxBrokerBytes int64  `json:"maxBrokerBytes"`
	MAC            string `json:"mac"`
}

type relayCheckpointWirePolicy struct {
	stateBinding   string
	maxAttachments int64
	maxBrokerBytes int64
	// Bound by the trusted local supervisor to this exact runtime. Loss of
	// continuity is sticky. The pause must outlive the wire exchange and any
	// Manager publication. The wire never opens or resumes this pause.
	requirePaused func(relayHostBinding) error
	// Called once per exact Compose checkpoint offer before acquiring the
	// Server effect fence. It may query the Host and must never run under it.
	requireHostPaused func(relayHostBinding) error
	// A qualified supervisor enables this mode on its pinned private channel.
	// The exchange keeps all writers fenced until the authenticated release.
	retainUntilRelease bool
	// Only the Windows native bootstrap's inherited channel can opt in.
	terminalOnly bool
}

type relayCheckpointRelease struct {
	Revision int64  `json:"revision"`
	MAC      string `json:"mac"`
}

func relayCheckpointReleaseMAC(secret [32]byte, domain, nonce, requestMAC, replyMAC string, revision int64) ([]byte, error) {
	return relayHostMAC(secret, domain, nonce, requestMAC, replyMAC, strconv.FormatInt(revision, 10))
}

func readRelayCheckpointRelease(stream io.Reader, secret [32]byte, nonce, requestMAC, replyMAC string) (int64, error) {
	body, err := readRelayCheckpointFrame(stream, relayCheckpointReleaseLimit)
	if err != nil {
		return 0, err
	}
	var release relayCheckpointRelease
	if err := json.Unmarshal(body, &release); err != nil {
		return 0, errRelayCheckpointWireDenied
	}
	canonical, err := json.Marshal(release)
	if err != nil || !bytes.Equal(body, canonical) || release.Revision <= 1 || release.Revision > relayHostSafeInteger ||
		!validHexID(release.MAC, 64) {
		return 0, errRelayCheckpointWireDenied
	}
	proof, err := relayCheckpointReleaseMAC(secret, "pawtalk-relay-checkpoint-wire-release-v1", nonce, requestMAC, replyMAC, release.Revision)
	actual, _ := hex.DecodeString(release.MAC)
	if err != nil || !hmac.Equal(proof, actual) {
		return 0, errRelayCheckpointWireDenied
	}
	return release.Revision, nil
}

func relayCheckpointReplyLimit(maxAttachments int64) (uint32, bool) {
	const fixed = relayCheckpointRequestLimit + relayCheckpointReplyMACSize
	if maxAttachments <= 0 || maxAttachments > (relayCheckpointWireFrameLimit-fixed)/192 {
		return 0, false
	}
	return uint32(fixed + 192*maxAttachments), true
}

func relayCheckpointChallengeMAC(secret [32]byte, binding relayHostBinding, state, nonce string, retained bool) ([]byte, error) {
	domain := "pawtalk-relay-checkpoint-wire-challenge-v1"
	if retained {
		domain = "pawtalk-relay-checkpoint-wire-retained-challenge-v1"
	}
	return relayHostMAC(secret, domain, binding.Project, binding.RelayID,
		binding.Generation, binding.RuntimeID, state, nonce)
}

func (request relayCheckpointWireRequest) mac(secret [32]byte) ([]byte, error) {
	binding, head := request.Binding, request.Head
	return relayHostMAC(secret, "pawtalk-relay-checkpoint-wire-request-v1", binding.Project, binding.RelayID,
		binding.Generation, binding.RuntimeID, request.StateBinding, request.Nonce,
		strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest, request.OperationID,
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10),
		strconv.FormatInt(request.MaxBrokerBytes, 10))
}

func relayCheckpointReplyMAC(secret [32]byte, nonce, requestMAC string, receipt []byte) ([]byte, error) {
	digest := sha256.Sum256(receipt)
	return relayHostMAC(secret, "pawtalk-relay-checkpoint-wire-receipt-v1", nonce, requestMAC, hex.EncodeToString(digest[:]))
}

// Requiring canonical encoding rejects missing, duplicate, recased and unknown
// keys under json.Unmarshal's permissive struct matching rules.
func decodeRelayCheckpointWireRequest(body []byte) (relayCheckpointWireRequest, error) {
	var request relayCheckpointWireRequest
	if err := json.Unmarshal(body, &request); err != nil {
		return relayCheckpointWireRequest{}, errRelayCheckpointWireDenied
	}
	canonical, err := json.Marshal(request)
	if err != nil || !bytes.Equal(body, canonical) || !request.relaySQLiteCheckpointRequest.valid() ||
		!validHexID(request.Nonce, 64) || !validHexID(request.MAC, 64) ||
		request.IssuedAtMS <= 0 || request.ExpiresAtMS > relayHostSafeInteger ||
		request.ExpiresAtMS <= request.IssuedAtMS || request.ExpiresAtMS-request.IssuedAtMS > relayHostObservationMaxMillis ||
		request.MaxBrokerBytes <= 0 || request.MaxBrokerBytes > relayHostSafeInteger {
		return relayCheckpointWireRequest{}, errRelayCheckpointWireDenied
	}
	return request, nil
}

func relayCheckpointRequestWindow(request relayCheckpointWireRequest, nowMS int64) time.Duration {
	if request.IssuedAtMS-nowMS > relayCheckpointClockLeadMS || nowMS >= request.ExpiresAtMS {
		return 0
	}
	// A tolerated clock lead never extends the signed interval. The enclosing
	// monotonic challenge deadline still bounds the complete exchange.
	return time.Duration(min(request.ExpiresAtMS-nowMS, request.ExpiresAtMS-request.IssuedAtMS)) * time.Millisecond
}

func readRelayCheckpointFrame(stream io.Reader, limit uint32) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > limit || uint64(length) > uint64(math.MaxInt) {
		return nil, errRelayCheckpointWireDenied
	}
	body := make([]byte, int(length))
	_, err := io.ReadFull(stream, body)
	return body, err
}

func writeRelayCheckpointFrame(stream io.Writer, body []byte, limit uint32) error {
	if len(body) == 0 || uint64(len(body)) > uint64(limit) {
		return errRelayCheckpointWireDenied
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(body)))
	for _, part := range [][]byte{header[:], body} {
		if count, err := stream.Write(part); err != nil || count != len(part) {
			return errors.Join(io.ErrShortWrite, err)
		}
	}
	return nil
}

// Wait for a cancellation deadline write before a managed stream can be reused.
// Stopping an AfterFunc does not wait when its callback has already started.
func armRelayCheckpointCancelDeadline(ctx context.Context, stream relayCheckpointDuplex) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = stream.SetDeadline(time.Now())
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

// Serve one exchange on the private channel already pinned and owned by the
// supervisor. There is no listener or retry here. A staged receipt attests the
// copied bytes. Final mode also verifies release before resuming any writer.
func serveRelayCheckpointCapture(ctx context.Context, stream relayCheckpointDuplex, mailbox relayDeviceMailbox,
	staging *os.Root, policy relayCheckpointWirePolicy) error {
	gate := mailbox.gate
	limit, bounded := relayCheckpointReplyLimit(policy.maxAttachments)
	if stream == nil || gate == nil || gate.runtime == nil || gate.secret == [32]byte{} || mailbox.attachments == nil ||
		staging == nil || !validHexID(policy.stateBinding, 64) || policy.requirePaused == nil || !bounded ||
		policy.maxAttachments < mailbox.attachments.limits.MaxReservations ||
		policy.maxBrokerBytes <= 0 || policy.maxBrokerBytes > relayHostSafeInteger || (policy.terminalOnly && !policy.retainUntilRelease) {
		return errRelayCheckpointWireDenied
	}
	if _, capable := mailbox.broker.(relayBrokerCheckpointProvider); !capable {
		return errRelayCheckpointWireDenied
	}
	if _, finalCapable := mailbox.broker.(relayFinalBrokerCheckpointProvider); policy.retainUntilRelease && !finalCapable {
		return errRelayCheckpointWireDenied
	}
	binding := gate.runtime.hostBinding(gate.project)
	if !binding.valid() || policy.requirePaused(binding) != nil {
		return errRelayCheckpointWireDenied
	}
	ctx, cancel := context.WithTimeout(ctx, relayHostObservationMaxMillis*time.Millisecond)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if ctx.Err() != nil || stream.SetDeadline(deadline) != nil {
		return errRelayCheckpointWireDenied
	}
	defer armRelayCheckpointCancelDeadline(ctx, stream)()
	nonce, err := randomHex(32)
	if err != nil {
		return err
	}
	mac, err := relayCheckpointChallengeMAC(gate.secret, binding, policy.stateBinding, nonce, policy.retainUntilRelease)
	if err != nil {
		return err
	}
	challenge, err := json.Marshal(relayCheckpointChallenge{Nonce: nonce, MAC: hex.EncodeToString(mac)})
	if err != nil {
		return err
	}
	if err := writeRelayCheckpointFrame(stream, challenge, relayCheckpointRequestLimit); err != nil {
		return err
	}
	body, err := readRelayCheckpointFrame(stream, relayCheckpointRequestLimit)
	if err != nil {
		return err
	}
	request, err := decodeRelayCheckpointWireRequest(body)
	nowMS := time.Now().UnixMilli()
	window := relayCheckpointRequestWindow(request, nowMS)
	if err != nil || request.Binding != binding || request.StateBinding != policy.stateBinding || request.Nonce != nonce ||
		request.MaxBrokerBytes > policy.maxBrokerBytes || window <= 0 {
		return errRelayCheckpointWireDenied
	}
	expected, err := request.mac(gate.secret)
	actual, _ := hex.DecodeString(request.MAC)
	if err != nil || !hmac.Equal(expected, actual) || policy.requirePaused(binding) != nil {
		return errRelayCheckpointWireDenied
	}
	held, finish := context.WithTimeout(ctx, window)
	defer finish()
	heldDeadline, _ := held.Deadline()
	if err := stream.SetDeadline(heldDeadline); err != nil {
		return err
	}
	send := func(active context.Context, checkpoint relayAggregateCheckpoint, check func() error) (string, error) {
		receipt, err := json.Marshal(checkpoint)
		if err != nil || uint64(len(receipt))+relayCheckpointReplyMACSize > uint64(limit) ||
			active.Err() != nil || check() != nil {
			return "", errRelayCheckpointWireDenied
		}
		mac, err := relayCheckpointReplyMAC(gate.secret, nonce, request.MAC, receipt)
		if err != nil {
			return "", err
		}
		if err := active.Err(); err != nil {
			return "", err
		}
		replyMAC := hex.EncodeToString(mac)
		return replyMAC, writeRelayCheckpointFrame(stream, append(mac, receipt...), limit)
	}
	if policy.retainUntilRelease {
		var replyMAC string
		var releaseRevision int64
		_, err := mailbox.captureAggregateRelayCheckpoint(held, staging, request.relaySQLiteCheckpointRequest,
			request.MaxBrokerBytes, func(capture context.Context, checkpoint relayAggregateCheckpoint, requireCurrent func() error) error {
				captureDeadline, _ := capture.Deadline()
				if err := stream.SetDeadline(captureDeadline); err != nil {
					return err
				}
				defer armRelayCheckpointCancelDeadline(capture, stream)()
				requirePause := func() error {
					return requireCurrent()
				}
				if err := requirePause(); err != nil {
					return err
				}
				sentMAC, err := send(capture, checkpoint, requireCurrent)
				if err != nil {
					return err
				}
				if err := requirePause(); err != nil {
					return err
				}
				if policy.terminalOnly {
					var command [1]byte
					if _, err := io.ReadFull(stream, command[:]); err != nil {
						return err
					}
					if command[0] != relayCheckpointTerminalRequest || requirePause() != nil {
						return errRelayCheckpointWireDenied
					}
					return errRelayCheckpointTerminalRequested
				}
				revision, err := readRelayCheckpointRelease(stream, gate.secret, nonce, request.MAC, sentMAC)
				if err != nil {
					return err
				}
				replyMAC, releaseRevision = sentMAC, revision
				return requirePause()
			})
		if policy.terminalOnly && err == errRelayCheckpointTerminalRetired {
			if held.Err() != nil || policy.requirePaused(binding) != nil {
				return errRelayCheckpointWireDenied
			}
			if n, err := stream.Write([]byte{relayCheckpointTerminalAck}); err != nil {
				return err
			} else if n != 1 {
				return io.ErrShortWrite
			}
			return nil
		}
		if err != nil {
			return err
		}
		if err := held.Err(); err != nil {
			return err
		}
		proof, err := relayCheckpointReleaseMAC(gate.secret, "pawtalk-relay-checkpoint-wire-released-v1", nonce, request.MAC, replyMAC, releaseRevision)
		if err != nil {
			return err
		}
		ack, err := json.Marshal(relayCheckpointRelease{Revision: releaseRevision, MAC: hex.EncodeToString(proof)})
		if err != nil {
			return err
		}
		return writeRelayCheckpointFrame(stream, ack, relayCheckpointReleaseLimit)
	}
	checkpoint, err := mailbox.produceAggregateRelayCheckpoint(held, staging, request.relaySQLiteCheckpointRequest, request.MaxBrokerBytes)
	if err != nil {
		return err
	}
	_, err = send(held, checkpoint, func() error { return policy.requirePaused(binding) })
	return err
}
