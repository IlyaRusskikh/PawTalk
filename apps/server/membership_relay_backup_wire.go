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
	relayCheckpointReplyMACSize   = sha256.Size
	relayCheckpointWireFrameLimit = 1 << 20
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
	// An independently authenticated supervisor may confirm that any final
	// record was durably invalidated before the application releases its fence.
	// This callback runs after the staged receipt was sent, under the retained
	// broker and application fences. No existing wire acknowledgement suffices.
	confirmRelease func(context.Context, relaySQLiteCheckpointRequest, func() error) error
}

func relayCheckpointReplyLimit(maxAttachments int64) (uint32, bool) {
	const fixed = relayCheckpointRequestLimit + relayCheckpointReplyMACSize
	if maxAttachments <= 0 || maxAttachments > (relayCheckpointWireFrameLimit-fixed)/192 {
		return 0, false
	}
	return uint32(fixed + 192*maxAttachments), true
}

func relayCheckpointChallengeMAC(secret [32]byte, binding relayHostBinding, state, nonce string) ([]byte, error) {
	return relayHostMAC(secret, "pawtalk-relay-checkpoint-wire-challenge-v1", binding.Project, binding.RelayID,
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

// Serve one exchange on the private channel already pinned and owned by the
// supervisor. There is no listener or retry here. A receipt attests staged
// bytes, while final publication still requires the outer pause to remain
// closed after the aggregate producer releases its narrower internal freeze.
func serveRelayCheckpointCapture(ctx context.Context, stream relayCheckpointDuplex, mailbox relayDeviceMailbox,
	staging *os.Root, policy relayCheckpointWirePolicy) error {
	gate := mailbox.gate
	limit, bounded := relayCheckpointReplyLimit(policy.maxAttachments)
	if stream == nil || gate == nil || gate.runtime == nil || gate.secret == [32]byte{} || mailbox.attachments == nil ||
		staging == nil || !validHexID(policy.stateBinding, 64) || policy.requirePaused == nil || !bounded ||
		policy.maxAttachments < mailbox.attachments.limits.MaxReservations ||
		policy.maxBrokerBytes <= 0 || policy.maxBrokerBytes > relayHostSafeInteger {
		return errRelayCheckpointWireDenied
	}
	if _, capable := mailbox.broker.(relayBrokerCheckpointProvider); !capable {
		return errRelayCheckpointWireDenied
	}
	if _, finalCapable := mailbox.broker.(relayFinalBrokerCheckpointProvider); policy.confirmRelease != nil && !finalCapable {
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
	stop := context.AfterFunc(ctx, func() { _ = stream.SetDeadline(time.Now()) })
	defer stop()
	nonce, err := randomHex(32)
	if err != nil {
		return err
	}
	mac, err := relayCheckpointChallengeMAC(gate.secret, binding, policy.stateBinding, nonce)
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
	if err != nil || request.Binding != binding || request.StateBinding != policy.stateBinding || request.Nonce != nonce ||
		request.MaxBrokerBytes > policy.maxBrokerBytes || nowMS < request.IssuedAtMS || nowMS >= request.ExpiresAtMS {
		return errRelayCheckpointWireDenied
	}
	expected, err := request.mac(gate.secret)
	actual, _ := hex.DecodeString(request.MAC)
	if err != nil || !hmac.Equal(expected, actual) || policy.requirePaused(binding) != nil {
		return errRelayCheckpointWireDenied
	}
	held, finish := context.WithTimeout(ctx, time.Duration(request.ExpiresAtMS-nowMS)*time.Millisecond)
	defer finish()
	heldDeadline, _ := held.Deadline()
	if err := stream.SetDeadline(heldDeadline); err != nil {
		return err
	}
	send := func(active context.Context, checkpoint relayAggregateCheckpoint) error {
		receipt, err := json.Marshal(checkpoint)
		if err != nil || uint64(len(receipt))+relayCheckpointReplyMACSize > uint64(limit) ||
			active.Err() != nil || policy.requirePaused(binding) != nil {
			return errRelayCheckpointWireDenied
		}
		mac, err := relayCheckpointReplyMAC(gate.secret, nonce, request.MAC, receipt)
		if err != nil {
			return err
		}
		if err := active.Err(); err != nil {
			return err
		}
		return writeRelayCheckpointFrame(stream, append(mac, receipt...), limit)
	}
	if policy.confirmRelease != nil {
		_, err := mailbox.captureAggregateRelayCheckpoint(held, staging, request.relaySQLiteCheckpointRequest,
			request.MaxBrokerBytes, func(capture context.Context, checkpoint relayAggregateCheckpoint, requireCurrent func() error) error {
				captureDeadline, _ := capture.Deadline()
				if err := stream.SetDeadline(captureDeadline); err != nil {
					return err
				}
				stopCapture := context.AfterFunc(capture, func() { _ = stream.SetDeadline(time.Now()) })
				defer stopCapture()
				requirePause := func() error {
					if policy.requirePaused(binding) != nil {
						return errRelayCheckpointWireDenied
					}
					return requireCurrent()
				}
				if err := requirePause(); err != nil {
					return err
				}
				if err := send(capture, checkpoint); err != nil {
					return err
				}
				if err := requirePause(); err != nil {
					return err
				}
				if err := policy.confirmRelease(capture, request.relaySQLiteCheckpointRequest, requirePause); err != nil {
					return err
				}
				return requirePause()
			})
		return err
	}
	checkpoint, err := mailbox.produceAggregateRelayCheckpoint(held, staging, request.relaySQLiteCheckpointRequest, request.MaxBrokerBytes)
	if err != nil {
		return err
	}
	return send(held, checkpoint)
}
