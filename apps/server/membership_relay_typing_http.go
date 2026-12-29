package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayTypingHTTPPath = "/api/dm/v1/typing"
const relayStockTypingNativeQualified = false

// This private handler is deliberately not registered on a stock listener.
// Registration requires a separately qualified connection budget, current
// Host authority and an installed two-client typing acceptance test.
type relayTypingHTTPHandler struct {
	mailbox     relayDeviceMailbox
	scope       relaypolicy.FriendCodeScope
	lane        *relaypolicy.TypingLane
	shortSlots  chan struct{}
	waitSlots   chan struct{}
	typingSlots chan struct{}
	rate        *relayRequestRate
	// Only the constructor binds production authorization. Tests can exercise
	// the strict wire and one-shot lane with a private authenticated fixture.
	authorize func(context.Context, [32]byte, string, relaypolicy.TypingAddress, bool, func() error) error
}

func newRelayTypingHTTPHandler(mailbox relayDeviceMailbox, sharedShortSlots chan struct{},
	sharedRate *relayRequestRate, maxWaiters int) http.Handler {
	return newRelayTypingHTTPHandlerWithBudget(mailbox, sharedShortSlots, sharedRate, maxWaiters, maxWaiters+1)
}

func newRelayTypingHTTPHandlerWithBudget(mailbox relayDeviceMailbox, sharedShortSlots chan struct{},
	sharedRate *relayRequestRate, maxWaiters, maxConnections int) http.Handler {
	if mailbox.gate == nil || mailbox.authorize == nil || mailbox.ownDeviceRevision != 0 ||
		sharedShortSlots == nil || cap(sharedShortSlots) < 1 || sharedRate == nil ||
		maxWaiters <= 0 || maxWaiters > 1024 || maxConnections <= maxWaiters ||
		maxConnections > 1025 {
		return http.NotFoundHandler()
	}
	handler := &relayTypingHTTPHandler{mailbox: mailbox, scope: mailbox.gate.authority.scope,
		lane: relaypolicy.NewTypingLane(maxWaiters, time.Now), shortSlots: sharedShortSlots,
		waitSlots: make(chan struct{}, maxWaiters), typingSlots: make(chan struct{}, maxConnections), rate: sharedRate}
	handler.authorize = mailbox.withAuthorizedTypingEffect
	return handler
}

// Reserve the one long wait inside the existing mailbox request budget before
// exposing the handler. Ordinary requests and short typing calls share the
// remaining slots. A larger Host budget is not a stock activation grant.
func attachQualifiedRelayTypingHTTP(handler *relayMailboxHTTPHandler,
	capacity relayCapacitySnapshot, maxInFlight int) error {
	if handler == nil || handler.typing != nil || maxInFlight < 2 ||
		cap(handler.slots) != maxInFlight || len(handler.slots) != 0 ||
		!capacity.typingEnabled || capacity.maxTypingWaiters != 1 ||
		capacity.maxTypingConnections != 2 {
		return errRelayCapacityApplication
	}
	short := make(chan struct{}, maxInFlight-1)
	typing, ok := newRelayTypingHTTPHandlerWithBudget(handler.mailbox, short, handler.requestRate, 1, 2).(*relayTypingHTTPHandler)
	if !ok {
		return errRelayCapacityApplication
	}
	handler.slots = short
	handler.typing = typing
	return nil
}

func (mailbox relayDeviceMailbox) withAuthorizedTypingEffect(ctx context.Context, binding [32]byte,
	credential string, address relaypolicy.TypingAddress, receiver bool, effect func() error) error {
	if mailbox.gate == nil || mailbox.authorize == nil ||
		mailbox.ownDeviceRevision != 0 || binding == [32]byte{} || effect == nil ||
		address.Relay != mailbox.gate.authority.scope.RelayID ||
		address.Generation != mailbox.gate.authority.scope.GenerationID {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	var effectErr error
	err := gate.withCurrentCommitted(ctx, func(ctx context.Context, tx *sql.Tx) error {
		needed := mailbox.sendScope()
		actorProfile, actorDevice := address.SenderProfile, address.SenderDevice
		if receiver {
			needed = mailbox.receiveScope()
			actorProfile, actorDevice = address.ReceiverProfile, address.ReceiverDevice
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, needed)
		if err != nil || session.Claim.ProfileID != actorProfile || session.Claim.DeviceID != actorDevice {
			return errRelayDirectRouteDenied
		}
		now := gate.clock()
		routeAddress := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{
			SenderID: address.SenderProfile, SenderDeviceID: address.SenderDevice,
			EnvelopeID: strings.Repeat("0", 64)}, RecipientID: address.ReceiverProfile,
			RecipientDeviceID: address.ReceiverDevice}
		window, err := mailbox.checkRoute(ctx, tx, routeAddress, now)
		if err != nil || window.Revision != address.RouteRevision ||
			!window.ExpiresAt.After(now) || session.ExpiresMS <= now.UnixMilli() {
			return errRelayDirectRouteDenied
		}
		grant := window.SenderGrantID
		if receiver {
			grant = window.RecipientGrantID
		}
		if session.GrantID != grant {
			return errRelayDirectRouteDenied
		}
		return nil
	}, func() { effectErr = effect() })
	if err != nil {
		return err
	}
	return effectErr
}

type relayTypingHTTPRequest struct {
	Op, ConversationID, SenderID, SenderDeviceID string
	ReceiverID, ReceiverDeviceID, Challenge      string
	EnvelopeID, Ciphertext                       string
	RouteRevision                                int64
}

func readRelayTypingHTTPRequest(body io.Reader) (relayTypingHTTPRequest, error) {
	var request relayTypingHTTPRequest
	fields := map[string]any{"op": &request.Op, "conversationId": &request.ConversationID,
		"senderId": &request.SenderID, "senderDeviceId": &request.SenderDeviceID,
		"receiverId": &request.ReceiverID, "receiverDeviceId": &request.ReceiverDeviceID,
		"routeRevision": &request.RouteRevision, "challenge": &request.Challenge,
		"envelopeId": &request.EnvelopeID, "ciphertext": &request.Ciphertext}
	decoder := json.NewDecoder(body)
	open, err := decoder.Token()
	if err != nil || open != json.Delim('{') {
		return request, errRelaySessionDenied
	}
	seen := make(map[string]bool, len(fields))
	for decoder.More() {
		name, err := decoder.Token()
		key, ok := name.(string)
		if err != nil || !ok || fields[key] == nil || seen[key] || decoder.Decode(fields[key]) != nil {
			return request, errRelaySessionDenied
		}
		seen[key] = true
	}
	closeToken, err := decoder.Token()
	if err != nil || closeToken != json.Delim('}') {
		return request, errRelaySessionDenied
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return request, errRelaySessionDenied
	}
	expected := []string{"op", "conversationId", "senderId", "senderDeviceId",
		"receiverId", "receiverDeviceId", "routeRevision"}
	switch request.Op {
	case "wait", "pulse":
		expected = append(expected, "challenge")
	case "challenge":
	default:
		return request, errRelaySessionDenied
	}
	if request.Op == "pulse" {
		expected = append(expected, "envelopeId", "ciphertext")
	}
	if len(seen) != len(expected) || request.RouteRevision < 1 || request.RouteRevision > relayHostSafeInteger ||
		!validHexID(request.ConversationID, 64) || !validHexID(request.SenderID, 64) ||
		!validHexID(request.SenderDeviceID, 64) || !validHexID(request.ReceiverID, 64) ||
		!validHexID(request.ReceiverDeviceID, 64) {
		return request, errRelaySessionDenied
	}
	for _, key := range expected {
		if !seen[key] {
			return request, errRelaySessionDenied
		}
	}
	if (request.Op == "wait" || request.Op == "pulse") && !validHexID(request.Challenge, 32) {
		return request, errRelaySessionDenied
	}
	if request.Op == "pulse" && !validHexID(request.EnvelopeID, 64) {
		return request, errRelaySessionDenied
	}
	return request, nil
}

func (handler *relayTypingHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if handler == nil || handler.lane == nil || handler.authorize == nil || handler.rate == nil ||
		r.URL.Path != relayTypingHTTPPath || r.URL.IsAbs() || r.URL.RawPath != "" ||
		r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	write := func(status int, value any) {
		if writeRelayMailboxHTTP(w, status, value) != nil {
			panic(http.ErrAbortHandler)
		}
	}
	if r.Method != http.MethodPost || !relayMailboxTLSRequest(r) ||
		r.Header.Get("Content-Type") != "application/json" || len(r.TransferEncoding) != 0 ||
		r.ContentLength <= 0 || r.ContentLength > 8192 {
		w.Header().Set("Connection", "close")
		write(http.StatusForbidden, map[string]string{"error": "denied"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	controller := http.NewResponseController(w)
	deadline, _ := ctx.Deadline()
	if controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
		panic(http.ErrAbortHandler)
	}
	defer func() {
		_ = controller.SetReadDeadline(time.Time{})
		_ = controller.SetWriteDeadline(time.Time{})
	}()
	request, err := readRelayTypingHTTPRequest(http.MaxBytesReader(w, r.Body, 8192))
	if err != nil {
		w.Header().Set("Connection", "close")
		write(http.StatusForbidden, map[string]string{"error": "denied"})
		return
	}
	if err = handler.rate.admitAuthentication(r.RemoteAddr); err != nil {
		write(http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
		return
	}
	select {
	case handler.typingSlots <- struct{}{}:
		defer func() { <-handler.typingSlots }()
	default:
		write(http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
		return
	}
	slots := handler.shortSlots
	if request.Op == "wait" {
		slots = handler.waitSlots
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		write(http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
		return
	}
	binding, err := relayTLSStateBinding(*r.TLS)
	if err != nil {
		write(http.StatusForbidden, map[string]string{"error": "denied"})
		return
	}
	credential, err := relayMailboxBearer(r.Header.Values("Authorization"))
	if err != nil {
		write(http.StatusForbidden, map[string]string{"error": "denied"})
		return
	}
	scope := handler.scope
	address := relaypolicy.TypingAddress{Relay: scope.RelayID, Generation: scope.GenerationID,
		Conversation: request.ConversationID, SenderProfile: request.SenderID,
		SenderDevice: request.SenderDeviceID, ReceiverProfile: request.ReceiverID,
		ReceiverDevice: request.ReceiverDeviceID, RouteRevision: request.RouteRevision}
	if request.Op == "wait" {
		var receive func(context.Context) (relaypolicy.TypingPulse, error)
		err = handler.authorize(ctx, binding, credential, address, true, func() error {
			_, wait, err := handler.lane.RegisterWithChallenge(address, request.Challenge)
			receive = wait
			return err
		})
		if err == nil {
			var pulse relaypolicy.TypingPulse
			pulse, err = receive(ctx)
			if err == nil {
				defer clear(pulse.Ciphertext)
				err = handler.authorize(ctx, binding, credential, address, true, func() error { return nil })
				if err == nil {
					write(http.StatusOK, map[string]string{
						"envelopeId": pulse.EnvelopeID,
						"ciphertext": base64.StdEncoding.EncodeToString(pulse.Ciphertext)})
				}
			}
		}
	} else if request.Op == "challenge" {
		var challenge string
		err = handler.authorize(ctx, binding, credential, address, false, func() error {
			var err error
			challenge, err = handler.lane.Lookup(address)
			return err
		})
		if err == nil {
			write(http.StatusOK, map[string]string{"challenge": challenge})
		}
	} else {
		var ciphertext []byte
		ciphertext, err = base64.StdEncoding.Strict().DecodeString(request.Ciphertext)
		if err == nil {
			defer clear(ciphertext)
			if base64.StdEncoding.EncodeToString(ciphertext) != request.Ciphertext {
				err = errRelaySessionDenied
			} else {
				err = handler.authorize(ctx, binding, credential, address, false, func() error {
					return handler.lane.Deliver(address, request.Challenge, request.EnvelopeID, ciphertext)
				})
			}
		}
		if err == nil {
			write(http.StatusOK, map[string]bool{"accepted": true})
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			panic(http.ErrAbortHandler)
		}
		write(http.StatusForbidden, map[string]string{"error": "denied"})
	}
}
