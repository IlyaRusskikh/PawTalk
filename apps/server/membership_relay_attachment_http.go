package main

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayAttachmentHTTPManifestLimit = ((relayMailboxCiphertextLimit + 2) / 3 * 4) + 4096
	relayAttachmentHTTPTimeout       = 2 * time.Minute
)

type relayAttachmentHTTPReply struct {
	ObjectID string `json:"objectId"`
	State    string `json:"state"`
}

type relayAttachmentV2HTTPReply struct {
	relayAttachmentHTTPReply
	RouteRevision int64 `json:"routeRevision"`
}

type relayAttachmentReferenceHTTPReply struct {
	ObjectID      string `json:"objectId"`
	RouteRevision int64  `json:"routeRevision"`
	ExpiresAtMS   int64  `json:"expiresAtMs"`
}

type relayAttachmentUploadHTTPReply struct {
	relayAttachmentHTTPReply
	Offset int64 `json:"offset"`
}

func (handler *relayMailboxHTTPHandler) attachmentHTTPReady() bool {
	return handler.transferSlots != nil && handler.mailbox.attachmentStorageReady()
}

func (handler *relayMailboxHTTPHandler) attachmentResumeHTTPReady() bool {
	if !handler.attachmentHTTPReady() {
		return false
	}
	_, ok := handler.mailbox.attachments.files.(relayAttachmentResumableStore)
	return ok
}

func (handler *relayMailboxHTTPHandler) acquireAttachmentTransfer() (func(), bool) {
	select {
	case handler.transferSlots <- struct{}{}:
		return func() { <-handler.transferSlots }, true
	default:
		return nil, false
	}
}

func (handler *relayMailboxHTTPHandler) acquireAttachmentUpload() (func(), bool) {
	if handler.mailbox.gate.resourcePressure.constrained(time.Now()) {
		return nil, false
	}
	return handler.acquireAttachmentTransfer()
}

func attachmentHTTPReply(record relaypolicy.AttachmentReservation) (relayAttachmentHTTPReply, error) {
	status := ""
	switch record.State {
	case relaypolicy.AttachmentReserved:
		status = "reserved"
	case relaypolicy.AttachmentPublished:
		status = "published"
	default:
		return relayAttachmentHTTPReply{}, relaypolicy.ErrAttachmentUnavailable
	}
	return relayAttachmentHTTPReply{ObjectID: hex.EncodeToString(record.ID[:]), State: status}, nil
}

func attachmentUploadHTTPReply(state relayAttachmentUploadState) (relayAttachmentUploadHTTPReply, error) {
	record, err := attachmentHTTPReply(state.record)
	return relayAttachmentUploadHTTPReply{relayAttachmentHTTPReply: record, Offset: state.offset}, err
}

func decodeRelayAttachmentHex(value string) ([32]byte, bool) {
	var decoded [32]byte
	if !validHexID(value, len(decoded)*2) {
		return decoded, false
	}
	_, err := hex.Decode(decoded[:], []byte(value))
	return decoded, err == nil
}

func decodeHTTPAttachmentIDs(values []string) ([][32]byte, error) {
	if len(values) == 0 || len(values) > relaypolicy.MaxDeviceAttachments {
		return nil, relaypolicy.ErrAttachmentUnavailable
	}
	ids := make([][32]byte, 0, len(values))
	for _, value := range values {
		id, ok := decodeRelayAttachmentHex(value)
		if !ok || id == [32]byte{} {
			return nil, relaypolicy.ErrAttachmentUnavailable
		}
		ids = append(ids, id)
	}
	// The admission writer also checks uniqueness and exact replay order.
	return ids, nil
}

func (handler *relayMailboxHTTPHandler) reserveAttachmentHTTP(ctx context.Context, request relayMailboxHTTPRequest,
	binding [32]byte, credential string, reply func(any) error) error {
	if !handler.attachmentHTTPReady() || !validHexID(request.recipientID, 64) ||
		!validHexID(request.recipientDeviceID, 64) || !validHexID(request.envelopeID, 64) ||
		request.expiresAtMS <= 0 || request.expiresAtMS > relayHostSafeInteger ||
		request.ciphertextBytes <= 0 || request.ciphertextBytes > relayHostSafeInteger {
		return relaypolicy.ErrAttachmentUnavailable
	}
	id, validID := decodeRelayAttachmentHex(request.requestID)
	digest, validDigest := decodeRelayAttachmentHex(request.digest)
	if !validID || id == [32]byte{} || !validDigest {
		return relaypolicy.ErrAttachmentUnavailable
	}
	record, err := handler.mailbox.attachments.reserve(ctx, binding, credential, relayAttachmentSubmission{
		RequestID: id, RecipientID: request.recipientID, RecipientDeviceID: request.recipientDeviceID,
		EnvelopeID: request.envelopeID, ExpiresAt: time.UnixMilli(request.expiresAtMS),
		CiphertextBytes: request.ciphertextBytes, CiphertextDigest: digest, RouteRevision: request.routeRevision,
	})
	if err != nil {
		return err
	}
	wire, err := attachmentHTTPReply(record)
	if err != nil {
		return err
	}
	if request.op == "reserveAttachmentV2" {
		revision := record.Request.RouteRevision
		if revision <= 0 || revision > relayHostSafeInteger {
			return relaypolicy.ErrAttachmentUnavailable
		}
		return reply(relayAttachmentV2HTTPReply{relayAttachmentHTTPReply: wire, RouteRevision: revision})
	}
	return reply(wire)
}

func (handler *relayMailboxHTTPHandler) fetchAttachmentReferenceHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error) error {
	key, id, ok := relayAttachmentHTTPAddress(request)
	if !ok || !handler.attachmentHTTPReady() {
		return relaypolicy.ErrAttachmentUnavailable
	}
	return handler.mailbox.withAttachmentHandoff(ctx, binding, credential, key, id,
		func(handoff context.Context, record relaypolicy.AttachmentReservation) error {
			revision, expiry := record.Request.RouteRevision, record.Request.ExpiresAt.UnixMilli()
			if revision <= 0 || revision > relayHostSafeInteger || expiry <= 0 || expiry > relayHostSafeInteger {
				return relaypolicy.ErrAttachmentUnavailable
			}
			return relayMailboxHandoff(handoff, controller, func() error {
				return reply(relayAttachmentReferenceHTTPReply{
					ObjectID: hex.EncodeToString(record.ID[:]), RouteRevision: revision, ExpiresAtMS: expiry,
				})
			})
		})
}

func relayAttachmentHTTPAddress(request relayMailboxHTTPRequest) (relaypolicy.DeviceEnvelopeKey, [32]byte, bool) {
	id, validID := decodeRelayAttachmentHex(request.objectID)
	if !validID || id == [32]byte{} || !validHexID(request.senderID, 64) ||
		!validHexID(request.senderDeviceID, 64) || !validHexID(request.envelopeID, 64) {
		return relaypolicy.DeviceEnvelopeKey{}, [32]byte{}, false
	}
	return relaypolicy.DeviceEnvelopeKey{
		SenderID: request.senderID, SenderDeviceID: request.senderDeviceID, EnvelopeID: request.envelopeID,
	}, id, true
}

func (handler *relayMailboxHTTPHandler) serveAttachmentUploadHTTP(w http.ResponseWriter, r *http.Request) {
	controller := http.NewResponseController(w)
	ctx, cancel := context.WithTimeout(r.Context(), relayAttachmentHTTPTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
		panic(http.ErrAbortHandler)
	}
	defer func() {
		_ = controller.SetReadDeadline(time.Time{})
		_ = controller.SetWriteDeadline(time.Time{})
	}()
	deny := func(status int, reason string) {
		w.Header().Set("Connection", "close")
		if err := writeRelayMailboxHTTP(w, status, map[string]string{"error": reason}); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
	kinds, ids := r.Header.Values("Content-Type"), r.Header.Values("PawTalk-Attachment-Id")
	chunk := r.Method == http.MethodPatch
	offsets := r.Header.Values("PawTalk-Attachment-Offset")
	if !relayMailboxTLSRequest(r) || !handler.attachmentHTTPReady() ||
		len(kinds) != 1 || kinds[0] != "application/octet-stream" || len(ids) != 1 ||
		len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Encoding")) != 0 || r.ContentLength <= 0 ||
		r.ContentLength > min(handler.mailbox.attachments.limits.MaxAttachmentBytes, relayHostSafeInteger) {
		deny(http.StatusForbidden, "denied")
		return
	}
	var offset int64
	if chunk {
		if len(offsets) != 1 || !handler.attachmentResumeHTTPReady() || r.ContentLength > relayAttachmentUploadBlock {
			deny(http.StatusForbidden, "denied")
			return
		}
		var err error
		offset, err = strconv.ParseInt(offsets[0], 10, 64)
		if err != nil || offset < 0 || offset > relayHostSafeInteger || strconv.FormatInt(offset, 10) != offsets[0] {
			deny(http.StatusForbidden, "denied")
			return
		}
	} else if len(offsets) != 0 {
		deny(http.StatusForbidden, "denied")
		return
	}
	// This transfer is identifiable from the request headers. Check the bulk
	// budget first so rejecting it cannot consume a slot reserved for short work.
	release, available := handler.acquireAttachmentUpload()
	if !available {
		deny(http.StatusServiceUnavailable, "unavailable")
		return
	}
	defer release()
	select {
	case handler.slots <- struct{}{}:
		defer func() { <-handler.slots }()
	default:
		handler.mailbox.gate.recordOperation(relayOperationBusy, 1)
		deny(http.StatusServiceUnavailable, "unavailable")
		return
	}
	id, validID := decodeRelayAttachmentHex(ids[0])
	credential, authErr := relayMailboxBearer(r.Header.Values("Authorization"))
	binding, bindErr := relayTLSStateBinding(*r.TLS)
	if !validID || id == [32]byte{} || authErr != nil || bindErr != nil {
		deny(http.StatusForbidden, "denied")
		return
	}
	body := &io.LimitedReader{R: r.Body, N: r.ContentLength}
	read := func(transfer context.Context, consume func(io.Reader) error) error {
		return readRelayAttachmentBody(transfer, controller, body, consume)
	}
	var wire any
	var err error
	if chunk {
		var state relayAttachmentUploadState
		if state, err = handler.mailbox.attachments.uploadChunk(ctx, binding, credential, id, offset, r.ContentLength, read); err == nil {
			wire, err = attachmentUploadHTTPReply(state)
		}
	} else {
		var record relaypolicy.AttachmentReservation
		if record, err = handler.mailbox.attachments.upload(ctx, binding, credential, id, r.ContentLength, read); err == nil {
			wire, err = attachmentHTTPReply(record)
		}
	}
	if err != nil {
		handler.mailbox.gate.recordOperationError(err, false)
		if ctx.Err() != nil {
			panic(http.ErrAbortHandler)
		}
		if errors.Is(err, errRelayIngressPaused) {
			deny(http.StatusServiceUnavailable, "unavailable")
			return
		}
		deny(http.StatusForbidden, "denied")
		return
	}
	if body.N != 0 {
		// An exact retry can reuse verified bytes already on disk.
		w.Header().Set("Connection", "close")
	}
	if err := writeRelayMailboxHTTP(w, http.StatusOK, wire); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func (handler *relayMailboxHTTPHandler) serveAttachmentUploadStatusHTTP(w http.ResponseWriter, r *http.Request,
	ctx context.Context, controller *http.ResponseController, request relayMailboxHTTPRequest, binding [32]byte, written *bool) error {
	id, valid := decodeRelayAttachmentHex(request.objectID)
	credential, err := relayMailboxBearer(r.Header.Values("Authorization"))
	if err != nil || !valid || id == [32]byte{} || !handler.attachmentResumeHTTPReady() {
		return relaypolicy.ErrAttachmentUnavailable
	}
	var state relayAttachmentUploadState
	if request.op == "finishAttachmentUpload" {
		release, available := handler.acquireAttachmentUpload()
		if !available {
			*written = true
			return writeRelayMailboxHTTP(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
		}
		defer release()
		transfer, cancel := context.WithTimeout(r.Context(), relayAttachmentHTTPTimeout)
		defer cancel()
		deadline, _ := transfer.Deadline()
		if err := controller.SetWriteDeadline(deadline); err != nil {
			return err
		}
		ctx = transfer
		state, err = handler.mailbox.attachments.finishUpload(ctx, binding, credential, id)
	} else {
		state, err = handler.mailbox.attachments.uploadState(ctx, binding, credential, id)
	}
	if err != nil {
		return err
	}
	wire, err := attachmentUploadHTTPReply(state)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	*written = true
	return writeRelayMailboxHTTP(w, http.StatusOK, wire)
}

func readRelayAttachmentBody(transfer context.Context, controller *http.ResponseController,
	source io.Reader, consume func(io.Reader) error) error {
	deadline, _ := transfer.Deadline()
	if err := controller.SetReadDeadline(deadline); err != nil {
		return err
	}
	if err := transfer.Err(); err != nil {
		return err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(transfer, func() {
		_ = controller.SetReadDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if !stop() {
			<-interrupted
		}
	}()
	return consume(source)
}

func (handler *relayMailboxHTTPHandler) serveAttachmentDownloadHTTP(w http.ResponseWriter, r *http.Request,
	controller *http.ResponseController, request relayMailboxHTTPRequest, binding [32]byte, written *bool) error {
	key, id, validAddress := relayAttachmentHTTPAddress(request)
	credential, err := relayMailboxBearer(r.Header.Values("Authorization"))
	if err != nil || !handler.attachmentHTTPReady() || !validAddress || request.offset == nil ||
		*request.offset < 0 || *request.offset > relayHostSafeInteger {
		return relaypolicy.ErrAttachmentUnavailable
	}
	release, available := handler.acquireAttachmentTransfer()
	if !available {
		*written = true
		return writeRelayMailboxHTTP(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), relayAttachmentHTTPTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := controller.SetWriteDeadline(deadline); err != nil {
		return err
	}
	offset := *request.offset
	return handler.mailbox.downloadAttachment(ctx, binding, credential, key, id, offset,
		func(handoff context.Context, ciphertext []byte, size int64, _ time.Time) error {
			return relayMailboxHandoff(handoff, controller, func() error {
				if !*written {
					headers := w.Header()
					headers.Set("Content-Type", "application/octet-stream")
					headers.Set("Cache-Control", "no-store")
					headers.Set("Content-Length", strconv.FormatInt(size-offset, 10))
					headers.Set("PawTalk-Attachment-Size", strconv.FormatInt(size, 10))
					headers.Set("PawTalk-Attachment-Offset", strconv.FormatInt(offset, 10))
					*written = true
					w.WriteHeader(http.StatusOK)
				}
				count, err := w.Write(ciphertext)
				if err != nil {
					return err
				}
				if count != len(ciphertext) {
					return io.ErrShortWrite
				}
				return controller.Flush()
			})
		})
}
