package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"io"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayAttachmentStore interface {
	matchesAttachmentScope(relaypolicy.FriendCodeScope) bool
	writeRelayAttachment(context.Context, relayAttachmentReservation, io.Reader) error
	readRelayAttachment(context.Context, relayAttachmentReservation, func(io.Reader) error) error
	removeRelayAttachment(context.Context, relayAttachmentReservation) error
}

// One owner is shared by the attachment runtime of a single managed generation.
// Transfer callers enforce the supplied context on the underlying socket.
type relayAttachmentMailbox struct {
	gate      *relayAuthorityGate
	files     relayAttachmentStore
	authorize authorizeRelayDirectRoute
	limits    relaypolicy.AttachmentLimits
	effects   [64]chan struct{}
}

type relayAttachmentSubmission struct {
	RequestID                      [32]byte
	RecipientID, RecipientDeviceID string
	EnvelopeID                     string
	ExpiresAt                      time.Time
	CiphertextBytes                int64
	CiphertextDigest               [32]byte
}

func newRelayAttachmentMailbox(gate *relayAuthorityGate, files relayAttachmentStore, authorize authorizeRelayDirectRoute,
	limits relaypolicy.AttachmentLimits) (*relayAttachmentMailbox, error) {
	if gate == nil || gate.runtime == nil || gate.clock == nil || files == nil || authorize == nil {
		return nil, errRelayDirectRouteDenied
	}
	if !limits.Valid() {
		return nil, relaypolicy.ErrAttachmentUnavailable
	}
	if !files.matchesAttachmentScope(gate.authority.scope) {
		return nil, relaypolicy.ErrAttachmentUnavailable
	}
	mailbox := &relayAttachmentMailbox{gate: gate, files: files, authorize: authorize, limits: limits}
	for index := range mailbox.effects {
		mailbox.effects[index] = make(chan struct{}, 1)
	}
	return mailbox, nil
}

// Protect the SQL/file/SQL sequence as one object effect. The room authority
// fence is held only for each database boundary, never across a large body.
func (mailbox *relayAttachmentMailbox) withObject(ctx context.Context, id [32]byte, work func() error) error {
	if id == [32]byte{} {
		return relaypolicy.ErrAttachmentUnavailable
	}
	slot := mailbox.effects[int(id[0])%len(mailbox.effects)]
	select {
	case slot <- struct{}{}:
		defer func() { <-slot }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return work()
}

func (mailbox *relayAttachmentMailbox) senderRoute(ctx context.Context, tx *sql.Tx, session relayResolvedSession,
	address relaypolicy.DeviceEnvelopeAddress, now time.Time) (relayDirectRouteWindow, error) {
	if session.Claim.ProfileID != address.SenderID || session.Claim.DeviceID != address.SenderDeviceID {
		return relayDirectRouteWindow{}, errRelayDirectRouteDenied
	}
	resolver := relayDeviceMailbox{gate: mailbox.gate, authorize: mailbox.authorize}
	route, err := resolver.checkRoute(ctx, tx, address, now)
	if err != nil || route.SenderGrantID != session.GrantID {
		return relayDirectRouteWindow{}, errRelayDirectRouteDenied
	}
	return route, nil
}

func (mailbox *relayAttachmentMailbox) reserve(ctx context.Context, binding [32]byte, credential string,
	input relayAttachmentSubmission) (relaypolicy.AttachmentReservation, error) {
	var candidate [32]byte
	if _, err := rand.Read(candidate[:]); err != nil {
		return relaypolicy.AttachmentReservation{}, err
	}
	var record relaypolicy.AttachmentReservation
	err := mailbox.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		session, err := mailbox.gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayDirectSend)
		if err != nil {
			return err
		}
		now := mailbox.gate.clock()
		address := relaypolicy.DeviceEnvelopeAddress{
			DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: session.Claim.ProfileID,
				SenderDeviceID: session.Claim.DeviceID, EnvelopeID: input.EnvelopeID},
			RecipientID: input.RecipientID, RecipientDeviceID: input.RecipientDeviceID,
		}
		route, err := mailbox.senderRoute(ctx, tx, session, address, now)
		if err != nil {
			return err
		}
		record, err = relaypolicy.ReserveAttachment(ctx, tx, mailbox.gate.authority.scope, now, mailbox.limits, candidate,
			relaypolicy.AttachmentRequest{RequestID: input.RequestID, Address: address,
				SenderGrantID: route.SenderGrantID, RecipientGrantID: route.RecipientGrantID, RouteRevision: route.Revision,
				ExpiresAt: input.ExpiresAt, CiphertextBytes: input.CiphertextBytes, CiphertextDigest: input.CiphertextDigest})
		return err
	})
	if err != nil {
		return relaypolicy.AttachmentReservation{}, err
	}
	return record, nil
}

func (mailbox *relayAttachmentMailbox) verifyUpload(ctx context.Context, tx *sql.Tx, session relayResolvedSession,
	record relaypolicy.AttachmentReservation, now time.Time) (time.Time, error) {
	request := record.Request
	route, err := mailbox.senderRoute(ctx, tx, session, request.Address, now)
	if err != nil || route.SenderGrantID != request.SenderGrantID || route.RecipientGrantID != request.RecipientGrantID ||
		route.Revision != request.RouteRevision {
		return time.Time{}, errRelayDirectRouteDenied
	}
	if err := relaypolicy.AuthorizeAttachment(ctx, tx, now, record); err != nil {
		return time.Time{}, err
	}
	deadline := earlierRelayDeadline(time.UnixMilli(session.ExpiresMS), route.ExpiresAt)
	return earlierRelayDeadline(deadline, request.ExpiresAt), nil
}

func relayAttachmentFileFromRecord(record relaypolicy.AttachmentReservation) relayAttachmentReservation {
	return relayAttachmentReservation{
		scope: record.Scope, id: record.ID, size: record.Request.CiphertextBytes, digest: record.Request.CiphertextDigest,
	}
}

// The reserved object is not exposed until the file is durable and a second
// fresh authority check commits publication. Failed finalization retains the
// charge. An exact retry can reconcile a file the earlier attempt left behind.
func (mailbox *relayAttachmentMailbox) upload(ctx context.Context, binding [32]byte, credential string,
	id [32]byte, length int64,
	read func(context.Context, func(io.Reader) error) error) (relaypolicy.AttachmentReservation, error) {
	if length <= 0 || read == nil {
		return relaypolicy.AttachmentReservation{}, relaypolicy.ErrAttachmentUnavailable
	}
	var result relaypolicy.AttachmentReservation
	err := mailbox.withObject(ctx, id, func() error {
		var record relaypolicy.AttachmentReservation
		var deadline time.Time
		if err := mailbox.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			session, err := mailbox.gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayDirectSend)
			if err != nil {
				return err
			}
			record, err = relaypolicy.LoadAttachment(ctx, tx, mailbox.gate.authority.scope, id)
			if err != nil {
				return err
			}
			if record.Request.CiphertextBytes != length {
				return relaypolicy.ErrAttachmentUnavailable
			}
			deadline, err = mailbox.verifyUpload(ctx, tx, session, record, mailbox.gate.clock())
			return err
		}); err != nil {
			return err
		}
		transfer, cancel := context.WithTimeout(ctx, deadline.Sub(mailbox.gate.clock()))
		err := read(transfer, func(ciphertext io.Reader) error {
			return mailbox.files.writeRelayAttachment(transfer, relayAttachmentFileFromRecord(record), ciphertext)
		})
		cancel()
		if err != nil {
			return err
		}
		return mailbox.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			session, err := mailbox.gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayDirectSend)
			if err != nil {
				return err
			}
			now := mailbox.gate.clock()
			if _, err := mailbox.verifyUpload(ctx, tx, session, record, now); err != nil {
				return err
			}
			result, err = relaypolicy.PublishAttachment(ctx, tx, now, record)
			return err
		})
	})
	if err != nil {
		return relaypolicy.AttachmentReservation{}, err
	}
	return result, nil
}

// Reconcile progresses past failed objects so one failed removal cannot
// starve later reservations. The next pass retries objects still charged.
func (mailbox *relayAttachmentMailbox) reconcile(ctx context.Context, after relaypolicy.AttachmentCleanupCursor,
	batch int) (relaypolicy.AttachmentCleanupCursor, int, error) {
	var candidates []relaypolicy.AttachmentCleanupCursor
	if err := mailbox.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		candidates, err = relaypolicy.ExpiredAttachments(ctx, tx, mailbox.gate.authority.scope, mailbox.gate.clock(), after, batch)
		return err
	}); err != nil {
		return after, 0, err
	}
	var reconciled int
	var failures []error
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return after, reconciled, errors.Join(append(failures, err)...)
		}
		if err := mailbox.expire(ctx, candidate.ID); err != nil {
			failures = append(failures, err)
		} else {
			reconciled++
		}
		after = candidate
	}
	if len(candidates) < batch {
		after = relaypolicy.AttachmentCleanupCursor{}
	}
	return after, reconciled, errors.Join(failures...)
}

// Only expired objects can be retired by this private maintenance entry.
// No broker references exist yet. A future binding must exclude outstanding
// references before terminalizing the row in the same writer.
func (mailbox *relayAttachmentMailbox) expire(ctx context.Context, id [32]byte) error {
	return mailbox.withObject(ctx, id, func() error {
		var record relaypolicy.AttachmentReservation
		if err := mailbox.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			var err error
			record, err = relaypolicy.LoadAttachment(ctx, tx, mailbox.gate.authority.scope, id)
			if err != nil {
				return err
			}
			if record.Request.ExpiresAt.After(mailbox.gate.clock()) {
				return relaypolicy.ErrAttachmentUnavailable
			}
			record, err = relaypolicy.BeginAttachmentCleanup(ctx, tx, record)
			return err
		}); err != nil || record.State == relaypolicy.AttachmentReleased {
			return err
		}
		if err := mailbox.files.removeRelayAttachment(ctx, relayAttachmentFileFromRecord(record)); err != nil {
			return err
		}
		return mailbox.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			_, err := relaypolicy.CompleteAttachmentCleanup(ctx, tx, record)
			return err
		})
	})
}
