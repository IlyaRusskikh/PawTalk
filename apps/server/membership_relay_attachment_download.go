package main

import (
	"context"
	"database/sql"
	"io"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayAttachmentDownloadBlock  = 256 * 1024
	relayAttachmentHandoffTimeout = 2 * time.Second
)

func (mailbox relayDeviceMailbox) attachmentStorageReady() bool {
	return mailbox.gate != nil && mailbox.attachments != nil && mailbox.attachments.gate == mailbox.gate &&
		mailbox.attachments.files != nil && mailbox.attachments.files.matchesAttachmentScope(mailbox.gate.authority.scope)
}

func (mailbox relayDeviceMailbox) checkAttachmentDownload(ctx context.Context, tx *sql.Tx, binding [32]byte, credential string,
	key relaypolicy.DeviceEnvelopeKey, id [32]byte) (relaypolicy.AttachmentReservation, time.Time, error) {
	envelope, expires, revision, err := mailbox.checkReceive(ctx, tx, binding, credential, key)
	if err != nil {
		return relaypolicy.AttachmentReservation{}, time.Time{}, err
	}
	record, err := relaypolicy.ReadDeviceAttachment(ctx, tx, mailbox.gate.authority.scope, mailbox.gate.clock(), envelope, revision, id)
	if err != nil {
		return relaypolicy.AttachmentReservation{}, time.Time{}, err
	}
	deadline := earlierRelayDeadline(expires, envelope.ExpiresAt)
	return record, earlierRelayDeadline(deadline, record.Request.ExpiresAt), nil
}

// downloadAttachment authorizes an exact published message reference, then
// verifies the pinned file before handing off ciphertext. A transport ACK
// settles the envelope; its referenced files remain available to the same
// live route until expiry so an interrupted download can resume.
//
// send is synchronous and must enforce the supplied write deadline. It must
// consume the block before returning and may not retain it. The room fence
// covers one bounded handoff, not the file scan or the entire transfer.
func (mailbox relayDeviceMailbox) downloadAttachment(ctx context.Context, binding [32]byte, credential string,
	key relaypolicy.DeviceEnvelopeKey, id [32]byte, offset int64,
	send func(context.Context, []byte, int64, time.Time) error) error {
	if !mailbox.attachmentStorageReady() || mailbox.authorize == nil || binding == [32]byte{} || offset < 0 || send == nil {
		return relaypolicy.ErrAttachmentUnavailable
	}
	gate := mailbox.gate
	return mailbox.attachments.withObject(ctx, id, func() error {
		var record relaypolicy.AttachmentReservation
		var deadline time.Time
		if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			var err error
			record, deadline, err = mailbox.checkAttachmentDownload(ctx, tx, binding, credential, key, id)
			return err
		}); err != nil {
			return err
		}
		size := record.Request.CiphertextBytes
		if offset >= size || !deadline.After(gate.clock()) {
			return relaypolicy.ErrAttachmentUnavailable
		}
		transfer, cancel := context.WithTimeout(ctx, deadline.Sub(gate.clock()))
		defer cancel()
		return mailbox.attachments.files.readRelayAttachment(transfer, relayAttachmentFileFromRecord(record), func(reader io.Reader) error {
			if _, err := io.CopyN(io.Discard, reader, offset); err != nil {
				return err
			}
			block := make([]byte, min(int64(relayAttachmentDownloadBlock), size-offset))
			for remaining := size - offset; remaining > 0; {
				part := block[:min(int64(len(block)), remaining)]
				if _, err := io.ReadFull(reader, part); err != nil {
					return err
				}
				if err := mailbox.handoffAttachmentBlock(transfer, binding, credential, key, record, part, send); err != nil {
					return err
				}
				remaining -= int64(len(part))
			}
			return nil
		})
	})
}

func (mailbox relayDeviceMailbox) handoffAttachmentBlock(ctx context.Context, binding [32]byte, credential string,
	key relaypolicy.DeviceEnvelopeKey, expected relaypolicy.AttachmentReservation, block []byte,
	send func(context.Context, []byte, int64, time.Time) error) error {
	return mailbox.withAttachmentHandoff(ctx, binding, credential, key, expected.ID,
		func(handoff context.Context, record relaypolicy.AttachmentReservation) error {
			if record != expected {
				return relaypolicy.ErrAttachmentUnavailable
			}
			deadline, _ := handoff.Deadline()
			return send(handoff, block, expected.Request.CiphertextBytes, deadline)
		})
}

// withAttachmentHandoff checks the pinned recipient, live route and manifest
// reference under the same room fence used for the bounded response write.
func (mailbox relayDeviceMailbox) withAttachmentHandoff(ctx context.Context, binding [32]byte, credential string,
	key relaypolicy.DeviceEnvelopeKey, id [32]byte,
	send func(context.Context, relaypolicy.AttachmentReservation) error) error {
	if mailbox.authorize == nil || binding == ([32]byte{}) || id == ([32]byte{}) || send == nil {
		return relaypolicy.ErrAttachmentUnavailable
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var record relaypolicy.AttachmentReservation
	var expires time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		var err error
		record, expires, err = mailbox.checkAttachmentDownload(ctx, tx, binding, credential, key, id)
		if err != nil {
			return err
		}
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	handoff, cancel := context.WithTimeout(held, min(relayAttachmentHandoffTimeout, expires.Sub(gate.clock())))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	return send(handoff, record)
}
