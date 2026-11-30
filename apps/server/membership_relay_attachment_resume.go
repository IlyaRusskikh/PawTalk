package main

import (
	"context"
	"database/sql"
	"io"

	"pawtalk/server/internal/relaypolicy"
)

const relayAttachmentUploadBlock = 1024 * 1024

// The stage can have an uncommitted tail after denied authority or a process
// interruption. Only the offset committed in SQLite authorizes the next
// write; the file adapter rolls the uncommitted tail back before appending.
func (mailbox *relayAttachmentMailbox) uploadChunk(ctx context.Context, binding [32]byte, credential string,
	id [32]byte, offset, length int64, read relayAttachmentUploadReader) (relayAttachmentUploadState, error) {
	files, ok := mailbox.files.(relayAttachmentResumableStore)
	if !ok || offset < 0 || length <= 0 || length > relayAttachmentUploadBlock || read == nil {
		return relayAttachmentUploadState{}, relaypolicy.ErrAttachmentUnavailable
	}
	var result relayAttachmentUploadState
	err := mailbox.withObject(ctx, id, func() error {
		state, err := mailbox.uploadState(ctx, binding, credential, id)
		if err != nil {
			return err
		}
		if state.record.State != relaypolicy.AttachmentReserved || offset != state.offset ||
			length > state.record.Request.CiphertextBytes-state.offset {
			return relaypolicy.ErrAttachmentConflict
		}
		if mailbox.gate.pausedIngress != nil {
			return errRelayIngressPaused
		}
		transfer, cancel := context.WithTimeout(ctx, state.deadline.Sub(mailbox.gate.clock()))
		defer cancel()
		if err := read(transfer, func(ciphertext io.Reader) error {
			return files.writeRelayAttachmentChunk(transfer, relayAttachmentFileFromRecord(state.record), offset, length, ciphertext)
		}); err != nil {
			return err
		}
		return mailbox.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			current, err := mailbox.readUploadState(ctx, tx, binding, credential, id)
			if err != nil {
				return err
			}
			if current.record != state.record || current.offset != state.offset {
				return relaypolicy.ErrAttachmentConflict
			}
			end := offset + length
			if err := relaypolicy.AdvanceAttachmentUpload(ctx, tx, mailbox.gate.clock(), current.record, offset, end); err != nil {
				return err
			}
			current.offset = end
			result = current
			return nil
		})
	})
	if err != nil {
		return relayAttachmentUploadState{}, err
	}
	return result, nil
}

// Completing a prefix records the number of staged bytes, not publication.
// Publication requires a separate full size and digest check, and an exact
// retry after an interrupted commit can verify the already-published file.
func (mailbox *relayAttachmentMailbox) finishUpload(ctx context.Context, binding [32]byte, credential string,
	id [32]byte) (relayAttachmentUploadState, error) {
	files, ok := mailbox.files.(relayAttachmentResumableStore)
	if !ok {
		return relayAttachmentUploadState{}, relaypolicy.ErrAttachmentUnavailable
	}
	var result relayAttachmentUploadState
	err := mailbox.withObject(ctx, id, func() error {
		state, err := mailbox.uploadState(ctx, binding, credential, id)
		if err != nil {
			return err
		}
		if state.offset != state.record.Request.CiphertextBytes {
			return relaypolicy.ErrAttachmentConflict
		}
		if mailbox.gate.pausedIngress != nil {
			return errRelayIngressPaused
		}
		transfer, cancel := context.WithTimeout(ctx, state.deadline.Sub(mailbox.gate.clock()))
		defer cancel()
		if err := files.publishRelayAttachmentStage(transfer, relayAttachmentFileFromRecord(state.record)); err != nil {
			return err
		}
		state.record, err = mailbox.publishUpload(ctx, binding, credential, state)
		if err != nil {
			return err
		}
		result = state
		return nil
	})
	if err != nil {
		return relayAttachmentUploadState{}, err
	}
	return result, nil
}
