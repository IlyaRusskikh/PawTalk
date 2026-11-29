'use strict';

const { Readable } = require('node:stream');
const { openRelayMailbox, requireDirectMailbox } = require('./dm-relay-mailbox.cjs');

const chunkBytes = 1024 * 1024;

function uploadError(reason, cause) {
  return Object.assign(new Error(`Relay attachment upload ${reason.toLowerCase()}`, { cause }), {
    code: `DM_RELAY_MAILBOX_${reason}`,
  });
}

// The caller owns the immutable staged ciphertext and the current send fence.
// A fresh mailbox always uses the same pinned route and device claim.
async function uploadResumableRelayAttachment({ relay, objectId, ciphertextBytes, openSource, guard }) {
  const withSend = guard?.withSend;
  if (!relay?.expected || typeof objectId !== 'string' || !/^[a-f0-9]{64}$/.test(objectId) || !Number.isSafeInteger(ciphertextBytes)
      || ciphertextBytes < 1 || typeof openSource !== 'function' || typeof withSend !== 'function' || guard.beforeSend !== undefined) {
    throw uploadError('INVALID');
  }
  const expected = { ...relay.expected };
  const signals = [relay.signal, guard.signal].filter(Boolean);
  const signal = signals.length ? AbortSignal.any(signals) : new AbortController().signal;
  const mailboxOptions = { ...relay, expected, signal };
  const sendGuard = { withSend, signal };
  const attachment = { objectId, ciphertextBytes };
  let confirmed;
  let offered;

  for (let attempt = 0; ; attempt++) {
    let mailbox;
    try {
      if (signal.aborted) throw uploadError('CLOSED');
      mailbox = await openRelayMailbox(mailboxOptions);
      requireDirectMailbox(mailbox, expected.profileId, expected.deviceId, 'send');
      let progress = await mailbox.attachmentUploadOffset(attachment, sendGuard);
      // A PATCH commits an entire chunk or leaves the prior offset intact.
      if (confirmed !== undefined && progress.offset !== confirmed && progress.offset !== offered) {
        throw uploadError('PROTOCOL');
      }
      if (progress.state === 'published') return progress;
      confirmed = offered = progress.offset;

      while (confirmed < ciphertextBytes) {
        if (signal.aborted) throw uploadError('CLOSED');
        const length = Math.min(chunkBytes, ciphertextBytes - confirmed);
        let source;
        try {
          source = await openSource(confirmed, length, { signal });
        } catch (cause) {
          throw uploadError('SOURCE', cause);
        }
        if (!(source instanceof Readable)) throw uploadError('SOURCE');
        let sourceFailure;
        source.on('error', error => {
          if (error.name !== 'AbortError') sourceFailure = error;
        });
        try {
          offered = confirmed + length;
          progress = await mailbox.uploadAttachmentChunk({ ...attachment, offset: confirmed, length, source }, sendGuard);
          confirmed = progress.offset;
        } catch (error) {
          if (sourceFailure) throw uploadError('SOURCE', sourceFailure);
          throw error;
        } finally {
          source.destroy();
        }
      }
      return await mailbox.finishAttachmentUpload(attachment, sendGuard);
    } catch (error) {
      if (attempt || signal.aborted || error?.code !== 'DM_RELAY_MAILBOX_CLOSED') throw error;
    } finally {
      mailbox?.close();
    }
  }
}

module.exports = { uploadResumableRelayAttachment };
