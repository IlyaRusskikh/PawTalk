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
async function uploadResumableRelayAttachment({ relay, objectId, ciphertextBytes, openSource, guard, transmitGuard = guard, submitPublished }) {
  const withSend = guard?.withSend;
  if (!relay?.expected || typeof objectId !== 'string' || !/^[a-f0-9]{64}$/.test(objectId) || !Number.isSafeInteger(ciphertextBytes)
      || ciphertextBytes < 1 || typeof openSource !== 'function' || typeof withSend !== 'function' || guard.beforeSend !== undefined
      || typeof transmitGuard?.withSend !== 'function' || transmitGuard.beforeSend !== undefined
      || (submitPublished !== undefined && typeof submitPublished !== 'function')) {
    throw uploadError('INVALID');
  }
  const expected = { ...relay.expected };
  const signals = [relay.signal, guard.signal, transmitGuard.signal].filter(Boolean);
  const signal = signals.length ? AbortSignal.any(signals) : new AbortController().signal;
  const mailboxOptions = { ...relay, expected, signal };
  const sendGuard = { withSend, signal };
  const transferGuard = { withSend: transmitGuard.withSend, signal };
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
          progress = await mailbox.uploadAttachmentChunk({ ...attachment, offset: confirmed, length, source }, transferGuard);
          confirmed = progress.offset;
        } catch (error) {
          if (sourceFailure) throw uploadError('SOURCE', sourceFailure);
          throw error;
        } finally {
          source.destroy();
        }
      }
      if (progress.state !== 'published') progress = await mailbox.finishAttachmentUpload(attachment, sendGuard);
      // The exact attached packet can use the live upload session. If its
      // reply was lost, a fresh pinned session can submit the same packet.
      return submitPublished ? await submitPublished(mailbox, transferGuard) : progress;
    } catch (error) {
      if (attempt || signal.aborted || error?.code !== 'DM_RELAY_MAILBOX_CLOSED') throw error;
    } finally {
      mailbox?.close();
    }
  }
}

module.exports = { uploadResumableRelayAttachment };
