'use strict';

const { copyDMAddress, encodeDMReceipt } = require('./dm-message-delivery.cjs');
const { decodeDMFileEnvelope, readDMFileEnvelopeCandidate, dmFileManifestDigest: manifestDigest } = require('./dm-file-envelope.cjs');
const { stageDMIncomingFileGroup, verifyDMIncomingFileGroup } = require('./dm-incoming-file-group.cjs');
const { projectFileManifest } = require('./dm-history-attachment.cjs');
const { receivedFriendsMediaDescriptor } = require('./friends-media-descriptor.cjs');
const { commitFriendsMediaPublication } = require('./friends-media-publication.cjs');

const maxPacketBytes = 8 * 1024;
const maxReceiptBytes = 256 * 1024;
const id = /^[0-9a-f]{64}$/;
const invalid = () => Object.assign(new Error('Incoming Friends file state or authority mismatch'), { code: 'DM_INCOMING_FILE_INVALID' });

function readBytes(value, maximum) {
  if (typeof value !== 'string' || value.length > Math.ceil(maximum * 4 / 3)) throw invalid();
  const bytes = Buffer.from(value, 'base64url');
  if (!bytes.length || bytes.length > maximum || bytes.toString('base64url') !== value) {
    bytes.fill(0);
    throw invalid();
  }
  return bytes;
}

function encodeRecord(packetDigest, envelope, receipt) {
  return Buffer.from(JSON.stringify({ version: 1, packetDigest, envelope, receipt }));
}

async function readStoredDMIncomingFileRecord(tx, { profileId, peerId, messageId }) {
  const locator = await tx.readIncomingFileLocator({ profileId, peerId, messageId });
  if (!locator) return null;
  const { address, metadata, manifestDigest: expected } = locator;
  const record = await tx.getIncomingFile(address);
  if (!record) throw invalid();
  let envelope;
  let receipt;
  let canonical;
  try {
    const value = JSON.parse(record.toString('utf8'));
    if (value?.version !== 1 || !id.test(value.packetDigest)) throw invalid();
    canonical = encodeRecord(value.packetDigest, value.envelope, value.receipt);
    if (!record.equals(canonical)) throw invalid();
    if (value.receipt !== null) receipt = readBytes(value.receipt, maxReceiptBytes);
    envelope = readBytes(value.envelope, maxPacketBytes);
    // The locator is only created after independent Relay validation. An
    // announced file still needs a committed local copy before offline access.
    const saved = JSON.parse(envelope.toString('utf8'));
    const { manifest, reference, group } = decodeDMFileEnvelope(address, envelope, { originAuthorization: saved.manifest?.file?.originAuthorization,
      recipientAuthorization: saved.recipientAuthorization, reference: saved.reference });
    if (manifest.file.messageId !== messageId || manifestDigest(manifest) !== expected ||
        JSON.stringify(projectFileManifest(manifest)) !== JSON.stringify(metadata)) throw invalid();
    await verifyDMIncomingFileGroup(tx, { address, messageId, manifestDigest: expected, group });
    return { address: copyDMAddress(address), manifest, reference, group, packetDigest: value.packetDigest, complete: receipt !== undefined };
  } finally {
    record.fill(0);
    envelope?.fill(0);
    receipt?.fill(0);
    canonical?.fill(0);
  }
}

async function readStoredDMIncomingFile(tx, selection) {
  const record = await readStoredDMIncomingFileRecord(tx, selection);
  return record?.complete ? { address: record.address, manifest: record.manifest, ...(record.group && { group: record.group }) } : null;
}

async function readStoredDMIncomingFileGroup(tx, selection) {
  return (await readStoredDMIncomingFileRecord(tx, selection))?.group ?? null;
}

async function readPendingDMIncomingFileTransfer(tx, selection) {
  if (typeof selection.deviceId !== 'string' || !id.test(selection.deviceId)) return null;
  const record = await readStoredDMIncomingFileRecord(tx, selection);
  if (!record || record.complete || record.address.recipientDeviceId !== selection.deviceId) return null;
  const { address, reference, packetDigest } = record;
  return { relayId: reference.relayId, generationId: reference.generationId, senderId: address.senderProfileId,
    senderDeviceId: address.senderDeviceId, envelopeId: address.envelopeId, expiresAtMs: reference.expiresAtMs, packetDigest };
}

async function readExpiredDMIncomingFileRecoverySource(tx, selection, nowMs) {
  if (typeof selection.deviceId !== 'string' || !id.test(selection.deviceId) || !Number.isSafeInteger(nowMs) || nowMs <= 0) return null;
  const record = await readStoredDMIncomingFileRecord(tx, selection);
  if (!record || record.complete || record.address.recipientDeviceId !== selection.deviceId || record.reference.expiresAtMs > nowMs) return null;
  return { address: record.address, messageId: selection.messageId, manifestDigest: manifestDigest(record.manifest) };
}

// Instantiated by trusted main for the exact addressed packet and TLS route.
// Session decrypt and candidate storage share a transaction. Transport and
// file publication run after commit, outside the shared ratchet writer.
function createDMIncomingFileReceiver({ storage, address: input, originAuthorization, recipientAuthorization,
  relayId, generationId, expiresAtMs, routeRevision, requireCurrent, resolveReference, persist, shouldDownload, now = Date.now, signal }) {
  const address = copyDMAddress(input);
  if (![originAuthorization, recipientAuthorization, relayId, generationId].every(value => typeof value === 'string' && id.test(value)) ||
      !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= 0 || address.senderProfileId === address.recipientProfileId ||
      (routeRevision !== undefined && (!Number.isSafeInteger(routeRevision) || routeRevision <= 0)) ||
      (shouldDownload !== undefined && typeof shouldDownload !== 'function') ||
      [requireCurrent, resolveReference, persist, now].some(fn => typeof fn !== 'function')) throw invalid();
  const scope = Object.freeze({ originAuthorization, recipientAuthorization, relayId, generationId, expiresAtMs, routeRevision });
  const addressJSON = JSON.stringify(address);
  let observedAt = 0;
  function ensureCurrent(target = address) {
    signal?.throwIfAborted();
    const at = now();
    if (!Number.isSafeInteger(at) || at <= 0 || at < observedAt || at >= expiresAtMs || requireCurrent() !== true ||
        JSON.stringify(copyDMAddress(target)) !== addressJSON) throw invalid();
    observedAt = at;
  }

  function parseRecord(record, packetDigest) {
    let value;
    try { value = JSON.parse(record.toString('utf8')); } catch { throw invalid(); }
    if (value?.version !== 1 || value.packetDigest !== packetDigest || !id.test(packetDigest)) throw invalid();
    const canonical = encodeRecord(packetDigest, value.envelope, value.receipt);
    try {
      if (!canonical.equals(record)) throw invalid();
    } finally {
      canonical.fill(0);
    }
    const envelope = readBytes(value.envelope, maxPacketBytes);
    try {
      const candidate = readDMFileEnvelopeCandidate(address, envelope, scope);
      const receipt = value.receipt === null ? null : readBytes(value.receipt, maxReceiptBytes);
      return { candidate, envelope, receipt };
    } catch (error) {
      envelope.fill(0);
      throw error;
    }
  }

  return Object.freeze({
    async stage(tx, target, plaintext, packetDigest) {
      ensureCurrent(target);
      if (!id.test(packetDigest)) throw invalid();
      const { manifest, group } = readDMFileEnvelopeCandidate(address, plaintext, scope);
      const membership = { address, group, messageId: manifest.file.messageId, manifestDigest: manifestDigest(manifest) };
      const record = encodeRecord(packetDigest, plaintext.toString('base64url'), null);
      try {
        await stageDMIncomingFileGroup(tx, membership);
        await tx.reserveIncomingFile(address, { messageId: membership.messageId, manifestDigest: membership.manifestDigest, record });
        ensureCurrent();
        return { kind: 'attachment', duplicate: false };
      } finally {
        record.fill(0);
      }
    },
    retry(target, record, packetDigest) {
      ensureCurrent(target);
      const { envelope, receipt } = parseRecord(record, packetDigest);
      envelope.fill(0);
      receipt?.fill(0);
      return { kind: 'attachment', duplicate: true };
    },
    async finish(packetDigest) {
      const read = async tx => {
        ensureCurrent();
        const record = await tx.getIncomingFile(address);
        if (record === null) throw invalid();
        return record;
      };
      const { original, saved } = await storage.transaction(async tx => {
        const original = await read(tx);
        let saved;
        try {
          saved = parseRecord(original, packetDigest);
          const { manifest, group } = saved.candidate;
          const { messageId } = manifest.file;
          if (await tx.isIncomingFileDeleted(address, messageId)) throw invalid();
          await verifyDMIncomingFileGroup(tx, { address, messageId, manifestDigest: manifestDigest(manifest), group });
          return { original, saved };
        } catch (error) {
          original.fill(0);
          saved?.envelope.fill(0);
          saved?.receipt?.fill(0);
          throw error;
        }
      });
      try {
        ensureCurrent();
        const reference = await resolveReference(saved.candidate.reference.objectId);
        ensureCurrent();
        const { manifest, group } = decodeDMFileEnvelope(address, saved.envelope, { originAuthorization, recipientAuthorization, reference });
        const { messageId } = manifest.file;
        const fileDigest = manifestDigest(manifest);
        const membership = { address, messageId, manifestDigest: fileDigest, group };
        const history = { messageId, manifestDigest: fileDigest, metadata: projectFileManifest(manifest) };
        const requestScope = { address: copyDMAddress(address), messageId, manifestDigest: fileDigest, expiresAtMs };
        async function checkRequested(tx) {
          if (shouldDownload && !saved.receipt && await shouldDownload(tx, requestScope) !== true) throw invalid();
          ensureCurrent();
        }
        if (shouldDownload && !saved.receipt) {
          const pending = await storage.transaction(async tx => {
            const current = await read(tx);
            try {
              if (!current.equals(original) || await tx.isIncomingFileDeleted(address, messageId)) throw invalid();
              await verifyDMIncomingFileGroup(tx, membership);
              const requested = await shouldDownload(tx, requestScope);
              ensureCurrent();
              if (requested === true) return null;
              if (requested !== false) throw invalid();
              const created = await tx.publishIncomingFileHistory(address, { ...history, pending: true, expiresAtMs });
              ensureCurrent();
              return { pending: true, duplicate: !created };
            } finally {
              current.fill(0);
            }
          });
          if (pending) return pending;
        }
        // Media writers call this again under their directory lock before
        // publishing. A history deletion wins over a stale download retry.
        const confirmVisible = () => storage.transaction(async tx => {
          ensureCurrent();
          if (await tx.isIncomingFileDeleted(address, messageId)) throw invalid();
          await verifyDMIncomingFileGroup(tx, membership);
          await checkRequested(tx);
        });
        const finalize = publication => storage.transaction(async tx => {
          const current = await read(tx);
          let parsed;
          let next;
          try {
            parsed = parseRecord(current, packetDigest);
            ensureCurrent();
            await verifyDMIncomingFileGroup(tx, membership);
            if (!parsed.receipt) await checkRequested(tx);
            await tx.publishIncomingFileHistory(address, history);
            if (await tx.rememberFriendsMedia({ profileId: address.recipientProfileId, peerId: address.senderProfileId,
              messageId, direction: 'incoming', ...receivedFriendsMediaDescriptor(address, manifest) }) !== true) throw invalid();
            if (publication) await commitFriendsMediaPublication(tx, address.recipientProfileId, publication);
            ensureCurrent();
            if (parsed.receipt) return { receipt: parsed.receipt, duplicate: true };
            if (!current.equals(original)) throw invalid();
            const receipt = await tx.encryptReceipt(address, encodeDMReceipt(address, packetDigest));
            if (!Buffer.isBuffer(receipt) || receipt.length === 0 || receipt.length > maxReceiptBytes) throw invalid();
            next = encodeRecord(packetDigest, saved.envelope.toString('base64url'), receipt.toString('base64url'));
            ensureCurrent();
            await tx.updateIncomingFile(address, original, next);
            ensureCurrent();
            return { receipt: Buffer.from(receipt), duplicate: false };
          } finally {
            current.fill(0);
            parsed?.envelope.fill(0);
            next?.fill(0);
          }
        });
        let finalization;
        await persist({ address, manifest, reference, storage, signal, confirmVisible,
          requireCurrent: () => { ensureCurrent(); return true; },
          finalize(publication) {
            if (finalization) throw invalid();
            finalization = finalize(publication);
            return finalization;
          },
        });
        // In-memory and test adapters that do not own physical media can
        // commit receipt metadata after their persistence callback returns.
        return await (finalization ?? finalize());
      } finally {
        original.fill(0);
        saved?.envelope.fill(0);
        saved?.receipt?.fill(0);
      }
    },
  });
}

module.exports = { createDMIncomingFileReceiver, readStoredDMIncomingFile, readStoredDMIncomingFileGroup,
  readPendingDMIncomingFileTransfer, readExpiredDMIncomingFileRecoverySource };
