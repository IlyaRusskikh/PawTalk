'use strict';

const { createHash } = require('node:crypto');

const namespace = 'friends-preaccept-choice-v1';
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const fields = ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest'];
function key(scope, epoch) {
  if (!scope || Object.keys(scope).length !== fields.length || !fields.every(field => hex(scope[field])) ||
      scope.localProfileId === scope.peerProfileId || !Number.isSafeInteger(epoch) || epoch < 1) {
    throw new Error('Invalid requester choice scope');
  }
  return createHash('sha256').update('pawtalk-preaccept-requester-choice-v1\0')
    .update(JSON.stringify([...fields.map(field => scope[field]), epoch])).digest('hex');
}
function read(raw, scope) {
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 8192) throw new Error();
    const record = JSON.parse(raw.toString('utf8'));
    if (Object.keys(record).join(',') !== 'version,scope,kind,epoch,head,proofDigest,wireBytes' ||
        record.version !== 1 || fields.some(field => record.scope?.[field] !== scope[field]) ||
        !['accept', 'transfer-ack'].includes(record.kind) ||
        !Number.isSafeInteger(record.epoch) || record.epoch < 1 ||
        !hex(record.head) || !hex(record.proofDigest) ||
        typeof record.wireBytes !== 'string' ||
        Buffer.from(record.wireBytes, 'base64url').toString('base64url') !== record.wireBytes ||
        !raw.equals(Buffer.from(JSON.stringify(record)))) throw new Error();
    return record;
  } catch { throw new Error('Invalid protected requester decision'); }
  finally { raw.fill(0); }
}

// A protected linearization point only. The caller must verify signatures,
// current head and exact E2EE packet before this commit; no Relay ACK is proof.
async function commitRequesterChoice({ storage, scope, kind, epoch, head, proofDigest,
  buildWire, requireCurrent }) {
  const recordKey = key(scope, epoch);
  if (typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' ||
      !['accept', 'transfer-ack'].includes(kind) || !Number.isSafeInteger(epoch) || epoch < 1 ||
      !hex(head) || !hex(proofDigest) || typeof buildWire !== 'function' || !requireCurrent()) {
    return { status: 'unavailable' };
  }
  return storage.transaction(async tx => {
      if (!requireCurrent()) return { status: 'unavailable' };
      const previous = read(await tx.getState(namespace, recordKey), scope);
      if (previous) return previous.kind === kind && previous.epoch === epoch &&
        previous.head === head && previous.proofDigest === proofDigest ?
        { status: 'already-committed', wireBytes: Buffer.from(previous.wireBytes, 'base64url') } :
        { status: 'conflict' };
      const wireBytes = await buildWire(tx);
      if (!Buffer.isBuffer(wireBytes) || wireBytes.length < 1 || wireBytes.length > 4096) {
        throw new Error('Invalid protected requester wire');
      }
      const record = { version: 1, scope, kind, epoch, head, proofDigest,
        wireBytes: wireBytes.toString('base64url') };
      const encoded = Buffer.from(JSON.stringify(record));
      try {
        if (encoded.length > 8192) throw new Error('Requester choice capacity exceeded');
        await tx.insertState(namespace, recordKey, encoded);
        return { status: 'committed', wireBytes: Buffer.from(wireBytes) };
      } finally { encoded.fill(0); }
    }, () => { if (!requireCurrent()) throw new Error('Requester authority lost before commit'); });
}
module.exports = { commitRequesterChoice };
