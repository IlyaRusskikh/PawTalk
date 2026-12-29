'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { dmReadReceiptAddress, encodeDMReadReceipt } = require('./dm-read-receipt.cjs');
const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { withOrdinaryPriority } = require('./friends-typing-priority-scheduler.cjs');

const recordNamespace = 'dm-read-receipt-outbox';
const indexNamespace = 'dm-read-outbox-index';
const routeFields = ['origin', 'relayId', 'generationId', 'tlsFingerprint'];
const bindingFields = ['digest', 'sendRevision', 'receiveRevision'];
const recordFields = ['version', 'originalEnvelopeId', 'messageId', 'ciphertextDigest',
  'expiresAtMs', 'privacyEpoch', 'route', 'routeBinding', 'state', 'wire'];
const maxCiphertextBytes = 4096;
const maxRecords = 128;
const maxPage = 40;
const id = /^[a-f0-9]{64}(?![\s\S])/;
const indexAddress = /^[a-f0-9]{64}(?:\.[a-f0-9]{64}){4}(?![\s\S])/;
const isId = value => typeof value === 'string' && id.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
class ReadReceiptAuthorityLost extends Error {}
const invalid = () => new Error('Invalid protected Friends read receipt outbox');

function addressKey({ senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId, envelopeId }) {
  return [senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId, envelopeId].join('.');
}

function fromKey(key) {
  const [senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId, envelopeId] = key.split('.');
  return copyDMAddress({ senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId, envelopeId });
}

function readRoute(route) {
  if (!route || ![route.relayId, route.generationId, route.tlsFingerprint].every(isId) ||
      typeof route.origin !== 'string' || route.origin.length > 512) throw invalid();
  const url = new URL(route.origin);
  if (url.protocol !== 'https:' || url.origin !== route.origin) throw invalid();
  return Object.freeze(Object.fromEntries(routeFields.map(field => [field, route[field]])));
}

function readBinding(binding) {
  if (!binding || !isId(binding.digest) || !isTime(binding.sendRevision) || !isTime(binding.receiveRevision)) throw invalid();
  return Object.freeze(Object.fromEntries(bindingFields.map(field => [field, binding[field]])));
}

function sameFields(left, right, fields) {
  return fields.every(field => left?.[field] === right?.[field]);
}

async function readJSON(tx, namespace, key, limit) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length === 0 || raw.length > limit) throw invalid();
    const encoded = raw.toString('utf8');
    const value = JSON.parse(encoded);
    if (!value || JSON.stringify(value) !== encoded) throw invalid();
    return value;
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
  }
}

async function save(tx, namespace, key, value, insert = false) {
  const raw = Buffer.from(JSON.stringify(value));
  try {
    if (insert) await tx.insertState(namespace, key, raw);
    else await tx.putState(namespace, key, raw);
  } finally {
    raw.fill(0);
  }
}

async function readIndex(tx, owner) {
  const entries = await readJSON(tx, indexNamespace, owner, maxRecords * 355 + 2);
  if (entries === null) return [];
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > maxRecords) throw invalid();
  let previous = '';
  for (const entry of entries) {
    if (!Array.isArray(entry) || entry.length !== 2 || typeof entry[0] !== 'string' ||
        !indexAddress.test(entry[0]) || !entry[0].startsWith(owner + '.') || entry[0] <= previous || !isTime(entry[1])) throw invalid();
    previous = entry[0];
  }
  return entries;
}

function writeIndex(tx, owner, entries) {
  return entries.length ? save(tx, indexNamespace, owner, entries) : tx.removeState(indexNamespace, owner);
}

async function readRecord(tx, key, address) {
  const row = await readJSON(tx, recordNamespace, key, maxCiphertextBytes * 2);
  if (row === null) return null;
  if (Object.keys(row).join('.') !== recordFields.join('.') || row.version !== 1 ||
      ![row.originalEnvelopeId, row.privacyEpoch, row.messageId, row.ciphertextDigest].every(isId) ||
      !isTime(row.expiresAtMs) || !['pending', 'relay-accepted', 'expired'].includes(row.state) ||
      (row.state === 'pending' ? typeof row.wire !== 'string' || row.wire.length > Math.ceil(maxCiphertextBytes * 4 / 3) : row.wire !== null)) {
    throw invalid();
  }
  const original = copyDMAddress({ envelopeId: row.originalEnvelopeId, senderProfileId: address.recipientProfileId,
    senderDeviceId: address.recipientDeviceId, recipientProfileId: address.senderProfileId, recipientDeviceId: address.senderDeviceId });
  const evidence = Object.freeze({ messageId: row.messageId, ciphertextDigest: row.ciphertextDigest });
  if (addressKey(dmReadReceiptAddress(original, evidence)) !== key) throw invalid();
  return { row, original, evidence, route: readRoute(row.route), routeBinding: readBinding(row.routeBinding) };
}

function readCiphertext(wire) {
  const ciphertext = Buffer.from(wire, 'base64url');
  if (ciphertext.length && ciphertext.length <= maxCiphertextBytes && ciphertext.toString('base64url') === wire) return ciphertext;
  ciphertext.fill(0);
  throw invalid();
}

function routeScope(authority, signal, now) {
  if (!authority || !signal || typeof now !== 'function' || !isId(authority.privacyEpoch) ||
      !isTime(authority.expiresAtMs) || !isTime(authority.friendSinceMs) || [authority.withCurrent, authority.requireCurrent,
        authority.verifyCapability].some(method => typeof method !== 'function')) return null;
  const route = readRoute(authority.route);
  const routeBinding = readBinding(authority.routeBinding);
  const { privacyEpoch, expiresAtMs, friendSinceMs } = authority;
  let previous = 0;
  function time() {
    signal.throwIfAborted();
    const value = now();
    if (!isTime(value) || value < previous || value >= expiresAtMs || authority.requireCurrent() !== true) {
      throw new ReadReceiptAuthorityLost();
    }
    previous = value;
    return value;
  }
  async function verify(tx, address, original, evidence, deadline) {
    if (time() >= deadline || deadline > expiresAtMs) return false;
    const proof = await tx.readIncomingTextReadEvidence?.({ address: original, messageId: evidence.messageId,
      friendSinceMs, privacyEpoch, nowMs: time() });
    if (!proof || proof.ciphertextDigest !== evidence.ciphertextDigest || proof.expiresAtMs < deadline) return false;
    const scope = { address, original, evidence, friendSinceMs, privacyEpoch, route, routeBinding, expiresAtMs: deadline, nowMs: time() };
    return await authority.verifyCapability(tx, scope) === true && time() < deadline;
  }
  return { route, routeBinding, privacyEpoch, expiresAtMs, time, verify, withCurrent: work => authority.withCurrent(work) };
}

async function stageDMReadReceipt({ storage, original: input, evidence: supplied, expiresAtMs, authority, signal, now = Date.now,
  isEstablishedPacket, ordinaryPriority } = {}) {
  if (!isTime(expiresAtMs) || typeof storage?.transaction !== 'function' || typeof isEstablishedPacket !== 'function') return unavailable;
  const scope = routeScope(authority, signal, now);
  if (!scope) return unavailable;
  const original = copyDMAddress(input);
  const evidence = Object.freeze({ messageId: supplied?.messageId, ciphertextDigest: supplied?.ciphertextDigest });
  const address = dmReadReceiptAddress(original, evidence);
  const key = addressKey(address);
  const owner = address.senderProfileId + '.' + address.senderDeviceId;
  try {
    return await withOrdinaryPriority(ordinaryPriority, () => scope.withCurrent(() => storage.transaction(async tx => {
      if (!await scope.verify(tx, address, original, evidence, expiresAtMs)) return unavailable;
      const previous = await readRecord(tx, key, address);
      if (previous) {
        const { row } = previous;
        return row.privacyEpoch === scope.privacyEpoch && row.expiresAtMs === expiresAtMs &&
          sameFields(previous.route, scope.route, routeFields) && sameFields(previous.routeBinding, scope.routeBinding, bindingFields) &&
          row.state !== 'expired' ? { status: row.state === 'pending' ? 'already-staged' : 'relay-accepted', address } : unavailable;
      }
      if (typeof tx.encryptMessage !== 'function') return unavailable;
      const active = [];
      for (const entry of await readIndex(tx, owner)) {
        const [indexed, deadline] = entry;
        if (scope.time() < deadline) active.push(entry);
        else {
          const item = await readRecord(tx, indexed, fromKey(indexed));
          if (item?.row.state !== 'pending' || item.row.expiresAtMs !== deadline) throw invalid();
          await save(tx, recordNamespace, indexed, { ...item.row, state: 'expired', wire: null });
        }
      }
      if (active.length >= maxRecords) return unavailable;
      const plaintext = encodeDMReadReceipt(original, evidence);
      let ciphertext;
      try {
        ciphertext = await tx.encryptMessage(address, plaintext, { requireWhisper: true });
        if (!Buffer.isBuffer(ciphertext) || ciphertext.length === 0 || ciphertext.length > maxCiphertextBytes ||
            isEstablishedPacket(ciphertext) !== true || scope.time() >= expiresAtMs) throw new ReadReceiptAuthorityLost();
        await save(tx, recordNamespace, key, { version: 1, originalEnvelopeId: original.envelopeId, ...evidence,
          expiresAtMs, privacyEpoch: scope.privacyEpoch, route: scope.route, routeBinding: scope.routeBinding,
          state: 'pending', wire: ciphertext.toString('base64url') }, true);
        active.push([key, expiresAtMs]);
        active.sort(([left], [right]) => left < right ? -1 : Number(left > right));
        await writeIndex(tx, owner, active);
        return { status: 'staged', address };
      } finally {
        plaintext.fill(0);
        if (Buffer.isBuffer(ciphertext)) ciphertext.fill(0);
      }
    }, () => { if (scope.time() >= expiresAtMs) throw new ReadReceiptAuthorityLost(); }))) ?? unavailable;
  } catch (error) {
    if (error instanceof ReadReceiptAuthorityLost) return unavailable;
    throw error;
  }
}

async function listStagedDMReadReceipts({ storage, senderProfileId, senderDeviceId, cursor = null, limit = maxPage, nowMs }) {
  const owner = senderProfileId + '.' + senderDeviceId;
  if (![senderProfileId, senderDeviceId].every(isId) || !isTime(nowMs) || !Number.isInteger(limit) || limit < 1 || limit > maxPage ||
      (cursor !== null && (typeof cursor !== 'string' || !indexAddress.test(cursor) || !cursor.startsWith(owner + '.')))) throw invalid();
  return storage.transaction(async tx => {
    const entries = (await readIndex(tx, owner)).filter(([key, expiresAtMs]) => expiresAtMs > nowMs && (cursor === null || key > cursor));
    const page = entries.slice(0, limit);
    const items = page.map(([key, expiresAtMs]) => ({ address: fromKey(key), expiresAtMs }));
    return { items, nextCursor: entries.length > limit ? page.at(-1)[0] : null };
  });
}

async function hasPendingDMReadReceiptFromTransaction(tx, { senderProfileId, senderDeviceId, nowMs }) {
  if (![senderProfileId, senderDeviceId].every(isId) || !isTime(nowMs) ||
      typeof tx?.getState !== 'function') throw invalid();
  const owner = senderProfileId + '.' + senderDeviceId;
  return (await readIndex(tx, owner)).some(([, expiresAtMs]) => expiresAtMs > nowMs);
}

function createReadReceiptSubmitter(authenticateMailbox = readAuthenticatedDirectMailboxRoute) {
  return async function submitStagedDMReadReceipt({ storage, address: input, authority, signal, now = Date.now,
    ordinaryPriority } = {}) {
    const scope = routeScope(authority, signal, now);
    if (!scope || typeof storage?.transaction !== 'function' || !authority.mailbox) return unavailable;
    const address = copyDMAddress(input);
    const key = addressKey(address);
    const owner = address.senderProfileId + '.' + address.senderDeviceId;
    const { mailbox } = authority;
    const requireMailbox = () => {
      if (!sameFields(authenticateMailbox(mailbox, address.senderProfileId, address.senderDeviceId, 'send'), scope.route, routeFields)) {
        throw new ReadReceiptAuthorityLost();
      }
    };
    async function readCurrent(tx) {
      const saved = await readRecord(tx, key, address);
      if (!saved || saved.row.state === 'expired' || saved.row.privacyEpoch !== scope.privacyEpoch ||
          !sameFields(saved.route, scope.route, routeFields) || !sameFields(saved.routeBinding, scope.routeBinding, bindingFields) ||
          !await scope.verify(tx, address, saved.original, saved.evidence, saved.row.expiresAtMs)) return null;
      return saved.row;
    }
    let ciphertext;
    let sent = false;
    try {
      requireMailbox();
      const prepared = await scope.withCurrent(() => storage.transaction(readCurrent));
      if (!prepared) return unavailable;
      if (prepared.state === 'relay-accepted') return { status: 'relay-accepted' };
      ciphertext = readCiphertext(prepared.wire);
      const sequence = await withOrdinaryPriority(ordinaryPriority, () => mailbox.submit({ recipientId: address.recipientProfileId, recipientDeviceId: address.recipientDeviceId,
        envelopeId: address.envelopeId, expiresAtMs: prepared.expiresAtMs, routeRevision: scope.routeBinding.sendRevision, ciphertext },
      { signal, async withSend(start) {
        const handedOff = await scope.withCurrent(() => storage.transaction(async tx => {
          const saved = await readCurrent(tx);
          if (!saved || saved.state !== 'pending' || saved.wire !== prepared.wire || saved.expiresAtMs !== prepared.expiresAtMs ||
              scope.time() >= saved.expiresAtMs) return false;
          requireMailbox();
          start();
          sent = true;
          return true;
        }));
        if (handedOff !== true) throw new ReadReceiptAuthorityLost();
      } }));
      if (!sent) throw new ReadReceiptAuthorityLost();
      await storage.transaction(async tx => {
        const current = (await readRecord(tx, key, address))?.row;
        if (!current || current.state !== 'pending' || JSON.stringify(current) !== JSON.stringify(prepared)) return;
        await save(tx, recordNamespace, key, { ...current, state: 'relay-accepted', wire: null });
        await writeIndex(tx, owner, (await readIndex(tx, owner)).filter(([entry]) => entry !== key));
      });
      return { status: 'relay-accepted', sequence };
    } catch (error) {
      if (error instanceof ReadReceiptAuthorityLost || error?.code === 'DM_RELAY_MAILBOX_DENIED') return unavailable;
      if (error?.code === 'DM_RELAY_MAILBOX_CLOSED' && !signal.aborted) return { status: 'retry' };
      throw error;
    } finally {
      ciphertext?.fill(0);
    }
  };
}

const submitStagedDMReadReceipt = createReadReceiptSubmitter();
module.exports = { stageDMReadReceipt, listStagedDMReadReceipts,
  hasPendingDMReadReceiptFromTransaction, submitStagedDMReadReceipt, createReadReceiptSubmitter };
