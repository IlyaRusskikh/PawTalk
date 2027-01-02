'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { inspectF7DecisionChainForRequest } = require('./friends-preaccept-transfer-submission-v7.cjs');
const { readCompleteF7HolderLocatorsFromTransaction } = require('./friends-preaccept-holder-locators-v7.cjs');
const { encodeEvent } = require('./friends-preaccept-event-frame.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');

// Qualified F7 adapter boundary. No production caller exists until the signed
// Host audience and type-neutral per-holder lease verifier are implemented.
// A locator is discovery metadata; it never substitutes for a current lease.
const namespace = 'friends-f7-fanout-v1';
const indexNamespace = 'friends-f7-fanout-index-v1';
const maxHolders = 17; // F7-only: genesis + at most 16 signed transfers.
const maxRows = 128;
const maxRecordBytes = 200_000;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const scopeFields = ['localProfileId', 'localDeviceId', 'peerProfileId', 'requestId', 'relayId', 'generationId'];
const recordFields = ['version', 'scope', 'logicalId', 'kind', 'requestDigest', 'eventDigest',
  'decisionEpoch', 'decisionHead', 'expiresAtMs', 'hostStatus', 'packets'];
const packetFields = ['recipientId', 'recipientDeviceId', 'requestId', 'envelopeId',
  'opaqueBearer', 'route', 'expiresAtMs', 'ciphertext', 'submission'];
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const bearer = value => typeof value === 'string' && Buffer.from(value, 'base64url').length === 32 &&
  Buffer.from(value, 'base64url').toString('base64url') === value;
function currentNow(check) {
  const result = check();
  // An async check cannot fence a synchronous commit boundary. Reject it
  // immediately and observe a later rejection without granting authority.
  if (result && typeof result.then === 'function') void Promise.resolve(result).catch(() => {});
  return result === true;
}
const routeEquals = (left, right) => left && right &&
  ['relayId', 'generationId', 'origin', 'tlsFingerprint'].every(name => left[name] === right[name]);
function keyFor(scope, logicalId) {
  if (!exact(scope, scopeFields) || !scopeFields.every(name => hex(scope[name])) ||
      scope.localProfileId === scope.peerProfileId || !hex(logicalId)) {
    throw new Error('Invalid F7 fanout scope');
  }
  return createHash('sha256').update('pawtalk-friends-f7-fanout-v1\0')
    .update(JSON.stringify([...scopeFields.map(name => scope[name]), logicalId])).digest('hex');
}
function indexKey(scope) { return keyFor(scope, '0'.repeat(64)); }
function matchingScope(scope, request) {
  return scope.localProfileId === request.senderProfileId &&
    scope.peerProfileId === request.recipientProfileId && scope.requestId === request.requestId;
}
function verifiedAudience(value, chain) {
  return value?.status === 'verified' && value.epoch === chain.epoch &&
    value.head === chain.head && Array.isArray(value.historicalHolderDeviceIds) &&
    value.historicalHolderDeviceIds.length === chain.historicalHolderDeviceIds.length &&
    value.historicalHolderDeviceIds.every((id, index) => id === chain.historicalHolderDeviceIds[index]);
}
function validLease(lease, locator, scope, chain, nowMs) {
  return lease?.status === 'verified' && lease.deviceId === locator.deviceId &&
    lease.deviceKey === locator.deviceKey && lease.signalPublicKey === locator.signalPublicKey &&
    routeEquals(lease.route, locator.route) && lease.route.relayId === scope.relayId &&
    lease.route.generationId === scope.generationId && lease.decisionEpoch === chain.epoch &&
    lease.decisionHead === chain.head && bearer(lease.opaqueBearer) &&
    tick(lease.expiresAtMs) && lease.expiresAtMs > nowMs &&
    typeof lease.requireCurrent === 'function' && currentNow(lease.requireCurrent);
}
function canonicalIndex(raw) {
  if (raw === null) return [];
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 10_000) throw new Error();
    const value = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(value) || value.length > maxRows || value.some(id => !hex(id)) ||
        new Set(value).size !== value.length || !raw.equals(Buffer.from(JSON.stringify(value)))) throw new Error();
    return value;
  } catch { throw new Error('Invalid protected F7 fanout index'); }
  finally { raw.fill(0); }
}
function canonicalRecord(raw, scope, logicalId) {
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > maxRecordBytes) throw new Error();
    const value = JSON.parse(raw.toString('utf8'));
    if (!exact(value, recordFields) || value.version !== 1 ||
        !exact(value.scope, scopeFields) || scopeFields.some(name => value.scope[name] !== scope[name]) ||
        value.logicalId !== logicalId || !['shorten', 'withdraw'].includes(value.kind) ||
        !hex(value.requestDigest) || !hex(value.eventDigest) ||
        !Number.isSafeInteger(value.decisionEpoch) || value.decisionEpoch < 1 ||
        value.decisionEpoch > maxHolders || !hex(value.decisionHead) ||
        !tick(value.expiresAtMs) || !Array.isArray(value.packets) ||
        !['unconfirmed', 'confirmed'].includes(value.hostStatus) ||
        value.packets.length < 1 || value.packets.length > maxHolders) throw new Error();
    let previous = '';
    const envelopeIds = new Set();
    for (const packet of value.packets) {
      const cipherBytes = typeof packet?.ciphertext === 'string' ?
        Buffer.from(packet.ciphertext, 'base64url') : null;
      if (!exact(packet, packetFields) || packet.recipientId !== scope.peerProfileId ||
          !hex(packet.recipientDeviceId) || packet.recipientDeviceId <= previous ||
          packet.requestId !== scope.requestId || !hex(packet.envelopeId) ||
          envelopeIds.has(packet.envelopeId) ||
          !bearer(packet.opaqueBearer) || packet.expiresAtMs !== value.expiresAtMs ||
          readPrivateContactCardRoutes([packet.route])?.length !== 1 ||
          packet.route.relayId !== scope.relayId ||
          packet.route.generationId !== scope.generationId ||
          typeof packet.ciphertext !== 'string' || packet.ciphertext.length < 3 ||
          packet.ciphertext.length > 4096 || !cipherBytes || cipherBytes.length < 2 ||
          cipherBytes.length > 3072 || ![2, 3].includes(cipherBytes[0]) ||
          cipherBytes.toString('base64url') !== packet.ciphertext ||
          !['pending', 'relay-acknowledged'].includes(packet.submission)) throw new Error();
      previous = packet.recipientDeviceId;
      envelopeIds.add(packet.envelopeId);
    }
    if (!raw.equals(Buffer.from(JSON.stringify(value)))) throw new Error();
    return value;
  } catch { throw new Error('Invalid protected F7 fanout record'); }
  finally { raw.fill(0); }
}
async function load(tx, scope, logicalId) {
  return canonicalRecord(await tx.getState(namespace, keyFor(scope, logicalId)), scope, logicalId);
}

// The three callbacks are deliberately mandatory: requireProtectedRequest
// reads the current signed request/pair inside the writer; commitLocalEvent
// updates that pair in the same writer after ratchet/outbox staging;
// requireHostAudience
// verifies Host schema-3 and independent pin; acquireHolderLease verifies the
// current Host-signed lease, grant, roster and route for each exact holder.
// requireCurrent must include continuity of that Host/lease authority through
// the commit boundary. This module cannot manufacture any of those proofs.
async function stageF7PreacceptFanout({ storage, scope, request, record, logicalId,
  kind, proof, requireProtectedRequest, commitLocalEvent, requireHostAudience, acquireHolderLease,
  acquireHolderLeases, sealPacket, requireCurrent, requirePostCommitHost, transportExpiresAtMs,
  now = Date.now,
  newId = () => randomBytes(32).toString('hex') }) {
  keyFor(scope, logicalId);
  if (logicalId === '0'.repeat(64)) return { status: 'unavailable' };
  const chain = inspectF7DecisionChainForRequest({ request, record });
  if (!chain || !matchingScope(scope, request) || !['shorten', 'withdraw'].includes(kind) ||
      !proof || typeof proof !== 'object' ||
      typeof storage?.transaction !== 'function' ||
      typeof requireProtectedRequest !== 'function' ||
      typeof commitLocalEvent !== 'function' ||
      typeof requireHostAudience !== 'function' ||
      (typeof acquireHolderLease !== 'function' && typeof acquireHolderLeases !== 'function') ||
      (typeof acquireHolderLeases === 'function' && typeof requirePostCommitHost !== 'function') ||
      typeof sealPacket !== 'function' ||
      typeof requireCurrent !== 'function' || !currentNow(requireCurrent)) return { status: 'unavailable' };
  const at = now();
  const packetExpiry = transportExpiresAtMs ?? request.expiresAtMs;
  if (!tick(at) || !tick(packetExpiry) || packetExpiry > request.expiresAtMs ||
      at >= packetExpiry) return { status: 'unavailable' };
  const prior = await storage.transaction(tx => load(tx, scope, logicalId));
  if (!prior && await storage.transaction(tx => requireProtectedRequest({ tx, scope,
    request, kind, proof, nowMs: at })) !== true) return { status: 'unavailable' };
  const locators = await storage.transaction(tx => readCompleteF7HolderLocatorsFromTransaction(tx,
    { request, record, nowMs: at }));
  if (!locators || locators.length !== chain.historicalHolderDeviceIds.length ||
      locators.some((item, index) => item.deviceId !== chain.historicalHolderDeviceIds[index])) {
    return { status: 'unavailable' };
  }
  const leases = [];
  const acquired = new Set();
  let batch;
  try {
    batch = typeof acquireHolderLeases === 'function' ?
      await acquireHolderLeases({ scope, request, record, locators, nowMs: at }) : null;
    if (typeof acquireHolderLeases === 'function' &&
        (!Array.isArray(batch) || batch.length !== locators.length)) return { status: 'unavailable' };
    for (let index = 0; index < locators.length; index++) {
      if (now() - at >= 5000) return { status: 'unavailable' };
      const locator = locators[index];
      const lease = batch ? batch[index] : await acquireHolderLease({ scope, request, record, locator, nowMs: at });
      if (lease) acquired.add(lease);
      if (!validLease(lease, locator, scope, chain, at) ||
          leases.some(prior => prior.opaqueBearer === lease.opaqueBearer)) {
        return { status: 'unavailable' };
      }
      leases.push(lease);
    }
    const approved = await requireHostAudience({ scope, request, record,
      leases, locators, nowMs: now() });
    if (!verifiedAudience(approved, chain) || now() - at >= 5000) return { status: 'unavailable' };
    const eventDigest = digest({ kind, proof });
    const existing = await storage.transaction(async tx => {
      const time = now();
      const currentAudience = await requireHostAudience({ scope, request, record,
        leases, locators, nowMs: time });
      const currentLocators = await readCompleteF7HolderLocatorsFromTransaction(tx,
        { request, record, nowMs: time });
      if (!currentNow(requireCurrent) || !tick(time) || time >= packetExpiry ||
          time - at >= 5000 ||
          !verifiedAudience(currentAudience, chain) ||
          !currentLocators || JSON.stringify(currentLocators) !== JSON.stringify(locators) ||
          leases.some((lease, index) => !validLease(lease, locators[index], scope, chain, time))) {
        return { status: 'unavailable' };
      }
      const saved = await load(tx, scope, logicalId);
      if (saved) return saved.kind === kind && saved.eventDigest === eventDigest &&
        saved.requestDigest === request.requestDigest && saved.decisionHead === chain.head &&
        saved.expiresAtMs === packetExpiry &&
        saved.decisionEpoch === chain.epoch &&
        saved.packets.length === leases.length && saved.packets.every((packet, index) =>
          packet.recipientDeviceId === leases[index].deviceId &&
          packet.opaqueBearer === leases[index].opaqueBearer &&
          routeEquals(packet.route, leases[index].route)) ?
        { status: 'already-staged', count: saved.packets.length, terminal: false } : { status: 'conflict' };
      if (await requireProtectedRequest({ tx, scope, request, kind, proof, nowMs: time }) !== true)
        return { status: 'unavailable' };
      const index = canonicalIndex(await tx.getState(indexNamespace, indexKey(scope)));
      if (index.length >= maxRows) return { status: 'capacity' };
      const ids = new Set();
      const packets = [];
      for (const lease of leases) {
        const envelopeId = newId();
        if (!hex(envelopeId) || ids.has(envelopeId)) throw new Error('Invalid F7 event envelope ID');
        ids.add(envelopeId);
        const plaintext = encodeEvent({ scope, targetDeviceId: lease.deviceId,
          eventId: envelopeId, proof });
        let ciphertext;
        try { ciphertext = await sealPacket({ tx, scope, target: lease,
          envelopeId, plaintext }); }
        finally { plaintext.fill(0); }
        if (!Buffer.isBuffer(ciphertext) || ciphertext.length < 2 ||
            ciphertext.length > 3072 || ![2, 3].includes(ciphertext[0])) {
          throw new Error('Invalid F7 Signal continuation');
        }
        packets.push({ recipientId: scope.peerProfileId, recipientDeviceId: lease.deviceId,
          requestId: scope.requestId, envelopeId, opaqueBearer: lease.opaqueBearer,
          route: lease.route, expiresAtMs: packetExpiry,
          ciphertext: ciphertext.toString('base64url'), submission: 'pending' });
      }
      const next = { version: 1, scope, logicalId, kind, requestDigest: request.requestDigest,
        eventDigest, decisionEpoch: chain.epoch, decisionHead: chain.head,
        expiresAtMs: packetExpiry,
        hostStatus: typeof acquireHolderLeases === 'function' ? 'unconfirmed' : 'confirmed', packets };
      const bytes = Buffer.from(JSON.stringify(next));
      try {
        if (bytes.length > maxRecordBytes) throw new Error('F7 fanout capacity exceeded');
        await tx.insertState(namespace, keyFor(scope, logicalId), bytes);
        await tx.putState(indexNamespace, indexKey(scope),
          Buffer.from(JSON.stringify([...index, logicalId])));
      } finally { bytes.fill(0); }
      if (await commitLocalEvent({ tx, scope, request, kind, proof,
        logicalId, nowMs: now() }) !== true) {
        throw new Error('F7 local event transition failed');
      }
      const finalAt = now();
      if (!currentNow(requireCurrent) || !tick(finalAt) || finalAt >= packetExpiry ||
          finalAt - at >= 5000 ||
          leases.some((lease, index) => !validLease(lease, locators[index], scope, chain, finalAt))) {
        throw new Error('F7 authority changed before commit');
      }
      return { status: 'staged', count: packets.length, terminal: false };
    }, () => {
      const finalAt = now();
      if (!currentNow(requireCurrent) || !tick(finalAt) || finalAt >= packetExpiry ||
          finalAt - at >= 5000 ||
          leases.some((lease, index) => !validLease(lease, locators[index], scope, chain, finalAt))) {
        throw new Error('F7 authority changed before commit');
      }
    });
    if (['staged', 'already-staged'].includes(existing.status) &&
        typeof requirePostCommitHost === 'function' &&
        (await requirePostCommitHost({ scope, request, record, leases, locators,
          nowMs: now() }) !== true || now() - at >= 5000 || now() >= packetExpiry ||
          !currentNow(requireCurrent))) {
      // The protected packet already committed. Preserve exact bytes for
      // reconciliation; never claim it was authorized for network handoff.
      return { status: 'staged-unconfirmed', count: existing.count, terminal: false };
    }
    if (['staged', 'already-staged'].includes(existing.status) &&
        typeof acquireHolderLeases === 'function') {
      const confirmed = await storage.transaction(async tx => {
        const saved = await load(tx, scope, logicalId);
        if (!saved || !currentNow(requireCurrent) ||
            now() - at >= 5000 || now() >= packetExpiry) return false;
        if (saved.hostStatus === 'confirmed') return true;
        const bytes = Buffer.from(JSON.stringify({ ...saved, hostStatus: 'confirmed' }));
        try { await tx.putState(namespace, keyFor(scope, logicalId), bytes); }
        finally { bytes.fill(0); }
        return true;
      }, () => {
        if (!currentNow(requireCurrent) || now() - at >= 5000 || now() >= packetExpiry ||
            leases.some((lease, index) => !validLease(lease, locators[index], scope, chain, now()))) {
          throw new Error('F7 Host confirmation changed before commit');
        }
      });
      if (confirmed !== true) return { status: 'staged-unconfirmed', count: existing.count,
        terminal: false };
    }
    return existing;
  } finally {
    for (const lease of new Set([...(Array.isArray(batch) ? batch : []), ...acquired])) lease?.release?.();
  }
}

// Recovery returns the same committed bytes and never synthesizes a fresh
// ciphertext. The caller still needs a fresh Host audience and every lease
// before any network handoff.
async function readStagedF7Fanout({ storage, scope, logicalId, requireCurrent, now = Date.now }) {
  if (typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' ||
      !currentNow(requireCurrent)) return null;
  return storage.transaction(async tx => {
    const value = await load(tx, scope, logicalId);
    if (!value || value.hostStatus !== 'confirmed' || !currentNow(requireCurrent) ||
        now() >= value.expiresAtMs) return null;
    return { ...value, terminal: false, packets: value.packets.map(packet => ({ ...packet,
      ciphertext: Buffer.from(packet.ciphertext, 'base64url') })) };
  });
}

async function listStagedF7Fanout({ storage, scope, requireCurrent, now = Date.now }) {
  if (typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' ||
      !currentNow(requireCurrent)) return [];
  return storage.transaction(async tx => {
    const index = canonicalIndex(await tx.getState(indexNamespace, indexKey(scope)));
    const rows = [];
    for (const logicalId of index) {
      const value = await load(tx, scope, logicalId);
      if (!value) throw new Error('Incomplete protected F7 fanout index');
      if (currentNow(requireCurrent) && now() < value.expiresAtMs) rows.push(Object.freeze({ logicalId,
        kind: value.kind, decisionEpoch: value.decisionEpoch, decisionHead: value.decisionHead,
        hostStatus: value.hostStatus, terminal: false,
        devices: Object.freeze(value.packets.map(packet => Object.freeze({
          deviceId: packet.recipientDeviceId, submission: packet.submission }))) }));
    }
    return Object.freeze(rows);
  });
}

// Relay ACK records local transport progress only. It deliberately does not
// check Host or lease here: this field is never read as send authorization or
// application outcome. It cannot mark the event closed, shortened, accepted
// or delivered, even when every packet has an ACK.
async function markF7RelayAcknowledged({ storage, scope, logicalId, deviceId,
  envelopeId, ciphertextDigest }) {
  if (typeof storage?.transaction !== 'function' || !hex(deviceId) ||
      !hex(envelopeId) || !hex(ciphertextDigest)) return { status: 'unavailable' };
  return storage.transaction(async tx => {
    const value = await load(tx, scope, logicalId);
    const index = value?.packets.findIndex(packet => packet.recipientDeviceId === deviceId &&
      packet.envelopeId === envelopeId);
    if (index === undefined || index < 0) return { status: 'unavailable' };
    const packet = value.packets[index];
    if (createHash('sha256').update(Buffer.from(packet.ciphertext, 'base64url')).digest('hex') !==
        ciphertextDigest) return { status: 'unavailable' };
    if (packet.submission === 'relay-acknowledged') return { status: 'already-recorded', terminal: false };
    const next = { ...value, packets: value.packets.map((item, i) => i === index ?
      { ...item, submission: 'relay-acknowledged' } : item) };
    const bytes = Buffer.from(JSON.stringify(next));
    try { await tx.putState(namespace, keyFor(scope, logicalId), bytes); }
    finally { bytes.fill(0); }
    return { status: 'recorded', terminal: false };
  });
}

module.exports = { stageF7PreacceptFanout, readStagedF7Fanout,
  listStagedF7Fanout, markF7RelayAcknowledged };
