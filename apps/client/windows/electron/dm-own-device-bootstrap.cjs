'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { readOwnDeviceSyncAuthority, readOwnDeviceSyncContext, sameOwnDeviceSyncContext,
  isPersistentOwnDeviceContentContext } = require('./friends-own-device-sync-authority.cjs');

const namespace = 'own-device-signal-bootstrap';
const maxCiphertext = 2048;
const maxRowBytes = 8192;
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const digest = value => createHash('sha256').update(value).digest('hex');
const id = () => randomBytes(32).toString('hex');
const invalid = () => new Error('Invalid protected own-device Signal bootstrap');
const unavailable = Object.freeze({ status: 'unavailable' });
const retry = Object.freeze({ status: 'retry' });
class Retired extends Error {}

function exact(value, fields) {
  return !!value && typeof value === 'object' && Reflect.ownKeys(value).length === fields.length &&
    fields.every(field => Object.hasOwn(value, field));
}

function contextHash(context, consentBinding) {
  const { profileId, senderDeviceId, recipientDeviceId, rosterHead, route, temporaryRoom, routeRevision, expiresAtMs } = context;
  if (temporaryRoom) return isId(consentBinding) ? digest(JSON.stringify(['pawtalk-own-device-temporary-bootstrap-v2',
    profileId, senderDeviceId, recipientDeviceId, rosterHead, temporaryRoom.relayId, temporaryRoom.generationId,
    routeRevision, expiresAtMs, consentBinding])) : null;
  if (isPersistentOwnDeviceContentContext(context)) return digest(JSON.stringify([
    'pawtalk-own-device-content-bootstrap-v1', profileId, senderDeviceId, recipientDeviceId,
    rosterHead, route.relayId, route.generationId, route.origin, route.tlsFingerprint,
    routeRevision, expiresAtMs]));
  return digest(JSON.stringify([profileId, senderDeviceId, recipientDeviceId, rosterHead, route.relayId, route.generationId,
    route.origin, route.tlsFingerprint, routeRevision, expiresAtMs]));
}

function temporaryOwnDeviceStateBinding({ temporaryRoom, rosterHead, routeRevision, expiresAtMs }, consentBinding) {
  if (!temporaryRoom) return null;
  const { relayId, generationId } = temporaryRoom;
  return isId(consentBinding) ? digest(JSON.stringify(['pawtalk-own-device-temporary-local-state-v2', relayId,
    generationId, rosterHead, routeRevision, expiresAtMs, consentBinding])) : null;
}

function contentOwnDeviceStateBinding(context) {
  if (!isPersistentOwnDeviceContentContext(context)) return null;
  const { profileId, senderDeviceId, recipientDeviceId, rosterHead, route } = context;
  return digest(JSON.stringify(['pawtalk-own-device-content-local-state-v1', profileId,
    ...[senderDeviceId, recipientDeviceId].sort(), rosterHead, route.relayId,
    route.generationId, route.origin, route.tlsFingerprint]));
}

function pairKey(context, consentBinding) {
  const { profileId, senderDeviceId, recipientDeviceId } = context;
  const scoped = temporaryOwnDeviceStateBinding(context, consentBinding) ?? contentOwnDeviceStateBinding(context);
  return [profileId, ...[senderDeviceId, recipientDeviceId].sort(), ...(scoped ? [scoped] : [])].join('.');
}

// Separate only the Signal ratchet. The protected identity and the one-time
// EC/PQ prekey consumption remain shared and transactional across routes.
function ownDeviceSignalState(tx, context, consentBinding) {
  const scope = temporaryOwnDeviceStateBinding(context, consentBinding) ?? contentOwnDeviceStateBinding(context);
  if (!scope) return tx;
  function access(method, namespace, key, ...args) {
    return namespace === 'session' ? tx[method](isPersistentOwnDeviceContentContext(context)
      ? 'own-device-content-signal-session' : 'own-device-temp-signal-session', `${scope}.${key}`, ...args)
      : tx[method](namespace, key, ...args);
  }
  return Object.freeze({ getState: (...args) => access('getState', ...args), putState: (...args) => access('putState', ...args),
    insertState: (...args) => access('insertState', ...args), removeState: (...args) => access('removeState', ...args) });
}

function readPacket(packet, outgoing) {
  if (!exact(packet, ['envelopeId', 'digest', ...(outgoing ? ['ciphertext', 'accepted'] : [])]) ||
      !isId(packet.envelopeId) || !isId(packet.digest) || (outgoing && typeof packet.accepted !== 'boolean')) throw invalid();
  if (outgoing) {
    const bytes = packetBytes(packet.ciphertext);
    try {
      if (digest(bytes) !== packet.digest) throw invalid();
    } finally {
      bytes.fill(0);
    }
  }
  return packet;
}

function packetBytes(value) {
  if (typeof value !== 'string' || value.length > Math.ceil(maxCiphertext / 3) * 4) throw invalid();
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length < 2 || bytes.length > maxCiphertext || bytes.toString('base64') !== value) {
    bytes.fill(0);
    throw invalid();
  }
  return bytes;
}

async function readBootstrap(tx, key) {
  const data = await tx.getState(namespace, key);
  if (data === null) return null;
  try {
    if (!Buffer.isBuffer(data) || !data.length || data.length > maxRowBytes) throw invalid();
    const row = JSON.parse(data.toString('utf8'));
    if (!exact(row, ['version', 'forward', 'reverse', 'peerSignalKey', 'initiator', 'expiresAtMs', 'permissionExpiresAtMs',
      'attemptId', 'first', 'reply', 'ready', ...(Object.hasOwn(row ?? {}, 'inboundAcked') ? ['inboundAcked'] : [])]) ||
        row.version !== 1 || !isId(row.forward) || !isId(row.reverse) || row.forward === row.reverse ||
        !isId(row.peerSignalKey) || typeof row.initiator !== 'boolean' || !positive(row.expiresAtMs) ||
        !positive(row.permissionExpiresAtMs) || row.expiresAtMs > row.permissionExpiresAtMs || typeof row.ready !== 'boolean') throw invalid();
    if (row.first !== null) readPacket(row.first, row.initiator);
    if (row.reply !== null) readPacket(row.reply, !row.initiator);
    if ((row.initiator ? !isId(row.attemptId) : row.attemptId !== null || !row.first || !row.reply) ||
        (row.reply !== null && row.first === null) || row.ready !== (row.initiator ? row.reply !== null : row.reply?.accepted === true)) {
      throw invalid();
    }
    if (row.inboundAcked !== undefined && (row.inboundAcked !== true || !(row.initiator ? row.reply : row.first))) throw invalid();
    return row;
  } finally {
    if (Buffer.isBuffer(data)) data.fill(0);
  }
}

async function writeBootstrap(tx, key, row) {
  const data = Buffer.from(JSON.stringify(row));
  try {
    if (data.length > maxRowBytes) throw invalid();
    await tx.putState(namespace, key, data);
  } finally {
    data.fill(0);
  }
}

// Installed sessions established before the optional bootstrap engine still
// use their existing Signal Whisper requirement. A started bootstrap owns
// the pair's session until its direction-bound confirmation is complete.
async function permitsEstablishedOwnDeviceSync(tx, context, peerPublicKey, consentBinding) {
  const row = await readBootstrap(tx, pairKey(context, consentBinding));
  if (context.temporaryRoom || isPersistentOwnDeviceContentContext(context)) {
    const binding = contextHash(context, consentBinding);
    return Boolean(row?.ready && (row.forward === binding || row.reverse === binding) && row.peerSignalKey === digest(peerPublicKey.serialize()));
  }
  return row === null || (row.ready && row.peerSignalKey === digest(peerPublicKey.serialize()));
}

function sameBootstrapRoute(left, right) {
  if (left.temporaryRoom || right.temporaryRoom) {
    // The temporary owner issues and retires the two directional revisions
    // atomically. Both parties must derive the same local ratchet scope.
    return !!left.temporaryRoom && !!right.temporaryRoom &&
      left.temporaryRoom.relayId === right.temporaryRoom.relayId &&
      left.temporaryRoom.generationId === right.temporaryRoom.generationId &&
      left.rosterHead === right.rosterHead && left.routeRevision === right.routeRevision &&
      left.expiresAtMs === right.expiresAtMs;
  }
  if (isPersistentOwnDeviceContentContext(left) !== isPersistentOwnDeviceContentContext(right)) return false;
  return ['relayId', 'generationId', 'origin', 'tlsFingerprint'].every(field => left.route[field] === right.route[field]);
}

function addressOf(context, envelopeId) {
  const { profileId, senderDeviceId, recipientDeviceId } = context;
  return { senderProfileId: profileId, senderDeviceId, recipientProfileId: profileId, recipientDeviceId, envelopeId };
}

function referenceOf(context, envelopeId, expiresAtMs) {
  return { address: addressOf(context, envelopeId), expiresAtMs, routeRevision: context.routeRevision };
}

function checkReference(context, reference, maximumExpiry) {
  const envelopeId = reference?.address?.envelopeId;
  if (!isId(envelopeId) || !positive(reference.expiresAtMs) || reference.expiresAtMs > maximumExpiry ||
      !exact(reference, ['address', 'expiresAtMs', 'routeRevision'])) return false;
  const expected = referenceOf(context, envelopeId, reference.expiresAtMs);
  return expected.routeRevision === reference.routeRevision && exact(reference.address, Object.keys(expected.address)) &&
    Object.keys(expected.address).every(field => expected.address[field] === reference.address[field]);
}

function body(forward, reverse, kind, reference, first) {
  // The Signal PreKey packet includes a post-quantum encapsulation. A fixed
  // 32-byte typed transcript commitment leaves room in the existing mailbox.
  return createHash('sha256').update(JSON.stringify(['pawtalk-own-device-signal-bootstrap-v1', kind, forward, reverse,
    reference.address.envelopeId, reference.expiresAtMs, ...(first ? [first.envelopeId, first.digest] : [])])).digest();
}

function createDMOwnDeviceBootstrap({ api, storage, forward, reverse, clock = Date.now }) {
  const a = readOwnDeviceSyncAuthority(forward);
  const b = readOwnDeviceSyncAuthority(reverse);
  if (!a || !b || !api?.CiphertextMessageType || typeof storage?.transaction !== 'function' || typeof clock !== 'function') throw invalid();
  const left = forward.context;
  const right = reverse.context;
  if (forward.deviceId !== reverse.deviceId || forward.role === reverse.role || left.profileId !== right.profileId ||
      left.rosterHead !== right.rosterHead || left.senderDeviceId >= left.recipientDeviceId ||
      left.senderDeviceId !== right.recipientDeviceId ||
      left.recipientDeviceId !== right.senderDeviceId || !sameBootstrapRoute(left, right) || !a.publicKey.equals(b.publicKey)) throw invalid();
  const consentBinding = left.temporaryRoom ? a.consentBinding : null;
  if (left.temporaryRoom && (!isId(consentBinding) || b.consentBinding !== consentBinding)) throw invalid();
  if (isPersistentOwnDeviceContentContext(left) !== isPersistentOwnDeviceContentContext(right) ||
      isPersistentOwnDeviceContentContext(left) !== (a.contentTransport === true) ||
      isPersistentOwnDeviceContentContext(right) !== (b.contentTransport === true)) throw invalid();
  const initiator = forward.role === 'sender';
  const key = pairKey(left, consentBinding);
  const f = contextHash(left, consentBinding);
  const r = contextHash(right, consentBinding);
  const peerSignalKey = digest(a.publicKey.serialize());
  const maximumExpiry = Math.min(left.expiresAtMs, right.expiresAtMs);
  const local = { profileId: left.profileId, deviceId: forward.deviceId };
  const outbound = initiator ? forward : reverse;
  const inbound = initiator ? reverse : forward;
  let last = 0;

  function current(expiresAtMs, signal) {
    const now = clock();
    if (signal?.aborted || !positive(now) || now < last || now >= expiresAtMs || !a.current() || !b.current()) throw new Retired();
    last = now;
    return now;
  }

  async function writer(capability, expiry, signal, work, { checkOther = false, retireUnsent = false, readRenewed = false } = {}) {
    const primary = capability === forward ? a : b;
    const other = capability === forward ? b : a;
    // Both capabilities share local grant and roster locks. Validate each
    // independently; only the exact packet direction holds a writer/handoff.
    current(expiry, signal);
    if (checkOther && await other.withCurrent(() => true) !== true) throw new Retired();
    const result = await primary.withCurrent(() => storage.transaction(async tx => {
      const now = current(expiry, signal);
      const row = await readBootstrap(tx, key);
      if (row && (row.forward !== f || row.reverse !== r || row.initiator !== initiator || row.peerSignalKey !== peerSignalKey ||
          row.permissionExpiresAtMs !== maximumExpiry)) {
        if (readRenewed && !left.temporaryRoom && row.ready && row.initiator === initiator && row.peerSignalKey === peerSignalKey) {
          return work(tx, row, true);
        }
        // A replaced claim can only belong to a never-encrypted attempt: no
        // first packet exists and the earlier paired permission has expired.
        if (retireUnsent && row.initiator && !row.first && !row.ready && row.peerSignalKey === peerSignalKey &&
            row.permissionExpiresAtMs <= now) return work(tx, null);
        throw new Retired();
      }
      return work(tx, row);
    }, () => current(expiry, signal)));
    if (result === null) throw new Retired();
    return result;
  }

  function validTransport(capability, transport, method) {
    return transport?.role === capability.role && transport.deviceId === capability.deviceId &&
      sameOwnDeviceSyncContext(capability.context, readOwnDeviceSyncContext(transport.context)) &&
      typeof transport[method] === 'function' && transport.requireCurrent?.() === true;
  }

  async function transfer(capability, transport, method, input, expiry, signal, matches) {
    if (!validTransport(capability, transport, method)) throw new Retired();
    let open = true;
    let handed = false;
    let called = false;
    try {
      const reply = await transport[method](input, { signal, async withSend(start) {
        if (!open || called || typeof start !== 'function') throw new Retired();
        called = true;
        await writer(capability, expiry, signal, (_tx, row) => {
          if (!open || !validTransport(capability, transport, method) || !matches(row)) throw new Retired();
          current(expiry, signal);
          handed = true;
          start();
          return true;
        });
      } });
      if (!handed) throw new Retired();
      current(expiry, signal);
      return reply;
    } finally {
      open = false;
    }
  }

  async function binding(tx) {
    const registrationId = await readDMLocalSignalRegistration(tx, local);
    return createDMSignalBinding({ api, local: { ...local, registrationId },
      peer: { profileId: local.profileId, deviceId: a.peerDeviceId, publicKey: a.publicKey } })(ownDeviceSignalState(tx, left, consentBinding));
  }

  async function stage({ transport, expiresAtMs, signal } = {}) {
    if (!initiator || !positive(expiresAtMs) || expiresAtMs > maximumExpiry ||
        !validTransport(forward, transport, 'claimSignalPreKey')) return unavailable;
    try {
      const plan = await writer(forward, expiresAtMs, signal, async (tx, row) => {
        if (row) {
          if (row.expiresAtMs !== expiresAtMs) throw new Retired();
          return row;
        }
        if (await (await binding(tx)).hasCurrentSession()) throw new Retired();
        const created = { version: 1, forward: f, reverse: r, peerSignalKey, initiator, expiresAtMs, permissionExpiresAtMs: maximumExpiry,
          attemptId: id(), first: null, reply: null, ready: false };
        await writeBootstrap(tx, key, created);
        return created;
      }, { checkOther: true, retireUnsent: true });
      if (plan.first) return { status: 'already-staged' };
      const claim = await transfer(forward, transport, 'claimSignalPreKey', plan.attemptId, expiresAtMs, signal,
        row => row?.attemptId === plan.attemptId && row.expiresAtMs === expiresAtMs && row.first === null);
      if (!claim?.bundle || !positive(claim.expiresAtMs)) return retry;
      const deadline = Math.min(expiresAtMs, claim.expiresAtMs);
      return await writer(forward, deadline, signal, async (tx, row) => {
        if (row?.attemptId !== plan.attemptId || row.expiresAtMs !== expiresAtMs) throw new Retired();
        if (row.first) return { status: 'already-staged' };
        const signalBinding = await binding(tx);
        await signalBinding.prepareSession(claim.bundle);
        const reference = referenceOf(left, id(), expiresAtMs);
        const plaintext = body(f, r, 'initiate', reference);
        let packet;
        try {
          packet = await signalBinding.encryptMessage(reference.address, plaintext);
          if (packet[0] !== api.CiphertextMessageType.PreKey || packet.length > maxCiphertext) throw invalid();
          await writeBootstrap(tx, key, { ...row, first: { envelopeId: reference.address.envelopeId, digest: digest(packet),
            ciphertext: packet.toString('base64'), accepted: false } });
          return { status: 'staged' };
        } finally {
          plaintext.fill(0);
          packet?.fill(0);
        }
      }, { checkOther: true });
    } catch (error) {
      return error instanceof Retired ? unavailable : retry;
    }
  }

  async function sendPending({ transport, signal } = {}) {
    const field = initiator ? 'first' : 'reply';
    let ciphertext;
    try {
      const previous = await writer(outbound, maximumExpiry, signal, (_tx, row) => row ?? false, { checkOther: true });
      const packet = previous?.[field];
      if (!packet || packet.accepted) return unavailable;
      const expiresAtMs = previous.expiresAtMs;
      const matches = row => row?.expiresAtMs === expiresAtMs && row[field]?.envelopeId === packet.envelopeId &&
        row[field].digest === packet.digest && !row[field].accepted;
      ciphertext = packetBytes(packet.ciphertext);
      const reference = referenceOf(outbound.context, packet.envelopeId, expiresAtMs);
      const sent = await transfer(outbound, transport, 'submit', { ...reference, ciphertext }, expiresAtMs, signal, matches);
      if (sent?.status !== 'accepted') return retry;
      return await writer(outbound, expiresAtMs, signal, async (tx, row) => {
        if (!matches(row)) throw new Retired();
        await writeBootstrap(tx, key, { ...row, [field]: { ...packet, accepted: true }, ready: !initiator || row.ready });
        return { status: 'relay-accepted' };
      }, { checkOther: true });
    } catch (error) {
      return error instanceof Retired ? unavailable : retry;
    } finally {
      ciphertext?.fill(0);
    }
  }

  async function receive({ reference: input, transport, signal } = {}) {
    if (!checkReference(inbound.context, input, maximumExpiry)) return unavailable;
    const reference = referenceOf(inbound.context, input.address.envelopeId, input.expiresAtMs);
    const { expiresAtMs, address } = reference;
    const field = initiator ? 'reply' : 'first';
    function observed(row) {
      if (row && (row.expiresAtMs !== expiresAtMs || (row[field] && row[field].envelopeId !== address.envelopeId))) throw new Retired();
      return row?.[field];
    }
    try {
      const before = await writer(inbound, expiresAtMs, signal, (_tx, row) => {
        if (initiator && !row?.first) throw new Retired();
        return observed(row) ?? false;
      }, { checkOther: true });
      let marker = before;
      if (!marker) {
        const reply = await transfer(inbound, transport, 'fetch', reference, expiresAtMs, signal, row => !observed(row));
        const wire = reply?.ciphertext;
        const type = initiator ? api.CiphertextMessageType.Whisper : api.CiphertextMessageType.PreKey;
        if (reply?.expiresAtMs !== expiresAtMs || !Buffer.isBuffer(wire) || wire.length < 2 ||
            wire.length > maxCiphertext || wire[0] !== type) return unavailable;
        const received = { envelopeId: address.envelopeId, digest: digest(wire) };
        marker = await writer(inbound, expiresAtMs, signal, async (tx, row) => {
          const existing = observed(row);
          if (existing) {
            if (existing.digest !== received.digest) throw invalid();
            return existing;
          }
          if (initiator && !row?.first) throw new Retired();
          const signalBinding = await binding(tx);
          const plaintext = await signalBinding.decryptMessage(address, wire, { requireFreshSession: !initiator });
          const expected = body(f, r, initiator ? 'confirm' : 'initiate', reference, initiator ? row.first : null);
          try {
            if (!plaintext.equals(expected)) throw invalid();
            if (initiator) await writeBootstrap(tx, key, { ...row, reply: received, ready: true });
            else {
              const response = referenceOf(right, id(), expiresAtMs);
              const confirmation = body(f, r, 'confirm', response, received);
              let packet;
              try {
                packet = await signalBinding.encryptMessage(response.address, confirmation, { requireWhisper: true });
                if (packet.length > maxCiphertext) throw invalid();
                await writeBootstrap(tx, key, { version: 1, forward: f, reverse: r, peerSignalKey, initiator, expiresAtMs,
                  permissionExpiresAtMs: maximumExpiry, attemptId: null, first: received, reply: { envelopeId: response.address.envelopeId, digest: digest(packet),
                    ciphertext: packet.toString('base64'), accepted: false }, ready: false });
              } finally {
                confirmation.fill(0);
                packet?.fill(0);
              }
            }
          } finally {
            plaintext.fill(0);
            expected.fill(0);
          }
          return received;
        }, { checkOther: true });
      }
      const accepted = await transfer(inbound, transport, 'acknowledge', { ...reference, digest: marker.digest },
        expiresAtMs, signal, row => observed(row)?.digest === marker.digest);
      if (accepted?.status !== 'acknowledged') return retry;
      await writer(inbound, expiresAtMs, signal, async (tx, row) => {
        if (observed(row)?.digest !== marker.digest) throw new Retired();
        if (!row.inboundAcked) await writeBootstrap(tx, key, { ...row, inboundAcked: true });
        return true;
      });
      return { status: before ? 'duplicate' : initiator ? 'confirmed' : 'confirmation-staged' };
    } catch (error) {
      return error instanceof Retired ? unavailable : retry;
    }
  }

  async function status({ signal } = {}) {
    try {
      return await writer(outbound, maximumExpiry, signal, (_tx, row) => ({
        status: row?.ready ? 'ready' : row ? 'pending' : 'none',
        ...(row && { expiresAtMs: row.expiresAtMs }),
      }), { checkOther: true });
    } catch (error) {
      return error instanceof Retired ? unavailable : retry;
    }
  }

  // Only the trusted worker sees a durable packet reference. Once a received
  // packet is authenticated, retries need no pending-list discovery or ratchet.
  async function plan({ signal } = {}) {
    try {
      return await writer(outbound, maximumExpiry, signal, (_tx, row, renewed) => {
        if (renewed) return Object.freeze({ status: 'ready' });
        const now = current(maximumExpiry, signal);
        const expired = row && row.expiresAtMs <= now;
        const received = initiator ? row?.reply : row?.first;
        const sent = initiator ? row?.first : row?.reply;
        return Object.freeze({
          status: row?.ready ? 'ready' : expired ? 'expired' : row ? 'pending' : 'none',
          ...(row && { expiresAtMs: row.expiresAtMs }),
          stage: !expired && initiator && !sent,
          send: !expired && !!sent && !sent.accepted && !row.ready,
          publish: !expired && !initiator && !received,
          discover: !expired && !received && (!initiator || !!sent),
          reference: !expired && received && !row.inboundAcked ?
            referenceOf(inbound.context, received.envelopeId, row.expiresAtMs) : null,
        });
      }, { checkOther: true, readRenewed: true });
    } catch (error) {
      return error instanceof Retired ? unavailable : retry;
    }
  }
  return Object.freeze({ stage, sendPending, receive, status, plan });
}

module.exports = { createDMOwnDeviceBootstrap, permitsEstablishedOwnDeviceSync, temporaryOwnDeviceStateBinding, ownDeviceSignalState };
