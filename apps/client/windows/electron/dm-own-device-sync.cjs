'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { readOwnDeviceSyncAuthority, readOwnDeviceSyncContext, sameOwnDeviceSyncContext } = require('./friends-own-device-sync-authority.cjs');

const sent = 'own-device-profile-outbox';
const received = 'own-device-profile-inbox';
const maxPacketBytes = 2048;
const maxStoredBytes = 16 * 1024;
const maxSeen = 32;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isOperation = value => typeof value === 'string' && value.length === 32 && !/[^a-f0-9]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const unavailable = Object.freeze({ status: 'unavailable' });
const retry = Object.freeze({ status: 'retry' });

class ScopeLost extends Error {}
const invalid = () => new Error('Invalid protected own-device sync record');

function exact(value, fields) {
  return !!value && typeof value === 'object' && !Array.isArray(value) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function normalizeNickname(input) {
  if (typeof input !== 'string' || input.length > 64) throw invalid();
  const normalized = input.normalize('NFC').trim();
  if (normalized.length > 64 || /[\p{Cc}\p{Cs}\p{Bidi_Control}\u2028\u2029]/u.test(input)) throw invalid();
  return normalized;
}

function contextDigest(context) {
  const { profileId, senderDeviceId, recipientDeviceId, rosterHead, route, routeRevision } = context;
  return digest(signatureFrame('pawtalk-friends-own-device-nickname-v1', profileId, senderDeviceId, recipientDeviceId,
    rosterHead, route.origin, route.relayId, route.generationId, route.tlsFingerprint, String(routeRevision), String(context.expiresAtMs)));
}

function packetBody(binding, envelopeId, expiresAtMs, revision, nickname) {
  if (!isId(envelopeId) || !positive(expiresAtMs) || !positive(revision)) throw invalid();
  return { version: 1, kind: 'own-profile-nickname', binding, envelopeId, expiresAtMs, revision,
    nickname: normalizeNickname(nickname) };
}

function readBody(bytes, binding, reference) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maxPacketBytes) throw invalid();
  const parsed = JSON.parse(bytes.toString('utf8'));
  const expected = packetBody(binding, reference.envelopeId, reference.expiresAtMs, parsed?.revision, parsed?.nickname);
  const encoded = Buffer.from(JSON.stringify(expected));
  try {
    if (!bytes.equals(encoded)) throw invalid();
    return expected;
  } finally {
    encoded.fill(0);
  }
}

function packetBytes(encoded) {
  if (typeof encoded !== 'string' || !encoded.length || encoded.length > Math.ceil(maxPacketBytes / 3) * 4) throw invalid();
  const result = Buffer.from(encoded, 'base64');
  if (!result.length || result.length > maxPacketBytes || result.toString('base64') !== encoded) throw invalid();
  return result;
}

function readSent(row) {
  if (!exact(row, ['version', 'binding', 'operationId', 'envelopeId', 'expiresAtMs', 'revision', 'bodyDigest', 'ciphertext', 'accepted']) ||
      row.version !== 1 || ![row.binding, row.envelopeId, row.bodyDigest].every(isId) || !isOperation(row.operationId) ||
      !positive(row.expiresAtMs) || !positive(row.revision) || typeof row.accepted !== 'boolean') throw invalid();
  packetBytes(row.ciphertext);
  return row;
}

function readReceived(row) {
  if (!exact(row, ['version', 'revision', 'binding', 'nickname', 'seen']) || row.version !== 1 || !positive(row.revision) ||
      !isId(row.binding) || normalizeNickname(row.nickname) !== row.nickname ||
      !Array.isArray(row.seen) || row.seen.length < 1 || row.seen.length > maxSeen) throw invalid();
  const ids = new Set();
  for (const seen of row.seen) {
    if (!exact(seen, ['binding', 'envelopeId', 'expiresAtMs', 'digest']) ||
        ![seen.binding, seen.envelopeId, seen.digest].every(isId) || !positive(seen.expiresAtMs) ||
        ids.has(seen.envelopeId)) throw invalid();
    ids.add(seen.envelopeId);
  }
  return row;
}

async function readState(tx, namespace, key, validate) {
  const stored = await tx.getState(namespace, key);
  if (stored === null) return null;
  try {
    if (!Buffer.isBuffer(stored) || !stored.length || stored.length > maxStoredBytes) throw invalid();
    const parsed = validate(JSON.parse(stored.toString('utf8')));
    const canonical = Buffer.from(JSON.stringify(parsed), 'utf8');
    try {
      if (!stored.equals(canonical)) throw invalid();
      return parsed;
    } finally {
      canonical.fill(0);
    }
  } finally {
    if (Buffer.isBuffer(stored)) stored.fill(0);
  }
}

async function writeState(tx, namespace, key, value) {
  const bytes = Buffer.from(JSON.stringify(value));
  try {
    if (bytes.length > maxStoredBytes) throw invalid();
    await tx.putState(namespace, key, bytes);
  } finally {
    bytes.fill(0);
  }
}

// No public endpoint or mailbox discovery is defined here. The supplied
// transport belongs to the trusted owner and has already authenticated this
// role, exact device, pinned route and scope revision. It must only start a
// network request inside the provided synchronous handoff callback.
function createDMOwnDeviceSync({ api, storage, capability, clock = Date.now }) {
  const authority = readOwnDeviceSyncAuthority(capability);
  if (!authority || typeof storage?.transaction !== 'function' || typeof storage.delivery !== 'function' ||
      !Number.isInteger(api?.CiphertextMessageType?.Whisper) || typeof clock !== 'function') throw invalid();
  const { context, role, deviceId } = capability;
  const { profileId, senderDeviceId, recipientDeviceId } = context;
  const local = { profileId, deviceId };
  const key = [profileId, senderDeviceId, recipientDeviceId].join('.');
  const binding = contextDigest(context);
  let last = 0;

  function current(deadline = context.expiresAtMs) {
    const time = clock();
    if (!positive(time) || time < last || time >= deadline || authority.current() !== true) throw new ScopeLost();
    last = time;
    return time;
  }

  function address(envelopeId) {
    return Object.freeze({ senderProfileId: profileId, senderDeviceId, recipientProfileId: profileId, recipientDeviceId, envelopeId });
  }

  function referenceFor(row) {
    return Object.freeze({ address: address(row.envelopeId), expiresAtMs: row.expiresAtMs, routeRevision: context.routeRevision });
  }

  function readReference(value) {
    if (!exact(value, ['address', 'expiresAtMs', 'routeRevision']) || !isId(value.address?.envelopeId) ||
        !positive(value.expiresAtMs) || value.expiresAtMs > context.expiresAtMs ||
        value.routeRevision !== context.routeRevision) return null;
    const expected = address(value.address.envelopeId);
    return exact(value.address, Object.keys(expected)) && Object.keys(expected).every(field => expected[field] === value.address[field])
      ? referenceFor({ envelopeId: expected.envelopeId, expiresAtMs: value.expiresAtMs }) : null;
  }

  function writer(source, deadline, work) {
    return authority.withCurrent(() => source.transaction(tx => {
      current(deadline);
      return work(tx);
    }, () => current(deadline)));
  }

  async function crypto(tx) {
    const registrationId = await readDMLocalSignalRegistration(tx, local);
    return createDMSignalBinding({ api, local: { ...local, registrationId },
      peer: { profileId, deviceId: authority.peerDeviceId, publicKey: authority.publicKey } })(tx);
  }

  const delivery = storage.delivery(tx => {
    let binding;
    function bound() { return binding ??= crypto(tx); }
    return {
      async encryptMessage(target, plaintext) {
        return (await bound()).encryptMessage(target, plaintext, { requireWhisper: true });
      },
      async decryptMessage(target, ciphertext) {
        return (await bound()).decryptMessage(target, ciphertext);
      },
    };
  });

  async function stageNickname({ operationId, expectedRevision, nickname, expiresAtMs } = {}) {
    if (role !== 'sender' || !isOperation(operationId) || !Number.isSafeInteger(expectedRevision) || expectedRevision < 0 ||
        !positive(expectedRevision + 1) || !positive(expiresAtMs) || expiresAtMs > context.expiresAtMs) return unavailable;
    const snap = normalizeNickname(nickname);
    const bodyDigest = digest(snap);
    try {
      return await writer(delivery, expiresAtMs, async tx => {
        const previous = await readState(tx, sent, key, readSent);
        if (previous?.operationId === operationId) {
          return previous.revision === expectedRevision + 1 && previous.binding === binding && previous.expiresAtMs === expiresAtMs &&
            previous.bodyDigest === bodyDigest ? { status: 'already-staged', revision: previous.revision } : unavailable;
        }
        if ((previous?.revision ?? 0) !== expectedRevision ||
            (previous?.binding === binding && !previous.accepted && previous.expiresAtMs > current(expiresAtMs))) return unavailable;
        const envelopeId = randomBytes(32).toString('hex');
        const revision = expectedRevision + 1;
        const plaintext = Buffer.from(JSON.stringify(packetBody(binding, envelopeId, expiresAtMs, revision, snap)));
        try {
          const packet = await tx.encryptMessage(address(envelopeId), plaintext);
          if (!Buffer.isBuffer(packet) || !packet.length || packet.length > maxPacketBytes) throw invalid();
          await writeState(tx, sent, key, { version: 1, binding, operationId, envelopeId, expiresAtMs, revision, bodyDigest,
            ciphertext: packet.toString('base64'), accepted: false });
          return { status: 'staged', revision };
        } finally {
          plaintext.fill(0);
        }
      }) ?? unavailable;
    } catch (error) {
      if (error instanceof ScopeLost) return unavailable;
      throw error;
    }
  }

  function transportCurrent(transport, method) {
    return transport?.role === role && transport.deviceId === deviceId &&
      sameOwnDeviceSyncContext(context, readOwnDeviceSyncContext(transport.context)) && typeof transport[method] === 'function' &&
      typeof transport.requireCurrent === 'function' && transport.requireCurrent() === true;
  }

  async function transfer(transport, method, input, signal, deadline, work) {
    let open = true;
    let called = false;
    let started = false;
    try {
      const reply = await transport[method](input, { signal, async withSend(start) {
        if (!open || called || typeof start !== 'function') throw new ScopeLost();
        called = true;
        const allowed = await writer(storage, deadline, async tx => {
          signal?.throwIfAborted();
          if (!open || !transportCurrent(transport, method) || !await work(tx)) throw new ScopeLost();
          current(deadline);
          signal?.throwIfAborted();
          if (!open || !transportCurrent(transport, method)) throw new ScopeLost();
          started = true;
          start();
          return true;
        });
        if (allowed !== true) throw new ScopeLost();
      } });
      if (!started) throw new ScopeLost();
      signal?.throwIfAborted();
      return reply;
    } finally {
      open = false;
    }
  }

  async function sendPending({ transport, signal } = {}) {
    if (role !== 'sender' || !transportCurrent(transport, 'submit')) return unavailable;
    try {
      const row = await writer(storage, context.expiresAtMs, tx => readState(tx, sent, key, readSent));
      if (!row || row.binding !== binding || row.accepted || row.expiresAtMs <= current()) return unavailable;
      const reference = referenceFor(row);
      const ciphertext = packetBytes(row.ciphertext);
      async function exactQueued(tx) {
        const live = await readState(tx, sent, key, readSent);
        return live && !live.accepted && Object.keys(row).every(field => live[field] === row[field]);
      }
      const accepted = await transfer(transport, 'submit', { ...reference, ciphertext }, signal, row.expiresAtMs, exactQueued);
      if (accepted?.status !== 'accepted') return retry;
      return await writer(storage, row.expiresAtMs, async tx => {
        if (!await exactQueued(tx) || !transportCurrent(transport, 'submit')) return unavailable;
        signal?.throwIfAborted();
        await writeState(tx, sent, key, { ...row, accepted: true });
        return { status: 'relay-accepted', revision: row.revision };
      }) ?? unavailable;
    } catch (error) {
      return error instanceof ScopeLost || signal?.aborted || !authority.current() ? unavailable : retry;
    }
  }

  async function receive({ reference: input, transport, signal } = {}) {
    const reference = readReference(input);
    if (role !== 'recipient' || !reference || !transportCurrent(transport, 'fetch') || !transportCurrent(transport, 'acknowledge')) return unavailable;
    const { expiresAtMs } = reference;
    const { envelopeId } = reference.address;
    function marker(row) {
      const found = row?.seen.find(item => item.envelopeId === envelopeId);
      if (found && (found.binding !== binding || found.expiresAtMs !== expiresAtMs)) throw invalid();
      return found;
    }
    try {
      const before = await writer(storage, expiresAtMs, tx => readState(tx, received, key, readReceived));
      let saved = marker(before);
      let status = 'duplicate';
      if (!saved) {
        const packet = await transfer(transport, 'fetch', reference, signal, expiresAtMs, () => true);
        if (packet?.expiresAtMs !== expiresAtMs || !Buffer.isBuffer(packet.ciphertext) ||
            !packet.ciphertext.length || packet.ciphertext.length > maxPacketBytes || packet.ciphertext[0] !== api.CiphertextMessageType.Whisper) return unavailable;
        const packetDigest = digest(packet.ciphertext);
        const result = await writer(delivery, expiresAtMs, async tx => {
          signal?.throwIfAborted();
          const previous = await readState(tx, received, key, readReceived);
          const existing = marker(previous);
          if (existing) {
            if (existing.digest !== packetDigest) throw invalid();
            return { saved: existing, status: 'duplicate' };
          }
          const observedAt = current(expiresAtMs);
          const recent = (previous?.seen ?? []).filter(item => item.expiresAtMs > observedAt);
          // Never discard a live duplicate proof. A lost acknowledgement can
          // be retried without touching the session until its envelope expires.
          if (recent.length === maxSeen) return null;
          const plaintext = await tx.decryptMessage(reference.address, packet.ciphertext);
          try {
            const body = readBody(plaintext, binding, { envelopeId, expiresAtMs });
            if (previous?.revision === body.revision && (previous.nickname !== body.nickname || previous.binding !== binding)) throw invalid();
            const item = { binding, envelopeId, expiresAtMs, digest: packetDigest };
            const changed = !previous || body.revision > previous.revision;
            const head = changed ? { version: 1, revision: body.revision, binding, nickname: body.nickname }
              : { version: 1, revision: previous.revision, binding: previous.binding, nickname: previous.nickname };
            await writeState(tx, received, key, { ...head, seen: [...recent, item] });
            signal?.throwIfAborted();
            return { saved: item, status: changed ? 'applied' : body.revision < previous.revision ? 'stale' : 'duplicate' };
          } finally {
            if (Buffer.isBuffer(plaintext)) plaintext.fill(0);
          }
        });
        if (!result) return authority.current() ? retry : unavailable;
        ({ saved, status } = result);
      }
      const result = await transfer(transport, 'acknowledge', { ...reference, digest: saved.digest }, signal, expiresAtMs, async tx => {
        const existing = marker(await readState(tx, received, key, readReceived));
        return existing?.digest === saved.digest;
      });
      current(expiresAtMs);
      return result?.status === 'acknowledged' ? { status, acknowledged: true } : retry;
    } catch (error) {
      return error instanceof ScopeLost || signal?.aborted || !authority.current() ? unavailable : retry;
    }
  }

  async function readNickname() {
    if (role !== 'recipient') return unavailable;
    try {
      return await writer(storage, context.expiresAtMs, async tx => {
        const saved = await readState(tx, received, key, readReceived);
        return saved?.binding === binding ? { status: 'ready', revision: saved.revision, nickname: saved.nickname } : unavailable;
      }) ?? unavailable;
    } catch (error) {
      if (error instanceof ScopeLost) return unavailable;
      throw error;
    }
  }

  return Object.freeze({ stageNickname, sendPending, receive, readNickname });
}

module.exports = { createDMOwnDeviceSync };
