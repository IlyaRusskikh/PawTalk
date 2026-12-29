'use strict';

const { createHash } = require('node:crypto');
const { verifyFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');
const { reserveIsolatedTypingPulse, requireIsolatedTypingQualification } = require('./dm-typing-isolated-budget.cjs');

class DMSignalPacketRejected extends Error {
  constructor(message = 'Invalid Signal packet', retryable = false) {
    super(message);
    this.retryable = retryable;
  }
}

function nativeSignalError(api, error, operation) {
  return typeof api.LibSignalErrorBase === 'function' && error instanceof api.LibSignalErrorBase &&
    error.operation === operation && Number.isInteger(error.code);
}

// The pinned Node bridge also uses Generic for application callbacks. Match
// only the errors emitted by the callback-free wire parser at this boundary.
const malformedEncodingMessages = ['protobuf encoding was invalid', 'no key type identifier'];
const malformedEncodingPrefixes = [
  'ciphertext serialized bytes were too short <',
  'ciphertext version was too old <',
  'ciphertext version was unrecognized <',
  'bad key type ', 'bad key length ',
  'bad KEM key type ', 'bad KEM key length ', 'unexpected KEM key type ', 'bad KEM ciphertext length ',
  'invalid PreKey message: ',
];

function deserializeSignalPacket(api, decoder, operation, bytes) {
  try {
    return decoder.deserialize(bytes);
  } catch (error) {
    if (nativeSignalError(api, error, operation) && error.code === api.ErrorCode?.Generic &&
        (malformedEncodingMessages.includes(error.message) || malformedEncodingPrefixes.some(prefix => error.message.startsWith(prefix)))) {
      throw new DMSignalPacketRejected();
    }
    throw error;
  }
}

async function openSignalPacket(api, operation, kind, decrypt) {
  try {
    return Buffer.from(await decrypt());
  } catch (error) {
    if (nativeSignalError(api, error, operation)) {
      if (error.code === api.ErrorCode?.DuplicatedMessage) throw new DMSignalPacketRejected();
      // A failed native authentication can also mean that no local session
      // candidate works. Keep the item retryable and preserve generic errors
      // from store callbacks, session loading and unknown library failures.
      if (error.code === api.ErrorCode?.Generic && error.message === `invalid ${kind} message: decryption failed`) {
        throw new DMSignalPacketRejected('Could not open Signal packet', true);
      }
    }
    throw error;
  }
}

const hexId = /^[a-f0-9]{64}$/;
const maxWireBytes = 256 * 1024;
const nativeDevice = 1;
const spentMarker = Buffer.from([1]);

function deviceName(device) {
  const { profileId, deviceId } = device ?? {};
  if (![profileId, deviceId].every(id => typeof id === 'string' && hexId.test(id))) {
    throw new Error('Invalid Friends Signal device');
  }
  return profileId + '.' + deviceId;
}

function number(value, max, description) {
  if (!Number.isInteger(value) || value < 0 || value > max) throw new Error('Invalid ' + description);
  return value;
}

function registrationId(device) {
  return number(device.registrationId, 0x3fff, 'Signal registration ID');
}

function preKeyId(value) {
  return number(value, 0xffffffff, 'Signal prekey ID');
}

const idBytes = id => {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(id);
  return bytes;
};

async function requireState(tx, namespace, key) {
  const value = await tx.getState(namespace, key);
  if (value === null) throw new Error('Required Signal state is missing');
  return value;
}

async function readRecord(tx, namespace, key, recordType, required = false) {
  const bytes = required ? await requireState(tx, namespace, key) : await tx.getState(namespace, key);
  if (bytes === null) return null;
  try {
    return recordType.deserialize(bytes);
  } finally {
    bytes.fill(0);
  }
}

async function saveRecord(tx, namespace, key, record, insertOnly = false) {
  const raw = record.serialize();
  try {
    const bytes = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
    if (insertOnly) await tx.insertState(namespace, key, bytes);
    else await tx.putState(namespace, key, bytes);
  } finally {
    raw.fill(0);
  }
}

async function requireMissing(tx, namespace, key) {
  const bytes = await tx.getState(namespace, key);
  if (bytes !== null) {
    bytes.fill(0);
    throw new Error('Signal state already exists');
  }
}

async function readDMLocalSignalPublicKey(api, tx, local) {
  const privateKey = await readRecord(tx, 'identity-local', deviceName(local), api.PrivateKey, true);
  return Buffer.from(privateKey.getPublicKey().serialize()).toString('base64url');
}

function parseStoredRegistration(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length !== 4) throw new Error('Invalid Signal registration record');
  return registrationId({ registrationId: bytes.readUInt32BE() });
}

async function readStoredRegistration(tx, name) {
  const bytes = await requireState(tx, 'identity-registration', name);
  try {
    return parseStoredRegistration(bytes);
  } finally {
    if (Buffer.isBuffer(bytes)) bytes.fill(0);
  }
}

async function readDMLocalSignalIdentity(api, tx, local) {
  const name = deviceName(local);
  const storedKey = await tx.getState('identity-local', name);
  let storedRegistration;
  let canonical;
  let publicKey;
  try {
    storedRegistration = await tx.getState('identity-registration', name);
    if (storedKey === null && storedRegistration === null) return null;
    if (!Buffer.isBuffer(storedKey) || storedKey.length !== 32) throw new Error('Invalid local Signal identity record');
    const registrationId = parseStoredRegistration(storedRegistration);
    const privateKey = api.PrivateKey.deserialize(storedKey);
    canonical = privateKey.serialize();
    publicKey = privateKey.getPublicKey().serialize();
    if (!storedKey.equals(canonical) || publicKey.length !== 33 || publicKey[0] !== 5) {
      throw new Error('Invalid local Signal identity record');
    }
    return { privateKey, registrationId, signalPublicKey: Buffer.from(publicKey.buffer, publicKey.byteOffset,
      publicKey.byteLength).toString('base64url') };
  } finally {
    if (Buffer.isBuffer(storedKey)) storedKey.fill(0);
    if (Buffer.isBuffer(storedRegistration)) storedRegistration.fill(0);
    canonical?.fill(0);
    publicKey?.fill(0);
  }
}

async function readDMLocalSignalRegistration(tx, local) {
  const name = deviceName(local);
  const key = await requireState(tx, 'identity-local', name);
  try {
    if (!Buffer.isBuffer(key) || key.length === 0) throw new Error('Invalid local Signal identity record');
  } finally {
    if (Buffer.isBuffer(key)) key.fill(0);
  }
  return readStoredRegistration(tx, name);
}

async function provisionDMSignalIdentity(tx, local, privateKey) {
  const name = deviceName(local);
  const registration = registrationId(local);
  await requireMissing(tx, 'identity-local', name);
  await requireMissing(tx, 'identity-registration', name);
  await saveRecord(tx, 'identity-local', name, privateKey, true);
  const bytes = idBytes(registration);
  try {
    await tx.insertState('identity-registration', name, bytes);
  } finally {
    bytes.fill(0);
  }
}

// Signed prekeys may be reused unchanged when publishing a fresh pool. Once
// either one-time key is consumed its ID stays reserved on this device.
async function provisionDMSignalPreKeys(tx, local, { ec, signed, kyber }) {
  const name = deviceName(local);
  await requireState(tx, 'identity-local', name).then(bytes => bytes.fill(0));
  const ecKey = name + ':' + preKeyId(ec.id());
  const signedKey = name + ':' + preKeyId(signed.id());
  const kyberKey = name + ':' + preKeyId(kyber.id());
  await requireMissing(tx, 'prekey-ec', ecKey);
  await requireMissing(tx, 'prekey-ec-spent', ecKey);
  await requireMissing(tx, 'typing-prekey-ec-id-v1', ecKey);
  await requireMissing(tx, 'prekey-pq', kyberKey);
  await requireMissing(tx, 'prekey-pq-spent', kyberKey);
  await requireMissing(tx, 'typing-prekey-pq-id-v1', kyberKey);
  await requireMissing(tx, 'prekey-pq-pair', kyberKey);
  await requireMissing(tx, 'typing-prekey-signed-id-v1', signedKey);
  const storedSigned = await tx.getState('prekey-signed', signedKey);
  if (storedSigned !== null) {
    const raw = signed.serialize();
    try {
      if (!storedSigned.equals(raw)) throw new Error('Conflicting Signal signed prekey');
    } finally {
      storedSigned.fill(0);
      raw.fill(0);
    }
  }
  // Reserve each ordinary ID for the lifetime of this device before writing
  // any of its key material. Consumption never removes these reservations.
  await tx.insertState('prekey-ec-id', ecKey, spentMarker);
  await tx.insertState('prekey-pq-id', kyberKey, spentMarker);
  if (storedSigned === null) await saveRecord(tx, 'prekey-signed', signedKey, signed, true);
  await saveRecord(tx, 'prekey-ec', ecKey, ec, true);
  await saveRecord(tx, 'prekey-pq', kyberKey, kyber, true);
  await tx.insertState('prekey-pq-pair', kyberKey, Buffer.concat([idBytes(ec.id()), idBytes(signed.id())]));
}

// Setup keys for a proposed typing session never enter the ordinary DM prekey
// pool. The session ID is single use; a failed/retired setup cannot recycle its
// key material into a different session or into an ordinary DM ratchet.
async function provisionDMSignalTypingPreKeys(tx, local, sessionId, { ec, signed, kyber }) {
  if (typeof sessionId !== 'string' || !hexId.test(sessionId)) {
    throw new Error('Invalid isolated typing session ID');
  }
  const name = deviceName(local);
  await requireState(tx, 'identity-local', name).then(bytes => bytes.fill(0));
  const keyFor = id => sessionId + ':' + name + ':' + preKeyId(id);
  const ecKey = keyFor(ec.id());
  const signedKey = keyFor(signed.id());
  const kyberKey = keyFor(kyber.id());
  const ecReservation = name + ':' + preKeyId(ec.id());
  const signedReservation = name + ':' + preKeyId(signed.id());
  const pqReservation = name + ':' + preKeyId(kyber.id());
  for (const [namespace, key] of [
    ['prekey-ec-id', ecReservation], ['prekey-pq-id', pqReservation],
    ['prekey-signed', signedReservation], ['typing-prekey-signed-id-v1', signedReservation],
    ['typing-prekey-ec-id-v1', ecReservation], ['typing-prekey-pq-id-v1', pqReservation],
  ]) await requireMissing(tx, namespace, key);
  for (const [namespace, key] of [
    ['typing-prekey-ec-v1', ecKey], ['typing-prekey-ec-v1-spent', ecKey],
    ['typing-prekey-signed-v1', signedKey], ['typing-prekey-pq-v1', kyberKey],
    ['typing-prekey-pq-v1-spent', kyberKey], ['typing-prekey-pq-pair-v1', kyberKey],
  ]) await requireMissing(tx, namespace, key);
  await tx.insertState('typing-prekey-ec-id-v1', ecReservation, spentMarker);
  await tx.insertState('typing-prekey-signed-id-v1', signedReservation, spentMarker);
  await tx.insertState('typing-prekey-pq-id-v1', pqReservation, spentMarker);
  await saveRecord(tx, 'typing-prekey-signed-v1', signedKey, signed, true);
  await saveRecord(tx, 'typing-prekey-ec-v1', ecKey, ec, true);
  await saveRecord(tx, 'typing-prekey-pq-v1', kyberKey, kyber, true);
  await tx.insertState('typing-prekey-pq-pair-v1', kyberKey,
    Buffer.concat([idBytes(ec.id()), idBytes(signed.id())]));
}

// The caller supplies an authenticated remote Signal key for this exact
// Friends device; a Relay or a received prekey message cannot establish trust.
function createDMSignalBinding({ api, local, peer, continueExistingSession = false, isolatedTyping = null }) {
  const localName = deviceName(local);
  const remoteName = deviceName(peer);
  const localRegistration = registrationId(local);
  if (!(peer.publicKey instanceof api.PublicKey) || localName === remoteName || typeof continueExistingSession !== 'boolean') {
    throw new Error('Verified remote Signal identity is required');
  }
  if (isolatedTyping !== null && (typeof isolatedTyping !== 'object' || Array.isArray(isolatedTyping) ||
      Reflect.ownKeys(isolatedTyping).length !== 6 ||
      !['sessionId', 'conversationId', 'phase', 'relayId', 'generationId', 'qualificationDigest']
        .every(key => Object.hasOwn(isolatedTyping, key)) ||
      continueExistingSession)) {
    throw new Error('Invalid isolated typing session scope');
  }
  const typing = isolatedTyping === null ? null : Object.freeze({ sessionId: isolatedTyping.sessionId,
    conversationId: isolatedTyping.conversationId,
    phase: isolatedTyping.phase, relayId: isolatedTyping.relayId,
    generationId: isolatedTyping.generationId, qualificationDigest: isolatedTyping.qualificationDigest });
  if (typing && (!['sessionId', 'conversationId', 'relayId', 'generationId', 'qualificationDigest'].every(key =>
      typeof typing[key] === 'string' && hexId.test(typing[key])) || !['setup', 'live'].includes(typing.phase))) {
    throw new Error('Invalid isolated typing session scope');
  }
  const typingLive = typing?.phase === 'live';
  const remoteKey = peer.publicKey;
  const localAddress = api.ProtocolAddress.new(localName, nativeDevice);
  const remoteAddress = api.ProtocolAddress.new(remoteName, nativeDevice);
  const peerRecord = localName + ':' + remoteName;
  const sessionNamespace = typing === null ? 'session' : 'typing-session-v1';
  const sessionRecord = typing === null ? peerRecord : createHash('sha256')
    .update('pawtalk-typing-signal-session-v1\n')
    .update([peerRecord, typing.sessionId, typing.conversationId, typing.relayId, typing.generationId].join('.'))
    .digest('hex');
  const typingSessionIDKey = typing === null ? null : localName + ':' + typing.sessionId;

  function requireRemote(address) {
    if (address.name() !== remoteName || address.deviceId() !== nativeDevice) {
      throw new Error('Unexpected remote Signal address');
    }
  }

  function requireDirection(address, localSends) {
    const from = deviceName({ profileId: address.senderProfileId, deviceId: address.senderDeviceId });
    const to = deviceName({ profileId: address.recipientProfileId, deviceId: address.recipientDeviceId });
    if (from !== (localSends ? localName : remoteName) || to !== (localSends ? remoteName : localName)) {
      throw new Error('Unexpected Friends device pair');
    }
  }

  const typingScope = address => ({ sessionId: typing.sessionId, conversationId: typing.conversationId,
    senderProfileId: address.senderProfileId, senderDeviceId: address.senderDeviceId,
    recipientProfileId: address.recipientProfileId, recipientDeviceId: address.recipientDeviceId,
    relayId: typing.relayId, generationId: typing.generationId });

  return tx => {
    const keyFor = id => (typing === null ? '' : typing.sessionId + ':') + localName + ':' + preKeyId(id);
    const prekey = kind => typing === null ? 'prekey-' + kind : 'typing-prekey-' + kind + '-v1';

    async function consume(namespace, key) {
      await requireState(tx, namespace, key).then(bytes => bytes.fill(0));
      await requireMissing(tx, namespace + '-spent', key);
      await tx.insertState(namespace + '-spent', key, spentMarker);
      await tx.removeState(namespace, key);
    }

    class Sessions extends api.SessionStore {
      async saveSession(address, record) {
        requireRemote(address);
        await saveRecord(tx, sessionNamespace, sessionRecord, record);
      }
      async getSession(address) {
        requireRemote(address);
        const session = await readRecord(tx, sessionNamespace, sessionRecord, api.SessionRecord);
        if (session !== null) {
          const pinned = await readRecord(tx, 'identity-peer', peerRecord, api.PublicKey, true);
          if (!pinned.equals(remoteKey)) throw new Error('Signal identity changed');
        }
        return session;
      }
      async getExistingSessions(addresses) {
        const sessions = [];
        for (const address of addresses) {
          const session = await this.getSession(address);
          if (session === null) throw new Error('Existing Signal session is missing');
          sessions.push(session);
        }
        return sessions;
      }
    }
    class Identity extends api.IdentityKeyStore {
      async getIdentityKey() {
        return readRecord(tx, 'identity-local', localName, api.PrivateKey, true);
      }
      async getLocalRegistrationId() {
        if (await readStoredRegistration(tx, localName) !== localRegistration) throw new Error('Signal registration changed');
        return localRegistration;
      }
      async getIdentity(address) {
        requireRemote(address);
        return readRecord(tx, 'identity-peer', peerRecord, api.PublicKey);
      }
      async isTrustedIdentity(address, key) {
        const stored = await this.getIdentity(address);
        return key.equals(remoteKey) && (!stored || stored.equals(key));
      }
      async saveIdentity(address, key) {
        if (!await this.isTrustedIdentity(address, key)) throw new Error('Signal identity changed');
        if (!await this.getIdentity(address)) await saveRecord(tx, 'identity-peer', peerRecord, key);
        return api.IdentityChange.NewOrUnchanged;
      }
      async recordReceivedIdentity(address, key) {
        if (!await this.isTrustedIdentity(address, key)) throw new Error('Archived Signal identity changed');
        // libsignal calls this callback only while trying archived state.
        // A transient typing pulse may never resurrect an old ratchet.
        if (typingLive) throw new DMSignalPacketRejected('Archived typing session is unavailable');
      }
    }
    class PreKeys extends api.PreKeyStore {
      constructor(guard) { super(); this.guard = guard; }
      async savePreKey() { throw new Error('Signal prekey provisioning requires an explicit operation'); }
      async getPreKey(id) {
        this.guard?.();
        return readRecord(tx, prekey('ec'), keyFor(id), api.PreKeyRecord, true);
      }
      async removePreKey(id) {
        this.guard?.();
        await consume(prekey('ec'), keyFor(id));
      }
    }
    class Signed extends api.SignedPreKeyStore {
      constructor(guard) { super(); this.guard = guard; }
      async saveSignedPreKey() { throw new Error('Signal signed prekey provisioning requires an explicit operation'); }
      async getSignedPreKey(id) {
        this.guard?.();
        return readRecord(tx, prekey('signed'), keyFor(id), api.SignedPreKeyRecord, true);
      }
    }
    class Kyber extends api.KyberPreKeyStore {
      constructor(expectedEc, guard) {
        super();
        this.expectedEc = expectedEc;
        this.guard = guard;
      }
      async saveKyberPreKey() { throw new Error('Signal post-quantum prekey provisioning requires an explicit operation'); }
      async getKyberPreKey(id) {
        this.guard?.();
        return readRecord(tx, prekey('pq'), keyFor(id), api.KyberPreKeyRecord, true);
      }
      async markKyberPreKeyUsed(id, signedId) {
        this.guard?.();
        const key = keyFor(id);
        const pair = await requireState(tx, prekey('pq-pair'), key);
        if (!pair.equals(Buffer.concat([idBytes(this.expectedEc), idBytes(preKeyId(signedId))]))) {
          throw new Error('Signal post-quantum prekey binding changed');
        }
        await consume(prekey('pq'), key);
        await tx.removeState(prekey('pq-pair'), key);
      }
    }

    const sessions = new Sessions();
    const identity = new Identity();

    async function encrypt(address, plaintext, localSends) {
      requireDirection(address, localSends);
      const encrypted = await api.signalEncrypt(plaintext, remoteAddress, localAddress, sessions, identity);
      const type = encrypted.type();
      const wire = Buffer.concat([Buffer.from([type]), encrypted.serialize()]);
      if (wire.length > maxWireBytes ||
        (type !== api.CiphertextMessageType.PreKey && type !== api.CiphertextMessageType.Whisper)) {
        throw new Error('Invalid Signal ciphertext type or size');
      }
      return wire;
    }

    async function decrypt(address, wire, localSends, existingOnly = false) {
      requireDirection(address, localSends);
      if (!Buffer.isBuffer(wire) || wire.length < 2 || wire.length > maxWireBytes) {
        throw new DMSignalPacketRejected('Invalid Signal packet size');
      }
      const ciphertext = wire.subarray(1);
      if (wire[0] === api.CiphertextMessageType.Whisper) {
        const message = deserializeSignalPacket(api, api.SignalMessage, 'SignalMessage_Deserialize', ciphertext);
        return openSignalPacket(api, 'SessionCipher_DecryptSignalMessage', 'Whisper', () =>
          api.signalDecrypt(message, remoteAddress, localAddress, sessions, identity));
      }
      if (wire[0] !== api.CiphertextMessageType.PreKey) throw new DMSignalPacketRejected('Unknown Signal ciphertext type');
      if (existingOnly && (await sessions.getSession(remoteAddress))?.hasCurrentState() !== true) {
        throw new DMSignalPacketRejected('Signal continuation requires an existing session', true);
      }
      const message = deserializeSignalPacket(api, api.PreKeySignalMessage, 'PreKeySignalMessage_Deserialize', ciphertext);
      const ec = message.preKeyId();
      if (ec === null) throw new DMSignalPacketRejected('Signal one-time prekey is required');
      // libsignal can continue a known session in PreKey framing without
      // requesting any key. Normalize only this explicit callback rejection.
      const forbidden = new DMSignalPacketRejected('Signal continuation cannot provision or consume a prekey');
      let blocked = false;
      const guard = existingOnly ? () => { blocked = true; throw forbidden; } : undefined;
      try {
        const plaintext = await openSignalPacket(api, 'SessionCipher_DecryptPreKeySignalMessage', 'PreKey', () =>
          api.signalDecryptPreKey(message, remoteAddress, localAddress, sessions, identity,
            new PreKeys(guard), new Signed(guard), new Kyber(preKeyId(ec), guard)));
        try {
          if (blocked) throw forbidden;
          if (existingOnly && (await sessions.getSession(remoteAddress))?.hasCurrentState() !== true) {
            throw new DMSignalPacketRejected('Signal continuation cannot retire the current session');
          }
          return plaintext;
        } catch (error) {
          plaintext.fill(0);
          throw error;
        }
      } catch (error) {
        if (blocked) throw forbidden;
        throw error;
      }
    }

    return Object.freeze({
      async hasCurrentSession() {
        return (await sessions.getSession(remoteAddress))?.hasCurrentState() === true;
      },
      async prepareSession(bundle) {
        if (typingLive) throw new Error('Live typing cannot establish a Signal session');
        if (typing && await sessions.getSession(remoteAddress) !== null) {
          throw new Error('Isolated typing session ID cannot be reused');
        }
        if (continueExistingSession) throw new Error('Signal continuation cannot prepare a new session');
        if (!(bundle instanceof api.PreKeyBundle) || bundle.deviceId() !== nativeDevice || !bundle.identityKey().equals(remoteKey) ||
          bundle.preKeyId() === null || bundle.preKeyPublic() === null || !bundle.kyberPreKeyPublic()) {
          throw new Error('Verified Signal one-time prekey bundle is required');
        }
        if ((await sessions.getSession(remoteAddress))?.hasCurrentState()) throw new Error('Active Signal session already exists');
        if (typing) {
          await requireMissing(tx, 'typing-session-id-v1', typingSessionIDKey);
          await tx.insertState('typing-session-id-v1', typingSessionIDKey, Buffer.from(sessionRecord, 'hex'));
        }
        await api.processPreKeyBundle(bundle, remoteAddress, localAddress, sessions, identity);
      },
      async encryptMessage(address, plaintext, { requireWhisper = false } = {}) {
        if (typingLive) throw new Error('Live typing requires an authenticated loss-budget reservation');
        // This scope is issued only for a crossed pair on its active bilateral
        // route. signalEncrypt can continue its session but cannot prepare one.
        const wire = await encrypt(address, plaintext, true);
        if (requireWhisper && wire[0] !== api.CiphertextMessageType.Whisper && !continueExistingSession) {
          throw new Error('DM text requires an established Signal session');
        }
        return wire;
      },
      async decryptMessage(address, wire, { requireFreshSession = false, requireExistingSession = false } = {}) {
        if (typingLive) requireDirection(address, false);
        if (typing && wire?.[0] === api.CiphertextMessageType.PreKey &&
            await sessions.getSession(remoteAddress) !== null) {
          throw new DMSignalPacketRejected('Isolated typing session ID cannot be reused');
        }
        if (typing && wire?.[0] === api.CiphertextMessageType.PreKey) {
          await requireMissing(tx, 'typing-session-id-v1', typingSessionIDKey);
          await tx.insertState('typing-session-id-v1', typingSessionIDKey, Buffer.from(sessionRecord, 'hex'));
        }
        if (typingLive && (wire?.[0] !== api.CiphertextMessageType.Whisper ||
            (await sessions.getSession(remoteAddress))?.hasCurrentState() !== true)) {
          throw new DMSignalPacketRejected('Live typing requires an active Whisper session');
        }
        if (typingLive) await requireIsolatedTypingQualification(tx, typingScope(address), typing.qualificationDigest);
        if (requireFreshSession && (wire?.[0] !== api.CiphertextMessageType.PreKey ||
            (await sessions.getSession(remoteAddress))?.hasCurrentState())) {
          throw new DMSignalPacketRejected('Own-device bootstrap requires a fresh Signal session');
        }
        if (requireExistingSession && wire?.[0] !== api.CiphertextMessageType.PreKey &&
            (await sessions.getSession(remoteAddress))?.hasCurrentState() !== true) {
          throw new DMSignalPacketRejected('Signal continuation requires an existing session', true);
        }
        return decrypt(address, wire, false, typingLive || requireExistingSession || continueExistingSession);
      },
      ...(typingLive && { encryptTypingPulse: async (address, plaintext) => {
        requireDirection(address, true);
        if ((await sessions.getSession(remoteAddress))?.hasCurrentState() !== true) {
          throw new Error('Live typing requires an active Signal session');
        }
        return reserveIsolatedTypingPulse(tx, typingScope(address), typing.qualificationDigest, async () => {
          const wire = await encrypt(address, plaintext, true);
          if (wire[0] !== api.CiphertextMessageType.Whisper) {
            throw new Error('Live typing cannot send a PreKey packet');
          }
          return wire;
        });
      } }),
      ...(!typing && {
        encryptReceipt: (address, plaintext) => encrypt(address, plaintext, false),
        decryptReceipt: (address, wire) => decrypt(address, wire, true, continueExistingSession),
      }),
    });
  };
}

// Only an authenticated application proof for this roster snapshot can
// supply the peer key. Reject a conflicting stored pin before any fetch.
async function createVerifiedFriendsSignalDelivery({ api, local, storage, device, proof, nowMs, signal }) {
  signal?.throwIfAborted();
  const peerProfileId = device?.peerProfileId;
  if (peerProfileId === local?.profileId) return null;
  const peer = verifyFriendsSignalIdentityProof({ api, proof, device, peerProfileId, nowMs });
  if (!peer) return null;
  const bind = createDMSignalBinding({ api, local, peer });
  const peerRecord = deviceName(local) + ':' + deviceName(peer);
  const accepted = await storage.transaction(async tx => {
    signal?.throwIfAborted();
    const pinned = await readRecord(tx, 'identity-peer', peerRecord, api.PublicKey);
    return pinned === null || pinned.equals(peer.publicKey);
  });
  signal?.throwIfAborted();
  return accepted ? storage.delivery(bind) : null;
}

module.exports = { DMSignalPacketRejected, createDMSignalBinding, createVerifiedFriendsSignalDelivery,
  provisionDMSignalIdentity, provisionDMSignalPreKeys, provisionDMSignalTypingPreKeys,
  readDMLocalSignalPublicKey, readDMLocalSignalRegistration,
  readDMLocalSignalIdentity };
