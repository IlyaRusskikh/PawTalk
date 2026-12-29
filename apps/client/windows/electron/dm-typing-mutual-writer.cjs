'use strict';

const { createHash, randomBytes } = require('node:crypto');
const control = require('./dm-typing-mutual-control.cjs');
const { scopeKey } = require('./dm-typing-isolated-budget.cjs');
const { provisionDMSignalTypingPreKeys, readDMLocalSignalIdentity } = require('./dm-signal-binding.cjs');

// Protected control state, not a live typing transport. The caller provides
// currently verified ordinary and isolated Signal bindings for the exact pair.
// A retry reads committed ciphertext; it never re-encrypts a control packet.
const stateSpace = 'typing-control-state-v1';
const mutualSpace = 'typing-mutual-v1';
const offerSpace = 'typing-control-offer-v1';
const hex = /^[a-f0-9]{64}$/;
const maxRecordBytes = 24 * 1024;

function stateKey(scope, phase) {
  return createHash('sha256').update('pawtalk-typing-control-state-v1\n')
    .update(JSON.stringify(control.exactScope(scope))).update('\n').update(phase).digest('hex');
}

function current(requireCurrent) {
  if (typeof requireCurrent !== 'function' || requireCurrent() !== true) {
    throw new Error('Typing control authority unavailable');
  }
}

function address(scope, outgoing) {
  return {
    envelopeId: randomBytes(32).toString('hex'),
    senderProfileId: outgoing ? scope.senderProfileId : scope.recipientProfileId,
    senderDeviceId: outgoing ? scope.senderDeviceId : scope.recipientDeviceId,
    recipientProfileId: outgoing ? scope.recipientProfileId : scope.senderProfileId,
    recipientDeviceId: outgoing ? scope.recipientDeviceId : scope.senderDeviceId,
  };
}

function checkAddress(scope, value, outgoing) {
  const expected = addressShape(scope, outgoing);
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).length !== 5 || typeof value.envelopeId !== 'string' ||
      !hex.test(value.envelopeId) || !Object.keys(expected).every(key => value[key] === expected[key])) {
    throw new Error('Typing control address changed');
  }
}

function addressShape(scope, outgoing) {
  return {
    senderProfileId: outgoing ? scope.senderProfileId : scope.recipientProfileId,
    senderDeviceId: outgoing ? scope.senderDeviceId : scope.recipientDeviceId,
    recipientProfileId: outgoing ? scope.recipientProfileId : scope.senderProfileId,
    recipientDeviceId: outgoing ? scope.recipientDeviceId : scope.senderDeviceId,
  };
}

function sameAddress(left, right) {
  return left.envelopeId === right.envelopeId &&
    ['senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId']
      .every(key => left[key] === right[key]);
}

function packet(value) {
  if (!Buffer.isBuffer(value) || value.length < 2 || value.length > 12 * 1024) {
    throw new Error('Invalid protected typing control packet');
  }
  return value;
}

function packetDigest(value) {
  return createHash('sha256').update(packet(value)).digest('hex');
}

function encoded(value) { return packet(value).toString('base64url'); }

function decoded(value) {
  if (typeof value !== 'string' || value.length > Math.ceil(12 * 1024 * 4 / 3) + 1) {
    throw new Error('Invalid protected typing control packet');
  }
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) throw new Error('Invalid protected typing control packet');
  return Buffer.from(packet(bytes));
}

async function read(tx, scope, phase) {
  const raw = await tx.getState(stateSpace, stateKey(scope, phase));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > maxRecordBytes) {
      throw new Error('Invalid protected typing control state');
    }
    const value = JSON.parse(raw.toString('utf8'));
    const expected = control.exactScope(scope);
    if (!value || typeof value !== 'object' || Array.isArray(value) ||
        value.version !== 1 || value.phase !== phase ||
        JSON.stringify(value.scope) !== JSON.stringify(expected) ||
        !raw.equals(Buffer.from(JSON.stringify(value))) ||
        !hex.test(value.incomingDigest ?? '') ||
        !hex.test(value.setupDigest ?? '') ||
        !hex.test(value.responseDigest ?? '') ||
        (phase === 'confirmed' ? Object.keys(value).length !== 7 : Object.keys(value).length !== 11)) {
      throw new Error('Invalid protected typing control state');
    }
    if (phase === 'confirmed') {
      checkAddress(expected, value.incomingAddress, true);
      return value;
    }
    if (phase === 'setup') {
      if (value.incomingAddress !== null) throw new Error('Protected typing input address changed');
    } else checkAddress(expected, value.incomingAddress, phase === 'response');
    checkAddress(expected, value.outgoingAddress, phase !== 'response');
    const ciphertext = decoded(value.ciphertext);
    const setup = decoded(value.setup);
    const response = phase === 'setup' ? null : decoded(value.response);
    if (packetDigest(setup) !== value.setupDigest ||
        (response && packetDigest(response) !== value.responseDigest) ||
        (phase === 'setup' && (value.response !== null || value.responseDigest !== '0'.repeat(64)))) {
      throw new Error('Protected typing transcript changed');
    }
    return { ...value, ciphertext, setup, response };
  } finally { raw.fill(0); }
}

async function readMutual(tx, scope) {
  const raw = await tx.getState(mutualSpace, scopeKey(scope));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length !== 32) throw new Error('Invalid protected typing qualification');
    return raw.toString('hex');
  } finally { raw.fill(0); }
}

async function readTypingControlProgressFromTransaction(tx, scopeInput, nowMs) {
  const scope = control.exactScope(scopeInput);
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0) throw new Error('Invalid typing control progress clock');
  let offerIn, offerOut, setup, response, confirm, confirmed;
  try {
    offerIn = await readOffer(tx, scope, 'offer-inbox');
    offerOut = await readOffer(tx, scope, 'offer-outbox');
    setup = await read(tx, scope, 'setup');
    response = await read(tx, scope, 'response');
    confirm = await read(tx, scope, 'confirm');
    confirmed = await read(tx, scope, 'confirmed');
    const mutualDigest = await readMutual(tx, scope);
    if ((offerIn && offerOut) || (setup && response) || (confirm && confirmed) ||
        (setup && !offerIn) || (response && !offerOut) ||
        (confirm && !setup) || (confirmed && !response) ||
        Boolean(mutualDigest) !== Boolean(confirm || confirmed) ||
        (confirm && confirm.setupDigest !== setup.setupDigest) ||
        (confirm && control.qualificationDigest(scope, confirm.setup, confirm.response) !== mutualDigest) ||
        (confirmed && (confirmed.setupDigest !== response.setupDigest ||
          confirmed.responseDigest !== mutualDigest ||
          control.qualificationDigest(scope, response.setup, response.response) !== mutualDigest))) {
      throw new Error('Changed typing control progress');
    }
    const offer = offerIn ?? offerOut;
    return Object.freeze({ offerIn: Boolean(offerIn), offerOut: Boolean(offerOut),
      setup: Boolean(setup), response: Boolean(response), confirm: Boolean(confirm),
      confirmed: Boolean(confirmed),
      mutualDigest: offer?.offer.expiresAtMs > nowMs ? mutualDigest : null,
      expiresAtMs: offer?.offer.expiresAtMs ?? null });
  } finally {
    for (const record of [offerIn, offerOut, setup, response, confirm]) {
      for (const bytes of [record?.ciphertext, record?.setup, record?.response]) {
        if (Buffer.isBuffer(bytes)) bytes.fill(0);
      }
    }
  }
}

async function write(tx, scope, phase, incoming, incomingAddress, outgoingAddress, ciphertext, setup, response) {
  const value = { version: 1, phase, scope: control.exactScope(scope), incomingDigest: incoming,
    setupDigest: packetDigest(setup), responseDigest: response ? packetDigest(response) : '0'.repeat(64),
    incomingAddress, outgoingAddress, ciphertext: encoded(ciphertext), setup: encoded(setup),
    response: response ? encoded(response) : null };
  const raw = Buffer.from(JSON.stringify(value));
  try {
    if (raw.length > maxRecordBytes) throw new Error('Oversized protected typing control state');
    await tx.insertState(stateSpace, stateKey(scope, phase), raw);
  } finally { raw.fill(0); }
  return { ...value, ciphertext: Buffer.from(ciphertext), setup: Buffer.from(setup),
    response: response ? Buffer.from(response) : null };
}

function ensure(input, phase) {
  const { storage, scope, bindOrdinary, bindTyping, requireCurrent, api } = input ?? {};
  if (!storage || typeof storage.transaction !== 'function' || typeof bindOrdinary !== 'function' ||
      typeof bindTyping !== 'function' || !api?.CiphertextMessageType || typeof requireCurrent !== 'function') {
    throw new Error('Invalid protected typing control writer');
  }
  return { storage, scope: control.exactScope(scope), bindOrdinary, bindTyping, requireCurrent,
    types: api.CiphertextMessageType, phase };
}

function setupPlaintext(scope) {
  return Buffer.from('pawtalk-typing-setup-v1\n' + JSON.stringify(control.exactScope(scope)));
}

function responsePlaintext(scope, setup) {
  return Buffer.from('pawtalk-typing-response-v1\n' + JSON.stringify(control.exactScope(scope)) + '\n' + packetDigest(setup));
}

async function readOffer(tx, scope, role) {
  const raw = await tx.getState(offerSpace, stateKey(scope, role));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > maxRecordBytes) {
      throw new Error('Invalid protected typing offer');
    }
    const value = JSON.parse(raw.toString('utf8'));
    const exact = control.exactScope(scope);
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 7 ||
        value.version !== 1 || value.role !== role || JSON.stringify(value.scope) !== JSON.stringify(exact) ||
        !raw.equals(Buffer.from(JSON.stringify(value))) || !hex.test(value.packetDigest ?? '')) {
      throw new Error('Invalid protected typing offer');
    }
    checkAddress(exact, value.address, false);
    const ciphertext = decoded(value.ciphertext);
    const canonicalOffer = control.decodeOffer(exact, control.encodeOffer(exact, value.offer));
    if (packetDigest(ciphertext) !== value.packetDigest ||
        JSON.stringify(canonicalOffer) !== JSON.stringify(value.offer)) {
      throw new Error('Changed protected typing offer');
    }
    return { ...value, ciphertext };
  } finally { raw.fill(0); }
}

async function requireLiveOffer(tx, scope, role, nowMs, boundExpiresAtMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0 || !Number.isSafeInteger(boundExpiresAtMs) ||
      boundExpiresAtMs <= nowMs) throw new Error('Invalid typing offer clock or route');
  const offer = await readOffer(tx, scope, role);
  if (!offer || offer.offer.expiresAtMs <= nowMs || offer.offer.expiresAtMs > boundExpiresAtMs) {
    throw new Error('Typing control offer unavailable');
  }
  return offer;
}

async function writeOffer(tx, scope, role, incomingAddress, ciphertext, offer) {
  const value = { version: 1, role, scope: control.exactScope(scope), address: incomingAddress,
    packetDigest: packetDigest(ciphertext), ciphertext: encoded(ciphertext), offer };
  const raw = Buffer.from(JSON.stringify(value));
  try {
    if (raw.length > maxRecordBytes) throw new Error('Oversized protected typing offer');
    await tx.insertState(offerSpace, stateKey(scope, role), raw);
  } finally { raw.fill(0); }
  return { ...value, ciphertext: Buffer.from(ciphertext) };
}

async function createLocalTypingOffer(api, tx, local, nowMs, controlExpiresAtMs) {
  const identity = await readDMLocalSignalIdentity(api, tx, local);
  if (!identity || identity.registrationId !== local.registrationId ||
      !Number.isSafeInteger(nowMs + 60_000) || !Number.isSafeInteger(controlExpiresAtMs) ||
      controlExpiresAtMs <= nowMs) throw new Error('Local typing identity or route unavailable');
  const ids = new Set();
  while (ids.size < 3) ids.add(randomBytes(4).readUInt32BE());
  const [ecId, signedId, pqId] = ids;
  const ec = api.PrivateKey.generate();
  const signed = api.PrivateKey.generate();
  const pq = api.KEMKeyPair.generate();
  const ecPublic = ec.getPublicKey();
  const signedPublic = signed.getPublicKey();
  const pqPublic = pq.getPublicKey();
  const signedSignature = identity.privateKey.sign(signedPublic.serialize());
  const pqSignature = identity.privateKey.sign(pqPublic.serialize());
  const records = {
    ec: api.PreKeyRecord.new(ecId, ecPublic, ec),
    signed: api.SignedPreKeyRecord.new(signedId, nowMs, signedPublic, signed, signedSignature),
    kyber: api.KyberPreKeyRecord.new(pqId, nowMs, pq, pqSignature),
  };
  const encoded = value => Buffer.from(value.serialize()).toString('base64url');
  const offer = { registrationId: identity.registrationId, signalPublicKey: identity.signalPublicKey,
    signedPreKeyId: signedId, signedPreKeyPublic: encoded(signedPublic),
    signedPreKeySignature: Buffer.from(signedSignature).toString('base64url'),
    ecPreKeyId: ecId, ecPreKeyPublic: encoded(ecPublic), pqPreKeyId: pqId,
    pqPreKeyPublic: encoded(pqPublic), pqPreKeySignature: Buffer.from(pqSignature).toString('base64url'),
    expiresAtMs: Math.min(nowMs + 60_000, controlExpiresAtMs) };
  return { records, offer };
}

async function prepareOffer(input, local, nowMs) {
  const { storage, scope, bindOrdinary, requireCurrent, types } = ensure(input, 'offer-outbox');
  if (local?.profileId !== scope.recipientProfileId || local?.deviceId !== scope.recipientDeviceId ||
      !Number.isSafeInteger(nowMs) || nowMs <= 0) throw new Error('Invalid typing offer authority');
  current(requireCurrent);
  return storage.transaction(async tx => {
    current(requireCurrent);
    const prior = await readOffer(tx, scope, 'offer-outbox');
    if (prior) {
      if (prior.offer.expiresAtMs <= nowMs || prior.offer.expiresAtMs > input.controlExpiresAtMs) {
        throw new Error('Expired isolated typing prekey offer');
      }
      if (!await bindOrdinary(tx).hasCurrentSession()) throw new Error('Typing control session retired');
      return prior;
    }
    const generated = await createLocalTypingOffer(input.api, tx, local, nowMs, input.controlExpiresAtMs);
    const canonicalOffer = control.decodeOffer(scope, control.encodeOffer(scope, generated.offer));
    const records = generated.records;
    await provisionDMSignalTypingPreKeys(tx, local, scope.sessionId, records);
    const outgoing = address(scope, false);
    const plaintext = control.encodeOffer(scope, canonicalOffer);
    let ciphertext;
    try { ciphertext = await bindOrdinary(tx).encryptMessage(outgoing, plaintext, { requireWhisper: true }); }
    finally { plaintext.fill(0); }
    if (ciphertext[0] !== types.Whisper) throw new Error('Typing offer requires ordinary Whisper');
    current(requireCurrent);
    return writeOffer(tx, scope, 'offer-outbox', outgoing, ciphertext, canonicalOffer);
  }, () => current(requireCurrent));
}

async function readOfferEnvelopeFromTransaction(tx, scopeInput, incomingAddress) {
  const scope = control.exactScope(scopeInput);
  checkAddress(scope, incomingAddress, false);
  const saved = await readOffer(tx, scope, 'offer-inbox');
  if (!saved) return null;
  try {
    if (!sameAddress(saved.address, incomingAddress)) return null;
    return { scope, offer: saved.offer, packetDigest: saved.packetDigest };
  } finally { saved.ciphertext.fill(0); }
}

async function readOfferExpiryFromTransaction(tx, scopeInput, role) {
  if (!['offer-inbox', 'offer-outbox'].includes(role)) throw new Error('Invalid typing offer role');
  const saved = await readOffer(tx, control.exactScope(scopeInput), role);
  if (!saved) return null;
  try { return saved.offer.expiresAtMs; }
  finally { saved.ciphertext.fill(0); }
}

async function readReceivedControlEnvelopeFromTransaction(tx, scopeInput, incomingAddress,
  incomingCiphertext) {
  const scope = control.exactScope(scopeInput);
  const incoming = packetDigest(incomingCiphertext);
  let matched = null;
  for (const [phase, outgoing] of [['response', true], ['confirm', false], ['confirmed', true]]) {
    const expected = addressShape(scope, outgoing);
    if (!Object.keys(expected).every(key => incomingAddress?.[key] === expected[key])) continue;
    checkAddress(scope, incomingAddress, outgoing);
    const saved = await read(tx, scope, phase);
    if (!saved) continue;
    try {
      if (!sameAddress(saved.incomingAddress, incomingAddress)) continue;
      if (saved.incomingDigest !== incoming || matched) {
        throw new Error('Conflicting typing control retry');
      }
      matched = { phase, scope, incomingDigest: incoming };
    } finally {
      if (Buffer.isBuffer(saved.ciphertext)) saved.ciphertext.fill(0);
      if (Buffer.isBuffer(saved.setup)) saved.setup.fill(0);
      if (Buffer.isBuffer(saved.response)) saved.response.fill(0);
    }
  }
  return matched;
}

async function stageDecryptedOfferFromTransaction(tx, input, incomingAddress, incomingCiphertext,
  plaintext, pinnedIdentity, nowMs, envelopeExpiresAtMs) {
  const { scope, requireCurrent, types } = ensure(input, 'offer-inbox');
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0 ||
      !Number.isSafeInteger(input.controlExpiresAtMs) || input.controlExpiresAtMs <= nowMs ||
      !Buffer.isBuffer(plaintext)) throw new Error('Invalid typing offer clock or route');
  checkAddress(scope, incomingAddress, false);
  if (incomingCiphertext?.[0] !== types.Whisper) throw new Error('Typing offer requires ordinary Whisper');
  current(requireCurrent);
  if (!await input.bindOrdinary(tx).hasCurrentSession()) throw new Error('Typing control session retired');
  const prior = await readOffer(tx, scope, 'offer-inbox');
  if (prior) {
    prior.ciphertext.fill(0);
    throw new Error('Typing offer was already staged');
  }
  const offer = control.decodeOffer(scope, plaintext);
  if (envelopeExpiresAtMs !== undefined && offer.expiresAtMs !== envelopeExpiresAtMs) {
    throw new Error('Typing offer envelope expiry changed');
  }
  if (offer.expiresAtMs > input.controlExpiresAtMs) throw new Error('Typing offer exceeds route');
  control.buildVerifiedTypingBundle(input.api, offer, pinnedIdentity, nowMs);
  current(requireCurrent);
  const record = await writeOffer(tx, scope, 'offer-inbox', incomingAddress, incomingCiphertext, offer);
  try { return { scope, offer, packetDigest: record.packetDigest }; }
  finally { record.ciphertext.fill(0); }
}

async function acceptOffer(input, incomingAddress, incomingCiphertext, pinnedIdentity, nowMs, envelopeExpiresAtMs) {
  const { storage, scope, bindOrdinary, requireCurrent, types } = ensure(input, 'offer-inbox');
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0 ||
      !Number.isSafeInteger(input.controlExpiresAtMs) || input.controlExpiresAtMs <= nowMs) {
    throw new Error('Invalid typing offer clock or route');
  }
  checkAddress(scope, incomingAddress, false);
  const incoming = packetDigest(incomingCiphertext);
  current(requireCurrent);
  return storage.transaction(async tx => {
    current(requireCurrent);
    const prior = await readOffer(tx, scope, 'offer-inbox');
    if (prior) {
      if (envelopeExpiresAtMs !== undefined && prior.offer.expiresAtMs !== envelopeExpiresAtMs) {
        throw new Error('Typing offer envelope expiry changed');
      }
      if (prior.packetDigest !== incoming || !sameAddress(prior.address, incomingAddress)) {
        throw new Error('Conflicting typing offer retry');
      }
      if (!await bindOrdinary(tx).hasCurrentSession()) throw new Error('Typing control session retired');
      if (prior.offer.expiresAtMs > input.controlExpiresAtMs) throw new Error('Typing offer exceeds route');
      return { ...prior, bundle: control.buildVerifiedTypingBundle(input.api, prior.offer, pinnedIdentity, nowMs) };
    }
    if (incomingCiphertext[0] !== types.Whisper) throw new Error('Typing offer requires ordinary Whisper');
    const plaintext = await bindOrdinary(tx).decryptMessage(incomingAddress, incomingCiphertext,
      { requireExistingSession: true });
    try { await stageDecryptedOfferFromTransaction(tx, input, incomingAddress, incomingCiphertext,
      plaintext, pinnedIdentity, nowMs, envelopeExpiresAtMs); }
    finally { plaintext.fill(0); }
    const saved = await readOffer(tx, scope, 'offer-inbox');
    return { ...saved, bundle: control.buildVerifiedTypingBundle(input.api, saved.offer, pinnedIdentity, nowMs) };
  }, () => current(requireCurrent));
}

async function preparedOffer(input, role) {
  if (!['offer-outbox', 'offer-inbox'].includes(role)) throw new Error('Invalid typing offer role');
  const { storage, scope, bindOrdinary, requireCurrent } = ensure(input, role);
  current(requireCurrent);
  return storage.transaction(async tx => {
    const saved = await requireLiveOffer(tx, scope, role, input.nowMs, input.controlExpiresAtMs);
    if (!await bindOrdinary(tx).hasCurrentSession()) throw new Error('Typing control session retired');
    return saved;
  }, () => current(requireCurrent));
}

async function prepared(input, phase) {
  const { storage, scope, bindOrdinary, bindTyping, requireCurrent } = ensure(input, phase);
  if (!['setup', 'response', 'confirm'].includes(phase)) throw new Error('Invalid typing control phase');
  current(requireCurrent);
  return storage.transaction(async tx => {
    const record = await read(tx, scope, phase);
    if (record) await requireLiveOffer(tx, scope,
      phase === 'response' ? 'offer-outbox' : 'offer-inbox', input.nowMs, input.controlExpiresAtMs);
    if (record && (!await bindOrdinary(tx).hasCurrentSession() ||
        !await bindTyping(tx).hasCurrentSession())) throw new Error('Typing control session retired');
    return record;
  }, () => current(requireCurrent));
}

async function prepareSetup(input) {
  const { storage, scope, bindOrdinary, bindTyping, requireCurrent, types } = ensure(input, 'setup');
  current(requireCurrent);
  return storage.transaction(async tx => {
    current(requireCurrent);
    const accepted = await requireLiveOffer(tx, scope, 'offer-inbox', input.nowMs, input.controlExpiresAtMs);
    const prior = await read(tx, scope, 'setup');
    if (prior) {
      if (!await bindOrdinary(tx).hasCurrentSession() || !await bindTyping(tx).hasCurrentSession()) {
        throw new Error('Typing control session retired');
      }
      return prior;
    }
    const bundle = control.buildVerifiedTypingBundle(input.api, accepted.offer, input.pinnedIdentity, input.nowMs);
    const outgoing = address(scope, true);
    const typing = bindTyping(tx);
    await typing.prepareSession(bundle);
    const plain = setupPlaintext(scope);
    let setup;
    try { setup = await typing.encryptMessage(outgoing, plain); }
    finally { plain.fill(0); }
    if (setup[0] !== types.PreKey) throw new Error('Typing setup requires a fresh PreKey session');
    const controlPlain = control.encodeSetup(scope, setup);
    let ciphertext;
    try { ciphertext = await bindOrdinary(tx).encryptMessage(outgoing, controlPlain, { requireWhisper: true }); }
    finally { controlPlain.fill(0); }
    if (ciphertext[0] !== types.Whisper) throw new Error('Typing control requires ordinary Whisper');
    current(requireCurrent);
    return write(tx, scope, 'setup', '0'.repeat(64), null, outgoing, ciphertext, setup, null);
  }, () => current(requireCurrent));
}

async function stageDecryptedSetupFromTransaction(tx, input, incomingAddress, incomingCiphertext, plain) {
  const { scope, bindTyping, requireCurrent, types } = ensure(input, 'response');
  checkAddress(scope, incomingAddress, true);
  if (!Buffer.isBuffer(plain) || incomingCiphertext?.[0] !== types.Whisper) {
    throw new Error('Typing control requires ordinary Whisper');
  }
  current(requireCurrent);
  if (!await input.bindOrdinary(tx).hasCurrentSession()) throw new Error('Typing control session retired');
  const offered = await requireLiveOffer(tx, scope, 'offer-outbox', input.nowMs, input.controlExpiresAtMs);
  offered.ciphertext.fill(0);
  const prior = await read(tx, scope, 'response');
  if (prior) {
    prior.ciphertext.fill(0);
    prior.setup.fill(0);
    prior.response.fill(0);
    throw new Error('Typing setup was already staged');
  }
  const setup = control.decodeSetup(scope, plain);
  let response;
  let ciphertext;
  try {
    if (setup[0] !== types.PreKey) throw new Error('Typing setup requires PreKey');
    const typing = bindTyping(tx);
    const setupPlain = await typing.decryptMessage(incomingAddress, setup, { requireFreshSession: true });
    try { if (!setupPlain.equals(setupPlaintext(scope))) throw new Error('Typing setup content changed'); }
    finally { setupPlain.fill(0); }
    const outgoing = address(scope, false);
    const responsePlain = responsePlaintext(scope, setup);
    try { response = await typing.encryptMessage(outgoing, responsePlain, { requireWhisper: true }); }
    finally { responsePlain.fill(0); }
    if (response[0] !== types.Whisper) throw new Error('Typing response requires Whisper');
    const controlPlain = control.encodeResponse(scope, setup, response);
    try { ciphertext = await input.bindOrdinary(tx).encryptMessage(outgoing, controlPlain, { requireWhisper: true }); }
    finally { controlPlain.fill(0); }
    if (ciphertext[0] !== types.Whisper) throw new Error('Typing control requires ordinary Whisper');
    current(requireCurrent);
    const record = await write(tx, scope, 'response', packetDigest(incomingCiphertext), incomingAddress,
      outgoing, ciphertext, setup, response);
    try { return { scope, incomingDigest: record.incomingDigest,
      setupDigest: record.setupDigest, responseDigest: record.responseDigest }; }
    finally { record.ciphertext.fill(0); record.setup.fill(0); record.response.fill(0); }
  } finally {
    setup.fill(0);
    if (Buffer.isBuffer(response)) response.fill(0);
    if (Buffer.isBuffer(ciphertext)) ciphertext.fill(0);
  }
}

async function acceptSetup(input, incomingAddress, incomingCiphertext) {
  const { storage, scope, bindOrdinary, bindTyping, requireCurrent, types } = ensure(input, 'response');
  checkAddress(scope, incomingAddress, true);
  const incoming = packetDigest(incomingCiphertext);
  current(requireCurrent);
  return storage.transaction(async tx => {
    current(requireCurrent);
    await requireLiveOffer(tx, scope, 'offer-outbox', input.nowMs, input.controlExpiresAtMs);
    const prior = await read(tx, scope, 'response');
    if (prior) {
      if (prior.incomingDigest !== incoming || !sameAddress(prior.incomingAddress, incomingAddress)) {
        throw new Error('Conflicting typing setup retry');
      }
      if (!await bindOrdinary(tx).hasCurrentSession() || !await bindTyping(tx).hasCurrentSession()) {
        throw new Error('Typing control session retired');
      }
      return prior;
    }
    if (incomingCiphertext[0] !== types.Whisper) throw new Error('Typing control requires ordinary Whisper');
    const plain = await bindOrdinary(tx).decryptMessage(incomingAddress, incomingCiphertext,
      { requireExistingSession: true });
    try { await stageDecryptedSetupFromTransaction(tx, input, incomingAddress, incomingCiphertext, plain); }
    finally { plain.fill(0); }
    return read(tx, scope, 'response');
  }, () => current(requireCurrent));
}

async function stageDecryptedResponseFromTransaction(tx, input, incomingAddress, incomingCiphertext, plain) {
  const { scope, bindTyping, requireCurrent, types } = ensure(input, 'confirm');
  checkAddress(scope, incomingAddress, false);
  if (!Buffer.isBuffer(plain) || incomingCiphertext?.[0] !== types.Whisper) {
    throw new Error('Typing control requires ordinary Whisper');
  }
  current(requireCurrent);
  if (!await input.bindOrdinary(tx).hasCurrentSession()) throw new Error('Typing control session retired');
  const offered = await requireLiveOffer(tx, scope, 'offer-inbox', input.nowMs, input.controlExpiresAtMs);
  offered.ciphertext.fill(0);
  const prior = await read(tx, scope, 'confirm');
  if (prior) {
    prior.ciphertext.fill(0);
    prior.setup.fill(0);
    prior.response.fill(0);
    throw new Error('Typing response was already staged');
  }
  const setupRecord = await read(tx, scope, 'setup');
  if (!setupRecord) throw new Error('Typing response has no exact setup');
  let response;
  let ciphertext;
  try {
    response = control.decodeResponse(scope, setupRecord.setup, plain);
    if (response[0] !== types.Whisper) throw new Error('Typing response requires Whisper');
    const typingPlain = await bindTyping(tx).decryptMessage(incomingAddress, response,
      { requireExistingSession: true });
    try {
      if (!typingPlain.equals(responsePlaintext(scope, setupRecord.setup))) {
        throw new Error('Typing response content changed');
      }
    } finally { typingPlain.fill(0); }
    const outgoing = address(scope, true);
    const confirmation = control.encodeConfirmation(scope, setupRecord.setup, response);
    try { ciphertext = await input.bindOrdinary(tx).encryptMessage(outgoing, confirmation, { requireWhisper: true }); }
    finally { confirmation.fill(0); }
    if (ciphertext[0] !== types.Whisper) throw new Error('Typing control requires ordinary Whisper');
    const digest = control.qualificationDigest(scope, setupRecord.setup, response);
    await tx.insertState(mutualSpace, scopeKey(scope), Buffer.from(digest, 'hex'));
    current(requireCurrent);
    const record = await write(tx, scope, 'confirm', packetDigest(incomingCiphertext), incomingAddress,
      outgoing, ciphertext, setupRecord.setup, response);
    try { return { scope, incomingDigest: record.incomingDigest,
      setupDigest: record.setupDigest, responseDigest: record.responseDigest }; }
    finally { record.ciphertext.fill(0); record.setup.fill(0); record.response.fill(0); }
  } finally {
    setupRecord.ciphertext.fill(0);
    setupRecord.setup.fill(0);
    if (Buffer.isBuffer(response)) response.fill(0);
    if (Buffer.isBuffer(ciphertext)) ciphertext.fill(0);
  }
}

async function acceptResponse(input, incomingAddress, incomingCiphertext) {
  const { storage, scope, bindOrdinary, bindTyping, requireCurrent, types } = ensure(input, 'confirm');
  checkAddress(scope, incomingAddress, false);
  const incoming = packetDigest(incomingCiphertext);
  current(requireCurrent);
  return storage.transaction(async tx => {
    current(requireCurrent);
    await requireLiveOffer(tx, scope, 'offer-inbox', input.nowMs, input.controlExpiresAtMs);
    const prior = await read(tx, scope, 'confirm');
    if (prior) {
      if (prior.incomingDigest !== incoming || !sameAddress(prior.incomingAddress, incomingAddress) ||
          await readMutual(tx, scope) !== control.qualificationDigest(scope, prior.setup, prior.response)) {
        throw new Error('Conflicting typing response retry');
      }
      if (!await bindOrdinary(tx).hasCurrentSession() || !await bindTyping(tx).hasCurrentSession()) {
        throw new Error('Typing control session retired');
      }
      return prior;
    }
    if (incomingCiphertext[0] !== types.Whisper) throw new Error('Typing response requires ordinary Whisper');
    const plain = await bindOrdinary(tx).decryptMessage(incomingAddress, incomingCiphertext,
      { requireExistingSession: true });
    try { await stageDecryptedResponseFromTransaction(tx, input, incomingAddress, incomingCiphertext, plain); }
    finally { plain.fill(0); }
    return read(tx, scope, 'confirm');
  }, () => current(requireCurrent));
}

async function stageDecryptedConfirmationFromTransaction(tx, input, incomingAddress, incomingCiphertext, plain) {
  const { scope, bindTyping, requireCurrent, types } = ensure(input, 'confirmed');
  checkAddress(scope, incomingAddress, true);
  if (!Buffer.isBuffer(plain) || incomingCiphertext?.[0] !== types.Whisper) {
    throw new Error('Typing control requires ordinary Whisper');
  }
  current(requireCurrent);
  if (!await input.bindOrdinary(tx).hasCurrentSession()) throw new Error('Typing control session retired');
  const offered = await requireLiveOffer(tx, scope, 'offer-outbox', input.nowMs, input.controlExpiresAtMs);
  offered.ciphertext.fill(0);
  if (await read(tx, scope, 'confirmed')) throw new Error('Typing confirmation was already staged');
  const responseRecord = await read(tx, scope, 'response');
  if (!responseRecord) throw new Error('Typing confirmation has no exact response');
  try {
    if (!await bindTyping(tx).hasCurrentSession()) throw new Error('Typing control session retired');
    const digest = control.decodeConfirmation(scope, responseRecord.setup, responseRecord.response, plain);
    const value = { version: 1, phase: 'confirmed', scope, incomingDigest: packetDigest(incomingCiphertext),
      incomingAddress, setupDigest: responseRecord.setupDigest, responseDigest: digest };
    await tx.insertState(stateSpace, stateKey(scope, 'confirmed'), Buffer.from(JSON.stringify(value)));
    await tx.insertState(mutualSpace, scopeKey(scope), Buffer.from(digest, 'hex'));
    current(requireCurrent);
    return { digest, duplicate: false };
  } finally {
    responseRecord.ciphertext.fill(0);
    responseRecord.setup.fill(0);
    responseRecord.response.fill(0);
  }
}

async function acceptConfirmation(input, incomingAddress, incomingCiphertext) {
  const { storage, scope, bindOrdinary, bindTyping, requireCurrent, types } = ensure(input, 'confirmed');
  checkAddress(scope, incomingAddress, true);
  const incoming = packetDigest(incomingCiphertext);
  current(requireCurrent);
  return storage.transaction(async tx => {
    current(requireCurrent);
    await requireLiveOffer(tx, scope, 'offer-outbox', input.nowMs, input.controlExpiresAtMs);
    const prior = await read(tx, scope, 'confirmed');
    if (prior) {
      if (prior.incomingDigest !== incoming || !sameAddress(prior.incomingAddress, incomingAddress) ||
          await readMutual(tx, scope) !== prior.responseDigest) {
        throw new Error('Conflicting typing confirmation retry');
      }
      if (!await bindOrdinary(tx).hasCurrentSession() || !await bindTyping(tx).hasCurrentSession()) {
        throw new Error('Typing control session retired');
      }
      return { digest: prior.responseDigest, duplicate: true };
    }
    if (incomingCiphertext[0] !== types.Whisper) throw new Error('Typing control requires ordinary Whisper');
    const plain = await bindOrdinary(tx).decryptMessage(incomingAddress, incomingCiphertext,
      { requireExistingSession: true });
    try { return await stageDecryptedConfirmationFromTransaction(tx, input, incomingAddress,
      incomingCiphertext, plain); }
    finally { plain.fill(0); }
  }, () => current(requireCurrent));
}

module.exports = { prepareOffer, acceptOffer, preparedOffer, prepareSetup, acceptSetup, acceptResponse,
  acceptConfirmation, prepared, readOfferEnvelopeFromTransaction, readOfferExpiryFromTransaction,
  readTypingControlProgressFromTransaction,
  stageDecryptedOfferFromTransaction,
  stageDecryptedSetupFromTransaction, stageDecryptedResponseFromTransaction,
  stageDecryptedConfirmationFromTransaction, readReceivedControlEnvelopeFromTransaction };
