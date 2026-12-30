'use strict';

const { createHash, createPublicKey, randomBytes, verify } = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { friendsRosterWriterFrame } = require('../../../../shared/friends-device-roster.mjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readSignedRosterDevice, rosterPublicationWire } = require('./dm-roster-reader.cjs');
const { verifiedEntry: verifiedClosure, entryDigest: closureDigest,
  readSignedLifecycleClosuresFromTransaction } = require('./friends-lifecycle-journal.cjs');

// The durable ledger is protective evidence. Positive challenges live only in
// this process and are never restored from SQLCipher after a restart.
const ledgerSpace = 'friends-lifecycle-authors-v1';
const watermarkSpace = 'friends-lifecycle-watermarks-v1';
// V1 held only one response per author. Positive challenges are process-local,
// so its rows cannot authorize a new process and are removed on the next reply.
const legacyResponseSpace = 'friends-lifecycle-responses-v1';
const responseSpace = 'friends-lifecycle-responses-v2';
const responseIndexSpace = 'friends-lifecycle-rsp-index-v2';
const originSpace = 'friends-lifecycle-origin-v1';
const controlReceiptSpace = 'friends-lifecycle-control-v1';
const transitionSpace = 'friends-lifecycle-transitions-v1';
const maxAuthors = 32;
const maxArchivedTransitions = 64;
const maxProofMs = 60_000;
const maxChallenges = 32;
let mutationEpoch = 0;
function invalidateLifecycleFreshness() { mutationEpoch = mutationEpoch < Number.MAX_SAFE_INTEGER ? mutationEpoch + 1 : 0; }
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const key = value => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value) &&
  Buffer.from(value, 'base64url').toString('base64url') === value;
const positive = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const scopeKey = ({ profileId, peerId, episodeId }) => `${profileId}.${peerId}.${episodeId}`;
const authorKey = (scope, deviceId) => `${scopeKey(scope)}.${deviceId}`;
const invalid = () => Object.assign(new Error('Invalid Friends lifecycle freshness evidence'),
  { code: 'FRIENDS_LIFECYCLE_FRESHNESS_INVALID' });

function readScope(input) {
  if (!input || ![input.profileId, input.peerId, input.episodeId].every(hex) ||
      input.profileId === input.peerId) throw invalid();
  return { profileId: input.profileId, peerId: input.peerId, episodeId: input.episodeId };
}

function readLedger(value, scope) {
  if (!exact(value, ['version', 'profileId', 'peerId', 'episodeId', 'originDigest', 'rosterHead',
    'rosterRevision', 'authors', 'checkpointConfirmed']) ||
      value.version !== 1 || !hex(value.rosterHead) || !positive(value.rosterRevision) ||
      !hex(value.originDigest) || typeof value.checkpointConfirmed !== 'boolean' ||
      !Array.isArray(value.authors) || value.authors.length < 1 || value.authors.length > maxAuthors ||
      value.profileId !== scope.profileId || value.peerId !== scope.peerId || value.episodeId !== scope.episodeId) throw invalid();
  for (const [index, author] of value.authors.entries()) {
    if (!exact(author, ['deviceId', 'deviceKey', 'firstRosterHead', 'retired']) || !hex(author.deviceId) ||
        !key(author.deviceKey) || !hex(author.firstRosterHead) || typeof author.retired !== 'boolean' ||
        (index && author.deviceId <= value.authors[index - 1].deviceId) ||
        createHash('sha256').update(Buffer.from(author.deviceKey, 'base64url')).digest('hex') !== author.deviceId) throw invalid();
  }
  return value;
}

function originFrame(origin) {
  return signatureFrame('pawtalk-friends-lifecycle-origin-v1', origin.profileId, origin.peerId,
    origin.episodeId, origin.rosterHead, String(origin.rosterRevision),
    origin.authorDeviceId, origin.authorsDigest);
}

function verifiedOrigin(origin, scope, proof, rosterHead) {
  if (!exact(origin, ['version', 'profileId', 'peerId', 'episodeId', 'rosterHead', 'rosterRevision',
    'authorDeviceId', 'authorsDigest', 'signature']) || origin.version !== 1 ||
      origin.profileId !== scope.profileId || origin.peerId !== scope.peerId ||
      origin.episodeId !== scope.episodeId || origin.rosterHead !== rosterHead ||
      origin.rosterRevision !== proof.record.revision || !hex(origin.authorDeviceId) ||
      origin.authorsDigest !== hash(proof.record.devices) ||
      typeof origin.signature !== 'string') return false;
  const author = proof.record.devices.find(item => item.deviceId === origin.authorDeviceId);
  if (!author) return false;
  try {
    const bytes = Buffer.from(origin.signature, 'base64url');
    return bytes.length === 64 && bytes.toString('base64url') === origin.signature &&
      verify(null, originFrame(origin), createPublicKey({ format: 'jwk',
        key: { kty: 'OKP', crv: 'Ed25519', x: author.deviceKey } }), bytes);
  } catch { return false; }
}

async function load(tx, space, id, decoder) {
  const raw = await tx.getState(space, id);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 16 * 1024) throw invalid();
    const parsed = JSON.parse(raw.toString('utf8'));
    if (!raw.equals(Buffer.from(JSON.stringify(parsed)))) throw invalid();
    return decoder(parsed);
  } catch { throw invalid(); }
  finally { raw.fill(0); }
}

async function save(tx, space, id, value, insert = false) {
  const bytes = Buffer.from(JSON.stringify(value));
  try {
    if (bytes.length > 16 * 1024) throw invalid();
    await tx[insert ? 'insertState' : 'putState'](space, id, bytes);
  } finally { bytes.fill(0); }
}

async function readLifecycleAuthorsFromTransaction(tx, scope) {
  const selected = readScope(scope);
  return load(tx, ledgerSpace, scopeKey(selected), value => readLedger(value, selected));
}

// Invoke only under a trusted current peer-roster lease (or after a confirmed
// checkpoint read). A signed proof by itself is not a current checkpoint.
async function confirmLifecycleRosterArchiveFromTransaction(tx, { scope: input,
  currentRosterHead, requireCurrent }) {
  const scope = readScope(input);
  if (!hex(currentRosterHead) || typeof requireCurrent !== 'function' || requireCurrent() !== true) return false;
  const ledger = await readLifecycleAuthorsFromTransaction(tx, scope);
  if (!ledger || ledger.rosterHead !== currentRosterHead || requireCurrent() !== true) return false;
  if (!ledger.checkpointConfirmed) await save(tx, ledgerSpace, scopeKey(scope),
    readLedger({ ...ledger, checkpointConfirmed: true }, scope));
  return requireCurrent() === true;
}

async function readArchivedLifecycleTransitionsFromTransaction(tx, input) {
  const scope = readScope(input);
  const raw = await tx.getState(transitionSpace, scopeKey(scope));
  if (raw === null) return [];
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 1024 * 1024) throw invalid();
    const value = JSON.parse(raw.toString('utf8'));
    if (!exact(value, ['version', 'transitions']) || value.version !== 1 ||
        !Array.isArray(value.transitions) || value.transitions.length > maxArchivedTransitions ||
        !raw.equals(Buffer.from(JSON.stringify(value)))) throw invalid();
    return value.transitions;
  } catch { throw invalid(); }
  finally { raw.fill(0); }
}

// Store every verified step in SQLCipher before the bounded roster checkpoint
// may discard its proof. The caller must commit this transaction before it
// persists the corresponding CredentialStore checkpoint.
async function archiveLifecycleRosterChainFromTransaction(tx, { scope: input,
  proofs, retirementsByHead = {}, nowMs, requireCurrent }) {
  const scope = readScope(input);
  if (!Array.isArray(proofs) || proofs.length < 2 || proofs.length > 17 ||
      !positive(nowMs) || typeof requireCurrent !== 'function' || requireCurrent() !== true ||
      !retirementsByHead || typeof retirementsByHead !== 'object' || Array.isArray(retirementsByHead)) return null;
  const initial = await readLifecycleAuthorsFromTransaction(tx, scope);
  if (!initial) return 'legacy';
  const archived = await readArchivedLifecycleTransitionsFromTransaction(tx, scope);
  const steps = [];
  let head = initial.rosterHead;
  for (let index = 1; index < proofs.length; index++) {
    const previousProof = rosterPublicationWire(proofs[index - 1]);
    const nextProof = rosterPublicationWire(proofs[index]);
    if (!previousProof || !nextProof || previousProof.root !== nextProof.root ||
        nextProof.record.revision !== previousProof.record.revision + 1 ||
        !requireCurrent()) throw invalid();
    const previousWriter = readSignedRosterDevice({ pinnedRoot: previousProof.root, proof: previousProof,
      deviceId: previousProof.approval.writerDevice, nowMs }, true);
    const nextWriter = readSignedRosterDevice({ pinnedRoot: nextProof.root, proof: nextProof,
      deviceId: nextProof.approval.writerDevice, nowMs }, true);
    if (!previousWriter || !nextWriter || nextProof.record.predecessor !== previousWriter.rosterHead) throw invalid();
    if (head !== previousWriter.rosterHead) {
      // Replaying an already archived prefix is safe only when its exact bytes
      // match the durable copy. Missing intermediate steps remain pending.
      const old = archived.find(item => item.nextRosterHead === nextWriter.rosterHead);
      if (!old || old.digest !== hash([previousProof, nextProof, retirementsByHead[nextWriter.rosterHead] ?? []])) throw invalid();
      continue;
    }
    const retirements = retirementsByHead[nextWriter.rosterHead] ?? [];
    if (!Array.isArray(retirements)) throw invalid();
    if (!await advanceLifecycleAuthorsFromTransaction(tx, { ...scope, previousProof, nextProof,
      retirements, nowMs, requireCurrent, historical: true })) throw invalid();
    const record = { previousProof, nextProof, retirements, nextRosterHead: nextWriter.rosterHead,
      digest: hash([previousProof, nextProof, retirements]) };
    steps.push(record);
    head = nextWriter.rosterHead;
  }
  if (!steps.length) return 'unchanged';
  const transitions = [...archived, ...steps];
  if (transitions.length > maxArchivedTransitions) throw invalid();
  const bytes = Buffer.from(JSON.stringify({ version: 1, transitions }));
  try {
    if (bytes.length > 1024 * 1024 || requireCurrent() !== true) throw invalid();
    await tx.putState(transitionSpace, scopeKey(scope), bytes);
  } finally { bytes.fill(0); }
  return 'archived';
}

// Protective evidence can arrive before an open-state challenge or its chain
// predecessors. Its valid signature and known episode author are enough to
// deny this episode; missing predecessors still block positive reconciliation.
async function recordSignedLifecycleClosureFromTransaction(tx, { scope: input, entry }) {
  const scope = readScope(input);
  if (!verifiedClosure(entry) || entry.profileId !== scope.peerId || entry.peerId !== scope.profileId ||
      entry.episodeId !== scope.episodeId) return false;
  const ledger = await readLifecycleAuthorsFromTransaction(tx, scope);
  const author = ledger?.authors.find(item => item.deviceId === entry.deviceId && item.deviceKey === entry.deviceKey);
  if (!author) return false;
  const slot = authorKey(scope, author.deviceId);
  const previous = await load(tx, watermarkSpace, slot, value => readWatermark(value, scope, author.deviceId));
  const stateDigest = closureDigest(entry);
  if (previous?.state === 'block' || previous?.state === 'remove') {
    return previous.state === entry.action && previous.stateDigest === stateDigest;
  }
  await save(tx, watermarkSpace, slot, { version: 1, ...scope, deviceId: author.deviceId,
    sequence: entry.sequence, stateDigest, state: entry.action });
  invalidateLifecycleFreshness();
  return true;
}

// Called only as the accepted episode commits. A legacy episode without this
// capture cannot be reconstructed from the bounded roster history.
async function captureLifecycleAuthorsFromTransaction(tx, { rosterProof, origin, expectedRosterHead, nowMs,
  requireCurrent, historical = false, ...input }) {
  const scope = readScope(input);
  if (!positive(nowMs) || !hex(expectedRosterHead) || typeof requireCurrent !== 'function' ||
      requireCurrent() !== true || friendsProfileIdForRoot(rosterProof?.root) !== scope.peerId) return false;
  const proof = rosterPublicationWire(rosterProof);
  if (!proof || !historical && proof.record.expiresAtMs <= nowMs || !Array.isArray(proof.record.devices) ||
      !proof.record.devices.length || proof.record.devices.length > 10) return false;
  const writer = readSignedRosterDevice({ pinnedRoot: proof.root, proof,
    deviceId: proof.approval.writerDevice, nowMs }, historical);
  if (writer?.rosterHead !== expectedRosterHead || !verifiedOrigin(origin, scope, proof, expectedRosterHead) ||
      requireCurrent() !== true) return false;
  const current = await readLifecycleAuthorsFromTransaction(tx, scope);
  const originDigest = hash(origin);
  if (current) return current.rosterHead === expectedRosterHead && current.originDigest === originDigest &&
    current.rosterRevision === proof.record.revision && requireCurrent() === true;
  const authors = proof.record.devices.map(device => ({ deviceId: device.deviceId, deviceKey: device.deviceKey,
    firstRosterHead: expectedRosterHead, retired: false }));
  const ledger = readLedger({ version: 1, ...scope, originDigest, rosterHead: expectedRosterHead,
    rosterRevision: proof.record.revision, authors, checkpointConfirmed: !historical }, scope);
  if (requireCurrent() !== true) return false;
  await save(tx, ledgerSpace, scopeKey(scope), ledger, true);
  invalidateLifecycleFreshness();
  return true;
}

async function stageLocalLifecycleOriginFromTransaction(tx, { storage, localProfileId, peerProfileId,
  episodeId, rosterProof, nowMs, sign, requireCurrent }) {
  const scope = readScope({ profileId: peerProfileId, peerId: localProfileId, episodeId });
  if (!positive(nowMs) || typeof sign !== 'function' || typeof requireCurrent !== 'function' ||
      requireCurrent() !== true || friendsProfileIdForRoot(rosterProof?.root) !== localProfileId) return null;
  const pair = await new FriendsPairStore({ storage, localProfileId })
    .readPairFromTransaction(tx, localProfileId, peerProfileId);
  if (acceptedFriendsEpisode(pair?.pair, localProfileId, peerProfileId) !== episodeId) return null;
  const proof = rosterPublicationWire(rosterProof);
  if (!proof || proof.record.expiresAtMs <= nowMs) return null;
  const writer = readSignedRosterDevice({ pinnedRoot: proof.root, proof,
    deviceId: proof.approval.writerDevice, nowMs });
  if (!writer) return null;
  const signer = await sign({ preview: true, profileId: localProfileId, rosterHead: writer.rosterHead });
  if (!hex(signer?.deviceId) || !key(signer.deviceKey) || signer.rosterHead !== writer.rosterHead ||
      !proof.record.devices.some(device => device.deviceId === signer.deviceId && device.deviceKey === signer.deviceKey)) return null;
  const origin = { version: 1, ...scope, rosterHead: writer.rosterHead,
    rosterRevision: proof.record.revision, authorDeviceId: signer.deviceId,
    authorsDigest: hash(proof.record.devices) };
  const signed = await sign(origin);
  const full = { ...origin, signature: signed?.signature };
  if (signed?.deviceId !== signer.deviceId || signed?.deviceKey !== signer.deviceKey ||
      !verifiedOrigin(full, scope, proof, writer.rosterHead) || requireCurrent() !== true) return null;
  if (!await captureLifecycleAuthorsFromTransaction(tx, { ...scope, rosterProof: proof,
    origin: full, expectedRosterHead: writer.rosterHead, nowMs, requireCurrent })) return null;
  const packet = { version: 1, origin: full, rosterProof: proof };
  const old = await load(tx, originSpace, scopeKey(scope), value => value);
  if (old && JSON.stringify(old) !== JSON.stringify(packet)) return null;
  if (!old) await save(tx, originSpace, scopeKey(scope), packet, true);
  return packet;
}

async function readLifecycleOriginFromTransaction(tx, input) {
  const scope = readScope(input);
  return load(tx, originSpace, scopeKey(scope), value => {
    if (!exact(value, ['version', 'origin', 'rosterProof']) || value.version !== 1) throw invalid();
    const proof = rosterPublicationWire(value.rosterProof);
    if (!proof || !verifiedOrigin(value.origin, scope, proof, value.origin.rosterHead)) throw invalid();
    return value;
  });
}

async function importLifecycleOriginFromTransaction(tx, { storage, scope: input, packet,
  nowMs, requireCurrent }) {
  const scope = readScope(input);
  if (!positive(nowMs) || typeof requireCurrent !== 'function' || requireCurrent() !== true ||
      !exact(packet, ['version', 'origin', 'rosterProof']) || packet.version !== 1) return null;
  const pair = await new FriendsPairStore({ storage, localProfileId: scope.profileId })
    .readPairFromTransaction(tx, scope.profileId, scope.peerId);
  if (acceptedFriendsEpisode(pair?.pair, scope.profileId, scope.peerId) !== scope.episodeId) return null;
  const proof = rosterPublicationWire(packet.rosterProof);
  if (!proof || !verifiedOrigin(packet.origin, scope, proof, packet.origin.rosterHead)) return null;
  const digest = hash(packet);
  const prior = await load(tx, controlReceiptSpace, scopeKey(scope), value => value);
  if (prior) return exact(prior, ['version', 'kind', 'digest']) && prior.version === 1 &&
    prior.kind === 'origin' && prior.digest === digest ? 'duplicate' : null;
  if (!await captureLifecycleAuthorsFromTransaction(tx, { ...scope, rosterProof: proof,
    origin: packet.origin, expectedRosterHead: packet.origin.rosterHead, nowMs, requireCurrent,
    historical: true })) return null;
  if (requireCurrent() !== true) return null;
  await save(tx, controlReceiptSpace, scopeKey(scope), { version: 1, kind: 'origin', digest }, true);
  return 'applied';
}

function retirementFrame(value) {
  return signatureFrame('pawtalk-friends-lifecycle-retirement-v1', value.profileId, value.peerId,
    value.episodeId, value.deviceId, value.fromRosterHead, value.toRosterHead,
    String(value.sequence), value.stateDigest);
}

function verifiedRetirement(value, scope, author, from, to) {
  if (!exact(value, ['version', 'profileId', 'peerId', 'episodeId', 'deviceId', 'fromRosterHead',
    'toRosterHead', 'sequence', 'stateDigest', 'signature']) || value.version !== 1 ||
      value.profileId !== scope.profileId || value.peerId !== scope.peerId ||
      value.episodeId !== scope.episodeId || value.deviceId !== author.deviceId ||
      value.fromRosterHead !== from || value.toRosterHead !== to ||
      !Number.isSafeInteger(value.sequence) || value.sequence < 0 || !hex(value.stateDigest) ||
      typeof value.signature !== 'string') return false;
  try {
    const bytes = Buffer.from(value.signature, 'base64url');
    return bytes.length === 64 && bytes.toString('base64url') === value.signature &&
      verify(null, retirementFrame(value), createPublicKey({ format: 'jwk',
        key: { kty: 'OKP', crv: 'Ed25519', x: author.deviceKey } }), bytes);
  } catch { return false; }
}

function writerAuthorityId(proof) {
  const approval = proof.approval;
  return createHash('sha256').update(friendsRosterWriterFrame(proof.root, approval))
    .update(Buffer.from(approval.signature, 'base64url')).digest('hex');
}

// Every roster step is retained in this ledger, independently of the roster
// reader's bounded proof cache. Removal alone does not retire an author that
// could have made an offline block; its own signed terminal proof is required.
async function advanceLifecycleAuthorsFromTransaction(tx, { previousProof, nextProof, retirements = [],
  nowMs, requireCurrent, historical = false, ...input }) {
  const scope = readScope(input);
  if (!positive(nowMs) || typeof requireCurrent !== 'function' || requireCurrent() !== true ||
      !Array.isArray(retirements) || retirements.length > 10 ||
      friendsProfileIdForRoot(previousProof?.root) !== scope.peerId ||
      previousProof.root !== nextProof?.root) return false;
  const before = rosterPublicationWire(previousProof);
  const after = rosterPublicationWire(nextProof);
  if (!before || !after || !historical && after.record.expiresAtMs <= nowMs ||
      after.record.revision !== before.record.revision + 1) return false;
  const oldWriter = readSignedRosterDevice({ pinnedRoot: before.root, proof: before,
    deviceId: before.approval.writerDevice, nowMs }, true);
  const newWriter = readSignedRosterDevice({ pinnedRoot: after.root, proof: after,
    deviceId: after.approval.writerDevice, nowMs }, historical);
  if (!oldWriter || !newWriter || after.record.predecessor !== oldWriter.rosterHead) return false;
  const beforeAuthority = writerAuthorityId(before);
  const afterAuthority = writerAuthorityId(after);
  if (beforeAuthority !== afterAuthority && (after.approval.formerAuthority !== beforeAuthority ||
      after.approval.afterRevision !== before.record.revision ||
      after.approval.afterDigest !== oldWriter.rosterHead)) return false;
  const ledger = await readLifecycleAuthorsFromTransaction(tx, scope);
  if (!ledger || ledger.rosterHead !== oldWriter.rosterHead || ledger.rosterRevision !== before.record.revision) return false;
  const byId = new Map(ledger.authors.map(author => [author.deviceId, author]));
  const nextDevices = new Map(after.record.devices.map(device => [device.deviceId, device]));
  for (const device of after.record.devices) {
    const prior = byId.get(device.deviceId);
    if (prior && (prior.deviceKey !== device.deviceKey || prior.retired)) return false;
    if (!prior) byId.set(device.deviceId, { ...device, firstRosterHead: newWriter.rosterHead, retired: false });
  }
  if (byId.size > maxAuthors) return false;
  const seen = new Set();
  for (const retirement of retirements) {
    const author = byId.get(retirement?.deviceId);
    if (!author || author.retired || nextDevices.has(author.deviceId) || seen.has(author.deviceId) ||
        !verifiedRetirement(retirement, scope, author, ledger.rosterHead, newWriter.rosterHead)) return false;
    const slot = authorKey(scope, author.deviceId);
    const prior = await load(tx, watermarkSpace, slot, value => readWatermark(value, scope, author.deviceId));
    if (prior && (prior.state !== 'open' || retirement.sequence !== prior.sequence + 1)) return false;
    if (!prior && retirement.sequence !== 0) return false;
    seen.add(author.deviceId);
    byId.set(author.deviceId, { ...author, retired: true });
    await save(tx, watermarkSpace, slot, { version: 1, ...scope, deviceId: author.deviceId,
      sequence: retirement.sequence, stateDigest: retirement.stateDigest, state: 'retired' });
  }
  const authors = [...byId.values()].sort((left, right) => left.deviceId < right.deviceId ? -1 : 1);
  if (requireCurrent() !== true) return false;
  await save(tx, ledgerSpace, scopeKey(scope), readLedger({ ...ledger, rosterHead: newWriter.rosterHead,
    rosterRevision: after.record.revision, authors, checkpointConfirmed: false }, scope));
  invalidateLifecycleFreshness();
  return true;
}

function proofFrame(response) {
  return signatureFrame('pawtalk-friends-lifecycle-freshness-v1', response.profileId, response.peerId,
    response.episodeId, response.deviceId, response.rosterHead, response.challengeId, response.contextDigest,
    String(response.sequence), response.state, response.stateDigest);
}

function lifecycleContextDigest({ profileId, peerId, episodeId, category, operationId,
  senderDeviceId, recipientDeviceId, role, route }) {
  const scope = readScope({ profileId, peerId, episodeId });
  if (!['shared-unpin', 'text-history', 'thumbnail', 'poll', 'checklist'].includes(category) ||
      ![operationId, senderDeviceId, recipientDeviceId, route?.relayId, route?.generationId].every(hex) ||
      !exact(route, ['relayId', 'generationId']) ||
      !['sender', 'recipient'].includes(role)) throw invalid();
  return hash([scope, category, operationId, senderDeviceId, recipientDeviceId, role,
    route.relayId, route.generationId]);
}

function readResponse(value) {
  const fields = ['version', 'profileId', 'peerId', 'episodeId', 'deviceId', 'rosterHead', 'challengeId',
    'contextDigest', 'sequence', 'state', 'stateDigest', 'signature'];
  if (!exact(value, fields) || value.version !== 1 ||
      ![value.profileId, value.peerId, value.episodeId, value.deviceId, value.rosterHead,
        value.challengeId, value.contextDigest, value.stateDigest].every(hex) ||
      !Number.isSafeInteger(value.sequence) || value.sequence < 0 ||
      !['open', 'remove', 'block', 'retired'].includes(value.state) ||
      typeof value.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(value.signature)) throw invalid();
  return value;
}

function verifiedResponse(value, author) {
  const response = readResponse(value);
  if (response.deviceId !== author.deviceId) return false;
  try {
    const signature = Buffer.from(response.signature, 'base64url');
    return signature.length === 64 && signature.toString('base64url') === response.signature &&
      verify(null, proofFrame(response), createPublicKey({ format: 'jwk',
        key: { kty: 'OKP', crv: 'Ed25519', x: author.deviceKey } }), signature);
  } catch { return false; }
}

// Invoke only after the control lane authenticates the requester and exact
// challenge envelope. The pair and durable closure journal are read inside the
// same protected transaction immediately before the device signs its answer.
async function createLifecycleResponseFromTransaction(tx, { storage, scope: input, challenge,
  nowMs, sign, requireCurrent }) {
  const scope = readScope(input);
  if (!positive(nowMs) || !hex(challenge?.id) || !hex(challenge?.contextDigest) ||
      !hex(challenge?.rosterHead) || typeof sign !== 'function' ||
      typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
  const signer = await sign({ preview: true, profileId: scope.peerId, rosterHead: challenge.rosterHead });
  if (!hex(signer?.deviceId) || !key(signer.deviceKey) || signer.rosterHead !== challenge.rosterHead ||
      requireCurrent() !== true) return null;
  const entries = await readSignedLifecycleClosuresFromTransaction(tx,
    { profileId: scope.peerId, peerId: scope.profileId, deviceId: signer.deviceId });
  if (!entries) return null;
  const pair = await new FriendsPairStore({ storage, localProfileId: scope.peerId })
    .readPairFromTransaction(tx, scope.peerId, scope.profileId);
  const closure = entries.findLast(entry => entry.episodeId === scope.episodeId);
  if (!closure && acceptedFriendsEpisode(pair?.pair, scope.peerId, scope.profileId) !== scope.episodeId) return null;
  const state = closure?.action ?? 'open';
  const sequence = entries.length;
  const stateDigest = closure ? closureDigest(closure) : hash([scope.episodeId,
    pair.pair.revision, pair.pair.changedAtMs, sequence, entries.length ? closureDigest(entries.at(-1)) : null]);
  const response = { version: 1, ...scope, deviceId: signer.deviceId, rosterHead: challenge.rosterHead,
    challengeId: challenge.id, contextDigest: challenge.contextDigest, sequence, state, stateDigest };
  if (requireCurrent() !== true) return null;
  const signed = await sign(response);
  return signed?.deviceId === signer.deviceId && signed?.deviceKey === signer.deviceKey &&
    signed?.rosterHead === signer.rosterHead &&
    verifiedResponse({ ...response, signature: signed.signature }, signer)
    ? Object.freeze({ ...response, signature: signed.signature }) : null;
}

function readWatermark(value, scope, deviceId) {
  if (!exact(value, ['version', 'profileId', 'peerId', 'episodeId', 'deviceId', 'sequence', 'stateDigest', 'state']) ||
      value.version !== 1 || value.profileId !== scope.profileId || value.peerId !== scope.peerId ||
      value.episodeId !== scope.episodeId || value.deviceId !== deviceId ||
      !Number.isSafeInteger(value.sequence) || value.sequence < 0 || !hex(value.stateDigest) ||
      !['open', 'remove', 'block', 'retired'].includes(value.state)) throw invalid();
  return value;
}

function readResponseIndex(value) {
  if (!exact(value, ['version', 'entries']) || value.version !== 1 ||
      !Array.isArray(value.entries) || value.entries.length > maxChallenges) throw invalid();
  const seen = new Set();
  for (const entry of value.entries) {
    if (!exact(entry, ['challengeId', 'contextDigest']) ||
        !hex(entry.challengeId) || !hex(entry.contextDigest) || seen.has(entry.challengeId)) throw invalid();
    seen.add(entry.challengeId);
  }
  return value;
}

function responseKey(slot, challengeId) { return `${slot}.${challengeId}`; }

async function saveChallengeResponse(tx, slot, response, activeChallenge) {
  const index = await load(tx, responseIndexSpace, slot, readResponseIndex);
  const entries = [];
  for (const entry of index?.entries ?? []) {
    const active = activeChallenge(entry.contextDigest);
    if (active?.id === entry.challengeId && active.current()) entries.push(entry);
    else await tx.removeState(responseSpace, responseKey(slot, entry.challengeId));
  }
  if (response) {
    if (entries.some(entry => entry.challengeId === response.challengeId &&
        entry.contextDigest !== response.contextDigest)) throw invalid();
    if (!entries.some(entry => entry.challengeId === response.challengeId))
      entries.push({ challengeId: response.challengeId, contextDigest: response.contextDigest });
    if (entries.length > maxChallenges) throw invalid();
    await save(tx, responseSpace, responseKey(slot, response.challengeId), response);
  }
  if (entries.length) await save(tx, responseIndexSpace, slot, { version: 1, entries });
  else await tx.removeState(responseIndexSpace, slot);
  await tx.removeState(legacyResponseSpace, slot);
}

async function recordLifecycleResponseFromTransaction(tx, { response: input, challenge, nowMs,
  requireCurrent, activeChallenge }) {
  const response = readResponse(input);
  const scope = readScope(response);
  if (!positive(nowMs) || typeof requireCurrent !== 'function' || requireCurrent() !== true ||
      !challenge || challenge.scopeKey !== scopeKey(scope) || challenge.id !== response.challengeId ||
      challenge.contextDigest !== response.contextDigest || challenge.rosterHead !== response.rosterHead ||
      !challenge.current()) return false;
  const ledger = await readLifecycleAuthorsFromTransaction(tx, scope);
  const author = ledger?.authors.find(item => item.deviceId === response.deviceId);
  if (!author || !verifiedResponse(response, author)) return false;
  const slot = authorKey(scope, author.deviceId);
  const previous = await load(tx, watermarkSpace, slot, value => readWatermark(value, scope, author.deviceId));
  const terminal = response.state !== 'open';
  if (response.state === 'retired' && !author.retired) return false;
  if (previous && previous.state !== 'open') return terminal && previous.state === response.state &&
    previous.stateDigest === response.stateDigest && previous.sequence === response.sequence;
  if (!terminal && previous && (response.sequence < previous.sequence ||
      response.sequence > previous.sequence + 1 ||
      response.sequence === previous.sequence && response.stateDigest !== previous.stateDigest)) return false;
  if (!terminal && !author.retired && typeof activeChallenge !== 'function') return false;
  const next = { version: 1, ...scope, deviceId: author.deviceId, sequence: response.sequence,
    stateDigest: response.stateDigest, state: response.state };
  if (terminal || !previous || response.sequence > previous.sequence) await save(tx, watermarkSpace, slot, next);
  if (!terminal && !author.retired) await saveChallengeResponse(tx, slot, response, activeChallenge);
  if (terminal) invalidateLifecycleFreshness();
  return true;
}

function createLifecycleFreshness({ storage, clock = Date.now, monotonic = () => performance.now(),
  maxAgeMs = maxProofMs }) {
  if (!storage || typeof clock !== 'function' || typeof monotonic !== 'function' ||
      !positive(maxAgeMs) || maxAgeMs > maxProofMs) throw invalid();
  const challenges = new Map();
  function start({ profileId, peerId, episodeId, category, operationId, senderDeviceId,
    recipientDeviceId, route, role, requireCurrent }) {
    const scope = readScope({ profileId, peerId, episodeId });
    if (!['shared-unpin', 'text-history', 'thumbnail', 'poll', 'checklist'].includes(category) ||
        !hex(operationId) || !hex(senderDeviceId) || !hex(recipientDeviceId) ||
        senderDeviceId === recipientDeviceId || ![route?.relayId, route?.generationId].every(hex) ||
        !['sender', 'recipient'].includes(role) ||
        typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
    const wall = clock();
    const tick = monotonic();
    if (!positive(wall) || !Number.isFinite(tick) || tick < 0) return null;
    for (const [digest, old] of challenges) if (!old.current()) challenges.delete(digest);
    const contextDigest = lifecycleContextDigest({ ...scope, category, operationId, senderDeviceId,
      recipientDeviceId, role, route });
    const existing = challenges.get(contextDigest);
    if (existing?.current()) return existing;
    if (challenges.size >= maxChallenges) return null;
    const id = randomBytes(32).toString('hex');
    const epoch = mutationEpoch;
    const challenge = Object.freeze({ id, scopeKey: scopeKey(scope), contextDigest, startedAtMs: wall,
      rosterHead: null, current() {
        const elapsed = monotonic() - tick;
        const wallElapsed = clock() - wall;
        return epoch === mutationEpoch && requireCurrent() === true &&
          Number.isFinite(elapsed) && elapsed >= 0 && elapsed < maxAgeMs &&
          Number.isFinite(wallElapsed) && wallElapsed >= 0 &&
          Math.abs(wallElapsed - elapsed) <= 1000;
      } });
    challenges.set(contextDigest, challenge);
    return challenge;
  }
  async function bindRoster(tx, challenge, scope) {
    const ledger = await readLifecycleAuthorsFromTransaction(tx, scope);
    const active = challenges.get(challenge?.contextDigest);
    if (!ledger?.checkpointConfirmed || !active || active.id !== challenge?.id || !active.current() ||
        active.scopeKey !== scopeKey(scope) || active.rosterHead && active.rosterHead !== ledger.rosterHead) return null;
    if (active.rosterHead) return active;
    const bound = Object.freeze({ ...active, rosterHead: ledger.rosterHead });
    challenges.set(challenge.contextDigest, bound);
    return bound;
  }
  async function authorizeEpisode(tx, input) {
    const scope = readScope(input);
    if (!positive(input.nowMs) || !['sender', 'recipient'].includes(input.role) ||
        clock() < input.nowMs) return null;
    let contextDigest;
    try { contextDigest = lifecycleContextDigest(input); } catch { return null; }
    const challenge = challenges.get(contextDigest);
    if (!challenge?.rosterHead || !challenge.current()) return null;
    const ledger = await readLifecycleAuthorsFromTransaction(tx, scope);
    if (!ledger?.checkpointConfirmed || ledger.rosterHead !== challenge.rosterHead) return null;
    const pair = await new FriendsPairStore({ storage, localProfileId: scope.profileId })
      .readPairFromTransaction(tx, scope.profileId, scope.peerId);
    if (acceptedFriendsEpisode(pair?.pair, scope.profileId, scope.peerId) !== scope.episodeId) return null;
    for (const author of ledger.authors) {
      const mark = await load(tx, watermarkSpace, authorKey(scope, author.deviceId),
        value => readWatermark(value, scope, author.deviceId));
      if (mark && mark.state !== 'open' && mark.state !== 'retired') return null;
      if (author.retired) {
        if (mark?.state !== 'retired') return null;
        continue;
      }
      const response = await load(tx, responseSpace,
        responseKey(authorKey(scope, author.deviceId), challenge.id), readResponse);
      if (!response || !verifiedResponse(response, author) || response.contextDigest !== contextDigest ||
          response.rosterHead !== ledger.rosterHead || response.challengeId !== challenge.id ||
          response.state !== 'open' || mark?.sequence !== response.sequence ||
          mark.stateDigest !== response.stateDigest) return null;
    }
    return () => challenge.current();
  }
  return Object.freeze({ start, bindRoster, authorizeEpisode,
    recordResponse: (tx, { response, nowMs, requireCurrent }) => {
      const challenge = challenges.get(response?.contextDigest);
      return recordLifecycleResponseFromTransaction(tx, { response, challenge, nowMs, requireCurrent,
        activeChallenge: digest => challenges.get(digest) });
    } });
}

module.exports = { createLifecycleFreshness, captureLifecycleAuthorsFromTransaction,
  stageLocalLifecycleOriginFromTransaction, readLifecycleOriginFromTransaction,
  importLifecycleOriginFromTransaction,
  advanceLifecycleAuthorsFromTransaction, readLifecycleAuthorsFromTransaction,
  confirmLifecycleRosterArchiveFromTransaction,
  archiveLifecycleRosterChainFromTransaction, readArchivedLifecycleTransitionsFromTransaction,
  recordSignedLifecycleClosureFromTransaction, recordLifecycleResponseFromTransaction,
  createLifecycleResponseFromTransaction, lifecycleContextDigest,
  invalidateLifecycleFreshness, originFrame, proofFrame, retirementFrame };
