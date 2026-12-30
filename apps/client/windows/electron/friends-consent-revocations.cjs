'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { consumeSiblingIntentFromTransaction } = require('./friends-sibling-consent-intent-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');

const namespace = 'friends-consent-revocations';
// Disabled EAR-15 prototype evidence. This record never authorizes a route.
const predecessorNamespace = 'friends-reauth-predecessors';
const maxEntries = 128;
const maxRecordBytes = 512 * 1024;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const siblingContextFields = ['kind', 'localProfileId', 'peerProfileId', 'localDeviceId', 'peerDeviceId',
  'requestId', 'pairRevision', 'friendSinceMs', 'expiresAtMs', 'route', 'selectionRevision'];

function invalid() { return new Error('Invalid protected Friends consent revocation index'); }

function checkScope(localProfileId, nowMs) {
  if (!isId(localProfileId) || !isTime(nowMs)) throw new TypeError('Invalid Friends consent revocation scope');
}

function revocationRequestId({ localProfileId, localDeviceId, peerProfileId, peerDeviceId, route, digest }) {
  return createHash('sha256').update(signatureFrame('pawtalk-friends-consent-revocation-v1',
    localProfileId, localDeviceId, peerProfileId, peerDeviceId, route.origin, route.relayId, route.generationId,
    route.tlsFingerprint, digest)).digest('hex');
}

function acceptedConsentBinding(localProfileId, job) {
  return createHash('sha256').update('pawtalk-friends-accepted-consent-v1\0')
    .update(JSON.stringify({ localProfileId, ...job })).digest('hex');
}

function normalizeSiblingContext(input) {
  const { kind, localProfileId, peerProfileId, localDeviceId, peerDeviceId, requestId, pairRevision,
    friendSinceMs, expiresAtMs, selectionRevision } = input ?? {};
  const route = readPrivateContactCardRoutes([input?.route])?.[0];
  if (kind !== 'sibling' || Object.keys(input).length !== siblingContextFields.length ||
      !siblingContextFields.every(key => Object.hasOwn(input, key)) || localProfileId === peerProfileId ||
      ![localProfileId, peerProfileId, localDeviceId, peerDeviceId, requestId].every(isId) ||
      !route || !isId(route.generationId) ||
      ![pairRevision, friendSinceMs, expiresAtMs, selectionRevision].every(isTime) || expiresAtMs <= friendSinceMs) throw invalid();
  return Object.freeze({ kind, localProfileId, peerProfileId, localDeviceId, peerDeviceId, requestId,
    pairRevision, friendSinceMs, expiresAtMs, route, selectionRevision });
}

function siblingConsentBinding(input, bootstrapRole) {
  if (bootstrapRole !== 'initiator' && bootstrapRole !== 'receiver') throw invalid();
  const context = normalizeSiblingContext(input);
  return createHash('sha256').update(signatureFrame('pawtalk-friends-sibling-consent-binding-v1',
    JSON.stringify(context), bootstrapRole)).digest('hex');
}

function normalizeContext(entry, input) {
  const { localProfileId, peerProfileId, localDeviceId, peerDeviceId, requestId, requestDigest, acceptanceDigest,
    returnBinding, pairRevision, friendSinceMs, expiresAtMs, direction, selectionRevision, episodeId } = input ?? {};
  const route = readPrivateContactCardRoutes([input?.route])?.[0];
  if (localProfileId !== entry.localProfileId || peerProfileId !== entry.peerProfileId ||
      localDeviceId !== entry.localDeviceId || peerDeviceId !== entry.peerDeviceId || requestId !== entry.offerRequestId ||
      !route || JSON.stringify(route) !== JSON.stringify(entry.route)) throw invalid();
  if (input.kind === 'sibling') return normalizeSiblingContext(input);
  if (input.kind !== undefined || ![requestDigest, acceptanceDigest, returnBinding].every(isId) ||
      ![pairRevision, friendSinceMs, expiresAtMs, selectionRevision].every(isTime) || expiresAtMs <= friendSinceMs ||
      (episodeId !== undefined && !isId(episodeId)) ||
      !['incoming', 'outgoing'].includes(direction)) throw invalid();
  return Object.freeze({ localProfileId, peerProfileId, localDeviceId, peerDeviceId, requestId, requestDigest,
    acceptanceDigest, returnBinding, pairRevision, friendSinceMs, expiresAtMs, direction, route, selectionRevision,
    ...(episodeId !== undefined && { episodeId }) });
}

function directBinding(context, bootstrapRole) {
  if (context.kind === 'sibling') return siblingConsentBinding(context, bootstrapRole);
  if (bootstrapRole !== undefined) throw invalid();
  return acceptedConsentBinding(context.localProfileId, context);
}

function normalizeDirect(entry, input) {
  const context = normalizeContext(entry, input?.context);
  const { binding, pin, bootstrapRole } = input ?? {};
  const { grantId, grantRevision, localRosterHead, peerRosterHead } = input?.authority ?? {};
  if (!isId(binding) || directBinding(context, bootstrapRole) !== binding ||
      typeof pin !== 'string' || pin.length !== 44 || !validRelayPublicationGrant(grantId) || !isTime(grantRevision) ||
      ![localRosterHead, peerRosterHead].every(isId)) throw invalid();
  const bytes = Buffer.from(pin, 'base64url');
  if (bytes.length !== 33 || bytes[0] !== 5 || bytes.toString('base64url') !== pin) throw invalid();
  return Object.freeze({ context, binding, pin, authority: Object.freeze({ grantId, grantRevision, localRosterHead, peerRosterHead }),
    ...(bootstrapRole !== undefined && { bootstrapRole }) });
}

function normalizeActive(entry, input) {
  const { sendRevision, receiveRevision, expiresAtMs, observedAtMs, messageDeadlineMs, attachmentDeadlineMs } = input ?? {};
  if (!entry.direct || ![sendRevision, receiveRevision, expiresAtMs, observedAtMs].every(isTime) ||
      observedAtMs < entry.direct.context.friendSinceMs || expiresAtMs <= observedAtMs || expiresAtMs > entry.routeExpiresAtMs) {
    return null;
  }
  if (messageDeadlineMs !== undefined && (!isTime(messageDeadlineMs) || messageDeadlineMs <= observedAtMs ||
      messageDeadlineMs > expiresAtMs || !Number.isSafeInteger(attachmentDeadlineMs) ||
      attachmentDeadlineMs < 0 || attachmentDeadlineMs > messageDeadlineMs)) return null;
  return Object.freeze({ sendRevision, receiveRevision, expiresAtMs, observedAtMs,
    ...(messageDeadlineMs !== undefined && { messageDeadlineMs, attachmentDeadlineMs }) });
}

function normalizeEntry(localProfileId, input) {
  const { localDeviceId, peerProfileId, peerDeviceId, digest, routeExpiresAtMs, offerRequestId, pending } = input ?? {};
  const route = readPrivateContactCardRoutes([input?.route])?.[0];
  if (input?.localProfileId !== localProfileId || peerProfileId === localProfileId || !route || !isId(route.generationId) ||
      ![localDeviceId, peerProfileId, peerDeviceId, digest, offerRequestId].every(isId) ||
      !isTime(routeExpiresAtMs) || typeof pending !== 'boolean') throw invalid();
  const selected = { localProfileId, localDeviceId, peerProfileId, peerDeviceId, route, digest, routeExpiresAtMs };
  const entry = { ...selected, requestId: revocationRequestId(selected), offerRequestId, pending };
  if (input.direct !== undefined) entry.direct = normalizeDirect(entry, input.direct);
  if (input.active !== undefined) {
    entry.active = normalizeActive(entry, input.active);
    if (!entry.active) throw invalid();
  }
  if (input.retired !== undefined) {
    if (input.retired !== true || !entry.active) throw invalid();
    entry.retired = true;
  }
  const { refreshOf, receiptOriginDigest, challengeExpiresAtMs } = input;
  if (refreshOf !== undefined || receiptOriginDigest !== undefined || challengeExpiresAtMs !== undefined) {
    if (!entry.direct || !isId(refreshOf) || refreshOf === digest || !isId(receiptOriginDigest) ||
        receiptOriginDigest === digest || !isTime(challengeExpiresAtMs) ||
        challengeExpiresAtMs <= entry.direct.context.friendSinceMs || challengeExpiresAtMs >= routeExpiresAtMs) throw invalid();
    Object.assign(entry, { refreshOf, receiptOriginDigest, challengeExpiresAtMs });
  }
  if (input.superseded !== undefined) {
    if (input.superseded !== true || (!entry.retired && (!entry.refreshOf || entry.active))) throw invalid();
    entry.superseded = true;
  }
  return entry;
}

function encode(entries) {
  return Buffer.from(JSON.stringify({ version: 1, entries }), 'utf8');
}

function predecessorInvalid() { return new Error('Invalid protected Friends reauthorization predecessor'); }

function normalizePredecessor(localProfileId, input) {
  const { entry, episodeId, pairRevision, capturedAtMs, state, revokedAtMs } = input ?? {};
  let normalized;
  try { normalized = normalizeEntry(localProfileId, entry); } catch { throw predecessorInvalid(); }
  if (!isId(episodeId) || !isTime(pairRevision) || !isTime(capturedAtMs) ||
      normalized.direct?.context.pairRevision !== pairRevision ||
      normalized.direct.context.friendSinceMs > capturedAtMs ||
      normalized.direct.context.expiresAtMs <= capturedAtMs ||
      normalized.routeExpiresAtMs <= capturedAtMs || normalized.active?.expiresAtMs <= capturedAtMs ||
      !normalized.active || normalized.pending || normalized.retired || normalized.superseded ||
      (normalized.direct.context.episodeId !== undefined && normalized.direct.context.episodeId !== episodeId) ||
      !['captured', 'revoked'].includes(state) ||
      (state === 'captured' && revokedAtMs !== undefined) ||
      (state === 'revoked' && (!isTime(revokedAtMs) || revokedAtMs < capturedAtMs))) throw predecessorInvalid();
  return { entry: normalized, episodeId, pairRevision, capturedAtMs, state,
    ...(state === 'revoked' && { revokedAtMs }) };
}

function encodePredecessors(entries) { return Buffer.from(JSON.stringify({ version: 1, entries }), 'utf8'); }

async function readPredecessors(tx, localProfileId) {
  await tx.readInboxActivityHead({ profileId: localProfileId });
  const raw = await tx.getState(predecessorNamespace, localProfileId);
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > maxRecordBytes) throw predecessorInvalid();
    const data = JSON.parse(raw.toString('utf8'));
    if (data.version !== 1 || !Array.isArray(data.entries) || !data.entries.length || data.entries.length > maxEntries) throw predecessorInvalid();
    const entries = data.entries.map(item => normalizePredecessor(localProfileId, item));
    canonical = encodePredecessors(entries);
    if (!raw.equals(canonical) || entries.some((item, index) => index > 0 && entries[index - 1].entry.digest >= item.entry.digest)) throw predecessorInvalid();
    return entries;
  } catch { throw predecessorInvalid(); }
  finally { if (Buffer.isBuffer(raw)) raw.fill(0); canonical?.fill(0); }
}

async function writePredecessors(tx, localProfileId, entries) {
  const raw = encodePredecessors(entries.map(item => normalizePredecessor(localProfileId, item)));
  try {
    if (entries.length > maxEntries || raw.length > maxRecordBytes) throw predecessorInvalid();
    await tx.putState(predecessorNamespace, localProfileId, raw);
  } finally { raw.fill(0); }
}

// Call only from the same protected writer as the authenticated active route.
// Pair state is checked there, before the ordinary consent index may prune it.
async function captureFriendsReauthPredecessorFromTransaction(tx, { localProfileId, digest, nowMs, pairStore }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest) || typeof pairStore?.readPairFromTransaction !== 'function') throw new TypeError('Invalid Friends predecessor capture');
  const entry = (await readEntries(tx, localProfileId)).find(item => item.digest === digest);
  if (!canReadDirect(entry, nowMs) || !entry.active || entry.active.expiresAtMs <= nowMs ||
      entry.direct.context.expiresAtMs <= nowMs) return false;
  const pair = (await pairStore.readPairFromTransaction(tx, localProfileId, entry.peerProfileId))?.pair;
  const episodeId = pair && acceptedFriendsEpisode(pair, localProfileId, entry.peerProfileId);
  if (!episodeId || pair.revision !== entry.direct.context.pairRevision ||
      pair.friendSinceMs !== entry.direct.context.friendSinceMs ||
      (entry.direct.context.episodeId !== undefined && entry.direct.context.episodeId !== episodeId)) return false;
  const stored = await readPredecessors(tx, localProfileId);
  const existing = stored.find(item => item.entry.digest === digest);
  if (existing) return existing.state === 'captured' && existing.episodeId === episodeId &&
    JSON.stringify(existing.entry) === JSON.stringify(entry);
  if (stored.length >= maxEntries) return false;
  stored.push(normalizePredecessor(localProfileId, { entry, episodeId, pairRevision: pair.revision,
    capturedAtMs: nowMs, state: 'captured' }));
  stored.sort((a, b) => a.entry.digest < b.entry.digest ? -1 : 1);
  await writePredecessors(tx, localProfileId, stored);
  return true;
}

async function readFriendsReauthPredecessorFromTransaction(tx, { localProfileId, digest, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest)) throw new TypeError('Invalid Friends predecessor digest');
  const item = (await readPredecessors(tx, localProfileId)).find(value => value.entry.digest === digest);
  return item?.state === 'captured' ? structuredClone(item) : null;
}

async function revokePredecessors(tx, { localProfileId, peerProfileId, localDeviceId, routeBinding, digest, nowMs }) {
  const entries = await readPredecessors(tx, localProfileId);
  let changed = false;
  for (const item of entries) {
    const entry = item.entry;
    if (item.state === 'captured' && (digest === undefined || entry.digest === digest) &&
        (peerProfileId === undefined || entry.peerProfileId === peerProfileId) &&
        (localDeviceId === undefined || (entry.localDeviceId === localDeviceId && JSON.stringify(entry.route) === routeBinding))) {
      item.state = 'revoked';
      item.revokedAtMs = nowMs;
      changed = true;
    }
  }
  if (changed) await writePredecessors(tx, localProfileId, entries);
}

async function readEntries(tx, localProfileId) {
  await tx.readInboxActivityHead({ profileId: localProfileId });
  const raw = await tx.getState(namespace, localProfileId);
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > maxRecordBytes) throw invalid();
    const input = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(input?.entries) || input.entries.length === 0 || input.entries.length > maxEntries) throw invalid();
    const entries = input.entries.map(entry => normalizeEntry(localProfileId, entry));
    canonical = encode(entries);
    if (!raw.equals(canonical) || entries.some((entry, index) => index > 0 && entries[index - 1].digest >= entry.digest)) throw invalid();
    return entries;
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

async function writeEntries(tx, localProfileId, entries) {
  if (entries.length === 0) return tx.removeState(namespace, localProfileId);
  const raw = encode(entries.map(entry => normalizeEntry(localProfileId, entry)));
  try {
    if (entries.length > maxEntries || raw.length > maxRecordBytes) throw invalid();
    await tx.putState(namespace, localProfileId, raw);
  } finally { raw.fill(0); }
}

function pendingItem({ offerRequestId: _offerRequestId, pending: _pending, direct: _direct,
  active: _active, retired: _retired, refreshOf: _refreshOf, receiptOriginDigest: _receiptOriginDigest,
  challengeExpiresAtMs: _challengeExpiresAtMs, superseded: _superseded, ...item }) {
  return Object.freeze(item);
}

// The confirmation worker records the exact offer in its writer immediately
// before handoff. A lost confirmation reply must leave revocation possible.
async function trackFriendsConsentFromTransaction(tx, { localProfileId, job, digest, routeExpiresAtMs, nowMs, direct }) {
  checkScope(localProfileId, nowMs);
  if (!job || (job.localProfileId !== undefined && job.localProfileId !== localProfileId)) return false;
  const entry = normalizeEntry(localProfileId, { localProfileId, localDeviceId: job.localDeviceId,
    peerProfileId: job.peerProfileId, peerDeviceId: job.peerDeviceId, route: job.route, digest, routeExpiresAtMs,
    offerRequestId: job.requestId, pending: false, direct });
  if (entry.direct) {
    const context = normalizeContext(entry, { localProfileId, ...job });
    if (entry.direct.binding !== directBinding(context, entry.direct.bootstrapRole) ||
        nowMs < context.friendSinceMs || nowMs >= context.expiresAtMs) return false;
  }
  const stored = await readEntries(tx, localProfileId);
  const entries = stored.filter(item => item.routeExpiresAtMs > nowMs);
  const existing = stored.find(item => item.digest === entry.digest);
  // A contradictory expiry must never extend an already authenticated offer.
  const same = existing && !existing.pending && !existing.retired && !existing.refreshOf && existing.offerRequestId === entry.offerRequestId &&
    JSON.stringify(pendingItem(existing)) === JSON.stringify(pendingItem(entry));
  const enrich = same && existing.direct === undefined && entry.direct !== undefined;
  const tracked = routeExpiresAtMs > nowMs && (existing ? same && (enrich ||
    JSON.stringify(existing.direct) === JSON.stringify(entry.direct)) : entries.length < maxEntries);
  if (tracked && enrich) existing.direct = entry.direct;
  if (tracked && !existing) {
    entries.push(entry);
    entries.sort((left, right) => left.digest < right.digest ? -1 : 1);
  }
  if (entries.length !== stored.length || (tracked && (enrich || !existing))) await writeEntries(tx, localProfileId, entries);
  return tracked === true;
}

// A relationship change closes all offers for the peer. A selection change
// supplies the exact previous route and local device from its writer.
async function queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId, peerProfileId, localDeviceId, route, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(peerProfileId) || peerProfileId === localProfileId) throw new TypeError('Invalid Friends consent revocation peer');
  const scoped = localDeviceId !== undefined || route !== undefined;
  const previous = scoped ? readPrivateContactCardRoutes([route])?.[0] : null;
  if (scoped && (!isId(localDeviceId) || !previous || !isId(previous.generationId))) {
    throw new TypeError('Invalid Friends consent revocation route or device');
  }
  const routeBinding = scoped ? JSON.stringify(previous) : null;
  const stored = await readEntries(tx, localProfileId);
  const entries = stored.filter(item => item.routeExpiresAtMs > nowMs);
  let queued = 0;
  for (const entry of entries) {
    if (entry.peerProfileId === peerProfileId && !entry.pending &&
        (!scoped || (entry.localDeviceId === localDeviceId && JSON.stringify(entry.route) === routeBinding))) {
      entry.pending = true;
      queued++;
    }
  }
  if (queued || entries.length !== stored.length) await writeEntries(tx, localProfileId, entries);
  await revokePredecessors(tx, { localProfileId, peerProfileId, localDeviceId,
    routeBinding, nowMs });
  return queued;
}

async function listFriendsConsentRevocations({ storage, localProfileId, nowMs }) {
  checkScope(localProfileId, nowMs);
  return storage.transaction(async tx => {
    const stored = await readEntries(tx, localProfileId);
    const entries = stored.filter(item => item.routeExpiresAtMs > nowMs);
    if (entries.length !== stored.length) await writeEntries(tx, localProfileId, entries);
    return entries.filter(item => item.pending).map(pendingItem);
  });
}

async function readFriendsConsentRevocationFromTransaction(tx, { localProfileId, digest, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest)) throw new TypeError('Invalid Friends consent revocation digest');
  const entry = (await readEntries(tx, localProfileId)).find(item => item.digest === digest);
  return entry?.pending && entry.routeExpiresAtMs > nowMs ? pendingItem(entry) : null;
}

// A worker recovering a dispatched confirmation may only use the existing
// tracked offer. A settled revocation must not become a fresh registration.
async function readFriendsTrackedConsentFromTransaction(tx, { localProfileId, digest, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest)) throw new TypeError('Invalid Friends tracked consent digest');
  const entry = (await readEntries(tx, localProfileId)).find(item => item.digest === digest);
  return entry && entry.routeExpiresAtMs > nowMs && !entry.pending && !entry.retired && !entry.superseded && !entry.refreshOf
    ? Object.freeze({ ...pendingItem(entry), offerRequestId: entry.offerRequestId }) : null;
}

// Only the caller that received a matching authenticated ACK may settle it.
async function settleFriendsConsentRevocationFromTransaction(tx, { localProfileId, digest, requestId, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest) || !isId(requestId)) throw new TypeError('Invalid Friends consent revocation acknowledgement');
  const stored = await readEntries(tx, localProfileId);
  let settled = false;
  const entries = stored.filter(entry => {
    if (entry.routeExpiresAtMs <= nowMs) return false;
    if (entry.pending && entry.digest === digest && entry.requestId === requestId) {
      settled = true;
      return false;
    }
    return true;
  });
  if (entries.length !== stored.length) await writeEntries(tx, localProfileId, entries);
  return settled;
}

function hasDirectContext(entry, nowMs) {
  return entry?.direct && !entry.pending && entry.routeExpiresAtMs > nowMs &&
    entry.direct.context.friendSinceMs <= nowMs &&
    (entry.direct.context.kind !== 'sibling' || entry.direct.context.expiresAtMs > nowMs) &&
    (!entry.active || entry.active.observedAtMs <= nowMs);
}

function canReadDirect(entry, nowMs) {
  return hasDirectContext(entry, nowMs) && !entry.retired && !entry.superseded && (!entry.refreshOf || entry.active);
}

function directItem(entry, nowMs, includeHistoricalActive = false) {
  const { direct, active, refreshOf, receiptOriginDigest, challengeExpiresAtMs } = entry;
  return Object.freeze({ ...pendingItem(entry), direct,
    ...(active && (includeHistoricalActive || active.expiresAtMs > nowMs) && { active }),
    ...(refreshOf && { refreshOf, receiptOriginDigest, challengeExpiresAtMs }) });
}

function canRefreshAnchor(entry, nowMs) {
  return hasDirectContext(entry, nowMs) && entry.active && !entry.superseded;
}

function sameRefreshBinding(entry, anchor) {
  const { grantId, grantRevision } = entry.direct.authority;
  return entry.direct.binding === anchor.direct.binding && entry.direct.pin === anchor.direct.pin &&
    grantId === anchor.direct.authority.grantId && grantRevision === anchor.direct.authority.grantRevision;
}

async function listFriendsConsentRefreshAnchorsFromTransaction(tx, { localProfileId, nowMs }) {
  checkScope(localProfileId, nowMs);
  return (await readEntries(tx, localProfileId)).filter(entry => canRefreshAnchor(entry, nowMs))
    .map(entry => directItem(entry, nowMs, true));
}

async function readFriendsConsentRefreshAnchorFromTransaction(tx, { localProfileId, digest, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest)) throw new TypeError('Invalid Friends consent refresh anchor');
  const entry = (await readEntries(tx, localProfileId)).find(item => item.digest === digest);
  return canRefreshAnchor(entry, nowMs) ? directItem(entry, nowMs, true) : null;
}

function findRefreshProposal(entries, anchor, nowMs, digest) {
  if (!canRefreshAnchor(anchor, nowMs)) return null;
  return entries.find(entry => (digest === undefined || entry.digest === digest) && entry.refreshOf === anchor.digest &&
    !entry.active && !entry.superseded && hasDirectContext(entry, nowMs) && sameRefreshBinding(entry, anchor)) ?? null;
}

async function findFriendsConsentRefreshProposalFromTransaction(tx, { localProfileId, anchorDigest, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(anchorDigest)) throw new TypeError('Invalid Friends consent refresh anchor');
  const entries = await readEntries(tx, localProfileId);
  const anchor = entries.find(item => item.digest === anchorDigest);
  const proposal = findRefreshProposal(entries, anchor, nowMs);
  return proposal ? directItem(proposal, nowMs) : null;
}

async function readFriendsConsentRefreshProposalFromTransaction(tx, { localProfileId, anchorDigest, digest, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest) || !isId(anchorDigest) || digest === anchorDigest) throw new TypeError('Invalid Friends consent refresh proposal');
  const entries = await readEntries(tx, localProfileId);
  const anchor = entries.find(item => item.digest === anchorDigest);
  const proposal = findRefreshProposal(entries, anchor, nowMs, digest);
  return proposal ? directItem(proposal, nowMs) : null;
}

async function stageFriendsConsentRefreshFromTransaction(tx, {
  localProfileId, anchorDigest, digest, authority, challengeExpiresAtMs, routeExpiresAtMs, nowMs,
}) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest) || !isId(anchorDigest) || digest === anchorDigest || !isTime(challengeExpiresAtMs) ||
      !isTime(routeExpiresAtMs) || challengeExpiresAtMs >= routeExpiresAtMs) throw new TypeError('Invalid Friends consent refresh terms');
  if (!authority || !validRelayPublicationGrant(authority.grantId) || !isTime(authority.grantRevision) ||
      ![authority.localRosterHead, authority.peerRosterHead].every(isId)) throw new TypeError('Invalid Friends consent refresh authority');
  const stored = await readEntries(tx, localProfileId);
  const anchor = stored.find(item => item.digest === anchorDigest);
  if (!canRefreshAnchor(anchor, nowMs) || routeExpiresAtMs <= nowMs || routeExpiresAtMs > anchor.routeExpiresAtMs) return false;
  const oldAuthority = anchor.direct.authority;
  if (authority.grantId !== oldAuthority.grantId || authority.grantRevision !== oldAuthority.grantRevision ||
      (authority.localRosterHead === oldAuthority.localRosterHead && authority.peerRosterHead === oldAuthority.peerRosterHead)) return false;
  const entry = normalizeEntry(localProfileId, {
    ...anchor, digest, routeExpiresAtMs, direct: { ...anchor.direct, authority }, active: undefined, retired: undefined,
    refreshOf: anchorDigest, receiptOriginDigest: anchor.receiptOriginDigest ?? anchorDigest, challengeExpiresAtMs,
  });
  const existing = stored.find(item => item.digest === digest);
  if (existing) return !existing.pending && !existing.superseded && JSON.stringify(existing) === JSON.stringify(entry);

  const previous = stored.find(item => item.refreshOf === anchorDigest && !item.active && !item.superseded);
  if (previous && (previous.pending || previous.challengeExpiresAtMs > nowMs || previous.challengeExpiresAtMs >= challengeExpiresAtMs)) return false;
  const entries = stored.filter(item => item.routeExpiresAtMs > nowMs);
  if (entries.length >= maxEntries) return false;
  // The expired proposal cannot activate after its replacement. Keep its
  // exact identifier available for relationship or route revocation.
  if (previous) previous.superseded = true;
  entries.push(entry);
  entries.sort((left, right) => left.digest < right.digest ? -1 : 1);
  await writeEntries(tx, localProfileId, entries);
  return true;
}

async function completeFriendsConsentRefreshFromTransaction(tx, {
  localProfileId, anchorDigest, digest, sendRevision, receiveRevision, expiresAtMs, nowMs,
}, historical) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest) || !isId(anchorDigest) || digest === anchorDigest) throw new TypeError('Invalid Friends consent refresh activation');
  const entries = await readEntries(tx, localProfileId);
  const existing = entries.find(item => item.digest === digest);
  if (existing?.active) {
    const matchesState = historical ? canRefreshAnchor(existing, nowMs) && existing.retired &&
      existing.routeExpiresAtMs === expiresAtMs : canReadDirect(existing, nowMs);
    return matchesState && existing.refreshOf === anchorDigest && existing.active.sendRevision === sendRevision &&
      existing.active.receiveRevision === receiveRevision && existing.active.expiresAtMs === expiresAtMs && expiresAtMs > nowMs;
  }
  const anchor = entries.find(item => item.digest === anchorDigest);
  const proposal = findRefreshProposal(entries, anchor, nowMs, digest);
  if (!proposal || (historical && proposal.routeExpiresAtMs !== expiresAtMs) ||
      sendRevision !== anchor.active.sendRevision + 1 || receiveRevision !== anchor.active.receiveRevision + 1) return false;
  const active = normalizeActive(proposal, { sendRevision, receiveRevision, expiresAtMs, observedAtMs: nowMs });
  if (!active) return false;
  anchor.retired = true;
  anchor.superseded = true;
  proposal.active = active;
  if (historical) proposal.retired = true;
  await writeEntries(tx, localProfileId, entries);
  return true;
}

function activateFriendsConsentRefreshFromTransaction(tx, input) {
  return completeFriendsConsentRefreshFromTransaction(tx, input, false);
}

// An authenticated completion may have been missed before another roster
// change. Keep its revisions as the next anchor with delivery still retired.
function rememberHistoricalFriendsConsentRefreshFromTransaction(tx, {
  localProfileId, anchorDigest, digest, sendRevision, receiveRevision, routeExpiresAtMs, nowMs,
}) {
  return completeFriendsConsentRefreshFromTransaction(tx, {
    localProfileId, anchorDigest, digest, sendRevision, receiveRevision, expiresAtMs: routeExpiresAtMs, nowMs,
  }, true);
}

async function readFriendsConsentReceiptOriginFromTransaction(tx, { localProfileId, digest, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest)) throw new TypeError('Invalid Friends consent receipt digest');
  const entries = await readEntries(tx, localProfileId);
  const current = entries.find(item => item.digest === digest);
  if (!canReadDirect(current, nowMs) || !current.refreshOf || !(current.active?.expiresAtMs > nowMs)) return null;
  const original = entries.find(item => item.digest === current.receiptOriginDigest);
  return hasDirectContext(original, nowMs) && original.retired && original.superseded && !original.refreshOf &&
    sameRefreshBinding(current, original) ? directItem(original, nowMs, true) : null;
}

async function readFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest)) throw new TypeError('Invalid Friends direct consent digest');
  const entry = (await readEntries(tx, localProfileId)).find(item => item.digest === digest);
  return canReadDirect(entry, nowMs) ? directItem(entry, nowMs) : null;
}

async function listFriendsDirectRoutesFromTransaction(tx, { localProfileId, nowMs }) {
  checkScope(localProfileId, nowMs);
  return (await readEntries(tx, localProfileId)).filter(entry => canReadDirect(entry, nowMs)).map(entry => directItem(entry, nowMs));
}

async function listFriendsDirectRoutes({ storage, ...scope }) {
  return storage.transaction(tx => listFriendsDirectRoutesFromTransaction(tx, scope));
}

async function noteFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, binding, sendRevision,
  receiveRevision, expiresAtMs, observedAtMs, messageDeadlineMs, attachmentDeadlineMs }) {
  checkScope(localProfileId, observedAtMs);
  if (!isId(digest) || !isId(binding)) throw new TypeError('Invalid Friends direct consent binding');
  const entries = await readEntries(tx, localProfileId);
  const entry = entries.find(item => item.digest === digest);
  if (!canReadDirect(entry, observedAtMs) || entry.direct.binding !== binding) return false;
  const active = normalizeActive(entry, { sendRevision, receiveRevision, expiresAtMs, observedAtMs,
    messageDeadlineMs, attachmentDeadlineMs });
  if (!active) return false;
  const previous = entry.active;
  if (previous) {
    if (previous.sendRevision !== sendRevision || previous.receiveRevision !== receiveRevision ||
        expiresAtMs > previous.expiresAtMs) return false;
  }
  if (!previous || observedAtMs !== previous.observedAtMs || expiresAtMs !== previous.expiresAtMs ||
      messageDeadlineMs !== previous.messageDeadlineMs || attachmentDeadlineMs !== previous.attachmentDeadlineMs) {
    entry.active = active;
    await writeEntries(tx, localProfileId, entries);
  }
  await consumeSiblingIntentFromTransaction(tx, entry, active);
  return true;
}

// Only an authenticated inactive reply can retire a route with recorded active
// consent. Keep the tombstone alongside the offer so it cannot be reactivated.
async function retireFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, binding, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest) || !isId(binding)) throw new TypeError('Invalid Friends direct consent binding');
  const entries = await readEntries(tx, localProfileId);
  const entry = entries.find(item => item.digest === digest);
  if (!canReadDirect(entry, nowMs) || !entry.active || entry.direct.binding !== binding) return false;
  entry.retired = true;
  await writeEntries(tx, localProfileId, entries);
  await revokePredecessors(tx, { localProfileId, digest, nowMs });
  return true;
}

module.exports = { maxFriendsDirectRoutes: maxEntries, acceptedConsentBinding, siblingConsentBinding, trackFriendsConsentFromTransaction, queueFriendsConsentRevocationsFromTransaction,
  listFriendsConsentRevocations, readFriendsConsentRevocationFromTransaction, readFriendsTrackedConsentFromTransaction, settleFriendsConsentRevocationFromTransaction,
  noteFriendsDirectRouteFromTransaction, readFriendsDirectRouteFromTransaction, listFriendsDirectRoutes, listFriendsDirectRoutesFromTransaction,
  retireFriendsDirectRouteFromTransaction, listFriendsConsentRefreshAnchorsFromTransaction,
  readFriendsConsentRefreshAnchorFromTransaction, readFriendsConsentRefreshProposalFromTransaction,
  stageFriendsConsentRefreshFromTransaction, activateFriendsConsentRefreshFromTransaction,
  findFriendsConsentRefreshProposalFromTransaction, rememberHistoricalFriendsConsentRefreshFromTransaction,
  readFriendsConsentReceiptOriginFromTransaction, captureFriendsReauthPredecessorFromTransaction,
  readFriendsReauthPredecessorFromTransaction };
