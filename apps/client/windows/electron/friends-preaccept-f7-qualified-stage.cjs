'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { stageF7PreacceptFanout } = require('./friends-preaccept-f7-fanout-planner.cjs');
const { verifyF7HolderAudience } = require('./friends-preaccept-f7-holder-lease.cjs');
const { readCompleteF7HolderLocatorsFromTransaction } =
  require('./friends-preaccept-holder-locators-v7.cjs');

const namespace = 'friends-f7-lease-intent-v1';
const maxIntentBytes = 8192;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const keyFor = (scope, logicalId) => createHash('sha256')
  .update('pawtalk-friends-preaccept-f7-lease-intent-v1\0')
  .update(JSON.stringify([scope.localProfileId, scope.localDeviceId, scope.peerProfileId,
    scope.requestId, scope.relayId, scope.generationId, logicalId])).digest('hex');

// Store bearer and nonce before any network call. An ambiguous issue response
// can only retry this exact protected intent; it never creates another set.
async function protectedLeaseIntent(storage, scope, logicalId, locators, expiresAtMs, requestExpiry, nowMs, originalHead) {
  return storage.transaction(async tx => {
    const key = keyFor(scope, logicalId);
    const raw = await tx.getState(namespace, key);
    if (raw !== null) {
      try {
        if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > maxIntentBytes) return null;
        const saved = JSON.parse(raw.toString('utf8'));
        if (!exact(saved, ['version', 'expiresAtMs', 'originalHead', 'holders']) || saved.version !== 1 ||
            !exact(saved.originalHead, ['revision', 'operation', 'digest']) ||
            !Number.isSafeInteger(saved.originalHead.revision) ||
            !hex(saved.originalHead.operation) || !hex(saved.originalHead.digest) ||
            !Number.isSafeInteger(saved.expiresAtMs) || saved.expiresAtMs <= nowMs ||
            saved.expiresAtMs > requestExpiry || !Array.isArray(saved.holders) ||
            saved.holders.length !== locators.length ||
            saved.holders.some((holder, index) => !exact(holder,
              ['recipientDeviceId', 'opaqueBearer', 'clientNonce']) ||
              holder.recipientDeviceId !== locators[index].deviceId ||
              !hex(holder.clientNonce) || !/^[A-Za-z0-9_-]{43}$/.test(holder.opaqueBearer)) ||
            !raw.equals(Buffer.from(JSON.stringify(saved)))) return null;
        return saved;
      } catch { return null; }
      finally { raw.fill(0); }
    }
    const intent = { version: 1, expiresAtMs, originalHead,
      holders: locators.map(locator => ({ recipientDeviceId: locator.deviceId,
        opaqueBearer: randomBytes(32).toString('base64url'),
        clientNonce: randomBytes(32).toString('hex') })) };
    const bytes = Buffer.from(JSON.stringify(intent));
    try {
      if (bytes.length > maxIntentBytes) return null;
      await tx.insertState(namespace, key, bytes);
      return intent;
    } finally { bytes.fill(0); }
  });
}

// Isolated protected caller. No production entry point invokes this function.
// readVerifiedHostBasis must verify signed Host evidence and the independent
// checkpoint. verifyPostCommit must verify the successor Host head and all
// exact markers after SQLite commits. Neither check can be inferred locally.
async function stageQualifiedF7PreacceptFanout({ storage, mailbox, scope, request,
  record, logicalId, kind, proof, pinnedPublicKey, readVerifiedHostBasis,
  verifyPostCommit, requireProtectedRequest, commitLocalEvent, sealPacket,
  requireCurrent, now = Date.now, newId }) {
  if (!hex(logicalId) || logicalId === '0'.repeat(64) ||
      typeof storage?.transaction !== 'function' ||
      typeof mailbox?.issueFriendDecisionV7HolderCapabilities !== 'function' ||
      mailbox.supportsDecisionV7HolderLease !== true ||
      !Buffer.isBuffer(pinnedPublicKey) || pinnedPublicKey.length !== 32 ||
      typeof readVerifiedHostBasis !== 'function' || typeof verifyPostCommit !== 'function' ||
      typeof requireCurrent !== 'function' || !requireCurrent()) return { status: 'unavailable' };
  const started = now();
  const basis = await readVerifiedHostBasis({ scope, request, record, nowMs: started });
  if (basis?.status !== 'verified' || basis.decision?.requesterId !== scope.localProfileId ||
      basis.decision?.requestId !== scope.requestId ||
      basis.decision?.friendRequestDigest !== request.requestDigest ||
      basis.decision?.recipientId !== scope.peerProfileId) return { status: 'unavailable' };
  let issued, locators;
  let committedHead;
  const initialLocators = await storage.transaction(tx => readCompleteF7HolderLocatorsFromTransaction(tx,
    { request, record, nowMs: started }));
  if (!initialLocators) return { status: 'unavailable' };
  const intent = await protectedLeaseIntent(storage, scope, logicalId, initialLocators,
    Math.min(request.expiresAtMs, started + 900000), request.expiresAtMs, started, basis.head);
  if (!intent) return { status: 'unavailable' };
  const replayBasis = basis.head?.revision === intent.originalHead.revision + 1;
  if (!replayBasis && JSON.stringify(basis.head) !== JSON.stringify(intent.originalHead))
    return { status: 'unavailable' };
  const expiry = intent.expiresAtMs;
  return stageF7PreacceptFanout({ storage, scope, request, record, logicalId, kind, proof,
    requireProtectedRequest, commitLocalEvent, sealPacket, requireCurrent, now, newId,
    transportExpiresAtMs: expiry,
    async acquireHolderLeases(input) {
      locators = input.locators;
      if (locators.length !== intent.holders.length || locators.some((locator, index) =>
        locator.deviceId !== intent.holders[index].recipientDeviceId) ||
        now() - started >= 5000 || !requireCurrent()) return null;
      const response = await mailbox.issueFriendDecisionV7HolderCapabilities({
        requesterId: scope.localProfileId, requestId: scope.requestId,
        digest: request.requestDigest, decisionGenesis: record.genesis.proof,
        holderCapabilities: intent.holders, expiresAtMs: expiry },
      { beforeSend: () => { if (!requireCurrent()) throw new Error('F7 authority changed'); } });
      if (response?.status !== 'unverified' || !Array.isArray(response.leases) ||
          !exact(response.committedHead, ['revision', 'operation', 'digest']) ||
          !Number.isSafeInteger(response.committedHead.revision) ||
          response.committedHead.revision !== intent.originalHead.revision + 1 ||
          !hex(response.committedHead.operation) ||
          !hex(response.committedHead.digest)) return null;
      issued = response.leases;
      committedHead = response.committedHead;
      const audience = verifyF7HolderAudience({ entries: issued.map((lease, index) => ({
        lease, expectedHolder: { ...lease.holder,
          deviceId: locators[index].deviceId, deviceKey: locators[index].deviceKey,
          rosterHead: locators[index].rosterHead,
          signalPublicKey: locators[index].signalPublicKey },
        opaqueBearer: intent.holders[index].opaqueBearer,
        clientNonce: intent.holders[index].clientNonce })),
        expectedDeviceIds: locators.map(locator => locator.deviceId),
        pinnedPublicKey, expectedScope: basis.scope, expectedHead: intent.originalHead,
        expectedLineage: basis.lineage, expectedDecision: basis.decision, nowMs: now() });
      if (!audience || now() - started >= 5000) return null;
      if (replayBasis && (JSON.stringify(basis.head) !== JSON.stringify(committedHead) ||
          await verifyPostCommit({ scope, request, record, originalHead: intent.originalHead,
            committedHead, leases: issued, intent, nowMs: now() }) !== true)) return null;
      return locators.map((locator, index) => ({ status: 'verified',
        deviceId: locator.deviceId, deviceKey: locator.deviceKey,
        signalPublicKey: locator.signalPublicKey, route: locator.route,
        decisionEpoch: basis.decision.epoch, decisionHead: basis.decision.headDigest,
        opaqueBearer: intent.holders[index].opaqueBearer,
        expiresAtMs: issued[index].expiresAtMs,
        requireCurrent: () => requireCurrent() && now() < issued[index].expiresAtMs }));
    },
    requireHostAudience: ({ nowMs }) => issued && locators && intent && nowMs <
      Math.min(...issued.map(lease => lease.expiresAtMs)) && requireCurrent() ?
      { status: 'verified', epoch: basis.decision.epoch, head: basis.decision.headDigest,
        historicalHolderDeviceIds: locators.map(locator => locator.deviceId) } : null,
    requirePostCommitHost: () => verifyPostCommit({ scope, request, record,
      originalHead: intent.originalHead, committedHead, leases: issued, intent, nowMs: now() }) });
}

module.exports = { stageQualifiedF7PreacceptFanout, protectedLeaseIntent };
