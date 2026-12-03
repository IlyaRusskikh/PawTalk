'use strict';

const { openRelayMailbox, readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { firstContactReturnBinding } = require('./friends-first-contact-return.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');

const directScopes = 4 | 8;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const routeFields = ['origin', 'tlsFingerprint', 'relayId', 'generationId'];
const locatorFields = ['direction', 'localProfileId', 'localDeviceId', 'peerProfileId', 'peerDeviceId', 'requestId', 'requestDigest'];

function exactLocator(locator, job, binding) {
  return locator?.temporaryRoom && locator.route === undefined &&
    Object.entries(binding).every(([field, value]) => locator.temporaryRoom[field] === value) &&
    locatorFields.every(field => locator[field] === job[field]) &&
    friendsProfileIdForRoot(locator.peerRoot) === job.peerProfileId && firstContactReturnBinding(locator) === job.returnBinding;
}

// The worker supplies the exact current protected entry and a pure local
// transaction check. This adapter obtains only the scoped room's mailbox and
// owns the current admission, both roster fences and TLS handoff.
function createNativeTemporaryFriendsConsent({ identity, devices, rosters, membership, clock = Date.now, openTLS,
  acquireRoom = acquireTemporaryRoomRoute, openMailbox = openRelayMailbox }) {
  async function acquire({ storage, entry, locator, signal, requireCurrent, operation, verifyEntry, localOnly = false,
    requireRecordedRosterHeads = false } = {}) {
    if (!membership || typeof storage?.transaction !== 'function' || !(signal instanceof AbortSignal) ||
        typeof requireCurrent !== 'function' || typeof verifyEntry !== 'function' ||
        !['issue', 'confirm', 'lookup', 'refresh', 'revoke'].includes(operation) || typeof localOnly !== 'boolean' ||
        typeof requireRecordedRosterHeads !== 'boolean') return null;
    const binding = readTemporaryIncomingRoom(entry?.binding);
    const job = entry?.job;
    if (!binding || entry.revoked === true || !job ||
        ![job.localProfileId, job.localDeviceId, job.peerProfileId, job.peerDeviceId, job.requestId, job.requestDigest, job.returnBinding].every(isId) ||
        job.localProfileId === job.peerProfileId || !['incoming', 'outgoing'].includes(job.direction)) return null;
    const revoke = operation === 'revoke';
    const refresh = operation === 'refresh';
    if ((!revoke || locator != null) && !exactLocator(locator, job, binding)) return null;
    const { offer, active } = entry;
    if ((localOnly && (operation !== 'lookup' || !active)) || (refresh && !active)) return null;
    const recordedHeads = requireRecordedRosterHeads ? entry.rosterHeads : null;
    if (requireRecordedRosterHeads && (operation !== 'lookup' || !active ||
        ![recordedHeads?.localRosterHead, recordedHeads?.peerRosterHead].every(isId))) return null;
    if (operation !== 'issue' && (!isId(offer?.digest) || !isTime(offer.routeExpiresAtMs))) return null;
    let expiresAtMs = revoke ? offer.routeExpiresAtMs : (operation === 'lookup' || refresh) && active ? active.expiresAtMs : job.expiresAtMs;
    if (!isTime(expiresAtMs)) return null;

    let observedAt = 0;
    let released = false;
    let lease;
    let mailbox;
    let handedOff = false;
    function readTime() {
      if (released || signal.aborted || requireCurrent() !== true || (lease && lease.signal.aborted)) return null;
      const at = clock();
      if (!isTime(at) || at < observedAt || at >= expiresAtMs) return null;
      observedAt = at;
      return at;
    }
    function release() {
      if (released) return;
      released = true;
      try { mailbox?.close(); } finally { lease?.release(); }
    }

    try {
      const at = readTime();
      if (at === null || await storage.transaction(verifyEntry) !== true || readTime() === null) return null;
      const { localProfileId: profileId, localDeviceId: deviceId, peerDeviceId } = job;
      let peer;
      let peerScope;
      let peerDeviceCount;
      if (!revoke) {
        const scope = { localProfileId: profileId, pinnedRoot: locator.peerRoot, deviceId: peerDeviceId };
        const proof = await rosters.readStoredProof({ ...scope, nowMs: at });
        if (!proof) return null;
        peerScope = { ...scope, proof };
        peer = await rosters.readCurrentDevice({ ...peerScope, nowMs: at });
        if (!peer || !isId(peer.rosterHead) || !isTime(peer.expiresAtMs)) return null;
        if (recordedHeads && recordedHeads.peerRosterHead !== peer.rosterHead) return null;
        peerDeviceCount = proof.record?.devices?.length;
        expiresAtMs = Math.min(expiresAtMs, peer.expiresAtMs);
      }
      const { serverId, authorityId, relayId, generationId } = binding;
      lease = await acquireRoom({ serverId, expected: { authorityId, relayId, generationId }, profileId, deviceId,
        identity, devices, rosters, membership, storage, clock, openTLS, signal, localOnly,
        expectedRosterHead: recordedHeads?.localRosterHead, requireCurrent: () => readTime() !== null });
      if (!lease) return null;
      const { route } = lease;
      if (lease.authorityId !== authorityId || route?.relayId !== relayId || route.generationId !== generationId ||
          lease.scope?.profileId !== profileId || lease.scope.deviceId !== deviceId || lease.scope.origin !== route.origin ||
          lease.scope.fingerprint !== route.tlsFingerprint || !(lease.signal instanceof AbortSignal) || !isTime(lease.expiresAtMs)) return null;
      if (recordedHeads && recordedHeads.localRosterHead !== lease.rosterHead) return null;
      expiresAtMs = Math.min(expiresAtMs, lease.expiresAtMs);
      const live = () => readTime() !== null && lease.requireCurrent() === true;
      if (!live()) return null;
      const rosterHeads = peer && Object.freeze({ localRosterHead: lease.rosterHead, peerRosterHead: peer.rosterHead });

      if (refresh && entry.rosterHeads && (entry.rosterHeads.localRosterHead !== rosterHeads.localRosterHead ||
          entry.rosterHeads.peerRosterHead !== rosterHeads.peerRosterHead)) {
        const [root, local] = await Promise.all([identity.get(), devices.get(profileId)]);
        if (root?.profileId !== profileId || local?.profileId !== profileId || local.deviceId !== deviceId ||
            typeof rosters.readRetainedDevice !== 'function' || !live()) return null;
        const [retainedLocal, retainedPeer] = await Promise.all([
          rosters.readRetainedDevice({ localProfileId: profileId, pinnedRoot: root.profileKey, deviceId,
            previousHead: entry.rosterHeads.localRosterHead, currentHead: rosterHeads.localRosterHead, nowMs: readTime() }),
          rosters.readRetainedDevice({ localProfileId: profileId, pinnedRoot: locator.peerRoot, deviceId: peerDeviceId,
            previousHead: entry.rosterHeads.peerRosterHead, currentHead: rosterHeads.peerRosterHead, nowMs: readTime() }),
        ]);
        if (!retainedLocal || !retainedPeer || retainedLocal.deviceKey !== local.deviceKey ||
            retainedPeer.deviceKey !== peer.deviceKey || !live()) return null;
      }

      function withCurrent(work) {
        if (typeof work !== 'function' || !live()) return null;
        return lease.withAuthority(localCurrent => {
          const checkedAt = readTime();
          if (checkedAt === null || !localCurrent()) return null;
          const fenced = async () => {
            let open = true;
            const current = () => open && live() && localCurrent();
            try {
              if (!current() || await storage.transaction(verifyEntry) !== true || !current()) return null;
              const result = await work(current);
              return current() ? result : null;
            } finally { open = false; }
          };
          return revoke ? fenced() : rosters.useCurrentDevice({ ...peerScope, nowMs: checkedAt }, checked =>
            checked.rosterHead === peer.rosterHead && checked.deviceKey === peer.deviceKey ? fenced() : null);
        });
      }

      const verified = { route, signal: lease.signal, expiresAtMs, requireCurrent: live, withCurrent, release,
        ...(!revoke && { peerDeviceCount, rosterHeads }) };
      if (localOnly) {
        if (await withCurrent(() => true) !== true) return null;
        handedOff = true;
        return Object.freeze(verified);
      }

      mailbox = await openMailbox({ origin: route.origin, signal: lease.signal, openTLS: lease.openTLS,
        expected: { profileId, deviceId, relayId, generationId, fingerprint: route.tlsFingerprint, rosterHead: lease.rosterHead, scopes: directScopes },
        signChallenge: lease.signChallenge, withHandshakeSend: start => withCurrent(current => { if (current()) start(); }),
      });
      if (!live() || !mailbox.supportsDirectConsent || (operation === 'issue' && !mailbox.supportsDirectConsentIssue) ||
          !['send', 'receive'].every(direction => {
            const authenticated = readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, direction);
            return routeFields.every(field => authenticated[field] === route[field]);
          })) return null;
      handedOff = true;
      return Object.freeze({ ...verified, mailbox, ...(!revoke && { rosterDiscovery: Object.freeze({
        knownRevision: peerScope.proof.record?.revision,
        knownHead: peer.rosterHead,
        matches({ roster, chain }) {
          const at = readTime();
          if (at === null || !live() || roster?.root !== locator.peerRoot || chain?.length !== 0) return false;
          const device = readSignedRosterDevice({ pinnedRoot: locator.peerRoot, proof: roster, deviceId: peerDeviceId, nowMs: at });
          return device?.rosterHead === peer.rosterHead && device.deviceKey === peer.deviceKey;
        },
        observe({ roster, chain }) {
          // Observing a new peer checkpoint must never try to acquire its
          // writer while still holding the old peer roster lock.
          return lease.withAuthority(async current => {
            const at = readTime();
            if (at === null || !current() || !live() || roster?.root !== locator.peerRoot || !Array.isArray(chain) ||
                typeof rosters.observeChain !== 'function') return false;
            const device = readSignedRosterDevice({ pinnedRoot: locator.peerRoot, proof: roster, deviceId: peerDeviceId, nowMs: at });
            if (!device || device.rosterHead === peer.rosterHead || device.deviceKey !== peer.deviceKey) return false;
            const result = await rosters.observeChain({ localProfileId: profileId, pinnedRoot: locator.peerRoot, proof: roster, chain, nowMs: at,
              retainedDevice: { deviceId: peerDeviceId, deviceKey: peer.deviceKey },
              withCommit: persist => storage.transaction(async tx => {
                if (!current() || !live() || await verifyEntry(tx) !== true || !current() || !live()) return false;
                return persist();
              }),
            });
            return result.decision === 'accepted' && current() && live();
          });
        },
      }) }) });
    } finally {
      if (!handedOff) release();
    }
  }

  return Object.freeze({ acquire, acquireRefresh: input => acquire({ ...input, operation: 'refresh' }) });
}

module.exports = { createNativeTemporaryFriendsConsent };
