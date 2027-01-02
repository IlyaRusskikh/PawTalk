'use strict';

const { randomInt } = require('node:crypto');
const { planDMRetry } = require('../../../../shared/dm-retry.mjs');
const { createNativeFriendsOwnDeviceBootstrapWorker, ownDeviceBootstrapRetryCap } = require('./friends-native-own-device-bootstrap.cjs');
const { isFriendsDeviceId, sameOwnDeviceRelayRoute, readOwnDeviceRelayChoice, readOwnDeviceRelayChoiceFromTransaction,
  readOwnDeviceRelayRoster, retainOwnDeviceRelayChoice, withOwnDeviceRelayRoster, acquireOwnDeviceRelayAdmission } =
  require('./friends-own-device-relay-choice.cjs');
const { readAdmittedOwnDeviceSyncPermission } = require('./friends-native-own-device-permission.cjs');
const { createFriendsOwnDeviceSyncAuthority, readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { FriendsRelayAdmissions, readCurrentFriendsRelayAdmissionRecordFromTransaction } = require('./friends-relay-admissions.cjs');
const { friendsRelayDeniedFromTransaction } = require('./friends-relay-policy.cjs');
const { acquireNativeTemporaryOwnDeviceRelay } = require('./friends-native-temporary-own-device-relay.cjs');
const { readTemporaryOwnDeviceSelection, acquireTemporaryOwnDeviceApproval, settleTemporaryOwnDeviceChoice } =
  require('./friends-temporary-own-device-choice.cjs');
const { readCurrentOwnSharedUnpinGrantFromTransaction } = require('./friends-own-shared-unpin-approval.cjs');
const { listPersistentOwnDeviceContentVotesFromTransaction } =
  require('./friends-persistent-own-device-content-votes.cjs');

const retryDelayMs = 5000;
const idleDelayMs = 30000;
const maxPassesBeforeRotation = 2;
const sameRoom = (left, right) => left === right || !!left && !!right &&
  ['serverId', 'authorityId', 'relayId', 'generationId'].every(field => left[field] === right[field]);

function createFriendsOwnDeviceRelayRuntime({ withAccess, identity, devices, rosters, api, policy,
  mayRun, presence, temporaryOwnDevice, clock = Date.now, openTLS, openWorker = createNativeFriendsOwnDeviceBootstrapWorker, queryPresencePermission }) {
  const publisherHandoff = typeof presence?.openPublisherExchange === 'function';
  const maySyncSharedUnpin = typeof policy.sharedUnpin?.authorizeEpisode === 'function';
  const maySyncContent = policy.persistentContentTransport === true;
  const bootstrapDelayMs = ownDeviceBootstrapRetryCap(policy.packetTTL);
  const readyDelayMs = Math.min(publisherHandoff ? bootstrapDelayMs : idleDelayMs,
    ownDeviceBootstrapRetryCap(presence?.requestTTL), ownDeviceBootstrapRetryCap(presence?.activityReports?.maxAgeMs),
    ownDeviceBootstrapRetryCap(presence?.activityReports?.maxActivityAgeMs));
  const retainReadyChannels = publisherHandoff || readyDelayMs < idleDelayMs;
  const statuses = new Map();
  const contentStatuses = new Map();
  let projectionLifetime = new AbortController();
  let running;
  const keyFor = ({ profileId, localDeviceId, peerDeviceId }) => [profileId, localDeviceId, peerDeviceId].join('.');

  function status(input) {
    if (!mayRun()) return 'unavailable';
    const state = statuses.get(keyFor(input));
    if (state?.admission?.lease.policySignal?.aborted) return 'unavailable';
    return state && state.revision === input.revision && sameRoom(state.temporary?.temporaryRoom, input.temporaryRoom)
      ? state.status : 'awaiting-permission';
  }

  function contentStatus(input) {
    if (!mayRun()) return 'unavailable';
    const state = contentStatuses.get(keyFor(input));
    return state?.revision === input.revision ? state.reason : 'not-requested';
  }

  async function supervise(access, lifecycle) {
    const signal = AbortSignal.any([access.signal, lifecycle.controller.signal]);
    const live = () => !signal.aborted && mayRun() && access.requireCurrent();
    const scope = { ...access, signal, requireCurrent: live };
    const { profileId, localDeviceId, storage } = scope;
    let active;
    let after;
    const presenceProgress = new Map();
    const relationshipProgress = new Map();
    const sharedUnpinProgress = new Map();
    const contentProgress = new Map();
    const freshnessEpoch = new Map();
    const bumpFreshness = key => freshnessEpoch.set(key, (freshnessEpoch.get(key) ?? 0) + 1);

    async function closeWorker() {
      const previous = active;
      active = undefined;
      await previous?.worker.close();
    }

    function pause(delay) {
      return new Promise(resolve => {
        if (!live()) { resolve(); return; }
        const timer = setTimeout(finish, delay);
        timer.unref?.();
        function finish() {
          clearTimeout(timer);
          signal.removeEventListener('abort', finish);
          lifecycle.resume = undefined;
          resolve();
        }
        lifecycle.resume = finish;
        signal.addEventListener('abort', finish, { once: true });
        if (lifecycle.dirty || !live()) finish();
      });
    }

    async function sweep() {
      const roster = await readOwnDeviceRelayRoster({ identity, devices, rosters, scope, clock });
      if (!roster || !live()) return [];
      const candidates = [];
      const approval = maySyncSharedUnpin && await storage.transaction(tx => readCurrentOwnSharedUnpinGrantFromTransaction(tx,
        { profileId, deviceId: localDeviceId, rosterHead: roster.rosterHead, nowMs: clock() })).catch(() => null);
      for (const peerDeviceId of roster.peers.sort()) {
        if (!live()) break;
        const choice = await readOwnDeviceRelayChoice(scope, peerDeviceId);
        const key = keyFor({ profileId, localDeviceId, peerDeviceId });
        if (choice.route) {
          const admission = await acquireOwnDeviceRelayAdmission(scope, choice.route, clock);
          const sharedUnpin = approval?.peerDeviceId === peerDeviceId ? approval.approvalDigest : null;
          const deviceKeys = maySyncContent && roster.proof.record.devices
            .filter(device => device.deviceId === localDeviceId || device.deviceId === peerDeviceId)
            .sort((left, right) => left.deviceId.localeCompare(right.deviceId));
          const contentVotesPending = maySyncContent && admission && deviceKeys?.length === 2 &&
            (await storage.transaction(tx => listPersistentOwnDeviceContentVotesFromTransaction(tx,
              { profileId, localDeviceId, deviceKeys, nowMs: clock(), requireCurrent: terms =>
                live() && terms.rosterHead === roster.rosterHead &&
                terms.deviceIds.join('.') === deviceKeys.map(device => device.deviceId).join('.') &&
                terms.relayId === choice.route.relayId && terms.generationId === choice.route.generationId &&
                terms.origin === choice.route.origin && terms.tlsFingerprint === choice.route.tlsFingerprint &&
                terms.expiresAtMs <= roster.expiresAtMs && terms.expiresAtMs <= admission.expiresAtMs })))?.length > 0;
          candidates.push({ key, peerDeviceId, choice, roster, admission, sharedUnpin,
            contentPending: !!maySyncContent && !!admission && deviceKeys?.length === 2,
            contentVotesPending: !!contentVotesPending, deviceKeys });
        } else if (temporaryOwnDevice) {
          const choiceInput = { ...scope, deviceId: localDeviceId, peerDeviceId };
          const selected = await readTemporaryOwnDeviceSelection(choiceInput);
          if (!selected || selected.choice.status === 'closed') continue;
          const { temporaryRoom, choice: temporaryChoice } = selected;
          const offer = temporaryChoice.approval;
          const expiresAtMs = Math.min(roster.expiresAtMs, offer?.permissionExpiresAtMs ?? 0);
          const admission = offer?.rosterHead === roster.rosterHead && clock() < expiresAtMs
            ? { revision: temporaryChoice.revision, expiresAtMs, lease: {} } : null;
          candidates.push({ key, peerDeviceId, choice: temporaryChoice, roster, admission, publicChoice: choice,
            temporary: { ...choiceInput, temporaryRoom } });
        }
      }
      return candidates;
    }

    function matches(previous, next) {
      return previous?.choice.revision === next.choice.revision && previous.roster.rosterHead === next.roster.rosterHead &&
        previous.sharedUnpin === next.sharedUnpin &&
        previous.contentPending === next.contentPending &&
        previous.contentVotesPending === next.contentVotesPending &&
        sameRoom(previous.temporary?.temporaryRoom, next.temporary?.temporaryRoom) &&
        previous.admission?.revision === next.admission?.revision && !previous.admission?.lease.policySignal?.aborted;
    }

    function observe(candidate, status) {
      const { choice, roster, admission } = candidate;
      const previous = statuses.get(candidate.key);
      const failures = matches(previous, candidate) ? previous.failures ?? 0 : 0;
      let nextAt = Infinity;
      if (presence && !candidate.temporary && admission && status === 'ready') nextAt = clock() + readyDelayMs;
      if (candidate.sharedUnpin && admission && status === 'ready') nextAt = Math.min(nextAt, clock() + bootstrapDelayMs);
      if (candidate.contentPending && admission && status === 'ready') nextAt = Math.min(nextAt, clock() + bootstrapDelayMs);
      if (candidate.temporary && admission && status === 'ready') nextAt = clock() + bootstrapDelayMs;
      if (admission && status !== 'ready') {
        const now = clock();
        if (Number.isSafeInteger(now) && now > 0) {
          const maxDelayMs = status === 'establishing' || status === 'awaiting-permission' ? bootstrapDelayMs : idleDelayMs;
          const next = planDMRetry({ failedAttemptIndex: failures, maxAttempts: 6, baseDelayMs: Math.min(retryDelayMs, maxDelayMs),
            maxDelayMs, nowMs: now, expiresAtMs: Math.min(roster.expiresAtMs, admission.expiresAtMs),
            random: randomInt(1_000_000) / 1_000_000, retryable: true });
          if (next.state === 'scheduled') nextAt = next.retryAtMs;
        }
      }
      statuses.set(candidate.key, { ...candidate, revision: choice.revision, status, nextAt, failures: Math.min(4, failures + 1) });
    }

    async function openTemporary(candidate, workerSignal, current) {
      const { choice, peerDeviceId, roster, temporary, publicChoice } = candidate;
      const waiting = choice.status === 'waiting';
      const protectedScope = { ...temporary, signal: workerSignal, requireCurrent: current };
      const approval = await acquireTemporaryOwnDeviceApproval(protectedScope, { expectedRevision: choice.revision, allowWaiting: waiting, clock });
      if (!approval) return null;
      const withNoPublicRoute = work => retainOwnDeviceRelayChoice({ ...scope, signal: workerSignal, requireCurrent: current },
        peerDeviceId, publicChoice, work);
      const approved = Object.freeze({ ...approval, withCurrent: work => withNoPublicRoute(() => approval.withCurrent(work)) });
      const { serverId, authorityId, relayId, generationId } = temporary.temporaryRoom;
      const acquireRelay = temporaryOwnDevice.acquireRelay ?? acquireNativeTemporaryOwnDeviceRelay;
      let relay;
      let worker;
      let opened = false;
      try {
        relay = await acquireRelay({ identity, devices, rosters, membership: temporaryOwnDevice.membership, storage, clock,
          openTLS: temporaryOwnDevice.openTLS, serverId, profileId, deviceId: localDeviceId, peerDeviceId,
          expected: { authorityId, relayId, generationId }, expectedRosterHead: roster.rosterHead,
          signal: AbortSignal.any([workerSignal, approval.signal]), requireCurrent: () => current() && approval.requireCurrent() });
        if (!relay || !current() || !approval.requireCurrent()) return null;
        const signal = AbortSignal.any([workerSignal, approval.signal, relay.signal]);
        const capability = async (role, { signal: operation }) => {
          if (!current() || !approval.requireCurrent()) return null;
          const localSignalProof = role === 'sender' ? await devices.issueSignalIdentityProof({
            profileId, deviceId: localDeviceId, rosterProof: roster.proof, rosters, storage, api, clock, signal: operation,
          }) : undefined;
          if (role === 'sender' && !localSignalProof) return null;
          return relay.acquireCapability(role, { approval: approved, api, localSignalProof, signal: operation });
        };
        if (waiting) {
          worker = { async poll() {
            try {
              const send = await capability('sender', { signal });
              const receive = send && await capability('recipient', { signal });
              if (!receive || signal.aborted || !approval.requireCurrent()) return { status: 'awaiting-permission' };
              const next = await withNoPublicRoute(() => settleTemporaryOwnDeviceChoice(protectedScope, {
                expectedRevision: choice.revision, result: { status: 'active', digest: choice.digest, approval: choice.approval },
              }));
              if (next?.status === 'active') lifecycle.dirty = true;
              return { status: next?.status === 'active' ? 'establishing' : 'unavailable' };
            } catch {
              return { status: signal.aborted ? 'unavailable' : 'awaiting-permission' };
            }
          }, async close() {} };
        } else {
          let progress = relationshipProgress.get(candidate.key);
          if (!progress || !matches(progress.candidate, candidate)) {
            progress = { candidate, state: {} };
            relationshipProgress.set(candidate.key, progress);
          }
          worker = await openWorker({ identity, devices, rosters, api, storage, clock,
            packetTTL: policy.packetTTL, preKeyTTL: policy.preKeyTTL, signal,
            ...(policy.interactiveAuthor && { interactiveAuthor: {
              limits: policy.interactiveAuthor.limits,
              authorizeEpisode: (tx, scope) => policy.interactiveAuthor.forStorage(storage).authorizeEpisode(tx, scope),
              requestFreshness: policy.interactiveAuthor.requestFreshness,
              readOriginal: policy.interactiveAuthor.readOriginal,
              // This lifetime belongs to the profile/route supervisor, not to
              // one mailbox worker or packet attempt. Any room/choice change
              // invalidates its mutation epoch before another challenge.
              requestSignal: signal,
              requestCurrent: (() => {
                const epoch = freshnessEpoch.get(candidate.key) ?? 0;
                return () => live() && !lifecycle.dirty && freshnessEpoch.get(candidate.key) === epoch &&
                  clock() < roster.expiresAtMs && clock() < candidate.admission.expiresAtMs;
              })(),
            } }),
            selection: { profileId, deviceId: localDeviceId, peerDeviceId,
              requireCurrent: () => current() && approval.requireCurrent(),
              withCurrent: approved.withCurrent, temporary: { relayId, generationId, acquireCapability: capability,
                temporaryRoom: temporary.temporaryRoom, relationshipProgress: progress.state,
                transferChoice: approval,
                onRelationshipClosed: temporaryOwnDevice.onRelationshipClosed } } });
        }
        if (!worker || signal.aborted) return null;
        opened = true;
        return { poll: () => worker.poll(), async close() {
          approval.release();
          relay.release();
          await worker.close();
        } };
      } catch {
        return null;
      } finally {
        if (!opened) {
          approval.release();
          relay?.release();
          await worker?.close();
        }
      }
    }

    async function open(candidate) {
      const { choice, peerDeviceId, roster } = candidate;
      const controller = new AbortController();
      const { policySignal } = candidate.admission.lease;
      const workerSignal = AbortSignal.any([signal, controller.signal, ...(policySignal ? [policySignal] : [])]);
      const current = () => live() && !workerSignal.aborted && clock() < roster.expiresAtMs &&
        clock() < candidate.admission.expiresAtMs;
      if (candidate.temporary) {
        const worker = await openTemporary(candidate, workerSignal, current);
        if (!worker) controller.abort();
        return worker && { candidate, controller, worker, passes: 0 };
      }
      if (presence && !presenceProgress.has(candidate.key)) presenceProgress.set(candidate.key, {});
      let unpinProgress = sharedUnpinProgress.get(candidate.key);
      if (candidate.sharedUnpin && unpinProgress?.digest !== candidate.sharedUnpin) {
        unpinProgress = { digest: candidate.sharedUnpin, state: {} };
        sharedUnpinProgress.set(candidate.key, unpinProgress);
      }
      let content = contentProgress.get(candidate.key);
      if (candidate.contentPending && !content) {
        content = { state: {} };
        contentProgress.set(candidate.key, content);
      }
      const withCurrent = work => retainOwnDeviceRelayChoice({ ...scope, requireCurrent: current }, peerDeviceId, choice, async () => {
        const checked = await withOwnDeviceRelayRoster({ scope: { ...scope, requireCurrent: current }, rosters,
          roster, peerDeviceId, clock }, () => true);
        return checked === true && current() ? work() : null;
      });
      const worker = await openWorker({ identity, devices, rosters, api, storage, clock, openTLS,
        packetTTL: policy.packetTTL, preKeyTTL: policy.preKeyTTL, signal: workerSignal, retainReadyChannels: retainReadyChannels || !!candidate.sharedUnpin,
        ...(candidate.sharedUnpin && { sharedUnpinPolicy: policy.sharedUnpin, sharedUnpinProgress: unpinProgress.state }),
        ...(policy.sharedPins && { sharedPinPolicy: policy.sharedPins }),
        ...(presence && { presencePolicy: presence, presenceProgress: presenceProgress.get(candidate.key) }),
        selection: { profileId, deviceId: localDeviceId, peerDeviceId, route: choice.route, requireCurrent: current,
          withCurrent } });
      if (!worker || !current()) {
        controller.abort();
        await worker?.close();
        return null;
      }
      if (!candidate.contentPending) {
        contentStatuses.delete(candidate.key);
        return { candidate, controller, worker, passes: 0 };
      }
      const exactContent = terms => current() && terms.rosterHead === roster.rosterHead &&
        terms.deviceIds.join('.') === candidate.deviceKeys.map(device => device.deviceId).join('.') &&
        terms.relayId === choice.route.relayId && terms.generationId === choice.route.generationId &&
        terms.origin === choice.route.origin && terms.tlsFingerprint === choice.route.tlsFingerprint &&
        terms.expiresAtMs <= roster.expiresAtMs && terms.expiresAtMs <= candidate.admission.expiresAtMs;
      let contentWorker;
      try {
        contentWorker = await openWorker({ identity, devices, rosters, api, storage, clock, openTLS,
          packetTTL: policy.packetTTL, preKeyTTL: policy.preKeyTTL, signal: workerSignal,
          contentTransport: true,
          ...(candidate.contentVotesPending && { contentControl: { deviceKeys: candidate.deviceKeys,
            requireCurrent: exactContent, progress: content.state,
            interactiveAuthor: policy.interactiveAuthor } }),
          selection: { profileId, deviceId: localDeviceId, peerDeviceId, route: choice.route,
            requireCurrent: current, withCurrent } });
        // Category control may still be waiting for its distinct transport
        // permission. Ordinary own-device work must remain available.
        if (!current()) {
          controller.abort();
          await contentWorker?.close();
          await worker.close();
          return null;
        }
        if (!contentWorker) {
          contentStatuses.set(candidate.key, { revision: choice.revision, reason: 'transport-pending' });
          return { candidate, controller, worker, passes: 0 };
        }
        contentStatuses.set(candidate.key, { revision: choice.revision, reason: 'establishing' });
        return { candidate, controller, passes: 0, worker: {
          async poll() {
            const ordinary = await worker.poll();
            if (!current() || ordinary?.status === 'unavailable') return ordinary;
            try {
              const contentResult = await contentWorker.poll();
              contentStatuses.set(candidate.key, { revision: choice.revision,
                reason: content.state.transferReason ??
                  (contentResult?.status === 'ready' ? 'ready' : 'transport-pending') });
            } catch {
              // Keep the ordinary lane available while exposing a bounded
              // diagnostic reason. Never include a vote or ciphertext here.
              contentStatuses.set(candidate.key, { revision: choice.revision, reason: 'worker-failed' });
            }
            return ordinary;
          },
          async close() { try { await contentWorker.close(); } finally { await worker.close(); } },
        } };
      } catch {
        await contentWorker?.close();
        contentStatuses.set(candidate.key, { revision: choice.revision, reason: 'worker-failed' });
        return { candidate, controller, worker, passes: 0 };
      }
    }

    lifecycle.retire = peerDeviceId => {
      const key = keyFor({ profileId, localDeviceId, peerDeviceId });
      bumpFreshness(key);
      statuses.delete(key);
      presenceProgress.delete(key);
      relationshipProgress.delete(key);
      sharedUnpinProgress.delete(key);
      contentProgress.delete(key);
      contentStatuses.delete(key);
      if (active?.candidate.peerDeviceId === peerDeviceId) active.controller.abort();
    };
    try {
      while (live()) {
        lifecycle.dirty = false;
        const candidates = await sweep();
        if (!live()) break;
        for (const candidate of candidates) {
          const previous = statuses.get(candidate.key);
          if (previous && !matches(previous, candidate)) bumpFreshness(candidate.key);
        }
        const visible = new Set(candidates.map(candidate => candidate.key));
        for (const key of statuses.keys()) if (!visible.has(key)) statuses.delete(key);
        for (const key of presenceProgress.keys()) if (!visible.has(key)) presenceProgress.delete(key);
        for (const key of relationshipProgress.keys()) if (!visible.has(key)) relationshipProgress.delete(key);
        for (const key of sharedUnpinProgress.keys()) if (!visible.has(key)) sharedUnpinProgress.delete(key);
        for (const key of contentProgress.keys()) if (!visible.has(key)) contentProgress.delete(key);
        for (const key of contentStatuses.keys()) if (!visible.has(key)) contentStatuses.delete(key);
        const pending = candidates.filter(candidate => {
          const previous = statuses.get(candidate.key);
          if (!candidate.admission) {
            observe(candidate, 'unavailable');
            return false;
          }
          return !!presence || !!candidate.temporary || !!candidate.sharedUnpin || !!candidate.contentPending ||
            !matches(previous, candidate) || previous.status !== 'ready';
        });
        const now = clock();
        const due = pending.filter(candidate => {
          const previous = statuses.get(candidate.key);
          return !matches(previous, candidate) || previous.nextAt <= now;
        });
        const retained = active && pending.find(candidate => candidate.key === active.candidate.key && matches(active.candidate, candidate));
        const currentDue = active && due.includes(retained);
        if (active && (!retained || active.controller.signal.aborted ||
            (due.length && (!currentDue || (due.length > 1 && active.passes >= maxPassesBeforeRotation))))) {
          after = active.candidate.peerDeviceId;
          await closeWorker();
        }
        const next = active ? (currentDue ? active.candidate : null) :
          due.find(candidate => !after || candidate.peerDeviceId > after) ?? due[0];
        if (next && live()) {
          active ??= await open(next);
          const result = await active?.worker.poll();
          if (live() && !active?.controller.signal.aborted) {
            observe(next, result?.status ?? 'unavailable');
          }
          if (active) {
            active.passes++;
            if (result?.status === 'ready' && !next.temporary && !next.sharedUnpin && !next.contentPending && !retainReadyChannels) {
              after = active.candidate.peerDeviceId;
              await closeWorker();
            }
          } else after = next.peerDeviceId;
        }
        const nextTime = Math.min(...pending.map(candidate => statuses.get(candidate.key)?.nextAt ?? now), now + idleDelayMs);
        await pause(Math.max(1, nextTime - clock()));
      }
    } finally {
      lifecycle.retire = undefined;
      await closeWorker();
      statuses.clear();
    }
  }

  function wake(peerDeviceId) {
    if (!mayRun()) return;
    if (peerDeviceId && running) running.retire?.(peerDeviceId);
    if ((presence || maySyncSharedUnpin || maySyncContent) && !peerDeviceId) {
      for (const state of statuses.values()) if (state.status === 'ready') state.nextAt = 0;
    }
    if (running) {
      running.dirty = true;
      running.resume?.();
      return;
    }
    const lifecycle = { controller: new AbortController() };
    running = lifecycle;
    lifecycle.task = Promise.resolve().then(() => withAccess(scope => supervise(scope, lifecycle))).catch(() => {})
      .finally(() => {
        if (running !== lifecycle) return;
        running = undefined;
        if (lifecycle.controller.signal.aborted && lifecycle.dirty && mayRun()) wake();
      });
  }

  function stop() {
    statuses.clear();
    contentStatuses.clear();
    projectionLifetime.abort();
    projectionLifetime = new AbortController();
    if (!running) return Promise.resolve();
    const previous = running;
    previous.dirty = false;
    previous.controller.abort();
    return previous.task;
  }

  async function preparePresenceProjection(input) {
    const { profileId, deviceId = input?.localDeviceId, storage, signal: suppliedSignal, requireCurrent } = input ?? {};
    if (!presence?.activityReports || ![profileId, deviceId].every(isFriendsDeviceId) ||
        (input.localDeviceId !== undefined && input.localDeviceId !== deviceId) ||
        !(suppliedSignal instanceof AbortSignal) || typeof storage?.transaction !== 'function' ||
        typeof requireCurrent !== 'function') return null;
    const signal = AbortSignal.any([suppliedSignal, projectionLifetime.signal]);
    let observedAt = 0;
    let rosterDeadline = Infinity;
    function current() {
      if (signal.aborted || !mayRun() || requireCurrent() !== true) return false;
      const at = clock();
      if (!Number.isSafeInteger(at) || at <= 0 || at < observedAt || at >= rosterDeadline) return false;
      observedAt = at;
      return true;
    }
    const scope = { profileId, localDeviceId: deviceId, storage, signal, requireCurrent: current };
    const roster = await readOwnDeviceRelayRoster({ identity, devices, rosters, scope, clock });
    if (!roster || roster.peers.length > 9 || !current()) return null;
    rosterDeadline = Math.min(roster.expiresAtMs, roster.proof.approval.validUntilMs);
    const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });

    // Ready workers are deliberately closed between polls. Obtain independent
    // recipient lookups without opening application mailboxes or publishing keys.
    const candidates = (await Promise.all(roster.peers.sort().map(async peerDeviceId => {
      const choice = await readOwnDeviceRelayChoice(scope, peerDeviceId);
      if (!choice.route || !current()) return null;
      const admission = await acquireOwnDeviceRelayAdmission(scope, choice.route, clock);
      if (!admission || !current()) return null;
      const live = () => current() && admission.lease.policyCurrent() === true && observedAt < admission.expiresAtMs;
      const permission = createFriendsOwnDeviceSyncAuthority({ identity, devices, rosters, api, clock,
        readPermission: request => readAdmittedOwnDeviceSyncPermission({ ...request, identity, devices, rosters, api, storage,
          admissions, clock, openTLS, profileId, deviceId, senderDeviceId: peerDeviceId, recipientDeviceId: deviceId,
          route: choice.route, publishIdentity: false, query: queryPresencePermission,
          withCurrentRoute: work => retainOwnDeviceRelayChoice(scope, peerDeviceId, choice, work) }) });
      const capability = await permission.acquire({ profileId, role: 'recipient', signal, requireCurrent: live });
      if (!capability || capability.context.rosterHead !== roster.rosterHead || !live()) return null;
      return { capability, peerDeviceId, choice, admission };
    }))).filter(Boolean);
    if (!current()) return null;

    return Object.freeze({ profileKey: roster.rosterScope.pinnedRoot, roster: roster.proof,
      capabilities: Object.freeze(candidates.map(({ capability }) => capability)), current,
      async readCapabilities(tx, localRosterHead) {
        if (!current() || localRosterHead !== roster.rosterHead) return null;
        // The caller already holds the roster fence and storage writer. Do
        // not reacquire per-peer choice, grant or roster locks in this path.
        const checked = [];
        for (const { capability, peerDeviceId, choice, admission } of candidates) {
          const authority = readOwnDeviceSyncAuthority(capability);
          if (!authority.current()) continue;
          const selected = await readOwnDeviceRelayChoiceFromTransaction(tx, scope, peerDeviceId);
          if (selected.revision !== choice.revision || !sameOwnDeviceRelayRoute(selected.route, choice.route) ||
              await friendsRelayDeniedFromTransaction(tx, profileId, choice.route.relayId)) continue;
          const admitted = await readCurrentFriendsRelayAdmissionRecordFromTransaction(tx,
            { profileId, deviceId, route: choice.route, nowMs: observedAt });
          if (admitted?.revision === admission.revision && admitted.result.grantId === admission.grant.grantId &&
              authority.current()) checked.push(capability);
        }
        return current() ? Object.freeze(checked.filter(capability => readOwnDeviceSyncAuthority(capability).current() === true)) : null;
      },
    });
  }

  return Object.freeze({ wake, stop, status, contentStatus, preparePresenceProjection });
}

module.exports = { createFriendsOwnDeviceRelayRuntime };
