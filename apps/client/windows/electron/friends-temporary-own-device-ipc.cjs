'use strict';

const { createHash } = require('node:crypto');
const { loadFriendsDeviceName } = require('./friends-device-names.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { createNativeTemporaryOwnDeviceConsentControl } = require('./friends-native-temporary-own-device-consent.cjs');
const { captureFriendsHistoryTextReview } = require('./friends-history-transfer.cjs');
const { captureVerifiedOwnPreviewTransfer } = require('./friends-own-preview-transfer.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { enqueueOwnTransferJobFromTransaction } = require('./friends-own-transfer-jobs.cjs');
const { enqueueOwnInteractiveAuthorJobFromTransaction, listOwnInteractiveAuthorJobsFromTransaction,
  ownInteractiveAuthorOperationId, readCompletedOriginalFromTransaction,
  readOwnInteractiveBackfillFromTransaction, saveOwnInteractiveBackfillFromTransaction } =
  require('./friends-own-interactive-author-jobs.cjs');
const { readOwnDeviceRelayRoster } = require('./friends-own-device-relay-choice.cjs');
const { readTemporaryOwnDeviceChoice, beginTemporaryOwnDeviceChoice, settleTemporaryOwnDeviceChoice,
  closeTemporaryOwnDeviceChoice, readTemporaryOwnDeviceSelection, acquireTemporaryOwnDeviceApproval,
  acknowledgeTemporaryOwnDeviceRevocation, readTemporaryOwnDeviceSelectionFromTransaction } =
  require('./friends-temporary-own-device-choice.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const locked = Object.freeze({ status: 'locked' });
const backfillFailure = code => Object.assign(new Error('Interactive original backfill unavailable'), { code });
const hex = (value, size) => typeof value === 'string' && value.length === size && !/[^0-9a-f]/.test(value);

function registerTemporaryFriendsOwnDeviceSyncIPC({ ipcMain, authorized, captureDocument, captureForeground,
  withSelectionAccess, identity, devices, rosters, membership, deviceNames, confirmChoice, confirmTransfer, onChanged,
  listOriginals,
  clock = Date.now, acquireRoom = acquireTemporaryRoomRoute, createControl = createNativeTemporaryOwnDeviceConsentControl }) {
  let applying = false;
  const deps = { identity, devices, rosters, membership, clock };

  function withAccess(document, foreground, work) {
    return withSelectionAccess(scope => {
      function current() {
        try {
          document();
          foreground();
          return scope.requireCurrent();
        } catch { return false; }
      }
      return current() ? work({ ...scope, requireCurrent: current }) : null;
    });
  }

  async function inspect(scope, serverId, peerDeviceId) {
    const roster = await readOwnDeviceRelayRoster({ ...deps, scope });
    if (!roster || !scope.requireCurrent() || (peerDeviceId && !roster.peers.includes(peerDeviceId))) return null;
    const community = await membership.findJoinedFriendsLocalRelayCommunity(serverId);
    if (community?.serverId !== serverId || !scope.requireCurrent()) return null;
    const nameFor = deviceId => deviceNames ? loadFriendsDeviceName(deviceNames, scope.profileId, deviceId) : null;
    return { roster, community, nameFor };
  }

  const baseScope = (access, peerDeviceId) => ({ storage: access.storage, profileId: access.profileId,
    deviceId: access.localDeviceId, peerDeviceId, signal: access.signal, requireCurrent: access.requireCurrent });
  function controlInput(access, serverId, peerDeviceId, expected, rosterHead) {
    return { ...baseScope(access, peerDeviceId), serverId, expected, expectedRosterHead: rosterHead };
  }
  const control = access => createControl({ ...deps, storage: access.storage });

  ipcMain.handle('friends-temporary-own-device-sync-list', async (event, serverId, ...extra) => {
    authorized(event);
    if (applying || extra.length || !hex(serverId, 32)) return unavailable;
    try {
      const document = captureDocument(event);
      const foreground = captureForeground();
      const rows = await withAccess(document, foreground, async scope => {
        const info = await inspect(scope, serverId);
        if (!info) return null;
        const rows = [];
        for (const deviceId of info.roster.peers) {
          const selection = await readTemporaryOwnDeviceSelection(baseScope(scope, deviceId));
          const choice = selection?.temporaryRoom.serverId === serverId ? selection.choice : null;
          let status = 'off';
          if (choice?.status === 'closed' && choice.revocationPending) status = 'closing';
          if (choice?.approval?.rosterHead === info.roster.rosterHead && clock() < choice.approval.permissionExpiresAtMs) {
            if (choice.status === 'active') status = 'approved';
            if (choice.status === 'waiting') status = 'waiting';
          }
          rows.push({ deviceId, name: await info.nameFor(deviceId), status,
            category: choice?.approval?.category ?? null });
        }
        return scope.requireCurrent() ? rows : null;
      });
      document();
      foreground();
      return Array.isArray(rows) ? { status: 'ready', devices: rows } : rows?.status === 'locked' ? locked : unavailable;
    } catch { return locked; }
  });

  async function prepare(scope, serverId, peerDeviceId, action) {
    const info = await inspect(scope, serverId, peerDeviceId);
    if (!info) return null;
    const rosterHead = info.roster.rosterHead;
    const name = await info.nameFor(peerDeviceId);
    if (action === 'revoke') {
      const selected = await readTemporaryOwnDeviceSelection(baseScope(scope, peerDeviceId));
      if (selected?.temporaryRoom.serverId !== serverId || !selected.choice.digest ||
          (selected.choice.status === 'closed' && !selected.choice.revocationPending)) return null;
      return { profileId: scope.profileId, deviceId: scope.localDeviceId, room: selected.temporaryRoom,
        rosterHead, name, choice: selected.choice };
    }

    const roomLease = await acquireRoom({ ...deps, storage: scope.storage, profileId: scope.profileId, deviceId: scope.localDeviceId,
      serverId, expectedRosterHead: rosterHead, signal: scope.signal, requireCurrent: scope.requireCurrent });
    if (!roomLease) return null;
    const { authorityId, route } = roomLease;
    const room = Object.freeze({ serverId, authorityId, relayId: route.relayId, generationId: route.generationId });
    roomLease.release();
    const choice = await readTemporaryOwnDeviceChoice({ ...baseScope(scope, peerDeviceId), temporaryRoom: room });
    const offer = choice ? await control(scope).prepareOffer(controlInput(scope, serverId, peerDeviceId, room, rosterHead)) : null;
    return offer && scope.requireCurrent() ? { profileId: scope.profileId, deviceId: scope.localDeviceId, room,
      rosterHead, name, choice, offer } : null;
  }

  function commit(scope, { room, rosterHead, choice, profileId, deviceId, offer }, peerDeviceId, action) {
    if (!scope.requireCurrent() || scope.profileId !== profileId || scope.localDeviceId !== deviceId) return unavailable;
    const savedScope = { ...baseScope(scope, peerDeviceId), temporaryRoom: room };
    const input = controlInput(scope, room.serverId, peerDeviceId, room, rosterHead);
    return action === 'approve' || action === 'approve-friendship' || action === 'approve-text-history' ||
      action === 'approve-thumbnail' || action === 'approve-poll' || action === 'approve-checklist'
      ? approve(scope, savedScope, input, choice, offer,
        action === 'approve' ? 'nickname' : action === 'approve-friendship' ? 'friendship'
          : action === 'approve-text-history' ? 'text-history' : action === 'approve-thumbnail' ? 'thumbnail'
            : action === 'approve-poll' ? 'poll' : 'checklist')
      : revoke(scope, savedScope, input, choice);
  }

  async function approve(scope, savedScope, input, choice, offer, category) {
    let waiting;
    const result = await control(scope).confirmPrepared(input, offer, async approval => {
      waiting = await beginTemporaryOwnDeviceChoice(savedScope, { expectedRevision: choice.revision, digest: approval.digest, approval });
      if (waiting) onChanged?.(savedScope.peerDeviceId);
      return Boolean(waiting);
    }, category);
    if (!waiting || !scope.requireCurrent()) return unavailable;
    if (!result) return { status: 'waiting' };
    const settled = await settleTemporaryOwnDeviceChoice(savedScope, { expectedRevision: waiting.revision, result });
    if (!settled) return unavailable;
    onChanged?.(savedScope.peerDeviceId);
    return { status: settled.status === 'active' ? 'approved' : 'waiting' };
  }

  async function revoke(scope, savedScope, input, choice) {
    const { digest } = choice;
    const closed = await closeTemporaryOwnDeviceChoice(savedScope, { expectedRevision: choice.revision, digest });
    if (!closed || !scope.requireCurrent()) return unavailable;
    onChanged?.(savedScope.peerDeviceId);
    const requestId = createHash('sha256').update('pawtalk-temporary-own-device-revoke-v1\0').update(digest).digest('hex');
    const result = await control(scope).revoke({ ...input, digest, requestId }, () => scope.requireCurrent());
    if (result?.status !== 'revoked') return { status: 'closing' };
    const acknowledged = await acknowledgeTemporaryOwnDeviceRevocation(savedScope, { expectedRevision: closed.revision, digest });
    return { status: acknowledged ? 'closed' : 'closing' };
  }

  ipcMain.handle('friends-temporary-own-device-sync-change', async (event, serverId, peerDeviceId, action, ...extra) => {
    authorized(event);
    if (applying || extra.length || !hex(serverId, 32) || !hex(peerDeviceId, 64) ||
        !['approve', 'approve-friendship', 'approve-text-history', 'approve-thumbnail',
          'approve-poll', 'approve-checklist', 'revoke'].includes(action)) {
      return unavailable;
    }
    applying = true;
    try {
      const document = captureDocument(event);
      const prepared = await withAccess(document, captureForeground(), scope => prepare(scope, serverId, peerDeviceId, action));
      if (!prepared?.room) return prepared?.status === 'locked' ? locked : unavailable;
      document();
      if (await confirmChoice({ action, deviceId: peerDeviceId, name: prepared.name,
        expiresAtMs: prepared.offer?.permissionExpiresAtMs }) !== true) return { status: 'cancelled' };
      document();
      // The native window can take focus. Use a fresh foreground lease only
      // after the exact original document and system access are verified.
      const foreground = captureForeground();
      const result = await withAccess(document, foreground, scope => commit(scope, prepared, peerDeviceId, action));
      document();
      foreground();
      return result ?? unavailable;
    } catch { return locked; }
    finally { applying = false; }
  });

  async function prepareTransfer(scope, serverId, peerDeviceId, peerId, role, category, messageId) {
    const info = await inspect(scope, serverId, peerDeviceId);
    if (!info) return null;
    const selected = await readTemporaryOwnDeviceSelection(baseScope(scope, peerDeviceId));
    if (selected?.temporaryRoom.serverId !== serverId || selected.choice.status !== 'active' ||
        selected.choice.approval?.category !== category ||
        selected.choice.approval.rosterHead !== info.roster.rosterHead) return null;
    const lease = await acquireTemporaryOwnDeviceApproval({ ...baseScope(scope, peerDeviceId),
      temporaryRoom: selected.temporaryRoom }, { expectedRevision: selected.choice.revision, clock });
    if (!lease) return null;
    try {
      const current = () => scope.requireCurrent() && lease.requireCurrent();
      const snapshot = await scope.storage.transaction(tx => new FriendsPairStore({ storage: scope.storage,
        localProfileId: scope.profileId }).readPairFromTransaction(tx, scope.profileId, peerId));
      const episodeId = snapshot?.pair && acceptedFriendsEpisode(snapshot.pair, scope.profileId, peerId);
      if (!current() || !episodeId || snapshot.pair.changedAtMs > clock()) return null;
      const expiresAtMs = Math.min(clock() + 60_000, lease.permissionExpiresAtMs);
      if (expiresAtMs <= clock() + 3000) return null;
      const reviewed = category === 'text-history' && role === 'sender' ? await captureFriendsHistoryTextReview({ storage: scope.storage,
        profileId: scope.profileId, peerId, expiresAtMs, requireCurrent: current, clock }) : null;
      const preview = category === 'thumbnail' && role === 'sender' ? await scope.storage.transaction(tx =>
        captureVerifiedOwnPreviewTransfer(tx, { profileId: scope.profileId, peerId, episodeId,
          messageId, deviceId: scope.localDeviceId, requireCurrent: current })) : null;
      if (!current() || role === 'sender' && (category === 'text-history' ? reviewed?.status !== 'ready' :
        category === 'thumbnail' && !preview)) return null;
      return { serverId, peerDeviceId, peerId, role, episodeId, choiceRevision: selected.choice.revision,
        category, ...(category === 'thumbnail' && role === 'sender' && { messageId }),
        digest: lease.digest, rosterHead: lease.rosterHead, temporaryRoom: selected.temporaryRoom,
        expiresAtMs: reviewed ? reviewed.review.expiresAtMs : lease.permissionExpiresAtMs,
        ...(reviewed && { reviewedText: { ...reviewed.review, selectedKeys: reviewed.selectedKeys } }),
        rowCount: reviewed?.review.rowCount ?? null };
    } finally { lease.release(); }
  }

  async function commitTransfer(scope, prepared) {
    const { serverId, peerDeviceId, peerId, role, episodeId, choiceRevision } = prepared;
    const selected = await readTemporaryOwnDeviceSelection(baseScope(scope, peerDeviceId));
    if (selected?.temporaryRoom.serverId !== serverId ||
        JSON.stringify(selected.temporaryRoom) !== JSON.stringify(prepared.temporaryRoom) ||
        selected.choice.revision !== choiceRevision ||
        selected.choice.status !== 'active' || selected.choice.approval?.category !== prepared.category ||
        selected.choice.digest !== prepared.digest || selected.choice.approval.rosterHead !== prepared.rosterHead) return unavailable;
    const lease = await acquireTemporaryOwnDeviceApproval({ ...baseScope(scope, peerDeviceId),
      temporaryRoom: selected.temporaryRoom }, { expectedRevision: choiceRevision, clock });
    if (!lease) return unavailable;
    try {
      const current = () => scope.requireCurrent() && lease.requireCurrent();
      const reviewed = prepared.category === 'text-history' && role === 'sender' ? await captureFriendsHistoryTextReview({ storage: scope.storage,
        profileId: scope.profileId, peerId, expiresAtMs: prepared.expiresAtMs,
        selectedKeys: prepared.reviewedText.selectedKeys, requireCurrent: current, clock }) : null;
      const preview = prepared.category === 'thumbnail' && role === 'sender' ? await scope.storage.transaction(tx =>
        captureVerifiedOwnPreviewTransfer(tx, { profileId: scope.profileId, peerId, episodeId,
          messageId: prepared.messageId, deviceId: scope.localDeviceId, requireCurrent: current })) : null;
      if (!current() || role === 'sender' && (prepared.category === 'thumbnail' ? !preview :
        prepared.category === 'text-history' && (reviewed?.status !== 'ready' ||
          reviewed.review.snapshotDigest !== prepared.reviewedText.snapshotDigest ||
          reviewed.review.rowCount !== prepared.reviewedText.rowCount))) return unavailable;
      const approval = { profileId: scope.profileId, deviceId: scope.localDeviceId, peerDeviceId,
        category: prepared.category, consentDigest: lease.digest, rosterHead: lease.rosterHead,
        relayId: lease.temporaryRoom.relayId, generationId: lease.temporaryRoom.generationId,
        expiresAtMs: lease.permissionExpiresAtMs };
      const interactive = prepared.category === 'poll' || prepared.category === 'checklist';
      const nowMs = clock();
      const job = await lease.withCurrent(() => scope.storage.transaction(async tx => {
        if (!current()) return null;
        const backfill = interactive && role === 'sender' ? await readOwnInteractiveBackfillFromTransaction(tx,
          approval, peerId, episodeId) : null;
        if (backfill?.pending.length && backfill.consentDigest !== approval.consentDigest) {
          throw backfillFailure('DM_OWN_INTERACTIVE_BACKFILL_UNCONFIRMED');
        }
        if (backfill?.consentDigest === approval.consentDigest) {
          return { episodeId, backfillStatus: backfill.pending.length ? 'queued' : 'renew-required',
            pendingEvents: backfill.pending.length, hasMore: backfill.hasMore };
        }
        const job = await enqueueOwnTransferJobFromTransaction(tx, { storage: scope.storage, approval, role, peerId, expectedEpisodeId: episodeId,
          nowMs, expiresAtMs: prepared.expiresAtMs,
          ...(prepared.messageId && { messageId: prepared.messageId }),
          ...(reviewed && { reviewedText: { ...reviewed.review, selectedKeys: reviewed.selectedKeys } }) });
        if (!job || !interactive || role !== 'sender') return job;
        if (typeof listOriginals !== 'function') throw backfillFailure('DM_OWN_INTERACTIVE_BACKFILL_UNAVAILABLE');
        const requireConsent = async currentTx => {
          const selected = await readTemporaryOwnDeviceSelectionFromTransaction(currentTx,
            { profileId: approval.profileId, deviceId: approval.deviceId, peerDeviceId: approval.peerDeviceId });
          return selected?.choice.status === 'active' && selected.choice.digest === approval.consentDigest &&
            selected.choice.approval?.category === approval.category &&
            selected.choice.approval.rosterHead === approval.rosterHead &&
            selected.choice.approval.permissionExpiresAtMs === approval.expiresAtMs &&
            selected.temporaryRoom.relayId === approval.relayId &&
            selected.temporaryRoom.generationId === approval.generationId && current();
        };
        if (!await requireConsent(tx)) throw backfillFailure('DM_OWN_INTERACTIVE_BACKFILL_UNAVAILABLE');
        let page;
        try {
          let after = backfill.cursor;
          for (let scan = 0; scan < 16; scan++) {
            page = await listOriginals(tx, { storage: scope.storage, profileId: scope.profileId,
              deviceId: scope.localDeviceId, peerId, category: prepared.category,
              after, requireCurrent: current });
            if (!page || !Number.isSafeInteger(page.cursor) || page.cursor < after ||
                page.hasMore && page.cursor === after) throw backfillFailure('DM_OWN_INTERACTIVE_BACKFILL_UNAVAILABLE');
            if (page.sources?.length || !page.hasMore) break;
            after = page.cursor;
          }
        } catch (error) {
          if (error?.code === 'FRIENDS_INTERACTIVE_CAPACITY') {
            throw backfillFailure('DM_OWN_INTERACTIVE_BACKFILL_CAPACITY');
          }
          throw error;
        }
        if (!page || !Array.isArray(page.sources) || !Number.isSafeInteger(page.cursor) ||
            page.cursor < backfill.cursor || typeof page.hasMore !== 'boolean') {
          throw backfillFailure('DM_OWN_INTERACTIVE_BACKFILL_UNAVAILABLE');
        }
        const sources = [];
        for (const indexed of page.sources) {
          const source = indexed.source;
          const confirmed = await readCompletedOriginalFromTransaction(tx, { profileId: scope.profileId,
            deviceId: scope.localDeviceId, peerDeviceId, peerId, episodeId, eventId: source.body.event.id });
          if (confirmed !== null && confirmed !== source.eventDigest) {
            throw backfillFailure('DM_OWN_INTERACTIVE_BACKFILL_UNAVAILABLE');
          }
          if (confirmed === null) sources.push(indexed);
        }
        const existing = await listOwnInteractiveAuthorJobsFromTransaction(tx,
          { profileId: scope.profileId, deviceId: scope.localDeviceId, nowMs });
        let newCount = 0;
        for (const { source } of sources) {
          if (source.friendSinceMs !== job.friendSinceMs || source.pairRevision > job.pairRevision ||
              source.scope?.peerId !== peerId || source.body?.event?.actorProfileId !== scope.profileId) {
            throw backfillFailure('DM_OWN_INTERACTIVE_BACKFILL_UNAVAILABLE');
          }
          const operationId = ownInteractiveAuthorOperationId(approval, peerId, episodeId, source.body.event.id);
          const prior = existing.find(item => item.operationId === operationId);
          if (prior) {
            if (prior.bodyDigest !== source.eventDigest || prior.episodeId !== episodeId ||
                JSON.stringify(prior.approval) !== JSON.stringify(approval)) {
              throw backfillFailure('DM_OWN_INTERACTIVE_BACKFILL_UNAVAILABLE');
            }
          } else newCount++;
        }
        if (existing.length + newCount > 32) throw backfillFailure('DM_OWN_INTERACTIVE_BACKFILL_CAPACITY');
        for (const { source } of sources) {
          const operationId = ownInteractiveAuthorOperationId(approval, peerId, episodeId, source.body.event.id);
          if (existing.some(item => item.operationId === operationId)) continue;
          const queued = await enqueueOwnInteractiveAuthorJobFromTransaction(tx, { storage: scope.storage, approval,
            scope: source.scope, body: source.body, episodeId, originAuthorization: source.originAuthorization,
            definitionDigest: source.definitionDigest, pairRevision: job.pairRevision,
            friendSinceMs: job.friendSinceMs, nowMs, requireConsent });
          if (!queued) throw backfillFailure('DM_OWN_INTERACTIVE_BACKFILL_UNAVAILABLE');
        }
        await saveOwnInteractiveBackfillFromTransaction(tx, approval, peerId, episodeId,
          { cursor: sources.length ? backfill.cursor : page.cursor, scannedThrough: page.cursor,
            pending: sources.map(({ index, source }) => ({ index,
              operationId: ownInteractiveAuthorOperationId(approval, peerId, episodeId, source.body.event.id) })),
            consentDigest: sources.length ? approval.consentDigest : null, hasMore: page.hasMore });
        return { ...job, backfillStatus: sources.length ? 'queued' : page.hasMore ? 'scanning' : 'complete',
          pendingEvents: sources.length, hasMore: page.hasMore };
      }));
      if (!current() || job?.episodeId !== episodeId) return unavailable;
      onChanged?.(peerDeviceId);
      return interactive ? { status: job.backfillStatus ?? 'queued', pendingEvents: job.pendingEvents ?? 0,
        hasMore: job.hasMore === true } : { status: 'queued' };
    } finally { lease.release(); }
  }

  ipcMain.handle('friends-temporary-own-device-text-transfer', async (event, serverId, peerDeviceId, peerId, role, ...extra) => {
    authorized(event);
    if (applying || extra.length || !hex(serverId, 32) || !hex(peerDeviceId, 64) || !hex(peerId, 64) ||
        !['sender', 'recipient'].includes(role) || typeof confirmTransfer !== 'function') return unavailable;
    applying = true;
    try {
      const document = captureDocument(event);
      const prepared = await withAccess(document, captureForeground(), scope =>
        prepareTransfer(scope, serverId, peerDeviceId, peerId, role, 'text-history'));
      if (!prepared) return unavailable;
      document();
      if (await confirmTransfer(prepared) !== true) return { status: 'cancelled' };
      document();
      const foreground = captureForeground();
      const result = await withAccess(document, foreground, scope => commitTransfer(scope, prepared));
      document();
      foreground();
      return result ?? unavailable;
    } catch { return locked; }
    finally { applying = false; }
  });

  ipcMain.handle('friends-temporary-own-device-thumbnail-transfer', async (event, serverId, peerDeviceId, peerId, role, messageId, ...extra) => {
    authorized(event);
    if (applying || extra.length || !hex(serverId, 32) || !hex(peerDeviceId, 64) || !hex(peerId, 64) ||
        !['sender', 'recipient'].includes(role) || (role === 'sender' ? !hex(messageId, 64) : messageId !== null) ||
        typeof confirmTransfer !== 'function') return unavailable;
    applying = true;
    try {
      const document = captureDocument(event);
      const prepared = await withAccess(document, captureForeground(), scope =>
        prepareTransfer(scope, serverId, peerDeviceId, peerId, role, 'thumbnail', messageId));
      if (!prepared) return unavailable;
      document();
      if (await confirmTransfer(prepared) !== true) return { status: 'cancelled' };
      document();
      const foreground = captureForeground();
      const result = await withAccess(document, foreground, scope => commitTransfer(scope, prepared));
      document();
      foreground();
      return result ?? unavailable;
    } catch { return locked; }
    finally { applying = false; }
  });

  ipcMain.handle('friends-temporary-own-device-interactive-transfer', async (event, serverId, peerDeviceId, peerId, role, category, ...extra) => {
    authorized(event);
    if (applying || extra.length || !hex(serverId, 32) || !hex(peerDeviceId, 64) || !hex(peerId, 64) ||
        !['sender', 'recipient'].includes(role) || !['poll', 'checklist'].includes(category) ||
        typeof confirmTransfer !== 'function') return unavailable;
    applying = true;
    try {
      const document = captureDocument(event);
      const prepared = await withAccess(document, captureForeground(), scope =>
        prepareTransfer(scope, serverId, peerDeviceId, peerId, role, category));
      if (!prepared) return unavailable;
      document();
      if (await confirmTransfer(prepared) !== true) return { status: 'cancelled' };
      document();
      const foreground = captureForeground();
      const result = await withAccess(document, foreground, scope => commitTransfer(scope, prepared));
      document();
      foreground();
      return result ?? unavailable;
    } catch (error) {
      if (error?.code === 'DM_OWN_INTERACTIVE_BACKFILL_CAPACITY') return { status: 'capacity-exceeded' };
      if (error?.code === 'DM_OWN_INTERACTIVE_BACKFILL_LEGACY') return { status: 'update-required' };
      if (error?.code === 'DM_OWN_INTERACTIVE_BACKFILL_UNCONFIRMED') return { status: 'delivery-unconfirmed' };
      if (error?.code === 'DM_OWN_INTERACTIVE_BACKFILL_UNAVAILABLE') return unavailable;
      return locked;
    }
    finally { applying = false; }
  });

  // The ordinary timeline can contain previews imported from another device.
  // Only an authenticated addressed v5 locator on this device is a source.
  ipcMain.handle('friends-temporary-own-device-thumbnail-source', async (event, serverId, peerDeviceId, peerId, messageId, ...extra) => {
    authorized(event);
    if (extra.length || !hex(serverId, 32) || !hex(peerDeviceId, 64) || !hex(peerId, 64) || !hex(messageId, 64)) return unavailable;
    try {
      const document = captureDocument(event);
      const foreground = captureForeground();
      const source = await withAccess(document, foreground, async scope => {
        const info = await inspect(scope, serverId, peerDeviceId);
        if (!info) return null;
        const selected = await readTemporaryOwnDeviceSelection(baseScope(scope, peerDeviceId));
        if (selected?.temporaryRoom.serverId !== serverId || selected.choice.status !== 'active' ||
            selected.choice.approval?.category !== 'thumbnail' ||
            selected.choice.approval.rosterHead !== info.roster.rosterHead) return null;
        const lease = await acquireTemporaryOwnDeviceApproval({ ...baseScope(scope, peerDeviceId),
          temporaryRoom: selected.temporaryRoom }, { expectedRevision: selected.choice.revision, clock });
        if (!lease) return null;
        try {
          const current = () => scope.requireCurrent() && lease.requireCurrent();
          return await scope.storage.transaction(async tx => {
            const snapshot = await new FriendsPairStore({ storage: scope.storage,
              localProfileId: scope.profileId }).readPairFromTransaction(tx, scope.profileId, peerId);
            const episodeId = snapshot?.pair && acceptedFriendsEpisode(snapshot.pair, scope.profileId, peerId);
            if (!current() || !episodeId || snapshot.pair.changedAtMs > clock()) return null;
            return captureVerifiedOwnPreviewTransfer(tx, { profileId: scope.profileId, peerId, episodeId,
              messageId, deviceId: scope.localDeviceId, requireCurrent: current });
          });
        } finally { lease.release(); }
      });
      document();
      foreground();
      return { status: source ? 'ready' : 'none' };
    } catch { return locked; }
  });
}

module.exports = { registerTemporaryFriendsOwnDeviceSyncIPC };
