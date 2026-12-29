'use strict';

const { randomBytes } = require('node:crypto');
const { readVerifiedContactCard } = require('./friends-contact-exchange.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { parseAutomaticRelayOrigin } = require('./dm-relay-address.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { FriendsRelaySelections, readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');
const { readFriendsRelayPolicyFromTransaction, readFriendsRelayAutoAddFromTransaction,
  setFriendsRelayAutoAddFromTransaction, changeFriendsRelayDenylist } = require('./friends-relay-policy.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isToken = value => typeof value === 'string' && value.length === 32 && !/[^a-f0-9]/.test(value);
const selectionPageSize = 20;

function selectedChoices(scope, clock) {
  return new FriendsRelaySelections({ storage: scope.storage, localProfileId: scope.profileId, clock });
}

async function canChoose(scope, peerProfileId, peerRoot, tx) {
  const pairs = new FriendsPairStore({ storage: scope.storage, localProfileId: scope.profileId });
  const pin = tx ? await pairs.readPairFromTransaction(tx, scope.profileId, peerProfileId)
    : await pairs.readPair(scope.profileId, peerProfileId);
  return !pin || (!pin.pair.blocked && pin.peerRoot === peerRoot);
}

function registerFriendsRelaySelectionIPC({ ipcMain, authorized, captureForeground, captureDocument,
  withSelectionAccess, confirmChoice, copyReport, onChanged, onPolicyChanged, now = Date.now }) {
  const staged = new Map();
  const listCursors = new Map();
  let turn = 0;
  let applying = false;

  ipcMain.handle('friends-relay-selections-list', async (event, cursor, ...extra) => {
    authorized(event);
    if (extra.length || (cursor !== null && !isToken(cursor))) return { status: 'unavailable' };
    const previous = cursor === null ? null : listCursors.get(cursor);
    if (cursor !== null && !previous) return { status: 'unavailable' };
    try {
      const foreground = captureForeground();
      const document = captureDocument(event);
      previous?.foreground();
      previous?.document();
      const page = await withSelectionAccess(async scope => {
        const { profileId, localDeviceId, storage, requireCurrent } = scope;
        if (!requireCurrent() || (previous && (previous.profileId !== profileId || previous.localDeviceId !== localDeviceId))) return null;
        const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
        return storage.transaction(async tx => {
          const at = now();
          if (!requireCurrent() || !Number.isSafeInteger(at) || at <= 0) return null;
          const peers = await tx.listFriendsPairPeers(profileId, previous?.before ?? '', selectionPageSize + 1);
          const policy = await readFriendsRelayPolicyFromTransaction(tx, profileId);
          const items = [];
          for (const peerProfileId of peers.slice(0, selectionPageSize)) {
            const { pair } = await pairs.readPairFromTransaction(tx, profileId, peerProfileId) ?? {};
            if (!pair?.friendSinceMs || pair.blocked || pair.changedAtMs > at) continue;
            const { route } = await readFriendsRelaySelectionFromTransaction(tx, { localProfileId: profileId, localDeviceId, peerProfileId });
            if (!route) continue;
            const alias = await pairs.readAliasFromTransaction(tx, profileId, peerProfileId);
            items.push({ peerProfileId, route, ...(policy.deniedRelayIds.includes(route.relayId) && { blocked: true }),
              ...(alias !== null && { alias }) });
          }
          if (!requireCurrent()) return null;
          const before = peers.length > selectionPageSize ? peers[selectionPageSize - 1] : null;
          return { items, before, profileId, localDeviceId };
        });
      });
      authorized(event);
      foreground();
      document();
      if (!page || (previous && listCursors.get(cursor) !== previous)) return { status: 'unavailable' };
      const nextCursor = page.before === null ? null : randomBytes(16).toString('hex');
      if (nextCursor) {
        const { before, profileId, localDeviceId } = page;
        listCursors.set(nextCursor, { before, profileId, localDeviceId, foreground, document });
        if (listCursors.size > 64) listCursors.delete(listCursors.keys().next().value);
      }
      return { status: 'ready', items: page.items, nextCursor };
    } catch {
      authorized(event);
      return { status: 'unavailable' };
    }
  });

  ipcMain.handle('friends-relay-denylist-read', async (event, ...extra) => {
    authorized(event);
    if (extra.length) return { status: 'unavailable' };
    try {
      const foreground = captureForeground();
      const document = captureDocument(event);
      const policy = await withSelectionAccess(async scope => {
        if (!scope.requireCurrent()) return null;
        const snapshot = await scope.storage.transaction(async tx => ({
          ...await readFriendsRelayPolicyFromTransaction(tx, scope.profileId),
          autoAdd: await readFriendsRelayAutoAddFromTransaction(tx, scope.profileId),
        }));
        return scope.requireCurrent() ? snapshot : null;
      });
      authorized(event);
      foreground();
      document();
      return policy ? { status: 'ready', relayIds: policy.deniedRelayIds,
        ...(policy.autoAdd !== null && { autoAdd: policy.autoAdd }) } : { status: 'unavailable' };
    } catch { authorized(event); return { status: 'unavailable' }; }
  });

  ipcMain.handle('friends-relay-auto-add-set', async (event, enabled, ...extra) => {
    authorized(event);
    if (extra.length || typeof enabled !== 'boolean') return { status: 'unavailable' };
    try {
      const foreground = captureForeground();
      const document = captureDocument(event);
      const result = await withSelectionAccess(async ({ profileId, requireCurrent, storage }) => {
        function requireLive() {
          foreground();
          document();
          if (!requireCurrent()) throw new Error('Friends Relay preference unavailable');
        }
        return storage.transaction(tx => {
          requireLive();
          return setFriendsRelayAutoAddFromTransaction(tx, profileId, enabled);
        }, requireLive);
      });
      authorized(event);
      foreground();
      document();
      return { status: ['updated', 'unchanged'].includes(result) ? result : 'unavailable' };
    } catch { authorized(event); return { status: 'unavailable' }; }
  });

  ipcMain.handle('friends-relay-report-copy', async (event, input, ...extra) => {
    authorized(event);
    const unavailable = { status: 'unavailable' };
    if (extra.length || typeof copyReport !== 'function' || !input || typeof input !== 'object' ||
        Reflect.ownKeys(input).length !== 4 || !['peerProfileId', 'route', 'includePeerProfileId', 'details'].every(key => Object.hasOwn(input, key))) {
      return unavailable;
    }
    const { peerProfileId, route, includePeerProfileId, details } = input;
    if (!isId(peerProfileId) || typeof includePeerProfileId !== 'boolean' || typeof details !== 'string' ||
        details.length > 2000 || !details.trim() || !readPrivateContactCardRoutes([route]) || !isId(route.generationId)) return unavailable;
    try {
      const foreground = captureForeground();
      const document = captureDocument(event);
      return await withSelectionAccess(async scope => {
        const { profileId, localDeviceId, storage, requireCurrent } = scope;
        if (peerProfileId === profileId || !requireCurrent()) return unavailable;
        const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
        const report = await storage.transaction(async tx => {
          const { pair } = await pairs.readPairFromTransaction(tx, profileId, peerProfileId) ?? {};
          const selected = await readFriendsRelaySelectionFromTransaction(tx, { localProfileId: profileId, localDeviceId, peerProfileId });
          const at = now();
          if (!Number.isSafeInteger(at) || !pair?.friendSinceMs || pair.blocked || pair.changedAtMs > at || !selected.route ||
              !['origin', 'relayId', 'generationId', 'tlsFingerprint'].every(key => selected.route[key] === route[key])) return null;
          return JSON.stringify({ type: 'pawtalk-relay-report', version: 1,
            relay: { origin: route.origin, id: route.relayId, generationId: route.generationId },
            ...(includePeerProfileId && { peerProfileId }), details: details.trim() }, null, 2);
        });
        authorized(event);
        foreground();
        document();
        if (!report || !requireCurrent()) return unavailable;
        await copyReport(report);
        return { status: 'copied' };
      }) ?? unavailable;
    } catch { authorized(event); return unavailable; }
  });

  ipcMain.handle('friends-relay-denylist-change', async (event, input, ...extra) => {
    authorized(event);
    const { relayId, denied, peerProfileId } = input ?? {};
    if (extra.length || !input || typeof input !== 'object' || !isId(relayId) || typeof denied !== 'boolean' ||
        !Object.hasOwn(input, 'relayId') || !Object.hasOwn(input, 'denied') || Reflect.ownKeys(input).length !== (denied ? 3 : 2) ||
        (denied && (!Object.hasOwn(input, 'peerProfileId') || !isId(peerProfileId)))) return { status: 'unavailable' };
    try {
      const foreground = captureForeground();
      const document = captureDocument(event);
      const result = await withSelectionAccess(async scope => {
        const { profileId, localDeviceId, storage } = scope;
        const requireCurrent = () => {
          try { foreground(); document(); } catch { return false; }
          return scope.requireCurrent();
        };
        return changeFriendsRelayDenylist({ storage, profileId, relayId, denied, requireCurrent,
          ...(denied && { async authorizeInTransaction(tx) {
            if (peerProfileId === profileId) return false;
            const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
            const { pair } = await pairs.readPairFromTransaction(tx, profileId, peerProfileId) ?? {};
            if (!pair?.friendSinceMs || pair.blocked || pair.changedAtMs > now()) return false;
            const current = await readFriendsRelaySelectionFromTransaction(tx, { localProfileId: profileId, localDeviceId, peerProfileId });
            return current.route?.relayId === relayId;
          } }) });
      });
      authorized(event);
      foreground();
      document();
      if (result === 'updated') {
        listCursors.clear();
        staged.clear();
        ++turn;
        try { onPolicyChanged?.(); } catch { /* The protected policy already committed. */ }
      }
      return { status: ['updated', 'unchanged'].includes(result) ? result : 'unavailable' };
    } catch { authorized(event); return { status: 'unavailable' }; }
  });

  async function prepare(event, load) {
    if (applying) return { status: 'unavailable' };
    const generation = ++turn;
    staged.clear();
    try {
      const foreground = captureForeground();
      const document = captureDocument(event);
      const proposals = await load();
      authorized(event);
      foreground();
      document();
      if (generation !== turn || applying) return { status: 'unavailable' };
      if (!proposals || proposals.status !== 'ready') return proposals ?? { status: 'unavailable' };
      const { peerProfileId, candidates } = proposals;
      const choices = candidates.map(candidate => {
        const token = randomBytes(16).toString('hex');
        staged.set(token, { ...candidate, peerProfileId, foreground, document });
        return { token, route: candidate.route };
      });
      return { status: 'ready', peerProfileId, choices };
    } catch {
      authorized(event);
      return { status: 'unavailable' };
    }
  }

  ipcMain.handle('friends-relay-choice-preview', async (event, text, ...extra) => {
    authorized(event);
    if (extra.length || typeof text !== 'string') return { status: 'invalid-card' };
    return prepare(event, async () => {
      const card = readVerifiedContactCard(text, now());
      if (card.status !== 'verified-card') return { status: card.status };
      const { profileId: peerProfileId, profileRoot: peerRoot, routes, purpose } = card.identity;
      if (purpose !== 'friend-request') return { status: 'none' };
      const candidates = routes.filter(route => {
        if (!isId(route.generationId)) return false;
        parseAutomaticRelayOrigin(route.origin);
        return true;
      });
      if (candidates.length === 0) return { status: 'none' };
      return withSelectionAccess(async scope => {
        if (scope.profileId === peerProfileId || !await canChoose(scope, peerProfileId, peerRoot)) return { status: 'unavailable' };
        const current = await selectedChoices(scope).read({ localDeviceId: scope.localDeviceId, peerProfileId });
        const policy = await scope.storage.transaction(tx => readFriendsRelayPolicyFromTransaction(tx, scope.profileId));
        if (!scope.requireCurrent() || now() >= card.expiresAtMs) return { status: 'unavailable' };
        const eligible = candidates.filter(route => !policy.deniedRelayIds.includes(route.relayId));
        if (!eligible.length) return { status: 'none' };
        return { status: 'ready', peerProfileId, candidates: eligible.map(route => ({ operation: 'select', route,
          profileId: scope.profileId, localDeviceId: scope.localDeviceId, revision: current.revision, expiresAtMs: card.expiresAtMs, peerRoot })) };
      });
    });
  });

  ipcMain.handle('friends-relay-revoke-preview', async (event, peerProfileId, ...extra) => {
    authorized(event);
    if (extra.length || !isId(peerProfileId)) return { status: 'unavailable' };
    return prepare(event, () => withSelectionAccess(async scope => {
      if (scope.profileId === peerProfileId) return { status: 'none' };
      const current = await selectedChoices(scope).read({ localDeviceId: scope.localDeviceId, peerProfileId });
      if (!scope.requireCurrent()) return { status: 'unavailable' };
      if (!current.route) return { status: 'none' };
      return { status: 'ready', peerProfileId, candidates: [{ operation: 'revoke', route: current.route,
        profileId: scope.profileId, localDeviceId: scope.localDeviceId, revision: current.revision }] };
    }));
  });

  ipcMain.handle('friends-relay-choice-apply', async (event, token, ...extra) => {
    authorized(event);
    if (applying || extra.length || !isToken(token)) return { status: 'unavailable' };
    const choice = staged.get(token);
    if (!choice) return { status: 'unavailable' };
    applying = true;
    staged.clear();
    try {
      choice.foreground();
      choice.document();
      const confirm = captureDocument(event);
      const { operation, route, peerProfileId, profileId, localDeviceId, revision, expiresAtMs, peerRoot } = choice;
      if (expiresAtMs !== undefined && now() >= expiresAtMs) return { status: 'unavailable' };
      const approved = await confirmChoice({ operation, peerProfileId, route });
      authorized(event);
      choice.document();
      confirm();
      if (approved !== true) return { status: 'cancelled' };
      const result = await withSelectionAccess(async scope => {
        const requireCurrent = () => {
          try { choice.document(); confirm(); } catch { return false; }
          return scope.requireCurrent() && (expiresAtMs === undefined || now() < expiresAtMs);
        };
        if (scope.profileId !== profileId || scope.localDeviceId !== localDeviceId || !requireCurrent()) return null;
        const selections = selectedChoices(scope, now);
        const input = { localDeviceId, peerProfileId, expectedRevision: revision, requireCurrent };
        return operation === 'select'
          ? selections.select({ ...input, route, authorizeInTransaction: tx => canChoose(scope, peerProfileId, peerRoot, tx) })
          : selections.revoke(input);
      });
      authorized(event);
      confirm();
      const status = result?.status;
      if (status === 'selected' || status === 'revoked') {
        listCursors.clear();
        try { onChanged?.(status); } catch { /* The protected choice already committed. */ }
      }
      return { status: ['selected', 'revoked', 'unchanged'].includes(status) ? status : 'unavailable' };
    } catch {
      authorized(event);
      return { status: 'unavailable' };
    } finally {
      applying = false;
    }
  });
}

module.exports = { registerFriendsRelaySelectionIPC };
