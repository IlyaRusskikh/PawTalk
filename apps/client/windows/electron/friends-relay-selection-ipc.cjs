'use strict';

const { randomBytes } = require('node:crypto');
const { readVerifiedContactCard } = require('./friends-contact-exchange.cjs');
const { parseAutomaticRelayOrigin } = require('./dm-relay-address.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { FriendsRelaySelections } = require('./friends-relay-selections.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);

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
  withSelectionAccess, confirmChoice, onChanged, now = Date.now }) {
  const staged = new Map();
  let turn = 0;
  let applying = false;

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
      const candidates = routes.filter(route => isId(route.generationId) && parseAutomaticRelayOrigin(route.origin).family === 0);
      if (candidates.length === 0) return { status: 'none' };
      return withSelectionAccess(async scope => {
        if (scope.profileId === peerProfileId || !await canChoose(scope, peerProfileId, peerRoot)) return { status: 'unavailable' };
        const current = await selectedChoices(scope).read({ localDeviceId: scope.localDeviceId, peerProfileId });
        if (!scope.requireCurrent() || now() >= card.expiresAtMs) return { status: 'unavailable' };
        return { status: 'ready', peerProfileId, candidates: candidates.map(route => ({ operation: 'select', route,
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
    if (applying || extra.length || typeof token !== 'string' || !/^[a-f0-9]{32}$/.test(token)) return { status: 'unavailable' };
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
