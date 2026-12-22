import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import cardModule from '../electron/friends-contact-card.cjs';
import contactExchange from '../electron/friends-contact-exchange.cjs';
import revocations from '../electron/friends-consent-revocations.cjs';
import identities from '../electron/friends-root-public.cjs';
import selectionIPC from '../electron/friends-relay-selection-ipc.cjs';
import selections from '../electron/friends-relay-selections.cjs';
import pairs from '../electron/friends-pair-store.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { preparePrivateContactCard } = cardModule;
const { inspectContactCard, serializeContactCard } = contactExchange;
const { listFriendsConsentRevocations, trackFriendsConsentFromTransaction } = revocations;
const { friendsProfileIdForRoot } = identities;
const { registerFriendsRelaySelectionIPC } = selectionIPC;
const { FriendsRelaySelections } = selections;
const { FriendsPairStore } = pairs;
const { DMTransactionalState } = transactional;
const id = character => character.repeat(64);
const localProfileId = id('a');
const originalDevice = id('b');
const firstRoute = { relayId: id('1'), generationId: id('2'), origin: 'https://relay.pawtalk.net', tlsFingerprint: id('3') };
const secondRoute = { relayId: id('4'), generationId: id('5'), origin: 'https://alternate.pawtalk.net', tlsFingerprint: id('6') };
const at = 1_800_000_000_000;

function card(issuer, routes, purpose = 'friend-request') {
  const expiresAtMs = at + 5000;
  const prepared = preparePrivateContactCard({ profileId: issuer.profileId, profileRoot: issuer.root, routes, purpose,
    expiresAtMs, maxLifetimeMs: 5000, clock: () => at, readRouteDisclosure: () => ({
      profileId: issuer.profileId, observedAtMs: at, routes: routes.map(route => ({ route, disclose: true, use: true, validUntilMs: expiresAtMs })),
    }) });
  assert.equal(prepared.status, 'prepared-card');
  return serializeContactCard({ ...prepared.card, signature: sign(null, prepared.frame, issuer.privateKey).toString('base64url') });
}

function fixture(t) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  const issuer = { root, privateKey, profileId: friendsProfileIdForRoot(root) };
  let persisted = new Map();
  let working;
  const storage = new DMTransactionalState({
    begin() { working = new Map(persisted); },
    commit() { persisted = working; },
    rollback() { working = undefined; },
    get(key) { return working.has(key) ? Buffer.from(working.get(key)) : null; },
    put(key, value) { working.set(key, Buffer.from(value)); },
    remove(key) { working.delete(key); },
    listFriendsPairPeers(owner, before, limit) {
      const prefix = 'state.friends-pair.' + owner + '.';
      return [...working.keys()].filter(key => key.startsWith(prefix)).map(key => key.slice(prefix.length))
        .filter(peer => !before || peer < before).sort().reverse().slice(0, limit);
    },
    close() {},
  }, localProfileId);
  t.after(() => storage.close());
  const choices = new FriendsRelaySelections({ storage, localProfileId });
  const pairStore = new FriendsPairStore({ storage, localProfileId });
  const handlers = new Map();
  const event = { authorized: true };
  let epoch = 0;
  let windowRevision = 0;
  let currentDevice = originalDevice;
  let currentProfile = localProfileId;
  let currentTime = at;
  let confirm = () => true;
  let changes = 0;
  const clipboard = [];
  const show = t.mock.fn(async choice => confirm(choice));
  const scope = { localDeviceId: originalDevice, peerProfileId: issuer.profileId };
  const withSelectionAccess = t.mock.fn(async work => {
    const captured = windowRevision;
    return work({ storage, profileId: currentProfile, localDeviceId: currentDevice, requireCurrent: () => captured === windowRevision });
  });
  registerFriendsRelaySelectionIPC({
    ipcMain: { handle(name, handler) { handlers.set(name, handler); } },
    authorized(input) { if (!input.authorized) throw new Error('Unauthorized IPC'); },
    captureForeground() {
      const captured = windowRevision;
      return () => { if (captured !== windowRevision) throw new Error('Foreground changed'); };
    },
    captureDocument() {
      const captured = epoch;
      return () => { if (captured !== epoch) throw new Error('Document changed'); };
    },
    withSelectionAccess, confirmChoice: show, copyReport: text => clipboard.push(JSON.parse(text)),
    onChanged: () => { changes++; }, now: () => currentTime,
  });
  return { issuer, show, event, scope, choices, storage, withSelectionAccess, clipboard, changes: () => changes,
    preview: (...args) => handlers.get('friends-relay-choice-preview')(event, ...args),
    list: (...args) => handlers.get('friends-relay-selections-list')(event, ...args),
    denylist: (...args) => handlers.get('friends-relay-denylist-read')(event, ...args),
    setAutoAdd: (...args) => handlers.get('friends-relay-auto-add-set')(event, ...args),
    copyReport: (...args) => handlers.get('friends-relay-report-copy')(event, ...args),
    setDenied: (...args) => handlers.get('friends-relay-denylist-change')(event, ...args),
    reviewRevoke: (...args) => handlers.get('friends-relay-revoke-preview')(event, ...args),
    apply: (...args) => handlers.get('friends-relay-choice-apply')(event, ...args),
    confirmWith(value) { confirm = value; },
    async accept(contact = issuer, alias) {
      const peer = contact.profileId;
      assert.equal(await pairStore.compareAndSetPair(localProfileId, peer, null, {
        peerRoot: contact.root, peerTrust: 'tofu', pair: { localProfileId, peerProfileId: peer, blocked: false, revision: 1,
          changedAtMs: at, closedThroughMs: 0, friendSinceMs: at, requests: [{ requestId: id('7'), requestDigest: id('8'),
            issuedAtMs: at - 1, expiresAtMs: at + 1, senderProfileId: localProfileId, recipientProfileId: peer, status: 'accepted' }] },
      }), true);
      if (alias) await storage.transaction(tx => pairStore.writeAliasFromTransaction(tx, localProfileId, peer, alias));
    },
    blockIssuer() {
      return pairStore.compareAndSetPair(localProfileId, issuer.profileId, null, {
        peerRoot: issuer.root, peerTrust: 'tofu', pair: {
          localProfileId, peerProfileId: issuer.profileId, blocked: true, revision: 1,
          changedAtMs: at, closedThroughMs: at, friendSinceMs: null, requests: [],
        },
      });
    },
    expireCard() { currentTime = at + 5000; }, changeDevice() { currentDevice = id('d'); },
    changeProfile() { currentProfile = id('e'); }, blur() { windowRevision++; }, navigate() { epoch++; },
  };
}

test('a local Relay ID block suppresses signed choices, survives local route removal, and leaves friendship available', async t => {
  const f = fixture(t);
  await f.accept(f.issuer, 'Paw relay friend');
  const signed = card(f.issuer, [firstRoute, secondRoute]);
  const ready = await f.preview(signed);
  assert.equal((await f.apply(ready.choices[0].token)).status, 'selected');
  const block = { denied: true, relayId: firstRoute.relayId, peerProfileId: f.issuer.profileId };
  assert.deepEqual(await f.setDenied({ ...block, relayId: secondRoute.relayId }), { status: 'unavailable' });
  assert.deepEqual(await f.setDenied(block), { status: 'updated' });
  assert.deepEqual(await f.denylist(), { status: 'ready', relayIds: [firstRoute.relayId], autoAdd: true });
  const listed = await f.list(null);
  assert.deepEqual(listed.items, [{ peerProfileId: f.issuer.profileId, alias: 'Paw relay friend', blocked: true, route: firstRoute }]);
  assert.deepEqual((await f.preview(signed)).choices.map(choice => choice.route), [secondRoute]);
  const revoke = await f.reviewRevoke(f.issuer.profileId);
  assert.equal((await f.apply(revoke.choices[0].token)).status, 'revoked');
  assert.deepEqual(await f.list(null), { status: 'ready', items: [], nextCursor: null });
  assert.deepEqual(await f.denylist(), { status: 'ready', relayIds: [firstRoute.relayId], autoAdd: true });
  assert.deepEqual(await f.setDenied({ relayId: firstRoute.relayId, denied: false }), { status: 'updated' });
  assert.deepEqual((await f.preview(signed)).choices.map(choice => choice.route), [firstRoute, secondRoute]);
  assert.equal((await f.choices.read(f.scope)).route, null);
});

test('protected automatic selection preference changes independently and survives a late renderer request', async t => {
  const f = fixture(t);
  assert.deepEqual(await f.denylist(), { status: 'ready', relayIds: [], autoAdd: true });
  assert.deepEqual(await f.setAutoAdd({ enabled: false }), { status: 'unavailable' });
  assert.deepEqual(await f.setAutoAdd(false), { status: 'updated' });
  assert.deepEqual(await f.setAutoAdd(false), { status: 'unchanged' });
  assert.deepEqual(await f.denylist(), { status: 'ready', relayIds: [], autoAdd: false });
  const stale = f.setAutoAdd(true);
  f.navigate();
  assert.deepEqual(await stale, { status: 'unavailable' });
  assert.deepEqual(await f.denylist(), { status: 'ready', relayIds: [], autoAdd: false });
});

test('a report copies only deliberate data for the exact Relay, including after a local Relay block', async t => {
  const f = fixture(t);
  const peerProfileId = f.issuer.profileId;
  const input = { peerProfileId, route: firstRoute, includePeerProfileId: false, details: '  Repeated unsolicited requests  ' };
  const unavailable = { status: 'unavailable' };
  const signed = card(f.issuer, [firstRoute, secondRoute]);
  const preview = await f.preview(signed);
  assert.equal((await f.apply(preview.choices[0].token)).status, 'selected');
  assert.deepEqual(await f.copyReport(input), unavailable);
  await f.accept(f.issuer, 'Local alias');
  assert.deepEqual(await f.copyReport({ ...input, route: secondRoute }), unavailable);
  assert.deepEqual(await f.copyReport({ ...input, details: '' }), unavailable);
  assert.deepEqual(await f.copyReport({ ...input, details: 'x'.repeat(2001) }), unavailable);
  assert.deepEqual(await f.copyReport({ ...input, includeHistory: true }), unavailable);
  assert.deepEqual(f.clipboard, []);
  assert.deepEqual(await f.setDenied({ relayId: firstRoute.relayId, peerProfileId, denied: true }), { status: 'updated' });
  const basic = { type: 'pawtalk-relay-report', version: 1,
    relay: { origin: firstRoute.origin, id: firstRoute.relayId, generationId: firstRoute.generationId },
    details: 'Repeated unsolicited requests' };
  assert.deepEqual(await f.copyReport(input), { status: 'copied' });
  assert.deepEqual(await f.copyReport({ ...input, includePeerProfileId: true }), { status: 'copied' });
  assert.deepEqual(f.clipboard, [basic, { ...basic, peerProfileId }]);
  const stale = f.copyReport(input);
  f.navigate();
  assert.deepEqual(await stale, unavailable);
  const remove = await f.reviewRevoke(peerProfileId);
  assert.equal((await f.apply(remove.choices[0].token)).status, 'revoked');
  assert.deepEqual(await f.copyReport(input), unavailable);
  assert.equal(f.clipboard.length, 2);
});

test('Relay list returns only protected selections for confirmed contacts and fences continuation', async t => {
  const f = fixture(t);
  const empty = { status: 'ready', items: [], nextCursor: null };
  const unavailable = { status: 'unavailable' };
  const offered = await f.preview(card(f.issuer, [firstRoute]));
  assert.equal((await f.apply(offered.choices[0].token)).status, 'selected');
  assert.deepEqual(await f.list(null), empty, 'an unconfirmed contact is not a listed choice');
  await f.accept(f.issuer, 'Expected contact');
  const selected = { peerProfileId: f.issuer.profileId, route: firstRoute, alias: 'Expected contact' };
  assert.deepEqual(await f.list(null), { ...empty, items: [selected] });
  for (let i = 0; i < 21; i++) {
    const root = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
    await f.accept({ root, profileId: friendsProfileIdForRoot(root) });
  }
  const page = await f.list(null);
  assert.match(page.nextCursor, /^[a-f0-9]{32}$/);
  const tail = await f.list(page.nextCursor);
  assert.deepEqual([...page.items, ...tail.items], [selected]);
  assert.equal(tail.nextCursor, null);
  assert.deepEqual(await f.list(null, { profileId: localProfileId }), unavailable);
  assert.deepEqual(await f.list(f.issuer.profileId), unavailable);
  assert.equal(f.show.mock.callCount(), 1, 'the only prompt was for the explicit signed-card selection');
  f.navigate();
  assert.deepEqual(await f.list(page.nextCursor), unavailable);
  const fresh = await f.list(null);
  f.changeDevice();
  assert.deepEqual(await f.list(fresh.nextCursor), unavailable);
  f.event.authorized = false;
  await assert.rejects(f.list(null), /Unauthorized IPC/);
});

test('signed DNS routes are proposals until the exact selected candidate is explicitly confirmed', async t => {
  const f = fixture(t);
  const text = card(f.issuer, [firstRoute, secondRoute]);
  assert.deepEqual(inspectContactCard(text, at), { status: 'verified-card', profileId: f.issuer.profileId });
  const preview = await f.preview(text);
  assert.equal(preview.status, 'ready');
  assert.equal(preview.peerProfileId, f.issuer.profileId);
  assert.deepEqual(preview.choices.map(choice => choice.route), [firstRoute, secondRoute]);
  assert.equal((await f.choices.read(f.scope)).route, null);
  assert.equal(f.show.mock.callCount(), 0);
  assert.deepEqual(await f.apply({ ...secondRoute }), { status: 'unavailable' });
  assert.deepEqual(await f.apply(preview.choices[1].token, { route: firstRoute }), { status: 'unavailable' });
  f.confirmWith(() => { f.blur(); return true; });
  assert.deepEqual(await f.apply(preview.choices[1].token), { status: 'selected' });
  assert.deepEqual(f.show.mock.calls[0].arguments, [{ operation: 'select', peerProfileId: f.issuer.profileId, route: secondRoute }]);
  assert.deepEqual((await f.choices.read(f.scope)).route, secondRoute);
  assert.deepEqual(await f.apply(preview.choices[0].token), { status: 'unavailable' });
  assert.equal(f.changes(), 1);

  f.expireCard();
  const revoke = await f.reviewRevoke(f.issuer.profileId);
  assert.equal(revoke.status, 'ready');
  assert.deepEqual(revoke.choices[0].route, secondRoute);
  assert.deepEqual(await f.apply(revoke.choices[0].token), { status: 'revoked' });
  assert.equal((await f.choices.read(f.scope)).route, null);
  assert.equal(f.changes(), 2);
});

test('signed public IP routes can be selected with an exact confirmation', async t => {
  const f = fixture(t);
  const route = { ...firstRoute, origin: 'https://8.8.8.8' };
  const preview = await f.preview(card(f.issuer, [route]));
  assert.equal(preview.status, 'ready');
  assert.deepEqual(preview.choices.map(choice => choice.route), [route]);
  assert.equal((await f.choices.read(f.scope)).route, null);
  assert.deepEqual(await f.apply(preview.choices[0].token), { status: 'selected' });
  assert.deepEqual(f.show.mock.calls[0].arguments, [{ operation: 'select', peerProfileId: f.issuer.profileId, route }]);
});

test('identity-only cards, raw endpoints and unauthorized frames cannot stage a route choice', async t => {
  const f = fixture(t);
  for (const text of [card(f.issuer, [], 'identity-only'), card(f.issuer, [firstRoute], 'identity-only')]) {
    assert.deepEqual(await f.preview(text), { status: 'none' });
  }
  for (const text of [firstRoute.origin, '{"route":"https://relay.pawtalk.net"}', firstRoute]) {
    assert.deepEqual(await f.preview(text), { status: 'invalid-card' });
  }
  assert.equal(f.withSelectionAccess.mock.callCount(), 0);
  f.event.authorized = false;
  await assert.rejects(f.preview(card(f.issuer, [firstRoute])), /Unauthorized IPC/);
  await assert.rejects(f.reviewRevoke(f.issuer.profileId), /Unauthorized IPC/);
});

test('confirmed Relay replacement and opt-out notify the outbox with the previous consent already queued', async t => {
  const f = fixture(t);
  const preview = () => f.preview(card(f.issuer, [firstRoute, secondRoute]));
  assert.deepEqual(await f.apply((await preview()).choices[0].token), { status: 'selected' });
  const offers = [firstRoute, secondRoute].map((route, index) => ({ localProfileId,
    job: { ...f.scope, route, peerDeviceId: id('c'), requestId: id('d') },
    digest: id(String(7 + index)), nowMs: at, routeExpiresAtMs: at + 20_000 }));
  for (const offer of offers) assert.equal(await f.storage.transaction(tx => trackFriendsConsentFromTransaction(tx, offer)), true);
  const pending = () => listFriendsConsentRevocations({ storage: f.storage, localProfileId, nowMs: at });

  assert.deepEqual(await f.apply((await preview()).choices[0].token), { status: 'unchanged' });
  f.confirmWith(() => false);
  assert.deepEqual(await f.apply((await f.reviewRevoke(f.issuer.profileId)).choices[0].token), { status: 'cancelled' });
  assert.deepEqual(await pending(), []);
  assert.equal(f.changes(), 1);

  f.confirmWith(() => true);
  assert.deepEqual(await f.apply((await preview()).choices[1].token), { status: 'selected' });
  assert.equal(f.changes(), 2);
  assert.deepEqual((await pending()).map(item => item.digest), [offers[0].digest]);
  assert.deepEqual(await f.apply((await f.reviewRevoke(f.issuer.profileId)).choices[0].token), { status: 'revoked' });
  assert.equal(f.changes(), 3);
  assert.deepEqual((await pending()).map(item => item.digest), offers.map(item => item.digest));
});

test('cancelled or stale confirmations never write the protected Relay preference', async t => {
  for (const reason of ['cancelled', 'device', 'profile', 'document', 'expired', 'newer-selection', 'blocked', 'blur-before-confirm']) {
    await t.test(reason, async subtest => {
      const f = fixture(subtest);
      const preview = await f.preview(card(f.issuer, [firstRoute]));
      const token = preview.choices[0].token;
      if (reason === 'blur-before-confirm') f.blur();
      f.confirmWith(async () => {
        if (reason === 'device') f.changeDevice();
        if (reason === 'profile') f.changeProfile();
        if (reason === 'document') f.navigate();
        if (reason === 'expired') f.expireCard();
        if (reason === 'blocked') assert.equal(await f.blockIssuer(), true);
        if (reason === 'newer-selection') await f.choices.select({ ...f.scope, route: secondRoute, expectedRevision: 0, requireCurrent: () => true });
        return reason !== 'cancelled';
      });
      assert.deepEqual(await f.apply(token), { status: reason === 'cancelled' ? 'cancelled' : 'unavailable' });
      assert.equal(f.show.mock.callCount(), reason === 'blur-before-confirm' ? 0 : 1);
      assert.deepEqual((await f.choices.read(f.scope)).route, reason === 'newer-selection' ? secondRoute : null);
      assert.equal(f.changes(), 0);
    });
  }
});
