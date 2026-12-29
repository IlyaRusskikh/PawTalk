import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import contactExchange from '../electron/friends-contact-exchange.cjs';
import firstContactDispatch from '../electron/friends-first-contact-dispatch.cjs';
import firstContactIntent from '../electron/friends-first-contact-intent.cjs';
import rootIdentity from '../electron/friends-identity.cjs';
import pairModule from '../electron/friends-pair-store.cjs';
import selectionModule from '../electron/friends-relay-selections.cjs';
import requestProof from '../electron/friends-request-proof.cjs';
import transactionState from '../electron/dm-transactional-state.cjs';

const { serializeContactCard } = contactExchange;
const { createFriendsFirstContactDispatch } = firstContactDispatch;
const { listFirstContactIntents, loadFirstContactIntent, clearFirstContactIntent } = firstContactIntent;
const { FriendsIdentity } = rootIdentity;
const { FriendsPairStore } = pairModule;
const { FriendsRelaySelections } = selectionModule;
const { verifyPrivateFriendRequest } = requestProof;
const { DMTransactionalState } = transactionState;
const validAt = 1_700_000_000_000;
const id = value => value.toString(16).padStart(64, '0');
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
const affirmative = () => true;
const unavailable = { status: 'unavailable' };

function openFixtureSqlite(path) {
  const sqlite = new DatabaseSync(path);
  sqlite.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const select = sqlite.prepare('SELECT value FROM records WHERE key = ?');
  const insert = sqlite.prepare('INSERT INTO records VALUES (?, ?)');
  const put = sqlite.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = sqlite.prepare('DELETE FROM records WHERE key = ?');
  return { begin() { sqlite.exec('BEGIN IMMEDIATE'); }, commit() { sqlite.exec('COMMIT'); }, rollback() { sqlite.exec('ROLLBACK'); },
    get(key) { const row = select.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) { (insertOnly ? insert : put).run(key, value); }, remove(key) { remove.run(key); }, close() { sqlite.close(); } };
}

function newIdentity() {
  const entries = new Map();
  return new FriendsIdentity({ async load(key) { return entries.get(key) ?? null; }, async save(key, value) { entries.set(key, value); } });
}

async function fixture(t, native) {
  const identity = newIdentity();
  const { profileId } = await identity.create();
  const recipient = newIdentity();
  const { profileId: peerProfileId, profileKey: peerRoot } = await recipient.create();
  const localDeviceId = id(7);
  const route = { relayId: id(8), generationId: id(9), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(10) };
  const selectedScope = { localDeviceId, peerProfileId };
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-contact-dispatch-'));
  const path = join(directory, 'test.db');
  const key = randomBytes(32);
  const open = mode => new DMTransactionalState(native ? native.open(path, key, mode) : openFixtureSqlite(path), profileId);
  let storage = open('initialize');
  let currentTime = validAt;
  let currentDevice = localDeviceId;
  let allowed = true;
  let retireBeforeCommit = false;
  let approvals = 0;
  let signing = 0;
  const admission = { peerDeviceId: id(11), issuedNotBeforeMs: validAt - 100, expiresAtMs: validAt + 20_000 };
  const friendCode = Buffer.alloc(32, 42).toString('base64url');
  const provider = {
    get: () => identity.get(),
    async issuePrivateFriendRequest(input) { signing++; return identity.issuePrivateFriendRequest(input); },
  };
  const scope = () => ({ profileId, localDeviceId, requireCurrent: () => allowed,
    storage: { transaction: (work, beforeCommit) => storage.transaction(work, beforeCommit && (() => {
      if (retireBeforeCommit) allowed = false;
      beforeCommit();
    })) } });
  function dispatch(callback = async ({ withCurrent }) => {
    await withCurrent(() => {});
    return admission;
  }, options = {}) {
    return createFriendsFirstContactDispatch({ identity: provider, now: () => currentTime,
      readOwnDevice: () => ({ deviceId: currentDevice }), async resolveAdmission(args) {
        approvals++;
        assert.deepEqual(args.route, route);
        assert.equal(args.peerProfileId, peerProfileId);
        assert.equal(args.peerRoot, peerRoot);
        assert.equal(args.profileId, profileId);
        assert.equal(args.localDeviceId, localDeviceId);
        assert.equal(args.friendCode, friendCode);
        assert.match(args.requestId, /^[a-f0-9]{64}$/);
        assert.equal(typeof args.storage.transaction, 'function');
        assert.equal(args.requireCurrent(), true);
        return callback(args);
      }, ...options });
  }
  t.after(async () => { await storage.close(); key.fill(0); rmSync(directory, { recursive: true, force: true }); });

  const scopes = () => new FriendsRelaySelections({ storage, localProfileId: profileId });
  async function signedCard(cardRoute = route, purpose = cardRoute ? 'friend-request' : 'identity-only') {
    const expiresAtMs = validAt + 30_000;
    const result = await recipient.issuePrivateContactCard({ expectedProfileId: peerProfileId, selectedRoutes: cardRoute ? [cardRoute] : [],
      purpose, expiresAtMs, maxLifetimeMs: 60_000, clock: () => validAt,
      readRouteDisclosure: () => ({ profileId: peerProfileId, observedAtMs: validAt,
        routes: [{ route: cardRoute, disclose: true, use: true, validUntilMs: expiresAtMs }] }) });
    assert.equal(result.status, 'issued-card');
    return serializeContactCard(result.card);
  }

  const text = await signedCard();
  return { profileId, localDeviceId, peerProfileId, peerRoot, route, admission, friendCode, signedCard, dispatch, text,
    preview: (api, overrides) => api.preview({ scope: scope(), text, friendCode, requireCurrent: affirmative, ...overrides }),
    queue: (api, draft, overrides) => api.queue({ scope: scope(), draft, requireCurrent: affirmative, ...overrides }),
    async select() {
      const choices = scopes();
      const { revision } = await choices.read(selectedScope);
      assert.equal((await choices.select({ ...selectedScope, route, expectedRevision: revision, requireCurrent: affirmative })).status, 'selected');
    },
    async revoke() {
      const choices = scopes();
      const { revision } = await choices.read(selectedScope);
      assert.equal((await choices.revoke({ ...selectedScope, expectedRevision: revision, requireCurrent: affirmative })).status, 'revoked');
    },
    async updatePair(event) {
      const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
      const before = await pairs.readPair(profileId, peerProfileId);
      const { nextState } = applyFriendshipEvent({ localProfileId: profileId, peerProfileId, previous: before?.pair ?? null,
        nowMs: currentTime, maximumRequests: 8, policy: 'community-members', event });
      assert.ok(nextState);
      assert.equal(await pairs.compareAndSetPair(profileId, peerProfileId, before, { peerRoot, peerTrust: 'tofu', pair: nextState }), true);
    },
    list: () => listFirstContactIntents({ storage, localProfileId: profileId }),
    load: requestId => loadFirstContactIntent({ storage, localProfileId: profileId, requestId }),
    clear: intent => clearFirstContactIntent({ storage, intent }),
    counts: () => ({ approvals, signing }),
    retireAtCommit() { retireBeforeCommit = true; },
    setTime(value) { currentTime = value; },
    setDevice(value) { currentDevice = value; },
    async reopen() { await storage.close(); storage = open('open'); },
  };
}

test('gated v2 dispatch retains unsigned intent across restart before recipient roster lookup', async t => {
  const f = await fixture(t);
  await f.select();
  const api = f.dispatch(undefined, { enableV2: true });
  const preview = await f.preview(api);
  assert.equal(preview.status, 'ready');
  const queued = await f.queue(api, preview.draft);
  assert.equal(queued.status, 'queued');
  const saved = await f.load(queued.requestId);
  assert.equal(saved.proof.version, 2);
  assert.equal(saved.proof.signature, undefined);
  await f.reopen();
  assert.deepEqual(await f.load(queued.requestId), saved);
});

test('preview verifies only locally and requires the exact already selected signed route', async t => {
  const f = await fixture(t);
  const api = f.dispatch();
  assert.deepEqual(await f.preview(api), { status: 'selection-required' });
  await f.select();
  assert.deepEqual(await f.preview(api, { friendCode: ` ${f.friendCode}` }), { status: 'invalid-code' });
  assert.deepEqual(await f.preview(api, { text: `${f.text}x` }), { status: 'invalid-card' });
  assert.deepEqual(await f.preview(api, { text: await f.signedCard({ ...f.route, tlsFingerprint: id(77) }) }), { status: 'selection-required' });
  assert.deepEqual(await f.preview(api, { text: await f.signedCard(null) }), unavailable);
  const result = await f.preview(api);
  assert.deepEqual(result, { status: 'ready', draft: {}, peerProfileId: f.peerProfileId, route: f.route });
  assert.equal(JSON.stringify(result).includes(f.friendCode), false);
  assert.equal(JSON.stringify(result).includes(f.peerRoot), false);
  assert.deepEqual(await f.queue(api, { ...result.draft }), unavailable);
  assert.deepEqual(f.counts(), { approvals: 0, signing: 0 });
  assert.deepEqual(await f.list(), []);
});

test('a room request signs and persists only under the verified temporary lease', async t => {
  const f = await fixture(t);
  const serverId = 'c'.repeat(32);
  const temporaryRoom = { serverId, endpointId: id(90), authorityId: id(91) };
  const route = { ...f.route, origin: 'https://192.168.10.2:8443' };
  const text = await f.signedCard(null, 'friend-request');
  const validate = t.mock.fn(async input => {
    assert.equal(input.serverId, serverId);
    assert.equal(input.requireCurrent(), true);
    return { route, ...temporaryRoom };
  });
  let live = false;
  let handoffs = 0;
  let releases = 0;
  const authority = work => live ? work(() => live) : null;
  const api = f.dispatch(undefined, { inspectTemporaryRoute: validate, async resolveAdmission(input) {
    assert.deepEqual(input.temporaryRoom, temporaryRoom);
    assert.deepEqual(input.route, route);
    if (!live) return null;
    await input.withCurrent(() => handoffs++, authority);
    return { ...f.admission, holdQueue: authority, release: () => releases++ };
  } });
  assert.deepEqual(await f.preview(api, { text }), unavailable);
  assert.deepEqual(await f.preview(api, { serverId }), unavailable);
  assert.equal(validate.mock.callCount(), 0);
  const preview = await f.preview(api, { text, serverId });
  assert.deepEqual(preview, { status: 'ready', draft: {}, peerProfileId: f.peerProfileId, route, serverId });
  assert.deepEqual(await f.queue(api, preview.draft), unavailable);
  assert.equal(f.counts().signing, 0);
  assert.equal(handoffs, 0);
  live = true;
  const result = await f.queue(api, preview.draft);
  assert.equal(result.status, 'queued');
  assert.equal(handoffs, 1);
  assert.equal(releases, 1);
  const saved = await f.load(result.requestId);
  assert.deepEqual(saved.temporaryRoom, temporaryRoom);
  assert.deepEqual(saved.peerCard.routes, []);
  assert.equal(JSON.stringify(saved).includes(route.origin), false);
  assert.deepEqual(await f.queue(api, preview.draft), { ...result, status: 'already-queued' });
  assert.equal(handoffs, 1);
});

async function verifyDurableQueue(t, native) {
  const f = await fixture(t, native);
  await f.select();
  let handoffs = 0;
  let staleHandoff;
  const api = f.dispatch(async ({ withCurrent }) => {
    staleHandoff = withCurrent;
    await withCurrent(() => { handoffs++; });
    assert.deepEqual(await f.list(), []);
    return f.admission;
  });
  const { draft } = await f.preview(api);
  const queued = await f.queue(api, draft);
  assert.equal(queued.status, 'queued');
  assert.match(queued.requestId, /^[a-f0-9]{64}$/);
  const persisted = await f.load(queued.requestId);
  assert.equal(persisted.friendCode, f.friendCode);
  assert.equal(persisted.expectedPairRevision, 0);
  assert.equal(persisted.peerDeviceId, f.admission.peerDeviceId);
  assert.deepEqual(persisted.peerCard.routes, [f.route]);
  const verified = await verifyPrivateFriendRequest({ proof: persisted.proof, expectedSenderProfileId: f.profileId,
    expectedRecipientProfileId: f.peerProfileId, pinnedSenderRoot: persisted.proof.senderRoot, nowMs: validAt });
  assert.equal(verified.status, 'verified');
  assert.deepEqual(await f.list(), [{ requestId: queued.requestId, peerProfileId: f.peerProfileId,
    peerDeviceId: f.admission.peerDeviceId, expiresAtMs: f.admission.expiresAtMs }]);
  await assert.rejects(staleHandoff(() => { handoffs++; }));
  assert.equal(handoffs, 1);
  await f.reopen();
  const resumed = f.dispatch();
  assert.deepEqual(await f.queue(resumed, (await f.preview(resumed)).draft), { status: 'already-queued', requestId: queued.requestId });
  assert.deepEqual(await f.load(queued.requestId), persisted);
  assert.deepEqual(f.counts(), { approvals: 1, signing: 1 });

  const { request } = verified;
  await f.updatePair({ request, kind: 'request', actorProfileId: f.profileId, proofKind: 'targeted-friend-code', expectedRevision: 0 });
  assert.equal(await f.clear(persisted), true);
  assert.deepEqual(await f.queue(resumed, (await f.preview(resumed)).draft), { status: 'already-queued', requestId: queued.requestId });
  assert.deepEqual(await f.list(), []);
  assert.deepEqual(f.counts(), { approvals: 1, signing: 1 });
}

test('the exact protected intent is restored on restart without a second admission or signature', t => verifyDurableQueue(t));
test('native SQLCipher retains first-contact request identity and exact retry after reopen', { skip: !nativePath },
  t => verifyDurableQueue(t, createRequire(import.meta.url)(resolve(nativePath))));

test('selection replacement and device rotation invalidate an already confirmed preview', async t => {
  const f = await fixture(t);
  const api = f.dispatch();
  await f.select();
  const before = await f.preview(api);
  await f.revoke();
  await f.select();
  assert.deepEqual(await f.queue(api, before.draft), unavailable);
  const current = await f.preview(api);
  f.setDevice(id(99));
  assert.deepEqual(await f.queue(api, current.draft), unavailable);
  assert.deepEqual(f.counts(), { approvals: 0, signing: 0 });
});

test('a route revoke during admission prevents its handoff and reuse of its reply', async t => {
  const f = await fixture(t);
  await f.select();
  let sent = false;
  const api = f.dispatch(async ({ withCurrent }) => {
    await f.revoke();
    await assert.rejects(withCurrent(() => { sent = true; }));
    return f.admission;
  });
  const { draft } = await f.preview(api);
  assert.deepEqual(await f.queue(api, draft), unavailable);
  assert.equal(sent, false);
  assert.deepEqual(f.counts(), { approvals: 1, signing: 0 });
  assert.deepEqual(await f.list(), []);
});

test('pair changes, expiration and late loss of the protected writer deny intent publication', async t => {
  const blocked = await fixture(t);
  await blocked.select();
  const blockedApi = blocked.dispatch(async ({ withCurrent }) => {
    await withCurrent(() => {});
    await blocked.updatePair({ kind: 'block', actorProfileId: blocked.profileId, expectedRevision: 0 });
    return blocked.admission;
  });
  assert.deepEqual(await blocked.queue(blockedApi, (await blocked.preview(blockedApi)).draft), unavailable);
  assert.deepEqual(blocked.counts(), { approvals: 1, signing: 0 });
  assert.deepEqual(await blocked.list(), []);

  const expired = await fixture(t);
  await expired.select();
  const expiredApi = expired.dispatch(async ({ withCurrent }) => {
    await withCurrent(() => {});
    expired.setTime(expired.admission.expiresAtMs);
    return expired.admission;
  });
  assert.deepEqual(await expired.queue(expiredApi, (await expired.preview(expiredApi)).draft), { status: 'expired' });
  assert.deepEqual(expired.counts(), { approvals: 1, signing: 0 });
  assert.deepEqual(await expired.list(), []);

  const locked = await fixture(t);
  await locked.select();
  const lockedApi = locked.dispatch();
  const { draft } = await locked.preview(lockedApi);
  locked.retireAtCommit();
  assert.deepEqual(await locked.queue(lockedApi, draft), unavailable);
  assert.deepEqual(locked.counts(), { approvals: 1, signing: 1 });
  assert.deepEqual(await locked.list(), []);
});

test('an admission is usable only after one completed guarded handoff', async t => {
  const f = await fixture(t);
  await f.select();
  const missing = f.dispatch(async () => f.admission);
  assert.deepEqual(await f.queue(missing, (await f.preview(missing)).draft), unavailable);
  assert.deepEqual(await f.list(), []);
  const revoked = f.dispatch(async ({ withCurrent }) => {
    await assert.rejects(withCurrent(() => assert.fail('retired admission sent the code'), work => work(() => false)));
    return f.admission;
  });
  assert.deepEqual(await f.queue(revoked, (await f.preview(revoked)).draft), unavailable);
  assert.deepEqual(await f.list(), []);
  const repeated = f.dispatch(async ({ withCurrent }) => {
    await withCurrent(() => {});
    await assert.rejects(withCurrent(() => assert.fail('second handoff started')));
    return f.admission;
  });
  assert.equal((await f.queue(repeated, (await f.preview(repeated)).draft)).status, 'queued');
});

test('recipient and grant authority can fence the protected queue commit after lookup', async t => {
  const f = await fixture(t);
  await f.select();
  const api = f.dispatch(async ({ withCurrent, requireQueueCurrent }) => {
    await withCurrent(() => {});
    return { ...f.admission, holdQueue(work) {
      assert.equal(requireQueueCurrent(), true);
      let checks = 0;
      return work(() => ++checks < 3);
    } };
  });
  assert.deepEqual(await f.queue(api, (await f.preview(api)).draft), unavailable);
  assert.deepEqual(await f.list(), []);
  assert.equal(f.counts().signing, 1);
});
