import assert from 'node:assert/strict';
import test from 'node:test';
import contactExchange from '../electron/friends-contact-exchange.cjs';
import identityModule from '../electron/friends-identity.cjs';
import ownInvites from '../electron/friends-temporary-own-invites.cjs';
import inviteStore from '../electron/friends-own-invite-store.cjs';

const { readVerifiedSignedContactCard } = contactExchange;
const { FriendsIdentity } = identityModule;
const { createFriendsTemporaryOwnInvites } = ownInvites;
const { createFriendsOwnInviteStore } = inviteStore;
const id = value => value.repeat(64);
const room = '8'.repeat(32);
const deviceId = id('d');
const now = 1_800_000_000_000;
const relayExpiry = now + 60_000;
const leaseExpiry = now + 30_000;
const expected = Object.freeze({ endpointId: id('a'), authorityId: id('b'), relayId: id('c'), generationId: id('e') });
const route = Object.freeze({ relayId: expected.relayId, generationId: expected.generationId,
  origin: 'https://10.12.13.14:7443', tlsFingerprint: id('f') });
const temporaryRoom = Object.freeze({ serverId: room, ...expected });
const bearer = Buffer.alloc(32, 7).toString('base64url');

async function fixture() {
  const credentials = new Map();
  const identity = new FriendsIdentity({ async load(key) { return credentials.get(key) ?? null; },
    async save(key, value) { credentials.set(key, value); } });
  const { profileId } = await identity.create();
  let state = new Map();
  let entered = false;
  const names = (namespace, key) => `${namespace}:${key}`;
  const storage = { async transaction(work, beforeCommit) {
    assert.equal(entered, false, 'local operations must not nest the protected writer');
    entered = true;
    const draft = new Map(state);
    try {
      const result = await work({ readInboxActivityHead() {},
        getState(namespace, key) { const data = draft.get(names(namespace, key)); return data ? Buffer.from(data) : null; },
        putState(namespace, key, value) { draft.set(names(namespace, key), Buffer.from(value)); },
        removeState(namespace, key) { draft.delete(names(namespace, key)); },
      });
      beforeCommit?.();
      state = draft;
      return result;
    } finally { entered = false; }
  } };
  const events = [];
  let admitted = true;
  let publication = true;
  let loseReply = false;
  let current = true;
  const scope = { storage, profileId, localDeviceId: deviceId, signal: new AbortController().signal, requireCurrent: () => true };
  const input = { scope, serverId: room, expected, current: () => current };
  const journal = createFriendsOwnInviteStore({ storage, profileId, deviceId });
  const readJournal = () => journal.list({ temporaryRoom, requireCurrent: () => true });
  const service = createFriendsTemporaryOwnInvites({ identity, api: {}, ordinaryPreKeys: { lifetimeMs: 120_000 }, clock: () => now,
    async acquireRoute(args) {
      if (!admitted || args.serverId !== room || !args.requireCurrent() ||
          (args.expected && Object.keys(expected).some(key => args.expected[key] !== expected[key]))) return null;
      assert.equal(args.profileId, profileId);
      assert.equal(args.deviceId, deviceId);
      const controller = new AbortController();
      const live = () => !controller.signal.aborted && args.requireCurrent();
      const lease = { route, endpointId: expected.endpointId, authorityId: expected.authorityId, rosterHead: id('1'),
        async withAuthority(work) { if (!live()) return null; const result = await work(live); return live() ? result : null; },
        withCurrent(work) { if (!live()) return null; work(live); return true; },
        signChallenge() {}, openTLS() {}, signal: controller.signal,
        release() { controller.abort(); events.push('release'); },
      };
      return Object.freeze(lease);
    },
    async openMailbox(options) {
      assert.equal(options.origin, route.origin);
      assert.deepEqual(options.expected, { profileId, deviceId, relayId: expected.relayId, generationId: expected.generationId,
        fingerprint: route.tlsFingerprint, rosterHead: id('1'), scopes: 2 });
      assert.equal(options.withHandshakeSend(() => { events.push('mailbox'); }), true);
      return { close() { events.push('close'); } };
    },
    async publishPreKey(options) {
      assert.deepEqual(options.temporaryRoom, { endpointId: expected.endpointId, relayId: expected.relayId, generationId: expected.generationId });
      assert.equal(options.signal, options.lease.signal);
      if (!publication) return false;
      events.push('published');
      return true;
    },
    async changeCode({ operation, codeId, finalizeIssue, temporaryLease }) {
      const current = (await readJournal()).items.find(entry => entry.codeId === codeId);
      assert.ok(current, 'record issue intent before the Relay can allocate a bearer');
      events.push(operation);
      if (operation === 'revoke') return { status: 'revoked' };
      assert.equal(current.expiresAtMs, null);
      if (loseReply) return { status: 'indeterminate' };
      return await temporaryLease.withAuthority(guard => finalizeIssue({ friendCode: bearer, expiresAtMs: relayExpiry },
        { validUntilMs: leaseExpiry, requireCurrent: guard })) ?? { status: 'indeterminate' };
    },
  });
  return { service, input, readJournal, events, stopAdmission() { admitted = false; }, preventPublication() { publication = false; },
    loseReply() { loseReply = true; }, retire() { current = false; }, raw: () => [...state.values()] };
}

test('a temporary invite exposes a valid routes-empty card only after key publication and durable reception', async () => {
  const f = await fixture();
  const result = await f.service.issue({ ...f.input, async activateReception({ scope, temporaryRoute, validUntilMs, requireCurrent }) {
    assert.equal(scope, f.input.scope);
    assert.deepEqual(temporaryRoute, { serverId: room, expected });
    assert.equal(validUntilMs, leaseExpiry);
    assert.equal(requireCurrent(), true);
    assert.deepEqual(f.events, ['mailbox', 'published', 'close', 'issue']);
    const { items } = await f.readJournal();
    assert.equal(items[0].expiresAtMs, relayExpiry);
    f.events.push('activated');
    return true;
  } });
  assert.equal(result.status, 'issued');
  assert.equal(result.friendCode, bearer);
  assert.equal(result.expiresAtMs, leaseExpiry);
  const card = readVerifiedSignedContactCard(result.cardText, now);
  assert.equal(card.status, 'verified-card');
  assert.equal(card.identity.profileId, f.input.scope.profileId);
  assert.equal(card.identity.purpose, 'friend-request');
  assert.deepEqual(card.identity.routes, []);
  assert.deepEqual(f.events, ['mailbox', 'published', 'close', 'issue', 'activated', 'release']);
  assert.deepEqual(await f.service.list(f.input), { expected, items: [{ codeId: result.codeId, createdAtMs: now, expiresAtMs: relayExpiry }],
    nextCursor: null });
  for (const raw of f.raw()) assert.equal(raw.includes(bearer) || raw.includes(route.origin) || raw.includes(route.tlsFingerprint), false);
  assert.equal(await f.service.list({ ...f.input, expected: { ...expected, authorityId: id('2') } }), null);
  assert.deepEqual(await f.service.revoke({ ...f.input, codeId: result.codeId }), { status: 'revoked' });
  assert.deepEqual(await f.service.list(f.input), { expected, items: [], nextCursor: null });
});

test('publication and reception failures withhold the bearer and preserve a revocable indeterminate reservation', async t => {
  await t.test('missing ordinary key prevents allocation', async () => {
    const f = await fixture();
    f.preventPublication();
    assert.deepEqual(await f.service.issue({ ...f.input, activateReception: () => assert.fail('receiver was activated') }), { status: 'unavailable' });
    assert.deepEqual(f.events, ['mailbox', 'close', 'release']);
    assert.deepEqual((await f.readJournal()).items, []);
  });
  await t.test('reception failed after issue', async () => {
    const f = await fixture();
    assert.deepEqual(await f.service.issue({ ...f.input, activateReception: () => false }), { status: 'indeterminate' });
    const [row] = (await f.readJournal()).items;
    assert.equal(row.expiresAtMs, relayExpiry);
    assert.deepEqual(await f.service.revoke({ ...f.input, codeId: row.codeId }), { status: 'revoked' });
  });
  await t.test('changed document after activation', async () => {
    const f = await fixture();
    assert.deepEqual(await f.service.issue({ ...f.input, activateReception() { f.retire(); return true; } }), { status: 'indeterminate' });
    assert.equal((await f.readJournal()).items[0].expiresAtMs, relayExpiry);
  });
  await t.test('lost reply', async () => {
    const f = await fixture();
    f.loseReply();
    assert.deepEqual(await f.service.issue({ ...f.input, activateReception: () => assert.fail('receiver was activated') }), { status: 'indeterminate' });
    assert.equal((await f.readJournal()).items[0].expiresAtMs, null);
    f.stopAdmission();
    assert.equal(await f.service.list(f.input), null);
  });
});
