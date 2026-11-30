import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

const { FriendsIdentity } = createRequire(import.meta.url)('../electron/friends-identity.cjs');
const slot = 'pawtalk:friends:root:v1';
const pendingLink = 'pawtalk:friends:link-device:v1';
const community = 'pawtalk:identity:v2';

function credentialFixture(records = new Map()) {
  const writes = [];
  let available = true;
  return {
    records,
    writes,
    setAvailable(value) { available = value; },
    async load(key, { required } = {}) {
      assert.equal(required, true);
      assert.ok(key === slot || key === pendingLink);
      if (!available) throw Object.assign(new Error('Storage unavailable'), { code: 'SECURE_STORAGE_UNAVAILABLE' });
      return records.get(key) ?? null;
    },
    async save(key, payload) {
      assert.equal(key, slot);
      writes.push(key);
      records.set(key, payload);
    },
  };
}

test('the Friends root is created explicitly in its own credential slot', async () => {
  const credentials = credentialFixture(new Map([[community, 'synthetic Community credential']]));
  const first = new FriendsIdentity(credentials);
  assert.equal(await first.get(), null);
  assert.deepEqual(credentials.writes, []);
  const created = await first.create();
  assert.match(created.profileId, /^[a-f0-9]{64}$/);
  assert.equal(Buffer.from(created.profileKey, 'base64url').length, 32);
  assert.deepEqual(Object.keys(created).sort(), ['profileId', 'profileKey']);
  assert.equal(Object.isFrozen(created), true);

  const reopened = new FriendsIdentity(credentials);
  assert.deepEqual(await reopened.get(), created);
  assert.deepEqual(await reopened.create(), created);
  assert.notEqual((await new FriendsIdentity(credentialFixture()).create()).profileId, created.profileId);
  assert.deepEqual(credentials.writes, [slot]);
  assert.equal(credentials.records.get(community), 'synthetic Community credential');
});

test('concurrent onboarding shares one durable root', async () => {
  const credentials = credentialFixture();
  const identity = new FriendsIdentity(credentials);
  const [first, second, read] = await Promise.all([identity.create(), identity.create(), identity.get()]);
  assert.deepEqual(first, second);
  assert.deepEqual(first, read);
  assert.deepEqual(credentials.writes, [slot]);
});

test('missing protected storage never creates or replaces a root', async () => {
  const credentials = credentialFixture();
  const identity = new FriendsIdentity(credentials);
  credentials.setAvailable(false);
  await assert.rejects(identity.get(), { code: 'SECURE_STORAGE_UNAVAILABLE' });
  await assert.rejects(identity.create(), { code: 'SECURE_STORAGE_UNAVAILABLE' });
  assert.deepEqual(credentials.writes, []);

  credentials.setAvailable(true);
  await identity.create();
  assert.deepEqual(credentials.writes, [slot]);
});

test('invalid or wrong-type credentials fail closed', async () => {
  const { privateKey } = generateKeyPairSync('x25519');
  const wrongType = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url');
  for (const encoded of ['', 'not-der', wrongType, 'X'.repeat(129)]) {
    const credentials = credentialFixture(new Map([[slot, encoded]]));
    const identity = new FriendsIdentity(credentials);
    await assert.rejects(identity.get(), { code: 'FRIENDS_ROOT_INVALID' });
    await assert.rejects(identity.create(), { code: 'FRIENDS_ROOT_INVALID' });
    assert.equal(credentials.records.get(slot), encoded);
    assert.deepEqual(credentials.writes, []);
  }
});

test('a failed protected write reports failure and allows an explicit retry', async () => {
  const credentials = credentialFixture();
  const identity = new FriendsIdentity(credentials);
  const save = credentials.save.bind(credentials);
  credentials.save = async () => { throw new Error('synthetic storage write failure'); };
  await assert.rejects(identity.create(), /synthetic storage write failure/);
  assert.equal(await identity.get(), null);
  credentials.save = save;
  assert.deepEqual(await identity.create(), await identity.get());
});

const selectedRelay = {
  relayId: '1'.repeat(64),
  generationId: 'generation-one',
  origin: 'https://relay-public.pawtalk.dev',
  tlsFingerprint: 'a'.repeat(64),
};

test('the protected Friends root signs exactly the selected authorized route without exposing ambient data', async () => {
  const require = createRequire(import.meta.url);
  const { verifyPrivateContactCard } = require('../electron/friends-contact-card.cjs');
  const credentials = credentialFixture();
  const identity = new FriendsIdentity(credentials);
  const { profileId, profileKey } = await identity.create();
  const nowMs = 1_700_000_000_000;
  const candidate = { ...selectedRelay };
  const read = credentials.load.bind(credentials);
  credentials.load = async (...args) => {
    candidate.origin = 'https://changed-during-read.pawtalk.dev';
    return read(...args);
  };
  let readCount = 0;
  const result = await identity.issuePrivateContactCard({
    expectedProfileId: profileId,
    selectedRoutes: [candidate],
    purpose: 'friend-request',
    expiresAtMs: nowMs + 1000,
    maxLifetimeMs: 2000,
    clock: () => nowMs,
    readRouteDisclosure(localProfileId, relayIds) {
      ++readCount;
      assert.equal(localProfileId, profileId);
      assert.deepEqual(relayIds, [selectedRelay.relayId]);
      return {
        profileId, observedAtMs: nowMs - 1,
        routes: [{ route: selectedRelay, disclose: true, use: true, validUntilMs: nowMs + 1000 }],
        privateMemberships: ['must not be in exported card'],
      };
    },
  });
  assert.equal(readCount, 1);
  assert.equal(result.status, 'issued-card');
  assert.deepEqual(result.card.routes, [selectedRelay]);
  assert.equal(result.card.profileRoot, profileKey);
  assert.deepEqual(Object.keys(result.card).sort(),
    ['expiresAtMs', 'issuedAtMs', 'profileId', 'profileRoot', 'purpose', 'routes', 'signature', 'version']);
  assert.ok(Object.isFrozen(result.card.routes[0]));
  const verified = verifyPrivateContactCard({
    card: result.card, expectedProfileId: profileId, pinnedRoot: profileKey, nowMs, maxLifetimeMs: 2000,
  });
  assert.equal(verified.status, 'verified-card');
  assert.deepEqual(verified.identity.routes, [selectedRelay]);
  assert.deepEqual(credentials.writes, [slot]);
});

test('card issuance fails closed for missing identity or mismatch, stale route policy and substituted tuples', async () => {
  const credentials = credentialFixture();
  const identity = new FriendsIdentity(credentials);
  const nowMs = 1_700_000_000_000;
  const context = { expectedProfileId: '1'.repeat(64), selectedRoutes: [selectedRelay],
    purpose: 'identity-only', expiresAtMs: nowMs + 100, maxLifetimeMs: 200, clock: () => nowMs };
  assert.deepEqual(await identity.issuePrivateContactCard(context), { status: 'identity-required' });
  assert.deepEqual(credentials.writes, []);
  const { profileId } = await identity.create();
  assert.deepEqual(await identity.issuePrivateContactCard(context), { status: 'identity-mismatch' });

  const grant = { route: selectedRelay, disclose: true, use: true, validUntilMs: nowMs + 100 };
  const snapshot = { profileId, observedAtMs: nowMs, routes: [grant] };
  for (const rejected of [
    undefined, Promise.resolve(snapshot),
    { ...snapshot, profileId: context.expectedProfileId },
    { ...snapshot, observedAtMs: nowMs + 1 },
    { ...snapshot, routes: [] },
    { ...snapshot, routes: [grant, grant] },
    ...[
      { disclose: false }, { use: false }, { validUntilMs: nowMs + 99 },
      { route: { ...selectedRelay, generationId: 'replacement-generation' } },
      { route: { ...selectedRelay, tlsFingerprint: 'b'.repeat(64) } },
      { route: { ...selectedRelay, origin: 'https://replacement.pawtalk.dev' } },
    ].map(change => ({ ...snapshot, routes: [{ ...grant, ...change }] })),
  ]) {
    assert.deepEqual(await identity.issuePrivateContactCard({
      ...context, expectedProfileId: profileId, readRouteDisclosure: () => rejected,
    }), { status: 'route-disclosure-denied' });
  }
  assert.deepEqual(await identity.issuePrivateContactCard({
    ...context, expectedProfileId: profileId, selectedRoutes: [selectedRelay, selectedRelay],
  }), { status: 'invalid-card-routes' });
  assert.deepEqual(await identity.issuePrivateContactCard({
    ...context, expectedProfileId: profileId, expiresAtMs: nowMs, readRouteDisclosure: () => snapshot,
  }), { status: 'malformed-card' });
  credentials.setAvailable(false);
  await assert.rejects(identity.issuePrivateContactCard({ ...context, expectedProfileId: profileId }),
    { code: 'SECURE_STORAGE_UNAVAILABLE' });
});

test('request signing uses the existing root and resolution signing requires the exact actor and deadline', async () => {
  const credentials = credentialFixture();
  const signer = new FriendsIdentity(credentials);
  const time = 1_700_000_000_000;
  const requestId = 'a'.repeat(64), recipientProfileId = 'b'.repeat(64);
  const fields = { expectedProfileId: requestId, recipientProfileId, requestId, issuedAtMs: time, expiresAtMs: time + 100 };
  assert.deepEqual(await signer.issuePrivateFriendRequest(fields), { status: 'identity-required' });
  assert.deepEqual(credentials.writes, []);

  const { profileId } = await signer.create();
  assert.deepEqual(await signer.issuePrivateFriendRequest(fields), { status: 'identity-mismatch' });
  assert.deepEqual(await signer.issuePrivateFriendRequest({ ...fields, expectedProfileId: profileId, expiresAtMs: time }),
    { status: 'invalid-request' });
  const issued = await signer.issuePrivateFriendRequest({ ...fields, expectedProfileId: profileId });
  assert.equal(issued.status, 'issued-request');
  assert.equal(issued.proof.senderProfileId, profileId);

  const { verifyPrivateFriendRequest } = createRequire(import.meta.url)('../electron/friends-request-proof.cjs');
  const { request } = await verifyPrivateFriendRequest({ proof: issued.proof, expectedSenderProfileId: profileId,
    expectedRecipientProfileId: recipientProfileId, pinnedSenderRoot: issued.proof.senderRoot, nowMs: time });
  const input = { expectedProfileId: profileId, request, kind: 'withdraw', issuedAtMs: time + 1 };
  assert.deepEqual(await signer.issuePrivateFriendResolution({ ...input, kind: 'accept' }), { status: 'invalid-resolution' });
  assert.deepEqual(await signer.issuePrivateFriendResolution({ ...input, issuedAtMs: request.expiresAtMs }),
    { status: 'invalid-resolution' });
  assert.equal((await signer.issuePrivateFriendResolution(input)).status, 'issued-resolution');
  assert.deepEqual(credentials.writes, [slot]);
});
