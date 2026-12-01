import assert from 'node:assert/strict';
import test from 'node:test';
import relayModeration from '../electron/protected-relay-moderation.cjs';

const { createProtectedRelayModeration } = relayModeration;

test('a Community ban only offers the trusted Relay target until separately confirmed', async () => {
  const connection = { expiresAt: 60_000 };
  const access = { head: { revision: 5 } };
  const profile = { profileId: 'a'.repeat(64), banRevision: 3 };
  const operations = [];
  const moderation = createProtectedRelayModeration({
    readProtectedRelayModerationOffer: async (target, offer, live) => {
      assert.equal(target, connection);
      assert.equal(offer, 'private-offer');
      assert.equal(live(), true);
      return { access, profile };
    },
    changeProtectedRelayOperator: async (target, review, live) => {
      assert.equal(target, connection);
      assert.equal(live(), true);
      operations.push(review);
    },
  }, () => 10_000);

  const current = () => true;
  const preview = await moderation.prepare(connection, 'private-offer', current);
  assert.deepEqual(Object.keys(preview), ['previewId']);
  assert.equal(operations.length, 0);
  await assert.rejects(moderation.confirm({ ...connection }, preview.previewId, current), { code: 'RELAY_PREVIEW_EXPIRED' });
  await moderation.confirm(connection, preview.previewId, current);
  assert.equal(operations.length, 1);
  assert.equal(operations[0].profileId, profile.profileId);
  assert.equal(operations[0].expectedBanRevision, profile.banRevision);
  assert.equal(operations[0].access, access);
  await assert.rejects(moderation.confirm(connection, preview.previewId, current), { code: 'RELAY_PREVIEW_EXPIRED' });
});

test('skipping, replacing the account, and a failed Relay action cannot repeat a Community ban', async () => {
  let live = true;
  let now = 10_000;
  let attempts = 0;
  const connection = { expiresAt: 85_000 };
  const moderation = createProtectedRelayModeration({
    readProtectedRelayModerationOffer: async () => ({ access: {}, profile: { profileId: 'b'.repeat(64), banRevision: 0 } }),
    changeProtectedRelayOperator: async () => { attempts++; throw new Error('test Relay unavailable'); },
  }, () => now);
  const current = () => live;
  const skipped = await moderation.prepare(connection, 'offer', current);
  moderation.discard(connection, skipped.previewId);
  await assert.rejects(moderation.confirm(connection, skipped.previewId, current), { code: 'RELAY_PREVIEW_EXPIRED' });

  const replaced = await moderation.prepare(connection, 'offer', current);
  live = false;
  await assert.rejects(moderation.confirm(connection, replaced.previewId, current), { code: 'RELAY_PREVIEW_EXPIRED' });
  live = true;
  const expired = await moderation.prepare(connection, 'offer', current);
  now += 45_001;
  await assert.rejects(moderation.confirm(connection, expired.previewId, current), { code: 'RELAY_PREVIEW_EXPIRED' });

  const failing = await moderation.prepare(connection, 'offer', current);
  await assert.rejects(moderation.confirm(connection, failing.previewId, current), /test Relay unavailable/);
  await assert.rejects(moderation.confirm(connection, failing.previewId, current), { code: 'RELAY_PREVIEW_EXPIRED' });
  assert.equal(attempts, 1);
});
