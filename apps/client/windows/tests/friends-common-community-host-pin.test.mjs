import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { readCommonCommunityHostPin, installManuallyConfirmedCommonCommunityHostPin } =
  require('../electron/friends-common-community-host-pin.cjs');
const { parseCommonCommunityHostBundle } = require('../electron/friends-common-community-host-pin.cjs');

const scope = Object.freeze({ project: 'pawtalk-123456abcdef', serverId: 'a'.repeat(32),
  cutoverDigest: 'b'.repeat(64), relayId: 'c'.repeat(64), generationId: 'd'.repeat(64) });
const profile = 'e'.repeat(64);
function key() {
  const { publicKey } = generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  return { publicKey: raw.toString('base64url'), issuerKeyId: createHash('sha256').update(raw).digest('hex') };
}
function store() {
  const rows = new Map();
  return { rows, tx: { async getState(namespace, slot) { return rows.has(namespace + slot) ?
    Buffer.from(rows.get(namespace + slot)) : null; },
  async putState(namespace, slot, value) { rows.set(namespace + slot, Buffer.from(value)); } } };
}

test('Manager public bundle is canonical and still needs an independent fingerprint', async () => {
  const first = key();
  const bundle = JSON.stringify({ version: 1, scope, ...first });
  assert.deepEqual(parseCommonCommunityHostBundle(bundle), { scope, ...first });
  for (const changed of [
    bundle.replace(first.issuerKeyId, '0'.repeat(64)),
    JSON.stringify({ version: 1, scope, ...first, extra: true }),
    JSON.stringify({ scope, version: 1, ...first }),
    JSON.stringify({ version: 1, scope: { ...scope, generationId: 'f'.repeat(64) },
      publicKey: first.publicKey, issuerKeyId: '0'.repeat(64) }),
  ]) assert.throws(() => parseCommonCommunityHostBundle(changed), /Invalid Community Host bundle/);
  const { tx } = store();
  const parsed = parseCommonCommunityHostBundle(bundle);
  await assert.rejects(installManuallyConfirmedCommonCommunityHostPin(tx,
    { localProfileId: profile, ...parsed, confirmedIssuerKeyId: '0'.repeat(64) }), /confirmed/);
  assert.equal(await readCommonCommunityHostPin(tx, profile, scope), null);
});

test('independently confirmed Host key is pinned in protected state for one exact scope', async () => {
  const { tx } = store();
  const first = key();
  assert.equal(await readCommonCommunityHostPin(tx, profile, scope), null);
  await assert.rejects(installManuallyConfirmedCommonCommunityHostPin(tx,
    { localProfileId: profile, scope, ...first, confirmedIssuerKeyId: '0'.repeat(64) }), /confirmed/);
  const pinned = await installManuallyConfirmedCommonCommunityHostPin(tx,
    { localProfileId: profile, scope, publicKey: first.publicKey, confirmedIssuerKeyId: first.issuerKeyId });
  assert.deepEqual(pinned, first);
  assert.deepEqual(await readCommonCommunityHostPin(tx, profile, scope), first);
  assert.deepEqual(await installManuallyConfirmedCommonCommunityHostPin(tx,
    { localProfileId: profile, scope, publicKey: first.publicKey, confirmedIssuerKeyId: first.issuerKeyId }), first);
  assert.equal(await readCommonCommunityHostPin(tx, profile, { ...scope, generationId: 'f'.repeat(64) }), null);
  assert.equal(await readCommonCommunityHostPin(tx, 'f'.repeat(64), scope), null);
  const second = key();
  await assert.rejects(installManuallyConfirmedCommonCommunityHostPin(tx,
    { localProfileId: profile, scope, publicKey: second.publicKey,
      confirmedIssuerKeyId: second.issuerKeyId }), /replacement/);
  assert.deepEqual(await readCommonCommunityHostPin(tx, profile, scope), first);
});

test('damaged or noncanonical Host pin closes disclosure instead of repairing trust', async () => {
  const { tx, rows } = store();
  const first = key();
  await installManuallyConfirmedCommonCommunityHostPin(tx,
    { localProfileId: profile, scope, publicKey: first.publicKey, confirmedIssuerKeyId: first.issuerKeyId });
  const slot = [...rows.keys()][0];
  rows.set(slot, Buffer.from(JSON.stringify({ version: 1, publicKey: first.publicKey,
    issuerKeyId: '0'.repeat(64) })));
  await assert.rejects(readCommonCommunityHostPin(tx, profile, scope), /Invalid Host pin/);
  await assert.rejects(installManuallyConfirmedCommonCommunityHostPin(tx,
    { localProfileId: profile, scope, publicKey: first.publicKey,
      confirmedIssuerKeyId: first.issuerKeyId }), /Invalid Host pin/);
  rows.set(slot, Buffer.from(JSON.stringify({ issuerKeyId: first.issuerKeyId,
    publicKey: first.publicKey, version: 1 })));
  await assert.rejects(readCommonCommunityHostPin(tx, profile, scope), /Invalid Host pin/);
});
