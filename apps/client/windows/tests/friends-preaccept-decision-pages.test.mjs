import assert from 'node:assert/strict';
import test from 'node:test';
import pages from '../electron/friends-preaccept-decision-pages.cjs';

const { encodeDecisionControlPages, decodeDecisionControlPage,
  commitDecisionControlPageFromTransaction, pageBytes } = pages;
const scope = { localProfileId: 'a'.repeat(64), peerProfileId: 'b'.repeat(64),
  requestId: 'c'.repeat(64), requestDigest: 'd'.repeat(64) };
function writer() {
  const rows = new Map();
  return {
    getState: async (space, key) => rows.has(`${space}:${key}`) ? Buffer.from(rows.get(`${space}:${key}`)) : null,
    putState: async (space, key, value) => { rows.set(`${space}:${key}`, Buffer.from(value)); },
    insertState: async (space, key, value) => {
      assert.equal(rows.has(`${space}:${key}`), false);
      rows.set(`${space}:${key}`, Buffer.from(value));
    },
  };
}

test('bounded control pages assemble after reordering and exact retry', async () => {
  const record = Buffer.from(JSON.stringify({ version: 1, kind: 'transfer', scope,
    signedIntent: 'x'.repeat(1500) }));
  const batch = encodeDecisionControlPages({ scope, record });
  assert.ok(batch.pages.length > 1 && batch.pages.length <= 16);
  assert.ok(batch.pages.every(page => page.length === pageBytes));
  const tx = writer();
  for (const index of [...batch.pages.keys()].reverse()) {
    const result = await commitDecisionControlPageFromTransaction(tx,
      { scope, plaintext: batch.pages[index] });
    assert.equal(result.status, index === 0 ? 'complete' : 'pending');
    if (result.record) { assert.deepEqual(result.record, record); result.record.fill(0); }
  }
  const retry = await commitDecisionControlPageFromTransaction(tx,
    { scope, plaintext: batch.pages[0] });
  assert.equal(retry.status, 'complete');
  assert.deepEqual(retry.record, record);
  retry.record.fill(0);
});

test('foreign scope, noncanonical padding and conflicting content fail closed', async () => {
  const record = Buffer.from(JSON.stringify({ version: 1, kind: 'transfer', scope,
    signedIntent: 'y'.repeat(600) }));
  const batch = encodeDecisionControlPages({ scope, record });
  assert.equal(decodeDecisionControlPage(batch.pages[0], { ...scope, requestId: 'e'.repeat(64) }), null);
  const changedPadding = Buffer.from(batch.pages[0]);
  changedPadding[changedPadding.length - 1] = 0;
  assert.equal(decodeDecisionControlPage(changedPadding, scope), null);
  const tx = writer();
  assert.equal((await commitDecisionControlPageFromTransaction(tx,
    { scope, plaintext: batch.pages[0] })).status, 'pending');
  const decoded = JSON.parse(batch.pages[0].toString().trimEnd());
  decoded.fragment = Buffer.from('different').toString('base64url');
  const conflicting = Buffer.alloc(pageBytes, 0x20);
  Buffer.from(JSON.stringify(decoded)).copy(conflicting);
  await assert.rejects(commitDecisionControlPageFromTransaction(tx,
    { scope, plaintext: conflicting }), /Conflicting decision control page/);
});

test('oversized control record cannot be split without a new reviewed limit', () => {
  const record = Buffer.from(JSON.stringify({ data: 'x'.repeat(8192) }));
  assert.throws(() => encodeDecisionControlPages({ scope, record }), /Invalid decision control record/);
});
