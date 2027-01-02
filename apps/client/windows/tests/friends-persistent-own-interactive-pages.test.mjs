import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import pages from '../electron/friends-persistent-own-interactive-pages.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const approvalDigest = id('approval');
const transferId = id('transfer').slice(0, 32);
const job = { approval: { category: 'poll' }, peerId: id('peer'), episodeId: id('episode'),
  scope: { objectId: id('object') }, body: { event: { id: id('event'), type: 'poll.vote',
    text: 'a'.repeat(4096) } }, originAuthorization: id('origin'), definitionDigest: id('definition'),
  pairRevision: 1, friendSinceMs: 1, bodyDigest: id('body'), operationId: id('operation').slice(0, 32),
  createdAtMs: 2, expiresAtMs: 1000 };

test('one original author event fits bounded content packets and round trips exactly', () => {
  const transfer = pages.splitPersistentOwnInteractivePages(job, approvalDigest, transferId);
  assert.ok(transfer.pages.length > 1 && transfer.pages.length <= 32);
  assert.ok(transfer.pages.every(page => Buffer.byteLength(JSON.stringify(page)) <= 1024));
  assert.deepEqual(pages.assemblePersistentOwnInteractivePages(transfer, approvalDigest, transferId), job);
  assert.throws(() => pages.assemblePersistentOwnInteractivePages({ ...transfer,
    pages: transfer.pages.slice(1) }, approvalDigest, transferId));
  const replaced = [...transfer.pages];
  replaced[1] = { ...replaced[1], f: Buffer.alloc(576, 4).toString('base64') };
  assert.throws(() => pages.assemblePersistentOwnInteractivePages({ ...transfer, pages: replaced },
    approvalDigest, transferId));
});

test('oversized original event fails before any packet is published', () => {
  assert.throws(() => pages.splitPersistentOwnInteractivePages({ ...job,
    body: { event: { ...job.body.event, text: 'b'.repeat(20 * 1024) } } }, approvalDigest, transferId));
});
