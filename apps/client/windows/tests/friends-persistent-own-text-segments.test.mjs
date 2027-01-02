import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { splitPersistentOwnTextSegments as split, assemblePersistentOwnTextSegments as assemble,
  readPersistentOwnTextSegmentPage as readPage } from '../electron/friends-persistent-own-text-segments.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const approvalDigest = id('exact category consent');
const transferId = id('protected transfer').slice(0, 32);
const source = Array.from({ length: 800 }, (_, index) => ({ direction: 'incoming',
  messageId: id(`message-${index}`), text: `Original text ${index}`, timeMs: 1000 + index }));

test('all 800 reviewed rows fit versioned bounded segments without narrowing the selection', () => {
  const package_ = split(source, approvalDigest, transferId);
  assert.equal(package_.manifest.r, 800);
  assert.ok(package_.manifest.g > 1 && package_.manifest.g <= 128);
  assert.equal(package_.segments.length, package_.manifest.g);
  assert.equal(package_.pages.flat().length, package_.manifest.p);
  assert.ok(package_.pages.every(pages => pages.length <= 32));
  assert.ok(package_.pages.flat().every(page => Buffer.byteLength(JSON.stringify(page)) <= 1024));
  assert.deepEqual(assemble(package_, { approvalDigest, transferId }), source);
});

test('segment conflict, wrong transfer and missing or swapped pages cannot import', () => {
  const original = split(source, approvalDigest, transferId);
  assert.throws(() => assemble(original, { approvalDigest, transferId: id('other').slice(0, 32) }));
  const conflict = { ...original, pages: original.pages.map(pages => [...pages]) };
  conflict.pages[1][0] = { ...conflict.pages[1][0], f: original.pages[0][0].f };
  assert.throws(() => assemble(conflict, { approvalDigest, transferId }));
  const missing = { ...original, pages: original.pages.map(pages => [...pages]) };
  missing.pages[0].pop();
  assert.throws(() => assemble(missing, { approvalDigest, transferId }));
  const wrongSegment = { ...original.pages[1][0], s: 0 };
  assert.throws(() => readPage({ ...wrongSegment, f: '!' }));
  const swapped = { ...original, segments: [...original.segments].reverse() };
  assert.throws(() => assemble(swapped, { approvalDigest, transferId }));
});

test('duplicate logical message IDs and oversized history are rejected before publication', () => {
  assert.throws(() => split([...source.slice(0, 25), source[0]], approvalDigest, transferId));
  assert.throws(() => split([...source, source[0]], approvalDigest, transferId));
  assert.throws(() => split([{ ...source[0], text: 'a'.repeat(65 * 1024) }], approvalDigest, transferId));
});
