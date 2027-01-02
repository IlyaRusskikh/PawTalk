import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { capturePersistentOwnTextReview } from '../electron/friends-persistent-own-text-review.cjs';

const id = value => createHash('sha256').update(value).digest('hex');

test('protected review captures all 800 original text rows without the old 32-page narrowing', async () => {
  const rows = Array.from({ length: 800 }, (_, index) => ({ messageId: id(`review-${index}`),
    text: `Original ${index}`, receivedAtMs: 1000 }));
  let page = 0;
  const storage = { async transaction(work, fence) {
    const readPage = async () => {
      const current = page++;
      return { items: rows.slice(current * 25, (current + 1) * 25),
        nextCursor: current === 31 ? null : { phase: 'timeline',
          before: String(800 - (current + 1) * 25).padStart(16, '0') } };
    };
    const tx = { readConversationTimeline: readPage, readIncomingHistory: readPage,
      async hasConversationInteractiveHistory() { return false; } };
    const result = await work(tx);
    assert.equal(fence(), 1000);
    return result;
  } };
  const reviewed = await capturePersistentOwnTextReview({ storage, profileId: id('profile'),
    peerId: id('peer'), approvalDigest: id('category'), expiresAtMs: 2000,
    requireCurrent: () => true, clock: () => 1000 });
  assert.equal(reviewed.status, 'ready');
  assert.equal(reviewed.review.rowCount, 800);
  assert.equal(reviewed.selectedKeys.length, 800);
  assert.equal(page, 32);
});
