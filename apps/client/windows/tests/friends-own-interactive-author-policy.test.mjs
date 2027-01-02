import assert from 'node:assert/strict';
import test from 'node:test';
import policy from '../electron/friends-own-interactive-author-policy.cjs';

const { createOwnInteractiveAuthorPolicy } = policy;
const limits = Object.freeze({ maxEventBytes: 2048, maxEvents: 64, maxJournalBytes: 8192 });
const interactive = { limits: { journal: limits } };
const original = () => ({ eventId: 'original' });
const originals = () => ({ sources: [], cursor: 0 });
const lifecycleControl = { forStorage: storage => storage.freshness };
const direct = { lifecycleFreshness: { request: input => input },
  interactiveOutbox: { readLocalAuthoredSourceFromTransaction: original,
    listLocalAuthoredSourcesFromTransaction: originals } };

test('stock interactive author requires live lifecycle control and protected original source', () => {
  const complete = { lifecycleControl, interactive, direct };
  assert.equal(createOwnInteractiveAuthorPolicy({ ...complete, lifecycleControl: null }), null);
  assert.equal(createOwnInteractiveAuthorPolicy({ ...complete, interactive: null }), null);
  assert.equal(createOwnInteractiveAuthorPolicy({ ...complete,
    interactive: { limits: { journal: { ...limits, maxEvents: 0 } } } }), null);
  assert.equal(createOwnInteractiveAuthorPolicy({ ...complete,
    direct: { ...direct, lifecycleFreshness: null } }), null);
  assert.equal(createOwnInteractiveAuthorPolicy({ ...complete,
    direct: { ...direct, interactiveOutbox: null } }), null);
  const ready = createOwnInteractiveAuthorPolicy(complete);
  const storage = { freshness: { authorizeEpisode: () => () => true } };
  assert.equal(ready.forStorage(storage), storage.freshness);
  assert.equal(ready.readOriginal, original);
  assert.equal(ready.listOriginals, originals);
  assert.deepEqual(ready.requestFreshness({ operationId: 'exact' }), { operationId: 'exact' });
  assert.equal(ready.limits, limits);
  assert.equal(Object.isFrozen(ready), true);
});
