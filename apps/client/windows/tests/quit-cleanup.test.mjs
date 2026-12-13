import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { runBoundedQuitCleanup } = require('../electron/quit-cleanup.cjs');

test('quit waits for Friends cleanup even when no Community host exists', async () => {
  let release;
  let settled = false;
  const friendsClosed = new Promise(resolve => { release = resolve; });
  const result = runBoundedQuitCleanup([() => friendsClosed, () => {}], 1000).then(value => {
    settled = true;
    return value;
  });
  await Promise.resolve();
  assert.equal(settled, false);
  release();
  assert.equal(await result, 'complete');
});

test('quit completes after a failed cleanup and does not wait forever for a hung one', async () => {
  assert.equal(await runBoundedQuitCleanup([() => { throw new Error('close failed'); }], 1000), 'complete');
  assert.equal(await runBoundedQuitCleanup([() => new Promise(() => {})], 5), 'timed-out');
});
