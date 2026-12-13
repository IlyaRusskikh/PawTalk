import assert from 'node:assert/strict';
import { test } from 'node:test';
import { requireInstalledMainForeground } from '../scripts/friends-stock-main-foreground.mjs';

test('renderer focus cannot qualify a native window that is inactive', async () => {
  let nativeActive = false;
  const calls = [];
  await requireInstalledMainForeground({
    bringToFront: async () => { calls.push('page'); },
    focusDocument: async () => { calls.push('document'); },
    documentFocused: async () => true,
    windowActive: async () => nativeActive,
    activateWindow: async () => { calls.push('native'); nativeActive = true; },
    pause: async () => {},
  });
  assert.deepEqual(calls, ['page', 'document', 'native']);
});

test('native activation cannot qualify a document that remains hidden', async () => {
  let activated = false;
  await assert.rejects(requireInstalledMainForeground({
    bringToFront: async () => {},
    focusDocument: async () => {},
    documentFocused: async () => false,
    windowActive: async () => true,
    activateWindow: async () => { activated = true; },
    pause: async () => {},
  }), /did not gain native window and document focus/);
  assert.equal(activated, false);
});

test('native activation cannot force a false positive when Windows denies focus', async () => {
  let activations = 0;
  await assert.rejects(requireInstalledMainForeground({
    bringToFront: async () => {},
    focusDocument: async () => {},
    documentFocused: async () => true,
    windowActive: async () => false,
    activateWindow: async () => { activations++; },
    pause: async () => {},
  }), /did not gain native window and document focus/);
  assert.equal(activations, 1);
});
