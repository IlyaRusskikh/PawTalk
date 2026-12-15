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
  assert.equal(activations, 4);
});

test('native focus lost after a short activation is retried and must become stable', async () => {
  let polls = 0;
  let activations = 0;
  await requireInstalledMainForeground({
    bringToFront: async () => {},
    focusDocument: async () => {},
    documentFocused: async () => true,
    windowActive: async () => {
      polls++;
      return polls === 7 || polls >= 22;
    },
    activateWindow: async () => { activations++; },
    pause: async () => {},
  });
  assert.equal(activations, 2);
  assert.equal(polls, 24);
});

test('external activation failure still allows Main to acquire native focus later', async () => {
  let polls = 0;
  await requireInstalledMainForeground({
    bringToFront: async () => {},
    focusDocument: async () => {},
    documentFocused: async () => true,
    windowActive: async () => ++polls >= 9,
    activateWindow: async () => { throw new Error('Windows denied activation'); },
    pause: async () => {},
  });
  assert.equal(polls, 11);
});

test('a transient foreground observation after a native modal is not accepted', async () => {
  const observations = [true, false, true, true, true];
  let polls = 0;
  await requireInstalledMainForeground({
    bringToFront: async () => {},
    focusDocument: async () => {},
    documentFocused: async () => true,
    windowActive: async () => { polls++; return observations.shift() ?? false; },
    activateWindow: async () => {},
    pause: async () => {},
  });
  assert.equal(polls, 5);
});

test('failed external activation remains diagnostic if Main never gains focus', async () => {
  await assert.rejects(requireInstalledMainForeground({
    bringToFront: async () => {},
    focusDocument: async () => {},
    documentFocused: async () => true,
    windowActive: async () => false,
    activateWindow: async () => { throw new Error('Windows denied activation'); },
    pause: async () => {},
  }), /activation failed: Windows denied activation/);
});
