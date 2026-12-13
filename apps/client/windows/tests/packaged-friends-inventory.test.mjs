import assert from 'node:assert/strict';
import test from 'node:test';
import { hasUnqualifiedFriendsPackage } from '../scripts/packaged-friends-inventory.mjs';

test('ordinary package guard detects libsignal in Windows ASAR entries', () => {
  assert.equal(hasUnqualifiedFriendsPackage([
    '\\node_modules\\@signalapp\\libsignal-client-win32\\prebuilds\\win32-x64\\native.node',
  ]), true);
  assert.equal(hasUnqualifiedFriendsPackage([
    '/node_modules/@signalapp/libsignal-client/dist/index.js',
  ]), true);
  assert.equal(hasUnqualifiedFriendsPackage([
    '\\node_modules\\@signalapp\\unrelated\\index.js',
    '\\node_modules\\@signalapp\\libsignal-clientish\\index.js',
  ]), false);
});
