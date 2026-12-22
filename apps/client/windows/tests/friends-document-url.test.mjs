import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { isExpectedFriendsDocument } = require('../electron/friends-document-url.cjs');

test('Windows file URL canonicalization keeps the exact Friends document bound', () => {
  const expected = 'file:///C:/Users/RUNNER%7E1/AppData/Local/PawTalk/resources/app.asar/apps/client/windows/dist/index.html';
  const observed = 'file:///C:/Users/RUNNER~1/AppData/Local/PawTalk/resources/app.asar/apps/client/windows/dist/index.html';
  assert.equal(isExpectedFriendsDocument(observed, expected), true);
  for (const other of [
    observed.replace('/dist/index.html', '/dist/other.html'),
    `${observed}?source=other`, `${observed}#other`,
    observed.replace('file:///', 'file://untrusted/'),
    'https://example.test/index.html', '',
  ]) assert.equal(isExpectedFriendsDocument(other, expected), false, other);
});

test('development document keeps its exact address', () => {
  const expected = 'http://127.0.0.1:5173/';
  assert.equal(isExpectedFriendsDocument(expected, expected), true);
  assert.equal(isExpectedFriendsDocument(`${expected}#other`, expected), false);
});
