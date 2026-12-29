import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { shouldLoadPawHello } = require('../electron/paw-lock-native-policy.cjs');
const ordinary = require('../electron-builder.cjs');

test('packaged Paw Lock remains disabled until explicit qualification', () => {
  assert.equal(shouldLoadPawHello(true, ordinary.extraMetadata), false);
  assert.equal(shouldLoadPawHello(true, { pawtalkPawLockNativeQualified: false }), false);
  assert.equal(shouldLoadPawHello(true, { pawtalkPawLockNativeQualified: 'true' }), false);
  assert.equal(shouldLoadPawHello(true, { pawtalkPawLockNativeQualified: true }), true);
  assert.equal(shouldLoadPawHello(false, ordinary.extraMetadata), true);
});
