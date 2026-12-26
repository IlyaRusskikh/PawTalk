'use strict';

// Run after `npm run native:build` on an official MSVC/WinSDK Windows host.
// An interactive installed-client test is still required before Main enables EAR-16.
const assert = require('node:assert/strict');
const path = require('node:path');
const { test } = require('node:test');

const addonPath = path.resolve(process.env.PAWTALK_EAR16_HELLO_NATIVE ||
  path.join(__dirname, '../native/build/Release/pawtalk_hello.node'));
const hello = require(addonPath);

test('Windows Hello availability reports its exact platform state', async () => {
  assert.match(await hello.availability(), /^(available|unavailable|device-missing|not-configured|policy-denied|busy|error)$/);
});

test('invalid and foreign HWND inputs fail closed without opening Hello', async () => {
  assert.equal(await hello.verify(), 'unavailable');
  assert.equal(await hello.verify('0'), 'unavailable');
  assert.equal(await hello.verify(Buffer.alloc(0)), 'unavailable');
  assert.equal(await hello.verify(Buffer.alloc(process.arch === 'x64' ? 8 : 4)), 'unavailable');
  const foreign = Buffer.alloc(process.arch === 'x64' ? 8 : 4, 0xff);
  assert.equal(await hello.verify(foreign), 'unavailable');
});
