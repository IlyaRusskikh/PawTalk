import assert from 'node:assert/strict';
import test from 'node:test';
import { firstDMDeviceSessionStatus } from '../../../../shared/dm-first-session-policy.mjs';

const oneTime = { verified: true, classicKey: 'one-time', postQuantumKey: 'one-time' };

test('a fresh session requires an authorized device and a verified ordinary key pair', () => {
  assert.equal(firstDMDeviceSessionStatus({ deviceAuthorized: true, bundle: oneTime }), 'ready');
  assert.equal(firstDMDeviceSessionStatus({ deviceAuthorized: false, bundle: oneTime }), 'device-not-authorized');
  assert.equal(firstDMDeviceSessionStatus({
    deviceAuthorized: true, bundle: { ...oneTime, verified: false },
  }), 'unverified-bundle');
});

test('exhaustion waits without automatically negotiating a last-resort key', () => {
  for (const bundle of [
    null,
    { ...oneTime, classicKey: 'absent' },
    { ...oneTime, postQuantumKey: 'absent' },
    { ...oneTime, postQuantumKey: 'last-resort' },
  ]) {
    assert.equal(firstDMDeviceSessionStatus({ deviceAuthorized: true, bundle }), 'waiting-recipient-key');
  }
});

test('unknown key classifications and absent attestation fail closed', () => {
  for (const bundle of [undefined, { ...oneTime, postQuantumKey: 'other' }, { ...oneTime, classicKey: 'other' }]) {
    assert.equal(firstDMDeviceSessionStatus({ deviceAuthorized: true, bundle }), 'unverified-bundle');
  }
});
