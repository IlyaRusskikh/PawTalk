import assert from 'node:assert/strict';
import test from 'node:test';
import { dmDeliveryStatus } from '../../../../shared/dm-delivery-status.mjs';

test('outbox projects queued, sending and failed without a relay', () => {
  assert.deepEqual(dmDeliveryStatus({ phase: 'waiting', envelopes: [] }), {
    state: 'queued', accepted: null,
  });
  assert.deepEqual(dmDeliveryStatus({ phase: 'transmitting', envelopes: [{}] }), {
    state: 'sending', accepted: null,
  });
  assert.deepEqual(dmDeliveryStatus({ phase: 'delivery-ended', envelopes: [{}] }), {
    state: 'failed', accepted: null,
  });
});

test('relay acceptances distinguish RAM from persistent storage without claiming delivery', () => {
  const volatile = { relayAcceptance: 'volatile' };
  const persistent = { relayAcceptance: 'persistent' };
  assert.deepEqual(dmDeliveryStatus({ phase: 'waiting', envelopes: [volatile] }), {
    state: 'sent', accepted: 'volatile',
  });
  assert.deepEqual(dmDeliveryStatus({ phase: 'transmitting', envelopes: [persistent, volatile] }), {
    state: 'sent', accepted: 'persistent',
  });
  assert.deepEqual(dmDeliveryStatus({ phase: 'waiting', envelopes: [persistent] }), {
    state: 'sent', accepted: 'persistent',
  });
  assert.deepEqual(dmDeliveryStatus({ phase: 'delivery-ended', envelopes: [persistent] }), {
    state: 'failed', accepted: 'persistent',
  });
});

test('durable receipt from one addressed device survives other envelope failures', () => {
  const saved = { deviceReceipt: 'saved' };
  const brokerOnly = { relayAcceptance: 'persistent' };
  assert.deepEqual(dmDeliveryStatus({ phase: 'delivery-ended', envelopes: [saved, brokerOnly] }), {
    state: 'delivered', accepted: null,
  });
  assert.deepEqual(dmDeliveryStatus({ phase: 'transmitting', envelopes: [brokerOnly, saved] }), {
    state: 'delivered', accepted: null,
  });
});

test('read state requires authenticated read and durable-save evidence', () => {
  assert.deepEqual(dmDeliveryStatus({
    phase: 'waiting', envelopes: [{ deviceReceipt: 'read' }, { relayAcceptance: 'volatile' }],
  }), {
    state: 'sent', accepted: 'volatile',
  });
  assert.deepEqual(dmDeliveryStatus({
    phase: 'waiting', envelopes: [{ deviceReceipt: 'saved' }, { deviceReceipt: 'read-and-saved' }],
  }), {
    state: 'read', accepted: null,
  });
});
