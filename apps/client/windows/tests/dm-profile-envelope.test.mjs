import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  dmProfilePayloadCeiling, encodeDMProfileEnvelope, decodeDMProfileEnvelope,
} from '../electron/dm-profile-envelope.cjs';

const address = {
  envelopeId: '1'.repeat(64), senderProfileId: '2'.repeat(64), senderDeviceId: '3'.repeat(64),
  recipientProfileId: '4'.repeat(64), recipientDeviceId: '5'.repeat(64),
};
const binding = {
  originAuthorization: '6'.repeat(64), recipientAuthorization: '7'.repeat(64),
  maxPayloadBytes: dmProfilePayloadCeiling,
};
// One 128x128 solid-color test frame, rendered by Chromium.
const avatar = 'data:image/webp;base64,' +
  'UklGRmQAAABXRUJQVlA4IFgAAABQBgCdASqAAIAAPj0ejkUiIaEQRAAgA8S0t3C6SAAntsReIKjntiLxBUc9sReIKjntiLxBUc9sReIJsAD+/mSn/VpNIvP//2Dv//Ssf/6Vj9egAAAAAAAA';
const details = { nickname: ' Paw ', bio: 'Профиль\r\nСтрока', customStatus: 'Привет', avatar };
const rejected = { code: 'DM_PROFILE_ENVELOPE_INVALID' };

test('canonical profile metadata round-trips with a version, exact device address and directional authorization', () => {
  const bytes = encodeDMProfileEnvelope(address, { revision: 2, details }, binding);
  const decoded = { revision: 2, details: { ...details, nickname: 'Paw', bio: 'Профиль\nСтрока' } };
  assert.deepEqual(decodeDMProfileEnvelope(address, bytes, binding), decoded);
  assert.deepEqual(JSON.parse(bytes), { version: 1, kind: 'friends-profile', ...address,
    originAuthorization: binding.originAuthorization, recipientAuthorization: binding.recipientAuthorization,
    ...decoded });

  for (const field of Object.keys(address)) {
    assert.throws(() => decodeDMProfileEnvelope({ ...address, [field]: 'f'.repeat(64) }, bytes, binding), rejected);
  }
  for (const field of ['originAuthorization', 'recipientAuthorization']) {
    assert.throws(() => decodeDMProfileEnvelope(address, bytes, { ...binding, [field]: 'f'.repeat(64) }), rejected);
  }
  assert.throws(() => decodeDMProfileEnvelope(address, bytes, { ...binding, maxPayloadBytes: bytes.length - 1 }), rejected);
});

test('the metadata payload excludes presence, privacy choices, Community and network avatar URLs', () => {
  for (const candidate of [
    { ...details, presence: 'invisible' }, { ...details, shareLastActivity: false },
    { ...details, communityId: '8'.repeat(64) }, { ...details, nickname: 'x'.repeat(65) },
    { ...details, bio: '\u202eunsafe' }, { ...details, customStatus: 'x\ny' },
    { ...details, avatar: 'https://example.test/avatar' }, { ...details, avatar: avatar + '\n' },
    { ...details, avatar: avatar.slice(0, -4) },
  ]) assert.throws(() => encodeDMProfileEnvelope(address, { revision: 1, details: candidate }, binding), rejected);

  assert.throws(() => encodeDMProfileEnvelope(address, { revision: 0, details }, binding), rejected);
  assert.throws(() => encodeDMProfileEnvelope({ ...address, recipientProfileId: address.senderProfileId },
    { revision: 1, details }, binding), rejected);
});

test('unsupported versions and alternate byte encodings fail before profile projection', () => {
  const bytes = encodeDMProfileEnvelope(address, { revision: 1, details }, binding);
  const body = JSON.parse(bytes);
  for (const value of [
    Buffer.from(JSON.stringify({ ...body, version: 2 })),
    Buffer.from(JSON.stringify({ ...body, kind: 'text' })),
    Buffer.from(JSON.stringify({ ...body, revision: 1.5 })),
    Buffer.from(JSON.stringify({ ...body, friendSinceMs: 12 })),
    Buffer.from(JSON.stringify(body, null, 2)),
    Buffer.concat([Buffer.from(' '), bytes]),
  ]) assert.throws(() => decodeDMProfileEnvelope(address, value, binding), rejected);
});
