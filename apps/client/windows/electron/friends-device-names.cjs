'use strict';

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const maximumNameLength = 64;

function readFriendsDeviceName(input) {
  if (typeof input !== 'string' || input.length > maximumNameLength) return null;
  const name = input.normalize('NFC').trim();
  return name.length <= maximumNameLength && !/[\p{Cc}\p{Cs}\p{Bidi_Control}\u2028\u2029]/u.test(input) ? name : null;
}

function credential(profileId, deviceId) {
  if (!isId(profileId) || !isId(deviceId)) throw new TypeError('Invalid Paw device name scope');
  return `pawtalk:friends:device-name:v1:${profileId}:${deviceId}`;
}

function encode(profileId, deviceId, name) {
  return JSON.stringify({ version: 1, profileId, deviceId, name });
}

// Device names are aliases for display on this installation. The signed Paw
// roster and the credential key establish identity independently of the name.
async function loadFriendsDeviceName(credentials, profileId, deviceId) {
  const slot = credential(profileId, deviceId);
  try {
    const raw = await credentials.load(slot, { required: true });
    if (typeof raw !== 'string' || Buffer.byteLength(raw) > 1024) return null;
    const name = readFriendsDeviceName(JSON.parse(raw)?.name);
    return name && encode(profileId, deviceId, name) === raw ? name : null;
  } catch { return null; }
}

async function saveFriendsDeviceName(credentials, profileId, deviceId, input, requireCurrent) {
  const slot = credential(profileId, deviceId);
  const name = readFriendsDeviceName(input);
  if (name === null || typeof requireCurrent !== 'function' || requireCurrent() !== true) return false;
  await credentials.save(slot, name ? encode(profileId, deviceId, name) : null, { requireCurrent });
  return requireCurrent() === true;
}

module.exports = { readFriendsDeviceName, loadFriendsDeviceName, saveFriendsDeviceName };
