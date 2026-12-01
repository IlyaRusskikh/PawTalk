'use strict';

const namespace = 'dm-standby-text-consent';
const addressFields = ['senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId', 'envelopeId'];
const validStandbyDigest = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);

function keyFor(address) {
  const fields = addressFields.map(field => address[field]);
  if (!fields.every(validStandbyDigest)) throw new Error('Invalid standby text address');
  return fields.join('.');
}

async function readStandbyPacketDigest(tx, address) {
  if (typeof tx.getState !== 'function') return null;
  const raw = await tx.getState(namespace, keyFor(address));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length !== 32) throw new Error('Invalid standby text consent');
    return raw.toString('hex');
  } finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
}

async function bindStandbyPacket(tx, address, digest) {
  if (!validStandbyDigest(digest)) throw new Error('Invalid standby text consent');
  const bytes = Buffer.from(digest, 'hex');
  try { await tx.insertState(namespace, keyFor(address), bytes); }
  finally { bytes.fill(0); }
}

module.exports = { readStandbyPacketDigest, bindStandbyPacket, validStandbyDigest };
