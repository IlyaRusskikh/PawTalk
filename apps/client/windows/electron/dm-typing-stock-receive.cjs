'use strict';

const { createHash } = require('node:crypto');

const space = 'friends-typing-stock-inbox-v1';
const hex = /^[a-f0-9]{64}$/;
const fields = ['senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId', 'envelopeId'];

function exactAddress(address) {
  if (!address || fields.some(field => !hex.test(address[field])) ||
      Reflect.ownKeys(address).length !== fields.length) throw new Error('Invalid typing inbox address');
  return fields.map(field => address[field]).join(':');
}

function key(address) {
  return createHash('sha256').update('pawtalk-typing-stock-inbox-v1\n').update(exactAddress(address)).digest('hex');
}

async function readTypingStockReceipt(tx, address) {
  const raw = await tx.getState(space, key(address));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length !== 32) throw new Error('Invalid protected typing inbox receipt');
    return raw.toString('hex');
  } finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
}

async function stageTypingStockReceipt(tx, address, packetDigest) {
  if (!hex.test(packetDigest) || await readTypingStockReceipt(tx, address) !== null) {
    throw new Error('Conflicting typing inbox receipt');
  }
  const raw = Buffer.from(packetDigest, 'hex');
  try { await tx.insertState(space, key(address), raw); }
  finally { raw.fill(0); }
}

module.exports = { readTypingStockReceipt, stageTypingStockReceipt };
