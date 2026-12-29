'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { recordSignedLifecycleClosureFromTransaction,
  advanceLifecycleAuthorsFromTransaction } = require('./friends-lifecycle-freshness.cjs');

const receiptSpace = 'friends-lifecycle-evid-rcpt-v1';
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const denied = () => new Error('Invalid Friends lifecycle evidence envelope');
const key = address => Object.values(copyDMAddress(address)).join('.');
const same = (left, right) => Object.keys(right).every(field => left?.[field] === right[field]);

async function readLifecycleEvidenceReceipt(tx, address) {
  if (typeof tx.getState !== 'function') return null;
  const raw = await tx.getState(receiptSpace, key(address));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 256) throw denied();
    const value = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(value) !== raw.toString('utf8') || value?.version !== 1 ||
        !hex(value.digest) || !hex(value.episodeId) || !['closure', 'transition'].includes(value.kind) ||
        Object.keys(value).length !== 4) throw denied();
    return value;
  } finally { raw.fill(0); }
}

function createLifecycleEvidenceReceiver({ address: input, verifyPair, requireCurrent, clock }) {
  const address = copyDMAddress(input);
  if (typeof verifyPair !== 'function' || typeof requireCurrent !== 'function' || typeof clock !== 'function') throw denied();
  const live = async tx => requireCurrent() === true && await verifyPair(tx) === true && requireCurrent() === true;
  async function stage(tx, target, plaintext, digest) {
    if (!same(target, address) || !hex(digest) || !await live(tx)) throw denied();
    let wire;
    try { wire = JSON.parse(plaintext.toString('utf8')); } catch { throw denied(); }
    const evidence = wire?.evidence;
    if (wire?.kind !== 'friends-lifecycle-evidence' || Object.keys(wire).length !== 3 ||
        !hex(wire.episodeId) || !evidence || !['closure', 'transition'].includes(evidence.kind)) throw denied();
    const scope = { profileId: address.recipientProfileId, peerId: address.senderProfileId,
      episodeId: wire.episodeId };
    let applied = false;
    if (evidence.kind === 'closure' && Object.keys(evidence).length === 2) {
      applied = await recordSignedLifecycleClosureFromTransaction(tx, { scope, entry: evidence.entry });
    } else if (evidence.kind === 'transition' && Object.keys(evidence).length === 4) {
      applied = await advanceLifecycleAuthorsFromTransaction(tx, { ...scope,
        previousProof: evidence.previousProof, nextProof: evidence.nextProof,
        retirements: evidence.retirements, nowMs: clock(), requireCurrent, historical: true });
    }
    if (!applied || !await live(tx)) throw denied();
    const bytes = Buffer.from(JSON.stringify({ version: 1, digest,
      episodeId: wire.episodeId, kind: evidence.kind }));
    try { await tx.insertState(receiptSpace, key(address), bytes); }
    finally { bytes.fill(0); }
    return { kind: 'friends-lifecycle-evidence', duplicate: false };
  }
  async function retry(tx, target, receipt, digest) {
    if (!same(target, address) || receipt.digest !== digest || !await live(tx)) throw denied();
    return { kind: 'friends-lifecycle-evidence', duplicate: true };
  }
  return Object.freeze({ stage, retry });
}

module.exports = { createLifecycleEvidenceReceiver, readLifecycleEvidenceReceipt };
