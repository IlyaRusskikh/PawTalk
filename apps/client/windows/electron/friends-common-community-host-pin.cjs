'use strict';

const { createHash, createPublicKey } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { validScope } = require('./friends-common-community-host-proof.cjs');

const namespace = 'friends-common-community-host-pin';
const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
const profileID = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const keyID = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

function exactKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value)) return null;
  const raw = Buffer.from(value, 'base64url');
  if (raw.length !== 32 || raw.toString('base64url') !== value) return null;
  try {
    const key = createPublicKey({ key: Buffer.concat([spkiPrefix, raw]), format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== 'ed25519') return null;
    return { publicKey: value, issuerKeyId: createHash('sha256').update(raw).digest('hex') };
  } catch { return null; }
}

function pinSlot(localProfileId, scope) {
  if (!profileID(localProfileId) || !validScope(scope)) throw new Error('Invalid Community Host pin scope');
  return createHash('sha256').update(signatureFrame('pawtalk-community-host-pin-slot-v1',
    localProfileId, scope.project, scope.serverId, scope.cutoverDigest,
    scope.relayId, scope.generationId)).digest('hex');
}

// This public bundle is copied from the trusted Manager display. Its bytes
// alone convey no trust; the user must independently enter the displayed
// issuer fingerprint before installation.
function parseCommonCommunityHostBundle(input) {
  if (typeof input !== 'string' || input.length < 2 || input.length > 768) {
    throw new Error('Invalid Community Host bundle');
  }
  try {
    const value = JSON.parse(input);
    const scope = value?.scope;
    const parsed = exactKey(value?.publicKey);
    if (value?.version !== 1 || !validScope(scope) || !parsed ||
        value.issuerKeyId !== parsed.issuerKeyId ||
        input !== JSON.stringify({ version: 1,
          scope: { project: scope.project, serverId: scope.serverId,
            cutoverDigest: scope.cutoverDigest, relayId: scope.relayId,
            generationId: scope.generationId }, ...parsed })) {
      throw new Error('Invalid Community Host bundle');
    }
    return Object.freeze({ scope: Object.freeze({ ...scope }), ...parsed });
  } catch { throw new Error('Invalid Community Host bundle'); }
}

async function readCommonCommunityHostPin(tx, localProfileId, scope) {
  if (typeof tx?.getState !== 'function') throw new Error('Protected Host pin store unavailable');
  const raw = await tx.getState(namespace, pinSlot(localProfileId, scope));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 256) throw new Error('Invalid Host pin');
    const value = JSON.parse(raw.toString('utf8'));
    const parsed = exactKey(value?.publicKey);
    if (value?.version !== 1 || Object.keys(value).sort().join(',') !==
        'issuerKeyId,publicKey,version' || !parsed || value.issuerKeyId !== parsed.issuerKeyId ||
        !raw.equals(Buffer.from(JSON.stringify({ version: 1, ...parsed })))) throw new Error('Invalid Host pin');
    return Object.freeze(parsed);
  } catch { throw new Error('Invalid Host pin'); }
  finally { raw.fill(0); }
}

// The caller obtains the public key from Manager and asks the user to type
// its fingerprint from that independent display. Never call this from an
// unauthenticated Relay response or silently trust the first observed key.
async function installManuallyConfirmedCommonCommunityHostPin(tx, { localProfileId, scope,
  publicKey, confirmedIssuerKeyId }) {
  if (typeof tx?.putState !== 'function') throw new Error('Protected Host pin store unavailable');
  const parsed = exactKey(publicKey);
  if (!parsed || !keyID(confirmedIssuerKeyId) || parsed.issuerKeyId !== confirmedIssuerKeyId) {
    throw new Error('Community Host fingerprint was not confirmed');
  }
  const current = await readCommonCommunityHostPin(tx, localProfileId, scope);
  if (current) {
    if (current.issuerKeyId !== parsed.issuerKeyId || current.publicKey !== parsed.publicKey) {
      throw new Error('Community Host key replacement requires a separate reset');
    }
    return current;
  }
  const bytes = Buffer.from(JSON.stringify({ version: 1, ...parsed }));
  try { await tx.putState(namespace, pinSlot(localProfileId, scope), bytes); }
  finally { bytes.fill(0); }
  return Object.freeze(parsed);
}

module.exports = { parseCommonCommunityHostBundle, readCommonCommunityHostPin,
  installManuallyConfirmedCommonCommunityHostPin };
