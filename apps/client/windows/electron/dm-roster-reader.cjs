const { createHash, createPublicKey, verify } = require('node:crypto');
const { evaluateDMRosterCheckpoint } = require('../../../../shared/dm-roster-checkpoint.mjs');
const { signatureFrame } = require('../../../../shared/framing.mjs');

const positiveTime = value => Number.isSafeInteger(value) && value > 0;
const isHex = (value, length) => typeof value === 'string' && value.length === length && !/[^0-9a-f]/.test(value);
const isKey = value => typeof value === 'string' && value.length === 43
  && Buffer.from(value, 'base64url').toString('base64url') === value;

function verifiedSignature(key, bytes, value) {
  if (typeof value !== 'string' || value.length !== 86) return null;
  const signature = Buffer.from(value, 'base64url');
  if (signature.toString('base64url') !== value) return null;
  try {
    const publicKey = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: key } });
    return verify(null, bytes, publicKey, signature) ? signature : null;
  } catch {
    return null;
  }
}

function proofDigest(bytes, signature) {
  return createHash('sha256').update(bytes).update(signature).digest('hex');
}

// This is the approved DEC-10 prototype transcript. The main-only reader
// consumes it as a bounded proof, without defining a public representation.
function readVerifiedProof(root, proof) {
  if (!isKey(root)) return null;
  const { writerDevice, writerKey, afterRevision, afterDigest, formerAuthority, validUntilMs,
    signature: approvalSignature } = proof?.approval ?? {};
  const { revision, predecessor, expiresAtMs, devices, signature: rosterSignature } = proof?.record ?? {};
  if (!isKey(writerKey) || !isHex(writerDevice, 32) || !Number.isSafeInteger(afterRevision) || afterRevision < 0
    || !positiveTime(validUntilMs) || !positiveTime(expiresAtMs) || expiresAtMs > validUntilMs
    || !positiveTime(revision) || revision <= afterRevision
    || (revision === 1 ? predecessor !== null : !isHex(predecessor, 64))
    || !Array.isArray(devices) || devices.length > 10) {
    return null;
  }
  if (afterRevision === 0 ? afterDigest !== null || formerAuthority !== null
    : !isHex(afterDigest, 64) || !isHex(formerAuthority, 64)) {
    return null;
  }
  if (revision - afterRevision === 1 && predecessor !== afterDigest) return null;

  const deviceIds = Array.from(devices);
  if (!deviceIds.includes(writerDevice)
    || deviceIds.some((id, index) => !isHex(id, 32) || (index > 0 && id <= deviceIds[index - 1]))) {
    return null;
  }
  const approvalBytes = signatureFrame(
    'pawtalk-friends-roster-writer-prototype-v1', root, writerDevice, writerKey,
    String(afterRevision), afterDigest ?? '', formerAuthority ?? '', String(validUntilMs),
  );
  const verifiedApproval = verifiedSignature(root, approvalBytes, approvalSignature);
  if (!verifiedApproval) return null;

  const authorityId = proofDigest(approvalBytes, verifiedApproval);
  const rosterBytes = signatureFrame(
    'pawtalk-friends-roster-prototype-v1', root, authorityId,
    String(revision), predecessor ?? '', String(expiresAtMs), ...deviceIds,
  );
  const verifiedRoster = verifiedSignature(writerKey, rosterBytes, rosterSignature);
  if (!verifiedRoster) return null;

  return {
    checkpoint: { root, revision, digest: proofDigest(rosterBytes, verifiedRoster), predecessor },
    authorityId, formerAuthority, afterRevision, afterDigest, expiresAtMs, deviceIds,
  };
}

function namesHead(proof, revision, digest) {
  return proof?.checkpoint.revision === revision && proof.checkpoint.digest === digest;
}

function verifyAuthority(known, candidate, predecessor) {
  if (known.authorityId === candidate.authorityId) return null;
  const head = known.checkpoint;
  const observed = candidate.checkpoint;
  if (candidate.formerAuthority === known.authorityId && candidate.afterRevision === head.revision
    && candidate.afterDigest === head.digest && observed.revision - head.revision === 1) {
    return null;
  }

  // A new authority is comparable at the same revision only when both
  // records branch from the exact predecessor.
  if (observed.revision !== head.revision || observed.predecessor !== head.predecessor) {
    return 'writer-transfer-unproven';
  }
  let beforeAuthority = null;
  if (head.revision > 1) {
    if (!namesHead(predecessor, head.revision - 1, head.predecessor)) return 'missing-authority-proof';
    beforeAuthority = predecessor.authorityId;
  }
  if (candidate.authorityId === beforeAuthority
    || (candidate.formerAuthority === beforeAuthority && candidate.afterRevision === head.revision - 1
      && candidate.afterDigest === head.predecessor)) {
    return null;
  }
  return 'writer-transfer-unproven';
}

class DMRosterReader {
  #checkpoints;

  constructor(checkpoints) {
    this.#checkpoints = checkpoints;
  }

  async observe({ localProfileId, pinnedRoot, proof, headProof, predecessorProof, nowMs }) {
    if (!positiveTime(nowMs)) return { decision: 'invalid-time' };
    const scope = { localProfileId, pinnedRoot };
    const candidate = readVerifiedProof(pinnedRoot, proof);
    const known = readVerifiedProof(pinnedRoot, headProof);
    const predecessor = readVerifiedProof(pinnedRoot, predecessorProof);
    const previous = await this.#checkpoints.load(scope);
    if (previous?.quarantined) return { decision: 'quarantined' };
    if (!candidate) return { decision: 'invalid-proof' };
    if (previous !== null) {
      if (!namesHead(known, previous.head.revision, previous.head.digest)) {
        return { decision: 'missing-authority-proof' };
      }
      const denied = verifyAuthority(known, candidate, predecessor);
      if (denied) return { decision: denied };
    }

    const { checkpoint } = candidate;
    const expired = candidate.expiresAtMs <= nowMs;
    if (expired && evaluateDMRosterCheckpoint({ pinnedRoot, previous, checkpoint }).decision !== 'conflict') {
      return { decision: 'expired' };
    }
    const result = await this.#checkpoints.observeVerified({ ...scope, expectedPrevious: previous, checkpoint });
    if (result.decision !== 'accepted' && result.decision !== 'unchanged') return { decision: result.decision };

    // These are signed roster IDs, usable for inspection. The clock input
    // evaluates the signed deadline, not freshness against hidden revisions.
    return Object.freeze({
      decision: result.decision,
      head: result.nextState?.head ?? previous.head,
      deviceIds: Object.freeze(candidate.deviceIds),
      signedWindow: 'open',
      freshness: 'unproven',
    });
  }
}

module.exports = { DMRosterReader };
