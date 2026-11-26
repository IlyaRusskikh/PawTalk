const { createHash, createPublicKey, verify } = require('node:crypto');
const { evaluateDMRosterCheckpoint } = require('../../../../shared/dm-roster-checkpoint.mjs');
const { friendsRosterWriterFrame, friendsRosterRecordFrame } = require('../../../../shared/friends-device-roster.mjs');
const { signatureFrame } = require('../../../../shared/framing.mjs');

const positiveTime = value => Number.isSafeInteger(value) && value > 0;
const isHex = (value, length) => typeof value === 'string' && value.length === length && !/[^0-9a-f]/.test(value);
const isKey = value => typeof value === 'string' && value.length === 43
  && Buffer.from(value, 'base64url').toString('base64url') === value;
const deviceIDForKey = key => createHash('sha256').update(Buffer.from(key, 'base64url')).digest('hex');
const isDeviceKey = key => isKey(key) && key !== 'A'.repeat(43);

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
  const version = proof?.version === undefined ? 1 : proof.version;
  if (version !== 1 && version !== 2) return null;
  const { writerDevice, writerKey, afterRevision, afterDigest: afterReference, formerAuthority: formerReference, validUntilMs,
    signature: approvalSignature } = proof?.approval ?? {};
  const { revision, predecessor: previousReference, expiresAtMs, devices, signature: rosterSignature } = proof?.record ?? {};
  // Native persisted references use empty strings for the genesis markers.
  // Both forms frame the same bytes. Keep the older inspection shape intact.
  const afterDigest = version === 2 && afterReference === '' ? null : afterReference;
  const formerAuthority = version === 2 && formerReference === '' ? null : formerReference;
  const predecessor = version === 2 && previousReference === '' ? null : previousReference;
  const idLength = version === 2 ? 64 : 32;
  if (!isKey(writerKey) || !isHex(writerDevice, idLength)
    || (version === 2 && (!isDeviceKey(root) || !isDeviceKey(writerKey) || writerDevice !== deviceIDForKey(writerKey)))
    || !Number.isSafeInteger(afterRevision) || afterRevision < 0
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

  const deviceEntries = version === 2 ? Array.from(devices, device => ({
    deviceId: device?.deviceId, deviceKey: device?.deviceKey,
  })) : null;
  if (deviceEntries?.some(({ deviceId, deviceKey }) => !isDeviceKey(deviceKey) || deviceIDForKey(deviceKey) !== deviceId
    || (deviceId === writerDevice && deviceKey !== writerKey))) return null;
  const deviceIds = deviceEntries ? deviceEntries.map(({ deviceId }) => deviceId) : Array.from(devices);
  if (!deviceIds.includes(writerDevice)
    || deviceIds.some((id, index) => !isHex(id, idLength) || (index > 0 && id <= deviceIds[index - 1]))) {
    return null;
  }
  const approvalBytes = version === 2 ? friendsRosterWriterFrame(root, {
    writerDevice, writerKey, afterRevision, afterDigest, formerAuthority, validUntilMs,
  }) : signatureFrame(
    'pawtalk-friends-roster-writer-prototype-v1', root, writerDevice, writerKey,
    String(afterRevision), afterDigest ?? '', formerAuthority ?? '', String(validUntilMs),
  );
  const verifiedApproval = verifiedSignature(root, approvalBytes, approvalSignature);
  if (!verifiedApproval) return null;

  const authorityId = proofDigest(approvalBytes, verifiedApproval);
  const rosterBytes = deviceEntries ? friendsRosterRecordFrame(root, authorityId, {
    revision, predecessor, expiresAtMs, devices: deviceEntries,
  }) : signatureFrame(
    'pawtalk-friends-roster-prototype-v1', root, authorityId,
    String(revision), predecessor ?? '', String(expiresAtMs), ...deviceIds,
  );
  const verifiedRoster = verifiedSignature(writerKey, rosterBytes, rosterSignature);
  if (!verifiedRoster) return null;

  return {
    checkpoint: { root, revision, digest: proofDigest(rosterBytes, verifiedRoster), predecessor },
    authorityId, formerAuthority, afterRevision, afterDigest, expiresAtMs, deviceIds, deviceEntries,
  };
}

function namesHead(proof, revision, digest) {
  return proof?.checkpoint.revision === revision && proof.checkpoint.digest === digest;
}

// Verifies signed membership at the supplied time without consulting a checkpoint.
function readSignedRosterDevice({ pinnedRoot, proof, deviceId, nowMs }) {
  if (!positiveTime(nowMs) || !isHex(deviceId, 64)) return null;
  const roster = readVerifiedProof(pinnedRoot, proof);
  if (!roster?.deviceEntries || roster.expiresAtMs <= nowMs) return null;
  const device = roster.deviceEntries.find(entry => entry.deviceId === deviceId);
  if (!device) return null;
  const { digest: rosterHead, revision } = roster.checkpoint;
  return Object.freeze({ ...device, rosterHead, expiresAtMs: roster.expiresAtMs, revision });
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

  async readCurrentDevice(input) {
    const lookup = this.#lookupDevice(input);
    if (!lookup) return null;
    return lookup.project(await this.#checkpoints.load(lookup.scope));
  }

  async useCurrentDevice(input, action) {
    const lookup = this.#lookupDevice(input);
    if (!lookup) return null;
    return this.#checkpoints.useCurrent(lookup.scope, current => {
      const device = lookup.project(current);
      return device === null ? null : action(device);
    });
  }

  #lookupDevice({ localProfileId, pinnedRoot, proof, deviceId, nowMs }) {
    if (!isHex(localProfileId, 64)) return null;
    const signedDevice = readSignedRosterDevice({ pinnedRoot, proof, deviceId, nowMs });
    if (!signedDevice) return null;
    const { revision, ...device } = signedDevice;
    return {
      scope: { localProfileId, pinnedRoot },
      project(current) {
        if (!current || current.quarantined || current.head.root !== pinnedRoot ||
            current.head.revision !== revision || current.head.digest !== device.rosterHead) return null;
        return Object.freeze(device);
      },
    };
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
      if (known.deviceEntries !== null && candidate.deviceEntries === null) return { decision: 'roster-downgrade' };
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

    // v1 IDs remain available for inspection; only v2 binds device keys.
    // The signed deadline gives no freshness against hidden revisions.
    return Object.freeze({
      decision: result.decision,
      head: result.nextState?.head ?? previous.head,
      deviceIds: Object.freeze(candidate.deviceIds),
      ...(candidate.deviceEntries && {
        version: 2,
        devices: Object.freeze(candidate.deviceEntries.map(device => Object.freeze(device))),
      }),
      signedWindow: 'open',
      freshness: 'unproven',
    });
  }
}

module.exports = { DMRosterReader, readSignedRosterDevice };
