const { createHash, createPublicKey, verify } = require('node:crypto');
const { evaluateDMRosterCheckpoint, maximumRosterChainProofs } = require('../../../../shared/dm-roster-checkpoint.mjs');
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
function readSignedRosterDevice({ pinnedRoot, proof, deviceId, nowMs }, allowExpired = false) {
  if (!positiveTime(nowMs) || !isHex(deviceId, 64)) return null;
  const roster = readVerifiedProof(pinnedRoot, proof);
  if (!roster?.deviceEntries || (!allowExpired && roster.expiresAtMs <= nowMs)) return null;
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

function verifiedV2Proof(pinnedRoot, proof) {
  return proof?.version === 2 && proof.root === pinnedRoot ? readVerifiedProof(pinnedRoot, proof) : null;
}

// Capture only fields covered by the existing root and writer signatures.
// Retaining this proof with the checkpoint allows a fresh TLS session to use
// the exact previously verified roster after the Client restarts.
function snapshotV2Proof(pinnedRoot, proof) {
  if (proof?.version !== 2 || proof.root !== pinnedRoot || !proof.approval || !Array.isArray(proof.record?.devices) ||
      proof.record.devices.length > 10) return null;
  const { writerDevice, writerKey, afterRevision, afterDigest, formerAuthority, validUntilMs, signature } = proof.approval;
  const { revision, predecessor, expiresAtMs, devices } = proof.record;
  return Object.freeze({ version: 2, root: pinnedRoot,
    approval: Object.freeze({ writerDevice, writerKey, afterRevision, afterDigest, formerAuthority, validUntilMs, signature }),
    record: Object.freeze({ revision, predecessor, expiresAtMs,
      devices: Object.freeze(Array.from(devices, item => Object.freeze({ deviceId: item?.deviceId, deviceKey: item?.deviceKey }))),
      signature: proof.record.signature }),
  });
}

// Go's fixed-size publication record uses empty strings for the first
// authority and predecessor references. Both spellings sign the same frame.
function rosterPublicationWire(proof) {
  const snapshot = snapshotV2Proof(proof?.root, proof);
  if (!snapshot || !verifiedV2Proof(snapshot.root, snapshot)) return null;
  const { approval, record } = snapshot;
  return Object.freeze({ ...snapshot,
    approval: Object.freeze({ ...approval, afterDigest: approval.afterDigest ?? '', formerAuthority: approval.formerAuthority ?? '' }),
    record: Object.freeze({ ...record, predecessor: record.predecessor ?? '' }),
  });
}

function observation(candidate, previous, result) {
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

class DMRosterReader {
  #checkpoints;

  constructor(checkpoints) {
    this.#checkpoints = checkpoints;
  }

  async readCheckpoint({ localProfileId, pinnedRoot }) {
    return this.#checkpoints.load({ localProfileId, pinnedRoot });
  }

  async readStoredProof({ localProfileId, pinnedRoot, nowMs, allowExpired = false }) {
    if (!positiveTime(nowMs)) return null;
    return this.#checkpoints.useCurrentProof({ localProfileId, pinnedRoot }, (state, saved) => {
      if (!state || state.quarantined || !saved) return null;
      const proof = snapshotV2Proof(pinnedRoot, saved);
      const verified = verifiedV2Proof(pinnedRoot, proof);
      return namesHead(verified, state.head.revision, state.head.digest) && (allowExpired || verified.expiresAtMs > nowMs) ? proof : null;
    });
  }

  async readStoredPredecessor({ localProfileId, pinnedRoot, rosterHead, predecessorHead, nowMs }) {
    if (!positiveTime(nowMs) || !isHex(rosterHead, 64) || !isHex(predecessorHead, 64)) return null;
    return this.#checkpoints.useCurrentProof({ localProfileId, pinnedRoot }, (state, saved, history) => {
      if (!state || state.quarantined || state.head.digest !== rosterHead) return null;
      const current = verifiedV2Proof(pinnedRoot, saved);
      const proof = snapshotV2Proof(pinnedRoot, history.at(-1));
      const predecessor = verifiedV2Proof(pinnedRoot, proof);
      if (!namesHead(current, state.head.revision, rosterHead) || current.expiresAtMs <= nowMs ||
          current.checkpoint.predecessor !== predecessorHead ||
          !namesHead(predecessor, current.checkpoint.revision - 1, predecessorHead) ||
          verifyAuthority(predecessor, current)) return null;
      return rosterPublicationWire(proof);
    });
  }

  async readRetainedDevice({ localProfileId, pinnedRoot, deviceId, previousHead, currentHead, nowMs }) {
    if (!isHex(localProfileId, 64) || !isKey(pinnedRoot) || !isHex(deviceId, 64) ||
        !isHex(previousHead, 64) || !isHex(currentHead, 64) || !positiveTime(nowMs)) return null;
    return this.#checkpoints.useCurrentProof({ localProfileId, pinnedRoot }, (state, saved, history) => {
      if (!state || state.quarantined || state.head.root !== pinnedRoot || state.head.digest !== currentHead) return null;
      let next = verifiedV2Proof(pinnedRoot, saved);
      if (!namesHead(next, state.head.revision, currentHead) || next.expiresAtMs <= nowMs) return null;
      const device = next.deviceEntries.find(entry => entry.deviceId === deviceId);
      if (!device) return null;
      const result = Object.freeze({ ...device, rosterHead: currentHead, expiresAtMs: next.expiresAtMs,
        revision: next.checkpoint.revision });
      if (previousHead === currentHead) return result;
      for (let index = history.length - 1; index >= 0; index--) {
        const older = verifiedV2Proof(pinnedRoot, history[index]);
        if (!namesHead(older, next.checkpoint.revision - 1, next.checkpoint.predecessor) ||
            verifyAuthority(older, next) || !older.deviceEntries.some(entry =>
              entry.deviceId === deviceId && entry.deviceKey === device.deviceKey)) return null;
        if (older.checkpoint.digest === previousHead) return result;
        next = older;
      }
      return null;
    });
  }

  async readPublicationAncestors({ localProfileId, pinnedRoot, rosterHead, knownHead, knownRevision, nowMs }) {
    if (!positiveTime(nowMs) || !positiveTime(knownRevision) || !isHex(rosterHead, 64) || !isHex(knownHead, 64)) return null;
    return this.#checkpoints.useCurrentProof({ localProfileId, pinnedRoot }, (state, saved, history) => {
      if (!state || state.quarantined || state.head.digest !== rosterHead) return null;
      let next = verifiedV2Proof(pinnedRoot, saved);
      if (!namesHead(next, state.head.revision, rosterHead) || next.expiresAtMs <= nowMs) return null;
      const distance = state.head.revision - knownRevision;
      if (distance < 2 || distance > maximumRosterChainProofs || distance > history.length) return null;
      const ancestors = [];
      for (let index = 1; index <= distance; index++) {
        const proof = rosterPublicationWire(history.at(-index));
        const older = verifiedV2Proof(pinnedRoot, proof);
        if (!namesHead(older, next.checkpoint.revision - 1, next.checkpoint.predecessor) ||
            verifyAuthority(older, next)) return null;
        if (index === distance) {
          return older.checkpoint.digest === knownHead ? Object.freeze(ancestors.reverse()) : null;
        }
        ancestors.push(proof);
        next = older;
      }
      return null;
    });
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

  #lookupDevice({ localProfileId, pinnedRoot, proof, deviceId, nowMs, allowExpired = false }) {
    if (!isHex(localProfileId, 64)) return null;
    const signedDevice = readSignedRosterDevice({ pinnedRoot, proof, deviceId, nowMs }, allowExpired);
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

  async observe({ localProfileId, pinnedRoot, proof, headProof, predecessorProof, nowMs, withCommit }) {
    if (!positiveTime(nowMs)) return { decision: 'invalid-time' };
    const scope = { localProfileId, pinnedRoot };
    const verifiedProof = snapshotV2Proof(pinnedRoot, proof);
    const candidate = readVerifiedProof(pinnedRoot, proof?.version === 2 ? verifiedProof : proof);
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
    const result = await this.#checkpoints.observeVerified({ ...scope, expectedPrevious: previous, checkpoint, verifiedProof, withCommit });
    return observation(candidate, previous, result);
  }

  async observeChain({ localProfileId, pinnedRoot, proof, chain, nowMs, retainedDevice, withCommit }) {
    if (!positiveTime(nowMs)) return { decision: 'invalid-time' };
    const scope = { localProfileId, pinnedRoot };
    const verifiedProof = snapshotV2Proof(pinnedRoot, proof);
    const candidate = verifiedV2Proof(pinnedRoot, verifiedProof);
    if (!candidate) return { decision: 'invalid-proof' };
    const previous = await this.#checkpoints.load(scope);
    if (previous?.quarantined) return { decision: 'quarantined' };
    if (!previous || !Array.isArray(chain) || chain.length === 0 || chain.length > maximumRosterChainProofs) {
      return { decision: 'missing-ancestry' };
    }

    const { checkpoint } = candidate;
    const { head } = previous;
    if (checkpoint.revision < head.revision) return { decision: 'rollback' };
    if (namesHead(candidate, head.revision, head.digest)) {
      if (candidate.expiresAtMs <= nowMs) return { decision: 'expired' };
      const result = await this.#checkpoints.observeVerified({ ...scope, expectedPrevious: previous, checkpoint, verifiedProof, withCommit });
      return observation(candidate, previous, result);
    }
    if (checkpoint.revision - head.revision !== chain.length) return { decision: 'missing-ancestry' };

    const signedPath = Array.from(chain, item => snapshotV2Proof(pinnedRoot, item));
    const path = signedPath.map(item => verifiedV2Proof(pinnedRoot, item));
    if (path.some(record => record === null)) return { decision: 'invalid-proof' };
    if (!namesHead(path[0], head.revision, head.digest)) return { decision: 'missing-authority-proof' };
    path.push(candidate);
    if (retainedDevice && path.some(record => !record.deviceEntries.some(entry =>
      entry.deviceId === retainedDevice.deviceId && entry.deviceKey === retainedDevice.deviceKey))) {
      return { decision: 'device-continuity-unproven' };
    }

    const checkpoints = [];
    let conflict = false;
    for (let index = 1; index < path.length; index++) {
      const prior = path[index - 1];
      const next = path[index];
      if (next.checkpoint.revision - prior.checkpoint.revision !== 1) return { decision: 'missing-ancestry' };
      const denied = verifyAuthority(prior, next);
      if (denied) return { decision: denied };
      checkpoints.push(next.checkpoint);
      if (next.checkpoint.predecessor !== prior.checkpoint.digest) {
        conflict = true;
        break;
      }
    }
    if (!conflict && candidate.expiresAtMs <= nowMs) return { decision: 'expired' };
    const result = await this.#checkpoints.observeVerifiedChain({
      ...scope, expectedPrevious: previous, checkpoints, verifiedProof,
      // The first item proves the accepted floor. Its durable proof comes
      // only from the checkpoint store. Retain the validated intervening
      // items when every step was accepted.
      verifiedIntermediates: conflict ? [] : signedPath.slice(1), withCommit,
    });
    return observation(candidate, previous, result);
  }
}

module.exports = { DMRosterReader, readSignedRosterDevice, rosterPublicationWire };
