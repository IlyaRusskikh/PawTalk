'use strict';

const { createHash, createPublicKey, sign, verify } = require('node:crypto');
const { friendsRosterWriterFrame, friendsRosterRecordFrame } = require('../../../../shared/friends-device-roster.mjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { readSignedRosterDevice, rosterPublicationWire } = require('./dm-roster-reader.cjs');
const { archiveBeforeRosterCommit, confirmRosterArchive } = require('./friends-lifecycle-roster-commit.cjs');

const isDigest = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const validTime = value => Number.isSafeInteger(value) && value > 0;

function rosterWriterAuthorityId(root, approval) {
  return createHash('sha256').update(friendsRosterWriterFrame(root, approval))
    .update(Buffer.from(approval.signature, 'base64url')).digest('hex');
}

function transferFenceSlot(profileId, root, approval) {
  return `pawtalk:friends:roster-writer-fence:v1:${profileId}:${rosterWriterAuthorityId(root, approval)}`;
}

// Any persisted value fences the former approval. Only an exactly verified
// record can be reissued to its originally approved recipient.
async function rosterWriterFenced(credentials, profileId, root, approval) {
  return await credentials.load(transferFenceSlot(profileId, root, approval), { required: true }) !== null;
}

async function readRosterWriterTransferFence(credentials, profileId, proof, expectedRosterHead, nowMs) {
  const raw = await credentials.load(transferFenceSlot(profileId, proof.root, proof.approval), { required: true });
  if (raw === null) return { fenced: false, retryTargetDeviceId: null };
  let transfer;
  try { transfer = inspectRosterWriterTransfer(JSON.parse(raw), nowMs); } catch { /* a damaged fence remains closed */ }
  const matching = transfer?.serialized === raw && transfer.selection.profileId === profileId &&
    transfer.selection.expectedRosterHead === expectedRosterHead;
  return { fenced: true, retryTargetDeviceId: matching ? transfer.selection.targetDeviceId : null };
}

function inspectRosterWriterTransfer(input, nowMs) {
  if (!validTime(nowMs) || input?.version !== 1 || typeof input.approval?.signature !== 'string' ||
      input.approval.signature.length !== 86 || typeof input.writerSignature !== 'string' ||
      input.writerSignature.length !== 86) return null;
  const headProof = rosterPublicationWire(input.headProof);
  if (!headProof) return null;
  const { root } = headProof;
  const profileId = friendsProfileIdForRoot(root);
  const writer = readSignedRosterDevice({ pinnedRoot: root, proof: headProof, deviceId: headProof.approval.writerDevice, nowMs });
  if (!profileId || !writer || writer.deviceKey === root || writer.revision === Number.MAX_SAFE_INTEGER) return null;
  const { writerDevice, writerKey, afterRevision, afterDigest, formerAuthority, validUntilMs, signature } = input.approval;
  const recipient = headProof.record.devices.find(device => device.deviceId === writerDevice);
  if (!recipient || recipient.deviceId === writer.deviceId || recipient.deviceKey === root || recipient.deviceKey !== writerKey ||
      afterRevision !== writer.revision || afterDigest !== writer.rosterHead ||
      formerAuthority !== rosterWriterAuthorityId(root, headProof.approval) || validUntilMs !== headProof.approval.validUntilMs) return null;
  const approval = Object.freeze({ writerDevice, writerKey, afterRevision, afterDigest, formerAuthority, validUntilMs, signature });
  const bytes = Buffer.from(signature, 'base64url');
  const writerBytes = Buffer.from(input.writerSignature, 'base64url');
  if (bytes.length !== 64 || bytes.toString('base64url') !== signature || writerBytes.length !== 64 ||
      writerBytes.toString('base64url') !== input.writerSignature) return null;
  const rootKey = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: root } });
  const priorWriterKey = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: writer.deviceKey } });
  const frame = friendsRosterWriterFrame(root, approval);
  if (!verify(null, frame, rootKey, bytes) || !verify(null, frame, priorWriterKey, writerBytes)) return null;
  const handoff = Object.freeze({ version: 1, headProof, approval, writerSignature: input.writerSignature });
  const serialized = JSON.stringify(handoff);
  try { if (JSON.stringify(input) !== serialized) return null; } catch { return null; }
  const transferFingerprint = createHash('sha256').update(serialized).digest('hex');
  const selection = Object.freeze({ profileId, targetDeviceId: recipient.deviceId,
    expectedRosterHead: writer.rosterHead, transferFingerprint });
  return { handoff, serialized, selection, writer, recipient };
}

// Called from the device's serialized signing lane. The outgoing proof is
// held at its current checkpoint through the irreversible protected write.
async function issueRosterWriterTransfer({ credentials, profileId, proof, local, key, targetDeviceId, expectedRosterHead,
  rosters, requireCurrent, clock, signApproval }) {
  if (![profileId, targetDeviceId, expectedRosterHead].every(isDigest) || typeof requireCurrent !== 'function' ||
      typeof clock !== 'function' || typeof signApproval !== 'function') return null;
  const selection = Object.freeze({ profileId, targetDeviceId, expectedRosterHead });
  const startedAt = clock();
  const headProof = rosterPublicationWire(proof);
  if (!validTime(startedAt) || !headProof || friendsProfileIdForRoot(headProof.root) !== profileId ||
      headProof.approval.writerDevice !== local.deviceId || headProof.approval.writerKey !== local.deviceKey) return null;
  const scope = { localProfileId: profileId, pinnedRoot: headProof.root, deviceId: local.deviceId };
  const writer = readSignedRosterDevice({ ...scope, proof: headProof, nowMs: startedAt });
  const recipient = headProof.record.devices.find(device => device.deviceId === targetDeviceId);
  if (!writer || writer.rosterHead !== expectedRosterHead || writer.revision === Number.MAX_SAFE_INTEGER ||
      !recipient || recipient.deviceId === writer.deviceId) return null;
  const live = () => {
    const now = clock();
    return validTime(now) && now >= startedAt && now < writer.expiresAtMs && requireCurrent(selection) === true;
  };
  if (!live()) return null;
  const slot = transferFenceSlot(profileId, headProof.root, headProof.approval);
  return rosters.useCurrentDevice({ ...scope, proof: headProof, nowMs: startedAt }, async current => {
    if (current.rosterHead !== expectedRosterHead || current.deviceKey !== local.deviceKey || !live()) return null;
    const saved = await credentials.load(slot, { required: true });
    if (!live()) return null;
    if (saved !== null) {
      let stored;
      try { stored = inspectRosterWriterTransfer(JSON.parse(saved), clock()); } catch { return null; }
      return stored?.serialized === saved && stored.selection.profileId === profileId &&
        stored.selection.expectedRosterHead === expectedRosterHead && stored.selection.targetDeviceId === targetDeviceId &&
        live() ? stored.handoff : null;
    }
    const approval = Object.freeze({ writerDevice: recipient.deviceId, writerKey: recipient.deviceKey,
      afterRevision: writer.revision, afterDigest: writer.rosterHead,
      formerAuthority: rosterWriterAuthorityId(headProof.root, headProof.approval), validUntilMs: headProof.approval.validUntilMs });
    const signature = signApproval(headProof.root, approval);
    const writerSignature = sign(null, friendsRosterWriterFrame(headProof.root, approval), key).toString('base64url');
    const prepared = inspectRosterWriterTransfer({ version: 1, headProof, approval: { ...approval, signature }, writerSignature }, clock());
    if (!prepared || !live()) return null;
    await credentials.save(slot, prepared.serialized, { requireCurrent: live });
    return await credentials.load(slot, { required: true }) === prepared.serialized && live() ? prepared.handoff : null;
  });
}

async function acceptRosterWriterTransfer({ credentials, profileId, handoff, confirmedFingerprint, local, key, rosters,
  lifecycleArchive,
  requireCurrent, clock }) {
  if (typeof requireCurrent !== 'function' || typeof clock !== 'function' || !isDigest(confirmedFingerprint)) return null;
  const startedAt = clock();
  const transfer = inspectRosterWriterTransfer(handoff, startedAt);
  if (!transfer || transfer.selection.profileId !== profileId || transfer.selection.transferFingerprint !== confirmedFingerprint ||
      transfer.recipient.deviceId !== local.deviceId || transfer.recipient.deviceKey !== local.deviceKey) return null;
  const live = () => {
    const now = clock();
    return validTime(now) && now >= startedAt && now < transfer.writer.expiresAtMs && requireCurrent(transfer.selection) === true;
  };
  const { headProof, approval } = transfer.handoff;
  const scope = { localProfileId: profileId, pinnedRoot: headProof.root, deviceId: local.deviceId };
  if (!live() || await rosterWriterFenced(credentials, profileId, headProof.root, approval) || !live()) return null;
  const existing = await rosters.readStoredProof({ ...scope, nowMs: clock() });
  const pinned = rosterPublicationWire(existing);
  if (!pinned || !live()) return null;
  const matchesSuccessor = candidate => candidate?.root === headProof.root &&
    candidate.record.revision === transfer.writer.revision + 1 && candidate.record.predecessor === transfer.writer.rosterHead &&
    candidate.record.expiresAtMs === headProof.record.expiresAtMs && JSON.stringify(candidate.approval) === JSON.stringify(approval) &&
    JSON.stringify(candidate.record.devices) === JSON.stringify(headProof.record.devices);
  let successor = pinned;
  if (!matchesSuccessor(successor)) {
    successor = await rosters.useCurrentDevice({ ...scope, proof: headProof, nowMs: clock() }, current => {
      if (!live() || current.rosterHead !== transfer.writer.rosterHead || current.deviceKey !== local.deviceKey) return null;
      const record = { revision: transfer.writer.revision + 1, predecessor: transfer.writer.rosterHead,
        expiresAtMs: headProof.record.expiresAtMs, devices: headProof.record.devices };
      record.signature = sign(null, friendsRosterRecordFrame(headProof.root,
        rosterWriterAuthorityId(headProof.root, approval), record), key).toString('base64url');
      return rosterPublicationWire({ version: 2, root: headProof.root, approval, record });
    });
    if (!matchesSuccessor(successor) || !live()) return null;
    const advanced = await rosters.observeChain({ ...scope, proof: successor, chain: [headProof], nowMs: clock(),
      retainedDevice: { deviceId: local.deviceId, deviceKey: local.deviceKey },
      withCommit: persist => archiveBeforeRosterCommit({ lifecycleArchive, profileId,
        proofs: [headProof, successor], nowMs: clock(), requireCurrent: live, persist }) });
    if (advanced.decision !== 'accepted' || !live()) return null;
  }
  await confirmRosterArchive({ lifecycleArchive, profileId,
    rosterHead: readSignedRosterDevice({ ...scope, proof: successor, nowMs: clock() })?.rosterHead,
    requireCurrent: live });
  return rosters.useCurrentDevice({ ...scope, proof: successor, nowMs: clock() }, current =>
    live() && current.deviceKey === local.deviceKey ? Object.freeze({ rosterHead: current.rosterHead }) : null);
}

module.exports = { inspectRosterWriterTransfer, issueRosterWriterTransfer, acceptRosterWriterTransfer,
  rosterWriterAuthorityId, rosterWriterFenced, readRosterWriterTransferFence };
