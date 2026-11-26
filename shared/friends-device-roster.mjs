import { signatureFrame } from './framing.mjs';

// These internal v2 frames consume fields after schema validation. The signed
// roster's device entries must already be in canonical device-ID order.
export function friendsRosterWriterFrame(root, approval) {
  return signatureFrame('pawtalk-friends-roster-writer-prototype-v2', root,
    approval.writerDevice, approval.writerKey, String(approval.afterRevision),
    approval.afterDigest ?? '', approval.formerAuthority ?? '', String(approval.validUntilMs));
}

export function friendsRosterRecordFrame(root, authorityId, record) {
  const { revision, predecessor, expiresAtMs, devices } = record;
  return signatureFrame('pawtalk-friends-roster-prototype-v2', root, authorityId,
    String(revision), predecessor ?? '', String(expiresAtMs), String(devices.length),
    ...devices.flatMap(({ deviceId, deviceKey }) => [deviceId, deviceKey]));
}
