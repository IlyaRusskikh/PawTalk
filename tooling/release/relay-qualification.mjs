// A record of outstanding exact-artifact checks, not a Relay admission credential.
// No current CI job authenticates recovery tests against the finished OCI image.
const image = 'ghcr.io/ilyarusskikh/pawtalk-server';
const digestPattern = /^sha256:[a-f0-9]{64}$/;
const shaPattern = /^[a-f0-9]{40}$/;
const resultValues = new Set(['pass', 'fail']);

// These are minimum admission gates. A future evidence producer must authenticate
// each result against the same immutable image before a positive claim is possible.
export const requiredRelayChecks = Object.freeze([
  'linux-exact-image-wipe-protocol',
  'linux-installed-host-recovery',
  'windows-installed-host-recovery',
  'process-crash-recovery',
  'power-loss-recovery',
]);

function exactKeys(value, keys) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    JSON.stringify(Object.keys(value).sort()) === JSON.stringify([...keys].sort());
}

function checkObservation(value, digest) {
  if (!exactKeys(value, ['id', 'result', 'imageDigest', 'sourceSha', 'sourceRun', 'sourceAttempt', 'evidenceSha256']) ||
      !requiredRelayChecks.includes(value.id) || !resultValues.has(value.result) ||
      value.imageDigest !== digest || !shaPattern.test(value.sourceSha) ||
      !Number.isSafeInteger(value.sourceRun) || value.sourceRun < 1 ||
      !Number.isSafeInteger(value.sourceAttempt) || value.sourceAttempt < 1 ||
      !/^[a-f0-9]{64}$/.test(value.evidenceSha256)) throw Error('Invalid unverified Relay check observation');
  return value;
}

export function pendingRelayQualification({imageDigest, protocol, observations = []}) {
  if (!digestPattern.test(imageDigest) || !Number.isInteger(protocol) || protocol < 1 || protocol > 65535 ||
      !Array.isArray(observations) || observations.length > requiredRelayChecks.length) {
    throw Error('Invalid Relay qualification target');
  }
  const found = new Map();
  for (const observation of observations) {
    checkObservation(observation, imageDigest);
    if (found.has(observation.id)) throw Error('Duplicate Relay check observation');
    found.set(observation.id, observation);
  }
  return {
    schema: 1,
    kind: 'pawtalk-relay-recovery-qualification',
    status: observations.some(item => item.result === 'fail') ? 'denied' : 'pending',
    image,
    imageDigest,
    protocol,
    checks: requiredRelayChecks.map(id => found.get(id) ?? {id, result: 'missing'}),
  };
}

export function validatePendingRelayQualification(receipt) {
  if (!exactKeys(receipt, ['schema', 'kind', 'status', 'image', 'imageDigest', 'protocol', 'checks']) ||
      receipt.schema !== 1 || receipt.kind !== 'pawtalk-relay-recovery-qualification' ||
      receipt.image !== image || !['pending', 'denied'].includes(receipt.status) ||
      !Array.isArray(receipt.checks) || receipt.checks.length !== requiredRelayChecks.length) {
    throw Error('Invalid or unauthorized Relay qualification receipt');
  }
  const observations = receipt.checks.map((check, index) => {
    if (check?.id !== requiredRelayChecks[index]) throw Error('Missing or reordered Relay qualification check');
    if (check.result === 'missing') {
      if (!exactKeys(check, ['id', 'result'])) throw Error('Invalid missing Relay check');
      return null;
    }
    return checkObservation(check, receipt.imageDigest);
  }).filter(Boolean);
  const expected = pendingRelayQualification({imageDigest: receipt.imageDigest, protocol: receipt.protocol, observations});
  if (receipt.status !== expected.status) throw Error('Inconsistent Relay qualification status');
  return expected;
}
