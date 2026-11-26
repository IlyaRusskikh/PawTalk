// Digest values are opaque, normalized identifiers from the trusted adapter.
const isDigest = value =>
  typeof value === 'string' && value.length > 0 && value.length <= 256 && !/[^\x21-\x7e]/.test(value);

export const maximumRosterChainProofs = 16;

function readHead(value) {
  const { root, revision, digest } = value ?? {};
  if (!isDigest(root) || !Number.isSafeInteger(revision) || revision < 0 || !isDigest(digest)) {
    return null;
  }
  return Object.freeze({ root, revision, digest });
}

function update(decision, head, quarantined) {
  return { decision, nextState: Object.freeze({ head, quarantined }) };
}

// The caller has already verified the checkpoint's signature and digest,
// including its identity, revision and predecessor. A null previous state
// means trusted storage successfully reported that this pin has no checkpoint.
// Serialize decisions for each pin and persist nextState before acting on it.
// If there is a gap, supply verified intermediate checkpoints in order.
// A matching head establishes continuity to known state and grants no freshness.
export function evaluateDMRosterCheckpoint(input) {
  const { pinnedRoot, previous, checkpoint } = input ?? {};
  if (!isDigest(pinnedRoot)) return { decision: 'invalid-state' };

  let known = null;
  if (previous !== null) {
    known = readHead(previous?.head);
    if (known?.root !== pinnedRoot || typeof previous?.quarantined !== 'boolean') {
      return { decision: 'invalid-state' };
    }
    if (previous.quarantined) return { decision: 'quarantined' };
  }

  const observed = readHead(checkpoint);
  const predecessor = checkpoint?.predecessor;
  if (observed === null || (predecessor !== null && !isDigest(predecessor)) || predecessor === observed.digest) {
    return { decision: 'invalid-checkpoint' };
  }
  if (observed.root !== pinnedRoot) return { decision: 'foreign-root' };
  if (known === null) return update('accepted', observed, false);

  if (observed.revision < known.revision) return { decision: 'rollback' };
  if (observed.revision === known.revision) {
    if (observed.digest === known.digest) return { decision: 'unchanged' };
    return update('conflict', known, true);
  }
  if (observed.digest === known.digest) return { decision: 'invalid-checkpoint' };
  if (observed.revision - known.revision !== 1 || predecessor === null) {
    return { decision: 'missing-ancestry' };
  }
  if (predecessor !== known.digest) return update('conflict', known, true);
  return update('accepted', observed, false);
}
