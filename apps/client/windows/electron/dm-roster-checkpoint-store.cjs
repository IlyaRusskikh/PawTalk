const { evaluateDMRosterCheckpoint, maximumRosterChainProofs } = require('../../../../shared/dm-roster-checkpoint.mjs');

const checkpointVersion = 1;
const signedCheckpointVersion = 2;
const maxCredentialBytes = 8192;
const scopesByCredentials = new WeakMap();

function failure(code, message) {
  return Object.assign(new Error(message), { code });
}

function rosterScope(input) {
  const { localProfileId, pinnedRoot } = input ?? {};
  if (typeof localProfileId !== 'string' || localProfileId.length !== 64 || /[^0-9a-f]/.test(localProfileId)
    || typeof pinnedRoot !== 'string' || pinnedRoot.length !== 43
    || Buffer.from(pinnedRoot, 'base64url').toString('base64url') !== pinnedRoot) {
    throw failure('DM_ROSTER_SCOPE_INVALID', 'Invalid Friends roster scope');
  }
  const slot = 'pawtalk:friends:roster-checkpoint:v1:' + localProfileId + ':' + pinnedRoot;
  return { localProfileId, pinnedRoot, slot };
}

function encode(scope, state, proof = null) {
  const version = proof === null ? checkpointVersion : signedCheckpointVersion;
  return JSON.stringify({ version, localProfileId: scope.localProfileId, pinnedRoot: scope.pinnedRoot, state,
    ...(proof !== null && { proof }) });
}

function decode(scope, raw) {
  const invalid = () => failure('DM_ROSTER_STATE_INVALID', 'Invalid stored Friends roster checkpoint');
  if (typeof raw !== 'string' || Buffer.byteLength(raw) > maxCredentialBytes) throw invalid();
  let record;
  try {
    record = JSON.parse(raw);
  } catch {
    throw invalid();
  }
  const { head, quarantined } = record?.state ?? {};
  const proof = record?.version === signedCheckpointVersion ? record.proof : null;
  if (![checkpointVersion, signedCheckpointVersion].includes(record?.version) || record.localProfileId !== scope.localProfileId
    || record.pinnedRoot !== scope.pinnedRoot || head?.root !== scope.pinnedRoot
    || !Number.isSafeInteger(head.revision) || head.revision < 0 || typeof head.digest !== 'string'
    || !head.digest.length || head.digest.length > 256 || /[^\x21-\x7e]/.test(head.digest)
    || typeof quarantined !== 'boolean' || (record.version === signedCheckpointVersion &&
      (quarantined || proof?.version !== 2 || proof.root !== scope.pinnedRoot || proof.record?.revision !== head.revision))) {
    throw invalid();
  }
  const state = Object.freeze({
    head: Object.freeze({ root: head.root, revision: head.revision, digest: head.digest }),
    quarantined,
  });
  if (encode(scope, state, proof) !== raw) throw invalid();
  return { state, proof };
}

// Main-process registry for already verified observations. The caller supplies
// its active local Friends identity and independently pinned remote root. Share
// the main process CredentialStore and its single-instance ownership.
class DMRosterCheckpointStore {
  #credentials;
  #scopes;

  constructor(credentials) {
    this.#credentials = credentials;
    let scopes = scopesByCredentials.get(credentials);
    if (!scopes) {
      scopes = { running: new Map(), uncommitted: new Map() };
      scopesByCredentials.set(credentials, scopes);
    }
    this.#scopes = scopes;
  }

  async load(input) {
    return this.useCurrent(input, state => state);
  }

  // Only protected main-process operations use this gate. A holder must not
  // perform network I/O or reenter this checkpoint scope.
  async useCurrent(input, action) {
    const scope = rosterScope(input);
    return this.#run(scope, async () => action((await this.#read(scope)).state));
  }

  async useCurrentProof(input, action) {
    const scope = rosterScope(input);
    return this.#run(scope, async () => {
      const { state, proof } = await this.#read(scope);
      return action(state, proof);
    });
  }

  async observeVerified(input) {
    const { root, revision, digest, predecessor } = input.checkpoint ?? {};
    const checkpoint = { root, revision, digest, predecessor };
    return this.#observe(input, (scope, previous) => evaluateDMRosterCheckpoint({
      pinnedRoot: scope.pinnedRoot, previous, checkpoint,
    }));
  }

  async observeVerifiedChain(input) {
    const { checkpoints, expectedPrevious } = input;
    if (!Object.hasOwn(input, 'expectedPrevious') || !expectedPrevious || !Array.isArray(checkpoints) || checkpoints.length === 0 ||
        checkpoints.length > maximumRosterChainProofs) return { decision: 'missing-ancestry' };
    const snapshots = Array.from(checkpoints, checkpoint => {
      const { root, revision, digest, predecessor } = checkpoint ?? {};
      return { root, revision, digest, predecessor };
    });
    return this.#observe(input, (scope, previous) => {
      let state = previous;
      for (const checkpoint of snapshots) {
        const result = evaluateDMRosterCheckpoint({ pinnedRoot: scope.pinnedRoot, previous: state, checkpoint });
        if (result.decision === 'conflict') {
          // A verified divergence on the path quarantines the original floor.
          // Intermediate proofs never become visible as persisted heads.
          return { decision: 'conflict', nextState: { head: previous.head, quarantined: true } };
        }
        if (result.decision !== 'accepted') {
          return { decision: result.decision === 'unchanged' ? 'missing-ancestry' : result.decision };
        }
        state = result.nextState;
      }
      return { decision: 'accepted', nextState: state };
    });
  }

  async #observe(input, evaluate) {
    const scope = rosterScope(input);
    // A proof reader can bind verification to the exact prior state it read.
    const hasExpected = Object.hasOwn(input, 'expectedPrevious');
    const expected = input.expectedPrevious;
    const expectedRaw = hasExpected && expected !== null ? encode(scope, {
      head: { root: expected?.head?.root, revision: expected?.head?.revision, digest: expected?.head?.digest },
      quarantined: expected?.quarantined,
    }) : null;
    return this.#run(scope, async () => {
      const current = await this.#read(scope);
      const currentHead = current.state === null ? null : encode(scope, current.state);
      if (hasExpected && currentHead !== expectedRaw) return { decision: 'stale-base' };
      const result = evaluate(scope, current.state);
      const state = result.nextState ?? current.state;
      const keepProof = result.decision === 'accepted' || result.decision === 'unchanged';
      const proof = keepProof ? input.verifiedProof ?? (result.nextState ? null : current.proof) : null;
      if (result.nextState || keepProof && proof !== null && current.proof === null) {
        const next = encode(scope, state, proof);
        if (Buffer.byteLength(next) > maxCredentialBytes) throw failure('DM_ROSTER_STATE_INVALID', 'Stored Friends roster proof is too large');
        const change = { previous: current.raw, next, state, proof };
        // A failed save must not make a previously observed advance or fork
        // disappear for subsequent readers in this process.
        this.#scopes.uncommitted.set(scope.slot, change);
        await this.#commit(scope, change);
      }
      return result;
    });
  }

  #run(scope, operation) {
    const previous = this.#scopes.running.get(scope.slot) ?? Promise.resolve();
    const running = previous.catch(() => {}).then(operation);
    this.#scopes.running.set(scope.slot, running);
    return running.finally(() => {
      if (this.#scopes.running.get(scope.slot) === running) this.#scopes.running.delete(scope.slot);
    });
  }

  async #read(scope) {
    const raw = await this.#credentials.load(scope.slot, { required: true });
    const decoded = raw === null ? { state: null, proof: null } : decode(scope, raw);
    const change = this.#scopes.uncommitted.get(scope.slot);
    if (!change) return { raw, ...decoded };
    if (raw === change.next) {
      this.#scopes.uncommitted.delete(scope.slot);
      return { raw, ...decoded };
    }
    if (raw !== change.previous) {
      throw failure('DM_ROSTER_STATE_CHANGED', 'Stored Friends roster changed during a failed update');
    }
    await this.#commit(scope, change);
    return { raw: change.next, state: change.state, proof: change.proof };
  }

  async #commit(scope, change) {
    await this.#credentials.save(scope.slot, change.next);
    this.#scopes.uncommitted.delete(scope.slot);
  }
}

module.exports = { DMRosterCheckpointStore };
