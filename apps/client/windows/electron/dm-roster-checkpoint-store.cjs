const { evaluateDMRosterCheckpoint, maximumRosterChainProofs } = require('../../../../shared/dm-roster-checkpoint.mjs');

const checkpointVersion = 1;
const signedCheckpointVersion = 2;
const signedHistoryVersion = 3;
const maxCredentialBytes = 8192;
const maxHistoryCredentialBytes = maxCredentialBytes * (maximumRosterChainProofs + 1);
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

function encode(scope, state, proof = null, history = []) {
  const version = history.length ? signedHistoryVersion : proof === null ? checkpointVersion : signedCheckpointVersion;
  return JSON.stringify({ version, localProfileId: scope.localProfileId, pinnedRoot: scope.pinnedRoot, state,
    ...(proof !== null && { proof }), ...(history.length && { history }) });
}

function storesProof(scope, proof, revision) {
  return proof?.version === 2 && proof.root === scope.pinnedRoot && proof.record?.revision === revision;
}

function storesHistory(scope, history, terminalRevision) {
  return Array.isArray(history) && history.length > 0 && history.length <= maximumRosterChainProofs
    && terminalRevision > history.length
    && history.every((proof, index) => storesProof(scope, proof, terminalRevision - history.length + index));
}

function decode(scope, raw) {
  const invalid = () => failure('DM_ROSTER_STATE_INVALID', 'Invalid stored Friends roster checkpoint');
  if (typeof raw !== 'string' || Buffer.byteLength(raw) > maxHistoryCredentialBytes) throw invalid();
  let record;
  try {
    record = JSON.parse(raw);
  } catch {
    throw invalid();
  }
  const { head, quarantined } = record?.state ?? {};
  const version = record?.version;
  const proof = version === checkpointVersion ? null : record?.proof;
  const history = version === signedHistoryVersion ? record.history : [];
  if (![checkpointVersion, signedCheckpointVersion, signedHistoryVersion].includes(version) || record.localProfileId !== scope.localProfileId
    || record.pinnedRoot !== scope.pinnedRoot || head?.root !== scope.pinnedRoot
    || !Number.isSafeInteger(head.revision) || head.revision < 0 || typeof head.digest !== 'string'
    || !head.digest.length || head.digest.length > 256 || /[^\x21-\x7e]/.test(head.digest)
    || typeof quarantined !== 'boolean' || (version !== checkpointVersion && (quarantined || !storesProof(scope, proof, head.revision)))
    || (version === signedHistoryVersion ? !storesHistory(scope, history, head.revision) : Buffer.byteLength(raw) > maxCredentialBytes)) {
    throw invalid();
  }
  const state = Object.freeze({
    head: Object.freeze({ root: head.root, revision: head.revision, digest: head.digest }),
    quarantined,
  });
  if (encode(scope, state, proof, history) !== raw) throw invalid();
  return { state, proof, history };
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
      scopes = { running: new Map(), uncommitted: new Map(), subscribers: new Map() };
      scopesByCredentials.set(credentials, scopes);
    }
    this.#scopes = scopes;
  }

  async load(input) {
    return this.useCurrent(input, state => state);
  }

  subscribeChanges(localProfileId, wake) {
    if (typeof localProfileId !== 'string' || localProfileId.length !== 64 || /[^0-9a-f]/.test(localProfileId)
      || typeof wake !== 'function') throw failure('DM_ROSTER_SCOPE_INVALID', 'Invalid Friends roster subscriber');
    const { subscribers } = this.#scopes;
    const profile = subscribers.get(localProfileId) ?? new Set();
    const subscription = { wake };
    profile.add(subscription);
    subscribers.set(localProfileId, profile);
    return () => {
      profile.delete(subscription);
      if (profile.size === 0 && subscribers.get(localProfileId) === profile) subscribers.delete(localProfileId);
    };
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
      const { state, proof, history } = await this.#read(scope);
      return action(state, proof, history);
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
    const { checkpoints, expectedPrevious, verifiedIntermediates = [] } = input;
    if (!Object.hasOwn(input, 'expectedPrevious') || !expectedPrevious || !Array.isArray(checkpoints) || checkpoints.length === 0 ||
        checkpoints.length > maximumRosterChainProofs || !Array.isArray(verifiedIntermediates) ||
        (verifiedIntermediates.length !== 0 && verifiedIntermediates.length !== checkpoints.length - 1)) {
      return { decision: 'missing-ancestry' };
    }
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
    }, verifiedIntermediates.length === snapshots.length - 1 ? [...verifiedIntermediates] : null);
  }

  async #observe(input, evaluate, intermediates = []) {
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
        const history = result.decision === 'accepted' && proof !== null && current.state !== null && intermediates !== null
          ? [...current.history, ...(current.proof === null ? [] : [current.proof]), ...intermediates].slice(-maximumRosterChainProofs)
          : [];
        if (history.length && !storesHistory(scope, history, state.head.revision)) {
          throw failure('DM_ROSTER_STATE_INVALID', 'Invalid Friends roster history');
        }
        const next = encode(scope, state, proof, history);
        if (Buffer.byteLength(next) > (history.length ? maxHistoryCredentialBytes : maxCredentialBytes)) {
          throw failure('DM_ROSTER_STATE_INVALID', 'Stored Friends roster proof is too large');
        }
        const change = { previous: current.raw, next, state, proof, history };
        // A failed save must not make a previously observed advance or fork
        // disappear for subsequent readers in this process.
        const persist = async () => {
          this.#scopes.uncommitted.set(scope.slot, change);
          await this.#commit(scope, change);
          return true;
        };
        if (typeof input.withCommit === 'function') {
          if (await input.withCommit(persist) !== true) return { decision: 'scope-lost' };
        } else {
          await persist();
        }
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
    const decoded = raw === null ? { state: null, proof: null, history: [] } : decode(scope, raw);
    const change = this.#scopes.uncommitted.get(scope.slot);
    if (!change) return { raw, ...decoded };
    if (raw === change.next) {
      this.#scopes.uncommitted.delete(scope.slot);
      this.#notifyChanges(scope.localProfileId);
      return { raw, ...decoded };
    }
    if (raw !== change.previous) {
      throw failure('DM_ROSTER_STATE_CHANGED', 'Stored Friends roster changed during a failed update');
    }
    await this.#commit(scope, change);
    return { raw: change.next, state: change.state, proof: change.proof, history: change.history };
  }

  async #commit(scope, change) {
    await this.#credentials.save(scope.slot, change.next);
    this.#scopes.uncommitted.delete(scope.slot);
    // Any local or peer roster advance invalidates live positive lifecycle
    // challenges. The durable ledger still requires each signed step before
    // it can confirm the new checkpoint head.
    require('./friends-lifecycle-freshness.cjs').invalidateLifecycleFreshness();
    this.#notifyChanges(scope.localProfileId);
  }

  #notifyChanges(localProfileId) {
    const profile = this.#scopes.subscribers.get(localProfileId);
    if (!profile?.size) return;
    const subscriptions = [...profile];
    // Schedule outside the protected write. A watcher may read the same
    // slot after commit, and its failure cannot affect other watchers.
    setImmediate(() => {
      for (const subscription of subscriptions) {
        if (profile.has(subscription)) Promise.resolve().then(() => subscription.wake()).catch(() => {});
      }
    });
  }
}

module.exports = { DMRosterCheckpointStore };
