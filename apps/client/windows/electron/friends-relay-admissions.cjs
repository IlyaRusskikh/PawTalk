'use strict';

const { parseAutomaticRelayOrigin } = require('./dm-relay-address.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');

const namespace = 'friends-relay-admission';
const maxRecordBytes = 1024;
const scopeFields = ['origin', 'relayId', 'generationId', 'fingerprint', 'grantId', 'profileId', 'deviceId'];
const resultFields = [...scopeFields, 'expiresAtMs'];
const runningByScope = new Map();
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

class AdmissionStale extends Error {}

function readScope(input, profileId, withExpiry = false) {
  const fields = withExpiry ? resultFields : scopeFields;
  if (!input || typeof input !== 'object' || Array.isArray(input) || Reflect.ownKeys(input).length !== fields.length ||
      !fields.every(field => Object.hasOwn(input, field))) return null;
  const scope = Object.freeze(Object.fromEntries(fields.map(field => [field, input[field]])));
  if (scope.profileId !== profileId || ![scope.deviceId, scope.relayId, scope.generationId, scope.fingerprint].every(isId) ||
      !validRelayPublicationGrant(scope.grantId) || (withExpiry && !isTime(scope.expiresAtMs))) return null;
  try {
    return parseAutomaticRelayOrigin(scope.origin).origin === scope.origin ? scope : null;
  } catch {
    return null;
  }
}

function recordKey({ profileId, deviceId, relayId }) {
  if (![profileId, deviceId, relayId].every(isId)) throw new Error('Invalid Friends Relay admission scope');
  return [profileId, deviceId, relayId].join('.');
}

function encode(record) {
  return Buffer.from(JSON.stringify({ version: 1, ...record }));
}

async function readAdmission(tx, key, profileId) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return Object.freeze({ revision: 0, retired: false, result: null });
  let canonical;
  try {
    if (raw.length > maxRecordBytes) throw new Error('Invalid protected Friends Relay admission');
    const input = JSON.parse(raw.toString('utf8'));
    const result = readScope(input?.result, profileId, true);
    if (!result || recordKey(result) !== key || !isTime(input?.revision) || typeof input?.retired !== 'boolean') {
      throw new Error('Invalid protected Friends Relay admission');
    }
    const record = Object.freeze({ revision: input.revision, retired: input.retired, result });
    canonical = encode(record);
    if (!raw.equals(canonical)) throw new Error('Invalid protected Friends Relay admission');
    return record;
  } catch {
    throw new Error('Invalid protected Friends Relay admission');
  } finally {
    raw.fill(0);
    canonical?.fill(0);
  }
}

function withAdmissionGate(key, work) {
  const previous = runningByScope.get(key) ?? Promise.resolve();
  const running = previous.catch(() => {}).then(work);
  runningByScope.set(key, running);
  return running.finally(() => {
    if (runningByScope.get(key) === running) runningByScope.delete(key);
  });
}

function sameScope(left, right) {
  return Boolean(left && right && scopeFields.every(field => left[field] === right[field]));
}

function sameResult(left, right) {
  return sameScope(left, right) && left.expiresAtMs === right.expiresAtMs;
}

function monotonicRead(clock) {
  let observedAt = 0;
  return () => {
    const time = clock();
    if (!isTime(time) || time < observedAt) return null;
    observedAt = time;
    return time;
  };
}

// Protected storage must already belong to profileId. Only a trusted caller
// that authenticated the Relay and its enrollment result can call save. Read
// the local revision before sending that enrollment request to avoid replays.
class FriendsRelayAdmissions {
  #storage;
  #profileId;
  #clock;

  constructor({ storage, profileId, clock = Date.now }) {
    if (!isId(profileId) || typeof storage?.transaction !== 'function' || typeof clock !== 'function') {
      throw new Error('Invalid Friends Relay admission store');
    }
    this.#storage = storage;
    this.#profileId = profileId;
    this.#clock = clock;
  }

  read({ relayId, deviceId }) {
    const key = recordKey({ profileId: this.#profileId, relayId, deviceId });
    return this.#storage.transaction(tx => readAdmission(tx, key, this.#profileId));
  }

  save(input) {
    return this.#replace(input, false);
  }

  retire(input) {
    return this.#replace(input, true);
  }

  #replace({ result: supplied, expectedRevision, requireCurrent, signal }, retire) {
    const result = readScope(supplied, this.#profileId, true);
    if (!result || !Number.isSafeInteger(expectedRevision) || expectedRevision < 0 || typeof requireCurrent !== 'function') {
      throw new Error('Invalid Friends Relay admission change');
    }
    const key = recordKey(result);
    const readTime = monotonicRead(this.#clock);
    function requireLive() {
      if (signal?.aborted || requireCurrent() !== true) throw new AdmissionStale();
      if (!retire) {
        const now = readTime();
        if (now === null || now >= result.expiresAtMs) throw new AdmissionStale();
      }
    }
    return withAdmissionGate(key, () => this.#storage.transaction(async tx => {
      requireLive();
      const previous = await readAdmission(tx, key, this.#profileId);
      requireLive();
      if (previous.revision !== expectedRevision) return { status: 'conflict' };
      const exact = sameResult(previous.result, result);
      if (retire ? !exact : previous.result?.grantId === result.grantId && (!exact || previous.retired)) {
        return { status: 'conflict' };
      }
      if (exact && retire === previous.retired) return { status: 'unchanged', admission: previous };
      if (previous.revision === Number.MAX_SAFE_INTEGER) throw new Error('Friends Relay admission revision exhausted');
      const admission = Object.freeze({ revision: previous.revision + 1, retired: retire, result });
      const raw = encode(admission);
      try {
        await tx.putState(namespace, key, raw);
        requireLive();
        return { status: retire ? 'retired' : 'saved', admission };
      } finally {
        raw.fill(0);
      }
    })).catch(error => {
      if (error instanceof AdmissionStale) return { status: 'unavailable' };
      throw error;
    });
  }

  async acquire({ scope: supplied, requireCurrent, signal }) {
    const scope = readScope(supplied, this.#profileId);
    if (!scope || typeof requireCurrent !== 'function') return null;
    const key = recordKey(scope);
    const readTime = monotonicRead(this.#clock);
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live() || readTime() === null) return null;
    const admission = await this.#storage.transaction(tx => readAdmission(tx, key, this.#profileId));
    const now = readTime();
    if (!live() || now === null || admission.retired || !sameScope(admission.result, scope) || now >= admission.result.expiresAtMs) return null;

    const withCurrentGrant = (expected, work) => {
      if (!sameScope(readScope(expected, this.#profileId), scope) || typeof work !== 'function') return Promise.resolve(null);
      return withAdmissionGate(key, async () => {
        let open = true;
        const requireGrant = () => {
          if (!open || !live()) return false;
          const at = readTime();
          return at !== null && at < admission.result.expiresAtMs;
        };
        try {
          if (!requireGrant()) return null;
          const current = await this.#storage.transaction(tx => readAdmission(tx, key, this.#profileId));
          if (current.retired || current.revision !== admission.revision || !sameResult(current.result, admission.result) || !requireGrant()) {
            return null;
          }
          // The caller rechecks requireGrant immediately before network handoff.
          // Work may acquire the roster/writer but must not await the HTTP reply.
          return await work(requireGrant);
        } finally {
          open = false;
        }
      });
    };
    return Object.freeze({ admission, withCurrentGrant });
  }
}

module.exports = { FriendsRelayAdmissions };
