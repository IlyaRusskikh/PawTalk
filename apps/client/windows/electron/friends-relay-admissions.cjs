'use strict';

const { parseAutomaticRelayOrigin } = require('./dm-relay-address.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');
const { captureFriendsRelayPolicy, readFriendsRelayPolicyFromTransaction, friendsRelayDeniedFromTransaction } = require('./friends-relay-policy.cjs');

const namespace = 'friends-relay-admission';
const indexNamespace = 'friends-relay-admission-index';
const maxRecordBytes = 1024;
const routesPerPage = 32;
const relayIdBytes = 32;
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

function indexKey(profileId, deviceId) {
  if (!isId(deviceId)) throw new Error('Invalid Friends Relay admission device');
  return `${profileId}.${deviceId}`;
}

async function readIndexNumber(tx, key) {
  const raw = await tx.getState(indexNamespace, key);
  if (raw === null) return null;
  try {
    if (raw.length !== 8) throw new Error('Invalid protected Friends Relay admission index');
    const value = Number(raw.readBigUInt64BE());
    if (!Number.isSafeInteger(value)) throw new Error('Invalid protected Friends Relay admission index');
    return value;
  } finally {
    raw.fill(0);
  }
}

async function writeIndexNumber(tx, key, number) {
  const raw = Buffer.alloc(8);
  try {
    raw.writeBigUInt64BE(BigInt(number));
    await tx.putState(indexNamespace, key, raw);
  } finally {
    raw.fill(0);
  }
}

async function readIndexPage(tx, key, page, size) {
  const raw = await tx.getState(indexNamespace, `${key}.p${page}`);
  if (raw === null && size === 0) return Buffer.alloc(0);
  if (raw === null || raw.length !== size * relayIdBytes) {
    raw?.fill(0);
    throw new Error('Invalid protected Friends Relay admission index');
  }
  return raw;
}

// Only exact verified saves register a Relay. Older rows remain available by
// key and join discovery after a verified enrollment repeats. A Relay keeps
// its position across retirement or replacement, so cursors stay stable.
async function indexAdmission(tx, { profileId, deviceId, relayId }) {
  const key = indexKey(profileId, deviceId);
  const marker = `${key}.r${relayId}`;
  const position = await readIndexNumber(tx, marker);
  const count = (await readIndexNumber(tx, key)) ?? 0;
  if (position !== null) {
    if (position >= count) throw new Error('Invalid protected Friends Relay admission index');
    const existingPage = Math.floor(position / routesPerPage);
    const offset = (position % routesPerPage) * relayIdBytes;
    const raw = await readIndexPage(tx, key, existingPage, Math.min(routesPerPage, count - existingPage * routesPerPage));
    try {
      if (raw.toString('hex', offset, offset + relayIdBytes) !== relayId) {
        throw new Error('Invalid protected Friends Relay admission index');
      }
    } finally {
      raw.fill(0);
    }
    return;
  }
  if (count === Number.MAX_SAFE_INTEGER) throw new Error('Friends Relay admission index exhausted');
  const page = Math.floor(count / routesPerPage);
  const previous = await readIndexPage(tx, key, page, count % routesPerPage);
  const updated = Buffer.concat([previous, Buffer.from(relayId, 'hex')]);
  try {
    await tx.putState(indexNamespace, `${key}.p${page}`, updated);
    await writeIndexNumber(tx, marker, count);
    await writeIndexNumber(tx, key, count + 1);
  } finally {
    previous.fill(0);
    updated.fill(0);
  }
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

async function readCurrentFriendsRelayAdmissionRecordFromTransaction(tx, { profileId, deviceId, route, nowMs }) {
  if (!isTime(nowMs)) return null;
  const { relayId, origin, generationId, tlsFingerprint } = route;
  const record = await readAdmission(tx, recordKey({ profileId, deviceId, relayId }), profileId);
  const { result, retired } = record;
  return result && !retired && result.expiresAtMs > nowMs && result.origin === origin &&
    result.generationId === generationId && result.fingerprint === tlsFingerprint ? record : null;
}

async function readCurrentFriendsRelayAdmissionFromTransaction(tx, input) {
  return (await readCurrentFriendsRelayAdmissionRecordFromTransaction(tx, input))?.result ?? null;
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

  listCurrentRoutes({ deviceId, cursor = null, requireCurrent, signal }) {
    const owner = this.#profileId;
    const key = indexKey(owner, deviceId);
    const page = cursor ?? 0;
    const start = page * routesPerPage;
    if (!Number.isSafeInteger(page) || page < 0 || !Number.isSafeInteger(start) || typeof requireCurrent !== 'function') {
      throw new Error('Invalid Friends Relay admission page');
    }
    const readTime = monotonicRead(this.#clock);
    const policy = captureFriendsRelayPolicy(owner);
    function requireLive() {
      if (signal?.aborted || requireCurrent() !== true || !policy.current()) throw new AdmissionStale();
      const now = readTime();
      if (now === null || signal?.aborted) throw new AdmissionStale();
      return now;
    }
    return this.#storage.transaction(async tx => {
      requireLive();
      const count = (await readIndexNumber(tx, key)) ?? 0;
      requireLive();
      if (start >= count) return { admissions: [], nextCursor: null };
      const { deniedRelayIds } = await readFriendsRelayPolicyFromTransaction(tx, owner);
      const size = Math.min(routesPerPage, count - start);
      const raw = await readIndexPage(tx, key, page, size);
      const admissions = [];
      try {
        for (let index = 0; index < size; index++) {
          const relayId = raw.toString('hex', index * relayIdBytes, (index + 1) * relayIdBytes);
          requireLive();
          if (await readIndexNumber(tx, `${key}.r${relayId}`) !== start + index) {
            throw new Error('Invalid protected Friends Relay admission index');
          }
          const admission = await readAdmission(tx, recordKey({ profileId: owner, deviceId, relayId }), owner);
          if (!admission.result) throw new Error('Invalid protected Friends Relay admission index');
          if (!admission.retired && !deniedRelayIds.includes(relayId)) admissions.push(admission.result);
        }
      } finally {
        raw.fill(0);
      }
      return { admissions, nextCursor: count - start > size ? page + 1 : null };
    }).then(({ admissions, nextCursor }) => {
      const now = requireLive();
      const routes = admissions.filter(result => result.expiresAtMs > now).map(({ origin, relayId, generationId, fingerprint }) =>
        ({ origin, relayId, generationId, tlsFingerprint: fingerprint }));
      return { routes, nextCursor };
    }).catch(error => {
      if (error instanceof AdmissionStale) return null;
      throw error;
    });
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
      if (!retire && await friendsRelayDeniedFromTransaction(tx, this.#profileId, result.relayId)) throw new AdmissionStale();
      const previous = await readAdmission(tx, key, this.#profileId);
      requireLive();
      if (previous.revision !== expectedRevision) return { status: 'conflict' };
      const exact = sameResult(previous.result, result);
      if (retire ? !exact : previous.result?.grantId === result.grantId && (!exact || previous.retired)) {
        return { status: 'conflict' };
      }
      if (exact && retire === previous.retired) {
        if (!retire) {
          await indexAdmission(tx, result);
          requireLive();
        }
        return { status: 'unchanged', admission: previous };
      }
      if (previous.revision === Number.MAX_SAFE_INTEGER) throw new Error('Friends Relay admission revision exhausted');
      const admission = Object.freeze({ revision: previous.revision + 1, retired: retire, result });
      const raw = encode(admission);
      try {
        await tx.putState(namespace, key, raw);
        if (!retire) await indexAdmission(tx, result);
        requireLive();
        return { status: retire ? 'retired' : 'saved', admission };
      } finally {
        raw.fill(0);
      }
    }, requireLive)).catch(error => {
      if (error instanceof AdmissionStale) return { status: 'unavailable' };
      throw error;
    });
  }

  async acquire({ scope: supplied, requireCurrent, signal }) {
    const scope = readScope(supplied, this.#profileId);
    if (!scope || typeof requireCurrent !== 'function') return null;
    const key = recordKey(scope);
    const readTime = monotonicRead(this.#clock);
    const policy = captureFriendsRelayPolicy(this.#profileId);
    const live = () => !signal?.aborted && requireCurrent() === true && policy.current();
    const permittedAdmission = () => this.#storage.transaction(async tx =>
      await friendsRelayDeniedFromTransaction(tx, this.#profileId, scope.relayId) ? null : readAdmission(tx, key, this.#profileId));
    if (!live() || readTime() === null) return null;
    const admission = await permittedAdmission();
    const now = readTime();
    if (!live() || now === null || !admission || admission.retired || !sameScope(admission.result, scope) || now >= admission.result.expiresAtMs) return null;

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
          const current = await permittedAdmission();
          if (!current || current.retired || current.revision !== admission.revision || !sameResult(current.result, admission.result) || !requireGrant()) {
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
    return Object.freeze({ admission, withCurrentGrant, policyCurrent: live, policySignal: policy.signal });
  }
}

module.exports = { FriendsRelayAdmissions, readCurrentFriendsRelayAdmissionFromTransaction,
  readCurrentFriendsRelayAdmissionRecordFromTransaction };
