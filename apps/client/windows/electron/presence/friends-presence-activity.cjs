'use strict';

const timestamp = value => Number.isSafeInteger(value) && value > 0;
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);

function publisherSignature(scope, publication) {
  const author = publication?.publisherProofs?.at?.(-1);
  return author?.profileId === scope.profileId && author.writerDeviceId === scope.deviceId &&
    typeof author.signature === 'string' && author.signature.length === 86 ? author.signature : null;
}

// Observations are local Paw actions. System input, focus and network traffic
// are intentionally outside this source.
function createFriendsPresenceActivity({ openPublication, clock = Date.now }) {
  if (typeof openPublication !== 'function' || typeof clock !== 'function') throw new TypeError('Trusted Paw activity source required');

  let latest;
  let clockFloor = 0;
  function readTime() {
    const at = clock();
    if (!timestamp(at) || at < clockFloor) return null;
    clockFloor = at;
    return at;
  }

  async function record(scope, at = clock()) {
    if (!id(scope?.profileId) || !id(scope.deviceId) || typeof scope.requireCurrent !== 'function' ||
        typeof scope.storage?.transaction !== 'function' || scope.signal?.aborted || scope.requireCurrent() !== true) return false;
    const now = readTime();
    if (now === null || !timestamp(at) || at > now) return false;
    const publication = await openPublication(scope);
    const signature = publisherSignature(scope, publication);
    const validFromMs = publication?.publisherProofs?.at?.(-1)?.validFromMs;
    if (!signature || !timestamp(validFromMs) || at <= validFromMs) return false;
    const live = () => !scope.signal?.aborted && scope.requireCurrent() === true && publication.current() === true;
    const policy = await scope.storage.transaction(tx => live() ? publication.readPolicy(tx, { requireCurrent: live, activityAtMs: at }) : null);
    if (!live() || readTime() === null || policy?.shareLastActivity !== true || policy.mode === 'invisible' ||
        !timestamp(policy.revision) || (latest && latest.at > at)) return false;
    latest = { profileId: scope.profileId, deviceId: scope.deviceId, signature, revision: policy.revision, at };
    return true;
  }

  async function open(scope) {
    const publication = await openPublication(scope);
    const signature = publisherSignature(scope, publication);
    if (!signature) return null;
    return Object.freeze({ ...publication, readLastActivity(policy) {
      const now = readTime();
      if (now === null || !latest || latest.profileId !== scope.profileId || latest.deviceId !== scope.deviceId ||
          latest.signature !== signature || latest.revision !== policy?.revision || latest.at > now ||
          policy.shareLastActivity !== true || policy.mode === 'invisible' || publication.current() !== true) return null;
      return latest.at;
    } });
  }

  return Object.freeze({ record, open });
}

module.exports = { createFriendsPresenceActivity };
