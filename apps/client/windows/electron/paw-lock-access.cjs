'use strict';

// Composes the established Windows session gate with optional Paw Lock. The
// renderer sees only a status; every protected Main operation captures both
// generations and verifies them again before publishing its result.
function createPawLockAccess({ systemAccess, lock, migration, scope, focused, waitForFocus,
  onBlocked = () => {}, publish = () => {} }) {
  if (!systemAccess?.capture || !systemAccess?.status || !lock?.select || !lock?.capture ||
      !lock?.verify || !migration?.resolve || typeof focused !== 'function' ||
      typeof waitForFocus !== 'function') throw new TypeError('Invalid Paw access composition');
  let policy = { state: 'loading' };
  let revision = 0;
  let disposed = false;

  function status() {
    const system = systemAccess.status();
    if (system !== 'available') return system;
    if (disposed || policy.state === 'loading' || policy.state === 'unknown') return 'unavailable';
    if (policy.state === 'absent') return 'available';
    return lock.status().access ? 'available' : policy.state === 'on' ? 'paw-locked' : 'unavailable';
  }

  function publishCurrent() {
    publish(status());
  }

  function revokeTransition() {
    if (disposed) return;
    onBlocked();
    publishCurrent();
  }

  function capture() {
    const confirmSystem = systemAccess.capture();
    if (status() !== 'available') throw new Error('PAW_ACCESS_CLOSED');
    const acceptedRevision = revision;
    const confirmLock = policy.state === 'absent' ? null : lock.capture();
    return () => {
      confirmSystem();
      if (acceptedRevision !== revision || status() !== 'available') throw new Error('PAW_ACCESS_CLOSED');
      confirmLock?.();
    };
  }

  async function reload() {
    if (disposed) return status();
    const request = ++revision;
    policy = { state: 'loading' };
    lock.revoke();
    let resolved;
    try { resolved = await migration.resolve(); }
    catch { resolved = { state: 'unknown' }; }
    if (disposed || request !== revision) return status();
    if (!resolved || !['absent', 'off', 'on', 'unknown'].includes(resolved.state)) {
      resolved = { state: 'unknown' };
    }
    policy = resolved;
    if (resolved.state !== 'absent') {
      lock.select({ profile: resolved.profileId, window: scope.window,
        session: scope.session, savedSetting: resolved.state,
        idleMinutes: resolved.idleMinutes });
    }
    publishCurrent();
    return status();
  }

  async function unlock() {
    if (disposed || policy.state !== 'on' || status() !== 'paw-locked') return 'unavailable';
    const request = revision;
    const result = await lock.verify({ purpose: 'unlock', profile: policy.profileId,
      window: scope.window, session: scope.session, focused, waitForFocus });
    if (disposed || request !== revision || result !== 'verified') return request !== revision ? 'stale' : result;
    publishCurrent();
    return status() === 'available' ? 'verified' : 'stale';
  }

  function manualLock() {
    if (policy.state !== 'on' || disposed) return false;
    lock.revoke();
    return true;
  }

  return Object.freeze({ status, capture, reload, unlock, manualLock, revokeTransition,
    getStatus: () => policy.state === 'unknown' && systemAccess.status() === 'available' ? reload() : Promise.resolve(status()),
    refresh() { systemAccess.refresh(); publishCurrent(); },
    invalidate() { revision++; systemAccess.invalidate(); lock.onWindowClose(); },
    onSystemRestriction() { lock.onSystemRestriction(); },
    dispose() { disposed = true; revision++; lock.dispose(); systemAccess.dispose(); },
  });
}

module.exports = { createPawLockAccess };
