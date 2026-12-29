'use strict';

// Composes the established Windows session gate with optional Paw Lock. The
// renderer sees only a status; every protected Main operation captures both
// generations and verifies them again before publishing its result.
const intervals = new Set([1, 5, 15, 30, null]);

function createPawLockAccess({ systemAccess, lock, migration, settings, scope, focused, waitForFocus,
  onBlocked = () => {}, publish = () => {}, onPolicyLoad = () => {} }) {
  if (!systemAccess?.capture || !systemAccess?.status || !lock?.select || !lock?.capture ||
      !lock?.verify || !lock?.availability || !settings?.save || !migration?.resolve ||
      !migration?.repair || typeof focused !== 'function' ||
      typeof waitForFocus !== 'function' || typeof onPolicyLoad !== 'function') throw new TypeError('Invalid Paw access composition');
  let policy = { state: 'loading' };
  let revision = 0;
  let disposed = false;
  let changing = false;

  function status() {
    const system = systemAccess.status();
    if (system !== 'available') return system;
    if (disposed || policy.state === 'loading') return 'unavailable';
    if (policy.state === 'unknown') return policy.profileId ? 'paw-recovery' : 'unavailable';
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

  async function resolveReload() {
    if (disposed) return { state: status(), completed: false };
    const request = ++revision;
    policy = { state: 'loading' };
    lock.revoke();
    let resolved;
    let failureCode = null;
    let failureReason = null;
    try { resolved = await migration.resolve(); }
    catch (error) {
      failureCode = typeof error?.code === 'string' ? error.code : 'UNCLASSIFIED';
      failureReason = typeof error?.reason === 'string' ? error.reason : null;
      resolved = { state: 'unknown' };
    }
    if (disposed || request !== revision) return { state: status(), completed: false };
    if (!resolved || !['absent', 'off', 'on', 'unknown'].includes(resolved.state)) {
      resolved = { state: 'unknown' };
    }
    policy = resolved;
    if (resolved.state !== 'absent') {
      lock.select({ profile: resolved.profileId, window: scope.window,
        session: scope.session, savedSetting: resolved.state,
        idleMinutes: resolved.idleMinutes });
    }
    try { onPolicyLoad({ policy: resolved.state, system: systemAccess.status(), access: status(), failureCode, failureReason }); }
    catch { /* Diagnostics never grant access or interrupt loading. */ }
    publishCurrent();
    return { state: status(), completed: !disposed && request === revision, request };
  }

  async function reload() { return (await resolveReload()).state; }

  // Only the exact reload started by a completed identity transition may
  // authorize its reply. A newer reload must never supply a fresh grant here.
  async function reloadForTransition(expectedProfileId) {
    let confirmSystem;
    try { confirmSystem = systemAccess.capture(); } catch { /* Still refresh the new profile policy. */ }
    const result = await resolveReload();
    if (!confirmSystem || typeof expectedProfileId !== 'string' || expectedProfileId.length !== 64 ||
        !result.completed || result.state !== 'available' || result.request !== revision ||
        policy.profileId !== expectedProfileId) return null;
    try {
      confirmSystem();
      return capture();
    } catch { return null; }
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

  async function configuration() {
    const confirm = capture();
    const selected = policy;
    if (!['on', 'off'].includes(selected.state) || !selected.profileId) throw new Error('PAW_LOCK_PROFILE_UNAVAILABLE');
    let availability = 'unavailable';
    try {
      const current = await lock.availability();
      availability = ['available', 'device-missing', 'not-configured', 'policy-denied', 'busy'].includes(current)
        ? current : 'unavailable';
    }
    catch { /* Missing Hello remains unavailable. */ }
    confirm();
    return Object.freeze({ state: selected.state, idleMinutes: selected.idleMinutes, availability });
  }

  async function change(input) {
    const { enabled, idleMinutes } = input ?? {};
    if (typeof enabled !== 'boolean' || !intervals.has(idleMinutes) || disposed || changing || !focused() ||
        !['on', 'off'].includes(policy.state) || !policy.profileId || status() !== 'available') return 'unavailable';
    const previous = policy;
    const desired = enabled ? 'on' : 'off';
    if (previous.state === desired && previous.idleMinutes === idleMinutes) return 'saved';
    const currentInterval = previous.idleMinutes;
    const weakened = previous.state === 'on' && desired === 'on' &&
      (idleMinutes === null || currentInterval !== null && idleMinutes > currentInterval);
    const purpose = previous.state === 'off' && desired === 'on' ? 'enable' :
      previous.state === 'on' && desired === 'off' ? 'disable' : weakened ? 'weaken' : null;
    let confirmSystem;
    try { confirmSystem = systemAccess.capture(); }
    catch { return 'unavailable'; }
    changing = true;
    const request = ++revision;
    policy = { state: 'loading' };
    lock.revoke();
    publishCurrent();
    let writeAttempted = false;
    try {
      if (purpose) {
        const verified = await lock.verify({ purpose, profile: previous.profileId,
          window: scope.window, session: scope.session, focused, waitForFocus });
        if (verified !== 'verified') return verified;
      }
      if (disposed || request !== revision || !focused()) return 'stale';
      try { confirmSystem(); } catch { return 'stale'; }
      // A storage error does not prove that the rename failed. Re-read the
      // persisted policy before permitting access under the previous setting.
      writeAttempted = true;
      await settings.save(previous.profileId, desired, idleMinutes,
        () => !disposed && request === revision && focused() && systemAccess.status() === 'available' &&
          (confirmSystem(), true));
      if (disposed || request !== revision) return 'stale';
      return await reload() === (desired === 'off' ? 'available' : 'paw-locked') ? 'saved' : 'unavailable';
    } catch {
      if (writeAttempted && !disposed && request === revision) await resolveReload();
      return 'unavailable';
    }
    finally {
      changing = false;
      if (!disposed && request === revision) {
        policy = previous;
        publishCurrent();
      } else if (!disposed && policy.state === 'loading') void reload();
    }
  }

  async function repair() {
    if (disposed || changing || !focused() || policy.state !== 'unknown' ||
        !policy.profileId || status() !== 'paw-recovery') return 'unavailable';
    const previous = policy;
    let confirmSystem;
    try { confirmSystem = systemAccess.capture(); }
    catch { return 'unavailable'; }
    changing = true;
    const request = ++revision;
    policy = { state: 'loading' };
    lock.revoke();
    publishCurrent();
    try {
      const verified = await lock.verify({ purpose: 'repair', profile: previous.profileId,
        window: scope.window, session: scope.session, focused, waitForFocus });
      if (verified !== 'verified') return verified;
      if (disposed || request !== revision || !focused()) return 'stale';
      try { confirmSystem(); } catch { return 'stale'; }
      await migration.repair(previous.profileId,
        () => {
          if (disposed || request !== revision || !focused() ||
              systemAccess.status() !== 'available') throw new Error('PAW_ACCESS_CLOSED');
          confirmSystem();
        });
      if (disposed || request !== revision) return 'stale';
      return await reload() === 'paw-locked' ? 'repaired' : 'unavailable';
    } catch { return 'unavailable'; }
    finally {
      changing = false;
      if (!disposed && request === revision) {
        policy = previous;
        publishCurrent();
      } else if (!disposed && policy.state === 'loading') void reload();
    }
  }

  function manualLock() {
    if (policy.state !== 'on' || disposed) return false;
    lock.revoke();
    return true;
  }

  return Object.freeze({ status, capture, reload, reloadForTransition, unlock, configuration, change, repair, manualLock, revokeTransition,
    getStatus: () => policy.state === 'unknown' && systemAccess.status() === 'available' ? reload() : Promise.resolve(status()),
    refresh() { systemAccess.refresh(); publishCurrent(); },
    invalidate() { revision++; systemAccess.invalidate(); lock.onWindowClose(); },
    onSystemRestriction() {
      if (changing) revision++;
      lock.onSystemRestriction();
    },
    dispose() { disposed = true; revision++; lock.dispose(); systemAccess.dispose(); },
  });
}

module.exports = { createPawLockAccess };
