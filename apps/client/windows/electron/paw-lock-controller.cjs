'use strict';

// EAR-16 controller. Main loads it behind the stored policy and protected access
// gate; ordinary installers still leave Paw Lock unavailable until native qualification.
const intervals = new Set([1, 5, 15, 30, null]);
const profilePattern = /^[a-f0-9]{64}$/;

function createPawLockController({ adapter, clock = Date.now, idleSeconds, systemAccess,
  onRevoke = () => {}, setTimer = setTimeout, clearTimer = clearTimeout }) {
  if (!adapter || typeof adapter.verify !== 'function' || typeof adapter.availability !== 'function') {
    throw new TypeError('A qualified Windows Hello adapter is required');
  }
  let epoch = 0;
  let profileId = null;
  let windowId = null;
  let sessionId = null;
  let setting = 'unknown';
  let interval = 5;
  let grant = null;
  let pending = null;
  let nativeInFlight = false;
  let idleTimer = null;
  let disposed = false;

  function revoke() {
    if (idleTimer !== null) clearTimer(idleTimer);
    idleTimer = null;
    epoch++;
    grant = null;
    pending = null;
    onRevoke();
  }

  function current() {
    if (disposed || profileId === null || windowId === null || sessionId === null) return false;
    try { return systemAccess.status() === 'available'; } catch { return false; }
  }

  function idleExpired() {
    if (interval === null) return false;
    try {
      const seconds = idleSeconds();
      return !Number.isFinite(seconds) || seconds < 0 || seconds >= interval * 60;
    } catch { return true; }
  }

  function scheduleIdleCheck() {
    if (!grant || interval === null || disposed) return;
    try {
      idleTimer = setTimer(() => {
        idleTimer = null;
        if (!grant || disposed) return;
        if (idleExpired()) revoke();
        else scheduleIdleCheck();
      }, 1000);
      idleTimer?.unref?.();
    } catch { revoke(); }
  }

  function allowed() {
    if (!current()) return false;
    if (setting === 'off') return true;
    if (setting !== 'on' || idleExpired()) {
      if (grant && idleExpired()) revoke();
      return false;
    }
    if (grant?.epoch !== epoch || grant.profileId !== profileId ||
        grant.windowId !== windowId || grant.sessionId !== sessionId) return false;
    try { grant.confirmSystem(); return true; } catch { revoke(); return false; }
  }

  function select({ profile, window, session, savedSetting, idleMinutes = 5 }) {
    if (disposed) throw new Error('PAW_LOCK_DISPOSED');
    revoke();
    profileId = typeof profile === 'string' && profilePattern.test(profile) ? profile : null;
    windowId = typeof window === 'string' && window.length ? window : null;
    sessionId = typeof session === 'string' && session.length ? session : null;
    // Missing/corrupt state cannot silently become disabled. A migration must
    // explicitly establish `off` after proving this profile never used EAR-16.
    setting = intervals.has(idleMinutes) && (savedSetting === 'on' || savedSetting === 'off')
      ? savedSetting : 'unknown';
    interval = intervals.has(idleMinutes) ? idleMinutes : 5;
    return status();
  }

  function status() {
    const access = allowed();
    return Object.freeze({ setting, locked: setting !== 'off' && !access,
      access, pending: pending !== null || nativeInFlight });
  }

  function capture() {
    if (!allowed()) throw new Error('PAW_LOCK_CLOSED');
    const accepted = epoch;
    return () => {
      if (accepted !== epoch || !allowed()) throw new Error('PAW_LOCK_CLOSED');
    };
  }

  async function verify({ purpose, window, profile, session, focused, waitForFocus }) {
    if (!['enable', 'unlock', 'disable', 'weaken', 'repair'].includes(purpose) ||
        !current() || profile !== profileId || window !== windowId || session !== sessionId ||
        typeof focused !== 'function' || !focused() || pending || nativeInFlight) {
      return 'unavailable';
    }
    if ((purpose === 'unlock' || purpose === 'disable' || purpose === 'weaken') && setting !== 'on') return 'unavailable';
    if (purpose === 'enable' && setting !== 'off') return 'unavailable';
    if (purpose === 'repair' && setting !== 'unknown') return 'unavailable';
    let confirmSystem;
    try { confirmSystem = systemAccess.capture(); } catch { return 'unavailable'; }
    const request = Object.freeze({ epoch, profileId, windowId, sessionId, purpose, startedAt: clock() });
    pending = request;
    let result;
    try {
      const available = await adapter.availability();
      if (available !== 'available') result = available;
      else if (pending !== request || !current() || !focused()) result = 'stale';
      else {
        confirmSystem();
        // The adapter owns the HWND and system dialog. No personal data is passed.
        nativeInFlight = true;
        try { result = await adapter.verify({ windowId, message: 'Confirm access to Paw' }); }
        finally { nativeInFlight = false; }
      }
    } catch { result = 'error'; }
    if (pending !== request || epoch !== request.epoch || !current() ||
        profileId !== request.profileId || windowId !== request.windowId ||
        sessionId !== request.sessionId) return 'stale';
    if (result === 'verified' && !focused() && typeof waitForFocus === 'function') {
      try { await waitForFocus(); } catch { /* The grant remains closed. */ }
    }
    if (pending !== request || epoch !== request.epoch || !current()) return 'stale';
    try { confirmSystem(); } catch { return 'stale'; }
    pending = null;
    if (result !== 'verified') return ['cancelled', 'unavailable', 'device-missing', 'not-configured',
      'policy-denied', 'busy', 'retries-exhausted'].includes(result) ? result : 'error';
    // The system dialog may temporarily take focus. Never grant access while
    // unfocused; the caller can retry an explicit user action after focus returns.
    if (!focused()) return 'focus-required';
    if (purpose === 'unlock') {
      grant = { epoch, profileId, windowId, sessionId, confirmSystem };
      scheduleIdleCheck();
      if (!grant) return 'error';
    }
    return 'verified';
  }

  return Object.freeze({ select, status, capture, verify, revoke,
    availability: () => adapter.availability(),
    onSystemRestriction: revoke,
    onSessionChange: revoke,
    onWindowClose: revoke,
    dispose() { revoke(); disposed = true; },
  });
}

module.exports = { createPawLockController };
