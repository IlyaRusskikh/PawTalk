'use strict';

const { contactCardLifetimeMs, inspectContactCard, serializeContactCard } = require('./friends-contact-exchange.cjs');
const profilePattern = /^[a-f0-9]{64}$/;
const recoveryDelaysMs = [250, 1000];

function unavailable(state) {
  return new Error(state === 'locked' ? 'FRIENDS_SYSTEM_LOCKED' : 'FRIENDS_SYSTEM_UNAVAILABLE');
}

function createFriendsSystemAccess({ platform, powerMonitor, isBound, onBlocked, publish,
  attachListener = (event, handler) => powerMonitor.on(event, handler),
  detachListener = (event, handler) => powerMonitor.removeListener(event, handler) }) {
  let screenLocked = false;
  let suspended = false;
  let disposed = false;
  let observed;
  let generation = 0;
  let recoveryTimer;

  function platformState() {
    if (platform !== 'win32') return 'unavailable';
    if (screenLocked || suspended) return 'locked';
    try {
      const state = powerMonitor.getSystemIdleState(1);
      if (state === 'active' || state === 'idle') return 'available';
      if (state === 'locked') return 'locked';
    } catch {
      return 'unavailable';
    }
    return 'unavailable';
  }

  function bound() {
    try { return isBound() === true; } catch { return false; }
  }

  function observe(forcePublish = false, restrictiveEvent = false) {
    if (disposed) return 'unavailable';
    const state = platformState();
    const changed = state !== observed;
    if (changed) {
      observed = state;
      generation++;
      if (state === 'available') cancelRecovery();
    }
    if (state !== 'available' && (changed || restrictiveEvent)) onBlocked?.();
    if (!bound()) return 'unavailable';
    if (changed || forcePublish) publish?.(state);
    return state;
  }

  function cancelRecovery() {
    clearTimeout(recoveryTimer);
    recoveryTimer = undefined;
  }

  function recoverAfterTransition(attempt = 0) {
    if (disposed || platform !== 'win32' || screenLocked || suspended || observed === 'available' ||
        attempt === recoveryDelaysMs.length) return;
    recoveryTimer = setTimeout(() => {
      recoveryTimer = undefined;
      observe();
      recoverAfterTransition(attempt + 1);
    }, recoveryDelaysMs[attempt]);
    recoveryTimer.unref?.();
  }

  function capture() {
    const state = observe();
    if (state !== 'available') throw unavailable(state);
    const acceptedGeneration = generation;
    return () => {
      const current = observe();
      if (current !== 'available' || acceptedGeneration !== generation) throw unavailable(current);
    };
  }

  function powerTransition(restrictiveEvent) {
    cancelRecovery();
    generation++;
    observe(true, restrictiveEvent);
    if (!restrictiveEvent) recoverAfterTransition();
  }

  const handlers = {
    'lock-screen'() { screenLocked = true; powerTransition(true); },
    'unlock-screen'() { screenLocked = false; powerTransition(false); },
    suspend() { suspended = true; powerTransition(true); },
    resume() { suspended = false; powerTransition(false); },
  };
  const attached = [];
  try {
    for (const [event, handler] of Object.entries(handlers)) {
      attachListener(event, handler);
      attached.push([event, handler]);
    }
  } catch (error) {
    for (const [event, handler] of attached.reverse()) detachListener(event, handler);
    throw error;
  }

  return Object.freeze({
    status: () => observe(),
    refresh: () => observe(true),
    capture,
    invalidate() { generation++; },
    dispose() {
      disposed = true;
      generation++;
      cancelRecovery();
      for (const [event, handler] of Object.entries(handlers)) detachListener(event, handler);
    },
  });
}

function registerFriendsSystemAccessIPC({ ipcMain, authorized, access, identity, clipboard, captureForeground, canQueueFirstContact, ownInviteCodes, onIdentityChanged }) {
  ipcMain.handle('friends-system-access-get', (event, ...args) => {
    authorized(event);
    if (args.length) throw new Error('FRIENDS_SYSTEM_ACCESS_INVALID_INPUT');
    return Promise.resolve(access.getStatus?.() ?? access.status()).then(state => {
      authorized(event);
      return state;
    });
  });

  let pendingCreates = 0;
  for (const method of ['get', 'create']) {
    ipcMain.handle(`friends-identity-${method}`, async (event, ...args) => {
      authorized(event);
      if (args.length) throw new Error('FRIENDS_IDENTITY_INVALID_INPUT');
      const confirm = access.capture();
      if (method === 'create') pendingCreates++;
      try {
        let profile;
        try {
          profile = await identity[method]();
        } catch (error) {
          authorized(event);
          confirm();
          const code = error?.code;
          if (code === 'SECURE_STORAGE_UNAVAILABLE' || code === 'FRIENDS_ROOT_INVALID' ||
              code === 'FRIENDS_DPAPI_UNAVAILABLE' || code === 'FRIENDS_DPAPI_VERSION' ||
              code === 'FRIENDS_DPAPI_CORRUPT' || code === 'FRIENDS_DPAPI_UNSEAL_FAILED' ||
              code === 'FRIENDS_LEGACY_UNAVAILABLE') throw new Error(code);
          throw new Error('FRIENDS_IDENTITY_UNAVAILABLE');
        }
        authorized(event);
        confirm();
        return profile === null ? null : { profileId: profile.profileId,
          ...(profile.recoveryRequired === true && { recoveryRequired: true }) };
      } finally {
        // Both explicit creation callers share the same root publication.
        // Refresh the profile policy after all of them have confirmed their
        // original access generation, including a writer that lost its reply.
        if (method === 'create' && --pendingCreates === 0) await onIdentityChanged?.();
      }
    });
  }

  ipcMain.handle('friends-profile-id-copy', async (event, profileId, ...extra) => {
    authorized(event);
    if (extra.length || typeof profileId !== 'string' || !profilePattern.test(profileId)) {
      throw new Error('FRIENDS_PROFILE_ID_INVALID_INPUT');
    }
    const confirm = access.capture();
    let profile;
    try {
      profile = await identity.get();
    } catch {
      authorized(event);
      confirm();
      throw new Error('FRIENDS_PROFILE_ID_UNAVAILABLE');
    }
    authorized(event);
    confirm();
    if (profile?.profileId !== profileId) throw new Error('FRIENDS_PROFILE_ID_UNAVAILABLE');
    await clipboard.writeText(profileId);
  });

  async function issueOwnCard(event, profileId, extra, copy = false) {
    authorized(event);
    if (extra.length || typeof profileId !== 'string' || !profilePattern.test(profileId)) {
      throw new Error('FRIENDS_CONTACT_CARD_INVALID_INPUT');
    }
    const confirm = access.capture();
    const confirmForeground = copy ? null : captureForeground();
    const nowMs = Date.now();
    let shown;
    try {
      const result = await identity.issuePrivateContactCard({
        expectedProfileId: profileId, selectedRoutes: [], purpose: 'identity-only',
        expiresAtMs: nowMs + contactCardLifetimeMs, maxLifetimeMs: contactCardLifetimeMs, clock: Date.now,
      });
      if (result.status !== 'issued-card') throw new Error('Card issuance unavailable');
      shown = { text: serializeContactCard(result.card), expiresAtMs: result.card.expiresAtMs,
        ...(ownInviteCodes && { inviteCodesAvailable: true }) };
    } catch {
      authorized(event);
      confirm();
      confirmForeground?.();
      throw new Error('FRIENDS_CONTACT_CARD_UNAVAILABLE');
    }
    authorized(event);
    confirm();
    confirmForeground?.();
    if (copy) {
      await clipboard.writeText(shown.text);
      return;
    }
    return shown;
  }

  ipcMain.handle('friends-contact-card-show', (event, profileId, ...extra) => issueOwnCard(event, profileId, extra));
  ipcMain.handle('friends-contact-card-copy', (event, profileId, ...extra) => issueOwnCard(event, profileId, extra, true));
  ipcMain.handle('friends-contact-card-copy-shown', async (event, profileId, text, ...extra) => {
    authorized(event);
    if (extra.length || typeof profileId !== 'string' || !profilePattern.test(profileId)) {
      throw new Error('FRIENDS_CONTACT_CARD_INVALID_INPUT');
    }
    const confirm = access.capture();
    const confirmForeground = captureForeground();
    const profile = await identity.get().catch(() => null);
    authorized(event);
    confirm();
    confirmForeground();
    if (profile?.profileId !== profileId || inspectContactCard(text, Date.now(), profileId).status !== 'verified-card') {
      throw new Error('FRIENDS_CONTACT_CARD_UNAVAILABLE');
    }
    await clipboard.writeText(text);
  });

  ipcMain.handle('friends-contact-card-inspect', (event, text, ...extra) => {
    authorized(event);
    if (extra.length) return { status: 'invalid-card' };
    const confirm = access.capture();
    const result = inspectContactCard(text, Date.now());
    authorized(event);
    confirm();
    if (canQueueFirstContact && result.status === 'verified-card') return { ...result, canQueueFirstContact: true };
    return result;
  });
}

module.exports = { createFriendsSystemAccess, registerFriendsSystemAccessIPC };
