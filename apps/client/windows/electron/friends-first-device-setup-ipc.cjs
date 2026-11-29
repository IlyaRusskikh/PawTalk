'use strict';

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isToken = value => typeof value === 'string' && value.length === 32 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0 && value <= 8_640_000_000_000_000;
const publicStatuses = new Set(['ready', 'roster-expired', 'recovery-required', 'policy-required', 'locked', 'unavailable']);

function verify(guard) {
  try { guard(); return true; } catch { return false; }
}

function statusOnly(result) {
  return { status: publicStatuses.has(result?.status) ? result.status : 'unavailable' };
}

function registerFriendsFirstDeviceSetupIPC({ ipcMain, authorized, captureForeground, captureDocument,
  setup, confirmSetup, onCompleted, clock = Date.now }) {
  let pending;
  let turn = 0;
  let applying = false;

  ipcMain.handle('friends-first-device-setup-preview', async (event, profileId, ...extra) => {
    authorized(event);
    if (applying || extra.length || !isId(profileId)) return { status: 'unavailable' };
    pending = undefined;
    const current = ++turn;
    let foreground;
    let document;
    try {
      foreground = captureForeground();
      document = captureDocument(event);
    } catch { return { status: 'locked' }; }
    const documentCurrent = () => verify(document);
    const requireCurrent = () => documentCurrent() && verify(foreground);
    try {
      const result = await setup.preview({ profileId, documentCurrent, requireCurrent });
      authorized(event);
      if (!requireCurrent()) return { status: 'locked' };
      if (current !== turn || applying) return { status: 'unavailable' };
      if (result?.status !== 'setup-required') return statusOnly(result);
      const { token, expiresAtMs, writerValidUntilMs } = result;
      if (!isToken(token) || ![expiresAtMs, writerValidUntilMs].every(isTime) || expiresAtMs > writerValidUntilMs) {
        return { status: 'unavailable' };
      }
      pending = { profileId, token, expiresAtMs, writerValidUntilMs, foreground, document };
      return { status: 'setup-required', token };
    } catch {
      authorized(event);
      return { status: requireCurrent() ? 'unavailable' : 'locked' };
    }
  });

  ipcMain.handle('friends-first-device-setup-apply', async (event, token, ...extra) => {
    authorized(event);
    if (applying || extra.length || !isToken(token) || pending?.token !== token) return { status: 'unavailable' };
    const { profileId, expiresAtMs, writerValidUntilMs, foreground, document } = pending;
    pending = undefined;
    applying = true;
    let confirmDocument;
    let requireCurrent = () => verify(foreground) && verify(document);
    try {
      if (!requireCurrent()) return { status: 'locked' };
      confirmDocument = captureDocument(event);
      const now = clock();
      if (!isTime(now)) return { status: 'unavailable' };
      if (now >= expiresAtMs) return { status: 'roster-expired' };
      const accepted = await confirmSetup({ profileId, expiresAtMs, writerValidUntilMs });
      authorized(event);
      if (!verify(document) || !verify(confirmDocument)) return { status: 'locked' };
      if (accepted !== true) return { status: 'cancelled' };
      // Native modal blur retires the preview foreground. Its document and
      // the newly acquired foreground must both remain current during apply.
      let refocused;
      try { refocused = captureForeground(); } catch { return { status: 'locked' }; }
      requireCurrent = () => verify(document) && verify(confirmDocument) && verify(refocused);
      if (!requireCurrent()) return { status: 'locked' };
      const result = statusOnly(await setup.apply({ profileId, token, requireCurrent }));
      authorized(event);
      if (!requireCurrent()) return { status: 'locked' };
      try { onCompleted?.(result.status); } catch { /* The local result has already settled. */ }
      return result;
    } catch {
      authorized(event);
      return { status: requireCurrent() ? 'unavailable' : 'locked' };
    } finally {
      applying = false;
    }
  });
}

module.exports = { registerFriendsFirstDeviceSetupIPC };
