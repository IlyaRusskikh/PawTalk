'use strict';

const isProfileId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);

function registerFriendsRecoveryIPC({ ipcMain, authorized, captureDocument, captureForeground, identity,
  readRecoveryClipboard, showRecoveryCode, confirmRecovery, onRecovered }) {
  let pending = false;
  ipcMain.handle('friends-identity-recovery', async (event, action, ...input) => {
    authorized(event);
    const exporting = action === 'show';
    if (pending || (!exporting && action !== 'restore') ||
        (exporting ? input.length !== 1 || !isProfileId(input[0]) : input.length !== 0)) return { status: 'unavailable' };
    let document;
    let foreground;
    try {
      document = captureDocument(event);
      foreground = captureForeground();
    } catch {
      return { status: 'locked' };
    }
    const requireCurrent = () => {
      try { document(); foreground(); return true; } catch { return false; }
    };
    pending = true;
    try {
      if (exporting) {
        const profileId = input[0];
        const code = await identity.exportRecoveryCode({ profileId, requireCurrent });
        if (!requireCurrent()) return { status: 'locked' };
        if (!code) return { status: 'unavailable' };
        await showRecoveryCode({ code, profileId, requireDocument: document });
        authorized(event);
        document();
        return { status: 'shown' };
      }
      const code = await readRecoveryClipboard();
      const profile = await identity.previewRecovery({ code, requireCurrent });
      if (!requireCurrent()) return { status: 'locked' };
      if (!profile) return { status: 'invalid-code' };
      const approved = await confirmRecovery(profile.profileId);
      authorized(event);
      document();
      if (approved !== true) return { status: 'cancelled' };
      foreground = captureForeground();
      const restored = await identity.recoverIdentity({ code, expectedProfileId: profile.profileId, requireCurrent });
      if (!requireCurrent()) return { status: 'locked' };
      if (!restored) return { status: 'unavailable' };
      const verifyTransition = await onRecovered?.(event, restored.profileId);
      if (typeof verifyTransition !== 'function') return { status: 'locked' };
      if ((await identity.get())?.profileId !== restored.profileId) return { status: 'locked' };
      try { verifyTransition(); } catch { return { status: 'locked' }; }
      return { status: 'recovered', profileId: restored.profileId };
    } catch {
      authorized(event);
      return { status: requireCurrent() ? 'unavailable' : 'locked' };
    } finally {
      pending = false;
    }
  });
}

module.exports = { registerFriendsRecoveryIPC };
