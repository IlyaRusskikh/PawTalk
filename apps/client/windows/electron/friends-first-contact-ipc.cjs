'use strict';

const { randomBytes } = require('node:crypto');

const previewStatuses = new Set(['selection-required', 'invalid-card', 'card-expired', 'invalid-code', 'unavailable', 'none']);
const queueStatuses = new Set(['queued', 'locked', 'expired', 'unavailable']);
const tokenPattern = /^[a-f0-9]{32}$/;

function current(guard) {
  try { guard(); return true; } catch { return false; }
}

function registerFriendsFirstContactIPC({ ipcMain, authorized, captureForeground, captureDocument, withSelectionAccess,
  dispatch, confirmRequest, onQueued, onCompleted }) {
  let pending;
  let revision = 0;
  let applying = false;

  function clearPreview() {
    pending = undefined;
    revision++;
  }

  async function preview(event, text, friendCode, serverId) {
    if (applying) return { status: 'unavailable' };
    clearPreview();
    if (!dispatch) return { status: 'none' };
    const generation = revision;
    try {
      const document = captureDocument(event);
      const foreground = captureForeground();
      const requireCurrent = () => revision === generation && current(document) && current(foreground);
      const result = await withSelectionAccess(scope => dispatch.preview({ scope, text, friendCode, requireCurrent,
        ...(serverId !== undefined && { serverId }) }));
      authorized(event);
      if (applying || !requireCurrent()) return { status: 'unavailable' };
      if (result?.status !== 'ready') return { status: previewStatuses.has(result?.status) ? result.status : 'unavailable' };
      if (result.serverId !== serverId) return { status: 'unavailable' };
      const token = randomBytes(16).toString('hex');
      const { draft, peerProfileId, route } = result;
      pending = { token, draft, peerProfileId, route, serverId, document, foreground };
      if (serverId !== undefined) return { status: 'ready', token, peerProfileId, serverId };
      return { status: 'ready', token, peerProfileId,
        route: { relayId: route.relayId, generationId: route.generationId, origin: route.origin, tlsFingerprint: route.tlsFingerprint } };
    } catch {
      authorized(event);
      return { status: 'unavailable' };
    }
  }

  ipcMain.handle('friends-first-contact-preview', async (event, text, friendCode, ...extra) => {
    authorized(event);
    return extra.length ? { status: 'unavailable' } : preview(event, text, friendCode);
  });
  ipcMain.handle('friends-temp-first-contact-preview', async (event, serverId, text, friendCode, ...extra) => {
    authorized(event);
    if (extra.length || typeof serverId !== 'string' || !tokenPattern.test(serverId)) return { status: 'unavailable' };
    return preview(event, text, friendCode, serverId);
  });

  ipcMain.handle('friends-first-contact-queue', async (event, token, ...extra) => {
    authorized(event);
    if (!dispatch || applying || extra.length || typeof token !== 'string' || !tokenPattern.test(token) || pending?.token !== token) {
      return { status: 'unavailable' };
    }
    const { draft, peerProfileId, route, serverId, document, foreground } = pending;
    clearPreview();
    applying = true;
    try {
      if (!current(document) || !current(foreground)) return { status: 'locked' };
      const confirmDocument = captureDocument(event);
      const accepted = await confirmRequest({ peerProfileId, route, ...(serverId !== undefined && { serverId }) });
      authorized(event);
      if (!current(document) || !current(confirmDocument)) return { status: 'locked' };
      if (accepted !== true) return { status: 'cancelled' };
      const refocused = captureForeground();
      const requireCurrent = () => current(document) && current(confirmDocument) && current(refocused);
      const result = await withSelectionAccess(scope => dispatch.queue({ scope, draft, requireCurrent, signal: scope.signal }));
      const queued = result?.status === 'queued' || result?.status === 'already-queued';
      if (queued) {
        try { onQueued?.(); } catch { /* The queue commit already settled. */ }
      }
      authorized(event);
      if (!requireCurrent()) return { status: 'locked' };
      const status = queued ? 'queued' : queueStatuses.has(result?.status) ? result.status : 'unavailable';
      try { onCompleted?.(status); } catch { /* Feedback cannot change the outcome. */ }
      return { status };
    } catch {
      authorized(event);
      return { status: current(document) ? 'unavailable' : 'locked' };
    } finally {
      applying = false;
    }
  });

  return clearPreview;
}

module.exports = { registerFriendsFirstContactIPC };
