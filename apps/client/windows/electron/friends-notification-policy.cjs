'use strict';

const modes = new Set(['all', 'silent', 'off']);
const previews = new Set(['generic', 'name', 'full']);
const peerModes = new Set([...modes, 'inherit']);
const peerPreviews = new Set([...previews, 'inherit']);
const disabled = Object.freeze({ mode: 'off', preview: 'generic', muteUntilMs: null });
const maxDateMs = 8_640_000_000_000_000;

function validInstant(value) {
  return Number.isSafeInteger(value) && value > 0 && value <= maxDateMs;
}

function validPreferences(value, allowedModes, allowedPreviews) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    allowedModes.has(value.mode) && allowedPreviews.has(value.preview) &&
    (value.muteUntilMs === null || validInstant(value.muteUntilMs));
}

// Compose protected preferences without making a claim about OS permission.
function resolveFriendsNotificationPreferences(global, peer, nowMs) {
  if (!validInstant(nowMs) || !validPreferences(global, modes, previews) ||
      !validPreferences(peer, peerModes, peerPreviews)) return disabled;

  const deadline = Math.max(global.muteUntilMs ?? 0, peer.muteUntilMs ?? 0);
  const muteUntilMs = deadline > nowMs ? deadline : null;
  const preview = peer.preview === 'inherit' ? global.preview : peer.preview;
  if (global.mode === 'off' || peer.mode === 'off') {
    return { mode: 'off', preview, muteUntilMs };
  }
  const mode = global.mode === 'silent' || peer.mode === 'silent' ? 'silent' : 'all';
  return { mode, preview, muteUntilMs };
}

module.exports = { resolveFriendsNotificationPreferences };
