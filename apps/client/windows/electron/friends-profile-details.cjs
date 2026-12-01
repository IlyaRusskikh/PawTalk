'use strict';

const { inspectImage } = require('../../../../shared/image.mjs');

const profilePattern = /^[a-f0-9]{64}$/;
const defaultDetails = Object.freeze({
  nickname: '', bio: '', customStatus: '', avatar: null, presence: 'available',
  shareLastActivity: true, showSharedCommunity: true,
});
const fieldNames = Object.keys(defaultDetails);
const presenceChoices = new Set(['available', 'away', 'dnd', 'invisible']);
const unavailable = Object.freeze({ status: 'unavailable' });
const locked = Object.freeze({ status: 'locked' });
const invalid = Object.freeze({ status: 'invalid' });
const presenceStatuses = new Set(['pending-confirmation', 'confirmed', 'unavailable']);

function text(value, maximum, multiline = false) {
  if (typeof value !== 'string' || value.length > maximum) return undefined;
  const normalized = (multiline ? value.replace(/\r\n?/g, '\n') : value).normalize('NFC');
  const checked = multiline ? normalized.replaceAll('\n', '') : normalized;
  if (normalized.length > maximum || /[\p{Cc}\p{Cs}\p{Bidi_Control}\u2028\u2029]/u.test(checked)) return undefined;
  return normalized.trim();
}

function readAvatar(value) {
  if (value === null) return null;
  if (typeof value !== 'string' || value.length > 12000 ||
      !/^data:image\/webp;base64,[A-Za-z0-9+/]+={0,2}$/.test(value)) return undefined;
  const encoded = value.slice('data:image/webp;base64,'.length);
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.length < 30 || bytes.toString('base64') !== encoded || bytes.readUInt32LE(4) !== bytes.length - 8) return undefined;
  const image = inspectImage(bytes);
  if (image?.mime === 'image/webp' && image.width === 128 && image.height === 128) return value;
}

function readDetails(value) {
  if (!value || typeof value !== 'object' || Reflect.ownKeys(value).length !== fieldNames.length ||
      fieldNames.some(field => !Object.hasOwn(value, field))) return undefined;
  const nickname = text(value.nickname, 64);
  const bio = text(value.bio, 512, true);
  const customStatus = text(value.customStatus, 96);
  const avatar = readAvatar(value.avatar);
  const { presence, shareLastActivity, showSharedCommunity } = value;
  if (nickname === undefined || bio === undefined || customStatus === undefined || avatar === undefined || !presenceChoices.has(presence) ||
      typeof shareLastActivity !== 'boolean' || typeof showSharedCommunity !== 'boolean') return undefined;
  return { nickname, bio, customStatus, avatar, presence, shareLastActivity, showSharedCommunity };
}

function readStoredDetails(value, profileId) {
  if (value === null) return defaultDetails;
  if (typeof value !== 'string' || Buffer.byteLength(value) > 16384) return undefined;
  const record = JSON.parse(value);
  if (record?.version !== 1 || record.profileId !== profileId || Object.keys(record).length !== 3) return undefined;
  return readDetails(record.details);
}

async function loadFriendsProfileDetails(credentials, profileId) {
  if (typeof profileId !== 'string' || !profilePattern.test(profileId)) return undefined;
  return readStoredDetails(await credentials.load('pawtalk:friends:profile-details:v1:' + profileId, { required: true }), profileId);
}

function registerFriendsProfileDetailsIPC({ ipcMain, authorized, captureDocument, captureForeground, identity, credentials, presencePolicy }) {
  let pendingWrite;
  function handle(channel, save) {
    ipcMain.handle(channel, async (event, ...args) => {
      authorized(event);
      const [profileId, input] = args;
      if (args.length !== (save ? 2 : 1) || typeof profileId !== 'string' || !profilePattern.test(profileId)) return invalid;
      const details = save ? readDetails(input) : undefined;
      if (save && !details) return invalid;
      let document, foreground;
      try {
        document = captureDocument(event);
        foreground = captureForeground();
      } catch {
        return locked;
      }
      const current = () => {
        try { document(); foreground(); return true; } catch { return false; }
      };
      async function perform() {
        try {
          if (!current()) return locked;
          const local = await identity.get();
          if (!current()) return locked;
          if (local?.profileId !== profileId || local.recoveryRequired) return unavailable;
          const key = 'pawtalk:friends:profile-details:v1:' + profileId;
          const stored = await loadFriendsProfileDetails(credentials, profileId);
          if (!current()) return locked;
          if (!stored) return unavailable;
          const savedDetails = save ? details : stored;
          if (save) {
            // Save intent before publishing or requesting authorization on another device.
            await credentials.save(key, JSON.stringify({ version: 1, profileId, details: savedDetails }));
            if (!current()) return locked;
          }
          const result = { status: 'ready', details: savedDetails };
          if (typeof presencePolicy !== 'function') return result;
          let policy;
          try {
            policy = await presencePolicy({ profileId, save, current,
              details: { mode: savedDetails.presence, shareLastActivity: savedDetails.shareLastActivity } });
          } catch {
            policy = unavailable;
          }
          if (!current()) return locked;
          if (policy !== undefined) {
            const status = presenceStatuses.has(policy?.status) ? policy.status : 'unavailable';
            result.presencePolicy = { status };
          }
          return result;
        } catch {
          return current() ? unavailable : locked;
        }
      }
      if (!save) {
        if (pendingWrite) await pendingWrite;
        return perform();
      }
      if (pendingWrite) return unavailable;
      pendingWrite = perform();
      try { return await pendingWrite; } finally { pendingWrite = undefined; }
    });
  }
  handle('friends-profile-details-get', false);
  handle('friends-profile-details-set', true);
}

module.exports = { registerFriendsProfileDetailsIPC, loadFriendsProfileDetails };
