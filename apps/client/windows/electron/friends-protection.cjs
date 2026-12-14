'use strict';

const { createHash } = require('node:crypto');

const marker = Buffer.from('PAWTALK-FRIENDS-DPAPI', 'ascii');
const legacyMarker = Buffer.from('v10', 'ascii');
const version = 1;
const maximum = 128 * 1024;
// Some existing Friends credential slots end in a canonical base64url root.
const scopePattern = /^(?:credential:pawtalk:friends:[A-Za-z0-9_:-]{1,160}|credential:pawtalk:paw-lock-registered:v1:[0-9a-f]{64}|storage:[0-9a-f]{64}(?::[0-9a-f]{64})?)$/;

function failure(code) { return Object.assign(new Error(code), { code }); }

function friendsContainerKind(bytes) {
  if (bytes === null) return 'new';
  if (!Buffer.isBuffer(bytes) || bytes.length < 4 || bytes.length > maximum) throw failure('FRIENDS_DPAPI_CORRUPT');
  if (bytes.subarray(0, marker.length).equals(marker)) return 'direct';
  if (bytes.subarray(0, legacyMarker.length).equals(legacyMarker)) return 'legacy';
  throw failure('FRIENDS_DPAPI_CORRUPT');
}

function createFriendsProtection({ native, legacy, scope }) {
  if (!scopePattern.test(scope) || (native != null &&
      (typeof native.protect !== 'function' || typeof native.unprotect !== 'function')) ||
      typeof legacy?.decryptStringAsync !== 'function') throw new TypeError('Invalid Friends protection provider');
  const entropy = createHash('sha256').update('pawtalk-friends-current-user-v1\0').update(scope).digest();
  return Object.freeze({
    async isAsyncEncryptionAvailable() {
      return process.platform === 'win32' && (native != null || await legacy.isAsyncEncryptionAvailable());
    },
    async encryptStringAsync(value) {
      if (!native) throw failure('FRIENDS_DPAPI_UNAVAILABLE');
      if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value) > maximum) throw failure('FRIENDS_DPAPI_INPUT');
      const plaintext = Buffer.from(value, 'utf8');
      try {
        let protectedBytes;
        try { protectedBytes = native.protect(plaintext, entropy); }
        catch { throw failure('FRIENDS_DPAPI_UNAVAILABLE'); }
        if (!Buffer.isBuffer(protectedBytes) || protectedBytes.length === 0 || protectedBytes.length > maximum) {
          throw failure('FRIENDS_DPAPI_UNAVAILABLE');
        }
        return Buffer.concat([marker, Buffer.of(version), protectedBytes]);
      } finally { plaintext.fill(0); }
    },
    async decryptStringAsync(bytes) {
      if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > maximum) throw failure('FRIENDS_DPAPI_CORRUPT');
      if (bytes.subarray(0, marker.length).equals(marker)) {
        if (bytes.length <= marker.length + 1 || bytes[marker.length] !== version) throw failure('FRIENDS_DPAPI_VERSION');
        if (!native) throw failure('FRIENDS_DPAPI_UNAVAILABLE');
        let plaintext;
        try { plaintext = native.unprotect(bytes.subarray(marker.length + 1), entropy); }
        // Windows cannot distinguish damaged bytes from a missing user master
        // key or a different Windows account. Preserve the container in all cases.
        catch { throw failure('FRIENDS_DPAPI_UNSEAL_FAILED'); }
        if (!Buffer.isBuffer(plaintext) || plaintext.length === 0 || plaintext.length > maximum) {
          throw failure('FRIENDS_DPAPI_CORRUPT');
        }
        try { return { result: plaintext.toString('utf8'), shouldReEncrypt: false }; }
        finally { plaintext.fill(0); }
      }
      // Only Electron's observed Windows v10 envelope is legacy. Never probe a
      // second decryptor for an unknown or damaged direct-DPAPI header.
      if (!bytes.subarray(0, legacyMarker.length).equals(legacyMarker)) throw failure('FRIENDS_DPAPI_CORRUPT');
      let value;
      try { value = await legacy.decryptStringAsync(bytes); }
      catch { throw failure('FRIENDS_LEGACY_UNAVAILABLE'); }
      if (typeof value?.result !== 'string') throw failure('FRIENDS_DPAPI_CORRUPT');
      return { result: value.result, shouldReEncrypt: false };
    },
  });
}

module.exports = { createFriendsProtection, friendsContainerKind };
