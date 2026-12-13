'use strict';

const fs = require('node:fs');
const { createHash } = require('node:crypto');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const signalVersion = '0.108.7';
const maxDurationMs = 366 * 24 * 60 * 60 * 1000;
const profileKeys = ['directTextTTL', 'maximumRequests', 'nativeDigests', 'ordinaryPreKeys', 'policy', 'rosterLifetimeMs', 'version', 'writerLifetimeMs'];
const preKeyKeys = ['lifetimeMs', 'pairsPerRelay'];
const digestKeys = ['storage', 'signalNative', 'signalJavaScript', 'signalManifest', 'platformManifest'];
const digestPattern = /^[a-f0-9]{64}$/;
const validDuration = value => Number.isSafeInteger(value) && value > 0 && value <= maxDurationMs;
const exactKeys = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));

function parseStockProfile(profile) {
  if (!exactKeys(profile, profileKeys) || profile.version !== 1 ||
      !['community-members', 'codes-only'].includes(profile.policy) ||
      !Number.isSafeInteger(profile.maximumRequests) || profile.maximumRequests < 1 || profile.maximumRequests > 16 ||
      !validDuration(profile.directTextTTL) || !validDuration(profile.rosterLifetimeMs) ||
      !validDuration(profile.writerLifetimeMs) || profile.rosterLifetimeMs > profile.writerLifetimeMs ||
      !exactKeys(profile.nativeDigests, digestKeys) ||
      !digestKeys.every(key => digestPattern.test(profile.nativeDigests[key])) ||
      !exactKeys(profile.ordinaryPreKeys, preKeyKeys) ||
      !validDuration(profile.ordinaryPreKeys.lifetimeMs) ||
      !Number.isSafeInteger(profile.ordinaryPreKeys.pairsPerRelay) ||
      profile.ordinaryPreKeys.pairsPerRelay < 1 || profile.ordinaryPreKeys.pairsPerRelay > 16) {
    throw new Error('Unqualified Friends stock policy');
  }
  return Object.freeze({ policy: profile.policy, maximumRequests: profile.maximumRequests,
    directTextTTL: profile.directTextTTL, rosterLifetimeMs: profile.rosterLifetimeMs,
    writerLifetimeMs: profile.writerLifetimeMs,
    nativeDigests: Object.freeze({ ...profile.nativeDigests }),
    ordinaryPreKeys: Object.freeze({ lifetimeMs: profile.ordinaryPreKeys.lifetimeMs,
      pairsPerRelay: profile.ordinaryPreKeys.pairsPerRelay }) });
}

// A future build-authored app.asar profile may select this path only after
// separate installed-package and source qualification. Digest comparison
// catches mismatched local files; metadata alone is not provenance evidence.
// The ordinary Client and the unpublished native QA installer omit the profile.
async function loadStockFriendsMessaging({ packaged, platform, resourcesPath, packageMetadata, friendsDPAPI,
  readPackage = file => JSON.parse(fs.readFileSync(file, 'utf8')),
  digestFile = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex'),
  loadStorage = file => require(file),
  loadSignal = file => import(pathToFileURL(file).href) }) {
  const declared = packageMetadata?.pawtalkFriendsNativeMessaging;
  if (!packaged || platform !== 'win32' || declared === undefined) return null;
  const profile = parseStockProfile(declared);
  if (!friendsDPAPI || typeof friendsDPAPI.protect !== 'function' || typeof friendsDPAPI.unprotect !== 'function' ||
      typeof resourcesPath !== 'string' || !path.isAbsolute(resourcesPath)) {
    throw new Error('Friends stock native protection unavailable');
  }
  const storageFile = path.join(resourcesPath, 'pawtalk_dm_storage.node');
  const signalRoot = path.join(resourcesPath, 'friends-signal', 'node_modules', '@signalapp');
  const signalPackage = path.join(signalRoot, 'libsignal-client');
  const platformPackage = path.join(signalRoot, 'libsignal-client-win32');
  const signalManifestFile = path.join(signalPackage, 'package.json');
  const platformManifestFile = path.join(platformPackage, 'package.json');
  const signalFile = path.join(signalPackage, 'dist', 'index.js');
  const signalNativeFile = path.join(platformPackage, 'prebuilds', 'win32-x64', '@signalapp+libsignal-client.node');
  for (const [key, file] of Object.entries({ storage: storageFile, signalNative: signalNativeFile,
    signalJavaScript: signalFile, signalManifest: signalManifestFile, platformManifest: platformManifestFile })) {
    if (digestFile(file) !== profile.nativeDigests[key]) throw new Error('Friends stock native dependency differs from declared bytes');
  }
  const [signalManifest, platformManifest] = [readPackage(signalManifestFile), readPackage(platformManifestFile)];
  if (signalManifest.name !== '@signalapp/libsignal-client' || signalManifest.version !== signalVersion ||
      platformManifest.name !== '@signalapp/libsignal-client-win32' || platformManifest.version !== signalVersion ||
      typeof loadStorage(storageFile)?.open !== 'function') {
    throw new Error('Friends stock native dependency unavailable');
  }
  const api = await loadSignal(signalFile);
  if (typeof api?.PrivateKey?.generate !== 'function' || typeof api.PrivateKey.deserialize !== 'function' ||
      typeof api.signalEncrypt !== 'function' || typeof api.signalDecryptPreKey !== 'function') {
    throw new Error('Friends stock Signal API unavailable');
  }
  return Object.freeze({
    readFirstDeviceRosterPolicy: () => Object.freeze({ rosterLifetimeMs: profile.rosterLifetimeMs,
      writerLifetimeMs: profile.writerLifetimeMs }),
    firstContactRequests: Object.freeze({ nativeSignal: Object.freeze({ api, policy: profile.policy,
      maximumRequests: profile.maximumRequests, directTextTTL: profile.directTextTTL,
      requireCompleteTextRoster: true, ordinaryPreKeys: profile.ordinaryPreKeys }) }),
  });
}

module.exports = { loadStockFriendsMessaging, parseStockProfile };
