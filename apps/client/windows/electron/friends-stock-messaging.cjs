'use strict';

const fs = require('node:fs');
const { createHash } = require('node:crypto');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { createRequire } = require('node:module');
const { friendsRuntimeClosureDigest } = require('./friends-runtime-closure.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');

const signalVersion = '0.108.7';
const maxDurationMs = 366 * 24 * 60 * 60 * 1000;
const profileKeys = ['directTextTTL', 'maximumRequests', 'nativeDigests', 'ordinaryPreKeys', 'policy', 'rosterLifetimeMs', 'runtimeClosureSha256', 'version', 'writerLifetimeMs'];
const attachmentKeys = ['fileTTL', 'relayGalleryCapability'];
const previewAttachmentKeys = [...attachmentKeys, 'previewQualification'];
const preKeyKeys = ['lifetimeMs', 'pairsPerRelay'];
const digestKeys = ['dpapi', 'storage', 'signalNative', 'signalJavaScript', 'signalManifest', 'platformManifest'];
const digestPattern = /^[a-f0-9]{64}$/;
const validDuration = value => Number.isSafeInteger(value) && value > 0 && value <= maxDurationMs;
const exactKeys = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));

// libsignal-client-win32 v0.108.7 calls node-gyp-build. Its resolver can use
// an inherited *_PREBUILD directory, build/Release, or an executable-nearby
// fallback. Ask that exact loader which file it would select before importing
// Signal, and accept only the already-hashed packaged prebuild.
function assertPinnedSignalNativeSelection({ platformIndexFile, platformPackage, loaderFile, expectedFile,
  requireFrom = createRequire, loadModule = require }) {
  const resolvedLoader = requireFrom(platformIndexFile).resolve('node-gyp-build');
  if (path.resolve(resolvedLoader) !== path.resolve(loaderFile)) {
    throw new Error('Friends Signal native loader differs from packaged runtime');
  }
  const loader = loadModule(loaderFile);
  if (typeof loader?.resolve !== 'function' ||
      path.resolve(loader.resolve(platformPackage)) !== path.resolve(expectedFile)) {
    throw new Error('Friends Signal native selection differs from pinned prebuild');
  }
}

function parseStockProfile(profile) {
  const withAttachments = [3, 4, 5, 6].includes(profile?.version);
  const withSharedCommunity = [5, 6].includes(profile?.version);
  const withOwnContent = profile?.version === 6;
  if (!exactKeys(profile, [...profileKeys, ...(withAttachments ? ['attachments'] : []),
    ...(withSharedCommunity ? ['sharedCommunityQualification'] : []),
    ...(withOwnContent ? ['ownContentQualification'] : [])]) ||
      ![2, 3, 4, 5, 6].includes(profile.version) ||
      withOwnContent && profile.ownContentQualification !== true ||
      !['community-members', 'codes-only'].includes(profile.policy) ||
      !Number.isSafeInteger(profile.maximumRequests) || profile.maximumRequests < 1 || profile.maximumRequests > 16 ||
      !validDuration(profile.directTextTTL) || !validDuration(profile.rosterLifetimeMs) ||
      !validDuration(profile.writerLifetimeMs) || profile.rosterLifetimeMs > profile.writerLifetimeMs ||
      !exactKeys(profile.nativeDigests, digestKeys) ||
      !digestKeys.every(key => digestPattern.test(profile.nativeDigests[key])) ||
      !digestPattern.test(profile.runtimeClosureSha256) ||
      !exactKeys(profile.ordinaryPreKeys, preKeyKeys) ||
      !validDuration(profile.ordinaryPreKeys.lifetimeMs) ||
      !Number.isSafeInteger(profile.ordinaryPreKeys.pairsPerRelay) ||
      profile.ordinaryPreKeys.pairsPerRelay < 1 || profile.ordinaryPreKeys.pairsPerRelay > 16 ||
      withAttachments && (!exactKeys(profile.attachments,
        profile.version >= 4 ? previewAttachmentKeys : attachmentKeys) ||
        !validDuration(profile.attachments.fileTTL) || profile.attachments.relayGalleryCapability !== true ||
        profile.version >= 4 && profile.attachments.previewQualification !== true) ||
      withSharedCommunity && (profile.sharedCommunityQualification !== true ||
        profile.policy !== 'community-members')) {
    throw new Error('Unqualified Friends stock policy');
  }
  return Object.freeze({ policy: profile.policy, maximumRequests: profile.maximumRequests,
    directTextTTL: profile.directTextTTL, rosterLifetimeMs: profile.rosterLifetimeMs,
    writerLifetimeMs: profile.writerLifetimeMs,
    nativeDigests: Object.freeze({ ...profile.nativeDigests }),
    runtimeClosureSha256: profile.runtimeClosureSha256,
    ordinaryPreKeys: Object.freeze({ lifetimeMs: profile.ordinaryPreKeys.lifetimeMs,
      pairsPerRelay: profile.ordinaryPreKeys.pairsPerRelay }),
    ...(withSharedCommunity && { sharedCommunityQualification: true }),
    ...(withOwnContent && { ownContentQualification: true }),
    ...(withAttachments && { attachments: Object.freeze({ ...profile.attachments }) }) });
}

const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);
function supportsStockAttachmentPeer(scope) {
  // This is a build capability ceiling. The direct route and each operation
  // separately check live consent, revisions, and the peer's authority.
  return Boolean(scope && [scope.localProfileId, scope.localDeviceId, scope.peerProfileId,
    scope.peerDeviceId, scope.consentDigest].every(isId) &&
    scope.localProfileId !== scope.peerProfileId && scope.localDeviceId !== scope.peerDeviceId &&
    isId(scope.route?.relayId) && isId(scope.route?.generationId) &&
    typeof scope.route?.origin === 'string' && scope.route.origin.startsWith('https://'));
}

function supportsStockSharedCommunityPeer(input) {
  // The outgoing route supplies an addressed permission; the inbound route
  // supplies its protected lease. Both must resolve to the same exact scope.
  const permission = input?.context ? nativeInteractiveScope(input, false)?.permission : input;
  return supportsStockAttachmentPeer(permission);
}

// Only a build-authored app.asar profile may select this path. Digest comparison
// catches mismatched local files, including transitive Signal runtime code;
// metadata alone is not provenance evidence or an installer signature.
// The ordinary Client omits the profile. The unpublished QA installer exercises it.
async function loadStockFriendsMessaging({ packaged, platform, resourcesPath, packageMetadata, loadDPAPI,
  readPackage = file => JSON.parse(fs.readFileSync(file, 'utf8')),
  digestFile = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex'),
  digestRuntime = friendsRuntimeClosureDigest,
  verifySignalSelection = assertPinnedSignalNativeSelection,
  loadStorage = file => require(file),
  loadSignal = file => import(pathToFileURL(file).href) }) {
  const declared = packageMetadata?.pawtalkFriendsNativeMessaging;
  if (!packaged || platform !== 'win32' || declared === undefined) return null;
  const profile = parseStockProfile(declared);
  if (typeof loadDPAPI !== 'function' || typeof resourcesPath !== 'string' || !path.isAbsolute(resourcesPath)) {
    throw new Error('Friends stock native protection unavailable');
  }
  const dpapiFile = path.join(resourcesPath, 'pawtalk_friends_dpapi.node');
  const storageFile = path.join(resourcesPath, 'pawtalk_dm_storage.node');
  const signalRoot = path.join(resourcesPath, 'friends-signal', 'node_modules', '@signalapp');
  const signalPackage = path.join(signalRoot, 'libsignal-client');
  const platformPackage = path.join(signalRoot, 'libsignal-client-win32');
  const signalManifestFile = path.join(signalPackage, 'package.json');
  const platformManifestFile = path.join(platformPackage, 'package.json');
  const signalFile = path.join(signalPackage, 'dist', 'index.js');
  const signalNativeFile = path.join(platformPackage, 'prebuilds', 'win32-x64', '@signalapp+libsignal-client.node');
  for (const [key, file] of Object.entries({ dpapi: dpapiFile, storage: storageFile, signalNative: signalNativeFile,
    signalJavaScript: signalFile, signalManifest: signalManifestFile, platformManifest: platformManifestFile })) {
    if (digestFile(file) !== profile.nativeDigests[key]) throw new Error('Friends stock native dependency differs from declared bytes');
  }
  if (digestRuntime(path.join(resourcesPath, 'friends-signal', 'node_modules')) !== profile.runtimeClosureSha256) {
    throw new Error('Friends stock Signal runtime differs from declared bytes');
  }
  verifySignalSelection({ platformIndexFile: path.join(platformPackage, 'index.js'), platformPackage,
    loaderFile: path.join(resourcesPath, 'friends-signal', 'node_modules', 'node-gyp-build', 'index.js'),
    expectedFile: signalNativeFile });
  const friendsDPAPI = await loadDPAPI(dpapiFile);
  if (!friendsDPAPI || typeof friendsDPAPI.protect !== 'function' || typeof friendsDPAPI.unprotect !== 'function') {
    throw new Error('Friends stock native protection unavailable');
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
    enableOwnInvites: true,
    readFirstDeviceRosterPolicy: () => Object.freeze({ rosterLifetimeMs: profile.rosterLifetimeMs,
      writerLifetimeMs: profile.writerLifetimeMs }),
    firstContactRequests: Object.freeze({ nativeSignal: Object.freeze({ api, policy: profile.policy,
      maximumRequests: profile.maximumRequests, directTextTTL: profile.directTextTTL,
      requireCompleteTextRoster: true, ordinaryPreKeys: profile.ordinaryPreKeys,
      ...(profile.ownContentQualification === true && {
        ownDeviceSync: Object.freeze({
          packetTTL: 45_000, preKeyTTL: 50_000, persistentContentTransport: true,
        }),
        // The author scanner needs the original interactive journal and the
        // same addressed permission as the ordinary interactive transport.
        interactive: Object.freeze({
          ttl: 30_000, pageLimit: 8, supportsPeer: supportsStockAttachmentPeer,
          limits: Object.freeze({
            maxPayloadBytes: 8192, maxPendingEnvelopes: 16, maxEnvelopeRecords: 32,
            maxAdmissionBytes: 64 * 1024,
            journal: Object.freeze({ maxEventBytes: 4096, maxEvents: 32, maxJournalBytes: 64 * 1024 }),
          }),
        }),
      }),
      ...(profile.sharedCommunityQualification === true && { sharedCommunity: Object.freeze({
        supportsPeer: supportsStockSharedCommunityPeer,
      }) }),
      ...(profile.attachments && { attachments: Object.freeze({ ...profile.attachments,
        supportsPeer: supportsStockAttachmentPeer }) }) }) }),
  });
}

// Main calls this inside the staged Friends startup. Package inspection and
// native loading may await without delaying Community startup or publishing a
// partial Friends IPC surface. Development injection is never accepted in a
// packaged Client.
async function selectFriendsMessaging({ packaged, platform, appPath, resourcesPath, loadDPAPI,
  development, fallback, readPackageMetadata = file => JSON.parse(fs.readFileSync(file, 'utf8')),
  loadStock = loadStockFriendsMessaging }) {
  if (typeof fallback !== 'function') throw new Error('Friends fallback provider is unavailable');
  if (development !== undefined) {
    if (packaged) throw new Error('Packaged Friends development provider is forbidden');
    loadDPAPI?.();
    return development;
  }
  if (packaged && platform === 'win32') {
    if (typeof appPath !== 'string' || !path.isAbsolute(appPath)) {
      throw new Error('Friends package path is unavailable');
    }
    const packageMetadata = readPackageMetadata(path.join(appPath, 'package.json'));
    const stock = await loadStock({ packaged, platform, resourcesPath, packageMetadata, loadDPAPI });
    if (stock) return stock;
  }
  loadDPAPI?.();
  return fallback();
}

module.exports = { assertPinnedSignalNativeSelection, loadStockFriendsMessaging, parseStockProfile, selectFriendsMessaging };
