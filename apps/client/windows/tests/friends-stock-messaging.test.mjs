import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { loadStockFriendsMessaging, parseStockProfile, selectFriendsMessaging } = require('../electron/friends-stock-messaging.cjs');
const { friendsRuntimeClosureDigest, runtimePackages } = require('../electron/friends-runtime-closure.cjs');

const nativeDigests = Object.freeze({ dpapi: '0'.repeat(64), storage: '1'.repeat(64), signalNative: '2'.repeat(64),
  signalJavaScript: '3'.repeat(64), signalManifest: '4'.repeat(64), platformManifest: '5'.repeat(64) });
const policy = Object.freeze({ version: 2, policy: 'community-members', maximumRequests: 4,
  directTextTTL: 30_000, rosterLifetimeMs: 120_000, writerLifetimeMs: 240_000,
  nativeDigests, runtimeClosureSha256: '6'.repeat(64),
  ordinaryPreKeys: Object.freeze({ lifetimeMs: 90_000, pairsPerRelay: 2 }) });
const api = Object.freeze({ PrivateKey: Object.freeze({ generate() {}, deserialize() {} }),
  signalEncrypt() {}, signalDecryptPreKey() {} });
const dpapi = Object.freeze({ protect() {}, unprotect() {} });
const resourcesPath = path.resolve('test-friends-stock-resources');

function qualification(overrides = {}) {
  const calls = [];
  return { calls, input: { packaged: true, platform: 'win32', resourcesPath,
    packageMetadata: { pawtalkFriendsNativeMessaging: policy },
    loadDPAPI(file) { calls.push(['dpapi', file]); return dpapi; },
    digestFile(file) {
      calls.push(['digest', file]);
      if (file.endsWith('pawtalk_friends_dpapi.node')) return nativeDigests.dpapi;
      if (file.endsWith('pawtalk_dm_storage.node')) return nativeDigests.storage;
      if (file.endsWith('@signalapp+libsignal-client.node')) return nativeDigests.signalNative;
      if (file.endsWith(path.join('dist', 'index.js'))) return nativeDigests.signalJavaScript;
      if (file.includes('libsignal-client-win32')) return nativeDigests.platformManifest;
      return nativeDigests.signalManifest;
    },
    digestRuntime(file) { calls.push(['runtime', file]); return policy.runtimeClosureSha256; },
    verifySignalSelection(selection) { calls.push(['selection', selection.expectedFile]); },
    readPackage(file) {
      calls.push(['package', file]);
      return file.includes('libsignal-client-win32')
        ? { name: '@signalapp/libsignal-client-win32', version: '0.108.7' }
        : { name: '@signalapp/libsignal-client', version: '0.108.7' };
    },
    loadStorage(file) { calls.push(['storage', file]); return { open() {} }; },
    async loadSignal(file) { calls.push(['signal', file]); return api; },
    ...overrides,
  } };
}

test('ordinary and unpackaged Client never inspect or load candidate native dependencies', async () => {
  for (const overrides of [
    { packageMetadata: {} }, { packaged: false }, { platform: 'linux' },
  ]) {
    const { input, calls } = qualification(overrides);
    assert.equal(await loadStockFriendsMessaging(input), null);
    assert.deepEqual(calls, []);
  }
});

test('a build-authored candidate binds only the qualified native and Signal API to existing Friends providers', async () => {
  const { input, calls } = qualification();
  const messaging = await loadStockFriendsMessaging(input);
  assert.deepEqual(messaging.readFirstDeviceRosterPolicy(),
    { rosterLifetimeMs: policy.rosterLifetimeMs, writerLifetimeMs: policy.writerLifetimeMs });
  assert.equal(messaging.enableOwnInvites, true);
  assert.deepEqual(Object.keys(messaging), ['enableOwnInvites', 'readFirstDeviceRosterPolicy', 'firstContactRequests']);
  assert.equal(messaging.firstContactRequests.nativeSignal.api, api);
  assert.equal(messaging.firstContactRequests.nativeSignal.requireCompleteTextRoster, true);
  assert.deepEqual(messaging.firstContactRequests.nativeSignal.ordinaryPreKeys, policy.ordinaryPreKeys);
  assert.deepEqual(calls.map(([kind]) => kind),
    ['digest', 'digest', 'digest', 'digest', 'digest', 'digest', 'runtime', 'selection',
      'dpapi', 'package', 'package', 'storage', 'signal']);
  assert.ok(calls[2][1].includes(path.join('friends-signal', 'node_modules', '@signalapp', 'libsignal-client')));
  assert.ok(calls[11][1].endsWith('pawtalk_dm_storage.node'));
});

test('a version 3 candidate exposes gallery only for a complete addressed route', async () => {
  const attachments = { fileTTL: 10 * 60_000, relayGalleryCapability: true };
  const candidate = { ...policy, version: 3, attachments };
  const { input } = qualification({ packageMetadata: { pawtalkFriendsNativeMessaging: candidate } });
  const messaging = await loadStockFriendsMessaging(input);
  const gallery = messaging.firstContactRequests.nativeSignal.attachments;
  assert.equal(gallery.fileTTL, attachments.fileTTL);
  assert.equal(gallery.relayGalleryCapability, true);
  const id = character => character.repeat(64);
  const scope = { localProfileId: id('a'), localDeviceId: id('b'), peerProfileId: id('c'),
    peerDeviceId: id('d'), consentDigest: id('e'), route: { relayId: id('f'), generationId: id('1'),
      origin: 'https://relay.example.test' } };
  assert.equal(gallery.supportsPeer(scope), true);
  assert.equal(gallery.supportsPeer({ ...scope, consentDigest: undefined }), false);
  assert.equal(gallery.supportsPeer({ ...scope, peerProfileId: scope.localProfileId }), false);
  assert.equal(gallery.supportsPeer({ ...scope, route: { ...scope.route, generationId: undefined } }), false);
});

test('a version 4 candidate explicitly enables addressed preview on the qualified build', async () => {
  const attachments = { fileTTL: 10 * 60_000, relayGalleryCapability: true, previewQualification: true };
  const candidate = { ...policy, version: 4, attachments };
  const { input } = qualification({ packageMetadata: { pawtalkFriendsNativeMessaging: candidate } });
  const messaging = await loadStockFriendsMessaging(input);
  assert.equal(messaging.firstContactRequests.nativeSignal.attachments.previewQualification, true);
  assert.equal(messaging.firstContactRequests.nativeSignal.sharedCommunity, undefined);
  assert.deepEqual(parseStockProfile(candidate).attachments, attachments);
});

test('only an exact build-authored version 5 profile offers the shared Community lane', async () => {
  const attachments = { fileTTL: 10 * 60_000, relayGalleryCapability: true, previewQualification: true };
  const candidate = { ...policy, version: 5, attachments, sharedCommunityQualification: true };
  const { input } = qualification({ packageMetadata: { pawtalkFriendsNativeMessaging: candidate } });
  const messaging = await loadStockFriendsMessaging(input);
  const shared = messaging.firstContactRequests.nativeSignal.sharedCommunity;
  const scope = { localProfileId: 'a'.repeat(64), localDeviceId: 'b'.repeat(64),
    peerProfileId: 'c'.repeat(64), peerDeviceId: 'd'.repeat(64), consentDigest: 'e'.repeat(64),
    route: { relayId: 'f'.repeat(64), generationId: '1'.repeat(64), origin: 'https://relay.example.test' } };
  assert.equal(shared.supportsPeer(scope), true);
  assert.equal(shared.supportsPeer({ context: scope, routeBinding: {
    digest: scope.consentDigest, sendRevision: 1, receiveRevision: 2 } }), true);
  assert.equal(shared.supportsPeer({ context: scope, routeBinding: {
    digest: scope.consentDigest, sendRevision: 1, receiveRevision: 0 } }), false);
  assert.equal(shared.supportsPeer({ ...scope, consentDigest: undefined }), false);
  assert.equal(shared.supportsPeer({ ...scope, route: { ...scope.route, generationId: undefined } }), false);
  for (const bad of [
    { ...candidate, sharedCommunityQualification: false },
    { ...candidate, sharedCommunityQualification: undefined },
    { ...candidate, extra: true },
    { ...candidate, version: 4 },
    { ...candidate, policy: 'codes-only' },
    { ...candidate, version: 5, attachments: { ...attachments, previewQualification: false } },
  ]) assert.throws(() => parseStockProfile(bad), /Unqualified Friends stock policy/);
  assert.equal(parseStockProfile(candidate).sharedCommunityQualification, true);
});

test('only an exact v6 QA profile supplies persistent own-device content transport', async () => {
  const candidate = { ...policy, version: 6, sharedCommunityQualification: true,
    ownContentQualification: true, attachments: { fileTTL: 600_000,
      relayGalleryCapability: true, previewQualification: true } };
  const { input } = qualification({ packageMetadata: { pawtalkFriendsNativeMessaging: candidate } });
  const messaging = await loadStockFriendsMessaging(input);
  assert.equal(messaging.firstContactRequests.nativeSignal.ownDeviceSync.persistentContentTransport, true);
  const interactive = messaging.firstContactRequests.nativeSignal.interactive;
  assert.equal(interactive.supportsPeer({}), false);
  const permission = { localProfileId: '1'.repeat(64), localDeviceId: '2'.repeat(64),
    peerProfileId: '3'.repeat(64), peerDeviceId: '4'.repeat(64), consentDigest: '5'.repeat(64),
    route: { relayId: '6'.repeat(64), generationId: '7'.repeat(64), origin: 'https://relay.example' } };
  assert.equal(interactive.supportsPeer(permission), true);
  assert.equal(interactive.supportsPeer({ ...permission, consentDigest: undefined }), false);
  assert.equal(interactive.supportsPeer({ ...permission, peerDeviceId: permission.localDeviceId }), false);
  for (const bad of [{ ...candidate, version: 5 }, { ...candidate, ownContentQualification: false },
    { ...candidate, sharedCommunityQualification: false }]) {
    assert.throws(() => parseStockProfile(bad), /Unqualified Friends stock policy/);
  }
});

test('Main selects only the build-authored stock profile and preserves the ordinary and development paths', async () => {
  const seen = [];
  const fallback = () => { seen.push('fallback'); return { acceptedConsent: true }; };
  const stock = { firstContactRequests: true };
  const options = { packaged: true, platform: 'win32', appPath: path.resolve('app.asar'),
    resourcesPath, loadDPAPI: () => dpapi, fallback,
    readPackageMetadata(file) { seen.push(file); return { pawtalkFriendsNativeMessaging: policy }; },
    async loadStock(input) { seen.push(input.packageMetadata); return stock; } };
  assert.equal(await selectFriendsMessaging(options), stock);
  assert.deepEqual(seen, [path.join(options.appPath, 'package.json'), { pawtalkFriendsNativeMessaging: policy }]);
  seen.length = 0;
  assert.deepEqual(await selectFriendsMessaging({ ...options, readPackageMetadata: () => ({}),
    loadStock: async () => null }), { acceptedConsent: true });
  assert.deepEqual(seen, ['fallback']);
  seen.length = 0;
  const development = { firstContactRequests: { openWorker() {} } };
  assert.equal(await selectFriendsMessaging({ ...options, packaged: false, development }), development);
  assert.deepEqual(seen, []);
  await assert.rejects(selectFriendsMessaging({ ...options, development }), /development provider is forbidden/);
  assert.deepEqual(seen, []);
  await assert.rejects(selectFriendsMessaging({ ...options,
    loadStock: async () => { throw new Error('native digest differs'); } }), /native digest differs/);
  assert.equal(seen.includes('fallback'), false);
});

test('missing policy fields, excessive lifetimes and unsupported admission modes fail before native loading', async () => {
  for (const bad of [
    { ...policy, writerLifetimeMs: undefined },
    { ...policy, rosterLifetimeMs: policy.writerLifetimeMs + 1 },
    { ...policy, directTextTTL: Number.MAX_SAFE_INTEGER },
    { ...policy, policy: 'open-relay' },
    { ...policy, ordinaryPreKeys: { lifetimeMs: 90_000, pairsPerRelay: 17 } },
    { ...policy, nativeDigests: { ...nativeDigests, storage: 'not-a-digest' } },
    { ...policy, nativeDigests: { ...nativeDigests, extra: '6'.repeat(64) } },
    { ...policy, runtimeClosureSha256: 'invalid' },
    { ...policy, version: 1 },
    { ...policy, version: 3 },
    { ...policy, version: 3, attachments: { fileTTL: 0, relayGalleryCapability: true } },
    { ...policy, version: 3, attachments: { fileTTL: 60_000, relayGalleryCapability: false } },
    { ...policy, version: 3, attachments: { fileTTL: 60_000, relayGalleryCapability: true, previewQualification: true } },
    { ...policy, version: 4, attachments: { fileTTL: 60_000, relayGalleryCapability: true } },
    { ...policy, version: 4, attachments: { fileTTL: 60_000, relayGalleryCapability: true, previewQualification: false } },
    { ...policy, extra: true },
  ]) {
    const { input, calls } = qualification({ packageMetadata: { pawtalkFriendsNativeMessaging: bad } });
    await assert.rejects(loadStockFriendsMessaging(input), /Unqualified Friends stock policy/);
    assert.deepEqual(calls, []);
  }
  assert.throws(() => parseStockProfile(null), /Unqualified Friends stock policy/);
});

test('missing DPAPI, mismatched native package or incomplete Signal API never yields a messaging provider', async () => {
  const noDPAPI = qualification({ loadDPAPI: () => null });
  await assert.rejects(loadStockFriendsMessaging(noDPAPI.input), /native protection unavailable/);
  assert.equal(noDPAPI.calls.length, 8);

  const wrongVersion = qualification({ readPackage: () => ({ name: '@signalapp/libsignal-client', version: '0.108.8' }) });
  await assert.rejects(loadStockFriendsMessaging(wrongVersion.input), /native dependency unavailable/);

  const differentBytes = qualification({ digestFile: () => '0'.repeat(64) });
  await assert.rejects(loadStockFriendsMessaging(differentBytes.input), /differs from declared bytes/);
  assert.deepEqual(differentBytes.calls, []);

  const noStorage = qualification({ loadStorage: () => ({}) });
  await assert.rejects(loadStockFriendsMessaging(noStorage.input), /native dependency unavailable/);

  const noSignal = qualification({ loadSignal: async () => ({ PrivateKey: api.PrivateKey }) });
  await assert.rejects(loadStockFriendsMessaging(noSignal.input), /Signal API unavailable/);

  const differentRuntime = qualification({ digestRuntime: () => 'f'.repeat(64) });
  await assert.rejects(loadStockFriendsMessaging(differentRuntime.input), /Signal runtime differs/);
  assert.deepEqual(differentRuntime.calls.map(([kind]) => kind), Array(6).fill('digest'));

  const externalNative = qualification({ verifySignalSelection: () => {
    throw new Error('Friends Signal native selection differs from pinned prebuild');
  } });
  await assert.rejects(loadStockFriendsMessaging(externalNative.input), /native selection differs/);
  assert.deepEqual(externalNative.calls.map(([kind]) => kind), [...Array(6).fill('digest'), 'runtime']);
});

test('a tampered DPAPI binary is rejected before native require or ordinary fallback', async () => {
  const sequence = [];
  const { input } = qualification({
    digestFile(file) { sequence.push('digest');
      return file.endsWith('pawtalk_friends_dpapi.node') ? 'a'.repeat(64) : nativeDigests.storage; },
    loadDPAPI() { sequence.push('require-native'); throw new Error('tampered addon executed'); },
  });
  await assert.rejects(loadStockFriendsMessaging(input), /differs from declared bytes/);
  assert.deepEqual(sequence, ['digest']);
});

test('a changed nested Signal runtime file is rejected before any native load', async t => {
  const resources = mkdtempSync(path.join(tmpdir(), 'pawtalk-stock-runtime-'));
  t.after(() => {
    assert.ok(path.basename(resources).startsWith('pawtalk-stock-runtime-'));
    rmSync(resources, { recursive: true });
  });
  const modules = path.join(resources, 'friends-signal', 'node_modules');
  for (const name of runtimePackages) {
    const directory = path.join(modules, name);
    mkdirSync(directory, { recursive: true });
    writeFileSync(path.join(directory, 'package.json'), '{}');
  }
  const approved = friendsRuntimeClosureDigest(modules);
  const nested = path.join(modules, '@signalapp', 'types', 'node_modules', 'zod', 'runtime.js');
  mkdirSync(path.dirname(nested), { recursive: true });
  writeFileSync(nested, 'modified after build');
  const { input, calls } = qualification({ resourcesPath: resources,
    packageMetadata: { pawtalkFriendsNativeMessaging: { ...policy, runtimeClosureSha256: approved } },
    digestRuntime: undefined,
    verifySignalSelection: undefined,
    loadDPAPI() { throw new Error('native execution must not occur'); },
  });
  delete input.digestRuntime;
  delete input.verifySignalSelection;
  await assert.rejects(loadStockFriendsMessaging(input), /Signal runtime differs/);
  assert.deepEqual(calls.map(([kind]) => kind), Array(6).fill('digest'));
});
