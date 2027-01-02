import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { createFriendsStockBuildProfile, sourcePaths } = require('../scripts/friends-stock-build-profile.cjs');
const { friendsRuntimeClosureDigest, runtimePackages } = require('../electron/friends-runtime-closure.cjs');
const qaPolicy = { policy: 'community-members', maximumRequests: 4, directTextTTL: 30_000,
  rosterLifetimeMs: 120_000, writerLifetimeMs: 240_000,
  ordinaryPreKeys: { lifetimeMs: 90_000, pairsPerRelay: 2 } };
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

function fixture(t) {
  const root = mkdtempSync(path.join(tmpdir(), 'pawtalk-stock-profile-'));
  t.after(() => {
    assert.equal(path.dirname(root), tmpdir());
    assert.ok(path.basename(root).startsWith('pawtalk-stock-profile-'));
    rmSync(root, { recursive: true, force: true });
  });
  function put(relative, bytes) {
    const file = path.join(root, relative);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, bytes);
    return file;
  }
  put('package-lock.json', JSON.stringify({ packages: Object.fromEntries(
    ['libsignal-client', 'libsignal-client-win32'].map(name =>
      [`node_modules/@signalapp/${name}`, { version: '0.108.7', integrity: 'sha512-AAAA' }])) }));
  for (const [key, relative] of Object.entries(sourcePaths)) {
    const value = key === 'signalManifest' ? { name: '@signalapp/libsignal-client', version: '0.108.7' }
      : key === 'platformManifest' ? { name: '@signalapp/libsignal-client-win32', version: '0.108.7' } : null;
    put(relative, value ? JSON.stringify(value) : `qualified-${key}`);
  }
  for (const name of runtimePackages) put(`node_modules/${name}/runtime.js`, `runtime-${name}`);
  return { root, put };
}

test('QA metadata binds every native byte and pinned Signal manifest to its source tree', t => {
  const { root, put } = fixture(t);
  const profile = createFriendsStockBuildProfile({ root, policy: qaPolicy });
  assert.equal(profile.version, 2);
  assert.equal(profile.runtimeClosureSha256, friendsRuntimeClosureDigest(path.join(root, 'node_modules')));
  assert.equal(Object.keys(profile.nativeDigests).length, 6);
  for (const [key, relative] of Object.entries(sourcePaths)) {
    assert.equal(profile.nativeDigests[key], digest(readFileSync(path.join(root, relative))));
  }
  put(sourcePaths.dpapi, 'replaced-dpapi');
  const replaced = createFriendsStockBuildProfile({ root, policy: qaPolicy });
  assert.notEqual(replaced.nativeDigests.dpapi, profile.nativeDigests.dpapi);
  assert.deepEqual({ ...replaced.nativeDigests, dpapi: profile.nativeDigests.dpapi }, profile.nativeDigests);
  put('node_modules/@signalapp/types/node_modules/zod/runtime.js', 'changed-transitive-runtime');
  const changedClosure = createFriendsStockBuildProfile({ root, policy: qaPolicy });
  assert.notEqual(changedClosure.runtimeClosureSha256, profile.runtimeClosureSha256);
});

test('only an explicit unpublished profile selects the shared Community capability', t => {
  const { root } = fixture(t);
  const attachments = { fileTTL: 30_000, relayGalleryCapability: true, previewQualification: true };
  const ordinary = createFriendsStockBuildProfile({ root, policy: { ...qaPolicy, attachments } });
  const unpublished = createFriendsStockBuildProfile({ root, policy: {
    ...qaPolicy, attachments, sharedCommunityQualification: true } });
  assert.equal(ordinary.version, 4);
  assert.equal(Object.hasOwn(ordinary, 'sharedCommunityQualification'), false);
  assert.equal(unpublished.version, 5);
  assert.equal(unpublished.sharedCommunityQualification, true);
  const content = createFriendsStockBuildProfile({ root, policy: {
    ...qaPolicy, attachments, sharedCommunityQualification: true, ownContentQualification: true } });
  assert.equal(content.version, 6);
  assert.equal(content.ownContentQualification, true);
  assert.equal(Object.hasOwn(ordinary, 'ownContentQualification'), false);
});

test('QA metadata rejects a different Signal lock or source version before packaging', t => {
  const { root, put } = fixture(t);
  put(sourcePaths.platformManifest, JSON.stringify({ name: '@signalapp/libsignal-client-win32', version: '0.108.8' }));
  assert.throws(() => createFriendsStockBuildProfile({ root, policy: qaPolicy }), /source is unqualified/);
  put(sourcePaths.platformManifest, JSON.stringify({ name: '@signalapp/libsignal-client-win32', version: '0.108.7' }));
  put('package-lock.json', JSON.stringify({ packages: {
    'node_modules/@signalapp/libsignal-client': { version: '0.108.7', integrity: 'sha512-AAAA' },
    'node_modules/@signalapp/libsignal-client-win32': { version: '0.108.8', integrity: 'sha512-BBBB' },
  } }));
  assert.throws(() => createFriendsStockBuildProfile({ root, policy: qaPolicy }), /lock is unqualified/);
});
