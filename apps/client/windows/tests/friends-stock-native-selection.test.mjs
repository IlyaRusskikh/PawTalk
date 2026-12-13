import assert from 'node:assert/strict';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { assertPinnedSignalNativeSelection } = require('../electron/friends-stock-messaging.cjs');

test('real pinned node-gyp-build resolver cannot redirect Signal to an inherited prebuild or local build',
  { skip: process.platform !== 'win32' || process.arch !== 'x64' }, t => {
    const selectors = ['@SIGNALAPP/LIBSIGNAL_CLIENT_WIN32_PREBUILD',
      'PREBUILDS_ONLY', 'npm_config_arch', 'npm_config_platform', 'LIBC', 'ARM_VERSION'];
    const inherited = new Map(selectors.map(key => [key, process.env[key]]));
    for (const key of selectors) delete process.env[key];
    t.after(() => {
      for (const [key, value] of inherited) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    });
    const root = mkdtempSync(path.join(tmpdir(), 'pawtalk-signal-native-selection-'));
    t.after(() => {
      assert.ok(path.basename(root).startsWith('pawtalk-signal-native-selection-'));
      rmSync(root, { recursive: true });
    });
    const modules = path.join(root, 'node_modules');
    const platformPackage = path.join(modules, '@signalapp', 'libsignal-client-win32');
    const platformIndexFile = path.join(platformPackage, 'index.js');
    const loaderPackage = path.join(modules, 'node-gyp-build');
    const loaderFile = path.join(loaderPackage, 'index.js');
    const expectedFile = path.join(platformPackage, 'prebuilds', 'win32-x64',
      '@signalapp+libsignal-client.node');
    mkdirSync(path.dirname(expectedFile), { recursive: true });
    mkdirSync(loaderPackage, { recursive: true });
    writeFileSync(path.join(platformPackage, 'package.json'),
      JSON.stringify({ name: '@signalapp/libsignal-client-win32' }));
    writeFileSync(platformIndexFile, 'export default null;');
    writeFileSync(expectedFile, 'approved test prebuild');
    const sourceLoader = path.resolve(import.meta.dirname, '../../../../node_modules/node-gyp-build');
    for (const name of ['index.js', 'node-gyp-build.js', 'package.json']) {
      copyFileSync(path.join(sourceLoader, name), path.join(loaderPackage, name));
    }
    const selection = { platformIndexFile, platformPackage, loaderFile, expectedFile };
    assert.doesNotThrow(() => assertPinnedSignalNativeSelection(selection));

    const external = path.join(root, 'external');
    const replacement = path.join(external, 'prebuilds', 'win32-x64', 'evil.node');
    mkdirSync(path.dirname(replacement), { recursive: true });
    writeFileSync(replacement, 'unapproved test prebuild');
    const override = '@SIGNALAPP/LIBSIGNAL_CLIENT_WIN32_PREBUILD';
    try {
      process.env[override] = external;
      assert.throws(() => assertPinnedSignalNativeSelection(selection), /native selection differs/);
    } finally {
      delete process.env[override];
    }
    const localBuild = path.join(platformPackage, 'build', 'Release', 'evil.node');
    mkdirSync(path.dirname(localBuild), { recursive: true });
    writeFileSync(localBuild, 'unapproved local build');
    assert.throws(() => assertPinnedSignalNativeSelection(selection), /native selection differs/);
  });
