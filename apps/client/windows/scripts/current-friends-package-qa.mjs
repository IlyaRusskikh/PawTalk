import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { cp, mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

// Reproducible, unpublished --dir qualification with QA-only native artifacts.
// It never changes the stock builder manifest or enables Friends production messaging.
const root = path.resolve(import.meta.dirname, '../../../..');
const qaRoot = path.join(root, 'plans/friends-dm/current-source-package-qa');
const baseline = path.join(root, 'plans/friends-dm/e406-paw-package/run-a44bf98d05d542c5a54991acf309c09d/project');
const stock = path.join(root, 'plans/friends-dm/e371-stock-packaged/nsis-app/resources');
const storage = path.join(root, 'plans/friends-dm/current-source-sqlcipher-addon/dm-storage-compat.node');
// Retained prototype binary. The official current-source MSVC module is a
// separate release gate; this QA package only checks the installed layout.
const dpapi = path.join(root, 'plans/friends-dm/a8-native-dpapi-qualification/dpapi-qualification.node');
const expected = {
  ordinary: '819f30b4e48a31d3c100305af95306cc06a7e11d6f7504cec6317ce149e518e6',
  storage: 'f69db5bbc273333eeaeb1be5dc8d25df70d3a8b44ad58d9c51f9beaeb1c74cb6',
  signal: '674b1d4c9b8c2b89d6fe4d0d59be520c37145e99421be10b7ada070b5fd728b3',
  dpapi: '916b9879f09f28d2a2f707c923cdb914cac012562958c937b1b899e8a8ffd532',
};
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const hash = async file => sha(await readFile(file));
const run = (binary, args, cwd = root) => execFileSync(binary, args, { cwd, stdio: 'pipe', maxBuffer: 8 * 1024 * 1024 });
const head = run('git', ['rev-parse', 'HEAD']).toString().trim();
assert.match(head, /^[a-f0-9]{40}$/);
const selected = ['apps/client/windows/src', 'apps/client/windows/electron', 'apps/client/windows/assets',
  'apps/client/windows/public', 'apps/client/windows/vite.config.ts', 'shared', 'vite.config.ts',
  'package.json', 'THIRD_PARTY_NOTICES.md', 'licenses', 'apps/server/internal/access/catalog.json'];
assert.equal(run('git', ['diff', '--name-only', 'HEAD', '--', ...selected]).toString().trim(), '',
  'tracked packaging inputs must match HEAD');
const oldManifest = JSON.parse(await readFile(path.join(baseline, 'package.json'), 'utf8'));
const currentManifest = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8'));
for (const [name, version] of Object.entries(currentManifest.dependencies)) {
  assert.equal(oldManifest.dependencies[name], version, 'retained QA dependency set differs: ' + name);
}
const oldModules = path.join(baseline, 'node_modules');
const signalBinary = path.join(oldModules,
  '@signalapp/libsignal-client-win32/prebuilds/win32-x64/@signalapp+libsignal-client.node');
assert.equal(await hash(path.join(stock, 'pawtalk.node')), expected.ordinary);
assert.equal(await hash(storage), expected.storage);
assert.equal(await hash(signalBinary), expected.signal);
assert.equal(await hash(dpapi), expected.dpapi);
assert.equal(JSON.parse(await readFile(path.join(oldModules, '@signalapp/libsignal-client/package.json'))).version, '0.108.7');
assert.equal(JSON.parse(await readFile(path.join(oldModules, '@signalapp/libsignal-client-win32/package.json'))).version, '0.108.7');

const runDir = path.join(qaRoot, 'run-' + randomUUID().replaceAll('-', ''));
const project = path.join(runDir, 'project');
await mkdir(project, { recursive: true });
const archive = path.join(runDir, 'source.tar');
run('git', ['archive', '-o', archive, head, ...selected]);
run('tar', ['-xf', archive, '-C', project]);
// Build the renderer only after proving current inputs are the archived HEAD.
run('cmd.exe', ['/d', '/s', '/c', 'npm run build']);
assert.equal(run('git', ['diff', '--name-only', 'HEAD', '--', ...selected]).toString().trim(), '',
  'packaging inputs changed during renderer build');
await cp(path.join(root, 'apps/client/windows/dist'), path.join(project, 'apps/client/windows/dist'), { recursive: true });
await cp(oldModules, path.join(project, 'node_modules'), { recursive: true });
const packageJson = {
  name: 'pawtalk-current-friends-package-qa', productName: 'PawTalk Current Friends QA', version: '0.0.1',
  private: true, type: 'module', main: 'apps/client/windows/electron/main.cjs',
  license: 'AGPL-3.0-only', dependencies: { ...currentManifest.dependencies,
    '@signalapp/libsignal-client': '0.108.7', '@signalapp/libsignal-client-win32': '0.108.7' },
};
await writeFile(path.join(project, 'package.json'), JSON.stringify(packageJson, null, 2));
const resources = path.join(project, 'qa-resources');
await mkdir(resources);
for (const name of ['diagnostics', 'updates']) {
  await cp(path.join(stock, name), path.join(resources, name), { recursive: true });
}
await cp(path.join(root, 'resources/server'), path.join(resources, 'server'), { recursive: true });
await cp(path.join(stock, 'pawtalk.node'), path.join(resources, 'pawtalk.node'));
await cp(storage, path.join(resources, 'pawtalk_dm_storage.node'));
await cp(dpapi, path.join(resources, 'pawtalk_friends_dpapi.node'));
const config = {
  appId: 'local.pawtalk.current.friends.qa', productName: 'PawTalk Current Friends QA',
  electronVersion: '45.2.1', electronDist: path.join(root, 'node_modules/electron/dist'),
  directories: { output: path.join(runDir, 'output') },
  files: ['apps/client/windows/dist/**/*', 'apps/client/windows/electron/**/*',
    'apps/server/internal/access/catalog.json', 'apps/client/windows/assets/**/*', 'shared/**/*',
    'package.json', 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'licenses/**/*'],
  extraResources: ['diagnostics', 'updates', 'server', 'pawtalk.node', 'pawtalk_dm_storage.node',
    'pawtalk_friends_dpapi.node']
    .map(name => ({ from: 'qa-resources/' + name, to: name })),
  asar: true, asarUnpack: ['**/*.node'], npmRebuild: false,
  win: { target: 'dir', icon: path.join(root, 'apps/client/windows/assets/pawtalk.ico'),
    signAndEditExecutable: false, signExecutable: false },
};
await writeFile(path.join(runDir, 'builder.cjs'), 'module.exports = ' + JSON.stringify(config, null, 2) + ';\n');
const buildOutput = run(process.execPath, [path.join(root, 'node_modules/electron-builder/cli.js'),
  '--projectDir', project, '--config', path.join(runDir, 'builder.cjs'), '--win', 'dir', '--x64', '--publish', 'never']);
await writeFile(path.join(runDir, 'build.log'), buildOutput);
const packageDir = path.join(runDir, 'output/win-unpacked');
assert.equal(await hash(path.join(packageDir, 'resources/pawtalk_friends_dpapi.node')), expected.dpapi,
  'packaged QA current-user DPAPI module differs from pinned prototype bytes');
const manifest = { sourceHead: head, qaOnly: true, packageDir, electronVersion: '45.2.1',
  sourceArchiveSha256: await hash(archive), rendererIndexSha256: await hash(path.join(project, 'apps/client/windows/dist/index.html')),
  appAsarSha256: await hash(path.join(packageDir, 'resources/app.asar')),
  ordinaryAddonSha256: expected.ordinary, sqlcipherAddonSha256: expected.storage,
  libsignalNativeSha256: expected.signal, dpapiPrototypeSha256: expected.dpapi,
  serverReceiptSha256: await hash(path.join(resources, 'server/bundled-server.json')) };
await writeFile(path.join(runDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
console.log(JSON.stringify({ result: 'QA_DIR_BUILT', runDir, sourceHead: head, appAsarSha256: manifest.appAsarSha256 }));
