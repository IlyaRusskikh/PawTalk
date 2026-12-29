import assert from 'node:assert/strict';
import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { prepareFriendsProductionStage } = require('./friends-production-stage.cjs');

// Invoke after the official MSVC storage qualifier and the independently
// rebuilt libsignal link inventory on the same hosted Client job. This stages
// source-built bytes without replacing the attested npm prebuild in node_modules.
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');
assert.equal(process.argv.length, 4,
  'Usage: prepare-friends-production-stage.mjs <signal-evidence-dir> <storage-work-root>');
const root = path.resolve(import.meta.dirname, '../../../..');
const [signalEvidence, storageWork] = process.argv.slice(2).map(file => path.resolve(file));
const buildRoot = `C:\\psl-${process.env.GITHUB_RUN_ID}-${process.env.GITHUB_RUN_ATTEMPT}`;
const target = path.join(buildRoot, 'target');
const sourceBinary = path.join(target, 'x86_64-pc-windows-msvc', 'release', 'signal_node.dll');
const sourceMaps = (await readdir(target, { recursive: true }))
  .filter(name => /(?:^|[\\/])[^\\/]*signal_node[^\\/]*\.map$/iu.test(name));
assert.equal(sourceMaps.length, 1, 'Expected one source-built Signal linker map');
const sourceMap = path.join(target, sourceMaps[0]);
assert.ok((await stat(sourceMap)).size > 0);
const manifest = prepareFriendsProductionStage({
  root, output: path.join(root, 'release', 'friends-production-stage'),
  sourceReceipt: JSON.parse(await readFile(path.join(signalEvidence, 'result.json'), 'utf8')),
  sourceBinary, sourceMap,
  storageReceipt: JSON.parse(await readFile(path.join(storageWork, 'qualification-result.json'), 'utf8')),
  storageAddon: path.join(root, 'apps/client/windows/native/dm-storage/build/Release/pawtalk_dm_storage.node'),
  dpapiAddon: path.join(root, 'apps/client/windows/native/friends-protection/build/Release/pawtalk_friends_dpapi.node'),
  helloAddon: path.join(root, 'apps/client/windows/native/build/Release/pawtalk_hello.node'),
});
console.log(JSON.stringify({ result: 'FRIENDS_PRODUCTION_NATIVE_STAGE_PREPARED',
  output: path.join(root, 'release', 'friends-production-stage'), manifest }));
