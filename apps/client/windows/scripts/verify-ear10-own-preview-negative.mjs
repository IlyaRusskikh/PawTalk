import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '../../../..');
const electron = path.join(root, 'node_modules/electron/dist/electron.exe');
const addon = path.join(root, 'plans/friends-dm/current-source-sqlcipher-addon/dm-storage-compat.node');
const signal = path.join(root, 'plans/friends-dm/a8-d132230/qa-project/node_modules/@signalapp/libsignal-client');
const nativeSignal = path.join(signal, '../libsignal-client-win32/prebuilds/win32-x64/@signalapp+libsignal-client.node');
const script = path.join(root, 'apps/client/windows/tests/dm-own-device-sync-native.cjs');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
async function pin(file, expected) { assert.equal(sha(await readFile(file)), expected, file); }
assert.equal(process.platform, 'win32');
await pin(electron, '32e357fc856feadd1e51531f47811d2621483e5a58815eb4999154d7c9baea3b');
await pin(addon, 'f69db5bbc273333eeaeb1be5dc8d25df70d3a8b44ad58d9c51f9beaeb1c74cb6');
await pin(nativeSignal, '674b1d4c9b8c2b89d6fe4d0d59be520c37145e99421be10b7ada070b5fd728b3');
assert.equal(JSON.parse(await readFile(path.join(signal, 'package.json'))).version, '0.108.7');
const evidence = path.join(root, 'plans/friends-dm/ear10-own-preview-negative');
await mkdir(evidence, { recursive: true });
const log = path.join(evidence, 'run-' + randomUUID() + '.log');
const env = { ...process.env, PAWTALK_TEST_LIBSIGNAL_PACKAGE: signal, PAWTALK_TEST_DM_STORAGE_NATIVE: addon };
delete env.ELECTRON_RUN_AS_NODE;
const child = spawn(electron, [script, '--gallery-archive'], { env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
const chunks = [];
child.stdout.on('data', chunk => chunks.push(chunk));
child.stderr.on('data', chunk => chunks.push(chunk));
const timer = setTimeout(() => child.kill('SIGKILL'), 90000);
let exit;
try { exit = await new Promise((resolve, reject) => {
  child.once('error', reject);
  child.once('close', (code, signalName) => resolve({ code, signalName }));
}); } finally { clearTimeout(timer); }
const output = Buffer.concat(chunks).toString('utf8');
await writeFile(log, output);
assert.equal(exit.code, 0, 'native gallery fixture failed; inspect ignored log');
assert.match(output, /PASS authenticated v5 preview-only archive is refused before and after SQLCipher reopen; wrong device and generation denied/);
assert.match(output, /PASS archived sealed attachment resumed after separate SQLCipher reopens/);
console.log(JSON.stringify({ result: 'PASS', exitCode: exit.code, log, logSha256: sha(Buffer.from(output)),
  electronSha256: '32e357fc856feadd1e51531f47811d2621483e5a58815eb4999154d7c9baea3b',
  addonSha256: 'f69db5bbc273333eeaeb1be5dc8d25df70d3a8b44ad58d9c51f9beaeb1c74cb6' }));
