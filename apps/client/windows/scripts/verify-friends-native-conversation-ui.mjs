import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { constants, createReadStream } from 'node:fs';
import { copyFile, mkdir, mkdtemp, open, readFile, rm, stat, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Test-only Windows Electron/SQLCipher probe. The generated peer identities
// have public roots only; no remote private key or Signal session is seeded.
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const electron = path.join(root, 'node_modules/electron/dist/electron.exe');
const addon = path.join(root, 'plans/friends-dm/current-source-sqlcipher-addon/dm-storage-compat.node');
const localAddon = path.join(root, 'apps/client/windows/native/dm-storage/build/Release/pawtalk_dm_storage.node');
const script = path.join(root, 'apps/client/windows/tests/friends-native-conversation-ui.cjs');
const expectedElectron = '32e357fc856feadd1e51531f47811d2621483e5a58815eb4999154d7c9baea3b';
const expectedAddon = 'f69db5bbc273333eeaeb1be5dc8d25df70d3a8b44ad58d9c51f9beaeb1c74cb6';
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');
async function digest(file) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  return hash.digest('hex');
}
assert.equal(await digest(electron), expectedElectron);
assert.equal(await digest(addon), expectedAddon);
const outputRoot = path.join(root, 'release/qa');
await mkdir(outputRoot, { recursive:true });
const run = await mkdtemp(path.join(outputRoot, 'friends-native-conversation-ui-'));
const profile = path.join(run, 'friends-native-ui-' + randomBytes(16).toString('hex'));
await mkdir(profile, { recursive:false });
let ownsAddon = false;
try {
  await mkdir(path.dirname(localAddon), { recursive:true });
  await copyFile(addon, localAddon, constants.COPYFILE_EXCL);
  ownsAddon = true;
  assert.equal(await digest(localAddon), expectedAddon);
  const stdout = path.join(run, 'stdout.log');
  const stderr = path.join(run, 'stderr.log');
  const out = await open(stdout, 'wx');
  const err = await open(stderr, 'wx');
  let exit;
  try {
    exit = await new Promise((resolve, reject) => {
      const env = { ...process.env, PAWTALK_TEST_FRIENDS_NATIVE_UI_DIR:profile,
        PAWTALK_TEST_DM_STORAGE_NATIVE:addon };
      delete env.ELECTRON_RUN_AS_NODE;
      const child = spawn(electron, [script], { env, windowsHide:true, stdio:['ignore', out.fd, err.fd] });
      const timer = setTimeout(() => child.kill('SIGKILL'), 60_000);
      child.once('error', error => { clearTimeout(timer); reject(error); });
      child.once('close', (code, signal) => { clearTimeout(timer); resolve({ code, signal }); });
    });
  } finally { await Promise.all([out.close(), err.close()]); }
  const log = await readFile(stdout, 'utf8');
  const marker = log.split(/\r?\n/).find(line => line.startsWith('PAW_NATIVE_UI_RESULT '));
  const qa = marker ? JSON.parse(marker.slice('PAW_NATIVE_UI_RESULT '.length)) : null;
  const result = { exit, qa, electronSha256:expectedElectron, addonSha256:expectedAddon,
    stdoutSha256:await digest(stdout), stderrSha256:await digest(stderr),
    sourceHead:execFileSync('git', ['rev-parse','HEAD'], { cwd:root, encoding:'utf8' }).trim(),
    sourceWorktreeClean:execFileSync('git', ['status','--porcelain','--untracked-files=normal'],
      { cwd:root, encoding:'utf8' }).trim() === '' };
  await writeFile(path.join(run, 'result.json'), JSON.stringify(result, null, 2) + '\n', { flag:'wx' });
  assert.deepEqual(exit, { code:0, signal:null }, 'Native UI probe failed; see retained stderr.log');
  assert.equal(qa?.result, 'PASS');
  console.log(JSON.stringify({ run, result }));
} finally {
  assert.equal(path.dirname(profile), run);
  assert.match(path.basename(profile), /^friends-native-ui-[a-f0-9]{32}$/);
  await rm(profile, { recursive:true, force:true, maxRetries:4, retryDelay:100 });
  await assert.rejects(stat(profile), { code:'ENOENT' });
  if (ownsAddon) {
    assert.equal(await digest(localAddon), expectedAddon);
    await unlink(localAddon);
  }
}
