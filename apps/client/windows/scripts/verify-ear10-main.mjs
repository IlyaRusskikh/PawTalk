import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createReadStream } from 'node:fs';
import { mkdir, mkdtemp, open, readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const fixture = path.join(root, 'apps/client/windows/tests/friends-identity-ipc-native.cjs');
const electron = process.env.PAWTALK_TEST_SIGNAL_RELAY_ELECTRON;
const libsignal = process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE;
assert.ok(path.isAbsolute(electron ?? '') && path.isAbsolute(libsignal ?? ''),
  'Set absolute PAWTALK_TEST_SIGNAL_RELAY_ELECTRON and PAWTALK_TEST_LIBSIGNAL_PACKAGE paths');

async function digest(file) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  return hash.digest('hex');
}

await mkdir(path.join(root, 'release/qa'), { recursive: true });
const output = await mkdtemp(path.join(root, 'release/qa/ear10-main-'));
const profiles = path.join(output, 'profiles');
await mkdir(profiles);
const results = [];
for (const mode of ['--with-qualified-preview', '--with-native-attachments']) {
  const label = mode.slice(2);
  const stdout = path.join(output, `${label}.stdout.log`);
  const stderr = path.join(output, `${label}.stderr.log`);
  const out = await open(stdout, 'wx');
  const err = await open(stderr, 'wx');
  let code;
  try {
    code = await new Promise((resolve, reject) => {
      const child = spawn(electron, [fixture, mode], { windowsHide: true,
        env: { ...process.env, PAWTALK_TEST_FRIENDS_PROFILE_PARENT: profiles },
        stdio: ['ignore', out.fd, err.fd] });
      child.once('error', reject);
      child.once('close', resolve);
    });
  } finally {
    await Promise.all([out.close(), err.close()]);
  }
  const message = await readFile(stdout, 'utf8');
  results.push({ mode, exitCode: code, passed: code === 0 && message.includes('PASS Friends identity, contact card') });
}
const result = { runtimeSHA256: await digest(electron), libsignal, results };
await writeFile(path.join(output, 'result.json'), JSON.stringify(result, null, 2) + '\n', { flag: 'wx' });
console.log(`EAR-10 stock Main gate: ${JSON.stringify(results)}\nEvidence: ${output}`);
if (results.some(item => !item.passed)) process.exitCode = 1;
