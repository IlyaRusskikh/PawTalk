import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { prepareRuntimeLicenses } from '../../tooling/build/prepare-licenses.mjs';

async function fixture(t, { version = '0.108.7', acknowledgments = true, supplement = true, dev = false } = {}) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-licenses-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const folder = path.join(root, 'node_modules/@signalapp/libsignal-client');
  await mkdir(path.join(folder, 'dist'), { recursive: true });
  await mkdir(path.join(root, 'licenses'));
  await writeFile(path.join(root, 'package-lock.json'), JSON.stringify({ packages: {
    '': {},
    'node_modules/@signalapp/libsignal-client': { version, license: 'AGPL-3.0-only', dev },
  } }));
  await writeFile(path.join(folder, 'package.json'), JSON.stringify({ name: '@signalapp/libsignal-client', version }));
  await writeFile(path.join(folder, 'README.md'), 'Upstream README\n');
  if (supplement) await writeFile(path.join(root, 'licenses/signalapp__libsignal-client.txt'), 'Verified license text fixture\n');
  const bytes = Buffer.concat([Buffer.from('# Native notices\r\n'), randomBytes(16)]);
  if (acknowledgments) await writeFile(path.join(folder, 'dist/acknowledgments.md'), bytes);
  if (dev) await writeFile(path.join(root, 'licenses/libsignal-client-acknowledgments.md'), bytes);
  return { root, bytes };
}

test('preserves exact reviewed libsignal acknowledgment bytes alongside the license supplement', async t => {
  const { root, bytes } = await fixture(t);
  const output = await prepareRuntimeLicenses(root);
  assert.deepEqual(await readFile(path.join(root, 'licenses/libsignal-client-acknowledgments.md')), bytes);
  assert.match(output, /Supplemental license[\s\S]*Verified license text fixture/);
  assert.match(output, /Acknowledgments: licenses\/libsignal-client-acknowledgments\.md/);
  assert.match(output, new RegExp(createHash('sha256').update(bytes).digest('hex')));
});

test('fails closed if the exact nested notice or separate license text is absent', async t => {
  const missingNotice = await fixture(t, { acknowledgments: false });
  await assert.rejects(prepareRuntimeLicenses(missingNotice.root), /Missing nested acknowledgments/);
  const missingLicense = await fixture(t, { supplement: false });
  await assert.rejects(prepareRuntimeLicenses(missingLicense.root), /Missing license supplement/);
});

test('requires a new review on version bump and preserves checked-in QA notices when dev-only', async t => {
  const changed = await fixture(t, { version: '0.108.8' });
  await assert.rejects(prepareRuntimeLicenses(changed.root), /Review nested acknowledgments/);
  const { root, bytes } = await fixture(t);
  await prepareRuntimeLicenses(root);
  await writeFile(path.join(root, 'package-lock.json'), JSON.stringify({ packages: {
    '': {},
    'node_modules/@signalapp/libsignal-client': { version: '0.108.7', license: 'AGPL-3.0-only', dev: true },
  } }));
  const output = await prepareRuntimeLicenses(root);
  assert.doesNotMatch(output, /libsignal|signalapp/i);
  assert.deepEqual(await readFile(path.join(root, 'licenses/libsignal-client-acknowledgments.md')), bytes);
});

test('dev-only package and its platform-only dependencies do not enter runtime notices', async t => {
  const { root } = await fixture(t, { dev: true });
  const lockPath = path.join(root, 'package-lock.json');
  const lock = JSON.parse(await readFile(lockPath, 'utf8'));
  lock.packages['node_modules/@signalapp/libsignal-client-win32'] = {
    version: '0.108.7', license: 'AGPL-3.0-only', dev: true, optional: true, os: ['win32'],
  };
  await writeFile(lockPath, JSON.stringify(lock));
  const output = await prepareRuntimeLicenses(root);
  assert.doesNotMatch(output, /libsignal|signalapp/i);
});

test('runtime libsignal platform notices are deterministic across build hosts', async t => {
  const { root } = await fixture(t);
  const lockPath = path.join(root, 'package-lock.json');
  const lock = JSON.parse(await readFile(lockPath, 'utf8'));
  for (const platform of ['darwin', 'linux', 'win32']) {
    const name = `libsignal-client-${platform}`;
    lock.packages[`node_modules/@signalapp/${name}`] = {
      version: '0.108.7', license: 'AGPL-3.0-only', optional: true, os: [platform],
      resolved: `https://registry.npmjs.org/@signalapp/${name}/-/${name}-0.108.7.tgz`,
    };
  }
  await writeFile(lockPath, JSON.stringify(lock));
  const withoutOptionalInstall = await prepareRuntimeLicenses(root);
  for (const platform of ['darwin', 'linux', 'win32']) {
    assert.match(withoutOptionalInstall, new RegExp(`@signalapp/libsignal-client-${platform} 0\\.108\\.7`));
  }
  const installed = path.join(root, 'node_modules/@signalapp/libsignal-client-win32');
  await mkdir(installed, { recursive: true });
  await writeFile(path.join(installed, 'package.json'), '{}');
  assert.equal(await prepareRuntimeLicenses(root), withoutOptionalInstall);
  lock.packages['node_modules/@signalapp/libsignal-client-win32'].version = '0.108.8';
  await writeFile(lockPath, JSON.stringify(lock));
  await assert.rejects(prepareRuntimeLicenses(root), /Review optional libsignal platform package/);
});

test('rejects a stale dev-only QA acknowledgment copy or mismatched installed version', async t => {
  const { root } = await fixture(t, { dev: true });
  await writeFile(path.join(root, 'licenses/libsignal-client-acknowledgments.md'), 'stale notice');
  await assert.rejects(prepareRuntimeLicenses(root), /acknowledgments differ/);
  const upstream = await readFile(path.join(root, 'node_modules/@signalapp/libsignal-client/dist/acknowledgments.md'));
  await writeFile(path.join(root, 'licenses/libsignal-client-acknowledgments.md'), upstream);
  await writeFile(path.join(root, 'node_modules/@signalapp/libsignal-client/package.json'),
    JSON.stringify({ name: '@signalapp/libsignal-client', version: '0.108.8' }));
  await assert.rejects(prepareRuntimeLicenses(root), /Review dev-only libsignal package version/);
});
