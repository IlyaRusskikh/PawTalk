import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { checkAgents } from '../../tooling/ci/check-agents.mjs';
import { testPlan } from '../../tooling/ci/test-plan.mjs';
const require = createRequire(import.meta.url);
const yaml = createRequire(require.resolve('app-builder-lib/package.json'))('js-yaml');
const workflow = async name => yaml.load(await readFile(new URL(`../../.github/workflows/${name}.yml`, import.meta.url), 'utf8'));

test('publication guard checks staged blobs and working files independently', async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-public-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const files = [
    'tooling/ci/check-public.mjs', 'tooling/release/release-contract.mjs', 'shared/release.cjs',
    'package-lock.json', 'apps/client/windows/package.json', 'apps/server/VERSION',
    'apps/manager/VERSION', 'apps/manager/windows/desktop/package.json',
    'LICENSE', 'README.md', 'README.ru.md', 'CHANGELOG.md', 'CONTRIBUTING.md',
  ];
  for (const name of files) {
    const target = path.join(root, name);
    await mkdir(path.dirname(target), { recursive: true });
    await copyFile(new URL(`../../${name}`, import.meta.url), target);
  }
  const git = (...args) => execFileSync('git', args, { cwd: root, windowsHide: true });
  const check = () => spawnSync(process.execPath, ['tooling/ci/check-public.mjs'], {
    cwd: root, windowsHide: true, encoding: 'utf8',
    env: { ...process.env, GITHUB_REF_TYPE: 'branch' },
  });
  const stagedName = process.platform === 'win32' ? 'staged пример.txt' : 'staged\nпример.txt';
  const marker = '-----BEGIN ' + 'PRIVATE KEY-----';
  git('init', '-q');
  git('config', 'core.autocrlf', 'false');
  await writeFile(path.join(root, 'binary.dat'), Buffer.from([0, 10, 0, 255]));
  await writeFile(path.join(root, 'empty.txt'), '');
  await writeFile(path.join(root, stagedName), 'clean\n');
  await writeFile(path.join(root, 'worktree.txt'), 'clean\n');
  git('add', '.');
  const clean = check();
  assert.equal(clean.status, 0, clean.stderr);

  await writeFile(path.join(root, stagedName), 'x'.repeat(128 * 1024) + '\n' + marker);
  git('add', '--', stagedName);
  await writeFile(path.join(root, stagedName), 'clean\n');
  await writeFile(path.join(root, 'worktree.txt'), marker);
  const rejected = check();
  assert.equal(rejected.status, 1, rejected.stderr);
  assert.ok(rejected.stderr.includes(stagedName + ' (index): possible private key'));
  assert.ok(rejected.stderr.includes('worktree.txt (worktree): possible private key'));
  assert.ok(!rejected.stderr.includes(stagedName + ' (worktree):'));
  assert.ok(!rejected.stderr.includes('worktree.txt (index):'));
  assert.ok(!rejected.stderr.includes(marker));
});

test('agent index and native adapters resolve without duplicated knowledge files', async () => {
  await checkAgents();
  for (const name of ['CLAUDE.md', 'GEMINI.md']) assert.equal((await readFile(new URL(`../../${name}`, import.meta.url), 'utf8')).trim(), '@AGENTS.md');
  for (const name of ['verify', 'compat', 'security', 'release', 'orchestrate', 'preserve', 'design']) {
    const text = await readFile(new URL(`../../.agents/skills/pawtalk-${name}/SKILL.md`, import.meta.url), 'utf8');
    const metadata = yaml.load(text.match(/^---\r?\n([\s\S]+?)\r?\n---/)[1]);
    assert.equal(metadata.name, `pawtalk-${name}`);
    assert.equal(typeof metadata.description, 'string');
    assert.equal(typeof metadata.metadata['short-description'], 'string');
    assert.ok(Object.keys(metadata).every(key => ['name', 'description', 'metadata', 'license', 'allowed-tools'].includes(key)));
  }
});
test('verification routes docs narrowly and cross-component dependencies conservatively', () => {
  for (const file of ['architecture/overview.en.md', 'changelog/client/CHANGELOG.ru.md', 'releases/client-v1.0.0-rc.1.md',
    'tooling/ci/check-docs.mjs', 'tests/infrastructure/documentation.test.mjs', 'AGENTS.ru.md', 'CONTRIBUTING.ru.md', 'SECURITY.ru.md', 'CHANGELOG.ru.md',
    '.agents/skills/pawtalk-verify/SKILL.md', '.codex/agents/architect.toml', 'apps/website/ru/index.html', '.github/workflows/release.yml', 'tests/release/release-catalog.test.mjs',
    'tooling/release/relay-image-probe.mjs', 'tests/release/relay-image-probe.test.mjs']) {
    assert.deepEqual(testPlan([file]), ['infrastructure'], file);
  }
  assert.deepEqual(testPlan(['apps/client/windows/src/App.tsx']), ['infrastructure', 'client']);
  assert.deepEqual(testPlan(['apps/manager/windows/service/main.go']), ['infrastructure', 'manager', 'compatibility']);
  for (const file of ['apps/server/main.go', 'shared/protocol.cjs', 'tooling/build/server-core.mjs', 'package-lock.json', 'unknown-config']) assert.deepEqual(testPlan([file]), ['infrastructure', 'client', 'server', 'manager', 'compatibility']);
  assert.deepEqual(testPlan(['apps/client/windows/src/App.tsx', 'apps/client/windows/src/style.css']), ['infrastructure', 'client']);
});
test('development CI runs only on PR/manual/reuse; full main/push CI is absent', async () => {
  const check = await workflow('check');
  assert.deepEqual(Object.keys(check.on).sort(), ['pull_request', 'workflow_call', 'workflow_dispatch']);
  assert.ok(check.jobs.infrastructure);
  assert.deepEqual(check.jobs.server.strategy.matrix.runner, ['ubuntu-24.04', 'ubuntu-24.04-arm']);
  assert.deepEqual(check.jobs.windows.strategy.matrix.runner, ['windows-2022', 'windows-2025']);
  assert.ok(check.jobs.server.steps.some(step => step.run?.includes('apps/manager/tests/compose_integration.py')));
  assert.equal(check.on.workflow_dispatch.inputs.ear24_open_qa.type, 'boolean');
  assert.ok(check.jobs.server.steps.some(step => step.run?.includes('--ear24-v2-open') && step.if?.includes('inputs.ear24_open_qa')));
  assert.ok(check.jobs['windows-client'].steps.some(step => step.run?.includes('apps/client/windows/scripts/packaged-smoke.mjs')));
});
test('publication gates follow verification and prepared artifacts', async () => {
  const release = await workflow('release');
  assert.deepEqual(Object.keys(release.on), ['workflow_dispatch']);
  assert.equal(release.jobs.verify.uses, './.github/workflows/check.yml');
  assert.equal(release.jobs.tag.environment, 'release-tag');
  for (const component of ['client', 'server', 'manager']) {
    const preparation = release.jobs['prepare-'+component];
    assert.deepEqual(preparation.needs, component === 'manager'
      ? ['plan', 'verified', 'infrastructure'] : ['plan', 'reuse-pr', 'verified', 'infrastructure']);
    assert.equal(preparation.permissions?.contents ?? release.permissions.contents, 'read');
    const job = release.jobs['publish-'+component];
    assert.equal(job.environment, 'release-publish');
    assert.ok(job.needs.includes('preflight') && job.needs.includes('tag'));
    assert.equal(job.permissions.packages, component === 'server' ? 'write' : undefined);
    assert.ok(!job.steps.some(step => Object.keys(step.env ?? {}).some(key => key.includes('PRIVATE_KEY'))));
  }
  const image = release.jobs['prepare-server'].steps.find(step => step.uses?.startsWith('docker/build-push-action'));
  assert.equal(image.with.push, false);
  assert.equal(image.with.platforms, 'linux/amd64,linux/arm64');
  assert.match(image.with.outputs, /type=oci/);
});

test('Pages chains successful publication from main; generation must precede deployment', async () => {
  const pages = await workflow('pages');
  assert.deepEqual(pages.on.release.types, ['published']);
  assert.deepEqual(pages.on.workflow_run.workflows, ['Release Candidate Preflight', 'Promote Existing Preflight']);
  assert.match(pages.jobs.deploy.if, /conclusion == 'success'/);
  const steps = pages.jobs.deploy.steps;
  assert.equal(steps.find(step => step.uses?.startsWith('actions/checkout')).with.ref, 'main');
  const generate = steps.findIndex(step => step.run === 'node tooling/release/release-catalog.mjs');
  const verify = steps.findIndex(step => step.run === 'node tooling/ci/check-website.mjs --catalog');
  const upload = steps.findIndex(step => step.uses?.startsWith('actions/upload-pages-artifact'));
  assert.ok(generate >= 0 && verify > generate && upload > verify);
});
test('both README languages use the same permanent component addresses without pinned asset URLs', async () => {
  const links = [];
  for (const file of ['README.md', 'README.ru.md']) {
    const text = await readFile(new URL(`../../${file}`, import.meta.url), 'utf8');
    assert.doesNotMatch(text, /releases\/download\//);
    links.push([...text.matchAll(/https:\/\/ilyarusskikh.github.io\/PawTalk\/downloads\/(?:#(?:client|server|manager))?/g)].map(match => match[0]).sort());
  }
  assert.deepEqual(links[0], links[1]);
});
