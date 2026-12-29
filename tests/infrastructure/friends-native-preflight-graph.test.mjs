import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const yaml = createRequire(require.resolve('app-builder-lib/package.json'))('js-yaml');
const root = new URL('../../', import.meta.url);
const read = file => readFile(new URL(file, root), 'utf8');
const check = yaml.load(await read('.github/workflows/check.yml'));
const release = yaml.load(await read('.github/workflows/release.yml'));
const steps = check.jobs['windows-client'].steps;
const step = name => {
  const found = steps.find(item => item.name === name);
  assert.ok(found, `Missing Client step: ${name}`);
  return found;
};
const location = name => steps.indexOf(step(name));

function guardEnabled(name, { event = 'workflow_dispatch', runner = 'windows-2025',
  component = 'client', candidate = false, friendsNative = false,
  signalLink = false } = {}) {
  const guard = step(name).if;
  assert.equal(typeof guard, 'string', `${name} must have an explicit gate`);
  return Boolean(Function('github', 'inputs', 'matrix', 'always', `return (${guard});`)(
    { event_name: event }, { component, candidate, friends_native_candidate: friendsNative,
      friends_signal_link_qa: signalLink }, { runner }, () => true));
}

const mandatory = [
  'Qualify pinned Friends SQLCipher and OpenSSL with MSVC',
  'Install tools for optional Signal link inventory',
  'Capture optional Signal Windows link evidence',
  'Qualify source-built Signal in unpublished installed Friends QA',
  'Restore npm Signal prebuild after source-installed QA',
  'Qualify source-built Friends natives in the ordinary installer',
  'Qualify exact source-built Friends natives with active installed QA profile',
];

test('Friends Preflight runs the complete ordered source and installed QA graph', async () => {
  assert.equal(check.on.workflow_call.inputs.friends_native_candidate.default, false);
  assert.equal(release.on.workflow_dispatch.inputs.friends_native_candidate.default, false);
  assert.equal(release.jobs.verify.with.friends_native_candidate,
    "${{ inputs.friends_native_candidate && matrix.component == 'client' }}");
  assert.equal(release.jobs['reuse-pr'].steps.find(item => item.id === 'import').if,
    '!inputs.friends_native_candidate');

  for (const name of mandatory) {
    assert.equal(guardEnabled(name, { candidate: true, friendsNative: true }), true, name);
    assert.equal(guardEnabled(name, { candidate: true }), false, `${name}: default`);
    assert.equal(guardEnabled(name, { candidate: true, friendsNative: true,
      runner: 'windows-2022' }), false, `${name}: wrong runner`);
    assert.equal(guardEnabled(name, { candidate: true, friendsNative: true,
      component: 'server' }), false, `${name}: wrong component`);
    assert.equal(guardEnabled(name, { event: 'pull_request', candidate: true,
      friendsNative: true }), false, `${name}: wrong event`);
  }
  for (const name of mandatory.filter(value => !value.startsWith('Restore '))) {
    assert.equal(guardEnabled(name, { runner: 'windows-2022', signalLink: true }), true,
      `${name}: manual qualification`);
  }

  const order = [mandatory[0], mandatory[1], mandatory[2], 'Package PawTalk',
    mandatory[3], mandatory[4], mandatory[5], mandatory[6], 'Prepare release files'];
  for (let index = 1; index < order.length; index += 1) {
    assert.ok(location(order[index]) > location(order[index - 1]),
      `${order[index - 1]} must precede ${order[index]}`);
  }
  const signalSource = await read('apps/client/windows/native/dm-storage/tests/inspect-signal-link-msvc.ps1');
  const sourceInstalled = await read('apps/client/windows/native/dm-storage/tests/qualify-signal-source-installed.ps1');
  const productionStage = await read('apps/client/windows/scripts/prepare-friends-production-stage.mjs');
  assert.match(signalSource, /Join-Path \$evidence 'result\.json'/u);
  assert.match(sourceInstalled, /Join-Path \$evidence 'result\.json'/u);
  assert.match(sourceInstalled, /source-installed-result\.json/u);
  assert.match(productionStage, /signalEvidence, 'result\.json'/u);
  assert.match(sourceInstalled, /GITHUB_EVENT_NAME -ne 'workflow_dispatch'/u);
  assert.match(await read('apps/client/windows/scripts/qualify-friends-stock-installer.mjs'),
    /GITHUB_EVENT_NAME, 'workflow_dispatch'/u);
  assert.match(step(mandatory[5]).run, /prepare-friends-production-stage\.mjs/u);
  assert.match(step(mandatory[6]).run, /qualify-friends-stock-installer\.mjs/u);
  assert.match(step('Prepare release files').run, /friends-native-receipt\.json/u);
  assert.ok(steps.find(item => item.with?.name === 'pawtalk-windows' &&
    item.with.path.includes('PawTalk.Licenses.')));
});

test('Friends Preflight rejects missing stage evidence and never uses manual artifacts', () => {
  for (const name of ['Capture optional Signal Windows link evidence',
    'Qualify source-built Signal in unpublished installed Friends QA',
    'Qualify source-built Friends natives in the ordinary installer',
    'Qualify exact source-built Friends natives with active installed QA profile']) {
    assert.equal(guardEnabled(name, { candidate: false, friendsNative: true }), false, name);
  }
  assert.equal(guardEnabled('Qualify source-built Signal in unpublished installed Friends QA',
    { event: 'push', runner: 'windows-2022', signalLink: true }), false);
  assert.equal(guardEnabled('Qualify exact source-built Friends natives with active installed QA profile',
    { event: 'push', runner: 'windows-2022', signalLink: true }), false);
  assert.ok(!JSON.stringify(release.jobs).includes('friends-source-candidate-unpublished'));
  assert.match(release.jobs['prepare-client'].steps.find(item =>
    item.name === 'Verify exact source-built Friends native receipt and notices').run,
  /verify-friends-native-preflight\.mjs/u);
});
