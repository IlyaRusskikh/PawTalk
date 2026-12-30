import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { ciScope } from '../../tooling/ci/ci-scope.mjs';
const require = createRequire(import.meta.url);
const yaml = createRequire(require.resolve('app-builder-lib/package.json'))('js-yaml');
const check = yaml.load(await readFile(new URL('../../.github/workflows/check.yml', import.meta.url), 'utf8'));
const release = yaml.load(await readFile(new URL('../../.github/workflows/release.yml', import.meta.url), 'utf8'));
const serverWindows = check.jobs['windows-server'];
const clientWindows = check.jobs['windows-client'];
const managerWindows = check.jobs['windows-manager'];
const windowsJobs = [serverWindows, clientWindows, managerWindows];
const windowsSteps = windowsJobs.flatMap(job => job.steps);

test('installer-free Manager runtime precedes optional native Relay cutover QA', () => {
  const runtime = managerWindows.steps.findIndex(step => step.name === 'Prepare Manager test host without an installer');
  const native = managerWindows.steps.findIndex(step => step.name === 'Verify native Relay capacity cutover with isolated Windows SCM');
  assert.ok(runtime >= 0 && native > runtime);
  assert.match(managerWindows.steps[runtime].if, /manager != 'true'/u);
  assert.match(managerWindows.steps[native].if, /ear23_native_cutover_scm_qa/u);
});

test('LiveKit API download entry points receive the scoped CI token', () => {
  const commands = ['npm run server:prepare', 'node tooling/build/prepare-server.mjs --livekit-only', 'npm run package'];
  for (const command of commands) {
    const step = windowsSteps.find(step => step.run === command);
    assert.ok(step, command);
    assert.equal(step.env.GH_TOKEN, '${{ github.token }}', command);
  }
});

// Evaluate the restricted boolean syntax used by these workflow conditions.
// This exercises the actual YAML guards, not a second copy of the routing table.
function evaluate(value, component, runner = 'windows-2025', extraInputs = {}) {
  const expression = value.replace(/^\s*\$\{\{/, '').replace(/\}\}\s*$/, '');
  const outputs = Object.fromEntries(Object.entries(ciScope(component)).map(([k, v]) => [k, String(v)]));
  return Function('steps', 'matrix', 'github', 'inputs', 'startsWith', 'format', 'always', `return (${expression});`)(
    { scope: { outputs } }, { runner },
    { event_name: 'push', ref: component === 'all' ? 'refs/heads/test' : `refs/tags/${component}-v1.2.3` },
    { component, ...extraInputs }, (value, prefix) => value.startsWith(prefix),
    (pattern, value) => pattern.replace('{0}', value), () => true);
}

function enabled(step, component, runner, extraInputs = {}) {
  return !step.if || Boolean(evaluate(step.if, component, runner, extraInputs));
}

function artifactName(step, component, runner) {
  const name = step.with.name;
  return name.startsWith('${{') ? evaluate(name, component, runner) : name;
}

test('manual native cutover mode skips installer work while retaining exact runtime and SCM QA', () => {
  const steps = managerWindows.steps.filter(step => enabled(step, 'manager', 'windows-2025', { ear23_native_cutover_scm_qa: true }));
  const names = steps.map(step => step.name);
  assert.ok(names.includes('Prepare Manager test host without an installer'));
  assert.ok(names.includes('Verify native Relay capacity cutover with isolated Windows SCM'));
  for (const excluded of ['Build Windows Manager installer', 'Build Windows Manager TUI installer',
    'Verify standalone Manager TUI bootstrap', 'Verify Manager desktop UI and native tray',
    'Packaged Manager hidden startup', 'Upload Windows Manager installer']) {
    assert.ok(!names.includes(excluded), excluded);
  }
  const full = managerWindows.steps.filter(step => enabled(step, 'all', 'windows-2025', { ear23_native_cutover_scm_qa: true }));
  assert.ok(full.some(step => step.name === 'Build Windows Manager installer'));
  assert.ok(full.some(step => step.name === 'Upload Windows Manager installer'));
});

test('managed two-client QA builds an unpublished installer and uses one native cutover run', () => {
  assert.equal(check.on.workflow_dispatch.inputs.friends_managed_e2e.type, 'boolean');
  assert.equal(check.on.workflow_dispatch.inputs.friends_managed_e2e.default, false);
  assert.equal(check.on.workflow_call.inputs.friends_managed_e2e, undefined);
  const selected = managerWindows.steps.filter(step => enabled(step, 'manager', 'windows-2025', {
    ear23_native_cutover_scm_qa: true, friends_managed_e2e: true,
  })).map(step => step.name);
  assert.ok(selected.includes('Prepare unpublished installed Friends Client for managed Relay integration'));
  assert.ok(selected.includes('Verify two installed Friends clients on native managed Relay'));
  assert.ok(!selected.includes('Verify native Relay capacity cutover with isolated Windows SCM'));
  assert.ok(!selected.includes('Build Windows Manager installer'));
  for (const [component, runner, inputs] of [
    ['manager', 'windows-2022', { ear23_native_cutover_scm_qa: true, friends_managed_e2e: true }],
    ['manager', 'windows-2025', { friends_managed_e2e: true }],
    ['all', 'windows-2025', { ear23_native_cutover_scm_qa: true, friends_managed_e2e: true }],
  ]) {
    const steps = managerWindows.steps.filter(step => enabled(step, component, runner, inputs));
    assert.ok(!steps.some(step => step.name === 'Verify two installed Friends clients on native managed Relay'));
  }
});

test('component scope fails closed and PR default retains all components', () => {
  assert.deepEqual(ciScope(), { component: 'all', client: true, server: true, manager: true, host: true, publishedServer: false });
  for (const input of ['', 'other', 'Client', 'all\n']) assert.throws(() => ciScope(input));
  assert.equal(check.on.workflow_call.inputs.component.default, 'all');
  assert.equal(check.on.workflow_dispatch.inputs.component.default, 'all');
  assert.equal(release.jobs.verify.with.component, '${{ matrix.component }}');
  for (const job of [check.jobs.server, ...windowsJobs]) {
    const scope = job.steps.find(step => step.id === 'scope');
    assert.equal(scope.run, 'node tooling/ci/ci-scope.mjs');
    assert.equal(scope.env.PAWTALK_CI_COMPONENT, "${{ inputs.component || 'all' }}");
  }
});

test('EAR-17 installed quick-reply QA is an explicit noninteractive manual Client opt-in', () => {
  assert.equal(check.on.workflow_dispatch.inputs.ear17_qa.type, 'boolean');
  assert.equal(check.on.workflow_dispatch.inputs.ear17_qa.default, false);
  assert.equal(check.on.workflow_call.inputs.ear17_qa, undefined);
  const step = clientWindows.steps.find(step => step.name === 'Qualify isolated installed Friends QA Client with MSVC modules');
  assert.ok(step);
  assert.equal(step.if, "github.event_name == 'workflow_dispatch' && inputs.component == 'client' && !inputs.candidate");
  assert.equal(step.env.PAWTALK_EAR17_INSTALLED_QA, "${{ inputs.ear17_qa && '1' || '0' }}");
  assert.equal(step.env.PAWTALK_EAR17_INTERACTIVE, '0');
});

test('standalone Friends stock native installer is built only by an unpublished manual Client QA job', () => {
  assert.equal(check.on.workflow_dispatch.inputs.friends_stock_qa.type, 'boolean');
  assert.equal(check.on.workflow_dispatch.inputs.friends_stock_qa.default, false);
  assert.equal(check.on.workflow_call.inputs.friends_stock_qa, undefined);
  const steps = clientWindows.steps;
  const index = steps.findIndex(step => step.name === 'Qualify unpublished Friends stock native installer');
  assert.ok(index > steps.findIndex(step => step.name === 'Qualify pinned Friends SQLCipher and OpenSSL with MSVC'));
  assert.ok(index > steps.findIndex(step => step.name === 'Build and verify Friends DPAPI with MSVC and Electron headers'));
  assert.ok(index > steps.findIndex(step => step.name === 'Verify packaged Client, shared core and receipt'));
  const step = steps[index];
  assert.equal(step.if, "github.event_name == 'workflow_dispatch' && inputs.component == 'client' && inputs.friends_stock_qa && matrix.runner == 'windows-2025'");
  assert.equal(step.env.PAWTALK_FRIENDS_STOCK_QA, 'qualified-native-candidate');
  assert.match(step.run, /electron-builder\.friends-qa\.cjs --win nsis --x64 --publish never/);
  assert.match(step.run, /qualify-friends-stock-installer\.mjs/);
  assert.ok(!step.run.includes('upload-artifact'));
});

test('Signal link experiment is an isolated manual Client step in the registered workflow', () => {
  assert.equal(check.on.workflow_dispatch.inputs.friends_signal_link_qa.type, 'boolean');
  assert.equal(check.on.workflow_dispatch.inputs.friends_signal_link_qa.default, false);
  assert.equal(check.on.workflow_call.inputs.friends_signal_link_qa, undefined);
  assert.equal(check.jobs['friends-signal-link-inventory'], undefined);
  const guard = "github.event_name == 'workflow_dispatch' && inputs.component == 'client' && inputs.friends_signal_link_qa && matrix.runner == 'windows-2022'";
  const nativeCandidate = "github.event_name == 'workflow_dispatch' && inputs.candidate && inputs.component == 'client' && inputs.friends_native_candidate && matrix.runner == 'windows-2025'";
  const combined = `(${guard}) || (${nativeCandidate})`;
  assert.equal(check.on.workflow_call.inputs.friends_native_candidate.default, false);
  assert.equal(release.on.workflow_dispatch.inputs.friends_native_candidate.default, false);
  for (const name of ['Install tools for optional Signal link inventory',
    'Capture optional Signal Windows link evidence']) {
    assert.equal(clientWindows.steps.find(step => step.name === name).if, combined);
  }
  const capture = clientWindows.steps.find(step => step.name === 'Capture optional Signal Windows link evidence');
  assert.match(capture.run, /inspect-signal-link-msvc\.ps1/u);
  assert.equal(clientWindows.steps.find(step => step.name === 'Preserve optional Signal link evidence, including failed builds').if,
    `always() && (${combined})`);
  const steps = clientWindows.steps;
  const sourceIndex = steps.findIndex(step => step.name === 'Qualify source-built Signal in unpublished installed Friends QA');
  assert.ok(sourceIndex > steps.findIndex(step => step.name === 'Verify packaged Client, shared core and receipt'));
  assert.ok(sourceIndex > steps.findIndex(step => step.name === 'Capture optional Signal Windows link evidence'));
  assert.ok(sourceIndex < steps.findIndex(step => step.name === 'Qualify isolated installed Friends QA Client with MSVC modules'));
  assert.equal(steps[sourceIndex].if, combined);
  assert.equal(steps[sourceIndex].env.PAWTALK_SIGNAL_SOURCE_INSTALLED_QA, '1');
  assert.match(steps[sourceIndex].run, /qualify-signal-source-installed\.ps1/u);
  const evidence = steps.find(step => step.name === 'Preserve source-built Signal installed QA evidence');
  assert.equal(evidence.if, `always() && (${combined})`);
  assert.equal(evidence.with.name, 'friends-signal-source-installed-evidence');
  assert.match(evidence.with.path, /signal-link-evidence\\source-\*/u);
  const restore = steps.find(step => step.name === 'Restore npm Signal prebuild after source-installed QA');
  assert.equal(restore.if, `always() && (${combined})`);
  assert.ok(steps.indexOf(restore) > sourceIndex);
  assert.ok(steps.indexOf(restore) < steps.findIndex(step =>
    step.name === 'Qualify isolated installed Friends QA Client with MSVC modules'));
  assert.match(restore.run, /Saved published npm Signal prebuild is damaged/u);
  assert.match(restore.run, /Published npm Signal prebuild was not restored/u);
  const ordinaryIndex = steps.findIndex(step =>
    step.name === 'Qualify source-built Friends natives in the ordinary installer');
  assert.ok(ordinaryIndex > steps.findIndex(step =>
    step.name === 'Qualify isolated installed Friends QA Client with MSVC modules'));
  assert.ok(ordinaryIndex < steps.findIndex(step => step.name === 'Prepare release files'));
  const ordinary = steps[ordinaryIndex];
  assert.equal(ordinary.if, combined);
  assert.equal(ordinary.env.PAWTALK_FRIENDS_PRODUCTION_STAGE, 'prepared-source-native');
  assert.match(ordinary.run, /prepare-friends-production-stage\.mjs/u);
  assert.match(ordinary.run, /electron-builder\.cjs --win nsis --x64 --publish never/u);
  assert.match(ordinary.run, /packaged-smoke\.mjs/u);
  assert.match(ordinary.run, /verify-friends-production-installer\.mjs/u);
  const ordinaryEvidence = steps.find(step =>
    step.name === 'Preserve source-built ordinary installer composition evidence');
  assert.equal(ordinaryEvidence.if, `always() && (${combined})`);
  assert.equal(ordinaryEvidence.with.name, 'friends-ordinary-native-composition-evidence');
  assert.match(ordinaryEvidence.with.path, /friends-native-receipt\.json/u);
  const releaseFiles = steps.find(step => step.name === 'Prepare release files');
  assert.match(releaseFiles.run, /Copy-Item -LiteralPath 'release\/friends-production-stage\/friends-native-receipt\.json'/u);
  assert.match(releaseFiles.env.PAWTALK_FRIENDS_NATIVE_RECEIPT, /inputs\.friends_native_candidate/u);
  const record = steps.find(step => step.name === 'Record unpublished source-built Friends candidate');
  const upload = steps.find(step => step.name === 'Preserve unpublished source-built Friends candidate');
  assert.ok(steps.indexOf(record) > steps.findIndex(step => step.name === 'Prepare release files'));
  assert.ok(steps.indexOf(upload) > steps.indexOf(record));
  assert.equal(record.if, guard);
  assert.equal(record.env.PAWTALK_FRIENDS_PRODUCTION_STAGE, 'prepared-source-native');
  assert.match(record.run, /record-friends-source-candidate\.mjs/u);
  assert.equal(upload.if, guard);
  assert.equal(upload.with.name, 'friends-source-candidate-unpublished');
  for (const file of ['PawTalk.Setup.*.exe', 'SHA256SUMS.txt', 'PawTalk.Licenses.*.zip',
    'receipt.json', 'signal-source-result.json', 'storage-source-result.json',
    'friends-native-receipt.json']) {
    assert.ok(upload.with.path.includes(file), `${file} absent from unpublished candidate`);
  }
  assert.ok(!JSON.stringify(release.jobs).includes('friends-source-candidate-unpublished'),
    'Release Preflight must not consume unreviewed unpublished Friends bytes');
  const preflight = release.jobs.verify.with;
  assert.equal(preflight.friends_native_candidate,
    "${{ inputs.friends_native_candidate && matrix.component == 'client' }}");
  assert.equal(release.jobs['reuse-pr'].steps.find(step => step.id === 'import').if,
    '!inputs.friends_native_candidate');
  assert.ok(release.jobs.plan.steps.some(step =>
    step.name === 'Require independent Friends native Preflight verification' &&
    step.if === 'inputs.friends_native_candidate' &&
    step.run.includes('PR_RUN_ID')));
  const receiptCheck = release.jobs['prepare-client'].steps.find(step =>
    step.name === 'Verify exact source-built Friends native receipt and notices');
  assert.equal(receiptCheck.if, 'inputs.friends_native_candidate');
  assert.match(receiptCheck.run, /verify-friends-native-preflight\.mjs/u);
});

test('EAR-23 stock Linux Compose recovery is an explicit Manager manual opt-in', () => {
  assert.equal(check.on.workflow_dispatch.inputs.ear23_compose_qa.type, 'boolean');
  assert.equal(check.on.workflow_dispatch.inputs.ear23_compose_qa.default, false);
  assert.equal(check.on.workflow_call.inputs.ear23_compose_qa, undefined);
  const step = check.jobs.server.steps.find(step => step.name === 'Verify EAR-23 Community-only recovery with stock Linux Compose');
  assert.ok(step);
  assert.equal(step.if, "github.event_name == 'workflow_dispatch' && inputs.ear23_compose_qa && steps.scope.outputs.host == 'true' && matrix.runner == 'ubuntu-24.04'");
  assert.match(step.run, /compose_integration\.py --ear23-community-only/);
});

test('EAR-14 installed transition runs alone on an explicit disposable Windows manual job', () => {
  assert.equal(check.on.workflow_dispatch.inputs.ear14_qa.type, 'boolean');
  assert.equal(check.on.workflow_dispatch.inputs.ear14_qa.default, false);
  assert.equal(check.on.workflow_call.inputs.ear14_qa, undefined);
  for (const name of ['infrastructure', 'server', 'windows-server', 'windows-manager', 'windows-client', 'windows']) {
    assert.match(check.jobs[name].if, /!inputs\.ear14_qa/u, name);
  }
  const job = check.jobs['ear14-installed'];
  assert.equal(job.if, "${{ github.event_name == 'workflow_dispatch' && inputs.ear14_qa }}");
  assert.equal(job['runs-on'], 'windows-2022');
  assert.equal(job.env.PAWTALK_EAR14_INSTALLED_QA, '1');
  assert.equal(job.steps[0].uses, 'actions/checkout@v6');
  assert.equal(job.steps[0].with['fetch-depth'], 0);
  assert.match(job.steps.at(-1).run, /qualify-friends-ear14-installers\.ps1/u);
  assert.equal(job.steps.some(step => String(step.uses ?? '').startsWith('actions/upload-artifact@')), false);
});

test('EAR-14 installed preflight command parses in Windows PowerShell',
  { skip: process.platform !== 'win32' }, async () => {
    const source = await readFile(new URL('../../apps/client/windows/scripts/qualify-friends-installed-upgrade-downgrade.mjs', import.meta.url), 'utf8');
    const script = source.match(/const priorInstall = spawnSync\('powershell\.exe', \['-NoProfile', '-NonInteractive', '-Command',\s*String\.raw`([\s\S]*?)`\],/u)?.[1];
    assert.ok(script, 'Installed preflight PowerShell command is missing');
    const parser = '$source = [Console]::In.ReadToEnd(); $tokens = $null; $errors = $null; '
      + '[System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors) | Out-Null; '
      + 'if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.Message }; exit 1 }';
    const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', parser],
      { input: script, encoding: 'utf8', timeout: 30_000 });
    if (result.error) throw result.error;
    assert.equal(result.status, 0, `PowerShell syntax error: ${result.stderr}`);
  });

test('stock Relay installed test uses a separate synthetic address from the route feasibility probe', async () => {
  const probe = clientWindows.steps.find(step => step.name === 'Probe disposable public-address route for stock Friends QA');
  assert.ok(probe);
  const probeAddress = probe.run.match(/\$address = '([^']+)'/u)?.[1];
  const stockSource = await readFile(new URL('../../apps/client/windows/scripts/qualify-friends-stock-installer.mjs', import.meta.url), 'utf8');
  const serverSource = await readFile(new URL('../../apps/server/membership_relay_stock_installed_windows_test.go', import.meta.url), 'utf8');
  const stockAddress = stockSource.match(/const alias = '([^']+)'/u)?.[1];
  assert.ok(probeAddress && stockAddress);
  assert.notEqual(stockAddress, probeAddress);
  assert.equal(serverSource.match(/const stockInstalledRelayAlias = "([^"]+)"/u)?.[1], stockAddress);
  assert.match(probe.run, /New-NetIPAddress[^\n]*-PolicyStore ActiveStore/u);
  assert.match(probe.run, /Remove-NetIPAddress[^\n]*-PolicyStore ActiveStore/u);
  assert.match(stockSource, /\$\{verb\} -InterfaceIndex[^\n]*-PolicyStore ActiveStore/u);
});

test('Windows Client runs only when selected, while the Windows gate accepts its expected skip', () => {
  assert.equal(serverWindows.needs, undefined);
  for (const job of [clientWindows, managerWindows]) assert.equal(job.needs, 'windows-server');
  const gate = check.jobs.windows;
  assert.deepEqual(gate.needs, ['windows-server', 'windows-client', 'windows-manager']);
  assert.deepEqual(gate.strategy.matrix.runner, ['windows-2022', 'windows-2025']);
  assert.equal(gate.if, '${{ always() && !inputs.ear14_qa }}');
  for (const job of windowsJobs) assert.deepEqual(job.strategy.matrix.runner, gate.strategy.matrix.runner);
  const requireChecks = gate.steps.find(step => step.name === 'Require all Windows jobs to pass');
  for (const component of ['all', 'client', 'server', 'manager']) {
    const required = component === 'all' || component === 'client';
    assert.equal(Boolean(evaluate(clientWindows.if, component)), required, component);
    assert.equal(Boolean(evaluate(requireChecks.env.CLIENT_REQUIRED, component)), required, component);
  }
  assert.match(clientWindows.if, /!inputs\.component/u); // PR and default dispatch verify all components.
  assert.match(requireChecks.run, /test "\$CLIENT_RESULT" = success/u);
  assert.match(requireChecks.run, /test "\$CLIENT_RESULT" = skipped/u);
});

for (const component of ['all', 'client', 'server', 'manager']) {
  test(`${component}: actual Windows YAML builds and uploads only selected release packages`, () => {
    for (const runner of ['windows-2022', 'windows-2025']) {
      const steps = windowsSteps.filter(step => enabled(step, component, runner));
      const commands = steps.map(step => step.run || '').join('\n');
      const scope = ciScope(component);
      assert.equal(commands.includes('npm run package'), scope.client);
      const hostSteps = managerWindows.steps.filter(step => enabled(step, component, runner));
      const clientSteps = clientWindows.steps.filter(step => enabled(step, component, runner));
      const coreTest = step => step.name === 'Verify shared Go core on native Windows';
      const hostCoreTest = hostSteps.findIndex(coreTest);
      const clientCoreTest = clientSteps.findIndex(coreTest);
      assert.equal(hostCoreTest >= 0, scope.server);
      assert.equal(clientCoreTest >= 0, component === 'client');
      if (scope.server) {
        const download = hostSteps.findIndex(step => step.name === 'Download Windows Server package');
        const livekit = hostSteps.findIndex(step => step.name === 'Extract packaged LiveKit for native Go tests');
        const electron = hostSteps.findIndex(step => step.name === 'Install Electron with retries');
        assert.ok(download >= 0 && download < livekit && livekit < hostCoreTest);
        assert.ok(electron >= 0 && electron < hostCoreTest);
      }
      if (component === 'client') {
        const media = clientSteps.findIndex(step => step.run === 'npm run server:prepare');
        assert.ok(media >= 0 && media < clientCoreTest);
      }
      assert.equal(steps.some(step=>step.run==='node apps/server/scripts/build-windows-server.mjs'), scope.host);
      const managerBuilds = steps.filter(step => step.run?.startsWith('node apps/manager/windows/scripts/build-manager-windows.mjs'));
      assert.deepEqual(managerBuilds.map(step => step.run), [
        ...(scope.manager ? [
          'node apps/manager/windows/scripts/build-manager-windows.mjs',
          'node apps/manager/windows/scripts/build-manager-windows.mjs --tui-only',
        ] : []),
        ...(component === 'server' ? ['node apps/manager/windows/scripts/build-manager-windows.mjs --runtime-only'] : []),
      ]);
      assert.equal(commands.includes('apps/manager/windows/scripts/windows-manager-smoke.mjs'), scope.host);
      assert.equal(commands.includes('npm run native:build'), scope.client);
      const renderer = hostSteps.findIndex(step => step.run === 'npm run build');
      const lifecycle = hostSteps.findIndex(step => step.run?.includes('apps/manager/windows/scripts/windows-manager-smoke.mjs'));
      const tuiBootstrap = hostSteps.findIndex(step => step.run?.includes('windows-tui/pawtalkctl.exe --self-test'));
      if (scope.manager) {
        assert.ok(hostSteps.indexOf(managerBuilds[1]) < tuiBootstrap && tuiBootstrap < lifecycle);
        assert.match(hostSteps[lifecycle].run, /--installer/);
      } else {
        assert.equal(tuiBootstrap, -1);
        if (scope.host) {
          const runtime = hostSteps.findIndex(step => step.run === 'node apps/manager/windows/scripts/build-manager-windows.mjs --runtime-only');
          assert.ok(runtime >= 0 && runtime < lifecycle, `${component}: Manager runtime exists before native SCM QA`);
        }
      }
      if(scope.host){
        assert.ok(renderer >= 0 && renderer < lifecycle, `${component}: renderer exists before native host UI checks`);
        const dpapi = hostSteps.findIndex(step => step.name === 'Build and verify Friends DPAPI for native Manager to Client integration');
        assert.ok(dpapi > renderer && dpapi < lifecycle, `${component}: native Friends protection exists before Client UI smoke`);
        assert.match(hostSteps[dpapi].run, /friends-dpapi-msvc-smoke\.cjs/);
        const media=steps.findIndex(step=>step.run==='npm run server:prepare'||step.run==='node tooling/build/prepare-server.mjs --livekit-only');
        const serverBuild=steps.findIndex(step=>step.run?.includes('apps/server/scripts/build-windows-server.mjs'));
        assert.ok(media>=0&&media<serverBuild,`${component}: LiveKit exists before the actual or fixture Server is built`);
      }
      const serverArtifact = scope.server
        ? (runner === 'windows-2025' ? 'pawtalk-server-windows' : 'pawtalk-server-windows-2022')
        : `pawtalk-server-fixture-${runner}`;
      const uploads = steps.filter(step => step.uses?.startsWith('actions/upload-artifact@')).map(step => artifactName(step, component, runner));
      const expected = [
        ...(scope.host ? [serverArtifact] : []),
        ...(scope.client && runner === 'windows-2025' ? ['pawtalk-windows'] : []),
        ...(scope.manager && runner === 'windows-2025' ? ['pawtalk-manager-windows'] : []),
      ];
      assert.deepEqual(uploads.sort(), expected.sort());
      for (const [job, expectedDownload] of [[clientWindows, component === 'all'], [managerWindows, scope.host]]) {
        const downloads = job.steps.filter(step => step.uses?.startsWith('actions/download-artifact@') && enabled(step, component, runner));
        assert.deepEqual(downloads.map(step => artifactName(step, component, runner)), expectedDownload ? [serverArtifact] : []);
      }
    }
  });
  test(`${component}: actual Linux YAML preserves relevant compatibility and host checks`, () => {
    const steps = check.jobs.server.steps.filter(step => enabled(step, component));
    const commands = steps.map(step => step.run || '').join('\n');
    const scope = ciScope(component);
    assert.equal(commands.includes('go test -race'), scope.server);
    assert.equal(commands.includes('apps/server/scripts/docker-smoke.mjs --containers-only'), scope.server);
    assert.equal(commands.includes('docker build -f apps/server/deploy/standalone.Dockerfile -t pawtalk-server:local'), true);
    assert.equal(commands.includes('tooling/ci/prepare-server-fixture.py --github-output'), false);
    assert.equal(commands.includes('apps/manager/tests/compose_integration.py'), scope.host);
    assert.equal(commands.includes('infocmp xterm-256color'), scope.host);
    assert.equal(commands.includes('apps/server/scripts/server-smoke.mjs'), true);
  });
}

test('prepared publisher artifact names and extraction paths match independent uploads', () => {
  for (const component of ['server', 'manager']) {
    const upload = check.jobs[`windows-${component}`].steps.find(step => step.uses?.startsWith('actions/upload-artifact@'));
    const preparation = release.jobs[`prepare-${component}`];
    const download = preparation.steps.find(step => step.uses?.startsWith('actions/download-artifact@'));
    if (component === 'server') {
      const expression = download.with.name.match(/^\$\{\{ (.*) \}\}$/)[1];
      const name = reused => Function('needs', `return (${expression});`)({'reuse-pr':{outputs:{reused}}});
      assert.equal(name(''), artifactName(upload, component, 'windows-2025'));
      assert.equal(name('true'), release.jobs['reuse-pr'].steps.find(step=>step.id==='server').with.name);
    } else assert.equal(download.with.name, upload.with.name);
    assert.equal(download.with.path, `release/${component}`);
    const packages = upload.with.path.trim().split('\n');
    assert.deepEqual(packages, component === 'manager' ? [
      'release/manager/PawTalk.Server.Manager.Setup.*.exe',
      'release/manager/PawTalk.Server.Manager.TUI.Setup.*.exe',
    ] : ['release/server/PawTalk.Server.*.windows-x64.zip']);
    const prepared = preparation.steps.find(step => step.uses?.startsWith('actions/upload-artifact@'));
    const publisher = release.jobs[`publish-${component}`].steps.find(step => step.with?.name === prepared.with.name);
    assert.ok(publisher, `${component} consumes complete prepared output`);
    assert.equal(publisher.with.path, `candidate/${component}`);
  }
});

test('obsolete PR checks cancel without cancelling other components, forks or manual checks', () => {
  const group = (event, component = 'all', branch = '0.9.0', repository = 'IlyaRusskikh/PawTalk',
    { ear14_qa = false, friends_stock_qa = false, friends_signal_link_qa = false } = {}) => {
    const github = { repository: 'IlyaRusskikh/PawTalk', ref_name: event === 'pull_request' ? '9/merge' : branch,
      event_name: event, event: { pull_request: { head: { ref: event === 'pull_request' ? branch : '',
        repo: { full_name: event === 'pull_request' ? repository : '' } } } } };
    return check.concurrency.group.replace(/\$\{\{(.*?)\}\}/g, (_, expression) =>
      Function('github', 'inputs', `return (${expression});`)(github,
        { component, ear14_qa, friends_stock_qa, friends_signal_link_qa }));
  };
  assert.equal(check.concurrency['cancel-in-progress'], true);
  assert.equal(check.on.push, undefined);
  assert.equal(group('pull_request'), group('pull_request'));
  assert.notEqual(group('push', 'server'), group('push', 'manager'));
  assert.notEqual(group('push'), group('workflow_dispatch'));
  assert.notEqual(group('workflow_dispatch', 'client'),
    group('workflow_dispatch', 'client', '0.9.0', 'IlyaRusskikh/PawTalk', { ear14_qa: true }));
  assert.notEqual(group('workflow_dispatch', 'client', '0.9.0', 'IlyaRusskikh/PawTalk',
    { friends_stock_qa: true }), group('workflow_dispatch', 'client', '0.9.0',
    'IlyaRusskikh/PawTalk', { friends_signal_link_qa: true }));
  assert.notEqual(group('workflow_dispatch', 'client'), group('workflow_dispatch', 'client',
    '0.9.0', 'IlyaRusskikh/PawTalk', { friends_stock_qa: true }));
  assert.equal(group('workflow_dispatch', 'client', '0.9.0', 'IlyaRusskikh/PawTalk',
    { friends_stock_qa: true }), group('workflow_dispatch', 'client', '0.9.0',
    'IlyaRusskikh/PawTalk', { friends_stock_qa: true }));
  assert.notEqual(group('push'), group('push', 'all', 'other-branch'));
  assert.notEqual(group('push'), group('pull_request', 'all', '0.9.0', 'someone/fork'));
});
