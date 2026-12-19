import { test } from 'node:test';
import assert from 'node:assert/strict';
import { access, copyFile, mkdtemp, readdir, rm, unlink } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { stageManagerSource } from '../../tooling/build/manager-layout.mjs';

const root = path.resolve(import.meta.dirname, '../..');

test('Windows installer bootstrap stages the complete EAR-09 Host modules without changing the legacy tar layout', async () => {
  const destination = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-manager-windows-layout-'));
  try {
    const installed = path.join(destination, 'bootstrap');
    const legacy = path.join(destination, 'legacy');
    await stageManagerSource(root, installed, { windowsBootstrap: true });
    await stageManagerSource(root, legacy);
    const modules = new Set((await readdir(path.join(installed, 'manager/pawtalk_manager')))
      .filter(name => name.endsWith('.py')));
    const legacyModules = new Set((await readdir(path.join(legacy, 'manager/pawtalk_manager')))
      .filter(name => name.endsWith('.py')));
    for (const name of [
      'relay_deny_policy.py', 'relay_deny_policy_reset.py', 'relay_deny_policy_commit.py',
      'relay_deny_policy_bootstrap.py', 'relay_capacity_records.py', 'relay_capacity_operator_plan.py',
    ]) {
      assert.ok(modules.has(name), `installed Windows bootstrap lacks ${name}`);
      assert.ok(!legacyModules.has(name), `legacy transitional tar unexpectedly contains ${name}`);
    }
    assert.ok(modules.has('windows_relay_recovery.py'));
    assert.ok(!legacyModules.has('windows_relay_recovery.py'));
    assert.ok(!modules.has('relay_checkpoint_operator.py'), 'Linux-only operator leaked into Windows bootstrap');
    assert.equal(modules.size, 11 + 13 + 4 + 2);
    const python = process.env.PAWTALK_PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
    const probe = String.raw`import pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]) / 'manager'))
from pawtalk_manager import relay_capacity_operator_plan
assert pathlib.Path(relay_capacity_operator_plan.__file__).resolve().is_relative_to(pathlib.Path(sys.argv[1]).resolve())
print('PASS installed Windows capacity plan import')`;
    assert.match(execFileSync(python, ['-B', '-X', 'utf8', '-c', probe, installed], {
      encoding: 'utf8', timeout: 60000, windowsHide: true,
    }), /PASS installed Windows capacity plan import/);
  } finally {
    assert.equal(path.dirname(destination), path.resolve(os.tmpdir()));
    assert.ok(path.basename(destination).startsWith('pawtalk-manager-windows-layout-'));
    await rm(destination, { recursive: true, force: true });
  }
});

test('expanded Linux Manager layout includes the stopped deny bootstrap worker contract', async () => {
  const destination = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-manager-relay-layout-'));
  try {
    await stageManagerSource(root, destination, { linuxRelayBootstrap: true });
    for (const name of [
      'relay_operations', 'relay_deny_policy', 'relay_deny_policy_reset',
      'relay_deny_policy_commit', 'relay_deny_policy_bootstrap',
    ]) {
      await access(path.join(destination, 'manager/pawtalk_manager', name + '.py'));
    }
    await assert.rejects(access(path.join(destination, 'manager/pawtalk_manager/windows_relay_recovery.py')));
    await assert.rejects(stageManagerSource(root, destination, {
      windowsBootstrap: true, linuxRelayBootstrap: true,
    }), /Choose one Manager source layout/);
  } finally {
    assert.equal(path.dirname(destination), path.resolve(os.tmpdir()));
    assert.ok(path.basename(destination).startsWith('pawtalk-manager-relay-layout-'));
    await rm(destination, { recursive: true, force: true });
  }
});

test('Linux release layouts round-trip through the actual Manager updater', {
  skip: process.platform !== 'linux' && 'Linux updater selects platform-specific archive layouts',
}, async () => {
  const destination = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-manager-layout-roundtrip-'));
  try {
    const legacy = path.join(destination, 'legacy');
    const expanded = path.join(destination, 'expanded');
    const partial = path.join(destination, 'partial');
    await stageManagerSource(root, legacy);
    await stageManagerSource(root, expanded, { linuxRelayBootstrap: true });
    await stageManagerSource(root, partial, { linuxRelayBootstrap: true });
    await unlink(path.join(partial, 'manager/pawtalk_manager/relay_deny_policy_commit.py'));
    const probe = String.raw`
import io, pathlib, sys, tarfile
sys.path.insert(0, str(pathlib.Path(sys.argv[1]) / 'apps' / 'manager' / 'linux'))
from pawtalk_manager import bundles
base = pathlib.Path(sys.argv[2])
for name, accepted, expected in (
    ('legacy', True, bundles.FILES),
    ('expanded', True, bundles.LINUX_RELAY_BOOTSTRAP_FILES),
    ('partial', False, None),
):
    source = base / name
    entries = {p.relative_to(source).as_posix() for p in source.rglob('*') if p.is_file()}
    if expected is not None and entries != expected:
        raise AssertionError(f'{name}: build/updater file sets differ: {entries ^ expected}')
    archive = base / (name + '.tar.gz')
    with tarfile.open(archive, 'w:gz') as output:
        for entry in sorted(entries):
            data = (source / entry).read_bytes()
            info = tarfile.TarInfo(entry)
            info.size = len(data)
            output.addfile(info, io.BytesIO(data))
    target = base / (name + '-unpacked')
    try:
        bundles.unpack(archive, target)
    except ValueError:
        if accepted:
            raise
    else:
        if not accepted:
            raise AssertionError('partial deny-policy bundle was accepted')
        bundles.self_test(target)
print('PASS Linux build/updater legacy, expanded, and partial layouts')
`;
    const python = process.env.PAWTALK_PYTHON || 'python3';
    const output = execFileSync(python, ['-B', '-X', 'utf8', '-c', probe, root, destination], {
      encoding: 'utf8', timeout: 60000, windowsHide: true,
    });
    assert.match(output, /PASS Linux build\/updater legacy, expanded, and partial layouts/);
  } finally {
    assert.equal(path.dirname(destination), path.resolve(os.tmpdir()));
    assert.ok(path.basename(destination).startsWith('pawtalk-manager-layout-roundtrip-'));
    await rm(destination, { recursive: true, force: true });
  }
});

test('tagged Manager updaters accept the legacy bridge before EAR-09 expansion', {
  skip: process.platform !== 'linux' && 'Tagged Linux updater contract requires Linux',
}, async t => {
  const peers = [
    ['manager-v0.7.2', 'apps/manager/linux', '1421d53d15cf4c6569f1f4f08cbcffac886996a3'],
    ['manager-v0.5.1', 'manager', '53452e905f860710a3df21d126b00b82ad10d4d7'],
  ];
  const git = ['-c', `safe.directory=${root}`];
  const archivedPeers = process.env.PAWTALK_TAGGED_UPDATER_TARS;
  if (!archivedPeers) {
    try {
      for (const [tag] of peers) {
        execFileSync('git', [...git, 'rev-parse', '--verify', `${tag}^{commit}`], {
          cwd: root, stdio: 'ignore', windowsHide: true,
        });
      }
    } catch {
      t.skip('Exact Manager peer tags are unavailable in this checkout');
      return;
    }
  }
  const destination = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-manager-tagged-bridge-'));
  try {
    await stageManagerSource(root, path.join(destination, 'legacy'));
    await stageManagerSource(root, path.join(destination, 'expanded'), { linuxRelayBootstrap: true });
    const python = process.env.PAWTALK_PYTHON || 'python3';
    const probe = String.raw`
import hashlib, io, pathlib, sys, tarfile
base = pathlib.Path(sys.argv[1])
prefix = sys.argv[2]
tag = sys.argv[3]
expected_blob = sys.argv[4]
old_root = base / (tag + '-source')
with tarfile.open(base / (tag + '.tar'), 'r:') as archive:
    for item in archive:
        if item.isdir():
            continue
        parts = pathlib.PurePosixPath(item.name).parts
        if not item.isfile() or not parts or any(part in ('', '.', '..') for part in parts):
            raise AssertionError('unsafe tagged source path')
        target = old_root.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.extractfile(item) as source:
            target.write_bytes(source.read())
old_updater = (old_root / prefix / 'pawtalk_manager' / 'bundles.py').read_bytes()
actual_blob = hashlib.sha1(b'blob ' + str(len(old_updater)).encode() + b'\0' + old_updater).hexdigest()
if actual_blob != expected_blob:
    raise AssertionError('tagged updater source does not match pinned Git blob')
def archive_layout(name):
    source = base / name
    output = base / (name + '.tar.gz')
    with tarfile.open(output, 'w:gz') as archive:
        for path in sorted(source.rglob('*')):
            if path.is_file():
                data = path.read_bytes()
                item = tarfile.TarInfo(path.relative_to(source).as_posix())
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
    return output
legacy = archive_layout('legacy')
expanded = archive_layout('expanded')
sys.path.insert(0, str(old_root / prefix))
from pawtalk_manager import bundles as old
try:
    old.unpack(expanded, base / (tag + '-direct-full'))
except ValueError as error:
    if 'Unexpected/unsafe Manager archive entry' not in str(error):
        raise
else:
    raise AssertionError('tagged updater accepted a direct EAR-09 expanded bundle')
intermediate = base / (tag + '-intermediate')
old.unpack(legacy, intermediate)
old.self_test(intermediate)
for name in list(sys.modules):
    if name == 'pawtalk_manager' or name.startswith('pawtalk_manager.'):
        del sys.modules[name]
sys.path[0] = str(intermediate / 'manager')
from pawtalk_manager import bundles as current
if not hasattr(current, 'LINUX_RELAY_BOOTSTRAP_FILES'):
    raise AssertionError('legacy-layout intermediate lacks expanded updater')
current.unpack(expanded, base / (tag + '-full'))
current.self_test(base / (tag + '-full'))
print('PASS ' + tag + ' legacy bridge then complete EAR-09 bundle')
`;
    for (const [tag, prefix, blob] of peers) {
      if (archivedPeers) {
        await copyFile(path.join(archivedPeers, tag + '.tar'), path.join(destination, tag + '.tar'));
      } else {
        execFileSync('git', [...git, 'archive', '--format=tar',
          `--output=${path.join(destination, tag + '.tar')}`, tag, `${prefix}/pawtalk_manager`], {
          cwd: root, timeout: 30000, windowsHide: true,
        });
      }
      const output = execFileSync(python, ['-B', '-X', 'utf8', '-c', probe, destination, prefix, tag, blob], {
        cwd: root, encoding: 'utf8', timeout: 60000, windowsHide: true,
      });
      assert.match(output, new RegExp(`PASS ${tag} legacy bridge then complete EAR-09 bundle`));
    }
  } finally {
    assert.equal(path.dirname(destination), path.resolve(os.tmpdir()));
    assert.ok(path.basename(destination).startsWith('pawtalk-manager-tagged-bridge-'));
    await rm(destination, { recursive: true, force: true });
  }
});
