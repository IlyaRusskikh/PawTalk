import { test } from 'node:test';
import assert from 'node:assert/strict';
import { access, mkdtemp, rm, unlink } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { stageManagerSource } from '../../tooling/build/manager-layout.mjs';

const root = path.resolve(import.meta.dirname, '../..');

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
