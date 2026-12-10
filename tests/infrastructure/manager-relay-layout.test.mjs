import { test } from 'node:test';
import assert from 'node:assert/strict';
import { access, mkdtemp, rm } from 'node:fs/promises';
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
