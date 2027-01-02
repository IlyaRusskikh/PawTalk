import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { stageManagerSource } from './manager-layout.mjs';

const root = path.resolve(import.meta.dirname, '../..');

test('Linux B38 source layout stages the complete guarded Manager modules', async () => {
  const stage = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-b38-manager-layout-'));
  try {
    await stageManagerSource(root, stage, { linuxRelayB38: true });
    const installed = await readdir(path.join(stage, 'manager/pawtalk_manager'));
    const expected = [
      '__init__', 'release', 'config', 'runtime', 'controller', 'preflight', 'bundles',
      'cli', 'platforms', 'native', 'admission',
      'relay_host_worker', 'relay_checkpoint', 'relay_checkpoint_archive',
      'relay_checkpoint_storage', 'relay_checkpoint_wire', 'relay_final_checkpoint',
      'relay_room_selection', 'relay_operations', 'relay_checkpoint_operator', 'relay_status',
      'relay_deny_policy', 'relay_deny_policy_reset', 'relay_deny_policy_commit',
      'relay_deny_policy_bootstrap', 'relay_authority_lineage',
      'relay_capacity_anchor', 'relay_capacity_command_journal',
      'relay_capacity_coordinator', 'relay_capacity_identity',
      'relay_capacity_installed_identity', 'relay_capacity_installed_observer',
      'relay_capacity_live_f', 'relay_capacity_live_refresh', 'relay_capacity_observation',
      'relay_capacity_proof', 'relay_capacity_records',
      'relay_capacity_schema_journal', 'relay_capacity_store',
      'relay_capacity_wire', 'relay_capacity_operator_plan',
      'relay_operator_launch_plan',
      'relay_community_disclosure_authority', 'relay_community_disclosure_attestation',
      'relay_community_disclosure_runtime', 'relay_community_disclosure_verify',
      'relay_community_disclosure_guard_live',
    ].map(name => `${name}.py`).sort();
    assert.deepEqual(installed.sort(), expected);
    for (const name of installed) {
      assert.deepEqual(
        await readFile(path.join(stage, 'manager/pawtalk_manager', name)),
        await readFile(path.join(root, 'apps/manager/linux/pawtalk_manager', name)),
      );
    }
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
});

test('Manager source layout selects only one installed format', async () => {
  await assert.rejects(
    stageManagerSource(root, os.tmpdir(), { linuxRelayB38: true, linuxRelayBootstrap: true }),
    /Choose one Manager source layout/,
  );
});

test('Linux F7 source layout includes the retained broker checkpoint verifier', async () => {
  const stage = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-f7-manager-layout-'));
  try {
    await stageManagerSource(root, stage, { linuxRelayF7: true });
    for (const name of ['relay_v2_budget_approval', 'relay_v2_budget_policy',
      'relay_v2_budget_wire', 'relay_v2_budget_migration',
      'relay_v2_budget_broker_checkpoint']) {
      assert.deepEqual(
        await readFile(path.join(stage, 'manager/pawtalk_manager', `${name}.py`)),
        await readFile(path.join(root, 'apps/manager/linux/pawtalk_manager', `${name}.py`)),
      );
    }
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
});
