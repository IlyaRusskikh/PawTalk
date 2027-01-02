// Source layout is independent of the immutable launcher/bundle protocol 1 paths.
import { cp, mkdir } from 'node:fs/promises';
import path from 'node:path';

const modules = ['__init__', 'release', 'config', 'runtime', 'controller', 'preflight', 'bundles', 'cli', 'platforms', 'native', 'admission'];
export const managerSourceFiles = {
  'manager/VERSION': 'apps/manager/VERSION',
  'manager/trust.json': 'apps/manager/linux/trust.json',
  'manager/pawtalkctl': 'apps/manager/linux/pawtalkctl',
  'manager/launcher': 'apps/manager/linux/launcher',
  ...Object.fromEntries(['compose.server.yaml', 'pawtalk-update.service', 'pawtalk-update.timer', 'pawtalk-health.service', 'pawtalk-health.timer'].map(name => ['manager/' + name, 'apps/manager/linux/deploy/' + name])),
  ...Object.fromEntries(modules.map(name => ['manager/pawtalk_manager/' + name + '.py', 'apps/manager/linux/pawtalk_manager/' + name + '.py'])),
  'LICENSE': 'LICENSE',
  'THIRD_PARTY_NOTICES.md': 'THIRD_PARTY_NOTICES.md',
};

const sharedRelayModules = [
  'relay_host_worker', 'relay_checkpoint', 'relay_checkpoint_archive', 'relay_checkpoint_storage',
  'relay_checkpoint_wire', 'relay_final_checkpoint', 'relay_room_selection',
  'relay_operations',
];
const windowsRelayModules = [...sharedRelayModules, 'relay_status', 'windows_relay_archive_handles', 'windows_relay_checkpoint',
  'windows_relay_pair_export', 'windows_relay_recovery'];
// The installed Windows bootstrap is replaced by a signed installer, not by
// the legacy protocol 1 tar updater. Stage the complete Host deny-policy
// implementation without selecting an installed Relay launch policy.
const windowsDenyPolicyModules = ['relay_deny_policy', 'relay_deny_policy_reset', 'relay_deny_policy_commit',
  'relay_deny_policy_bootstrap'];
const windowsBootstrapFiles = {
  ...managerSourceFiles,
  ...Object.fromEntries([...windowsRelayModules, ...windowsDenyPolicyModules,
    'relay_capacity_records', 'relay_capacity_operator_plan'].map(name =>
    ['manager/pawtalk_manager/' + name + '.py', 'apps/manager/linux/pawtalk_manager/' + name + '.py'])),
};

const linuxRelayBundleFiles = {
  ...managerSourceFiles,
  ...Object.fromEntries([...sharedRelayModules, 'relay_checkpoint_operator', 'relay_status'].map(name =>
    ['manager/pawtalk_manager/' + name + '.py', 'apps/manager/linux/pawtalk_manager/' + name + '.py'])),
};
const linuxRelayBootstrapFiles = {
  ...linuxRelayBundleFiles,
  ...Object.fromEntries(['relay_deny_policy', 'relay_deny_policy_reset', 'relay_deny_policy_commit',
    'relay_deny_policy_bootstrap', 'relay_authority_lineage', 'relay_capacity_records',
    'relay_capacity_store'].map(name =>
    ['manager/pawtalk_manager/' + name + '.py', 'apps/manager/linux/pawtalk_manager/' + name + '.py'])),
};
// Staged B38 sources must match the signed Linux bundle's complete allowlist.
// Keep this layout separate from the legacy protocol 1 Manager archive.
const linuxRelayB38Modules = [
  ...sharedRelayModules, 'relay_checkpoint_operator', 'relay_status',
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
  'relay_community_disclosure_authority',
  'relay_community_disclosure_attestation',
  'relay_community_disclosure_runtime',
  'relay_community_disclosure_verify',
  'relay_community_disclosure_guard_live',
];
const linuxRelayB38Files = {
  ...managerSourceFiles,
  ...Object.fromEntries(linuxRelayB38Modules.map(name =>
    ['manager/pawtalk_manager/' + name + '.py', 'apps/manager/linux/pawtalk_manager/' + name + '.py'])),
};
const linuxRelayF7Files = {
  ...linuxRelayB38Files,
  ...Object.fromEntries([
    'relay_v2_budget_approval', 'relay_v2_budget_policy', 'relay_v2_budget_wire',
    'relay_v2_budget_migration', 'relay_v2_budget_broker_checkpoint',
  ].map(name => ['manager/pawtalk_manager/' + name + '.py',
    'apps/manager/linux/pawtalk_manager/' + name + '.py'])),
};

export async function stageManagerSource(root, destination, { windowsBootstrap = false, linuxRelayBundle = false,
  linuxRelayBootstrap = false, linuxRelayB38 = false, linuxRelayF7 = false } = {}) {
  if ([windowsBootstrap, linuxRelayBundle, linuxRelayBootstrap, linuxRelayB38, linuxRelayF7].filter(Boolean).length > 1) {
    throw new Error('Choose one Manager source layout');
  }
  const files = windowsBootstrap ? windowsBootstrapFiles : linuxRelayF7 ? linuxRelayF7Files :
    linuxRelayB38 ? linuxRelayB38Files :
    linuxRelayBootstrap ? linuxRelayBootstrapFiles :
    linuxRelayBundle ? linuxRelayBundleFiles : managerSourceFiles;
  for (const [installed, source] of Object.entries(files)) {
    const output = path.join(destination, installed);
    await mkdir(path.dirname(output), { recursive: true });
    await cp(path.join(root, source), output);
  }
}
