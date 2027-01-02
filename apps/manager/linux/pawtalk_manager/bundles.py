"""Only verified Manager bundles may become executable; no tar links or traversal."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from .config import atomic, save
from .controller import checksum
from .release import (REPO, RELAY_DENY_POLICY_PROTOCOL, fetch, has_relay_deny_policy_evidence,
                      has_relay_recovery_evidence, has_relay_v2_budget_evidence,
                      read_relay_recovery_floor, semver)
from .platforms import WINDOWS, host, sync_directory, admin, protect, secure

FILES = {'manager/VERSION','manager/trust.json','manager/compose.server.yaml','manager/launcher','manager/pawtalkctl',
         'manager/pawtalk-update.service','manager/pawtalk-update.timer','manager/pawtalk-health.service','manager/pawtalk-health.timer',
         'LICENSE','THIRD_PARTY_NOTICES.md'}
MODULES = {'__init__','release','config','runtime','controller','preflight','bundles','cli','platforms','native','admission'}
FILES |= {'manager/pawtalk_manager/'+name+'.py' for name in MODULES}
LINUX_RELAY_MODULES = {
    'relay_checkpoint', 'relay_checkpoint_archive', 'relay_checkpoint_operator', 'relay_checkpoint_storage',
    'relay_checkpoint_wire', 'relay_final_checkpoint', 'relay_host_worker', 'relay_room_selection', 'relay_status',
}
LINUX_RELAY_LEGACY_FILES = FILES | {'manager/pawtalk_manager/'+name+'.py' for name in LINUX_RELAY_MODULES}
LINUX_RELAY_FILES = LINUX_RELAY_LEGACY_FILES | {'manager/pawtalk_manager/relay_operations.py'}
LINUX_RELAY_DENY_POLICY_MODULES = {'relay_deny_policy', 'relay_deny_policy_reset', 'relay_deny_policy_commit'}
LINUX_RELAY_DENY_POLICY_FILES = LINUX_RELAY_FILES | {
    'manager/pawtalk_manager/'+name+'.py' for name in LINUX_RELAY_DENY_POLICY_MODULES
}
LINUX_RELAY_BOOTSTRAP_LEGACY_MODULES = LINUX_RELAY_DENY_POLICY_MODULES | {'relay_deny_policy_bootstrap'}
LINUX_RELAY_BOOTSTRAP_MODULES = LINUX_RELAY_BOOTSTRAP_LEGACY_MODULES | {
    'relay_authority_lineage', 'relay_capacity_anchor', 'relay_capacity_command_journal',
    'relay_capacity_coordinator', 'relay_capacity_identity', 'relay_capacity_installed_identity',
    'relay_capacity_installed_observer', 'relay_capacity_live_f', 'relay_capacity_live_refresh',
    'relay_capacity_observation',
    'relay_capacity_proof', 'relay_capacity_records', 'relay_capacity_schema_journal',
    'relay_capacity_store', 'relay_capacity_wire'
}
LINUX_RELAY_BOOTSTRAP_FILES = LINUX_RELAY_FILES | {
    'manager/pawtalk_manager/'+name+'.py' for name in LINUX_RELAY_BOOTSTRAP_MODULES
}
LINUX_RELAY_OPERATOR_MODULES = LINUX_RELAY_BOOTSTRAP_MODULES | {
    'relay_capacity_operator_plan', 'relay_operator_launch_plan'
}
LINUX_RELAY_OPERATOR_FILES = LINUX_RELAY_FILES | {
    'manager/pawtalk_manager/'+name+'.py' for name in LINUX_RELAY_OPERATOR_MODULES
}
LINUX_RELAY_B38_MODULES = {
    'relay_community_disclosure_authority', 'relay_community_disclosure_attestation',
    'relay_community_disclosure_runtime', 'relay_community_disclosure_verify',
    'relay_community_disclosure_guard_live',
}
LINUX_RELAY_B38_FILES = LINUX_RELAY_OPERATOR_FILES | {
    'manager/pawtalk_manager/'+name+'.py' for name in LINUX_RELAY_B38_MODULES
}
LINUX_RELAY_F7_MODULES = {
    'relay_v2_budget_approval', 'relay_v2_budget_policy', 'relay_v2_budget_wire',
    'relay_v2_budget_migration', 'relay_v2_budget_broker_checkpoint',
}
LINUX_RELAY_F7_FILES = LINUX_RELAY_B38_FILES | {
    'manager/pawtalk_manager/'+name+'.py' for name in LINUX_RELAY_F7_MODULES
}


def has_linux_relay_modules(package=None):
    if package is None:
        package = Path(__file__).resolve().parent
    return all((package/f'{module}.py').is_file() for module in LINUX_RELAY_MODULES)


def has_required_linux_relay_modules(controller, package=None):
    """A retained v3 policy cannot run under a v1/v2 Relay Manager bundle."""
    if package is None:
        package = Path(__file__).resolve().parent
    package = Path(package)
    if not has_linux_relay_modules(package):
        return False
    # Once any independent disclosure record exists, a downgrade that omits
    # its verifier must not regain Relay authority from a restored volume.
    if any((controller.directory / name).exists() or (controller.directory / name).is_symlink()
           for name in ('relay-community-disclosure-authority.json',
                        'relay-community-disclosure-activated.json',
                        'relay-community-disclosure-migration.json')):
        if not all((package/f'{module}.py').is_file() for module in LINUX_RELAY_B38_MODULES):
            return False
    if has_relay_v2_budget_evidence(controller.directory):
        if not all((package/f'{module}.py').is_file() for module in LINUX_RELAY_F7_MODULES):
            return False
    floor = read_relay_recovery_floor(controller.directory)
    # Legacy signed layouts remain usable before EAR-23 activation. Once a
    # Host witness or capacity intent survives, an old package cannot regain
    # Relay authority by omitting the new verifier modules.
    lineage_evidence = any((controller.directory / name).exists() or
                           (controller.directory / name).is_symlink() for name in (
                               'relay-authority-witness-required', 'relay-capacity.key',
                               'relay-capacity-policy.journal', 'relay-capacity-head.journal',
                               'relay-capacity-authority-anchor.journal'))
    witness_root = controller.directory.parent / 'pawtalk-relay-authority-witness'
    lineage_evidence = lineage_evidence or witness_root.exists() or witness_root.is_symlink()
    capacity_roots = ('pawtalk-host-identity', 'pawtalk-relay-capacity-schema',
                      'pawtalk-relay-capacity-command', 'pawtalk-relay-capacity-witness')
    lineage_evidence = lineage_evidence or any((controller.directory.parent / name).exists() or
                                               (controller.directory.parent / name).is_symlink()
                                               for name in capacity_roots)
    if lineage_evidence:
        plan = controller.directory / 'relay-operator-plan.json'
        required = (LINUX_RELAY_OPERATOR_MODULES if
                    (plan.exists() or plan.is_symlink()) else
                    LINUX_RELAY_BOOTSTRAP_MODULES)
        return floor is not None and all((package/f'{module}.py').is_file() for module in
                                         {'relay_operations'} | required)
    if (has_relay_deny_policy_evidence(controller.directory)
            or floor is not None and floor['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL):
        return all((package/f'{module}.py').is_file() for module in
                   {'relay_operations'} | LINUX_RELAY_BOOTSTRAP_LEGACY_MODULES)
    return True


def linux_relay_state_present(controller):
    if has_relay_recovery_evidence(controller.directory):
        return True
    try:
        state = controller.state()
    except FileNotFoundError:
        return False
    if not isinstance(state, dict):
        raise ValueError('Invalid installed Server state')
    return state.get('relayRecoveryActivated', False) is not False or 'relayRoomRestoreOperation' in state


def unpack(file,destination):
    seen,total = set(),0
    allowed = FILES if WINDOWS else LINUX_RELAY_F7_FILES
    with tarfile.open(file,'r:gz') as contents:
        for item in contents:
            if item.name not in allowed or item.name in seen or not item.isfile() or not 0 <= item.size <= 4*1024*1024:
                raise ValueError('Unexpected/unsafe Manager archive entry')
            seen.add(item.name)
            total += item.size
            if total>32*1024*1024:
                raise ValueError('Manager archive expands beyond limit')
            output = Path(destination)/item.name
            output.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            secure(output.parent)
            with contents.extractfile(item) as source:
                atomic(output,source.read(),0o700 if item.name in ('manager/launcher','manager/pawtalkctl') else 0o600)
    layouts = (FILES,) if WINDOWS else (
        FILES, LINUX_RELAY_LEGACY_FILES, LINUX_RELAY_FILES,
        LINUX_RELAY_DENY_POLICY_FILES, LINUX_RELAY_BOOTSTRAP_FILES,
        LINUX_RELAY_OPERATOR_FILES, LINUX_RELAY_B38_FILES, LINUX_RELAY_F7_FILES)
    if seen not in layouts:
        raise ValueError('Incomplete Manager bundle')


def self_test(directory):
    script = Path(directory)/'manager/pawtalkctl'
    p = subprocess.run([sys.executable,'-B','-X','utf8','-I',str(script),'--self-test'],capture_output=True,timeout=15)
    if p.returncode or p.stdout.strip() != b'PawTalk manager protocol 1 OK':
        raise ValueError('Manager self-test failed')


def stage(root,manifest,keys,file=None,get=fetch):
    root = Path(root)
    versions = root/'opt/pawtalk-manager/versions'
    versions.mkdir(parents=True,exist_ok=True,mode=0o700)
    destination = versions/manifest['version']
    if destination.exists():
        marker = json.loads((destination/'verified.json').read_text())
        if marker.get('sha256') != manifest['sha256']:
            raise ValueError('Refusing to replace an existing Manager version')
        self_test(destination)
        return destination
    with tempfile.TemporaryDirectory(prefix='.manager-',dir=versions) as temporary:
        temporary = Path(temporary)
        secure(temporary)
        archive = temporary/'bundle.tar.gz'
        if file is None:
            url = f'https://github.com/{REPO}/releases/download/manager-v{manifest["version"]}/{manifest["bundle"]}'
            atomic(archive,get(url,manifest['size']))
        else:
            shutil.copyfile(file,archive)
        if archive.stat().st_size != manifest['size'] or checksum(archive) != manifest['sha256']:
            raise ValueError('Manager bundle hash/size mismatch')
        content = temporary/'content'
        content.mkdir(mode=0o700)
        secure(content)
        unpack(archive,content)
        if (content/'manager/VERSION').read_text().strip() != manifest['version']:
            raise ValueError('Manager version mismatch')
        new_keys = json.loads((content/'manager/trust.json').read_text())
        for component in ('server','manager'):
            if any(new_keys.get(component,{}).get(key) != value for key,value in keys[component].items()):
                raise ValueError('Trust-root removal/change requires explicit maintenance')
        launcher = root/'opt/pawtalk-manager/launcher'
        if launcher.exists() and launcher.read_bytes() != (content/'manager/launcher').read_bytes():
            raise ValueError('Stable launcher changes require explicit maintenance')
        self_test(content)
        receipt = dict(sha256=manifest['sha256'], version=manifest['version'])
        if not WINDOWS and has_linux_relay_modules(content/'manager/pawtalk_manager'):
            receipt['linuxRelay'] = True
        if not WINDOWS and all((content/'manager/pawtalk_manager'/f'{module}.py').is_file()
                               for module in LINUX_RELAY_DENY_POLICY_MODULES):
            receipt['linuxRelayPolicy'] = True
        if not WINDOWS and all((content/'manager/pawtalk_manager'/f'{module}.py').is_file()
                               for module in LINUX_RELAY_BOOTSTRAP_LEGACY_MODULES):
            receipt['linuxRelayDenyBootstrap'] = True
        if not WINDOWS and all((content/'manager/pawtalk_manager'/f'{module}.py').is_file()
                               for module in LINUX_RELAY_OPERATOR_MODULES):
            receipt['linuxRelayOperatorPlan'] = True
        save(content/'verified.json',receipt)
        if '_signed' not in manifest:
            raise ValueError('Verified Manager signature receipt required')
        atomic(content/'manager-manifest.json',manifest['_signed'].encode())
        shutil.copyfile(archive,content/'verified-bundle.tar.gz')
        os.chmod(content/'verified-bundle.tar.gz',0o600)
        secure(content)
        os.rename(content,destination)
    if WINDOWS and admin():
        protect(root)
    return destination


def switch(root,destination):
    agent = Path(root)/'opt/pawtalk-manager'
    destination = Path(destination).resolve()
    if destination.parent != (agent/'versions').resolve():
        raise ValueError('Unsafe controller directory')
    if WINDOWS:
        if (agent/'current.json').exists():
            atomic(agent/'previous.json',(agent/'current.json').read_bytes())
        save(agent/'current.json',dict(version=destination.name))
        return
    for pointer in ['previous','current']:
        file = agent/pointer
        if pointer == 'previous':
            current = agent/'current'
            if not current.is_symlink():
                continue
            target = os.readlink(current)
        else:
            target = 'versions/'+destination.name
        temporary = agent/('.'+pointer)
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(target)
        os.replace(temporary,file)
    sync_directory(agent)


def install_units(root,directory,config,no_systemd=False):
    root,directory = Path(root),Path(directory)
    if WINDOWS:
        for action in ['install-server','install-manager','start-manager']:
            if host(action,root).returncode:
                raise RuntimeError('Windows service setup failed')
        return
    for name in ['pawtalk-update.service','pawtalk-update.timer','pawtalk-health.service','pawtalk-health.timer']:
        atomic(root/'etc/systemd/system'/name,(directory/'manager'/name).read_bytes(),0o644)
    if no_systemd:
        return
    from .runtime import run
    run(['systemctl','daemon-reload'])
    run(['systemctl','enable','--now','pawtalk-health.timer'])
    enabled = any(config[k] == 'true' for k in ['PAWTALK_SERVER_AUTO_UPDATE','PAWTALK_MANAGER_AUTO_UPDATE'])
    run(['systemctl','enable' if enabled else 'disable','--now','pawtalk-update.timer'])


def activate(controller,manifest,keys,file=None,no_systemd=False):
    root = controller.root
    state,config = controller.state(),controller.config()
    if WINDOWS:
        from .native import manager_installer_field, queue_manager_installer
        field = manager_installer_field()
        if field in manifest or field == 'windowsTuiInstaller':
            return queue_manager_installer(controller,manifest)
        if has_relay_recovery_evidence(controller.directory):
            raise ValueError('Retained Relay state requires a verified Windows Manager installer')
    relay_state = not WINDOWS and linux_relay_state_present(controller)
    bridge_repair = relay_state and not has_required_linux_relay_modules(controller)
    if bridge_repair and semver(manifest['version']) <= semver(state['managerVersion']):
        raise ValueError('Relay Manager repair needs a newer signed expanded package or verified maintenance')
    if semver(manifest['version']) == semver(state['managerVersion']):
        receipt = root/'opt/pawtalk-manager/versions'/state['managerVersion']/'verified.json'
        if json.loads(receipt.read_text()).get('sha256') != manifest['sha256']:
            raise ValueError('Published Manager version was replaced; refusing changed bundle')
    if semver(manifest['version']) <= semver(state['managerVersion']):
        return False
    destination = stage(root,manifest,keys,file)
    if relay_state and not has_required_linux_relay_modules(controller, destination/'manager/pawtalk_manager'):
        raise ValueError('Installed DM Relay state requires a Manager package with Linux Relay support')
    # Compose comments/formatting changes do not cause a server restart.
    from .runtime import Runtime
    new_template = destination/'manager/compose.server.yaml'
    new_runtime = controller.runtime if WINDOWS else Runtime(new_template)
    before = json.loads(controller.runtime.compose(state,config,'config','--format','json'))
    after = json.loads(new_runtime.compose(state,config,'config','--format','json'))
    # Compose includes its source filename in labels on some versions; service
    # config itself is otherwise deterministic. Normal config output omits those labels.
    if before != after:
        if bridge_repair:
            raise ValueError('Repair through the bridge cannot change the running Server configuration')
        controller.require_compatible_server(state)
    entry = controller.transaction(state,config,'manager-update')
    try:
        if before != after:
            controller.backup(entry,resume=False)
            entry['phase'] = 'applying'
            save(controller.journal,entry)
            atomic(controller.template,new_template.read_bytes())
            controller.runtime.start(state,config)
            controller.runtime.healthy(state,config,state['identity'])
        else:
            atomic(controller.template,new_template.read_bytes())
        install_units(root,destination,config,no_systemd)
        switch(root,destination)
        save(controller.state_file,{**state,'managerVersion':manifest['version']})
        # Trust additions are authenticated by the previous Manager trust root.
        atomic(controller.etc/'trust.json',(destination/'manager/trust.json').read_bytes())
        controller.finish()
        controller.prune()
    except Exception:
        controller.recover()
        raise
    return True
