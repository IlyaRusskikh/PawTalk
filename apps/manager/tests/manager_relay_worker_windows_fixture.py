"""Synthetic native Windows counterpart for the isolated Go/Python bridge test."""

import errno
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))

from pawtalk_manager import config, controller, relay_host_worker, release

_PROJECT = 'pawtalk-012345abcdef'
_RELAY = 'a' * 64
_GENERATION = 'b' * 64
_ARTIFACT = 'c' * 64
_FIRST = dict(revision=1, operation='d' * 64, digest='e' * 64)
_NEXT = dict(revision=2, operation='f' * 64, digest='0' * 64)


def worker(root, manager, server, genesis=None, *, installed_snapshot=False, terminal=False):
    # Only this fixture trusts its synthetic installed package and temp root.
    config.secure = lambda _path: None
    controller.admin = lambda: True
    release.RELAY_RECOVERY_ARTIFACTS = {'compose': {}, 'windows': {_ARTIFACT: 2}}
    instance = controller.Controller(root, runtime=object())
    if installed_snapshot or not instance.state_file.exists():
        if installed_snapshot:
            installed = json.loads(instance.state_file.read_text(encoding='utf-8'))
            expected = dict(project=_PROJECT, volume=_PROJECT, windows={'sha256': _ARTIFACT})
            if terminal:
                expected['version'] = '0.1.0'
                expected['image'] = release.IMAGE + '@sha256:' + '1' * 64
            if installed != expected:
                raise ValueError('Invalid scoped fixture installation snapshot')
        else:
            instance.directory.mkdir(parents=True, exist_ok=True)
            installed = dict(project=_PROJECT, windows={'sha256': _ARTIFACT})
            config.save(instance.state_file, installed)
        with config.lock(instance.relay_recovery.lock_file, timeout=3):
            first = _FIRST if genesis is None else controller._relay_reset_head(json.loads(genesis))
            instance.relay_recovery._provision_locked(
                installed, _GENERATION, 2, first, allow_genesis=True, relay_id=_RELAY)
    live = relay_host_worker._process_liveness(relay_host_worker._windows_kernel(), int(manager), int(server))
    try:
        relay_host_worker._serve(instance, sys.stdin.buffer, sys.stdout.buffer, live)
    except (OSError, ValueError):
        return 1
    return 0


def checkpoint_fixture_setup():
    from pawtalk_manager import native, windows_relay_archive_handles, windows_relay_pair_export

    config.secure = lambda _path: None
    controller.admin = lambda: True
    native.admin = lambda: True
    native.secure = lambda _path: None
    release.RELAY_RECOVERY_ARTIFACTS = {'compose': {}, 'windows': {_ARTIFACT: 2}}
    # The integration fixture is owned by the running test account.
    windows_relay_archive_handles._protected_manager_acl = lambda *_args, **_kwargs: True
    windows_relay_pair_export.secure = lambda _path: None


def publish_retired_fixture(root, operation):
    from pawtalk_manager.windows_relay_pair_export import (
        publish_windows_relay_recovery_pair, verify_windows_relay_recovery_pair,
    )
    from pawtalk_manager.windows_relay_recovery import import_windows_relay_recovery_candidate

    checkpoint_fixture_setup()
    instance = controller.Controller(Path(root))
    original = instance.state_file.read_bytes()
    limits = dict(deadline=time.monotonic() + 15, attachment_limit=2, byte_limit=16 << 20, room_byte_limit=16 << 20)
    fence = lambda: config.lock(instance.directory / 'relay-supervisor.lock', timeout=0)
    receipt = publish_windows_relay_recovery_pair(instance, operation, stopped_window=fence, **limits)
    published = receipt.read_bytes()
    if (publish_windows_relay_recovery_pair(instance, operation, stopped_window=fence, **limits) != receipt
            or receipt.read_bytes() != published):
        raise ValueError('Retry replaced the published Relay recovery pair')
    with verify_windows_relay_recovery_pair(instance, operation, **limits):
        if json.loads(published)['checkpointOperation'] != operation:
            raise ValueError('Published pair does not name the captured checkpoint')
    imported = import_windows_relay_recovery_candidate(instance, operation, **limits)
    if imported['volume'] == _PROJECT or instance.state_file.read_bytes() != original:
        raise ValueError('Detached Relay recovery unexpectedly changed the installed volume')
    candidate = instance.runtime.data({'project': _PROJECT, 'volume': imported['volume']})
    if not (candidate / 'membership-v2.sqlite').is_file():
        raise ValueError('Detached room is missing captured Community data')
    return 0


def project_runtime_status_fixture(root):
    checkpoint_fixture_setup()
    instance = controller.Controller(Path(root))
    attestation = json.load(sys.stdin)
    overview = controller.read_windows_relay_overview(instance.directory, lambda: attestation)
    expected = {key: attestation['sample'][key] for key in ('observedAtMs', 'metrics')}
    if overview['hostState'] != 'checkpoint' or overview['runtimeObservation'] != expected:
        raise ValueError('Unable to project the exact runtime attestation')


def reset_generation_fixture(root_arg, fence):
    from pawtalk_manager.native import _inherited_recovery_fence

    checkpoint_fixture_setup()
    incoming, outgoing = sys.stdin.buffer, sys.stdout.buffer
    root, request = relay_host_worker._read_windows_plan_request(incoming)
    if str(root) != root_arg or not (root / 'windows-reset-worker-fixture-only').is_file():
        raise ValueError('Windows reset generation requires a disposable fixture')
    instance = controller.Controller(root)
    recovery = instance.relay_recovery

    def read():
        data = relay_host_worker._read_frame(incoming)
        if data is None:
            raise ValueError('Unexpected reset coordinator EOF')
        value = json.loads(data, object_pairs_hook=controller._unique_relay_socket_json_object)
        return None if value == {'operation': 'server-eof'} else value

    def write(value):
        relay_host_worker._write_frame(outgoing, json.dumps(value, separators=(',', ':')).encode())

    with _inherited_recovery_fence(instance.directory, fence) as stopped, recovery.reset_runtime_lease():
        with (config.lock(recovery.lock_file, timeout=0),
              relay_host_worker._windows_reset_offer_locked(instance, stopped, request) as (offer, witness)):
            write(offer)
            try:
                operation = instance._confirm_windows_relay_reset_locked(offer, witness, read())
            except controller.RelayResetProposalChanged:
                write({'operation': 'denied'})
                return
            try:
                recovery._read(operation['project'], operation['previousGeneration'], require_artifact=True,
                               relay_id=operation['previousRelayId'])
            except ValueError:
                pass
            else:
                raise ValueError('Previous authority remained available during the reset')
            write(operation)
        with config.lock(recovery.lock_file, timeout=5):
            bootstrap = read()
            binding = bootstrap['binding']
            prior = (bootstrap['previousRelayId'], bootstrap['previousGeneration'])
            target = (binding['relayId'], binding['generation'])
            head = controller._relay_reset_head(bootstrap['head'])
            retirement = bootstrap['retirementDigest']
            if (operation != instance._read_relay_reset_operation()
                    or not controller._relay_observation_matches(retirement, r'[a-f0-9]{64}')
                    or binding['project'] != operation['project']
                    or binding['runtimeId'] != offer['plan']['runtimeId']
                    or prior != (operation['previousRelayId'], operation['previousGeneration'])
                    or target != (operation['relayId'], operation['generation'])
                    or head != operation['head']
                    or bootstrap.get('restoreOperation') != operation.get('restoreOperation')):
                raise ValueError('Windows reset approval no longer matches the stopped room')
            instance._validate_relay_reset_locked(*prior, *target, operation, windows=True)

            def verify_retirement():
                write({'operation': 'verify-retirement'})
                if read() != {'retirementDigest': retirement}:
                    raise ValueError('Exact Windows payload retirement was not verified')

            verify_retirement()
        write({'operation': 'prepared'})
        recovery.drive_reset_worker(binding, *prior, head, bytes.fromhex(bootstrap['key']), bootstrap['nonce'], read, write,
                                    restore_operation=bootstrap.get('restoreOperation'),
                                    retirement_digest=retirement, verify_retirement=verify_retirement)
        with config.lock(recovery.lock_file, timeout=5):
            recovery._require_reset_worker_head_locked(binding['project'], *target, head)
            operation = instance._read_relay_reset_operation()
            _, _, receipt = instance._validate_relay_reset_locked(*prior, *target, operation, windows=True)
            if receipt is not None and receipt['phase'] == 'complete':
                config.save(instance.relay_restore_receipt, dict(receipt, phase='consumed'))
            controller.record_relay_reset_result(instance.directory, binding['project'], *target, head['operation'])
            instance.relay_reset_journal.unlink()
        write({'operation': 'completed'})


def _open_peer(name):
    deadline = time.monotonic() + 2
    while True:
        try:
            return open(name, 'r+b')
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.01)


def server():
    incoming = sys.stdin.buffer
    name = relay_host_worker._read_frame(incoming).decode()
    if not name.startswith(r'\\.\pipe\PawTalk.Relay.Host.'):
        raise ValueError('Not a fixture Relay pipe')
    initial = relay_host_worker._read_frame(incoming)
    secret, binding = initial[:32], json.loads(initial[32:])

    def call(operation, domain, *, valid=True, runtime_id=None, **fields):
        now = time.time_ns() // 1_000_000
        request_binding = binding if runtime_id is None else dict(binding, runtimeId=runtime_id)
        request = dict(request_binding, **fields, nonce='8' * 64, issuedAtMs=now, expiresAtMs=now + 4000)
        if operation == 'transition':
            first, second = fields['predecessor'], fields['successor']
            body = (fields['action'], str(first['revision']), first['operation'], first['digest'],
                    str(second['revision']), second['operation'], second['digest'])
        else:
            head = fields['head']
            body = (str(head['revision']), head['operation'], head['digest'])
        scope = controller._relay_host_binding_scope(request_binding, 'fixture')
        mac_fields = (*scope, request['nonce'], *body, str(now), str(now + 4000))
        request['mac'] = controller._relay_host_mac(secret, f'pawtalk-relay-host-{domain}-request-v1', mac_fields)
        with _open_peer(name) as channel:
            relay_host_worker._write_frame(channel, json.dumps({'operation': operation, 'request': request}).encode())
            try:
                answer = relay_host_worker._read_frame(channel)
            except OSError as error:
                # The Windows CRT maps ERROR_PIPE_NOT_CONNECTED to EINVAL.
                if valid or error.errno not in (errno.EINVAL, errno.EPIPE, errno.ECONNRESET):
                    raise
                answer = None
        if not valid:
            if answer is not None:
                raise ValueError('Rejected authority request produced a response')
            return
        expected = controller._relay_host_mac(secret, f'pawtalk-relay-host-{domain}-response-v1', mac_fields)
        if answer is None or json.loads(answer) != {'mac': expected}:
            raise ValueError(f'Expected authenticated {operation} response')

    call('observe', 'observation', head=_FIRST, valid=False)
    call('genesis', 'genesis', head=_FIRST)
    call('observe', 'observation', head=_FIRST)
    call('transition', 'transition', action='prepare', predecessor=_FIRST, successor=_NEXT)
    call('observe', 'observation', head=_FIRST, valid=False)
    call('transition', 'transition', action='finalize', predecessor=_FIRST, successor=_NEXT)
    call('observe', 'observation', head=_FIRST, valid=False)
    call('observe', 'observation', head=_NEXT, runtime_id='9' * 32, valid=False)
    call('observe', 'observation', head=_NEXT)
    return 0


if __name__ == '__main__':
    if sys.argv[1] == 'worker':
        raise SystemExit(worker(*sys.argv[2:]))
    if sys.argv[1] == 'worker-installed':
        raise SystemExit(worker(*sys.argv[2:], installed_snapshot=True))
    if sys.argv[1] == 'worker-installed-terminal':
        raise SystemExit(worker(*sys.argv[2:], installed_snapshot=True, terminal=True))
    if sys.argv[1] == '--capture-retire-room':
        checkpoint_fixture_setup()
        relay_host_worker._capture_retired_room(*sys.argv[2:], sys.stdin.buffer, sys.stdout.buffer)
        raise SystemExit(0)
    if sys.argv[1] == 'publish-retired-fixture':
        raise SystemExit(publish_retired_fixture(*sys.argv[2:]))
    if sys.argv[1] == 'runtime-projection-fixture':
        raise SystemExit(project_runtime_status_fixture(*sys.argv[2:]))
    if sys.argv[1] == 'reset-proposal-fixture':
        checkpoint_fixture_setup()
        try:
            relay_host_worker._inspect_reset_plan(*sys.argv[2:], sys.stdin.buffer, sys.stdout.buffer)
        except (OSError, ValueError, RuntimeError) as error:
            print(f'Windows reset proposal refused: {error}', file=sys.stderr, flush=True)
            raise SystemExit(1) from None
        raise SystemExit(0)
    if sys.argv[1] == 'reset-generation-fixture':
        reset_generation_fixture(*sys.argv[2:])
        raise SystemExit(0)
    if sys.argv[1:] == ['server']:
        raise SystemExit(server())
    if len(sys.argv) == 3 and sys.argv[1] == 'lease':
        config.secure = lambda _path: None
        directory = Path(sys.argv[2]) / 'var/lib/pawtalk-manager'
        with config.lock(directory / 'relay-supervisor.lock', timeout=0):
            raise SystemExit(0)
    raise SystemExit(1)
