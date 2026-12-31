"""Private local Windows host-authority worker, started by the native Manager."""

import ctypes
from contextlib import contextmanager
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pawtalk_manager.config import lock, remove, save
from pawtalk_manager.controller import (
    Controller, RelayResetProposalChanged, _RELAY_HOST_SOCKET_LIMIT, _relay_authority_head, _relay_host_binding_scope,
    _relay_observation_matches, _relay_reset_head, _remaining_relay_host_window, read_windows_relay_overview, record_relay_reset_result,
    _require_relay_host_secret, _reject_relay_socket_json_constant, _unique_relay_socket_json_object,
    read_relay_reset_result, read_relay_reset_result_by_id,
)
from pawtalk_manager.platforms import secure

from pawtalk_manager.release import (FLOOR_FILE, RELAY_DENY_POLICY_PROTOCOL, RELAY_PREACCEPT_PROTOCOL,
                                     RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL,
                                     _read_relay_file, _read_relay_record,
                                     has_relay_deny_policy_evidence, has_relay_native_host_evidence,
                                     loads, read_relay_installation, read_relay_recovery_floor,
                                     require_relay_recovery_artifact, verify_snapshot)

_PLAN_SCHEMA = 'pawtalk-windows-relay-plan-v1'
_OBSERVATION_PLAN_SCHEMA = 'pawtalk-windows-relay-plan-v2'
_RUNTIME_PLAN_SCHEMA = 'pawtalk-windows-relay-plan-v3'
_PLAN_LIMIT = 4096
_CALL_LIMIT_MS = 5000
_WORKER_FRAME_LIMIT = _RELAY_HOST_SOCKET_LIMIT + 8
_WINDOWS_RECOVERY_LIMITS = dict(attachment_limit=4096, byte_limit=64 * 1024**3, room_byte_limit=64 * 1024**3)
_WINDOWS_MIGRATION_MARKERS = {
    3: ('preaccept', 'relay-preaccept-migration-v1.json'),
    4: ('decision', 'relay-decision-migration-v1.json'),
    5: ('successor-prekey', 'relay-successor-prekey-migration-v1.json'),
}


def _read_frame(stream):
    header = stream.read(4)
    if not header:
        return None
    if len(header) != 4:
        raise ValueError('Incomplete Relay worker frame')
    length = int.from_bytes(header, 'big')
    if not 1 <= length <= _WORKER_FRAME_LIMIT:
        raise ValueError('Invalid Relay worker frame length')
    body = stream.read(length)
    if len(body) != length:
        raise ValueError('Incomplete Relay worker frame body')
    return body


def _write_frame(stream, body):
    stream.write(len(body).to_bytes(4, 'big') + body)
    stream.flush()


def _windows_kernel():
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.GetProcessId.argtypes = (wintypes.HANDLE,)
    kernel.GetProcessId.restype = wintypes.DWORD
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.SetHandleInformation.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD)
    kernel.SetHandleInformation.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    return kernel


def _local_system(kernel):
    security = ctypes.WinDLL('advapi32', use_last_error=True)
    security.OpenProcessToken.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
    security.GetTokenInformation.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                             wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
    security.IsWellKnownSid.argtypes = (ctypes.c_void_p, ctypes.c_int)
    token = wintypes.HANDLE()
    if not security.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
        return False
    try:
        needed = wintypes.DWORD()
        security.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))  # TokenUser
        if not 0 < needed.value <= 1024:
            return False
        buffer = ctypes.create_string_buffer(needed.value)
        if not security.GetTokenInformation(token, 1, buffer, needed, ctypes.byref(needed)):
            return False
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        return bool(sid and security.IsWellKnownSid(sid, 22))  # WinLocalSystemSid
    finally:
        kernel.CloseHandle(token)


def _process_liveness(kernel, manager, server):
    manager_pid, server_pid = kernel.GetProcessId(manager), kernel.GetProcessId(server)
    if not manager_pid or not server_pid or manager_pid == server_pid:
        raise ValueError('Invalid pinned Relay worker processes')
    for handle in (manager, server):
        if not kernel.SetHandleInformation(handle, 1, 0):  # HANDLE_FLAG_INHERIT
            raise ValueError('Unable to protect Relay worker process handles')

    def require_live():
        for handle in (manager, server):
            if kernel.WaitForSingleObject(handle, 0) != 258:  # WAIT_TIMEOUT
                raise ValueError('Relay worker launch has exited')

    require_live()
    return require_live


def _inherited_supervisor_liveness(kernel, handle_arg, expected_image):
    if not isinstance(handle_arg, str) or not re.fullmatch(r'[1-9][0-9]{0,19}', handle_arg):
        raise ValueError('Invalid inherited Windows Relay supervisor handle')
    handle = int(handle_arg)
    if handle > sys.maxsize or not isinstance(expected_image, str) or not Path(expected_image).is_absolute():
        raise ValueError('Invalid Windows Relay supervisor')
    kernel.GetHandleInformation.argtypes = (wintypes.HANDLE, wintypes.LPDWORD)
    kernel.GetHandleInformation.restype = wintypes.BOOL
    kernel.QueryFullProcessImageNameW.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, wintypes.LPDWORD)
    kernel.QueryFullProcessImageNameW.restype = wintypes.BOOL
    attributes = wintypes.DWORD()
    image = ctypes.create_unicode_buffer(32768)
    length = wintypes.DWORD(len(image))
    if (not kernel.GetHandleInformation(handle, ctypes.byref(attributes)) or not attributes.value & 1
            or kernel.GetProcessId(handle) != os.getppid()
            or not kernel.QueryFullProcessImageNameW(handle, 0, image, ctypes.byref(length))
            or os.path.normcase(image.value) != os.path.normcase(expected_image)
            or not kernel.SetHandleInformation(handle, 1, 0)):
        raise ValueError('Unexpected Windows Relay supervisor process')

    def require_live():
        if kernel.WaitForSingleObject(handle, 0) != 258:  # WAIT_TIMEOUT
            raise ValueError('Windows Relay supervisor has exited')

    require_live()
    return require_live


def _serve(controller, incoming, outgoing, require_live):
    controller.relay_recovery._require_admin()
    initial = _read_frame(incoming)
    if initial is None:
        return
    secret, scope = initial[:32], initial[32:]
    _require_relay_host_secret(secret, 'worker')
    binding = json.loads(scope.decode('utf-8'), object_pairs_hook=_unique_relay_socket_json_object,
                         parse_constant=_reject_relay_socket_json_constant)
    project, relay_id, generation, _ = _relay_host_binding_scope(binding, 'worker')
    with lock(controller.directory / 'relay-supervisor.lock', timeout=0):
        with lock(controller.relay_recovery.lock_file, timeout=5):
            require_live()
            state, authority = controller._qualified_relay_authority_locked(relay_id=relay_id)
            if state['project'] != project or authority['generation'] != generation or authority.get('relayId') != relay_id:
                raise ValueError('Relay worker does not match the installed authority')
        require_live()
        _write_frame(outgoing, b'ready')
        while (frame := _read_frame(incoming)) is not None:
            require_live()
            if len(frame) <= 8:
                raise ValueError('Invalid Relay worker request frame')
            expires = int.from_bytes(frame[:8], 'big')
            remaining = expires - time.time_ns() // 1_000_000
            if not 0 < remaining <= _CALL_LIMIT_MS:
                _write_frame(outgoing, b'')
                continue
            deadline = time.monotonic() + remaining / 1000
            try:
                response = controller.relay_recovery.handle_runtime_request(frame[8:], binding, secret, deadline, require_live)
            except (OSError, ValueError, RecursionError):
                response = b''
            require_live()
            _write_frame(outgoing, response)


def _read_windows_plan_request(incoming, *, terminal=False, observation=False):
    raw = _read_frame(incoming)
    if raw is None or len(raw) > _PLAN_LIMIT or (terminal and incoming.read(1)):
        raise ValueError('Invalid Windows Relay plan request frame')
    request = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_relay_socket_json_object,
                         parse_constant=_reject_relay_socket_json_constant)
    fields = {'schema', 'nonce', 'root', 'runtimeId'}
    if (not isinstance(request, dict) or set(request) != fields
            or not all(isinstance(request[key], str) for key in fields)
            or request['schema'] not in ((_PLAN_SCHEMA, _OBSERVATION_PLAN_SCHEMA, _RUNTIME_PLAN_SCHEMA) if observation else (_PLAN_SCHEMA,))
            or any(not re.fullmatch(r'[a-f0-9]{32}', request[key]) or request[key] == '0'*32
                   for key in ('nonce', 'runtimeId')) or request['nonce'] == request['runtimeId']):
        raise ValueError('Invalid Windows Relay plan request')
    root = Path(request['root'])
    if not root.is_absolute() or root.resolve() != root:
        raise ValueError('Invalid Windows Relay installation root')
    return root, request


def _windows_installed_plan_locked(controller, request, state, authority, *, mark=None):
    if mark is not None:
        mark('FILES_SCOPE')
    relay_id = authority.get('relayId')
    identity = state.get('identity')
    if relay_id is None or not isinstance(identity, str) or not re.fullmatch(r'[a-f0-9]{64}', identity):
        raise ValueError('Windows Relay requires initialized installed authority')
    installed = _read_relay_file(controller.state_file, 4 * 1024 * 1024, 'installed Windows Server state')
    if installed is None or loads(installed.decode('utf-8')) != state:
        raise ValueError('Windows Relay installed state changed')
    hashes = _qualify_windows_relay_files(controller, state, mark=mark)
    return {
        **request, 'root': str(controller.root), 'project': state['project'], 'relayId': relay_id, 'generation': authority['generation'],
        'genesis': authority['committed']['operation'] if authority.get('genesisAvailable') is True else '',
        'version': state['version'], 'volume': state['volume'], 'archiveSHA256': state['windows']['sha256'],
        'serverSHA256': hashes['pawtalk-server.exe'], 'livekitSHA256': hashes['livekit-server.exe'],
        'installedSHA256': hashlib.sha256(installed).hexdigest(),
    }


def _write_windows_plan(outgoing, response):
    body = json.dumps(response, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    if len(body) > _PLAN_LIMIT:
        raise ValueError('Windows Relay plan exceeds the frame limit')
    _write_frame(outgoing, body)


def _windows_migration_marker_locked(controller, state, floor, authority):
    """Read only the retained intent for the exact stopped protocol transition."""
    pending = authority.get('pending')
    protocol = floor['minimumProtocol']
    # A retained marker may precede PREPARE, or survive FINALIZE. At v4 the
    # completed pre-accept marker can coexist with a new decision intent.
    candidates = (protocol,) if pending is not None else (protocol, protocol - 1)
    for source_protocol in candidates:
        expected = _WINDOWS_MIGRATION_MARKERS.get(source_protocol)
        if expected is None:
            continue
        kind, filename = expected
        marker = _read_relay_record(controller.directory / filename, _PLAN_LIMIT,
                                    'Windows Relay migration marker')
        if marker is None:
            continue
        head_fields = {'revision', 'operation', 'digest'}
        if (set(marker) != {'schema', 'kind', 'project', 'relayId', 'generation', 'imageSha256',
                            'predecessor', 'successor', 'policyDigest', 'mac'}
                or type(marker['schema']) is not int or marker['schema'] != 1
                or marker['kind'] != kind or marker['project'] != state['project']
                or marker['relayId'] != authority['relayId']
                or marker['generation'] != authority['generation']
                or any(not isinstance(marker[field], str)
                       or re.fullmatch(r'[a-f0-9]{64}', marker[field]) is None
                       for field in ('imageSha256', 'policyDigest', 'mac'))
                or not isinstance(marker['predecessor'], dict)
                or not isinstance(marker['successor'], dict)
                or set(marker['predecessor']) != head_fields
                or set(marker['successor']) != head_fields):
            raise ValueError('Invalid Windows Relay migration marker')
        prior = _relay_authority_head(marker['predecessor'])
        after = _relay_authority_head(marker['successor'])
        if (after['revision'] != prior['revision'] + 1
                or after['operation'] == prior['operation']
                or (pending is not None and (authority['committed'] != prior or pending != after))
                or (pending is None and authority['committed'] not in (prior, after))
                or (pending is None and authority['committed'] == prior and protocol != source_protocol)
                or (pending is None and authority['committed'] == after and protocol != source_protocol + 1)):
            raise ValueError('Windows Relay migration marker does not match Host authority')
        return marker
    raise ValueError('Windows Relay migration marker is unavailable')


def _inspect_plan(incoming, outgoing, *, migration=False):
    # Only a fixed stage reaches the parent. Never expose the protected floor,
    # installation paths, credentials or exception text on this pipe.
    stage = 'REQUEST'
    def mark_files(value):
        nonlocal stage
        stage = value
    try:
        root, request = _read_windows_plan_request(incoming, terminal=True, observation=True)
        stage = 'LOCK'
        controller = Controller(root)
        with lock(controller.relay_recovery.lock_file, timeout=5):
            stage = 'AUTHORITY'
            if _read_relay_record(controller.journal, 256 * 1024, 'Windows Manager transaction') is not None:
                raise ValueError('Complete the Windows Manager transaction before qualifying Relay')
            native = has_relay_native_host_evidence(controller.directory)
            if native:
                if request['schema'] not in (_OBSERVATION_PLAN_SCHEMA, _RUNTIME_PLAN_SCHEMA):
                    raise ValueError('Native Host authority requires observation plan v2')
                if controller._read_relay_reset_operation() is not None:
                    raise ValueError('Complete the pending Relay generation reset before inspection')
                state = read_relay_installation(controller.directory)
                floor = read_relay_recovery_floor(controller.directory)
                if (not isinstance(state, dict) or floor is None or floor['schema'] != 2
                        or floor['project'] != state.get('project')):
                    raise ValueError('Native Host authority does not match the installation')
                require_relay_recovery_artifact(floor, state, windows=True)
                authority = floor['authority']
                if authority.get('quarantined') or authority.get('reset'):
                    raise ValueError('Native Host authority is not clean')
                if migration:
                    if request['schema'] != _RUNTIME_PLAN_SCHEMA:
                        raise ValueError('Windows Relay migration requires runtime plan v3')
                    migration_marker = _windows_migration_marker_locked(controller, state, floor, authority)
                elif authority.get('pending') is not None:
                    raise ValueError('Native Host authority is not clean')
            else:
                if migration:
                    raise ValueError('Windows Relay migration requires native Host authority')
                # The legacy Community launcher stays closed during native
                # cutover, but a promoted v3 floor must validate its deny
                # policy before this plan can be handed to the Host.
                state, authority = controller._qualified_relay_authority_locked(closed_launch=True)
            stage = 'FILES'
            response = _windows_installed_plan_locked(controller, request, state, authority, mark=mark_files)
            if migration and response['serverSHA256'] != migration_marker['imageSha256']:
                raise ValueError('Windows Relay migration marker selects another Server image')
            if request['schema'] in (_OBSERVATION_PLAN_SCHEMA, _RUNTIME_PLAN_SCHEMA):
                stage = 'FLOOR'
                raw = _read_relay_file(controller.directory / FLOOR_FILE, 4096, 'Relay recovery floor')
                if raw is None:
                    raise ValueError('Relay recovery floor disappeared during inspection')
                response.update(authorityMode='native' if native else 'legacy', floorSHA256=hashlib.sha256(raw).hexdigest())
            if request['schema'] == _RUNTIME_PLAN_SCHEMA:
                # Bind the validated settings to the exact protected file. A
                # concurrent replacement between parse and hash closes this
                # response instead of mixing two configurations.
                config_path = controller.etc / 'config.env'
                before = _read_relay_file(config_path, 4096, 'Windows Manager configuration')
                if before is None:
                    raise ValueError('Windows Manager configuration is unavailable')
                config = controller.config()
                after = _read_relay_file(config_path, 4096, 'Windows Manager configuration')
                if before != after:
                    raise ValueError('Windows Manager configuration changed during inspection')
                response.update(configSHA256=hashlib.sha256(before).hexdigest(),
                                publicIP=config['PAWTALK_PUBLIC_IP'], port=config['PAWTALK_PORT'],
                                chatMaxMB=config['PAWTALK_CHAT_MAX_MB'], updateProxy=config['PAWTALK_UPDATE_PROXY'])
            stage = 'RESPONSE'
            _write_windows_plan(outgoing, response)
    except Exception:
        sys.stderr.write('PAWTALK_RELAY_PLAN_STAGE=' + stage + '\n')
        raise


def _inspect_reset_plan(root_arg, fence, incoming, outgoing):
    from pawtalk_manager.native import _inherited_recovery_fence

    root, request = _read_windows_plan_request(incoming)
    if str(root) != root_arg or request['root'] != str(root):
        raise ValueError('Windows Relay reset plan does not match the installation root')
    controller = Controller(root)
    controller.relay_recovery._require_admin()
    with _inherited_recovery_fence(controller.directory, fence) as stopped:
        floor = read_relay_recovery_floor(controller.directory)
        protected = floor is not None and (floor['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL or
                                            has_relay_deny_policy_evidence(controller.directory))
        if protected:
            # The native Host independently locks operation.lock and verifies
            # F, policy, installed image and room before answering. Keeping
            # this read-only inspector's lock while waiting for its answer
            # deadlocks that exact qualification. The stopped fence remains
            # held; all pinned offer inputs are reopened by the native Host.
            with lock(controller.relay_recovery.lock_file, timeout=0):
                with _windows_protected_reset_offer_locked(controller, stopped, request) as (offer, _):
                    _write_windows_plan(outgoing, offer)
            if _read_frame(incoming) != b'qualified' or incoming.read(1):
                raise ValueError('Native Windows Relay reset plan qualification failed')
        else:
            with lock(controller.relay_recovery.lock_file, timeout=0):
                with _windows_reset_offer_locked(controller, stopped, request) as (offer, _):
                    _write_windows_plan(outgoing, offer)
                    if _read_frame(incoming) != b'qualified' or incoming.read(1):
                        raise ValueError('Native Windows Relay reset plan qualification failed')


@contextmanager
def _windows_protected_reset_offer_locked(controller, stopped, request):
    """Read-only plan. The native Host must verify F and policy independently."""
    from pawtalk_manager.native import _pin_candidate_directory, _windows_file_information

    if not has_relay_native_host_evidence(controller.directory):
        raise ValueError('Protected Windows reset needs the native Host witness')
    installed = _read_relay_file(controller.state_file, 4 * 1024 * 1024, 'installed Windows Server state')
    state = loads(installed.decode('utf-8')) if installed is not None else None
    floor = read_relay_recovery_floor(controller.directory)
    if (not isinstance(state, dict) or floor is None or floor['schema'] != 2 or
            floor['minimumProtocol'] not in (RELAY_DENY_POLICY_PROTOCOL, RELAY_PREACCEPT_PROTOCOL,
                                             RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL) or floor['project'] != state.get('project') or
            controller.journal.exists()):
        raise ValueError('Protected Windows reset has no exact stopped proposal')
    authority = floor['authority']
    if (authority.get('quarantined') is not True or authority.get('pending') is not None or
            authority.get('reset') is not None or authority.get('genesisAvailable') is not None or
            not _relay_observation_matches(authority.get('relayId'), r'[a-f0-9]{64}') or
            not _relay_observation_matches(authority.get('generation'), r'[a-f0-9]{64}')):
        raise ValueError('Protected Windows reset requires clean quarantine')
    previous_head = _relay_authority_head(authority['committed'])
    protocol = floor['minimumProtocol']
    require_relay_recovery_artifact(floor, state, windows=True)
    room = controller.runtime.data(state)
    restore = state.get('relayRoomRestoreOperation', '')
    if (state['volume'] == state['project']) != (restore == ''):
        raise ValueError('Protected Windows reset room selection changed')
    info = _windows_file_information(_windows_kernel(), stopped)
    fence_identity = {'volumeSerial': f'{info.serial:08x}', 'fileIndex': f'{info.indexHigh:08x}{info.indexLow:08x}'}
    with _pin_candidate_directory(room) as identity:
        plan = _windows_installed_plan_locked(controller, request, state, authority)
        witness = {'fence': fence_identity, 'room': identity, 'installed': plan['installedSHA256'], 'server': plan['serverSHA256']}
        # This marker is only a transport correlation token. The native Host
        # computes the operator proposal from its authenticated F and policy.
        correlation = {'plan': plan, 'witness': witness, 'restore': restore}
        if protocol > RELAY_DENY_POLICY_PROTOCOL:
            correlation.update(resetProtocol=protocol, previousHead=previous_head)
        marker = hashlib.sha256(json.dumps(correlation,
                                            sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        operation = controller._read_relay_reset_operation()
        if _windows_completed_protected_reset(controller.directory, operation, state, authority):
            # This is solely read-only candidate selection. Native Host must
            # revalidate the terminal result, archive the exact old metadata,
            # and create a new durable decision under operation.lock.
            operation = None
        mode = 'new'
        if operation is not None:
            expected = {'schema', 'project', 'image', 'volume', 'previousRelayId', 'previousGeneration',
                        'relayId', 'generation', 'head', 'resume', 'windowsConsent'}
            if protocol > RELAY_DENY_POLICY_PROTOCOL:
                expected.update(('resetProtocol', 'previousHead'))
            if restore:
                expected.add('restoreOperation')
            consent = operation.get('windowsConsent') if type(operation) is dict else None
            if (type(operation) is not dict or operation.keys() != expected or
                    type(consent) is not dict or consent.keys() != {'proposal', 'witness'} or
                    consent['witness'] != witness or not _relay_observation_matches(consent['proposal'], r'[a-f0-9]{64}') or
                    operation['schema'] != (1 if protocol == RELAY_DENY_POLICY_PROTOCOL else 2) or
                    (protocol > RELAY_DENY_POLICY_PROTOCOL and
                     (operation.get('resetProtocol') != protocol or operation.get('previousHead') != previous_head)) or
                    operation['resume'] is not False or
                    operation['project'] != state['project'] or operation['volume'] != state['volume'] or
                    operation['image'] != state['image'] or operation['previousRelayId'] != authority['relayId'] or
                    operation['previousGeneration'] != authority['generation'] or
                    operation['relayId'] != authority['relayId'] or
                    operation.get('restoreOperation', '') != restore or
                    not _relay_observation_matches(operation['generation'], r'[a-f0-9]{64}') or
                    operation['generation'] == authority['generation'] or
                    _relay_reset_head(operation['head'])['revision'] != 1):
                raise ValueError('Protected Windows reset consent changed')
            marker, mode = consent['proposal'], 'resume'
        offer = {'proposal': marker, 'mode': mode, 'previousGeneration': authority['generation'],
                 'plan': plan, 'room': identity, 'restoreOperation': restore}
        if protocol > RELAY_DENY_POLICY_PROTOCOL:
            offer.update(resetProtocol=protocol, previousHead=previous_head)
        yield offer, witness


def _windows_completed_protected_reset(directory, operation, state, authority):
    if operation is None:
        return False
    if type(operation) is not dict or type(state) is not dict or type(authority) is not dict:
        return False
    consent = operation.get('windowsConsent')
    head = operation.get('head')
    expected = {'schema', 'project', 'image', 'volume', 'previousRelayId', 'previousGeneration',
                'relayId', 'generation', 'head', 'resume', 'windowsConsent'}
    if 'restoreOperation' in operation:
        expected.add('restoreOperation')
    witness = consent.get('witness') if type(consent) is dict else None
    fence = witness.get('fence') if type(witness) is dict else None
    room = witness.get('room') if type(witness) is dict else None
    protocol = operation.get('resetProtocol', RELAY_DENY_POLICY_PROTOCOL)
    if type(protocol) is not int or protocol not in (RELAY_DENY_POLICY_PROTOCOL, RELAY_PREACCEPT_PROTOCOL,
                                                    RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL):
        return False
    if protocol > RELAY_DENY_POLICY_PROTOCOL:
        expected.update(('resetProtocol', 'previousHead'))
    if (operation.keys() != expected or operation.get('schema') != (1 if protocol == RELAY_DENY_POLICY_PROTOCOL else 2) or
            type(consent) is not dict or consent.keys() != {'proposal', 'witness'} or
            not _relay_observation_matches(consent['proposal'], r'[a-f0-9]{64}') or
            type(witness) is not dict or witness.keys() != {'fence', 'room', 'installed', 'server'} or
            type(fence) is not dict or fence.keys() != {'volumeSerial', 'fileIndex'} or
            type(room) is not dict or room.keys() != {'volumeSerial', 'fileIndex'} or
            any(not _relay_observation_matches(witness[key], r'[a-f0-9]{64}') for key in ('installed', 'server')) or
            any(not _relay_observation_matches(item['volumeSerial'], r'[a-f0-9]{8}') or
                    not _relay_observation_matches(item['fileIndex'], r'[a-f0-9]{16}') for item in (fence, room)) or
            type(head) is not dict or
            not isinstance(operation.get('image'), str) or not isinstance(operation.get('volume'), str) or
            operation.get('previousRelayId') != authority.get('relayId') or
            not _relay_observation_matches(operation.get('previousGeneration'), r'[a-f0-9]{64}') or
            operation.get('project') != state.get('project') or
            operation.get('relayId') != authority.get('relayId') or
            operation.get('generation') != authority.get('generation') or
            operation.get('previousGeneration') == operation.get('generation') or
            operation.get('resume') is not False):
        return False
    try:
        operation_id = _relay_reset_head(head)['operation']
        if protocol > RELAY_DENY_POLICY_PROTOCOL and _relay_authority_head(
                operation['previousHead'])['operation'] == operation_id:
            return False
        archived_path = Path(directory) / ('relay-reset-result-' + operation_id + '.json')
        if not archived_path.is_file():
            return False
        current = read_relay_reset_result(directory)
        archived = read_relay_reset_result_by_id(directory, operation_id)
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return (current is not None and current == archived and
            current['project'] == state['project'] and
            current['relayId'] == authority['relayId'] and
            current['generation'] == authority['generation'] and
            current['operationId'] == operation_id)


@contextmanager
def _windows_reset_offer_locked(controller, stopped, request):
    from pawtalk_manager.native import _pin_candidate_directory, _windows_file_information

    installed = _read_relay_file(controller.state_file, 4 * 1024 * 1024, 'installed Windows Server state')
    state = loads(installed.decode('utf-8')) if installed is not None else None
    floor = read_relay_recovery_floor(controller.directory)
    if not isinstance(state, dict) or floor is None or floor['schema'] != 2:
        raise ValueError('Missing Windows Relay installation or recovery authority')
    # This worker still speaks the legacy reset/observe exchange. A protected
    # deny-policy reset must stage and publish the exact Host rows through the
    # v3 page/commit exchange before a new Server generation can become live.
    # Refuse before publishing an offer or recording operator consent.
    _require_legacy_windows_reset_protocol(controller.directory, floor)
    authority = floor['authority']
    room = controller.runtime.data(state)
    restore = state.get('relayRoomRestoreOperation', '')
    if (state['volume'] == state['project']) != (restore == ''):
        raise ValueError('Windows Relay reset requires the original room or an exact selected recovery volume')
    info = _windows_file_information(_windows_kernel(), stopped)
    fence_identity = {'volumeSerial': f'{info.serial:08x}', 'fileIndex': f'{info.indexHigh:08x}{info.indexLow:08x}'}
    with _pin_candidate_directory(room) as identity:
        plan = _windows_installed_plan_locked(controller, request, state, authority)
        witness = {'fence': fence_identity, 'room': identity, 'installed': plan['installedSHA256'], 'server': plan['serverSHA256']}
        proposal, _ = controller._relay_reset_proposal_locked(lambda: witness, windows=True)
        yield {**proposal, 'plan': plan, 'room': identity, 'restoreOperation': restore}, witness


def _require_legacy_windows_reset_protocol(directory, floor):
    if (type(floor) is not dict or type(floor.get('minimumProtocol')) is not int
            or floor['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL
            or has_relay_deny_policy_evidence(directory)):
        raise ValueError('Protected Windows Relay reset requires the deny-policy worker')


def _drive_reset_worker(root_arg, fence, incoming, outgoing, require_supervisor):
    from pawtalk_manager.native import _inherited_recovery_fence

    root, request = _read_windows_plan_request(incoming)
    if str(root) != root_arg or request['root'] != str(root):
        raise ValueError('Windows Relay reset does not match the installation root')
    instance = Controller(root)
    recovery = instance.relay_recovery
    recovery._require_admin()
    require_supervisor()

    def read():
        data = _read_frame(incoming)
        if data is None:
            raise ValueError('Unexpected reset coordinator EOF')
        value = json.loads(data.decode('utf-8'), object_pairs_hook=_unique_relay_socket_json_object,
                           parse_constant=_reject_relay_socket_json_constant)
        return None if value == {'operation': 'server-eof'} else value

    def write(value):
        _write_frame(outgoing, json.dumps(value, separators=(',', ':')).encode())

    with _inherited_recovery_fence(instance.directory, fence) as stopped, recovery.reset_runtime_lease():
        if not _windows_kernel().SetHandleInformation(stopped, 1, 0):  # HANDLE_FLAG_INHERIT
            raise ValueError('Unable to protect the stopped Windows Relay reset fence')
        with (lock(recovery.lock_file, timeout=0),
              _windows_reset_offer_locked(instance, stopped, request) as (offer, witness)):
            write(offer)
            decision = read()
            require_supervisor()
            try:
                operation = instance._confirm_windows_relay_reset_locked(offer, witness, decision)
            except RelayResetProposalChanged:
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
        bootstrap = read()
        with lock(recovery.lock_file, timeout=5):
            fields = {'binding', 'head', 'key', 'nonce', 'previousGeneration', 'previousRelayId', 'retirementDigest'}
            if operation.get('restoreOperation') is not None:
                fields.add('restoreOperation')
            if (type(bootstrap) is not dict or bootstrap.keys() != fields
                    or not _relay_observation_matches(bootstrap['key'], r'[a-f0-9]{64}')):
                raise ValueError('Invalid stopped Windows reset bootstrap')
            binding = bootstrap['binding']
            _relay_host_binding_scope(binding, 'Windows reset')
            prior = (bootstrap['previousRelayId'], bootstrap['previousGeneration'])
            target = (binding['relayId'], binding['generation'])
            head = _relay_reset_head(bootstrap['head'])
            retirement = bootstrap['retirementDigest']
            if (operation != instance._read_relay_reset_operation()
                    or not _relay_observation_matches(retirement, r'[a-f0-9]{64}')
                    or binding['project'] != operation['project']
                    or binding['runtimeId'] != offer['plan']['runtimeId']
                    or prior != (operation['previousRelayId'], operation['previousGeneration'])
                    or target != (operation['relayId'], operation['generation'])
                    or head != operation['head']
                    or bootstrap.get('restoreOperation') != operation.get('restoreOperation')):
                raise ValueError('Windows reset approval no longer matches the stopped room')
            instance._validate_relay_reset_locked(*prior, *target, operation, windows=True)

            def verify_retirement():
                require_supervisor()
                write({'operation': 'verify-retirement'})
                if read() != {'retirementDigest': retirement}:
                    raise ValueError('Exact Windows payload retirement was not verified')
                require_supervisor()

            verify_retirement()
        write({'operation': 'prepared'})
        recovery.drive_reset_worker(binding, *prior, head, bytes.fromhex(bootstrap['key']), bootstrap['nonce'], read, write,
                                    restore_operation=bootstrap.get('restoreOperation'),
                                    retirement_digest=retirement, verify_retirement=verify_retirement)
        with lock(recovery.lock_file, timeout=5):
            require_supervisor()
            recovery._require_reset_worker_head_locked(binding['project'], *target, head)
            if operation != instance._read_relay_reset_operation():
                raise ValueError('Windows Relay reset operation changed before completion')
            _, _, receipt = instance._validate_relay_reset_locked(*prior, *target, operation, windows=True)
            if receipt is not None and receipt['phase'] == 'complete':
                save(instance.relay_restore_receipt, dict(receipt, phase='consumed'))
            record_relay_reset_result(instance.directory, binding['project'], *target, head['operation'])
            remove(instance.relay_reset_journal)
        write({'operation': 'completed'})


def _record_windows_operations(root_arg, incoming, require_live):
    root = Path(root_arg)
    if not root.is_absolute() or root.resolve() != root:
        raise ValueError('Invalid Windows Relay installation root')
    raw = incoming.read(_PLAN_LIMIT + 1)
    if not raw or len(raw) > _PLAN_LIMIT:
        raise ValueError('Invalid Windows Relay operations envelope length')
    attestation = loads(raw.decode('utf-8'))
    require_live()
    overview = read_windows_relay_overview(Controller(root).directory, lambda: attestation,
                                           operations=True, require_live=require_live)
    if overview.get('operationsCollected') is not True:
        raise ValueError('Unverified Windows Relay operations observation')


def _record_inherited_windows_operations(kernel, root, supervisor, source, expected_image):
    import msvcrt
    require_live = _inherited_supervisor_liveness(kernel, supervisor, expected_image)
    if not re.fullmatch(r'[1-9][0-9]{0,19}', source):
        raise ValueError('Invalid inherited Windows Relay operations pipe')
    handle = int(source)
    if handle > sys.maxsize or not kernel.SetHandleInformation(handle, 1, 0):
        raise ValueError('Invalid inherited Windows Relay operations pipe')
    with os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY), 'rb') as stream:
        _record_windows_operations(root, stream, require_live)


def main(args):
    inspect_plan = args == ['--inspect-plan']
    inspect_migration = args == ['--inspect-migration-plan']
    plan_mode = inspect_plan or inspect_migration
    inspect_plan_started = False
    inspect_reset = len(args) == 3 and args[0] == '--inspect-reset-plan'
    drive_reset = len(args) == 4 and args[0] == '--drive-reset'
    select_room = len(args) == 4 and args[0] == '--select-recovered-room'
    publish_room = len(args) == 4 and args[0] == '--publish-retired-room'
    capture_room = len(args) == 5 and args[0] == '--capture-retire-room'
    record_operations = len(args) == 4 and args[0] == '--record-operations'
    if sys.platform != 'win32' or (not (plan_mode or inspect_reset or drive_reset or select_room or publish_room or capture_room
                                       or record_operations) and len(args) != 3):
        if plan_mode:
            sys.stderr.write('PAWTALK_RELAY_PLAN_STAGE=PRECHECK\n')
        return 1
    try:
        kernel = _windows_kernel()
        if not _local_system(kernel):
            if plan_mode:
                sys.stderr.write('PAWTALK_RELAY_PLAN_STAGE=PRECHECK\n')
            return 1
        if plan_mode:
            inspect_plan_started = True
            _inspect_plan(sys.stdin.buffer, sys.stdout.buffer, migration=inspect_migration)
            return 0
        if inspect_reset:
            _inspect_reset_plan(*args[1:], sys.stdin.buffer, sys.stdout.buffer)
            return 0
        if drive_reset:
            root, fence, supervisor = args[1:]
            live = _inherited_supervisor_liveness(kernel, supervisor, os.environ.get('PAWTALK_MANAGER_HOST'))
            _drive_reset_worker(root, fence, sys.stdin.buffer, sys.stdout.buffer, live)
            return 0
        if select_room:
            _select_recovered_room(*args[1:], sys.stdin.buffer, sys.stdout.buffer)
            return 0
        if publish_room:
            _publish_retired_room(*args[1:])
            sys.stdout.buffer.write(b'pawtalk-windows-recovery-pair-v1\n')
            return 0
        if capture_room:
            _capture_retired_room(*args[1:], sys.stdin.buffer, sys.stdout.buffer)
            return 0
        if record_operations:
            _record_inherited_windows_operations(kernel, *args[1:], os.environ.get('PAWTALK_MANAGER_HOST'))
            return 0
        root = Path(args[0])
        if not root.is_absolute():
            return 1
        manager, server = map(int, args[1:])
        if not 0 < manager <= sys.maxsize or not 0 < server <= sys.maxsize:
            return 1
        live = _process_liveness(kernel, manager, server)
        _serve(Controller(root), sys.stdin.buffer, sys.stdout.buffer, live)
        return 0
    except Exception:
        if plan_mode and not inspect_plan_started:
            sys.stderr.write('PAWTALK_RELAY_PLAN_STAGE=PRECHECK\n')
        return 1


def _qualify_windows_relay_files(controller, state, *, mark=None):
    if mark is not None:
        mark('FILES_TRUST')
    for directory in (controller.root/'etc', controller.etc):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError('Unsafe Windows Relay release trust directory')
    keys = _read_relay_record(controller.etc/'trust.json', 64 * 1024, 'installed Windows release trust')
    verify_snapshot({'state': state}, keys)
    if mark is not None:
        mark('FILES_LAUNCH')
    return controller.runtime.relay_launch_files(state)


def _publish_retired_room(root_arg, operation, fence):
    from pawtalk_manager.native import _inherited_recovery_fence
    from pawtalk_manager.windows_relay_pair_export import publish_windows_relay_recovery_pair

    root = Path(root_arg)
    if not root.is_absolute() or root.resolve() != root:
        raise ValueError('Invalid Windows Relay installation root')
    controller = Controller(root)
    publish_windows_relay_recovery_pair(controller, operation,
        stopped_window=lambda: _inherited_recovery_fence(controller.directory, fence),
        deadline=time.monotonic() + 300, **_WINDOWS_RECOVERY_LIMITS)


def _checkpoint_capture_scope(raw):
    if raw is None or len(raw) > _PLAN_LIMIT:
        raise ValueError('Invalid Windows Relay capture scope frame')
    scope = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_relay_socket_json_object,
                       parse_constant=_reject_relay_socket_json_constant)
    fields = {'binding', 'stateBinding', 'secret', 'attachmentLimit', 'totalLimit', 'brokerLimit'}
    if type(scope) is not dict or scope.keys() != fields:
        raise ValueError('Invalid Windows Relay capture scope')
    _relay_host_binding_scope(scope['binding'], 'capture')
    for field in ('secret', 'stateBinding'):
        if not isinstance(scope[field], str) or not re.fullmatch(r'[a-f0-9]{64}', scope[field]):
            raise ValueError('Invalid Windows Relay capture scope digest')
    secret = bytes.fromhex(scope.pop('secret'))
    _require_relay_host_secret(secret, 'capture')
    for field, maximum in (('attachmentLimit', _WINDOWS_RECOVERY_LIMITS['attachment_limit']),
                           ('totalLimit', _WINDOWS_RECOVERY_LIMITS['byte_limit']),
                           ('brokerLimit', _WINDOWS_RECOVERY_LIMITS['byte_limit'])):
        if type(scope[field]) is not int or not 0 < scope[field] <= maximum:
            raise ValueError('Invalid Windows Relay capture size limit')
    if scope['brokerLimit'] > scope['totalLimit']:
        raise ValueError('Invalid Windows Relay checkpoint broker size limit')
    return scope, secret


def _capture_retired_room(root_arg, pipe_arg, stage_arg, process_arg, incoming, outgoing):
    from contextlib import ExitStack
    from pawtalk_manager.windows_relay_archive_handles import _kernel
    from pawtalk_manager.windows_relay_checkpoint import retire_windows_relay_checkpoint
    from pawtalk_manager.windows_relay_checkpoint_channel import WindowsRelayCheckpointChannel, pin_windows_checkpoint_stage

    root = Path(root_arg)
    arguments = (pipe_arg, stage_arg, process_arg)
    if (not root.is_absolute() or root.resolve() != root
            or any(not re.fullmatch(r'[1-9][0-9]{0,19}', value) or int(value) > sys.maxsize for value in arguments)):
        raise ValueError('Invalid inherited Windows Relay capture handles')
    pipe, stage, process = map(int, arguments)
    if len({pipe, stage, process}) != 3:
        raise ValueError('Windows Relay capture handles must be distinct')
    kernel = _windows_kernel()
    kernel.GetHandleInformation.argtypes = (wintypes.HANDLE, wintypes.LPDWORD)
    kernel.GetHandleInformation.restype = wintypes.BOOL
    kernel.GetStdHandle.argtypes = (wintypes.DWORD,)
    kernel.GetStdHandle.restype = wintypes.HANDLE
    kernel.GetExitCodeProcess.argtypes = (wintypes.HANDLE, wintypes.LPDWORD)
    kernel.GetExitCodeProcess.restype = wintypes.BOOL
    stdio = {kernel.GetStdHandle(kind) for kind in (-10, -11, -12)}
    with ExitStack() as handles:
        for handle in (pipe, stage, process):
            flags = wintypes.DWORD()
            if (handle in stdio or not kernel.GetHandleInformation(handle, ctypes.byref(flags))
                    or not flags.value & 1 or not kernel.SetHandleInformation(handle, 1, 0)):
                raise ValueError('Invalid unprotected Windows Relay capture handle')
            handles.callback(kernel.CloseHandle, handle)

        server_pid = kernel.GetProcessId(process)
        if not server_pid or server_pid == os.getpid():
            raise ValueError('Invalid pinned Windows Relay Server process')

        def require_live():
            if kernel.WaitForSingleObject(process, 0) != 258:  # WAIT_TIMEOUT
                raise ValueError('Pinned Windows Relay Server exited before terminal commit')

        require_live()
        scope, secret = _checkpoint_capture_scope(_read_frame(incoming))
        binding, state_binding = scope['binding'], scope['stateBinding']
        deadline = time.monotonic() + 30
        controller = Controller(root)
        controller.relay_recovery._require_admin()
        channel = WindowsRelayCheckpointChannel(_kernel(), pipe)
        with pin_windows_checkpoint_stage(controller.directory, binding['runtimeId'], stage) as (staging, identity):
            with lock(controller.relay_recovery.lock_file, timeout=5):
                require_live()
                head = _qualify_windows_checkpoint_host(controller, binding, state_binding, process, kernel)

            def require_paused(request):
                require_live()
                if request.wire()['Binding'] != binding or request.state_binding != state_binding:
                    raise ValueError('Windows Relay checkpoint lost its exact paused launch')

            def stop_writer(request, stop_deadline):
                require_paused(request)
                _remaining_relay_host_window(stop_deadline, 'Windows Relay graceful stop')
                _write_frame(outgoing, b'stop:' + request.operation_id.encode('ascii'))
                if _read_frame(incoming) != b'drained':
                    raise ValueError('Native Windows Relay writer drain was not confirmed')
                code = wintypes.DWORD()
                if (kernel.WaitForSingleObject(process, 0) != 0 or not kernel.GetExitCodeProcess(process, ctypes.byref(code))
                        or code.value != 0):
                    raise ValueError('Pinned Windows Relay Server did not exit cleanly')
                _remaining_relay_host_window(stop_deadline, 'Windows Relay graceful stop')

            require_live()
            channel.settimeout(min(5, _remaining_relay_host_window(deadline, 'Windows Relay capture trigger')))
            channel.sendall(b'\x01')
            record = retire_windows_relay_checkpoint(controller, channel, staging, identity, binding=binding, head=head,
                state_binding=state_binding, secret=secret, attachment_limit=scope['attachmentLimit'],
                total_limit=scope['totalLimit'], broker_limit=scope['brokerLimit'], deadline=deadline,
                require_paused=require_paused, stop_writer=stop_writer)
            _write_frame(outgoing, b'retired:' + record.request.operation_id.encode('ascii'))


def _qualify_windows_checkpoint_host(controller, binding, state_binding, process, kernel):
    if _read_relay_record(controller.journal, 256 * 1024, 'Windows Manager transaction') is not None:
        raise ValueError('Complete the Windows Manager transaction before capturing Relay')
    state, authority = controller._qualified_relay_authority_locked(relay_id=binding['relayId'])
    head = _relay_authority_head(authority['committed'])
    installed = _read_relay_file(controller.state_file, 4 * 1024 * 1024, 'installed Windows Server state')
    if (state['project'] != binding['project'] or authority['generation'] != binding['generation']
            or authority['relayId'] != binding['relayId'] or authority.get('genesisAvailable') is True
            or installed is None or loads(installed.decode('utf-8')) != state
            or hashlib.sha256(installed).hexdigest() != state_binding):
        raise ValueError('Windows Relay capture does not match current installed authority')
    kernel.QueryFullProcessImageNameW.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, wintypes.LPDWORD)
    kernel.QueryFullProcessImageNameW.restype = wintypes.BOOL
    image = ctypes.create_unicode_buffer(32768)
    size = wintypes.DWORD(len(image))
    if (not kernel.QueryFullProcessImageNameW(process, 0, image, ctypes.byref(size))
            or Path(image.value) != controller.runtime.binary(state)):
        raise ValueError('Pinned Windows Relay Server process is outside the installed selection')
    return head


def _select_recovered_room(root_arg, operation, fence, incoming, outgoing):
    from contextlib import nullcontext
    from pawtalk_manager.native import _inherited_recovery_fence
    from pawtalk_manager.windows_relay_recovery import (
        _candidate_path, import_windows_relay_recovery_candidate, select_windows_relay_recovery_community,
    )

    root = Path(root_arg)
    if not root.is_absolute() or root.resolve() != root or not re.fullmatch(r'[a-f0-9]{32}', operation):
        raise ValueError('Invalid Windows Relay installation root')
    raw = _read_frame(incoming)
    if raw is None or len(raw) > _PLAN_LIMIT:
        raise ValueError('Invalid native Windows Relay selection frame')
    request = loads(raw.decode('utf-8'))
    if (not isinstance(request, dict) or request.keys() != {'schema', 'nonce', 'root', 'runtimeId'} or request['schema'] != _PLAN_SCHEMA
            or request['root'] != str(root) or request['nonce'] == request['runtimeId']
            or any(not re.fullmatch(r'[a-f0-9]{32}', request[key]) or request[key] == '0' * 32 for key in ('nonce', 'runtimeId'))):
        raise ValueError('Invalid native Windows Relay selection request')
    controller = Controller(root)
    stage = controller.directory / ('relay-select-' + request['nonce'] + '.sqlite')

    def verify(relay, candidate, token, deadline):
        installed = _read_relay_file(controller.state_file, 4 * 1024 * 1024, 'installed Windows Server state')
        state = loads(installed.decode('utf-8'))
        hashes = _qualify_windows_relay_files(controller, state)
        imported = _read_relay_record(_candidate_path(controller, operation), 4096, 'Windows Relay candidate record')
        checkpoint = relay.checkpoint.request
        project, relay_id, generation, _ = checkpoint.binding
        revision, head_operation, digest = checkpoint.head
        component = ('checkpoint-' + operation, operation, 'membership.sqlite')
        sqlite_digest = next(item.digest for item in relay.components if item.path == component)
        attachments = [{'ID': item.path[-1], 'Size': item.size, 'SHA256': item.digest}
                       for item in relay.components if len(item.path) == 3 and item.path[1] == 'attachments-' + operation]
        manifest = json.dumps(attachments, separators=(',', ':')).encode('utf-8')
        if len(manifest) > 1 << 20:
            raise ValueError('Windows Relay verification manifest exceeded its limit')
        plan = {**request, 'project': project, 'relayId': relay_id, 'generation': generation, 'genesis': '',
                'version': state['version'], 'volume': state['volume'], 'archiveSHA256': state['windows']['sha256'],
                'serverSHA256': hashes['pawtalk-server.exe'], 'livekitSHA256': hashes['livekit-server.exe'],
                'installedSHA256': hashlib.sha256(installed).hexdigest()}
        output = {'plan': plan, 'sourceVolume': imported['sourceVolume'], 'volume': candidate['volume'], 'token': token,
                  'revision': revision, 'operation': head_operation, 'authorityDigest': digest, 'sqliteDigest': sqlite_digest}
        created = False
        try:
            with stage.open('xb') as destination:
                created = True
                with relay.open_component(component) as source:
                    while chunk := source.read(64 * 1024):
                        if time.monotonic() >= deadline or destination.write(chunk) != len(chunk):
                            raise OSError('Incomplete Windows Relay SQLite recovery stage')
                destination.flush()
                os.fsync(destination.fileno())
            secure(stage)
            _write_frame(outgoing, json.dumps(output, separators=(',', ':')).encode('utf-8'))
            _write_frame(outgoing, manifest)
            if _read_frame(incoming) != b'verified':
                raise ValueError('Native Windows Relay candidate verification failed')
        finally:
            if created:
                stage.unlink()

    limits = dict(deadline=time.monotonic() + 300, **_WINDOWS_RECOVERY_LIMITS)
    with _inherited_recovery_fence(controller.directory, fence):
        candidate = _read_relay_record(_candidate_path(controller, operation), 4096, 'Windows Relay candidate record')
        if candidate is None or candidate.get('phase') == 'importing':
            import_windows_relay_recovery_candidate(controller, operation, **limits)
        select_windows_relay_recovery_community(controller, operation, stopped_window=nullcontext, verify_candidate=verify, **limits)


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
