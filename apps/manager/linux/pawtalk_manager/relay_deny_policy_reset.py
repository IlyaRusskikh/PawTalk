"""Publish verified Host deny rows on the private, isolated reset stream only."""
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
import hashlib
import math
import sys
import time

from .config import lock, lock_held_by_current_thread
from .controller import (_RELAY_HOST_SOCKET_LIMIT, _RESET_WORKER_ISOLATED_DOMAIN, _relay_authority_head,
                         _relay_authority_quarantined, _relay_deny_head_fields, _relay_host_binding_scope,
                         _relay_host_mac, _relay_observation_matches, _relay_reset_head, _relay_reset_intent,
                         _remaining_relay_host_window, _require_relay_host_secret, _require_reset_worker_receipt,
                         _verify_relay_deny_policy_request)
from .relay_deny_policy import _encoded
from .release import (RELAY_DENY_POLICY_PROTOCOL, RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL,
                      RELAY_SUCCESSOR_PREKEY_PROTOCOL,
                      _read_relay_file, read_relay_installation)


_PAGE_OPERATION = 'deny-policy-reset-page'
_PAGE_RESPONSE_DOMAIN = 'pawtalk-relay-host-deny-policy-reset-page-response-v1'
_PAGE_SIZE = 16


class RelayDenyPolicyResetDenied(ValueError):
    """No page may be emitted from the current worker scope."""


@dataclass(frozen=True)
class RelayDenyPolicyResetPlan:
    previous_generation: str
    previous_head: dict
    head: dict
    policy_digest: str
    worker_nonce: str
    restore_operation: str | None = None
    retirement_digest: str | None = None
    protocol: int = RELAY_DENY_POLICY_PROTOCOL


def _validate_plan(plan, generation, windows):
    previous_head, head = _relay_authority_head(plan.previous_head), _relay_reset_head(plan.head)
    if (any(not _relay_observation_matches(value, r'[a-f0-9]{64}') for value in
            (plan.previous_generation, plan.policy_digest, plan.worker_nonce))
            or plan.previous_generation == generation or previous_head['operation'] == head['operation']
            or (plan.restore_operation is not None and
                not _relay_observation_matches(plan.restore_operation, r'[a-f0-9]{64}'))
            or (windows and not _relay_observation_matches(plan.retirement_digest, r'[a-f0-9]{64}'))
            or (not windows and plan.retirement_digest is not None)
            or type(plan.protocol) is not int or plan.protocol not in
            (RELAY_DENY_POLICY_PROTOCOL, RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL,
             RELAY_SUCCESSOR_PREKEY_PROTOCOL)):
        raise ValueError('Invalid isolated Relay deny policy scope')
    return RelayDenyPolicyResetPlan(plan.previous_generation, previous_head, head, plan.policy_digest,
                                    plan.worker_nonce, plan.restore_operation, plan.retirement_digest, plan.protocol)


def _read_reset_permit_locked(manager, scope, plan, windows, phase):
    project, relay_id, generation, _ = scope
    if manager.journal.exists():
        raise ValueError('Another Manager transaction is pending')
    floor = manager.relay_recovery._read_scoped(
        project, plan.previous_generation, require_artifact=True, relay_id=relay_id)
    authority = floor['authority']
    if (floor['minimumProtocol'] != plan.protocol or authority.get('relayId') != relay_id
            or not _relay_authority_quarantined(authority) or authority['pending'] is not None
            or 'genesisAvailable' in authority or _relay_authority_head(authority['committed']) != plan.previous_head
            or _relay_reset_intent(authority) != {'relayId': relay_id, 'generation': generation,
                                               'head': plan.head, 'phase': phase}):
        raise ValueError('No exact Host reset permit at the required phase')
    installed = read_relay_installation(manager.directory)
    operation = manager._read_relay_reset_operation()
    if installed is None or 'image' not in installed or 'volume' not in installed or operation is None:
        raise ValueError('Missing installed Relay reset proof')
    receipt = manager._relay_restore_for_reset(installed, relay_id, plan.previous_generation, operation)
    if ((installed['volume'] == project) != (receipt is None)
            or receipt is not None and receipt['phase'] != 'complete'
            or plan.restore_operation != (receipt['restoreOperation'] if receipt is not None else None)):
        raise ValueError('Relay deny policy reset restore proof changed')
    expected = {'schema': 2 if (windows and plan.protocol > RELAY_DENY_POLICY_PROTOCOL
                                or not windows and plan.protocol >= RELAY_DECISION_PROTOCOL) else 1,
                'project': project, 'image': installed['image'], 'volume': installed['volume'],
                'previousRelayId': relay_id, 'previousGeneration': plan.previous_generation,
                'relayId': relay_id, 'generation': generation, 'head': plan.head}
    if expected['schema'] == 2:
        expected.update(resetProtocol=plan.protocol, previousHead=plan.previous_head)
    if receipt is not None:
        expected['restoreOperation'] = receipt['restoreOperation']
    extra = {'resume', 'windowsConsent'} if windows else {'resume'}
    if (operation.keys() != expected.keys() | extra or type(operation['schema']) is not int
            or type(operation['resume']) is not bool or any(operation[key] != value for key, value in expected.items())):
        raise ValueError('Relay deny policy reset journal changed')
    if windows:
        consent = operation['windowsConsent']
        if (operation['resume'] is not False or type(consent) is not dict or consent.keys() != {'proposal', 'witness'}
                or not _relay_observation_matches(consent['proposal'], r'[a-f0-9]{64}')):
            raise ValueError('Missing pinned Windows Relay reset consent')
        witness = consent['witness']
        encoded = _read_relay_file(manager.state_file, 4 * 1024 * 1024, 'installed Windows Relay reset state')
        if (type(witness) is not dict or witness.keys() != {'fence', 'room', 'installed', 'server'}
                or encoded is None or witness['installed'] != hashlib.sha256(encoded).hexdigest()
                or not _relay_observation_matches(witness['server'], r'[a-f0-9]{64}')):
            raise ValueError('Windows Relay deny policy reset installation changed')
    return floor, installed, operation, receipt


def _policy_file_stamps(policy):
    stamps = []
    for path in (policy._path, policy._marker):
        info = path.lstat()
        stamps.append((info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_nlink,
                       info.st_mtime_ns, info.st_ctime_ns, getattr(info, 'st_file_attributes', 0)))
    return tuple(stamps)


def _require_page_worker_live(deadline, require_live, verify_isolation):
    require_live()
    verify_isolation()
    _remaining_relay_host_window(deadline, 'isolated Relay deny policy')


def _read_page_request(frame, binding, plan, secret, after, deadline):
    if (type(frame) is not dict or frame.keys() != {'operation', 'request'} or frame['operation'] != _PAGE_OPERATION):
        raise ValueError('Invalid isolated Relay deny policy frame')
    request = frame['request']
    started = time.monotonic()
    _, fields, remaining_ms = _verify_relay_deny_policy_request(
        _PAGE_OPERATION, binding, request, secret, time.time_ns() // 1_000_000)
    if (request['previousGeneration'] != plan.previous_generation or request['previousHead'] != plan.previous_head
            or request['head'] != plan.head or request['workerNonce'] != plan.worker_nonce
            or request['policyDigest'] != plan.policy_digest or request['afterProfileId'] != after):
        raise ValueError('Relay deny policy page does not match the issued reset and cursor')
    return fields, min(deadline, started + remaining_ms / 1000)


def serve_relay_deny_policy_reset_pages(manager, policy, binding, plan, secret, read_frame, write_frame,
                                       *, deadline, require_live, verify_isolation):
    """Publish pages after a trusted stopped-runtime launch, before SQL reset.

    The private transport owns bounded frame I/O. Its trusted launch adapter
    supplies the exact worker liveness and stopped-payload checks. This entry
    point neither stages nor issues permits, and is not part of stock dispatch.
    """
    try:
        manager.relay_recovery._require_admin()
        _serve_relay_deny_policy_reset_pages(manager, policy, binding, plan, secret, read_frame, write_frame,
                                            deadline, require_live, verify_isolation)
    except (OSError, ValueError, RecursionError) as error:
        raise RelayDenyPolicyResetDenied('Isolated Relay deny policy reset denied') from error


@contextmanager
def _isolated_deny_policy_worker(manager, policy, binding, plan, secret, read_frame, deadline, require_live, verify_isolation):
    scope = _relay_host_binding_scope(binding, 'deny policy reset worker')
    binding = dict(binding)
    project, relay_id, generation, _ = scope
    windows = sys.platform == 'win32'
    plan = _validate_plan(plan, generation, windows)
    _require_relay_host_secret(secret, 'deny policy reset worker')
    if (policy._authority.directory != manager.directory or policy._project != project or policy._relay_id != relay_id
            or not math.isfinite(deadline) or not callable(require_live) or not callable(verify_isolation)):
        raise ValueError('Invalid isolated Relay deny policy worker binding')
    fields = (*scope, plan.worker_nonce, relay_id, plan.previous_generation, *_relay_deny_head_fields(plan.head))
    if plan.restore_operation is not None:
        fields += (plan.restore_operation,)
    if plan.retirement_digest is not None:
        fields += ('windows-ntfs-retirement', plan.retirement_digest)
    fields += ('relay-deny-policy', str(plan.protocol),
               *_relay_deny_head_fields(plan.previous_head), plan.policy_digest)
    lease = (nullcontext() if lock_held_by_current_thread(manager.relay_recovery.reset_lock_file)
             else manager.relay_recovery.reset_runtime_lease())
    with lease:
        _require_page_worker_live(deadline, require_live, verify_isolation)
        _require_reset_worker_receipt(read_frame(), 'isolated', secret, _RESET_WORKER_ISOLATED_DOMAIN, fields)
        yield scope, binding, plan, windows


def _read_staged_snapshot_locked(policy, generation, plan):
    stamps = _policy_file_stamps(policy)
    rows = policy._staged_reset_rows_locked(plan.previous_generation, plan.previous_head, generation,
                                           plan.head, plan.policy_digest)
    if _policy_file_stamps(policy) != stamps:
        raise ValueError('Relay deny policy changed while it was verified')
    return rows, stamps


def _verify_pinned_permit_locked(manager, policy, scope, plan, windows, permit, stamps):
    if (_read_reset_permit_locked(manager, scope, plan, windows, 'issued') != permit
            or _policy_file_stamps(policy) != stamps):
        raise ValueError('Issued Relay deny policy permit is no longer current')


def _publish_reset_pages(manager, policy, binding, scope, plan, windows, secret, permit, rows, stamps,
                         read_frame, write_frame, deadline, require_live, verify_isolation):
    after = None
    for start in range(0, max(1, len(rows)), _PAGE_SIZE):
        _require_page_worker_live(deadline, require_live, verify_isolation)
        fields, page_deadline = _read_page_request(read_frame(), binding, plan, secret, after, deadline)
        page = rows[start:start + _PAGE_SIZE]
        after = page[-1][0] if start + len(page) < len(rows) else None
        mac = _relay_host_mac(secret, _PAGE_RESPONSE_DOMAIN, (*fields, after or '', _encoded(page)))
        response = {'version': 1, 'rows': page, 'nextAfterProfileId': after, 'mac': mac}
        if len(_encoded(response).encode('ascii')) >= _RELAY_HOST_SOCKET_LIMIT:
            raise ValueError('Relay deny policy response exceeds the reset frame limit')
        with lock(manager.relay_recovery.lock_file, timeout=_remaining_relay_host_window(page_deadline, 'deny policy')):
            _verify_pinned_permit_locked(manager, policy, scope, plan, windows, permit, stamps)
            _require_page_worker_live(page_deadline, require_live, verify_isolation)
            write_frame(response)


def _serve_relay_deny_policy_reset_pages(manager, policy, binding, plan, secret, read_frame, write_frame,
                                        deadline, require_live, verify_isolation):
    with _isolated_deny_policy_worker(manager, policy, binding, plan, secret, read_frame, deadline,
                                      require_live, verify_isolation) as (scope, binding, plan, windows):
        with lock(manager.relay_recovery.lock_file, timeout=_remaining_relay_host_window(deadline, 'deny policy')):
            permit = _read_reset_permit_locked(manager, scope, plan, windows, 'issued')
            rows, stamps = _read_staged_snapshot_locked(policy, binding['generation'], plan)
            _require_page_worker_live(deadline, require_live, verify_isolation)
            write_frame({'ready': True})
        _publish_reset_pages(manager, policy, binding, scope, plan, windows, secret, permit, rows, stamps,
                             read_frame, write_frame, deadline, require_live, verify_isolation)
