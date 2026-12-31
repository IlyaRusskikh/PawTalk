"""Qualified stopped-worker issue and finalize exchange for Relay deny policy."""
import time

from .config import lock
from .controller import (_HOST_REQUEST_FIELDS, _relay_authority_head, _relay_deny_head_fields, _relay_host_mac,
                         _relay_host_request_context, _relay_reset_head, _remaining_relay_host_window,
                         _require_relay_host_mac, _require_reset_worker_receipt)
from .relay_deny_policy_reset import (RelayDenyPolicyResetDenied, _isolated_deny_policy_worker, _publish_reset_pages,
                                      _read_reset_permit_locked, _read_staged_snapshot_locked, _require_page_worker_live,
                                      _verify_pinned_permit_locked)


_COMMIT_OPERATION = 'deny-policy-reset-commit'
_REQUEST_DOMAIN = 'pawtalk-relay-host-deny-policy-reset-commit-request-v1'
_PERMIT_DOMAIN = 'pawtalk-relay-host-deny-policy-reset-commit-response-v1'
_SEEDED_DOMAIN = 'pawtalk-relay-host-deny-policy-reset-seeded-v1'
_FINAL_DOMAIN = 'pawtalk-relay-host-deny-policy-reset-finalize-v1'
_COMMIT_FIELDS = _HOST_REQUEST_FIELDS | {'version', 'previousGeneration', 'previousHead', 'head', 'workerNonce', 'policyDigest'}


def _commit_request(frame, binding, plan, secret, deadline):
    if type(frame) is not dict or frame.keys() != {'operation', 'request'} or frame['operation'] != _COMMIT_OPERATION:
        raise ValueError('Invalid Relay deny policy commit frame')
    request = frame['request']
    started, now_ms = time.monotonic(), time.time_ns() // 1_000_000
    scope, issued, expires = _relay_host_request_context(binding, request, secret, now_ms,
                                                         _COMMIT_FIELDS, 'deny policy reset commit')
    if (type(request['version']) is not int or request['version'] != 1
            or request['previousGeneration'] != plan.previous_generation
            or _relay_authority_head(request['previousHead']) != plan.previous_head
            or _relay_reset_head(request['head']) != plan.head or request['workerNonce'] != plan.worker_nonce
            or request['policyDigest'] != plan.policy_digest):
        raise ValueError('Relay deny policy commit does not match the issued reset')
    fields = (*scope, request['nonce'], '1', str(issued), str(expires), plan.policy_digest, plan.previous_generation,
              *_relay_deny_head_fields(plan.previous_head), *_relay_deny_head_fields(plan.head), plan.worker_nonce)
    _require_relay_host_mac(secret, _REQUEST_DOMAIN, fields, request['mac'], 'deny policy reset commit')
    return fields, min(deadline, started + (expires - now_ms) / 1000)


def drive_relay_deny_policy_reset(manager, policy, binding, plan, secret, read_frame, write_frame,
                                 *, deadline, require_live, verify_isolation):
    """Run the qualified flow only from an explicitly staged, stopped reset.

    The private transport owns bounded frame I/O. Its trusted launch adapter
    supplies exact runtime liveness and stopped-payload checks. Ordinary
    launch, legacy recovery, and capability discovery cannot invoke this flow.
    """
    try:
        manager.relay_recovery._require_admin()
        _drive_relay_deny_policy_reset(manager, policy, binding, plan, secret, read_frame, write_frame,
                                      deadline, require_live, verify_isolation)
    except (OSError, ValueError, RecursionError) as error:
        raise RelayDenyPolicyResetDenied('Isolated Relay deny policy reset denied') from error


def _drive_relay_deny_policy_reset(manager, policy, binding, plan, secret, read_frame, write_frame,
                                  deadline, require_live, verify_isolation):
    recovery = manager.relay_recovery
    with _isolated_deny_policy_worker(manager, policy, binding, plan, secret, read_frame, deadline,
                                      require_live, verify_isolation) as (scope, binding, plan, windows):
        with lock(recovery.lock_file, timeout=_remaining_relay_host_window(deadline, 'deny policy issue')):
            floor = recovery._read_scoped(scope[0], plan.previous_generation,
                                          require_artifact=True, relay_id=scope[1])
            intent = floor['authority'].get('reset')
            phase = intent.get('phase') if type(intent) is dict else None
            if phase != 'ready' and not (plan.protocol in (4, 5, 6) and phase == 'issued'):
                raise ValueError('No resumable Relay deny policy reset permit')
            permit = _read_reset_permit_locked(manager, scope, plan, windows, phase)
            rows, stamps = _read_staged_snapshot_locked(policy, binding['generation'], plan)
            _require_page_worker_live(deadline, require_live, verify_isolation)
            # Issue once. If a reply is lost, a fresh worker cannot silently
            # switch the operation or fall back to legacy recovery. An exact
            # issued permit may be retried after the old worker is fenced.
            floor = permit[0]
            if phase == 'ready':
                floor['authority']['reset']['phase'] = 'issued'
                recovery._save_floor(floor)
            _require_page_worker_live(deadline, require_live, verify_isolation)
            write_frame({'ready': True})

        _publish_reset_pages(manager, policy, binding, scope, plan, windows, secret, permit, rows, stamps,
                             read_frame, write_frame, deadline, require_live, verify_isolation)
        _require_page_worker_live(deadline, require_live, verify_isolation)
        fields, commit_deadline = _commit_request(read_frame(), binding, plan, secret, deadline)
        with lock(recovery.lock_file, timeout=_remaining_relay_host_window(commit_deadline, 'deny policy commit')):
            _verify_pinned_permit_locked(manager, policy, scope, plan, windows, permit, stamps)
            _require_page_worker_live(commit_deadline, require_live, verify_isolation)
            write_frame({'version': 1, 'mac': _relay_host_mac(secret, _PERMIT_DOMAIN, fields)})

        _require_reset_worker_receipt(read_frame(), 'seeded', secret, _SEEDED_DOMAIN, fields)
        with lock(recovery.lock_file, timeout=_remaining_relay_host_window(commit_deadline, 'deny policy finalize')):
            _verify_pinned_permit_locked(manager, policy, scope, plan, windows, permit, stamps)
            _require_page_worker_live(commit_deadline, require_live, verify_isolation)
            committed = dict(floor, authority={'relayId': binding['relayId'], 'generation': binding['generation'],
                                                'committed': plan.head, 'pending': None})
            recovery._lineage_commit(floor, committed, 'RESET')
            recovery._save_floor(committed)
        # A crash between publications leaves a clean Host head and a pending
        # policy, which reconcile_committed can finish using the exact head.
        policy.reconcile_committed(binding['generation'], plan.head)
        _require_page_worker_live(deadline, require_live, verify_isolation)
        write_frame({'version': 1, 'mac': _relay_host_mac(secret, _FINAL_DOMAIN, fields)})
