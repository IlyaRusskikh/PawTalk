"""Private verification of staged Relay evidence from one supervised runtime."""

from dataclasses import dataclass
import hashlib
import json
import math

from .config import lock
from .controller import (
    _relay_authority_head, _relay_host_binding_scope, _relay_observation_integer,
    _relay_observation_matches, _remaining_relay_host_window,
    _reject_relay_socket_json_constant, _require_relay_host_mac,
    _require_relay_host_secret, _unique_relay_socket_json_object,
)
from .release import _read_relay_file, _read_relay_record, loads


_REQUEST_FIELDS = {'Binding', 'Head', 'OperationID', 'StateBinding'}
_SQLITE_FIELDS = _REQUEST_FIELDS | {'Size', 'SHA256', 'MAC'}
_ATTACHMENT_FIELDS = _REQUEST_FIELDS | {'Files', 'MAC'}
_AGGREGATE_FIELDS = _REQUEST_FIELDS | {'SQLite', 'Attachments', 'BrokerSize', 'BrokerSHA', 'MAC'}
_READ_BLOCK = 64 * 1024


@dataclass(frozen=True)
class RelayCheckpointComponent:
    path: tuple[str, ...]
    size: int
    digest: str


@dataclass(frozen=True)
class VerifiedStagedRelayCheckpoint:
    operation_id: str
    binding: tuple[str, str, str, str]
    head: tuple[int, str, str]
    state_binding: str
    receipt_mac: str
    files: tuple[RelayCheckpointComponent, ...]


def _hex(value, length):
    return _relay_observation_matches(value, rf'[a-f0-9]{{{length}}}')


def _exact(value, fields):
    if type(value) is not dict or value.keys() != fields:
        raise ValueError('Invalid Relay checkpoint receipt fields')


def _receipt_context(value):
    binding = _relay_host_binding_scope(value['Binding'], 'checkpoint')
    head = _relay_authority_head(value['Head'])
    operation, installed = value['OperationID'], value['StateBinding']
    if not _hex(operation, 32) or operation == '0' * 32 or not _hex(installed, 64):
        raise ValueError('Invalid Relay checkpoint operation or installed state')
    return binding, (head['revision'], head['operation'], head['digest']), operation, installed


def _authenticate(secret, domain, prefix, trailing, mac):
    if not _hex(mac, 64):
        raise ValueError('Invalid Relay checkpoint MAC')
    _require_relay_host_mac(secret, domain, (*prefix, *trailing), mac, 'checkpoint')


def _component(path, size, digest):
    if not _relay_observation_integer(size) or not _hex(digest, 64):
        raise ValueError('Invalid Relay checkpoint component')
    return RelayCheckpointComponent(path, size, digest)


def _parse_checkpoint(raw, expected, secret, *, attachment_limit, total_limit, broker_limit):
    # The fixed scope/framing plus each Go manifest entry's bounded IDs,
    # digest and integer size impose a receipt bound before JSON parsing.
    if type(raw) is not bytes or not 1 <= len(raw) <= 4096 + 192 * attachment_limit:
        raise ValueError('Invalid Relay checkpoint receipt size')
    receipt = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_relay_socket_json_object,
                         parse_constant=_reject_relay_socket_json_constant)
    _exact(receipt, _AGGREGATE_FIELDS)
    sqlite, attachments = receipt['SQLite'], receipt['Attachments']
    _exact(sqlite, _SQLITE_FIELDS)
    _exact(attachments, _ATTACHMENT_FIELDS)
    if any(_receipt_context(item) != expected for item in (receipt, sqlite, attachments)):
        raise ValueError('Relay checkpoint does not match the outstanding request')
    binding, head, operation, installed = expected
    prefix = (*binding, str(head[0]), *head[1:], operation, installed)
    root = 'checkpoint-' + operation
    database = _component((root, operation, 'membership.sqlite'), sqlite['Size'], sqlite['SHA256'])
    broker = _component((root, 'broker.snapshot'), receipt['BrokerSize'], receipt['BrokerSHA'])
    if broker.size > broker_limit or database.size + broker.size > total_limit:
        raise ValueError('Relay checkpoint exceeds its byte limit')
    _authenticate(secret, 'pawtalk-relay-sqlite-checkpoint-v1', prefix,
                  (str(database.size), database.digest), sqlite['MAC'])
    _authenticate(secret, 'pawtalk-relay-aggregate-checkpoint-v1', prefix,
                  (sqlite['MAC'], attachments['MAC'], str(broker.size), broker.digest), receipt['MAC'])
    # Go represents an empty manifest as JSON null when its slice is nil.
    entries = attachments['Files']
    if entries is None:
        entries = []
    if type(entries) is not list or len(entries) > attachment_limit:
        raise ValueError('Invalid Relay checkpoint manifest count')
    manifest = hashlib.sha256()
    files = [database, broker]
    total, previous = database.size + broker.size, ''
    for item in entries:
        _exact(item, {'ID', 'Size', 'SHA256'})
        identity = item['ID']
        if not _hex(identity, 64) or identity <= previous or identity == '0' * 64:
            raise ValueError('Invalid Relay checkpoint attachment order or identity')
        file = _component((root, 'attachments-' + operation, identity), item['Size'], item['SHA256'])
        total += file.size
        if total > total_limit:
            raise ValueError('Relay checkpoint exceeds its byte limit')
        for field in (identity, str(file.size), file.digest):
            encoded = field.encode('ascii')
            manifest.update(len(encoded).to_bytes(4, 'big') + encoded)
        files.append(file)
        previous = identity
    _authenticate(secret, 'pawtalk-relay-attachment-checkpoint-v1', prefix,
                  (str(len(entries)), manifest.hexdigest()), attachments['MAC'])
    return VerifiedStagedRelayCheckpoint(operation, binding, head, installed, receipt['MAC'], tuple(files))


def _check_owner(require_live, deadline):
    _remaining_relay_host_window(deadline, 'checkpoint')
    if require_live() is not None:
        raise ValueError('Unable to prove the live Relay checkpoint owner')
    _remaining_relay_host_window(deadline, 'checkpoint')


def _check_host(controller, proof, require_live, deadline):
    with lock(controller.relay_recovery.lock_file, timeout=_remaining_relay_host_window(deadline, 'checkpoint')):
        _check_host_locked(controller, proof, require_live, deadline)


def _check_host_locked(controller, proof, require_live, deadline):
    _check_owner(require_live, deadline)
    _check_host_checkpoint_scope_locked(controller, proof)
    _check_owner(require_live, deadline)


def _check_host_checkpoint_scope_locked(controller, checkpoint):
    project, relay_id, generation, _ = checkpoint.binding
    if _read_relay_record(controller.journal, 256 * 1024, 'Manager transaction') is not None:
        raise ValueError('Complete the Manager transaction before checking Relay evidence')
    state, authority = controller._qualified_relay_authority_locked(relay_id=relay_id)
    head = _relay_authority_head(authority['committed'])
    if (state['project'] != project or authority.get('relayId') != relay_id or authority['generation'] != generation
            or authority.get('genesisAvailable') is True
            or (head['revision'], head['operation'], head['digest']) != checkpoint.head):
        raise ValueError('Relay checkpoint does not match current Host Anchor')
    installed = _read_relay_file(controller.state_file, 4 * 1024 * 1024, 'installed Server state')
    if (installed is None or loads(installed.decode('utf-8')) != state
            or hashlib.sha256(installed).hexdigest() != checkpoint.state_binding):
        raise ValueError('Relay checkpoint does not match current installed Server state')


def _verify_component(component, open_component, require_live, deadline):
    _check_owner(require_live, deadline)
    with open_component(component.path, deadline) as stream:
        remaining = component.size
        digest = hashlib.sha256()
        while remaining:
            _check_owner(require_live, deadline)
            count = min(remaining, _READ_BLOCK)
            chunk = stream.read(count)
            if type(chunk) is not bytes or not 1 <= len(chunk) <= count:
                raise ValueError('Invalid Relay checkpoint component size')
            digest.update(chunk)
            remaining -= len(chunk)
        _check_owner(require_live, deadline)
        if stream.read(1) != b'' or digest.hexdigest() != component.digest:
            raise ValueError('Relay checkpoint component bytes do not match receipt')
    _check_owner(require_live, deadline)


def verify_staged_relay_checkpoint(controller, raw_receipt, *, binding, head, operation_id, state_binding,
                                  secret, attachment_limit, total_limit, broker_limit, deadline,
                                  require_live, open_component):
    """Verify one outstanding local operation and return immutable staged evidence.

    The trusted supervisor supplies the fresh request, pinned owner and
    deadline. Its stream opener must resolve only the exact operation's
    supplied relative components through owned or pinned handles and enforce
    the deadline during blocking reads. Receipt fields cannot supply paths.
    No Manager operation lock is held across transport or component I/O.

    This receipt is historical once Relay writes resume, even if the authority
    head is unchanged. Durable final publication requires a verified archive,
    a scoped record outside the Server backup, and an independent mechanism
    that invalidates it before writes resume. No such record is written here.
    """
    controller.relay_recovery._require_admin()
    _require_relay_host_secret(secret, 'checkpoint')
    if (not callable(require_live) or not callable(open_component)
            or type(deadline) not in (int, float) or not math.isfinite(deadline)
            or not all(_relay_observation_integer(limit) for limit in (attachment_limit, total_limit, broker_limit))
            or broker_limit > total_limit):
        raise ValueError('Invalid Relay checkpoint verifier scope or limits')
    _check_owner(require_live, deadline)
    expected = _receipt_context({'Binding': binding, 'Head': head, 'OperationID': operation_id, 'StateBinding': state_binding})
    proof = _parse_checkpoint(raw_receipt, expected, secret, attachment_limit=attachment_limit,
                              total_limit=total_limit, broker_limit=broker_limit)
    _check_host(controller, proof, require_live, deadline)
    for component in proof.files:
        _verify_component(component, open_component, require_live, deadline)
    _check_host(controller, proof, require_live, deadline)
    return proof
