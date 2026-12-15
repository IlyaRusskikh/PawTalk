"""Explicit independent Linux Host identity for EAR-23 capacity policy.

This root is outside the Server volume and P/M/H control root. It does not
detect a complete rollback or clone of every Host root; no implicit recovery
or key rotation is permitted when the record is missing or damaged.
"""

from pathlib import Path
import os
import re
import secrets

from .platforms import sync_directory
from .relay_capacity_records import (CapacityRecordError, canonical_bytes,
                                     decode_canonical, digest, hex_id, key_bytes)
from .relay_capacity_store import (CapacityQuarantined, CapacityUnavailable, _create_file,
                                   _open_file, _read_file, _require_linux, _root)


IDENTITY_DOMAIN = 'pawtalk/relay-capacity/host-identity/v1'
IDENTITY_FIELDS = {'schemaVersion', 'project', 'hostAuthorityID', 'authorityEpoch', 'recordDigest'}
IDENTITY_ROOT_NAME = 'pawtalk-host-identity'
IDENTITY_FILE = 'relay-capacity-identity.json'
SCHEMA_ROOT_NAME = 'pawtalk-relay-capacity-schema'
SCHEMA_KEY = 'relay-capacity-schema.key'
SCHEMA_JOURNAL = 'relay-capacity-schema.journal'
SCHEMA_VIRGIN = 'relay-capacity-schema.virgin'
COMMAND_VIRGIN = 'relay-capacity-command.virgin'
COMMAND_ROOT_NAME = 'pawtalk-relay-capacity-command'
COMMAND_KEY = 'relay-capacity-command.key'
COMMAND_JOURNAL = 'relay-capacity-command.journal'


def canonical_identity_root(control_root):
    control = Path(control_root).absolute()
    return control.parent / IDENTITY_ROOT_NAME


def canonical_schema_root(control_root):
    return Path(control_root).absolute().parent / SCHEMA_ROOT_NAME


class CapacityHostIdentity:
    def __init__(self, control_root, project):
        _require_linux()
        if type(project) is not str or re.fullmatch(r'pawtalk-[a-f0-9]{12}', project) is None:
            raise CapacityUnavailable('Invalid installed Host project')
        self.control_root = _root(control_root)
        self.root = _root(canonical_identity_root(self.control_root))
        self.path = self.root / IDENTITY_FILE
        record = decode_canonical(_read_file(self.path, 1024))
        if type(record) is not dict or record.keys() != IDENTITY_FIELDS or record['schemaVersion'] != '1' or record['project'] != project:
            raise CapacityUnavailable('Host identity record is missing or foreign')
        for field in ('hostAuthorityID', 'authorityEpoch'):
            hex_id(record[field])
        payload = canonical_bytes({name: record[name] for name in record if name != 'recordDigest'})
        if record['recordDigest'] != digest(IDENTITY_DOMAIN, payload):
            raise CapacityUnavailable('Host identity record is corrupt')
        # This root is created with the identity, before it can ever authorize
        # a schema transition. Its later absence is a partial wipe, not a
        # fresh chance to create S/C after restoring an older Server volume.
        schema_root = _root(canonical_schema_root(self.control_root))
        key_bytes(_read_file(schema_root / SCHEMA_KEY, 32))
        descriptor = _open_file(schema_root / SCHEMA_JOURNAL, os.O_RDONLY)
        try:
            journal_size = os.fstat(descriptor).st_size
        finally:
            os.close(descriptor)
        virgin = schema_root / SCHEMA_VIRGIN
        if journal_size == 0:
            marker = _read_file(virgin, 32)
            if len(marker) != 32:
                raise CapacityUnavailable('First schema witness was lost')
        elif virgin.exists() or virgin.is_symlink():
            # PREPARED may have committed before the marker was removed.
            # The journal validator must reconcile that exact operation.
            if len(_read_file(virgin, 32)) != 32:
                raise CapacityUnavailable('Invalid first schema witness marker')
        # A first command consumes its independent one-use witness only after
        # the journal append is durable. Empty journal + missing witness means
        # the first command was lost; nonempty journal + retained witness means
        # the append or witness retirement ended ambiguously.
        command = self.control_root.parent / COMMAND_ROOT_NAME
        command_virgin = schema_root / COMMAND_VIRGIN
        if command.exists() or command.is_symlink():
            try:
                command = _root(command)
                key_bytes(_read_file(command / COMMAND_KEY, 32))
                descriptor = _open_file(command / COMMAND_JOURNAL, os.O_RDONLY)
                try:
                    command_size = os.fstat(descriptor).st_size
                finally:
                    os.close(descriptor)
            except (OSError, CapacityRecordError) as err:
                raise CapacityQuarantined('First capacity command journal is incomplete') from err
            witness_exists = command_virgin.exists() or command_virgin.is_symlink()
            if witness_exists:
                if len(_read_file(command_virgin, 32)) != 32 or command_size != 0:
                    raise CapacityQuarantined('First capacity command is ambiguous')
            elif command_size == 0:
                raise CapacityQuarantined('First capacity command was lost')
        elif len(_read_file(command_virgin, 32)) != 32:
            raise CapacityUnavailable('First capacity command witness was lost')
        self.record = record

    @classmethod
    def initialize(cls, control_root, project, *, verified_migration=None):
        """Explicit create only, never on an ordinary reopen or failed restore."""
        _require_linux()
        control = _root(control_root)
        if type(project) is not str or re.fullmatch(r'pawtalk-[a-f0-9]{12}', project) is None:
            raise CapacityUnavailable('Invalid installed Host project')
        capacity_names = ('relay-capacity.key', 'relay-capacity-policy.journal',
                          'relay-capacity-head.journal', 'relay-capacity-authority-anchor.journal')
        independent_roots = (control.parent / 'pawtalk-relay-capacity-witness',
                             control.parent / 'pawtalk-relay-capacity-command',
                             canonical_schema_root(control))
        if (any((control / name).exists() or (control / name).is_symlink() for name in capacity_names)
                or any(root.exists() or root.is_symlink() for root in independent_roots)):
            if not callable(verified_migration) or verified_migration() is not True:
                raise CapacityUnavailable('Existing capacity state needs explicit verified Host identity migration')
        root = canonical_identity_root(control)
        if root.exists() or root.is_symlink():
            raise CapacityUnavailable('Host identity already exists or initialization was interrupted')
        root.mkdir(mode=0o700)
        sync_directory(root.parent)
        _root(root)
        record = {'schemaVersion': '1', 'project': project,
                  'hostAuthorityID': secrets.token_hex(32), 'authorityEpoch': secrets.token_hex(32)}
        payload = canonical_bytes(record)
        record['recordDigest'] = digest(IDENTITY_DOMAIN, payload)
        _create_file(root / IDENTITY_FILE, canonical_bytes(record))
        schema_root = canonical_schema_root(control)
        schema_root.mkdir(mode=0o700)
        sync_directory(schema_root.parent)
        _root(schema_root)
        _create_file(schema_root / SCHEMA_KEY, secrets.token_bytes(32))
        _create_file(schema_root / SCHEMA_JOURNAL, b'')
        _create_file(schema_root / SCHEMA_VIRGIN, secrets.token_bytes(32))
        _create_file(schema_root / COMMAND_VIRGIN, secrets.token_bytes(32))
        return cls(control, project)

    def current(self):
        """Reopen each time; a deleted/replaced record never uses a cached ID."""
        latest = type(self)(self.control_root, self.record['project'])
        if latest.record != self.record:
            raise CapacityUnavailable('Independent Host identity changed')
        return {name: self.record[name] for name in ('hostAuthorityID', 'authorityEpoch')}
