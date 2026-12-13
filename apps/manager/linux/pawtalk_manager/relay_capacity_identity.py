"""Explicit independent Linux Host identity for EAR-23 capacity policy.

This root is outside the Server volume and P/M/H control root. It does not
detect a complete rollback or clone of every Host root; no implicit recovery
or key rotation is permitted when the record is missing or damaged.
"""

from pathlib import Path
import re
import secrets

from .platforms import sync_directory
from .relay_capacity_records import (CapacityRecordError, canonical_bytes,
                                     decode_canonical, digest, hex_id)
from .relay_capacity_store import CapacityUnavailable, _create_file, _read_file, _require_linux, _root


IDENTITY_DOMAIN = 'pawtalk/relay-capacity/host-identity/v1'
IDENTITY_FIELDS = {'schemaVersion', 'project', 'hostAuthorityID', 'authorityEpoch', 'recordDigest'}
IDENTITY_ROOT_NAME = 'pawtalk-host-identity'
IDENTITY_FILE = 'relay-capacity-identity.json'


def canonical_identity_root(control_root):
    control = Path(control_root).absolute()
    return control.parent / IDENTITY_ROOT_NAME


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
                             control.parent / 'pawtalk-relay-capacity-command')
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
        return cls(control, project)

    def current(self):
        """Reopen each time; a deleted/replaced record never uses a cached ID."""
        latest = type(self)(self.control_root, self.record['project'])
        if latest.record != self.record:
            raise CapacityUnavailable('Independent Host identity changed')
        return {name: self.record[name] for name in ('hostAuthorityID', 'authorityEpoch')}
