"""Durable, schema-only Host intent; never a Relay OPEN authority.

The exact pinned Server process must supply fresh F and schema observations.
An ambiguous PREPARED transition stays closed until that same operation is
confirmed against an EMPTY schema or the Relay generation is reset.
"""

import os

from .config import lock
from .platforms import sync_directory
from .relay_capacity_identity import (CapacityHostIdentity, SCHEMA_JOURNAL, SCHEMA_KEY,
                                      SCHEMA_VIRGIN, canonical_schema_root)
from .relay_capacity_records import (ZERO_DIGEST, canonical_bytes, decimal, digest,
                                     hex_id, key_bytes)
from .relay_capacity_store import (CapacityQuarantined, CapacityUnavailable, _frame,
                                   _open_file, _read_file, _root, _scan)


SCHEMA_RECORD_DOMAIN = 'pawtalk/relay-capacity/schema-record/v1'
SCHEMA_DDL_DIGEST = 'c00753fff0a1ba8d04c1c882ea5ba2ac3cbba41579168ccb02bda2c0d6b6422c'
SCHEMA_FIELDS = {'schemaVersion', 'project', 'hostAuthorityID', 'authorityEpoch',
                 'relayID', 'relayGeneration', 'operationID', 'runtimeInstanceID',
                 'sessionNonce', 'fRevision', 'fOperation', 'fDigest', 'ddlDigest',
                 'phase', 'previousRecordDigest', 'recordDigest'}


def schema_record_digest(record):
    return digest(SCHEMA_RECORD_DOMAIN, canonical_bytes({name: value for name, value in record.items()
                                                          if name != 'recordDigest'}))


class CapacitySchemaJournal:
    """One first PREPARED/CONFIRMED pair bound to an existing Host identity."""

    def __init__(self, control_root, project, identity):
        if (not isinstance(identity, CapacityHostIdentity) or
                identity.control_root != _root(control_root) or
                identity.record['project'] != project):
            raise CapacityUnavailable('Foreign Host identity for schema journal')
        self.control_root = identity.control_root
        self.root = _root(canonical_schema_root(self.control_root))
        self.path = self.root / SCHEMA_JOURNAL
        self.virgin = self.root / SCHEMA_VIRGIN
        self.key = key_bytes(_read_file(self.root / SCHEMA_KEY, 32))
        self.project = project
        self.identity = identity
        self.read()

    def _records_locked(self):
        current = self.identity.current()
        records, torn = _scan('schema', _read_file(self.path, 16 * 1024), self.key)
        if torn or len(records) > 2:
            raise CapacityQuarantined('Incomplete Host schema transition')
        previous = ZERO_DIGEST
        for index, record in enumerate(records):
            if (type(record) is not dict or record.keys() != SCHEMA_FIELDS or
                    record['schemaVersion'] != '1' or record['project'] != self.project or
                    any(record[name] != current[name] for name in current) or
                    record['phase'] != ('SCHEMA_PREPARED' if index == 0 else 'SCHEMA_CONFIRMED') or
                    record['previousRecordDigest'] != previous or
                    record['ddlDigest'] != SCHEMA_DDL_DIGEST or
                    record['recordDigest'] != schema_record_digest(record)):
                raise CapacityQuarantined('Host schema record changed')
            for name in ('relayID', 'relayGeneration', 'operationID', 'runtimeInstanceID',
                         'sessionNonce', 'fOperation', 'fDigest', 'recordDigest'):
                hex_id(record[name])
            decimal(record['fRevision'], positive=True)
            if index == 1 and any(record[name] != records[0][name] for name in SCHEMA_FIELDS -
                                  {'phase', 'previousRecordDigest', 'recordDigest'}):
                raise CapacityQuarantined('Host schema confirmation changed operation')
            previous = record['recordDigest']
        if not records and len(_read_file(self.virgin, 32)) != 32:
            raise CapacityQuarantined('Virgin schema witness was lost')
        return records

    def read(self):
        with lock(self.control_root / 'operation.lock', timeout=5):
            return self._records_locked()

    def _append_locked(self, record):
        frame = _frame('schema', record, self.key)
        descriptor = _open_file(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            if os.write(descriptor, frame) != len(frame):
                raise CapacityUnavailable('Short Host schema journal write')
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def prepare_locked(self, relay_id, generation, operation_id, runtime_id, session_nonce,
                       f, *, verified_current_f, verified_schema_absent):
        """Caller holds operation.lock and supplies preobserved, process-pinned proofs."""
        if self._records_locked():
            raise CapacityQuarantined('First Host schema intent already exists')
        prior = (self.control_root / 'relay-capacity.key',
                 self.control_root / 'relay-capacity-policy.journal',
                 self.control_root / 'relay-capacity-head.journal',
                 self.control_root / 'relay-capacity-authority-anchor.journal',
                 self.control_root.parent / 'pawtalk-relay-capacity-witness',
                 self.control_root.parent / 'pawtalk-relay-capacity-command')
        if any(path.exists() or path.is_symlink() for path in prior):
            raise CapacityQuarantined('Existing capacity authority forbids first schema intent')
        if not callable(verified_current_f) or not callable(verified_schema_absent):
            raise CapacityUnavailable('Missing live schema genesis verification')
        for value in (relay_id, generation, operation_id, runtime_id, session_nonce):
            hex_id(value)
        if type(f) is not dict or f.keys() != {'revision', 'operation', 'digest'}:
            raise CapacityUnavailable('Invalid current F for schema intent')
        decimal(f['revision'], positive=True)
        hex_id(f['operation'])
        hex_id(f['digest'])
        identity = self.identity.current()
        record = {'schemaVersion': '1', 'project': self.project, **identity,
                  'relayID': relay_id, 'relayGeneration': generation,
                  'operationID': operation_id, 'runtimeInstanceID': runtime_id,
                  'sessionNonce': session_nonce, 'fRevision': f['revision'],
                  'fOperation': f['operation'], 'fDigest': f['digest'],
                  'ddlDigest': SCHEMA_DDL_DIGEST, 'phase': 'SCHEMA_PREPARED',
                  'previousRecordDigest': ZERO_DIGEST}
        record['recordDigest'] = schema_record_digest(record)
        if (verified_current_f(record) is not True or
                verified_schema_absent(record) is not True):
            raise CapacityUnavailable('Live F or absent Server schema was not verified')
        # Consume virginity first. A crash before PREPARED is an intentional
        # quarantine, since it is indistinguishable from losing an earlier
        # durable intent after Server state was restored.
        os.unlink(self.virgin)
        sync_directory(self.root)
        self._append_locked(record)
        return record

    def confirm_locked(self, prepared, *, verified_current_f, verified_schema_empty):
        """Confirm only this prepared operation after fresh exact EMPTY evidence."""
        records = self._records_locked()
        if (len(records) != 1 or prepared != records[0] or
                not callable(verified_current_f) or not callable(verified_schema_empty) or
                verified_current_f(prepared) is not True or
                verified_schema_empty(prepared) is not True):
            raise CapacityQuarantined('Schema-only intent cannot be confirmed')
        confirmed = dict(prepared, phase='SCHEMA_CONFIRMED',
                         previousRecordDigest=prepared['recordDigest'])
        confirmed['recordDigest'] = schema_record_digest(confirmed)
        self._append_locked(confirmed)
        return confirmed
