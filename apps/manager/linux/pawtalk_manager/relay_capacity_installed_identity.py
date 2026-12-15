"""Bind the isolated capacity Host identity to the installed Linux Manager.

This is an inert identity adapter. It does not initialize capacity policy,
create Relay commands, or qualify a Server process for OPEN.
"""

import re

from .config import lock
from .controller import RelayRecoveryAuthority
from .release import read_relay_installation, read_relay_recovery_floor
from .relay_capacity_command_journal import canonical_command_root
from .relay_capacity_identity import CapacityHostIdentity, canonical_schema_root
from .relay_capacity_store import CapacityUnavailable, _root
from .relay_capacity_records import hex_id


_PROJECT = re.compile(r'pawtalk-[a-f0-9]{12}\Z')
_CAPACITY_FILES = ('relay-capacity.key', 'relay-capacity-policy.journal',
                   'relay-capacity-head.journal', 'relay-capacity-authority-anchor.journal')


def _installed_project(control_root):
    """Read the actual protected installation; a caller-supplied ID is not proof."""
    try:
        installed = read_relay_installation(control_root)
        project = installed['project'] if type(installed) is dict else None
        if type(project) is not str or _PROJECT.fullmatch(project) is None:
            raise ValueError('Missing installed project')
        floor = read_relay_recovery_floor(control_root)
        if floor is None or floor['schema'] != 2 or floor['project'] != project:
            raise ValueError('Registered Relay recovery floor is unavailable or foreign')
        return project
    except (KeyError, OSError, ValueError, TypeError) as error:
        raise CapacityUnavailable('Installed Host project is unavailable') from error


class InstalledCapacityHostIdentity(CapacityHostIdentity):
    """Identity handle that refuses a changed or restored installed project."""

    def __init__(self, control_root):
        control = _root(control_root)
        project = _installed_project(control)
        super().__init__(control, project)

    @classmethod
    def initialize_fresh(cls, control_root, verified_live_f):
        """Explicit first create after a preobserved exact live F check.

        The predicate must be nonblocking and already pinned to this installed
        Server; it must not perform Server IPC while operation.lock is held.
        No production caller supplies that predicate yet.
        """
        control = _root(control_root)
        if not callable(verified_live_f):
            raise CapacityUnavailable('Exact live Server F verification is required')
        with lock(control / 'operation.lock', timeout=5):
            project = _installed_project(control)
            floor = read_relay_recovery_floor(control)
            if (floor is None or floor['schema'] != 2 or
                    type(floor['authority'].get('relayId')) is not str):
                raise CapacityUnavailable('Clean registered Relay authority is required')
            authority = RelayRecoveryAuthority(control)
            generation = floor['authority'].get('generation')
            try:
                current = authority._read(project, generation, require_artifact=True,
                                          relay_id=floor['authority']['relayId'])
                head = current['authority']['committed']
                if (current != floor or current['authority']['pending'] is not None
                        or current['authority'].get('genesisAvailable') is True
                        or not authority._lineage_available()
                        or verified_live_f(current, head) is not True):
                    raise ValueError('Unverified current Relay authority')
            except (KeyError, OSError, TypeError, ValueError) as error:
                raise CapacityUnavailable('Current Relay F is unavailable') from error
            # A surviving witness or command root forbids inventing a new
            # identity even if the primary capacity files were lost.
            # Creating the independent directory is already a migration step.
            # An empty or dangling-symlink root after a crash is not a fresh
            # installation, even if no witness record was written yet.
            witness_root = control.parent / 'pawtalk-relay-capacity-witness'
            command_root = canonical_command_root(control)
            schema_root = canonical_schema_root(control)
            if (any((control / name).exists() or (control / name).is_symlink()
                    for name in _CAPACITY_FILES)
                    or witness_root.exists() or witness_root.is_symlink()
                    or command_root.exists() or command_root.is_symlink()
                    or schema_root.exists() or schema_root.is_symlink()):
                raise CapacityUnavailable('Existing capacity evidence forbids a new Host identity')
            CapacityHostIdentity.initialize(control, project)
            return cls(control)

    def current(self):
        if _installed_project(self.control_root) != self.record['project']:
            raise CapacityUnavailable('Installed Host project changed')
        latest = CapacityHostIdentity(self.control_root, self.record['project'])
        if latest.record != self.record:
            raise CapacityUnavailable('Independent Host identity changed')
        return {name: self.record[name] for name in ('hostAuthorityID', 'authorityEpoch')}

    def current_scope(self):
        """Return the installed Host/Relay scope; never a Server observation."""
        identity = self.current()
        try:
            floor = read_relay_recovery_floor(self.control_root)
            if floor is None or floor['schema'] != 2:
                raise ValueError('Missing registered Relay floor')
            authority = floor['authority']
            relay_id = hex_id(authority['relayId'])
            generation = hex_id(authority['generation'])
            recovery = RelayRecoveryAuthority(self.control_root)
            checked = recovery._read(self.record['project'], generation,
                                     require_artifact=True, relay_id=relay_id)
            if (checked != floor or authority['pending'] is not None
                    or authority.get('genesisAvailable') is True
                    or not recovery._lineage_available()):
                raise ValueError('Unclean installed Relay scope')
        except (KeyError, OSError, TypeError, ValueError) as error:
            raise CapacityUnavailable('Installed Relay scope is unavailable') from error
        return {**identity, 'relayID': relay_id, 'relayGeneration': generation}
