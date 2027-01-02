"""QA-only read of the exact installed Host successor after B38 closes a route."""

import json
from pathlib import Path
import re
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'apps/manager/linux'))

from pawtalk_manager import release
from pawtalk_manager.config import lock
from pawtalk_manager.relay_capacity_command_journal import CapacityCommandJournal
from pawtalk_manager.relay_capacity_installed_identity import InstalledCapacityHostIdentity


def classify_successor(record, floor, scope, request):
    if not record or record.get('phase') != 'OPEN_CONFIRMED' or not floor or not scope:
        return {'status': 'pending'}
    authority = floor.get('authority')
    if not isinstance(authority, dict) or authority.get('pending') is not None:
        return {'status': 'pending'}
    command = record.get('command')
    if not isinstance(command, dict):
        return {'status': 'invalid'}
    revision = int(command['commandRevision'])
    if revision <= request['hostCommandRevision']:
        return {'status': 'pending'}
    if (scope.get('relayID') != request['relayId'] or
            scope.get('relayGeneration') != request['generationId'] or
            record.get('containerID') != request['hostContainerID']):
        return {'status': 'invalid'}
    # F can commit before the watcher writes its successor command. An older
    # OPEN cannot authorize a retry during this interval.
    if command.get('hostAuthorityHead') != authority.get('committed', {}).get('digest'):
        return {'status': 'pending'}
    return {'status': 'ready', 'revision': revision}


def observe(request):
    fields = {'hostDirectory', 'hostCommandRevision', 'hostContainerID',
              'project', 'relayId', 'generationId', 'hostImage', 'hostProtocol'}
    if (type(request) is not dict or request.keys() != fields or
            type(request['hostDirectory']) is not str or
            type(request['hostCommandRevision']) is not int or request['hostCommandRevision'] < 1 or
            type(request['hostProtocol']) is not int or request['hostProtocol'] not in (3, 8) or
            any(type(request[name]) is not str for name in fields - {'hostDirectory', 'hostCommandRevision', 'hostProtocol'})):
        return {'status': 'invalid'}
    stage = 'identity'
    try:
        root = Path(request['hostDirectory']).resolve(strict=True)
        repository, _, digest = request['hostImage'].partition('@')
        if (not re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{0,4}/pawtalk-server', repository) or
                not release.DIGEST.fullmatch(digest)):
            return {'status': 'invalid'}
        identity = InstalledCapacityHostIdentity(root)
        if identity.record['project'] != request['project']:
            return {'status': 'invalid'}
        stage = 'journal'
        journal = CapacityCommandJournal(root, request['project'], identity)
        with lock(root / 'operation.lock', timeout=2):
            stage = 'image'
            state = release.read_relay_installation(root)
            if (not state or state['image'] != request['hostImage'] or state['project'] != request['project']):
                return {'status': 'invalid'}
            stage = 'snapshot'
            records = journal._records_locked()
            floor = release.read_relay_recovery_floor(root)
            if not floor or floor['minimumProtocol'] != request['hostProtocol']:
                return {'status': 'invalid'}
            last = records[-1] if records else None
            if not last or last['phase'] != 'OPEN_CONFIRMED' or floor['authority']['pending'] is not None:
                return {'status': 'pending'}
            # The Compose fixture qualifies only its exact installed image in this subprocess.
            stage = 'scope'
            with patch.multiple(release, IMAGE=repository,
                                RELAY_RECOVERY_ARTIFACTS={'compose': {digest: request['hostProtocol']}, 'windows': {}}):
                scope = identity.current_scope()
            stage = 'successor'
            return classify_successor(last, floor, scope, request)
    except (OSError, KeyError, TypeError, ValueError):
        return {'status': 'invalid', 'stage': stage}


if __name__ == '__main__':
    try:
        answer = observe(json.load(sys.stdin))
    except (TypeError, ValueError):
        answer = {'status': 'invalid'}
    print(json.dumps(answer))
