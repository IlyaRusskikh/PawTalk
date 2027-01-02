"""QA-only read of the exact installed Host successor after B38 closes a route."""

import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'apps/manager/linux'))

from pawtalk_manager import release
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
            record.get('containerID') != request['hostContainerID'] or
            command.get('hostAuthorityHead') != authority.get('committed', {}).get('digest')):
        return {'status': 'invalid'}
    return {'status': 'ready', 'revision': revision}


def observe(request):
    fields = {'hostDirectory', 'hostCommandRevision', 'hostContainerID',
              'project', 'relayId', 'generationId', 'hostImageDigest'}
    if (type(request) is not dict or request.keys() != fields or
            type(request['hostDirectory']) is not str or
            type(request['hostCommandRevision']) is not int or request['hostCommandRevision'] < 1 or
            any(type(request[name]) is not str for name in fields - {'hostDirectory', 'hostCommandRevision'})):
        return {'status': 'invalid'}
    try:
        root = Path(request['hostDirectory']).resolve(strict=True)
        digest = request['hostImageDigest']
        state = release.read_relay_installation(root)
        if (not release.DIGEST.fullmatch(digest) or not state or
                state['image'] != release.IMAGE + '@' + digest or state['project'] != request['project']):
            return {'status': 'invalid'}
        identity = InstalledCapacityHostIdentity(root)
        if identity.record['project'] != request['project']:
            return {'status': 'invalid'}
        journal = CapacityCommandJournal(root, request['project'], identity).read()
        floor = release.read_relay_recovery_floor(root)
        last = journal[-1] if journal else None
        if not last or last['phase'] != 'OPEN_CONFIRMED' or floor['authority']['pending'] is not None:
            return {'status': 'pending'}
        # The Compose fixture qualifies only its exact installed image in this subprocess.
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {digest: 3}, 'windows': {}}):
            scope = identity.current_scope()
        return classify_successor(last, floor, scope, request)
    except (OSError, KeyError, TypeError, ValueError):
        return {'status': 'invalid'}


if __name__ == '__main__':
    try:
        answer = observe(json.load(sys.stdin))
    except (TypeError, ValueError):
        answer = {'status': 'invalid'}
    print(json.dumps(answer))
