"""Read the exact live Community authority projection via the pinned Server image.

This verifies the committed SQLite snapshot in a separate read-only process.
It does not initialize a Host anchor or authorize disclosure by itself.
"""

import json
import re
import secrets

from .relay_community_disclosure_attestation import _scope
from .relay_community_disclosure_authority import _head
from .runtime import _docker_run


_IMAGE = re.compile(r'sha256:[a-f0-9]{64}\Z')


def _unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('Repeated Community disclosure verifier field')
        value[key] = item
    return value


def verify_live_projection(runtime, state, config, process, binding, scope, head, action):
    """Return literal True only while the same qualified room process is live."""
    scope, head = _scope(scope), _head(head)
    if (action not in ('activate', 'beginRuntime', 'beginMigration', 'observe', 'finalize', 'endRuntime')
            or type(binding) is not dict or set(binding) !=
            {'project', 'relayId', 'generation', 'runtimeId'}
            or scope['project'] != binding['project'] or scope['relayId'] != binding['relayId']
            or scope['generationId'] != binding['generation']
            or type(state) is not dict or state.get('project') != binding['project']
            or type(state.get('volume')) is not str or not state['volume']
            or process is None or not callable(getattr(process, 'require_live', None))):
        raise ValueError('Community disclosure verifier scope changed')
    process.require_live()
    runtime.check_volume(state)
    image = runtime.pinned_image(state)
    image_id = _docker_run('image', 'inspect', '--format', '{{.Id}}', image,
                           timeout=3).decode('ascii').strip()
    epoch = getattr(process, 'compose_epoch', None)
    def require_exact_container():
        info = runtime.container(state, config)
        running = info.get('State') or {}
        mounts = [entry for entry in info.get('Mounts') or []
                  if entry.get('Destination') == '/data']
        if (not _IMAGE.fullmatch(image_id) or type(epoch) is not tuple or len(epoch) != 3
                or info.get('Id') != epoch[0] or running.get('Pid') != epoch[1]
                or running.get('StartedAt') != epoch[2] or info.get('Image') != image_id
                or running.get('Running') is not True or running.get('Restarting') is not False
                or running.get('Paused') is not False or len(mounts) != 1
                or mounts[0].get('Type') != 'volume' or mounts[0].get('Name') != state['volume']):
            raise ValueError('Community disclosure verifier process changed')
    require_exact_container()
    process.require_live()
    nonce = secrets.token_hex(32)
    request = json.dumps({'scope': scope, 'head': head, 'nonce': nonce},
                         separators=(',', ':'), sort_keys=True).encode('ascii')
    # Docker exec creates a separate process from the verified installed image
    # in the exact pinned container. The worker opens SQLite mode=ro and
    # recomputes the full authority projection; it never accepts a cache value.
    worker = ('relay-community-disclosure-verify-legacy' if action == 'beginMigration'
              else 'relay-community-disclosure-verify')
    result = _docker_run('exec', '-i', epoch[0], '/pawtalk', 'serve',
                         worker, input=request, timeout=4)
    if len(result) > 1024:
        raise ValueError('Community disclosure verifier response too large')
    response = json.loads(result, object_pairs_hook=_unique_pairs)
    process.require_live()
    runtime.check_volume(state)
    require_exact_container()
    process.require_live()
    if (type(response) is not dict or set(response) != {'schema', 'nonce', 'head'}
            or type(response['schema']) is not int
            or response['schema'] != (2 if action == 'beginMigration' else 1)
            or response['nonce'] != nonce or response['head'] != head):
        raise ValueError('Community disclosure verifier response changed')
    return True


__all__ = ['verify_live_projection']
