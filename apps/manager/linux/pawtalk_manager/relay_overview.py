"""Read the durable, host-local Relay checkpoint state for a Manager overview."""

import re
import stat
from pathlib import Path

from .config import lock
from .release import (
    DIGEST,
    IMAGE,
    read_relay_installation,
    read_relay_provisioning_marker,
    read_relay_recovery_floor,
    require_relay_recovery_artifact,
)


def _read_host_state(directory):
    # Controller can also consume this overview. Reuse its authority record
    # validators without a module import cycle or instantiating a runtime.
    from .controller import (
        _relay_authority_head,
        _relay_authority_quarantined,
        _relay_observation_matches,
        _relay_reset_intent,
        _require_relay_successor,
    )

    installed = read_relay_installation(directory)
    floor = read_relay_recovery_floor(directory)
    if floor is None:
        marker = read_relay_provisioning_marker(directory)
        if marker is not None or (installed or {}).get('relayRecoveryActivated', False) is not False:
            return 'unavailable'
        if installed is None:
            return 'not-installed'
    if installed is None:
        return 'unavailable'

    project, volume, image = (installed.get(key) for key in ('project', 'volume', 'image'))
    image_prefix = IMAGE + '@'
    if (not _relay_observation_matches(project, r'pawtalk-[a-f0-9]{12}')
            or not _relay_observation_matches(volume, re.escape(project) + r'(?:-restore-[a-f0-9]{12})?')
            or not isinstance(image, str) or not image.startswith(image_prefix)
            or not DIGEST.fullmatch(image[len(image_prefix):])
            or type(installed.get('relayRecoveryActivated', False)) is not bool):
        return 'unavailable'
    if floor is None:
        return 'not-configured'
    if floor['schema'] != 2:
        return 'unavailable'
    require_relay_recovery_artifact(floor, installed, windows=False)

    authority = floor['authority']
    required = {'relayId', 'generation', 'committed', 'pending'}
    if (not required <= authority.keys() <= required | {'genesisAvailable', 'quarantined', 'reset'}
            or any(not _relay_observation_matches(authority[key], r'[a-f0-9]{64}')
                   for key in ('relayId', 'generation'))):
        return 'unavailable'
    committed = _relay_authority_head(authority['committed'])
    pending = authority['pending']
    if pending is not None:
        _require_relay_successor(committed, _relay_authority_head(pending))
    genesis = 'genesisAvailable' in authority
    if genesis and (authority['genesisAvailable'] is not True or committed['revision'] != 1 or pending is not None):
        return 'unavailable'
    quarantined = _relay_authority_quarantined(authority)
    if 'reset' in authority:
        if not quarantined:
            return 'unavailable'
        _relay_reset_intent(authority)
    if quarantined:
        return 'quarantined'
    return 'transition' if genesis or pending is not None else 'checkpoint'


def read_relay_overview(directory):
    """Return independent host evidence without inspecting the room volume or runtime."""
    directory = Path(directory)
    try:
        try:
            status = directory.lstat()
        except FileNotFoundError:
            return {'hostState': 'not-installed'}
        if not stat.S_ISDIR(status.st_mode) or getattr(status, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return {'hostState': 'unavailable'}
        lock_path = directory / 'operation.lock'
        try:
            status = lock_path.lstat()
        except FileNotFoundError:
            pass  # The shared lock helper creates its coordination file when needed.
        else:
            if (not stat.S_ISREG(status.st_mode) or status.st_nlink != 1
                    or getattr(status, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                return {'hostState': 'unavailable'}
        with lock(lock_path, timeout=0):
            return {'hostState': _read_host_state(directory)}
    except (OSError, ValueError, RecursionError):
        return {'hostState': 'unavailable'}
