"""Bounded GitHub discovery and component-specific Ed25519 trust verification."""
import base64
import http.client
import json
import os
import re
import ssl
import stat
import subprocess
import tempfile
import time
import urllib.parse
import urllib.error
import urllib.request
from pathlib import Path
from .platforms import WINDOWS, host

REPO = "IlyaRusskikh/PawTalk"
IMAGE = "ghcr.io/ilyarusskikh/pawtalk-server"
VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")

# The legacy signed manifest describes a fresh API 2 install. These exact
# published artifacts also support an already activated API 3/data schema 4 room.
PROTECTED_SERVER_ARTIFACTS = {
    '0.15.0': (
        'sha256:29d57e9ea010945c4127da433a2309a5a19482f9ef37eb55e990ffa61d6fc7f9',
        '744c388a15dd574bb2b097f6b188a41dba1c3f36c0da7d0342400ae78c856aeb',
    ),
}


def supports_protected_server(manifest):
    windows_sha256 = manifest.get('windows', {}).get('sha256')
    return PROTECTED_SERVER_ARTIFACTS.get(manifest['version']) == (manifest['digest'], windows_sha256)


def semver(value):
    m = VERSION.fullmatch(value) if isinstance(value, str) else None
    if not m:
        raise ValueError("Invalid SemVer")
    pre = m[4]
    if pre and any(v.isdigit() and len(v) > 1 and v.startswith("0") for v in pre.split(".")):
        raise ValueError("Invalid prerelease")
    return (*map(int, m.groups()[:3]), 1 if pre is None else 0,
            tuple((0, int(v)) if v.isdigit() else (1, v) for v in (pre.split(".") if pre else [])))


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def loads(raw):
    return json.loads(raw, object_pairs_hook=no_duplicates)


FLOOR_FILE = 'relay-recovery-floor.json'
RELAY_HOST_CUTOVER_FILE = 'relay-host-authority-cutover-v1.json'
RELAY_HOST_LINEAGE_FILE = 'relay-floor-lineage.journal'
RELAY_PROVISIONED_FILE = 'relay-recovery-provisioned.json'
RELAY_DENY_POLICY_FILE = 'relay-deny-policy-v1.json'
RELAY_DENY_POLICY_MARKER = 'relay-deny-policy-activated-v1.json'
RELAY_DENY_POLICY_KEY = 'relay-deny-policy-key-v1'
RELAY_PREACCEPT_MARKER = 'relay-preaccept-activated-v1.json'
RELAY_DECISION_MARKER = 'relay-decision-head-activated-v1.json'
RELAY_SUCCESSOR_PREKEY_MARKER = 'relay-successor-prekey-activated-v1.json'
RELAY_V2_BUDGET_MARKER = 'relay-v2-budget-activated-v1.json'
RELAY_V2_BUDGET_APPROVAL = 'relay-v2-budget-approval-v5.json'
RELAY_F7_LEASE_MARKER = 'relay-f7-lease-marker-migration-v1.json'
COMMUNITY_ONLY_BRIDGE_FILE = 'relay-community-only-bridge-v1.json'
RELAY_DENY_POLICY_PROTOCOL = 3
RELAY_PREACCEPT_PROTOCOL = 4
RELAY_DECISION_PROTOCOL = 5
RELAY_SUCCESSOR_PREKEY_PROTOCOL = 6
RELAY_V2_BUDGET_PROTOCOL = 7
RELAY_F7_LEASE_PROTOCOL = 8
_FLOOR_LIMIT = 4096

# Add exact artifacts after their recovery protocol is qualified. Version
# numbers and metadata restored from a Server backup cannot certify support.
RELAY_RECOVERY_ARTIFACTS = {
    'compose': {},
    'windows': {},
}

# Qualified separately from Relay recovery. An exact bridge artifact may run
# Community with Relay authority absent when the Relay gate is unavailable.
# No artifact is admitted until its installed startup path is verified.
COMMUNITY_ONLY_BRIDGE_ARTIFACTS = {
    'compose': set(),
    'windows': set(),
}


def _read_relay_file(path, limit, label):
    try:
        expected = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise ValueError('Unable to inspect ' + label) from error
    if (not stat.S_ISREG(expected.st_mode) or expected.st_nlink != 1
            or getattr(expected, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError('Unsafe ' + label)
    try:
        with path.open('rb') as record:
            if not os.path.samestat(expected, os.fstat(record.fileno())):
                raise ValueError(label + ' changed during verification')
            raw = record.read(limit + 1)
        if len(raw) > limit:
            raise ValueError(label + ' is too large')
        return raw
    except (OSError, ValueError) as error:
        raise ValueError('Unable to read ' + label) from error


def _read_relay_record(path, limit, label):
    raw = _read_relay_file(path, limit, label)
    if raw is None:
        return None
    try:
        value = loads(raw.decode('utf-8'))
        if not isinstance(value, dict):
            raise ValueError('Invalid ' + label)
        return value
    except (OSError, ValueError) as error:
        raise ValueError('Unable to read ' + label) from error


def _validate_floor(floor):
    fields = {'schema', 'project', 'minimumProtocol'}
    if (type(floor.get('schema')) is not int
            or not ((floor['schema'] == 1 and set(floor) == fields)
                    or (floor['schema'] == 2 and set(floor) == fields | {'authority'}
                        and isinstance(floor['authority'], dict)))
            or not isinstance(floor['project'], str)
            or not re.fullmatch(r'pawtalk-[a-f0-9]{12}', floor['project'])
            or type(floor['minimumProtocol']) is not int
            or not 1 <= floor['minimumProtocol'] <= 65535):
        raise ValueError('Invalid Relay recovery floor')


def read_relay_provisioning_marker(directory):
    marker = _read_relay_record(directory / RELAY_PROVISIONED_FILE, _FLOOR_LIMIT, 'Relay provisioning marker')
    if marker is not None and (set(marker) != {'schema', 'project'} or type(marker['schema']) is not int
                               or marker['schema'] != 1 or not isinstance(marker['project'], str)
                               or not re.fullmatch(r'pawtalk-[a-f0-9]{12}', marker['project'])):
        raise ValueError('Invalid Relay provisioning marker')
    return marker


def has_relay_deny_policy_evidence(directory):
    # Even a partial publication requires recovery. Existence tightens the
    # launcher fence and supplies no authority to open Relay.
    for name in (RELAY_DENY_POLICY_MARKER, RELAY_DENY_POLICY_FILE, RELAY_DENY_POLICY_KEY):
        try:
            (directory / name).lstat()
        except FileNotFoundError:
            continue
        return True
    return False


def has_relay_preaccept_evidence(directory):
    # Either platform's retained intent is a one-way launch fence, never a
    # proof of v4 authority. The Windows Host verifies its intent MAC.
    # A partial migration must not resurrect the v3 projection or issuer.
    for name in (RELAY_PREACCEPT_MARKER, 'relay-preaccept-migration-v1.json'):
        try:
            (directory / name).lstat()
        except FileNotFoundError:
            continue
        return True
    return False


def has_relay_decision_evidence(directory):
    # Presence of a partial v5 intent is an irreversible launch fence.
    for name in (RELAY_DECISION_MARKER, 'relay-decision-migration-v1.json'):
        try:
            (directory / name).lstat()
        except FileNotFoundError:
            continue
        return True
    return False


def has_relay_successor_prekey_evidence(directory):
    # Even an unfinished F6 intent permanently fences older Relay launchers.
    for name in (RELAY_SUCCESSOR_PREKEY_MARKER, 'relay-successor-prekey-migration-v1.json'):
        try:
            (directory / name).lstat()
        except FileNotFoundError:
            continue
        return True
    return False


def has_relay_v2_budget_evidence(directory):
    # A selected plan or unfinished F7 transition is a negative launch fence
    # for F6 and older launchers; neither file alone authorizes the new lane.
    for name in (RELAY_V2_BUDGET_APPROVAL, RELAY_V2_BUDGET_MARKER,
                 'relay-v2-budget-migration-v1.json',
                 'relay-v2-broker-checkpoint-v1.json'):
        try:
            (directory / name).lstat()
        except FileNotFoundError:
            continue
        return True
    return False


def has_relay_f7_lease_marker_evidence(directory):
    # Even an unfinished F8 intent permanently fences protocol-7 launchers.
    try:
        (directory / RELAY_F7_LEASE_MARKER).lstat()
    except FileNotFoundError:
        return False
    return True


def has_relay_capacity_evidence(directory):
    """A partial capacity publication must never reopen the legacy Relay path.

    The witness and command roots survive Server backup/reset separately from
    the control directory. Presence is a fence, never proof of a valid policy.
    """
    local = ('relay-capacity-operator-intent.v1.json',
             'relay-capacity-runtime-rebound.v1.json',
             'relay-capacity-first-intent.v1.json',
             'relay-capacity.key', 'relay-capacity-policy.journal',
             'relay-capacity-head.journal', 'relay-capacity-authority-anchor.journal')
    independent = ('pawtalk-relay-capacity-witness',
                   'pawtalk-relay-capacity-command', 'pawtalk-relay-capacity-schema',
                   'pawtalk-host-identity')
    paths = [directory / name for name in local]
    # Initializing each independent root precedes its first file. A crash in
    # that gap is already an incomplete migration, not a fresh installation.
    paths.extend(directory.parent / root for root in independent)
    for path in paths:
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        return True
    return False


def has_relay_native_host_evidence(directory):
    # A migration intent is already a negative Relay launch fence. A missing
    # or corrupt witness after cutover must never restore the Python writer.
    # Creating the protected key directory is itself an irreversible attempt
    # at first activation. A crash before the key file or marker must not look
    # like a fresh installation and silently mint a replacement identity.
    for name in (RELAY_HOST_CUTOVER_FILE, RELAY_HOST_LINEAGE_FILE,
                 'relay-host-authority'):
        try:
            (directory / name).lstat()
        except FileNotFoundError:
            continue
        return True
    return False


def has_relay_recovery_evidence(directory):
    if (has_relay_deny_policy_evidence(directory) or has_relay_capacity_evidence(directory)
            or has_relay_native_host_evidence(directory) or has_relay_preaccept_evidence(directory)
            or has_relay_decision_evidence(directory) or has_relay_successor_prekey_evidence(directory)
            or has_relay_v2_budget_evidence(directory)
            or has_relay_f7_lease_marker_evidence(directory)):
        return True
    for name in (FLOOR_FILE, RELAY_HOST_CUTOVER_FILE, RELAY_HOST_LINEAGE_FILE,
                 RELAY_PROVISIONED_FILE, COMMUNITY_ONLY_BRIDGE_FILE,
                 'relay-final-checkpoint.sqlite',
                 'relay-reset-operation.json', 'relay-reset-protected-scope.json',
                 'relay-reset-community-handoff-v1.json', 'relay-restore-receipt.json'):
        try:
            (directory / name).lstat()
        except FileNotFoundError:
            continue
        return True
    return False


def require_legacy_relay_authority(directory, floor):
    """Keep legacy commands closed even when activated policy evidence is lost."""
    if has_relay_native_host_evidence(directory):
        raise ValueError('This Relay requires native Host authority')
    if has_relay_preaccept_evidence(directory):
        raise ValueError('This Relay requires the pre-accept Host protocol')
    if has_relay_decision_evidence(directory):
        raise ValueError('This Relay requires the decision-head Host protocol')
    if has_relay_successor_prekey_evidence(directory):
        raise ValueError('This Relay requires the successor-prekey Host protocol')
    if has_relay_v2_budget_evidence(directory):
        raise ValueError('This Relay requires the v2 mailbox budget Host protocol')
    if has_relay_f7_lease_marker_evidence(directory):
        raise ValueError('This Relay requires the F7 lease-marker Host protocol')
    if ((floor is not None and floor['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL)
            or has_relay_deny_policy_evidence(directory)):
        raise ValueError('This Relay requires the negotiated deny policy bridge')
    if has_relay_capacity_evidence(directory):
        raise ValueError('This Relay requires the negotiated capacity policy bridge')


def read_relay_recovery_floor(directory):
    floor = _read_relay_record(directory / FLOOR_FILE, _FLOOR_LIMIT, 'Relay recovery floor')
    if floor is not None:
        _validate_floor(floor)
        preaccept = has_relay_preaccept_evidence(directory)
        if floor['minimumProtocol'] in (RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL,
                                        RELAY_SUCCESSOR_PREKEY_PROTOCOL) and not preaccept:
            raise ValueError('Relay pre-accept Host migration is incomplete')
        if floor['minimumProtocol'] in (RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL) and not has_relay_decision_evidence(directory):
            raise ValueError('Relay decision-head Host migration is incomplete')
        if floor['minimumProtocol'] == RELAY_SUCCESSOR_PREKEY_PROTOCOL and not has_relay_successor_prekey_evidence(directory):
            raise ValueError('Relay successor-prekey Host migration is incomplete')
        if floor['minimumProtocol'] >= RELAY_V2_BUDGET_PROTOCOL and not has_relay_v2_budget_evidence(directory):
            raise ValueError('Relay v2 budget Host migration is incomplete')
        if floor['minimumProtocol'] == RELAY_F7_LEASE_PROTOCOL and not has_relay_f7_lease_marker_evidence(directory):
            raise ValueError('Relay F7 lease-marker Host migration is incomplete')
        marker = read_relay_provisioning_marker(directory)
        if (floor['schema'] == 2 and marker is None
                or marker is not None and (floor['schema'] != 2 or marker['project'] != floor['project'])):
            raise ValueError('Missing or mismatched Relay provisioning marker')
    return floor


def read_relay_installation(directory):
    return _read_relay_record(directory / 'installed.json', 4 * 1024 * 1024, 'installed Server state')


def require_compatible_relay_server(directory, state, *, windows, qa_f8_image=None):
    """Fence managed launches after Relay provisioning, without opening Relay."""
    # A retained native Windows lineage cannot be checked by the Python
    # launcher. The exact qualified Community-only bridge remains available.
    if has_relay_native_host_evidence(directory):
        raise ValueError('Native Relay Host authority requires requalification')
    try:
        (directory / COMMUNITY_ONLY_BRIDGE_FILE).lstat()
    except FileNotFoundError:
        pass
    else:
        raise ValueError('Community-only bridge requires Relay requalification')
    floor = read_relay_recovery_floor(directory)
    if floor is None:
        # A stale backup can neither authorize startup nor clear an existing floor.
        installed = read_relay_installation(directory)
        if (has_relay_recovery_evidence(directory)
                or state.get('relayRecoveryActivated', False) is not False
                or 'relayRoomRestoreOperation' in state
                or 'relayRoomRestoreOperation' in (installed or {})
                or (installed or {}).get('relayRecoveryActivated', False) is not False):
            raise ValueError('Missing Relay recovery floor for an activated installation')
        return False
    require_relay_community_artifact(directory, floor, state, windows=windows)
    # A v4 artifact receipt alone cannot establish the new Host projection.
    # Keep launch closed until the stopped migration and runtime wire prove it.
    if (floor['minimumProtocol'] >= RELAY_PREACCEPT_PROTOCOL or has_relay_preaccept_evidence(directory)
            or has_relay_decision_evidence(directory) or has_relay_successor_prekey_evidence(directory)
            or has_relay_v2_budget_evidence(directory)
            or has_relay_f7_lease_marker_evidence(directory)):
        if qa_f8_image is None:
            raise ValueError('Relay pre-accept Host startup is not qualified')
        if (windows or not isinstance(qa_f8_image, str) or not DIGEST.fullmatch(qa_f8_image)
                or state.get('image') != IMAGE + '@' + qa_f8_image
                or floor['project'] != state.get('project')
                or RELAY_RECOVERY_ARTIFACTS['compose'].get(qa_f8_image) != RELAY_F7_LEASE_PROTOCOL
                or floor['minimumProtocol'] != RELAY_F7_LEASE_PROTOCOL
                or floor['authority']['pending'] is not None
                or not all(check(directory) for check in (
                    has_relay_deny_policy_evidence, has_relay_capacity_evidence,
                    has_relay_preaccept_evidence, has_relay_decision_evidence,
                    has_relay_successor_prekey_evidence, has_relay_v2_budget_evidence,
                    has_relay_f7_lease_marker_evidence))):
            raise ValueError('F8 QA image or Host migration is not qualified')
        from .relay_f7_lease_marker_migration import qualified_host_marker
        qualified_host_marker(directory, state, floor, live=True)
    return True


def community_start_mode(directory, state, *, windows, qa_f8_image=None):
    """Select an exact, authority-free Community launch or keep Relay fenced."""
    try:
        require_compatible_relay_server(directory, state, windows=windows, qa_f8_image=qa_f8_image)
    except ValueError:
        if not has_relay_recovery_evidence(directory):
            raise
        if windows:
            artifact = state.get('windows')
            checksum = artifact.get('sha256') if isinstance(artifact, dict) else None
            qualified = (not state.get('localPackage') and isinstance(checksum, str)
                         and re.fullmatch(r'[a-f0-9]{64}', checksum)
                         and checksum in COMMUNITY_ONLY_BRIDGE_ARTIFACTS['windows'])
        else:
            image = state.get('image')
            prefix = IMAGE + '@'
            qualified = (isinstance(image, str) and image.startswith(prefix)
                         and DIGEST.fullmatch(image[len(prefix):])
                         and image[len(prefix):] in COMMUNITY_ONLY_BRIDGE_ARTIFACTS['compose'])
        # A Community-only bridge is still a Server binary. Once a retained
        # F7 intent or floor exists, do not launch an older Relay-unaware
        # binary that can write Community state without understanding schema5.
        f7 = has_relay_v2_budget_evidence(directory)
        f8 = has_relay_f7_lease_marker_evidence(directory)
        try:
            floor = read_relay_recovery_floor(directory)
        except ValueError:
            # A syntactically valid retained floor may say protocol 7 while
            # its separate migration marker is missing. That is still a
            # downgrade fence for a Community-only binary.
            try:
                floor = _read_relay_record(directory / FLOOR_FILE, _FLOOR_LIMIT, 'Relay recovery floor')
            except ValueError:
                floor = None
        if (isinstance(floor, dict) and type(floor.get('minimumProtocol')) is int
                and floor['minimumProtocol'] >= RELAY_V2_BUDGET_PROTOCOL):
            f7 = True
            f8 = f8 or floor['minimumProtocol'] >= RELAY_F7_LEASE_PROTOCOL
        if f7:
            if windows:
                qualified = qualified and RELAY_RECOVERY_ARTIFACTS['windows'].get(checksum, 0) >= RELAY_V2_BUDGET_PROTOCOL
            else:
                qualified = qualified and RELAY_RECOVERY_ARTIFACTS['compose'].get(image[len(prefix):], 0) >= RELAY_V2_BUDGET_PROTOCOL
        if f8:
            if windows:
                qualified = qualified and RELAY_RECOVERY_ARTIFACTS['windows'].get(checksum, 0) >= RELAY_F7_LEASE_PROTOCOL
            else:
                qualified = qualified and RELAY_RECOVERY_ARTIFACTS['compose'].get(image[len(prefix):], 0) >= RELAY_F7_LEASE_PROTOCOL
        if not qualified:
            raise
        return 'community-only'
    return 'relay-eligible'


def record_community_only_bridge(directory, state, *, windows):
    """Persist a Relay-closing barrier before starting Community without Relay."""
    if community_start_mode(directory, state, windows=windows) != 'community-only':
        raise ValueError('Community-only bridge is not qualified for this launch')
    try:
        (directory / COMMUNITY_ONLY_BRIDGE_FILE).lstat()
    except FileNotFoundError:
        pass
    else:
        return
    from .config import save
    marker = {
        'schema': 1, 'project': state['project'], 'image': None if windows else state.get('image'),
        'windows': windows,
    }
    if windows:
        marker['windowsSha256'] = state['windows']['sha256']
    save(directory / COMMUNITY_ONLY_BRIDGE_FILE, marker)


def require_windows_community_only_bridge(directory, state):
    """The LocalService child may read this barrier, never create it."""
    marker = _read_relay_record(directory / COMMUNITY_ONLY_BRIDGE_FILE,
                                _FLOOR_LIMIT, 'Community-only bridge')
    artifact = state.get('windows')
    checksum = artifact.get('sha256') if isinstance(artifact, dict) else None
    if (marker is None or set(marker) != {'schema', 'project', 'image', 'windows', 'windowsSha256'}
            or type(marker['schema']) is not int or marker['schema'] != 1
            or not isinstance(marker['project'], str)
            or not re.fullmatch(r'pawtalk-[a-f0-9]{12}', marker['project'])
            or marker.get('project') != state.get('project')
            or marker.get('image') is not None
            or marker.get('windows') is not True
            or not isinstance(marker.get('windowsSha256'), str)
            or not re.fullmatch(r'[a-f0-9]{64}', marker['windowsSha256'])
            or marker.get('windowsSha256') != checksum):
        raise ValueError('Windows Community-only bridge is missing or does not match the selected Server')


def require_relay_community_artifact(directory, floor, state, *, windows):
    """Apply the retained policy fence to an already validated Host floor."""
    if floor['minimumProtocol'] < RELAY_DENY_POLICY_PROTOCOL and has_relay_deny_policy_evidence(directory):
        floor = floor | {'minimumProtocol': RELAY_DENY_POLICY_PROTOCOL}
    if floor['minimumProtocol'] < RELAY_PREACCEPT_PROTOCOL and has_relay_preaccept_evidence(directory):
        floor = floor | {'minimumProtocol': RELAY_PREACCEPT_PROTOCOL}
    if floor['minimumProtocol'] < RELAY_DECISION_PROTOCOL and has_relay_decision_evidence(directory):
        floor = floor | {'minimumProtocol': RELAY_DECISION_PROTOCOL}
    if floor['minimumProtocol'] < RELAY_SUCCESSOR_PREKEY_PROTOCOL and has_relay_successor_prekey_evidence(directory):
        floor = floor | {'minimumProtocol': RELAY_SUCCESSOR_PREKEY_PROTOCOL}
    if floor['minimumProtocol'] < RELAY_V2_BUDGET_PROTOCOL and has_relay_v2_budget_evidence(directory):
        floor = floor | {'minimumProtocol': RELAY_V2_BUDGET_PROTOCOL}
    if floor['minimumProtocol'] < RELAY_F7_LEASE_PROTOCOL and has_relay_f7_lease_marker_evidence(directory):
        floor = floor | {'minimumProtocol': RELAY_F7_LEASE_PROTOCOL}
    require_relay_recovery_artifact(floor, state, windows=windows)


def require_relay_recovery_artifact(floor, state, *, windows):
    _validate_floor(floor)
    if floor['project'] != state.get('project'):
        raise ValueError('Relay recovery floor belongs to another installation')

    if windows:
        artifact = state.get('windows')
        checksum = artifact.get('sha256') if isinstance(artifact, dict) else None
        if (state.get('localPackage') or not isinstance(checksum, str)
                or not re.fullmatch(r'[a-f0-9]{64}', checksum)):
            raise ValueError('Unverified Server package for Relay recovery')
        protocol = RELAY_RECOVERY_ARTIFACTS['windows'].get(checksum, 0)
    else:
        image = state.get('image')
        prefix = IMAGE + '@'
        if not isinstance(image, str) or not image.startswith(prefix) or not DIGEST.fullmatch(image[len(prefix):]):
            raise ValueError('Unverified Server image for Relay recovery')
        protocol = RELAY_RECOVERY_ARTIFACTS['compose'].get(image[len(prefix):], 0)
    if protocol < floor['minimumProtocol']:
        raise ValueError('Server does not meet the Relay recovery protocol floor')


def allowed_url(url, api=False):
    if not isinstance(url,str):
        raise ValueError('Invalid release URL')
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or u.username or u.password or u.port or u.fragment:
        raise ValueError("Unsafe release URL")
    if api:
        prefix = '/repos/'+REPO.lower()+'/releases'
        if u.netloc != "api.github.com" or not (u.path.lower() == prefix or u.path.lower().startswith(prefix+'/')):
            raise ValueError("Unexpected metadata origin")
    elif u.netloc == "github.com":
        parts = u.path.split('/')
        if len(parts) < 7 or '/'.join(parts[1:3]).lower() != REPO.lower() or parts[3:5] != ['releases','download'] or u.query:
            raise ValueError("Unexpected asset origin")
    elif u.netloc != "release-assets.githubusercontent.com":
        raise ValueError("Unexpected download origin")


class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        allowed_url(newurl,api=urllib.parse.urlsplit(newurl).hostname == 'api.github.com')
        return super().redirect_request(request, fp, code, msg, headers, newurl)


class DownloadError(RuntimeError):
    def __init__(self, url, attempts):
        self.host = urllib.parse.urlsplit(url).hostname
        self.attempts = attempts
        # Do not expose signed redirect query strings in console output.
        super().__init__(f'Download failed from {self.host} after {attempts} attempts')


def fetch(url, limit=1024 * 1024, api=False, *, timeout=30, attempts=3):
    allowed_url(url, api)
    request = urllib.request.Request(url, headers={"User-Agent": "PawTalk-host", "Accept": "application/vnd.github+json"})
    for attempt in range(1, attempts+1):
        try:
            with urllib.request.build_opener(Redirect()).open(request, timeout=timeout) as response:
                data = response.read(limit + 1)
                if len(data) > limit:
                    raise ValueError("Release response too large")
                length = response.headers.get('Content-Length')
                if length is not None and len(data) < int(length):
                    raise http.client.IncompleteRead(data)
            return data
        except urllib.error.HTTPError as error:
            error.close()
            if error.code not in (408, 429, 500, 502, 503, 504):
                raise
            failure = error
        except (OSError, http.client.IncompleteRead) as error:
            reason = error.reason if isinstance(error, urllib.error.URLError) else error
            if not isinstance(reason, (ConnectionError, TimeoutError, http.client.IncompleteRead, ssl.SSLEOFError)):
                raise
            failure = error
        if attempt == attempts:
            raise DownloadError(url, attempt) from failure
        time.sleep(attempt)


def select(releases, component):
    if component not in ("server", "manager"):
        raise ValueError("Invalid release selector")
    result = []
    for release in releases:
        if not isinstance(release,dict):
            raise ValueError('Invalid GitHub release entry')
        tag = release.get("tag_name", "")
        prefix = component + "-v"
        if release.get("draft") or not isinstance(tag, str) or not tag.startswith(prefix):
            continue
        try:
            version = tag[len(prefix):]
            order = semver(version)
        except ValueError:
            continue
        result.append((order, release, version))
    return sorted(result, key=lambda entry: entry[0], reverse=True)


def verify(raw, component, keys, now=None):
    if len(raw) > 16384 or component not in ("server", "manager"):
        raise ValueError("Invalid manifest size/type")
    envelope = loads(raw)
    if not isinstance(envelope,dict) or not all(isinstance(envelope.get(k),str) for k in ['keyId','payload','signature']):
        raise ValueError('Invalid signature envelope')
    if not isinstance(keys,dict) or not isinstance(keys.get(component),dict):
        raise ValueError('Invalid component trust roots')
    key = keys[component].get(envelope.get("keyId"))
    if not key:
        raise ValueError("Untrusted signing key")
    payload = base64.b64decode(envelope["payload"], validate=True)
    signature = base64.b64decode(envelope["signature"], validate=True)
    if len(signature) != 64:
        raise ValueError("Invalid Ed25519 signature")
    if WINDOWS:
        checked = host('verify',input=json.dumps(dict(publicKey=key,payload=envelope['payload'],signature=envelope['signature'])).encode())
    else:
        with tempfile.TemporaryDirectory(prefix="pawtalk-verify-") as directory:
            p = Path(directory)
            (p / "public.pem").write_text(key, encoding="utf-8")
            (p / "payload").write_bytes(payload)
            (p / "signature").write_bytes(signature)
            public = subprocess.run(['openssl','pkey','-pubin','-in',str(p/'public.pem'),'-pubout','-outform','DER'],capture_output=True,timeout=10)
            if public.returncode or len(public.stdout) != 44 or not public.stdout.startswith(bytes.fromhex('302a300506032b6570032100')):
                raise ValueError('Expected an Ed25519 trust root')
            checked = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(p / "public.pem"), "-rawin",
                                      "-in", str(p / "payload"), "-sigfile", str(p / "signature")], capture_output=True, timeout=10)
    if checked.returncode:
        raise ValueError("Manifest signature failed")
    m = loads(payload)
    if not isinstance(m,dict):
        raise ValueError('Invalid manifest object')
    now = int(time.time()) if now is None else now
    if type(m.get('schema')) is not int or m.get("schema") != 1 or m.get("component") != component or m.get("repository") != REPO:
        raise ValueError("Manifest type/repository mismatch")
    semver(m.get("version"))
    if m.get("channel") not in ("stable", "preview") or ("-" in m["version"] and m["channel"] != "preview"):
        raise ValueError("Invalid signed channel")
    if any(type(m.get(k)) is not int for k in ("publishedAt", "expiresAt")) or not m["publishedAt"] <= now + 300 or not now < m["expiresAt"] <= m["publishedAt"] + 366 * 86400:
        raise ValueError("Expired/invalid manifest")
    if any(type(m.get(k)) is not int or m[k] != 2 for k in ['apiProtocol','dataSchema']):
        raise ValueError("Unsupported protocol/data schema")
    if component == "server":
        if m.get("image") != IMAGE or not isinstance(m.get('digest'),str) or not DIGEST.fullmatch(m['digest']):
            raise ValueError("Invalid server image/digest")
        if 'windows' in m:
            a = m['windows']
            if not isinstance(a,dict) or a.get('name') != 'PawTalk.Server.'+m['version']+'.windows-x64.zip' or not re.fullmatch(r'[a-f0-9]{64}',str(a.get('sha256',''))) or type(a.get('size')) is not int or not 0<a['size']<=256*1024*1024:
                raise ValueError('Invalid Windows Server artifact')
    else:
        if m.get("bundle") != "PawTalk.Manager." + m["version"] + ".tar.gz" or not isinstance(m.get('sha256'),str) or not re.fullmatch(r"[a-f0-9]{64}", m['sha256']) or type(m.get("size")) is not int or not 0 < m["size"] <= 16 * 1024 * 1024:
            raise ValueError("Invalid manager bundle")
        if any(type(m.get(k)) is not int or m[k] != 1 for k in ['launcherProtocol','configSchema']):
            raise ValueError("Unsupported launcher/config contract")
        for field, prefix in (('windowsInstaller', 'PawTalk.Server.Manager.Setup.'),
                              ('windowsTuiInstaller', 'PawTalk.Server.Manager.TUI.Setup.')):
            if field not in m:
                continue
            a = m[field]
            if not isinstance(a,dict) or a.get('name') != prefix+m['version']+'.exe' or not re.fullmatch(r'[a-f0-9]{64}',str(a.get('sha256',''))) or type(a.get('size')) is not int or not 0<a['size']<=256*1024*1024:
                raise ValueError('Invalid Windows Manager installer')
    m['_signed'] = raw.decode('utf-8') if isinstance(raw,bytes) else raw
    return m


def discover(component, keys, get=fetch):
    releases = []
    for page in range(1, 101):
        batch = loads(get(f"https://api.github.com/repos/{REPO}/releases?per_page=100&page={page}", 4 * 1024 * 1024, api=True))
        if not isinstance(batch, list):
            raise ValueError("Invalid GitHub releases")
        releases.extend(batch)
        if len(batch) < 100:
            break
    else:
        raise ValueError("Release pagination limit exceeded; cannot determine latest")
    candidates = select(releases, component)
    if not candidates:
        return None
    _, release, version = candidates[0]
    name = component + "-manifest.json"
    expected = f"https://github.com/{REPO}/releases/download/{component}-v{version}/{name}"
    def matches(asset):
        if not isinstance(asset,dict) or asset.get('name') != name or asset.get('state') != 'uploaded':
            return False
        url = asset.get('browser_download_url','')
        try:
            allowed_url(url)
            actual = urllib.parse.urlsplit(url)
            return actual.hostname == 'github.com' and actual.path.split('/')[3:] == urllib.parse.urlsplit(expected).path.split('/')[3:]
        except ValueError:
            return False
    assets = [a for a in release.get("assets", []) if matches(a)]
    if len(assets) != 1:
        raise ValueError("Missing/ambiguous signed manifest asset")
    raw = get(assets[0]['browser_download_url'], 16384)
    m = verify(raw, component, keys)
    if m["version"] != version or (m["channel"] == "preview") != bool(release.get("prerelease")):
        raise ValueError("Release/manifest binding mismatch")
    return m


def verify_historical(raw,component,keys):
    envelope = loads(raw)
    saved = loads(base64.b64decode(envelope['payload'],validate=True))
    return verify(raw,component,keys,now=saved['publishedAt'])


def verify_snapshot(meta,keys):
    """Authenticate the saved executable reference, allowing an old backup's age.

    Freshness applies to discovery, not an explicitly confirmed historical restore.
    The original publication/expiry interval must still have been valid.
    """
    state = meta['state']
    m = verify_historical(state['serverManifest'],'server',keys)
    if state['version'] != m['version'] or state['image'] != m['image']+'@'+m['digest'] or state['dataSchema'] != m['dataSchema']:
        raise ValueError('Backup image/version does not match the signed Server receipt')
    if state.get('windows') != m.get('windows'):
        raise ValueError('Backup Windows artifact differs from the signed Server receipt')
    return m
