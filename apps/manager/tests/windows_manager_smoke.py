"""Disposable native lifecycle; --scm uses real Windows SCM, otherwise console SCM protocol."""
import ctypes
import atexit
from collections import deque
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import time
from types import SimpleNamespace
from unittest.mock import patch

fixtures,stage = map(Path,sys.argv[1:3])
repository = Path(__file__).resolve().parents[3]
sys.path.insert(0,str(Path(__file__).resolve().parent))
from windows_smoke_support import assert_manager_only_layout, remove_owned_tree
sys.path.insert(0,str(stage/'bootstrap/manager'))
from pawtalk_manager import bundles, native, release, preflight, cli
from pawtalk_manager.config import atomic, lock
from pawtalk_manager.controller import Controller
from pawtalk_manager.platforms import host as real_host, protect
from protected_migration_smoke import activate_and_verify

preflight.supported_windows()
assert subprocess.run([str(stage/'pawtalk-server-tray.exe'),'--self-test'],capture_output=True,timeout=45).returncode==0,'GUI -> Python -> console host DPAPI protocol failed'
scm = '--scm' in sys.argv
if '--installer' in sys.argv and not scm:
    raise RuntimeError('--installer requires --scm and Administrator')
if '--ear23-community-scm' in sys.argv and not scm:
    raise RuntimeError('--ear23-community-scm requires isolated real SCM')
native_cutover_qa = '--ear23-native-cutover-scm' in sys.argv
native_restart_qa = '--ear23-native-restart-scm' in sys.argv
native_cutover_qa = native_cutover_qa or native_restart_qa
friends_managed_e2e = '--friends-managed-e2e' in sys.argv
friends_managed_dm03 = '--friends-managed-dm03' in sys.argv
if friends_managed_dm03 and not friends_managed_e2e:
    raise RuntimeError('Installed DM03 requires the managed Friends Relay fixture')
if friends_managed_e2e and not (native_cutover_qa and native_restart_qa):
    raise RuntimeError('Installed Friends and B38 integration requires the managed Relay successor restart')
if native_cutover_qa and not scm:
    raise RuntimeError('Native Relay cutover QA requires isolated real SCM')
if not scm:
    # Native registration requires a protected installation directly under
    # ProgramData; the TEMP-backed console fixture cannot launch Server.
    raise RuntimeError('Windows Server smoke requires --scm with an elevated ProgramData installation')
root = (Path(os.environ['ProgramData'])/('PawTalk-CI-'+fixtures.name.removeprefix('pawtalk-windows-manager-'))) if scm else fixtures/'host'
roots = [root]
if scm and not ctypes.windll.shell32.IsUserAnAdmin():
    raise RuntimeError('--scm requires Administrator; do not silently skip service verification')
build_stage = stage
bootstrap = None
if scm:
    # SCM runs under different accounts; do not assume the runner workspace
    # grants LocalService access to its binaries/runtime.
    # Native cutover qualifies the same canonical protected install path that
    # the production Host accepts. Refuse an existing installation outright.
    bootstrap=(Path(os.environ['ProgramData'])/'PawTalk Server Manager'
               if native_cutover_qa else root.with_name(root.name+'-bootstrap'))
    if bootstrap.exists():raise RuntimeError('Disposable bootstrap already exists')
    shutil.copytree(stage,bootstrap)
    if '--ear23-community-scm' in sys.argv or native_cutover_qa:
        # Admit only the exact current-source fixture archive in this disposable
        # bootstrap. The repository and installed production Manager stay closed.
        archive_sha = hashlib.sha256((fixtures/'PawTalk.Server.0.9.0.windows-x64.zip').read_bytes()).hexdigest()
        module = bootstrap/'bootstrap/manager/pawtalk_manager/release.py'
        with module.open('a', encoding='utf-8') as output:
            output.write("\nCOMMUNITY_ONLY_BRIDGE_ARTIFACTS['windows'].add('" + archive_sha + "')\n")
            if native_cutover_qa:
                output.write("RELAY_RECOVERY_ARTIFACTS['windows']['" + archive_sha + "'] = 3\n")
    result=subprocess.run([str(bootstrap/'pawtalkctl.exe'),'protect-install',str(bootstrap)],capture_output=True,timeout=180)
    if result.returncode:raise RuntimeError('Unable to protect the disposable service bootstrap')
    stage=bootstrap
    os.environ['PAWTALK_MANAGER_HOST']=str(stage/'pawtalkctl.exe')
process = None
active_root = None
calls = []

def control(action,target=None,**kwargs):
    global process, active_root
    calls.append(action)
    if action in ('seal-credential','unseal-credential'):
        return real_host(action,**kwargs)
    if scm:
        result = real_host(action,target)
        if action in ('install-server','start-server') and result.returncode:
            # The platform bridge captures host diagnostics. Preserve the
            # bounded failure reason in disposable CI instead of reporting
            # only the generic Python wrapper exception.
            print(f'Windows SCM {action} failed ({result.returncode}): '
                  f'out={result.stdout[:1024].decode("utf-8", errors="replace")!r} '
                  f'err={result.stderr[:2048].decode("utf-8", errors="replace")!r}', file=sys.stderr)
        return result
    if action in ('install-server','install-manager','start-manager','status-manager','uninstall-server','uninstall-manager','stop-manager'):
        return SimpleNamespace(returncode=0)
    if action == 'status-server':
        return SimpleNamespace(returncode=0 if active_root==Path(target) and process is not None and process.poll() is None else 1)
    if action == 'start-server':
        if process is None or process.poll() is not None:
            process = subprocess.Popen([str(stage/'pawtalkctl.exe'),'--console-service','server',str(target)],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            active_root = Path(target)
        elif active_root!=Path(target):
            raise AssertionError('Console fixture supports one active room at a time')
        return SimpleNamespace(returncode=0)
    if action == 'stop-server':
        if process is not None and active_root==Path(target):
            if process.poll() is None:
                process.stdin.write(b'\n');process.stdin.flush()
            process.wait(timeout=30)
            process.stderr.close()
            process = None
            active_root = None
        return SimpleNamespace(returncode=0)
    raise AssertionError(action)

def fetch(url,limit):
    file = fixtures/url.rsplit('/',1)[-1]
    data = file.read_bytes()
    if len(data)>limit: raise ValueError('oversized fixture')
    return data

def manifest(component,version):
    return release.verify((fixtures/f'{component}-{version}.json').read_bytes(),component,keys)

keys=json.loads((fixtures/'trust.json').read_text())
root.mkdir()
if scm: protect(root)
c=Controller(root)
runtime=c.runtime
# One free adjacent TCP/UDP group; no workstation port assumptions.
for port in range(23000,60000,4):
    sockets=[]
    try:
        for kind,p in [(socket.SOCK_STREAM,port),(socket.SOCK_STREAM,port+1),(socket.SOCK_DGRAM,port+2),(socket.SOCK_STREAM,port+3)]:
            s=socket.socket(socket.AF_INET,kind);s.bind(('127.0.0.1',p));sockets.append(s)
        break
    except OSError: pass
    finally:
        for s in sockets:s.close()
else: raise RuntimeError('No free port range')
relay_alias = None
def remove_relay_alias():
    if relay_alias is None:
        return
    result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                             f'Remove-NetIPAddress -InterfaceIndex {relay_alias} -IPAddress 11.254.255.253 '
                             '-Confirm:$false -ErrorAction Stop | Out-Null'], capture_output=True, timeout=20)
    if result.returncode:
        raise RuntimeError(f'Disposable Relay address cleanup failed: {result.stderr[:256]!r}')

if native_cutover_qa:
    found = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                            "(Get-NetIPInterface -AddressFamily IPv4 | Where-Object { "
                            "$_.InterfaceAlias -eq 'Loopback Pseudo-Interface 1' } | "
                            'Select-Object -First 1).InterfaceIndex'], capture_output=True, timeout=15)
    assert found.returncode == 0 and found.stdout.strip().isdigit(), 'Disposable Relay loopback interface unavailable'
    relay_alias = int(found.stdout.strip())
    added = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                            f'New-NetIPAddress -InterfaceIndex {relay_alias} -IPAddress 11.254.255.253 '
                            '-PrefixLength 32 -SkipAsSource $true -PolicyStore ActiveStore '
                            '-ErrorAction Stop | Out-Null'], capture_output=True, timeout=20)
    assert added.returncode == 0, f'Disposable Relay address unavailable: {added.stderr[:256]!r}'
    atexit.register(remove_relay_alias)
config=dict(PAWTALK_PUBLIC_IP='11.254.255.253' if native_cutover_qa else '127.0.0.1',PAWTALK_PORT=str(port))
client_directory=fixtures/'native-client'
client_result=fixtures/'membership-result.json'
def run_client(mode,address=None,**fields):
    input_file=fixtures/'membership-input.json'
    input_file.write_text(json.dumps(dict(mode=mode,address=address or runtime.command(c.state(),c.config(),'info').decode().strip(),**fields)),encoding='utf-8')
    client_result.unlink(missing_ok=True)
    env={**os.environ,'PAWTALK_APP_TEST_DIR':str(client_directory),'PAWTALK_APP_TEST_INPUT':str(input_file),'PAWTALK_APP_TEST_OUTPUT':str(client_result)}
    env.pop('ELECTRON_RUN_AS_NODE',None)
    timeout = 150 if native_cutover_qa and mode in ('relay-invite', 'relay-health') else 45
    result=subprocess.run([os.environ['PAWTALK_ELECTRON'],str(repository/'apps/manager/windows/tests/manager-membership-client.cjs')],env=env,capture_output=True,timeout=timeout,creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        report=(result.stdout+result.stderr).decode(errors='replace')
        if address:report=report.replace(address,'[invitation redacted]')
        if native_cutover_qa and mode in ('relay-invite', 'relay-health'):
            observed = subprocess.run([str(stage/'pawtalkctl.exe'), 'relay-capacity-cutover-status', str(root)],
                                      capture_output=True, timeout=15)
            state = json.loads(observed.stdout) if observed.returncode == 0 else {}
            details = {key: state.get(key) for key in ('nativePinned', 'nativeProcessPinned',
                'nativeBootstrapIssued', 'pinStage', 'pinExitReason', 'openConfirmStage', 'nativeOpenConfirmed',
                'nativeStatusStage', 'nativeCommandPhase', 'liveAuthorityStage', 'liveAuthorityDetail',
                'liveSnapshotHeadDiffers', 'liveSnapshotAgeMS', 'liveSnapshotCommandRevision',
                'denyTransitionStage', 'denyCapabilityStage')}
            server_log = root/'var/log/pawtalk/server.log'
            recent = server_log.read_text(encoding='utf-8', errors='replace')[-32768:] if server_log.is_file() else ''
            events = [line.strip()[-260:] for line in recent.splitlines() if 'DM Relay' in line][-12:]
            report += f'\nManaged Relay state: {details!r}; server events: {events!r}'
        raise RuntimeError(f'Native Client failed at {fields.get("phase",mode)}: '+report)
    output = json.loads(client_result.read_text())
    if fields.get('includeInvitationForInstalledQA'):
        client_result.unlink(missing_ok=True)
    return output

def await_managed_relay_open(phase, expected_revision, community_status, command, database,
                             minimum_revision=0):
    deadline = time.monotonic() + 90
    last = {}
    transitions = deque(maxlen=12)
    previous_sample = None
    while time.monotonic() < deadline:
        observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                  capture_output=True, timeout=20)
        state = json.loads(observed.stdout) if observed.returncode == 0 else {}
        last = {key: state.get(key) for key in ('nativePinned', 'nativeProcessPinned',
            'nativeBootstrapIssued', 'pinStage', 'pinExitReason', 'openConfirmStage',
            'nativeOpenConfirmed', 'nativeStatusStage', 'nativeCommandPhase', 'liveAuthorityStage',
            'liveAuthorityDetail', 'liveSnapshotHeadDiffers', 'liveSnapshotAgeMS',
            'liveSnapshotCommandRevision', 'denyCapabilityStage', 'reason')}
        try:
            with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as connection:
                row = connection.execute(
                    'SELECT command_revision FROM relay_capacity_projection WHERE id=1').fetchone()
            revision = row[0] if row else None
        except sqlite3.OperationalError:
            revision = None
        last['commandRevision'] = revision
        capability_status = community_status('/api/dm/v1/capabilities')
        last['capabilitiesStatus'] = capability_status
        sample = (revision, last['nativePinned'], last['nativeCommandPhase'],
                  last['liveAuthorityDetail'], last['pinExitReason'], capability_status)
        if sample != previous_sample:
            transitions.append(sample)
            previous_sample = sample
        revision_matches = (revision == expected_revision if expected_revision is not None else
                            isinstance(revision, int) and revision >= minimum_revision and revision % 2 == 0)
        if (revision_matches and state.get('nativeOpenConfirmed') is True and
                state.get('liveSnapshotCommandRevision') == str(revision) and
                state.get('liveSnapshotHeadDiffers') is False and
                state.get('liveSnapshotAgeMS', 100000) < 5000 and
                capability_status == 200):
            return revision
        time.sleep(1)
    server_log = root/'var/log/pawtalk/server.log'
    recent = server_log.read_text(encoding='utf-8', errors='replace')[-32768:] if server_log.is_file() else ''
    events = [line.strip()[-260:] for line in recent.splitlines() if 'DM Relay' in line][-10:]
    driver_events = deque(maxlen=10)
    if server_log.is_file():
        with server_log.open(encoding='utf-8', errors='replace') as source:
            for line in source:
                if 'DM Relay capacity driver' in line:
                    driver_events.append(line.strip()[-260:])
    raise AssertionError(f'Installed Relay did not reopen after {phase}: host={last!r}; '
                         f'transitions={list(transitions)!r}; '
                         f'driver={driver_events!r}; server={events!r}')

def community_bundle_reason(stderr):
    # The protected CLI emits fixed reason codes. Never copy raw Host errors,
    # paths, or bundle contents into hosted CI diagnostics.
    match = re.search(rb'\bB38_BUNDLE_[A-Z_]{1,40}\b', stderr[:512])
    return match.group().decode('ascii') if match else 'UNCLASSIFIED'

def community_guard_codes(since_offset=None):
    server_log = root/'var/log/pawtalk/server.log'
    try:
        with server_log.open('rb') as stream:
            length = stream.seek(0, 2)
            if since_offset is None:
                stream.seek(max(0, length-65536))
                recent = stream.read(65536)
            else:
                if length < since_offset or length-since_offset > 65536:
                    return ['B38_GUARD_LOG_UNAVAILABLE']
                stream.seek(since_offset)
                recent = stream.read(length-since_offset)
    except OSError:
        return ['B38_GUARD_LOG_UNAVAILABLE'] if since_offset is not None else []
    codes = [code.decode('ascii') for code in
             re.findall(rb'\bB38_(?:GUARD|ISSUER)_[A-Z_]{1,40}\b', recent)]
    if since_offset is not None:
        return codes if len(codes) <= 32 else ['B38_GUARD_LOG_UNAVAILABLE']
    return codes[-8:]

def verify_managed_friends_clients(relay_id, generation, cutover_digest, community_status, command,
                                   database, base_command_revision, operator_device_id, project,
                                   service_pid, server_name, community_server_id, host_issuer_key_id,
                                   pre_invite_bundle_result):
    def relay_health(phase):
        return run_client('relay-health', phase=phase, cutoverDigest=cutover_digest)

    installed = Path(os.environ['PAWTALK_FRIENDS_STOCK_INSTALLED'])
    assert installed.is_absolute() and (installed/'PawTalk.exe').is_file(), 'Installed Friends Client unavailable'
    profiles = [fixtures/'friends-managed-profile-one', fixtures/'friends-managed-profile-two']
    profile_ids = []
    initialize = repository/'apps/client/windows/scripts/verify-friends-stock-main.mjs'
    for profile in profiles:
        result = subprocess.run(['node', str(initialize), str(installed), str(profile), 'initialize'],
                                capture_output=True, timeout=120)
        assert result.returncode == 0, ('Installed Friends profile setup failed: '
                                        + result.stderr.decode(errors='replace')[-1500:])
        observed = json.loads(result.stdout.decode().strip())
        assert observed['result'] == 'FRIENDS_STOCK_INSTALLED_MAIN_APPLY_PASS'
        assert re.fullmatch(r'[a-f0-9]{64}', observed['profileId'])
        profile_ids.append(observed['profileId'])
    assert profile_ids[0] != profile_ids[1], 'Installed Friends profiles share an identity'
    scope = {'project': project, 'serverId': community_server_id,
             'cutoverDigest': cutover_digest, 'relayId': relay_id,
             'generationId': generation}
    assert re.fullmatch(r'pawtalk-[a-f0-9]{12}', project)
    assert re.fullmatch(r'[a-f0-9]{32}', community_server_id)
    exported = subprocess.run(command+['relay-community-disclosure-bundle-native', str(root)],
                              capture_output=True, timeout=30)
    assert exported.returncode == 0, (
        'Installed Community Host bundle unavailable after genesis: '
        f'preInvite={pre_invite_bundle_result!r}, '
        f'postInvite={(exported.returncode, community_bundle_reason(exported.stderr))!r}, '
        f'serverCodes={community_guard_codes()!r}')
    host_bundle = exported.stdout.decode().strip()
    parsed_bundle = json.loads(host_bundle)
    assert parsed_bundle['scope'] == scope and parsed_bundle['issuerKeyId'] == host_issuer_key_id
    assert re.fullmatch(r'[a-f0-9]{64}', parsed_bundle['issuerKeyId'])
    community_invitations = []
    for index in (1, 2):
        issued = run_client('community-invite', cutoverDigest=cutover_digest,
                            phase=f'installed-community-invite-{index}',
                            includeInvitationForInstalledQA=True)
        assert issued['serverId'] == community_server_id
        community_invitations.append(issued['invitation'])
        await_managed_relay_open(f'installed Community invitation {index}', None,
                                 community_status, command, database,
                                 minimum_revision=base_command_revision)
    admissions = []
    # The base is the already confirmed initial Manager invitation. Each new
    # invitation requires at least one DRAIN/OPEN pair; concurrent Host work
    # may advance to a later verified command before the read-only barrier.
    expected_revision = await_managed_relay_open('before installed Client invitations', None,
                                                 community_status, command, database,
                                                 minimum_revision=base_command_revision)
    for index, profile_id in enumerate(profile_ids, start=1):
        admissions.append(run_client('relay-invite', targetProfileId=profile_id,
                                     phase=f'installed-invite-{index}', cutoverDigest=cutover_digest,
                                     includeInvitationForInstalledQA=True))
        expected_revision = await_managed_relay_open(f'installed invitation {index}', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision+2)
    assert all(item['relayInvitation']['relayId'] == relay_id and
               item['relayInvitation']['generationId'] == generation for item in admissions)
    assert admissions[0]['relayInvitation']['origin'] == admissions[1]['relayInvitation']['origin']
    assert admissions[0]['relayInvitation']['tlsFingerprint'] == admissions[1]['relayInvitation']['tlsFingerprint']
    # OPEN and capabilities are not intake readiness. The new owner starts
    # constrained until its independent pressure monitor has qualified.
    assert community_status('/api/dm/v1/capabilities', '11.254.255.253') == 200, \
        'Published Relay address is not reachable on the disposable alias'
    readiness = relay_health('before installed Client invitations')
    assert readiness['status'] == 'ready' and readiness['pressure'] == 'normal'
    invitations = [item['invitation'] for item in admissions]
    delivery = repository/'apps/client/windows/scripts/verify-friends-stock-relay-e2e.mjs'
    payload = {'managed': True, 'installed': str(installed), 'profiles': list(map(str, profiles)),
               'invitations': invitations, 'relayId': relay_id, 'generationId': generation,
               'origin': admissions[0]['relayInvitation']['origin'],
               'fingerprint': admissions[0]['relayInvitation']['tlsFingerprint'],
               'communityServerId': community_server_id,
               'communityInvitations': community_invitations,
               'communityHostBundle': host_bundle,
               'communityHostFingerprint': parsed_bundle['issuerKeyId']}
    barrier = fixtures/'friends-managed-admission-barrier'
    barrier.mkdir()
    payload['barrierDir'] = str(barrier)
    if friends_managed_dm03:
        assert os.environ.get('PAWTALK_FRIENDS_MANAGED_DM03_QA') == '1'
        payload['dm03TextQualification'] = True
        payload['dm03SiblingProfile'] = str(fixtures/'friends-managed-profile-sibling')
    process = subprocess.Popen(['node', str(delivery)], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    failure = None
    sibling_invitation_text = None
    try:
        process.stdin.write(json.dumps(payload).encode())
        process.stdin.close()
        process.stdin = None
        def wait_for_client_barrier(*names, timeout=120):
            deadline = time.monotonic() + timeout
            while process.poll() is None and time.monotonic() < deadline:
                found = next((barrier/name for name in names if (barrier/name).is_file()), None)
                if found is not None:
                    return found
                time.sleep(0.2)
            found = next((barrier/name for name in names if (barrier/name).is_file()), None)
            assert found is not None, f'Installed Client did not confirm {names!r}'
            return found

        def wait_for_friend_publication(kind):
            table = {'request': 'relay_friend_request_publications',
                     'resolution': 'relay_friend_resolutions'}[kind]
            # A queued operation can span a complete Host F/C close and
            # verified reopen. The installed run observed OPEN only seven
            # seconds before the old deadline, while the client's bounded
            # retry interval may be thirty seconds. Observe the same durable
            # publication across that transition; never issue a second request.
            deadline = time.monotonic() + (370 if kind == 'resolution' else 270)
            last = None
            while time.monotonic() < deadline:
                try:
                    with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as connection:
                        last = connection.execute(f'''
                            SELECT COUNT(*), COALESCE(MAX(p.broker_sequence), 0)
                            FROM relay_friend_request_reservations AS r
                            LEFT JOIN {table} AS p
                              USING (relay_id, generation_id, requester_id, request_id)
                            WHERE r.relay_id=? AND r.generation_id=?
                              AND r.requester_id=? AND r.recipient_id=?''',
                            (relay_id, generation, profile_ids[0], profile_ids[1])).fetchone()
                except sqlite3.OperationalError as error:
                    last = str(error)
                if isinstance(last, tuple) and last[0] > 1:
                    raise AssertionError(f'Unexpected duplicate {kind} requests: {last!r}')
                if isinstance(last, tuple) and last[0] == 1 and last[1] > 0:
                    return
                time.sleep(0.25)
            raise AssertionError(f'Installed {kind} was not durably published on Relay: {last!r}')

        for index in (1, 2):
            wait_for_client_barrier(f'community-joined-{index}', timeout=180)
            expected_revision = await_managed_relay_open(f'installed Community join {index}', None,
                                                         community_status, command, database,
                                                         minimum_revision=expected_revision)
            (barrier/f'continue-community-{index}').write_text('ready')
        for index in (1, 2):
            marker = wait_for_client_barrier(f'grant-committed-{index}', f'admission-rejected-{index}')
            if marker.name == f'admission-rejected-{index}':
                assert marker.read_text() == 'http-503', 'Unexpected admission retry reason'
                with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as connection:
                    states = dict(connection.execute(
                        'SELECT state,count(*) FROM relay_admission_invitations GROUP BY state').fetchall())
                    revision = connection.execute(
                        'SELECT command_revision FROM relay_capacity_projection WHERE id=1').fetchone()
                expected_states = {0: 4-index, **({1: index-1} if index > 1 else {})}
                assert states == expected_states and revision == (expected_revision,), \
                    f'Definite 503 changed managed admission state: {states!r}, {revision!r}'
                # The rejection did not mutate the invitation ledger. Other
                # Host authority work may still advance C while we wait for
                # recovery, so use the next verified OPEN and carry its head.
                expected_revision = await_managed_relay_open(f'definite admission rejection {index}', None,
                                                             community_status, command, database,
                                                             minimum_revision=expected_revision)
                readiness = relay_health(f'after admission rejection {index}')
                assert readiness['status'] == 'ready' and readiness['pressure'] == 'normal'
                (barrier/f'continue-rejected-{index}').write_text('ready')
                marker = wait_for_client_barrier(f'grant-committed-{index}')
            expected_revision = await_managed_relay_open(f'installed Client admission {index}', None,
                                                         community_status, command, database,
                                                         minimum_revision=expected_revision+2)
            assert community_status('/api/dm/v1/capabilities', '11.254.255.253') == 200
            readiness = relay_health(f'after installed Client admission {index}')
            assert readiness['status'] == 'ready' and readiness['pressure'] == 'normal'
            (barrier/f'continue-{index}').write_text('ready')
            if marker.read_text() == 'roster-pending':
                wait_for_client_barrier(f'roster-committed-{index}')
                expected_revision = await_managed_relay_open(f'installed Client roster {index}', None,
                                                             community_status, command, database,
                                                             minimum_revision=expected_revision+2)
                (barrier/f'continue-roster-{index}').write_text('ready')
        marker = wait_for_client_barrier('friend-code-committed', 'friend-code-prehandoff-rejected')
        if marker.name == 'friend-code-prehandoff-rejected':
            assert marker.read_text() == 'mailbox-open', 'Unexpected friend code retry reason'
            expected_revision = await_managed_relay_open('pre-handoff friend code rejection', None,
                                                         community_status, command, database,
                                                         minimum_revision=expected_revision+2)
            readiness = relay_health('after friend-code prehandoff rejection')
            assert readiness['status'] == 'ready' and readiness['pressure'] == 'normal'
            (barrier/'continue-friend-code-prehandoff').write_text('ready')
            wait_for_client_barrier('friend-code-committed')
        expected_revision = await_managed_relay_open('installed Friends code', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision+2)
        (barrier/'continue-friend-code').write_text('ready')
        wait_for_client_barrier('recipient-prekeys-started')
        prekey_deadline = time.monotonic() + 120
        live_prekeys = 0
        while time.monotonic() < prekey_deadline:
            try:
                with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as connection:
                    live_prekeys = connection.execute('''
                        SELECT COUNT(*) FROM relay_signal_prekey_publications
                        WHERE relay_id=? AND generation_id=? AND profile_id=? AND expires_at_ms>?''',
                        (relay_id, generation, profile_ids[1], int(time.time()*1000)+30_000)).fetchone()[0]
            except sqlite3.Error:
                live_prekeys = 0
            if live_prekeys > 0:
                break
            time.sleep(0.25)
        assert live_prekeys > 0, 'Installed recipient did not publish a live first-contact prekey'
        # A successful publication advances F and can close the old C. Open
        # the current signed command before the sender selects its route.
        expected_revision = await_managed_relay_open('after recipient prekey publication', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision)
        (barrier/'continue-recipient-prekeys').write_text('ready')
        wait_for_client_barrier('request-previewed')
        expected_revision = await_managed_relay_open('before first-contact submission', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision)
        readiness = relay_health('before first-contact submission')
        assert readiness['status'] == 'ready' and readiness['pressure'] == 'normal'
        (barrier/'continue-request-preview').write_text('ready')
        marker = wait_for_client_barrier('request-queued', 'request-local-unavailable')
        if marker.name == 'request-local-unavailable':
            assert marker.read_text() == 'pre-handoff', 'Unexpected first-contact retry reason'
            with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as connection:
                reservations = connection.execute('''
                    SELECT COUNT(*) FROM relay_friend_request_reservations
                    WHERE relay_id=? AND generation_id=? AND requester_id=? AND recipient_id=?''',
                    (relay_id, generation, profile_ids[0], profile_ids[1])).fetchone()[0]
            assert reservations == 0, 'Pre-handoff first-contact refusal wrote a Relay reservation'
            expected_revision = await_managed_relay_open('pre-handoff first-contact refusal', None,
                                                         community_status, command, database,
                                                         minimum_revision=expected_revision)
            readiness = relay_health('after first-contact prehandoff refusal')
            assert readiness['status'] == 'ready' and readiness['pressure'] == 'normal'
            (barrier/'continue-request-local-unavailable').write_text('ready')
            wait_for_client_barrier('request-queued')
        wait_for_friend_publication('request')
        (barrier/'continue-request-publication').write_text('ready')
        wait_for_client_barrier('request-received')
        # Publication records accepted activity and closes the old C. The
        # recipient's explicit acceptance must use the next verified OPEN.
        expected_revision = await_managed_relay_open('before friendship acceptance', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision+2)
        readiness = relay_health('before friendship acceptance')
        assert readiness['status'] == 'ready' and readiness['pressure'] == 'normal'
        (barrier/'continue-request-received').write_text('ready')
        acceptance = wait_for_client_barrier('resolution-queued', 'resolution-local-unavailable')
        if acceptance.name == 'resolution-local-unavailable':
            # The Client proved its incoming pair is still pending. Also
            # exclude a committed Relay resolution before reopening the exact
            # same user action; an ambiguous outcome remains a hard failure.
            with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as connection:
                published = connection.execute('''
                    SELECT COUNT(*) FROM relay_friend_resolutions
                    WHERE relay_id=? AND generation_id=? AND requester_id=?''',
                    (relay_id, generation, profile_ids[0])).fetchone()[0]
            assert published == 0, 'Uncertain friendship resolution must not be retried'
            expected_revision = await_managed_relay_open('before explicit friendship acceptance retry', None,
                                                         community_status, command, database,
                                                         minimum_revision=expected_revision+2)
            (barrier/'continue-resolution-local-unavailable').write_text('ready')
            wait_for_client_barrier('resolution-queued')
        wait_for_friend_publication('resolution')
        # Resolution publication closes the previous Host consent window.
        # Give the clients the next verified OPEN before they establish the
        # exact-device consent used by the first ordinary text.
        expected_revision = await_managed_relay_open('before installed text send', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision+2)
        (barrier/'continue-resolution-publication').write_text('ready')
        wait_for_client_barrier('text-committed', timeout=420)
        expected_revision = await_managed_relay_open('before installed device receipt', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision)
        (barrier/'continue-text-receipt').write_text('ready')
        # Leave room for the Client's bounded two-window receipt retry and
        # its own failure report before declaring the managed barrier lost.
        wait_for_client_barrier('text-received', timeout=300)
        expected_revision = await_managed_relay_open('before installed Community disclosure', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision)
        (barrier/'continue-b38-start').write_text('ready')
        for index in (1, 2):
            wait_for_client_barrier(f'b38-consent-{index}', timeout=180)
            expected_revision = await_managed_relay_open(f'installed Community consent {index}', None,
                                                         community_status, command, database,
                                                         minimum_revision=expected_revision)
            (barrier/f'continue-b38-consent-{index}').write_text('ready')
        for index in (1, 2):
            wait_for_client_barrier(f'b38-card-{index}', timeout=180)
        wait_for_client_barrier('b38-revoked', timeout=180)
        expected_revision = await_managed_relay_open('installed Community revoke', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision)
        (barrier/'continue-b38-revoked').write_text('ready')
        expected_revision = await_managed_relay_open('before installed attachment send', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision)
        readiness = relay_health('before installed attachment send')
        assert readiness['status'] == 'ready' and readiness['pressure'] == 'normal'
        (barrier/'continue-attachment-send').write_text('ready')
        wait_for_client_barrier('attachment-committed', timeout=270)
        # Attachment publication may retain the current Host command or close
        # it while activity is recorded. Require a current verified OPEN in
        # either case; a newer revision is not guaranteed by this operation.
        expected_revision = await_managed_relay_open('before installed attachment receive', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision)
        (barrier/'continue-attachment-receive').write_text('ready')
        wait_for_client_barrier('attachment-received', timeout=270)
        expected_revision = await_managed_relay_open('before installed attachment download', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision)
        readiness = relay_health('before installed attachment download')
        assert readiness['status'] == 'ready' and readiness['pressure'] == 'normal'
        (barrier/'continue-attachment-download').write_text('ready')
        wait_for_client_barrier('clients-reopened', timeout=240)
        # Prove that the same installed pair can deliver after the ordinary
        # Server process is replaced. A live Client reopen alone does not
        # exercise the Host successor policy or Relay resource recovery.
        prior_pid = service_pid()
        stopped = subprocess.run(['sc.exe', 'stop', server_name], capture_output=True, timeout=30)
        assert stopped.returncode == 0, f'Installed Friends Relay stop failed: {stopped.stderr[:512]!r}'
        deadline = time.monotonic() + 120
        successor_pid = 0
        while time.monotonic() < deadline:
            try:
                candidate = service_pid()
            except AssertionError:
                candidate = 0
            if candidate > 0 and candidate != prior_pid:
                successor_pid = candidate
                break
            time.sleep(1)
        assert successor_pid > 0, 'Installed Friends Relay did not start a successor Server process'
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            try:
                statuses = (community_status('/api/config'), community_status('/rtc/'),
                            community_status('/api/dm/v1/capabilities'))
            except (OSError, ssl.SSLError, http.client.HTTPException):
                statuses = None
            if statuses is not None and statuses[:2] == (200, 200) and statuses[2] in (404, 426, 503):
                break
            time.sleep(1)
        else:
            raise AssertionError(f'Recovered Community/Relay failed closed: {statuses!r}')
        successor_wire = json.dumps({'action': 'commit-successor-policy-native',
                                     'project': project, 'relayId': relay_id,
                                     'generation': generation}, separators=(',', ':')).encode('ascii')
        deadline = time.monotonic() + 120
        while True:
            successor = subprocess.run(command+['relay-capacity-commit-successor-policy-native', str(root)],
                                       input=successor_wire, capture_output=True, timeout=60)
            if successor.returncode == 0:
                phase = json.loads(successor.stdout)['phase']
                if phase == 'POLICY_COMMITTED_RELAY_CLOSED':
                    break
                assert phase == 'WAIT_DRAINED', f'Unexpected recovered Relay policy phase: {phase!r}'
            if time.monotonic() >= deadline:
                observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                          capture_output=True, timeout=20)
                status = json.loads(observed.stdout) if observed.returncode == 0 else {}
                transitions = deque(maxlen=8)
                server_log = root/'var/log/pawtalk/server.log'
                if server_log.is_file():
                    with server_log.open(encoding='utf-8', errors='replace') as lines:
                        for line in lines:
                            if 'DM Relay Host schema transition stopped' in line:
                                transitions.append(line.strip()[-512:])
                raise AssertionError('Installed Friends Relay successor policy did not commit: '
                                     f'host={status!r}; server_transitions={list(transitions)!r}; '
                                     f'command={successor.stderr[:512]!r}')
            time.sleep(1)
        assert community_status('/api/dm/v1/capabilities') in (404, 426, 503), \
            'Recovered Relay opened before the successor OPEN intent'
        second_open_wire = json.dumps({'action': 'begin-successor-open-native',
                                       'project': project, 'relayId': relay_id,
                                       'generation': generation}, separators=(',', ':')).encode('ascii')
        second_open = subprocess.run(command+['relay-capacity-begin-successor-open-native', str(root)],
                                     input=second_open_wire, capture_output=True, timeout=60)
        assert second_open.returncode == 0, \
            f'Installed Friends Relay successor OPEN failed: {second_open.stderr[:512]!r}'
        assert json.loads(second_open.stdout)['phase'] == 'OPEN_INTENT_RELAY_CLOSED'
        expected_revision = await_managed_relay_open('before post-restart installed delivery', None,
                                                     community_status, command, database,
                                                     minimum_revision=expected_revision)
        assert service_pid() == successor_pid, 'Recovered Relay OPEN replaced the successor Server process'
        readiness = relay_health('before post-restart installed delivery')
        assert readiness['status'] == 'ready' and readiness['pressure'] == 'normal'
        (barrier/'continue-post-reopen-send').write_text('ready')
        if friends_managed_dm03:
            linked = json.loads(wait_for_client_barrier('dm03-roster-linked', timeout=360).read_text())
            assert linked['profileId'] == profile_ids[0]
            assert all(re.fullmatch(r'[a-f0-9]{64}', linked[name]) for name in
                       ('rosterHead', 'firstDeviceId', 'siblingDeviceId'))
            assert linked['firstDeviceId'] != linked['siblingDeviceId']
            expected_revision = await_managed_relay_open('before separate installed sibling invitation', None,
                                                         community_status, command, database,
                                                         minimum_revision=expected_revision)
            sibling_invitation = run_client('relay-invite', targetProfileId=profile_ids[0],
                                            phase='installed-dm03-sibling-invite',
                                            cutoverDigest=cutover_digest, includeInvitationForInstalledQA=True)
            assert sibling_invitation['relayInvitation']['relayId'] == relay_id
            assert sibling_invitation['relayInvitation']['generationId'] == generation
            sibling_invitation_text = sibling_invitation['invitation']
            expected_revision = await_managed_relay_open('installed sibling invitation', None,
                                                         community_status, command, database,
                                                         minimum_revision=expected_revision+2)
            (barrier/'dm03-sibling-invitation').write_text(sibling_invitation_text)
            ready_barrier = wait_for_client_barrier('dm03-roster-ready', 'dm03-friendship-proof-missing', timeout=300)
            assert ready_barrier.name == 'dm03-roster-ready', \
                f"Installed sibling lacks original friendship proof: {ready_barrier.read_text()}"
            ready = json.loads(ready_barrier.read_text())
            assert ready == linked, 'installed sibling changed the reviewed pair after invitation'
            expected_revision = await_managed_relay_open('installed sibling admission and roster', None,
                                                         community_status, command, database,
                                                         minimum_revision=expected_revision)
            now_ms = int(time.time()*1000)
            with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as connection:
                rows = connection.execute('''
                    SELECT i.invite_id,i.redeemed_device,g.expires_at_ms
                    FROM relay_admission_invitations AS i JOIN relay_admission_grants AS g
                      ON g.grant_id=i.invite_id AND g.profile_id=i.profile_id
                    WHERE i.relay_id=? AND i.generation_id=? AND i.profile_id=?
                      AND i.state=1 AND g.revoked_at_ms IS NULL AND g.expires_at_ms>?
                      AND i.redeemed_device IN (?,?)''',
                    (relay_id, generation, profile_ids[0], now_ms,
                     linked['firstDeviceId'], linked['siblingDeviceId'])).fetchall()
                proof = connection.execute('''SELECT proof,quarantined FROM relay_session_rosters
                    WHERE relay_id=? AND generation_id=? AND profile_id=?''',
                    (relay_id, generation, profile_ids[0])).fetchone()
            grants = {device: (grant, expires) for grant, device, expires in rows}
            devices = sorted((linked['firstDeviceId'], linked['siblingDeviceId']))
            assert len(rows) == len(grants) == 2 and set(grants) == set(devices), \
                'two distinct redeemed invitation grants are required for installed DM03'
            assert proof and proof[1] == 0, 'installed sibling roster is absent or quarantined'
            roster_record = json.loads(proof[0])['record']
            assert {entry['deviceId'] for entry in roster_record['devices']} >= set(devices)
            expires_ms = min(roster_record['expiresAtMs'], *(grants[device][1] for device in devices),
                             now_ms+5*60_000)
            assert expires_ms > now_ms+2*60_000, 'installed pair grant or roster expires before review'
            terms = {'relayId': relay_id, 'generationId': generation, 'profileId': profile_ids[0],
                     'deviceIds': devices, 'category': 'content-transfer-v2',
                     'rosterHead': linked['rosterHead'],
                     'grantIds': [grants[device][0] for device in devices],
                     'nonce': secrets.token_hex(32), 'permissionRevisions': [2**50, 2**50],
                     'expiresAtMs': expires_ms, 'confirmUntilMs': now_ms+2*60_000}
            review_text = json.dumps(terms, separators=(',', ':'), ensure_ascii=False)
            (barrier/'dm03-transport-review.json').write_text(json.dumps({'reviewText': review_text}))
            votes = json.loads(wait_for_client_barrier('dm03-transport-votes.json', timeout=180).read_text())
            assert isinstance(votes.get('votes'), list) and len(votes['votes']) == 2
            expected_revision = await_managed_relay_open('before installed own-device pair issue', None,
                                                         community_status, command, database,
                                                         minimum_revision=expected_revision)
            issued = run_client('relay-own-content-issue', cutoverDigest=cutover_digest,
                                phase='installed-dm03-pair-issue', reviewText=review_text,
                                votes=votes['votes'])
            assert issued['status'] == 'issued' and issued['revisions'] == [2**50+1, 2**50+1]
            expected_revision = await_managed_relay_open('installed own-device pair issue', None,
                                                         community_status, command, database,
                                                         minimum_revision=expected_revision+2)
            (barrier/'continue-dm03-transport').write_text('ready')
        stdout, stderr = process.communicate(timeout=900)
    except Exception as error:
        failure = error
        process.kill()
        stdout, stderr = process.communicate(timeout=30)
    output = (stdout + stderr).decode(errors='replace')
    for invitation in invitations:
        output = output.replace(invitation, '[QA invitation redacted]')
    if sibling_invitation_text:
        output = output.replace(sibling_invitation_text, '[QA sibling invitation redacted]')
    if failure is not None or process.returncode:
        try:
            with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as connection:
                states = connection.execute(
                    'SELECT state,count(*) FROM relay_admission_invitations GROUP BY state ORDER BY state').fetchall()
                revision = connection.execute(
                    'SELECT command_revision FROM relay_capacity_projection WHERE id=1').fetchone()
                operator_rows = connection.execute('''
                    SELECT scopes, retired, COUNT(*) FROM relay_operator_scopes
                    WHERE relay_id=? AND generation_id=? AND cutover_digest=? AND device_id=?
                    GROUP BY scopes, retired ORDER BY scopes, retired''',
                    (relay_id, generation, cutover_digest, operator_device_id)).fetchall()
                # The public operator API deliberately returns one denial for
                # every failed binding check. Compare only equality/row counts
                # in this disposable installed QA fixture, never log IDs or
                # bearer tokens, so an admission failure can be distinguished
                # from a missing or stale operator assignment.
                bindings = connection.execute('''
                    SELECT original_profile_id,effective_profile_id FROM relay_operator_scopes
                    WHERE relay_id=? AND generation_id=? AND cutover_digest=? AND device_id=?
                      AND retired=0''',
                    (relay_id, generation, cutover_digest, operator_device_id)).fetchall()
                session_rows = connection.execute('''
                    SELECT COUNT(*), COALESCE(MAX(expires_at),0) FROM protected_runtime_sessions
                    WHERE device_id=? AND expires_at>?''',
                    (operator_device_id, int(time.time()*1000))).fetchone()
                policy_device = connection.execute('''
                    SELECT json_extract(snapshot,'$.PolicyDevices."' || ? || '".ProfileID'),
                           json_extract(snapshot,'$.ProfileDeviceOrigins."' || ? || '"')
                    FROM protected_policy WHERE id=1''',
                    (operator_device_id, operator_device_id)).fetchone()
                admission = connection.execute('''
                    SELECT profile_id FROM protected_invite_admissions WHERE device_id=?''',
                    (operator_device_id,)).fetchone()
                imported = connection.execute('''
                    SELECT original_profile_id FROM devices WHERE device_id=?''',
                    (operator_device_id,)).fetchone()
                source_profile = (admission or imported or (policy_device[:1] if policy_device else None))
                source_profile = source_profile[0] if source_profile else None
                linked = connection.execute('''
                    SELECT json_extract(snapshot,'$.ProfileBindings."' || ? || '"')
                    FROM protected_policy WHERE id=1''',
                    (source_profile,)).fetchone() if source_profile else None
                effective_profile = linked[0] if linked and linked[0] and policy_device and \
                    policy_device[1] == source_profile else source_profile
                origin = policy_device[1] if policy_device and policy_device[1] else source_profile
                cutover_row = connection.execute('''
                    SELECT json_extract(receipt,'$.cutoverDigest')
                    FROM protected_standalone_bootstrap WHERE id=1''').fetchone()
                binding_checks = {
                    'activeRows': len(bindings),
                    'sourcePresent': source_profile is not None,
                    'originMatches': len(bindings) == 1 and bindings[0][0] == origin,
                    'effectiveMatches': len(bindings) == 1 and bindings[0][1] == effective_profile,
                    'originAllowed': origin == source_profile or source_profile == effective_profile,
                    'cutoverMatches': cutover_row is not None and cutover_row[0] == cutover_digest,
                    'validSessionRows': session_rows[0],
                    'sessionExpiresSoon': session_rows[0] > 0 and session_rows[1] < int(time.time()*1000)+60_000,
                }
            output += f'\nRelay invitation state counts: {states!r}'
            output += f'; capacity command revision: {revision[0] if revision else None!r}'
            output += f'; operator scope rows: {operator_rows!r}'
            output += f'; operator binding checks: {binding_checks!r}'
        except sqlite3.Error as error:
            output += '\nRelay invitation state counts: unavailable'
            output += f' ({type(error).__name__})'
        try:
            with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as connection:
                prekey_counts = connection.execute('''
                    SELECT COUNT(*), COALESCE(SUM(expires_at_ms>?),0)
                    FROM relay_signal_prekey_publications
                    WHERE relay_id=? AND generation_id=? AND profile_id=?''',
                    (int(time.time()*1000), relay_id, generation, profile_ids[1])).fetchone()
                prekey_claims = connection.execute('''
                    SELECT COUNT(*) FROM relay_signal_prekey_claims
                    WHERE relay_id=? AND generation_id=? AND recipient_id=?''',
                    (relay_id, generation, profile_ids[1])).fetchone()[0]
            output += f'; recipient prekey publications (all, live): {prekey_counts!r}; claims: {prekey_claims!r}'
        except sqlite3.Error as error:
            output += f'; recipient prekey counts: unavailable ({type(error).__name__})'
        try:
            observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                      capture_output=True, timeout=20)
            state = json.loads(observed.stdout) if observed.returncode == 0 else {}
            details = {key: state.get(key) for key in ('nativePinned', 'nativeProcessPinned',
                'nativeBootstrapIssued', 'pinStage', 'pinExitReason', 'openConfirmStage',
                'nativeOpenConfirmed', 'nativeCommandPhase',
                'liveAuthorityStage', 'liveAuthorityDetail', 'liveSnapshotHeadDiffers',
                'liveSnapshotCommandRevision')}
            output += f'; Host state: {details!r}'
        except (OSError, ValueError, subprocess.TimeoutExpired):
            output += '; Host state: unavailable'
        server_log = root/'var/log/pawtalk/server.log'
        if server_log.is_file():
            recent = server_log.read_text(encoding='utf-8', errors='replace')[-32768:]
            events = [line.strip()[-180:] for line in recent.splitlines()
                      if 'DM Relay' in line][-6:]
            output += f'; recent Relay events: {events!r}'
            driver_events = deque(maxlen=8)
            operator_events = deque(maxlen=8)
            with server_log.open(encoding='utf-8', errors='replace') as source:
                for line in source:
                    if 'DM Relay capacity driver' in line or 'DM Relay managed inactivity' in line:
                        driver_events.append(line.strip()[-180:])
                    if 'DM Relay operator access refused stage=' in line:
                        operator_events.append(line.strip()[-90:])
            output += f'; Relay driver events: {list(driver_events)!r}'
            output += f'; Relay operator refusal stages: {list(operator_events)!r}'
        worker_status = profiles[0]/'friends-first-contact-status.qa'
        if worker_status.is_file():
            observed = worker_status.read_text(encoding='ascii', errors='replace')[:2048].splitlines()
            output += ('; first-contact worker: ' + repr(observed) if observed and len(observed) <= 24 and
                       all(re.fullmatch(r'[0-9]{13} [a-z0-9-]{1,48}', row) for row in observed)
                       else '; first-contact worker: invalid')
        else:
            output += '; first-contact worker: unobserved'
        resolution_events = re.findall(r'FRIENDS_STOCK_QA_RESOLUTION [a-z0-9-]{1,32} [A-Za-z0-9_-]{1,64}', output)
        output += f'; resolution worker: {resolution_events[-16:]!r}'
        try:
            observation = run_client('relay-observation', cutoverDigest=cutover_digest)
            output += f'; Relay health: {observation!r}'
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
            output += f'; Relay health: unavailable ({type(error).__name__})'
    assert failure is None and process.returncode == 0 and 'FRIENDS_MANAGED_INSTALLED_RELAY_E2E_PASS' in output, \
        f'Installed Manager → Relay → two Friends clients failed: {failure!s}; ' + output[-5000:]
    report = next(json.loads(line) for line in output.splitlines()
                  if line.startswith('{"result":"FRIENDS_MANAGED_INSTALLED_RELAY_E2E_PASS"'))
    assert report['receiptQualified'] and report['renderedConversationUIQualified']
    assert report['attachmentQualified'] and report['attachmentReopenQualified']
    assert report['postReopenDeliveryQualified']
    assert report['managedRelayRestartQualified']
    assert report['managedRelayQualified'] and not report['internetReachabilityQualified']
    if friends_managed_dm03:
        sibling = report['linkedSibling']
        assert sibling['textTransferQualified'] is True
        assert sibling['profileId'] == linked['profileId']
        assert sibling['firstDeviceId'] == linked['firstDeviceId']
        assert sibling['siblingDeviceId'] == linked['siblingDeviceId']
        assert sibling['rosterHead'] == linked['rosterHead']
        assert re.fullmatch(r'[a-f0-9]{64}', sibling['approvalDigest'])
        print('PASS installed DM03 original friendship and confirmed text import after SQLCipher reopen')
    print('PASS installed Manager → Go Relay → two Friends clients: friendship, text, receipt, '
          'attachment, rendered history and delivery after Client and Server restart')

def protected_migration(controller, expected_server, certificate, *, cutover):
    original = controller.state()
    settings = controller.config()
    native_server = controller.runtime
    source_database = native_server.data(original)/'membership-v2.sqlite'
    context = ssl.create_default_context(cadata=certificate)

    def request(path, expected, headers=None):
        with closing(http.client.HTTPSConnection('127.0.0.1',int(settings['PAWTALK_PORT']),context=context,timeout=10)) as connection:
            connection.request('GET',path,headers=headers or {})
            response = connection.getresponse()
            body = response.read()
            assert response.status == expected,(path,response.status)
            return body

    with lock(controller.directory/'operation.lock',timeout=10):
        source_digest = hashlib.sha256(source_database.read_bytes()).hexdigest()
        report = json.loads(native_server.migration_command(original,settings,'migration-check'))
        assert report['serverId'] == expected_server and report['dataSchema'] == 2
        assert len(report['ownerProfileId']) == 64 and report['inventory']['messages'] >= 1
        assert source_digest == hashlib.sha256(source_database.read_bytes()).hexdigest()
        assert native_server.container(original,settings)['State']['Running']

        prepared = controller.prepare_protected_migration()
        assert prepared['phase'] == 'migration-prepared' and controller.state() == original
        checkpoint = prepared['checkpoint']
        assert checkpoint['serverId'] == expected_server and checkpoint['ownerProfileId'] == report['ownerProfileId']
        assert checkpoint['dataSchema'] == 3 and checkpoint['maintenance'] is True
        _, archive = controller.snapshot(prepared['backup'])
        archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        assert archive_digest == checkpoint['backupArchiveSha256']
        with tarfile.open(archive) as contents:
            with contents.extractfile('membership-v2.sqlite') as snapshot:
                assert hashlib.file_digest(snapshot,'sha256').hexdigest() == checkpoint['backupSha256']
        with closing(sqlite3.connect(source_database.as_uri()+'?mode=ro',uri=True)) as database:
            assert database.execute('PRAGMA user_version').fetchone() == (3,)

        health = '/api/v3/migration/healthz'
        headers = {'X-PawTalk-Migration-Checkpoint':archive_digest}
        assert json.loads(request(health,200,headers)) == {'status':'maintenance'}
        request(health,409,{'X-PawTalk-Migration-Checkpoint':'0'*64})
        request('/api/config',503)
        request('/api/v2/state',404)

        native_server.stop(original,settings)
        restarted = Controller(controller.root)
        assert restarted.prepare_protected_migration() == prepared
        assert list(restarted.backups.glob('backup-*')) == [archive.parent]
        assert hashlib.sha256(archive.read_bytes()).hexdigest() == archive_digest
        assert json.loads(request(health,200,headers)) == {'status':'maintenance'}

        if cutover:
            def client(phase, **fields):
                return run_client('protected-migration',phase=phase,serverId=expected_server,archiveSha256=archive_digest,
                                  ownerProfileId=checkpoint['ownerProfileId'],**fields)
            activate_and_verify(restarted,prepared,client)
        else:
            restarted.rollback_protected_migration()
            assert restarted.migration_status() == {'phase':'inactive'}
            assert restarted.state()['volume'] != original['volume']
            assert restarted.state()['identity'] == original['identity']
            assert hashlib.sha256(archive.read_bytes()).hexdigest() == archive_digest
            assert json.loads(request('/api/config',200))['apiProtocolVersion'] == 2
    backend = 'SCM' if scm else 'console/job (SCM calls simulated)'
    if cutover:
        print(f'PASS Windows {backend}: signed API 3 cutover, pinned TLS and DPAPI Client history after restart, original API 2 archive preserved')
    else:
        run_client('verify')
        print(f'PASS Windows {backend}: read-only migration check, backup and TLS checkpoint, prepare restart, explicit rollback')


def native_capacity_cutover_qa(controller, archive_sha, operator_device_id):
    """Disposable installed path; the current-source archive is never production-admitted."""
    assert scm and native_cutover_qa
    installed = controller.state()
    assert installed['windows']['sha256'] == archive_sha and not installed.get('localPackage')
    relay_id, generation = secrets.token_hex(32), secrets.token_hex(32)
    allowed = {'compose': {}, 'windows': {archive_sha: 3}}
    with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', allowed):
        controller.provision_relay_authority(relay_id, generation)
        controller.runtime.stop(installed, controller.config())
        controller.runtime.start(installed, controller.config())
        controller.runtime.healthy(installed, controller.config(), installed['identity'])
    server_name = 'PawTalkServer-' + hashlib.sha256(str(root).lower().encode()).hexdigest()[:8]
    service_sid = subprocess.run(['sc.exe', 'qsidtype', server_name], capture_output=True, timeout=15)
    assert service_sid.returncode == 0 and b'UNRESTRICTED' in service_sid.stdout, \
        'Ordinary Server SCM service lacks its exact service SID'

    command = [str(stage/'pawtalkctl.exe')]
    # A running Server does not start the resident Host. Install and start the
    # protected Manager service that owns the pinned Community session and pipe.
    for action in ('install-manager', 'start-manager'):
        started = control(action, root)
        assert started.returncode == 0, f'{action} failed: {started.stderr[:512]!r}'
    # Initial genesis consumes a one-use floor, then the Host must qualify a
    # second exact plan while the ordinary Server continues its own bounded
    # authority calls. A transient lock refusal is retried by the product.
    readiness_started = time.monotonic()
    deadline = readiness_started+60
    last_readiness = 'unavailable'
    readiness_history = []
    last_readiness_error = b''
    manager_name = 'PawTalkManager-' + hashlib.sha256(str(root).lower().encode()).hexdigest()[:8]
    def manager_readiness_evidence():
        # Bounded, read-only SCM/path evidence for the installed Host boundary.
        # Never print tokens, the Relay policy, or any secret file contents.
        evidence = {}
        for label, args in (('status', ['sc.exe', 'queryex', manager_name]),
                            ('config', ['sc.exe', 'qc', manager_name]),
                            ('host-status', [str(stage/'pawtalkctl.exe'), 'status-manager', str(root)])):
            observed = subprocess.run(args, capture_output=True, timeout=15)
            evidence[label] = (observed.returncode,
                               observed.stdout.decode('utf-8', errors='replace')[:1024],
                               observed.stderr.decode('utf-8', errors='replace')[:256])
        control_root = root/'var/lib/pawtalk-manager'
        evidence['paths'] = {name: (control_root/name).exists() for name in (
            'relay-windows-launch.lock', 'relay-windows-enrollment', 'relay-host-authority')}
        for label, path in (('root-acl', root), ('control-acl', control_root)):
            observed = subprocess.run(['icacls.exe', str(path)], capture_output=True, timeout=15)
            evidence[label] = (observed.returncode,
                               observed.stdout.decode('utf-8', errors='replace')[:1024],
                               observed.stderr.decode('utf-8', errors='replace')[:256])
        for label, path in (('install-acl', stage),
                            ('worker-acl', stage/'bootstrap/manager/pawtalk_manager/relay_host_worker.py')):
            observed = subprocess.run(['icacls.exe', str(path)], capture_output=True, timeout=15)
            evidence[label] = (observed.returncode,
                               observed.stdout.decode('utf-8', errors='replace')[:1024],
                               observed.stderr.decode('utf-8', errors='replace')[:256])
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                          {'compose': {}, 'windows': {archive_sha: 3}}):
            try:
                with lock(controller.relay_recovery.lock_file, timeout=5):
                    state, authority = controller._qualified_relay_authority_locked(legacy_launch=True)
                evidence['legacy-plan-source'] = 'qualified'
                # Exercise the same combined FILES qualification as the
                # installed worker, without reporting protected values.
                from pawtalk_manager.relay_host_worker import _windows_installed_plan_locked
                _windows_installed_plan_locked(controller, {}, state, authority)
                evidence['combined-files'] = 'qualified'
            except (OSError, ValueError, RuntimeError) as error:
                evidence.setdefault('legacy-plan-source', (type(error).__name__, str(error)[:160]))
                evidence['combined-files'] = (type(error).__name__, str(error)[:160])
        try:
            trust = json.loads((controller.etc/'trust.json').read_text(encoding='utf-8'))
            release.verify_snapshot({'state': controller.state()}, trust)
            evidence['signed-state'] = 'qualified'
        except (OSError, ValueError, RuntimeError) as error:
            evidence['signed-state'] = (type(error).__name__, str(error)[:160])
        try:
            controller.runtime.relay_launch_files(controller.state())
            evidence['installed-files'] = 'qualified'
        except (OSError, ValueError, RuntimeError) as error:
            evidence['installed-files'] = (type(error).__name__, str(error)[:160])
        return evidence
    while True:
        readiness = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                   capture_output=True, timeout=20)
        if readiness.returncode == 0:
            last_readiness = json.loads(readiness.stdout)['reason']
        else:
            last_readiness_error = readiness.stderr[:512]
        if not readiness_history or readiness_history[-1] != last_readiness:
            if len(readiness_history) < 32:
                readiness_history.append(last_readiness)
        if last_readiness == 'COMMUNITY_PINNED_RELAY_CLOSED':
            break
        assert time.monotonic() < deadline, (f'Pinned Community Host did not become ready: '
                                               f'{last_readiness}; elapsed={time.monotonic()-readiness_started:.1f}s; '
                                               f'stages={readiness_history!r}; {last_readiness_error!r}; '
                                               f'evidence={manager_readiness_evidence()!r}')
        time.sleep(1)
    # First let the pinned ordinary Host consume the one-use genesis. Only a
    # clean committed v2 head can be exported into the protected v3 policy.
    assert control('stop-manager', root).returncode == 0
    controller.runtime.stop(installed, controller.config())
    # This disposable installed fixture reports only non-secret SQLite metadata.
    # It distinguishes an unsupported schema from a Windows read-only handle
    # failure without weakening the production export gate.
    observed_db_path = controller.runtime.data(installed)/'membership-v2.sqlite'
    with closing(sqlite3.connect(observed_db_path.as_uri()+'?mode=ro', uri=True)) as observed_db:
        observed_schema = observed_db.execute('PRAGMA user_version').fetchone()[0]
        observed_journal = observed_db.execute('PRAGMA journal_mode').fetchone()[0]
    print(f'Windows installed stopped Relay database: schema={observed_schema}, journal={observed_journal}')
    stopped_status = json.loads(controller.runtime.command(installed, controller.config(), 'status'))
    print(f'Windows installed stopped Server read-only status: schema={stopped_status["dataSchema"]}')
    with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', allowed):
        promoted = controller.establish_relay_deny_policy()
        assert promoted['status'] == 'activated', 'Stopped v2 deny policy was not promoted'
        controller.runtime.start(installed, controller.config())
        controller.runtime.healthy(installed, controller.config(), installed['identity'])
    assert control('start-manager', root).returncode == 0
    deadline = time.monotonic() + 60
    last_readiness = 'unavailable'
    while True:
        readiness = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                   capture_output=True, timeout=20)
        if readiness.returncode == 0:
            last_readiness = json.loads(readiness.stdout)['reason']
        if last_readiness == 'COMMUNITY_PINNED_RELAY_CLOSED':
            break
        assert time.monotonic() < deadline, f'Protocol-3 Host did not pin Community: {last_readiness}'
        time.sleep(1)
    def service_pid():
        observed = subprocess.run(['sc.exe', 'queryex', server_name], capture_output=True, timeout=15)
        match = re.search(rb'\bPID\s*:\s*([0-9]+)', observed.stdout)
        assert observed.returncode == 0 and match is not None, 'Installed Server SCM PID unavailable'
        return int(match.group(1))
    old_pid = service_pid()
    assert old_pid > 0
    foreign = json.dumps({'action': 'prepare-native', 'project': installed['project'],
                          'relayId': relay_id, 'generation': secrets.token_hex(32)},
                         separators=(',', ':')).encode()
    rejected = subprocess.run(command+['relay-capacity-prepare-native', str(root)], input=foreign,
                              capture_output=True, timeout=20)
    assert rejected.returncode != 0, 'Foreign generation prepared a Host cutover'
    # The negative request may overlap the ordinary Server's next signed
    # observation. Start the real operator action from a newly pinned view.
    deadline = time.monotonic()+30
    stable = 0
    while True:
        observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                  capture_output=True, timeout=20)
        reason = json.loads(observed.stdout)['reason'] if observed.returncode == 0 else 'status-unavailable'
        stable = stable+1 if reason == 'COMMUNITY_PINNED_RELAY_CLOSED' else 0
        if stable == 3:
            break
        assert time.monotonic() < deadline, f'Community pin did not recover after foreign request: {reason!r}'
        time.sleep(1)
    request = json.dumps({'action': 'prepare-native', 'project': installed['project'],
                          'relayId': relay_id, 'generation': generation}, separators=(',', ':')).encode()
    prepared = subprocess.run(command+['relay-capacity-prepare-native', str(root)], input=request,
                              capture_output=True, timeout=60)
    if prepared.returncode != 0:
        observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                  capture_output=True, timeout=20)
        status_data = json.loads(observed.stdout) if observed.returncode == 0 else {'reason': 'status-unavailable'}
        reason = status_data.get('reason')
        check = subprocess.run([str(stage/'runtime/python.exe'), '-B', '-X', 'utf8', '-I',
                                str(stage/'bootstrap/manager/pawtalkctl'), '--root', str(root),
                                'check-windows-community-bridge-candidate'],
                               capture_output=True, timeout=20)
        control_root = root/'var/lib/pawtalk-manager'
        present = {name: (control_root/name).exists() for name in (
            'relay-capacity-operator-intent.v1.json', 'relay-floor-lineage.journal',
            'relay-host-authority', 'relay-capacity.key')}
        server_log = root/'var/log/pawtalk/server.log'
        recent = server_log.read_text(encoding='utf-8', errors='replace')[-65536:] if server_log.is_file() else ''
        host_events = {marker: recent.count(marker) for marker in (
            'DM Relay Host authority verified', 'DM Relay Host schema transition stopped',
            'DM Relay Host cutover is waiting')}
        host_events['pending_stages'] = list(dict.fromkeys(re.findall(
            r'DM Relay Host observation pending: (CAPACITY_[A-Z_]+)', recent)))[-8:]
        host_events['server_log_present'] = server_log.is_file()
        raise AssertionError('Installed operator prepare was rejected: '
                             f'code={prepared.returncode}, reason={reason!r}, '
                             f'last_failure={status_data.get("lastFailure")!r}, stderr={prepared.stderr[:512]!r}, '
                             f'bridge={check.returncode}, bridge_stderr={check.stderr[:512]!r}, '
                             f'protected_artifacts={present}, host_events={host_events}')
    result = json.loads(prepared.stdout)
    assert result['phase'] == 'OPERATOR_REQUESTED' and result['project'] == installed['project']
    assert result['relayId'] == relay_id and result['generation'] == generation
    installed_image = hashlib.sha256(controller.runtime.binary(installed).read_bytes()).hexdigest()
    assert result['serverArtifactSHA256'] == installed_image
    operation = result['operationID']

    deadline = time.monotonic()+120
    while True:
        status = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                capture_output=True, timeout=20)
        assert status.returncode == 0, 'Installed cutover status became unavailable'
        state = json.loads(status.stdout)
        reason = state['reason']
        if state.get('quiesceFailure'):
            control_root = root/'var/lib/pawtalk-manager'
            artifacts = {name: (control_root/name).exists() for name in (
                'relay-host-authority-cutover-v1.json', 'relay-floor-lineage.journal', 'relay-host-authority')}
            raise AssertionError(f'Installed Host quiesce was rejected: {state["quiesceFailure"]}; '
                                 f'marker_stage={state.get("quiesceMarkerStage")!r}, '
                                 f'artifacts={artifacts!r}, reason={reason}, native_pinned={state.get("nativePinned")!r}')
        if reason == 'COMMUNITY_RUNNING_RELAY_QUARANTINED' and state.get('nativePinned') is True:
            break
        assert reason not in ('RELAY_OLD_SERVER_STOP_UNVERIFIED', 'COMMUNITY_RESTART_UNVERIFIED'), reason
        if time.monotonic() >= deadline:
            server_log = root/'var/log/pawtalk/server.log'
            recent = server_log.read_text(encoding='utf-8', errors='replace')[-65536:] if server_log.is_file() else ''
            host_events = {'verified': recent.count('DM Relay Host authority verified'),
                           'pending': list(dict.fromkeys(re.findall(
                               r'DM Relay Host observation pending: (CAPACITY_[A-Z_]+)', recent)))[-8:]}
            host_events['last_transition'] = [line[-400:] for line in recent.splitlines()
                if 'DM Relay Host schema transition stopped' in line or
                   'DM Relay Host cutover is waiting' in line][-4:]
            host_events['last_relay_lines'] = [line[-300:] for line in recent.splitlines()
                if 'DM Relay' in line][-8:]
            control_root = root/'var/lib/pawtalk-manager'
            artifacts = {name: (control_root/name).exists() for name in (
                'relay-host-authority-cutover-v1.json', 'relay-floor-lineage.journal', 'relay-host-authority')}
            raise AssertionError(f'Installed native Community pin did not become ready: '
                                 f'state={state!r}, host_events={host_events!r}, artifacts={artifacts!r}')
        time.sleep(2)

    new_pid = service_pid()
    assert new_pid > 0 and new_pid != old_pid, 'Old SCM Server process was not replaced'
    controller.runtime.healthy(installed, controller.config(), installed['identity'])
    context = ssl._create_unverified_context()
    def community_status(path, host='127.0.0.1'):
        with closing(http.client.HTTPSConnection(host, int(controller.config()['PAWTALK_PORT']),
                                                context=context, timeout=10)) as connection:
            connection.request('GET', path)
            response = connection.getresponse(); response.read()
            return response.status
    def assert_relay_closed():
        status = community_status('/api/dm/v1/capabilities')
        # A protected Community router can answer 404, the older API router
        # answers 426, and a managed but closed Relay answers 503. None
        # advertises capabilities or grants a Relay operation.
        assert status in (404, 426, 503), f'DM capabilities exposed during Community-only transition: {status}'
    assert community_status('/api/config') == 200
    assert community_status('/rtc/') == 200
    assert_relay_closed()

    continuation = json.dumps({'action': 'continue-native', 'project': installed['project'],
                               'relayId': relay_id, 'generation': generation,
                               'operationID': operation}, separators=(',', ':')).encode()
    continued = subprocess.run(command+['relay-capacity-continue-native', str(root)], input=continuation,
                               capture_output=True, timeout=60)
    if continued.returncode != 0:
        observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                  capture_output=True, timeout=20)
        state = json.loads(observed.stdout) if observed.returncode == 0 else {}
        control_root = root/'var/lib/pawtalk-manager'
        artifacts = {name: (control_root/name).exists() for name in (
            'relay-capacity-first-intent.v1.json', 'relay-capacity-runtime-rebound.v1.json',
            'relay-capacity.key', 'relay-capacity-policy.journal')}
        server_log = root/'var/log/pawtalk/server.log'
        recent = server_log.read_text(encoding='utf-8', errors='replace')[-65536:] if server_log.is_file() else ''
        last_relay_lines = [line[-300:] for line in recent.splitlines() if 'DM Relay' in line][-8:]
        raise AssertionError('Installed native rebound was rejected: '
                             f'reason={state.get("reason")!r}, last_failure={state.get("lastFailure")!r}, '
                             f'proof_stage={state.get("continueProofStage")!r}, artifacts={artifacts!r}, '
                             f'native_pinned={state.get("nativePinned")!r}, '
                             f'server_lines={last_relay_lines!r}, stderr={continued.stderr[:256]!r}')
    assert json.loads(continued.stdout)['phase'] == 'RUNTIME_REBOUND'
    database = controller.runtime.data(controller.state())/'membership-v2.sqlite'
    deadline = time.monotonic()+60
    while True:
        with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True)) as connection:
            table = connection.execute("SELECT 1 FROM sqlite_schema WHERE name='relay_capacity_projection'").fetchone()
            empty = table is not None and connection.execute('SELECT COUNT(*) FROM relay_capacity_projection').fetchone() == (0,)
        if empty:
            observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                      capture_output=True, timeout=20)
            assert observed.returncode == 0, 'Installed Host schema status became unavailable'
            state = json.loads(observed.stdout)
            if state.get('schemaPhase') == 'SCHEMA_CONFIRMED':
                break
        if time.monotonic() >= deadline:
            observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                      capture_output=True, timeout=20)
            state = json.loads(observed.stdout) if observed.returncode == 0 else {}
            server_log = root/'var/log/pawtalk/server.log'
            recent = server_log.read_text(encoding='utf-8', errors='replace')[-65536:] if server_log.is_file() else ''
            events = {
                'authority_verified': recent.count('DM Relay Host authority verified'),
                'schema_confirmed': recent.count('DM Relay capacity schema confirmed by Host'),
                'schema_stopped': recent.count('DM Relay Host schema transition stopped'),
                'pending': list(dict.fromkeys(re.findall(
                    r'DM Relay Host observation pending: (CAPACITY_[A-Z_]+)', recent)))[-8:],
                'schema_failure_stages': list(dict.fromkeys(re.findall(
                    r'DM Relay Host schema transition stopped at (CUTOVER_QUIESCE|SCHEMA_PREPARE|SCHEMA_COMMIT|SCHEMA_CONFIRM);',
                    recent)))[-3:],
            }
            raise AssertionError('Server did not create an empty capacity schema: '
                                 f'table={table is not None}, empty={empty}, '
                                 f'host={state!r}, server_events={events!r}')
        time.sleep(1)
    assert community_status('/api/config') == 200
    assert_relay_closed()
    # Continue on the same installed SCM process. This tests real Host handle
    # duplication and Server budget pinning, not a synthetic wire fixture.
    from pawtalk_manager.relay_capacity_records import canonical_bytes, validate_limits
    from pawtalk_manager.relay_capacity_operator_plan import broker_budget_digest, validate_operator_plan
    limits = {'maxProfiles': '50', 'maxConnections': '25', 'maxAttachmentBytes': '2000000000',
              'maxQueuedBytes': '128000000', 'messageTTLMs': '1209600000'}
    budgets = {'state': 'PINNED', 'device': {
        'streamID': 'PAWTALK_MAILBOX_' + hashlib.sha256(
            ('pawtalk-mailbox-stream\x00' + relay_id + '\x00' + generation).encode('ascii')).hexdigest(),
        'maxRecords': '1000', 'maxBytes': '123846400',
        'payloadOverheadBytes': '512', 'markerBytes': '512'}, 'firstContact': {
        'maxEnvelopeBytes': '4096', 'maxReservedBytes': '4000000', 'maxReservations': '100',
        'maxRetainedReservations': '100', 'resolutions': '1'}}
    operator_plan = {'admission': {'reservedMembers': '40', 'activePerProfile': '2',
        'activePerIssuer': '10', 'storedRecords': '100', 'grantMaxLifetimeMs': '1209600000'},
        'sessions': {'maxPending': '25', 'maxInFlight': '25'},
        'attachments': {'maxFileBytes': '2000000000', 'maxSenderReservedBytes': '200000000',
            'maxReservations': '25', 'maxRetainedReservations': '25', 'maxSenderReservations': '5',
            'maxSenderRetained': '5'},
        'friendRequest': {'maxEnvelopeBytes': '4096', 'maxReservedBytes': '4000000',
            'maxReservations': '100', 'maxRetainedReservations': '100', 'maxTTLms': '1209600000',
            'resolutions': '1', 'maxStoredCodes': '100', 'maxUsesPerCode': '10',
            'codeMaxLifetimeMs': '1209600000'},
        'signalPreKeys': {'maxTotal': '100', 'maxPerDevice': '20'},
        # This smoke covers several Host DRAIN/OPEN barriers and foreground
        # intervals. Expiry behavior is covered by the direct-consent tests.
        'directConsent': {'maxOffers': '100', 'maxPairs': '100', 'challengeTTLms': '60000',
            'maxLeaseMs': '1200000', 'policyDigest': 'b' * 64, 'siblingMaxCollections': '10',
            'siblingCollectionTTLms': '60000', 'readReceiptCapability': '1',
            'standbyCapability': '1', 'fileGalleryCapability': '1'},
        # The installed Friends QA profile signs rosters for thirty minutes.
        # Relay must accept that full remaining lifetime at first admission.
        'rosterPublication': {'maxWindowMs': '1920000', 'maxStoredProfiles': '50'},
        'enrollment': {'intentTTLms': '60000', 'grantTTLms': '120000',
            'maxPending': '25', 'maxPerSession': '5'},
        'checkpoint': {'maxAttachments': '25', 'maxBrokerBytes': '128000000',
            'retainUntilRelease': '1'},
        'pressure': {'cpuHigh': '90', 'cpuLow': '70', 'memoryHigh': '90',
            'memoryLow': '70', 'diskLowBytes': '1000000', 'diskHighBytes': '2000000',
            'intervalMs': '1000'},
        'intakeControl': {'maxResponseBytes': '4096'},
        'grantInactivity': {'idleMs': '60000', 'drainMs': '120000',
            'trackGrantActivity': '1'},
        'brokerBudgetDigest': broker_budget_digest(budgets)}
    validate_limits(limits)
    validate_operator_plan(operator_plan, limits)
    assert int(operator_plan['directConsent']['maxLeaseMs']) >= 10 * 60_000, \
        'installed two-client smoke needs a live direct-consent lease across Host barriers'
    selection = {'schemaVersion': '2', 'relayID': relay_id,
                 'relayGeneration': generation, 'limits': limits,
                 'operatorPlan': operator_plan, 'brokerBudgets': budgets}
    selected_wire = canonical_bytes(selection)
    select_wire = json.dumps({'action': 'select-capacity-plan-native',
                              'project': installed['project'], 'plan': json.loads(selected_wire)},
                             separators=(',', ':')).encode('ascii')
    staged = subprocess.run(command+['relay-capacity-select-plan-native', str(root)],
                            input=select_wire, capture_output=True, timeout=60)
    if staged.returncode != 0:
        observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                  capture_output=True, timeout=20)
        status = json.loads(observed.stdout) if observed.returncode == 0 else {}
        raise AssertionError('Installed operator selection failed: '
                             f'{staged.stderr[:512]!r}; status={status!r}')
    assert json.loads(staged.stdout)['phase'] == 'PLAN_STAGED_RELAY_CLOSED'
    deadline = time.monotonic()+90
    counts = None
    while time.monotonic() < deadline:
        try:
            with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as connection:
                counts = tuple(connection.execute(
                    'SELECT COUNT(*) FROM ' + table + ' WHERE relay_id=? AND generation_id=?',
                    (relay_id, generation)).fetchone()[0]
                    for table in ('relay_device_mailbox_broker_budget',
                                  'relay_first_contact_broker_budget'))
        except sqlite3.OperationalError:
            counts = None
        if counts == (1, 1):
            break
        time.sleep(1)
    if counts != (1, 1):
        observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                  capture_output=True, timeout=20)
        status = json.loads(observed.stdout) if observed.returncode == 0 else {}
        server_log = root/'var/log/pawtalk/server.log'
        recent = server_log.read_text(encoding='utf-8', errors='replace')[-65536:] if server_log.is_file() else ''
        failures = [line.strip()[-512:] for line in recent.splitlines()
                    if 'DM Relay closed broker budget bootstrap unavailable' in line or
                       'DM Relay Windows scoped resource transfer stopped' in line][-8:]
        events = [line.strip()[-256:] for line in recent.splitlines() if 'DM Relay' in line][-6:]
        transition_state = {}
        control_root = root/'var/lib/pawtalk-manager'
        for label, name in (('floor', 'relay-recovery-floor.json'),
                            ('policy', 'relay-deny-policy-v1.json')):
            try:
                document = json.loads((control_root/name).read_text(encoding='ascii'))
                state = document.get('state', document)
                authority = state.get('authority', {}) if label == 'floor' else state
                transition_state[label] = {
                    'revision': (authority.get('committed', {}) if label == 'floor'
                                 else authority.get('head', {})).get('revision'),
                    'pending': authority.get('pending') is not None,
                }
            except (OSError, ValueError, AttributeError) as error:
                transition_state[label] = type(error).__name__
        raise AssertionError('Installed Server did not pin both broker budgets: '
                             f'{counts!r}; host={status!r}; server_failures={failures!r}; '
                             f'transition_state={transition_state!r}; server_events={events!r}')
    # The SQL rows are committed before the closed bootstrap finishes its
    # exact-runtime F coverage. Wait for that completion, then let the
    # operator command independently qualify a fresh Host observation.
    deadline = time.monotonic()+90
    while True:
        server_log = root/'var/log/pawtalk/server.log'
        recent = server_log.read_text(encoding='utf-8', errors='replace')[-65536:] if server_log.is_file() else ''
        if 'DM Relay broker budgets pinned under the exact Host plan' in recent:
            break
        failures = [line.strip()[-512:] for line in recent.splitlines()
                    if 'DM Relay closed broker budget bootstrap unavailable' in line or
                       'DM Relay Host schema transition stopped' in line][-8:]
        if ((failures and 'DM Relay Host schema transition stopped' in failures[-1]) or
                time.monotonic() >= deadline):
            raise AssertionError('Installed broker bootstrap did not finish its F coverage: '
                                 f'budgets={counts!r}; server_failures={failures!r}')
        time.sleep(1)
    assert service_pid() == new_pid, 'Budget pin replaced the exact ordinary Server process'
    assert community_status('/api/config') == 200
    assert_relay_closed()
    policy_wire = json.dumps({'action': 'commit-first-policy-native',
                              'project': installed['project'], 'relayId': relay_id,
                              'generation': generation}, separators=(',', ':')).encode('ascii')
    first = subprocess.run(command+['relay-capacity-commit-first-policy-native', str(root)],
                           input=policy_wire, capture_output=True, timeout=60)
    if first.returncode != 0:
        observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                  capture_output=True, timeout=20)
        state = json.loads(observed.stdout) if observed.returncode == 0 else {}
        manager = control('status-manager', root)
        server_log = root/'var/log/pawtalk/server.log'
        recent = server_log.read_text(encoding='utf-8', errors='replace')[-32768:] if server_log.is_file() else ''
        relay_lines = [line.strip()[-300:] for line in recent.splitlines() if 'DM Relay' in line][-8:]
        raise AssertionError('Installed first DRAIN intent failed: '
                             f'command={first.stderr[:512]!r}, host={state!r}, '
                             f'host_status_code={observed.returncode}, host_status_error={observed.stderr[:256]!r}, '
                             f'manager_status_code={manager.returncode}, manager_status={manager.stdout[:256]!r}, '
                             f'server_lines={relay_lines!r}')
    assert first.returncode == 0 and json.loads(first.stdout)['phase'] == 'WAIT_DRAINED', \
        f'Installed first DRAIN intent failed: {first.stderr[:512]!r}'
    assert_relay_closed()
    deadline = time.monotonic()+90
    while True:
        committed = subprocess.run(command+['relay-capacity-commit-first-policy-native', str(root)],
                                   input=policy_wire, capture_output=True, timeout=60)
        assert committed.returncode == 0, f'Installed first policy failed: {committed.stderr[:512]!r}'
        phase = json.loads(committed.stdout)['phase']
        if phase == 'POLICY_COMMITTED_RELAY_CLOSED':
            break
        assert phase == 'WAIT_DRAINED' and time.monotonic() < deadline, \
            f'Installed Server did not acknowledge first DRAIN: {phase!r}'
        time.sleep(1)
    assert_relay_closed()
    open_wire = json.dumps({'action': 'begin-first-open-native',
                            'project': installed['project'], 'relayId': relay_id,
                            'generation': generation}, separators=(',', ':')).encode('ascii')
    opened = subprocess.run(command+['relay-capacity-begin-first-open-native', str(root)],
                            input=open_wire, capture_output=True, timeout=60)
    assert opened.returncode == 0 and json.loads(opened.stdout)['phase'] == 'OPEN_INTENT_RELAY_CLOSED', \
        f'Installed first OPEN intent failed: {opened.stderr[:512]!r}'
    deadline = time.monotonic()+90
    while time.monotonic() < deadline:
        if community_status('/api/dm/v1/capabilities') == 200:
            break
        time.sleep(1)
    else:
        observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                  capture_output=True, timeout=20)
        state = json.loads(observed.stdout) if observed.returncode == 0 else {}
        server_log = root/'var/log/pawtalk/server.log'
        recent = server_log.read_text(encoding='utf-8', errors='replace')[-65536:] if server_log.is_file() else ''
        relay_lines = [line.strip()[-300:] for line in recent.splitlines() if 'DM Relay' in line][-16:]
        raise AssertionError('Installed Relay never reached first verified OPEN: '
                             f'host={state!r}, host_status_code={observed.returncode}, '
                             f'host_status_error={observed.stderr[:256]!r}, server_lines={relay_lines!r}')
    with closing(http.client.HTTPSConnection('127.0.0.1', int(controller.config()['PAWTALK_PORT']),
                                             context=context, timeout=10)) as connection:
        connection.request('GET', '/api/dm/v1/capabilities')
        capability = connection.getresponse()
        assert capability.status == 200
        advertised = json.loads(capability.read())
        assert (advertised['relayId'], advertised['generationId']) == (relay_id, generation)
    assert service_pid() == new_pid, 'First Relay OPEN replaced the ordinary Server process'
    assert community_status('/api/config') == 200
    assert community_status('/rtc/') == 200
    community_issuer_key_id = None
    if friends_managed_e2e:
        # Arm only the independent disclosure journal while the first pinned
        # Server is live. The already required successor restart below installs
        # its genesis guard and then performs the normal P2/C2 reopen.
        cutover_digest = controller.state()['protectedRuntime']['cutoverDigest']
        owner = run_client('protected-identity', cutoverDigest=cutover_digest)
        disclosure_scope = {'project': installed['project'], 'serverId': owner['serverId'],
                            'cutoverDigest': cutover_digest, 'relayId': relay_id,
                            'generationId': generation}
        arm_input = json.dumps({'action': 'arm', 'scope': disclosure_scope},
                               separators=(',', ':')).encode()
        armed = subprocess.run(command+['relay-community-disclosure-arm-native', str(root)],
                               input=arm_input, capture_output=True, timeout=30)
        virgin_probe = None
        if armed.returncode != 0:
            # Diagnostic only: this process is not the pinned LocalSystem Host
            # and its result must never authorize disclosure or advance state.
            probe_nonce = secrets.token_hex(32)
            probe_wire = json.dumps({'scope': disclosure_scope, 'nonce': probe_nonce},
                                    separators=(',', ':')).encode('ascii')
            probe_env = {'PAWTALK_DATA_DIR': str(controller.runtime.data(installed)),
                         'SystemRoot': os.environ.get('SystemRoot', '')}
            try:
                probe = subprocess.run([str(controller.runtime.binary(installed)),
                                        'serve', 'relay-community-disclosure-virgin'],
                                       input=probe_wire, capture_output=True, timeout=10,
                                       env=probe_env)
                try:
                    receipt = json.loads(probe.stdout)
                except (ValueError, UnicodeDecodeError):
                    receipt = None
                stderr = probe.stderr[:256].decode('utf-8', errors='replace')
                # The worker may someday include paths in an error. Report only
                # an allowlisted fixed error, never its raw diagnostic text.
                safe_stderr = ('Community disclosure snapshot unavailable'
                               if 'Community disclosure snapshot unavailable' in stderr
                               else '<other error redacted>' if stderr else '')
                virgin_probe = {'exit': probe.returncode, 'stderr': safe_stderr,
                                'receipt_matches': receipt == {'schema': 1,
                                    'nonce': probe_nonce, 'scope': disclosure_scope}}
            except (OSError, subprocess.TimeoutExpired) as exc:
                virgin_probe = {'failure': 'timeout' if isinstance(exc, subprocess.TimeoutExpired)
                                else 'spawn'}
        assert armed.returncode == 0, (
            f'Installed independent Community Host arm failed: '
            f'exit={armed.returncode}, stderr={armed.stderr[:512]!r}, '
            f'stdout={armed.stdout[:512]!r}, virgin_probe={virgin_probe!r}')
        armed_state = json.loads(armed.stdout)
        assert armed_state['phase'] == 'ARMED' and armed_state['scope'] == disclosure_scope
        community_issuer_key_id = armed_state['issuerKeyId']
        assert re.fullmatch(r'[a-f0-9]{64}', community_issuer_key_id)
    if native_restart_qa:
        # This path is intentionally gated on a real first OPEN. The Host must
        # retire the exact exited READY process and start a different SCM PID.
        # Resource intents are SYSTEM-only Host records. The test runner must
        # not change their ACLs or infer authority by reading them directly.
        stopped = subprocess.run(['sc.exe', 'stop', server_name], capture_output=True, timeout=30)
        assert stopped.returncode == 0, f'Installed READY Server stop failed: {stopped.stderr[:512]!r}'
        deadline = time.monotonic()+120
        successor_pid = 0
        while time.monotonic() < deadline:
            try:
                candidate = service_pid()
                if candidate > 0 and candidate != new_pid:
                    successor_pid = candidate
                    break
            except AssertionError:
                pass
            time.sleep(1)
        if successor_pid <= 0:
            observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                      capture_output=True, timeout=20)
            state = json.loads(observed.stdout) if observed.returncode == 0 else {}
            scm_state = subprocess.run(['sc.exe', 'queryex', server_name],
                                       capture_output=True, timeout=20)
            raise AssertionError('Host did not retire the old READY process and start a successor: '
                                 f'host={state!r}; scm={scm_state.stdout[-800:]!r}; '
                                 f'host_error={observed.stderr[:256]!r}')
        controller.runtime.healthy(installed, controller.config(), installed['identity'])
        assert community_status('/api/config') == 200
        assert community_status('/rtc/') == 200
        assert_relay_closed()
        # The old OPEN command and old resource intent cannot reopen this
        # process. Successor P2 is the only supported route to a second OPEN.
        stale = subprocess.run(command+['relay-capacity-begin-first-open-native', str(root)],
                               input=open_wire, capture_output=True, timeout=30)
        assert stale.returncode != 0, 'Old first-generation OPEN was accepted by successor'
        assert_relay_closed()
        successor_wire = json.dumps({'action': 'commit-successor-policy-native',
                                     'project': installed['project'], 'relayId': relay_id,
                                     'generation': generation}, separators=(',', ':')).encode('ascii')
        deadline = time.monotonic()+120
        while True:
            successor = subprocess.run(command+['relay-capacity-commit-successor-policy-native', str(root)],
                                       input=successor_wire, capture_output=True, timeout=60)
            assert community_status('/api/config') == 200
            assert community_status('/rtc/') == 200
            assert_relay_closed()
            if successor.returncode != 0:
                if time.monotonic() >= deadline:
                    observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                              capture_output=True, timeout=20)
                    status = json.loads(observed.stdout) if observed.returncode == 0 else {}
                    manager = control('status-manager', root)
                    server_log = root/'var/log/pawtalk/server.log'
                    events = deque(maxlen=16)
                    transitions = deque(maxlen=8)
                    if server_log.is_file():
                        with server_log.open(encoding='utf-8', errors='replace') as lines:
                            for line in lines:
                                if 'DM Relay' in line:
                                    events.append(line.strip()[-360:])
                                if 'DM Relay Host schema transition stopped' in line:
                                    transitions.append(line.strip()[-512:])
                    raise AssertionError('Installed successor P2 rejected: '
                                         f'host={status!r}; manager_status={manager.returncode}; '
                                         f'server_transitions={list(transitions)!r}; '
                                         f'server_events={list(events)!r}; command={successor.stderr[:512]!r}')
                time.sleep(1)
                continue
            phase = json.loads(successor.stdout)['phase']
            if phase == 'POLICY_COMMITTED_RELAY_CLOSED':
                break
            assert phase == 'WAIT_DRAINED' and time.monotonic() < deadline, \
                f'Successor P2 did not finish DRAIN: {phase!r}'
            time.sleep(1)
        # The Host validates the new protected intent and durable claim before
        # returning POLICY_COMMITTED_RELAY_CLOSED. Native Host tests check the
        # exact first/successor intent names and one-use rejection separately.
        second_open_wire = json.dumps({'action': 'begin-successor-open-native',
                                       'project': installed['project'], 'relayId': relay_id,
                                       'generation': generation}, separators=(',', ':')).encode('ascii')
        second_open = subprocess.run(command+['relay-capacity-begin-successor-open-native', str(root)],
                                     input=second_open_wire, capture_output=True, timeout=60)
        if second_open.returncode != 0:
            observed = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                      capture_output=True, timeout=20)
            status = json.loads(observed.stdout) if observed.returncode == 0 else {}
            raise AssertionError('Installed second OPEN intent failed: '
                                 f'host={status!r}; command={second_open.stderr[:512]!r}')
        assert json.loads(second_open.stdout)['phase'] == 'OPEN_INTENT_RELAY_CLOSED'
        assert community_status('/api/config') == 200
        assert_relay_closed()
        deadline = time.monotonic()+90
        while time.monotonic() < deadline:
            if community_status('/api/dm/v1/capabilities') == 200:
                break
            time.sleep(1)
        else:
            raise AssertionError('Successor never reached verified second OPEN')
        assert service_pid() == successor_pid, 'Second OPEN replaced the pinned successor process'
        assert community_status('/api/config') == 200
        assert community_status('/rtc/') == 200
        print('PASS installed READY restart: retired old process, RESTART_CLOSED, fresh resources, '
              'successor P2 DRAIN and verified second OPEN')

    # The HTTP endpoint may open before the next managed poll durably confirms
    # the exact OPEN command. An F mutation is eligible only after that Host
    # confirmation, so observe the actual guard rather than racing the poll.
    deadline = time.monotonic()+30
    open_confirmed = False
    last_confirmation = {}
    while time.monotonic() < deadline:
        confirmation = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                      capture_output=True, timeout=15)
        if confirmation.returncode == 0:
            state = json.loads(confirmation.stdout)
            last_confirmation = {key: state.get(key) for key in ('nativePinned',
                'nativeCommandPhase', 'nativeCommandReadStage', 'nativeOpenConfirmed',
                'openConfirmStage', 'denyCapabilityStage')}
            if state.get('nativeOpenConfirmed') is True:
                open_confirmed = True
                break
        time.sleep(1)
    if not open_confirmed:
        server_log = root/'var/log/pawtalk/server.log'
        recent = server_log.read_text(encoding='utf-8', errors='replace')[-32768:] if server_log.is_file() else ''
        events = [line.strip()[-180:] for line in recent.splitlines()
                  if 'DM Relay' in line][-8:]
        raise AssertionError('Installed Relay OPEN was not confirmed before F mutation: '
                             f'host={last_confirmation!r}, serverEvents={events!r}')

    # A read-only probe before the first post-restart invitation distinguishes
    # failure to activate genesis from a later authority-projection change.
    # Keep only the exit status and fixed code; bundle contents remain private.
    pre_invite_bundle_result = None
    if friends_managed_e2e:
        bundle_probe = subprocess.run(command+['relay-community-disclosure-bundle-native', str(root)],
                                      capture_output=True, timeout=30)
        pre_invite_bundle_result = (bundle_probe.returncode,
                                    community_bundle_reason(bundle_probe.stderr))

    # Assign the actual Community administrator device through the installed
    # Manager command path. The earlier Client-only Go fixture injects this
    # assignment into a test database and cannot qualify the Host boundary.
    active_pid = service_pid()
    with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as connection:
        capacity_row = connection.execute(
            'SELECT command_revision, command, projection FROM relay_capacity_projection WHERE id=1').fetchone()
    assert capacity_row is not None, 'Installed Server lost its prior capacity high-water'
    previous_capacity_revision = capacity_row[0]
    previous_f_head = json.loads(capacity_row[1])['hostAuthorityHead']
    previous_policy_revision = int(json.loads(capacity_row[2])['capacityRevision'])
    operator_entry = [str(stage/'pawtalkctl.exe'), '--root', str(root), 'relay-operator']
    shown = subprocess.run(operator_entry+['show', operator_device_id], capture_output=True, timeout=30)
    if shown.returncode != 0:
        # A separate read-only show with a bounded host-call observer tells us
        # whether the failure precedes the runtime status response or occurs
        # during the exact operator exchange. Never print either payload.
        from pawtalk_manager.relay_status import control_windows_relay_operator
        from pawtalk_manager.controller import read_relay_overview, read_windows_relay_control_scope
        evidence = {'operatorCLI': shown.returncode, 'hostCalls': deque(maxlen=3), 'hostCallAttempts': 0,
                    'legacyHostState': read_relay_overview(controller.directory)['hostState'],
                    'nativeHostEvidence': release.has_relay_native_host_evidence(controller.directory),
                    'pendingManagerTransaction': (controller.directory/'transaction.json').exists(),
                    'localControlScope': read_windows_relay_control_scope(controller.directory) is not None}
        def observed_host_call(verb, *, input=None):
            if verb not in ('relay-runtime-status', 'relay-operator-native'):
                raise AssertionError('Unexpected Relay operator diagnostic request')
            response = subprocess.run([str(stage/'pawtalkctl.exe'), verb, str(root)], input=input,
                                      capture_output=True, timeout=15)
            evidence['hostCallAttempts'] += 1
            evidence['hostCalls'].append({'verb': verb, 'exit': response.returncode,
                                          'bytes': len(response.stdout)})
            if response.returncode != 0 or not 0 < len(response.stdout) <= 4097:
                raise ValueError('Protected Relay diagnostic request failed')
            return response.stdout
        try:
            control_windows_relay_operator(controller, {'action': 'show', 'deviceId': operator_device_id,
                'binding': '', 'expectedRevision': 0, 'runtimeId': None, 'scopes': 0,
                'operation': secrets.token_hex(32)}, observed_host_call)
            evidence['directShow'] = 'success'
        except Exception as error:
            evidence['directShow'] = type(error).__name__
        cutover = subprocess.run([str(stage/'pawtalkctl.exe'), 'relay-capacity-cutover-status', str(root)],
                                 capture_output=True, timeout=15)
        evidence['cutoverStatusExit'] = cutover.returncode
        if cutover.returncode == 0 and len(cutover.stdout) <= 4096:
            try:
                status = json.loads(cutover.stdout)
                for field in ('reason', 'lastFailure', 'selectFailure', 'planRouteFailure',
                              'prepareStage', 'prepareFailed', 'firstPolicyStage', 'firstPolicyFailed',
                              'nativeProcessPinned'):
                    value = status.get(field)
                    if isinstance(value, (bool, int)) or (isinstance(value, str) and len(value) <= 64):
                        evidence[field] = value
            except (ValueError, TypeError):
                evidence['cutoverStatusParse'] = 'invalid'
        evidence['hostCalls'] = list(evidence['hostCalls'])
        try:
            evidence['serverPid'] = service_pid()
        except Exception as error:
            evidence['serverPidError'] = type(error).__name__
        server_log = root/'var/log/pawtalk/server.log'
        if server_log.is_file():
            with server_log.open(encoding='utf-8', errors='replace') as source:
                evidence['serverEvents'] = list(deque((line.strip()[-260:] for line in source
                    if 'DM Relay' in line or 'panic:' in line or 'fatal error:' in line), maxlen=12))
        raise AssertionError(f'Installed Relay operator show failed: {evidence!r}')
    current_assignment = json.loads(shown.stdout)
    assert current_assignment['deviceId'] == operator_device_id
    assert current_assignment['scopes'] == []
    refresh_log = root/'var/log/pawtalk/server.log'
    refresh_guard_log_offset = refresh_log.stat().st_size if friends_managed_e2e else None
    assigned = subprocess.run(operator_entry+['set', operator_device_id,
                            '--runtime', current_assignment['runtimeId'],
                            '--binding', current_assignment['binding'],
                            '--expected-revision', str(current_assignment['assignmentRevision']),
                            '--scope', 'relay.view', '--scope', 'relay.users.view',
                            '--scope', 'relay.users.manage', '--scope', 'relay.invites.manage'],
                            capture_output=True, timeout=30)
    if assigned.returncode != 0:
        # The mutation may have committed even when its final IPC reply was
        # lost. Observe its current state, but never send the mutation again.
        reread = subprocess.run(operator_entry+['show', operator_device_id], capture_output=True, timeout=30)
        observed = {}
        if reread.returncode == 0:
            try:
                current = json.loads(reread.stdout)
                observed = {'assignmentRevision': current['assignmentRevision'], 'scopes': current['scopes']}
            except (ValueError, KeyError, TypeError):
                observed = {'parse': 'invalid'}
        cutover = subprocess.run([str(stage/'pawtalkctl.exe'), 'relay-capacity-cutover-status', str(root)],
                                 capture_output=True, timeout=15)
        cutover_state = json.loads(cutover.stdout) if cutover.returncode == 0 else {}
        server_log = root/'var/log/pawtalk/server.log'
        recent = server_log.read_text(encoding='utf-8', errors='replace')[-32768:] if server_log.is_file() else ''
        status_lines = [line.strip()[-180:] for line in recent.splitlines()
                        if 'DM Relay installed status' in line or
                           'DM Relay protected authority transition stopped' in line][-8:]
        raise AssertionError('Installed Relay operator assignment unconfirmed: '
                             f'afterRead={reread.returncode}, observed={observed!r}, '
                             f'nativeStage={cutover_state.get("nativeStatusStage")}, '
                             f'offerStage={cutover_state.get("nativeOfferStage")}, '
                             f'denyTransition={cutover_state.get("denyTransitionStage")}, '
                             f'denyCapability={cutover_state.get("denyCapabilityStage")}, '
                             f'serverStatus={status_lines!r}')
    assigned_result = json.loads(assigned.stdout)
    assert assigned_result['deviceId'] == operator_device_id
    assert set(assigned_result['scopes']) == {'relay.view', 'relay.users.view',
                                               'relay.users.manage', 'relay.invites.manage'}
    # Advancing F deliberately closes the old Relay runtime status lane. Wait
    # for the Manager's new durable P/C and Server OPEN before asking that lane
    # to read the assignment or prove the old revision is stale.
    deadline = time.monotonic()+120
    observed_head = None
    while time.monotonic() < deadline:
        with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True, timeout=2)) as connection:
            row = connection.execute('SELECT command_revision, command, projection FROM relay_capacity_projection WHERE id=1').fetchone()
        if row is not None:
            latest_command = json.loads(row[1])
            latest_projection = json.loads(row[2])
            observed_head = (row[0], latest_projection.get('capacityRevision'),
                             latest_command.get('hostAuthorityHead') != previous_f_head)
            if (row[0] == previous_capacity_revision+2 and
                    int(latest_projection['capacityRevision']) == previous_policy_revision+1 and
                    latest_command['hostAuthorityHead'] != previous_f_head and
                    community_status('/api/dm/v1/capabilities') == 200):
                break
        assert service_pid() == active_pid, 'Automatic F refresh restarted Community Server'
        assert community_status('/api/config') == 200
        assert community_status('/rtc/') == 200
        time.sleep(1)
    else:
        cutover = subprocess.run(command+['relay-capacity-cutover-status', str(root)],
                                 capture_output=True, timeout=20)
        state = json.loads(cutover.stdout) if cutover.returncode == 0 else {}
        server_log = root/'var/log/pawtalk/server.log'
        recent = server_log.read_text(encoding='utf-8', errors='replace')[-32768:] if server_log.is_file() else ''
        events = [line.strip()[-260:] for line in recent.splitlines() if 'DM Relay' in line][-12:]
        raise AssertionError('Installed automatic live F refresh did not confirm a new P/C: '
                             f'previousC={previous_capacity_revision}, head={observed_head!r}, '
                             f'host={state!r}, serverEvents={events!r}')
    assert service_pid() == active_pid, 'Automatic F OPEN replaced the pinned Community Server'
    if friends_managed_e2e:
        # A same-process F refresh drains and reopens the Relay owner. Check
        # the independent disclosure runtime before the next invitation so a
        # lost begin/end response cannot be misattributed to that mutation.
        refreshed_bundle = subprocess.run(command+['relay-community-disclosure-bundle-native', str(root)],
                                          capture_output=True, timeout=30)
        refresh_guard_codes = community_guard_codes(refresh_guard_log_offset)
        assert (refreshed_bundle.returncode == 0 and
                refresh_guard_codes.count('B38_GUARD_CLOSE_SUCCEEDED') == 1 and
                'B38_GUARD_CLOSE_FAILED' not in refresh_guard_codes and
                'B38_GUARD_LOG_UNAVAILABLE' not in refresh_guard_codes), (
            'Installed Community Host bundle unavailable after same-process F refresh: '
            f'beforeRefresh={pre_invite_bundle_result!r}, '
            f'afterRefresh={(refreshed_bundle.returncode, community_bundle_reason(refreshed_bundle.stderr))!r}, '
            f'refreshGuardCodes={refresh_guard_codes!r}')
    after_set = subprocess.run(operator_entry+['show', operator_device_id], capture_output=True, timeout=30)
    stale = subprocess.run(operator_entry+['set', operator_device_id,
                           '--runtime', current_assignment['runtimeId'],
                           '--binding', current_assignment['binding'],
                           '--expected-revision', str(current_assignment['assignmentRevision']),
                           '--scope', 'relay.view'], capture_output=True, timeout=30)
    assert stale.returncode != 0, 'Stale Relay operator revision changed an installed assignment'
    verified = subprocess.run(operator_entry+['show', operator_device_id], capture_output=True, timeout=30)
    if after_set.returncode != 0 or verified.returncode != 0:
        from pawtalk_manager.controller import read_windows_relay_control_scope, read_windows_relay_overview
        scope = read_windows_relay_control_scope(controller.directory)
        overview = read_windows_relay_overview(controller.directory)
        raw_status = subprocess.run([str(stage/'pawtalkctl.exe'), 'relay-runtime-status', str(root)],
                                    capture_output=True, timeout=15)
        cutover = subprocess.run([str(stage/'pawtalkctl.exe'), 'relay-capacity-cutover-status', str(root)],
                                 capture_output=True, timeout=15)
        cutover_state = json.loads(cutover.stdout) if cutover.returncode == 0 else {}
        server_log = root/'var/log/pawtalk/server.log'
        recent = server_log.read_text(encoding='utf-8', errors='replace')[-32768:] if server_log.is_file() else ''
        status_lines = [line.strip()[-180:] for line in recent.splitlines()
                        if 'DM Relay installed status' in line or
                           'DM Relay protected authority transition stopped' in line][-8:]
        raw_operator = None
        if raw_status.returncode == 0 and scope is not None:
            from pawtalk_manager.relay_status import control_windows_relay_operator
            def observed_host_call(verb, *, input=None):
                response = subprocess.run([str(stage/'pawtalkctl.exe'), verb, str(root)], input=input,
                                          capture_output=True, timeout=15)
                if response.returncode != 0:
                    raise ValueError(f'{verb} exit {response.returncode}')
                return response.stdout
            try:
                control_windows_relay_operator(controller, {'action': 'show', 'deviceId': operator_device_id,
                    'binding': '', 'expectedRevision': 0, 'runtimeId': None, 'scopes': 0,
                    'operation': secrets.token_hex(32)}, observed_host_call)
                raw_operator = 'success'
            except Exception as error:
                raw_operator = type(error).__name__
        raise AssertionError('Installed Relay operator reread failed: '
                             f'afterSet={after_set.returncode}, afterStale={verified.returncode}, '
                             f'hostState={overview["hostState"]}, scope={scope is not None}, '
                             f'hostStatus={raw_status.returncode}, operator={raw_operator}, '
                             f'nativeStage={cutover_state.get("nativeStatusStage")}, '
                             f'offerStage={cutover_state.get("nativeOfferStage")}, '
                             f'denyTransition={cutover_state.get("denyTransitionStage")}, '
                             f'denyCapability={cutover_state.get("denyCapabilityStage")}, '
                             f'nativePinned={cutover_state.get("nativePinned")}, servicePid={service_pid()}, '
                             f'initialPid={new_pid}, serverStatus={status_lines!r}')
    verified_assignment = json.loads(verified.stdout)
    assert verified_assignment['assignmentRevision'] == assigned_result['assignmentRevision']
    assert verified_assignment['scopes'] == assigned_result['scopes']
    # A real protected Community administrator, through ordinary pinned TLS,
    # must issue the invitation. Managed policy must explicitly authorize the
    # invitation lane; the Go stock fixture's test-only policy is insufficient.
    target_profile = secrets.token_hex(32)
    cutover_digest = controller.state()['protectedRuntime']['cutoverDigest']
    invitation = run_client('relay-invite', targetProfileId=target_profile, cutoverDigest=cutover_digest)
    assert '11.254.255.253' in invitation['address']
    assert invitation['deviceId'] == operator_device_id
    carrier = invitation['relayInvitation']
    assert carrier['relayId'] == relay_id and carrier['generationId'] == generation
    assert carrier['origin'].startswith('https://11.254.255.253:')
    assert re.fullmatch(r'[a-f0-9]{64}', carrier['tlsFingerprint'])
    await_managed_relay_open('initial Manager invitation', previous_capacity_revision+4,
                             community_status, command, database)
    if friends_managed_e2e:
        verify_managed_friends_clients(relay_id, generation, cutover_digest, community_status, command,
                                       database, previous_capacity_revision+4, operator_device_id,
                                       installed['project'], service_pid, server_name,
                                       invitation['serverId'], community_issuer_key_id,
                                       pre_invite_bundle_result)
    else:
        next_target = secrets.token_hex(32)
        second = run_client('relay-invite', targetProfileId=next_target, cutoverDigest=cutover_digest)
        assert second['relayInvitation']['relayId'] == relay_id
        assert second['relayInvitation']['generationId'] == generation
        await_managed_relay_open('second Manager invitation', previous_capacity_revision+6,
                                 community_status, command, database)
    print('PASS installed Manager Relay operator assignment: exact Community device, '
          'current runtime, explicit scopes and stale-revision refusal')
    print('PASS installed Manager Relay automatic live F refresh: same Community PID, '
          'new policy, new command high-water and verified OPEN')
    print('PASS installed Manager Relay invitation: ordinary Server, public route, '
          'actual Community administrator and exact profile')
    print('PASS isolated SCM native cutover: operator, quiesce, Community-only restart, '
          'rebound, EMPTY S/C, Host resources, broker budgets, first policy and verified OPEN')

try:
    with patch.object(native,'host',side_effect=control),patch.object(bundles,'host',side_effect=control),patch.object(native,'fetch',side_effect=fetch):
        fresh_root=root.with_name(root.name+'-first-ui');roots.append(fresh_root)
        if scm: protect(fresh_root)
        fresh=Controller(fresh_root)
        initial_calls=len(calls)
        with patch.object(native,'fetch',side_effect=AssertionError('Manager install fetched Server')):
            native.install_manager_only(fresh,stage/'bootstrap/manager','en')
        assert len(calls)==initial_calls and not fresh.state_file.exists()
        assert_manager_only_layout(fresh_root)
        # Copy a raw local archive without its fixture signature: tests the same
        # explicit unsigned-package confirmation path as manual API2 review.
        local=fixtures/'local';local.mkdir();local_zip=local/'PawTalk.Server.0.9.0.windows-x64.zip'
        shutil.copyfile(fixtures/local_zip.name,local_zip)
        package=native.inspect_server_package(fresh,str(local_zip))
        defaults=native.manager_values(fresh)
        values={k:defaults[k] for k in cli.SETTINGS_FIELDS};values.update(config)
        with patch.object(native,'fetch',side_effect=AssertionError('Local setup fetched Server')),patch.object(preflight,'check',side_effect=lambda values:preflight.check_ports(int(values['PAWTALK_PORT']))):
            native.setup_server(fresh,dict(source='local',id=package['id'],expected=defaults,values=values),stage/'bootstrap/manager')
        assert fresh.runtime.container(fresh.state(),fresh.config())['State']['Running']
        assert fresh.state()['localPackage']==package['id'] and not (fresh.directory/'setup.json').exists()
        fresh.runtime.stop(fresh.state(),fresh.config());control('stop-manager',fresh_root)
        print('PASS Manager-only install: no network/service; explicit first UI local setup runs actual API2 core')
        manager=manifest('manager','0.1.0')
        directory=bundles.stage(root,manager,keys,fixtures/manager['bundle'])
        bundles.switch(root,directory)
        atomic(c.etc/'trust.json',json.dumps(keys).encode())
        with lock(c.directory/'operation.lock'):
            try:
                with lock(c.directory/'operation.lock'):raise AssertionError('lock overlap')
            except ValueError:pass
            check = ('import sys;sys.path.insert(0,'+repr(str(stage/'bootstrap/manager'))+');'
                     'from pawtalk_manager.config import lock;'
                     '\ntry:\n with lock('+repr(str(c.directory/'operation.lock'))+'):sys.exit(2)'
                     '\nexcept ValueError:sys.exit(0)')
            assert subprocess.run([sys.executable,'-X','utf8','-I','-c',check],capture_output=True).returncode==0
        c.install(config,manifest('server','0.9.0'),directory/'manager/compose.server.yaml','0.1.0')
        before=c.state()
        if '--ear23-community-scm' in sys.argv:
            assert scm and before.get('windows', {}).get('sha256') == archive_sha
            assert not before.get('localPackage'), 'Community bridge fixture must use a signed Server package'
            with lock(c.directory/'operation.lock', timeout=10):
                runtime.stop(before,c.config())
                # Synthetic negative clue only: this exercises installed
                # startup compatibility after partial native Host evidence.
                # It does not claim a completed first Host cutover.
                native_clue = c.directory/'relay-host-authority'
                native_clue.mkdir()
                assert release.has_relay_native_host_evidence(c.directory)
                floor = c.directory/release.FLOOR_FILE
                floor.write_bytes(b'{damaged Relay floor')
                # This Python process imported release before copying bootstrap.
                # Match the exact disposable child allowlist during Manager start;
                # the checked-in production allowlist stays empty.
                with patch.object(release, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',
                                  {'compose': set(), 'windows': {archive_sha}}):
                    runtime.start(before,c.config())
            marker = c.directory/release.COMMUNITY_ONLY_BRIDGE_FILE
            assert marker.is_file() and json.loads(marker.read_text())['windowsSha256'] == archive_sha
            assert floor.read_bytes() == b'{damaged Relay floor'
            context=ssl._create_unverified_context()
            def community_status(path):
                with closing(http.client.HTTPSConnection('127.0.0.1',port,context=context,timeout=10)) as connection:
                    connection.request('GET',path)
                    response=connection.getresponse();response.read();return response.status
            assert community_status('/api/config') == 200
            assert community_status('/healthz') == 200
            assert community_status('/rtc/') == 200
            assert community_status('/api/dm/v1/capabilities') == 426
            # Exercise the service's own startup preflight after the Manager
            # has exited the launch path. The damaged Relay floor must neither
            # reopen Relay nor prevent the exact Community-only artifact from
            # starting again under LocalService.
            assert control('stop-server', root).returncode == 0
            assert control('status-server', root).returncode != 0
            assert control('start-server', root).returncode == 0
            runtime.healthy(before, c.config(), before['identity'])
            assert community_status('/rtc/') == 200
            assert community_status('/api/dm/v1/capabilities') == 426
            assert floor.read_bytes() == b'{damaged Relay floor'
            assert native_clue.is_dir() and release.has_relay_native_host_evidence(c.directory)
            # A different Server selection cannot inherit this temporary
            # bridge or silently reopen Relay after Manager returns.
            changed = dict(before)
            changed['windows'] = dict(before['windows'], sha256='f'*64)
            with patch.object(release, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',
                              {'compose': set(), 'windows': {archive_sha}}):
                try:
                    release.community_start_mode(c.directory, changed, windows=True)
                except ValueError:
                    pass
                else:
                    raise AssertionError('Changed Server bypassed Relay requalification')
            assert marker.is_file() and native_clue.is_dir()
            runtime.stop(before,c.config())
            print('PASS EAR-23 isolated LocalService SCM: synthetic negative native Host clue; '
                  'Community survives direct SCM restart and changed Server cannot inherit Relay authority')
            raise SystemExit(0)
        if scm:
            snapshot=cli.desktop_execute(c,'snapshot',{})
            public_file=stage/('status-'+hashlib.sha256(str(root).lower().encode()).hexdigest()[:16]+'.json')
            public=json.loads(public_file.read_text())
            assert public['serverVersion']==snapshot['serverVersion']
            assert set(public)=={'update','language','autoManager','serverVersion','managerVersion'}
            assert 'values' not in public and 'password' not in public
            print('PASS actual desktop snapshot and public status publication through native host ACL boundary')
            launcher=stage/'bootstrap/manager/pawtalkctl'
            original=launcher.read_bytes()
            # Fault injection is confined to this disposable, protected test host.
            slow=b"\nfrom pawtalk_manager import cli\nif 'desktop' in sys.argv:\n import time\n def slow(*args,**kwargs):\n  time.sleep(4)\n  return None\n cli.discover_desktop=slow\n"
            try:
                launcher.write_bytes(original.replace(b'from pawtalk_manager.cli import main',slow+b'\nfrom pawtalk_manager.cli import main'))
                broker=subprocess.run(['node',str(repository/'apps/manager/windows/tests/manager-broker.cjs'),str(stage),str(root)],capture_output=True,timeout=150)
                assert broker.returncode==0,broker.stderr.decode(errors='replace')
                print(broker.stdout.decode().strip())
            finally:launcher.write_bytes(original)
            if '--desktop-backups-only' in sys.argv:
                runtime.healthy(c.state(),c.config(),before['identity'])
                print('PASS targeted desktop backup integration with actual SCM and retained room identity')
                raise SystemExit(0)
            restricted=subprocess.run([str(fixtures/'clipboard-test.exe'),'-test.run=^TestStopSCMServiceWithoutDebugPrivilege$'],
                                      env={**os.environ,'PAWTALK_SCM_NO_DEBUG_TEST_ROOT':str(root)},capture_output=True,timeout=90)
            assert restricted.returncode==0,'Actual SCM stop failed with SeDebugPrivilege disabled'
            assert control('status-server',root).returncode!=0
            entry=[str(stage/'pawtalkctl.exe'),'--root',str(root),'--lang','en']
            noninteractive=subprocess.run([*entry,'tui'],stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
            assert noninteractive.returncode!=0 and b'Use an interactive terminal' in noninteractive.stderr
            subprocess.run([*entry,'start'],check=True,timeout=60)
            runtime.healthy(before,c.config(),before['identity'])
            subprocess.run([*entry,'stop','--yes'],check=True,timeout=60)
            assert control('status-server',root).returncode!=0
            subprocess.run([*entry,'start'],check=True,timeout=60)
            runtime.healthy(before,c.config(),before['identity'])
            print('PASS actual LocalService SCM stop without debug privilege; console start/stop and TUI terminal guard')
        invitation=runtime.command(before,c.config(),'info')
        assert runtime.initialized(before,c.config()) is False
        shared=runtime.invitation(before,c.config())
        assert shared['url'].startswith(invitation.decode().strip()+'#')
        member=run_client('join',shared['url'])
        assert runtime.initialized(before,c.config()) is True
        assert runtime.invitation(before,c.config()) is None
        if '--protected-migration' in sys.argv or '--protected-migration-prepare' in sys.argv or native_cutover_qa:
            saved = json.loads((runtime.data(before)/'state.json').read_text())
            protected_migration(c,member['serverId'],saved['Certificate'],
                                cutover='--protected-migration' in sys.argv or native_cutover_qa)
            if native_cutover_qa:
                with patch.object(release, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',
                                  {'compose': set(), 'windows': {archive_sha}}):
                    native_capacity_cutover_qa(c, archive_sha, member['deviceId'])
            raise SystemExit(0)
        assert shared['url'].encode() not in (root/'var/log/pawtalk/server.log').read_bytes()
        assert not (c.directory/'invitation.dpapi').exists()
        try:runtime.command(before,c.config(),'initial-admin');raise AssertionError('administrative link issued after setup')
        except RuntimeError:pass
        def activity(path,token=None):
            saved=json.loads((runtime.data(c.state())/'state.json').read_text())
            context=ssl.create_default_context(cadata=saved['Certificate'])
            connection=http.client.HTTPSConnection('127.0.0.1',int(c.config()['PAWTALK_PORT']),context=context,timeout=10)
            connection.request('GET',path,headers={'Authorization':'Bearer '+token} if token else {})
            response=connection.getresponse();raw=response.read();status=response.status;connection.close()
            return status,raw
        def server_policy():
            status,body=activity('/api/config');assert status==200;return json.loads(body)
        policy=server_policy()
        assert policy['apiProtocolVersion']==2 and policy['e2eeRequired'] is True and policy['initialized'] is True
        assert activity('/api/v2/state')[0]==401
        assert activity('/api/v2/state','synthetic-invalid-session')[0]==401
        assert activity('/api/presence')[0]==426
        print('PASS actual initial-admin CLI, native DPAPI client bootstrap, mandatory E2EE and anonymous/legacy rejection; no admin bootstrap after setup')
        audio_fixture=run_client('audio')
        audio_file=fixtures/'membership-audio.json';audio_file.write_text(json.dumps(audio_fixture),encoding='utf-8')
        env={**os.environ,'PAWTALK_TEST_SERVER':f'https://127.0.0.1:{port}','PAWTALK_TEST_INVITATION':invitation.decode().strip(),'PAWTALK_API2_FIXTURE':str(audio_file)}
        env.pop('ELECTRON_RUN_AS_NODE',None)
        audio=subprocess.run([os.environ['PAWTALK_ELECTRON'],str(Path(__file__).resolve().parents[3]/'tooling/dev/integration.cjs')],env=env,capture_output=True,timeout=180,creationflags=subprocess.CREATE_NO_WINDOW)
        if audio.returncode:raise RuntimeError('Native API 2 RTP integration failed: '+(audio.stdout+audio.stderr).decode(errors='replace'))
        print(audio.stdout.decode(errors='replace').strip())
        app_input=fixtures/'membership-app.json';app_input.write_text(json.dumps(dict(address=shared['url'],serverId=member['serverId'])),encoding='utf-8')
        env={**os.environ,'PAWTALK_APP_TEST_DIR':str(client_directory),'PAWTALK_APP_TEST_INPUT':str(app_input)};env.pop('ELECTRON_RUN_AS_NODE',None)
        app_check=subprocess.run([os.environ['PAWTALK_ELECTRON'],str(repository/'apps/client/windows/tests/membership-app-native.cjs'),'--smoke'],env=env,capture_output=True,timeout=100,creationflags=subprocess.CREATE_NO_WINDOW)
        if app_check.returncode:raise RuntimeError('Native Manager -> Client UI failed: '+(app_check.stdout+app_check.stderr).decode(errors='replace').replace(shared['url'],'[invitation redacted]'))
        print('PASS real Manager Server -> Client main/preload/renderer, retained OS credentials, encrypted chat/images, channels and LiveKit E2EE')
        c.install(config,{},directory/'manager/compose.server.yaml','')
        assert c.state()==before
        print('PASS native API 2 install, health, stable server identity, bootstrap, reinstall and cross-process lock')
        def probe():
            with closing(sqlite3.connect(runtime.data(c.state())/'membership-v2.sqlite')) as db:
                return db.execute('SELECT value FROM manager_smoke_probe').fetchone()[0]
        with closing(sqlite3.connect(runtime.data(c.state())/'membership-v2.sqlite')) as db, db:
            db.execute('CREATE TABLE manager_smoke_probe(value TEXT)')
            db.execute('INSERT INTO manager_smoke_probe VALUES (?)',('original',))
        backup=c.create_backup()
        artifact=fixtures/'PawTalk.Server.0.9.1.windows-x64.zip'
        correct=artifact.read_bytes()
        artifact.write_bytes(bytes([correct[0]^1])+correct[1:])
        invalid=manifest('server','0.9.1')
        try:
            runtime.pull({**c.state(),'version':invalid['version'],'windows':invalid['windows']})
            raise AssertionError('tampered archive accepted')
        except ValueError:pass
        finally:artifact.write_bytes(correct)
        start=runtime.start
        def fail(candidate,values):
            if candidate['version']=='0.9.1':
                (runtime.data(candidate)/'membership-v2.sqlite').write_bytes(b'injected failed rollout mutation')
                raise RuntimeError('injected native start failure')
            return start(candidate,values)
        with patch.object(runtime,'start',side_effect=fail):
            try:c.update_server(manifest('server','0.9.1'));raise AssertionError('update accepted')
            except RuntimeError:pass
        assert c.state()['version']=='0.9.0'
        assert probe()=='original'
        assert runtime.command(c.state(),c.config(),'info')==invitation
        c.update_server(manifest('server','0.9.2'))
        assert c.state()['version']=='0.9.2'
        assert not c.configure({'PAWTALK_SERVER_AUTO_UPDATE':'true','PAWTALK_MANAGER_AUTO_UPDATE':'true'})
        count=calls.count('start-server')
        # Sequential test transactions may meet the real SCM health/periodic
        # worker. Wait only for ownership; never replay the transaction body.
        with lock(c.directory/'operation.lock',timeout=10):
            assert bundles.activate(c,manifest('manager','0.1.1'),keys,fixtures/'PawTalk.Manager.0.1.1.tar.gz')
            assert calls.count('start-server')==count
            assert c.state()['managerVersion']=='0.1.1'
            c.restore(backup)
        assert c.state()['version']=='0.9.0' and c.state()['managerVersion']=='0.1.1'
        assert runtime.command(c.state(),c.config(),'info')==invitation
        print('PASS native backup, failed-update data rollback, Server update, Manager-only update without server restart, restore')
        # The GUI protocol applies the same validated settings to the real
        # native room. Older published Server fixtures do not support rebind.
        if policy.get('apiProtocolVersion')==2:
            # These additional transactions deliberately create more than the
            # normal retention count; keep the original backup for the later
            # fresh-root restore test instead of letting normal pruning remove it.
            assert not c.configure({'PAWTALK_BACKUP_KEEP':'20'})
            old_config=c.config()
            for candidate in range(35000,50000,4):
                sockets=[]
                try:
                    for offset,kind in [(0,socket.SOCK_STREAM),(1,socket.SOCK_STREAM),(2,socket.SOCK_DGRAM),(3,socket.SOCK_STREAM)]:
                        item=socket.socket(socket.AF_INET,kind);sockets.append(item);item.bind(('0.0.0.0',candidate+offset))
                    new_port=candidate;break
                except OSError:pass
                finally:
                    for item in sockets:item.close()
            else:raise RuntimeError('No alternate settings test port range')
            values={key:old_config[key] for key in cli.SETTINGS_FIELDS}
            values.update(PAWTALK_PUBLIC_IP='127.0.0.2',PAWTALK_PORT=str(new_port),PAWTALK_CHAT_MAX_MB='64')
            assert cli.apply_settings(c,dict(expected=old_config,values=values))
            port=new_port
            assert server_policy()['e2eeRequired'] is True
            assert probe()=='original'
            changed_invite=runtime.command(c.state(),c.config(),'info')
            assert changed_invite!=invitation and b'127.0.0.2:'+str(port).encode() in changed_invite
            assert runtime.invitation(c.state(),c.config()) is None
            run_client('verify')
            try:cli.apply_settings(c,dict(expected=old_config,values=values));raise AssertionError('stale settings window accepted')
            except ValueError:pass
            stable=c.config()
            rebind=runtime.reconfigure_network
            def failed_rebind(state,old,new):
                rebind(state,old,new)
                raise RuntimeError('injected failure after actual certificate rebind')
            with patch.object(runtime,'reconfigure_network',side_effect=failed_rebind):
                try:c.configure({'PAWTALK_PUBLIC_IP':'127.0.0.3'});raise AssertionError('failed settings committed')
                except RuntimeError:pass
            assert c.config()==stable and runtime.command(c.state(),c.config(),'info')==changed_invite
            assert probe()=='original' and server_policy()['e2eeRequired'] is True
            for invalid in [{'PAWTALK_E2EE':'false'},{'PAWTALK_E2EE_KEY_ID':'b'*64}]:
                try:c.configure(invalid);raise AssertionError('manual encryption policy accepted')
                except ValueError:pass
            assert probe()=='original' and server_policy()['e2eeRequired'] is True
            run_client('verify')
            print('PASS native settings: IP/port/history apply, encrypted membership/history retained, stale window rejected, actual rebind failure rollback, E2EE cannot be disabled')
            # Reproduce the reported tray stop -> edit -> save path with the
            # real server/config/runtime, both with console hosting and SCM.
            runtime.stop(c.state(),c.config())
            assert not runtime.container(c.state(),c.config())['State']['Running']
            stopped_config=c.config()
            values={key:stopped_config[key] for key in cli.SETTINGS_FIELDS}
            values['PAWTALK_CHAT_MAX_MB']='48'
            assert cli.apply_settings(c,dict(expected=stopped_config,values=values))
            assert not runtime.container(c.state(),c.config())['State']['Running']
            prepared=json.loads((c.directory/'runtime.json').read_text())
            assert prepared['config']['PAWTALK_CHAT_MAX_MB']=='48'
            runtime.start(c.state(),c.config())
            runtime.healthy(c.state(),c.config(),c.state()['identity'])
            assert server_policy()['e2eeRequired'] is True
            print('PASS stop -> edit -> save retains stopped state and prepares new settings for the next real start')
        if not scm:
            process.kill()
            process.wait(timeout=10)
            process.stderr.close()
            process = None
            # OS job cleanup must release media TCP/UDP, not merely the API process.
            import time
            for attempt in range(50):
                sockets=[]
                try:
                    for kind,p in [(socket.SOCK_STREAM,port+1),(socket.SOCK_DGRAM,port+2),(socket.SOCK_STREAM,port+3)]:
                        s=socket.socket(socket.AF_INET,kind);s.bind(('127.0.0.1',p));sockets.append(s)
                    break
                except OSError:
                    time.sleep(0.1)
                finally:
                    for s in sockets:s.close()
            else:raise AssertionError('Server/LiveKit orphan survived its service job')
            runtime.start(c.state(),c.config())
            runtime.healthy(c.state(),c.config(),c.state()['identity'])
            assert probe()=='original'
            print('PASS killing the service host releases its entire process tree and preserves room data')
        # The signed verifier must fail closed independently of source/HTTP fixtures.
        raw=json.loads((fixtures/'server-0.9.0.json').read_text());raw['signature']='A'*88
        try:release.verify(json.dumps(raw).encode(),'server',keys);raise AssertionError('signature accepted')
        except ValueError:pass
        print('PASS actual Go Ed25519 verification rejects tampering')
        old=c
        assert control('stop-server',old.root).returncode==0
        assert control('stop-manager',old.root).returncode==0
        root = old.root.with_name(old.root.name+'-fresh')
        roots.append(root)
        root.mkdir()
        if scm:protect(root)
        c=Controller(root)
        runtime=c.runtime
        target=c.backups/backup
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copytree(old.backups/backup,target)
        meta,_=c.snapshot(backup)
        release.verify_snapshot(meta,keys)
        manager=release.verify_historical((target/'manager-manifest.json').read_bytes(),'manager',keys)
        directory=bundles.stage(root,manager,keys,target/'manager.tar.gz')
        bundles.switch(root,directory)
        atomic(c.etc/'trust.json',json.dumps(keys).encode())
        with lock(c.directory/'operation.lock',timeout=10):
            c.restore(backup)
            bundles.install_units(root,directory,c.config())
        assert runtime.command(c.state(),c.config(),'info')==invitation
        assert probe()=='original'
        assert c.state()['managerVersion']=='0.1.0'
        run_client('verify')
        print('PASS native fresh-root restore authenticates archived Server/Manager and preserves encrypted SQLite/TLS/profile identity')
        with lock(c.directory/'operation.lock',timeout=10):
            before_local=c.create_backup()
            package=native.inspect_server_package(c,fixtures/'PawTalk.Server.0.9.2.windows-x64.zip')
            with patch.object(native,'fetch',side_effect=AssertionError('local installation must stay offline')):
                native.install_server_package(c,package['id'])
            assert c.state()['localPackage']==package['id']
            runtime.healthy(c.state(),c.config(),c.state()['identity'])
            local_backup=c.create_backup()
            c.restore(local_backup)
            assert c.state()['localPackage']==package['id']
            c.restore(before_local)
            assert not c.state().get('localPackage')
            assert runtime.command(c.state(),c.config(),'info')==invitation and probe()=='original'
        print('PASS actual offline local Server installation, isolated binaries, local backup restore and return to signed Server; SQLite/TLS identity retained')
        if '--installer' in sys.argv:
            import time
            import winreg
            program=Path(os.environ['ProgramData'])/'PawTalk Server Manager'
            legacy=Path(os.environ['ProgramFiles'])/'PawTalk Server Manager'
            registration=r'SOFTWARE\PawTalk\ServerManager'
            uninstall_key=r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawTalkServerManager'
            menu=Path(os.environ['ProgramData'])/'Microsoft/Windows/Start Menu/Programs/PawTalk Server Manager'
            def exists_key(name):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,name,0,winreg.KEY_READ|winreg.KEY_WOW64_64KEY):return True
                except FileNotFoundError:return False
            if program.exists() or legacy.exists() or menu.exists() or exists_key(registration) or exists_key(uninstall_key):
                raise RuntimeError('Installer smoke refuses to touch an existing Manager installation')
            for target_root in roots:
                assert control('stop-server',target_root).returncode==0
                assert control('stop-manager',target_root).returncode==0
            install_root=roots[0].with_name(roots[0].name+'-installer')
            roots.append(install_root)
            version=(stage/'bootstrap/manager/VERSION').read_text().strip()
            setup=build_stage.parent/f'PawTalk.Server.Manager.Setup.{version}.exe'
            arguments=[str(setup),'/S',f'/ROOT={install_root}']
            tui_stage=build_stage.with_name('windows-tui')
            tui_setup=build_stage.parent/f'PawTalk.Server.Manager.TUI.Setup.{version}.exe'
            tui_arguments=[str(tui_setup),'/S',f'/ROOT={install_root}']
            installed=program/'pawtalkctl.exe'
            def assert_tui_layout():
                assert installed.read_bytes()==(tui_stage/'pawtalkctl.exe').read_bytes()
                assert json.loads((program/'tui-version.json').read_text())['version']==version
                for relative in ('desktop','desktop-version.json','pawtalk-server-tray.exe','server.ico','runtime/pythonw.exe'):
                    assert not (program/relative).exists(),f'TUI installation retained {relative}'
                assert not list(program.glob('status-*.json')),'TUI installation retained desktop status files'
                assert not menu.exists(),'TUI installation retained desktop shortcuts'
            try:
                fresh_tui=subprocess.run(tui_arguments,capture_output=True,timeout=240)
                assert fresh_tui.returncode==0,'Fresh silent TUI installer failed'
                assert_tui_layout()
                assert_manager_only_layout(install_root)
                result=subprocess.run(arguments,capture_output=True,timeout=240)
                if result.returncode:raise RuntimeError('Actual EXE installation failed')
                assert installed.is_file() and (program/'Uninstall.exe').is_file()
                assert (program/'desktop-version.json').is_file() and not (program/'tui-version.json').exists()
                assert hashlib.sha256(installed.read_bytes()).digest()==hashlib.sha256((stage/'pawtalkctl.exe').read_bytes()).digest()
                # protectRoot pre-creates the empty Server directory with its
                # final ACLs even though Manager has not downloaded Server.
                assert_manager_only_layout(install_root)
                def desktop(action,payload):
                    result=subprocess.run([str(installed),'--root',str(install_root),'desktop',action],input=json.dumps(payload).encode(),capture_output=True,timeout=180)
                    if result.returncode:
                        try:
                            failure=json.loads(result.stdout)
                            reason=failure.get('error','missing')
                            setup_stage=failure.get('setupStage','unavailable')
                        except (ValueError,TypeError):
                            reason='invalid-response'
                            setup_stage='unavailable'
                        free_mib=shutil.disk_usage(os.environ['ProgramData']).free//(1024*1024)
                        publish_probe='not-run'
                        if action=='setup-server' and setup_stage=='snapshot-publish':
                            # The setup journal is already gone here. Probe the independent
                            # public-status publisher with the same bounded, nonsecret
                            # document that failed in the completed setup path.
                            manager_update=install_root/'var/lib/pawtalk-manager/manager-update.json'
                            update=json.loads(manager_update.read_text()) if manager_update.exists() else {'status':'idle'}
                            installed_state=json.loads((install_root/'var/lib/pawtalk-manager/installed.json').read_text())
                            probe=subprocess.run([str(installed),'publish-desktop-status',str(install_root)],
                                                 input=json.dumps(dict(update=update,language=values['PAWTALK_LANGUAGE'],
                                                                      autoManager=values['PAWTALK_MANAGER_AUTO_UPDATE']=='true',
                                                                      serverVersion=installed_state['version'],
                                                                      managerVersion=version,setupRequired=False)).encode(),
                                                 capture_output=True,timeout=20)
                            publish_probe=f'exit={probe.returncode}, stderr={probe.stderr[:256]!r}'
                        assert False,(f'Desktop {action} failed: code={result.returncode}, reason={reason!r}, '
                                      f'setup_stage={setup_stage!r}, '
                                      f'setup_journal={(install_root/"var/lib/pawtalk-manager/setup.json").exists()}, '
                                      f'free_mib={free_mib}, publish_probe={publish_probe}')
                    return json.loads(result.stdout)['value']
                snapshot=desktop('snapshot',{})
                assert snapshot['setupRequired'] is True
                staged=desktop('inspect-server-package',dict(path=str(local_zip)))
                values={k:snapshot['values'][k] for k in cli.SETTINGS_FIELDS};values.update(config)
                snapshot=desktop('setup-server',dict(source='local',id=staged['id'],expected=snapshot['values'],values=values))
                assert snapshot['setupRequired'] is False
                for attempt in range(20):
                    status=subprocess.run([str(installed),'--root',str(install_root),'status'],capture_output=True,timeout=30)
                    if status.returncode==0:
                        result=json.loads(status.stdout)
                        if result.get('installed') and result.get('health')=='Healthy':break
                    time.sleep(0.5)
                else:raise RuntimeError('Installed server did not become healthy')
                assert not list((install_root/'var/lib/pawtalk-data').glob('*/initial-password'))
                invitation_result=subprocess.run([str(installed),'--root',str(install_root),'--lang','en','initial-admin'],capture_output=True,timeout=30)
                assert invitation_result.returncode==0
                saved_invitation=json.loads(invitation_result.stdout)
                assert 'setup=1' in saved_invitation['url'] and 'v=2' in saved_invitation['url']
                saved_config=(install_root/'etc/pawtalk/config.env').read_bytes()
                # Execute the actual generated Windows uninstaller, not an emulation.
                removed=subprocess.run([str(program/'Uninstall.exe'),'/S'],capture_output=True,timeout=120)
                if removed.returncode:raise RuntimeError('Actual EXE uninstall failed')
                for attempt in range(100):
                    # NSIS hands uninstall off to its temporary executable.
                    # The registry key disappears before its final directory
                    # cleanup; wait for both before starting the next installer.
                    if not exists_key(uninstall_key) and not program.exists():break
                    time.sleep(0.2)
                else:raise RuntimeError('Windows uninstaller did not finish')
                assert (install_root/'var/lib/pawtalk-manager/installed.json').is_file()
                assert not program.exists(),'Uninstall left program files behind'
                # Exercise migration from the previous Program Files layout.
                shutil.copytree(build_stage,legacy)
                legacy_host=legacy/'pawtalkctl.exe'
                assert subprocess.run([str(legacy_host),'protect-install',str(legacy)],capture_output=True).returncode==0
                with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE,registration,0,winreg.KEY_SET_VALUE|winreg.KEY_WOW64_64KEY) as key:
                    winreg.SetValueEx(key,'InstallDir',0,winreg.REG_SZ,str(legacy))
                for action in ['install-server','start-server','install-manager','start-manager']:
                    assert subprocess.run([str(legacy_host),action,str(install_root)],capture_output=True,timeout=90).returncode==0
                # No config/manifest flags: reuse the saved config and verified
                # release without a wizard, network request or identity reset.
                again=subprocess.run([str(setup),'/S',f'/ROOT={install_root}'],capture_output=True,timeout=240)
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,registration,0,winreg.KEY_READ|winreg.KEY_WOW64_64KEY) as key:
                    install_stage=winreg.QueryValueEx(key,'InstallStatus')[0]
                assert again.returncode==0,f'Reinstallation with existing config failed (exit={again.returncode}, stage={install_stage})'
                assert not legacy.exists(),'Legacy Program Files directory was not retired'
                assert (install_root/'etc/pawtalk/config.env').read_bytes()==saved_config
                # A newly started Manager service may still own operation.lock
                # after the silent installer returns. Wait only for that exact
                # contention; every other failure remains immediate.
                invitation_deadline=time.monotonic()+45
                while True:
                    again_invitation=subprocess.run([str(installed),'--root',str(install_root),'initial-admin'],capture_output=True,timeout=30)
                    busy=b'Another PawTalk operation is running' in again_invitation.stderr
                    if again_invitation.returncode==0 or not busy or time.monotonic()>=invitation_deadline:break
                    time.sleep(0.5)
                assert again_invitation.returncode==0,f'Invitation after migration failed (exit={again_invitation.returncode}, busy={busy})'
                restored_invitation=json.loads(again_invitation.stdout)
                assert restored_invitation['url'].split('#')[0]==saved_invitation['url'].split('#')[0],'Reinstall changed TLS identity'
                assert restored_invitation['url']!=saved_invitation['url'],'Initial admission links must be unique'
                converted=subprocess.run(tui_arguments,capture_output=True,timeout=240)
                assert converted.returncode==0,'Silent TUI installer failed'
                assert_tui_layout()
                assert (install_root/'etc/pawtalk/config.env').read_bytes()==saved_config
                assert desktop('snapshot',{})['setupRequired'] is False
                purged=subprocess.run([str(program/'Uninstall.exe'),'/S','/DELETE-DATA'],capture_output=True,timeout=120)
                assert purged.returncode==0,'Full uninstall failed'
                for attempt in range(100):
                    if not program.exists() and not install_root.exists():break
                    time.sleep(0.2)
                else:raise RuntimeError('Full uninstall left program files or room data')
                assert not exists_key(registration) and not exists_key(uninstall_key)
                print('PASS actual EXE ProgramData install, initial-admin admission, preserved-config reinstall, legacy-path service migration, keep-data and full uninstalls')
                print('PASS fresh silent TUI install and edition changes with no GUI payload in TUI and preserved room configuration')
            finally:
                installer_error=sys.exception()
                try:
                    # Only this fresh, exact product directory may be removed; never
                    # recursively delete a pre-existing installation or unrelated path.
                    if program.exists() and (program/'pawtalkctl.exe').is_file():
                        runtime_hosts=[stage/'pawtalkctl.exe',build_stage.with_name('windows-tui')/'pawtalkctl.exe']
                        matching=any(host.is_file() and host.read_bytes()==(program/'pawtalkctl.exe').read_bytes() for host in runtime_hosts)
                        if matching and program.parent.resolve()==Path(os.environ['ProgramData']).resolve() and program.name=='PawTalk Server Manager':
                            for action in ['stop-server','stop-manager','uninstall-manager','uninstall-server']:
                                real_host(action,install_root)
                            remove_owned_tree(program,Path(os.environ['ProgramData']),'PawTalk Server Manager')
                            if menu.exists():
                                if menu.parent.resolve()!=(Path(os.environ['ProgramData'])/'Microsoft/Windows/Start Menu/Programs').resolve():
                                    raise RuntimeError('Unsafe shortcut cleanup path')
                                remove_owned_tree(menu,menu.parent,'PawTalk Server Manager')
                            for name in [uninstall_key,registration]:
                                try:winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE,name,winreg.KEY_WOW64_64KEY)
                                except FileNotFoundError:pass
                    if legacy.exists() and (legacy/'pawtalkctl.exe').is_file():
                        matching=hashlib.sha256((legacy/'pawtalkctl.exe').read_bytes()).digest()==hashlib.sha256((build_stage/'pawtalkctl.exe').read_bytes()).digest()
                        if matching:
                            for action in ['stop-server','stop-manager','uninstall-manager','uninstall-server']:
                                subprocess.run([str(legacy/'pawtalkctl.exe'),action,str(install_root)],capture_output=True,timeout=90)
                            remove_owned_tree(legacy,Path(os.environ['ProgramFiles']),'PawTalk Server Manager')
                except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as cleanup_error:
                    if installer_error is None:raise
                    print("Installer cleanup failed: "+type(cleanup_error).__name__+"; original error preserved",file=sys.stderr)
finally:
    primary_error=sys.exception()
    if isinstance(primary_error,SystemExit) and primary_error.code == 0:
        primary_error=None
    cleanup_errors=[]
    clean = True
    for target in roots:
        for action in ['stop-server','stop-manager','uninstall-manager','uninstall-server']:
            try:
                if control(action,target).returncode: clean = False
            except Exception: clean = False
    if scm and clean:
        for target in roots:
            if target.parent.resolve()!=Path(os.environ['ProgramData']).resolve() or not target.name.startswith('PawTalk-CI-'):
                raise RuntimeError('Unsafe SCM test cleanup path')
            try:
                if native_cutover_qa:
                    # The real Host deliberately leaves SYSTEM-owned recovery
                    # evidence after uninstall. Reclaim only these exact
                    # disposable CI trees after both services have stopped.
                    payload_parent=target/'var/lib/pawtalk-data'
                    payloads=[]
                    if payload_parent.is_dir() and not payload_parent.is_symlink() and not payload_parent.is_junction():
                        for room in payload_parent.iterdir():
                            if not re.fullmatch(r'pawtalk-[0-9a-f]{12}',room.name) or not room.is_dir() or \
                                    room.is_symlink() or room.is_junction():
                                continue
                            payloads.extend(p for p in room.iterdir() if
                                            re.fullmatch(r'relay-payload-[0-9a-f]{64}-[0-9a-f]{64}',p.name) and
                                            p.is_dir() and not p.is_symlink() and not p.is_junction())
                    control_parent=target/'var/lib/pawtalk-manager'
                    control_dirs=[]
                    if control_parent.is_dir() and not control_parent.is_symlink() and not control_parent.is_junction():
                        control_dirs.extend(p for p in control_parent.iterdir() if
                                            (re.fullmatch(r'relay-broker-[0-9a-f]{64}',p.name) or
                                             re.fullmatch(r'relay-checkpoint-stage-[0-9a-f]{32}',p.name)) and
                                            os.path.lexists(p) and not p.is_symlink() and not p.is_junction())
                    for evidence in (target/'var/lib/pawtalk-manager/relay-host-authority',
                                     target/'var/lib/pawtalk-community-disclosure-host',
                                     target/'var/lib/pawtalk-host-identity',
                                     target/'var/lib/pawtalk-relay-capacity-schema',
                                     target/'var/lib/pawtalk-relay-capacity-operator-plan',
                                     target/'var/lib/pawtalk-relay-capacity-witness',
                                     target/'var/lib/pawtalk-relay-capacity-command',
                                     target/'var/lib/pawtalk-relay-capacity-resources',
                                     target/'var/lib/pawtalk-relay-capacity-ready-start',
                                     *payloads,*control_dirs):
                        if not os.path.lexists(evidence):
                            continue
                        if not evidence.resolve().is_relative_to(target.resolve()) or evidence.is_symlink() or \
                                (hasattr(evidence,'is_junction') and evidence.is_junction()):
                            raise ValueError('Linked Host evidence in disposable CI root')
                        subprocess.run(['takeown.exe','/F',str(evidence),'/A','/R','/D','Y'],
                                       check=True,capture_output=True,timeout=90)
                        subprocess.run(['icacls.exe',str(evidence),'/grant:r',
                                        '*S-1-5-32-544:(OI)(CI)F','/T'],
                                       check=True,capture_output=True,timeout=90)
                remove_owned_tree(target,Path(os.environ['ProgramData']),'PawTalk-CI-')
            except (OSError,ValueError,subprocess.SubprocessError) as error:
                cleanup_errors.append(f'{type(error).__name__}: {target.name}; '
                                      f'operation={getattr(error,"filename",None)}; '
                                      f'winerror={getattr(error,"winerror",None)}')
        if bootstrap is not None:
            try:
                if native_cutover_qa:
                    canonical=Path(os.environ['ProgramData'])/'PawTalk Server Manager'
                    if (bootstrap!=canonical or not (bootstrap/'pawtalkctl.exe').is_file()
                            or (bootstrap/'pawtalkctl.exe').read_bytes()!=(build_stage/'pawtalkctl.exe').read_bytes()):
                        raise RuntimeError('Native QA install ownership could not be verified')
                    remove_owned_tree(bootstrap,canonical.parent,'PawTalk Server Manager')
                else:
                    if bootstrap.parent.resolve()!=Path(os.environ['ProgramData']).resolve() or not bootstrap.name.startswith('PawTalk-CI-'):
                        raise RuntimeError('Unsafe SCM test bootstrap path')
                    remove_owned_tree(bootstrap,Path(os.environ['ProgramData']),'PawTalk-CI-')
            except (OSError,ValueError,RuntimeError) as error:
                cleanup_errors.append(f'{type(error).__name__}: {bootstrap.name}; native bootstrap cleanup')
    if not clean:
        cleanup_errors.append('service cleanup failed; test root retained')
    if relay_alias is not None:
        try:
            remove_relay_alias()
            atexit.unregister(remove_relay_alias)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            cleanup_errors.append(f'{type(error).__name__}: disposable Relay address cleanup')
    if cleanup_errors:
        message='Windows test cleanup: '+', '.join(cleanup_errors)
        if primary_error is not None:print(message,file=sys.stderr)
        else:raise RuntimeError(message)
print('PASS real Windows SCM lifecycle' if scm else 'PASS Windows console service/job lifecycle (SCM registration not exercised)')
