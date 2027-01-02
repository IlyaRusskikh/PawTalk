from source_layout import bundle_source
"""Real Docker/Compose, local registry and ephemeral signing keys; no publication.

Run on Linux or in tests/integration/vps.Dockerfile with the test-only Docker socket mount.
Only image-origin constants are redirected to the disposable local registry.
The production allowlist/signature selection is separately tested without overrides.
Pass --interactive-tui from a terminal to open the installed Manager with the test Server stopped.
Pass --protected-migration to isolate the signed migration and post-cutover restart scenario.
Pass --protected-migration-prepare to isolate maintenance restart and explicit rollback.
Pass --ear23-community-only to check stock API 3 Community continuity after
partial Relay capacity state, with a test-scoped exact image bridge.
Pass --ear24-v3-closed on a Linux host with Docker to check the ordinary
supervisor's real v3 Host socket, Compose mount and Community-only refusal.
Pass --ear24-exact-archive PATH with that mode to use the prepared OCI index
for the installed Server instead of building a source-derived test image.
Pass --ear24-v2-open to verify first and second exact OPEN through retained
Host P v2 and retired-runtime F renewal (test-scoped image admission).
Pass --b38-qa-compose-base to run that installed Host/Relay baseline with the
unpublished B38 QA-tag Server. This does not qualify disclosure by itself.
Pass --b38-qa-compose-stock-roster for the separate 30-minute stock Client
roster window and matching signed Host plan. The 60-second baseline remains.
Pass --b38-qa-compose-full-stock for the route-only bilateral proof and negative
checks under that same stock window. This does not qualify native friendship.
Pass --b38-qa-compose-full for the separate route-level consent and disclosure
checks. Native Signal/SQLCipher friendship acceptance remains separate.
--ear24-v2-reopen is an alias for the same acceptance path.
Pass --ear24-v2-reconcile to interrupt the second Host OPEN intent once and
verify the installed coordinator resumes the exact retained transition.
Pass --ear24-v2-host-kill to kill the installed Host supervisor immediately
after its durable restart F intent, retire that exact process and reopen safely.
Pass --ear24-v2-host-kill-after-f to kill Host after the Server committed F
but before Host recorded the closed restart barrier.
Pass --ear24-v2-host-kill-after-closed to kill Host after the closed barrier
but before DRAIN, then verify a new process receives a fresh F operation.
Pass --ear24-v2-host-kill-twice to repeat Host death after a replacement
F intent and verify the third exact process can complete recovery.
Pass --ear24-v2-changed-epoch to restart the pinned successor container
after Host death and verify that its changed process epoch cannot be retired
or used to reopen Relay.
Pass --ear24-v2-foreign-f to inject a valid but foreign Server F head after
Host death and verify that the new supervisor refuses another F renewal.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
import errno
import hashlib
import http.client
import io
import json
import os
import pty
import random
import re
import select
import signal
import sqlite3
import ssl
import socket
import subprocess
import sys
import tarfile
import tempfile
from threading import Event
import time
import uuid
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'apps/manager/linux'))
from pawtalk_manager import bundles, cli, controller, release, runtime, preflight
from pawtalk_manager.config import lock, save, write_config
from protected_migration_smoke import activate_and_verify
from release_contract_test import ReleaseTests


def docker(*args,input=None):
    result = subprocess.run(['docker',*args],input=input,capture_output=True,timeout=600)
    if result.returncode:
        raise RuntimeError('Test Docker command failed: '+args[0]+' '+result.stderr.decode(errors='replace')[-1500:])
    return result.stdout.decode().strip()


def terminal_menu(root,answers):
    launcher = root/'opt/pawtalk-manager/launcher'
    master,slave = pty.openpty()
    command = [sys.executable,str(launcher),'--root',str(root),'--lang','en','--no-systemd','tui']
    try:
        with subprocess.Popen(command,stdin=slave,stdout=slave,stderr=slave,env={**os.environ,'TERM':'dumb'}) as process:
            os.close(slave)
            slave = None
            output = bytearray()
            try:
                os.write(master,answers.encode())
                deadline = time.monotonic()+120
                while time.monotonic()<deadline:
                    if not select.select([master],[],[],0.2)[0]:
                        continue
                    try:
                        chunk = os.read(master,65536)
                    except OSError as error:
                        if error.errno != errno.EIO:
                            raise
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
                rendered = output.decode(errors='replace')
                assert process.wait(timeout=2) == 0,rendered
                return rendered
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        os.close(master)
        if slave is not None:
            os.close(slave)


class ShortRuntime(runtime.Runtime):
    def healthy(self,state,config,expected=None,timeout=20):
        return super().healthy(state,config,expected,timeout)


def origin(repository):
    release.IMAGE = runtime.IMAGE = controller.IMAGE = repository


def protected_migration(c, client_file, source, *, cutover=True):
    installed, config = c.state(), c.config()
    address = c.runtime.command(installed,config,'info').decode().strip()
    certificate = ssl.get_server_certificate(('127.0.0.1',int(config['PAWTALK_PORT'])),timeout=10)
    prepared = c.prepare_protected_migration()
    assert prepared['phase'] == 'migration-prepared' and c.state() == installed
    checkpoint = prepared['checkpoint']
    server_id, archive_sha = checkpoint['serverId'], checkpoint['backupArchiveSha256']
    assert checkpoint['maintenance'] is True and checkpoint['dataSchema'] == 3
    _, archive = c.snapshot(prepared['backup'])
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == archive_sha
    with tarfile.open(archive) as contents:
        databases = [item for item in contents if item.isfile() and item.name.removeprefix('./') == 'membership-v2.sqlite']
        assert len(databases) == 1
        with contents.extractfile(databases[0]) as database:
            assert hashlib.file_digest(database,'sha256').hexdigest() == checkpoint['backupSha256']

    def request(path, status, headers=None):
        context = ssl.create_default_context(cadata=certificate)
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',int(config['PAWTALK_PORT']),context=context,timeout=10)) as connection:
            connection.request('GET',path,headers=headers or {})
            response = connection.getresponse()
            body = response.read()
            assert response.status == status, (path, response.status)
            return json.loads(body)

    health = '/api/v3/migration/healthz'
    headers = {'X-PawTalk-Migration-Checkpoint':archive_sha}
    assert request(health,200,headers) == {'status':'maintenance'}
    request(health,409,{'X-PawTalk-Migration-Checkpoint':'0'*64})
    request('/api/config',503)
    c.runtime.stop(installed,config)
    restarted = controller.Controller(c.root)
    restarted.runtime = ShortRuntime(restarted.template)
    assert restarted.prepare_protected_migration() == prepared
    assert list(restarted.backups.glob('backup-*')) == [archive.parent]
    assert request(health,200,headers) == {'status':'maintenance'}

    if not cutover:
        restarted.rollback_protected_migration()
        assert restarted.migration_status() == {'phase':'inactive'}
        assert restarted.state()['volume'] != installed['volume']
        assert restarted.state()['identity'] == installed['identity']
        assert hashlib.sha256(archive.read_bytes()).hexdigest() == archive_sha
        assert request('/api/config',200)['apiProtocolVersion'] == 2
        return

    script = source/'apps/manager/tests/protected_migration_client.cjs'

    def client(phase, **fields):
        request = dict(phase=phase,file=str(client_file),address=address,certificate=certificate,serverId=server_id,
                       archiveSha256=archive_sha,ownerProfileId=checkpoint['ownerProfileId'],**fields)
        result = subprocess.run(['node',str(script)],input=json.dumps(request),capture_output=True,text=True,timeout=100)
        if result.returncode:
            raise RuntimeError(f'Migration Client failed at {phase}: {result.stderr}')
        return json.loads(result.stdout)

    activate_and_verify(restarted,prepared,client)
    client.server_id = server_id
    print('PASS protected cutover in real Compose, TLS and decrypted history after restart, original API 2 archive preserved')
    return client, restarted.migration_status()['activation']['cutoverDigest']


def ear23_community_only(c, client_file, source):
    """A damaged Relay Host state cannot turn a stock Community room into Relay."""
    client, cutover_digest = protected_migration(c,client_file,source)
    # The baseline Compose fixture shortens only health waits and bypasses Host
    # authority. This scenario must use the Manager-controlled runtime.
    c.runtime = ShortRuntime(c.template,c.directory)
    installed, config = c.state(), c.config()
    assert installed['image'].startswith(release.IMAGE+'@')
    image_digest = installed['image'].split('@',1)[1]
    assert release.DIGEST.fullmatch(image_digest)
    assert release.read_relay_recovery_floor(c.directory) is None
    witness_root = c.directory.parent/'pawtalk-relay-capacity-witness'
    witness_root.mkdir(mode=0o700)
    (c.directory/'relay-capacity-policy.journal').write_bytes(b'corrupt incomplete policy')
    # This is a crash boundary: the independent root survived, but no M record
    # or core F can authorize Relay. An unaudited image is refused before stop.
    assert release.has_relay_capacity_evidence(c.directory)
    old_container = c.runtime.container(installed,config)['Id']
    try:
        c.runtime.start(installed,config)
    except ValueError as error:
        assert 'Missing Relay recovery floor' in str(error), str(error)
    else:
        raise AssertionError('Unqualified Community-only image was accepted')
    assert c.runtime.container(installed,config)['Id'] == old_container
    with patch.object(release,'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',{'compose':{image_digest},'windows':set()}):
        assert release.community_start_mode(c.directory,installed,windows=False) == 'community-only'
        c.runtime.start(installed,config)
        current = c.runtime.container(installed,config)
        assert current['Id'] != old_container
        assert current['Config']['Cmd'] == ['community-only-v1']
        assert not any(key.upper().startswith(('PAWTALK_RELAY_','PAWTALK_TEST_RELAY_'))
                       for key in current['Config']['Env'])
        assert c.runtime.healthy(installed,config,installed['identity']) == installed['identity']
        assert client('verify',cutoverDigest=cutover_digest) is True
        certificate = ssl.get_server_certificate(('127.0.0.1',int(config['PAWTALK_PORT'])),timeout=10)
        context = ssl.create_default_context(cadata=certificate)
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',int(config['PAWTALK_PORT']),context=context,timeout=10)) as connection:
            connection.request('GET','/api/config')
            response = connection.getresponse()
            assert response.status == 200
            assert json.loads(response.read())['apiProtocolVersion'] == 3
            connection.request('GET','/api/dm/v1/capabilities')
            response = connection.getresponse()
            assert response.status == 404, response.status
            response.read()
        assert (c.directory/release.COMMUNITY_ONLY_BRIDGE_FILE).is_file()
        # Docker's own restart path must retain the restricted command without
        # reentering Manager or acquiring Relay authority from the damaged Host.
        restarted = subprocess.run(['docker', 'restart', current['Id']],
                                   capture_output=True, timeout=60)
        assert restarted.returncode == 0, restarted.stderr.decode(errors='replace')
        assert c.runtime.healthy(installed, config, installed['identity']) == installed['identity']
        assert client('verify', cutoverDigest=cutover_digest) is True
        assert (c.directory/'relay-capacity-policy.journal').read_bytes() == b'corrupt incomplete policy'
        assert c.runtime.container(installed, config)['Config']['Cmd'] == ['community-only-v1']
        print('PASS EAR-23 exact stock API 3 Community after Docker restart; Relay closed')


def ear24_test_only_host_genesis(c, installed, runtime_root, relay_id, generation, source):
    """Commit SQL F through the real Host socket, with a pinned test process.

    This helper is compiled from Go tests and is never part of the installed
    Server image. Its one-shot container uses that exact image and volume, but
    replaces PID 1 with the test binary; ordinary Server startup stays closed.
    """
    binary = Path(runtime_root) / 'pawtalk-genesis.test'
    build = subprocess.run(['go', 'test', '-c', '-o', str(binary), '.'], cwd=source/'apps/server',
                           env={**os.environ, 'CGO_ENABLED': '0', 'GOOS': 'linux', 'GOARCH': 'amd64'},
                           capture_output=True, timeout=600)
    if build.returncode:
        raise RuntimeError('Test-only Go genesis helper failed to build:\n' +
                           build.stderr.decode(errors='replace')[-2000:])
    binary.chmod(0o755)
    floor = release.read_relay_recovery_floor(c.directory)
    assert floor['authority']['genesisAvailable'] is True
    operation = floor['authority']['committed']['operation']
    binding = {'project': installed['project'], 'relayId': relay_id,
               'generation': generation, 'runtimeId': os.urandom(16).hex()}
    encoded = json.dumps({field: binding[field] for field in runtime._RELAY_BINDING_PATTERNS},
                         separators=(',', ':'))
    image = installed['image']
    image_id = docker('image', 'inspect', '--format', '{{.Id}}', image)
    with c.relay_recovery.runtime_socket(runtime_root, 65532) as (directory, listener, secret):
        container_id = docker('create', '--restart', 'no', '--network', 'none',
                              '--tmpfs', '/tmp:rw,noexec,nosuid,size=16m',
                              '--user', '65532:65532',
                              '--mount', f'type=volume,source={installed["volume"]},target=/data',
                              '--mount', f'type=bind,source={directory},target={runtime.RELAY_RUNTIME_MOUNT},readonly',
                              '-e', 'PAWTALK_TEST_INSTALLED_RELAY_GENESIS=1',
                              '-e', 'PAWTALK_RELAY_HOST_BINDING=' + encoded,
                              '-e', 'PAWTALK_RELAY_GENESIS_OPERATION=' + operation,
                              '--entrypoint', '/pawtalk-genesis.test', image,
                              '-test.run=^TestInstalledRelayGenesisHostSocketHelper$', '-test.v')
        try:
            # /run can be noexec on real hosts. Copy the test executable into
            # this disposable container layer before its exact PID 1 starts.
            docker('cp', str(binary), container_id + ':/pawtalk-genesis.test')
            docker('start', container_id)
            info = json.loads(docker('inspect', container_id))[0]
            mounts = {entry['Destination']: entry for entry in info['Mounts']}
            qualified = (info['Image'] == image_id and info['Config']['User'] == '65532:65532'
                         and info['State']['Running'] is True and info['State']['Pid'] > 1
                         and mounts['/data']['Type'] == 'volume'
                         and mounts['/data']['Name'] == installed['volume']
                         and mounts[runtime.RELAY_RUNTIME_MOUNT]['Source'] == str(directory)
                         and mounts[runtime.RELAY_RUNTIME_MOUNT]['RW'] is False)
            if not qualified:
                logs = subprocess.run(['docker', 'logs', container_id], capture_output=True, timeout=10)
                raise AssertionError('Test genesis process did not match image, UID, volume and Host mount: ' +
                                     json.dumps({'image': info['Image'], 'expectedImage': image_id,
                                                 'user': info['Config']['User'], 'state': info['State'],
                                                 'mounts': info['Mounts'],
                                                 'logs': (logs.stdout + logs.stderr).decode(errors='replace')[-2000:]}))
            process = runtime.RelayRuntimeProcess(info['State']['Pid'])
            try:
                with ThreadPoolExecutor(max_workers=1) as worker:
                    serving = worker.submit(c.relay_recovery.serve_runtime_process,
                                            listener, binding, secret, process)
                    try:
                        waited = subprocess.run(['docker', 'wait', container_id], capture_output=True, timeout=30)
                        assert waited.returncode == 0 and waited.stdout.strip() == b'0', (
                            waited.stdout, waited.stderr, subprocess.run(['docker', 'logs', container_id],
                            capture_output=True).stdout)
                    finally:
                        subprocess.run(['docker', 'rm', '-f', container_id], capture_output=True, timeout=20)
                    serving.result(timeout=15)
            finally:
                process.close()
        finally:
            subprocess.run(['docker', 'rm', '-f', container_id], capture_output=True, timeout=20)
    assert release.read_relay_recovery_floor(c.directory)['authority'].get('genesisAvailable') is None


def qa_initial_capacity_choice(sample_limits, sample_budgets, device_max_bytes=None):
    limits = json.loads(json.dumps(sample_limits))
    budgets = json.loads(json.dumps(sample_budgets))
    if device_max_bytes is None:
        budgets['device']['maxBytes'] = '123846400'
    else:
        # Both F8 fixtures reserve V2 headroom before the first V1 launch.
        if device_max_bytes not in (119650000, 112846400):
            raise ValueError('Unsupported test-only initial device budget')
        budgets['device']['maxBytes'] = str(device_max_bytes)
        limits['maxQueuedBytes'] = str(device_max_bytes + 4153600)
    return limits, budgets


def qa_roster_operator_choice(sample_plan, stock_roster=False):
    plan = json.loads(json.dumps(sample_plan))
    if stock_roster:
        plan['rosterPublication']['maxWindowMs'] = str(30 * 60_000)
    return plan


def qa_require_roster_window(plan, stock_roster=False):
    requested = 30 * 60_000 if stock_roster else 59_000
    approved = int(plan['rosterPublication']['maxWindowMs'])
    if approved < requested:
        raise ValueError('Signed Host roster window is shorter than the selected QA roster')


def qa_successor_router_ready(confirmed_successor, assert_relay_http):
    try:
        assert_relay_http(200)
        return True
    except AssertionError as error:
        if str(error) != '503' or not confirmed_successor():
            raise
        # Durable Host OPEN_CONFIRMED precedes the Server's next driver poll.
        return False


def ear24_v3_closed(c, client_file, source, *, open_v2=False, reopen_v2=False,
                    reconcile_v2=False, kill_f_v2=False, kill_after_f_v2=False,
                    kill_after_closed_v2=False, kill_twice_v2=False,
                    changed_epoch_v2=False, foreign_f_v2=False, b38_qa=False,
                    b38_full=False, b38_stock_roster=False,
                    initial_device_max_bytes=None, after_verified_b38=None):
    """Use the ordinary Supervisor path and a real sibling Compose Server.

    This is a Linux test: Docker must see the same runtime mount source as
    Manager. It does not provision capacity S/C or enable a mailbox owner.
    """
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise RuntimeError('EAR-24 Compose socket test requires a root Linux host')
    with lock(c.directory/'operation.lock'):
        client, cutover_digest = protected_migration(c, client_file, source)
    c.runtime = ShortRuntime(c.template, c.directory)
    installed, config = c.state(), c.config()
    image_digest = installed['image'].split('@', 1)[1]
    assert release.DIGEST.fullmatch(image_digest)
    relay_id, generation = (hashlib.sha256(os.urandom(32)).hexdigest() for _ in range(2))
    authority = None
    enrolled_parties = None
    b38_issuer = None
    b38_guest_file = client_file.with_name('b38-guest-credentials.json')
    def b38_input(phase, participant=None, operation=None):
        certificate = ssl.get_server_certificate(('127.0.0.1', int(config['PAWTALK_PORT'])), timeout=10)
        return {'phase': phase, 'ownerFile': str(client_file), 'guestFile': str(b38_guest_file),
                'origin': 'https://127.0.0.1:' + str(config['PAWTALK_PORT']),
                'certPem': certificate, 'serverId': client.server_id,
                'cutoverDigest': cutover_digest, 'relayId': relay_id,
                'generationId': generation,
                **({'rosterWindow': 'stock'} if b38_stock_roster else {}),
                'project': installed['project'],
                **({'hostPublicKey': b38_issuer['publicKey']} if b38_issuer else {}),
                'participant': participant, 'operation': operation}
    def b38_enrollment(phase, participant=None, operation=None):
        request = b38_input(phase, participant, operation)
        run = subprocess.run(['node', str(source/'tests/integration/b38-enrollment.cjs')],
                             input=json.dumps(request), capture_output=True, text=True, timeout=90)
        if run.returncode:
            state = c.runtime.container(installed, config)
            logs = subprocess.run(['docker', 'logs', state['Id']], capture_output=True, timeout=10)
            relay_lines = [line[:300] for line in (logs.stdout + logs.stderr).decode(errors='replace').splitlines()
                           if 'DM Relay' in line or 'pressure' in line.lower()]
            raise AssertionError('B38 public enrollment ' + phase + ' failed: ' + run.stderr[-1200:]
                                 + '\nRelay diagnostic: ' + repr(relay_lines[-8:]))
        result = json.loads(run.stdout)
        if phase == 'enroll':
            qa = result.pop('qa')
            if operation == 'grant':
                assert type(qa['firstGrantElapsedMs']) is int and qa['firstGrantElapsedMs'] >= 0
                print(f'B38 installed {participant} grant after {qa["firstGrantElapsedMs"]} ms')
            if participant is not None:
                assert set(result) == {'party'}
                return result['party']
        assert set(result) == {'first', 'second'}
        return result
    def b38_friendship_proof(phase):
        assert (b38_full or (phase == 'f8_live' and after_verified_b38 is not None)) and enrolled_parties is not None
        confirmed = CapacityCommandJournal(c.directory, installed['project'],
            InstalledCapacityHostIdentity(c.directory)).read()[-1]
        assert confirmed['phase'] == 'OPEN_CONFIRMED'
        request = {**b38_input(phase), **enrolled_parties,
                   'hostDirectory': str(c.directory),
                   'hostImage': installed['image'],
                   'hostProtocol': 8 if phase == 'f8_live' else 3,
                   'hostCommandRevision': int(confirmed['command']['commandRevision']),
                   'hostContainerID': confirmed['containerID']}
        run = subprocess.run(['node', str(source/'tests/integration/b38-friendship-proof.cjs')],
                             input=json.dumps(request), capture_output=True, text=True, timeout=240)
        if run.returncode:
            raise AssertionError('B38 installed route ' + phase + ' failed: '
                                 + run.stderr[-1200:])
        assert json.loads(run.stdout) == {'status': 'passed'}, 'B38 route result was not passed'
    if b38_qa:
        prepared_parties = b38_enrollment('prepare')
        assert prepared_parties['first']['communityProfileId'] != prepared_parties['second']['communityProfileId']
        print('PASS B38 installed API 3 second Community member before Host arm')

    def assert_community_api3():
        certificate = ssl.get_server_certificate(('127.0.0.1', int(config['PAWTALK_PORT'])), timeout=10)
        context = ssl.create_default_context(cadata=certificate)
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1', int(config['PAWTALK_PORT']),
                                                       context=context, timeout=10)) as connection:
            connection.request('GET', '/api/config')
            response = connection.getresponse()
            assert response.status == 200
            assert json.loads(response.read())['apiProtocolVersion'] == 3
    def assert_community_http(expected_relay=404):
        assert_community_api3()
        certificate = ssl.get_server_certificate(('127.0.0.1', int(config['PAWTALK_PORT'])), timeout=10)
        context = ssl.create_default_context(cadata=certificate)
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1', int(config['PAWTALK_PORT']),
                                                       context=context, timeout=10)) as connection:
            connection.request('GET', '/api/dm/v1/capabilities')
            response = connection.getresponse()
            assert response.status == expected_relay, response.status
            if expected_relay == 200:
                capability = json.loads(response.read())
                assert (capability['relayId'], capability['generationId']) == (relay_id, generation)
            else:
                response.read()

    def wait_ready(ready, future):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if ready.wait(0.1):
                return
            if future.done():
                future.result()
        raise AssertionError('Managed Relay Supervisor did not pin the Server process')

    def verified_log(container_id):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            output = subprocess.run(['docker', 'logs', container_id], capture_output=True, timeout=10)
            assert output.returncode == 0
            if b'DM Relay Host authority head verified; Relay remains unavailable' in output.stdout + output.stderr:
                return
            time.sleep(0.2)
        raise AssertionError('The ordinary Server did not authenticate the live Host authority')

    with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                      {'compose': {image_digest: 3}, 'windows': {}}):
        c.provision_relay_authority(relay_id, generation)
        c.runtime.stop(installed, config)
        # A local Docker-in-Docker runner shares /tmp with its daemon; CI's
        # native Linux runner keeps the default /run runtime path.
        runtime_parent = os.environ.get('PAWTALK_COMPOSE_RUNTIME_ROOT', '/run')
        with tempfile.TemporaryDirectory(prefix='pawtalk-relay-ear24-', dir=runtime_parent) as runtime_root:
            ear24_test_only_host_genesis(c, installed, Path(runtime_root), relay_id, generation, source)
            with ThreadPoolExecutor(max_workers=1) as worker:
                ready = Event()
                future = worker.submit(c.serve_relay_authority, Path(runtime_root), relay_id,
                                       on_ready=ready.set)
                try:
                    wait_ready(ready, future)
                    assert c.runtime.healthy(installed, config, installed['identity']) == installed['identity']
                    verified_log(c.runtime.container(installed, config)['Id'])
                finally:
                    c.runtime.stop(installed, config)
                    future.result(timeout=30)
            promotion = c.establish_relay_deny_policy()
            assert promotion['status'] == 'activated'
            assert c.registered_relay_id(closed_launch=True) == relay_id
            with ThreadPoolExecutor(max_workers=1) as worker:
                ready = Event()
                future = worker.submit(c.serve_relay_authority, Path(runtime_root), relay_id,
                                       on_ready=ready.set)
                try:
                    wait_ready(ready, future)
                    current = c.runtime.container(installed, config)
                    assert current['Config']['User'] == '65532:65532'
                    authority = [item for item in current['Mounts']
                                 if item['Destination'] == runtime.RELAY_RUNTIME_MOUNT]
                    assert len(authority) == 1 and authority[0]['Source'].startswith(runtime_root + '/')
                    assert authority[0]['RW'] is False
                    assert any(value.startswith('PAWTALK_RELAY_HOST_BINDING=') for value in current['Config']['Env'])
                    assert c.runtime.healthy(installed, config, installed['identity']) == installed['identity']
                    verified_log(current['Id'])
                    assert_community_http()
                    assert client('verify', cutoverDigest=cutover_digest) is True
                finally:
                    c.runtime.stop(installed, config)
                    future.result(timeout=30)

            # Exercise the installed two-process capacity bootstrap on the exact
            # ordinary Server image. The first live F creates Host identity; the
            # next pinned launch creates and confirms only the empty Server schema,
            # then initializes empty Host journals. No owner or OPEN is supplied.
            from pawtalk_manager.relay_checkpoint_operator import (
                RelayCheckpointOperator, request_relay_capacity_identity,
                request_relay_capacity_observation, request_relay_capacity_empty_init,
            )
            from pawtalk_manager.relay_capacity_installed_observer import installed_closed_observer_factory
            from pawtalk_manager.relay_capacity_installed_identity import InstalledCapacityHostIdentity
            from pawtalk_manager.relay_capacity_store import CapacityStore
            from pawtalk_manager.relay_capacity_anchor import CapacityAnchorJournal
            from pawtalk_manager.relay_capacity_command_journal import CapacityCommandJournal

            def capacity_supervisor(action, factory=None, expected_relay=404):
                operator = RelayCheckpointOperator(c, Path(runtime_root))
                with ThreadPoolExecutor(max_workers=1) as worker:
                    ready = Event()
                    future = worker.submit(
                        c.serve_relay_authority, Path(runtime_root), relay_id,
                        on_ready=ready.set, checkpoint_stage=operator.prepare_stage,
                        checkpoint_job=operator.serve, operator_checkpoint=True,
                        capacity_wire_factory=factory,
                        capacity_observation_only=factory is not None,
                    )
                    try:
                        wait_ready(ready, future)
                        operator.require_ready()
                        current = c.runtime.container(installed, config)
                        assert current['Config']['User'] == '65532:65532'
                        action(operator, current)
                        if expected_relay is None:
                            assert_community_api3()
                        else:
                            assert_community_http(expected_relay)
                    finally:
                        c.runtime.stop(installed, config)
                        future.result(timeout=30)
                        operator.close()

            def first_identity(operator, _current):
                from pawtalk_manager.relay_checkpoint_operator import observe_relay_checkpoint_operator
                exact = observe_relay_checkpoint_operator(Path(runtime_root), os.getpid())
                assert request_relay_capacity_identity(Path(runtime_root), os.getpid(), exact) == {'status': 'created'}

            capacity_supervisor(first_identity)

            def first_empty_capacity(operator, current):
                from pawtalk_manager.relay_checkpoint_operator import observe_relay_checkpoint_operator
                exact = observe_relay_checkpoint_operator(Path(runtime_root), os.getpid())
                mounts = {item['Destination']: item for item in current['Mounts']}
                assert runtime.RELAY_CAPACITY_MOUNT in mounts
                assert mounts[runtime.RELAY_CAPACITY_MOUNT]['RW'] is False
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    if request_relay_capacity_observation(Path(runtime_root), os.getpid(), exact) == {'status': 'observed'}:
                        break
                    time.sleep(0.2)
                else:
                    raise AssertionError('Ordinary Server did not publish fresh empty capacity F/S/C')
                assert request_relay_capacity_empty_init(Path(runtime_root), os.getpid(), exact) == {'status': 'ready'}

            capacity_supervisor(first_empty_capacity, installed_closed_observer_factory(c.directory))
            identity = InstalledCapacityHostIdentity(c.directory)
            assert identity.current_scope()['relayID'] == relay_id
            witness = c.directory.parent / 'pawtalk-relay-capacity-witness'
            store = CapacityStore.open(c.directory, witness)
            assert store.read()['status'] == 'empty'
            assert CapacityAnchorJournal(c.directory, store.key).read() == []
            assert CapacityCommandJournal(c.directory, installed['project'], identity).read() == []
            # The same completed empty phases must survive a new Server PID and
            # Supervisor runtime. Repeating capacity-init must neither create
            # a policy nor consume the first command witness.
            capacity_supervisor(first_empty_capacity, installed_closed_observer_factory(c.directory))
            assert store.read()['status'] == 'empty'
            assert CapacityAnchorJournal(c.directory, store.key).read() == []
            assert CapacityCommandJournal(c.directory, installed['project'], identity).read() == []
            print('PASS EAR-24 installed F/S/C and restart-safe empty Host capacity; Relay closed')
            if open_v2:
                # Test-only operator choice. The stream ID is derived from this
                # exact Relay generation; physical budgets are explicit and
                # must fit the Host checkpoint as well as the logical queue.
                from manager_relay_capacity_operator_plan_test import (LIMITS as SAMPLE_LIMITS,
                    BUDGETS as SAMPLE_BUDGETS, plan as sample_plan)
                from pawtalk_manager.relay_capacity_records import canonical_bytes
                from pawtalk_manager.relay_capacity_store import CapacityUnavailable
                from pawtalk_manager.relay_capacity_wire import neutral_runtime_ids
                from pawtalk_manager.relay_operator_launch_plan import stage_plan
                from pawtalk_manager.relay_checkpoint_operator import (
                    observe_relay_checkpoint_operator, request_relay_capacity_first_policy)
                if initial_device_max_bytes is not None and not b38_qa:
                    raise ValueError('Test-only initial budget requires B38 QA fixture')
                if b38_stock_roster and not b38_qa:
                    raise ValueError('Stock roster choice requires B38 QA fixture')
                limits, budgets = qa_initial_capacity_choice(SAMPLE_LIMITS, SAMPLE_BUDGETS,
                    initial_device_max_bytes)
                budgets['device']['streamID'] = 'PAWTALK_MAILBOX_' + hashlib.sha256(
                    ('pawtalk-mailbox-stream\x00' + relay_id + '\x00' + generation).encode('ascii')).hexdigest()
                operator_plan = qa_roster_operator_choice(sample_plan(budgets), b38_stock_roster)
                qa_require_roster_window(operator_plan, b38_stock_roster)
                operator_plan['checkpoint']['maxBrokerBytes'] = limits['maxQueuedBytes']
                if '--f8-qa-live' in sys.argv[1:]:
                    from f8_installed_qa import select_live_preaccept_budget
                    operator_plan = select_live_preaccept_budget(operator_plan, limits)
                selection = {'schemaVersion': '2', 'relayID': relay_id,
                    'relayGeneration': generation, 'limits': limits,
                    'operatorPlan': operator_plan, 'brokerBudgets': budgets}
                stage_plan(c.directory, canonical_bytes(selection))

                observed_owner = {}
                installed_factory = installed_closed_observer_factory(c.directory)

                def capture_installed_owner(*args):
                    wire = installed_factory(*args)
                    observed_owner.update(wire=wire, peer=args[0].peer,
                        binding=args[1], key=args[2])
                    return wire

                def first_policy(_operator, current):
                    nonlocal enrolled_parties
                    exact = observe_relay_checkpoint_operator(Path(runtime_root), os.getpid())
                    # The ordinary Server reports its first pinned F/S/C
                    # asynchronously. Wait for this exact process observation
                    # before asking the Host to commit the operator policy.
                    runtime_id, session_id = neutral_runtime_ids(
                        observed_owner['binding'], observed_owner['key'])
                    deadline = time.monotonic() + 30
                    while time.monotonic() < deadline:
                        try:
                            if observed_owner['wire'].observation_cache.snapshot(
                                    runtime_id, session_id, observed_owner['peer']) is not None:
                                break
                        except CapacityUnavailable:
                            # The independent Host witness may be one commit
                            # ahead of its floor during an in-flight F change.
                            pass
                        time.sleep(0.2)
                    request = {'runtimeId': exact, 'relayId': relay_id, 'generation': generation,
                        'limits': selection['limits'], 'operatorPlan': selection['operatorPlan'],
                        'schemaVersion': '2', 'operationId': os.urandom(32).hex(),
                        'openOperationId': os.urandom(32).hex(), 'expectedRevision': 0,
                        'commandRevision': 1}
                    retained = Path(runtime_root) / 'first-capacity-policy.json'
                    retained.write_bytes(canonical_bytes(request))
                    retained.chmod(0o600)
                    result = request_relay_capacity_first_policy(Path(runtime_root), os.getpid(),
                        json.loads(retained.read_bytes()))
                    if result != {'status': 'intent-published'}:
                        phases = [entry['phase'] for entry in CapacityCommandJournal(
                            c.directory, installed['project'], identity).read()]
                        wire = observed_owner.get('wire')
                        owner_state = None
                        if wire is not None:
                            runtime_id, session_id = neutral_runtime_ids(
                                observed_owner['binding'], observed_owner['key'])
                            try:
                                observed = wire.observation_cache.snapshot(
                                    runtime_id, session_id, observed_owner['peer']) is not None
                            except CapacityUnavailable:
                                observed = False
                            owner_state = {'coordinator': hasattr(wire, 'installed_coordinator'),
                                           'observation': observed}
                        relay_logs = subprocess.run(['docker', 'logs', current['Id']],
                            capture_output=True, timeout=10)
                        relay_output = (relay_logs.stdout + relay_logs.stderr).decode(errors='replace')
                        relay_lines = [line for line in relay_output.splitlines() if 'DM Relay' in line]
                        raise AssertionError('First capacity intent was not published: '
                            f'result={result!r}, Host status={store.read()["status"]!r}, '
                            f'command phases={phases!r}, owner={owner_state!r}, '
                            f'Relay lines={relay_lines[-15:]!r}')
                    deadline = time.monotonic() + 90
                    while time.monotonic() < deadline:
                        try:
                            assert_community_http(200)
                            break
                        except (AssertionError, OSError, TimeoutError):
                            time.sleep(0.25)
                    else:
                        wire = observed_owner['wire']
                        runtime_id, session_id = neutral_runtime_ids(
                            observed_owner['binding'], observed_owner['key'])
                        refreshed = request_relay_capacity_observation(
                            Path(runtime_root), os.getpid(), exact)
                        snapshot = wire.observation_cache.snapshot(
                            runtime_id, session_id, observed_owner['peer'])
                        phases = [entry['phase'] for entry in CapacityCommandJournal(
                            c.directory, installed['project'], identity).read()]
                        summary = None if snapshot is None else {
                            'fRevision': snapshot['f']['revision'],
                            'sRevision': None if snapshot['s'] is None else snapshot['s']['capacityRevision'],
                            'cRevision': None if snapshot['c'] is None else snapshot['c']['commandRevision'],
                            'brokerState': snapshot['brokerBudgets']['state'],
                        }
                        relay_logs = subprocess.run(['docker', 'logs', current['Id']],
                            capture_output=True, timeout=10)
                        relay_lines = [line for line in
                            (relay_logs.stdout + relay_logs.stderr).decode(errors='replace').splitlines()
                            if 'DM Relay' in line]
                        raise AssertionError('Ordinary installed Relay did not reach verified OPEN: '
                            f'Host={store.read()["status"]!r}, phases={phases!r}, '
                            f'observation={refreshed!r}, snapshot={summary!r}, '
                            f'command={None if wire._command is None else wire._command["desiredState"]!r}, '
                            f'Relay lines={relay_lines[-15:]!r}')
                    assert current['Config']['User'] == '65532:65532'

                capacity_supervisor(first_policy, capture_installed_owner,
                                    expected_relay=200)
                if b38_qa:
                    from pawtalk_manager.relay_community_disclosure_attestation import provision_host_key
                    from pawtalk_manager.relay_community_disclosure_authority import CommunityDisclosureAuthority
                    b38_issuer = provision_host_key(c.directory)
                    authority = CommunityDisclosureAuthority(c.directory, installed['project'],
                        client.server_id, cutover_digest, relay_id, generation)
                    authority.arm_initialization(hashlib.sha256(os.urandom(32)).hexdigest())
                    assert b38_issuer['publicKey']
                assert store.read()['status'] == 'ready'
                assert CapacityCommandJournal(c.directory, installed['project'], identity).read()[-1]['phase'] == 'OPEN_CONFIRMED'
                print('PASS EAR-24 exact staged Host P v2 and ordinary installed Relay OPEN; Community healthy')

                def retired_restart(_operator, current):
                    nonlocal enrolled_parties
                    journal = CapacityCommandJournal(c.directory, installed['project'], identity)
                    deadline = time.monotonic() + (120 if reopen_v2 else 1)
                    while True:
                        records = journal.read()
                        phases = [record['phase'] for record in records]
                        assert ['RETIRE_INTENT', 'RETIRED'] == phases[5:7], phases
                        assert records[6]['containerID'] == records[4]['containerID']
                        assert current['Id'] != records[6]['containerID']
                        if not reopen_v2:
                            assert_community_http(503)
                            break
                        if (phases[-1] == 'OPEN_CONFIRMED' and len(records) > 7 and
                                records[-1]['command']['capacityRevision'] == '2'):
                            assert phases[-10:] == ['OPEN_CONFIRMED', 'RETIRE_INTENT', 'RETIRED',
                                'RESTART_F_INTENT', 'RESTART_CLOSED', 'DRAIN_INTENT', 'DRAINED',
                                'POLICY_COMMITTED', 'OPEN_INTENT', 'OPEN_CONFIRMED'], phases
                            assert store.read()['revision'] == 2
                            assert_community_http(200)
                            if b38_qa:
                                try:
                                    active_guard = authority._read()
                                except ValueError as error:
                                    output = subprocess.run(['docker', 'logs', current['Id']],
                                                            capture_output=True, timeout=10)
                                    lines = [line[:300] for line in
                                             (output.stdout + output.stderr).decode(errors='replace').splitlines()
                                             if 'disclosure' in line.lower() or 'DM Relay' in line]
                                    plan_present = any(value.startswith('PAWTALK_RELAY_COMMUNITY_DISCLOSURE_PLAN=')
                                                       for value in current['Config']['Env'])
                                    raise AssertionError('B38 Host genesis did not finalize: '
                                        + str(error) + '; plan present=' + str(plan_present)
                                        + '; Server lines=' + repr(lines[-12:])) from error
                                assert (active_guard['phase'] == 'clean' and active_guard['runtimeId'] is not None
                                        and active_guard['committed']['sequence'] >= 1)
                                print('PASS B38 installed Host genesis and active writer guard')
                                def wait_current_f(old_command):
                                    # Every grant and roster mutation can advance
                                    # F. Wait for the product watcher, never issue
                                    # a QA Host command to bypass its closure.
                                    deadline = time.monotonic() + 60
                                    closed_checked = False
                                    def confirmed_successor():
                                        refreshed = journal.read()
                                        floor = release.read_relay_recovery_floor(c.directory)
                                        current_f = floor['authority']['committed']['digest']
                                        return (refreshed[-1]['phase'] == 'OPEN_CONFIRMED' and
                                                int(refreshed[-1]['command']['commandRevision']) > old_command and
                                                refreshed[-1]['command']['hostAuthorityHead'] == current_f)
                                    while time.monotonic() < deadline:
                                        if confirmed_successor():
                                            if qa_successor_router_ready(confirmed_successor, assert_community_http):
                                                return
                                        if not closed_checked:
                                            try:
                                                assert_community_http(503)
                                            except AssertionError:
                                                # A fast successor may confirm between
                                                # journal inspection and the HTTP probe.
                                                if not confirmed_successor():
                                                    raise
                                                if qa_successor_router_ready(confirmed_successor, assert_community_http):
                                                    return
                                            closed_checked = True
                                        time.sleep(0.25)
                                    output = subprocess.run(['docker', 'logs', current['Id']],
                                                            capture_output=True, timeout=10)
                                    lines = [line[:300] for line in
                                             (output.stdout + output.stderr).decode(errors='replace').splitlines()
                                             if 'DM Relay' in line or 'disclosure' in line.lower()]
                                    raise AssertionError('B38 live F refresh did not confirm current Host head: '
                                        + repr([record['phase'] for record in journal.read()[-8:]])
                                        + '; Server lines=' + repr(lines[-12:]))

                                enrolled_parties = {}
                                for participant in ('first', 'second'):
                                    for operation in ('grant', 'roster'):
                                        old_command = int(journal.read()[-1]['command']['commandRevision'])
                                        party = b38_enrollment('enroll', participant, operation)
                                        assert party['grantId'] and party['friendsRosterHead']
                                        enrolled_parties[participant] = party
                                        wait_current_f(old_command)
                                assert enrolled_parties['first']['friendsProfileId'] != enrolled_parties['second']['friendsProfileId']
                                print('PASS B38 installed bilateral Community-backed Relay grants and rosters')
                                if b38_stock_roster:
                                    print('PASS B38 installed stock 30-minute roster under signed Host window')
                                print('PASS B38 installed automatic live F refresh and exact successor OPEN')
                                if b38_full:
                                    before_consent_head = authority._read()
                                    assert before_consent_head['phase'] == 'clean'
                                    b38_friendship_proof('positive')
                                    assert_community_http(200)
                                    print('PASS B38 installed route-level bilateral disclosure proof')
                                    b38_friendship_proof('revoke')
                                    assert_community_api3()
                                    print('PASS B38 installed revoked consent denies disclosure; Community healthy')
                                    b38_friendship_proof('rollback_prepare')
                                    after_consent_head = authority._read()
                                    assert (after_consent_head['committed']['sequence'] >
                                            before_consent_head['committed']['sequence'])
                                    with lock(authority.lock_file, timeout=5):
                                        save(authority.path, before_consent_head)
                                    assert authority._read() == before_consent_head
                                    b38_friendship_proof('rollback_assert')
                                    assert_community_api3()
                                    print('PASS B38 installed Host rollback denies disclosure; Community healthy')
                            break
                        if time.monotonic() >= deadline:
                            relay_logs = subprocess.run(['docker', 'logs', current['Id']],
                                capture_output=True, timeout=10)
                            relay_lines = [line for line in
                                (relay_logs.stdout + relay_logs.stderr).decode(errors='replace').splitlines()
                                if 'DM Relay' in line]
                            raise AssertionError('Second installed OPEN was not confirmed: '
                                f'phases={phases!r}, Host={store.read()["status"]!r}, '
                                f'Relay lines={relay_lines[-15:]!r}')
                        time.sleep(0.25)

                if (kill_f_v2 or kill_after_f_v2 or kill_after_closed_v2 or
                        kill_twice_v2 or changed_epoch_v2 or foreign_f_v2):
                    target_method = ('append_restart_closed_locked' if
                                     kill_after_f_v2 or kill_after_closed_v2 else
                                     'append_restart_f_intent_locked')
                    original_method = getattr(CapacityCommandJournal, target_method)
                    child = os.fork()
                    if child == 0:
                        def kill_at_f_boundary(journal, *args, **kwargs):
                            if not kill_after_f_v2:
                                original_method(journal, *args, **kwargs)
                            os.kill(os.getpid(), signal.SIGKILL)
                        with patch.object(CapacityCommandJournal, target_method,
                                          kill_at_f_boundary):
                            capacity_supervisor(retired_restart,
                                installed_closed_observer_factory(c.directory), expected_relay=200)
                        os._exit(97)
                    _, status = os.waitpid(child, 0)
                    assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL, status
                    journal = CapacityCommandJournal(c.directory, installed['project'], identity)
                    assert journal.read()[-1]['phase'] == (
                        'RESTART_CLOSED' if kill_after_closed_v2 else 'RESTART_F_INTENT')
                    # The old Host died with its exact successor Server alive.
                    # A new supervisor must first retire that process and
                    # issue a fresh F operation, never reuse the old permit.
                    survivor = c.runtime.container(installed, config)
                    assert survivor['State']['Running'], survivor['State']
                    if foreign_f_v2:
                        foreign_operation = os.urandom(32).hex()
                        mount = json.loads(docker('volume', 'inspect', installed['volume']))[0]['Mountpoint']
                        database = Path(mount) / 'membership-v2.sqlite'
                        assert database.is_file(), database
                        with sqlite3.connect(database, timeout=30, isolation_level=None) as db:
                            db.execute('BEGIN IMMEDIATE')
                            original_f = db.execute('SELECT revision, operation, digest '
                                'FROM relay_server_authority WHERE id=1').fetchone()
                            assert original_f is not None and original_f[1] != foreign_operation
                            updated = db.execute('UPDATE relay_server_authority SET revision=?, operation=? '
                                'WHERE id=1 AND revision=? AND operation=?',
                                (original_f[0] + 1, foreign_operation,
                                 original_f[0], original_f[1]))
                            assert updated.rowcount == 1
                            db.execute('COMMIT')
                            changed_f = db.execute('SELECT revision, operation, digest '
                                'FROM relay_server_authority WHERE id=1').fetchone()
                            assert changed_f == (original_f[0] + 1, foreign_operation,
                                                 original_f[2])
                        before = journal.path.read_bytes()
                        def foreign_f_stays_closed(_operator, current):
                            assert current['Id'] != survivor['Id']
                            deadline = time.monotonic() + 30
                            while time.monotonic() < deadline:
                                phases = [entry['phase'] for entry in journal.read()]
                                assert phases[-1] == 'RESTART_F_RETIRED', phases
                                assert_community_http(503)
                                time.sleep(0.25)
                            assert journal.path.read_bytes() != before
                        capacity_supervisor(foreign_f_stays_closed,
                            installed_closed_observer_factory(c.directory), expected_relay=503)
                        assert journal.read()[-1]['phase'] == 'RESTART_F_RETIRED'
                        print('PASS EAR-24 foreign installed Server F refused; '
                              'Relay closed and Community healthy')
                        return
                    if changed_epoch_v2:
                        intent = journal.read()[-1]
                        expected_epoch = (intent['restartContainerID'],
                            int(intent['restartContainerPID']),
                            intent['restartContainerStartedAt'])
                        assert survivor['Id'] == expected_epoch[0]
                        assert survivor['State']['Pid'] == expected_epoch[1]
                        assert survivor['State']['StartedAt'] == expected_epoch[2]
                        docker('restart', survivor['Id'])
                        changed = c.runtime.container(installed, config)
                        assert changed['Id'] == survivor['Id']
                        assert changed['State']['Running'] is True
                        assert (changed['State']['Pid'], changed['State']['StartedAt']) != (
                            expected_epoch[1], expected_epoch[2])
                        before = journal.path.read_bytes()
                        with (lock(c.directory / 'relay-supervisor.lock', timeout=5),
                                lock(c.directory / 'operation.lock', timeout=5)):
                            try:
                                c.runtime.retire_relay_open_epoch(installed, config,
                                                                  expected_epoch)
                            except ValueError as error:
                                assert 'epoch changed' in str(error), str(error)
                            else:
                                raise AssertionError('Changed process epoch was retired')
                        assert journal.path.read_bytes() == before
                        assert journal.read()[-1]['phase'] == 'RESTART_F_INTENT'
                        operator = RelayCheckpointOperator(c, Path(runtime_root))
                        try:
                            try:
                                c.serve_relay_authority(Path(runtime_root), relay_id,
                                    checkpoint_stage=operator.prepare_stage,
                                    checkpoint_job=operator.serve, operator_checkpoint=True,
                                    capacity_wire_factory=installed_closed_observer_factory(c.directory),
                                    capacity_observation_only=True)
                            except ValueError as error:
                                assert 'epoch changed' in str(error), str(error)
                            else:
                                raise AssertionError('Supervisor accepted changed process epoch')
                        finally:
                            operator.close()
                        assert journal.path.read_bytes() == before
                        for _ in range(120):
                            try:
                                assert_community_http(503)
                                break
                            except (AssertionError, OSError, TimeoutError):
                                time.sleep(0.25)
                        else:
                            raise AssertionError('Community did not recover after changed process epoch')
                        print('PASS EAR-24 changed installed Server process epoch refused; '
                              'Relay closed and Community healthy')
                        return
                    if kill_twice_v2:
                        second = os.fork()
                        if second == 0:
                            original_second = CapacityCommandJournal.append_restart_f_intent_locked
                            def kill_second_intent(journal, *args, **kwargs):
                                original_second(journal, *args, **kwargs)
                                os.kill(os.getpid(), signal.SIGKILL)
                            with patch.object(CapacityCommandJournal,
                                    'append_restart_f_intent_locked', kill_second_intent):
                                capacity_supervisor(retired_restart,
                                    installed_closed_observer_factory(c.directory), expected_relay=200)
                            os._exit(97)
                        _, second_status = os.waitpid(second, 0)
                        assert (os.WIFSIGNALED(second_status) and
                                os.WTERMSIG(second_status) == signal.SIGKILL), second_status
                        assert [entry['phase'] for entry in journal.read()][-3:] == [
                            'RESTART_F_INTENT', 'RESTART_F_RETIRED', 'RESTART_F_INTENT']
                        survivor = c.runtime.container(installed, config)
                        assert survivor['State']['Running'], survivor['State']
                    def killed_host_reopens(_operator, current):
                        assert current['Id'] != survivor['Id']
                        deadline = time.monotonic() + 120
                        while time.monotonic() < deadline:
                            records = journal.read()
                            phases = [record['phase'] for record in records]
                            if phases[-7:] == ['RESTART_F_INTENT', 'RESTART_CLOSED',
                                    'DRAIN_INTENT', 'DRAINED', 'POLICY_COMMITTED',
                                    'OPEN_INTENT', 'OPEN_CONFIRMED']:
                                assert phases[-9:-7] == [
                                    'RESTART_CLOSED' if kill_after_closed_v2 else 'RESTART_F_INTENT',
                                    'RESTART_F_RETIRED'], phases
                                if kill_twice_v2:
                                    assert phases.count('RESTART_F_RETIRED') == 2, phases
                                if kill_after_closed_v2:
                                    assert (records[-7]['restartSourceFOperation'] ==
                                        records[-10]['renewOperationID']), phases
                                elif kill_after_f_v2:
                                    assert (records[-7]['restartSourceFOperation'] ==
                                        records[-9]['renewOperationID']), phases
                                else:
                                    assert (records[-7]['restartSourceFOperation'] ==
                                        records[-9]['restartSourceFOperation']), phases
                                assert records[-1]['command']['capacityRevision'] == '2'
                                assert store.read()['revision'] == 2
                                assert_community_http(200)
                                return
                            time.sleep(0.25)
                        raise AssertionError('Host death recovery did not reopen exact Relay: '
                            f'phases={phases!r}, policy={store.read()["status"]!r}')
                    capacity_supervisor(killed_host_reopens,
                        installed_closed_observer_factory(c.directory), expected_relay=200)
                    print('PASS EAR-24 installed Host SIGKILL at F boundary; fresh permit reopened Relay')
                elif reconcile_v2:
                    from pawtalk_manager.relay_capacity_store import CapacityUnavailable
                    original_append = CapacityCommandJournal.append_locked
                    interrupted = {'once': False}
                    def interrupt_open_intent(journal, phase, command, *args, **kwargs):
                        if (not interrupted['once'] and phase == 'OPEN_INTENT' and
                                command['capacityRevision'] == '2'):
                            interrupted['once'] = True
                            raise CapacityUnavailable('test-only interruption after committed P2')
                        return original_append(journal, phase, command, *args, **kwargs)
                    with patch.object(CapacityCommandJournal, 'append_locked', interrupt_open_intent):
                        capacity_supervisor(retired_restart,
                            installed_closed_observer_factory(c.directory), expected_relay=200)
                    assert interrupted['once'], 'Installed Host reconciliation fault did not fire'
                    print('PASS EAR-24 interrupted P2 reused retained DRAIN and completed OPEN')
                else:
                    capacity_supervisor(retired_restart, installed_closed_observer_factory(c.directory,
                        runtime_root=runtime_root if b38_qa else None),
                                        expected_relay=None if b38_full else 200 if reopen_v2 else 503)
                    if after_verified_b38 is not None:
                        after_verified_b38(c, installed, config, Path(runtime_root), relay_id,
                                           generation, enrolled_parties, selection, image_digest, source)
                        if '--f8-qa-live' in sys.argv[1:]:
                            from f8_installed_qa import verify_live_issuer
                            verify_live_issuer(c, installed, identity, authority, b38_issuer['publicKey'],
                                Path(runtime_root), capacity_supervisor, b38_friendship_proof)
                if not (kill_f_v2 or kill_after_f_v2 or kill_after_closed_v2 or kill_twice_v2):
                    print('PASS EAR-24 exact retired runtime and second OPEN' if reopen_v2 else
                          'PASS EAR-24 prior installed OPEN retired before replacement; new Relay closed')

        if b38_full:
            # This disposable fixture has intentionally restored an older
            # independent Host head. Never use it for subsequent recovery tests.
            return

        # A lost P cannot qualify another Host launch. The exact stock Server
        # can still be started without the Host binding and serves Community.
        policy_file = c.directory / 'relay-deny-policy-v1.json'
        # The F8 callback has verified the same stopped image through protocol 8.
        # Keep that exact qualification when testing damaged policy separately.
        verified_protocol = 8 if after_verified_b38 is not None else 3
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                          {'compose': {image_digest: verified_protocol}, 'windows': {}}):
            for damaged in (b'corrupt policy', None):
                if damaged is None:
                    policy_file.unlink()
                else:
                    policy_file.write_bytes(damaged)
                try:
                    c.registered_relay_id(closed_launch=True)
                except ValueError as error:
                    assert 'deny policy' in str(error).lower(), str(error)
                else:
                    raise AssertionError('Damaged or missing deny policy qualified a Relay launch')
                c.runtime.start(installed, config)
                current = c.runtime.container(installed, config)
                assert not any(value.startswith('PAWTALK_RELAY_HOST_BINDING=') for value in current['Config']['Env'])
                assert all(item['Destination'] != runtime.RELAY_RUNTIME_MOUNT for item in current['Mounts'])
                assert c.runtime.healthy(installed, config, installed['identity']) == installed['identity']
                assert_community_http()
                assert client('verify', cutoverDigest=cutover_digest) is True
                c.runtime.stop(installed, config)
        print('PASS EAR-24 v3 ordinary Host socket and mounted UID; damaged/missing P leaves Community healthy, Relay closed')


def choose_room_port(*,exclude=(),ephemeral_range=None,candidates=None):
    """Keep the fixture's listeners outside Linux's outgoing source-port pool."""
    if ephemeral_range is None:
        ephemeral_range=tuple(map(int,Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()))
    low,high=ephemeral_range
    def eligible(port):
        return 10000<=port<=65532 and (port+3<low or port>high) and not any(port<=used<=port+3 for used in exclude)
    if candidates is None:
        pool=[port for port in range(10000,65533) if eligible(port)]
        candidates=random.SystemRandom().sample(pool,min(100,len(pool)))
    for port in candidates:
        if not eligible(port):continue
        try:
            preflight.check_ports(port)
            return port
        except ValueError:
            pass
    raise RuntimeError('No free room port group outside the ephemeral range')


def worker(root,repository,manifest_path):
    origin(repository)
    class CrashRuntime(ShortRuntime):
        def healthy(self,state,config,expected=None,timeout=20):
            if state['version'] == '0.9.3':
                os.kill(os.getpid(),signal.SIGKILL)
            return super().healthy(state,config,expected,timeout)
    c = controller.Controller(root)
    c.runtime = CrashRuntime(c.template)
    c.update_server(release.verify(Path(manifest_path).read_bytes(),'server',json.loads((c.etc/'trust.json').read_text())))


def main():
    if len(sys.argv)>1 and sys.argv[1] == '--crash-worker':
        worker(*sys.argv[2:])
        return
    if len(sys.argv)>1 and sys.argv[1] == '--install-worker':
        origin(sys.argv[2])
        raise SystemExit(cli.main(sys.argv[3:]))
    interactive = '--interactive-tui' in sys.argv[1:]
    if interactive and not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SystemExit('--interactive-tui needs a terminal (docker run -it)')
    source = Path(__file__).resolve().parents[3]
    prefix = 'pawtalk-ci-'+uuid.uuid4().hex[:12]
    ear23 = '--ear23-community-only' in sys.argv[1:]
    reconcile_v2 = '--ear24-v2-reconcile' in sys.argv[1:]
    kill_f_v2 = '--ear24-v2-host-kill' in sys.argv[1:]
    kill_after_f_v2 = '--ear24-v2-host-kill-after-f' in sys.argv[1:]
    kill_after_closed_v2 = '--ear24-v2-host-kill-after-closed' in sys.argv[1:]
    kill_twice_v2 = '--ear24-v2-host-kill-twice' in sys.argv[1:]
    changed_epoch_v2 = '--ear24-v2-changed-epoch' in sys.argv[1:]
    foreign_f_v2 = '--ear24-v2-foreign-f' in sys.argv[1:]
    b38_full_stock = '--b38-qa-compose-full-stock' in sys.argv[1:]
    b38_qa_full = '--b38-qa-compose-full' in sys.argv[1:] or b38_full_stock
    b38_stock_roster = '--b38-qa-compose-stock-roster' in sys.argv[1:] or b38_full_stock
    f8_live = '--f8-qa-live' in sys.argv[1:]
    f8_qa = '--f8-qa-compose' in sys.argv[1:] or f8_live
    if b38_full_stock and ('--b38-qa-compose-full' in sys.argv[1:] or
                           '--b38-qa-compose-stock-roster' in sys.argv[1:]):
        raise SystemExit('Choose exactly one B38 QA scenario')
    if '--b38-qa-compose-stock-roster' in sys.argv[1:] and b38_qa_full:
        raise SystemExit('Stock roster QA is a separate B38 baseline')
    if f8_qa and (b38_qa_full or reconcile_v2 or kill_f_v2 or kill_after_f_v2 or
                  kill_after_closed_v2 or kill_twice_v2 or changed_epoch_v2 or foreign_f_v2):
        raise SystemExit('F8 QA requires the standard B38 baseline')
    if f8_qa:
        from f8_installed_qa import after_verified_b38
    b38_qa_base = '--b38-qa-compose-base' in sys.argv[1:] or b38_qa_full or b38_stock_roster or f8_qa
    ear24_open = ('--ear24-v2-open' in sys.argv[1:] or
                  '--ear24-v2-reopen' in sys.argv[1:] or b38_qa_base or reconcile_v2 or kill_f_v2 or
                  kill_after_f_v2 or kill_after_closed_v2 or kill_twice_v2 or
                  changed_epoch_v2 or foreign_f_v2)
    reopen_v2 = ear24_open
    ear24 = '--ear24-v3-closed' in sys.argv[1:] or ear24_open
    exact_archive = None
    if '--ear24-exact-archive' in sys.argv[1:]:
        position = sys.argv.index('--ear24-exact-archive')
        if not ear24 or position + 1 >= len(sys.argv):
            raise SystemExit('--ear24-exact-archive requires --ear24-v3-closed and a path')
        exact_archive = Path(sys.argv[position + 1]).resolve(strict=True)
        if not exact_archive.is_file():
            raise SystemExit('Prepared OCI archive is not a file')
    base = prefix+'-source:relay' if ear23 or ear24 else os.environ.get('PAWTALK_COMPOSE_TEST_IMAGE','pawtalk-server:local')
    if exact_archive is None and (ear23 or ear24 or not subprocess.run(['docker','image','inspect',base],capture_output=True).returncode == 0):
        dockerfile = source/('tests/integration/b38-qa.Dockerfile' if b38_qa_base else
                             'apps/server/deploy/standalone.Dockerfile')
        tags = ['--build-arg', 'QA_TAGS=pawtalk_b38_qa,pawtalk_f8_issuer_qa'] if f8_live else []
        docker('build','-f',str(dockerfile),'-t',base,*tags,str(source))
    registry,project = prefix+'-registry',None
    fixture = ReleaseTests()
    fixture.setUp()
    with tempfile.TemporaryDirectory(prefix='pawtalk-compose-') as temporary:
        root = Path(temporary)
        c = controller.Controller(root/'host')
        c.runtime = ShortRuntime(c.template)
        try:
            with socket.socket() as free:
                free.bind(('127.0.0.1',0))
                port = free.getsockname()[1]
            docker('run','-d','--name',registry,'--label','io.pawtalk.test='+prefix,'--network','host',
                   '-e',f'REGISTRY_HTTP_ADDR=127.0.0.1:{port}','-e','REGISTRY_HTTP_DEBUG_ADDR=127.0.0.1:0','registry:3')
            # Docker returning a container ID does not mean its registry listener is ready.
            for attempt in range(100):
                try:
                    connection = http.client.HTTPConnection('127.0.0.1',port,timeout=1)
                    connection.request('GET','/v2/')
                    ready = connection.getresponse().status == 200
                    connection.close()
                    if ready: break
                except OSError:
                    pass
                time.sleep(0.1)
            else:
                logs = subprocess.run(['docker','logs','--tail','20',registry],capture_output=True,text=True,timeout=10)
                raise RuntimeError('Disposable test registry did not become ready\n'+logs.stdout+logs.stderr)
            repository = f'127.0.0.1:{port}/pawtalk-server'
            origin(repository)
            digests = []
            for version in (['0.9.0'] if exact_archive is not None else ['0.9.0','0.9.1','0.9.2','0.9.3']):
                tag = repository+':'+version
                if exact_archive is not None:
                    raw = subprocess.run(['skopeo', 'inspect', '--raw', 'oci-archive:'+str(exact_archive)],
                                         capture_output=True, check=True).stdout
                    expected = 'sha256:' + hashlib.sha256(raw).hexdigest()
                    subprocess.run(['skopeo', 'copy', '--all', '--preserve-digests',
                                    '--dest-tls-verify=false', 'oci-archive:'+str(exact_archive),
                                    'docker://'+tag], check=True, capture_output=True)
                    observed = subprocess.run(['skopeo', 'inspect', '--tls-verify=false', '--raw',
                                               'docker://'+tag], capture_output=True, check=True).stdout
                    if raw != observed:
                        raise AssertionError('Disposable registry changed prepared OCI index bytes')
                    docker('pull', repository+'@'+expected)
                    digests.append(expected)
                    print('PASS exact prepared OCI index installed by immutable digest', expected)
                    continue
                # A published multiarch index can reference platforms not pulled
                # locally. Materialize this runner's test image, reusing binaries
                # unchanged instead of retagging the remote index into our registry.
                definition = f'FROM {base}\nLABEL io.pawtalk.test.revision={version}\n'
                if version == '0.9.2':
                    definition += 'ENV PAWTALK_LIVEKIT_EXECUTABLE=/missing\nENTRYPOINT ["sh","-c","touch /data/failed-rollout; exec /pawtalk serve"]\n'
                docker('build','-t',tag,'-',input=definition.encode())
                docker('push',tag)
                values = json.loads(docker('image','inspect',tag))[0]['RepoDigests']
                digests.append(next(v.split('@')[1] for v in values if v.startswith(repository+'@')))
                docker('pull',repository+'@'+digests[-1])
            print('PASS disposable registry and four distinct real image digests')
            unowned = 'pawtalk-'+uuid.uuid4().hex[:12]
            docker('volume','create',unowned)
            try:
                try:
                    c.runtime.create_volume(dict(project=unowned,volume=unowned))
                    raise AssertionError('Unlabelled external volume was adopted')
                except ValueError:
                    pass
            finally:
                docker('volume','rm',unowned)
            print('PASS unowned/unlabelled Docker volume is rejected without adoption')

            def bundle(version):
                file = root/f'manager-{version}.tar.gz'
                with tarfile.open(file,'w:gz') as archive:
                    for name in sorted(bundles.FILES):
                        if name == 'manager/trust.json': data = json.dumps(fixture.keys).encode()
                        elif name == 'manager/VERSION': data = (version+'\n').encode()
                        else: data = bundle_source(name).read_bytes()
                        if name == 'manager/pawtalk_manager/release.py':
                            data = data.replace(b'IMAGE = "ghcr.io/ilyarusskikh/pawtalk-server"',('IMAGE = '+repr(repository)).encode())
                        item = tarfile.TarInfo(name)
                        item.size = len(data)
                        archive.addfile(item,io.BytesIO(data))
                signed = fixture.signed('manager',version=version,bundle=f'PawTalk.Manager.{version}.tar.gz',size=file.stat().st_size,sha256=hashlib.sha256(file.read_bytes()).hexdigest())
                manifest = root/f'manager-{version}.json'
                manifest.write_bytes(signed)
                return file,manifest

            initial_bundle,initial_manifest = bundle('0.1.0')
            def server_release(version,digest):
                return release.verify(fixture.signed(version=version,image=repository,digest=digest),'server',fixture.keys)
            server_manifest = root/'server.json'
            server_manifest.write_bytes(fixture.signed(version='0.9.0',image=repository,digest=digests[0]))
            trust = root/'trust.json'
            trust.write_text(json.dumps(fixture.keys))
            config_file = root/'config.env'
            # Choose after registry/image preparation: those operations create
            # outgoing connections and the registry itself owns a host port.
            room_port=choose_room_port(exclude=(port,))
            print(f'QA Server ports {room_port}..{room_port+3}; registry port {port}')
            write_config(config_file,{'PAWTALK_PUBLIC_IP':'127.0.0.1','PAWTALK_PORT':str(room_port)})
            command = ['--root',str(c.root),'--lang','en','--no-systemd','install','--config',str(config_file),
                       '--trust',str(trust),'--server-manifest',str(server_manifest),'--manager-manifest',str(initial_manifest),'--bundle',str(initial_bundle)]
            install = subprocess.run([sys.executable,__file__,'--install-worker',repository,*command],capture_output=True,text=True,timeout=180)
            # Installation can fail after creating the labelled room. Preserve
            # its ownership identity so finally still removes this test fixture.
            if c.state_file.exists():
                project = c.state()['project']
            assert install.returncode == 0,install.stderr
            if interactive:
                launcher = c.root/'opt/pawtalk-manager/launcher'
                entry = [sys.executable,str(launcher),'--root',str(c.root)]
                subprocess.run([*entry,'stop','--yes'],check=True)
                raise SystemExit(subprocess.run([*entry,'tui']).returncode)
            lines = install.stdout.splitlines()
            invitation = next(line for line in lines if line.startswith('pawtalk://'))
            fingerprint = invitation.split('#')[0].rsplit('/',1)[1]
            project = c.state()['project']
            container = c.runtime.container(c.state(),c.config())
            assert container['HostConfig']['NetworkMode'] == 'host'
            assert container['Config']['User'] == '65532:65532'
            assert invitation not in docker('logs',container['Id'])
            def native_client(mode):
                subprocess.run(['node',str(source/'apps/client/windows/tests/membership-host-client.cjs'),mode,str(root),invitation],check=True,timeout=45)
            native_client('join')
            assert c.runtime.initialized(c.state(),c.config()) is True
            assert c.runtime.invitation(c.state(),c.config()) is None
            once = subprocess.run(['docker','exec',container['Id'],'/pawtalk','serve','initial-admin'],capture_output=True)
            assert once.returncode != 0
            print('PASS signed offline install, non-root Compose, one-time first-admin admission and no invitation in logs')
            prepare_migration = '--protected-migration-prepare' in sys.argv[1:]
            if prepare_migration or '--protected-migration' in sys.argv[1:] or ear23 or ear24:
                if ear24:
                    def qa_compose_run(*args, **kwargs):
                        result = ordinary_run(*args, **kwargs)
                        command = args[0] if args else None
                        if (b38_qa_base and result.returncode and isinstance(command, list)
                                and command and Path(str(command[0])).name == 'docker'
                                and 'compose' in command[:8]):
                            lines = result.stderr.decode(errors='replace').splitlines()
                            reasons = [line[:300] for line in lines if any(word in line.lower()
                                for word in ('error response', 'invalid mount', 'failed', 'denied', 'not found'))]
                            print('B38 QA Compose failure: ' + ' | '.join(reasons[-4:]), file=sys.stderr)
                        return result
                    ordinary_run = subprocess.run
                    with patch.object(subprocess, 'run', qa_compose_run) if b38_qa_base else contextlib.nullcontext():
                        ear24_v3_closed(c, root/'client-keys.json', source, open_v2=ear24_open,
                                        reopen_v2=reopen_v2, reconcile_v2=reconcile_v2,
                                        kill_f_v2=kill_f_v2, kill_after_f_v2=kill_after_f_v2,
                                        kill_after_closed_v2=kill_after_closed_v2,
                                        kill_twice_v2=kill_twice_v2,
                                        changed_epoch_v2=changed_epoch_v2,
                                        foreign_f_v2=foreign_f_v2, b38_qa=b38_qa_base,
                                        b38_full=b38_qa_full, b38_stock_roster=b38_stock_roster,
                                        initial_device_max_bytes=(112846400 if f8_live else
                                                                  119650000 if f8_qa else None),
                                        after_verified_b38=after_verified_b38 if f8_qa else None)
                else:
                    with lock(c.directory/'operation.lock'):
                        if ear23:
                            ear23_community_only(c,root/'client-keys.json',source)
                        else:
                            protected_migration(c,root/'client-keys.json',source,cutover=not prepare_migration)
                if prepare_migration:
                    native_client('verify')
                    print('PASS real Compose: reentered maintenance after restart, rolled back explicitly to API 2 and reopened encrypted history')
                return

            assert 'Cancelled.' in terminal_menu(c.root,'1\n3\n\n0\n0\n')
            assert c.runtime.container(c.state(),c.config())['State']['Running']
            assert 'Stopped' in terminal_menu(c.root,'1\n3\ny\n\n0\n0\n')
            assert not c.runtime.container(c.state(),c.config())['State']['Running']
            assert 'Changes applied.' in terminal_menu(c.root,'1\n2\n\n0\n0\n')
            c.runtime.healthy(c.state(),c.config(),c.state()['identity'])
            print('PASS installed Manager launcher opens the TUI in a Linux PTY and controls Compose')

            def api(path,body=None,token=None,expected=200):
                connection = http.client.HTTPSConnection('127.0.0.1',room_port,context=ssl._create_unverified_context(),timeout=10)
                connection.connect()
                assert hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest() == fingerprint
                headers = {'Content-Type':'application/json'}
                if token: headers['Authorization'] = 'Bearer '+token
                connection.request('POST' if body is not None else 'GET',path,json.dumps(body) if body is not None else None,headers)
                response = connection.getresponse()
                data,status = response.read(),response.status
                connection.close()
                assert status == expected,(path,status,data)
                return json.loads(data)
            api('/api/v2/state',expected=401)
            api('/api/connect',{'nickname':'Legacy'},expected=426)
            def preserved():
                native_client('verify')
                assert c.runtime.identity(c.state(),c.config()) == c.state()['identity']
                assert api('/api/config')['e2eeRequired'] is True
                assert api('/api/config')['apiProtocolVersion'] == 2
            original = c.state()
            reinstall = subprocess.run([sys.executable,__file__,'--install-worker',repository,*command],capture_output=True,text=True,timeout=180)
            assert reinstall.returncode == 0,reinstall.stderr
            assert c.state() == original
            backup_output = terminal_menu(c.root,'5\n1\ny\n\n0\n0\n')
            created = re.search(r'^backup-[a-f0-9]{12}\r?$',backup_output,re.MULTILINE)
            assert created,backup_output
            checkpoint = created.group().rstrip('\r')
            c.snapshot(checkpoint)
            print('PASS idempotent reinstall and consistent SQLite backup from the TUI')
            update_manifest = root/'update-server.json'
            update_manifest.write_text(server_release('0.9.1',digests[1])['_signed'])
            assert 'Changes applied.' in terminal_menu(c.root,f'4\n3\n{update_manifest}\ny\n\n0\n0\n')
            assert c.state()['version'] == '0.9.1'
            preserved()
            assert c.configure({'PAWTALK_CHAT_MAX_MB':'64'})
            assert c.state()['version'] == '0.9.1'
            assert c.state()['image'].endswith(digests[1])
            print('PASS real Server rollout preserves TLS, membership, encrypted SQLite; configure retains installed digest')
            try:
                c.update_server(server_release('0.9.2',digests[2]))
                raise AssertionError('Unhealthy rollout was accepted')
            except RuntimeError as error:
                assert 'restored and verified' in str(error)
            preserved()
            container = c.runtime.container(c.state(),c.config())['Id']
            assert subprocess.run(['docker','exec',container,'test','-e','/data/failed-rollout'],capture_output=True).returncode != 0
            print('PASS unhealthy image rollback restores the data/image pair, not just the image')
            crash_manifest = root/'crash-server.json'
            crash_manifest.write_text(server_release('0.9.3',digests[3])['_signed'])
            process = subprocess.run([sys.executable,__file__,'--crash-worker',str(c.root),repository,str(crash_manifest)],capture_output=True,timeout=120)
            assert process.returncode == -signal.SIGKILL
            assert c.journal.exists()
            assert c.recover()
            preserved()
            print('PASS actual controller SIGKILL and durable crash-journal recovery')
            next_bundle,next_manifest = bundle('0.1.1')
            manifest = release.verify(next_manifest.read_bytes(),'manager',fixture.keys)
            old_id = c.runtime.container(c.state(),c.config())['Id']
            assert bundles.activate(c,manifest,fixture.keys,next_bundle,no_systemd=True)
            assert c.runtime.container(c.state(),c.config())['Id'] == old_id
            assert c.state()['version'] == '0.9.1' and c.state()['managerVersion'] == '0.1.1'
            print('PASS Manager-only self-update has no Server restart or digest change')
            launcher = c.root/'opt/pawtalk-manager/launcher'
            listed = subprocess.check_output([sys.executable,str(launcher),'--root',str(c.root),'backup','list','--json'])
            choices = [entry['name'] for entry in json.loads(listed)]
            choice = choices.index(checkpoint)+1
            before_restore = c.state()
            assert 'Cancelled.' in terminal_menu(c.root,f'5\n2\n{choice}\nn\n0\n0\n')
            assert c.state() == before_restore
            assert 'Changes applied.' in terminal_menu(c.root,f'5\n2\n{choice}\ny\n\n0\n0\n')
            assert c.state()['version'] == '0.9.0' and c.state()['managerVersion'] == '0.1.1'
            preserved()
            print('PASS TUI backup selection, cancellation and restore with membership/encrypted-history/TLS verification')
            fresh = controller.Controller(root/'fresh-host')
            fresh.runtime = ShortRuntime(fresh.template)
            shutil = __import__('shutil')
            shutil.copytree(c.backups/checkpoint,fresh.backups/checkpoint)

            assert 'Changes applied.' in terminal_menu(c.root,'4\n4\n1\n\n0\n0\n')
            assert c.config()['PAWTALK_SERVER_AUTO_UPDATE'] == 'true' and c.config()['PAWTALK_MANAGER_AUTO_UPDATE'] == 'false'
            assert 'Changes applied.' in terminal_menu(c.root,'3\n2\n96\ny\n\n0\n0\n')
            assert c.config()['PAWTALK_CHAT_MAX_MB'] == '96'
            assert 'already initialized' in terminal_menu(c.root,'1\n4\n\n0\n0\n')
            extra = re.search(r'^backup-[a-f0-9]{12}\r?$',terminal_menu(c.root,'5\n1\ny\n\n0\n0\n'),re.MULTILINE)
            assert extra
            extra = extra.group().rstrip('\r')
            listed = subprocess.check_output([sys.executable,str(launcher),'--root',str(c.root),'backup','list','--json'])
            choice = [entry['name'] for entry in json.loads(listed)].index(extra)+1
            assert 'Changes applied.' in terminal_menu(c.root,f'5\n3\n{choice}\ny\n\n0\n0\n')
            assert not (c.backups/extra).exists()
            print('PASS TUI history, independent update preferences, initialized admission and backup removal')

            original_info = c.runtime.command(c.state(),c.config(),'info').decode().strip()
            original_status = c.runtime.command(c.state(),c.config(),'status')
            new_port = choose_room_port(exclude=range(room_port,room_port+4))
            port_result = terminal_menu(c.root,f'2\n2\n\n{new_port}\ny\n\n0\n0\n')
            assert 'Changes applied.' in port_result,port_result
            port_info = c.runtime.command(c.state(),c.config(),'info').decode().strip()
            assert port_info == f'pawtalk://127.0.0.1:{new_port}/{original_info.rsplit("/",1)[1]}'
            address_result = terminal_menu(c.root,'2\n2\n127.0.0.2\n\ny\n\n0\n0\n')
            assert 'Changes applied.' in address_result,address_result
            address_info = c.runtime.command(c.state(),c.config(),'info').decode().strip()
            assert address_info.startswith(f'pawtalk://127.0.0.2:{new_port}/')
            assert address_info.rsplit('/',1)[1] != port_info.rsplit('/',1)[1]
            assert json.loads(c.runtime.command(c.state(),c.config(),'status')) == json.loads(original_status)
            assert c.runtime.identity(c.state(),c.config()) == c.state()['identity']
            print('PASS TUI port change preserves TLS and address change preserves initialized room identity with a new certificate')

            c.runtime.stop(c.state(),c.config())
            c.runtime.compose(c.state(),c.config(),'down')
            restored = subprocess.run([sys.executable,__file__,'--install-worker',repository,'--root',str(fresh.root),'--no-systemd','backup','restore',checkpoint,'--trust',str(trust),'--yes'],capture_output=True,text=True,timeout=180)
            assert restored.returncode == 0,restored.stderr
            c = fresh
            # Reauthenticate from the same synthetic device after fresh-host restore.
            preserved()
            print('PASS restore onto a fresh host directory with a new volume')
        finally:
            if project:
                try: c.runtime.compose(c.state(),c.config(),'down')
                except Exception: pass
                volumes = docker('volume','ls','-q','--filter','label=io.pawtalk.project='+project).splitlines()
                for volume in volumes:
                    info = json.loads(docker('volume','inspect',volume))[0]
                    if info.get('Labels',{}).get('io.pawtalk.project') == project:
                        docker('volume','rm',volume)
            docker('rm','-fv',registry)
            fixture.tearDown()


if __name__ == '__main__': main()
