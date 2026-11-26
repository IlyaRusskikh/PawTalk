"""Compose adapter. Only the recorded PawTalk project/labelled volume is managed."""
import hashlib
import json
import os
import re
import select
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from .release import (DIGEST, IMAGE, read_relay_recovery_floor, require_compatible_relay_server,
                      require_relay_recovery_artifact)


def run(args, *, input=None, stdin=None, timeout=180, output=None):
    result = subprocess.run(args,input=input,stdin=stdin,stdout=output or subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if result.returncode:
        # Docker output can include room credentials/config; keep it out of ordinary logs.
        raise RuntimeError(f'{args[0]} {args[1]} failed (exit {result.returncode}); run pawtalkctl doctor')
    return result.stdout


def protected_host_identity(protected, command):
    command('protected-healthcheck',protected['cutoverDigest'])
    address = command('info').decode().strip()
    server_id = protected['serverId']
    if not re.fullmatch(r'pawtalk://[^/\s]+/[a-f0-9]{64}',address) or not re.fullmatch(r'[a-f0-9]{32}',server_id):
        raise ValueError('Invalid protected room identity')
    return hashlib.sha256(('pawtalk-host-v2\n'+address+'\n'+server_id).encode()).hexdigest()


RELAY_RUNTIME_MOUNT = '/run/pawtalk/relay-authority'
_RELAY_SERVER_ID = 65532
_RELAY_BINDING_PATTERNS = {
    'project': r'pawtalk-[a-f0-9]{12}', 'relayId': r'[a-f0-9]{64}',
    'generation': r'[a-f0-9]{64}', 'runtimeId': r'[a-f0-9]{32}',
}


def _relay_runtime_directory(run_directory):
    path = Path(run_directory)
    if (not path.is_absolute() or '..' in path.parts or '$' in str(path)
            or not re.fullmatch(r'authority-[a-f0-9]{32}', path.name)):
        raise ValueError('Invalid Relay runtime directory')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent_fd = os.open(path.parent, flags)
    try:
        parent = os.fstat(parent_fd)
        if parent.st_uid != 0 or stat.S_IMODE(parent.st_mode) != 0o700:
            raise ValueError('Relay runtime parent must be private to root')
        run_fd = os.open(path.name, flags, dir_fd=parent_fd)
        try:
            directory = os.fstat(run_fd)
            if (directory.st_uid, directory.st_gid, stat.S_IMODE(directory.st_mode)) != (0, _RELAY_SERVER_ID, 0o750):
                raise ValueError('Invalid Relay runtime directory ownership or permissions')
            if set(os.listdir(run_fd)) != {'authority.sock', 'runtime.key'}:
                raise ValueError('Invalid Relay runtime directory contents')
            key = os.stat('runtime.key', dir_fd=run_fd, follow_symlinks=False)
            authority = os.stat('authority.sock', dir_fd=run_fd, follow_symlinks=False)
            if (not stat.S_ISREG(key.st_mode) or key.st_size != 32
                    or (key.st_uid, key.st_gid, stat.S_IMODE(key.st_mode)) != (0, _RELAY_SERVER_ID, 0o640)
                    or not stat.S_ISSOCK(authority.st_mode)
                    or (authority.st_uid, authority.st_gid, stat.S_IMODE(authority.st_mode)) != (0, _RELAY_SERVER_ID, 0o660)):
                raise ValueError('Invalid Relay runtime socket or credential metadata')
        finally:
            os.close(run_fd)
    finally:
        os.close(parent_fd)
    return path


class RelayRuntimeProcess:
    """Kernel reference to one Server launch. Only the owning host loop closes it."""

    def __init__(self, pid):
        if type(pid) is not int or not 1 < pid < 2**31:
            raise ValueError('Invalid Relay Server process')
        if sys.platform != 'linux' or not hasattr(os, 'pidfd_open'):
            raise ValueError('Kernel process fencing is unavailable for Relay')
        self._fd = os.pidfd_open(pid)
        self._peer = (pid, _RELAY_SERVER_ID, _RELAY_SERVER_ID)

    @property
    def peer(self):
        return self._peer

    def fileno(self):
        if self._fd is None:
            raise ValueError('Relay Server process reference is closed')
        return self._fd

    def require_live(self):
        poller = select.poll()
        poller.register(self.fileno(), select.POLLIN)
        if poller.poll(0):
            raise ValueError('Relay Server process exited')

    def close(self):
        fd = self._fd
        if fd is not None:
            self._fd = None
            os.close(fd)


def _relay_compose_epoch(info, image_id, run_directory):
    state = info.get('State') or {}
    config = info.get('Config') or {}
    host = info.get('HostConfig') or {}
    container_id = info.get('Id')
    pid = state.get('Pid')
    started_at = state.get('StartedAt')
    mounts = [entry for entry in info.get('Mounts') or [] if entry.get('Destination') == RELAY_RUNTIME_MOUNT]
    if (not isinstance(container_id, str) or not re.fullmatch(r'[a-f0-9]{64}', container_id)
            or info.get('Image') != image_id or info.get('Path') != '/pawtalk' or info.get('Args') != ['serve']
            or config.get('User') != f'{_RELAY_SERVER_ID}:{_RELAY_SERVER_ID}'
            or host.get('PidMode') != '' or host.get('UsernsMode') != ''
            or host.get('Init') not in (None, False) or host.get('Privileged') is not False
            or host.get('ReadonlyRootfs') is not True or state.get('Running') is not True
            or state.get('Restarting') is not False or state.get('Paused') is not False
            or type(pid) is not int or not 1 < pid < 2**31
            or not isinstance(started_at, str) or not started_at or started_at.startswith('0001-')
            or len(mounts) != 1 or mounts[0].get('Type') != 'bind'
            or mounts[0].get('RW') is not False or mounts[0].get('Source') != str(run_directory)):
        raise ValueError('Relay Server does not match the managed Compose launch')
    return (container_id, pid, started_at)


def _require_relay_compose_process(pid, container_id):
    # The Docker snapshot cannot prove that a recycled host PID still names a
    # process in the exact container. Verify that OS evidence while the original
    # descriptor is held and fail closed on a missing/unmapped identity.
    process = Path('/proc') / str(pid)
    names = {'NSpid', 'Uid', 'Gid', 'NoNewPrivs', 'CapPrm', 'CapEff', 'CapBnd'}
    status = {}
    for line in (process / 'status').read_text(encoding='ascii').splitlines():
        name, sep, value = line.partition(':')
        if sep and name in names:
            status[name] = value.split()
    namespaces = status.get('NSpid', [])
    ids = [str(_RELAY_SERVER_ID)] * 4
    if (len(namespaces) < 2 or namespaces[0] != str(pid) or namespaces[-1] != '1'
            or status.get('Uid') != ids or status.get('Gid') != ids):
        raise ValueError('Relay Server has an unexpected host process identity')
    if (status.get('NoNewPrivs') != ['1']
            or any(status.get(name) != ['0000000000000000'] for name in ('CapPrm', 'CapEff', 'CapBnd'))):
        raise ValueError('Relay Server process is missing required privilege restrictions')
    groups = set()
    for line in (process / 'cgroup').read_text(encoding='utf-8').splitlines():
        parts = line.split(':', 2)
        if len(parts) == 3:
            groups.update(parts[2].split('/'))
    if container_id not in groups and f'docker-{container_id}.scope' not in groups:
        raise ValueError('Relay Server process is outside the managed container')


class Runtime:
    def __init__(self, template, control=None):
        self.template = Path(template)
        self.control = control

    def command(self, state, config, *args):
        container = self.container(state, config)['Id']
        return run(['docker', 'exec', container, '/pawtalk', 'serve', *args])

    def relay_genesis_plan(self, state, config, relay_id, generation, operation):
        """Read the genesis plan from the exact qualified running Server container."""
        if sys.platform != 'linux' or os.geteuid() != 0 or self.control is None:
            raise ValueError('Relay genesis planning requires the local host Manager')
        if any(not isinstance(value, str) or not re.fullmatch(r'[a-f0-9]{64}', value)
               for value in (relay_id, generation, operation)):
            raise ValueError('Invalid Relay genesis identity or operation')
        image = self.pinned_image(state)
        qualification = {'schema': 1, 'project': state['project'], 'minimumProtocol': 2}
        require_relay_recovery_artifact(qualification, state, windows=False)
        self.check_volume(state)
        image_id = run(['docker', 'image', 'inspect', '--format', '{{.Id}}', image]).decode().strip()
        if not DIGEST.fullmatch(image_id):
            raise ValueError('Unverified Relay Server image')
        info = self.container(state, config)
        container_id = info.get('Id')
        current = info.get('State') or {}
        data = [entry for entry in info.get('Mounts') or [] if entry.get('Destination') == '/data']
        if (not isinstance(container_id, str) or not re.fullmatch(r'[a-f0-9]{64}', container_id)
                or info.get('Image') != image_id or current.get('Running') is not True
                or current.get('Restarting') is not False or current.get('Paused') is not False
                or len(data) != 1 or data[0].get('Type') != 'volume' or data[0].get('Name') != state['volume']):
            raise ValueError('Running Server does not match the qualified managed image and volume')
        return run(['docker', 'exec', container_id, '/pawtalk', 'serve', 'relay-genesis-plan', relay_id, generation, operation])

    def migration_command(self,state,config,*args,archive=None):
        self.check_volume(state)
        volume = 'type=volume,source='+state['volume']+',target=/data'
        activate = len(args) == 2 and args[0] == 'migration-activate' and re.fullmatch(r'[a-f0-9]{64}',args[1])
        if archive is None and not activate:
            volume += ',readonly'
        return run(['docker','run','--rm','-i','--pull=never','--network','none','--read-only',
                    '--user','65532:65532','--cap-drop','ALL','--security-opt','no-new-privileges:true',
                    '--mount',volume,'--entrypoint','/pawtalk',self.pinned_image(state),'serve',*args],
                   stdin=archive if archive is not None else subprocess.DEVNULL,timeout=600)

    def initialized(self, state, config):
        if state.get('protectedRuntime'):
            self.identity(state,config)
            return True
        from .admission import status
        return status(lambda *args: self.command(state, config, *args))

    def invitation(self, state, config):
        from .admission import initial_invitation
        return initial_invitation(lambda *args: self.command(state, config, *args))

    def names(self,state):
        if not isinstance(state.get('project'),str) or not isinstance(state.get('volume'),str) or not re.fullmatch(r'pawtalk-[a-f0-9]{12}',state['project']) or not re.fullmatch(r'pawtalk-[a-f0-9]{12}(?:-restore-[a-f0-9]{12})?',state['volume']):
            raise ValueError('Unsafe managed project/volume')

    def compose(self, state, config, *args, _override=None):
        image = self.pinned_image(state)
        if self.control is not None and args[0] in ('up', 'start', 'restart'):
            fenced = require_compatible_relay_server(self.control, state, windows=False)
            if fenced and args[0] != 'up':
                # Compose starts or restarts an existing container regardless
                # of the digest selected in the desired room configuration.
                installed = self.container(state, config).get('Image')
                expected = run(['docker','image','inspect','--format','{{.Id}}',image]).decode().strip()
                if not DIGEST.fullmatch(expected) or installed != expected:
                    raise ValueError('Existing Server container does not match the qualified image')
        # Config travels only through the child environment; never execute/source it.
        env = {'PATH':os.environ.get('PATH','/usr/bin:/bin'), 'HOME':os.environ.get('HOME','/root'),
               **config,'PAWTALK_IMAGE':image,'PAWTALK_DATA_VOLUME':state['volume']}
        command = ['docker','compose','--project-name',state['project'],'--file',str(self.template)]
        options = {'env': env, 'capture_output': True, 'timeout': 180}
        if _override is not None:
            command.extend(('--file', '-'))
            options['input'] = _override
        command.extend(('--env-file', '/dev/null', *args))
        try:
            p = subprocess.run(command, **options)
        except subprocess.TimeoutExpired:
            if _override is None:
                raise
            raise RuntimeError('Compose Relay launch timed out; run pawtalkctl doctor') from None
        if p.returncode:
            raise RuntimeError('Compose command failed: '+args[0]+'; run pawtalkctl doctor')
        return p.stdout

    def pinned_image(self,state):
        self.names(state)
        image = state['image']
        if not image.startswith(IMAGE+'@') or not DIGEST.fullmatch(image[len(IMAGE)+1:]):
            raise ValueError('Runtime requires a pinned PawTalk Server digest')
        return image

    def container(self,state,config):
        ids = self.compose(state,config,'ps','-a','-q','server').decode().split()
        if len(ids) != 1 or not re.fullmatch(r'[a-f0-9]{12,64}',ids[0]):
            raise ValueError('Expected exactly one managed room container')
        info = json.loads(run(['docker','inspect',ids[0]]))[0]
        labels = info['Config'].get('Labels',{})
        if labels.get('io.pawtalk.managed') != 'compose-v1' or labels.get('com.docker.compose.project') != state['project']:
            raise ValueError('Container ownership mismatch')
        return info

    @contextmanager
    def relay_process(self, state, config, run_directory):
        """Hold a qualified one-launch Compose process reference for Relay."""
        if sys.platform != 'linux' or os.geteuid() != 0 or self.control is None:
            raise ValueError('Relay process binding requires the local host Manager')
        run_directory = Path(run_directory)
        if not run_directory.is_absolute() or not require_compatible_relay_server(self.control, state, windows=False):
            raise ValueError('Missing verified Relay Compose launch')
        image = self.pinned_image(state)
        image_id = run(['docker', 'image', 'inspect', '--format', '{{.Id}}', image]).decode().strip()
        if not DIGEST.fullmatch(image_id):
            raise ValueError('Unverified Relay Server image')
        epoch = _relay_compose_epoch(self.container(state, config), image_id, run_directory)
        container_id, pid, _ = epoch
        process = RelayRuntimeProcess(pid)
        try:
            process.require_live()
            _require_relay_compose_process(pid, container_id)
            if _relay_compose_epoch(self.container(state, config), image_id, run_directory) != epoch:
                raise ValueError('Relay Server process changed during attachment')
            process.require_live()
            yield process
        finally:
            process.close()

    def create_volume(self,state):
        self.names(state)
        # Never adopt an existing arbitrary volume, even if it has a similar name.
        existing = subprocess.run(['docker','volume','inspect',state['volume']],capture_output=True)
        if existing.returncode == 0:
            info = json.loads(existing.stdout)[0]
            if (info.get('Labels') or {}).get('io.pawtalk.project') != state['project']:
                raise ValueError('Refusing to adopt an unowned Docker volume')
        else:
            # Inspect failure can mean unavailable Docker, not just an absent volume.
            run(['docker','info','--format','{{.OSType}}'])
            run(['docker','volume','create','--label','io.pawtalk.project='+state['project'],state['volume']])

    def check_volume(self,state):
        self.names(state)
        info = json.loads(run(['docker','volume','inspect',state['volume']]))[0]
        if (info.get('Labels') or {}).get('io.pawtalk.project') != state['project']:
            raise ValueError('Volume ownership mismatch')

    def pull(self,state):
        run(['docker','pull',state['image']],timeout=600)
        # Pulling and running the signed digest binds the exact registry object.
        run(['docker','image','inspect',state['image']])

    def verify_image(self,state):
        run(['docker','image','inspect',state['image']])

    def _check_managed_start(self, state, config):
        self.check_volume(state)
        if self.compose(state,config,'ps','-a','-q','server').strip():
            self.container(state,config) # Refuse replacing an unowned service.

    def start(self,state,config):
        self._check_managed_start(state, config)
        self.compose(state,config,'up','-d','--no-deps','server')

    def start_relay(self, state, config, run_directory, binding, *, genesis_operation=None):
        """Recreate the managed Server with one host-owned Relay runtime mount."""
        if sys.platform != 'linux' or os.geteuid() != 0 or self.control is None:
            raise ValueError('Relay Compose launch requires the local host Manager')
        self.pinned_image(state)
        if (type(binding) is not dict or binding.keys() != _RELAY_BINDING_PATTERNS.keys()
                or any(not isinstance(binding[field], str) or not re.fullmatch(pattern, binding[field])
                       for field, pattern in _RELAY_BINDING_PATTERNS.items())
                or binding['project'] != state['project']):
            raise ValueError('Invalid Relay Compose binding')
        floor = read_relay_recovery_floor(self.control)
        if floor is None or floor['schema'] != 2 or floor['authority'].get('generation') != binding['generation']:
            raise ValueError('Missing matching Relay recovery authority')
        require_relay_recovery_artifact(floor, state, windows=False)
        authority = floor['authority']
        if 'relayId' in authority and authority['relayId'] != binding['relayId']:
            raise ValueError('Relay Compose identity does not match the registered authority')
        if genesis_operation is not None:
            committed = authority.get('committed')
            if (not isinstance(genesis_operation, str) or not re.fullmatch(r'[a-f0-9]{64}', genesis_operation)
                    or authority.keys() - {'relayId'} != {'generation', 'committed', 'pending', 'genesisAvailable'}
                    or authority['genesisAvailable'] is not True or authority['pending'] is not None
                    or not isinstance(committed, dict) or committed.keys() != {'revision', 'operation', 'digest'}
                    or type(committed['revision']) is not int or committed['revision'] != 1
                    or committed['operation'] != genesis_operation or not isinstance(committed['digest'], str)
                    or not re.fullmatch(r'[a-f0-9]{64}', committed['digest'])):
                raise ValueError('Relay genesis operation does not match the committed host authority')
        path = _relay_runtime_directory(run_directory)
        binding_json = json.dumps({field: binding[field] for field in _RELAY_BINDING_PATTERNS}, separators=(',', ':'))
        environment = {'PAWTALK_RELAY_HOST_BINDING': binding_json}
        if genesis_operation is not None:
            environment['PAWTALK_RELAY_GENESIS_OPERATION'] = genesis_operation
        # The trusted supervisor has already validated the fresh directory.
        # On subsequent Docker restarts the bind source may be recreated empty
        # after /run is cleared. Server can then start Community without Relay.
        override = {'services': {'server': {
            'environment': environment,
            'volumes': [{'type': 'bind', 'source': str(path), 'target': RELAY_RUNTIME_MOUNT,
                         'read_only': True, 'bind': {'create_host_path': True}}],
        }}}
        self._check_managed_start(state, config)
        self.compose(state, config, 'up', '-d', '--no-deps', '--force-recreate', 'server',
                     _override=json.dumps(override, separators=(',', ':')).encode('utf-8'))
        return self.container(state, config)

    def project_exists(self,state,config):
        if not re.fullmatch(r'pawtalk-[a-f0-9]{12}',state['project']):
            raise ValueError('Unsafe project name')
        return bool(run(['docker','ps','-a','-q','--filter','label=com.docker.compose.project='+state['project']]).strip())

    def data_size(self,state):
        self.check_volume(state)
        size = run(['docker','run','--rm','--network','none','--read-only','--user','65532:65532','--cap-drop','ALL',
                    '--security-opt','no-new-privileges:true','--mount','type=volume,source='+state['volume']+',target=/data,readonly',
                    '--entrypoint','du',state['image'],'-sk','/data'])
        return int(size.split()[0])*1024

    def stop(self,state,config):
        self.container(state,config)
        self.compose(state,config,'stop','-t','20','server')

    def identity_parts(self,command):
        from .admission import inspect_status
        raw = command('info').decode().strip()
        if not re.fullmatch(r'pawtalk://[^/\s]+/[a-f0-9]{64}',raw):
            raise ValueError('Invalid room identity')
        status = inspect_status(command)
        if status is None:
            raise ValueError('Server does not support API 2 host status')
        return raw,status['serverId']

    def identity_digest(self,address,server_id):
        return hashlib.sha256(('pawtalk-host-v2\n'+address+'\n'+server_id).encode()).hexdigest()

    def identity(self,state,config):
        protected = state.get('protectedRuntime')
        if protected is not None:
            return protected_host_identity(protected,lambda *args: self.command(state,config,*args))
        return self.identity_digest(*self.identity_parts(lambda action: self.command(state,config,action)))

    def reconfigure_network(self,state,old,new):
        from .preflight import check_ports

        if old['PAWTALK_PORT'] != new['PAWTALK_PORT']:
            check_ports(int(new['PAWTALK_PORT']))
        self.check_volume(state)
        image = self.pinned_image(state)

        def offline(config,action):
            return run(['docker','run','--rm','--network','none','--read-only','--user','65532:65532',
                        '--cap-drop','ALL','--security-opt','no-new-privileges:true',
                        '--mount','type=volume,source='+state['volume']+',target=/data',
                        '--env','PAWTALK_PUBLIC_IP='+config['PAWTALK_PUBLIC_IP'],
                        '--env','PAWTALK_PORT='+config['PAWTALK_PORT'],
                        '--entrypoint','/pawtalk',image,'serve',action])

        previous,server_id = self.identity_parts(lambda action: offline(old,action))
        if self.identity_digest(previous,server_id) != state['identity']:
            raise ValueError('Existing TLS/invitation identity changed')
        rebind = old['PAWTALK_PUBLIC_IP'] != new['PAWTALK_PUBLIC_IP']
        if rebind:
            offline(new,'rebind')
        address,current_id = self.identity_parts(lambda action: offline(new,action))
        endpoint,fingerprint = address.rsplit('/',1)
        if (endpoint != f'pawtalk://{new["PAWTALK_PUBLIC_IP"]}:{int(new["PAWTALK_PORT"])}'
                or current_id != server_id or (fingerprint == previous.rsplit('/',1)[1]) == rebind):
            raise ValueError('Unexpected TLS or room identity after network change')
        return self.identity_digest(address,server_id)

    def healthy(self,state,config,expected=None,timeout=90):
        deadline = time.monotonic()+timeout
        while time.monotonic()<deadline:
            try:
                info = self.container(state,config)
                if info['State'].get('Health',{}).get('Status') == 'healthy':
                    run(['docker','exec',info['Id'],'/pawtalk','serve','healthcheck'])
                    identity = self.identity(state,config)
                    if expected is not None and identity != expected:
                        raise ValueError('TLS/invitation identity changed')
                    return identity
            except RuntimeError:
                pass
            time.sleep(1)
        raise RuntimeError('Room health verification timed out')

    def export(self,state,destination):
        self.check_volume(state)
        with open(destination,'xb') as stream:
            run(['docker','run','--rm','--network','none','--read-only','--user','65532:65532','--cap-drop','ALL',
                 '--security-opt','no-new-privileges:true','--mount','type=volume,source='+state['volume']+',target=/data,readonly',
                 '--entrypoint','tar',state['image'],'-C','/data','-cf','-','.'],output=stream,timeout=600)
            import os
            stream.flush()
            os.fsync(stream.fileno())

    def import_backup(self,state,source):
        self.create_volume(state)
        # Destination is a newly generated volume; the damaged/original volume survives.
        with open(source,'rb') as stream:
            p = subprocess.run(['docker','run','--rm','-i','--network','none','--read-only','--user','65532:65532','--cap-drop','ALL',
                 '--security-opt','no-new-privileges:true','--mount','type=volume,source='+state['volume']+',target=/data',
                 '--entrypoint','tar',state['image'],'-C','/data','--no-same-owner','-xf','-'],stdin=stream,capture_output=True,timeout=600)
            if p.returncode:
                raise RuntimeError('Restore extraction failed; original room data retained')
