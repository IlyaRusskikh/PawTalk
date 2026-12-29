"""Windows service/filesystem adapter for the shared durable Controller."""
import hashlib
import json
import ntpath
import os
import re
import shutil
import stat
import subprocess
import tarfile
import time
import zipfile
import xml.etree.ElementTree as ET
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path
from .config import atomic, save, source_file, validate
from .platforms import host, admin, protect, secure
from .release import (
    REPO, _read_relay_file, _read_relay_record, fetch, read_relay_installation, read_relay_recovery_floor,
    require_compatible_relay_server, require_relay_community_artifact, require_relay_recovery_artifact,
)


SERVER_FILES={'pawtalk-server.exe','livekit-server.exe','LICENSE','THIRD_PARTY_NOTICES.md','GO-LICENSE','LIVEKIT-LICENSE','GO-DEPENDENCIES-LICENSE'}


class WindowsBackupCheckpointError(ValueError):
    def __init__(self, status):
        self.status = status
        super().__init__('Managed Windows Relay backup requires a verified application checkpoint'
                         if status == 'checkpoint-required' else 'Cannot verify Windows Relay enrollment before backup')


def inspect_server_package(controller,file):
    """Stage immutable bytes before asking the user to approve executable code."""
    import io
    from . import release
    file=Path(file)
    if not file.is_file() or file.stat().st_size>256*1024*1024: raise ValueError('Invalid Server package')
    with file.open('rb') as stream: raw=stream.read(256*1024*1024+1)
    if len(raw)>256*1024*1024: raise ValueError('Server package too large')
    signed=None
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names=archive.namelist()
        if 'package.json' in names:
            if len(names)!=len(set(names)) or set(names) not in ({'package.json','server.zip'},{'package.json','server.zip','server-manifest.json'}): raise ValueError('Invalid Server package contents')
            if archive.getinfo('package.json').file_size>16384 or archive.getinfo('server.zip').file_size>256*1024*1024: raise ValueError('Server package too large')
            meta=json.loads(archive.read('package.json'))
            if meta.get('format')!='pawtalk-server-package-v1' or meta.get('apiProtocol')!=2 or meta.get('dataSchema')!=2: raise ValueError('Unsupported Server package')
            version=meta['version']; raw=archive.read('server.zip')
            if hashlib.sha256(raw).hexdigest()!=meta['sha256']: raise ValueError('Server package checksum mismatch')
            if 'server-manifest.json' in names:
                if archive.getinfo('server-manifest.json').file_size>16384: raise ValueError('Manifest too large')
                signed=archive.read('server-manifest.json')
        else:
            match=re.fullmatch(r'PawTalk\.Server\.(.+)\.windows-x64\.zip',file.name)
            if not match: raise ValueError('Use a PawTalk Server package or named Windows Server archive')
            version=match[1]
            companion=file.with_name('server-manifest.json')
            if companion.exists():
                if companion.stat().st_size>16384: raise ValueError('Manifest too large')
                signed=companion.read_bytes()
    release.semver(version)
    digest=hashlib.sha256(raw).hexdigest()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries=archive.infolist()
        if len(entries)!=len(SERVER_FILES) or {e.filename for e in entries}!=SERVER_FILES or sum(e.file_size for e in entries)>512*1024*1024: raise ValueError('Invalid Server archive contents')
        for entry in entries:
            if entry.is_dir() or (entry.external_attr>>16)&0o170000==0o120000: raise ValueError('Unsafe Server archive entry')
            # CRC/decompression validation does not execute the selected programs.
            with archive.open(entry) as stream:
                while stream.read(1024*1024): pass
    artifact=dict(name=f'PawTalk.Server.{version}.windows-x64.zip',size=len(raw),sha256=digest)
    if signed is not None:
        keys=json.loads((controller.etc/'trust.json').read_text())
        manifest=release.verify(signed,'server',keys)
        if manifest['version']!=version or manifest.get('windows')!=artifact: raise ValueError('Server package does not match signed manifest')
    else:
        manifest=dict(version=version,dataSchema=2,apiProtocol=2,digest='sha256:'+digest,windows=artifact,_signed='',_local=True)
    directory=controller.directory/'packages'
    directory.mkdir(parents=True,exist_ok=True);secure(directory)
    atomic(directory/(digest+'.zip'),raw)
    save(directory/(digest+'.json'),manifest)
    return dict(id=digest,version=version,sha256=digest,verified=signed is not None,size=len(raw))


def install_server_package(controller,identifier):
    if not isinstance(identifier,str) or not re.fullmatch(r'[a-f0-9]{64}',identifier): raise ValueError('Invalid Server package identifier')
    directory=controller.directory/'packages'
    manifest=json.loads((directory/(identifier+'.json')).read_text())
    archive=directory/(identifier+'.zip')
    if manifest['windows']['sha256']!=identifier or hashlib.sha256(archive.read_bytes()).hexdigest()!=identifier: raise ValueError('Staged Server package changed')
    if manifest.get('_local') is not True:
        from .release import verify
        manifest=verify(manifest['_signed'],'server',json.loads((controller.etc/'trust.json').read_text()))
        if manifest['windows']['sha256']!=identifier: raise ValueError('Signed package changed')
    previous=getattr(controller.runtime,'server_bundle',None)
    controller.runtime.server_bundle=archive
    try:
        changed=controller.update_server(manifest,local=manifest.get('_local') is True)
        if manifest.get('_local') is True:
            controller.configure({'PAWTALK_SERVER_AUTO_UPDATE':'false'})
        return changed
    finally:
        controller.runtime.server_bundle=previous


def manager_installer_field():
    host = os.environ.get('PAWTALK_MANAGER_HOST')
    if host and (Path(host).parent/'tui-version.json').is_file():
        return 'windowsTuiInstaller'
    return 'windowsInstaller'


def installed_desktop_version():
    name = 'tui-version.json' if manager_installer_field() == 'windowsTuiInstaller' else 'desktop-version.json'
    file=Path(os.environ['PAWTALK_MANAGER_HOST']).parent/name
    from .release import semver
    if not file.exists():
        if os.name=='nt':
            import winreg
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawTalkServerManager',0,winreg.KEY_READ|winreg.KEY_WOW64_64KEY) as key:
                    version=winreg.QueryValueEx(key,'DisplayVersion')[0];semver(version);return version
            except FileNotFoundError: pass
        return '0.0.0'
    version=json.loads(file.read_text())['version']; semver(version)
    return version


def queue_manager_installer(controller,manifest):
    """The SYSTEM task runs outside the maintenance service's kill-on-close job."""
    from .release import verify, semver
    keys=json.loads((controller.etc/'trust.json').read_text())
    manifest=verify(manifest['_signed'], 'manager',keys)
    if semver(manifest['version']) <= semver(installed_desktop_version()): return False
    artifact=manifest.get(manager_installer_field())
    if not artifact: raise ValueError('Manager release has no signed installer for the installed Windows edition')
    directory=controller.directory/'updates'
    directory.mkdir(parents=True,exist_ok=True); secure(directory)
    installer=directory/artifact['name']
    if installer.is_symlink() or (os.name == 'nt' and installer.is_junction()):
        raise ValueError('Unsafe installer path')
    if not installer.exists() or installer.stat().st_size!=artifact['size'] or hashlib.sha256(installer.read_bytes()).hexdigest()!=artifact['sha256']:
        data=fetch(f'https://github.com/{REPO}/releases/download/manager-v{manifest["version"]}/{artifact["name"]}',artifact['size'])
        if len(data)!=artifact['size'] or hashlib.sha256(data).hexdigest()!=artifact['sha256']: raise ValueError('Manager installer hash/size mismatch')
        atomic(installer,data);secure(installer)
    pending=directory/'pending.json'
    if pending.exists():
        saved=json.loads(pending.read_text())
        if saved.get('installer')==artifact['name'] and time.time()-saved.get('at',0)<900: return True
    schedule_manager_installer(controller,installer)
    save(pending,dict(version=manifest['version'],installer=artifact['name'],at=int(time.time())))
    return True


def schedule_manager_installer(controller,installer):
    task='PawTalk-Manager-Update-'+hashlib.sha256(str(controller.root).lower().encode()).hexdigest()[:16]
    quote=lambda value: subprocess.list2cmdline([str(value)])
    arguments='/S /ROOT='+quote(controller.root)
    scheduler=str(Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/schtasks.exe')
    # No clock trigger: /Run starts it exactly once. A near-future ONCE trigger
    # would run the installer a second time after the immediate /Run.
    namespace='http://schemas.microsoft.com/windows/2004/02/mit/task'
    ET.register_namespace('',namespace)
    def child(parent,name,text=None,**attributes):
        element=ET.SubElement(parent,'{'+namespace+'}'+name,attributes)
        element.text=text
        return element
    document=ET.Element('{'+namespace+'}Task',version='1.2')
    child(document,'Triggers')
    principal=child(child(document,'Principals'),'Principal',id='System')
    child(principal,'UserId','S-1-5-18');child(principal,'RunLevel','HighestAvailable')
    settings=child(document,'Settings')
    child(settings,'MultipleInstancesPolicy','IgnoreNew')
    child(settings,'DisallowStartIfOnBatteries','false');child(settings,'StopIfGoingOnBatteries','false')
    child(settings,'AllowStartOnDemand','true');child(settings,'ExecutionTimeLimit','PT15M')
    action=child(child(document,'Actions',Context='System'),'Exec')
    child(action,'Command',str(installer));child(action,'Arguments',arguments)
    xml=installer.parent/'install-task.xml'
    atomic(xml,ET.tostring(document,encoding='utf-16',xml_declaration=True));secure(xml)
    try:
        created=subprocess.run([scheduler,'/Create','/TN',task,'/XML',str(xml),'/F'],capture_output=True,timeout=20)
        if created.returncode: raise RuntimeError('Unable to schedule Manager installer')
        started=subprocess.run([scheduler,'/Run','/TN',task],capture_output=True,timeout=20)
        if started.returncode: raise RuntimeError('Unable to start Manager installer')
    finally:
        xml.unlink(missing_ok=True)


def _candidate_record_path(control, directory):
    return control / (directory.name + '.relay-restore.json')


def _windows_file_information(api, handle):
    from ctypes import Structure, WinError, byref, get_last_error
    from ctypes import wintypes as w

    class FileInformation(Structure):
        _fields_ = [('attributes', w.DWORD), ('created', w.FILETIME), ('accessed', w.FILETIME),
                    ('modified', w.FILETIME), ('serial', w.DWORD), ('sizeHigh', w.DWORD),
                    ('sizeLow', w.DWORD), ('links', w.DWORD), ('indexHigh', w.DWORD), ('indexLow', w.DWORD)]

    api.GetFileInformationByHandle.argtypes = (w.HANDLE, w.LPVOID)
    api.GetFileInformationByHandle.restype = w.BOOL
    info = FileInformation()
    if not api.GetFileInformationByHandle(handle, byref(info)):
        raise WinError(get_last_error())
    return info


@contextmanager
def _pin_candidate_directory(directory):
    from ctypes import WinDLL, WinError, get_last_error
    from ctypes import wintypes as w

    api = WinDLL('kernel32', use_last_error=True)
    api.CreateFileW.argtypes = (w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE)
    api.CreateFileW.restype = w.HANDLE
    api.CloseHandle.argtypes = (w.HANDLE,)
    api.CloseHandle.restype = w.BOOL

    # Attribute-only handles do not enforce Windows share-mode exclusion.
    list_and_read_attributes, share_read_write, open_existing = 0x81, 3, 3
    open_directory, open_reparse_point = 0x02000000, 0x00200000
    handle = api.CreateFileW(str(directory), list_and_read_attributes, share_read_write, None, open_existing,
                             open_directory | open_reparse_point, None)
    if handle == w.HANDLE(-1).value:
        raise WinError(get_last_error())
    try:
        info = _windows_file_information(api, handle)
        if not info.attributes & 0x10 or info.attributes & 0x400 or not (info.indexHigh or info.indexLow):
            raise ValueError('Unsafe Windows Relay restore directory')
        yield {'volumeSerial': f'{info.serial:08x}', 'fileIndex': f'{info.indexHigh:08x}{info.indexLow:08x}'}
    finally:
        api.CloseHandle(handle)


@contextmanager
def _inherited_recovery_fence(control, decimal_handle):
    if not isinstance(decimal_handle, str) or not re.fullmatch(r'[1-9][0-9]{0,19}', decimal_handle):
        raise ValueError('Invalid Windows recovered Community fence handle')
    from ctypes import WinDLL, byref, create_unicode_buffer
    from ctypes import wintypes as w

    handle = int(decimal_handle)
    if handle >= w.HANDLE(-1).value:
        raise ValueError('Invalid Windows recovered Community fence handle')
    api = WinDLL('kernel32', use_last_error=True)
    api.GetHandleInformation.argtypes = (w.HANDLE, w.LPDWORD)
    api.GetHandleInformation.restype = w.BOOL
    api.GetFileType.argtypes = (w.HANDLE,)
    api.GetFileType.restype = w.DWORD
    api.GetFinalPathNameByHandleW.argtypes = (w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD)
    api.GetFinalPathNameByHandleW.restype = w.DWORD
    api.GetVolumeInformationByHandleW.argtypes = (w.HANDLE, w.LPWSTR, w.DWORD, w.LPDWORD, w.LPDWORD, w.LPDWORD, w.LPWSTR, w.DWORD)
    api.GetVolumeInformationByHandleW.restype = w.BOOL
    api.CloseHandle.argtypes = (w.HANDLE,)
    api.CloseHandle.restype = w.BOOL

    inheritance = w.DWORD()
    inheritable, disk = 1, 1
    if not api.GetHandleInformation(handle, byref(inheritance)) or not inheritance.value & inheritable or api.GetFileType(handle) != disk:
        raise ValueError('Invalid Windows recovered Community fence handle')
    info = _windows_file_information(api, handle)
    filesystem = create_unicode_buffer(16)
    path = create_unicode_buffer(32768)
    path_length = api.GetFinalPathNameByHandleW(handle, path, len(path), 0)
    expected = '\\\\?\\' + str(control/'relay-windows-launch.lock')
    if (info.attributes & (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_DIRECTORY)
            or info.links != 1 or not (info.indexHigh or info.indexLow)
            or not 0 < path_length < len(path) or ntpath.normcase(path.value) != ntpath.normcase(expected)
            or not api.GetVolumeInformationByHandleW(handle, None, 0, None, None, None, filesystem, len(filesystem))
            or filesystem.value != 'NTFS'):
        raise ValueError('Windows recovered Community fence does not match its Manager control file')
    # The SCM owner already opened this file with exclusive sharing. Retain
    # exactly that inherited lease without reopening the protected path.
    try:
        yield handle
    finally:
        api.CloseHandle(handle)


def _candidate_creation_record(directory, state, operation, identity):
    if (not isinstance(operation, str) or not re.fullmatch(r'[a-f0-9]{64}', operation)
            or not re.fullmatch(re.escape(state['project']) + r'-restore-[a-f0-9]{12}', directory.name)):
        raise ValueError('Invalid Windows Relay restore operation')
    return {'schema': 1, 'project': state['project'], 'volume': directory.name,
            'restoreOperation': operation, **identity}


def _verify_candidate_creation(control, directory, state, operation, identity):
    record = _read_relay_record(_candidate_record_path(control, directory), 512, 'Windows Relay restore creation record')
    expected = _candidate_creation_record(directory, state, operation, identity)
    if record is not None and type(record.get('schema')) is int and record == expected:
        return
    raise ValueError('Windows Relay restore creation record does not match the selected volume')


class NativeRuntime:
    def __init__(self,root):
        self.root = Path(root)
        self.control = self.root/'var/lib/pawtalk-manager'

    def names(self,state):
        if not re.fullmatch(r'pawtalk-[a-f0-9]{12}',state['project']) or not re.fullmatch(r'pawtalk-[a-f0-9]{12}(?:-restore-[a-f0-9]{12})?',state['volume']):
            raise ValueError('Unsafe managed project/volume')

    def data(self,state):
        self.names(state)
        return self.root/'var/lib/pawtalk-data'/state['volume']

    def binary(self,state):
        from .release import semver
        semver(state['version'])
        directory=state['version']
        if state.get('localPackage'):
            if not re.fullmatch(r'[a-f0-9]{64}',state['localPackage']): raise ValueError('Invalid local Server identity')
            directory+='-local-'+state['localPackage']
        return self.root/'opt/pawtalk-server'/directory/'pawtalk-server.exe'

    def env(self,state,config):
        return {**os.environ,**config,'PAWTALK_DATA_DIR':str(self.data(state)),
                'PAWTALK_LIVEKIT_EXECUTABLE':str(self.binary(state).with_name('livekit-server.exe')),
                'PAWTALK_MANAGED_STDIN':'true'}

    def command(self,state,config,*args):
        result = subprocess.run([str(self.binary(state)),'serve',*args],env=self.env(state,config),capture_output=True,timeout=15)
        if result.returncode:
            raise RuntimeError('Server command failed; run pawtalkctl doctor')
        return result.stdout

    def relay_genesis_plan(self, state, config, relay_id, generation, operation):
        """Run the installed Server's read-only, in-memory genesis planner."""
        if not admin():
            raise PermissionError('Relay genesis planning requires the local Windows host Manager')
        if any(not isinstance(value, str) or not re.fullmatch(r'[a-f0-9]{64}', value)
               for value in (relay_id, generation, operation)):
            raise ValueError('Invalid Relay genesis identity or operation')
        qualification = {'schema': 1, 'project': state['project'], 'minimumProtocol': 2}
        require_relay_recovery_artifact(qualification, state, windows=True)
        self.relay_launch_files(state, include_media=False)
        binary = self.binary(state)
        result = subprocess.run([str(binary), 'serve', 'relay-genesis-plan', relay_id, generation, operation],
                                cwd=binary.parent, env=self.env(state, config), stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=10)
        if result.returncode:
            raise RuntimeError('Windows Server Relay genesis plan failed')
        return result.stdout

    @contextmanager
    def relay_reset_daemon(self):
        # The stopped Server is the Windows equivalent of the isolated Linux
        # worker volume. A running SCM wrapper cannot provide a stable export.
        if (not admin() or host('status-server', self.root).returncode == 0
                or host('status-manager', self.root).returncode == 0):
            raise RuntimeError('Windows Relay policy export requires stopped Server and Manager services')
        yield
        if (host('status-server', self.root).returncode == 0
                or host('status-manager', self.root).returncode == 0):
            raise RuntimeError('Windows Relay service started during policy export')

    def run_relay_deny_bootstrap_worker(self, state, request):
        """Export the verified installed Server's exact stopped v2 projection."""
        from .relay_deny_policy_bootstrap import FRAME_LIMIT

        if (not admin() or host('status-server', self.root).returncode == 0
                or host('status-manager', self.root).returncode == 0):
            raise RuntimeError('Windows Relay policy export requires stopped Server and Manager services')
        self.relay_launch_files(state)
        floor = read_relay_recovery_floor(self.control)
        binding, head = request.get('binding'), request.get('head')
        authority = floor.get('authority') if floor else None
        if (floor is None or floor.get('minimumProtocol') != 2 or not isinstance(authority, dict)
                or not isinstance(binding, dict) or not isinstance(head, dict)
                or binding.get('project') != state['project']
                or binding.get('relayId') != authority.get('relayId')
                or binding.get('generation') != authority.get('generation')
                or head != authority.get('committed') or authority.get('pending') is not None
                or 'genesisAvailable' in authority or 'quarantined' in authority or 'reset' in authority):
            raise ValueError('Windows Relay policy export changed Host scope')
        binary = self.binary(state)
        wire = (json.dumps(request, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')
        if len(wire) >= 4096:
            raise ValueError('Windows Relay policy request is too large')
        result = subprocess.run([str(binary), 'serve', 'relay-deny-bootstrap-worker'],
                                cwd=binary.parent, env=self.env(state, {}), input=wire,
                                capture_output=True, timeout=45)
        if result.returncode or not 1 < len(result.stdout) <= FRAME_LIMIT or not result.stdout.endswith(b'\n'):
            # The worker writes only its bounded error classification to stderr.
            # Never include the request, its MAC key, or partial projection.
            reason = result.stderr[:256].decode('utf-8', errors='replace').strip().replace('\n', ' ').replace('\r', ' ')
            raise RuntimeError(f'Windows Relay policy export failed ({result.returncode}): {reason}')
        if (host('status-server', self.root).returncode == 0
                or host('status-manager', self.root).returncode == 0):
            raise RuntimeError('Windows Relay service started during policy export')
        def unique(pairs):
            value = {}
            for name, item in pairs:
                if name in value:
                    raise ValueError('Duplicate Windows Relay policy field')
                value[name] = item
            return value
        return json.loads(result.stdout, object_pairs_hook=unique)

    def relay_launch_files(self, state, *, include_media=True):
        binary = self.binary(state)
        volume = self.data(state)
        directories = (self.root, self.root/'opt', binary.parent.parent, binary.parent)
        if include_media:
            directories += (self.root/'var', volume.parent.parent, volume.parent, volume)
        for directory in directories:
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError('Unsafe installed Windows Relay directory')
        if include_media:
            owner = volume.with_name(volume.name + '.owner')
            if _read_relay_file(owner, 64, 'Windows Relay data owner') != state['project'].encode('ascii'):
                raise ValueError('Windows Relay data directory ownership mismatch')
            self.check_relay_candidate_selection(state)
        else:
            self.check_volume(state)
        marker = _read_relay_record(binary.parent/'verified.json', 16 * 1024, 'installed Windows Server marker')
        if (marker is None or set(marker) != {'sha256', 'files'} or marker['sha256'] != state['windows']['sha256']
                or not isinstance(marker['files'], dict) or set(marker['files']) != SERVER_FILES):
            raise ValueError('Invalid installed Windows Relay Server marker')
        paths = (binary, binary.with_name('livekit-server.exe')) if include_media else (binary,)
        result = {}
        for path in paths:
            expected = marker['files'][path.name]
            if not isinstance(expected, str) or not re.fullmatch(r'[a-f0-9]{64}', expected):
                raise ValueError('Invalid installed Windows Relay executable digest')
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 512 * 1024 * 1024
                    or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise ValueError('Unsafe installed Windows Relay Server executable')
            with path.open('rb') as stream:
                if (not os.path.samestat(info, os.fstat(stream.fileno()))
                        or hashlib.file_digest(stream, 'sha256').hexdigest() != expected):
                    raise ValueError('Installed Windows Relay Server executable changed')
            result[path.name] = expected
        return result

    def migration_command(self,state,config,*args,archive=None):
        self.check_volume(state)
        result = subprocess.run([str(self.binary(state)),'serve',*args],env=self.env(state,config),
                                stdin=archive if archive is not None else subprocess.DEVNULL,
                                capture_output=True,timeout=600)
        if result.returncode:
            raise RuntimeError('Server migration command failed; run pawtalkctl doctor')
        return result.stdout

    def initialized(self,state,config):
        if state.get('protectedRuntime'):
            self.identity(state,config)
            return True
        from .admission import status
        return status(lambda *args: self.command(state,config,*args))

    def invitation(self,state,config):
        from .admission import initial_invitation
        return initial_invitation(lambda *args: self.command(state,config,*args))

    def pull(self,state):
        artifact = state.get('windows')
        if not artifact:
            raise ValueError('This signed Server release has no Windows x64 artifact')
        destination = self.binary(state).parent
        marker = destination/'verified.json'
        if destination.exists():
            self.verify_image(state)
            return
        bundle=getattr(self,'server_bundle',None)
        if state.get('localPackage') and not bundle:
            cached=self.control/'packages'/(state['localPackage']+'.zip')
            if not cached.is_file(): raise ValueError('Reimport the original local Server package before restoring this backup')
            bundle=cached
        destination.parent.mkdir(parents=True,exist_ok=True)
        import tempfile
        with tempfile.TemporaryDirectory(prefix='.server-',dir=destination.parent) as temporary:
            temporary = Path(temporary)
            secure(temporary)
            archive = temporary/'server.zip'
            url = f'https://github.com/{REPO}/releases/download/server-v{state["version"]}/{artifact["name"]}'
            if bundle:
                shutil.copyfile(bundle,archive)
            else:
                atomic(archive,fetch(url,artifact['size']))
            with archive.open('rb') as stream:
                digest = hashlib.file_digest(stream,'sha256').hexdigest()
            if archive.stat().st_size != artifact['size'] or digest != artifact['sha256']:
                raise ValueError('Server archive hash/size mismatch')
            content = temporary/'content'
            content.mkdir()
            secure(content)
            allowed = SERVER_FILES
            hashes = {}
            with zipfile.ZipFile(archive) as source:
                entries = source.infolist()
                if len(entries) != len(allowed) or {entry.filename for entry in entries} != allowed or sum(e.file_size for e in entries)>512*1024*1024:
                    raise ValueError('Unexpected Server archive contents')
                for entry in entries:
                    if entry.is_dir() or (entry.external_attr >> 16) & 0o170000 == 0o120000:
                        raise ValueError('Unsafe Server archive entry')
                    data = source.read(entry)
                    atomic(content/entry.filename,data)
                    hashes[entry.filename] = hashlib.sha256(data).hexdigest()
            save(content/'verified.json',dict(sha256=artifact['sha256'],files=hashes))
            os.rename(content,destination)
        if admin():
            protect(self.root)
        self.verify_image(state)

    def verify_image(self,state):
        directory = self.binary(state).parent
        marker = json.loads((directory/'verified.json').read_text())
        if marker['sha256'] != state['windows']['sha256']:
            raise ValueError('Published Windows Server version was replaced')
        for name,digest in marker['files'].items():
            if Path(name).name != name or hashlib.sha256((directory/name).read_bytes()).hexdigest() != digest:
                raise ValueError('Installed Server files changed')

    def create_volume(self,state):
        directory = self.data(state)
        marker = directory.parent/(state['volume']+'.owner')
        if directory.exists() and (not marker.is_file() or marker.read_text() != state['project']):
            raise ValueError('Refusing to adopt an unowned data directory')
        directory.mkdir(parents=True,exist_ok=True)
        secure(directory)
        atomic(marker,state['project'].encode())

    def check_volume(self,state):
        directory = self.data(state)
        if not directory.is_dir() or (directory.parent/(state['volume']+'.owner')).read_text() != state['project']:
            raise ValueError('Data directory ownership mismatch')
        self.check_relay_candidate_selection(state)

    def check_relay_candidate_selection(self, state):
        directory = self.data(state)
        if 'relayRoomRestoreOperation' in state:
            self.verify_restored_volume(state, state['relayRoomRestoreOperation'])
        elif directory.name != state['project']:
            try:
                _candidate_record_path(self.control, directory).lstat()
            except FileNotFoundError:
                return
            raise ValueError('Windows Relay restore candidate must be selected with its creation record')

    def verify_restored_volume(self, state, restore_operation):
        directory = self.data(state)
        owner = directory.with_name(directory.name + '.owner')
        if _read_relay_file(owner, 64, 'Windows Relay data owner') != state['project'].encode('ascii'):
            raise ValueError('Windows Relay data directory ownership mismatch')
        with _pin_candidate_directory(directory) as identity:
            _verify_candidate_creation(self.control, directory, state, restore_operation, identity)

    def prepare(self,state,config):
        from .release import community_start_mode
        community_start_mode(self.control, state, windows=True)
        self.check_volume(state)
        self.verify_image(state)
        save(self.control/'runtime.json',dict(state=state,config=config))

    def start(self,state,config):
        from .release import community_start_mode, record_community_only_bridge
        if (community_start_mode(self.control, state, windows=True) == 'community-only'
                and host('status-server', self.root).returncode == 0
                and host('stop-server', self.root).returncode):
            raise RuntimeError('Unable to stop previous Relay owner for Community-only bridge')
        self.prepare(state,config)
        if community_start_mode(self.control, state, windows=True) == 'community-only':
            # The privileged Manager owns operation.lock here. Publish the
            # one-way Relay barrier before asking SCM to start LocalService.
            record_community_only_bridge(self.control, state, windows=True)
        for action in ['install-server','start-server']:
            if host(action,self.root).returncode:
                raise RuntimeError('Unable to start PawTalk Windows service')

    def stop(self,state,config):
        if host('stop-server',self.root).returncode:
            raise RuntimeError('Unable to stop PawTalk Windows service')

    def reconfigure_network(self,state,old,new):
        # Controller has stopped the service and made a restorable snapshot.
        # Older signed Servers reject rebind; the transaction then rolls back.
        if old['PAWTALK_PUBLIC_IP'] != new['PAWTALK_PUBLIC_IP']:
            self.command(state,new,'rebind')
        return self.identity(state,new)

    def container(self,state,config):
        running = host('status-server',self.root).returncode == 0
        healthy = False
        if running:
            try:
                self.command(state,config,'healthcheck')
                healthy = True
            except (RuntimeError,subprocess.TimeoutExpired):
                pass
        return {'Id':'PawTalkServer','State':{'Running':running,'Health':{'Status':'healthy' if healthy else 'unhealthy'}}}

    def identity(self,state,config):
        if state.get('protectedRuntime') is not None:
            from .runtime import protected_host_identity
            return protected_host_identity(state['protectedRuntime'],lambda *args: self.command(state,config,*args))
        raw = self.command(state,config,'info').decode().strip()
        if not re.fullmatch(r'pawtalk://[^/\s]+/[a-f0-9]{64}',raw):
            raise ValueError('Invalid room identity')
        from .admission import inspect_status
        status = inspect_status(lambda *args: self.command(state,config,*args))
        if status is None:
            raise ValueError('Server does not support API 2 host status')
        return hashlib.sha256(('pawtalk-host-v2\n'+raw+'\n'+status['serverId']).encode()).hexdigest()

    def healthy(self,state,config,expected=None,timeout=90):
        deadline = time.monotonic()+timeout
        while time.monotonic()<deadline:
            try:
                self.command(state,config,'healthcheck')
                identity = self.identity(state,config)
                if expected is not None and identity != expected:
                    raise ValueError('TLS/invitation identity changed')
                return identity
            except RuntimeError:
                time.sleep(1)
        raise RuntimeError('Room health verification timed out')

    def project_exists(self,state,config):
        self.names(state)
        return host('status-server',self.root).returncode == 0

    def data_size(self,state):
        self.check_volume(state)
        return sum(p.stat().st_size for p in self.data(state).rglob('*') if p.is_file())

    def require_backup_checkpoint(self):
        """Admit the legacy archive path only when Windows Relay is unenrolled."""
        for directory in (self.root, self.root/'var', self.root/'var/lib', self.control):
            try:
                info = directory.lstat()
            except FileNotFoundError:
                return
            except OSError as error:
                raise WindowsBackupCheckpointError('unverified') from error
            if (not stat.S_ISDIR(info.st_mode)
                    or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise WindowsBackupCheckpointError('unverified')
        # A partially published enrollment or a leftover launch fence also
        # needs reconciliation. File contents and SCM status grant no export.
        for name in ('relay-windows-enrollment', 'relay-windows-enrollment-journal', 'relay-windows-launch.lock'):
            try:
                (self.control/name).lstat()
            except FileNotFoundError:
                continue
            except OSError as error:
                raise WindowsBackupCheckpointError('unverified') from error
            raise WindowsBackupCheckpointError('checkpoint-required')

    def backup_archive_status(self):
        """Report availability from the same check that guards the archive writer."""
        try:
            self.require_backup_checkpoint()
        except WindowsBackupCheckpointError as error:
            return error.status
        return 'community'

    def export(self,state,destination):
        self.require_backup_checkpoint()
        self.check_volume(state)
        with tarfile.open(destination,'x') as archive:
            secure(destination)
            for file in self.data(state).rglob('*'):
                if file.is_symlink() or file.is_junction():
                    raise ValueError('Data directory contains a link')
                archive.add(file,arcname=str(file.relative_to(self.data(state))).replace('\\','/'),recursive=False)

        with open(destination,'r+b') as stream:
            os.fsync(stream.fileno())

    def import_backup(self,state,source,*,restore_operation=None,deadline=None):
        if restore_operation is not None:
            self._import_relay_candidate(state, source, restore_operation, deadline)
            return
        self.create_volume(state)
        with tarfile.open(source) as archive:
            archive.extractall(self.data(state),filter='data')
        secure(self.data(state))

    def _import_relay_candidate(self, state, source, operation, deadline):
        from .controller import _remaining_relay_host_window
        from .relay_checkpoint_archive import _valid_archive_deadline, _verify_room_archive_members

        directory = self.data(state)
        if (not admin() or not directory.is_absolute() or type(operation) is not str
                or not re.fullmatch(r'[a-f0-9]{64}', operation) or not _valid_archive_deadline(deadline)
                or not directory.name.startswith(state['project'] + '-restore-')):
            raise ValueError('Invalid Windows Relay restore candidate scope')
        if os.name == 'nt':
            from ctypes import create_unicode_buffer, windll

            filesystem = create_unicode_buffer(32)
            if (not re.fullmatch(r'[A-Za-z]:', directory.drive) or ':' in str(directory)[2:]
                    or directory != Path(os.path.normpath(directory))
                    or any(ntpath.isreserved(part) for part in directory.parts[1:])
                    or windll.kernel32.GetDriveTypeW(directory.anchor) != 3
                    or not windll.kernel32.GetVolumeInformationW(directory.anchor, None, 0, None, None, None,
                                                                filesystem, len(filesystem))
                    or filesystem.value != 'NTFS'):
                raise ValueError('Windows Relay candidate requires an ordinary local NTFS path')
        for parent in (*reversed(directory.parents), self.control):
            info = parent.lstat()
            if (not stat.S_ISDIR(info.st_mode)
                    or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise ValueError('Unqualified Windows Relay restore parent directory')
        installed = read_relay_installation(self.control)
        runtime = _read_relay_record(self.control/'runtime.json', 4 * 1024 * 1024, 'Windows Server runtime selection')
        selections = (installed, runtime.get('state') if runtime is not None else None)
        if runtime is not None and selections[1] is None:
            raise ValueError('Missing Windows Server runtime selection')
        for selected in selections:
            if selected is None:
                continue
            if (not isinstance(selected, dict) or not isinstance(selected.get('volume'), str)
                    or selected['volume'].casefold() == directory.name.casefold()):
                raise ValueError('Windows Relay restore candidate conflicts with selected volume')
        # The stopped restore owner supplies the same private, verified stream
        # through validation and extraction, under the Manager operation lock.
        _verify_room_archive_members(source, deadline, windows=True)
        marker = directory.with_name(directory.name + '.owner')
        creation = _candidate_record_path(self.control, directory)
        for reservation in (marker, creation):
            try:
                reservation.lstat()
            except FileNotFoundError:
                continue
            raise ValueError('Windows Relay restore candidate owner or creation record already exists')
        _remaining_relay_host_window(deadline, 'Windows Relay candidate import')
        try:
            directory.mkdir()
        except FileExistsError as error:
            raise ValueError('Windows Relay restore candidate already exists') from error
        secure(directory)
        # The qualified generation directory and ciphertext name together can
        # exceed MAX_PATH on hosts using the default Windows path policy.
        write_root = Path('\\\\?\\' + str(directory)) if os.name == 'nt' else directory
        created = {write_root}

        def add_member(entry, content=None):
            path = write_root.joinpath(*entry.name.split('/'))
            parent = path if entry.isdir() else path.parent
            pending = []
            while parent not in created:
                pending.append(parent)
                parent = parent.parent
            for part in reversed(pending):
                part.mkdir()
                if part.parent == write_root and re.fullmatch(r'relay-payload-[a-f0-9]{64}-[a-f0-9]{64}', part.name):
                    # The verifier pins this directory and requires its own protected DACL.
                    # Secure it while empty so the host never walks long ciphertext paths.
                    secure(part)
                created.add(part)
            if content is None:
                return
            with path.open('xb') as destination:
                while chunk := content.read(64 * 1024):
                    _remaining_relay_host_window(deadline, 'Windows Relay candidate import')
                    if destination.write(chunk) != len(chunk):
                        raise OSError('Incomplete Windows Relay candidate write')
                destination.flush()
                os.fsync(destination.fileno())

        with _pin_candidate_directory(directory) as identity:
            _verify_room_archive_members(source, deadline, addfile=add_member, windows=True)
            _remaining_relay_host_window(deadline, 'Windows Relay candidate import')
            # The restore token stays in private Manager storage, outside the
            # volume and outside archives created from it.
            save(creation, _candidate_creation_record(directory, state, operation, identity))
            atomic(marker, state['project'].encode('ascii'))

    def compose(self,state,config,*args):
        if args == ('restart','server'):
            from .release import community_start_mode
            community_start_mode(self.control, state, windows=True)
            self.stop(state,config)
            self.start(state,config)
            return b''
        if args == ('config','--format','json'):
            return b'{}' # Compose changes do not affect the native runtime.
        raise ValueError('Unsupported native operation')


def _ordinary_community_start_plan(root):
    runtime = NativeRuntime(root)
    control = runtime.control
    selected = json.loads((control/'runtime.json').read_text())
    state,config = selected['state'],selected['config']
    from .release import community_start_mode
    mode = community_start_mode(control, state, windows=True)
    if 'relayRoomRestoreOperation' in state or 'volume' in state and state['volume'] != state.get('project'):
        runtime.check_relay_candidate_selection(state)
    runtime.verify_image(state)
    environment = runtime.env(state, config)
    if mode == 'community-only':
        environment = {key: value for key, value in environment.items()
                       if not key.upper().startswith(('PAWTALK_RELAY_', 'PAWTALK_TEST_RELAY_'))}
    return runtime, state, environment, mode


def check_windows_community_start(root):
    """Validate the exact ordinary service launch without opening or changing it."""
    _ordinary_community_start_plan(root)


def check_windows_community_bridge_candidate(root):
    """Read-only exact-image qualification before persisting a capacity intent."""
    import re
    from .release import COMMUNITY_ONLY_BRIDGE_ARTIFACTS
    _, state, _, _ = _ordinary_community_start_plan(root)
    artifact = state.get('windows')
    checksum = artifact.get('sha256') if isinstance(artifact, dict) else None
    if (state.get('localPackage') or not isinstance(checksum, str)
            or not re.fullmatch(r'[a-f0-9]{64}', checksum)
            or checksum not in COMMUNITY_ONLY_BRIDGE_ARTIFACTS['windows']):
        raise ValueError('Installed Community-only bridge is not qualified')


def check_windows_community_start_ready(root):
    """Privileged SCM preflight; confirm the barrier is already durable."""
    runtime, state, _, mode = _ordinary_community_start_plan(root)
    if mode == 'community-only':
        from .release import require_windows_community_only_bridge
        require_windows_community_only_bridge(runtime.control, state)


def prepare_windows_community_start(root):
    """Publish an exact one-way barrier before a direct privileged SCM start."""
    from .config import lock
    from .release import record_community_only_bridge
    runtime, state, _, mode = _ordinary_community_start_plan(root)
    if mode == 'community-only':
        marker = runtime.control / 'relay-community-only-bridge-v1.json'
        if not marker.exists():
            # An ordinary Manager start already holds this lock and published
            # the barrier before calling Host. A direct Host start must acquire
            # it itself; it may never write during another operation.
            with lock(runtime.control / 'operation.lock', timeout=0):
                runtime, state, _, mode = _ordinary_community_start_plan(root)
                if mode == 'community-only':
                    record_community_only_bridge(runtime.control, state, windows=True)
    check_windows_community_start_ready(root)


def serve(root):
    """Service child; the stable SCM host owns a kill-on-close process job."""
    runtime, state, environment, mode = _ordinary_community_start_plan(root)
    if mode == 'community-only':
        from .release import require_windows_community_only_bridge
        require_windows_community_only_bridge(runtime.control, state)
    return _serve_native(runtime, nullcontext((state, environment, {})),
                         community_only=mode == 'community-only')


@contextmanager
def _qualified_recovered_community(runtime, expected_operation, decimal_fence):
    from .controller import Controller, _relay_authority_head, _relay_observation_matches

    control = runtime.control
    for directory in (runtime.root, runtime.root/'var', control.parent, control):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError('Unsafe Windows recovered Community control directory')
    controller = Controller(runtime.root, runtime=runtime)
    for journal in (controller.journal, controller.relay_reset_journal):
        try:
            journal.lstat()
        except FileNotFoundError:
            continue
        raise ValueError('A Manager transaction or Relay reset is pending')
    selected = _read_relay_record(control/'runtime.json', 4 * 1024 * 1024 + 65536, 'Windows Community runtime')
    installed = read_relay_installation(control)
    if (selected is None or selected.keys() != {'state', 'config'} or installed is None
            or not isinstance(selected['state'], dict)
            or json.dumps(selected['state'], sort_keys=True, allow_nan=False) != json.dumps(installed, sort_keys=True, allow_nan=False)
            or not isinstance(selected['config'], dict) or any(not isinstance(value, str) for value in selected['config'].values())):
        raise ValueError('Windows recovered Community runtime does not match installed selection')
    operation = installed.get('relayRoomRestoreOperation')
    if not _relay_observation_matches(expected_operation, r'[a-f0-9]{64}') or operation != expected_operation:
        raise ValueError('Windows recovered Community operation does not match the admitted selection')
    floor = read_relay_recovery_floor(control)
    if floor is None or floor['schema'] != 2 or floor['project'] != installed.get('project'):
        raise ValueError('Missing matching Windows recovered Community Host Anchor')
    authority = floor['authority']
    if (authority.keys() != {'relayId', 'generation', 'committed', 'pending', 'quarantined'}
            or authority['pending'] is not None or authority['quarantined'] is not True
            or any(not _relay_observation_matches(authority[key], r'[a-f0-9]{64}') for key in ('relayId', 'generation'))):
        raise ValueError('Windows recovered Community requires a quarantined Relay authority')
    _relay_authority_head(authority['committed'])
    require_relay_community_artifact(control, floor, installed, windows=True)
    receipt = controller._relay_restore_for_reset(installed, authority['relayId'], authority['generation'], None)
    if receipt is None or receipt['image'] != installed['image']:
        raise ValueError('Missing exact completed Windows recovered Community receipt')
    config = validate(selected['config'])
    directory = runtime.data(installed)
    with (_inherited_recovery_fence(control, decimal_fence) as fence, _pin_candidate_directory(directory) as identity):
        runtime.relay_launch_files(installed)
        _verify_candidate_creation(control, directory, installed, operation, identity)
        environment = {key: value for key, value in runtime.env(installed, config).items()
                       if not key.upper().startswith(('PAWTALK_RELAY_', 'PAWTALK_TEST_RELAY_'))}
        startup = subprocess.STARTUPINFO()
        startup.lpAttributeList = {'handle_list': [fence]}
        yield installed, environment, {'startupinfo': startup, 'close_fds': True}


def serve_recovered_community(root, expected_operation, decimal_fence):
    """Windows service child for a selected Community volume with Relay fenced."""
    runtime = NativeRuntime(root)
    return _serve_native(runtime, _qualified_recovered_community(runtime, expected_operation, decimal_fence))


@contextmanager
def _qualified_protected_reset_community(runtime, expected_operation, decimal_fence):
    """Admit only the exact committed reset to the existing Community-only runner."""
    from .release import community_start_mode, require_windows_community_only_bridge
    from .controller import _relay_observation_matches

    control = runtime.control
    if not _relay_observation_matches(expected_operation, r'[a-f0-9]{64}'):
        raise ValueError('Invalid protected Relay reset operation')
    raw = _read_relay_file(control/'relay-reset-community-handoff-v1.json', 2048,
                           'protected Community reset handoff')
    if raw is None:
        raise ValueError('Missing protected Community reset handoff')
    marker = _read_relay_record(control/'relay-reset-community-handoff-v1.json', 2048,
                                'protected Community reset handoff')
    names = {'schema', 'project', 'relayId', 'previousGeneration', 'generation', 'operationId',
             'proposal', 'installedSHA256', 'serverSHA256', 'volume', 'room', 'head',
             'policyDigest', 'retirementDigest', 'floorSHA256'}
    hex64 = lambda value: isinstance(value, str) and re.fullmatch(r'[a-f0-9]{64}', value)
    if (not isinstance(marker, dict) or set(marker) != names
            or type(marker['schema']) is not int or marker['schema'] != 1
            or not isinstance(marker['project'], str) or not re.fullmatch(r'pawtalk-[a-f0-9]{12}', marker['project'])
            or any(not hex64(marker[key]) for key in ('relayId', 'previousGeneration', 'generation',
                                                      'operationId', 'proposal', 'installedSHA256', 'serverSHA256',
                                                      'policyDigest', 'retirementDigest', 'floorSHA256'))
            or marker['generation'] == marker['previousGeneration']
            or marker['operationId'] != expected_operation
            or not isinstance(marker['volume'], str)
            or not re.fullmatch(re.escape(marker['project']) + r'(?:-restore-[a-f0-9]{12})?', marker['volume'])
            or not isinstance(marker['room'], dict) or set(marker['room']) != {'volume', 'file'}
            or type(marker['room']['volume']) is not int or type(marker['room']['file']) is not int
            or marker['room']['file'] <= 0 or not isinstance(marker['head'], dict)
            or set(marker['head']) != {'revision', 'operation', 'digest'}
            or type(marker['head']['revision']) is not int or marker['head']['revision'] != 1
            or marker['head']['operation'] != expected_operation or not hex64(marker['head']['digest'])):
        raise ValueError('Invalid protected Community reset handoff')
    installed_raw = _read_relay_file(control/'installed.json', 4 * 1024 * 1024, 'installed Server state')
    installed = read_relay_installation(control)
    selected = _read_relay_record(control/'runtime.json', 4 * 1024 * 1024 + 65536, 'Windows Community runtime')
    if (installed_raw is None or hashlib.sha256(installed_raw).hexdigest() != marker['installedSHA256']
            or installed is None or installed.get('project') != marker['project']
            or installed.get('volume') != marker['volume']
            or not isinstance(selected, dict) or set(selected) != {'state', 'config'}
            or selected['state'] != installed or not isinstance(selected['config'], dict)
            or any(not isinstance(value, str) for value in selected['config'].values())):
        raise ValueError('Protected Community reset selection changed')
    floor_raw = _read_relay_file(control/'relay-recovery-floor.json', 4096, 'native Host floor')
    floor = read_relay_recovery_floor(control)
    authority = (floor or {}).get('authority', {})
    if (floor_raw is None or not isinstance(floor, dict)
            or hashlib.sha256(floor_raw).hexdigest() != marker['floorSHA256']
            or floor['project'] != marker['project'] or floor['minimumProtocol'] < 3
            or authority.get('relayId') != marker['relayId']
            or authority.get('generation') != marker['generation']
            or authority.get('committed') != marker['head']
            or authority.get('pending') is not None or authority.get('reset') is not None
            or authority.get('quarantined') is not True):
        raise ValueError('Protected Community reset Host state changed')
    if community_start_mode(control, installed, windows=True) != 'community-only':
        raise ValueError('Protected reset must run Community without Relay')
    require_windows_community_only_bridge(control, installed)
    runtime.verify_image(installed)
    room = runtime.data(installed)
    with (_inherited_recovery_fence(control, decimal_fence) as fence,
          _pin_candidate_directory(room) as identity):
        if (identity['volumeSerial'] != f"{marker['room']['volume']:08x}"
                or identity['fileIndex'] != f"{marker['room']['file']:016x}"):
            raise ValueError('Protected Community reset room changed')
        runtime.relay_launch_files(installed)
        environment = {key: value for key, value in runtime.env(installed, validate(selected['config'])).items()
                       if not key.upper().startswith(('PAWTALK_RELAY_', 'PAWTALK_TEST_RELAY_'))}
        startup = subprocess.STARTUPINFO()
        startup.lpAttributeList = {'handle_list': [fence]}
        yield installed, environment, {'startupinfo': startup, 'close_fds': True}


def serve_protected_reset_community(root, expected_operation, decimal_fence):
    runtime = NativeRuntime(root)
    return _serve_native(runtime, _qualified_protected_reset_community(runtime, expected_operation, decimal_fence),
                         community_only=True)


def check_protected_reset_community_health(root, expected_operation):
    """Read-only health proof for the SYSTEM finalizer after SCM start."""
    runtime = NativeRuntime(root)
    if not isinstance(expected_operation, str) or not re.fullmatch(r'[a-f0-9]{64}', expected_operation):
        raise ValueError('Invalid protected Relay reset operation')
    marker = _read_relay_record(runtime.control/'relay-reset-community-handoff-v1.json', 2048,
                                'protected Community reset handoff')
    selected = _read_relay_record(runtime.control/'runtime.json', 4 * 1024 * 1024 + 65536,
                                  'Windows Community runtime')
    installed = read_relay_installation(runtime.control)
    from .release import community_start_mode, require_windows_community_only_bridge
    if (marker is None or marker.get('operationId') != expected_operation or installed is None
            or selected is None or selected.get('state') != installed
            or marker.get('project') != installed.get('project') or marker.get('volume') != installed.get('volume')
            or community_start_mode(runtime.control, installed, windows=True) != 'community-only'):
        raise ValueError('Protected Community reset selection changed')
    require_windows_community_only_bridge(runtime.control, installed)
    identity = installed.get('identity')
    if not isinstance(identity, str) or not re.fullmatch(r'[a-f0-9]{64}', identity):
        raise ValueError('Protected Community reset has no pinned identity')
    config = validate(selected['config'])
    if runtime.healthy(installed, config, expected=identity, timeout=30) != identity:
        raise ValueError('Protected Community reset health identity changed')
    return identity


def _serve_native(runtime, launch, *, community_only=False):
    with ExitStack() as outputs:
        with launch as (state, environment, process_options):
            logs = Path(runtime.root)/'var/log/pawtalk'
            logs.mkdir(parents=True,exist_ok=True)
            log = logs/'server.log'
            if log.exists() and log.stat().st_size>8*1024*1024:
                os.replace(log,logs/'server.previous.log')
            output = outputs.enter_context(open(log,'ab',buffering=0))
            args = [str(runtime.binary(state)), 'serve']
            if community_only:
                args.append('community-only-v1')
            child = subprocess.Popen(args, env=environment,stdin=subprocess.PIPE,
                                     stdout=output,stderr=output,**process_options)
        while child.poll() is None:
            if (logs/'stop-server').exists():
                child.stdin.close()
                try:
                    child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                break
            time.sleep(0.2)
        return child.wait()

def manager_values(controller,language='ru'):
    """Draft defaults are data only; reading this never installs or starts Server."""
    from .config import DEFAULTS,read_config,validate
    if (controller.etc/'config.env').exists():
        return read_config(controller.etc/'config.env')
    metadata=controller.directory/'manager.json'
    if metadata.exists(): language=json.loads(metadata.read_text()).get('language',language)
    return validate({**DEFAULTS,'PAWTALK_PUBLIC_IP':'127.0.0.1','PAWTALK_LANGUAGE':language})


def install_manager_only(controller,source,language):
    """Install the protected control plane without fetching any executable package."""
    if language not in ('ru','en'): raise ValueError('Invalid language')
    source=Path(source)
    version=installed_desktop_version()
    save(controller.directory/'manager.json',dict(version=version,language=language))
    trust=controller.etc/'trust.json'
    if not trust.exists(): atomic(trust,(source/'trust.json').read_bytes())
    # Upgrading Manager preserves existing Server data and its stopped/running state.
    # A fresh Manager registers no Server or maintenance service.
    if controller.state_file.exists() and not (controller.directory/'setup.json').exists():
        state,config=controller.state(),controller.config()
        controller.runtime.prepare(state,config)
        for action in ['install-server','install-manager','start-manager']:
            if host(action,controller.root).returncode: raise RuntimeError('Windows service setup failed')
        if os.environ.get('PAWTALK_INSTALL_KEEP_STOPPED')!='1':
            controller.runtime.start(state,config)
            controller.runtime.healthy(state,config,state.get('identity'))
    return version


def setup_server(controller,request,source):
    """Explicit first-run operation, serialized by the same lock as later updates."""
    controller._setup_stage = 'request'
    import uuid
    from . import release,preflight
    from .config import validate,write_config,remove
    journal=controller.directory/'setup.json'
    pending=json.loads(journal.read_text()) if journal.exists() else {}
    if controller.state_file.exists() and controller.state().get('project')!=pending.get('project'): raise ValueError('Server already configured')
    fields={'PAWTALK_PUBLIC_IP','PAWTALK_PORT','PAWTALK_CHAT_MAX_MB','PAWTALK_SERVER_AUTO_UPDATE','PAWTALK_MANAGER_AUTO_UPDATE','PAWTALK_LANGUAGE'}
    if set(request)!= {'source','id','expected','values'} or request['source'] not in ('local','published'):
        raise ValueError('Invalid setup request')
    old=manager_values(controller)
    if request['expected']!=old: raise ValueError('Settings changed elsewhere')
    values=request['values']
    if not isinstance(values,dict) or set(values)!=fields or any(not isinstance(v,str) for v in values.values()): raise ValueError('Invalid settings fields')
    config=validate({**old,**values})
    keys=json.loads((controller.etc/'trust.json').read_text())
    archive=None
    controller._setup_stage = 'candidate'
    if request['source']=='local':
        identifier=request['id']
        if not isinstance(identifier,str) or not re.fullmatch(r'[a-f0-9]{64}',identifier): raise ValueError('Invalid Server package identifier')
        directory=controller.directory/'packages'
        manifest=json.loads((directory/(identifier+'.json')).read_text())
        archive=directory/(identifier+'.zip')
        if manifest['windows']['sha256']!=identifier or hashlib.sha256(archive.read_bytes()).hexdigest()!=identifier: raise ValueError('Staged Server package changed')
        if manifest.get('_local') is not True:
            manifest=release.verify(manifest['_signed'],'server',keys)
            if manifest['windows']['sha256']!=identifier: raise ValueError('Signed package changed')
    else:
        if request['id'] is not None: raise ValueError('Invalid published Server selection')
        manifest=release.discover('server',keys)
        if manifest is None: raise ValueError('No compatible published Server')
    if manifest.get('apiProtocol')!=2 or manifest.get('dataSchema')!=2 or not manifest.get('windows'):
        raise ValueError('Unsupported Server package')
    if manifest.get('_local') is True: config['PAWTALK_SERVER_AUTO_UPDATE']='false'
    if controller.state_file.exists():
        controller.runtime.stop(controller.state(),manager_values(controller))
        remove(controller.state_file)
    controller._setup_stage = 'preflight'
    preflight.check(config)
    project=pending.get('project','pawtalk-'+uuid.uuid4().hex[:12])
    if not re.fullmatch(r'pawtalk-[a-f0-9]{12}',project): raise ValueError('Invalid setup journal')
    state=dict(project=project,volume=project,version=manifest['version'],image=release.IMAGE+'@'+manifest['digest'],dataSchema=2,
               managerVersion=installed_desktop_version(),serverManifest=manifest['_signed'],windows=manifest['windows'])
    if manifest.get('_local') is True: state['localPackage']=manifest['windows']['sha256']
    previous=getattr(controller.runtime,'server_bundle',None)
    controller.runtime.server_bundle=archive
    try:
        controller._setup_stage = 'package'
        controller.runtime.pull(state)
        controller._setup_stage = 'journal'
        save(journal,dict(project=project,config=config))
        controller._setup_stage = 'volume'
        controller.runtime.create_volume(state)
        if pending.get('config',{}).get('PAWTALK_PUBLIC_IP',config['PAWTALK_PUBLIC_IP'])!=config['PAWTALK_PUBLIC_IP'] and (controller.runtime.data(state)/'state.json').exists():
            controller.runtime.command(state,config,'rebind')
        write_config(controller.etc/'config.env',config)
        atomic(controller.template,source_file(source,'compose.server.yaml').read_bytes())
        save(controller.state_file,state)
        controller._setup_stage = 'start'
        controller.runtime.start(state,config)
        state['identity']=controller.runtime.healthy(state,config)
        save(controller.state_file,state)
        controller._setup_stage = 'manager-service'
        for action in ['install-manager','start-manager']:
            if host(action,controller.root).returncode: raise RuntimeError('Windows service setup failed')
        remove(journal)
    except Exception:
        try: host('stop-manager',controller.root)
        except (OSError,ValueError,RuntimeError): pass
        try: controller.runtime.stop(state,config)
        except (OSError,ValueError,RuntimeError): pass
        try:
            if controller.state_file.exists() and controller.state().get('project')==project:
                remove(controller.state_file)
                runtime=controller.directory/'runtime.json'
                if runtime.exists(): remove(runtime)
        except OSError: pass
        try: write_config(controller.etc/'config.env',old)
        except OSError: pass
        raise
    finally: controller.runtime.server_bundle=previous
