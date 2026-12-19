"""Read private Relay recovery evidence from protected local NTFS handles."""

from contextlib import ExitStack, contextmanager
import ntpath
import os
from pathlib import Path
import re
import stat
import sys


def _ordinary_component(name):
    return (isinstance(name, str) and bool(name) and name not in ('.', '..')
            and not name.endswith(('.', ' ')) and not ntpath.isreserved(name)
            and not any(char in '<>:"/\\|?*' or ord(char) < 32 for char in name))


def _evidence_path(control, relative_parts):
    control = Path(control)
    if (not control.is_absolute() or not re.fullmatch(r'[A-Za-z]:', control.drive)
            or not all(_ordinary_component(part) for part in control.parts[1:])
            or isinstance(relative_parts, (str, bytes))):
        raise ValueError('Invalid Windows Relay evidence path')
    parts = tuple(relative_parts)
    if not parts or not all(_ordinary_component(part) for part in parts):
        raise ValueError('Invalid Windows Relay evidence path')
    return control, control.joinpath(*parts)


def _kernel():
    from ctypes import WinDLL
    from ctypes import wintypes as w

    api = WinDLL('kernel32', use_last_error=True)
    api.CreateFileW.argtypes = (w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE)
    api.CreateFileW.restype = w.HANDLE
    api.CloseHandle.argtypes = (w.HANDLE,)
    api.CloseHandle.restype = w.BOOL
    api.GetDriveTypeW.argtypes = (w.LPCWSTR,)
    api.GetDriveTypeW.restype = w.UINT
    api.GetFileType.argtypes = (w.HANDLE,)
    api.GetFileType.restype = w.DWORD
    api.GetFinalPathNameByHandleW.argtypes = (w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD)
    api.GetFinalPathNameByHandleW.restype = w.DWORD
    api.GetVolumeInformationByHandleW.argtypes = (
        w.HANDLE, w.LPWSTR, w.DWORD, w.LPDWORD, w.LPDWORD, w.LPDWORD, w.LPWSTR, w.DWORD)
    api.GetVolumeInformationByHandleW.restype = w.BOOL
    api.LocalFree.argtypes = (w.HANDLE,)
    api.LocalFree.restype = w.HANDLE
    return api


def _valid_protected_manager_aces(aces, *, data_owner=False, directory=False):
    system, local_service, administrators = 22, 23, 26
    split_read = len(aces) == 4 and not data_owner
    if len(aces) != 3 and not split_read:
        return False
    full = (0x1F01FF, 0x10000000)  # FILE_ALL_ACCESS or GENERIC_ALL
    local_access = (0x1301BF,) if data_owner else (0x1200A9, 0xA0000000)
    expected = {system: full, administrators: full, local_service: local_access}
    for index, (principal, flags, mask) in enumerate(aces):
        if split_read and index == 3:
            if principal != local_service or flags != 0x0B or mask != 0xA0000000:
                return False
            continue
        if principal not in expected or flags not in (0, 3):
            return False
        if directory and (not split_read or principal != local_service) and flags != 3:
            return False
        if split_read and principal == local_service and (flags != 0 or mask != 0x1200A9):
            return False
        if mask not in expected.pop(principal):
            return False
    return not expected


def _protected_manager_acl(api, handle, *, data_owner=False, directory=False):
    from ctypes import POINTER, Structure, WinDLL, addressof, byref, cast, sizeof
    from ctypes import wintypes as w

    class AclSize(Structure):
        _fields_ = [('ace_count', w.DWORD), ('bytes_in_use', w.DWORD), ('bytes_free', w.DWORD)]

    class AccessAllowedAce(Structure):
        _fields_ = [('type', w.BYTE), ('flags', w.BYTE), ('size', w.WORD),
                    ('mask', w.DWORD), ('sid_start', w.DWORD)]

    advapi = WinDLL('advapi32', use_last_error=True)
    advapi.GetSecurityInfo.argtypes = (w.HANDLE, w.DWORD, w.DWORD, *(POINTER(w.LPVOID),) * 5)
    advapi.GetSecurityInfo.restype = w.DWORD
    advapi.GetSecurityDescriptorControl.argtypes = (w.LPVOID, POINTER(w.WORD), w.LPDWORD)
    advapi.GetSecurityDescriptorControl.restype = w.BOOL
    advapi.GetAclInformation.argtypes = (w.LPVOID, w.LPVOID, w.DWORD, w.DWORD)
    advapi.GetAclInformation.restype = w.BOOL
    advapi.GetAce.argtypes = (w.LPVOID, w.DWORD, POINTER(w.LPVOID))
    advapi.GetAce.restype = w.BOOL
    advapi.IsWellKnownSid.argtypes = (w.LPVOID, w.DWORD)
    advapi.IsWellKnownSid.restype = w.BOOL

    # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
    owner, dacl, descriptor = w.LPVOID(), w.LPVOID(), w.LPVOID()
    status = advapi.GetSecurityInfo(handle, 1, 5, byref(owner), None, byref(dacl), None, byref(descriptor))
    try:
        if status or not descriptor or not owner or not dacl:
            return False
        system, local_service, administrators = 22, 23, 26
        if not (advapi.IsWellKnownSid(owner, system) or advapi.IsWellKnownSid(owner, administrators)):
            return False
        control, revision, acl_size = w.WORD(), w.DWORD(), AclSize()
        if (not advapi.GetSecurityDescriptorControl(descriptor, byref(control), byref(revision))
                or not control.value & 0x1000  # SE_DACL_PROTECTED
                or not advapi.GetAclInformation(dacl, byref(acl_size), sizeof(acl_size), 2)
                or acl_size.ace_count not in (3, 4) or (data_owner and acl_size.ace_count != 3)):
            return False
        # NTFS may split inherited GRGX into a mapped effective ACE plus a
        # final inherit-only ACE. Match only the native Host's exact form.
        aces = []
        for index in range(acl_size.ace_count):
            pointer = w.LPVOID()
            if not advapi.GetAce(dacl, index, byref(pointer)) or not pointer:
                return False
            ace = cast(pointer, POINTER(AccessAllowedAce)).contents
            if ace.type != 0 or ace.size < sizeof(ace):
                return False
            sid = addressof(ace) + AccessAllowedAce.sid_start.offset
            principal = next((kind for kind in (system, administrators, local_service)
                              if advapi.IsWellKnownSid(sid, kind)), None)
            aces.append((principal, ace.flags, ace.mask))
        return _valid_protected_manager_aces(aces, data_owner=data_owner, directory=directory)
    finally:
        if descriptor:
            api.LocalFree(descriptor)


def _open_pinned(api, path, *, directory, require_acl, data_owner=False):
    from ctypes import WinError, create_unicode_buffer, get_last_error
    from ctypes import wintypes as w
    from .native import _windows_file_information

    extended = '\\\\?\\' + str(path)
    # Read data and metadata only, FILE_SHARE_READ, OPEN_EXISTING, and
    # FILE_FLAG_OPEN_REPARSE_POINT. Backup semantics permits a directory handle.
    access = 0x20081 if directory else 0x80000000
    flags = 0x00200000 | (0x02000000 if directory else 0)
    handle = api.CreateFileW(extended, access, 1, None, 3, flags, None)
    if handle == w.HANDLE(-1).value:
        raise WinError(get_last_error())
    try:
        info = _windows_file_information(api, handle)
        reached = create_unicode_buffer(32768)
        filesystem = create_unicode_buffer(16)
        length = api.GetFinalPathNameByHandleW(handle, reached, len(reached), 0)
        if (api.GetFileType(handle) != 1 or info.attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or bool(info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY) != directory
                or not (info.indexHigh or info.indexLow) or (not directory and info.links != 1)):
            raise ValueError('Unqualified Windows Relay evidence object')
        if not 0 < length < len(reached) or ntpath.normcase(reached.value) != ntpath.normcase(extended):
            raise ValueError('Unqualified Windows Relay evidence location')
        if (not api.GetVolumeInformationByHandleW(handle, None, 0, None, None, None, filesystem, len(filesystem))
                or filesystem.value != 'NTFS'):
            raise ValueError('Unqualified Windows Relay evidence filesystem')
        if require_acl and not _protected_manager_acl(api, handle, directory=directory):
            raise ValueError('Unqualified Windows Relay evidence control ACL')
        if data_owner and not _protected_manager_acl(api, handle, data_owner=True, directory=directory):
            raise ValueError('Unqualified Windows Relay evidence data ACL')
        return handle
    except BaseException:
        api.CloseHandle(handle)
        raise


@contextmanager
def open_windows_relay_evidence(control, relative_parts):
    """Keep the exact protected NTFS file and all of its ancestors pinned."""
    if sys.platform != 'win32':
        raise PermissionError('Windows Relay evidence requires Windows')
    control, path = _evidence_path(control, relative_parts)
    api = _kernel()
    if api.GetDriveTypeW(control.anchor) != 3:  # DRIVE_FIXED
        raise ValueError('Windows Relay evidence requires a local fixed NTFS volume')
    with ExitStack() as directories:
        for directory in reversed(path.parents):
            protected = directory == control or control in directory.parents
            handle = _open_pinned(api, directory, directory=True, require_acl=protected)
            directories.callback(api.CloseHandle, handle)
        with _read_windows_pinned_file(api, path, require_acl=True) as stream:
            yield stream


@contextmanager
def _read_windows_pinned_file(api, path, *, require_acl, data_owner=False):
    import msvcrt

    handle = _open_pinned(api, path, directory=False, require_acl=require_acl, data_owner=data_owner)
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        api.CloseHandle(handle)
        raise
    try:
        stream = os.fdopen(descriptor, 'rb')
    except BaseException:
        os.close(descriptor)
        raise
    with stream:
        yield stream
