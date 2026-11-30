"""Use an explicitly inherited Windows checkpoint pipe with bounded I/O."""

from contextlib import contextmanager
import ctypes
from ctypes import wintypes as w
import math
import ntpath
import os
import stat
import time

from .native import _pin_candidate_directory, _windows_file_information
from .windows_relay_archive_handles import _evidence_path, _kernel


class _Overlapped(ctypes.Structure):
    _fields_ = [('Internal', ctypes.c_size_t), ('InternalHigh', ctypes.c_size_t),
                ('Offset', w.DWORD), ('OffsetHigh', w.DWORD), ('hEvent', w.HANDLE)]


class _IOStatusBlock(ctypes.Structure):
    _fields_ = [('StatusOrPointer', ctypes.c_void_p), ('Information', ctypes.c_size_t)]


class WindowsRelayCheckpointChannel:
    def __init__(self, api, handle):
        self.api = api
        self.handle = handle
        self.timeout = None
        self._verify_pipe()

    def _verify_pipe(self):
        api = self.api
        get_info = api.GetNamedPipeInfo
        get_info.argtypes = (w.HANDLE, *(w.LPDWORD,) * 4)
        get_info.restype = w.BOOL
        get_state = api.GetNamedPipeHandleStateW
        get_state.argtypes = (w.HANDLE, *(w.LPDWORD,) * 4, w.LPWSTR, w.DWORD)
        get_state.restype = w.BOOL
        get_server = api.GetNamedPipeServerProcessId
        get_client = api.GetNamedPipeClientProcessId
        for get_pid in (get_server, get_client):
            get_pid.argtypes = (w.HANDLE, w.LPDWORD)
            get_pid.restype = w.BOOL
        flags, state, server, client = (w.DWORD() for _ in range(4))
        if (api.GetFileType(self.handle) != 3  # FILE_TYPE_PIPE
                or not get_info(self.handle, ctypes.byref(flags), None, None, None)
                or flags.value & 5 != 1  # server end and byte type
                or not get_state(self.handle, ctypes.byref(state), None, None, None, None, 0)
                or state.value & 3  # blocking, byte read mode
                or not get_server(self.handle, ctypes.byref(server)) or not get_client(self.handle, ctypes.byref(client))
                or server.value == 0 or server.value != client.value or server.value == os.getpid()):
            raise ValueError('Invalid inherited Windows Relay checkpoint pipe')
        # Both endpoints were opened by the native Go owner. Server inherited
        # the opposite endpoint and proves its exact scope in the wire challenge.
        query = ctypes.WinDLL('ntdll').NtQueryInformationFile
        query.argtypes = (w.HANDLE, ctypes.POINTER(_IOStatusBlock), w.LPVOID, w.ULONG, ctypes.c_int)
        query.restype = ctypes.c_long
        mode = w.ULONG()
        if (query(self.handle, ctypes.byref(_IOStatusBlock()), ctypes.byref(mode), ctypes.sizeof(mode), 16) != 0
                or mode.value & 0x30):  # FileModeInformation, synchronous I/O flags
            raise ValueError('Windows Relay checkpoint pipe must support overlapped I/O')

        api.CreateEventW.argtypes = (w.LPVOID, w.BOOL, w.BOOL, w.LPCWSTR)
        api.CreateEventW.restype = w.HANDLE
        api.WaitForSingleObject.argtypes = (w.HANDLE, w.DWORD)
        api.WaitForSingleObject.restype = w.DWORD
        api.CancelIoEx.argtypes = (w.HANDLE, ctypes.POINTER(_Overlapped))
        api.CancelIoEx.restype = w.BOOL
        api.GetOverlappedResult.argtypes = (w.HANDLE, ctypes.POINTER(_Overlapped), w.LPDWORD, w.BOOL)
        api.GetOverlappedResult.restype = w.BOOL
        for operation in (api.ReadFile, api.WriteFile):
            operation.argtypes = (w.HANDLE, w.LPVOID, w.DWORD, w.LPDWORD, ctypes.POINTER(_Overlapped))
            operation.restype = w.BOOL

    def settimeout(self, timeout):
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 5:
            raise ValueError('Invalid Windows Relay checkpoint I/O deadline')
        self.timeout = timeout

    def sendall(self, data):
        deadline = self._deadline()
        if self._transfer(self.api.WriteFile, ctypes.create_string_buffer(data), len(data), deadline) != len(data):
            raise OSError('Incomplete Windows Relay checkpoint pipe write')

    def recv(self, count):
        if not 0 < count <= 64 * 1024:
            raise ValueError('Invalid Windows Relay checkpoint pipe read size')
        deadline = self._deadline()
        buffer = ctypes.create_string_buffer(count)
        try:
            received = self._transfer(self.api.ReadFile, buffer, count, deadline)
        except OSError as error:
            if getattr(error, 'winerror', None) in (109, 232, 233):  # disconnected pipe
                return b''
            raise
        return buffer.raw[:received]

    def _deadline(self):
        if self.timeout is None:
            raise ValueError('Missing Windows Relay checkpoint I/O deadline')
        return time.monotonic() + self.timeout

    def _transfer(self, operation, buffer, count, deadline):
        api = self.api
        event = api.CreateEventW(None, True, False, None)
        if not event:
            raise ctypes.WinError(ctypes.get_last_error())
        active = _Overlapped(hEvent=event)
        received = w.DWORD()
        try:
            if not operation(self.handle, buffer, count, None, ctypes.byref(active)):
                status = ctypes.get_last_error()
                if status != 997:  # ERROR_IO_PENDING
                    raise ctypes.WinError(status)
                remaining = max(0, math.ceil((deadline - time.monotonic()) * 1000))
                status = api.WaitForSingleObject(event, remaining)
                if status != 0:  # WAIT_OBJECT_0
                    wait_error = ctypes.get_last_error()
                    api.CancelIoEx(self.handle, ctypes.byref(active))
                    # CancelIoEx is asynchronous. Drain completion before the
                    # ctypes buffer, event and OVERLAPPED can leave this scope.
                    api.GetOverlappedResult(self.handle, ctypes.byref(active), ctypes.byref(received), True)
                    if status == 258:  # WAIT_TIMEOUT
                        raise TimeoutError('Windows Relay checkpoint pipe timed out')
                    raise ctypes.WinError(wait_error)
            if not api.GetOverlappedResult(self.handle, ctypes.byref(active), ctypes.byref(received), False):
                raise ctypes.WinError(ctypes.get_last_error())
            if time.monotonic() >= deadline:
                raise TimeoutError('Windows Relay checkpoint pipe deadline expired')
            return received.value
        finally:
            api.CloseHandle(event)


@contextmanager
def pin_windows_checkpoint_stage(control, runtime, handle):
    control, stage = _evidence_path(control, ('relay-checkpoint-stage-' + runtime,))
    api = _kernel()
    information = _windows_file_information(api, handle)
    path, filesystem = ctypes.create_unicode_buffer(32768), ctypes.create_unicode_buffer(16)
    length = api.GetFinalPathNameByHandleW(handle, path, len(path), 0)
    if (api.GetDriveTypeW(control.anchor) != 3 or api.GetFileType(handle) != 1
            or information.attributes & (stat.FILE_ATTRIBUTE_DIRECTORY | stat.FILE_ATTRIBUTE_REPARSE_POINT)
            != stat.FILE_ATTRIBUTE_DIRECTORY or not (information.indexHigh or information.indexLow)
            or not 0 < length < len(path) or ntpath.normcase(path.value) != ntpath.normcase('\\\\?\\' + str(stage))
            or not api.GetVolumeInformationByHandleW(handle, None, 0, None, None, None, filesystem, len(filesystem))
            or filesystem.value != 'NTFS'):
        raise ValueError('Invalid inherited Windows Relay checkpoint stage')
    inherited = {'volumeSerial': f'{information.serial:08x}', 'fileIndex': f'{information.indexHigh:08x}{information.indexLow:08x}'}
    with _pin_candidate_directory(stage) as pinned:
        if pinned != inherited:
            raise ValueError('Inherited Windows Relay checkpoint stage does not match the selected directory')
        yield stage, pinned
