"""Private local Windows host-authority worker, started by the native Manager."""

import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import sys
import time

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pawtalk_manager.config import lock
from pawtalk_manager.controller import (
    Controller, _RELAY_HOST_SOCKET_LIMIT, _relay_host_binding_scope, _require_relay_host_secret,
    _reject_relay_socket_json_constant, _unique_relay_socket_json_object,
)

_CALL_LIMIT_MS = 5000
_WORKER_FRAME_LIMIT = _RELAY_HOST_SOCKET_LIMIT + 8


def _read_frame(stream):
    header = stream.read(4)
    if not header:
        return None
    if len(header) != 4:
        raise ValueError('Incomplete Relay worker frame')
    length = int.from_bytes(header, 'big')
    if not 1 <= length <= _WORKER_FRAME_LIMIT:
        raise ValueError('Invalid Relay worker frame length')
    body = stream.read(length)
    if len(body) != length:
        raise ValueError('Incomplete Relay worker frame body')
    return body


def _write_frame(stream, body):
    stream.write(len(body).to_bytes(4, 'big') + body)
    stream.flush()


def _windows_kernel():
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.GetProcessId.argtypes = (wintypes.HANDLE,)
    kernel.GetProcessId.restype = wintypes.DWORD
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.SetHandleInformation.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD)
    kernel.SetHandleInformation.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    return kernel


def _local_system(kernel):
    security = ctypes.WinDLL('advapi32', use_last_error=True)
    security.OpenProcessToken.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
    security.GetTokenInformation.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                             wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
    security.IsWellKnownSid.argtypes = (ctypes.c_void_p, ctypes.c_int)
    token = wintypes.HANDLE()
    if not security.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
        return False
    try:
        needed = wintypes.DWORD()
        security.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))  # TokenUser
        if not 0 < needed.value <= 1024:
            return False
        buffer = ctypes.create_string_buffer(needed.value)
        if not security.GetTokenInformation(token, 1, buffer, needed, ctypes.byref(needed)):
            return False
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        return bool(sid and security.IsWellKnownSid(sid, 22))  # WinLocalSystemSid
    finally:
        kernel.CloseHandle(token)


def _process_liveness(kernel, manager, server):
    manager_pid, server_pid = kernel.GetProcessId(manager), kernel.GetProcessId(server)
    if not manager_pid or not server_pid or manager_pid == server_pid:
        raise ValueError('Invalid pinned Relay worker processes')
    for handle in (manager, server):
        if not kernel.SetHandleInformation(handle, 1, 0):  # HANDLE_FLAG_INHERIT
            raise ValueError('Unable to protect Relay worker process handles')

    def require_live():
        for handle in (manager, server):
            if kernel.WaitForSingleObject(handle, 0) != 258:  # WAIT_TIMEOUT
                raise ValueError('Relay worker launch has exited')

    require_live()
    return require_live


def _serve(controller, incoming, outgoing, require_live):
    controller.relay_recovery._require_admin()
    initial = _read_frame(incoming)
    if initial is None:
        return
    secret, scope = initial[:32], initial[32:]
    _require_relay_host_secret(secret, 'worker')
    binding = json.loads(scope.decode('utf-8'), object_pairs_hook=_unique_relay_socket_json_object,
                         parse_constant=_reject_relay_socket_json_constant)
    project, relay_id, generation, _ = _relay_host_binding_scope(binding, 'worker')
    with lock(controller.directory / 'relay-supervisor.lock', timeout=0):
        with lock(controller.relay_recovery.lock_file, timeout=5):
            require_live()
            state, authority = controller._qualified_relay_authority_locked(relay_id=relay_id)
            if state['project'] != project or authority['generation'] != generation or authority.get('relayId') != relay_id:
                raise ValueError('Relay worker does not match the installed authority')
        require_live()
        _write_frame(outgoing, b'ready')
        while (frame := _read_frame(incoming)) is not None:
            require_live()
            if len(frame) <= 8:
                raise ValueError('Invalid Relay worker request frame')
            expires = int.from_bytes(frame[:8], 'big')
            remaining = expires - time.time_ns() // 1_000_000
            if not 0 < remaining <= _CALL_LIMIT_MS:
                _write_frame(outgoing, b'')
                continue
            deadline = time.monotonic() + remaining / 1000
            try:
                response = controller.relay_recovery.handle_runtime_request(frame[8:], binding, secret, deadline, require_live)
            except (OSError, ValueError, RecursionError):
                response = b''
            require_live()
            _write_frame(outgoing, response)


def main(args):
    if sys.platform != 'win32' or len(args) != 3:
        return 1
    root = Path(args[0])
    try:
        kernel = _windows_kernel()
        if not root.is_absolute() or not _local_system(kernel):
            return 1
        manager, server = map(int, args[1:])
        if not 0 < manager <= sys.maxsize or not 0 < server <= sys.maxsize:
            return 1
        live = _process_liveness(kernel, manager, server)
        _serve(Controller(root), sys.stdin.buffer, sys.stdout.buffer, live)
        return 0
    except (OSError, ValueError, RecursionError):
        return 1


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
