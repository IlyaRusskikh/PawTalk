"""Exercise the native inherited checkpoint channel with an actual Windows pipe."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from uuid import uuid4

_MANAGER = str(Path(__file__).resolve().parents[1] / 'linux')
sys.path.insert(0, _MANAGER)
from pawtalk_manager.relay_host_worker import _checkpoint_capture_scope


class CaptureScopeTests(unittest.TestCase):
    def test_requires_exact_wire_fields_and_matching_limits(self):
        scope = {'binding': {'project': 'pawtalk-' + 'a' * 12, 'relayId': 'b' * 64,
                             'generation': 'c' * 64, 'runtimeId': 'd' * 32},
                 'stateBinding': 'e' * 64, 'secret': 'f' * 64, 'attachmentLimit': 2,
                 'totalLimit': 2048, 'brokerLimit': 1024}
        parsed, secret = _checkpoint_capture_scope(json.dumps(scope).encode('ascii'))
        self.assertEqual(parsed['binding'], scope['binding'])
        self.assertEqual(secret, bytes.fromhex(scope['secret']))
        self.assertNotIn('secret', parsed)
        for replacement in ({'attachmentLimit': True}, {'attachmentLimit': 4097}, {'brokerLimit': 2049}, {'extra': 1}):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                _checkpoint_capture_scope(json.dumps({**scope, **replacement}).encode('ascii'))


@unittest.skipUnless(sys.platform == 'win32', 'Windows overlapped pipe required')
class CheckpointChannelTests(unittest.TestCase):
    def test_inherited_server_pipe_cancels_timed_read_and_reuses_stream(self):
        import _winapi

        address = r'\\.\pipe\PawTalk.Test.Checkpoint.' + uuid4().hex
        with ExitStack() as handles:
            server = _winapi.CreateNamedPipe(address, 0x40080003, 8, 1, 4096, 4096, 100, 0)
            handles.callback(lambda: _winapi.CloseHandle(server) if server is not None else None)
            client = _winapi.CreateFile(address, 0xc0000000, 0, 0, 3, 0x40000000, 0)
            handles.callback(_winapi.CloseHandle, client)
            try:
                _winapi.ConnectNamedPipe(server, overlapped=True)
            except OSError as error:
                if error.winerror != 535:  # ERROR_PIPE_CONNECTED
                    raise
            os.set_handle_inheritable(server, True)
            startup = subprocess.STARTUPINFO(lpAttributeList={'handle_list': [server]})
            worker = (
                f'import sys; sys.path.insert(0, {_MANAGER!r})\n'
                'from pawtalk_manager.windows_relay_archive_handles import _kernel\n'
                'from pawtalk_manager.windows_relay_checkpoint_channel import WindowsRelayCheckpointChannel\n'
                f'channel = WindowsRelayCheckpointChannel(_kernel(), {server})\n'
                'channel.settimeout(0.04)\n'
                'try:\n'
                '    channel.recv(1)\n'
                'except TimeoutError:\n'
                '    channel.settimeout(2)\n'
                '    channel.sendall(b"cancelled")\n'
                'else:\n'
                '    raise AssertionError("pending read failed to time out")\n'
                'assert channel.recv(3) == b"ack"\n'
            )
            child = subprocess.Popen([sys.executable, '-c', worker], startupinfo=startup, close_fds=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                _winapi.CloseHandle(server)
                server = None
                read, _ = _winapi.ReadFile(client, 9, overlapped=True)
                wait = _winapi.WaitForSingleObject(read.event, 5000)
                if wait != 0:
                    read.cancel()
                    read.GetOverlappedResult(True)
                    self.fail('child did not complete its bounded read')
                self.assertEqual(read.GetOverlappedResult(False), (9, 0))
                self.assertEqual(read.getbuffer(), b'cancelled')
                write, _ = _winapi.WriteFile(client, b'ack', overlapped=True)
                self.assertEqual(write.GetOverlappedResult(True), (3, 0))
                _, diagnostic = child.communicate(timeout=5)
                self.assertEqual(child.returncode, 0, diagnostic)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate(timeout=5)


if __name__ == '__main__':
    unittest.main()
