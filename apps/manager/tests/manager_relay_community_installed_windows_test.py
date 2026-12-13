"""Opt-in native EAR-23 Community-only bridge smoke for a current Windows Server.

This verifies the actual Manager Python launch and Server process, but it does
not exercise the installed SCM service or qualify a production bridge artifact.
Run with PAWTALK_EAR23_WINDOWS_SERVER_EXE pointing at an independently built
current-source Windows Server executable. The allowlist is patched only in this
test process and is never written to the installed Manager.
"""

import hashlib
import json
import os
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import native, release


@unittest.skipUnless(sys.platform == 'win32' and os.environ.get('PAWTALK_EAR23_WINDOWS_SERVER_EXE'),
                     'requires Windows and an explicit current-source Server executable')
class InstalledCommunityBridgeSmoke(unittest.TestCase):
    def test_corrupt_relay_floor_starts_real_community_without_relay(self):
        source = Path(os.environ['PAWTALK_EAR23_WINDOWS_SERVER_EXE']).resolve(strict=True)
        livekit = Path(__file__).resolve().parents[3] / 'resources/server/livekit-server.exe'
        self.assertTrue(livekit.is_file(), 'current Windows LiveKit executable is required')
        with tempfile.TemporaryDirectory(prefix='pawtalk-ear23-community-') as temporary:
            root = Path(temporary)
            control = root / 'var/lib/pawtalk-manager'
            control.mkdir(parents=True)
            server_dir = root / 'opt/pawtalk-server/0.0.0'
            server_dir.mkdir(parents=True)
            server = server_dir / 'pawtalk-server.exe'
            media = server_dir / 'livekit-server.exe'
            shutil.copyfile(source, server)
            shutil.copyfile(livekit, media)
            checksums = {name: hashlib.sha256(path.read_bytes()).hexdigest()
                         for name, path in ((server.name, server), (media.name, media))}
            archive = root / 'PawTalk.Server.0.0.0.windows-x64.zip'
            with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_STORED) as output:
                output.write(server, server.name)
                output.write(media, media.name)
            archive_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
            (server_dir / 'verified.json').write_text(
                json.dumps({'sha256': archive_sha, 'files': checksums}), encoding='utf-8')
            project = 'pawtalk-' + 'a' * 12
            with socket.socket() as listener:
                listener.bind(('127.0.0.1', 0))
                port = listener.getsockname()[1]
            state = {'project': project, 'volume': project, 'version': '0.0.0',
                     'windows': {'sha256': archive_sha}}
            config = {'PAWTALK_PUBLIC_IP': '127.0.0.1', 'PAWTALK_PORT': str(port),
                      'PAWTALK_UPDATE_PROXY': 'false',
                      'PAWTALK_RELAY_INHERITED': 'must-be-removed-before-launch'}
            (control / 'runtime.json').write_text(json.dumps({'state': state, 'config': config}), encoding='utf-8')
            floor = control / release.FLOOR_FILE
            floor.write_bytes(b'{corrupt Relay floor')
            result = []

            def serve():
                try:
                    result.append(native.serve(root))
                except BaseException as error:
                    result.append(error)

            with patch.object(release, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',
                              {'compose': set(), 'windows': {archive_sha}}):
                self.assertEqual(release.community_start_mode(control, state, windows=True), 'community-only')
                native.check_windows_community_start(root)
                release.record_community_only_bridge(control, state, windows=True)
                native.check_windows_community_start_ready(root)
                worker = threading.Thread(target=serve, name='ear23-community-only', daemon=True)
                worker.start()
                try:
                    context = ssl._create_unverified_context()
                    deadline = time.monotonic() + 40
                    statuses = {}
                    while time.monotonic() < deadline and worker.is_alive():
                        try:
                            for path in ('/api/config', '/healthz', '/rtc/'):
                                with urllib.request.urlopen(f'https://127.0.0.1:{port}{path}',
                                                            context=context, timeout=2) as response:
                                    statuses[path] = response.status
                            break
                        except (OSError, urllib.error.URLError):
                            time.sleep(0.2)
                    self.assertEqual(statuses, {'/api/config': 200, '/healthz': 200, '/rtc/': 200},
                                     f'Community routes unavailable; Server result={result!r}')
                    self.assertEqual(floor.read_bytes(), b'{corrupt Relay floor')
                    self.assertTrue((control / release.COMMUNITY_ONLY_BRIDGE_FILE).is_file())
                    # Use an actual Relay namespace: an unknown /api path also
                    # returns 426 and would make this assertion a false positive.
                    with self.assertRaises(urllib.error.HTTPError) as denied:
                        urllib.request.urlopen(f'https://127.0.0.1:{port}/api/dm/v1/capabilities',
                                               context=context, timeout=2)
                    self.assertEqual(denied.exception.code, 426)
                    denied.exception.close()
                finally:
                    stop = root / 'var/log/pawtalk/stop-server'
                    stop.parent.mkdir(parents=True, exist_ok=True)
                    stop.touch()
                    worker.join(timeout=20)
                self.assertFalse(worker.is_alive(), 'Community-only Server did not stop')
                self.assertEqual(result, [0])


if __name__ == '__main__':
    unittest.main()
