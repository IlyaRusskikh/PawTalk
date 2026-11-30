import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.admission import initial_invitation, status


class AdmissionTest(unittest.TestCase):
    def fixture(self, initialized=False, address=None, protocol=2, schema=None):
        calls = []
        if protocol == 3:
            link = 'pawtalk://192.0.2.10:18443/' + 'a' * 64 + '/v3#v=3&server=' + 'b' * 32 + '&token=' + 'd' * 64 + '&setup=1'
        else:
            link = ('pawtalk://192.0.2.10:18443/' + 'a' * 64 + '#v=2&server=' + 'b' * 32
                    + '&invite=' + 'c' * 32 + '&token=' + 'd' * 43 + '&setup=1')
        api_schema = (5 if protocol == 3 else 2) if schema is None else schema

        def command(action):
            calls.append(action)
            if action == 'status':
                return json.dumps(dict(apiProtocolVersion=protocol, dataSchema=api_schema,
                                       serverId='b' * 32, initialized=initialized)).encode()
            if action == 'initial-admin':
                return (address or link).encode()
            raise AssertionError(action)
        return command, calls

    def test_initial_link_is_generated_only_before_setup(self):
        command, calls = self.fixture()
        self.assertTrue(initial_invitation(command)['url'].startswith('pawtalk://'))
        self.assertEqual(calls, ['status', 'initial-admin'])
        command, calls = self.fixture(initialized=True)
        self.assertIsNone(initial_invitation(command))
        self.assertEqual(calls, ['status'])

    def test_legacy_and_malformed_status_do_not_authorize_bootstrap(self):
        for value in [dict(apiProtocolVersion=1, dataSchema=1, serverId='b' * 32, initialized=False),
                      dict(apiProtocolVersion=2, dataSchema=2, serverId='b' * 32, initialized=0)]:
            with self.assertRaises(ValueError):
                status(lambda action: json.dumps(value).encode())
        with self.assertRaises(RuntimeError):
            initial_invitation(lambda action: (_ for _ in ()).throw(RuntimeError('offline')))

    def test_protected_standalone_invitation_requires_schema_five_and_exact_scope(self):
        command, calls = self.fixture(protocol=3)
        link = initial_invitation(command)['url']
        self.assertEqual(link, 'pawtalk://192.0.2.10:18443/' + 'a' * 64
                         + '/v3#v=3&server=' + 'b' * 32 + '&token=' + 'd' * 64 + '&setup=1')
        self.assertEqual(calls, ['status', 'initial-admin'])
        command, calls = self.fixture(protocol=3, initialized=True)
        self.assertIsNone(initial_invitation(command))
        self.assertEqual(calls, ['status'])
        command, calls = self.fixture(protocol=3, schema=4)
        with self.assertRaises(ValueError):
            initial_invitation(command)
        self.assertEqual(calls, ['status'])

        for invalid in (link.replace('/v3#', '#'), link.replace('#v=3', '#v=2'),
                        link.replace('b' * 32, 'e' * 32), link.replace('d' * 64, 'd' * 43),
                        link + '&invite=' + 'c' * 32, link + '&setup=1'):
            with self.subTest(address=invalid):
                with self.assertRaises(ValueError):
                    initial_invitation(self.fixture(address=invalid, protocol=3)[0])

    def test_no_password_plaintext_http_or_duplicate_invite_fields(self):
        for address in ['http://192.0.2.10/', 'pawtalk://192.0.2.10:18443/' + 'a' * 64 + '#password=synthetic',
                        self.fixture()[0]('initial-admin').decode() + '&setup=1',
                        self.fixture()[0]('initial-admin').decode().replace('setup=1', 'setup=0')]:
            with self.assertRaises(ValueError):
                initial_invitation(self.fixture(address=address)[0])


if __name__ == '__main__':
    unittest.main()
