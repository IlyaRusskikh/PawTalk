import hashlib
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
from pawtalk_manager import cli, relay_status as status
from pawtalk_manager.controller import _relay_host_mac


class RelayOperatorAssignmentTests(unittest.TestCase):
    binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': '2' * 64, 'generation': '3' * 64, 'runtimeId': '4' * 32}
    head = {'revision': 7, 'operation': '5' * 64, 'digest': '6' * 64}
    intent = dict(action='set', binding='7' * 64, deviceId='8' * 64, expectedRevision=2,
                  runtimeId=binding['runtimeId'], scopes=63, operation='9' * 64)
    secret = b'k' * 32

    def test_operator_frame_authenticates_device_assignment_and_exact_successor(self):
        command = status.build_relay_operator_command(self.intent, self.binding, self.head, self.secret)
        self.assertEqual((len(command), command[0], command[33], command[34]), (243, 6, 1, 63))
        scope = tuple(self.binding.values())
        self.assertEqual(command[211:].hex(), _relay_host_mac(
            self.secret, 'pawtalk-relay-operator-assignment-request-v1', (*scope, command[:211].hex())))
        successor = {'revision': 8, 'operation': self.intent['operation'], 'digest': 'a' * 64}
        result = dict(deviceId=self.intent['deviceId'], binding=self.intent['binding'], assignmentRevision=3,
                      scopes=63, changed=True, operation=self.intent['operation'], revision=8,
                      headOperation=self.intent['operation'], digest=successor['digest'])
        encoded = json.dumps(result).encode()
        fields = (*scope, '8', successor['operation'], successor['digest'], command.hex(), hashlib.sha256(encoded).hexdigest())

        def verify(domain, intent=self.intent):
            mac = _relay_host_mac(self.secret, domain, fields)
            return status.authenticate_relay_operator_reply(bytes.fromhex(mac) + encoded, command, self.secret,
                                                            self.binding, intent, self.head)

        domain = 'pawtalk-relay-operator-assignment-reply-v1'
        self.assertEqual(verify(domain), (result, successor))
        self.assertEqual(status.project_relay_operator_result(result, self.binding['runtimeId'])['scopes'],
                         list(status.RELAY_OPERATOR_SCOPES))
        with self.assertRaises(ValueError):
            verify('pawtalk-relay-intake-control-reply-v1')
        for field, value in (('deviceId', 'f' * 64), ('binding', 'f' * 64), ('expectedRevision', 1), ('scopes', 1)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify(domain, self.intent | {field: value})

    def test_mutation_requires_all_three_values_from_show_and_separate_known_scopes(self):
        args = dict(action='set', binding=self.intent['binding'], device=self.intent['deviceId'], expected_revision=2,
                    runtime=self.binding['runtimeId'], scope=['relay.view'])
        for key in ('binding', 'expected_revision', 'runtime'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                cli.relay_operator_command(None, SimpleNamespace(**(args | {key: None})))
        for values in (['relay.view', 'relay.view'], ['server.administrator'], []):
            with self.subTest(values=values), self.assertRaises(ValueError):
                cli.relay_operator_command(None, SimpleNamespace(**(args | {'scope': values})))

    def test_windows_checks_unchanged_runtime_and_resolved_durable_scope(self):
        before = {key: value for key, value in self.binding.items() if key != 'runtimeId'} | {
            'head': self.head, 'stateBinding': 'b' * 64,
        }
        after = dict(before)
        calls = []

        def native(verb, *, input=None):
            calls.append(verb)
            envelope = {'binding': self.binding, 'stateBinding': before['stateBinding'], 'head': self.head, 'sample': {}}
            if verb == 'relay-operator-native':
                self.assertEqual(json.loads(input), self.intent | {'head': self.head})
                successor = dict(revision=8, operation=self.intent['operation'], digest='c' * 64)
                envelope.update(head=successor, sample=dict(deviceId=self.intent['deviceId'], binding=self.intent['binding'],
                    scopes=63, assignmentRevision=3, changed=True, operation=self.intent['operation'], revision=8,
                    headOperation=self.intent['operation'], digest=successor['digest']))
                after['head'] = successor
            return json.dumps(envelope).encode()

        controller = SimpleNamespace(directory=Path('fixture'))
        with patch.object(status, 'read_windows_relay_control_scope', side_effect=(before, after)):
            self.assertEqual(status.control_windows_relay_operator(controller, self.intent, native)['assignmentRevision'], 3)
        self.assertEqual(calls, ['relay-runtime-status', 'relay-operator-native'])
        calls.clear()
        with patch.object(status, 'read_windows_relay_control_scope', side_effect=(None, before, after)):
            self.assertEqual(status.control_windows_relay_operator(controller, self.intent, native)['assignmentRevision'], 3)
        self.assertEqual(calls, ['relay-runtime-status', 'relay-operator-native'])
        calls.clear()
        attempts = []
        def transient_status(verb, *, input=None):
            attempts.append(verb)
            if attempts == ['relay-runtime-status']:
                raise ValueError('Host status temporarily unavailable')
            return native(verb, input=input)
        with patch.object(status, 'read_windows_relay_control_scope', side_effect=(before, before, after)):
            self.assertEqual(status.control_windows_relay_operator(controller, self.intent, transient_status)['assignmentRevision'], 3)
        self.assertEqual(attempts, ['relay-runtime-status', 'relay-runtime-status', 'relay-operator-native'])
        self.assertEqual(calls, ['relay-runtime-status', 'relay-operator-native'])
        calls.clear()
        with patch.object(status, 'read_windows_relay_control_scope', return_value=before), self.assertRaises(ValueError):
            status.control_windows_relay_operator(controller, self.intent | {'runtimeId': 'd' * 32}, native)
        self.assertEqual(calls, ['relay-runtime-status'])
        with patch.object(status, 'read_windows_relay_control_scope', return_value=before), self.assertRaises(ValueError):
            status.control_windows_relay_operator(controller, self.intent, native)

    def test_windows_retries_only_read_only_operator_show_after_transport_failure(self):
        before = {key: value for key, value in self.binding.items() if key != 'runtimeId'} | {
            'head': self.head, 'stateBinding': 'b' * 64,
        }
        intent = dict(action='show', binding='', deviceId=self.intent['deviceId'], expectedRevision=0,
                      runtimeId=None, scopes=0, operation=self.intent['operation'])
        attempts = []

        def native(verb, *, input=None):
            attempts.append(verb)
            envelope = {'binding': self.binding, 'stateBinding': before['stateBinding'], 'head': self.head, 'sample': {}}
            if verb == 'relay-operator-native':
                self.assertEqual(json.loads(input), intent | {'runtimeId': self.binding['runtimeId'], 'head': self.head})
                if attempts.count(verb) == 1:
                    raise ValueError('Native read temporarily unavailable')
                envelope['sample'] = dict(deviceId=intent['deviceId'], binding=self.intent['binding'],
                    scopes=0, assignmentRevision=2, changed=False, operation=intent['operation'],
                    revision=self.head['revision'], headOperation=self.head['operation'], digest=self.head['digest'])
            return json.dumps(envelope).encode()

        controller = SimpleNamespace(directory=Path('fixture'))
        with patch.object(status, 'read_windows_relay_control_scope', return_value=before):
            result = status.control_windows_relay_operator(controller, intent, native)
        self.assertEqual(result['assignmentRevision'], 2)
        self.assertEqual(attempts, ['relay-runtime-status', 'relay-operator-native',
                                    'relay-runtime-status', 'relay-operator-native'])
