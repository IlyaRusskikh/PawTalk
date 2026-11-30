import hashlib
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
from pawtalk_manager import relay_status as relay_intake
from pawtalk_manager.controller import _relay_host_mac


class RelayIntakeTests(unittest.TestCase):
    binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': '2' * 64, 'generation': '3' * 64, 'runtimeId': '4' * 32}
    head = {'revision': 7, 'operation': '5' * 64, 'digest': '6' * 64}
    secret = b'k' * 32

    def test_exact_intake_wire_refuses_other_domains_modes_and_predecessors(self):
        command, operation = relay_intake.build_relay_intake_command('pause', self.binding, self.head, self.secret)
        scope = tuple(self.binding.values())
        self.assertEqual(len(command), 170)
        self.assertEqual(command[0], 5)
        self.assertEqual(command[33], 1)
        self.assertEqual(command[138:].hex(), _relay_host_mac(
            self.secret, 'pawtalk-relay-intake-control-request-v1', (*scope, command[:138].hex())))
        successor = {'revision': 8, 'operation': operation, 'digest': '7' * 64}
        result = dict(mode='paused-ingress', operation=operation, changed=True,
                      revision=8, headOperation=operation, digest=successor['digest'])
        encoded = json.dumps(result).encode()
        fields = (*scope, '8', operation, successor['digest'], command.hex(), hashlib.sha256(encoded).hexdigest())

        def verify(domain, action='pause', predecessor=self.head):
            mac = _relay_host_mac(self.secret, domain, fields)
            return relay_intake.authenticate_relay_intake_reply(
                bytes.fromhex(mac) + encoded, command, self.secret, self.binding, action, operation, predecessor)

        domain = 'pawtalk-relay-intake-control-reply-v1'
        self.assertEqual(verify(domain), (result, successor))
        for options in (('pawtalk-relay-runtime-status-reply-v1',), (domain, 'resume'), (domain, 'pause', successor)):
            with self.subTest(options=options), self.assertRaises(ValueError):
                verify(*options)

    def test_windows_uses_exact_runtime_and_durable_successor(self):
        before = {key: value for key, value in self.binding.items() if key != 'runtimeId'} | {
            'head': self.head, 'stateBinding': 'c' * 64,
        }
        after = dict(before)
        calls = []

        def native(verb, *, input=None):
            calls.append(verb)
            envelope = {'binding': self.binding, 'stateBinding': before['stateBinding'], 'head': self.head, 'sample': {}}
            if verb == 'relay-intake-native':
                command = json.loads(input)
                self.assertEqual(command['action'], 'pause')
                self.assertEqual(command['runtimeId'], self.binding['runtimeId'])
                self.assertEqual(command['head'], self.head)
                successor = {'revision': 8, 'operation': command['operation'], 'digest': 'd' * 64}
                after['head'] = successor
                envelope.update(head=successor, sample=dict(mode='paused-ingress', operation=command['operation'],
                    changed=True, revision=8, headOperation=command['operation'], digest=successor['digest']))
            return json.dumps(envelope).encode()

        controller = SimpleNamespace(directory=Path('fixture'))
        with patch.object(relay_intake, 'read_windows_relay_control_scope', side_effect=(before, after)):
            self.assertEqual(relay_intake.control_windows_relay_intake(controller, 'pause', native),
                             {'mode': 'paused-ingress', 'changed': True, 'runtimeId': self.binding['runtimeId']})
        self.assertEqual(calls, ['relay-runtime-status', 'relay-intake-native'])
        calls.clear()
        with patch.object(relay_intake, 'read_windows_relay_control_scope', return_value=before), self.assertRaises(ValueError):
            relay_intake.control_windows_relay_intake(controller, 'pause', native, expected_runtime='0' * 32)
        self.assertEqual(calls, ['relay-runtime-status'])
        with patch.object(relay_intake, 'read_windows_relay_control_scope', return_value=before), self.assertRaises(ValueError):
            relay_intake.control_windows_relay_intake(controller, 'pause', native)
