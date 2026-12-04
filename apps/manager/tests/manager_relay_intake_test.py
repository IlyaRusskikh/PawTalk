import hashlib
import json
from pathlib import Path
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
from pawtalk_manager import cli, relay_status as relay_intake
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
        def sample(mode='running', age=0):
            return dict(version=1, serverId='7' * 32, observedAtMs=time.time_ns() // 1_000_000 - age,
                        desiredMode=mode, appliedMode=mode, health='healthy', pressure='normal')
        observation = sample()

        def native(verb, *, input=None):
            calls.append(verb)
            envelope = {'binding': self.binding, 'stateBinding': before['stateBinding'], 'head': self.head, 'sample': observation}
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
            self.assertEqual(relay_intake.control_windows_relay_intake(
                                 controller, 'pause', native, self.binding['runtimeId'],
                                 relay_intake.relay_intake_head_token(self.head)),
                             {'mode': 'paused-ingress', 'changed': True, 'runtimeId': self.binding['runtimeId']})
        self.assertEqual(calls, ['relay-runtime-status', 'relay-intake-native'])
        calls.clear()
        with patch.object(relay_intake, 'read_windows_relay_control_scope', return_value=before), self.assertRaises(ValueError):
            relay_intake.control_windows_relay_intake(controller, 'pause', native, expected_runtime='0' * 32)
        self.assertEqual(calls, ['relay-runtime-status'])
        changed_head_same_digest = self.head | {'revision': 8, 'operation': 'a' * 64}
        for observation, token in ((sample(), relay_intake.relay_intake_head_token(changed_head_same_digest)),
                                   (sample('paused-ingress'), relay_intake.relay_intake_head_token(self.head)),
                                   (sample(age=7000), relay_intake.relay_intake_head_token(self.head))):
            calls.clear()
            with patch.object(relay_intake, 'read_windows_relay_control_scope', return_value=before), self.assertRaises(ValueError):
                relay_intake.control_windows_relay_intake(controller, 'pause', native, self.binding['runtimeId'], token)
            self.assertEqual(calls, ['relay-runtime-status'])
        with patch.object(relay_intake, 'read_windows_relay_control_scope', return_value=before), self.assertRaises(ValueError):
            relay_intake.control_windows_relay_intake(controller, 'pause', native)

    def test_desktop_intake_requires_capability_and_exact_action_payload(self):
        runtime_id = self.binding['runtimeId']
        token = relay_intake.relay_intake_head_token(self.head)
        capability = {'action': 'resume', 'runtimeId': runtime_id, 'headToken': token}
        overview = {'hostState': 'checkpoint', 'recovery': {}, 'runtimeObservation': {'state': {'appliedMode': 'paused-ingress'}}}
        controller = SimpleNamespace(directory=Path('fixture'))
        with (patch.object(cli, 'WINDOWS', True), patch.object(cli, '_relay_warning_preferences', return_value=None),
              patch.object(cli, '_windows_relay_runtime_overview', side_effect=lambda *a, **k: overview | {'intakeControl': capability}),
              patch.object(cli, '_windows_relay_intake') as control):
            control.side_effect = ValueError('unsupported old server')
            rejected = cli.desktop_execute(controller, 'relay-overview', {})
            self.assertNotIn('intakeControl', rejected)
            self.assertEqual(rejected['runtimeObservation'], overview['runtimeObservation'])
            control.assert_called_once_with(controller, 'status', runtime_id, token, timeout=2)
            control.side_effect = None
            control.return_value = {'mode': 'paused-ingress', 'runtimeId': runtime_id, 'changed': False}
            self.assertEqual(cli.desktop_execute(controller, 'relay-overview', {})['intakeControl'], capability)
            control.reset_mock()
            for invalid in (capability | {'action': 'status'}, capability | {'runtimeId': token},
                            capability | {'headToken': runtime_id}, capability | {'extra': True}):
                with self.assertRaises(ValueError):
                    cli.desktop_execute(controller, 'relay-intake', invalid)
            control.assert_not_called()
            cli.desktop_execute(controller, 'relay-intake', capability)
            control.assert_called_once_with(controller, 'resume', runtime_id, token)
