"""Durable Manager publication tests with a controlled paused supervisor."""

from contextlib import contextmanager
from io import BytesIO
import json
import sqlite3
from time import monotonic
import unittest
from unittest.mock import patch

import manager_relay_checkpoint_receiver_test as receiver
from pawtalk_manager.relay_final_checkpoint import (
    _RelayFinalCheckpointPublisher, _STATE_FILE, _checkpoint_transaction, _read_record, _write_record,
)


class FakeCheckpointSupervisor:
    def __init__(self, fixture, observe_resume):
        self.fixture = fixture
        self.observe_resume = observe_resume
        self.capture_count = 0
        self.resume_count = 0
        self.cached_receipt = None
        self.reuse_receipt = False
        self.no_durable_files = False
        self.lost = False
        self.fail_resume = False
        self.paused = True
        self.request = None

    @contextmanager
    def hold_capture(self, request, _deadline):
        self.capture_count += 1
        with self._held(request):
            yield self

    @contextmanager
    def hold_resume(self, request, _deadline):
        with self._held(request):
            yield self

    @contextmanager
    def _held(self, request):
        if self.request is not None or request.wire()['Binding'] != self.fixture.binding:
            raise ValueError('fixture runtime scope changed')
        self.request = request
        self.paused = True
        try:
            yield
        finally:
            self.request = None

    def require_current(self, request):
        if self.request is not request or not self.paused or self.lost:
            raise ValueError('fixture lost the capture or resume gate')

    @property
    def secret(self):
        return self.fixture.secret

    def produce_checkpoint(self, request, _deadline):
        self.require_current(request)
        if self.reuse_receipt:
            return self.cached_receipt
        self.fixture.operation = request.operation_id
        self.cached_receipt = json.dumps(self.fixture.receipt(attachments=False)).encode()
        return self.cached_receipt

    def open_component(self, path, _deadline):
        self.require_current(self.request)
        leaf = path[-1]
        return BytesIO(self.fixture.files[self.fixture.sqlite if leaf == 'membership.sqlite' else self.fixture.broker])

    def require_durable_components(self, request, files, _deadline):
        self.require_current(request)
        if self.no_durable_files or len(files) != 2:
            raise ValueError('fixture staging was not durably retained')

    def resume_writes(self, request, _deadline):
        self.require_current(request)
        self.observe_resume(request)
        self.resume_count += 1
        if self.fail_resume:
            raise OSError('fixture resume interrupted')
        self.paused = False


class RelayFinalCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.fixture = receiver.RelayCheckpointReceiverTests('test_scoped_exact_streams_return_immutable_evidence')
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.path = self.fixture.manager.directory / _STATE_FILE
        self.supervisor = FakeCheckpointSupervisor(self.fixture, self.assert_already_invalidated)
        self.publisher = _RelayFinalCheckpointPublisher(self.fixture.manager, self.supervisor)

    def read(self):
        with _checkpoint_transaction(self.path, monotonic()+5) as (database, _):
            return _read_record(database)

    def assert_already_invalidated(self, request):
        # This separate SQLite connection sees the committed invalidation
        # before the controlled fixture can let its simulated writer resume.
        stored = self.read()
        self.assertEqual(stored.phase, 'writable')
        self.assertEqual(stored.request, request)

    def publish(self, **overrides):
        options = dict(binding=self.fixture.binding, head=self.fixture.head, state_binding=self.fixture.state_binding,
                       attachment_limit=2, total_limit=1024, broker_limit=512, deadline=monotonic()+5)
        options.update(overrides)
        return self.publisher.publish(**options)

    def resume(self, proof, **overrides):
        options = dict(binding=self.fixture.binding, revision=proof.revision, operation_id=proof.request.operation_id,
                       deadline=monotonic()+5)
        options.update(overrides)
        return self.publisher.resume(**options)

    def test_publish_then_invalidate_before_resuming_the_exact_writer(self):
        proof = self.publish()
        self.assertEqual((proof.phase, proof.revision), ('final', 1))
        self.assertEqual(self.read(), proof)
        self.assertTrue(self.supervisor.paused)
        self.assertFalse(self.fixture.manager.backups.exists())
        self.publisher = _RelayFinalCheckpointPublisher(self.fixture.manager, self.supervisor)
        resumed = self.resume(proof)
        self.assertEqual((resumed.phase, resumed.revision), ('writable', 2))
        self.assertEqual(self.read(), resumed)
        self.assertFalse(self.supervisor.paused)
        with self.assertRaises(ValueError):
            self.resume(proof)
        second = self.publish()
        self.assertEqual((second.phase, second.revision), ('final', 3))
        self.assertNotEqual(second.request.operation_id, proof.request.operation_id)

    def test_stale_or_conflicting_authority_cannot_publish_or_resume(self):
        proof = self.publish()
        with self.assertRaisesRegex(ValueError, 'owner or phase'):
            self.publish(binding=dict(self.fixture.binding, runtimeId='9' * 32))
        self.assertEqual(self.supervisor.capture_count, 1)
        with self.assertRaisesRegex(ValueError, 'current final owner'):
            self.resume(proof, binding=dict(self.fixture.binding, runtimeId='9' * 32))
        with self.assertRaisesRegex(ValueError, 'current final owner'):
            self.resume(proof, operation_id='a' * 32)
        self.assertEqual(self.supervisor.resume_count, 0)
        self.assertEqual(self.read(), proof)
        self.resume(proof)
        self.supervisor.reuse_receipt = True
        with self.assertRaisesRegex(ValueError, 'outstanding request'):
            self.publish()
        self.assertEqual(self.read().phase, 'writable')

    def test_a_new_runtime_can_publish_after_previous_final_record_was_invalidated(self):
        first = self.publish()
        self.resume(first)
        self.fixture.binding = dict(self.fixture.binding, runtimeId='9' * 32)
        second = self.publish()
        self.assertEqual((second.phase, second.revision), ('final', 3))
        self.assertEqual(second.request.wire()['Binding'], self.fixture.binding)
        with self.assertRaisesRegex(ValueError, 'current final owner'):
            self.resume(first)

    def test_unretained_components_never_publish_and_corrupt_state_denies_resume(self):
        with self.assertRaisesRegex(ValueError, 'Missing durable'):
            self.publisher.resume(binding=self.fixture.binding, revision=1, operation_id='a' * 32,
                                  deadline=monotonic()+5)
        self.assertFalse(self.path.exists())
        self.supervisor.no_durable_files = True
        with self.assertRaisesRegex(ValueError, 'durably retained'):
            self.publish()
        self.assertFalse(self.path.exists())
        self.supervisor.no_durable_files = False
        proof = self.publish()
        self.path.write_bytes(b'corrupt fixture SQLite')
        with self.assertRaises(sqlite3.DatabaseError):
            self.resume(proof)
        self.assertEqual(self.supervisor.resume_count, 0)

    def test_failure_after_invalidation_cannot_resurrect_checkpoint(self):
        proof = self.publish()
        self.supervisor.fail_resume = True
        with self.assertRaisesRegex(OSError, 'resume interrupted'):
            self.resume(proof)
        self.assertTrue(self.supervisor.paused)
        self.assertEqual(self.read().phase, 'writable')
        with self.assertRaisesRegex(ValueError, 'current final owner'):
            self.resume(proof)

    def test_capture_continuity_loss_after_commit_invalidates_without_resume(self):
        real = self.supervisor.require_current

        def lose_continuity(request):
            if self.path.exists() and self.read().phase == 'final':
                self.supervisor.lost = True
            real(request)

        # Only inject after the durable state is visible on a separate
        # connection. Before commit the new state file may already exist.
        committed_write = False

        def observe_write(*args):
            nonlocal committed_write
            _write_record(*args)
            committed_write = True

        def check(request):
            if committed_write:
                lose_continuity(request)
            else:
                real(request)

        with (patch.object(self.supervisor, 'require_current', side_effect=check),
              patch('pawtalk_manager.relay_final_checkpoint._write_record', side_effect=observe_write)):
            with self.assertRaisesRegex(ValueError, 'lost the capture'):
                self.publish()
        self.assertEqual(self.read().phase, 'invalid')
        self.assertTrue(self.supervisor.paused)
        self.assertEqual(self.supervisor.resume_count, 0)


if __name__ == '__main__':
    unittest.main()
