"""Retain and retire the exact Windows Relay checkpoint under the native owner's lease."""

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import shutil
import sys

from .controller import _remaining_relay_host_window, _require_relay_host_secret
from .native import _pin_candidate_directory
from .platforms import secure
from .relay_checkpoint import RelayCheckpointComponent, _check_owner, _hex
from .relay_checkpoint_storage import _CopyingCheckpointStream, _valid_component
from .relay_checkpoint_wire import capture_retained_relay_checkpoint_receipt
from .relay_final_checkpoint import _RelayFinalCheckpointPublisher, _manifest_bytes
from .windows_relay_archive_handles import _evidence_path, _kernel, _open_pinned, _read_windows_pinned_file


class _WindowsCheckpointRetention:
    def __init__(self, controller, staging, operation):
        self.staging = staging
        self.operation = operation
        self.target = controller.directory / 'relay-checkpoints'
        self.pending = self.target / ('.pending-' + operation)
        self.output = None
        self.copied = []
        self.keep = False

    def open(self):
        try:
            self.target.mkdir()
        except FileExistsError:
            pass
        else:
            secure(self.target)
        api = _kernel()
        api.CloseHandle(_open_pinned(api, self.target, directory=True, require_acl=True))
        self.pending.mkdir()
        self.output = self.pending

    @contextmanager
    def open_component(self, path, deadline):
        if _valid_component(path) != self.operation or self.output != self.pending or any(file.path == path for file in self.copied):
            raise ValueError('Windows Relay checkpoint retention scope mismatch')
        _remaining_relay_host_window(deadline, 'Windows checkpoint retention')
        destination = Path('\\\\?\\' + str(self.pending.joinpath(*path[1:])))
        destination.parent.mkdir(exist_ok=True)
        api = _kernel()
        with ExitStack() as pins:
            for length in range(1, len(path)):
                handle = _open_pinned(api, self.staging.joinpath(*path[:length]), directory=True, require_acl=False)
                pins.callback(api.CloseHandle, handle)
            with (_read_windows_pinned_file(api, self.staging.joinpath(*path), require_acl=False) as source,
                  destination.open('xb') as target):
                copied = _CopyingCheckpointStream(source, target, deadline)
                yield copied
                target.flush()
                os.fsync(target.fileno())
        self.copied.append(RelayCheckpointComponent(path, copied.size, copied.digest.hexdigest()))

    def require_durable_components(self, request, files, deadline):
        if self.output != self.pending or request.operation_id != self.operation or not files or tuple(self.copied) != files:
            raise ValueError('Retained Windows Relay checkpoint does not match its verified manifest')
        with (self.pending/'manifest.json').open('xb') as manifest:
            manifest.write(_manifest_bytes(files))
            manifest.flush()
            os.fsync(manifest.fileno())
        secure('\\\\?\\' + str(self.pending))
        _remaining_relay_host_window(deadline, 'Windows checkpoint retention')
        self.output = self.pending.rename(self.target / ('checkpoint-' + self.operation))

    def protect_publication(self, request):
        if self.output is None or self.output == self.pending or request.operation_id != self.operation:
            raise ValueError('Missing retained Windows Relay checkpoint components')
        self.keep = True

    def close(self):
        if self.output is not None and not self.keep:
            shutil.rmtree('\\\\?\\' + str(self.output))


class _WindowsTerminalCheckpoint:
    def __init__(self, controller, channel, staging, identity, secret, require_paused, attachment_limit, broker_limit):
        self.controller = controller
        self.channel = channel
        self.staging = staging
        self.identity = identity
        self.secret = secret
        self.require_paused = require_paused
        self.attachment_limit = attachment_limit
        self.broker_limit = broker_limit
        self.request = None
        self.deadline = None
        self.active = False

    @contextmanager
    def hold_capture(self, request, deadline):
        if self.request is not None:
            raise ValueError('Windows Relay checkpoint capture has already been used')
        self.request, self.deadline = request, deadline
        self.retention = _WindowsCheckpointRetention(self.controller, self.staging, request.operation_id)
        self.active = True
        try:
            self.require_current(request)
            self.retention.open()
            yield self
        finally:
            self.active = False
            self.retention.close()

    def require_current(self, request):
        if not self.active or request is not self.request:
            raise ValueError('Windows Relay checkpoint lost its original paused writer')
        self.active = False
        _check_owner(lambda: self.require_paused(request), self.deadline)
        with _pin_candidate_directory(self.staging) as actual:
            if actual != self.identity:
                raise ValueError('Windows Relay checkpoint staging directory was replaced')
        self.active = True

    def produce_checkpoint(self, request, deadline):
        self.receipt = capture_retained_relay_checkpoint_receipt(
            self.channel, request.wire(), controller=self.controller, secret=self.secret, max_attachments=self.attachment_limit,
            max_broker_bytes=self.broker_limit, deadline=deadline, require_paused=lambda: self.require_current(request))
        self.deadline = min(self.deadline, self.receipt._deadline)
        return self.receipt.receipt

    def bind_final_checkpoint(self, request, record, deadline):
        self.receipt.bind_final_checkpoint(request, record, deadline)

    def open_component(self, path, deadline):
        return self.retention.open_component(path, min(deadline, self.deadline))

    def require_durable_components(self, request, files, deadline):
        self.retention.require_durable_components(request, files, min(deadline, self.deadline))

    def protect_publication(self, request):
        self.retention.protect_publication(request)

    def commit_terminal(self, request, deadline):
        if request is not self.request:
            raise ValueError('Windows Relay checkpoint lost its original paused writer')
        deadline = min(deadline, self.deadline)

        def require():
            return self.require_paused(request)

        _check_owner(require, deadline)
        self.channel.settimeout(_remaining_relay_host_window(deadline, 'Windows checkpoint commit'))
        self.channel.sendall(b'\x02')
        _check_owner(require, deadline)
        self.channel.settimeout(_remaining_relay_host_window(deadline, 'Windows checkpoint commit'))
        if self.channel.recv(1) != b'\x03':
            raise ValueError('Windows Relay checkpoint terminal commit was not acknowledged')
        _check_owner(require, deadline)


def retire_windows_relay_checkpoint(controller, channel, staging, identity, *, binding, head, state_binding, secret,
                                   attachment_limit, total_limit, broker_limit, deadline, require_paused, stop_writer):
    """Capture using a native authenticated stream, then require exact terminal completion.

    The trusted native owner pins the staging object and channel before this
    call. Its pause check must attest to the same live Server, launch lease
    and capture. Its stop callback initiates and verifies application shutdown
    and empty Job while retaining the launch lease. It is called only after
    the private channel acknowledges terminal commit. EOF and forced Job stop
    are insufficient. This terminal path sends no release frame.
    """
    if sys.platform != 'win32':
        raise PermissionError('Windows Relay terminal checkpoint requires Windows Manager')
    _require_relay_host_secret(secret, 'Windows checkpoint')
    staging = Path(staging)
    runtime = binding.get('runtimeId')
    if (not _hex(runtime, 32) or staging != controller.directory / ('relay-checkpoint-stage-' + runtime)
            or not callable(require_paused) or not callable(stop_writer)):
        raise ValueError('Invalid Windows Relay terminal checkpoint scope')
    _evidence_path(staging.parent, (staging.name,))
    capture = _WindowsTerminalCheckpoint(controller, channel, staging, dict(identity), secret, require_paused,
                                         attachment_limit, broker_limit)
    publisher = _RelayFinalCheckpointPublisher(controller, capture)
    def retire(request, stop_deadline):
        capture.commit_terminal(request, stop_deadline)
        return stop_writer(request, stop_deadline)

    with _pin_candidate_directory(staging) as actual:
        if actual != capture.identity:
            raise ValueError('Windows Relay checkpoint staging directory was replaced')
        record = publisher.publish(binding=binding, head=head, state_binding=state_binding, attachment_limit=attachment_limit,
                                   total_limit=total_limit, broker_limit=broker_limit, deadline=deadline)
        return publisher.record_retirement(record, retire, deadline)
