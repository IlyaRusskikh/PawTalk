"""Real-process Host capacity journal fixture for the Go lifecycle test.

This uses the actual Manager recovery authority and coordinator. Its test
installation and peer binding are not an installed Compose qualification.
"""

import json
import os
import socket
import sqlite3
import struct
import sys
from threading import Event, Thread
from time import monotonic

import manager_relay_capacity_coordinator_test as host_fixture
from pawtalk_manager.relay_capacity_observation import CapacityObservationCache
from pawtalk_manager.relay_capacity_records import ZERO_DIGEST, decode_canonical
from pawtalk_manager.relay_capacity_wire import (
    CapacityWireError, _read_frame, _write_frame,
)


def main():
    supplied = json.loads(os.environ['CAPACITY_FIXTURE_CONTEXT'])
    database = os.environ['CAPACITY_FIXTURE_DATABASE']
    endpoint = os.environ['CAPACITY_FIXTURE_SOCKET']
    f = supplied['f']
    scope = supplied['scope']
    peer = (os.getppid(), os.getuid(), os.getgid())
    if any(item <= 0 for item in peer):
        raise ValueError('Host fixture requires a non-root peer')
    host_fixture.F = f
    host_fixture.PROJECT = supplied['project']
    host_fixture.RELAY = scope['relayID']
    host_fixture.GENERATION = scope['relayGeneration']
    host_fixture.PEER = peer
    fixture = host_fixture.CapacityCoordinatorTest()
    fixture.setUp()

    def projection_row():
        with sqlite3.connect(f'file:{database}?mode=ro', uri=True, timeout=1) as db:
            return db.execute('SELECT projection, command, command_revision, command_digest '
                              'FROM main.relay_capacity_projection WHERE id=1').fetchone()

    def server_c(_command, revision, digest):
        row = projection_row()
        return (row is None and (str(revision), digest) == ('0', ZERO_DIGEST) or
                row is not None and (str(row[2]), row[3]) == (str(revision), digest) and
                decode_canonical(row[1]) == fixture.wire._command)

    def server_s(_command, expected):
        row = projection_row()
        return (row is None and expected is None or
                row is not None and decode_canonical(row[0]) == expected)

    fixture.coordinator.verified_server_c = server_c
    fixture.coordinator.verified_server_s = server_s
    fixture.wire.observation_cache = CapacityObservationCache(lambda: {
        'hostAuthorityID': fixture.host_identity.current()['hostAuthorityID'],
        'authorityEpoch': fixture.host_identity.current()['authorityEpoch'],
        'relayID': scope['relayID'], 'relayGeneration': scope['relayGeneration']})
    fixture.wire.proof_provider = fixture.coordinator.proof_provider
    worker, result, drain = fixture.apply_async()
    stopping = Event()
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(endpoint)
    listener.listen(8)
    listener.settimeout(0.1)

    def serve():
        while not stopping.is_set():
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with connection:
                deadline = monotonic() + 5
                try:
                    actual = struct.unpack('3i', connection.getsockopt(
                        socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    if actual != peer:
                        raise CapacityWireError('Foreign fixture peer')
                    response = fixture.wire.exchange(_read_frame(connection, deadline), actual)
                    _write_frame(connection, response, deadline)
                except (OSError, ValueError):
                    # A denied exact Go request receives a closed connection.
                    pass

    socket_worker = Thread(target=serve, daemon=True)
    socket_worker.start()
    print(json.dumps(drain, sort_keys=True, separators=(',', ':')), flush=True)
    try:
        worker.join(timeout=5)
        if worker.is_alive() or 'error' in result or 'opened' not in result:
            raise RuntimeError(f'Host capacity commit failed: {result!r}')
        opened = result['opened']
        print(json.dumps(opened, sort_keys=True, separators=(',', ':')), flush=True)
        for line in sys.stdin:
            if line.strip() == 'CONFIRM':
                fixture.coordinator.confirm_open(opened)  # Reads actual committed Go S/C.
                print('CONFIRMED', flush=True)
            elif line.strip() == 'STOP':
                break
            else:
                raise ValueError('Unknown Host fixture control command')
    finally:
        stopping.set()
        listener.close()
        socket_worker.join(timeout=1)
        fixture.doCleanups()


if __name__ == '__main__':
    main()
