"""F3→F8 acceptance callbacks for the installed Compose QA Server.

This module is deliberately separate from compose_integration.py, whose B38
scenario owns enrollment and live capacity refresh. The callback starts only
after that scenario has stopped its verified successor Server. The additional
live check is opt-in and requires its own unpublished dual-tag build.
"""

import hashlib


_CHECKPOINT_BYTES = 128000000
_V2_BYTES = 4000000
_V2_RECORDS = 100


def select_live_preaccept_budget(plan, limits):
    """Include the full 17-holder bound in the Host-signed QA selection."""
    from pawtalk_manager.relay_capacity_operator_plan import validate_operator_plan
    from pawtalk_manager.relay_f7_lease_marker_record import migration_budget

    approved = migration_budget()
    slots = 3 + 2 * approved['maxAudienceCount']
    events = approved['maxEventsPerCapability']
    envelope = approved['maxEnvelopeBytes']
    selected = {**plan, 'preaccept': {
        'maxCapabilities': '64', 'maxRetainedEvents': str(slots * events),
        'maxEventsPerCapability': str(events), 'maxEnvelopeBytes': str(envelope),
        'maxReservedBytes': str(2 * slots * events * envelope),
        'maxTTLms': str(approved['maxCapabilityLifetimeMs'])}}
    validate_operator_plan(selected, limits)
    return selected


def _decimal(value):
    if type(value) is not str or not value.isascii() or not value.isdecimal() or value.startswith('0'):
        raise ValueError('F8 QA requires canonical positive budget decimals')
    number = int(value)
    if number <= 0 or number > 2**63 - 1:
        raise ValueError('F8 QA budget is outside the supported range')
    return number


def policy_for_installed_split(selection, relay_id, generation):
    """Use the pinned V1 choice exactly and reserve a real, bounded V2 stream."""
    from pawtalk_manager.relay_v2_budget_policy import split_digest

    if (type(selection) is not dict or selection.get('relayID') != relay_id or
            selection.get('relayGeneration') != generation or
            selection.get('schemaVersion') != '2'):
        raise ValueError('F8 QA selection does not match the installed Relay')
    budgets = selection['brokerBudgets']
    v1 = dict(budgets['device'])
    first = budgets['firstContact']
    first_records = max(_decimal(first['maxReservations']),
                        _decimal(first['maxRetainedReservations']))
    if first['resolutions'] == '1':
        first_records *= 2
    elif first['resolutions'] != '0':
        raise ValueError('F8 QA first-contact resolution policy changed')
    first_bytes = (_decimal(first['maxReservedBytes']) +
                   _decimal(first['maxReservations']) * _decimal(v1['payloadOverheadBytes']) +
                   first_records * _decimal(v1['markerBytes']))
    v1_bytes = _decimal(v1['maxBytes'])
    v1_records = _decimal(v1['maxRecords'])
    v2_bytes, v2_records = _V2_BYTES, _V2_RECORDS
    preaccept = selection.get('operatorPlan', {}).get('preaccept')
    if preaccept is not None:
        v2_bytes, v2_records = 11000000, 1200
        retained = _decimal(preaccept['maxRetainedEvents'])
        charge = _decimal(preaccept['maxReservedBytes']) + 2 * retained * (
            _decimal(v1['payloadOverheadBytes']) + _decimal(v1['markerBytes']))
        if 2 * retained > v2_records or charge > v2_bytes:
            raise ValueError('F8 QA signed events exceed V2 physical headroom')
    if (v1_bytes + first_bytes + v2_bytes > _CHECKPOINT_BYTES or
            _decimal(selection['limits']['maxQueuedBytes']) > v1_bytes + first_bytes):
        raise ValueError('F8 QA has no independently approved physical V2 headroom')
    v2_stream = 'PAWTALK_MAILBOX_V2_' + hashlib.sha256(
        ('pawtalk-mailbox-v2-stream\x00' + relay_id + '\x00' + generation).encode('ascii')).hexdigest()
    policy = {
        'previousV1': v1, 'nextV1': dict(v1),
        'v2': {'streamID': v2_stream, 'maxRecords': str(v2_records),
               'maxBytes': str(v2_bytes), 'payloadOverheadBytes': v1['payloadOverheadBytes'],
               'markerBytes': v1['markerBytes']},
        'mailboxBytes': str(v1_bytes + v2_bytes),
        'queueMaxReservations': str(v2_records),
        'queueMaxRetainedReservations': str(v1_records + v2_records),
        'queueMaxReservedBytes': str(v2_bytes),
        'firstContactBytes': str(first_bytes),
        'totalStoreBytes': str(v1_bytes + v2_bytes + first_bytes),
        'authorityEvidenceBytes': '65536',
    }
    split_digest({'relayId': relay_id, 'generation': generation}, policy)
    return policy


def after_verified_b38(c, installed, config, runtime_root, relay_id, generation,
                       enrolled_parties, selection, image_digest, source):
    """Prove stopped Host floors and physical broker continuity on real SQL/NATS."""
    from pawtalk_manager import release
    from pawtalk_manager.relay_capacity_store import CapacityStore
    from pawtalk_manager.relay_f7_lease_marker_migration import qualified_host_marker
    from pawtalk_manager.relay_v2_budget_migration import qualified_host_checkpoint

    if (enrolled_parties is None or set(enrolled_parties) != {'first', 'second'} or
            any(not enrolled_parties[name].get('grantId') or
                not enrolled_parties[name].get('friendsRosterHead')
                for name in ('first', 'second'))):
        raise AssertionError('F8 QA requires both verified installed parties')
    if c.runtime.container(installed, config)['State']['Running']:
        raise AssertionError('F8 migration requires the installed Server stopped')
    active = CapacityStore.open(c.directory, c.directory.parent / 'pawtalk-relay-capacity-witness').read()
    if (active['status'] != 'ready' or active['policy']['relayID'] != relay_id or
            active['policy']['relayGeneration'] != generation):
        raise AssertionError('F8 QA requires retained current Host capacity')
    if release.RELAY_RECOVERY_ARTIFACTS['compose'].get(image_digest) != 3:
        raise AssertionError('F8 QA expected exact temporary protocol-3 artifact bridge')
    policy = policy_for_installed_split(selection, relay_id, generation)
    # This is scoped to the disposable installed QA image. Its production
    # allowlist remains empty until full qualification of the exact artifact.
    release.RELAY_RECOVERY_ARTIFACTS['compose'][image_digest] = 8
    transitions = (
        (4, c.establish_relay_preaccept_migration),
        (5, c.establish_relay_decision_migration),
        (6, c.establish_relay_successor_prekey_migration),
        (7, lambda: c.establish_relay_v2_budget_migration(policy)),
        (8, c.establish_relay_f7_lease_marker_migration),
    )
    for protocol, migrate in transitions:
        result = migrate()
        floor = release.read_relay_recovery_floor(c.directory)
        if (result['status'] != 'migrated-closed' or
                floor['minimumProtocol'] != protocol or
                floor['authority']['pending'] is not None or
                floor['authority']['committed'] != result['head']):
            raise AssertionError(f'F8 installed Host/Server floor {protocol} did not finalize cleanly')
        if protocol == 7:
            f7_marker, approved, key, envelope, checkpoint = qualified_host_checkpoint(
                c.directory, installed, floor)
            if approved['policy'] != policy or not checkpoint['physicalDigest']:
                raise AssertionError('F7 physical broker checkpoint changed')
            print('PASS F8 QA exact V1 retention and physical two-stream F7 checkpoint')
        if protocol == 8:
            f8_marker, approved, key, envelope, checkpoint = qualified_host_marker(
                c.directory, installed, floor)
            if (f8_marker['brokerPhysicalDigest'] != checkpoint['physicalDigest'] or
                    not f8_marker['brokerManifestDigest']):
                raise AssertionError('F8 physical broker continuity changed')
            print('PASS F8 QA stopped protocol-8 Host marker and broker continuity')
    if c.establish_relay_f7_lease_marker_migration() != result:
        raise AssertionError('F8 installed repeat changed the committed Host head')
    print('PASS F8 QA idempotent finalization on exact stopped image')


def verify_live_issuer(c, installed, identity, authority, issuer, runtime_root,
                       capacity_supervisor, b38_friendship_proof):
    """Observe an exact post-migration OPEN and authenticate both mailbox sessions."""
    import time
    from unittest.mock import patch
    from pawtalk_manager import controller, release
    from pawtalk_manager.relay_capacity_command_journal import CapacityCommandJournal
    from pawtalk_manager.relay_capacity_installed_observer import installed_closed_observer_factory

    journal = CapacityCommandJournal(c.directory, installed['project'], identity)
    previous = int(journal.read()[-1]['command']['commandRevision'])
    image = installed.get('image', '')
    prefix = release.IMAGE + '@'
    if not isinstance(image, str) or not image.startswith(prefix) or not release.DIGEST.fullmatch(image[len(prefix):]):
        raise AssertionError('F8 QA image digest is not exact')
    qa_image = image[len(prefix):]
    if release.RELAY_RECOVERY_ARTIFACTS['compose'].get(qa_image) != 8:
        raise AssertionError('F8 QA image lacks exact protocol-8 qualification')

    def observe(_operator, current):
        prefix = 'PAWTALK_RELAY_DECISION_ISSUER_PUBLIC='
        values = [value for value in current['Config']['Env'] if value.startswith(prefix)]
        if values != [prefix + issuer]:
            raise AssertionError('F8 installed issuer binding unavailable')
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            last = journal.read()[-1]
            floor = release.read_relay_recovery_floor(c.directory)
            if (last['phase'] == 'OPEN_CONFIRMED' and last['containerID'] == current['Id'] and
                    int(last['command']['commandRevision']) > previous and
                    last['command']['hostAuthorityHead'] == floor['authority']['committed']['digest'] and
                    floor['minimumProtocol'] == 8 and floor['authority']['pending'] is None):
                guard = authority._read()
                if guard['phase'] == 'clean' and guard['runtimeId'] is not None:
                    break
            time.sleep(0.25)
        else:
            raise AssertionError('F8 installed successor OPEN unavailable')
        print('PASS F8 QA exact installed Host issuer, guard and successor OPEN')
        b38_friendship_proof('f8_live')
        print('PASS F8 QA two authenticated pinned HTTPS holder-lease capabilities')

    with patch.object(c, '_qa_f8_image', qa_image), patch.object(c.runtime, '_qa_f8_image', qa_image), \
            patch.multiple(controller, _F8_FRIEND_DECISION_HOST_QUALIFIED=True,
                        _F8_LIVE_BROKER_STATUS_QUALIFIED=True,
                        _F8_HOLDER_LEASE_QUALIFIED=True, _F8_LIVE_BUDGET_READ_QUALIFIED=True):
        capacity_supervisor(observe, installed_closed_observer_factory(
            c.directory, runtime_root=runtime_root), expected_relay=200)
