"""Exact signed operator choices; no production defaults or Relay authorization."""

from .relay_capacity_records import (CapacityRecordError, canonical_bytes, decimal,
                                     digest, hex_id, validate_limits)


PLAN_DOMAIN = 'pawtalk/relay-capacity/operator-plan/v1'
PREVIEW_PLAN_DOMAIN = 'pawtalk/relay-capacity/operator-plan/v2'
TYPING_PLAN_DOMAIN = 'pawtalk/relay-capacity/operator-plan/v3'
PREACCEPT_PLAN_DOMAIN = 'pawtalk/relay-capacity/operator-plan/v4'
BROKER_BUDGET_DOMAIN = 'pawtalk/relay-capacity/broker-budget/v1'
PLAN_FIELDS = {'admission', 'sessions', 'attachments', 'friendRequest', 'signalPreKeys',
               'directConsent', 'rosterPublication', 'enrollment', 'checkpoint',
               'pressure', 'intakeControl', 'grantInactivity', 'brokerBudgetDigest'}
TYPING_FIELDS = {'typingEnabled', 'maxWaiters', 'maxConnections'}
PREACCEPT_FIELDS = {'maxCapabilities', 'maxRetainedEvents', 'maxEventsPerCapability',
                    'maxEnvelopeBytes', 'maxReservedBytes', 'maxTTLms'}
SECTIONS = {
    'admission': {'reservedMembers', 'activePerProfile', 'activePerIssuer',
                  'storedRecords', 'grantMaxLifetimeMs'},
    'sessions': {'maxPending', 'maxInFlight'},
    'attachments': {'maxFileBytes', 'maxSenderReservedBytes', 'maxReservations', 'maxRetainedReservations',
                    'maxSenderReservations', 'maxSenderRetained'},
    'friendRequest': {'maxEnvelopeBytes', 'maxReservedBytes', 'maxReservations',
                      'maxRetainedReservations', 'maxTTLms', 'resolutions',
                      'maxStoredCodes', 'maxUsesPerCode', 'codeMaxLifetimeMs'},
    'signalPreKeys': {'maxTotal', 'maxPerDevice'},
    'directConsent': {'maxOffers', 'maxPairs', 'challengeTTLms', 'maxLeaseMs',
                      'policyDigest', 'siblingMaxCollections', 'siblingCollectionTTLms',
                      'readReceiptCapability', 'standbyCapability', 'fileGalleryCapability'},
    'rosterPublication': {'maxWindowMs', 'maxStoredProfiles'},
    'enrollment': {'intentTTLms', 'grantTTLms', 'maxPending', 'maxPerSession'},
    'checkpoint': {'maxAttachments', 'maxBrokerBytes', 'retainUntilRelease'},
    'pressure': {'cpuHigh', 'cpuLow', 'memoryHigh', 'memoryLow',
                 'diskLowBytes', 'diskHighBytes', 'intervalMs'},
    'intakeControl': {'maxResponseBytes'},
    'grantInactivity': {'idleMs', 'drainMs', 'trackGrantActivity'},
}
FLAGS = {('friendRequest', 'resolutions'), ('checkpoint', 'retainUntilRelease'),
         ('grantInactivity', 'trackGrantActivity'),
         *{('directConsent', name) for name in ('readReceiptCapability',
                                               'standbyCapability', 'fileGalleryCapability')}}
HEX = {('directConsent', 'policyDigest')}
ZERO_OK = {('attachments', 'maxRetainedReservations'),
           ('attachments', 'maxSenderRetained'), ('friendRequest', 'maxRetainedReservations'),
           ('pressure', 'cpuLow'), ('pressure', 'memoryLow')}
MAX_RETENTION_MS = 30 * 24 * 60 * 60 * 1000
MAX_DURATION_MS = (2**63 - 1) // 1_000_000


def validate_operator_plan(plan, limits):
    validate_limits(limits)
    optional = {'typing', 'preaccept'} & plan.keys() if type(plan) is dict else set()
    if type(plan) is not dict or plan.keys() != PLAN_FIELDS | optional:
        raise CapacityRecordError('Incomplete v2 operator plan')
    result = {'brokerBudgetDigest': hex_id(plan['brokerBudgetDigest'])}
    if 'typing' in plan:
        typing = plan['typing']
        if type(typing) is not dict or typing.keys() != TYPING_FIELDS or type(typing['typingEnabled']) is not str:
            raise CapacityRecordError('Incomplete Host typing budget')
        enabled = typing['typingEnabled']
        waiters = decimal(typing['maxWaiters'])
        connections = decimal(typing['maxConnections'])
        if not ((enabled == '0' and waiters == connections == 0) or
                (enabled == '1' and 1 <= waiters <= 1024 and
                 waiters + 1 <= connections <= min(1025, int(limits['maxConnections'])))):
            raise CapacityRecordError('Invalid Host typing budget')
        result['typing'] = dict(typing)
    if 'preaccept' in plan:
        preaccept = plan['preaccept']
        if type(preaccept) is not dict or preaccept.keys() != PREACCEPT_FIELDS:
            raise CapacityRecordError('Incomplete Host preaccept budget')
        values = {name: decimal(value, positive=True) for name, value in preaccept.items()}
        if (values['maxCapabilities'] > 100000 or values['maxRetainedEvents'] > 100000 or
                values['maxEventsPerCapability'] > values['maxRetainedEvents'] or
                values['maxEnvelopeBytes'] > 256 * 1024 or
                values['maxReservedBytes'] < values['maxEnvelopeBytes'] or
                values['maxReservedBytes'] > int(limits['maxQueuedBytes']) or
                values['maxTTLms'] > min(MAX_RETENTION_MS, int(limits['messageTTLMs']))):
            raise CapacityRecordError('Invalid Host preaccept budget')
        result['preaccept'] = dict(preaccept)
    for section, fields in SECTIONS.items():
        values = plan[section]
        if section == 'directConsent' and type(values) is dict and 'filePreviewCapability' in values:
            fields = fields | {'filePreviewCapability'}
        if type(values) is not dict or values.keys() != fields:
            raise CapacityRecordError('Incomplete operator plan section')
        result[section] = dict(values)
        for name, value in values.items():
            pair = section, name
            if pair in HEX:
                hex_id(value)
            elif pair in FLAGS or pair == ('directConsent', 'filePreviewCapability'):
                if value not in ('0', '1') or type(value) is not str:
                    raise CapacityRecordError('Invalid operator plan flag')
            else:
                decimal(value, positive=pair not in ZERO_OK)
                if name.lower().endswith('ms') and int(value) > MAX_DURATION_MS:
                    raise CapacityRecordError('Operator duration exceeds runtime range')
    numbers = {section: {name: int(value) for name, value in plan[section].items()
                         if (section, name) not in HEX}
               for section in SECTIONS}
    admission, sessions = numbers['admission'], numbers['sessions']
    attachment, friend = numbers['attachments'], numbers['friendRequest']
    consent, enrollment = numbers['directConsent'], numbers['enrollment']
    pressure, checkpoint = numbers['pressure'], numbers['checkpoint']
    if (consent.get('filePreviewCapability', 0) > consent['fileGalleryCapability'] or
            admission['reservedMembers'] > int(limits['maxProfiles']) or
            admission['activePerProfile'] > admission['reservedMembers'] or
            admission['activePerIssuer'] > admission['reservedMembers'] or
            admission['storedRecords'] < admission['reservedMembers'] or
            sessions['maxPending'] > int(limits['maxConnections']) or
            sessions['maxInFlight'] > int(limits['maxConnections']) or
            attachment['maxFileBytes'] > int(limits['maxAttachmentBytes']) or
            attachment['maxSenderReservedBytes'] > int(limits['maxAttachmentBytes']) or
            attachment['maxRetainedReservations'] > checkpoint['maxAttachments'] or
            attachment['maxReservations'] > checkpoint['maxAttachments'] or
            attachment['maxSenderReservations'] > attachment['maxReservations'] or
            attachment['maxSenderRetained'] > attachment['maxRetainedReservations'] or
            friend['maxEnvelopeBytes'] > 256 * 1024 or
            friend['maxReservedBytes'] < friend['maxEnvelopeBytes'] or
            friend['maxReservedBytes'] >= int(limits['maxQueuedBytes']) or
            friend['maxRetainedReservations'] > friend['maxReservations'] or
            friend['maxReservations'] > 100000 or
            friend['maxRetainedReservations'] > 100000 or
            consent['challengeTTLms'] >= consent['maxLeaseMs'] or
            consent['maxLeaseMs'] >= friend['maxTTLms'] or
            enrollment['intentTTLms'] >= enrollment['grantTTLms'] or
            enrollment['grantTTLms'] > admission['grantMaxLifetimeMs'] or
            numbers['rosterPublication']['maxStoredProfiles'] < int(limits['maxProfiles']) or
            numbers['signalPreKeys']['maxPerDevice'] > numbers['signalPreKeys']['maxTotal'] or
            checkpoint['maxBrokerBytes'] > int(limits['maxQueuedBytes']) or
            checkpoint['maxAttachments'] < attachment['maxReservations'] or
            pressure['cpuLow'] >= pressure['cpuHigh'] or pressure['cpuHigh'] > 100 or
            pressure['memoryLow'] >= pressure['memoryHigh'] or pressure['memoryHigh'] > 100 or
            pressure['diskLowBytes'] >= pressure['diskHighBytes'] or
            not 1000 <= pressure['intervalMs'] <= 30000 or
            checkpoint['retainUntilRelease'] != 1):
        raise CapacityRecordError('Operator plan exceeds a linked bound')
    if (numbers['grantInactivity']['trackGrantActivity'] != 1 or
            numbers['intakeControl']['maxResponseBytes'] >
            min(friend['maxEnvelopeBytes'], int(limits['maxQueuedBytes'])) or
            numbers['grantInactivity']['drainMs'] > int(limits['messageTTLMs'])):
        raise CapacityRecordError('Missing permanent Relay control bound')
    for section, names in {'admission': ('grantMaxLifetimeMs',),
                           'friendRequest': ('maxTTLms', 'codeMaxLifetimeMs'),
                           'enrollment': ('grantTTLms',)}.items():
        if any(numbers[section][name] > MAX_RETENTION_MS for name in names):
            raise CapacityRecordError('Operator retention exceeds code ceiling')
    if len(canonical_bytes(plan)) > 1900:
        raise CapacityRecordError('Operator plan exceeds bounded Host exchange')
    return result


def operator_plan_digest(plan, limits):
    validate_operator_plan(plan, limits)
    domain = (PREACCEPT_PLAN_DOMAIN if 'preaccept' in plan else
              TYPING_PLAN_DOMAIN if 'typing' in plan else
              PREVIEW_PLAN_DOMAIN if 'filePreviewCapability' in plan['directConsent'] else PLAN_DOMAIN)
    return digest(domain, canonical_bytes(plan))


def broker_budget_digest(observed):
    device_fields = {'streamID', 'maxRecords', 'maxBytes', 'payloadOverheadBytes', 'markerBytes'}
    first_fields = {'maxEnvelopeBytes', 'maxReservedBytes', 'maxReservations',
                    'maxRetainedReservations', 'resolutions'}
    if (type(observed) is not dict or observed.keys() != {'state', 'device', 'firstContact'} or
            observed['state'] != 'PINNED' or type(observed['device']) is not dict or
            observed['device'].keys() != device_fields or
            type(observed['firstContact']) is not dict or
            observed['firstContact'].keys() != first_fields):
        raise CapacityRecordError('Current pinned broker budgets are unavailable')
    device, first = observed['device'], observed['firstContact']
    if (type(device['streamID']) is not str or
            not device['streamID'].startswith('PAWTALK_MAILBOX_') or
            len(device['streamID']) != len('PAWTALK_MAILBOX_') + 64):
        raise CapacityRecordError('Foreign broker stream')
    hex_id(device['streamID'][len('PAWTALK_MAILBOX_'):])
    for name in device_fields - {'streamID'}:
        decimal(device[name], positive=True)
    for name in first_fields - {'resolutions'}:
        decimal(first[name], positive=name != 'maxRetainedReservations')
    if first['resolutions'] not in ('0', '1') or type(first['resolutions']) is not str:
        raise CapacityRecordError('Invalid first-contact broker flag')
    return digest(BROKER_BUDGET_DOMAIN, canonical_bytes(observed))
