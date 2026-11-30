"""Bounded local operational diagnostics. This journal carries no Relay authority."""

import hashlib
import json
import re
from pathlib import Path

from .config import atomic, lock
from .relay_status import _bounded_integer, _decode_metrics, _invalid_number, _unique_fields
from .release import _read_relay_file


_WINDOW_MS = 60_000
_KEEP_MS = 7 * 24 * 60 * _WINDOW_MS
_MAX_WINDOWS = _KEEP_MS // _WINDOW_MS
_MAX_BYTES = 8 * 1024 * 1024
_READ_LIMIT = 50
_KEYS = {'version', 'observedAtMs', 'coverageStartedAtMs', 'earlierWindowsUnavailable', 'windows', 'metrics'}
_EVENTS = {
    'started', 'maintenanceFailure', 'authorityUncertain', 'quotaDenied', 'authDenied', 'authRateDenied',
    'requestRateDenied', 'busy', 'grantIssued', 'grantRevoked', 'ingressConstrained', 'ingressRecovered',
}
_GRANT_ID = re.compile(r'[A-Za-z0-9_-]{1,128}')
_GRANT_CURSOR = re.compile(r'[A-Za-z0-9_-]{1,408}')


def valid_grant_inventory_cursor(cursor):
    return isinstance(cursor, str) and _GRANT_CURSOR.fullmatch(cursor) is not None


def decode_relay_grant_inventory(raw, *, now_ms, continuation=False):
    if not isinstance(raw, bytes) or len(raw) > 4096:
        raise ValueError('Invalid Relay grant inventory payload')
    value = json.loads(raw, object_pairs_hook=_unique_fields, parse_constant=_invalid_number, parse_float=_invalid_number)
    if (not isinstance(value, dict) or value.keys() not in (
            {'version', 'observedAtMs', 'entries'}, {'version', 'observedAtMs', 'entries', 'next'})
            or type(value['version']) is not int or value['version'] != 1
            or not _bounded_integer(value['observedAtMs'], minimum=1)
            or not 0 <= now_ms - value['observedAtMs'] < (60_000 if continuation else 5000)):
        raise ValueError('Invalid or stale Relay grant inventory')
    observed_at = value['observedAtMs']
    entries = value['entries']
    if (not isinstance(entries, list) or len(entries) > 8
            or ('next' in value and (len(entries) != 8 or not valid_grant_inventory_cursor(value['next'])))):
        raise ValueError('Invalid Relay grant inventory page')
    previous = ('', '')
    for entry in entries:
        if (not isinstance(entry, dict) or entry.keys() != {'profileId', 'grantId', 'source', 'issuedAtMs', 'expiresAtMs'}
                or not all(isinstance(entry[key], str) and _GRANT_ID.fullmatch(entry[key]) for key in ('profileId', 'grantId'))
                or type(entry['source']) is not int or entry['source'] not in (1, 2, 3)
                or not _bounded_integer(entry['issuedAtMs'], minimum=1)
                or not _bounded_integer(entry['expiresAtMs'], minimum=1)
                or not entry['issuedAtMs'] <= observed_at < entry['expiresAtMs']
                or entry['expiresAtMs'] <= now_ms):
            raise ValueError('Invalid entry in Relay grant inventory')
        key = (entry['profileId'], entry['grantId'])
        if key <= previous:
            raise ValueError('Unordered Relay grant inventory')
        previous = key
    return value


def _minute(ms):
    return ms - ms % _WINDOW_MS


def _valid_window(window):
    return (isinstance(window, dict) and window.keys() == {'startMs', 'partial', 'counts'}
            and _bounded_integer(window['startMs'], minimum=_WINDOW_MS) and window['startMs'] % _WINDOW_MS == 0
            and type(window['partial']) is bool and isinstance(window['counts'], dict)
            and window['counts'].keys() <= _EVENTS
            and all(_bounded_integer(value, minimum=1) for value in window['counts'].values()))


def decode_relay_operations(raw, *, now_ms):
    if not isinstance(raw, bytes) or len(raw) > 4096:
        raise ValueError('Invalid Relay operations payload')
    value = json.loads(raw, object_pairs_hook=_unique_fields, parse_constant=_invalid_number, parse_float=_invalid_number)
    if (not isinstance(value, dict) or value.keys() != _KEYS or type(value['version']) is not int or value['version'] != 1
            or not _bounded_integer(value['observedAtMs'], minimum=_WINDOW_MS)
            or not _bounded_integer(value['coverageStartedAtMs'], minimum=_WINDOW_MS)
            or not 0 <= now_ms - value['observedAtMs'] < 5000 or value['coverageStartedAtMs'] > value['observedAtMs']
            or type(value['earlierWindowsUnavailable']) is not bool):
        raise ValueError('Invalid or stale Relay operations observation')
    windows = value['windows']
    first = _minute(value['coverageStartedAtMs'])
    current = _minute(value['observedAtMs'])
    if (not isinstance(windows, list) or not 1 <= len(windows) <= 2 or not all(_valid_window(window) for window in windows)
            or windows[0]['startMs'] < first or windows[-1]['startMs'] != current or not windows[-1]['partial']
            or (len(windows) == 2 and windows[0]['startMs'] != current - _WINDOW_MS)
            or (windows[0]['startMs'] == first and value['coverageStartedAtMs'] > first and not windows[0]['partial'])
            or value['earlierWindowsUnavailable'] != (windows[0]['startMs'] > first)):
        raise ValueError('Invalid Relay operations coverage')
    _decode_metrics(value['metrics'])
    return value


def _read(path):
    raw = _read_relay_file(path, _MAX_BYTES, 'Relay operations journal')
    if raw is None:
        return []
    value = json.loads(raw, object_pairs_hook=_unique_fields, parse_constant=_invalid_number, parse_float=_invalid_number)
    if not isinstance(value, list) or len(value) > _MAX_WINDOWS:
        raise ValueError('Invalid Relay operations journal')
    keys = {'scopeTag', 'startMs', 'partial', 'counts', 'gapBefore'}
    for row in value:
        if (not isinstance(row, dict) or row.keys() != keys or not isinstance(row['scopeTag'], str)
                or len(row['scopeTag']) != 64 or any(char not in '0123456789abcdef' for char in row['scopeTag'])
                or type(row['gapBefore']) is not bool
                or not _valid_window({key: row[key] for key in ('startMs', 'partial', 'counts')})):
            raise ValueError('Invalid Relay operations journal entry')
    if sorted({(row['startMs'], row['scopeTag']) for row in value}) != [(row['startMs'], row['scopeTag']) for row in value]:
        raise ValueError('Unordered Relay operations journal')
    return value


def _save(path, rows):
    data = json.dumps(rows, separators=(',', ':'), sort_keys=True).encode('ascii')
    if len(data) > _MAX_BYTES:
        raise ValueError('Relay operations journal size limit')
    atomic(path, data)


def record_relay_operations(directory, binding, raw, *, now_ms, lock_timeout=1, require_live=None):
    """Record an already authenticated reply under its exact private runtime binding."""
    sample = decode_relay_operations(raw, now_ms=now_ms)
    # Only the pseudonymous local key for deduplication remains on disk.
    scope = hashlib.sha256('\0'.join(binding).encode('ascii')).hexdigest()
    path = Path(directory) / 'relay-operations.json'
    with lock(path.with_suffix('.lock'), timeout=lock_timeout):
        old = _read(path)
        if old and old[-1]['startMs'] > _minute(now_ms):
            raise ValueError('Relay operations clock moved backwards')
        cutoff = _minute(now_ms - _KEEP_MS) + _WINDOW_MS
        records = {(row['startMs'], row['scopeTag']): row for row in old if row['startMs'] >= cutoff}
        previous = max((key[0] for key in records if key[1] == scope), default=None)
        for window in sample['windows']:
            start = window['startMs']
            key = (start, scope)
            existing = records.get(key)
            gap = (sample['earlierWindowsUnavailable'] or bool(records)) if previous is None else start > previous + _WINDOW_MS
            if existing is not None:
                gap = existing['gapBefore']
                if (any(window['counts'].get(event, 0) < count for event, count in existing['counts'].items())
                        or (not existing['partial'] and (window['partial'] or window['counts'] != existing['counts']))):
                    raise ValueError('Relay operations observation conflicts with the journal')
            records[key] = {**window, 'scopeTag': scope, 'gapBefore': gap}
            previous = start if previous is None else max(start, previous)
        rows = [records[key] for key in sorted(records)[-_MAX_WINDOWS:]]
        if require_live is not None:
            require_live()
        if rows != old:
            _save(path, rows)


def read_relay_operations(directory, *, now_ms):
    path = Path(directory) / 'relay-operations.json'
    with lock(path.with_suffix('.lock'), timeout=1):
        old = _read(path)
        if old and old[-1]['startMs'] > _minute(now_ms):
            raise ValueError('Relay operations clock moved backwards')
        cutoff = _minute(now_ms - _KEEP_MS) + _WINDOW_MS
        rows = [row for row in old if row['startMs'] >= cutoff]
        if rows != old:
            _save(path, rows)
        return [{key: value for key, value in row.items() if key != 'scopeTag'} for row in rows[-_READ_LIMIT:]]
