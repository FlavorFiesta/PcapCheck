"""Strict event reconstruction, never free-text redaction or raw-log fallback."""
from __future__ import annotations

from datetime import datetime
from http import HTTPStatus
import ipaddress
import json
import re

TAIL_LIMIT = 256 * 1024
LINE_LIMIT = 2000
LINE_BYTES = 4096
PREFIX = 'PCAPCHECK_SAFE_EVENT '
LEVELS = {'DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'}
METHODS = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'}
ROUTES = {'health', 'reports', 'captures', 'live', 'settings', 'diagnostics',
          'comparisons', 'filter', 'kb', 'llm'}
EMPTY_CODES = {'BACKEND_STARTED', 'BACKEND_STOPPED', 'INTERFACE_ENUMERATION_FAILED'}
_TIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z')
_LOG = re.compile(r'([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2},[0-9]{3}) (DEBUG|INFO|WARNING|ERROR|CRITICAL) (pcapcheck|pcapcheck.safe_events): (.*)')
_ACCESS = re.compile(r'INFO: +([0-9a-fA-F:.\[\]]+):([0-9]{1,5}) - "(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (/[^\s"\x00-\x1f]*) HTTP/(1\.[01]|2)" ([1-5][0-9]{2}) ([A-Za-z -]+)')


def _address(value):
    if not isinstance(value, str) or '%' in value:
        raise ValueError('invalid_event')
    return str(ipaddress.ip_address(value))


def _validate(code, timestamp, level, fields):
    if not isinstance(code, str) or not isinstance(level, str) or level not in LEVELS:
        raise ValueError('invalid_event')
    if timestamp is not None:
        if not isinstance(timestamp, str) or not _TIME.fullmatch(timestamp):
            raise ValueError('invalid_event')
        datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    if code in EMPTY_CODES:
        if fields:
            raise ValueError('invalid_event')
    elif code == 'PARSE_FAILED':
        if set(fields) != {'stage'} or not isinstance(fields['stage'], str) or fields['stage'] not in {'decode', 'analysis', 'import'}:
            raise ValueError('invalid_event')
    elif code == 'HTTP_REQUEST':
        if set(fields) not in ({'method', 'route', 'status'}, {'method', 'route', 'status', 'address'}):
            raise ValueError('invalid_event')
        if (not isinstance(fields['method'], str) or fields['method'] not in METHODS
                or not isinstance(fields['route'], str) or fields['route'] not in ROUTES
                or type(fields['status']) is not int or not 100 <= fields['status'] <= 599):
            raise ValueError('invalid_event')
        if 'address' in fields:
            fields = dict(fields, address=_address(fields['address']))
    else:
        raise ValueError('invalid_event')
    return {'time': timestamp, 'level': level, 'code': code, 'fields': fields}


def encode_event(code: str, *, timestamp: str, level: str, **fields) -> str:
    """Future producers may log this line verbatim; unknown fields fail closed.

    Does not install handlers or change existing logging/retention. Addresses
    remain local in the source log and are aliased only in bundle reconstruction.
    """
    event = _validate(code, timestamp, level, fields)
    return PREFIX + json.dumps(event, ensure_ascii=True, separators=(',', ':'))


def _parse(line):
    match = _LOG.fullmatch(line)
    if match:
        # The logger uses local wall time; do not falsely label it UTC.
        datetime.strptime(match[1], '%Y-%m-%d %H:%M:%S,%f')
        level, logger, message = match[2], match[3], match[4]
        if logger == 'pcapcheck' and message == 'PcapCheck backend ready' and level == 'INFO':
            return {'time': match[1], 'level': level, 'code': 'BACKEND_STARTED', 'fields': {}}
        if logger != 'pcapcheck.safe_events':
            return None
        line = message
    if line.startswith(PREFIX):
        raw = json.loads(line[len(PREFIX):])
        if not isinstance(raw, dict) or set(raw) != {'time', 'level', 'code', 'fields'} or not isinstance(raw['fields'], dict):
            return None
        return _validate(raw['code'], raw['time'], raw['level'], raw['fields'])
    match = _ACCESS.fullmatch(line)
    if match:
        if not 0 < int(match[2]) <= 65535 or HTTPStatus(int(match[6])).phrase != match[7]:
            return None
        path = match[4].split('?', 1)[0]
        parts = path.split('/')
        if len(parts) < 3 or parts[1] != 'api' or parts[2] not in ROUTES:
            return None
        return _validate('HTTP_REQUEST', None, 'INFO', {
            'method': match[3], 'route': parts[2], 'status': int(match[6]),
            'address': _address(match[1].removeprefix('[').removesuffix(']'))})
    for message, code in [('Application startup complete.', 'BACKEND_STARTED'),
                          ('Application shutdown complete.', 'BACKEND_STOPPED')]:
        if re.fullmatch(r'INFO: +', line[:line.find(message)]) and line.endswith(message):
            return _validate(code, None, 'INFO', {})
    return None


def parse_tail(data: bytes, *, truncated: bool = False):
    """At most 256 KiB / 2000 complete lines / 4096 bytes per line."""
    counts = {'tail_bytes': max(0, len(data) - TAIL_LIMIT), 'incomplete_lines': 0,
              'overlong_lines': 0, 'undecodable_lines': 0, 'unknown_lines': 0,
              'line_limit': 0, 'retained_events': 0}
    if len(data) > TAIL_LIMIT:
        data = data[-TAIL_LIMIT:]
        truncated = True
    lines = data.split(b'\n')
    if truncated and lines:
        lines.pop(0)
        counts['incomplete_lines'] += 1
    if lines:
        if lines[-1]:
            counts['incomplete_lines'] += 1
        lines.pop()
    counts['line_limit'] = max(0, len(lines) - LINE_LIMIT)
    lines = lines[-LINE_LIMIT:]
    result, aliases = [], {}
    for raw in lines:
        if len(raw) > LINE_BYTES:
            counts['overlong_lines'] += 1
            continue
        try:
            line = raw.removesuffix(b'\r').decode('utf-8', errors='strict')
        except UnicodeError:
            counts['undecodable_lines'] += 1
            continue
        try:
            event = _parse(line)
        except (ValueError, TypeError, KeyError, RecursionError):
            event = None
        if event is None:
            counts['unknown_lines'] += 1
            continue
        address = event['fields'].get('address')
        if address is not None:
            event['fields']['address'] = aliases.setdefault(address, f'地址-{len(aliases) + 1}')
        result.append(event)
    counts['retained_events'] = len(result)
    return result, counts
