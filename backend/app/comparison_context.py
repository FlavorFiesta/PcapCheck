"""Immutable process-start comparison metadata shared by source and frozen builds.

This digest describes rule semantics, not authenticity. Restart after editing
source. Keep the explicit file inventory in sync when adding rule dependencies.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

from . import __version__

FINGERPRINT_FILES = (
    'backend/app/__init__.py',
    'backend/app/analysis.py',
    'backend/app/capture_quality.py',
    'backend/app/comparison_context.py',
    'backend/app/db.py',
    'backend/app/imports.py',
    'backend/app/live.py',
    'backend/app/tshark_service.py',
    'backend/app/protocol_fields.py',
    'backend/app/rules/extended.py',
    'backend/app/rules/__init__.py',
    'backend/app/rules/base.py',
    'backend/app/rules/coverage_expansion.py',
    'backend/app/rules/registry.py',
    'backend/app/rules/thresholds.py',
    'backend/app/rules/r01_retrans_storm.py',
    'backend/app/rules/r02_server_rst.py',
    'backend/app/rules/r03_dns_failure.py',
    'backend/app/rules/r04_tls_alert.py',
    'backend/app/rules/r05_arp_conflict.py',
    'backend/app/rules/r06_dhcp_failure.py',
    'backend/app/rules/r07_zero_window.py',
    'backend/app/rules/s08_out_of_order.py',
    'backend/app/rules/s09_mtu_blackhole.py',
    'backend/app/rules/s10_dns_slow.py',
    'backend/app/rules/s11_handshake_rtt.py',
    'backend/app/rules/s12_http_5xx.py',
    'backend/app/rules/p13_bandwidth.py',
    'backend/app/rules/p14_retrans_trend.py',
    'backend/app/rules/p15_rtp_oneway.py',
    'backend/app/rules/u16_malformed.py',
    'backend/app/rules/u17_expert_fallback.py',
)
RESOURCE_NAME = 'comparison_fingerprint.json'


def generate_fingerprint(root: Path) -> str | None:
    """Hash every fixed relative filename and LF-normalized content, or nothing."""
    digest = hashlib.sha256()
    try:
        for relative in sorted(FINGERPRINT_FILES):
            data = (Path(root) / relative).read_bytes().replace(b'\r\n', b'\n').replace(b'\r', b'\n')
            digest.update(relative.encode('utf-8') + b'\0')
            digest.update(str(len(data)).encode('ascii') + b'\0' + data)
    except OSError:
        return None
    return digest.hexdigest()


def write_resource(root: Path, destination: Path) -> None:
    """Build entry point; refuse to package an incomplete source fingerprint."""
    fingerprint = generate_fingerprint(root)
    if fingerprint is None:
        raise ValueError('Cannot build comparison metadata: fingerprint source is incomplete')
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps({'schema_version': 1,
        'application_version': __version__, 'rules_fingerprint': fingerprint},
        sort_keys=True) + '\n', encoding='utf-8')


def load_resource(path: Path) -> str | None:
    """Missing, stale or malformed packaged metadata is unknown, never rehashed."""
    try:
        with Path(path).open('rb') as stream:
            data = stream.read(4097)
        if len(data) > 4096:
            return None
        value = json.loads(data)
        if (not isinstance(value, dict) or type(value.get('schema_version')) is not int
                or value['schema_version'] != 1 or value.get('application_version') != __version__):
            return None
        fingerprint = value.get('rules_fingerprint')
        return fingerprint if isinstance(fingerprint, str) and re.fullmatch('[0-9a-f]{64}', fingerprint) else None
    except (OSError, ValueError, UnicodeError):
        return None


if getattr(sys, 'frozen', False):
    # --add-data installs alongside this module in PyInstaller's resource tree.
    RULES_FINGERPRINT = load_resource(Path(__file__).with_name(RESOURCE_NAME))
else:
    RULES_FINGERPRINT = generate_fingerprint(Path(__file__).resolve().parents[2])


def report_context(capture) -> dict:
    """Preserve historical decoder AND application pipeline identity, including NULL.

    The import identity deliberately covers the full fixed rule/decoder inventory:
    broader than parsing alone, it conservatively rejects uncertain comparisons.
    Never replace a legacy import identity with the current process fingerprint.
    """
    return {'schema_version': 1, 'application_version': __version__,
            'rules_fingerprint': RULES_FINGERPRINT,
            'decoder_version': capture['decoder_version'] if 'decoder_version' in capture.keys() else None,
            'import_fingerprint': capture['import_fingerprint'] if 'import_fingerprint' in capture.keys() else None,
            'capture_point': None, 'business_scope': None}
