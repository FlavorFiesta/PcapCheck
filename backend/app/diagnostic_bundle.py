"""Bounded local diagnostic snapshots. No arbitrary attachments or raw output."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import io
import json
import ntpath
import os
from pathlib import Path
import platform
import re
import secrets
import stat
import subprocess
import sys
import threading
import time
import zipfile

from . import __version__, paths, settings, tshark_service
from .safe_events import TAIL_LIMIT, parse_tail

MAX_BYTES = 1024 * 1024
MAX_SNAPSHOTS = 8
TTL_SECONDS = 600
_NAMES = frozenset({'README.txt', 'environment.json', 'dependencies.json',
                    'settings-summary.json', 'recent-events.json', 'manifest.json'})
_VERSION = re.compile(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:rc[0-9]{1,3})?')


class BundleError(Exception):
    def __init__(self, status: int, code: str):
        self.status, self.code = status, code
        super().__init__(code)


class _UnsafePath(OSError):
    pass


def _check_regular(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, 'st_file_attributes', 0) & 0x400):
        raise _UnsafePath()


@contextmanager
def _runtime_handle(root: Path, name: str):
    """Pin a regular file without following links, junctions or reparse points.

    POSIX walks directory descriptors with O_NOFOLLOW. Windows checks every
    ancestor and the opened handle's final path before reading a single byte.
    """
    target = Path(os.path.abspath(root / name))
    if os.name == 'nt':
        import ctypes
        from ctypes import wintypes
        import msvcrt

        for part in (*reversed(target.parents), target):
            info = part.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
                raise _UnsafePath()
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        create = kernel.CreateFileW
        create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                           wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        create.restype = wintypes.HANDLE
        final_path = kernel.GetFinalPathNameByHandleW
        final_path.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
        final_path.restype = wintypes.DWORD
        close = kernel.CloseHandle
        close.argtypes = [wintypes.HANDLE]
        close.restype = wintypes.BOOL
        # OPEN_EXISTING, OPEN_REPARSE_POINT; deny delete/rename while reading.
        handle = create(str(target), 0x80000000, 3, None, 3, 0x00200000, None)
        if handle == wintypes.HANDLE(-1).value:
            raise OSError('read_failed')
        try:
            buffer = ctypes.create_unicode_buffer(32768)
            length = final_path(handle, buffer, len(buffer), 0)
            actual = buffer.value
            if actual.startswith('\\\\?\\UNC\\'):
                actual = '\\\\' + actual[8:]
            elif actual.startswith('\\\\?\\'):
                actual = actual[4:]
            if not length or length >= len(buffer) or os.path.normcase(actual) != os.path.normcase(str(target)):
                raise _UnsafePath()
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
            handle = None
        finally:
            if handle is not None:
                close(handle)
    else:
        directory = os.open(target.anchor, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for component in target.parts[1:-1]:
                try:
                    child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                except OSError as error:
                    if error.errno in (20, 40):
                        raise _UnsafePath() from None
                    raise
                os.close(directory)
                directory = child
            try:
                fd = os.open(target.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            except OSError as error:
                if error.errno == 40:
                    raise _UnsafePath() from None
                raise
        finally:
            os.close(directory)
    with os.fdopen(fd, 'rb') as stream:
        _check_regular(os.fstat(stream.fileno()))
        yield stream


def read_runtime_file(root: Path, name: str, limit: int, *, tail=False):
    if name not in {'settings.json', 'desktop-gui-backend.log'}:
        raise ValueError('unsupported_source')
    try:
        with _runtime_handle(root, name) as stream:
            size = os.fstat(stream.fileno()).st_size
            if not tail and size > limit:
                return b'', 'too_large', 0
            offset = max(0, size - limit) if tail else 0
            stream.seek(offset)
            return stream.read(min(size, limit)), 'ok', offset
    except _UnsafePath:
        return b'', 'unsafe_path', 0
    except FileNotFoundError:
        return b'', 'missing', 0
    except (OSError, ValueError):
        return b'', 'unreadable', 0


def _json(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode('utf-8')


def _settings(root, omissions):
    raw, status, _ = read_runtime_file(root, 'settings.json', TAIL_LIMIT)
    config = {}
    if status == 'ok':
        try:
            config = json.loads(raw)
            if not isinstance(config, dict):
                config, status = {}, 'invalid'
        except (ValueError, UnicodeError, RecursionError):
            status = 'invalid'
    if status != 'ok':
        omissions['settings'] = status
    return config


def settings_summary(config):
    llm = config.get('llm') if isinstance(config.get('llm'), dict) else {}
    masking = config.get('masking') if isinstance(config.get('masking'), dict) else {}
    return {'ai_enabled': llm.get('enabled') is True,
            'api_key_configured': isinstance(llm.get('api_key'), str) and bool(llm['api_key']),
            'masking_enabled': masking.get('enabled') is True,
            'tshark_path_configured': isinstance(config.get('tshark_path'), str) and bool(config['tshark_path']),
            'kb_path_configured': isinstance(config.get('kb_dir'), str) and bool(config['kb_dir'])}


def environment_summary():
    result = {'app_version': __version__, 'runtime': 'installed' if getattr(sys, 'frozen', False) else 'source',
              'python_version': '.'.join(map(str, sys.version_info[:3])),
              'os': 'unknown', 'os_version': 'unknown', 'architecture': 'unknown'}
    try:
        system, machine = platform.system(), platform.machine().lower()
        result['os'] = system if system in {'Windows', 'Linux', 'Darwin'} else 'unknown'
        result['architecture'] = machine if machine in {'amd64', 'x86_64', 'x86', 'i386', 'i686', 'arm64', 'aarch64', 'armv7l'} else 'unknown'
        version = platform.version() if system == 'Windows' else platform.release()
        match = re.match(r'\A([0-9]{1,6}(?:\.[0-9]{1,6}){0,3})(?=$|[- ])', version)
        result['os_version'] = match[1] if match else 'unknown'
    except Exception:
        result['error'] = 'environment_unavailable'
    return result


def _interface_count(executable):
    """Only enumerate (-D), bounded to 64 KiB and 3 seconds; never capture."""
    output = []
    proc = subprocess.Popen([executable, '-D'], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    def read():
        try:
            with proc.stdout:
                data = proc.stdout.read(65537)
            output.append(data)
            if len(data) > 65536 and proc.poll() is None:
                proc.kill()
        except OSError:
            pass
    reader = threading.Thread(target=read, daemon=True, name='diagnostic-interfaces')
    try:
        reader.start()
        proc.wait(timeout=3)
        reader.join(timeout=1)
        if proc.returncode != 0 or reader.is_alive() or not output or len(output[0]) > 65536:
            return None
        lines = output[0].decode('utf-8', errors='strict').splitlines()
        if len(lines) > 512 or any(not re.fullmatch(r'[0-9]{1,4}\. [^\x00-\x1f]{1,4096}', line) for line in lines):
            return None
        if sys.platform == 'win32':
            return sum(bool(re.match(r'[0-9]+\. \\Device\\NPF_', line, re.I)) for line in lines)
        # Exclude extcap providers: these do not establish local adapters.
        return sum(not re.match(r'[0-9]+\. (?:sshdump|ciscodump|udpdump|randpkt|wifidump|androiddump)\b', line) for line in lines)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=1)
        if reader.ident is not None:
            reader.join(timeout=1)
        else:
            proc.stdout.close()


def _local_dependency_file(candidate):
    """Check only an absolute local disk path, without resolving any redirects.

    QueryDosDevice reads the local DOS namespace, not the mapped drive's root.
    Reject aliases/unknown devices as well as remote drives. Walk from the root
    with lstat, stopping at the first reparse point before touching descendants.
    Platforms where this local-disk check is unavailable fail closed.
    """
    if os.name != 'nt' or not isinstance(candidate, str) or not 3 < len(candidate) <= 32767:
        raise _UnsafePath()
    candidate = candidate.replace('/', '\\')
    if not re.match(r'\A[A-Za-z]:\\', candidate):
        raise _UnsafePath()
    components = candidate[3:].split('\\')
    if any(not part or part in {'.', '..'} or part.endswith((' ', '.'))
           or re.search(r'[\x00-\x1f<>:"|?*]', part)
           or re.fullmatch(r'(?:CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])(?:\..*)?', part, re.I)
           for part in components):
        raise _UnsafePath()
    import ctypes
    from ctypes import wintypes
    query = ctypes.WinDLL('kernel32', use_last_error=True).QueryDosDeviceW
    query.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    query.restype = wintypes.DWORD
    device = ctypes.create_unicode_buffer(32768)
    if (not query(candidate[:2], device, len(device))
            or not re.fullmatch(r'\\Device\\HarddiskVolume[0-9]+', device.value, re.I)):
        raise _UnsafePath()
    current = Path(candidate[:3])
    try:
        for part in [None, *components]:
            if part is not None:
                current = current / part
            info = current.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
                raise _UnsafePath()
            if str(current).casefold() != candidate.casefold() and not stat.S_ISDIR(info.st_mode):
                return False
        return stat.S_ISREG(info.st_mode)
    except FileNotFoundError:
        return False


def _detect_local_tshark():
    # Enumerate strings ourselves: shutil.which and settings._detect_tshark
    # probe PATH entries before the caller can reject a remote location.
    candidates = [str(paths.PROJECT_ROOT / 'tools' / 'tshark' / 'tshark.exe'),
                  *settings._COMMON_TSHARK_PATHS]
    candidates.extend(ntpath.join(directory.strip('"'), 'tshark.exe')
                      for directory in os.environ.get('PATH', '').split(os.pathsep) if directory)
    for candidate in candidates:
        try:
            if _local_dependency_file(candidate):
                return candidate
        except (OSError, ValueError):
            continue
    return ''


def collect_dependencies(config):
    result = {'backend': 'ready', 'tshark': 'unavailable', 'tshark_version': None,
              'npcap': 'not_applicable', 'interface_count': None, 'capture_permission': 'not_tested'}
    if sys.platform == 'win32':
        try:
            windows = Path(os.environ.get('WINDIR', r'C:\Windows'))
            result['npcap'] = 'files_detected' if any(_local_dependency_file(str(windows / arch / 'Npcap' / 'wpcap.dll'))
                                                     for arch in ('System32', 'SysWOW64')) else 'unknown'
        except Exception:
            result['npcap'] = 'unknown'
    try:
        executable = config.get('tshark_path')
        if not isinstance(executable, str) or not executable or not _local_dependency_file(executable):
            executable = _detect_local_tshark()
        if not executable:
            return result
        version = tshark_service.decoder_version(executable)
        if isinstance(version, str) and _VERSION.fullmatch(version):
            result['tshark_version'], result['tshark'] = version, 'available'
        result['interface_count'] = _interface_count(executable)
    except _UnsafePath:
        pass  # Fixed unavailable state; never probe or resolve a rejected path.
    except Exception:
        result['error'] = 'dependency_detection_failed'
    return result


@dataclass(frozen=True)
class FrozenBundle:
    files: tuple[tuple[str, bytes], ...]
    zip_bytes: bytes
    digest: str
    omissions: tuple[tuple[str, int | str], ...]


def build_snapshot(root: Path, include_logs: bool):
    omissions = {}
    config = _settings(root, omissions)
    created = datetime.now(timezone.utc).isoformat()
    files = {
        'README.txt': ('Local diagnostic bundle\nCreated: ' + created + '\n'
                       'Review every file before sharing. No automatic upload.\n'
                       'Excluded: captures, databases, full settings, reports, AI text, secrets, '
                       'paths, host/user names, interface identities and address mappings.\n'
                       'Only strictly recognized events are reconstructed; unknown text is omitted.\n'
                       'Free-text redaction can never guarantee absolute secrecy.\n'
                       'Dependency detection does not test capture permission.\n').encode('utf-8'),
        'environment.json': _json(environment_summary()),
        'dependencies.json': _json(collect_dependencies(config)),
        'settings-summary.json': _json(settings_summary(config)),
    }
    if include_logs:
        raw, status, offset = read_runtime_file(root, 'desktop-gui-backend.log', TAIL_LIMIT, tail=True)
        events, counts = parse_tail(raw, truncated=bool(offset))
        omissions.update(counts)
        omissions['tail_bytes'] += offset
        omissions['logs'] = status if status != 'ok' else ('included' if events else 'no_safe_events')
        files['recent-events.json'] = _json({'events': events})
    else:
        omissions['logs'] = 'not_requested'
    files['manifest.json'] = _json({'schema_version': 1, 'created': created, 'include_logs': include_logs,
        'omissions': omissions, 'files': [{'name': name, 'size': len(content),
        'sha256': hashlib.sha256(content).hexdigest()} for name, content in files.items()]})
    if not set(files) <= _NAMES or sum(map(len, files.values())) > MAX_BYTES:
        raise BundleError(413, 'bundle_too_large')
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    zipped = output.getvalue()
    if len(zipped) > MAX_BYTES:
        raise BundleError(413, 'bundle_too_large')
    return FrozenBundle(tuple(files.items()), zipped, hashlib.sha256(zipped).hexdigest(), tuple(omissions.items()))


class BundleService:
    def __init__(self, data_dir: Path | None = None, *, clock=time.monotonic):
        self.data_dir = data_dir
        self.clock = clock
        self._lock = threading.Lock()
        self._cache = {}
        self._pending = 0

    def _expire(self):
        now = self.clock()
        self._cache = {token: entry for token, entry in self._cache.items() if entry[0] > now}

    def preview(self, include_logs=False):
        if type(include_logs) is not bool:
            raise BundleError(400, 'invalid_options')
        with self._lock:
            self._expire()
            if len(self._cache) + self._pending >= MAX_SNAPSHOTS:
                raise BundleError(429, 'preview_capacity_reached')
            self._pending += 1
        try:
            snapshot = build_snapshot(Path(self.data_dir) if self.data_dir is not None else paths.DATA_DIR, include_logs)
            with self._lock:
                token = secrets.token_urlsafe(32)
                while token in self._cache:
                    token = secrets.token_urlsafe(32)
                self._cache[token] = (self.clock() + TTL_SECONDS, snapshot)
            return {'token': token, 'digest': snapshot.digest,
                    'files': [{'name': name, 'content': content.decode('utf-8'), 'size': len(content)}
                              for name, content in snapshot.files],
                    'size': len(snapshot.zip_bytes), 'omissions': dict(snapshot.omissions)}
        finally:
            with self._lock:
                self._pending -= 1

    def export(self, token: str, digest: str):
        with self._lock:
            self._expire()
            entry = self._cache.get(token)
            if entry is None:
                raise BundleError(410, 'preview_expired')
            snapshot = entry[1]
            if not hmac.compare_digest(snapshot.digest, digest):
                raise BundleError(409, 'preview_digest_mismatch')
            return snapshot.zip_bytes
