"""Independent persistent HTTPS downloader for pinned dependency assets.

No extraction, execution, recorder startup or UI dependencies. A cache is
owned by one source identity and one exact asset. A caller must supply a
trusted size/hash, a stable source URL, and explicit allowed HTTPS hosts.
"""
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import hashlib
import http.client
import json
import logging
import os
from pathlib import Path
import re
import stat
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

CHUNK = 256 * 1024
BLOCK_SIZE = 1024 * 1024
HEADER_LIMIT = 8192
MAX_ARCHIVE = 512 * 1024 * 1024
SOCKET_TIMEOUT = 30
MAX_REDIRECTS = 4
MAX_ATTEMPTS = 4
RETRY_DELAY = 2
RETRY_HTTP = {408, 429, 500, 502, 503, 504}
NETWORK_ERRORS = (OSError, URLError, http.client.HTTPException)
CONTENT_TYPES = {"application/zip", "application/x-zip-compressed",
                 "application/x-7z-compressed", "application/octet-stream",
                 "binary/octet-stream"}


class DownloadError(RuntimeError):
    """Safe diagnostic, without request URLs, headers or response bodies."""


class DownloadPaused(DownloadError):
    pass


class DownloadCancelled(DownloadError):
    pass


class RestartRequired(DownloadError):
    """Partial bytes retained. Caller must obtain explicit restart approval."""


class CacheBusy(DownloadError):
    pass


class IntegrityError(DownloadError):
    pass


class _Transient(DownloadError):
    pass


@dataclass(frozen=True)
class DownloadSpec:
    source_id: str
    url: str
    sha256: str
    size: int
    allowed_hosts: frozenset

    def __post_init__(self):
        if not isinstance(self.source_id, str) or not re.fullmatch(
                r"[a-zA-Z0-9_.-]{1,100}", self.source_id):
            raise DownloadError("Invalid stable source identity")
        if not isinstance(self.sha256, str) or not re.fullmatch(
                r"[0-9a-fA-F]{64}", self.sha256):
            raise DownloadError("Trusted SHA-256 required")
        if type(self.size) is not int or not 0 < self.size <= MAX_ARCHIVE:
            raise DownloadError("Trusted archive size outside permitted bounds")
        if not self.allowed_hosts or isinstance(self.allowed_hosts, str):
            raise DownloadError("Explicit HTTPS host allowlist required")
        hosts = frozenset(self.allowed_hosts)
        if any(not isinstance(h, str) or not re.fullmatch(
                r"[a-z0-9.-]+", h) for h in hosts):
            raise DownloadError("Invalid HTTPS host allowlist")
        object.__setattr__(self, "allowed_hosts", hosts)
        object.__setattr__(self, "sha256", self.sha256.lower())
        _validate_url(self.url, hosts)


def _validate_url(url, hosts):
    try:
        if not isinstance(url, str) or any(
                c.isspace() or ord(c) < 32 or c == "\\" for c in url):
            raise ValueError
        p = urlsplit(url)
        if (p.scheme != "https" or p.hostname not in hosts or p.fragment
                or p.username is not None or p.password is not None
                or p.port not in (None, 443)):
            raise ValueError
    except (TypeError, ValueError, AttributeError):
        raise DownloadError("Unapproved HTTPS download destination") from None


def _hash_text(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _resource_id(url):
    # Redirect signing queries may rotate. A stable source URL plus the
    # effective host/path, strong ETag and pinned final digest bind resume.
    p = urlsplit(url)
    return _hash_text("https://" + p.netloc.lower() + p.path)


def _etag(value):
    # Weak, malformed or excessively long validators cannot authorize resume.
    if isinstance(value, str) and re.fullmatch(r'"[!#-~]{0,256}"', value):
        return value
    return None


class DownloadProgress:
    """Fresh snapshots on caller thread; callback errors isolated."""
    def __init__(self, callback=None, pause_event=None, cancel_event=None):
        self.callback = callback
        self.pause_event = pause_event
        self.cancel_event = cancel_event
        self.started = time.monotonic()
        self.phase = None
        self.phase_started = self.started
        self.phase_base = 0
        self.last = None
        self.last_download_bytes = 0
        self.mode = None
        self.committed = 0

    def check(self):
        if self.cancel_event is not None and self.cancel_event.is_set():
            raise DownloadCancelled("Dependency download cancelled")
        if self.pause_event is not None and self.pause_event.is_set():
            raise DownloadPaused("Dependency download paused")

    def report(self, phase, done=None, total=None, *, attempt=None, force=False):
        now = time.monotonic()
        if phase in ("preparing", "connecting", "downloading", "retry_wait") and done is not None:
            self.last_download_bytes = done
        if phase != self.phase:
            self.phase = phase
            self.phase_started = now
            self.phase_base = done or 0
            force = True
        if not force and self.last is not None and now - self.last < 1:
            return
        self.last = now
        elapsed = max(0, now - self.phase_started)
        snapshot = {
            "phase": phase, "bytes_processed": done, "bytes_total": total,
            "attempt": attempt, "mode": self.mode,
            "bytes_committed": self.committed, "elapsed_seconds": round(now - self.started, 3),
            "phase_elapsed_seconds": round(elapsed, 3),
            "bytes_per_second": (max(0, done - self.phase_base) / elapsed
                                 if done is not None and elapsed > 0
                                 and phase == "downloading" else None),
        }
        if self.callback is not None:
            try:
                self.callback(snapshot)
            except Exception:
                pass


def _check_path(path, directory=False):
    # The cache parent must be a trusted local installation directory.
    # Refuse existing links/reparse points/special files inside our cache.
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if (getattr(info, "st_file_attributes", 0) & 0x400
            or not (stat.S_ISDIR(info.st_mode) if directory
                    else stat.S_ISREG(info.st_mode))
            or (not directory and info.st_nlink != 1)):
        raise DownloadError("Unsafe dependency cache entry")
    return True


_MAINTENANCE_SCOPES = frozenset({
    "archives", "startup", "manifest", "install-ffmpeg", "install-node",
    "publish-ffmpeg", "publish-node",
})


def _maintenance_lock_name(scope, source_id=None):
    if scope == "download":
        # Match our compiled source IDs. Reject Windows aliases and path syntax.
        if (not isinstance(source_id, str)
                or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,99}", source_id)
                or source_id.endswith(".")
                or source_id.split(".", 1)[0] in {
                    "con", "aux", "prn", "nul",
                    *(f"{prefix}{i}" for prefix in ("com", "lpt") for i in range(1, 10))
                }):
            raise DownloadError("Invalid maintenance source identity")
        return f"download-{source_id}.lock"
    if not isinstance(scope, str) or scope not in _MAINTENANCE_SCOPES or source_id is not None:
        raise DownloadError("Invalid maintenance lock scope")
    return scope + ".lock"


@contextmanager
def _maintenance_lock(root, scope, *, source_id=None):
    """Persistent coordination below an existing trusted local installation root.

    Parent directories must remain stable. Never remove lock files on release.
    """
    filename = _maintenance_lock_name(scope, source_id)
    directory = _directory_chain(root, "maintenance", ".locks")
    with _lock_file(directory / filename):
        yield


def _directory_chain(root, *parts):
    directory = Path(root)
    if not _check_path(directory, directory=True):
        raise DownloadError("Missing installation root")
    for part in parts:
        directory = directory / part
        if not _check_path(directory, directory=True):
            directory.mkdir(exist_ok=True)
            if not _check_path(directory, directory=True):
                raise DownloadError("Missing maintenance directory")
    return directory


def _cache_root(root):
    return _directory_chain(root, "maintenance", ".cache")


@contextmanager
def _cache_owner(spec, directory):
    """Own one canonical source directory through consumption and cleanup."""
    root = directory.parents[2] if len(directory.parents) >= 3 else None
    if root is None or directory.parent != root / "maintenance" / ".cache":
        raise DownloadError("Expected maintenance/.cache/<source-id>")
    if directory.name != spec.source_id:
        raise DownloadError("Cache directory does not match the pinned source")
    with _maintenance_lock(root, "download", source_id=spec.source_id):
        yield _directory_chain(root, "maintenance", ".cache", spec.source_id)


@contextmanager
def _lock_file(lock):
    """Shared nonblocking primitive. The caller validates the parent."""
    _check_path(lock)
    with lock.open("a+b") as handle:
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise CacheBusy("Dependency cache already in use") from None
        # Closing the handle releases the OS lock, including after process death.
        yield


def _identity(spec):
    return {"schema": 2, "block_size": BLOCK_SIZE, "source_id": spec.source_id,
            "source_url_sha256": _hash_text(spec.url),
            "sha256": spec.sha256, "size": spec.size}


def _atomic_replace(source, target):
    # File content is fsynced before publication. Windows write-through
    # rename and POSIX directory fsync improve crash durability, but cannot
    # guarantee survival of storage hardware or filesystem failure.
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        move = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
        move.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD)
        move.restype = wintypes.BOOL
        if not move(str(source), str(target), 0x1 | 0x8):
            raise ctypes.WinError(ctypes.get_last_error())
    else:
        os.replace(source, target)
        fd = os.open(target.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _atomic_bytes(path, data):
    temp = path.with_suffix(".tmp")
    if _check_path(temp):
        temp.unlink()
    with temp.open("xb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    _atomic_replace(temp, path)


def _json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _valid_state(value, spec):
    return (isinstance(value, dict)
            and set(value) == set(_identity(spec)) | {"mode", "etag", "resource"}
            and all(value.get(k) == v for k, v in _identity(spec).items())
            and value["mode"] in ("persistent", "sequential")
            and (value["etag"] is None or _etag(value["etag"]) is not None)
            and (value["mode"] != "persistent" or value["etag"] is not None)
            and isinstance(value["resource"], str)
            and re.fullmatch(r"[0-9a-f]{64}", value["resource"]) is not None)


def _block_count(spec):
    return (spec.size + BLOCK_SIZE - 1) // BLOCK_SIZE


def _block_length(spec, index):
    return min(BLOCK_SIZE, spec.size - index * BLOCK_SIZE)


def _block_path(blocks, index):
    return blocks / f"{index:06d}.block"


def _read_block(path, spec, index):
    """Return state and payload; malformed blocks are independently invalid."""
    with path.open("rb") as handle:
        header = handle.readline(HEADER_LIMIT + 1)
        if len(header) > HEADER_LIMIT or not header.endswith(b"\n"):
            return None
        try:
            record = json.loads(header)
        except (ValueError, UnicodeError):
            return None
        if not isinstance(record, dict) or set(record) != {"state", "index", "length", "sha256"}:
            return None
        state = record["state"]
        if not _valid_state(state, spec):
            # A recognisable but incompatible identity must never be deleted
            # or silently mixed with this asset, even under explicit restart.
            if isinstance(state, dict) and any(
                    k in state and state[k] != v for k, v in _identity(spec).items()):
                raise RestartRequired("Block belongs to a different asset or source")
            return None
        length = _block_length(spec, index)
        if (state["mode"] != "persistent" or record["index"] != index
                or record["length"] != length):
            return None
        data = handle.read(length + 1)
        if len(data) != length or hashlib.sha256(data).hexdigest() != record["sha256"]:
            return None
        return state, data


def _commit_block(blocks, spec, state, index, data):
    if len(data) != _block_length(spec, index):
        raise DownloadError("Incomplete block cannot be committed")
    header = {"state": state, "index": index, "length": len(data),
              "sha256": hashlib.sha256(data).hexdigest()}
    _atomic_bytes(_block_path(blocks, index), _json_bytes(header) + b"\n" + data)


def _inventory(directory, spec, progress):
    """Recover matching state from intact blocks if central metadata is lost."""
    state_path = directory / "download_state.json"
    blocks = directory / "blocks"
    state = None
    invalid_state = False
    if _check_path(state_path):
        try:
            if state_path.stat().st_size > HEADER_LIMIT:
                raise ValueError
            value = json.loads(state_path.read_bytes())
        except (ValueError, UnicodeError):
            value = None
        if isinstance(value, dict) and any(
                k in value and value[k] != v for k, v in _identity(spec).items()):
            raise RestartRequired("Cache belongs to a different asset or schema")
        if _valid_state(value, spec):
            state = value
        else:
            invalid_state = True
    if _check_path(directory / "archive.part"):
        raise RestartRequired("Legacy partial cache requires separate management")
    valid = set()
    invalid = []
    temporary = []
    if _check_path(blocks, directory=True):
        for path in sorted(blocks.iterdir()):
            # Finish identity validation before honoring a destructive cancel.
            # Bounded by trusted archive size and count.
            match = re.fullmatch(r"([0-9]{6})\.(block|tmp)", path.name)
            if not match or not _check_path(path):
                raise DownloadError("Unexpected block cache entry")
            index = int(match[1])
            if not 0 <= index < _block_count(spec):
                raise RestartRequired("Block index outside this asset")
            if match[2] == "tmp":
                temporary.append(path)
                continue
            result = _read_block(path, spec, index)
            if result is None:
                invalid.append(path)
                continue
            block_state, _ = result
            if state is None:
                state = block_state
            elif state != block_state:
                raise RestartRequired("Conflicting cached representation identities")
            valid.add(index)
    if state is None and (invalid or invalid_state or _check_path(directory / "archive.verified")):
        raise RestartRequired("Cache identity cannot be recovered safely")
    # Only after checking all surviving identities may we remove bad data.
    for path in invalid + temporary:
        path.unlink()
    for name in ("archive.tmp", "download_state.tmp"):
        path = directory / name
        if _check_path(path):
            path.unlink()
    if state is not None and (invalid_state or not _check_path(state_path)):
        _atomic_bytes(state_path, _json_bytes(state))
    return state, valid


def _discard(directory, spec):
    blocks = directory / "blocks"
    if _check_path(blocks, directory=True):
        for path in blocks.iterdir():
            if not re.fullmatch(r"[0-9]{6}\.(block|tmp)", path.name):
                raise DownloadError("Unexpected block cache entry")
            if _check_path(path):
                path.unlink()
        blocks.rmdir()
    for name in ("archive.verified", "archive.tmp", "download_state.json",
                 "download_state.tmp"):
        path = directory / name
        if _check_path(path):
            path.unlink()


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_response(spec, headers, progress, attempt, offset):
    opener = build_opener(_NoRedirect())
    url = spec.url
    for hop in range(MAX_REDIRECTS + 1):
        progress.check()
        _validate_url(url, spec.allowed_hosts)
        progress.report("connecting", offset, spec.size, attempt=attempt, force=True)
        progress.check()
        try:
            response = opener.open(Request(url, headers={**headers, "Cache-Control": "no-cache"}),
                                   timeout=SOCKET_TIMEOUT)
        except HTTPError as exc:
            with exc:
                progress.check()
                # A redirect target may have an expired signature. Resolve the
                # canonical publisher URL again on the next bounded attempt.
                if exc.code in RETRY_HTTP or (hop and exc.code in (401, 403)):
                    raise _Transient("Temporary archive HTTP failure") from None
                if exc.code == 416 and "Range" in headers:
                    raise RestartRequired("Server rejected resume range") from None
                if exc.code not in (301, 302, 303, 307, 308):
                    raise DownloadError("Archive HTTP status: " + str(exc.code)) from None
                location = exc.headers.get("Location")
                if not location or hop == MAX_REDIRECTS:
                    raise DownloadError("Archive redirect limit or missing destination")
                url = urljoin(url, location)
            continue
        except NETWORK_ERRORS:
            progress.check()
            raise _Transient("Archive HTTPS connection interrupted") from None
        return response, _resource_id(url)
    raise DownloadError("Archive redirect limit exceeded")


def _headers():
    return {"Accept-Encoding": "identity", "User-Agent": "DLR-Dependency-Installer"}


def _response_headers(response, length):
    kind = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    if kind and kind not in CONTENT_TYPES:
        raise DownloadError("Unexpected archive HTTP content type")
    if response.headers.get("Content-Encoding", "identity").lower() != "identity":
        raise DownloadError("Unexpected archive HTTP content encoding")
    raw = response.headers.get("Content-Length")
    if raw is not None and (not re.fullmatch(r"[0-9]{1,12}", raw)
                            or int(raw) != length):
        raise DownloadError("Archive Content-Length differs from trusted size")


def _read(response, length, progress):
    progress.check()
    try:
        data = getattr(response, "read1", response.read)(length)
    except NETWORK_ERRORS:
        progress.check()
        raise _Transient("Archive transfer interrupted") from None
    progress.check()
    return data


def _new_state(spec, resource, response, mode):
    return {**_identity(spec), "mode": mode,
            "etag": _etag(response.headers.get("ETag")), "resource": resource}


def _sequential(spec, directory, response, progress, attempt):
    # Caller owns and closes response. No block bookkeeping.
    _response_headers(response, spec.size)
    if response.status != 200 or response.headers.get("Content-Range") is not None:
        raise DownloadError("Unexpected sequential archive response")
    temp = directory / "archive.tmp"
    progress.mode = "sequential"
    progress.committed = 0
    done = 0
    progress.report("downloading", 0, spec.size, attempt=attempt, force=True)
    try:
        with temp.open("xb") as handle:
            while True:
                data = _read(response, CHUNK, progress)
                if not data:
                    break
                done += len(data)
                if done > spec.size:
                    raise IntegrityError("Archive exceeded trusted size")
                handle.write(data)
                progress.report("downloading", done, spec.size, attempt=attempt)
            if done != spec.size:
                raise _Transient("Archive transfer ended prematurely")
            handle.flush()
            os.fsync(handle.fileno())
        _verify(temp, spec, progress)
        _atomic_replace(temp, directory / "archive.verified")
        progress.committed = spec.size
    finally:
        if _check_path(temp):
            temp.unlink()


def _probe(spec, directory, progress, attempt):
    """Test actual Range behavior; reuse a full 200 body if offered."""
    headers = {**_headers(), "Range": "bytes=0-0"}
    response, resource = _open_response(spec, headers, progress, attempt, 0)
    with response:
        progress.check()
        if response.status == 200:
            _response_headers(response, spec.size)
            state = _new_state(spec, resource, response, "sequential")
            _atomic_bytes(directory / "download_state.json", _json_bytes(state))
            _sequential(spec, directory, response, progress, attempt)
            return state
        if response.status != 206:
            raise DownloadError("Unexpected range capability response")
        _response_headers(response, 1)
        if response.headers.get("Content-Range") != f"bytes 0-0/{spec.size}":
            raise DownloadError("Invalid range capability Content-Range")
        first = _read(response, 1, progress)
        if len(first) != 1 or _read(response, 1, progress):
            raise DownloadError("Invalid range capability body")
        state = _new_state(spec, resource, response,
                           "persistent" if _etag(response.headers.get("ETag")) else "sequential")
        _atomic_bytes(directory / "download_state.json", _json_bytes(state))
        return state


def _missing_ranges(spec, valid):
    index = 0
    while index < _block_count(spec):
        if index in valid:
            index += 1
            continue
        first = index
        while index < _block_count(spec) and index not in valid:
            index += 1
        yield first, index


def _persistent(spec, directory, state, valid, progress, attempt):
    blocks = directory / "blocks"
    progress.mode = "persistent"
    progress.committed = sum(_block_length(spec, i) for i in valid)
    for first, end in _missing_ranges(spec, valid):
        offset = first * BLOCK_SIZE
        last = min(end * BLOCK_SIZE, spec.size) - 1
        headers = {**_headers(), "Range": f"bytes={offset}-{last}",
                   "If-Range": state["etag"]}
        response, resource = _open_response(spec, headers, progress, attempt,
                                            progress.committed)
        with response:
            progress.check()
            if response.status == 200 and not valid and first == 0:
                # Probe succeeded but the server declined the full range.
                # No useful blocks exist yet: use the offered full body.
                _response_headers(response, spec.size)
                sequential = _new_state(spec, resource, response, "sequential")
                _atomic_bytes(directory / "download_state.json", _json_bytes(sequential))
                _sequential(spec, directory, response, progress, attempt)
                return
            if response.status != 206:
                raise RestartRequired("Server did not honor safe range; blocks retained")
            if (_etag(response.headers.get("ETag")) != state["etag"]
                    or resource != state["resource"]
                    or response.headers.get("Content-Range") !=
                    f"bytes {offset}-{last}/{spec.size}"):
                raise RestartRequired("Resume identity or Content-Range changed")
            _response_headers(response, last - offset + 1)
            progress.report("downloading", progress.committed, spec.size,
                            attempt=attempt, force=True)
            for index in range(first, end):
                length = _block_length(spec, index)
                data = bytearray()
                while len(data) < length:
                    chunk = _read(response, min(CHUNK, length - len(data)), progress)
                    if not chunk:
                        raise _Transient("Archive range ended prematurely")
                    if len(chunk) > length - len(data):
                        raise IntegrityError("Archive exceeded requested block")
                    data.extend(chunk)
                    progress.report("downloading", progress.committed + len(data),
                                    spec.size, attempt=attempt)
                # The last block is not committed until the range terminates
                # correctly. Earlier blocks remain useful on interruptions.
                if index == end - 1 and _read(response, 1, progress):
                    raise IntegrityError("Archive exceeded requested range")
                blocks.mkdir(exist_ok=True)
                _check_path(blocks, directory=True)
                _commit_block(blocks, spec, state, index, data)
                valid.add(index)
                progress.committed += length
                progress.report("downloading", progress.committed, spec.size,
                                attempt=attempt, force=True)
                progress.check()


def _assemble(spec, directory, state, progress):
    temp = directory / "archive.tmp"
    done = 0
    digest = hashlib.sha256()
    progress.report("assembling", 0, spec.size, force=True)
    try:
        with temp.open("xb") as handle:
            for index in range(_block_count(spec)):
                progress.check()
                result = _read_block(_block_path(directory / "blocks", index), spec, index)
                if result is None or result[0] != state:
                    raise DownloadError("Committed block changed during assembly")
                data = result[1]
                handle.write(data)
                digest.update(data)
                done += len(data)
                progress.report("assembling", done, spec.size)
            handle.flush()
            os.fsync(handle.fileno())
        progress.check()
        if done != spec.size or digest.hexdigest() != spec.sha256:
            raise IntegrityError("Archive SHA-256 or size mismatch; installation refused")
        _verify(temp, spec, progress)
        _atomic_replace(temp, directory / "archive.verified")
    finally:
        if _check_path(temp):
            temp.unlink()


def _verify(part, spec, progress):
    digest = hashlib.sha256()
    done = 0
    progress.report("verifying", 0, spec.size, force=True)
    with part.open("rb") as handle:
        while True:
            progress.check()
            block = handle.read(CHUNK)
            if not block:
                break
            done += len(block)
            if done > spec.size:
                raise IntegrityError("Archive exceeds trusted size")
            digest.update(block)
            progress.report("verifying", done, spec.size)
    progress.check()
    if done != spec.size or digest.hexdigest() != spec.sha256:
        raise IntegrityError("Archive SHA-256 or size mismatch; installation refused")
    progress.report("verifying", done, spec.size, force=True)
    progress.check()


def _retry_wait(progress):
    until = time.monotonic() + RETRY_DELAY
    while True:
        progress.check()
        remaining = until - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(0.1, remaining))


def _download_locked(spec, directory, progress, restart):
    """Acquisition only; caller holds the cache lock."""
    verified = directory / "archive.verified"
    state, valid = _inventory(directory, spec, progress)
    try:
        progress.mode = state["mode"] if state else None
        progress.committed = sum(_block_length(spec, i) for i in valid)
        progress.report("preparing", progress.committed, spec.size, force=True)
        progress.check()
        if restart:
            _discard(directory, spec)
            state, valid = None, set()
            progress.mode = None
            progress.committed = 0
        if _check_path(verified):
            try:
                _verify(verified, spec, progress)
            except IntegrityError:
                verified.unlink()
                # Local corruption of the assembled file can be repaired
                # without discarding independently checked blocks.
                if not valid:
                    raise
            else:
                progress.committed = spec.size
                progress.report("completed", spec.size, spec.size, force=True)
                return verified
        # A previous sequential attempt retained no useful partial
        # data; test current server capabilities on a fresh invocation.
        if state is not None and state["mode"] == "sequential":
            state = None
        for attempt in range(1, MAX_ATTEMPTS + 1):
            progress.check()
            try:
                if state is None:
                    state = _probe(spec, directory, progress, attempt)
                if not _check_path(verified):
                    if state["mode"] == "persistent":
                        _persistent(spec, directory, state, valid, progress, attempt)
                        if not _check_path(verified):
                            _assemble(spec, directory, state, progress)
                    else:
                        response, _ = _open_response(spec, _headers(), progress, attempt, 0)
                        with response:
                            _sequential(spec, directory, response, progress, attempt)
                break
            except _Transient:
                progress.check()
                state, valid = _inventory(directory, spec, progress)
                progress.committed = sum(_block_length(spec, i) for i in valid)
                if attempt == MAX_ATTEMPTS:
                    raise DownloadError("Reconnect attempts exhausted; cache retained") from None
                progress.report("retry_wait", progress.committed, spec.size,
                                attempt=attempt, force=True)
                _retry_wait(progress)
        progress.committed = spec.size
        progress.report("completed", spec.size, spec.size, force=True)
        return verified
    except DownloadCancelled:
        _discard(directory, spec)
        raise
    except IntegrityError:
        _discard(directory, spec)
        raise


@contextmanager
def _verified_cache(spec, cache_directory, *, progress=None, restart=False):
    """Keep the named source lock through the consumer's use of the archive."""
    progress = progress if progress is not None else DownloadProgress()
    directory = Path(cache_directory).absolute()
    with ExitStack() as stack:
        try:
            directory = stack.enter_context(_cache_owner(spec, directory))
            verified = _download_locked(spec, directory, progress, restart)
        except DownloadPaused:
            progress.report("paused", progress.committed, spec.size, force=True)
            raise
        except DownloadCancelled:
            progress.committed = 0
            progress.report("cancelled", 0, spec.size, force=True)
            raise
        except DownloadError:
            progress.report("failed", force=True)
            raise
        except OSError:
            progress.report("failed", force=True)
            raise DownloadError("Dependency cache or local I/O operation failed") from None

        # Consumer exceptions are deliberately outside acquisition handlers.
        # In particular, install cancellation must not discard this cache.
        yield verified, directory


def download(spec, cache_directory, *, progress=None, restart=False):
    """Return verified archive; never extract or execute it.

    Use maintenance/.cache/<source-id> under a trusted local root. Consumers must reverify
    the returned file in private installation staging. Use consume_verified
    when ownership must extend through installation and cleanup.
    """
    with _verified_cache(spec, cache_directory, progress=progress,
                         restart=restart) as (verified, _):
        return verified


@dataclass(frozen=True)
class CacheConsumption:
    result: object
    cache_cleanup_pending: bool


def consume_verified(spec, cache_directory, consumer, *, progress=None,
                     restart=False):
    """Call a trusted installer under the cache lock; clean only on success.

    Consumer must reverify the private staged copy and return only after
    successful publication. Its failure/cancellation retains verified data.
    Cleanup failure after publication is a warning, not installation failure.
    Leave the lock file in place permanently to avoid split lock identities.
    """
    with _verified_cache(spec, cache_directory, progress=progress,
                         restart=restart) as (verified, directory):
        result = consumer(verified)
        pending = False
        try:
            _discard(directory, spec)
        except (OSError, DownloadError):
            pending = True
            logging.getLogger(__name__).warning(
                "Dependency published; cache cleanup pending")
        return CacheConsumption(result, pending)
