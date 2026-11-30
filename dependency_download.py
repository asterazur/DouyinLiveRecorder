"""Independent persistent HTTPS downloader for pinned dependency assets.

No extraction, execution, recorder startup or UI dependencies. A cache is
owned by one source identity and one exact asset. A caller must supply a
trusted size/hash, a stable source URL, and explicit allowed HTTPS hosts.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

CHUNK = 256 * 1024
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
            "attempt": attempt, "elapsed_seconds": round(now - self.started, 3),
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


@contextmanager
def _locked(directory):
    directory.mkdir(parents=True, exist_ok=True)
    _check_path(directory, directory=True)
    lock = directory / "download.lock"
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
    return {"schema": 1, "source_id": spec.source_id,
            "source_url_sha256": _hash_text(spec.url),
            "sha256": spec.sha256, "size": spec.size}


def _load_state(state_path, part, spec):
    exists = _check_path(part)
    if not _check_path(state_path):
        if exists:
            raise RestartRequired("Partial archive has no matching metadata")
        return None
    if state_path.stat().st_size > 8192:
        raise RestartRequired("Invalid download cache metadata")
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeError):
        raise RestartRequired("Invalid download cache metadata") from None
    if not isinstance(state, dict) or any(
            state.get(k) != v for k, v in _identity(spec).items()):
        raise RestartRequired("Cache belongs to a different asset or source")
    if (set(state) != set(_identity(spec)) | {"etag", "resource"}
            or (state["etag"] is not None and _etag(state["etag"]) is None)
            or not isinstance(state["resource"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", state["resource"])):
        raise RestartRequired("Invalid download cache metadata")
    if exists and part.stat().st_size > spec.size:
        raise RestartRequired("Partial archive exceeds trusted size")
    return state


def _save_state(path, state):
    temp = path.with_name("download_state.tmp")
    if _check_path(temp):
        temp.unlink()
    with temp.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(state, handle, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, path)


def _discard(state_path, part):
    if _check_path(part):
        part.unlink()
    if _check_path(state_path):
        state_path.unlink()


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
            response = opener.open(Request(url, headers=headers),
                                   timeout=SOCKET_TIMEOUT)
        except HTTPError as exc:
            with exc:
                progress.check()
                if exc.code in RETRY_HTTP:
                    raise _Transient("Temporary archive HTTP failure") from None
                if exc.code == 416 and offset:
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


def _receive(spec, part, state_path, state, progress, attempt):
    offset = part.stat().st_size if part.exists() else 0
    headers = {"Accept-Encoding": "identity", "User-Agent": "DLR-Dependency-Installer"}
    if offset:
        if state is None or not state["etag"]:
            raise RestartRequired("No strong HTTP validator; partial archive retained")
        headers.update({"Range": f"bytes={offset}-", "If-Range": state["etag"]})
    response, resource = _open_response(spec, headers, progress, attempt, offset)
    with response:
        progress.check()
        if offset and response.status != 206:
            raise RestartRequired("Server did not honor resume range; partial retained")
        if not offset and response.status != 200:
            raise DownloadError("Unexpected archive HTTP status")
        kind = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if kind and kind not in CONTENT_TYPES:
            raise DownloadError("Unexpected archive HTTP content type")
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise DownloadError("Unexpected archive HTTP content encoding")
        validator = _etag(response.headers.get("ETag"))
        raw_length = response.headers.get("Content-Length")
        remaining = spec.size - offset
        if raw_length is not None and (
                not re.fullmatch(r"[0-9]{1,12}", raw_length)
                or int(raw_length) != remaining):
            raise DownloadError("Archive Content-Length differs from trusted size")
        if offset:
            if (validator != state["etag"] or resource != state["resource"]
                    or response.headers.get("Content-Range") !=
                    f"bytes {offset}-{spec.size - 1}/{spec.size}"):
                raise RestartRequired("Resume identity or Content-Range changed")
        else:
            if response.headers.get("Content-Range") is not None:
                raise DownloadError("Unexpected Content-Range")
            state = {**_identity(spec), "etag": validator, "resource": resource}
            # Persist representation identity before accepting the first byte.
            _save_state(state_path, state)
        done = offset
        progress.report("downloading", done, spec.size, attempt=attempt, force=True)
        progress.check()
        with part.open("ab" if offset else "wb") as handle:
            try:
                while True:
                    progress.check()
                    try:
                        block = getattr(response, "read1", response.read)(CHUNK)
                    except NETWORK_ERRORS:
                        progress.check()
                        raise _Transient("Archive transfer interrupted") from None
                    progress.check()
                    if not block:
                        break
                    if done + len(block) > spec.size:
                        raise IntegrityError("Archive exceeded trusted size")
                    handle.write(block)
                    done += len(block)
                    progress.report("downloading", done, spec.size, attempt=attempt)
            finally:
                # Retain committed bytes on pause, disconnect and ordinary exit.
                handle.flush()
                os.fsync(handle.fileno())
        progress.check()
        if done != spec.size:
            raise _Transient("Archive transfer ended prematurely")
        progress.report("downloading", done, spec.size, attempt=attempt, force=True)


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


def download(spec, cache_directory, *, progress=None, restart=False):
    """Return verified archive.part; never extract or execute it.

    Cache must be dedicated to this asset and source. Explicit restart may
    discard a matching cache; mismatched/corrupt metadata must be handled
    separately by the caller. Consumers must reverify in private staging.
    """
    progress = progress if progress is not None else DownloadProgress()
    directory = Path(cache_directory).absolute()
    part = directory / "archive.part"
    state_path = directory / "download_state.json"
    try:
        with _locked(directory):
            state = _load_state(state_path, part, spec)
            try:
                progress.report("preparing", part.stat().st_size if part.exists() else 0,
                                spec.size, force=True)
                progress.check()
                if restart:
                    _discard(state_path, part)
                    state = None
                for attempt in range(1, MAX_ATTEMPTS + 1):
                    progress.check()
                    if part.exists() and part.stat().st_size == spec.size:
                        break
                    try:
                        _receive(spec, part, state_path, state, progress, attempt)
                        break
                    except _Transient:
                        progress.check()
                        state = _load_state(state_path, part, spec)
                        if part.exists() and part.stat().st_size == spec.size:
                            break
                        if part.exists() and part.stat().st_size and not state["etag"]:
                            raise RestartRequired("Interrupted transfer has no strong validator")
                        if attempt == MAX_ATTEMPTS:
                            raise DownloadError("Reconnect attempts exhausted; cache retained") from None
                        progress.report("retry_wait", part.stat().st_size if part.exists() else 0,
                                        spec.size, attempt=attempt, force=True)
                        _retry_wait(progress)
                _verify(part, spec, progress)
                progress.report("completed", spec.size, spec.size, force=True)
                return part
            except DownloadCancelled:
                _discard(state_path, part)
                raise
            except IntegrityError:
                # Never retry or fall back automatically on a digest/size failure.
                _discard(state_path, part)
                raise
    except DownloadPaused:
        progress.report("paused", progress.last_download_bytes, spec.size, force=True)
        raise
    except DownloadCancelled:
        progress.report("cancelled", 0, spec.size, force=True)
        raise
    except DownloadError:
        progress.report("failed", force=True)
        raise
    except OSError:
        progress.report("failed", force=True)
        raise DownloadError("Dependency cache or local I/O operation failed") from None
