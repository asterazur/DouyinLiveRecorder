"""Recover the exact publisher-signed DLR core reference, never core files.

Caller must hold exclusive installation-root ownership before invoking this
module. Valid local references work offline. Unsafe paths and core mismatches
are fatal, not invitations to refresh the baseline.
"""
from pathlib import Path
import tempfile
import time
from urllib.parse import urljoin, urlsplit

import requests

from archive_extract import ArchiveError, ArchiveCancelled, _check
from dependency_integrity import _regular, _write_atomic
import core_integrity as core
import signed_document as sd

HOSTS = frozenset(("github.com", "release-assets.githubusercontent.com",
                   "objects.githubusercontent.com"))
MAX_REDIRECTS = 4
TOTAL_SECONDS = 120
TIMEOUT = (10, 15)


def recovery_url(identity):
    core.validate_build(identity)
    return ("https://github.com/asterazur/DouyinLiveRecorder/releases/download/"
            "dlr-core-" + identity["build_id"] + "/" + core.CORE_DOCUMENT)


def _check_url(url):
    try:
        parts = urlsplit(url)
        if (parts.scheme != "https" or parts.hostname not in HOSTS
                or parts.username is not None or parts.password is not None
                or parts.port not in (None, 443) or parts.fragment):
            raise ValueError()
    except ValueError:
        raise core.CoreIntegrityError("Unsafe core recovery download URL") from None


def download_reference(identity, *, progress=None):
    """Bounded HTTPS GET, fixed official build URL and restricted redirects."""
    url = recovery_url(identity)
    deadline = time.monotonic() + TOTAL_SECONDS

    def check():
        _check(progress)
        if time.monotonic() >= deadline:
            raise core.CoreIntegrityError("Core reference recovery deadline exceeded")

    try:
        with requests.Session() as session:
            # Do not silently use netrc credentials or environment proxies.
            session.trust_env = False
            for hop in range(MAX_REDIRECTS + 1):
                check()
                _check_url(url)
                with session.get(url, stream=True, allow_redirects=False,
                                 timeout=TIMEOUT,
                                 headers={"Accept-Encoding": "identity"}) as response:
                    check()
                    if response.status_code in (301, 302, 303, 307, 308):
                        location = response.headers.get("Location")
                        if not location or hop == MAX_REDIRECTS:
                            raise core.CoreIntegrityError("Core recovery redirect limit")
                        url = urljoin(url, location)
                        continue
                    if response.status_code != 200:
                        raise core.CoreIntegrityError(
                            "Core recovery HTTP status " + str(response.status_code))
                    if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                        raise core.CoreIntegrityError("Unsupported core recovery content encoding")
                    length = response.headers.get("Content-Length")
                    if length is not None:
                        if not length.isascii() or not length.isdecimal() or len(length) > 10:
                            raise core.CoreIntegrityError("Invalid core recovery content length")
                        length = int(length)
                        if not 0 < length <= sd.MAX_DOCUMENT:
                            raise core.CoreIntegrityError("Core recovery document too large or empty")
                    data = bytearray()
                    for block in response.iter_content(chunk_size=65536):
                        check()
                        if len(data) + len(block) > sd.MAX_DOCUMENT:
                            raise core.CoreIntegrityError("Core recovery document too large")
                        data.extend(block)
                    check()
                    if not data or (length is not None and len(data) != length):
                        raise core.CoreIntegrityError("Incomplete core recovery document")
                    return bytes(data)
    except requests.RequestException:
        # Exception messages may contain signed redirect URLs. Never log them.
        raise core.CoreIntegrityError("Core recovery HTTPS request failed") from None
    raise core.CoreIntegrityError("Core recovery failed")


def _read_local(path):
    info = _regular(path)
    if info.st_size > sd.MAX_DOCUMENT:
        return None  # Invalid oversized document; preserve it without reading.
    with path.open("rb") as stream:
        return stream.read(sd.MAX_DOCUMENT + 1)


def _config(root):
    _regular(root, directory=True)
    config = root / "config"
    config.mkdir(exist_ok=True)
    _regular(config, directory=True)
    return config


def ensure_core_reference(root, identity, *, progress=None, fetch=None):
    """Return verified body and recovery status; no fallback to local snapshot.

    fetch is a test seam; the production caller uses the fixed HTTPS source.
    Missing/invalid reference is recoverable; unreadable/unsafe filesystem
    entries are fatal. A valid local reference with changed core is fatal.
    """
    core.validate_build(identity)
    _check(progress)
    root = Path(root)
    config = _config(root)
    path = config / core.CORE_DOCUMENT
    try:
        local = _read_local(path)
        present = True
    except FileNotFoundError:
        local = None
        present = False
    if local is not None:
        try:
            core.authenticate_core_body(local, identity)
        except ArchiveCancelled:
            raise
        except ArchiveError:
            pass
        else:
            return {"body": core.verify_core(root, local, identity, progress=progress),
                    "recovered": False, "preserved": None}
    # Do not change any reference until the candidate and actual core agree.
    provider = download_reference if fetch is None else fetch
    downloaded = provider(identity, progress=progress)
    core.verify_core(root, downloaded, identity, progress=progress)
    _check(progress)
    _regular(config, directory=True)
    # Caller owns root; detect ordinary unexpected changes before publication.
    try:
        current = _read_local(path)
        still_present = True
    except FileNotFoundError:
        current = None
        still_present = False
    if still_present != present or current != local:
        raise core.CoreIntegrityError("Local core reference changed during recovery")
    preserved = None
    if present:
        # Unique directory, no overwrite; retain even if publication fails.
        backup = Path(tempfile.mkdtemp(prefix="DLR_CoreIntegrity.invalid-", dir=config))
        preserved = backup / core.CORE_DOCUMENT
        path.rename(preserved)
    # Once publication begins, finish it; cancellation is checked before it.
    _write_atomic(path, downloaded)
    stored = _read_local(path)
    if stored != downloaded:
        raise core.CoreIntegrityError("Recovered core reference readback mismatch")
    body = core.verify_core(root, stored, identity)
    return {"body": body, "recovered": True, "preserved": preserved}
