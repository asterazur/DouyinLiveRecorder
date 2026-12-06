"""Portable integrity inventories and authenticated local manifest storage.

A snapshot is evidence of observed bytes, not a trusted reference by itself.
Only callers that have independently verified a build/archive or explicitly
authorized a manual baseline may persist it. The public application key
discourages casual editing; it is NOT an attacker-resistant trust anchor.
"""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from archive_extract import ArchiveError, ArchiveCancelled, _check, _report
from dependency_download import _atomic_replace, _check_path, _locked, DownloadError

MANIFEST_NAME = "DLR_Integrity.dat"
MAGIC = b"DLRINT\x01"
KEY = hashlib.sha256(b"DLR e002 portable integrity manifest format 1").digest()
MAX_MANIFEST = 8 * 1024 * 1024
MAX_ENTRIES = 50000
COMPONENTS = frozenset(("core", "node", "ffmpeg"))
REFERENCES = frozenset(("build", "pinned_archive", "authorized_manual"))
DIGEST = re.compile(r"[0-9a-f]{64}")


def _regular(path, *, directory=False):
    info = path.lstat()
    if (getattr(info, "st_file_attributes", 0) & 0x400
            or not (stat.S_ISDIR(info.st_mode) if directory
                    else stat.S_ISREG(info.st_mode))
            or (not directory and info.st_nlink != 1)):
        raise ArchiveError("Unsafe integrity inventory entry: " + path.name)
    return info


def _relative(value):
    return (isinstance(value, str) and 0 < len(value) <= 1024
            and all(part not in ("", ".", "..")
                    and not part.endswith((" ", "."))
                    and not any(ord(c) < 32 or c in '\\:<>|?*"' for c in part)
                    for part in value.split("/")))


def _validate_inventory(inventory):
    if (not isinstance(inventory, dict)
            or set(inventory) != {"files", "directories"}
            or not isinstance(inventory["files"], dict)
            or not isinstance(inventory["directories"], list)):
        raise ArchiveError("Invalid integrity inventory")
    files, dirs = inventory["files"], inventory["directories"]
    if len(files) + len(dirs) > MAX_ENTRIES:
        raise ArchiveError("Integrity inventory entry limit exceeded")
    seen = set()
    for path in [*files, *dirs]:
        if not _relative(path) or path.casefold() in seen:
            raise ArchiveError("Invalid or colliding integrity path")
        seen.add(path.casefold())
    directories = set(dirs)
    for path in [*files, *dirs]:
        parent = path.rpartition("/")[0]
        if parent and parent not in directories:
            raise ArchiveError("Integrity inventory missing parent directory")
    for record in files.values():
        if (not isinstance(record, dict) or set(record) != {"size", "sha256"}
                or type(record["size"]) is not int or record["size"] < 0
                or not isinstance(record["sha256"], str)
                or not DIGEST.fullmatch(record["sha256"])):
            raise ArchiveError("Invalid integrity file record")


def inventory_tree(root, *, progress=None, phase="verifying_integrity"):
    """Read an explicitly protected tree; no mutable recorder-root traversal.

    Reject links/reparse points, special files, case collisions and detected
    concurrent changes. Empty directories are included. Caller owns the
    tree; this is not a defense against concurrent adversarial modification.
    """
    root = Path(root)
    files, dirs, plan = {}, [], []
    total = done = 0
    pending = [(root, "")]
    try:
        _check(progress)
        while pending:
            directory, prefix = pending.pop()
            _regular(directory, directory=True)
            for path in sorted(directory.iterdir(), key=lambda p: p.name):
                _check(progress)
                relative = prefix + path.name
                if not _relative(relative):
                    raise ArchiveError("Invalid integrity path")
                info = path.lstat()
                if stat.S_ISDIR(info.st_mode):
                    _regular(path, directory=True)
                    dirs.append(relative)
                    pending.append((path, relative + "/"))
                else:
                    info = _regular(path)
                    plan.append((path, relative, info))
                    total += info.st_size
                if len(plan) + len(dirs) > MAX_ENTRIES:
                    raise ArchiveError("Integrity inventory entry limit exceeded")
        _report(progress, phase, 0, total, force=True)
        for path, relative, before in plan:
            _check(progress)
            digest = hashlib.sha256()
            count = 0
            with path.open("rb") as reader:
                while True:
                    _check(progress)
                    block = reader.read(1024 * 1024)
                    if not block:
                        break
                    count += len(block)
                    if count > before.st_size:
                        raise ArchiveError("File changed during integrity verification")
                    digest.update(block)
                    done += len(block)
                    _report(progress, phase, done, total)
            after = _regular(path)
            if (count != before.st_size or after.st_size != before.st_size
                    or after.st_mtime_ns != before.st_mtime_ns
                    or after.st_ino != before.st_ino):
                raise ArchiveError("File changed during integrity verification")
            files[relative] = {"size": count, "sha256": digest.hexdigest()}
        result = {"files": files, "directories": sorted(dirs)}
        _validate_inventory(result)
        _check(progress)
        _report(progress, phase, done, total, force=True)
        return result
    except ArchiveError:
        raise
    except OSError as error:
        raise ArchiveError("Integrity inventory read failed: " + str(error)) from None


def compare_inventory(expected, observed):
    """Report differences without opening paths from a manifest."""
    _validate_inventory(expected)
    _validate_inventory(observed)
    old, new = expected["files"], observed["files"]
    return {
        "missing_files": sorted(old.keys() - new.keys()),
        "extra_files": sorted(new.keys() - old.keys()),
        "changed_files": sorted(p for p in old.keys() & new.keys() if old[p] != new[p]),
        "missing_directories": sorted(set(expected["directories"]) - set(observed["directories"])),
        "extra_directories": sorted(set(observed["directories"]) - set(expected["directories"])),
    }


def require_inventory(expected, observed):
    differences = compare_inventory(expected, observed)
    if any(differences.values()):
        summary = ", ".join(f"{key}={len(value)}" for key, value in differences.items() if value)
        raise ArchiveError("Dependency integrity mismatch: " + summary)


def _validate_manifest(value):
    if (not isinstance(value, dict) or set(value) != {"schema", "components"}
            or type(value["schema"]) is not int or value["schema"] != 1
            or not isinstance(value["components"], dict)
            or not value["components"] or not set(value["components"]) <= COMPONENTS):
        raise ArchiveError("Invalid integrity manifest schema")
    for component in value["components"].values():
        if (not isinstance(component, dict) or set(component) != {
                "version", "source", "reference", "verified_at", "inventory"}
                or any(not isinstance(component[k], str) or not 0 < len(component[k]) <= 512
                       for k in ("version", "source", "reference", "verified_at"))
                or component["reference"] not in REFERENCES):
            raise ArchiveError("Invalid integrity component")
        _validate_inventory(component["inventory"])


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ArchiveError("Duplicate integrity manifest key")
        result[key] = value
    return result


def seal_manifest(value):
    from Crypto.Cipher import AES
    _validate_manifest(value)
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode("utf-8")
    if len(payload) + len(MAGIC) + 28 > MAX_MANIFEST:
        raise ArchiveError("Integrity manifest too large")
    nonce = os.urandom(12)
    cipher = AES.new(KEY, AES.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(MAGIC)
    encrypted, tag = cipher.encrypt_and_digest(payload)
    return MAGIC + nonce + tag + encrypted


def open_manifest(data):
    from Crypto.Cipher import AES
    if (not isinstance(data, bytes) or not len(MAGIC) + 28 < len(data) <= MAX_MANIFEST
            or not data.startswith(MAGIC)):
        raise ArchiveError("Invalid integrity manifest envelope")
    offset = len(MAGIC)
    cipher = AES.new(KEY, AES.MODE_GCM, nonce=data[offset:offset+12], mac_len=16)
    cipher.update(MAGIC)
    try:
        payload = cipher.decrypt_and_verify(data[offset+28:], data[offset+12:offset+28])
        value = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except (ValueError, UnicodeError, RecursionError):
        raise ArchiveError("Integrity manifest authentication or decoding failed") from None
    _validate_manifest(value)
    return value


def _write_atomic(path, data):
    """Same-directory fsync + existing write-through replace helper."""
    _regular(path.parent, directory=True)
    try:
        _regular(path)
    except FileNotFoundError:
        pass
    fd, name = tempfile.mkstemp(prefix=".integrity-", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        _atomic_replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def save_manifest(root, value):
    """Caller must own the installation and have independently verified data."""
    path = Path(root) / "config" / MANIFEST_NAME
    _write_atomic(path, seal_manifest(value))


def load_manifest(root):
    """Missing is None; malformed or inaccessible is never treated as missing."""
    directory = Path(root) / "config"
    path = directory / MANIFEST_NAME
    try:
        _regular(directory, directory=True)
        info = _regular(path)
    except FileNotFoundError:
        return None
    if info.st_size > MAX_MANIFEST:
        raise ArchiveError("Integrity manifest too large")
    with path.open("rb") as stream:
        return open_manifest(stream.read(MAX_MANIFEST + 1))


def enroll_pinned_component(destination, *, version, source, inventory):
    """Commit a verified installation before clearing its publication marker.

    Called only by pinned installers after independent destination readback,
    while holding the publication lock. The shared manifest lock prevents
    lost component updates. Never acquire a publication lock from within
    this manifest transaction. Existing invalid manifests are not replaced.
    """
    destination = Path(destination)
    name = destination.name.lower()
    if name not in ("node", "ffmpeg"):
        raise ArchiveError("Unsupported pinned integrity component")
    root = destination.parent
    if not publication_pending(destination):
        raise ArchiveError("Integrity enrollment requires pending publication")
    _regular(destination, directory=True)
    record = {
        "version": version, "source": source, "reference": "pinned_archive",
        "verified_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "inventory": inventory,
    }
    candidate = {"schema": 1, "components": {name: record}}
    _validate_manifest(candidate)
    try:
        # config must already exist; the startup coordinator owns its creation.
        _regular(root / "config", directory=True)
        lock_root = root / ".dependency-locks"
        _check_path(lock_root, directory=True)
        with _locked(lock_root / "manifest"):
            manifest = load_manifest(root)
            if manifest is None:
                manifest = {"schema": 1, "components": {}}
            manifest["components"][name] = record
            save_manifest(root, manifest)
            if load_manifest(root) != manifest:
                raise ArchiveError("Integrity manifest readback mismatch")
    except (OSError, DownloadError) as error:
        raise ArchiveError("Integrity manifest enrollment failed: " + str(error)) from None


def verify_dependency_inventory(root, name, *, progress=None):
    """Check an enrolled dependency without executing it or changing its baseline."""
    if name not in ("node", "ffmpeg"):
        raise ArchiveError("Unsupported dependency integrity component")
    _check(progress)
    root = Path(root)
    destination = root / name
    if publication_pending(destination):
        raise ArchiveError("Incomplete dependency publication requires repair")
    manifest = load_manifest(root)
    if manifest is None or name not in manifest["components"]:
        raise ArchiveError("Dependency integrity baseline unavailable: " + name)
    record = manifest["components"][name]
    if record["reference"] not in ("pinned_archive", "authorized_manual"):
        raise ArchiveError("Unsupported dependency reference: " + name)
    require_inventory(record["inventory"], inventory_tree(destination, progress=progress))
    if publication_pending(destination):
        raise ArchiveError("Incomplete dependency publication requires repair")
    _check(progress)
    return record


def publication_marker(destination):
    destination = Path(destination)
    name = destination.name.lower()
    if name not in ("node", "ffmpeg"):
        raise ArchiveError("Unsupported protected dependency destination")
    return destination.parent / (".dependency-incomplete-" + name)


def publication_pending(destination):
    """Any marker entry, even malformed, is a conservative rejection."""
    try:
        publication_marker(destination).lstat()
        return True
    except FileNotFoundError:
        return False


def begin_publication(destination, *, replacing=False):
    """Caller holds publication ownership.

    Normal publication requires an absent destination. Replacement may
    mark an existing plain directory only after its new candidate has
    passed validation; the marker precedes both directory renames.
    """
    destination = Path(destination)
    if replacing:
        _regular(destination, directory=True)
    elif os.path.lexists(destination):
        raise ArchiveError("Dependency destination already exists; not replaced")
    _write_atomic(publication_marker(destination), b"DLR incomplete publication v1\n")


def finish_publication(destination):
    """Only after successful independent readback; caller retains ownership."""
    marker = publication_marker(destination)
    _regular(marker)
    marker.unlink()


class PublicationReadback:
    """Finish verification after rename even if cancellation arrives late."""
    def __init__(self, progress):
        self.progress = progress

    def check(self):
        pass

    def report(self, phase, done=None, total=None, *, force=False):
        _report(self.progress, phase, done, total, force=force)
