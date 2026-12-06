"""Explicit local dependency recovery; never a source of DLR core trust.

The caller holds lifetime installation ownership and the startup lock.
An invalid reference is evidence, not an inventory to reconstruct from.
"""
from datetime import datetime, timezone
import os
from pathlib import Path
import tempfile

from archive_extract import ArchiveError, _check
from dependency_download import _locked, _check_path
from dependency_integrity import (
    MANIFEST_NAME, MAX_MANIFEST, _regular, open_manifest, load_manifest,
    save_manifest, inventory_tree, require_inventory, publication_pending,
)


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def _manifest_state(root):
    """Read bounded bytes from a plain reference; unsafe/I/O errors propagate."""
    path = root / "config" / MANIFEST_NAME
    _regular(path.parent, directory=True)
    try:
        before = _regular(path)
    except FileNotFoundError:
        return None, None, None, None
    with path.open("rb") as stream:
        raw = stream.read(MAX_MANIFEST + 1)
    if _stamp(_regular(path)) != _stamp(before):
        raise ArchiveError("Integrity manifest changed during inspection")
    try:
        if before.st_size > MAX_MANIFEST:
            raise ArchiveError("Integrity manifest too large")
        value = open_manifest(raw)
        for name in ("ffmpeg", "node"):
            record = value["components"].get(name)
            if record is not None and record["reference"] not in (
                    "pinned_archive", "authorized_manual"):
                raise ArchiveError("Unsupported dependency reference: " + name)
    except ArchiveError as error:
        return _stamp(before), raw, None, str(error)
    return _stamp(before), raw, value, None


def prepare_manifest(root, *, authorize_recovery=None, progress=None):
    """Return a preserved reference path, or None.

    Corrupt regular references require explicit consent. Preserve the whole
    original by rename, even if larger than the parser limit. No old record
    is trusted and no replacement baseline is manufactured. A valid legacy
    core record is removed from the local manifest, preserving the original
    and retaining only authenticated dependency records. Unsafe paths or
    inaccessible references are not eligible for recovery.
    """
    root = Path(root)
    _check(progress)
    state = _manifest_state(root)
    _, raw, value, error = state
    if raw is None:
        return None
    if error is None and "core" not in value["components"]:
        return None
    if error is not None:
        if authorize_recovery is None or authorize_recovery(error) is not True:
            raise ArchiveError("Invalid dependency integrity manifest: " + error)
    _check(progress)
    lock_root = root / ".dependency-locks"
    _check_path(lock_root, directory=True)
    with _locked(lock_root / "manifest"):
        _check(progress)
        if _manifest_state(root) != state:
            raise ArchiveError("Integrity manifest changed; fresh approval required")
        path = root / "config" / MANIFEST_NAME
        backup_dir = Path(tempfile.mkdtemp(
            prefix=("DLR_Integrity.invalid-" if error is not None
                    else "DLR_Integrity.legacy-"), dir=path.parent))
        backup = backup_dir / MANIFEST_NAME
        if error is not None:
            # No replacement reference until a dependency is independently
            # installed or explicitly authorized. Preserve all original bytes.
            path.rename(backup)
        else:
            # Preserve the original before atomic replacement. Keep the
            # working reference if backup creation or migration fails.
            with backup.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            if backup.read_bytes() != raw:
                raise ArchiveError("Legacy integrity backup readback mismatch")
            components = {name: record for name, record in value["components"].items()
                          if name in ("ffmpeg", "node")}
            if components:
                migrated = {"schema": 1, "components": components}
                save_manifest(root, migrated)
                if load_manifest(root) != migrated:
                    raise ArchiveError("Migrated integrity manifest readback mismatch")
            else:
                path.unlink()
        return backup


def enroll_manual(root, name, *, select, progress=None):
    """Only call after explicit permission to execute this manual runtime.

    Caller holds destination and publication locks as well as startup/root
    ownership. Never accept a marked or previously enrolled component here.
    Complete inventory is checked before and after the compatibility probe.
    Compatibility is not publisher authentication.
    """
    root = Path(root)
    if name not in ("ffmpeg", "node"):
        raise ArchiveError("Unsupported manual dependency")
    destination = root / name
    _check(progress)
    baseline = load_manifest(root)
    if (publication_pending(destination)
            or (baseline is not None and name in baseline["components"])):
        raise ArchiveError("Manual enrollment requires unregistered, unmarked dependency")
    observed = inventory_tree(destination, progress=progress)
    _check(progress)
    selection = select(root, progress=progress)
    if selection.runtime is None:
        raise ArchiveError("Authorized manual dependency failed compatibility validation: " + name)
    require_inventory(observed, inventory_tree(destination, progress=progress))
    _check(progress)
    record = {
        "version": selection.runtime.version,
        "source": "local_manual",
        "reference": "authorized_manual",
        "verified_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "inventory": observed,
    }
    lock_root = root / ".dependency-locks"
    _check_path(lock_root, directory=True)
    with _locked(lock_root / "manifest"):
        _check(progress)
        if publication_pending(destination) or load_manifest(root) != baseline:
            raise ArchiveError("Dependency state changed during manual enrollment")
        manifest = {"schema": 1, "components": dict(
            baseline["components"] if baseline is not None else {})}
        manifest["components"][name] = record
        save_manifest(root, manifest)
        if load_manifest(root) != manifest:
            raise ArchiveError("Manual integrity enrollment readback mismatch")
    _check(progress)
    return selection.runtime
