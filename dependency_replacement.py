"""Prepare and fully validate replacements before moving existing runtimes.

The caller owns the installation and startup transaction. All paths are
on the installation volume. Two directory renames are NOT one atomic
transaction; a persistent publication marker prevents trust across the
gap. Stale candidates/removed installations are never adopted or deleted automatically.
"""
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import tempfile

from archive_extract import ArchiveError, _check, _report
from dependency_install import _destination_lock, _publication_lock, publish_new
from dependency_integrity import (
    _regular, inventory_tree, require_inventory, verify_dependency_inventory,
    begin_publication, finish_publication, enroll_pinned_component,
    PublicationReadback,
)
from dependency_sources import FFMPEG_SOURCES, NODE_SOURCE
import ffmpeg_archive
import node_archive


def _exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def _unused(root, stem):
    for index in range(1000):
        suffix = "" if index == 0 else f"-{index:03d}"
        path = root / (stem + suffix)
        if not _exists(path):
            return path
    raise ArchiveError("No unused dependency replacement candidate name")


def _removal_directory(root, *, create=False):
    """Validate each parent before descending. Never copy across volumes."""
    volume = _regular(root, directory=True).st_dev
    directory = root
    for part in ("maintenance", "removed_dependencies"):
        directory = directory / part
        try:
            info = _regular(directory, directory=True)
        except FileNotFoundError:
            if not create:
                raise
            directory.mkdir(exist_ok=True)
            info = _regular(directory, directory=True)
        if info.st_dev != volume:
            raise ArchiveError("Dependency removal requires the installation volume")
    return directory


def _removed_path(root, name):
    directory = _removal_directory(root, create=True)
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%d-%H%M%S.") + f"{now.microsecond // 1000:03d}"
    for counter in range(10):
        path = directory / f"{name}_removed--{stamp}{counter}Z"
        if not _exists(path):
            return path
    raise ArchiveError(f"{name}: all ten removal names are occupied; original and verified candidate retained")


def _notify_removed(callback, name, path):
    if callback is not None:
        try:
            callback(name, path)
        except Exception:
            logging.getLogger(__name__).warning("Dependency removal notification failed")


def replace_dependency(root, name, archive, source, *, select, check_existing,
                       extractor=None, progress=None, on_removed=None):
    """Install privately, validate, then swap only the specified component.

    Never use a previous _new folder as a trusted candidate. A failed
    preparation or cancellation before the swap leaves the original at
    its normal path and leaves its actual manifest record unchanged.
    Once the marker is written, finish the swap/readback without observing
    late cancellation. Failure leaves the marker; if the second rename
    fails, attempt a non-replacing restoration of the original path.
    """
    _check(progress)
    if os.name != "nt":
        raise ArchiveError("Dependency replacement is supported only on Windows")
    if not ((name == "node" and source == NODE_SOURCE)
            or (name == "ffmpeg" and source in FFMPEG_SOURCES)):
        raise ArchiveError("Unapproved dependency replacement source")
    root = Path(root).resolve(strict=True)
    destination = root / name
    with _destination_lock(destination), _publication_lock(destination):
        _check(progress)
        _regular(destination, directory=True)
        check_existing()
        # The existing pinned installer operates against a completely
        # separate private root and manifest. It performs its ordinary
        # protected publication/readback there, not against the real root.
        with tempfile.TemporaryDirectory(prefix=".dependency-replacement-", dir=root) as temp:
            stage = Path(temp)
            (stage / "config").mkdir()
            staged = stage / name
            _report(progress, "preparing_replacement", force=True)
            if name == "ffmpeg":
                ffmpeg_archive.install_pinned_archive(
                    archive, source, staged, extractor=extractor,
                    progress=progress, enroll_manifest=True)
            else:
                node_archive.install_pinned_archive(
                    archive, staged, progress=progress, enroll_manifest=True)
            record = verify_dependency_inventory(stage, name, progress=progress)
            if (record["reference"] != "pinned_archive"
                    or record["source"] != source.download.source_id
                    or record["version"] != source.version):
                raise ArchiveError("Prepared replacement has unexpected integrity reference")
            expected = record["inventory"]
            # Full recorder compatibility probe, including FFprobe/media
            # roundtrip or the Node crypto/JavaScript probe. Only execute
            # after checking the complete pinned distribution.
            selection = select(stage, progress=progress)
            if selection.runtime is None:
                raise ArchiveError("Prepared dependency failed compatibility validation")
            require_inventory(expected, inventory_tree(staged, progress=progress))
            _check(progress)
            candidate = _unused(root, name + "_new")
            publish_new(staged, candidate)
            # Verify the completed sibling directory before touching old.
            require_inventory(expected, inventory_tree(candidate, progress=progress))
            check_existing()
            _regular(destination, directory=True)
            removed = _removed_path(root, name)
            _report(progress, "replacement_verified", force=True)
            _check(progress)
            # From here, the old directory is untrusted until the new
            # publication and its real-root manifest have passed readback.
            _removal_directory(root)
            begin_publication(destination, replacing=True)
            _report(progress, "swapping_replacement", force=True)
            _removal_directory(root)
            publish_new(destination, removed)
            try:
                publish_new(candidate, destination)
            except (ArchiveError, OSError):
                # If an unexpected destination appeared, preserve both
                # paths instead of overwriting it. Even a restored old
                # directory stays marked for a fresh verified repair.
                if not _exists(destination):
                    try:
                        _removal_directory(root)
                        _regular(removed, directory=True)
                        publish_new(removed, destination)
                    except (ArchiveError, OSError):
                        pass
                try:
                    _removal_directory(root)
                    _regular(removed, directory=True)
                except (ArchiveError, OSError):
                    pass
                else:
                    _notify_removed(on_removed, name, removed)
                raise
            _notify_removed(on_removed, name, removed)
            readback = PublicationReadback(progress)
            observed = inventory_tree(destination, progress=readback,
                                      phase="hashing_published_distribution")
            require_inventory(expected, observed)
            enroll_pinned_component(destination, version=source.version,
                                    source=source.download.source_id,
                                    inventory=observed)
            finish_publication(destination)
            _report(progress, "replacement_published", force=True)
            return removed
