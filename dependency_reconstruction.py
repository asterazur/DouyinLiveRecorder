"""Reconstruct dependency integrity from an independently pinned archive.

No network, no replacement of installed files and no trust derived from
a damaged reference. Call only under installation lifetime/startup
ownership, after authenticating or preserving the local manifest.
"""
from datetime import datetime, timezone
import os
from pathlib import Path
import tempfile
import zipfile

from archive_extract import ArchiveError, ArchiveCancelled, _check, _report
from dependency_download import _locked, _check_path
from dependency_install import (_destination_lock, _publication_lock,
                                copy_and_verify, verify_file)
from dependency_integrity import (_regular, load_manifest, save_manifest,
                                  inventory_tree, compare_inventory,
                                  require_inventory, publication_pending)
from dependency_sources import FFMPEG_SOURCES, NODE_SOURCE
from node_runtime import select_node
from ffmpeg_runtime import select_ffmpeg
import node_archive
import ffmpeg_archive
import archive_7z


def _reference_inventory(root, name, archive, source, extractor, progress):
    """Build SHA-256 inventory from private, independently verified bytes.

    Reuse the production installers' exact extraction and layout rules,
    including FFmpeg bin flattening. Do not execute staged binaries.
    """
    if name == "node":
        if source != NODE_SOURCE:
            raise ArchiveError("Unapproved Node reconstruction source")
    elif name == "ffmpeg":
        if source not in FFMPEG_SOURCES:
            raise ArchiveError("Unapproved FFmpeg reconstruction source")
        if source.archive_format == "7z":
            if extractor is None:
                raise ArchiveError("Pinned 7z extractor required")
            verify_file(Path(extractor), archive_7z.EXTRACTOR_SIZE,
                        archive_7z.EXTRACTOR_SHA256, progress=progress)
    else:
        raise ArchiveError("Unknown reconstruction component")
    spec = source.download
    archive = Path(archive)
    _check(progress)
    _regular(archive)
    try:
        with tempfile.TemporaryDirectory(prefix=".dependency-reference-", dir=root) as temp:
            stage = Path(temp)
            private = stage / ("verified." + source.archive_format)
            with archive.open("rb") as reader:
                copy_and_verify(reader, private, spec.sha256,
                                length=spec.size, progress=progress,
                                phase="copying_reference_archive")
            unpacked = stage / "unpacked"
            _check(progress)
            if name == "node":
                node_archive._extract(private, unpacked, progress)
                base = node_archive._layout(unpacked)
                verify_file(base / "node.exe", node_archive.NODE_SIZE,
                            node_archive.NODE_SHA256, progress=progress)
            else:
                if source.archive_format == "7z":
                    archive_7z.extract_7z(private, unpacked, extractor=extractor,
                                          progress=progress)
                else:
                    ffmpeg_archive._extract_verified(private, unpacked, progress=progress)
                base = ffmpeg_archive._layout(unpacked)
                for filename, (size, digest) in ffmpeg_archive._PINNED_FILES.items():
                    verify_file(base / filename, size, digest, progress=progress)
            return inventory_tree(base, progress=progress,
                                  phase="hashing_reference_distribution")
    except ArchiveError:
        raise
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, EOFError):
        raise ArchiveError("Dependency reference staging or extraction failed") from None


def reconstruct_pinned_component(root, name, archive, source, *,
                                 extractor=None, progress=None):
    """Enroll an intact unregistered dependency, or return None on mismatch.

    No native probe occurs until complete SHA-256 inventory equality.
    Unsafe paths, invalid reference archives, cancellation and I/O errors
    propagate. Marked/incomplete publication is not eligible. No existing
    enrolled reference is overwritten by this operation. Only the exact
    archive-derived inventory can become a pinned_archive record.
    """
    _check(progress)
    if os.name != "nt":
        raise ArchiveError("Dependency reconstruction is supported only on Windows")
    if name not in ("ffmpeg", "node"):
        raise ArchiveError("Unknown reconstruction component")
    root = Path(root).resolve(strict=True)
    destination = root / name
    with _destination_lock(destination), _publication_lock(destination):
        _check(progress)
        baseline = load_manifest(root)
        if publication_pending(destination):
            raise ArchiveError("Incomplete publication requires replacement")
        if baseline is not None and name in baseline["components"]:
            raise ArchiveError("Reconstruction requires unregistered dependency")
        _regular(destination, directory=True)
        reference = _reference_inventory(root, name, archive, source,
                                         extractor, progress)
        observed = inventory_tree(destination, progress=progress,
                                  phase="checking_installed_distribution")
        if any(compare_inventory(reference, observed).values()):
            _report(progress, "reference_mismatch", force=True)
            return None
        _check(progress)
        select = select_node if name == "node" else select_ffmpeg
        selection = select(root, progress=progress)
        if selection.runtime is None:
            _report(progress, "reference_compatibility_failed", force=True)
            return None
        # The local native probe must not change the protected tree.
        require_inventory(reference, inventory_tree(destination, progress=progress))
        _check(progress)
        record = {
            "version": source.version,
            "source": source.download.source_id,
            "reference": "pinned_archive",
            "verified_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "inventory": reference,
        }
        lock_root = root / ".dependency-locks"
        _check_path(lock_root, directory=True)
        with _locked(lock_root / "manifest"):
            _check(progress)
            if publication_pending(destination) or load_manifest(root) != baseline:
                raise ArchiveError("Dependency reference state changed during reconstruction")
            manifest = {"schema": 1, "components": dict(
                baseline["components"] if baseline is not None else {})}
            manifest["components"][name] = record
            _report(progress, "reconstructing_integrity", force=True)
            _check(progress)
            save_manifest(root, manifest)
            if load_manifest(root) != manifest:
                raise ArchiveError("Reconstructed integrity manifest readback mismatch")
        _check(progress)
        _report(progress, "integrity_reconstructed", force=True)
        return selection.runtime
