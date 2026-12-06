"""Startup dependency decisions and authorized recovery (Windows Alpha1).

No work on import. The caller must own the recorder installation for the
whole runtime lifetime; this module additionally serializes cooperating
startup transactions. Do not call it from an already running recorder.
The UI/control listener and core build validation are separate integration.
"""
from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path

from archive_extract import ArchiveError, ArchiveCancelled, _check, _report
from dependency_download import (DownloadProgress, DownloadError, _check_path,
                                 _locked, consume_verified)
from dependency_install import InstallProgress, _destination_lock, _publication_lock, verify_file
from dependency_integrity import (load_manifest, publication_pending,
                                  verify_dependency_inventory)
from dependency_sources import FFMPEG_SOURCES, NODE_SOURCE
from dependency_archives import find_archive, retain_download
from dependency_reconstruction import reconstruct_pinned_component
from node_runtime import select_node
from ffmpeg_runtime import select_ffmpeg
import node_archive
import ffmpeg_archive
import archive_7z
from dependency_recovery import prepare_manifest, enroll_manual
from dependency_local_archive import read_archive_paths, identify_local_archive


@dataclass(frozen=True)
class Assessment:
    component: str
    status: str
    reason: str = ""
    runtime: object = None


class DependencyActionRequired(ArchiveError):
    def __init__(self, assessment):
        self.assessment = assessment
        super().__init__(f"{assessment.component}: {assessment.status}: {assessment.reason}")


def _entry_exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def assess_dependency(root, name, *, progress=None):
    """Do not execute unregistered, marked or hash-mismatched binaries.

    An invalid/inaccessible manifest is a global error, not a component
    mismatch. An absent baseline for an existing directory is unregistered.
    No baseline is created or modified by this function.
    """
    if name not in ("ffmpeg", "node"):
        raise ArchiveError("Unknown startup dependency")
    _check(progress)
    root = Path(root)
    manifest = load_manifest(root)
    dest = root / name
    if not _entry_exists(dest):
        _check(progress)
        return Assessment(name, "missing")
    if publication_pending(dest):
        return Assessment(name, "repair_required", "Incomplete publication")
    if manifest is None or name not in manifest["components"]:
        return Assessment(name, "unregistered", "No verified integrity baseline")
    try:
        verify_dependency_inventory(root, name, progress=progress)
    except ArchiveCancelled:
        raise
    except ArchiveError as error:
        # Distinguish a changed/unreadable file inventory from a manifest
        # that became invalid between reads. Never repair on manifest error.
        latest = load_manifest(root)
        if latest != manifest:
            raise ArchiveError("Integrity manifest changed during assessment") from None
        return Assessment(name, "repair_required", str(error))
    _check(progress)
    select = select_ffmpeg if name == "ffmpeg" else select_node
    selection = select(root, progress=progress)
    if selection.runtime is None:
        return Assessment(name, "repair_required",
                          getattr(selection, "reason", None) or "Runtime compatibility check failed")
    _check(progress)
    return Assessment(name, "ready", runtime=selection.runtime)


def _safe_directory(path):
    if not _check_path(path, directory=True):
        path.mkdir()
        _check_path(path, directory=True)
    return path


def _backup_existing(root, name, approved, progress):
    """Move exactly one approved component; never delete or replace files."""
    destination = root / name
    if os.name != "nt":
        raise ArchiveError("Dependency repair is supported only on Windows")
    with _destination_lock(destination), _publication_lock(destination):
        _check(progress)
        # Reassess under ownership to avoid renaming an installation that
        # was repaired while the requester was open.
        current = assess_dependency(root, name, progress=progress)
        if current.status != approved.status or current.reason != approved.reason:
            raise ArchiveError("Dependency state changed; request fresh repair approval")
        if not _entry_exists(destination):
            raise ArchiveError("Approved dependency no longer exists")
        stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S%z")
        for index in range(100):
            suffix = "" if index == 0 else f"-{index:02d}"
            backup = root / f"{name}.backup-{stamp}{suffix}"
            if _entry_exists(backup):
                continue
            _check(progress)
            try:
                # On Windows rename is non-replacing. No recursive copy,
                # delete, traversal or automatic rollback of this backup.
                os.rename(destination, backup)
            except OSError as error:
                raise ArchiveError("Could not preserve dependency: " + str(error)) from None
            return backup
        raise ArchiveError("No unused timestamped dependency backup name")


def _source(source, extractor, progress):
    # Explicit catalogue selection only. A ZIP can be selected when the
    # package does not include 7zr. Never hide a bad extractor or failed
    # download by switching sources behind the user's back.
    if source is None:
        source = next(s for s in FFMPEG_SOURCES
                      if s.archive_format == ("7z" if extractor is not None else "zip"))
    if source not in FFMPEG_SOURCES:
        raise ArchiveError("Unapproved FFmpeg startup source")
    if source.archive_format == "7z":
        if extractor is None:
            raise ArchiveError("Pinned 7z extractor required")
        verify_file(Path(extractor), archive_7z.EXTRACTOR_SIZE,
                    archive_7z.EXTRACTOR_SHA256, progress=progress)
    return source


def prepare_dependencies(root, *, authorize_repair=None, ffmpeg_source=None,
                         extractor=None, stop_event=None, pause_event=None,
                         on_progress=None, on_backup=None,
                         preserve_download_on_stop=False,
                         authorize_manual=None, authorize_manifest_recovery=None,
                         authorize_action=None, automatic_recovery=False,
                         manual_components=()):
    """Ensure FFmpeg then Node, using only trusted pins and persisted baselines.

    authorize_repair(Assessment) must return the boolean True explicitly.
    Unregistered existing files may be preserved and replaced via the same
    approval, or explicitly authorized for manual execution and enrollment.
    authorize_manual(Assessment) must return True before manual validation.
    authorize_action(Assessment) optionally replaces both manual/repair
    callbacks with one explicit manual/repair/abort choice.
    authorize_manifest_recovery(reason) must return True before preserving
    an invalid manifest and discarding all of its untrusted records.
    on_progress(component, scope, snapshot) is observational; scopes are
    download/install/verification. on_backup(component, path) receives
    the actual preserved path. Download pause/cancel and all failures
    propagate; never report ready or switch mirrors after a failure.
    preserve_download_on_stop maps lifetime stop to download pause (retain
    verified blocks); installation and verification still observe cancellation.
    Optional config.ini local archive paths select the exact pinned local
    installer instead of network acquisition; errors never fall back.
    Production automatic_recovery preserves invalid regular manifests,
    reconstructs unregistered exact pinned distributions, and replaces
    other invalid dependencies. Only explicitly requested manual enrollment
    can invoke the action requester. The default low-level API remains
    consent-based for callers that do not opt into the production policy.
    """
    if os.name != "nt":
        raise ArchiveError("Dependency startup is supported only on Windows")
    if authorize_action is not None and (authorize_manual is not None or authorize_repair is not None):
        raise ArchiveError("Conflicting dependency authorization policies")
    manual_components = frozenset(manual_components)
    if not manual_components <= {"ffmpeg", "node"}:
        raise ArchiveError("Unknown manual enrollment component")
    if automatic_recovery:
        if any(callback is not None for callback in (
                authorize_manual, authorize_repair, authorize_manifest_recovery)):
            raise ArchiveError("Conflicting automatic recovery policy")
        if manual_components and authorize_action is None:
            raise ArchiveError("Manual enrollment requires an authorization requester")
        authorize_manifest_recovery = lambda _reason: True
    elif manual_components:
        raise ArchiveError("Manual component selection requires automatic recovery mode")

    class PauseOnStop:
        def is_set(self):
            return ((stop_event is not None and stop_event.is_set())
                    or (pause_event is not None and pause_event.is_set()))

    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ArchiveError("Recorder root unavailable")

    def progress(name, scope):
        callback = None if on_progress is None else (
            lambda snapshot: on_progress(name, scope, snapshot))
        return InstallProgress(callback, stop_event)

    archive_paths = read_archive_paths(root)
    initial = progress("ffmpeg", "verification")
    _check(initial)
    # Authenticate before doing anything destructive or downloading.
    if authorize_manifest_recovery is None:
        load_manifest(root)
    lock_root = _safe_directory(root / ".dependency-locks")
    with _locked(lock_root / "startup"):
        _check(initial)
        _safe_directory(root / "config")
        preserved = prepare_manifest(
            root, authorize_recovery=authorize_manifest_recovery, progress=initial)
        if preserved is not None and on_backup is not None:
            on_backup("manifest", preserved)
        ready = {}
        for name in ("ffmpeg", "node"):
            check = progress(name, "verification")
            assessment = assess_dependency(root, name, progress=check)
            if assessment.status == "ready":
                ready[name] = assessment.runtime
                continue

            action = None
            if automatic_recovery:
                if name in manual_components and assessment.status != "missing":
                    if assessment.status != "unregistered":
                        raise DependencyActionRequired(assessment)
                    action = authorize_action(assessment)
                    _check(check)
                    if action not in ("manual", "repair"):
                        raise DependencyActionRequired(assessment)
                elif assessment.status != "missing":
                    action = "repair"
            elif assessment.status != "missing" and authorize_action is not None:
                action = authorize_action(assessment)
                _check(check)
                allowed = ("manual", "repair") if assessment.status == "unregistered" else ("repair",)
                if action not in allowed:
                    raise DependencyActionRequired(assessment)
            if (assessment.status == "unregistered" and
                    (action == "manual" or
                     (authorize_action is None and authorize_manual is not None
                      and authorize_manual(assessment) is True))):
                destination = root / name
                with _destination_lock(destination), _publication_lock(destination):
                    _check(check)
                    if assess_dependency(root, name, progress=check) != assessment:
                        raise ArchiveError("Dependency state changed; request fresh manual approval")
                    select = select_ffmpeg if name == "ffmpeg" else select_node
                    ready[name] = enroll_manual(root, name, select=select, progress=check)
                continue

            if assessment.status != "missing":
                if action != "repair" and (authorize_repair is None or authorize_repair(assessment) is not True):
                    raise DependencyActionRequired(assessment)
            _check(check)
            # Validate explicit source/extractor and prepare cache before
            # moving an existing dependency out of its normal location.
            local = None
            if archive_paths.get(name):
                local, approved_source = identify_local_archive(
                    root, name, archive_paths[name], progress=check)
                source = _source(approved_source, extractor, check) if name == "ffmpeg" else None
                cache = None
            else:
                if name == "ffmpeg":
                    candidates = tuple(s for s in FFMPEG_SOURCES
                                       if (ffmpeg_source is None or s == ffmpeg_source)
                                       and (s.archive_format != "7z" or extractor is not None))
                else:
                    candidates = (NODE_SOURCE,)
                retained = find_archive(root, candidates, progress=check)
                if retained is not None:
                    local, approved_source = retained
                    source = _source(approved_source, extractor, check) if name == "ffmpeg" else None
                    cache = None
                else:
                    source = _source(ffmpeg_source, extractor, check) if name == "ffmpeg" else None
                    cache = _safe_directory(root / ".dependency-cache")
            _check(check)
            install = progress(name, "install")
            callback = None if on_progress is None else (
                lambda snapshot, component=name: on_progress(component, "download", snapshot))
            download = DownloadProgress(
                callback, pause_event=PauseOnStop() if preserve_download_on_stop else pause_event,
                cancel_event=None if preserve_download_on_stop else stop_event)
            destination = root / name
            if automatic_recovery and assessment.status != "missing":
                # Acquire independent trusted evidence BEFORE moving the
                # existing component. The retained archive is the durable
                # acquisition result; cache cleanup is safe once it exists.
                if local is None:
                    approved_source = source if name == "ffmpeg" else NODE_SOURCE
                    spec = approved_source.download
                    retained = consume_verified(
                        spec, cache / spec.source_id,
                        lambda archive: retain_download(root, spec, archive, progress=install),
                        progress=download)
                    local = retained.result
                else:
                    approved_source = source if name == "ffmpeg" else NODE_SOURCE
                _check(check)
                if assessment.status == "unregistered":
                    reconstructed = reconstruct_pinned_component(
                        root, name, local, approved_source,
                        extractor=extractor, progress=check)
                    if reconstructed is not None:
                        ready[name] = reconstructed
                        continue
                _report(check, "automatic_replacement_required", force=True)
            if assessment.status != "missing":
                backup = _backup_existing(root, name, assessment, check)
                if on_backup is not None:
                    on_backup(name, backup)
            _check(check)
            if local is not None:
                # The local archive stays owned by the user. Reuse existing
                # private staging, pin validation and readback/enrollment.
                with _destination_lock(destination):
                    _check(install)
                    if name == "ffmpeg":
                        ffmpeg_archive.install_pinned_archive(
                            local, source, destination, extractor=extractor,
                            progress=install, enroll_manifest=True)
                    else:
                        node_archive.install_pinned_archive(
                            local, destination, progress=install, enroll_manifest=True)
            elif name == "ffmpeg":
                ffmpeg_archive.install_pinned_dependency(
                    source, cache, destination, extractor=extractor,
                    download_progress=download, install_progress=install,
                    enroll_manifest=True, retain_archive=True)
            else:
                node_archive.install_pinned_dependency(
                    cache, destination, download_progress=download,
                    install_progress=install, enroll_manifest=True, retain_archive=True)
            _check(check)
            assessment = assess_dependency(root, name, progress=check)
            if assessment.status != "ready":
                raise DependencyActionRequired(assessment)
            ready[name] = assessment.runtime
        return ready
