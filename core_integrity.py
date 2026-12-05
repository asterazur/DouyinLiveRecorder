"""Publisher-referenced frozen DLR core inventory, independent of dependencies.

Release tooling must supply a unique build identity embedded in that build.
A snapshot of local files is NOT a trusted reference until publisher-signed.
No signing, networking, dependency enrollment or source-mode bypass here.
"""
import hashlib
from pathlib import Path
import re

from archive_extract import ArchiveError, _check, _report
from dependency_integrity import (
    _regular, _validate_inventory, inventory_tree, compare_inventory,
)
import official_signing

CORE_DOCUMENT = "DLR_CoreIntegrity.dat"
EXECUTABLE = "DouyinLiveRecorder.exe"
REQUIRED_TREES = ("_internal",)
OPTIONAL_TREES = ("Tools",)
OPTIONAL_FILES = ("LICENSE.DouyinLiveRecorder", "README.DouyinLiveRecorder.md")
ROOT_FILES = (EXECUTABLE,) + OPTIONAL_FILES
TREES = REQUIRED_TREES + OPTIONAL_TREES
CODE_SUFFIXES = frozenset((".exe", ".dll", ".pyd", ".py", ".pyc", ".pyo",
                           ".zip", ".pdb", ".bat", ".cmd", ".ps1", ".js", ".vbs",
                           ".com", ".ocx", ".sys", ".scr"))
BUILD_FIELDS = {"build_id", "version", "git_revision", "target"}


class CoreIntegrityError(ArchiveError):
    """Invalid signed core reference or mismatching installation."""

    def __init__(self, message, *, differences=None):
        super().__init__(message)
        self.differences = differences


def validate_build(identity):
    if (type(identity) is not dict or set(identity) != BUILD_FIELDS
            or not isinstance(identity["build_id"], str)
            or not re.fullmatch(r"[0-9a-f]{32}", identity["build_id"])
            or identity["build_id"] == "0" * 32
            or not isinstance(identity["git_revision"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", identity["git_revision"])
            or identity["git_revision"] == "0" * 40
            or not isinstance(identity["version"], str)
            or not 1 <= len(identity["version"]) <= 128
            or not identity["version"].isprintable()
            or not identity["version"].strip()
            or identity["target"] != "windows-x64"):
        raise CoreIntegrityError("Invalid frozen DLR build identity")


def validate_core_body(body):
    if (type(body) is not dict or set(body) != {"schema", "build", "inventory"}
            or type(body["schema"]) is not int or body["schema"] != 1):
        raise CoreIntegrityError("Invalid core inventory schema")
    validate_build(body["build"])
    inv = body["inventory"]
    _validate_inventory(inv)
    files, dirs = inv["files"], inv["directories"]
    if EXECUTABLE not in files or any(tree not in dirs for tree in REQUIRED_TREES):
        raise CoreIntegrityError("Required frozen DLR core scope is missing")
    if not any(path.startswith("_internal/") for path in files):
        raise CoreIntegrityError("Frozen DLR internal tree contains no files")
    for path in files:
        if path not in ROOT_FILES and path.split("/")[0] not in TREES:
            raise CoreIntegrityError("File outside protected core scopes")
        if path in TREES:
            raise CoreIntegrityError("Protected core tree is not a directory")
    for path in dirs:
        if path.split("/")[0] not in TREES:
            raise CoreIntegrityError("Directory outside protected core scopes")


def _hash_root_file(path, progress):
    before = _regular(path)
    digest = hashlib.sha256()
    count = 0
    phase = "verifying_core_" + path.name
    _report(progress, phase, 0, before.st_size, force=True)
    with path.open("rb") as reader:
        while True:
            _check(progress)
            block = reader.read(1024 * 1024)
            if not block:
                break
            count += len(block)
            if count > before.st_size:
                raise CoreIntegrityError("Core file changed during verification")
            digest.update(block)
            _report(progress, phase, count, before.st_size)
    after = _regular(path)
    if (count != before.st_size or after.st_size != before.st_size
            or after.st_ino != before.st_ino or after.st_mtime_ns != before.st_mtime_ns):
        raise CoreIntegrityError("Core file changed during verification")
    _check(progress)
    _report(progress, phase, count, before.st_size, force=True)
    return {"size": count, "sha256": digest.hexdigest()}


def snapshot_core(root, *, progress=None):
    """Inventory only named DLR scopes; reject unexpected root code files.

    Caller owns the installation/build tree. Other top-level files/directories
    are not authenticated here. In particular config, DLR_UI, logs, downloads,
    backups and dependency trees are never recursively read by this function.
    """
    root = Path(root)
    files, dirs = {}, []
    try:
        _check(progress)
        _regular(root, directory=True)
        for path in sorted(root.iterdir(), key=lambda p: p.name):
            _check(progress)
            name = path.name
            if name in ROOT_FILES:
                files[name] = _hash_root_file(path, progress)
            elif name in TREES:
                inv = inventory_tree(path, progress=progress,
                                     phase="verifying_core_" + name)
                dirs.append(name)
                dirs.extend(name + "/" + sub for sub in inv["directories"])
                files.update({name + "/" + sub: record
                              for sub, record in inv["files"].items()})
            elif name.casefold() in {p.casefold() for p in ROOT_FILES + TREES}:
                raise CoreIntegrityError("Unexpected spelling of protected core entry: " + name)
            elif path.suffix.casefold() in CODE_SUFFIXES:
                # Reject a newly injected top-level DLL/executable/script/ZIP,
                # regardless of whether it is a file or a reparse point.
                raise CoreIntegrityError("Unexpected root code entry: " + name)
        result = {"files": files, "directories": sorted(dirs)}
        _validate_inventory(result)
        _check(progress)
        return result
    except ArchiveError:
        raise
    except OSError as error:
        raise CoreIntegrityError("Core inventory read failed: " + str(error)) from None


def build_core_body(root, identity, *, progress=None):
    """Release-side snapshot of the explicitly selected frozen layout."""
    validate_build(identity)
    body = {"schema": 1, "build": dict(identity),
            "inventory": snapshot_core(root, progress=progress)}
    validate_core_body(body)
    return body


def authenticate_core_body(document, identity):
    """Authenticate publisher signature and exact expected build, before I/O."""
    validate_build(identity)
    try:
        body = official_signing.authenticate_core_document(document)
    except ValueError as error:
        raise CoreIntegrityError("Core document authentication failed: " + str(error)) from None
    validate_core_body(body)
    if body["build"] != identity:
        raise CoreIntegrityError("Core document belongs to a different build")
    return body


def verify_core(root, document, identity, *, progress=None):
    """Require the installed protected bytes to match the signed reference."""
    body = authenticate_core_body(document, identity)
    observed = snapshot_core(root, progress=progress)
    differences = compare_inventory(body["inventory"], observed)
    if any(differences.values()):
        summary = ", ".join(f"{key}={len(value)}" for key, value in differences.items()
                            if value)
        raise CoreIntegrityError("DLR core integrity mismatch: " + summary,
                                 differences=differences)
    return body
