"""Validate only the Node executable inside this portable recorder.

The caller supplies a trusted recorder root. No PATH discovery, system
runtime fallback, installation, repair or ExecJS import occurs here.
Compatibility testing is not publisher authentication of existing files.
"""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat

from archive_extract import ArchiveError, ArchiveCancelled, _check
from dependency_install import check_amd64_pe
from dependency_integrity import publication_pending
from dependency_process import run_owned_native
from node_archive import _probe_env

# Initial Alpha1 compatibility floor, independent of the pinned installer.
# A passing probe is not a security-support or complete compatibility claim.
MIN_MAJOR = 22
VERSION = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
PROBE = (
    "const crypto = require('crypto'); "
    "const value = ({x: 6})?.x * 7; "
    "process.stdout.write(JSON.stringify({version:process.version,"
    "platform:process.platform,arch:process.arch,value,"
    "hash:crypto.createHash('sha256').update('abc').digest('hex')}));"
)
EXPECTED_HASH = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


@dataclass(frozen=True)
class NodeRuntime:
    executable: Path
    version: str


@dataclass(frozen=True)
class NodeSelection:
    runtime: NodeRuntime | None
    local_status: str


def _plain_local(path, *, directory=False):
    info = path.lstat()
    return (not getattr(info, "st_file_attributes", 0) & 0x400
            and (stat.S_ISDIR(info.st_mode) if directory
                 else stat.S_ISREG(info.st_mode) and info.st_nlink == 1))


def _version(value):
    match = VERSION.fullmatch(value) if isinstance(value, str) else None
    if match is None or int(match[1]) < MIN_MAJOR:
        raise ArchiveError("Node version outside compatibility policy")
    return value


def _probe(executable, progress=None):
    """No shell, no inherited NODE_OPTIONS/PATH, bounded owned processes."""
    _check(progress)
    check_amd64_pe(executable)
    env = _probe_env()
    args = [str(executable)]
    raw = run_owned_native(args + ["--version"], executable.parent, progress,
                           timeout=15, limit=65536, env=env, label="Node")
    try:
        version = _version(raw.strip().decode("ascii"))
    except UnicodeError:
        raise ArchiveError("Invalid Node version output") from None
    raw = run_owned_native(args + ["-e", PROBE], executable.parent, progress,
                           timeout=15, limit=65536, env=env, label="Node")
    try:
        result = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError):
        raise ArchiveError("Invalid Node compatibility probe") from None
    if result != {"version": version, "platform": "win32", "arch": "x64",
                  "value": 42, "hash": EXPECTED_HASH}:
        raise ArchiveError("Node compatibility probe failed")
    return version


def select_node(recorder_root, *, progress=None):
    """Validate only recorder_root/node/node.exe, never search elsewhere.

    Missing local directory and invalid local directory are distinct.
    Refuse reparse points and hard-linked local executables. Do not repair
    or modify the environment. The trusted root is resolved on each call,
    so moving a portable installation does not retain its former path.
    """
    _check(progress)
    if os.name != "nt":
        raise ArchiveError("Node selection is supported only on Windows")
    try:
        root = Path(recorder_root).resolve(strict=True)
    except (OSError, ValueError, RuntimeError):
        raise ArchiveError("Recorder root unavailable") from None
    if not root.is_dir():
        raise ArchiveError("Recorder root unavailable")

    local = root / "node"
    local_exe = local / "node.exe"
    try:
        local.lstat()
    except FileNotFoundError:
        _check(progress)
        return NodeSelection(None, "missing")
    except OSError:
        _check(progress)
        return NodeSelection(None, "invalid")

    try:
        if publication_pending(local):
            raise ArchiveError("Incomplete dependency publication requires repair")
        if not _plain_local(local, directory=True) or not _plain_local(local_exe):
            raise ArchiveError("Invalid local Node directory or executable")
        candidate = local_exe.resolve(strict=True)
        if candidate.parent != local or candidate.name.lower() != "node.exe":
            raise ArchiveError("Node executable is outside local directory")
        version = _probe(candidate, progress)
        _check(progress)
        if publication_pending(local):
            raise ArchiveError("Incomplete dependency publication requires repair")
        return NodeSelection(NodeRuntime(candidate, version), "valid")
    except ArchiveCancelled:
        raise
    except (ArchiveError, OSError, ValueError, RuntimeError):
        _check(progress)
        return NodeSelection(None, "invalid")
