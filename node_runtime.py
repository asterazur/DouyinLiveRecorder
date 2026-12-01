"""Discover a compatible Windows Node executable without changing PATH.

The caller supplies a trusted recorder root and trusted process PATH.
Discovery executes only explicit native node.exe candidates after PE checks.
This is compatibility testing, not publisher authentication of existing
local/system installations. No install, repair or ExecJS import occurs here.
"""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat

from archive_extract import ArchiveError, ArchiveCancelled, _check
from dependency_install import check_amd64_pe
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
    origin: str


@dataclass(frozen=True)
class NodeSelection:
    runtime: NodeRuntime | None
    local_status: str
    system_checked: int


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


def select_node(recorder_root, *, search_path=None, progress=None):
    """Prefer local node/node.exe, then explicit absolute PATH entries.

    Missing local directory and invalid local directory are distinct.
    Never change environment, silently repair, search the current working
    directory, invoke a shim script, or launch a non-Node JS engine.
    """
    _check(progress)
    if os.name != "nt":
        raise ArchiveError("Node selection is supported only on Windows")
    root = Path(recorder_root).resolve(strict=True)
    if not root.is_dir():
        raise ArchiveError("Recorder root unavailable")
    local = root / "node"
    local_exe = local / "node.exe"
    local_status = "missing"
    seen = set()

    try:
        if os.path.lexists(local):
            local_status = "invalid"
            if _plain_local(local, directory=True) and _plain_local(local_exe):
                candidate = local_exe.resolve(strict=True)
                seen.add(candidate)
                version = _probe(candidate, progress)
                return NodeSelection(NodeRuntime(candidate, version, "local"),
                                     "valid", 0)
    except ArchiveCancelled:
        raise
    except (ArchiveError, OSError, ValueError):
        local_status = "invalid"

    # Do not retry the rejected local executable via a PATH alias.
    try:
        seen.add(local_exe.resolve(strict=True))
    except (OSError, ValueError, RuntimeError):
        pass
    if search_path is None:
        search_path = os.environ.get("PATH", "")
    checked = 0
    for entry in search_path.split(os.pathsep):
        _check(progress)
        entry = entry.strip().strip('"')
        if not entry:
            continue
        try:
            directory = Path(entry)
            if not directory.is_absolute():
                continue
            candidate = (directory / "node.exe").resolve(strict=True)
            if candidate in seen or not candidate.is_file():
                continue
            seen.add(candidate)
            checked += 1
            version = _probe(candidate, progress)
            return NodeSelection(NodeRuntime(candidate, version, "system"),
                                 local_status, checked)
        except ArchiveCancelled:
            raise
        except (ArchiveError, OSError, ValueError, RuntimeError):
            continue
    _check(progress)
    return NodeSelection(None, local_status, checked)
