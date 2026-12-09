"""Prepare a unique source export for a future official frozen DLR build.

No compilation, signing or release publication. The committed Git tree is the
input, never untracked/ignored files. Build outputs must not modify this source
checkout. Use a fresh external staging root controlled by the release operator.
"""
import argparse
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from build_identity import validate_build

PLACEHOLDER = b'"""Source checkout placeholder; replaced only in a unique build staging export."""\nIDENTITY = None\n'
IDENTITY_MODULE = "_frozen_build_identity.py"


def _git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args],
                                   stderr=subprocess.PIPE, timeout=120)


def _require_external_work_root(work_root):
    """Use actual Git discovery, not merely the existence of a .git name."""
    env = os.environ.copy()
    # Do not let an inherited explicit repository or discovery ceiling hide
    # a real enclosing working tree. Explicit repository overrides also
    # affect the subsequent source-export commands, so refuse them.
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"):
        if name in env:
            raise ValueError("Unset explicit Git repository override: " + name)
    env.pop("GIT_CEILING_DIRECTORIES", None)
    env["GIT_DISCOVERY_ACROSS_FILESYSTEM"] = "1"
    env["LC_ALL"] = env["LANG"] = env["LANGUAGE"] = "C"
    result = subprocess.run(
        ["git", "-C", str(work_root), "rev-parse", "--git-dir"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=120)
    if result.returncode == 0:
        raise ValueError("Staging root must be outside Git working trees")
    # Only the ordinary, untranslated discovery miss is acceptable.
    if (result.returncode != 128 or result.stdout.strip()
            or result.stderr.strip() !=
            b"fatal: not a git repository (or any of the parent directories): .git"):
        raise ValueError("Cannot establish that staging root is outside Git working trees")
    # Git can skip a malformed .git directory during discovery. Do not
    # accept broken repository metadata or unreadable/redirected markers.
    # An unrelated ordinary directory (e.g. only ms-persist.xml) is fine.
    repository_entries = {
        "head", "config", "config.worktree", "objects", "refs", "commondir",
        "gitdir", "index", "packed-refs", "logs", "worktrees", "shallow",
        "reftable", "branches", "hooks", "info",
    }
    for parent in (work_root, *work_root.parents):
        marker = parent / ".git"
        try:
            info = marker.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISDIR(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & 0x400):
            raise ValueError("Unsafe or invalid Git marker: " + str(marker))
        if any(entry.name.casefold() in repository_entries
               for entry in marker.iterdir()):
            raise ValueError("Unrecognized Git repository metadata: " + str(marker))


def prepare_source(root, work_root, version):
    root = Path(root).resolve(strict=True)
    work_root = Path(work_root).resolve(strict=True)
    if not work_root.is_dir() or work_root == root or root in work_root.parents:
        raise ValueError("Select an existing staging root outside the source checkout")
    _require_external_work_root(work_root)
    if Path(_git(root, "rev-parse", "--show-toplevel").decode().strip()).resolve() != root:
        raise ValueError("Expected repository root")
    if _git(root, "status", "--porcelain", "--untracked-files=all").strip():
        raise ValueError("Source checkout is not clean")
    revision = _git(root, "rev-parse", "HEAD").decode("ascii").strip()
    identity = {"build_id": uuid.uuid4().hex, "version": version,
                "git_revision": revision, "target": "windows-x64"}
    validate_build(identity)
    if _git(root, "show", revision + ":" + IDENTITY_MODULE) != PLACEHOLDER:
        raise ValueError("Committed source identity placeholder differs")
    # Only the selected immutable commit is exported. Git archive honors
    # export-ignore attributes; the mandatory source files are checked below.
    archive = _git(root, "archive", "--format=zip", revision)
    stage = work_root / ("DLR_Build_" + identity["build_id"])
    stage.mkdir(exist_ok=False)
    source = stage / "source"
    source.mkdir()
    with zipfile.ZipFile(io.BytesIO(archive)) as reader:
        # The archive is generated locally by Git from the selected commit.
        # Reject links and unsafe/ambiguous path components rather than letting
        # extraction normalize them. No submodule contents are imported.
        seen = set()
        for item in reader.infolist():
            name = item.filename.rstrip("/")
            parts = name.split("/")
            if (not name or any(p in ("", ".", "..") or p.endswith((" ", "."))
                    or any(c in '\\:<>|?*"' or ord(c) < 32 for c in p)
                    for p in parts)
                    or name.casefold() in seen
                    or stat.S_ISLNK(item.external_attr >> 16)):
                raise ValueError("Unsafe Git archive entry")
            seen.add(name.casefold())
        reader.extractall(source)
    for name in ("main.py", "build_identity.py", "core_integrity.py", IDENTITY_MODULE):
        if not (source / name).is_file():
            raise ValueError("Required staged source missing: " + name)
    module = source / IDENTITY_MODULE
    # Git archive may apply checkout line-ending conversion (core.autocrlf
    # or attributes). Accept only the exact LF or exact CRLF placeholder.
    if module.read_bytes() not in (PLACEHOLDER, PLACEHOLDER.replace(b"\n", b"\r\n")):
        raise ValueError("Staged source identity placeholder differs")
    module.write_text("# Generated for this build only; do not commit.\nIDENTITY = "
                      + repr(identity) + "\n", encoding="utf-8")
    (stage / "build-identity.json").write_text(
        json.dumps(identity, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return stage, identity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-root", required=True, type=Path)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    stage, identity = prepare_source(ROOT, args.work_root, args.version)
    print("Prepared source:", stage / "source")
    print("Build identity:", json.dumps(identity, sort_keys=True))
    print("SOURCE PREPARATION PASS (not yet a compiled or signed build)")


if __name__ == "__main__":
    main()
