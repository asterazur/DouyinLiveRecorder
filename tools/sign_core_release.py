"""Release-side DLR core inventory approval and signing. Never bundle at runtime.

No network or execution of the recorder. The operator must independently test
the exact build and approve the candidate inventory before requesting signing.
The candidate is not an official reference until signed and verified.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Crypto.PublicKey import RSA
from archive_extract import ArchiveError
from dependency_integrity import _regular
import core_integrity as core
import official_signing as official
import signed_document as sd


def _read(path, limit):
    _regular(path)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Release input exceeds size limit")
    return data


def _json(data):
    value = json.loads(data.decode("utf-8", errors="strict"),
                       object_pairs_hook=sd._unique_pairs,
                       parse_float=sd._invalid_number,
                       parse_constant=sd._invalid_number)
    sd._check_json(value)
    return value


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _publish_new(path, data):
    """Same-directory staging and no-replace publication on Windows/POSIX."""
    _regular(path.parent, directory=True)
    if os.path.lexists(path):
        raise FileExistsError("Release output already exists; no overwrite")
    fd, name = tempfile.mkstemp(prefix=".core-signing-", suffix=".tmp",
                               dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if _read(temporary, len(data)) != data:
            raise RuntimeError("Staged output readback mismatch")
        if os.name == "nt":
            # Windows rename refuses an existing destination.
            os.rename(temporary, path)
        else:
            # POSIX rename would replace; link atomically refuses existing.
            os.link(temporary, path)
            temporary.unlink()
        if _read(path, len(data)) != data:
            raise RuntimeError("Published output readback mismatch")
    finally:
        if temporary.exists():
            temporary.unlink()


def _distribution(root):
    root = Path(root).absolute()
    _regular(root, directory=True)
    resolved = root.resolve(strict=True)
    if resolved == ROOT or ROOT in resolved.parents or resolved in ROOT.parents:
        raise ValueError("Use an isolated distribution outside the source checkout")
    return resolved


def create_candidate(root, identity, output):
    root = _distribution(root)
    output = Path(output).absolute()
    parent = output.parent.resolve(strict=True)
    if parent == root or root in parent.parents:
        raise ValueError("Unsigned approval inventory must remain outside distribution")
    output = parent / output.name
    body = core.build_core_body(root, identity)
    data = (json.dumps(body, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    if len(data) > sd.MAX_PAYLOAD:
        raise ValueError("Candidate inventory exceeds size limit")
    _publish_new(output, data)
    return _digest(data)


def approved_body(candidate, approved_sha256):
    if (not isinstance(approved_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", approved_sha256)):
        raise ValueError("A separately recorded lowercase SHA-256 approval is required")
    data = _read(Path(candidate), sd.MAX_PAYLOAD)
    if _digest(data) != approved_sha256:
        raise ValueError("Candidate fingerprint differs from approved fingerprint")
    body = _json(data)
    core.validate_core_body(body)
    return body


def load_vault_key(vault_root, key_directory):
    """Read only explicitly selected vault credentials; never print them."""
    vault = Path(vault_root).absolute()
    _regular(vault, directory=True)
    vault = vault.resolve(strict=True)
    directory = Path(key_directory).absolute()
    _regular(directory, directory=True)
    directory = directory.resolve(strict=True)
    if directory.parent != vault:
        raise ValueError("Key directory must be directly inside the selected vault")
    if vault == ROOT or ROOT in vault.parents:
        raise ValueError("Vault must be outside the source checkout")
    for parent in (vault, *vault.parents):
        if os.path.lexists(parent / ".git"):
            raise ValueError("Vault must be outside Git working trees")
    metadata = _json(_read(directory / "public.json", 16384))
    pinned = official.official_public_key()
    if (type(metadata) is not dict or metadata.get("schema") != 1
            or metadata.get("project") != official.PROJECT
            or metadata.get("purpose") != "production"
            or metadata.get("algorithm") != "RSA-3072"
            or metadata.get("key_id") != sd.key_id(pinned)):
        raise ValueError("Selected vault metadata is not the official DLR production key")
    public = RSA.import_key(_read(directory / "public.pem", 16384))
    if public.has_private() or public != pinned:
        raise ValueError("Selected vault public key differs from the official DLR key")
    password = _read(directory / "passphrase.txt", 65)
    if not re.fullmatch(rb"[A-Za-z0-9_-]{64}\n", password):
        raise ValueError("Invalid vault credential format")
    encrypted = _read(directory / "private.encrypted.pem", 32768)
    if not encrypted.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        raise ValueError("Expected encrypted PKCS#8 private key")
    try:
        private = RSA.import_key(encrypted, passphrase=password[:-1])
    except (ValueError, IndexError, TypeError):
        raise ValueError("Cannot decrypt selected vault private key") from None
    if not private.has_private() or private.public_key() != pinned:
        raise ValueError("Selected private key differs from the official DLR key")
    return private


def sign_candidate(root, body, private):
    """Sign an approved body only if the actual protected files still match."""
    root = _distribution(root)
    core.validate_core_body(body)
    if (not isinstance(private, RSA.RsaKey) or not private.has_private()
            or private.public_key() != official.official_public_key()):
        raise ValueError("Refusing non-official DLR private signing key")
    config = root / "config"
    _regular(config, directory=True)
    output = config / core.CORE_DOCUMENT
    if os.path.lexists(output):
        raise FileExistsError("Core integrity document already exists; no overwrite")
    # This gate occurs before signing. It cannot certify release test quality.
    if core.build_core_body(root, body["build"]) != body:
        raise core.CoreIntegrityError("Distribution differs from approved core inventory")
    document = sd.sign_document(body, project=official.PROJECT, kind=official.KIND,
                                private_key=private)
    core.verify_core(root, document, body["build"])
    _publish_new(output, document)
    stored = _read(output, sd.MAX_DOCUMENT)
    if stored != document:
        raise RuntimeError("Core document readback mismatch")
    core.verify_core(root, stored, body["build"])
    return output, _digest(stored)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    candidate = sub.add_parser("candidate")
    candidate.add_argument("--distribution", required=True, type=Path)
    candidate.add_argument("--identity", required=True, type=Path)
    candidate.add_argument("--output", required=True, type=Path)
    sign = sub.add_parser("sign")
    sign.add_argument("--distribution", required=True, type=Path)
    sign.add_argument("--candidate", required=True, type=Path)
    sign.add_argument("--approved-sha256", required=True)
    sign.add_argument("--vault-root", required=True, type=Path)
    sign.add_argument("--key-directory", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.action == "candidate":
            identity = _json(_read(args.identity, 16384))
            fingerprint = create_candidate(args.distribution, identity, args.output)
            print("Unsigned candidate SHA-256:", fingerprint)
            print("Test/review the exact distribution and record the approved fingerprint separately.")
        else:
            if not sys.stdin.isatty():
                raise ValueError("Interactive release approval required")
            root = _distribution(args.distribution)
            vault = args.vault_root.resolve(strict=True)
            if vault == root or vault in root.parents or root in vault.parents:
                raise ValueError("Distribution and private vault must be separate")
            body = approved_body(args.candidate, args.approved_sha256)
            print("Official DLR build:", json.dumps(body["build"], sort_keys=True))
            print("Approved candidate SHA-256:", args.approved_sha256)
            print("Distribution:", root)
            print("Confirm tested distribution, embedded identity and mounted private vault.")
            phrase = "SIGN DLR " + body["build"]["build_id"]
            if input("Type " + phrase + " to confirm: ") != phrase:
                raise ValueError("Production signing not confirmed")
            private = load_vault_key(vault, args.key_directory)
            output, fingerprint = sign_candidate(root, body, private)
            print("Signed core document:", output)
            print("Signed document SHA-256:", fingerprint)
            print("Official signature and installed core readback: PASS")
        return 0
    except (ValueError, OSError, ArchiveError, RuntimeError, EOFError, KeyboardInterrupt) as error:
        # Never output secret input, raw parser data or key-import diagnostics.
        print("Release operation stopped:", type(error).__name__, file=sys.stderr)
        if isinstance(error, (ArchiveError, FileExistsError)):
            print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
