"""Release-side key generation only. Never bundle this utility with a runtime.

Private keys are generated locally and stored only as encrypted PKCS#8.
The destination must be new and outside Git working trees. These checks are
accident prevention, not a substitute for an operator-controlled private vault.
"""
import argparse
import base64
from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import secrets
import sys
import warnings

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Crypto.PublicKey import RSA
import signed_document as sd

PROJECTS = {"dlr": "asterazur/DouyinLiveRecorder",
            "dlr-ui": "asterazur/DLR_UI"}
PROTECTION = "PBKDF2WithHMAC-SHA512AndAES256-CBC"
ITERATIONS = 600000
MIN_PASSWORD = 20
VAULT_PASSWORD_FILE = "passphrase.txt"


def validate_destination(destination):
    path = Path(destination)
    if path.name in ("", ".", ".."):
        raise ValueError("A new named key directory is required")
    parent = path.parent.resolve(strict=True)
    target = parent / path.name
    if not parent.is_dir():
        raise ValueError("Key parent must be an existing directory")
    if os.path.lexists(target):
        raise FileExistsError("Key destination already exists; no overwrite")
    if parent == ROOT or ROOT in parent.parents:
        raise ValueError("Key destination must be outside the source checkout")
    for ancestor in (parent, *parent.parents):
        if os.path.lexists(ancestor / ".git"):
            raise ValueError("Key destination must be outside Git working trees")
    return target


def validate_vault_destination(destination, vault_root):
    root = Path(vault_root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Vault root must be an existing mounted directory")
    target = validate_destination(destination)
    if target.parent != root:
        raise ValueError("Key directory must be directly inside the selected vault root")
    # Identity check is an accident guard, not proof of encryption.
    info = root.stat()
    return target, (info.st_dev, info.st_ino)


def validate_password(password):
    if (not isinstance(password, str) or len(password) < MIN_PASSWORD
            or not password.strip() or "\x00" in password):
        raise ValueError("Use a strong passphrase of at least 20 characters")
    return password.encode("utf-8", errors="strict")


def _b64_integer(number):
    return base64.b64encode(number.to_bytes(
        (number.bit_length() + 7) // 8, "big")).decode("ascii")


def _write_new(path, data):
    # Exclusive creation; 0600 is meaningful on POSIX, not a Windows ACL.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def generate_key_pair(destination, *, project, purpose, password=None, vault_root=None):
    if project not in PROJECTS or purpose not in ("test", "production"):
        raise ValueError("Explicit supported project and purpose required")
    if vault_root is None:
        target = validate_destination(destination)
        secret = validate_password(password)
    else:
        if password is not None:
            raise ValueError("Vault mode generates its own passphrase")
        target, vault_identity = validate_vault_destination(destination, vault_root)
        # 48 random bytes = 384 bits; unpadded URL-safe Base64 is 64 characters.
        secret = secrets.token_urlsafe(48).encode("ascii")
    key = RSA.generate(3072, e=65537)
    public = key.public_key()
    fingerprint = sd.key_id(public)
    encrypted = key.export_key(format="PEM", pkcs=8, passphrase=secret,
                               protection=PROTECTION,
                               prot_params={"iteration_count": ITERATIONS,
                                            "salt_size": 16})
    if not encrypted.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        raise RuntimeError("Private key encryption was not established")
    recovered = RSA.import_key(encrypted, passphrase=secret)
    if not recovered.has_private() or recovered != key:
        raise RuntimeError("Encrypted private key roundtrip failed")
    project_id = PROJECTS[project]
    kind = sd.PROJECT_KINDS[project_id]
    fixture = {"purpose": "key-generation-self-check"}
    signed = sd.sign_document(fixture, project=project_id, kind=kind,
                              private_key=recovered)
    if sd.verify_document(signed, project=project_id, kind=kind,
                          public_key=public) != fixture:
        raise RuntimeError("Key signing self-check failed")
    metadata = {
        "schema": 1, "project": project_id, "purpose": purpose,
        "key_id": fingerprint, "algorithm": "RSA-3072",
        "modulus_b64": _b64_integer(public.n),
        "exponent_b64": _b64_integer(public.e),
        "created_utc": datetime.now(timezone.utc).isoformat(),
    }
    # Recheck after potentially lengthy generation; mkdir is no-replace.
    if vault_root is None:
        target = validate_destination(target)
    else:
        checked, identity = validate_vault_destination(destination, vault_root)
        if checked != target or identity != vault_identity:
            raise ValueError("Selected vault changed during key generation")
    target.mkdir(mode=0o700, exist_ok=False)
    # On error retain the new directory as incomplete evidence. Never retry
    # into it or overwrite. A complete public.json is written last.
    if vault_root is not None:
        # Store and check the credential before writing the encrypted key.
        # Neither the credential nor private key may leave the mounted vault.
        _write_new(target / VAULT_PASSWORD_FILE, secret + b"\n")
        stored = (target / VAULT_PASSWORD_FILE).read_bytes()
        if stored != secret + b"\n":
            raise RuntimeError("Stored vault passphrase readback failed")
        secret = stored[:-1]
    _write_new(target / "private.encrypted.pem", encrypted + b"\n")
    _write_new(target / "public.pem", public.export_key(format="PEM") + b"\n")
    if RSA.import_key((target / "private.encrypted.pem").read_bytes(),
                      passphrase=secret) != key:
        raise RuntimeError("Stored private key readback failed")
    if RSA.import_key((target / "public.pem").read_bytes()) != public:
        raise RuntimeError("Stored public key readback failed")
    _write_new(target / "public.json", (json.dumps(
        metadata, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, choices=PROJECTS)
    parser.add_argument("--purpose", required=True, choices=("test", "production"))
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--vault-root", type=Path,
                        help="Generate random passphrase in an explicitly mounted private vault")
    args = parser.parse_args()
    try:
        if not sys.stdin.isatty():
            raise ValueError("An interactive console is required")
        if args.vault_root is None:
            target = validate_destination(args.destination)
        else:
            target, _ = validate_vault_destination(args.destination, args.vault_root)
        print("Project:", PROJECTS[args.project])
        print("Purpose:", args.purpose)
        print("Destination:", target)
        print("Use an access-restricted, non-synced local vault; back up securely.")
        if args.purpose == "production":
            phrase = "GENERATE " + args.project + " PRODUCTION KEY"
            if input("Type " + phrase + " to confirm: ") != phrase:
                raise ValueError("Production key generation not confirmed")
        if args.vault_root is not None:
            print("Vault mode: key AND generated passphrase will be stored together.")
            print("Selected vault root:", args.vault_root.resolve(strict=True))
            print("The utility cannot authenticate VeraCrypt or verify encryption.")
            if input("Type VAULT MOUNTED to confirm encrypted storage: ") != "VAULT MOUNTED":
                raise ValueError("Encrypted vault not confirmed")
            metadata = generate_key_pair(target, project=args.project,
                                         purpose=args.purpose, vault_root=args.vault_root)
        else:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                password = getpass.getpass("Private key passphrase (not echoed): ")
                confirmation = getpass.getpass("Confirm passphrase: ")
            if password != confirmation:
                raise ValueError("Passphrases do not match")
            del confirmation
            metadata = generate_key_pair(target, project=args.project,
                                         purpose=args.purpose, password=password)
            del password
        print("Encrypted private key and public key readback: PASS")
        print("Public key fingerprint:", metadata["key_id"])
        print("Share only public.pem / public.json when specifically needed.")
        print("Never share the private file or passphrase, including in support logs.")
        return 0
    except (ValueError, OSError, RuntimeError, EOFError, KeyboardInterrupt,
            getpass.GetPassWarning) as error:
        print("Key generation stopped:", type(error).__name__, str(error),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
