"""Generate disposable signed fixtures and run the Windows x64 C# verifier.

Run explicitly from the recorder's Python environment. No network, production
keys, installation files or repository writes. Retains public-only test evidence
in a unique directory under the caller's existing test root.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
import signed_document as sd

DLR = "asterazur/DouyinLiveRecorder"
UI = "asterazur/DLR_UI"


def raw_document(key, payload):
    prefix = sd.MAGIC + struct.pack(">I", len(payload)) + payload
    return prefix + pkcs1_15.new(key).sign(SHA256.new(prefix))


def public_parameters(key):
    def b64(number):
        return base64.b64encode(number.to_bytes(
            (number.bit_length() + 7) // 8, "big")).decode("ascii")
    return b64(key.n) + "\n" + b64(key.e) + "\n"


def flip(data, index):
    changed = bytearray(data)
    changed[index] ^= 1
    return bytes(changed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-root", required=True, type=Path)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("This test requires Windows x64 and .NET Framework 4.8 or newer.")
    root = args.work_root.resolve(strict=True)
    if not root.is_dir() or ROOT == root or ROOT in root.parents:
        parser.error("Use an existing test directory outside the source checkout.")
    compiler = Path(os.environ["WINDIR"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
    if not compiler.is_file():
        parser.error("64-bit .NET Framework C# compiler not found: " + str(compiler))
    work = Path(tempfile.mkdtemp(prefix="SignedDocumentInterop_", dir=root))
    print("Public-only test evidence:", work, flush=True)
    keys = {"dlr": RSA.generate(3072), "ui": RSA.generate(3072)}
    identities = {"dlr": (DLR, "dlr-core"), "ui": (UI, "dlr-ui-catalogue")}
    body = {"build": "interop-test-only", "text": "汉字 / ä / اردو / \U0001f642",
            "revision": 42, "files": {"test.exe": {"size": 0}}}
    docs = {}
    for name, key in keys.items():
        project, kind = identities[name]
        docs[name] = sd.sign_document(body, project=project, kind=kind,
                                      private_key=key)
        (work / (name + ".public")).write_text(
            public_parameters(key.public_key()), encoding="ascii")
        print(name, "test public key:", sd.key_id(key.public_key()), flush=True)
    dlr, ui = docs["dlr"], docs["ui"]
    value = json.loads(dlr[sd.HEADER_SIZE:-sd.SIGNATURE_SIZE])
    spaced = raw_document(keys["dlr"], json.dumps(
        value, ensure_ascii=True, indent=2).encode("utf-8"))
    vectors = [
        ("valid-dlr", "dlr", dlr, True),
        ("valid-ui", "ui", ui, True),
        ("valid-alternative-json", "dlr", spaced, True),
        ("wrong-dlr-key", "ui", dlr, False),
        ("wrong-ui-key", "dlr", ui, False),
        ("changed-payload", "dlr", flip(dlr, sd.HEADER_SIZE + 10), False),
        ("changed-signature", "dlr", flip(dlr, -1), False),
        ("bad-magic", "dlr", flip(dlr, 0), False),
        ("wrong-length", "dlr", dlr[:7] + struct.pack(">I", 1) + dlr[11:], False),
        ("zero-length", "dlr", dlr[:7] + struct.pack(">I", 0) + dlr[11:], False),
        ("oversized-length", "dlr", dlr[:7] + struct.pack(">I", sd.MAX_PAYLOAD + 1) + dlr[11:], False),
        ("truncated", "dlr", dlr[:-1], False),
        ("trailing-byte", "dlr", dlr + b"x", False),
        ("signed-invalid-utf8", "dlr", raw_document(keys["dlr"], b"\xff"), False),
    ]
    rows = []
    for name, key_name, document, expected in vectors:
        project, kind = identities[key_name]
        try:
            result = sd.verify_document(document, project=project, kind=kind,
                                        public_key=keys[key_name].public_key())
        except sd.SignedDocumentError:
            accepted = False
        else:
            accepted = True
            if result != body:
                raise RuntimeError("Unexpected authenticated fixture body: " + name)
        if accepted != expected:
            raise RuntimeError("Python fixture expectation failed: " + name)
        (work / (name + ".dat")).write_bytes(document)
        if expected:
            (work / (name + ".payload")).write_bytes(
                document[sd.HEADER_SIZE:-sd.SIGNATURE_SIZE])
        rows.append(name + "\t" + key_name + "\t" + ("1" if expected else "0"))
    (work / "vectors.tsv").write_text("\n".join(rows) + "\n", encoding="ascii")
    del keys
    print("Python fixture validation: {}/{} PASS".format(len(vectors), len(vectors)), flush=True)
    exe = work / "SignedDocumentInterop.exe"
    subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                    "/out:" + str(exe), str(ROOT / "tools" / "SignedDocumentInterop.cs")],
                   cwd=work, check=True, timeout=60)
    subprocess.run([str(exe), str(work)], cwd=work, check=True, timeout=60)
    print("PYTHON -> C# SIGNATURE INTEROPERABILITY PASS", flush=True)


if __name__ == "__main__":
    main()
