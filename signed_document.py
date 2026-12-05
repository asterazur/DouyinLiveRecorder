"""Version 1 publisher-signed documents; independent of local dependency data.

The trusted project key is supplied by the caller, never by the envelope.
This module authenticates the envelope and common metadata, not body semantics,
build compatibility, file inventories, revision freshness or release authority.
"""
import hashlib
import json
import struct

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

MAGIC = b"DLRSIG\x01"
HEADER_SIZE = len(MAGIC) + 4
SIGNATURE_SIZE = 384
MAX_PAYLOAD = 16 * 1024 * 1024
MAX_DOCUMENT = HEADER_SIZE + MAX_PAYLOAD + SIGNATURE_SIZE
MAX_DEPTH = 32
PROJECT_KINDS = {
    "asterazur/DouyinLiveRecorder": "dlr-core",
    "asterazur/DLR_UI": "dlr-ui-catalogue",
}


class SignedDocumentError(ValueError):
    """Malformed, unauthenticated or unsupported signed document."""


def _check_project(project, kind):
    if (not isinstance(project, str) or project not in PROJECT_KINDS
            or PROJECT_KINDS[project] != kind):
        raise SignedDocumentError("Unsupported project or document type")


def _check_key(key, *, private):
    if (not isinstance(key, RSA.RsaKey) or key.size_in_bits() != 3072
            or key.e != 65537 or key.has_private() != private):
        raise SignedDocumentError("Expected RSA-3072 project "
                                  + ("private" if private else "public") + " key")


def key_id(public_key):
    """Lowercase SHA-256 of DER SubjectPublicKeyInfo (public key only)."""
    _check_key(public_key, private=False)
    return hashlib.sha256(public_key.export_key(format="DER")).hexdigest()


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SignedDocumentError("Duplicate JSON member")
        result[key] = value
    return result


def _invalid_number(_):
    raise SignedDocumentError("Only signed 64-bit JSON integers are supported")


def _check_json(value, depth=0):
    if depth > MAX_DEPTH:
        raise SignedDocumentError("JSON nesting limit exceeded")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if not -(2**63) <= value < 2**63:
            raise SignedDocumentError("JSON integer outside signed 64-bit range")
        return
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeError:
            raise SignedDocumentError("Invalid Unicode scalar string") from None
        return
    if type(value) is list:
        for item in value:
            _check_json(item, depth + 1)
        return
    if type(value) is dict:
        for name, item in value.items():
            if not isinstance(name, str):
                raise SignedDocumentError("JSON member name must be a string")
            _check_json(name, depth + 1)
            _check_json(item, depth + 1)
        return
    raise SignedDocumentError("Unsupported JSON value")


def sign_document(body, *, project, kind, private_key):
    """Release-side helper; never call with keys obtained from a document."""
    _check_project(project, kind)
    _check_key(private_key, private=True)
    if type(body) is not dict:
        raise SignedDocumentError("Document body must be an object")
    value = {"schema": 1, "project": project, "kind": kind,
             "key_id": key_id(private_key.public_key()), "body": body}
    _check_json(value)
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    if not 0 < len(payload) <= MAX_PAYLOAD:
        raise SignedDocumentError("Signed payload size limit exceeded")
    signed = MAGIC + struct.pack(">I", len(payload)) + payload
    signature = pkcs1_15.new(private_key).sign(SHA256.new(signed))
    return signed + signature


def verify_document(document, *, project, kind, public_key):
    """Authenticate exact bytes before decoding any payload JSON.

    Caller must independently pin the correct project's public key, then
    validate the returned body against its document-specific schema/policy.
    """
    _check_project(project, kind)
    _check_key(public_key, private=False)
    if (type(document) is not bytes
            or not HEADER_SIZE + 1 + SIGNATURE_SIZE <= len(document) <= MAX_DOCUMENT
            or not document.startswith(MAGIC)):
        raise SignedDocumentError("Invalid signed document envelope")
    length = struct.unpack_from(">I", document, len(MAGIC))[0]
    if (not 0 < length <= MAX_PAYLOAD
            or len(document) != HEADER_SIZE + length + SIGNATURE_SIZE):
        raise SignedDocumentError("Invalid signed document length")
    end = HEADER_SIZE + length
    try:
        pkcs1_15.new(public_key).verify(SHA256.new(document[:end]), document[end:])
    except (ValueError, TypeError):
        raise SignedDocumentError("Invalid project signature") from None
    try:
        value = json.loads(document[HEADER_SIZE:end].decode("utf-8", errors="strict"),
                           object_pairs_hook=_unique_pairs,
                           parse_float=_invalid_number, parse_constant=_invalid_number)
        _check_json(value)
    except SignedDocumentError:
        raise
    except (ValueError, UnicodeError, RecursionError):
        raise SignedDocumentError("Invalid signed JSON payload") from None
    if (type(value) is not dict
            or set(value) != {"schema", "project", "kind", "key_id", "body"}
            or type(value["schema"]) is not int or value["schema"] != 1
            or value["project"] != project or value["kind"] != kind
            or value["key_id"] != key_id(public_key)
            or type(value["body"]) is not dict):
        raise SignedDocumentError("Signed document metadata mismatch")
    return value["body"]
