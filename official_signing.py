"""Pinned public verification authority for official DLR builds.

No private parameters or credentials. Independent forks establish their own
trust anchor in source. No runtime override or remote key discovery.
"""
import base64

from Crypto.PublicKey import RSA
import signed_document as sd

PROJECT = "asterazur/DouyinLiveRecorder"
KIND = "dlr-core"
KEY_ID = "24001343ea2648c4b9cc73efad1f47c5e8b1a12cd4e20e2d86379128f1cab132"
MODULUS_B64 = (
    "q0gRyuJekRkaoa1UWjMBQEHCsT/9+ftgsg6ZxNIfWha7WECav2mroh0W0hmS8KdirQkLpg9ked+8"
    "Kh+r1DJSATDX+yQnzsTgNBdybfVp0iARnfK60l+XGAvxu9NZPH9gZ/PVTXxdD7DGN+v2/lRd4EiN"
    "A6jlwaOmEmK+g/k/RfoS0kcmv/Cu42G8DGzNBl0Ifi/aMP2tRof06MDyJJqUNPVeXlY9f2Fcko5a"
    "DgvpBWtUT/SYdJ1wnd+EOzsjx5xkaMU+e4DvvlRzEJDpXsbOKB+nUJC0fLJQD8/7Hk2B9dw9FfJU"
    "Id7uHtf81zSYwTx5klizhSmMy/KO48BZ+74PZWsgY04j3fRzv4vtiM3UmRLHk+P8WNcpHHAGpKfp"
    "gsV8qDJv3N0+ixW4/mdHYFQWm9hFzBXmxwYM1SceCbkGAhEJxC5zkVJWsifPg25ibjx3Bg2v/ZWp"
    "JXJrjCDukWWq/j6Bw9kl7iPtWdbJzYLTfZqxqXlsmd14EqU2PAea6nK9"
)
EXPONENT_B64 = "AQAB"


def official_public_key():
    """Reconstruct and check the pinned RSA public key."""
    try:
        n = int.from_bytes(base64.b64decode(MODULUS_B64, validate=True), "big")
        e = int.from_bytes(base64.b64decode(EXPONENT_B64, validate=True), "big")
        public = RSA.construct((n, e))
        if sd.key_id(public) != KEY_ID:
            raise sd.SignedDocumentError("Official public key fingerprint mismatch")
        return public
    except sd.SignedDocumentError:
        raise
    except (ValueError, TypeError) as error:
        raise sd.SignedDocumentError("Invalid embedded public key") from error


def authenticate_core_document(document):
    """Authenticate publisher envelope; caller must still validate core body."""
    return sd.verify_document(document, project=PROJECT, kind=KIND,
                              public_key=official_public_key())
