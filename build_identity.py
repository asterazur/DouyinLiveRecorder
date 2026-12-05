"""Minimal frozen build identity contract; no recorder runtime imports."""
import re
import sys

import _frozen_build_identity

BUILD_FIELDS = {"build_id", "version", "git_revision", "target"}


class BuildIdentityError(ValueError):
    """Missing or invalid embedded frozen build identity."""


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
        raise BuildIdentityError("Invalid frozen DLR build identity")


def current_build_identity():
    """Source mode has no release identity; frozen mode must have one."""
    if not getattr(sys, "frozen", False):
        return None
    value = _frozen_build_identity.IDENTITY
    validate_build(value)
    return dict(value)
