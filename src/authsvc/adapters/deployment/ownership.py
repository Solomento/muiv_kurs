"""A local manifest pins resource IDs; labels alone never grant ownership."""

from __future__ import annotations

import json
import os
from pathlib import Path

from authsvc.core.errors import OwnershipError


def write_manifest(path, manifest):
    path = Path(path)
    temporary = path.with_suffix(".new")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle, sort_keys=True, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def read_manifest(path):
    path = Path(path)
    try:
        if path.is_symlink() or path.stat().st_uid != os.getuid():
            raise OwnershipError("Ownership manifest is not a local owned file.")
        with path.open(encoding="utf-8") as handle:
            manifest = json.load(handle)
    except OSError, ValueError:
        raise OwnershipError("Ownership manifest is absent or unreadable.") from None
    if not isinstance(manifest, dict) or not isinstance(manifest.get("resources"), dict):
        raise OwnershipError("Ownership manifest is malformed.")
    return manifest


def verify_resources(manifest, actual):
    expected = manifest["resources"]
    if set(expected) != set(actual):
        raise OwnershipError("Resource kinds differ from ownership manifest.")
    for kind, resources in expected.items():
        old = {(r["id"], r["name"], r.get("created")) for r in resources}
        new = {(r["id"], r["name"], r.get("created")) for r in actual[kind]}
        if old != new:
            raise OwnershipError("Resource identity differs from ownership manifest.")
    return True
