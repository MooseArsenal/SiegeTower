"""
Evidence file storage for the standalone app.

Files (screenshots, PCAPs, logs) are written to a local directory, partitioned
per organization, named by a random id (never by a client-supplied name, so
there is no path-traversal surface). Content is encrypted at rest with the same
key as the rest of the app when one is configured. The DB holds only metadata
(hash, size, content type, and the encrypted original filename).

The interface is deliberately small so a future object-store backend (S3, etc.)
can drop in behind it.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from . import env
from . import db  # reference db._ENC dynamically (survives test reloads)

_DEFAULT_DIR = str(Path(__file__).resolve().parent.parent / "evidence_store")

MAX_EVIDENCE_BYTES = int(env.get("SIEGETOWER_MAX_EVIDENCE_BYTES", str(25 * 1024 * 1024)))


def _base_dir() -> str:
    return env.get("SIEGETOWER_EVIDENCE_DIR", _DEFAULT_DIR)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# Both path segments are server-generated ids. Callers look an id up in the
# database before touching the store, but the store checks for itself too, so
# a value that is not a plain id can never become part of a path.
_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


def _path_for(org_id: str, evidence_id: str) -> Path:
    for segment in (org_id, evidence_id):
        if not isinstance(segment, str) or not _SEGMENT.fullmatch(segment):
            raise ValueError("invalid evidence path segment")
    base = os.path.realpath(_base_dir())
    full = os.path.normpath(os.path.join(base, org_id, evidence_id))
    if not full.startswith(base + os.sep):
        raise ValueError("evidence path escapes the evidence directory")
    os.makedirs(os.path.dirname(full), exist_ok=True)
    return Path(full)


def save(org_id: str, evidence_id: str, data: bytes) -> None:
    path = _path_for(org_id, evidence_id)
    blob = db._ENC.encrypt_bytes(data)
    # Write via a temp file then atomically replace; restrict permissions.
    tmp = path.with_suffix(".tmp")
    with open(tmp, "wb") as fh:
        fh.write(blob)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def load(org_id: str, evidence_id: str) -> bytes:
    path = _path_for(org_id, evidence_id)
    with open(path, "rb") as fh:
        return db._ENC.decrypt_bytes(fh.read())


def exists(org_id: str, evidence_id: str) -> bool:
    return _path_for(org_id, evidence_id).is_file()


def remove(org_id: str, evidence_id: str) -> None:
    path = _path_for(org_id, evidence_id)
    try:
        path.unlink()
    except FileNotFoundError:
        pass
