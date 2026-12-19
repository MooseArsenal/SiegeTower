"""
Environment-variable access for the server.

Every Siege Tower setting is named ``SIEGETOWER_*``. The older ``SIEGE_*`` names
are still read as a fallback so existing deployments keep working; the first
time one is used a single deprecation warning names the variable to switch to.
Values are never logged.
"""
from __future__ import annotations

import logging
import os
from threading import Lock

log = logging.getLogger("siege.env")

PREFIX = "SIEGETOWER_"
LEGACY_PREFIX = "SIEGE_"

_warned: set[str] = set()
_lock = Lock()


def legacy_name(name: str) -> str | None:
    if not name.startswith(PREFIX):
        return None
    return LEGACY_PREFIX + name[len(PREFIX):]


def get(name: str, default: str | None = None) -> str | None:
    """Read ``SIEGETOWER_X``; fall back to the legacy ``SIEGE_X`` (warning once
    per variable). The new name always wins when both are set."""
    value = os.environ.get(name)
    if value is not None:
        return value
    old = legacy_name(name)
    if old is not None:
        value = os.environ.get(old)
        if value is not None:
            with _lock:
                first = old not in _warned
                _warned.add(old)
            if first:
                log.warning("%s is deprecated; set %s instead.", old, name)
            return value
    return default
