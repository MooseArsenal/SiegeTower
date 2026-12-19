"""
Playbook currency metadata.

Versions the ATT&CK-mapped technique library so a team can see how current it
is. The ATT&CK release is not a hand-maintained constant: it is read from the
compact ATT&CK index (the bundled snapshot, or the disk cache once the server
has synced). Bump ``PLAYBOOK_VERSION`` / ``PLAYBOOK_UPDATED`` when you change the
playbook. See docs/PLAYBOOK.md.
"""
from __future__ import annotations

from . import attack_index

# The playbook's own revision (independent of the package version).
PLAYBOOK_VERSION = "1.1"

# The MITRE ATT&CK Enterprise release of the index in use when this module was
# imported. Prefer ``playbook_meta()`` / ``attack_index.attack_version()``, which
# follow a later sync.
ATTACK_VERSION = attack_index.attack_version()

# ISO date the playbook was last reviewed against ATT&CK.
PLAYBOOK_UPDATED = "2026-12-19"


def playbook_meta() -> dict:
    idx = attack_index.load_index()
    return {
        "playbook_version": PLAYBOOK_VERSION,
        "attack_version": idx["attack_version"],
        "attack_synced": idx["fetched_at"],
        "attack_source": idx.get("source", "bundled"),
        "updated": PLAYBOOK_UPDATED,
    }
