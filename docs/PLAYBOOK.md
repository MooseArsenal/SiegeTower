# Keeping the playbook current

Siege Tower's value depends on its ATT&CK-mapped technique library staying
honest as tradecraft — and ATT&CK itself — moves. This is the policy and the
tooling for that.

## The ATT&CK index (one live source)

Technique names, tactics, status (revoked / deprecated) and the ATT&CK version
come from a compact index of MITRE's Enterprise STIX bundle
(`siege_tower/attack_index.py`):

- A **bundled snapshot** ships in the repo (`siege_tower/data/attack_index.json`)
  and is always available.
- The **server** refreshes a **disk cache** next to its database in a background
  thread at start-up when the cache is older than 24 hours. Start-up never waits
  on the network; a failed download keeps the list already in use.
- `SIEGETOWER_ATTACK_OFFLINE=1` disables all fetching (bundled snapshot only).
- The **engine** only reads those two files. It has no network access at import
  or plan time; downloading lives in `siege_tower/attack_sync.py` behind an
  explicit function that only the server start-up task and the CLI call.

MITRE retired the *Defense Evasion* tactic and split it into *Stealth* and
*Defense Impairment*. Tactic order and names in the UI follow the index. The
`defense-evasion` value is still accepted so stored engagements and older ROE
files load; a ban on it is read as a ban on both new tactics.

## Versioning

The playbook carries its own metadata in `siege_tower/version.py`:

| Field | Meaning |
| --- | --- |
| `PLAYBOOK_VERSION` | The library's own revision. Bump on any change to techniques, tools, or fallbacks. |
| `ATTACK_VERSION` | The MITRE ATT&CK **Enterprise** release of the index in use. Read from the index, not typed by hand. |
| `PLAYBOOK_UPDATED` | ISO date the playbook was last reviewed. |

This metadata is surfaced to users: the API returns it as `playbook_meta` in
`/api/bootstrap` (with when and from where the index was loaded), the app shows
*"ATT&CK v… · playbook v…"* on the launch screen, and an exported Navigator
layer states the same ATT&CK version.

## The currency check

`siege_tower.attack_sync` validates every technique ID the playbook names (each
play and each fallback) against the index and reports drift — techniques ATT&CK
has **revoked** (with the ID that replaced it), **deprecated**, or no longer
knows (**unknown**: a bad or renumbered ID).

```bash
# Against the bundled snapshot (offline; this is also what the test suite does):
python -m siege_tower.attack_sync

# Against the latest Enterprise ATT&CK (downloads the STIX bundle):
python -m siege_tower.attack_sync --fetch

# …or against a local bundle you already have (fully offline):
python -m siege_tower.attack_sync --bundle enterprise-attack.json

# Machine-readable, and strict (deprecated also fails):
python -m siege_tower.attack_sync --fetch --json --strict

# Maintainers: download the bundle and rewrite the bundled snapshot
# (add --bundle <path> to build it from a local file instead):
python -m siege_tower.attack_sync --update-snapshot
```

Exit codes: `0` all current (or only deprecations without `--strict`), `1` any
`unknown`/`revoked` (or deprecations with `--strict`), `2` bad usage or a failed
download.

`tests/test_attack_index.py` fails if any technique ID in the playbook is
revoked or unknown in the bundled snapshot, so a stale ID cannot ship.

## Cadence

1. **Automatically:** the `attack-currency` GitHub Action runs weekly (and on
   demand), fetches the latest ATT&CK, and runs the check. A failure means a
   shipped technique was revoked/renumbered and needs attention.
2. **On each ATT&CK release** (MITRE ships roughly twice a year): run
   `--update-snapshot`, replace any revoked ID with the one the check names,
   refresh `PLAYBOOK_UPDATED`, bump `PLAYBOOK_VERSION`, and commit the snapshot.

## Editing the playbook

The library is **data**, not code: `siege_tower/playbook.py` and
`plays_ext.py` hold `Play` entries. Add or edit a `Play` and the API, the
drag-and-drop palette, the ranked plans, the follow-up suggestions, and the
Navigator export all pick it up. When you change it, bump `PLAYBOOK_VERSION` and
re-run the currency check. You can also bring your own `Play` list to replace
the shipped one entirely (see `build_plans(..., playbook=...)`).
