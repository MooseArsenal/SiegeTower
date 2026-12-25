# Siege Tower

**A rules + [MITRE ATT&CK](https://attack.mitre.org/) engagement planner for authorized red teams — a standalone app that plans and documents, and never runs anything.**

Siege Tower turns a structured Rules of Engagement (ROE) into a small set of
ranked, ATT&CK-mapped attack plans, lets a team **drag technique "pieces" into
their own line of march** like a commander laying counters on a campaign map,
then **walks the engagement step by step and documents every move** — compiling
the field report as it goes.

> **What this is — and isn't.** Siege Tower is a **planner and documenter** for
> authorized assessments. It **suggests** which techniques and tools fit an
> objective and **records** what the team did. It does **not** execute anything,
> launch any tool, or connect to any target, and it has **no ability to read or
> move data** from a client's systems. Use it strictly within a signed scope
> and Rules of Engagement.

The planning **engine is a dependency-free Python package** that makes no
network request and starts no process when it is imported or builds a plan, so
the planning logic *cannot act on a target* — that safety posture is structural,
not just a promise. (The one outbound request the app makes on its own is the
ATT&CK technique-list refresh from MITRE, described under
[Keeping the playbook current](#keeping-the-playbook-current); it can be turned
off.)

![The Siege Tower launch screen: plan a new engagement or review past ones, with the ATT&CK and playbook versions and a "0 commands it can run" counter front and centre](docs/screenshots/launch.png)

---

## Quickstart

```bash
git clone https://github.com/MooseArsenal/SiegeTower.git
cd SiegeTower
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[server]"

# Generate an at-rest encryption key and choose an admin password.
export SIEGETOWER_ENCRYPTION_KEY="$(python -m server.security keygen)"
export SIEGETOWER_ADMIN_PASSWORD="choose-a-strong-password"

# Run the app, then open http://127.0.0.1:8030 and sign in as `admin`.
python -m server        # or: siege-tower-server   (SIEGETOWER_RELOAD=1 for autoreload)
```

The app requires authentication. On first run it creates one organization and
an `admin` user (password from `SIEGETOWER_ADMIN_PASSWORD`, or generated and printed
once to the log; a generated password must be changed at first sign-in). Engagements are isolated per organization, and the stored data
is encrypted at rest when `SIEGETOWER_ENCRYPTION_KEY` is set. See
[SECURITY.md](SECURITY.md) for the full security model and configuration.

Prefer the terminal? The engine ships a CLI with no dependencies at all:

```bash
pip install -e .
python -m siege_tower.cli --objective domain_admin --box grey
```

Engagements you save are stored in a local SQLite file (`siege.db`, git-ignored) —
it never leaves your machine and holds only what you type. The one exception is
the optional [AI assist](#ai-assist-optional-off-by-default), which is off unless
you configure it and switch it on for an engagement.

New here? **See a finished sample**, on the home page, opens a made-up six-step
engagement in the Execute screen, with outcomes, notes and its field report. It
is labelled as a sample, has made-up hosts, and cannot be saved, so it never
appears in your engagement history.

## What you get

- **Launch page** — start a new engagement, or review past ones (with progress),
  gated behind a "client authorized data retention" switch.
- **Scope** — enter the ROE as tiles: objective, box type, in-scope platforms,
  restrictions, time budget, adversary to emulate.

  ![Scope the engagement: name, client and authorization reference, then pick the objective from tiles like Domain Admin, Data Exfiltration or Ransomware Simulation](docs/screenshots/scope.png)

- **Plan** — 3–5 ranked, ATT&CK-mapped approaches, scored on fit to your ROE
  (time, stealth, reliability), each explaining *why* it was offered.

  ![Choose a plan: ranked approaches with a fit score and time, stealth and difficulty bars, each mapped to ATT&CK tactics and openable in the builder](docs/screenshots/plan.png)

- **Build** — drag pieces from the technique library into your own ordered plan;
  reorder, trim, or extend it to any length.

  ![Build the attack plan: the ATT&CK technique library on the left, the ordered line of march on the right with actions, suggested tools, prerequisites and fallbacks per step](docs/screenshots/build.png)

- **Execute** — walk the plan step by step and document each move: outcome,
  operator, timestamps, notes, evidence references, and targets touched, with a
  live progress bar. When a step is marked **failed or blocked**, Siege Tower
  surfaces ranked **follow-up techniques** — curated fallbacks plus functional
  alternatives that reach the same capability and keep a path to the objective
  open — each addable to the plan in one click.

  ![Execute: the current step with its objective, actions and tools, a step list with status, a live progress bar, and a form to document each move](docs/screenshots/execute.png)

- **Field report** — compiled from the ROE, the plan, and the log: an ATT&CK
  attack-path graph and coverage heatmap, the overview and Rules of Engagement,
  the annotated log and findings — exportable as JSON, Markdown, branded DOCX or
  PDF, or a MITRE ATT&CK Navigator layer, and shareable as a read-only client link.

  ![Field report: the attack-path graph and ATT&CK coverage heatmap over the engagement overview, with Markdown, DOCX, PDF, ATT&CK layer and share-link exports](docs/screenshots/report.png)

## The engagement loop

These work with AI assist off; none of them sends anything anywhere.

- **Detection coverage** — on the Build screen, import an ATT&CK Navigator layer
  that describes what the defenders detect (from the blue team, or from a
  detection coverage layer another tool exported). Every plan step then shows
  whether its technique is **likely detected**, **partly detected**, a **blind
  spot** or has **no data**, with summary counts, a filter, and a list of
  blind-spot techniques you can add to the plan to test the gap on purpose.

  The layer is read in this order, and the panel says which reading was used:
  1. each technique's `result` metadata (`detected` / `partial` / `missed`) —
     the suite hand-off contract `moosearsenal-layer/1`, the reverse of the
     layer Siege Tower exports;
  2. otherwise each technique's `score`, placed on the layer's gradient (or
     0–1 / 0–100): the bottom of the scale is a blind spot, the top third is
     likely detected, anything between is partly detected;
  3. otherwise whether the technique is listed and enabled (detected) or listed
     as disabled (blind spot).

  Retired technique ids are mapped to their current ones through the ATT&CK
  index; a sub-technique with no entry inherits its parent's status. One layer
  is kept per engagement (a new import replaces it), encrypted like the rest of
  the engagement. A layer that records attack results rather than detections is
  refused.

- **Engagement log** — on the Execute screen, under the step notes, an
  append-only record of what actually happened at each step: the time (set by
  the server), the operator (the signed-in account — a name typed into a request
  is refused), the target, the outcome (`succeeded` / `attempted` / `stopped`,
  the hand-off contract's values), notes, and an evidence reference as text
  (a file name or ticket id, optionally with the file's SHA-256 — nothing is
  uploaded). An entry is never edited or deleted: a correction is a new entry
  that supersedes the earlier one, and both stay visible. When a step has a log
  entry, the exported ATT&CK Navigator layer takes that technique's `result`
  from the log; steps without one fall back to the step documentation.

- **Engagement report** — from the Field report window, download a client-ready
  report as **HTML** or **PDF**: overview, rules of engagement, the plan with the
  result that stands for each step, the engagement log as a timeline, the
  findings (CWE, description, impact, remediation, affected assets), an ATT&CK
  summary by tactic and — when detection coverage was imported — the detection
  picture: what succeeded where the defenders are blind, which blind spots the
  plan tested, and which it did not. The HTML file is self-contained (inline
  CSS, no script, no external resource) and carries its own
  Content-Security-Policy; the PDF uses the existing report exporter. Every
  value is escaped.

- **Scope guard** — every finding's assets (host names, URLs, IP addresses,
  networks) are compared with the engagement's in-scope targets and out-of-scope
  list, and the finding is marked **in scope**, **out of scope** or **scope
  unknown**. A scan import reports the split and stores every finding — nothing
  is dropped. A finding on an out-of-scope asset stays visible in the Findings
  panel but is **held back** from reports, share links, the ATT&CK layer, AI
  play suggestions and the exercise scenario until someone clicks *Include it
  anyway* and gives a reason; that decision records who, when and why, is
  written to the audit log, and can be reversed.

  Scope entries understood: an exact host (`app.example.com`), a wildcard
  (`*.example.com` — sub-domains at any depth, not the bare domain), an IP
  address, a CIDR network, an address range (`10.0.0.10-10.0.0.50`), and a URL
  (host, plus the port and path prefix when given). An out-of-scope entry
  always wins over an in-scope one, and an out-of-scope host takes its
  sub-domains with it. Names are never resolved: a host-name asset cannot match
  an IP range and is reported as unknown. The classification is recomputed
  whenever it is shown, so changing the rules of engagement re-sorts existing
  findings.

- **Exercise scenario (hand-off to Gauntlet)** — *Field report → Exercise
  scenario…* turns the saved plan into a scenario file that Gauntlet imports
  as it is (Scenarios → Import YAML, i.e. `POST /api/scenarios/import`): one
  inject per plan step, in order, each linked to the next, with the ATT&CK
  technique, the tactic as the act, and one objective per tactic.

  The file is **scrubbed, always**. It is built from an allow-list, not by
  deleting things: only ATT&CK technique ids and names, tactics, step order,
  the generic playbook text that ships with Siege Tower, outcome values
  (succeeded / attempted / stopped / planned), known objective, box-type and
  restriction keys, and CWE ids can appear. Engagement and client names,
  authorisation references, contacts, host names, domains, URLs, IP addresses
  and ranges, usernames, operator identities, evidence references, finding
  titles and descriptions, RoE notes and AI-drafted notes are never written.
  Systems appear as neutral placeholders — `HOST-1`, `NET-1`, `DOMAIN-1`,
  `ASSET-1`, and `ORG` for the client — and the same system gets the same
  placeholder everywhere in one file. Times are offsets from the start of the
  exercise (`T+01:30`, from the playbook's estimates), never dates. Findings
  held back by the scope guard contribute nothing.

  Free-text notes are left out. Ticking *Include operator notes* adds them
  after a scrubber has replaced every value the engagement is known to hold
  and a set of patterns (addresses, host names, URLs, e-mail addresses,
  credentials, tokens, phone numbers). **Pattern scrubbing of free text cannot
  be guaranteed** — a person's name or an unusual secret has no pattern — and
  the dialog says so.

  The dialog shows the exact file before anything is saved, and the download
  is made from that same text. It is a file download only: Siege Tower sends
  nothing to Gauntlet or anywhere else. The file name is always
  `siegetower-scenario.yaml`.

## AI assist (optional, off by default)

Siege Tower can ask Anthropic's Claude to draft four things for a consultant to
review. It is a drafting aid: nothing it returns is saved until you apply it and
save, and it never produces exploit code, payloads or commands.

| Feature | Where | What is sent to Anthropic |
| --- | --- | --- |
| **RoE / SoW parser** — proposes in/out-of-scope targets, platforms, restrictions, forbidden techniques, testing windows and contact roles, each with the sentence it came from | Scope screen | The pasted text with secrets and email addresses redacted, or the uploaded PDF **as-is** (a PDF cannot be redacted) |
| **Finding write-up** — drafts description / impact / remediation | Findings editor | The finding's title, severity, CVSS score, CWE, ATT&CK IDs, description and reproduction text, plus outcomes and notes of plan steps for the same techniques, with secrets redacted |
| **Plan rationale + detection notes** — why each step is in the plan, and the telemetry/detections defenders should expect per technique | Execute screen | The plan's ATT&CK technique IDs with playbook text, plus objective, box type, platforms and restrictions |
| **Scan → candidate plays** — which initial-access playbook entries imported scanner findings point to | Findings panel | Imported findings' title, severity, CWE, tags and description (secrets redacted), plus the playbook entries the engagement's rules allow |

Never sent: credentials, session tokens, the API key, user or operator names, the
client name, engagement name, target/asset lists (outside an RoE document you
choose to submit), evidence files or evidence file names.

**Turning it on** takes three deliberate steps:

```bash
pip install -e ".[server,ai]"
export ANTHROPIC_API_KEY="..."        # your own key
export SIEGETOWER_AI_ENABLED=1
```

Then, per engagement, tick **Allow AI assist for this engagement** on the Scope
screen (operators and admins only; the change is audited). Every engagement
starts with it off, so an engagement under a strict client NDA simply stays off.

**Turning it off**: unset `SIEGETOWER_AI_ENABLED` (or the key) to disable it for
the whole install — the AI buttons disappear and the endpoints answer
`503 AI assist not configured`. Untick the box to disable it for one engagement.

Safeguards, in brief: the model is given no tools and must answer in a fixed
JSON schema; documents, scanner output and notes are passed as delimited data
and the model is told they are never instructions; every quote is checked
against the document and flagged "unverified" if not found; technique and
finding IDs are checked against what was sent; proposed scope goes through the
same validation as typed scope; restrictions and out-of-scope targets are
enforced in code; calls are rate-limited, capped per user per day, and written
to the audit log with token counts but no content. Secret redaction is
pattern-based and best-effort — read what you paste. See
[SECURITY.md](SECURITY.md#ai-assist) and [`.env.example`](.env.example).

## Project structure

```
siege_tower/        # the planning engine — zero dependencies, importable anywhere
  playbook.py       #   the ATT&CK-mapped technique library (data, not code)
  plays_ext.py      #   breadth: more initial access, cloud, email, impact …
  tools.py          #   suggested tooling per technique
  engine.py         #   the deterministic capability-graph planner
  attack_index.py   #   the ATT&CK index (bundled snapshot + cache; read-only)
  attack_sync.py    #   downloads/refreshes that index; playbook currency check
  cli.py            #   standalone command-line interface
server/             # a thin FastAPI app wrapping the engine (SQLite persistence)
  ai_assist.py      #   optional LLM drafting (off by default; see "AI assist")
  coverage.py       #   detection coverage import (Navigator layer → status per technique)
  engagement_log.py #   the append-only engagement log
  engagement_report.py #  the engagement report (HTML + PDF)
  scope.py          #   scope guard: asset vs. rules of engagement (urllib.parse + ipaddress)
  scenario_export.py #  scrubbed exercise scenario for Gauntlet (allow-list + YAML emitter)
web/                # the planner UI (fetches from the server; no build step)
  loop.js, loop.css #   the engagement loop UI (text nodes only)
integrations/bulwark/   # how to embed the engine in a larger platform
tests/              # engine + API tests
```

## API

All endpoints are planning/documentation only — none execute anything or contact a target.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET`  | `/api/bootstrap` | reference vocab, technique library, ranked plans |
| `POST` | `/api/plan` | rank plans for one ROE payload |
| `POST` | `/api/followups` | suggest alternatives after a step fails (ATT&CK-mapped) |
| `GET`  | `/api/engagements/{id}/navigator` | export a MITRE ATT&CK Navigator layer (JSON) |
| `POST/GET/DELETE` | `/api/engagements/{id}/shares`, `/api/shares/{id}` | create / list / revoke read-only client links |
| `GET`  | `/api/share/{token}` (public) | client-facing read-only report + `/download` |
| `POST` | `/api/imports/coverage` | import a Navigator layer of detection coverage for an engagement (operator; max 2 MiB) |
| `GET/DELETE` | `/api/engagements/{id}/coverage` | per-step detection status, counts and blind spots / remove the imported layer |
| `GET/POST` | `/api/engagements/{id}/log` | read / append to the engagement log (append-only; `supersedes` corrects an entry; no edit or delete route exists) |
| `GET`  | `/api/engagements` | list saved engagements (with progress) |
| `POST` | `/api/engagements` | save a new engagement |
| `GET/PUT/DELETE` | `/api/engagements/{id}` | read / update / remove one |
| `GET`  | `/api/engagements/{id}/report?format=json\|markdown\|docx\|pdf` | compile the report (branded DOCX/PDF include findings) |
| `GET/POST/PUT/DELETE` | `/api/findings`, `/api/library` | findings & reusable findings library |
| `POST` | `/api/imports` | import a Bulwark or SARIF scan as findings; the answer classifies each one against the rules of engagement |
| `POST` | `/api/findings/{id}/scope-decision` | include (or hold back again) a finding on an out-of-scope asset — reason required, audited (operator) |
| `POST/GET` | `/api/evidence` (+`/{id}/download`) | upload / fetch evidence (hashed, encrypted) |
| `GET`  | `/api/cvss?vector=...` | CVSS v3.1 score + severity |
| `GET`  | `/api/engagements/{id}/engagement-report?format=html\|pdf\|json` | the engagement report: RoE, plan, log timeline, findings, ATT&CK summary, detection picture |
| `POST` | `/api/engagements/{id}/scenario-export` | build the scrubbed Gauntlet scenario (`{"include_notes": false}`); returns the file text, its size and SHA-256 for preview and download (operator) |
| `GET/PUT` `POST/DELETE` | `/api/branding` (+`/logo`) | org report branding: colours, company, footer, logo (admin) |
| `GET`  | `/api/ai/status?engagement_id=` | is AI assist configured / on for this engagement; what each feature sends |
| `PUT`  | `/api/ai/engagements/{id}` | per-engagement AI assist switch (operator, audited) |
| `POST` | `/api/ai/roe-parse` | RoE/SoW text or PDF → proposed scope with source quotes (not saved) |
| `POST` | `/api/ai/finding-writeup` | finding → draft description / impact / remediation (not saved) |
| `POST` | `/api/ai/plan-notes` | saved plan → step rationale + detection notes (not saved) |
| `POST` | `/api/ai/scan-plays` | imported scan findings → candidate initial-access plays (not saved) |

## Keeping the playbook current

The technique library is **data** (`siege_tower/playbook.py` + `plays_ext.py`),
not hardcoded UI. Add or edit `Play` entries and the API, the drag-and-drop
palette, and the recommended plans all pick them up — so the tool keeps pace as
tradecraft advances. Bring your own `Play` list to replace it entirely.

**The ATT&CK technique list is live.** Technique names, tactics and the ATT&CK
version come from a compact index of MITRE's Enterprise STIX bundle. A snapshot
ships with the app; at start-up the server refreshes it in the background from
`raw.githubusercontent.com/mitre-attack/attack-stix-data` (https only, size-capped,
at most once every 24 h) and keeps the result next to the database. Start-up
never waits on the network, nothing about your engagements is sent, and
`SIEGETOWER_ATTACK_OFFLINE=1` turns the fetch off entirely.

The playbook is **versioned** (`siege_tower/version.py`) and validated against
that index. Check for drift (revoked / deprecated / renumbered techniques) with
the built-in currency tool:

```bash
python -m siege_tower.attack_sync                    # against the bundled snapshot (offline)
python -m siege_tower.attack_sync --fetch            # against the latest ATT&CK
python -m siege_tower.attack_sync --update-snapshot  # maintainers: refresh the bundled snapshot
```

A weekly GitHub Action runs the `--fetch` check automatically, and the test
suite fails if any technique ID the playbook names is revoked or unknown in the
bundled snapshot. The app shows the ATT&CK and playbook versions on the launch
screen. See [docs/PLAYBOOK.md](docs/PLAYBOOK.md) for the update policy and
cadence.

## Integrating with a larger platform

A host app can import the engine directly instead of running this server — see
[`integrations/bulwark/`](integrations/bulwark/README.md).

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```

CI installs the exact versions in `requirements.lock.txt` and checks every
download against its recorded hash. To get the same set locally:

```bash
python -m pip install --require-hashes -r requirements.lock.txt
python -m pip install --no-deps -e .
```

The header of that file says how to regenerate it after changing
`pyproject.toml`.

## License

MIT — see [LICENSE](LICENSE).
