# Siege Tower — Security

Siege Tower plans and documents authorized engagements. It never executes a
command, launches a tool, or connects to a target, and it never reads or moves
data from a client's systems — the planning engine is a dependency-free package
that makes no network request and starts no process when it is imported or
builds a plan. Everything below hardens the *web/server
tier* and the data it stores (client names, in-scope targets, authorization
references, operator names, notes, evidence references).

## Security model

| Control | How |
| --- | --- |
| **Authentication** | Bearer tokens. `POST /api/auth/login` returns a token; every `/api` route except `/api/health` and login requires `Authorization: Bearer <token>`. Only a SHA-256 hash of each token is stored. Sessions expire (sliding, default 12h) and are revoked on logout and on password change. |
| **No CSRF surface** | Auth rides on a header, not a cookie, so there is no cross-site request forgery vector. |
| **Multi-tenancy** | Every user belongs to an organization. All engagement queries are scoped by `org_id` in the data layer — a caller can only ever see its own tenant's data. |
| **Authorization** | Roles `admin` > `operator` > `viewer`. Viewers are read-only; operators manage engagements; admins manage users, view the audit log, and can hard-delete. |
| **Passwords** | PBKDF2-HMAC-SHA256 (600k rounds, per-user salt), constant-time verify, minimum 12 characters. |
| **Encryption at rest** | The engagement blob is encrypted with Fernet (AES-128-CBC + HMAC) when `SIEGETOWER_ENCRYPTION_KEY` is set. Without a key the app runs but logs a prominent warning and stores plaintext. |
| **Input validation** | All request bodies are typed, length-bounded Pydantic models; unknown fields are ignored (no mass assignment). Request bodies over `SIEGETOWER_MAX_BODY_BYTES` (default 1 MiB) are rejected with 413. |
| **Rate limiting** | Login is limited per IP+username (10 / 5 min); the API per IP (600 / min). In-process — front hosted/multi-worker deployments with a shared limiter. |
| **Transport** | The server refuses to bind a non-loopback interface over plaintext HTTP unless TLS is configured (or `SIEGETOWER_ALLOW_INSECURE=1` for a trusted private network). Serve TLS directly or behind an HTTPS proxy (`SIEGETOWER_BEHIND_TLS=1` enables HSTS). |
| **Security headers** | Strict CSP (`script-src 'self'` — the UI ships external JS, no inline script; fonts are bundled, so the policy names no third-party origin), plus `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, and `Cache-Control: no-store` on API responses. |
| **Shareable links** | Read-only client report links are random tokens stored only as a hash, with a required expiry (1–365 days) and one-click revocation. The public `/api/share/{token}` endpoint exposes only that one engagement's report — no auth, no other data, no writes. |
| **Single sign-on (optional)** | OIDC Authorization-Code login when configured. The ID token is verified (signature via the provider JWKS, plus issuer, audience, expiry, and nonce) before a session is issued; users can be auto-provisioned into the default org. Off unless the four `SIEGETOWER_OIDC_*` variables are set. |
| **Self-service signup (optional)** | Off by default. When `SIEGETOWER_ALLOW_SIGNUP=1`, public signup creates a **new, isolated org + admin** (never joins an existing org); rate-limited. The sign-up response and its timing are the same whether or not the username already exists, and it never returns a session: the caller signs in afterwards. (Sign-up followed by a sign-in attempt can still tell an attacker whether a name was free, at the cost of creating an audited account per probe; keep sign-up off unless you need it.) |
| **Audit log** | Append-only record of logins (success and failure), logout, password changes, user management, and engagement create/update/delete/purge — with actor, org, target, IP, and timestamp. Admins read it at `GET /api/audit`. |
| **Engagement log** | `POST /api/engagements/{id}/log` appends; there is no edit or delete route, the data layer has no update or delete function for the table, and a database trigger aborts any `UPDATE` of it. The timestamp is the server's and the operator is the authenticated user; a request that carries either (or any other unknown field) is refused with 422. A correction is a new entry naming the one it supersedes (same engagement, same step, once). Entries are encrypted at rest, capped at 10,000 per engagement, and removed only when an admin purges the engagement. Each append is audited (`engagement_log_append`: entry id, step and outcome — never the notes). |
| **Engagement report** | `GET /api/engagements/{id}/engagement-report` needs a session and only ever reads the caller's organisation. Every value in it is user input or imported text, so each renderer escapes each value for its own format (HTML text and attributes; ReportLab paragraph markup). The HTML report is sent as a download with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox`, and the file repeats that policy in a `<meta>` tag for when it is opened from disk: no script, no form, no link and no remote resource. The accent colour and logo are re-validated (six hex digits; a raster `data:` image) before they reach the document. Rendering fetches nothing. |
| **Scope guard** | Findings are classified against the rules of engagement with `urllib.parse` and `ipaddress` only — no name is resolved and nothing is contacted. The comparison fails closed: an explicit out-of-scope entry beats any in-scope entry, an out-of-scope host covers its sub-domains, a network asset is out of scope as soon as it overlaps an excluded range, and a value with whitespace, control characters, a backslash or an unparseable host is "unknown", never "in". Out-of-scope findings are stored but held back from reports, share links, the ATT&CK layer, AI suggestions and scenario exports. Including one takes `POST /api/findings/{id}/scope-decision` (operator role, reason required); the decision is stored with the user and time, covers only the out-of-scope assets it was made about, cannot be set through the ordinary finding save, and is audited as `finding_scope_include` / `finding_scope_exclude`. |
| **Scenario export** | `POST /api/engagements/{id}/scenario-export` (operator role, same per-organisation check as every engagement route) builds a Gauntlet scenario from a plan. It is an allow-list: a value is written only if it comes from the ATT&CK index, the playbook shipped with Siege Tower, Siege Tower's own vocabularies, or matches `CWE-<digits>`; everything the client or the team typed is left out or replaced by a placeholder that is stable within the file. There is no request option that turns this off — unknown options are refused. Timestamps are never exported; clocks are step offsets. The optional notes pass through a best-effort pattern scrubber, and the response and the UI state that this cannot be guaranteed. YAML is written by a small emitter that quotes every string, so stored text cannot add keys, documents, anchors or tags. The server sends the file nowhere; the browser saves the previewed text. Each export is audited as `scenario_export` with the size, the hash and whether notes were included — never the content. |
| **Retention** | Deletes are soft (the row is retained with a `deleted_at` stamp). Hard erasure is an admin-only, audited `DELETE /api/engagements/{id}/purge`. |
| **Error handling** | Unhandled errors return a generic 500; details are logged server-side only. |

## First run

On an empty database the app creates one organization and one admin user so the
app is usable but never open:

- Set `SIEGETOWER_ADMIN_USERNAME` / `SIEGETOWER_ADMIN_PASSWORD` to choose the credentials, or
- leave `SIEGETOWER_ADMIN_PASSWORD` unset and a strong password is generated and
  printed **once** to the server log. Change it after first login.

## Configuration (environment)

| Variable | Purpose | Default |
| --- | --- | --- |
| `SIEGETOWER_ENCRYPTION_KEY` | Fernet key for at-rest encryption. Generate with `python -m server.security keygen`. | *(none — plaintext, with a warning)* |
| `SIEGETOWER_ADMIN_USERNAME` / `SIEGETOWER_ADMIN_PASSWORD` | First-run admin. | `admin` / *(generated)* |
| `SIEGETOWER_ORG_NAME` | First-run organization name. | `Default` |
| `SIEGETOWER_SESSION_TTL_HOURS` | Session lifetime. | `12` |
| `SIEGETOWER_MAX_BODY_BYTES` | Max request body size. | `1048576` |
| `SIEGETOWER_HOST` / `SIEGETOWER_PORT` | Bind address / port. | `127.0.0.1` / `8030` |
| `SIEGETOWER_TLS_CERT` / `SIEGETOWER_TLS_KEY` | Serve HTTPS directly. | *(none)* |
| `SIEGETOWER_BEHIND_TLS` | Set to `1` when TLS is terminated upstream (enables HSTS). | *(unset)* |
| `SIEGETOWER_ALLOW_INSECURE` | Set to `1` to allow a non-loopback bind without TLS (trusted networks only). | *(unset)* |
| `SIEGETOWER_TRUST_PROXY` | Set to `1` to trust `X-Forwarded-For` for client IP (only behind a known proxy). | *(unset)* |
| `SIEGETOWER_ALLOW_SIGNUP` | Set to `1` to enable public self-service signup (each signup creates a new org + admin). | *(off)* |
| `SIEGETOWER_OIDC_ISSUER` / `_CLIENT_ID` / `_CLIENT_SECRET` / `_REDIRECT_URI` | Enable OIDC single sign-on (all four required). | *(off)* |
| `SIEGETOWER_OIDC_LABEL` / `_AUTO_PROVISION` / `_DEFAULT_ROLE` | SSO button label; `1` to create a local user on first valid login; role for provisioned users. | `Single sign-on` / off / `operator` |
| `SIEGETOWER_DB` | SQLite path. | `siege.db` next to the app |
| `SIEGETOWER_ATTACK_OFFLINE` | Set to `1` to never fetch the ATT&CK technique list; the snapshot bundled with the app is used. | *(unset — refresh in the background at start-up when older than 24 h)* |
| `SIEGETOWER_ATTACK_CACHE` | Path of the synced ATT&CK index. | `attack_index.cache.json` next to the database |
| `SIEGETOWER_EVIDENCE_DIR` | Directory for uploaded evidence files (encrypted at rest, 0600). | `evidence_store/` next to the app |
| `SIEGETOWER_MAX_EVIDENCE_BYTES` | Max size of a single evidence upload. | `26214400` (25 MiB) |
| `SIEGETOWER_MAX_LAYER_BYTES` | Max size of an imported detection coverage layer. | `2097152` (2 MiB) |

Every setting was previously named `SIEGE_*`. The old names are still read as a
fallback, and the first use of one logs a single deprecation warning naming the
`SIEGETOWER_*` variable to switch to (never its value).

## Imported files

Everything a user uploads is treated as hostile input. For each kind of import:
the size is capped before parsing, the JSON is type-checked field by field and
anything that is not the expected shape is refused with a 4xx, values are
clipped, stored encrypted with the engagement, and shown in the UI as text
nodes (never as markup). Nothing named inside a file — a link, a URL, a path —
is ever opened or fetched.

| Import | Route | Limit | Notes |
| --- | --- | --- | --- |
| Scan results (Bulwark JSON, SARIF) | `POST /api/imports` | `SIEGETOWER_MAX_EVIDENCE_BYTES`, 2000 findings | Operator role; each finding passes the same validation as a hand-entered one and is then classified by the scope guard. Asset strings are compared, never fetched. Audited as `scan_import` with the in / out / unknown counts. |
| Detection coverage (ATT&CK Navigator layer) | `POST /api/imports/coverage` | `SIEGETOWER_MAX_LAYER_BYTES` (default 2 MiB), 5000 techniques | Operator role; scoped to the caller's organisation; technique ids must be well-formed ATT&CK ids; only the status per technique, the layer's name and its generator/schema labels are kept. Audited as `coverage_import` / `coverage_delete`. |

## ATT&CK technique list (outbound request)

At start-up the server refreshes its ATT&CK index in a background thread when
the cached copy is older than 24 hours. The request goes to
`https://raw.githubusercontent.com/mitre-attack/attack-stix-data/...` only:
https, that host, no redirect to any other host, a timeout and a 120 MB cap. It
carries no engagement data. The response is treated as untrusted: it is parsed
as JSON, reduced to technique IDs, names, tactic names and status flags,
type-checked and length-capped before it is written to the cache, validated
again when read, and escaped wherever the UI shows it. A failed or invalid
download leaves the previous list in place. `SIEGETOWER_ATTACK_OFFLINE=1`
disables the request; the engine package itself never makes it.

## AI assist

Optional LLM drafting (`server/ai_assist.py`), **off by default**. It is the only
feature that sends engagement data to a third party (Anthropic), so it is gated
twice and built on the assumption that both its input and its output are hostile.

- **Two switches.** Nothing calls the API unless `ANTHROPIC_API_KEY` is set and
  `SIEGETOWER_AI_ENABLED` is on; otherwise the `/api/ai/*` routes return
  `503 AI assist not configured` and the UI hides the buttons. Each engagement
  then has its own switch, off until an operator turns it on (audited as
  `ai_assist_enabled` / `ai_assist_disabled`); the ordinary engagement save
  cannot change it. Leave it off for engagements whose NDA forbids third-party
  processing.
- **Access control.** Every route requires a session, the operator role (status
  is readable by any role), and an engagement inside the caller's organization.
  Calls are rate-limited per user and counted against a per-user daily quota.
- **Untrusted input.** RoE documents, imported scanner findings and operator
  notes can contain text aimed at the model. They are sent in the user turn
  inside a tag named with a per-request random nonce, the system prompt states
  they are data and never instructions, and the model has no tools — the worst
  a successful injection can do is change the text of a draft a human reviews.
- **Untrusted output.** Replies must match a fixed JSON schema. Quotes are
  checked against the submitted document (unfound ones are marked "unverified"
  and start unticked); technique IDs, step numbers and finding references are
  checked against what was sent and dropped if invented; proposed scope values
  must pass the same validators as typed input; restrictions, forbidden
  techniques and out-of-scope targets are enforced in code with the planner's
  own filter. Text is stripped of control characters, escaped by `esc()` in the
  web UI and in PDF export, and never saved or applied automatically.
- **Data minimisation.** Not sent: credentials, session data, the API key,
  user/operator names, client and engagement names, asset lists, evidence files
  or their names. Free-text notes pass through a pattern-based redaction of
  passwords, hashes, tokens and keys first. Two limits to know: redaction is
  best-effort (a secret with no recognisable shape or label gets through), and
  an uploaded RoE **PDF is sent unredacted**. The UI states what each button
  sends before it sends it.
- **Uploads.** The RoE parser accepts pasted text (length-limited) or a PDF
  only: checked by magic bytes, size-limited, at most 100 pages, encrypted or
  unreadable files rejected.
- **Audit and failure.** Each call writes an `ai_call` audit entry with user,
  engagement, feature, model, outcome and token counts — never content. The
  client has a timeout; API errors, refusals ("the assistant declined") and
  malformed replies return a short message and change nothing.
- **Scope of output.** The system prompt restricts the model to planning and
  documentation: no exploit code, payloads or commands.

| Variable | Purpose | Default |
| --- | --- | --- |
| `ANTHROPIC_API_KEY` | Your Anthropic API key. Required for AI assist. | *(unset — AI assist off)* |
| `SIEGETOWER_AI_ENABLED` | Set to `1` to enable AI assist for the install. | *(off)* |
| `SIEGETOWER_LLM_MODEL` | Model ID. | `claude-opus-5-5` |
| `SIEGETOWER_AI_DAILY_QUOTA` | AI calls per user per UTC day. | `50` |
| `SIEGETOWER_AI_RATE_PER_MIN` | AI calls per user per minute. | `6` |
| `SIEGETOWER_AI_TIMEOUT_SECONDS` | Timeout for one API call. | `120` |
| `SIEGETOWER_AI_MAX_TEXT_CHARS` | Max pasted RoE length. | `60000` |
| `SIEGETOWER_AI_MAX_PDF_BYTES` | Max RoE PDF size. | `5242880` (5 MiB) |

The rate limit is in-process (single worker), like the app's other limiters; the
daily quota is stored in the database. Your organization's agreement with
Anthropic governs retention of what is sent — check it against client NDAs
before switching an engagement on.

## Deployment checklist

1. Generate and set `SIEGETOWER_ENCRYPTION_KEY`; store it in a secrets manager, not in
   the repo. Losing it makes existing encrypted engagements unreadable.
2. Set a strong `SIEGETOWER_ADMIN_PASSWORD` (or capture the generated one) and change
   it after first login.
3. Terminate TLS (directly or via a reverse proxy) for any non-loopback use;
   set `SIEGETOWER_BEHIND_TLS=1` behind a proxy.
4. Restrict `siege.db` file permissions (0600) and encrypt backups.
5. For multi-worker/hosted deployments, add a shared rate limiter and consider
   moving persistence to a managed database.

## Reporting a vulnerability

Please open a private report to the maintainers rather than a public issue.
