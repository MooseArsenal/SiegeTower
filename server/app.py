"""
Siege Tower — standalone FastAPI application.

Wraps the dependency-free planning engine in a small, hardened web service and
serves the planner UI. It exposes ONLY planning and documentation operations —
nothing here executes a command, launches a tool, or connects to a target, and
nothing reads or moves data from a client's systems.

Security posture (see server/security.py, server/db.py, server/auth.py):
  * bearer-token authentication on every /api route except health and login;
  * per-organization tenancy — a caller only ever sees its own org's data;
  * role-based authorization (admin / operator / viewer);
  * validated, size-limited request bodies (no mass assignment);
  * rate limiting, security headers + strict CSP, and audit logging;
  * engagement data encrypted at rest when a key is configured.
"""
from __future__ import annotations

import logging
import sqlite3
import threading
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from fastapi import (
    Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile,
)
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from typing import Annotated, Literal

from pydantic import BaseModel, Field, ValidationError

from . import evidence_store

import dataclasses

from siege_tower import (
    BoxType, EngagementInput, Objective, attack_index, attack_sync, build_plans,
    suggest_followups,
)
from siege_tower.cvss import score_vector
from siege_tower.playbook import DEFAULT_PLAYBOOK
from siege_tower.render import plan_result_to_dict
from siege_tower.schema import Platform, Restriction, Tactic

_PLAYS_BY_ID = {p.technique_id: p for p in DEFAULT_PLAYBOOK}

FINDING_SEVERITIES = {"informational", "low", "medium", "high", "critical"}
FINDING_STATUSES = {"open", "in_remediation", "retest", "fixed",
                    "risk_accepted", "false_positive"}


def _finalize_finding(data: dict) -> dict:
    """Auto-derive CVSS score/severity from a v3.x vector when present and not
    explicitly overridden. Keeps scoring consistent and saves manual effort."""
    vector = data.get("cvss_vector")
    if vector:
        scored = score_vector(vector)
        if scored["score"] is not None:
            if data.get("cvss_score") is None:
                data["cvss_score"] = scored["score"]
            if not data.get("severity"):
                data["severity"] = scored["severity"]
            if not data.get("cvss_version"):
                data["cvss_version"] = scored["version"]
    return data

from . import ai_assist, auth, db, env, sample_engagement
from .bootstrap import build_bootstrap
from .report import build_report, render_markdown
from .security import (
    MIN_PASSWORD_LENGTH,
    BodySizeLimitMiddleware,
    RateLimiter,
    SecurityHeadersMiddleware,
    hash_password,
    verify_password,
)

log = logging.getLogger("siege.app")

_MAX_BODY_BYTES = int(env.get("SIEGETOWER_MAX_BODY_BYTES", str(1_048_576)))
_BEHIND_TLS = env.get("SIEGETOWER_BEHIND_TLS") == "1" or bool(
    env.get("SIEGETOWER_TLS_CERT")
)

_login_limiter = RateLimiter(limit=10, window_seconds=300)      # 10 / 5 min / ip+user
_api_limiter = RateLimiter(limit=600, window_seconds=60)        # 600 / min / ip
_DUMMY_HASH = hash_password("timing-equaliser-" + os.urandom(16).hex())

_RESOLVED_WORKED = {"succeeded", "fell_back", "failed", "blocked"}


def _attack_cache_path() -> Path:
    """The ATT&CK index cache lives next to the database."""
    override = env.get("SIEGETOWER_ATTACK_CACHE")
    if override:
        return Path(override)
    return Path(db._DB_PATH).resolve().parent / "attack_index.cache.json"


def _sync_attack_index(path: Path) -> str:
    """Refresh the ATT&CK index cache, then drop the cached bootstrap payload so
    technique names and the ATT&CK version follow the new index."""
    status = attack_sync.refresh_cache(path)
    if status == "updated":
        _bootstrap.cache_clear()
        _pb_map.cache_clear()
    return status


def _start_attack_sync() -> threading.Thread | None:
    """Point the engine at the disk cache and refresh it in a daemon thread when
    it is older than 24 h. Start-up never waits on the network, and nothing is
    fetched when SIEGETOWER_ATTACK_OFFLINE is set."""
    path = _attack_cache_path()
    attack_index.configure(path)
    if attack_index.is_offline():
        return None
    t = threading.Thread(target=_sync_attack_index, args=(path,),
                         name="attack-sync", daemon=True)
    t.start()
    return t


@asynccontextmanager
async def _lifespan(app: "FastAPI"):
    db.init_db()
    db.purge_expired_sessions()
    _ensure_bootstrap_admin()
    _start_attack_sync()
    _bootstrap()  # warm the cache
    yield


app = FastAPI(title="Siege Tower", version="0.2.0", lifespan=_lifespan)
app.add_middleware(SecurityHeadersMiddleware, hsts=_BEHIND_TLS)
app.add_middleware(
    BodySizeLimitMiddleware, max_bytes=_MAX_BODY_BYTES,
    upload_prefixes=("/api/evidence", "/api/imports", "/api/branding/logo",
                     "/api/ai/roe-parse"),
    upload_max_bytes=evidence_store.MAX_EVIDENCE_BYTES + 1_048_576,  # + multipart overhead
)


@app.middleware("http")
async def _rate_limit(request: Request, call_next):
    if request.url.path.startswith("/api/") and request.url.path != "/api/health":
        if not _api_limiter.check(auth._client_ip(request)):
            return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
    return await call_next(request)


@app.exception_handler(Exception)
async def _unhandled(request: Request, exc: Exception):
    # Never leak internal detail to the client; log it server-side.
    log.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


_WEB_DIR = Path(__file__).resolve().parent.parent / "web"


@lru_cache(maxsize=1)
def _bootstrap() -> dict:
    return build_bootstrap()


@lru_cache(maxsize=1)
def _pb_map() -> dict:
    return {p["technique_id"]: p for p in _bootstrap()["playbook"]}


def _ensure_bootstrap_admin() -> None:
    """On an empty install, create the first org + admin so the app is usable
    but never open. Password comes from SIEGETOWER_ADMIN_PASSWORD, or is generated
    and printed once."""
    if db.count_users() > 0:
        return
    org = db.create_org(env.get("SIEGETOWER_ORG_NAME", "Default"))
    username = env.get("SIEGETOWER_ADMIN_USERNAME", "admin")
    password = env.get("SIEGETOWER_ADMIN_PASSWORD")
    generated = False
    if not password:
        import secrets
        password = secrets.token_urlsafe(18)
        generated = True
    # A generated password has been printed to the console, so it must not
    # stay in use: the first sign-in is held at the change-password screen.
    db.create_user(org["id"], username, password, role="admin", must_change=generated)
    if generated:
        banner = "=" * 72
        print(
            f"\n{banner}\nSIEGE TOWER — first-run admin created\n"
            f"  username: {username}\n  password: {password}\n"
            f"  (you will be asked to change it at first sign-in; set\n"
            f"   SIEGETOWER_ADMIN_PASSWORD to choose your own)\n"
            f"{banner}",
            flush=True,
        )


# ── Request models ───────────────────────────────────────────────

_STR = Field(default=None, max_length=255)
_LONG = Field(default=None, max_length=20000)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=1, max_length=1024)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=1024)


class UserCreateIn(BaseModel):
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=1024)
    role: str = "operator"
    email: str | None = Field(default=None, max_length=320)


class UserUpdateIn(BaseModel):
    role: str | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=MIN_PASSWORD_LENGTH, max_length=1024)


class PlanStep(BaseModel):
    uid: str = Field(max_length=64)
    tid: str = Field(max_length=32)


# Short identifier-like fields (enum keys, timestamps) are rendered by the UI
# and embedded in reports, so they are restricted to a plain character set —
# no markup can be stored in them.
_TOKEN_RE = r"^[A-Za-z0-9_.:+ /-]*$"
_Token = Annotated[str, Field(max_length=64, pattern=_TOKEN_RE)]
# Scope targets (hosts, URLs, CIDRs) are free-form but may not carry markup or
# control characters; ATT&CK technique IDs have one shape.
_Target = Annotated[str, Field(min_length=1, max_length=255, pattern=r"^[^<>\x00-\x1f\x7f]*$")]
_TechId = Annotated[str, Field(max_length=16, pattern=r"^T\d{4}(\.\d{3})?$")]
_AI_DRAFT_FIELDS = ("description", "impact", "remediation")
_OUTCOMES = ("attempted", "succeeded", "fell_back", "failed", "blocked", "skipped", "not_started")


class LogEntry(BaseModel):
    model_config = {"extra": "ignore"}
    outcome: Literal[_OUTCOMES] | None = None
    operator: str | None = Field(default=None, max_length=255)
    notes: str | None = _LONG
    evidence: list[str] = Field(default_factory=list, max_length=200)
    targets: list[str] = Field(default_factory=list, max_length=200)
    startedAt: str | None = Field(default=None, max_length=64, pattern=_TOKEN_RE)
    completedAt: str | None = Field(default=None, max_length=64, pattern=_TOKEN_RE)


class RoeIn(BaseModel):
    objective: str = Field(max_length=64)
    box_type: str = Field(default="black", max_length=16)
    scope_platforms: list[str] = Field(default_factory=list, max_length=32)
    provided_access: list[str] = Field(default_factory=list, max_length=32)
    restrictions: list[str] = Field(default_factory=list, max_length=32)
    forbidden_technique_ids: list[str] = Field(default_factory=list, max_length=200)
    forbidden_tactics: list[str] = Field(default_factory=list, max_length=32)
    time_budget_hours: float | None = Field(default=None, ge=0, le=100000)
    allow_evidence_removal: bool = False
    emulate_adversary: str | None = Field(default=None, max_length=64)
    objective_note: str | None = _LONG
    max_plans: int = Field(default=5, ge=1, le=10)


class FindingIn(BaseModel):
    model_config = {"extra": "ignore"}
    title: str = Field(min_length=1, max_length=300)
    engagement_id: str | None = Field(default=None, max_length=64)
    severity: str | None = Field(default=None, max_length=20)
    cvss_vector: str | None = Field(default=None, max_length=120)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    status: str = Field(default="open", max_length=20)
    affected_assets: list[str] = Field(default_factory=list, max_length=1000)
    description: str | None = _LONG
    impact: str | None = _LONG
    reproduction: str | None = _LONG
    remediation: str | None = _LONG
    references: list[str] = Field(default_factory=list, max_length=200)
    technique_ids: list[str] = Field(default_factory=list, max_length=200)
    cwe: str | None = Field(default=None, max_length=32)
    tags: list[str] = Field(default_factory=list, max_length=100)
    evidence_ids: list[str] = Field(default_factory=list, max_length=500)
    library_id: str | None = Field(default=None, max_length=64)
    # Which narrative fields hold accepted-but-unedited AI drafts (a label only).
    ai_drafted_fields: list[Literal[_AI_DRAFT_FIELDS]] = Field(default_factory=list, max_length=3)


class FindingUpdateIn(BaseModel):
    model_config = {"extra": "ignore"}
    title: str | None = Field(default=None, min_length=1, max_length=300)
    engagement_id: str | None = Field(default=None, max_length=64)
    severity: str | None = Field(default=None, max_length=20)
    cvss_vector: str | None = Field(default=None, max_length=120)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    status: str | None = Field(default=None, max_length=20)
    affected_assets: list[str] | None = Field(default=None, max_length=1000)
    description: str | None = _LONG
    impact: str | None = _LONG
    reproduction: str | None = _LONG
    remediation: str | None = _LONG
    references: list[str] | None = Field(default=None, max_length=200)
    technique_ids: list[str] | None = Field(default=None, max_length=200)
    cwe: str | None = Field(default=None, max_length=32)
    tags: list[str] | None = Field(default=None, max_length=100)
    evidence_ids: list[str] | None = Field(default=None, max_length=500)
    ai_drafted_fields: list[Literal[_AI_DRAFT_FIELDS]] | None = Field(default=None, max_length=3)


class RetestIn(BaseModel):
    status: str = Field(max_length=20)
    note: str | None = _LONG


class ShareCreateIn(BaseModel):
    ttl_days: int = Field(default=14, ge=1, le=365)
    label: str | None = Field(default=None, max_length=120)


class LibraryItemIn(BaseModel):
    """A reusable finding template — no engagement/asset/evidence specifics."""
    model_config = {"extra": "ignore"}
    title: str = Field(min_length=1, max_length=300)
    severity: str | None = Field(default=None, max_length=20)
    cvss_vector: str | None = Field(default=None, max_length=120)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    description: str | None = _LONG
    impact: str | None = _LONG
    remediation: str | None = _LONG
    references: list[str] = Field(default_factory=list, max_length=200)
    technique_ids: list[str] = Field(default_factory=list, max_length=200)
    cwe: str | None = Field(default=None, max_length=32)
    tags: list[str] = Field(default_factory=list, max_length=100)


class LibraryItemUpdateIn(BaseModel):
    model_config = {"extra": "ignore"}
    title: str | None = Field(default=None, min_length=1, max_length=300)
    severity: str | None = Field(default=None, max_length=20)
    cvss_vector: str | None = Field(default=None, max_length=120)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    description: str | None = _LONG
    impact: str | None = _LONG
    remediation: str | None = _LONG
    references: list[str] | None = Field(default=None, max_length=200)
    technique_ids: list[str] | None = Field(default=None, max_length=200)
    cwe: str | None = Field(default=None, max_length=32)
    tags: list[str] | None = Field(default=None, max_length=100)


class FollowupIn(BaseModel):
    failed_technique_id: str = Field(min_length=1, max_length=32)
    objective: str = Field(max_length=64)
    box_type: str = Field(default="black", max_length=16)
    scope_platforms: list[str] = Field(default_factory=list, max_length=32)
    provided_access: list[str] = Field(default_factory=list, max_length=32)
    restrictions: list[str] = Field(default_factory=list, max_length=32)
    forbidden_technique_ids: list[str] = Field(default_factory=list, max_length=200)
    forbidden_tactics: list[str] = Field(default_factory=list, max_length=32)
    allow_evidence_removal: bool = False
    # Technique IDs the team has already completed (succeeded/fell back), used to
    # decide which follow-ups are ready now and still reach the objective.
    succeeded_technique_ids: list[str] = Field(default_factory=list, max_length=1000)


class AiStepNote(BaseModel):
    model_config = {"extra": "ignore"}
    uid: str = Field(max_length=64)
    tid: _TechId
    rationale: str = Field(min_length=1, max_length=2000)


class AiDetectionNote(BaseModel):
    model_config = {"extra": "ignore"}
    technique_id: _TechId
    telemetry: list[Annotated[str, Field(max_length=500)]] = Field(default_factory=list, max_length=12)
    detections: list[Annotated[str, Field(max_length=500)]] = Field(default_factory=list, max_length=12)


class AiPlanNotesIn(BaseModel):
    """AI-drafted plan rationale / detection notes the user chose to keep.
    Stored and rendered as untrusted text, always labelled AI-drafted."""
    model_config = {"extra": "ignore"}
    steps: list[AiStepNote] = Field(default_factory=list, max_length=1000)
    detections: list[AiDetectionNote] = Field(default_factory=list, max_length=1000)
    generated_at: str | None = Field(default=None, max_length=64, pattern=_TOKEN_RE)
    model: str | None = Field(default=None, max_length=100, pattern=_TOKEN_RE)


class EngagementIn(BaseModel):
    model_config = {"extra": "ignore"}
    name: str = Field(min_length=1, max_length=255)
    client: str | None = _STR
    authorization_ref: str | None = _STR
    objective: str = Field(default="", max_length=64, pattern=_TOKEN_RE)
    box_type: str = Field(default="black", max_length=16, pattern=_TOKEN_RE)
    scope_platforms: list[_Token] = Field(default_factory=list, max_length=32)
    restrictions: list[_Token] = Field(default_factory=list, max_length=32)
    in_scope_targets: list[_Target] = Field(default_factory=list, max_length=512)
    out_of_scope: list[_Target] = Field(default_factory=list, max_length=512)
    forbidden_technique_ids: list[_TechId] = Field(default_factory=list, max_length=200)
    roe_notes: str | None = _LONG
    ai_plan_notes: AiPlanNotesIn | None = None
    time_budget_hours: float | None = Field(default=None, ge=0, le=100000)
    plan: list[PlanStep] = Field(default_factory=list, max_length=1000)
    logs: dict[str, LogEntry] = Field(default_factory=dict)
    status: str | None = Field(default=None, max_length=32)


class EngagementUpdateIn(BaseModel):
    """A PUT may carry a full engagement (from the UI) or a partial patch; only
    the fields actually supplied are merged over the stored record."""
    model_config = {"extra": "ignore"}
    name: str | None = Field(default=None, min_length=1, max_length=255)
    client: str | None = _STR
    authorization_ref: str | None = _STR
    objective: str | None = Field(default=None, max_length=64, pattern=_TOKEN_RE)
    box_type: str | None = Field(default=None, max_length=16, pattern=_TOKEN_RE)
    scope_platforms: list[_Token] | None = Field(default=None, max_length=32)
    restrictions: list[_Token] | None = Field(default=None, max_length=32)
    in_scope_targets: list[_Target] | None = Field(default=None, max_length=512)
    out_of_scope: list[_Target] | None = Field(default=None, max_length=512)
    forbidden_technique_ids: list[_TechId] | None = Field(default=None, max_length=200)
    roe_notes: str | None = _LONG
    ai_plan_notes: AiPlanNotesIn | None = None
    time_budget_hours: float | None = Field(default=None, ge=0, le=100000)
    plan: list[PlanStep] | None = Field(default=None, max_length=1000)
    logs: dict[str, LogEntry] | None = None
    status: str | None = Field(default=None, max_length=32)


# ── Health & auth ────────────────────────────────────────────────

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "siege-tower"}


_ALLOW_SIGNUP = env.get("SIEGETOWER_ALLOW_SIGNUP") == "1"


class SignupIn(BaseModel):
    org_name: str = Field(min_length=1, max_length=200)
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=1024)
    email: str | None = Field(default=None, max_length=320)


@app.get("/api/auth/config")
def auth_config():
    """Public: tells the login screen which sign-in options are enabled."""
    from . import sso
    return {"signup_enabled": _ALLOW_SIGNUP,
            "sso_enabled": sso.enabled(), "sso_label": sso.LABEL}


# The one answer sign-up gives, whether or not the username was free. It never
# carries a session: the caller signs in next, which only works for the account
# holder. Saying "taken" (or handing back a token only for a new name) would let
# anyone test which usernames exist.
_SIGNUP_ACCEPTED = {
    "status": "accepted",
    "detail": "If that username was available, the account has been created. "
              "Sign in to continue.",
}


@app.post("/api/auth/signup", status_code=202)
def signup(body: SignupIn, request: Request):
    if not _ALLOW_SIGNUP:
        raise HTTPException(status_code=403, detail="Self-service signup is disabled")
    ip = auth._client_ip(request)
    if not _login_limiter.check(f"signup:{ip}"):
        raise HTTPException(status_code=429, detail="Too many attempts; try again later")
    existing = db.get_user_by_username(body.username)
    if existing:
        # Do the same slow password hash a real sign-up does (and fail the same
        # way on a password the policy rejects), so neither the response nor
        # its timing says the name is taken.
        try:
            hash_password(body.password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        db.audit("signup_username_taken", org_id=existing["org_id"],
                 target_id=existing["id"], ip=ip)
        return _SIGNUP_ACCEPTED
    try:
        org = db.create_org(body.org_name)
        user = db.create_user(org["id"], body.username, body.password,
                              role="admin", email=body.email)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except sqlite3.IntegrityError:
        # Lost a race for the same username: answer exactly as for "taken".
        return _SIGNUP_ACCEPTED
    db.audit("signup", actor_id=user["id"], org_id=org["id"], ip=ip)
    return _SIGNUP_ACCEPTED


@app.post("/api/auth/login")
def login(body: LoginIn, request: Request):
    ip = auth._client_ip(request)
    if not _login_limiter.check(f"{ip}:{body.username}"):
        raise HTTPException(status_code=429, detail="Too many attempts; try again later")
    user = db.get_user_by_username(body.username)
    # Always do the (slow) hash comparison, so response time doesn't reveal
    # whether the username exists or is active.
    pw_ok = verify_password(body.password, user["password_hash"] if user else _DUMMY_HASH)
    ok = bool(user) and user["is_active"] and pw_ok
    if not ok:
        db.audit("login_failed", org_id=(user or {}).get("org_id"),
                 target_id=(user or {}).get("id"), ip=ip, detail=body.username)
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = db.create_session(user["id"])
    db.mark_login(user["id"])
    db.audit("login", actor_id=user["id"], org_id=user["org_id"], ip=ip)
    return {"token": token, "user": _public_user(user)}


@app.post("/api/auth/logout")
def logout(request: Request, user: dict = Depends(auth.current_user)):
    # Revoke the presenting token.
    hdr = request.headers.get("authorization", "")
    if hdr.lower().startswith("bearer "):
        db.revoke_session(hdr[7:].strip())
    db.audit("logout", actor_id=user["id"], org_id=user["org_id"],
             ip=getattr(request.state, "client_ip", None))
    return {"status": "ok"}


@app.get("/api/auth/me")
def me(user: dict = Depends(auth.current_user)):
    return _public_user(user)


@app.post("/api/auth/change-password")
def change_password(body: ChangePasswordIn, request: Request,
                    user: dict = Depends(auth.current_user)):
    full = db.get_user(user["id"])
    if not full or not verify_password(body.current_password, full["password_hash"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    db.set_password(user["id"], body.new_password)
    db.audit("password_change", actor_id=user["id"], org_id=user["org_id"],
             ip=getattr(request.state, "client_ip", None))
    return {"status": "ok"}


@app.get("/api/auth/sso/login")
def sso_login():
    from fastapi.responses import RedirectResponse
    from . import sso
    if not sso.enabled():
        raise HTTPException(status_code=404, detail="SSO is not configured")
    state, nonce, binder = sso.new_state()
    resp = RedirectResponse(sso.authorize_url(state, nonce), status_code=302)
    resp.set_cookie(sso.BINDER_COOKIE, binder, max_age=600, httponly=True,
                    samesite="lax", secure=_BEHIND_TLS, path="/api/auth/sso")
    return resp


@app.get("/api/auth/sso/callback")
def sso_callback(request: Request, code: str | None = None, state: str | None = None,
                 error: str | None = None):
    from fastapi.responses import RedirectResponse
    from . import sso
    if not sso.enabled():
        raise HTTPException(status_code=404, detail="SSO is not configured")
    if error or not code or not state:
        return RedirectResponse("/#sso_error=1", status_code=302)
    binder = request.cookies.get(sso.BINDER_COOKIE)
    nonce = sso.pop_state(state, binder)
    if nonce is None:
        return RedirectResponse("/#sso_error=1", status_code=302)
    try:
        tokens = sso.exchange_code(code)
        claims = sso.verify_id_token(tokens.get("id_token", ""), nonce)
    except Exception:
        log.exception("SSO verification failed")
        return RedirectResponse("/#sso_error=1", status_code=302)

    ident = sso.claims_identity(claims)
    subject = ident.get("subject")
    if not subject:
        return RedirectResponse("/#sso_error=1", status_code=302)
    # Accounts are bound to the IdP's immutable (issuer, sub) — never looked up
    # by username/preferred_username, which users can often edit at the IdP.
    user = db.get_user_by_sso_subject(subject)
    if not user and ident.get("email") and ident.get("email_verified"):
        # One-time link of an account an admin pre-created: only via an email
        # the IdP has verified, only if it matches exactly one unlinked account.
        matches = [u for u in db.find_users_by_email(ident["email"])
                   if not u.get("sso_subject")]
        if len(matches) == 1:
            user = matches[0]
            db.set_sso_subject(user["id"], subject)
            db.audit("sso_link", actor_id=user["id"], org_id=user["org_id"],
                     ip=auth._client_ip(request))
    if not user:
        if not sso.AUTO_PROVISION:
            return RedirectResponse("/#sso_error=noaccount", status_code=302)
        org = db.first_org()
        username = (ident.get("username") or "")[:150]
        # Never merge into an existing account that merely shares the name.
        if not org or not username or db.get_user_by_username(username):
            return RedirectResponse("/#sso_error=noaccount", status_code=302)
        import secrets as _secrets
        user = db.create_user(org["id"], username, _secrets.token_urlsafe(24),
                              role=sso.DEFAULT_ROLE, email=ident.get("email"))
        db.set_sso_subject(user["id"], subject)
    if not user["is_active"]:
        return RedirectResponse("/#sso_error=disabled", status_code=302)
    token = db.create_session(user["id"])
    db.mark_login(user["id"])
    db.audit("sso_login", actor_id=user["id"], org_id=user["org_id"],
             ip=auth._client_ip(request))
    # The fragment carries a short-lived one-time code, not the session token;
    # only the browser holding the binder cookie can redeem it.
    return RedirectResponse(f"/#sso={sso.new_handoff(token, binder)}", status_code=302)


class SsoExchangeIn(BaseModel):
    code: str = Field(min_length=1, max_length=128)


@app.post("/api/auth/sso/exchange")
def sso_exchange(body: SsoExchangeIn, request: Request):
    from . import sso
    token = sso.redeem_handoff(body.code, request.cookies.get(sso.BINDER_COOKIE))
    user = db.resolve_session(token) if token else None
    if not user:
        raise HTTPException(status_code=400, detail="Invalid or expired sign-in code")
    resp = JSONResponse({"token": token, "user": _public_user(user)})
    resp.delete_cookie(sso.BINDER_COOKIE, path="/api/auth/sso")
    return resp


def _public_user(u: dict) -> dict:
    return {"id": u["id"], "username": u["username"], "email": u.get("email"),
            "role": u["role"], "org_id": u["org_id"],
            "is_active": u.get("is_active", True),
            "last_login_at": u.get("last_login_at"),
            "must_change": u.get("must_change_password", False)}


# ── User management (admin) ──────────────────────────────────────

@app.get("/api/users")
def list_users(user: dict = Depends(auth.require_role("admin"))):
    return {"users": [_public_user(u) for u in db.list_users(user["org_id"])]}


@app.post("/api/users", status_code=201)
def create_user(body: UserCreateIn, request: Request,
                user: dict = Depends(auth.require_role("admin"))):
    if body.role not in db.VALID_ROLES:
        raise HTTPException(status_code=400, detail="Invalid role")
    if db.get_user_by_username(body.username):
        raise HTTPException(status_code=409, detail="Username already exists")
    try:
        created = db.create_user(user["org_id"], body.username, body.password,
                                 role=body.role, email=body.email, must_change=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.audit("user_create", actor_id=user["id"], org_id=user["org_id"],
             target_id=created["id"], ip=getattr(request.state, "client_ip", None))
    return _public_user(created)


@app.post("/api/users/{uid}/reset-password")
def reset_user_password(uid: str, request: Request,
                        user: dict = Depends(auth.require_role("admin"))):
    """Reset a user's password to a one-time temp (forces a change on next
    login). The temp is returned once for the admin to hand over."""
    temp = db.admin_reset_password(uid, user["org_id"])
    if temp is None:
        raise HTTPException(status_code=404, detail="User not found")
    db.audit("password_reset", actor_id=user["id"], org_id=user["org_id"],
             target_id=uid, ip=getattr(request.state, "client_ip", None))
    return {"temp_password": temp, "must_change": True}


@app.patch("/api/users/{uid}")
def update_user(uid: str, body: UserUpdateIn, request: Request,
                user: dict = Depends(auth.require_role("admin"))):
    if uid == user["id"] and body.is_active is False:
        raise HTTPException(status_code=400, detail="You cannot deactivate yourself")
    try:
        updated = db.update_user(uid, user["org_id"], role=body.role,
                                 is_active=body.is_active, password=body.password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not updated:
        raise HTTPException(status_code=404, detail="User not found")
    db.audit("user_update", actor_id=user["id"], org_id=user["org_id"],
             target_id=uid, ip=getattr(request.state, "client_ip", None))
    return _public_user(updated)


@app.get("/api/audit")
def audit_log(user: dict = Depends(auth.require_role("admin"))):
    return {"entries": db.list_audit(user["org_id"])}


# ── Report branding (org logo & colours) ─────────────────────────

import re as _re

_HEX_RE = _re.compile(r"^#[0-9A-Fa-f]{6}$")
_MAX_LOGO_BYTES = 262_144  # 256 KiB
_MAX_IMPORT_FINDINGS = 2000


class BrandingIn(BaseModel):
    accent: str | None = Field(default=None, max_length=9)
    company_name: str | None = Field(default=None, max_length=200)
    footer: str | None = Field(default=None, max_length=500)
    confidentiality: str | None = Field(default=None, max_length=60)


def _public_branding(b: dict) -> dict:
    out = {k: b.get(k) for k in ("accent", "company_name", "footer", "confidentiality")}
    out["has_logo"] = bool(b.get("logo_data_uri"))
    return out


@app.get("/api/branding")
def get_branding(user: dict = Depends(auth.current_user)):
    return _public_branding(db.get_branding(user["org_id"]))


@app.put("/api/branding")
def update_branding(body: BrandingIn, request: Request,
                    user: dict = Depends(auth.require_role("admin"))):
    data = body.model_dump(exclude_unset=True)
    if data.get("accent") and not _HEX_RE.match(data["accent"]):
        raise HTTPException(status_code=400, detail="accent must be a #RRGGBB hex colour")
    b = db.set_branding(user["org_id"], data)
    db.audit("branding_update", actor_id=user["id"], org_id=user["org_id"],
             ip=getattr(request.state, "client_ip", None))
    return _public_branding(b)


@app.post("/api/branding/logo", status_code=201)
async def upload_logo(request: Request, file: UploadFile = File(...),
                      user: dict = Depends(auth.require_role("admin"))):
    data = await file.read(_MAX_LOGO_BYTES + 1)
    if len(data) > _MAX_LOGO_BYTES:
        raise HTTPException(status_code=413, detail="Logo too large (max 256 KiB)")
    if not data:
        raise HTTPException(status_code=400, detail="Empty file")
    # Trust the bytes, not the client's Content-Type: raster images only
    # (an SVG can carry script and would be served back from our own origin).
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        ct = "image/png"
    elif data.startswith(b"\xff\xd8\xff"):
        ct = "image/jpeg"
    elif data[:6] in (b"GIF87a", b"GIF89a"):
        ct = "image/gif"
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        ct = "image/webp"
    else:
        raise HTTPException(status_code=400, detail="Logo must be a PNG, JPEG, GIF or WebP image")
    import base64
    uri = f"data:{ct};base64," + base64.b64encode(data).decode("ascii")
    db.set_branding(user["org_id"], {"logo_data_uri": uri})
    db.audit("branding_logo", actor_id=user["id"], org_id=user["org_id"],
             ip=getattr(request.state, "client_ip", None))
    return {"has_logo": True}


@app.delete("/api/branding/logo", status_code=204)
def delete_logo(user: dict = Depends(auth.require_role("admin"))):
    db.set_branding(user["org_id"], {"logo_data_uri": None})
    return Response(status_code=204)


@app.get("/api/branding/logo")
def serve_logo(user: dict = Depends(auth.current_user)):
    uri = db.get_branding(user["org_id"]).get("logo_data_uri")
    m = _re.match(r"data:([^;]+);base64,(.*)", uri or "", _re.S)
    if not m:
        raise HTTPException(status_code=404, detail="No logo set")
    import base64
    return Response(content=base64.b64decode(m.group(2)), media_type=m.group(1),
                    headers={"Cache-Control": "private, max-age=300"})


# ── Planning (auth required) ─────────────────────────────────────

@app.get("/api/bootstrap")
def bootstrap(user: dict = Depends(auth.current_user)):
    return _bootstrap()


def _coerce_list(values, enum_cls):
    out = []
    for v in values or []:
        try:
            out.append(enum_cls(v))
        except ValueError:
            pass
    return out


@app.post("/api/plan")
def plan(roe: RoeIn, user: dict = Depends(auth.current_user)):
    """Rank plans for a Rules-of-Engagement payload (a pure computation)."""
    try:
        objective = Objective(roe.objective)
        box_type = BoxType(roe.box_type)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid ROE: {exc}")
    inp = EngagementInput(
        objective=objective, box_type=box_type,
        scope_platforms=_coerce_list(roe.scope_platforms, Platform),
        provided_access=list(roe.provided_access),
        restrictions=_coerce_list(roe.restrictions, Restriction),
        forbidden_technique_ids=list(roe.forbidden_technique_ids),
        forbidden_tactics=_coerce_list(roe.forbidden_tactics, Tactic),
        time_budget_hours=roe.time_budget_hours,
        allow_evidence_removal=roe.allow_evidence_removal,
        emulate_adversary=roe.emulate_adversary,
        objective_note=roe.objective_note,
    )
    return plan_result_to_dict(build_plans(inp))


@app.post("/api/followups")
def followups(body: FollowupIn, user: dict = Depends(auth.current_user)):
    """Given a step that failed, suggest ranked alternative techniques that
    reach the same goal and keep a path to the objective open.

    A pure computation over the playbook and the ROE — nothing is contacted."""
    try:
        objective = Objective(body.objective)
        box_type = BoxType(body.box_type)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid ROE: {exc}")
    inp = EngagementInput(
        objective=objective, box_type=box_type,
        scope_platforms=_coerce_list(body.scope_platforms, Platform),
        provided_access=list(body.provided_access),
        restrictions=_coerce_list(body.restrictions, Restriction),
        forbidden_technique_ids=list(body.forbidden_technique_ids),
        forbidden_tactics=_coerce_list(body.forbidden_tactics, Tactic),
        allow_evidence_removal=body.allow_evidence_removal,
    )
    achieved: set[str] = set()
    for tid in body.succeeded_technique_ids:
        p = _PLAYS_BY_ID.get(tid)
        if p:
            achieved.update(p.provides)
    suggestions = suggest_followups(body.failed_technique_id, inp, achieved=achieved)
    return {
        "failed_technique_id": body.failed_technique_id,
        "suggestions": [dataclasses.asdict(s) for s in suggestions],
    }


# ── Engagements (auth + tenancy + roles) ─────────────────────────

def _progress(eng: dict) -> dict:
    plan = eng.get("plan", [])
    logs = eng.get("logs", {})
    worked = sum(1 for s in plan
                 if (logs.get(s.get("uid"), {}) or {}).get("outcome") in _RESOLVED_WORKED)
    total = len(plan)
    return {"steps": total, "worked": worked,
            "pct": round(100.0 * worked / total) if total else 0}


def _prune_plan_notes(notes: dict | None, plan: list) -> dict | None:
    """Drop kept AI plan notes that no longer match a step / technique of the
    plan (technique IDs are only ever shown against the plan's own)."""
    if not notes:
        return None
    slots = {(s.get("uid"), s.get("tid")) for s in plan if isinstance(s, dict)}
    tids = {tid for _, tid in slots if tid in _PLAYS_BY_ID}
    steps = [s for s in notes.get("steps") or []
             if s.get("tid") in tids and (s.get("uid"), s.get("tid")) in slots]
    dets = [d for d in notes.get("detections") or [] if d.get("technique_id") in tids]
    if not steps and not dets:
        return None
    return {**notes, "steps": steps, "detections": dets}


@app.get("/api/sample-engagement")
def sample_engagement_doc(user: dict = Depends(auth.current_user)):
    """A made-up finished engagement to look at. Never stored: see
    server/sample_engagement.py."""
    return sample_engagement.build()


@app.get("/api/engagements")
def list_engagements(user: dict = Depends(auth.current_user)):
    out = []
    for e in db.list_engagements(user["org_id"]):
        out.append({
            "id": e.get("id"), "name": e.get("name"), "client": e.get("client"),
            "objective": e.get("objective"), "box_type": e.get("box_type"),
            "status": e.get("status"), "updated_at": e.get("updated_at"),
            "progress": _progress(e),
        })
    return {"engagements": out}


@app.post("/api/engagements", status_code=201)
def create_engagement(body: EngagementIn, request: Request,
                      user: dict = Depends(auth.require_role("operator"))):
    data = body.model_dump()
    data["ai_plan_notes"] = _prune_plan_notes(data.get("ai_plan_notes"), data.get("plan") or [])
    eng = db.create_engagement(user["org_id"], user["id"], data)
    db.audit("engagement_create", actor_id=user["id"], org_id=user["org_id"],
             target_id=eng["id"], ip=getattr(request.state, "client_ip", None))
    return eng


@app.get("/api/engagements/{eid}")
def get_engagement(eid: str, user: dict = Depends(auth.current_user)):
    e = db.get_engagement(eid, user["org_id"])
    if not e:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return e


@app.put("/api/engagements/{eid}")
def update_engagement(eid: str, body: EngagementUpdateIn, request: Request,
                      user: dict = Depends(auth.require_role("operator"))):
    data = body.model_dump(exclude_unset=True)
    if "plan" in data or "ai_plan_notes" in data:
        # Kept AI notes must always line up with the plan as saved.
        existing = db.get_engagement(eid, user["org_id"])
        if not existing:
            raise HTTPException(status_code=404, detail="Engagement not found")
        plan = data["plan"] if data.get("plan") is not None else existing.get("plan") or []
        notes = data["ai_plan_notes"] if "ai_plan_notes" in data else existing.get("ai_plan_notes")
        data["ai_plan_notes"] = _prune_plan_notes(notes, plan)
    e = db.update_engagement(eid, user["org_id"], data)
    if not e:
        raise HTTPException(status_code=404, detail="Engagement not found")
    db.audit("engagement_update", actor_id=user["id"], org_id=user["org_id"],
             target_id=eid, ip=getattr(request.state, "client_ip", None))
    return e


@app.delete("/api/engagements/{eid}", status_code=204)
def delete_engagement(eid: str, request: Request,
                      user: dict = Depends(auth.require_role("operator"))):
    if not db.delete_engagement(eid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Engagement not found")
    db.audit("engagement_delete", actor_id=user["id"], org_id=user["org_id"],
             target_id=eid, ip=getattr(request.state, "client_ip", None))
    return Response(status_code=204)


@app.delete("/api/engagements/{eid}/purge", status_code=204)
def purge_engagement(eid: str, request: Request,
                     user: dict = Depends(auth.require_role("admin"))):
    """Hard delete (admin only) — irreversible, for right-to-erasure requests."""
    evidence_ids = db.evidence_ids_for_engagement(eid, user["org_id"])
    if not db.purge_engagement(eid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Engagement not found")
    for evid in evidence_ids:  # erase the stored bytes, not just the rows
        evidence_store.remove(user["org_id"], evid)
    db.audit("engagement_purge", actor_id=user["id"], org_id=user["org_id"],
             target_id=eid, ip=getattr(request.state, "client_ip", None))
    return Response(status_code=204)


def _attachment(name: str | None, ext: str) -> dict:
    """A Content-Disposition header that is safe for any engagement name:
    an ASCII fallback plus an RFC 5987 UTF-8 form (no CR/LF/quote injection,
    no crash on non-Latin-1 names)."""
    from urllib.parse import quote
    base = "".join(ch for ch in (name or "") if ch.isprintable() and ch not in '"\\/;')[:120].strip()
    base = base or "engagement"
    ascii_name = base.encode("ascii", "ignore").decode("ascii").strip() or "engagement"
    return {"Content-Disposition":
            f'attachment; filename="{ascii_name}{ext}"; filename*=UTF-8\'\'{quote(base + ext)}'}


# What a public share link exposes: the client-facing fields only — no internal
# status history (usernames, retest notes), tags, ids, operators or step notes.
_SHARE_FINDING_FIELDS = (
    "title", "severity", "status", "cvss_score", "cvss_vector", "cwe",
    "affected_assets", "description", "impact", "reproduction", "remediation",
    "technique_ids", "references", "evidence",
)
_SHARE_STEP_FIELDS = ("index", "name", "technique_id", "tactic", "outcome")


def _public_projection(rep: dict) -> dict:
    out = dict(rep)
    out["findings"] = [{k: f.get(k) for k in _SHARE_FINDING_FIELDS if k in f}
                       for f in rep.get("findings", [])]
    out["steps"] = [{k: s.get(k) for k in _SHARE_STEP_FIELDS if k in s}
                    for s in rep.get("steps", [])]
    if isinstance(rep.get("summary"), dict):
        out["summary"] = {k: v for k, v in rep["summary"].items() if k != "operators"}
    out.pop("ai_plan_notes", None)
    if isinstance(rep.get("roe"), dict):
        out["roe"] = {k: v for k, v in rep["roe"].items() if k != "roe_notes"}
    return out


from . import scope as _scope


def _usable_findings(eid: str, org_id: str, engagement: dict) -> list[dict]:
    """The engagement's findings that may feed plans and exports: everything
    except findings on out-of-scope assets nobody has decided to include."""
    return _scope.partition(db.list_findings(org_id, engagement_id=eid), engagement)[0]


def _with_scope(findings: list[dict], org_id: str) -> list[dict]:
    """Attach each finding's scope picture (against its own engagement)."""
    engagements: dict[str, dict | None] = {}
    rules: dict[str, tuple] = {}
    out = []
    for f in findings:
        eid = f.get("engagement_id")
        if eid and eid not in engagements:
            engagements[eid] = db.get_engagement(eid, org_id)
            if engagements[eid]:
                rules[eid] = _scope.rules_for(engagements[eid])
        eng = engagements.get(eid) if eid else None
        out.append({**f, "scope": _scope.classify_finding(f, eng, rules[eid])} if eng else f)
    return out


def _assemble_report(eid: str, org_id: str) -> dict:
    e = db.get_engagement(eid, org_id)
    if not e:
        raise HTTPException(status_code=404, detail="Engagement not found")
    rep = build_report(e, _pb_map())
    # Attach findings (with resolved evidence metadata) and org branding.
    # Findings on out-of-scope assets stay out unless a decision included them.
    findings, scope_summary = _scope.partition(db.list_findings(org_id, engagement_id=eid), e)
    rep["scope"] = {**scope_summary, "notes": _scope.notes(scope_summary)}
    for f in findings:
        ev = []
        for evid in (f.get("evidence_ids") or []):
            meta = db.get_evidence(evid, org_id)
            if meta:
                ev.append({"filename": meta["filename"], "sha256": meta["sha256"],
                           "size": meta["size"]})
        f["evidence"] = ev
    rep["findings"] = findings
    org = db.get_org(org_id)
    rep["org_name"] = org["name"] if org else None
    rep["branding"] = db.get_branding(org_id)
    return rep


@app.get("/api/engagements/{eid}/report")
def engagement_report(eid: str, format: str = "json",
                      user: dict = Depends(auth.current_user)):
    rep = _assemble_report(eid, user["org_id"])
    name = (rep["engagement"].get("name") or "engagement").replace('"', "").replace("\n", "")

    if format == "markdown":
        return Response(content=render_markdown(rep), media_type="text/markdown")
    if format == "docx":
        from . import report_export
        data = report_export.to_docx(rep)
        return Response(
            content=data,
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers=_attachment(name, ".docx"),
        )
    if format == "pdf":
        from . import report_export
        data = report_export.to_pdf(rep)
        return Response(content=data, media_type="application/pdf",
                        headers=_attachment(name, ".pdf"))
    if format != "json":
        raise HTTPException(status_code=400, detail="Unsupported format")
    return rep


@app.get("/api/engagements/{eid}/engagement-report")
def engagement_report_export(eid: str, format: str = "html",
                             user: dict = Depends(auth.current_user)):
    """The client-ready engagement report: rules of engagement, plan, the
    engagement log as a timeline, findings, an ATT&CK summary and — when
    coverage was imported — the detection picture. HTML, PDF or JSON."""
    from . import coverage, engagement_report
    if format not in ("html", "pdf", "json"):
        raise HTTPException(status_code=400, detail="Unsupported format")
    rep = _assemble_report(eid, user["org_id"])
    e = db.get_engagement(eid, user["org_id"])
    cov = coverage.view(db.get_coverage(eid, user["org_id"]), e.get("plan") or [], _PLAYS_BY_ID)
    ctx = engagement_report.build_context(rep, e, db.list_log(eid, user["org_id"]), cov, _pb_map())
    name = e.get("name")
    if format == "json":
        return engagement_report.public_json(ctx)
    if format == "pdf":
        return Response(content=engagement_report.to_pdf(ctx), media_type="application/pdf",
                        headers=_attachment(name, ".engagement-report.pdf"))
    # Always a download, never rendered from this origin; the document carries
    # the same policy in a <meta> tag for when it is opened from disk.
    return Response(
        content=engagement_report.to_html(ctx), media_type="text/html; charset=utf-8",
        headers={**_attachment(name, ".engagement-report.html"),
                 "Content-Security-Policy": engagement_report.CSP + "; sandbox",
                 "X-Content-Type-Options": "nosniff"})


@app.get("/api/engagements/{eid}/navigator")
def navigator_layer(eid: str, user: dict = Depends(auth.current_user)):
    """Export the engagement as a MITRE ATT&CK Navigator layer (JSON)."""
    from . import navigator
    e = db.get_engagement(eid, user["org_id"])
    if not e:
        raise HTTPException(status_code=404, detail="Engagement not found")
    findings = _usable_findings(eid, user["org_id"], e)
    layer = navigator.build_layer(e, _PLAYS_BY_ID, findings,
                                  log_entries=db.list_log(eid, user["org_id"]))
    import json as _json
    name = (e.get("name") or "engagement").replace('"', "").replace("\n", "")
    return Response(
        content=_json.dumps(layer, indent=2),
        media_type="application/json",
        headers=_attachment(name, ".navigator.json"),
    )


# ── Engagement log (append-only; see server/engagement_log.py) ───

from . import engagement_log as _englog


class EngagementLogIn(BaseModel):
    """One log entry. The timestamp and the operator are never accepted from
    the client (unknown fields are refused, not ignored): the server stamps the
    time and records the signed-in user."""
    model_config = {"extra": "forbid"}
    step_uid: str = Field(min_length=1, max_length=64)
    outcome: Literal[_englog.OUTCOMES]
    target: str | None = Field(default=None, max_length=255, pattern=r"^[^<>\x00-\x1f\x7f]*$")
    notes: str | None = _LONG
    # A reference to evidence held elsewhere (file name, ticket id) — text only.
    evidence_ref: str | None = Field(default=None, max_length=255, pattern=r"^[^<>\x00-\x1f\x7f]*$")
    evidence_sha256: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    # The id of an earlier entry for the same step that this one corrects.
    supersedes: str | None = Field(default=None, min_length=1, max_length=64)


@app.get("/api/engagements/{eid}/log")
def list_engagement_log(eid: str, user: dict = Depends(auth.current_user)):
    """The engagement's log in the order it was written, superseded entries
    included and marked, plus the entry that currently stands for each step."""
    e = db.get_engagement(eid, user["org_id"])
    if not e:
        raise HTTPException(status_code=404, detail="Engagement not found")
    entries = db.list_log(eid, user["org_id"])
    current = _englog.for_plan(entries, e.get("plan") or [])
    return {"engagement_id": eid, "entries": entries,
            "current": {uid: en["id"] for uid, en in current.items()}}


@app.post("/api/engagements/{eid}/log", status_code=201)
def append_engagement_log(eid: str, body: EngagementLogIn, request: Request,
                          user: dict = Depends(auth.require_role("operator"))):
    """Append one entry. Entries are never edited or deleted: to correct one,
    append a new entry naming it in ``supersedes``."""
    e = db.get_engagement(eid, user["org_id"])
    if not e:
        raise HTTPException(status_code=404, detail="Engagement not found")
    step = next((s for s in e.get("plan") or [] if s.get("uid") == body.step_uid), None)
    if not step:
        raise HTTPException(status_code=400,
                            detail="That step is not in the saved plan; save the plan first")
    if body.evidence_sha256 and not (body.evidence_ref or "").strip():
        raise HTTPException(status_code=400,
                            detail="A SHA-256 needs an evidence reference to go with it")
    if db.count_log(eid, user["org_id"]) >= _englog.MAX_ENTRIES:
        raise HTTPException(status_code=413,
                            detail=f"This engagement's log is full ({_englog.MAX_ENTRIES} entries)")
    data = {
        "technique_id": step.get("tid"),
        "operator": user["username"],
        "target": (body.target or "").strip() or None,
        "outcome": body.outcome,
        "notes": (body.notes or "").strip() or None,
        "evidence_ref": (body.evidence_ref or "").strip() or None,
        "evidence_sha256": body.evidence_sha256.lower() if body.evidence_sha256 else None,
    }
    try:
        lid = db.append_log(user["org_id"], eid, user["id"], body.step_uid, data,
                            supersedes=body.supersedes)
    except db.LogConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    db.audit("engagement_log_append", actor_id=user["id"], org_id=user["org_id"],
             target_id=eid, ip=getattr(request.state, "client_ip", None),
             detail=f"entry={lid} step={body.step_uid} outcome={body.outcome}"
                    + (f" supersedes={body.supersedes}" if body.supersedes else ""))
    return next(en for en in db.list_log(eid, user["org_id"]) if en["id"] == lid)


# ── Exercise scenario hand-off (see server/scenario_export.py) ───

class ScenarioExportIn(BaseModel):
    model_config = {"extra": "forbid"}
    # Free-text operator notes are left out unless this is set; when it is,
    # they are pattern-scrubbed, which cannot be guaranteed to catch everything.
    include_notes: bool = False


@app.post("/api/engagements/{eid}/scenario-export")
def scenario_export_route(eid: str, body: ScenarioExportIn, request: Request,
                          user: dict = Depends(auth.require_role("operator"))):
    """Build the Gauntlet scenario for a plan, scrubbed of client and operator
    detail, and return its exact text for preview and download. Nothing is
    sent anywhere by the server; the caller saves the text as a file."""
    from . import scenario_export
    e = db.get_engagement(eid, user["org_id"])
    if not e:
        raise HTTPException(status_code=404, detail="Engagement not found")
    identities = {}
    if body.include_notes:
        org = db.get_org(user["org_id"]) or {}
        members = db.list_users(user["org_id"])
        identities = {
            "org_names": [org.get("name"), db.get_branding(user["org_id"]).get("company_name")],
            "usernames": [u["username"] for u in members],
            "emails": [u["email"] for u in members if u.get("email")],
        }
    try:
        out = scenario_export.build(
            e, db.list_log(eid, user["org_id"]), _usable_findings(eid, user["org_id"], e),
            _PLAYS_BY_ID, include_notes=body.include_notes, identities=identities)
    except scenario_export.ScenarioError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.detail)
    db.audit("scenario_export", actor_id=user["id"], org_id=user["org_id"], target_id=eid,
             ip=getattr(request.state, "client_ip", None),
             detail=(f"format={out['format']} include_notes={int(body.include_notes)} "
                     f"bytes={out['bytes']} sha256={out['sha256'][:16]}"))
    return out


# ── Shareable report links (client portal) ───────────────────────

@app.post("/api/engagements/{eid}/shares", status_code=201)
def create_share(eid: str, body: ShareCreateIn, request: Request,
                 user: dict = Depends(auth.require_role("operator"))):
    if not db.get_engagement(eid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Engagement not found")
    token, share = db.create_share(user["org_id"], eid, user["id"],
                                   body.ttl_days, body.label)
    db.audit("share_create", actor_id=user["id"], org_id=user["org_id"],
             target_id=eid, ip=getattr(request.state, "client_ip", None))
    return {"token": token, "url": f"/share.html#{token}", **share}


@app.get("/api/engagements/{eid}/shares")
def list_shares(eid: str, user: dict = Depends(auth.current_user)):
    if not db.get_engagement(eid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Engagement not found")
    return {"shares": db.list_shares(eid, user["org_id"])}


@app.delete("/api/shares/{sid}", status_code=204)
def revoke_share(sid: str, request: Request,
                 user: dict = Depends(auth.require_role("operator"))):
    if not db.revoke_share(sid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Share not found")
    db.audit("share_revoke", actor_id=user["id"], org_id=user["org_id"],
             target_id=sid, ip=getattr(request.state, "client_ip", None))
    return Response(status_code=204)


# Public, unauthenticated — a client opens the shared read-only report.
@app.get("/api/share/{token}")
def public_share(token: str):
    s = db.resolve_share(token)
    if not s:
        raise HTTPException(status_code=404, detail="This link is invalid or has expired")
    rep = _public_projection(_assemble_report(s["engagement_id"], s["org_id"]))
    rep["shared"] = True
    return rep


@app.get("/api/share/{token}/download")
def public_share_download(token: str, format: str = "pdf"):
    s = db.resolve_share(token)
    if not s:
        raise HTTPException(status_code=404, detail="This link is invalid or has expired")
    # Same reduced view as the share page: the files must not carry more than it does.
    rep = _public_projection(_assemble_report(s["engagement_id"], s["org_id"]))
    name = (rep["engagement"].get("name") or "engagement").replace('"', "").replace("\n", "")
    if format == "markdown":
        return Response(content=render_markdown(rep), media_type="text/markdown")
    if format == "docx":
        from . import report_export
        return Response(
            content=report_export.to_docx(rep),
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers=_attachment(name, ".docx"))
    if format == "pdf":
        from . import report_export
        return Response(content=report_export.to_pdf(rep), media_type="application/pdf",
                        headers=_attachment(name, ".pdf"))
    raise HTTPException(status_code=400, detail="Unsupported format")


_OPEN_STATUSES = {"open", "in_remediation", "retest"}
_RESOLVED_STATUSES = {"fixed", "risk_accepted", "false_positive"}


@app.get("/api/engagements/{eid}/remediation")
def remediation_summary(eid: str, user: dict = Depends(auth.current_user)):
    """Remediation/retest posture for an engagement: counts by status and
    severity, and the findings still needing a retest."""
    if not db.get_engagement(eid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Engagement not found")
    findings = db.list_findings(user["org_id"], engagement_id=eid)
    by_status: dict[str, int] = {}
    open_by_severity: dict[str, int] = {}
    needing_retest = []
    for f in findings:
        st = f.get("status") or "open"
        by_status[st] = by_status.get(st, 0) + 1
        if st in _OPEN_STATUSES:
            sev = f.get("severity") or "informational"
            open_by_severity[sev] = open_by_severity.get(sev, 0) + 1
            needing_retest.append({
                "id": f.get("id"), "title": f.get("title"),
                "severity": f.get("severity"), "status": st,
                "cvss_score": f.get("cvss_score"),
            })
    total = len(findings)
    resolved = sum(v for k, v in by_status.items() if k in _RESOLVED_STATUSES)
    return {
        "engagement_id": eid,
        "total_findings": total,
        "resolved": resolved,
        "open": total - resolved,
        "remediation_pct": round(100.0 * resolved / total, 1) if total else 0.0,
        "by_status": by_status,
        "open_by_severity": open_by_severity,
        "needing_retest": needing_retest,
    }


# ── CVSS helper ──────────────────────────────────────────────────

@app.get("/api/cvss")
def cvss(vector: str, user: dict = Depends(auth.current_user)):
    """Score a CVSS vector (v3.x computed; v4.0 recognized, score manual)."""
    return score_vector(vector)


# ── Engagement templates (reusable ROE presets) ─────────────────

class TemplateIn(BaseModel):
    model_config = {"extra": "ignore"}
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=1000)
    objective: str = Field(default="", max_length=64)
    box_type: str = Field(default="black", max_length=16)
    scope_platforms: list[str] = Field(default_factory=list, max_length=32)
    restrictions: list[str] = Field(default_factory=list, max_length=32)
    forbidden_technique_ids: list[str] = Field(default_factory=list, max_length=200)
    forbidden_tactics: list[str] = Field(default_factory=list, max_length=32)
    provided_access: list[str] = Field(default_factory=list, max_length=32)
    time_budget_hours: float | None = Field(default=None, ge=0, le=100000)
    emulate_adversary: str | None = Field(default=None, max_length=64)
    objective_note: str | None = _LONG


@app.get("/api/engagement-templates")
def list_templates(user: dict = Depends(auth.current_user)):
    from .templates_builtin import BUILTIN_TEMPLATES
    return {"templates": list(BUILTIN_TEMPLATES) + db.list_templates(user["org_id"])}


@app.post("/api/engagement-templates", status_code=201)
def create_template(body: TemplateIn, request: Request,
                    user: dict = Depends(auth.require_role("operator"))):
    t = db.create_template(user["org_id"], user["id"], body.model_dump())
    db.audit("template_create", actor_id=user["id"], org_id=user["org_id"],
             target_id=t["id"], ip=getattr(request.state, "client_ip", None))
    return t


@app.put("/api/engagement-templates/{tid}")
def update_template(tid: str, body: TemplateIn, request: Request,
                    user: dict = Depends(auth.require_role("operator"))):
    if tid.startswith("builtin:"):
        raise HTTPException(status_code=400, detail="Built-in templates cannot be edited")
    t = db.update_template(tid, user["org_id"], body.model_dump())
    if not t:
        raise HTTPException(status_code=404, detail="Template not found")
    db.audit("template_update", actor_id=user["id"], org_id=user["org_id"],
             target_id=tid, ip=getattr(request.state, "client_ip", None))
    return t


@app.delete("/api/engagement-templates/{tid}", status_code=204)
def delete_template(tid: str, request: Request,
                    user: dict = Depends(auth.require_role("operator"))):
    if tid.startswith("builtin:"):
        raise HTTPException(status_code=400, detail="Built-in templates cannot be deleted")
    if not db.delete_template(tid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Template not found")
    db.audit("template_delete", actor_id=user["id"], org_id=user["org_id"],
             target_id=tid, ip=getattr(request.state, "client_ip", None))
    return Response(status_code=204)


# ── Findings (auth + tenancy + roles) ────────────────────────────

def _validate_finding_enums(severity: str | None, status: str | None) -> None:
    if severity and severity not in FINDING_SEVERITIES:
        raise HTTPException(status_code=400, detail=f"Invalid severity: {severity}")
    if status and status not in FINDING_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid status: {status}")


@app.get("/api/findings")
def list_findings(engagement_id: str | None = None,
                  user: dict = Depends(auth.current_user)):
    return {"findings": _with_scope(db.list_findings(user["org_id"], engagement_id),
                                    user["org_id"])}


@app.post("/api/findings", status_code=201)
def create_finding(body: FindingIn, request: Request,
                   user: dict = Depends(auth.require_role("operator"))):
    _validate_finding_enums(body.severity, body.status)
    data = _finalize_finding(body.model_dump())
    data["ai_drafted_fields"] = sorted(k for k in set(data.get("ai_drafted_fields") or [])
                                       if data.get(k))
    eid = data.pop("engagement_id", None)
    if eid and not db.get_engagement(eid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Engagement not found")
    f = db.create_finding(user["org_id"], user["id"], eid, data)
    db.audit("finding_create", actor_id=user["id"], org_id=user["org_id"],
             target_id=f["id"], ip=getattr(request.state, "client_ip", None))
    return f


@app.get("/api/findings/{fid}")
def get_finding(fid: str, user: dict = Depends(auth.current_user)):
    f = db.get_finding(fid, user["org_id"])
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    return _with_scope([f], user["org_id"])[0]


def _history_entry(status: str, user: dict, note: str | None) -> dict:
    return {"status": status, "at": datetime.now(timezone.utc).isoformat(),
            "by": user.get("username"), "note": note}


@app.put("/api/findings/{fid}")
def update_finding(fid: str, body: FindingUpdateIn, request: Request,
                   user: dict = Depends(auth.require_role("operator"))):
    _validate_finding_enums(body.severity, body.status)
    existing = db.get_finding(fid, user["org_id"])
    if not existing:
        raise HTTPException(status_code=404, detail="Finding not found")
    data = _finalize_finding(body.model_dump(exclude_unset=True))
    if "engagement_id" in data and data["engagement_id"] \
            and not db.get_engagement(data["engagement_id"], user["org_id"]):
        raise HTTPException(status_code=404, detail="Engagement not found")
    # "AI-drafted" label: set only for a field whose accepted draft arrives in
    # this same save; cleared as soon as a later save changes that field.
    declared = set(data.pop("ai_drafted_fields", None) or [])
    labelled = set(existing.get("ai_drafted_fields") or [])
    for k in _AI_DRAFT_FIELDS:
        if k in declared and data.get(k):
            labelled.add(k)
        elif k in data and data[k] != existing.get(k):
            labelled.discard(k)
    if labelled != set(existing.get("ai_drafted_fields") or []):
        data["ai_drafted_fields"] = sorted(labelled)
    # Record a status transition in the finding's history (remediation trail).
    if "status" in data and data["status"] != existing.get("status"):
        history = list(existing.get("status_history") or [])
        history.append(_history_entry(data["status"], user, None))
        data["status_history"] = history
    f = db.update_finding(fid, user["org_id"], data)
    db.audit("finding_update", actor_id=user["id"], org_id=user["org_id"],
             target_id=fid, ip=getattr(request.state, "client_ip", None))
    return f


@app.post("/api/findings/{fid}/retest")
def retest_finding(fid: str, body: RetestIn, request: Request,
                   user: dict = Depends(auth.require_role("operator"))):
    """Record a retest outcome: set the finding's status and append a dated,
    attributed entry (with an optional note) to its remediation history."""
    _validate_finding_enums(None, body.status)
    existing = db.get_finding(fid, user["org_id"])
    if not existing:
        raise HTTPException(status_code=404, detail="Finding not found")
    history = list(existing.get("status_history") or [])
    history.append(_history_entry(body.status, user, body.note))
    f = db.update_finding(fid, user["org_id"],
                          {"status": body.status, "status_history": history})
    db.audit("finding_retest", actor_id=user["id"], org_id=user["org_id"],
             target_id=fid, ip=getattr(request.state, "client_ip", None),
             detail=body.status)
    return f


class ScopeDecisionIn(BaseModel):
    model_config = {"extra": "forbid"}
    include: bool
    reason: str = Field(min_length=3, max_length=500)


@app.post("/api/findings/{fid}/scope-decision")
def finding_scope_decision(fid: str, body: ScopeDecisionIn, request: Request,
                           user: dict = Depends(auth.require_role("operator"))):
    """Record an explicit choice to include (or stop including) a finding whose
    asset is out of scope. Without one, such a finding is held back from plans,
    reports and exports. The choice names who made it, when and why, and is
    written to the audit log."""
    f = db.get_finding(fid, user["org_id"])
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    eng = db.get_engagement(f.get("engagement_id") or "", user["org_id"])
    if not eng:
        raise HTTPException(status_code=400, detail="The finding is not attached to an engagement")
    current = _scope.classify_finding(f, eng)
    if current["status"] != _scope.OUT:
        raise HTTPException(status_code=409,
                            detail="This finding is not out of scope; there is nothing to decide")
    decision = {
        "include": body.include, "reason": body.reason.strip(),
        "by": user["username"], "at": datetime.now(timezone.utc).isoformat(),
        "assets": sorted(a["asset"] for a in current["assets"] if a["status"] == _scope.OUT),
    }
    history = list(f.get("scope_history") or [])[-49:] + [decision]
    saved = db.update_finding(fid, user["org_id"],
                              {"scope_decision": decision, "scope_history": history})
    db.audit("finding_scope_include" if body.include else "finding_scope_exclude",
             actor_id=user["id"], org_id=user["org_id"], target_id=fid,
             ip=getattr(request.state, "client_ip", None),
             detail=f"engagement={eng['id']} out_of_scope_assets={len(decision['assets'])}")
    return _with_scope([saved], user["org_id"])[0]


@app.get("/api/findings/{fid}/history")
def finding_history(fid: str, user: dict = Depends(auth.current_user)):
    f = db.get_finding(fid, user["org_id"])
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"status": f.get("status"), "history": f.get("status_history") or []}


@app.delete("/api/findings/{fid}", status_code=204)
def delete_finding(fid: str, request: Request,
                   user: dict = Depends(auth.require_role("operator"))):
    if not db.delete_finding(fid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Finding not found")
    db.audit("finding_delete", actor_id=user["id"], org_id=user["org_id"],
             target_id=fid, ip=getattr(request.state, "client_ip", None))
    return Response(status_code=204)


_LIBRARY_FIELDS = ("title", "severity", "cvss_vector", "cvss_score", "description",
                   "impact", "remediation", "references", "technique_ids", "cwe", "tags")


@app.post("/api/findings/{fid}/save-to-library", status_code=201)
def save_finding_to_library(fid: str, request: Request,
                            user: dict = Depends(auth.require_role("operator"))):
    """Create a reusable library template from an existing finding."""
    f = db.get_finding(fid, user["org_id"])
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    tmpl = {k: f.get(k) for k in _LIBRARY_FIELDS if f.get(k) is not None}
    item = db.create_library_item(user["org_id"], user["id"], tmpl)
    db.audit("library_create_from_finding", actor_id=user["id"], org_id=user["org_id"],
             target_id=item["id"], ip=getattr(request.state, "client_ip", None))
    return item


# ── Scan import (Bulwark / SARIF → findings) ─────────────────────

@app.post("/api/imports", status_code=201)
def import_scan(
    request: Request,
    file: UploadFile = File(...),
    engagement_id: str = Form(...),
    user: dict = Depends(auth.require_role("operator")),
):
    """Import a Bulwark scan result (native JSON) or a SARIF file as findings
    under an engagement. A pure parse of the uploaded file — nothing is run."""
    from . import importers
    cap = evidence_store.MAX_EVIDENCE_BYTES
    contents = file.file.read(cap + 1)
    if len(contents) > cap:
        raise HTTPException(status_code=413, detail="Import file too large")
    if not contents:
        raise HTTPException(status_code=400, detail="Empty file")
    engagement = db.get_engagement(engagement_id, user["org_id"])
    if not engagement:
        raise HTTPException(status_code=404, detail="Engagement not found")
    import json as _json
    try:
        data = _json.loads(contents)
    except ValueError:
        raise HTTPException(status_code=400, detail="File is not valid JSON")
    try:
        source, parsed = importers.parse(data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except (AttributeError, TypeError, KeyError):
        raise HTTPException(status_code=400, detail="File is not a recognised scan format")
    if len(parsed) > _MAX_IMPORT_FINDINGS:
        raise HTTPException(
            status_code=413,
            detail=f"Too many findings in one import (max {_MAX_IMPORT_FINDINGS})")

    # Imported findings go through the same validation as hand-entered ones.
    clean = []
    for fd in parsed:
        try:
            fd = dict(fd)
            for k in ("description", "impact", "reproduction", "remediation"):
                if isinstance(fd.get(k), str):
                    fd[k] = fd[k][:20000]
            if isinstance(fd.get("title"), str):
                fd["title"] = fd["title"][:300]
            clean.append(FindingIn(**fd).model_dump())
        except (ValidationError, TypeError):
            raise HTTPException(status_code=400,
                                detail="Import contains a malformed finding")

    # Scope guard: every finding is stored and classified against the rules of
    # engagement. Nothing is dropped; out-of-scope findings are held back from
    # plans, reports and exports until someone decides to include them.
    rules = _scope.rules_for(engagement)
    created = []
    counts = {_scope.IN: 0, _scope.OUT: 0, _scope.UNKNOWN: 0}
    for fd in clean:
        fd["engagement_id"] = engagement_id
        f = db.create_finding(user["org_id"], user["id"], engagement_id,
                              _finalize_finding(fd))
        sc = _scope.classify_finding(f, engagement, rules)
        counts[sc["status"]] += 1
        created.append({"id": f["id"], "title": f["title"], "severity": f.get("severity"),
                        "scope": sc["status"], "scope_label": sc["label"],
                        "held_back": sc["held_back"], "assets": sc["assets"][:20]})
    db.audit("scan_import", actor_id=user["id"], org_id=user["org_id"],
             target_id=engagement_id, ip=getattr(request.state, "client_ip", None),
             detail=(f"{source}: {len(created)} finding(s); scope in={counts[_scope.IN]} "
                     f"out={counts[_scope.OUT]} unknown={counts[_scope.UNKNOWN]}"))
    return {"source": source, "imported": len(created), "findings": created,
            "scope": {"in_scope": counts[_scope.IN], "out_of_scope": counts[_scope.OUT],
                      "unknown": counts[_scope.UNKNOWN], "held_back": counts[_scope.OUT]}}


# ── Detection coverage (Navigator layer → per-technique status) ──

def _read_json_upload(file: UploadFile, cap: int, what: str):
    """Read an uploaded JSON file under a hard size cap. Untrusted input."""
    contents = file.file.read(cap + 1)
    if len(contents) > cap:
        raise HTTPException(status_code=413, detail=f"{what} too large")
    if not contents:
        raise HTTPException(status_code=400, detail="Empty file")
    import json as _json
    try:
        return _json.loads(contents)
    except (ValueError, RecursionError):
        raise HTTPException(status_code=400, detail="File is not valid JSON")


@app.post("/api/imports/coverage", status_code=201)
def import_coverage(
    request: Request,
    file: UploadFile = File(...),
    engagement_id: str = Form(..., max_length=64),
    user: dict = Depends(auth.require_role("operator")),
):
    """Import an ATT&CK Navigator layer describing detection coverage for an
    engagement. A pure parse of the uploaded file: nothing it names is opened
    or fetched. Replaces any coverage imported earlier for the engagement."""
    from . import coverage
    if not db.get_engagement(engagement_id, user["org_id"]):
        raise HTTPException(status_code=404, detail="Engagement not found")
    data = _read_json_upload(file, coverage.MAX_LAYER_BYTES, "Coverage layer")
    try:
        parsed = coverage.parse_layer(data)
    except coverage.LayerError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.detail)
    parsed["imported_by"] = user["username"]
    db.set_coverage(user["org_id"], engagement_id, user["id"], parsed)
    db.audit("coverage_import", actor_id=user["id"], org_id=user["org_id"],
             target_id=engagement_id, ip=getattr(request.state, "client_ip", None),
             detail=(f"interpretation={parsed['interpretation']} "
                     f"techniques={parsed['stats']['techniques']}"))
    return _coverage_view(engagement_id, user["org_id"])


def _coverage_view(eid: str, org_id: str) -> dict:
    from . import coverage
    e = db.get_engagement(eid, org_id)
    if not e:
        raise HTTPException(status_code=404, detail="Engagement not found")
    out = coverage.view(db.get_coverage(eid, org_id), e.get("plan") or [], _PLAYS_BY_ID)
    out["engagement_id"] = eid
    return out


@app.get("/api/engagements/{eid}/coverage")
def get_coverage(eid: str, user: dict = Depends(auth.current_user)):
    """Detection coverage for an engagement: per plan step whether its
    technique is likely detected, partly detected, a blind spot or has no data,
    summary counts, and the blind-spot techniques a plan could test."""
    return _coverage_view(eid, user["org_id"])


@app.delete("/api/engagements/{eid}/coverage", status_code=204)
def delete_coverage(eid: str, request: Request,
                    user: dict = Depends(auth.require_role("operator"))):
    if not db.get_engagement(eid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not db.delete_coverage(eid, user["org_id"]):
        raise HTTPException(status_code=404, detail="No detection coverage imported")
    db.audit("coverage_delete", actor_id=user["id"], org_id=user["org_id"],
             target_id=eid, ip=getattr(request.state, "client_ip", None))
    return Response(status_code=204)


# ── Findings library ─────────────────────────────────────────────

@app.get("/api/library")
def list_library(user: dict = Depends(auth.current_user)):
    return {"library": db.list_library(user["org_id"])}


@app.post("/api/library", status_code=201)
def create_library_item(body: LibraryItemIn, request: Request,
                        user: dict = Depends(auth.require_role("operator"))):
    _validate_finding_enums(body.severity, None)
    item = db.create_library_item(user["org_id"], user["id"],
                                  _finalize_finding(body.model_dump()))
    db.audit("library_create", actor_id=user["id"], org_id=user["org_id"],
             target_id=item["id"], ip=getattr(request.state, "client_ip", None))
    return item


@app.get("/api/library/{lid}")
def get_library_item(lid: str, user: dict = Depends(auth.current_user)):
    item = db.get_library_item(lid, user["org_id"])
    if not item:
        raise HTTPException(status_code=404, detail="Library item not found")
    return item


@app.put("/api/library/{lid}")
def update_library_item(lid: str, body: LibraryItemUpdateIn, request: Request,
                        user: dict = Depends(auth.require_role("operator"))):
    _validate_finding_enums(body.severity, None)
    item = db.update_library_item(lid, user["org_id"],
                                  _finalize_finding(body.model_dump(exclude_unset=True)))
    if not item:
        raise HTTPException(status_code=404, detail="Library item not found")
    db.audit("library_update", actor_id=user["id"], org_id=user["org_id"],
             target_id=lid, ip=getattr(request.state, "client_ip", None))
    return item


@app.delete("/api/library/{lid}", status_code=204)
def delete_library_item(lid: str, request: Request,
                        user: dict = Depends(auth.require_role("operator"))):
    if not db.delete_library_item(lid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Library item not found")
    db.audit("library_delete", actor_id=user["id"], org_id=user["org_id"],
             target_id=lid, ip=getattr(request.state, "client_ip", None))
    return Response(status_code=204)


@app.post("/api/library/{lid}/instantiate", status_code=201)
def instantiate_from_library(lid: str, request: Request,
                             engagement_id: str | None = None,
                             user: dict = Depends(auth.require_role("operator"))):
    """Create a finding by copying a library template (optionally into an
    engagement). This is the 'write once, reuse across reports' path."""
    item = db.get_library_item(lid, user["org_id"])
    if not item:
        raise HTTPException(status_code=404, detail="Library item not found")
    if engagement_id and not db.get_engagement(engagement_id, user["org_id"]):
        raise HTTPException(status_code=404, detail="Engagement not found")
    data = {k: item.get(k) for k in _LIBRARY_FIELDS if item.get(k) is not None}
    data["library_id"] = lid
    data.setdefault("status", "open")
    f = db.create_finding(user["org_id"], user["id"], engagement_id, data)
    db.audit("finding_from_library", actor_id=user["id"], org_id=user["org_id"],
             target_id=f["id"], ip=getattr(request.state, "client_ip", None))
    return f


# ── Evidence (upload / download, hashed, encrypted at rest) ──────

def _safe_filename(name: str) -> str:
    """Strip path and header-injection characters from a client filename."""
    name = (name or "evidence").replace("\\", "/").split("/")[-1]
    name = name.replace("\r", "").replace("\n", "").replace('"', "")
    return name[:255] or "evidence"


@app.get("/api/evidence")
def list_evidence(engagement_id: str | None = None, finding_id: str | None = None,
                  user: dict = Depends(auth.current_user)):
    return {"evidence": db.list_evidence(user["org_id"], engagement_id, finding_id)}


@app.post("/api/evidence", status_code=201)
async def upload_evidence(
    request: Request,
    file: UploadFile = File(...),
    engagement_id: str | None = Form(default=None),
    finding_id: str | None = Form(default=None),
    user: dict = Depends(auth.require_role("operator")),
):
    cap = evidence_store.MAX_EVIDENCE_BYTES
    contents = await file.read(cap + 1)
    if len(contents) > cap:
        raise HTTPException(status_code=413, detail="Evidence file too large")
    if not contents:
        raise HTTPException(status_code=400, detail="Empty file")
    if engagement_id and not db.get_engagement(engagement_id, user["org_id"]):
        raise HTTPException(status_code=404, detail="Engagement not found")
    if finding_id and not db.get_finding(finding_id, user["org_id"]):
        raise HTTPException(status_code=404, detail="Finding not found")

    filename = _safe_filename(file.filename)
    digest = evidence_store.sha256_hex(contents)
    meta = db.create_evidence(
        user["org_id"], user["id"], filename, file.content_type,
        len(contents), digest, engagement_id, finding_id,
    )
    evidence_store.save(user["org_id"], meta["id"], contents)

    # Link the evidence to the finding for one-click report assembly.
    if finding_id:
        f = db.get_finding(finding_id, user["org_id"])
        if f is not None:
            ev_ids = list(f.get("evidence_ids") or [])
            if meta["id"] not in ev_ids:
                ev_ids.append(meta["id"])
                db.update_finding(finding_id, user["org_id"], {"evidence_ids": ev_ids})

    db.audit("evidence_upload", actor_id=user["id"], org_id=user["org_id"],
             target_id=meta["id"], ip=getattr(request.state, "client_ip", None),
             detail=f"{filename} ({len(contents)} bytes, sha256={digest[:12]}…)")
    return meta


@app.get("/api/evidence/{eid}")
def get_evidence(eid: str, user: dict = Depends(auth.current_user)):
    meta = db.get_evidence(eid, user["org_id"])
    if not meta:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return meta


@app.get("/api/evidence/{eid}/download")
def download_evidence(eid: str, user: dict = Depends(auth.current_user)):
    meta = db.get_evidence(eid, user["org_id"])
    if not meta or not evidence_store.exists(user["org_id"], eid):
        raise HTTPException(status_code=404, detail="Evidence not found")
    data = evidence_store.load(user["org_id"], eid)
    # Integrity check against the recorded hash (chain-of-custody).
    if evidence_store.sha256_hex(data) != meta["sha256"]:
        raise HTTPException(status_code=500, detail="Evidence integrity check failed")
    filename = _safe_filename(meta.get("filename") or eid)
    # Always attachment + octet-stream so user-supplied content never renders
    # inline in the browser (defence against stored HTML/script in evidence).
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            **_attachment(filename, ""),
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.delete("/api/evidence/{eid}", status_code=204)
def delete_evidence(eid: str, request: Request,
                    user: dict = Depends(auth.require_role("operator"))):
    if not db.delete_evidence(eid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Evidence not found")
    db.audit("evidence_delete", actor_id=user["id"], org_id=user["org_id"],
             target_id=eid, ip=getattr(request.state, "client_ip", None))
    return Response(status_code=204)


@app.delete("/api/evidence/{eid}/purge", status_code=204)
def purge_evidence(eid: str, request: Request,
                   user: dict = Depends(auth.require_role("admin"))):
    """Hard delete an evidence file (admin only) — removes bytes from disk."""
    if not db.purge_evidence(eid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Evidence not found")
    evidence_store.remove(user["org_id"], eid)
    db.audit("evidence_purge", actor_id=user["id"], org_id=user["org_id"],
             target_id=eid, ip=getattr(request.state, "client_ip", None))
    return Response(status_code=204)


# ── AI assist (opt-in drafting; see server/ai_assist.py) ─────────
#
# Every route here: authenticated, operator role (status: any role), engagement
# looked up inside the caller's org, refused unless AI assist is configured for
# the install AND switched on for that engagement, rate-limited per user, and
# counted against a per-user daily quota. Each call is audited with feature and
# token counts only. Nothing a route returns is saved: the user applies a
# proposal through the ordinary validated save routes above.

_ai_limiter = RateLimiter(
    limit=max(1, int(os.environ.get("SIEGETOWER_AI_RATE_PER_MIN", "6") or 6)),
    window_seconds=60,
)


class AiToggleIn(BaseModel):
    enabled: bool


class AiEngagementIn(BaseModel):
    engagement_id: str = Field(min_length=1, max_length=64)


class AiFindingIn(BaseModel):
    finding_id: str = Field(min_length=1, max_length=64)


def _ai_engagement(eid: str, user: dict) -> dict:
    """Ownership + both switches. Spends nothing."""
    eng = db.get_engagement(eid, user["org_id"])
    if not eng:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if not ai_assist.globally_enabled():
        raise HTTPException(status_code=503, detail=ai_assist.NOT_CONFIGURED)
    if not eng.get("ai_assist_enabled"):
        raise HTTPException(status_code=403,
                            detail="AI assist is switched off for this engagement")
    return eng


def _ai_run(request: Request, user: dict, eid: str, feature: str, fn):
    """Rate-limit, take quota, run one AI feature, audit it (no content)."""
    if not _ai_limiter.check(f"ai:{user['id']}"):
        raise HTTPException(status_code=429, detail="AI assist rate limit exceeded; wait a minute")
    if not db.ai_quota_take(user["id"], ai_assist.daily_quota()):
        raise HTTPException(status_code=429, detail="Daily AI assist quota reached")
    status, usage = "ok", {"input_tokens": 0, "output_tokens": 0}
    try:
        payload, usage = fn()
        if payload.get("called") is False:
            status = "skipped"
        return payload
    except ai_assist.AIError as exc:
        status, usage = exc.kind, exc.usage
        raise HTTPException(status_code=exc.status, detail=exc.detail)
    except Exception as exc:
        status = "error"
        log.error("AI %s failed: %s", feature, type(exc).__name__)
        raise HTTPException(status_code=502, detail="AI assist failed. Try again later.")
    finally:
        db.ai_usage_add_tokens(user["id"], usage["input_tokens"], usage["output_tokens"])
        db.audit("ai_call", actor_id=user["id"], org_id=user["org_id"], target_id=eid,
                 ip=getattr(request.state, "client_ip", None),
                 detail=(f"feature={feature} model={ai_assist.model_name()} status={status} "
                         f"input_tokens={usage['input_tokens']} "
                         f"output_tokens={usage['output_tokens']}"))


@app.get("/api/ai/status")
def ai_status(engagement_id: str | None = None, user: dict = Depends(auth.current_user)):
    """Whether AI assist is available, for the UI to show/hide its controls."""
    configured = ai_assist.globally_enabled()
    out = {"configured": configured, "engagement_enabled": False,
           "notices": ai_assist.NOTICES}
    if engagement_id:
        eng = db.get_engagement(engagement_id, user["org_id"])
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        out["engagement_enabled"] = bool(eng.get("ai_assist_enabled"))
    if configured:
        out["model"] = ai_assist.model_name()
        out["quota"] = {"limit": ai_assist.daily_quota(),
                        "used": db.ai_usage_today(user["id"])["calls"]}
        out["limits"] = {"text_chars": ai_assist.max_text_chars(),
                         "pdf_bytes": ai_assist.max_pdf_bytes()}
    return out


@app.put("/api/ai/engagements/{eid}")
def ai_set_engagement(eid: str, body: AiToggleIn, request: Request,
                      user: dict = Depends(auth.require_role("operator"))):
    """The per-engagement switch. Off until someone turns it on: sending a
    client's data to a third party has to be a deliberate, recorded choice."""
    if not db.update_engagement(eid, user["org_id"], {"ai_assist_enabled": body.enabled}):
        raise HTTPException(status_code=404, detail="Engagement not found")
    db.audit("ai_assist_enabled" if body.enabled else "ai_assist_disabled",
             actor_id=user["id"], org_id=user["org_id"], target_id=eid,
             ip=getattr(request.state, "client_ip", None))
    return {"engagement_id": eid, "engagement_enabled": body.enabled}


def _engagement_accepts(field: str, value) -> bool:
    """Would the normal engagement save accept this value for this field?"""
    try:
        EngagementIn.model_validate({"name": "x", field: value})
        return True
    except ValidationError:
        return False


@app.post("/api/ai/roe-parse")
def ai_roe_parse(
    request: Request,
    engagement_id: str = Form(..., max_length=64),
    text: str | None = Form(default=None),
    file: UploadFile | None = File(default=None),
    user: dict = Depends(auth.require_role("operator")),
):
    """Propose a structured scope from a pasted RoE/SoW or an uploaded PDF.
    Returns a proposal with source quotes; saves nothing."""
    _ai_engagement(engagement_id, user)
    pdf = pdf_text = None
    if file is not None and (file.filename or file.size):
        if text and text.strip():
            raise HTTPException(status_code=400, detail="Send pasted text or a PDF, not both")
        cap = ai_assist.max_pdf_bytes()
        pdf = file.file.read(cap + 1)
        if len(pdf) > cap:
            raise HTTPException(status_code=413,
                                detail=f"PDF too large (max {cap // 1024} KiB)")
        if not pdf:
            raise HTTPException(status_code=400, detail="Empty file")
        # Trust the bytes, not the filename or the client's Content-Type.
        if not ai_assist.looks_like_pdf(pdf):
            raise HTTPException(status_code=415,
                                detail="Only PDF uploads are accepted; paste plain text instead")
        try:
            pdf_text = ai_assist.pdf_text(pdf)
        except ai_assist.PdfRejected as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        text = None
    else:
        cap = ai_assist.max_text_chars()
        if text is None or len(text.strip()) < ai_assist.MIN_TEXT_CHARS:
            raise HTTPException(status_code=400,
                                detail="Paste the RoE / SoW text or upload a PDF")
        if len(text) > cap:
            raise HTTPException(status_code=413,
                                detail=f"Text too long (max {cap} characters)")
        text = ai_assist.clean_text(text, cap)

    def run():
        result, usage = ai_assist.parse_roe(
            text=text, pdf=pdf, pdf_extracted=pdf_text,
            known_technique_ids=set(_PLAYS_BY_ID))
        # Proposed values must pass the same validators as hand-entered ones.
        prop = result["proposal"]
        for key in ("in_scope_targets", "out_of_scope", "scope_platforms",
                    "restrictions", "forbidden_technique_ids"):
            kept = [it for it in prop[key] if _engagement_accepts(key, [it["value"]])]
            result["dropped"] += len(prop[key]) - len(kept)
            prop[key] = kept
        for key in ("time_budget_hours", "objective", "box_type", "authorization_ref"):
            if prop[key] is not None and not _engagement_accepts(key, prop[key]["value"]):
                prop[key] = None
                result["dropped"] += 1
        return result, usage

    return _ai_run(request, user, engagement_id, "roe_parse", run)


@app.post("/api/ai/finding-writeup")
def ai_finding_writeup(body: AiFindingIn, request: Request,
                       user: dict = Depends(auth.require_role("operator"))):
    """Draft description / impact / remediation for a logged finding. The draft
    is returned, not saved; the user accepts it through the finding editor."""
    finding = db.get_finding(body.finding_id, user["org_id"])
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    eid = finding.get("engagement_id")
    if not eid:
        raise HTTPException(status_code=400,
                            detail="Attach the finding to an engagement to use AI assist")
    eng = _ai_engagement(eid, user)
    return _ai_run(request, user, eid, "finding_writeup",
                   lambda: ai_assist.draft_writeup(finding, eng, _pb_map()))


@app.post("/api/ai/plan-notes")
def ai_plan_notes(body: AiEngagementIn, request: Request,
                  user: dict = Depends(auth.require_role("operator"))):
    """Rationale per step and detection notes per technique for the saved plan."""
    eng = _ai_engagement(body.engagement_id, user)
    steps = [s for s in eng.get("plan") or [] if s.get("tid") in _pb_map()]
    if not steps:
        raise HTTPException(status_code=400, detail="Save a plan with at least one step first")
    if len(steps) > ai_assist.MAX_PLAN_STEPS:
        raise HTTPException(status_code=413,
                            detail=f"Plan too long for AI notes (max {ai_assist.MAX_PLAN_STEPS} steps)")
    return _ai_run(request, user, body.engagement_id, "plan_notes",
                   lambda: ai_assist.plan_notes(eng, _pb_map()))


@app.post("/api/ai/scan-plays")
def ai_scan_plays(body: AiEngagementIn, request: Request,
                  user: dict = Depends(auth.require_role("operator"))):
    """Suggest playbook entries worth planning next for imported scan findings,
    filtered in code against the engagement's restrictions and out-of-scope list."""
    eng = _ai_engagement(body.engagement_id, user)
    findings = db.list_findings(user["org_id"], engagement_id=body.engagement_id)
    if not any(ai_assist.is_imported(f) for f in findings):
        raise HTTPException(status_code=400,
                            detail="No imported scanner findings on this engagement")
    # Findings the scope guard holds back are never sent, whatever the AI
    # module's own out-of-scope check makes of them.
    rules = _scope.rules_for(eng)
    held = frozenset(f.get("id") for f in findings
                     if _scope.classify_finding(f, eng, rules)["held_back"])
    return _ai_run(request, user, body.engagement_id, "scan_plays",
                   lambda: ai_assist.suggest_plays(eng, findings, DEFAULT_PLAYBOOK,
                                                   held_ids=held))


# Serve the web UI last, so it never shadows the /api routes above.
if _WEB_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(_WEB_DIR), html=True), name="web")
