"""
Optional OIDC single sign-on for the standalone app.

Authorization-Code flow against any OIDC provider (Keycloak, Authentik, Entra
ID, Okta, Google, …). Disabled unless configured via env:

  SIEGETOWER_OIDC_ISSUER          e.g. https://idp.example.com/realms/main
  SIEGETOWER_OIDC_CLIENT_ID
  SIEGETOWER_OIDC_CLIENT_SECRET
  SIEGETOWER_OIDC_REDIRECT_URI    e.g. https://siege.example.com/api/auth/sso/callback
  SIEGETOWER_OIDC_LABEL           button label (default "Single sign-on")
  SIEGETOWER_OIDC_AUTO_PROVISION  "1" to create a local user on first valid login
  SIEGETOWER_OIDC_DEFAULT_ROLE    role for auto-provisioned users (default operator)

The security-critical step — verifying the ID token (signature, issuer,
audience, expiry, nonce) — is a pure function (`decode_id_token`) so it can be
unit-tested with a known key. Network calls (discovery, token exchange, JWKS)
happen only when SSO is configured and used, and never on import.
"""
from __future__ import annotations

import json
import os
import secrets
import time
from urllib.parse import urlencode

from . import env


def _env(name: str) -> str | None:
    return env.get(name)


LABEL = _env("SIEGETOWER_OIDC_LABEL") or "Single sign-on"
AUTO_PROVISION = _env("SIEGETOWER_OIDC_AUTO_PROVISION") == "1"
DEFAULT_ROLE = _env("SIEGETOWER_OIDC_DEFAULT_ROLE") or "operator"


def enabled() -> bool:
    return all(_env(k) for k in (
        "SIEGETOWER_OIDC_ISSUER", "SIEGETOWER_OIDC_CLIENT_ID",
        "SIEGETOWER_OIDC_CLIENT_SECRET", "SIEGETOWER_OIDC_REDIRECT_URI"))


_disc_cache: dict | None = None


def discovery() -> dict:
    global _disc_cache
    if _disc_cache is None:
        import urllib.request
        url = _env("SIEGETOWER_OIDC_ISSUER").rstrip("/") + "/.well-known/openid-configuration"
        with urllib.request.urlopen(url, timeout=15) as r:  # noqa: S310
            _disc_cache = json.loads(r.read().decode("utf-8"))
    return _disc_cache


# The whole flow is bound to the browser that started it: /sso/login sets a
# random HttpOnly cookie (the "binder"), and both the callback and the final
# code-for-session exchange require it. Without that, an attacker could hand a
# victim their own callback URL or session and sign the victim in as the
# attacker (login CSRF / session fixation).
BINDER_COOKIE = "siege_sso"

# state -> (nonce, binder, expires_at); short-lived, in-process (single worker).
_states: dict[str, tuple[str, str, float]] = {}
# one-time code -> (session token, binder, expires_at)
_handoffs: dict[str, tuple[str, str, float]] = {}
_MAX_PENDING = 5000


def _sweep(table: dict) -> None:
    now = time.time()
    for k, v in list(table.items()):
        if v[-1] < now:
            table.pop(k, None)
    while len(table) > _MAX_PENDING:      # bound memory under a flood
        table.pop(next(iter(table)), None)


def new_state() -> tuple[str, str, str]:
    _sweep(_states)
    state, nonce, binder = (secrets.token_urlsafe(24) for _ in range(3))
    _states[state] = (nonce, binder, time.time() + 600)
    return state, nonce, binder


def pop_state(state: str, binder: str | None) -> str | None:
    v = _states.pop(state, None)
    if not v or v[2] < time.time():
        return None
    if not binder or not secrets.compare_digest(v[1], binder):
        return None
    return v[0]


def new_handoff(session_token: str, binder: str) -> str:
    _sweep(_handoffs)
    code = secrets.token_urlsafe(24)
    _handoffs[code] = (session_token, binder, time.time() + 120)
    return code


def redeem_handoff(code: str, binder: str | None) -> str | None:
    v = _handoffs.pop(code, None)
    if not v or v[2] < time.time():
        return None
    if not binder or not secrets.compare_digest(v[1], binder):
        return None
    return v[0]


def authorize_url(state: str, nonce: str) -> str:
    d = discovery()
    q = {
        "response_type": "code", "client_id": _env("SIEGETOWER_OIDC_CLIENT_ID"),
        "redirect_uri": _env("SIEGETOWER_OIDC_REDIRECT_URI"),
        "scope": "openid profile email", "state": state, "nonce": nonce,
    }
    return d["authorization_endpoint"] + "?" + urlencode(q)


def exchange_code(code: str) -> dict:
    import urllib.request
    d = discovery()
    data = urlencode({
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": _env("SIEGETOWER_OIDC_REDIRECT_URI"),
        "client_id": _env("SIEGETOWER_OIDC_CLIENT_ID"),
        "client_secret": _env("SIEGETOWER_OIDC_CLIENT_SECRET"),
    }).encode()
    req = urllib.request.Request(
        d["token_endpoint"], data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=15) as r:  # noqa: S310
        return json.loads(r.read().decode("utf-8"))


def decode_id_token(id_token: str, key, *, audience: str, issuer: str,
                    nonce: str | None) -> dict:
    """Verify and decode an OIDC ID token. Pure (no network): the caller passes
    the resolved signing key. Raises on any failure (bad signature, wrong
    audience/issuer, expiry, or nonce mismatch)."""
    import jwt
    claims = jwt.decode(
        id_token, key, algorithms=["RS256", "ES256"],
        audience=audience, issuer=issuer,
        options={"require": ["exp", "iat", "aud", "iss"]},
    )
    if nonce is not None and claims.get("nonce") != nonce:
        raise ValueError("nonce mismatch")
    return claims


def verify_id_token(id_token: str, nonce: str | None) -> dict:
    """Resolve the signing key from the provider's JWKS and verify the token."""
    import jwt
    d = discovery()
    jwks = jwt.PyJWKClient(d["jwks_uri"])
    key = jwks.get_signing_key_from_jwt(id_token).key
    return decode_id_token(
        id_token, key,
        audience=_env("SIEGETOWER_OIDC_CLIENT_ID"),
        issuer=d.get("issuer") or _env("SIEGETOWER_OIDC_ISSUER"),
        nonce=nonce)


def claims_identity(claims: dict) -> dict:
    """Extract the identity from verified claims.

    ``subject`` (issuer + sub) is the only stable, IdP-controlled identifier and
    is what accounts are bound to. ``username`` / ``email`` are user-editable at
    many IdPs, so they are display values only — never an account lookup key,
    except a *verified* email for the one-time link of a pre-created account.
    """
    sub, iss = claims.get("sub"), claims.get("iss")
    email = claims.get("email")
    return {
        "sub": sub,
        "subject": f"{iss}|{sub}" if sub and iss else None,
        "username": (claims.get("preferred_username") or email or sub),
        "email": email,
        "email_verified": claims.get("email_verified") is True,
    }
