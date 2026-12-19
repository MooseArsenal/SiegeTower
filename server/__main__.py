"""Run the Siege Tower app: `python -m server` (or `siege-tower-server`).

Environment:
  SIEGETOWER_HOST            bind address (default 127.0.0.1)
  SIEGETOWER_PORT            bind port (default 8030)
  SIEGETOWER_RELOAD          set to enable autoreload (dev only)
  SIEGETOWER_TLS_CERT/KEY    paths to a cert/key to serve HTTPS
  SIEGETOWER_ALLOW_INSECURE  set to 1 to permit a non-loopback bind without TLS
  SIEGETOWER_ADMIN_USERNAME/PASSWORD, SIEGETOWER_ENCRYPTION_KEY, SIEGETOWER_SESSION_TTL_HOURS
"""
import ipaddress
import os
import sys

from . import env


def _is_loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def main() -> None:
    import uvicorn

    host = env.get("SIEGETOWER_HOST", "127.0.0.1")
    port = int(env.get("SIEGETOWER_PORT", "8030"))
    cert = env.get("SIEGETOWER_TLS_CERT")
    key = env.get("SIEGETOWER_TLS_KEY")
    tls = bool(cert and key)

    # Refuse to expose the app on a non-loopback interface without TLS, unless
    # the operator explicitly opts in. Auth is always on, but plaintext HTTP on
    # a network still leaks tokens and engagement data.
    if not _is_loopback(host) and not tls and env.get("SIEGETOWER_ALLOW_INSECURE") != "1":
        sys.stderr.write(
            f"\nRefusing to bind {host} over plaintext HTTP.\n"
            "Serve TLS by setting SIEGETOWER_TLS_CERT and SIEGETOWER_TLS_KEY, put the app "
            "behind an HTTPS reverse proxy (and set SIEGETOWER_BEHIND_TLS=1), or — for "
            "a trusted private network only — set SIEGETOWER_ALLOW_INSECURE=1.\n\n"
        )
        raise SystemExit(2)

    ssl_kwargs = {"ssl_certfile": cert, "ssl_keyfile": key} if tls else {}
    uvicorn.run(
        "server.app:app",
        host=host,
        port=port,
        reload=bool(env.get("SIEGETOWER_RELOAD")),
        **ssl_kwargs,
    )


if __name__ == "__main__":
    main()
