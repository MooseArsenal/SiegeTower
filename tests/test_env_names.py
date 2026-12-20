"""
SIEGETOWER_* settings, with the older SIEGE_* names as a warned fallback, and
the default port.
"""
import importlib
import logging
import re
from pathlib import Path

import pytest

from server import env

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _fresh_warnings():
    env._warned.clear()
    yield
    env._warned.clear()


def test_new_name_is_read(monkeypatch):
    monkeypatch.setenv("SIEGETOWER_PORT", "9001")
    monkeypatch.delenv("SIEGE_PORT", raising=False)
    assert env.get("SIEGETOWER_PORT", "8030") == "9001"


def test_default_when_neither_is_set(monkeypatch):
    monkeypatch.delenv("SIEGETOWER_PORT", raising=False)
    monkeypatch.delenv("SIEGE_PORT", raising=False)
    assert env.get("SIEGETOWER_PORT", "8030") == "8030"
    assert env.get("SIEGETOWER_PORT") is None


def test_legacy_name_is_a_fallback_with_one_warning_and_no_value(monkeypatch, caplog):
    monkeypatch.delenv("SIEGETOWER_ADMIN_PASSWORD", raising=False)
    monkeypatch.setenv("SIEGE_ADMIN_PASSWORD", "s3cret-value-do-not-log")
    with caplog.at_level(logging.WARNING, logger="siege.env"):
        for _ in range(3):
            assert env.get("SIEGETOWER_ADMIN_PASSWORD") == "s3cret-value-do-not-log"
    warnings = [r.getMessage() for r in caplog.records if r.name == "siege.env"]
    assert len(warnings) == 1
    assert "SIEGE_ADMIN_PASSWORD" in warnings[0] and "SIEGETOWER_ADMIN_PASSWORD" in warnings[0]
    assert "s3cret-value-do-not-log" not in caplog.text


def test_new_name_wins_over_legacy_without_warning(monkeypatch, caplog):
    monkeypatch.setenv("SIEGETOWER_HOST", "127.0.0.1")
    monkeypatch.setenv("SIEGE_HOST", "0.0.0.0")
    with caplog.at_level(logging.WARNING, logger="siege.env"):
        assert env.get("SIEGETOWER_HOST") == "127.0.0.1"
    assert not [r for r in caplog.records if r.name == "siege.env"]


def test_legacy_db_path_still_configures_the_server(tmp_path, monkeypatch):
    monkeypatch.delenv("SIEGETOWER_DB", raising=False)
    monkeypatch.setenv("SIEGE_DB", str(tmp_path / "legacy.db"))
    import server.db as db
    importlib.reload(db)
    try:
        assert db._DB_PATH == str(tmp_path / "legacy.db")
    finally:
        monkeypatch.delenv("SIEGE_DB")
        monkeypatch.setenv("SIEGETOWER_DB", str(tmp_path / "x.db"))
        importlib.reload(db)


def _run_main(monkeypatch):
    import uvicorn
    import server.__main__ as main_mod
    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: seen.update(kw, app=app))
    main_mod.main()
    return seen


def test_default_bind_is_loopback_port_8030(monkeypatch):
    for name in ("HOST", "PORT", "TLS_CERT", "TLS_KEY", "RELOAD", "ALLOW_INSECURE"):
        monkeypatch.delenv("SIEGETOWER_" + name, raising=False)
        monkeypatch.delenv("SIEGE_" + name, raising=False)
    seen = _run_main(monkeypatch)
    assert seen["host"] == "127.0.0.1" and seen["port"] == 8030


def test_port_override_and_legacy_port(monkeypatch):
    monkeypatch.delenv("SIEGETOWER_HOST", raising=False)
    monkeypatch.delenv("SIEGE_HOST", raising=False)
    monkeypatch.setenv("SIEGETOWER_PORT", "9123")
    assert _run_main(monkeypatch)["port"] == 9123
    monkeypatch.delenv("SIEGETOWER_PORT")
    monkeypatch.setenv("SIEGE_PORT", "9456")
    assert _run_main(monkeypatch)["port"] == 9456


def test_non_loopback_plaintext_bind_is_still_refused(monkeypatch):
    for name in ("TLS_CERT", "TLS_KEY", "ALLOW_INSECURE"):
        monkeypatch.delenv("SIEGETOWER_" + name, raising=False)
        monkeypatch.delenv("SIEGE_" + name, raising=False)
    monkeypatch.setenv("SIEGETOWER_HOST", "0.0.0.0")
    with pytest.raises(SystemExit):
        _run_main(monkeypatch)


def test_no_stale_names_ports_or_owner_strings_in_the_repo():
    """Docs, config and code use SIEGETOWER_*, port 8030 and MooseArsenal."""
    legacy_var = re.compile(r"\bSIEGE_[A-Z]")
    allowed_legacy = {
        "server/env.py",                           # implements the fallback
        "SECURITY.md", ".env.example",             # each explains the fallback once
        "tests/test_env_names.py",
        "integrations/bulwark/adapter_example.py", # a host's own variable, not ours
    }
    files = [p for pat in ("*.md", ".env.example", "pyproject.toml", "server/*.py",
                           "siege_tower/*.py", "web/*.js", "web/*.html", "web/*.css",
                           "docs/*.md", "tests/*.py", "integrations/bulwark/*",
                           ".github/workflows/*.yml")
             for p in ROOT.glob(pat) if p.is_file()]
    assert len(files) > 40
    for p in files:
        rel = p.relative_to(ROOT).as_posix()
        text = p.read_text(encoding="utf-8")
        if rel not in allowed_legacy:
            assert not legacy_var.search(text), f"{rel} still names a SIEGE_* variable"
        if rel != "tests/test_env_names.py":
            assert "moose11b" not in text.lower(), f"{rel} names the old owner"
            assert "Moose Arsenal" not in text, f"{rel} misspells the organisation"
            assert not re.search(r"(127\.0\.0\.1|localhost):8000\b", text), f"{rel} has the old port"
    for rel in ("SECURITY.md", ".env.example"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert len(legacy_var.findall(text)) <= 1, f"{rel} should mention SIEGE_* only to explain the fallback"
    assert "8030" in (ROOT / "README.md").read_text(encoding="utf-8")
    assert "SIEGETOWER_PORT=8030" in (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "MooseArsenal" in (ROOT / "LICENSE").read_text(encoding="utf-8")
