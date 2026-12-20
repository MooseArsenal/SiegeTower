"""
Suite theme parity: bundled fonts, no third-party origins, severity scale,
favicon, theme key — checked against the shipped web/ files and the live app.
"""
import importlib
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

WEB = Path(__file__).resolve().parent.parent / "web"
INDEX = (WEB / "index.html").read_text(encoding="utf-8")
SHARE = (WEB / "share.html").read_text(encoding="utf-8")
APP_JS = (WEB / "app.js").read_text(encoding="utf-8")
FONTS_CSS = (WEB / "fonts.css").read_text(encoding="utf-8")


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SIEGETOWER_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("SIEGETOWER_ADMIN_PASSWORD", "test-admin-pw-123")
    from server.security import generate_key
    monkeypatch.setenv("SIEGETOWER_ENCRYPTION_KEY", generate_key())
    import server.security as sec; importlib.reload(sec)
    import server.db as db; importlib.reload(db)
    import server.app as app_mod; importlib.reload(app_mod)
    with TestClient(app_mod.app) as c:
        yield c


def test_no_request_to_a_font_cdn_or_any_third_party():
    for name in ("index.html", "share.html", "app.js", "share.js", "theme.js", "fonts.css",
                 "loop.js", "loop.css"):
        text = (WEB / name).read_text(encoding="utf-8")
        assert "googleapis" not in text and "gstatic" not in text, name
        assert "preconnect" not in text, name
        # No stylesheet, script, font or image is loaded from another origin.
        assert not re.search(r"""(?:src|href)\s*=\s*["'](?:https?:)?//""", text.replace(
            'href="https://mitre-attack.github.io', 'data-x="')), name
        assert not re.search(r"url\(\s*['\"]?(?:https?:)?//", text), name
        assert "@import" not in text, name


def test_every_font_face_has_a_bundled_file_and_every_weight_is_covered():
    faces = re.findall(
        r'@font-face\s*\{\s*font-family:\s*"([^"]+)";\s*src:\s*url\("([^"]+)"\)[^}]*?'
        r"font-weight:\s*(\d+)(?:\s+(\d+))?", FONTS_CSS)
    assert faces
    cover: dict[str, set] = {}
    for family, url, lo, hi in faces:
        f = WEB / url
        assert f.is_file() and f.stat().st_size > 5000, url
        assert f.read_bytes()[:4] == b"wOF2", url
        cover.setdefault(family, set()).update(range(int(lo), int(hi or lo) + 1, 100))
    # What the spec asks each family to provide.
    assert {500, 600, 700} <= cover["Fraunces"]
    assert {400, 500, 600, 700} <= cover["IBM Plex Sans"]
    assert {400, 500, 600} <= cover["IBM Plex Mono"]
    # And every numeric weight the UI actually uses is one of those.
    used = {int(w) for text in (INDEX, SHARE, APP_JS, (WEB / "share.js").read_text(encoding="utf-8"))
            for w in re.findall(r"font-weight\s*[:=]\s*[\"']?(\d{3})", text)}
    assert used and used <= {400, 500, 600, 700}
    for page in (INDEX, SHARE):
        assert '<link rel="stylesheet" href="/fonts.css">' in page


def test_fonts_css_theme_script_and_favicon_are_served(client):
    r = client.get("/fonts.css")
    assert r.status_code == 200 and "@font-face" in r.text
    for url in re.findall(r'url\("([^"]+)"\)', FONTS_CSS):
        f = client.get("/" + url)
        assert f.status_code == 200 and f.content[:4] == b"wOF2"
    fav = client.get("/favicon.svg")
    assert fav.status_code == 200 and "svg" in fav.headers["content-type"]
    assert "<script" not in fav.text and "href" not in fav.text
    assert client.get("/theme.js").status_code == 200
    # The CSP on the page itself allows exactly these same-origin assets.
    csp = client.get("/").headers["content-security-policy"]
    assert "font-src 'self'" in csp and "img-src 'self' data:" in csp
    assert "style-src 'self' 'unsafe-inline'" in csp and "https:" not in csp


def test_favicon_is_linked_from_both_pages():
    for page in (INDEX, SHARE):
        assert '<link rel="icon" type="image/svg+xml" href="/favicon.svg">' in page
    svg = (WEB / "favicon.svg").read_text(encoding="utf-8")
    assert svg.startswith("<svg") and "#B0472C" in svg


SEVERITY = {"critical": "#9C1F17", "high": "#C0392B", "medium": "#B9770E",
            "low": "#1E7A46", "informational": "#3E6B72", "none": "#7C6A55"}


def test_severity_chip_colours_match_the_suite_scale():
    for level, colour in SEVERITY.items():
        assert f".sev-{level}{{background:{colour}}}" in INDEX, level
        assert f".sev.{level}{{background:{colour}}}" in SHARE, level
    assert len(set(SEVERITY.values())) == 6
    # Solid chip, white text, and no dark-mode override of the scale.
    assert re.search(r"\.sev-chip\{[^}]*color:#fff", INDEX)
    assert re.search(r"\.sev\{[^}]*color:#fff", SHARE)
    assert not re.search(r'data-theme="dark"\][^{]*\.sev-(critical|high|medium|low)', INDEX)


LIGHT = {"--ground": "#DED6C0", "--ground-2": "#D2C9B2", "--surface": "#F7F3EB",
         "--surface-2": "#ECE7DA", "--ink": "#20261E", "--ink-soft": "#464D42",
         "--ink-faint": "#79806F", "--line": "#CBBFA4", "--line-strong": "#B4A788",
         "--accent": "#B0472C", "--accent-deep": "#8C3620", "--accent-weak": "#F0E1D6",
         "--accent-weak-2": "#E7CDBD", "--azure": "#3E6B72", "--brass": "#9A7B3A",
         "--brass-weak": "#E9DFC4", "--good": "#3E7A5A", "--warn": "#B08814",
         "--crit": "#9C2B1B", "--field": "#FBF7EF", "--radius": "10px", "--radius-sm": "7px"}
DARK = {"--ground": "#12161A", "--ground-2": "#1B2026", "--surface": "#1E242B",
        "--surface-2": "#272E35", "--ink": "#EAE6DA", "--ink-soft": "#B2B0A4",
        "--ink-faint": "#7E8578", "--line": "#333B42", "--line-strong": "#465059",
        "--accent": "#D06A4E", "--accent-deep": "#B0472C", "--accent-weak": "#2C211C",
        "--accent-weak-2": "#3A2A22", "--azure": "#5FA0AB", "--brass": "#C6A25A",
        "--brass-weak": "#2E2A1E", "--good": "#5AA37A", "--warn": "#D0A63A",
        "--crit": "#D2564A", "--field": "#12161A"}


def _tokens(block: str) -> dict:
    return {k: v.strip() for k, v in re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", block)}


def test_theme_tokens_match_the_suite_reference():
    light = _tokens(INDEX[INDEX.index(":root{"):INDEX.index("*{box-sizing")])
    dark_at = INDEX.index(':root[data-theme="dark"]{')
    dark = _tokens(INDEX[dark_at:INDEX.index("}", dark_at)])
    for k, v in LIGHT.items():
        assert light.get(k, "").split()[0] == v, k
    for k, v in DARK.items():
        assert dark.get(k) == v, k
    assert ':root[data-theme="dark"] body{background:linear-gradient(180deg,#171C21 0%,#12161A 100%)}' in INDEX


def test_theme_is_applied_before_first_paint_under_the_new_key():
    theme_js = (WEB / "theme.js").read_text(encoding="utf-8")
    head = INDEX[:INDEX.index("<style>")]
    # A same-origin, blocking script in <head> (the CSP forbids inline script).
    assert '<script src="/theme.js"></script>' in head
    assert "'siegetower-theme'" in theme_js
    # The old key is read once to migrate, then removed.
    assert "'siege_theme'" in theme_js and "removeItem(OLD_KEY)" in theme_js
    # app.js leaves the storage key to theme.js.
    assert "siege_theme" not in APP_JS and "localStorage." not in APP_JS
    assert "stTheme" in APP_JS
    # Light unless the stored value is exactly 'dark'.
    assert "v === 'dark' ? 'dark' : 'light'" in theme_js
    # The session token stays in sessionStorage.
    assert "localStorage.setItem('siege_token'" not in APP_JS


def test_index_names_are_escaped_where_the_ui_shows_them():
    # attack_name can come from the synced index: every use goes through esc().
    uses = re.findall(r"[^\n]*attack_name[^\n]*", APP_JS)
    assert uses
    for line in uses:
        for m in re.finditer(r"\$\{([^}]*attack_name[^}]*)\}", line):
            assert "esc(" in m.group(1), line


def test_planner_tolerates_a_technique_missing_from_the_playbook():
    """A plan step whose technique has no playbook entry must not stop the
    engagement opening: every plan renderer goes through playOf(), which returns
    a stand-in with the id escaped."""
    import re
    assert "function playOf(tid)" in APP_JS and "technique_id: esc(tid)" in APP_JS
    # No renderer dereferences a playbook entry straight from a plan step.
    unguarded = [m.group(0) for m in re.finditer(r"(?:const |, )p=PB\[(?:s|slot)\.tid\][;,]", APP_JS)]
    assert unguarded == []
