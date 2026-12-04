"""The mitmproxy addon: which hosts get gated/decrypted, CSP stripping and streaming
decisions, the request gate (block / pass-through / CSRF), and what gets
injected into a page. These are the interception layer's security boundaries — getting
host matching or the request gate wrong silently un-gates a site.
"""
import os
import sys
import time

import pytest
import redis
from mitmproxy.test import tflow

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import addon  # noqa: E402


@pytest.fixture()
def rdb(monkeypatch):
    r = redis.Redis(host="localhost", port=6379, db=15, decode_responses=True)
    try:
        r.ping()
    except redis.exceptions.ConnectionError:
        pytest.skip("needs a local redis (tests use db 15)")
    r.flushdb()
    monkeypatch.setattr(addon, "r", r)
    yield r
    r.flushdb()


@pytest.fixture()
def session(rdb):
    """Give a site a live session in the given mode."""
    def _mk(site, mode="active"):
        rdb.set(f"active_token:{site}", "tok-" + site)
        rdb.set(f"session:tok-{site}", mode)
    return _mk


def mkflow(host, path="/", resp=True, ctype="text/html", body=None, headers=None, method="GET"):
    f = tflow.tflow(resp=resp)
    f.request.host = host
    f.request.path = path
    f.request.method = method
    for k, v in (headers or {}).items():
        f.request.headers[k] = v
    if resp:
        f.response.headers["content-type"] = ctype
        if body is not None:
            f.response.text = body
    return f


# ---------- host matching (suffix, never substring) ----------

@pytest.fixture(autouse=True)
def _no_ambient_forwarding(monkeypatch):
    """1.7: these tests used to reach whatever was really listening on 127.0.0.1:5000.

    With nothing there they got a connection error and passed; with a real service there
    they could fail, or pass for the wrong reason. A leftover harness process caused a
    failure during one review that looked exactly like a code regression, and the same
    tests would answer differently when run on the box itself.

    Forwarding is stubbed to raise the same connection error the empty case produced, so
    the outcome is identical but no longer depends on what else is running. A test that
    needs a real response monkeypatches req.get itself inside the test body, which takes
    precedence over this.
    """
    def refuse(url, *a, **k):
        raise addon.req.exceptions.ConnectionError(
            f"ambient forwarding blocked in tests: {url}. Stub addon.req.get/post in the "
            f"test if it needs a response.")
    monkeypatch.setattr(addon.req, "get", refuse)
    monkeypatch.setattr(addon.req, "post", refuse)


@pytest.mark.parametrize("host,expect", [
    ("reddit.com", "reddit"),
    ("www.reddit.com", "reddit"),
    ("old.reddit.com", "reddit"),
    ("WWW.REDDIT.COM", "reddit"),          # case-insensitive
    ("www.reddit.com:443", "reddit"),      # port stripped
    ("www.youtube.com", "youtube"),
    ("m.youtube.com", "youtube"),
    ("open.spotify.com", "spotify"),
    ("www.cnn.com", "news"),               # from news_domains
    # --- must NOT match: a substring check would gate AND decrypt these ---
    ("evil-reddit.com", None),
    ("reddit.com.attacker.io", None),
    ("notreddit.com", None),
    ("reddit.com.evil.co.uk", None),
    ("example.com", None),
    ("", None),
])
def test_site_for_host_is_suffix_match(host, expect):
    assert addon.site_for_host(host) == expect


@pytest.mark.parametrize("host,matched", [
    ("www.facebook.com", True),
    ("web.facebook.com", True),
    ("m.facebook.com", True),
    ("mbasic.facebook.com", True),
    # Bare facebook.com and Messenger's realtime hosts must NOT be decrypted: they pin
    # their cert, and intercepting them broke the Messenger app (regression guard).
    ("facebook.com", False),
    ("edge-chat.facebook.com", False),
    ("graph.facebook.com", False),
    ("gateway.facebook.com", False),
    ("messenger.com", False),
])
def test_overlay_host_matching_excludes_messenger(host, matched):
    assert (addon.overlay_for_host(host) is not None) is matched


def test_facebook_is_overlay_only_never_budgeted():
    """Facebook is decrypted for injection, but must never draw from the time budget."""
    assert addon.site_for_host("www.facebook.com") is None
    assert addon.overlay_for_host("www.facebook.com") is not None


# ---------- session mode ----------

def test_session_mode_reads_redis(rdb, session):
    assert addon.session_mode("reddit") is None
    session("reddit", "active")
    assert addon.session_mode("reddit") == "active"
    rdb.delete("session:tok-reddit")          # session expired, token left behind
    assert addon.session_mode("reddit") is None


# ---------- responseheaders: CSP stripping + streaming ----------

def test_gated_site_is_buffered_and_csp_amended():
    f = mkflow("www.reddit.com")
    f.response.headers["content-security-policy"] = "default-src 'self'"
    f.response.headers["content-security-policy-report-only"] = "default-src 'self'"
    addon.BudgetAddon().responseheaders(f)
    assert f.response.stream is False                      # must buffer to inject
    # The policy stays — amended so our script may run, not thrown away.
    assert "default-src 'self'" in f.response.headers["content-security-policy"]
    assert "'nonce-" in f.response.headers["content-security-policy"]
    assert "content-security-policy-report-only" not in f.response.headers


def test_facebook_html_buffered_but_realtime_streams():
    """Buffering Facebook's never-ending realtime responses hangs the page."""
    doc = mkflow("www.facebook.com", ctype="text/html; charset=utf-8")
    doc.response.headers["content-security-policy"] = "default-src 'self'"
    addon.BudgetAddon().responseheaders(doc)
    assert doc.response.stream is False
    assert "'nonce-" in doc.response.headers["content-security-policy"]   # amended, not dropped

    rt = mkflow("www.facebook.com", ctype="application/json")
    addon.BudgetAddon().responseheaders(rt)
    assert rt.response.stream is True


# ---------- CSP is amended, not deleted ----------

CSP = "content-security-policy"

@pytest.mark.parametrize("policy,expect_change,why", [
    ("script-src 'self'", True, "nonce added to script-src"),
    ("default-src 'self'", True, "script-src synthesised from default-src"),
    ("frame-ancestors 'none'; script-src 'self'", True, "other directives survive"),
    ("script-src 'strict-dynamic' 'nonce-xyz'", True, "strict-dynamic works with a nonce"),
    ("script-src 'self' 'unsafe-inline' 'nonce-abc'", True, "a nonce is already in play"),
    # The dangerous one: adding a nonce here would switch OFF 'unsafe-inline' and break
    # the site's own inline scripts. Our script is already allowed, so leave it be.
    ("script-src 'self' 'unsafe-inline'", False, "unsafe-inline already permits us"),
    ("img-src 'self'", False, "nothing constrains scripts"),
])
def test_csp_amendment_rules(policy, expect_change, why):
    out = addon.BudgetAddon._csp_with_nonce(policy, "TESTNONCE")
    assert (out != policy) is expect_change, why
    if expect_change:
        assert "'nonce-TESTNONCE'" in out
        # everything the site asked for is still there
        for directive in policy.split(";"):
            head = directive.strip().split()[0]
            assert head in out, f"lost {head}"


def test_csp_survives_with_a_nonce_end_to_end(rdb, session):
    """The policy stays enforced, and the injected script carries the matching nonce."""
    session("reddit", "active")
    f = mkflow("www.reddit.com", "/r/x", body="<html><body>hi</body></html>")
    f.response.headers[CSP] = "default-src 'self'; frame-ancestors 'none'"
    a = addon.BudgetAddon()
    a.responseheaders(f)
    assert CSP in f.response.headers                       # NOT deleted any more
    policy = f.response.headers[CSP]
    assert "frame-ancestors 'none'" in policy              # protection preserved
    nonce = f.metadata["cooldown_nonce"]
    assert f"'nonce-{nonce}'" in policy
    a.response(f)
    assert f'<script nonce="{nonce}">' in f.response.text  # the browser will run it


def test_report_only_csp_is_dropped(rdb):
    """It blocks nothing, but would report our injection back to the site."""
    f = mkflow("www.reddit.com", ctype="text/html")
    f.response.headers["content-security-policy-report-only"] = "default-src 'self'"
    addon.BudgetAddon().responseheaders(f)
    assert "content-security-policy-report-only" not in f.response.headers


def test_gated_site_keeps_csp_on_non_html():
    """We only inject into HTML, so everything else keeps its policy — stripping CSP
    from JSON/JS bought nothing and only widened the blast radius of a site-side XSS."""
    for ctype in ("application/json", "application/javascript", "text/css", "image/png"):
        f = mkflow("www.reddit.com", "/api/thing", ctype=ctype)
        f.response.headers["content-security-policy"] = "default-src 'self'"
        addon.BudgetAddon().responseheaders(f)
        assert f.response.headers["content-security-policy"] == "default-src 'self'", ctype


def test_other_security_headers_are_never_touched():
    """Only CSP is ever modified — transport and framing protections pass through."""
    f = mkflow("www.reddit.com", ctype="text/html")
    keep = {"strict-transport-security": "max-age=63072000",
            "x-frame-options": "SAMEORIGIN",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer"}
    for k, v in keep.items():
        f.response.headers[k] = v
    f.response.headers["content-security-policy"] = "default-src 'self'"
    addon.BudgetAddon().responseheaders(f)
    assert "'nonce-" in f.response.headers["content-security-policy"]  # amended in place
    for k, v in keep.items():
        assert f.response.headers[k] == v, k                     # everything else intact


def test_unrelated_host_is_untouched():
    f = mkflow("example.com")
    f.response.headers["content-security-policy"] = "default-src 'self'"
    addon.BudgetAddon().responseheaders(f)
    assert "content-security-policy" in f.response.headers   # not our business


# ---------- request hook: the gate ----------

def test_no_session_navigation_serves_the_gate(rdb, monkeypatch):
    class FakeResp:
        # status_code included deliberately: the addon checks it now, and a stub that
        # omits it silently exercised the error path instead of the success path.
        status_code = 200
        content = b"<html>GATE</html>"
    seen = {}
    def fake_get(url, timeout=None):
        seen["url"] = url
        return FakeResp()
    monkeypatch.setattr(addon.req, "get", fake_get)

    f = mkflow("www.reddit.com", "/r/python", resp=False,
               headers={"Sec-Fetch-Mode": "navigate"})
    addon.BudgetAddon().request(f)
    assert f.response.status_code == 200
    assert b"GATE" in f.response.content
    assert "site=reddit" in seen["url"]
    assert "next=" in seen["url"]            # so Enter returns to the clicked link


def test_a_failing_budget_page_is_not_served_as_the_gate(rdb, monkeypatch):
    """Flask answering 500 must produce the fallback, not Flask's error page relabelled 200.

    When Redis is unreachable the loopback /budget call returns 500, and the addon used to
    copy `resp.content` through with a hardcoded 200 -- so a gated origin served a raw
    Werkzeug error page and called it success. The real site is still never reached, so
    this is presentation rather than a bypass, but "500 body, 200 status" is a lie the
    browser has no way to see through.
    """
    class Failing:
        status_code = 500
        content = b"<html><h1>500 Internal Server Error</h1></html>"
    monkeypatch.setattr(addon.req, "get", lambda url, timeout=None: Failing())

    f = mkflow("www.reddit.com", "/r/python", resp=False,
               headers={"Sec-Fetch-Mode": "navigate"})
    addon.BudgetAddon().request(f)

    assert f.response.status_code == 200
    assert b"unreachable" in f.response.content
    assert b"500 Internal Server Error" not in f.response.content


def test_no_session_subrequest_is_dropped_quietly(rdb):
    f = mkflow("www.reddit.com", "/api/thing", resp=False)   # no navigate header
    addon.BudgetAddon().request(f)
    assert f.response.status_code == 503


def test_active_session_passes_through(rdb, session):
    session("reddit", "active")
    f = mkflow("www.reddit.com", "/r/python", resp=False,
               headers={"Sec-Fetch-Mode": "navigate"})
    addon.BudgetAddon().request(f)
    assert f.response is None                 # untouched -> goes to the real site


def test_regular_profile_is_flat_blocked(rdb):
    f = mkflow("www.reddit.com", "/", resp=False,
               headers={"User-Agent": "Mozilla/5.0 regular-profile"})
    addon.BudgetAddon().request(f)
    assert f.response.status_code == 200
    assert b"Blocked" in f.response.content


def test_cross_site_post_to_budget_is_rejected(rdb):
    """CSRF: a forged POST from another site must not drive budget state."""
    f = mkflow("www.reddit.com", "/budget/enter?site=reddit", resp=False, method="POST",
               headers={"Sec-Fetch-Site": "cross-site"})
    addon.BudgetAddon().request(f)
    assert f.response.status_code == 403


# ---------- monitoring pages are not readable by page scripts ----------

def _probe(path, headers, method="GET"):
    f = mkflow("www.reddit.com", path, resp=False, headers=headers, method=method)
    addon.BudgetAddon().request(f)
    return f.response.status_code if f.response else None      # None = allowed through

SCRIPT = {"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors"}   # what fetch() sends
NAV = {"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}
IFRAME = {"Sec-Fetch-Dest": "iframe", "Sec-Fetch-Mode": "navigate"}   # a navigation a script CAN cause

@pytest.mark.parametrize("path", [
    "/budget/devices?fmt=json", "/budget/stats", "/budget/health?fmt=json",
    "/budget/remaining", "/budget/boot-ack",
])
@pytest.mark.parametrize("hdrs", [SCRIPT, NAV, IFRAME])
def test_monitoring_pages_are_not_served_on_a_gated_origin(rdb, path, hdrs):
    """They live on the box's own origin now. However the request is made — script,
    navigation or iframe — this origin must never return their content, so there is
    nothing left for a same-origin script to read."""
    rdb.set("monitor_origin", "http://100.64.0.1:5000")
    assert _probe(path, hdrs) == 302

@pytest.mark.parametrize("path", ["/budget/devices", "/budget/stats", "/budget/health"])
def test_moved_pages_redirect_to_the_box(rdb, path):
    """A stale bookmark should land on the dashboard, not a dead end. Following the
    redirect puts the browser cross-origin, which is the whole point."""
    rdb.set("monitor_origin", "http://100.64.0.1:5000")
    f = mkflow("www.reddit.com", path, resp=False, headers=NAV)
    addon.BudgetAddon().request(f)
    assert f.response.status_code == 302
    assert f.response.headers["Location"] == "http://100.64.0.1:5000" + path[len("/budget"):]

def test_moved_pages_404_when_the_box_origin_is_unknown(rdb):
    """No tailnet address -> no origin to send them to. Still must not serve content."""
    rdb.delete("monitor_origin")
    assert _probe("/budget/devices", NAV) == 404

def test_our_own_pages_poll_with_the_token(rdb):
    rdb.set("feed_token", "SEKRIT")
    assert _probe("/budget/feed?t=SEKRIT", SCRIPT) != 403
    assert _probe("/budget/feed?t=WRONG", SCRIPT) == 403
    assert _probe("/budget/feed", SCRIPT) == 403

def test_missing_token_does_not_open_the_door(rdb):
    """If no token is set, an empty ?t= must still be rejected, not treated as a match."""
    rdb.delete("ui_token", "feed_token")
    assert _probe("/budget/feed?t=", SCRIPT) == 403

def test_gate_and_heartbeat_stay_reachable(rdb):
    """The gate must render in place of a site, and the injected heartbeat runs on the
    site's own pages — neither is a navigation to a monitoring page."""
    assert _probe("/budget?site=reddit", NAV) != 403
    assert _probe("/budget/heartbeat?site=reddit", SCRIPT, method="POST") != 403


# ---------- response hook: what gets injected ----------

HTML = "<html><body>page</body></html>"

def test_heartbeat_injected_with_the_right_site(rdb, session):
    session("reddit", "active")
    on = mkflow("www.reddit.com", "/r/x", body=HTML)
    addon.BudgetAddon().response(on)
    text = on.response.text
    assert "/budget/heartbeat" in text
    assert 'var SITE = "reddit"' in text          # charged against the right budget
    assert "__SITE__" not in text                 # placeholder actually substituted
    assert text.index("<body>") < text.index("/budget/heartbeat") < text.index("</body>")


def test_no_injection_without_session(rdb):
    f = mkflow("www.reddit.com", "/r/x", body=HTML)
    addon.BudgetAddon().response(f)
    assert f.response.text == HTML            # untouched


def test_youtube_gets_declutter_during_a_session(rdb, session):
    """Was test_youtube_gets_declutter_and_study_lock; the study half went with study
    mode on 2026-09-16 and the declutter half is the part that was ever used."""
    session("youtube", "active")
    f = mkflow("www.youtube.com", "/", body=HTML)
    addon.BudgetAddon().response(f)
    assert "bp-yt-declutter" in f.response.text          # Shorts/feed surgery
    assert "serviceWorker" in f.response.text            # SW_KILL


def test_facebook_gets_overlay_but_never_the_heartbeat(rdb):
    f = mkflow("www.facebook.com", "/", body=HTML)
    addon.BudgetAddon().response(f)
    assert "cd-fb-cover" in f.response.text              # the feed block
    assert "/budget/heartbeat" not in f.response.text    # no budget, no charging


def test_injection_falls_back_when_no_body_tag(rdb, session):
    """Mobile YouTube ships no </body>; the injection must still land."""
    session("youtube", "active")
    f = mkflow("m.youtube.com", "/", body="<html>no body tag</html>")
    addon.BudgetAddon().response(f)
    text = f.response.text
    assert "/budget/heartbeat" in text
    assert text.rstrip().endswith("</html>")                  # injected BEFORE </html>
    assert text.index("/budget/heartbeat") < text.index("</html>")


def test_non_html_and_budget_pages_are_not_injected(rdb, session):
    session("reddit", "active")
    js = mkflow("www.reddit.com", "/app.js", ctype="application/javascript", body="var a=1;")
    addon.BudgetAddon().response(js)
    assert js.response.text == "var a=1;"

    gate = mkflow("www.reddit.com", "/budget", body=HTML)
    addon.BudgetAddon().response(gate)
    assert gate.response.text == HTML         # don't inject into the gate itself


def test_strict_dynamic_does_not_read_as_unsafe_inline_already_allowing_us():
    """1.5: CSP3 6.7.3.2 -- when the type is script and the source list contains
    'strict-dynamic', the algorithm returns "Does Not Allow" before it reaches the
    'unsafe-inline' branch. The spec lists "'unsafe-inline' 'strict-dynamic'" as an
    example of a list that does NOT allow inline script.

    So this policy used to be returned unchanged on the grounds that unsafe-inline
    already permitted us, and the heartbeat would have been blocked with nothing
    reporting it -- no heartbeat means no time charged while browsing continues.
    """
    f = addon.BudgetAddon._csp_with_nonce
    pol = "script-src 'unsafe-inline' 'strict-dynamic'"
    out = f(pol, "TESTNONCE")
    assert "'nonce-TESTNONCE'" in out, (
        f"strict-dynamic makes unsafe-inline inert for script; a nonce is required. got: {out}")

    # Unchanged where unsafe-inline genuinely does allow us -- otherwise the fix would
    # be satisfied by always adding a nonce, which breaks the site's own inline scripts.
    assert f("script-src 'unsafe-inline'", "N") == "script-src 'unsafe-inline'"
    # And still untouched when a nonce is already present.
    assert f("script-src 'nonce-abc'", "N").count("nonce-") == 2


# --- the time-windowed SNI block ------------------------------------------------------
# This block shipped with no tests at all, and the first thing it did in production was
# fail silently in the one way tests would have caught: the hostname matched, the window
# said no, and nothing was logged because passing through is the quiet path. The window
# had been picked from an assumption about when a phone game gets played (09:00-21:00);
# the observed session was 23:57.

def _at(hour):
    """Epoch seconds at a given local hour, on a fixed date."""
    return time.mktime((2026, 9, 9, hour, 0, 0, 0, 0, -1))


def test_block_covers_subdomains_but_not_lookalikes():
    """The app does not talk to the apex -- it talks to mason.zombsroyale.io. If this
    only matched the bare domain the block would never fire on the traffic that exists.
    The negative case is the F4 class: suffix matching, not substring.
    """
    for h in ("zombsroyale.io", "mason.zombsroyale.io", "a.b.zombsroyale.io"):
        assert addon.host_matches(h, addon.BLOCKED_HOSTS), h
    for h in ("notzombsroyale.io", "zombsroyale.io.evil.com", "zombsroyale.com"):
        assert not addon.host_matches(h, addon.BLOCKED_HOSTS), h


def test_paywall_bypass_mirrors_are_blocked_all_day_but_the_wayback_machine_is_not():
    """PLAN.md, "Paywall bypass": the articles these unlock are gated news, so a mirror
    is an ungated side door into the shared pool. archive.org has other uses and stays
    open; 12ft.io must not catch a lookalike like 112ft.io."""
    for h in ("12ft.io", "www.12ft.io", "1ft.io", "archive.ph", "archive.today",
              "archive.is", "archive.md", "archive.li", "archive.vn", "archive.fo",
              "removepaywall.com", "www.removepaywall.com", "smry.ai"):
        assert addon.host_matches(h, addon.BLOCKED_HOSTS), h
        assert addon.blocked_now(h, _at(3)) and addon.blocked_now(h, _at(15)), h
    for h in ("archive.org", "web.archive.org", "112ft.io", "theatlantic.com",
              "archive.phx.example"):
        assert not addon.host_matches(h, addon.BLOCKED_HOSTS), h


def test_shipped_window_covers_the_hour_it_was_actually_played():
    """The regression. 23:57 is the only timestamp here with evidence behind it."""
    assert addon.blocked_now("mason.zombsroyale.io", _at(23)), (
        "the observed play time is outside the shipped window -- the block cannot fire")
    for h in range(24):
        assert addon.blocked_now("mason.zombsroyale.io", _at(h)), h


def test_window_arithmetic_still_works_for_narrower_windows(monkeypatch):
    """0-24 exercises only one branch. The wrap-around case is the one that is easy to
    get backwards, and it stays reachable config, so it stays tested.
    """
    monkeypatch.setattr(addon, "BLOCK_FROM_HOUR", 9)
    monkeypatch.setattr(addon, "BLOCK_TO_HOUR", 21)
    assert addon.blocked_now("zombsroyale.io", _at(9))        # inclusive
    assert addon.blocked_now("zombsroyale.io", _at(20))
    assert not addon.blocked_now("zombsroyale.io", _at(21))   # exclusive
    assert not addon.blocked_now("zombsroyale.io", _at(23))

    monkeypatch.setattr(addon, "BLOCK_FROM_HOUR", 21)         # wraps midnight
    monkeypatch.setattr(addon, "BLOCK_TO_HOUR", 9)
    assert addon.blocked_now("zombsroyale.io", _at(23))
    assert addon.blocked_now("zombsroyale.io", _at(2))
    assert addon.blocked_now("zombsroyale.io", _at(8))
    assert not addon.blocked_now("zombsroyale.io", _at(14))


def test_unblocked_hosts_are_never_blocked_at_any_hour():
    for h in range(24):
        assert not addon.blocked_now("www.reddit.com", _at(h))
        assert not addon.blocked_now("", _at(h))


class _Hello:
    """Stands in for mitmproxy's ClientHelloData."""
    def __init__(self, sni):
        self.client_hello = type("CH", (), {"sni": sni})()
        self.ignore_connection = False


def test_tls_clienthello_only_ever_widens():
    """The property that makes this hook safe to have: no input causes it to intercept
    something it otherwise would not. It either passes traffic through untouched or
    leaves mitmproxy's own --allow-hosts decision alone.
    """
    a = addon.BudgetAddon()
    for sni in ("www.reddit.com", "example.com", "", None, "mason.zombsroyale.io"):
        d = _Hello(sni)
        a.tls_clienthello(d)
        assert d.ignore_connection in (True, False)
        if d.ignore_connection:
            assert addon.host_matches(sni, addon.BLOCKED_HOSTS + addon.WITNESS_HOSTS), sni


def test_blocked_host_inside_the_window_is_left_to_fail_certificate_validation():
    """Inside the window the hook must NOT set ignore_connection -- the whole mechanism
    is that the proxy intercepts and the client refuses the cert it cannot chain.
    Passing through here would be a fail-open that looks identical in the journal.
    """
    d = _Hello("mason.zombsroyale.io")
    addon.BudgetAddon().tls_clienthello(d)
    assert not d.ignore_connection


def test_a_broken_hook_cannot_take_the_proxy_down():
    """tools/audit-tests.py flagged this one: it asserted nothing at all, so it passed
    whether or not the hook swallowed the error. "Does not raise" is a real property, but
    it has to be stated -- and the interesting half is what the hook does with the
    failure, which is report it rather than discard it."""
    before = len(addon._ERRORS) if hasattr(addon, "_ERRORS") else None
    d = _Hello("mason.zombsroyale.io")
    del d.client_hello                     # whatever mitmproxy hands us, this must not raise
    addon.BudgetAddon().tls_clienthello(d)
    assert d.ignore_connection is False, "a broken hook must not silently pass traffic"
    if before is not None:
        assert len(addon._ERRORS) > before, "the failure was swallowed without being counted"


def test_watch_sni_ships_empty():
    """It writes hostnames to the journal. It is a probe, not a control, and its question
    is answered; leaving it populated logs traffic for every device on the tailnet.
    """
    assert addon.WATCH_SNI == [], "the SNI probe is still on"


def test_window_label_reads_honestly():
    assert addon.window_label() == "all day"


def test_blocked_host_is_refused_in_band_not_left_to_the_client():
    """The one the original block got wrong. Every test written for it asserted proxy
    STATE -- that ignore_connection stayed False, that a log line appeared -- and every
    one passed while the game ran perfectly, because the actual enforcement had been
    delegated to a client that turned out to trust our CA and play on.

    So this asserts the outcome instead: a request that reaches request() at all came
    from a client that accepted the forged certificate, and it must not be answered.
    """
    for host, path in (("zombsroyale.io", "/api/config?platform=ios"),
                       ("mason-ipv4.zombsroyale.io", "/gateway/?EIO=4&transport=polling"),
                       ("mason.zombsroyale.io", "/")):
        f = mkflow(host, path, resp=False)
        addon.BudgetAddon().request(f)
        assert f.response is not None, f"{host}{path} was forwarded upstream"
        assert f.response.status_code == 403, host

    # And the check is specific: it must not swallow anything else.
    ok = mkflow("www.reddit.com", "/", resp=False)
    addon.BudgetAddon().request(ok)
    assert ok.response is None or ok.response.status_code != 403


def test_block_does_not_fire_outside_the_window(monkeypatch):
    """The 403 is inside the same clock as everything else."""
    monkeypatch.setattr(addon, "BLOCK_FROM_HOUR", 9)
    monkeypatch.setattr(addon, "BLOCK_TO_HOUR", 10)
    monkeypatch.setattr(addon, "blocked_now", lambda h, now=None: False)
    f = mkflow("zombsroyale.io", "/api/config", resp=False)
    addon.BudgetAddon().request(f)
    assert f.response is None or f.response.status_code != 403


def test_the_time_warning_does_not_cover_the_top_of_the_page():
    """It used to be position:fixed;top:0;left:0;right:0 -- a full-width band sitting
    exactly where YouTube's and Reddit's search bars are. pointer-events:none meant it
    never blocked a click, only the sight of what you were clicking, which in practice is
    the same complaint. Both the last-minute warning and the persistent wind-down ribbon
    did it; the wind-down one for the whole tapering period.
    """
    js = addon.HEARTBEAT_SCRIPT
    for el in ("#bp-timewarn", "#bp-winddown"):
        i = js.index(el + "{")
        rule = js[i:js.index("}", i)]
        assert "top:0" not in rule, f"{el} is anchored to the top of the viewport again"
        assert "pointer-events:none" in rule, el

    # The warning is a frame; the readable part is a corner pill.
    assert "inset:0" in js[js.index("#bp-timewarn{"):js.index("}", js.index("#bp-timewarn{"))]
    assert "#bp-timepill{" in js

    # Escalation exists and animates opacity only -- animating the box-shadow repaints the
    # whole viewport each frame, which is what made the frost overlay unusable.
    assert "bp-urgent" in js and "@keyframes bp-pulse" in js
    kf = js[js.index("@keyframes bp-pulse"):]
    kf = kf[:kf.index("}}") + 2]
    assert "opacity" in kf and "box-shadow" not in kf, kf

    # Non-ASCII must be \u-escaped: this is injected into pages whose charset we do not
    # control, and a literal glyph mojibakes on any of them that is not UTF-8.
    body = js[js.index("var WARN_AT"):js.index("function hideWd()")]
    assert all(ord(c) < 128 for c in body), "literal non-ASCII in the injected script"


def test_the_two_blocklists_are_the_same_list():
    """A blocked host has to be in BOTH lists, and nothing checked that they agreed.

    gen_allow_hosts.BLOCKED puts a host into --allow-hosts, so mitmproxy intercepts it.
    addon.BLOCKED_HOSTS is what request() checks before returning the 403. Each half is
    useless without the other, and each way of drifting fails differently:

      only in BLOCKED        intercepted, but request() does not recognise it and FORWARDS
                             it -- the F40 failure again, for any app that accepts the cert
      only in BLOCKED_HOSTS  never intercepted at all, so it passes straight through

    Found while adding 4chan, which is the moment a mismatch would have been introduced.
    """
    import importlib.util, os
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location("g", os.path.join(here, "deploy", "gen_allow_hosts.py"))
    g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
    assert set(addon.BLOCKED_HOSTS) == set(g.BLOCKED), (
        f"only in the addon: {sorted(set(addon.BLOCKED_HOSTS) - set(g.BLOCKED))}; "
        f"only in the generator: {sorted(set(g.BLOCKED) - set(addon.BLOCKED_HOSTS))}")


def test_4chan_is_blocked_across_its_domains():
    """Boards, the SFW alias domain, and the image CDN. Blocking only the first leaves
    images and the alias loading."""
    for h in ("4chan.org", "boards.4chan.org", "4channel.org", "i.4cdn.org", "s.4cdn.org"):
        assert addon.blocked_now(h), h
    for h in ("not4chan.org", "4chan.org.evil.com"):
        assert not addon.blocked_now(h), h


# --- the Google witness (PLAN.md): a stopwatch on www.google.com, never a decryption ------

class _WHello(_Hello):
    """A ClientHelloData with the real client attached, as the TLS layer hands it over."""
    def __init__(self, sni, cid="c1", peer=("100.64.0.9", 5555)):
        super().__init__(sni)
        self.context = type("Ctx", (), {"client": type("Cl", (), {"id": cid, "peername": peer})()})()


@pytest.fixture()
def wit(rdb, monkeypatch):
    """Fresh witness state on a fresh redis, and the accounting zone pinned to UTC."""
    for d in (addon._WIT_OPEN, addon._WIT_IVALS, addon._WIT_PENDING):
        d.clear()
    addon._WIT_AT[0] = 0.0
    monkeypatch.setattr(addon, "TAIL", 0.0)
    rdb.set("tz_accounting", "UTC")
    addon._zones_bust()
    yield rdb
    for d in (addon._WIT_OPEN, addon._WIT_IVALS, addon._WIT_PENDING):
        d.clear()
    addon._zones_bust()


T0 = 1_800_000_000 - (1_800_000_000 % 3600)       # an exact UTC hour boundary


def _wit_seconds(rdb):
    return {k: float(rdb.get(k)) for k in rdb.scan_iter("witness_hour:*")}


def test_witness_host_is_passed_through_unread(wit):
    d = _WHello("www.google.com")
    addon.BudgetAddon().tls_clienthello(d)
    assert d.ignore_connection is True
    assert addon._WIT_OPEN["c1"][0] == "100.64.0.9"


@pytest.mark.parametrize("sni", ["accounts.google.com", "mail.google.com", "google.com",
                                 "www.google.com.evil.io", "evilwww.google.com",
                                 "news.google.com", "drive.google.com"])
def test_only_www_google_com_is_a_witness(wit, sni):
    """Bare google.com would catch accounts./mail./drive.; news.google.com is already
    vouched-for and gated and must stay intercepted (the hook leaves it alone)."""
    assert not addon.host_matches(sni, addon.WITNESS_HOSTS)
    d = _WHello(sni)
    addon.BudgetAddon().tls_clienthello(d)
    assert d.ignore_connection is False
    assert not addon._WIT_OPEN


def test_a_failing_recorder_cannot_stop_the_passthrough(wit, monkeypatch):
    """ignore_connection is set BEFORE recording, and recording has its own try: a bug in
    the stopwatch must never turn into an intercepted (and so refused) Google."""
    def boom(*a, **k):
        raise RuntimeError("recorder broke")
    monkeypatch.setattr(addon, "witness_open", boom)
    before = int(wit.get("proxy_errors") or 0)
    d = _WHello("www.google.com")
    addon.BudgetAddon().tls_clienthello(d)
    assert d.ignore_connection is True
    assert int(wit.get("proxy_errors")) == before + 1, "the failure was swallowed uncounted"
    # and a context that is missing entirely
    d2 = _Hello("www.google.com")
    addon.BudgetAddon().tls_clienthello(d2)
    assert d2.ignore_connection is True


def test_overlapping_connections_count_once(wit):
    addon.witness_open("a", "1.1.1.1", T0)
    addon.witness_open("b", "1.1.1.1", T0 + 60)
    addon.witness_close("a", T0 + 300, now=T0 + 300)       # [0, 300]
    addon.witness_close("b", T0 + 420, now=T0 + 420)       # [60, 420] -> union [0, 420]
    addon.witness_flush(T0 + 500, force=True)
    assert _wit_seconds(wit) == {f"witness_hour:{time.strftime('%Y-%m-%d', time.gmtime(T0))}"
                                 f":{time.strftime('%H', time.gmtime(T0))}:google:1.1.1.1": 420.0}


def test_flush_is_incremental_not_doubled(wit):
    addon.witness_open("a", "1.1.1.1", T0)
    addon.witness_close("a", T0 + 100, now=T0 + 100)
    addon.witness_flush(T0 + 200, force=True)
    addon.witness_flush(T0 + 300, force=True)              # nothing new: must not re-add
    addon.witness_open("b", "1.1.1.1", T0 + 400)
    addon.witness_close("b", T0 + 450, now=T0 + 450)
    addon.witness_flush(T0 + 500, force=True)
    assert list(_wit_seconds(wit).values()) == [150.0]


def test_tail_is_subtracted_per_connection(wit, monkeypatch):
    monkeypatch.setattr(addon, "TAIL", 30.0)
    addon.witness_open("a", "1.1.1.1", T0)
    addon.witness_close("a", T0 + 100, now=T0 + 100)
    addon.witness_open("b", "1.1.1.1", T0 + 200)
    addon.witness_close("b", T0 + 220, now=T0 + 220)       # shorter than TAIL: counts nothing
    addon.witness_flush(T0 + 300, force=True)
    assert list(_wit_seconds(wit).values()) == [70.0]


def test_a_close_with_no_matching_open_is_ignored(wit):
    addon.witness_close("never-opened", T0 + 50, now=T0 + 50)
    addon.witness_flush(T0 + 100, force=True)
    assert _wit_seconds(wit) == {} and not addon._WIT_IVALS


def test_an_interval_is_split_at_the_hour_in_the_accounting_zone(wit):
    """Pacific/Kiritimati is UTC+14: its local midnight is 10:00 UTC, so a connection that
    straddles 10:00 UTC straddles the day too. A writer on the box's clock would book all
    of it under one day -- the 2026-09-16 failure, for a new key."""
    wit.set("tz_accounting", "Pacific/Kiritimati")
    addon._zones_bust()
    mid = 1_781_000_000 - (1_781_000_000 % 86400) + 10 * 3600       # 10:00 UTC on some day
    addon.witness_open("a", "1.1.1.1", mid - 100)
    addon.witness_close("a", mid + 200, now=mid + 200)
    addon.witness_flush(mid + 300, force=True)
    from datetime import datetime
    from zoneinfo import ZoneInfo
    z = ZoneInfo("Pacific/Kiritimati")
    before = datetime.fromtimestamp(mid - 1, z)
    after = datetime.fromtimestamp(mid, z)
    assert before.strftime("%Y-%m-%d") != after.strftime("%Y-%m-%d")
    got = _wit_seconds(wit)
    assert got == {
        f"witness_hour:{before:%Y-%m-%d}:{before:%H}:google:1.1.1.1": 100.0,
        f"witness_hour:{after:%Y-%m-%d}:{after:%H}:google:1.1.1.1": 200.0}


def test_witness_keys_carry_a_400_day_ttl_and_nothing_else_is_written(wit):
    wit.set("canary", "1")
    addon.witness_open("a", "::ffff:100.64.0.9", T0)
    addon.witness_close("a", T0 + 90, now=T0 + 90)
    addon.witness_flush(T0 + 100, force=True)
    keys = set(wit.scan_iter("*")) - {"tz_accounting"}
    assert keys - {"canary"} == {k for k in keys if k.startswith("witness_hour:")} != set()
    for k in keys - {"canary"}:
        assert k.endswith(":google:100.64.0.9"), "the IPv4-mapped prefix was not normalised"
        assert 399 * 86400 < wit.ttl(k) <= 400 * 86400


def test_witness_flushes_at_most_once_a_minute(wit):
    addon.witness_open("a", "1.1.1.1", T0)
    addon.witness_close("a", T0 + 10, now=T0 + 100)
    assert len(_wit_seconds(wit)) == 1
    addon.witness_open("b", "1.1.1.1", T0 + 200)
    addon.witness_close("b", T0 + 220, now=T0 + 130)          # 30 s after the last write
    assert list(_wit_seconds(wit).values()) == [10.0], "wrote again inside a minute"
    addon.witness_flush(T0 + 161)
    assert list(_wit_seconds(wit).values()) == [30.0]


def test_the_open_table_is_bounded_and_stale_opens_are_dropped(wit):
    for i in range(addon.WITNESS_MAX_OPEN + 50):
        addon.witness_open(f"c{i}", "1.1.1.1", T0 + i)
    assert len(addon._WIT_OPEN) <= addon.WITNESS_MAX_OPEN
    assert "c0" not in addon._WIT_OPEN and f"c{addon.WITNESS_MAX_OPEN + 49}" in addon._WIT_OPEN
    addon.witness_open("fresh", "1.1.1.1", T0 + 3 * 3600)
    assert set(addon._WIT_OPEN) == {"fresh"}, "opens older than 2 h survived"


def test_a_redis_outage_loses_nothing_and_does_not_retry_every_close(wit, monkeypatch):
    real = addon.r
    class Down:
        def pipeline(self):
            raise ConnectionError("down")
    monkeypatch.setattr(addon, "r", Down())
    addon.witness_open("a", "1.1.1.1", T0)
    addon.witness_close("a", T0 + 100, now=T0 + 100)
    assert addon._WIT_AT[0] == T0 + 100, "a failed write must still advance the flush clock"
    monkeypatch.setattr(addon, "r", real)
    addon.witness_flush(T0 + 200)
    assert list(_wit_seconds(real).values()) == [100.0]


def test_client_disconnected_closes_the_interval_even_for_an_ignored_connection(wit):
    a = addon.BudgetAddon()
    a.tls_clienthello(_WHello("www.google.com", cid="x"))
    client = type("Cl", (), {"id": "x", "timestamp_end": time.time() + 42})()
    a.client_disconnected(client)
    assert "x" not in addon._WIT_OPEN
    client.timestamp_end = None                     # and a missing end must not raise
    a.client_disconnected(client)


def test_a_long_session_is_not_recounted_by_later_flushes(wit):
    """The review's reproduction, pinned. One client's overlapping connections merge into
    [0, 2.5 h]; an hour of ordinary closes afterwards must not add a second to it. The
    first version re-counted the early hours on every flush once their bookkeeping aged
    out: 9,000 s of use read 221,430 s."""
    addon.witness_open("a", "1.1.1.1", T0)
    addon.witness_open("b", "1.1.1.1", T0 + 3000)
    addon.witness_close("a", T0 + 3600, now=T0 + 3600)
    addon.witness_close("b", T0 + 9000, now=T0 + 9000)
    for i in range(60):
        t = T0 + 3 * 3600 + 60 * i + 60
        addon.witness_open(f"x{i}", "1.1.1.1", t - 1)
        addon.witness_close(f"x{i}", t - 0.5, now=t)
    addon.witness_flush(T0 + 5 * 3600, force=True)
    assert sum(_wit_seconds(wit).values()) == pytest.approx(9000 + 60 * 0.5)


def test_a_long_open_connection_does_not_recount_an_older_neighbour(wit):
    """Merged intervals are forgotten after 2 h -- but not while a connection that could
    overlap them is still open, or its close would count that time a second time."""
    addon.witness_open("long", "1.1.1.1", T0)                  # held open for 3 h
    addon.witness_open("short", "1.1.1.1", T0 + 60)
    addon.witness_open("mid", "1.1.1.1", T0 + 700)
    addon.witness_close("short", T0 + 600, now=T0 + 600)        # [60, 600]
    # 2.5 h in: [60, 600] is more than 2 h old, but "long" could still overlap it
    addon.witness_close("mid", T0 + 2.5 * 3600, now=T0 + 2.5 * 3600)
    addon.witness_close("long", T0 + 3 * 3600, now=T0 + 3 * 3600)
    addon.witness_flush(T0 + 3 * 3600 + 10, force=True)
    one = sum(v for k, v in _wit_seconds(wit).items() if k.endswith(":1.1.1.1"))
    assert one == pytest.approx(3 * 3600)


def test_the_tail_of_a_session_is_written_without_another_google_close(wit):
    """Flushes used to happen only inside a Google close, so the last minute of a session
    sat in memory until the next one -- tomorrow, or never if the proxy restarted. Any
    client connection now flushes, and shutdown forces it."""
    a = addon.BudgetAddon()
    addon.witness_open("a", "1.1.1.1", T0)
    addon.witness_close("a", T0 + 10, now=T0 + 10)             # written (first flush)
    addon.witness_open("b", "1.1.1.1", T0 + 20)
    addon.witness_close("b", T0 + 50, now=T0 + 50)             # held: inside the minute
    assert list(_wit_seconds(wit).values()) == [10.0]
    addon._WIT_AT[0] = time.time() - 61                       # a minute passes
    a.client_connected(type("Cl", (), {"peername": ("100.64.0.5", 1)})())
    assert list(_wit_seconds(wit).values()) == [40.0]
    addon.witness_open("c", "1.1.1.1", T0 + 60)
    addon.witness_close("c", T0 + 70, now=time.time())         # held again
    a.done()
    assert list(_wit_seconds(wit).values()) == [50.0]


def _plain(url, method="GET"):
    f = tflow.tflow()
    f.request.method = method
    f.request.url = url
    return f


def test_plain_http_google_is_answered_here_and_never_logged_with_its_query(wit):
    f = _plain("http://www.google.com/search?q=private+question")
    addon.BudgetAddon().requestheaders(f)
    assert f.response is not None and f.response.status_code == 301
    assert f.response.headers["Location"] == "https://www.google.com/search?q=private+question"
    assert f.request.path == "/", "the query would reach mitmdump's request log"


@pytest.mark.parametrize("url,method", [
    ("https://www.google.com/search?q=x", "GET"),       # TLS: never parsed in practice
    ("http://www.google.com:443", "CONNECT"),           # the regular proxy's tunnel request
    ("http://accounts.google.com/", "GET"),
    ("http://news.google.com/", "GET"),
    ("http://www.google.com.evil.io/", "GET"),
])
def test_only_plain_http_www_google_com_is_answered(wit, url, method):
    f = _plain(url, method)
    path = f.request.path
    addon.BudgetAddon().requestheaders(f)
    assert f.response is None and f.request.path == path


def test_audit_witness_silent_is_per_client(wit, tmp_path):
    """Run the audit's witness block against db 15. The laptop's regular-proxy searches
    must not mask a phone whose witness has gone quiet."""
    import shutil, subprocess
    from pathlib import Path
    if not shutil.which("redis-cli"):
        pytest.skip("needs redis-cli")
    found = sorted((Path(__file__).resolve().parent.parent / "deploy").glob("*-audit.sh"))
    assert len(found) == 1, f"expected one audit script, found {found}"
    src = found[0].read_text()
    a = src.index("# The Google witness (PLAN.md)")
    b = src.index("# --- does the RUNNING BOX match what the repo claims?")
    assert "note witness_silent" in src[a:b]
    block = tmp_path / "block.sh"
    block.write_text(src[a:b])
    harness = ('set -u\nredis-cli() { command redis-cli -n 15 "$@"; }\n'
               'dkey() { date -d "$1 days ago" +%F; }\n'
               '_num() { local v="${1//[^0-9]/}"; echo "${v:-0}"; }\n'
               'note() { echo "NOTE[$1]"; }\nsource "$1"\necho END\n')
    def run():
        out = subprocess.run(["bash", "-c", harness, "h", str(block)],
                             capture_output=True, text=True)
        assert out.stdout.strip().endswith("END"), out.stderr
        return "NOTE[witness_silent]" in out.stdout
    now = int(time.time())
    day = lambda n: time.strftime("%Y-%m-%d", time.localtime(now - n * 86400))
    wit.flushdb()
    wit.hset("client_last_seen", mapping={"100.64.0.9": now, "100.64.0.20": now})
    wit.set("witness_watch_since", now - 4 * 86400)
    assert run(), "nothing recorded by anyone: the from-day-one case"
    wit.set(f"witness_hour:{day(0)}:09:google:100.64.0.20", 5)      # laptop records today
    assert not run(), "a client that never recorded is not judged while another does"
    wit.set(f"witness_hour:{day(9)}:09:google:100.64.0.9", 5)       # phone used to record
    assert run(), "the laptop masked the phone's dead witness"
    wit.hset("client_last_seen", "100.64.0.9", now - 5 * 86400)
    assert not run(), "a device away for days is not judged by its silence"
    wit.hset("client_last_seen", "100.64.0.9", now)
    wit.set(f"witness_hour:{day(1)}:21:google:100.64.0.9", 5)
    assert not run()
    wit.set("witness_watch_since", now - 3600)
    wit.delete(f"witness_hour:{day(1)}:21:google:100.64.0.9")
    assert not run(), "fired before the witness had watched for 3 days"


def test_a_gate_with_a_query_string_is_not_injected_during_a_session(rdb, session):
    """Same bug as test_instagram's, on a site injected only during a session."""
    session("reddit", "active")
    gate = mkflow("www.reddit.com", "/budget?site=reddit", body=HTML)
    addon.BudgetAddon().response(gate)
    assert gate.response.text == HTML
