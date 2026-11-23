"""Browser Tetris, Vimeo and SoundCloud join the shared `main` pool (PLAN.md, "Tetris,
Vimeo, SoundCloud -- three additions, one rotation").

None of them gets a site of its own (the chart's six-colour ceiling), so they merge into
the puzzmo / youtube / spotify entries, whose KEYS stay because Redis history is keyed by
them. The two apex sites are the interesting part: the CA vouches for the apex (and so
every subdomain, RFC 5280) but --allow-hosts decrypts exact hosts only, so embeds, API
hosts and checkout stay tunneled.
"""
import glob
import os
import re
import subprocess
import sys
import time

import pytest
from mitmproxy.test import tflow

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "deploy"))
import addon  # noqa: E402
import app as budget  # noqa: E402
import gen_allow_hosts  # noqa: E402

HTML = "<html><body>page</body></html>"
NAV = {"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}
IFRAME = {"Sec-Fetch-Dest": "iframe", "Sec-Fetch-Mode": "navigate"}
SAME_FRAME = {**IFRAME, "Sec-Fetch-Site": "same-origin"}
CROSS_FRAME = {**IFRAME, "Sec-Fetch-Site": "cross-site"}
GAME_FRAME = "/resources/project-freetetrisorg/game/game-1/target-desktop/game.html"


@pytest.fixture()
def rdb(rdb, monkeypatch):
    """conftest's db-15 client (which also points app.py at it), shared with the addon."""
    monkeypatch.setattr(addon, "r", rdb)
    monkeypatch.setattr(addon, "_SHADOW", {})
    return rdb


@pytest.fixture(autouse=True)
def _no_ambient_forwarding(monkeypatch):
    def refuse(url, *a, **k):
        raise addon.req.exceptions.ConnectionError(f"ambient forwarding blocked: {url}")
    monkeypatch.setattr(addon.req, "get", refuse)
    monkeypatch.setattr(addon.req, "post", refuse)


def mkflow(host, path="/", body=HTML, headers=None):
    f = tflow.tflow(resp=True)
    f.request.host = host
    f.request.path = path
    for k, v in (headers or {}).items():
        f.request.headers[k] = v
    f.response.headers["content-type"] = "text/html"
    f.response.text = body
    return f


def live_session(rdb, site):
    rdb.set(f"active_token:{site}", "tok-" + site)
    rdb.set(f"session:tok-{site}", "active")


def injected(rdb, host, site, path="/", headers=None):
    live_session(rdb, site)
    f = mkflow(host, path, headers=headers)
    addon.BudgetAddon().response(f)
    return f.response.text


def unit_regex():
    # Named by glob so this file is identical in both repos: the unit's name differs.
    units = glob.glob(os.path.join(ROOT, "deploy", "*-proxy.service"))
    assert len(units) == 1, units
    text = open(units[0]).read()
    m = re.search(r'--allow-hosts "([^"]*)"', text)
    assert m, "no --allow-hosts in the unit; every assertion below would be vacuous"
    return re.compile(m.group(1).replace("$$", "$"))


def generator_regex():
    return re.compile("|".join(gen_allow_hosts.host_pattern(h)
                               for h in gen_allow_hosts.decrypt_hosts()))


def constraint_names():
    """The names the CA would be permitted, parsed from the emitted openssl fragment."""
    names = re.findall(r"^permitted;DNS\.\d+=(.+)$", gen_allow_hosts.name_constraints(), re.M)
    assert len(names) > 90, "name_constraints() parsed to almost nothing; assertions are vacuous"
    return names


# ---------- Tetris: four hosts into the puzzmo entry ----------

@pytest.mark.parametrize("host", ["www.freetetris.org", "freetetris.org", "play.tetris.com",
                                  "tetris.com", "www.tetris.com", "tetr.io", "jstris.jezevec10.com",
                                  "www.puzzmo.com"])
def test_tetris_hosts_are_budgeted_in_the_puzzmo_entry(host):
    assert addon.site_for_host(host) == "puzzmo"


@pytest.mark.parametrize("host", ["jezevec10.com", "www.jezevec10.com", "blog.jezevec10.com",
                                  "freetetris.org.evil.io", "notfreetetris.org", "evil-tetr.io",
                                  "tetr.io.evil.io", "tetris.io", "nottetris.com"])
def test_lookalikes_and_the_authors_other_domain_are_not_gated(host):
    """jstris lives on a subdomain of the author's personal domain. Gating (or vouching
    for) bare jezevec10.com would sweep in everything else they host."""
    assert addon.site_for_host(host) is None, host


def test_a_top_level_tetris_page_is_injected(rdb):
    text = injected(rdb, "www.freetetris.org", "puzzmo", "/", headers=NAV)
    assert "/budget/heartbeat" in text
    assert 'var SITE = "puzzmo"' in text


# ---------- frames: a same-origin frame rides its parent's heartbeat ----------
#
# PLAN.md first claimed injection already keyed on Sec-Fetch-Dest: document. It did not --
# that keying is the /feed check -- so freetetris's same-origin game iframe carried a second
# heartbeat. Skipping it is right ONLY for a frame whose parent is the same gated site. A
# blanket "skip iframes" would make youtube.com/embed/<id> on any other page free viewing.

def test_the_same_origin_game_iframe_is_not_injected(rdb):
    text = injected(rdb, "www.freetetris.org", "puzzmo", GAME_FRAME, headers=SAME_FRAME)
    assert text == HTML, "the game frame got its own heartbeat on top of its parent's"


@pytest.mark.parametrize("dest", ["iframe", "frame"])
def test_same_origin_frames_of_either_kind_are_skipped(rdb, dest):
    h = {"Sec-Fetch-Dest": dest, "Sec-Fetch-Site": "same-origin"}
    assert injected(rdb, "www.reddit.com", "reddit", "/x", headers=h) == HTML


def test_a_cross_site_frame_is_still_injected(rdb):
    """youtube.com/embed/<id> on some other page: nothing meters the parent, so the
    frame's own heartbeat is the only thing that charges it."""
    text = injected(rdb, "www.youtube.com", "youtube", "/embed/abc", headers=CROSS_FRAME)
    assert "/budget/heartbeat" in text


@pytest.mark.parametrize("headers", [
    {"Sec-Fetch-Dest": "iframe"},                                  # no Site header
    {"Sec-Fetch-Site": "same-origin"},                             # no Dest header
    {},                                                            # neither: old webview
    {"Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "same-site"},   # sibling subdomain
    {"Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "same-origin"},   # a plain navigation
], ids=["no-site", "no-dest", "neither", "same-site", "document"])
def test_a_missing_or_different_header_is_injected(rdb, headers):
    """The closed direction: the exemption needs BOTH affirmative signals."""
    assert "/budget/heartbeat" in injected(rdb, "www.freetetris.org", "puzzmo", GAME_FRAME,
                                           headers=headers)


# ---------- player.vimeo.com / w.soundcloud.com: gated top-level, free as embeds ----------

PLAYERS = [("player.vimeo.com", "/video/76979871", "youtube"),
           ("w.soundcloud.com", "/player/?url=https%3A%2F%2Fapi.soundcloud.com%2Ftracks%2F1", "spotify")]
EMBED_DESTS = ["iframe", "frame", "empty", "script", "image", "embed", "object"]


class _Gate:
    status_code = 200
    content = b"<html>THE GATE</html>"


def run_request(flow):
    flow.response = None
    addon.BudgetAddon().request(flow)
    return flow.response


@pytest.mark.parametrize("host,path,site", PLAYERS)
def test_a_player_opened_as_a_page_shows_the_gate(rdb, monkeypatch, host, path, site):
    """Tunneled, a direct player URL plays the media at zero budget: the bypass."""
    monkeypatch.setattr(addon.req, "get", lambda *a, **k: _Gate())
    f = mkflow(host, path, headers=NAV)
    resp = run_request(f)
    assert resp is not None and b"THE GATE" in resp.content


@pytest.mark.parametrize("host,path,site", PLAYERS)
def test_a_player_with_no_fetch_metadata_is_gated_too(rdb, monkeypatch, host, path, site):
    """Missing Sec-Fetch-Dest counts as top-level: omitting the header buys nothing."""
    monkeypatch.setattr(addon.req, "get", lambda *a, **k: _Gate())
    f = mkflow(host, path)
    f.request.headers.pop("Sec-Fetch-Dest", None)
    assert run_request(f) is not None, "a sub-request with no metadata walked through"
    f = mkflow(host, path, headers={"Sec-Fetch-Mode": "navigate"})     # navigation, no Dest
    f.request.headers.pop("Sec-Fetch-Dest", None)
    resp = run_request(f)
    assert resp is not None and b"THE GATE" in resp.content


@pytest.mark.parametrize("dest", EMBED_DESTS)
@pytest.mark.parametrize("host,path,site", PLAYERS)
def test_a_player_embedded_elsewhere_is_untouched(rdb, monkeypatch, host, path, site, dest):
    """No gate, no injection, no CSP surgery or buffering, and NO shadow note: an embed on
    an ungated site feeding the passive meter with no heartbeat to match is exactly what
    trips the dead-man's switch."""
    monkeypatch.setattr(addon.req, "get", lambda *a, **k: _Gate())
    live_session(rdb, site)
    h = {"Sec-Fetch-Dest": dest, "Sec-Fetch-Site": "cross-site"}
    a = addon.BudgetAddon()

    f = mkflow(host, path, headers=h)
    assert run_request(f) is None, "the embed was gated"
    assert not addon._SHADOW, "the embed fed the passive meter"

    f = mkflow(host, path, headers=h)
    f.response.headers["content-security-policy"] = "default-src 'self'"
    a.responseheaders(f)
    assert f.response.headers["content-security-policy"] == "default-src 'self'"
    assert "cooldown_nonce" not in f.metadata
    a.response(f)
    assert f.response.text == HTML, "the embed was injected"


@pytest.mark.parametrize("host,path,site", PLAYERS)
def test_a_player_page_is_injected_and_amended(rdb, host, path, site):
    live_session(rdb, site)
    f = mkflow(host, path, headers=NAV)
    f.response.headers["content-security-policy"] = "default-src 'self'"
    a = addon.BudgetAddon()
    a.responseheaders(f)
    assert "'nonce-" in f.response.headers["content-security-policy"]
    a.response(f)
    assert "/budget/heartbeat" in f.response.text and f'var SITE = "{site}"' in f.response.text


def test_the_player_hosts_are_decrypted_and_the_api_hosts_are_not():
    assert set(addon.TOP_LEVEL_ONLY_HOSTS) <= set(gen_allow_hosts.APEX_PAGE_HOSTS)
    for h in addon.TOP_LEVEL_ONLY_HOSTS:
        assert addon.site_for_host(h) is not None
    # and nothing else in APEX_PAGE_HOSTS is silently an embed: the page hosts are exactly
    # the apexes, m.soundcloud.com and the two players.
    assert set(gen_allow_hosts.APEX_PAGE_HOSTS) == {
        "vimeo.com", "soundcloud.com", "m.soundcloud.com", *addon.TOP_LEVEL_ONLY_HOSTS}


# ---------- buffering ----------

def test_tetris_downloads_stream_but_html_is_buffered():
    """Game bundles and audio are large, and only HTML is ever injected into."""
    for host in ("tetr.io", "www.freetetris.org", "play.tetris.com", "jstris.jezevec10.com"):
        blob = mkflow(host)
        blob.response.headers["content-type"] = "application/octet-stream"
        addon.BudgetAddon().responseheaders(blob)
        assert blob.response.stream is True, host
        doc = mkflow(host)
        addon.BudgetAddon().responseheaders(doc)
        assert doc.response.stream is False, host


# ---------- where "back" and Enter go: the host you were on ----------

def test_enter_returns_to_the_vimeo_page_not_youtube(client, rdb, day):
    resp = client.post("/enter?site=youtube&next=" + "https%3A%2F%2Fvimeo.com%2F76979871")
    assert resp.status_code == 302 and resp.headers["Location"] == "https://vimeo.com/76979871"


@pytest.mark.parametrize("site,url", [
    ("spotify", "https://soundcloud.com/artist/track"),
    ("spotify", "https://m.soundcloud.com/artist/track"),
    ("spotify", "https://w.soundcloud.com/player/?url=x"),
    ("puzzmo", "https://tetr.io/"),
    ("puzzmo", "https://www.freetetris.org/game/"),
    ("puzzmo", "https://play.tetris.com/"),
    ("puzzmo", "https://jstris.jezevec10.com/"),
    ("youtube", "https://player.vimeo.com/video/1"),
])
def test_safe_next_follows_the_merged_entries(site, url):
    assert budget._safe_next(site, url) == url


@pytest.mark.parametrize("site,url", [
    ("youtube", "https://api.vimeo.com/me"),                 # tunneled: not a place to "return" to
    ("spotify", "https://api-v2.soundcloud.com/x"),
    ("spotify", "https://checkout.soundcloud.com/"),
    ("youtube", "https://vimeo.com.evil.io/"),
    ("spotify", "https://notsoundcloud.com/"),
    ("puzzmo", "https://jezevec10.com/"),
    ("puzzmo", "https://tetris.io/"),
    ("puzzmo", "https://freetetris.org.evil.io/"),
    ("youtube", "https://soundcloud.com/"),                  # another entry's host
    ("puzzmo", "https://vimeo.com/"),
    ("youtube", "https://vimeo.com\\@evil.io/"),
])
def test_safe_next_refuses_lookalikes_tunneled_and_foreign_hosts(site, url):
    assert budget._safe_next(site, url) == ""


def test_an_unsafe_next_falls_back_to_the_entrys_home(client, rdb, day):
    resp = client.post("/enter?site=youtube&next=https%3A%2F%2Fvimeo.com.evil.io%2F")
    assert resp.headers["Location"] == budget.SITES["youtube"]["home"]


def _back(client, site, at=None):
    q = f"/stats?from={site}" + (f"&at={at}" if at is not None else "")
    return client.get(q).data.decode()


@pytest.mark.parametrize("site,at", [("youtube", "vimeo.com"), ("spotify", "m.soundcloud.com"),
                                     ("puzzmo", "tetr.io")])
def test_the_dashboard_back_link_follows_the_host(client, rdb, site, at):
    html = _back(client, site, at)
    assert f'href="https://{at}/"' in html
    assert f"?from={site}&amp;at={at}" in html, "the host does not survive stats -> health -> devices"


@pytest.mark.parametrize("at", ["vimeo.com.evil.io", "evil.example", "api.vimeo.com", "VIMEO.com@evil.io",
                                "vimeo.com/x", "vimeo.com:443", "", "soundcloud.com",
                                # Junk that still SUFFIX-matches youtube.com: only the
                                # hostname-shape check keeps it out of an href.
                                'a"onmouseover="x.youtube.com', "a b.youtube.com",
                                "x<script>.youtube.com", "-.youtube.com", ".youtube.com"])
def test_a_forged_back_host_falls_back_to_home(client, rdb, at):
    html = _back(client, "youtube", at)
    home = budget.SITES["youtube"]["home"]
    assert f'href="{home}"' in html
    assert "&amp;at=" not in html


def test_the_gate_footer_carries_the_host_it_saw(client, rdb, day, monkeypatch):
    monkeypatch.setattr(budget, "monitor_origin", lambda *a: "http://100.64.0.1:5000")
    html = client.get("/budget?site=youtube&next=https%3A%2F%2Fvimeo.com%2F1").data.decode()
    assert "/stats?from=youtube&at=vimeo.com" in html
    html = client.get("/budget?site=youtube&next=https%3A%2F%2Fvimeo.com.evil.io%2F1").data.decode()
    assert "at=" not in html.split("/stats?from=youtube")[1][:20]


def test_app_and_addon_agree_about_which_hosts_belong_to_an_entry():
    """app.py cannot import addon (mitmproxy), so its return-URL lists are a second copy.
    Every gated host the addon decrypts must be a valid return target in app.py, and
    nothing the addon never gates may be."""
    for site, cfg in addon.SITES.items():
        if site == "news":
            continue
        for m in cfg["match"]:
            assert budget._host_on_site(site, m), f"{site}: {m} is gated but not a return target"
    for site in ("youtube", "spotify", "puzzmo"):
        acfg = budget.SITES[site]
        for d in acfg.get("also", []) + acfg.get("also_exact", []):
            assert addon.host_matches(d, addon.SITES[site]["match"]), (
                f"{site}: app.py lets Enter return to {d}, which addon.SITES never gates")
    exact = {h for s in ("youtube", "spotify") for h in budget.SITES[s]["also_exact"]}
    assert exact == (set(gen_allow_hosts.APEX_PAGE_HOSTS)), (
        "app.py's exact return hosts must be exactly the apex-only hosts the proxy decrypts")


# ---------- CA constraints and the decrypt allowlist ----------

TETRIS = ["freetetris.org", "tetris.com", "tetr.io", "jstris.jezevec10.com"]


def test_all_four_tetris_hosts_are_vouched_for_and_decrypted():
    names = constraint_names()
    for h in TETRIS:
        assert h in names, f"{h} missing from the CA name constraints"
        assert h in gen_allow_hosts.decrypt_hosts(), f"{h} missing from decrypt_hosts()"
    assert "jezevec10.com" not in names, "bare jezevec10.com would let the CA vouch for the author's whole domain"
    assert "jezevec10.com" not in gen_allow_hosts.decrypt_hosts()
    assert not any(addon.host_matches(n, ["jezevec10.com"]) and n != "jstris.jezevec10.com"
                   for n in names)


def test_the_tetris_hosts_are_in_the_unit_and_the_addon_agrees():
    rx = unit_regex()
    for h in TETRIS + ["www.freetetris.org", "play.tetris.com"]:
        assert rx.search(h), f"the unit does not decrypt {h}"
    for h in ("jezevec10.com", "www.jezevec10.com", "tetris.io", "freetetris.org.evil.io"):
        assert not rx.search(h), f"the unit decrypts {h}"
    puzzmo = addon.SITES["puzzmo"]["match"]
    assert set(TETRIS) <= set(puzzmo), f"addon.SITES['puzzmo'] lacks {set(TETRIS) - set(puzzmo)}"


def test_the_unit_is_what_the_generator_emits_for_the_new_hosts():
    """test_instagram pins the general equality; this one names the new patterns, so a
    stale unit fails with a message about THIS change."""
    out = subprocess.run([sys.executable, os.path.join(ROOT, "deploy", "gen_allow_hosts.py"), "--plain"],
                         capture_output=True, text=True, check=True).stdout.strip()
    assert "^vimeo[.]com([:][0-9]+)?$" in out.split("|")
    assert "^soundcloud[.]com([:][0-9]+)?$" in out.split("|")
    assert "^m[.]soundcloud[.]com([:][0-9]+)?$" in out.split("|")
    assert "^player[.]vimeo[.]com([:][0-9]+)?$" in out.split("|")
    assert "^w[.]soundcloud[.]com([:][0-9]+)?$" in out.split("|")


# ---------- Vimeo / SoundCloud: apex vouched, exact hosts decrypted ----------

DECRYPTED = ["vimeo.com", "soundcloud.com", "m.soundcloud.com", "player.vimeo.com",
             "w.soundcloud.com", "vimeo.com:443", "soundcloud.com:443"]
TUNNELED = ["api.vimeo.com", "api-v2.soundcloud.com",
            "api-mobile.soundcloud.com", "checkout.soundcloud.com", "x.player.vimeo.com",
            "cdn.w.soundcloud.com",
            "www.vimeo.com", "www.soundcloud.com",       # 301s to the apex; never needed
            "vimeo.com.evil.io", "notsoundcloud.com", "evil-vimeo.com"]


@pytest.mark.parametrize("make", [unit_regex, generator_regex], ids=["unit", "generator"])
@pytest.mark.parametrize("host", DECRYPTED)
def test_apex_sites_decrypt_their_page_hosts(make, host):
    assert make().search(host), host


@pytest.mark.parametrize("make", [unit_regex, generator_regex], ids=["unit", "generator"])
@pytest.mark.parametrize("host", TUNNELED)
def test_apex_sites_leave_embeds_apis_and_checkout_tunneled(make, host):
    """api* are the native apps and checkout takes payment: never decrypted. (The two embed
    players ARE decrypted, but only gated top-level; see the PLAYERS tests.)"""
    assert not make().search(host), f"{host} would be decrypted"


def test_the_ca_vouches_for_the_apexes():
    names = constraint_names()
    assert "vimeo.com" in names and "soundcloud.com" in names
    assert "m.soundcloud.com" not in names     # covered by the apex's subtree, not listed
    assert len(names) == 103 == len(set(names))


@pytest.mark.parametrize("host,site", [("vimeo.com", "youtube"), ("soundcloud.com", "spotify"),
                                       ("m.soundcloud.com", "spotify")])
def test_apex_sites_map_to_the_merged_entries(host, site):
    assert addon.site_for_host(host) == site


@pytest.mark.parametrize("host", ["vimeo.com.evil.io", "notsoundcloud.com", "evil-vimeo.com",
                                  "soundcloud.com.evil.io", "notvimeo.com"])
def test_lookalike_apex_hosts_are_not_gated(host):
    assert addon.site_for_host(host) is None, host


# ---------- YOUTUBE_DECLUTTER is keyed by host, SW_KILL by entry ----------

def test_vimeo_gets_sw_kill_but_not_youtubes_selectors(rdb):
    text = injected(rdb, "vimeo.com", "youtube")
    assert "/budget/heartbeat" in text and 'var SITE = "youtube"' in text
    assert "serviceWorker" in text, "a service worker serving pages past the injection is a hole on any site"
    assert "bp-yt-declutter" not in text, "Vimeo was handed YouTube's selectors"


@pytest.mark.parametrize("host", ["www.youtube.com", "m.youtube.com", "youtube.com"])
def test_youtube_still_gets_both(rdb, host):
    text = injected(rdb, host, "youtube")
    assert "serviceWorker" in text
    assert "bp-yt-declutter" in text


def test_soundcloud_gets_the_plain_heartbeat_under_the_spotify_entry(rdb):
    text = injected(rdb, "soundcloud.com", "spotify")
    assert "/budget/heartbeat" in text and 'var SITE = "spotify"' in text
    assert "bp-yt-declutter" not in text


# ---------- the entries: keys unchanged, labels are categories ----------

def test_the_merged_entries_keep_their_keys_and_the_shared_pool():
    """Redis history and chart colours are keyed by these. Renaming one orphans its past."""
    assert list(addon.SITES) == list(budget.SITES), "addon.SITES and app.SITES disagree"
    for key, label, emoji in (("puzzmo", "Games", "🎮"), ("youtube", "Video", "🎬"),
                              ("spotify", "Music", "🎧")):
        cfg = budget.SITES[key]
        assert (cfg["label"], cfg["emoji"]) == (label, emoji), key
        assert cfg["group"] == "main" and budget.pool(key) == "main"
        assert key in budget.pool_sites("main")
    assert budget.SITES["puzzmo"]["budget_seconds"] == 7 * 60
    assert budget.SITES["spotify"]["budget_seconds"] == 7 * 60
    assert budget.SITES["youtube"]["budget_seconds"] == 10 * 60


def test_stats_shows_the_new_labels_over_the_old_history(client, rdb):
    today = time.strftime("%Y-%m-%d")
    for key in ("puzzmo", "youtube", "spotify"):
        rdb.set(f"usage:{today}:{key}", 600)      # ten minutes each, under the OLD keys
    rdb.set("last_charge", time.time() - 60)
    html = client.get("/stats").data.decode()
    for label in ("Games", "Video", "Music"):
        assert label in html, f"/stats does not show {label!r}"
    for old in ("Puzzmo", "Spotify"):
        assert old not in html, f"/stats still shows the old label {old!r}"
    assert "30m" in html, "the history under the old keys no longer renders"


def test_the_gate_names_the_category(client, rdb):
    html = client.get("/budget?site=puzzmo").data.decode()
    assert "Games" in html and "Puzzmo" not in html
