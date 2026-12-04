from flask import Flask, abort, g, has_request_context, jsonify, redirect, request
from markupsafe import Markup
from urllib.parse import urlparse
from collections import Counter, deque
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo, available_timezones
import os
import subprocess
import hashlib
import ipaddress
import json
import math
import re
import random
import redis
# Explicit, because the defaults are the finding: see the client construction below.
from redis.retry import Retry
from redis.backoff import ExponentialWithJitterBackoff
import secrets
import socket
import threading
import time
import traceback
import urllib.request
import uuid
from apscheduler.schedulers.background import BackgroundScheduler
from news_domains import NEWS_DOMAINS

# No CORS: the gate and the injected heartbeat are same-origin with the gated host,
# and the monitoring pages are same-origin with the box. A wildcard
# Access-Control-Allow-Origin only widened the attack surface, and its absence is now
# load-bearing: it is what stops a script on reddit.com reading the monitoring pages
# cross-origin now that they live somewhere else. CSRF on the mutating endpoints is
# enforced at BOTH doors: addon.py rejects cross-site requests to /budget/*, and the
# before_request hook below rejects them on the box's own origin. One of those alone
# only covers the endpoints that happen to be served through it — see the hook.
app = Flask(__name__)
# Redis lives on localhost for the native/Pi deploy; in Docker it's a separate
# service, so honor REDIS_HOST/REDIS_PORT (defaults preserve native behaviour).
# Timeouts and a bounded retry policy. redis-py defaults to THREE retries with
# exponential-with-jitter backoff, so one failing call costs ~3s of mostly sleeping even
# when the failure is an instant ECONNREFUSED. Flask serves this app on a small thread
# pool, so a Redis outage does not degrade it -- it parks every worker in a backoff sleep
# and the dashboard stops answering too, including /health, the page you would go to in
# order to find out what is wrong.
#
# Same setting as addon.py, for the same measured reason (four failing calls: 20.7s at the
# default, 0.039s here; a healthy Redis is unaffected).
r = redis.Redis(host=os.environ.get("REDIS_HOST", "localhost"),
                port=int(os.environ.get("REDIS_PORT", "6379")), decode_responses=True,
                socket_timeout=2, socket_connect_timeout=2,
                retry=Retry(ExponentialWithJitterBackoff(base=0.01, cap=0.05), 1))

# ---------------------------------------------------------------------------
# Cross-origin writes, refused at the box's own door.
#
# addon.py rejects cross-site requests to /budget/*, and that covered every mutating
# endpoint for as long as every one of them was served through the proxy. F3's fix
# rested on a parenthetical — "every endpoint is same-origin" — which was true when it
# was written. F9's third fix then moved the dashboard, and /boot-ack with it, onto the
# box's own origin, which the addon never sees. The check did not break; it stopped
# applying, silently, to the endpoints that moved out from under it.
#
# So the property is not "the proxy rejects cross-site writes". It is "a cross-site
# write is rejected", and it has to hold at every entrance a route has.
#
# WHICH routes are guarded is derived from the app's own routing table: a rule that
# declares any method beyond GET/HEAD/OPTIONS is state-changing, and then *every* one of
# its methods is guarded, not just the unsafe-looking ones. F14 was /exit accepting GET;
# letting the verb stand in for the effect is precisely what let that through. A new POST
# route is therefore covered by existing, rather than by somebody remembering it.
#
# Two signals, because neither covers the other:
#   Origin          sent on cross-origin POSTs; ABSENT on a cross-site <img src> GET
#   Sec-Fetch-Site  sent on both; absent from non-browser clients
# A request carrying neither is allowed: that is what the proxy's own forwarded calls
# look like (addon._forwarded_headers sends Content-Type and nothing else), so the two
# layers stay independent instead of one silently depending on the other.
#
# Not guarded, deliberately: GET /budget can start a cooldown when the pool is already
# drained. It is a read route that happens to have a consequence, the consequence was
# going to happen on the next page load anyway, and guarding it would break the gate.
# ---------------------------------------------------------------------------
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

# Read routes guarded like a write, because the method is not what makes them matter.
#
# This set was called PRIVILEGED_READS and held /feed for a concrete reason: /feed forked
# `sudo iptables` on every request, so an unauthenticated cross-origin GET could make the
# box spawn a privileged process on demand — F7's shape with the write taken out and the
# trigger left in. addon.py gated the same endpoint with a token on the gated origin; the
# box origin had nothing, which was F25's asymmetry one route over.
#
# That reason is gone: the counter read moved onto the scheduler (see sample_acct), so no
# route reaches sudo at all now, and test_no_route_can_reach_sudo asserts it. The name went
# with the reason — a constant called PRIVILEGED_READS listing a route that is no longer
# privileged is the kind of stale label a later reader takes as fact.
#
# /feed stays in the set on the surviving argument, which was never about the fork: it
# reports how much traffic this network is passing, in near real time, and a page on a
# gated site should not be able to read that cross-origin any more than it can read
# /stats. Cheap to keep, and the behavioural test below has something to exercise.
GUARDED_READS = {"/feed"}


def _cross_origin_to_guarded_route():
    rule = request.url_rule
    if rule is None:
        return False                       # unrouted — 404, nothing to guard
    read_only = (rule.methods or set()) <= SAFE_METHODS
    if read_only and str(rule.rule) not in GUARDED_READS:
        return False
    fetch_site = request.headers.get("Sec-Fetch-Site")
    if fetch_site:
        # "none" is a user-initiated navigation (typed, bookmarked) — a page cannot
        # produce it. Anything else foreign ("cross-site", "same-site") is refused.
        return fetch_site not in ("same-origin", "none")
    origin = request.headers.get("Origin")
    if origin:
        # A sandboxed iframe sends Origin: null, which parses to "" and is refused.
        return urlparse(origin).netloc != request.host
    return False


@app.before_request
def _refuse_cross_origin_writes():
    if not _cross_origin_to_guarded_route():
        return None
    # Say WHICH header refused it, in the journal.
    #
    # "cross-origin request blocked" is the whole story the browser gets, and for a box
    # you own that is the wrong amount of information: the dashboard's own "that was me"
    # button started returning this, and from the outside there was no way to tell
    # whether Sec-Fetch-Site said same-site, or Origin disagreed with Host, or the
    # browser had sent Origin: null. Three different bugs, one indistinguishable message.
    # A control that refuses without saying why costs an evening every time it is wrong,
    # and this one guards the box's own pages as well as the gated origin.
    #
    # Journal only, not the response body: the caller already knows what it sent, so this
    # tells an attacker nothing it does not have -- but there is no reason to help a
    # script on a gated origin enumerate the rule either.
    fs = request.headers.get("Sec-Fetch-Site")
    og = request.headers.get("Origin")
    why = (f"Sec-Fetch-Site={fs}" if fs
           else f"Origin={og!r} vs Host={request.host!r}" if og
           else "no Origin and no Sec-Fetch-Site")
    print(f"[CSRF] refused {request.method} {request.path}: {why} "
          f"(ua={request.headers.get('User-Agent', '?')[:60]})", flush=True)
    return ("cross-origin request blocked", 403,
            {"Content-Type": "text/plain; charset=utf-8"})


# The hardening headers addon.py already puts on every response it forwards. The box
# serves the same kind of content on its own origin and was sending none of them — the
# same one-door asymmetry as F25, in the response direction instead of the request one.
#
# Referrer-Policy is the one that was actively leaking rather than merely missing: the
# dashboard links back to the gated site, and a click from /stats sent the box's tailnet
# address to reddit.com in the Referer. HTTP → HTTPS is an upgrade, not a downgrade, so
# the browser default did not withhold it.
#
# It says "same-origin", not "no-referrer", and the difference is a bug this header caused.
# WebKit derives the Origin HEADER from the referrer policy: under no-referrer, Safari
# sends `Origin: null` even on a same-origin form POST. The box origin is plain HTTP, and
# Safari withholds Sec-Fetch-* on insecure origins, so _cross_origin_to_guarded_route()
# fell through to the Origin branch, read null, and refused the dashboard's own
# "that was me" button:
#
#   [CSRF] refused POST /boot-ack: Origin='null' vs Host='<box>:5000'
#   (ua=Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X))
#
# same-origin keeps the entire property that earned the header -- a cross-origin request
# still sends NO Referer, so the tailnet address still never reaches reddit.com -- and
# stops suppressing the referrer on requests the box makes to itself, which it never had
# a reason to do. The gated origin keeps no-referrer: it is HTTPS, Safari sends
# Sec-Fetch-Site there, and its forms were never affected.
#
# The CSP here carries frame-ancestors and NOTHING else on purpose. These pages are built
# from inline <script> and <style>; adding default-src or script-src would break every one
# of them, and framing is the only thing this header is here to stop.
# D5. Two more were here -- X-Content-Type-Options and Cache-Control -- copied from the
# proxy's set for symmetry, with no finding behind either. Removed, because README's
# "None of them are generic best practice adopted in advance" is the sentence that makes
# this whole list mean something, and it was false the moment they were added. The proxy
# keeps both on the gated origin, where they were earned; the token-bearing gate is
# served through it and is still no-store (addon.py).
SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "Referrer-Policy": "same-origin",
}


@app.after_request
def _harden(resp):
    # setdefault, not assignment: a route that has already made its own decision about
    # one of these keeps it.
    for header, value in SECURITY_HEADERS.items():
        resp.headers.setdefault(header, value)
    return resp


# ---------------------------------------------------------------------------
# Where the monitoring pages live.
#
# /stats, /health and /devices used to be served under /budget/* on the GATED site's
# origin, which meant every script on that site was same-origin with them. Two rounds
# of header checks narrowed that (see F9) but could never close it: a script that gets
# one click can window.open a same-origin page and read it, and no header distinguishes
# that from the user opening it themselves.
#
# So they moved. They are now served ONLY on the box's own origin — reachable over the
# tailnet, never through the proxy — which makes a gated site's scripts cross-origin
# with them. With no CORS headers the browser will not hand over a response, and a
# cross-origin window is not readable. That is a boundary the browser enforces for us
# instead of one we assert with headers.
#
# LISTEN_HOST stays loopback-only for the gate itself (the addon talks to it there), and
# the tailnet address is added as a second listener so your phone can reach the
# dashboard. Bound narrowly rather than 0.0.0.0 so a missing firewall rule is not the
# only thing standing between /devices and the LAN.
# ---------------------------------------------------------------------------
MONITOR_PORT = int(os.environ.get("COOLDOWN_MONITOR_PORT", "5000"))
TAILNET_IFACE = os.environ.get("COOLDOWN_TAILNET_IFACE", "tailscale0")
TAILNET_BOUND = None        # the tailnet address a listener is serving right now, or None

def _iface_ipv4(name):
    """The interface's IPv4 address, or None. ioctl rather than a subprocess so this
    is cheap enough to call in a startup retry loop and works before tailscaled has
    finished coming up."""
    import fcntl
    import socket
    import struct
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        return socket.inet_ntoa(fcntl.ioctl(
            s.fileno(), 0x8915,                                  # SIOCGIFADDR
            struct.pack("256s", name[:15].encode()))[20:24])
    except OSError:
        return None                                              # no such iface / no address yet
    finally:
        s.close()

def monitor_origin(ip=None):
    """The absolute base URL the gate should link to for the dashboard, or "" if no
    tailnet listener is serving (in which case the gate omits the links rather than
    pointing at something unreachable). An interface having an address is not enough:
    only TAILNET_BOUND says somebody is listening on it."""
    override = os.environ.get("COOLDOWN_MONITOR_ORIGIN")
    if override:
        return override.rstrip("/")
    ip = ip or TAILNET_BOUND
    return f"http://{ip}:{MONITOR_PORT}" if ip else ""

def _publish_monitor_origin():
    """Tell addon.py where to redirect the old /budget/* dashboard URLs, instead of
    just 404ing someone's bookmark. "" while there is nowhere to send them, which also
    clears whatever the previous process left behind."""
    _try(lambda: r.set("monitor_origin", monitor_origin()))

def _tailnet_server(listen, create_server, socket_factory=socket.socket):
    """A second waitress server on one tailnet address, for the dashboard.

    The socket is bound HERE, not by waitress. waitress 3.0.2 starts its worker threads
    and registers a trigger pipe before it binds, and cleans up neither if the bind
    fails, so letting it bind would leak them on every retry.
    """
    host, port = listen.rsplit(":", 1)
    if ipaddress.IPv4Address(host).is_unspecified:      # "" raises here too
        raise ValueError(f"refusing to bind the dashboard to every interface: {listen!r}")
    sock = socket_factory(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, int(port)))
        sock.listen()               # so a listen() failure also precedes waitress
        return create_server(app, sockets=[sock], threads=6)
    except BaseException:
        sock.close()
        raise

def _tailnet_close(server):
    """Release what a finished tailnet server still holds, since run() releases neither
    the sockets nor the threads. Without this the rebind gets "address in use". Workers
    first, since they use the trigger. close() closes the listening socket AND waitress's
    trigger pipe, so the pipe needs no call of its own.
    """
    _try(server.task_dispatcher.shutdown)
    _try(server.close)

def _tailnet_listener_loop(iface_ipv4, make_server, sleep, stop):
    """Body of the cooldown-tailnet thread: wait for the tailnet address, serve the
    dashboard on it, and start over if that ever fails or ends. There is no deadline.
    On a new network tailscale0 can take far longer to come up than any startup wait
    worth blocking on, and giving up once means no dashboard until a manual restart.

    Everything is injected so the tests need no sockets and no real time.
    """
    global TAILNET_BOUND
    waited = 0          # seconds slept since the dashboard was last up, for the log line
    polling = 0         # seconds of the current round of polling, which sets its rate
    while not stop.is_set():
        ip = iface_ipv4(TAILNET_IFACE)
        if not ip:
            delay = 1 if polling < 60 else 10
            sleep(delay)
            polling += delay
            waited += delay
            continue
        try:
            server = make_server(listen=f"{ip}:{MONITOR_PORT}")
        except Exception as exc:            # not only OSError: this thread must not die
            _note_error(exc)
            sleep(10)
            waited += 10
            polling = 0
            continue
        TAILNET_BOUND = ip                  # only now: something is listening
        _publish_monitor_origin()
        print(f"[MONITOR] dashboard on http://{ip}:{MONITOR_PORT} "
              f"({TAILNET_IFACE}, after {waited}s)")
        # No "address changed" log: this thread is inside run() for as long as the
        # bind lasts, so it cannot poll. The audit's dashboard_tailnet finding covers
        # it -- the new address has no listener on it.
        try:
            server.run()
        except Exception as exc:
            _note_error(exc)
        finally:
            TAILNET_BOUND = None
            _publish_monitor_origin()
            _tailnet_close(server)
        sleep(10)
        waited = 10
        polling = 0

def _start_tailnet_listener(create_server):
    """Start the cooldown-tailnet thread and return it, or None when COOLDOWN_LISTEN
    has taken over the choice of listeners."""
    if os.environ.get("COOLDOWN_LISTEN"):
        return None
    thread = threading.Thread(
        target=_tailnet_listener_loop,
        args=(_iface_ipv4, lambda listen: _tailnet_server(listen, create_server),
              time.sleep, threading.Event()),
        daemon=True, name="cooldown-tailnet")
    thread.start()
    return thread

# Per-site config. Add a site here and the proxy + budget logic pick it up.
#
# SINGLE SHARED BUCKET: every site draws from ONE spent counter (the "main" pool),
# but each keeps its OWN cap (budget_seconds). So spending anywhere drains the shared
# bucket, and a site is usable only while spent < its own cap. With Reddit=10m and
# YouTube=15m: burn 10m on Reddit and Reddit is out, but YouTube still shows 5m left.
# Redis pool state is keyed by the group ("main"): spent:{pool}, cooldown:{pool},
# last_heartbeat:{pool}. Per-site session state stays keyed by site (active_token:{site}).
SITES = {
    "reddit": {
        "home": "https://www.reddit.com",
        "budget_seconds": 7 * 60,   # 10 -> 7 min (PLAN.md experiment)
        "label": "Reddit",
        "emoji": "🤙",
        "group": "main",
    },
    # The KEYS "youtube" / "spotify" / "puzzmo" below are history, not descriptions: every
    # Redis key (usage:, entries:, active_token:...) and every chart colour is keyed by them,
    # so renaming one orphans its history and repaints the chart. The entries have since
    # become categories -- Video (YouTube + Vimeo), Music (Spotify + SoundCloud), Games
    # (Puzzmo + browser Tetris) -- because the six-colour chart ceiling forbids a site of
    # its own. Which hosts belong to which entry is addon.SITES; here only the label, and
    # the hosts a return URL may point at: "also" are suffix domains beyond home's own,
    # "also_exact" are exact hosts (an apex-only site, whose other subdomains stay
    # tunneled and so would be an ungated place to "return" to). tests pin both against
    # addon.SITES and gen_allow_hosts.APEX_PAGE_HOSTS; app.py cannot import addon (mitmproxy).
    "youtube": {
        "home": "https://www.youtube.com",
        "also_exact": ["vimeo.com", "player.vimeo.com"],
        # 15 -> 10 min on 2026-09-16. See the pre-registration in PLAN.md; do not change
        # this or anything else affecting usage before 2026-10-01.
        "budget_seconds": 10 * 60,
        "label": "Video",
        "emoji": "🎬",
        "group": "main",
    },
    "spotify": {
        "home": "https://open.spotify.com",
        "also_exact": ["soundcloud.com", "m.soundcloud.com", "w.soundcloud.com"],
        "budget_seconds": 7 * 60,   # 10 -> 7 min (PLAN.md experiment)
        "label": "Music",
        "emoji": "🎧",
        "group": "main",
    },
    "puzzmo": {
        "home": "https://www.puzzmo.com/today/",
        "also": ["freetetris.org", "tetris.com", "tetr.io", "jstris.jezevec10.com"],
        "budget_seconds": 7 * 60,   # 10 -> 7 min (PLAN.md experiment)
        "label": "Games",
        "emoji": "🎮",
        "group": "main",
    },
    # News is a CATEGORY, not one site: it matches the whole NEWS_DOMAINS list and
    # shares the "main" bucket, so switching between news sites (or from Reddit to a
    # news site) never buys fresh time — one distraction allowance for all of it.
    # "home" is only a rare fallback (Enter almost always returns you to the article
    # you were opening); a neutral non-news page keeps it from being an escape hatch.
    "news": {
        "home": "https://www.google.com",
        "budget_seconds": 7 * 60,   # 10 -> 7 min (PLAN.md experiment)
        "label": "News",
        "emoji": "📰",
        "group": "main",
    },
    # LAST on purpose: chart colours are assigned by position in this dict, so inserting
    # a site above News would repaint News in history. Append, don't insert.
    # Instagram web (www.instagram.com only). The budget covers the FEED; DMs, your own
    # profile and /accounts/ are free, and that split lives in addon.py's path classifier
    # (see PLAN.md, Instagram). Same pool as everything else, so total scroll time does
    # not grow by having another place to scroll.
    "instagram": {
        "home": "https://www.instagram.com/",
        "budget_seconds": 7 * 60,
        "label": "Instagram",
        "emoji": "📷",
        "group": "main",
    },
}
DEFAULT_SITE = "reddit"

# One chart colour per site, in SITES order. Validated against the card surface
# (#14171d, dark) for lightness band, chroma floor, adjacent-pair colour-vision-deficiency
# separation, normal-vision separation and contrast — all pass.
#
# SIX IS THE CEILING this surface supports. A seventh hue was tried and fails: the best
# candidate lands 13.5 ΔE from the teal against a floor of 15, meaning full-colour readers
# could not reliably tell those two series apart. All six are in use since Instagram
# (2026-10-15), so the next site has no colour to take. So do not just append one — validate it,
# or the chart quietly starts lying about which site is which.
#
# The previous version had five colours for five sites and picked with `i % len(...)`, so
# a sixth site would have silently drawn in an existing site's colour. Cycling categorical
# hues is never right: colour is identity, and a repeated hue asserts an identity that
# isn't there. Overflow now gets a neutral grey instead — visibly "unassigned" rather than
# a false match — and a test fails before it can happen unnoticed.
SERIES_COLORS = ["#3987e5", "#199e70", "#c98500", "#a678de", "#d1495b", "#0d9c94"]
SERIES_OVERFLOW = "#6b7280"

def series_color(i):
    return SERIES_COLORS[i] if i < len(SERIES_COLORS) else SERIES_OVERFLOW

# How long the behavioural history is kept. Was 100 days, which quietly made a
# year-in-review impossible: the data expired before the year was up. Every one of these
# keys is a short string keyed by day, so a full year of them is a few megabytes — Redis
# holds 28 days in 1.2 MB today. Long enough to see a year, short enough that it is still
# a rolling window rather than a permanent record of your behaviour.
HISTORY_TTL = 400 * 86400

RAPID_REPEAT_WINDOW = 3 * 60 * 60  # "a few hours" — a cooldown starting within this of
                                   # the previous one is a "rapid repeat" (binge clustering).
                                   # Also the window escalating cooldowns look back over.
# Escalating cooldowns: a lone cooldown is 1 hour, but back-to-back re-binges (each new
# cooldown starting within RAPID_REPEAT_WINDOW of the previous) get a progressively longer
# wall. The index is how many prior cooldowns already sit in that trailing window, so a
# spread-out day always stays at the 1-hour base; only clustering escalates.
COOLDOWN_LADDER = [60 * 60, 90 * 60, 120 * 60, 180 * 60]  # 1h · 1.5h · 2h · 3h (capped)
COOLDOWN_SECONDS = COOLDOWN_LADDER[0]   # base / back-compat default

# Soft-pause cluster brake: if ONE site trips its own cap CLUSTER_THRESHOLD times inside a
# rolling CLUSTER_WINDOW, a short site-specific cooldown breaks the loop. A lighter, targeted
# cousin of the hard pool cooldown — only bites the Nth re-max in the window, not each one.
CLUSTER_WINDOW = 2 * 60 * 60        # rolling look-back window
CLUSTER_THRESHOLD = 3               # the Nth cap-hit inside the window trips it
CLUSTER_COOLDOWN_SECONDS = 25 * 60  # a short breather, not the 1h hard wall
# The gap between choosing a reason and being allowed through. Not a question -- there is
# nothing to answer and so nothing to answer glibly. Reaching for a feed out of boredom is
# an impulse, and an impulse is defeated by a pause specifically; a one-tap list cannot do
# it by construction, which is what 67 taps of "bored" demonstrated.
#
# Applied to EVERY trigger, not just the regretted ones. Making "bored" the slow path
# would just teach you to press "I actually need it", which is the tool negotiating with
# you instead of showing you something true.
ENTER_PAUSE_SECONDS = 15

HEARTBEAT_MAX_GAP = 30         # gaps between pings larger than this aren't charged (idle/away)
# TIED to the cap above, deliberately, and the two must not drift apart.
#
# These were 120 and 30, and that ratio was a 4x budget leak. A session stays alive for
# SESSION_IDLE_TTL without a ping (heartbeat() refreshes the TTL before charging), while
# charged_gap() bills at most HEARTBEAT_MAX_GAP. So a client pinging every ~119s stayed
# live indefinitely and paid 30s per 119s of wall clock. D1's cap made the leak bounded
# rather than unbounded; it did not make it absent, and charged_gap's own docstring claims
# the property that fails here -- "capping makes paced pinging strictly worse than honest
# pinging". At 4:1 it is four times better.
#
# The invariant: the longest gap that KEEPS a session alive must be no longer than the
# longest gap that is charged IN FULL. Equivalently SESSION_IDLE_TTL <= HEARTBEAT_MAX_GAP.
# Pinned by test_a_paced_pinger_cannot_outrun_the_charge.
#
# Fixed by lowering the TTL rather than raising the cap, because raising the cap would
# start charging for genuine absence and "background tabs cost nothing" is the design.
# The cost is real and worth knowing: leaving a gated tab for 30s now ends the session
# instead of 120s, so you land on the gate again. Raise BOTH numbers together if that is
# too twitchy -- 60 and 60 keeps the invariant.
SESSION_IDLE_TTL = HEARTBEAT_MAX_GAP
# Passive refill: while nothing in the pool is being actively used, spent ticks back
# down so partial use recovers over time. Rate is set so a fully-drained bucket (the
# largest cap) refills to full after this many seconds fully idle (~1 hour).
REFILL_FULL_SECONDS = 60 * 60
# ...but refill only kicks in after this long OFF the sites (grace window). Briefly
# waiting gives back nothing, so you can't wait a minute and sip another scroll;
# genuinely stepping away for a while still recovers time. Anti-binge lever.
REGEN_DELAY = 15 * 60
# Entering needs at least this much on the clock. Without it Enter came back the instant
# refill began, with a few seconds left: an Enter that dies almost at once and teaches
# nothing. DAYTIME only, and only at entry -- a live session is never cut short by it,
# and night / wind-down keep their own rules. One predicate, can_enter_now(), so the gate
# and /enter cannot disagree about it.
MIN_ENTRY_SECONDS = 60

# Night mode (soft bedtime curfew). During [NIGHT_START_HOUR, NIGHT_END_HOUR) local
# time the shared bucket is capped small (NIGHT_BUDGET_SECONDS) AND refill is OFF — so
# you get one brief buffer if you truly need it, then the sites stay closed until the
# morning reset (which is moved to NIGHT_END_HOUR). No hard lock, so Tailscale-off is
# still the escape hatch; this is friction, not a wall.
NIGHT_START_HOUR = 23          # 11pm local — full night mode begins
NIGHT_END_HOUR = 7             # 7am local  (also when the daily reset fires)
NIGHT_BUDGET_SECONDS = 5 * 60
# Wind-down: for this long BEFORE night, each site's cap ramps linearly from its daytime
# budget down to the night buffer (and refill turns off), easing you toward lights-out
# instead of a sudden 11pm wall.
WINDDOWN_SECONDS = 60 * 60

# --- Where YOU are, which is not where the box is --------------------------------------
#
# The Pi's clock is America/New_York and never moves. Fly to California and the curfew
# arrives at 8pm local, because 11pm Boston is 8pm here. Bedtime is a fact about a body,
# not about a server, so the wall-clock policy has to follow the traveller.
#
# But the single local-clock helper was doing two unrelated jobs, and only one may move:
#
#   policy      in_night / _hours_now / secs_until_hour -- "is it bedtime where I am?"
#   accounting  reset_day and every usage:/entries:/reflect:/worth:{day} key
#
# Moving the accounting clock CREATES BUDGET. reset_day() compares the local hour against
# NIGHT_END_HOUR, and catch_up_reset() fires daily_reset() -- which deletes spent:{pool} --
# whenever last_reset disagrees with it. Switch EDT->PDT at 08:00 and reset_day flips from
# today back to yesterday, so a reset fires immediately and a second one fires at 07:00
# PDT. Flying west would be worth two free days. So accounting lags: it moves only at the
# end of a completed reset, once, and re-stamps last_reset in the new zone so the next
# check agrees with it.
#
# THE ZONE IS CLIENT-SUPPLIED AND THEREFORE ADVISORY. It rides the heartbeat, which runs
# on the gated origin, same-origin with the site's own ad scripts (F9's neighbourhood) --
# and even without a hostile script, "make it permanently daytime" is three taps in the
# phone's settings. That is the F40 lesson for the third time: a control whose input comes
# from the other side of the boundary is not a control. The mitigation is not to trust it
# harder but to make it worthless as a shortcut -- the zone must hold steady for
# TZ_ADOPT_AFTER before it counts, so an impulsive change at 22:40 does nothing to
# tonight's 23:00 curfew, and every adoption is logged where you will see it.
# Empty means "whatever the box's own clock says", which is byte-for-byte what every
# call site below did before this existed. That matters for more than tidiness: hardcoding
# a zone here changed the day boundary on any machine not set to it -- the test suite
# included, where it fired a spurious daily reset at import. Default to unchanged.
HOME_TZ = os.environ.get("BUDGET_HOME_TZ", "")
TZ_ADOPT_AFTER = 4 * 3600       # a zone must be reported this consistently to be adopted
TZ_ADOPT_COOLDOWN = 20 * 3600   # ...and at most one adoption per this long


# ---------------------------------------------------------------------------
# THEMES. Every page declares the same core CSS variables, so a theme is just a second
# :root block appended after the page's own — no per-page work, and removing the feature
# is deleting this section.
#
# ONE HARD RULE: --card stays dark. The chart palettes (SERIES_COLORS, CPU_LINE_COLORS)
# were validated for contrast and colour-vision separation against a #14171d surface. A
# theme that lightened the cards would silently invalidate all of that, and the charts
# would stop being readable for exactly the people the validation protects. Themes may
# repaint the backdrop, the accents and the chrome; they may not lighten the surface the
# data sits on. There is a test.
#
# The traffic canvas is also deliberately left alone: its green/red is *semantic* —
# encrypted versus in-the-clear — so recolouring it to match a theme would be making a
# meaningful signal decorative.
# ---------------------------------------------------------------------------
THEMES = {
    "christmas": {
        "deco": ('.cd-bokeh{position:fixed;inset:0;pointer-events:none;z-index:2;will-change:opacity;transform:translateZ(0);background:radial-gradient(9vh 9vh at 14% 22%,rgba(224,86,99,.16),transparent 62%),radial-gradient(6vh 6vh at 33% 71%,rgba(62,207,124,.13),transparent 62%),radial-gradient(11vh 11vh at 78% 31%,rgba(240,190,120,.13),transparent 62%),radial-gradient(5vh 5vh at 62% 84%,rgba(224,86,99,.11),transparent 62%),radial-gradient(7vh 7vh at 90% 68%,rgba(62,207,124,.10),transparent 62%),radial-gradient(4vh 4vh at 47% 12%,rgba(240,190,120,.12),transparent 62%);opacity:.9}@media (prefers-reduced-motion:no-preference){.cd-bokeh{animation:cd-bokeh-glow 14s ease-in-out infinite}@keyframes cd-bokeh-glow{0%{opacity:.62}50%{opacity:1}100%{opacity:.62}}}'),
        "deco_html": ('<div class="cd-bokeh" aria-hidden="true"></div>'),
        "label": "Christmas", "emoji": "\U0001F384",
        "season": lambda t: (t.tm_mon == 12 and 18 <= t.tm_mday <= 26),
        "lines": ["It's Christmas. This will be the exact same feed on the 27th.",
                  "Today's posts are mostly people being bored in a different house.",
                  "The whole internet is doing this today. Doesn't make it worth doing."],
        "vars": {"bg": "#04140d", "card": "#0d2318", "line": "#1e4230", "fg": "#f2f8f4",
                 "muted": "#8fa89a", "faint": "#5d7568", "go": "#3ecf7c",
                 "wait": "#e0b458", "bad": "#e05663", "sleep": "#7fb3a0",
                 "accent": "#d1495b", "good": "#3ecf7c", "warn": "#e0b458", "enc": "#49d6b0"},
    },
    "halloween": {
        "deco": ('.cd-fog{position:fixed;inset:0 -9% 0 -9%;width:118%;height:100%;pointer-events:none;z-index:2;opacity:.9;will-change:transform;transform:translate3d(-3%,0,0);backface-visibility:hidden}@media (prefers-reduced-motion:no-preference){.cd-fog{animation:cd-fog-drift 54s ease-in-out infinite alternate}@keyframes cd-fog-drift{from{transform:translate3d(-3%,0,0)}to{transform:translate3d(3%,0,0)}}}'),
        "deco_html": ('<svg class="cd-fog" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg" preserveAspectRatio="none"><defs><filter id="cdfogf" x="-15%" y="-15%" width="130%" height="130%" color-interpolation-filters="sRGB"><feTurbulence type="fractalNoise" baseFrequency="0.006 0.013" numOctaves="3" seed="23" result="n"/><feColorMatrix in="n" type="matrix" result="c" values="0 0 0 0 0.62  0 0 0 0 0.48  0 0 0 0 0.78  0 0 0 -0.85 0.62"/><feGaussianBlur in="c" stdDeviation="6"/></filter><linearGradient id="cdfogm" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#000"/><stop offset="45%" stop-color="#555"/><stop offset="100%" stop-color="#fff"/></linearGradient><mask id="cdfogmask"><rect width="100%" height="100%" fill="url(#cdfogm)"/></mask></defs><g mask="url(#cdfogmask)"><rect width="100%" height="100%" filter="url(#cdfogf)"/></g></svg>'),
        "label": "Halloween", "emoji": "\U0001F383",
        "season": lambda t: (t.tm_mon == 10 and t.tm_mday >= 25),
        "lines": ["Nothing in here is scarier than the screen-time report.",
                  "The feed is a haunted house with no exit. You know this one.",
                  "You can leave. That's the twist."],
        "vars": {"bg": "#140a1c", "card": "#20122c", "line": "#3a2450", "fg": "#f5f1f8",
                 "muted": "#a294ad", "faint": "#6b5c78", "go": "#a06ef0",
                 "wait": "#f2b53c", "bad": "#e05663", "sleep": "#8f57d4",
                 "accent": "#e8892b", "good": "#a06ef0", "warn": "#f2b53c", "enc": "#9d7bf0"},
    },
    "newyear": {
        "deco": ('.cd-sheen{position:fixed;top:-30%;left:-60%;width:70%;height:170%;pointer-events:none;z-index:2;transform:rotate(18deg) translate3d(0,0,0);will-change:transform;background:linear-gradient(90deg,rgba(232,195,104,0) 0%,rgba(232,195,104,.05) 38%,rgba(255,226,150,.12) 50%,rgba(232,195,104,.05) 62%,rgba(232,195,104,0) 100%)}@media (prefers-reduced-motion:no-preference){.cd-sheen{animation:cd-sheen-pass 19s ease-in-out infinite}@keyframes cd-sheen-pass{0%{transform:rotate(18deg) translate3d(0,0,0)}70%,100%{transform:rotate(18deg) translate3d(260%,0,0)}}}'),
        "deco_html": ('<div class="cd-sheen" aria-hidden="true"></div>'),
        "label": "New Year", "emoji": "\U00002728",
        "season": lambda t: ((t.tm_mon == 12 and t.tm_mday >= 30)
                             or (t.tm_mon == 1 and t.tm_mday <= 2)),
        "lines": ["Whatever you resolved, this probably wasn't it.",
                  "New year, same feed. It didn't change over the holiday.",
                  "Day one of the new you, and here you are."],
        "vars": {"bg": "#0a0a12", "card": "#171724", "line": "#2e2e45", "fg": "#f7f5ef",
                 "muted": "#a09cae", "faint": "#6a6678", "go": "#7fb6ff",
                 "wait": "#d9b45c", "bad": "#e05663", "sleep": "#7aa2ff",
                 "accent": "#d9b45c", "good": "#7fb6ff", "warn": "#d9b45c", "enc": "#7fb6ff"},
    },
    # Spontaneous — no season, so they only ever turn up unannounced.
    "retro": {
        "deco": ('.cd-grid{position:fixed;left:-50%;right:-50%;bottom:0;height:38vh;pointer-events:none;z-index:2;overflow:hidden;perspective:22vh;perspective-origin:50% 0%;-webkit-mask-image:linear-gradient(180deg,transparent 0%,#000 42%,#000 100%);mask-image:linear-gradient(180deg,transparent 0%,#000 42%,#000 100%)}.cd-grid i{position:absolute;inset:-60% -10% -10% -10%;display:block;transform:rotateX(74deg);transform-origin:50% 100%;background:repeating-linear-gradient(90deg,rgba(240,95,160,.30) 0 1px,rgba(240,95,160,0) 1px 7%),repeating-linear-gradient(0deg,rgba(90,210,240,.26) 0 1px,rgba(90,210,240,0) 1px 9%);will-change:transform}@media (prefers-reduced-motion:no-preference){.cd-grid i{animation:cd-grid-run 6s linear infinite}@keyframes cd-grid-run{from{transform:rotateX(74deg) translate3d(0,0,0)}to{transform:rotateX(74deg) translate3d(0,9%,0)}}}.cd-grid b{position:absolute;left:50%;bottom:34%;width:26vh;height:26vh;margin-left:-13vh;border-radius:50%;background:linear-gradient(180deg,rgba(255,170,90,.30),rgba(240,85,155,.18) 60%,rgba(240,85,155,0) 72%);-webkit-mask-image:repeating-linear-gradient(180deg,#000 0 6px,transparent 6px 9px);mask-image:repeating-linear-gradient(180deg,#000 0 6px,transparent 6px 9px)}'),
        "deco_html": ('<div class="cd-grid" aria-hidden="true"><b></b><i></i></div>'),
        # No emoji: spontaneous themes have no occasion to announce. See "frost".
        "label": "Outrun", "emoji": "", "season": None,
        "vars": {"bg": "#12061f", "card": "#1f0d33", "line": "#3a1a5c", "fg": "#fbeffb",
                 "muted": "#b494c4", "faint": "#7c5f8e", "go": "#2ec9dd",
                 "wait": "#f5a623", "bad": "#f0559a", "sleep": "#8f57d4",
                 "accent": "#d9548f", "good": "#2ec9dd", "warn": "#f5a623", "enc": "#5ad2f0"},
    },
    "terminal": {
        # A phosphor theme set in a UI sans is fighting itself. System stack only.
        "font": ('ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,'
                 '"Liberation Mono","DejaVu Sans Mono",monospace'),
        "deco": ('body::after{content:"";position:fixed;inset:0;pointer-events:none;z-index:2;background:repeating-linear-gradient(180deg,rgba(0,0,0,.24) 0 1px,rgba(0,0,0,0) 1px 3px)}.cd-scan{position:fixed;left:0;right:0;height:34vh;pointer-events:none;z-index:2;background:linear-gradient(180deg,rgba(122,158,47,0) 0%,rgba(122,158,47,.05) 42%,rgba(168,214,74,.11) 50%,rgba(122,158,47,.05) 58%,rgba(122,158,47,0) 100%);will-change:transform;transform:translate3d(0,-36vh,0);animation:cd-scan-roll 8s linear infinite}@keyframes cd-scan-roll{from{transform:translate3d(0,-36vh,0)}to{transform:translate3d(0,100vh,0)}}@media (prefers-reduced-motion:reduce){.cd-scan{animation:none;transform:translate3d(0,32vh,0)}}'),
        "deco_html": ('<div class="cd-scan" aria-hidden="true"></div>'),
        # No emoji: spontaneous themes have no occasion to announce. See "frost".
        "label": "Phosphor", "emoji": "", "season": None,
        "vars": {"bg": "#050a05", "card": "#0d160d", "line": "#1c3320", "fg": "#e8f5e4",
                 "muted": "#8fae87", "faint": "#5e7a58", "go": "#4fd6c9",
                 "wait": "#ffb020", "bad": "#ff5470", "sleep": "#7a9e2f",
                 "accent": "#7a9e2f", "good": "#4fd6c9", "warn": "#ffb020", "enc": "#59d98a"},
    },
    # No emoji on purpose — see the note above _personal_theme.
    "birthday": {
        "deco": ('.cd-lift{position:fixed;inset:0;pointer-events:none;z-index:2;will-change:opacity;transform:translateZ(0);background:radial-gradient(7vh 7vh at 22% 78%,rgba(240,184,74,.15),transparent 62%),radial-gradient(5vh 5vh at 55% 88%,rgba(155,140,255,.13),transparent 62%),radial-gradient(9vh 9vh at 81% 72%,rgba(240,184,74,.11),transparent 62%),radial-gradient(4vh 4vh at 38% 60%,rgba(155,140,255,.10),transparent 62%);opacity:.9}@media (prefers-reduced-motion:no-preference){.cd-lift{animation:cd-lift-glow 13s ease-in-out infinite}@keyframes cd-lift-glow{0%{opacity:.6}50%{opacity:1}100%{opacity:.6}}}'),
        "deco_html": ('<div class="cd-lift" aria-hidden="true"></div>'),
        "label": "", "emoji": "", "season": None,
        "vars": {"bg": "#140a1e", "card": "#20122e", "line": "#3d2352", "fg": "#f8f2fb",
                 "muted": "#b096be", "faint": "#77608a", "go": "#9b8cff",
                 "wait": "#e0b458", "bad": "#e05663", "sleep": "#a678de",
                 "accent": "#e0b458", "good": "#9b8cff", "warn": "#e0b458", "enc": "#8f9dff"},
    },
    "anniversary": {
        "deco": ('.cd-tide{position:fixed;left:0;right:0;bottom:0;height:42vh;pointer-events:none;z-index:2;will-change:opacity;transform:translateZ(0);background:radial-gradient(130% 100% at 50% 122%,rgba(72,196,176,.17) 0%,rgba(72,196,176,.06) 44%,rgba(72,196,176,0) 72%),radial-gradient(60% 70% at 22% 128%,rgba(90,168,216,.10) 0%,rgba(90,168,216,0) 60%);opacity:.9}@media (prefers-reduced-motion:no-preference){.cd-tide{animation:cd-tide-swell 17s ease-in-out infinite}@keyframes cd-tide-swell{0%{opacity:.55}50%{opacity:1}100%{opacity:.55}}}'),
        "deco_html": ('<div class="cd-tide" aria-hidden="true"></div>'),
        "label": "", "emoji": "", "season": None,
        "vars": {"bg": "#0a1218", "card": "#132029", "line": "#264150", "fg": "#eef6f8",
                 "muted": "#8fb0b8", "faint": "#5d7d86", "go": "#48c4b0",
                 "wait": "#f0a63a", "bad": "#e05663", "sleep": "#7aa2ff",
                 "accent": "#5aa8d8", "good": "#48c4b0", "warn": "#f0a63a", "enc": "#48c4b0"},
    },
    "ember": {
        "deco": ('.cd-coals{position:fixed;left:0;right:0;bottom:0;height:46vh;pointer-events:none;z-index:2;will-change:opacity;transform:translateZ(0);background:radial-gradient(120% 100% at 50% 118%,rgba(255,140,50,.20) 0%,rgba(209,115,43,.09) 38%,rgba(209,115,43,0) 70%),radial-gradient(70% 80% at 18% 122%,rgba(255,105,40,.13) 0%,rgba(255,105,40,0) 62%),radial-gradient(70% 80% at 82% 124%,rgba(255,90,35,.11) 0%,rgba(255,90,35,0) 62%);opacity:.85}@media (prefers-reduced-motion:no-preference){.cd-coals{animation:cd-coals-breathe 11s ease-in-out infinite}@keyframes cd-coals-breathe{0%{opacity:.5}45%{opacity:1}100%{opacity:.5}}}'),
        "deco_html": ('<div class="cd-coals" aria-hidden="true"></div>'),
        # No emoji: spontaneous themes have no occasion to announce. See "frost".
        "label": "Ember", "emoji": "", "season": None,
        "vars": {"bg": "#180904", "card": "#26120a", "line": "#4a2414", "fg": "#fdf1e8",
                 "muted": "#c29c86", "faint": "#8a6b58", "go": "#6bb8e0",
                 "wait": "#f2c14e", "bad": "#e0564f", "sleep": "#c08420",
                 "accent": "#d1732b", "good": "#6bb8e0", "warn": "#f2c14e", "enc": "#5aa8d8"},
    },
    "slate": {
        # No emoji: spontaneous themes have no occasion to announce. See "frost".
        "label": "Slate", "emoji": "", "season": None,
        "vars": {"bg": "#0b0f14", "card": "#161d26", "line": "#2b3644", "fg": "#f0f4f8",
                 "muted": "#94a2b4", "faint": "#647287", "go": "#93aecb",
                 "wait": "#f0a63a", "bad": "#e05663", "sleep": "#7aa2ff",
                 "accent": "#8fa3b8", "good": "#93aecb", "warn": "#f0a63a", "enc": "#7fc4e8"},
    },
    "frost": {
        # z-index 2, ABOVE .wrap (1). Shipped at 0 first, which put the ice BEHIND every
        # card -- on a card-dead page it only showed through the margins, and the feedback
        # was "how long do I wait for it to form", i.e. it was invisible. Backwards
        # conceptually too: frost forms on the glass you look THROUGH, not behind it.
        # Below .bgpanel (3) and the tooltip (5) so nothing interactive is ever veiled,
        # and pointer-events:none so it cannot swallow a click.
        "deco": ('.cd-frost{position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:2;opacity:.85;will-change:opacity;transform:translateZ(0);backface-visibility:hidden;animation:cd-frost-form 48s ease-in-out infinite}@keyframes cd-frost-form{0%{opacity:.10}42%{opacity:.85}58%{opacity:.85}100%{opacity:.10}}@media (prefers-reduced-motion:reduce){.cd-frost{animation:none;opacity:.8}}'),
        "deco_html": ('<svg class="cd-frost" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg" preserveAspectRatio="none"><defs><filter id="cdfrostf" x="-10%" y="-10%" width="120%" height="120%" color-interpolation-filters="sRGB"><feTurbulence type="fractalNoise" baseFrequency="0.012 0.34" numOctaves="3" seed="11" result="n"/><feColorMatrix in="n" type="matrix" result="c" values="0 0 0 0 0.80  0 0 0 0 0.92  0 0 0 0 1.00  0 0 0 -1.65 1.02"/><feGaussianBlur in="c" stdDeviation="0.35"/></filter><radialGradient id="cdfrostm" cx="50%" cy="50%" r="78%"><stop offset="30%" stop-color="#000"/><stop offset="72%" stop-color="#777"/><stop offset="100%" stop-color="#fff"/></radialGradient><mask id="cdfrostmask"><rect width="100%" height="100%" fill="url(#cdfrostm)"/></mask></defs><g mask="url(#cdfrostmask)"><rect class="cd-frost-a" width="100%" height="100%" filter="url(#cdfrostf)"/></g></svg>'),
        # No emoji. The palette carries it now -- a blue backdrop, blue board, blue traffic
        # stream -- and a snowflake in the corner announcing "this is the winter one"
        # reads as a label stuck on a thing that already speaks for itself. The field is
        # already optional (the gate's kicker is wrapped in `{% if theme_emoji %}`), which
        # is how the personal themes ship unlabelled, so this needs no new machinery.
        "label": "Frost", "emoji": "", "season": None,
        "vars": {"bg": "#04101c", "card": "#0d1f2e", "line": "#1d3a52", "fg": "#eef6fb",
                 "muted": "#8fb4cc", "faint": "#5b7f99", "go": "#5ec8f0",
                 "wait": "#f0a63a", "bad": "#e05663", "sleep": "#7aa2ff",
                 "accent": "#5aa8d8", "good": "#5ec8f0", "warn": "#f0a63a", "enc": "#5ec8f0"},
    },
}

# Two one-day anchors, to put something in the nine months that have no season.
#
# NEITHER DATE IS IN THIS FILE, and that is the point. A birthday hardcoded here would be
# committed to a public repository forever, in the history, indexed — a certain disclosure
# rather than a hypothetical one, and a far bigger exposure than anything on the box. It
# comes from an environment variable set on the box alone: COOLDOWN_BIRTHDAY=MM-DD.
#
# The birthday theme is also deliberately UNLABELLED on the gate. The gate is served on
# the gated site's origin, so a script on Reddit can fetch it; a cake emoji there would
# hand that script the date once a year. Nice colours reveal nothing. The greeting itself
# lives on the dashboard, which is on the box's own origin and cross-origin to Reddit.
BIRTHDAY = os.environ.get("COOLDOWN_BIRTHDAY", "")      # "MM-DD", box-local, never in git
PERSONAL_THEMES = {"birthday", "anniversary"}           # date-driven, never picked at random

def _first_run():
    """The day the box first ran, read once per request. The theme asks on every page and
    the year-in-review check asks again; two reads of a value set once in the box's life
    was a round-trip per dashboard page for nothing."""
    if not has_request_context():
        return _try(lambda: r.get("first_run"))
    if "first_run" not in g:
        g.first_run = _try(lambda: r.get("first_run"))
    return g.first_run

def _anniversary_md():
    """MM-DD the box first ran. Backfilled from the oldest usage day so an existing
    install gets its real anniversary rather than the day this feature shipped."""
    v = _first_run()
    return v[5:] if v and len(v) == 10 else None

def _personal_theme(t):
    md = f"{t.tm_mon:02d}-{t.tm_mday:02d}"
    if BIRTHDAY and md == BIRTHDAY.strip():
        return "birthday"
    if md == (_anniversary_md() or ""):
        return "anniversary"
    return None

# How often an unprompted theme turns up. Seeded by the date, never live-random, so a
# refresh cannot reroll it — same reasoning as the reflection prompt: something that
# changes when you look at it is a slot machine, not a surprise.
SPONTANEOUS_ODDS = 0.22

def active_theme(now=None, override=None):
    """(name, theme) for right now, or (None, None) for the standard look."""
    now = now if now is not None else time.time()
    if override is not None:
        return (override, THEMES[override]) if override in THEMES else (None, None)
    t = local_acct(now)
    personal = _try(lambda: _personal_theme(t))
    if personal:
        return personal, THEMES[personal]
    for name, th in THEMES.items():
        if th["season"] and th["season"](t):
            return name, th
    # PERSONAL themes are date-driven like seasonal ones; they just carry no season
    # predicate because their date isn't in this file. Without this they'd fall into the
    # random pool and your birthday theme would show up on a wet Tuesday in March.
    spontaneous = [n for n, th in THEMES.items()
                   if not th["season"] and n not in PERSONAL_THEMES]
    seed = random.Random("theme:" + time.strftime("%Y-%m-%d", t))
    if seed.random() < SPONTANEOUS_ODDS:
        return (lambda n: (n, THEMES[n]))(seed.choice(sorted(spontaneous)))
    return None, None

def theme_css(theme, with_deco=True):
    """The theme's variables, plus a backdrop wash derived from its own accent.

    Variables alone were not enough to read as a theme. Every palette kept `bg` and `card`
    within a few points of the default near-black -- frost shipped bg #080d12 against a
    default of #0b0d10 -- so the only thing that actually changed on screen was the accent
    and the emoji in the corner. The feedback was exact: "if the snowflake wasn't there I
    wouldn't have known there was a winter theme."

    The palettes are now genuinely hued, and the wash gives the page atmosphere rather
    than a flat backdrop. It is DERIVED from --accent rather than stored per theme, so a
    new theme cannot forget to define it and the two cannot drift apart.

    Still bound by the one hard rule: this paints the BODY, never --card. The chart
    palettes are validated against a #14171d surface and every card here stays inside
    1.6x its luminance, which test_no_theme_may_lighten_the_surface_the_charts_sit_on
    enforces. A wash behind the cards is free; a lighter card is not.
    """
    if not theme:
        return ""
    v = theme["vars"]
    css = ":root{" + "".join(f"--{k}:{val};" for k, val in v.items()) + "}"
    acc = v.get("accent") or v.get("go") or ""
    if re.fullmatch(r"#[0-9a-fA-F]{6}", acc or ""):
        r, g, b = (int(acc[i:i + 2], 16) for i in (1, 3, 5))
        # Two soft pools, top and bottom, at low alpha. fixed attachment so scrolling a
        # long page does not drag the gradient with it.
    # No background-attachment:fixed. It keeps the wash from drifting as you scroll, which
    # looks marginally better and costs a full-viewport repaint on every scroll frame --
    # a well-known jank source, and the largest remaining one on these pages once the
    # frost stopped re-running its filter. The gradients are large and soft enough that
    # scrolling them is not noticeable; the scroll being smooth is.
        css += (
            "html,body{background:"
            f"radial-gradient(1100px 620px at 50% -14%, rgba({r},{g},{b},.13) 0%, rgba({r},{g},{b},0) 68%),"
            f"radial-gradient(900px 520px at 12% 108%, rgba({r},{g},{b},.09) 0%, rgba({r},{g},{b},0) 62%),"
            "var(--bg);}"   # NOT background-attachment:fixed -- see below
        )
    # The frosted panels, themed. BG_STYLE hardcoded rgba(18,21,27,.4) with !important for
    # every .card/.tile/.board on every dashboard page, so the theme's --card never reached
    # any of them -- including the Pi board on /health. That single rule is why the themes
    # read as "an accent and an emoji": they were being painted and then overpainted.
    cd = v.get("card") or ""
    if re.fullmatch(r"#[0-9a-fA-F]{6}", cd):
        cr, cg, cb = (int(cd[i:i + 2], 16) for i in (1, 3, 5))
        css += f".card,.tile,.board,.metric,.dcard{{background:rgba({cr},{cg},{cb},.46);}}"
    # The circuit board on /health. Its PCB was three hardcoded greens -- #0c1a12,
    # #2f5d43, #123522 -- so the board stayed a green Raspberry Pi drawing under every
    # palette. Representational, but it is the largest single object on the page and it
    # made "the theme is very green" true no matter what the theme was. Derived from the
    # accent so a new theme gets a board for free; the CSS keeps the old greens as
    # fallbacks, so an un-themed page looks exactly as it did.
    def _blend(fg, bg, a):
        fr, fg_, fb = (int(fg[i:i + 2], 16) for i in (1, 3, 5))
        br, bg_, bb = (int(bg[i:i + 2], 16) for i in (1, 3, 5))
        mix = lambda f, b: round(f * a + b * (1 - a))
        return f"#{mix(fr, br):02x}{mix(fg_, bg_):02x}{mix(fb, bb):02x}"

    bgc = v.get("bg") or ""
    if re.fullmatch(r"#[0-9a-fA-F]{6}", acc or "") and re.fullmatch(r"#[0-9a-fA-F]{6}", bgc):
        css += (f":root{{--pcb:{_blend(acc, bgc, .10)};"
                f"--pcb-line:{_blend(acc, bgc, .42)};}}")
    # Dim fills for the status chips: the SoC and RAM squares on the board, the device
    # bodies on /devices. Each was a hardcoded tint of its status colour (#123522 green,
    # #2a2412 amber, #2e1414 red) with only the STROKE themed, so the boxes stayed green
    # while their outlines went blue -- which is exactly what "RAM and BCM are still a bit
    # green" was pointing at.
    for _name, _src in (("go-dim", v.get("go")), ("wait-dim", v.get("wait")),
                        ("bad-dim", v.get("bad"))):
        if re.fullmatch(r"#[0-9a-fA-F]{6}", _src or "") and re.fullmatch(r"#[0-9a-fA-F]{6}", bgc):
            css += f":root{{--{_name}:{_blend(_src, bgc, .22)};}}"

    # Optional per-theme decoration. Pure CSS on purpose: the gate is served on the gated
    # site's own origin under THEIR Content-Security-Policy, so a data: URI or an external
    # asset is one `img-src` directive away from silently not rendering. Gradients are
    # never blocked, need no request, and cost nothing to ship.
    #
    # Painted on body::after rather than ::before: ::before is the first child in paint
    # order and #bp-bg (the traffic canvas, z-index 0) fills the viewport, so a ::before
    # layer would be completely covered. ::after paints after the canvas and below .wrap
    # (z-index 1), which is the one slot between the two.
    # Typeface, when a theme has an opinion. SYSTEM STACKS ONLY -- the gate is served on
    # the gated site's origin under their Content-Security-Policy, so a webfont fetch is
    # one font-src directive away from silently falling back, on the page that matters
    # most. Same constraint that kept the frost decoration as inline SVG.
    #
    # Emitted only when set, so the nine themes without an opinion keep the page's own
    # stack rather than being handed a copy of it that can drift.
    font = theme.get("font")
    if font:
        css += f":root{{--font:{font};}}"

    deco = theme.get("deco") if with_deco else None
    if deco:
        css += deco

    # Component form for the canvas, which needs an alpha it varies at runtime.
    enc = v.get("enc") or ""
    if re.fullmatch(r"#[0-9a-fA-F]{6}", enc):
        er, eg, eb = (int(enc[i:i + 2], 16) for i in (1, 3, 5))
        css += f":root{{--enc-rgb:{er},{eg},{eb};}}"

    # Markup, i.e. NOT autoescaped. This is a stylesheet going into <style>, and Jinja was
    # HTML-escaping it: the frost layer's `content:""` came out as `content:&#34;&#34;`,
    # which is invalid CSS, so the declaration was dropped -- and a ::after with no valid
    # content generates no box at all. The layer never existed. Nothing else here had
    # noticed because no other rule in this function contains a quote.
    #
    # Safe to mark, and the reason is structural rather than a promise: every byte comes
    # from the THEMES dict in this file. The only caller-influenced input is ?theme=, and
    # active_theme() resolves it with `if override in THEMES`, so an unknown name yields
    # (None, None) and this returns "" before reaching any of the above. No request data
    # reaches this string. If a theme ever takes a value from outside this file, this must
    # go back to being escaped -- test_theme_override_and_off pins the injection case.
    return Markup(css)

BUDGET_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <title>{{ label }} · Countdown</title>
    {% if refresh %}<meta http-equiv="refresh" content="{{ refresh }}">{% endif %}
    <style>
        :root{
            --bg:#0b0d10; --card:#14171d; --line:#232732; --fg:#f4f6f8; --muted:#8b93a0;
            --go:#3ecf7c; --wait:#f0a63a; --sleep:#7aa2ff;
        }
        *{box-sizing:border-box}
        /* Not height:100% on body. With a fixed-height flex body and the content centred, a
           page taller than the screen overflows equally off the TOP and the bottom, and the
           top cannot be scrolled to: the lockout scene's ad cards were cut off on a phone.
           min-height plus an auto margin on .stack centres short content and lets tall
           content start at the top and scroll. tests/test_scene.py checks it in a browser. */
        html{height:100%}
        body{margin:0}
        body{
            background:radial-gradient(1200px 620px at 50% -15%, #181c24, var(--bg));
            color:var(--fg);
            font-family:var(--font,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif);
            -webkit-font-smoothing:antialiased;
            display:flex;align-items:flex-start;justify-content:center;
            min-height:100dvh;padding:24px;
            padding-bottom:max(24px,env(safe-area-inset-bottom));
        }
        /* Ambient "encrypted traffic through the porthole" background (canvas). */
        #bp-bg{position:fixed;inset:0;width:100%;height:100%;z-index:0;display:block}
        .card{
            position:relative;z-index:1;overflow:hidden;
            width:100%;max-width:380px;background:var(--card);border:1px solid var(--line);
            border-radius:20px;padding:38px 28px 30px;text-align:center;
            box-shadow:0 24px 70px rgba(0,0,0,.55);
            --accent:var(--wait);
        }
        .card.go{--accent:var(--go)} .card.wait{--accent:var(--wait)} .card.sleep{--accent:var(--sleep)}
        .card::before{content:"";position:absolute;top:0;left:0;right:0;height:3px;background:var(--accent)}
        .kicker{
            display:flex;align-items:center;justify-content:center;gap:8px;
            font-size:11.5px;font-weight:700;letter-spacing:.15em;text-transform:uppercase;
            color:var(--muted);margin-bottom:20px;
        }
        .kicker .dot{width:7px;height:7px;border-radius:50%;background:var(--accent)}
        .big{
            font-size:64px;font-weight:700;letter-spacing:-2px;line-height:1;margin:2px 0 0;
            color:var(--accent);font-variant-numeric:tabular-nums;
        }
        /* The refill bar on a "used up" gate: one wait in two phases (grace, then trickle),
           a tick at the seam. Seconds only, drawn by the countdown's own script below. */
        .cdlabel{font-size:12.5px;font-weight:600;color:var(--muted);margin:0 0 6px;letter-spacing:.02em}
        .rbar{position:relative;height:7px;border-radius:4px;background:rgba(255,255,255,.12);margin:16px auto 0;
              max-width:260px;overflow:hidden}
        .rbar i{display:block;height:100%;width:0;background:var(--accent);border-radius:4px}
        .rbar b{position:absolute;top:0;bottom:0;width:2px;background:#fff;opacity:.75}
        h1{font-size:19px;font-weight:600;margin:16px 0 0;letter-spacing:-.2px}
        p{color:var(--muted);font-size:14.5px;line-height:1.55;margin:10px auto 0;max-width:30ch}
        .actions{margin-top:28px;display:flex;flex-direction:column;gap:10px}
        /* [hidden] is only a UA-stylesheet rule, and ANY author rule that sets display
           beats it -- author styles win over UA styles regardless of specificity. The
           reflection panel's button row is <div class="actions" id="ractions" hidden>,
           so the line above un-hid it, and "Continue anyway" sat there enabled from the
           moment the panel opened. You never had to pick a chip, startHold() therefore
           never ran, the 15s pause never appeared, and the trigger field stayed empty --
           so log_reflection() dropped every entry silently. 44 prompts over six days
           produced zero recorded reflections. Harmless from 2026-07-30 until the pause
           landed on 2026-08-19 and made engaging the expensive path; the data goes to
           zero on 2026-08-27 and never recovers.
           This must stay above any rule that sets display on a class also used with
           [hidden]. tests/test_pages.py asserts it. */
        [hidden]{display:none!important}
        button{
            width:100%;padding:15px;font-size:16px;font-weight:600;border:none;
            border-radius:12px;cursor:pointer;-webkit-tap-highlight-color:transparent;
            transition:transform .05s ease,opacity .15s ease;
        }
        button:active{transform:scale(.985)}
        .enter{background:var(--go);color:#06120b}
        .blocked{background:#1c2028;color:var(--muted);cursor:default}
        /* A focus block's way out: a plain link to the box, styled as a quiet button. */
        .endfocus{display:block;padding:14px;border:1px solid var(--line);border-radius:12px;
            color:var(--muted);font-size:15px;font-weight:600;text-decoration:none}
        .hint{font-size:12px;color:#5f6773;margin-top:2px}
        /* The lockout window sits inside the card, under the countdown. The card stays the
           only thing with a width of its own; the scene sizes its canvas to a whole
           multiple of its native pixels, so nothing here may scale it. */
        .stack{position:relative;z-index:1;width:100%;display:flex;flex-direction:column;
            align-items:center;gap:16px;margin:auto}
        /* Edge to edge across the card (cancels its 28px padding): the picture is zoomed in
           whole device pixels, so a few lost pixels of width can cost a whole zoom step.
           The card is as wide as the stack was, so this is the size the window had above it. */
        .card.win{max-width:760px}
        #cd-scene{margin:18px -28px 0;display:flex;justify-content:center}
        #cd-scene canvas{display:block}
        .foot{display:block;margin-top:18px;font-size:12px;color:#5f6773;text-decoration:none}
        .foots{display:flex;gap:18px;justify-content:center;align-items:center;margin-top:18px}
        .infobtn{width:19px;height:19px;padding:0;border-radius:50%;border:1px solid var(--line);
            background:transparent;color:#5f6773;font:600 11px/1 -apple-system,Roboto,Arial,sans-serif;
            cursor:pointer;flex:none}
        .infobtn:hover{color:var(--fg);border-color:#3a4150}
        /* Explains the live traffic feed behind the page. Sits inside the card (which clips
           overflow), so it covers the content rather than escaping the rounded corners. */
        .bgpanel{position:absolute;inset:0;z-index:3;display:none;flex-direction:column;
            justify-content:flex-start;gap:9px;padding:20px 22px;text-align:left;
            overflow-y:auto;-webkit-overflow-scrolling:touch;
            background:rgba(14,17,22,.93);-webkit-backdrop-filter:blur(6px);backdrop-filter:blur(6px)}
        .bgpanel.on{display:flex}
        .bgpanel h2{margin:0 0 1px;font-size:14.5px;font-weight:700;letter-spacing:-.2px;text-align:center}
        .bgpanel p{margin:0;font-size:12px;line-height:1.45;color:var(--muted);max-width:none}
        .bgpanel .key{display:flex;gap:9px;align-items:flex-start;font-size:12.5px;line-height:1.45;color:var(--fg)}
        .bgpanel .sw{width:9px;height:9px;border-radius:2px;flex:none;margin-top:4px}
        .bgpanel .sw.g{background:#4ede8c} .bgpanel .sw.r{background:#f06060}
        .bgpanel .pct{margin-left:auto;padding-left:8px;font-variant-numeric:tabular-nums;
            font-weight:700;font-size:12.5px;color:var(--fg)}
        .bgbar{display:flex;height:9px;border-radius:5px;overflow:hidden;background:#0e1116;margin:2px 0 4px}
        .bgbar i{display:block;height:100%;width:0;transition:width .4s}
        #bgBarG{background:#4ede8c} #bgBarR{background:#f06060}
        .bgpanel .fine{font-size:11px;line-height:1.4;color:var(--faint,#5f6773)}
        .bgpanel .dismiss{margin-top:auto;flex:none;background:transparent;border:1px solid var(--line);
            color:var(--muted);border-radius:9px;padding:9px;font-size:13px;width:100%;cursor:pointer}
        .foots .foot{margin-top:0}
        /* Your own number, shown at the moment it is relevant. Deliberately not styled as
           an alarm: it is a fact you produced, and dressing it as a warning would invite
           you to discount it as the tool nagging. */
        .r-mirror{margin:10px 0 2px;font-size:13.5px;line-height:1.5;color:var(--fg);
            background:rgba(0,0,0,.18);border-left:2px solid var(--wait);
            padding:8px 11px;border-radius:0 8px 8px 0}
        .r-mirror b{color:var(--wait)}
        .cont:disabled{opacity:.45;cursor:default}
        /* Pre-entry reflection: a why-am-I-here pause with concrete alternatives. */
        .r-q{font-size:15px;color:var(--fg);font-weight:600;margin:2px 0 14px;line-height:1.45}
        .chips{display:flex;flex-wrap:wrap;gap:8px;justify-content:center}
        .chip{width:auto;padding:9px 13px;font-size:13.5px;font-weight:600;border-radius:999px;
              background:#1c2028;color:var(--fg);border:1px solid var(--line)}
        .chip.sel{background:var(--accent);color:#0a1020;border-color:transparent}
        .r-list{margin-top:16px;text-align:left}
        .r-lead{font-size:13px;color:var(--muted);margin:0 0 10px}
        .r-list ul{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:9px}
        .r-list li{display:flex;gap:9px;align-items:flex-start;font-size:14px;color:var(--fg);line-height:1.4}
        .r-list li::before{content:"\\25CB";color:var(--accent)}
        .pass{background:var(--go);color:#06120b}
        .cont{background:transparent;color:var(--muted);border:1px solid var(--line)}
        .cont:active{opacity:.7}
    </style>
</head>
<body>
    <canvas id="bp-bg" aria-hidden="true"></canvas>
    <div class="stack">
    <div class="card {{ mood }}{% if scene_js %} win{% endif %}">
        <div class="kicker"><span class="dot"></span>{% if theme_emoji %}{{ theme_emoji }} {% endif %}{{ overline }}</div>
        {% if countdown %}{% if refill %}<div class="cdlabel">{{ refill.label }}</div>{% endif %}<div id="cd" class="big" data-secs="{{ countdown }}">·</div>
        {% if refill %}<div id="rb" class="rbar" aria-hidden="true" data-total="{{ refill.total }}" data-elapsed="{{ refill.elapsed }}" data-tick="{{ refill.tick }}"><i></i><b></b></div>{% endif %}
        {% elif headline %}<div class="big">{{ headline }}</div>{% endif %}
        {% if title %}<h1>{{ title }}</h1>{% endif %}
        <p>{{ message }}</p>
        <div class="actions">
            {% if can_enter and not show_reflect %}
            <form action="/budget/enter?site={{ site }}{% if next_url %}&next={{ next_url|urlencode }}{% endif %}" method="post">
                <button class="enter" type="submit">Enter {{ label }}</button>
            </form>
            {% elif can_enter %}
            <button class="enter" type="button" id="beginBtn">Enter {{ label }}</button>
            <div id="passMsg" hidden>
              <div class="kicker"><span class="dot"></span>{{ pass_line.0 }}</div>
              <h1>{{ pass_line.1 }}</h1>
              <p>{{ pass_line.2 }}</p>
            </div>
            <!-- The script at the bottom of this page is inside a Jinja raw block, so
                 interpolation does not happen there and a template expression would be
                 emitted verbatim -- a JavaScript syntax error that kills the whole
                 reflection UI. Values ride on this element instead, which is rendered
                 out here where interpolation still works.
                 (Do not name the raw tag literally in a comment. Jinja parses tags
                 inside HTML comments too, so writing it here opens a real block and
                 silently freezes the rest of the template. That is not hypothetical.) -->
            <div id="reflect" hidden data-regret="{{ regret_json }}" data-hold="{{ enter_pause }}">
                <p class="r-q">{{ reflect_q }}</p>
                <div class="chips" id="chips"></div>
                <div class="r-list" id="rlist" hidden>
                    <p class="r-lead" id="rlead"></p>
                    <ul id="ritems"></ul>
                </div>
                <p class="r-mirror" id="rmirror" hidden></p>
                <div class="actions" id="ractions" hidden>
                    <button class="pass" type="button" id="passBtn">I'll pass — I'm good</button>
                    <form action="/budget/enter?site={{ site }}{% if next_url %}&next={{ next_url|urlencode }}{% endif %}" method="post">
                        <input type="hidden" name="trigger" id="trigField" value="">
                        <button class="cont" type="submit" id="contBtn">Continue to {{ label }} anyway</button>
                    </form>
                </div>
            </div>
            {% elif focus_link %}
            {#- Ending a block happens on the box, never on this origin. No box address
                (tailnet listener down): say where else it can be ended, rather than
                leave the page without a way out. -#}
            {% if mon %}<a class="endfocus" href="{{ mon }}/focus?from={{ site }}{% if at %}&at={{ at|urlencode }}{% endif %}">End this block</a>
            {% else %}<p class="hint">End it on the desk.</p>{% endif %}
            {% elif button_text %}
            <button class="blocked" disabled>{{ button_text }}</button>
            {% endif %}
            {#- Locked out -- cooldown, night or a spent budget -- is the moment a feed
                would have kept going. Give the eye something that ends instead: a window
                to look out of. Empty (no script) when you can enter, or the file is missing. -#}
            {% if scene_js %}<div id="cd-scene"><canvas id="cd-scene-c"></canvas></div>{% endif %}
        </div>
        <!-- Absolute links to the BOX, not relative ones onto the gated site: the
             dashboard deliberately no longer exists on this origin. -->
        <div class="foots">{% if mon %}<a class="foot" href="{{ mon }}/stats?from={{ site }}{% if at %}&at={{ at|urlencode }}{% endif %}">Usage stats</a><a class="foot" href="{{ mon }}/health?from={{ site }}{% if at %}&at={{ at|urlencode }}{% endif %}">Pi health</a>{% endif %}<button class="infobtn" id="bgInfoBtn" type="button" aria-label="What is the moving background?">i</button></div>
        <div class="bgpanel" id="bgPanel">
            <h2>The moving background</h2>
            <p>A live picture of the web traffic passing through this box right now.</p>
            <div class="bgbar"><i id="bgBarG"></i><i id="bgBarR"></i></div>
            <div class="key"><span class="sw g"></span><span><b>Encrypted</b> (HTTPS) — scrambled, unreadable. Exactly what you want.</span><span class="pct" id="bgPctG">—</span></div>
            <div class="key"><span class="sw r"></span><span><b>In the clear</b> (DNS + plain HTTP) — readable by anyone in between.</span><span class="pct" id="bgPctR">—</span></div>
            <p class="fine" id="bgRate">measuring…</p>
            <p class="fine"><b>What's counted:</b> web traffic through this box — HTTPS (:443), HTTP (:80)
               and DNS (:53). Not other protocols, and not devices that aren't routed through the box.
               So it's your web browsing, not literally everything.</p>
            <p class="fine">The scrolling lines are a stand-in, not your actual packets — the
               <b>proportions and the volume are real</b>, the hex digits are not. Nothing is recorded
               or sent anywhere.</p>
            <button class="dismiss" id="bgInfoClose" type="button">Got it</button>
        </div>
    </div>
    </div>
    {% if scene_js %}
    {#- Inlined, not linked: the gate is on the gated site's origin, so a script src is a
        request that site's policy can refuse, and this page has to render offline from
        the box. The file is ours (scene/*.js, taking turns), read by scene_js(). -#}
    <script>{{ scene_js }}</script>
    {% raw %}<script>
    (function(){
        var c=document.getElementById("cd-scene-c"), S=window.CooldownScene;
        if(!c||!S) return;
        // The look comes from the browser's clock, never the server's: it is a picture of
        // Boston's light, and lookFor() converts Boston's sunset into whatever zone this
        // device is in, so it stays right while you travel. Nothing is sent anywhere.
        var look=S.lookFor(new Date());
        var scene=S.mount(c,{season:look.season,time:look.time});
        function sync(){ var n=S.lookFor(new Date()), o=scene.look();
            if(n.season!==o.season||n.time!==o.time) scene.setLook(n); }
        setInterval(sync,600000);
        document.addEventListener("visibilitychange",function(){ if(!document.hidden) sync(); });
    })();
    </script>{% endraw %}
    {% endif %}
    {% if countdown %}
    <script>
    (function(){
        var el=document.getElementById("cd");
        // Anchor to an absolute deadline and derive the remaining time from the wall
        // clock every tick. A plain `s--` counter drifts whenever the browser throttles
        // timers (backgrounded tab, locked phone), so it lagged reality until a manual
        // refresh. Computing (deadline - now) is self-correcting; hitting zero reloads
        // to re-sync with the server's authoritative value.
        var deadline=Date.now()+parseInt(el.dataset.secs,10)*1000;
        function fmt(n){var h=Math.floor(n/3600),m=Math.floor(n%3600/60),x=n%60,p=function(v){return String(v).padStart(2,"0")};
            return h?h+":"+p(m)+":"+p(x):m+":"+p(x);}
        // The refill bar (a "used up" gate) rides this same tick rather than a second
        // timer: elapsed/total are seconds handed over by the server, anchored here to the
        // moment the page loaded.
        var rb=document.getElementById("rb"), t0=Date.now(), fill=null;
        if(rb){ fill=rb.firstElementChild;
            var total=parseInt(rb.dataset.total,10)||1;
            rb.lastElementChild.style.left=Math.min(100,100*parseInt(rb.dataset.tick,10)/total)+"%"; }
        function bar(){ var e=parseInt(rb.dataset.elapsed,10)+(Date.now()-t0)/1000;
            fill.style.width=Math.max(0,Math.min(100,100*e/total))+"%"; }
        function tick(){ var s=Math.round((deadline-Date.now())/1000);
            if(s<=0){location.reload();return;} el.textContent=fmt(s); if(rb) bar(); }
        tick(); setInterval(tick,1000);
        // Recompute immediately on return, don't wait for the next (throttled) tick.
        document.addEventListener("visibilitychange",function(){ if(!document.hidden) tick(); });
    })();
    </script>
    {% endif %}
    {% if can_enter and show_reflect %}{% raw %}
    <script>
    (function(){
        var TRIGGERS = [
          { key:"tired", label:"\\uD83D\\uDE34 Tired", lead:"Rest \\u2014 scrolling won't recharge you.",
            items:["Put the phone down, eyes closed for 10 min","Drink a glass of water","If it's late, just go to bed","Step outside for 2 min of air"] },
          { key:"bored", label:"\\uD83D\\uDE10 Bored", lead:"Boredom is a nudge, not an emergency.",
            items:["Text someone you've meant to","5 minutes on one to-do","Open that book or a saved article","Sit with it for 60s \\u2014 it passes"] },
          { key:"stressed", label:"\\uD83D\\uDE30 Stressed", lead:"A feed won't settle this.",
            items:["5 slow breaths \\u2014 in 4, out 6","Write down what's on your mind","Short walk, even around the room","Do one small thing you can control"] },
          { key:"avoiding", label:"\\uD83D\\uDE2C Avoiding something", lead:"What are you putting off?",
            items:["Name the thing you're dodging","Do just its first 2 minutes","Shrink it to one tiny step","Set a 10-min timer and start"] },
          { key:"habit", label:"\\uD83D\\uDD01 Just habit", lead:"You reached without deciding.",
            items:["Did I actually mean to open this?","Put the phone in another room","One slow breath, then choose","Do what you picked it up to avoid"] },
          { key:"need", label:"\\u2705 I actually need it", lead:"Fair enough \\u2014 be deliberate.",
            items:["Get in, get what you need, get out","Hold a rough time limit in mind","Then back to the real thing"] }
        ];
        for(var i=TRIGGERS.length-1;i>0;i--){ var j=Math.floor(Math.random()*(i+1));
          var t=TRIGGERS[i]; TRIGGERS[i]=TRIGGERS[j]; TRIGGERS[j]=t; }   // no fixed positions to memorise
        var reflect=document.getElementById("reflect"); if(!reflect) return;
        var picked="";
        var REGRET={}, HOLD=15;
        (reflect.getAttribute("data-regret")||"").split(";").forEach(function(part){
            var kv=part.split(":"); if(kv.length!==2) return;
            var nt=kv[1].split("/"); if(nt.length!==2) return;
            REGRET[kv[0]]={no:parseInt(nt[0],10)||0,total:parseInt(nt[1],10)||0};
        });
        HOLD=parseInt(reflect.getAttribute("data-hold")||"15",10)||15;
        var mirror=document.getElementById("rmirror"), cont=document.getElementById("contBtn");
        var holdTimer=null, contLabel=cont?cont.textContent:"";

        // Your own answer, read back at the moment you are deciding. Only when there is
        // enough of it: a 1-of-1 regret rate is 100% and teaches you to distrust the
        // number. The server withholds anything under REGRET_MIN_SAMPLES.
        function showMirror(key){
            var d=REGRET[key];
            if(!d||!d.no){ mirror.hidden=true; return; }
            mirror.innerHTML = "Last <b>"+d.total+"</b> times you said this, you afterwards said it "+
                "wasn't worth it <b>"+d.no+"</b> of them.";
            mirror.hidden=false;
        }

        // The pause. Applies to Continue only -- passing is always instant, because the
        // friction belongs on the path you regret, not on the one you do not.
        function startHold(){
            if(!cont) return;
            if(holdTimer){ clearInterval(holdTimer); }
            var left=HOLD;
            cont.disabled=true;
            cont.textContent=contLabel+" ("+left+")";
            holdTimer=setInterval(function(){
                left--;
                if(left<=0){ clearInterval(holdTimer); holdTimer=null;
                             cont.disabled=false; cont.textContent=contLabel; }
                else { cont.textContent=contLabel+" ("+left+")"; }
            },1000);
        }
        var begin=document.getElementById("beginBtn"), chips=document.getElementById("chips"),
            list=document.getElementById("rlist"), lead=document.getElementById("rlead"),
            items=document.getElementById("ritems"), actions=document.getElementById("ractions"),
            pass=document.getElementById("passBtn");
        begin.addEventListener("click",function(){ begin.style.display="none"; reflect.hidden=false; });
        TRIGGERS.forEach(function(t){
            var b=document.createElement("button"); b.type="button"; b.className="chip"; b.textContent=t.label;
            b.addEventListener("click",function(){
                [].forEach.call(chips.children,function(c){ c.classList.remove("sel"); });
                b.classList.add("sel"); picked=t.key;
                var hid=document.getElementById("trigField"); if(hid) hid.value=t.key;
                lead.textContent=t.lead; items.innerHTML="";
                t.items.forEach(function(it){ var li=document.createElement("li"); li.textContent=it; items.appendChild(li); });
                list.hidden=false; actions.hidden=false;
                showMirror(t.key); startHold();
            });
            chips.appendChild(b);
        });
        pass.addEventListener("click",function(){
            if(picked){ var fd=new FormData(); fd.append("trigger",picked);
              fetch("/budget/reflect",{method:"POST",body:fd,keepalive:true}).catch(function(){}); }
            var msg=document.getElementById("passMsg");
            document.querySelector(".card").innerHTML = msg ? msg.innerHTML : "";
        });
    })();
    </script>
    {% endraw %}{% endif %}
"""

# The ambient background block, spliced back in below.
BG_BLOCK = """    {% raw %}
    <script>
    (function(){
      // Report the browser's timezone from the GATE, not only from a live session.
      //
      // note_client_tz() runs before the heartbeat's token check, so this records the
      // zone even though the POST itself comes back 403 -- and that is the whole point.
      // The heartbeat only fires during an active session, so the original wiring could
      // not learn where you are while you were locked out. Fly west, land at 8pm local,
      // and the box thinks it is 11pm and curfews you: no session, so no heartbeat, so
      // no zone report, so the curfew stays wrong. A deadlock that only bites on exactly
      // the evening you need it not to. No new endpoint -- the gated-origin budget is
      // spent, and this reuses one whose first act already is to read this parameter.
      try {
        var _tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
        if (_tz) fetch("/budget/heartbeat?tz=" + encodeURIComponent(_tz),
                       {method:"POST", cache:"no-store", keepalive:true})
                 .catch(function(){});
      } catch (e) {}
      var TOK=(document.querySelector('meta[name="cd-tok"]')||{}).content||"";
      var FEED=(document.querySelector('meta[name="cd-feed"]')||{}).content||"/budget/feed";
      var b=document.getElementById("bgInfoBtn"), p=document.getElementById("bgPanel"),
          x=document.getElementById("bgInfoClose");
      if(b&&p){
        var timer=null;
        function rate(n){ if(n<1024) return n+" B/s"; if(n<1048576) return (n/1024).toFixed(n<10240?1:0)+" KB/s"; return (n/1048576).toFixed(1)+" MB/s"; }
        function refresh(){
          fetch(FEED+"?t="+TOK+"&_="+Date.now(),{cache:"no-store"}).then(function(r){return r.json();})
            .then(function(d){
              var e=d.enc||0, u=d.unenc||0, tot=e+u;
              var g=document.getElementById("bgPctG"), rr=document.getElementById("bgPctR"),
                  bg=document.getElementById("bgBarG"), br=document.getElementById("bgBarR"),
                  rt=document.getElementById("bgRate");
              if(!tot){ g.textContent="—"; rr.textContent="—"; bg.style.width="0"; br.style.width="0";
                        rt.textContent="Quiet right now — nothing measurable flowing through."; return; }
              var pg=Math.round(e/tot*100);
              g.textContent=pg+"%"; rr.textContent=(100-pg)+"%";
              bg.style.width=pg+"%"; br.style.width=(100-pg)+"%";
              rt.textContent="Right now: "+rate(e)+" encrypted, "+rate(u)+" in the clear.";
            }).catch(function(){});
        }
        function open_(){ p.classList.add("on"); refresh(); clearInterval(timer); timer=setInterval(refresh,2000); }
        function close_(){ p.classList.remove("on"); clearInterval(timer); timer=null; }
        b.addEventListener("click", function(){ p.classList.contains("on") ? close_() : open_(); });
        if(x) x.addEventListener("click", close_);
        document.addEventListener("keydown", function(e){ if(e.key==="Escape") close_(); });
      }
    })();
    </script>
    <script>
    (function(){
      var TOK=(document.querySelector('meta[name="cd-tok"]')||{}).content||"";
      var FEED=(document.querySelector('meta[name="cd-feed"]')||{}).content||"/budget/feed";
      var c=document.getElementById("bp-bg"); if(!c||!c.getContext) return;
      var ctx=c.getContext("2d"), W=0, H=0, DPR=Math.min(2, window.devicePixelRatio||1);
      var reduce=window.matchMedia&&window.matchMedia("(prefers-reduced-motion:reduce)").matches;
      var HEX="0123456789abcdef";
      // Scroll speed is CONSTANT and never varies — varying it made a lull look like lag.
      // Traffic level drives DENSITY, packet length and brightness instead: a quiet link is
      // sparse and dim, a busy one fills the screen. Same rhythm, obvious difference.
      var lineH=18, buf=[], sub=0, speed=0.6, redP=0.05, tred=0.05, topFade, botFade;
      var intens=0.25, tintens=0.25;              // eased traffic level, 0..1
      var cols=1, colW=320, maxBytes=12;          // columns fill the full width (was one skinny column)
      function hx(n){ var s=""; for(var i=0;i<n;i++){ s+=HEX[(Math.random()*16)|0]; if(i&1) s+=" "; } return s.trim(); }
      // both are hex; colour is the only tell — green = encrypted (TLS), red = unencrypted (DNS/HTTP)
      function cell(){
        if(Math.random() > 0.20 + intens*0.80) return null;      // gaps when it's quiet
        var red = Math.random() < redP;
        var n = 3 + Math.round(Math.random() * (2 + intens * (maxBytes - 3)));
        return { r: red?1:0, tag: red ? (Math.random()<0.7?"DNS":"HTTP") : "TLS",
                 text: hx(n > maxBytes ? maxBytes : n) };
      }
      function newRow(){ var a=[]; for(var i=0;i<cols;i++) a.push(cell()); return a; }
      function resize(){
        W=c.clientWidth; H=c.clientHeight; c.width=W*DPR; c.height=H*DPR; ctx.setTransform(DPR,0,0,DPR,0,0);
        cols = Math.max(1, Math.round(W / 320));
        colW = W / cols;
        maxBytes = Math.max(4, Math.floor((colW - 64) / 10.8));   // 12px monospace, "aa " per byte
        var N=Math.ceil(H/lineH)+2;
        buf = [];                                    // row shape depends on cols, so rebuild
        while(buf.length<N) buf.push(newRow());
        topFade=ctx.createLinearGradient(0,0,0,64); topFade.addColorStop(0,"#070b0e"); topFade.addColorStop(1,"rgba(7,11,14,0)");
        botFade=ctx.createLinearGradient(0,H-64,0,H); botFade.addColorStop(0,"rgba(7,11,14,0)"); botFade.addColorStop(1,"#070b0e");
      }
      // Read the theme instead of hardcoding it. The stream's colours are SEMANTIC --
      // red is in-the-clear, the other is encrypted -- so the pair has to stay legible,
      // but nothing required the encrypted half to be green. Green-on-red is the worst
      // possible pair for the ~8% of men with red-green colour blindness; the themed
      // blues and teals separate BETTER under deuteranopia and protanopia simulation
      // than the green they replace, which is checked by a test. Unencrypted stays red:
      // it is the alert, and red is right for it.
      function CSSV(n, dflt){
        try { var v = getComputedStyle(document.documentElement).getPropertyValue(n).trim();
              return v || dflt; } catch(e){ return dflt; }
      }
      var ENCRGB = CSSV("--enc-rgb","78,222,140");
      function draw(){
        if(!reduce){ redP+=(tred-redP)*0.05; intens+=(tintens-intens)*0.04; sub+=speed;
          while(sub>=lineH){ sub-=lineH; buf.shift(); buf.push(newRow()); } }
        ctx.fillStyle=CSSV("--bg","#070b0e"); ctx.fillRect(0,0,W,H);
        ctx.font="600 12px ui-monospace,Menlo,monospace"; ctx.textBaseline="alphabetic";
        var br = 0.55 + intens*0.85;                                  // busier = brighter
        var tagA=(0.30*br).toFixed(3), redA=(0.52*br).toFixed(3), grnA=(0.42*br).toFixed(3);
        for(var i=0;i<buf.length;i++){ var row=buf[i], y=i*lineH - sub + lineH;
          for(var k=0;k<row.length;k++){ var cl=row[k]; if(!cl) continue;
            var x=k*colW;
            ctx.fillStyle="rgba(120,132,142,"+tagA+")"; ctx.fillText(cl.tag, x+12, y);
            ctx.fillStyle=cl.r? "rgba(240,96,96,"+redA+")":"rgba("+ENCRGB+","+grnA+")";
            ctx.fillText(cl.text, x+52, y);
          }
        }
        ctx.fillStyle=topFade; ctx.fillRect(0,0,W,64);
        ctx.fillStyle=botFade; ctx.fillRect(0,H-64,W,64);
        if(!reduce) requestAnimationFrame(draw);
      }
      function poll(){
        fetch(FEED+"?t="+TOK+"&_="+Date.now(),{cache:"no-store"}).then(function(r){return r.json();})
          .then(function(d){ if(d){ var tot=(d.enc||0)+(d.unenc||0);
            tred=tot>0? Math.max(0.015, Math.min(0.7, d.unenc/tot)) : 0.02;  // red share = the REAL exposed ratio
            tintens=Math.max(0.12, Math.min(1, Math.log(1+tot/400)/Math.log(3000)));  // fills the screen when busy
          } }).catch(function(){});
      }
      resize(); draw();
      var rzT; window.addEventListener("resize", function(){ clearTimeout(rzT); rzT=setTimeout(resize, 220); });
      if(!reduce){ poll(); setInterval(poll, 2000); }
    })();
    </script>
    {% endraw %}
"""

BUDGET_PAGE += BG_BLOCK + """</body>
</html>
"""

STATS_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <title>Usage · Countdown</title>
    <style>
        :root{
            --bg:#0b0d10; --card:#14171d; --line:#232732; --fg:#f4f6f8; --muted:#8b93a0;
            --faint:#5f6773; --grid:#232732;
            /* series colours come from the server (one per site in SITES) */
            --good:#0ca30c; --warn:#ec835a;
        }
        *{box-sizing:border-box}
        body{
            margin:0;background:var(--bg);color:var(--fg);
            font-family:var(--font,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif);
            -webkit-font-smoothing:antialiased;
            padding:28px 16px max(28px,env(safe-area-inset-bottom));
            display:flex;justify-content:center;
        }
        .wrap{width:100%;max-width:560px}
        .kicker{
            display:flex;align-items:center;gap:8px;justify-content:center;
            font-size:11.5px;font-weight:700;letter-spacing:.15em;text-transform:uppercase;
            color:var(--muted);margin-bottom:18px;
        }
        .kicker .dot{width:7px;height:7px;border-radius:50%;background:var(--s1)}
        .tiles{display:flex;gap:10px;margin-bottom:12px}
        .tile{
            flex:1;background:var(--card);border:1px solid var(--line);border-radius:14px;
            padding:14px 12px;text-align:center;
        }
        .tile .v{font-size:26px;font-weight:700;letter-spacing:-.5px;line-height:1.1}
        .tile .v.down{color:var(--good)} .tile .v.up{color:var(--warn)}
        .tile .k{font-size:11px;color:var(--faint);margin-top:5px;letter-spacing:.04em;text-transform:uppercase}
        .card{
            background:var(--card);border:1px solid var(--line);border-radius:16px;
            padding:20px 16px 14px;
        }
        .card h2{font-size:13px;font-weight:600;color:var(--muted);margin:0 0 16px;letter-spacing:.02em}
        .chart{display:flex;align-items:flex-end;gap:6px;height:150px;border-bottom:1px solid var(--grid);padding-bottom:0}
        .day{flex:1;display:flex;flex-direction:column;justify-content:flex-end;gap:2px;height:100%;position:relative;border-radius:4px 4px 0 0}
        .seg{width:100%;min-height:2px}
        .day .seg:first-child{border-radius:4px 4px 0 0}
        .day .tip{
            display:none;position:absolute;bottom:calc(100% + 8px);left:50%;transform:translateX(-50%);
            background:#1c2028;border:1px solid var(--line);border-radius:8px;padding:8px 10px;
            font-size:12px;line-height:1.6;white-space:nowrap;z-index:5;color:var(--fg);
            box-shadow:0 8px 24px rgba(0,0,0,.5);pointer-events:none;
        }
        .day:hover .tip{display:block}
        .tip b{font-weight:600}
        .tip .d{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:5px;vertical-align:1px}
        .xlabels{display:flex;gap:6px;margin-top:6px}
        .xlabels span{flex:1;text-align:center;font-size:10px;color:var(--faint)}
        .legend{display:flex;gap:16px;justify-content:center;margin-top:14px;font-size:12px;color:var(--muted)}
        .legend .d{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;vertical-align:0}
        .live{font-size:12px;color:var(--faint);text-align:center;margin-top:16px}
        .live.stale{color:var(--warn)}
        details{margin-top:14px}
        summary{font-size:12px;color:var(--faint);cursor:pointer;text-align:center;list-style:none}
        table{width:100%;border-collapse:collapse;margin-top:10px;font-size:12.5px}
        th,td{padding:5px 6px;text-align:right;color:var(--muted);font-variant-numeric:tabular-nums}
        th{color:var(--faint);font-weight:600;border-bottom:1px solid var(--line)}
        td:first-child,th:first-child{text-align:left}
        tr.today td{color:var(--fg)}
        .back{display:block;text-align:center;margin-top:20px;font-size:12.5px;color:var(--faint);text-decoration:none}
        /* The way out. The dashboard sits on a different origin from the gate, so this is
           the only link that crosses back — it should not look like a footnote. */
        .back.home{margin-top:22px;padding:11px;border:1px solid var(--line);border-radius:11px;
            color:var(--fg);font-size:13.5px;font-weight:600}
        .cd-n{font-size:22px;font-weight:650;color:var(--fg);font-variant-numeric:tabular-nums}
        .cd-row{color:var(--muted);font-size:13px}
        .cd-sub{color:var(--faint);font-size:12.5px;margin-top:6px}
        .cd-warn{color:var(--warn)}
        .why-row{display:flex;align-items:center;gap:10px;margin-top:9px;font-size:13px}
        .why-lab{width:9.5em;flex:none;color:var(--fg)}
        .why-bar{flex:1;height:9px;background:#0e1116;border-radius:5px;overflow:hidden}
        .why-bar i{display:block;height:100%;background:var(--s1);border-radius:5px}
        .why-n{width:5.5em;text-align:right;color:var(--muted);font-variant-numeric:tabular-nums;font-size:12.5px}
        .why-foot{margin-top:14px;padding-top:12px;border-top:1px solid var(--line);font-size:13px;color:var(--muted)}
        .why-foot b{color:var(--good);font-size:15px}
        .why-empty{color:var(--faint);font-size:12.5px;margin-top:8px;line-height:1.5}
        .worth-block{margin-top:18px;padding-top:14px;border-top:1px solid var(--line)}
        .worth-block h3{font-size:12.5px;font-weight:600;color:var(--muted);margin:0 0 12px;letter-spacing:.02em}
        .why-bar i.w-lo{background:var(--good)}     /* rarely worth it = the useful finding */
        .why-bar i.w-mid{background:var(--s3)}
        .why-bar i.w-hi{background:var(--s1)}
        .worth-foot{margin-top:12px;font-size:12.5px;color:var(--muted);line-height:1.5}
        .worth-foot b{color:var(--fg)}
    </style>
</head>
<body>
<div class="wrap">
    <div class="kicker"><span class="dot"></span>Usage · Last 14 days</div>

    <div class="tiles">
        <div class="tile"><div class="v">{{ today_min }}m</div><div class="k">Today</div></div>
        <div class="tile"><div class="v">{{ week_avg }}m</div><div class="k">7-day avg</div></div>
        <div class="tile">
            <div class="v {{ trend_cls }}">{{ trend }}</div><div class="k">vs prior week</div>
        </div>
    </div>

    {% if google_line %}<div class="live" style="margin-bottom:12px">{{ google_line }}</div>
    {% endif %}
    <div class="card" style="margin-bottom:12px">
        <h2>Why you reach for it &mdash; last {{ why.days }} days</h2>
        {% if why.total %}
        {% for row in why.rows %}
        <div class="why-row">
            <span class="why-lab">{{ row.label }}</span>
            <span class="why-bar"><i style="width:{{ row.bar }}%"></i></span>
            <span class="why-n">{{ row.n }}&times; &middot; {{ row.pct }}%</span>
        </div>
        {% endfor %}
        <div class="why-foot">Naming it was enough to stop you <b>{{ why.passes }}</b> of {{ why.total }} times
            ({{ why.rate }}%).</div>
        {% else %}
        <div class="why-empty">Nothing yet. When the gate asks why you're reaching for a site, the
            answer you pick is recorded here &mdash; along with whether naming it was enough to stop you,
            and whether you judged the time worth it afterwards. It never leaves this box.</div>
        {% endif %}
        {% if worth.total %}
        <div class="worth-block">
            <h3>&hellip;and afterwards, was it worth it?</h3>
            {% for row in worth.rows %}
            <div class="why-row">
                <span class="why-lab">{{ row.label }}</span>
                <span class="why-bar"><i class="{{ 'w-lo' if row.pct < 34 else ('w-hi' if row.pct >= 67 else 'w-mid') }}"
                      style="width:{{ row.pct }}%"></i></span>
                <span class="why-n">{{ row.pct }}% &middot; {{ row.n }}&times;</span>
            </div>
            {% endfor %}
            <div class="worth-foot">Overall you called it worth it <b>{{ worth.rate }}%</b> of the time
                ({{ worth.yes }} of {{ worth.total }}). The pairing is the point: the reason you go in
                predicts the answer better than the site does.</div>
        </div>
        {% endif %}
    </div>

    <div class="card">
        <h2>Minutes on screen per day</h2>
        <div class="chart">
        {% for d in days %}
            <div class="day">
                {% for sr in series|reverse %}{% if d.pcts[sr.key] %}<div class="seg" style="height:{{ d.pcts[sr.key] }}%;background:{{ sr.color }}"></div>{% endif %}{% endfor %}
                <div class="tip"><b>{{ d.label_full }}</b><br>
                    {% for sr in series %}<span class="d" style="background:{{ sr.color }}"></span>{{ sr.label }} {{ d.mins[sr.key] }}m<br>
                    {% endfor %}<b>{{ d.total_min }}m total</b>
                </div>
            </div>
        {% endfor %}
        </div>
        <div class="xlabels">{% for d in days %}<span>{{ d.label }}</span>{% endfor %}</div>
        <div class="legend">
            {% for sr in series %}<span><span class="d" style="background:{{ sr.color }}"></span>{{ sr.label }}</span>{% endfor %}
        </div>
        <details>
            <summary>Table view</summary>
            <table>
                <tr><th>Day</th>{% for sr in series %}<th>{{ sr.label }}</th>{% endfor %}<th>Total</th></tr>
                {% for d in days %}
                <tr {% if loop.last %}class="today"{% endif %}>
                    <td>{{ d.label_full }}</td>{% for sr in series %}<td>{{ d.mins[sr.key] }}m</td>{% endfor %}<td>{{ d.total_min }}m</td>
                </tr>
                {% endfor %}
            </table>
        </details>
    </div>

    <div class="card">
        <h2>Cooldowns — binge clustering</h2>
        {% if cd.week_n %}
        <div class="cd-row"><span class="cd-n">{{ cd.today_n }}</span> today{% if cd.today_times %} · {{ cd.today_times|join(', ') }}{% endif %}</div>
        <div class="cd-sub">
            {% if cd.today_rapid %}<b class="cd-warn">{{ cd.today_rapid }} rapid repeat{{ 's' if cd.today_rapid != 1 else '' }}</b> today — a new cooldown within {{ cd.hours }}h of the last{% else %}No rapid repeats today (within {{ cd.hours }}h){% endif %}
        </div>
        <div class="cd-sub">7 days: {{ cd.week_n }} cooldown{{ 's' if cd.week_n != 1 else '' }}, {{ cd.week_rapid }} rapid repeat{{ 's' if cd.week_rapid != 1 else '' }}. Each rapid repeat draws a longer wall — clustering, not the daily total, is what escalates the cooldown.</div>
        {% else %}
        <div class="cd-sub">No cooldowns logged yet. Once you hit the full-bucket wall a few times, the clustering pattern shows up here.</div>
        {% endif %}
    </div>

    <div class="live {{ 'stale' if stale else '' }}">{{ live_line }}</div>
    <a class="back" href="/digest{{ qs }}">This week, in one screen &rarr;</a>
    <a class="back" href="/health{{ qs }}">Raspberry Pi health &rarr;</a>
    <a class="back" href="/devices{{ qs }}">Devices &rarr;</a>
    {% if back_url %}<a class="back home" href="{{ back_url }}">&larr; Back to {{ back_label }}</a>{% endif %}
</div>
</body>
</html>
"""

# Page templates are module constants that never change after import — but
# flask.render_template_string() calls jinja_env.from_string(), which compiles the
# template from scratch on EVERY request. Measured on the Pi: 46 ms for the stats page,
# 47 ms for health, 24 ms for the gate — roughly half of each request spent recompiling
# markup that is byte-identical to last time.
#
# That is not just slow, it is the shape of F12: /health is polled every 4 seconds while
# a dashboard tab is open, each poll held a worker thread, and a starved pool makes
# heartbeats fail silently — which stops time being charged while browsing continues.
# Compile once, render many.
_TEMPLATE_CACHE = {}

def render_page(source, **context):
    """Render one of the page constants, compiling it only once."""
    tpl = _TEMPLATE_CACHE.get(source)
    if tpl is None:
        tpl = _TEMPLATE_CACHE[source] = app.jinja_env.from_string(source)
    # What render_template_string does before rendering. Skipping it would silently drop
    # the context processors — ui_tok, feed_tok and mon — and the pages would render with
    # empty tokens and no dashboard links.
    app.update_template_context(context)
    return _with_wrapped_popup(tpl.render(context), context)

def resolve_site(s):
    return s if s in SITES else DEFAULT_SITE

def pool(site):
    # Budget pool key. Sites sharing a "group" draw from one spent/cooldown counter
    # (keyed by the group name); otherwise each site is its own pool, keyed by site.
    return SITES[site].get("group", site)

def pool_sites(p):
    return [s for s in SITES if pool(s) == p]

def pool_max_budget(p):
    # The bucket is "full" at the largest cap among its sites — that's the amount
    # that must be spent to drain it completely (and trigger cooldown), and the
    # amount the refill restores over REFILL_FULL_SECONDS.
    return max(SITES[s]["budget_seconds"] for s in pool_sites(p))

def active_pool_sites(p):
    """Labels of the pool's sites that have a live session right now. The one definition of
    "a session is live": pool_has_active_session() (and so apply_refill's skip, the
    heartbeat baseline and /enter) and the refill bar's "paused" state both read it."""
    out = []
    for s in pool_sites(p):
        token = r.get(f"active_token:{s}")
        if token and r.get(f"session:{token}") == "active":
            out.append(SITES[s]["label"])
    return out


def pool_has_active_session(p):
    return bool(active_pool_sites(p))

# The set of names we will accept. A closed set, checked before the value is used for
# anything -- same rule as the endpoint allowlist: browser-supplied strings are compared
# against what we already know, never used to construct something.
_TZ_NAMES = frozenset(available_timezones())


# Cached, because these are read inside per-day loops. Without it /stats, /wrapped,
# /digest and /health each picked up one extra round trip per day rendered -- 30 on the
# wrapped page -- and tests/test_security_review.py caught exactly that. Short TTL plus an
# explicit bust on write, so an adoption still takes effect within seconds.
_TZ_CACHE = {"at": -1e9, "policy": "", "acct": "", "pending": ""}
_TZ_CACHE_TTL = 5.0


def _tz_bust():
    _TZ_CACHE["at"] = -1e9


def _tz_read():
    """All three zone keys in ONE round trip, cached. Three separate GETs inside per-day
    loops is how this first went wrong; a single MGET behind a short TTL is the whole
    cost, and /health is the page that notices."""
    now = time.monotonic()
    if now - _TZ_CACHE["at"] > _TZ_CACHE_TTL:
        vals = _try(lambda: r.mget("tz_policy", "tz_accounting", "tz_pending"),
                    [None, None, None]) or [None, None, None]
        _TZ_CACHE["policy"] = vals[0] or HOME_TZ
        _TZ_CACHE["acct"] = vals[1] or HOME_TZ
        _TZ_CACHE["pending"] = vals[2] or ""
        _TZ_CACHE["at"] = now
    return _TZ_CACHE


def policy_tz():
    """The zone the curfew runs in. Follows you when you travel."""
    return _tz_read()["policy"]


def accounting_tz():
    """The zone day keys and the daily reset run in. Lags policy_tz deliberately."""
    return _tz_read()["acct"]


def _lt(tzname, now=None):
    """struct_time for `now` in `tzname`, falling back to the box's own clock.

    The fallback is the important half: every caller below used to be time.localtime(),
    so a broken or unknown zone must degrade to exactly that rather than raise inside
    the gate render path.
    """
    now = time.time() if now is None else now
    if not tzname:
        return time.localtime(now)            # no zone configured: the box's own clock
    try:
        return datetime.fromtimestamp(now, ZoneInfo(tzname)).timetuple()
    except Exception:
        return time.localtime(now)


def local_policy(now=None):
    """Wall clock where you are -- for anything that decides bedtime."""
    return _lt(policy_tz(), now)


def local_acct(now=None):
    """Wall clock the books are kept in -- for anything that becomes a date key."""
    return _lt(accounting_tz(), now)


def note_client_tz(name, now=None):
    """Record the browser's IANA zone, adopting it once it has held for TZ_ADOPT_AFTER.

    Advisory input (see the note by HOME_TZ). Returns the state for the dashboard rather
    than raising, and never touches the accounting zone -- daily_reset owns that.
    """
    if not name or name not in _TZ_NAMES:
        return None                                   # unknown or forged: ignore silently
    now = time.time() if now is None else now
    if name == policy_tz():
        if _tz_read()["pending"]:
            r.delete("tz_pending")                    # back where we started; nothing pending
            _tz_bust()
        return None

    parts = (r.get("tz_pending") or "").split()
    if len(parts) == 2 and parts[0] == name:
        first_seen = float(parts[1])
    else:
        # A different zone (or the first sighting of this one) restarts the clock, so
        # flapping between two zones never accumulates toward an adoption.
        r.setex("tz_pending", 7 * 86400, f"{name} {now:.0f}")
        _tz_bust()
        return None

    if now - first_seen < TZ_ADOPT_AFTER:
        return None
    if now - float(r.get("tz_adopted_at") or 0) < TZ_ADOPT_COOLDOWN:
        return None

    prev = policy_tz()
    r.set("tz_policy", name)
    r.set("tz_adopted_at", f"{now:.0f}")
    _tz_bust()
    r.delete("tz_pending")
    r.rpush("tz_log", f"{now:.0f} {prev} {name}")
    r.ltrim("tz_log", -50, -1)
    print(f"[TZ] policy zone {prev} -> {name}", flush=True)
    return name


def tz_state(now=None):
    """What the dashboard shows: effective zones, and any pending change with its age."""
    now = time.time() if now is None else now
    parts = (_tz_read()["pending"] or "").split()
    pending = None
    if len(parts) == 2:
        waited = max(0, now - float(parts[1]))
        pending = {"zone": parts[0], "waited": int(waited),
                   "needs": TZ_ADOPT_AFTER, "ready_in": max(0, int(TZ_ADOPT_AFTER - waited))}
    return {"policy": policy_tz(), "accounting": accounting_tz(),
            "home": HOME_TZ, "pending": pending,
            "travelling": policy_tz() != HOME_TZ}


def in_night(now=None):
    # True during the full bedtime window (local time), handling the midnight wrap.
    h = local_policy(now).tm_hour
    if NIGHT_START_HOUR <= NIGHT_END_HOUR:
        return NIGHT_START_HOUR <= h < NIGHT_END_HOUR
    return h >= NIGHT_START_HOUR or h < NIGHT_END_HOUR

def _hours_now(now=None):
    lt = local_policy(now)
    return lt.tm_hour + lt.tm_min / 60 + lt.tm_sec / 3600

def phase(now=None):
    # "night" (full curfew) | "winddown" (ramp in the run-up to curfew) | "day".
    if in_night(now):
        return "night"
    hours_until_night = (NIGHT_START_HOUR - _hours_now(now)) % 24
    return "winddown" if hours_until_night < WINDDOWN_SECONDS / 3600 else "day"

def effective_cap(site, now=None):
    # The site's budget cap right now. Day = its normal cap; night = the small shared
    # buffer; wind-down = a linear ramp from the day cap down to that buffer.
    ph = phase(now)
    if ph == "night":
        return NIGHT_BUDGET_SECONDS
    if ph == "winddown":
        hours_until_night = (NIGHT_START_HOUR - _hours_now(now)) % 24
        frac = max(0.0, min(1.0, hours_until_night / (WINDDOWN_SECONDS / 3600)))
        day = SITES[site]["budget_seconds"]
        return NIGHT_BUDGET_SECONDS + (day - NIGHT_BUDGET_SECONDS) * frac
    return SITES[site]["budget_seconds"]

def secs_until_hour(target_hour, now=None):
    # Seconds from now until the next occurrence of target_hour:00 local time.
    lt = local_policy(now)
    cur = lt.tm_hour * 3600 + lt.tm_min * 60 + lt.tm_sec
    d = target_hour * 3600 - cur
    return d + 86400 if d <= 0 else d

def clock(secs):
    # m:ss (or h:mm:ss) for a headline time display.
    secs = int(secs)
    h, m, s = secs // 3600, secs % 3600 // 60, secs % 60
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}"

def apply_refill(p):
    # Slow passive refill of spent while the pool is idle, but only AFTER a grace
    # window (REGEN_DELAY) of no use — so briefly waiting can't top you back up for
    # another sip; genuinely stepping away for a while still recovers time. Skipped
    # while the pool is actively in use (real viewing time isn't discounted), during
    # cooldown (the hard wall must not leak away), and at night (the night buffer is a
    # separate, deliberately non-regenerating counter). Wind-down DOES refill: effective_cap()
    # is ramping down, so get_remaining_budget bounds you by that shrinking ceiling — you
    # regen back up toward the time-proportional cap (e.g. ~7.5 min at 10:30), never the full
    # day cap. The refill rate stays the normal one; the ramp alone does the winding-down.
    if pool_has_active_session(p) or r.get(f"cooldown:{p}") or phase() == "night":
        return
    spent = float(r.get(f"spent:{p}") or 0)
    if spent <= 0:
        return
    last = r.get(f"last_heartbeat:{p}")
    now = time.time()
    if not last:
        r.set(f"last_heartbeat:{p}", now)
        return
    # Only idle time PAST the grace window earns refill. `refilled_through` is the
    # timestamp up to which we've already credited; it advances continuously once the
    # grace has elapsed (so refill is smooth, not bursty), and is naturally superseded
    # when fresh use bumps last_heartbeat forward and resets the grace. last_heartbeat
    # itself is left untouched here — it stays the charge baseline for /heartbeat.
    grace_end = float(last) + REGEN_DELAY
    cursor = r.get(f"refilled_through:{p}")
    start = max(grace_end, float(cursor)) if cursor else grace_end
    if now <= start:
        return
    rate = pool_max_budget(p) / REFILL_FULL_SECONDS
    r.set(f"spent:{p}", max(0, spent - (now - start) * rate))
    r.set(f"refilled_through:{p}", now)

def get_spent(site):
    p = pool(site)
    apply_refill(p)
    return float(r.get(f"spent:{p}") or 0)

def night_spent(p):
    return float(r.get(f"night_spent:{p}") or 0)

def get_remaining_budget(site):
    p = pool(site)
    if phase() == "night":
        # Night has its OWN small buffer on a separate counter, independent of the
        # day's spend — a used-up day must not eat your night allowance (nor the
        # reverse). Non-regenerating; cleared at the 7am reset so each night is fresh.
        return max(0, NIGHT_BUDGET_SECONDS - night_spent(p))
    return max(0, effective_cap(site) - get_spent(site))

def can_enter_now(site):
    """May a NEW session start on `site` right now? The one predicate behind both the
    gate's "Spent" branch and /enter's guard.

    Daytime wants MIN_ENTRY_SECONDS on the clock; night and wind-down keep their old rule
    (anything above zero), because refill is off at night and the wind-down cap is already
    shrinking under you. A live session never asks this: the minimum applies at entry.

    No `now` parameter, on purpose: get_remaining_budget() reads the real clock (through
    phase() and apply_refill), so a pinned `now` here could only ever pin half the answer.
    """
    remaining = get_remaining_budget(site)
    if phase() == "day":
        return remaining >= MIN_ENTRY_SECONDS
    return remaining > 0


def refill_eta(site, now):
    """When will Enter come back for `site`? Pure: reads the state apply_refill() reads,
    writes nothing, and takes `now` so tests can pin it.

    Returns {"state": ...} plus numbers that are ALL seconds from now (or from the last
    heartbeat), never absolute times: the phone's clock and the Pi's differ.

      ready      already enterable (nothing to wait for)
      paused     a session is live in the pool, so refill is not running at all
      grace      nothing has refilled yet; refill starts in `grace_in`
      trickle    refilling; Enter comes back in `enter_in`
      not_today  nothing comes back before night mode starts (see below)

    The maths mirrors apply_refill() exactly: credit accrues from
    start = max(last_heartbeat + REGEN_DELAY, refilled_through) at the pool rate, so
    enter_at = max(now, start + need/rate) with
    need = spent - (budget - MIN_ENTRY_SECONDS). `spent` is the POOL's, so time spent on
    another site after this one ran out lengthens the wait, correctly.

    An ETA that lands in wind-down is NOT "done for today". From wind-down start the gate
    takes its other branch, where Enter needs only remaining > 0 (no minimum) and refill
    keeps running while the cap ramps down -- slower than refill, with today's numbers -- so
    Enter usually comes back early in wind-down. That moment is found by
    _winddown_enter_at() and the countdown runs to it. Only when even that misses night
    start is the answer "not_today".
    """
    p = pool(site)
    live = active_pool_sites(p)
    if live:
        return {"state": "paused", "others": live}
    spent = float(r.get(f"spent:{p}") or 0)
    raw = r.get(f"last_heartbeat:{p}")
    last = float(raw) if raw else now
    grace_end = last + REGEN_DELAY
    cursor = r.get(f"refilled_through:{p}")
    start = max(grace_end, float(cursor)) if cursor else grace_end
    rate = pool_max_budget(p) / REFILL_FULL_SECONDS

    # Wind-down begins WINDDOWN_SECONDS before NIGHT_START_HOUR, on the policy clock
    # (a bedtime decision), not the books'. `into` is how far past that start we are;
    # under WINDDOWN_SECONDS means we are IN wind-down, where the day rule (the minimum,
    # the fixed cap) no longer applies and only the wind-down answer means anything.
    lt = local_policy(now)
    cur = lt.tm_hour * 3600 + lt.tm_min * 60 + lt.tm_sec
    into = (cur - (NIGHT_START_HOUR * 3600 - WINDDOWN_SECONDS)) % 86400
    if into < WINDDOWN_SECONDS:
        # A daytime cooldown left standing into wind-down stops apply_refill() (it skips
        # while cooldown:{p} exists), and the wind-down gate never clears it. No refill,
        # so a rate of 0: only a cap that is already above spent can open the gate.
        wd_rate = 0.0 if r.get(f"cooldown:{p}") else rate
        enter_at = _winddown_enter_at(site, spent, start, wd_rate, now - into, now)
    else:
        need = spent - (SITES[site]["budget_seconds"] - MIN_ENTRY_SECONDS)
        if need <= 0:
            return {"state": "ready", "enter_in": 0, "grace_in": 0, "total": 0,
                    "elapsed": 0, "tick": 0}
        enter_at = max(now, start + need / rate)
        until_winddown = 86400 - into
        if enter_at - now >= until_winddown:
            enter_at = _winddown_enter_at(site, spent, start, rate, now + until_winddown, now)
    if enter_at is None:
        return {"state": "not_today"}
    return {
        "state": "grace" if now < grace_end else "trickle",
        "enter_in": math.ceil(enter_at - now),
        "grace_in": math.ceil(max(0.0, grace_end - now)),
        "total": math.ceil(enter_at - last),
        "elapsed": int(max(0.0, now - last)),
        "tick": int(REGEN_DELAY),
    }


def _winddown_enter_at(site, spent, start, rate, wd_start, now):
    """The first moment in wind-down at which the wind-down gate offers Enter, or None if
    it never does before night mode. Pure, and every argument is an absolute timestamp or
    a rate, all from refill_eta().

    In wind-down, Enter needs f(t) = cap(t) - spent(t) > 0, where
      cap(t)   = NIGHT_BUDGET_SECONDS + (budget - NIGHT_BUDGET_SECONDS) * (wd_end - t) / W
                 (effective_cap()'s linear ramp, W = WINDDOWN_SECONDS), and
      spent(t) = spent - rate * max(0, t - start)  (apply_refill(), which runs in wind-down).
    Both are linear, so f is: falling (cap only) until `start`, then sloped by
    rate - ramp. One check and one division, no search.
    """
    budget = SITES[site]["budget_seconds"]
    wd_end = wd_start + WINDDOWN_SECONDS
    ramp = (budget - NIGHT_BUDGET_SECONDS) / WINDDOWN_SECONDS

    def f(t):
        cap = NIGHT_BUDGET_SECONDS + ramp * (wd_end - t)
        return cap - max(0.0, spent - rate * max(0.0, t - start))

    t0 = max(now, wd_start)
    if f(t0) > 0:
        return t0 + 1                       # one second inside, so the reload lands open
    t1 = max(t0, start)                     # f only falls before refill starts
    slope = rate - ramp
    if slope <= 0:
        return None
    t = t1 - f(t1) / slope + 1
    return t if t < wd_end else None


def get_cooldown_remaining(site):
    p = pool(site)
    cooldown_start = r.get(f"cooldown:{p}")
    if not cooldown_start:
        return 0
    duration = float(r.get(f"cooldown_secs:{p}") or COOLDOWN_SECONDS)  # escalated per-cooldown
    elapsed = time.time() - float(cooldown_start)
    remaining = duration - elapsed
    if remaining <= 0:
        # Don't restore budget outside daytime: a daytime cooldown expiring during
        # wind-down or night must NOT hand out a fresh buffer. Leave spent/cooldown
        # as-is (the tightened cap keeps you gated); the 7am reset clears everything.
        if phase() != "day":
            return 0
        # Cooldown is over — clear it AND restore the budget so the
        # next visit can enter again. Without resetting spent:{pool} the
        # /budget page would immediately re-trigger a fresh cooldown.
        r.delete(f"cooldown:{p}")
        r.delete(f"cooldown_secs:{p}")
        r.delete(f"spent:{p}")
        r.delete(f"refilled_through:{p}")
        return 0
    return remaining

def recent_cooldown_count(now):
    """How many pool cooldowns already started within the trailing RAPID_REPEAT_WINDOW
    (before `now`). This is the escalation index: 0 = a lone/spread-out cooldown (base
    duration), higher = a cluster of rapid re-binges (progressively longer wall). Scans
    today and yesterday since the window can straddle midnight.
    """
    cutoff = now - RAPID_REPEAT_WINDOW
    count = 0
    for i in (1, 0):
        key_day = time.strftime("%Y-%m-%d", local_acct(now - i * 86400))
        for raw in r.lrange(f"cooldown_events:{key_day}", 0, -1):
            try:
                ts = float(raw.split()[0])
            except (ValueError, IndexError):
                continue
            if cutoff <= ts < now:
                count += 1
    return count

def start_cooldown(p, site, now=None):
    """Begin the pool's hard cooldown and log a timestamped event — once.

    Idempotent: if a cooldown is already running, do nothing (don't reset the
    timer, don't double-log). Duration escalates when cooldowns *cluster*: the
    event log (each entry "<epoch> <site>", per-day, self-pruning after ~100 days)
    is scanned so a rapid re-binge draws a longer wall from COOLDOWN_LADDER, while a
    spread-out day stays at the 1-hour base. The chosen duration is stored alongside
    the start so get_cooldown_remaining counts down the right amount.
    """
    if r.get(f"cooldown:{p}"):
        return
    now = now if now is not None else time.time()
    idx = min(recent_cooldown_count(now), len(COOLDOWN_LADDER) - 1)
    duration = COOLDOWN_LADDER[idx]
    r.set(f"cooldown:{p}", now)
    r.set(f"cooldown_secs:{p}", duration)
    day = time.strftime("%Y-%m-%d", local_acct(now))
    r.rpush(f"cooldown_events:{day}", f"{now:.0f} {site}")
    r.expire(f"cooldown_events:{day}", HISTORY_TTL)
    _try(lockout_begins)

# The reflection prompt asks *why* you're reaching for the feed. That answer — and
# whether naming it actually stopped you — is the most interesting thing this system can
# know, and it used to live only in the browser and vanish. Recorded per-day, same shape
# as the other logs: "<epoch> <trigger> <action>", self-pruning after ~100 days.
REFLECT_TRIGGERS = {
    "tired":    "Tired",
    "bored":    "Bored",
    "stressed": "Stressed",
    "avoiding": "Avoiding something",
    "habit":    "Just habit",
    "need":     "Actually needed it",
}

# Anything shown identically every time becomes wallpaper — that's how Screen Time's
# "Ignore for today" ends up being tapped without reading. Two defences:
#   · it isn't shown every time (never on your first session of the day, and only on a
#     stable-but-unpredictable ~70% of the rest), so it can't become part of the routine;
#   · the wording rotates and the chips are shuffled, so there's no fixed motor pattern.
# Deliberately seeded rather than live-random, so reloading the page can't reroll it away.
REFLECT_QUESTIONS = [
    "Part of you doesn't want to scroll. What's pulling you in right now?",
    "Before you go in — what are you actually reaching for?",
    "Quick check: what's driving this one?",
    "What's underneath the urge right now?",
    "Honestly — why this, why now?",
    "Something sent you here. What was it?",
]

# ---------------------------------------------------------------------------
# What the gate says.
#
# The reflection prompt already rotates its wording and shuffles its chips, for a reason
# stated plainly in the comment above it: anything shown identically every time becomes
# wallpaper. The gate's own sentences did not rotate — and "Foreground time only, the
# clock ticks while you're looking" is the line you see more than any other in this
# product. It was the most-read, least-varied text on the screen.
#
# Same seeding rule as the prompt: keyed to the day and the session number, never
# live-random, so refreshing cannot reroll it. Stable while you are staring at it,
# different next time.
# ---------------------------------------------------------------------------
GATE_LINES = {
    "day": [
        "Foreground time only — the clock ticks while you're looking. Make it count.",
        "The timer runs while you're actually looking. Background tabs are free.",
        "This is the whole budget. There isn't a second one behind it.",
        "Time starts when you tap and stops when you look away. Spend it deliberately.",
        "Nothing refills faster because you'd like it to.",
        "You get what's on the clock. That's the arrangement you made.",
    ],
    "spent": [
        "You've used your {label} share of the bucket.{steer} It trickles back if you step away.",
        "That's your {label} allowance.{steer} Walk away for a while and some comes back.",
        "{label} is done for the moment.{steer} The bucket refills slowly, not on demand.",
    ],
    # The two "used up" gates that cannot show a countdown. They carry no steer of their
    # own: {steer} is filled in by the caller with what they need ("Video & Music", or the
    # "Still time on ..." sentence).
    "spent_paused": [
        "Refill waits until you leave {steer}. Using any site in this pool restarts the wait.",
    ],
    "spent_late": [
        "Not enough comes back for {label} before night mode, even with wind-down's refill.{steer}",
    ],
    "cooldown": [
        "That was your session. It reopens when the timer hits zero.",
        "Nothing to do here but wait. That is the entire point.",
        "The timer doesn't know you're bored, and wouldn't care.",
        "Session's over. The clock is the only thing that reopens this.",
    ],
    "cooldown_escalated": [
        "Back-to-back sessions get a longer break — it reopens when the timer hits zero.",
        "You came straight back, so the wall got taller. It comes down on its own.",
        "Clustered sessions earn a longer wait. Spread out and it stays short.",
    ],
    "soft": [
        "You've hit your {label} cap a few times in a row — a short pause to break the loop.",
        "That's three quick rounds on {label}. Brief pause, then it reopens.",
        "Same site, same loop. A short breather, and it's yours again.",
    ],
    "night": [
        "A small buffer, then closed till {end} AM. No refill overnight — spend it wisely.",
        "One short buffer left before lights out. It doesn't come back until {end} AM.",
        "Night mode: a few minutes, then closed till {end} AM. Nothing refills overnight.",
    ],
    "night_closed": [
        "{label} is closed for the night. It reopens at {end} AM.",
        "It's late. This will still be here at {end} AM, and you'll be better rested.",
        "Shut till {end} AM. Nothing here improves after midnight.",
    ],
    "winddown": [
        "Your time is shrinking toward bedtime, and there's no refill now.",
        "The cap is tapering toward lights-out. What's left is what's left.",
        "Winding down — the allowance shrinks from here, and nothing tops it up.",
    ],
    # A running focus block (PLAN.md, Focus blocks). No moments, no time lines: the owner
    # chose this a few minutes ago, and the page only has to say how it ends.
    "focus": [
        "Focus block running. Back when it ends, or end it early.",
        "You started a focus block. This opens again at the break.",
        "Focus time. It reopens when the block ends, or when you end it.",
    ],
    "winddown_spent": [
        "Easing toward bedtime — back briefly at night mode, then closed.",
        "Done for now. A short night buffer later, then closed till morning.",
        "That's the wind-down spent. Time for something that isn't a feed.",
    ],
}

# The screen you get when the prompt talks you out of it. This is the one moment the tool
# actually worked, and it said the same three sentences every time — the most repeated
# text at the highest-value moment in the product.
PASS_LINES = [
    ("Good call", "Put it down.",
     "Part of you already knew. Close this tab and go do the thing \u2014 future-you says thanks."),
    ("Nice", "That's the one.",
     "You caught it before it caught you. That gets easier every time you do it."),
    ("Good call", "Nothing in there.",
     "You checked, and the answer was no. Go and do the thing you actually meant to."),
    ("Well played", "Saved yourself twenty minutes.",
     "That is roughly what this would have cost. Spend it on something you'd remember."),
    ("Good", "Put the phone down.",
     "The urge passes on its own in about a minute. You just proved it."),
    ("Nice one", "You didn't need it.",
     "Most of the time you don't. Knowing that is the whole trick."),
]

def pass_line(now=None):
    """Rotates like everything else, seeded so a refresh can't reroll it."""
    now = now if now is not None else time.time()
    day = time.strftime("%Y-%m-%d", local_acct(now))
    entries = int(_try(lambda: r.get(f"entries:{day}"), 0) or 0)
    return random.Random(f"pass:{day}:{entries}").choice(PASS_LINES)

# Used when a data moment is picked but there's nothing interesting to say. Dry, not
# preachy — the tone the reflection chips already set.
BLUNT_LINES = [
    "Nothing new has happened in the last four minutes.",
    "The feed does not miss you.",
    "Whatever you're avoiding will still be there afterwards.",
    "Nobody has ever finished the internet.",
    "You already know roughly how this session goes.",
    "Refreshing does not create new time.",
    "This is the deciding part. The rest is drifting.",
    "You opened this on purpose. Allegedly.",
    "The interesting thing is not in there.",
    "Somewhere in this is a thing you actually wanted. Get it and leave.",
]

# How often the line is a fact about you rather than the standard copy. Rare on purpose:
# make it frequent and it becomes the new wallpaper.
MOMENT_ODDS = 1 / 6

# ...and only on states whose sentence is purely atmospheric. "spent" carries the steer
# to a site that still has time, and "cooldown_escalated" explains why the wall got
# taller — replacing those with a wisecrack would drop information the screen has nowhere
# else. On these two the number is already on screen above the text, so the sentence is
# free to be something else.
MOMENT_STATES = {"day", "cooldown"}

def _moment_visits(ctx):
    n = ctx.get("entries", 0)
    if n >= 2:
        return f"Visit number {n + 1} today."
    return None

def _moment_late_cooldowns(ctx, now):
    hours = []
    for i in range(7):
        day = time.strftime("%Y-%m-%d", local_acct(now - i * 86400))
        for raw in _try(lambda d=day: r.lrange(f"cooldown_events:{d}", 0, -1), []) or []:
            try:
                hours.append(local_policy(float(raw.split()[0])).tm_hour)
            except (ValueError, IndexError):
                continue
    if len(hours) >= 3 and sum(1 for h in hours if h >= 20) >= len(hours) - 1:
        return f"{len(hours)} cooldowns this week, nearly all after 8pm."
    if len(hours) >= 3:
        return f"{len(hours)} times you've hit the wall this week."
    return None

def _moment_worth(ctx, now):
    w = worth_summary(30, now)
    rows = [x for x in w["rows"] if x["n"] >= 3 and x["key"] in REFLECT_TRIGGERS]
    if not rows:
        return None
    worst = min(rows, key=lambda x: x["pct"])
    if worst["pct"] <= 34:
        return (f"When you've come here {worst['label'].lower()}, you said afterwards it "
                f"was worth it {worst['pct']}% of the time.")
    return None

def _moment_over_usual(ctx, now):
    today = time.strftime("%Y-%m-%d", local_acct(now))
    sites = list(SITES)
    vals = _mget_floats(_day_keys("usage", 8, now, sites))   # 7 prior days + today
    tot = sum(vals[7 * len(sites):])
    avg = sum(vals[:7 * len(sites)]) / 7
    if avg >= 300 and tot > avg:
        return f"You're already past a usual whole day ({int(tot // 60)}m vs {int(avg // 60)}m)."
    return None

def _moment_quiet(ctx, now):
    for i in range(0, 14):
        day = time.strftime("%Y-%m-%d", local_acct(now - i * 86400))
        if _try(lambda d=day: r.llen(f"cooldown_events:{d}"), 0):
            return f"{i} days since you last hit the wall." if i >= 3 else None
    return None

# --- 4. blunt about the hour ------------------------------------------------
# Not random — true. At 2am "It's 2am" lands harder than anything a bank could produce,
# and the night states are exactly where it applies, because night mode runs 23:00-07:00.
def _time_line(state, hour, seed):
    if state in ("night", "night_closed") and 0 <= hour < 5:
        return seed.choice([
            f"It's {hour or 12}am. Nothing worth reading was posted in the last hour.",
            f"It's {hour or 12}am. Go to bed — this is the same feed it was yesterday.",
            f"{hour or 12}am. Whatever this is, it isn't rest.",
        ])
    if state == "winddown" and hour >= 22:
        return seed.choice([
            "It's nearly bedtime and the allowance knows it.",
            "Late enough that tomorrow-you has an opinion about this.",
        ])
    return None

def gate_line(state, now=None, **ctx):
    """The sentence under the headline. Rotates; occasionally says something true."""
    now = now if now is not None else time.time()
    day = time.strftime("%Y-%m-%d", local_acct(now))
    # A caller-supplied session number must drive the seed too, not just the moments —
    # otherwise the override is half-honoured and the whole function is untestable.
    stored = int(_try(lambda: r.get(f"entries:{day}"), 0) or 0)
    entries = int(ctx.get("entries", stored))
    ctx["entries"] = entries
    seed = random.Random(f"gate:{day}:{entries}:{state}")
    # The hour, when the hour is the point.
    hour = local_policy(now).tm_hour
    timed = _time_line(state, hour, seed)
    if timed and seed.random() < 0.5:
        return timed
    # A seasonal theme gets a say on the most-seen screen.
    if state == "day":
        _, th = active_theme(now)
        if th and th.get("lines") and seed.random() < 0.34:
            return seed.choice(th["lines"])
    if state in MOMENT_STATES and seed.random() < MOMENT_ODDS:
        moments = [_moment_visits, _moment_late_cooldowns, _moment_worth,
                   _moment_over_usual, _moment_quiet]
        seed.shuffle(moments)
        for fn in moments:
            line = _try(lambda f=fn: f(ctx) if f is _moment_visits else f(ctx, now))
            if line:
                return line
        return seed.choice(BLUNT_LINES)
    return seed.choice(GATE_LINES[state]).format(**ctx)

def reflect_decision(now=None):
    """(show_it, which_question). Skips your first entry of the day, then appears
    unpredictably — the point is that it can't be anticipated and tapped through."""
    now = now if now is not None else time.time()
    day = time.strftime("%Y-%m-%d", local_acct(now))
    entries = int(r.get(f"entries:{day}") or 0)
    seed = random.Random(f"{day}:{entries}")
    question = REFLECT_QUESTIONS[seed.randrange(len(REFLECT_QUESTIONS))]
    return (entries >= 1 and seed.random() < 0.7), question

def log_reflection(trigger, action, now=None):
    if trigger not in REFLECT_TRIGGERS or action not in ("pass", "enter"):
        return
    now = now if now is not None else time.time()
    day = time.strftime("%Y-%m-%d", local_acct(now))
    r.rpush(f"reflect:{day}", f"{now:.0f} {trigger} {action}")
    r.expire(f"reflect:{day}", HISTORY_TTL)


# How often a given trigger led to a session you afterwards called not worth it.
#
# The gate has been collecting this for weeks and never showed it to you. Measured on the
# box after sixteen days: "bored" was 90% of all answers, stopped 4% of the time, and
# regretted 75% of the time -- the tool knew bored-sessions were a bad deal three times in
# four and mentioned it exactly never, at the one moment it would have mattered.
#
# That is why the prompt became a rubber stamp, and it is not a willpower story: every
# answer opened the same door at the same speed, so the cheapest answer won. A number you
# produced yourself is harder to tap past than a question, because it is not an opinion.
REGRET_MIN_SAMPLES = 4          # below this, one bad night would read as a pattern

def regret_by_trigger(days=90, now=None):
    """{trigger: {"no": n, "total": n}} from the worth:* log. Never raises."""
    now = now if now is not None else time.time()
    out = {}
    try:
        for entries in _mlrange(_day_keys("worth", days, now)):
            for raw in entries:
                parts = raw.split()
                if len(parts) < 3 or parts[1] not in REFLECT_TRIGGERS:
                    continue          # "-" means the session had no recorded trigger
                d = out.setdefault(parts[1], {"no": 0, "total": 0})
                d["total"] += 1
                if parts[2] == "no":
                    d["no"] += 1
    except Exception:
        return {}
    # Only report what there is enough of to be worth reporting. A 1-of-1 regret rate is
    # 100% and means nothing, and showing it would teach you to distrust the number.
    return {k: v for k, v in out.items() if v["total"] >= REGRET_MIN_SAMPLES}


def regret_pairs(days=90, now=None):
    """The same numbers as a flat "trigger:no/total;..." string.

    Not JSON, deliberately. This lands in an attribute on the gated site's own origin, and
    the suite bans JSON blobs reaching scripts there -- the pass-screen copy was smuggled
    that way once and the rule exists to stop it recurring. A blanket ban is worth more
    than an exception for my case, and three integers do not need a parser.
    """
    return ";".join(f"{k}:{v['no']}/{v['total']}"
                    for k, v in sorted(regret_by_trigger(days, now).items()))

def reflection_summary(days=30, now=None):
    """Per-trigger counts and how often naming it was enough to stop you."""
    now = now if now is not None else time.time()
    rows, passes, total = {}, 0, 0
    for entries in _mlrange(_day_keys("reflect", days, now)):
        for raw in entries:
            parts = raw.split()
            if len(parts) < 3 or parts[1] not in REFLECT_TRIGGERS:
                continue
            t, a = parts[1], parts[2]
            d = rows.setdefault(t, {"key": t, "label": REFLECT_TRIGGERS[t], "n": 0, "passed": 0})
            d["n"] += 1
            total += 1
            if a == "pass":
                d["passed"] += 1
                passes += 1
    out = sorted(rows.values(), key=lambda d: -d["n"])
    top = out[0]["n"] if out else 0
    for d in out:
        d["pct"] = round(100 * d["n"] / total) if total else 0
        d["bar"] = round(100 * d["n"] / top) if top else 0
    return {"rows": out, "total": total, "passes": passes,
            "rate": round(100 * passes / total) if total else 0, "days": days}

# The record of the old "was it worth it?" question. Nothing writes worth:{day} any more
# (the question was retired 2026-10-17: it landed right after the feed was cut off and went
# unanswered), but what was recorded stays readable, and every reader hides itself when empty.
def worth_summary(days=30, now=None):
    """Per-trigger: how often the time was judged worth it afterwards."""
    now = now if now is not None else time.time()
    rows, yes, total = {}, 0, 0
    for entries in _mlrange(_day_keys("worth", days, now)):
        for raw in entries:
            parts = raw.split()
            if len(parts) < 3:
                continue
            t, v = parts[1], parts[2]
            d = rows.setdefault(t, {"key": t, "label": REFLECT_TRIGGERS.get(t, "Not asked"),
                                    "n": 0, "yes": 0})
            d["n"] += 1
            total += 1
            if v == "yes":
                d["yes"] += 1
                yes += 1
    out = sorted(rows.values(), key=lambda d: -d["n"])
    for d in out:
        d["pct"] = round(100 * d["yes"] / d["n"]) if d["n"] else 0
    return {"rows": out, "total": total, "yes": yes,
            "rate": round(100 * yes / total) if total else 0, "days": days}

def log_soft_pause(site, now=None):
    """Log a per-site SOFT pause: a site hit its own cap while the shared bucket still had
    room, so the session ended with NO hard cooldown. Feeds the cluster brake below
    (recent_soft_pause_count reads this log). Each entry "<epoch> <site>"; per-day key,
    self-prunes after ~100 days."""
    now = now if now is not None else time.time()
    day = time.strftime("%Y-%m-%d", local_acct(now))
    r.rpush(f"soft_pauses:{day}", f"{now:.0f} {site}")
    r.expire(f"soft_pauses:{day}", HISTORY_TTL)

def recent_soft_pause_count(site, now):
    """How many soft pauses for `site` fell inside the trailing CLUSTER_WINDOW (through now).
    Scans today + yesterday since the window can straddle midnight."""
    cutoff = now - CLUSTER_WINDOW
    count = 0
    for i in (1, 0):
        day = time.strftime("%Y-%m-%d", local_acct(now - i * 86400))
        for raw in r.lrange(f"soft_pauses:{day}", 0, -1):
            parts = raw.split()
            try:
                ts = float(parts[0])
            except (ValueError, IndexError):
                continue
            # No upper bound: entries are stored rounded (f"{now:.0f}"), so the just-logged
            # pause can round to now+1 — an `<= now` check would drop it ~half the time.
            if len(parts) > 1 and parts[1] == site and ts >= cutoff:
                count += 1
    return count

def maybe_cluster_cooldown(site, now):
    """Called right after logging a soft pause. If it's the CLUSTER_THRESHOLD-th cap-hit for
    this site within the rolling window, set a short, site-specific cooldown to break the
    loop (auto-expires via TTL). Returns True if it fired."""
    if recent_soft_pause_count(site, now) >= CLUSTER_THRESHOLD:
        r.setex(f"soft_cd:{site}", CLUSTER_COOLDOWN_SECONDS, f"{now:.0f}")
        return True
    return False

def get_soft_cd_remaining(site):
    """Seconds left on a site's cluster cooldown (0 if none). TTL-backed, so it just melts away."""
    ttl = r.ttl(f"soft_cd:{site}")
    return ttl if ttl and ttl > 0 else 0

def _safe_next(site, nxt):
    """Validate a return-URL: http(s), no embedded credentials, host on the SAME
    gated site (home's registrable domain or a subdomain). Returns the URL if safe,
    else "".

    Hardened against parser-differential open redirects — cases where urlparse and
    the browser disagree on the host, e.g. "https://evil.com\\@reddit.com/" parses
    as host=reddit.com in Python (so a naive check allows it) while the browser
    reads "\\" as "/" and navigates to evil.com. We reject the characters that drive
    those differentials (backslashes, whitespace, control chars) and any userinfo
    "@" in the authority, then require a same-site host.
    """
    if not nxt:
        return ""
    if any(c in nxt for c in "\\ \t\r\n") or any(ord(c) < 0x20 or ord(c) == 0x7f for c in nxt):
        return ""
    try:
        u = urlparse(nxt)
    except ValueError:
        return ""
    if u.scheme not in ("http", "https"):
        return ""
    if u.username is not None or u.password is not None or "@" in (u.netloc or ""):
        return ""
    host = u.hostname
    if not host:
        return ""
    return nxt if _host_on_site(site, host) else ""


def _host_on_site(site, host):
    """Is `host` one a return URL for `site` may point at? News is a category, so any host
    in NEWS_DOMAINS (or a subdomain) is valid -- that is how Enter returns you to the
    specific article you opened. Other sites match their home's registrable domain, plus
    the entry's "also" suffix domains and "also_exact" hosts: the merged entries (Video
    holds Vimeo, Music holds SoundCloud, Games holds the Tetris sites) must return you to
    the host you were on, not to their historical home.
    """
    host = (host or "").lower()
    if site == "news":
        domains, exact = NEWS_DOMAINS, []
    else:
        cfg = SITES[site]
        home_host = urlparse(cfg["home"]).hostname or ""
        domains = [".".join(home_host.split(".")[-2:])] if home_host else []   # www.reddit.com -> reddit.com
        domains = domains + cfg.get("also", [])
        exact = cfg.get("also_exact", [])
    return host in exact or any(host == d or host.endswith("." + d) for d in domains)


_AT_RE = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")


def _validated_host(site, host):
    """`host` if it is a plain hostname on `site` (no port, userinfo, path or case games),
    else "". For ?at=, which carries the host the user was on through the dashboard."""
    host = (host or "").lower()
    return host if _AT_RE.fullmatch(host) and _host_on_site(site, host) else ""


def _gate_host(site):
    """The host the user was actually on, from the validated return URL, else ""."""
    nxt = _safe_next(site, request.args.get("next", ""))
    return (urlparse(nxt).hostname or "") if nxt else ""

# The lockout window: a pixel-art picture drawn on a canvas by one script, inlined into the
# gate when you are locked out. Two take turns, switching with every lockout: a Red Line car
# crossing the Longfellow Bridge, and a Beacon Hill lane. Only the current one is inlined.
# Self-contained on purpose -- no requests, no fonts, no images -- because the gate loads
# on the gated site's origin, where anything fetched is one policy away from not arriving.
# The same property makes them safe to run there: each is same-origin with the gated site,
# so tests/test_scene.py pins that none touches the network, storage or cookies.
# Read per request, so deploying a new copy needs no restart; "" when today's file
# is missing or looks wrong, so a missing picture costs the picture and never the gate.
SCENE_FILES = tuple(os.path.join(os.path.dirname(os.path.abspath(__file__)), "scene", f)
                    for f in ("cooldown-scene.js", "beacon-hill.js"))


# Which picture is up: a count of lockouts, kept where each one begins -- start_cooldown()
# and the heartbeat's blocked branches -- so the gate, a GET, only ever reads it.
SCENE_TURN = "scene:turn"


def lockout_begins():
    """A lockout has begun: the next gate shows the other picture. Callers wrap this in
    _try(), because a picture must never change what enforcement answers."""
    r.incr(SCENE_TURN)


def scene_file():
    return SCENE_FILES[int(r.get(SCENE_TURN) or 0) % len(SCENE_FILES)]


def scene_js():
    try:
        with open(scene_file(), encoding="utf-8") as fh:
            js = fh.read()
    except OSError:
        return ""
    # Markup, i.e. NOT autoescaped: it goes inside <script>. Safe for the reason the theme
    # CSS is -- every byte is a file in this repo and no request data reaches it -- and the
    # one thing that could break out of the element is refused here.
    if "</script" in js.lower() or "<!--" in js:
        return ""
    return Markup(js)


# ---------------------------------------------------------------------------
# Focus blocks (PLAN.md, "Focus blocks", 2026-12-03). A running pomodoro focus phase closes
# every gated site except Music, on every device, because the gate asks the box rather
# than the desk. Soft, like the curfew: the gate's way out is "End this block", which
# stops the timer and is logged as ended early. Break, paused and idle use the normal rules.
#
# State is one Redis hash, FOCUS_KEY: mode, phase (focus|break), ends_at (box clock, only
# while running), left (seconds, only while stopped), next (a queued mode), started_at
# (set once a focus phase has run, so ending it can be logged). No key is an untouched
# 25/5. Nothing here ever leaves the box as an absolute time: the Pi's clock steps at boot
# (F21) and the phone's differs from it, so every response is seconds from now.
# ---------------------------------------------------------------------------
FOCUS_KEY = "focus"
FOCUS_MODES = {"classic": (25, 5), "deep": (50, 10), "ultra": (90, 20)}   # timer.html's
FOCUS_DEFAULT_MODE = "classic"
FOCUS_EXEMPT = frozenset({"spotify"})       # Music plays through a focus block
FOCUS_ACTIONS = ("start", "pause", "resume", "reset", "pick", "end")


def _focus_total(mode, ph):
    f, b = FOCUS_MODES[mode]
    return (b if ph == "break" else f) * 60


def _focus_fresh(mode):
    """An untouched focus block, not running: what idle looks like with a mode picked."""
    return {"mode": mode, "phase": "focus", "ends_at": None,
            "left": float(_focus_total(mode, "focus")), "next": None, "started_at": None}


def _focus_parse(h):
    """The stored hash as a state dict, or None (idle). Anything malformed is idle: a
    broken record must never hold a block open."""
    if not h:
        return None
    mode, ph = h.get("mode"), h.get("phase")
    if mode not in FOCUS_MODES or ph not in ("focus", "break"):
        return None

    def num(k):
        try:
            v = float(h[k])
        except (KeyError, TypeError, ValueError):
            return None
        return v if math.isfinite(v) else None

    st = {"mode": mode, "phase": ph, "ends_at": num("ends_at"), "left": num("left"),
          "next": h.get("next") if h.get("next") in FOCUS_MODES else None,
          "started_at": num("started_at")}
    total = _focus_total(mode, ph)
    if st["ends_at"] is None:
        st["left"] = total if st["left"] is None else min(max(0.0, st["left"]), total)
    else:
        st["left"] = None
    return st


def _focus_dump(st):
    return {k: (f"{v:.3f}" if isinstance(v, float) else str(v))
            for k, v in st.items() if v is not None}


def _focus_entry(st, remaining, ended_early, at):
    """One focus_log record for the focus phase in `st`, finishing at `at` with
    `remaining` seconds unrun. Keyed by the accounting day (local_acct), like every other
    date key."""
    total = _focus_total(st["mode"], "focus")
    day = time.strftime("%Y-%m-%d", local_acct(at))
    return day, {"mode": st["mode"], "planned_min": total // 60,
                 "actual_min": round(max(0.0, total - remaining) / 60, 1),
                 "ended_early": bool(ended_early)}


def _focus_walk(st, now):
    """Walk the phases forward to `now`, as the desk page's advance() did: focus ends ->
    break running -> break ends -> an untouched block of the next mode, waiting for a tap.
    Returns (state, log entries for focus phases that ran out)."""
    logs = []
    if st and st["ends_at"] is not None:
        # The clock went backwards (no RTC, F21): a running phase can never have more
        # than its own length left, so a step back cannot stretch a block.
        total = _focus_total(st["mode"], st["phase"])
        if st["ends_at"] - now > total:
            st = dict(st, ends_at=now + total)
    while st and st["ends_at"] is not None and st["ends_at"] <= now:
        end = st["ends_at"]
        if st["phase"] == "focus":
            logs.append(_focus_entry(st, 0.0, False, end))
            st = {"mode": st["mode"], "phase": "break", "left": None, "next": st["next"],
                  "ends_at": end + _focus_total(st["mode"], "break"), "started_at": None}
        else:
            st = _focus_fresh(st["next"] or st["mode"])
    return st, logs


def _focus_remaining(st, now):
    if st is None:
        return float(_focus_total(FOCUS_DEFAULT_MODE, "focus"))
    if st["ends_at"] is not None:
        return max(0.0, st["ends_at"] - now)
    return st["left"]


def _focus_txn(now, change=None):
    """Read the block, walk it to `now`, apply `change(state, now) -> (state, logs)`, and
    write back -- only if something changed -- in one WATCHed transaction, so two
    requests walking the same ending at once log it once, not twice."""
    out = {}

    def body(pipe):
        before = _focus_parse(pipe.hgetall(FOCUS_KEY))
        st, logs = _focus_walk(before, now)
        if change is not None:
            st, more = change(st, now)
            logs = logs + more
        out["st"] = st
        if st == before and not logs:
            return
        pipe.multi()
        pipe.delete(FOCUS_KEY)
        if st is not None:
            pipe.hset(FOCUS_KEY, mapping=_focus_dump(st))
        for day, entry in logs:
            pipe.rpush(f"focus_log:{day}", json.dumps(entry))
            pipe.expire(f"focus_log:{day}", HISTORY_TTL)

    r.transaction(body, FOCUS_KEY)
    return out["st"]


def focus_state(now=None):
    """The block as it stands at `now`, phases walked forward (and written back if that
    changed anything). None is an untouched 25/5."""
    return _focus_txn(time.time() if now is None else now)


def focus_view(st, now):
    """What the desk and the /focus page are told: seconds only, never a clock time."""
    mode = st["mode"] if st else FOCUS_DEFAULT_MODE
    ph = st["phase"] if st else "focus"
    return {"phase": ph, "mode": mode,
            "running": bool(st and st["ends_at"] is not None),
            "remaining": round(_focus_remaining(st, now), 1),
            "total": _focus_total(mode, ph),
            "next": st["next"] if st else None}


def focus_left(site, now=None):
    """Seconds left in a running focus phase that closes `site`; 0 when it doesn't.

    Fails OPEN: any error reads as "no block", so the gate behaves exactly as it did before
    focus blocks existed. A broken focus feature must never lock the owner out."""
    if site in FOCUS_EXEMPT:
        return 0

    def left():
        now_ = time.time() if now is None else now
        st = focus_state(now_)
        if st is None or st["phase"] != "focus" or st["ends_at"] is None:
            return 0
        return max(0.0, st["ends_at"] - now_)

    return _try(left, 0) or 0


def focus_active(site, now=None):
    """True iff a focus phase is running (not paused) and `site` is not exempt."""
    return focus_left(site, now) > 0


def _focus_cut(st, now):
    """End the focus phase in `st` early, if one has started: (log entries)."""
    if st and st["phase"] == "focus" and st["started_at"] is not None:
        return [_focus_entry(st, _focus_remaining(st, now), True, now)]
    return []


def focus_act(action, mode, now):
    """Apply one desk/page action. `action` and `mode` are already validated."""
    def change(st, now):
        cur = st or _focus_fresh(FOCUS_DEFAULT_MODE)
        if action == "start":
            # A new block of `mode`, running now. Anything it replaces that had started
            # was ended early.
            return (dict(_focus_fresh(mode), ends_at=now + _focus_total(mode, "focus"),
                         left=None, started_at=now),
                    _focus_cut(st, now))
        if action == "pause":
            if cur["ends_at"] is None:
                return st, []
            return dict(cur, ends_at=None, left=_focus_remaining(cur, now)), []
        if action == "resume":
            if cur["ends_at"] is not None:
                return st, []
            started = cur["started_at"]
            if cur["phase"] == "focus" and started is None:
                started = now
            return dict(cur, ends_at=now + cur["left"], left=None, started_at=started), []
        if action in ("reset", "end"):
            return _focus_fresh(cur["next"] or cur["mode"]), _focus_cut(st, now)
        # pick: an untouched block switches at once; otherwise it is queued for the next
        # focus block (picking the current length again un-queues).
        untouched = (cur["phase"] == "focus" and cur["ends_at"] is None
                     and cur["started_at"] is None
                     and cur["left"] >= _focus_total(cur["mode"], "focus"))
        if untouched:
            return _focus_fresh(mode), []
        return dict(cur, next=None if mode == cur["mode"] else mode), []

    return _focus_txn(now, change)


def render_gate(site, label, *, overline, message, title="", mood="wait",
                can_enter=False, button_text="", headline="",
                countdown=0, refresh=0, next_url="",
                show_reflect=False, reflect_q="", refill=None, focus_link=False):
    # One template, many states. `overline` is the uppercase kicker; `countdown` (secs)
    # renders a live ticking timer that reloads at zero; `headline` renders a big static
    # time; `mood` picks the accent colour (go/wait/sleep). `next_url`, when set, makes
    # the Enter button return to the original link instead of the site home.
    return render_page(BUDGET_PAGE, pass_line=_try(pass_line, PASS_LINES[0]),
        site=site, label=label, overline=overline, title=title, message=message, mood=mood,
        can_enter=can_enter, button_text=button_text, headline=headline,
        countdown=int(countdown), refill=refill,
        refresh=refresh, next_url=next_url, at=_try(lambda: _gate_host(site), ""),
        show_reflect=show_reflect, reflect_q=reflect_q, focus_link=focus_link,
        regret_json=_try(regret_pairs, ""),
        enter_pause=ENTER_PAUSE_SECONDS,
        scene_js="" if can_enter else _try(scene_js, ""))

@app.route('/budget')
def budget_page():
    site = resolve_site(request.args.get("site"))
    label = SITES[site]["label"]
    p = pool(site)
    ph = phase()
    # The addon passes the original URL the user was heading to, so Enter can return
    # there instead of the site home. Validated in /enter (must be on the same site).
    nxt = _safe_next(site, request.args.get("next", ""))

    # A running focus block owns the gate before anything else: before night, because the
    # owner asked for it at that moment, and before a cooldown, whose own countdown is left
    # running underneath. No Enter, no reflection; the way out is ending the block, on the
    # box (the link) or on the desk. focus_left() fails open to 0, i.e. to today's gate.
    focus = focus_left(site)
    if focus > 0:
        return render_gate(site, label, overline=f"{label} · Focus", mood="wait",
            countdown=math.ceil(focus), title="Focus block", focus_link=True,
            # Re-ask every 15 s, so a block ended elsewhere (the desk, another device's
            # /focus page) opens this gate again without waiting out the countdown.
            refresh=15,
            message=gate_line("focus", label=label))

    # Night / wind-down own the gate (before any leftover daytime cooldown). Refill is
    # off in both; night is a small fixed buffer, wind-down a shrinking one. No cooldown
    # machinery here (Tailscale-off still escapes).
    if ph in ("night", "winddown"):
        remaining = get_remaining_budget(site)   # night-aware (own buffer) vs winddown ramp
        if ph == "night":
            if remaining <= 0:
                return render_gate(site, label, overline=f"{label} · Bedtime", mood="sleep",
                    countdown=secs_until_hour(NIGHT_END_HOUR),
                    title="Get some sleep",
                    message=gate_line("night_closed", label=label, end=NIGHT_END_HOUR))
            nshow, nq = reflect_decision()
            return render_gate(site, label, overline=f"{label} · Night mode", mood="sleep",
                headline=clock(remaining), can_enter=True, next_url=nxt,
                show_reflect=nshow, reflect_q=nq,
                message=gate_line("night", label=label, end=NIGHT_END_HOUR))
        # wind-down
        if remaining <= 0:
            # Refill keeps running in wind-down and outpaces the shrinking cap, so Enter can
            # come back before night mode. When it will, count down to that (the daytime
            # gate's countdown hands over to this one at the wind-down boundary, and must
            # not turn into "back at 11pm" halfway through). Otherwise: night mode.
            eta = _try(lambda: refill_eta(site, time.time()), None) or {}
            if eta.get("state") in ("grace", "trickle"):
                grace = eta["state"] == "grace"
                return render_gate(site, label, overline=f"{label} · Winding down", mood="wait",
                    countdown=eta["grace_in"] if grace else eta["enter_in"],
                    refill={"label": "Refill starts in" if grace else "Enter in",
                            "total": eta["total"], "elapsed": eta["elapsed"],
                            "tick": eta["tick"]},
                    title="Paused for now", refresh=15,
                    message=gate_line("spent", label=label, steer=""))
            return render_gate(site, label, overline=f"{label} · Winding down", mood="wait",
                countdown=secs_until_hour(NIGHT_START_HOUR),
                title="Paused for now",
                message=gate_line("winddown_spent", label=label))
        wshow, wq = reflect_decision()
        return render_gate(site, label, overline=f"{label} · Winding down", mood="wait",
            headline=clock(remaining), can_enter=True, next_url=nxt,
            show_reflect=wshow, reflect_q=wq,
            message=gate_line("winddown", label=label))

    # Daytime.
    cooldown_remaining = get_cooldown_remaining(site)
    if cooldown_remaining > 0:
        escalated = float(r.get(f"cooldown_secs:{p}") or COOLDOWN_SECONDS) > COOLDOWN_SECONDS
        msg = gate_line("cooldown_escalated" if escalated else "cooldown", label=label)
        return render_gate(site, label, overline=f"{label} · Cooldown", mood="wait",
            countdown=cooldown_remaining,
            title="Take a break", message=msg)

    # One site looping (repeated cap-hits in a short window) -> a short site-specific breather.
    soft_cd = get_soft_cd_remaining(site)
    if soft_cd > 0:
        return render_gate(site, label, overline=f"{label} · Short break", mood="wait",
            countdown=soft_cd,
            title="Take a breather",
            message=gate_line("soft", label=label))

    spent = get_spent(site)
    remaining = max(0, SITES[site]["budget_seconds"] - spent)

    # Whole bucket drained -> start the hard cooldown.
    if spent >= pool_max_budget(p):
        start_cooldown(p, site)
        msg = gate_line("cooldown", label=label)
        return render_gate(site, label, overline=f"{label} · Time's up", mood="wait",
            countdown=get_cooldown_remaining(site),
            title="Whole bucket spent", message=msg)

    # This site's slice used up (or under MIN_ENTRY_SECONDS, which counts as used up),
    # but the bucket still has time for a bigger-cap site.
    if not can_enter_now(site):
        others = [SITES[s]["label"] for s in pool_sites(p)
                  if s != site and can_enter_now(s)]
        steer = f" Still time on {' & '.join(others)}." if others else ""
        if remaining > 0:
            steer += " Under a minute left counts as used up."
        spent_kw = dict(title=f"{label} is done for now", button_text=f"{label} used up",
                        refresh=15)
        eta = _try(lambda: refill_eta(site, time.time()), None) or {}
        state = eta.get("state")
        if state == "paused":
            who = " & ".join(eta["others"])
            return render_gate(site, label, overline=f"{label} · Spent", mood="wait",
                message=gate_line("spent_paused", label=label, steer=who), **spent_kw)
        if state == "not_today":
            return render_gate(site, label, overline=f"{label} · Spent", mood="wait",
                message=gate_line("spent_late", label=label, steer=steer), **spent_kw)
        if state in ("grace", "trickle"):
            # One wait, two phases: the number counts to whichever comes next (refill
            # starting, then Enter), and the bar spans the whole thing with a tick at the
            # seam. Everything is seconds from now -- never a clock time.
            grace = state == "grace"
            return render_gate(site, label, overline=f"{label} · Spent", mood="wait",
                countdown=eta["grace_in"] if grace else eta["enter_in"],
                refill={"label": "Refill starts in" if grace else "Enter in",
                        "total": eta["total"], "elapsed": eta["elapsed"], "tick": eta["tick"]},
                message=gate_line("spent", label=label, steer=steer), **spent_kw)
        return render_gate(site, label, overline=f"{label} · Spent", mood="wait",
            message=gate_line("spent", label=label, steer=steer), **spent_kw)

    # Enter.
    show_reflect, reflect_q = reflect_decision()
    return render_gate(site, label, overline=f"{label} · Time left", mood="go",
        headline=clock(remaining), can_enter=True, next_url=nxt,
        show_reflect=show_reflect, reflect_q=reflect_q,
        message=gate_line("day", label=label))

@app.route('/reflect', methods=['POST'])
def reflect():
    # Fired when the reflection prompt talks you out of it. (The other outcome is
    # recorded by /enter, which the "continue anyway" button posts to.)
    log_reflection(request.form.get("trigger", ""), "pass")
    return jsonify({"status": "ok"})

@app.route('/enter', methods=['POST'])
def enter():
    site = resolve_site(request.args.get("site"))
    cooldown = get_cooldown_remaining(site)

    if (not can_enter_now(site) or cooldown > 0 or get_soft_cd_remaining(site) > 0
            or focus_active(site)):
        return redirect(f'/budget?site={site}')

    trigger = request.form.get("trigger", "")
    log_reflection(trigger, "enter")
    day = time.strftime("%Y-%m-%d", local_acct())
    r.incr(f"entries:{day}")          # drives "skip the prompt on your first session"
    r.expire(f"entries:{day}", 7 * 86400)

    token = str(uuid.uuid4())
    r.setex(f"session:{token}", SESSION_IDLE_TTL, "active")
    # Only when the pool has no live session. Setting it unconditionally reset the charge
    # baseline, and /enter is reachable DURING a live session -- the guard above only
    # checks remaining budget and cooldowns -- so a script on the gated origin could
    # re-POST it and make the next heartbeat charge ~0, indefinitely. Same-origin, so the
    # CSRF check does not fire and should not: the request is legitimate in shape and the
    # bug is that it is idempotent when it must not be.
    # pool_has_active_session(), not a bare active_token read: active_token is written
    # with set() and outlives the session:{token} it points at, so it is present long
    # after a session has idled out. The helper checks the session key too.
    if not _try(lambda: pool_has_active_session(pool(site)), False):
        r.set(f"last_heartbeat:{pool(site)}", time.time())
    r.set(f"active_token:{site}", token)

    # Return to the original link the user clicked (validated same-site), else home.
    return redirect(_safe_next(site, request.args.get("next", "")) or SITES[site]["home"])

def charged_gap(now, last):
    """Seconds to charge for a ping, given the previous ping's timestamp.

    CAPPED, not discarded (D1). The old rule was `if gap <= HEARTBEAT_MAX_GAP: charge`,
    which meant a client pinging just outside the window kept its session alive -- the
    TTL is refreshed at the top of heartbeat() regardless -- and was charged nothing,
    indefinitely. Measured live: 4 pings 31s apart over 124s, spent 0.0s, HTTP 200
    throughout. Capping makes paced pinging strictly worse than honest pinging, which is
    the property that has to hold; the cost of genuinely being away is one cap's worth.

    FLOORED at zero. `gap <= HEARTBEAT_MAX_GAP` is also true of a NEGATIVE gap, so a
    last_heartbeat in the future subtracted from spent. Found while writing the test for
    the paragraph above, reproduced at -30.96s. Not exotic here: this board has no RTC,
    its clock steps at every boot, and F21 was caused by exactly that.
    """
    return min(max(0.0, now - float(last)), HEARTBEAT_MAX_GAP)


@app.route('/heartbeat', methods=['POST'])
def heartbeat():
    site = resolve_site(request.args.get("site"))
    # Rides the heartbeat rather than taking a ninth gated-origin endpoint, which the
    # budget in CLAUDE.md does not have. Advisory and rate-limited inside note_client_tz;
    # an unknown or forged name is dropped without comment.
    _try(lambda: note_client_tz(request.args.get("tz", "")), None)
    token = r.get(f"active_token:{site}")
    if not token:
        return jsonify({"status": "blocked"}), 403

    mode = r.get(f"session:{token}")
    if not mode:
        return jsonify({"status": "blocked"}), 403  # session idled out

    # Refresh the idle TTL. `mode` is always "active" now that study mode is gone, but it
    # is still read and written rather than assumed: F03 was a fail-OPEN on exactly this
    # value, and a hardcoded "active" here would make a future second mode fail silently.
    r.setex(f"session:{token}", SESSION_IDLE_TTL, mode)

    p = pool(site)
    last = r.get(f"last_heartbeat:{p}")
    now = time.time()
    # A focus block started while this session was live: the gap below was real use from
    # before it began and is charged as usual; then the session ends. Nothing else -- no
    # cooldown, soft pause, cluster brake or new picture (lockout_begins), because none of
    # them describes what happened. So the check sits between the charge and the cap
    # branches: a ping whose gap crosses a cap mid-block must still end here. The 403
    # reloads the tab onto the focus gate. last_heartbeat moves to now, so another live
    # site in the pool is not charged for this interval a second time.
    in_focus = focus_active(site, now)

    def end_for_focus():
        r.set(f"last_heartbeat:{p}", now)
        r.delete(f"active_token:{site}")
        r.delete(f"session:{token}")
        return jsonify({"status": "blocked", "remaining": 0}), 403

    if last:
        gap = charged_gap(now, last)
        if gap > 0:
            ph = phase()
            # Usage history: per-day, per-site seconds actually charged. Never cleared
            # by resets/cooldowns (it's history, not budget state); self-prunes after
            # ~100 days. last_charge doubles as a liveness marker for /stats — if it
            # goes stale for days, the heartbeat pipeline probably broke (fails open).
            # The accounting zone, as every READER of these keys uses. A bare strftime
            # here stamped them on the box's clock while /stats looked them up in yours,
            # so a trip west filed late-evening use under tomorrow (PLAN.md, Known gaps).
            lt = local_acct(now)
            day = time.strftime("%Y-%m-%d", lt)
            r.incrbyfloat(f"usage:{day}:{site}", gap)
            r.expire(f"usage:{day}:{site}", HISTORY_TTL)
            # Same figure bucketed by hour, because the dead-man's switch compares it
            # against the passive meter's shadow_hour hour by hour (_meter_totals).
            # Daily totals cannot be aligned with a window that starts mid-day — the
            # first comparison divided 15 hours of heartbeat by three hours of passive
            # and produced 0.22x, which meant nothing at all.
            hour_key = f"usage_hour:{day}:{time.strftime('%H', lt)}:{site}"
            r.incrbyfloat(hour_key, gap)
            r.expire(hour_key, 14 * 86400)
            r.set("last_charge", now)
            if ph == "night":
                # Charge the independent night buffer, not the day bucket. No cooldown
                # at night; just end the session when the small buffer is spent.
                night_total = r.incrbyfloat(f"night_spent:{p}", gap)
                if in_focus:
                    return end_for_focus()
                if night_total >= NIGHT_BUDGET_SECONDS:
                    r.delete(f"active_token:{site}")
                    r.delete(f"session:{token}")
                    _try(lockout_begins)
                    return jsonify({"status": "blocked", "remaining": 0}), 403
            else:
                spent = r.incrbyfloat(f"spent:{p}", gap)
                if in_focus:
                    return end_for_focus()
                if ph == "day":
                    # Whole bucket drained -> hard 1-hour cooldown for the pool.
                    if spent >= pool_max_budget(p):
                        r.delete(f"active_token:{site}")
                        r.delete(f"session:{token}")
                        start_cooldown(p, site, now)
                        return jsonify({"status": "blocked", "remaining": 0}), 403
                    # This site's slice is used up but the bucket isn't -> end just this
                    # site's session, no cooldown; a bigger-cap site can still be used.
                    if spent >= SITES[site]["budget_seconds"]:
                        r.delete(f"active_token:{site}")
                        r.delete(f"session:{token}")
                        log_soft_pause(site, now)
                        maybe_cluster_cooldown(site, now)   # short brake if this site is looping
                        _try(lockout_begins)
                        return jsonify({"status": "blocked", "remaining": 0}), 403
                # Wind-down: shrinking cap on the day bucket, no cooldown.
                elif spent >= effective_cap(site):
                    r.delete(f"active_token:{site}")
                    r.delete(f"session:{token}")
                    _try(lockout_begins)
                    return jsonify({"status": "blocked", "remaining": 0}), 403

    if in_focus:
        return end_for_focus()              # a first ping, or nothing to charge
    r.set(f"last_heartbeat:{p}", now)
    remaining = get_remaining_budget(site)
    return jsonify({"status": "ok", "remaining": int(remaining), "phase": phase()})

@app.route('/remaining')
def remaining():
    site = request.args.get("site")
    if site:
        site = resolve_site(site)
        return jsonify({
            "site": site,
            "remaining": int(get_remaining_budget(site)),
            "cooldown": int(get_cooldown_remaining(site))
        })
    return jsonify({
        s: {
            "remaining": int(get_remaining_budget(s)),
            "cooldown": int(get_cooldown_remaining(s))
        }
        for s in SITES
    })

DIGEST_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <title>This week · Countdown</title>
    <style>
        :root{--bg:#0b0d10;--card:#14171d;--line:#232732;--fg:#f4f6f8;--muted:#8b93a0;
              --faint:#5f6773;--good:#0ca30c;--warn:#ec835a;--accent:#3987e5}
        *{box-sizing:border-box}
        body{margin:0;background:var(--bg);color:var(--fg);
            font-family:var(--font,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif);
            -webkit-font-smoothing:antialiased;padding:28px 16px max(28px,env(safe-area-inset-bottom));
            display:flex;justify-content:center}
        .wrap{width:100%;max-width:560px}
        .kicker{display:flex;align-items:center;gap:8px;justify-content:center;font-size:11.5px;
            font-weight:700;letter-spacing:.15em;text-transform:uppercase;color:var(--muted);margin-bottom:6px}
        .kicker .dot{width:7px;height:7px;border-radius:50%;background:var(--accent)}
        .range{text-align:center;font-size:12px;color:var(--faint);margin-bottom:18px}
        .lede{background:var(--card);border:1px solid var(--line);border-radius:16px;
            padding:22px 18px;text-align:center;margin-bottom:12px}
        .lede .big{font-size:40px;font-weight:700;letter-spacing:-1px;line-height:1}
        .lede .sub{font-size:13px;color:var(--muted);margin-top:8px;line-height:1.5}
        .lede .delta{font-weight:700}
        .delta.down{color:var(--good)} .delta.up{color:var(--warn)}
        .card{background:var(--card);border:1px solid var(--line);border-radius:16px;
            padding:18px 16px;margin-bottom:12px}
        .card h2{font-size:12.5px;font-weight:600;color:var(--muted);margin:0 0 14px;letter-spacing:.02em}
        .row{display:flex;align-items:center;gap:10px;font-size:13.5px;margin-top:9px}
        .row .k{flex:1}
        .row .v{color:var(--muted);font-variant-numeric:tabular-nums}
        .bar{flex:2;height:8px;background:#0e1116;border-radius:4px;overflow:hidden}
        .bar i{display:block;height:100%;border-radius:4px}
        .note{font-size:12.5px;color:var(--muted);line-height:1.55;margin:12px 0 0}
        .note b{color:var(--fg)}
        .empty{font-size:12.5px;color:var(--faint);line-height:1.5}
        .back{display:block;text-align:center;margin-top:20px;font-size:12.5px;color:var(--faint);text-decoration:none}
        /* The way out. The dashboard sits on a different origin from the gate, so this is
           the only link that crosses back — it should not look like a footnote. */
        .back.home{margin-top:22px;padding:11px;border:1px solid var(--line);border-radius:11px;
            color:var(--fg);font-size:13.5px;font-weight:600}
    </style>
</head>
<body>
<div class="wrap">
    <div class="kicker"><span class="dot"></span>This week</div>
    <div class="range">{{ d.range }}</div>

    <div class="lede">
        <div class="big">{{ d.total_min }}m</div>
        <div class="sub">on gated sites &mdash; about <b>{{ d.per_day_min }}m</b> a day.
        {% if d.delta_pct is not none %}
          <span class="delta {{ 'down' if d.delta_pct < 0 else 'up' }}">
          {{ '&darr;' | safe if d.delta_pct < 0 else '&uarr;' | safe }}{{ d.delta_abs }}%</span>
          vs the week before.
        {% else %}Not enough history yet to compare.{% endif %}
        </div>
    </div>

    <div class="card">
        <h2>Where it went</h2>
        {% for s in d.sites %}
        <div class="row">
            <span class="k">{{ s.label }}</span>
            <span class="bar"><i style="width:{{ s.pct }}%;background:{{ s.color }}"></i></span>
            <span class="v">{{ s.min }}m</span>
        </div>
        {% else %}
        <div class="empty">Nothing charged this week.</div>
        {% endfor %}
    </div>

    <div class="card">
        <h2>The binge signal</h2>
        <div class="note">
        {% if d.cooldowns %}
            <b>{{ d.cooldowns }}</b> cooldown{{ '' if d.cooldowns == 1 else 's' }}, of which
            <b>{{ d.rapid }}</b> came within {{ d.rapid_hours }}h of the last.
            {% if d.rapid %}That clustering &mdash; not the daily total &mdash; is what draws a longer wall.
            {% else %}Spread out rather than clustered, so every wall stayed at the base hour.{% endif %}
            {% if d.busiest_day %}<br>Heaviest day: <b>{{ d.busiest_day }}</b> ({{ d.busiest_min }}m).{% endif %}
        {% else %}
            No cooldowns this week &mdash; you stopped before the bucket ran dry every time.
        {% endif %}
        </div>
    </div>

    <div class="card">
        <h2>What you said</h2>
        {% if d.why.total %}
        <div class="note">Asked why you were reaching for it <b>{{ d.why.total }}</b> times.
            Naming it was enough to stop you <b>{{ d.why.passes }}</b> of those ({{ d.why.rate }}%).
            {% if d.top_trigger %}Most common reason: <b>{{ d.top_trigger }}</b>.{% endif %}
        </div>
        {% else %}
        <div class="empty">The reflection prompt didn't come up this week.</div>
        {% endif %}
        {% if d.worth.total %}
        <div class="note">Afterwards you called it worth it <b>{{ d.worth.rate }}%</b> of the time.
            {% if d.worst_trigger %}Least worth it when you went in
            <b>{{ d.worst_trigger }}</b> &mdash; {{ d.worst_pct }}%.{% endif %}
        </div>
        {% endif %}
    </div>

    {% if wrapped_open %}<a class="back" href="/wrapped{{ qs }}">Your year, in review &rarr;</a>{% endif %}
    <a class="back" href="/stats{{ qs }}">Full usage stats &rarr;</a>
    <a class="back" href="/health{{ qs }}">Pi health</a>
    {% if back_url %}<a class="back home" href="{{ back_url }}">&larr; Back to {{ back_label }}</a>{% endif %}
</div>
</body>
</html>
"""

def wrapped_data(now=None):
    """The year, answering one question: did this work?

    A year-in-review that only celebrates volume would be telling you how much you
    doomscrolled with a party hat on. The number that matters is the trend — first
    quarter of the data against the last — and the reflection prompt's hit rate, because
    those are the two things that say whether the tool changed anything.

    Degrades to whatever exists: retention is a rolling 400 days and the box may only
    have weeks of it, so the page says how much it is working from rather than implying
    a full year.
    """
    now = now if now is not None else time.time()
    sites = list(SITES)
    vals = _mget_floats(_day_keys("usage", 365, now, sites))       # one MGET per 512 keys
    days, per_site, daily = [], {s: 0.0 for s in SITES}, []
    for i in range(365):
        key_day = time.strftime("%Y-%m-%d", local_acct(now - (364 - i) * 86400))
        row = vals[i * len(sites):(i + 1) * len(sites)]
        for site, v in zip(sites, row):
            per_site[site] += v
        tot = sum(row)
        if tot:
            days.append(key_day)
            daily.append((key_day, tot))

    total = sum(t for _, t in daily)
    n = len(daily)
    if not n:
        return {"any": False}

    # Trend: the first quarter of the days that have data against the last quarter.
    # Comparing halves hides a late improvement; quarters are blunt but honest, and the
    # page says outright when there is too little to mean anything.
    q = max(1, n // 4)
    early = sum(t for _, t in daily[:q]) / q
    late = sum(t for _, t in daily[-q:]) / q
    trend_pct = round((late - early) / early * 100) if early > 0 else None

    busiest = max(daily, key=lambda x: x[1])
    quietest = min(daily, key=lambda x: x[1])

    months = {}
    for d, t in daily:
        months.setdefault(d[:7], 0.0)
        months[d[:7]] += t
    top_month = max(months.items(), key=lambda kv: kv[1]) if months else None

    cds = sum(len(x) for x in _mlrange(_day_keys("cooldown_events", 365, now)))

    why = reflection_summary(365, now)
    worth = worth_summary(365, now)
    worst = min((x for x in worth["rows"] if x["n"] >= 3), key=lambda x: x["pct"], default=None)
    best = max((x for x in worth["rows"] if x["n"] >= 3), key=lambda x: x["pct"], default=None)

    sites = sorted(({"label": SITES[s]["label"], "min": int(per_site[s] // 60),
                     "pct": round(100 * per_site[s] / total) if total else 0,
                     "color": series_color(i)}
                    for i, s in enumerate(SITES) if per_site[s] >= 60),
                   key=lambda x: -x["min"])

    return {
        "any": True, "days": n, "enough": n >= 60,
        "span": f"{days[0]} to {days[-1]}",
        "hours": round(total / 3600, 1),
        "full_days": round(total / 86400, 1),
        "avg_min": int(total / n // 60),
        "sites": sites,
        "trend_pct": trend_pct, "early_min": int(early // 60), "late_min": int(late // 60),
        "busiest_day": time.strftime("%A %-d %b", time.strptime(busiest[0], "%Y-%m-%d")),
        "busiest_min": int(busiest[1] // 60),
        "quietest_day": time.strftime("%A %-d %b", time.strptime(quietest[0], "%Y-%m-%d")),
        "quietest_min": int(quietest[1] // 60),
        "top_month": time.strftime("%B", time.strptime(top_month[0], "%Y-%m")) if top_month else "",
        "top_month_hours": round(top_month[1] / 3600, 1) if top_month else 0,
        "cooldowns": cds,
        "why": why, "worth": worth,
        "worst_trigger": worst["label"] if worst else "", "worst_pct": worst["pct"] if worst else 0,
        "best_trigger": best["label"] if best else "", "best_pct": best["pct"] if best else 0,
    }

WRAPPED_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <title>Your year · Countdown</title>
    <style>
        :root{--bg:#0b0d10;--card:#14171d;--line:#232732;--fg:#f4f6f8;--muted:#8b93a0;
              --faint:#5f6773;--good:#0ca30c;--warn:#ec835a;--accent:#3987e5}
        *{box-sizing:border-box}
        body{margin:0;background:var(--bg);color:var(--fg);
            font-family:var(--font,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif);
            -webkit-font-smoothing:antialiased;padding:28px 16px max(28px,env(safe-area-inset-bottom));
            display:flex;justify-content:center}
        .wrap{width:100%;max-width:560px}
        .kicker{display:flex;align-items:center;gap:8px;justify-content:center;font-size:11.5px;
            font-weight:700;letter-spacing:.15em;text-transform:uppercase;color:var(--muted);margin-bottom:6px}
        .kicker .dot{width:7px;height:7px;border-radius:50%;background:var(--accent)}
        .range{text-align:center;font-size:12px;color:var(--faint);margin-bottom:18px}
        .card{background:var(--card);border:1px solid var(--line);border-radius:16px;
            padding:20px 18px;margin-bottom:12px}
        .card h2{font-size:12.5px;font-weight:600;color:var(--muted);margin:0 0 14px;letter-spacing:.02em}
        .hero{text-align:center;padding:26px 18px}
        .hero .big{font-size:46px;font-weight:700;letter-spacing:-1.5px;line-height:1}
        .hero .sub{font-size:13.5px;color:var(--muted);margin-top:10px;line-height:1.55}
        .verdict{text-align:center;padding:24px 18px}
        .verdict .n{font-size:38px;font-weight:700;letter-spacing:-1px;line-height:1}
        .verdict .n.down{color:var(--good)} .verdict .n.up{color:var(--warn)}
        .verdict .lab{font-size:13px;color:var(--muted);margin-top:10px;line-height:1.55}
        .row{display:flex;align-items:center;gap:10px;font-size:13.5px;margin-top:9px}
        .row .k{flex:1}
        .row .v{color:var(--muted);font-variant-numeric:tabular-nums}
        .bar{flex:2;height:8px;background:#0e1116;border-radius:4px;overflow:hidden}
        .bar i{display:block;height:100%;border-radius:4px}
        .fact{display:flex;justify-content:space-between;gap:12px;font-size:13.5px;
            padding:9px 0;border-bottom:1px solid var(--line)}
        .fact:last-child{border-bottom:none}
        .fact .k{color:var(--muted)} .fact .v{color:var(--fg);font-weight:600;text-align:right}
        .note{font-size:12.5px;color:var(--muted);line-height:1.55;margin:12px 0 0}
        .note b{color:var(--fg)}
        .thin{font-size:12px;color:var(--faint);line-height:1.5;margin-top:12px}
        .back{display:block;text-align:center;margin-top:20px;font-size:12.5px;color:var(--faint);text-decoration:none}
        .back.home{margin-top:22px;padding:11px;border:1px solid var(--line);border-radius:11px;
            color:var(--fg);font-size:13.5px;font-weight:600}
    </style>
</head>
<body>
<div class="wrap">
    <div class="kicker"><span class="dot"></span>Your year</div>
    {% if personal_note %}<div class="card hero"><div class="sub">{{ personal_note }}</div></div>{% endif %}
    {% if not d.any %}
    <div class="card"><div class="note">No usage recorded yet. This page fills in as the
        history does &mdash; it keeps a rolling 400 days.</div></div>
    {% else %}
    <div class="range">{{ d.span }} &middot; {{ d.days }} days with any usage</div>

    <div class="card hero">
        <div class="big">{{ d.hours }}h</div>
        <div class="sub">on the sites you chose to budget &mdash; about <b>{{ d.avg_min }}m</b> on
            a day you used them at all. That's <b>{{ d.full_days }}</b> entire days.</div>
    </div>

    <div class="card verdict">
        <h2>Did it work?</h2>
        {% if d.trend_pct is none %}
        <div class="lab">Not enough history to say yet.</div>
        {% else %}
        <div class="n {{ 'down' if d.trend_pct < 0 else 'up' }}">
            {{ '&darr;' | safe if d.trend_pct < 0 else '&uarr;' | safe }}{{ d.trend_pct|abs }}%</div>
        <div class="lab">Your last stretch averaged <b>{{ d.late_min }}m</b> a day against
            <b>{{ d.early_min }}m</b> at the start.
    {% if not d.enough %}Only {{ d.days }} days of data, so treat this as a hint rather
            than a result.{% elif d.trend_pct < -10 %}That is the number this whole thing exists
            to move.{% elif d.trend_pct > 10 %}Worth knowing rather than worth hiding.{% else %}
            Roughly flat.{% endif %}</div>
        {% endif %}
    </div>

    <div class="card">
        <h2>Where the time went</h2>
        {% for s in d.sites %}
        <div class="row">
            <span class="k">{{ s.label }}</span>
            <span class="bar"><i style="width:{{ s.pct }}%;background:{{ s.color }}"></i></span>
            <span class="v">{{ s.min }}m &middot; {{ s.pct }}%</span>
        </div>
        {% endfor %}
    </div>

    <div class="card">
        <h2>Notable days</h2>
        <div class="fact"><span class="k">Heaviest</span><span class="v">{{ d.busiest_day }} &middot; {{ d.busiest_min }}m</span></div>
        <div class="fact"><span class="k">Lightest</span><span class="v">{{ d.quietest_day }} &middot; {{ d.quietest_min }}m</span></div>
        {% if d.top_month %}<div class="fact"><span class="k">Heaviest month</span><span class="v">{{ d.top_month }} &middot; {{ d.top_month_hours }}h</span></div>{% endif %}
        <div class="fact"><span class="k">Times you hit the wall</span><span class="v">{{ d.cooldowns }}</span></div>
    </div>

    {% if d.why.total %}
    <div class="card">
        <h2>What you told yourself</h2>
        <div class="note">The gate asked why you were reaching for it <b>{{ d.why.total }}</b> times.
            Naming it was enough to stop you <b>{{ d.why.passes }}</b> of those
            (<b>{{ d.why.rate }}%</b>){% if d.why.rows %}, and the reason you gave most often was
            <b>{{ d.why.rows[0].label }}</b>{% endif %}.</div>
        {% if d.worth.total %}
        <div class="note">Afterwards you judged it worth it <b>{{ d.worth.rate }}%</b> of the time.
            {% if d.worst_trigger %}Least worth it going in <b>{{ d.worst_trigger }}</b>
            ({{ d.worst_pct }}%){% if d.best_trigger and d.best_trigger != d.worst_trigger %};
            most worth it <b>{{ d.best_trigger }}</b> ({{ d.best_pct }}%){% endif %}.{% endif %}</div>
        <div class="thin">That pairing is the most useful thing on this page: the reason you go in
            predicts the answer better than the site does.</div>
        {% endif %}
    </div>
    {% endif %}
    {% endif %}

    <a class="back" href="/digest{{ qs }}">This week &rarr;</a>
    <a class="back" href="/stats{{ qs }}">Usage stats</a>
    {% if back_url %}<a class="back home" href="{{ back_url }}">&larr; Back to {{ back_label }}</a>{% endif %}
</div>
</body>
</html>
"""

def personal_note(now=None):
    """A line for the two one-day anchors. Dashboard only — the gate is served on the
    gated site's origin, and a greeting there would leak the date to any script on it."""
    now = now if now is not None else time.time()
    name, _ = active_theme(now)
    if name == "birthday":
        return "Happy birthday. Spend today somewhere that isn't a feed."
    if name == "anniversary":
        first = _first_run() or ""
        yrs = max(1, local_acct(now).tm_year - int(first[:4] or 0)) if first[:4].isdigit() else 1
        return (f"{yrs} year{'' if yrs == 1 else 's'} since you set this box up. "
                f"Whatever it has saved you, it saved quietly.")
    return ""

# The year in review is a surprise, not a page. Reachable any time, it was something you
# could open a month into the first year, which spends the one thing it has: the reveal.
# So it opens on the anniversary of first_run, stays open a week, and is otherwise a
# plain 404 -- not "locked", not "come back on 6 July", because a page that announces
# its date is a countdown, not a surprise. It surfaces two ways: a push the morning it
# opens (announce_wrapped), and a popup over the first dashboard page you load.
#
# Box origin only, like the anniversary greeting. The gate is readable by any script on
# the gated site, and this is a year of behavioural history.
WRAPPED_OPEN_DAYS = 7
WRAPPED_POPUP_PATHS = frozenset(("/stats", "/health", "/devices", "/digest"))


def wrapped_window(now=None):
    """(n, start) for the year in review open right now, or None.

    `n` is which anniversary it is, 1 for the first. The setup day itself is not an
    anniversary, so nothing opens during the first year. A 29 February setup has its
    anniversary on the 28th in common years rather than skipping them, and a window
    that opens in late December runs on into January.
    """
    now = now if now is not None else time.time()
    first = _first_run() or ""
    try:
        fy, fm, fd = (int(x) for x in first.split("-"))
    except ValueError:
        return None                       # no setup date: nothing to celebrate yet
    t = local_acct(now)
    today = date(t.tm_year, t.tm_mon, t.tm_mday)
    for y in (today.year, today.year - 1):
        if y <= fy:
            continue
        try:
            start = date(y, fm, fd)
        except ValueError:
            if (fm, fd) != (2, 29):
                return None               # not a real date: closed, never a crash
            start = date(y, 2, 28)        # 29 Feb in a common year
        if start <= today < start + timedelta(days=WRAPPED_OPEN_DAYS):
            return y - fy, start
    return None


def _wrapped_key(kind, window):
    return f"wrapped_{kind}:{window[1].isoformat()}"     # one per anniversary


WRAPPED_POPUP = """
<div class="cd-yr" role="dialog" aria-modal="true" aria-labelledby="cd-yr-t">
  <div class="cd-yr-card">
    <div class="cd-yr-k">{{ 'One year' if yr_n == 1 else yr_n ~ ' years' }}</div>
    <div class="cd-yr-t" id="cd-yr-t">Your year in review is here.</div>
    <div class="cd-yr-p">It's open for this week only, then it locks again until next year.</div>
    <a class="cd-yr-go" href="/wrapped{{ qs }}">Open it</a>
    <button type="button" class="cd-yr-later" onclick="this.closest('.cd-yr').remove()">Later</button>
  </div>
</div>
<style>
  .cd-yr{position:fixed;inset:0;z-index:2147483000;display:flex;align-items:center;
    justify-content:center;padding:16px;background:rgba(0,0,0,.62)}
  .cd-yr-card{width:100%;max-width:380px;background:var(--card,#14171d);color:var(--fg,#f4f6f8);
    border:1px solid var(--line,#232732);border-radius:18px;padding:26px 22px;text-align:center;
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    box-shadow:0 18px 60px rgba(0,0,0,.5)}
  .cd-yr-k{font-size:11.5px;font-weight:700;letter-spacing:.15em;text-transform:uppercase;
    color:var(--muted,#8b93a0)}
  .cd-yr-t{font-size:22px;font-weight:700;letter-spacing:-.3px;margin:10px 0 8px}
  .cd-yr-p{font-size:13.5px;line-height:1.55;color:var(--muted,#8b93a0);margin-bottom:20px}
  .cd-yr-go{display:block;padding:12px;border-radius:12px;background:var(--accent,#3987e5);
    color:#fff;font-weight:600;font-size:14.5px;text-decoration:none}
  .cd-yr-later{margin-top:10px;background:none;border:0;color:var(--faint,#5f6773);
    font:inherit;font-size:13px;padding:8px;cursor:pointer}
</style>
"""


def _with_wrapped_popup(html, context):
    """Put the year-in-review popup over a dashboard page while it is open and unseen.

    Keyed on the request PATH, not the template: those four paths are in
    addon.MOVED_TO_BOX, so the proxy never serves them on a gated origin, and the gate
    (/budget) is absent by construction. Opening /wrapped marks it seen, so the popup
    stops; the digest keeps a link for the rest of the week.
    """
    if not has_request_context() or request.path not in WRAPPED_POPUP_PATHS:
        return html
    w = _try(wrapped_window)
    if not w or _try(lambda: r.get(_wrapped_key("seen", w))):
        return html
    tpl = _TEMPLATE_CACHE.get(WRAPPED_POPUP)
    if tpl is None:
        tpl = _TEMPLATE_CACHE[WRAPPED_POPUP] = app.jinja_env.from_string(WRAPPED_POPUP)
    return html.replace("</body>", tpl.render({**context, "yr_n": w[0]}) + "</body>", 1)


def announce_wrapped(now=None):
    """Push, once per anniversary, that the year in review has opened.

    Runs from daily_reset, so a box that was off at 07:00 still announces -- from
    catch_up_reset() at startup, or the next morning -- while the week is open. SET NX
    before sending, so a second reset that day cannot send twice. No link and no
    address in the text, for the reason send_alert() gives.
    """
    w = wrapped_window(now)
    if not w:
        return False
    if not r.set(_wrapped_key("announced", w), f"{time.time():.0f}", nx=True,
                 ex=400 * 86400):
        return False
    send_alert("Your year in review is ready. Open the dashboard on the box: it's there "
               "for a week, then it locks until next year.")
    return True


@app.route('/wrapped')
def wrapped():
    w = _try(wrapped_window)
    if not w:
        abort(404)       # the same answer as a page that never existed -- on purpose
    _try(lambda: r.set(_wrapped_key("seen", w), f"{time.time():.0f}", ex=400 * 86400))
    return render_page(WRAPPED_PAGE, d=wrapped_data(),
                       personal_note=_try(personal_note, ""))

@app.route('/digest')
def digest():
    """The week in one screen.

    Everything here already existed — daily usage, cooldown clustering, reflection
    triggers, the worth-it verdicts — and all of it was only visible if you went looking,
    which you don't while things feel fine. A tool whose whole premise is "make the
    invisible visible" shouldn't need you to remember to go and look.
    """
    now = time.time()
    sites = list(SITES)
    recent = _mget_floats(_day_keys("usage", 14, now, sites))      # both weeks, one go
    days_secs, per_site = [], {s: 0.0 for s in SITES}
    for i in range(7, 14):                                          # last 7 days
        key_day = time.strftime("%Y-%m-%d", local_acct(now - (13 - i) * 86400))
        row = recent[i * len(sites):(i + 1) * len(sites)]
        for s, v in zip(sites, row):
            per_site[s] += v
        days_secs.append((key_day, sum(row)))
    total = sum(t for _, t in days_secs)
    prior = sum(recent[:7 * len(sites)])                            # the week before

    top = max(per_site.values()) or 1
    sites = [{"label": SITES[s]["label"], "min": int(per_site[s] // 60),
              "pct": round(100 * per_site[s] / top),
              "color": series_color(i)}
             for i, s in enumerate(SITES) if per_site[s] >= 60]
    sites.sort(key=lambda x: -x["min"])

    cd = []
    for entries in _mlrange(_day_keys("cooldown_events", 7, now)):
        for raw in entries:
            try:
                cd.append(float(raw.split()[0]))
            except (ValueError, IndexError):
                continue
    cd.sort()
    rapid = sum(1 for a, b in zip(cd, cd[1:]) if b - a <= RAPID_REPEAT_WINDOW)

    busiest = max(days_secs, key=lambda x: x[1]) if days_secs else None
    why = reflection_summary(7, now)
    worth = worth_summary(7, now)
    worst = min((row for row in worth["rows"] if row["n"] >= 2),
                key=lambda x: x["pct"], default=None)

    d = {
        "range": time.strftime("%b %-d", local_acct(now - 6 * 86400)) + " – "
                 + time.strftime("%b %-d", local_acct(now)),
        "total_min": int(total // 60), "per_day_min": int(total // 60 // 7),
        "delta_pct": None if prior <= 0 else round((total - prior) / prior * 100),
        "delta_abs": 0 if prior <= 0 else abs(round((total - prior) / prior * 100)),
        "sites": sites, "cooldowns": len(cd), "rapid": rapid,
        "rapid_hours": RAPID_REPEAT_WINDOW // 3600,
        # Date as well as weekday: "Tuesday" alone is ambiguous the moment the window is
        # not exactly seven days, and even inside seven it reads as "which Tuesday?".
        "busiest_day": time.strftime("%A %-d %b", time.strptime(busiest[0], "%Y-%m-%d")) if busiest and busiest[1] else "",
        "busiest_min": int(busiest[1] // 60) if busiest else 0,
        "why": why, "worth": worth,
        "top_trigger": why["rows"][0]["label"] if why["rows"] else "",
        "worst_trigger": worst["label"] if worst else "",
        "worst_pct": worst["pct"] if worst else 0,
    }
    return render_page(DIGEST_PAGE, d=d, wrapped_open=bool(_try(wrapped_window)))

CPU_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <title>CPU · Countdown</title>
    <style>
        :root{--bg:#0b0d10;--card:#14171d;--line:#232732;--fg:#f4f6f8;--muted:#8b93a0;
              --faint:#5f6773;--go:#3ecf7c;--wait:#f0a63a;--bad:#e5484d}
        *{box-sizing:border-box}
        body{margin:0;background:var(--bg);color:var(--fg);
            font-family:var(--font,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif);
            -webkit-font-smoothing:antialiased;padding:26px 16px max(26px,env(safe-area-inset-bottom));
            display:flex;justify-content:center}
        .wrap{width:100%;max-width:560px}
        .kicker{display:flex;align-items:center;gap:8px;justify-content:center;font-size:11.5px;
            font-weight:700;letter-spacing:.15em;text-transform:uppercase;color:var(--muted);margin-bottom:6px}
        .kicker .dot{width:7px;height:7px;border-radius:50%;background:var(--go)}
        .now{text-align:center;font-size:40px;font-weight:700;letter-spacing:-1.5px;line-height:1;margin:6px 0 2px}
        .sub{text-align:center;font-size:12.5px;color:var(--faint);margin-bottom:16px}
        .card{background:var(--card);border:1px solid var(--line);border-radius:16px;
            padding:16px 14px;margin-bottom:12px}
        .card h2{font-size:12.5px;font-weight:600;color:var(--muted);margin:0 0 12px;letter-spacing:.02em}
        /* The chart. A real plot area with room for an axis, which the card sparkline has not. */
        .plot{display:flex;gap:8px}
        .yax{display:flex;flex-direction:column;justify-content:space-between;
            font-size:10px;color:var(--faint);font-variant-numeric:tabular-nums;
            text-align:right;width:26px;padding:1px 0}
        .cpubig{flex:1;display:block;height:190px}
        .cpubig .gl{stroke:var(--line);stroke-width:.5;vector-effect:non-scaling-stroke}
        .cpubig .gl.mid{stroke-dasharray:2 3}
        .cpubig polyline{fill:none;stroke-width:1.8;vector-effect:non-scaling-stroke;
            stroke-linejoin:round;stroke-linecap:round}
        .xax{display:flex;justify-content:space-between;font-size:10px;color:var(--faint);
            margin:5px 0 0 34px}
        table{width:100%;border-collapse:collapse;font-size:13px;margin-top:2px}
        th{color:var(--faint);font-weight:600;font-size:10.5px;text-align:right;
            padding:5px 6px;border-bottom:1px solid var(--line)}
        td{padding:7px 6px;text-align:right;color:var(--muted);font-variant-numeric:tabular-nums}
        th:first-child,td:first-child{text-align:left;color:var(--fg)}
        .sw{display:inline-block;width:10px;height:3px;border-radius:2px;margin-right:7px;vertical-align:3px}
        .meta{display:flex;gap:10px}
        .meta .m{flex:1;background:var(--card);border:1px solid var(--line);border-radius:14px;
            padding:13px 10px;text-align:center}
        .meta .v{font-size:20px;font-weight:700;letter-spacing:-.4px}
        .meta .k{font-size:10.5px;color:var(--faint);margin-top:4px;text-transform:uppercase;letter-spacing:.04em}
        .back{display:block;text-align:center;margin-top:18px;font-size:12.5px;color:var(--faint);text-decoration:none}
        .back.home{margin-top:20px;padding:11px;border:1px solid var(--line);border-radius:11px;
            color:var(--fg);font-size:13.5px;font-weight:600}
    </style>
</head>
<body>
<div class="wrap">
    <div class="kicker"><span class="dot"></span>CPU</div>
    <div class="now" id="cpuNow">{{ d.cpu.pct }}%</div>
    <div class="sub">{{ d.cpu.cores }} cores &middot; last {{ window_min }} minutes &middot; updates every 4s</div>

    <div class="card">
        <div class="plot">
            <div class="yax"><span>100%</span><span>75</span><span>50</span><span>25</span><span>0</span></div>
            <svg class="cpubig" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
                <line class="gl" x1="0" y1="25" x2="100" y2="25"/>
                <line class="gl mid" x1="0" y1="50" x2="100" y2="50"/>
                <line class="gl" x1="0" y1="75" x2="100" y2="75"/>
                <line class="gl" x1="0" y1="100" x2="100" y2="100"/>
                <g id="cpuBigLines">{% for pts in cpu_lines %}<polyline points="{{ pts }}" style="stroke:{{ cpu_colors[loop.index0 % cpu_colors|length] }}"/>{% endfor %}</g>
            </svg>
        </div>
        <div class="xax"><span>{{ window_min }} min ago</span><span>now</span></div>
    </div>

    <div class="card">
        <h2>Per core</h2>
        <table id="coreTable">
            <tr><th>Core</th><th>Now</th><th>Average</th><th>Peak</th></tr>
            {% for c in cpu_rows %}
            <tr><td><span class="sw" style="background:{{ c.color }}"></span>Core {{ c.core }}</td>
                <td>{{ c.now }}%</td><td>{{ c.avg }}%</td><td>{{ c.peak }}%</td></tr>
            {% endfor %}
        </table>
    </div>

    <div class="meta">
        <div class="m"><div class="v" id="load1">{{ '%.2f'|format(d.cpu.load[0]) }}</div><div class="k">load 1m</div></div>
        <div class="m"><div class="v">{{ '%.2f'|format(d.cpu.load[1]) }}</div><div class="k">load 5m</div></div>
        <div class="m"><div class="v">{% if d.temp_c is not none %}{{ d.temp_c }}&deg;{% else %}&mdash;{% endif %}</div><div class="k">temp</div></div>
    </div>

    <a class="back" href="/health{{ qs }}">&larr; Pi health</a>
    {% if back_url %}<a class="back home" href="{{ back_url }}">&larr; Back to {{ back_label }}</a>{% endif %}
</div>
{% raw %}
<script>
(function(){
  var COL=__CPU_COLORS__;
  function draw(d){
    var rows=((d.cpu&&d.cpu.hist)||[]).filter(function(r){return r&&r.length;});
    var g=document.getElementById("cpuBigLines");
    if(!g||!rows.length) return;
    if(rows.length===1) rows=rows.concat(rows);
    var nc=Math.max.apply(null, rows.map(function(r){return r.length;}));
    if(g.children.length!==nc){
      g.innerHTML="";
      for(var c=0;c<nc;c++){
        var pl=document.createElementNS("http://www.w3.org/2000/svg","polyline");
        pl.style.stroke=COL[c%COL.length]; g.appendChild(pl);
      }
    }
    for(var c=0;c<nc;c++){
      var pts=[];
      for(var i=0;i<rows.length;i++){
        var v=Math.max(0,Math.min(100, rows[i][c]||0));
        pts.push((100*i/(rows.length-1)).toFixed(2)+","+(100-v).toFixed(2));
      }
      g.children[c].setAttribute("points", pts.join(" "));
    }
    var t=document.getElementById("coreTable");
    if(t){
      for(var c=0;c<nc;c++){
        var vals=rows.map(function(r){return r[c]||0;});
        var tr=t.rows[c+1]; if(!tr) continue;
        tr.cells[1].textContent=Math.round(vals[vals.length-1])+"%";
        tr.cells[2].textContent=Math.round(vals.reduce(function(a,b){return a+b;},0)/vals.length)+"%";
        tr.cells[3].textContent=Math.round(Math.max.apply(null,vals))+"%";
      }
    }
    var n=document.getElementById("cpuNow"); if(n&&d.cpu) n.textContent=d.cpu.pct+"%";
    var l=document.getElementById("load1"); if(l&&d.cpu) l.textContent=d.cpu.load[0].toFixed(2);
  }
  function poll(){ fetch("/health?fmt=json&_="+Date.now(),{cache:"no-store"})
    .then(function(r){return r.json();}).then(draw).catch(function(){}); }
  setInterval(poll, 4000);
  document.addEventListener("visibilitychange", function(){ if(!document.hidden) poll(); });
})();
</script>
{% endraw %}
</body>
</html>
"""

DESK_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#000000">
<title>Desk</title>
{#- An old phone propped up on the desk, screen always on. Box origin: it reads
    /remaining same-origin, and reads and drives the pomodoro through /focus, which the
    box keeps (a running focus block closes the gated sites everywhere). Chrome 80 is the floor, so no flex gap, no optional chaining. The screen
    is AMOLED and on all day, hence the black background and the slow pixel drift. -#}
<style>
  html,body{margin:0;height:100%;background:#000;color:#e9e4da;overflow:hidden;
    font-family:Roboto,"Segoe UI",Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased;
    -webkit-user-select:none;user-select:none;-webkit-tap-highlight-color:transparent}
  #wrap{position:absolute;top:0;left:0;right:0;bottom:0;display:flex;flex-direction:column;
    align-items:center;justify-content:center;transition:transform 2s ease,opacity 3s ease}
  #scene{width:100%;display:flex;justify-content:center}
  #scene canvas{display:block}
  #panel{display:flex;flex-direction:column;align-items:center;text-align:center;padding:12px 8px}
  #clock{font-size:15px;color:#8a8478;letter-spacing:.08em;font-variant-numeric:tabular-nums}
  #zones{margin-top:5px;white-space:nowrap;font-variant-numeric:tabular-nums;line-height:1.2}
  #zones .z{display:inline-block;margin:0 7px;text-align:center}
  #zones .zl{font-size:9px;font-weight:700;letter-spacing:.14em;color:#4f4a42}
  #zones .zt{font-size:13px;color:#6e695f;letter-spacing:.04em}
  #timer{margin:14px 0 18px;padding:6px 14px;cursor:pointer}
  #tphase{font-size:12px;font-weight:700;letter-spacing:.16em;text-transform:uppercase;color:#d9a35b}
  #tleft{font-size:76px;font-weight:300;line-height:1.05;font-variant-numeric:tabular-nums;color:#f3ede2}
  #tbar{height:3px;background:#1c1a17;border-radius:2px;overflow:hidden;margin-top:6px}
  #tbar i{display:block;height:100%;width:0;background:#d9a35b}
  #thint{font-size:11px;color:#5d584f;margin-top:8px}
  #timer.paused #tleft{color:#9b958a}
  #timer.brk #tphase{color:#6fc2b0} #timer.brk #tbar i{background:#6fc2b0}
  #timer.stale #tleft,#timer.stale #tphase{color:#4a463f} #timer.stale #thint{color:#e08a6a}
  #modes{margin:-8px 0 16px;white-space:nowrap}
  #modes span{display:inline-block;font-size:12px;color:#5d584f;padding:4px 7px;margin:0 2px;
    border:1px solid #23211d;border-radius:10px;cursor:pointer;font-variant-numeric:tabular-nums}
  #modes span.on{color:#e9e4da;border-color:#5d584f}
  #modes span.next{color:#d9a35b;border-style:dashed;border-color:#6b5434}
  #budget .k{font-size:11px;font-weight:700;letter-spacing:.16em;text-transform:uppercase;color:#5d584f}
  #bmain{font-size:22px;margin-top:3px;font-variant-numeric:tabular-nums}
  #bsub{font-size:12px;color:#8a8478;margin-top:3px;min-height:15px}
  #budget.out #bmain{color:#e08a6a}
  #budget.stale #bmain,#budget.stale #bsub{color:#4a463f}
  @media (orientation:landscape){
    #wrap{flex-direction:row}
    #scene{width:auto;flex:0 0 75%}
    #panel{flex:1 1 auto;min-width:0}
    #tleft{font-size:46px}
    #timer{margin:8px 0 12px;padding:4px 6px}
    #modes{margin:-4px 0 12px} #modes span{padding:3px 5px;margin:0 1px;font-size:11px}
    #zones{margin-top:3px} #zones .z{margin:0 4px} #zones .zt{font-size:12px}
  }
</style>
</head>
<body>
<div id="wrap">
  {% if scene_js %}<div id="scene"><canvas id="cd-scene-c"></canvas></div>{% endif %}
  <div id="panel">
    <div id="clock">&nbsp;</div>
    <div id="zones" aria-label="World clocks">
      <div class="z" data-tz="America/New_York"><div class="zl">NYC</div><div class="zt">&nbsp;</div></div><div class="z" data-tz="Europe/Amsterdam"><div class="zl">AMS</div><div class="zt">&nbsp;</div></div><div class="z" data-tz="Asia/Kolkata"><div class="zl">DEL</div><div class="zt">&nbsp;</div></div>
    </div>
    <div id="timer" class="paused" role="button" aria-label="Pomodoro timer: tap to start or pause, hold to reset">
      <div id="tphase">Focus</div>
      <div id="tleft">25:00</div>
      <div id="tbar"><i></i></div>
      <div id="thint">tap to start &middot; hold to reset</div>
    </div>
    <div id="modes" role="group" aria-label="Timer length">
      <span data-m="classic">25/5</span><span data-m="deep">50/10</span><span data-m="ultra">90/20</span>
    </div>
    <div id="budget" class="stale">
      <div class="k">Cooldown</div>
      <div id="bmain">&ndash;</div>
      <div id="bsub"></div>
    </div>
  </div>
</div>
{% if scene_js %}<script>{{ scene_js }}</script>{% endif %}
<script>var DESK_LABELS = {{ labels | tojson }}, DESK_NIGHT = {{ night | tojson }};</script>
{% raw %}<script>
(function(){
  "use strict";
  var wrap = document.getElementById("wrap");

  /* ---- the window: same look rules as the gate (Boston's light, this device's clock) ---- */
  var c = document.getElementById("cd-scene-c"), S = window.CooldownScene, scene = null;
  if (c && S) {
    scene = S.mount(c, {season: S.lookFor(new Date()).season, time: S.lookFor(new Date()).time,
      container: document.getElementById("scene"),
      maxHeight: function(){ return window.innerHeight * (window.innerWidth > window.innerHeight ? 0.96 : 0.56); }});
    setInterval(function(){ var n = S.lookFor(new Date()), o = scene.look();
      if (n.season !== o.season || n.time !== o.time) scene.setLook(n); }, 600000);
  }

  /* ---- clock ---- */
  var clockEl = document.getElementById("clock");
  function two(n){ return (n < 10 ? "0" : "") + n; }
  // World clocks under it. Formatters made once; any failure (an engine without a zone,
  // or without Intl) hides the row rather than break the page.
  var zonesEl = document.getElementById("zones"), zones = [];
  function noZones(){ zones = []; zonesEl.style.display = "none"; }
  try {
    var zc = zonesEl.getElementsByClassName("z");
    for (var zi = 0; zi < zc.length; zi++) zones.push({el: zc[zi].getElementsByClassName("zt")[0],
      f: new Intl.DateTimeFormat("en-GB", {timeZone: zc[zi].getAttribute("data-tz"),
        hour: "2-digit", minute: "2-digit", hourCycle: "h23"})});
  } catch (e) { noZones(); }
  function clock(){ var d = new Date(); clockEl.textContent = two(d.getHours()) + ":" + two(d.getMinutes());
    try { for (var i = 0; i < zones.length; i++) zones[i].el.textContent = zones[i].f.format(d); }
    catch (e) { noZones(); } }

  /* ---- pomodoro: the box keeps the block (GET/POST /focus), because a running focus
     block closes the gated sites on every device, not just this one. This page is a
     client: it polls every 5 s, ticks locally in between, and sends taps as actions. The
     box only ever sends seconds from now; the end time is computed on this clock. Lengths
     are the laptop timer's three (timer.html: Classic, Deep, Ultradian). ---- */
  var MODES = {classic: {focus: 25, brk: 5}, deep: {focus: 50, brk: 10}, ultra: {focus: 90, brk: 20}};
  var tEl = document.getElementById("timer"), leftEl = document.getElementById("tleft"),
      phaseEl = document.getElementById("tphase"), barEl = document.querySelector("#tbar i"),
      hintEl = document.getElementById("thint"), modesEl = document.getElementById("modes");
  // seq counts taps sent. A poll remembers it when it starts and drops its answer if a
  // tap went out since: that answer predates the tap and would undo it for up to 5 s.
  var st = null, at = 0, ok = false, inflight = false, seq = 0;

  var audio = null;
  function chime(){
    if (!audio) return;
    try {
      var t0 = audio.currentTime;
      [660, 880, 990].forEach(function(f, i){
        var o = audio.createOscillator(), g = audio.createGain(), t = t0 + i * 0.35;
        o.type = "sine"; o.frequency.value = f;
        g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(0.25, t + 0.03);
        g.gain.exponentialRampToValueAtTime(0.0001, t + 1.2);
        o.connect(g); g.connect(audio.destination); o.start(t); o.stop(t + 1.3);
      });
    } catch (e) {}
  }

  function leftMs(){ if (!st) return 25 * 60000;
    return Math.max(0, st.remaining * 1000 - (st.running ? Date.now() - at : 0)); }
  function running(){ return !!(st && st.running); }
  // A new state from the box. Chime when a phase this page was watching ran out (it was
  // running and nearly done), not when another device ended or reset it.
  function apply(v){
    if (st && st.running && v.phase !== st.phase && leftMs() < 15000) chime();
    st = v; at = Date.now(); ok = true; render();
  }
  function lost(){ ok = false; render(); }
  function pollFocus(){
    if (inflight) return; inflight = true;
    var mine = seq;
    fetch("/focus?fmt=json", {cache: "no-store", credentials: "same-origin"})
      .then(function(r){ if (!r.ok) throw r.status; return r.json(); })
      .then(function(v){ inflight = false; if (mine === seq) apply(v); })
      .catch(function(){ inflight = false; if (mine === seq) lost(); });
  }
  // Taps do nothing while the box is unreachable: a local timer would block nothing.
  function send(action, m){
    if (!ok) return;
    seq++;
    var body = new URLSearchParams(); body.append("action", action); if (m) body.append("m", m);
    fetch("/focus?fmt=json", {method: "POST", body: body, cache: "no-store", credentials: "same-origin"})
      .then(function(r){ if (!r.ok) throw r.status; return r.json(); })
      .then(apply)
      .catch(lost);
  }

  function fmt(ms){ var s = Math.max(0, Math.ceil(ms / 1000)); return two(Math.floor(s / 60)) + ":" + two(s % 60); }
  function render(){
    var left = leftMs(), run = running(), ph = st ? st.phase : "focus", total = st ? st.total * 1000 : 25 * 60000;
    // Reached zero between polls: ask the box now, which walks the phase on.
    if (run && left <= 0) pollFocus();
    leftEl.textContent = fmt(left);
    phaseEl.textContent = ph === "break" ? "Break" : "Focus";
    barEl.style.width = (100 * (1 - left / total)).toFixed(2) + "%";
    tEl.className = (run ? "" : "paused") + (ph === "break" ? " brk" : "") + (ok ? "" : " stale");
    if (!ok) hintEl.innerHTML = st ? "box unreachable" : "connecting&hellip;";
    else hintEl.innerHTML = run ? "tap to pause" : (left < total ? "tap to resume &middot; hold to reset" : "tap to start");
    document.title = run ? fmt(left) + " \\u00b7 Desk" : "Desk";
    var chips = modesEl.getElementsByTagName("span");
    for (var i = 0; i < chips.length; i++) { var m = chips[i].getAttribute("data-m");
      chips[i].className = st && m === st.mode ? "on" : (st && m === st.next ? "next" : ""); }
    if (ok && st && st.next && MODES[st.next]) hintEl.innerHTML = hintEl.innerHTML + " &middot; " + MODES[st.next].focus + "/" + MODES[st.next].brk + " next";
  }
  // The box decides: an untouched block switches now, anything else queues it.
  modesEl.addEventListener("pointerup", function(e){
    var m = e.target && e.target.getAttribute && e.target.getAttribute("data-m"); if (m && MODES[m]) send("pick", m); });
  function toggle(){
    if (!audio) { try { audio = new (window.AudioContext || window.webkitAudioContext)(); } catch (e) {} }
    if (audio && audio.state === "suspended") audio.resume();
    send(running() ? "pause" : "resume");
  }
  var holdT = 0, held = false;
  tEl.addEventListener("pointerdown", function(e){ held = false; e.preventDefault();
    holdT = setTimeout(function(){ held = true; send("reset"); }, 800); });
  tEl.addEventListener("pointerup", function(){ clearTimeout(holdT); if (!held) toggle(); });
  tEl.addEventListener("pointercancel", function(){ clearTimeout(holdT); });
  tEl.addEventListener("contextmenu", function(e){ e.preventDefault(); });

  // Chrome keeps its address bar unless the page asks for fullscreen, and only a tap may
  // ask -- and a touch only counts as asking when the finger lifts (pointerup, not
  // pointerdown). So the first tap anywhere hides it (again after each reload).
  document.addEventListener("pointerup", function(){
    var el = document.documentElement, fs = document.fullscreenElement || document.webkitFullscreenElement;
    var req = el.requestFullscreen || el.webkitRequestFullscreen;
    if (!fs && req) { try { var p = req.call(el); if (p && p.catch) p.catch(function(){}); } catch (e) {} }
  }, true);

  /* ---- budget: /remaining, same origin. All sites share the main pool, but caps differ
     per site, so show the number most sites have and name the exceptions. ---- */
  var bEl = document.getElementById("budget"), bMain = document.getElementById("bmain"),
      bSub = document.getElementById("bsub");
  function mins(sec){ return sec >= 60 ? Math.floor(sec / 60) + " min" : (sec > 0 ? "<1 min" : "0 min"); }
  function drawBudget(d){
    var groups = {}, cool = 0, k;
    for (k in d) { if (!d.hasOwnProperty(k)) continue;
      var m = mins(d[k].remaining); (groups[m] = groups[m] || []).push(k);
      cool = Math.max(cool, d[k].cooldown || 0); }
    var best = null;
    for (k in groups) if (!best || groups[k].length > groups[best].length) best = k;
    if (!best) return;
    bMain.textContent = best + " left";
    var extra = [];
    for (k in groups) if (k !== best) groups[k].forEach(function(s){ extra.push((DESK_LABELS[s] || s) + ": " + k); });
    bSub.textContent = cool > 0 ? "back in " + Math.ceil(cool / 60) + " min" : extra.join(" \\u00b7 ");
    bEl.className = best === "0 min" ? "out" : "";
  }
  function poll(){
    fetch("/remaining", {cache: "no-store", credentials: "same-origin"})
      .then(function(r){ if (!r.ok) throw r.status; return r.json(); })
      .then(drawBudget)
      .catch(function(){ bEl.className = "stale"; bSub.textContent = "box unreachable"; });
  }

  /* ---- living on a desk: drift a few pixels against burn-in, dim at night, reload twice
     a day so a deploy (or the other picture) arrives without anyone touching it ---- */
  function drift(){
    var dx = Math.round(Math.random() * 8 - 4), dy = Math.round(Math.random() * 8 - 4);
    wrap.style.transform = "translate(" + dx + "px," + dy + "px)";
  }

  /* ---- night: fully black from the curfew to the morning reset, on this device's clock.
     Black AMOLED pixels are switched off, so a black screen neither ages nor burns in --
     dimming alone still wore it 24 hours a day. A running timer keeps the screen up (you
     are clearly at the desk), and a tap shows it for a minute. ---- */
  var peekUntil = 0;
  function inNight(h){ var s = DESK_NIGHT[0], e = DESK_NIGHT[1];
    return s > e ? (h >= s || h < e) : (h >= s && h < e); }
  function night(){
    var dark = inNight(new Date().getHours()) && !running() && Date.now() > peekUntil;
    wrap.style.visibility = dark ? "hidden" : "visible";
    return dark;
  }
  // Capture phase, so a tap on the black screen only wakes it and starts nothing.
  document.addEventListener("pointerup", function(){
    if (night()) { peekUntil = Date.now() + 60000; night(); } }, true);
  var loadedAt = Date.now();
  function maybeReload(){ if (Date.now() - loadedAt > 12 * 3600000 && !running()) location.reload(); }

  clock(); render(); pollFocus(); poll(); drift(); night();
  setInterval(function(){ clock(); render(); night(); }, 500);
  setInterval(pollFocus, 5000);
  setInterval(poll, 30000);
  setInterval(function(){ drift(); maybeReload(); }, 180000);
  document.addEventListener("visibilitychange", function(){ if (!document.hidden) { pollFocus(); poll(); render(); } });
})();
</script>{% endraw %}
</body>
</html>
"""


@app.route('/desk')
def desk():
    """The desk display: the gate's window picture, a pomodoro timer and the budget left,
    for an old phone propped up next to the laptop. Box origin (addon.MOVED_TO_BOX), GET
    only, writes nothing itself: the page reads and drives the timer through /focus (the
    box's, since 2026-12-03) and reads the budget from /remaining."""
    return render_page(DESK_PAGE, scene_js=scene_js(),
                       labels={s: SITES[s]["label"] for s in SITES},
                       night=[NIGHT_START_HOUR, NIGHT_END_HOUR])


FOCUS_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <title>{% if f.running %}{{ left }} · {% endif %}Focus</title>
    {#- Box origin only (addon.MOVED_TO_BOX). The gate's "End this block" lands here, and
        it lets any device on the tailnet start a block without the desk. Every button is
        a same-origin form POST, which is what the cross-origin write refusal expects. -#}
    <style>
        :root{--bg:#0b0d10;--card:#14171d;--line:#232732;--fg:#f4f6f8;--muted:#8b93a0;
              --faint:#5f6773;--accent:#d9a35b;--brk:#6fc2b0}
        *{box-sizing:border-box}
        body{margin:0;background:var(--bg);color:var(--fg);
            font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
            -webkit-font-smoothing:antialiased;padding:28px 16px max(28px,env(safe-area-inset-bottom));
            display:flex;justify-content:center}
        .wrap{width:100%;max-width:420px}
        .card{background:var(--card);border:1px solid var(--line);border-radius:16px;
            padding:24px 18px;text-align:center}
        .kicker{font-size:11.5px;font-weight:700;letter-spacing:.15em;text-transform:uppercase;color:var(--accent)}
        .card.brk .kicker{color:var(--brk)}
        .big{font-size:64px;font-weight:300;line-height:1.1;margin:8px 0 4px;font-variant-numeric:tabular-nums}
        .card.stopped .big{color:var(--muted)}
        .sub{font-size:13px;color:var(--muted);line-height:1.5}
        form{margin:0}
        .acts{display:flex;flex-direction:column;gap:10px;margin-top:20px}
        .row{display:flex;gap:8px}
        .row form{flex:1}
        button{width:100%;padding:14px;font-size:15px;font-weight:600;border-radius:12px;cursor:pointer;
            border:1px solid var(--line);background:transparent;color:var(--fg);
            -webkit-tap-highlight-color:transparent}
        button.main{background:var(--fg);color:var(--bg);border-color:var(--fg)}
        button.quiet{color:var(--muted)}
        .lbl{font-size:11.5px;color:var(--faint);margin:18px 0 8px;letter-spacing:.04em}
        .back{display:block;text-align:center;margin-top:22px;padding:11px;border:1px solid var(--line);
            border-radius:11px;color:var(--fg);font-size:13.5px;font-weight:600;text-decoration:none}
    </style>
</head>
<body>
<div class="wrap">
  <div class="card{% if f.phase == 'break' %} brk{% endif %}{% if not f.running %} stopped{% endif %}">
    <div class="kicker">{% if f.phase == 'break' %}Break{% elif started %}Focus{% else %}No block running{% endif %}{% if not f.running and (started or f.phase == 'break') %} · paused{% endif %}</div>
    <div class="big" id="left" data-secs="{{ f.remaining | round(0, 'ceil') | int }}" data-run="{{ 1 if f.running else 0 }}">{{ left }}</div>
    <div class="sub">{{ modes[f.mode] }}{% if f.next %} &middot; {{ modes[f.next] }} next{% endif %}
      {%- if f.phase == 'focus' and f.running %}<br>Every gated site except Music is closed until this ends.{% endif %}</div>

    <div class="acts">
      {% if started %}
      <form method="post" action="/focus{{ qs }}"><input type="hidden" name="action" value="end">
        <button class="main" type="submit">End this block</button></form>
      {% endif %}
      {% if f.running %}
      <form method="post" action="/focus{{ qs }}"><input type="hidden" name="action" value="pause">
        <button class="quiet" type="submit">Pause</button></form>
      {% elif started or f.phase == 'break' %}
      <form method="post" action="/focus{{ qs }}"><input type="hidden" name="action" value="resume">
        <button class="quiet" type="submit">Resume</button></form>
      {% endif %}
      {% if f.phase == 'break' %}
      <form method="post" action="/focus{{ qs }}"><input type="hidden" name="action" value="end">
        <button class="quiet" type="submit">End the break</button></form>
      {% endif %}
    </div>

    {% if not started %}
    <div class="lbl">Start a block</div>
    <div class="row">
      {% for m, label in modes.items() %}
      <form method="post" action="/focus{{ qs }}"><input type="hidden" name="action" value="start">
        <input type="hidden" name="m" value="{{ m }}"><button type="submit"{% if m == f.mode and f.phase == 'focus' %} class="main"{% endif %}>{{ label }}</button></form>
      {% endfor %}
    </div>
    {% endif %}
  </div>
  {% if back_url %}<a class="back" href="{{ back_url }}">&larr; Back to {{ back_label }}</a>{% endif %}
</div>
<script>
(function(){
  /* Seconds from the box (rounded up), anchored to this device's clock on load. Reload
     once the deadline has passed by a margin, so the box has walked the phase on by
     then and a fraction of a second left cannot reload in a loop; and on coming back to
     the tab (another device may have ended the block). */
  var el = document.getElementById("left"), secs = parseInt(el.getAttribute("data-secs"), 10);
  function two(n){ return (n < 10 ? "0" : "") + n; }
  if (el.getAttribute("data-run") === "1") {
    var deadline = Date.now() + secs * 1000;
    setInterval(function(){
      var s = Math.round((deadline - Date.now()) / 1000);
      if (s <= -1) { location.reload(); return; }
      s = Math.max(0, s);
      el.textContent = two(Math.floor(s / 60)) + ":" + two(s % 60);
    }, 1000);
  }
  var hiddenAt = 0;
  document.addEventListener("visibilitychange", function(){
    if (document.hidden) hiddenAt = Date.now();
    else if (hiddenAt && Date.now() - hiddenAt > 3000) location.reload();
  });
})();
</script>
</body>
</html>
"""


def _mmss(secs):
    s = max(0, int(math.ceil(secs)))
    return f"{s // 60:02d}:{s % 60:02d}"


@app.route('/focus')
def focus_page():
    """The focus block, on the box: its state, Start 25/5 · 50/10 · 90/20 and End this
    block. Box origin (addon.MOVED_TO_BOX). ?fmt=json is what the desk polls. GET walks
    the phases forward like any reader of the block, and changes nothing else."""
    now = time.time()
    st = focus_state(now)
    v = focus_view(st, now)
    if request.args.get("fmt") == "json":
        return jsonify(v)
    started = bool(st and st["phase"] == "focus" and st["started_at"] is not None)
    return render_page(FOCUS_PAGE, f=v, started=started, left=_mmss(v["remaining"]),
                       modes={m: f"{a}/{b}" for m, (a, b) in FOCUS_MODES.items()})


@app.route('/focus', methods=['POST'])
def focus_post():
    """Drive the block: action = start|pause|resume|reset|pick|end, and m for start/pick.
    POST-only, which enrols it in the cross-origin write refusal (F25); a separate rule
    from the GET above, so the gate's plain cross-site link to the page still opens it.
    An unknown action or mode is a 400, never a default."""
    action = request.form.get("action", "")
    m = request.form.get("m", "")
    if action not in FOCUS_ACTIONS:
        return ("unknown action", 400, {"Content-Type": "text/plain; charset=utf-8"})
    if (action in ("start", "pick") or m) and m not in FOCUS_MODES:
        return ("unknown mode", 400, {"Content-Type": "text/plain; charset=utf-8"})
    now = time.time()
    st = focus_act(action, m or None, now)
    if request.args.get("fmt") == "json":
        return jsonify(focus_view(st, now))
    return redirect("/focus" + back_to_gate()["qs"], code=303)


@app.route('/cpu')
def cpu_detail():
    d = collect_health()
    hist = d["cpu"].get("hist", [])
    return render_page(CPU_PAGE, d=d,
        cpu_lines=_cpu_lines(hist, w=100, h=100),
        cpu_rows=_cpu_stat_rows(hist),
        cpu_colors=CPU_LINE_COLORS,
        window_min=max(1, round(CPU_HIST_LEN * 4 / 60)))

@app.route('/')
def index():
    """The dashboard's front door. Since the monitoring pages moved to the box's own
    origin, "http://<box>:5000" is an address people actually type — and it used to 404."""
    return redirect('/stats')

def witness_line(now):
    """"Google (not gated): N min today, M this week", or "" when there is nothing to say.

    Read-only, from addon.py's witness_hour:{day}:{hh}:google:{client} seconds -- a
    stopwatch on www.google.com that is never charged to the budget (PLAN.md, "Google
    witness"). Hidden when empty so a box without the witness shows nothing at all.
    "This week" is today and the six days before it. The keys are built, not scanned
    (a SCAN walks the whole keyspace, and /stats has a round-trip ceiling): clients come
    from client_last_seen, which addon.note_client keys the same way the witness does.
    """
    clients = sorted(_try(lambda: r.hkeys("client_last_seen"), []) or [])
    if not clients:
        return ""
    sfx = [f"{h:02d}:google:{c}" for h in range(24) for c in clients]
    vals = _mget_floats(_day_keys("witness_hour", 7, now, sfx))     # oldest day first
    secs = [sum(vals[i * len(sfx):(i + 1) * len(sfx)]) for i in range(7)]
    if not any(secs):
        return ""
    return f"Google (not gated): {int(secs[-1] // 60)} min today, {int(sum(secs) // 60)} this week"

@app.route('/stats')
def stats():
    now = time.time()
    # Derived from SITES, not a second hand-maintained list. The old fixed list omitted
    # "news", so every minute of news reading was charged to the shared bucket — draining
    # it and triggering cooldowns — while the dashboard showed nothing. The headline
    # number was wrong by however much news you read, which for a tool whose whole job is
    # making usage visible is the worst place to be wrong. Add a site to SITES and it
    # appears here automatically.
    order = list(SITES)
    series = [{"key": s, "label": SITES[s]["label"], "color": series_color(i)}
              for i, s in enumerate(order)]

    # Last 14 local days, oldest first.
    vals = _mget_floats(_day_keys("usage", 14, now, order))
    days = []
    totals = []
    for i in range(13, -1, -1):
        t = local_acct(now - i * 86400)
        key_day = time.strftime("%Y-%m-%d", t)
        row = vals[(13 - i) * len(order):(14 - i) * len(order)]
        secs = dict(zip(order, row))
        total = sum(secs.values())
        totals.append(total)
        days.append({
            "label": time.strftime("%-d", t) if i % 2 == 0 else "",
            "label_full": time.strftime("%a %b %-d", t),
            "secs": secs, "total": total,
        })

    # Scale segments against the biggest day (leave 0-height segments out entirely).
    max_total = max(totals) or 1
    for d in days:
        d["pcts"], d["mins"] = {}, {}
        for s in order:
            pct = d["secs"][s] / max_total * 100
            d["pcts"][s] = round(pct, 1) if pct >= 1 else 0
            d["mins"][s] = int(d["secs"][s] // 60)
        d["total_min"] = int(d["total"] // 60)

    today_min = days[-1]["total_min"]
    this7 = sum(totals[7:]) / 7
    prior7 = sum(totals[:7]) / 7
    week_avg = int(this7 // 60)
    if prior7 <= 0:
        trend, trend_cls = "—", ""
    else:
        pct = (this7 - prior7) / prior7 * 100
        if pct <= -1:   trend, trend_cls = f"▾{abs(int(pct))}%", "down"   # less = good
        elif pct >= 1:  trend, trend_cls = f"▴{int(pct)}%", "up"
        else:           trend, trend_cls = "flat", ""

    # Cooldown clustering: does a fresh cooldown tend to start soon after the last
    # one ended? That "rapid repeat" (within RAPID_REPEAT_WINDOW) is the binge
    # signal the escalating-cooldown idea targets — high daily *totals* don't imply
    # it. Gather the last 7 days of "<epoch> <site>" events, ordered.
    cd_events = []
    for entries in _mlrange(_day_keys("cooldown_events", 7, now)):
        for raw in entries:
            try:
                cd_events.append(float(raw.split()[0]))
            except (ValueError, IndexError):
                continue
    cd_events.sort()
    week_rapid = sum(1 for a, b in zip(cd_events, cd_events[1:])
                     if b - a <= RAPID_REPEAT_WINDOW)

    today_key = time.strftime("%Y-%m-%d", local_acct(now))

    today_ts = sorted(t for t in cd_events
                      if time.strftime("%Y-%m-%d", local_acct(t)) == today_key)
    cd_today_times = [time.strftime("%-I:%M%p", local_policy(t)).lower() for t in today_ts]
    cd_today_rapid = sum(1 for a, b in zip(today_ts, today_ts[1:])
                         if b - a <= RAPID_REPEAT_WINDOW)
    cd = {
        "today_n": len(today_ts), "today_times": cd_today_times,
        "today_rapid": cd_today_rapid,
        "week_n": len(cd_events), "week_rapid": week_rapid,
        "hours": RAPID_REPEAT_WINDOW // 3600,
    }

    # Liveness: if nothing has been charged for days, either it's a clean streak or
    # the heartbeat pipeline silently broke (the system fails open — this is the alarm).
    last = r.get("last_charge")
    stale = False
    if not last:
        live_line = "No usage recorded yet."
    else:
        age = now - float(last)
        if age < 3600:        ago = f"{int(age // 60)}m ago"
        elif age < 86400:     ago = f"{int(age // 3600)}h ago"
        else:                 ago = f"{int(age // 86400)}d ago"
        if age > 3 * 86400:
            stale = True
            live_line = f"Nothing charged in {int(age // 86400)} days — clean streak, or a broken heartbeat?"
        else:
            live_line = f"Heartbeat alive — last charged {ago}."

    why = reflection_summary()
    worth = worth_summary()
    return render_page(STATS_PAGE, why=why, worth=worth, series=series,
        days=days, today_min=today_min, week_avg=week_avg,
        trend=trend, trend_cls=trend_cls, live_line=live_line, stale=stale, cd=cd,
        google_line=witness_line(now))

def reset_day(now=None):
    """Which day's reset the current moment belongs to. Before NIGHT_END_HOUR you are
    still inside yesterday's day, so the reset that matters is yesterday's."""
    now = now if now is not None else time.time()
    lt = local_acct(now)
    if lt.tm_hour < NIGHT_END_HOUR:
        return time.strftime("%Y-%m-%d", local_acct(now - 86400))
    return time.strftime("%Y-%m-%d", lt)

def catch_up_reset(now=None):
    """Run the daily reset if the scheduled one was missed.

    The cron job only fires if the process is running at 07:00 — so a box that was off,
    or restarting, silently skipped a day. That mattered most for `night_spent`, which
    nothing else clears: a missed reset meant no night buffer that night. Called at
    startup; idempotent, because it is keyed on which reset-day was last completed.
    """
    if r.get("last_reset") != reset_day(now):
        print("[RESET] catching up a missed daily reset")
        daily_reset(now)
        return True
    return False

def daily_reset(now=None):
    pools = set()
    for site in SITES:
        token = r.get(f"active_token:{site}")
        if token:
            r.delete(f"session:{token}")
        r.delete(f"active_token:{site}")
        pools.add(pool(site))
    for p in pools:                    # clear shared pools once (covers grouped sites)
        r.delete(f"spent:{p}")
        r.delete(f"night_spent:{p}")
        r.delete(f"cooldown:{p}")
        r.delete(f"cooldown_secs:{p}")
        r.delete(f"last_heartbeat:{p}")
        r.delete(f"refilled_through:{p}")
    # The books follow you here, and only here.
    #
    # The curfew moved to your new zone as soon as it was adopted, but the accounting day
    # could not: reset_day() keys off the local hour, so changing it mid-day makes
    # last_reset disagree with the present, and catch_up_reset() answers a disagreement by
    # deleting spent:{pool}. Flying west would have handed out a fresh budget on landing
    # and a second one at 07:00 local. Moving it HERE, at the end of a reset that has just
    # happened, is the one moment where a new day boundary costs nothing -- the counters
    # are already zero. last_reset is then stamped in the NEW zone, so the very next
    # catch_up_reset() agrees with it and nothing fires twice.
    if accounting_tz() != policy_tz():
        prev = accounting_tz()
        r.set("tz_accounting", policy_tz())
        _tz_bust()
        print(f"[TZ] accounting zone {prev or 'box clock'} -> {policy_tz()}", flush=True)
    r.set("last_reset", reset_day(now))
    print("[RESET] Daily budget reset complete")
    _try(lambda: announce_wrapped(now))   # a no-op on all but one morning a year

def sample_history():
    """Fill the CPU and temperature history on a fixed cadence.

    This used to happen inside collect_health(), which meant samples were only taken
    while someone had /health open. Arrive at the page after any gap and the chart began
    from nothing -- the "last 4 minutes" were never recorded, because nobody was
    watching. A monitor that only monitors while observed is not a monitor.

    It also makes the readings honest. _cpu_stats() measures between its own calls, so
    the percentage used to cover "however long since the last HTTP request" -- a
    different window every time. Now it is a steady 4 seconds.
    """
    agg, per_core = _try(_cpu_stats, (0.0, []))
    if per_core:
        _CPU_HIST.append(list(per_core))
        _CPU_LATEST["agg"] = agg
    t = _try(_temp_c)
    if t is not None:
        _TEMP_HIST.append(t)


# How often the TRAFFIC_ACCT byte counters are read. This is the one sampler whose cadence
# has a cost beyond CPU: each read is a `sudo` fork, and every fork is ~3 journal lines. At
# 4s that is 900 reads an hour; the per-request version it replaced measured 3,620. Raise
# this number if the journal needs more headroom — the feed is a background animation and
# degrades gracefully. sample_acct() itself is registered further down, next to the counter
# read it depends on.
ACCT_SAMPLE_SECS = 4

scheduler = BackgroundScheduler()
# 4s to match what the page polls at, so the chart's x-axis maths stays correct.
scheduler.add_job(sample_history, 'interval', seconds=4, max_instances=1,
                  coalesce=True, next_run_time=datetime.now())
# Reset at the curfew's end (7am), not midnight — a "fresh day" of budget starts when
# you wake, and this avoids handing out fresh budget in the middle of the night window.
scheduler.add_job(daily_reset, 'cron', hour=NIGHT_END_HOUR, minute=0)
scheduler.start()

# ---------------------------------------------------------------------------
# Pi health monitor: read live system metrics straight off /proc, /sys and a
# couple of quick shell-outs, and draw a line-art board whose ethernet port /
# SoC / power connector reflect real state. Every reader is wrapped in _try so
# a missing file on a non-Pi host degrades to a dash instead of a 500.
# ---------------------------------------------------------------------------

_TEMP_HIST = deque(maxlen=90)   # recent CPU temps for the sparkline (~6 min at 4s polls)
# ~4 minutes at the 4s poll. 180 samples fit the buffer but not the eye: across a
# 100-unit viewBox that put a point every 0.55 units and the lines read as noise.
# The card draws the last 30 (~2 min) — far enough below the page's window that the
# two are visibly different views, not the same picture at two sizes.
CPU_HIST_LEN = 60
CPU_CARD_SAMPLES = 30
_CPU_HIST = deque(maxlen=CPU_HIST_LEN)   # per-core CPU%, one list per sample
_CPU_LATEST = {"agg": 0.0}               # most recent aggregate %, for the headline number

# Per-core line colours. Retro/outrun on purpose — the page is near-black with a hex
# matrix behind it, so saturated pink/cyan/purple/amber belongs here in a way it wouldn't
# on white. Straight neon (#ff6ec7, #00f0ff) is far too light to read on this surface, so
# these are the same hues darkened into the legible band.
#
# Validated as a set against the card surface: lightness, chroma, contrast and
# normal-vision separation all pass. Cyan vs pink sits at 6.4 ΔE under deuteranopia,
# which is the floor band — legal ONLY with a second, non-colour cue. That is why the
# legend shows each core's live percentage next to its swatch rather than relying on
# the colour alone. Do not drop those numbers.
CPU_LINE_COLORS = ["#d9548f", "#0fa8b8", "#8f57d4", "#c08420"]
# Four is enough for the Pi. On a machine with more cores the colours repeat, and that is
# fine HERE though it is forbidden for the site chart: cores are interchangeable. Nobody
# reads "core 6 is busy" — you read the level, the spread and the trend. Colour is not
# carrying identity, so a repeat asserts nothing false. For SERIES_COLORS it would.
_NET_PREV = {}                  # iface -> (monotonic_t, rx_bytes, tx_bytes) for throughput
_CPU_PREV = {}                  # {"v": /proc/stat snapshot} — CPU% is measured between calls
_HEALTH_CACHE = {}              # {"t": monotonic, "d": payload} — collapses concurrent pollers
_FEED_PREV = {}                 # {"v": (monotonic_t, enc_bytes, unenc_bytes)} — sample_acct's baseline
_ACCT_RATE = {"enc": 0, "unenc": 0}   # bytes/sec, written by the scheduler; /feed only reads it

def _persistent_token(key):
    tok = r.get(key)
    if not tok:
        tok = secrets.token_urlsafe(24)
        r.set(key, tok)
    return tok

def ui_token():
    """A secret the monitoring pages embed so their own polling can be told apart from a
    script on a gated site. Any page on reddit.com can call /budget/* same-origin, and
    Sec-Fetch headers can't distinguish our gate page from Reddit's own — but a foreign
    script can't read this token, because the pages carrying it can only be fetched by a
    real navigation (enforced in addon.py). Persisted so it survives a restart."""
    return _persistent_token("ui_token")

def feed_token():
    """The GATE page's token — and deliberately NOT ui_token.

    The gate renders in place of a gated site, so any script on that site can
    `fetch('/budget')` and read every byte of it, including this. That is unavoidable
    while the gate shares the site's origin, so the gate must not carry a secret worth
    stealing: this one unlocks /feed alone (two aggregate bytes-per-second numbers) and
    gives no access to /devices, /health, /stats or /remaining.
    """
    return _persistent_token("feed_token")

def back_to_gate():
    """Where "back" goes from a dashboard page.

    The dashboard lives on the box's own origin now, so it cannot know which site you
    were looking at when you tapped through — different origin, no referrer worth
    trusting. So the gate says: its links carry ?from=<site>, and that turns into a link
    back to that site, which re-renders the gate if you are still gated.

    `qs` is threaded through the links *between* dashboard pages so the trail survives
    stats -> health -> devices and you can still get out at the end.
    """
    site = _try(lambda: request.args.get("from", ""), "")
    if site not in SITES:
        return {"back_url": "", "back_label": "", "qs": ""}
    # The host the gate saw you on (?at=), so a Vimeo user goes back to vimeo.com and not
    # to the entry's historical home. Validated as a plain hostname on THIS site; anything
    # else is dropped and the home stands, so it cannot be bent into an open redirect.
    at = _try(lambda: _validated_host(site, request.args.get("at", "")), "")
    return {"back_url": f"https://{at}/" if at else SITES[site]["home"],
            "back_label": SITES[site]["label"],
            "qs": f"?from={site}" + (f"&at={at}" if at else "")}

@app.context_processor
def _inject_theme():
    """?theme=<name> previews one, ?theme=off forces the standard look."""
    q = _try(lambda: request.args.get("theme"), None)
    name, th = (None, None) if q == "off" else active_theme(override=q)

    # The personal themes carry no decoration ON THE GATED ORIGIN, for the same reason
    # they carry no label and no emoji: /budget is served on the gated site's own origin,
    # so any script running there can fetch it. A cake emoji would hand that script the
    # date once a year -- and a decoration nothing else has is the same disclosure in a
    # louder form, since unique markup identifies the theme more reliably than one glyph.
    #
    # The dashboard is a different matter. It lives on the box's own origin, cross-origin
    # from every gated site, which is the control F9 established for reads. Nothing on
    # Reddit can see it, so birthday and anniversary get their artwork there.
    show_deco = not (name in PERSONAL_THEMES
                     and _try(lambda: request.path, "") == "/budget")
    return {"theme_css": theme_css(th, with_deco=show_deco),
            "theme_deco": Markup(th.get("deco_html", "")) if (th and show_deco) else Markup(""),
            "theme_label": th["label"] if th else "",
            "theme_emoji": th["emoji"] if th else "",
            "theme_bg": th["vars"]["bg"] if th else "#070b0e",
            "theme_name": name or ""}

@app.context_processor
def _inject_back():
    return back_to_gate()

@app.context_processor
def _inject_ui_token():
    # `mon` is the dashboard's absolute base URL. It is empty when the box has no
    # tailnet address, and the gate then hides the links rather than offering a dead one.
    return {"ui_tok": _try(ui_token, ""), "feed_tok": _try(feed_token, ""),
            "mon": _try(monitor_origin, "")}

# Swallowed exceptions, counted. Two of the twenty security findings were silent
# fail-open in the enforcement path, and they were hard to find precisely because this
# codebase had no way to say "something broke": _try() ate everything, the injected
# heartbeat eats its own fetch errors, and print() was the only logging. This does not
# change the failure behaviour — a missing /proc file on a non-Pi host should still
# degrade to a dash — it just stops the failure being invisible.
_ERRORS = Counter()          # "where:ExcType" -> count, since boot
_LAST_ERROR = {}             # {"what": str, "when": epoch}

def _note_error(exc):
    tb = traceback.extract_tb(exc.__traceback__)
    where = tb[-1].name if tb else "?"
    _ERRORS[f"{where}:{type(exc).__name__}"] += 1
    _LAST_ERROR.update(what=f"{where}: {type(exc).__name__}: {exc}"[:180], when=time.time())

# ---------------------------------------------------------------------------
# Batched reads.
#
# Every history page walks a range of days and reads one key per day per site. Done one
# at a time that is a network round-trip each: /wrapped issued 2,924 of them for a single
# render, and a profile showed two thirds of the page's time was socket wait rather than
# any computation. Nothing about that is fixed by faster code — the fix is asking for
# many keys at once.
#
# MGET for plain keys, a non-transactional pipeline for LRANGE (which has no multi-key
# form). Chunked, so a year of keys doesn't become one enormous command. Both degrade to
# empty rather than raising: a dashboard is not worth a 500.
# ---------------------------------------------------------------------------
BATCH = 512

def _mget(keys):
    out = []
    for i in range(0, len(keys), BATCH):
        chunk = keys[i:i + BATCH]
        vals = _try(lambda c=chunk: r.mget(c))
        out.extend(vals if vals is not None else [None] * len(chunk))
    return out

def _mget_floats(keys):
    return [float(v or 0) for v in _mget(keys)]

def _mlrange(keys):
    out = []
    for i in range(0, len(keys), BATCH):
        chunk = keys[i:i + BATCH]
        def run(c=chunk):
            pipe = r.pipeline(transaction=False)
            for k in c:
                pipe.lrange(k, 0, -1)
            return pipe.execute()
        vals = _try(run)
        out.extend(vals if vals is not None else [[] for _ in chunk])
    return out

def _day_keys(prefix, days, now, suffixes=None):
    """['usage:2026-08-04:reddit', ...] for `days` days back, newest last."""
    out = []
    for i in range(days - 1, -1, -1):
        d = time.strftime("%Y-%m-%d", local_acct(now - i * 86400))
        if suffixes is None:
            out.append(f"{prefix}:{d}")
        else:
            out.extend(f"{prefix}:{d}:{sfx}" for sfx in suffixes)
    return out

def _try(fn, default=None):
    try:
        return fn()
    except Exception as exc:
        _note_error(exc)
        return default

def enforcement_status():
    """Is time actually being charged? The dashboard's honest answer.

    /stats has long carried a "last charged N ago" line, but it reads as a clean streak
    just as easily as a broken pipeline, and you only see it if you go looking. This is
    the same two clocks addon.py compares — pages loading during a live session vs. time
    actually being charged — reported as a state you can act on.
    """
    now = time.time()
    nav = _try(lambda: r.get("last_active_nav"))
    charge = _try(lambda: r.get("last_charge"))
    nav_ago = int(now - float(nav)) if nav else None
    charge_ago = int(now - float(charge)) if charge else None
    browsing = nav_ago is not None and nav_ago <= 5 * 60
    # Same comparison addon.py makes, so the banner and this card cannot disagree: the
    # passive meter's minutes against the heartbeat's over the same recent hours.
    hb, sh = _try(lambda: _meter_totals(now), (0.0, 0.0))
    judged = sh >= ENFORCEMENT_MIN_PASSIVE
    dead = judged and hb < sh * ENFORCEMENT_RATIO
    return {"ok": not dead, "browsing": browsing,
            "nav_ago": nav_ago, "charge_ago": charge_ago,
            "hb_min": round(hb / 60, 1), "passive_min": round(sh / 60, 1),
            "judged": judged}

ENFORCEMENT_WINDOW_HOURS = 2
ENFORCEMENT_MIN_PASSIVE  = 5 * 60
ENFORCEMENT_RATIO        = 0.4


def _meter_totals(now, hours=ENFORCEMENT_WINDOW_HOURS):
    """Heartbeat vs passive seconds over the last `hours` clock hours.

    Deliberately duplicated from addon.py rather than shared: these are two processes
    that must agree on a judgement, and the tests assert they reach the same verdict on
    the same data. An import across the proxy/app boundary would be the tighter coupling.
    """
    keys_h, keys_s = [], []
    for i in range(hours):
        t = local_acct(now - i * 3600)
        day, hour = time.strftime("%Y-%m-%d", t), time.strftime("%H", t)
        for site in SITES:
            keys_h.append(f"usage_hour:{day}:{hour}:{site}")
            keys_s.append(f"shadow_hour:{day}:{hour}:{site}")
    return (sum(_mget_floats(keys_h)), sum(_mget_floats(keys_s)))


def error_summary():
    """Counts for /health. `proxy` comes from addon.py, which has its own swallowed
    exceptions on the other side of the loopback call and is otherwise unobservable."""
    # ONE round-trip for all three keys. Reading them separately cost /health three extra
    # Redis calls per load and tripped test_history_pages_do_not_read_one_key_per_day at
    # 18 against a limit of 15 -- a dashboard that polls itself turns per-load round-trips
    # into steady background load, which is what that limit is for.
    proxy, base, raw, base_known = 0, 0, "", False
    try:
        vals = r.mget("proxy_errors", "proxy_errors_base", "proxy_last_error")
        proxy = int(vals[0] or 0)
        base_known = vals[1] is not None
        base = int(vals[1] or 0)
        raw = vals[2] or ""
    except Exception:
        pass                                  # never let the error reporter raise

    # The proxy's LAST error, not just how many. addon.py has been writing
    # proxy_last_error -- where it happened, the exception type, the message -- since
    # _note_error was added, and nothing ever read it. So /health showed "5 in the proxy"
    # with no way to learn what they were without SSHing in, which is the specific thing
    # this page exists to avoid.
    proxy_last, proxy_last_ago = "", None
    if raw:
        try:
            ts, _, rest = raw.partition(" ")
            # "where: ExceptionType", not the message body. The full text is a wrapped
            # urllib error whose useful half is the first 30 characters; truncating it at
            # 90 produced "...port=5000): Max retr" -- a cut-off URL that answers nothing.
            # Where it happened and what kind of failure it was is the part you act on;
            # the message is one journalctl away and the row says so.
            bits = rest.split(": ")
            proxy_last = (f"{bits[0]}: {bits[1]}" if len(bits) > 1 else rest)[:70]
            proxy_last_ago = max(0, int(time.time() - float(ts)))
        except Exception:
            proxy_last = raw[:90]

    return {"total": sum(_ERRORS.values()), "proxy": proxy,
            # Since THIS proxy started, which is the number that can be acted on; the
            # lifetime total stays alongside as the context for "is this new".
            "proxy_since_start": max(0, proxy - base),
            "proxy_base_known": base_known,
            "proxy_last": proxy_last, "proxy_last_ago": proxy_last_ago,
            "top": [{"what": k, "n": n} for k, n in _ERRORS.most_common(3)],
            "last": _LAST_ERROR.get("what", ""),
            "last_ago": int(time.time() - _LAST_ERROR["when"]) if _LAST_ERROR else None}

def _first_line(path):
    with open(path) as f:
        return f.readline().strip()

def _cpu_snap():
    cpu = {}
    with open("/proc/stat") as f:
        for line in f:
            if not line.startswith("cpu"):
                break
            p = line.split()
            v = list(map(int, p[1:]))
            cpu[p[0]] = (v[3] + v[4], sum(v))   # idle+iowait, total
    return cpu

def _cpu_stats():
    """Aggregate + per-core busy %, measured BETWEEN calls rather than by sleeping.

    This used to sleep 0.2s to take its own delta, which held one of waitress's few
    worker threads for the whole request — a handful of concurrent /health hits could
    starve the pool and stall the gate (and silently stop heartbeat charging). Now we
    diff against the previous snapshot, so a request never blocks; the poller's ~4s
    cadence also gives a steadier reading than a 0.2s window. First call reads 0.
    """
    a, b = _CPU_PREV.get("v"), _cpu_snap()
    _CPU_PREV["v"] = b
    def pct(name):
        if not a:
            return 0.0
        i1, t1 = a.get(name, (0, 0))
        i2, t2 = b.get(name, (0, 0))
        dt = t2 - t1
        return round(max(0.0, min(100.0, 100.0 * (1 - (i2 - i1) / dt))), 1) if dt > 0 else 0.0
    cores = sorted((k for k in b if k != "cpu" and k.startswith("cpu")),
                   key=lambda k: int(k[3:]))
    return pct("cpu"), [pct(c) for c in cores]

def _loadavg():
    return [float(x) for x in _first_line("/proc/loadavg").split()[:3]]

def _temp_c():
    return round(int(_first_line("/sys/class/thermal/thermal_zone0/temp")) / 1000.0, 1)

def _mem():
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, _, rest = line.partition(":")
            info[k] = int(rest.strip().split()[0])   # kB
    total = info["MemTotal"]
    used = total - info.get("MemAvailable", info.get("MemFree", 0))
    return {"used_mb": round(used / 1024), "total_mb": round(total / 1024),
            "pct": round(100 * used / total, 1)}

def _disk(path="/"):
    """Disk use, matching what `df` reports.

    The old version computed used as total - f_bavail, which counts the ~5% of blocks
    reserved for root as if you had filled them: it showed 6.4 GB used of 30.9 GB when
    df said 4.7 GB of 29 GB. Alarming and wrong. f_bavail is what is available to YOU,
    f_bfree is what is actually free — so used is total - f_bfree, and the percentage is
    against used + available, not against the raw total. Same convention as df, so the
    dashboard and the terminal agree.
    """
    st = os.statvfs(path)
    total = st.f_blocks * st.f_frsize
    used = total - st.f_bfree * st.f_frsize
    avail = st.f_bavail * st.f_frsize
    return {"used_gb": round(used / 1e9, 1), "total_gb": round(total / 1e9, 1),
            "avail_gb": round(avail / 1e9, 1),
            "pct": round(100 * used / (used + avail)) if used + avail else 0}

def _uptime():
    secs = float(_first_line("/proc/uptime").split()[0])
    d, h, m = int(secs // 86400), int(secs % 86400 // 3600), int(secs % 3600 // 60)
    return f"{d}d {h}h {m}m" if d else (f"{h}h {m}m" if h else f"{m}m")

def _iface_speed(base):
    """Link speed in Mbit, or None if the interface doesn't have one.

    Reading `speed` on a wireless or virtual interface legitimately fails with EINVAL,
    and tunnels report -1. That is "not applicable", not a fault — so it is caught here
    rather than by _try(), which would count it. A monitoring line that permanently reads
    "1 handled error" for a healthy box is worse than no line at all: it teaches you to
    ignore the number, which is the one thing it must never do.
    """
    try:
        v = int(_first_line(f"{base}/speed"))
    except (OSError, ValueError):
        return None
    return v if v >= 0 else None

def _iface(name):
    base = f"/sys/class/net/{name}"
    if not os.path.exists(base):
        return None
    state = _try(lambda: _first_line(f"{base}/operstate"), "unknown")
    speed = _iface_speed(base)
    # Real NICs report up/down honestly; tunnels (tailscale/wg) sit at "unknown"
    # while perfectly up, so treat anything but an explicit "down" as connected.
    up = state != "down" if name.startswith(("tailscale", "wg", "tun")) else state == "up"
    # Throughput: bytes/sec since the previous read (kept in _NET_PREV per interface).
    rx = _try(lambda: int(_first_line(f"{base}/statistics/rx_bytes")))
    tx = _try(lambda: int(_first_line(f"{base}/statistics/tx_bytes")))
    rx_bps = tx_bps = None
    if rx is not None and tx is not None:
        now = time.monotonic()
        prev = _NET_PREV.get(name)
        if prev and now - prev[0] >= 0.5:   # skip tiny gaps so the rate isn't a spike
            dt = now - prev[0]
            rx_bps = max(0, round((rx - prev[1]) / dt))
            tx_bps = max(0, round((tx - prev[2]) / dt))
        _NET_PREV[name] = (now, rx, tx)
    return {"up": up, "state": state, "speed": speed, "rx_bps": rx_bps, "tx_bps": tx_bps}

_PROC_PREV = {}          # pid -> (cpu ticks, monotonic) so CPU% is measured between polls

def _top_processes(n=6):
    """The few processes actually using the box, biggest first.

    Not a process list. There are 172 processes on this Pi and 127 are kernel threads —
    a full list is noise nobody opens twice. What the dashboard could not answer before
    is "what is eating the box", and six rows answers it. Read straight from /proc, so no
    subprocess and no privilege: this runs as an unprivileged account and the one sudo
    rule it has stays the one sudo rule it has.
    """
    now = time.monotonic()
    hz = os.sysconf("SC_CLK_TCK") or 100
    page = os.sysconf("SC_PAGE_SIZE") or 4096
    rows, seen = [], {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/stat") as f:
                st = f.read()
            close = st.rindex(")")                     # comm may contain spaces or parens
            name = st[st.index("(") + 1:close]
            f2 = st[close + 2:].split()
            ticks = int(f2[11]) + int(f2[12])          # utime + stime
            rss_mb = int(f2[21]) * page / 1048576
        except (OSError, ValueError, IndexError):
            continue                                    # process exited mid-read; fine
        if rss_mb < 1:
            continue                                    # kernel threads and noise
        seen[pid] = (ticks, now)
        prev = _PROC_PREV.get(pid)
        pct = 0.0
        if prev and now > prev[1]:
            pct = 100.0 * (ticks - prev[0]) / hz / (now - prev[1])
        rows.append({"name": name[:18], "mb": round(rss_mb),
                     "pct": round(max(0.0, min(100.0 * (os.cpu_count() or 1), pct)), 1)})
    _PROC_PREV.clear()
    _PROC_PREV.update(seen)
    rows.sort(key=lambda r: -r["mb"])
    return rows[:n]


# Tailscale's address ranges: 100.64.0.0/10 for IPv4, its ULA prefix for IPv6. A socket
# bound to one of these is reachable over the tailnet and nowhere else.
_TAILNET = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))


def _listening_ports():
    """TCP sockets in LISTEN, and crucially WHICH address they are bound to.

    This is the F1 invariant made visible: the proxy ports must answer on the tailnet and
    loopback, never on 0.0.0.0. Parsed from /proc/net/tcp because `ss -tlnp` would only
    name the owning process as root, and a second sudo rule to prettify a status page is
    exactly the trade F6 and F7 were about. Ports are labelled from a static map instead.
    """
    known = {5000: "this dashboard", 8080: "the proxy, for exit-node devices",
             8081: "the proxy, for browsers set to use it", 6379: "the database",
             22: "remote login (SSH)", 53: "DNS"}
    out = {}
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path) as f:
                lines = f.read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            f2 = line.split()
            if len(f2) < 4 or f2[3] != "0A":            # 0A = LISTEN
                continue
            hexaddr, _, hexport = f2[1].rpartition(":")
            try:
                port = int(hexport, 16)
            except ValueError:
                continue
            # Detect the wildcard bind from the raw hex rather than by comparing the
            # decoded string. Structurally simpler, and it keeps the literal out of this
            # file — an invariant test forbids it, because the one legitimate reason to
            # write that address here is the one thing that must never happen.
            wildcard = set(hexaddr) == {"0"}
            # Decoded properly, in both families. /proc stores each 32-bit word of the
            # address little-endian. The IPv6 path used to replace every non-wildcard
            # address with the placeholder "[v6]" BEFORE testing for loopback, so the
            # loopback test could never match: redis on ::1, reachable only from this Pi,
            # was shown as a mysterious "[v6]". Wrong in the safe direction, but wrong.
            try:
                raw = bytes.fromhex(hexaddr)
                addr = ipaddress.ip_address(b"".join(raw[i:i + 4][::-1]
                                                     for i in range(0, len(raw), 4)))
            except ValueError:
                addr = None
            if wildcard:
                scope, rank, reach = "all interfaces", 0, ""
            elif addr is not None and addr.is_loopback:
                scope, rank, reach = "loopback only", 2, "this Pi only"
            elif addr is not None and any(addr in n for n in _TAILNET):
                scope, rank, reach = str(addr), 1, "Tailscale only"
            else:
                scope, rank, reach = str(addr) if addr else hexaddr, 1, f"one address ({addr})"
            cur = out.get(port)
            if cur is None or rank < cur["rank"]:
                out[port] = {"port": port, "scope": scope, "rank": rank, "reach": reach,
                             "what": known.get(port, "")}
    return sorted(out.values(), key=lambda r: (r["rank"], r["port"]))


def _services(names):
    def one(s):
        return subprocess.run(["systemctl", "is-active", s],
                              capture_output=True, text=True, timeout=2).stdout.strip()
    return {s: _try(lambda s=s: one(s), "unknown") for s in names}

def _power():
    raw = _try(lambda: subprocess.run(["vcgencmd", "get_throttled"],
              capture_output=True, text=True, timeout=2).stdout.strip(), "")
    val = _try(lambda: int(raw.split("=")[1], 16), 0) if "=" in raw else 0
    return {"ok": val == 0,
            "under_voltage_now": bool(val & 0x1),
            "throttled_now": bool(val & 0x4),
            "under_voltage_ever": bool(val & 0x10000)}

def _temp_class(t):
    # Bands set against what a Pi 4 actually does, not what feels hot to a person:
    # it soft-throttles at 80C and hard-throttles at 85C, and 40-60C is ordinary idle.
    # The old 55/70 split painted a perfectly healthy board amber, which is a false alarm.
    if t is None:
        return "off"
    return "cool" if t <= 65 else ("warm" if t <= 78 else "hot")

def _pct_class(p):
    # Shared green/amber/red for utilisation gauges (memory, and the RAM chip glow).
    return "cool" if p < 70 else ("warm" if p < 85 else "hot")

def _cpu_stat_rows(hist):
    """Per-core now / mean / peak over the window. The table view the chart needs: it
    carries identity without colour, which the palette requires (cyan and pink sit in the
    colour-vision floor band), and it beats a hover tooltip on a touchscreen."""
    rows = [r for r in hist if r]
    if not rows:
        return []
    n = max(len(r) for r in rows)
    out = []
    for c in range(n):
        vals = [r[c] for r in rows if c < len(r)]
        if not vals:
            continue
        out.append({"core": c, "color": CPU_LINE_COLORS[c % len(CPU_LINE_COLORS)],
                    "now": round(vals[-1]), "avg": round(sum(vals) / len(vals)),
                    "peak": round(max(vals))})
    return out

def _cpu_lines(hist, w=100, h=40):
    """One SVG polyline per core, oldest sample on the left.

    Bars showed the instantaneous value and nothing else — you could not see whether a
    spike was a blip or a climb. Same data, plotted against time, answers that.
    """
    pts = [row for row in hist if row]
    if not pts:
        return []
    ncores = max(len(row) for row in pts)
    if len(pts) == 1:
        pts = pts * 2
    n = len(pts)
    lines = []
    for c in range(ncores):
        coords = []
        for i, row in enumerate(pts):
            v = row[c] if c < len(row) else 0.0
            x = w * i / (n - 1)
            y = h - max(0.0, min(100.0, v)) / 100.0 * h
            coords.append(f"{x:.1f},{y:.1f}")
        lines.append(" ".join(coords))
    return lines

def _spark_points(hist, w=100, h=32, lo=30, hi=85):
    # Map a temperature history to an SVG polyline "x,y x,y ..." over a w×h box.
    pts = list(hist)[-40:]
    if not pts:
        return ""
    if len(pts) == 1:
        pts = pts * 2
    n = len(pts)
    out = []
    for i, t in enumerate(pts):
        x = w * i / (n - 1)
        y = h - max(0.0, min(1.0, (t - lo) / (hi - lo))) * h
        out.append(f"{x:.1f},{y:.1f}")
    return " ".join(out)

# D2. Off unless COOLDOWN_ALERT_URL is set. A generic webhook rather than a named
# service: it points at ntfy, Discord, Slack or a mail API equally, and adds no account,
# no dependency and no credential beyond the URL itself.
#
# Deliberately NOT email-by-SMTP. A residential IP cannot deliver mail, so it would need
# a relay credential on the box -- and a Gmail app password is not scoped to one alert,
# it can send as you. The thing we are trying to detect is this box being compromised;
# storing a credential here that is worth stealing makes the failure worse than silence.
ALERT_URL = os.environ.get("COOLDOWN_ALERT_URL", "").strip()
ALERT_TIMEOUT = 5


def send_alert(text, priority=None):
    """POST one line off the box. Never raises, never blocks, never leaks.

    `priority` maps to ntfy's Priority header. The weekly probe sends "min", which
    delivers without buzzing: a canary that woke the phone every week would be turned off,
    and a turned-off canary is worse than none because its silence still reads as health.

    NOT BLOCKING: boot_watch() runs inside a request, so a webhook that hangs would hang
    the dashboard with it. Sent on a daemon thread with a timeout.

    NOT LEAKING: the payload carries no address, hostname or token. This goes to a third
    party by definition, and "the box rebooted at T" is the entire message. Putting the
    tailnet address in it would repeat the Referer leak that earned Referrer-Policy.

    RESULT RECORDED: a send that silently failed is indistinguishable from no alert,
    which is the exact failure this feature exists to prevent. The outcome lands in
    `alert_last`, which alert_state() reads and /health shows. That last clause was in
    this docstring for months before it was true: the key was written and read by
    nothing.

    Honest limit: an attacker with root can read ALERT_URL and suppress this. Nothing on
    the box survives the box. The half that catches that is an OFF-box liveness detector
    noticing the machine went quiet, which is not this.
    """
    if not ALERT_URL:
        return False

    def go():
        outcome = "unknown"
        try:
            hdrs = {"Content-Type": "text/plain"}
            if priority:
                hdrs["Priority"] = priority
            req_ = urllib.request.Request(ALERT_URL, data=text.encode("utf-8"),
                                          headers=hdrs)
            with urllib.request.urlopen(req_, timeout=ALERT_TIMEOUT) as resp:
                outcome = "ok" if 200 <= resp.status < 300 else f"http {resp.status}"
        except Exception as e:
            outcome = f"failed: {type(e).__name__}"
        _try(lambda: r.set("alert_last", f"{time.time():.0f} {outcome}"))

    threading.Thread(target=go, daemon=True, name="cooldown-alert").start()
    return True


# --- what each audit finding means, in plain language -----------------------------------
#
# cooldown-audit.sh detects problems and describes them for whoever is debugging: "INPUT
# policy is ACCEPT", "Redis AOF is OFF", "dpkg -V". That wording is right for the journal
# and wrong for the owner, who saw "1 audit finding" under a Security heading, was told to
# run journalctl to learn what it was, and reasonably assumed a breach. It was a missing
# "was it worth it?" answer.
#
# Every finding the audit can raise has an entry here, keyed by the id the audit emits.
# Each says what is wrong, why it matters, and what to do -- including "nothing, it clears
# itself" when that is the truth, because a warning with no resolution teaches you to
# ignore warnings. tests/ fails if the audit gains a finding without an entry.
#
# Categories decide the heading. Only "security" goes under Security: a feature that has
# stopped recording is a real problem, but calling it a security issue is how an
# unimportant warning comes to look like an emergency.
FINDING_CATEGORIES = {
    "security": "Security",
    "health": "Box health",
    "watchers": "Watchers",
    "features": "Features",
}

FINDINGS = {
    # --- security: someone could get in, or the master key is at risk ---
    "ca_mode": ("security",
        "The master key's folder can be read by other accounts.",
        "That key can decrypt your traffic to every gated site. It should be readable by the proxy alone.",
        "On the Pi: sudo chmod 700 /var/lib/cooldown/mitmproxy"),
    "ca_owner": ("security",
        "The master key's folder belongs to the wrong account.",
        "Only the proxy's own account should own the key that decrypts your traffic.",
        "On the Pi: sudo chown -R cooldownproxy /var/lib/cooldown/mitmproxy"),
    "ca_fp_changed": ("security",
        "The master key has been replaced.",
        "The certificate your devices trust is not the one the box was set up with. Either you rotated it on purpose, or someone swapped it.",
        "If you just ran rotate-ca.sh, this is expected. If you didn't, treat it as a possible break-in and follow RECOVERY.md."),
    "ca_expiring": ("security",
        "Your master key expires soon.",
        "When it expires, every gated site stops loading until a new one is trusted on each device.",
        "Run ./rotate-ca.sh, then re-trust the new certificate on your phone and laptop."),
    "ca_missing": ("security",
        "The master key is missing.",
        "Without it the proxy can't intercept anything, so gated sites won't load.",
        "Restore it from backup, or generate a new one with ./rotate-ca.sh."),
    "ca_unconstrained": ("security",
        "The master key isn't restricted to your sites.",
        "If it were stolen, it could forge certificates for any website, your bank included, instead of only the 96 sites the gate covers.",
        "Run ./rotate-ca.sh, which generates a restricted one."),
    "ssh_password": ("security",
        "The Pi accepts passwords for remote login.",
        "Anyone on your Tailscale network could try guessing a password, instead of needing your key.",
        "Turn it off: set PasswordAuthentication no in /etc/ssh/sshd_config.d/ and restart ssh."),
    "ssh_failed": ("security",
        "Someone tried and failed to log in to the Pi remotely.",
        "Usually one of your own devices with a stale setting. Worth a look if you can't explain it.",
        "On the Pi: sudo journalctl -u ssh | grep Failed"),
    "ts_key_expiring": ("security",
        "Your Tailscale login for the Pi expires soon.",
        "When it does, you lose remote access, and the only way back in is a keyboard and monitor on the box.",
        "In the Tailscale admin console, re-authenticate the Pi or turn off key expiry for it."),
    "fw_not_loaded": ("security",
        "The firewall isn't running.",
        "Services meant to be reachable only over Tailscale may be open to your whole home network.",
        "On the Pi: sudo systemctl restart cooldown-redirect"),
    "fw_exposed": ("security",
        "Something on the Pi is reachable from outside that shouldn't be.",
        "A service is listening where the firewall doesn't cover it. The detail line says which port.",
        "Stop that service, or add it to the firewall rules in cooldown-redirect.sh."),
    "fw_policy": ("security",
        "The firewall allows by default instead of blocking.",
        "Any new service started on the Pi would be exposed automatically.",
        "On the Pi: sudo systemctl restart cooldown-redirect"),
    "fw_policy6": ("security",
        "The IPv6 firewall allows by default instead of blocking.",
        "Same problem as the IPv4 one, on the half of the network that's easier to forget.",
        "On the Pi: sudo systemctl restart cooldown-redirect"),
    "fw_policy_fam": ("security",
        "One side of the firewall allows by default instead of blocking.",
        "New services would be exposed on that side automatically.",
        "On the Pi: sudo systemctl restart cooldown-redirect"),
    "deployed_changed": ("security",
        "A file on the Pi was changed after it was deployed.",
        "Either someone edited it directly on the box, or it was tampered with.",
        "If you didn't edit it on the Pi yourself, redeploy with ./deploy.sh and look into how it changed."),
    "dpkg_tampered": ("security",
        "Some system files differ from what was installed.",
        "Usually a manual edit you made. Occasionally a sign of tampering.",
        "On the Pi: sudo dpkg -V lists which files, so you can tell which it is."),
    "nftables_service": ("security",
        "A service that would wipe the firewall is switched on.",
        "nftables.service clears every firewall rule when it runs, including the ones that protect the Pi and send your phone through the gate.",
        "On the Pi: sudo systemctl disable nftables. Don't start or stop it, since either can wipe the rules."),
    # --- box health: the Pi working, and your data being safe ---
    "journal_volatile": ("health",
        "The Pi's logs aren't being saved.",
        "They vanish on every reboot, so there'd be no history to look back on after a problem.",
        "On the Pi: sudo mkdir -p /var/log/journal && sudo systemctl restart systemd-journald"),
    "redis_unreadable": ("health",
        "Can't check whether your data is being saved safely.",
        "The database didn't answer the check, so its safety is unknown rather than fine.",
        "On the Pi: systemctl status redis-server"),
    "redis_aof_off": ("health",
        "Your usage data isn't being saved continuously.",
        "A power cut would lose everything recorded since the last snapshot.",
        "On the Pi: redis-cli CONFIG SET appendonly yes, then set appendonly yes in /etc/redis/redis.conf to keep it."),
    "backup_stale": ("health",
        "The nightly backup has stopped.",
        "Your newest backup is older than it should be.",
        "On the Pi: systemctl status cooldown-backup.timer"),
    "backup_empty": ("health",
        "The newest backup is empty.",
        "It exists, but there's nothing in it to restore.",
        "On the Pi: systemctl status cooldown-backup, and check its log."),
    "backup_none": ("health",
        "There are no backups at all.",
        "If the SD card failed, your usage history would be gone for good.",
        "On the Pi: sudo systemctl start cooldown-backup, then check it ran."),
    "backup_restore_fails": ("health",
        "Your backup can't actually be restored.",
        "The weekly check tried to load it into a scratch copy and failed, so it wouldn't bring your data back.",
        "Check the backup job's log, and fix it before you need it."),
    "disk_root": ("health",
        "The SD card is nearly full.",
        "When it fills, the Pi stops recording and may stop working properly.",
        "On the Pi: sudo apt autoremove && sudo journalctl --vacuum-time=30d"),
    "disk_boot": ("health",
        "The boot partition is nearly full.",
        "Old kernels probably aren't being cleaned up, and a full boot partition can block updates.",
        "On the Pi: sudo apt autoremove"),
    "deployed_missing": ("health",
        "A file the Pi should be running is missing.",
        "Something that was deployed has since disappeared.",
        "Redeploy from the laptop: ./deploy.sh code"),
    "manifest_empty": ("health",
        "The Pi can't tell whether it's running the right code.",
        "The record of what was deployed is empty.",
        "Redeploy from the laptop: ./deploy.sh code"),
    "manifest_none": ("health",
        "The Pi can't tell whether it's running the right code.",
        "There's no record of what was deployed.",
        "Redeploy from the laptop: ./deploy.sh code"),
    "deploy_dirty": ("health",
        "The Pi is running code that was never committed.",
        "It works, but you can't look up exactly what's running, because that version exists nowhere in git.",
        "Commit your changes, then run ./deploy.sh again."),
    "exec_missing": ("health",
        "A service points at a program that doesn't exist.",
        "That service will fail to start.",
        "Redeploy from the laptop: ./deploy.sh units"),
    "unit_not_enabled": ("health",
        "A service won't start after the next reboot.",
        "It's running now, but isn't set to come back on its own.",
        "On the Pi: sudo systemctl enable, followed by the service name in the detail line."),
    "timer_dead": ("health",
        "A scheduled job will never run again.",
        "Its timer is loaded but has no next run time.",
        "On the Pi: sudo systemctl restart, followed by the timer name in the detail line."),
    "known_modified_stale": ("health",
        "An old exception in the audit no longer applies.",
        "Housekeeping, not a problem. A file the audit used to excuse is no longer modified.",
        "Remove it from KNOWN_MODIFIED in the audit script."),
    "dashboard_tailnet": ("health",
        "The dashboard can't be reached over Tailscale.",
        "The gate still works, but this page and the other dashboard pages won't load from your phone or laptop.",
        "On the Pi: sudo systemctl restart cooldown-app"),
    "phone_fastfail": ("health",
        "Apps on your phone may buffer or stall.",
        "The rules that tell the phone straight away to use a connection the Pi can handle are missing, so apps wait for a timeout instead. The gate does not depend on them.",
        "On the Pi: sudo systemctl restart cooldown-redirect"),
    # --- watchers: the things that watch the Pi for you ---
    "deadman_never": ("watchers",
        "The dead-man's switch has never run.",
        "Nothing outside the Pi would notice if it went quiet, which is the one thing it exists to catch.",
        "On the Pi: sudo systemctl enable --now cooldown-deadman.timer"),
    "deadman_unconfigured": ("watchers",
        "The dead-man's switch isn't set up.",
        "It needs a URL from healthchecks.io before it can tell anyone the Pi has gone quiet.",
        "Follow the setup steps in deploy/cooldown-deadman.service."),
    "deadman_failing": ("watchers",
        "The dead-man's switch can't reach healthchecks.io.",
        "If this keeps up, healthchecks.io will alert you that the Pi is down. That's the switch working, but the cause needs fixing.",
        "Check the Pi's internet connection."),
    "deadman_unreadable": ("watchers",
        "The dead-man's switch status can't be read.",
        "Its state is unknown, which is not the same as fine.",
        "On the Pi: sudo systemctl start cooldown-deadman, then reload this page."),
    "deadman_stale": ("watchers",
        "The dead-man's switch has stopped pinging.",
        "Its timer isn't firing, so healthchecks.io is about to raise an alarm.",
        "On the Pi: sudo systemctl restart cooldown-deadman.timer"),
    "alert_never": ("watchers",
        "The phone alerts have never sent anything.",
        "If the Pi restarted unexpectedly, nobody would hear about it.",
        "Check that the ntfy address is set for the app."),
    "alert_failing": ("watchers",
        "Phone alerts are failing to send.",
        "An unexpected restart would go unannounced.",
        "Check the Pi's internet connection, and that the ntfy address is still right."),
    "alert_stale": ("watchers",
        "Phone alerts haven't been proven to work recently.",
        "A test alert goes out weekly. None has succeeded lately, so the channel might be broken.",
        "Check the Pi's internet connection. It clears on its own once a test alert succeeds."),
    "alert_unreadable": ("watchers",
        "The phone alert status can't be read.",
        "Its state is unknown, which is not the same as fine.",
        "Reload this page. If it persists, check the app is running."),
    "shadow_silent": ("watchers",
        "The second clock has stopped counting.",
        "Time was charged on gated sites, but the passive meter -- the clock that notices "
        "if the timer ever stops -- recorded nothing. Until it does, a broken timer "
        "would go unnoticed.",
        "Use a gated site for a minute. If this has not cleared by the next hourly "
        "check, look at the proxy's log for errors."),
    "witness_silent": ("watchers",
        "The Google stopwatch has recorded nothing for 3 days.",
        "Your phone is using the box, but the measurement of time on www.google.com wrote "
        "no data. Usually QUIC (UDP 443) has been unblocked, or the proxy's allow-list "
        "was regenerated without the witness host. It only measures; nothing is blocked.",
        "On the Pi: check UDP 443 is still refused (sudo nft list table inet cooldown), and "
        "that the proxy unit's --allow-hosts still matches python3 deploy/gen_allow_hosts.py."),
    # --- features: is the tool actually recording what it should? ---
    "reflect_silent": ("features",
        "The “why are you here?” prompt hasn't recorded anything in 3 days.",
        "You've entered sites several times, but no answers were saved. Either the prompt isn't showing, or it can't be answered.",
        "Open a gated site and check the prompt appears. If it does, answer it once."),
}


def explain_findings(audit):
    """Group the audit's findings for the page. Unknown ids are shown, never dropped: a
    finding that can't be explained is still a finding.

    Takes the whole audit record, not just the list, because the list is not the whole
    truth. An audit file written before findings_list existed carries only a COUNT. The
    first version of this read an empty list as nothing wrong, so an old file with
    findings=1 and port 22 open to the LAN rendered as "No security problems" -- the
    precise shape of failure this project documents more than any other, a report of
    health that is itself the defect. The old tests caught it before it shipped."""
    audit = audit or {}
    findings_list = audit.get("findings_list") or []
    groups = {k: [] for k in FINDING_CATEGORIES}
    for f in findings_list:
        fid = (f or {}).get("id", "")
        detail = (f or {}).get("detail", "")
        cat, title, meaning, action = FINDINGS.get(
            fid, ("health", "An unrecognised check failed.",
                  "The audit raised something this page has no plain explanation for yet.",
                  "Read the detail line below."))
        groups[cat].append({"id": fid, "title": title, "meaning": meaning,
                            "action": action, "detail": detail})
    # Whatever the count says and the list does not explain. Filed under security on
    # purpose: an unknown finding is treated as serious until it can be read.
    gap = (audit.get("findings") or 0) - len(findings_list)
    if gap > 0:
        named = []
        if audit.get("exposed_ports"):
            named.append(f"open to the LAN: {audit['exposed_ports']}")
        if audit.get("tampered_files"):
            named.append(f"{audit['tampered_files']} modified system file(s)")
        groups["security"].append({
            "id": "unlisted",
            "title": f"{gap} problem{'' if gap == 1 else 's'} this page can't describe yet.",
            "meaning": "The security check found something, but recorded it before this page "
                       "learned to explain findings, or from a check with no description.",
            "action": "On the Pi: sudo journalctl -t cooldown-audit shows the details. The next "
                      "hourly check will fill them in here.",
            "detail": "; ".join(named)})
    return groups



def plain_error(raw):
    """'budget_handler: ReadTimeout' -> something a person can read. The exception name
    is kept at the end for whoever is debugging, but it leads with what happened."""
    raw = (raw or "").strip()
    if not raw:
        return ""
    where, _, kind = raw.partition(":")
    kind = (kind or where).strip()
    k = kind.lower()
    if "timeout" in k:
        what = "a request took too long and was given up on"
    elif "connection" in k or "refused" in k:
        what = "one part of the Pi couldn't reach another"
    elif "decode" in k or "json" in k:
        what = "a reply came back garbled"
    else:
        what = "something unexpected went wrong"
    place = {"budget_handler": "while the proxy was asking the app for something",
             "tls_clienthello": "while checking which site a connection was for",
             "response": "while the proxy was processing a page",
             "request": "while the proxy was handling a request"}.get(where.strip(), "")
    return f"{what}{' ' + place if place else ''} ({kind})"


app.jinja_env.filters["plain_error"] = plain_error

# --- is the alert channel still there? -------------------------------------------------
#
# Everything above sends off-box notifications and then assumes they arrived. send_alert
# records its outcome in `alert_last` and its own docstring claimed that "shows on
# /health" -- it never did. The key was written and read by nothing, so a channel that had
# been failing for months would look exactly like one that simply had nothing to say.
#
# That matters more now than it did. Since planned reboots stopped alerting, the ABSENCE
# of a notification is meaningful: no alert means no unplanned reboot. If the channel is
# dead, absence means nothing at all, and silence reads as safety while telling you
# nothing. The inverse of the failure this alert exists to catch.
#
# Two halves, because they answer different questions:
#   · the last send FAILED        -> broken now, and knowable immediately
#   · the last send was long ago  -> not broken, merely UNPROVEN, which is not the same
#                                    thing and must not be reported as if it were
#
# The probe fixes the second: a min-priority publish once a week, through the same code
# path a real alert uses, so "worked recently" is a fact rather than a hope. Testing the
# real path matters -- a probe that used a different URL, method or header would prove
# something adjacent to the thing that has to work.
ALERT_PROBE_DAYS = 7
ALERT_PROVEN_WITHIN_DAYS = 9       # a weekly probe should keep this under 8


def alert_probe(now=None):
    """Exercise the alert path so its silence means something. Returns True if sent."""
    if not ALERT_URL:
        return False
    now = time.time() if now is None else now
    last = _try(lambda: r.get("alert_probe_at"), None)
    try:
        if last and now - float(last) < ALERT_PROBE_DAYS * 86400:
            return False
    except (TypeError, ValueError):
        pass
    _try(lambda: r.set("alert_probe_at", f"{now:.0f}"))
    # No hostname, no address, same rule as every other message on this channel.
    send_alert("cooldown: weekly channel check, nothing wrong", priority="min")
    return True


def alert_state(now=None):
    """What /health needs to say about the off-box channel, in the vocabulary that
    distinguishes broken from unproven."""
    now = time.time() if now is None else now
    if not ALERT_URL:
        return {"configured": False, "ok": False, "state": "not configured",
                "age_days": None, "detail": "no alert URL is set"}
    raw = _try(lambda: r.get("alert_last"), None) or ""
    parts = raw.split(None, 1)
    try:
        when = float(parts[0])
    except (TypeError, ValueError, IndexError):
        return {"configured": True, "ok": False, "state": "never used",
                "age_days": None, "detail": "nothing has ever been sent"}
    outcome = (parts[1] if len(parts) > 1 else "unknown").strip()
    age_days = max(0, int((now - when) // 86400))
    if outcome != "ok":
        return {"configured": True, "ok": False, "state": "failing",
                "age_days": age_days, "detail": f"last send failed: {outcome}"}
    if age_days > ALERT_PROVEN_WITHIN_DAYS:
        return {"configured": True, "ok": False, "state": "unproven",
                "age_days": age_days,
                "detail": f"nothing has succeeded in {age_days} days; the weekly probe "
                          f"should keep this under {ALERT_PROBE_DAYS + 1}"}
    return {"configured": True, "ok": True, "state": "ok", "age_days": age_days,
            "detail": f"last send succeeded {age_days}d ago"}


# --- planned reboots: say so BEFORE, off the box ---------------------------------------
#
# The box takes kernel updates automatically and reboots at a fixed hour to apply them.
# Two problems came out of that, and the second is the one that matters.
#
# The obvious one: a fixed hour is a slot to hide in. Anyone who wanted the SD card could
# power the box down inside that window and the reboot would look routine.
#
# The real one: the alert could not tell the two apart AT ALL. send_alert fired on every
# new boot id with the same wording, so the kernel update on 2026-09-16 produced
# "unexplained reboot", delivered, indistinguishable in shape from what a theft would
# send. A channel that cries wolf every month is not a channel you read.
#
# The fix is to declare intent before the fact. systemd records a scheduled shutdown in
# /run/systemd/shutdown/scheduled the moment unattended-upgrades asks for one, which is
# ~45 minutes ahead of time, so the box can announce the reboot while it is still only a
# plan. A reboot with a prior announcement is routine; a reboot without one is not.
#
# WHY THIS IS WORTH ANYTHING, given that whoever holds the card can read ALERT_URL: they
# can send future messages, but ntfy timestamps server-side, so they cannot backdate an
# announcement into the past and they cannot un-send one that already arrived. The
# ordering is the evidence, not the secrecy.
#
# The announcement carries the CA fingerprint and a hash of the deploy manifest for the
# same reason. Both are currently pinned ON the box -- cooldown-audit.sh holds the CA
# fingerprint -- and whoever holds the card can rewrite that pin. A notification already
# on your phone is the one copy of the baseline the box does not control.
#
# HONEST LIMIT: root on the box can suppress these, so a MISSING announcement is
# ambiguous -- attack, dead network, or ntfy having a bad day. It is a reason to look, not
# proof of anything. Same limit send_alert already documents.
REBOOT_SCHEDULE_FILE = "/run/systemd/shutdown/scheduled"
REBOOT_REQUIRED_PKGS = "/var/run/reboot-required.pkgs"
DEPLOY_MANIFEST = "/var/lib/cooldown-deployed.manifest"
AUDIT_STATE = "/var/lib/cooldown-audit.json"
PLANNED_REBOOT_TTL = 6 * 3600      # a stale plan must not excuse a much later reboot
PLANNED_BOOT_GRACE = 20 * 60       # how late a boot may be and still be the planned one


def scheduled_reboot():
    """Epoch of a reboot systemd has scheduled, or None.

    Absence is the normal state and must not be recorded as an error: this is polled every
    few minutes, and routing a missing file through _note_error would bury the error
    counter under it.
    """
    try:
        vals = {}
        with open(REBOOT_SCHEDULE_FILE, encoding="utf-8") as fh:
            for line in fh:
                k, _, v = line.strip().partition("=")
                vals[k] = v
        if vals.get("MODE") != "reboot":
            return None                       # a scheduled poweroff is not this
        return float(vals["USEC"]) / 1_000_000
    except FileNotFoundError:
        return None                           # nothing scheduled: the usual case
    except Exception as exc:
        _note_error(exc)
        return None


def reboot_baseline():
    """(ca_fingerprint, manifest_hash) -- the two things worth pinning off the box.

    Read from files the app can actually reach: the CA itself is mode 700 and owned by the
    proxy user, but cooldown-audit.sh publishes its fingerprint into world-readable state.
    """
    ca = ""
    try:
        with open(AUDIT_STATE, encoding="utf-8") as fh:
            ca = (json.load(fh) or {}).get("ca_fp", "") or ""
    except Exception:
        pass
    man = ""
    try:
        with open(DEPLOY_MANIFEST, "rb") as fh:
            man = hashlib.sha256(fh.read()).hexdigest()[:16]
    except Exception:
        pass
    return ca, man


def _reboot_reason():
    """Which packages asked for the reboot, per Debian's own marker file."""
    try:
        with open(REBOOT_REQUIRED_PKGS, encoding="utf-8") as fh:
            pkgs = sorted({p.strip() for p in fh if p.strip()})
        if pkgs:
            head = ", ".join(pkgs[:3])
            return head + (f" +{len(pkgs) - 3} more" if len(pkgs) > 3 else "")
    except Exception:
        pass
    return "reason not recorded"


def announce_planned_reboot(now=None):
    """Announce a scheduled reboot once, before it happens. Returns the key, or None."""
    when = scheduled_reboot()
    if when is None:
        return None
    key = f"{when:.0f}"
    if _try(lambda: r.get("planned_reboot"), None) == key:
        return None                           # already announced this one
    ca, man = reboot_baseline()
    _try(lambda: r.setex("planned_reboot", PLANNED_REBOOT_TTL, key))
    _try(lambda: send_alert(
        f"cooldown: PLANNED reboot {time.strftime('%H:%M', local_policy(when))} "
        f"({_reboot_reason()}) ca={ca or '?'} manifest={man or '?'}"))
    return key


def planned_reboot_covers(boot_ts):
    """Was this boot the one the box announced? Bounded on BOTH sides: an announcement
    does not excuse a reboot that happened before it was made, nor one hours afterwards."""
    raw = _try(lambda: r.get("planned_reboot"), None)
    if not raw:
        return False
    try:
        scheduled = float(raw)
    except (TypeError, ValueError):
        return False
    return scheduled - 60 <= boot_ts <= scheduled + PLANNED_BOOT_GRACE


# --- the dead-man's switch, drawn as a heartbeat ----------------------------------------
#
# A trace of every ping in the last three hours. Each successful ping is a beat, drawn at
# the time it ACTUALLY landed. Bucketing into five-minute slots looked simpler and is
# wrong: the timer drifts by up to 30s, so a fixed grid occasionally catches two pings in
# one slot and none in the next, and draws a missed beat that never happened. True
# positions mean the only thing that looks like a gap is a gap.
#
# This is a view of the pinger, not the evidence. The log lives on the box and whoever
# holds the card can fake it; the record that counts is the one healthchecks.io keeps.
# What this gives you is the thing a status line cannot: the rhythm. A single missed
# ping, a slow drift, or a 35-minute hole at 3am are all visible at a glance.
DEADMAN_LOG = "/var/lib/cooldown-deadman.log"
DEADMAN_WINDOW = 3 * 3600
DEADMAN_FLATLINE_AFTER = 12 * 60     # two missed pings plus slack
# One PQRST beat: (dx, dy). dx spans one beat width centred on the ping; dy is a fraction
# of the amplitude, positive upward. P bump, Q dip, R spike, S dip, T bump.
_BEAT = ((-0.50, 0.00), (-0.34, 0.10), (-0.22, 0.00), (-0.12, -0.14), (-0.04, 1.00),
         (0.06, -0.34), (0.14, 0.00), (0.30, 0.22), (0.44, 0.00), (0.50, 0.00))


def deadman_trace(now=None):
    """Successful pings in the window, the last one, and whether the line is flat."""
    now = time.time() if now is None else now
    try:
        with open(DEADMAN_LOG, encoding="utf-8") as fh:
            raw = fh.read().split("\n")
    except FileNotFoundError:
        return None                                  # never pinged: say so, draw nothing
    except Exception as exc:
        _note_error(exc)
        return None
    pings = []
    for line in raw:
        parts = line.split()
        if len(parts) != 2 or parts[1] != "ok":
            continue                                 # failed pings are gaps, by design
        try:
            t = float(parts[0])
        except ValueError:
            continue
        if now - DEADMAN_WINDOW <= t <= now + 60:
            pings.append(t)
    pings.sort()
    last = pings[-1] if pings else None
    return {"pings": pings, "count": len(pings), "last": last,
            "age": None if last is None else max(0, int(now - last)),
            "flat": last is None or now - last > DEADMAN_FLATLINE_AFTER}


def deadman_svg(trace, now=None, width=600, height=64):
    """The trace as inline SVG. Server-side on purpose: the indicator for 'is the box
    alive' must not depend on a script running in the page."""
    now = time.time() if now is None else now
    start = now - DEADMAN_WINDOW
    base, amp, beat_w = height * 0.64, height * 0.52, 9.0
    pts, last_x = [(0.0, base)], 0.0
    last_cx = None
    for t in trace["pings"]:
        # Clamped inside the frame. The newest ping is nearly always within the last five
        # minutes, so its beat sits against the right edge; unclamped it ran past the
        # closing point and the path doubled back on itself -- on essentially every render,
        # since that edge case is the steady state. Costs at most ~2 minutes of position
        # for a ping in the last couple of minutes, which nobody can see at this scale.
        cx = min((t - start) / DEADMAN_WINDOW * width, width - beat_w / 2)
        if cx - beat_w / 2 < last_x:
            continue                                 # overlapping beat: keep the path monotonic
        for dx, dy in _BEAT:
            pts.append((cx + dx * beat_w, base - dy * amp))
        last_x, last_cx = cx + beat_w / 2, cx
    pts.append((max(float(width), last_x), base))
    d = "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    state = "flat" if trace["flat"] else "ok"
    if last_cx is not None and not trace["flat"]:
        dot_x = last_cx - 0.04 * beat_w              # the R peak of the latest drawn beat
        dot_y = base - amp
    else:
        dot_x, dot_y = float(width), base            # flatline: the dot rides the baseline
    label = ("flatline" if trace["flat"] else
             f"{trace['count']} pings in the last 3 hours, latest {trace['age'] // 60} min ago")
    return Markup(
        f'<svg class="ecg ecg-{state}" viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="dead-man switch heartbeat: {label}" preserveAspectRatio="none">'
        f'<line class="ecg-base" x1="0" y1="{base:.1f}" x2="{width}" y2="{base:.1f}"/>'
        f'<path class="ecg-trace" d="{d}"/>'
        f'<rect class="ecg-sweep" x="-60" y="0" width="60" height="{height}"/>'
        f'<circle class="ecg-dot" cx="{dot_x:.1f}" cy="{dot_y:.1f}" r="3.2"/>'
        f'</svg>')


def _boot_time():
    """Epoch seconds when the kernel started, from /proc/stat btime."""
    try:
        with open("/proc/stat", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("btime "):
                    return float(line.split()[1])
    except Exception as exc:
        _note_error(exc)
    return None


def boot_watch():
    """Notice that the box has rebooted, and remember it until you say it was you.

    You cannot detect the SD card being pulled: the card IS the root filesystem, so the
    moment it leaves, the code that would raise the alarm is unreadable. But nobody yanks
    a card from a running Pi — they power it down, copy it, and put it back. That leaves a
    trace: a boot this box can't account for.

    /proc/sys/kernel/random/boot_id is regenerated on every boot, so a change means the
    machine restarted — not merely that a service was restarted.

    Honest limit: anyone who takes the card can also edit this, or clear the flag. It's
    tamper-EVIDENCE for the careless, not tamper-proofing. A sticker across the SD slot is
    a better detector, and costs nothing.
    """
    bid = _try(lambda: _first_line("/proc/sys/kernel/random/boot_id"))
    if not bid:
        return None
    if r.get("last_boot_id") != bid:
        first_ever = r.get("last_boot_id") is None
        r.set("last_boot_id", bid)
        if not first_ever:                       # don't cry wolf on the very first run
            # WHEN THE BOX BOOTED, not when this function first noticed. They are not the
            # same number and the difference is not small: a kernel update rebooted the box
            # at 04:00:12 and nothing loaded /health until 09:45, so the banner reported a
            # reboot "at 09:45" -- five and three quarter hours late, and squarely inside
            # the window the owner was awake and using the machine. That is the worst
            # possible error for this feature. Its whole job is to let you say "yes, that
            # was me, I unplugged it" or "no, it wasn't", and a wrong timestamp makes an
            # explainable reboot look unexplainable and an unexplainable one look like
            # something you might have done.
            #
            # btime is what the kernel recorded at boot, so it is right however long ago
            # that was. Falls back to now() if /proc/stat is unreadable, which restores the
            # old behaviour rather than losing the event.
            now = _boot_time() or time.time()
            # A reboot the box announced in advance is not evidence of anything, and
            # treating it as such is what emptied this channel of meaning: the same
            # "unexplained reboot" went out for every kernel update, monthly, so the one
            # that mattered would have read identically. Planned boots are recorded in the
            # history -- they still happened -- but raise no banner and send no alert.
            planned = planned_reboot_covers(now)
            r.rpush("boot_events", f"{now:.0f}" + (" planned" if planned else ""))
            r.ltrim("boot_events", -50, -1)
            if planned:
                r.delete("planned_reboot")       # consumed; it excuses exactly one boot
            else:
                r.set("unacked_boot", f"{now:.0f}")
                # Off the box at the moment it happens. The banner can be cleared by
                # whoever holds the card; a sent notification cannot be un-sent.
                _try(lambda: send_alert(
                    f"cooldown: UNPLANNED reboot at "
                    f"{time.strftime('%Y-%m-%d %H:%M', local_policy(now))}"))
    return r.get("unacked_boot")

def boot_history(now=None, limit=5):
    """The last few unexplained boots, newest first.

    boot_events has been written since the banner was added and read by nothing, so the
    only surfacing of a restart was unacked_boot -- a single flag that the dismiss button
    deletes. Acknowledging one reboot erased the evidence that it ever happened, which is
    the opposite of tamper-evidence. The list survives the dismissal; this shows it.
    """
    now = now if now is not None else time.time()
    out = []
    for ts in reversed(_try(lambda: r.lrange("boot_events", -limit, -1), []) or []):
        # "<epoch>" or "<epoch> planned". Entries written before the tag existed are bare
        # and must keep parsing, so the tag is read positionally and its absence means
        # "not known to be planned" rather than breaking the row.
        parts = str(ts).split()
        try:
            when = float(parts[0])
        except (TypeError, ValueError, IndexError):
            continue
        out.append({"ts": when, "planned": len(parts) > 1 and parts[1] == "planned",
                    "when": time.strftime("%-d %b, %-I:%M %p", local_policy(when)),
                    "ago": _short_ago(now - when)})
    return out


@app.route('/boot-ack', methods=['POST'])
def boot_ack():
    r.delete("unacked_boot")
    return redirect('/health')

UPDATES_STATE = "/var/lib/cooldown-updates.json"
UPDATES_STALE_AFTER = 3 * 3600   # the writer runs hourly; three misses means it stopped


def _when(ts, now=None):
    """'tonight at 03:27' / 'in 40 min' / 'tomorrow at 03:27'. Answers "so when does
    this actually happen", which a bare clock time does not when it is 2am."""
    now = now if now is not None else time.time()
    d = ts - now
    if d < 0:
        return "overdue"
    if d < 5400:
        return f"in {max(1, int(d // 60))} min"
    hhmm = time.strftime("%-I:%M %p", local_policy(ts)).lower()
    same_day = time.strftime("%Y-%m-%d", local_policy(ts)) == time.strftime("%Y-%m-%d", local_policy(now))
    if same_day:
        return f"today at {hhmm}"
    if d < 36 * 3600:
        return f"tonight at {hhmm}" if local_policy(ts).tm_hour < 6 else f"tomorrow at {hhmm}"
    return f"in {int(d // 86400)} days"


def _short_ago(secs):
    """'just now' / '10 minutes ago' / '2 hours ago' / '4 days ago'. Answers "is this
    figure current?" at a glance.

    Spelled out rather than '10 min' / '2 h', because the owner asked for a page they could
    read without translating it. The one place that bypassed this helper entirely printed
    "3444m ago" for 2.4 days. There was briefly a second helper doing the same job; there
    is now one, used everywhere, and registered as the `ago` template filter."""
    if secs is None:
        return "at an unknown time"
    secs = max(0, int(secs))
    if secs < 90:
        return "just now"
    if secs < 5400:
        m = secs // 60
        return f"{m} minute{'' if m == 1 else 's'} ago"
    if secs < 172800:
        h = secs // 3600
        return f"{h} hour{'' if h == 1 else 's'} ago"
    return f"{secs // 86400} days ago"


def _span(days):
    """A remaining lifetime in the largest unit that reads naturally: 3595 days is
    '9 years', 126 is '4 months'. The old page printed 'CA valid 3595d'."""
    days = max(0, int(days or 0))
    if days >= 730:
        return f"{days // 365} years"
    if days >= 60:
        return f"{days // 30} months"
    return f"{days} day{'' if days == 1 else 's'}"


app.jinja_env.filters["ago"] = _short_ago
app.jinja_env.filters["span"] = _span


def _updates(now=None):
    """Pending-update state, written hourly by deploy/cooldown-updates.sh.

    Read from a file rather than shelling out to apt: `apt-get -s dist-upgrade` takes a
    second or two, and /health is polled every four. A worker blocked on apt is a worker
    not serving the gate.

    Returns fresh=False when the file is missing or stale, which is itself the useful
    signal -- the watchdog that reports on apt's timers can stall the same way apt's
    timers did, and a stale report must not read as a clean one.
    """
    now = now if now is not None else time.time()
    try:
        with open(UPDATES_STATE) as fh:
            d = json.load(fh)
    except Exception:
        return {"fresh": False, "apt_ok": True, "pending": None, "security": None,
                "reboot_required": False, "boot_ok": True, "stuck_jobs": 0,
                "checked_ago": None}
    checked = float(d.get("checked", 0))
    # apt_ok false means the simulation failed, so the counts below are zeros by default
    # rather than by observation. None renders as "unknown"; 0 renders as "up to date",
    # and those must never be the same pixel. Missing key defaults True for state files
    # written before this field existed.
    apt_ok = bool(d.get("apt_ok", True))
    return {"fresh": (now - checked) < UPDATES_STALE_AFTER,
            "apt_ok": apt_ok,
            "pending": int(d.get("pending", 0)) if apt_ok else None,
            "security": int(d.get("security", 0)) if apt_ok else None,
            "reboot_required": bool(d.get("reboot_required")),
            # boot_ok defaults True so an older state file does not read as broken; the
            # writer always emits it now.
            "boot_ok": bool(d.get("boot_ok", True)),
            "stuck_jobs": int(d.get("stuck_jobs", 0)),
            "packages": (d.get("packages") or "").split(),
            "pkg_total": int(d.get("pkg_total", 0)),
            # Formatted here rather than as a Jinja filter: render_page() compiles
            # templates with from_string(), so there is no shared environment to
            # register one on.
            "checked_human": _short_ago(now - checked) if checked else "never",
            # Read from the timer, never hardcoded — see cooldown-updates.sh.
            "next_install": _when(float(d["next_install"]), now) if d.get("next_install") else "",
            "auto_reboot": d.get("auto_reboot", ""),
            "last_result": d.get("last_result", "unknown"),
            "last_run_ago": int(now - float(d["last_run"])) if d.get("last_run") else None,
            "checked_ago": int(now - checked) if checked else None}


AUDIT_STATE = "/var/lib/cooldown-audit.json"
AUDIT_STALE_AFTER = 10 * 86400   # weekly writer; ten days means it stopped


def _audit(now=None):
    """Security-invariant state, written weekly by deploy/cooldown-audit.sh.

    Reports findings rather than repairing them. A watchdog that silently deleted an
    unexpected SSH key would destroy exactly the evidence worth having.
    """
    now = now if now is not None else time.time()
    try:
        with open(AUDIT_STATE) as fh:
            d = json.load(fh)
    except Exception:
        return {"fresh": False, "findings": None, "checked_ago": None,
                "ca_mtime": None, "exposed_ports": "", "journal_persistent": True}
    checked = float(d.get("checked", 0))
    return {"fresh": (now - checked) < AUDIT_STALE_AFTER,
            "findings": int(d.get("findings", 0)),
            # The individual findings, so the page can say what each one is instead of
            # printing a count. This reader rebuilds the record field by field, and the
            # first version of the plain-language page forgot to add this line: the audit
            # wrote the list, the page never received it, and every finding fell back to
            # "a problem this page can't describe yet". The tests passed anyway, because
            # they replaced this function with a fake that already had the list -- testing
            # the template and skipping the one layer that was broken.
            "findings_list": [f for f in (d.get("findings_list") or [])
                              if isinstance(f, dict) and f.get("id")],
            "ca_mtime": d.get("ca_mtime") or None,
            "ssh_keys": int(d.get("ssh_keys", 0)),
            "shell_accounts": d.get("shell_accounts", ""),
            "exposed_ports": (d.get("exposed_ports") or "").strip(),
            "tampered_files": int(d.get("tampered_files", 0)),
            "ts_days": int(d.get("ts_days", -1)),
            "ca_days": int(d.get("ca_days", 0)),
            # Reconciliation: does the box match what was deployed? A dashboard that shows
            # only "audit clean" cannot distinguish a box running the reviewed code from
            # one running whatever was there in June -- which is the state this box was
            # actually in when the review started.
            "deployed_rev": d.get("deployed_rev") or "unknown",
            "deploy_drift": int(d.get("deploy_drift", 0)),
            "manifest_files": int(d.get("manifest_files", 0)),
            "ca_constrained": bool(d.get("ca_constrained", False)),
            "backup_age": int(d.get("backup_age", -1)),
            "mode": d.get("mode", "quick"),
            # -1 until the weekly full tier has run at least once. Unknown is not a pass.
            "backup_restores": int(d.get("backup_restores", -1)),
            # Read from the live rules by the audit, never hardcoded here. The previous
            # hardcoded set claimed port 22 was firewalled for however long it was not
            # (F22), and went stale again the moment the policy became default-deny.
            "fw_policy": d.get("fw_policy", "unknown"),
            "fw_contained": [int(x) for x in (d.get("fw_contained") or "").split() if x.isdigit()],
            # How long ago the weekly tier last proved it, so a carried-forward result
            # cannot masquerade as fresh indefinitely.
            "full_ago": _short_ago(now - float(d["full_checked"])) if d.get("full_checked") else "",
            "checked_human": _short_ago(now - checked) if checked else "never",
            # Defaults to True so an older state file does not read as an alarm.
            "journal_persistent": bool(d.get("journal_persistent", True)),
            "checked_ago": int(now - checked) if checked else None}


def collect_health(max_age=2.0):
    """Snapshot of the box. Cached briefly: the page polls every 4s and several tabs (or a
    hostile same-origin script) would otherwise each spawn ~5 `systemctl` subprocesses per
    hit. Serving a <=2s-old payload keeps the worker threads free for the gate itself."""
    hit = _HEALTH_CACHE.get("d")
    if hit is not None and time.monotonic() - _HEALTH_CACHE.get("t", 0) < max_age:
        return hit
    svc = _services(["cooldown-app", "cooldown-proxy", "cooldown-redirect", "redis-server", "tailscaled"])
    # Read the latest sample rather than taking one. sample_history() on the scheduler is
    # the ONLY caller of _cpu_stats(), because that function measures the delta between
    # its own calls -- a second caller landing a fraction of a second after the first
    # would diff over a near-zero interval and report noise.
    per_core = list(_CPU_HIST[-1]) if _CPU_HIST else []
    agg = _CPU_LATEST.get("agg", 0.0)
    temp = _TEMP_HIST[-1] if _TEMP_HIST else None
    out = {
        "model": _try(lambda: _first_line("/proc/device-tree/model").replace("\x00", ""), "Raspberry Pi"),
        "cpu": {"pct": agg, "per_core": per_core, "load": _try(_loadavg, [0, 0, 0]),
                "cores": os.cpu_count() or 1, "hist": [list(x) for x in _CPU_HIST]},
        "temp_c": temp,
        "temp_hist": list(_TEMP_HIST),
        "updates": _try(_updates, {"fresh": False, "pending": None, "security": None,
                                   "reboot_required": False, "checked_ago": None}),
        "audit": _try(_audit, {"fresh": False, "findings": None, "checked_ago": None,
                               "exposed_ports": "", "journal_persistent": True}),
        "mem": _try(_mem, {"used_mb": 0, "total_mb": 0, "pct": 0}),
        "disk": _try(_disk, {"used_gb": 0, "total_gb": 0, "avail_gb": 0, "pct": 0}),
        "uptime": _try(_uptime, "?"),
        "net": {n: _iface(n) for n in ("eth0", "tailscale0", "wlan0")},
        "power": _try(_power, {"ok": True}),
        "services": svc,
        "services_ok": all(v == "active" for v in svc.values()),
        "errors": error_summary(),
        "procs": _try(_top_processes, []),
        "ports": _try(_listening_ports, []),
        "enforcement": enforcement_status(),
    }
    _HEALTH_CACHE.update(t=time.monotonic(), d=out)
    return out

HEALTH_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <title>Pi Health · Countdown</title>
    <style>
        :root{
            --bg:#0b0d10; --card:#14171d; --line:#232732; --fg:#f4f6f8; --muted:#8b93a0;
            --faint:#5f6773; --go:#3ecf7c; --wait:#f0a63a; --bad:#e5484d;
        }
        *{box-sizing:border-box}
        body{
            margin:0;background:radial-gradient(1100px 560px at 50% -10%,#161a22,var(--bg));
            color:var(--fg);font-family:var(--font,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif);
            -webkit-font-smoothing:antialiased;padding:26px 16px max(26px,env(safe-area-inset-bottom));
            display:flex;justify-content:center;
        }
        .wrap{width:100%;max-width:560px}
        .kicker{display:flex;align-items:center;gap:8px;justify-content:center;font-size:11.5px;
            font-weight:700;letter-spacing:.15em;text-transform:uppercase;color:var(--muted);margin-bottom:18px}
        .kicker .dot{width:7px;height:7px;border-radius:50%;background:var(--go)}
        .board{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px 10px 6px;margin-bottom:12px}
        .board svg{display:block;width:100%;height:auto}
        .caption{text-align:center;font-size:11.5px;color:var(--faint);margin:2px 0 6px}
        /* board line-art */
        .pcb{fill:var(--pcb,#0c1a12);stroke:var(--pcb-line,#2f5d43);stroke-width:1.5}
        .hole{fill:var(--bg);stroke:var(--pcb-line,#2f5d43);stroke-width:1.2}
        .chip{fill:var(--card);stroke:var(--line);stroke-width:1.2}
        .port{fill:var(--bg);stroke:var(--line);stroke-width:1.2}
        .port.dark{fill:#090b0e}
        .pin{stroke:var(--line);stroke-width:2;stroke-dasharray:2 4}
        .lbl{fill:var(--muted);font:600 9px -apple-system,Roboto,Arial,sans-serif;text-anchor:middle}
        .lbl.r{text-anchor:end}
        .ctext{fill:var(--faint);font:700 9px ui-monospace,Menlo,monospace;text-anchor:middle}
        .led{fill:var(--line)}
        /* ethernet — the star: green when the link is up */
        #eth .jack{fill:var(--bg);stroke:var(--line);stroke-width:1.5;transition:.4s}
        #eth.on .jack{fill:var(--go-dim,#123522);stroke:var(--go)}
        #eth.on .lbl{fill:var(--go)}
        #eth.on .led.link{fill:var(--go)}
        #eth.on .led.act{fill:var(--go);animation:blink 1.5s steps(1) infinite}
        @keyframes blink{50%{opacity:.2}}
        /* ethernet unplugged: red + an occasional shake */
        #eth.down .jack{fill:var(--bad-dim,#2e1414);stroke:var(--bad)}
        #eth.down .lbl{fill:var(--bad)} #eth.down .led{fill:var(--bad)}
        #eth.down{animation:shake 1.8s ease-in-out infinite;transform-box:fill-box;transform-origin:center}
        @keyframes shake{0%,86%,100%{transform:translateX(0)}89%{transform:translateX(-2.5px)}92%{transform:translateX(2.5px)}95%{transform:translateX(-1.5px)}}
        @media (prefers-reduced-motion:reduce){ #eth.on .led.act,#eth.down{animation:none} }
        /* SoC tinted by temperature, RAM by memory use */
        #soc,#ram{transition:.5s}
        #soc.cool,#ram.cool{fill:var(--go-dim,#123522);stroke:var(--go)}
        #soc.warm,#ram.warm{fill:var(--wait-dim,#2a2412);stroke:var(--wait)}
        #soc.hot,#ram.hot{fill:var(--bad-dim,#2e1414);stroke:var(--bad)}
        .divln{stroke:var(--line);stroke-width:1}
        /* power connector */
        #pwr{fill:var(--line);transition:.4s} #pwr.on{fill:var(--go)} #pwr.bad{fill:var(--wait)}
        /* metric cards */
        .grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
        @media (max-width:460px){.grid{grid-template-columns:repeat(2,1fr)}}
        .metric{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:13px 13px 12px}
        .mtop{display:flex;align-items:baseline;justify-content:space-between}
        .mk{font-size:11px;color:var(--faint);text-transform:uppercase;letter-spacing:.05em;font-weight:600}
        .mv{font-size:20px;font-weight:700;letter-spacing:-.5px;font-variant-numeric:tabular-nums}
        .metric.cool .mv{color:var(--go)} .metric.warm .mv{color:var(--wait)} .metric.hot .mv{color:var(--bad)}
        .mbig{font-size:19px;font-weight:700;margin-top:6px;letter-spacing:-.4px}
        .bar{background:#0e1116;border-radius:6px;height:7px;overflow:hidden;margin-top:9px}
        .bar i{display:block;height:100%;width:0;background:var(--go);border-radius:6px;transition:width .5s,background .5s}
        .metric.warm .bar i{background:var(--wait)} .metric.hot .bar i{background:var(--bad)}
        .msub{font-size:11.5px;color:var(--faint);margin-top:8px}
        .cpul{display:block;width:100%;height:44px;margin:8px 0 5px}
        .cpul .gl{stroke:#232732;stroke-width:.5;vector-effect:non-scaling-stroke}
        .cpul polyline{fill:none;stroke-width:1.6;vector-effect:non-scaling-stroke;
            stroke-linejoin:round;stroke-linecap:round}
        a.cpulink{display:block;text-decoration:none;color:inherit}
    a.cpulink:hover{border-color:var(--accent)}
    a.cpulink:hover .more{opacity:1}
    .more{opacity:.55;white-space:nowrap}
    .upd-bad{color:var(--wait);font-weight:600}
    .cpukey{display:flex;flex-wrap:wrap;gap:3px 9px;font-size:10.5px;color:var(--muted);
            font-variant-numeric:tabular-nums}
        .cpukey span{display:inline-flex;align-items:center;gap:4px}
        .cpukey i{width:8px;height:2.5px;border-radius:2px;flex:none}
        .spark{display:block;width:100%;height:32px;margin-top:9px}
        .spark polyline{stroke:var(--go);stroke-width:2;fill:none;vector-effect:non-scaling-stroke;stroke-linejoin:round;stroke-linecap:round}
        .metric.warm .spark polyline{stroke:var(--wait)} .metric.hot .spark polyline{stroke:var(--bad)}
        .thru{margin-top:11px;font-size:11.5px;color:var(--faint);font-variant-numeric:tabular-nums;display:flex;gap:16px}
        .thru b{color:var(--fg);font-weight:600}
        .net{margin-top:9px;display:flex;flex-direction:column;gap:7px}
        .nrow{display:flex;align-items:center;gap:7px;font-size:12.5px;color:var(--fg)}
        .nstate,.net .nstate{margin-left:auto;color:var(--muted);font-size:11.5px;font-variant-numeric:tabular-nums}
        .ndot{width:8px;height:8px;border-radius:50%;background:var(--faint);flex:none}
        .ndot.on{background:var(--go);box-shadow:0 0 0 3px rgba(62,207,124,.15)}
        .ndot.off{background:#3a3f4a}
        .svc{display:flex;flex-wrap:wrap;gap:7px;justify-content:center;margin-top:12px}
        .enfbad{margin-top:12px;padding:11px 13px;border-radius:11px;background:#2a1416;
            border:1px solid #7a1f1f;color:#ffd9d9;font-size:12.5px;line-height:1.5;text-align:center}
        .enfbad b{color:#fff}
        .whatsup{margin-top:14px}
        .whatsup summary{font-size:11.5px;color:var(--faint);cursor:pointer;text-align:center;
            list-style:none;padding:6px}
        .whatsup summary::-webkit-details-marker{display:none}
        .plist{width:100%;border-collapse:collapse;font-size:12px;margin-top:8px}
        .plist th{color:var(--faint);font-weight:600;font-size:10.5px;text-align:right;
            padding:4px 6px;border-bottom:1px solid var(--line)}
        .plist td{padding:5px 6px;text-align:right;color:var(--muted);
            font-variant-numeric:tabular-nums}
        .plist th:first-child,.plist td:first-child{text-align:left;color:var(--fg)}
        .plist td.wide{color:var(--bad);font-weight:600}
        .plist td.dim{color:var(--faint)}      /* wide, but firewalled by design */
        .phint{font-size:11px;color:var(--faint);line-height:1.5;margin-top:7px}
        /* Status rows. Three centred fine-print paragraphs had turned into a wall nobody
       read; a fixed label column lets the eye scan down it, and the dot carries state
       so severity is visible before any of the words are. */
    .status{margin-top:18px;padding-top:13px;border-top:1px solid var(--line);
            display:flex;flex-direction:column;gap:10px}
    .srow{display:grid;grid-template-columns:7px 78px 1fr;gap:10px;
          align-items:baseline;font-size:12.5px;line-height:1.45;text-align:left}
    .sdot{width:7px;height:7px;border-radius:50%;background:var(--go);
          align-self:center;flex:none}
    .srow.warn .sdot{background:var(--wait)}
    .srow.bad  .sdot{background:var(--bad)}
    .slabel{color:var(--faint);font-size:10.5px;letter-spacing:.06em;
            text-transform:uppercase;font-weight:600}
    .sval{color:var(--muted)}
    .srow.warn .sval{color:#e8cfa4}
    .srow.bad  .sval{color:#f0c9c9}
    .sval b{color:var(--fg);font-weight:600}
    .sdet{grid-column:3;color:var(--faint);font-size:11px;line-height:1.5;
          word-break:break-word;margin-top:1px}
    @media (max-width:420px){ .srow{grid-template-columns:7px 1fr}
                              .slabel{grid-column:2}
                              .sval,.sdet{grid-column:2} }
    .errline{text-align:center;font-size:11.5px;color:var(--faint);margin-top:10px;line-height:1.5}
        .errline b{color:var(--wait)}
        .errlast{display:block;font-size:11px;color:#4a515c;word-break:break-word}
        .pill{font-size:11px;font-weight:600;padding:6px 10px;border-radius:999px;border:1px solid var(--line);
            display:flex;align-items:center;gap:6px;color:var(--muted)}
        .pill::before{content:"";width:6px;height:6px;border-radius:50%;background:var(--faint)}
        .pill.ok{color:#cfe9d8}.pill.ok::before{background:var(--go)}
        .pill.bad{color:#f0c9c9;border-color:#3a2222}.pill.bad::before{background:var(--bad)}
        .bootwarn{background:rgba(46,20,20,.86);border:1px solid var(--bad);border-radius:14px;
            padding:15px 16px;margin-bottom:12px}
        .bw-t{font-size:14.5px;font-weight:700;color:#ffd9d9}
        .bw-p{font-size:12.5px;line-height:1.5;color:#e0b9b9;margin-top:6px}
        .bw-b{margin-top:11px;width:100%;padding:10px;border-radius:9px;border:1px solid #5c2c2c;
            background:transparent;color:#e0b9b9;font-size:13px;cursor:pointer}
        .foot{display:flex;gap:16px;justify-content:center;margin-top:20px}
        .foot a{font-size:12.5px;color:var(--faint);text-decoration:none}
        .foot a.home{color:var(--fg);font-weight:600}   /* the only link off this origin */
    </style>
</head>
<body>
<div class="wrap">
    <div class="kicker"><span class="dot"></span>{{ d.model }}</div>
    {% if boot_alert %}
    <div class="bootwarn">
        <div class="bw-t">⚠️ This box restarted on {{ boot_alert }}</div>
        <div class="bw-p">If that wasn't you — no power cut, no reboot you asked for — then
            someone had physical access, and the SD card holds the certificate your devices
            trust. See <b>RECOVERY.md</b>.</div>
        <form action="/boot-ack" method="post">
            <button class="bw-b" type="submit">That was me — dismiss</button>
        </form>
    </div>
    {% endif %}
    {% if boot_history %}
    <div class="kicker" style="margin:-6px 0 14px">restarts on record:
      {%- for b in boot_history %} {{ b.when }} ({{ b.ago }}{% if b.planned %}, planned{% endif %}){{ "," if not loop.last }}{% endfor %}
    </div>
    {% endif %}

    <div class="board">
      <svg viewBox="0 0 380 250" role="img" aria-label="Raspberry Pi board">
        <rect class="pcb" x="18" y="34" width="344" height="182" rx="12"/>
        <circle class="hole" cx="32" cy="48" r="5"/>
        <circle class="hole" cx="32" cy="202" r="5"/>
        <circle class="hole" cx="348" cy="202" r="5"/>
        <!-- 40-pin GPIO header -->
        <rect class="port dark" x="46" y="40" width="250" height="15" rx="2"/>
        <line class="pin" x1="52" y1="44.5" x2="290" y2="44.5"/>
        <line class="pin" x1="52" y1="50.5" x2="290" y2="50.5"/>
        <!-- RAM + SoC -->
        <rect id="ram" class="chip {{ ram_class }}" x="60" y="120" width="52" height="44" rx="3"/>
        <text class="ctext" x="86" y="145">RAM</text>
        <rect id="soc" class="chip {{ tclass }}" x="150" y="108" width="72" height="66" rx="6"/>
        <text class="ctext" x="186" y="138">BCM</text>
        <text class="ctext" x="186" y="150">2711</text>
        <!-- Ethernet (the highlight) -->
        <g id="eth" class="{{ eth_state }}">
          <rect class="jack" x="300" y="52" width="68" height="46" rx="4"/>
          <rect class="port dark" x="307" y="62" width="54" height="28" rx="2"/>
          <circle class="led link" cx="307" cy="57" r="3"/>
          <circle class="led act" cx="361" cy="57" r="3"/>
          <text class="lbl r" x="294" y="70">ETH</text>
          <text class="lbl r" x="294" y="83">1 GbE</text>
        </g>
        <!-- USB (two stacked ports each) -->
        <rect class="port dark" x="300" y="110" width="62" height="28" rx="3"/>
        <line class="divln" x1="301" y1="124" x2="361" y2="124"/>
        <text class="lbl r" x="294" y="128">USB 3.0</text>
        <rect class="port dark" x="300" y="144" width="62" height="28" rx="3"/>
        <line class="divln" x1="301" y1="158" x2="361" y2="158"/>
        <text class="lbl r" x="294" y="162">USB 2.0</text>
        <!-- bottom edge: power, HDMI, AV -->
        <text class="lbl" x="83" y="206">PWR</text>
        <rect id="pwr" class="{{ pwr_class }}" x="70" y="210" width="26" height="11" rx="2"/>
        <text class="lbl" x="146" y="206">HDMI</text>
        <rect class="port dark" x="120" y="210" width="22" height="11" rx="2"/>
        <rect class="port dark" x="150" y="210" width="22" height="11" rx="2"/>
        <rect class="port dark" x="196" y="210" width="16" height="11" rx="2"/>
        <text class="lbl" x="204" y="206">AV</text>
        <!-- microSD (left edge) -->
        <rect class="port dark" x="8" y="150" width="12" height="34" rx="2"/>
        <text class="lbl" x="14" y="145">SD</text>
      </svg>
      <div class="caption">Ethernet glows green when it's connected · the chip changes colour as it warms up</div>
    </div>

    <div class="grid">
      <a class="metric cpulink" id="cpuCard" href="/cpu{{ qs }}">
        <div class="mtop"><span class="mk">CPU</span><span class="mv" id="cpuPct">{{ d.cpu.pct }}%</span></div>
        <svg class="cpul" viewBox="0 0 100 40" preserveAspectRatio="none" aria-hidden="true">
          <line class="gl" x1="0" y1="10" x2="100" y2="10"/>
          <line class="gl" x1="0" y1="20" x2="100" y2="20"/>
          <line class="gl" x1="0" y1="30" x2="100" y2="30"/>
          <g id="cpuLines">{% for pts in cpu_lines %}<polyline points="{{ pts }}" style="stroke:{{ cpu_colors[loop.index0 % cpu_colors|length] }}"/>{% endfor %}</g>
        </svg>
        <!-- The live number beside each swatch is the required second cue: cyan and pink
             sit in the CVD floor band, so colour alone must not carry identity. -->
        <div class="cpukey" id="cpuKey">
          {% for c in d.cpu.per_core %}<span><i style="background:{{ cpu_colors[loop.index0 % cpu_colors|length] }}"></i><b>{{ c|round|int }}%</b></span>{% endfor %}
        </div>
        <div class="msub">load <span id="cpuLoad">{{ '%.2f'|format(d.cpu.load[0]) }}</span> · fine under {{ d.cpu.cores }}, one per core · last {{ card_min }} min <span class="more">detail &rsaquo;</span></div>
      </a>
      <div class="metric {{ tclass }}" id="tempCard">
        <div class="mtop"><span class="mk">Temp</span><span class="mv" id="temp">{% if d.temp_c is not none %}{{ d.temp_c }}&deg;C{% else %}&mdash;{% endif %}</span></div>
        <svg class="spark" viewBox="0 0 100 32" preserveAspectRatio="none"><polyline id="tempLine" points="{{ spark_points }}"/></svg>
        <div class="msub">slowed down by heat: <span id="throt">{{ 'no' if d.power.ok else 'YES' }}</span> &middot; that starts at 80&deg;C</div>
      </div>
      <div class="metric {{ mcard }}" id="memCard">
        <div class="mtop"><span class="mk">Memory</span><span class="mv" id="memPct">{{ d.mem.pct }}%</span></div>
        <div class="bar"><i id="memBar" style="width:{{ d.mem.pct }}%"></i></div>
        <div class="msub"><span id="memText">{{ d.mem.used_mb }} / {{ d.mem.total_mb }} MB</span></div>
      </div>
      <div class="metric {{ dcard }}" id="diskCard">
        <div class="mtop"><span class="mk">Disk</span><span class="mv" id="diskPct">{{ d.disk.pct }}%</span></div>
        <div class="bar"><i id="diskBar" style="width:{{ d.disk.pct }}%"></i></div>
        <div class="msub"><span id="diskText">{{ d.disk.used_gb }} / {{ d.disk.total_gb }} GB</span></div>
      </div>
      <div class="metric">
        <div class="mtop"><span class="mk">Uptime</span></div>
        <div class="mbig" id="uptime">{{ d.uptime }}</div>
        <div class="msub">since boot</div>
      </div>
      <div class="metric">
        <div class="mtop"><span class="mk">Network</span></div>
        <div class="net">
          <div class="nrow"><span class="ndot {{ 'on' if d.net.eth0 and d.net.eth0.up else 'off' }}" id="ndot_eth0"></span>Ethernet<span class="nstate" id="st_eth0">{% if d.net.eth0 and d.net.eth0.up %}Up{% if d.net.eth0.speed %} · {{ d.net.eth0.speed }}M{% endif %}{% else %}Down{% endif %}</span></div>
          <div class="nrow"><span class="ndot {{ 'on' if d.net.tailscale0 and d.net.tailscale0.up else 'off' }}" id="ndot_tailscale0"></span>Tailscale<span class="nstate" id="st_tailscale0">{% if d.net.tailscale0 and d.net.tailscale0.up %}Up{% else %}Down{% endif %}</span></div>
          <div class="nrow"><span class="ndot {{ 'on' if d.net.wlan0 and d.net.wlan0.up else 'off' }}" id="ndot_wlan0"></span>Wi-Fi<span class="nstate" id="st_wlan0">{% if d.net.wlan0 and d.net.wlan0.up %}Up{% else %}Off{% endif %}</span></div>
        </div>
        <div class="thru">eth0<span id="rx">&darr; &mdash;</span><span id="tx">&uarr; &mdash;</span></div>
      </div>
    </div>

    <div class="svc">
      {% for name, state in d.services.items() %}
      <span class="pill {{ 'ok' if state=='active' else 'bad' }}" id="svc_{{ name }}">{{ name }}</span>
      {% endfor %}
    </div>

    {% if not d.enforcement.ok %}
    <div class="enfbad">&#9888;&#65039; <b>Time is not being charged.</b> Pages are loading on a
      gated site but nothing has been counted for {{ (d.enforcement.charge_ago // 60) if d.enforcement.charge_ago else 'ever' }}m.
      The injected timer is not reporting &mdash; your budget is not draining.</div>
    {% endif %}

    <!-- Collapsed by default: on a good day none of this needs looking at, and the page
         is already dense. One tap when something feels wrong. -->
    <details class="whatsup">
      <summary>What's running</summary>
      <table class="plist">
        <tr><th>Process</th><th>Mem</th><th>CPU</th></tr>
        {% for pr in d.procs %}
        <tr><td>{{ pr.name }}</td><td>{{ pr.mb }} MB</td><td>{{ pr.pct }}%</td></tr>
        {% endfor %}
      </table>
      <div class="phint">The biggest programs by memory. The Pi runs many more than this, but
        almost all of them are the system itself sitting idle.</div>
      <table class="plist">
        <tr><th>Waiting for connections</th><th>Who can reach it</th></tr>
        {% for pt in d.ports %}
        {#- The class logic is unchanged and is what the tests pin: a wide bind the firewall
            contains is dim, one it does not is flagged, and an unknown firewall flags
            everything. Only the words changed. "all interfaces" read as "anyone can reach
            this" when the truth was usually "only Tailscale can, because of the firewall". -#}
        <tr><td>{{ pt.port }} · {{ pt.what or 'unrecognised' }}</td>
            <td class="{{ 'wide' if pt.rank == 0 and pt.port not in firewalled else 'dim' if pt.rank == 0 else '' }}">
              {%- if pt.rank == 0 -%}
                {%- if not fw_known %}unknown, the firewall hasn't reported
                {%- elif pt.port in firewalled %}Tailscale only, via the firewall
                {%- else %}your whole network{% endif -%}
              {%- else -%}{{ pt.get('reach') or pt.scope }}{%- endif -%}
            </td></tr>
        {% endfor %}
      </table>
      {% if not fw_known %}<div class="phint"><span class="upd-bad">Firewall state unknown</span>
        &mdash; the hourly audit has not reported, so nothing below can be called contained.</div>{% endif %}
      <div class="phint"><b>"Tailscale only" and "this Pi only" are what you want.</b> A few
        programs, like the proxy and remote login, can't be told to listen on just one network,
        so the firewall does it for them instead; that's the "via the firewall" rows, and it's
        normal. <b>Worth a closer look:</b> anything that says "your whole network", or this
        dashboard ever becoming reachable more widely than Tailscale. Unrecognised ports that
        only Tailscale can reach are usually Tailscale's own background service.</div>
    </details>

    <!-- System status. Was three centred fine-print paragraphs; the information was
         all there and none of it was being read. Same facts, scannable. -->
    <div class="status">

      <!-- Swallowed errors. Silence here used to mean "fine" and "broken" equally.
           A COUNT ALONE was the next version of that problem: "5 in the proxy" told you
           something happened, not what, not whether it is still happening, and not what
           you were supposed to do about it. All three are answerable from data the box
           already had -- proxy_last_error has been written since _note_error existed and
           was read by nothing. -->
      {# Errors, said so a person can act on it. The old row printed "0 ... 0 ... (18
         lifetime)" and "budget_handler: ReadTimeout, 3444m ago": three numbers with no
         statement of which one mattered, an exception name, and 2.4 days written as
         minutes. It now leads with whether anything is wrong, says what the last error
         actually was, and always ends in what to do -- including "nothing", because that
         is usually the answer and a warning without one teaches you to ignore warnings. #}
      {#- Without a since-restart baseline for the proxy, its lifetime errors might all be
          current, so they are COUNTED rather than dropped. The first version of this row
          added only the since-restart figure and silently lost the proxy's errors whenever
          that baseline was missing. -#}
      {%- set pk = d.errors.get('proxy_base_known') -%}
      {%- set proxy_now = (d.errors.get('proxy_since_start') or 0) if pk else (d.errors.get('proxy') or 0) -%}
      {%- set now_n = (d.errors.get('total') or 0) + proxy_now -%}
      <div class="srow {{ 'bad' if now_n else 'ok' }}">
        <span class="sdot"></span><span class="slabel">Errors</span>
        <span class="sval">
          {%- if now_n -%}<b>{{ now_n }}</b> error{{ '' if now_n == 1 else 's' }}{% if pk %} since the last restart{% endif %}
          {%- else -%}No errors{% if pk %} since the last restart{% endif %}{%- endif -%}
        </span>
        <span class="sdet">
          {%- if d.errors.get('proxy_last') %}The last one was {{ d.errors.get('proxy_last_ago') | ago }}:
            {{ d.errors.proxy_last | plain_error }}.
          {%- elif d.errors.last %}The last one: {{ d.errors.last | plain_error }}.{% endif %}
          {% if now_n -%}
          <b>What to do:</b> watch the number for a minute. If it keeps climbing, something is
          broken right now, so check the app and proxy are running. If it stays put, these
          were handled without crashing anything and there's nothing to do. A restart or
          deploy always causes a short burst of these, and they mean nothing.
          {%- elif pk and d.errors.get('proxy') -%}
          {{ d.errors.proxy }} over the proxy's whole life, every one handled. <b>Nothing to do.</b>
          {%- else -%}<b>Nothing to do.</b>{%- endif -%}
        </span>
      </div>

      <!-- Patch state, and crucially HOW it gets applied. Previously answerable only by
           SSHing in, which is why nobody noticed apt's timer had been dead for ten days.
           The schedule is read from the timer, never hardcoded here. -->
      {% set u = d.updates %}
      {% set ujam = u.fresh and (not u.get('boot_ok', True) or u.get('stuck_jobs', 0)) %}
      <div class="srow {{ 'bad' if (ujam or not u.fresh or u.reboot_required or not u.get('apt_ok', True)) else ('warn' if u.security else ('warn' if u.pending else 'ok')) }}">
        <span class="sdot"></span><span class="slabel">Updates</span>
        <span class="sval">
          {%- if ujam -%}
          Boot never completed &mdash; scheduled jobs are queued and will not run
          {%- elif not u.fresh -%}
          Update status unknown
          {%- elif u.reboot_required -%}
          Reboot required to finish a kernel update
          {%- elif not u.get('apt_ok', True) -%}
          apt could not read the package lists &mdash; pending count unknown
          {%- elif u.pending -%}
          <b>{{ u.pending }}</b> pending{% if u.security %}, <b>{{ u.security }}</b> security{% endif %}
          {%- else -%}
          Up to date{%- endif -%}
        </span>
        <span class="sdet">
          {%- if ujam -%}
          {% if u.get('stuck_jobs', 0) %}{{ u.stuck_jobs }} scheduled job{{ '' if u.stuck_jobs == 1 else 's' }} started but never finished. {% endif %}So the numbers above can't be trusted right now.
          {%- elif not u.fresh -%}
          The hourly update check hasn't reported{% if u.checked_ago %} in {{ (u.checked_ago // 3600) }} hours{% endif %}, so this may be out of date.
          {%- else -%}
          {% if u.pending %}Installs automatically{% if u.next_install %} {{ u.next_install }}{% endif %}{%
            if u.auto_reboot and u.reboot_required %}, and will restart at {{ u.auto_reboot }} to finish{%
            elif u.auto_reboot %}, and restarts at {{ u.auto_reboot }} only if an update needs it{% endif %}.
          {% else %}Checked {{ u.checked_human }}. Next install{% if u.next_install %} {{ u.next_install }}{% endif %}.{% endif %}
          {%- if u.packages %} Waiting: {{ u.packages|join(', ') }}{%
            if u.pkg_total > u.packages|length %} and {{ u.pkg_total - u.packages|length }} more{% endif %}.{% endif -%}
          {%- if u.last_result and u.last_result != 'success' %} The last update attempt didn't succeed ({{ u.last_result }}).{% endif -%}
          {%- endif -%}
        </span>
      </div>

      {# Security, and everything else the hourly audit checks. The old row said
         "1 audit finding" under Security and "Details: journalctl -t cooldown-audit", so the
         owner had to open a terminal to learn what their own dashboard was warning about --
         and the finding was a missing "was it worth it?" answer, which is not a security
         matter at all. Findings now arrive with an id; FINDINGS turns each into what is
         wrong, why it matters and what to do, and only the security ones sit under this
         heading. The rest get their own rows, amber rather than red where that is honest.
         Commit hashes are gone from the page (they are in ?fmt=json for anyone reviewing):
         "mixed(2): b85e710 2e17679" told a reader nothing. #}
      {%- macro finding(f) -%}
        <span class="fnd"><span class="fnd-t">{{ f.title }}</span> {{ f.meaning }}
          <b>What to do:</b> {{ f.action }}
          {%- if f.detail %}<span class="fnd-d">{{ f.detail }}</span>{% endif %}</span>
      {%- endmacro -%}
      <style>
        .fnd{display:block;margin:6px 0 10px}
        .fnd-t{display:block;color:var(--fg);font-weight:600}
        .fnd-d{display:block;margin-top:3px;font-family:ui-monospace,monospace;font-size:10.5px;opacity:.7}
      </style>
      {% set a = d.audit %}
      <div class="srow {{ 'bad' if (not a.fresh or fx.security) else 'ok' }}">
        <span class="sdot"></span><span class="slabel">Security</span>
        <span class="sval">
          {%- if not a.fresh -%}The security check hasn't run{% if a.get('checked_ago') %} in
            {{ a.get('checked_ago') // 86400 }} days{% endif %}
          {%- elif fx.security -%}<b>{{ fx.security | length }}</b> security
            problem{{ '' if fx.security | length == 1 else 's' }}
          {%- else -%}No security problems{%- endif -%}
        </span>
        <span class="sdet">
          {%- if not a.fresh -%}It normally runs every hour. <b>What to do:</b> on the Pi,
            <code>sudo systemctl start cooldown-audit-quick</code>.
          {%- elif fx.security -%}{% for f in fx.security %}{{ finding(f) }}{% endfor %}
          {%- else -%}Checked {{ a.get('checked_ago') | ago }}. Your master key is untouched
            {%- if a.get('ca_constrained') %} and restricted to your sites{% endif %}, and the firewall
            is on.{% if a.get('manifest_files') and not a.get('deploy_drift') %} The Pi is
            running exactly the code you deployed.{% endif %}
            {%- if a.get('ca_days', 0) > 0 %} The key is good for another
            {{ a.get('ca_days') | span }}{% if a.get('ts_days', -1) > 0 %}, and your Tailscale
            login for another {{ a.get('ts_days') | span }}{% endif %}.{% endif %}
          {%- endif -%}
        </span>
      </div>
      {% for cat in ('health', 'watchers', 'features') %}{% if fx[cat] %}
      <div class="srow {{ 'warn' if cat == 'features' else 'bad' }}">
        <span class="sdot"></span><span class="slabel">{{ fx_labels[cat] }}</span>
        <span class="sval"><b>{{ fx[cat] | length }}</b> thing{{ '' if fx[cat] | length == 1
          else 's' }} to look at</span>
        <span class="sdet">{% for f in fx[cat] %}{{ finding(f) }}{% endfor %}</span>
      </div>
      {% endif %}{% endfor %}
      <!-- Where the curfew thinks you are. Rendered only when it is NOT the box's own
           clock, so at home this row does not exist and cannot become wallpaper. -->
      {# The heartbeat. The one row here that shows while HEALTHY, which breaks this
         page's own rule that a status is rendered only when something is wrong -- a green
         "alerts fine" every day is how you stop reading rows. A trace is different from a
         row: the rhythm is read at a glance rather than read at all, and a flatline is
         visually loud in a way no line of text is. Shape carries the meaning, so it
         survives colour-blindness: spikes are alive, a straight line is not. #}
      {% if dm %}
      <style>
        .ecg-wrap{margin:14px 0 6px}
        .ecg{width:100%;height:56px;display:block;overflow:visible}
        .ecg-base{stroke:var(--line);stroke-width:1;stroke-dasharray:2 4}
        .ecg-trace{fill:none;stroke-width:1.7;stroke-linejoin:round;stroke-linecap:round}
        .ecg-ok .ecg-trace,.ecg-ok .ecg-dot{stroke:var(--go);fill:var(--go)}
        .ecg-ok .ecg-trace{fill:none}
        .ecg-flat .ecg-trace{stroke:var(--bad)}
        .ecg-flat .ecg-dot{fill:var(--bad)}
        .ecg-sweep{fill:var(--fg);opacity:.06}
        .ecg-cap{font-size:12px;color:var(--muted);display:flex;justify-content:space-between;gap:8px}
        .ecg-cap b{color:var(--bad);letter-spacing:.08em}
        /* Only transform and opacity animate, on a promoted layer. Animating the path or
           its stroke repaints the whole trace every frame -- the frost overlay taught this
           page that lesson by making it scroll at a crawl. */
        @keyframes ecg-sweep{from{transform:translateX(0)}to{transform:translateX(660px)}}
        @keyframes ecg-beat{0%,100%{opacity:1}50%{opacity:.25}}
        .ecg-ok .ecg-sweep{animation:ecg-sweep 4s linear infinite;will-change:transform}
        .ecg-ok .ecg-dot{animation:ecg-beat 1.1s ease-in-out infinite;will-change:opacity}
        .ecg-flat .ecg-dot{animation:ecg-beat .5s steps(1) infinite}
        @media (prefers-reduced-motion:reduce){.ecg-sweep,.ecg-dot{animation:none!important}}
      </style>
      <div class="ecg-wrap">
        {{ dm_svg }}
        <div class="ecg-cap">
          {% if dm.flat %}<span><b>FLATLINE</b> &middot; {% if dm.last %}no ping for
            {{ dm.age // 60 }} min &mdash; the far end will fire{% else %}no pings in the last
            3 hours{% endif %}</span>
          {% else %}<span>dead-man's switch &middot; {{ dm.count }} beat{{ '' if dm.count == 1 else 's' }} in 3h &middot;
            last {{ dm.age // 60 }} min ago</span>{% endif %}
          <span>3h ago &rarr; now</span>
        </div>
      </div>
      {% endif %}
      {# The dead-man's switch. Same rule: only shown when it is not healthy. Unlike the
         alert channel this one cannot fail quietly at the far end -- stopped pings ARE
         the alarm -- but it CAN fail to have been set up, or its timer can stop, and both
         of those look like calm from here. #}
      {% if a.get('manifest_files') and not a.get('deadman_ok', True) %}
      <div class="row">
        <span class="k">Dead-man</span>
        <span class="v">{% if a.get('deadman_age', -1) < 0 %}<b>not pinging</b> &middot; nothing off this box
          would notice it going quiet{% else %}<b>stale</b> &middot; last ping
          {{ (a.deadman_age // 60) }} min ago, expected every 5{% endif %}</span>
      </div>
      {% endif %}
      {# The off-box channel. Shown only when it is NOT healthy: a green row saying
         "alerts fine" every day is how you stop reading rows. Since a planned restart no
         longer alerts, the ABSENCE of a notification carries meaning, and it carries none
         if the channel is dead.

         A Jinja comment, not an HTML one, so it never reaches the browser. The HTML
         version shipped this reasoning into the page source and tripped
         test_health_page_does_not_invent_a_schedule_it_does_not_know, which forbids the
         word the comment happened to use. Developer commentary has no business in a
         rendered page either way. #}
      {% if alert.get('state') and not alert.get('ok') %}
      <div class="row">
        <span class="k">Alerts</span>
        <span class="v"><b>{{ alert.state }}</b> &middot; {{ alert.detail }}</span>
      </div>
      {% endif %}
      {% if tz.get('travelling') or tz.get('pending') %}
      <div class="row">
        <span class="k">Location</span>
        <span class="v">
          {%- if tz.travelling %}curfew on <code>{{ tz.policy }}</code>
            {%- if tz.accounting != tz.policy %} &middot; books still on
              <code>{{ tz.accounting or 'box clock' }}</code> until the next daily reset{% endif -%}
          {%- else %}curfew on the box's own clock{% endif -%}
          {%- if tz.pending %} &middot; <b>{{ tz.pending.zone }}</b> reported, adopting in
            {{ (tz.pending.ready_in // 60) }} min{% endif -%}
        </span>
      </div>
      {% endif %}

      <!-- Backup gets its own row: "it ran" and "it restores" are different claims. -->
      {% if a.get('backup_age', -1) >= 0 or a.get('backup_restores', -1) >= 0 %}
      <div class="srow {{ 'bad' if a.get('backup_restores', -1) == 0 else ('warn' if a.get('backup_age', 0) > 2 else 'ok') }}">
        <span class="sdot"></span><span class="slabel">Backup</span>
        <span class="sval">
          {%- if a.get('backup_restores', -1) == 0 -%}restore FAILED
          {%- elif a.get('backup_age', -1) == 0 -%}made today
          {%- elif a.get('backup_age', -1) == 1 -%}made yesterday
          {%- elif a.get('backup_age', -1) > 1 -%}{{ a.backup_age }} days old
          {%- else -%}unknown{%- endif -%}
        </span>
        <span class="sdet">
          {%- if a.get('backup_restores', -1) == 1 %}Tested {% if a.get('full_ago') %}{{ a.full_ago }}{% else %}recently{% endif %}: it really does bring your data back, not just exist.
          {%- elif a.get('backup_restores', -1) == 0 %}The newest backup exists but wouldn't bring your data back. <b>What to do:</b> check the backup job's log on the Pi, and fix it before you need it.
          {%- else %}Not tested yet this week. A weekly check makes sure it can actually be restored.{% endif -%}
        </span>
      </div>
      {% endif %}

    </div>

    <div class="foot">{% if back_url %}<a class="home" href="{{ back_url }}">&larr; {{ back_label }}</a>{% endif %}<a href="/stats{{ qs }}">Usage stats</a><a href="/devices{{ qs }}">Devices</a><a href="/health{{ qs }}">Refresh</a></div>
</div>
{% raw %}
<script>
(function(){
    var TOK=(document.querySelector('meta[name="cd-tok"]')||{}).content||"";
      var FEED=(document.querySelector('meta[name="cd-feed"]')||{}).content||"/budget/feed";
    function $(id){ return document.getElementById(id); }
    function set(id,t){ var e=$(id); if(e) e.textContent=t; }
    function width(id,p){ var e=$(id); if(e) e.style.width=Math.max(0,Math.min(100,p))+"%"; }
    function tclass(t){ return t==null?"off":(t<=65?"cool":(t<=78?"warm":"hot")); }   // 80C = throttle
    function net(o){ if(!o) return "n/a"; if(!o.up) return "Down"; return o.speed?("Up · "+o.speed+"M"):"Up"; }
    function dot(id,on){ var e=$(id); if(e) e.className="ndot "+(on?"on":"off"); }

    function pclass(p){ return p<70?"cool":(p<85?"warm":"hot"); }
    function cardcls(p){ return p<70?"":(p<85?"warm":"hot"); }
    function rate(b){ if(b==null) return "—"; if(b<1024) return b+" B/s"; if(b<1048576) return (b/1024).toFixed(b<10240?1:0)+" KB/s"; return (b/1048576).toFixed(1)+" MB/s"; }
    function spark(hist){
        var pts=(hist||[]).slice(-40); if(!pts.length) return "";
        if(pts.length===1){ pts=[pts[0],pts[0]]; }
        var n=pts.length,lo=30,hi=85,w=100,h=32,out=[];
        for(var i=0;i<n;i++){ var x=w*i/(n-1),y=h-Math.max(0,Math.min(1,(pts[i]-lo)/(hi-lo)))*h; out.push(x.toFixed(1)+","+y.toFixed(1)); }
        return out.join(" ");
    }
    function update(d){
        set("cpuPct", d.cpu.pct+"%"); set("cpuLoad", d.cpu.load[0].toFixed(2));
        var COL=__CPU_COLORS__;
        var g=$("cpuLines"), rows=((d.cpu&&d.cpu.hist)||[]).filter(function(r){return r&&r.length;}).slice(-__CPU_CARD__);
        if(g && rows.length){
            if(rows.length===1) rows=rows.concat(rows);
            var nc=Math.max.apply(null, rows.map(function(r){return r.length;}));
            if(g.children.length!==nc){
                g.innerHTML="";
                for(var c=0;c<nc;c++){
                    var pl=document.createElementNS("http://www.w3.org/2000/svg","polyline");
                    pl.style.stroke=COL[c%COL.length]; g.appendChild(pl);
                }
            }
            for(var c=0;c<nc;c++){
                var pts=[];
                for(var i=0;i<rows.length;i++){
                    var v=Math.max(0,Math.min(100, rows[i][c]||0));
                    pts.push((100*i/(rows.length-1)).toFixed(1)+","+(40-v/100*40).toFixed(1));
                }
                g.children[c].setAttribute("points", pts.join(" "));
            }
        }
        var key=$("cpuKey");
        if(key && d.cpu.per_core){
            if(key.children.length!==d.cpu.per_core.length)
                key.innerHTML=d.cpu.per_core.map(function(_,i){
                    return '<span><i style="background:'+COL[i%COL.length]+'"></i><b></b></span>'; }).join("");
            d.cpu.per_core.forEach(function(c,i){
                var b=key.children[i]&&key.children[i].querySelector("b");
                if(b) b.textContent=Math.round(c)+"%";
            });
        }
        if(d.temp_c!=null){
            set("temp", d.temp_c+"°C");
            var soc=$("soc"); if(soc) soc.setAttribute("class","chip "+tclass(d.temp_c));
            var tc=$("tempCard"); if(tc) tc.className="metric "+tclass(d.temp_c);
        }
        var line=$("tempLine"); if(line && d.temp_hist) line.setAttribute("points", spark(d.temp_hist));
        set("throt", d.power && d.power.ok ? "no" : "YES");
        set("memPct", d.mem.pct+"%"); width("memBar", d.mem.pct);
        set("memText", d.mem.used_mb+" / "+d.mem.total_mb+" MB");
        var ram=$("ram"); if(ram) ram.setAttribute("class","chip "+pclass(d.mem.pct));
        var mc=$("memCard"); if(mc) mc.className="metric "+cardcls(d.mem.pct);
        set("diskPct", d.disk.pct+"%"); width("diskBar", d.disk.pct);
        set("diskText", d.disk.used_gb+" / "+d.disk.total_gb+" GB");
        var dc=$("diskCard"); if(dc) dc.className="metric "+cardcls(d.disk.pct);
        set("uptime", d.uptime);
        var e=d.net.eth0, ts=d.net.tailscale0, wl=d.net.wlan0;
        var eth=$("eth"); if(eth) eth.setAttribute("class", e&&e.up?"on":(e?"down":"off"));
        dot("ndot_eth0", e&&e.up); set("st_eth0", net(e));
        dot("ndot_tailscale0", ts&&ts.up); set("st_tailscale0", ts&&ts.up?"Up":"Down");
        dot("ndot_wlan0", wl&&wl.up); set("st_wlan0", wl&&wl.up?"Up":"Off");
        if(e){ var rx=$("rx"), tx=$("tx"); if(rx) rx.innerHTML="↓ <b>"+rate(e.rx_bps)+"</b>"; if(tx) tx.innerHTML="↑ <b>"+rate(e.tx_bps)+"</b>"; }
        var pwr=$("pwr"); if(pwr) pwr.setAttribute("class", d.power&&d.power.ok?"on":"bad");
        Object.keys(d.services||{}).forEach(function(s){ var el=$("svc_"+s); if(el) el.className="pill "+(d.services[s]==="active"?"ok":"bad"); });
    }
    function poll(){ fetch("/health?fmt=json&t="+TOK+"&_="+Date.now(),{cache:"no-store"}).then(function(r){ return r.json(); }).then(update).catch(function(){}); }
    setInterval(poll, 4000);
    document.addEventListener("visibilitychange", function(){ if(!document.hidden) poll(); });
    poll();
})();
</script>
{% endraw %}
</body>
</html>
"""

@app.route('/health')
def health():
    d = collect_health()
    if request.args.get("fmt") == "json":
        return jsonify(d)
    eth = d["net"].get("eth0")
    eth_state = "on" if (eth and eth["up"]) else ("down" if eth else "off")
    mem_pct, disk_pct = d["mem"].get("pct", 0), d["disk"].get("pct", 0)
    # Cards stay neutral until high, then warn — but the RAM chip always glows (cool too).
    card = lambda p: "" if p < 70 else ("warm" if p < 85 else "hot")
    ts = _try(boot_watch)
    boot_alert = time.strftime("%a %-d %b, %-I:%M %p", local_policy(float(ts))) if ts else None
    return render_page(HEALTH_PAGE,
        d=d, boot_alert=boot_alert, boot_history=_try(boot_history, []),
        tz=_try(tz_state, {}) or {},
        fx=_try(lambda: explain_findings(d.get("audit")),
                {k: [] for k in FINDING_CATEGORIES}),
        fx_labels=FINDING_CATEGORIES,
        dm=(_dm := _try(deadman_trace, None)),
        dm_svg=_try(lambda: deadman_svg(_dm), "") if _dm else "",
        alert=_try(alert_state, {}) or {},
        cpu_lines=_cpu_lines(d["cpu"].get("hist", [])[-CPU_CARD_SAMPLES:]),
        cpu_colors=CPU_LINE_COLORS,
        card_min=max(1, round(CPU_CARD_SAMPLES * 4 / 60)),
        # Ports the redirect script scopes to tailscale0 + loopback. Wide here is the
        # documented design, not a finding, so it must not render as an alarm.
        # Derived, not asserted. With no audit report we pass an empty set, so wildcard
        # ports render as "wide" rather than being quietly called contained -- erring
        # toward the alarming reading, as every other unknown on this page does.
        firewalled=set(_try(lambda: _audit().get("fw_contained") or [], [])),
        fw_known=bool(_try(lambda: _audit().get("fw_policy") not in (None, "", "unknown"), False)),
        tclass=_temp_class(d["temp_c"]),
        eth_state=eth_state,
        ram_class=_pct_class(mem_pct),
        mcard=card(mem_pct), dcard=card(disk_pct),
        pwr_class="on" if d["power"].get("ok") else "bad",
        spark_points=_spark_points(d["temp_hist"]))

def _acct_counters():
    """Encrypted vs unencrypted bytes seen by the Pi, from the observational TRAFFIC_ACCT
    chain (mangle table): :443 = TLS (encrypted), :80 + :53 = HTTP + DNS (plaintext).

    STRICTLY READ-ONLY. The chain is created by the root-run redirect script at boot, not
    here: an earlier version rebuilt it inline, which meant an unauthenticated GET could
    trigger privileged firewall *writes* and spawn ~10 sudo processes per request. The app
    now only ever runs this one read, which is all `sudoers.d/cooldown` permits.

    Called ONLY by sample_acct(), on the scheduler. Nothing on a request path may call this
    or anything else that reaches sudo — see the note in sample_acct()."""
    out = subprocess.run(["sudo", "-n", "iptables", "-t", "mangle", "-nvxL", "TRAFFIC_ACCT"],
                         capture_output=True, text=True, timeout=3).stdout
    enc = unenc = 0
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 8 or not parts[1].isdigit():
            continue
        b = int(parts[1])                       # column 2 = bytes
        if "dpt:443" in line:
            enc += b
        elif "dpt:80" in line or "dpt:53" in line:
            unenc += b
    return enc, unenc

def sample_acct():
    """Turn the cumulative TRAFFIC_ACCT counters into a bytes/sec rate on a fixed cadence,
    so /feed can answer from memory instead of forking.

    Two defects, one fix. /feed is polled every 2-4s by every open page and ran a `sudo`
    per request: 3,620 invocations an hour measured on the box, 34% of all journal lines,
    on a journal already at its 200M cap with a ~47 hour window. And the rate was computed
    between consecutive *requests*, so dt was "however long since someone last polled" — a
    different window every time, and with two pollers open the 0.3s guard made one of them
    report zero while resetting the other's baseline.

    Same argument as sample_history(), one metric over: a rate measured between its own
    calls is honest, and a reading taken only while someone is watching is not a reading.
    """
    enc, unenc = _try(_acct_counters, (0, 0))
    now = time.monotonic()
    prev = _FEED_PREV.get("v")
    if prev and now - prev[0] >= 0.3:
        dt = now - prev[0]
        _ACCT_RATE["enc"] = max(0, round((enc - prev[1]) / dt))
        _ACCT_RATE["unenc"] = max(0, round((unenc - prev[2]) / dt))
    _FEED_PREV["v"] = (now, enc, unenc)


# Registered here, not beside the other jobs, because it needs _acct_counters — defined
# just above. scheduler.start() has already run; APScheduler accepts jobs on a running
# scheduler, and doing it this way avoids the forward reference the other jobs live with.
scheduler.add_job(sample_acct, 'interval', seconds=ACCT_SAMPLE_SECS, max_instances=1,
                  coalesce=True, next_run_time=datetime.now())

# Every 5 minutes, not hourly: systemd writes the schedule ~45 minutes ahead, and the
# announcement is worthless if it lands after the reboot it describes. Cheap -- it reads
# one file that usually does not exist, and only sends when the schedule is new.
#
# Registered down here, beside the other late job, because add_job resolves the name at
# import: putting it next to daily_reset (line ~3400) raised NameError, since
# announce_planned_reboot is defined several hundred lines further down.
scheduler.add_job(announce_planned_reboot, 'interval', minutes=5, max_instances=1,
                  coalesce=True)
# Hourly, but alert_probe() itself enforces the weekly spacing. Putting the interval here
# instead would mean a restart resets the clock, and this box restarts for kernel updates
# -- a probe that only fires after 7 uninterrupted days could go a long time without ever
# firing, which is exactly the silent-nothing-happened failure it exists to detect.
scheduler.add_job(alert_probe, 'interval', hours=1, max_instances=1, coalesce=True)


@app.route('/feed')
def feed():
    # Encrypted vs unencrypted bytes/sec, driving the packet-feed background (green = TLS,
    # red = the plaintext DNS/HTTP that actually leaves your network in the clear).
    #
    # Reads what the sampler left and touches nothing else: no subprocess, no sudo, no
    # privilege on a request path. test_feed_does_no_privileged_work asserts that, because
    # the whole point of this route's history is that it used to.
    return jsonify({"enc": _ACCT_RATE["enc"], "unenc": _ACCT_RATE["unenc"]})

# ---------------------------------------------------------------------------
# Devices page: the phone + laptop as the Pi sees them over Tailscale. Everything
# comes from `tailscale status --json` (per-peer online/OS/traffic/last-seen); no
# personal identifiers are baked in — device names are read live.
# ---------------------------------------------------------------------------

_TS_PREV = {}   # tailscale IP -> (monotonic_t, rx, tx) for per-device throughput

def _ts_status():
    out = subprocess.run(["tailscale", "status", "--json"],
                         capture_output=True, text=True, timeout=4).stdout
    return json.loads(out)

def _dev_name(p):
    h = p.get("HostName") or ""
    if h and h.lower() != "localhost":
        return h
    dns = (p.get("DNSName") or "").split(".")[0]
    return dns or (p.get("TailscaleIPs") or ["device"])[0]

# E-readers report their OS as plain "linux", so by OS alone a Kindle is a computer --
# and it took the laptop's slot on the board whenever the laptop was asleep, or whenever
# both were offline, since "kindle" sorts before most laptop names. The hostname is the
# only signal Tailscale gives, so match on it.
_READER_NAMES = ("kindle", "kobo", "remarkable", "boox", "pocketbook")

def _dev_kind(os_, name=""):
    if (os_ or "").lower() in ("ios", "android", "ipados"):
        return "phone"
    if any(w in (name or "").lower() for w in _READER_NAMES):
        return "reader"
    return "computer"

def _fmt_bytes(n):
    if n is None:
        return "—"
    for unit, div in (("GB", 1073741824), ("MB", 1048576), ("KB", 1024)):
        if n >= div:
            return (f"{n/div:.1f} {unit}" if unit != "KB" else f"{n/div:.0f} {unit}")
    return f"{n} B"

def _since(iso):
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        s = (datetime.now(timezone.utc) - dt).total_seconds()
    except Exception:
        return ""
    if s < 0:
        return "just now"
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= n:
            return f"{int(s // n)}{unit} ago"
    return f"{int(s)}s ago"

def _device(p):
    ip = (p.get("TailscaleIPs") or [""])[0]
    rx, tx = p.get("RxBytes", 0), p.get("TxBytes", 0)     # Pi<-peer, Pi->peer
    down_bps = up_bps = None                               # device-centric: down = Pi->device
    now = time.monotonic()
    prev = _TS_PREV.get(ip)
    if prev and now - prev[0] >= 0.5:
        dt = now - prev[0]
        up_bps = max(0, round((rx - prev[1]) / dt))
        down_bps = max(0, round((tx - prev[2]) / dt))
    _TS_PREV[ip] = (now, rx, tx)
    # Online = control-plane heartbeat; Active = currently passing packets. A directly-
    # connected peer (especially same-LAN) can read Online=false while still Active with
    # traffic flowing over the WireGuard path — so count "actively passing data" as
    # connected too, else it shows the nonsensical "offline, but downloading".
    online = bool(p.get("Online") or p.get("Active"))
    return {
        "name": _dev_name(p), "os": p.get("OS", "?"), "kind": _dev_kind(p.get("OS"), _dev_name(p)),
        "ip": ip, "online": online,
        "direct": bool(p.get("CurAddr")), "relay": p.get("Relay", ""),
        "down_bytes": tx, "up_bytes": rx, "down_bps": down_bps, "up_bps": up_bps,
        "down_h": _fmt_bytes(tx), "up_h": _fmt_bytes(rx),
        "last_seen": "online" if online else (_since(p.get("LastSeen", "")) or "offline"),
    }

def collect_devices():
    st = _try(_ts_status)
    if not st:
        return {"ok": False, "self": {}, "devices": []}
    devices = [_device(p) for p in st.get("Peer", {}).values()]
    devices.sort(key=lambda d: (d["kind"] != "phone", not d["online"], d["name"].lower()))
    self_ = st.get("Self", {})
    return {"ok": True,
            "self": {"name": _dev_name(self_), "ip": (self_.get("TailscaleIPs") or [""])[0]},
            "devices": devices}

# --- is the phone actually going through the box? --------------------------------------
# The largest hole in the design, and PLAN.md has said so since July: deselect the exit
# node and every gate is gone, with nothing to say so. Tailscale knows whether the phone
# is ONLINE; addon.py records when its traffic last came THROUGH here
# (client_last_seen). Online through 90 minutes of waking time with nothing through the
# box means the exit node is off -- the phone made 255,741 proxied connections in the
# ten days to 2026-10-16, about a thousand an hour, idle hours included.
#
# It asks; it does not enforce. One push per lapse, phrased as a question, reset when
# traffic comes back. A phone that is simply OFFLINE says nothing: no signal, a flight
# and a flat battery all look like that, and a detector that cries wolf gets turned off.
# No device name or address in the text, for the reason send_alert() gives.
BYPASS_AFTER = 90 * 60


def check_bypass(now=None):
    """Push once if a phone is on Tailscale but its traffic has stopped reaching the
    box. Returns how many pushes were sent."""
    now = now if now is not None else time.time()
    if phase(now) == "night":
        return 0                         # an idle phone at 3am is not a bypass
    st = _try(_ts_status)
    if not st:
        return 0
    seen = _try(lambda: r.hgetall("client_last_seen"), {}) or {}
    # A phone never seen at all counts from when this started looking, so one whose exit
    # node was already off at deploy time is not silently exempt forever.
    watch = float(_try(lambda: r.get("bypass_watch_since")) or 0)
    if not watch:
        watch = now
        _try(lambda: r.set("bypass_watch_since", f"{now:.0f}"))
    sent = 0
    for p in st.get("Peer", {}).values():
        if _dev_kind(p.get("OS"), _dev_name(p)) != "phone":
            continue
        ip = (p.get("TailscaleIPs") or [""])[0]
        if not ip or not (p.get("Online") or p.get("Active")):
            continue
        last = float(seen.get(ip) or 0) or watch
        key = f"bypass_alerted:{ip}"
        if now - last < BYPASS_AFTER:
            _try(lambda: r.delete(key))      # flowing again: the next lapse is a new one
            continue
        if _try(lambda: r.set(key, f"{last:.0f}", nx=True, ex=7 * 86400)):
            send_alert("Your phone hasn't used the box since "
                       f"{time.strftime('%H:%M', local_policy(last))} but is still on "
                       "Tailscale. Exit node off?")
            sent += 1
    return sent


# Registered here because add_job resolves the name now (see sample_acct's note).
scheduler.add_job(check_bypass, 'interval', minutes=10, max_instances=1, coalesce=True)

DEVICES_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <title>Devices · Countdown</title>
    <style>
        :root{
            --bg:#0b0d10; --card:#14171d; --line:#232732; --fg:#f4f6f8; --muted:#8b93a0;
            --faint:#5f6773; --go:#3ecf7c; --wait:#f0a63a; --bad:#e5484d; --sleep:#7aa2ff;
        }
        *{box-sizing:border-box}
        body{margin:0;background:radial-gradient(1100px 560px at 50% -10%,var(--card),var(--bg));
            color:var(--fg);font-family:var(--font,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif);
            -webkit-font-smoothing:antialiased;padding:26px 16px max(26px,env(safe-area-inset-bottom));display:flex;justify-content:center}
        .wrap{width:100%;max-width:560px}
        .kicker{display:flex;align-items:center;gap:8px;justify-content:center;font-size:11.5px;
            font-weight:700;letter-spacing:.15em;text-transform:uppercase;color:var(--muted);margin-bottom:18px}
        .kicker .dot{width:7px;height:7px;border-radius:50%;background:var(--go)}
        .board{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px 10px 8px;margin-bottom:12px}
        .board svg{display:block;width:100%;height:auto}
        .caption{text-align:center;font-size:11.5px;color:var(--faint);margin:4px 0 4px}
        /* line-art nodes */
        .dev .body{fill:var(--bg);stroke:var(--line);stroke-width:1.5;transition:.4s}
        .dev.on .body{fill:var(--go-dim,#101c15);stroke:var(--go)}
        .dev .scr{fill:var(--bg);stroke:var(--line);stroke-width:1}
        .dev.on .scr{stroke:var(--pcb-line,#1f5137)}
        .dev .lbl{fill:var(--muted);font:600 10px -apple-system,Roboto,Arial,sans-serif;text-anchor:middle}
        .dev.on .lbl{fill:var(--go)}
        .dev .sub{fill:var(--faint);font:600 8.5px -apple-system,Roboto,Arial,sans-serif;text-anchor:middle}
        .hub{fill:var(--pcb,#0c1a12);stroke:var(--pcb-line,#2f5d43);stroke-width:1.5}
        .hubp{fill:var(--go-dim,#123522);stroke:var(--go);stroke-width:1.4}
        .hubl{fill:var(--go);font:700 9px ui-monospace,Menlo,monospace;text-anchor:middle}
        .gwl{fill:var(--faint);font:600 9px -apple-system,Roboto,Arial,sans-serif;text-anchor:middle}
        .lane{stroke:var(--line);stroke-width:1.6;fill:none;transition:stroke .4s,stroke-width .35s}
        .lane.dn.on{stroke:var(--go)}
        .lane.up.on{stroke:var(--sleep)}
        .lane.dn.flow{stroke-dasharray:5 7;animation:flowdn .9s linear infinite}
        .lane.up.flow{stroke-dasharray:5 7;animation:flowup .9s linear infinite}
        @keyframes flowdn{to{stroke-dashoffset:-12}}
        @keyframes flowup{to{stroke-dashoffset:12}}
        @media (prefers-reduced-motion:reduce){.lane.flow{animation:none}}
        /* cards */
        .grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}
        @media (max-width:460px){.grid{grid-template-columns:1fr}}
        .dcard{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px}
        .dhead{display:flex;align-items:center;gap:9px}
        .dico{width:26px;height:26px;flex:none;color:var(--muted)}
        .dcard.on .dico{color:var(--go)}
        .dname{font-size:15px;font-weight:700;letter-spacing:-.2px;word-break:break-word}
        .dos{font-size:11px;color:var(--faint);margin-top:1px;text-transform:uppercase;letter-spacing:.04em}
        .drow{display:flex;align-items:center;gap:7px;font-size:12.5px;color:var(--fg);margin-top:11px}
        .drow .k{color:var(--faint)}.drow .v{margin-left:auto;font-variant-numeric:tabular-nums;color:var(--muted)}
        .sdot{width:8px;height:8px;border-radius:50%;background:#3a3f4a;flex:none}
        .dcard.on .sdot{background:var(--go);box-shadow:0 0 0 3px rgba(62,207,124,.15)}
        .thru{margin-top:11px;padding-top:11px;border-top:1px solid var(--line);font-size:11.5px;
            color:var(--faint);font-variant-numeric:tabular-nums;display:flex;gap:16px}
        .thru b{color:var(--fg);font-weight:600}
        .empty{color:var(--faint);font-size:13px;text-align:center;padding:20px}
        .foot{display:flex;gap:16px;justify-content:center;margin-top:20px}
        .foot a{font-size:12.5px;color:var(--faint);text-decoration:none}
        .foot a.home{color:var(--fg);font-weight:600}   /* the only link off this origin */
    </style>
</head>
<body>
<div class="wrap">
    <div class="kicker"><span class="dot"></span>Your devices · via {{ d.self.name or 'Pi' }}</div>

    <div class="board">
      <svg viewBox="0 0 380 250" role="img" aria-label="Devices connected to the Pi">
        <!-- two lanes per link: green flows DOWN to a device (its downloads), blue flows UP to the Pi -->
        <path id="ph-dn" class="lane dn {{ 'on' if phone and phone.online else '' }}" d="M176 72 L82 116"/>
        <path id="ph-up" class="lane up {{ 'on' if phone and phone.online else '' }}" d="M183 74 L89 118"/>
        <path id="lp-dn" class="lane dn {{ 'on' if laptop and laptop.online else '' }}" d="M204 72 L286 120"/>
        <path id="lp-up" class="lane up {{ 'on' if laptop and laptop.online else '' }}" d="M197 74 L279 122"/>
        <!-- Pi hub (top) -->
        <rect class="hub" x="150" y="20" width="80" height="52" rx="9"/>
        <circle class="hubp" cx="180" cy="34" r="2.5"/><circle class="hubp" cx="190" cy="34" r="2.5"/><circle class="hubp" cx="200" cy="34" r="2.5"/>
        <text class="hubl" x="190" y="52">{{ (d.self.name or 'pi')[:9] }}</text>
        <text class="gwl" x="190" y="65">gateway</text>
        <!-- phone (bottom-left) -->
        <g class="dev {{ 'on' if phone and phone.online else '' }}" id="dev-phone">
          <rect class="body" x="56" y="120" width="48" height="86" rx="11"/>
          <rect class="scr" x="62" y="132" width="36" height="58" rx="3"/>
          <rect x="72" y="125" width="16" height="3" rx="1.5" fill="#2a2f3a"/>
          <rect x="72" y="196" width="16" height="3" rx="1.5" fill="#2a2f3a"/>
          <text class="lbl" x="80" y="224">{% if phone %}{{ phone.name[:15] }}{% else %}no phone{% endif %}</text>
          <text class="sub" x="80" y="236" id="sub-phone">{% if phone %}{{ phone.last_seen }}{% else %}not connected{% endif %}</text>
        </g>
        <!-- laptop (bottom-right) -->
        <g class="dev {{ 'on' if laptop and laptop.online else '' }}" id="dev-laptop">
          <rect class="body" x="250" y="124" width="72" height="50" rx="4"/>
          <rect class="scr" x="256" y="130" width="60" height="38" rx="2"/>
          <path class="body" d="M244 174 H328 L334 186 H238 Z"/>
          <text class="lbl" x="286" y="206">{% if laptop %}{{ laptop.name[:16] }}{% else %}no laptop{% endif %}</text>
          <text class="sub" x="286" y="218" id="sub-laptop">{% if laptop %}{{ laptop.last_seen }}{% else %}not connected{% endif %}</text>
        </g>
      </svg>
      <div class="caption"><span style="color:var(--go)">&#9660; green</span> = download to a device &nbsp;·&nbsp; <span style="color:var(--sleep)">&#9650; blue</span> = upload to the Pi &nbsp;·&nbsp; dashes flow when data moves</div>
    </div>

    <div class="grid" id="cards">
      {% for x in d.devices %}
      <div class="dcard {{ 'on' if x.online else '' }}" data-ip="{{ x.ip }}">
        <div class="dhead">
          <svg class="dico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
            {% if x.kind == 'phone' %}<rect x="7" y="2" width="10" height="20" rx="2.5"/><line x1="10" y1="18.5" x2="14" y2="18.5"/>
            {% elif x.kind == 'reader' %}<rect x="5" y="2" width="14" height="20" rx="2"/><line x1="8.5" y1="7" x2="15.5" y2="7"/><line x1="8.5" y1="10.5" x2="15.5" y2="10.5"/><line x1="8.5" y1="14" x2="13" y2="14"/>
            {% else %}<rect x="3" y="4" width="18" height="12" rx="1.5"/><line x1="1" y1="20" x2="23" y2="20"/>{% endif %}
          </svg>
          <div><div class="dname">{{ x.name }}</div><div class="dos">{{ x.os }}</div></div>
        </div>
        <div class="drow"><span class="sdot"></span><span class="k">Status</span><span class="v">{{ 'Online' if x.online else x.last_seen }}</span></div>
        <div class="drow"><span class="k">Link</span><span class="v">{{ 'Direct' if x.direct else ('Relay · ' + x.relay if x.relay else 'Relay') }}</span></div>
        <div class="drow"><span class="k">Through Pi</span><span class="v" data-total>&darr; {{ x.down_h }} &nbsp; &uarr; {{ x.up_h }}</span></div>
        <div class="thru"><span data-rate>&darr; <b>&mdash;</b></span><span data-rate2>&uarr; <b>&mdash;</b></span></div>
      </div>
      {% else %}
      <div class="empty">No devices on the tailnet right now.</div>
      {% endfor %}
    </div>

    <div class="foot">{% if back_url %}<a class="home" href="{{ back_url }}">&larr; {{ back_label }}</a>{% endif %}<a href="/health{{ qs }}">Pi health</a><a href="/stats{{ qs }}">Usage stats</a><a href="/devices{{ qs }}">Refresh</a></div>
</div>
{% raw %}
<script>
(function(){
    var TOK=(document.querySelector('meta[name="cd-tok"]')||{}).content||"";
      var FEED=(document.querySelector('meta[name="cd-feed"]')||{}).content||"/budget/feed";
    function fmtBytes(n){ if(n==null) return "—"; if(n<1024) return n+" B"; if(n<1048576) return (n/1024).toFixed(0)+" KB"; if(n<1073741824) return (n/1048576).toFixed(1)+" MB"; return (n/1073741824).toFixed(2)+" GB"; }
    function fmtRate(b){ if(b==null) return "—"; if(b<1024) return b+" B/s"; if(b<1048576) return (b/1024).toFixed(b<10240?1:0)+" KB/s"; return (b/1048576).toFixed(1)+" MB/s"; }
    function node(id, sub, dev){
        var g=document.getElementById(id); if(!g) return;
        g.setAttribute("class", "dev "+(dev&&dev.online?"on":""));
        var s=document.getElementById(sub); if(s&&dev) s.textContent=dev.last_seen;
    }
    function laneW(bps){ if(!bps||bps<=0) return 1.6; return Math.max(1.6, Math.min(5.5, 1.6+1.0*Math.log(bps/400)/Math.LN10)); }
    function lanes(prefix, dev){
        var on=dev&&dev.online;
        var dn=document.getElementById(prefix+"-dn"), up=document.getElementById(prefix+"-up");
        if(dn){ dn.setAttribute("class","lane dn"+(on?" on":"")+(on&&dev.down_bps>0?" flow":"")); dn.style.strokeWidth=laneW(on?dev.down_bps:0)+"px"; }
        if(up){ up.setAttribute("class","lane up"+(on?" on":"")+(on&&dev.up_bps>0?" flow":"")); up.style.strokeWidth=laneW(on?dev.up_bps:0)+"px"; }
    }
    function card(x){
        var el=document.querySelector('.dcard[data-ip="'+x.ip+'"]'); if(!el) return;
        el.className="dcard "+(x.online?"on":"");
        var st=el.querySelectorAll(".drow .v");
        if(st[0]) st[0].textContent = x.online?"Online":x.last_seen;
        if(st[1]) st[1].textContent = x.direct?"Direct":(x.relay?("Relay · "+x.relay):"Relay");
        var tot=el.querySelector("[data-total]"); if(tot) tot.innerHTML="↓ "+fmtBytes(x.down_bytes)+" &nbsp; ↑ "+fmtBytes(x.up_bytes);
        var r1=el.querySelector("[data-rate]"); if(r1) r1.innerHTML="↓ <b>"+(x.online?fmtRate(x.down_bps):"—")+"</b>";
        var r2=el.querySelector("[data-rate2]"); if(r2) r2.innerHTML="↑ <b>"+(x.online?fmtRate(x.up_bps):"—")+"</b>";
    }
    function update(d){
        var devs=d.devices||[];
        var phone=devs.find(function(x){return x.kind==="phone";});
        var laptop=devs.find(function(x){return x.kind==="computer";});
        node("dev-phone","sub-phone",phone); lanes("ph",phone);
        node("dev-laptop","sub-laptop",laptop); lanes("lp",laptop);
        devs.forEach(card);
    }
    function poll(){ fetch("/devices?fmt=json&t="+TOK+"&_="+Date.now(),{cache:"no-store"}).then(function(r){return r.json();}).then(update).catch(function(){}); }
    setInterval(poll, 4000);
    document.addEventListener("visibilitychange", function(){ if(!document.hidden) poll(); });
    poll();
})();
</script>
{% endraw %}
</body>
</html>
"""

# --- Shared ambient background: give EVERY page the gate's "encrypted traffic" porthole,
# and frost the panels so the drifting hex softly shows through instead of vanishing behind
# them. The animation is defined once (in BUDGET_PAGE) and reused, so there's no drift. ---
BG_CANVAS = '<canvas id="bp-bg" aria-hidden="true"></canvas>'
# Defined once, above, and shared by reference. This used to re-read it back OUT of
# BUDGET_PAGE with a regex over this module's own source, picking whichever {% raw %}
# block happened to mention "bp-bg" — which would have silently selected the wrong block
# the first time a second one mentioned it, and silently selected NOTHING (raising at
# import) if the markup were reformatted.
BG_SCRIPT = BG_BLOCK
# NO !important on the colours, and that is the fix. This block is injected into each
# page's own <style>, which sits BEFORE <style id="cd-theme"> -- and an !important in an
# earlier sheet beats a normal rule in a later one. So these two hardcoded values won
# against every theme on all six dashboard pages: the backdrop stayed #070b0e and every
# card, tile and board stayed the same grey no matter what the palette said. Without
# !important they are simply defaults, and the theme block that comes later overrides them
# by document order. The structural rules keep theirs -- nothing themes those.
BG_STYLE = ("html,body{background:#070b0e}"
            "#bp-bg{position:fixed;inset:0;width:100%;height:100%;z-index:0;display:block}"
            ".wrap{position:relative;z-index:1}"
            ".card,.tile,.board,.metric,.dcard{background:rgba(18,21,27,0.4);"
            "-webkit-backdrop-filter:blur(5px);backdrop-filter:blur(5px)}")

def _add_theme(page):
    """One extra :root block per page, plus an optional element the theme can draw with.

    The markup slot exists because CSS gradients cannot draw frost. Frost is dendritic and
    irregular; repeating-linear-gradient is a regular lattice, so three of them at
    different angles produce a crosshatch -- accurately described on sight as "a white
    net". The organic version needs an SVG turbulence filter, and that needs an element.

    Inline SVG rather than a data: URI background, deliberately: the gate is served on the
    gated site's origin under THEIR Content-Security-Policy, where a data: URI is one
    img-src directive from silently not rendering. An inline element is markup, not a
    fetch, so no directive applies to it.
    """
    return page.replace("</head>",
        '<style id="cd-theme">{{ theme_css }}</style></head>', 1).replace(
        "<body>", "<body>\n{{ theme_deco }}", 1)

def _add_bg(page, full=True, token="{{ ui_tok }}", feed="/feed"):
    # `feed` differs by origin: the gate lives on the gated site and reaches the app
    # through the proxy at /budget/feed; the dashboard is served by the box itself, where
    # the route is just /feed. The background script reads it from the meta tag so one
    # copy of that script works on both.
    page = page.replace("</head>",
        # The tint iOS paints above the page. Hardcoded, it left Christmas repainting the
        # whole gate and then sitting under a cold grey bar — the one bit of chrome a
        # phone user looks at most and the only bit the theme could not reach.
        '<meta name="theme-color" content="{{ theme_bg }}">'
        f'<meta name="cd-feed" content="{feed}">'
        f'<meta name="cd-tok" content="{token}"></head>', 1)    # dark iOS bars + poll token
    page = page.replace("</style>", BG_STYLE + "</style>", 1)   # frost + canvas layer + z-index
    if full:                                                    # pages that don't already have the canvas
        page = page.replace("<body>", "<body>\n" + BG_CANVAS, 1)
        page = page.replace("</body>", BG_SCRIPT + "\n</body>", 1)
    return page

# /digest was added later and never went through this, so it was the one dashboard page
# with no ambient background and no frosted panels — visibly a different product.
BUDGET_PAGE, STATS_PAGE, HEALTH_PAGE, DEVICES_PAGE, DIGEST_PAGE, WRAPPED_PAGE = (
    _add_theme(x) for x in
    (BUDGET_PAGE, STATS_PAGE, HEALTH_PAGE, DEVICES_PAGE, DIGEST_PAGE, WRAPPED_PAGE))

DIGEST_PAGE = _add_bg(DIGEST_PAGE)
WRAPPED_PAGE = _add_bg(WRAPPED_PAGE)
STATS_PAGE = _add_bg(STATS_PAGE)
HEALTH_PAGE = (HEALTH_PAGE.replace("__CPU_COLORS__", json.dumps(CPU_LINE_COLORS))
                          .replace("__CPU_CARD__", str(CPU_CARD_SAMPLES)))
CPU_PAGE = _add_bg(_add_theme(CPU_PAGE.replace("__CPU_COLORS__", json.dumps(CPU_LINE_COLORS))))
HEALTH_PAGE = _add_bg(HEALTH_PAGE)
DEVICES_PAGE = _add_bg(DEVICES_PAGE)
# The gate is script-readable from the gated site (it replaces that site's page), so it
# gets the narrow feed-only token — never ui_tok. See feed_token().
BUDGET_PAGE = _add_bg(BUDGET_PAGE, full=False, token="{{ feed_tok }}", feed="/budget/feed")

@app.route('/devices')
def devices():
    d = collect_devices()
    if request.args.get("fmt") == "json":
        return jsonify(d)
    phone = next((x for x in d["devices"] if x["kind"] == "phone"), None)
    laptop = next((x for x in d["devices"] if x["kind"] == "computer"), None)
    return render_page(DEVICES_PAGE, d=d, phone=phone, laptop=laptop)

if __name__ == '__main__':
    # Production WSGI server (waitress) instead of the Werkzeug dev server: more
    # robust for 24/7 operation, no dev-server warning.
    from waitress import serve
    from waitress.server import create_server

    # Close a reset the cron job missed while the box was off. Deliberately here and not
    # at module scope: this DELETES budget state, and `import app` happens in tests, in
    # backup tooling and in a REPL — none of which should reset your day.
    try:
        catch_up_reset()
    except Exception as e:
        print(f"[RESET] catch-up failed: {e}")

    # Loopback is the critical listener — the addon reaches the gate there, so the
    # gate must never depend on the tailnet being up, or wait for it. The dashboard's
    # tailnet listener is a SECOND server in a background thread (cooldown-tailnet),
    # which keeps trying for as long as the process lives. Until it has bound, the gate
    # works and its page simply omits the dashboard links.
    #
    # COOLDOWN_LISTEN overrides the whole calculation, for environments with no
    # tailscale0 to find. In Docker that's "0.0.0.0:5000" — safe there only because the
    # compose file publishes it as 127.0.0.1:5000:5000, so the container boundary plays
    # the part the firewall plays on the Pi. Don't set it on a bare host.
    override = os.environ.get("COOLDOWN_LISTEN")
    if override:
        print(f"[MONITOR] listening on {override} (COOLDOWN_LISTEN)")

    # Anniversary anchor. Backfilled from the oldest day of usage history so an existing
    # box gets its real first day rather than the day this shipped.
    def _seed_first_run():
        if r.get("first_run"):
            return
        days = sorted(k.split(":")[1] for k in r.scan_iter(match="usage:*", count=500)
                      if len(k.split(":")) == 3 and k.split(":")[1][:2] == "20")
        r.set("first_run", days[0] if days else time.strftime("%Y-%m-%d", local_acct()))
        print(f"[THEME] first run recorded as {r.get('first_run')}")
    _try(_seed_first_run)

    # Before the thread starts, so this write can never overwrite the one it makes.
    _publish_monitor_origin()
    _start_tailnet_listener(create_server)

    # More than the default 4 threads: starving the injected heartbeat silently stops
    # time being charged. These 12 serve only loopback, which is the gate and the
    # heartbeat (what the addon uses). The tailnet server has its own 6 for the
    # dashboard, so a dashboard left open and polling cannot starve the heartbeat.
    serve(app, listen=override or f"127.0.0.1:{MONITOR_PORT}", threads=12)
