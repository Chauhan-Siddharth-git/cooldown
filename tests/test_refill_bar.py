"""The refill bar on the "used up" gate, and the one-minute entry minimum (PLAN.md,
"Refill bar on the 'used up' gate, plus a 1-minute entry minimum").

Two things are pinned here and they are different kinds of claim. The minimum is policy:
one predicate, can_enter_now(), behind both the gate and /enter. The bar is a promise: it
tells the owner WHEN Enter comes back, so the test that matters is the one that advances a
fake clock to just either side of the ETA and checks the gate agrees.
"""
import re
import time

import pytest

import app as budget

POOL = budget.pool_max_budget("main")
SLICE = budget.SITES["reddit"]["budget_seconds"]
RATE = POOL / budget.REFILL_FULL_SECONDS
MIN = budget.MIN_ENTRY_SECONDS
GRACE = budget.REGEN_DELAY

# A fixed, daytime instant on the policy clock (UTC pinned below): 10:00, well clear of
# wind-down at 22:00, so the pure helper tests never touch the real clock.
BASE = 1_800_000_000 - (1_800_000_000 % 86400)
NOON = BASE + 10 * 3600


@pytest.fixture(autouse=True)
def _utc(monkeypatch):
    monkeypatch.setattr(budget, "policy_tz", lambda: "UTC")
    monkeypatch.setattr(budget, "accounting_tz", lambda: "UTC")
    budget._tz_bust()


def reddit_out(rdb, last, extra=0.0, cursor=None):
    """Reddit's slice gone (spent = SLICE, so remaining is 0), last pool use at `last`."""
    rdb.set("spent:main", SLICE + extra)
    rdb.set("last_heartbeat:main", last)
    if cursor is not None:
        rdb.set("refilled_through:main", cursor)


# ---------- refill_eta: the four states ----------

def test_grace_counts_to_refill_starting_and_spans_the_whole_wait(rdb):
    reddit_out(rdb, NOON - 60)
    e = budget.refill_eta("reddit", NOON)
    need = MIN                                  # spent = SLICE: MIN short of a minute left
    assert e["state"] == "grace"
    assert e["grace_in"] == GRACE - 60
    assert e["enter_in"] == pytest.approx(GRACE - 60 + need / RATE, abs=1)
    assert e["total"] == pytest.approx(GRACE + need / RATE, abs=1)   # last_heartbeat -> Enter
    assert e["elapsed"] == 60
    assert e["tick"] == GRACE                   # the seam between the two phases


def test_trickle_counts_to_enter(rdb):
    reddit_out(rdb, NOON - GRACE - 120)
    e = budget.refill_eta("reddit", NOON)
    assert e["state"] == "trickle"
    assert e["grace_in"] == 0
    assert e["enter_in"] == pytest.approx(MIN / RATE - 120, abs=1)


def test_paused_when_another_pool_site_has_a_live_session(rdb, session):
    reddit_out(rdb, NOON - GRACE - 120)
    session("youtube")                          # you are on Video right now
    e = budget.refill_eta("reddit", NOON)
    assert e["state"] == "paused"
    assert e["others"] == [budget.SITES["youtube"]["label"]]
    assert "enter_in" not in e                  # no number: refill is not running


WD_START = BASE + (budget.NIGHT_START_HOUR * 3600 - budget.WINDDOWN_SECONDS)   # 22:00
RAMP = (SLICE - budget.NIGHT_BUDGET_SECONDS) / budget.WINDDOWN_SECONDS


def test_an_eta_that_lands_in_wind_down_counts_to_the_wind_down_opening(rdb):
    """The day rule (a minute on the clock) would land at ~22:07. But from 22:00 the gate
    takes its wind-down branch, which needs only > 0 under a cap that shrinks more slowly
    than refill fills, so Enter is really back a minute after wind-down starts. That is
    the moment the countdown must name -- not "done for today" (the bug the review found)."""
    late = BASE + 21 * 3600 + 30 * 60           # 21:30
    reddit_out(rdb, late - 60)                  # grace 14 min + a 6 min trickle: before 22:00
    assert budget.refill_eta("reddit", late)["state"] == "grace"
    reddit_out(rdb, late - 60, extra=170)       # need 230 s => the day rule is past 22:00
    e = budget.refill_eta("reddit", late)
    assert e["state"] == "grace"
    start = late - 60 + GRACE
    short = (SLICE + 170 - RATE * (WD_START - start)) - SLICE      # spent over the cap at 22:00
    expected = WD_START + short / (RATE - RAMP) + 1
    assert e["enter_in"] == pytest.approx(expected - late, abs=1)
    assert e["enter_in"] < (WD_START - late) + 5 * 60               # minutes into wind-down, not hours


def test_in_wind_down_the_eta_uses_the_wind_down_rule(rdb):
    """Already in wind-down: no minimum, the ramped cap, refill still running."""
    t = WD_START + 10 * 60                      # 22:10
    cap = budget.NIGHT_BUDGET_SECONDS + RAMP * (budget.WINDDOWN_SECONDS - 600)
    rdb.set("spent:main", cap + 20)             # 20 s over the cap
    rdb.set("last_heartbeat:main", t - GRACE - 300)                 # refill already running
    rdb.set("refilled_through:main", t)
    e = budget.refill_eta("reddit", t)
    assert e["state"] == "trickle"
    assert e["enter_in"] == pytest.approx(20 / (RATE - RAMP) + 1, abs=1)


def test_not_today_only_when_even_wind_down_never_opens(rdb, monkeypatch):
    """With refill slower than the ramp, nothing comes back before night mode."""
    monkeypatch.setattr(budget, "REFILL_FULL_SECONDS", 20 * 3600)  # rate < ramp
    late = BASE + 21 * 3600 + 30 * 60
    reddit_out(rdb, late - 60, extra=170)
    assert budget.refill_eta("reddit", late)["state"] == "not_today"


def test_a_cooldown_left_into_wind_down_means_no_refill(rdb):
    """apply_refill() skips while cooldown:{p} exists, and the wind-down gate never clears it."""
    t = WD_START + 10 * 60
    rdb.set("spent:main", SLICE + 20)
    rdb.set("last_heartbeat:main", t - 3600)
    rdb.set("cooldown:main", t - 600)
    assert budget.refill_eta("reddit", t)["state"] == "not_today"


def test_an_eta_before_wind_down_is_still_a_number(rdb):
    reddit_out(rdb, NOON - 60)
    assert budget.refill_eta("reddit", NOON)["state"] == "grace"


def test_ready_when_there_is_nothing_to_wait_for(rdb):
    rdb.set("spent:main", SLICE - MIN - 5)
    assert budget.refill_eta("reddit", NOON)["state"] == "ready"


# ---------- refill_eta: the maths ----------

def test_need_uses_the_pools_spent_not_this_sites(rdb):
    """Reddit ran out, then 2 more minutes went on YouTube: the pool's spent is what has to
    drain, so the wait is longer by exactly that refill time."""
    reddit_out(rdb, NOON - 60)
    base = budget.refill_eta("reddit", NOON)["enter_in"]
    reddit_out(rdb, NOON - 60, extra=120)
    longer = budget.refill_eta("reddit", NOON)["enter_in"]
    assert longer - base == pytest.approx(120 / RATE, abs=1)


def test_the_cursor_is_where_refill_resumes(rdb):
    """refilled_through is what apply_refill() has already credited. Mid-trickle the ETA
    must resume from it, not restart the grace or double-count."""
    reddit_out(rdb, NOON - GRACE - 600, cursor=NOON - 30)     # credited up to 30 s ago
    e = budget.refill_eta("reddit", NOON)
    assert e["state"] == "trickle"
    # S is current as of the cursor, so the trickle resumes there: 30 s of it is behind us
    # only in the sense that the cursor is 30 s ago; the wait runs from the cursor.
    assert e["enter_in"] == pytest.approx(MIN / RATE - 30, abs=1)


def test_a_cursor_older_than_the_grace_is_superseded(rdb):
    reddit_out(rdb, NOON - 60, cursor=NOON - 3600)            # fresh use reset the grace
    e = budget.refill_eta("reddit", NOON)
    assert e["state"] == "grace" and e["grace_in"] == GRACE - 60


def test_refill_eta_writes_nothing(rdb):
    reddit_out(rdb, NOON - GRACE - 120)
    before = {k: rdb.get(k) for k in rdb.keys("*")}
    budget.refill_eta("reddit", NOON)
    assert {k: rdb.get(k) for k in rdb.keys("*")} == before


def test_the_numbers_are_seconds_from_now_never_clock_times(rdb):
    reddit_out(rdb, NOON - 60)
    e = budget.refill_eta("reddit", NOON)
    for k in ("enter_in", "grace_in", "total", "elapsed", "tick"):
        assert 0 <= e[k] < 24 * 3600, (k, e[k])


# ---------- the ETA agrees with reality ----------

@pytest.fixture()
def clock(monkeypatch):
    """A controllable time.time() for the app (apply_refill and the gate read it)."""
    now = [float(NOON)]
    monkeypatch.setattr(time, "time", lambda: now[0])
    return now


def _gate(client, site="reddit"):
    return client.get(f"/budget?site={site}").data.decode()


def test_the_gate_offers_enter_exactly_when_the_eta_said(rdb, client, clock):
    """The test that catches the bar lying. One second before the promised moment the gate
    is still shut; one second after, Enter is offered with at least the minimum on it."""
    reddit_out(rdb, clock[0] - 60)
    eta = budget.refill_eta("reddit", clock[0])
    t0, enter_in = clock[0], eta["enter_in"]

    clock[0] = t0 + enter_in - 2
    assert not budget.can_enter_now("reddit")
    assert "Reddit used up" in _gate(client)

    clock[0] = t0 + enter_in + 2
    assert budget.can_enter_now("reddit")
    assert budget.get_remaining_budget("reddit") >= MIN
    html = _gate(client)
    assert "Enter Reddit" in html and "Reddit used up" not in html


def test_the_eta_does_not_drift_as_the_clock_advances(rdb, client, clock):
    """Re-asked mid-wait (after apply_refill has credited and moved the cursor), the ETA
    must name the same absolute moment, to within rounding."""
    reddit_out(rdb, clock[0] - 60)
    t0 = clock[0]
    first = t0 + budget.refill_eta("reddit", t0)["enter_in"]
    for dt in (GRACE - 60 + 5, GRACE + 100, GRACE + 250):    # all before the promised moment
        clock[0] = t0 + dt
        _gate(client)                                         # runs apply_refill
        again = clock[0] + budget.refill_eta("reddit", clock[0])["enter_in"]
        assert again == pytest.approx(first, abs=3), dt


# ---------- the minimum ----------

def _enter(client, site="reddit"):
    return client.post(f"/enter?site={site}")


def test_under_a_minute_is_used_up_at_the_gate_and_at_enter(rdb, client, day):
    rdb.set("spent:main", SLICE - 30)
    rdb.set("last_heartbeat:main", time.time())               # inside grace: no refill
    html = _gate(client)
    assert "Reddit used up" in html and "Enter Reddit" not in html
    resp = _enter(client)
    assert resp.status_code == 302 and "/budget?site=reddit" in resp.headers["Location"]
    assert rdb.get("active_token:reddit") is None


def test_a_minute_and_a_second_enters(rdb, client, day):
    rdb.set("spent:main", SLICE - MIN - 1)
    rdb.set("last_heartbeat:main", time.time())
    html = _gate(client)
    assert "Enter Reddit" in html and "Reddit used up" not in html
    resp = _enter(client)
    assert resp.status_code == 302 and "/budget" not in resp.headers["Location"]
    assert rdb.get("active_token:reddit")


def test_exactly_the_minimum_is_enough_and_a_hair_under_is_not(rdb, day):
    rdb.set("last_heartbeat:main", time.time())
    rdb.set("spent:main", SLICE - MIN)
    assert budget.can_enter_now("reddit")
    rdb.set("spent:main", SLICE - MIN + 0.5)
    assert not budget.can_enter_now("reddit")


def test_gate_and_enter_share_one_predicate(rdb, client, day, monkeypatch):
    """They cannot drift if they cannot disagree: force the predicate and watch both move."""
    rdb.set("spent:main", 0)
    monkeypatch.setattr(budget, "can_enter_now", lambda site, now=None: False)
    assert "Reddit used up" in _gate(client)
    assert _enter(client).status_code == 302 and rdb.get("active_token:reddit") is None


def test_the_minimum_is_daytime_only_night(rdb, client, night):
    rdb.set("night_spent:main", budget.NIGHT_BUDGET_SECONDS - 30)    # 30 s of buffer left
    assert budget.can_enter_now("reddit")
    assert "Enter Reddit" in _gate(client)
    assert "/budget" not in _enter(client).headers["Location"]


def test_the_minimum_is_daytime_only_winddown(rdb, client, winddown):
    cap = budget.effective_cap("reddit")
    rdb.set("last_heartbeat:main", time.time())
    rdb.set("spent:main", cap - 30)                                   # 30 s under the ramp
    assert budget.can_enter_now("reddit")
    assert "Enter Reddit" in _gate(client)


def test_a_live_session_under_a_minute_keeps_charging(rdb, client, day, session):
    """The minimum is applied at entry, never mid-session."""
    session("reddit", last_gap=10)
    rdb.set("spent:main", SLICE - 20)
    resp = client.post("/heartbeat?site=reddit")
    assert resp.status_code == 200 and resp.get_json()["status"] == "ok"
    assert float(rdb.get("spent:main")) == pytest.approx(SLICE - 10, abs=1.5)


def test_the_copy_explains_the_minimum_only_when_it_is_the_reason(rdb, client, day):
    rdb.set("last_heartbeat:main", time.time())
    rdb.set("spent:main", SLICE - 30)
    assert "Under a minute left counts as used up" in _gate(client)
    rdb.set("spent:main", SLICE)
    assert "Under a minute" not in _gate(client)


# ---------- what the gate shows, state by state ----------

def _no_clock_times(html):
    """No absolute timestamp anywhere: not an epoch, not today's date-time."""
    assert not re.search(r"\b1[5-9]\d{8}\b", html), "an epoch timestamp reached the gate"
    assert not re.search(r"\b20\d\d-\d\d-\d\dT", html), "an ISO timestamp reached the gate"


def test_grace_gate(rdb, client, clock):
    reddit_out(rdb, clock[0] - 60)
    html = _gate(client)
    e = budget.refill_eta("reddit", clock[0])
    assert "Refill starts in" in html and "Enter in" not in html
    assert f'data-secs="{e["grace_in"]}"' in html
    assert f'data-total="{e["total"]}"' in html and f'data-elapsed="{e["elapsed"]}"' in html
    assert f'data-tick="{GRACE}"' in html
    _no_clock_times(html)


def test_trickle_gate(rdb, client, clock):
    reddit_out(rdb, clock[0] - GRACE - 120)
    html = _gate(client)
    e = budget.refill_eta("reddit", clock[0])
    assert "Enter in" in html and "Refill starts in" not in html
    assert f'data-secs="{e["enter_in"]}"' in html
    assert 'id="rb"' in html
    _no_clock_times(html)


def test_paused_gate_has_no_countdown_and_names_where_you_are(rdb, client, clock, session):
    reddit_out(rdb, clock[0] - GRACE - 120)
    session("youtube")
    html = _gate(client)
    assert "Refill waits until you leave Video" in html
    assert 'id="cd"' not in html and 'id="rb"' not in html
    _no_clock_times(html)


def test_not_today_gate_has_no_countdown(rdb, client, clock, monkeypatch):
    monkeypatch.setattr(budget, "REFILL_FULL_SECONDS", 20 * 3600)  # refill slower than the ramp
    clock[0] = BASE + 21 * 3600 + 30 * 60
    reddit_out(rdb, clock[0] - 60, extra=170)
    html = _gate(client)
    assert "Not enough comes back for Reddit before night mode" in html
    assert "done for today" not in html
    assert 'id="cd"' not in html and 'id="rb"' not in html
    _no_clock_times(html)


def test_the_countdown_survives_the_wind_down_boundary_and_keeps_its_promise(rdb, client, clock):
    """The review's scenario end to end. At 21:30 the gate counts to a moment just after
    22:00. At 22:00:30 the gate has switched to its wind-down branch and must still be
    counting (to the same moment), not showing "back at night mode". Just before the
    moment: no Enter. At the moment: Enter."""
    clock[0] = BASE + 21 * 3600 + 30 * 60
    reddit_out(rdb, clock[0] - 60, extra=170)
    html = _gate(client)
    assert 'id="rb"' in html
    eta = budget.refill_eta("reddit", clock[0])
    at = clock[0] + eta["enter_in"]

    clock[0] = WD_START + 30
    html = _gate(client)
    assert "Winding down" in html and 'id="rb"' in html
    m = re.search(r'id="cd" class="big" data-secs="(\d+)"', html)
    assert m and abs(clock[0] + int(m.group(1)) - at) <= 2       # the same moment as before

    clock[0] = at - 3
    assert "Enter Reddit" not in _gate(client)
    clock[0] = at + 1
    assert "Enter Reddit" in _gate(client)


def test_every_used_up_gate_gets_the_bar_video_included(rdb, client, clock):
    """Not just the small-slice sites."""
    for site in ("reddit", "spotify", "puzzmo", "news", "instagram", "youtube"):
        slice_ = budget.SITES[site]["budget_seconds"]
        rdb.flushdb()
        rdb.set("spent:main", slice_)
        rdb.set("last_heartbeat:main", clock[0] - 60)
        if slice_ >= POOL:
            continue                                  # the pool's own size is a cooldown, not a refill wait
        html = _gate(client, site)
        assert 'id="rb"' in html, site


def test_the_bar_script_rides_the_existing_countdown_timer(rdb, client, clock):
    """One timer implementation: the bar is drawn inside the countdown's own tick(), and
    that script starts exactly one interval."""
    reddit_out(rdb, clock[0] - 60)
    html = _gate(client)
    start = html.index('document.getElementById("cd")')
    script = html[start:html.index("</script>", start)]
    assert script.count("setInterval(") == 1
    assert "setInterval(tick,1000)" in script
    tick = script[script.index("function tick()"):script.index("tick(); setInterval")]
    assert "bar()" in tick


def test_no_new_route_was_added():
    """The gated origin is capped at five endpoints; this is computed inside budget_page()."""
    import addon
    assert set(addon.BUDGET_ENDPOINTS) == {"", "/enter", "/heartbeat", "/reflect", "/feed"}


# ---------- review follow-ups ----------

def test_the_steer_does_not_offer_a_site_the_minimum_would_refuse(rdb, client, day):
    """Video at 40 s is 'time' by the old > 0 test, but can_enter_now() refuses it: the gate
    must not send you there."""
    rdb.set("last_heartbeat:main", time.time())
    video = budget.SITES["youtube"]["budget_seconds"]
    spent = video - 40                       # Video has 0:40; Reddit (smaller slice) is out
    assert spent > SLICE
    rdb.set("spent:main", spent)
    assert budget.get_remaining_budget("youtube") == pytest.approx(40, abs=1)
    html = _gate(client)
    assert "Reddit used up" in html
    assert "Still time on" not in html, "steered to a site the minimum refuses"
    rdb.set("spent:main", video - 40 - 60)   # Video now has 1:40: a real destination
    assert "Still time on Video" in _gate(client)


def test_one_definition_of_a_live_session(rdb, session):
    """The refill bar's paused state and the pool check read the same function."""
    assert budget.pool_has_active_session("main") is False
    assert budget.active_pool_sites("main") == []
    session("youtube")
    assert budget.active_pool_sites("main") == [budget.SITES["youtube"]["label"]]
    assert budget.pool_has_active_session("main") is True
    # an expired session behind a lingering active_token is NOT live, for both readers
    rdb.delete("session:test-youtube")
    assert budget.active_pool_sites("main") == []
    assert budget.pool_has_active_session("main") is False
    # ...and the helper is derived, not a second loop
    import inspect
    assert "active_pool_sites" in inspect.getsource(budget.pool_has_active_session)


def test_the_bar_is_visible_on_the_card(rdb, client, clock):
    """Seen in a real render: a track the colour of the card drew only a lone dot. The track
    and the seam tick must contrast with BOTH the card and the fill."""
    reddit_out(rdb, clock[0] - 60)
    html = _gate(client)
    css = html[html.index(".rbar{"):html.index("h1{")]
    track = re.search(r"\.rbar\{[^}]*background:([^;}]+)", css).group(1)
    tick = re.search(r"\.rbar b\{[^}]*background:([^;}]+)", css).group(1)
    card = re.search(r"--card:(#[0-9a-fA-F]{6})", html).group(1)
    assert track.strip().lower() != card.lower() and "#0e1116" not in track
    assert "rgba(255,255,255" in track.replace(" ", "")      # lighter than the card
    assert "var(--bg" not in tick, "the tick is the page background: invisible on the track"
    assert tick.strip().lower() in ("#fff", "#ffffff")


def test_the_bar_script_reads_total_once(rdb, client, clock):
    reddit_out(rdb, clock[0] - 60)
    html = _gate(client)
    script = html[html.index("function bar()"):html.index("function tick()")]
    assert "parseInt(rb.dataset.total" not in script, "total is re-parsed every tick"
    assert "/total" in script
