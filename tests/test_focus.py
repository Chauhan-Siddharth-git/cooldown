"""Focus blocks (PLAN.md, "Focus blocks", 2026-12-03): a running pomodoro focus phase
closes every gated site except Music, on every device, because the box keeps the block.

Soft: the gate's way out is "End this block", logged as ended early. Paused, break and
idle use the normal rules. Fails open: a broken focus feature must never lock anyone out.
"""
import json
import time

import pytest
import redis

import addon
import app as budget

BOX = "http://100.64.0.1:5000"
SAME_ORIGIN = {"Origin": "http://localhost", "Sec-Fetch-Site": "same-origin"}


@pytest.fixture()
def mon(monkeypatch):
    monkeypatch.setattr(budget, "monitor_origin", lambda *a: BOX)


def start(client, m="classic"):
    resp = client.post("/focus?fmt=json", data={"action": "start", "m": m}, headers=SAME_ORIGIN)
    assert resp.status_code == 200, resp.get_data(as_text=True)
    return resp.get_json()


def act(client, action, m=None):
    data = {"action": action}
    if m:
        data["m"] = m
    return client.post("/focus?fmt=json", data=data, headers=SAME_ORIGIN)


def gate(client, site):
    return client.get(f"/budget?site={site}").get_data(as_text=True)


def is_focus_gate(html):
    return "· Focus</div>" in html.replace("&middot;", "·")


def can_enter(html, site):
    return f"Enter {budget.SITES[site]['label']}" in html


# 1 -----------------------------------------------------------------------------------

def test_a_running_block_puts_the_focus_gate_on_every_site_but_music(client, day, mon):
    start(client)
    for site in budget.SITES:
        html = gate(client, site)
        if site in budget.FOCUS_EXEMPT:
            assert not is_focus_gate(html) and can_enter(html, site), site
            continue
        assert is_focus_gate(html), site
        assert not can_enter(html, site) and "/budget/enter" not in html, site
        assert 'id="cd"' in html and 'data-secs="15' in html, site      # ~1500 s countdown
        assert f'href="{BOX}/focus?from={site}"' in html and "End this block" in html, site
    assert budget.FOCUS_EXEMPT == frozenset({"spotify"})


def test_the_focus_gate_asks_again_every_15_seconds(client, day, mon):
    """A block ended elsewhere (desk hold-to-reset, another device's /focus page) must
    open an already-open gate without waiting out a countdown of up to 90 minutes."""
    start(client)
    html = gate(client, "reddit")
    assert is_focus_gate(html)
    assert '<meta http-equiv="refresh" content="15">' in html


def test_without_a_box_address_the_gate_says_where_to_end_it(client, day, monkeypatch):
    monkeypatch.setattr(budget, "monitor_origin", lambda *a: "")
    start(client)
    html = gate(client, "reddit")
    assert is_focus_gate(html)
    assert "End it on the desk." in html and "/focus?from=" not in html


# 2 -----------------------------------------------------------------------------------

@pytest.mark.parametrize("state", ["paused", "break", "break_paused", "idle", "untouched_deep"])
def test_paused_break_and_idle_use_the_normal_gate(client, day, mon, state):
    if state == "paused":
        start(client)
        act(client, "pause")
    elif state.startswith("break"):
        start(client)
        h = budget.r.hgetall("focus")
        # The focus phase ran out a minute ago: the walk puts the break on.
        budget.r.hset("focus", "ends_at", f"{time.time() - 60:.3f}")
        if state == "break_paused":
            act(client, "pause")
        assert h
    elif state == "untouched_deep":
        act(client, "pick", "deep")
    view = client.get("/focus?fmt=json").get_json()
    assert not (view["phase"] == "focus" and view["running"]), view
    for site in budget.SITES:
        html = gate(client, site)
        assert not is_focus_gate(html), (state, site)
        assert can_enter(html, site), (state, site)
        assert not budget.focus_active(site)


# 3 -----------------------------------------------------------------------------------

def test_a_block_that_ran_out_is_over_without_any_request_in_between(rdb):
    t = 1_800_000_000.0
    budget.focus_act("start", "classic", t)
    assert budget.focus_active("reddit", t + 1499)
    # Nothing touched the box between start and now: the walk alone ends the block.
    assert not budget.focus_active("reddit", t + 1501)
    view = budget.focus_view(budget.focus_state(t + 1501), t + 1501)
    assert view["phase"] == "break" and view["running"] and 298 < view["remaining"] <= 300
    # ...and past the break, an untouched block waiting for a tap.
    view = budget.focus_view(budget.focus_state(t + 1500 + 300 + 1), t + 1801)
    assert view == {"phase": "focus", "mode": "classic", "running": False,
                    "remaining": 1500.0, "total": 1500, "next": None}
    logs = [json.loads(x) for k in rdb.keys("focus_log:*") for x in rdb.lrange(k, 0, -1)]
    assert logs == [{"mode": "classic", "planned_min": 25, "actual_min": 25.0,
                     "ended_early": False}]


def test_a_long_gap_walks_straight_through_to_idle_with_the_queued_mode(rdb):
    t = 1_800_000_000.0
    budget.focus_act("start", "classic", t)
    budget.focus_act("pick", "ultra", t + 10)
    view = budget.focus_view(budget.focus_state(t + 86400), t + 86400)
    assert view["mode"] == "ultra" and not view["running"] and view["remaining"] == 90 * 60


def test_a_clock_stepping_back_cannot_stretch_a_block(rdb):
    """No RTC (F21): if the box's clock jumps back an hour, the block still has at most
    its own length left."""
    t = 1_800_000_000.0
    budget.focus_act("start", "classic", t)
    assert budget.focus_left("reddit", t - 3600) <= 1500


# 4 -----------------------------------------------------------------------------------

def test_focus_beats_night(client, night, mon, rdb):
    rdb.set("night_spent:main", budget.NIGHT_BUDGET_SECONDS)       # closed for the night
    start(client)
    html = gate(client, "reddit")
    assert is_focus_gate(html) and "Reddit · Bedtime" not in html


def test_focus_beats_wind_down(client, winddown, mon):
    start(client)
    html = gate(client, "reddit")
    assert is_focus_gate(html) and "Reddit · Winding down" not in html


def test_focus_beats_a_cooldown_and_leaves_its_countdown_running(client, day, mon, rdb):
    began = time.time() - 600
    rdb.set("cooldown:main", began)
    start(client)
    html = gate(client, "reddit")
    assert is_focus_gate(html) and "Reddit · Cooldown" not in html
    assert act(client, "end").status_code == 200
    html = gate(client, "reddit")
    assert "Reddit · Cooldown" in html and not is_focus_gate(html)
    assert float(rdb.get("cooldown:main")) == pytest.approx(began)
    assert 2990 < budget.get_cooldown_remaining("reddit") <= 3000


def test_focus_beats_the_short_brake(client, day, mon, rdb):
    rdb.setex("soft_cd:reddit", 600, "1")
    start(client)
    assert is_focus_gate(gate(client, "reddit"))
    act(client, "end")
    assert "Reddit · Short break" in gate(client, "reddit")


# 5 -----------------------------------------------------------------------------------

def test_enter_is_refused_during_focus(client, day):
    start(client)
    resp = client.post("/enter?site=reddit")
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/budget?site=reddit")
    assert budget.r.keys("session:*") == [] and budget.r.get("active_token:reddit") is None
    # Music is exempt, and its Enter still works.
    assert client.post("/enter?site=spotify").status_code == 302
    assert budget.r.get("active_token:spotify")


# 6 -----------------------------------------------------------------------------------

def test_a_live_session_ends_at_its_next_heartbeat_with_the_gap_charged(client, day, session, rdb):
    tok = session("reddit", last_gap=12)
    rdb.set("scene:turn", 7)
    start(client)
    resp = client.post("/heartbeat?site=reddit")
    assert resp.status_code == 403 and resp.get_json()["status"] == "blocked"
    assert 11 < float(rdb.get("spent:main")) < 14                   # the gap was real use
    assert rdb.get("active_token:reddit") is None and rdb.get(f"session:{tok}") is None
    assert rdb.keys("cooldown*") == []
    assert rdb.keys("soft_pauses:*") == [] and rdb.keys("soft_cd:*") == []
    assert rdb.get("scene:turn") == "7"


@pytest.mark.parametrize("cap", ["slice", "bucket", "night"])
def test_a_ping_that_crosses_a_cap_mid_block_still_ends_quietly(client, session, rdb,
                                                                 request, cap):
    """The cap branches (soft pause, cluster brake, cooldown, picture) must not run when
    focus is what ends the session, even if this ping's 30 s gap crosses the cap."""
    request.getfixturevalue("night" if cap == "night" else "day")
    if cap == "slice":
        rdb.set("spent:main", budget.SITES["reddit"]["budget_seconds"] - 10)
    elif cap == "bucket":
        rdb.set("spent:main", budget.pool_max_budget("main") - 10)
    else:
        rdb.set("night_spent:main", budget.NIGHT_BUDGET_SECONDS - 10)
    tok = session("reddit", last_gap=40)                       # charged as the 30 s cap
    rdb.set("scene:turn", 7)
    start(client)
    resp = client.post("/heartbeat?site=reddit")
    assert resp.status_code == 403
    key = "night_spent:main" if cap == "night" else "spent:main"
    base = (budget.NIGHT_BUDGET_SECONDS if cap == "night" else
            budget.SITES["reddit"]["budget_seconds"] if cap == "slice" else
            budget.pool_max_budget("main"))
    assert float(rdb.get(key)) == pytest.approx(base - 10 + 30, abs=0.5)   # still charged
    assert rdb.get("active_token:reddit") is None and rdb.get(f"session:{tok}") is None
    assert rdb.keys("cooldown*") == []
    assert rdb.keys("soft_pauses:*") == [] and rdb.keys("soft_cd:*") == []
    assert rdb.get("scene:turn") == "7"


def test_music_keeps_playing_through_a_block(client, day, session, rdb):
    session("spotify")
    start(client)
    assert client.post("/heartbeat?site=spotify").status_code == 200


# 7 -----------------------------------------------------------------------------------

@pytest.mark.parametrize("headers", [
    {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
    {"Sec-Fetch-Site": "cross-site"},
    {"Origin": "https://www.reddit.com"},
])
def test_driving_the_block_cross_origin_is_refused(client, headers, rdb):
    resp = client.post("/focus", data={"action": "start", "m": "classic"}, headers=headers)
    assert resp.status_code == 403
    assert rdb.hgetall("focus") == {}
    start(client)
    resp = client.post("/focus", data={"action": "end"}, headers=headers)
    assert resp.status_code == 403 and budget.focus_active("reddit")


def test_the_gates_link_to_the_page_is_not_refused(client):
    """GET /focus is a separate, GET-only rule, so a cross-site navigation from the gate
    opens it. Folding it into the POST rule would guard every method and break the link."""
    resp = client.get("/focus?from=reddit", headers={"Sec-Fetch-Site": "cross-site"})
    assert resp.status_code == 200
    rules = {tuple(sorted(r.methods - {"HEAD", "OPTIONS"}))
             for r in budget.app.url_map.iter_rules() if r.rule == "/focus"}
    assert rules == {("GET",), ("POST",)}


@pytest.mark.parametrize("data", [
    {"action": "bogus"}, {}, {"action": "start"}, {"action": "start", "m": "huge"},
    {"action": "pick"}, {"action": "pick", "m": "x"}, {"action": "end", "m": "x"},
])
def test_an_unknown_action_or_mode_is_a_400_not_a_default(client, rdb, data):
    resp = client.post("/focus", data=data, headers=SAME_ORIGIN)
    assert resp.status_code == 400
    assert rdb.hgetall("focus") == {}


def test_the_page_lists_three_lengths_and_its_forms_post_back_with_from(client, mon):
    html = client.get("/focus?from=reddit").get_data(as_text=True)
    for label in ("25/5", "50/10", "90/20"):
        assert f">{label}</button>" in html
    assert 'action="/focus?from=reddit"' in html
    assert "Back to Reddit" in html
    resp = client.post("/focus?from=reddit", data={"action": "start", "m": "deep"},
                       headers=SAME_ORIGIN)
    assert resp.status_code == 303 and resp.headers["Location"] == "/focus?from=reddit"
    html = client.get("/focus?from=reddit").get_data(as_text=True)
    assert "End this block" in html and "Start a block" not in html


def test_the_page_count_rounds_up_and_reloads_only_past_the_deadline(client, rdb):
    """With under a second left, a floored count reached zero at once and reloaded the page
    in a loop until the box walked the phase on."""
    start(client)
    rdb.hset("focus", "ends_at", f"{time.time() + 0.4:.3f}")
    html = client.get("/focus").get_data(as_text=True)
    assert 'data-secs="1" data-run="1"' in html
    assert "if (s <= -1) { location.reload(); return; }" in html
    assert "s <= 0" not in html


# 8 -----------------------------------------------------------------------------------

def test_pick_mid_block_queues_and_leaves_the_end_alone(client, rdb):
    start(client)
    ends = rdb.hget("focus", "ends_at")
    v = act(client, "pick", "deep").get_json()
    assert v["mode"] == "classic" and v["next"] == "deep" and v["running"]
    assert rdb.hget("focus", "ends_at") == ends
    # Picking the current length again un-queues.
    assert act(client, "pick", "classic").get_json()["next"] is None


def test_pick_on_an_untouched_block_applies_at_once(client, rdb):
    v = act(client, "pick", "ultra").get_json()
    assert v == {"phase": "focus", "mode": "ultra", "running": False,
                 "remaining": 5400.0, "total": 5400, "next": None}


def test_pick_on_a_paused_block_queues(client, rdb):
    start(client)
    act(client, "pause")
    v = act(client, "pick", "deep").get_json()
    assert v["mode"] == "classic" and v["next"] == "deep"


# 9 -----------------------------------------------------------------------------------

def _log(rdb):
    return [json.loads(x) for k in rdb.keys("focus_log:*") for x in rdb.lrange(k, 0, -1)]


def test_ending_mid_focus_logs_one_entry_marked_ended_early(client, rdb):
    t = time.time()
    budget.focus_act("start", "deep", t - 600)
    assert act(client, "end").status_code == 200
    day = time.strftime("%Y-%m-%d", budget.local_acct())
    assert rdb.keys("focus_log:*") == [f"focus_log:{day}"]
    [e] = _log(rdb)
    assert e["mode"] == "deep" and e["planned_min"] == 50 and e["ended_early"] is True
    assert 9.9 <= e["actual_min"] <= 10.1
    assert 0 < rdb.ttl(f"focus_log:{day}") <= budget.HISTORY_TTL
    assert client.get("/focus?fmt=json").get_json()["running"] is False


def test_reset_mid_focus_also_logs_ended_early_and_a_break_or_idle_just_clears(client, rdb):
    start(client)
    act(client, "reset")
    assert [e["ended_early"] for e in _log(rdb)] == [True]
    act(client, "end")                        # idle
    act(client, "reset")                      # idle
    assert len(_log(rdb)) == 1
    start(client)
    rdb.hset("focus", "ends_at", f"{time.time() - 1:.3f}")         # now in the break
    assert act(client, "end").get_json()["phase"] == "focus"
    logs = _log(rdb)
    assert [e["ended_early"] for e in logs] == [True, False]       # the natural end only


def test_two_readers_walking_the_same_ending_log_it_once(rdb):
    t = 1_800_000_000.0
    budget.focus_act("start", "classic", t)
    for _ in range(3):
        budget.focus_state(t + 1600)
    assert len(_log(rdb)) == 1


# 10 ----------------------------------------------------------------------------------

def _numbers(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _numbers(v)
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        yield obj


def test_json_carries_seconds_from_now_never_a_clock_time(client, rdb):
    seen = [client.get("/focus?fmt=json").get_json(), start(client)]
    seen.append(act(client, "pick", "ultra").get_json())
    seen.append(act(client, "pause").get_json())
    seen.append(act(client, "resume").get_json())
    rdb.hset("focus", "ends_at", f"{time.time() - 1:.3f}")
    seen.append(client.get("/focus?fmt=json").get_json())          # break
    seen.append(act(client, "end").get_json())
    assert len(seen) == 7
    for v in seen:
        assert set(v) == {"phase", "mode", "running", "remaining", "total", "next"}, v
        nums = list(_numbers(v))
        assert len(nums) == 2, v                      # remaining and total, nothing else
        assert all(0 <= n <= 90 * 60 for n in nums), v


# 11 ----------------------------------------------------------------------------------

def test_a_redis_error_inside_focus_reads_as_no_block(client, day, rdb, monkeypatch, session):
    start(client)
    session("reddit")

    def broken(*a, **k):
        raise redis.exceptions.ConnectionError("focus read failed")

    monkeypatch.setattr(rdb, "transaction", broken)
    assert budget.focus_active("reddit") is False
    html = gate(client, "reddit")
    assert not is_focus_gate(html) and can_enter(html, "reddit")
    assert client.post("/heartbeat?site=reddit").status_code == 200


# 12 ----------------------------------------------------------------------------------

def test_focus_lives_on_the_box_and_not_where_the_year_in_review_appears():
    assert "/focus" in addon.MOVED_TO_BOX
    assert "/focus" not in addon.BUDGET_ENDPOINTS
    assert "/focus" not in budget.WRAPPED_POPUP_PATHS
    assert len(addon.BUDGET_ENDPOINTS) == 5          # the gated-origin count is unchanged
