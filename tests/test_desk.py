"""The desk display (/desk): the window picture, a pomodoro timer and the budget left, for
an old phone on the desk. Box origin only, and a page that only reads."""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import addon
import app as budget


def test_desk_is_served_by_the_box_and_never_on_a_gated_site():
    assert "/desk" in addon.MOVED_TO_BOX
    assert "/desk" not in addon.BUDGET_ENDPOINTS


def test_desk_is_get_only():
    """/desk itself changes nothing: the page drives the timer through POST /focus."""
    rules = [r for r in budget.app.url_map.iter_rules() if r.rule == "/desk"]
    assert len(rules) == 1
    assert rules[0].methods - {"HEAD", "OPTIONS"} == {"GET"}


def test_desk_renders_the_window_the_timer_and_the_budget(client):
    r = client.get("/desk")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert '<canvas id="cd-scene-c">' in html and "CooldownScene" in html
    assert 'id="timer"' in html and 'id="budget"' in html
    assert 'fetch("/remaining"' in html


def test_desk_writes_nothing(rdb, client):
    # The first render of ANY page mints ui_token (a context processor), so warm it up;
    # after that a view of the desk must leave Redis exactly as it found it.
    client.get("/desk")
    before = {k: rdb.dump(k) for k in rdb.keys("*")}
    client.get("/desk")
    after = {k: rdb.dump(k) for k in rdb.keys("*")}
    assert before == after


def test_desk_carries_no_tokens(client):
    """Box origin, but still: the page has no business holding the UI or feed tokens."""
    html = client.get("/desk").get_data(as_text=True)
    assert "ui_tok" not in html and "feed_tok" not in html
    assert not re.search(r'name="(ui|feed)_tok"', html)


def test_desk_labels_come_from_sites(client):
    html = client.get("/desk").get_data(as_text=True)
    for s in budget.SITES:
        assert f'"{s}": "{budget.SITES[s]["label"]}"' in html


def test_desk_does_not_carry_the_year_in_review_popup():
    """The year in review is a surprise that opens on its own week; a screen that is on all
    day must not be where it pops up (or peeks)."""
    assert "/desk" not in budget.WRAPPED_POPUP_PATHS


def test_desk_survives_a_missing_picture(client, monkeypatch):
    monkeypatch.setattr(budget, "scene_js", lambda: "")
    r = client.get("/desk")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert '<canvas id="cd-scene-c">' not in html and 'id="timer"' in html


def test_a_tap_asks_for_fullscreen(client):
    """On the phone, Chrome's address bar stays unless the page requests fullscreen."""
    html = client.get("/desk").get_data(as_text=True)
    assert "requestFullscreen" in html


def test_the_screen_goes_black_for_the_curfew_not_just_dim(client):
    """AMOLED: a dimmed pixel still ages, a black one is off. The page blanks itself over the
    box's own night hours, so the desk and the curfew agree on when night is."""
    html = client.get("/desk").get_data(as_text=True)
    assert f"DESK_NIGHT = [{budget.NIGHT_START_HOUR}, {budget.NIGHT_END_HOUR}]" in html
    assert 'visibility = dark ? "hidden"' in html
    assert "opacity = (h" not in html


def test_the_timer_offers_the_laptop_timers_three_lengths_and_starts_on_classic(client):
    """25/5, 50/10, 90/20 -- timer.html's Classic, Deep and Ultradian -- with the classic
    pomodoro shown until the box answers."""
    html = client.get("/desk").get_data(as_text=True)
    for m, label in (("classic", "25/5"), ("deep", "50/10"), ("ultra", "90/20")):
        assert f'<span data-m="{m}">{label}</span>' in html
    assert '<div id="tleft">25:00</div>' in html
    # The page's lengths and the box's must agree.
    for m, (f, b) in budget.FOCUS_MODES.items():
        assert f"{m}: {{focus: {f}, brk: {b}}}" in html


def test_the_desk_is_a_client_of_the_box_timer(client):
    """Since 2026-12-03 the box keeps the block (a running one closes the gated sites on
    every device), so the page polls and posts /focus and keeps nothing of its own."""
    html = client.get("/desk").get_data(as_text=True)
    assert 'fetch("/focus?fmt=json", {cache: "no-store"' in html
    assert 'method: "POST"' in html
    assert "setInterval(pollFocus, 5000)" in html
    for action in ('"pause"', '"resume"', '"reset"', '"pick"'):
        assert action in html, action
    assert "localStorage" not in html and "desk-timer" not in html
    assert "box unreachable" in html
    # A poll that started before a tap must not land after it and restore the old state.
    assert "var mine = seq;" in html and "if (mine === seq) apply(v);" in html
    assert "if (!ok) return;\n    seq++;" in html
    # Taps are dropped while the box is unreachable, rather than running a local timer
    # that blocks nothing.
    assert "if (!ok) return;" in html
    # The chime and the local tick between polls stay.
    assert "function chime()" in html and "setInterval(function(){ clock(); render(); night(); }, 500)" in html


def test_night_blackout_keys_off_the_boxs_running_block(client):
    html = client.get("/desk").get_data(as_text=True)
    assert "&& !running() &&" in html and "st.endsAt" not in html


def test_world_clocks_for_new_york_amsterdam_and_delhi(client):
    """Under the local clock: NYC, AMS, DEL, each formatted in its own zone on the phone
    (Intl, 24-hour), and a failure hides the row instead of breaking the page."""
    html = client.get("/desk").get_data(as_text=True)
    for tz, label in (("America/New_York", "NYC"), ("Europe/Amsterdam", "AMS"),
                      ("Asia/Kolkata", "DEL")):
        assert f'<div class="z" data-tz="{tz}"><div class="zl">{label}</div>' in html, tz
    assert 'new Intl.DateTimeFormat("en-GB", {timeZone: zc[zi].getAttribute("data-tz")' in html
    assert 'hourCycle: "h23"' in html
    assert "catch (e) { noZones(); }" in html
