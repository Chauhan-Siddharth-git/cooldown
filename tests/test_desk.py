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
    """Nothing on the desk changes state: the timer lives in the browser."""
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
    pomodoro as the default."""
    html = client.get("/desk").get_data(as_text=True)
    for m, label in (("classic", "25/5"), ("deep", "50/10"), ("ultra", "90/20")):
        assert f'<span data-m="{m}">{label}</span>' in html
    assert 'return fresh("classic");' in html
    assert '<div id="tleft">25:00</div>' in html
