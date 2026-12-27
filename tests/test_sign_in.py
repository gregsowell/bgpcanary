""""Keep me signed in", and how long a sign-in lasts: with it a week without use (a month at most), without it until the
browser closes or 12 hours without use."""
import re
import sqlite3
import time

import pytest

from bgpcanary import auth, db
from conftest import PASSWORD, new_client

DAY, HOUR = 86400, 3600
real_time = time.time


@pytest.fixture
def clock(monkeypatch):
    """Moves the clock on, for the app and for the cookie's signature alike."""
    late = [0]
    monkeypatch.setattr(time, "time", lambda: real_time() + late[0])

    def forward(seconds):
        late[0] += seconds
    return forward


@pytest.fixture(scope="module", autouse=True)
def carol(web):
    """An account of this file's own: changing a password signs it out everywhere, and the other tests share alice's."""
    auth.set_user(web.svc.aconn, "carol", PASSWORD, role="viewer")
    yield
    auth.delete_user(web.svc.aconn, "carol")


def sign_in(web, keep=None, **more):
    c = new_client(web)
    data = {"username": "carol", "password": PASSWORD, "next": "/", **more}
    if keep is not None:   # (as the form sends it: a hidden 0, and a 1 after it when the box is ticked)
        data["keep"] = ["0", "1"] if keep else ["0"]
    r = c.post("/login", data=data, follow_redirects=False)
    return c, r


def cookie(r):
    return next((v for k, v in r.headers.multi_items() if k == "set-cookie" and v.startswith("bgpcanary=")), "")


def signed_in(c):
    r = c.get("/events", follow_redirects=False)
    assert r.status_code in (200, 303), r.status_code
    return r.status_code == 200


def test_the_box_is_on_the_form_and_ticked(client):
    t = client.get("/login").text
    box = re.search(r'<input type="checkbox" name="keep" value="1"[^>]*>', t).group(0)
    assert "checked" in box and "Keep me signed in" in t


def test_kept_the_cookie_outlives_the_browser(web):
    c, r = sign_in(web, keep=True)
    assert r.status_code == 303 and re.search(r"max-age=604800", cookie(r), re.I)
    assert signed_in(c)


def test_not_kept_the_cookie_ends_with_the_browser(web):
    c, r = sign_in(web, keep=False)
    assert r.status_code == 303 and cookie(r) and "max-age" not in cookie(r).lower() and "expires" not in cookie(r).lower()
    assert "httponly" in cookie(r).lower() and "samesite=strict" in cookie(r).lower()
    assert signed_in(c)


def test_a_sign_in_that_says_nothing_about_it_is_kept(web):
    """A script or an old page that posts the form without the field: as before."""
    _c, r = sign_in(web)
    assert re.search(r"max-age=604800", cookie(r), re.I)


def test_a_mistyped_password_keeps_the_box_as_it_was(web, monkeypatch):
    monkeypatch.setattr(web.asyncio, "sleep", lambda _s: _nothing())
    _c, r = sign_in(web, keep=False, password="wrong")
    assert "Invalid username or password." in r.text
    assert "checked" not in re.search(r'<input type="checkbox" name="keep"[^>]*>', r.text).group(0)
    sign_in(web, keep=True)   # (clears the failed attempt)


async def _nothing():
    pass


def test_not_kept_it_ends_after_12_hours_without_use(web, clock):
    kept, short = sign_in(web, keep=True)[0], sign_in(web, keep=False)[0]
    for _ in range(4):   # (used now and then, it goes on)
        clock(11 * HOUR)
        assert signed_in(short) and signed_in(kept)
    clock(13 * HOUR)
    assert not signed_in(short) and signed_in(kept)


def test_a_page_left_open_is_no_use(web, clock):
    """Its scripts ask for news every minute: not kept, it still ends after 12 hours, and a wall display that is kept goes on."""
    kept, short = sign_in(web, keep=True)[0], sign_in(web, keep=False)[0]
    for _ in range(11):
        clock(HOUR)
        assert short.get("/api/status").status_code == kept.get("/api/status").status_code == 200
    clock(2 * HOUR)
    assert short.get("/api/status").status_code == 401 and not signed_in(short)
    for _ in range(9):
        clock(DAY)
        assert kept.get("/api/status").status_code == 200
    assert signed_in(kept)


def test_used_every_day_it_lasts_the_month(web, clock):
    """Before 1.7.19 the cookie was only written when signing in, so it ran out a week later however much the site was used."""
    c, _r = sign_in(web, keep=True)
    for day in range(1, 30):
        clock(DAY)
        assert signed_in(c), f"signed out on day {day}"
    clock(2 * DAY)
    assert not signed_in(c)   # (31 days: everyone signs in again once a month)


def test_unused_for_a_week_it_ends(web, clock):
    c, _r = sign_in(web, keep=True)
    clock(8 * DAY)
    assert not signed_in(c)


def test_the_cookie_is_written_again_once_a_day_and_no_more(web, clock):
    for keep in (True, False):
        c, _r = sign_in(web, keep=keep)
        assert not cookie(c.get("/events"))
        clock(6 * HOUR)
        assert not cookie(c.get("/events"))
        clock(6 * HOUR - 60)
        assert not cookie(c.get("/events"))
        clock(11 * HOUR)
        assert not cookie(c.get("/events"))
        clock(2 * HOUR)
        again = cookie(c.get("/events"))
        assert again and ("max-age" in again.lower()) == keep   # (still one that ends with the browser)


def test_changing_the_password_carries_it_over(web):
    for keep in (True, False):
        c, _r = sign_in(web, keep=keep)
        r = c.post("/settings/password", data={"current": PASSWORD, "new": PASSWORD + "x", "confirm": PASSWORD + "x"}, follow_redirects=False)
        try:
            assert r.status_code in (200, 303) and ("max-age" in cookie(r).lower()) == keep, r.text[:300]
            assert signed_in(c)
        finally:
            auth.set_user(web.svc.aconn, "carol", PASSWORD, role="viewer")


def test_an_older_database_gets_the_column_and_its_sessions_stay(tmp_path):
    path = str(tmp_path / "old.db")
    db.init(path)
    c = sqlite3.connect(path)
    c.execute("ALTER TABLE sessions DROP COLUMN keep")
    c.execute("INSERT INTO sessions(id, username, created, seen) VALUES(?,?,?,?)", (auth._sid_hash("x" * 40), "alice", time.time() - 9 * DAY, time.time() - 2 * DAY))
    c.commit()
    c.close()
    db.init(path)
    c = db.connect(path)
    assert c.execute("SELECT keep FROM sessions").fetchone()[0] == 1 and auth.session_valid(c, "alice", "x" * 40)
    c.close()
