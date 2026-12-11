"""Maintenance mode (bgpcanary/maintenance.py): a set time, a minute to a day, that ends by itself; alerts wait for its
end and then go out as their events stand (Service._release_held); the Settings panel, the banner on every page, the
event page and the API say so. Webhooks on httpx.MockTransport (test_alert_delivery's fixtures)."""
import time

import pytest

from conftest import NOW
from test_alert_delivery import HOOK_BAD, HOOK_OK, closed, due, hooks, opened, queue, run, svc  # noqa: F401

T = 1_800_000_000


@pytest.fixture
def conn(tmp_path):
    from bgpcanary import db
    db.init(str(tmp_path / "m.db"))
    c = db.connect(str(tmp_path / "m.db"))
    yield c
    c.close()


@pytest.fixture
def clean(web):
    """The seeded app's maintenance windows are cleared again afterwards."""
    from bgpcanary import db, maintenance
    yield web
    db.kv_set(web.svc.aconn, maintenance.KV, [])
    web.svc.aconn.execute("DELETE FROM alert_queue")
    web.svc.aconn.commit()


# ------------------------------------------------------------------------------------------------ the window
def test_maintenance_lasts_what_was_asked_and_ends_by_itself(conn):
    from bgpcanary import maintenance
    maintenance.start(conn, 30, "alice", "router swap", now=T)
    assert maintenance.active(conn, T + 29 * 60) and not maintenance.active(conn, T + 30 * 60)
    assert maintenance.current(conn, T + 60)["left"] == 29 * 60
    assert maintenance.covering(conn, T + 10)["note"] == "router swap"
    assert maintenance.covering(conn, T + 3600) is None and maintenance.covering(conn, T - 1) is None


@pytest.mark.parametrize("minutes", [0, -5, 1441, "", "abc", "1.5"])
def test_it_lasts_a_minute_to_a_day(conn, minutes):
    from bgpcanary import maintenance
    with pytest.raises(ValueError):
        maintenance.start(conn, minutes, "alice", now=T)
    assert not maintenance.active(conn, T)


def test_extending_it_never_reaches_past_a_day_from_now_and_ending_it_ends_it(conn):
    from bgpcanary import maintenance
    maintenance.start(conn, 60, "alice", now=T)
    with pytest.raises(ValueError):   # (already on)
        maintenance.start(conn, 60, "bob", now=T + 60)
    w = maintenance.extend(conn, 30, "bob", now=T + 60)
    assert w["until"] == T + 90 * 60 and w["extended_by"] == "bob"
    w = maintenance.extend(conn, 1440, "bob", now=T + 120)
    assert w["until"] == T + 120 + 1440 * 60
    assert maintenance.end(conn, "carol", now=T + 600)["ended_by"] == "carol"
    assert not maintenance.active(conn, T + 600) and maintenance.end(conn, "carol", now=T + 700) is None
    with pytest.raises(ValueError):
        maintenance.extend(conn, 30, "bob", now=T + 700)


def test_only_the_newest_windows_are_kept(conn):
    from bgpcanary import maintenance
    for i in range(maintenance.KEEP + 5):
        maintenance.start(conn, 1, "alice", now=T + i * 120)
    ws = maintenance.windows(conn)
    assert len(ws) == maintenance.KEEP and ws[-1]["since"] == T + (maintenance.KEEP + 4) * 120


# ------------------------------------------------------------------------------------------------ held alerts
def test_an_event_still_going_when_it_ends_sends_its_alert_then(svc, hooks):
    from bgpcanary import maintenance
    maintenance.start(svc.aconn, 60, "alice", "core upgrade")
    run(svc, opened(svc))
    assert hooks.got == [] and [q["state"] for q in queue(svc)] == ["held"]
    run(svc, due(svc, time.time()))   # still on: nothing
    assert hooks.got == []
    maintenance.end(svc.aconn, "alice")
    run(svc, due(svc, time.time()))
    (p,) = hooks.to(HOOK_OK)
    assert p["phase"] == "open" and "Held during maintenance" in p["text"] and "core upgrade" in p["text"]
    assert queue(svc) == []


def test_one_that_came_and_went_during_it_sends_nothing(svc, hooks):
    from bgpcanary import maintenance
    maintenance.start(svc.aconn, 60, "alice")
    eid = run(svc, opened(svc))
    run(svc, closed(svc, eid))
    assert sorted(q["phase"] for q in queue(svc)) == ["close", "open"]
    maintenance.end(svc.aconn, "alice")
    run(svc, due(svc, time.time()))
    assert hooks.got == [] and queue(svc) == []


def test_one_alerted_before_it_began_sends_its_recovery_after(svc, hooks):
    from bgpcanary import maintenance
    eid = run(svc, opened(svc))
    maintenance.start(svc.aconn, 60, "alice")
    run(svc, closed(svc, eid))
    assert [p["phase"] for p in hooks.to(HOOK_OK)] == ["open"]
    maintenance.end(svc.aconn, "alice")
    run(svc, due(svc, time.time()))
    assert [p["phase"] for p in hooks.to(HOOK_OK)] == ["open", "close"]


def test_an_escalation_during_it_goes_out_after_if_the_event_is_still_going(svc, hooks):
    from bgpcanary import maintenance
    eid = run(svc, opened(svc, "more_specific", "warning"))
    maintenance.start(svc.aconn, 60, "alice")
    svc.aconn.execute("UPDATE events SET severity='critical' WHERE id=?", (eid,))
    svc.aconn.commit()

    async def escalate():
        svc.engine._emit(eid, "escalate")
    run(svc, escalate)
    assert [q["phase"] for q in queue(svc)] == ["escalate"]
    maintenance.end(svc.aconn, "alice")
    run(svc, due(svc, time.time()))
    assert [p["phase"] for p in hooks.to(HOOK_OK)] == ["open", "escalate"]


def test_when_the_time_is_up_what_it_held_goes_out_by_itself(svc, hooks):
    from bgpcanary import maintenance
    maintenance.start(svc.aconn, 1, "alice", now=time.time() - 30)   # 30 seconds left
    run(svc, opened(svc))
    assert hooks.got == []
    run(svc, due(svc, time.time() + 31))   # nobody ended it
    assert [p["phase"] for p in hooks.to(HOOK_OK)] == ["open"]


def test_retries_wait_while_it_is_on(svc, hooks):
    from bgpcanary import maintenance
    hooks.failing.add(HOOK_BAD)
    run(svc, opened(svc))
    hooks.failing.clear()
    maintenance.start(svc.aconn, 60, "alice")
    run(svc, due(svc, time.time() + 600))
    assert len(hooks.to(HOOK_BAD)) == 1
    maintenance.end(svc.aconn, "alice")
    run(svc, due(svc, time.time() + 600))
    assert len(hooks.to(HOOK_BAD)) == 2 and queue(svc) == []


# ------------------------------------------------------------------------------------------------ the pages
def test_an_admin_starts_it_and_everyone_sees_the_banner(clean, admin_client, viewer_client, token):
    from conftest import bearer
    r = admin_client.post("/maintenance", data={"action": "start", "minutes": "60", "custom": "",
                                                "note": "core upgrade"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/settings?msg=Maintenance%20is%20on")
    page = viewer_client.get("/").text
    assert 'id="maint-banner"' in page and "core upgrade" in page and "started by alice" in page
    assert 'action="/maintenance"' not in page   # (a viewer gets no buttons)
    assert 'action="/maintenance"' in admin_client.get("/events").text
    settings = admin_client.get("/settings").text
    assert 'id="maintenance"' in settings and 'value="extend"' in settings and 'value="end"' in settings
    d = viewer_client.get("/api/v1/status", headers=bearer(token)).json()
    assert d["maintenance"]["by"] == "alice" and d["maintenance"]["note"] == "core upgrade"
    r = admin_client.post("/maintenance", data={"action": "end"}, follow_redirects=False)
    assert "ended" in r.headers["location"]
    assert 'id="maint-banner"' not in viewer_client.get("/").text
    assert viewer_client.get("/api/v1/status", headers=bearer(token)).json()["maintenance"] is None


def test_a_viewer_cant_start_it(clean, viewer_client):
    from bgpcanary import maintenance
    r = viewer_client.post("/maintenance", data={"action": "start", "minutes": "60"}, follow_redirects=False)
    assert r.status_code == 403 and not maintenance.active(clean.svc.aconn)


def test_the_banner_buttons_go_back_to_the_page_and_only_to_this_site(clean, admin_client):
    from bgpcanary import maintenance
    admin_client.post("/maintenance", data={"action": "start", "minutes": "15"})
    r = admin_client.post("/maintenance", data={"action": "extend", "minutes": "30", "back": "/events"},
                          follow_redirects=False)
    assert r.headers["location"] == "/events"
    assert 44 * 60 < maintenance.current(clean.svc.aconn)["left"] <= 45 * 60
    r = admin_client.post("/maintenance", data={"action": "end", "back": "//evil.example.com/x"}, follow_redirects=False)
    assert r.headers["location"].startswith("/settings?msg=")
    assert not maintenance.active(clean.svc.aconn)


def test_a_time_out_of_range_is_refused(clean, admin_client):
    from bgpcanary import maintenance
    r = admin_client.post("/maintenance", data={"action": "start", "minutes": "60", "custom": "5000"},
                          follow_redirects=False)
    assert "err=1" in r.headers["location"] and not maintenance.active(clean.svc.aconn)


def test_the_event_page_says_it_began_during_maintenance_and_what_waits(clean, admin_client):
    from bgpcanary import maintenance
    maintenance.start(clean.svc.aconn, 1440, "alice", "planned", now=NOW - 7300)   # event 2 began during it
    clean.svc.aconn.execute("INSERT INTO alert_queue(event_id, phase, created, state) VALUES(2, 'open', ?, 'held')",
                            (NOW - 7200,))
    clean.svc.aconn.commit()
    page = admin_client.get("/events/2").text
    assert "Began during" in page and "planned" in page and "until maintenance ends" in page
    assert "Its alerts wait for the end" in page   # (still on)
    assert "Began during" not in admin_client.get("/events/4").text
    maintenance.end(clean.svc.aconn, "alice")
    assert "Its alerts waited for the end" in admin_client.get("/events/2").text
