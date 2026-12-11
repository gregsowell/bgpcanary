"""The "RIS Live stopped" warning (Service._check_ris_live): it opens once bgpcanary has been cut off from RIS Live
(disconnected, or not back in sync) for ris_live_alert_minutes (60 by default, a setting), and closes once it's back
in sync. A connection that's up but quiet isn't a stop: the stream carries only what concerns your prefixes, which can
be nothing for hours. /healthz says whether it's connected. Webhooks on httpx.MockTransport."""
import json
import time

import pytest

from conftest import CONFIG
from test_alert_delivery import HOOK_OK, hooks, run, svc  # noqa: F401


def check(svc, now):
    async def step():
        svc._check_ris_live(now)
    return step


def ris_events(svc):
    return [dict(r) for r in svc.aconn.execute("SELECT * FROM events WHERE kind='ris_live' ORDER BY id")]


def test_cut_off_for_the_set_time_opens_a_warning_and_its_return_closes_it(svc, hooks):
    t = time.time()
    svc.first_sync.set()
    svc.engine.status["ws_connected"] = False
    svc.live_since, svc.unheard_since = t - 7200, t - 3600 + 30   # dropped 59.5 minutes ago
    run(svc, check(svc, t))
    assert ris_events(svc) == []
    run(svc, check(svc, t + 30))
    (ev,) = ris_events(svc)
    assert ev["severity"] == "warning" and ev["start_ts"] == t - 3600 + 30 and ev["end_ts"] is None
    d = json.loads(ev["detail"])
    assert d["connected"] is False and "it can't connect, and keeps trying" in d["note"]
    assert [p["phase"] for p in hooks.to(HOOK_OK)] == ["open"]
    svc.engine.status.update(ws_connected=True, ws_since=t + 50)   # connected, not in sync yet: still cut off
    run(svc, check(svc, t + 60))
    assert len(ris_events(svc)) == 1 and ris_events(svc)[0]["end_ts"] is None
    svc.unheard_since = None   # back in sync
    run(svc, check(svc, t + 90))
    (ev,) = ris_events(svc)
    assert ev["end_ts"] == t + 90
    assert [p["phase"] for p in hooks.to(HOOK_OK)] == ["open", "close"]


def test_connected_again_but_not_back_in_sync_says_so(svc, hooks):
    t = time.time()
    svc.live_since, svc.unheard_since = t - 7200, t - 3600
    svc.engine.status.update(ws_connected=True, ws_since=t - 60)
    run(svc, check(svc, t))
    d = json.loads(ris_events(svc)[0]["detail"])
    assert d["connected"] is True and "connected again, but not back in sync yet" in d["note"]


def test_a_connection_thats_up_but_quiet_isnt_a_stop(svc, hooks):
    t = time.time()
    svc.live_since, svc.unheard_since = t - 86400, None
    svc.engine.status.update(ws_connected=True, ws_since=t - 86000, last_msg=t - 4 * 3600)   # (quiet prefixes)
    run(svc, check(svc, t))
    assert ris_events(svc) == [] and hooks.got == []


def test_a_stream_that_delivers_is_never_quiet(svc, hooks):
    t = time.time()
    svc.live_since, svc.unheard_since = t - 86400, None
    svc.engine.status.update(ws_connected=True, ws_since=t - 86000, last_msg=t - 5)
    run(svc, check(svc, t))
    assert ris_events(svc) == [] and hooks.got == []


def test_nothing_is_reported_before_ris_live_is_first_tried(svc, hooks):
    t = time.time()
    svc.live_since, svc.unheard_since = None, t - 86400   # a long first history load
    run(svc, check(svc, t))
    assert ris_events(svc) == []
    svc.live_since = t - 600   # (counted from when the stream was first tried, not from the start)
    run(svc, check(svc, t))
    assert ris_events(svc) == []


def test_the_time_is_a_setting(svc, hooks):
    from bgpcanary import config
    assert config.load(CONFIG).ris_live_alert_minutes == 60
    assert any(t[0] == "ris_live_alert_minutes" for t in config.TUNING)
    assert any(t["kind"] == "ris_live" and "ris_live_alert_minutes" in t["tuning"] for t in config.ALERT_TYPES)
    (_a, _s, _label, kind, opts), = [t for t in config.TUNING if t[0] == "ris_live_alert_minutes"]
    assert config.coerce_tuning("ris_live_alert_minutes", kind, opts, "30") == 30
    for bad in ("5", "1441", "soon"):
        with pytest.raises(ValueError):
            config.coerce_tuning("ris_live_alert_minutes", kind, opts, bad)
    svc.cfg.ris_live_alert_minutes = 15
    t = time.time()
    svc.live_since, svc.unheard_since = t - 7200, t - 15 * 60
    run(svc, check(svc, t))
    assert len(ris_events(svc)) == 1


def test_one_still_open_from_before_a_restart_closes_once_ris_live_is_back_in_sync(svc, hooks):
    t = time.time()
    svc.aconn.execute("INSERT INTO events(kind, severity, start_ts, title, detail, historical, alerted) "
                      "VALUES('ris_live', 'warning', ?, 'RIS Live stopped', '{}', 0, 1)", (t - 5000,))
    svc.aconn.commit()
    svc._find_ris_alert(t)
    run(svc, check(svc, t + 30))   # the start's history load: not tried yet, so not back either
    assert ris_events(svc)[0]["end_ts"] is None
    svc.live_since, svc.unheard_since = t + 40, t   # tried: connected, then the first sync
    run(svc, check(svc, t + 60))
    assert ris_events(svc)[0]["end_ts"] is None
    svc.unheard_since = None
    svc.first_sync.set()
    svc.engine.status.update(ws_connected=True, ws_since=t + 45)
    run(svc, check(svc, t + 90))
    (ev,) = ris_events(svc)
    assert ev["end_ts"] == t + 90 and [p["phase"] for p in hooks.to(HOOK_OK)] == ["close"]


def test_healthz_says_whether_ris_live_data_is_flowing(web, client):
    d = client.get("/healthz").json()
    assert d["ok"] is True and d["ris_live"] == "connected" and isinstance(d["ris_heard_s"], int)
    assert "maintenance" not in d   # (not for anyone who asks)
    st, before = web.svc.engine.status, dict(web.svc.engine.status)
    try:
        st["ws_connected"] = False
        assert client.get("/healthz").json()["ris_live"] == "starting"
        web.svc.live_since = time.time() - 60
        d = client.get("/healthz").json()
        assert d["ris_live"] == "disconnected" and d["ok"] is True
    finally:
        st.clear()
        st.update(before)
        web.svc.live_since = None


def test_the_setting_is_on_the_detection_settings_page(admin_client):
    page = admin_client.get("/settings/advanced").text
    assert "ris_live_alert_minutes" in page and "Alert when cut off from RIS Live for" in page
