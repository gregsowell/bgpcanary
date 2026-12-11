"""Alert delivery (Service._decide, _deliver and the alert queue): an alert that fails on a channel is tried again
there, and only there, for about an hour; one a stop cut off goes out at the next start; slow tree pictures don't
hold an alert up. The webhooks' far end is httpx.MockTransport: nothing leaves the machine.
Maintenance mode's held alerts are in test_maintenance.py, the RIS Live alert in test_ris_live_alert.py."""
import asyncio
import dataclasses
import json
import time

import httpx
import pytest

from conftest import CONFIG, P1

HOOK_OK, HOOK_BAD = "https://hooks.example.com/ok-7f3a", "https://hooks.example.com/bad-9c1d"


class Hooks:
    """The webhooks' far end: what each URL was sent, and which ones answer HTTP 500."""

    def __init__(self):
        self.got = []         # (url, payload)
        self.failing = set()

    def __call__(self, request):
        url = str(request.url)
        self.got.append((url, json.loads(request.content)))
        return httpx.Response(500 if url in self.failing else 200)

    def to(self, url):
        return [p for u, p in self.got if u == url]


@pytest.fixture
def hooks(monkeypatch):
    from bgpcanary import alerts
    h, real = Hooks(), httpx.AsyncClient
    monkeypatch.setattr(alerts.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(h), **kw))
    return h


@pytest.fixture
def svc(tmp_path, monkeypatch, hooks):
    """A scratch Service on a fresh database with two JSON webhooks, "ok" and "bad" (see test_gap_list's for the
    module globals put back afterwards)."""
    from bgpcanary import config, routeviews, tree
    from bgpcanary.service import Service
    monkeypatch.setattr(routeviews, "on_usage", routeviews.on_usage)
    monkeypatch.setattr(tree, "HISTORY", tree.HISTORY)
    cfg = dataclasses.replace(config.load(CONFIG), prefixes=[P1], control_prefixes=[], alert_kinds={},
                              db_path=str(tmp_path / "alerts.db"),
                              webhooks=[config.WebhookCfg(url=HOOK_OK, format="json", name="ok"),
                                        config.WebhookCfg(url=HOOK_BAD, format="json", name="bad")])
    s = Service(cfg)
    yield s
    s.conn.close()


def run(svc, step):
    """Run `step()` (a coroutine function) on an event loop, then whatever it started (the events' alerts)."""
    async def main():
        out = await step()
        while svc.bg:
            await asyncio.gather(*list(svc.bg), return_exceptions=True)
        return out
    return asyncio.run(main())


def opened(svc, kind="origin_hijack", severity="critical"):
    async def step():
        return svc.engine._new_event(kind, severity, P1, time.time() - 60, f"{kind} on {P1}", {"origin": 64511})
    return step


def closed(svc, eid):
    async def step():
        svc.engine._close_event(eid, time.time())
    return step


def due(svc, at):
    return lambda: svc._alerts_due(at)


def queue(svc):
    return [dict(r) for r in svc.aconn.execute("SELECT * FROM alert_queue ORDER BY created")]


def quiet_event(svc, created=None):
    """An event put in the database the way a stop leaves it: its opening alert still 'deciding'."""
    cur = svc.aconn.execute("INSERT INTO events(kind, severity, prefix, start_ts, title, detail, historical) "
                            "VALUES('origin_hijack', 'critical', ?, ?, 'Origin hijack', '{}', 0)", (P1, time.time() - 300))
    svc.aconn.execute("INSERT INTO alert_queue(event_id, phase, created, state) VALUES(?, 'open', ?, 'deciding')",
                      (cur.lastrowid, created or time.time() - 120))
    svc.aconn.commit()
    return cur.lastrowid


# ------------------------------------------------------------------------------------------------ sending
def test_an_alert_that_goes_out_leaves_nothing_waiting(svc, hooks):
    run(svc, opened(svc))
    assert [p["phase"] for p in hooks.to(HOOK_OK)] == ["open"] and len(hooks.to(HOOK_BAD)) == 1
    assert queue(svc) == []
    assert svc.aconn.execute("SELECT alerted FROM events").fetchone()[0] == 1


def test_a_channel_that_failed_is_tried_again_and_only_it(svc, hooks):
    from bgpcanary import alerts
    hooks.failing.add(HOOK_BAD)
    run(svc, opened(svc))
    (q,) = queue(svc)
    assert q["state"] == "retry" and q["attempts"] == 1
    assert json.loads(q["channels"]) == [alerts.channel_key(svc.cfg.webhooks[1])]
    assert 100 < q["next_ts"] - time.time() <= 120   # two minutes later
    hooks.failing.clear()
    run(svc, due(svc, time.time() + 60))   # not due yet
    assert len(hooks.to(HOOK_BAD)) == 1
    run(svc, due(svc, q["next_ts"] + 1))
    assert len(hooks.to(HOOK_OK)) == 1 and len(hooks.to(HOOK_BAD)) == 2   # the one that failed, and only it
    assert "Late: the first try" in hooks.to(HOOK_BAD)[1]["text"]
    assert queue(svc) == []
    log = svc.aconn.execute("SELECT channel, ok FROM alert_log ORDER BY id").fetchall()
    assert [tuple(r) for r in log] == [("webhook:ok", 1), ("webhook:bad", 0), ("webhook:bad", 1)]


def test_a_channel_that_keeps_failing_is_given_up_after_the_last_try(svc, hooks, caplog):
    from bgpcanary.service import RETRY_MINUTES
    hooks.failing.add(HOOK_BAD)
    run(svc, opened(svc))
    at = time.time()
    for minutes in RETRY_MINUTES:
        at += minutes * 60 + 1
        run(svc, due(svc, at))
    assert len(hooks.to(HOOK_BAD)) == 1 + len(RETRY_MINUTES) and len(hooks.to(HOOK_OK)) == 1
    assert queue(svc) == [] and "giving up" in caplog.text
    assert sum(RETRY_MINUTES) <= 60   # tried for under an hour


def test_an_opening_isnt_sent_again_once_its_event_is_over(svc, hooks):
    hooks.failing.add(HOOK_BAD)
    eid = run(svc, opened(svc))
    hooks.failing.clear()
    run(svc, closed(svc, eid))   # its recovery goes to both, and says it all
    run(svc, due(svc, time.time() + 600))
    assert [p["phase"] for p in hooks.to(HOOK_BAD)] == ["open", "close"]
    assert queue(svc) == []


def test_alerts_the_settings_dont_want_wait_for_nothing(svc, hooks):
    svc.cfg.alert_kinds["origin_hijack"] = "off"
    run(svc, opened(svc))
    assert hooks.got == [] and queue(svc) == []


# ------------------------------------------------------------------------------------------------ a stop
def test_an_alert_a_stop_cut_off_goes_out_at_the_next_start(svc, hooks):
    quiet_event(svc)
    rows = svc._cut_off_alerts()
    assert len(rows) == 1
    run(svc, lambda: svc._resume_cut_off(rows))
    (p,) = hooks.to(HOOK_OK)
    assert p["phase"] == "open" and "Late: bgpcanary was restarted before this alert went out" in p["text"]
    assert queue(svc) == []


def test_one_cut_off_too_long_ago_isnt_sent(svc, hooks):
    from bgpcanary.service import RESUME_HOURS
    quiet_event(svc, created=time.time() - RESUME_HOURS * 3600 - 60)
    run(svc, lambda: svc._resume_cut_off(svc._cut_off_alerts()))
    assert hooks.got == [] and queue(svc) == []


def test_an_alert_on_its_way_is_noted_before_anything_else(svc, hooks, monkeypatch):
    """What the next start goes by: the row is written when the event is, before the alert is even decided."""
    seen = []

    async def handle(eid, phase, resumed=False):
        seen.append([q["state"] for q in queue(svc)])
    monkeypatch.setattr(svc, "_handle_event", handle)
    run(svc, opened(svc))
    assert seen == [["deciding"]]


# ------------------------------------------------------------------------------------------------ pictures
def test_slow_pictures_dont_hold_an_alert_up(svc, hooks, monkeypatch):
    from bgpcanary import alerts, service, tree
    sent = []
    monkeypatch.setattr(alerts, "_send_email", lambda cfg, subject, text, body, images: sent.append(list(images)))
    svc.cfg.email.enabled, svc.cfg.email.recipients = True, ["noc@example.com"]

    async def slow(*a, **k):
        await asyncio.sleep(30)
    monkeypatch.setattr(tree, "event_images", slow)
    monkeypatch.setattr(service, "PICTURES_WAIT", 0.05)
    t0 = time.monotonic()
    run(svc, opened(svc))
    assert time.monotonic() - t0 < 5 and sent == [[]]   # sent at once, without them
    assert len(hooks.to(HOOK_OK)) == 1


def test_the_neighbour_lookup_gives_up_waiting_and_uses_what_it_has(monkeypatch):
    from bgpcanary import ripe, tree

    async def slow_stat(call, sourceapp, **params):
        await asyncio.sleep(30)
    monkeypatch.setattr(ripe, "stat", slow_stat)
    monkeypatch.setattr(tree, "HISTORY", None)
    monkeypatch.setattr(tree, "_NBR", {64496: (time.time() - 7 * 3600, [(64510, 3)], {64510})})   # known, if old
    t0 = time.monotonic()
    out = asyncio.run(tree.upstream_neighbors("bgpcanary-test", [64496, 64497], timeout=0.05))
    assert time.monotonic() - t0 < 5
    assert out == {64496: [(64510, 3)], 64497: []}


# ------------------------------------------------------------------------------------------------ alerts.send
def test_each_result_still_reads_as_channel_ok_error_and_carries_its_key(hooks):
    from bgpcanary import alerts, config
    cfg = dataclasses.replace(config.load(CONFIG), webhooks=[config.WebhookCfg(url=HOOK_OK, format="json", name="ok"),
                                                             config.WebhookCfg(url=HOOK_BAD, format="json", name="bad")])
    hooks.failing.add(HOOK_BAD)
    ev = {"id": 7, "kind": "test", "severity": "info", "prefix": P1, "start_ts": time.time(), "end_ts": None,
          "title": "Test"}
    res = asyncio.run(alerts.send(cfg, None, ev, "test"))
    assert [(c, ok) for c, ok, _e in res] == [("webhook:ok", True), ("webhook:bad", False)]
    assert [r.key for r in res] == [alerts.channel_key(w) for w in cfg.webhooks]
    assert all("9c1d" not in (r.key + (r[2] or "")) for r in res)   # the URL (the webhook's secret) in neither
    again = asyncio.run(alerts.send(cfg, None, ev, "test", keys=[res[1].key]))
    assert [c for c, _ok, _e in again] == ["webhook:bad"]


def test_a_recovery_follows_its_opening_alert():
    from bgpcanary import config
    cfg = config.load(CONFIG)
    dip = {"kind": "blip", "severity": "info", "alerted": 0}
    assert not config.should_notify(cfg, dip, "open") and not config.should_notify(cfg, dip, "close")
    assert config.should_notify(cfg, dict(dip, alerted=1), "close")
    assert config.should_notify(cfg, {"kind": "ris_live", "severity": "warning"}, "open")   # on by default
    cfg.alert_kinds["origin_hijack"] = "off"
    assert not config.should_notify(cfg, {"kind": "origin_hijack", "severity": "critical"}, "open")
