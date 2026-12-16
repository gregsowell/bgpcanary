"""Allowed more-specifics (GitHub issue 15): a more-specific of your prefix that another network may announce, such as
space you've let a customer with its own AS announce, or a DDoS protection service. They're listed under Settings ›
Detection & data sources, in the More-specific row of the alert settings, or under [detection] in the config file, and
a more-specific event's page adds one in one click. What detection does with them is in test_detectors.py; this is how
they're written, saved and refused, the event page's panel, and the registry watch's route objects."""
import asyncio
import json
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import CONFIG, P1
from test_detectors import OTHER, events, make, phases  # noqa: F401  (make: the detectors' scratch-engine fixture)

MS = "192.0.2.128/25"                # a more-specific of the test app's 192.0.2.0/24
WHO = 64499                          # AS64499, "STRANGER" in the test app's names


@pytest.mark.parametrize("typed", [f"{MS} AS{WHO}", f"{MS} {WHO}", f"AS{WHO} {MS}", f"{MS} from as{WHO}",
                                   f"192.0.2.130/25,AS{WHO}", f"  {MS}  AS{WHO}  \n"])
def test_one_can_be_written_several_ways(typed):
    from bgpcanary import config
    assert config.parse_allowed(typed) == [(MS, WHO)]


def test_several_go_one_per_line_or_separated_by_commas_and_repeats_are_dropped():
    from bgpcanary import config
    typed = f"{MS} AS{WHO}\n2001:DB8:0:100::/56 AS64511; 198.51.100.0/25 AS64510, 198.51.100.0/25 AS64510\n{MS} {WHO}"
    assert config.coerce_tuning("allowed_more_specifics", "prefix_origins", {}, typed) == [
        f"{MS} AS{WHO}", "2001:db8:0:100::/56 AS64511", "198.51.100.0/25 AS64510"]


@pytest.mark.parametrize("typed, message", [
    (MS, f"{MS} needs the AS allowed to originate it, e.g. {MS} AS64505"),
    (f"AS{WHO}", f"AS{WHO} needs the prefix it may originate, e.g. 198.51.100.128/25 AS{WHO}"),
    (f"{MS} 192.0.2.0/26", f"{MS} needs the AS allowed to originate it, e.g. {MS} AS64505"),
    (f"192.0.2.128 AS{WHO}", "192.0.2.128 needs its prefix length, like the /25 in 198.51.100.128/25"),
    (f"customer AS{WHO}", "'customer' isn't a prefix or an AS number"),
    (f"192.0.2.128/33 AS{WHO}", "'192.0.2.128/33' isn't a prefix"),
    (f"{MS} AS0", "'AS0' isn't an AS number")])
def test_what_isnt_one_is_refused_saying_why(typed, message):
    from bgpcanary import config
    with pytest.raises(ValueError) as ex:
        config.parse_allowed(typed)
    assert str(ex.value) == message


def test_the_config_file_lists_them_under_detection_and_skips_a_mistyped_one(tmp_path, caplog):
    from bgpcanary import config
    path = tmp_path / "config.toml"
    with open(CONFIG, encoding="utf-8") as f:
        path.write_text(f.read() + '\n[detection]\nallowed_more_specifics = ["192.0.2.130/25 as64499", "198.51.100.0/25", '
                                   '"AS64511 2001:DB8::/48"]\n', encoding="utf-8")
    assert config.load(str(path)).allowed_more_specifics == [f"{MS} AS{WHO}", "2001:db8::/48 AS64511"]
    assert ("ignoring invalid allowed more-specific in the config file: 198.51.100.0/25 needs the AS allowed to "
            "originate it") in caplog.text
    assert config.load(CONFIG).allowed_more_specifics == []


# ------------------------------------------------------------------------------------------------ the settings pages
@pytest.fixture
def saved(web, monkeypatch):
    """The saved detection settings (a callable). The restart that saving the Detection page asks for is skipped, and the
    saved settings, the list the running app reads and the alert types are put back afterwards."""
    from bgpcanary import config, db
    monkeypatch.setattr(web, "_restart_soon", lambda *a, **k: None)
    monkeypatch.setattr(web.cfg, "allowed_more_specifics", [])
    monkeypatch.setattr(web.cfg, "alert_kinds", dict(web.cfg.alert_kinds))
    conn = web.svc.aconn
    before = {k: db.kv_get(conn, k) for k in (config.TUNING_KV, config.ALERT_KV)}
    yield lambda: db.kv_get(conn, config.TUNING_KV) or {}
    for k, v in before.items():
        if v is None:
            conn.execute("DELETE FROM kv WHERE k=?", (k,))
        else:
            db.kv_set(conn, k, v)
    conn.commit()


def detection_form(cfg, **changes):
    """The Detection & data sources form as the page fills it in (with a Route Views collector: the test app has none,
    and the page wants one)."""
    from bgpcanary import config
    f = {}
    for attr, _sec, _label, kind, _opts in config.TUNING:
        v = cfg.rv_configured if attr == "rv_servers" else getattr(cfg, attr)
        if kind == "bool":
            if v:
                f[attr] = "1"
        else:
            f[attr] = "\n".join(map(str, v)) if isinstance(v, list) else str(v)
    return {**f, "rv_servers": "route-views.example.net", **changes}


def alert_types_form(web, **changes):
    """"What to alert on" as the page fills it in, the background checks left as they are."""
    from bgpcanary import config, registry, transit
    cfg = web.cfg
    f = {"mode_" + t["kind"]: config.alert_mode(cfg, t["kind"]) for t in config.ALERT_TYPES}
    for t in config.ALERT_TYPES:
        for attr in t["tuning"]:
            v = getattr(cfg, attr)
            if isinstance(v, bool):
                if v:
                    f["t_" + attr] = "1"
            else:
                f["t_" + attr] = "\n".join(map(str, v)) if isinstance(v, list) else str(v)
    for name, mod in (("transit", transit), ("registry", registry)):
        if mod.enabled(cfg, web.svc.aconn):
            f["check_" + name] = "1"
    return {**f, **changes}


def problem(r):
    assert r.status_code == 303 and "err=1" in r.headers["location"], r.headers.get("location")
    return parse_qs(urlsplit(r.headers["location"]).query)["msg"][0]


def test_the_detection_page_shows_and_saves_them(admin_client, web, saved):
    web.cfg.allowed_more_specifics = [f"{MS} AS{WHO}"]
    page = admin_client.get("/settings/advanced").text
    assert '<textarea name="allowed_more_specifics" rows="3" placeholder="198.51.100.128/25 AS64505">' \
           f'{MS} AS{WHO}</textarea>' in page and 'id="allowed_more_specifics"' in page
    r = admin_client.post("/settings/advanced", data=detection_form(
        web.cfg, allowed_more_specifics=f"192.0.2.130/25 {WHO}\n198.51.100.0/25 AS64510"), follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/restarting")
    assert saved()["allowed_more_specifics"] == [f"{MS} AS{WHO}", "198.51.100.0/25 AS64510"]


@pytest.mark.parametrize("typed, message", [
    (f"{MS} AS64500", f"AS64500 is your own ASN: list {MS} as one of your monitored prefixes instead"),
    (f"{P1} AS{WHO}", f"{P1} is one of your monitored prefixes, not a more-specific of one"),
    (f"203.0.113.0/25 AS{WHO}", "203.0.113.0/25 isn't a more-specific of any of your monitored prefixes"),
    (MS, f"{MS} needs the AS allowed to originate it, e.g. {MS} AS64505")],
    ids=["your own ASN", "a monitored prefix", "someone else's space", "no AS"])
def test_the_detection_page_refuses_one_that_cant_be_allowed(admin_client, web, saved, typed, message):
    r = admin_client.post("/settings/advanced", data=detection_form(web.cfg, allowed_more_specifics=typed),
                          follow_redirects=False)
    assert problem(r) == f"Allowed more-specifics: {message}"
    assert "allowed_more_specifics" not in saved()


def test_the_alert_settings_more_specific_row_saves_them_at_once(admin_client, web, saved):
    page = admin_client.get("/settings/alerts").text
    assert 'name="t_allowed_more_specifics"' in page and "Not for one that AS is allowed to announce." in page
    r = admin_client.post("/settings/alerts/types", data=alert_types_form(
        web, t_allowed_more_specifics=f"{MS} AS{WHO}"), follow_redirects=False)
    assert r.status_code == 303 and "err=1" not in r.headers["location"]
    assert saved()["allowed_more_specifics"] == web.cfg.allowed_more_specifics == [f"{MS} AS{WHO}"]   # (no restart)
    r = admin_client.post("/settings/alerts/types", data=alert_types_form(
        web, t_allowed_more_specifics=f"{P1} AS{WHO}"), follow_redirects=False)
    assert r.status_code == 200 and f"Allowed more-specifics: {P1} is one of your monitored prefixes" in r.text
    assert web.cfg.allowed_more_specifics == [f"{MS} AS{WHO}"]


# ------------------------------------------------------------------------------------------------ a more-specific event
@pytest.fixture
def ms_event(web):
    """An open critical more-specific event: AS64499 announcing 192.0.2.128/25, as the engine has it open."""
    conn, eng = web.svc.aconn, web.svc.engine
    key = f"more_specific|{MS}|{WHO}"
    cur = conn.execute("INSERT INTO events(kind, severity, prefix, start_ts, end_ts, title, detail, historical) "
                       "VALUES('more_specific', 'critical', ?, ?, NULL, ?, ?, 0)",
                       (MS, time.time() - 600, f"More-specific {MS} of {P1} originated by AS{WHO} (1 peer)",
                        json.dumps({"key": key, "example_path": [64510, WHO], "peers": 1})))
    conn.commit()
    eng.anomalies[key] = {"id": cur.lastrowid, "zero_since": None, "sev": "critical"}
    yield cur.lastrowid
    eng.anomalies.pop(key, None)
    conn.execute("DELETE FROM events WHERE id=?", (cur.lastrowid,))
    conn.commit()


def test_its_page_asks_whether_that_network_may_announce_it(admin_client, viewer_client, ms_event, saved):
    page = admin_client.get(f"/events/{ms_event}").text
    assert f"Is AS{WHO} STRANGER allowed to announce {MS}?" in page
    assert 'action="/settings/allowed-more-specifics"' in page and f"Allow AS{WHO} STRANGER to announce {MS}" in page
    page = viewer_client.get(f"/events/{ms_event}").text
    assert f"Is AS{WHO} STRANGER allowed to announce {MS}?" in page and "An admin can allow it here." in page
    assert 'action="/settings/allowed-more-specifics"' not in page


def test_allowing_it_there_saves_it_and_closes_the_event_without_a_resolved_alert(admin_client, web, ms_event, saved):
    heard = []
    web.svc.engine.listeners.append(lambda eid, phase: heard.append((eid, phase)))
    try:
        r = admin_client.post("/settings/allowed-more-specifics",
                              data={"prefix": MS, "asn": str(WHO), "back": f"/events/{ms_event}"}, follow_redirects=False)
    finally:
        web.svc.engine.listeners.pop()
    assert r.status_code == 303 and r.headers["location"].startswith(f"/events/{ms_event}?msg=")
    assert parse_qs(urlsplit(r.headers["location"]).query)["msg"][0] == (
        f"Saved: AS{WHO} may announce {MS}, so it isn't reported any more. The same prefix from any other AS still is. "
        f"1 open event was closed without a “resolved” alert.")
    assert saved()["allowed_more_specifics"] == web.cfg.allowed_more_specifics == [f"{MS} AS{WHO}"]
    ev = web.svc.aconn.execute("SELECT end_ts FROM events WHERE id=?", (ms_event,)).fetchone()
    assert ev["end_ts"] is not None and heard == []
    page = admin_client.get(f"/events/{ms_event}").text
    assert "An allowed more-specific" in page and "Report it again" in page

    r = admin_client.post("/settings/allowed-more-specifics/remove",
                          data={"prefix": MS, "asn": str(WHO), "back": f"/events/{ms_event}"}, follow_redirects=False)
    assert parse_qs(urlsplit(r.headers["location"]).query)["msg"][0] == (
        f"Removed: {MS} from AS{WHO} is reported again. If AS{WHO} still announces it, an event opens within a minute.")
    assert saved()["allowed_more_specifics"] == web.cfg.allowed_more_specifics == []


def test_one_that_cant_be_allowed_is_refused_there_too(admin_client, web, ms_event, saved):
    r = admin_client.post("/settings/allowed-more-specifics",
                          data={"prefix": P1, "asn": str(WHO), "back": f"/events/{ms_event}"}, follow_redirects=False)
    assert problem(r) == f"Not saved: {P1} is one of your monitored prefixes, not a more-specific of one."
    assert web.cfg.allowed_more_specifics == [] and "allowed_more_specifics" not in saved()


def test_a_viewer_cant_allow_one(viewer_client, web, ms_event, saved):
    r = viewer_client.post("/settings/allowed-more-specifics", data={"prefix": MS, "asn": str(WHO)},
                           follow_redirects=False)
    assert r.status_code == 403 and web.cfg.allowed_more_specifics == []


# ------------------------------------------------------------------------------------------------ the registry watch
ROUTE = f"route: {MS}\norigin: AS{OTHER}\ndescr: a customer's space\nmnt-by: MAINT-EXAMPLE\nsource: RADB"
OURS = f"route: {P1}\norigin: AS64500\nmnt-by: MAINT-EXAMPLE\nsource: RADB"


def watch(s, monkeypatch, during=None):
    """The registry watch on a scratch engine, with IRR answering a route object for 192.0.2.128/25 from AS64509 (and
    yours for 192.0.2.0/24), RPKI saying valid, and no as-sets: no network. `during` is called while the check runs."""
    during = [during] if during else []
    from bgpcanary import registry

    def irrd(text):
        return f"A{len(text)}\n{text}\nC\n" if text else "D\n"

    async def q(query, irrd_=False):
        if query == f"!r{P1},M" and during:
            during.pop()()   # (something done on a page while the check runs)
        return {f"!r{P1},L": irrd(OURS), f"!r{P1},M": irrd(ROUTE)}.get(query, "D\n" if irrd_ else "")

    async def stat(*a, **k):
        return {"status": "valid", "validating_roas": [{}]}
    monkeypatch.setattr(registry.ripe, "stat", stat)
    w = registry.RegistryWatch(SimpleNamespace(cfg=s.cfg, aconn=s.conn, engine=s.eng, sourceapp="test"))
    w._q = lambda query, irrd=False: q(query, irrd)
    w.peeringdb = {u: (time.time(), []) for u in s.cfg.expected_upstreams}
    return w


def test_the_registry_watch_passes_an_allowed_more_specifics_route_object(make, monkeypatch):
    s = make()
    rep = asyncio.run(watch(s, monkeypatch).collect())
    (c,) = [c for c in rep["checks"] if MS in c["msg"]]
    assert (c["name"], c["key"]) == ("Conflicting route object", f"reg|conflict|RADB|{MS}|AS{OTHER}")
    s.cfg.allowed_more_specifics = [f"{MS} AS{OTHER}"]
    rep = asyncio.run(watch(s, monkeypatch).collect())
    (c,) = [c for c in rep["checks"] if MS in c["msg"]]
    assert (c["name"], c["status"], c["key"]) == ("Route object for an allowed more-specific", "pass", None)
    assert [o.get("allowed") for o in rep["objects"] if o["route"] == MS] == [True]


def test_its_conflict_notice_closes_without_a_resolved_alert_once_the_route_is_allowed(make, monkeypatch):
    s = make()
    w = watch(s, monkeypatch)
    asyncio.run(w.run())
    (ev,) = [e for e in events(s, "registry") if MS in e["title"]]
    assert ev["end_ts"] is None
    s.cfg.allowed_more_specifics = [f"{MS} AS{OTHER}"]
    asyncio.run(w.run())
    (ev,) = [e for e in events(s, "registry") if MS in e["title"]]
    assert ev["end_ts"] is not None and phases(s, ev) == ["open"]


def test_the_registry_page_agrees_as_soon_as_one_is_allowed_or_taken_off(make, monkeypatch):
    s = make()
    w = watch(s, monkeypatch)
    asyncio.run(w.run())
    s.cfg.allowed_more_specifics = [f"{MS} AS{OTHER}"]
    w.apply_allowed()                               # (what a page that changed the list does: no lookups)
    (c,) = [c for c in w.report["checks"] if MS in c["msg"]]
    assert (c["name"], c["status"]) == ("Route object for an allowed more-specific", "pass")
    assert [o["allowed"] for o in w.report["objects"] if o["route"] == MS] == [True]
    (ev,) = [e for e in events(s, "registry") if MS in e["title"]]
    assert ev["end_ts"] is not None and phases(s, ev) == ["open"]

    s.cfg.allowed_more_specifics = []               # taken off again: reported again at once
    w.apply_allowed()
    (c,) = [c for c in w.report["checks"] if MS in c["msg"]]
    assert (c["name"], c["status"], c["key"]) == ("Conflicting route object", "fail", f"reg|conflict|RADB|{MS}|AS{OTHER}")
    assert [o["allowed"] for o in w.report["objects"] if o["route"] == MS] == [False]
    assert [e["end_ts"] is None for e in events(s, "registry") if MS in e["title"]] == [False, True]


def test_one_allowed_while_the_check_runs_isnt_reported_by_it(make, monkeypatch):
    s = make()
    w = watch(s, monkeypatch, during=lambda: setattr(s.cfg, "allowed_more_specifics", [f"{MS} AS{OTHER}"]))
    asyncio.run(w.run())
    assert [e for e in events(s, "registry") if MS in e["title"]] == []
    (c,) = [c for c in w.report["checks"] if MS in c["msg"]]
    assert c["status"] == "pass"
