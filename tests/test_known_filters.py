"""Known transit filters, and the transit filter check's slower clearing (transit.py).

The scene (no network: RIPEstat answers on a fake transport, a scratch engine on its own database): 20 RIS peers reach
each of 192.0.2.0/24 and 198.51.100.0/24 (AS64500), 10 through your upstream AS64496 via its transit AS64510, 10
through your other upstream AS64497 via AS64512. RIPEstat shows each upstream's own prefix carried by those, and by
AS64511 too (to 25 and 20 RIS peers), which carries none of yours: four notices once two checks in a row flag it.

Then the pages (the seeded test app): the notice's panel, the tables, the list, and the links in the alerts."""
import asyncio
import dataclasses
import json
from types import SimpleNamespace
from urllib.parse import unquote

import httpx
import pytest
from markupsafe import escape

from conftest import CONFIG, NAMES, NOW, P1, P2

U1, U2 = 64496, 64497            # your upstreams (tests/conftest.py's config)
T1, T3 = 64510, 64512            # their transits that carry you on from them
TX = 64511                       # in front of both for their own prefixes, carrying none of yours
REF = {U1: "203.0.113.0/26", U2: "203.0.113.64/26"}   # each upstream's own prefix, as RIPEstat lists it
H = 3600


class FakeRipe:
    """RIPEstat on httpx.MockTransport: AS<u> announces REF[u], and the looking glass shows `fronts[u]` in front of it
    ({network: RIS peers}); as-overview names from conftest.NAMES."""

    def __init__(self):
        self.fronts = {U1: {T1: 30, TX: 25}, U2: {T3: 30, TX: 20}}

    def __call__(self, request):
        call, res = request.url.path.split("/")[2], request.url.params.get("resource", "")
        if call == "announced-prefixes":
            return httpx.Response(200, json={"data": {"prefixes": [{"prefix": REF[int(res[2:])]}]}})
        if call == "looking-glass":
            u = next(a for a, p in REF.items() if p == res)
            peers = [{"as_path": f"{65100 + i} {t} {u}"} for t, n in self.fronts[u].items() for i in range(n)]
            return httpx.Response(200, json={"data": {"rrcs": [{"rrc": "RRC00", "peers": peers}]}})
        if call == "as-overview":
            return httpx.Response(200, json={"data": {"holder": NAMES.get(int(res[2:]), "")}})
        return httpx.Response(404)


def routes(eng, prefix, by_peer, at):
    """RIS peers' routes to `prefix` (None: withdrawn), quietly: not news for the engine's own detectors."""
    eng.quiet, eng.status["seeding"] = True, True
    for peer, path in by_peer.items():
        eng.apply(at, "rrc00", peer, 65000, prefix, "A" if path else "W", path, source="bgplay-init")
    eng.quiet, eng.status["seeding"] = False, False


CARRY = {f"203.0.113.{i}": [65100 + i, TX, U1, 64500] for i in range(31, 35)}   # AS64511 carrying you from AS64496


@pytest.fixture
def tf(tmp_path, monkeypatch):
    from bgpcanary import config, db, ripe, transit
    from bgpcanary.engine import Engine
    fake, real = FakeRipe(), httpx.AsyncClient
    monkeypatch.setattr(ripe.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(fake), **kw))
    cfg = dataclasses.replace(config.load(CONFIG), prefixes=[P1, P2], control_prefixes=[],
                              db_path=str(tmp_path / "tf.db"))
    db.init(cfg.db_path)
    conn = db.connect(cfg.db_path)
    eng, heard = Engine(cfg, conn), []
    eng.listeners.append(lambda eid, phase: heard.append((eid, phase)))
    for p in (P1, P2):
        routes(eng, p, {f"203.0.113.{i + 1}": [65000 + i, T1, U1, 64500] if i < 10 else [65000 + i, T3, U2, 64500]
                        for i in range(20)}, NOW)
    clock = {"now": NOW}
    check = transit.TransitCheck(SimpleNamespace(cfg=cfg, engine=eng, aconn=conn, sourceapp="bgpcanary-tests"))
    check.clock = lambda: clock["now"]
    yield SimpleNamespace(cfg=cfg, conn=conn, eng=eng, heard=heard, check=check, clock=clock, fake=fake)
    conn.close()


def run(s, at):
    s.clock["now"] = at
    asyncio.run(s.check.run())


def notices(s):
    """{tf key: its latest notice}"""
    out = {}
    for r in s.conn.execute("SELECT * FROM events WHERE kind='transit_filter' ORDER BY id"):
        out[json.loads(r["detail"])["tf_key"]] = dict(r)
    return out


def key(prefix, u, t=TX):
    return f"tf|{prefix}|{u}|{t}"


def opened(s):
    """Two checks: AS64511's four notices are open."""
    run(s, NOW)
    run(s, NOW + 600)
    assert {k for k, r in notices(s).items() if r["end_ts"] is None} == {key(p, u) for p in (P1, P2) for u in (U1, U2)}
    return s


def is_open(s, k):
    return notices(s)[k]["end_ts"] is None


# ------------------------------------------------------------------------------------------------ the check
def test_a_transit_not_carrying_you_is_reported_after_two_checks(tf):
    run(tf, NOW)
    assert notices(tf) == {}
    opened(tf)
    assert sorted(ph for _, ph in tf.heard) == ["open"] * 4
    assert notices(tf)[key(P1, U1)]["title"] == f"AS{TX} isn't carrying {P1} from AS{U1} (UPSTREAM-ONE)"


def test_a_known_filter_closes_its_notices_without_a_word(tf):
    from bgpcanary import transit
    s, before = opened(tf), len(tf.heard)
    assert transit.add_known(s.conn, transit.new_known(TX, U1, by="alice")) is False
    assert s.check.apply_known() == 2                       # its notices for both prefixes
    assert not is_open(s, key(P1, U1)) and not is_open(s, key(P2, U1)) and is_open(s, key(P1, U2))
    assert len(s.heard) == before                           # no "cleared" alert
    assert s.eng.known_filters == {key(P1, U1), key(P2, U1)}   # (the upstream-down explanation still counts them)
    for i in range(2, 5):
        run(s, NOW + 600 * i)
    assert len(notices(s)) == 4 and len(s.heard) == before  # nothing new
    rows = {(r["prefix"], r["upstream"], r["transit"]): r for r in s.check.last_result}
    assert rows[(P1, U1, TX)]["known"] and not rows[(P1, U1, TX)]["flag"] and rows[(P1, U2, TX)]["flag"]
    # marking the same again replaces it
    assert transit.add_known(s.conn, transit.new_known(TX, U1, note="their filter", by="bob")) is True
    assert [k["note"] for k in transit.known_saved(s.conn)] == ["their filter"]


@pytest.mark.parametrize("line, quiet", [
    ("AS64511 behind AS64496", {(P1, U1), (P2, U1)}),
    ("AS64511 behind any", {(P1, U1), (P2, U1), (P1, U2), (P2, U2)}),
    ("any behind AS64497", {(P1, U2), (P2, U2)}),
    ("as64511 behind AS64496 for 198.51.100.0/24", {(P2, U1)}),
])
def test_what_a_known_filter_covers(tf, line, quiet):
    """(As the config file lists them: never reported at all.)"""
    from bgpcanary import transit
    tf.cfg.transit_filter_ignore = [dict(transit.parse_known(line), id="file-1")]
    run(tf, NOW)
    run(tf, NOW + 600)
    every = {(p, u) for p in (P1, P2) for u in (U1, U2)}
    assert {(r["prefix"], json.loads(r["detail"])["upstream"]) for r in notices(tf).values()} == every - quiet


def test_until_it_carries_you_again_ends_by_itself(tf):
    from bgpcanary import transit
    s = opened(tf)
    transit.add_known(s.conn, transit.new_known(TX, U1, until="fixed", by="alice"))
    s.check.apply_known()
    routes(s.eng, P1, CARRY, NOW + 700)
    run(s, NOW + 1200)
    assert len(transit.known_saved(s.conn)) == 1     # 198.51.100.0/24 still isn't carried from AS64496
    routes(s.eng, P2, CARRY, NOW + 1300)
    s.eng.mons[P2].state = "down"
    run(s, NOW + 1800)
    assert len(transit.known_saved(s.conn)) == 1     # nothing is decided while a prefix is down
    s.eng.mons[P2].state = "ok"
    run(s, NOW + 2400)
    assert transit.known_saved(s.conn) == []         # carried again: the filter was fixed
    # so a later break is reported again, two checks after it shows
    routes(s.eng, P1, {p: None for p in CARRY}, NOW + 2500)
    run(s, NOW + 3000)
    run(s, NOW + 3600)
    assert is_open(s, key(P1, U1)) and not is_open(s, key(P2, U1))
    assert (notices(s)[key(P1, U1)]["id"], "open") in s.heard


def test_a_known_filter_for_some_days_runs_out(tf):
    from bgpcanary import transit
    s = opened(tf)
    transit.add_known(s.conn, transit.new_known(TX, U1, until=NOW + 7 * 86400, by="alice"))
    s.check.apply_known()
    run(s, NOW + 6 * 86400)
    assert len(transit.known_saved(s.conn)) == 1 and not is_open(s, key(P1, U1))
    run(s, NOW + 7 * 86400 + 600)                    # ran out: checked again...
    assert transit.known_saved(s.conn) == [] and not is_open(s, key(P1, U1))
    run(s, NOW + 7 * 86400 + 1200)                   # ...and reported after two checks, as ever
    assert is_open(s, key(P1, U1)) and is_open(s, key(P2, U1))


@pytest.mark.parametrize("thin", ["missing", "few peers"])
def test_a_thinner_answer_from_ripestat_doesnt_clear_a_notice(tf, thin):
    s = opened(tf)
    if thin == "missing":
        del s.fake.fronts[U1][TX]                    # not in front of AS64496 this time
    else:
        s.fake.fronts[U1][TX] = 2                    # in front of it at too few RIS peers to judge
    before = len(s.heard)
    for at in (NOW + 1200, NOW + 1800, NOW + 8 * H, NOW + 24 * H):
        run(s, at)
    assert all(r["end_ts"] is None for r in notices(s).values()) and len(s.heard) == before
    run(s, NOW + 1200 + 24 * H)                      # out of sight for a day: not one of the upstream's now
    assert not is_open(s, key(P1, U1)) and not is_open(s, key(P2, U1)) and is_open(s, key(P1, U2))
    assert {(notices(s)[key(p, U1)]["id"], "close") for p in (P1, P2)} <= set(s.heard)


def test_a_notice_clears_once_the_transit_has_carried_you_for_hours(tf):
    s = opened(tf)
    routes(s.eng, P1, CARRY, NOW + 700)
    run(s, NOW + 1200)
    run(s, NOW + 3 * H)
    assert is_open(s, key(P1, U1))                   # carried, but not for 6 hours yet
    routes(s.eng, P1, {p: None for p in CARRY}, NOW + 3 * H + 60)
    run(s, NOW + 3 * H + 600)                        # flagged again: it starts over
    routes(s.eng, P1, CARRY, NOW + 4 * H)
    run(s, NOW + 4 * H + 600)
    run(s, NOW + 10 * H + 599)
    assert is_open(s, key(P1, U1))
    run(s, NOW + 10 * H + 600)
    assert not is_open(s, key(P1, U1)) and (notices(s)[key(P1, U1)]["id"], "close") in s.heard
    assert is_open(s, key(P2, U1))                   # never carried for the other prefix


def test_the_clear_time_is_a_setting(tf):
    s = opened(tf)
    s.cfg.transit_filter_clear_hours = 1
    routes(s.eng, P1, CARRY, NOW + 700)
    run(s, NOW + 1200)
    run(s, NOW + 1200 + H)
    assert not is_open(s, key(P1, U1))


def test_a_prefix_no_longer_monitored_has_its_notices_closed_quietly(tf):
    s = opened(tf)
    before = len(s.heard)
    del s.eng.mons[P2]
    run(s, NOW + 1200)
    assert not is_open(s, key(P2, U1)) and not is_open(s, key(P2, U2)) and is_open(s, key(P1, U1))
    assert len(s.heard) == before


def test_turning_the_check_off_forgets_the_known_ones_in_force(tf):
    s = opened(tf)
    from bgpcanary import transit
    transit.add_known(s.conn, transit.new_known(TX, U1, by="alice"))
    s.check.apply_known()
    s.check.close_all("turned off")
    assert s.eng.known_filters == set() and s.check.last_result == []
    assert all(r["end_ts"] is not None for r in notices(s).values())


def test_the_marks_stay_while_a_prefix_cant_be_judged(tf):
    """(Engine.known_filters, which the upstream-down explanation reads: a check that skips a prefix, during an outage
    say, keeps its marks as they were, and so does marking another filter in the meantime.)"""
    from bgpcanary import transit
    s = opened(tf)
    transit.add_known(s.conn, transit.new_known(TX, U1, by="alice"))
    s.check.apply_known()
    s.eng.mons[P2].state = "down"
    run(s, NOW + 1200)
    assert s.eng.known_filters == {key(P1, U1), key(P2, U1)}
    transit.add_known(s.conn, transit.new_known(TX, U2, by="alice"))
    assert s.check.apply_known() == 2                # AS64497's notices: 198.51.100.0/24's wasn't judged, but it's known
    assert s.eng.known_filters == {key(p, u) for p in (P1, P2) for u in (U1, U2)}
    (k,) = [k for k in transit.known_saved(s.conn) if k["upstream"] == U1]
    transit.remove_known(s.conn, k["id"])
    s.check.apply_known()
    assert s.eng.known_filters == {key(P1, U2), key(P2, U2)}


def test_the_upstream_down_explanation_still_counts_known_filters(tmp_path):
    """(transit_lost's scene: 40 RIS peers, 32 through AS64496; then all of those come in through AS64497.)"""
    from test_transit_lost import PEERS, T0, T4, move, route, start
    from bgpcanary import config, db
    cfg = dataclasses.replace(config.load(CONFIG), prefixes=[P1], control_prefixes=[], db_path=str(tmp_path / "ud.db"))
    db.init(cfg.db_path)
    conn = db.connect(cfg.db_path)
    eng, _heard = start(cfg, conn, {p: route(p) for p in PEERS})
    eng.tick(T0 + 1800)
    eng.anomalies[key(P1, U1, 64520)] = {"id": None, "zero_since": None, "sev": "info"}   # an open notice
    eng.known_filters = {key(P1, U1, 64521)}                                                # a known filter
    move(eng, T0 + 1805, PEERS[:32], lambda p: [65001, T4, U2, 64500])
    eng.tick(T0 + 1900)
    (down,) = conn.execute("SELECT detail FROM events WHERE kind='upstream_down'").fetchall()
    d = json.loads(down["detail"])
    conn.close()
    assert d["filtered_transits"] == [64520, 64521] and d["known_filter_transits"] == [64521]
    assert ("Its other transits AS64520 and AS64521 don't carry your prefix from it (the transit filter check found "
            "that earlier; you've marked AS64521 as a known filter)") in d["note"]
    assert f"Worth asking AS{U1} to get AS64520 to accept your prefix." in d["note"]


# ------------------------------------------------------------------------------------------------ the syntax
@pytest.mark.parametrize("line, want", [
    ("AS64511 behind AS64496", (64511, 64496, None)),
    ("  64511 behind as64496 ", None),
    ("any behind AS64496", (None, 64496, None)),
    ("AS64511 behind any for 192.0.2.0/24", (64511, None, "192.0.2.0/24")),
    ("AS64511 behind AS64496 for 192.0.2.7/24", (64511, 64496, "192.0.2.0/24")),
])
def test_the_config_file_syntax(line, want):
    from bgpcanary import transit
    if want is None:
        with pytest.raises(ValueError):
            transit.parse_known(line)
        return
    k = transit.parse_known(line)
    assert (k["transit"], k["upstream"], k["prefix"], k["until"], k["source"]) == (*want, None, "file")


@pytest.mark.parametrize("line", ["any behind any", "AS64511", "AS0 behind AS64496", "AS64511 behind AS64496 for 300.1.2.0/24",
                                  "AS64511 above AS64496"])
def test_what_isnt_a_known_filter(line):
    from bgpcanary import transit
    with pytest.raises(ValueError):
        transit.parse_known(line)


def test_until_fixed_needs_one_transit_behind_one_upstream():
    from bgpcanary import transit
    with pytest.raises(ValueError, match="needs one transit behind one upstream"):
        transit.new_known(None, U1, until="fixed")


def test_the_config_file_lists_them(tmp_path):
    from bgpcanary import config
    base = open(CONFIG, encoding="utf-8").read()
    p = tmp_path / "c.toml"
    p.write_text(base + '\n[detection]\ntransit_filter_ignore = ["AS64511 behind AS64496", "any behind AS64497"]\n'
                 'transit_filter_clear_hours = 12\n', encoding="utf-8")
    cfg = config.load(str(p))
    assert [(k["id"], k["transit"], k["upstream"]) for k in cfg.transit_filter_ignore] == [
        ("file-1", 64511, 64496), ("file-2", None, 64497)]
    assert cfg.transit_filter_clear_hours == 12
    p.write_text(base + '\n[detection]\ntransit_filter_ignore = ["AS64511 below AS64496"]\n', encoding="utf-8")
    with pytest.raises(config.ConfigError, match="transit_filter_ignore"):
        config.load(str(p))


STDLIB_ONLY = """
import sys
class StdlibOnly:   # the system's python3, as install.sh runs it: nothing from requirements.txt
    def find_spec(self, name, path=None, target=None):
        top = name.partition(".")[0]
        if top != "bgpcanary" and top not in sys.stdlib_module_names:
            raise ModuleNotFoundError(f"No module named {name!r} (the standard library alone here)")
sys.meta_path.insert(0, StdlibOnly())
sys.path.insert(0, sys.argv[1])
from bgpcanary import config
print(len(config.load(sys.argv[2]).transit_filter_ignore))
"""


def test_the_config_file_loads_with_the_standard_library_alone(tmp_path):
    """install.sh checks the config file with the system's python3, before the venv exists and on every update:
    config.load() must import nothing from requirements.txt. (1.7.11's first build parsed the known filters in
    transit.py, which imports httpx: CI's installer job caught it.)"""
    import subprocess
    import sys
    from pathlib import Path
    p = tmp_path / "c.toml"
    p.write_text(open(CONFIG, encoding="utf-8").read() + '\n[detection]\ntransit_filter_ignore = ["AS64511 behind '
                 'AS64496", "any behind AS64497 for 192.0.2.0/24"]\n', encoding="utf-8")
    repo = str(Path(__file__).resolve().parent.parent)
    r = subprocess.run([sys.executable, "-c", STDLIB_ONLY, repo, str(p)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "2"


# ------------------------------------------------------------------------------------------------ the pages
NOTICE = 9301   # a transit filter notice in the seeded app: AS64512 not carrying 192.0.2.0/24 from AS64496
NKEY = f"tf|{P1}|{U1}|{T3}"


@pytest.fixture
def page(web, monkeypatch):
    """The notice (open), the check's rows behind the Settings table, and a registry report with AS64496's block; all
    gone again afterwards, with any known filter the test added."""
    from bgpcanary import db, transit

    async def no_lookups(sourceapp, asns, timeout=None):   # the pages ask RIPEstat about the upstreams' neighbours: not here
        return {}

    async def no_names(asns):
        return {}
    monkeypatch.setattr(web.tree, "upstream_neighbors", no_lookups)
    monkeypatch.setattr(web.svc, "as_names", no_names)
    conn, eng = web.svc.aconn, web.svc.engine
    conn.execute("INSERT OR REPLACE INTO asn_names(asn, name) VALUES(?,?)", (T3, "TRANSIT-C"))
    conn.execute("INSERT INTO events(id,kind,severity,prefix,start_ts,end_ts,title,detail,historical) "
                 "VALUES(?,?,?,?,?,?,?,?,0)",
                 (NOTICE, "transit_filter", "info", P1, NOW - 3 * H, None, f"AS{T3} isn't carrying {P1} from AS{U1}",
                  json.dumps({"tf_key": NKEY, "upstream": U1, "transit": T3, "ref_peers": 25, "how": "never",
                              "note": "usually a prefix filter"})))
    conn.commit()
    eng.anomalies[NKEY] = {"id": NOTICE, "zero_since": None, "sev": "info"}
    monkeypatch.setattr(web.svc.transit, "last_result", [
        {"prefix": P1, "upstream": U1, "transit": T3, "ref": 25, "version": 4, "how": "never", "ours": 0, "n": 0,
         "elsewhere": 0, "via": [], "known": [], "flag": True},
        {"prefix": P1, "upstream": U1, "transit": T1, "ref": 30, "version": 4, "how": "carries", "ours": 10, "n": 10,
         "elsewhere": 10, "via": [], "known": [], "flag": False}])
    monkeypatch.setattr(web.svc.registry, "report", {"checks": [], "objects": [], "foreign": [], "assets": [],
                                                     "filters": [{"upstream": U1, "set": "AS-UPONE",
                                                                  "unregistered_sets": [], "includes_prefix": True}]})
    heard = []
    eng.listeners.append(lambda eid, phase: heard.append((eid, phase)))
    yield heard
    eng.listeners.pop()
    eng.anomalies.pop(NKEY, None)
    eng.known_filters = set()
    db.kv_set(conn, transit.KV_KNOWN, [])
    conn.execute("DELETE FROM events WHERE id=?", (NOTICE,))
    conn.execute("DELETE FROM asn_names WHERE asn=?", (T3,))
    conn.commit()


def saved(web):
    from bgpcanary import transit
    return transit.known_saved(web.svc.aconn)


def stop(client, back=f"/events/{NOTICE}", **form):
    return client.post("/transit-filter/known", data={"transit": str(T3), "upstream": str(U1), "until": "forever",
                                                      "back": back, **form}, follow_redirects=False)


def test_the_notice_offers_to_stop_reporting_it(page, admin_client, viewer_client):
    t = admin_client.get(f"/events/{NOTICE}").text
    assert 'id="known-filter"' in t and "A filter you already know about?" in t
    assert f"Stop reporting AS{T3} TRANSIT-C behind AS{U1} UPSTREAM-ONE" in t and "More options" in t
    assert 'value="transit"' in t and 'value="upstream"' in t and 'value="fixed"' in t
    assert f"only for {P1}" in t                     # (the test app watches two prefixes)
    v = viewer_client.get(f"/events/{NOTICE}").text
    assert "An admin can mark it as a known filter here." in v and 'action="/transit-filter/known"' not in v


def test_one_click_stops_it_and_closes_the_notice_quietly(page, web, admin_client):
    r = stop(admin_client)
    assert r.status_code == 303
    loc = r.headers["location"]
    assert loc.startswith(f"/events/{NOTICE}?msg=") and "#" not in loc and "err=1" not in loc   # (the message on top)
    (k,) = saved(web)
    assert (k["transit"], k["upstream"], k["prefix"], k["until"], k["by"]) == (T3, U1, None, None, "alice")
    row = web.svc.aconn.execute("SELECT end_ts FROM events WHERE id=?", (NOTICE,)).fetchone()
    assert row["end_ts"] is not None and NKEY not in web.svc.engine.anomalies
    assert page == []                                # closed without a "cleared" alert
    t = admin_client.get(loc).text
    assert "is a known filter, for good" in t and "1 open notice was closed without a “cleared” alert." in t
    assert "A known filter" in t and f'action="/transit-filter/known/{k["id"]}/delete"' in t
    # and Remove puts it back under check
    r = admin_client.post(f"/transit-filter/known/{k['id']}/delete", data={"back": f"/events/{NOTICE}"},
                          follow_redirects=False)
    assert r.status_code == 303 and saved(web) == []
    assert "is checked again" in admin_client.get(r.headers["location"]).text


def test_more_options(page, web, admin_client):
    r = stop(admin_client, scope="upstream", until="30", note="  keeps   our routes regional ", prefix=P1)
    assert f"Saved: every transit behind AS{U1} UPSTREAM-ONE is a known filter, for 30 days." in unquote(
        r.headers["location"])
    (k,) = saved(web)
    assert (k["transit"], k["upstream"], k["prefix"], k["note"]) == (None, U1, None, "keeps our routes regional")
    assert NOW + 29 * 86400 < k["until"] < NOW + 31 * 86400
    stop(admin_client, scope="prefix", until="fixed", prefix=P1)
    assert [(k["transit"], k["prefix"], k["until"]) for k in saved(web)] == [(None, None, k["until"]), (T3, P1, "fixed")]


@pytest.mark.parametrize("form, why", [
    ({"transit": "any", "upstream": "any"}, "name the transit, the upstream or both"),
    ({"scope": "upstream", "until": "fixed"}, "needs one transit behind one upstream"),
    ({"transit": "AS-NOPE"}, "isn't an AS number"),
    ({"prefix": "203.0.113.0/24", "scope": "prefix"}, "isn't one of your monitored prefixes"),
    ({"until": "someday"}, "pick how long it lasts"),
])
def test_what_isnt_saved(page, web, admin_client, form, why):
    r = stop(admin_client, **form)
    assert "err=1" in r.headers["location"] and saved(web) == []
    assert str(escape(why)) in admin_client.get(r.headers["location"]).text


def test_only_admins_and_only_back_to_these_pages(page, web, admin_client, viewer_client):
    assert stop(viewer_client).status_code == 403 and saved(web) == []
    r = stop(admin_client, back="https://elsewhere.example/")
    assert r.headers["location"].startswith("/settings/alerts?msg=")


def test_the_tables_mark_it_and_offer_the_click(page, web, admin_client, viewer_client):
    for path in ("/settings", "/registry"):
        t = admin_client.get(path).text
        assert ">Stop reporting</button>" in t and f'name="transit" value="{T3}"' in t, path
        assert ">Stop reporting</button>" not in viewer_client.get(path).text, path
    stop(admin_client, back="/registry")
    (k,) = saved(web)
    for path in ("/settings", "/registry"):
        t = admin_client.get(path).text
        assert ">known filter</span>" in t and f'action="/transit-filter/known/{k["id"]}/delete"' in t, path
        assert ">Stop reporting</button>" not in t, path
    assert "not carrying yours: not reported" in admin_client.get("/settings").text
    v = viewer_client.get("/registry").text
    assert ">known filter</span>" in v and "/delete" not in v


def test_a_filter_for_one_prefix_leaves_the_others_reported(page, web, admin_client):
    """(The Registry's rows are for all your prefixes: one known for 198.51.100.0/24 alone is marked there, and the
    click is still offered for the rest. The Settings table's row is 192.0.2.0/24's: still reported.)"""
    stop(admin_client, scope="prefix", prefix=P2, back="/registry")
    (k,) = saved(web)
    assert k["prefix"] == P2 and NKEY in web.svc.engine.anomalies
    t = admin_client.get("/registry").text
    assert ">known filter</span>" in t and ">Stop reporting</button>" in t
    s = admin_client.get("/settings").text
    assert ">Stop reporting</button>" in s and "not carrying yours: not reported" not in s


def test_the_list_under_alert_channels(page, web, admin_client):
    t = admin_client.get("/settings/alerts").text
    assert 'id="known-filters"' in t and "None. Every transit that doesn't carry you is reported." in t
    assert '<a href="#known-filters">Known filters</a>: 0 not reported' in t
    r = admin_client.post("/transit-filter/known", data={"transit": "AS64512", "upstream": "", "prefix": P2,
                                                        "until": "7", "note": "ticket 42", "back": "/settings/alerts"},
                          follow_redirects=False)
    assert r.headers["location"].startswith("/settings/alerts?msg=Saved")
    t = admin_client.get("/settings/alerts").text
    assert f"AS{T3} TRANSIT-C behind any of your upstreams for {P2}" in t and "ticket 42" in t
    assert "until <time data-ts=" in t                # (in local time, as the rest of the page)
    assert '<a href="#known-filters">Known filters</a>: 1 not reported' in t
    assert "Clear a notice after (hours)" in t


def test_the_tree_says_so(page, web, admin_client):
    stop(admin_client)
    rows = web.svc.transit.last_result
    assert rows[0]["known"] and not rows[0]["flag"]
    data = admin_client.get(f"/api/replay?prefix={P1}").json()
    assert data["transit_check"]["rows"][f"{U1}|{T3}"]["known"] is True


# ------------------------------------------------------------------------------------------------ the alerts
def alert(kind="transit_filter"):
    return {"id": NOTICE, "kind": kind, "severity": "info", "prefix": P1, "start_ts": NOW, "end_ts": None,
            "title": f"AS{T3} isn't carrying {P1} from AS{U1}", "detail": "{}"}


def test_the_alerts_link_to_the_panel():
    from bgpcanary import alerts, config
    cfg = config.load(CONFIG)
    want = f"https://canary.example.com/events/{NOTICE}#known-filter"
    _s, text, fields, link, state = alerts.build(cfg, alert(), "open")
    assert f"Known filter? Stop reporting it: {want}" in text
    assert want in alerts._html("s", fields, link, state, "info", (), alerts.known_link(alert(), "open", link))
    slack = alerts._slack_payload(alert(), "open", "s", fields, link, state)
    assert f"<{want}|Known filter? Stop reporting it>" in json.dumps(slack)
    teams = alerts._teams_payload(alert(), "open", "s", fields, link, state)
    assert [a["url"] for a in teams["attachments"][0]["content"]["actions"]] == [link, want]
    # not when it clears, and not for other kinds
    assert "Known filter?" not in alerts.build(cfg, alert(), "close")[1]
    assert "Known filter?" not in alerts.build(cfg, alert("upstream_down"), "open")[1]
    assert len(alerts._teams_payload(alert(), "close", "s", fields, link, state)["attachments"][0]["content"]["actions"]) == 1
