"""The pins on the timeline under the dashboard's tree (evidence.window_marks): the events that began in the window, and the
moments when many routes changed at once whether or not that raised an event. And the tree's data itself (/api/replay,
/api/replay/compare), which has them and goes out compressed."""
import gzip
import json
import time

import pytest

from bgpcanary import changes, evidence
from conftest import P1, P2, new_client

T0 = int(time.time() - 70 * 86400)      # (long before every other test's scene)
HOUR = 3600
WAY = ["65010 64510 64496 64500", "65010 64512 64496 64500", "65011 64511 64497 64500"]


def moves(prefix, start, n, way, every=0.5):
    net = 6 if prefix == P1 else 7
    return [(T0 + start + i * every, "ris-live", "rrc95", f"198.18.{net}.{i}", 65010, prefix, "A" if way else "W", way) for i in range(n)]


@pytest.fixture(scope="module")
def scene(web):
    conn = web.svc.aconn
    ups = moves(P1, -HOUR, 40, WAY[0], 0) + moves(P2, -HOUR, 40, WAY[0], 0)
    ups += moves(P1, 1 * HOUR, 20, WAY[1]) + moves(P1, 1 * HOUR + 60, 5, WAY[0])   # half of them move, five go back: no event
    ups += moves(P1, 3 * HOUR, 30, WAY[2])                                     # what the outage below was
    ups += moves(P1, 5 * HOUR, 12, WAY[1]) + moves(P2, 5 * HOUR + 20, 25, WAY[1])   # both prefixes at once
    ups += moves(P1, 7 * HOUR, 2, WAY[1])                                      # two peers: nothing special
    conn.executemany("INSERT INTO updates(ts, source, collector, peer, peer_asn, prefix, kind, path) VALUES(?,?,?,?,?,?,?,?)", ups)
    ev = [(9801, "outage", "critical", P1, 3 * HOUR + 5, 3 * HOUR + 600, "192.0.2.0/24 outage"),
          (9802, "blip", "info", P2, 4 * HOUR, 4 * HOUR + 20, "Brief dip on 198.51.100.0/24"),
          (9803, "new_peer", "info", P1, 4 * HOUR, 4 * HOUR, "New peer AS64498"),
          (9804, "reachability_loss", "critical", None, 6 * HOUR, 6 * HOUR + 15, "203.0.113.9 unreachable"),
          (9805, "registry", "warning", P1, -2 * HOUR, None, "began before the window"),
          (9806, "upstream_shift", "warning", "203.0.113.0/24", 2 * HOUR, 2 * HOUR + 60, "a prefix no longer monitored"),
          (9807, "outage", "critical", P1, 3 * HOUR + 5, 3 * HOUR + 600, "192.0.2.0/24 outage")]   # (stored twice)
    conn.executemany("INSERT INTO events(id, kind, severity, prefix, start_ts, end_ts, title, detail, historical) VALUES(?,?,?,?,?,?,?,'{}',0)",
                     [(i, k, s, p, T0 + a, None if b is None else T0 + b, t) for i, k, s, p, a, b, t in ev])
    conn.executemany("INSERT OR REPLACE INTO asn_names(asn, name) VALUES(?,?)", [(64511, "TRANSIT-B"), (64512, "TRANSIT-C")])
    conn.commit()
    yield conn
    conn.execute("DELETE FROM updates WHERE collector='rrc95'")
    conn.execute("DELETE FROM events WHERE id BETWEEN 9800 AND 9999")
    conn.execute("DELETE FROM asn_names WHERE asn IN (64511, 64512)")
    conn.commit()


@pytest.fixture(autouse=True)
def offline(web, monkeypatch):
    async def nothing(*_a, **_k):
        return {}
    monkeypatch.setattr(web.tree, "upstream_neighbors", nothing)
    monkeypatch.setattr(web.svc, "as_names", nothing)


def pins(web, prefixes, a=0, b=8 * HOUR):
    conn = web.svc.aconn
    bursts = [x for p in prefixes for x in evidence.window_bursts(changes.Stretch(conn, p, T0 + a, T0 + b))]
    return evidence.window_marks(conn, prefixes, T0 + a, T0 + b, bursts, lambda asns: web.names(conn, asns))


def test_events_and_bursts_oldest_first(scene, web):
    got = [(round(m["t"] - T0), m["kind"], m["level"], m.get("id")) for m in pins(web, [P1])]
    assert got == [(HOUR, "routes", "info", None),
                   (3 * HOUR + 5, "event", "critical", 9801),          # (once, and its own burst of changes has no pin beside it)
                   (5 * HOUR, "routes", "info", None),
                   (6 * HOUR, "event", "critical", 9804)]              # (it names no prefix: everybody's)


def test_a_burst_says_who_moved_where(scene, web):
    text = pins(web, [P1])[0]["text"]
    assert text.startswith("20 of 40 RIS peers changed their path to 192.0.2.0/24: ")
    assert "from AS64510 FAR-AWAY → AS64496 UPSTREAM-ONE to AS64512 TRANSIT-C → AS64496 UPSTREAM-ONE" in text and text.endswith("(5 ended where they began)")


def test_prefixes_that_move_together_share_a_pin(scene, web):
    got = [m for m in pins(web, [P1, P2]) if m["t"] >= T0 + 4 * HOUR]
    assert [m["text"].split(":")[0] for m in got] == ["Brief dip on 198.51.100.0/24",
                                                     "25 of 40 RIS peers changed their path to 198.51.100.0/24, and 1 other prefix moved too",
                                                     "203.0.113.9 unreachable"]


def test_with_too_many_the_worst_and_the_biggest_stay(scene, web):
    conn = web.svc.aconn
    conn.executemany("INSERT INTO events(id, kind, severity, prefix, start_ts, end_ts, title, detail, historical) VALUES(?,?,?,?,?,?,?,'{}',0)",
                     [(9900 + i, "transit_lost", "warning", P1, T0 + 7 * HOUR + 60 * i, T0 + 7 * HOUR + 60 * i + 5, f"transit {i}") for i in range(27)])
    try:
        got = pins(web, [P1, P2])
        assert len(got) == evidence.WINDOW_PINS == 30 and [m["t"] for m in got] == sorted(m["t"] for m in got)
        assert {m.get("id") for m in got if m["kind"] == "event"} == {9801, 9804, *range(9900, 9927)}   # (all but the brief dip)
        assert [m["text"][:8] for m in got if m["kind"] == "routes"] == ["25 of 40"]
    finally:
        conn.execute("DELETE FROM events WHERE id>=9900")
        conn.commit()


def test_with_too_many_of_a_kind_the_latest_stay(scene, web):
    conn = web.svc.aconn
    conn.executemany("INSERT INTO events(id, kind, severity, prefix, start_ts, end_ts, title, detail, historical) VALUES(?,?,?,?,?,?,?,'{}',0)",
                     [(9900 + i, "transit_lost", "warning", P1, T0 + 7 * HOUR + 60 * i, T0 + 7 * HOUR + 60 * i + 5, f"transit {i}") for i in range(40)])
    try:
        got = {m.get("id") for m in pins(web, [P1])}
        assert got == {9801, 9804, *range(9912, 9940)}
    finally:
        conn.execute("DELETE FROM events WHERE id>=9900")
        conn.commit()


def test_over_months_only_the_events(scene, web):
    got = pins(web, [P1], b=40 * 86400)
    assert got and {m["kind"] for m in got} == {"event"}


# ------------------------------------------------------------------------------------------- the tree's data
def fetch(client, path, zipped):
    with client.stream("GET", path, headers={"Accept-Encoding": "gzip" if zipped else "identity"}) as r:
        assert r.status_code == 200
        body = b"".join(r.iter_raw())
    assert r.headers["content-type"] == "application/json" and "Accept-Encoding" in r.headers["vary"]
    assert r.headers.get("content-encoding") == ("gzip" if zipped else None) and int(r.headers["content-length"]) == len(body)
    return len(body), json.loads(gzip.decompress(body) if zipped else body)


@pytest.mark.parametrize("path", [f"/api/replay?prefix={P1}", f"/api/replay/compare?prefixes={P1},{P2}", f"/api/replay/compare?prefixes={P1},{P2}&combine=1"])
def test_the_data_has_the_pins_and_goes_out_compressed(scene, viewer_client, path):
    path += f"&start={T0}&end={T0 + 8 * HOUR}"
    big, plain = fetch(viewer_client, path, False)
    small, same = fetch(viewer_client, path, True)
    assert plain == same and small < big / 3
    assert {m["kind"] for m in plain["marks"]} == {"event", "routes"} and any(m.get("id") == 9801 for m in plain["marks"])
    n = 1 if "compare" not in path else 2
    assert len(plain["peers"]) == 40 * n and len(plain["updates"]) == (67 if n == 1 else 92)


def test_an_event_pages_tree_comes_the_same_way(scene, viewer_client):
    _n, d = fetch(viewer_client, "/api/events/9801/replay", True)
    assert d["event"]["id"] == 9801 and d["updates"] and "marks" in d


def test_signed_in_only(web):
    assert new_client(web).get(f"/api/replay?prefix={P1}").status_code == 401
