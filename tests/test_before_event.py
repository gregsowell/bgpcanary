"""The moment an event is compared with: "before the event" in the tree's colors (static/replay.js's healthiest
point), the alert email's and the evidence PDF's first picture (evidence.before_moment) and the "who carried it" table
(evidence._upstream_mix). All of them are taken before the route changes leading into the event, not just before the
time it's dated.

The scene: 40 RIS peers reach 192.0.2.0/24 (AS64500), 30 through AS64510 behind your upstream AS64496 and 10 behind
AS64497. A transit stops carrying you: in four seconds 20 peers move to AS64512 behind AS64496 and 6 to AS64511 behind
AS64497, and one is withdrawn for a second on its way. The event is dated 35 seconds after the first of those
changes, as when the live feed dropped at that moment and the changes were only seen at the resync after it, then
filled in from RIPE's archive with their own times. Up to 1.7.12 the tree compared the moments before the event with
one in the middle of those changes, and drew red dashed "dropped" branches before anything had happened."""
import asyncio
import dataclasses
import json
import os
import shutil
import subprocess

import pytest

from conftest import CONFIG, P1

B = 30
S = 1_700_006_400            # the event's start, on a bucket boundary
FIRST = S - 35               # the first change leading into it
WAS, SAME, OTHER, KEPT = ("65010 64510 64496 64500", "65010 64512 64496 64500", "65010 64511 64497 64500",
                          "65011 64511 64497 64500")
PEERS = [("rrc90", f"198.18.0.{i}", 65010 if i < 30 else 65011) for i in range(40)]
BEFORE = {"64496": 30, "64497": 10}
AFTER = {"64496": 24, "64497": 16}


def moves():
    """The changes of the scene, (ts, peer, kind, path): the 26 moves, the one withdrawn for a second on its way
    (peer 25), and a move a quarter of an hour earlier that has nothing to do with it (peer 35)."""
    out = [(FIRST + i * 0.2, i, "A", SAME) for i in range(20)]
    out += [(FIRST + 1 + (i - 20) * 0.5, i, "A", OTHER) for i in range(20, 26) if i != 25]
    out += [(FIRST + 3, 25, "W", None), (FIRST + 4, 25, "A", OTHER)]
    out += [(S - 900, 35, "A", "65011 64513 64497 64500")]
    return sorted(out)


@pytest.fixture
def conn(tmp_path):
    from bgpcanary import db
    path = str(tmp_path / "before.db")
    db.init(path)
    c = db.connect(path)
    rows = [(S - 7200, "bgplay-init", *p, P1, "A", WAS if i < 30 else KEPT) for i, p in enumerate(PEERS)]
    rows += [(ts, "bgplay", *PEERS[i], P1, kind, path) for ts, i, kind, path in moves()]
    c.executemany("INSERT INTO updates(ts, source, collector, peer, peer_asn, prefix, kind, path) "
                  "VALUES(?,?,?,?,?,?,?,?)", rows)
    # every bucket from 3 hours before to an hour after, each holding the mix at its end
    c.executemany("INSERT INTO buckets(prefix, ts, visible, baseline, min_visible, chains, upstreams, updates, "
                  "withdrawals) VALUES(?,?,?,?,?,?,?,?,?)",
                  [(P1, t, 40, 40.0, 39 if t == S - 60 else 40, json.dumps({}),
                    json.dumps(BEFORE if t + B <= FIRST else AFTER), 27 if t == S - 60 else 0, 0)
                   for t in range(S - 3 * 3600, S + 3600, B)])
    c.commit()
    yield c
    c.close()


def add(conn, rows):
    conn.executemany("INSERT INTO updates(ts, source, collector, peer, peer_asn, prefix, kind, path) "
                     "VALUES(?,?,?,?,?,?,?,?)", [(ts, "ris-live", *PEERS[i], P1, kind, path) for ts, i, kind, path in rows])
    conn.commit()


# ------------------------------------------------------------------------------------------------ the server's side
def test_the_changes_leading_into_an_event_dated_after_them(conn):
    from bgpcanary import evidence
    assert evidence.lead_in(conn, P1, S) == pytest.approx(FIRST - 0.05)   # (not the move 15 minutes before)
    assert evidence.lead_in(conn, P1, FIRST - 1) == FIRST - 1             # nothing close before: its own start
    assert evidence.lead_in(conn, P1, S + 200) == S + 200                 # the last change is minutes back


def test_a_run_of_changes_counts_back_to_its_first(conn):
    from bgpcanary import evidence
    later = S + 3600
    add(conn, [(later - 300, 30, "A", OTHER), (later - 200, 31, "A", OTHER), (later - 100, 32, "A", OTHER),
               (later - 10, 33, "A", OTHER)])
    assert evidence.lead_in(conn, P1, later) == pytest.approx(later - 300.05)


def test_a_peer_that_never_settles_reaches_back_half_an_hour_at_most(conn):
    from bgpcanary import evidence
    later = S + 7200
    add(conn, [(later - 3000 + n * 100, 36, "A", OTHER if n % 2 else KEPT) for n in range(31)])
    assert evidence.lead_in(conn, P1, later) == pytest.approx(later - 1800 + 100 - 0.05)


def test_a_reannouncement_of_the_same_path_changes_nothing(conn):
    from bgpcanary import evidence
    later = S + 3600
    # peer 37's last row before the half hour is KEPT, and so are its rows in it: no change
    add(conn, [(later - 60, 37, "A", KEPT), (later - 30, 37, "A", KEPT), (later - 5, 0, "A", SAME)])
    assert evidence.lead_in(conn, P1, later) == later


def test_the_before_picture_and_the_table_are_from_before_the_changes(conn):
    from bgpcanary import evidence, evidence_pdf
    # the end of the last bucket that ends before the first change (1.7.12: the start itself, after all of them)
    assert evidence.before_moment(conn, P1, S, B) == S - 60
    ev = {"id": 1, "start_ts": S, "end_ts": S + 600}
    mix = evidence._upstream_mix(conn, P1, ev, S - 1800, S + 2400, B)
    before, during, _after = mix["moments"]
    assert (before["ts"] + B, before["mix"]) == (S - 60, {64496: 30, 64497: 10})
    assert during["ts"] == S - 60 and during["mix"] == {64496: 24, 64497: 16}   # (the bucket the changes are in)
    cfg = dataclasses.make_dataclass("Cfg", ["bucket_seconds"])(B)
    assert evidence_pdf.tree_moments(conn, cfg, ev, {"mix": mix, "prefix": P1})[0] == ("before", S - 60,
                                                                                         "Before the event")


def test_an_event_dated_at_its_changes_keeps_its_own_start(conn):
    from bgpcanary import evidence
    later = S + 3600   # (the live feed was up: dated at the start of the bucket its changes came in)
    add(conn, [(later + 5, 30, "A", OTHER), (later + 6, 31, "A", OTHER)])
    assert evidence.lead_in(conn, P1, later) == later and evidence.before_moment(conn, P1, later, B) == later


def test_the_alert_email_pictures_the_moment_before_the_changes(conn, monkeypatch, tmp_path):
    from bgpcanary import config, tree
    cfg = dataclasses.replace(config.load(CONFIG), prefixes=[P1], db_path=str(tmp_path / "before.db"))
    asked = []
    monkeypatch.setattr(tree, "state_paths", lambda c, prefix, ts: asked.append(ts) or [[65010, 64510, 64496, 64500]])

    async def neighbours(sourceapp, ups, timeout=None):
        return {}
    monkeypatch.setattr(tree, "upstream_neighbors", neighbours)
    ev = {"kind": "transit_lost", "prefix": P1, "start_ts": S, "end_ts": None}
    asyncio.run(tree.event_images(cfg, None, ev, "open", now=S + 300))
    assert asked == [S - 60, S + 300]


# ------------------------------------------------------------------------------------------------ the page's tree
def replay_js(payload, mode="best"):
    """static/replay.js's Replay for `payload` (as /api/events/{id}/replay sends it), run in node: its comparison
    point. The page's own scripts stay out: Replay needs no document until it draws."""
    src = open(os.path.join(os.path.dirname(__file__), "..", "bgpcanary", "static", "replay.js"), encoding="utf-8").read()
    end = src.rstrip().rindex("})();")
    run = ("globalThis.window = globalThis; globalThis.document = {documentElement: {}};\n"
           + src[:end] + "window.Replay = Replay;\n})();\n"
           + f"const rp = new Replay({json.dumps(payload)}, {json.dumps(mode)});\n"
           + "process.stdout.write(JSON.stringify({baseT: rp.baseT}));\n")
    out = subprocess.run(["node", "-"], input=run, capture_output=True, encoding="utf-8", check=True, timeout=60)
    return json.loads(out.stdout)["baseT"]


def payload(ev_start, changes):
    """The replay's data for the scene's window around an event starting at `ev_start` (web.replay_payload's shape)."""
    paths, idx = [], {}

    def pa(p):
        if p is None:
            return -1
        if p not in idx:
            idx[p] = len(paths)
            paths.append(p)
        return idx[p]
    init = [pa(WAS if i < 30 else KEPT) for i in range(40)]
    return {"asn": 64500, "prefix": P1, "start": ev_start - 1800, "end": ev_start + 1800,
            "peers": [list(p) for p in PEERS], "paths": paths, "init": init,
            "updates": [[round(ts, 1), i, pa(path)] for ts, i, _kind, path in changes], "names": {},
            "event": {"id": 1, "start": ev_start, "end": ev_start + 600}}


@pytest.mark.skipif(not shutil.which("node"), reason="needs node to run static/replay.js")
def test_the_trees_healthiest_point_is_before_the_changes():
    # 1.7.12: the last moment at full visibility before the start, the second after the blip (FIRST + 4), in the
    # middle of the changes; now the moment just before the first of them
    assert replay_js(payload(S, moves())) == pytest.approx(FIRST - 0.05)
    # changes only after the start: the start itself (1.7.12: the window's start, with the move at S - 900 after it)
    assert replay_js(payload(S - 60, moves())) == pytest.approx(S - 60)
    assert replay_js(payload(S, moves()), "start") == S - 1800   # ("window start" is the window's start)
