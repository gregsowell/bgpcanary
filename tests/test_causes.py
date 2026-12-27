"""The event page's "Possible causes" (causes.py): each rule on a small scene of its own, the facts it gives, what it rules
out, and above all what it must never do: suspect a network for where it stands on a path.

A scene is one prefix's routes over time, as {way in: RIS peers}, a way in being the three networks nearest you as they
stand in an AS path ("65101 64510 64496": your upstream AS64496, AS64510 behind it, AS65101 behind that)."""
import asyncio
import json
import time

import pdfcheck
import pytest

from bgpcanary import causes, db, evidence, maintenance
from conftest import P1, P2

B = 30
T0 = int((time.time() - 40 * 86400) // B * B)   # (long before every other test's scene)
ONE, TWO = 64496, 64497                         # your upstreams
A1, A2, A3 = "65101 64510 64496", "65102 64512 64496", "65103 64513 64496"   # ways in through the first
Z1, Z2 = "65104 64511 64497", "65105 64514 64497"                             # ...and through the second
USUAL = {A1: 20, A2: 12, Z1: 14, Z2: 4}          # 50 RIS peers
PING, PING2 = "192.0.2.1", "203.0.113.9"
LEAKY = 64505                                    # "another network"


class Scene:
    def __init__(self, web):
        self.web, self.conn, self.n = web, web.svc.aconn, 9400

    def routes(self, *steps, prefix=P1, until=2400, gap=0.2):
        """The routes to `prefix`: (seconds from T0, {way in: RIS peers}) at a time, the first one long before. Peers keep
        their way when they can, take a new one when there's room, and lose the prefix otherwise."""
        net = 4 if prefix == P1 else 5
        peers = [("rrc94", f"198.18.{net}.{i}", 65200 + i) for i in range(60)]
        now, ups, at = {}, [], []
        for k, (t, mix) in enumerate(steps):
            left, new = dict(mix), {}
            for p in peers:
                if left.get(now.get(p), 0) > 0:
                    new[p] = now[p]
                    left[now[p]] -= 1
            spare = sorted((p for p in peers if p not in new), key=lambda p: now.get(p) is None)
            for w, n in left.items():
                for _ in range(n):
                    new[spare.pop(0)] = w
            moved = [p for p in peers if new.get(p) != now.get(p)]
            for i, p in enumerate(moved):
                ups.append((T0 + t + (i * gap if k else 0), "ris-live" if k else "bgplay-init", *p, prefix,
                            "A" if p in new else "W", f"{new[p]} 64500" if p in new else None))
            at.append((T0 + t, mix, len(moved)))
            now = new
        self.conn.executemany("INSERT INTO updates(ts, source, collector, peer, peer_asn, prefix, kind, path) "
                              "VALUES(?,?,?,?,?,?,?,?)", ups)
        rows = []
        for ts in range(T0 - 1980, T0 + max(until, steps[-1][0] + 1980), B):
            mix = [m for t, m, _n in at if t < ts + B][-1]
            by = {}
            for w, n in mix.items():
                by[w.split()[-1]] = by.get(w.split()[-1], 0) + n
            low = min(sum(m.values()) for t, m, _n in at if ts <= t < ts + B or m is mix)
            rows.append((prefix, ts, sum(mix.values()), 50.0, low, json.dumps(mix), json.dumps(by),
                         sum(n for t, _m, n in at[1:] if ts <= t < ts + B), 0))
        self.conn.executemany("INSERT INTO buckets(prefix, ts, visible, baseline, min_visible, chains, upstreams, updates, "
                              "withdrawals) VALUES(?,?,?,?,?,?,?,?,?)", rows)

    def event(self, kind, start=0, end=600, prefix=P1, title=None, severity="critical", low=None, of=None,
              historical=0, **detail):
        self.n += 1
        self.conn.execute("INSERT INTO events(id, kind, severity, prefix, start_ts, end_ts, title, detail, min_visible, "
                          "baseline, historical) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                          (self.n, kind, severity, prefix, T0 + start, None if end is None else T0 + end, title or f"{prefix}: {kind}",
                           json.dumps(detail), low, of, historical))
        return self.n

    def pings(self, target, silent, ms, fine=()):
        """Half-hourly ping rounds of ten probes for a day, and ones at the moments in `fine`; at those in `silent` nine
        of the ten get no reply."""
        self.conn.execute("INSERT INTO atlas_msm(id, kind, purpose, target, created, probes, interval) VALUES(?,?,?,?,?,?,?)",
                          (ms, "ping", "baseline", target, T0 - 5 * 86400, 10, 1800))
        moments = [(T0 + t, False) for t in (*range(-86400 + 900, 3600, 1800), *fine)] + [(T0 + t, True) for t in silent]
        self.conn.executemany(
            "INSERT INTO atlas_result(msm_id, prb_id, ts, kind, sent, rcvd, rtt_avg, reached) VALUES(?,?,?,?,?,?,?,?)",
            [(ms, p, t + p * 0.1, "ping", 3, 0 if bad and p > 1 else 3, None if bad and p > 1 else 40.0, 0 if bad and p > 1 else 1)
             for t, bad in moments for p in range(1, 11)])

    def route_views(self, t, ends):
        """A Route Views look at P1 at T0 + t: one path for each of `ends`, the part of it nearest you."""
        raw = "BGP routing table entry for 192.0.2.0/24, version 7\nPaths: (4 available, best #1, table default)\n" + "".join(
            f"  3356 {e}\n    198.51.100.9 from 198.51.100.9 (198.51.100.9)\n      Origin IGP, valid, external\n" for e in ends)
        self.conn.execute("INSERT INTO rv_snapshots(ts, server, prefix, n_paths, paths, raw) VALUES(?,?,?,?,?,?)",
                          (T0 + t, "route-views94.example", P1, len(ends), json.dumps([f"3356 {e}" for e in ends]), raw))

    def causes(self, eid):
        self.conn.commit()
        ev = self.conn.execute("SELECT * FROM events WHERE id=?", (eid,)).fetchone()
        return Found(asyncio.run(self.web._evidence(self.conn, ev))["causes"])


class Found:
    """What came of it: the causes by key, and everything said, as one text."""
    def __init__(self, out):
        self.out = out
        self.levels = {c["key"]: c["level"] for c in out["list"]} if out else {}
        self.by = {c["key"]: c for c in out["list"]} if out else {}
        self.ruled = "\n".join(out["ruled_out"]) if out else ""
        self.text = "\n".join(x for c in (out["list"] if out else ()) for x in (c["title"], *c["facts"], *c["check"])) + "\n" + self.ruled

    def said(self, key):
        c = self.by[key]
        return "\n".join((c["title"], *c["facts"], *c["check"]))


@pytest.fixture
def scene(web, monkeypatch):
    async def nothing(*_a, **_k):   # (no lookups: RIPEstat for the upstreams' neighbours and for names)
        return {}
    monkeypatch.setattr(web.tree, "upstream_neighbors", nothing)
    monkeypatch.setattr(web.svc, "as_names", nothing)
    conn = web.svc.aconn
    kept = {k: db.kv_get(conn, k) for k in ("registry_snapshot", maintenance.KV)}
    for k in kept:
        conn.execute("DELETE FROM kv WHERE k=?", (k,))
    s = Scene(web)
    yield s
    conn.rollback()
    conn.execute("DELETE FROM events WHERE id BETWEEN 9400 AND 9499")
    conn.execute("DELETE FROM updates WHERE collector='rrc94'")
    conn.execute("DELETE FROM buckets WHERE ts BETWEEN ? AND ?", (T0 - 90000, T0 + 90000))
    conn.execute("DELETE FROM atlas_result WHERE msm_id BETWEEN 990000400 AND 990000499")
    conn.execute("DELETE FROM atlas_msm WHERE id BETWEEN 990000400 AND 990000499")
    conn.execute("DELETE FROM rv_snapshots WHERE server='route-views94.example'")
    for k, v in kept.items():
        conn.execute("DELETE FROM kv WHERE k=?", (k,))
        if v is not None:
            db.kv_set(conn, k, v)
    conn.commit()


# ------------------------------------------------------------------------------------------- an outage
def test_every_upstream_at_once_points_to_your_side(scene):
    scene.routes((-9000, USUAL), (0, {}), (600, USUAL))
    c = scene.causes(scene.event("outage", low=0, of=50.0))
    assert c.levels == {"your-side": "likely"}
    said = c.said("your-side")
    assert "Every way in went: AS64496 (UPSTREAM-ONE) 32 → 0, AS64497 (UPSTREAM-TWO) 18 → 0 RIS peers, all within two minutes." in said
    assert "It was over after 10 min, and the routes came back the way they were: a session or a link does that" in said
    assert "Does it still announce 192.0.2.0/24 to each upstream?" in said


def test_one_upstream_after_the_other_is_less_sure(scene):
    scene.routes((-9000, USUAL), (0, {Z1: 14, Z2: 4}), (400, {}), (900, USUAL))
    c = scene.causes(scene.event("outage", end=900, low=0, of=50.0))
    assert c.levels == {"your-side": "possible"} and "within two minutes" not in c.text


def test_the_only_way_in(scene):
    scene.routes((-9000, {A1: 30, A2: 20}), (0, {}), (600, {A1: 30, A2: 20}))
    c = scene.causes(scene.event("outage", low=0, of=50.0))
    assert c.levels == {"only-way-in": "likely"}
    assert "Ask AS64496 what happened at " in c.said("only-way-in")


def test_your_other_prefixes_tell_a_prefix_from_a_router(scene):
    """The same outage with the other prefix fine: it's the announcement of this one, not the router."""
    scene.routes((-9000, USUAL), (0, {}), (600, USUAL))
    scene.routes((-9000, USUAL), prefix=P2)
    c = scene.causes(scene.event("outage", low=0, of=50.0))
    assert c.levels == {"this-prefix": "likely"} and "Your other prefix was not affected." in c.text


def test_the_other_prefix_going_too_is_said(scene):
    for p in (P1, P2):
        scene.routes((-9000, USUAL), (0, {}), (600, USUAL), prefix=p)
    c = scene.causes(scene.event("outage", low=0, of=50.0))
    assert c.levels == {"your-side": "likely"} and "Your other prefix went too." in c.text


def test_a_part_of_the_internet_that_lost_you_behind_one_upstream(scene):
    """Neither upstream went: the network behind the first one that carried most of it stopped."""
    scene.routes((-9000, USUAL), (0, {A2: 12, Z1: 14, Z2: 4}), (1200, USUAL))
    c = scene.causes(scene.event("outage", end=1200, low=30, of=50.0))
    assert c.levels == {"behind-upstream": "likely"}
    said = c.said("behind-upstream")
    assert "AS64496 (UPSTREAM-ONE) lost AS64510 (FAR-AWAY), or AS64510 stopped taking 192.0.2.0/24 from it" in said
    assert "still carried you to others, but no longer through AS64510: 20 RIS peers came in that way." in said
    assert "Your sessions with AS64496 and AS64497 (UPSTREAM-TWO): they kept carrying 192.0.2.0/24" in c.ruled


def test_a_short_dip_names_the_way_in_the_lost_peers_shared(scene):
    """Eight seconds: withdrawals and new routes overlap, so no moment shows a network stopped. The RIS peers that lost the
    prefix at any time all came in by one way, and the others kept it."""
    scene.routes((-9000, USUAL), (2, {A1: 12, A2: 12, Z1: 14, Z2: 4}), (6, {A1: 14, A2: 12, Z1: 14, Z2: 4}), (12, USUAL), gap=0.05)
    c = scene.causes(scene.event("blip", end=20, severity="info", low=42, of=50.0))
    assert c.levels == {"short-break": "possible"}
    said = c.said("short-break")
    assert "A short break on one way in: AS64496 (UPSTREAM-ONE) ← AS64510 (FAR-AWAY) ← AS65101" in said
    assert "All 8 RIS peers that lost the prefix at some time came in that way, and 30 of the 30 on other ways kept it." in said
    assert "too short to tell at which of these networks" in said


def test_trouble_spread_thin_names_nobody(scene):
    many = {f"651{i:02d} 645{20 + i} {ONE if i % 2 else TWO}": 5 for i in range(10)}
    scene.routes((-9000, many), (0, {w: 3 for w in many}), (3000, many))
    c = scene.causes(scene.event("outage", end=3000, low=30, of=50.0))
    assert c.levels == {"further-out": "possible"}
    assert "20 of 50 RIS peers were affected, spread over networks that each lost only a few." in c.text


# ------------------------------------------------------------------------------------------- RIPE's data, not your network
def test_a_contradicted_outage_blames_ripes_data_and_nothing_else(scene):
    scene.routes((-9000, USUAL), (0, {}), (600, USUAL))
    c = scene.causes(scene.event("outage", low=0, of=50.0, confirm={
        "verdict": "contradicted", "why": "Route Views still has it", "at": T0 + 90,
        "controls": [{"prefix": "198.18.0.0/24", "down": True}, {"prefix": "198.19.0.0/24", "down": False}]}))
    assert c.levels == {"ripe-data": "likely"}
    assert "Route Views still has it." in c.text and "1 of the 2 control prefixes too" in c.text


def test_an_outage_that_the_archive_doesnt_have(scene):
    """The live feed had it gone; the updates filled in from RIPE's archive afterwards show it was there all along."""
    scene.routes((-9000, USUAL), (100, {**USUAL, A1: 19}))
    c = scene.causes(scene.event("outage", end=900, low=2, of=50.0))
    assert c.levels == {"ripe-data": "likely"}
    assert "down to 2 of 50 RIS peers" in c.text and "has it at 49 or more all through" in c.text


def test_a_dip_of_seconds_that_the_archive_doesnt_have(scene):
    scene.routes((-9000, USUAL))
    c = scene.causes(scene.event("blip", start=5, end=20, severity="info", low=1, of=50.0))
    assert c.levels == {"ripe-data": "likely"} and "has it at 50 or more all through" in c.text


def test_a_confirmed_outage_rules_ripes_data_out(scene):
    scene.routes((-9000, USUAL), (0, {}), (600, USUAL))
    c = scene.causes(scene.event("outage", low=0, of=50.0, confirm={"verdict": "confirmed", "why": "Route Views has lost it too"}))
    assert "ripe-data" not in c.levels and "RIPE's data: Route Views has lost it too" in c.ruled


def test_an_event_during_ripes_trouble_says_so(scene):
    scene.event("outage", start=-600, end=1800, title="RIPE's data had gaps", confirm={"verdict": "contradicted", "why": "x"})
    scene.routes((-9000, USUAL), (0, {A2: 12, Z1: 14, Z2: 4}), (1200, USUAL))
    c = scene.causes(scene.event("upstream_shift", end=60, severity="warning"))
    assert c.levels["ripe-data"] == "possible" and "RIPE's data had gaps" in c.said("ripe-data")


# ------------------------------------------------------------------------------------------- what you did, and the registry
def test_planned_work_comes_first(scene):
    scene.routes((-9000, USUAL), (0, {}), (600, USUAL))
    db.kv_set(scene.conn, maintenance.KV, [{"since": T0 - 300, "until": T0 + 3600, "by": "alice", "note": "router upgrade"}])
    c = scene.causes(scene.event("outage", low=0, of=50.0))
    assert list(c.levels)[0] == "planned" and c.levels["planned"] == "likely" and "router upgrade" in c.said("planned")
    report = "\n".join(evidence.causes_text({"causes": c.out}))   # (it goes to a provider)
    assert "Maintenance was on from" in report and "alice" not in report and "router upgrade" not in report


def test_an_invalid_route_is_named(scene):
    scene.routes((-9000, USUAL), (0, {A2: 12, Z1: 14, Z2: 4}), (6000, USUAL))
    r = scene.event("registry", start=-1200, end=None, title="192.0.2.0/24 is RPKI-invalid: the ROA is for AS64505")
    c = scene.causes(scene.event("outage", end=6000, low=30, of=50.0))
    assert c.levels["rpki"] == "likely"
    assert f"192.0.2.0/24 is RPKI-invalid: the ROA is for AS64505 (event {r}, since " in c.said("rpki")


def test_a_registry_change_the_day_before_is_possible_only(scene):
    scene.routes((-9000, USUAL), (0, {A2: 12, Z1: 14, Z2: 4}), (6000, USUAL))
    scene.event("irr_change", start=-7200, end=-7200, severity="info", title="a route object of 192.0.2.0/24 was changed")
    c = scene.causes(scene.event("outage", end=6000, low=30, of=50.0))
    assert c.levels["registry"] == "possible" and "A route object of 192.0.2.0/24 was changed" in c.said("registry")


def test_a_quiet_registry_is_ruled_out(scene):
    scene.routes((-9000, USUAL), (0, {}), (600, USUAL))
    db.kv_set(scene.conn, "registry_snapshot", {"objects": {}, "foreign": {}})
    eid = scene.event("outage", low=0, of=50.0)
    assert "RPKI and the routing registry: no problem was open" in scene.causes(eid).ruled


# ------------------------------------------------------------------------------------------- one upstream
def down(scene, after=None, end=3000, own=None, **more):
    """AS64496 stops carrying the prefix (its RIS peers go to AS64497), as an upstream-down event."""
    before = more.pop("before", USUAL)
    scene.routes((-9000, before), (0, after or {Z1: 34, Z2: 16}), (end, before), prefix=P1, until=end + 2400)
    detail = {"key": f"ud|{P1}|{ONE}", "upstream": ONE, "baseline": 32, "carrying": 0, "carried_on_by": [[64510, 20], [64512, 12]], **more}
    if own:
        detail["own_network"] = own
    return scene.event("upstream_down", end=end, severity="warning", **detail)


def test_all_networks_behind_an_upstream_stopping_isnt_one_of_them(scene):
    c = scene.causes(down(scene))
    assert c.levels == {"session": "likely"}
    said = c.said("session")
    assert "Your link or session with AS64496 (UPSTREAM-ONE), or AS64496 itself" in said
    assert "All 2 networks that carried you on from it (AS64510 (FAR-AWAY) and AS64512) stopped, so it isn't one of them." in said
    assert "how long has the session with AS64496 been up" in said


def test_with_one_network_behind_it_both_are_possible(scene):
    c = scene.causes(down(scene, before={A1: 32, Z1: 14, Z2: 4}))
    assert c.levels == {"session": "possible", "behind-upstream": "possible"}
    assert "so the two look the same from outside" in c.said("behind-upstream")


def test_an_upstream_whose_own_network_went_too(scene):
    c = scene.causes(down(scene, own={"prefix": "203.0.113.0/24", "seen": 3, "yours": 32, "through": []}))
    assert c.levels == {"upstream": "likely"}
    assert "AS64496 (UPSTREAM-ONE) itself lost its connections" in c.text and "203.0.113.0/24 was down to 3 RIS peers as well" in c.text


def test_an_upstream_that_lost_its_provider(scene):
    own = {"prefix": "203.0.113.0/24", "seen": 300, "yours": 32, "through": [[64514, 280]]}
    c = scene.causes(down(scene, own=own, filtered_transits=[64514]))
    assert c.levels == {"upstream-provider": "likely"}
    assert "through AS64514 now, which doesn't carry your prefix from it" in c.text
    assert "Ask AS64496 to get AS64514 to accept 192.0.2.0/24" in c.text


def test_an_upstream_with_a_normal_network_leaves_your_link(scene):
    own = {"prefix": "203.0.113.0/24", "seen": 300, "yours": 32, "through": [[64510, 280]]}
    c = scene.causes(down(scene, own=own))
    assert c.levels == {"session": "likely"} and "or AS64496 itself" not in c.by["session"]["title"]
    assert "Its own network looked normal, through the same provider as before (AS64510 (FAR-AWAY), RIPEstat)." in c.text


def test_an_upstream_that_kept_your_other_prefix(scene):
    scene.routes((-9000, USUAL), prefix=P2)
    c = scene.causes(down(scene))
    assert c.levels == {"this-prefix": "likely"} and "it kept carrying your other prefix" in c.ruled


def test_an_upstream_still_carrying_you_to_others_is_ruled_out(scene):
    """AS64510, behind it, stopped; AS64512 went on. So your session with AS64496 was up."""
    c = scene.causes(down(scene, after={A2: 12, Z1: 34, Z2: 4}))
    assert c.levels == {"behind-upstream": "likely"}
    assert "Your own session with AS64496: it still carried you to 12 RIS peers" in c.ruled


def test_lost_pings_just_before_say_the_link_broke_first(scene):
    scene.pings(PING, [-70], 990000401)
    c = scene.causes(down(scene))
    assert "RIPE Atlas pings to 192.0.2.1 were already lost 69 s before the routes moved: the link broke first" in c.said("session")


def test_repeats_are_counted_and_worth_a_mention(scene):
    for days, minutes in ((9, 20), (4, 45)):
        scene.event("upstream_down", start=-days * 86400, end=-days * 86400 + minutes * 60, key=f"ud|{P1}|{ONE}", upstream=ONE)
    scene.event("upstream_down", start=-2 * 86400, end=-2 * 86400 + 60, key=f"ud|{P1}|{TWO}", upstream=TWO)   # (another upstream's)
    said = scene.causes(down(scene)).said("session")
    assert "There were 2 more like it in the 30 days before (for 20 min and 45 min)." in said
    assert "Mention the other 2 as well: together they point to a link that isn't stable." in said


def test_an_upstream_that_never_came_back_points_to_the_outage(scene):
    scene.routes((-9000, USUAL), (0, {}), (3000, USUAL))
    o = scene.event("outage", end=3000, low=0, of=50.0, title="192.0.2.0/24 outage")
    c = scene.causes(scene.event("upstream_missing", start=60, end=3000, severity="warning", key=f"upstream_missing|{P1}|{ONE}", asn=ONE, peers=0))
    assert c.levels == {"outage": "likely"} and f"192.0.2.0/24 outage (event {o})." in c.text


# ------------------------------------------------------------------------------------------- the mix of upstreams shifted
MOVED = {A1: 4, A2: 12, Z1: 30, Z2: 4}


def test_a_shift_back_to_an_upstream_that_recovered(scene):
    r = scene.event("upstream_down", start=-7200, end=-60, severity="warning", title="192.0.2.0/24: AS64496 stopped carrying it",
                    key=f"ud|{P1}|{ONE}", upstream=ONE)
    scene.routes((-9000, {Z1: 34, Z2: 16}), (0, USUAL))
    c = scene.causes(scene.event("upstream_shift", end=60, severity="info", key=f"shift|{P1}", moved=32))
    assert c.levels == {"came-back": "likely"}
    assert f"(event {r})" in c.text and "It went from 0 to 32 RIS peers." in c.text and "Nothing to do" in c.text


def test_a_shift_with_its_cause_in_another_event(scene):
    r = scene.event("transit_lost", start=30, end=900, severity="warning", title="192.0.2.0/24: AS64510 stopped carrying you",
                    key=f"tl|{P1}|{ONE}|64510", upstream=ONE, transit=64510)
    scene.routes((-9000, USUAL), (0, MOVED), (900, USUAL))
    c = scene.causes(scene.event("upstream_shift", end=60, severity="warning", key=f"shift|{P1}", moved=16))
    assert c.levels == {"same": "likely"} and f"(event {r})" in c.text
    assert "AS64496 (UPSTREAM-ONE) lost one of its ways on, and the internet took the other way" in c.text


def test_a_shift_where_everything_stayed_up_is_a_preference(scene):
    """AS64510 still carries you from AS64496 to a few: a longer path or a preference moved the rest. It ended, and the
    routes stayed on the other upstream, so it doesn't say that it was over."""
    scene.routes((-9000, USUAL), (0, {A1: 8, A2: 12, Z1: 26, Z2: 4}))
    c = scene.causes(scene.event("upstream_shift", end=60, severity="warning", key=f"shift|{P1}", moved=12))
    assert c.levels == {"less-preferred": "possible"}
    said = c.said("less-preferred")
    assert "The way in through AS64496 (UPSTREAM-ONE) ← AS64510 (FAR-AWAY) ← AS65101 became less attractive" in said
    assert "All of the 12 RIS peers that AS64496 lost had come in that way. It still carries 8, so it's up" in said
    assert "mostly through AS64497" in said and "It settled after 60 s, and the routes stayed where they had moved to." in said
    assert "over after" not in said


def test_prepending_seen_at_route_views(scene):
    scene.route_views(-600, ["64496 64500", "64496 64500", "64497 64500", "64497 64500"])
    scene.route_views(300, ["64496 64500 64500 64500", "64496 64500 64500 64500", "64497 64500", "64497 64500"])
    scene.routes((-9000, USUAL), (0, {A1: 8, A2: 12, Z1: 26, Z2: 4}))
    c = scene.causes(scene.event("upstream_shift", end=60, severity="warning", key=f"shift|{P1}", moved=12))
    assert c.levels == {"prepend": "likely"}
    assert "AS64500 is on the paths through it 3 times in a row, 1 before (Route Views). A longer path makes the internet prefer" in c.text


# ------------------------------------------------------------------------------------------- a transit behind an upstream
def transit(scene, **more):
    scene.routes((-9000, USUAL), (0, {A2: 28, Z1: 18, Z2: 4}), (1800, USUAL))
    return scene.event("transit_lost", end=1800, severity="warning", **{
        "key": f"tl|{P1}|{ONE}|64510", "upstream": ONE, "transit": 64510, "baseline": 20, "carrying": 0,
        "moved_to": [[ONE, 64512, 16], [TWO, 64511, 4]], **more})


def test_a_lost_transit(scene):
    c = scene.causes(transit(scene))
    assert c.levels == {"transit": "likely"}
    assert "The session or link between AS64496 (UPSTREAM-ONE) and AS64510 (FAR-AWAY) went down, or AS64510 stopped taking" in c.text
    assert "They reach you through AS64512 (+16) and AS64511 behind AS64497 (UPSTREAM-TWO) (+4) instead." in c.text
    assert "it still carried you to 28 RIS peers" in c.ruled


def test_two_transits_at_once_are_the_upstreams_trouble(scene):
    scene.event("transit_lost", start=60, end=1800, severity="warning", key=f"tl|{P1}|{ONE}|64512", upstream=ONE, transit=64512)
    c = scene.causes(transit(scene))
    assert c.levels == {"upstream": "likely"}
    assert "Trouble inside AS64496 (UPSTREAM-ONE): it lost AS64510 (FAR-AWAY) and AS64512 together" in c.text


def test_a_transit_that_still_reaches_you_may_prefer_the_other_way(scene):
    c = scene.causes(transit(scene, still_via=[[64511, TWO, 14]]))
    assert c.levels == {"transit": "possible", "prefers": "possible"}
    assert "It still carries you, now through AS64511 behind AS64497 (14 RIS peers)." in c.text


# ------------------------------------------------------------------------------------------- peers at an exchange
def exchange(scene, via, nowhere):
    scene.routes((-9000, USUAL))
    return scene.event("exchange_loss", severity="warning", key=f"xl|{P1}|Example-IX", exchange="Example-IX", baseline=12, carrying=1,
                       lost=[*map(int, via), *nowhere], via_transit=via, nowhere=nowhere)


def test_peers_that_take_your_transit_instead_point_to_your_port(scene):
    c = scene.causes(exchange(scene, {str(64520 + i): ONE for i in range(9)}, [64530]))
    assert c.levels == {"exchange": "likely"} and "Your side of Example-IX" in c.text
    assert "11 of the 12 peers there" in c.text and "9 of them still reach you through your transit, 1 not at all." in c.text


def test_peers_that_lost_you_altogether_point_further_on(scene):
    assert scene.causes(exchange(scene, {"64520": ONE}, [64530, 64531, 64532])).levels == {"exchange-far": "possible"}


# ------------------------------------------------------------------------------------------- a leak, and who isn't one
def leak(scene, **more):
    scene.routes((-9000, USUAL))
    return scene.event("peer_leak", severity="warning", **{"key": f"pl|{P1}|{LEAKY}", "asn": LEAKY, "exchange": "Example-IX", "visible": 50, **more})


def test_a_leak_is_named_on_its_own_history(scene):
    c = scene.causes(leak(scene, reach=30, usual=2))
    assert c.levels == {"leak": "likely", "new-transit": "possible"}
    assert "It carries 192.0.2.0/24 to 30 of 50 RIS peers, usually to about 2." in c.text


def test_a_leak_without_a_history_is_only_possible(scene):
    c = scene.causes(leak(scene, reach=30, usual=0))
    assert c.levels == {"leak": "possible", "new-transit": "possible"} and "hasn't seen it carry it before" in c.text


@pytest.mark.parametrize("kind", sorted(set(causes.RULES) - {"peer_leak"}))
def test_a_peer_that_sells_transit_to_your_upstream_is_never_suspected(scene, kind):
    """AS64505 peers with you at an exchange and also sells transit to AS64496, so it's on paths both ways: peer > AS64505 >
    you, and peer > AS64505 > AS64496 > you. Ordinary routing. Whatever else happens (here: AS64497 goes), no cause names
    it, and none speaks of a leak."""
    mix = {f"65110 {LEAKY} 64496": 20, f"65111 {LEAKY}": 6, A2: 6, Z1: 14, Z2: 4}
    scene.routes((-9000, mix), (0, {f"65110 {LEAKY} 64496": 32, f"65111 {LEAKY}": 9, A2: 9}), (1800, mix))
    detail = {"upstream_down": {"key": f"ud|{P1}|{TWO}", "upstream": TWO}, "upstream_missing": {"asn": TWO},
              "transit_lost": {"upstream": TWO, "transit": 64511, "baseline": 14, "carrying": 0},
              "exchange_loss": {"exchange": "Example-IX", "baseline": 9, "carrying": 1, "via_transit": {"64520": ONE}, "nowhere": []},
              "origin_hijack": {"example_path": [65111, LEAKY, 64499], "peers": 3},
              "more_specific": {"example_path": [65111, LEAKY, 64499], "peers": 3},
              "reachability_loss": {"target": PING, "probes": 10, "failed_probes": list(range(9))}}.get(kind, {})
    c = scene.causes(scene.event(kind, end=1800, severity="warning", low=32, of=50.0, **detail))
    assert c.out and c.out["list"], kind
    assert "leak" not in c.text.lower()
    titles = " ".join(x["title"] for x in c.out["list"])
    assert str(LEAKY) not in titles, titles


@pytest.mark.parametrize("kind", ["chain_change", "new_peer", "unexpected_upstream", "registry", "transit_filter", "path_change"])
def test_events_that_say_what_they_are_get_no_panel(scene, kind):
    scene.routes((-9000, USUAL))
    assert scene.causes(scene.event(kind, severity="info", asn=LEAKY)).out is None


# ------------------------------------------------------------------------------------------- another network's announcement
def hijack(scene, path=(65111, 64511, 64499), kind="origin_hijack", prefix=P1, **snap):
    db.kv_set(scene.conn, "registry_snapshot", {"objects": {}, "foreign": {}, **snap})
    scene.routes((-9000, USUAL))
    return scene.event(kind, prefix=prefix, example_path=list(path), peers=3)


def test_another_origin_is_a_mistake_or_on_purpose(scene):
    c = scene.causes(hijack(scene))
    assert c.levels == {"mistake": "possible", "hijack": "possible"}
    assert "3 RIS peers saw it when it was found." in c.text and "bgpcanary knows of no ROA that covers 192.0.2.0/24." in c.text
    assert "A mistake at AS64499 (STRANGER)" in c.text and "Contact AS64499, and AS64511, which passes the route on" in c.text


def test_your_roa_makes_it_invalid(scene):
    c = scene.causes(hijack(scene, objects={f"RPKI|{P1}|AS64500": {}}))
    assert "The ROA for 192.0.2.0/24 doesn't allow it, so its route is RPKI-invalid" in c.text


@pytest.mark.parametrize("roa,origin,longest,prefix,says", [
    (P2, 64500, 24, P1, "none"),                       # your other prefix's ROA says nothing about this one
    ("192.0.2.128/25", 64500, 25, P1, "none"),         # nor does one for a part of it
    ("192.0.0.0/22", 64500, 24, P1, "invalid"),        # one around it does
    (P1, 64500, 24, "192.0.2.128/25", "invalid"),
    ("192.0.0.0/22", 64499, 24, P1, "allowed"),        # the other network's, down to a /24
    ("192.0.0.0/22", 64499, 22, P1, "invalid"),        # ...or only as a whole
])
def test_only_a_roa_that_covers_it_counts(scene, roa, origin, longest, prefix, says):
    text = f"route:          {roa}\nmax-length:     {longest}\norigin:         AS{origin}\nsource:         RPKI"
    c = scene.causes(hijack(scene, kind="origin_hijack" if prefix == P1 else "more_specific", prefix=prefix,
                            objects={f"RPKI|{roa}|AS{origin}": {"text": text}}))
    assert ("allowed" in c.levels) == (says == "allowed"), c.text
    assert ("is RPKI-invalid" in c.text) == (says == "invalid") and ("knows of no ROA" in c.text) == (says == "none"), c.text


def test_a_roa_for_the_other_network_allows_it(scene):
    c = scene.causes(hijack(scene, foreign={f"RPKI|{P1}|AS64499": {}}))
    assert c.levels == {"allowed": "likely"} and "There's a ROA for 192.0.2.0/24 with AS64499." in c.text


def test_a_more_specific_of_your_own(scene):
    c = scene.causes(hijack(scene, path=(65111, 64496, 64500), kind="more_specific", prefix="192.0.2.128/25"))
    assert c.levels == {"own": "likely"} and "Which router originates 192.0.2.128/25" in c.text


# ------------------------------------------------------------------------------------------- pings that went unanswered
def unreachable(scene, silent=(), fine=(), end=15):
    """An event about PING going unanswered at T0; `silent` addresses do too, `fine` ones answer then."""
    for i, t in enumerate((PING, *silent, *fine)):
        scene.pings(t, [2 * i] if t not in fine else [], 990000410 + i, fine=[2 * i] if t in fine else [])
    return scene.event("reachability_loss", end=end, prefix=None, target=PING, label="router", msm=990000410, probes=10,
                       failed_probes=list(range(2, 11)))


def test_pings_lost_before_the_routes_moved(scene):
    scene.routes((-9000, USUAL), (95, {A2: 12, Z1: 34, Z2: 4}), (1800, USUAL))
    c = scene.causes(unreachable(scene))
    assert c.levels == {"link-first": "likely"}
    assert "2 min later the routes moved: 20 of 50 RIS peers changed their path to 192.0.2.0/24." in c.text


def test_pings_lost_while_the_routes_moved(scene):
    scene.routes((-9000, USUAL), (-40, {A2: 12, Z1: 34, Z2: 4}), (1800, USUAL))
    assert scene.causes(unreachable(scene)).levels == {"converging": "likely"}


def test_one_silent_address_is_about_that_address(scene):
    scene.routes((-9000, USUAL))
    c = scene.causes(unreachable(scene, fine=[PING2]))
    assert c.levels == {"one-target": "possible"}
    assert "9 of 10 RIPE Atlas probes got no reply from 192.0.2.1." in c.text and "203.0.113.9 answered as usual then." in c.text


def test_every_address_silent_with_the_routes_still(scene):
    scene.routes((-9000, USUAL))
    c = scene.causes(unreachable(scene, silent=[PING2]))
    assert c.levels == {"your-router": "possible", "ping-limit": "possible"}
    assert "203.0.113.9 went unanswered at the same time." in c.text and "The routes didn't move" in c.text


# ------------------------------------------------------------------------------------------- where it shows
def test_the_page_the_report_and_the_pdf_have_it(scene, admin_client):
    eid = down(scene)
    scene.conn.commit()
    page = admin_client.get(f"/events/{eid}").text
    assert 'id="causes"' in page and "Possible causes" in page and "Your link or session with AS64496 (UPSTREAM-ONE)" in page
    assert "What to check" in page and page.index('id="causes"') < page.index('id="around"')
    text = admin_client.get(f"/events/{eid}/report.txt").text
    assert "POSSIBLE CAUSES" in text and "Your link or session with AS64496" in text
    pdf = pdfcheck.text(admin_client.get(f"/events/{eid}/evidence.pdf").content)
    assert "Possible causes" in pdf and "Your link or session with AS64496" in pdf


def test_a_rule_that_fails_never_takes_the_page_with_it(scene, admin_client, monkeypatch, caplog):
    def broken(_c):
        raise KeyError("something odd")
    monkeypatch.setitem(causes.RULES, "upstream_down", broken)
    eid = down(scene)
    scene.conn.commit()
    for path in ("", "/report.txt", "/evidence.pdf"):
        assert admin_client.get(f"/events/{eid}{path}").status_code == 200
    assert 'id="causes"' not in admin_client.get(f"/events/{eid}").text
    assert f"couldn't work out possible causes of event {eid}" in caplog.text


def test_names_are_given_once(scene):
    assert causes._once(["AS64496 (ONE) and AS64496 (ONE)", "AS64497 (TWO), AS64496 (ONE)"], set()) == [
        "AS64496 (ONE) and AS64496", "AS64497 (TWO), AS64496"]
