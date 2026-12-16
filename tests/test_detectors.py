"""The detectors that judge the routes themselves (Engine._anomaly_counts, _missing_upstreams, _check_new_hops) and
your exchange peers (Engine._detect_peering): what opens, how severe it is, and when it ends.

The scene (no network; a scratch engine on its own database, fed by hand the way RIS Live's reader feeds the live one):
20 RIS peers on rrc90 reach 192.0.2.0/24 (AS64500), 10 through AS64510 behind your upstream AS64496 and 10 through
AS64511 behind your other upstream AS64497. Other RIS peers, on rrc91, bring the news. Your exchange and its members
(PeeringDB's answer) are a row in the database, as Peering.refresh leaves it: nothing is fetched. Buckets are 30 seconds
and the sustain time a minute (the defaults): a route anomaly opens at the end of the bucket it shows up in, and ends
once it has been gone for a minute, dated from the end of the bucket it went in."""
import dataclasses
import json
from types import SimpleNamespace

import pytest

from conftest import CONFIG, P1

T0 = 1_770_000_000 // 3600 * 3600                 # on the hour: on a bucket's edge
ME, U1, U2 = 64500, 64496, 64497                  # you and your upstreams (tests/conftest.py's config)
T1, T2 = 64510, 64511                             # the transits behind them
IX, IXP = "Example-IX", [64501, 64502, 64503, 64504, 64505, 64506]   # your exchange, and your peers there
PRIVATE, STRANGER, OTHER = 64507, 64508, 64509    # a private peer; a neighbour that isn't your upstream; someone else
RIS = [("rrc90", f"198.18.0.{i}") for i in range(1, 21)]
USUAL = {p: [65001, T1, U1, ME] if i < 10 else [65002, T2, U2, ME] for i, p in enumerate(RIS)}
X1, X2, X3, X4 = (("rrc91", f"198.19.0.{i}") for i in range(1, 5))   # RIS peers that bring the news
AT_IX = {a: ("rrc91", f"198.18.1.{a - ME}") for a in IXP}   # each of your peers at the exchange feeds RIS itself
WITH_IX = {**USUAL, **{AT_IX[a]: [a, ME] for a in IXP}}


@pytest.fixture
def make(tmp_path):
    """make(routes, exchange=[your peers there], **config changes): an engine live since T0 with `routes` ({RIS peer:
    path to 192.0.2.0/24}, USUAL unless given), on a fresh database: (cfg, conn, eng, heard)."""
    conns = []

    def make(routes=USUAL, exchange=(), **changes):
        from bgpcanary import config, db, peering
        changes = {"prefixes": [P1], "peers": [], "control_prefixes": [], **changes}
        cfg = dataclasses.replace(config.load(CONFIG), db_path=str(tmp_path / "det.db"), **changes)
        db.init(cfg.db_path)
        conn = db.connect(cfg.db_path)
        conns.append(conn)
        if exchange:
            db.kv_set(conn, peering.KV, {"asn": ME, "fetched": T0,
                                         "ixes": [{"id": 1, "name": IX, "members": [ME, *exchange]}]})
            conn.commit()
        return start(cfg, conn, routes)
    yield make
    for c in conns:
        c.close()


def start(cfg, conn, routes, at=T0):
    """An engine as the service starts one: the routes RIS holds (not news: no "new peer" for them), then live."""
    from bgpcanary.engine import Engine
    eng, heard = Engine(cfg, conn), []
    eng.listeners.append(lambda eid, phase: heard.append((eid, phase)))
    eng.quiet, eng.status["seeding"] = True, True
    for (coll, addr), path in routes.items():
        eng.apply(at, coll, addr, path[0], P1, "A", path, source="bgplay-init")
    eng.quiet, eng.status["seeding"] = False, False
    eng.last_bucket = at
    for m in eng.mons.values():
        m.bucket_min = eng.visible(m.prefix)
    return SimpleNamespace(cfg=cfg, conn=conn, eng=eng, heard=heard)


def hear(s, at, routes, prefix=P1):
    """News from RIS Live at `at`, passed on as its reader does (ripe.RisLive.handle): the buckets close up to then, and
    each RIS peer's route to `prefix` ({RIS peer: path, or None for a withdrawal}) goes in if the engine tracks it."""
    from bgpcanary import paths
    s.eng.tick(at)
    for (coll, addr), path in routes.items():
        if path and s.eng.relevant(prefix, paths.normalize(path)):
            s.eng.apply(at, coll, addr, path[0], prefix, "A", path)
        elif not path and (prefix in s.eng.rib or s.eng.relevant(prefix, None)):
            s.eng.apply(at, coll, addr, None, prefix, "W", None)


def events(s, kind=None):
    return [dict(r) for r in s.conn.execute("SELECT * FROM events WHERE ? IS NULL OR kind=? ORDER BY id", (kind, kind))]


def phases(s, ev):
    """What the engine's listeners (the alerts) heard about this event."""
    return [ph for i, ph in s.heard if i == ev["id"]]


# ------------------------------------------------------------------------------------------------ origin hijack
def test_another_network_originating_your_prefix_is_a_critical_origin_hijack(make):
    s = make()
    hear(s, T0 + 605, {X1: [65003, OTHER], X2: [65004, T2, OTHER]})
    assert events(s) == []                          # (judged at the end of the bucket it came in)
    s.eng.tick(T0 + 630)
    (ev,) = events(s)
    assert (ev["kind"], ev["severity"], ev["prefix"], ev["start_ts"], ev["end_ts"]) == \
        ("origin_hijack", "critical", P1, T0 + 605, None)
    assert ev["title"] == f"{P1} originated by AS{OTHER} (expected AS{ME}) (2 peers)"
    d = json.loads(ev["detail"])
    assert (d["key"], d["peers"], d["example_path"]) == (f"origin_hijack|{P1}|{OTHER}", 2, [65003, OTHER])
    assert phases(s, ev) == ["open"]


def test_an_origin_hijack_that_comes_back_within_the_sustain_time_is_one_event(make):
    s = make()
    hear(s, T0 + 605, {X1: [65003, OTHER]})
    hear(s, T0 + 905, {X1: None})                   # gone for a bucket...
    hear(s, T0 + 935, {X1: [65003, OTHER]})         # ...and back
    s.eng.tick(T0 + 1800)
    (ev,) = events(s)
    assert ev["end_ts"] is None and phases(s, ev) == ["open"]


# Each kind of route anomaly ends the same way: a minute after its last route went, from the end of that bucket.
ANOMALIES = [
    ("origin_hijack", P1, [65003, OTHER]),
    ("more_specific", "192.0.2.0/25", [65003, OTHER]),
    ("covering_prefix", "192.0.2.0/23", [65003, OTHER]),
    ("asn_in_path", "203.0.113.0/24", [65003, U1, ME, OTHER]),
    ("unexpected_prefix", "198.51.100.0/24", [65003, U1, ME]),
    ("unexpected_upstream", P1, [65003, STRANGER, ME]),
]


@pytest.mark.parametrize("kind, prefix, path", ANOMALIES, ids=[a[0] for a in ANOMALIES])
def test_a_route_anomaly_ends_once_its_route_has_been_gone_for_the_sustain_time(make, kind, prefix, path):
    s = make()
    hear(s, T0 + 605, {X1: path}, prefix)
    hear(s, T0 + 905, {X1: None}, prefix)
    s.eng.tick(T0 + 960)
    (ev,) = events(s, kind)
    assert ev["end_ts"] is None                     # gone since the bucket that ended at T0 + 930: not a minute yet
    s.eng.tick(T0 + 990)
    (ev,) = events(s, kind)
    assert (ev["start_ts"], ev["end_ts"]) == (T0 + 605, T0 + 930)
    assert phases(s, ev) == ["open", "close"]


# ------------------------------------------------------------------------------------------------ more-specifics
def test_a_more_specific_from_another_network_is_critical(make):
    s = make()
    hear(s, T0 + 605, {X1: [65003, OTHER]}, "192.0.2.0/25")
    s.eng.tick(T0 + 630)
    (ev,) = events(s)
    assert (ev["kind"], ev["severity"], ev["prefix"]) == ("more_specific", "critical", "192.0.2.0/25")
    assert ev["title"] == f"More-specific 192.0.2.0/25 of {P1} originated by AS{OTHER} (1 peer)"


def test_a_more_specific_from_your_own_network_is_a_warning(make):
    s = make()
    hear(s, T0 + 605, {X1: [65003, T1, U1, ME], X2: [65004, T2, U2, ME]}, "192.0.2.128/25")
    s.eng.tick(T0 + 630)
    (ev,) = events(s)                               # one event for both RIS peers
    assert (ev["kind"], ev["severity"]) == ("more_specific", "warning")
    assert ev["title"] == f"More-specific 192.0.2.128/25 of {P1} originated by AS{ME} (2 peers)"
    assert s.eng.visible(P1) == 20                  # (and it isn't counted as 192.0.2.0/24 being seen)
    assert "note" not in json.loads(ev["detail"])   # (nothing to allow: list it as one of yours)


# A more-specific another network may announce: space you've let a customer with its own AS announce, or a DDoS
# protection service (the allowed more-specifics; how they're written and saved is in test_allowed_more_specifics.py).
ALLOWED = [f"192.0.2.0/25 AS{OTHER}"]


def test_a_more_specific_alert_says_how_to_allow_it(make):
    s = make()
    hear(s, T0 + 605, {X1: [65003, OTHER]}, "192.0.2.0/25")
    s.eng.tick(T0 + 630)
    (ev,) = events(s)
    assert json.loads(ev["detail"])["note"] == (
        f"If AS{OTHER} may announce 192.0.2.0/25 (space you've let a customer with its own AS announce, or a DDoS "
        f"protection service), allow it on this event's page: 192.0.2.0/25 from AS{OTHER} isn't reported again, while "
        f"any other AS announcing it still is.")


def test_a_more_specific_another_network_is_allowed_to_announce_isnt_reported(make):
    s = make(allowed_more_specifics=ALLOWED)
    hear(s, T0 + 605, {X1: [65003, OTHER], X2: [65004, T2, OTHER]}, "192.0.2.0/25")
    s.eng.tick(T0 + 1800)
    assert events(s) == []
    assert len(s.eng.rib["192.0.2.0/25"]) == 2      # (still tracked: its routes are on the BGP data pages)


@pytest.mark.parametrize("prefix, origin", [("192.0.2.0/25", STRANGER), ("192.0.2.0/26", OTHER)],
                         ids=["the same prefix from another AS", "a more-specific of it from that AS"])
def test_only_that_prefix_from_that_as_is_allowed(make, prefix, origin):
    s = make(allowed_more_specifics=ALLOWED)
    hear(s, T0 + 605, {X1: [65003, origin]}, prefix)
    s.eng.tick(T0 + 630)
    (ev,) = events(s)
    assert (ev["kind"], ev["severity"], ev["prefix"]) == ("more_specific", "critical", prefix)


def test_an_allowed_more_specific_matches_however_its_written(make):
    s = make(prefixes=[P1, "2001:db8::/32"], allowed_more_specifics=[f"2001:DB8:0:100::/56 AS{OTHER}"])
    hear(s, T0 + 605, {X1: [65003, OTHER]}, "2001:db8:0:100::/56")
    hear(s, T0 + 605, {X2: [65004, OTHER]}, "2001:db8:0:200::/56")
    s.eng.tick(T0 + 900)
    assert [e["prefix"] for e in events(s, "more_specific")] == ["2001:db8:0:200::/56"]


def test_allowing_an_open_more_specific_closes_it_without_a_resolved_alert(make):
    s = make()
    hear(s, T0 + 605, {X1: [65003, OTHER]}, "192.0.2.0/25")
    s.eng.tick(T0 + 630)
    s.cfg.allowed_more_specifics = ALLOWED          # (saved on a page: read at the next check, no restart)
    s.eng.tick(T0 + 660)
    (ev,) = events(s)
    assert (ev["end_ts"], phases(s, ev)) == (T0 + 660, ["open"])
    s.eng.tick(T0 + 1800)
    assert len(events(s)) == 1                      # (and it doesn't open again)


def test_the_page_that_allows_one_closes_its_events_at_once(make):
    s = make()
    hear(s, T0 + 605, {X1: [65003, OTHER]}, "192.0.2.0/25")
    hear(s, T0 + 605, {X2: [65004, STRANGER]}, "192.0.2.128/25")
    s.eng.tick(T0 + 630)
    # the registry watch's notice about the same pair's route object (registry.py keys it this way)
    key = f"reg|conflict|RADB|192.0.2.0/25|AS{OTHER}"
    eid = s.eng._new_event("registry", "warning", P1, T0 + 640, f"RADB has route 192.0.2.0/25 with origin AS{OTHER}",
                           {"ext_key": key})
    s.eng.anomalies[key] = {"id": eid, "zero_since": None, "sev": "warning"}
    s.cfg.allowed_more_specifics = ALLOWED
    assert s.eng.close_allowed(now=T0 + 650) == 2
    assert [(e["prefix"], e["end_ts"], phases(s, e)) for e in events(s)] == [
        ("192.0.2.0/25", T0 + 650, ["open"]), ("192.0.2.128/25", None, ["open"]), (P1, T0 + 650, ["open"])]


# ------------------------------------------------------------------------------------------------ covering prefixes
def test_a_covering_prefix_from_another_network_is_a_warning(make):
    s = make()
    hear(s, T0 + 605, {X1: [65003, OTHER]}, "192.0.2.0/23")
    s.eng.tick(T0 + 630)
    (ev,) = events(s)
    assert (ev["kind"], ev["severity"], ev["prefix"]) == ("covering_prefix", "warning", "192.0.2.0/23")
    assert ev["title"] == f"192.0.2.0/23 (covering {P1}) announced by AS{OTHER} (1 peer)"


@pytest.mark.parametrize("changes, reported", [
    ({}, ["192.0.2.0/23"]),                         # a default route is shorter than the default minimum (/8)
    ({"covering_min_length": 24}, []),
    ({"covering_ignore": ["192.0.2.0/23"]}, []),
], ids=["defaults", "minimum length 24", "ignore list"])
def test_a_covering_prefix_shorter_than_the_minimum_or_on_the_ignore_list_isnt_reported(make, changes, reported):
    s = make(**changes)
    for prefix in ("0.0.0.0/0", "192.0.2.0/23"):
        hear(s, T0 + 605, {X1: [65003, OTHER]}, prefix)
    s.eng.tick(T0 + 900)
    assert [e["prefix"] for e in events(s)] == reported


def test_covering_prefixes_to_ignore_in_the_config_file_match_however_theyre_written(tmp_path, caplog):
    from bgpcanary import config
    path = tmp_path / "config.toml"
    with open(CONFIG, encoding="utf-8") as f:
        path.write_text(f.read() + '\n[detection]\ncovering_ignore = ["2001:DB8:0::/32", "192.0.2.1/23", "not a prefix"]\n',
                        encoding="utf-8")
    assert config.load(str(path)).covering_ignore == ["2001:db8::/32", "192.0.2.0/23"]   # as RIS writes them
    assert "ignoring invalid covering prefix to ignore in the config file: 'not a prefix'" in caplog.text


# ------------------------------------------------------------------------------------------------ your ASN elsewhere
def test_your_asn_in_the_middle_of_another_networks_path_is_a_warning(make):
    s = make()
    hear(s, T0 + 605, {X1: [65003, U1, ME, OTHER]}, "203.0.113.0/24")
    hear(s, T0 + 605, {X2: [65004, U2, OTHER]}, "198.51.100.0/24")   # someone's route that doesn't pass through you
    s.eng.tick(T0 + 630)
    (ev,) = events(s)
    assert (ev["kind"], ev["severity"], ev["prefix"]) == ("asn_in_path", "warning", "203.0.113.0/24")
    assert ev["title"] == f"AS{ME} appears in the path to 203.0.113.0/24 (origin AS{OTHER}) (1 peer)"
    assert "198.51.100.0/24" not in s.eng.rib      # (not even tracked)


def test_your_asn_originating_a_prefix_you_dont_monitor_is_a_warning(make):
    s = make()
    hear(s, T0 + 605, {X1: [65003, U1, ME]}, "198.51.100.0/24")
    hear(s, T0 + 605, {X1: [65003, U1, ME]}, "192.0.2.0/23")   # your own aggregate: unmonitored, not "covering"
    s.eng.tick(T0 + 630)
    assert [(e["kind"], e["severity"], e["title"]) for e in events(s)] == [
        ("unexpected_prefix", "warning", f"AS{ME} originating unmonitored 198.51.100.0/24 (1 peer)"),
        ("unexpected_prefix", "warning", f"AS{ME} originating unmonitored 192.0.2.0/23 (1 peer)")]


def test_your_announcements_in_address_space_you_hold_arent_reported(make):
    s = make(owned_space=["198.51.100.0/24"])
    for prefix in ("198.51.100.0/24", "198.51.100.0/25"):
        hear(s, T0 + 605, {X1: [65003, U1, ME]}, prefix)
    s.eng.tick(T0 + 900)
    assert events(s) == [] and list(s.eng.rib) == [P1]


def test_more_than_ten_unmonitored_prefixes_are_one_summary_event(make):
    s = make()
    mine = [f"198.51.100.{16 * i}/28" for i in range(11)]
    for prefix in mine:
        hear(s, T0 + 605, {X1: [65003, U1, ME]}, prefix)
    s.eng.tick(T0 + 630)
    (ev,) = events(s)
    assert (ev["kind"], ev["severity"], ev["prefix"]) == ("unexpected_prefix", "warning", P1)
    assert ev["title"] == f"AS{ME} is originating 11 unmonitored prefixes"
    d = json.loads(ev["detail"])
    assert d["key"] == "unexpected_prefix|summary" and d["prefixes"] == sorted(mine)


# ------------------------------------------------------------------------------------------------ upstreams
def test_a_route_through_a_neighbour_that_isnt_one_of_your_upstreams_is_a_warning(make):
    s = make()
    hear(s, T0 + 605, {X1: [65003, STRANGER, ME]})
    s.eng.tick(T0 + 630)
    (ev,) = events(s, "unexpected_upstream")
    assert (ev["severity"], ev["prefix"], ev["start_ts"], ev["end_ts"]) == ("warning", P1, T0 + 605, None)
    assert ev["title"] == f"{P1} seen via unexpected upstream AS{STRANGER} (1 peer)"
    assert json.loads(ev["detail"])["key"] == f"unexpected_upstream|{P1}|{STRANGER}"
    assert events(s, "new_upstream") == []          # (that's for a network with no expected upstreams listed)


@pytest.mark.parametrize("expected", [[U1, U2], []], ids=["upstreams listed", "none listed"])
def test_prepending_alone_changes_no_upstream(make, expected):
    """Your prepends and your upstream's: the same upstream and chain, so nothing unexpected and nothing new."""
    s = make(expected_upstreams=expected)
    hear(s, T0 + 605, {RIS[0]: [65001, T1, U1, U1, U1, ME], RIS[10]: [65002, T2, U2, ME, ME, ME]})
    s.eng.tick(T0 + 1800)
    assert events(s) == []


def test_a_route_of_your_asn_alone_has_no_upstream_to_be_unexpected(make):
    """(The RIS peer is your own router, or an exchange's route server that doesn't add itself to the path.)"""
    s = make()
    hear(s, T0 + 605, {X1: [ME]})
    s.eng.tick(T0 + 1800)
    assert events(s) == [] and s.eng.visible(P1) == 21


def test_with_no_expected_upstreams_listed_a_new_upstream_is_a_warning(make):
    s = make(expected_upstreams=[])
    hear(s, T0 + 605, {X1: [65003, STRANGER, ME]})
    (ev,) = events(s, "new_upstream")               # at once, as a one-time notice: over as soon as it's recorded
    assert (ev["severity"], ev["prefix"], ev["start_ts"], ev["end_ts"]) == ("warning", P1, T0 + 605, T0 + 605)
    assert ev["title"] == f"New upstream AS{STRANGER} seen for {P1}"
    hear(s, T0 + 635, {X2: [65004, STRANGER, ME]})  # another RIS peer through it: not new any more
    s.eng.tick(T0 + 1800)
    assert len(events(s, "new_upstream")) == 1 and events(s, "unexpected_upstream") == []


ONLY_U1 = {p: [65001, T1, U1, ME] for p in RIS}


def test_an_expected_upstream_carrying_none_of_a_prefixs_paths_for_the_sustain_time_is_missing(make):
    s = make(ONLY_U1)
    s.eng.tick(T0 + 60)
    assert events(s) == []                          # (for the sustain time first)
    s.eng.tick(T0 + 90)
    (ev,) = events(s)                               # dated from the end of the first bucket it carried none in
    assert (ev["kind"], ev["severity"], ev["prefix"], ev["start_ts"], ev["end_ts"]) == \
        ("upstream_missing", "warning", P1, T0 + 30, None)
    assert ev["title"] == f"Expected upstream AS{U2} is not carrying {P1}"   # (no count of peers)
    assert json.loads(ev["detail"]) == {"key": f"upstream_missing|{P1}|{U2}", "asn": U2, "peers": 0}


def test_many_peers_moving_from_one_upstream_to_the_other_is_an_upstream_shift(make):
    s = make()
    s.eng.tick(T0 + 1800)
    hear(s, T0 + 1805, {p: [65001, T1, U1, ME] for p in RIS[10:16]})   # 6 of AS64497's 10 move to AS64496
    s.eng.tick(T0 + 1860)
    (ev,) = events(s, "upstream_shift")             # (a quarter of them, two buckets in a row)
    assert ev["title"] == f"{P1}: 6 of 20 RIS peers moved between upstreams (AS{U2} 10→4, AS{U1} 10→16)"
    hear(s, T0 + 2105, {p: USUAL[p] for p in RIS[10:16]})   # and back
    s.eng.tick(T0 + 3600)
    (ev,) = events(s, "upstream_shift")
    assert ev["end_ts"] is not None and ev["title"].endswith("traffic went back to its previous upstreams")


def test_an_upstream_session_reset_thats_over_within_the_sustain_time_isnt_reported(make):
    s = make()
    s.eng.tick(T0 + 1800)
    hear(s, T0 + 1805, {p: [65001, T1, U1, ME] for p in RIS[10:]})   # AS64497's session resets: all through AS64496
    hear(s, T0 + 1850, {p: USUAL[p] for p in RIS[10:]})              # back 45 s later, a bucket's end in between
    s.eng.tick(T0 + 3600)
    assert events(s) == []


def test_a_missing_upstream_ends_once_it_has_carried_the_prefix_for_the_sustain_time(make):
    s = make(ONLY_U1)
    hear(s, T0 + 605, {X1: [65003, U2, ME]})
    s.eng.tick(T0 + 660)
    assert events(s, "upstream_missing")[0]["end_ts"] is None
    s.eng.tick(T0 + 690)
    (ev,) = events(s, "upstream_missing")
    assert (ev["start_ts"], ev["end_ts"]) == (T0 + 30, T0 + 630)
    assert phases(s, ev) == ["open", "close"]


def test_an_outage_isnt_also_reported_as_missing_upstreams_or_lost_exchange_peers(make):
    s = make(WITH_IX, exchange=IXP)
    s.eng.tick(T0 + 600)
    hear(s, T0 + 605, dict.fromkeys(WITH_IX))       # everyone loses the prefix
    s.eng.tick(T0 + 1800)
    assert [e["kind"] for e in events(s)] == ["outage"]


def test_a_missing_upstream_doesnt_end_in_an_outage(make):
    s = make(ONLY_U1)
    s.eng.tick(T0 + 600)
    hear(s, T0 + 605, dict.fromkeys(RIS))           # the prefix gone: it can't be told whether AS64497 is back
    hear(s, T0 + 905, {p: [65001, T1, U1, ME] for p in RIS[:3]})    # a few back, only through AS64496
    hear(s, T0 + 1205, ONLY_U1)                     # all back, still only through AS64496
    s.eng.tick(T0 + 1800)
    (missing,) = events(s, "upstream_missing")      # one event all along, not one per glimpse of the prefix
    assert (missing["start_ts"], missing["end_ts"]) == (T0 + 30, None) and phases(s, missing) == ["open"]
    assert [e["kind"] for e in events(s)] == ["upstream_missing", "outage"]


def test_no_missing_upstream_opens_in_an_outage(make):
    s = make(USUAL)                                 # both upstreams carrying it, then an outage
    s.eng.tick(T0 + 600)
    hear(s, T0 + 605, {p: (path if p in RIS[:3] else None) for p, path in ONLY_U1.items()})   # 3 left, via AS64496
    s.eng.tick(T0 + 1200)
    assert [e["kind"] for e in events(s)] == ["outage"]   # (that it's AS64496 alone left is part of the outage)


def test_an_upstream_losing_all_its_paths_is_an_upstream_down_event_and_not_also_a_missing_upstream(make):
    big = [("rrc90", f"198.18.2.{i}") for i in range(1, 41)]   # 25 RIS peers through AS64496, 15 through AS64497
    s = make({p: [65001, T1, U1, ME] if i < 25 else [65002, T2, U2, ME] for i, p in enumerate(big)})
    s.eng.tick(T0 + 1800)                           # (half an hour of history: how far AS64496 usually reaches)
    hear(s, T0 + 1805, {p: [65002, T2, U2, ME] for p in big[:25]})   # AS64496 carries none of it any more
    s.eng.tick(T0 + 2400)
    (down,) = events(s)                             # (it says more, and opens first)
    assert (down["kind"], down["end_ts"]) == ("upstream_down", None)
    hear(s, T0 + 2405, {p: [65001, T1, U1, ME] for p in big[:25]})   # back
    s.eng.tick(T0 + 3600)
    assert [(e["kind"], e["end_ts"] is not None) for e in events(s)] == [("upstream_down", True)]


def test_the_summary_of_your_asn_in_other_paths_sends_you_to_the_transit_customers_setting(make):
    s = make()
    for i in range(11):
        hear(s, T0 + 605, {X1: [65003, U1, ME, OTHER]}, f"203.0.113.{16 * i}/28")
    for i in range(11):
        hear(s, T0 + 605, {X1: [65003, U1, ME]}, f"198.51.100.{16 * i}/28")
    s.eng.tick(T0 + 630)
    notes = {e["kind"]: json.loads(e["detail"])["note"] for e in events(s)}
    assert "list them as transit customers in Settings > Monitoring" in notes["asn_in_path"]
    assert "a leak or a forged path" in notes["asn_in_path"]
    assert "'Other address space you hold'" in notes["unexpected_prefix"]
    assert notes["unexpected_prefix"].startswith("Examples: 198.51.100.0/28, ") and ", and more. " in notes[
        "unexpected_prefix"]


CUSTOMER, ITS_CUSTOMER = 64512, 64513               # networks you sell transit to (and one of theirs)


def test_routes_to_your_transit_customers_arent_your_asn_in_someone_elses_path(make):
    s = make(customers=[CUSTOMER, ITS_CUSTOMER])
    hear(s, T0 + 605, {X1: [65003, U1, ME, CUSTOMER]}, "203.0.113.0/24")
    hear(s, T0 + 605, {X2: [65004, U2, ME, ME, CUSTOMER, ITS_CUSTOMER]}, "198.51.100.0/24")   # (prepended)
    s.eng.tick(T0 + 1800)
    assert events(s) == [] and list(s.eng.rib) == [P1]   # (not even tracked)


def test_a_customer_passing_you_another_networks_route_is_still_reported(make):
    s = make(customers=[CUSTOMER])
    hear(s, T0 + 605, {X1: [65003, U1, ME, CUSTOMER, OTHER]}, "203.0.113.0/24")   # from its other provider: a leak
    s.eng.tick(T0 + 630)
    (ev,) = events(s)
    assert (ev["kind"], ev["title"]) == (
        "asn_in_path", f"AS{ME} appears in the path to 203.0.113.0/24 (origin AS{OTHER}) (1 peer)")


def test_a_leak_through_a_customer_ends_once_the_route_is_the_customers_own_again(make):
    s = make(customers=[CUSTOMER])
    hear(s, T0 + 605, {X1: [65003, U1, ME, CUSTOMER, OTHER]}, "203.0.113.0/24")
    hear(s, T0 + 905, {X1: [65003, U1, ME, CUSTOMER]}, "203.0.113.0/24")   # (still followed: the prefix is tracked)
    s.eng.tick(T0 + 1800)
    (ev,) = events(s)
    assert (ev["kind"], ev["start_ts"], ev["end_ts"]) == ("asn_in_path", T0 + 605, T0 + 930)


# ------------------------------------------------------------------------------------------------ peers
def test_a_peer_carrying_a_prefix_for_the_first_time_is_a_new_peer(make):
    s = make(exchange=IXP, peers=[PRIVATE])
    hear(s, T0 + 605, {X1: [65003, IXP[0], ME], X2: [65004, PRIVATE, ME]})
    a, b = events(s)                                # at once, as one-time notices
    assert [(e["kind"], e["severity"], e["start_ts"], e["end_ts"]) for e in (a, b)] == \
        [("new_peer", "info", T0 + 605, T0 + 605)] * 2
    assert a["title"] == f"New peer AS{IXP[0]} ({IX}) carries {P1}"
    assert b["title"] == f"New peer AS{PRIVATE} (Private peering) carries {P1}"
    assert json.loads(a["detail"]) == {"asn": IXP[0], "exchange": IX, "path": [65003, IXP[0], ME]}
    s.eng.tick(T0 + 1800)
    assert len(events(s)) == 2                      # a peer isn't an unexpected upstream, nor its path a new chain
    assert phases(s, a) == ["open"]


def test_a_peer_is_new_only_once_even_across_a_restart(make):
    at_start = {**USUAL, X1: [65003, IXP[0], ME]}   # AS64501 carries it from the start: not news
    s = make(at_start, exchange=IXP)
    hear(s, T0 + 605, {X2: [65004, IXP[0], ME], X3: [65005, IXP[1], ME]})
    hear(s, T0 + 635, {X4: [65006, IXP[1], ME]})    # another RIS peer through AS64502: still the same peer
    assert [e["title"] for e in events(s)] == [f"New peer AS{IXP[1]} ({IX}) carries {P1}"]
    again = start(s.cfg, s.conn, at_start, at=T0 + 900)   # a restart: a new engine on the same database
    hear(again, T0 + 905, {X3: [65005, IXP[1], ME]})
    assert len(events(s)) == 1


def test_most_of_your_peers_at_an_exchange_stopping_at_once_is_an_exchange_loss(make):
    s = make(WITH_IX, exchange=IXP)
    s.eng.tick(T0 + 600)                            # ten minutes of all six carrying it
    hear(s, T0 + 605, {AT_IX[a]: [a, T1, U1, ME] for a in IXP[:4]})   # four reach you through your transit instead
    s.eng.tick(T0 + 660)
    assert events(s) == []                          # (for the sustain time first)
    s.eng.tick(T0 + 690)
    (ev,) = events(s)
    assert (ev["kind"], ev["severity"], ev["start_ts"], ev["end_ts"]) == ("exchange_loss", "warning", T0 + 630, None)
    assert ev["title"] == f"{P1}: 4 of 6 {IX} peers stopped carrying it"
    d = json.loads(ev["detail"])
    assert (d["baseline"], d["carrying"], d["lost"], d["nowhere"]) == (6, 2, IXP[:4], [])
    assert f"All 4 still reach you through your transit (AS{U1})" in d["note"]


def test_an_exchange_dropping_out_isnt_also_an_upstream_shift(make):
    """Everyone who reached you through it now comes through your transit: an exchange loss, not a move between
    your upstreams."""
    behind = {("rrc92", f"198.18.3.{i}"): [65010 + i, IXP[i % 6], ME] for i in range(12)}   # their customers
    s = make({**WITH_IX, **behind}, exchange=IXP)
    s.eng.tick(T0 + 900)
    hear(s, T0 + 905, {**{p: [65010 + i, T1, U1, ME] for i, p in enumerate(behind)},
                       **{AT_IX[a]: [a, T1, U1, ME] for a in IXP}})
    s.eng.tick(T0 + 3600)
    assert [e["kind"] for e in events(s)] == ["exchange_loss"]


@pytest.mark.parametrize("dropped, setup", [(2, {"exchange": IXP}), (4, {"peers": IXP})],
                         ids=["two of six at the exchange", "four of six private peers"])
def test_a_few_exchange_peers_or_private_peers_dropping_is_no_exchange_loss(make, dropped, setup):
    s = make(WITH_IX, **setup)
    s.eng.tick(T0 + 600)
    hear(s, T0 + 605, dict.fromkeys(AT_IX[a] for a in IXP[:dropped]))
    s.eng.tick(T0 + 1800)
    assert events(s) == []


def test_an_exchange_loss_ends_once_the_peers_have_been_back_for_fifteen_minutes(make):
    s = make(WITH_IX, exchange=IXP)
    s.eng.tick(T0 + 600)
    hear(s, T0 + 605, {AT_IX[a]: [a, T1, U1, ME] for a in IXP[:4]})
    hear(s, T0 + 1205, {AT_IX[a]: [a, ME] for a in IXP[:4]})
    s.eng.tick(T0 + 2100)
    assert events(s)[0]["end_ts"] is None           # back since the bucket that ended at T0 + 1230
    s.eng.tick(T0 + 2130)
    (ev,) = events(s)
    assert (ev["start_ts"], ev["end_ts"]) == (T0 + 630, T0 + 1230)
    assert ev["title"] == f"{P1}: {IX} peers carrying it fell to 2 of 6"
    assert phases(s, ev) == ["open", "close"]


LEAKER = IXP[4]                                     # AS64505, at the exchange: it usually reaches two RIS peers
CUSTOMERS = {X1: [65003, LEAKER, ME], X2: [65004, LEAKER, ME]}
LEAKED = RIS[:5] + RIS[10:15]                       # 5 from behind each upstream: their transit learns you from it


def leaked(p):
    return USUAL[p][:2] + [LEAKER, ME]


def test_a_peer_carrying_your_prefix_far_beyond_its_usual_reach_is_a_leak(make):
    s = make({**USUAL, **CUSTOMERS}, exchange=IXP)
    s.eng.tick(T0 + 900)                            # (a peer isn't judged in its first ten minutes)
    hear(s, T0 + 905, {p: leaked(p) for p in LEAKED})
    s.eng.tick(T0 + 960)
    assert events(s, "peer_leak") == []             # (for the sustain time first)
    s.eng.tick(T0 + 990)
    (ev,) = events(s, "peer_leak")
    assert (ev["severity"], ev["prefix"], ev["start_ts"], ev["end_ts"]) == ("warning", P1, T0 + 930, None)
    assert ev["title"] == f"{P1}: peer AS{LEAKER} ({IX}) carries it to 12 of 22 RIS peers"
    d = json.loads(ev["detail"])
    assert (d["reach"], d["usual"], d["visible"], d["threshold"]) == (12, 2.0, 22, 10)


def test_a_big_peer_is_learned_before_it_is_judged(make):
    """A peer that reaches 12 RIS peers from the start has many customers of its own: that's its usual reach."""
    s = make({**USUAL, **CUSTOMERS, **{p: leaked(p) for p in LEAKED}}, exchange=IXP)
    s.eng.tick(T0 + 3600)
    assert events(s) == []


def test_the_end_of_a_peer_leak_isnt_an_upstream_shift(make):
    """Its RIS peers all go back to your upstreams at once: that's the leak ending, not a move between upstreams."""
    s = make({**USUAL, **CUSTOMERS}, exchange=IXP)
    s.eng.tick(T0 + 900)
    hear(s, T0 + 905, {p: leaked(p) for p in LEAKED})
    hear(s, T0 + 1505, {p: USUAL[p] for p in LEAKED})
    s.eng.tick(T0 + 3600)
    assert [e["kind"] for e in events(s)] == ["peer_leak"]


def test_a_peer_leak_ends_once_the_peer_is_back_to_its_usual_reach(make):
    s = make({**USUAL, **CUSTOMERS}, exchange=IXP)
    s.eng.tick(T0 + 900)
    hear(s, T0 + 905, {p: leaked(p) for p in LEAKED})
    hear(s, T0 + 1505, {p: USUAL[p] for p in LEAKED})
    s.eng.tick(T0 + 1560)
    assert events(s, "peer_leak")[0]["end_ts"] is None
    s.eng.tick(T0 + 1590)
    (ev,) = events(s, "peer_leak")
    assert (ev["start_ts"], ev["end_ts"]) == (T0 + 930, T0 + 1530)
    assert ev["title"] == f"{P1}: peer AS{LEAKER} back to its usual reach (at most 12 RIS peers during the leak)"
    assert phases(s, ev) == ["open", "close"]
