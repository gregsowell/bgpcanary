"""Reading the stored routes (db.state_at, db.updates_between, changes.Stretch): the same rows as the plain way of asking
for them, whatever the history looks like, without going through all of it."""
import random

import pytest

from bgpcanary import changes, db

PREFIXES = ["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"]
PEERS = [(f"rrc{c:02d}", f"203.0.113.{i}", 64500 + i) for c in (0, 1, 11) for i in (1, 2, 10, 20)] + [
    ("rrc01", "2001:db8:ffff::1", 64530), ("rrc21", "203.0.113.1", 64501)]   # (the same address on two collectors)
PATHS = [f"{64510 + a} {64496 + b} 64500" for a in range(4) for b in range(2)]


@pytest.fixture(scope="module")
def conn(tmp_path_factory):
    path = str(tmp_path_factory.mktemp("routes") / "test.db")
    db.init(path)
    c = db.connect(path)
    rnd, rows = random.Random(1719), []
    for _ in range(6000):   # (whole seconds, so that many rows share theirs; the third prefix has only a few peers)
        p = rnd.choice(PREFIXES[:2]) if rnd.random() < .98 else PREFIXES[2]
        peer = rnd.choice(PEERS if p != PREFIXES[2] else PEERS[3:5])
        gone = rnd.random() < .2
        rows.append((rnd.randrange(1000, 5000), rnd.choice(["ris-live", "bgplay", "resync"]), *peer, p,
                     "W" if gone else "A", None if gone else rnd.choice(PATHS)))
    rnd.shuffle(rows)   # (gaps are filled in later: ids aren't in the order of time)
    c.executemany("INSERT INTO updates(ts, source, collector, peer, peer_asn, prefix, kind, path) VALUES(?,?,?,?,?,?,?,?)", rows)
    c.commit()
    yield c
    c.close()


def plain_state(conn, prefix, ts):
    last = {}
    for r in conn.execute("SELECT * FROM updates WHERE prefix=? AND ts<=? ORDER BY ts, id", (prefix, ts)):
        last[(r["collector"], r["peer"])] = r
    return {k: (r["peer_asn"], r["kind"], r["path"], r["ts"]) for k, r in last.items()}


def plain_rows(conn, prefix, a, b):
    return [tuple(r) for r in conn.execute("SELECT ts, collector, peer, peer_asn, kind, path, source FROM updates WHERE prefix=? "
                                           "AND ts>? AND ts<=? ORDER BY ts, id", (prefix, a, b))]


def test_state_at_is_every_peers_latest_row(conn):
    for prefix in [*PREFIXES, "203.0.113.0/24"]:   # (the last one has no rows at all)
        for ts in (0, 999, 1000, 1001, 1500, 2345, 4998, 4999, 9999):
            got = db.state_at(conn, prefix, ts)
            assert [(r["collector"], r["peer"]) for r in got] == sorted({(r["collector"], r["peer"]) for r in got})
            assert {(r["collector"], r["peer"]): (r["peer_asn"], r["kind"], r["path"], r["ts"]) for r in got} \
                == plain_state(conn, prefix, ts), (prefix, ts)


def test_updates_between_are_the_stretchs_rows_in_order(conn):
    for prefix in PREFIXES:
        for a, b in ((0, 9999), (1000, 1000), (1000, 1001), (1500, 1600), (4000, 9999), (3000, 2000)):
            assert [tuple(r) for r in db.updates_between(conn, prefix, a, b)] == plain_rows(conn, prefix, a, b), (prefix, a, b)


def steps(conn, fn):
    """How much work SQLite does for `fn`, in hundreds of its own instructions."""
    n = [0]

    def tick():
        n[0] += 1
    conn.set_progress_handler(tick, 100)
    try:
        fn()
    finally:
        conn.set_progress_handler(None, 0)
    return n[0]


def test_neither_goes_through_the_whole_history(tmp_path):
    """A year of one busy prefix and little of another: the state is stepped through peer by peer, a short stretch is found
    by its time, and a long one of the small prefix by the prefix."""
    path = str(tmp_path / "long.db")
    db.init(path)
    c = db.connect(path)
    busy, small = PREFIXES[:2]
    c.executemany("INSERT INTO updates(ts, source, collector, peer, peer_asn, prefix, kind, path) VALUES(?,?,?,?,?,?,?,?)",
                  [(1000 + i, "ris-live", *PEERS[i % len(PEERS)], small if i % 50 == 0 else busy, "A", PATHS[i % 8]) for i in range(40000)])
    c.commit()
    everything = steps(c, lambda: c.execute("SELECT COUNT(path) FROM updates WHERE +prefix=?", (busy,)).fetchone())
    assert everything > 1000
    assert steps(c, lambda: db.state_at(c, busy, 30000)) < everything / 50
    assert steps(c, lambda: db.updates_between(c, busy, 30000, 30060)) < everything / 50
    said = []
    c.set_trace_callback(said.append)
    assert [tuple(r) for r in db.updates_between(c, small, 1000, 41000)] == plain_rows(c, small, 1000, 41000)
    assert " WHERE prefix=" in said[-2]   # (by time it would be all 40,000 rows, and their paths)
    db.updates_between(c, busy, 30000, 30060)
    assert " WHERE +prefix=" in said[-1]
    c.set_trace_callback(None)
    c.close()


def test_a_stretch_gives_the_changes_only(conn):
    """A path announced again is no change; the rows that only correct the stored state count toward it, and are left out."""
    prefix, a, b = PREFIXES[0], 2000, 3000
    want, state = [], {k: (v[2] if v[1] == "A" else None) for k, v in plain_state(conn, prefix, a).items()}
    for ts, coll, peer, _asn, kind, path, source in plain_rows(conn, prefix, a, b):
        new = path if kind == "A" else None
        if state.get((coll, peer)) != new:
            want.append((ts, coll, peer, state.get((coll, peer)), new, source))
        state[(coll, peer)] = new
    text = lambda p: " ".join(map(str, p)) if p else None   # noqa: E731
    flat = lambda chs: [(c["ts"], c["collector"], c["peer"], text(c["old"]), text(c["new"]), c["source"]) for c in chs]   # noqa: E731
    st = changes.Stretch(conn, prefix, a, b)
    assert flat(st.changes(bookkeeping=True)) == want and any(w[5] == "resync" for w in want)
    assert flat(st.changes()) == [w for w in want if w[5] != "resync"] == flat(changes.path_changes(conn, prefix, a, b))
