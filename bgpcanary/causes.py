"""Possible causes of an event: what the evidence on its page points to, in plain words, with the facts behind each and
what to check next. The event page shows them, and so do its text report and its PDF.

Fixed rules, not guesses:
- A cause is named only when bgpcanary saw something that speaks for it, and it says what. "likely" means little else
  fits; the rest are "possible", and there can be several.
- No network is suspected for where it stands on a path. A peer at an exchange that also sells transit to one of your
  upstreams, say, is ordinary routing. A route leak is named only on a peer-leak event, which the engine raises on that
  peer's own history.
- What was looked at and doesn't fit is said too ("ruled out").
- Nothing here changes an event, its severity or its alerts.

The idea of such a panel comes from Kintoyyy's fork of bgpcanary (https://github.com/Kintoyyy/bgpcanary); the rules and
the code are bgpcanary's own."""
import ipaddress
import json
import logging
import re
import time

from . import changes, db, maintenance, paths, routeviews
from .engine import _span

log = logging.getLogger("bgpcanary.causes")
LIKELY, POSSIBLE = "likely", "possible"
FELL, HELD = 0.3, 0.7      # an upstream at most this share of what it carried before: it fell; at least this: it held
TOGETHER = 120             # upstreams that fell within this many seconds of each other fell together
LINK_FIRST = 300           # pings lost at most this long before the routes moved: the link broke, then BGP noticed
REPEAT_DAYS = 30
ROUTE_KINDS = ("outage", "blip", "upstream_down", "upstream_missing", "upstream_shift", "transit_lost", "exchange_loss")


def _when(ts):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))


def _cap(s):
    return s[:1].upper() + s[1:]


def _list(xs):
    """'a', 'a and b', 'a, b and c'."""
    xs = list(xs)
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1] if xs else ""


def _once(texts, seen):
    """The texts with each network's name given the first time only: 'AS64501 (EXAMPLE-NET)', then 'AS64501'."""
    def short(m):
        if m.group(1) in seen:
            return m.group(1)
        seen.add(m.group(1))
        return m.group(0)
    return [re.sub(r"(AS\d+) \([^()]*\)", short, t) for t in texts]


class _Case:
    """One event with what its page has on it (`d`: evidence.collect's answer), and the causes found so far."""

    def __init__(self, conn, cfg, ev, d, now):
        self.conn, self.cfg, self.ev, self.d, self.now = conn, cfg, ev, d, now
        self.det = json.loads(ev["detail"] or "{}")
        self.prefix = ev["prefix"] or d["prefix"]
        self.start, self.end = ev["start_ts"], ev["end_ts"]
        self.causes, self.ruled, self._names = [], [], dict(d.get("names") or {})
        ms = (d["mix"] or {}).get("moments") or []
        self.before, self.worst, self.after = ms if len(ms) == 3 else (None, None, None)
        self.seen = self.before["visible"] if self.before else 0
        self.floor = max(3, int(self.seen * 0.02))   # fewer RIS peers than this say nothing: a few always differ
        self._tree = self._earlier = None

    def add(self, key, level, title, facts=(), check=()):
        self.causes.append({"key": key, "level": level, "title": title, "facts": [f for f in facts if f],
                            "check": [x for x in check if x]})

    def nm(self, *asns, most=4):
        """'AS64501 (EXAMPLE-NET)'; several as a list."""
        asns = [a for a in asns if a]
        want = [a for a in asns if a not in self._names]
        if want:
            self._names.update({a: "" for a in want})
            self._names.update({r["asn"]: r["name"] or "" for r in self.conn.execute(
                f"SELECT asn, name FROM asn_names WHERE asn IN ({','.join('?' * len(want))})", want)})
        first = lambda a: (self._names[a] or "").split(" ")[0]   # noqa: E731
        out = [f"AS{a}" + (f" ({first(a)})" if first(a) and first(a).upper() != f"AS{a}" else "") for a in asns]
        return _list(out if len(out) <= most else out[:most - 1] + [f"{len(out) - most + 1} more"])

    # ---------------------------------------------------------------- what the routes did
    def carriers(self):
        """The neighbours that carried a fair share of the prefix before the event, the biggest first."""
        m = self.before["mix"] if self.before else {}
        return [u for u in sorted(m, key=lambda u: -m[u]) if m[u] >= max(self.floor, 0.05 * self.seen)]

    def share(self, u):
        return self.worst["mix"].get(u, 0) / self.before["mix"][u]

    def fell(self):
        return [u for u in self.carriers() if self.share(u) <= FELL]

    def fell_at(self, u):
        """When neighbour `u` had fallen to half of what it carried (the end of that bucket), within two hours of the
        event's start; None when it didn't."""
        half = self.before["mix"].get(u, 0) / 2
        rows = self.conn.execute("SELECT ts, upstreams FROM buckets WHERE prefix=? AND ts>? AND ts<=? ORDER BY ts",
                                 (self.prefix, self.before["ts"], min(self.worst["ts"], self.start + 7200)))
        for r in db.fill_mix(self.conn, rows, self.prefix):
            if json.loads(r["upstreams"] or "{}").get(str(u), 0) <= half:
                return r["ts"] + self.cfg.bucket_seconds
        return None

    @property
    def tree(self):
        """The RIS peers by way in, before the event and at the worst: {(neighbour,): n, (neighbour, the network behind
        it): n, (neighbour, the network behind it, the one behind that): n}."""
        if self._tree is None:
            self._tree = []
            for m in (self.before, self.worst):
                rows = db.fill_mix(self.conn, self.conn.execute("SELECT ts, chains FROM buckets WHERE prefix=? AND ts=?",
                                                                (self.prefix, m["ts"])), self.prefix)
                t = {}
                for c, n in json.loads((rows[0]["chains"] if rows else None) or "{}").items():
                    h = paths.hops(c)[::-1]
                    for i in range(1, len(h) + 1):
                        t[tuple(h[:i])] = t.get(tuple(h[:i]), 0) + n
                self._tree.append(t)
        return self._tree

    def beyond(self, way, at=0):
        """The networks right behind the last one of `way`, as ways, before the event (`at` 1: at the worst moment): the
        biggest first."""
        t = self.tree[at]
        return sorted((k for k in t if len(k) == len(way) + 1 and k[:-1] == way), key=lambda k: -t[k])

    def alive(self, way):
        """Whether the last network of `way` still carried you at the worst moment: to a fair share of the RIS peers, to
        (nearly) all of those behind some network, or through a network that didn't carry you before. A handful left
        over here and there isn't a sign of life: some RIS peers keep a withdrawn route for hours."""
        was, now = self.tree
        kept = lambda k: was.get(k, 0) >= 3 and now.get(k, 0) >= HELD * was[k]   # noqa: E731
        return (kept(way) or now.get(way, 0) >= 0.1 * self.seen or any(kept(k) for k in self.beyond(way))
                or any(now[k] >= 3 and now[k] >= 2 * was.get(k, 0) for k in self.beyond(way, 1)))

    def breaks(self, way):
        """Where the RIS peers lost behind `way` went missing: [(the way in as far as it still worked, [the networks
        behind its end that stopped], RIS peers lost there)], the biggest first. Followed outwards from you, so it's the
        nearest place where something stopped, not every network behind it."""
        was, now = self.tree
        gone, out = [], []
        for k in self.beyond(way):
            lost = was[k] - now.get(k, 0)
            if lost < self.floor:
                continue
            if now.get(k, 0) <= FELL * was[k] and not self.alive(k):
                gone.append(k)
            else:
                out += self.breaks(k)
        if gone:
            out.append((way, [k[-1] for k in gone], sum(was[k] - now.get(k, 0) for k in gone)))
        return sorted(out, key=lambda x: -x[2])

    def wave(self, u=None):
        """For a short event. Withdrawals, and the routes that come back, take a while to go round, so its worst moment
        shows only part of it. The RIS peers that lost the prefix at any time in it (with `u`: that left that neighbour)
        and what they had in common: (the way in they came by, how many, how many others there are, how many of those
        did the same); None when they came by different ways."""
        st = changes.Stretch(self.conn, self.prefix, self.start - 90, (self.end or self.now) + 90)
        hops = lambda path: tuple(paths.hops(paths.chain(paths.parse_str(path or ""), 3))[::-1])   # noqa: E731
        ways = {(r["collector"], r["peer"]): hops(r["path"]) for r in st.state if r["kind"] == "A"}
        ways = {k: w for k, w in ways.items() if w and u in (None, w[0])}
        lost = {k for k in ((r["collector"], r["peer"]) for r in st.rows
                            if r["kind"] == "W" or u and hops(r["path"])[:1] not in ((), (u,))) if k in ways}
        if len(lost) < self.floor:
            return None
        way = ()
        while True:
            by = {}
            for k in lost:
                w = ways[k][:len(way) + 1]
                if len(w) == len(way) + 1 and w[:-1] == way:
                    by[w] = by.get(w, 0) + 1
            top = max(by, key=lambda w: by[w], default=None)
            if top is None or by[top] < 0.9 * len(lost):
                break
            way = top
        off = [k for k, w in ways.items() if w[:len(way)] != way]
        return (way, len(lost), len(off), len(lost & set(off))) if way else None

    def short_break(self, more, u=None):
        """No network stopped altogether, but it was short: a break on one way in fits. False when it doesn't."""
        w = self.wave(u) if (self.end or self.now) - self.start <= 900 else None
        if not w or w[3] > 0.3 * w[2]:
            return False
        way, n, others, hit = w
        line, first = " ← ".join(self.nm(a) for a in way), self.nm(way[0])
        did = f"left {self.nm(u)}" if u else "lost the prefix"
        ask = (f"Ask {first} whether its session with {self.nm(way[1])} reset at {_when(self.start)}." if len(way) > 1 else
               f"Ask {first} what happened at {_when(self.start)}.")
        if others >= 3 and len(way) > 1:   # there are other ways to tell it from
            self.add("short-break", POSSIBLE, f"A short break on one way in: {line}",
                     [(f"All {n} RIS peers that {did} at some time came in that way" if not hit else
                       f"{n - hit} of the {n} RIS peers that {did} at some time came in that way")
                      + f", and {others - hit} of the {others} on other ways {'stayed' if u else 'kept it'}.",
                      "It was too short to tell at which of these networks: a session that resets or a router that restarts looks like this."]
                     + list(more), [ask])
        else:
            self.add("short-break", POSSIBLE, f"A short break on the way almost everyone {f'behind {self.nm(u)} ' if u else ''}takes to you: {line}",
                     [f"{n} RIS peers {did} at some time. As nearly all of them come in that way, it can't be told from outside where on "
                      f"it the break was: at your own link, or further on."] + list(more),
                     [f"On your router: has the session with {first} been up since before {_when(self.start)}? Then it was further on.", ask])
        return True

    def common(self, way):
        """`way`, followed outwards for as long as one network accounts for nearly all it lost."""
        was, now = self.tree
        lost = was.get(way, 0) - now.get(way, 0)
        while True:
            top = max(self.beyond(way), key=lambda k: was[k] - now.get(k, 0), default=None)
            if top is None or was[top] - now.get(top, 0) < 0.9 * lost:
                return way
            way = top

    def elsewhere(self, asn, way):
        """The network `asn` reaches you through at the worst moment, off `way`: (that network, RIS peers), or None."""
        by = {}
        for k, n in self.tree[1].items():
            if k[-1] == asn and k[:len(way)] != way:
                by[k[-2] if len(k) > 1 else asn] = by.get(k[-2] if len(k) > 1 else asn, 0) + n
        x = max(by, key=lambda x: by[x], default=None)
        return (x, by[x]) if x is not None and by[x] >= self.floor else None

    def broke_at(self, way, gone, lost, level, extra=()):
        """The cause for one of breaks()'s places: the last network of `way` still carried you, those in `gone`, behind
        it, stopped."""
        X, G, one = self.nm(way[-1]), self.nm(*gone), len(gone) == 1
        where = f"{X}, behind {self.nm(way[-2])}," if len(way) > 1 else X
        went = {}
        for g in gone:
            e = self.elsewhere(g, way)
            if e:
                went.setdefault(e[0], []).append(g)
        moved = sum(len(v) for v in went.values()) == len(gone)
        facts = [f"{where} still carried you to others, but no longer through {G}: {lost} RIS peers came in that way."]
        if went:
            facts.append("; ".join(f"{self.nm(*gs)} {'reaches' if len(gs) == 1 else 'reach'} you through {self.nm(x)} instead"
                                   if x not in gs else f"{self.nm(*gs)} {'reaches' if len(gs) == 1 else 'reach'} you directly instead"
                                   for x, gs in went.items()) + ".")
        ask = f"whether its session{'' if one else 's'} with {G} went down at {_when(self.start)}"
        if moved:
            title = (f"{G} left {X} for another way to you: {'its session' if one else 'their sessions'} with {X} went down, or "
                     f"{'it prefers' if one else 'they prefer'} the other way now")
        else:
            title = f"{X} lost {G}, or {G} stopped taking {self.prefix} from it"
        self.add("behind-upstream" if len(way) == 1 else "further-on", level, title, facts + list(extra),
                 [f"Ask {X} {ask}." if len(way) == 1 else f"Ask {self.nm(way[0])} to find out from {X} {ask}."])

    def _bucket(self, prefix, ts, cols):
        r = self.conn.execute(f"SELECT ts, {cols} FROM buckets WHERE prefix=? AND ts<=? AND ts>? ORDER BY ts DESC LIMIT 1",
                              (prefix, ts, ts - 600)).fetchone()
        return db.fill_mix(self.conn, [r], prefix)[0] if r else None

    def others(self, u=None):
        """How your other prefixes fared by the worst moment: (how many lost at least half of their RIS peers too, how
        many there are to compare with). `u`: only the ones that neighbour carried, and what became of them there."""
        hit = n = 0
        for p in self.cfg.prefixes:
            if p == self.prefix or not self.before:
                continue
            a, b = (self._bucket(p, m["ts"], "visible, upstreams") for m in (self.before, self.worst))
            if not a or not b:
                continue
            x, y = ((a["visible"], b["visible"]) if u is None else
                    (json.loads(r["upstreams"] or "{}").get(str(u), 0) for r in (a, b)))
            if x >= 5:
                n, hit = n + 1, hit + (y <= x / 2)
        return hit, n

    def back_as_before(self):
        """Whether the routes went back to the ways in they had before."""
        if not (self.end and self.after and self.before):
            return False
        a, b = self.after["mix"], self.before["mix"]
        return sum(abs(a.get(u, 0) - b.get(u, 0)) for u in set(a) | set(b)) <= max(2 * self.floor, 0.1 * self.seen)

    # ---------------------------------------------------------------- facts several causes share
    def lasting(self, says=True):
        """How long it took and, with `says`, what its end tells."""
        if not self.end:
            return f"It has been going on for {_span(self.now - self.start)}."
        took = f"It was over after {_span(self.end - self.start)}"
        if not self.back_as_before():
            if self.ev["kind"] == "upstream_shift":   # (it ends once no more routes move, whether or not they went back)
                return f"It settled after {_span(self.end - self.start)}" + (", and the routes stayed where they had moved to." if self.after else ".")
            return took + "."
        return took + ", and the routes came back the way they were" + (
            ": a session or a link does that, a new filter doesn't." if says else ".")

    def broke_first(self):
        """Pings that were already lost just before the routes moved."""
        lost = [r for r in self.d["around"].get("odd") or [] if r["odd"] == "loss" and -LINK_FIRST <= r["ts"] - self.start <= 0]
        if not lost:
            return None
        ago = self.start - min(r["ts"] for r in lost)
        return (f"RIPE Atlas pings to {_list(sorted({r['target'] for r in lost})[:3])} were already lost "
                f"{'just' if ago < 45 else _span(ago)} before the routes moved: the link broke first, and BGP followed once "
                f"its session timed out.")

    @property
    def earlier(self):
        """Events of this kind, about the same networks where it names any, in the 30 days before."""
        if self._earlier is None:
            key, seen = self.det.get("key"), {}
            for r in self.conn.execute("SELECT start_ts, end_ts, detail FROM events WHERE kind=? AND prefix IS ? AND id!=? "
                                       "AND start_ts>=? AND start_ts<? ORDER BY start_ts",
                                       (self.ev["kind"], self.ev["prefix"], self.ev["id"], self.start - REPEAT_DAYS * 86400,
                                        self.start - 60)):
                if not key or json.loads(r["detail"] or "{}").get("key") == key:
                    seen[round(r["start_ts"])] = r   # (one an old release stored twice counts once)
            self._earlier = list(seen.values())
        return self._earlier

    def repeats(self):
        n, what = len(self.earlier), {"outage": "outage", "blip": "short dip", "upstream_shift": "upstream shift"}.get(self.ev["kind"])
        if not n:
            return None
        spans = [_span(r["end_ts"] - r["start_ts"]) for r in self.earlier if r["end_ts"]][-4:]
        more = f"one more{f' {what}' if what else ' like it'}" if n == 1 else f"{n} more{f' {what}s' if what else ' like it'}"
        return (f"There {'was' if n == 1 else 'were'} {more} in the {REPEAT_DAYS} days before"
                + (f" ({'the last ones ' if n > len(spans) else ''}for {_list(spans)})" if spans else "") + ".")

    def together(self):
        """A line for "check next" when the same networks keep doing this."""
        n = len(self.earlier)
        return f"Mention the other {n} as well: together they point to a link that isn't stable." if n >= 2 and self.det.get("key") else ""

    def near(self, kinds, before, after):
        """Other events of `kinds` that began from `before` seconds before this one to `after` seconds after it."""
        return [r for r in self.d["related"] + self.d.get("already_open", [])
                if r["kind"] in kinds and -before <= r["start_ts"] - self.start <= after]

    # ---------------------------------------------------------------- causes any route event can have
    def ripe_data(self):
        """RIPE's data at fault rather than your network. True when that settles it."""
        cf = self.det.get("confirm") or {}
        low, base = self.ev["min_visible"], self.ev["baseline"]
        if self.ev["kind"] in ("outage", "blip") and low is not None and base and low <= base / 2 and self.end:
            # (gaps are filled from RIPE's archive afterwards: what it recorded can differ from what it streamed)
            kept = self.conn.execute("SELECT MIN(min_visible) FROM buckets WHERE prefix=? AND ts>? AND ts<=?",
                                     (self.prefix, self.start - self.cfg.bucket_seconds, self.end)).fetchone()[0]
            if kept is not None and kept >= 0.9 * base:
                self.add("ripe-data", LIKELY, "RIPE's live data, not your network",
                         [f"The live feed had the prefix down to {low} of {round(base)} RIS peers.",
                          f"RIPE's own archive, filled in afterwards, has it at {kept} or more all through."],
                         ["Nothing to fix on your side."])
                return True
        if cf.get("verdict") == "contradicted":
            lost = [c for c in cf.get("controls") or [] if c.get("down")]
            self.add("ripe-data", LIKELY, "A problem with RIPE's data, not with your network",
                     [_cap(cf["why"]) + ".",
                      f"RIS lost sight of {len(lost)} of the {len(cf['controls'])} control prefixes too: other networks' "
                      f"routes, watched to tell the two apart." if lost else ""],
                     ["Nothing to fix on your side: it clears once RIS sees the prefix again."])
            return True
        for r in self.conn.execute("SELECT id, title, detail FROM events WHERE kind='outage' AND prefix=? AND id!=? AND start_ts<=? "
                                   "AND COALESCE(end_ts, ?)>=?", (self.prefix, self.ev["id"], self.start + 120, self.now, self.start)):
            if (json.loads(r["detail"] or "{}").get("confirm") or {}).get("verdict") == "contradicted":
                self.add("ripe-data", POSSIBLE, "A problem with RIPE's data, not with your network",
                         [f"RIS had lost part of its data at the time (event {r['id']}: {r['title']})."],
                         ["That event says when it was over."])
                return False
        if cf.get("verdict") == "confirmed":
            self.ruled.append(f"RIPE's data: {cf['why']}")
        elif self.det.get("health"):
            self.add("ripe-data", POSSIBLE, "A problem with RIPE's data rather than your network",
                     ["RIPE's data looked unreliable when this began: " + "; ".join(self.det["health"]) + "."],
                     ["The data sources panel on the Settings page says how they look now."])
        return False

    def planned(self):
        w = maintenance.covering(self.conn, self.start)
        if w:
            # (who and why aren't among the facts: those go into the reports, and a report goes to a provider)
            self.add("planned", LIKELY, "Your own planned work", [f"Maintenance was on from {_when(w['since'])} to {_when(w['until'])}."],
                     [f"{w.get('by') or 'Somebody'} started it{f' ({note})' if (note := w.get('note')) else ''}. If this isn't "
                      f"what the work should have done, look on below."])

    def registry(self):
        """An RPKI-invalid route, or a change in the routing registry just before."""
        bad = self.conn.execute("SELECT id, title, start_ts FROM events WHERE kind='registry' AND severity='critical' AND "
                                "prefix=? AND start_ts<=? AND COALESCE(end_ts, ?)>=? ORDER BY start_ts DESC LIMIT 1",
                                (self.prefix, self.start + 3600, self.now, self.start)).fetchone()
        if bad:
            self.add("rpki", LIKELY, "The route is RPKI-invalid, so networks that check RPKI drop it",
                     [f"{_cap(bad['title'])} (event {bad['id']}, since {_when(bad['start_ts'])})."],
                     ["Correct the ROA at your regional registry. Networks pick a new one up within hours."])
            return
        rows = self.conn.execute("SELECT id, title, start_ts FROM events WHERE kind IN ('irr_change', 'asset_change', "
                                 "'registry') AND start_ts BETWEEN ? AND ? ORDER BY start_ts",
                                 (self.start - 86400, self.start + 600)).fetchall()
        if rows:
            self.add("registry", POSSIBLE, "A change in the routing registry",
                     [f"{_cap(r['title'])} ({_when(r['start_ts'])}, event {r['id']})." for r in rows[:4]]
                     + ["Providers build their filters from these records, many of them once a day."],
                     ["The Registry page shows what your upstreams' filters would make of the prefix now."])
        elif not self.ev["historical"] and db.kv_get(self.conn, "registry_snapshot"):
            self.ruled.append("RPKI and the routing registry: no problem was open, and nothing had changed in the day before")

    def prepended(self):
        """How often your ASN is on the path through each neighbour, in Route Views' raw output (RIPE's stored paths
        have repeats taken out), before the event and in the first look after it began. A change is somebody's setting,
        not a fault. True when there was one."""
        runs, found = self.d["rv_runs"], False
        old = next((r for r in reversed(runs) if r["ts"] < self.start), None)
        new = next((r for r in runs if r["ts"] >= self.start), None)
        if not old or not new:
            return False
        times = []
        for run in (old, new):
            by = {}
            for snap in run["snaps"]:
                for line in (snap["raw"] or "").splitlines() if snap["prefix"] == self.prefix else ():
                    m = routeviews.PATH_RE.match(line)
                    hops = m.group(1).split() if m else []
                    n = 0
                    while n < len(hops) and hops[-1 - n] == str(self.cfg.asn):
                        n += 1
                    if n and n < len(hops) and hops[-1 - n].isdigit():
                        by.setdefault(int(hops[-1 - n]), []).append(n)
            times.append({u: max(set(v), key=v.count) for u, v in by.items() if len(v) >= 2})
        for u in sorted(set(times[0]) & set(times[1])):
            a, b = times[0][u], times[1][u]
            if a != b:
                found = True
                self.add("prepend", LIKELY, f"The announcement through {self.nm(u)} was changed",
                         [f"AS{self.cfg.asn} is on the paths through it {b} time{'' if b == 1 else 's'} in a row, {a} before "
                          f"(Route Views). {'A longer path makes the internet prefer your other ways in' if b > a else 'A shorter path draws traffic to it'}."],
                         [f"Did somebody change prepending on your router, or a community that makes {self.nm(u)} do it?"])
        return found

    def upstream_lost(self, u):
        """Neighbour `u` lost most of what it carried: the link with you, itself, or a network behind it? False when it
        still carried you and no network behind it had stopped."""
        U, p, n0, n1 = self.nm(u), self.prefix, self.before["mix"].get(u, 0), self.worst["mix"].get(u, 0)
        session = [f"On your router: how long has the session with {U} been up, and what does the log say at {_when(self.start)}?"]
        ask = f"Ask {U} what happened at {_when(self.start)}, and whether it was planned."
        again = self.together() if self.det.get("upstream") == u else ""
        if n0 < 3:
            self.add("not-carried", POSSIBLE, f"Your session with {U} was down already, or {U} doesn't pass {p} on",
                     [f"It carried {p} to {n0 or 'none'} of the RIS peers half an hour before either.", self.lasting(False)],
                     session + [f"If the session is up: does {U} accept {p}?"])
            return True
        # (an upstream-down event about it knows more: what RIPEstat showed of the upstream's own network then)
        det = self.det if self.det.get("upstream") == u else {}
        for r in self.near(("upstream_down",), 900, 900) if not det else ():
            x = self.detail(r["id"])
            det = x if x.get("upstream") == u else det
        own, via = det.get("own_network"), [t for t, _k in det.get("carried_on_by") or []]
        facts = [f"{U} carried {p} to {n0} RIS peers before, and to {n1} at the worst."]
        more = [self.broke_first(), self.lasting(), self.repeats()]
        hit, n = self.others(u)
        fronts = [k for k in self.beyond((u,)) if self.tree[0][k] >= self.floor]
        if n and not hit:
            self.ruled.append(f"Your session with {U}: it kept carrying your {'other prefix' if n == 1 else f'{n} other prefixes'}")
            self.add("this-prefix", LIKELY, f"Only {p}: it's no longer announced to {U}, or {U} filters it",
                     facts + [f"{U} kept carrying your {'other prefix' if n == 1 else f'{n} other prefixes'}."] + more[1:],
                     [f"Does your router still announce {p} to {U}? If it does, ask {U} whether it accepts it."])
        elif own and own["seen"] < 0.2 * max(own["yours"], 1):
            self.add("upstream", LIKELY, f"{U} itself lost its connections to the rest of the internet",
                     facts + [f"Its own prefix {own['prefix']} was down to {own['seen']} RIS peers as well (RIPEstat)."] + more, [ask, again])
        elif own and own["through"] and own["through"][0][0] not in via:
            t2 = own["through"][0][0]
            shut = t2 in (det.get("filtered_transits") or [])
            self.add("upstream-provider", LIKELY, f"{U} lost the provider that carried you on",
                     facts + [f"Its own network stayed reachable, but through {self.nm(t2)} now"
                              + (", which doesn't carry your prefix from it" if shut else "") + " (RIPEstat)."] + more,
                     [ask, f"Ask {U} to get {self.nm(t2)} to accept {p}, so you're carried the next time as well." if shut else "", again])
        elif self.alive((u,)):   # it still carries you to others, so the session with you is up
            self.ruled.append(f"Your own session with {U}: it still carried you to {n1} RIS peers")
            return self.broken((u,), n0 - n1, more)
        elif own or len(fronts) >= 2:
            self.add("session", LIKELY, f"Your link or session with {U}" + ("" if own else f", or {U} itself"),
                     facts + [f"Its own network looked normal, through the same provider as before ({self.nm(own['through'][0][0])}, RIPEstat)."
                              if own and own["through"] else "Its own network was still reachable (RIPEstat)." if own else
                              f"All {len(fronts)} networks that carried you on from it ({self.nm(*(k[-1] for k in fronts))}) stopped, so "
                              f"it isn't one of them."] + more, session + [ask, again])
        else:
            self.add("session", POSSIBLE, f"Your link or session with {U}", facts + more, session + [again])
            if fronts:
                T = self.nm(fronts[0][-1])
                self.add("behind-upstream", POSSIBLE, f"{U} lost {T}, its way on to the rest of the internet",
                         [f"{T} was the only network that carried you on from {U} (to {self.tree[0][fronts[0]]} RIS peers), so the two "
                          f"look the same from outside."], [ask])
        return True

    def broken(self, way, lost, more):
        """Names the places behind `way` where a fair share of the `lost` RIS peers went missing. False when there are none."""
        found = [x for x in self.breaks(way) if x[2] >= 0.3 * lost][:2]
        for at, gone, n in found:
            self.broke_at(at, gone, n, LIKELY if n >= 0.6 * lost else POSSIBLE, more)
        return bool(found)

    def less_preferred(self, u, to=None):
        """Neighbour `u` lost RIS peers over a way that stayed up: other ways won."""
        way, (was, now) = self.common((u,)), self.tree
        line = " ← ".join(self.nm(a) for a in way)
        lost, n = was.get((u,), 0) - now.get((u,), 0), was.get(way, 0) - now.get(way, 0)
        self.add("less-preferred", POSSIBLE, f"The way in through {line} became less attractive: a longer path, or a preference changed",
                 [f"{n if n < lost else 'All'} of the {lost} RIS peers that {self.nm(u)} lost had come in that way. It still carries {now.get(way, 0)}, so it's up, "
                  f"but others now take another way{f', mostly through {self.nm(to)}' if to else ''}.", self.lasting(False) if self.end else ""],
                 [f"Did somebody change prepending, communities or local preference then: on your router, or at {self.nm(u)}?"])

    def further_out(self, lost):
        self.add("further-out", POSSIBLE, "Trouble further out on the internet, not at one of your upstreams",
                 [f"{lost} of {self.seen} RIS peers were affected, spread over networks that each lost only a few.", self.lasting(False)],
                 ["The path tree below shows which branches went."])

    def detail(self, eid):
        r = self.conn.execute("SELECT detail FROM events WHERE id=?", (eid,)).fetchone()
        return json.loads((r["detail"] if r else None) or "{}")


# -------------------------------------------------------------------- one rule set per kind of event
def _outage(c):
    if c.ripe_data():
        return
    c.planned()
    c.registry()
    if not c.before or not c.carriers():
        return
    p, fell, held = c.prefix, c.fell(), [u for u in c.carriers() if c.alive((u,))]
    lost = c.before["visible"] - c.worst["visible"]
    low = c.ev["min_visible"]   # (a dip can come and go between two of the stored moments: the event knows how deep it was)
    dip = max(lost, c.before["visible"] - low if low is not None else 0)
    more = [c.broke_first(), c.lasting(False), c.repeats()]
    if fell and not held:   # every way in went
        times = [c.fell_at(u) for u in fell]
        at_once = all(times) and max(times) - min(times) <= TOGETHER
        hit, n = c.others()
        counts = ", ".join(f"{c.nm(u)} {c.before['mix'][u]} → {c.worst['mix'].get(u, 0)}" for u in fell[:4])
        facts = [f"{'Every way in' if len(fell) > 1 else 'The only way in'} went: {counts} RIS peers"
                 + (", all within two minutes." if at_once and len(fell) > 1 else "."),
                 f"Your other prefix {'went too' if hit else 'was not affected'}." if n == 1 else
                 f"{f'All {n} of your' if hit == n else f'{hit} of your {n}'} other prefixes went too." if hit else
                 f"Your {n} other prefixes were not affected." if n else "",
                 c.broke_first(), c.lasting(), c.repeats()]
        router = ["Was the router that announces it up, and its BGP sessions? How long they've been up now says so."]
        if n and not hit:
            c.add("this-prefix", LIKELY, f"The announcement of {p} itself: withdrawn, filtered, or no longer originated", facts,
                  [f"Does your router still have {p} in its table, and announce it to each upstream?"])
        elif len(fell) > 1:
            c.add("your-side", LIKELY if at_once else POSSIBLE,
                  "Something your upstreams have in common on your side: the router that announces the prefix, its power, or "
                  "the announcement", facts, router + [f"Does it still announce {p} to each upstream?"])
        else:
            c.add("only-way-in", LIKELY, f"Your link or session with {c.nm(fell[0])}, the only way in at the time, or "
                  f"{c.nm(fell[0])} itself", facts, router + [f"Ask {c.nm(fell[0])} what happened at {_when(c.start)}."])
        return
    if fell:
        found = [c.upstream_lost(u) for u in fell[:2]]
        rest = [u for u in held if u not in fell]
        if rest:
            c.ruled.append(f"Your router as a whole: {c.nm(*rest)} kept carrying {p}")
    else:   # no upstream lost it altogether: where behind them did it stop?
        found = [c.broken((), lost, [c.broke_first(), c.lasting(), c.repeats()])]
        if held:
            c.ruled.append(f"Your session{'s' if len(held) > 1 else ''} with {c.nm(*held)}: {'they' if len(held) > 1 else 'it'} kept carrying {p}")
    if not any(found) and dip >= c.floor and not c.short_break(more):
        c.further_out(dip)


def _upstream_down(c):
    c.ripe_data()
    c.planned()
    c.registry()
    u = c.det.get("upstream")
    if u and c.before:
        if not c.upstream_lost(u) and not c.short_break([c.lasting(False), c.repeats()], u):
            c.less_preferred(u)
        c.prepended()


def _upstream_missing(c):
    c.ripe_data()
    c.planned()
    out = c.near(("outage",), 86400 * 30, 120)
    out = [r for r in out if r["prefix"] == c.prefix and (r["end_ts"] or c.now) >= c.start]
    if out:
        c.add("outage", LIKELY, "Part of the outage at the same time",
              [f"{_cap(out[0]['title'])} (event {out[0]['id']})."], ["That event says more about what happened."])
        return
    c.registry()
    u = c.det.get("asn")
    if u and c.before and not c.upstream_lost(u):
        c.less_preferred(u)


def _upstream_shift(c):
    c.ripe_data()
    c.planned()
    c.registry()
    changed = c.prepended()
    if not c.before:
        return
    b, w = c.before["mix"], c.worst["mix"]
    diff = {u: w.get(u, 0) - b.get(u, 0) for u in set(b) | set(w)}
    gained = max(diff, key=lambda u: diff[u], default=None)
    lost = min(diff, key=lambda u: diff[u], default=None)
    moved = max(c.det.get("moved") or 0, min(sum(x for x in diff.values() if x > 0), -sum(x for x in diff.values() if x < 0)))
    if gained is None or diff[gained] < c.floor:
        return
    # an upstream that came back from trouble of its own takes its share again
    for r in c.near(("upstream_down", "upstream_missing"), 86400 * 30, 60):
        x = c.detail(r["id"])
        if (x.get("upstream") or x.get("asn")) == gained and r["end_ts"] and -300 <= r["end_ts"] - c.start <= 900 \
                and r["start_ts"] < c.start - 60:
            c.add("came-back", LIKELY, f"{c.nm(gained)} came back, and the internet returned to it",
                  [f"Its trouble ended then: {r['title']} (event {r['id']}).",
                   f"It went from {b.get(gained, 0)} to {w.get(gained, 0)} RIS peers."],
                  ["Nothing to do: this is the recovery. That event says what had happened."])
            return
    for r in c.near(("upstream_down", "upstream_missing", "transit_lost"), 300, 900):   # the same trouble, seen another way
        x = c.detail(r["id"])
        if (x.get("upstream") or x.get("asn")) == lost:
            c.add("same", LIKELY, f"{c.nm(lost)} lost {'one of its ways on' if r['kind'] == 'transit_lost' else 'most of what it carried'}, "
                  f"and the internet took the other way", [f"{_cap(r['title'])} (event {r['id']})."],
                  ["That event says more about what happened."])
            return
    if lost in c.fell():
        found = c.upstream_lost(lost)
    else:
        found = c.broken((lost,), moved, [c.lasting(), c.repeats()])
        c.ruled.append(f"Your own session with {c.nm(lost)}: it still carried you to {w.get(lost, 0)} RIS peers")
    if not found and not changed and not (c.back_as_before() and c.short_break([c.lasting(False), c.repeats()], lost)):
        c.less_preferred(lost, gained)


def _transit_lost(c):
    c.ripe_data()
    c.planned()
    c.registry()
    u, t = c.det.get("upstream"), c.det.get("transit")
    if not u or not t:
        return
    U, T, base = c.nm(u), c.nm(t), c.det.get("baseline") or 0
    went = [f"{c.nm(tt)}{'' if uu == u else f' behind {c.nm(uu)}'} (+{g})" for uu, tt, g in c.det.get("moved_to") or []]
    facts = [f"{T} carried you on from {U} to about {base} RIS peers, then to {c.det.get('carrying', 0)}.",
             f"They reach you through {_list(went)} instead." if went else ""]
    more = [c.broke_first(), c.lasting(), c.repeats()]
    ask = [f"Ask {U} whether its session with {T} went down at {_when(c.start)}, and whether it was planned.", c.together()]
    n1 = c.worst["mix"].get(u, 0) if c.worst else 0
    if n1 >= c.floor:
        c.ruled.append(f"Your own session with {U}: it still carried you to {n1} RIS peers")
    also = []
    for r in c.near(("transit_lost",), 300, 300):
        x = c.detail(r["id"])
        if x.get("upstream") == u and x.get("transit") != t:
            also.append(x["transit"])
    still = sum(k for _x, _ux, k in c.det.get("still_via") or [])
    if also:
        c.add("upstream", LIKELY, f"Trouble inside {U}: it lost {c.nm(t, *also)} together", facts + more, ask)
        return
    prefers = base and still >= 0.5 * base
    c.add("transit", POSSIBLE if prefers else LIKELY,
          f"The session or link between {U} and {T} went down, or {T} stopped taking {c.prefix} from it", facts + more, ask)
    if prefers:
        x, ux, k = c.det["still_via"][0]
        c.add("prefers", POSSIBLE, f"{T} came to prefer another way to you",
              [f"It still carries you, now through {c.nm(x)}{'' if x == ux else f' behind {c.nm(ux)}'} ({k} RIS peers)."],
              ["Nothing is broken then: it's that network's choice of route."])


def _exchange_loss(c):
    c.ripe_data()
    c.planned()
    c.registry()
    x, via, nowhere = c.det.get("exchange"), c.det.get("via_transit") or {}, c.det.get("nowhere") or []
    if not x:
        return
    n = len(via) + len(nowhere)
    facts = [f"{(c.det.get('baseline') or 0) - (c.det.get('carrying') or 0):.0f} of the {c.det.get('baseline') or 0:.0f} peers there that usually "
             f"carry you stopped together.",
             f"{len(via)} of them still reach you through your transit, {len(nowhere)} not at all." if n else "",
             c.broke_first(), c.lasting(), c.repeats()]
    if not n or len(via) >= len(nowhere):
        c.add("exchange", LIKELY if n else POSSIBLE, f"Your side of {x}: your port there, your sessions, or its route servers", facts,
              [f"Is your port at {x} up, and your sessions with its route servers?", f"The status page of {x}, for work or trouble there."])
    else:
        c.add("exchange-far", POSSIBLE, f"Beyond your port at {x}: the peers' own side, or your route filtered further on", facts,
              [f"The status page of {x}, for work or trouble there."])


def _peer_leak(c):
    a, usual, reach = c.det.get("asn"), c.det.get("usual") or 0, c.det.get("reach") or 0
    if not a:
        return
    A = c.nm(a)
    c.add("leak", LIKELY if usual >= 1 and reach >= 5 * usual else POSSIBLE,
          f"{A} passes your routes on beyond its own customers, to its transits or its other peers",
          [f"It carries {c.prefix} to {reach} of {c.det.get('visible') or 0} RIS peers"
           + (f", usually to about {max(1, round(usual))}." if usual else ", and bgpcanary hasn't seen it carry it before."),
           c.lasting(), c.repeats()],
          [f"Ask {A} to stop announcing {c.prefix} to its transits and peers."])
    c.add("new-transit", POSSIBLE, f"{A} has started to give you transit", ["From outside, a new transit provider looks the same."],
          ["If it has, say so with the buttons at the top of this page, and it isn't reported as a leak again."])


def _roas(snap, prefix):
    """The ROAs that cover `prefix`, from the registry check's last answer (its RPKI objects): [(their prefix, the ASN
    they're for, the longest prefix they allow)]."""
    net, out = ipaddress.ip_network(prefix, strict=False), []
    for key, obj in (*(snap.get("objects") or {}).items(), *(snap.get("foreign") or {}).items()):
        source, route, origin = (key.split("|") + ["", ""])[:3]
        if source != "RPKI" or not re.fullmatch(r"AS\d+", origin):
            continue
        try:
            roa = ipaddress.ip_network(route, strict=False)
        except ValueError:
            continue
        if roa.version == net.version and net.subnet_of(roa):
            longest = re.search(r"^max-length:\s*(\d+)", obj.get("text") or "" if isinstance(obj, dict) else str(obj), re.M)
            out.append((roa, int(origin[2:]), int(longest.group(1)) if longest else roa.prefixlen))
    return out


def _hijack(c):
    path, p = c.det.get("example_path") or [], c.ev["prefix"]
    if not path or not p:
        return
    org, via, own = path[-1], path[-2] if len(path) > 1 else None, path[-1] == c.cfg.asn
    snap = db.kv_get(c.conn, "registry_snapshot") or {}
    roas, length = _roas(snap, p), ipaddress.ip_network(p, strict=False).prefixlen
    seen = f"{c.det['peers']} RIS peer{'' if c.det['peers'] == 1 else 's'} saw it when it was found." if c.det.get("peers") else ""
    O = c.nm(org)   # noqa: E741
    if own:
        c.add("own", LIKELY, "Your own network announces it: traffic engineering, a blackhole against an attack, or an internal "
              "route that got out", [f"The path ends in AS{org}, your own ASN.", seen, c.lasting()],
              [f"Which router originates {p}, and is it meant to?"])
        return
    allows = next((net for net, asn, longest in roas if asn == org and length <= longest), None)
    if allows:
        c.add("allowed", LIKELY, f"{O} is allowed to announce it", [f"There's a ROA for {allows} with AS{org}.", seen, c.lasting()],
              ["If you agreed to that, a DDoS protection service or a customer, say, it's fine."])
        return
    facts = [seen, f"The ROA for {roas[0][0]} doesn't allow it, so its route is RPKI-invalid and networks that check RPKI drop it."
             if roas else f"bgpcanary knows of no ROA that covers {p}. One would make networks that check RPKI drop this route.",
             c.lasting()]
    ask = [f"Contact {O}" + (f", and {c.nm(via)}, which passes the route on and can filter it." if via else "."),
           "If it's meant to (a second ASN of yours, a DDoS protection service), it isn't a problem."]
    c.add("mistake", POSSIBLE, f"A mistake at {O}: a mistyped prefix, or an internal route that got out", facts, ask)
    c.add("hijack", POSSIBLE, f"{O} announcing it on purpose, to take over your traffic", [], [])


def _unreachable(c):
    c.planned()
    t, rounds = c.det.get("target"), c.d["atlas_rounds"]
    if not t:
        return
    now = [r for r in rounds if abs(r["ts"] - c.start) <= 180]
    lost = sorted({r["target"] for r in now if r["odd"] == "loss"} | {t})
    fine = sorted({r["target"] for r in now} - set(lost))
    n, bad = c.det.get("probes") or 0, len(c.det.get("failed_probes") or [])
    facts = [f"{bad} of {n} RIPE Atlas probes got no reply from {t}." if n else "",
             f"{_list([x for x in lost if x != t][:3])} went unanswered at the same time." if len(lost) > 1 else "",
             f"{_list(fine[:3])} answered as usual then." if fine else ""]
    after = next((r for r in rounds if r["target"] == t and r["ts"] > c.start + 60), None)
    if after:
        facts.append(f"The next round, {_span(after['ts'] - c.start)} later, was "
                     + ("lost as well." if after["odd"] == "loss" else "as usual."))
    moves = [(b["start"], f"{b['peers']} of {sp['peers']} RIS peers changed their path to {c.d['prefix']}")
             for sp in c.d["around"]["routes"] for b in sp["bursts"] if b["peers"] >= 0.1 * (sp["peers"] or 1)]
    moves += [(r["start_ts"], f"{r['title']} (event {r['id']})") for r in c.near(ROUTE_KINDS, 600, 900)]
    later = sorted((ts, x) for ts, x in moves if 0 < ts - c.start <= LINK_FIRST)
    during = sorted((ts, x) for ts, x in moves if -LINK_FIRST <= ts - c.start <= 0)
    if later:
        ts, what = next((x for x in later if "(event " in x[1]), later[0])
        c.add("link-first", LIKELY, "A link or a router failed, and BGP noticed a little later",
              facts + [f"{_span(ts - c.start)} later the routes moved: {what}. A BGP session only times out 90 to 180 seconds after "
                       f"its link goes quiet."], ["That event says which way in it was." if "(event " in what else
                                    "The path tree below shows which way in it was."])
        return
    if during:
        c.add("converging", LIKELY, "Routes were moving at that moment", facts + [f"{during[-1][1]}. Packets get lost while networks "
              f"switch from one way to another."], ["That passes within a minute or two. The path tree below shows what moved."])
        return
    if c.d["around"]["routes"]:
        facts.append("The routes didn't move, so BGP kept its sessions: either it was over before they timed out (90 to 180 "
                     "seconds), or only the replies went missing.")
    stops = [(a, k) for tr in c.d["atlas_traces"] for a, k in tr["stops"] if a]
    if stops:
        a, k = max(stops, key=lambda x: x[1])
        facts.append(f"{k} of the traceroutes that failed ended in {c.nm(a)}.")
    if len(lost) > 1 and not fine:
        c.add("your-router", POSSIBLE, "Your router or site stopped answering for a moment: a restart, an overload or an attack", facts,
              ["The router's uptime, its CPU and its interface counters at " + _when(c.start) + "."])
        c.add("ping-limit", POSSIBLE, "Only pings were dropped", ["Routers limit the pings they answer, and answer fewer when they're "
              "busy. Traffic through them isn't affected by that."], ["Is there a rate limit or a filter for ICMP in front of these addresses?"])
    else:
        c.add("one-target", POSSIBLE, f"Something at {t} alone: its link, its router, or a filter or a limit on pings", facts,
              [f"Does {t} answer from inside your network, and is there a limit on ICMP in front of it?"])


RULES = {"outage": _outage, "blip": _outage, "upstream_down": _upstream_down, "upstream_missing": _upstream_missing,
         "upstream_shift": _upstream_shift, "transit_lost": _transit_lost, "exchange_loss": _exchange_loss,
         "peer_leak": _peer_leak, "origin_hijack": _hijack, "more_specific": _hijack, "reachability_loss": _unreachable}


def find(conn, cfg, ev, d, now=None):
    """The possible causes of event `ev` (a row), from evidence.collect's answer `d`: {"list": [{"key", "level"
    ("likely" or "possible"), "title", "facts": [...], "check": [...]}], the likely ones first, "ruled_out": [...]}.
    None for a kind of event that says itself what it's about (a registry problem, a new peer, a filter)."""
    rule = RULES.get(ev["kind"])
    if not rule:
        return None
    try:
        c = _Case(conn, cfg, dict(ev), d, now or time.time())
        rule(c)
    except Exception:   # (the page is needed most when things are odd: it never fails for this)
        log.exception("couldn't work out possible causes of event %s", ev["id"])
        return None
    out, seen = sorted(c.causes, key=lambda x: x["level"] != LIKELY), set()
    for x in out:
        x["title"] = _once([x["title"]], seen)[0]
        x["facts"], x["check"] = _once(x["facts"], seen), _once(x["check"], seen)
    return {"list": out, "ruled_out": _once(c.ruled, seen)}
