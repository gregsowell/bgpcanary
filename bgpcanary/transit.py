"""Transit filter check (informational).

For each of your direct upstreams U, look at how U's *own* prefixes reach the internet (RIPEstat
looking glass): every AS T seen directly in front of U is one of U's transits/peers. If T carries U's
own prefixes to a meaningful number of RIS peers but none of your prefix straight from U, then T isn't getting
(or isn't accepting) your route from U - typically a prefix-filter / IRR issue on U's or T's side.

Unless T reaches you another way. A network passes on only its best route, so T being your own neighbour, or
carrying you through another upstream of yours, explains the gap by itself and says nothing about the U-T
session; the connectivity tree reads those the same way ("reaches you another way"). T carrying you only the
long way round, through U but not straight from it, is the suspicious case: the direct path would normally win.

A notice opens after two flagged checks in a row. It clears only once T has been seen carrying you (straight from
U, or another way it prefers) for transit_filter_clear_hours: a filter doesn't change by the minute, and a thinner
answer from RIPEstat (T not in front of U this time, or in front of it at too few RIS peers) says nothing either way.
A T out of sight for a day has stopped being one of U's, and its notice closes then.

Known filters: a filter you already know about (the upstream says its transit takes only certain prefixes from it,
or you keep a prefix away from that network on purpose) can be marked so it isn't reported. Each is a transit behind
an upstream, either of which may be "any" (not both), for all your prefixes or one, for good, for some days, or until
the transit is seen carrying you from that upstream again. They're added on the notice's page, in the transit tables
(Settings, Registry) or under Settings > Alert channels (kv KV_KNOWN), or in the config file ([detection]
transit_filter_ignore, for good). Marking one closes its open notices without a "cleared" alert; it stays on the
pages, marked as known, and the upstream-down explanation still counts it.
"""
import ipaddress
import logging
import re
import secrets
import time

from . import db, paths, ripe
from .config import normalize_prefix

log = logging.getLogger("bgpcanary.transit")
KV_TOGGLE = "transit_filter_enabled"
KV_KNOWN = "transit_filter_known"   # the known filters added on the pages (the config file's: cfg.transit_filter_ignore)
QUIET_HOURS = 24    # an open notice nothing has been seen about for this long closes (the transit isn't the upstream's now)
UNTIL = {"forever": None, "fixed": "fixed", "7": 7, "30": 30}   # the pages' "how long" choices (days for numbers)


def enabled(cfg, conn):
    return bool(db.kv_get(conn, KV_TOGGLE, cfg.transit_filter_check))


def reach_of(paths, asn, known=()):
    """How the networks on your paths reach you: ({asn: {tail: RIS peers}}, your direct neighbours). The tail is
    the path from that network to you (it first, you last); the direct neighbours are `known` (your configured
    upstreams and peers) plus whoever is right in front of you. The reading the tree uses for "not carrying you"."""
    tails, direct = {}, set(known)
    for p in paths:
        if len(p) < 2 or p[-1] != asn:
            continue
        direct.add(p[-2])
        for i, a in enumerate(p[:-1]):
            t = tails.setdefault(a, {})
            k = tuple(p[i:])
            t[k] = t.get(k, 0) + 1
    return tails, direct


def verdict(tails, direct, asn, u, t):
    """How `t`, a transit or peer of your upstream `u`, carries you, from reach_of's reading:
      how: "carries" (straight from u) / "direct" (your own neighbour, with its own path to you) / "other"
           (through someone else, not u at all) / "round" (through u, but not straight from it) / "never";
      ours: RIS peers seeing it carry you straight from u; n: the peers behind the verdict; elsewhere: peers whose
      path has it anywhere; via: its next hops toward you on the paths behind the verdict, most common first.
    "direct" and "other" are a network using its best route: nothing to report. "round" is: it takes the long way
    round although the direct path would normally win, so your prefix is probably not accepted on the u-t session."""
    tl = tails.get(t, {})
    ours = sum(n for k, n in tl.items() if len(k) >= 3 and k[1] == u)
    other = {k: n for k, n in tl.items() if u not in k[1:]}
    rnd = {k: n for k, n in tl.items() if u in k[1:] and k[1] != u}
    how = "carries" if ours else "direct" if t in direct else "other" if other else "round" if rnd else "never"
    on = other if how == "other" else rnd if how == "round" else {}
    via = {}
    for k, n in on.items():
        via[k[1]] = via.get(k[1], 0) + n
    n = ours if how == "carries" else tl.get((t, asn), 0) if how == "direct" else sum(on.values())
    return {"how": how, "ours": ours, "n": n, "elsewhere": sum(tl.values()),
            "via": sorted(via, key=lambda a: -via[a])}


# ---------------------------------------------------------------------------------------------- known filters
def asn_or_any(value):
    """An AS number as typed ("AS64511", "64511") or None for "any" (also blank). ValueError otherwise."""
    s = str(value if value is not None else "").strip()
    if s.lower() in ("", "any", "*"):
        return None
    m = re.fullmatch(r"(?:AS)?(\d{1,10})", s, re.I)
    if not m or not 0 < int(m.group(1)) < 2 ** 32:
        raise ValueError(f"{s[:30]!r} isn't an AS number")
    return int(m.group(1))


def new_known(transit, upstream, prefix=None, until=None, note="", by="", source="web", now=None):
    """One known filter, checked (ValueError if it isn't one): `transit` behind `upstream` (None: any, not both), for
    `prefix` (None: all your prefixes), `until` None (for good), "fixed" (until the transit carries you from the
    upstream again: needs both) or a unix time."""
    for a in (transit, upstream):
        if a is not None and not 0 < int(a) < 2 ** 32:
            raise ValueError(f"AS{a} isn't an AS number")
    if transit is None and upstream is None:
        raise ValueError("name the transit, the upstream or both (any transit behind any upstream would be every "
                         "notice: switch the transit filter check off for that)")
    if until == "fixed" and (transit is None or upstream is None):
        raise ValueError('"until it carries you again" needs one transit behind one upstream')
    if until is not None and until != "fixed" and not isinstance(until, (int, float)):
        raise ValueError("bad end")
    return {"id": secrets.token_hex(5), "transit": None if transit is None else int(transit),
            "upstream": None if upstream is None else int(upstream),
            "prefix": normalize_prefix(prefix) if prefix else None, "until": until,
            "note": " ".join(str(note or "").split())[:200], "by": by, "at": time.time() if now is None else now,
            "source": source}


_LINE = re.compile(r"\s*(AS\d+|any)\s+behind\s+(AS\d+|any)(?:\s+for\s+(\S+))?\s*", re.I)


def parse_known(line):
    """A known filter as the config file writes it: "AS64511 behind AS64496", "any behind AS64496" (every transit
    behind that upstream), "AS64511 behind any" (behind every upstream), each optionally followed by
    "for 192.0.2.0/24". For good. ValueError if it isn't one."""
    m = _LINE.fullmatch(str(line))
    if not m:
        raise ValueError(f'transit_filter_ignore: {str(line)[:60]!r} isn\'t "AS<transit> behind AS<upstream>" '
                         f'(either may be "any"), optionally followed by "for <prefix>"')
    try:
        return new_known(asn_or_any(m.group(1)), asn_or_any(m.group(2)), m.group(3), source="file", now=0)
    except ValueError as ex:
        raise ValueError(f"transit_filter_ignore: {str(line)[:60]!r}: {ex}") from None


def matches(k, prefix, u, t):
    """Does known filter `k` cover transit `t` behind upstream `u` for `prefix`?"""
    return ((k.get("transit") is None or k["transit"] == t) and (k.get("upstream") is None or k["upstream"] == u)
            and (not k.get("prefix") or k["prefix"] == prefix))


def expired(k, now):
    return isinstance(k.get("until"), (int, float)) and k["until"] <= now


def known_saved(conn):
    """The known filters added on the pages, as saved (any that ran out included, until the next check drops them)."""
    return [k for k in (db.kv_get(conn, KV_KNOWN, []) or []) if isinstance(k, dict) and k.get("id")]


def known_filters(cfg, conn, now=None):
    """Every known filter in force: the ones added on the pages, then the config file's."""
    now = time.time() if now is None else now
    return [k for k in known_saved(conn) if not expired(k, now)] + list(cfg.transit_filter_ignore or [])


def add_known(conn, k):
    """Save known filter `k` (new_known). One for the same transit, upstream and prefix is replaced (its end and note
    change). Returns True if it replaced one."""
    saved = known_saved(conn)
    same = lambda o: (o.get("transit"), o.get("upstream"), o.get("prefix")) == (k["transit"], k["upstream"], k["prefix"])
    left = [o for o in saved if not same(o)]
    db.kv_set(conn, KV_KNOWN, left + [k])
    conn.commit()
    return len(left) < len(saved)


def remove_known(conn, kid):
    """Drop the known filter with id `kid` (added on the pages); returns it, or None if there's none."""
    saved = known_saved(conn)
    gone = next((k for k in saved if k["id"] == kid), None)
    if gone:
        db.kv_set(conn, KV_KNOWN, [k for k in saved if k["id"] != kid])
        conn.commit()
    return gone


def describe(k, label=None):
    """'AS64511 behind AS64496', 'every transit behind AS64496', 'AS64511 behind any of your upstreams', with
    ' for 192.0.2.0/24' when it's for one prefix. `label` names a network (default "AS<n>")."""
    label = label or (lambda a: f"AS{a}")
    t = "every transit" if k.get("transit") is None else label(k["transit"])
    u = "any of your upstreams" if k.get("upstream") is None else label(k["upstream"])
    return f"{t} behind {u}" + (f" for {k['prefix']}" if k.get("prefix") else "")


def until_text(k):
    u = k.get("until")
    return ("for good" if u is None else "until it carries you again" if u == "fixed"
            else "until " + time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(u)))


class TransitCheck:
    def __init__(self, svc):
        self.svc = svc
        self.cfg = svc.cfg
        self.ref_prefixes = {}   # (upstream, ip version) -> (fetched_ts, [prefixes])
        self.pending = {}        # key -> consecutive flagged checks
        self.clean_since = {}    # open key -> since when the transit has been seen carrying you (no flag since)
        self.quiet_since = {}    # open key -> since when nothing has been seen either way (see run)
        self.last_run = None
        self.last_result = []    # rows for the pages (Settings, Registry, the tree)
        self.clock = time.time   # (tests set the time)

    async def _reference(self, upstream, version):
        """Up to 3 of the upstream's own prefixes in the same address family as the monitored prefix."""
        cached = self.ref_prefixes.get((upstream, version))
        if cached and time.time() - cached[0] < 86400:
            return cached[1]
        d = await ripe.stat("announced-prefixes", self.svc.sourceapp, resource=f"AS{upstream}")
        pf = [p["prefix"] for p in d.get("prefixes", []) if (":" in p["prefix"]) == (version == 6)]
        pf.sort(key=lambda p: int(p.split("/")[1]))  # widest (usually best-propagated) first
        self.ref_prefixes[(upstream, version)] = (time.time(), pf[:3])
        return pf[:3]

    async def _ref_counts(self, upstream, version):
        """{transit_asn: max peers seeing T->U adjacency across U's reference prefixes}"""
        out = {}
        for pfx in await self._reference(upstream, version):
            lg = await ripe.looking_glass(pfx, self.svc.sourceapp)
            c = {}
            for rrc in lg.get("rrcs", []):
                for p in rrc.get("peers", []):
                    a = paths.parse_str(p["as_path"])
                    if len(a) >= 2 and a[-1] == upstream:
                        c[a[-2]] = c.get(a[-2], 0) + 1
            for t, n in c.items():
                out[t] = max(out.get(t, 0), n)
        return out

    def _mine(self, prefix):
        """Your paths for `prefix` from the live RIB (origin last)."""
        return [e.path for e in list(self.svc.engine.rib.get(prefix, {}).values())
                if e.path and e.path[-1] == self.cfg.asn]

    def _bad(self, r):
        """A row the check reports (unless it's a known filter): the transit carries the upstream's own prefixes to
        enough RIS peers, and yours only the long way round or not at all."""
        return r["ref"] >= self.cfg.transit_filter_min_peers and r["how"] in ("round", "never")

    async def run(self):
        eng, conn = self.svc.engine, self.svc.aconn
        if not enabled(self.cfg, conn):
            self.close_all("check turned off")
            return
        now = self.clock()
        self.last_run = now
        rows = []
        skipped = set()
        unknown = set()   # (prefix, upstream) we couldn't evaluate this round: leave their notices as they are
        known = set(self.cfg.expected_upstreams) | set(self.cfg.peers)
        for prefix, mon in eng.mons.items():
            if mon.state == "down" or mon.dip_start:
                skipped.add(prefix)  # already degraded (an outage event covers it); keep its notices as they are
                continue
            version = ipaddress.ip_network(prefix, strict=False).version
            mine = self._mine(prefix)
            tails, direct = reach_of(mine, self.cfg.asn, known)
            # (not peers: they're meant to pass your routes only to their customers, never to their transits)
            ups = {p[-2] for p in mine if len(p) >= 3 and not eng.peer_group(p[-2])} | set(self.cfg.expected_upstreams)
            for u in sorted(ups):
                if not any(len(p) >= 3 and p[-2] == u for p in mine):
                    unknown.add((prefix, u))
                    continue  # upstream not carrying us at all - upstream_missing covers that
                if f"unexpected_upstream|{prefix}|{u}" in eng.anomalies:
                    # not known to be an upstream of yours (a leak, or a neighbour not filed yet): its transits aren't
                    # judged until it's filed as a transit or a peer (the warning's event page)
                    unknown.add((prefix, u))
                    continue
                try:
                    ref = await self._ref_counts(u, version)
                except Exception as ex:
                    # A RIPEstat hiccup says nothing about the filter: without this, every failed lookup
                    # "cleared" the upstream's notices and the next good check re-opened them.
                    log.warning("transit check: reference lookup for AS%s failed (notices kept as they are): %s",
                                u, ex or type(ex).__name__)
                    unknown.add((prefix, u))
                    continue
                if not ref:   # an empty answer about a live network is a lookup problem, not a result
                    log.warning("transit check: no reference paths for AS%s (notices kept as they are)", u)
                    unknown.add((prefix, u))
                    continue
                for t, n in sorted(ref.items(), key=lambda x: -x[1]):
                    v = verdict(tails, direct, self.cfg.asn, u, t)
                    rows.append({"prefix": prefix, "upstream": u, "transit": t, "ref": n, "version": version, **v})
        self._expire_known(rows, skipped, now)
        filters = known_filters(self.cfg, conn, now)
        self._mark(rows, filters)
        self.last_result = rows
        names = {r["asn"]: r["name"] for r in conn.execute("SELECT asn, name FROM asn_names")}
        # transits that never appear in our own paths won't have been looked up by the names loop (nor, on a quiet
        # instance, the network a roundabout path goes through)
        for asn in {r["upstream"] for r in rows} | {r["transit"] for r in rows} | {a for r in rows for a in r["via"][:1]}:
            if asn not in names:
                try:
                    names[asn] = await ripe.as_name(asn, self.svc.sourceapp)
                    conn.execute("INSERT OR REPLACE INTO asn_names(asn,name,fetched) VALUES(?,?,?)",
                                 (asn, names[asn], time.time()))
                except Exception:
                    pass
        conn.commit()
        nm = lambda a: f"AS{a}" + (f" ({names[a].split(' ')[0]})" if names.get(a) else "")

        def undecided(k):   # tf|prefix|upstream|transit
            _, prefix, u, _t = k.split("|")
            return prefix in skipped or (prefix, int(u)) in unknown
        # known filters: their notices close without a word, and the upstream-down explanation still counts them
        closed = self._close_known(filters, now)
        eng.known_filters = {k for k in getattr(eng, "known_filters", set()) | closed if undecided(k)} | {
            f"tf|{r['prefix']}|{r['upstream']}|{r['transit']}" for r in rows if r["known"] and self._bad(r)}
        open_now = {k: a for k, a in eng.anomalies.items() if k.startswith("tf|")}
        current = set()
        for r in rows:
            if not r["flag"]:
                continue
            prefix, u, t, n = r["prefix"], r["upstream"], r["transit"], r["ref"]
            key = f"tf|{prefix}|{u}|{t}"
            current.add(key)
            self.pending[key] = self.pending.get(key, 0) + 1
            if key in open_now or self.pending[key] < 2:
                continue  # needs two consecutive checks before it is reported
            if r["how"] == "round":
                title = f"{nm(t)} isn't carrying {prefix} straight from {nm(u)}"
                how = (f"{prefix} only the long way round, via {nm(r['via'][0])} and then {nm(u)} ({r['n']} peers). "
                       f"The direct path would normally win, so your prefix is probably not accepted on the "
                       f"{nm(u)}–{nm(t)} session itself")
            else:
                title = f"{nm(t)} isn't carrying {prefix} from {nm(u)}"
                how = f"none of {prefix}: it doesn't carry your prefix at all"
            eid = eng._new_event(
                "transit_filter", "info", prefix, now, title,
                {"tf_key": key, "upstream": u, "transit": t, "ref_peers": n, "our_peers": 0, "how": r["how"],
                 "via": r["via"][:3], "elsewhere_peers": r["elsewhere"],
                 "reference_prefixes": self.ref_prefixes.get((u, r["version"]), (0, []))[1],
                 "note": f"{nm(t)} carries {nm(u)}'s own prefixes to {n} RIS peers straight from {nm(u)}, but {how}. "
                         f"Usually a prefix filter or IRR issue between {nm(u)} and {nm(t)}."})
            eng.anomalies[key] = {"id": eid, "zero_since": None, "sev": "info"}
        for key in list(self.pending):
            if key not in current and not undecided(key):
                del self.pending[key]
        hold = max(1, self.cfg.transit_filter_clear_hours) * 3600
        seen = {(r["prefix"], r["upstream"], r["transit"]): r for r in rows}
        for key, a in open_now.items():
            if key in current:
                self.clean_since.pop(key, None)
                self.quiet_since.pop(key, None)
                continue
            if undecided(key):
                continue
            _, prefix, u, t = key.split("|")
            if prefix not in eng.mons:   # no longer monitored: nothing to report, and nothing cleared either
                self._close_quietly(key, now)
                continue
            r = seen.get((prefix, int(u), int(t)))
            if r and r["how"] in ("carries", "direct", "other"):
                # seen carrying you, straight from the upstream or another way it prefers: cleared once that holds
                self.quiet_since.pop(key, None)
                if now - self.clean_since.setdefault(key, now) < hold:
                    continue
            elif now - self.quiet_since.setdefault(key, now) < max(hold, QUIET_HOURS * 3600):
                # nothing either way: not in front of the upstream this time, or too thinly to judge
                continue
            eng._close_event(a["id"], now)
            del eng.anomalies[key]
            self.clean_since.pop(key, None)
            self.quiet_since.pop(key, None)

    def _mark(self, rows, filters):
        """Each row's known filters (ids) and whether it's reported ("flag")."""
        for r in rows:
            r["known"] = [k["id"] for k in filters if matches(k, r["prefix"], r["upstream"], r["transit"])]
            r["flag"] = self._bad(r) and not r["known"]

    def _expire_known(self, rows, skipped, now):
        """Drop the known filters added on the pages that are done: run out, or (until it carries you again) the
        transit now seen carrying every prefix they cover from the upstream. Not decided while a prefix is down or
        dipping, nor without a row to judge by (a failed lookup)."""
        saved = known_saved(self.svc.aconn)
        keep = []
        for k in saved:
            if expired(k, now):
                log.info("known filter %s ran out: checked again", describe(k))
                continue
            if k.get("until") == "fixed" and not skipped:
                mine = [r for r in rows if matches(k, r["prefix"], r["upstream"], r["transit"])]
                if mine and all(r["how"] == "carries" for r in mine):
                    log.info("known filter %s: it carries your prefix from it now, so it's checked again", describe(k))
                    continue
            keep.append(k)
        if len(keep) < len(saved):
            db.kv_set(self.svc.aconn, KV_KNOWN, keep)
            self.svc.aconn.commit()

    def _close_known(self, filters, now):
        """Close the open notices that known filters cover, quietly. Returns their keys (each a known filter that
        would be reported otherwise, for Engine.known_filters)."""
        closed = set()
        for key in [k for k in self.svc.engine.anomalies if k.startswith("tf|")]:
            _, prefix, u, t = key.split("|")
            if any(matches(k, prefix, int(u), int(t)) for k in filters) and self._close_quietly(key, now):
                closed.add(key)
        return closed

    def _close_quietly(self, key, now):
        """Close a notice with no notification. Returns 1 if there was one to close."""
        eng = self.svc.engine
        a = eng.anomalies.pop(key, None)
        for d in (self.pending, self.clean_since, self.quiet_since):
            d.pop(key, None)
        if not a or a.get("id") is None:
            return 0
        eng.conn.execute("UPDATE events SET end_ts=MAX(?, start_ts) WHERE id=? AND end_ts IS NULL", (now, a["id"]))
        eng.conn.commit()
        return 1

    def apply_known(self):
        """After a known filter was added or removed on a page: close the open notices now covered (quietly), and
        mark the rows the pages show. A removed one is reported again by the next checks, after two in a row as ever.
        Returns how many notices were closed."""
        now = self.clock()
        filters = known_filters(self.cfg, self.svc.aconn, now)
        self._mark(self.last_result, filters)
        closed = self._close_known(filters, now)
        eng = self.svc.engine
        key = lambda r: f"tf|{r['prefix']}|{r['upstream']}|{r['transit']}"
        seen = {key(r) for r in self.last_result}

        def covered(k):   # (one the last check couldn't judge: kept from before, or its notice just closed)
            _, prefix, u, t = k.split("|")
            return any(matches(f, prefix, int(u), int(t)) for f in filters)
        eng.known_filters = {k for k in getattr(eng, "known_filters", set()) | closed if k not in seen and covered(k)} | {
            key(r) for r in self.last_result if r["known"] and self._bad(r)}
        return len(closed)

    def close_all(self, why):
        now = self.clock()
        for key in [k for k in self.svc.engine.anomalies if k.startswith("tf|")]:
            self._close_quietly(key, now)   # no notification when the check is switched off
        self.pending.clear()
        self.clean_since.clear()
        self.quiet_since.clear()
        self.last_result = []
        self.svc.engine.known_filters = set()
