"""Routing state + detection.

The engine keeps an in-memory RIB of every RIS peer's current path for the monitored
prefixes (plus more-specifics and anything else our ASN originates). Updates come from
RIS Live (live), BGPlay (backfill) and the RIPEstat looking glass (resync). Every
`bucket_seconds` the state is written to the `buckets` table and detection runs.

All methods here are synchronous and must be called from one thread at a time.
"""
import copy
import ipaddress
import json
import logging
import time
from collections import deque
from dataclasses import dataclass

from . import config, db, paths
from .peering import Peering

log = logging.getLogger("bgpcanary.engine")
XL_HOLD = 900   # "exchange peers lost" closes once the peers have been back this long (s)
# RIPE's looking glass is a cross-check on RIS Live, which reports withdrawals as they happen; it's there to catch the
# odd one RIS Live missed. One answer may withdraw at most this many of a prefix's routes, however many it has: an
# answer missing more than that is taken to be incomplete (see Engine.resync_lg).
LG_MAX_WITHDRAW = 10
LG_FRESH_S = 3600        # a route that changed this close before the looking glass's data is left as RIS Live has it
LG_BEHIND_S = 90 * 60    # the looking glass's data this far behind when it answers: it's unreliable (sanity.SourceHealth)
CONTROL_KV = "control_baselines"   # the control prefixes' baselines, kept across restarts
CONTROL_ADAPT_S = 6 * 3600         # a control prefix low for this long is taken to have a new normal level
# Upstream down: an upstream's typical reach is the median of the RIS peers it carried a prefix to over UPD_TYPICAL
# (UPD_WINDOW: how far back "before" is looked for); only one that typically carries at least UPD_MIN (and a tenth of
# everyone) is judged; it's back once it carries UPD_BACK of that again, for UPD_HOLD (so one that flaps is one event)
UPD_WINDOW, UPD_TYPICAL, UPD_MIN, UPD_BACK, UPD_HOLD = 1800, 6 * 3600, 20, 0.5, 600
# Transit lost: a transit behind one of your upstreams that stops carrying you on from it while the upstream itself
# stays up. Its usual reach is the time-weighted median of the RIS peers it carried a prefix on to over TL_TYPICAL
# (TL_WINDOW: how far back its recent peak is looked for); only one that usually carries at least TL_MIN (and
# cfg.transit_lost_min_pct of everyone) is judged; it's back once it carries TL_BACK of that again, for TL_HOLD (so one
# that flaps is one event); one still gone after TL_ADAPT is taken as the new normal (an upstream that dropped a
# provider for good would otherwise keep an event open for ever). One whose upstream lost most of its paths too waits
# TL_SETTLE for an upstream-down event to tell it instead, or as long as the upstream stays down if it carried TL_SOLE
# of the upstream's paths (its only way out: the upstream's own events tell what it lost)
TL_WINDOW, TL_TYPICAL, TL_MIN, TL_BACK, TL_HOLD, TL_ADAPT = 1800, 6 * 3600, 10, 0.5, 600, 86400
TL_SETTLE, TL_SOLE = 300, 0.9
# One-time notices: over as soon as they're recorded, and told apart by their title (which chain, which neighbour)
NOTICE_KINDS = ("chain_change", "new_peer", "new_upstream")


@dataclass
class Entry:
    path: list | None     # normalized path, None = withdrawn (tombstone)
    ts: float
    peer_asn: int | None


class PrefixMon:
    def __init__(self, prefix):
        self.prefix = prefix
        self.state = "ok"          # ok | down
        self.dip_start = None
        self.dip_min = None
        self.rec_start = None
        self.event_id = None
        self.event_sev = None
        self.min_vis = None
        self.ref_base = None       # while down: the baseline the outage opened with (see current_baseline)
        self.samples = deque()     # (ts, visible) for baseline; changed only through the *_sample(s) methods below
        self._hist = {}            # visible -> how many samples have it, so baseline() needn't sort every sample
        self._ver = 0              # bumped whenever the samples change
        self._base = (-1, None)    # (version, baseline) last computed
        self.ups_hist = deque()    # (ts, {upstream: peers}) per bucket, for upstream-shift detection
        self.shift_hits = 0        # consecutive buckets over the shift threshold
        self.upd_hist = deque()    # (ts, {upstream: peers}, {upstream: {network in front of it: peers}}), UPD_WINDOW
        self.upd_hits = {}         # upstream -> consecutive buckets carrying almost none of the prefix
        self.upd_long = deque()    # (ts, {upstream: peers}) over UPD_TYPICAL, for each upstream's typical reach
        self.tl_hist = deque()     # (ts, {upstream: {transit behind it: peers}}) each time that changes, over TL_TYPICAL
        self.tl_seen = None        # ...the last one recorded (Engine._rib_summary hands out the same dict until a change)
        self.tl_hits = {}          # (upstream, transit) -> consecutive buckets carrying almost none of its usual peers
        self.tl_held = {}          # (upstream, transit) -> (its peak, since): dropped during an outage or upstream down
        self.bucket_min = None
        self.bucket_updates = 0
        self.bucket_withdrawals = 0
        self.stored = None         # (ts, chains, upstreams) of the last bucket written (see Engine.tick)
        # the open outage checked against Route Views / Atlas / the control prefixes (Service._confirm_outage):
        # None, "pending", "confirmed", "contradicted" (not seen by them: RIPE's data, so it doesn't turn critical)
        # or "unknown"; confirm_why says by what
        self.confirm = self.confirm_why = None
        self.last_update = 0.0

    def add_sample(self, ts, v):
        self.samples.append((ts, v))
        self._hist[v] = self._hist.get(v, 0) + 1
        self._ver += 1

    def drop_samples_before(self, cutoff):
        while self.samples and self.samples[0][0] < cutoff:
            _, v = self.samples.popleft()
            if self._hist.get(v, 0) > 1:
                self._hist[v] -= 1
            else:
                self._hist.pop(v, None)
            self._ver += 1

    def clear_samples(self):
        self.samples.clear()
        self._hist.clear()
        self._ver += 1

    def baseline(self):
        """The 95th percentile of visibility over the window (the highest reading while there are fewer than 20).
        Kept as counts per value and cached until the samples change: replaying 90 days of history asks for it
        several times per 30-second bucket."""
        ver = self._ver   # (read first: a page asking while the history replay adds samples can't cache a stale value)
        if self._base[0] != ver:
            n, b, acc = len(self.samples), None, 0
            rank = int(n * 0.95) if n >= 20 else n
            for v in sorted(self._hist):
                acc += self._hist.get(v, 0)
                if n and acc >= rank:
                    b = float(v)
                    break
            self._base = (ver, b)
        return self._base[1]

    def current_baseline(self):
        """The baseline to judge visibility against. During an outage that's the healthy baseline it opened with:
        the rolling one stops learning while down (its samples age out, and after a restart it would be rebuilt
        from the outage's own low readings), so a long outage could otherwise never be seen to recover."""
        if self.state == "down" and self.ref_base:
            return self.ref_base
        return self.baseline()


class Engine:
    def __init__(self, cfg, conn, restore=True, peering=None):
        self.cfg = cfg
        self.conn = conn
        self.peering = peering or Peering(cfg, conn)   # which neighbours are peers (exchanges, listed peers)
        self.xhist = {}   # (prefix, exchange) -> peer counts over the baseline window, for "exchange peers lost"
        self.lhist = {}   # (prefix, peer asn) -> its usual reach, for "peer leak"
        self.asn = cfg.asn
        # The live engine (restore), or one made beside it to replay a stretch of history: a gap filler, a new
        # prefix's history. Those are made afresh for every replay, so what an engine says once (the tracking-limit
        # notice in relevant()) is the live engine's to say. It's the live one while it loads history itself, too.
        self.live = restore
        self.nets = {p: ipaddress.ip_network(p) for p in cfg.prefixes}
        self.owned = [ipaddress.ip_network(p, strict=False) for p in cfg.owned_space]
        self.mons = {p: PrefixMon(p) for p in cfg.prefixes}
        self.rib: dict[str, dict[tuple, Entry]] = {}
        # per prefix, bumped whenever one of its paths changes (apply() is the only place that changes the RIB), so
        # what's counted from the paths every bucket is only counted again after a change: see visible(), _rib_summary()
        self.rib_ver: dict[str, int] = {}
        self._vis, self._summ = {}, {}
        self.anomalies: dict[str, dict] = {}
        self.missing_since: dict[str, float] = {}   # "upstream_missing|prefix|asn" -> since when (_missing_upstreams)
        # the transit filter check's known filters that would be reported otherwise ("tf|prefix|upstream|transit"):
        # no notice is open for them, but the upstream-down explanation still counts them (transit.py keeps this)
        self.known_filters: set[str] = set()
        # a gap filler (for_gap): entries with "id" None are known from the live engine or the gap's starting state;
        # they get no event, and nothing is closed when they end
        self.gap_fill = False
        self.own = set()   # a gap filler: the events it recorded itself (see _recorded)
        self.B = cfg.bucket_seconds
        self.last_bucket = None
        self.historical = False
        self.quiet = False     # suppress per-update outage tracking during bulk loads
        self.seen_upstreams = set()
        self.seen_chains = set()
        self.listeners = []  # callables(event_id, phase) for live events
        self.status = {"phase": "starting", "ws_connected": False, "last_msg": None,
                       "msgs": 0, "last_resync": None, "resync_changes": None, "backfill": None}
        self.lg_peers = set()   # (prefix, collector, peer) ever present in a looking-glass snapshot
        self.lg_withdrawn = set()   # ...that the looking-glass resync withdrew, and nothing else has updated since
        self.lg_stats = {}      # prefix -> how its last looking-glass answer looked (see resync_lg)
        # Control prefixes (cfg.control_prefixes): other networks' prefixes, watched the same way as a check on RIS
        # itself. Their routes live in the RIB too (not stored as updates), with a baseline each, kept across
        # restarts. Only the live engine (restore) has them: history replays and gap fills don't need them.
        self.controls, self._seen = {}, {}
        if restore:
            for c in cfg.control_prefixes:
                n = ipaddress.ip_network(c, strict=False)
                if not any(n.version == m.version and n.overlaps(m) for m in self.nets.values()):
                    self.controls[c] = PrefixMon(c)
                    self.rib.setdefault(c, {})
        self.control_ref = (db.kv_get(conn, CONTROL_KV, {}) or {}) if self.controls else {}
        self.control_saved = 0
        self._load_seen()
        if restore:
            self._restore_open_events()

    # ------------------------------------------------------------------ setup
    def _load_seen(self):
        for r in self.conn.execute("SELECT prefix, asn FROM seen_upstreams"):
            self.seen_upstreams.add((r["prefix"], r["asn"]))
        for r in self.conn.execute("SELECT prefix, chain FROM seen_chains"):
            self.seen_chains.add((r["prefix"], r["chain"]))
            # chain-change events key on "transit upstream" pairs; older rows stored 3 hops
            self.seen_chains.add((r["prefix"], " ".join(r["chain"].split()[-2:])))

    def _restore_open_events(self):
        for r in self.conn.execute("SELECT * FROM events WHERE end_ts IS NULL"):
            detail = json.loads(r["detail"] or "{}")
            if r["kind"] == "outage" and r["prefix"] in self.mons:
                m = self.mons[r["prefix"]]
                m.state, m.event_id, m.event_sev = "down", r["id"], r["severity"]
                m.min_vis = r["min_visible"] if r["min_visible"] is not None else 0
                m.ref_base = r["baseline"] or detail.get("baseline")   # stored when the outage opened
                m.confirm = (detail.get("confirm") or {}).get("verdict")
                m.confirm_why = (detail.get("confirm") or {}).get("why")
            elif detail.get("tf_key") or detail.get("ext_key"):   # managed by transit.py / registry.py
                k = detail.get("tf_key") or detail.get("ext_key")
                self.anomalies[k] = {"id": r["id"], "zero_since": None, "sev": r["severity"]}
            elif detail.get("key"):
                self.anomalies[detail["key"]] = {"id": r["id"], "zero_since": None, "sev": r["severity"],
                                                 # exchange peers lost / peer leak: what they're judged against
                                                 "ref": detail.get("baseline"), "thr": detail.get("threshold"),
                                                 "peak": detail.get("reach", 0), "low": detail.get("carrying"),
                                                 "start": r["start_ts"]}   # (transit lost: when it turns a warning)

    def seed_baseline(self, at=None):
        at = at or time.time()
        cutoff = at - self.cfg.baseline_hours * 3600
        for p, m in self.mons.items():
            m.clear_samples()
            for r in self.conn.execute(
                    "SELECT ts, visible FROM buckets WHERE prefix=? AND ts>=? AND ts<? ORDER BY ts", (p, cutoff, at)):
                m.add_sample(r["ts"], r["visible"])

    def last_bucket_ts(self):
        r = self.conn.execute("SELECT MAX(ts) AS t FROM buckets").fetchone()
        return r["t"]

    # ------------------------------------------------------------------ helpers
    def relevant(self, prefix: str, path: list | None) -> bool:
        if prefix in self.controls:   # another network's prefix, watched as a check on RIS (its paths aren't via you)
            return True
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return False
        for n in self.nets.values():
            if net.version == n.version and (net.subnet_of(n) or net.supernet_of(n)):
                return True   # ours, more-specific, or covering
        if not path or self.asn not in path:
            return False
        if path[-1] == self.asn and self._owned(net):
            return False   # our own announcement inside space we hold (owned_space) - expected, not tracked
        if prefix in self.rib:
            return True
        if self._via_customers(path):
            return False   # a transit customer's route through us (customers): expected, not tracked
        # Anything else our ASN originates or appears in is tracked, up to a cap, so a large network that
        # only lists some of its prefixes can't flood the RIB/DB. Hitting the cap posts one FYI notice: from the
        # live engine only, or each gap fill would post it again.
        unmonitored = sum(1 for p in self.rib
                          if self._parent(p) is None and p not in self.mons and p not in self.controls)
        if unmonitored >= self.cfg.max_unmonitored:
            if self.live and not self.status.get("unmonitored_capped"):
                self.status["unmonitored_capped"] = True
                self._new_event(
                    "tracking_limit", "info", self.cfg.prefixes[0] if self.cfg.prefixes else None, time.time(),
                    f"Tracking limit reached: AS{self.asn} appears in more than {self.cfg.max_unmonitored} "
                    f"unmonitored prefixes", {"note": "Add the address space you hold under Settings > Monitoring "
                                                      "('Other address space you hold') so your own announcements "
                                                      "aren't tracked as unexpected. New unmonitored prefixes are "
                                                      "ignored until then."}, end_ts=time.time())
            return False
        return True

    def _owned(self, net):
        return any(net.version == o.version and (net == o or net.subnet_of(o)) for o in self.owned)

    def _via_customers(self, path):
        """A path through us to a transit customer of ours: every network after us in it (toward the origin) is one
        listed as a customer, so our ASN in it is expected. A customer's own customers count only when they're listed
        too, so a customer passing us routes from its other providers or peers still counts: a leak through us."""
        cust = self.cfg.customers
        if not cust or self.asn not in path:
            return False
        rest = path[len(path) - path[::-1].index(self.asn):]
        return bool(rest) and all(a in cust for a in rest)

    def _allowed(self):
        """The allowed more-specifics, {(prefix, asn)}: a more-specific of yours that another network may announce
        (Settings, or [detection] allowed_more_specifics). Read on every check, so a change applies at once."""
        return config.allowed_pairs(self.cfg.allowed_more_specifics)

    def allowed_key(self, key, allowed=None):
        """Whether an open anomaly is about a more-specific that its origin is now allowed to announce: a route
        ("more_specific|prefix|asn") or a registry watch's route object ("reg|conflict|source|route|ASn")."""
        allowed = self._allowed() if allowed is None else allowed
        parts = key.split("|")
        try:
            if allowed and parts[0] == "more_specific" and len(parts) == 3:
                return (_norm(parts[1]), int(parts[2])) in allowed
            if allowed and parts[:2] == ["reg", "conflict"] and len(parts) == 5:
                return (_norm(parts[3]), int(parts[4].upper().removeprefix("AS"))) in allowed
        except ValueError:
            pass
        return False

    def close_quietly(self, key, now):
        """Close an open anomaly's event without a "resolved" alert. Returns 1 if there was one to close."""
        a = self.anomalies.pop(key, None)
        if not a or a.get("id") is None:
            return 0
        self.conn.execute("UPDATE events SET end_ts=MAX(?, start_ts) WHERE id=? AND end_ts IS NULL", (now, a["id"]))
        self.conn.commit()
        return 1

    def close_allowed(self, now=None):
        """Close the open events about more-specifics that their origin is now allowed to announce (routes, and the
        registry watch's route objects) without a "resolved" alert: nothing was fixed, the origin was allowed. The
        checks do this on their next pass anyway; a page that changed the list calls it to answer at once. Returns how
        many it closed."""
        now = time.time() if now is None else now
        allowed = self._allowed()
        return sum(self.close_quietly(k, now) for k in list(self.anomalies) if self.allowed_key(k, allowed))

    def _parent(self, prefix):
        cache = self.__dict__.setdefault("_parent_cache", {})
        if prefix not in cache:
            net = ipaddress.ip_network(prefix, strict=False)
            # exact match wins; otherwise the most specific monitored prefix that contains it
            # (so a monitored /24 inside a monitored /22 is treated as itself, not as a more-specific)
            covering = [(n.prefixlen, p) for p, n in self.nets.items()
                        if net.version == n.version and net.subnet_of(n)]
            cache[prefix] = max(covering)[1] if covering else None
        return cache[prefix]

    def visible(self, prefix):
        ver = self.rib_ver.get(prefix, 0)   # (read first, as in PrefixMon.baseline)
        c = self._vis.get(prefix)
        if c is None or c[0] != ver:
            c = self._vis[prefix] = (ver, sum(1 for e in self.rib.get(prefix, {}).values()
                                              if e.path and e.path[-1] == self.asn))
        return c[1]

    def _rib_summary(self, prefix):
        """For a bucket row: (chains JSON, upstreams JSON, {neighbour: RIS peers reaching you through it},
        {neighbour: {the network in front of it: RIS peers}}, the chains as a dict). Counted again only after the
        prefix's paths change: a replayed week has 20,160 buckets, most of them quiet."""
        ver = self.rib_ver.get(prefix, 0)
        c = self._summ.get(prefix)
        if c is None or c[0] != ver:
            chains, ups, fronts = {}, {}, {}
            for e in self.rib.get(prefix, {}).values():
                if e.path and e.path[-1] == self.asn:
                    ch = paths.chain(e.path)
                    chains[ch] = chains.get(ch, 0) + 1
                    u = str(paths.upstream(e.path))
                    ups[u] = ups.get(u, 0) + 1
                    if len(e.path) >= 3:
                        f = fronts.setdefault(e.path[-2], {})
                        f[e.path[-3]] = f.get(e.path[-3], 0) + 1
            c = self._summ[prefix] = (ver, json.dumps(chains), json.dumps(ups),
                                      {int(k): n for k, n in ups.items() if k != "None"}, fronts, chains)
        return c[1:]

    def _where_now(self, prefix, asns):
        """Through which of your upstreams each of `asns` carries `prefix` right now, from the live RIB:
        {asn: {upstream: RIS peers}} (an empty dict for one on none of your paths)."""
        want, out = set(asns), {a: {} for a in asns}
        for e in self.rib.get(prefix, {}).values():
            if e.path and e.path[-1] == self.asn and len(e.path) >= 2:
                for a in set(e.path[:-1]) & want:
                    out[a][e.path[-2]] = out[a].get(e.path[-2], 0) + 1
        return out

    # ------------------------------------------------------------------ control prefixes
    def seen(self, prefix):
        """RIS peers with a route to `prefix` from any origin (a control prefix: not yours)."""
        ver = self.rib_ver.get(prefix, 0)
        c = self._seen.get(prefix)
        if c is None or c[0] != ver:
            c = self._seen[prefix] = (ver, sum(1 for e in self.rib.get(prefix, {}).values() if e.path))
        return c[1]

    def control_baseline(self, prefix):
        """A control prefix's normal visibility: the 95th percentile, as for yours. In the first minutes after a
        restart, at least what it was before (so RIS data that's already bad at startup still shows as a drop)."""
        cm = self.controls[prefix]
        b, ref = cm.baseline(), self.control_ref.get(prefix)
        return max(b or 0, ref) if ref and len(cm.samples) < 20 else b

    def control_status(self):
        out = []
        for p in self.controls:
            v, base = self.seen(p), self.control_baseline(p)
            out.append({"prefix": p, "visible": v, "baseline": base, "pct": 100 * v / base if base else None,
                        "down": bool(base) and v < base * self.cfg.outage_threshold_pct / 100})
        return out

    def ris_trouble(self):
        """The control prefixes RIS has lost sight of, when that's most of them: a problem with RIPE's data rather
        than with anyone's network. [] otherwise."""
        st = [c for c in self.control_status() if c["baseline"]]
        down = [c for c in st if c["down"]]
        return down if st and len(down) * 2 > len(st) else []

    def _tick_controls(self, now):
        for p, cm in self.controls.items():
            v, base = self.seen(p), self.control_baseline(p)
            low = bool(base) and v < base * self.cfg.outage_threshold_pct / 100
            cm.dip_start = (cm.dip_start or now) if low else None
            # samples only while it looks normal, as for your prefixes; but after hours at a lower level, that's
            # its new normal (another network changing its announcements), or it would look lost for good
            if v and (not low or now - cm.dip_start >= CONTROL_ADAPT_S):
                cm.add_sample(now, v)
            cm.drop_samples_before(now - self.cfg.baseline_hours * 3600)
        if self.controls and not self.historical and now - self.control_saved >= 600:
            self.control_saved = now
            ref = {p: self.control_baseline(p) for p in self.controls}
            self.control_ref.update({p: b for p, b in ref.items() if b})
            db.kv_set(self.conn, CONTROL_KV, self.control_ref)

    def peer_group(self, asn):
        """Where neighbour `asn` peers with you: an exchange's name or "Private peering". None for transit or an
        unknown neighbour (see peering.py)."""
        return self.peering.group(asn)

    def current_paths(self, prefix):
        out = []
        for (coll, peer), e in sorted(self.rib.get(prefix, {}).items()):
            if e.path:
                out.append({"collector": coll, "peer": peer, "peer_asn": e.peer_asn, "path": e.path, "ts": e.ts})
        return out

    def _emit(self, event_id, phase):
        if self.historical:
            return
        for fn in self.listeners:
            try:
                fn(event_id, phase)
            except Exception:
                log.exception("listener failed")

    def _recorded(self, kind, prefix, start_ts, end_ts, title, detail):
        """A gap filler asks before recording an event: the id of one the database already holds for the same thing
        at that time, else None. A gap can take in time that was watched live after all (a quiet stretch before the
        stream dropped), or that an earlier fill has been through (a gap recorded twice, or filled again because a
        restart came before the list of gaps was saved). Without this check everything found there was recorded
        again: the same event several times over.
        The same thing: this kind and prefix with the same anomaly key or, for the one-time notices, the same title;
        an outage or dip is the prefix's only one at a time. At that time: the stored event had begun and hadn't
        ended when this one begins (for one that's over when it's recorded, a dip or a notice: the two overlap).
        A start replayed from BGPlay comes out a little earlier than the one seen live (whole seconds; fewer buckets
        behind it), and nothing begins again within the sustain time of having begun, so a stored event that begins
        up to that much later is this one too.
        What this filler recorded itself doesn't count: two of its own dips can end and begin in the same second."""
        over = end_ts is not None
        until = (end_ts + 1) if over else start_ts + self.cfg.sustain_seconds
        for r in self.conn.execute(
                "SELECT id, title, detail FROM events WHERE kind=? AND prefix IS ? AND start_ts<=? AND "
                "(end_ts IS NULL OR end_ts>=?) ORDER BY id", (kind, prefix, until, start_ts)).fetchall():
            if r["id"] in self.own:
                continue
            if "key" in detail:
                try:
                    same = json.loads(r["detail"] or "{}").get("key") == detail["key"]
                except ValueError:
                    same = False
            else:
                same = kind not in NOTICE_KINDS or r["title"] == title
            if same:
                return r["id"]
        return None

    def _new_event(self, kind, severity, prefix, start_ts, title, detail=None, end_ts=None,
                   min_visible=None, baseline=None):
        if self.gap_fill:
            known = self._recorded(kind, prefix, start_ts, end_ts, title, detail or {})
            if known is not None:
                log.info("gap fill: %s at %s is event %s already, not recorded again (%s)", kind,
                         time.strftime("%m-%d %H:%M:%S", time.gmtime(start_ts)), known, title)
                return None   # like what the live engine has open: no event of this engine's to update or close
        cur = self.conn.execute(
            "INSERT INTO events(kind,severity,prefix,start_ts,end_ts,title,detail,min_visible,baseline,historical)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (kind, severity, prefix, start_ts, end_ts, title, json.dumps(detail or {}), min_visible, baseline,
             1 if self.historical else 0))
        eid = cur.lastrowid
        self.conn.commit()
        if self.gap_fill:
            self.own.add(eid)
        log.info("event %s [%s] %s: %s", eid, severity, kind, title)
        self._emit(eid, "open")
        return eid

    def _close_event(self, eid, end_ts, **fields):
        if eid is None:   # a condition this engine only knows about (see for_gap): no event of its own to close
            return
        # (never before it started: a recovery seen through data stamped earlier, such as a looking-glass answer
        # older than the event, would otherwise give it a negative duration)
        sets = ["end_ts=MAX(?, start_ts)"]
        vals = [end_ts]
        for k, v in fields.items():
            sets.append(f"{k}=?")
            vals.append(v)
        vals.append(eid)
        self.conn.execute(f"UPDATE events SET {', '.join(sets)} WHERE id=?", vals)
        self.conn.commit()
        self._emit(eid, "close")

    # ------------------------------------------------------------------ updates
    def apply(self, ts, collector, peer, peer_asn, prefix, kind, path, communities=None, source="ris-live",
              store=True):
        """Apply one announcement (kind 'A') or withdrawal ('W'). Returns True if state changed."""
        collector = paths.collector_name(collector)
        norm = paths.normalize(path, self.asn) if kind == "A" else None
        table = self.rib.setdefault(prefix, {})
        key = (collector, peer)
        cur = table.get(key)
        if cur and cur.ts > ts:
            return False  # older than what we already know
        changed = (cur.path if cur else None) != norm
        if kind == "W" and not cur:
            changed = False
        table[key] = Entry(norm, ts, peer_asn if peer_asn is not None else (cur.peer_asn if cur else None))
        if changed:
            self.rib_ver[prefix] = self.rib_ver.get(prefix, 0) + 1
        if self.lg_withdrawn and source != "resync":   # newer news than the looking glass's own withdrawal
            self.lg_withdrawn.discard((prefix, collector, peer))
        if store and (changed or source not in ("resync",)) and prefix not in self.controls:
            self.conn.execute(
                "INSERT INTO updates(ts,source,collector,peer,peer_asn,prefix,kind,path,communities)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (ts, source, collector, peer, peer_asn, prefix, kind,
                 " ".join(map(str, norm)) if norm else None,
                 json.dumps(communities) if communities else None))
        m = self.mons.get(prefix)
        if m:
            m.last_update = max(m.last_update, ts)
            if kind == "W":
                m.bucket_withdrawals += 1
            else:
                m.bucket_updates += 1
            if norm and norm[-1] == self.asn:
                self._check_new_hops(prefix, norm, ts)
            if changed:
                v = self.visible(prefix)
                m.bucket_min = v if m.bucket_min is None else min(m.bucket_min, v)
                if not self.quiet:
                    self._track(m, ts, v)
        return changed

    def withdraw_peer(self, ts, collector, peer, source="peer-down"):
        collector = paths.collector_name(collector)
        for prefix, table in self.rib.items():
            e = table.get((collector, peer))
            if e and e.path:
                self.apply(ts, collector, peer, e.peer_asn, prefix, "W", None, source=source)

    def _check_new_hops(self, prefix, p, ts):
        up = paths.upstream(p)
        group = self.peer_group(up) if up is not None else None
        if up is not None and (prefix, up) not in self.seen_upstreams:
            self.seen_upstreams.add((prefix, up))
            self.conn.execute("INSERT OR IGNORE INTO seen_upstreams(prefix,asn,first_seen,last_seen) VALUES(?,?,?,?)",
                              (prefix, up, ts, ts))
            if self.status.get("seeding") is not True:
                if group:
                    self._new_event("new_peer", "info", prefix, ts, f"New peer AS{up} ({group}) carries {prefix}",
                                    {"asn": up, "exchange": group, "path": p}, end_ts=ts)
                elif not self.cfg.expected_upstreams:
                    self._new_event("new_upstream", "warning", prefix, ts,
                                    f"New upstream AS{up} seen for {prefix}",
                                    {"asn": up, "path": p}, end_ts=ts)
        if group:
            return   # a peer's path isn't an upstream chain
        ch = paths.chain(p, 2)  # transit -> upstream; 3 hops would fire once per peer network
        if ch and (prefix, ch) not in self.seen_chains:
            self.seen_chains.add((prefix, ch))
            self.conn.execute("INSERT OR IGNORE INTO seen_chains(prefix,chain,first_seen,last_seen) VALUES(?,?,?,?)",
                              (prefix, ch, ts, ts))
            if self.status.get("seeding") is not True:
                self._new_event("chain_change", "info", prefix, ts,
                                f"New upstream chain {ch} for {prefix}", {"chain": ch, "path": p}, end_ts=ts)

    # ------------------------------------------------------------------ outage state machine
    def _track(self, m, ts, v):
        base = m.current_baseline()
        if base is None or base <= 0:
            return
        th = base * self.cfg.outage_threshold_pct / 100
        rth = base * self.cfg.recover_threshold_pct / 100
        if m.state == "ok":
            if v < th:
                if m.dip_start is None:
                    m.dip_start, m.dip_min = ts, v
                else:
                    m.dip_min = min(m.dip_min, v)
            elif m.dip_start is not None and ts - m.dip_start < 2:
                m.dip_start = m.dip_min = None   # same-instant churn, not a real dip
            elif m.dip_start is not None:
                self._new_event("blip", "info", m.prefix, m.dip_start,
                                f"Brief visibility dip on {m.prefix}: {m.dip_min}/{base:.0f} peers "
                                f"for {ts - m.dip_start:.0f}s",
                                {"duration": ts - m.dip_start}, end_ts=ts, min_visible=m.dip_min, baseline=base)
                m.dip_start = m.dip_min = None
        else:
            if m.min_vis is None or v < m.min_vis:
                m.min_vis = v
                self.conn.execute("UPDATE events SET min_visible=? WHERE id=?", (v, m.event_id))
            if v >= rth:
                if m.rec_start is None:
                    m.rec_start = ts
            else:
                m.rec_start = None
            if m.event_sev == "warning" and v < base * 0.5 and m.confirm not in ("pending", "contradicted"):
                m.event_sev = "critical"
                self.conn.execute("UPDATE events SET severity='critical', min_visible=?, title=? WHERE id=?",
                                  (v, f"{m.prefix} visibility dropped to {v}/{base:.0f} RIS peers", m.event_id))
                self.conn.commit()
                self._emit(m.event_id, "escalate")

    def _detect(self, now):
        S = self.cfg.sustain_seconds
        for p, m in self.mons.items():
            base = m.current_baseline()
            v = self.visible(p)
            if base:
                # catch state changes that happened without per-update tracking (bulk loads)
                if m.state == "ok" and m.dip_start is None and v < base * self.cfg.outage_threshold_pct / 100:
                    m.dip_start, m.dip_min = now, v
                elif m.state == "down" and m.rec_start is None and v >= base * self.cfg.recover_threshold_pct / 100:
                    m.rec_start = now
            if m.state == "ok" and m.dip_start is not None and base and v >= base * self.cfg.outage_threshold_pct / 100:
                # recovered via a bulk load (per-update recoveries are handled in _track)
                m.dip_start = m.dip_min = None
            if m.state == "ok" and m.dip_start is not None and now - m.dip_start >= S and base:
                th = base * self.cfg.outage_threshold_pct / 100
                if v < th:
                    sev = "critical" if m.dip_min < base * 0.5 else "warning"
                    m.state, m.event_sev, m.min_vis, m.rec_start = "down", sev, m.dip_min, None
                    m.ref_base = base
                    m.event_id = self._new_event(
                        "outage", sev, p, m.dip_start,
                        f"{p} visibility dropped to {m.dip_min}/{base:.0f} RIS peers",
                        {"baseline": base, "threshold_pct": self.cfg.outage_threshold_pct},
                        min_visible=m.dip_min, baseline=base)
            elif m.state == "down" and m.rec_start is not None and now - m.rec_start >= S:
                title = (f"{p}: RIS lost sight of it ({m.min_vis}/{base:.0f} peers), but {m.confirm_why}: a problem "
                         f"with RIPE's data" if m.confirm == "contradicted" else
                         f"{p} outage: visibility fell to {m.min_vis}/{base:.0f} RIS peers")
                self._close_event(m.event_id, m.rec_start, min_visible=m.min_vis, severity=m.event_sev, title=title)
                m.state, m.event_id, m.dip_start, m.dip_min, m.rec_start = "ok", None, None, None, None
                m.ref_base = m.confirm = m.confirm_why = None
            if m.state == "ok" and m.dip_start is None and v > 0:
                m.add_sample(now, v)
            m.drop_samples_before(now - self.cfg.baseline_hours * 3600)
        self._detect_anomalies(now)

    def _anomaly_counts(self):
        """Returns {key: (kind, severity, prefix, title, count, first_ts, detail)}."""
        out = {}
        exp = set(self.cfg.expected_upstreams)
        allowed = self._allowed()
        for prefix, table in self.rib.items():
            if prefix in self.controls:
                continue
            parent = self._parent(prefix)
            for (coll, peer), e in table.items():
                if not e.path:
                    continue
                org = e.path[-1]
                items = []
                if parent == prefix:
                    if org != self.asn:
                        items.append(("origin_hijack", "critical",
                                      f"{prefix} originated by AS{org} (expected AS{self.asn})"))
                    elif (exp and paths.upstream(e.path) not in exp and paths.upstream(e.path) is not None
                          and not self.peer_group(paths.upstream(e.path))):   # (peers have checks of their own)
                        up = paths.upstream(e.path)
                        items.append(("unexpected_upstream", "warning",
                                      f"{prefix} seen via unexpected upstream AS{up}"))
                elif parent:
                    # (one another network is allowed to announce, the allowed more-specifics, isn't news)
                    if org != self.asn and not (allowed and (_norm(prefix), org) in allowed):
                        items.append(("more_specific", "critical",
                                      f"More-specific {prefix} of {parent} originated by AS{org}"))
                    elif org == self.asn:
                        items.append(("more_specific", "warning",
                                      f"More-specific {prefix} of {parent} originated by AS{org}"))
                elif org == self.asn:
                    if not self._owned(ipaddress.ip_network(prefix, strict=False)):
                        items.append(("unexpected_prefix", "warning",
                                      f"AS{self.asn} originating unmonitored {prefix}"))
                elif self.asn in e.path:
                    # our ASN in the middle of someone else's path: a leak through us, or a forged path, unless it's
                    # a route to one of our transit customers (a prefix also seen some other way is tracked anyway)
                    if not self._via_customers(e.path):
                        items.append(("asn_in_path", "warning",
                                      f"AS{self.asn} appears in the path to {prefix} (origin AS{org})"))
                else:
                    net = ipaddress.ip_network(prefix, strict=False)
                    covered = [p for p, n in self.nets.items() if net.version == n.version and net.supernet_of(n)]
                    # default routes / very short prefixes leaked into a RIS feed are noise, not a covering hijack
                    if covered and prefix not in self.cfg.covering_ignore \
                            and net.prefixlen >= self.cfg.covering_min_length:
                        items.append(("covering_prefix", "warning",
                                      f"{prefix} (covering {covered[0]}) announced by AS{org}"))
                for kind, sev, title in items:
                    extra = paths.upstream(e.path) if kind == "unexpected_upstream" else org
                    key = f"{kind}|{prefix}|{extra}"
                    cur = out.get(key)
                    if cur:
                        cur[4] += 1
                        cur[5] = min(cur[5], e.ts)
                    else:
                        out[key] = [kind, sev, prefix, title, 1, e.ts,
                                    {"key": key, "example_path": e.path, "collector": coll, "peer": peer}]
                        if kind == "more_specific" and org != self.asn:
                            out[key][6]["note"] = (
                                f"If AS{org} may announce {prefix} (space you've let a customer with its own AS "
                                f"announce, or a DDoS protection service), allow it on this event's page: {prefix} from "
                                f"AS{org} isn't reported again, while any other AS announcing it still is.")
        # Many hits of the same broad kind -> one summary event instead of one per prefix
        advice = {"unexpected_prefix": "If these are yours, list them as monitored prefixes or under 'Other address "
                                       "space you hold' in Settings > Monitoring.",
                  "asn_in_path": f"If you give these networks transit, list them as transit customers in Settings > "
                                 f"Monitoring (and their own customers, if you carry those too), and their routes "
                                 f"aren't reported. Otherwise someone is announcing paths through AS{self.asn} that "
                                 f"don't go through you, or a customer is passing you routes it shouldn't (a leak "
                                 f"or a forged path)."}
        for kind, label in (("unexpected_prefix", f"AS{self.asn} is originating {{n}} unmonitored prefixes"),
                            ("asn_in_path", f"AS{self.asn} appears in the paths of {{n}} other prefixes")):
            keys = [k for k, v in out.items() if v[0] == kind]
            if len(keys) > 10:
                rows = [out.pop(k) for k in keys]
                pfxs = sorted({r[2] for r in rows})
                skey = f"{kind}|summary"
                out[skey] = [kind, "warning", self.cfg.prefixes[0] if self.cfg.prefixes else pfxs[0],
                             label.format(n=len(pfxs)), sum(r[4] for r in rows), min(r[5] for r in rows),
                             {"key": skey, "prefixes": pfxs[:50],
                              "note": "Examples: " + ", ".join(pfxs[:10]) + (", and more" if len(pfxs) > 10 else "")
                                      + ". " + advice[kind]}]
        return out

    def know_anomalies(self):
        """Take what's wrong in the current state as known: no event for it, none to close when it ends. A gap
        filler calls this on the gap's starting state: what was already there isn't news (the live engine saw it),
        only what begins inside the gap is."""
        for key in self._anomaly_counts():
            self.anomalies.setdefault(key, {"id": None, "zero_since": None, "sev": None})

    def _missing_upstreams(self, now):
        """Expected upstreams that carry none of a monitored prefix's paths, and haven't for the sustain time (live mode
        only). The wait is what keeps a BGP session reset that's over within it from being reported."""
        out = {}
        if self.historical or not self.cfg.expected_upstreams:
            return out
        for p, m in self.mons.items():
            ups = {}
            for e in self.rib.get(p, {}).values():
                if e.path and e.path[-1] == self.asn:
                    u = paths.upstream(e.path)
                    ups[u] = ups.get(u, 0) + 1
            # The prefix not seen at all, or in an outage (or the start of one): that's alerted on its own, so no
            # missing upstream opens then, and nor does one while an upstream-down event for it (which says more) is
            # open; the wait starts afresh after either. One already open stays open until the upstream carries it
            # again: neither of those means it's back.
            down = not ups or m.state != "ok" or m.dip_start is not None
            for u in self.cfg.expected_upstreams:
                key = f"upstream_missing|{p}|{u}"
                if ups.get(u):
                    self.missing_since.pop(key, None)
                    continue
                if key not in self.anomalies:
                    if down or f"ud|{p}|{u}" in self.anomalies:
                        self.missing_since.pop(key, None)
                        continue
                    if now - self.missing_since.setdefault(key, now) < self.cfg.sustain_seconds:
                        continue
                out[key] = ["upstream_missing", "warning", p, f"Expected upstream AS{u} is not carrying {p}", 0,
                            self.missing_since.get(key, now), {"key": key, "asn": u}]
        return out

    def _detect_anomalies(self, now):
        counts = self._anomaly_counts()
        counts.update(self._missing_upstreams(now))
        for key, (kind, sev, prefix, title, n, first, detail) in counts.items():
            a = self.anomalies.get(key)
            if a:
                a["zero_since"] = None
                continue
            detail["peers"] = n
            if kind != "upstream_missing" and not key.endswith("|summary"):
                title = f"{title} ({n} peer{'' if n == 1 else 's'})"
            eid = self._new_event(kind, sev, prefix, first, title, detail)
            self.anomalies[key] = {"id": eid, "zero_since": None, "sev": sev}
        allowed = self._allowed()
        for key, a in list(self.anomalies.items()):
            if key in counts or key.startswith(("tf|", "reg|", "shift|", "xl|", "pl|", "ud|", "tl|")):   # managed elsewhere
                continue
            if self.allowed_key(key, allowed):   # allowed since it opened: nothing was fixed, so no "resolved" alert
                self.close_quietly(key, now)
                continue
            if a["zero_since"] is None:
                a["zero_since"] = now
            elif now - a["zero_since"] >= self.cfg.sustain_seconds:
                self._close_event(a["id"], a["zero_since"])
                del self.anomalies[key]

    def _label(self, asn):
        """'AS64500 (EXAMPLE-NET)', with the first word of its name when bgpcanary has looked it up."""
        try:
            r = self.conn.execute("SELECT name FROM asn_names WHERE asn=?", (asn,)).fetchone()
        except Exception:
            r = None
        nm = (r["name"] or "").split(" ")[0] if r else ""
        return f"AS{asn}" + (f" ({nm})" if nm and nm.upper() != f"AS{asn}" else "")

    def _labels(self, asns):
        """'AS1 (A)', 'AS1 (A) and AS2 (B)', 'AS1 (A), AS2 (B) and AS3 (C)'."""
        s = [self._label(a) for a in asns]
        return s[0] if len(s) == 1 else ", ".join(s[:-1]) + " and " + s[-1]

    def _detect_upstream_down(self, p, m, now, v, ups, fronts):
        """Upstream down: one of your upstreams carrying almost none of a prefix's paths any more (at most
        upstream_down_pct of its typical reach, two buckets in a row) while the prefix stays visible through the
        others. It lost its own upstream(s), or its link to you went down. The event says which networks stopped
        carrying you on from it, and which of its other transits don't carry your prefix (from the transit filter
        check); live, the service adds what RIPEstat shows of the upstream's own prefixes before it's alerted.
        `fronts`: {upstream: {the network in front of it: RIS peers}}."""
        pct, hist = self.cfg.upstream_down_pct, m.upd_hist
        base = m.baseline() or v
        healthy = m.state == "ok" and v >= base * self.cfg.outage_threshold_pct / 100
        usual = {}
        for _, h_ups, _ in hist:
            for u, n in h_ups.items():
                usual[u] = max(usual.get(u, 0), n)
        opened = {int(k.split("|")[2]) for k in self.anomalies if k.startswith(f"ud|{p}|")}
        for u in set(usual) | opened:
            key, n = f"ud|{p}|{u}", ups.get(u, 0)
            a = self.anomalies.get(key)
            if a:
                ref = a.get("ref") or usual.get(u) or 1
                a["low"] = n if a.get("low") is None else min(a["low"], n)
                back = n >= ref * UPD_BACK
                a["since"] = (a.get("since") or now) if back else None
                if back and now - a["since"] >= max(self.cfg.sustain_seconds, UPD_HOLD):
                    self._close_event(a["id"], a["since"],
                                      title=f"{p}: your upstream {self._label(u)} lost almost all of its paths "
                                            f"({ref:.0f} → {a['low']} RIS peers) and has recovered ({n})")
                    del self.anomalies[key]
                continue
            top = self._collapsed(m, u, n, usual.get(u, 0), base) if healthy else 0
            m.upd_hits[u] = m.upd_hits.get(u, 0) + 1 if top else 0
            if m.upd_hits[u] < 2:   # two buckets in a row, so a single resync or odd snapshot doesn't count
                continue
            m.upd_hits[u] = 0
            # the last bucket it carried you normally in: who carried you on from it then, and where things stood
            good = next((h for h in reversed(hist) if h[1].get(u, 0) >= top * 0.9), None) or (
                max(hist, key=lambda h: h[1].get(u, 0)) if hist else None)
            was, fb, fa = (good[1] if good else {}), dict((good[2] if good else {}).get(u, {})), fronts.get(u, {})
            dropped = [t for t, k in sorted(fb.items(), key=lambda x: -x[1])
                       if k >= 3 and fa.get(t, 0) <= k * pct / 100]
            still = sorted(((t, k) for t, k in fa.items() if k and t not in dropped), key=lambda x: -x[1])
            # its other transits that don't pass your prefix on from it (open transit-filter notices, and the filters
            # marked as known, which have none)
            filtered = sorted({int(k.split("|")[3]) for k in self.anomalies if k.startswith(f"tf|{p}|{u}|")} - set(fb))
            known = sorted({int(k.split("|")[3]) for k in self.known_filters if k.startswith(f"tf|{p}|{u}|")}
                           - set(fb) - set(filtered))
            took = [w for w, k in sorted(ups.items(), key=lambda x: -(x[1] - was.get(x[0], 0)))
                    if w != u and k > was.get(w, 0)][:2]
            lbl = self._label(u)
            note = [f"Your upstream {lbl} normally carries {p} to about {top} RIS peers; now it carries it to {n}."]
            if dropped:
                note.append(f"{self._labels(dropped)}, which carried you on from it, "
                            f"{'has' if len(dropped) == 1 else 'have'} (almost) stopped: "
                            + ", ".join(f"{fb[t]} → {fa.get(t, 0)}" for t in dropped) + " RIS peers.")
            if still:
                note.append(f"{', '.join(f'{self._label(t)} ({k})' for t, k in still[:3])} still carr"
                            f"{'ies' if len(still) == 1 else 'y'} you on from it.")
            if filtered or known:
                both = sorted(set(filtered) | set(known))
                many, gone = len(both) > 1, (f"without {self._labels(dropped)} " if dropped else "")
                marked = (f"; you've marked {self._labels(known)} as a known filter{'s' if len(known) > 1 else ''}"
                          if known else "")
                note.append(f"Its other transit{'s' if many else ''} {self._labels(both)} "
                            f"{'don' if many else 'doesn'}'t carry your prefix from it (the transit filter check found "
                            f"that earlier{marked}), so {gone}your routes have nowhere else to go through {lbl}."
                            + (f" Worth asking {lbl} to get "
                               f"{self._labels(filtered) if known else 'them' if many else 'it'} to accept your prefix."
                               if filtered else ""))
            else:
                note.append(f"Either {lbl} lost its own upstream connectivity, or its link to you went down.")
            if took:
                note.append(f"The internet now reaches you through {self._labels(took)}.")
            eid = self._new_event(
                "upstream_down", "warning", p, good[0] if good else now - 2 * self.B,
                f"{p}: your upstream {lbl} seems to be having problems: it lost almost all of its paths "
                f"({top} → {n} RIS peers)",
                {"key": key, "upstream": u, "baseline": top, "carrying": n,
                 "carried_on_by": [[t, k] for t, k in sorted(fb.items(), key=lambda x: -x[1])][:8],
                 "now_carried_on_by": [[t, k] for t, k in still][:8], "dropped": dropped,
                 "filtered_transits": sorted(set(filtered) | set(known)), "known_filter_transits": known,
                 "moved_to": took, "note": " ".join(note)})
            self.anomalies[key] = {"id": eid, "zero_since": None, "sev": "warning", "ref": top, "low": n, "since": None}
        hist.append((now, ups, fronts))
        while hist and hist[0][0] < now - UPD_WINDOW:
            hist.popleft()
        m.upd_long.append((now, ups))
        while m.upd_long and m.upd_long[0][0] < now - UPD_TYPICAL:
            m.upd_long.popleft()

    def _typical(self, m, u):
        """An upstream's typical reach for a prefix: the median of the RIS peers it carried it to over UPD_TYPICAL
        (0 until there are 20 minutes of it). Not the peak: a backup upstream that carried everything during the
        other's outage isn't losing anything when it goes back to its usual share."""
        vals = sorted(h.get(u, 0) for _, h in m.upd_long)
        return vals[len(vals) // 2] if len(vals) >= 40 else 0

    def _collapsed(self, m, u, n, recent, base):
        """If upstream `u` carrying `n` RIS peers' paths counts as having lost almost all of them, its typical reach
        (see _typical), else 0. `recent`: the most it carried in the last few minutes (a cheap first test)."""
        pct, floor = self.cfg.upstream_down_pct, max(UPD_MIN, base * 0.1)
        if pct <= 0 or recent < floor or n > recent * pct / 100:
            return 0
        typ = self._typical(m, u)
        return typ if typ >= floor and n <= typ * pct / 100 else 0

    def _tl_typical(self, m, u, t, now):
        """How many RIS peers transit `t` usually carries a prefix on to from upstream `u`: the time-weighted median
        over TL_TYPICAL (0 until there are 20 minutes of it). Not the peak: a transit that carried more while another
        was out isn't losing anything when it goes back to its usual share."""
        pts, start, vals, covered = list(m.tl_hist), now - TL_TYPICAL, [], 0
        for i, (ts, fr) in enumerate(pts):
            a, b = max(ts, start), (pts[i + 1][0] if i + 1 < len(pts) else now)
            if b > a:
                vals.append((fr.get(u, {}).get(t, 0), b - a))
                covered += b - a
        if covered < 1200:
            return 0
        acc = 0
        for n, w in sorted(vals):
            acc += w
            if acc >= covered / 2:
                return n
        return 0

    def _detect_transit_lost(self, p, m, now, v, ups, fronts):
        """Transit lost: a transit behind one of your upstreams that stops carrying a prefix on from it (at most
        transit_lost_pct of its usual reach, two buckets in a row) while the upstream itself stays up. The
        upstream lost its session with that transit, or the transit stopped passing your prefix on. Nothing else sees
        that when its RIS peers find another way in at once, through another of the upstream's transits or another
        upstream of yours: visibility holds, and too few move between your upstreams for an upstream shift. Info; a
        warning once it lasts transit_lost_warn_minutes. `ups`: {upstream: RIS peers} (not exchange peers);
        `fronts`: {upstream: {the network behind it: RIS peers}} (see _rib_summary)."""
        cfg, hist = self.cfg, m.tl_hist
        changed = fronts is not m.tl_seen   # (a new dict only when the prefix's paths changed: see _rib_summary)
        if changed:   # the history keeps each change only, so a quiet week is a handful of entries
            hist.append((now, fronts))
            m.tl_seen = fronts
            while len(hist) > 1 and hist[1][0] <= now - TL_TYPICAL:
                hist.popleft()
        mine = [k for k in self.anomalies if k.startswith(f"tl|{p}|")]
        if not cfg.transit_lost_check:   # turned off: what's open ends here
            for key in mine:
                self._close_event(self.anomalies.pop(key)["id"], now)
            m.tl_hits.clear()
            m.tl_held.clear()
            return
        if not (changed or mine or m.tl_hits or m.tl_held):
            return   # nothing changed since the last bucket, and nothing waits for another look
        for key in mine:
            a = self.anomalies[key]
            u, t = (int(x) for x in key.split("|")[-2:])
            n, ref = fronts.get(u, {}).get(t, 0), a.get("ref") or 1
            a["low"] = n if a.get("low") is None else min(a["low"], n)
            back = n >= ref * TL_BACK
            a["since"] = (a.get("since") or now) if back else None
            if back and now - a["since"] >= TL_HOLD:
                gone = a["since"] - (a.get("start") or a["since"])
                self._close_event(a["id"], a["since"],
                                  title=f"{p}: {self._label(t)}, behind your upstream {self._label(u)}, stopped carrying "
                                        f"you for {_span(gone)} ({ref:.0f} → {a['low']} RIS peers) and is back ({n})")
                del self.anomalies[key]
            elif not back and now - (a.get("start") or now) >= TL_ADAPT:
                self._close_event(a["id"], now,
                                  title=f"{p}: {self._label(t)}, behind your upstream {self._label(u)}, stopped carrying "
                                        f"you ({ref:.0f} → {n} RIS peers) and hasn't come back in a day: taken as the "
                                        f"new normal")
                del self.anomalies[key]
            elif not back and a.get("sev") == "info" and \
                    now - (a.get("start") or now) >= cfg.transit_lost_warn_minutes * 60:
                a["sev"] = "warning"   # it's lasting: not a flap any more
                if a["id"] is not None:
                    self.conn.execute("UPDATE events SET severity='warning' WHERE id=?", (a["id"],))
                    self.conn.commit()
                    self._emit(a["id"], "escalate")
        base = m.baseline() or v
        pct, floor = cfg.transit_lost_pct, max(TL_MIN, (base or 0) * cfg.transit_lost_min_pct / 100)
        recent = {}   # (upstream, transit) -> the most RIS peers it carried you on to in the last TL_WINDOW
        for ts, fr in reversed(hist):
            for u, tr in fr.items():
                for t, k in tr.items():
                    if k >= floor and k > recent.get((u, t), 0):
                        recent[(u, t)] = k
            if ts <= now - TL_WINDOW:
                break
        # ...and the ones held back while something bigger was going on (see below), however long ago they dropped
        for pair, (top, since) in list(m.tl_held.items()):
            if now - since > TL_TYPICAL:
                del m.tl_held[pair]
            elif top > recent.get(pair, 0):
                recent[pair] = top
        outage = m.state != "ok" or not base or v < base * cfg.outage_threshold_pct / 100
        hits = {}
        for (u, t), top in recent.items():
            n, key = fronts.get(u, {}).get(t, 0), f"tl|{p}|{u}|{t}"
            if key in self.anomalies or n > top * pct / 100 or self.peer_group(u):
                m.tl_held.pop((u, t), None)
                continue
            # The prefix is down, or the upstream itself lost almost all of its paths: the outage or upstream-down event
            # tells that (it names the networks behind the upstream that stopped carrying you), not this one. One that
            # lost most of them may be on its way there (the paths go a few at a time), so it's given TL_SETTLE to get
            # there first; one left with a third of its paths for longer is no upstream-down event, and this transit
            # is why. Unless this was all but its only way out: then the upstream lost what it had, which the
            # upstream-down or upstream-shift event tells, for as long as it lasts. It's held, not forgotten: if the
            # upstream comes back without it, nothing may change in the paths at that moment, and the drop is soon
            # older than TL_WINDOW.
            usual, held = max((h[1].get(u, 0) for h in m.upd_hist), default=0), m.tl_held.get((u, t))
            if outage or f"ud|{p}|{u}" in self.anomalies or ups.get(u, 0) < usual * UPD_BACK and (
                    top >= usual * TL_SOLE or now - (held[1] if held else now) < TL_SETTLE):
                m.tl_held.setdefault((u, t), (top, now))
                continue
            typ = self._tl_typical(m, u, t, now)
            if typ < floor or n > typ * pct / 100:
                m.tl_held.pop((u, t), None)
                continue
            hits[(u, t)] = m.tl_hits.get((u, t), 0) + 1
            if hits[(u, t)] < 2:   # two buckets in a row, so a single resync or odd snapshot doesn't count
                continue
            del hits[(u, t)]
            m.tl_held.pop((u, t), None)
            self._open_transit_lost(p, m, now, v, base, u, t, typ, n, fronts, key)
        m.tl_hits = hits

    def _open_transit_lost(self, p, m, now, v, base, u, t, typ, n, fronts, key):
        """Record a transit lost (see _detect_transit_lost): since when, and where its RIS peers went."""
        cfg, hist = self.cfg, list(m.tl_hist)
        # the last change at which it wasn't lost: where everyone came in then; the drop began in the bucket of the
        # change after it (not the last time it carried its usual peers: after one that came back halfway, a new drop
        # would be dated back to the first)
        i = next((i for i in range(len(hist) - 1, -1, -1)
                  if hist[i][1].get(u, {}).get(t, 0) > typ * cfg.transit_lost_pct / 100), None)
        before = hist[i][1] if i is not None else {}
        start = hist[i + 1][0] - self.B if i is not None and i + 1 < len(hist) else now - 2 * self.B
        gains = sorted(((uu, tt, k - before.get(uu, {}).get(tt, 0)) for uu, tr in fronts.items() for tt, k in tr.items()
                        if (uu, tt) != (u, t) and k > before.get(uu, {}).get(tt, 0)), key=lambda x: -x[2])[:3]
        T, U = self._label(t), self._label(u)
        note = [f"{T}, one of the networks behind your upstream {U}, usually carries {p} on from it to about {typ} RIS "
                f"peers; now it carries it to {n}."]
        if gains:
            note.append("They reach you through " + ", ".join(
                f"{self._label(tt)}" + (f" behind {U}" if uu == u else f" behind your upstream {self._label(uu)}")
                + f" (+{g})" for uu, tt, g in gains) + " instead.")
        note.append(f"Visibility held: {v} of {base:.0f} RIS peers still see the prefix." if v >= base * 0.95 else
                    f"{v} of {base:.0f} RIS peers still see the prefix.")
        # Does the transit still carry you, another way? (Through another network in front of your upstream, or behind
        # another upstream of yours.) Then it may not have lost anything: it may prefer that way in now, such as when
        # another upstream of yours comes back with a shorter path.
        still = {}   # (the network after it toward you, your upstream) -> RIS peers
        for e in self.rib.get(p, {}).values():
            if e.path and e.path[-1] == self.asn and t in e.path[:-2]:
                hop = (e.path[e.path.index(t) + 1], e.path[-2])
                if hop != (u, u):
                    still[hop] = still.get(hop, 0) + 1
        via = sorted(still.items(), key=lambda x: -x[1])
        if sum(still.values()) >= typ * TL_BACK:
            (x, ux), k = via[0]
            way = f"through your upstream {self._label(ux)}" if x == ux else \
                f"through {self._label(x)} behind your upstream {self._label(ux)}"
            note.append(f"{T} still carries you, now mostly {way} ({k} RIS peer{'' if k == 1 else 's'}): either {U} "
                        f"lost its session with {T}, or {T} now prefers that way in.")
        else:
            note.append(f"Usually {U} lost its session with {T}, or {T} stopped passing your prefix on.")
        # (one that waited for its upstream to settle may have lasted long enough to be a warning already)
        sev = "warning" if now - start >= cfg.transit_lost_warn_minutes * 60 else "info"
        eid = self._new_event(
            "transit_lost", sev, p, start, f"{p}: {T}, behind your upstream {U}, stopped carrying you "
                                           f"({typ} → {n} RIS peers)",
            {"key": key, "upstream": u, "transit": t, "baseline": typ, "carrying": n, "threshold": cfg.transit_lost_pct,
             "moved_to": [[uu, tt, g] for uu, tt, g in gains], "still_via": [[x, ux, k] for (x, ux), k in via[:3]],
             "note": " ".join(note)})
        self.anomalies[key] = {"id": eid, "zero_since": None, "sev": sev, "ref": typ, "low": n, "since": None,
                               "start": start}

    def _detect_shift(self, p, m, now, v, ups, chains=None):
        """Upstream shift: many RIS peers moving between your upstreams within a few minutes while visibility
        holds (a session flap / re-route an outage alert wouldn't catch). Warning; checks run from service.
        `chains`: {chain: RIS peers} now (see _rib_summary), to say who moved: the move is usually one network
        behind your upstreams changing which way it reaches you (paths.movers)."""
        W, pct = self.cfg.shift_window_seconds, self.cfg.shift_pct
        if m.state != "ok" or m.dip_start is not None:
            m.ups_hist.clear()   # an outage / dip is alerted on its own; don't compare across it
            m.shift_hits = 0
        m.ups_hist.append((now, ups, chains or {}))
        while m.ups_hist and m.ups_hist[0][0] < now - W:
            m.ups_hist.popleft()
        key = f"shift|{p}"
        open_ = self.anomalies.get(key)
        base = m.baseline() or v
        then, then_chains = m.ups_hist[0][1], m.ups_hist[0][2]
        floor = max(3, int(base * 0.02))   # a mover: a network that moved at least this many peers' paths
        moved = _between(then, ups)   # RIS peers that moved from one upstream to another in the window
        prev = m.ups_hist[-2][1] if len(m.ups_hist) > 1 else ups
        moving = base and _between(prev, ups) >= base * pct / 400   # this bucket itself saw real movement
        big = (pct > 0 and base and len(m.ups_hist) > 1 and moved >= base * pct / 100 and m.state == "ok"
               and v >= base * self.cfg.outage_threshold_pct / 100)
        m.shift_hits = m.shift_hits + 1 if big else 0
        nm = lambda u: f"AS{u}"
        if open_:
            open_.setdefault("last_big", now)   # restored after a restart: count the quiet period from now
            if moving:
                open_["last_move"] = now
            if big:
                open_["last_big"] = now
                open_["peak"] = max(open_.get("peak", 0), moved)
            elif now - open_.get("last_big", now) >= self.cfg.shift_quiet_seconds:
                before = open_.get("before") or {}
                back = _between(before, ups)   # (peers that only came back from a peer, or from nowhere, don't count)
                how = ("traffic went back to its previous upstreams" if back < base * pct / 200
                       else "it settled on a new mix: " + ", ".join(f"{nm(u)} {n}" for u, n in
                                                                    sorted(ups.items(), key=lambda x: -x[1])))
                if back >= base * pct / 200:   # (who moved, between how it stood before the shift and now)
                    mv = paths.movers(open_.get("chains") or {}, chains or {}, floor)
                    if mv:
                        how += f"; {paths.mover_text(mv[0], self._label)}"
                self._close_event(open_["id"], open_.get("last_move") or open_.get("last_big", now),
                                  title=f"{p}: upstream shift of up to {open_.get('peak', 0)} RIS peers ended; {how}")
                del self.anomalies[key]
            return
        if m.shift_hits < 2:   # two buckets in a row, so a single resync or odd snapshot doesn't count
            return
        gained = max(ups, key=lambda u: ups[u] - then.get(u, 0))
        lost = min(then, key=lambda u: ups.get(u, 0) - then[u]) if then else None
        # one upstream losing almost all of its paths: the upstream-down check reports that, and why. While the one
        # losing most is still falling steeply, wait (up to two more buckets) to see whether it collapses.
        if any(k.startswith(f"ud|{p}|") for k in self.anomalies):
            return
        if lost is not None and self.cfg.upstream_down_pct > 0 and then.get(lost, 0) >= max(UPD_MIN, base * 0.1):
            n = ups.get(lost, 0)
            if self._collapsed(m, lost, n, then[lost], base) or (
                    m.shift_hits < 4 and n < then[lost] / 2 and n < prev.get(lost, 0)
                    and self._typical(m, lost) >= max(UPD_MIN, base * 0.1)):
                return
        desc = (f"{nm(lost)} {then.get(lost, 0)}→{ups.get(lost, 0)}, {nm(gained)} {then.get(gained, 0)}→{ups[gained]}"
                if lost is not None and lost != gained else f"{nm(gained)} {then.get(gained, 0)}→{ups[gained]}")
        # start: the first bucket in the window where peers began to move (not the window's edge)
        hist = list(m.ups_hist)
        began = next((hist[i][0] - self.B for i in range(1, len(hist))
                      if _between(hist[i - 1][1], hist[i][1]) >= base * pct / 400), hist[0][0])
        # who moved: the networks behind your upstreams whose next hop toward you changed (or whose reach did)
        mv = paths.movers(then_chains, chains or {}, floor)
        who = "; ".join(paths.mover_text(x, self._label) for x in mv[:3])
        eid = self._new_event(
            "upstream_shift", "warning", p, began,
            f"{p}: {moved} of {base:.0f} RIS peers moved between upstreams ({desc})",
            {"key": key, "mix_before": {str(u): n for u, n in then.items()}, "mix_after": {str(u): n for u, n in ups.items()},
             "moved": moved, "baseline": base, "window_s": W, "movers": mv[:6],
             "note": "Visibility stayed up, but a large share of the internet changed which of your upstreams it "
                     "uses to reach you, within minutes. Usually a BGP session reset or a re-route at or behind "
                     "one upstream. Brief packet loss is common while routes converge."
                     + (f" Behind it: {who}." if who else "")})
        self.anomalies[key] = {"id": eid, "zero_since": None, "sev": "warning", "last_big": now, "peak": moved,
                               "before": then, "last_move": now, "chains": then_chains}

    def _detect_peering(self, p, m, now, v, nb):
        """Per bucket, for one prefix (`nb`: neighbour -> RIS peers reaching you through it):
        - exchange peers lost: at one exchange, many of the peers that normally carry the prefix stop at once;
        - peer leak: one peer carries the prefix far beyond its own customers.
        Warnings that open and close after the sustain time. An outage or dip of the prefix itself is alerted on
        its own, so neither opens then."""
        S, W = self.cfg.sustain_seconds, self.cfg.baseline_hours * 3600
        healthy = m.state == "ok" and m.dip_start is None
        groups = {}
        for u, n in nb.items():
            g = self.peer_group(u)
            if g:
                groups.setdefault(g, {})[u] = n
        # exchange peers lost: compared with how many peers there normally carry it (95th percentile, like visibility).
        # Not for private peers: each has a link of its own, so there's no one place for them to fail together.
        xp = self.cfg.exchange_loss_pct
        ixes = {ix["name"] for ix in self.peering.exchanges()}
        for k in [k for k in self.anomalies if k.startswith(f"xl|{p}|") and k.split("|", 2)[2] not in ixes]:
            self._close_event(self.anomalies.pop(k)["id"], now,   # PeeringDB doesn't list you there any more
                              title=f"{p}: {k.split('|', 2)[2]} is no longer one of your exchanges")
        for g in (set(groups) | {k[1] for k in self.xhist if k[0] == p}) & ixes:
            # samples: (ts, peers) over the window; hist: how often each count occurs in it (no sorting per bucket,
            # which mattered when replaying 90 days of history)
            h = self.xhist.setdefault((p, g), {"samples": deque(), "hist": {}, "seen": {}, "since": None})
            here = groups.get(g, {})
            for u in here:
                h["seen"][u] = now
            cnt, key = len(here), f"xl|{p}|{g}"
            a = self.anomalies.get(key)
            if a:
                ref = a.get("ref") or 0
                a["low"] = cnt if a.get("low") is None else min(a["low"], cnt)
                back = xp <= 0 or cnt >= ref * (1 - xp / 200)   # at most half the alert's share still missing
                h["since"] = (h["since"] or now) if back else None
                # closes once they've been back for 15 minutes (or the sustain time, if longer): a session that
                # flaps is one event, not one per flap
                if back and now - h["since"] >= max(S, XL_HOLD):
                    self._close_event(a["id"], h["since"],
                                      title=f"{p}: {g} peers carrying it fell to {a['low']} of {ref:.0f}")
                    del self.anomalies[key]
                    h["since"] = None
                continue
            hist = h["hist"]
            if healthy:
                h["samples"].append((now, cnt))
                hist[cnt] = hist.get(cnt, 0) + 1
            while h["samples"] and h["samples"][0][0] < now - W:
                _, old = h["samples"].popleft()
                hist[old] -= 1
                if not hist[old]:
                    del hist[old]
            base, n = 0, len(h["samples"])   # 95th percentile, as for visibility (the highest count while few)
            if n:
                rank, acc = (int(n * 0.95) if n >= 20 else n), 0
                for c in sorted(hist):
                    acc += hist[c]
                    if acc >= rank:
                        base = c
                        break
            low = xp > 0 and healthy and base >= 3 and cnt <= base * (1 - xp / 100)
            h["since"] = (h["since"] or now) if low else None
            if low and now - h["since"] >= S:
                gone = sorted(u for u, t in h["seen"].items() if u not in here and t >= now - W)
                # where the peers that stopped went: still on your paths through your transit (then it's your side
                # of the exchange), or nowhere (they lost you entirely: their side, or your route filtered further on)
                where = self._where_now(p, gone)
                via = {a: w for a, w in where.items() if w}
                nowhere = [a for a in gone if a not in via]
                through = {}
                for w in via.values():
                    for u, n in w.items():
                        through[u] = through.get(u, 0) + n
                tops = self._labels([u for u, _ in sorted(through.items(), key=lambda x: -x[1])[:2]]) if through else ""
                if via and nowhere:
                    went = (f" Of the {len(gone)} that stopped, {len(via)} still reach you through your transit ({tops}) "
                            f"and {len(nowhere)} carr{'ies' if len(nowhere) == 1 else 'y'} you nowhere now: "
                            f"{self._labels(nowhere[:4])}{', and more' if len(nowhere) > 4 else ''}.")
                elif via:
                    went = (f" All {len(gone)} still reach you through your transit ({tops}): their routes to you moved "
                            f"from the exchange to transit, which points at your side of the exchange.")
                elif gone:
                    went = (f" None of the {len(gone)} reach you any other way now: they lost you entirely, which points "
                            f"beyond your port (their side, or your route filtered at their transit).")
                else:
                    went = ""
                eid = self._new_event(
                    "exchange_loss", "warning", p, h["since"], f"{p}: {base - cnt} of {base} {g} peers stopped carrying it",
                    {"key": key, "exchange": g, "baseline": base, "carrying": cnt, "lost": gone[:200],
                     "via_transit": {str(a): w for a, w in list(via.items())[:200]}, "nowhere": nowhere[:200],
                     "note": "Many peers at one exchange stopped carrying this prefix at the same time. That usually "
                             "points at your port or BGP sessions there, the exchange's route servers, or the exchange "
                             "itself." + went})
                self.anomalies[key] = {"id": eid, "zero_since": None, "sev": "warning", "ref": base, "low": cnt}
                h["since"] = None
        # peer leak: reach far beyond its usual (the average while it's normal: over everything seen for the first
        # 6 hours, then a moving average over about 6 hours). Nothing is judged in the first 10 minutes of a peer, so
        # a big peer with many customers of its own isn't taken for a leak before its usual reach is known.
        lp, alpha = self.cfg.peer_leak_pct, min(1.0, self.B / (6 * 3600))
        current = {u: n for grp in groups.values() for u, n in grp.items()}
        open_ = {int(k.rsplit("|", 1)[1]) for k in self.anomalies if k.startswith(f"pl|{p}|")}
        for u in set(current) | open_:
            n = current.get(u, 0)
            h = self.lhist.setdefault((p, u), {"typ": None, "obs": 0, "since": None, "peak": 0})
            key = f"pl|{p}|{u}"
            a = self.anomalies.get(key)
            if a and not self.peer_group(u):   # filed as one of your transits since (or left your exchanges)
                self._close_event(a["id"], now, title=f"{p}: AS{u} isn't counted as a peer any more")
                del self.anomalies[key]
                h["since"], h["peak"] = None, 0
                continue
            if a:
                h["peak"] = max(h["peak"], a.get("peak") or 0, n)
                back = lp <= 0 or n < (a.get("thr") or 0) * 0.7
                h["since"] = (h["since"] or now) if back else None
                if back and now - h["since"] >= S:
                    self._close_event(a["id"], h["since"], title=f"{p}: peer AS{u} back to its usual reach "
                                                                 f"(at most {h['peak']} RIS peers during the leak)")
                    del self.anomalies[key]
                    h["since"], h["peak"] = None, 0
                continue
            if not healthy or v <= 0:   # an outage or dip of the prefix itself: neither judged nor learned from
                h["since"] = None
                continue
            typ = h["typ"] or 0
            thr = max(lp / 100 * v, 3 * typ, 10)
            high = lp > 0 and h["obs"] * self.B >= 600 and n >= thr
            h["since"] = (h["since"] or now) if high else None
            if not high:
                h["typ"] = n if h["typ"] is None else h["typ"] + max(alpha, 1 / (h["obs"] + 1)) * (n - h["typ"])
                h["obs"] += 1
            elif now - h["since"] >= S:
                where = self.peering.label(u)
                usual = (f" (AS{u} usually reaches about {max(1, round(typ))} of them)" if typ else "")
                eid = self._new_event(
                    "peer_leak", "warning", p, h["since"], f"{p}: peer AS{u} ({where}) carries it to {n} of {v} RIS peers",
                    {"key": key, "asn": u, "exchange": where, "reach": n, "usual": round(typ, 1), "visible": v,
                     "threshold": thr,
                     "note": f"A peer normally passes your routes only to its own customers{usual}. Carrying them to "
                             f"this much of the internet usually means it's leaking them to its own transits or other "
                             f"peers, which pulls your traffic through a network that isn't paid to carry it. If "
                             f"AS{u} is in fact one of your transit providers, mark it as one (button below)."})
                self.anomalies[key] = {"id": eid, "zero_since": None, "sev": "warning", "thr": thr, "peak": n}
                h["since"], h["peak"] = None, n

    # ------------------------------------------------------------------ buckets
    def tick(self, now):
        """Close every bucket that ended at or before `now`."""
        if self.last_bucket is None:
            self.last_bucket = int(now // self.B * self.B)
            for m in self.mons.values():
                m.bucket_min = self.visible(m.prefix)
            return
        closed = False
        while self.last_bucket + self.B <= now:
            t = self.last_bucket
            for p, m in self.mons.items():
                v = self.visible(p)
                chains, ups, nb, fronts, chaind = self._rib_summary(p)   # nb: neighbour -> RIS peers via it
                # The chains / upstreams JSON (6 KB for a prefix seen through hundreds of paths) is stored only when
                # it changes: NULL means "the same as the bucket before" (db.fill_mix fills it in). It's stored anyway
                # in the first bucket of each UTC day and after any break, so it's never more than a day back.
                same = m.stored and m.stored[0] == t - self.B and t // 86400 == m.stored[0] // 86400
                self.conn.execute(
                    "INSERT OR REPLACE INTO buckets(prefix,ts,visible,baseline,min_visible,chains,upstreams,updates,withdrawals)"
                    " VALUES(?,?,?,?,?,?,?,?,?)",
                    (p, t, v, m.current_baseline(), m.bucket_min if m.bucket_min is not None else v,
                     None if same and chains == m.stored[1] else chains, None if same and ups == m.stored[2] else ups,
                     m.bucket_updates, m.bucket_withdrawals))
                m.stored = (t, chains, ups)
                m.bucket_min = v
                m.bucket_updates = m.bucket_withdrawals = 0
                # peers coming and going isn't an upstream shift; they have checks of their own
                ups_t = {u: n for u, n in nb.items() if not self.peer_group(u)}
                self._detect_upstream_down(p, m, t + self.B, v, ups_t, fronts)
                self._detect_transit_lost(p, m, t + self.B, v, ups_t, fronts)
                self._detect_shift(p, m, t + self.B, v, ups_t, chaind)
                self._detect_peering(p, m, t + self.B, v, nb)
            self._tick_controls(t + self.B)
            self.last_bucket += self.B
            self._detect(self.last_bucket)
            closed = True
        if not self.historical:
            self.conn.commit()   # live: called every ~2 s, keeps write transactions short

    # ------------------------------------------------------------------ bulk loaders
    def load_bgplay(self, data, seed=False, ticks=True):
        """Replay a RIPEstat BGPlay response in historical mode."""
        src_asn = {s["id"]: s.get("as_number") for s in data.get("sources", [])}
        start = _parse_ts(data["query_starttime"])
        end = _parse_ts(data["query_endtime"])
        if seed:
            self.status["seeding"] = True
            self.quiet = True
            for s in data.get("initial_state", []):
                sid = s["source_id"]
                coll, peer = sid.split("-", 1)
                if self.relevant(s["target_prefix"], paths.normalize(s["path"], self.asn)):
                    self.apply(start, coll, peer, src_asn.get(sid), s["target_prefix"], "A", s["path"],
                               s.get("community"), source="bgplay-init")
            self.status["seeding"] = False
            self.quiet = False
            for m in self.mons.values():
                # loading the starting state isn't activity: without this the first bucket recorded a
                # "lowest" of 1 peer and a churn spike of every initial route
                m.bucket_min = self.visible(m.prefix)
                m.bucket_updates = m.bucket_withdrawals = 0
            if self.gap_fill:
                self.know_anomalies()
            if not ticks:
                self.conn.commit()
                return
            if self.last_bucket is None:
                self.last_bucket = int(start // self.B * self.B)
                self.seed_samples_now(start)
        for n, ev in enumerate(sorted(data.get("events", []), key=lambda e: e["timestamp"])):
            if n % 500 == 0:
                self.conn.commit()   # gap fills run in a thread; keep their write locks short
            ts = _parse_ts(ev["timestamp"])
            self.tick(ts)
            a = ev["attrs"]
            sid = a["source_id"]
            coll, peer = sid.split("-", 1)
            path = a.get("path") if ev["type"] == "A" else None
            if not self.relevant(a["target_prefix"], paths.normalize(path, self.asn) if path else None) \
                    and a["target_prefix"] not in self.rib:
                continue
            self.apply(ts, coll, peer, src_asn.get(sid), a["target_prefix"], ev["type"], path,
                       a.get("community"), source="bgplay")
        self.tick(end)
        self.conn.commit()

    def seed_samples_now(self, ts):
        for p, m in self.mons.items():
            v = self.visible(p)
            if v:
                m.add_sample(ts, v)

    def resync_lg(self, lg, source="resync", allow_withdraw=True):
        """Reconcile the RIB against a RIPEstat looking-glass snapshot. Returns number of changes.
        The looking glass is a cross-check: RIS Live reports changes as they happen. Its answers can be wrong. On
        2026-10-20 it listed almost none of a prefix's routes for an hour, with current timestamps, then fell back
        to older data. From 2026-11-20 it was two days behind and listed none, then filled in again over a day, a
        few routes short for the last twelve hours of that. And it catches up with each peer's changes minutes after
        RIS Live reports them. So:
        - it never withdraws routes wholesale: an answer missing more than LG_MAX_WITHDRAW is incomplete;
        - a route that changed within LG_FRESH_S before its data is left as RIS Live has it (it showed such routes
          as withdrawn, or as they were, and RIS Live put them right again minutes later);
        - a route it withdrew comes back as soon as it lists the route again, even from data older than that
          withdrawal.
        `allow_withdraw`: False while RIPE's data looks unreliable, and for hours after an answer was incomplete or
        far behind (sanity.SourceHealth.lg_trusted): nothing is withdrawn then. How each answer looked is kept in
        lg_stats, for the data-sources panel and lg_trusted: `last_doubt` is when one last was incomplete, or more
        than LG_BEHIND_S behind."""
        latest = _parse_ts(lg.get("latest_time") or lg.get("query_time"))
        asked = _parse_ts(lg["query_time"]) if lg.get("query_time") else time.time()
        fresh = latest - LG_FRESH_S   # a route that changed after this is left as RIS Live has it
        prefix = lg["resource"] if "/" in str(lg.get("resource", "")) else None
        target = {}
        for rrc in lg.get("rrcs", []):
            coll = paths.collector_name(rrc["rrc"])
            for p in rrc.get("peers", []):
                pref = p.get("prefix") or prefix
                target[(pref, coll, p["peer"])] = (p["as_path"], p.get("community"), p.get("asn_origin"))
        changes = 0
        self.lg_peers_before = set(self.lg_peers)
        self.lg_peers.update(target.keys())
        for key, (asp, comm, _) in target.items():
            pref, coll, peer = key
            norm = paths.parse_str(asp)
            e = self.rib.get(pref, {}).get((coll, peer))
            back = e is not None and not e.path and key in self.lg_withdrawn   # withdrawn by the looking glass itself
            if e is None or back or (e.path != norm and e.ts < fresh):
                peer_asn = norm[0] if norm else None
                if self.apply(max(latest, e.ts) if back else latest, coll, peer, peer_asn, pref, "A", norm, comm,
                              source=source):
                    changes += 1
                self.lg_withdrawn.discard(key)
        stale_before = latest - self.cfg.stale_days * 86400
        self.stale_removed = getattr(self, "stale_removed", 0)
        for pref in [prefix] if prefix else list(self.rib):
            table = self.rib.get(pref, {})
            gone, stale = [], []
            for (coll, peer), e in list(table.items()):
                if not e.path or (pref, coll, peer) in target or e.ts >= fresh:
                    continue
                if (pref, coll, peer) in self.lg_peers_before:
                    gone.append((coll, peer, e))   # the looking glass used to show this route and no longer does
                elif self.cfg.stale_days > 0 and e.ts < stale_before:
                    stale.append((coll, peer, e))   # not refreshed for weeks and never confirmed by it: see below
            held = sum(1 for e in table.values() if e.path)
            listed = sum(1 for k in target if k[0] == pref)
            incomplete = len(gone) + len(stale) > LG_MAX_WITHDRAW
            now = time.time()
            before = self.lg_stats.get(pref, {})
            doubt = incomplete or asked - latest > LG_BEHIND_S
            self.lg_stats[pref] = {"at": now, "latest": latest, "asked": asked, "listed": listed, "held": held,
                                   "incomplete": incomplete,
                                   "last_incomplete": now if incomplete else before.get("last_incomplete"),
                                   "last_doubt": now if doubt else before.get("last_doubt")}
            if incomplete:
                log.warning("looking glass lists only %d of the %d routes held for %s: an incomplete answer, so "
                            "nothing is withdrawn from it (RIS Live reports real withdrawals as they happen)",
                            listed, held, pref)
                continue
            if not allow_withdraw:
                continue
            for coll, peer, e in gone:
                if self.apply(latest, coll, peer, e.peer_asn, pref, "W", None, source=source):
                    changes += 1
                    self.lg_withdrawn.add((pref, coll, peer))
            for coll, peer, e in stale:
                # a stale ("zombie") entry left over from a missed withdrawal: drop it so it doesn't skew counts
                # and the tree
                if self.apply(e.ts + 1, coll, peer, e.peer_asn, pref, "W", None, source="stale"):
                    changes += 1
                    self.stale_removed += 1
                    log.info("dropped stale route %s via %s/%s (last update %s): %s", pref, coll, peer,
                             time.strftime("%Y-%m-%d", time.gmtime(e.ts)), " ".join(map(str, e.path)))
        self.conn.commit()
        return changes


def _between(a, b):
    """How many RIS peers moved from one upstream to another going from mix `a` to mix `b` ({upstream: RIS peers}):
    what some lost and others gained, the smaller of the two. Peers that arrive from somewhere else (one of your peers,
    or nowhere) or leave for it aren't a move between upstreams: when a peer's leak ends, its RIS peers all go back to
    your upstreams, and that's the leak ending, not an upstream shift."""
    gained = sum(max(0, n - a.get(u, 0)) for u, n in b.items())
    lost = sum(max(0, n - b.get(u, 0)) for u, n in a.items())
    return min(gained, lost)


_NORM = {}


def _norm(prefix):
    """A prefix as config.normalize_prefix writes it (as RIS does), to match the allowed more-specifics however either
    was written. One that isn't a plain prefix comes back as it was: it matches none, and the checks go on."""
    if prefix not in _NORM:
        if len(_NORM) > 10000:
            _NORM.clear()
        try:
            _NORM[prefix] = config.normalize_prefix(prefix)
        except ValueError:
            _NORM[prefix] = prefix
    return _NORM[prefix]


def _span(sec):
    """A length of time in words: '45 s', '12 min', '2 h 05 min'."""
    sec = int(max(0, sec))
    if sec < 90:
        return f"{sec} s"
    if sec < 5400:
        return f"{round(sec / 60)} min"
    return f"{sec // 3600} h {sec % 3600 // 60:02d} min"


def close_open(engine, ts, note="data gap ended"):
    """Close outages/anomalies still open in a (gap-filler) engine at `ts`."""
    for m in engine.mons.values():
        if m.state == "down" and m.event_id:
            engine.conn.execute("UPDATE events SET end_ts=?, min_visible=?, title=title || ' (' || ? || ')' "
                                "WHERE id=?", (ts, m.min_vis, note, m.event_id))
    for a in engine.anomalies.values():
        if a["id"] is not None:   # (known from the live engine or the starting state: not this engine's to close)
            engine.conn.execute("UPDATE events SET end_ts=? WHERE id=? AND end_ts IS NULL", (ts, a["id"]))
    engine.conn.commit()


def for_gap(cfg, conn, peering, live, start):
    """An engine to fill a gap in the live engine's data from BGPlay (Service._fill_gaps): historical, its baselines
    as of `start`, and knowing everything `live` has open (its anomalies without their events, an outage without its
    event) plus whatever the gap's starting state shows (know_anomalies), so it reports only what begins inside the
    gap. Before 1.6.1 every gap fill reported what was already open all over again, as a short "(backfill)" event
    per RIS Live reconnect. What the live engine has closed since, or an earlier fill recorded, it finds in the
    database instead (Engine._recorded)."""
    f = Engine(cfg, conn, restore=False, peering=peering)
    f.historical = f.gap_fill = True
    f.seed_baseline(start)
    f.last_bucket = int(-(-start // f.B) * f.B)
    f.anomalies = {k: dict(copy.deepcopy(a), id=None) for k, a in live.anomalies.items()}
    f.known_filters = set(live.known_filters)
    for p, m in f.mons.items():
        lm = live.mons.get(p)
        if lm and lm.state == "down":   # an outage open across the gap isn't a new one
            m.state, m.event_id, m.event_sev, m.min_vis, m.ref_base = "down", None, lm.event_sev, lm.min_vis, lm.ref_base
            m.confirm, m.confirm_why = lm.confirm, lm.confirm_why
    return f


def _parse_ts(s):
    from datetime import datetime, timezone
    if isinstance(s, (int, float)):
        return float(s)
    return datetime.fromisoformat(s.replace("Z", "")).replace(tzinfo=timezone.utc).timestamp()
