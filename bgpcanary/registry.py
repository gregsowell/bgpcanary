"""Registry watch: IRR route objects, as-set membership, simulated upstream filters and RPKI.

Runs periodically (and on demand). Problems that can break propagation *before* it shows up in BGP -
a conflicting/stale route object, a route object claiming our ASN for someone else's space, being
dropped from an upstream's as-set, an upstream with no as-set, an invalid ROA - become events.
Changes to any of it are recorded as FYI events, so there is a history of who changed what and when.
"""
import asyncio
import hashlib
import ipaddress
import json
import logging
import re
import socket
import threading
import time

import httpx

from . import config, db, ripe

log = logging.getLogger("bgpcanary.registry")
IRR_HOST, IRR_PORT = "whois.radb.net", 43   # IRRd mirror of RADB, ARIN, LEVEL3, NTTCOM, ALTDB, RIPE, RPKI, ...
CONNECT_SECONDS = 20      # to connect to it
ANSWER_SECONDS = 60       # for its answer (expanding a big as-set can take it a while)
RETRY_SECONDS = (5, 20)   # a lookup that gets no answer is tried again after this long, and then this long...
MAX_RETRIES = 6           # ...but a check makes no more than this many extra tries in all, so it can't go on for hours
RETRY_MINUTES = 10        # until the next check, after one that didn't finish
PAGE_SECONDS = 30         # an as-set's page: for each answer, since someone is waiting...
PAGE_LIMIT = 75           # ...and for the lot (nginx gives up on a page after 120)
KV_TOGGLE = "registry_watch_enabled"
KV_SNAPSHOT = "registry_snapshot"
FYI_KINDS = ("irr_change", "asset_change", "filter_sim")


def enabled(cfg, conn):
    return bool(db.kv_get(conn, KV_TOGGLE, cfg.registry_watch))


class NoAnswer(Exception):
    """A lookup that whois.radb.net didn't answer, or not with a whole answer. It says nothing about what's registered
    then, so it must never pass for "not registered". str() is what happened, for the Registry page and the log."""

    def __init__(self, why, query=""):
        super().__init__(why)
        self.query = _plain(query)


def _plain(text, longest=200):
    """Someone else's words, for a page or the log: on one line, without control characters, and not too long."""
    return "".join(c for c in " ".join(text.split()) if c.isprintable())[:longest]


def _secs(n):
    return f"{n:.0f} second{'' if round(n) == 1 else 's'}"


def _whois(query, irrd=False, timeout=None):
    """Ask whois.radb.net, with IRRd's '!' commands if `irrd`, and return its answer. Raises NoAnswer unless it's a
    whole one. `timeout` is how long to wait for (the next part of) the answer."""
    timeout = timeout or ANSWER_SECONDS
    connect = min(timeout, CONNECT_SECONDS)
    try:
        s = socket.create_connection((IRR_HOST, IRR_PORT), timeout=connect)
    except socket.gaierror as ex:
        raise NoAnswer(f"the name {IRR_HOST} couldn't be looked up ({ex.strerror or ex})", query) from None
    except TimeoutError:
        raise NoAnswer(f"no connection to {IRR_HOST} on port {IRR_PORT} within {_secs(connect)}", query) from None
    except OSError as ex:
        raise NoAnswer(f"couldn't connect to {IRR_HOST} on port {IRR_PORT} ({ex.strerror or ex})", query) from None
    out = bytearray()
    try:
        s.settimeout(timeout)
        s.sendall((("!!\n" + query + "\n!q\n") if irrd else (query + "\r\n")).encode())
        while c := s.recv(65536):
            out += c
    except TimeoutError:
        raise NoAnswer(f"{IRR_HOST} stopped in the middle of its answer" if out else
                       f"{IRR_HOST} accepted the connection but didn't answer within {_secs(timeout)}", query) from None
    except OSError as ex:
        raise NoAnswer(f"{IRR_HOST} broke off the connection ({ex.strerror or ex})", query) from None
    finally:
        s.close()
    why = _unfinished(bytes(out), query)
    if why:
        raise NoAnswer(f"{IRR_HOST} {why}", query)
    return out.decode(errors="replace")


def _unfinished(raw, query):
    """What's wrong with an answer (bytes), or None if it's a whole one. IRRd answers each '!' command with
    'A<length in bytes>', the data and 'C'; or with 'C' (done, no data), 'D' (not found) or 'F <message>' (an error).
    Its answer to a plain query is text in whole lines, and an error in it starts with '%%'."""
    cut = "closed the connection in the middle of its answer"

    def error(line):
        """An error is a failed lookup, unless it's about the name that was asked for: an as-set's name can be
        anything (it comes from PeeringDB, or a link), and one that IRRd won't take is no as-set there."""
        said = _plain(re.sub(r"^(F |%+ ?(ERROR: ?)?)", "", line.decode(errors="replace"))).rstrip(". ")
        if query.startswith(("!r", "!g", "!6", "-i ")) or re.search("internal error|access denied", said, re.I):
            return f"answered with an error ({said})"

    if not raw.strip():
        return "closed the connection without answering"
    if not query.startswith("!"):
        if raw.startswith(b"%%"):
            return error(raw)
        return None if raw.endswith(b"\n") else cut
    i, answers = 0, 0
    while i < len(raw):
        end = raw.find(b"\n", i)
        line = raw[i:end if end >= 0 else len(raw)].strip()
        i = end + 1 if end >= 0 else len(raw)
        if not line:
            continue
        if line[:1] == b"A" and line[1:].isdigit():
            i += int(line[1:])
            if raw[i:i + 1] != b"C":
                return cut
            i = raw.find(b"\n", i) + 1 or len(raw)
        elif line not in (b"C", b"D"):
            why = error(line) if line[:1] in (b"F", b"%") else f"gave an answer that isn't one ({_plain(line.decode(errors='replace'))})"
            if why:
                return why
        answers += 1
    return None if answers > query.count("\n") else cut   # (one for each command)


def _irrd_data(raw):
    """Payload of an IRRd '!' response ('A<len>\\n...\\nC'), or '' for D/C/F."""
    raw = raw.lstrip()
    if not raw.startswith("A"):
        return ""
    head, _, rest = raw.partition("\n")
    return rest[:int(head[1:])]


def _objects(text):
    """Parse RPSL text into [{attr: value-or-list, '_text': raw}]"""
    out = []
    for block in text.strip().split("\n\n"):
        if not block.strip() or block.lstrip().startswith("%"):
            continue
        obj, last = {"_text": block.strip()}, None
        for line in block.splitlines():
            if line.startswith((" ", "\t", "+")) and last:
                obj[last] = (obj[last] if isinstance(obj[last], str) else " ".join(obj[last])) + " " + line.strip()
                continue
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k, v = k.strip().lower(), v.split("#")[0].strip() if k.strip().lower() == "source" else v.strip()
            if k in obj:
                obj[k] = (obj[k] if isinstance(obj[k], list) else [obj[k]]) + [v]
            else:
                obj[k] = v
            last = k
        out.append(obj)
    return out


def _first(v):
    return v[0] if isinstance(v, list) else (v or "")


def _by(mnt):
    return f" (maintainer {mnt})" if mnt else ""


def _asn(origin):
    """A route object's origin as a number: "AS64500" -> 64500 (None for anything else)."""
    m = re.fullmatch(r"AS(\d{1,10})", origin or "", re.I)
    return int(m.group(1)) if m else None


def _object_check(row, asn, allowed):
    """What a route object for one of your prefixes (a row of the report's objects) says, as a check, or None: another
    network's route object for the prefix or a more-specific of it conflicts, unless it's one of the allowed
    more-specifics, {(prefix, asn)}. Marks the row allowed or not."""
    route, origin, src, rel, p = row["route"], row["origin"], row["source"], row["rel"], row["prefix"]
    row["allowed"] = rel == "more-specific" and (str(ipaddress.ip_network(route, strict=False)), _asn(origin)) in allowed
    if row["allowed"]:   # (that AS may announce it: see Engine._anomaly_counts)
        return {"name": "Route object for an allowed more-specific", "status": "pass",
                "msg": f"{src} has route {route} with origin {origin}, which is allowed to announce it (Allowed "
                       f"more-specifics, under Settings › Detection & data sources)",
                "key": None, "severity": None, "detail": {}, "prefix": p}
    if origin == f"AS{asn}" or rel not in ("exact", "more-specific"):
        return None
    if src == "RPKI" and _asn(origin) == 0:   # a ROA for AS0: nobody may announce it. The RPKI check says if that's you
        return None
    if src == "RPKI":   # generated from a ROA: there's no maintainer, the ROA itself must change
        m = re.search(r"Trust Anchor:\s*(\S+)", row["text"], re.I)
        ta = m.group(1) if m else ""
        msg = (f"RPKI ROA authorizes {origin} to originate {route}. The ROA"
               f"{f' (trust anchor {ta.upper()})' if ta else ''} is turned into this route object "
               f"automatically, so filters built from {origin}'s records accept {route} as {origin}'s "
               f"space. If {origin} shouldn't originate it any more (for example you moved it to your "
               f"own ASN), have the address holder remove that ROA in their RIR's RPKI portal; there is "
               f"no IRR object to delete. If {origin} is meant to announce it too, this is expected.")
    else:
        msg = (f"{src} has route {route} with origin {origin}{_by(row['mnt'])}. Filters built from "
               f"{origin}'s records will treat this as {origin}'s space; it can block or wrongly permit "
               f"your route. Ask the maintainer to delete it.")
    return {"name": "Conflicting route object", "status": "fail", "msg": msg,
            "key": f"reg|conflict|{src}|{route}|{origin}", "severity": "warning", "detail": {"object": row["text"]},
            "prefix": p}


def _ours(obj, net, asn):
    """Whether this is an IRR route object for exactly the prefix `net` with your ASN as its origin."""
    try:
        return (ipaddress.ip_network(_first(obj.get("route") or obj.get("route6")), strict=False) == net
                and _asn(_first(obj.get("origin"))) == asn and _first(obj.get("source")).upper() != "RPKI")
    except ValueError:
        return False


def _why_invalid(asn, roas):
    """Which of the ROAs that cover your route make it RPKI-invalid, in a sentence. `roas` as RIPEstat gives them:
    [{"prefix", "origin", "max_length"}]."""
    covers = []
    for r in roas:
        try:
            net = ipaddress.ip_network(r["prefix"], strict=False)
            covers.append((int(str(r["origin"]).upper().removeprefix("AS")), net, int(r.get("max_length") or net.prefixlen)))
        except (AttributeError, KeyError, TypeError, ValueError):
            continue
    ours = [c for c in covers if c[0] == asn]
    if ours:   # right AS, but your prefix is longer than it allows
        _, net, longest = max(ours, key=lambda c: c[2])
        return f"The ROA for AS{asn} that covers it ({net}) only allows prefixes down to a /{longest}, its max length."
    if not covers:
        return f"The ROA that covers it isn't for AS{asn}."
    if len(covers) == 1:
        origin, net, _ = covers[0]
        return f"The ROA that covers it ({net}) is for " + (f"AS{origin}, not AS{asn}." if origin else
                                                            "AS0, which means that nobody may announce it.")
    names = [f"AS{origin} ({net})" for origin, net, _ in covers]
    more = f" and {len(names) - 5} more" if len(names) > 5 else ""
    return f"The ROAs that cover it are for {', '.join(names[:5])}{more}, not AS{asn}."


def _members(obj):
    v = obj.get("members", [])
    v = v if isinstance(v, list) else [v]
    return {m.strip().upper() for x in v for m in x.replace(",", " ").split()}


def _fp(obj):
    return hashlib.sha1(obj["_text"].encode()).hexdigest()[:12]


class RegistryWatch:
    def __init__(self, svc):
        self.svc = svc
        self.cfg = svc.cfg
        self.last_run = None   # the last check that finished
        self.failed = None     # {"ts", "why"} if the one after it didn't
        self.next_run = 0      # when the next one is due (service._registry_loop)
        self.running = False
        self.retries = 0       # extra tries made in this check
        self.report = None     # dict for the Registry page
        self.peeringdb = {}    # asn -> (ts, [as-set names])

    async def _q(self, query, irrd=False):
        """Ask whois.radb.net. A lookup that gets no answer is tried again before this raises NoAnswer."""
        for wait in RETRY_SECONDS:
            try:
                return await asyncio.to_thread(_whois, query, irrd)
            except NoAnswer as ex:
                if self.retries >= MAX_RETRIES:
                    raise
                self.retries += 1
                log.info("registry check: %s (lookup: %s). Trying it again in %s seconds", ex, ex.query, wait)
            await asyncio.sleep(wait)
        return await asyncio.to_thread(_whois, query, irrd)

    async def _pdb_assets(self, asn):
        """The as-sets that AS<asn> names in PeeringDB, or None if that isn't known: PeeringDB didn't answer (or
        turned the lookup away, as it does with too many of them) and hadn't before."""
        c = self.peeringdb.get(asn)
        if c and time.time() - c[0] < 86400:
            return c[1]
        sets = []
        try:
            async with httpx.AsyncClient(timeout=30) as cl:
                r = await cl.get("https://www.peeringdb.com/api/net", params={"asn": asn})
                if r.status_code != 404:   # (404, with an empty list: a network that isn't in PeeringDB)
                    r.raise_for_status()
                for net in r.json()["data"]:
                    for tok in (net.get("irr_as_set") or "").replace(",", " ").split():
                        sets.append(tok.split("::")[-1])
        except Exception as ex:
            log.warning("peeringdb lookup AS%s failed: %s", asn, ex)
            return c[1] if c else None
        self.peeringdb[asn] = (time.time(), sets)
        return sets

    # ------------------------------------------------------------------ the checks
    async def collect(self):
        """One check: every lookup, and what each of them says. Raises NoAnswer if whois.radb.net doesn't answer."""
        asn = self.cfg.asn
        nets = {p: ipaddress.ip_network(p) for p in self.cfg.prefixes}
        rep = {"ts": time.time(), "checks": [], "objects": [], "foreign": [], "assets": [], "filters": [], "rpki": [],
               "unknown": []}   # the event keys (or, ending in "|", what they start with) this check can't judge

        def check(name, status, msg, key=None, severity=None, detail=None, prefix=None):
            rep["checks"].append({"name": name, "status": status, "msg": msg, "key": key, "severity": severity,
                                  "detail": detail or {}, "prefix": prefix})

        # 1. route objects covering our prefixes (exact, less- and more-specific), every registry
        allowed = config.allowed_pairs(self.cfg.allowed_more_specifics)
        hidden = set()   # your prefixes whose route object is RPKI-invalid: it's left out of what filters are built from
        for p, net in nets.items():
            objs = _objects(_irrd_data(await self._q(f"!r{p},L", irrd=True)))
            objs += _objects(_irrd_data(await self._q(f"!r{p},M", irrd=True)))
            if not any(_ours(o, net, asn) for o in objs):
                # whois.radb.net leaves RPKI-invalid route objects out unless it's told not to (!f, for one connection):
                # yours may be one of those, and then it isn't missing, and nobody removed it
                raw = await self._q(f"!fno-rpki-filter\n!r{p},L", irrd=True)
                objs += [o for o in _objects((_irrd_multi(raw) or [""])[-1]) if _ours(o, net, asn)]
            ours_ok = []
            for o in objs:
                route, origin, src = _first(o.get("route") or o.get("route6")), _first(o.get("origin")).upper(), _first(o.get("source")).upper()
                try:
                    rnet = ipaddress.ip_network(route, strict=False)
                except ValueError:
                    continue
                rel = "exact" if rnet == net else ("more-specific" if rnet.subnet_of(net) else "covering")
                rpki = _first(o.get("rpki-ov-state")) or ("n/a" if src == "RPKI" else "")
                row = {"prefix": p, "route": route, "origin": origin, "source": src, "rel": rel, "rpki": rpki,
                       "mnt": _first(o.get("mnt-by")), "modified": _first(o.get("last-modified")),
                       "descr": _first(o.get("descr")), "fp": _fp(o), "text": o["_text"]}
                rep["objects"].append(row)
                if origin == f"AS{asn}" and rel == "exact" and src != "RPKI":
                    ours_ok.append(row)
                c = _object_check(row, asn, allowed)
                if c:   # (judged again when the allowed more-specifics change: _rejudge)
                    row["check"] = len(rep["checks"])
                    rep["checks"].append(c)
            if ours_ok:
                bad = [r for r in ours_ok if r["rpki"] and r["rpki"] != "valid"]
                note = f"; RPKI state not valid in {', '.join(r['source'] for r in bad)}" if bad else ""
                if any(r["rpki"].startswith("invalid") for r in ours_ok):
                    hidden.add(p)
                    note = f", but it's RPKI-invalid, so {IRR_HOST} leaves it out of the answers that filters are built from"
                check("Route object for your prefix", "warn" if bad else "pass",
                      f"{p}: origin AS{asn} registered in " + ", ".join(sorted({r['source'] for r in ours_ok})) + note,
                      prefix=p)
            else:
                check("Route object for your prefix", "fail",
                      f"No IRR route object for {p} with origin AS{asn}. Most transit filters are built from IRR, "
                      f"so providers may reject the route.", key=f"reg|noroute|{p}", severity="warning", prefix=p)

        # 2. route objects that claim OUR ASN for space that isn't ours (monitored prefixes + owned_space)
        mine = list(nets.values()) + [ipaddress.ip_network(x, strict=False) for x in self.cfg.owned_space]
        for o in _objects(await self._q(f"-i origin AS{asn}")):
            route, src = _first(o.get("route") or o.get("route6")), _first(o.get("source")).upper()
            if src == "RPKI":
                continue  # derived from ROAs the address holder created - not an IRR claim someone typed in
            try:
                rnet = ipaddress.ip_network(route, strict=False)
            except ValueError:
                continue
            if any(rnet.version == n.version and (rnet == n or rnet.subnet_of(n)) for n in mine):
                continue
            rep["foreign"].append({"route": route, "source": src, "mnt": _first(o.get("mnt-by")),
                                   "modified": _first(o.get("last-modified")), "text": o["_text"]})
        if len(rep["foreign"]) > 20:
            # a network with lots of space it hasn't listed: one summary instead of one warning per object
            ex = ", ".join(f"{f['route']} ({f['source']})" for f in rep["foreign"][:10])
            check("Route object claiming your ASN", "warn",
                  f"{len(rep['foreign'])} IRR route objects claim AS{asn} for space outside your monitored prefixes, "
                  f"e.g. {ex}. If this is space you hold, add it under 'Other address space you hold' in "
                  f"Settings > Monitoring so only unexpected objects are reported.",
                  key="reg|foreign|summary", severity="info", detail={"count": len(rep["foreign"])})
        else:
            for f in rep["foreign"]:
                check("Route object claiming your ASN", "fail",
                      f"{f['source']} has route {f['route']} with origin AS{asn}{_by(f['mnt'])}, but it "
                      f"isn't in your monitored or owned space. Someone can use it to get a hijack of {f['route']} "
                      f"past IRR filters using your ASN.",
                      key=f"reg|foreign|{f['source']}|{f['route']}", severity="warning", detail={"object": f["text"]})
        if not rep["foreign"]:
            check("Route object claiming your ASN", "pass", f"No IRR route objects claim AS{asn} for space outside "
                  f"{', '.join(self.cfg.prefixes)}")

        # 3. as-sets that list our ASN directly
        for o in _objects(await self._q(f"-i members AS{asn}")):
            name, src = _first(o.get("as-set")).upper(), _first(o.get("source")).upper()
            if not name:
                continue
            rep["assets"].append({"name": name, "source": src, "mnt": _first(o.get("mnt-by")),
                                  "modified": _first(o.get("last-modified")), "fp": _fp(o)})

        # 4. simulate the prefix filter each upstream's transits would build
        async def irr_prefixes(a):
            """IPv4 (!g) + IPv6 (!6) prefixes registered with origin AS<a> - what bgpq4-style tools build from."""
            v4 = _irrd_data(await self._q(f"!gAS{a}", irrd=True)).split()
            v6 = _irrd_data(await self._q(f"!6AS{a}", irrd=True)).split()
            return {str(ipaddress.ip_network(x, strict=False)) for x in v4 + v6 if "/" in x}

        our_prefixes = await irr_prefixes(asn)
        for u in self.cfg.expected_upstreams:
            sets = await self._pdb_assets(u)
            if sets is None:
                rep["unknown"].append(f"reg|filter|{u}|")
                rep["filters"].append({"upstream": u, "set": None, "includes_asn": False, "includes_prefix": False,
                                       "via": "unknown"})
                check("Upstream filter simulation", "warn", f"PeeringDB didn't answer, so the as-set AS{u} gives its "
                      f"transits to filter on couldn't be looked up this time. The next check asks again.")
                continue
            if not sets:
                bare = await irr_prefixes(u)
                inc = [p for p in self.cfg.prefixes if p in bare]
                # as-sets named after this upstream that already list us (exist, but nobody is told to use them)
                unlisted = [a for a in rep["assets"] if a["name"].startswith(f"AS{u}:")]
                row = {"upstream": u, "set": None, "includes_asn": False, "includes_prefix": bool(inc),
                       "via": "bare ASN", "unregistered_sets": [f"{a['name']} ({a['source']})" for a in unlisted]}
                rep["filters"].append(row)
                if unlisted:
                    names = ", ".join(row["unregistered_sets"])
                    msg = (f"AS{u} has no as-set in PeeringDB, but {names} lists AS{asn}. Transits only use an "
                           f"as-set when AS{u} tells them to, so filters built from AS{u}'s records "
                           + ("include" if inc else "do NOT include") + f" your prefix. Ask AS{u} to put {names} "
                           f"(or a parent set that includes it) in its PeeringDB 'IRR as-set' field and give it to each "
                           f"of its transit providers.")
                else:
                    msg = (f"AS{u} publishes no IRR as-set in PeeringDB. Its transits can only build filters from "
                           f"AS{u}'s own route objects, which " + ("include" if inc else "do NOT include")
                           + f" your prefix. Ask AS{u} to create an as-set containing AS{asn} and register it with "
                           f"every transit.")
                check("Upstream filter simulation", "warn", msg, key=f"reg|filter|{u}|noset", severity="info",
                      detail=row)
                continue
            for sname in sets:
                members = set(_irrd_data(await self._q(f"!i{sname},1", irrd=True)).split())
                has_asn = f"AS{asn}" in members
                inc = [p for p in self.cfg.prefixes if has_asn and p in our_prefixes]
                row = {"upstream": u, "set": sname, "includes_asn": has_asn, "includes_prefix": bool(inc),
                       "via": "as-set", "set_size": len(members)}
                rep["filters"].append(row)
                if has_asn and inc:
                    check("Upstream filter simulation", "pass",
                          f"{sname} (AS{u}'s as-set in PeeringDB) includes AS{asn}, and IRR has your prefix -> a filter "
                          f"built from it would accept {', '.join(inc)}")
                elif has_asn and hidden:   # (no notice of its own: the RPKI one says what to fix)
                    check("Upstream filter simulation", "fail",
                          f"A transit filter built from {sname} (AS{u}'s as-set) would reject your prefix while your route "
                          f"is RPKI-invalid: {IRR_HOST} leaves its route object out.")
                else:
                    why = (f"{sname} doesn't include AS{asn}" if not has_asn
                           else f"IRR has no route object for your prefix with origin AS{asn}")
                    check("Upstream filter simulation", "fail",
                          f"A transit filter built from {sname} (AS{u}'s as-set) would reject your prefix: {why}.",
                          key=f"reg|filter|{u}|{sname}", severity="info", detail=row)

        # 5. RPKI
        for p in self.cfg.prefixes:
            try:
                d = await ripe.stat("rpki-validation", self.svc.sourceapp, resource=f"AS{asn}", prefix=p)
                st, roas = str(d.get("status")), d.get("validating_roas") or []
                if st not in ("valid", "unknown") and not st.startswith("invalid"):
                    raise ValueError(f"no RPKI state in its answer (status: {_plain(st, 40)})")
            except Exception as ex:
                log.warning("rpki-validation %s failed: %s", p, ex)
                rep["unknown"].append(f"reg|rpki|{p}")
                check("RPKI", "warn", f"RIPEstat didn't answer, so {p} couldn't be checked this time. The next check asks "
                      f"again.", prefix=p)
                continue
            rep["rpki"].append({"prefix": p, "status": st, "roas": roas})
            if st == "valid":
                check("RPKI", "pass", f"{p} origin AS{asn} is RPKI-valid ({len(roas)} ROA{'s' if len(roas) != 1 else ''})",
                      prefix=p)
            elif st == "unknown":
                check("RPKI", "fail", f"{p} origin AS{asn} is RPKI-unknown. Create a ROA so networks can validate it.",
                      key=f"reg|rpki|{p}", severity="warning", prefix=p)
            else:   # "invalid_asn" (a ROA for another AS covers it) or "invalid_length" (longer than yours allows)
                check("RPKI", "fail", f"{p} origin AS{asn} is RPKI-invalid. Networks that check RPKI, many of the large "
                      f"ones, reject it. {_why_invalid(asn, roas)} To fix it, create a ROA for {p} with origin AS{asn} in "
                      f"your RIR's RPKI portal, or ask whoever holds the address space to.",
                      key=f"reg|rpki|{p}", severity="critical", prefix=p)
        return rep

    # ------------------------------------------------------------------ events + change tracking
    async def run(self):
        """One check, unless one is running or the watch is off. One that doesn't finish changes nothing: the last
        results and the open notices stay, the page says what happened, and the next check comes sooner."""
        if self.running:
            return
        conn, every = self.svc.aconn, max(self.cfg.registry_minutes, 10) * 60
        self.next_run = time.time() + every
        if not enabled(self.cfg, conn):
            self.close_all()
            self.failed = None
            return
        self.running, self.retries = True, 0
        try:
            rep = await self.collect()
        except NoAnswer as ex:
            self.failed = {"ts": time.time(), "why": str(ex)}
            self.next_run = time.time() + RETRY_MINUTES * 60
            log.warning("registry check didn't finish: %s (lookup: %s). The next try is in %d minutes", ex, ex.query,
                        RETRY_MINUTES)
            return
        except Exception:
            self.failed = {"ts": time.time(), "why": "an unexpected error, which the service log has in full"}
            log.exception("registry check failed")
            return
        finally:
            self.running = False
        self.next_run = time.time() + every
        if not enabled(self.cfg, conn):   # (turned off while the lookups ran: its notices are closed already)
            return
        self.failed = None
        self._rejudge(rep)   # (the allowed more-specifics may have changed on a page while the lookups ran)
        self.report, self.last_run = rep, rep["ts"]
        now = time.time()
        self._sync_events(rep, now)
        # change history (point FYI events); first run only records a baseline
        prev = db.kv_get(conn, KV_SNAPSHOT)
        snap = {"objects": {f"{o['source']}|{o['route']}|{o['origin']}": {"fp": o["fp"], "mnt": o["mnt"],
                                                                         "text": o["text"]} for o in rep["objects"]},
                # large unlisted holdings are summarised; don't track (or diff) thousands of objects
                "foreign": ({f"{o['source']}|{o['route']}": o["text"] for o in rep["foreign"]}
                            if len(rep["foreign"]) <= 200 else {}),
                "assets": {f"{a['source']}|{a['name']}": a["fp"] for a in rep["assets"]}}
        if prev:
            self._diff(prev, snap, now)
        db.kv_set(conn, KV_SNAPSHOT, snap)
        conn.commit()

    def _rejudge(self, rep):
        """Judge a report's route objects again against the allowed more-specifics as they are now (no lookups)."""
        allowed = config.allowed_pairs(self.cfg.allowed_more_specifics)
        for row in rep["objects"]:
            if row.get("check") is not None:
                rep["checks"][row["check"]] = _object_check(row, self.cfg.asn, allowed)

    def apply_allowed(self):
        """After the allowed more-specifics changed on a page: judge the last check's route objects again, so the
        Registry page agrees at once, and open or close their notices to match (quietly for one that's allowed
        now). A check that's running judges its own when it's done, if it finishes."""
        if not self.report or not enabled(self.cfg, self.svc.aconn):
            return
        self._rejudge(self.report)
        self._sync_events(self.report, time.time())

    def _sync_events(self, rep, now):
        """Open an event for each problem the report has that isn't open yet, and close those it no longer has. The
        ones it couldn't judge (a lookup that got no answer) stay as they are. One whose severity changed is another
        problem now (no ROA before, the wrong one now): it gets an event of its own, so that it's alerted and starts
        when it happened."""
        eng = self.svc.engine
        current = {}
        for c in rep["checks"]:
            if c["key"]:
                current[c["key"]] = c
        open_now = {k: a for k, a in eng.anomalies.items() if k.startswith("reg|")}
        for key, c in current.items():
            a = open_now.get(key)
            change = config._SEV[c["severity"]] - config._SEV.get(a["sev"], 0) if a else 0
            if a and not change:   # still open: keep its wording current (it can change between releases)
                row = eng.conn.execute("SELECT detail FROM events WHERE id=?", (a["id"],)).fetchone()
                d = json.loads(row[0] or "{}") if row else {}
                if row and d.get("note") != c["msg"]:
                    d["note"] = c["msg"]
                    eng.conn.execute("UPDATE events SET detail=?, title=? WHERE id=?",
                                     (json.dumps(d), c["msg"].split(". ")[0][:180], a["id"]))
                continue
            if change > 0:   # worse: nothing was fixed, so no "resolved" alert
                eng.close_quietly(key, now)
            elif change < 0:
                eng._close_event(a["id"], now)
            eid = eng._new_event(c["key"].split("|")[1] == "filter" and "filter_sim" or "registry", c["severity"],
                                 c["prefix"] or self.cfg.prefixes[0], now, c["msg"].split(". ")[0][:180],
                                 {"ext_key": key, "note": c["msg"], **{k: v for k, v in c["detail"].items()
                                                                        if k != "object"},
                                  "object": c["detail"].get("object")})
            eng.anomalies[key] = {"id": eid, "zero_since": None, "sev": c["severity"]}
        unknown = rep.get("unknown", ())
        for key, a in open_now.items():
            if key not in current and not any(key == u or (u[-1] == "|" and key.startswith(u)) for u in unknown):
                if eng.allowed_key(key):   # a route object of an allowed more-specific: nothing was fixed, no alert
                    eng.close_quietly(key, now)
                    continue
                eng._close_event(a["id"], now)
                del eng.anomalies[key]
        eng.conn.commit()

    def _diff(self, prev, snap, now):
        eng, p0 = self.svc.engine, self.cfg.prefixes[0]
        for kind, label in (("objects", "route object"), ("foreign", "route object claiming your ASN")):
            a, b = prev.get(kind, {}), snap.get(kind, {})
            for k in b.keys() - a.keys():
                src, route, *origin = k.split("|")
                eng._new_event("irr_change", "info", p0, now,
                               f"{src}: {label} {route}{' origin ' + origin[0] if origin else ''} added",
                               {"change": "added", "object": b[k]["text"] if isinstance(b[k], dict) else b[k]},
                               end_ts=now)
            for k in a.keys() - b.keys():
                src, route, *origin = k.split("|")
                eng._new_event("irr_change", "info", p0, now,
                               f"{src}: {label} {route}{' origin ' + origin[0] if origin else ''} removed",
                               {"change": "removed", "object": a[k]["text"] if isinstance(a[k], dict) else a[k]},
                               end_ts=now)
            for k in a.keys() & b.keys():
                fa = a[k]["fp"] if isinstance(a[k], dict) else hashlib.sha1(a[k].encode()).hexdigest()
                fb = b[k]["fp"] if isinstance(b[k], dict) else hashlib.sha1(b[k].encode()).hexdigest()
                if fa != fb:
                    src, route, *origin = k.split("|")
                    eng._new_event("irr_change", "info", p0, now,
                                   f"{src}: {label} {route}{' origin ' + origin[0] if origin else ''} modified",
                                   {"change": "modified",
                                    "before": a[k]["text"] if isinstance(a[k], dict) else a[k],
                                    "object": b[k]["text"] if isinstance(b[k], dict) else b[k]}, end_ts=now)
        a, b = prev.get("assets", {}), snap.get("assets", {})
        for k in b.keys() - a.keys():
            src, name = k.split("|", 1)
            eng._new_event("asset_change", "info", p0, now, f"AS{self.cfg.asn} added to as-set {name} ({src})",
                           {"change": "added", "as_set": name, "source": src}, end_ts=now)
        for k in a.keys() - b.keys():
            src, name = k.split("|", 1)
            eng._new_event("asset_change", "info", p0, now, f"AS{self.cfg.asn} removed from as-set {name} ({src})",
                           {"change": "removed", "as_set": name, "source": src}, end_ts=now)

    def close_all(self):
        eng = self.svc.engine
        for key in [k for k in eng.anomalies if k.startswith("reg|")]:
            a = eng.anomalies.pop(key)
            eng.conn.execute("UPDATE events SET end_ts=? WHERE id=? AND end_ts IS NULL", (time.time(), a["id"]))
        eng.conn.commit()


# ---------------------------------------------------------------------- as-set details (Registry page links)
_ASSET_CACHE = {}   # (name, source) -> (ts, detail)
_ASSET_LOCK = threading.Lock()   # lookups run in worker threads


def _irrd_multi(raw):
    """The payload of each answer ('' for empty) to several IRRd '!' commands asked in one session."""
    out, i = [], 0
    while i < len(raw):
        if raw[i] == "A":
            nl = raw.index("\n", i)
            n = int(raw[i + 1:nl])
            out.append(raw[nl + 1:nl + 1 + n])
            i = nl + 1 + n
        elif raw[i] in "CDF":
            if raw[i] in "DF":
                out.append("")
            nl = raw.find("\n", i)
            i = len(raw) if nl < 0 else nl + 1
        else:
            i += 1
    return out


def asset_detail(name, source, my_asn, upstreams=(), max_lookups=80):
    """Everything the Registry page shows for one as-set: the RPSL object (from `source`), its direct
    members, the full recursive expansion, and the chain of nested sets through which `my_asn` is included.
    Raises NoAnswer if whois.radb.net doesn't answer."""
    name, source = name.upper(), (source or "").upper()
    key = (name, source)
    with _ASSET_LOCK:
        hit = _ASSET_CACHE.get(key)
    if hit and time.time() - hit[0] < 3600:
        return hit[1]
    ends = time.monotonic() + PAGE_LIMIT

    def ask(query, irrd=False):
        return _whois(query, irrd, max(1, min(PAGE_SECONDS, ends - time.monotonic())))
    src_cmd = [f"!s{source}"] if source else []
    text = ask(f"-s {source} {name}" if source else name)
    objs = [o for o in _objects(text) if _first(o.get("as-set")).upper() == name]
    obj = objs[0] if objs else {}
    payloads = _irrd_multi(ask("\n".join(src_cmd + [f"!i{name}"]), irrd=True))
    direct = payloads[-1].split() if payloads else []
    expanded = sorted({m for m in _irrd_data(ask(f"!i{name},1", irrd=True)).split() if m.startswith("AS")
                       and m[2:].isdigit()}, key=lambda a: int(a[2:]))
    me = f"AS{my_asn}"
    # breadth-first search through nested sets for the chain that pulls in our ASN
    chain, seen, queue, lookups = None, {name}, [[name]], 0
    if me in direct:
        chain = [name, me]
    while queue and chain is None and lookups < max_lookups and time.monotonic() < ends:
        path = queue.pop(0)
        members = direct if len(path) == 1 else _irrd_data(ask(f"!i{path[-1]}", irrd=True)).split()
        lookups += 0 if len(path) == 1 else 1
        if me in members:
            chain = path + [me]
            break
        for m in members:
            if ":" in m or m.upper().startswith("AS-"):
                if m.upper() not in seen:
                    seen.add(m.upper())
                    queue.append(path + [m.upper()])
    detail = {
        "name": name, "source": source or _first(obj.get("source")),
        "descr": _first(obj.get("descr")), "mnt": _first(obj.get("mnt-by")),
        "modified": _first(obj.get("last-modified")), "created": _first(obj.get("created")),
        "text": obj.get("_text", text.strip()[:4000]),
        "direct": direct, "direct_sets": [m for m in direct if ":" in m or m.upper().startswith("AS-")],
        "expanded": expanded, "includes_me": me in expanded, "chain": chain,
        "upstreams_in": [f"AS{u}" for u in upstreams if f"AS{u}" in expanded],
        "fetched": time.time(),
    }
    with _ASSET_LOCK:
        if len(_ASSET_CACHE) >= 500:   # bounded: drop the oldest lookups
            for k in sorted(_ASSET_CACHE, key=lambda k: _ASSET_CACHE[k][0])[:100]:
                _ASSET_CACHE.pop(k, None)
        _ASSET_CACHE[key] = (time.time(), detail)
    return detail
