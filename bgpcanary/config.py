"""Configuration loading (TOML)."""
import ipaddress
import logging
import os
import re
import secrets
import time
import tomllib
from dataclasses import dataclass, field

DEFAULT_PATH = os.environ.get("BGPCANARY_CONFIG", "/etc/bgpcanary/config.toml")


@dataclass
class EmailCfg:
    enabled: bool = False
    smtp_host: str = "localhost"
    smtp_port: int = 587
    starttls: bool = True
    ssl: bool = False
    tls_verify: bool = True   # False: don't check the server's certificate (your own server with a self-signed one)
    username: str = ""
    password: str = ""
    sender: str = "bgpcanary@localhost"
    recipients: list = field(default_factory=list)


@dataclass
class WebhookCfg:
    url: str
    format: str = "slack"  # slack | teams | json
    name: str = ""
    enabled: bool = True


@dataclass
class Config:
    asn: int
    prefixes: list
    expected_upstreams: list
    peers: list         # neighbours that are peers, not transit (private peering; exchange members are found in PeeringDB)
    customers: list     # networks you sell transit to: your ASN in front of theirs in a path is expected
    owned_space: list
    max_unmonitored: int
    db_path: str
    listen_host: str
    listen_port: int
    secret_key: str
    site_name: str
    bucket_seconds: int
    outage_threshold_pct: float
    recover_threshold_pct: float
    sustain_seconds: int
    shift_pct: float
    shift_window_seconds: int
    shift_quiet_seconds: int
    upstream_down_pct: float
    transit_lost_check: bool        # watch the transits behind your upstreams (Engine._detect_transit_lost)
    transit_lost_min_pct: float     # ...that usually carry at least this share of a prefix's RIS peers
    transit_lost_pct: float         # ...for one carrying at most this share of its usual peers
    transit_lost_warn_minutes: int  # ...which turns from info to a warning once it lasts this long
    loss_alert_pct: float
    exchange_loss_pct: float
    peer_leak_pct: float
    baseline_hours: int
    reconcile_minutes: int
    ris_live_alert_minutes: int   # the "RIS Live stopped" warning, once cut off from RIS Live this long
    stale_days: int
    backfill_days: int
    transit_filter_check: bool
    transit_filter_min_peers: int
    transit_filter_minutes: int
    transit_filter_clear_hours: int   # a notice clears once the transit has been seen carrying you this long
    transit_filter_ignore: list       # known filters from the config file (transit.parse_known), never reported
    registry_watch: bool
    registry_minutes: int
    covering_ignore: list
    covering_min_length: int
    allowed_more_specifics: list   # "198.51.100.128/25 AS64505": a more-specific of yours that AS may originate
    control_prefixes: list   # well-known prefixes of other networks: RIS losing them too = a RIPE data problem
    raw_retention_days: int
    rv_configured: list      # the Route Views collectors as configured (the file, or Settings): read rv_servers
    rv_poll_minutes: int
    probe_targets: list
    probe_minutes: int
    probe_on_event: bool
    rv_followup_change_pct: float
    confirm_outages: bool    # check an outage against Route Views (and Atlas) before alerting it as critical
    rv_replace_dead: bool    # replace a collector that stopped working for everyone (collectors.py)
    rv_replace_days: int     # ...once it has failed every try for this many days
    alert_min_severity: str
    alert_kinds: dict   # alert type -> ALERT_MODES choice (saved in the UI; missing = from alert_min_severity)
    base_url: str
    email: EmailCfg
    webhooks: list
    rv_swaps: dict = field(default_factory=dict)   # dead collector -> what replaced it (None: dropped); collectors.py

    @property
    def rv_servers(self):
        """The Route Views collectors to ask: the configured ones, with any that stopped working for everyone replaced
        (collectors.py). Setting it sets the configured list."""
        return swapped(self.rv_configured, self.rv_swaps)

    @rv_servers.setter
    def rv_servers(self, value):
        self.rv_configured = list(value)

    def prefix_nets(self):
        return [ipaddress.ip_network(p) for p in self.prefixes]

    @property
    def configured(self):
        """False until an ASN and at least one prefix are set (fresh install -> first-run setup page)."""
        return bool(self.asn) and bool(self.prefixes)


def swapped(servers, swaps):
    """`servers` with each collector in `swaps` replaced, in its place, by what replaced it (and that by what replaced
    it, if it went too), or left out when nothing did. A collector is listed once."""
    out = []
    for s in servers:
        seen = set()
        while s in swaps and s not in seen:
            seen.add(s)
            s = swaps[s]
            if not s:
                break
        if s and s not in out:
            out.append(s)
    return out


def plain_prefix(p, strict=False):
    """A plain IPv4/IPv6 network (ValueError otherwise). Like plain_ip, it rejects IPv6 zone suffixes
    ('2001:db8::%x/64'), which ipaddress accepts but which aren't part of a prefix: prefixes end up in Route Views
    and IRR commands, which must only ever get the plain prefix."""
    n = ipaddress.ip_network(str(p).strip(), strict=strict)
    if getattr(n.network_address, "scope_id", None):
        raise ValueError(f"{str(p)[:60]!r} has a zone suffix")
    return n


def normalize_prefix(p: str) -> str:
    return str(plain_prefix(p))


def _valid_prefixes(items, what, where="saved settings"):
    """Saved settings: keep the valid entries and log the rest (a bad saved value mustn't stop the service)."""
    out = []
    for x in items:
        try:
            out.append(normalize_prefix(x))
        except ValueError:
            logging.getLogger("bgpcanary.config").warning("ignoring invalid %s in %s: %r", what, where, str(x)[:60])
    return out


def _allowed_word(w):
    return "prefix" if "/" in w else "asn" if re.fullmatch(r"(?:AS)?\d{1,10}", w, re.I) else None


def _is_address(w):
    try:
        ipaddress.ip_address(w)
        return True
    except ValueError:
        return False


def parse_allowed(text):
    """Allowed more-specifics as typed: each a more-specific of your prefix and the AS allowed to originate it,
    "198.51.100.128/25 AS64505" (or "64505" without the AS, the AS first, "198.51.100.128/25 from AS64505"), separated
    by new lines, commas or semicolons. Returns [(prefix, asn), ...], normalized and without repeats; ValueError, saying
    which, for anything that isn't one."""
    words = [w for w in re.split(r"[\s,;]+", str(text or "")) if w and w.lower() not in ("from", "by")]
    out = []
    for i in range(0, len(words), 2):
        pair = words[i:i + 2]
        kinds = [_allowed_word(w) for w in pair]
        if None in kinds:
            bad = pair[kinds.index(None)]
            if _is_address(bad):
                raise ValueError(f"{bad} needs its prefix length, like the /25 in 198.51.100.128/25")
            raise ValueError(f"{bad[:60]!r} isn't a prefix or an AS number")
        if len(pair) < 2 or kinds[0] == kinds[1]:
            w = pair[0]
            if kinds[0] == "prefix":
                raise ValueError(f"{w[:60]} needs the AS allowed to originate it, e.g. {w[:60]} AS64505")
            raise ValueError(f"AS{re.sub(r'(?i)^AS', '', w)} needs the prefix it may originate, e.g. "
                             f"198.51.100.128/25 AS{re.sub(r'(?i)^AS', '', w)}")
        p, a = pair if kinds[0] == "prefix" else pair[::-1]
        try:
            p = normalize_prefix(p)
        except ValueError:
            raise ValueError(f"{p[:60]!r} isn't a prefix") from None
        n = int(re.sub(r"(?i)^AS", "", a))
        if not 0 < n < 2 ** 32:
            raise ValueError(f"{a!r} isn't an AS number")
        if (p, n) not in out:
            out.append((p, n))
    return out


def allowed_pairs(entries):
    """The allowed more-specifics as {(prefix, asn)}, from their saved form (a list of "198.51.100.128/25 AS64505")."""
    out = set()
    for s in entries or ():
        try:
            out.update(parse_allowed(s))
        except ValueError:
            pass
    return out


def _valid_allowed(items, where):
    """Allowed more-specifics from the config file: keep the valid entries and log the rest, as for covering_ignore (a
    mistyped one only means that more-specific is still reported)."""
    out = []
    for x in [items] if isinstance(items, str) else list(items):
        try:
            for p, a in parse_allowed(x):
                if f"{p} AS{a}" not in out:
                    out.append(f"{p} AS{a}")
        except ValueError as ex:
            logging.getLogger("bgpcanary.config").warning("ignoring invalid allowed more-specific in %s: %s", where, ex)
    return out


# Monitoring settings edited in the web UI (kv "monitor_settings") override [monitor] / probe targets /
# site name from the config file. They take effect on the service restart that saving triggers.
MONITOR_KV = "monitor_settings"
# control prefixes: two stable, widely seen prefixes of unrelated networks (Cloudflare, Google)
CONTROL_DEFAULT = ["1.1.1.0/24", "8.8.8.0/24"]


def monitor_settings_dict(cfg) -> dict:
    return {"asn": cfg.asn, "prefixes": list(cfg.prefixes), "expected_upstreams": list(cfg.expected_upstreams),
            "peers": list(cfg.peers), "customers": list(cfg.customers), "owned_space": list(cfg.owned_space),
            "probe_targets": list(cfg.probe_targets), "site_name": cfg.site_name}


def apply_monitor_settings(cfg, data: dict | None) -> None:
    if not data:
        return
    cfg.asn = int(data.get("asn", cfg.asn) or 0)
    cfg.prefixes = _valid_prefixes(data.get("prefixes", cfg.prefixes), "prefix")
    cfg.expected_upstreams = [int(x) for x in data.get("expected_upstreams", cfg.expected_upstreams)]
    cfg.peers = [int(x) for x in data.get("peers", cfg.peers)]
    cfg.customers = [int(x) for x in data.get("customers", cfg.customers)]
    cfg.owned_space = _valid_prefixes(data.get("owned_space", cfg.owned_space), "owned prefix")
    cfg.probe_targets = list(data.get("probe_targets", cfg.probe_targets))
    cfg.site_name = data.get("site_name") or cfg.site_name


# Detection / data-source tuning edited in the web UI (kv "tuning_settings"). Everything except the bootstrap
# settings (db_path, listen address/port, secret key) can be changed there; the config file only supplies
# defaults. Each entry: attribute, section, label, kind, options. kinds: int, float, bool, choice, prefixes, hosts,
# prefix_origins (prefix and AS pairs)
TUNING_KV = "tuning_settings"
TUNING = [
    ("outage_threshold_pct", "Outage detection", "Declare an outage below (% of normal visibility)", "float",
     {"min": 10, "max": 99, "help": "80 means an outage opens when fewer than 80% of the RIS peers that normally "
                                    "see a prefix still see it, i.e. a drop of more than 20%. Lower = less "
                                    "sensitive.", "pct_of_baseline": True}),
    ("sustain_seconds", "Outage detection", "Sustain time (seconds)", "int",
     {"min": 0, "max": 3600, "help": "How long visibility must stay below the threshold before an outage opens "
                                     "(and above the recovery level before it closes). Shorter drops are logged "
                                     "as brief dips. An expected upstream must carry none of a prefix's paths "
                                     "this long before it's reported missing."}),
    ("recover_threshold_pct", "Outage detection", "Consider it recovered at (% of normal visibility)", "float",
     {"min": 10, "max": 100, "help": "An outage closes once visibility is back at or above this share of normal "
                                     "(for the sustain time).", "pct_of_baseline": True}),
    ("shift_pct", "Upstream shift detection", "Warn when this share of peers moves between upstreams (% of normal)",
     "float", {"min": 0, "max": 100, "help": "A big, fast move of RIS peers from one of your upstreams to another while "
                                             "visibility stays up: a session flap or re-route that an outage alert "
                                             "wouldn't catch. Opens a warning and runs checks (Route Views, and RIPE "
                                             "Atlas pings/traceroutes if Atlas is on). 0 = off.",
                                             "pct_of_baseline": True}),
    ("shift_window_seconds", "Upstream shift detection", "...within (seconds)", "int",
     {"min": 60, "max": 3600, "help": "How quickly the move has to happen to count as a shift."}),
    ("shift_quiet_seconds", "Upstream shift detection", "Consider it over after stable for (seconds)", "int",
     {"min": 60, "max": 7200, "help": "The shift event closes once the upstream mix stops moving for this long."}),
    ("upstream_down_pct", "Upstream shift detection",
     "Warn when one upstream carries this little of its usual share (%)",
     "float", {"min": 0, "max": 50, "help": "Compared with the most RIS peers it carried a prefix to in the last 30 "
                                            "minutes (only an upstream that carries at least 20, and a tenth of "
                                            "everyone, counts). It has to stay that low for two buckets in a row while "
                                            "the prefix stays visible through your other upstreams (otherwise it's an "
                                            "outage). The alert says what changed behind that upstream, and replaces "
                                            "the upstream-shift alert for it. 0 = off."}),
    ("transit_lost_check", "Transit lost detection", "Watch the networks behind your upstreams", "bool",
     {"help": "Reports a transit behind one of your upstreams that stops carrying you on from it, such as your upstream "
              "losing one of its own providers, while the upstream itself stays up. The RIS peers usually find another "
              "way in at once, so neither an outage nor an upstream shift shows it. (An upstream that loses almost all "
              "of its paths is an upstream-down event instead.) With many upstreams or peers this can be noisy: switch "
              "it off here, or keep the events and stop the alerts under Alert channels › What to alert on."}),
    ("transit_lost_min_pct", "Transit lost detection",
     "Watch a transit that usually carries at least this share of a prefix's RIS peers (%)", "float",
     {"min": 1, "max": 100, "help": "Smaller ones aren't judged (and never one under 10 peers). Its usual share is the "
                                    "middle value over the last 6 hours, not its peak, so one that carried more while "
                                    "another was out isn't reported when it goes back to normal.",
      "pct_of_baseline": True}),
    ("transit_lost_pct", "Transit lost detection", "Report it once it carries this little of its usual peers (%)",
     "float", {"min": 1, "max": 90, "help": "25 means a drop of three quarters or more, for two buckets in a row. It's "
                                            "back once it carries half of its usual peers again, for 10 minutes, so "
                                            "one that flaps is one event. One still gone after a day is taken as the "
                                            "new normal and closed."}),
    ("transit_lost_warn_minutes", "Transit lost detection", "Raise it to a warning once it lasts (minutes)", "int",
     {"min": 0, "max": 1440, "help": "Shorter losses stay informational: they're listed under Recent events on the "
                                     "dashboard and marked on the path tree, and by default they don't send alerts. "
                                     "0 = a warning at once."}),
    ("loss_alert_pct", "Upstream shift detection", "Critical alert when RIPE Atlas probes can't reach you (% of probes)",
     "float", {"min": 0, "max": 100, "help": "If at least this share of the probes in one round of Atlas pings to your "
                                             "own addresses (baseline targets, shift checks) gets no reply at all, a "
                                             "critical 'reachability loss' event opens, whatever BGP shows. Needs RIPE "
                                             "Atlas. 0 = off."}),
    ("exchange_loss_pct", "Exchange peering", "Warn when this share of an exchange's peers stops carrying a prefix (%)",
     "float", {"min": 0, "max": 100, "help": "Compared with how many peers at that exchange normally carry it (exchanges "
                                             "with at least 3). Many peers dropping at once usually means a problem "
                                             "with your port, the exchange's route servers or the exchange itself. It "
                                             "must last for the sustain time. 0 = off."}),
    ("peer_leak_pct", "Exchange peering", "Warn when one peer carries a prefix to this share of RIS peers (%)",
     "float", {"min": 0, "max": 100, "help": "A peer normally passes your routes only to its own customers, a few RIS "
                                             "peers. Carrying them much further (at least this share of everyone, and "
                                             "three times its usual reach) usually means it's leaking them to its "
                                             "transits or other peers. 0 = off."}),
    ("baseline_hours", "Outage detection", "Baseline window (hours)", "int",
     {"min": 1, "max": 168, "help": "The baseline is the 95th percentile of visibility over this window."}),
    ("bucket_seconds", "Outage detection", "Chart and detection bucket size (seconds)", "choice",
     {"choices": [10, 15, 30, 60], "help": "Resolution of the stored visibility history. Changing it only "
                                           "affects data recorded from now on."}),
    ("covering_min_length", "Hijack and leak detection", "Ignore covering announcements shorter than /", "int",
     {"min": 0, "max": 64, "help": "Default routes and very short prefixes leaked into RIS feeds are noise, "
                                   "not a covering hijack."}),
    ("covering_ignore", "Hijack and leak detection", "Covering prefixes to ignore", "prefixes",
     {"help": "Known aggregates that contain your space (e.g. your provider's block), one per line."}),
    ("allowed_more_specifics", "Hijack and leak detection", "Allowed more-specifics", "prefix_origins",
     {"help": "More-specifics of your prefixes that another network may announce, one per line: the prefix and the AS "
              "allowed to originate it, e.g. 198.51.100.128/25 AS64505 (space you've let a customer with its own AS "
              "announce, or a DDoS protection service). That prefix from that AS isn't reported, nor is its route "
              "object in the registry watch. The same prefix from any other AS still is, and so is anything more "
              "specific. A more-specific event's page can add it in one click."}),
    ("max_unmonitored", "Hijack and leak detection", "Max unmonitored prefixes to track", "int",
     {"min": 10, "max": 5000, "help": "Cap on prefixes your ASN appears in but you don't monitor. Protects "
                                      "large networks from flooding the database."}),
    ("transit_filter_min_peers", "Transit filter check", "Minimum peers for a transit to count", "int",
     {"min": 1, "max": 200, "help": "Ignore an upstream's transits that carry its own prefixes to fewer RIS "
                                    "peers than this."}),
    ("transit_filter_minutes", "Transit filter check", "Check every (minutes)", "int",
     {"min": 2, "max": 1440, "help": "The check is switched on or off with its alert type (Alert channels › What to alert on)."}),
    ("transit_filter_clear_hours", "Transit filter check", "Clear a notice after (hours)", "int",
     {"min": 1, "max": 168, "help": "A notice clears once the transit has been seen carrying you for this long. "
                                    "Filters don't change by the minute, so a short good spell doesn't clear it."}),
    ("registry_minutes", "Registry watch", "Check every (minutes)", "int",
     {"min": 10, "max": 1440, "help": "IRR, as-set, filter simulation and RPKI checks. Switched on or off "
                                      "with its alert types (Alert channels) or on the Registry page."}),
    ("reconcile_minutes", "Data sources", "Looking-glass resync every (minutes)", "int",
     {"min": 1, "max": 120, "help": "When the stream is quiet, re-check state against the RIPEstat looking "
                                    "glass."}),
    ("ris_live_alert_minutes", "Data sources", "Alert when cut off from RIS Live for (minutes)", "int",
     {"min": 10, "max": 1440, "help": "RIPE's RIS Live stream is how route changes are seen as they happen. It drops "
                                      "now and then, and bgpcanary reconnects within minutes. When it has been cut "
                                      "off from it this long (it can't reconnect, or isn't back in sync), a 'RIS Live "
                                      "stopped' warning opens, and it clears once it's back. Meanwhile the looking "
                                      "glass is checked every few minutes, and what was missed is filled in from "
                                      "RIPEstat's history afterwards. It's on the Events page either way; whether it "
                                      "sends an alert is up to its alert type (Alert channels › What to alert on)."}),
    ("stale_days", "Data sources", "Drop routes not refreshed for (days)", "int",
     {"min": 0, "max": 365, "help": "A RIS peer's route that hasn't been updated for this long AND isn't confirmed by "
                                    "the RIPEstat looking glass is treated as stale (a missed withdrawal or a 'zombie' "
                                    "route) and removed, so it doesn't show as a live path. 0 = never."}),
    ("rv_servers", "Data sources", "Route Views collectors", "hosts",
     {"help": "One per line. The first one is also used for ping and traceroute (route-views.routeviews.org "
              "allows both)."}),
    ("rv_replace_dead", "Data sources", "Replace a Route Views collector that stops working for everyone", "bool",
     {"help": "Once a collector has failed every try for the days below while the others answer, and Route Views' own "
              "archive has had nothing from it for a day either, bgpcanary asks Route Views' other collectors once each "
              "and puts the one that sees the most paths to your prefixes (at least 5) in its place, or drops it if "
              "none does. You get an FYI alert, and Settings › Detection & data sources lists the swap with an undo. "
              "Your own list isn't changed: "
              "the swap holds while the dead one is on it. A collector Route Views still gets data from is never "
              "replaced: something between this server and it is blocking the connection, so you're told instead."}),
    ("rv_replace_days", "Data sources", "...once it has failed every try for (days)", "int",
     {"min": 1, "max": 60, "help": "At the default 12-hour snapshots, 3 days is six failed tries in a row. Route Views' "
                                   "daily limit turning a try away doesn't count, and an answer with no paths is an "
                                   "answer."}),
    ("rv_poll_minutes", "Data sources", "\"show ip bgp\" snapshots every (minutes)", "int",
     {"min": 0, "max": 1440, "help": "0 turns scheduled snapshots off (they still run on outages). Route Views "
                                     "rate-limits each IP to 100 connections and 500 KB per collector per day, "
                                     "and bgpcanary keeps scheduled use under half of that. Routine polling is "
                                     "kept slow (default 12 hours) because outages trigger fresh snapshots "
                                     "automatically."}),
    ("probe_minutes", "Data sources", "Ping and traceroute every (minutes)", "int",
     {"min": 0, "max": 1440, "help": "0 turns scheduled probes off. Targets are set under Monitoring."}),
    ("probe_on_event", "Data sources", "Query Route Views immediately when an outage or other problem is detected",
     "bool", {"help": "Snapshots from every collector plus ping and traceroute when an outage, missing upstream, "
                      "hijack, more-specific or covering announcement opens, and again when it clears."}),
    ("rv_followup_change_pct", "Data sources", "During an outage, re-query only on a change of at least (% of normal)",
     "float", {"min": 0, "max": 100, "help": "While an outage is open bgpcanary watches the live RIS data (free) and "
                                             "queries Route Views again only when visibility moves by this much, "
                                             "or an upstream path appears or disappears. At least 5 min apart, "
                                             "max 12 per outage. 0 = only when it opens and when it clears."}),
    ("confirm_outages", "Data sources", "Check outages against Route Views before calling them critical", "bool",
     {"help": "When RIS shows an outage, bgpcanary asks every Route Views collector (an independent set of route "
              "collectors) and looks at RIPE Atlas's latest results, waiting up to 2 minutes before alerting. If they "
              "still see your prefix, it's reported as a warning, \"not confirmed: probably a problem with RIPE's "
              "data\", and doesn't become critical."}),
    ("control_prefixes", "Data sources", "Control prefixes (other networks' prefixes, watched the same way)",
     "prefixes", {"help": "Well-known prefixes that have nothing to do with you, one per line. If RIS loses sight of "
                          "most of them at the same time as yours, the problem is RIPE's data, not your network: the "
                          "outage is reported that way and a banner says so. Pick stable, widely seen prefixes of "
                          "different networks. Empty = off."}),
    ("backfill_days", "History and storage", "History to load for new prefixes (days)", "int",
     {"min": 0, "max": 365, "help": "Loaded from RIPEstat BGPlay when a prefix is first monitored."}),
    ("raw_retention_days", "History and storage", "Keep raw BGP updates for (days)", "int",
     {"min": 7, "max": 3650, "help": "Visibility history and events are kept forever. Raw updates are the "
                                     "bulk of the database."}),
]


def tuning_dict(cfg) -> dict:
    return {attr: getattr(cfg, attr) for attr, *_ in TUNING}


def coerce_tuning(attr, kind, opts, value):
    """Validate/convert one tuning value (from the web form or the database). Raises ValueError."""
    if kind in ("int", "float"):
        try:
            v = int(value) if kind == "int" else float(value)
        except (TypeError, ValueError):
            raise ValueError("must be a whole number" if kind == "int" else "must be a number") from None
    elif kind == "bool":
        return bool(value) and value not in ("0", "false", "off")
    elif kind == "choice":
        v = int(value)
        if v not in opts["choices"]:
            raise ValueError(f"must be one of {opts['choices']}")
        return v
    elif kind == "prefixes":
        items = value if isinstance(value, list) else re.split(r"[\s,;]+", value or "")
        return [normalize_prefix(x) for x in items if x]
    elif kind == "prefix_origins":   # (pairs: "198.51.100.128/25 AS64505", see parse_allowed)
        text = "\n".join(str(x) for x in value) if isinstance(value, list) else value
        return [f"{p} AS{a}" for p, a in parse_allowed(text)]
    elif kind == "hosts":
        items = value if isinstance(value, list) else re.split(r"[\s,;]+", value or "")
        out = [x.strip().lower() for x in items if x.strip()]
        for h in out:
            if not re.match(r"^[a-z0-9.-]+$", h):
                raise ValueError(f"{h} isn't a hostname")
        return out
    else:
        raise ValueError("unknown kind")
    if "min" in opts and v < opts["min"] or "max" in opts and v > opts["max"]:
        raise ValueError(f"must be between {opts['min']} and {opts['max']}")
    return v


def apply_tuning(cfg, data: dict | None) -> None:
    if not data:
        return
    for attr, _sec, _label, kind, opts in TUNING:
        if attr in data:
            try:
                setattr(cfg, attr, coerce_tuning(attr, kind, opts, data[attr]))
            except (ValueError, TypeError):
                pass   # keep the file/default value if a stored value is no longer valid


# Alert settings edited in the web UI are stored in the database (kv "alert_settings") and override the
# [alerts] section of the config file. The service can't write the config file (root-owned, sandboxed).
ALERT_KV = "alert_settings"

# Every kind of alert bgpcanary can send, for the "What to alert on" settings. sev = the severities it can have;
# tuning = TUNING settings that shape it; check = the background check that produces it (on/off in the UI).
ALERT_TYPES = [
    {"kind": "outage", "group": "Reachability", "name": "Outage", "sev": ("warning", "critical"),
     "desc": "A prefix's visibility drops below the threshold for the sustain time (critical below half of normal). "
             "Checked against Route Views first: if it still sees the prefix, it's a warning about RIPE's data instead.",
     "tuning": ["outage_threshold_pct", "sustain_seconds", "recover_threshold_pct", "baseline_hours"]},
    {"kind": "blip", "group": "Reachability", "name": "Brief dip", "sev": ("info",),
     "desc": "Visibility dipped below the outage threshold but recovered within the sustain time.",
     "tuning": []},
    {"kind": "reachability_loss", "group": "Reachability", "name": "Reachability loss (RIPE Atlas)",
     "sev": ("critical",), "atlas": True,
     "desc": "Most RIPE Atlas probes got no reply from one of your own addresses in a round of pings, whatever BGP "
             "shows.", "tuning": ["loss_alert_pct"]},
    {"kind": "upstream_missing", "group": "Upstreams", "name": "Expected upstream missing", "sev": ("warning",),
     "desc": "An upstream listed under Monitored network carries none of a prefix's paths for the sustain time "
             "while the prefix is otherwise visible. An upstream that usually carries a good share of them and "
             "loses them all is an upstream-down event instead.", "tuning": []},
    {"kind": "upstream_down", "group": "Upstreams", "name": "Upstream down", "sev": ("warning",),
     "desc": "One of your upstreams stops carrying almost all of a prefix's paths while you stay visible through the "
             "others. The alert says what changed behind it: which of its own upstreams stopped carrying you, which "
             "of its transits don't carry your prefix, and whether its own network is still reachable (RIPEstat). "
             "Triggers Route Views and Atlas checks.", "tuning": ["upstream_down_pct"]},
    {"kind": "transit_lost", "group": "Upstreams", "name": "Transit lost behind an upstream", "sev": ("info", "warning"),
     "desc": "A transit behind one of your upstreams stops carrying you on from it (your upstream lost one of its own "
             "providers, say) while the upstream itself stays up. Says where its peers went. Informational at first, a "
             "warning once it lasts.",
     "tuning": ["transit_lost_check", "transit_lost_min_pct", "transit_lost_pct", "transit_lost_warn_minutes"]},
    {"kind": "upstream_shift", "group": "Upstreams", "name": "Upstream shift", "sev": ("warning",),
     "desc": "A large share of the internet switches which of your upstreams it uses within minutes while "
             "visibility holds (a session flap or re-route). Peers moving to or from your exchange peers aren't "
             "counted: those have checks of their own. Triggers Route Views and Atlas checks.",
     "tuning": ["shift_pct", "shift_window_seconds", "shift_quiet_seconds"]},
    {"kind": "unexpected_upstream", "group": "Upstreams", "name": "Unexpected upstream", "sev": ("warning",),
     "desc": "Your prefix is reached through an AS adjacent to you that isn't one of your expected upstreams.",
     "tuning": []},
    {"kind": "new_upstream", "group": "Upstreams", "name": "New upstream", "sev": ("warning",),
     "desc": "A new upstream appears (only used when no expected upstreams are configured).", "tuning": []},
    {"kind": "chain_change", "group": "Upstreams", "name": "New upstream chain", "sev": ("info",),
     "desc": "A transit → upstream combination appears for the first time (e.g. a new carrier picks you up).",
     "tuning": []},
    {"kind": "exchange_loss", "group": "Exchange peering", "name": "Exchange peers lost", "sev": ("warning",),
     "desc": "Many of the peers at one of your internet exchanges stop carrying a prefix at once: usually your port, "
             "the exchange's route servers or the exchange itself.", "tuning": ["exchange_loss_pct"]},
    {"kind": "peer_leak", "group": "Exchange peering", "name": "Peer leak", "sev": ("warning",),
     "desc": "One of your peers carries a prefix to a large share of the internet, which usually means it's leaking "
             "your routes to its own transits or peers.", "tuning": ["peer_leak_pct"]},
    {"kind": "new_peer", "group": "Exchange peering", "name": "New peer", "sev": ("info",),
     "desc": "A network at one of your exchanges (or listed as a peer) starts carrying a prefix for the first time.",
     "tuning": []},
    {"kind": "origin_hijack", "group": "Hijacks and leaks", "name": "Origin hijack", "sev": ("critical",),
     "desc": "Another AS originates one of your prefixes.", "tuning": []},
    {"kind": "more_specific", "group": "Hijacks and leaks", "name": "More-specific announcement",
     "sev": ("warning", "critical"),
     "desc": "A more-specific of your prefix is announced (critical when another AS originates it). Not for one that AS "
             "is allowed to announce.", "tuning": ["allowed_more_specifics"]},
    {"kind": "covering_prefix", "group": "Hijacks and leaks", "name": "Covering announcement", "sev": ("warning",),
     "desc": "A shorter prefix covering your space is announced by someone else.",
     "tuning": ["covering_min_length", "covering_ignore"]},
    {"kind": "asn_in_path", "group": "Hijacks and leaks", "name": "Your ASN in someone else's path",
     "sev": ("warning",), "desc": "Your ASN appears in the middle of a path for space you don't originate (a leak "
                                  "or path manipulation). Not for routes to your transit customers.", "tuning": []},
    {"kind": "unexpected_prefix", "group": "Hijacks and leaks", "name": "Unmonitored prefix from your ASN",
     "sev": ("warning",), "desc": "Your ASN originates a prefix you don't monitor.", "tuning": ["max_unmonitored"]},
    {"kind": "transit_filter", "group": "Background checks", "name": "Transit not carrying you (FYI)",
     "sev": ("info",), "check": "transit",
     "desc": "One of your upstream's transits carries the upstream's own prefixes straight from it but yours not at "
             "all, or only the long way round: usually a prefix filter or IRR issue. One that reaches you another "
             "way (your own neighbour, or through another upstream of yours) is using its best route and isn't "
             "reported, nor is a filter you've marked as known.",
     "tuning": ["transit_filter_min_peers", "transit_filter_minutes", "transit_filter_clear_hours"]},
    {"kind": "rv_collector", "group": "Background checks", "name": "Route Views collector stopped working (FYI)",
     "sev": ("info", "warning"),
     "desc": "A Route Views collector stopped working for everyone and was replaced by the one that sees your prefixes "
             "best (or dropped, if none sees enough). A warning instead when one hasn't answered this server for days "
             "but Route Views still gets data from it, or none of them has: something is blocking the connection.",
     "tuning": ["rv_replace_dead", "rv_replace_days"]},
    {"kind": "ris_live", "group": "Background checks", "name": "RIS Live stopped", "sev": ("warning",),
     "desc": "bgpcanary has been cut off from RIPE's RIS Live stream, its live view of your routes, for the time set "
             "below: it can't reconnect, or isn't back in sync. Clears once it's back.",
     "tuning": ["ris_live_alert_minutes"]},
    {"kind": "registry", "group": "Background checks", "name": "Registry problem", "sev": ("info", "warning", "critical"),
     "check": "registry", "desc": "A route object for your space is missing or conflicts, or your route has no ROA. "
                                  "Critical when it's RPKI-invalid: many networks reject it then.",
     "tuning": ["registry_minutes"]},
    {"kind": "filter_sim", "group": "Background checks", "name": "Upstream filter simulation (FYI)", "sev": ("info",),
     "check": "registry", "desc": "A filter built from an upstream's as-set wouldn't include your prefix.", "tuning": []},
    {"kind": "irr_change", "group": "Background checks", "name": "IRR change (FYI)", "sev": ("info",),
     "check": "registry", "desc": "A route object for your space was added, changed or removed.", "tuning": []},
    {"kind": "asset_change", "group": "Background checks", "name": "as-set change (FYI)", "sev": ("info",),
     "check": "registry", "desc": "Your ASN was added to or removed from an as-set.", "tuning": []},
    {"kind": "path_change", "group": "Path finder", "name": "Watched path changed (FYI)", "sev": ("info",),
     "desc": "The path your traffic takes to a network on the Path finder's watch list changed (its scheduled "
             "traceroute showed a different path twice in a row), or the path back from it (RIPE Atlas). Only for "
             "watched targets set to alert.", "tuning": []},
]
ALERT_MODES = ("on", "warning", "critical", "off")   # on = every severity; warning / critical = that and above
FYI_ALERT_KINDS = ("transit_filter", "filter_sim", "irr_change", "asset_change", "path_change", "rv_collector")
_SEV = {"info": 0, "warning": 1, "critical": 2}


def alert_mode(cfg, kind):
    """The notify choice for an alert type: the saved one, else derived from the old single "notify on"
    level (FYI notices were always sent while their check is on)."""
    if kind in cfg.alert_kinds:
        return cfg.alert_kinds[kind]
    if kind in FYI_ALERT_KINDS:
        return "on"
    t = next((t for t in ALERT_TYPES if t["kind"] == kind), None)
    sevs = t["sev"] if t else ("warning",)
    floor = _SEV.get(cfg.alert_min_severity, 1)
    if all(_SEV[s] >= floor for s in sevs):
        return "on"
    if any(_SEV[s] >= floor for s in sevs):
        return {1: "warning", 2: "critical"}[floor]
    return "off"


def should_notify(cfg, ev, phase):
    """Whether an event sends an alert in this phase. Recoveries follow the opening alert."""
    if phase == "close" and ev.get("alerted"):
        return True
    mode = alert_mode(cfg, ev.get("kind"))
    if mode == "off":
        return False
    return mode == "on" or _SEV.get(ev.get("severity"), 0) >= _SEV[mode]


def alert_settings_dict(cfg) -> dict:
    e = cfg.email
    return {"min_severity": cfg.alert_min_severity, "base_url": cfg.base_url, "kinds": dict(cfg.alert_kinds),
            "email": {"enabled": e.enabled, "smtp_host": e.smtp_host, "smtp_port": e.smtp_port,
                      "starttls": e.starttls, "ssl": e.ssl, "tls_verify": e.tls_verify,
                      "username": e.username, "password": e.password,
                      "from": e.sender, "to": list(e.recipients)},
            "webhooks": [{"name": w.name, "format": w.format, "url": w.url, "enabled": w.enabled}
                         for w in cfg.webhooks]}


def apply_alert_settings(cfg, data: dict | None) -> None:
    """Apply saved alert settings (from the database) onto the in-memory config."""
    if not data:
        return
    cfg.alert_min_severity = data.get("min_severity", cfg.alert_min_severity)
    if data.get("kinds") is not None:
        cfg.alert_kinds = {k: v for k, v in data["kinds"].items() if v in ALERT_MODES}
    cfg.base_url = data.get("base_url", cfg.base_url)
    em = data.get("email")
    if em is not None:
        cfg.email = EmailCfg(enabled=bool(em.get("enabled")), smtp_host=em.get("smtp_host", ""),
                             smtp_port=int(em.get("smtp_port") or 587), starttls=bool(em.get("starttls")),
                             ssl=bool(em.get("ssl")), tls_verify=bool(em.get("tls_verify", True)),
                             username=em.get("username", ""),
                             password=em.get("password", ""), sender=em.get("from", ""),
                             recipients=list(em.get("to", [])))
    if data.get("webhooks") is not None:
        cfg.webhooks = [WebhookCfg(url=w["url"], format=w.get("format", "slack"), name=w.get("name", ""),
                                   enabled=bool(w.get("enabled", True))) for w in data["webhooks"] if w.get("url")]


class ConfigError(Exception):
    """The config file is missing or not valid TOML; the message says where and how to fix it."""


def _read(path):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except FileNotFoundError:
        raise ConfigError(f"Config file {path} not found. Re-run the installer to recreate it.") from None
    except tomllib.TOMLDecodeError as ex:
        m = re.search(r"at line (\d+), column (\d+)", str(ex))
        where, shown = "", ""
        if m:
            n = int(m.group(1))
            where = f", line {n}"
            try:
                lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
                # show a few lines before too: an unclosed [ or " is reported where the parser gives up
                shown = "\n\n" + "\n".join(f"    {i:>4} | {lines[i - 1].rstrip()}"
                                             for i in range(max(1, n - 3), min(n, len(lines)) + 1)) + "\n" + \
                        "The mistake is on that line or just above it (e.g. a [ or \" that isn't closed).\n"
            except OSError:
                pass
        why = re.sub(r"\s*\(at line.*\)$", "", str(ex))
        raise ConfigError(
            f"Config file {path} has a syntax error{where}: {why}.{shown}\n"
            "Lists need square brackets and commas, e.g. owned_space = [\"198.51.100.0/22\", \"203.0.113.0/24\"]; "
            "text needs straight double quotes. Fix it with: sudo nano " + path + "\n"
            "(Most settings can be changed in the web UI instead; values saved there override this file.)") from None


def plain_ip(text):
    """A plain IPv4/IPv6 address, normalized (e.g. '2001:DB8::01' -> '2001:db8::1'); ValueError otherwise.
    Rejects IPv6 zone suffixes ('fe80::1%eth0'), which ipaddress accepts but which aren't just an address."""
    a = ipaddress.ip_address(str(text).strip())
    if getattr(a, "scope_id", None):
        raise ValueError(f"{text!r} has a zone suffix")
    return str(a)


# Known transit filters (transit.py): what one is, and how the config file writes one ([detection]
# transit_filter_ignore). Here and not in transit.py because install.sh checks the config file with the system's
# python3, which has the standard library alone (transit.py needs httpx).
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


def _known_from_file(items):
    """[detection] transit_filter_ignore: known transit filters, one string each ("AS64511 behind AS64496", see
    parse_known). ValueError for one that isn't."""
    out = []
    for i, line in enumerate([items] if isinstance(items, str) else list(items)):
        k = parse_known(line)
        k["id"] = f"file-{i + 1}"
        out.append(k)
    return out


def load(path: str = DEFAULT_PATH) -> Config:
    try:
        return _load(path)
    except (ValueError, TypeError) as ex:   # a value of the wrong kind: say which, instead of a traceback
        raise ConfigError(f"Config file {path} has an invalid value: {ex}\n"
                          f"Fix it with: sudo nano {path}") from None


def _load(path):
    raw = _read(path)
    mon = raw.get("monitor", {})
    web = raw.get("web", {})
    # signs the login cookies: the example file's placeholder (or anything short) would let anyone forge them
    sk = str(web.get("secret_key", ""))
    if sk == "__SECRET__" or len(sk) < 32:
        what = "the example placeholder" if sk == "__SECRET__" else "missing or too short"
        raise ConfigError(f"Config file {path}: [web] secret_key is {what}. Set it to a long random value, "
                          "e.g. the output of: openssl rand -hex 32\n(Changing it signs everyone out.)")
    det = raw.get("detection", {})
    rv = raw.get("routeviews", {})
    al = raw.get("alerts", {})
    em = al.get("email", {})
    return Config(
        asn=int(mon.get("asn") or 0),
        prefixes=[normalize_prefix(x) for x in mon.get("prefixes", [])],
        expected_upstreams=[int(x) for x in mon.get("expected_upstreams", [])],
        peers=[int(x) for x in mon.get("peers", [])],
        customers=[int(x) for x in mon.get("customers", [])],
        owned_space=[normalize_prefix(x) for x in mon.get("owned_space", [])],
        max_unmonitored=int(mon.get("max_unmonitored", 200)),
        db_path=raw.get("storage", {}).get("db_path", "/var/lib/bgpcanary/bgpcanary.db"),
        listen_host=web.get("listen_host", "127.0.0.1"),
        listen_port=int(web.get("listen_port", 8080)),
        secret_key=web["secret_key"],
        site_name=web.get("site_name", "BGP Canary"),
        base_url=web.get("base_url", ""),
        bucket_seconds=int(det.get("bucket_seconds", 30)),
        outage_threshold_pct=float(det.get("outage_threshold_pct", 80)),
        recover_threshold_pct=float(det.get("recover_threshold_pct", 90)),
        sustain_seconds=int(det.get("sustain_seconds", 60)),
        shift_pct=float(det.get("shift_pct", 25)),
        shift_window_seconds=int(det.get("shift_window_seconds", 300)),
        shift_quiet_seconds=int(det.get("shift_quiet_seconds", 300)),
        upstream_down_pct=float(det.get("upstream_down_pct", 10)),
        transit_lost_check=bool(det.get("transit_lost_check", True)),
        transit_lost_min_pct=float(det.get("transit_lost_min_pct", 10)),
        transit_lost_pct=float(det.get("transit_lost_pct", 25)),
        transit_lost_warn_minutes=int(det.get("transit_lost_warn_minutes", 5)),
        loss_alert_pct=float(det.get("loss_alert_pct", 50)),
        exchange_loss_pct=float(det.get("exchange_loss_pct", 50)),
        peer_leak_pct=float(det.get("peer_leak_pct", 10)),
        baseline_hours=int(det.get("baseline_hours", 24)),
        reconcile_minutes=int(det.get("reconcile_minutes", 5)),
        ris_live_alert_minutes=int(det.get("ris_live_alert_minutes", 60)),
        stale_days=int(det.get("stale_days", 14)),
        backfill_days=int(det.get("backfill_days", 90)),
        transit_filter_check=bool(det.get("transit_filter_check", True)),
        transit_filter_min_peers=int(det.get("transit_filter_min_peers", 5)),
        transit_filter_minutes=int(det.get("transit_filter_minutes", 10)),
        transit_filter_clear_hours=int(det.get("transit_filter_clear_hours", 6)),
        transit_filter_ignore=_known_from_file(det.get("transit_filter_ignore", [])),
        registry_watch=bool(det.get("registry_watch", True)),
        registry_minutes=int(det.get("registry_minutes", 60)),
        covering_ignore=_valid_prefixes(det.get("covering_ignore", []), "covering prefix to ignore", "the config file"),
        covering_min_length=int(det.get("covering_min_length", 8)),
        allowed_more_specifics=_valid_allowed(det.get("allowed_more_specifics", []), "the config file"),
        control_prefixes=[normalize_prefix(x) for x in det.get("control_prefixes", CONTROL_DEFAULT)],
        raw_retention_days=int(raw.get("storage", {}).get("raw_retention_days", 365)),
        rv_configured=list(rv.get("servers", ["route-views.routeviews.org"])),
        rv_poll_minutes=int(rv.get("poll_minutes", 720)),
        probe_targets=list(rv.get("probe_targets", [])),
        probe_minutes=int(rv.get("probe_minutes", 360)),
        probe_on_event=bool(rv.get("probe_on_event", True)),
        rv_followup_change_pct=float(rv.get("followup_change_pct", 10)),
        confirm_outages=bool(rv.get("confirm_outages", True)),
        rv_replace_dead=bool(rv.get("replace_dead", True)),
        rv_replace_days=int(rv.get("replace_days", 3)),
        alert_min_severity=al.get("min_severity", "warning"),
        alert_kinds=dict(al.get("kinds", {})),
        email=EmailCfg(
            enabled=bool(em.get("enabled", False)),
            smtp_host=em.get("smtp_host", "localhost"),
            smtp_port=int(em.get("smtp_port", 587)),
            starttls=bool(em.get("starttls", True)),
            ssl=bool(em.get("ssl", False)),
            tls_verify=bool(em.get("tls_verify", True)),
            username=em.get("username", ""),
            password=em.get("password", ""),
            sender=em.get("from", "bgpcanary@localhost"),
            recipients=list(em.get("to", [])),
        ),
        webhooks=[WebhookCfg(url=w["url"], format=w.get("format", "slack"), name=w.get("name", ""))
                  for w in al.get("webhooks", []) if w.get("url")],
    )
