# Configuring bgpcanary

Almost everything is set in the web UI under **Settings** (admins only), and takes effect immediately or
after an automatic restart of a few seconds. The config file only holds what the service needs before it can
start.

## Monitored network (Settings › Monitored network)

| Setting | What it's for |
|---|---|
| ASN | Your AS number; paths must end in it to count as "seeing" your prefix |
| Prefixes | Every prefix you announce, IPv4 and IPv6, aggregates and more-specifics |
| Expected upstreams | The ASes you buy transit from. Enables "expected upstream missing", "unexpected upstream" and the upstream-shift view. |
| Peers | Networks you peer with rather than buy transit from (optional). Peers at your internet exchanges are found automatically (below); list private peers here. |
| Transit customers | Networks you sell transit to (optional). Your ASN in front of theirs in a path is expected, so their routes aren't reported as "your ASN in someone else's path". Every network after yours in the path must be listed, so add your customers' own customers if you carry them too; a customer passing you routes from its other providers or peers is still reported (a leak through you). In the config file: `customers = [...]` under `[monitor]`. |
| Owned space | Larger blocks you hold (optional). Your ASN announcing prefixes inside them that you don't monitor is expected, so it isn't flagged. |
| Probe targets | Addresses in your space that answer ping: used by Route Views ping/traceroute and as default RIPE Atlas targets |
| Site name | Shown in the header and alert subjects |

Adding a prefix loads up to 90 days of its history in the background.

### Exchange peers

If you peer at internet exchanges, many of the networks right next to you in BGP paths are peers, not transit
providers. A peer only passes your routes to its own customers, so each one reaches just a few RIS peers.
bgpcanary keeps them apart from your upstreams:

- **How it knows:** it looks up the exchanges your ASN is on in [PeeringDB](https://www.peeringdb.com/) once a
  day, along with their member lists. A neighbor that's a member of one of your exchanges is an exchange peer.
  So is any ASN under **Peers** (private peering, or an exchange PeeringDB doesn't know). Your expected
  upstreams always count as transit, even when they're at the same exchange.
- **What changes:**
  - peers don't raise "unexpected upstream" warnings;
  - the dashboard lists them per exchange, under your upstreams;
  - the connectivity tree puts them on one **Exchanges** branch, split per exchange;
  - the upstream chains chart shows one "Peers at …" series per exchange;
  - upstream-shift detection ignores them.
- **Checks of their own:**
  - **Exchange peers lost:** many peers at one exchange stop carrying a prefix at once (your port, the
    route servers, or the exchange itself). It closes once they've been back for 15 minutes, so a flapping
    session is one event. Private peers aren't part of it, since each has a link of its own.
  - **Peer leak:** one peer suddenly carries a prefix to a large share of the internet, far beyond its usual
    reach. That usual reach is learned first, so a big peer with many customers of its own isn't flagged.
  - **New peer** (information): a peer carries a prefix for the first time.
- **Unknown neighbors** still raise "unexpected upstream". The event's page, and the **unexpected** badge next to
  the network on the dashboard, ask what it is to you: **Add as a peer** or **One of my transit providers**. One
  click files it, the warning closes by itself, and no restart is needed. A network you don't peer with directly
  can still show up as your neighbor: route servers at an exchange don't add their own ASN to the path, so every
  network they hand your routes to looks adjacent to you, and some exchanges pass their route-server routes on to
  partner exchanges. If you peer with route servers, that's almost always what it is: a peer.

Settings › Monitored network shows which exchanges PeeringDB lists for you, with a **Look up again now** button.

## Alerts (Settings › Alert channels)

- **Email:** any SMTP server: Microsoft 365, Google Workspace (app password), or an internal relay on port 25. Use *Send test email* to check: when it fails, it says what to change ([Troubleshooting](TROUBLESHOOTING.md#alerts-dont-arrive)). If your own mail server has a self-signed certificate, tick *Don't verify the server's certificate* (`tls_verify = false` under `[alerts.email]` in the config file). The connection is still encrypted, but nothing checks who is at the other end, so don't use it for a server on the internet.
- **Webhooks:** Slack incoming webhooks, Microsoft Teams (a channel's "Send webhook alerts to a channel" workflow), or generic JSON for PagerDuty-style receivers or your own scripts. Settings › Alerts has step-by-step instructions for getting each URL.
- **What to alert on:** every alert type, each with its own **Notify** choice (All / Warning and up / Critical only / Off) and its own thresholds. Events are always recorded on the Events page; this only controls notifications.
- **Site URL for alert links:** set it so alerts link back to the event page.

| Alert | Severity | Notes |
|---|---|---|
| Outage | warning / critical | Visibility below a % of the 24 h baseline for the sustain time; critical below half, unless Route Views still sees it ([Checking RIPE's data](#checking-ripes-data)). Route Views decides nothing when it normally holds fewer than five paths for the prefix |
| Brief dip | info | Shorter than the sustain time |
| Reachability loss | critical | Most RIPE Atlas probes got no reply from one of your addresses (needs Atlas) |
| Expected upstream missing | warning | An expected upstream carries none of a prefix's paths for the sustain time (default: a minute) while the prefix is otherwise visible, so a BGP session reset that's over sooner isn't reported. An upstream that usually carries a good share of them and loses them all is an upstream-down event instead |
| Upstream down | warning | One of your upstreams carries almost none of a prefix's paths (default: a tenth of its typical share) while you stay visible through the others. Says what changed behind it: which of its own upstreams stopped carrying you, which of its transits don't carry your prefix (transit filter check), and whether its own network is still reachable (RIPEstat). Replaces the upstream-shift alert for that move; triggers Route Views and Atlas checks |
| Transit lost behind an upstream | info / warning | A network behind one of your upstreams stops carrying you on from it (your upstream lost one of its own providers, say) while the upstream itself stays up. Its RIS peers usually find another way in at once, so neither an outage nor an upstream shift shows it. Says where they went, and whether that network still carries you another way (then it may only prefer that way in now). Informational at first, a warning once it lasts (default: 5 minutes); one still gone after a day is closed as the new normal. Only a network that usually carries at least 10% of a prefix's RIS peers is watched. On by default: with many upstreams or peers it can be noisy, so its tick box (*Watch the networks behind your upstreams*) switches it off. An upstream that loses almost all of its paths is an upstream-down event instead |
| Upstream shift | warning | A large share of peers moved between your upstreams within minutes; names the network behind your upstreams whose way to you changed ("AS64510 switched from via AS64520 to via AS64530"); triggers Route Views and Atlas checks. Only peers that left one upstream for another count: peers moving to or from your exchange peers (when a peer leak ends, say) have checks of their own |
| Unexpected / new upstream | warning | A neighbor that's neither an expected upstream nor a peer |
| New upstream chain | info | A transit → upstream combination seen for the first time |
| Exchange peers lost | warning | Many of one exchange's peers stopped carrying a prefix at once (default: half of them); says how many still reach you through your transit and how many carry you nowhere now |
| Peer leak | warning | A peer carries a prefix to at least 10% of RIS peers and three times its usual reach; triggers Route Views checks |
| New peer | info | A peer at one of your exchanges (or a listed peer) carries a prefix for the first time |
| Origin hijack | critical | Another AS originates your prefix |
| More-specific | warning / critical | Critical when another AS originates it. One that AS is allowed to announce isn't reported ([Allowed more-specifics](#allowed-more-specifics)) |
| Covering announcement | warning | |
| Your ASN in someone else's path | warning | Not for routes to your transit customers (every network after yours in the path is one listed under Transit customers) |
| Unmonitored prefix from your ASN | warning | |
| Transit not carrying you | info | An upstream's transit carries the upstream's routes straight from it but yours not at all, or only the long way round (through that upstream, but not straight from it): usually a prefix filter. One that reaches you another way, your own neighbour or a network behind another upstream of yours, is using its best route and isn't reported. A neighbour with an open "unexpected upstream" warning isn't judged until it's filed as a transit. A notice clears once the transit has been seen carrying you for 6 hours (*Clear a notice after*), not after a short good spell. One you know about and can't get fixed can be [marked as a known filter](#known-transit-filters) |
| Registry problem / filter simulation / IRR / as-set change | info–critical | From the registry watch. Critical when your route is RPKI-invalid: a ROA covers it, but for another AS or only for shorter prefixes, so networks that check RPKI reject the route. The alert names that ROA; one that matches your route is enough to fix it |
| Watched path changed | info | A network on the [Path finder](#path-finder)'s watch list: the path to it (or back from it) changed in two checks in a row |
| Route Views collector stopped working | info / warning | A Route Views collector stopped working for everyone and was replaced by the one that sees the most paths to your prefixes, or dropped if none sees five ([Collectors that stop working](#collectors-that-stop-working)). A warning instead when one hasn't answered your server for days but Route Views still gets data from it, or when none of them has |
| RIS Live stopped | warning | bgpcanary has been cut off from RIPE's RIS Live stream, its live view of your routes, for an hour (*Alert when cut off from RIS Live for*, under Detection & data sources): it can't reconnect, or isn't back in sync. RIS Live drops now and then, and bgpcanary reconnects within minutes, so this is for when it can't. A connection that's up but quiet doesn't count: the stream carries only what concerns your prefixes. Meanwhile route changes are seen only through RIPEstat's looking glass, every few minutes. Clears once it's back |

**Delivery.** An alert that fails on a channel (the mail server or a webhook doesn't take it) is tried again on
that channel alone, 2, 5, 15 and 30 minutes later, and then given up; the event page and the alert log say so. A
retry says it's late. An opening or escalation whose event is over by then isn't sent again: its recovery alert
says it all. An alert that a restart cut off goes out at the next start (unless it's more than 6 hours old), marked
as late. The email's tree pictures wait for RIPEstat 20 seconds at most; an alert never waits more than a minute
for its pictures, and goes without them after that.

### Maintenance mode

Planned work on your network? Settings › **Maintenance mode** (admins) puts bgpcanary into maintenance for a set
time, 15 minutes to 8 hours or any number of minutes up to a day, with an optional note. It ends by itself when the
time is up, so it can't be left on by mistake; *Extend* and *End now* are on the Settings page and on the banner every
page shows meanwhile. Who started, extended or ended it goes in the service log.

Everything is still watched and recorded; only the alerts wait. When maintenance ends:

- an event that began during it and is still going sends its alert then (as it stands then);
- one that began and ended inside it sends nothing (it's on the Events page, and its page says it began during
  maintenance);
- one alerted before maintenance began that ended during it sends its recovery, and one that escalated during it,
  the escalation.

Alerts held this way have a "Maintenance" line saying so. Retries of earlier alerts wait too. The API's
`/api/v1/status` has the window in force (`maintenance`).

### Known transit filters

Some transits will never carry your prefix, and that's fine: your upstream says its transit accepts only certain
prefixes from it, say, or you keep a prefix away from that network on purpose. The transit filter check would
report each one every time, so mark it as a known filter instead and it isn't reported. Admins can do that from:

- **the notice's page.** *Stop reporting AS64511 behind AS64496* does it in one click, for all your prefixes and
  for good. *More options* gives the choices below. Transit-filter alerts (email, Slack, Teams) link there:
  *Known filter? Stop reporting it*. The link only opens the page, and nothing changes until an admin presses
  the button, so a mail scanner that follows links can't mark anything;
- **the tables that list your upstreams' transits:** *who carries you* on the Registry page, and the transit
  filter check's table under *Background checks* on the Settings page. *Stop reporting* sits next to a transit
  that isn't carrying you;
- **Settings › Alert channels › Known transit filters,** which lists them all, with Remove, and adds one by AS
  number.

| Choice | Options |
|---|---|
| Which | this transit behind this upstream (the one-click choice) · only for one prefix · this transit behind any of your upstreams (you've asked them all not to send your routes to it) · every transit behind this upstream (an upstream that keeps your routes to itself or its region) |
| How long | for good · until it carries you again (one transit behind one upstream only: it ends by itself once the transit is seen carrying your prefix from that upstream, so a later break is reported again; handy while a ticket is open) · 7 days · 30 days |
| Note | optional: why it's known, a ticket number |

Once marked:
- the open notices it covers close without a "cleared" alert;
- the Registry and Settings tables and the tree's tooltip still show it, marked as a known filter;
- an upstream-down alert still counts it among the transits that don't carry your prefix ("you've marked
  AS64511 as a known filter"), since your routes have nowhere to go through it either way.

Remove one and it's checked again: if it still isn't carrying you, a notice opens after two checks in a row.
Viewers see the marks but can't change them.

The config file can list them too, under `[detection]`. They're for good, shown on the list as "in the config
file", and changed only there (restart after editing):

```toml
[detection]
transit_filter_ignore = [
  "AS64511 behind AS64496",                 # this transit behind this upstream
  "AS64511 behind any",                     # ...behind any of your upstreams
  "any behind AS64497 for 192.0.2.0/24",    # every transit behind this upstream, for one prefix
]
```

`any behind any` is refused: to stop the check altogether, switch it off under *Background checks* on the
Settings page.

## Detection & data sources (Settings › Detection & data sources)

Outage thresholds, the baseline window, bucket size, upstream-shift sensitivity, covering-prefix filters, the
[allowed more-specifics](#allowed-more-specifics), check intervals, the **Route Views collectors** to poll, the polling and probe schedules, and how long raw
updates are kept. Each setting is explained on the page.

**Route Views limits.** Route Views allows about 100 telnet connections per collector per day from one IP
address. bgpcanary keeps scheduled work under half of that, saves the rest for events, and pauses a collector
for 24 h if it ever gets rate-limited. Keep the defaults unless you know you need more.

### Allowed more-specifics

A more-specific of one of your prefixes announced by another network is reported as critical, since that's what a
hijack of part of your space looks like. Some are expected: space you've let a customer with its own AS announce, or a
DDoS protection service announcing it while it cleans your traffic. List those under *Allowed more-specifics* (on this
page, or in the More-specific row of Alert channels › What to alert on), one per line, the prefix and the AS allowed
to originate it:

```
198.51.100.128/25 AS64505
```

Or press *Allow AS64505 to announce 198.51.100.128/25* on the event's page (admins); the event's alert says how. Then:

- that prefix from that AS isn't reported, and its open events close without a "resolved" alert;
- the same prefix from any other AS still is, and so is anything more specific, even from that AS: list each one you
  allow;
- the registry watch passes that AS's route object for it ("Route object for an allowed more-specific") instead of
  reporting a conflicting route object, and the Registry page marks it *allowed*.

Each must be a more-specific of one of your monitored prefixes; your own more-specifics are listed among your
monitored prefixes instead. *Report it again* on the event's page takes one off, as does deleting its line here.

The config file can list them too, under `[detection]`. As with this page's other settings, a list saved here takes
the config file's place:

```toml
[detection]
allowed_more_specifics = ["198.51.100.128/25 AS64505"]
```

### Collectors that stop working

Route Views retires a collector now and then, or one dies, and nothing tells the networks that ask it. bgpcanary
notices one that has failed every try for 3 days (*...once it has failed every try for (days)*) while the other
collectors answer. Tries that Route Views' daily limit turned away don't count, and an answer with no paths is an
answer. Then it looks the collector up in Route Views' archive (archive.routeviews.org), where each collector's data
lands every 15 minutes:

- **Nothing from it there for a day either:** it's down for everyone. bgpcanary asks each of the other collectors
  the archive lists once (one of each one's ~100 daily connections), and puts the one that sees the most paths to
  your prefixes in its place, or drops it if none sees at least five. The first collector also runs ping and
  traceroute, so its replacement must answer ping, if one of the best three does. You get an FYI alert saying what
  was asked and what each collector saw, and the new collector's answer is kept as its first snapshot.
- **Its data is still there:** the collector works, and something between your server and it is blocking telnet
  (port 23), or Route Views stopped offering telnet on it. Nothing is replaced: an open warning says so, and closes
  when it answers again.
- **Every collector failing at once** is your server's side (a firewall, a proxy, routing): one warning, and nothing
  is replaced.

Your list isn't changed. The swap is stored separately and applied on top of it, and holds while the dead collector
is on the list, in Settings or in config.toml. The settings page lists each swap with an **Undo** button; a collector
put back that way isn't replaced again until it has answered once more. To keep a swap for good, put the replacement
in the dead one's place on your list. *Replace a Route Views collector that stops working for everyone* turns all of
this off.

### Checking RIPE's data

Almost everything bgpcanary sees comes from RIPE RIS. When RIPE has a bad day, the data can say your prefix is
gone while it's fine. So bgpcanary doesn't take RIS's word alone for an outage:

- **Outages are checked against Route Views** before they're reported as critical. As soon as one opens,
  bgpcanary asks every Route Views collector at once (they're run independently of RIPE, by the University of
  Oregon) and compares what they see with their usual view. RIPE Atlas's latest results count too, if you use
  Atlas. The alert waits up to 2 minutes for the answer.
  - **Route Views still sees your paths** (or Atlas probes still reach you): the outage is reported as a
    *warning*, "probably a problem with RIPE's data", and it won't turn critical.
  - **Route Views lost them too:** it's confirmed, and alerted as usual.
  - **No answer** (for example, the collectors' daily limit is used up): it's alerted as RIS shows it, saying it
    couldn't be checked.

  The event page lists what each collector saw. Turn it off with *Check outages against Route Views before
  calling them critical*.
- **Control prefixes:** bgpcanary also watches a couple of other networks' prefixes the same way as yours, by
  default 1.1.1.0/24 (Cloudflare) and 8.8.8.0/24 (Google). If RIS loses most of them at the same moment as
  yours, the problem is RIPE's data, and the outage is reported that way even without Route Views. They aren't
  stored or alerted on. Change them under *Control prefixes*; empty turns them off.
- **Data sources panel** (bottom of the dashboard): RIS Live's connection and drops, how old and how complete
  RIPE's looking-glass answers are, the control prefixes, and which Route Views collectors answered. While
  something looks wrong, a banner says so on every page. Alerts about routes going missing (dips, missing
  upstreams, an upstream down, upstream shifts, exchange peers lost) say "while RIPE's data looked unreliable", and the looking
  glass may not withdraw routes from bgpcanary's view. Nor may it for 6 hours after one of its answers was incomplete
  or more than 90 minutes behind: it fills in gradually after an outage. The panel says how much longer.

## RIPE Atlas

Optional, and off until you add an API key. **Settings › RIPE Atlas** explains each option and estimates
daily credit use as you type.

1. Create a free account at [atlas.ripe.net](https://atlas.ripe.net/).
2. Get **credits**:
   - host a probe; a software probe on any Linux machine earns ~21,600 credits a day. On this server: `sudo /opt/bgpcanary/deploy/install.sh --atlas-probe-only`, then register the key it prints at [atlas.ripe.net/register/swprobe](https://atlas.ripe.net/register/swprobe);
   - or ask another Atlas user to transfer some.
3. Create an **API key** under *My Atlas › API keys* with three permissions:
   - *Schedule a new measurement*;
   - *Stop a running measurement*;
   - *Get information about your credits*.
4. Paste it into Settings › RIPE Atlas, choose your **baseline targets**, turn it on, and use **Test connection**.

**Baseline targets:**
- One per line, optionally followed by a label and a `[group]`, e.g. `203.0.113.2  Carrier A peering [border-1]`.
- Your side of each carrier's peering link makes a good target: traffic to it arrives over that carrier, so each carrier gets its own latency/loss record.
- Each target costs roughly 10,000 credits/day at the defaults. Set the **daily credit cap** to match.

## Path finder

The **Path finder** page shows the known AS paths between your network and another one: type an IP address, a
prefix, an AS number or a host name. The paths are put together from what RIS peers see toward each of you (the
page explains how); the shortest is highlighted, and the ones in use are marked.

The paths follow how networks pass traffic on: up to a provider for anywhere, but across to a peer only for that
peer's own customers. So it matters which of your neighbours are peers. Your exchange peers (from PeeringDB, see
[Exchange peers](#exchange-peers)) and the peers listed under Settings › Monitored network count as peers,
and your expected upstreams as transit. A peering rarely shows in RIS, so where PeeringDB has you, or one of your
transits, at an exchange with them, that direct link is added as a *possible peering* (dotted) until a traceroute
shows whether it's used. A listed peer always gets its direct path.

What marks the paths in use:

- **Your traffic to them:** a traceroute from the bgpcanary server, run straight away for an address or host name,
  and on request toward an address in the prefix for an AS or prefix. It needs no root or extra packages (ICMP
  where ordinary users may send it, else UDP), shows each hop's network, its exchange (from PeeringDB) and its
  reverse DNS name, and which network adds how much delay. If the server reaches the internet from an address
  that isn't in your prefixes (behind NAT on your upstream's link, say), the page says so.
- **Their traffic back to you:** on request (the purple button next to the tree), a one-off RIPE Atlas traceroute
  to your probe target (Settings › Monitored network) from up to 3 probes inside their network, or, if Atlas has
  none there, inside one of their main upstreams: the path back from there, drawn on the tree in purple. About 60
  credits a probe, counted against your daily cap. Needs [RIPE Atlas](#ripe-atlas).
- **Route Views too:** tick *also ask Route Views* to add each collector's view of their prefix (one of its ~100
  daily connections per lookup, reused for 30 minutes, and never more than 80% of a collector's day) and the
  paths toward you from the latest scheduled snapshots.

**History:** every lookup, traceroute and trace back is kept per target, as periods ("this path from 09:00 to
17:30"), for 400 days; the page lists what changed.

**Watch list** (admins): *Watch* a target to have it checked every 15 minutes to 24 hours. Each check looks it up
and traces it; a path that's different in two checks in a row counts as a change (a router that answers
traceroutes only some of the time doesn't make one), goes into its history and, if the watch alerts, sends a
*Watched path changed* alert. A watch can also trace back from them with RIPE Atlas, at most every 6 hours (~180
credits each time).

**Who can run checks:** traceroutes, RIPE Atlas traces and Route Views lookups send traffic from the server or use
your credits and Route Views' allowance, so the bottom of the Path finder page (admins only) sets who may run
them: everyone signed in (the default), admins only, or nobody. Looking paths up is always open to everyone
signed in.

## API tokens (Settings › API tokens)

Your own scripts and dashboards can read bgpcanary through a small JSON API (`/api/v1/`): the monitor's status
with each prefix's visibility and state, the events with the Events page's filters, and what a neighbouring
network is to you. Any signed-in user creates tokens under **Settings › API tokens**; a token is shown once (only
a hash is kept), can read what its owner can, and is sent as `Authorization: Bearer …`. Revoke tokens there, or
as an admin on the Users page. Endpoints, examples and what's promised to stay the same: [API.md](API.md).

## The config file

`/etc/bgpcanary/config.toml` holds the settings needed before the service starts:
- `[storage] db_path`;
- `[web] listen_host`, `listen_port`, `secret_key` (signs login cookies; keep it secret);
- first-start defaults for everything else.

Values saved in the web UI take precedence. After editing the file, run `sudo systemctl restart bgpcanary`
(`rc-service bgpcanary restart` on Alpine).

In the container image, the file is `/var/lib/bgpcanary/config.toml` in the data volume. It's created on the
first start, and the listen address comes from environment variables instead; see
[DOCKER.md](DOCKER.md#environment-variables). Restart with `docker restart bgpcanary` after editing it.

## Command line

```bash
sudo bgpcanary-admin users                               # list accounts
sudo bgpcanary-admin useradd NAME --role viewer --must-change
sudo bgpcanary-admin useradd admin                       # reset a password (e.g. if you're locked out)
sudo bgpcanary-admin userdel NAME
sudo bgpcanary-admin test-alert                          # send a test alert on every channel
sudo bgpcanary-admin version
sudo bgpcanary-admin backup - > bgpcanary.db             # a consistent copy of the database, while it runs
sudo bgpcanary-update [--check | --rollback | --version X.Y.Z]
sudo journalctl -u bgpcanary -f                          # live log (Alpine: tail -f /var/log/bgpcanary/bgpcanary.log)
```

In a container, run them as `docker exec -it bgpcanary bgpcanary-admin ...`, without `sudo`. For `backup -`, leave
out `-it` (a terminal would mangle the data).

## Where things live

| What | Where |
|---|---|
| Program | `/opt/bgpcanary` (code, Python environment, deploy scripts) |
| Database | `/var/lib/bgpcanary/bgpcanary.db` (SQLite) |
| Backups | `/var/backups/bgpcanary/` (root only; before 1.2.2: `/var/lib/bgpcanary/backups/`) |
| Settings file | `/etc/bgpcanary/config.toml` |
| First admin password | `/etc/bgpcanary/initial-admin-password` |
| Web server config | `/etc/nginx/conf.d/bgpcanary.conf` (Alpine: `/etc/nginx/http.d/bgpcanary.conf`) |
| Certificate | `/etc/pki/tls/certs/bgpcanary.crt` and `/etc/pki/tls/private/bgpcanary.key` (Alpine: `/etc/ssl/certs/bgpcanary.crt` and `/etc/ssl/private/bgpcanary.key`) |
| Service | `bgpcanary.service` (Alpine: `/etc/init.d/bgpcanary`, logging to `/var/log/bgpcanary/`); runs as user `bgpcanary`, behind nginx on 127.0.0.1:8080 |

In the container image, everything bgpcanary keeps is in the data volume, `/var/lib/bgpcanary`; see
[DOCKER.md](DOCKER.md#the-data-volume).
