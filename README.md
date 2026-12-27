# bgpcanary

**An early warning for your BGP routes.** bgpcanary watches how the rest of the internet sees the prefixes
your network announces. It alerts you when they disappear, get hijacked, leak, or suddenly move between your
upstream providers. With the optional RIPE Atlas checks it also tests whether traffic actually reaches you.
For every incident it builds an evidence pack you can send to the provider responsible.

It's for networks with their own ASN: ISPs, hosting companies, enterprises, universities. It needs **no BGP
session and no access to your routers**: everything comes from public route collectors and measurement
networks.

<table>
<tr><td width="50%" align="center" valign="top"><a href="https://www.youtube.com/watch?v=CD37HJx4V_A"><img src="https://img.youtube.com/vi/CD37HJx4V_A/maxresdefault.jpg" alt="Play the short video on YouTube"></a><br><b>▶ <a href="https://www.youtube.com/watch?v=CD37HJx4V_A">Watch the short video</a></b><br><sub>A quick look, in 42 seconds</sub></td><td width="50%" align="center" valign="top"><a href="https://www.youtube.com/watch?v=WHPlrrQDq4Y"><img src="https://img.youtube.com/vi/WHPlrrQDq4Y/maxresdefault.jpg" alt="Play the full walkthrough on YouTube"></a><br><b>▶ <a href="https://www.youtube.com/watch?v=WHPlrrQDq4Y">Watch the full walkthrough</a></b><br><sub>Every page, clicked through, in 22 minutes</sub></td></tr>
</table>

<p align="center"><b>Prefer reading?</b> <a href="https://gregsowell.com/?p=8226"><b>The blog post</b></a> covers each part in writing.</p>

<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/tree-event-dark.webp"><img src="docs/images/tree-event-light.webp" alt="The connectivity tree replaying an outage: branches that dropped out turn red"></picture>
  <br><em>The connectivity tree replaying a real outage: visibility fell to 4 of 332 RIS peers, and every branch that
  dropped out is red. Drag the slider or press Play to watch it unfold.</em>
</p>

## What it does

- **Live visibility:** how many of RIPE RIS's ~330 peers see each prefix, in 30-second steps, with 90 days of history loaded on day one.
- **One dashboard for all your prefixes:** a combined view by default (a status table with problems first, one visibility line per prefix, combined upstream chains), or pick one or a few prefixes to see just those.
- **Connectivity tree:**
  - An interactive map from your ASN out through your upstreams and their carriers, showing who carries you and who doesn't (a neighbour that reaches you some other way, like your own peer, isn't flagged), and for a month, which networks your upstreams are no longer peered with.
  - Several prefixes in one tree, one colored strand each, so a filter that drops just one of them stands out.
  - Go back to any moment in the last 90 days, zoom in on a stretch of the timeline, fold branches or leave out upstreams, and export what you see as a GIF or an MP4, with captions that say what's going on.
- **Path finder:**
  - enter an IP address, prefix, AS number or host name to see the known AS paths between your network and theirs as a tree, built from what RIS (and optionally Route Views) peers see toward each of you, with the shortest one highlighted. The paths follow how networks pass traffic on (a peer carries it only to its own customers), and peerings that RIS can't see but PeeringDB makes possible are shown dotted;
  - a traceroute from the bgpcanary server marks the path your traffic takes, each hop with its network, exchange (from PeeringDB), name and the delay it adds, and a RIPE Atlas probe in their network traces the path back to you;
  - each target's history, and a watch list that re-checks targets on a schedule and alerts when the path in use changes.
- **Internet exchanges:** peers at your exchanges are recognized automatically from PeeringDB, and kept apart from your transit providers. They get one Exchanges branch in the tree and no false "unexpected upstream" warnings, and you're alerted when many of an exchange's peers drop at once or a peer leaks your routes.
- **Doesn't cry wolf over RIPE's data:** an outage seen in RIS is checked against Route Views (and RIPE Atlas) before it's reported as critical, and control prefixes of other networks show when RIPE's data is at fault. A data-sources panel shows how each source looks.
- **Detection and alerts** (email, Slack, Microsoft Teams or any webhook), each type switchable with its own thresholds:
  - outages and brief dips;
  - origin hijacks, more-specific and covering announcements, your ASN in someone else's path;
  - missing or unexpected upstreams;
  - **an upstream going down**: one of your upstreams losing almost all of its paths while you stay up through the others, with what changed behind it (which of its own upstreams stopped carrying you, which of its transits don't carry your prefix, whether its own network is still reachable);
  - **a transit lost behind an upstream**: a network behind one of your upstreams that stops carrying you on from it, such as your upstream losing one of its own providers, even when the internet finds another way in at once and nothing else shows it (on by default, and can be switched off);
  - **upstream shifts**: a large share of the internet switching providers within minutes, such as a session flap, naming the network behind your upstreams whose way to you changed;
  - **reachability loss**: RIPE Atlas probes can't reach your addresses, even when BGP looks fine;
  - **RIS Live stopped**: bgpcanary cut off from its live routing data for an hour (you choose how long), so you know when it's half blind.

  A channel that fails is tried again for about an hour, and an alert that a restart cut off goes out at the next start. **Maintenance mode** holds the alerts while you work on your network, for a set time, so it can't be left on: when it ends, what's still wrong is sent and what came and went isn't.
- **Background checks:**
  - transits that carry your upstream's routes but not yours, usually a prefix-filter problem (one you already know about is a click to stop reporting);
  - IRR route objects, as-sets, RPKI/ROA validity, and simulated upstream filters, with a change log.
- **BGP data:** the RIS peers' current paths grouped by the way in (transit → upstream) and the next network out, next to what Route Views' collectors see; what changed, as bursts of old → new paths with the changed hops marked; the raw update log; the collectors' raw `show ip bgp`.
- **Reachability:** ping and traceroute toward you from Route Views' collectors, on a schedule and when something breaks, and, with RIPE Atlas (optional):
  - ping and traceroute from probes in thousands of networks;
  - latency and loss per carrier, radial traceroute maps;
  - several targets compared side by side (for example, each border router's peering address);
  - one-off tests to any address.
- **The whole picture around an event:** every event page opens with what else went on in the half hour around it, whether or not that raised an alert of its own: which RIS peers changed path and where they went, the ping rounds that stood out, every other event, and what wasn't heard live. An alert about an address outside your prefixes shows your prefix's tree too, and the tree's timeline carries a pin for each of them.
- **Possible causes:** what the evidence of an event points to, in plain words, with the facts behind each cause and what to check next. They come from fixed rules, and no network is named just for being on the path.
- **Evidence for providers:** every event page collects the timeline, upstream mix, raw AS paths, Route Views output and Atlas results. One click turns it all into a PDF to send to the provider, with the path tree pictured before the event, at its peak and now; another makes a five-second GIF or MP4 of the tree from just before the event to just after it. A plain-text report is there too.
- **Events replayed together:** tick several events and watch them one after another in the connectivity tree, with the quiet time between them cut out. The list downloads as a CSV file for a spreadsheet.
- **A JSON API** for your own scripts and dashboards, with per-user tokens: the monitor's status, the events, and what a neighbouring network is to you ([docs/API.md](docs/API.md)).
- **A built-in MCP server**, off until you turn it on, so an AI assistant (Claude Code, Cursor, VS Code, Claude Desktop) can ask your bgpcanary what's wrong, what happened and what a network is to you, read-only ([docs/MCP.md](docs/MCP.md)).
- **Multi-prefix and IPv6.** Viewer and admin roles. Everything configurable in the web UI.

## Screenshots

<table>
<tr><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.webp"><img src="docs/images/dashboard-light.webp" alt="Dashboard"></picture><br><sub>Live visibility, upstreams and outages at a glance</sub></td><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/multi-dark.webp"><img src="docs/images/multi-light.webp" alt="Multi-prefix dashboard"></picture><br><sub>Several prefixes: problems first, one line each</sub></td></tr>
<tr><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/tree-dark.webp"><img src="docs/images/tree-light.webp" alt="Connectivity tree"></picture><br><sub>Who carries you, and who doesn't: a neighbour that reaches you another way isn't flagged</sub></td><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/upstream-down-dark.webp"><img src="docs/images/upstream-down-light.webp" alt="An upstream-down event, with the path tree during it"></picture><br><sub>An upstream going down: what changed behind it, and where your paths went</sub></td></tr>
<tr><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/pathfinder-dark.webp"><img src="docs/images/pathfinder-light.webp" alt="Path finder"></picture><br><sub>Path finder: the known AS paths to any network, with the one your traffic takes (dashed where RIS can't see it)</sub></td><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/pathfinder-trace-dark.webp"><img src="docs/images/pathfinder-trace-light.webp" alt="Path finder traceroute"></picture><br><sub>The traceroute from your server: each hop's network and exchange, and where the delay builds up</sub></td></tr>
<tr><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/data-paths-dark.webp"><img src="docs/images/data-paths-light.webp" alt="BGP data: paths grouped by the way in"></picture><br><sub>BGP data: how the internet reaches you, grouped by the way in</sub></td><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/data-changes-dark.webp"><img src="docs/images/data-changes-light.webp" alt="BGP data: what changed, in bursts"></picture><br><sub>What changed: every peer's old → new path in bursts, changed hops marked, linked to the event</sub></td></tr>
<tr><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/events-dark.webp"><img src="docs/images/events-light.webp" alt="Events page with filters"></picture><br><sub>Events: open or closed, by type and severity, ready to replay</sub></td><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/replay-together-dark.webp"><img src="docs/images/replay-together-light.webp" alt="Several events replayed together"></picture><br><sub>Several events in one replay, the quiet time between them cut out (✂)</sub></td></tr>
<tr><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/event-dark.webp"><img src="docs/images/event-light.webp" alt="Event page"></picture><br><sub>Every event's evidence, ready for a provider ticket</sub></td><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/neighbour-dark.webp"><img src="docs/images/neighbour-light.webp" alt="A neighbouring network's page"></picture><br><sub>A neighbour you didn't expect: what it is to you, in one click</sub></td></tr>
<tr><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/multi-tree-dark.webp"><img src="docs/images/multi-tree-light.webp" alt="Connectivity tree with several prefixes"></picture><br><sub>One strand per prefix, so a filter that drops just one stands out</sub></td><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/atlas-dark.webp"><img src="docs/images/atlas-light.webp" alt="RIPE Atlas traceroute map"></picture><br><sub>RIPE Atlas: where traceroutes toward you go, and where they stop</sub></td></tr>
<tr><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/registry-dark.webp"><img src="docs/images/registry-light.webp" alt="Registry checks"></picture><br><sub>IRR, as-sets, RPKI and simulated upstream filters</sub></td><td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/alerts-dark.webp"><img src="docs/images/alerts-light.webp" alt="Alert settings"></picture><br><sub>Every alert type with its own thresholds</sub></td></tr>
</table>

<sub>Shown in your GitHub theme (light or dark). The network's own ASN, prefix and router addresses are blurred.</sub>

## Quick start

On a fresh **Rocky Linux, AlmaLinux or RHEL 9 or 10** server (2 vCPU / 2 GB RAM / 20 GB disk is plenty):

```bash
sudo dnf -y install git
git clone https://github.com/gregsowell/bgpcanary.git
cd bgpcanary
sudo ./deploy/install.sh --fqdn bgp.example.com
```

On **Alpine Linux 3.22+** it's the same, as root: `apk add bash git` first, then the clone and `./deploy/install.sh`.

Open `https://bgp.example.com/`, sign in as `admin` with the password the installer printed, choose a new
password, and enter your ASN and prefixes. bgpcanary first loads 90 days of history, usually in a few minutes,
with a progress bar on every page. Then live monitoring starts and the dashboard switches over by itself.

Full instructions, including DNS, certificates and firewall: **[docs/INSTALL.md](docs/INSTALL.md)**.

### Or in a container

An image for Docker and Podman, on amd64 and arm64: `ghcr.io/gregsowell/bgpcanary`.

```bash
mkdir bgpcanary && cd bgpcanary
curl -fsSLO https://raw.githubusercontent.com/gregsowell/bgpcanary/main/deploy/docker/compose.yaml
docker compose up -d
docker compose logs bgpcanary     # the initial admin password
```

It serves plain HTTP on port 8080, for a reverse proxy that adds HTTPS. Proxy examples, settings, backups and
moving an existing install into a container: **[docs/DOCKER.md](docs/DOCKER.md)**.

## Updating

```bash
sudo bgpcanary-update
```

It backs up your database and settings, installs the latest release, and checks it's healthy;
`--rollback` undoes it. Admins see an "update available" badge in the web UI when a new release is out.
See **[docs/UPGRADING.md](docs/UPGRADING.md)**.

In a container: `docker compose pull && docker compose up -d`. The database is backed up before the new version
first starts.

## Documentation

| | |
|---|---|
| [Installation](docs/INSTALL.md) | Requirements, install, first login, certificates, uninstalling |
| [Containers](docs/DOCKER.md) | The Docker/Podman image: reverse proxies, settings, updates, backups |
| [Upgrading](docs/UPGRADING.md) | Updates, backups, rolling back |
| [Configuration](docs/CONFIGURATION.md) | Every setting, alerts, RIPE Atlas, the command line, where files live |
| [API](docs/API.md) | The JSON API: tokens, status, events, neighbours, and the webhook payload |
| [MCP server](docs/MCP.md) | Let an AI assistant (Claude Code, Cursor, VS Code, Claude Desktop, ...) read your bgpcanary |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Common problems and how to fix them |
| [Changelog](CHANGELOG.md) | What changed in each release |
| [Contributing](CONTRIBUTING.md) | Reporting bugs, suggesting features, sending changes |
| [Security](SECURITY.md) | Reporting a vulnerability |

## Data sources

bgpcanary is built on public infrastructure run by the networking community. It uses each source politely:
rate limits are respected, and the RIPEstat requests identify themselves. Please use them the same way.

| Source | Used for |
|---|---|
| [RIPE RIS Live](https://ris-live.ripe.net/) | Real-time BGP updates from ~330 peers (the main detector) |
| [RIPEstat](https://stat.ripe.net/) | Current state (looking glass), per-second history (BGPlay), AS names and neighbours |
| [Route Views](https://www.routeviews.org/) | `show ip bgp`, ping and traceroute from their collectors (telnet; kept within their daily limits) |
| [RADb IRR](https://www.radb.net/), [PeeringDB](https://www.peeringdb.com/), RPKI via RIPEstat | Registry watch; which of your neighbors are peers at your internet exchanges; whose port a traceroute hop at an exchange is |
| [RIPE Atlas](https://atlas.ripe.net/) (optional) | Ping and traceroute from probes worldwide; needs your own API key and credits |
| [Team Cymru](https://www.team-cymru.com/ip-asn-mapping) | IP-to-ASN lookups for traceroute hops |

## Support

bgpcanary is made by [The Brothers WISP](https://thebrotherswisp.com). If it helps your network, please
support us on [Patreon](https://www.patreon.com/thebrotherswisp).

## Thanks

To [Kintoyyy](https://github.com/Kintoyyy), whose [fork of bgpcanary](https://github.com/Kintoyyy/bgpcanary) inspired
most of 1.7.19: possible causes, MP4 export with captions, zooming, folding and choosing upstreams in the tree, the
dashboard's pins, the CSV export, "Keep me signed in" and faster route lookups. The code here is bgpcanary's own.

## License

bgpcanary is **source-available** under the [Functional Source License 1.1 with an Apache 2.0 future license](LICENSE.md) (FSL-1.1-ALv2):

- **You may** use it for free, including in your business to monitor your own networks, modify it, and run it for clients as part of professional services.
- **You may not** sell it, or offer it (or something substantially similar built from it) as a commercial product or hosted service that competes with bgpcanary, without a separate agreement. For commercial licensing, contact the author.
- **Two years after each release**, that release becomes available under the Apache License 2.0.

Copyright 2026 Greg Sowell. Third-party components downloaded at install time keep their own licenses:
Chart.js (MIT) and gif.js (MIT).
