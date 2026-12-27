# Changelog

All notable changes are listed here, newest first. Versions follow [semantic versioning](https://semver.org/):
`MAJOR.MINOR.PATCH`, where patch releases only fix bugs, minor releases add features without breaking
anything, and major releases may need you to read the notes before upgrading.

## [Unreleased]

## [1.7.19] - 2026-12-27

Except for the email changes, the ideas in this release come from [Kintoyyy's fork of bgpcanary](https://github.com/Kintoyyy/bgpcanary), which had them first. The code here is bgpcanary's own. Thank you for the inspiration!

### Added
- **Possible causes on event pages.** A new panel says in plain words what the evidence points to: your session with an upstream, a link further out, RIPE's data rather than your network, and so on. Each cause comes with the facts behind it and what to check next.
  - *Likely* means that little else fits. Otherwise a cause is *possible*, and there can be several. What was looked at and doesn't fit is listed too.
  - Fixed rules work the causes out from what bgpcanary saw, and they can be wrong: your router's log knows more. No network is named only because of where it stands on a path.
  - It covers outages and brief dips, upstreams that went down, went missing or shifted, transits lost behind an upstream, exchange peers lost, peer leaks, hijacks and reachability loss.
  - The PDF and the plain-text report have the causes too, without the *What to check* part: that's for you, not for your provider.
- **The path tree exports as an MP4, too.** *Export MP4* is next to *Export GIF*, and event pages have *Download evidence MP4*. The video is sharper than the GIF and much smaller (0.5 MB instead of 2.7 MB for one event). Your browser makes it, so nothing is uploaded. Browsers only offer their video encoder to pages on HTTPS; where there is none, the button says why, and the GIF works as before.
- **Captions on exported frames** say what's going on at that moment: an event, many routes changing at once, lost pings. Untick *Captions* to leave them out.
- **Zoom in on the tree's timeline.** Drag across it to see only that stretch, and double-click it to zoom out. The export range goes along.
- **Fold branches of the tree.** Click a network to fold what's behind it, and click it again to open it. A click on *+12 more* shows the whole list, and *Reset branches* puts everything back.
- **Choose which ways in the tree shows.** Tick boxes for your upstreams and exchanges leave out the ones you don't want to see or export.
- **Pins on the dashboard's timeline.** The tree there marks the events in its window and the times when many routes changed at once, as the one on event pages does. Click a pin to go to that moment; the line under the slider links to the event.
- **Events as a CSV file.** *Download CSV* on the Events page saves every event the page's filters match, for a spreadsheet.
- **Keep me signed in,** a tick box on the sign-in page. It's ticked, which is how signing in has always worked. Without it you're signed out when the browser closes, or after 12 hours without use, so untick it on a computer you share.
- **Email: *Don't verify the server's certificate*,** under Settings › Alert channels › Email, for your own mail server with a self-signed certificate. The connection is still encrypted, but nothing checks who is at the other end, so don't use it for a server on the internet. In the config file it's `tls_verify = false` under `[alerts.email]`.

### Changed
- **An email that can't be sent says what to change.** The test button and the alert log showed Python's own error, such as `Connection unexpectedly closed: timed out` for port 465 with STARTTLS. Now they say which step failed, what the mail server answered and what to try. When the server refuses only some of the recipients, the log says which. See [Troubleshooting](docs/TROUBLESHOOTING.md#alerts-dont-arrive).
- **Event pages, trees and reports are faster with a long history.** To find who had which route at a given moment, bgpcanary read everything stored for the prefix, which took over a second with 300,000 updates. It takes a few milliseconds now. The tree's data also travels compressed, at about a quarter of its size.
- **A dashboard in a background tab no longer reloads** its tree and charts every minute. It catches up as soon as you look at it.

### Fixed
- **Everyone was signed out 7 days after signing in,** however much they used the site. It was meant to be 7 days without use, and now it is. You still sign in again every 30 days.

## [1.7.18] - 2026-12-20

### Fixed
- **An RPKI-invalid route is a critical alert now, as it was meant to be.** Many networks reject a route that a ROA makes invalid. But the registry watch looked for the status `invalid`, and RIPEstat answers `invalid_asn` or `invalid_length`, so you got a warning that said to create a ROA. Now the alert is critical, and it says which ROA is in the way and which one to create.
  - Going from no ROA to a wrong one gets an event and an alert of its own. Until now it only changed the wording of the open *RPKI-unknown* notice, and nothing was sent.
  - If your route is RPKI-invalid already, the first registry check after the update sends that alert.
- **One wrong ROA no longer looks like several problems.** `whois.radb.net` leaves the route objects of RPKI-invalid routes out of its answers, so the same ROA also opened *No IRR route object*, reported the filters that would reject you for lack of one, and logged your route object as removed. The check finds it now, and the Registry page says that it's registered, but RPKI-invalid.
- A ROA for AS0, which means that nobody may announce the prefix, is no longer reported as one that authorizes AS0 to originate it.
- A RIPEstat answer without an RPKI state in it no longer counts as having no ROA. It's treated like no answer: your notices stay as they are until the next check.

## [1.7.17] - 2026-12-19

### Fixed
- **One unanswered lookup no longer ends a registry check** ([#16](https://github.com/gregsowell/bgpcanary/issues/16)). The registry watch looks your prefixes up at `whois.radb.net`, and a single lookup that timed out dropped the whole check until the next hour. The only sign of it was a Python traceback in the log, ending in `TimeoutError: timed out`. Now:
  - a lookup that gets no answer is tried twice more before the check gives up;
  - a check that still can't finish is made again 10 minutes later. Until then the Registry page says when and why it didn't finish and keeps the last results, and the log gets one line;
  - before the first results are in, the page says so instead of staying empty.

  If it keeps happening, see [Troubleshooting](docs/TROUBLESHOOTING.md#the-registry-page-says-the-last-check-didnt-finish).
- **A lookup that failed could be taken for an answer.** When `whois.radb.net` hung up or answered with an error, the check read that as "not registered": it could open a *No IRR route object* warning and log your route object as removed, then added. A RIPEstat failure closed an open RPKI notice, and the next check opened it again. When PeeringDB turned a lookup away, your upstreams counted as having no as-set there for a day. Now what couldn't be checked stays as it was until the next check.
- **An as-set's page said "Internal Server Error" when `whois.radb.net` didn't answer.** It says what happened now, and so does the card that opens when you point at an as-set.

## [1.7.16] - 2026-12-16

### Added
- **Allowed more-specifics: a sub-prefix another network may announce isn't reported** ([#15](https://github.com/gregsowell/bgpcanary/issues/15)). A more-specific of your prefix from another AS is reported as critical, since that's what a hijack of part of your space looks like, and the only way to quiet one you'd agreed to was to turn more-specific alerts off altogether. Now list it under Settings › Detection & data sources (*Allowed more-specifics*, also in the More-specific row of Alert channels › What to alert on), one per line, the prefix and the AS allowed to originate it: `198.51.100.128/25 AS64505`. Space you've let a customer with its own AS announce, say, or a DDoS protection service. Admins can also press *Allow AS64505 to announce 198.51.100.128/25* on the event's page, and the alert says how. Then:
  - that prefix from that AS isn't reported, and its open events close without a "resolved" alert;
  - the same prefix from any other AS still is, and so is anything more specific;
  - the registry watch no longer reports that AS's route object for it as a conflicting route object, and the Registry page marks it *allowed*.

  The config file can list them too, as `allowed_more_specifics = [...]` under `[detection]`. See [Allowed more-specifics](docs/CONFIGURATION.md#allowed-more-specifics).

## [1.7.15] - 2026-12-11

### Added
- **Transit customers.** If you sell transit, list the networks you sell it to under Settings › Monitoring (*Transit customer ASNs*), or as `customers = [...]` under `[monitor]` in the config file. Your ASN in front of theirs in a path is expected, so their routes are no longer reported as *Your ASN in someone else's path*. Every network after yours in a path has to be listed, so add your customers' own customers if you carry those too. A customer passing you routes from its other providers or peers is still reported, because that's a leak through you. See [Monitored network](docs/CONFIGURATION.md#monitored-network-settings--monitored-network).

### Fixed
- **A BGP session reset could raise an *Expected upstream missing* alert.** The event opened as soon as an upstream carried none of a prefix's paths at the end of a 30-second bucket, so a reset that was over within a minute still sent an alert and then its recovery. Now the upstream has to carry none of them for the sustain time (a minute by default, the outage setting). An upstream that usually carries a good share of them and loses them all is an *Upstream down* event, which says more, and it's no longer reported as a missing upstream as well.
- **The end of a peer leak raised an *Upstream shift* warning.** Its close said the routes had settled on a new mix, though it was the mix from before the leak. When a leak ends, the RIS peers that went through the peer go back to your upstreams, and that counted as a move between them. An exchange dropping out did the same: everyone who reached you through it coming in through your transit opened an upstream shift ahead of the *Exchange peers lost* event. Now only RIS peers that leave one upstream for another count. Peers moving to or from your exchange peers have checks of their own.
- **Event titles said "(1 peers)".** They say "(1 peer)" now, and so do the other places that print a count: the evidence on event pages and in reports, the transit filter notices and the Registry page.
- The docs described the *Owned space* setting backwards: your announcements inside it are what's *not* flagged.

## [1.7.14] - 2026-12-11

### Added
- **Maintenance mode: alerts wait while you work on your network.** Settings › **Maintenance mode** (admins) turns it on for a set time: 15 minutes to 8 hours, or any number of minutes up to a day, with an optional note. It ends by itself when the time is up, so it can't be left on by mistake. While it's on, every page has a banner saying until when and who started it. Admins get *+30 min* and *End now* on the banner, and the Settings panel extends it by 15 minutes to 8 hours. Everything is watched and recorded as usual, and the alerts wait. When it ends:
  - an event that's still going sends its alert then, marked as held during maintenance;
  - an event that came and went during it sends nothing;
  - an event that had alerted before maintenance began and ended during it sends its recovery.

  The event page says when an event began during maintenance and which of its alerts are waiting. The API's `/api/v1/status` has a `maintenance` field, and the service log records who started, extended or ended it. See [Maintenance mode](docs/CONFIGURATION.md#maintenance-mode).
- **A *RIS Live stopped* alert.** RIPE's RIS Live stream is how bgpcanary sees route changes as they happen. It drops now and then, and bgpcanary reconnects within minutes. When it has been cut off for 60 minutes, because it can't reconnect or isn't back in sync, a warning opens. It clears once the stream is back. Change the time (10 minutes to a day) under its alert type's settings (Alert channels › What to alert on), or with `[detection] ris_live_alert_minutes` in the config file. A connection that's up but quiet doesn't count: the stream carries only what concerns your prefixes, and that can be nothing for hours. The event is on the Events page either way; whether it sends an alert is up to its alert type. Meanwhile, as before, the looking glass is checked every few minutes, and what was missed is filled in from RIPEstat's history once the stream is back.
- **`/healthz` says whether RIS Live is connected:** `ris_live` is `connected`, `disconnected` or `starting`, and `ris_heard_s` is the seconds since anything was last heard. That can be hours on a connection that's fine, so watch `ris_live`. Maintenance mode isn't shown there, since `/healthz` needs no sign-in. See [the API](docs/API.md#get-healthz-no-token).

### Changed
- **An alert that fails on a channel is tried again for about an hour.** If the mail server or a webhook doesn't take it, that channel alone is tried again 2, 5, 15 and 30 minutes later; the other channels aren't sent it twice. A retry says it's late and when the first try was. The event page shows what's waiting and when the next try is. An opening or escalation whose event is over by then isn't sent again, since its recovery says it all.
- **An alert that a restart cut off goes out at the next start**, unless it's more than 6 hours old, marked as late because bgpcanary was restarted. It used to be lost.
- **Tree pictures can't hold an alert up for long.** Drawing them waits 60 seconds at most, and the lookup of your upstreams' neighbours 20 seconds, with the upstreams looked up at the same time. After that the alert goes without its pictures. A slow RIPEstat could hold an alert for minutes.
- **Container: a new version doesn't start if the database couldn't be backed up first.** It used to log the failure and update the database anyway, which left an update that couldn't be undone. Now it stops with the database untouched, so the previous image still runs on it, and says why. Make room and start again, or set `BGPCANARY_SKIP_BACKUP=1` to go on without a backup. See [Updating](docs/DOCKER.md#updating).
- RIPEstat lookups share one connection instead of opening one each. The Path finder's cache of Route Views answers is capped, and background jobs are kept track of until they finish.
- **Tests** for every route detector and for alert delivery.

### Fixed
- **A missing upstream could be reported resolved while it was still missing.** That happened in two ways:
  - **an outage:** while the prefix couldn't be seen at all, the *Expected upstream missing* event ended, and it opened again when a few routes came back. One outage could send a string of these alerts and their recoveries. Now none opens during an outage (or the dip that starts one), and one that was already open stays open until the upstream carries the prefix again;
  - **an upstream-down event:** when one opened for the same upstream, the missing-upstream event ended a minute later. Now it stays open.
- **A path that ends in an AS_SET** (a set of networks from an aggregate, like `{64500,64511}`) **could read as a hijack that wasn't.** The same set read as its first member in some places and its lowest in others. Now it reads as your ASN when your ASN is in the set, and otherwise as its lowest member, everywhere.
- **`covering_ignore` in the config file missed prefixes written differently** from how RIS writes them: upper-case IPv6, or with host bits set. They're matched now. An entry that isn't a prefix is ignored, with a warning in the log. Saved settings already did this.
- **The summary of your ASN in many other networks' paths gave advice that didn't help.** It said to list those prefixes as monitored, or as address space you hold. The first turns them into origin-hijack alerts, and the second doesn't quiet them. It now says what it means: this is expected if you give those networks transit, and otherwise it's a leak or a forged path.

## [1.7.13] - 2026-12-10

### Fixed
- **An event's path tree could show red dashed "dropped" branches before anything had happened.** The tree colors each moment against the event's healthiest point: the last moment before the event's start when the most RIS peers saw your prefix. But an event can be dated after its first route changes. When RIPE's live feed drops, bgpcanary only sees the changes at the resync after it and dates the event then, while the updates filled in later from RIPE's archive keep their real times. If one RIS peer also lost the route for a second during those changes, the healthiest point fell in the middle of them. The moments before the event were then compared with a moment after the changes had begun, so the colors read backwards: branches that were about to gain routes showed as dropped, and the ones about to lose them as new. Now:
  - the healthiest point comes before the route changes leading into the event began (the run of changes up to its start, each within 2 minutes of the next), and the tree's header shows its time. The evidence GIF uses the same point;
  - the evidence PDF's and the alert emails' *Before the event* picture uses the same rule. It used to show the moment the event was dated, which could already be after those changes;
  - so do the *before* column of the event page's *who carried it* table and its AS path lists.

## [1.7.12] - 2026-12-05

### Fixed
- **BGP data showed only "Internal Server Error" when a RIS peer heard your prefix with no upstream in the path** ([#14](https://github.com/gregsowell/bgpcanary/issues/14)). That RIS peer's route is your ASN alone. The peer is either your own router, with a session of its own with a RIS route collector, or an exchange's route server that feeds RIS, since route servers don't add themselves to the path. Both are common at exchanges where RIS has a collector. The *Paths* tab broke on that route. It's now a way in of its own, "you directly". Other pages misnamed the same route:
  - the dashboard's *Current upstream chains* showed it as a bare "→ AS" and your number;
  - the *Changes* tab and an event's "around this event" said its announcements and withdrawals had "changed further out (same way in)".

## [1.7.11] - 2026-12-03

### Added
- **Known transit filters: stop reporting a transit you already know won't carry you.** Your upstream's transit may accept only certain prefixes from it, or you may keep a prefix away from a network on purpose. The transit filter check reported such a transit every time it ran, with nothing to do about it but switch the check off. Now an admin marks it as a known filter and it isn't reported. From:
  - **the notice's page:** *Stop reporting AS64511 behind AS64496* does it in one click, for all your prefixes and for good. *More options* chooses which (only for one prefix, that transit behind any of your upstreams, or every transit behind that upstream), how long (for good, until it carries you again, 7 or 30 days) and a note. Transit-filter alerts link there (*Known filter? Stop reporting it*). The link only opens the page, so a mail scanner that follows links can't mark anything;
  - **the Registry page's *who carries you* table and the transit filter check's table on the Settings page:** *Stop reporting* next to a transit that isn't carrying you;
  - **Settings › Alert channels › Known transit filters:** the list, with Remove, and a form to add one by AS number;
  - **the config file:** `[detection] transit_filter_ignore = ["AS64511 behind AS64496", "any behind AS64497 for 192.0.2.0/24"]`.

  The open notices it covers close without a "cleared" alert. It stays on the tables and in the tree, marked as a known filter, and an upstream-down alert still counts it among the transits that don't carry your prefix. Removed, it's checked again. See [Known transit filters](docs/CONFIGURATION.md#known-transit-filters).
- **Container: the initial admin password can stay out of the log.** For container logs that go somewhere other people can read: with `BGPCANARY_HIDE_INITIAL_PASSWORD=1` set before the first start, the log says where the password is instead of printing it. As before, it's in the owner-only `initial-admin-password` file in the data volume until it's changed. (Proposed in [#10](https://github.com/gregsowell/bgpcanary/pull/10).)

### Changed
- **A *Transit not carrying you* notice clears only once the transit has carried you for 6 hours.** It cleared after two checks in a row that didn't flag it, and that included checks where RIPEstat showed the transit too thinly to judge. Filters don't change by the minute, so many notices that cleared that way opened again within the hour, and each time sent another "cleared" alert. Now:
  - a notice clears once the transit has been seen carrying you (or reaching you another way) for 6 hours; *Clear a notice after* under the alert's settings changes that;
  - a notice whose transit RIS barely sees behind your upstream any more closes after a day;
  - a check that can't decide (RIPEstat didn't answer, say) changes nothing.

## [1.7.10] - 2026-11-24

### Added
- **All of an event's evidence in one PDF.** Every event page now opens with *Download all evidence (PDF)*: what the page shows, in one file to send to a provider that's having problems. It holds:
  - the event and the independent checks of it, and what else went on around it;
  - the path tree pictured three times: before the event (its steady state, the healthiest moment in the three hours before), at its peak, and where it stands now or after it ended;
  - the timeline, who carried your prefix through each upstream, and the AS paths before, at the peak and after;
  - Route Views' answers, one line a path, RIPE Atlas's results, and the charts;
  - the raw BGP updates, as an appendix.

  All times are UTC. The text is real text, so it can be searched and copied, and each section has a bookmark. An event open for weeks has thousands of ping rounds and probes behind it: the PDF keeps the first and the last of each such list and says how many it left out, as the page has them all. Your alert channels and how you filed a neighbour stay out of it.
- **Download evidence GIF**, next to it: the path tree from two minutes before the event to two minutes after it ends (or now), five seconds long at most, lingering where routes change. The tree's own *Export GIF* still does any range at any length.

### Fixed
- **Alert emails could go out without their tree pictures.** Since 1.5.6, drawing them failed when one of your upstreams had carried none of your routes before the event. That covers an upstream that had been down for hours, one in your settings that wasn't live yet, and one that turned up during the event, which is what an *unexpected upstream* alert is about. The email went out without pictures, and the log said "tree images for event N failed; sending without them". Such an upstream is now drawn as the trees on the dashboard and event pages draw it: a red dotted line, "not carrying you".
- **A long title in an alert email's tree picture ran into its legend.** It's drawn smaller now when it would.

## [1.7.9] - 2026-11-24

### Added
- **A Route Views collector that stops working for everyone is replaced by itself.** Route Views retires a collector now and then, or one dies, and nothing tells the networks that ask it: Singapore failed 36 tries over 18 days before anyone noticed. Now one that has failed every try for 3 days while the other collectors answer is looked up in Route Views' archive. If the archive has had nothing from it for a day either, it's down for everyone: bgpcanary asks each of the other collectors the archive lists once, and puts the one that sees the most paths to your prefixes in its place, or drops it if none sees at least five. The first collector also runs ping and traceroute, so its replacement must answer ping, if one of the best three does. You get an FYI alert saying how long it had failed, what the archive showed and what each collector asked saw, and the new collector's answer is kept as its first snapshot. Tries that Route Views' daily limit turned away don't count, and an answer with no paths is an answer.
  - **Your list stays yours.** The swap is stored on its own and applied on top of the list in Settings or config.toml, which isn't changed: it holds while the dead collector is on that list. *Settings › Detection & data sources* lists each swap with an **Undo** button, and the *Data sources* panel mentions it. A collector put back by hand isn't replaced again until it has answered once more.
  - **A collector Route Views still gets data from is never replaced.** Something between your server and it is blocking telnet, or Route Views stopped offering telnet on it, and a swap would hide that. An open warning says so instead, and closes when it answers again. So does one for every collector failing at once, which is your server's side (a firewall, a proxy, routing).
  - On by default. *Replace a Route Views collector that stops working for everyone* switches it off, and the number of days is a setting next to it (also under *Alert channels › What to alert on*). In config.toml: `[routeviews] replace_dead` and `replace_days`.

### Changed
- **New installs no longer ask Route Views' Singapore collector**, which stopped answering on 2026-11-07. Route Views' archive has had no data from it since, and every request to it timed out. AMS-IX (`amsix.ams.routeviews.org`) takes its place in the default list. Existing installs keep their own list: if `route-views.sg.routeviews.org` is in yours, remove it under *Settings › Detection & data sources*, or from `[routeviews] servers` in config.toml.

### Fixed
- **A collector taken off the list still counted on the pages.** Its last answer, however old, was still added into the Route Views paths on the dashboard, BGP data's *Paths* and *Route Views* tabs, the *Data sources* panel and the Path finder's "also ask Route Views", so a list of 9 could read "10 collectors". Only the collectors asked now count.

## [1.7.8] - 2026-11-24

### Fixed
- **RIPE's looking glass coming back after an outage could take routes out of bgpcanary's view that RIS still had.** In November 2026 RIPEstat's looking glass stopped updating for over two days and listed none of a prefix's routes. bgpcanary ignored those answers, as it should. Then the looking glass refilled a little at a time over about a day. One answer that was still missing 24 of a prefix's 330 routes passed for complete, half an hour after the last that didn't. bgpcanary withdrew the 24, and the prefix's visibility read up to 8% low for the next twelve hours. Nothing was alerted, because that's above the outage threshold, but the charts and the history were wrong. Now:
  - an answer missing more than 10 of a prefix's routes counts as incomplete, whatever the prefix's size. It used to be a tenth of them. RIS Live reports withdrawals as they happen, and the looking glass only has to catch the odd one RIS Live missed;
  - after an answer that was incomplete, or more than 90 minutes behind, the looking glass withdraws nothing for 6 hours, instead of 30 minutes after an incomplete one. The *Data sources* panel says how much longer;
  - a route that changed in the hour before the looking glass's data is left as RIS Live has it. The looking glass catches up with each peer's changes minutes after RIS Live reports them. In between, it showed a route RIS Live had just announced as missing, or one it had just seen withdrawn as still there. bgpcanary followed it, until RIS Live set the route right again a few minutes later.

## [1.7.7] - 2026-11-13

### Added
- **Transit lost behind an upstream.** A new event for a network behind one of your upstreams that stops carrying you on from it while the upstream itself stays up, for example when your upstream loses its session with one of its own providers. The RIS peers that came in that way usually find another way in at once, so visibility holds and too few of them change upstream for an upstream-shift alert. Until now nothing was recorded. The event says:
  - how many RIS peers that network usually carries you on to, and how many now;
  - where those peers went, and whether visibility held;
  - whether that network still carries you another way, for instance behind another of your upstreams. Then it may simply prefer that way in now.

  It starts as informational and turns into a warning once it lasts (5 minutes by default), so a minute-long flap is recorded without alerting anyone. While it's informational it shows under *Recent events* on the dashboard, as a blue shade on the strip under the tree, and on the Events page with informational events shown. It ends once that network has carried at least half of its usual peers again for 10 minutes, so one that flaps is one event. One still gone after a day is closed as the new normal.

  An upstream that loses almost all of its paths is still an upstream-down event, which names the networks behind it that stopped carrying you. Its alert carries the tree picture like the other routing alerts, and says so when RIPE's data looked unreliable at the time.
- **The transit-lost event is on by default and has its own settings**, under *Settings › Alert channels › What to alert on* and under *Detection & data sources*:
  - a tick box switches it off, for a network with so many upstreams or peers that it would be noisy;
  - how big a share of a prefix's RIS peers a network must usually carry to be watched (10% by default);
  - how far its peers must drop to count (to a quarter of its usual peers by default);
  - how long it must last to become a warning (0 makes it a warning at once).

  Setting its *Notify* choice to Off keeps the events and stops their alerts.

### Fixed
- **Settings › Detection & data sources: the line under *Warn when this share of peers moves between upstreams* read "undefined 83 of ~330 peers".** It now says what the share means for each prefix: "a shift when 83 of ~330 peers move".

## [1.7.6] - 2026-11-12

### Fixed
- **Event page: the list of raw BGP updates stopped at the event's end.** It covered the five minutes before the start up to the end, so a short event's list left out the route changes that came right after it: a 15-second ping alert's list was empty although RIS heard 174 updates in the next five minutes. An instant event such as a new upstream chain showed only the five minutes before the change. The list now covers the same half hour either side as the rest of the page, and for a long event the half hours around its start and around its end, each with a link to what changed in it.
- **Bookkeeping rows in that list wait behind a tick box** that says how many there are. Looking-glass corrections, seed rows after a restart and stale withdrawals only correct the stored state, and on some events they made up most of the list.
- **When the list reaches its limit it says so:** how many updates the stretch holds, and a link to BGP data for the stretch. It used to stop at 3,000 rows with a "+".
- **An event stored with its end before its start** (releases before 1.3.3 could close one that way) now gets its page, its tree and *Around this event* from its start, instead of a window that stopped half a minute before it.
- Event pages find a stretch's stored updates by time, instead of going through the prefix's whole history first: an eight-day event's page came a second quicker.

## [1.7.5] - 2026-11-12

### Added
- **Pins on an event's timeline.** The strip under the path tree on an event's page now carries a pin for the event and one for each thing *Around this event* lists, so you can see when each of them happened and go there:
  - blue where a burst of route changes began, with a faint band for as long as it lasted;
  - red or orange for a RIPE Atlas ping round that stood out, and for another critical or warning event;
  - grey for an info event (a new upstream chain, say) and for a stretch that wasn't heard live.

  Point at a pin to read what it is. Click it, or drag the slider onto it, and a line under the slider says it in full for as long as the slider stays there. Pins that would sit on each other stack.
- **The line under the slider names shaded events too**, on the dashboard's tree and on events replayed together: drag onto a shaded stretch or a mark and it says which event that is.

### Changed
- **An event's tree replays the same half hour either side as *Around this event*.** A short event's replay covered ten minutes either side, so some of what the panel listed fell outside it.
- The strip's tooltip says what each entry is: an event, route changes, or a ping round.

## [1.7.4] - 2026-11-12

### Added
- **Around this event.** Every event page now opens with what else went on in the half hour either side of the event, whether or not it raised an event of its own:
  - what the routes did: how many RIS peers changed their path, when, and where they went ("56 moved from AS64510 → AS64496 to AS64512 → AS64496"), and the peers per upstream at both ends of the window. A transit dropping out behind one of your upstreams shows here even when too few peers changed upstream for an upstream-shift alert;
  - the RIPE Atlas ping rounds that stood out, each held against what's usual for that address (some probes never answer; that's allowed for), with a round whose replies took twice as long as usual marked too;
  - every other event of that window, whatever its kind, the info ones and the ones found during a backfill included;
  - the stretches bgpcanary didn't hear live, so a quiet line isn't taken for a quiet network.

  A long event gets the half hours around its start and around its end. The same lines open the text report, so they reach the API's and the MCP server's report too.
- **A tree on every event page.** An event that names none of your prefixes (a reachability loss on a carrier's link address, a Path finder watch) now shows the path tree replay, the charts, the "who carried" table and the raw updates of your prefix (with several, the one whose routes changed most around the event). That's usually where the cause of such an event shows: until now its page had no BGP on it at all.

### Changed
- **The strip under the tree shades every warning and critical event**, not only outages, and the ones that name no prefix on every prefix's tree. Events that overlap share one shade. An event too short to see as a band (seconds, on a day's strip) gets a mark on top of the strip, and pointing at the strip says which events are there.
- **Event pages load faster.** The routes at the moments a page shows are read from the stored history once, where they were read once per moment: on a history of 240,000 updates an ordinary event's page took about half as long.
- The event page's "Related events" line is now the "Other events" part of *Around this event*.

### Fixed
- **Event page: the AS paths listed for the moment the upstream mix changed most were half a minute old.** They were those of that bucket's start, while the numbers in the table above them are those of its end, so a sharp change showed the old paths under the new counts.

## [1.7.3] - 2026-11-11

### Fixed
- **The same past event listed several times, each marked "(backfill)".** When RIS Live drops, bgpcanary notes the gap and fills it from RIPE's archive later. The gap was taken to begin at the last message's own timestamp, and RIS Live now and then passes on updates stamped days or weeks ago: when one of those was the last message before a drop, the "gap" reached back all those weeks, they were replayed, and every event in them was recorded again, once for each such drop. A gap now begins at the newest update the connection delivered (at most 15 minutes before its last message arrived), and a gap fill no longer records an event the Events list already holds, whatever stretch it replays. Repeats recorded by earlier versions stay in the list.
- **"Last message" is when RIS Live's last message arrived**, on the dashboard, in the data sources panel and in the API's `last_message`, as documented. It was the message's own timestamp, so it could briefly read weeks ago; for the same reason the data sources panel could report RIS Live as "disconnected for" far longer than it had been.
- **A stretch that RIS Live missed could stay unfilled for good.** bgpcanary lists the gaps RIS Live's drops leave and fills them from RIPE's archive every half hour. When RIS Live dropped again while the filler was at work (on a bad day it drops every few minutes), the new gap could be lost from the list: its stretch of the chart kept the line drawn while the feed was down, and nothing that happened in it reached the Events list. A gap was also crossed off when RIPE's archive failed to answer for it. A gap now leaves the list only once it has been filled, and as far as it has been filled; what's left is tried again half an hour later. A fill interrupted by a restart no longer replays the gaps it had already finished, which stored their updates a second time.
- **An outage that wasn't, when RIPE's archive answered for some of your prefixes and not for others.** bgpcanary asks RIPE's archive about each prefix by itself, the control prefixes included. When the request for one kept failing while the others went through, what did arrive was taken for the whole answer, and the prefix that was missing looked like one no RIS peer has a route to. The daily check against RIS's snapshot then withdrew every route it had: an outage alert for a prefix that was fine, until the looking glass put the routes back a few minutes later. A gap fill drew zeroes on its chart and recorded a "(backfill)" outage. A restart at such a moment recorded every route in the prefix's stored history as withdrawn long ago, so the tree and the event replays of the days before showed it without them (with the default control prefixes, that could happen to an install that monitors a single prefix). An answer is now used only for the prefixes it's for: the daily check and a restart leave the others as they are, and a gap fill waits until the archive answers for all of them.
- **A week of history that RIPE's archive couldn't deliver was skipped without a word.** A history load (a first start, a prefix you add later) or a long gap fill that got no answer for a week carried on with the next, on the routes as they stood before the missing week, or on none at all when it was the first: the charts and events of the weeks after it came out wrong, and nothing ever came back for the missing one. The load now stops there. A first start goes live with the history it has, and the rest is noted as a gap and loaded in the background once the archive answers, usually a few hours later.
- **A route shown as withdrawn days before it was, in the tree and the replays of past moments.** Once a day bgpcanary checks the routes it holds against RIS's snapshot and records a withdrawal for a route that went without one, dated right after the route's last update. The snapshot is about three hours old, and the check took every route not held at that moment for such a route: one withdrawn in those three hours, with a proper withdrawal, got a second one dated back to its last announcement, days or weeks earlier. The same happened to a route whose withdrawal RIS Live had missed and a gap fill had since recorded, and to one that went quietly after a restart had found it still there: the date used was the last update bgpcanary had heard itself, which can be older than what the history holds. After a start that got no snapshot for a prefix, the routes the looking glass hadn't brought back were recorded as withdrawn although RIS still had them. The check now leaves alone what was heard after the snapshot's time, asks the snapshot about a route bgpcanary doesn't hold, and dates a withdrawal it records after the newest update the history has for the route. Withdrawals dated back by earlier versions stay in the history.
- **Routes withdrawn while bgpcanary was stopped were shown as withdrawn long before the stop.** A restart checks the stored history against RIS's snapshot, which is about three hours old. After a longer stop the history ends before the snapshot's time, and every route withdrawn in between was recorded as withdrawn right after its last update, days or weeks earlier; the gap fill then stored the real withdrawal behind it. The daily check could do the same while a stretch RIS Live had missed was still waiting to be filled from RIPE's archive, and so could a first start whose history load had stopped early. A route that may have been withdrawn in a stretch still to be loaded is now left alone until it is loaded, and the next daily check records what is still unexplained then. On a day when RIS Live drops often, that can put off the history's clean-up of quietly dropped routes by a day; the routes bgpcanary counts and alerts on are checked as before.
- **Three stretches that bgpcanary didn't hear were never filled in.** What RIS Live misses is noted as a gap and filled from RIPE's archive a few hours later. Three kinds of stretch never made the list, so their part of the chart stayed as it was drawn while nothing was heard, and nothing that happened in them reached the Events list: the time between a RIS Live drop and a stop of bgpcanary that came before RIS Live was back; the time between a start and RIS Live's first sync, which on a new install includes the whole history load and otherwise lasts as long as RIS Live can't be reached; and, when RIS Live dropped again within seconds of reconnecting, the time from there to the next reconnect. All three are noted now and filled like any other gap.

### Changed
- **Container image:** the base image (`python:3.13-alpine3.24`) refreshed to its current build for the latest Alpine and Python fixes.

## [1.7.2] - 2026-11-04

### Added
- **Alpine Linux.** The installer now takes Alpine 3.22 or newer alongside Rocky Linux, AlmaLinux and RHEL 9 and 10: the service runs under OpenRC's supervise-daemon as the unprivileged `bgpcanary` user, nginx gets the same site in `/etc/nginx/http.d`, the certificate lives under `/etc/ssl`, and the log goes to `/var/log/bgpcanary/bgpcanary.log`, rotated weekly. `bgpcanary-update` and `bgpcanary-uninstall` know both init systems, and CI installs, updates and uninstalls on Alpine on every push. Thanks to tcroghan-LCT, whose pull request ([#9](https://github.com/gregsowell/bgpcanary/pull/9)) worked out what Alpine needs and tested it on fresh installs.

### Fixed
- **Outbound TLS trust:** the bundled certifi is updated to 2026.10.23, which drops the emSign root whose intermediate CAs had compromised keys ([GHSA-6q48-6c7w-9gw2](https://github.com/advisories/GHSA-6q48-6c7w-9gw2)). It covers the HTTPS calls to RIPEstat, RIPE Atlas, PeeringDB, GitHub and webhooks; RIS Live and email use the system's own trust store. (Proposed in [#11](https://github.com/gregsowell/bgpcanary/pull/11).)

## [1.7.1] - 2026-11-03

### Added
- **A built-in MCP server** (`/mcp`), so an AI assistant (Claude Code, Cursor, VS Code, Claude Desktop through a bridge, any MCP client that sends a header) can read your bgpcanary and answer "is anything wrong?", "what happened last night?" or "what is this network to me?". Off until an admin turns it on under **Settings › MCP server**; every user connects with their own API token, and it's read-only: the status, the events, one event with its report, a neighbouring network, a connection check. No new dependencies: it speaks the protocol's HTTP transport itself. Setup, the tools and troubleshooting: [docs/MCP.md](docs/MCP.md).

## [1.7.0] - 2026-10-29

### Added
- **A JSON API for your own scripts and dashboards** (`/api/v1/`), read-only, with per-user tokens: the monitor's status with each prefix's visibility, state and neighbours and how many events are open; the events with the Events page's filters, a prefix or a time window; one event with the alerts sent for it and its text report; and a neighbouring network with what it is to you and the events about it. Tokens are created under **Settings › API tokens** (shown once; only a hash is kept), carry their owner's role, and can be revoked there or, by an admin, on the Users page. The shapes are a promise: within v1 a field is only ever added. Documented in [docs/API.md](docs/API.md).
- **Tests** (`tests/`): the first automated tests, run by CI on every push. They hold the API's contract.

### Fixed
- **The tab icon and title follow the outage state again.** Since 1.3.1 the "not live yet" banner's poll had taken over the `/api/status` address that the once-a-minute check used, so a tab left open kept the plain icon and title when an outage began (and the alert ones after it ended) until the page was reloaded. The banner polls `/api/loading` now, and `/api/status` answers with the monitor's status and each prefix's summary, as before.

### Changed
- README: screenshots of the Path finder (the tree and the traceroute), BGP data (Paths and Changes), the Events page with its filters, an upstream-down event, several events replayed together and a neighbouring network's page; the connectivity tree screenshot now shows the "moved" and "reaches you another way" states.

## [1.6.3] - 2026-10-28

### Added
- **A page for each neighbouring network** (`/neighbours/<ASN>`): what it is to you with the one-click answer (**Add as a peer**, or one of your transits), how many RIS peers reach you through it right now, and the events about it. The dashboard's "unexpected" badge leads there, so filing a network as a peer no longer needs an open event.

### Changed
- **"What is this network to you?"** now explains why a network you don't peer with directly can appear as your neighbour (route servers don't add their own ASN to the path, and some exchanges pass route-server routes on to partner exchanges), is shown to viewers too (the buttons stay admin-only), and its peer button reads **Add as a peer**.

## [1.6.2] - 2026-10-28

### Added
- **Events page: open or closed.** A new first filter shows only the events still going on (no end yet) or only the ones that have ended, alone or together with the type and severity filters. The filters apply as soon as you change one; the count says what you're looking at ("3 open events"). Coming back to the page shows the filters its address says, not the ones the browser remembers picking. The dashboard's recent-events panel links to the open ones.
- **Events page: a type in the list is clickable** and filters to that type, keeping the other filters.

### Changed
- **Container image:** the base image (`python:3.13-alpine3.24`) refreshed to its current build for the latest Alpine and Python fixes.

## [1.6.1] - 2026-10-27

### Fixed
- **The same warning again after every RIS Live reconnect, marked "(backfill)".** The gap filler replayed each gap in an engine that knew nothing of what was already open, so an unexpected upstream, an outage or a shift that existed before the gap was reported again as a short backfill event every time the feed dropped, several times a day on some networks. It now knows what the live engine has open and what the gap's starting state shows, and reports only what begins inside the gap. Events already recorded stay as they are.

### Changed
- **BGP data › Paths:** each way in is plainly expandable now: a chevron that turns when open, a highlight under the pointer, and a hint in the heading. Opening one shows the next network out and the peers behind it, as before.

## [1.6.0] - 2026-10-27

### Added
- **BGP data page**, replacing Paths and Updates (the old addresses redirect to it):
  - *Paths*: the RIS peers' current paths grouped by the way in (transit → upstream), then by the next network out, with each way's share, how many Route Views collectors see it, and the peers that joined or left it this week; the peers under each, with their last change. 250 distinct paths become three ways in.
  - *Changes*: one row per RIS peer whose path changed, old → new with the changed hops marked, grouped into bursts with a summary ("152 moved from … to …; 34 withdrawn"), the events that overlapped, and a link to the connectivity tree at that moment. The rows that only correct the stored state (the looking glass's resync, seed rows after a restart, stale withdrawals) are hidden unless asked for.
  - *Raw updates*: the update log as before. *Route Views tables*: the collectors' "show ip bgp", the snapshot history, and today's use of their daily limits.
- **Reachability page**, replacing RIPE Atlas and Route Views (the old addresses redirect): the Atlas views, with the Route Views collectors' ping and traceroute below them. The same question, does traffic arrive and where does it stop, from both sets of vantage points.
- The dashboard's connectivity tree can be opened around a moment (`/?prefix=…&at=<unix time>`); the Changes tab links there.

### Changed
- **Upstream shift alerts say who moved.** The move behind a shift is usually one network behind your upstreams changing which way it reaches you. The alert now names it ("Behind it: AS64510 switched from via AS64520 to via AS64530 (180 peers)"), so does the closing alert when the mix stays, and the event's evidence and plain-text report carry it.
- **The tree tells "moved" from "dropped".** A network that stops carrying you under one upstream and carries the same under another has moved: faint blue, "moved to via AS64502", and its new branch says "moved from via AS64501", instead of a red "dropped" and a green "new" for the same network. The alert-email images follow.
- **Exchange-peers-lost alerts say where the peers went**: how many still reach you through your transit (your side of the exchange) and how many carry you nowhere now (their side, or your route filtered further on), naming them, instead of assuming they all use your transit now.
- The transit filter check no longer judges a neighbour that has an open "unexpected upstream" warning (a leak, or a neighbour you haven't filed yet); it's judged once it's filed as a transit.
- An outage's Route Views check says "too few to tell" when Route Views normally holds fewer than five paths for the prefix, instead of "probably RIPE's data" (RIPE Atlas decides when it's set up).
- The Events list shows alert types by name, the prefix, the lowest visibility as n / N (%), and a line between days.
- The event page's raw BGP updates table is collapsed, with a link to the changes around the event. The Route Views budget table moved from Paths to the dashboard's Data sources panel.
- The nav: Dashboard · Events · Path finder · BGP data · Reachability · Registry · Settings.

## [1.5.8] - 2026-10-27

### Changed
- **The transit filter check and the Registry page read "not carrying you" the way the tree does.** Both treated every transit of an upstream that carries none of your paths straight from it as a gap, and the Registry table explained each one as a filter. A transit that reaches you another way, your own neighbour or a network behind another upstream of yours, prefers that path and passes on only its best route, so that said nothing. Now:
  - the Registry table says how it reaches you instead ("via AS64502", "directly") and that the pair's filters can't be seen from there;
  - the check no longer opens a notice for those (open ones close by themselves, two checks after the update);
  - a transit that carries you only the long way round, through that upstream but not straight from it, although it carries the upstream's own prefixes straight from it, is still reported, and the notice, the table and the tree's tooltip say so: the direct path would normally win, so your prefix is probably not accepted on that session;
  - where RIS barely sees the pair at all, even for the upstream's own prefixes, the table says it can't tell.

## [1.5.7] - 2026-10-26

### Changed
- **Events replayed together keep only the time that matters.** The replay kept five minutes around each event and everything between events less than ten minutes apart, so most of it was quiet. Now it keeps a minute around each event and the moments when a path actually changed (with 45 seconds either side), and cuts every quiet stretch longer than a minute and a half.
- **The connectivity tree's faint states are told apart by pattern as well as colour.** *Dropped* is red dashed and thick, *not carrying you* red dotted, *reaches you another way* blue dotted (it does carry you, just not through here), *no longer peered* grey dash-dot. The alert-email images follow.
- **Upstream neighbours are shown in full by default.** 1.5.6 folded the ones that reach you another way into one line per upstream; that's now the opt-in *fold* choice of the *Upstream neighbours* control, off by default.

### Fixed
- The tree's tooltips were cut off at the right and bottom of the panel; they wrap now and stay inside it.

## [1.5.6] - 2026-10-26

### Changed
- **The connectivity tree's "not carrying you" means it now.** Under each of your upstreams the tree shows that upstream's own transits and peers, and painted every one that carries none of your paths through it red, "not carrying you". Most of those have a path to you they prefer, your own peer for one, so they never route to you through that upstream, and the red was misleading. Now:
  - a neighbour is red only when RIS sees it carrying you nowhere, and the label says through which upstream ("not carrying you via AS64501");
  - one that's your own neighbour, or on your paths some other way, is grey: "reaches you directly" / "reaches you via AS64502". By default these are folded into one line per upstream, "+12 reach you another way" (hover for the list);
  - a new *Upstream neighbours* control next to Depth: problems only (the default), all, or none;
  - the tooltip of a red one adds what the transit filter check knows about that pair: whether the transit carries the upstream's own prefixes widely (then a filter is likely) or RIS barely sees the pair at all.

  The same goes for the tree images in alert emails.

## [1.5.5] - 2026-10-26

### Added
- **Upstream down alert.** When one of your upstreams stops carrying almost all of a prefix's paths while you stay visible through the others, bgpcanary now says so, and what changed behind it, instead of a bare "upstream shift":
  - which of the upstream's own upstreams stopped carrying you on from it;
  - which of its other transits don't carry your prefix (from the transit filter check). Without them your routes had nowhere else to go through it, and the alert says what to ask your upstream for;
  - whether its own network is still reachable, from RIPEstat's looking glass (the alert waits a few seconds for it): gone dark too ("it seems to have lost all of its upstreams"), moved to transit that won't carry you, or unchanged (more likely your link to it).

  It's judged against the upstream's typical share of your paths (the median over 6 hours), so a backup upstream going back to normal after carrying everything for a while isn't an alarm. It replaces the upstream-shift alert for that move and the move back, and closes once the upstream has carried you again for 10 minutes. On by default (Upstreams › Upstream down); its threshold is under Settings › Detection & data sources (10% of the typical share; 0 turns it off).
- **Events replayed together.** Tick two or more events on the Events page and choose *Replay selected together* for one path-tree replay of them, oldest first, with the quiet time between them cut out. ✂ on the timeline marks each cut and how much it skipped; previous/next-event buttons jump between them, and GIF export works as usual. Events on different prefixes share the tree, one strand each.

## [1.5.4] - 2026-10-26

### Changed
- **Event pages show the path tree replay first,** right under the event's details and above the troubleshooting evidence: it's usually the first thing to look at.

## [1.5.3] - 2026-10-23

### Changed
- **Path finder: tracing their path back to you is easy to find.** Their traffic's way back to you only gets onto the tree when RIPE Atlas traces it, and the button for that sat at the bottom of the page. Now a purple button right by the tree offers it (the path is drawn in purple too), with the most it can cost, and says when it's under way. The RIPE Atlas panel says what the trace does. An admin whose bgpcanary has no RIPE Atlas set up gets a link to set it up instead.

## [1.5.2] - 2026-10-23

### Fixed
- **Path finder: a traceroute that didn't show your upstream drew the next network as your neighbour.** Your upstream's routers may not answer a traceroute, or may answer from the next network's addresses (a link numbered from that network's space). Then the traceroute, from this server or a RIPE Atlas trace back from their side, seems to go straight from that network to you. When it wasn't one of the known paths, the page drew it that way, for example your upstream's provider connected straight to you. Now:
  - the network RIS shows it reaching you through is put in, shown in brackets as not seen by the traceroute;
  - on a path RIS doesn't know, networks hidden behind silent hops further along are filled in the same way, from the known path it follows that far.
- **Path finder watches: false "path changed" alerts from a router that answers traceroutes only some of the time.** When it answered, the path showed its network; when it didn't, the path seemed to skip it, and two checks in a row either way counted as a change. A traceroute's path now counts as the same when what it showed fits the other one, with the networks it didn't show hidden behind its silent hops. The history keeps one period for it, with the fullest view. A network put in as above doesn't count as a change either, so updating doesn't set off an alert.
- A trace back from a probe in their upstream was labelled "traceroute stopped here" where it starts. It now says "traced back from here".

## [1.5.1] - 2026-10-22

### Fixed
- **Path finder: paths through a peer that wouldn't carry the traffic.** A network sends traffic to its providers for anywhere, but to a peer only for that peer's own customers. The Path finder didn't allow for that, so it could show your traffic going through one of your exchange peers, or one of your upstream's peers, on to a network that peer merely peers with: a path no traffic takes. Now:
  - your exchange peers (from PeeringDB) and the peers listed under Settings › Monitored network count as peers, and your expected upstreams as transit. A peer's route is used only when it stays among that peer's own customers;
  - the same goes for your upstreams' other neighbours (judged by how much of each upstream's traffic they carry, from RIPEstat) and for the other network's side;
  - which network is in front of which is now counted once per RIS peer's network, not per session (some networks feed RIS from a dozen sessions), and a RIS peer's own direct link no longer counts as a sign that it's anyone's provider.

### Added
- **Possible peerings** on the Path finder. RIS rarely sees a peering, so where PeeringDB has you, or one of your transits, at an internet exchange with the other network, that direct link is added as a possible path, drawn dotted. When the traceroute goes through it, the page says so, and at which exchange. A peer you listed yourself always gets its direct path.

### Changed
- When RIS doesn't show their own route to you, their traffic's paths now also come through a peer of theirs that has you among its customers, not only through their main upstreams. A network that peers with almost everyone no longer shows only your side.

## [1.5.0] - 2026-10-22

### Added
- **Path finder** (new page in the menu): enter an IP address, prefix, AS number or host name, and see the known AS paths between your network and theirs as a tree, from your AS out to theirs.
  - RIS can't show the paths between two networks directly, so they're put together from what RIS peers see toward each of you. Your traffic's paths climb from your AS through the networks that carry your prefix (and your upstreams' other neighbours, as on the connectivity tree) to the first one with a route of its own to theirs. Their traffic's paths are their own route to you when RIS sees it, or the same climb through their main upstreams.
  - The shortest known path is highlighted, and every path is listed with which way it goes and how many RIS paths point along it. For an AS, its biggest prefix is used, or the one you pick; for a prefix announced by several networks, the origin you pick.
  - **Your traffic:** a traceroute from the bgpcanary server marks the path it actually takes (or adds it, dashed, when it's one RIS doesn't show). Each hop shows its network, its reverse DNS name and, on an internet exchange's LAN, the exchange and whose port it is (from PeeringDB, instead of whoever announces that LAN). A breakdown shows which network adds how much delay. Networks hidden behind routers that don't answer, or that answer from another network's addresses, are allowed for when matching.
  - **Their traffic back to you:** on request, a RIPE Atlas traceroute to your address from probes inside their network, or, if Atlas has none there, inside their main upstream (about 60 credits a probe, up to 3 probes). Marked on the tree in its own color.
  - **Route Views too**, on request: each collector's view of their prefix (one connection per collector per lookup, reused for 30 minutes, at most 80% of a collector's daily allowance) and the paths toward you from the latest scheduled snapshots.
  - **History:** what every lookup, traceroute and trace back showed is kept per target for 400 days, as periods, and listed on the page.
  - **Watch list** (admins): targets checked again every 15 minutes to 24 hours, optionally traced back from their side every 6 hours. A different path in two checks in a row counts as a change: it's kept in the history and, if the watch alerts, sent as a new alert type, *Watched path changed* (Settings › Alert channels).
  - **Who can run checks:** an admin chooses who may run traceroutes, RIPE Atlas traces and Route Views lookups: everyone signed in (the default), admins only, or nobody. Looking paths up stays open to everyone.
  - The traceroute needs no root or extra packages: it works under the systemd sandbox and in the container image (ICMP where ordinary users may ping, else UDP). At most 10 a minute from people, one at a time, to public addresses only.

### Changed
- Signing in from a link (for example a shared Path finder page) brings you back to that exact page, query and all.
- The container image is built on the latest Alpine and Python 3.13 security fixes.

## [1.4.0] - 2026-10-20

### Added
- **Outages are checked against Route Views before they're called critical.** As soon as RIS shows an outage, bgpcanary asks every Route Views collector at once (an independent set of route collectors, not RIPE's) and compares what they see with their usual view; RIPE Atlas's latest results count too. The alert waits up to 2 minutes for the answer. If Route Views still sees your paths, the outage is a warning, "probably a problem with RIPE's data", and it won't turn critical. If Route Views lost them too, it's confirmed as usual. The event page lists what each collector saw. On by default; Settings › Detection & data sources.
- **Control prefixes:** two other networks' prefixes, 1.1.1.0/24 and 8.8.8.0/24 by default, watched the same way as yours (not stored or alerted on). If RIS loses most of them at the same moment as yours, the outage is reported as a problem with RIPE's data. Configurable, or off.
- **An upstream's lost neighbours stay on the tree, as "no longer peered".** The connectivity tree shows each of your upstreams' own transits and peers, including ones that don't carry you. When one stops being seen next to your upstream at all, it now stays on the tree for 30 days, marked "no longer peered" with when it was last seen and how big the link was, instead of silently disappearing. On the first start after updating, the past month is looked up in RIPEstat, so a recent loss shows straight away.
- **Data sources panel and banner.** The dashboard shows RIS Live's connection and drops, how old and complete RIPE's looking-glass answers are, the control prefixes, and which Route Views collectors answered. While something looks wrong, a banner says so on every page, alerts about routes going missing say "while RIPE's data looked unreliable", and the looking glass can't withdraw routes.

## [1.3.3] - 2026-10-20

### Fixed
- **A false outage when RIPE's looking glass gave incomplete answers.** Every few minutes bgpcanary checks its routes against RIPEstat's looking glass, which catches withdrawals RIS Live missed. On 2026-10-20 the looking glass listed almost none of a prefix's routes for about an hour, with current timestamps. bgpcanary withdrew them all and reported an outage while the prefix was fine. When the looking glass recovered, its data was older than those withdrawals, so the routes never came back, and routes RIS Live announced again were withdrawn again at the next check. Now:
  - one looking-glass answer can withdraw at most a tenth of a prefix's routes (or 10). An answer missing more is treated as incomplete, logged, and nothing is withdrawn from it. Real withdrawals arrive through RIS Live as they happen;
  - a route the looking glass withdrew comes back as soon as it lists the route again, even from older data.

  On an older version, `sudo systemctl restart bgpcanary` (or `docker restart bgpcanary`) clears such a false outage: at startup the routes are rebuilt from RIS's own data.
- An event that cleared through data stamped earlier than its start (such as a looking-glass answer older than the outage) was recorded as ending before it began, with a negative duration. It now ends no earlier than it started.

## [1.3.2] - 2026-10-16

### Fixed
- **The visibility history took far more disk space than it should.** Every 30-second bucket stored the prefix's upstream chains and upstream counts in full again, though they change in only about 1 bucket in 100. For a prefix that RIS peers reach through hundreds of different paths, that came to about 6 KB per bucket: 8–9 GB per prefix per year, where the docs said 0.5–1 GB. They're now stored only when they change (and once a day), and the charts and event pages show exactly what they did. For two such prefixes, 90 days of history now takes 0.1 GB instead of 4.3 GB, and the dashboard's charts load 4 to 14 times faster: 0.2 s instead of 1 s for the last 24 hours, and 5 s instead of a minute for both prefixes over 90 days.
  - History stored by older versions is compacted once, in the background, after the update: a few minutes for a big database. Then the database file is rewritten to give the space back, which pauses bgpcanary for a few seconds. That needs free disk space of about twice the compacted database; without it, the log says so and it's tried again at every start. See [UPGRADING.md](docs/UPGRADING.md#updating-to-132).
  - An older version still runs on the compacted database, but shows the upstream chains chart and the event pages' "who carried" table mostly empty. `sudo bgpcanary-update --rollback` restores the database from before the update.
- Looking up AS names for the charts read the whole visibility history every 5 minutes.
- The docs' disk figures: plan on roughly 0.1–0.3 GB per prefix per year.

## [1.3.1] - 2026-10-16

### Added
- **Exchange peers.** Networks you peer with at internet exchanges are now recognized and kept apart from your transit providers.
  - bgpcanary looks up the exchanges your ASN is on in PeeringDB once a day, and treats their members as peers. List private peers under Settings › Monitored network › Peers. Your expected upstreams always count as transit, even at the same exchange.
  - Peers no longer raise "unexpected upstream" warnings.
  - The dashboard lists them per exchange under your upstreams, and the prefix table shows "+N peers at …".
  - The connectivity tree has one **Exchanges** branch, split per exchange, with every peer shown. The tree images in alert emails do too.
  - The upstream chains chart and table show one "Peers at …" entry per exchange.
  - Upstream-shift detection and the transit filter check leave peers out.
- **New alert types** (group "Exchange peering"):
  - **Exchange peers lost** (warning): many of one exchange's peers stop carrying a prefix at once, by default half of them. That usually means your port, the exchange's route servers, or the exchange itself. A flapping session is one event: it closes once the peers have been back for 15 minutes.
  - **Peer leak** (warning): a peer carries a prefix to a large share of the internet, by default at least 10% of RIS peers and three times its usual reach. That usually means it's leaking your routes to its own transits or peers. Each peer's usual reach is learned first, so a big peer with many customers of its own isn't flagged. Like an outage, it triggers a Route Views snapshot, ping and traceroute for the evidence.
  - **New peer** (information).
- **"What is this network to you?"** Event pages for unexpected or new upstreams, new peers and peer leaks have two buttons: **One of my transit providers** and **A peer**. One click files the network, and the warning closes by itself, with no restart.
- Settings › Monitored network shows which exchanges PeeringDB lists for you, with a button to look them up again.

### Changed
- **The first start says what it's doing.** Before live monitoring begins, bgpcanary loads up to 90 days of history, and the pages now make that obvious:
  - a banner on every page shows the progress and an estimate;
  - the dashboard's figures are marked as replayed history;
  - the header's status dot is amber instead of red;
  - once the history is loaded, the dashboard switches to live data by itself.

  The banner also covers connecting to RIS Live (with a hint if that takes long), restarts, and history loading for prefixes added later.
- **Loading history is about 6× faster.** Baselines and path counts were worked out again for every 30-second step of the replay, even when nothing had changed. Now they're only redone after a change, with identical results. For two busy prefixes, 90 days of history took about 17 minutes and now take under 3. Live monitoring uses less CPU too.

### Fixed
- For a network at an exchange, the connectivity tree drew every peer as an upstream with up to 20 of its own neighbors. The tree was very tall and mostly empty, and the dashboard fetched each peer's neighbors from RIPEstat.
- The transit filter check treated exchange peers as upstreams. It queried RIPEstat for each one, then flagged their transits for not carrying your routes, which is exactly what a peer should do.
- Charts turned solid orange when many warnings were open at once: each open event added its shading on top of the others. Overlapping events now shade as one.
- The docs said live monitoring starts within seconds of the first setup, with history loading in the background. On a first start it begins once the history has loaded; the docs now say so.

## [1.3.0] - 2026-10-15

### Added
- **A container image**, `ghcr.io/gregsowell/bgpcanary`, for Docker and Podman on amd64 and arm64. See [docs/DOCKER.md](docs/DOCKER.md).
  - Alpine Linux, about 100 MB. It runs as an unprivileged user with no Linux capabilities and works on a read-only filesystem. Everything it keeps is in one volume.
  - On first start it creates the config file, with a random session key, and the initial admin account. The admin password goes to the container log.
  - Before a new version first starts, it backs up the database inside the volume, keeping the newest 3 backups.
  - Settings that need a restart restart the app inside the container, which keeps running.
  - Examples for Docker Compose, Caddy and nginx, and how to move a server install into a container.
  - Each release's image is built and tested by GitHub Actions on both architectures, with a signed build provenance.
- `bgpcanary-admin backup FILE` makes a consistent copy of the database while bgpcanary runs, readable only by its owner. `backup -` writes it to standard output.

### Changed
- The client address used by the login limits comes from `X-Real-IP` only when the connection is from the same machine (the bundled nginx). Otherwise it comes from `X-Forwarded-For`, and only when that's sent by a trusted proxy. Nothing changes for server installs behind the bundled nginx.
- If the login page is opened over plain HTTP, where the HTTPS-only sign-in cookie can't work, it now says so.
- Settings pages show where the config file actually is.

### Fixed
- `bgpcanary-admin` run without sudo printed its "run as root" message on standard output instead of standard error.

## [1.2.3] - 2026-10-14

### Security
- **Signing out now ends the session on the server,** so a copy of the session cookie stops working too. Sessions are tracked server-side: a password change, an admin's reset, a role change, "Sign out everywhere else" and deleting the account all end them, sessions not used for 7 days end, and everyone signs in again at least every 30 days. **After updating, everyone signs in once more** (cookies from earlier versions aren't accepted).
- **Webhook failures are recorded without anything from the webhook URL:** the HTTP status, or the kind of failure with a cleaned-up detail. This applies to the alert log, the settings and event pages, and the logs, however bgpcanary is run.
- **Monitored prefixes, like probe targets, must be plain prefixes,** and the Route Views client only ever sends a single printable command line.

### Fixed
- An outage that opened as a warning and then became critical sent no alert to "Critical only" subscribers (and no "escalated" notice to anyone). Escalations now go through the same per-type alert settings ([#1](https://github.com/gregsowell/bgpcanary/issues/1)).
- An outage that lasted longer than the baseline window (24 hours by default) could never end, even after every peer came back. After a restart during an outage, recovery could also be judged against the outage's own low readings. An outage now keeps the baseline it opened with until it recovers ([#2](https://github.com/gregsowell/bgpcanary/issues/2)).
- Turning RIPE Atlas off marked its periodic measurements stopped even when Atlas refused, and clearing the API key at the same time sent the stop requests without it. Measurements are now stopped with the key they were made with, recorded as stopped only once Atlas confirms, and anything not confirmed keeps counting against the daily credit cap, is retried, and is listed on the Atlas settings page ([#3](https://github.com/gregsowell/bgpcanary/issues/3)).
- IPv6 Route Views traceroutes that reached their target were recorded as not reaching it, with no last hop ([#4](https://github.com/gregsowell/bgpcanary/issues/4)).

## [1.2.2] - 2026-10-14

### Security
Fixes from an independent security review.
- **Backups moved to `/var/backups/bgpcanary` (root only).** They used to live in `/var/lib/bgpcanary/backups`, a directory the service account controls, where `bgpcanary-update`, `--rollback` and the installer worked as root. If the service account were ever compromised, it could have used that to reach other files on the server. The database is now read and restored as the service user, and root only writes into its own directory. Existing backups are moved automatically and keep their dates. (The update to 1.2.2 itself is still run by your installed updater. To use the new one for this update too, see [Upgrading](docs/UPGRADING.md#updating-to-122).)
- **Webhook URLs no longer appear in error messages.** A failed webhook's error text could include its URL (which is the secret for Slack and Teams), and it was visible to read-only users under Settings and on event pages. Errors now show only the HTTP status, and URLs already in the alert log are masked.
- **Changing a password signs that account out everywhere else.** So do an admin's password reset and role changes. There's also a new "Sign out everywhere else" button on the Change password page. A deleted account's old sessions don't carry over to a new account with the same name.
- **Stronger login throttling:**
  - attempts are counted before the password is checked, so sending many at once doesn't get around the limit;
  - IPv6 clients are counted per /64;
  - each account has its own limit (20 failures per 15 minutes), against guessing from many addresses. Browsers that have signed in to the account before ("known devices", remembered with a cookie) have their own budget instead, so someone guessing at a known username can't lock its owner out;
  - logins wait for a few password checks at a time, and are turned away when too many are waiting, so a flood can't stall the monitoring;
  - nginx also rate-limits login POSTs.
  If you're ever locked out, `sudo systemctl restart bgpcanary` clears the limits.
- **Requests from other sites are refused.** A change (a form POST) is only accepted from this site's own origin (scheme, host name and port), so forms on other sites, sibling subdomains or other ports of the same host are rejected. This adds to the SameSite cookies. If you reach bgpcanary through another proxy that rewrites the host name, set the Site URL (`[web] base_url`) to the address you use.
- **The service refuses to start with the example config's placeholder `secret_key`,** or one shorter than 32 characters, which would let anyone forge login cookies. Installer-generated keys are not affected.
- **Hardening:**
  - stricter systemd sandbox for the service;
  - a Content-Security-Policy, and the nginx version is hidden;
  - Route Views ping/traceroute targets must be plain IP addresses, and Atlas targets can't carry IPv6 zone suffixes;
  - the front-end libraries are checked against fixed SHA-256 checksums when installed;
  - Python dependencies are pinned to exact, hash-checked versions and installed from pre-built packages only;
  - GitHub Actions are pinned to commits;
  - `/etc/bgpcanary/initial-admin-password` is removed by the next install or update once its temporary password has been changed;
  - the RIPE Atlas probe installer no longer writes into the data directory as root;
  - URLs in logged errors are reduced to scheme and host name (credentials included);
  - the as-set lookup cache is bounded and thread-safe;
  - repeated refused logins are logged once per 15 minutes, not per attempt.

### Fixed
- Opening `/settings/alerts?form=…` returned an error page.

## [1.2.1] - 2026-10-14

### Fixed
- On a new install the 90-day history load could stop partway with "history load failed; continuing live" in the log (`cannot start a transaction within a transaction`), leaving charts with only part of their history. It happened when another startup task (Route Views snapshot, AS name lookup, update check) wrote to the database at the same moment as the history load. Writes are now properly serialized. Installs that were affected keep the history they have and record everything from then on as usual.
- Visibility charts shaded long-running informational notices (transit filter checks, filter simulations, chain changes) in blue, which could tint days of the chart. Only brief dips, warnings and critical events are shaded now, as the chart captions say.

### Added
- Screenshots in the README.

## [1.2.0] - 2026-10-14

### Changed
- **The dashboard follows a prefix picker** at the top of the page (shown when you monitor more than one prefix). It starts on **All**; tick some prefixes, or click "only" next to one, to see just those. The choice is in the page address (for example `/?prefix=192.0.2.0/24`), so a view can be bookmarked or shared.
  - **One prefix:** the same detail as before (status, visibility, connectivity tree, upstream chains, churn), for that prefix only.
  - **Several or all:** one combined view instead of a copy of every section per prefix: a status table with problems first, a single visibility chart with one line per prefix as a percentage of its own baseline (the 12 that dipped lowest get a line; any others share a "lowest of the others" line), a connectivity tree with one strand per prefix, upstream chains and churn summed, and the chains table combined with how many prefixes use each chain.
  - Recent events, brief dips and Route Views tables show the selected prefixes (plus network-wide events).
- The connectivity tree's own prefix checkboxes moved to the page-level picker. Visibility lines and tree strands use the same color for each prefix.

## [1.1.8] - 2026-10-14

### Changed
- The dashboard has one **Connectivity tree** that shows all your prefixes by default, with a checkbox per prefix (and "All") to focus on one or a few. Ticked prefixes each get their own colored strand, as the old "Compare prefixes" tree did, up to 6 by default; with more than 6 prefixes, a "Separate strands for up to" setting raises that to 8, 10 or 12 (remembered per browser), and beyond it they are combined into one strand. The per-prefix labels above the tree wrap onto more lines when they don't fit. This replaces the separate "Compare prefixes" tree and the per-prefix trees. The tree has its own time range buttons.

## [1.1.7] - 2026-10-14

### Fixed
- Long unbroken text (for example a long as-set name in an event title or a "Related events" link) made the event page wider than the screen, especially on phones. It now wraps.
- After an update, browsers could keep using the previous version's stylesheet and scripts until a hard refresh, so layout fixes didn't show. Each release now loads its own copies.

## [1.1.6] - 2026-10-14

### Fixed
- On an event page, long details or a registry object pushed the text past the panel and under "Alerts sent", cutting it off. The details panel now takes two thirds of the width, wraps long text, and scrolls a long registry object sideways instead of overflowing.
- Conflicting route objects generated from RPKI ROAs showed "(maintainer )" and said to ask the maintainer to delete them. They now explain that the object comes from a ROA, which the address holder changes in their RIR's RPKI portal. Open registry events get the corrected wording at the next registry check.

## [1.1.5] - 2026-10-13

### Added
- Microsoft Teams webhooks: choose the **Microsoft Teams** format under Settings › Alerts › Webhooks and paste the URL from a channel's "Send webhook alerts to a channel" workflow. Alerts arrive as cards with a colored status line, the event details and an "Open in bgpcanary" button. Step-by-step instructions are on the settings page.

### Changed
- The help for the generic JSON format no longer points Teams users to a hand-built Power Automate flow.

## [1.1.4] - 2026-10-13

### Fixed
- Connectivity trees were a very long, empty scroll when an upstream has thousands of neighbours (for example Hurricane Electric, AS6939, with over 8,000): every neighbour got its own row and the tree became too tall for the browser to draw. Each upstream now always shows up to 20 neighbours, major transit networks first; any other neighbour still appears when it carries your routes, and the rest are folded into "+N more". This also keeps alert-email tree images, the Registry page and RIPE Atlas probe selection to a sensible size.
- Very tall trees are drawn at a lower resolution instead of not at all.

## [1.1.3] - 2026-10-12

### Fixed
- `bgpcanary-admin test-alert` with no alert channels enabled now says so and how to add one, instead of printing `none configured: FAILED`; it also exits with an error when any channel fails, so scripts can tell.
- `bgpcanary-update --check` run without sudo quietly exited with an error; it now does the check.
- `bgpcanary-admin useradd` with the password piped in (from a script) no longer prints a warning about the password being shown.

## [1.1.2] - 2026-10-11

### Fixed
- A syntax error in `/etc/bgpcanary/config.toml` (for example a list missing its `]`) now produces a clear message that shows the lines involved and how to fix them, from `bgpcanary-admin`, the installer and the service log, instead of a Python traceback.
- Re-running the installer or `bgpcanary-update` with a broken config file now stops before changing anything, instead of restarting the service into an error.

### Changed
- The installer accepts lists separated by commas or spaces (`--prefix "192.0.2.0/24, 2001:db8::/48"`, `--upstream "64501 64502"`) and rejects invalid ASNs, prefixes and probe addresses up front.

## [1.1.1] - 2026-10-11

### Fixed
- On a fresh install (before the ASN and prefixes were set up), the required first-login password change never saved and the page kept coming back. Existing installs that already completed setup weren't affected.
- The installer's `initial-admin-password` file now says that editing it doesn't change the password, and how to set a new one.

## [1.1.0] - 2026-10-11

### Added
- A small "Support The Brothers WISP on Patreon" line under the header (dismissible for 90 days per browser), a bold "Project Support" link in the navigation, and a support section on the About page.

### Changed
- The default site name (shown in the header and alert subjects) is now "BGP Canary". Existing installs keep whatever name they have; change it under Settings › Monitored network.

## [1.0.0] - 2026-10-09

First public release.

### Added
- Real-time visibility monitoring from RIPE RIS Live, with 90 days of history from RIPEstat BGPlay and automatic gap filling.
- Connectivity tree with time slider, playback, GIF export, multi-prefix comparison and fit-to-screen sizing.
- Detection of:
  - outages and brief dips;
  - origin hijacks, more-specific and covering announcements, and your ASN in someone else's path;
  - missing or unexpected upstreams and upstream shifts;
  - reachability loss, using RIPE Atlas.
- Transit filter check and registry watch (IRR, as-sets, RPKI, simulated upstream filters).
- Route Views snapshots, ping and traceroute, on a schedule and on events, within Route Views' limits.
- Optional RIPE Atlas integration:
  - baseline measurements and outage / shift bursts;
  - radial traceroute maps, per-carrier latency and loss, multi-target comparison, one-off tests;
  - credit budgeting, and installing a software probe from the installer.
- Event pages with a consolidated evidence section and a plain-text evidence report for providers.
- Email and webhook (Slack / JSON) alerts with per-alert-type notification settings and thresholds.
- Admin and viewer roles; all settings in the web UI.
- Installer for Rocky / AlmaLinux / RHEL 9 and 10, `bgpcanary-update` with backups and rollback, `bgpcanary-uninstall`, and an in-app update notice.

[Unreleased]: https://github.com/gregsowell/bgpcanary/compare/v1.7.19...HEAD
[1.7.19]: https://github.com/gregsowell/bgpcanary/compare/v1.7.18...v1.7.19
[1.7.18]: https://github.com/gregsowell/bgpcanary/compare/v1.7.17...v1.7.18
[1.7.17]: https://github.com/gregsowell/bgpcanary/compare/v1.7.16...v1.7.17
[1.7.16]: https://github.com/gregsowell/bgpcanary/compare/v1.7.15...v1.7.16
[1.7.15]: https://github.com/gregsowell/bgpcanary/compare/v1.7.14...v1.7.15
[1.7.14]: https://github.com/gregsowell/bgpcanary/compare/v1.7.13...v1.7.14
[1.7.13]: https://github.com/gregsowell/bgpcanary/compare/v1.7.12...v1.7.13
[1.7.12]: https://github.com/gregsowell/bgpcanary/compare/v1.7.11...v1.7.12
[1.7.11]: https://github.com/gregsowell/bgpcanary/compare/v1.7.10...v1.7.11
[1.7.10]: https://github.com/gregsowell/bgpcanary/compare/v1.7.9...v1.7.10
[1.7.9]: https://github.com/gregsowell/bgpcanary/compare/v1.7.8...v1.7.9
[1.7.8]: https://github.com/gregsowell/bgpcanary/compare/v1.7.7...v1.7.8
[1.7.7]: https://github.com/gregsowell/bgpcanary/compare/v1.7.6...v1.7.7
[1.7.6]: https://github.com/gregsowell/bgpcanary/compare/v1.7.5...v1.7.6
[1.7.5]: https://github.com/gregsowell/bgpcanary/compare/v1.7.4...v1.7.5
[1.7.4]: https://github.com/gregsowell/bgpcanary/compare/v1.7.3...v1.7.4
[1.7.3]: https://github.com/gregsowell/bgpcanary/compare/v1.7.2...v1.7.3
[1.7.2]: https://github.com/gregsowell/bgpcanary/compare/v1.7.1...v1.7.2
[1.7.1]: https://github.com/gregsowell/bgpcanary/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/gregsowell/bgpcanary/compare/v1.6.3...v1.7.0
[1.6.3]: https://github.com/gregsowell/bgpcanary/compare/v1.6.2...v1.6.3
[1.6.2]: https://github.com/gregsowell/bgpcanary/compare/v1.6.1...v1.6.2
[1.6.1]: https://github.com/gregsowell/bgpcanary/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/gregsowell/bgpcanary/compare/v1.5.8...v1.6.0
[1.5.8]: https://github.com/gregsowell/bgpcanary/compare/v1.5.7...v1.5.8
[1.5.7]: https://github.com/gregsowell/bgpcanary/compare/v1.5.6...v1.5.7
[1.5.6]: https://github.com/gregsowell/bgpcanary/compare/v1.5.5...v1.5.6
[1.5.5]: https://github.com/gregsowell/bgpcanary/compare/v1.5.4...v1.5.5
[1.5.4]: https://github.com/gregsowell/bgpcanary/compare/v1.5.3...v1.5.4
[1.5.3]: https://github.com/gregsowell/bgpcanary/compare/v1.5.2...v1.5.3
[1.5.2]: https://github.com/gregsowell/bgpcanary/compare/v1.5.1...v1.5.2
[1.5.1]: https://github.com/gregsowell/bgpcanary/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/gregsowell/bgpcanary/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/gregsowell/bgpcanary/compare/v1.3.3...v1.4.0
[1.3.3]: https://github.com/gregsowell/bgpcanary/compare/v1.3.2...v1.3.3
[1.3.2]: https://github.com/gregsowell/bgpcanary/compare/v1.3.1...v1.3.2
[1.3.1]: https://github.com/gregsowell/bgpcanary/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/gregsowell/bgpcanary/compare/v1.2.3...v1.3.0
[1.2.3]: https://github.com/gregsowell/bgpcanary/compare/v1.2.2...v1.2.3
[1.2.2]: https://github.com/gregsowell/bgpcanary/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/gregsowell/bgpcanary/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/gregsowell/bgpcanary/compare/v1.1.8...v1.2.0
[1.1.8]: https://github.com/gregsowell/bgpcanary/compare/v1.1.7...v1.1.8
[1.1.7]: https://github.com/gregsowell/bgpcanary/compare/v1.1.6...v1.1.7
[1.1.6]: https://github.com/gregsowell/bgpcanary/compare/v1.1.5...v1.1.6
[1.1.5]: https://github.com/gregsowell/bgpcanary/compare/v1.1.4...v1.1.5
[1.1.4]: https://github.com/gregsowell/bgpcanary/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/gregsowell/bgpcanary/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/gregsowell/bgpcanary/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/gregsowell/bgpcanary/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/gregsowell/bgpcanary/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/gregsowell/bgpcanary/releases/tag/v1.0.0
