"""The registry watch when its lookups aren't answered (GitHub issue 16): whois.radb.net accepting the connection and then
saying nothing, hanging up, breaking off or answering with an error. A lookup is tried again; a check that still can't
finish changes nothing (the last results and the open notices stay), says what happened on the Registry page and in one
line of the log, and is made again in 10 minutes. A lookup that failed never reads as "not registered".

whois.radb.net is a fake here, on 127.0.0.1: it speaks IRRd's protocol, and fails on request."""
import asyncio
import html
import logging
import re
import socket
import socketserver
import threading
import time
from types import SimpleNamespace

import pytest

from conftest import P1
from test_detectors import ME, U1, U2, events, make, phases  # noqa: F401  (make: the detectors' scratch-engine fixture)

OURS = f"route: {P1}\norigin: AS{ME}\nmnt-by: MAINT-EXAMPLE\nsource: RADB"
THEIRS = f"route: {P1}\norigin: AS64509\nmnt-by: MAINT-OTHER\nsource: RADB"
NOTHING = "%  No entries found for the selected source(s).\n\n\n"
INTERNAL = "An internal error occurred while processing this query."
NO_FILTER = "Filtering out RPKI invalids is disabled for !r and RIPE style queries for the rest of this connection."


def a(text):
    """IRRd's answer with data in it: its length is in bytes, and counts the newline before the C."""
    return f"A{len(text.encode()) + 1}\n{text}\nC\n"


ANSWERS = {f"!r{P1},L": a(OURS), f"!gAS{ME}": a(P1), "!iAS-UP1,1": a(f"AS{ME} AS{U1}")}


class Irrd(socketserver.ThreadingTCPServer):
    """The fake: `answers` by query ("D" or "no entries" for the rest), `asked` is every query it was sent, and `bad` is
    what goes wrong: {query: [what happens the first time, the second, ...]} (a single one means every time). What can
    happen: "silent" (no answer, the connection stays open), "hang up", or the text to send before hanging up.
    `unfiltered`: the answers that differ once a connection has turned the RPKI filter off (!fno-rpki-filter)."""
    daemon_threads, allow_reuse_address = True, True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.answers, self.bad, self.asked, self.over = dict(ANSWERS), {}, [], threading.Event()
        self.unfiltered = {}

    def close(self):
        self.over.set()
        self.shutdown()
        self.server_close()


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        srv, several, answers = self.server, False, self.server.answers
        while line := self.rfile.readline():
            q = line.decode().strip()
            if q == "!!":
                several = True
                continue
            if q == "!q":
                return
            srv.asked.append(q)
            what = srv.bad.get(q, srv.bad.get("*"))
            if isinstance(what, list):
                what = what.pop(0) if what else None
            if what == "silent":
                srv.over.wait(10)
                return
            if what is not None:
                self.wfile.write(b"" if what == "hang up" else what.encode())
                return
            if q == "!fno-rpki-filter" and q not in answers:
                answers = {**answers, **srv.unfiltered, q: a(NO_FILTER)}
            self.wfile.write(answers.get(q, "D\n" if q.startswith("!") else NOTHING).encode())
            if not several:
                return


@pytest.fixture
def irrd(monkeypatch):
    from bgpcanary import registry
    srv = Irrd()
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    monkeypatch.setattr(registry, "IRR_HOST", "127.0.0.1")
    monkeypatch.setattr(registry, "IRR_PORT", srv.server_address[1])
    monkeypatch.setattr(registry, "ANSWER_SECONDS", 1)
    monkeypatch.setattr(registry, "RETRY_SECONDS", (0.01, 0.01))
    monkeypatch.setattr(registry, "_ASSET_CACHE", {})
    yield srv
    srv.close()


@pytest.fixture
def watch(make, irrd, monkeypatch):  # noqa: F811
    """The registry watch on a scratch engine: RPKI says valid, both upstreams name AS-UP1 in PeeringDB (a cached
    answer: a lookup there would go to the class below)."""
    from bgpcanary import registry

    async def stat(*_a, **_k):
        return {"status": "valid", "validating_roas": [{}]}
    monkeypatch.setattr(registry.ripe, "stat", stat)
    monkeypatch.setattr(registry.httpx, "AsyncClient", PeeringDB)
    monkeypatch.setattr(PeeringDB, "says", OSError("no network in the tests"))
    s = make()
    w = registry.RegistryWatch(SimpleNamespace(cfg=s.cfg, aconn=s.conn, engine=s.eng, sourceapp="test"))
    w.peeringdb = {u: (time.time(), ["AS-UP1"]) for u in (U1, U2)}
    w.s = s
    return w


def check(w):
    asyncio.run(w.run())


def notices(w):
    """Everything the watch has opened or recorded, and what the alerts heard: [(title, still open?, phases)]."""
    return [(e["title"], e["end_ts"] is None, phases(w.s, e)) for e in events(w.s)
            if e["kind"] in ("registry", "filter_sim", "irr_change", "asset_change")]


# ------------------------------------------------------------------------------------------------ one lookup
@pytest.mark.parametrize("query, happens, message", [
    (f"!r{P1},L", "silent", "accepted the connection but didn't answer within 1 second"),
    (f"!r{P1},L", "hang up", "closed the connection without answering"),
    (f"!r{P1},L", a(OURS)[:40], "closed the connection in the middle of its answer"),
    (f"!r{P1},L", a(OURS)[:-2], "closed the connection in the middle of its answer"),
    (f"!r{P1},L", f"F {INTERNAL}\n", f"answered with an error ({INTERNAL[:-1]})"),
    (f"!r{P1},L", "F Invalid input for route search\n", "answered with an error (Invalid input for route search)"),
    (f"!r{P1},L", "%% Access denied", "answered with an error (Access denied)"),
    (f"!r{P1},L", "<html>\x1b[2J a proxy's page", "gave an answer that isn't one (<html>[2J a proxy's page)"),
    ("!iAS-UP1,1", f"F {INTERNAL}\n", f"answered with an error ({INTERNAL[:-1]})"),
    (f"-i origin AS{ME}", "silent", "accepted the connection but didn't answer within 1 second"),
    (f"-i origin AS{ME}", "hang up", "closed the connection without answering"),
    (f"-i origin AS{ME}", "route: 192.0.2.0/24\norigin: AS6450", "closed the connection in the middle of its answer"),
    (f"-i origin AS{ME}", f"%% ERROR: {INTERNAL}\n\n\n", f"answered with an error ({INTERNAL[:-1]})"),
    (f"-i origin AS{ME}", "%% Access denied", "answered with an error (Access denied)")])
def test_a_lookup_that_isnt_answered_says_what_happened(irrd, query, happens, message):
    from bgpcanary import registry
    irrd.bad[query] = happens
    with pytest.raises(registry.NoAnswer) as ex:
        registry._whois(query, irrd=query.startswith("!"))
    assert (str(ex.value), ex.value.query) == (f"127.0.0.1 {message}", query)


@pytest.mark.parametrize("error, message", [
    (socket.gaierror(-3, "Temporary failure in name resolution"),
     "the name whois.radb.net couldn't be looked up (Temporary failure in name resolution)"),
    (TimeoutError("timed out"), "no connection to whois.radb.net on port 43 within 20 seconds"),
    (ConnectionRefusedError(111, "Connection refused"),
     "couldn't connect to whois.radb.net on port 43 (Connection refused)")])
def test_so_does_one_that_cant_connect(monkeypatch, error, message):
    from bgpcanary import registry

    def refuse(*_a, **_k):
        raise error
    monkeypatch.setattr(registry.socket, "create_connection", refuse)
    with pytest.raises(registry.NoAnswer) as ex:
        registry._whois("!iAS-UP1,1", irrd=True)
    assert str(ex.value) == message


def test_a_connection_that_breaks_off_says_so(monkeypatch):
    from bgpcanary import registry
    reset = SimpleNamespace(settimeout=lambda t: None, sendall=lambda b: None, close=lambda: None)

    def recv(_n):
        raise ConnectionResetError(104, "Connection reset by peer")
    reset.recv = recv
    monkeypatch.setattr(registry.socket, "create_connection", lambda *_a, **_k: reset)
    with pytest.raises(registry.NoAnswer) as ex:
        registry._whois("!iAS-UP1,1", irrd=True)
    assert str(ex.value) == "whois.radb.net broke off the connection (Connection reset by peer)"


def test_whole_answers_are_passed_on_also_when_they_say_theres_nothing(irrd):
    from bgpcanary import registry
    accented = f"route: {P1}\ndescr: Telefônica, São Paulo\norigin: AS{ME}\nsource: RADB"   # (A's length is in bytes)
    for query, answer in ((f"!r{P1},L", a(accented)), (f"!r{P1},L", "D\n"), (f"!r{P1},L", "C\n"), ("!gAS64511", "D"),
                          ("!sRADB\n!iAS-UP1", None), (f"-i origin AS{ME}", NOTHING), (f"-i origin AS{ME}", OURS + "\n\n\n")):
        if answer:
            irrd.answers[query] = answer
        else:   # (several commands in one go: an answer each)
            irrd.answers.update({"!sRADB": "C\n", "!iAS-UP1": a("AS64500")})
            answer = "C\n" + a("AS64500")
        assert registry._whois(query, irrd=query.startswith("!")) == answer
    assert registry._irrd_multi(registry._whois("!sRADB\n!iAS-UP1", irrd=True)) == ["AS64500\n"]


def test_one_answer_short_of_the_commands_isnt_a_whole_one(irrd):
    from bgpcanary import registry
    irrd.answers["!sRADB"], irrd.bad["!iAS-UP1"] = "C\n", "hang up"
    with pytest.raises(registry.NoAnswer, match="in the middle of its answer"):
        registry._whois("!sRADB\n!iAS-UP1", irrd=True)


@pytest.mark.parametrize("query, refusal", [
    ("!inot/a/set,1", "F Invalid set name\n"), ("-s NOSUCH AS-UP1", "%% ERROR: One or more selected sources are unavailable.\n\n\n")])
def test_a_name_the_server_wont_take_is_an_answer(irrd, query, refusal):
    """What PeeringDB has for an as-set is free text: something else there mustn't break every check."""
    from bgpcanary import registry
    irrd.bad[query] = refusal
    assert registry._whois(query, irrd=query.startswith("!")) == refusal


# ------------------------------------------------------------------------------------------------ a check
def test_a_lookup_is_tried_again_and_the_check_goes_on(watch, irrd, caplog):
    irrd.bad = {f"!r{P1},L": ["silent"], f"-i members AS{ME}": ["hang up", f"%% ERROR: {INTERNAL}\n\n\n"]}
    caplog.set_level(logging.INFO, "bgpcanary.registry")
    check(watch)
    assert watch.failed is None and watch.last_run and watch.next_run == pytest.approx(time.time() + 3600, abs=20)
    assert [c["msg"] for c in watch.report["checks"] if c["status"] == "fail"] == []
    assert [irrd.asked.count(q) for q in (f"!r{P1},L", f"-i members AS{ME}", f"!r{P1},M")] == [2, 3, 1]
    assert [r.levelname for r in caplog.records] == ["INFO"] * 3
    assert caplog.records[0].message == (f"registry check: 127.0.0.1 accepted the connection but didn't answer within 1 "
                                         f"second (lookup: !r{P1},L). Trying it again in 0.01 seconds")


# every lookup a check makes
LOOKUPS = [f"!r{P1},L", f"!r{P1},M", f"-i origin AS{ME}", f"-i members AS{ME}", f"!gAS{ME}", f"!6AS{ME}", "!iAS-UP1,1"]


def test_thats_every_lookup_a_check_makes(watch, irrd):
    check(watch)
    assert sorted(set(irrd.asked)) == sorted(LOOKUPS)


@pytest.mark.parametrize("query", LOOKUPS)
def test_a_check_that_doesnt_finish_changes_nothing_and_is_made_again_soon(watch, irrd, caplog, query):
    irrd.answers[f"!r{P1},M"] = a(THEIRS.replace("/24", "/25"))   # a notice is open: someone else's route object
    check(watch)
    before, rep, last = notices(watch), watch.report, watch.last_run
    assert [(t[:40], o) for t, o, _p in before] == [("RADB has route 192.0.2.0/25 with origin ", True)]
    caplog.clear()

    silent = query == LOOKUPS[0]                               # (the one in the issue; the others are quicker about it)
    irrd.bad, irrd.asked = {query: "silent" if silent else "hang up"}, []
    check(watch)
    assert irrd.asked.count(query) == 3                        # tried twice more
    assert notices(watch) == before and (watch.report, watch.last_run) == (rep, last) and not watch.running
    assert watch.failed["why"] == ("127.0.0.1 accepted the connection but didn't answer within 1 second" if silent else
                                   "127.0.0.1 closed the connection without answering")
    assert watch.next_run == pytest.approx(time.time() + 600, abs=20)
    (line,) = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert line.exc_info is None and line.message == (f"registry check didn't finish: {watch.failed['why']} (lookup: {query}). "
                                                      f"The next try is in 10 minutes")

    irrd.bad = {}                                              # it answers again: as if nothing had happened
    check(watch)
    assert watch.failed is None and watch.last_run > last and notices(watch) == before
    assert watch.next_run == pytest.approx(time.time() + 3600, abs=20)


@pytest.mark.parametrize("query", LOOKUPS)
@pytest.mark.parametrize("happens", ["hang up", "half", "error"])
def test_a_bad_answer_never_reads_as_not_registered(watch, irrd, query, happens):
    """On 1.7.16 these opened "No IRR route object" warnings, and recorded the route object as removed, then added."""
    irrd.answers.update({f"-i origin AS{ME}": OURS + "\n\n\n", f"-i members AS{ME}": f"as-set: AS-UP1\nmembers: AS{ME}\n"
                         "source: RADB\n\n\n", f"!r{P1},M": a(OURS.replace("/24", "/25")), f"!6AS{ME}": a("2001:db8::/32")})
    check(watch)
    assert notices(watch) == [] and watch.failed is None
    plain = not query.startswith("!")
    irrd.bad = {query: {"half": irrd.answers[query][:12], "error": f"{'%% ERROR:' if plain else 'F'} {INTERNAL}\n"}.get(happens, happens)}
    check(watch)
    assert notices(watch) == []
    assert watch.failed
    irrd.bad = {}
    check(watch)
    assert watch.failed is None and notices(watch) == []


def test_a_check_makes_so_many_extra_tries_and_no_more(watch, irrd, monkeypatch):
    from bgpcanary import registry
    monkeypatch.setattr(registry, "MAX_RETRIES", 3)
    irrd.bad = {q: ["hang up", "hang up"] for q in LOOKUPS}      # each lookup would be answered at its third try
    check(watch)
    assert irrd.asked == [LOOKUPS[0]] * 3 + [LOOKUPS[1]] * 2 and watch.failed
    irrd.bad, irrd.asked = {LOOKUPS[0]: ["hang up"]}, []         # (counted anew for each check)
    check(watch)
    assert watch.failed is None


def test_an_as_set_name_nobody_can_look_up_doesnt_stop_the_check(watch, irrd):
    watch.peeringdb[U1] = (time.time(), ["not/a/set"])
    irrd.bad["!inot/a/set,1"] = "F Invalid set name\n"
    check(watch)
    assert watch.failed is None
    ((title, still_open, _p),) = notices(watch)
    assert title.startswith(f"A transit filter built from not/a/set (AS{U1}'s as-set) would reject your prefix") and still_open


def test_an_unexpected_error_is_logged_in_full_and_waits_for_the_next_check(watch, irrd, caplog, monkeypatch):
    from bgpcanary import registry

    def oops(_text):
        raise KeyError("oops")
    monkeypatch.setattr(registry, "_objects", oops)
    check(watch)
    (line,) = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert line.exc_info and watch.failed["why"] == "an unexpected error, which the service log has in full"
    assert not watch.running and watch.next_run == pytest.approx(time.time() + 3600, abs=20)


def test_turned_off_while_the_lookups_ran_it_opens_nothing(watch, irrd):
    from bgpcanary import db, registry
    irrd.answers[f"!r{P1},L"] = a(THEIRS)

    async def main():
        t = asyncio.create_task(watch.run())
        while not irrd.asked:
            await asyncio.sleep(0.001)
        db.kv_set(watch.s.conn, registry.KV_TOGGLE, False)      # (what the page's switch does)
        watch.close_all()
        await t
    irrd.bad = {f"!r{P1},L": ["hang up"]}
    asyncio.run(main())
    assert notices(watch) == [] and watch.report is None
    asyncio.run(watch.run())                                   # off: no lookups, and it isn't due again at once
    assert watch.next_run == pytest.approx(time.time() + 3600, abs=20)


def test_a_more_specific_allowed_during_a_check_that_then_fails_is_passed_at_once(watch, irrd):
    irrd.answers[f"!r{P1},M"] = a(THEIRS.replace("/24", "/25"))
    check(watch)
    irrd.bad = {"*": "hang up"}

    async def main():
        t = asyncio.create_task(watch.run())
        await asyncio.sleep(0)
        assert watch.running
        watch.cfg.allowed_more_specifics = ["192.0.2.0/25 AS64509"]
        watch.apply_allowed()
        await t
    asyncio.run(main())
    assert watch.failed and [c["name"] for c in watch.report["checks"] if "192.0.2.0/25" in c["msg"]] == [
        "Route object for an allowed more-specific"]
    assert [(o, p) for _t, o, p in notices(watch)] == [(False, ["open"])]


# ------------------------------------------------------------------------------------------------ the other sources
def test_ripestat_not_answering_leaves_the_rpki_notice_as_it_is(watch, monkeypatch):
    """On 1.7.16 it closed, with a "resolved" alert, and opened again at the next check."""
    from bgpcanary import registry

    def says(answer):
        async def stat(*_a, **_k):
            if isinstance(answer, Exception):
                raise answer
            return {"status": answer, "validating_roas": []}
        monkeypatch.setattr(registry.ripe, "stat", stat)
    says("unknown")
    check(watch)
    before = notices(watch)
    assert [(t, o, p) for t, o, p in before] == [(f"{P1} origin AS{ME} is RPKI-unknown", True, ["open"])]
    says(TimeoutError("timed out"))
    check(watch)
    assert notices(watch) == before and watch.failed is None
    assert [c["msg"] for c in watch.report["checks"] if c["name"] == "RPKI"] == [
        f"RIPEstat didn't answer, so {P1} couldn't be checked this time. The next check asks again."]
    says("unknown")
    check(watch)
    assert notices(watch) == before
    says("valid")
    check(watch)
    assert [(o, p) for _t, o, p in notices(watch)] == [(False, ["open", "close"])]


class PeeringDB:
    """Stands in for httpx.AsyncClient: PeeringDB's answer is (status, JSON), or an exception."""
    says = None

    def __init__(self, **_k):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a):
        return False

    async def get(self, url, params):
        import httpx
        if isinstance(self.says, Exception):
            raise self.says
        return httpx.Response(self.says[0], json=self.says[1], request=httpx.Request("GET", url, params=params))


THROTTLED = (429, {"message": "Request was throttled. Expected available in 21 seconds."})


@pytest.mark.parametrize("failure", [TimeoutError("timed out"), THROTTLED, (200, {"meta": {"error": "no data"}})],
                         ids=["no answer", "throttled", "no data in it"])
def test_peeringdb_not_answering_isnt_an_upstream_without_an_as_set(watch, monkeypatch, failure):
    """On 1.7.16 a throttled lookup was kept as "no as-set" for a day, and opened a notice for each upstream."""
    says = lambda answer: monkeypatch.setattr(PeeringDB, "says", answer)   # noqa: E731
    says(failure)
    watch.peeringdb = {}
    check(watch)
    assert notices(watch) == [] and watch.failed is None and watch.peeringdb == {}
    assert [(f["upstream"], f["via"]) for f in watch.report["filters"]] == [(U1, "unknown"), (U2, "unknown")]
    assert [c["msg"] for c in watch.report["checks"] if c["name"] == "Upstream filter simulation"] == [
        f"PeeringDB didn't answer, so the as-set AS{u} gives its transits to filter on couldn't be looked up this time. "
        f"The next check asks again." for u in (U1, U2)]

    says((404, {"data": [], "meta": {"error": "Entity not found"}}))   # a network PeeringDB doesn't have
    check(watch)
    before = notices(watch)
    assert [(t, o) for t, o, _p in before] == [(f"AS{u} publishes no IRR as-set in PeeringDB", True) for u in (U1, U2)]
    assert {u: sets for u, (_ts, sets) in watch.peeringdb.items()} == {U1: [], U2: []}

    says(failure)                                              # a start later: the notices stay as they are...
    watch.peeringdb = {}
    check(watch)
    assert notices(watch) == before
    says((200, {"data": [{"irr_as_set": "RADB::AS-UP1"}]}))
    check(watch)                                               # ...until it says otherwise
    assert [o for _t, o, _p in notices(watch)] == [False, False]
    says(failure)
    watch.peeringdb = {u: (ts - 90000, sets) for u, (ts, sets) in watch.peeringdb.items()}   # (a day old: asked again)
    check(watch)
    assert [(f["upstream"], f["set"]) for f in watch.report["filters"]] == [(U1, "AS-UP1"), (U2, "AS-UP1")]


# ------------------------------------------------------------------------------------------------ when it runs
def test_the_loop_checks_when_one_is_due_and_not_before(monkeypatch):
    """10 minutes after one that didn't finish, otherwise at the set interval; and it never spins, whatever a check does."""
    from bgpcanary import service
    clock, ran, slept = [1000.0], [], []
    due = iter([600, 600, 3600, None])                         # how long until the next, as each check leaves it

    class Watch:
        next_run = 0

        async def run(self):
            ran.append(clock[0])
            wait = next(due)
            Watch.next_run = clock[0] + 600
            if wait is None:
                raise RuntimeError("stopped by an error")
            Watch.next_run = clock[0] + wait

    async def sleep(seconds):
        slept.append(seconds)
        clock[0] += seconds
        if clock[0] > 9000:
            raise asyncio.CancelledError
    monkeypatch.setattr(service, "asyncio", SimpleNamespace(sleep=sleep))
    monkeypatch.setattr(service, "time", SimpleNamespace(time=lambda: clock[0]))

    async def main():
        synced = asyncio.Event()
        synced.set()
        monkeypatch.setattr(service.log, "exception", lambda *a: None)
        with pytest.raises((asyncio.CancelledError, StopIteration, RuntimeError)):
            await service.Service._registry_loop(SimpleNamespace(first_sync=synced, registry=Watch()))
    asyncio.run(main())
    assert ran[:4] == [1060, 1660, 2260, 5860] and min(slept) >= 10


# ------------------------------------------------------------------------------------------------ the pages
@pytest.fixture
def page(web, monkeypatch):
    """The test app's registry watch, switched on, as a fresh start leaves it; the Registry page's text with a state set."""
    w = web.svc.registry
    for k, v in dict(report=None, last_run=None, failed=None, next_run=0, running=False).items():
        monkeypatch.setattr(w, k, v)

    def get(client, **state):
        for k, v in state.items():
            monkeypatch.setattr(w, k, v)
        r = client.get("/registry")
        assert r.status_code == 200
        return re.sub(r"\s+", " ", re.sub(r"<time data-ts=\"([\d.]+)\"[^>]*></time>", r"[\1]", html.unescape(r.text)))
    return get


REPORT = {"ts": 1000, "checks": [{"name": "RPKI", "status": "pass", "msg": "a result", "key": None, "severity": None}],
          "objects": [], "foreign": [], "assets": [], "rpki": [], "unknown": [],
          "filters": [{"upstream": 64496, "set": None, "includes_asn": False, "includes_prefix": False, "via": "unknown"}]}
SILENT = "whois.radb.net accepted the connection but didn't answer within 60 seconds"


def test_the_page_says_when_and_why_a_check_didnt_finish_and_keeps_the_results(page, viewer_client):
    text = page(viewer_client, failed={"ts": 5000, "why": SILENT}, next_run=5600)
    assert (f"The last check ([5000]) didn't finish: {SILENT}. There are no results yet. The next try is at [5600]. If this "
            f"keeps happening, check that this server can reach") in text
    assert "#the-registry-page-says-the-last-check-didnt-finish" in text and "Checklist" not in text
    text = page(viewer_client, report=REPORT, last_run=1000)
    assert f"didn't finish: {SILENT}. The results below are from the last one that did ([1000]). The next try is at [5600]." in text
    assert "Checklist" in text and "a result" in text and "Last check [1000]" not in text
    assert "It's being tried again now." in page(viewer_client, running=True)
    text = page(viewer_client, running=False, failed=None)
    assert "didn't finish" not in text and "Last check [1000]" in text


def test_before_the_first_check_the_page_says_so(page, viewer_client):
    assert "No results yet. The first check runs about a minute after bgpcanary has started" in page(viewer_client)
    assert "The first check is running." in page(viewer_client, running=True)
    text = page(viewer_client, running=False, report=REPORT, last_run=1000)
    assert "No results yet" not in text


def test_turned_off_it_says_nothing_about_checks(page, web, viewer_client):
    from bgpcanary import db, registry
    db.kv_set(web.svc.aconn, registry.KV_TOGGLE, False)
    try:
        text = page(viewer_client, failed={"ts": 5000, "why": SILENT})
        assert "didn't finish" not in text and "No results yet" not in text
    finally:
        web.svc.aconn.execute("DELETE FROM kv WHERE k=?", (registry.KV_TOGGLE,))
        web.svc.aconn.commit()


def test_an_upstream_whose_as_set_isnt_known_isnt_shown_as_having_none(page, viewer_client):
    text = page(viewer_client, report=REPORT, last_run=1000)
    assert "PeeringDB didn't answer, so the as-set it registered for its transits to filter on isn't known yet." in text
    assert "no as-set in PeeringDB" not in text and "would not include your prefix" not in text


@pytest.mark.parametrize("which", ["AS-UP1", "!iAS-UP1", "!iAS-UP1,1"])
def test_an_as_sets_page_says_what_happened(viewer_client, irrd, which):
    """On 1.7.16: "Internal Server Error"."""
    irrd.answers.update({"AS-UP1": f"as-set: AS-UP1\nmembers: AS{ME}\nsource: RADB\n\n\n", "!iAS-UP1": a(f"AS{ME}")})
    irrd.bad = {which: "hang up"}
    why = "127.0.0.1 closed the connection without answering"
    r = viewer_client.get("/api/asset", params={"name": "AS-UP1"})
    assert (r.status_code, r.json()) == (503, {"error": why})
    r = viewer_client.get("/registry/asset/as-up1")
    assert r.status_code == 503 and "text/html" in r.headers["content-type"]
    assert f"This as-set can't be shown right now: {why}. Reload the page to try again." in html.unescape(r.text)
    irrd.bad = {}                                              # (the failure isn't kept)
    r = viewer_client.get("/registry/asset/as-up1")
    assert r.status_code == 200 and "can't be shown" not in r.text
    assert viewer_client.get("/api/asset", params={"name": "AS-UP1"}).json()["direct_count"] == 1


def test_an_as_sets_page_gives_up_before_the_proxy_does(irrd, monkeypatch):
    """The search for how you get in (one lookup per nested set) stops when the time is up, and the rest is shown."""
    from bgpcanary import registry
    sets = [f"AS-N{i}" for i in range(50)]
    irrd.answers.update({"AS-BIG": "as-set: AS-BIG\nsource: RADB\n\n\n", "!iAS-BIG": a(" ".join(sets)),
                         "!iAS-BIG,1": a("AS64500 AS64501")})
    clock = iter(range(0, 10000, 10))                          # every look at the clock: 10 seconds later
    monkeypatch.setattr(registry, "time", SimpleNamespace(time=time.time, monotonic=lambda: next(clock)))
    monkeypatch.setattr(registry, "PAGE_SECONDS", 1)
    d = registry.asset_detail("AS-BIG", "", ME)
    assert d["includes_me"] == (f"AS{ME}" in ("AS64500", "AS64501")) and d["chain"] is None
    assert 0 < len([q for q in irrd.asked if q.startswith("!iAS-N")]) < 10
