"""The registry watch when a ROA makes your route RPKI-invalid. RIPEstat says "invalid_asn" or "invalid_length" then, never
"invalid", which was all the check knew until 1.7.18: the route got a warning that said to create a ROA, or no alert at
all if the notice about having no ROA was open already. whois.radb.net leaves the route objects of RPKI-invalid routes
out of its answers, so the same ROA also made yours look missing, and removed.

RIPEstat's answers are as it gives them; whois.radb.net is test_registry_watch's fake."""
import json
import time

import pytest

from conftest import P1
from test_detectors import ME, U1, events, make, phases  # noqa: F401  (make: the detectors' scratch-engine fixture)
from test_registry_watch import OURS, a, check, irrd, notices, watch  # noqa: F401  (irrd, watch: fixtures)

INVALID = f"{P1} origin AS{ME} is RPKI-invalid"
NO_ROA = f"{P1} origin AS{ME} is RPKI-unknown"


def roa(prefix, origin, longest, validity="invalid_asn"):
    return {"origin": str(origin), "prefix": prefix, "validity": validity, "max_length": longest}


OTHERS = roa(P1, 64505, 24)


@pytest.fixture
def says(monkeypatch):
    """says(status, *roas): what RIPEstat answers from now on (a dict: the whole answer)."""
    from bgpcanary import registry

    def answer(status, *roas):
        async def stat(*_a, **_k):
            return status if isinstance(status, dict) else {"status": status, "validating_roas": list(roas)}
        monkeypatch.setattr(registry.ripe, "stat", stat)
    return answer


def registry_events(w):
    return [e for e in events(w.s) if e["kind"] == "registry"]


# ------------------------------------------------------------------------------------------------ the alert
@pytest.mark.parametrize("status, roas, why", [
    ("invalid_asn", [OTHERS], "The ROA that covers it (192.0.2.0/24) is for AS64505, not AS64500."),
    ("invalid_asn", [roa("192.0.0.0/22", "AS64505", 22)], "The ROA that covers it (192.0.0.0/22) is for AS64505, not AS64500."),
    ("invalid_asn", [roa("192.0.0.0/22", 0, 22)],
     "The ROA that covers it (192.0.0.0/22) is for AS0, which means that nobody may announce it."),
    ("invalid_asn", [OTHERS, roa("192.0.0.0/22", 64506, 24)],
     "The ROAs that cover it are for AS64505 (192.0.2.0/24), AS64506 (192.0.0.0/22), not AS64500."),
    ("invalid_asn", [roa(P1, 64500 + n, 24) for n in range(1, 8)],
     "The ROAs that cover it are for AS64501 (192.0.2.0/24), AS64502 (192.0.2.0/24), AS64503 (192.0.2.0/24), "
     "AS64504 (192.0.2.0/24), AS64505 (192.0.2.0/24) and 2 more, not AS64500."),
    ("invalid_length", [roa("192.0.0.0/22", ME, 22, "invalid_length")],
     "The ROA for AS64500 that covers it (192.0.0.0/22) only allows prefixes down to a /22, its max length."),
    ("invalid_length", [roa("192.0.0.0/16", ME, 16, "invalid_length"), OTHERS, roa("192.0.0.0/20", ME, 23, "invalid_length")],
     "The ROA for AS64500 that covers it (192.0.0.0/20) only allows prefixes down to a /23, its max length."),
    ("invalid_length", [{"origin": ME, "prefix": "192.0.0.0/22"}],
     "The ROA for AS64500 that covers it (192.0.0.0/22) only allows prefixes down to a /22, its max length."),
    ("invalid", [], "The ROA that covers it isn't for AS64500."),
    ("invalid_asn", [{}, None, "a ROA", {"prefix": "nonsense", "origin": "64505"}, {"prefix": P1, "origin": "?"}],
     "The ROA that covers it isn't for AS64500.")])
def test_an_invalid_route_is_critical_and_says_which_roa(watch, says, status, roas, why):  # noqa: F811
    from bgpcanary import alerts, config
    says(status, *roas)
    check(watch)
    e, = registry_events(watch)
    assert (e["severity"], e["title"], e["end_ts"], phases(watch.s, e)) == ("critical", INVALID, None, ["open"])
    subject, text, *_ = alerts.build(watch.cfg, dict(e), "open")
    assert subject == f"[BGP CRITICAL] {INVALID}"
    assert (f"{INVALID}. Networks that check RPKI, many of the large ones, reject it. {why} To fix it, create a ROA for {P1} "
            f"with origin AS{ME} in your RIR's RPKI portal, or ask whoever holds the address space to.") in text
    watch.cfg.alert_min_severity = "critical"   # ("critical only": the wrong severity kept it from going out)
    assert config.should_notify(watch.cfg, dict(e), "open")
    says("valid", roa(P1, ME, 24, "valid"))
    check(watch)
    assert [(e["end_ts"] is None, phases(watch.s, e)) for e in registry_events(watch)] == [(False, ["open", "close"])]


def test_no_roa_is_still_a_warning(watch, says):  # noqa: F811
    says("unknown")
    check(watch)
    e, = registry_events(watch)
    assert (e["severity"], e["title"]) == ("warning", NO_ROA)
    assert json.loads(e["detail"])["note"] == f"{NO_ROA}. Create a ROA so networks can validate it."


def test_a_wrong_roa_where_there_was_none_is_alerted(watch, says):  # noqa: F811
    """The usual way to become invalid: your first ROA, with a mistake in it. It only reworded the open notice."""
    says("unknown")
    check(watch)
    time.sleep(0.02)
    before = time.time()
    says("invalid_asn", OTHERS)
    check(watch)
    none, wrong = registry_events(watch)
    assert (none["title"], none["severity"], phases(watch.s, none)) == (NO_ROA, "warning", ["open"])   # no "resolved"
    assert none["start_ts"] < before <= none["end_ts"]
    assert (wrong["title"], wrong["severity"], phases(watch.s, wrong)) == (INVALID, "critical", ["open"])
    assert wrong["start_ts"] >= before and wrong["end_ts"] is None
    check(watch)   # nothing new: the same event goes on
    assert len(registry_events(watch)) == 2
    says("unknown")   # the wrong ROA is gone, so nobody rejects the route any more; there's none again, though
    check(watch)
    assert [(e["title"], e["severity"], e["end_ts"] is None, phases(watch.s, e)) for e in registry_events(watch)] == [
        (NO_ROA, "warning", False, ["open"]), (INVALID, "critical", False, ["open", "close"]),
        (NO_ROA, "warning", True, ["open"])]


def test_invalid_for_another_reason_is_the_same_event(watch, says):  # noqa: F811
    says("invalid_asn", OTHERS)
    check(watch)
    says("invalid_length", OTHERS, roa("192.0.0.0/22", ME, 22, "invalid_length"))
    check(watch)
    e, = registry_events(watch)
    assert (e["title"], e["end_ts"], phases(watch.s, e)) == (INVALID, None, ["open"])
    assert "down to a /22, its max length" in json.loads(e["detail"])["note"]


def test_the_warning_an_older_version_left_open_becomes_critical(watch, says):  # noqa: F811
    s, title = watch.s, f"{P1} origin AS{ME} is RPKI-invalid_asn"
    s.eng._new_event("registry", "warning", P1, time.time() - 86400, title,
                     {"ext_key": f"reg|rpki|{P1}", "note": f"{title}. Create a ROA so networks can validate it.", "object": None})
    s.eng.anomalies.clear()
    s.eng._restore_open_events()   # (the start after the update)
    says("invalid_asn", OTHERS)
    check(watch)
    assert [(e["title"], e["severity"], e["end_ts"] is None, phases(s, e)) for e in registry_events(watch)] == [
        (title, "warning", False, ["open"]), (INVALID, "critical", True, ["open"])]


@pytest.mark.parametrize("answer", [{}, {"status": None}, {"status": ""}, {"status": "error", "validating_roas": []}])
def test_an_answer_without_a_state_says_nothing(watch, says, answer):  # noqa: F811
    """It read as "no ROA"."""
    says(answer)
    check(watch)
    assert registry_events(watch) == [] and watch.failed is None
    assert [(c["status"], c["msg"]) for c in watch.report["checks"] if c["name"] == "RPKI"] == [
        ("warn", f"RIPEstat didn't answer, so {P1} couldn't be checked this time. The next check asks again.")]
    says("invalid_asn", OTHERS)
    check(watch)
    before = notices(watch)
    says(answer)
    check(watch)
    assert notices(watch) == before and before[0][1:] == (True, ["open"])


# ------------------------------------------------------------------------------------------------ your route object
VALID, HIDDEN = OURS + "\nrpki-ov-state: valid", OURS + "\nrpki-ov-state: invalid"
ROA_OBJECT = f"route: {P1}\norigin: AS64505\nsource: RPKI  # Trust Anchor: ripe"
LOOKUP = f"!r{P1},L"


def msgs(w, name):
    return [(c["status"], c["msg"], c["key"]) for c in w.report["checks"] if c["name"] == name]


def wrong_roa(irrd, says):  # noqa: F811
    """What RIPEstat and whois.radb.net say once a ROA for AS64505 covers your prefix: your route object is only in the
    answer with the RPKI filter off, and the ROA shows up as a route object."""
    says("invalid_asn", OTHERS)
    irrd.answers.update({LOOKUP: a(ROA_OBJECT), f"!gAS{ME}": "C\n"})
    irrd.unfiltered[LOOKUP] = a(f"{HIDDEN}\n\n{ROA_OBJECT}")


def test_a_wrong_roa_isnt_a_missing_route_object(watch, irrd, says):  # noqa: F811
    """One wrong ROA made seven notices: no route object, two filters that would reject you for that, your route object
    removed, the ROA, its AS, and a warning to create one."""
    irrd.answers[LOOKUP] = a(VALID)
    check(watch)
    assert notices(watch) == []
    wrong_roa(irrd, says)
    check(watch)
    assert [(e["kind"], e["severity"], e["title"]) for e in events(watch.s)] == [
        ("registry", "warning", f"RPKI ROA authorizes AS64505 to originate {P1}"),
        ("registry", "critical", INVALID),
        ("irr_change", "info", f"RPKI: route object {P1} origin AS64505 added"),
        ("irr_change", "info", f"RADB: route object {P1} origin AS{ME} modified")]
    assert msgs(watch, "Route object for your prefix") == [
        ("warn", f"{P1}: origin AS{ME} registered in RADB, but it's RPKI-invalid, so 127.0.0.1 leaves it out of the answers "
                 f"that filters are built from", None)]
    assert msgs(watch, "Upstream filter simulation")[0] == (
        "fail", f"A transit filter built from AS-UP1 (AS{U1}'s as-set) would reject your prefix while your route is "
                f"RPKI-invalid: 127.0.0.1 leaves its route object out.", None)
    assert [(o["source"], o["origin"], o["rpki"]) for o in watch.report["objects"]] == [
        ("RPKI", "AS64505", "n/a"), ("RADB", f"AS{ME}", "invalid")]
    # fixed: the ROA names you now
    says("valid", roa(P1, ME, 24, "valid"))
    irrd.answers.update({LOOKUP: a(VALID), f"!gAS{ME}": a(P1)})
    check(watch)
    assert [p for _t, _o, p in notices(watch)][:2] == [["open", "close"]] * 2
    assert not any(is_open for _t, is_open, _p in notices(watch))
    assert all(c["status"] == "pass" for c in watch.report["checks"])


def test_a_roa_for_as0_is_no_conflict(watch, irrd, says):  # noqa: F811
    """It said that the ROA authorizes AS0 to originate your prefix. It means that nobody may."""
    says("invalid_asn", roa(P1, 0, 24))
    as0 = ROA_OBJECT.replace("AS64505", "AS0")
    irrd.answers[LOOKUP], irrd.unfiltered[LOOKUP] = a(as0), a(f"{HIDDEN}\n\n{as0}")
    check(watch)
    assert [(e["severity"], e["title"]) for e in events(watch.s)] == [("critical", INVALID)]


def test_a_route_object_that_isnt_there_is_still_reported(watch, irrd, says):  # noqa: F811
    wrong_roa(irrd, says)
    irrd.unfiltered[LOOKUP] = a(ROA_OBJECT)
    check(watch)
    titles = [t for t, _o, _p in notices(watch)]
    assert f"No IRR route object for {P1} with origin AS{ME}" in titles and INVALID in titles
    assert f"IRR has no route object for your prefix with origin AS{ME}." in msgs(watch, "Upstream filter simulation")[0][1]


@pytest.mark.parametrize("theirs", [
    f"route: {P1}\norigin: AS64509\nmnt-by: MAINT-OTHER\nsource: RADB\nrpki-ov-state: invalid",
    f"route: 192.0.0.0/22\norigin: AS{ME}\nmnt-by: MAINT-EXAMPLE\nsource: RADB\nrpki-ov-state: invalid"])
def test_only_your_own_route_object_is_looked_for_there(watch, irrd, theirs):  # noqa: F811
    """Someone else's old route object that your ROA makes invalid is left out of filters everywhere: no conflict."""
    irrd.answers[LOOKUP] = "D\n"
    irrd.unfiltered[LOOKUP] = a(theirs)
    check(watch)
    assert watch.report["objects"] == []
    assert [t for t, _o, _p in notices(watch)] == [f"No IRR route object for {P1} with origin AS{ME}"]


def test_the_extra_lookup_is_only_for_a_route_object_that_seems_missing(watch, irrd):  # noqa: F811
    check(watch)
    assert "!fno-rpki-filter" not in irrd.asked
    irrd.answers[LOOKUP] = "D\n"
    check(watch)
    assert irrd.asked.count("!fno-rpki-filter") == 1


def test_a_registry_without_that_filter(watch, irrd):  # noqa: F811
    irrd.answers.update({LOOKUP: "D\n", "!fno-rpki-filter": "F Unrecognised command\n"})
    check(watch)
    assert watch.failed is None
    assert [t for t, _o, _p in notices(watch)] == [f"No IRR route object for {P1} with origin AS{ME}"]


def test_the_extra_lookup_not_answered_ends_the_check(watch, irrd):  # noqa: F811
    """Whether the route object is there isn't known then (GitHub issue 16's rule)."""
    irrd.answers[LOOKUP] = "D\n"
    irrd.bad["!fno-rpki-filter"] = "hang up"
    check(watch)
    assert notices(watch) == [] and watch.failed["why"] == "127.0.0.1 closed the connection without answering"


def test_a_filter_that_lacks_your_asn_is_still_reported(watch, irrd, says):  # noqa: F811
    wrong_roa(irrd, says)
    irrd.answers["!iAS-UP1,1"] = a(f"AS{U1}")
    check(watch)
    assert msgs(watch, "Upstream filter simulation")[0] == (
        "fail", f"A transit filter built from AS-UP1 (AS{U1}'s as-set) would reject your prefix: AS-UP1 doesn't include "
                f"AS{ME}.", f"reg|filter|{U1}|AS-UP1")
