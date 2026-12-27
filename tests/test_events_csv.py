"""The Events page's list as a CSV file: the page's filters, every event they match, and nothing a spreadsheet would run."""
import csv
import io
import json
import time

import pytest

from conftest import NOW, P1, new_client

COLUMNS = ["id", "type", "severity", "state", "prefix", "start_utc", "end_utc", "duration_seconds", "lowest_peers", "usual_peers",
           "event", "found", "link"]


def rows(client, query=""):
    r = client.get("/events.csv" + query)
    assert r.status_code == 200 and r.headers["content-type"] == "text/csv; charset=utf-8", r.text[:200]
    assert r.headers["content-disposition"] == f'attachment; filename="bgpcanary-events-{time.strftime("%Y%m%d", time.gmtime())}.csv"'
    assert r.content.startswith(b"\xef\xbb\xbf")   # (what tells Excel that it's UTF-8)
    out = list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"), newline="")))
    if out:
        assert list(out[0]) == COLUMNS
    return out


@pytest.fixture
def more(web):
    """150 more events (the page shows 100 at a time), and one whose title a spreadsheet would take for a formula."""
    conn = web.svc.aconn
    conn.executemany("INSERT INTO events(id, kind, severity, prefix, start_ts, end_ts, title, detail, historical) VALUES(?,?,?,?,?,?,?,?,0)",
                     [(9500 + i, "transit_lost", "warning", P1, NOW - 60 * 86400 - i, NOW - 60 * 86400 - i + 90.4, f"Event {i}, \"quoted\", ü", "{}")
                      for i in range(150)])
    conn.execute("INSERT INTO events(id, kind, severity, prefix, start_ts, end_ts, title, detail, historical) VALUES(?,?,?,?,?,?,?,?,1)",
                 (9700, "asset_change", "warning", None, NOW - 50 * 86400, NOW - 50 * 86400, "=HYPERLINK(\"https://example.net\") changed", json.dumps({})))
    conn.commit()
    yield
    conn.execute("DELETE FROM events WHERE id BETWEEN 9500 AND 9700")
    conn.commit()


def test_an_event_in_every_column(admin_client):
    by = {r["id"]: r for r in rows(admin_client, "?info=1")}
    o = by["1"]
    at = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(NOW - 3600))
    assert (o["type"], o["severity"], o["state"], o["prefix"], o["start_utc"], o["end_utc"], o["duration_seconds"], o["lowest_peers"],
            o["usual_peers"], o["found"]) == ("Outage", "critical", "open", P1, at, "", "", "4", "320", "live")
    assert o["event"] == "Outage: 192.0.2.0/24 seen by 4 of 320" and o["link"].endswith("/events/1") and "://" in o["link"]
    assert by["2"]["state"] == "closed" and by["2"]["duration_seconds"] == "50" and by["3"]["found"] == "backfill"


@pytest.mark.parametrize("query", ["", "?info=1", "?state=open", "?state=closed&info=1", "?severity=warning", "?severity=info",
                                   "?kind=blip&info=1", "?kind=none-such", "?state=nonsense"])
def test_the_filters_are_the_pages(admin_client, query):
    page = admin_client.get("/events" + query).text
    got = rows(admin_client, query)
    assert all(f'/events/{r["id"]}"' in page for r in got)
    n = len(got)
    assert f"{n} " in page.split("Filter</button>")[1].split("</form>")[0]   # (the number the page gives)
    assert ("/events.csv?" in page) == bool(n)


def test_every_event_not_just_the_first_page(admin_client, more):
    got = rows(admin_client, "?kind=transit_lost")
    assert len(got) >= 150 and [r["start_utc"] for r in got] == sorted((r["start_utc"] for r in got), reverse=True)
    assert next(r for r in got if r["id"] == "9507")["event"] == 'Event 7, "quoted", ü'
    assert next(r for r in got if r["id"] == "9507")["duration_seconds"] == "90"


def test_no_cell_starts_a_formula(admin_client, more):
    r = next(r for r in rows(admin_client, "?kind=asset_change"))
    assert r["event"].startswith("'=HYPERLINK(") and r["prefix"] == ""


def test_who_may_have_it(web, viewer_client):
    assert rows(viewer_client)
    r = new_client(web).get("/events.csv", follow_redirects=False)
    assert r.status_code in (302, 303) and "/login" in r.headers["location"]
