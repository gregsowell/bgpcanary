"""A route of your ASN alone, with no upstream in it: the RIS peer is you (your router's own session with a RIS
collector, common at an exchange where RIS has one) or an exchange's route server, which doesn't add itself to the
path. The BGP data page failed on it with "Internal Server Error" (GitHub issue 14), and the words for its changes
called them "changed further out (same way in)"."""
import pytest

from conftest import NOW, P1

ME, RS = 64500, 64505
OWN = ("rrc12", "203.0.113.200")   # your router's session with rrc12
VIA_RS = ("rrc03", "203.0.113.201")   # an exchange's route server, which passes your route on as it is


@pytest.fixture
def direct(web):
    """For one test: both routes are in the RIB, and your own session's in the updates table as well: announced two
    hours ago, withdrawn half an hour later, announced again an hour ago."""
    from bgpcanary.engine import Entry
    eng, conn = web.svc.engine, web.svc.aconn
    eng.rib[P1][OWN] = Entry(path=[ME], ts=NOW - 3600, peer_asn=ME)
    eng.rib[P1][VIA_RS] = Entry(path=[ME], ts=NOW - 86400, peer_asn=RS)
    eng.rib_ver[P1] += 1
    ids = [conn.execute("INSERT INTO updates(ts, source, collector, peer, peer_asn, prefix, kind, path) "
                        "VALUES(?,?,?,?,?,?,?,?)", (ts, "ris-live", *OWN, ME, P1, kind, path)).lastrowid
           for ts, kind, path in ((NOW - 7200, "A", str(ME)), (NOW - 5400, "W", None), (NOW - 3600, "A", str(ME)))]
    conn.commit()
    yield
    del eng.rib[P1][OWN], eng.rib[P1][VIA_RS]
    eng.rib_ver[P1] += 1
    conn.executemany("DELETE FROM updates WHERE id=?", [(i,) for i in ids])
    conn.commit()


def test_a_route_of_your_asn_alone_has_a_way_in_of_its_own():
    from bgpcanary.changes import chain_key, chain_text
    assert chain_key([64510, 64496, ME]) == (64510, 64496)
    assert chain_key([64496, ME]) == (None, 64496)   # the RIS peer is your upstream
    assert chain_key([ME]) == (None, None)            # no upstream in the path
    nm = {64496: "UPSTREAM-ONE"}
    assert chain_text((64510, 64496), nm) == "AS64510 → AS64496 UPSTREAM-ONE"
    assert chain_text((None, None), nm) == "you directly"
    assert chain_text(None, nm) == "no route"


def test_the_paths_tab_shows_it(admin_client, direct):
    r = admin_client.get(f"/data?tab=paths&prefix={P1}")
    assert r.status_code == 200, r.text[-1500:]
    way_in = r.text.split('<details class="chain"')[1:]
    mine = [w for w in way_in if "you directly" in w.split("</summary>")[0]]
    assert len(mine) == 1 and "<strong>2</strong>" in mine[0] and "no upstream in the path" in mine[0]
    assert "the RIS peer is you, or an exchange&#39;s route server" in mine[0]
    assert OWN[1] in mine[0] and VIA_RS[1] in mine[0]
    # the other ways in keep their words
    up = [w for w in way_in if "AS64498" in w.split("</summary>")[0]]
    assert up and "the RIS peer is your upstream itself" in up[0]
    assert "the RIS peer is right in front of your upstream" in [w for w in way_in if "AS64510" in w][0]


def test_the_changes_tab_tells_its_changes(admin_client, direct):
    r = admin_client.get(f"/data?tab=changes&prefix={P1}")
    assert r.status_code == 200, r.text[-1500:]
    assert r.text.count("1 announced via you directly") == 2
    assert "1 withdrawn (were you directly)" in r.text
    assert "changed further out" not in r.text


def test_the_dashboard_names_it_too(web, admin_client, direct):
    r = admin_client.get("/")
    assert r.status_code == 200
    assert f'<td>AS{ME} <span class="muted">directly · no upstream in the path</span></td>' in r.text
    assert "<td> → AS" not in r.text   # (it was a bare "→ AS64500")
    assert web.chain_label("", {}) == "you directly"   # (the charts' name for its chain)


def test_the_other_pages_take_it_in_their_stride(admin_client, direct):
    for p in ("/api/status", "/api/v1/status", f"/data?tab=raw&prefix={P1}", "/data?tab=routeviews",
              f"/api/replay?prefix={P1}", "/events/2"):   # (event 2: a dip when the session first announced)
        r = admin_client.get(p)
        assert r.status_code == 200, (p, r.text[-1500:])
