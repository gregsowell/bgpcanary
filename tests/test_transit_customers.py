"""Transit customers (Settings › Monitoring, or `customers = [...]` under [monitor] in the config file): networks you
sell transit to, whose routes carry your ASN in front of theirs. What detection does with them is in test_detectors.py;
this is where the list comes from and how it's saved."""
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import CONFIG

FORM = {"asn": "64500", "prefixes": "192.0.2.0/24\n198.51.100.0/24", "expected_upstreams": "64496, 64497",
        "peers": "64498", "owned_space": "", "probe_targets": "", "site_name": "Test Canary"}


@pytest.fixture
def saved(web, monkeypatch):
    """What the monitoring settings saved hold (a callable). The form's restart is skipped, and the settings and the
    lists the running app reads are put back afterwards."""
    from bgpcanary import config, db
    monkeypatch.setattr(web, "_restart_soon", lambda *a, **k: None)
    for attr in ("expected_upstreams", "peers", "customers"):
        monkeypatch.setattr(web.cfg, attr, list(getattr(web.cfg, attr)))
    conn = web.svc.aconn
    before = db.kv_get(conn, config.MONITOR_KV)
    yield lambda: db.kv_get(conn, config.MONITOR_KV)
    if before is None:
        conn.execute("DELETE FROM kv WHERE k=?", (config.MONITOR_KV,))
    else:
        db.kv_set(conn, config.MONITOR_KV, before)
    conn.commit()


def problem(r):
    assert r.status_code == 303 and "err=1" in r.headers["location"]
    return parse_qs(urlsplit(r.headers["location"]).query)["msg"][0]


def test_the_config_file_lists_them_under_monitor(tmp_path):
    from bgpcanary import config
    with open(CONFIG, encoding="utf-8") as f:
        text = f.read()
    path = tmp_path / "config.toml"
    path.write_text(text.replace("peers = [64498]\n", "peers = [64498]\ncustomers = [64512, 64513]\n"), encoding="utf-8")
    assert config.load(str(path)).customers == [64512, 64513]
    assert config.load(CONFIG).customers == []


def test_saved_settings_override_the_config_file_and_older_ones_keep_its_list():
    from bgpcanary import config
    cfg = config.load(CONFIG)
    cfg.customers = [64520]                               # (as the config file would say)
    config.apply_monitor_settings(cfg, {"asn": 64500})    # saved before there were transit customers
    assert cfg.customers == [64520]
    config.apply_monitor_settings(cfg, {"customers": [64512]})
    assert cfg.customers == [64512] and config.monitor_settings_dict(cfg)["customers"] == [64512]


def test_the_monitoring_page_shows_and_saves_them(admin_client, web, saved):
    web.cfg.customers = [64512]
    assert 'name="customers" value="64512"' in admin_client.get("/settings/monitor").text
    r = admin_client.post("/settings/monitor", data={**FORM, "customers": "AS64512, 64513 64512"},
                          follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/restarting")
    assert saved()["customers"] == [64512, 64513]


@pytest.mark.parametrize("customers, message", [
    ("64496", "AS64496 is listed both as an upstream and as a transit customer: keep it in one of them"),
    ("64498", "AS64498 is listed both as a peer and as a transit customer: keep it in one of them"),
    ("64500", "AS64500 is your own ASN, not one of your transit customers"),
    ("sixty", "Transit customer sixty isn't an ASN")])
def test_the_monitoring_page_refuses_a_customer_that_cant_be_one(admin_client, saved, customers, message):
    before = saved()
    assert problem(admin_client.post("/settings/monitor", data={**FORM, "customers": customers},
                                     follow_redirects=False)) == message
    assert saved() == before


def test_filing_a_customer_as_a_peer_takes_it_off_the_list(admin_client, web, saved):
    web.cfg.customers = [64512, 64513]
    r = admin_client.post("/settings/neighbor", data={"asn": "64512", "role": "peer", "back": "/events"},
                          follow_redirects=False)
    assert r.status_code == 303
    assert (saved()["customers"], web.cfg.customers) == ([64513], [64513]) and 64512 in web.cfg.peers
