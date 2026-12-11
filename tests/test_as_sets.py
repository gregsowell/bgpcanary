"""AS_SETs in AS paths (paths.normalize): an aggregate's unordered set of networks reads as one member, the same one
whichever way the set came (a list from RIS Live and BGPlay, "{a,b}" as text), and your own ASN when it's among them:
a route aggregated with yours isn't another network originating your prefix."""
import pytest

from bgpcanary import paths
from test_gap_fill import T0, monitor  # noqa: F401  (a fixture: a scratch live engine for 192.0.2.0/24)

from conftest import P1


def test_a_set_reads_the_same_whichever_way_it_came():
    assert paths.normalize([64496, [64511, 64502]]) == paths.normalize(["64496", "{64511,64502}"]) == [64496, 64502]


def test_a_set_holding_your_asn_reads_as_your_asn():
    assert paths.normalize([64496, [64511, 64500]], 64500) == [64496, 64500]
    assert paths.normalize(["64496", "{64511,64500}"], 64500) == [64496, 64500]
    assert paths.normalize([64496, [64511, 64500]]) == [64496, 64500]   # (the lowest, without one to prefer)


def test_prepending_and_one_member_sets_collapse():
    assert paths.normalize([64496, 64496, [64500], "64500", "{}", "x"]) == [64496, 64500]


@pytest.mark.parametrize("last, hijack", [([64511, 64500], False), ([64511, 64512], True)])
def test_an_aggregate_with_your_asn_in_its_set_isnt_a_hijack(monitor, last, hijack):
    cfg, conn, live = monitor
    for i in range(3):
        live.apply(T0 + 30, f"rrc0{i}", f"198.18.0.{i + 1}", 64510, P1, "A", [64510, 64496, last])
    live.tick(T0 + 900)
    kinds = [r["kind"] for r in conn.execute("SELECT kind FROM events")]
    assert ("origin_hijack" in kinds) is hijack
