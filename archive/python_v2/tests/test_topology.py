import pytest
from src.topology_graph import init_topology_db, get_blast_radius


def test_init_topology_db():
    """Kiểm tra khởi tạo Database và nạp 4 node máy chủ mẫu."""
    conn = init_topology_db(reset=True)
    res = conn.execute("MATCH (h:Host) RETURN count(h)")
    assert res.has_next()
    count = res.get_next()[0]
    assert count == 4


def test_blast_radius_web_portal():
    """Kiểm tra Bán kính Thiệt hại của Web Portal (10.0.1.15)."""
    # 10.0.1.15 có kết nối trực tiếp sang billing-db và ldap-auth
    radius = get_blast_radius("10.0.1.15")
    assert radius["compromised_ip"] == "10.0.1.15"
    assert radius["direct_impact_count"] == 2

    direct_hostnames = [t["hostname"] for t in radius["direct_targets"]]
    assert "billing-db" in direct_hostnames
    assert "ldap-auth" in direct_hostnames

    # 2-hop lateral movement tới payment-api
    lateral_hostnames = [t["hostname"] for t in radius["lateral_movement_targets"]]
    assert "payment-api" in lateral_hostnames

    # Có tài sản CRITICAL (billing-db & payment-api)
    assert radius["has_critical_asset_at_risk"] is True
    assert radius["blast_risk_level"] == "CRITICAL"


def test_blast_radius_leaf_node():
    """Kiểm tra Bán kính Thiệt hại của máy chủ cuối (leaf node) không kết nối đi đâu."""
    radius = get_blast_radius("10.0.2.50")  # payment-api
    assert radius["compromised_ip"] == "10.0.2.50"
    assert radius["direct_impact_count"] == 0
    assert len(radius["lateral_movement_targets"]) == 0
    assert radius["has_critical_asset_at_risk"] is False
    assert radius["blast_risk_level"] == "MEDIUM"
