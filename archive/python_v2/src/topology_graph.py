import os
import shutil
import kuzu
from typing import List, Dict, Any

# Đường dẫn file Database đồ thị cục bộ
DB_PATH = "./data/topology_kuzu_db"


def init_topology_db(reset: bool = False) -> kuzu.Connection:
    """
    Bước 1: Khởi tạo schema và nạp dữ liệu Topo mạng doanh nghiệp vào Kùzu Graph DB.
    """
    if reset:
        for suffix in ["", ".wal", ".lock"]:
            file_path = DB_PATH + suffix
            if os.path.exists(file_path):
                if os.path.isdir(file_path):
                    shutil.rmtree(file_path)
                else:
                    os.remove(file_path)

    os.makedirs("./data", exist_ok=True)
    db = kuzu.Database(DB_PATH)
    conn = kuzu.Connection(db)

    # 1. Định nghĩa bảng Node (Đỉnh) đại diện cho Máy chủ
    conn.execute("""
        CREATE NODE TABLE IF NOT EXISTS Host (
            ip STRING,
            hostname STRING,
            zone STRING,
            criticality STRING,
            PRIMARY KEY (ip)
        )
    """)

    # 2. Định nghĩa bảng Edge (Cạnh quan hệ) kết nối giữa các Máy chủ
    conn.execute("""
        CREATE REL TABLE IF NOT EXISTS CONNECTS_TO (
            FROM Host TO Host,
            port INT64,
            protocol STRING
        )
    """)

    # 3. Nạp danh sách máy chủ mẫu (nếu chưa có)
    check_nodes = conn.execute("MATCH (h:Host) RETURN count(h) AS cnt")
    if check_nodes.get_next()[0] == 0:
        # Thêm các Node Host
        conn.execute("CREATE (:Host {ip: '10.0.1.15', hostname: 'web-portal', zone: 'DMZ', criticality: 'HIGH'})")
        conn.execute("CREATE (:Host {ip: '10.0.2.30', hostname: 'billing-db', zone: 'Internal', criticality: 'CRITICAL'})")
        conn.execute("CREATE (:Host {ip: '10.0.1.10', hostname: 'ldap-auth', zone: 'Internal', criticality: 'HIGH'})")
        conn.execute("CREATE (:Host {ip: '10.0.2.50', hostname: 'payment-api', zone: 'Internal', criticality: 'CRITICAL'})")

        # Thêm các Cạnh kết nối (Relationships)
        # Web Portal có quyền truy vấn sang billing DB và LDAP Server
        conn.execute("""
            MATCH (web:Host {ip: '10.0.1.15'}), (db:Host {ip: '10.0.2.30'})
            CREATE (web)-[:CONNECTS_TO {port: 5432, protocol: 'PostgreSQL'}]->(db)
        """)
        conn.execute("""
            MATCH (web:Host {ip: '10.0.1.15'}), (auth:Host {ip: '10.0.1.10'})
            CREATE (web)-[:CONNECTS_TO {port: 389, protocol: 'LDAP'}]->(auth)
        """)
        # Billing DB kết nối sang cổng thanh toán Payment API
        conn.execute("""
            MATCH (db:Host {ip: '10.0.2.30'}), (api:Host {ip: '10.0.2.50'})
            CREATE (db)-[:CONNECTS_TO {port: 8080, protocol: 'HTTP'}]->(api)
        """)

    return conn


def get_blast_radius(compromised_ip: str) -> Dict[str, Any]:
    """
    Bước 2: Truy vấn đồ thị để tính toán Bán kính Thiệt hại (Blast Radius)
    và nguy cơ Di chuyển ngang (Lateral Movement) khi một IP bị xâm nhập.
    """
    conn = init_topology_db(reset=False)

    # 1. Truy vấn các mục tiêu bị ảnh hưởng trực tiếp (1-Hop)
    res_1hop = conn.execute(f"""
        MATCH (src:Host {{ip: '{compromised_ip}'}})-[r:CONNECTS_TO]->(target:Host)
        RETURN target.hostname, target.ip, target.zone, target.criticality, r.port, r.protocol
    """)

    direct_targets = []
    has_critical = False

    while res_1hop.has_next():
        row = res_1hop.get_next()
        crit = row[3]
        if crit == "CRITICAL":
            has_critical = True
        direct_targets.append({
            "hostname": row[0],
            "ip": row[1],
            "zone": row[2],
            "criticality": crit,
            "port": row[4],
            "protocol": row[5]
        })

    # 2. Truy vấn các mục tiêu có thể bị di chuyển ngang tiếp theo (2-Hop Lateral Movement)
    res_2hop = conn.execute(f"""
        MATCH (src:Host {{ip: '{compromised_ip}'}})-[:CONNECTS_TO]->(hop1:Host)-[:CONNECTS_TO]->(hop2:Host)
        RETURN DISTINCT hop2.hostname, hop2.ip, hop2.zone, hop2.criticality
    """)

    lateral_targets = []
    while res_2hop.has_next():
        row = res_2hop.get_next()
        if row[3] == "CRITICAL":
            has_critical = True
        lateral_targets.append({
            "hostname": row[0],
            "ip": row[1],
            "zone": row[2],
            "criticality": row[3]
        })

    return {
        "compromised_ip": compromised_ip,
        "direct_impact_count": len(direct_targets),
        "direct_targets": direct_targets,
        "lateral_movement_targets": lateral_targets,
        "has_critical_asset_at_risk": has_critical,
        "blast_risk_level": "CRITICAL" if has_critical else "MEDIUM"
    }


if __name__ == "__main__":
    # Khởi tạo DB sạch (reset=True)
    init_topology_db(reset=True)

    # Thử nghiệm tính toán Bán kính Thiệt hại cho Web Portal 10.0.1.15
    test_ip = "10.0.1.15"
    print(f"\n=== ĐO LƯỜNG BÁN KÍNH THIỆT HẠI KHI {test_ip} BỊ XÂM NHẬP ===")
    radius = get_blast_radius(test_ip)

    print(f"Mức độ rủi ro lan truyền: {radius['blast_risk_level']}")
    print(f"Có nguy cơ ảnh hưởng tài sản CRITICAL: {radius['has_critical_asset_at_risk']}")

    print("\n1. Các máy bị ảnh hưởng trực tiếp (1-Hop):")
    for t in radius["direct_targets"]:
        print(f"  ➜ {t['hostname']} ({t['ip']}) | Zone: {t['zone']} | Cổng: {t['port']} ({t['protocol']}) | Mức độ: {t['criticality']}")

    print("\n2. Các máy có thể bị di chuyển ngang tới (2-Hop Lateral Movement):")
    for t in radius["lateral_movement_targets"]:
        print(f"  ➜ {t['hostname']} ({t['ip']}) | Zone: {t['zone']} | Mức độ: {t['criticality']}")
