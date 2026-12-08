import base64
import re
import urllib.parse
from typing import Dict, Any, List, Optional

# CSDL Threat Intelligence nội bộ (Mock CTI feeds: VirusTotal, AbuseIPDB, AlienVault OTX)
KNOWN_IP_INTEL: Dict[str, Dict[str, Any]] = {
    "198.51.100.45": {
        "abuse_score": 95,
        "category": "Malicious Web Exploit Source",
        "asn": "AS64512 AttackNet",
        "country": "RU",
        "is_whitelisted": False,
        "is_tor": False,
        "reports_count": 142,
        "notes": "Nguồn phát tán các cuộc tấn công SQL Injection và Web Shell vào máy chủ doanh nghiệp."
    },
    "203.0.113.88": {
        "abuse_score": 88,
        "category": "Mass Exploit Scanner",
        "asn": "AS64513 ScanningCorp",
        "country": "CN",
        "is_whitelisted": False,
        "is_tor": False,
        "reports_count": 78,
        "notes": "Chuyên quét diện rộng các lỗ hổng Log4Shell (CVE-2021-44228) và Spring4Shell."
    },
    "198.51.100.12": {
        "abuse_score": 90,
        "category": "Automated Web Reconnaissance",
        "asn": "AS64512 AttackNet",
        "country": "NL",
        "is_whitelisted": False,
        "is_tor": False,
        "reports_count": 56,
        "notes": "Ghi nhận nhiều hành vi quét tự động bằng công cụ sqlmap và dirbuster."
    },
    "192.168.1.50": {
        "abuse_score": 0,
        "category": "Authorized Security Scanner",
        "asn": "Internal Private Subnet",
        "country": "Internal",
        "is_whitelisted": True,
        "is_tor": False,
        "reports_count": 0,
        "notes": "Máy chủ rà quét lỗ hổng định kỳ nội bộ (Nessus Scanner) được SecOps phê duyệt."
    },
    "185.220.101.5": {
        "abuse_score": 99,
        "category": "Tor Exit Node / Brute-force Actor",
        "asn": "AS200000 PrivacyNet",
        "country": "DE",
        "is_whitelisted": False,
        "is_tor": True,
        "reports_count": 310,
        "notes": "Tor Exit Node đang hoạt động, có lịch sử dò quét mật khẩu SSH và RDP diện rộng."
    }
}

# CSDL Flow/NetFlow History (Mock NetFlow analytics)
KNOWN_FLOW_HISTORY: Dict[str, Dict[str, Any]] = {
    "198.51.100.45->10.0.1.15": {
        "past_24h_sessions": 34,
        "failed_connections": 2,
        "successful_sessions": 32,
        "bytes_sent_ratio": "1:8.5",
        "data_exfiltration_risk": "HIGH",
        "prior_alerts_count": 4,
        "summary": "IP nguồn đã có 32 phiên tương tác sâu với máy chủ Billing, tỷ lệ dữ liệu trả về máy khách bất thường cao."
    },
    "203.0.113.88->10.0.1.20": {
        "past_24h_sessions": 1,
        "failed_connections": 1,
        "successful_sessions": 0,
        "bytes_sent_ratio": "1:0.1",
        "data_exfiltration_risk": "NONE",
        "prior_alerts_count": 0,
        "summary": "Phiên thăm dò duy nhất, kết nối bị máy chủ từ chối / 404, không có lưu lượng duy trì."
    },
    "185.220.101.5->10.0.1.10": {
        "past_24h_sessions": 85,
        "failed_connections": 85,
        "successful_sessions": 0,
        "bytes_sent_ratio": "1:0.2",
        "data_exfiltration_risk": "LOW",
        "prior_alerts_count": 12,
        "summary": "85 lần thử kết nối SSH liên tục đều bị đóng hoặc thất bại, dấu hiệu điển hình của Password Spraying."
    }
}


def lookup_ip_reputation(ip: str) -> Dict[str, Any]:
    """Tra cứu danh tiếng IP và thông tin tình báo mối đe dọa (Threat Intelligence)."""
    # 1. Kiểm tra IP nội bộ thông thường (Private RFC 1918)
    if ip.startswith("10.") or (ip.startswith("192.168.") and ip != "192.168.1.50") or ip.startswith("172.16."):
        return {
            "ip": ip,
            "status": "internal_asset",
            "abuse_score": 0,
            "category": "Internal Corporate Asset",
            "is_whitelisted": False,
            "is_tor": False,
            "country": "Internal",
            "notes": "Địa chỉ IP thuộc mạng nội bộ, không có cảnh báo danh tiếng xấu."
        }

    # 2. Tự động hóa qua REST API CTI Client (Lab 2)
    try:
        from src.cti_client import lookup_ip_cti
        cti_res = lookup_ip_cti(ip)
        if cti_res.get("status") == "found":
            return {
                "ip": ip,
                "status": "found",
                "abuse_score": cti_res.get("abuse_score", 0),
                "category": cti_res.get("category", "Unknown"),
                "is_whitelisted": cti_res.get("is_whitelisted", False),
                "is_tor": cti_res.get("is_tor", False),
                "country": cti_res.get("country", "Unknown"),
                "notes": cti_res.get("notes") or cti_res.get("note") or "Tra cứu tự động qua REST API CTI."
            }
    except Exception:
        pass

    # 3. Fallback vào CSDL dự phòng nếu REST API không khả dụng
    if ip in KNOWN_IP_INTEL:
        data = KNOWN_IP_INTEL[ip]
        return {
            "ip": ip,
            "status": "found",
            "abuse_score": data["abuse_score"],
            "category": data["category"],
            "is_whitelisted": data["is_whitelisted"],
            "is_tor": data["is_tor"],
            "country": data["country"],
            "notes": data["notes"]
        }

    return {
        "ip": ip,
        "status": "unknown_public",
        "abuse_score": 15,
        "category": "Unclassified Public IP",
        "is_whitelisted": False,
        "is_tor": False,
        "country": "Unknown",
        "notes": "Địa chỉ IP công cộng chưa có báo cáo lạm dụng trước đây."
    }


def inspect_flow_history(src_ip: str, dest_ip: str) -> Dict[str, Any]:
    """Phân tích lịch sử phiên mạng NetFlow giữa IP nguồn và IP đích trong 24 giờ qua."""
    key = f"{src_ip}->{dest_ip}"
    if key in KNOWN_FLOW_HISTORY:
        data = KNOWN_FLOW_HISTORY[key]
        return {
            "flow_pair": key,
            "status": "historical_data_available",
            "past_24h_sessions": data["past_24h_sessions"],
            "failed_connections": data["failed_connections"],
            "data_exfiltration_risk": data["data_exfiltration_risk"],
            "prior_alerts": data["prior_alerts_count"],
            "summary": data["summary"]
        }

    return {
        "flow_pair": key,
        "status": "no_prior_history",
        "past_24h_sessions": 1,
        "failed_connections": 0,
        "data_exfiltration_risk": "LOW",
        "prior_alerts": 0,
        "summary": "Không có lịch sử kết nối lặp lại trong 24h qua giữa 2 địa chỉ này."
    }


def decode_payload(payload: str) -> Dict[str, Any]:
    """Giải mã và nhận diện mã độc trong chuỗi URL-encode, Base64 hoặc JNDI exploit."""
    decoded = urllib.parse.unquote(payload)
    
    # Thử decode base64 nếu chuỗi có định dạng base64
    b64_match = re.search(r"([A-Za-z0-9+/]{12,}={0,2})", decoded)
    b64_decoded = None
    if b64_match:
        try:
            b64_candidate = b64_match.group(1)
            b64_bytes = base64.b64decode(b64_candidate)
            b64_text = b64_bytes.decode('utf-8', errors='ignore')
            if any(c.isalnum() for c in b64_text):
                b64_decoded = b64_text
        except Exception:
            pass

    detected_indicators = []
    lower_decoded = decoded.lower()
    
    # Kiểm tra SQLi
    sqli_keywords = ["union select", "order by", "information_schema", "--", "or 1=1", "sleep("]
    for kw in sqli_keywords:
        if kw in lower_decoded:
            detected_indicators.append(f"SQL Injection Keyword: '{kw}'")

    # Kiểm tra Log4j JNDI
    if "jndi:" in lower_decoded:
        detected_indicators.append("Log4Shell JNDI Injection Signature (${jndi:ldap/rmi})")

    # Kiểm tra Path Traversal
    if "../" in decoded or "..\\" in decoded:
        detected_indicators.append("Directory Traversal Sequence ('../')")

    return {
        "original_payload": payload,
        "url_decoded": decoded,
        "base64_decoded": b64_decoded,
        "indicators": detected_indicators,
        "is_suspicious": len(detected_indicators) > 0
    }


def inspect_blast_radius(ip: str) -> Dict[str, Any]:
    """Phân tích bán kính thiệt hại (Blast Radius) và nguy cơ kẻ tấn công di chuyển ngang (Lateral Movement) khi một IP nội bộ bị xâm nhập."""
    from src.topology_graph import get_blast_radius
    return get_blast_radius(ip)


def contain_threat_ip(ip: str, reason: str = "Automated SOAR containment") -> Dict[str, Any]:
    """Thực thi phản ứng khoanh vùng khẩn cấp (Pha 3 - Containment): Gửi lệnh chặn IP sang Firewall API."""
    from src.soar_client import block_ip_on_firewall
    return block_ip_on_firewall(ip, reason)


# Danh sách định nghĩa Tools cho LLM (chuẩn JSON Schema Ollama / OpenAI)
AVAILABLE_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "lookup_ip_reputation",
            "description": "Tra cứu thông tin danh tiếng, điểm rủi ro và tình báo đe dọa (Threat Intelligence) của địa chỉ IP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {
                        "type": "string",
                        "description": "Địa chỉ IPv4 cần tra cứu danh tiếng (ví dụ: '198.51.100.45')"
                    }
                },
                "required": ["ip"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_flow_history",
            "description": "Truy vấn lịch sử kết nối NetFlow giữa IP nguồn và IP đích trong 24h qua để phát hiện hành vi quét hoặc rút trích dữ liệu.",
            "parameters": {
                "type": "object",
                "properties": {
                    "src_ip": {
                        "type": "string",
                        "description": "Địa chỉ IP nguồn"
                    },
                    "dest_ip": {
                        "type": "string",
                        "description": "Địa chỉ IP đích"
                    }
                },
                "required": ["src_ip", "dest_ip"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "decode_payload",
            "description": "Giải mã chuỗi payload bị mã hóa (URL, Base64) và phân tích dấu hiệu khai thác (SQLi, JNDI, Path Traversal).",
            "parameters": {
                "type": "object",
                "properties": {
                    "payload": {
                        "type": "string",
                        "description": "Chuỗi URL, header hoặc payload cần giải mã và phân tích"
                    }
                },
                "required": ["payload"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_blast_radius",
            "description": "Phân tích bán kính thiệt hại (Blast Radius) và nguy cơ kẻ tấn công di chuyển ngang (Lateral Movement) sang các máy chủ nhạy cảm khi một IP nội bộ bị xâm nhập.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {
                        "type": "string",
                        "description": "Địa chỉ IPv4 của máy chủ nội bộ đang bị tấn công hoặc nghi ngờ bị chiếm quyền (ví dụ: '10.0.1.15')"
                    }
                },
                "required": ["ip"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "contain_threat_ip",
            "description": "Thực thi phản ứng khoanh vùng khẩn cấp (Pha 3 - Containment trong SANS PICERL): Tự động gửi lệnh sang Next-Gen Firewall để chặn (DROP) toàn bộ lưu lượng mạng từ địa chỉ IP độc hại.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {
                        "type": "string",
                        "description": "Địa chỉ IPv4 của kẻ tấn công cần đưa vào Blacklist ngăn chặn tức thì (ví dụ: '198.51.100.45')"
                    },
                    "reason": {
                        "type": "string",
                        "description": "Lý do ngăn chặn và mã sự cố (ví dụ: 'SQL Injection detected on Web Portal')"
                    }
                },
                "required": ["ip"]
            }
        }
    }
]


def execute_tool(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    """Hàm điều phối thực thi tool theo tên và tham số."""
    if name == "lookup_ip_reputation":
        return lookup_ip_reputation(arguments.get("ip", ""))
    elif name == "inspect_flow_history":
        return inspect_flow_history(arguments.get("src_ip", ""), arguments.get("dest_ip", ""))
    elif name == "decode_payload":
        return decode_payload(arguments.get("payload", ""))
    elif name == "inspect_blast_radius":
        return inspect_blast_radius(arguments.get("ip", ""))
    elif name == "contain_threat_ip":
        return contain_threat_ip(arguments.get("ip", ""), arguments.get("reason", "Automated SOAR containment"))
    else:
        return {"error": f"Tool '{name}' không tồn tại trong danh mục registry."}
