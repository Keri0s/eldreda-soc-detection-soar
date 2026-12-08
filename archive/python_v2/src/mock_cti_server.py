import json
import re
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Dict, Any, List

# CSDL Threat Intelligence giả lập phục vụ thực hành
MOCK_INTEL_DB: Dict[str, Dict[str, Any]] = {
    "198.51.100.45": {
        "ip": "198.51.100.45",
        "abuse_score": 95,
        "category": "Malicious Web Exploit Source",
        "asn": "AS64512 AttackNet",
        "country": "RU",
        "is_whitelisted": False,
        "is_tor": False,
        "reports_count": 142,
        "verdict": "MALICIOUS"
    },
    "203.0.113.88": {
        "ip": "203.0.113.88",
        "abuse_score": 88,
        "category": "Mass Exploit Scanner",
        "asn": "AS64513 ScanningCorp",
        "country": "CN",
        "is_whitelisted": False,
        "is_tor": False,
        "reports_count": 78,
        "verdict": "SUSPICIOUS"
    },
    "192.168.1.50": {
        "ip": "192.168.1.50",
        "abuse_score": 0,
        "category": "Authorized Security Scanner",
        "asn": "Internal Private Subnet",
        "country": "Internal",
        "is_whitelisted": True,
        "is_tor": False,
        "reports_count": 0,
        "verdict": "BENIGN"
    },
    "185.220.101.5": {
        "ip": "185.220.101.5",
        "abuse_score": 99,
        "category": "Tor Exit Node / Brute-force Actor",
        "asn": "AS200000 PrivacyNet",
        "country": "DE",
        "is_whitelisted": False,
        "is_tor": True,
        "reports_count": 310,
        "verdict": "MALICIOUS"
    }
}

# Danh sách quy tắc chặn của Firewall (Mock Next-Gen Firewall ACL)
FIREWALL_BLOCKLIST: List[Dict[str, Any]] = []

VALID_TOKEN = "Bearer secops_token_2026"


class MockCTIHandler(BaseHTTPRequestHandler):
    def _send_json_response(self, status_code: int, data: Dict[str, Any]):
        response_bytes = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response_bytes)))
        self.end_headers()
        self.wfile.write(response_bytes)

    def do_GET(self):
        # 1. Health check endpoint
        if self.path == "/health":
            self._send_json_response(200, {
                "status": "online",
                "service": "Mock CTI & SOAR Firewall Server",
                "version": "1.1.0",
                "blocked_ips_count": len(FIREWALL_BLOCKLIST)
            })
            return

        # 2. Kiểm tra Header xác thực (Authentication)
        auth_header = self.headers.get("Authorization", "")
        if auth_header.strip().lower() != VALID_TOKEN.lower():
            self._send_json_response(401, {
                "error": "Unauthorized",
                "message": "Missing or invalid Bearer token in Authorization header."
            })
            return

        # 3. Kịch bản Rate Limit (429) thử nghiệm
        if self.path == "/api/v1/ip/rate-limit-test":
            self._send_json_response(429, {
                "error": "Too Many Requests",
                "message": "API quota limit exceeded (100 requests/minute). Please back off."
            })
            return

        # 4. Tra cứu danh sách IP đang bị Firewall chặn: GET /api/v1/firewall/rules
        if self.path == "/api/v1/firewall/rules":
            self._send_json_response(200, {
                "total_blocked": len(FIREWALL_BLOCKLIST),
                "rules": FIREWALL_BLOCKLIST
            })
            return

        # 5. Tra cứu IP Threat Intel: GET /api/v1/ip/<ip_address>
        match = re.match(r"^/api/v1/ip/([^/]+)$", self.path)
        if match:
            ip = match.group(1)
            if ip in MOCK_INTEL_DB:
                self._send_json_response(200, MOCK_INTEL_DB[ip])
            else:
                self._send_json_response(404, {
                    "error": "Not Found",
                    "ip": ip,
                    "message": "IP address has no record in threat intelligence database."
                })
            return

        # 6. Các endpoint không tồn tại
        self._send_json_response(404, {
            "error": "Endpoint not found",
            "path": self.path
        })

    def do_POST(self):
        # 1. Kiểm tra Header xác thực
        auth_header = self.headers.get("Authorization")
        if auth_header != VALID_TOKEN:
            self._send_json_response(401, {
                "error": "Unauthorized",
                "message": "Missing or invalid Bearer token in Authorization header."
            })
            return

        # 2. Endpoint chặn IP trên Firewall: POST /api/v1/firewall/block
        if self.path == "/api/v1/firewall/block":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                if content_length == 0:
                    self._send_json_response(400, {
                        "error": "Bad Request",
                        "message": "Request body must contain valid JSON."
                    })
                    return

                body_bytes = self.rfile.read(content_length)
                payload = json.loads(body_bytes.decode("utf-8"))

                target_ip = payload.get("ip")
                if not target_ip:
                    self._send_json_response(400, {
                        "error": "Bad Request",
                        "message": "Field 'ip' is required in request body."
                    })
                    return

                # Kiểm tra xem IP đã bị chặn trước đó chưa
                already_blocked = any(rule["ip"] == target_ip for rule in FIREWALL_BLOCKLIST)
                if already_blocked:
                    self._send_json_response(200, {
                        "status": "already_blocked",
                        "message": f"IP {target_ip} is already blocked in Firewall Blacklist.",
                        "ip": target_ip
                    })
                    return

                # Tạo quy tắc chặn mới
                rule_id = f"FW-BLOCK-{len(FIREWALL_BLOCKLIST) + 1001}"
                rule_entry = {
                    "rule_id": rule_id,
                    "ip": target_ip,
                    "action": payload.get("action", "DROP"),
                    "reason": payload.get("reason", "Automated SOAR incident containment"),
                    "incident_id": payload.get("incident_id", "INC-SOAR-AUTO"),
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }
                FIREWALL_BLOCKLIST.append(rule_entry)

                print(f"[Mock-Firewall] [BLOCK ACTION] Da chan thanh cong IP: {target_ip} (Rule: {rule_id})")
                self._send_json_response(201, {
                    "status": "success",
                    "message": f"Firewall rule created. Traffic from {target_ip} is now DROPPED.",
                    "rule": rule_entry
                })
                return

            except json.JSONDecodeError:
                self._send_json_response(400, {
                    "error": "Bad Request",
                    "message": "Invalid JSON format in request body."
                })
                return
            except Exception as e:
                self._send_json_response(500, {
                    "error": "Internal Server Error",
                    "message": str(e)
                })
                return

        # 3. Endpoint không hợp lệ
        self._send_json_response(404, {
            "error": "Endpoint not found",
            "path": self.path
        })

    def log_message(self, format, *args):
        # Format log hiển thị gọn gàng trên terminal
        print(f"[Mock-Security-Server] {self.address_string()} - {format % args}")


def run_server(host: str = "0.0.0.0", port: int = 8080):
    server = HTTPServer((host, port), MockCTIHandler)
    print(f"[Mock-Security-Server] Dang chay tai http://{host}:{port}")
    print(f"[Mock-Security-Server] Ho tro CTI (GET) va Firewall Containment (POST)")
    print(f"[Mock-Security-Server] API Token hop le: '{VALID_TOKEN}'")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[Mock-Security-Server] Da dung server.")
        server.server_close()


if __name__ == "__main__":
    run_server()
