import httpx
from typing import Dict, Any

FIREWALL_BASE_URL = "http://cti_server:8080"
API_TOKEN = "Bearer secops_token_2026"

def block_ip_on_firewall(ip: str, reason: str ="Automated SOAR block") -> Dict[str, Any]:
    """
    Buoc 1: Gui yeu cau lenh HTTP POST toi firewall API de dua IP vao BlackList ngan chan tuc thi
    """
    url=f"{FIREWALL_BASE_URL}/api/v1/firewall/block"
    headers = {
        "Authorization": API_TOKEN,
        "Accept": "application/json",
    }
    #Du lieu dong goi trong request body
    payload = {
        "ip": ip,
        "action": "DROP",
        "reason": reason
        
    }
    try:
        #Ban goi tin HTTP POST (truyen json=payload)
        response = httpx.post(url, headers=headers, json=payload, timeout=5.0)
        # 1. Ma 201 Created: Tao rule chan moi thanh cong
        if response.status_code == 201:
            data = response.json()
            return {
                "status": "success",
                "action_taken": "DROP",
                "rule_id": data["rule"]["rule_id"],
                "ip": ip,
                "message": data["message"]
            }

        # 2. Ma 200 OK: IP da duoc chan roi
        elif response.status_code == 200:
                data = response.json()
                return {
                    "status": "already_blocked",
                    "ip": ip,
                    "message": data["message"]
                }

            # 3. Các mã lỗi khác
        else:
            return {
                "status": "error",
                "http_code": response.status_code,
                "message": response.text
            }

    except httpx.RequestError as exc:
        return {
            "status": "connection_error",
            "message": f"Không thể kết nối tới Firewall API: {str(exc)}"
        }

def get_firewall_rules() -> Dict[str, Any]:
    """
    Bước 2: Truy vấn danh sách các IP đang bị chặn trên Firewall để kiểm chứng hành động Containment.
    """
    url = f"{FIREWALL_BASE_URL}/api/v1/firewall/rules"
    headers = {
        "Authorization": API_TOKEN,
        "Accept": "application/json"
    }

    try:
        response = httpx.get(url, headers=headers, timeout=5.0)
        if response.status_code == 200:
            return response.json()
        else:
            return {
                "status": "error",
                "http_code": response.status_code,
                "message": response.text
            }
    except httpx.RequestError as exc:
        return {
            "status": "connection_error",
            "message": f"Không thể lấy danh sách Firewall rules: {str(exc)}"
        }