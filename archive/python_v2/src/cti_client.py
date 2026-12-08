import httpx
from typing import Dict, Any
import math

CTI_BASE_URL = "http://cti_server:8080"
API_TOKEN = "Bearer secops_token_2026"

def check_cti_health() -> Dict[str,Any]:
    """
    Buoc1: Kiem traa trang thai cua Mocj CTI server
    Tuong duong viec kiem tra http 200 OK tren wireshark.
    """
    url = f"{CTI_BASE_URL}/health"

    #1.Ban goi tin http get toi server (timeout 5s de phong treo)

    response = httpx.get(url,timeout=5.0)

    #2.Boc tach ket qua tu goi tin phan hoi
    return {
        "status_code": response.status_code,            #So nguyen :200
        "response_json": response.json()                #Dictioary Python tu chuoi JSON
    }

def lookup_ip_cti(ip: str) -> Dict[str, Any]:
    """
    Buoc 2: Gui request co kem Authorization Header de tra cuu danh tieng IP.
    """
    url = f"{CTI_BASE_URL}/api/v1/ip/{ip}"
    header = {
        "Authorization": API_TOKEN,
        "Accept": "application/json"
    }
    try:
        #Boc loi goi mang vao khoi try
        response = httpx.get(url, headers=header, timeout=5.0)
        # 1. Truong hop tim thay IP trong ds Database        
        if response.status_code == 200:
            data = response.json()
            data["status"] = "found"
            return data
        
        # 2. Truong hop IP khong co trong datababse (IP sach / moi)
        elif response.status_code == 404:
            return {
                "ip": ip,
                "status": "not_found",
                "abuse_score": 0,
                "verdict": "BENIGN",
                "note": "IP khong co tien an trong CTI database."
            }
        # 3. Cac truong hop loi he thong (401 sai token, 429 het quota,...)
        elif response.status_code == 429:
            return {
                "ip": ip,
                "status": "rate_limited",
                "abuse_score": 0,
                "verdict": "UNKNOWN",
                "note": "Canh bao: API da het luot goi (429 Rate Limit)!"
            }
        else:
            return {
                "ip": ip,
                "status": "error",
                "error_code": response.status_code,
                "error_message": response.text
            }
    except httpx.TimeoutException:
        #Xu ly khi server CTI bi treo qua 5 giay
        return {
            "ip": ip,
            "status": "error",
            "abuse_score": 0,
            "verdict": "UNKNOWN",
            "note": "Request to CTI server timed out > 5.s"
        }
    except httpx.RequestError as e:
        #Xu ly khi mat mang hoac server bi sup do
        return {
            "ip": ip,
            "status": "error",
            "abuse_score": 0,
            "verdict": "UNKNOWN",
            "note": f"Request to CTI server failed: {str(e)}"
        }
    """
    Buoc 3 : Tra cuu IP voi bo giap chong sap he thong ( fault Tolerance).
    """

def apply_ioc_ttl_decay(
    base_score: float,
    age_days: float,
    ttl_days: int = 30,
    half_life_days: float = 15.0,
) -> Dict[str, Any]:
    """
    Tính điểm rủi ro suy giảm theo tuổi IOC (Pyramid of Pain - IP TTL Policy).
    Công thức: S(t) = S0 * exp(-lambda * t), với lambda = ln(2) / half_life_days.
    """
    age = max(0.0, float(age_days))
    lam = math.log(2) / half_life_days
    # TODO: Viết công thức S(t) = base_score * math.exp(-lam * age)
    decayed_score = base_score * math.exp(-lam * age)
    is_expired = age > ttl_days

    return {
        "base_score": base_score,
        "age_days": age,
        "effective_score": round(decayed_score, 2),
        "ioc_status": "historical_expired" if is_expired else "fresh",
        "allow_tier0_autoblock": (not is_expired) and (decayed_score >= 80.0),
        "needs_fresh_reevaluation": is_expired,
    }