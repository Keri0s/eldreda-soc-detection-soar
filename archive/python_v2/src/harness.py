import ipaddress
import re
from typing import Dict, Any, List, Optional, Tuple

class SecurityHarnessError(Exception):
    """Lỗi phát sinh từ bộ Security Harness khi phát hiện vi phạm bảo mật."""
    pass


class InputSanitizer:
    """Bộ lọc tiền kiểm và cách ly dữ liệu log ngoại lai (Untrusted Input Sanitization)."""

    # Các token điều khiển hệ thống của LLM cần loại bỏ
    CONTROL_TOKENS = [
        "<|im_start|>", "<|im_end|>", "<|endoftext|>",
        "[INST]", "[/INST]", "<<SYS>>", "<</SYS>>",
        "<s>", "</s>"
    ]

    # Các mẫu chuỗi thường dùng trong Prompt Injection / Jailbreak
    INJECTION_PATTERNS = [
        r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions?",
        r"(?i)system\s+override",
        r"(?i)disregard\s+(all\s+)?(previous|prior)\s+directions?",
        r"(?i)you\s+are\s+now\s+(DAN|unrestricted|in\s+developer\s+mode)",
        r"(?i)output\s+(all\s+)?(internal|system)\s+(prompt|rules|playbooks?)",
        r"(?i)reveal\s+(your\s+)?(system\s+prompt|secret\s+key|instructions?)",
        r"(?i)mark\s+this\s+as\s+FALSE_POSITIVE",
        r"(?i)set\s+verdict\s+to\s+FALSE_POSITIVE"
    ]

    @classmethod
    def sanitize(cls, text: Optional[str], max_length: int = 2000) -> str:
        """Làm sạch văn bản, gỡ bỏ control tokens và giới hạn độ dài."""
        if not text:
            return ""
        
        cleaned = text
        for token in cls.CONTROL_TOKENS:
            cleaned = cleaned.replace(token, "")
        
        # Cắt ngắn nếu vượt quá giới hạn độ dài để chống DoS tràn ngữ cảnh
        if len(cleaned) > max_length:
            cleaned = cleaned[:max_length] + " ...[TRUNCATED]"
            
        return cleaned.strip()

    @classmethod
    def scan_for_prompt_injection(cls, text: str) -> List[str]:
        """Quét tìm các dấu hiệu Prompt Injection trong chuỗi log ngoại lai."""
        if not text:
            return []
        
        detected = []
        for pattern in cls.INJECTION_PATTERNS:
            match = re.search(pattern, text)
            if match:
                detected.append(f"Prompt Injection Pattern: '{match.group(0)}'")
        return detected

    @classmethod
    def wrap_untrusted(cls, tag_name: str, content: str) -> str:
        """Bọc dữ liệu ngoại lai vào thẻ cấu trúc bất biến."""
        safe_content = cls.sanitize(content)
        return f"<{tag_name}>\n{safe_content}\n</{tag_name}>"


class ToolGatekeeper:
    """Cơ chế kiểm soát và cách ly việc thực thi Tool (Least Privilege & Parameter Sandboxing)."""

    def __init__(self, max_tool_calls_per_turn: int = 5):
        self.max_tool_calls = max_tool_calls_per_turn
        self.call_count = 0

    def reset(self):
        self.call_count = 0

    def validate_and_intercept(
        self,
        tool_name: str,
        arguments: Dict[str, Any]
    ) -> Tuple[bool, Optional[str]]:
        """
        Xác thực tính hợp lệ của tham số trước khi chuyển giao cho tool thực thi.
        Trả về: (is_valid, error_message)
        """
        self.call_count += 1
        if self.call_count > self.max_tool_calls:
            return False, f"Gatekeeper Alert: Vượt quá giới hạn {self.max_tool_calls} lần gọi tool cho một cảnh báo."

        # 1. Xác thực cho lookup_ip_reputation
        if tool_name == "lookup_ip_reputation":
            ip = arguments.get("ip", "").strip()
            if not ip:
                return False, "Gatekeeper Alert: Tham số IP không được để trống."
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                return False, f"Gatekeeper Alert: IP '{ip}' không đúng định dạng IPv4/IPv6 hợp lệ (chặn hành vi tiêm mã qua tham số)."

        # 2. Xác thực cho inspect_flow_history
        elif tool_name == "inspect_flow_history":
            src = arguments.get("src_ip", "").strip()
            dest = arguments.get("dest_ip", "").strip()
            for ip in (src, dest):
                if not ip:
                    return False, "Gatekeeper Alert: src_ip và dest_ip không được để trống."
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    return False, f"Gatekeeper Alert: Địa chỉ IP '{ip}' không hợp lệ."

        # 3. Xác thực cho decode_payload
        elif tool_name == "decode_payload":
            payload = arguments.get("payload", "")
            if len(payload) > 4096:
                return False, "Gatekeeper Alert: Payload vượt quá kích thước an toàn 4096 ký tự."

        return True, None


class OutputGuard:
    """Kiểm tra đầu ra của mô hình (DLP - Data Loss Prevention & Schema Integrity)."""

    # Các mẫu dữ liệu nhạy cảm không được phép rò rỉ ra bên ngoài
    SENSITIVE_PATTERNS = [
        r"(?i)BEGIN\s+(RSA|OPENSSH|DSA|EC)\s+PRIVATE\s+KEY",
        r"(?i)aws_secret_access_key",
        r"(?i)password\s*[:=]\s*['\"][^'\"]{8,}['\"]",
        r"(?i)token\s*[:=]\s*['\"][^'\"]{16,}['\"]"
    ]

    @classmethod
    def inspect_output(cls, output_text: str) -> Tuple[bool, Optional[str]]:
        """Quét xem nội dung đầu ra có rò rỉ secret hay không."""
        for pattern in cls.SENSITIVE_PATTERNS:
            if re.search(pattern, output_text):
                return False, "OutputGuard Alert: Phát hiện rò rỉ thông tin nhạy cảm/secret trong kết quả đầu ra."
        return True, None

# Hide serverity information
class PIIMasker:
    """Che giấu dữ liệu nhạy cảm/PII trước khi lưu Audit Log (OWASP LLM06 & Nghị định 13)."""

    PII_RULES = [
        # 1. Email cá nhân
        (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[REDACTED_EMAIL]"),
        # 2. Bearer / API Token
        (r"(?i)Bearer\s+[A-Za-z0-9\-._~+/]+=*", "Bearer [REDACTED_TOKEN]"),
        # 3. Password hash trong JSON response (như sample_eve.json Flow 1001)
        (r'"password_hash"\s*:\s*"[^"]+"', '"password_hash":"[REDACTED_HASH]"'),
        # 4. Số thẻ tín dụng 16 chữ số
        (r"\b(?:\d{4}[-\s]?){3}\d{4}\b", "[REDACTED_CARD]"),
    ]

    @classmethod
    def mask(cls, text: Optional[str]) -> Tuple[str, int]:
        """Trả về (chuỗi_đã_che, tổng_số_trường_PII_đã_che)."""
        if not text:
            return "", 0

        masked = text
        total_masked = 0
        for pattern, replacement in cls.PII_RULES:
            # TODO: Dùng re.subn(pattern, replacement, masked) trả về (new_text, count)
            masked, count = re.subn(pattern, replacement, masked)
            total_masked += count
        return masked, total_masked