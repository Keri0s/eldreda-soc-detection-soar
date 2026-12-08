import time
from typing import Dict, Tuple
from src.models import SuricataEvent

class SlidingWindowDeduplicator:
    """Gộp các cảnh báo Suricata trùng lặp trong cửa sổ thời gian trượt."""

    def __init__(self, window_seconds: int = 60):
        self.window_seconds = window_seconds
        # Lưu {key: {"first_seen": float, "last_seen": float, "count": int}}
        self._cache: Dict[Tuple, dict] = {}
        self.total_received = 0
        self.total_deduplicated = 0

    def _make_key(self, event: SuricataEvent) -> Tuple:
        # TODO: Điền tuple 4 trường: src_ip, dest_ip, dest_port, alert.signature_id
        return (event.src_ip, event.dest_ip, event.dest_port, event.alert.signature_id)

    def check_and_record(self, event: SuricataEvent, now: float | None = None) -> Tuple[bool, int]:
        """
        Kiểm tra sự kiện có bị trùng trong cửa sổ trượt không.
        Trả về: (is_duplicate, hit_count)
        """
        ts = now if now is not None else time.monotonic()
        self.total_received += 1
        key = self._make_key(event)

        entry = self._cache.get(key)
        if entry and (ts - entry["first_seen"]) <= self.window_seconds:
            entry["last_seen"] = ts
            entry["count"] += 1
            self.total_deduplicated += 1
            return True, entry["count"]

        # Chưa tồn tại hoặc đã hết hạn cửa sổ trượt -> tạo mới
        self._cache[key] = {"first_seen": ts, "last_seen": ts, "count": 1}
        return False, 1

    @property
    def reduction_rate(self) -> float:
        if self.total_received == 0:
            return 0.0
        return (self.total_deduplicated / self.total_received) * 100.0