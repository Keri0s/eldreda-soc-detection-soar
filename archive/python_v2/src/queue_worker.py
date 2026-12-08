import asyncio
from typing import Tuple
from src.models import SuricataEvent

def assign_priority(event: SuricataEvent) -> int:
    """
    Gán độ ưu tiên cho cảnh báo (số càng nhỏ ưu tiên càng cao):
      0 (P0 - CRITICAL): Khai thác nghiêm trọng (severity == 1 và KHÔNG bị chặn 403/404,
                         hoặc HTTP 200 với tấn công Web/SQLi/RCE).
      2 (P2 - NOISE):    Bị chặn / không tồn tại (HTTP 403, 404) hoặc từ scanner (Nessus, Acunetix).
      1 (P1 - MEDIUM):   Các trường hợp nghi ngờ còn lại (VD: SSH Brute Force).
    """
    http = event.http
    if http:
        ua = (http.http_user_agent or "").lower()
        # TODO 1: Nếu ua chứa "nessus" hoặc "acunetix", hoặc http.status nằm trong (403, 404) -> trả về 2
        if ("nessus" in ua or "acunetix" in ua or http.status in (403, 404)):
            return 2
        # TODO 2: Nếu http.status == 200 và event.alert.severity == 1 -> trả về 0
        if (http.status == 200 and event.alert.severity == 1):
            return 0

    if event.alert.severity == 1:
        return 0
    return 1


class AlertPriorityQueue:
    """Hàng đợi bất đồng bộ ưu tiên P0 > P1 > P2 có tie-breaker seq_id."""

    def __init__(self, maxsize: int = 1000):
        self._queue: asyncio.PriorityQueue = asyncio.PriorityQueue(maxsize=maxsize)
        self._seq = 0

    async def enqueue(self, event: SuricataEvent) -> int:
        priority = assign_priority(event)
        self._seq += 1
        await self._queue.put((priority, self._seq, event))
        return priority

    async def dequeue(self) -> Tuple[int, SuricataEvent]:
        priority, _seq, event = await self._queue.get()
        self._queue.task_done()
        return priority, event

    def qsize(self) -> int:
        return self._queue.qsize()