import asyncio
from pathlib import Path
from src.parser import EveJsonParser
from src.deduplicator import SlidingWindowDeduplicator
from src.queue_worker import AlertPriorityQueue, assign_priority


def test_alert_storm_500_events_deduplication():
    """Mô phỏng bão 500 alerts (xoay src_port liên tục) -> Dedup phải giảm >= 90%."""
    events = EveJsonParser.parse_file(Path("data/sample_eve.json"))
    sqli_evt = events[0]    # Flow 1001 - SQLi HTTP 200 (P0)
    lfi_evt = events[2]     # Flow 1003 - LFI HTTP 403 (P2)
    nessus_evt = events[3]  # Flow 1004 - Nessus HTTP 404 (P2)

    dedup = SlidingWindowDeduplicator(window_seconds=60)
    base_time = 1000.0
    unique_count = 0

    # Bắn 400 Nessus + 95 LFI + 5 SQLi, mỗi lần đổi src_port & flow_id
    storm = (
        [(nessus_evt, i) for i in range(400)]
        + [(lfi_evt, 400 + i) for i in range(95)]
        + [(sqli_evt, 495 + i) for i in range(5)]
    )
    for template, idx in storm:
        cloned = template.model_copy(update={"flow_id": 5000 + idx, "src_port": 30000 + idx})
        is_dup, _ = dedup.check_and_record(cloned, now=base_time + (idx * 0.1))
        if not is_dup:
            unique_count += 1

    assert dedup.total_received == 500
    assert unique_count == 3  # Chỉ đúng 3 mẫu tấn công duy nhất lọt qua!
    assert dedup.reduction_rate >= 99.0


def test_priority_queue_p0_preempts_p2():
    """SQLi HTTP 200 (P0) vào SAU CÙNG nhưng phải được xử lý TRƯỚC Nessus/LFI (P2) & SSH (P1)."""
    events = EveJsonParser.parse_file(Path("data/sample_eve.json"))
    sqli_p0 = events[0]    # Flow 1001 - SQLi HTTP 200
    lfi_p2 = events[2]     # Flow 1003 - LFI HTTP 403
    nessus_p2 = events[3]  # Flow 1004 - Nessus HTTP 404
    ssh_p1 = events[4]     # Flow 1005 - SSH Scan

    assert assign_priority(sqli_p0) == 0
    assert assign_priority(ssh_p1) == 1
    assert assign_priority(lfi_p2) == 2
    assert assign_priority(nessus_p2) == 2

    async def run_queue():
        q = AlertPriorityQueue()
        # Bơm P2 và P1 vào TRƯỚC, bơm P0 vào SAU CÙNG
        await q.enqueue(nessus_p2)
        await q.enqueue(lfi_p2)
        await q.enqueue(ssh_p1)
        await q.enqueue(sqli_p0)

        p1, first = await q.dequeue()
        p2, second = await q.dequeue()
        return (p1, first.flow_id), (p2, second.flow_id)

    (first_prio, first_flow), (second_prio, second_flow) = asyncio.run(run_queue())
    assert first_prio == 0 and first_flow == 1001  # SQLi P0 chen lên đầu!
    assert second_prio == 1 and second_flow == 1005  # Kế đến là SSH P1