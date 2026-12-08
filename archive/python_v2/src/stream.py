import os
import time
import json
from pathlib import Path
from typing import Generator, Optional, Callable
from rich.console import Console

from src.models import SuricataEvent
from src.knowledge import KnowledgeBase
from src.triage_agent import TriageAgent

class LiveLogTailer:
    """Bộ đọc luồng log Suricata eve.json theo thời gian thực (Real-time Async File Follower)."""

    def __init__(self, file_path: str | Path, from_start: bool = True, poll_interval: float = 0.5):
        self.file_path = Path(file_path)
        self.from_start = from_start
        self.poll_interval = poll_interval
        self._running = False

    def stream_alerts(self, max_events: Optional[int] = None, continuous: bool = True) -> Generator[SuricataEvent, None, None]:
        """Generator liên tục yield các SuricataEvent kiểu 'alert' khi có dòng mới xuất hiện."""
        if not self.file_path.exists():
            # Tạo file trống nếu chưa tồn tại
            self.file_path.parent.mkdir(parents=True, exist_ok=True)
            self.file_path.touch()

        count = 0
        self._running = True

        with open(self.file_path, "r", encoding="utf-8") as f:
            if not self.from_start:
                # Nhảy tới cuối file để chỉ đọc các sự kiện mới phát sinh
                f.seek(0, os.SEEK_END)

            while self._running:
                line = f.readline()
                if line:
                    clean_line = line.strip()
                    if not clean_line:
                        continue
                    try:
                        data = json.loads(clean_line)
                        if data.get("event_type") == "alert" and "alert" in data:
                            event = SuricataEvent.model_validate(data)
                            count += 1
                            yield event
                            if max_events and count >= max_events:
                                break
                    except Exception:
                        # Bỏ qua dòng bị lỗi parse hoặc chưa ghi xong
                        continue
                else:
                    if not continuous:
                        break
                    # Kiểm tra xem file có bị truncate/rotate không
                    try:
                        curr_size = os.path.getsize(self.file_path)
                        if curr_size < f.tell():
                            f.seek(0, os.SEEK_SET)
                    except Exception:
                        pass
                    time.sleep(self.poll_interval)

    def stop(self):
        self._running = False


def run_live_pipeline(file_path: str | Path = "data/sample_eve.json", max_events: Optional[int] = None):
    """Hàm chạy pipeline phân tích trực tiếp trên luồng log."""
    console = Console()
    console.print(f"[bold cyan]Log Analyst — Live Stream Monitoring[/bold cyan]")
    console.print(f"[green]Đang theo dõi tệp log: {file_path}[/green]\n")

    kb = KnowledgeBase()
    agent = TriageAgent(enable_tools=True)
    tailer = LiveLogTailer(file_path, from_start=True)

    try:
        for alert_idx, evt in enumerate(tailer.stream_alerts(max_events=max_events), start=1):
            console.print(f"\n[bold yellow]⚡ NHẬN CẢNH BÁO MỚI #{alert_idx}:[/bold yellow] [bold]{evt.alert.signature}[/bold]")
            console.print(f"   Flow: [dim]{evt.flow_id}[/dim] | Nguồn: [cyan]{evt.src_ip}[/cyan] ➜ Đích: [magenta]{evt.dest_ip}[/magenta]")
            
            enriched = kb.enrich(evt)
            verdict = agent.analyze(enriched)

            verdict_style = "bold red" if verdict.verdict.value == "TRUE_POSITIVE" else "bold green"
            console.print(f"   Phán quyết: [{verdict_style}]{verdict.verdict.value}[/{verdict_style}] (Priority: {verdict.priority.value}, Tin cậy: {verdict.confidence_score*100:.0f}%)")
            if verdict.tools_invoked:
                tools_used = ", ".join(verdict.tools_invoked)
                console.print(f"   [magenta]Điều tra bổ sung:[/magenta] {tools_used}")
            console.print(f"   Khuyến nghị: {verdict.recommended_action}")

    except KeyboardInterrupt:
        console.print("\n[yellow]Đã dừng theo dõi luồng log.[/yellow]")
        tailer.stop()


if __name__ == "__main__":
    run_live_pipeline()
