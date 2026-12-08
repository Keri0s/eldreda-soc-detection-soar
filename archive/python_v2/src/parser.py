import json
from pathlib import Path
from typing import List
from src.models import SuricataEvent

class EveJsonParser:
    """Parser cho file eve.json chuẩn của Suricata IDS/IPS."""

    @staticmethod
    def parse_file(file_path: str | Path) -> List[SuricataEvent]:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Không tìm thấy file: {path}")

        events: List[SuricataEvent] = []
        with open(path, "r", encoding="utf-8") as f:
            for line_number, line in enumerate(f, start=1):
                clean_line = line.strip()
                if not clean_line:
                    continue
                try:
                    data = json.loads(clean_line)
                    # Chỉ lọc các event kiểu 'alert'
                    if data.get("event_type") == "alert" and "alert" in data:
                        event = SuricataEvent.model_validate(data)
                        events.append(event)
                except Exception as e:
                    print(f"[Warning] Bỏ qua dòng {line_number} do lỗi parse: {e}")

        return events
