import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
import duckdb
import pyarrow as pa
import pyarrow.parquet as pq


class ColdParquetArchiver:
    """Cold Tier (S3-Ready Lakehouse): Nén cột Apache Parquet + Zstd trên ổ D: & truy vấn bằng DuckDB."""

    def __init__(self, archive_root: str | Path = "data/archive_parquet"):
        self.archive_root = Path(archive_root)
        self.archive_root.mkdir(parents=True, exist_ok=True)

    def archive_rows(self, rows: List[Dict[str, Any]], partition_date: str | None = None) -> Dict[str, Any]:
        """Nén danh sách bản ghi thành file Parquet phân vùng theo ngày date=YYYY-MM-DD."""
        if not rows:
            return {"rows_archived": 0, "compression_ratio": 0.0}

        day = partition_date or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        part_dir = self.archive_root / f"date={day}"
        part_dir.mkdir(parents=True, exist_ok=True)
        out_file = part_dir / "triage_archive.parquet"

        # Đo kích thước tương đương nếu lưu Raw JSON để so sánh tỷ lệ nén thực tế
        raw_json_bytes = len("\n".join(json.dumps(r, ensure_ascii=False) for r in rows).encode("utf-8"))

        table = pa.Table.from_pylist(rows)
        # TODO 2: Điền chuẩn nén "zstd" vào tham số compression=...
        pq.write_table(table, out_file, compression="zstd")

        parquet_bytes = out_file.stat().st_size
        ratio = round(raw_json_bytes / parquet_bytes, 2) if parquet_bytes else 0.0
        return {
            "file": str(out_file),
            "rows_archived": len(rows),
            "raw_json_bytes": raw_json_bytes,
            "parquet_bytes": parquet_bytes,
            "compression_ratio": ratio,
        }

    def query_verdict_summary(self) -> List[Dict[str, Any]]:
        """Dùng DuckDB chạy SQL trực tiếp lên toàn bộ file nén Parquet không cần nạp DB trung gian!"""
        glob_pattern = str(self.archive_root / "**" / "*.parquet").replace("\\", "/")
        sql = f"""
            SELECT
                COALESCE(analyst_override, ai_verdict) AS final_verdict,
                COUNT(*) AS total_alerts,
                ROUND(AVG(latency_ms), 2) AS avg_latency_ms
            FROM read_parquet('{glob_pattern}', hive_partitioning=true)
            GROUP BY final_verdict
            ORDER BY total_alerts DESC
        """
        rel = duckdb.sql(sql)
        cols = [d[0] for d in rel.description]
        return [dict(zip(cols, row)) for row in rel.fetchall()]