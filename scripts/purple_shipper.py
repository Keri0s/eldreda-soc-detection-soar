import gzip
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

INGEST_URL = os.getenv("ELDREDA_INGEST_URL", "http://eldreda_core:8002/api/v1/ingest")
# Mỗi nguồn log dùng token sensor riêng: Eldreda chỉ nhận WafNginxEvent từ token WAF và
# CowrieHoneypot từ token Cowrie, và chỉ coi log Cowrie là zero-FP khi đến bằng token Cowrie.
WAF_TOKEN_ENV = "ELDREDA_TOKEN_WAF_SHIPPER"
COWRIE_TOKEN_ENV = "ELDREDA_TOKEN_COWRIE_SHIPPER"
NGINX_LOG_PATH = Path(os.getenv("NGINX_LOG_PATH", "/logs/nginx_access.json"))
COWRIE_LOG_PATH = Path(os.getenv("COWRIE_LOG_PATH", "/logs/cowrie/cowrie.json"))

COWRIE_INTERESTING_EVENTS = {
    "cowrie.login.failed",
    "cowrie.login.success",
    "cowrie.command.input",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def nginx_line_to_ocsf(line: str, seq: int) -> Dict[str, Any] | None:
    try:
        rec = json.loads(line)
    except json.JSONDecodeError:
        return None

    uri = str(rec.get("uri", "/"))
    status = int(rec.get("status", 200))
    lower_uri = uri.lower()
    suspicious = any(k in lower_uri for k in ("union", "%27", "or 1=1", "../", "/etc/passwd", "<script>"))
    severity = "HIGH" if (status >= 400 or suspicious) else "INFO"

    return {
        "event_id": f"waf-{int(time.time() * 1000)}-{seq}",
        "timestamp": utc_now_iso(),
        "host": "EDGE-WAF-01",
        "severity": severity,
        "payload": {
            "source_type": "WafNginxEvent",
            "data": {
                "host": "EDGE-WAF-01",
                "src_ip": str(rec.get("src_ip", "0.0.0.0")),
                "method": str(rec.get("method", "GET")),
                "uri": uri,
                "status": status,
                "user_agent": rec.get("user_agent"),
                "blocked_by_waf": status == 403,
            },
        },
    }


def cowrie_line_to_ocsf(line: str, seq: int) -> Dict[str, Any] | None:
    try:
        rec = json.loads(line)
    except json.JSONDecodeError:
        return None

    eventid = str(rec.get("eventid", ""))
    if eventid not in COWRIE_INTERESTING_EVENTS:
        return None

    return {
        "event_id": f"cowrie-{int(time.time() * 1000)}-{seq}",
        "timestamp": utc_now_iso(),
        "host": "COWRIE-HONEYPOT-01",
        "severity": "CRITICAL",
        "payload": {
            "source_type": "CowrieHoneypot",
            "data": {
                "host": "COWRIE-HONEYPOT-01",
                "src_ip": str(rec.get("src_ip", "0.0.0.0")),
                "eventid": eventid,
                "session": str(rec.get("session", "unknown")),
                "username": rec.get("username"),
                "input": rec.get("input"),
            },
        },
    }


def safe_file_size(path: Path) -> int:
    try:
        return path.stat().st_size if path.exists() else 0
    except OSError:
        return 0


def read_new_lines(path: Path, offset: int) -> tuple[List[str], int]:
    try:
        if not path.exists():
            return [], 0
        size = path.stat().st_size
        if size < offset:
            offset = 0
        if size == offset:
            return [], offset
        with path.open("r", encoding="utf-8", errors="ignore") as f:
            f.seek(offset)
            data = f.read()
            new_offset = f.tell()
    except OSError as exc:
        print(f"[PURPLE-SHIPPER] Transient I/O error on {path}: {exc} (retrying)", flush=True)
        return [], offset
    lines = [ln.strip() for ln in data.splitlines() if ln.strip()]
    return lines, new_offset


def load_tokens() -> Dict[str, str]:
    tokens = {name: os.environ.get(name, "").strip() for name in (WAF_TOKEN_ENV, COWRIE_TOKEN_ENV)}
    missing = [name for name, value in tokens.items() if not value]
    if missing:
        raise SystemExit(f"[PURPLE-SHIPPER] Missing {', '.join(missing)} (see .env.example)")
    return tokens


def send_gzip_batch(events: List[Dict[str, Any]], token: str, source: str) -> None:
    if not events:
        return
    raw = json.dumps(events).encode("utf-8")
    compressed = gzip.compress(raw)
    req = urllib.request.Request(
        INGEST_URL,
        data=compressed,
        headers={
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            print(
                f"[PURPLE-SHIPPER] Sent {len(events)} {source} events (gzip={len(compressed)}B) "
                f"-> sigma_hits={body.get('sigma_hits', 0)}, dedup={body.get('deduplicated', 0)}",
                flush=True,
            )
    except urllib.error.URLError as exc:
        print(f"[PURPLE-SHIPPER] Failed to ship {source} events to {INGEST_URL}: {exc}", flush=True)


def main() -> None:
    tokens = load_tokens()
    print(f"[PURPLE-SHIPPER] Watching {NGINX_LOG_PATH} & {COWRIE_LOG_PATH} -> {INGEST_URL}", flush=True)
    nginx_offset = safe_file_size(NGINX_LOG_PATH)
    cowrie_offset = safe_file_size(COWRIE_LOG_PATH)
    seq = 0

    while True:
        waf_batch: List[Dict[str, Any]] = []
        nginx_lines, nginx_offset = read_new_lines(NGINX_LOG_PATH, nginx_offset)
        for ln in nginx_lines:
            seq += 1
            evt = nginx_line_to_ocsf(ln, seq)
            if evt:
                waf_batch.append(evt)

        cowrie_batch: List[Dict[str, Any]] = []
        cowrie_lines, cowrie_offset = read_new_lines(COWRIE_LOG_PATH, cowrie_offset)
        for ln in cowrie_lines:
            seq += 1
            evt = cowrie_line_to_ocsf(ln, seq)
            if evt:
                cowrie_batch.append(evt)

        send_gzip_batch(waf_batch, tokens[WAF_TOKEN_ENV], "waf")
        send_gzip_batch(cowrie_batch, tokens[COWRIE_TOKEN_ENV], "cowrie")
        time.sleep(1.0)


if __name__ == "__main__":
    main()
