#!/usr/bin/env python3
"""Wazuh Custom Integration Bridge -> Eldreda Pure Rust v3.0 Sidecar (/api/v1/ingest)."""

import json
import sys
import urllib.request
from datetime import datetime, timezone


def map_level_to_severity(level: int) -> str:
    if level >= 12:
        return "CRITICAL"
    if level >= 8:
        return "HIGH"
    if level >= 5:
        return "MEDIUM"
    return "LOW"


def build_ocsf_event(alert: dict) -> dict | None:
    data = alert.get("data", {})
    rule = alert.get("rule", {})
    level = int(rule.get("level", 5))
    log_source = data.get("log_source", "")
    host = data.get("host") or alert.get("agent", {}).get("name", "unknown-host")
    ts = data.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    event_uid = f"wazuh-{alert.get('id', '0')}-{data.get('seq_id', 'live')}"
    severity = map_level_to_severity(level)

    if log_source in ("nginx_waf", "cowrie_honeypot"):
        # Use live replay timestamp so SOAR TTL (900s) stays active during HITL rollback exercises
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if log_source == "nginx_waf":
        payload = {
            "source_type": "WafNginxEvent",
            "data": {
                "host": host,
                "src_ip": data.get("src_ip", "0.0.0.0"),
                "method": data.get("http_method", "GET"),
                "uri": data.get("http_uri", "/"),
                "status": int(data.get("http_status", 200)),
                "user_agent": data.get("user_agent"),
                "blocked_by_waf": str(data.get("waf_blocked", "false")).lower() == "true",
            },
        }
    elif log_source == "cowrie_honeypot":
        payload = {
            "source_type": "CowrieHoneypot",
            "data": {
                "host": host,
                "src_ip": data.get("src_ip", "0.0.0.0"),
                "eventid": data.get("eventid", "cowrie.command.input"),
                "session": data.get("session", "unknown"),
                "username": data.get("username"),
                "input": data.get("input"),
            },
        }
    elif log_source == "windows_sysmon" and str(data.get("event_id")) == "1":
        payload = {
            "source_type": "WindowsSysmonProcess",
            "data": {
                "host": host,
                "parent_image": data.get("parent_image", ""),
                "image": data.get("image", ""),
                "command_line": data.get("command_line", ""),
                "user": data.get("user", ""),
            },
        }
    elif log_source == "windows_sysmon" and str(data.get("event_id")) == "3":
        payload = {
            "source_type": "WindowsSysmonNetwork",
            "data": {
                "host": host,
                "image": data.get("image", ""),
                "src_ip": data.get("src_ip", "0.0.0.0"),
                "dest_ip": data.get("dest_ip", "0.0.0.0"),
                "dest_port": int(data.get("dest_port", 0)),
                "proto": data.get("proto", "TCP"),
            },
        }
    elif log_source == "windows_security":
        logon_raw = data.get("logon_type")
        payload = {
            "source_type": "WindowsSecurity",
            "data": {
                "host": host,
                "event_id": int(data.get("event_id", 4624)),
                "target_user": data.get("target_user", "UNKNOWN"),
                "src_ip": data.get("src_ip"),
                "logon_type": int(logon_raw) if logon_raw is not None and str(logon_raw).isdigit() else None,
            },
        }
    else:
        return None

    event = {
        "event_id": event_uid,
        "timestamp": ts,
        "host": host,
        "severity": severity,
        "payload": payload,
    }
    # Wazuh 4.9.2 gửi ID ATT&CK cũ (vd. T1562.001); Eldreda tự chuẩn hóa sang ATT&CK hiện hành khi ingest.
    mitre_ids = rule.get("mitre", {}).get("id", [])
    if isinstance(mitre_ids, str):
        mitre_ids = [mitre_ids]
    mitre_ids = [str(m).strip() for m in mitre_ids if str(m).strip()]
    if mitre_ids:
        event["siem_mitre_ids"] = mitre_ids
    return event


def main() -> int:
    if len(sys.argv) < 4:
        return 0
    # Wazuh integratord gọi: custom-eldreda <alert_file> <api_key> <hook_url>
    alert_file = sys.argv[1]
    api_key = sys.argv[2].strip()
    hook_url = sys.argv[3]

    with open(alert_file, "r", encoding="utf-8") as f:
        alert = json.load(f)

    ocsf = build_ocsf_event(alert)
    if ocsf is None:
        return 0

    req = urllib.request.Request(
        hook_url,
        data=json.dumps(ocsf).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            # api_key = ELDREDA_INGEST_TOKEN (vai trò sensor), cấu hình trong ossec.conf <api_key>
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as _:
            pass
    except Exception as exc:
        # Ghi ra integrations.log của Wazuh thay vì nuốt lỗi im lặng (ví dụ 401 khi sai token)
        print(f"custom-eldreda: failed to forward alert: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
