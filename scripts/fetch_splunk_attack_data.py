r"""
Tải chọn lọc qua HTTPS dữ liệu tấn công thật từ kho chính chủ `splunk/attack_data` (GitHub)
và chuẩn hóa Windows Event XML (Sysmon / Security) + AWS CloudTrail JSON sang OCSF `splunk_ocsf.jsonl`.

Chạy tại thư mục gốc D:\Projects\Log_Analyst:
    python scripts/fetch_splunk_attack_data.py
"""

import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

# Đảm bảo console Windows PowerShell (cp1252) không bị crash UnicodeEncodeError khi in tiếng Việt
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = REPO_ROOT / "data" / "real_datasets" / "splunk_attack_data"
RAW_DIR = OUT_DIR / "raw"
TREE_CACHE = OUT_DIR / "github_tree_cache.json"
OCSF_OUT = OUT_DIR / "splunk_ocsf.jsonl"
WAZUH_OUT = OUT_DIR / "splunk_wazuh_replay.jsonl"

# 8 kỹ thuật mục tiêu khớp trực tiếp với bộ luật Case 01, Case 02 & Case 03 của học viên
# Giữ ID ATT&CK cũ vì splunk/attack_data đặt tên thư mục theo ID cũ.
# Tương đương v20: T1562.001 -> T1685, T1070.001 -> T1685.005, T1562.008 -> T1685.002.
TARGET_TECHNIQUES = {
    "T1003.001": ["comsvcs", "atomic_red_team", "rundll32", "lsass"],
    "T1003.003": ["ntdsutil", "atomic_red_team", "ntds", "vssadmin"],
    "T1562.001": ["defender", "disable", "atomic_red_team", "mpcomputer"],
    "T1070.001": ["wevtutil", "clear", "atomic_red_team", "event_log"],
    "T1218.010": ["regsvr32", "atomic_red_team", "squiblydoo"],
    "T1053.005": ["schtasks", "scheduled_task", "atomic_red_team"],
    "T1098": ["aws", "iam", "cloudtrail", "access_key", "attach"],
    "T1562.008": ["cloudtrail", "aws", "stop_logging", "delete_trail"],
}

MAX_FILE_BYTES = 12 * 1024 * 1024  # Giới hạn 12 MB/file để tải nhanh & tiết kiệm ổ D:
MAX_FILES_PER_TECHNIQUE = 3
USER_AGENT = "Eldreda-SecOps-Validation-Lab/3.0"
HEADERS = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}

EVENT_XML_RE = re.compile(r"<Event\b.*?</Event>", flags=re.DOTALL)


class FileTooLargeSkip(Exception):
    pass


def http_get_bytes(url: str, max_bytes: int | None = None, timeout: int = 30) -> bytes:
    """Ưu tiên urllib, tự động fallback sang Windows curl.exe (Schannel TLS) nếu thiếu CA cert."""
    try:
        req = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if max_bytes is not None:
                cl = resp.headers.get("Content-Length")
                if cl and cl.isdigit() and int(cl) > max_bytes:
                    raise FileTooLargeSkip(f"{int(cl) // (1024 * 1024)} MB")
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise FileTooLargeSkip(f">{max_bytes // (1024 * 1024)} MB")
                return data
            return resp.read()
    except FileTooLargeSkip:
        raise
    except Exception:
        cmd = ["curl.exe", "-fsSL", "--max-time", str(timeout), "-A", USER_AGENT]
        if max_bytes is not None:
            cmd.extend(["--max-filesize", str(max_bytes)])
        cmd.append(url)
        proc = subprocess.run(cmd, capture_output=True)
        if proc.returncode == 63:  # CURLE_FILESIZE_EXCEEDED
            raise FileTooLargeSkip(f">{(max_bytes or 0) // (1024 * 1024)} MB")
        if proc.returncode != 0:
            err_msg = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"HTTP lỗi khi tải {url}: {err_msg}")
        return proc.stdout


def load_attack_techniques_by_tech() -> dict[str, list[str]]:
    if TREE_CACHE.exists():
        return json.loads(TREE_CACHE.read_text(encoding="utf-8"))

    print("[1/3] Đang lấy danh sách tệp mẫu từ GitHub API chính thức của splunk/attack_data...")
    datasets_items = json.loads(
        http_get_bytes("https://api.github.com/repos/splunk/attack_data/contents/datasets").decode("utf-8")
    )
    atk_sha = next((it["sha"] for it in datasets_items if it.get("name") == "attack_techniques"), None)
    if not atk_sha:
        raise RuntimeError("Không tìm thấy thư mục attack_techniques trên splunk/attack_data")

    # Lấy danh sách thư mục con trực tiếp của attack_techniques (không recursive để tránh bị cắt cụt)
    top_tree = json.loads(
        http_get_bytes(f"https://api.github.com/repos/splunk/attack_data/git/trees/{atk_sha}").decode("utf-8")
    )
    tech_shas = {
        node["path"]: node["sha"]
        for node in top_tree.get("tree", [])
        if node.get("type") == "tree" and node.get("path") in TARGET_TECHNIQUES
    }

    by_tech: dict[str, list[str]] = {}
    for tech, sha in tech_shas.items():
        sub_tree = json.loads(
            http_get_bytes(
                f"https://api.github.com/repos/splunk/attack_data/git/trees/{sha}?recursive=1"
            ).decode("utf-8")
        )
        files = [
            f"{tech}/{node['path']}"
            for node in sub_tree.get("tree", [])
            if node.get("type") == "blob"
            and node.get("path", "").lower().endswith((".log", ".json"))
        ]
        by_tech[tech] = files

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    TREE_CACHE.write_text(json.dumps(by_tech, indent=2), encoding="utf-8")
    return by_tech


def score_blob_for_technique(rel_path: str, keywords: list[str]) -> int:
    lower = rel_path.lower()
    score = 0
    for idx, kw in enumerate(keywords):
        if kw in lower:
            score += 20 - idx * 2
    if "windows-sysmon" in lower or "sysmon" in lower:
        score += 10
    if "windows-security" in lower or "cloudtrail" in lower:
        score += 8
    return score


def download_blob(rel_path: str) -> Path | None:
    local_path = RAW_DIR / rel_path
    if local_path.exists() and local_path.stat().st_size > 200:
        return local_path

    full_repo_path = f"datasets/attack_techniques/{rel_path}"
    media_url = f"https://media.githubusercontent.com/media/splunk/attack_data/master/{full_repo_path}"
    raw_url = f"https://raw.githubusercontent.com/splunk/attack_data/master/{full_repo_path}"

    data = None
    for candidate_url in (media_url, raw_url):
        try:
            chunk = http_get_bytes(candidate_url, max_bytes=MAX_FILE_BYTES, timeout=35)
            if chunk.startswith(b"version https://git-lfs.github.com/spec/v1"):
                continue
            if len(chunk) > 0:
                data = chunk
                break
        except FileTooLargeSkip as skip_exc:
            print(f"  [BỎ QUA FILE LỚN {skip_exc}] {rel_path}")
            return None
        except Exception:
            continue

    if not data:
        return None

    local_path.parent.mkdir(parents=True, exist_ok=True)
    local_path.write_bytes(data)
    return local_path


def normalize_iso_timestamp(raw_ts: str | None) -> str:
    if not raw_ts:
        return "2026-01-01T00:00:00Z"
    cleaned = raw_ts.strip().replace(" ", "T")
    if cleaned.endswith("Z"):
        if "." in cleaned:
            head, frac = cleaned[:-1].split(".", 1)
            frac = re.sub(r"\D.*", "", frac)[:6]
            return f"{head}.{frac}Z" if frac else f"{head}Z"
        return cleaned
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return "2026-01-01T00:00:00Z"


def strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_windows_xml_file(
    file_path: Path,
    tech_id: str,
    skipped_sysmon_eids: Counter,
) -> tuple[list[dict], list[dict]]:
    text = file_path.read_text(encoding="utf-8", errors="replace")
    ocsf_events: list[dict] = []
    wazuh_events: list[dict] = []

    for idx, match in enumerate(EVENT_XML_RE.finditer(text)):
        xml_str = match.group(0)
        try:
            root = ET.fromstring(xml_str)
        except ET.ParseError:
            continue

        provider = ""
        channel = ""
        event_id = 0
        sys_time = None
        computer = "WIN-LAB-HOST"
        data_map: dict[str, str] = {}

        for section in root:
            sec_name = strip_ns(section.tag)
            if sec_name == "System":
                for child in section:
                    cname = strip_ns(child.tag)
                    if cname == "Provider":
                        provider = child.attrib.get("Name", "")
                    elif cname == "Channel":
                        channel = (child.text or "").strip()
                    elif cname == "EventID":
                        try:
                            event_id = int((child.text or "0").strip())
                        except ValueError:
                            event_id = 0
                    elif cname == "TimeCreated":
                        sys_time = child.attrib.get("SystemTime")
                    elif cname == "Computer":
                        computer = (child.text or "WIN-LAB-HOST").strip()
            elif sec_name == "EventData":
                for d in section:
                    if strip_ns(d.tag) == "Data":
                        k = d.attrib.get("Name", "")
                        data_map[k] = (d.text or "").strip()
            elif sec_name == "UserData":
                for sub in section.iter():
                    tname = strip_ns(sub.tag)
                    if sub.text and sub.text.strip():
                        data_map[tname] = sub.text.strip()

        ts_iso = normalize_iso_timestamp(sys_time)
        evt_uid = f"splunk-{tech_id}-{file_path.stem}-{idx:05d}"
        is_sysmon = "sysmon" in provider.lower() or "sysmon" in channel.lower()
        is_security = "security" in channel.lower() or "security-auditing" in provider.lower()

        if is_sysmon:
            if event_id == 1:
                parent_img = data_map.get("ParentImage", "")
                img = data_map.get("Image", "")
                cmd = data_map.get("CommandLine", "")
                usr = data_map.get("User", "SYSTEM")
                ocsf_events.append(
                    {
                        "event_id": evt_uid,
                        "timestamp": ts_iso,
                        "host": computer,
                        "severity": "HIGH",
                        "payload": {
                            "source_type": "WindowsSysmonProcess",
                            "data": {
                                "host": computer,
                                "parent_image": parent_img,
                                "image": img,
                                "command_line": cmd,
                                "user": usr,
                            },
                        },
                    }
                )
                wazuh_events.append(
                    {
                        "timestamp": ts_iso,
                        "log_source": "windows_sysmon",
                        "event_id": "1",
                        "host": computer,
                        "user": usr,
                        "parent_image": parent_img,
                        "image": img,
                        "command_line": cmd,
                    }
                )
            elif event_id == 3:
                try:
                    dport = int(data_map.get("DestinationPort", "0"))
                except ValueError:
                    dport = 0
                ocsf_events.append(
                    {
                        "event_id": evt_uid,
                        "timestamp": ts_iso,
                        "host": computer,
                        "severity": "MEDIUM",
                        "payload": {
                            "source_type": "WindowsSysmonNetwork",
                            "data": {
                                "host": computer,
                                "image": data_map.get("Image", ""),
                                "src_ip": data_map.get("SourceIp", "0.0.0.0"),
                                "dest_ip": data_map.get("DestinationIp", "0.0.0.0"),
                                "dest_port": min(max(dport, 0), 65535),
                                "proto": data_map.get("Protocol", "tcp"),
                            },
                        },
                    }
                )
            else:
                skipped_sysmon_eids[event_id] += 1
        elif is_security and event_id in (4624, 4625, 4672, 4688, 1102):
            target_user = (
                data_map.get("TargetUserName")
                or data_map.get("SubjectUserName")
                or "SYSTEM"
            )
            src_ip = data_map.get("IpAddress")
            if src_ip in ("-", "", None):
                src_ip = None
            lt_raw = data_map.get("LogonType", "")
            logon_type = int(lt_raw) if lt_raw.isdigit() and int(lt_raw) <= 255 else None
            ocsf_events.append(
                {
                    "event_id": evt_uid,
                    "timestamp": ts_iso,
                    "host": computer,
                    "severity": "HIGH" if event_id in (1102, 4625) else "LOW",
                    "payload": {
                        "source_type": "WindowsSecurity",
                        "data": {
                            "host": computer,
                            "event_id": event_id,
                            "target_user": target_user,
                            "src_ip": src_ip,
                            "logon_type": logon_type,
                        },
                    },
                }
            )
            wazuh_events.append(
                {
                    "timestamp": ts_iso,
                    "log_source": "windows_security",
                    "event_id": str(event_id),
                    "host": computer,
                    "target_user": target_user,
                    "src_ip": src_ip or "",
                    "logon_type": str(logon_type or ""),
                }
            )

    return ocsf_events, wazuh_events


def convert_ct_record(rec: dict, uid: str) -> dict | None:
    # Hỗ trợ cả bản ghi CloudTrail trực tiếp lẫn gói EventBridge {"detail": {...}}
    if "eventSource" not in rec and isinstance(rec.get("detail"), dict):
        rec = rec["detail"]
    if "eventSource" not in rec or "eventName" not in rec:
        return None
    ui = rec.get("userIdentity") or {}
    utype = ui.get("type") or "Unknown"
    arn = (
        ui.get("arn")
        or ((ui.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn")
        or ui.get("userName")
        or utype
    )
    req = rec.get("requestParameters")
    req_str = None
    if isinstance(req, str) and req.strip():
        req_str = req.strip()[:1500]
    elif req is not None:
        req_str = json.dumps(req, ensure_ascii=False)[:1500]

    region = rec.get("awsRegion") or "us-east-1"
    return {
        "event_id": rec.get("eventID") or uid,
        "timestamp": normalize_iso_timestamp(rec.get("eventTime")),
        "host": f"aws-{region}",
        "severity": "MEDIUM",
        "payload": {
            "source_type": "AwsCloudTrail",
            "data": {
                "aws_region": region,
                "event_source": rec.get("eventSource", "unknown.amazonaws.com"),
                "event_name": rec.get("eventName", "Unknown"),
                "source_ip_address": rec.get("sourceIPAddress") or "AWS Internal",
                "user_type": utype,
                "user_identity_arn": arn,
                "error_code": rec.get("errorCode"),
                "request_parameters_summary": req_str,
            },
        },
    }


def iter_json_objects(text: str):
    decoder = json.JSONDecoder()
    pos = 0
    n = len(text)
    while pos < n:
        while pos < n and text[pos].isspace():
            pos += 1
        if pos >= n:
            break
        try:
            obj, end = decoder.raw_decode(text, pos)
            yield obj
            pos = end
        except json.JSONDecodeError:
            next_nl = text.find("\n", pos)
            if next_nl == -1:
                break
            pos = next_nl + 1


def parse_json_or_cloudtrail_file(file_path: Path, tech_id: str) -> list[dict]:
    text = file_path.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return []
    out: list[dict] = []
    idx = 0

    for obj in iter_json_objects(text):
        if isinstance(obj, dict) and isinstance(obj.get("Records"), list):
            for rec in obj["Records"]:
                if isinstance(rec, dict):
                    evt = convert_ct_record(rec, f"splunk-{tech_id}-{file_path.stem}-{idx:05d}")
                    idx += 1
                    if evt:
                        out.append(evt)
        elif isinstance(obj, list):
            for rec in obj:
                if isinstance(rec, dict):
                    evt = convert_ct_record(rec, f"splunk-{tech_id}-{file_path.stem}-{idx:05d}")
                    idx += 1
                    if evt:
                        out.append(evt)
        elif isinstance(obj, dict):
            evt = convert_ct_record(obj, f"splunk-{tech_id}-{file_path.stem}-{idx:05d}")
            idx += 1
            if evt:
                out.append(evt)
    return out


def main() -> None:
    by_tech = load_attack_techniques_by_tech()

    print("[2/3] Đang tải chọn lọc các tệp log thật (<12 MB/tệp) qua HTTPS CDN GitHub...")
    downloaded: list[tuple[str, Path]] = []
    for tech, keywords in TARGET_TECHNIQUES.items():
        candidates = sorted(
            by_tech.get(tech, []),
            key=lambda p: score_blob_for_technique(p, keywords),
            reverse=True,
        )
        picked = 0
        for rel in candidates:
            if picked >= MAX_FILES_PER_TECHNIQUE:
                break
            saved = download_blob(rel)
            if saved is not None:
                downloaded.append((tech, saved))
                picked += 1
                kb = saved.stat().st_size / 1024.0
                print(f"  + [{tech}] {rel} ({kb:.1f} KB)")

    print("[3/3] Đang chuẩn hóa Windows Event XML & CloudTrail JSON sang OCSF...")
    all_ocsf: list[dict] = []
    all_wazuh: list[dict] = []
    tech_counts: Counter = Counter()
    skipped_sysmon_eids: Counter = Counter()

    for tech, fpath in downloaded:
        sample_head = fpath.read_bytes()[:1024]
        if b"<Event" in sample_head:
            ocsf_evts, wz_evts = parse_windows_xml_file(fpath, tech, skipped_sysmon_eids)
            all_ocsf.extend(ocsf_evts)
            all_wazuh.extend(wz_evts)
            tech_counts[tech] += len(ocsf_evts)
        else:
            ct_evts = parse_json_or_cloudtrail_file(fpath, tech)
            all_ocsf.extend(ct_evts)
            tech_counts[tech] += len(ct_evts)

    OCSF_OUT.parent.mkdir(parents=True, exist_ok=True)
    with OCSF_OUT.open("w", encoding="utf-8") as f:
        for evt in all_ocsf:
            f.write(json.dumps(evt, ensure_ascii=False) + "\n")

    with WAZUH_OUT.open("w", encoding="utf-8") as f:
        for evt in all_wazuh:
            f.write(json.dumps(evt, ensure_ascii=False) + "\n")

    print("\n=== HOÀN TẤT CHUẨN HÓA DỮ LIỆU THẬT SPLUNK ATTACK_DATA ===")
    print(f"Tổng sự kiện OCSF xuất ra:   {len(all_ocsf)} -> {OCSF_OUT}")
    print(f"Tổng sự kiện Wazuh replay:   {len(all_wazuh)} -> {WAZUH_OUT}")
    print("Phân bổ theo MITRE Technique:")
    for tech in TARGET_TECHNIQUES:
        print(f"  - {tech}: {tech_counts[tech]} OCSF events")
    if skipped_sysmon_eids:
        top_skipped = ", ".join(f"EID {k}: {v}" for k, v in skipped_sysmon_eids.most_common(5))
        print(f"Ghi chú các Sysmon Event ID khác ngoài Process/Network (tham khảo giới hạn schema): {top_skipped}")


if __name__ == "__main__":
    main()
