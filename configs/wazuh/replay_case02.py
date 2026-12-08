#!/usr/bin/env python3
"""Replay Case 02 enterprise telemetry into Wazuh live file in safe batches."""

import shutil
import time


def main() -> None:
    src_path = "/case02_data/enterprise_telemetry.jsonl"
    dst_path = "/var/ossec/logs/case01_live.json"
    alerts_src = "/var/ossec/logs/alerts/alerts.json"
    alerts_dst = "/case02_data/wazuh_alerts.jsonl"

    with open(src_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    batch_size = 250
    with open(dst_path, "a", encoding="utf-8") as dst:
        for i in range(0, len(lines), batch_size):
            dst.writelines(lines[i : i + batch_size])
            dst.flush()
            time.sleep(0.2)

    print(f"Replayed {len(lines)} Case 02 events into {dst_path}. Waiting for alerts flush...")
    time.sleep(3)
    shutil.copyfile(alerts_src, alerts_dst)
    print(f"Copied alerts to {alerts_dst}.")


if __name__ == "__main__":
    main()
