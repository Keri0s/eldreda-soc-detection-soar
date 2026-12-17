#!/bin/bash
set -e

# Token vai trò sensor để bridge custom-eldreda gọi POST /api/v1/ingest (compose truyền từ .env).
: "${ELDREDA_INGEST_TOKEN:?ELDREDA_INGEST_TOKEN must be set (see .env.example)}"
case "$ELDREDA_INGEST_TOKEN" in
    *[!A-Za-z0-9_-]*) echo "ELDREDA_INGEST_TOKEN may only contain [A-Za-z0-9_-]" >&2; exit 1 ;;
esac

install_configs() {
    tr -d '\r' < /wazuh-staging/enterprise_baseline_rules.xml > /var/ossec/etc/rules/enterprise_baseline_rules.xml
    tr -d '\r' < /wazuh-staging/local_rules.xml > /var/ossec/etc/rules/local_rules.xml
    chown root:wazuh /var/ossec/etc/rules/enterprise_baseline_rules.xml /var/ossec/etc/rules/local_rules.xml
    chmod 640 /var/ossec/etc/rules/enterprise_baseline_rules.xml /var/ossec/etc/rules/local_rules.xml

    tr -d '\r' < /wazuh-staging/custom-eldreda > /var/ossec/integrations/custom-eldreda
    tr -d '\r' < /wazuh-staging/custom-eldreda.py > /var/ossec/integrations/custom-eldreda.py
    chown root:wazuh /var/ossec/integrations/custom-eldreda /var/ossec/integrations/custom-eldreda.py
    chmod 750 /var/ossec/integrations/custom-eldreda /var/ossec/integrations/custom-eldreda.py

    : > /var/ossec/logs/case01_live.json
    chown root:wazuh /var/ossec/logs/case01_live.json
    chmod 640 /var/ossec/logs/case01_live.json

    if ! grep -q "case01_live.json" /var/ossec/etc/ossec.conf; then
        cat << 'EOF' >> /var/ossec/etc/ossec.conf

<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/ossec/logs/case01_live.json</location>
  </localfile>
  <integration>
    <name>custom-eldreda</name>
    <hook_url>http://172.29.0.40:8002/api/v1/ingest</hook_url>
    <api_key>__ELDREDA_INGEST_TOKEN__</api_key>
    <level>7</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
EOF
    fi

    # Chỉ sửa trong khối integration custom-eldreda; idempotent khi container khởi động lại.
    local block='/<name>custom-eldreda<\/name>/,/<\/integration>/'
    if ! sed -n "${block}p" /var/ossec/etc/ossec.conf | grep -q "<api_key>"; then
        sed -i "${block} s#\(<hook_url>[^<]*</hook_url>\)#\1\n    <api_key>__ELDREDA_INGEST_TOKEN__</api_key>#" /var/ossec/etc/ossec.conf
    fi
    sed -i "${block} s#<api_key>[^<]*</api_key>#<api_key>${ELDREDA_INGEST_TOKEN}</api_key>#" /var/ossec/etc/ossec.conf
}

wait_for_daemons() {
    while true; do
        STATUS_OUT="$(/var/ossec/bin/wazuh-control status 2>/dev/null || true)"
        if echo "$STATUS_OUT" | grep -q "wazuh-analysisd is running" && echo "$STATUS_OUT" | grep -q "wazuh-logcollector is running"; then
            break
        fi
        sleep 2
    done
}

replay_events_batched() {
    WAZUH_PY="/var/ossec/framework/python/bin/python3"
    if [ ! -x "$WAZUH_PY" ]; then
        WAZUH_PY="python3"
    fi
    "$WAZUH_PY" - << 'PYEOF'
import time
with open("/case01_data/enterprise_telemetry.jsonl", "r", encoding="utf-8") as src:
    lines = src.readlines()
batch_size = 250
with open("/var/ossec/logs/case01_live.json", "a", encoding="utf-8") as dst:
    for i in range(0, len(lines), batch_size):
        dst.writelines(lines[i:i + batch_size])
        dst.flush()
        time.sleep(0.2)
print(f"[CASE-01] Replayed {len(lines)} events into Wazuh Manager!")
PYEOF
}

replay_after_ready() {
    wait_for_daemons
    install_configs
    /var/ossec/bin/wazuh-control restart
    wait_for_daemons
    sleep 2
    : > /var/ossec/logs/case01_live.json
    replay_events_batched

    while true; do
        if [ -f /var/ossec/logs/alerts/alerts.json ]; then
            cp -f /var/ossec/logs/alerts/alerts.json /case01_data/wazuh_alerts.jsonl 2>/dev/null || true
        fi
        sleep 2
    done
}

replay_after_ready &
exec /init
