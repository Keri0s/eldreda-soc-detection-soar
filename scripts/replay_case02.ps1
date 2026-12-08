# Helper script cho Case 02: Nạp rules + Webhook bridge mới vào Wazuh Manager, kiểm tra XML và phát lại 1.584 sự kiện Case 02.
$ErrorActionPreference = "Stop"

Write-Host "[1/4] Đang đồng bộ rules và custom-eldreda bridge vào eldreda_wazuh_manager..." -ForegroundColor Cyan
docker exec eldreda_wazuh_manager /bin/bash -c "
tr -d '\r' < /wazuh-staging/enterprise_baseline_rules.xml > /var/ossec/etc/rules/enterprise_baseline_rules.xml &&
tr -d '\r' < /wazuh-staging/local_rules.xml > /var/ossec/etc/rules/local_rules.xml &&
chown root:wazuh /var/ossec/etc/rules/enterprise_baseline_rules.xml /var/ossec/etc/rules/local_rules.xml &&
chmod 640 /var/ossec/etc/rules/enterprise_baseline_rules.xml /var/ossec/etc/rules/local_rules.xml &&
tr -d '\r' < /wazuh-staging/custom-eldreda.py > /var/ossec/integrations/custom-eldreda.py &&
chown root:wazuh /var/ossec/integrations/custom-eldreda.py &&
chmod 750 /var/ossec/integrations/custom-eldreda.py
"

Write-Host "[2/4] Đang kiểm tra cú pháp XML Ruleset bằng wazuh-analysisd -t..." -ForegroundColor Cyan
docker exec eldreda_wazuh_manager /var/ossec/bin/wazuh-analysisd -t

Write-Host "[3/4] Đang khởi động lại Wazuh Manager & xóa cảnh báo cũ để kiểm chứng sạch..." -ForegroundColor Cyan
docker exec eldreda_wazuh_manager /bin/bash -c ": > /var/ossec/logs/alerts/alerts.json && : > /var/ossec/logs/case01_live.json && /var/ossec/bin/wazuh-control restart"
Start-Sleep -Seconds 5

Write-Host "[4/4] Đang phát lại 1.584 sự kiện Case 02 qua Wazuh -> Eldreda Sidecar..." -ForegroundColor Cyan
docker exec eldreda_wazuh_manager /var/ossec/framework/python/bin/python3 /wazuh-staging/replay_case02.py

Write-Host "Hoàn tất! Cảnh báo Case 02 đã được đồng bộ ra data/cases/case02/wazuh_alerts.jsonl" -ForegroundColor Green
