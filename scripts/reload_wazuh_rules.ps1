# Helper script cho Chặng 2 (Detection Engineering): Kiểm tra cú pháp local_rules.xml, nạp lại Wazuh và phát lại tập log Case 01.
$ErrorActionPreference = "Stop"

Write-Host "[1/4] Đang cập nhật local_rules.xml vào eldreda_wazuh_manager..." -ForegroundColor Cyan
docker exec eldreda_wazuh_manager /bin/bash -c "tr -d '\r' < /wazuh-staging/local_rules.xml > /var/ossec/etc/rules/local_rules.xml && chown root:wazuh /var/ossec/etc/rules/local_rules.xml && chmod 640 /var/ossec/etc/rules/local_rules.xml"

Write-Host "[2/4] Đang kiểm tra cú pháp XML Ruleset bằng wazuh-analysisd -t..." -ForegroundColor Cyan
docker exec eldreda_wazuh_manager /var/ossec/bin/wazuh-analysisd -t

Write-Host "[3/4] Đang khởi động lại Wazuh Manager & xóa cảnh báo cũ để kiểm chứng sạch..." -ForegroundColor Cyan
docker exec eldreda_wazuh_manager /bin/bash -c ": > /var/ossec/logs/alerts/alerts.json && : > /var/ossec/logs/case01_live.json && /var/ossec/bin/wazuh-control restart"
Start-Sleep -Seconds 5

Write-Host "[4/4] Đang phát lại 1.458 sự kiện enterprise_telemetry.jsonl qua Wazuh -> Eldreda Sidecar..." -ForegroundColor Cyan
docker exec eldreda_wazuh_manager /var/ossec/framework/python/bin/python3 /wazuh-staging/replay_case01.py

Write-Host "Hoàn tất! Cảnh báo mới đã được đồng bộ ra data/cases/case01/wazuh_alerts.jsonl" -ForegroundColor Green
