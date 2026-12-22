# Checklist chạy lại lab sau đợt vá bảo mật (2026-12-17)

> **Cập nhật 2026-12-18:** `ELDREDA_INGEST_TOKEN` dùng chung đã được thay bằng token riêng cho từng sensor (`ELDREDA_TOKEN_WAF_SHIPPER`, `ELDREDA_TOKEN_COWRIE_SHIPPER`, `ELDREDA_TOKEN_WAZUH`), xem `.env.example`. Các lệnh dưới đây ghi lại đúng lần chạy ngày 2026-12-17; khi chạy lại, dùng một token sensor thay cho `$sensor`.

Đợt vá này thêm xác thực API bằng token, tách mạng Docker của purple-team lab và đổi IP. Mạng: `dmz_net` (internal: redteam, WAF, Cowrie), `app_net` (internal: WAF, Juice Shop), `ingress_net` (WAF, Cowrie, chỉ để publish cổng ra host), `soc_net` (Eldreda, shipper, Prometheus, Grafana). Code đã qua 90/90 test và `docker compose config`, nhưng **chưa chạy trên Docker thật**. Checklist này kiểm tra những gì test tự động không kiểm được. Ghi kết quả vào cột cuối mỗi bảng.

Chạy tất cả lệnh trong PowerShell tại `D:\Projects\Log_Analyst`. Khoảng 45–60 phút.

> **Không dán token thật vào chat, issue hay ảnh chụp màn hình.** File `.env` đã nằm trong `.gitignore`.

---

## 0. Chuẩn bị (5 phút)

1. Đang có container của bản Python v2 cũ chạy (`log_analyst_api_server`, `log_analyst_ollama`, `log_analyst_fluent_bit`, `log_analyst_cti_server`). Chúng không tranh cổng với lab mới, nhưng Ollama chiếm RAM/GPU. Nếu máy chậm, dừng chúng:
   ```powershell
   docker stop log_analyst_api_server log_analyst_cti_server log_analyst_fluent_bit log_analyst_ollama
   ```
2. Tạo file `.env` với 2 token ngẫu nhiên và mật khẩu Grafana:
   ```powershell
   function New-Token { $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { $_.ToString('x2') }) }
   $grafana = Read-Host "Mật khẩu Grafana mới"
   @(
     "ELDREDA_INGEST_TOKEN=$(New-Token)"
     "ELDREDA_ADMIN_TOKEN=$(New-Token)"
     "GRAFANA_ADMIN_PASSWORD=$grafana"
   ) | Set-Content .env -Encoding ascii
   git check-ignore .env   # phải in ra ".env"
   ```
3. Nạp token vào phiên PowerShell để dùng ở các bước sau:
   ```powershell
   Get-Content .env | ForEach-Object { $k, $v = $_ -split '=', 2; Set-Item "Env:$k" $v }
   $admin  = @{ Authorization = "Bearer $env:ELDREDA_ADMIN_TOKEN" }
   $sensor = @{ Authorization = "Bearer $env:ELDREDA_INGEST_TOKEN" }
   ```
4. Kiểm tra không còn mạng cũ `eldreda_purple_net` (lúc viết checklist thì không có):
   ```powershell
   docker network ls | Select-String purple
   ```
   Nếu còn: `docker compose -f compose.purple.yaml down --remove-orphans`, rồi `docker network rm <tên mạng>`.

## 1. Khởi động purple-team lab (10 phút)

```powershell
docker compose -f compose.purple.yaml up -d --build
docker compose -f compose.purple.yaml ps
docker logs eldreda_rust_core --tail 5
docker logs eldreda_purple_shipper --tail 5
```

| # | Kiểm tra | Kết quả mong đợi | Kết quả |
|---|---|---|---|
| 1.1 | `compose ps` | 8 container `running` | ✅ 2026-12-17 |
| 1.2 | Log `eldreda_rust_core` | Có dòng `đang lắng nghe tại http://0.0.0.0:8002`, không có lỗi thiếu token | ✅ |
| 1.3 | Log `eldreda_purple_shipper` | Có dòng `Watching ... -> http://eldreda_core:8002/...`, không có `Missing ELDREDA_INGEST_TOKEN` | ✅ |

## 2. Xác thực API (5 phút)

```powershell
Invoke-RestMethod http://127.0.0.1:8002/health
try { Invoke-RestMethod http://127.0.0.1:8002/api/v1/stats } catch { $_.Exception.Response.StatusCode.value__ }
try { Invoke-RestMethod http://127.0.0.1:8002/api/v1/stats -Headers $sensor } catch { $_.Exception.Response.StatusCode.value__ }
Invoke-RestMethod http://127.0.0.1:8002/api/v1/stats -Headers $admin
```

| # | Kiểm tra | Kết quả mong đợi | Kết quả |
|---|---|---|---|
| 2.1 | `/health` không token | `status: ok` | ✅ 200 |
| 2.2 | `/api/v1/stats` không token | `401` | ✅ |
| 2.3 | `/api/v1/stats` với token sensor | `401` | ✅ |
| 2.4 | `/api/v1/stats` với token admin | JSON có `queue_dropped` | ✅ |

## 3. Cô lập mạng (5 phút)

```powershell
docker exec redteam curl -s -m 3 -o /dev/null -w "%{http_code}`n" http://198.51.100.20/        # WAF
docker exec redteam curl -s -m 3 -o /dev/null -w "%{http_code}`n" http://172.28.1.10:3000/     # Juice Shop trực tiếp
docker exec redteam curl -s -m 3 -o /dev/null -w "%{http_code}`n" http://172.28.2.40:8002/health  # Eldreda
docker exec redteam curl -s -m 3 -o /dev/null -w "%{http_code}`n" http://172.28.2.70:3000/     # Grafana
docker exec redteam curl -s -m 3 -o /dev/null -w "%{http_code}`n" http://172.28.2.60:9090/-/healthy  # Prometheus
docker exec redteam curl -s -m 3 -o /dev/null -w "%{http_code}`n" http://example.com/            # Internet
```

| # | Kiểm tra | Kết quả mong đợi | Kết quả |
|---|---|---|---|
| 3.1 | redteam → WAF | `200` | ✅ |
| 3.2 | redteam → Juice Shop trực tiếp | `000` (timeout, không tới được) | ✅ |
| 3.3 | redteam → Eldreda | `000` | ✅ (lần 1 ❌ 200, xem ghi chú dưới) |
| 3.4 | redteam → Grafana | `000` | ✅ (lần 1 ❌ 302) |
| 3.5 | redteam → Prometheus | `000` | ✅ |
| 3.6 | redteam → Internet | `000` | ✅ |

> **Lần chạy đầu (2026-12-17):** khi `dmz_net` chưa phải `internal`, redteam đi qua gateway `198.51.100.1` của host tới `soc_net` (Eldreda `/health` 200, Grafana 302, Prometheus 200; API vẫn trả 401 khi không có token). Docker Desktop 29.9.2 không chặn route giữa các bridge network thường. Đã sửa: `dmz_net` là `internal: true`, WAF và Cowrie publish cổng qua `ingress_net` riêng, redteam cài công cụ lúc build (`configs/redteam/Dockerfile`).

## 4. Vòng khép kín: phát hiện → chặn → rollback (10 phút)

**4a. SQLi qua WAF:** 1 hit Sigma, nên phải ra `PREPARE_HITL` (không chặn).
```powershell
docker exec redteam curl -s -o /dev/null -w "%{http_code}`n" "http://198.51.100.20/rest/products/search?q=union+select+1"
Start-Sleep 3; docker logs eldreda_purple_shipper --tail 3
(Invoke-RestMethod http://127.0.0.1:8002/api/v1/soar/blocklist -Headers $admin).active_count
```

**4b. Chạm honeypot:** Cowrie là nguồn zero-FP, nên phải `AUTO_EXECUTE` và chặn `198.51.100.99`.
```powershell
docker exec redteam sshpass -p wrongpass ssh -o StrictHostKeyChecking=no -p 2222 root@198.51.100.30 exit
Start-Sleep 5
$bl = Invoke-RestMethod http://127.0.0.1:8002/api/v1/soar/blocklist -Headers $admin; $bl.blocked_ips
Get-Content data\waf_blocklist.conf
docker exec redteam curl -s -o /dev/null -w "%{http_code}`n" http://198.51.100.20/
```

**4c. Rollback HITL:** phải dùng đúng `source_event_id` của lệnh chặn.
```powershell
$ev = ($bl.blocked_ips | Where-Object ip -eq '198.51.100.99').source_event_id
$body = @{ event_id = $ev; new_verdict = 'FALSE_POSITIVE'; note = 'Lab rerun 2026-12-17'; rollback_ip = '198.51.100.99' } | ConvertTo-Json
# Sai event_id -> phải bị từ chối
try { Invoke-RestMethod -Method Post http://127.0.0.1:8002/api/v1/hitl/override -Headers $admin -ContentType 'application/json' -Body ($body -replace [regex]::Escape($ev), 'evt-fake') } catch { $_.Exception.Response.StatusCode.value__ }
# Đúng event_id -> gỡ chặn
Invoke-RestMethod -Method Post http://127.0.0.1:8002/api/v1/hitl/override -Headers $admin -ContentType 'application/json' -Body $body
Start-Sleep 3; docker exec redteam curl -s -o /dev/null -w "%{http_code}`n" http://198.51.100.20/
```

| # | Kiểm tra | Kết quả mong đợi | Kết quả |
|---|---|---|---|
| 4.1 | Shipper sau SQLi | `sigma_hits=1`, `active_count` = 0 | ✅ (dùng URI chưa gửi trong 60 s, nếu không event bị dedup) |
| 4.2 | Sau SSH vào Cowrie | `blocked_ips` có `198.51.100.99` kèm `source_event_id`; file có `deny 198.51.100.99;` | ✅ TTL 900 s |
| 4.3 | redteam → WAF sau khi bị chặn | `403` (WAF reload trong khoảng 2 giây) | ✅ |
| 4.4 | Override sai `event_id` | `409` | ✅ |
| 4.5 | Override đúng `event_id` | `rollback.still_blocked_after_rollback: false` | ✅ `rows_updated=1` |
| 4.6 | redteam → WAF sau rollback | `200` | ✅ file về `0 active blocks` |

## 5. Hai giả định chưa kiểm chứng (10 phút)

**5a. IP nguồn khi truy cập từ host.** `protected_cidrs` giả định kết nối từ host qua cổng publish (`127.0.0.1:2222`, `127.0.0.1:8088`) đi vào container với IP gateway của `ingress_net` (`172.28.3.1`, nằm trong `172.16.0.0/12`). Nếu sai, bạn có thể tự khóa mình khỏi lab.
```powershell
ssh -o StrictHostKeyChecking=no -p 2222 root@127.0.0.1    # gõ mật khẩu bất kỳ, rồi 'exit'
Start-Sleep 5
Get-Content data\purple_logs\cowrie\cowrie.json -Tail 3 | ConvertFrom-Json | Select-Object eventid, src_ip
(Invoke-RestMethod http://127.0.0.1:8002/api/v1/soar/blocklist -Headers $admin).blocked_ips
(Invoke-WebRequest http://127.0.0.1:8088/ -UseBasicParsing).StatusCode
```

| # | Kiểm tra | Kết quả mong đợi | Kết quả |
|---|---|---|---|
| 5.1 | `src_ip` trong `cowrie.json` | `172.28.3.1` (ghi lại IP thực tế) | ✅ `172.28.3.1` |
| 5.2 | Blocklist sau SSH từ host | Không có IP của host | ✅ login từ host vào audit dạng `sigma_pir_queue`, TSRO trả `PREPARE_HITL` (Protected CIDR) |
| 5.3 | Host → `127.0.0.1:8088` | `200` | ✅ |

Nếu 5.1 ra IP khác (ví dụ `172.x` hoặc `192.168.65.x`) mà vẫn nằm trong RFC 1918, `protected_cidrs` đã che được. Nếu là IP ngoài các dải đó, thêm IP này vào `configs/response_authority.yml`. Sau đó gỡ chặn bằng bước 4c, hoặc `docker compose -f compose.purple.yaml restart eldreda_core` và chờ 30 giây.

**5b. TTL hết hạn thì file tự sạch:** chặn lại như bước 4b, rồi chờ 15 phút và 30 giây (TTL 900 giây + chu kỳ ghi file 30 giây).
```powershell
Get-Content data\waf_blocklist.conf     # phải còn "0 active blocks"
```

| # | Kiểm tra | Kết quả mong đợi | Kết quả |
|---|---|---|---|
| 5.4 | File sau ~16 phút | `# Eldreda SOAR Active Blocklist — 0 active blocks` | ✅ block lúc 17:32:29Z, không override, file sạch lúc 17:50Z |

## 6. Giám sát (5 phút)

| # | Kiểm tra | Kết quả mong đợi | Kết quả |
|---|---|---|---|
| 6.1 | http://127.0.0.1:9090/targets | Job `eldreda-v3-rust` (`eldreda_core:8002`) ở trạng thái **UP** | ✅ |
| 6.2 | http://127.0.0.1:3000 | `admin` + mật khẩu mới đăng nhập được, `admin/admin` thì không | ✅ 200 / 401 (qua API) |
| 6.3 | Dashboard Eldreda trong Grafana | Có số liệu từ các bước 4 | ✅ metric có dữ liệu (ingested 27, sigma 13, queue_pending 0); giao diện chưa xem bằng mắt |

## 7. Stack Wazuh Case 01 (10 phút)

Hai stack cùng dùng cổng `127.0.0.1:8002`, nên phải tắt purple trước.
```powershell
docker compose -f compose.purple.yaml down
docker compose -f compose.case01.yaml up -d --build --force-recreate
Start-Sleep 90
docker exec eldreda_wazuh_manager sh -c "sed -n '/<name>custom-eldreda/,/<\/integration>/p' /var/ossec/etc/ossec.conf | sed 's#<api_key>.*</api_key>#<api_key>(đã có)</api_key>#'"
docker exec eldreda_wazuh_manager sh -c "grep -i eldreda /var/ossec/logs/ossec.log | tail -5; tail -5 /var/ossec/logs/integrations.log 2>/dev/null"
Invoke-RestMethod http://127.0.0.1:8002/api/v1/stats -Headers $admin
docker stats --no-stream eldreda_case01_sidecar
```

| # | Kiểm tra | Kết quả mong đợi | Kết quả |
|---|---|---|---|
| 7.1 | Khối integration trong `ossec.conf` | Có `hook_url` và `<api_key>(đã có)</api_key>` | ✅ |
| 7.2 | Log Wazuh | Không có `custom-eldreda: failed to forward alert` (đặc biệt `401`) | ✅ 0 lỗi; `integratord: Enabling integration for: 'custom-eldreda'` |
| 7.3 | `stats` của Eldreda | `total_received` > 0 sau khi bootstrap phát lại log Case 01 | ✅ 5 = đúng 5 alert level ≥ 7 mà bridge chuyển được (100506, 100601, 100602, 2×100603); 47 alert rule 19007 không có `log_source` nên bridge bỏ qua |
| 7.4 | RAM sidecar | Dưới giới hạn 96 MiB, container không bị restart | ✅ 5.4 MiB, restarts=0, OOMKilled=false |

> **Kết quả lần chạy 2026-12-17:** tất cả mục đạt sau một lần sửa (cô lập mạng, mục 3). Ghi chú phụ: log `wazuh_manager` có lỗi Filebeat không kết nối được `wazuh.indexer`; đây là hành vi có sẵn của stack tinh gọn (không chạy Wazuh Indexer), không liên quan tới đợt vá.

## 8. Khi xong

- Điền cột "Kết quả" và commit file này (`docs: record lab rerun results`).
- Ghi các lỗi hoặc giả định sai vào mục Known limitations trong `README.md`.
- Tắt lab: `docker compose -f compose.case01.yaml down`.

### Khi có lỗi, xem ở đâu

| Triệu chứng | Nơi cần xem |
|---|---|
| Eldreda thoát ngay khi khởi động | `docker logs eldreda_rust_core`: thiếu token, token ngắn hơn 32 ký tự, hoặc 2 token trùng nhau |
| Shipper báo `HTTP Error 401` | `ELDREDA_INGEST_TOKEN` trong `.env` khác với token container đang dùng: `docker compose ... up -d --force-recreate` |
| Shipper báo `HTTP Error 415` | Shipper đang dùng bản cũ: kiểm tra `scripts/purple_shipper.py` có header `Authorization` |
| redteam vẫn vào được Juice Shop / Eldreda | Kiểm tra `dmz_net` có `internal: true` và redteam chỉ gắn 1 mạng: `docker inspect redteam --format '{{json .NetworkSettings.Networks}}'` |
| Wazuh không gửi được alert | `configs/wazuh/bootstrap_case01.sh` (bước chèn `api_key`) và `/var/ossec/logs/ossec.log` |
