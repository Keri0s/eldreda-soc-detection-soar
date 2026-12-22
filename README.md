# Eldreda — SOC Investigation Lab & Rust Triage/SOAR Sidecar for Wazuh

[![CI](https://github.com/Keri0s/eldreda-soc-detection-soar/actions/workflows/ci.yml/badge.svg)](https://github.com/Keri0s/eldreda-soc-detection-soar/actions/workflows/ci.yml)
[![Sigma Rules](https://img.shields.io/badge/Sigma%20rules-13-blue)](data/knowledge/sigma_rules)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v20.1-red)](eldreda/src/detection/attack_ids.rs)

A home SOC lab built around **Wazuh SIEM**. I investigate multi-stage attacks in Windows, web and AWS CloudTrail logs, write detection rules (Wazuh XML and Sigma), and tune them against benign noise and public attack datasets. **Eldreda** is a small Rust service I wrote that sits next to Wazuh: it deduplicates alerts, scores priority by asset and technique, and runs guarded, time-limited WAF blocks that an analyst can roll back.

## What this project shows

* **Investigation:** 3 end-to-end incident reports with UTC timelines, MITRE ATT&CK mapping, the queries used, and the reasoning for ruling out benign activity (scanners, admin scripts, failed logons).
* **Detection engineering:** 8 custom Wazuh rules and 13 Sigma rules, tuned on real public data: endpoint recall **7 → 31 hits** on `splunk/attack_data`, cloud noise **41,605 → 465 matches** on 1.94M `flaws.cloud` CloudTrail events.
* **Cloud threat hunting:** CloudTrail stored as Parquet on S3 and queried with Amazon Athena, including an IMDSv1 SSRF hunt (651 external IPs using one EC2 instance role).
* **Engineering hygiene:** CI on every push (rustfmt, clippy, 99 Rust tests, 29 Python tests, Sigma validation), rules mapped to ATT&CK v20.1.

## Investigations

| Case | Attack chain | Data | Report |
| :--- | :--- | :--- | :--- |
| 01 | Web RCE (`T1190`) → LSASS dump via `comsvcs.dll` (`T1003.001`) → Regsvr32 "Squiblydoo" persistence (`T1218.010`) → lateral movement to a payment DB (`T1021.002`) | Lab-generated logs with injected benign noise | [case_01](docs/investigations/case_01_web_to_lsass_chain.md) |
| 02 | Off-hours admin account abuse → Defender tampering (`T1685`) → `ntdsutil` NTDS dump (`T1003.003`) → event log clearing (`T1685.005`), plus a live honeypot block and analyst rollback | Lab-generated logs + live Docker lab (Cowrie, Nginx WAF) | [case_02](docs/investigations/case_02_lateral_movement_tsro.md) |
| 03 | AWS: CI key abuse → `AdministratorAccess` → CloudTrail `StopLogging` → public S3 exposure → GPU cryptomining (`T1496`) | Lab-generated CloudTrail (1,812 events), hunted in a real AWS account with S3 + Athena | [case_03](docs/investigations/case_03_aws_cloudtrail_athena_hunt.md) |
| 04 | Rule validation on real data: evasion variants (renamed binaries, `createdump.exe`, ETW tampering via `reg.exe`) and 3.5 years of internet-facing CloudTrail | **Real public datasets:** `splunk/attack_data`, `flaws.cloud` (1,939,207 events) | [validation report](docs/reports/real_world_validation_benchmark.md) |

Case reports are written in Vietnamese. ATT&CK IDs in the reports follow the version used at the time; each report has a note mapping them to v20.1.

## How it fits together

1. Wazuh collects and decodes logs and fires custom rules (`configs/wazuh/local_rules.xml`).
2. A Wazuh integration (`configs/wazuh/custom-eldreda.py`) forwards alerts, including their ATT&CK IDs, to Eldreda's `/api/v1/ingest`. Every sensor (WAF shipper, honeypot shipper, Wazuh bridge) has its own token and may only send its own event types; stats, blocklist, overrides and policy reload need a separate admin token.
3. Eldreda deduplicates, re-evaluates the event with Sigma, and normalizes revoked ATT&CK IDs (Wazuh 4.9.2 still uses pre-v20 IDs).
4. Priority rules in YAML (`configs/pirs.yml`) raise priority for crown-jewel hosts and high-impact techniques.
5. Response rules (`configs/response_authority.yml`) decide between *recommend*, *wait for analyst approval* and *auto-block with a TTL* (15 min default, 1 h max). Internal ranges are never auto-blocked. Trust comes from the sensor identity, not from what the event claims to be: only events sent by the honeypot shipper count as zero false positive, and events relayed through Wazuh can at most wait for analyst approval. ATT&CK tags sent by a sensor cannot unlock auto-blocking either.
6. Every auto-block is written to the SQLite audit table. An analyst can mark it as a false positive (`POST /api/v1/hitl/override`), which removes the block from the Nginx WAF. The rollback must name the event that caused the block and is recorded in the audit row.
7. Verdicts are archived as Parquet (Zstd) for S3/Athena.

Architecture details: [closed-loop overview](docs/architecture/eldreda_v3_closed_loop_overview.md) · [purple-team lab](docs/architecture/stage2_purple_team_architecture.md) · [AWS lakehouse](docs/architecture/stage3_aws_cloud_architecture.md) · [threat model](docs/security/threat-model.md)

## Measurements

| What | Result | How it was measured |
| :--- | :--- | :--- |
| Endpoint rule tuning | 7 → 31 hits, no hits on benign Windows processes in the same datasets | `splunk/attack_data`, before/after rewriting image-name checks as command-line behavior |
| Cloud noise reduction | 41,605 → 465 matches | `flaws.cloud`, filtering failed calls and read-only Root activity while keeping failed CloudTrail tampering visible |
| Streaming ingest | 42k–47k events/s end to end | 1.94M real events, `.tar` → `.json.gz` → Sigma + priority → Parquet, on a laptop |
| Athena hunting | Case 03: 6/6 critical alerts, 406 ms; flaws.cloud SSRF hunt: < 1 s, 55 MB scanned | Real AWS account, Parquet partitioned by date |
| In-memory fast path | ~1.9M events/s (P50 0.40 µs) | Synthetic 50,000-event alert storm, 99.97% duplicates, so this mainly measures deduplication |
| Local LLM triage (prototype) | 2.9 GB VRAM on a 4 GB RTX 3050; 100/100 correct | Small hand-built set of 100 alerts (81 resolved by rules before the LLM). Not evidence of real-world accuracy |

## Known limitations

* Cases 01–03 use lab-generated logs, not production telemetry. Case 04 is the real-data check.
* API tokens are static shared secrets from `.env` (no rotation, no mTLS).
* The local-LLM triage code (`eldreda/src/ai/`) is not wired into the live pipeline yet; live verdicts are rule-based.
* Still open from the security review: the Nginx container can read all of `./data` and write to the Cowrie log directory (fix: mount only `data/waf/` and a separate Nginx log folder).
* The WAF and honeypot containers also sit on a routable ingress network (needed to publish ports to the host), so a compromised Nginx or Cowrie could reach the SOC network; the API tokens are the remaining control there. On Docker Desktop, only `internal: true` networks were actually isolated from each other.
* `T1569.002` (service execution, e.g. PsExec) is covered by Wazuh rule `100604` only; there is no Sigma rule for it yet.
* CI checks the Rust code and Sigma syntax. Wazuh rules are not tested in CI.
* Single-node lab; no high availability or multi-tenant setup.

## Quick start

Requires Rust (stable). Docker Desktop is needed only for the Wazuh and purple-team stacks. Copy `.env.example` to `.env` and fill in the admin token, one token per sensor and the Grafana password first; the server and both Compose stacks refuse to start without them. The Eldreda container runs as UID 10001: if `data/audit_hitl.db` was created by an older root image, hand it over once with `docker run --rm -v ./data:/d alpine chown 10001:10001 /d/audit_hitl.db* /d/waf_blocklist.conf` (the server refuses to start on a read-only audit database).

```powershell
# Tests (99 Rust, 29 Python)
cargo test --manifest-path eldreda/Cargo.toml
python -m pytest tests/python     # needs: pip install pytest

# Replay Case 03 CloudTrail -> Sigma + priority -> Parquet + Athena DDL
cargo run --release --manifest-path eldreda/Cargo.toml -- export-cloud-lakehouse

# Real datasets (downloaded to data/real_datasets/, not committed)
python scripts/fetch_splunk_attack_data.py
cargo run --release --manifest-path eldreda/Cargo.toml -- evaluate-ocsf

./scripts/fetch_flaws_cloudtrail.ps1      # ~240 MB, MD5-verified
cargo run --release --manifest-path eldreda/Cargo.toml -- ingest-cloudtrail-archive

# HTTP sidecar on 127.0.0.1:8002 (reads ELDREDA_ADMIN_TOKEN and ELDREDA_TOKEN_* from the environment)
cargo run --release --manifest-path eldreda/Cargo.toml -- serve 8002

# Wazuh manager + Eldreda (Case 01) / purple-team lab (Juice Shop, WAF, Cowrie, Grafana).
# The purple lab uses 4 networks. The attacker container sits on an internal network and only reaches the WAF and honeypot (verified 2026-12-17).
docker compose -f compose.case01.yaml up -d
docker compose -f compose.purple.yaml up -d
```

## Repository layout

```text
eldreda/          Rust sidecar (Axum API, Sigma engine, priority & response rules, Parquet/SQLite storage)
configs/          Wazuh rules and integration, priority/response YAML, Nginx WAF, Prometheus, Grafana
data/knowledge/   Sigma rules, playbooks, MITRE data (see data/README.md for runtime data)
scripts/          Log shippers, case replays, dataset downloaders, ATT&CK ID table generator
docs/             Case reports, architecture, reports, threat model (index: docs/00_INDEX.md)
archive/          Earlier Python prototype (read-only)
```

Full documentation index: [docs/00_INDEX.md](docs/00_INDEX.md)
