# Threat model: Eldreda v3.0 SOC Sidecar & Enterprise Lab
<!-- threat-model-format: 1 -->

## System
Eldreda v3.0 is a single-binary Pure Rust SOC triage and TSRO SOAR sidecar (`eldreda/`) paired with Wazuh SIEM/XDR, Nginx Edge WAF, a local Ollama SLM (`qwen2.5:3b` + Hybrid RAG), SQLite WAL hot audit storage, and Apache Parquet/Amazon Athena cold lakehouse archival. SOC operators run it as an HTTP ingest/control daemon (`eldreda serve 8002`) and CLI batch/streaming tool inside Docker Compose stacks (`compose.case01.yaml`, `compose.purple.yaml`) or on a local host. Deployment posture is treated as an enterprise internal SOC service behind a trusted network perimeter (assumed), while also supporting a single-host Docker Purple Team range. Non-shipping components are `archive/python_v2/`, captured telemetry datasets under `data/`, documentation under `docs/`, and lab replay/decoy containers.

## Principals
- P1 External attacker: remote actor sending HTTP traffic to Edge WAF (`edge_waf`), SSH/Telnet commands to `cowrie_honeypot`, or generating malicious Windows/Suricata/CloudTrail telemetry. Controls: HTTP URLs, headers (`User-Agent`, `X-Forwarded-For`), request payloads, command lines, CloudTrail `requestParameters`, and crafted prompt-injection strings embedded in logs. Trusted for: nothing.
- P2 Co-located network/compromised sensor actor (assumed): the `redteam` container on the internal `dmz_net` (`198.51.100.99`, reaches only `edge_waf` and `cowrie_honeypot`), a compromised `edge_waf`/`cowrie_honeypot` container (also on the routable `ingress_net`), or a compromised log-shipper host that can reach `eldreda_core:8002`. Controls: raw HTTP requests to `/api/v1/*`, gzipped ingest bodies, YAML policy reload bodies, and HITL override payloads. Trusted for: nothing; requests without a valid bearer token are rejected (401).
- P3 Authorized sensors, each with its own bearer token: `waf_shipper` and `cowrie_shipper` (`scripts/purple_shipper.py`, `ELDREDA_TOKEN_WAF_SHIPPER` / `ELDREDA_TOKEN_COWRIE_SHIPPER`) and `wazuh_bridge` (`configs/wazuh/custom-eldreda.py`, `ELDREDA_TOKEN_WAZUH`). Controls: alert JSON payloads, `Content-Encoding: gzip` bodies, and mapped `src_ip`/`host` fields. Trusted for: `POST /api/v1/ingest` with its own payload types only (WAF events, Cowrie events, or relayed SIEM events); not for admin endpoints. Response trust follows token identity: only `cowrie_shipper` is a zero-FP source, and only `waf_shipper`/`cowrie_shipper` may trigger AUTO_EXECUTE. A compromised `waf_shipper`/`cowrie_shipper` token can still auto-block non-protected IPs for the TTL (accepted: these sensors sit on the enforcement point).
- P4 SOC Analyst (L2/L3): human operator reviewing alerts, submitting HITL overrides/rollbacks (`POST /api/v1/hitl/override`), inspecting `/api/v1/soar/blocklist` and `/api/v1/stats`, and running offline CLI ingestion/export commands. Controls: HITL verdict overrides, analyst notes, rollback IPs, and local CLI arguments. Trusted for: overriding verdicts and rolling back SOAR blocks, not for modifying container host OS or bypassing audit integrity.
- P5 SOC Administrator / Detection Engineer: operator managing `configs/*.yml`, Sigma rules (`data/knowledge/sigma_rules/`), Wazuh rules, Docker Compose files, and policy hot-reloads (`POST /api/v1/policies/reload`). Controls: policy YAML, Sigma YAML, deployment configuration, and environment variables (`ELDREDA_HOST`). Trusted for: full configuration and policy lifecycle.

## Assets
- A1 SOAR containment integrity & service availability: preventing unauthorized IP blocking (Self-DoS against internal/protected CIDRs, loopback, or legitimate users) and unauthorized unblocking of active attackers.
- A2 Policy & detection integrity: preventing unauthenticated or malformed `tier0_policies.yml` / `pirs.yml` / `response_authority.yml` / Sigma rule changes that blind detection or disable TSRO guardrails.
- A3 Audit & HITL verdict integrity: preserving tamper-evident SQLite WAL (`audit_verdicts`) and Cold Parquet/Athena forensic records, including `analyst_override` trails.
- A4 Telemetry & PII confidentiality: preventing sensitive data (emails, Bearer tokens, password hashes, payment card numbers — Decree 13/2023/ND-CP & OWASP LLM06) from leaking into logs, AI prompts, unauthenticated endpoints, or exports.
- A5 Eldreda daemon & host resource availability: protecting CPU, memory, and disk against decompression bombs, unbounded queues/maps, regex DoS, or disk exhaustion.

## Wanted
- W1 Unauthenticated or unauthorized state modification on control endpoints (policy hot-reload, HITL override/rollback, arbitrary alert injection triggering SOAR blocks). Where: S1, S2, S6. Why: lets P2 blind detection, trigger false blocks, or erase/reverse containment (assumed).
- W2 TSRO Bounded Authority bypass, Self-DoS, or Nginx configuration injection in SOAR blocklist generation and reload. Where: S2. Why: violates A1 by blocking protected assets or corrupting Edge WAF config (assumed).
- W3 Indirect Prompt Injection (`OWASP LLM01`) or PII leakage (`OWASP LLM06`) in the Tier 0 -> Hybrid RAG -> Ollama Tier 1 pipeline. Where: S3. Why: lets P1 suppress true-positive alerts or leak sensitive fields to/from the SLM (assumed).
- W4 Resource exhaustion / denial of service via single unauthenticated or attacker-triggered input (gzip bomb, unbounded JSON/YAML body, unbounded `DashMap`/queue growth, or `.tar`/`.json.gz` archive bomb). Where: S1, S4. Why: stops SOC ingestion and containment under low attacker effort (assumed).
- W5 Injection, path traversal, or audit record corruption in SQLite storage, Parquet archival, Athena DDL generation, or Wazuh/Python integration bridges (including SSRF via `hook_url` / `OllamaClient.base_url`). Where: S3, S4, S5. Why: compromises A3 or enables lateral requests from SOC infrastructure (assumed).
- W6 Container privilege escalation, insecure cross-container volume/network isolation, or reachable vulnerable dependencies in `eldreda/Cargo.lock`. Where: S6. Why: allows lateral movement from lab/sensor containers (`redteam`, `edge_waf`) to `eldreda_core` (assumed).

## Not wanted
- N1 Defects inside the archived Python v2.0 prototype (`archive/python_v2/**`).
  Reason: does not ship; kept strictly for historical benchmark comparison. Source: `README.md`, `STATUS.md`.
- N2 Raw telemetry payloads or synthetic attack logs inside `data/cases/**`, `data/real_datasets/**`, and `data/purple_logs/**`.
  Reason: does not ship; static investigation datasets and captured honeypot/WAF logs, not executable code. Source: `data/README.md`, `.gitignore`.
- N3 Intentional application vulnerabilities inside third-party decoy/target containers (`juice_shop`, `cowrie_honeypot`) and local case replay scripts (`configs/wazuh/replay_case01.py`, `configs/wazuh/replay_case02.py`, `scripts/replay_case02.ps1`).
  Reason: intentional lab targets and offline replay fixtures; only the trust boundary from their outputs/network into Eldreda is in scope. Source: `compose.purple.yaml`, `README.md`.
- N4 `:latest` image tags on decoy containers (`juice_shop`, `cowrie_honeypot`) when bound strictly to `127.0.0.1` for single-host lab exercises. (Grafana uses `GRAFANA_ADMIN_PASSWORD` from `.env`; default `admin/admin` is no longer accepted.)
  Reason: accepted risk for local training lab (`compose.purple.yaml`), not for production deployment (assumed). Source: `compose.purple.yaml`.
- N5 Live AWS IAM, S3 bucket, or Amazon Athena policies outside this repository.
  Reason: handled elsewhere; external cloud configuration is not visible in source and must be reported as `needs_validation` only if decisive for a source-grounded finding. Source: `README.md`.

## Validation
- V1 Every finding must name the principal (`P1`–`P5`), concrete entry point (`file:line`), crossed trust boundary, affected asset (`A1`–`A5`), and observable security impact.
- V2 DoS / resource-exhaustion findings must show how untrusted input (`P1`–`P2`) triggers unbounded memory, CPU, or disk consumption without requiring `P5` administrator privilege.
- V3 Offline verification tests for Eldreda Rust code run via `cargo test --manifest-path eldreda/Cargo.toml --offline --lib` (six-phase sandboxed validation only; unit/diff reviews execute nothing).

## Surfaces

### S1 Eldreda HTTP Ingest & Control API
- paths: `eldreda/src/ingest/api.rs`, `eldreda/src/ingest/dedup.rs`, `eldreda/src/ingest/correlator.rs`, `eldreda/src/ingest/queue.rs`, `eldreda/src/ingest/mod.rs`, `eldreda/src/domain/**`, `eldreda/src/main.rs`, `eldreda/src/lib.rs`
- reached by: P2, P3, P4, P5 (and P1 indirectly via forwarded telemetry fields). `/health` and `/metrics` are unauthenticated; every `/api/v1/*` route requires a bearer token.
- input: HTTP requests on `GET /health`, `/metrics`, `/api/v1/stats`, `/api/v1/soar/blocklist` and `POST /api/v1/ingest` (JSON or gzipped JSON), `/api/v1/policies/reload` (YAML body), `/api/v1/hitl/override` (JSON body)
- invariants:
  - I1 Policy hot-reload validates YAML syntax, rejects wildcard CIDRs (`prefix_len == 0`) and `max_failed_logons_threshold == 0`, and keeps the last known good policy on failure. Enforced: `eldreda/src/detection/policy.rs` `CompiledTier0Policy::compile_and_validate`, `PolicyStore::reload_from_yaml`.
  - I2 `eldreda serve` binds to `127.0.0.1` by default unless `ELDREDA_HOST` is explicitly set. Enforced: `eldreda/src/main.rs` `main`.
  - I3 HITL override accepts only the 4 canonical verdict strings (`TRUE_POSITIVE`, `FALSE_POSITIVE`, `BENIGN_PROBE`, `SUSPICIOUS`). Enforced: `eldreda/src/storage/sqlite.rs` `SqliteAuditStore::apply_analyst_override`.
  - I18 `/api/v1/ingest` accepts only sensor tokens (admin cannot ingest); each sensor may send only its payload types, otherwise the whole batch is rejected (403). Admin routes accept only `ELDREDA_ADMIN_TOKEN`. All tokens are ≥ 32 characters, pairwise distinct, compared in constant time; `serve` refuses to start otherwise. Enforced: `eldreda/src/ingest/auth.rs` `ApiAuth::new`, `SensorRole::allows`, `require_sensor_token`, `require_admin_token`; `eldreda/src/ingest/api.rs` `ingest_handler`.
  - I19 Ingest requires `application/json`, reload requires `application/yaml` (415 otherwise); bodies are limited to 2 MiB, gzip output to 16 MiB, batches to 5,000 events; queue, dedup and correlator memory are capped. Enforced: `eldreda/src/ingest/api.rs` `build_router`, `decode_ingest_body`; `queue.rs`, `dedup.rs`, `correlator.rs`.
- sinks: `GzDecoder::read_to_end`, `serde_json::from_slice`, `PolicyStore::reload_from_yaml`, `SoarBlocklist::block_ip` / `unblock_ip`, `SqliteAuditStore::apply_analyst_override`, `DashMap` / `PriorityAlertQueue` memory state.

### S2 SOAR Active Containment, TSRO Authority & Edge WAF
- paths: `eldreda/src/detection/soar.rs`, `eldreda/src/detection/authority.rs`, `eldreda/src/detection/policy.rs`, `eldreda/src/detection/pir.rs`, `eldreda/src/detection/sigma.rs`, `eldreda/src/detection/ioc_decay.rs`, `eldreda/src/detection/mod.rs`, `configs/*.yml`, `configs/nginx-waf/**`
- reached by: P1 (via WAF/Cowrie `src_ip`, URIs, headers), P2, P4, P5
- input: normalized event `src_ip`, `host`, HTTP URI/User-Agent, Sigma YAML rules, policy YAML files (`tier0_policies.yml`, `pirs.yml`, `response_authority.yml`)
- invariants:
  - I4 TSRO authority policy enforces `0 < default_auto_ttl_secs <= max_auto_ttl_secs <= 86400` and downgrades loopback, unspecified, and `protected_cidrs` targets to `PrepareHitl`. Enforced: `eldreda/src/detection/authority.rs` `CompiledResponseAuthorityPolicy::compile_and_validate`, `CompiledResponseAuthorityPolicy::decide`.
  - I5 SOAR blocklist parses and normalizes `IpAddr`, rejects loopback/unspecified/`authorized_scanners` IPs, and requires `ttl_secs > 0` before writing `waf_blocklist.conf`. Enforced: `eldreda/src/detection/soar.rs` `SoarBlocklist::block_ip`, `SoarBlocklist::unblock_ip`.
  - I6 Authorized scanner Tier 0 suppression requires simultaneous CIDR and User-Agent match. Enforced: `eldreda/src/detection/policy.rs` `CompiledTier0Policy::is_authorized_scanner`.
  - I7 PIR config compilation rejects empty `pir_id` and catch-all rules (both `target_hosts` and `target_ttps` empty). Enforced: `eldreda/src/detection/pir.rs` `CompiledPirConfig::compile_and_validate`.
  - I8 Edge WAF reloads `waf_blocklist.conf` only when `nginx -t` succeeds. Enforced: `compose.purple.yaml` `services.edge_waf.command`.
  - I20 Zero-FP source and AUTO_EXECUTE permission come from the authenticated sensor, not from the payload type: Cowrie events relayed by `wazuh_bridge` are not zero-FP, and any AUTO_EXECUTE decision for a relayed event is capped at PREPARE_HITL. Blocks use the server clock (`Utc::now()`), never `event.timestamp`. Enforced: `eldreda/src/ingest/api.rs` `ingest_handler`; `SensorRole::is_zero_fp_honeypot`, `SensorRole::may_auto_execute`.
  - I24 IPv4-mapped IPv6 targets (`::ffff:a.b.c.d`) are converted to IPv4 before the loopback, unspecified, `protected_cidrs` and authorized-scanner checks, and are stored and written to Nginx in IPv4 form. Enforced: `eldreda/src/detection/soar.rs` `canonical_ip` / `parse_canonical_ip`, used by `SoarBlocklist` and `CompiledResponseAuthorityPolicy::decide`.
  - I21 Every block, unblock and blocklist sync runs under one write lock. HITL rollback succeeds only if the IP is currently blocked by the named `event_id` (409/404 otherwise); it writes the WAF file first, then the audit override, restores the file and keeps the block if the audit write fails, and removes the in-memory block only after both succeed. `waf_blocklist.conf` is written to a temp file and renamed. Enforced: `eldreda/src/detection/soar.rs` `SoarBlocklist::rollback_block`, `write_conf`; `eldreda/src/ingest/api.rs` `hitl_override_handler`.
- sinks: filesystem write to `data/waf_blocklist.conf` (`SoarBlocklist::sync_nginx_file` / `write_conf`), Nginx config include & reload (`configs/nginx-waf/default.conf`), regex compilation (`RegexSet::new`).

### S3 AI Triage Pipeline & Guardrails
- paths: `eldreda/src/ai/**`, `eldreda/src/detection/harness.rs`
- reached by: currently only offline CLI commands and tests: `TwoTierTriageEngine::triage()` is not wired into `eldreda serve`, so P1/P3 cannot reach the LLM today. Treat I9–I11 as design invariants for when it is wired in.
- input: `NormalizedSecurityEvent` fields, Hybrid RAG knowledge documents (`data/knowledge/`), Ollama HTTP JSON responses, `OllamaClient.base_url`
- invariants:
  - I9 Events triggering prompt-injection signals bypass Tier 0 fast-close (`tier0_fast_filter` returns `None`) and deterministic post-processing overrides non-malicious SLM verdicts to `TruePositive`/`Critical`. Enforced: `eldreda/src/ai/triage.rs` `TwoTierTriageEngine::tier0_fast_filter`, `TwoTierTriageEngine::finalize_tier1_verdict`.
  - I10 Untrusted telemetry strips configured LLM control tokens, truncates length, and wraps content in `<untrusted_telemetry>` delimiters before prompt assembly. Enforced: `eldreda/src/detection/harness.rs` `InputSanitizer::sanitize`, `InputSanitizer::wrap_untrusted`.
  - I11 Ollama requests enforce JSON Schema (`TriageVerdict`), and `finalize_tier1_verdict` masks configured PII patterns in `summary` and `key_evidence`. Enforced: `eldreda/src/ai/ollama.rs` `OllamaClient::build_chat_payload`, `eldreda/src/detection/harness.rs` `PIIMasker::mask`, `eldreda/src/ai/triage.rs` `TwoTierTriageEngine::finalize_tier1_verdict`.
- sinks: LLM prompt assembly (`build_tier1_prompt`), outbound HTTP POST via `reqwest::Client` (`OllamaClient`), stored `TriageVerdict` records.

### S4 SIEM Bridges, Log Shippers & CloudTrail Archive Streaming
- paths: `eldreda/src/ingest/real_cloudtrail.rs`, `configs/wazuh/**`, `configs/fluent-bit/**`, `scripts/*.py`, `scripts/*.ps1`
- reached by: P1 (via raw WAF/Cowrie/CloudTrail logs), P3, P4, P5
- input: Wazuh alert JSON files and `hook_url` CLI arg, tailed Nginx/Cowrie JSON logs, CloudTrail `.tar`/`.json.gz` archives, CLI script arguments
- invariants:
  - I12 CloudTrail ingestion truncates long `requestParameters` strings before retaining summaries. Enforced: `eldreda/src/ingest/real_cloudtrail.rs` `safe_truncate`.
  - I13 Wazuh bootstrap assigns restrictive permissions (`750` on integration scripts, `640` on rules/logs) owned by `root:wazuh`. Enforced: `configs/wazuh/bootstrap_case01.sh` `install_configs`.
- sinks: `urllib.request.urlopen` (`custom-eldreda.py`, `purple_shipper.py`), gzip/tar streaming (`GzDecoder`), shell bootstrap (`bootstrap_case01.sh`), Wazuh XML rules.

### S5 Hot/Cold Storage & Athena Lakehouse
- paths: `eldreda/src/storage/**`
- reached by: P3, P4, P5 (and P1 indirectly via stored event fields)
- input: `NormalizedSecurityEvent`, `TriageVerdict`, `HitlOverrideRequest`, CLI `out_dir`/`s3_bucket`/`database`/`table`/`prefix` parameters
- invariants:
  - I14 SQLite audit inserts and analyst overrides execute parameterized SQL (`rusqlite::params!`). Enforced: `eldreda/src/storage/sqlite.rs` `SqliteAuditStore::record_verdict`, `SqliteAuditStore::apply_analyst_override`.
  - I15 Cold archival writes typed Arrow RecordBatches to Zstd-compressed Parquet files. Enforced: `eldreda/src/storage/parquet.rs` `ColdParquetArchiver::write_batch_zstd_parquet`.
- sinks: SQLite database writes (`data/audit_hitl.db`), filesystem writes (`ColdParquetArchiver`), Athena SQL DDL string formatting (`generate_athena_ddl`, `generate_cloudtrail_raw_athena_ddl`), Prometheus text rendering (`metrics.rs`).

### S6 Container Deployment, Docker Networks & Supply Chain
- paths: `eldreda/Dockerfile`, `eldreda/Cargo.toml`, `compose.purple.yaml`, `compose.case01.yaml`, `configs/prometheus/**`, `configs/grafana/**`
- reached by: P2, P4, P5
- input: container environment variables, mounted volumes (`./configs`, `./data`), Docker network traffic (purple lab: `dmz_net` 198.51.100.0/24 internal, `app_net` 172.28.1.0/24 internal, `ingress_net` 172.28.3.0/24, `soc_net` 172.28.2.0/24; Case 01: `eldreda_case01_net` 172.29.0.0/24), tokens and Grafana password from `.env`, locked Rust dependencies (`eldreda/Cargo.lock`)
- invariants:
  - I16 Docker host port mappings bind exclusively to `127.0.0.1`, and `juice_shop` is not directly exposed to the host. Enforced: `compose.purple.yaml`, `compose.case01.yaml`.
  - I17 Configuration volumes mount read-only (`:ro`) across containers, and `edge_waf` mounts `./data` read-only (`:ro`). Enforced: `compose.purple.yaml`, `compose.case01.yaml`.
  - I22 The attacker container sits only on the internal `dmz_net`, so it cannot route to `app_net`, `ingress_net` or `soc_net` (on Docker Desktop, non-internal bridge networks were found to be routable to each other through the host gateway). Enforced: `compose.purple.yaml`.
  - I23 The Eldreda image runs as UID 10001 (not root) and is built with `cargo build --locked`; the build context excludes `target/`. Enforced: `eldreda/Dockerfile`, `eldreda/.dockerignore`.
- sinks: container process execution (`eldreda`, `wazuh_manager`, `edge_waf`), shared volume `./data`, Docker bridge routing, crate build/runtime dependencies.

## Global invariants
- G1 Eldreda Rust core contains zero `unsafe` blocks; memory safety relies on safe Rust plus audited C bindings (`rusqlite` bundled SQLite). Enforced: `eldreda/src/**`.
- G2 Detection and containment policies compile and validate before atomic `ArcSwap` activation so invalid policy updates cannot leave partial state active. Enforced: `eldreda/src/detection/policy.rs` `PolicyStore::reload_from_yaml`, `eldreda/src/detection/pir.rs` `CompiledPirConfig::compile_and_validate`, `eldreda/src/detection/authority.rs` `CompiledResponseAuthorityPolicy::compile_and_validate`.
