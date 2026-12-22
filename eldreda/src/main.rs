use chrono::{DateTime, Duration, NaiveDate, Utc};
use eldreda::ai::hybrid_rag::HybridRagEngine;
use eldreda::ai::ollama::OllamaClient;
use eldreda::ai::triage::TwoTierTriageEngine;
use eldreda::detection::attack_ids::merge_techniques;
use eldreda::detection::authority::ResponseAuthorityStore;
use eldreda::detection::harness::PIIMasker;
use eldreda::detection::pir::PirStore;
use eldreda::detection::policy::PolicyStore;
use eldreda::detection::sigma::MultiSourceSigmaEngine;
use eldreda::detection::soar::SoarBlocklist;
use eldreda::domain::{
    NormalizedSecurityEvent, Severity, SuricataAlert, SysmonProcessCreate, TelemetryPayload,
    WindowsSecurityEvent,
};
use eldreda::ingest::api::{build_router, AppState};
use eldreda::ingest::auth::ApiAuth;
use eldreda::ingest::correlator::CrossSourceCorrelator;
use eldreda::ingest::dedup::Deduplicator;
use eldreda::ingest::queue::{Priority, PriorityAlertQueue};
use eldreda::ingest::real_cloudtrail::stream_cloudtrail_from_path;
use eldreda::ingest::worker::run_background_worker;
use eldreda::storage::athena::{
    generate_athena_ddl, generate_cloudtrail_raw_athena_ddl, s3_partition_key,
};
use eldreda::storage::metrics::EldredaMetrics;
use eldreda::storage::parquet::{CloudTrailRawRecord, ColdParquetArchiver};
use eldreda::storage::sqlite::{AuditRecord, SqliteAuditStore};
use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

fn resolve_repo_path(rel: &str) -> PathBuf {
    let direct = Path::new(rel);
    if direct.exists() {
        return direct.to_path_buf();
    }
    Path::new("..").join(rel)
}

fn resolve_output_path(rel: &str) -> PathBuf {
    let p = Path::new(rel);
    if p.is_absolute() || Path::new("configs").exists() {
        p.to_path_buf()
    } else {
        Path::new("..").join(p)
    }
}

fn load_app_state() -> Result<Arc<AppState>, String> {
    let policy_path = resolve_repo_path("configs/tier0_policies.yml");
    let pir_path = resolve_repo_path("configs/pirs.yml");
    let authority_path = resolve_repo_path("configs/response_authority.yml");
    let sigma_dir = resolve_repo_path("data/knowledge/sigma_rules");
    let api_auth = ApiAuth::from_env()?;
    println!("Sensor được bật: {}", api_auth.enabled_sensors().join(", "));

    Ok(Arc::new(AppState {
        policy_store: PolicyStore::from_file(&policy_path)?,
        pir_store: PirStore::from_file(&pir_path)?,
        authority_store: ResponseAuthorityStore::from_file(&authority_path)?,
        sigma_engine: MultiSourceSigmaEngine::from_dir(&sigma_dir)?,
        deduplicator: Deduplicator::new(60),
        queue: PriorityAlertQueue::new(),
        correlator: CrossSourceCorrelator::new(300),
        metrics: EldredaMetrics::new(),
        // File runtime có thể chưa tồn tại lần chạy đầu: dùng resolve_output_path để luôn nằm trong ./data.
        soar_blocklist: SoarBlocklist::new(Some(resolve_output_path("data/waf_blocklist.conf"))),
        audit_store: SqliteAuditStore::open(resolve_output_path("data/audit_hitl.db"))?,
        api_auth,
    }))
}

fn run_smoke_demo() {
    println!("=== Eldreda v3.0 — Multi-Source Pure Rust SOC Engine ===");
    println!("Lệnh khả dụng:");
    println!("  cargo run --release -- bench 10000   # Đo tốc độ EPS & Latency (us) toàn chuỗi Pure Rust");
    println!("  cargo run --release -- serve 8002    # Khởi động HTTP Ingest Server (/health, /metrics, /api/v1/ingest)");
    println!("  cargo run -- export-cloud-lakehouse <INPUT_JSONL> <OUT_DIR> <S3_BUCKET>  # Nén Parquet Zstd chuẩn Hive + sinh Athena DDL");
    println!("  cargo run --release -- evaluate-ocsf <INPUT_OCSF_JSONL>                  # Đo Recall/FP bộ luật Sigma trên dữ liệu OCSF thật");
    println!("  cargo run --release -- ingest-cloudtrail-archive <TAR_PATH> <OUT_DIR> <S3_BUCKET>  # Streaming .tar/.json.gz triệu dòng -> Parquet Zstd");

    let sample_json = r#"{
        "event_id": "evt-sqli-1001",
        "timestamp": "2026-11-27T14:05:00Z",
        "host": "10.0.1.15",
        "severity": "CRITICAL",
        "payload": {
            "source_type": "SuricataNetwork",
            "data": {
                "flow_id": 1001,
                "src_ip": "198.51.100.45",
                "src_port": 49210,
                "dest_ip": "10.0.1.15",
                "dest_port": 80,
                "proto": "TCP",
                "signature_id": 2100498,
                "signature": "GPL SQL Injection Attempt",
                "http_status": 200,
                "payload_printable": "UNION SELECT username, password FROM users"
            }
        }
    }"#;

    let event: NormalizedSecurityEvent =
        serde_json::from_str(sample_json).expect("Lỗi parse sự kiện OCSF");
    if let TelemetryPayload::SuricataNetwork(alert) = &event.payload {
        println!(
            "[OCSF SMOKE] Host={} | {}:{} -> {}:{} | SID={}",
            event.host,
            alert.src_ip,
            alert.src_port.unwrap_or(0),
            alert.dest_ip,
            alert.dest_port.unwrap_or(0),
            alert.signature_id
        );
    }
}

fn percentile_us(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    let clamped = idx.saturating_sub(1).min(sorted.len() - 1);
    (sorted[clamped] * 100.0).round() / 100.0
}

fn run_benchmark(total_events: usize) -> Result<(), String> {
    let policy_path = resolve_repo_path("configs/tier0_policies.yml");
    let sigma_dir = resolve_repo_path("data/knowledge/sigma_rules");
    let knowledge_dir = resolve_repo_path("data/knowledge");

    let policy_store = PolicyStore::from_file(&policy_path)?;
    let policy = policy_store.current();
    let sigma = MultiSourceSigmaEngine::from_dir(&sigma_dir)?;
    let rag = HybridRagEngine::from_dir(&knowledge_dir)?;
    let engine = TwoTierTriageEngine::new(rag, OllamaClient::default());
    let dedup = Deduplicator::new(60);
    let correlator = CrossSourceCorrelator::new(300);
    let sqlite_store = SqliteAuditStore::open_in_memory()?;

    let base_ts = Utc::now();
    let mut events = Vec::with_capacity(total_events);
    for i in 0..total_events {
        let ts = base_ts + Duration::milliseconds((i % 2000) as i64);
        let evt = match i % 5 {
            0 => NormalizedSecurityEvent {
                siem_mitre_ids: Vec::new(),
                event_id: format!("bench-sqli-{i}"),
                timestamp: ts,
                host: format!("WEB-PROD-{:02}", (i % 4) + 1),
                severity: Severity::Critical,
                payload: TelemetryPayload::SuricataNetwork(SuricataAlert {
                    flow_id: 100_000 + i as u64,
                    src_ip: format!("198.51.100.{}", (i % 50) + 1),
                    src_port: Some(40000 + (i % 1000) as u16),
                    dest_ip: "10.0.1.15".to_string(),
                    dest_port: Some(80),
                    proto: "TCP".to_string(),
                    signature_id: 2100498,
                    signature: "GPL SQL Injection Attempt".to_string(),
                    http_status: Some(200),
                    payload_printable: Some("UNION SELECT password FROM users".to_string()),
                    http_url: Some("/search?q=%27%20UNION%20SELECT%20password".to_string()),
                    http_user_agent: Some("sqlmap/1.8".to_string()),
                }),
            },
            1 => NormalizedSecurityEvent {
                siem_mitre_ids: Vec::new(),
                event_id: format!("bench-sysmon-{i}"),
                timestamp: ts,
                host: format!("WEB-PROD-{:02}", (i % 4) + 1),
                severity: Severity::Critical,
                payload: TelemetryPayload::WindowsSysmonProcess(SysmonProcessCreate {
                    host: format!("WEB-PROD-{:02}", (i % 4) + 1),
                    parent_image: r"C:\Windows\System32\inetsrv\w3wp.exe".to_string(),
                    image: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
                    command_line: "powershell.exe -enc SQBuAHYAbwBrAGUA".to_string(),
                    user: r"IIS APPPOOL\DefaultAppPool".to_string(),
                }),
            },
            2 => NormalizedSecurityEvent {
                siem_mitre_ids: Vec::new(),
                event_id: format!("bench-winsec-{i}"),
                timestamp: ts,
                host: "DC-CORP-01".to_string(),
                severity: Severity::High,
                payload: TelemetryPayload::WindowsSecurity(WindowsSecurityEvent {
                    host: "DC-CORP-01".to_string(),
                    event_id: 4625,
                    target_user: "Administrator".to_string(),
                    src_ip: Some("185.220.101.5".to_string()),
                    logon_type: Some(3),
                }),
            },
            _ => NormalizedSecurityEvent {
                siem_mitre_ids: Vec::new(),
                event_id: format!("bench-scan-{i}"),
                timestamp: ts,
                host: "WEB-PROD-01".to_string(),
                severity: Severity::Low,
                payload: TelemetryPayload::SuricataNetwork(SuricataAlert {
                    flow_id: 200_000 + i as u64,
                    src_ip: "192.168.1.50".to_string(),
                    src_port: Some(50000 + (i % 1000) as u16),
                    dest_ip: "10.0.1.15".to_string(),
                    dest_port: Some(80),
                    proto: "TCP".to_string(),
                    signature_id: 2014757,
                    signature: "Authorized Scanner Probe".to_string(),
                    http_status: Some(404),
                    payload_printable: None,
                    http_url: Some("/phpmyadmin/setup.php".to_string()),
                    http_user_agent: Some("Nessus Scanner 10.6".to_string()),
                }),
            },
        };
        events.push(evt);
    }

    let mut latencies_us = Vec::with_capacity(total_events);
    let mut tier0_resolved = 0_usize;
    let mut correlated_hits = 0_usize;
    let mut sigma_hits_total = 0_usize;
    let mut sample_records: Vec<AuditRecord> = Vec::new();

    let t_start = Instant::now();
    for evt in &events {
        let e_start = Instant::now();
        if dedup.check_and_record(evt) {
            latencies_us.push(e_start.elapsed().as_secs_f64() * 1_000_000.0);
            continue;
        }
        let matches = sigma.evaluate(evt, &policy);
        sigma_hits_total += matches.len();
        let incident =
            correlator.ingest_and_correlate(evt.host_key(), evt.timestamp, &evt.event_id, &matches);
        if incident.is_some() {
            correlated_hits += 1;
        }
        if let Some(verdict) = engine.tier0_fast_filter(evt, &policy, &matches, incident.as_ref()) {
            tier0_resolved += 1;
            if sample_records.len() < 200 {
                sqlite_store.record_verdict(evt, &verdict)?;
                sample_records.push(AuditRecord {
                    event_id: evt.event_id.clone(),
                    timestamp: evt.timestamp.to_rfc3339(),
                    host: evt.host.clone(),
                    verdict: format!("{:?}", verdict.verdict),
                    priority: format!("{:?}", verdict.priority),
                    confidence_score: verdict.confidence_score,
                    mitre_technique: verdict.mitre_technique,
                    summary: verdict.summary,
                    tier_resolved: verdict.tier_resolved,
                    pii_masked: verdict.pii_masked,
                    latency_ms: verdict.latency_ms,
                    analyst_override: None,
                    analyst_note: None,
                });
            }
        }
        latencies_us.push(e_start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let total_secs = t_start.elapsed().as_secs_f64().max(1e-6);
    latencies_us.sort_by(|a, b| a.total_cmp(b));

    let eps = (total_events as f64 / total_secs).round();
    let parquet_path = std::env::temp_dir().join("eldreda_bench_sample.parquet");
    let archive_info = if !sample_records.is_empty() {
        ColdParquetArchiver::archive_to_parquet(&sample_records, &parquet_path).ok()
    } else {
        None
    };
    let _ = std::fs::remove_file(&parquet_path);

    println!("=== ELDREDA v3.0 PURE RUST BENCHMARK ===");
    println!("Tong su kien:          {total_events} (Suricata + Sysmon + WinSec 4625)");
    println!("Thoi gian xu ly:       {:.3} ms", total_secs * 1000.0);
    println!("Thong luong (EPS):     {eps} events/sec");
    println!(
        "Dedup Reduction:       {:.2}% ({}/{} bi loai trung)",
        dedup.reduction_rate(),
        dedup.total_deduplicated(),
        dedup.total_received()
    );
    println!("Sigma YAML Hits:       {sigma_hits_total}");
    println!("Correlated P0 Chains:  {correlated_hits}");
    println!("Tier 0 Auto-Resolved:  {tier0_resolved} (0 GPU)");
    println!(
        "Latency Tier 0 (us):   P50={:.2} us | P95={:.2} us | P99={:.2} us",
        percentile_us(&latencies_us, 50.0),
        percentile_us(&latencies_us, 95.0),
        percentile_us(&latencies_us, 99.0)
    );
    if let Some(info) = archive_info {
        println!(
            "Cold Parquet Zstd:     {} rows | {} B -> {} B ({:.2}x)",
            info.rows_archived, info.raw_json_bytes, info.parquet_bytes, info.compression_ratio
        );
    }

    Ok(())
}

struct DayPartitionBucket {
    sample_ts: DateTime<Utc>,
    audits: Vec<AuditRecord>,
    raw_cloudtrail: Vec<CloudTrailRawRecord>,
}

fn run_export_cloud_lakehouse(
    input_rel: &str,
    out_dir_rel: &str,
    s3_bucket: &str,
) -> Result<(), String> {
    let input_path = resolve_repo_path(input_rel);
    let out_root = resolve_output_path(out_dir_rel);
    let policy_path = resolve_repo_path("configs/tier0_policies.yml");
    let pir_path = resolve_repo_path("configs/pirs.yml");
    let sigma_dir = resolve_repo_path("data/knowledge/sigma_rules");

    let policy = PolicyStore::from_file(&policy_path)?.current();
    let pir_config = PirStore::from_file(&pir_path)?.current();
    let sigma = MultiSourceSigmaEngine::from_dir(&sigma_dir)?;

    let file = std::fs::File::open(&input_path)
        .map_err(|e| format!("Không mở được file đầu vào '{}': {e}", input_path.display()))?;
    let reader = std::io::BufReader::new(file);

    let mut partitions: BTreeMap<NaiveDate, DayPartitionBucket> = BTreeMap::new();
    let mut total_events = 0_usize;
    let mut true_positive_count = 0_usize;

    for (line_idx, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|e| format!("Lỗi đọc dòng {}: {e}", line_idx + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let evt: NormalizedSecurityEvent = serde_json::from_str(trimmed)
            .map_err(|e| format!("Lỗi parse OCSF ở dòng {}: {e}", line_idx + 1))?;
        total_events += 1;

        let matches = sigma.evaluate(&evt, &policy);
        let pi_signals = TwoTierTriageEngine::scan_event_prompt_injection(&evt);
        let is_alert = !matches.is_empty() || !pi_signals.is_empty();

        let mitre_refs: Vec<&str> = if !matches.is_empty() {
            matches.iter().map(|m| m.mitre_technique.as_str()).collect()
        } else if !pi_signals.is_empty() {
            vec!["OWASP-LLM01"]
        } else {
            Vec::new()
        };

        let base_priority = if is_alert {
            if matches.iter().any(|m| m.severity == Severity::Critical) || !pi_signals.is_empty() {
                Priority::P0Critical
            } else {
                Priority::P1High
            }
        } else {
            Priority::P2Normal
        };

        let pir_eval = pir_config.evaluate(base_priority, &evt.host, &mitre_refs);

        let cloud_context = match &evt.payload {
            TelemetryPayload::AwsCloudTrail(ct) => format!(
                "{} {} ({}) | actor={} | src={}",
                ct.event_source,
                ct.event_name,
                ct.aws_region,
                ct.user_identity_arn,
                ct.source_ip_address
            ),
            _ => format!("host={}", evt.host),
        };

        let (verdict, priority, confidence_score, mitre_technique, raw_summary, tier_resolved) =
            if is_alert {
                true_positive_count += 1;
                let prio_str = match pir_eval.effective_priority {
                    Priority::P0Critical => "CRITICAL",
                    Priority::P1High => "HIGH",
                    Priority::P2Normal => "MEDIUM",
                };
                let rule_titles: Vec<&str> = if !matches.is_empty() {
                    matches.iter().map(|m| m.title.as_str()).collect()
                } else {
                    vec!["OWASP LLM01 Prompt Injection"]
                };
                let pir_tags = if pir_eval.matched_pirs.is_empty() {
                    "None".to_string()
                } else {
                    pir_eval
                        .matched_pirs
                        .iter()
                        .map(|p| p.pir_id.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                };
                (
                    "TRUE_POSITIVE".to_string(),
                    prio_str.to_string(),
                    0.96,
                    mitre_refs.join(", "),
                    format!(
                        "Sigma={} | PIR={} | {}",
                        rule_titles.join("; "),
                        pir_tags,
                        cloud_context
                    ),
                    "sigma_pir_lakehouse".to_string(),
                )
            } else {
                (
                    "BENIGN_PROBE".to_string(),
                    "LOW".to_string(),
                    0.90,
                    "NONE".to_string(),
                    format!("Cloud baseline telemetry | {cloud_context}"),
                    "tier0_cloud_baseline".to_string(),
                )
            };

        let (masked_summary, pii_cnt) = PIIMasker::mask(&raw_summary);
        let audit = AuditRecord {
            event_id: evt.event_id.clone(),
            timestamp: evt.timestamp.to_rfc3339(),
            host: evt.host.clone(),
            verdict,
            priority,
            confidence_score,
            mitre_technique,
            summary: masked_summary.into_owned(),
            tier_resolved,
            pii_masked: pii_cnt > 0,
            latency_ms: 0.05,
            analyst_override: None,
            analyst_note: None,
        };

        let date_key = evt.timestamp.date_naive();
        let bucket = partitions
            .entry(date_key)
            .or_insert_with(|| DayPartitionBucket {
                sample_ts: evt.timestamp,
                audits: Vec::new(),
                raw_cloudtrail: Vec::new(),
            });
        bucket.audits.push(audit);

        if let TelemetryPayload::AwsCloudTrail(ct) = &evt.payload {
            bucket.raw_cloudtrail.push(CloudTrailRawRecord {
                event_id: evt.event_id.clone(),
                event_time: evt.timestamp.to_rfc3339(),
                aws_region: ct.aws_region.clone(),
                event_source: ct.event_source.clone(),
                event_name: ct.event_name.clone(),
                source_ip_address: ct.source_ip_address.clone(),
                user_type: ct.user_type.clone(),
                user_identity_arn: ct.user_identity_arn.clone(),
                error_code: ct.error_code.clone(),
                request_parameters: ct.request_parameters_summary.clone(),
            });
        }
    }

    if total_events == 0 {
        return Err(format!(
            "File '{}' không có sự kiện nào",
            input_path.display()
        ));
    }

    println!("=== ELDREDA v3.0 — CLOUD PARQUET LAKEHOUSE EXPORT ===");
    println!("Sigma Rules Loaded:    {}", sigma.rule_count());
    println!("Events Processed:      {total_events}");
    println!("Sigma/PI Hits (TP):    {true_positive_count}");

    for (_date, bucket) in partitions {
        let audit_rel = s3_partition_key("parquet-archive", bucket.sample_ts, "case03");
        let audit_out = out_root.join(&audit_rel);
        let audit_stats = ColdParquetArchiver::archive_to_parquet(&bucket.audits, &audit_out)?;
        println!(
            "Audit Parquet Zstd:    {} rows | {} B -> {} B ({:.2}x) | {}",
            audit_stats.rows_archived,
            audit_stats.raw_json_bytes,
            audit_stats.parquet_bytes,
            audit_stats.compression_ratio,
            audit_out.display()
        );

        if !bucket.raw_cloudtrail.is_empty() {
            let ct_rel = format!(
                "raw-cloudtrail/year={}/month={}/day={}/cloudtrail_case03.parquet",
                bucket.sample_ts.format("%Y"),
                bucket.sample_ts.format("%m"),
                bucket.sample_ts.format("%d")
            );
            let ct_out = out_root.join(&ct_rel);
            let ct_stats = ColdParquetArchiver::archive_cloudtrail_to_parquet(
                &bucket.raw_cloudtrail,
                &ct_out,
            )?;
            println!(
                "CloudTrail Parquet:    {} rows | {} B -> {} B ({:.2}x) | {}",
                ct_stats.rows_archived,
                ct_stats.raw_json_bytes,
                ct_stats.parquet_bytes,
                ct_stats.compression_ratio,
                ct_out.display()
            );
        }
    }

    println!("\n--- AMAZON ATHENA DDL (COPY & RUN ONCE IN ATHENA QUERY EDITOR) ---");
    println!("CREATE DATABASE IF NOT EXISTS eldreda_soc;\n");
    println!(
        "{}\n",
        generate_athena_ddl(
            "eldreda_soc",
            "audit_verdicts",
            s3_bucket,
            "parquet-archive"
        )
    );
    println!(
        "{}\n",
        generate_cloudtrail_raw_athena_ddl(
            "eldreda_soc",
            "cloudtrail_raw",
            s3_bucket,
            "raw-cloudtrail"
        )
    );
    println!("MSCK REPAIR TABLE eldreda_soc.audit_verdicts;");
    println!("MSCK REPAIR TABLE eldreda_soc.cloudtrail_raw;");

    Ok(())
}

#[derive(Default)]
struct RuleEvalStats {
    total_hits: usize,
    success_hits: usize,
    error_hits: usize,
    samples: Vec<String>,
}

fn event_brief_snippet(evt: &NormalizedSecurityEvent) -> String {
    let raw = match &evt.payload {
        TelemetryPayload::WindowsSysmonProcess(p) => {
            format!("{} | cmd={}", p.image, p.command_line)
        }
        TelemetryPayload::WindowsSecurity(w) => {
            format!(
                "EID={} | user={} | ip={:?}",
                w.event_id, w.target_user, w.src_ip
            )
        }
        TelemetryPayload::AwsCloudTrail(ct) => format!(
            "{}:{} ({}) | err={:?} | ip={}",
            ct.event_source, ct.event_name, ct.aws_region, ct.error_code, ct.source_ip_address
        ),
        TelemetryPayload::WindowsSysmonNetwork(n) => {
            format!("{} -> {}:{}", n.image, n.dest_ip, n.dest_port)
        }
        _ => format!("host={}", evt.host),
    };
    if raw.len() <= 140 {
        raw
    } else {
        let mut s: String = raw.chars().take(140).collect();
        s.push_str("...");
        s
    }
}

fn run_evaluate_ocsf(input_rel: &str) -> Result<(), String> {
    let input_path = resolve_repo_path(input_rel);
    let policy = PolicyStore::from_file(resolve_repo_path("configs/tier0_policies.yml"))?.current();
    let pir_config = PirStore::from_file(resolve_repo_path("configs/pirs.yml"))?.current();
    let sigma = MultiSourceSigmaEngine::from_dir(resolve_repo_path("data/knowledge/sigma_rules"))?;
    let dedup = Deduplicator::new(60);

    let file = std::fs::File::open(&input_path)
        .map_err(|e| format!("Không mở được file OCSF '{}': {e}", input_path.display()))?;
    let reader = std::io::BufReader::new(file);

    let mut total_events = 0_usize;
    let mut alerted_events = 0_usize;
    let mut p0_elevated = 0_usize;
    let mut rule_stats: BTreeMap<String, RuleEvalStats> = BTreeMap::new();

    let t0 = Instant::now();
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|e| format!("Lỗi đọc dòng {}: {e}", idx + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let evt: NormalizedSecurityEvent = serde_json::from_str(trimmed)
            .map_err(|e| format!("Lỗi parse OCSF dòng {}: {e}", idx + 1))?;
        total_events += 1;
        let _ = dedup.check_and_record(&evt);

        let matches = sigma.evaluate(&evt, &policy);
        if !matches.is_empty() {
            alerted_events += 1;
            let pir_ttps = merge_techniques(
                matches.iter().map(|m| m.mitre_technique.as_str()),
                &evt.siem_mitre_ids,
            );
            let mitre_refs: Vec<&str> = pir_ttps.iter().map(String::as_str).collect();
            let base_prio = if matches.iter().any(|m| m.severity == Severity::Critical) {
                Priority::P0Critical
            } else {
                Priority::P1High
            };
            let pir_eval = pir_config.evaluate(base_prio, &evt.host, &mitre_refs);
            if pir_eval.effective_priority == Priority::P0Critical {
                p0_elevated += 1;
            }

            let is_err = match &evt.payload {
                TelemetryPayload::AwsCloudTrail(ct) => ct.error_code.is_some(),
                _ => false,
            };
            let snippet = event_brief_snippet(&evt);
            for m in matches {
                let key = format!("[{}] {}", m.mitre_technique, m.title);
                let entry = rule_stats.entry(key).or_default();
                entry.total_hits += 1;
                if is_err {
                    entry.error_hits += 1;
                } else {
                    entry.success_hits += 1;
                }
                if entry.samples.len() < 2 {
                    entry
                        .samples
                        .push(format!("{} -> {}", evt.event_id, snippet));
                }
            }
        }
    }
    let elapsed_s = t0.elapsed().as_secs_f64().max(1e-6);
    let eps = (total_events as f64 / elapsed_s).round();

    println!("=== ELDREDA v3.0 — REAL-WORLD OCSF VALIDATION REPORT ===");
    println!("Input File:            {}", input_path.display());
    println!("Sigma Rules Loaded:    {}", sigma.rule_count());
    println!("Total Events Scanned:  {total_events}");
    println!(
        "Processing Speed:      {:.2} ms ({eps} EPS)",
        elapsed_s * 1000.0
    );
    println!(
        "Dedup Storm Reduction: {:.2}% ({}/{} duplicates within 60s)",
        dedup.reduction_rate(),
        dedup.total_deduplicated(),
        dedup.total_received()
    );
    println!("Events Matched Sigma:  {alerted_events} (P0Critical after PIR: {p0_elevated})");
    println!("\n--- CHI TIẾT KHỚP THEO TỪNG LUẬT SIGMA ---");
    if rule_stats.is_empty() {
        println!("  (0 luật nào khớp!)");
    } else {
        for (rule_label, st) in &rule_stats {
            println!(
                "  * {rule_label}: {} hits (success={}, error_code={})",
                st.total_hits, st.success_hits, st.error_hits
            );
            for samp in &st.samples {
                println!("      eg: {samp}");
            }
        }
    }

    Ok(())
}

struct MonthStreamBucket {
    year: String,
    month: String,
    part_seq: usize,
    audits: Vec<AuditRecord>,
    raw_cloudtrail: Vec<CloudTrailRawRecord>,
}

fn flush_month_bucket(
    out_root: &Path,
    bucket: &mut MonthStreamBucket,
    parquet_files_written: &mut usize,
    parquet_bytes_written: &mut usize,
) -> Result<(), String> {
    if bucket.audits.is_empty() && bucket.raw_cloudtrail.is_empty() {
        return Ok(());
    }
    bucket.part_seq += 1;
    let seq = bucket.part_seq;

    if !bucket.audits.is_empty() {
        let audit_out = out_root.join(format!(
            "flaws-verdicts/year={}/month={}/day=01/verdicts_p{seq:03}.parquet",
            bucket.year, bucket.month
        ));
        let st = ColdParquetArchiver::archive_to_parquet(&bucket.audits, &audit_out)?;
        *parquet_files_written += 1;
        *parquet_bytes_written += st.parquet_bytes;
        bucket.audits.clear();
    }

    if !bucket.raw_cloudtrail.is_empty() {
        let ct_out = out_root.join(format!(
            "flaws-raw/year={}/month={}/day=01/cloudtrail_p{seq:03}.parquet",
            bucket.year, bucket.month
        ));
        let st =
            ColdParquetArchiver::archive_cloudtrail_to_parquet(&bucket.raw_cloudtrail, &ct_out)?;
        *parquet_files_written += 1;
        *parquet_bytes_written += st.parquet_bytes;
        bucket.raw_cloudtrail.clear();
    }

    Ok(())
}

fn run_ingest_cloudtrail_archive(
    archive_rel: &str,
    out_dir_rel: &str,
    s3_bucket: &str,
) -> Result<(), String> {
    let archive_path = resolve_repo_path(archive_rel);
    let out_root = resolve_output_path(out_dir_rel);
    if out_root.exists() {
        std::fs::remove_dir_all(&out_root).map_err(|e| {
            format!(
                "Không dọn được thư mục xuất cũ '{}': {e}",
                out_root.display()
            )
        })?;
    }

    let policy = PolicyStore::from_file(resolve_repo_path("configs/tier0_policies.yml"))?.current();
    let pir_config = PirStore::from_file(resolve_repo_path("configs/pirs.yml"))?.current();
    let sigma = MultiSourceSigmaEngine::from_dir(resolve_repo_path("data/knowledge/sigma_rules"))?;
    let dedup = Deduplicator::new(60);

    let mut buckets: BTreeMap<(String, String), MonthStreamBucket> = BTreeMap::new();
    let mut rule_stats: BTreeMap<String, RuleEvalStats> = BTreeMap::new();
    let mut total_alert_events = 0_usize;
    let mut parquet_files_written = 0_usize;
    let mut parquet_bytes_written = 0_usize;
    let mut flush_err: Option<String> = None;

    let t0 = Instant::now();
    let total_streamed = stream_cloudtrail_from_path(&archive_path, |evt, raw_row| {
        if flush_err.is_some() {
            return;
        }
        let is_dup = dedup.check_and_record(&evt);
        let matches = sigma.evaluate(&evt, &policy);
        let pi_signals = TwoTierTriageEngine::scan_event_prompt_injection(&evt);
        let is_alert = !matches.is_empty() || !pi_signals.is_empty();

        let year = evt.timestamp.format("%Y").to_string();
        let month = evt.timestamp.format("%m").to_string();
        let entry = buckets
            .entry((year.clone(), month.clone()))
            .or_insert_with(|| MonthStreamBucket {
                year,
                month,
                part_seq: 0,
                audits: Vec::new(),
                raw_cloudtrail: Vec::new(),
            });

        if is_alert {
            total_alert_events += 1;
            let is_err = raw_row.error_code.is_some();
            let snippet = event_brief_snippet(&evt);
            for m in &matches {
                let key = format!("[{}] {}", m.mitre_technique, m.title);
                let st = rule_stats.entry(key).or_default();
                st.total_hits += 1;
                if is_err {
                    st.error_hits += 1;
                } else {
                    st.success_hits += 1;
                }
                if st.samples.len() < 2 {
                    st.samples.push(format!("{} -> {}", evt.event_id, snippet));
                }
            }

            // Khử bão trùng lặp trước khi ghi vào bảng cảnh báo `flaws_verdicts`
            if !is_dup {
                let mitre_refs: Vec<&str> = if !matches.is_empty() {
                    matches.iter().map(|m| m.mitre_technique.as_str()).collect()
                } else {
                    vec!["OWASP-LLM01"]
                };
                let base_prio = if matches.iter().any(|m| m.severity == Severity::Critical)
                    || !pi_signals.is_empty()
                {
                    Priority::P0Critical
                } else {
                    Priority::P1High
                };
                let pir_eval = pir_config.evaluate(base_prio, &evt.host, &mitre_refs);
                let prio_str = match pir_eval.effective_priority {
                    Priority::P0Critical => "CRITICAL",
                    Priority::P1High => "HIGH",
                    Priority::P2Normal => "MEDIUM",
                };
                let titles: Vec<&str> = if !matches.is_empty() {
                    matches.iter().map(|m| m.title.as_str()).collect()
                } else {
                    vec!["OWASP LLM01 Prompt Injection"]
                };
                let raw_summary = format!(
                    "Sigma={} | {} {} ({}) | actor={} | src={} | err={:?}",
                    titles.join("; "),
                    raw_row.event_source,
                    raw_row.event_name,
                    raw_row.aws_region,
                    raw_row.user_identity_arn,
                    raw_row.source_ip_address,
                    raw_row.error_code
                );
                let (masked_summary, pii_cnt) = PIIMasker::mask(&raw_summary);
                entry.audits.push(AuditRecord {
                    event_id: evt.event_id.clone(),
                    timestamp: raw_row.event_time.clone(),
                    host: evt.host.clone(),
                    verdict: "TRUE_POSITIVE".to_string(),
                    priority: prio_str.to_string(),
                    confidence_score: 0.95,
                    mitre_technique: mitre_refs.join(", "),
                    summary: masked_summary.into_owned(),
                    tier_resolved: "sigma_pir_lakehouse".to_string(),
                    pii_masked: pii_cnt > 0,
                    latency_ms: 0.05,
                    analyst_override: None,
                    analyst_note: None,
                });
            }
        }

        entry.raw_cloudtrail.push(raw_row);

        // Xả định kỳ theo lô 80.000 dòng để giữ đỉnh RAM luôn thấp (< 150 MB) trên máy 16 GB RAM
        if entry.raw_cloudtrail.len() >= 80_000 {
            if let Err(e) = flush_month_bucket(
                &out_root,
                entry,
                &mut parquet_files_written,
                &mut parquet_bytes_written,
            ) {
                flush_err = Some(e);
            }
        }
    })?;

    if let Some(err) = flush_err {
        return Err(err);
    }
    for bucket in buckets.values_mut() {
        flush_month_bucket(
            &out_root,
            bucket,
            &mut parquet_files_written,
            &mut parquet_bytes_written,
        )?;
    }

    let elapsed_s = t0.elapsed().as_secs_f64().max(1e-6);
    let eps = (total_streamed as f64 / elapsed_s).round();
    let parquet_mb = (parquet_bytes_written as f64) / (1024.0 * 1024.0);

    println!("=== ELDREDA v3.0 — REAL CLOUDTRAIL ARCHIVE STREAMING BENCHMARK ===");
    println!("Archive Source:        {}", archive_path.display());
    println!("Sigma Rules Loaded:    {}", sigma.rule_count());
    println!("Total Events Streamed: {total_streamed}");
    println!("Elapsed & Throughput:  {:.2} s ({eps} EPS)", elapsed_s);
    println!(
        "Dedup Storm Reduction: {:.2}% ({}/{} duplicate bursts within 60s)",
        dedup.reduction_rate(),
        dedup.total_deduplicated(),
        dedup.total_received()
    );
    println!("Raw Sigma Matches:     {total_alert_events}");
    println!(
        "Parquet Zstd Output:   {parquet_files_written} files ({parquet_mb:.2} MB total) in {}",
        out_root.display()
    );
    println!("\n--- THỐNG KÊ KHỚP SIGMA (SUCCESS vs. ERROR/ACCESS_DENIED) ---");
    if rule_stats.is_empty() {
        println!("  (0 luật nào khớp!)");
    } else {
        for (rule_label, st) in &rule_stats {
            println!(
                "  * {rule_label}: {} total (SUCCESS={}, ERROR_CODE={})",
                st.total_hits, st.success_hits, st.error_hits
            );
            for samp in &st.samples {
                println!("      eg: {samp}");
            }
        }
    }

    println!("\n--- AMAZON ATHENA DDL CHO CASE 04B (FLAWS.CLOUD) ---");
    println!("CREATE DATABASE IF NOT EXISTS eldreda_soc;\n");
    println!(
        "{}\n",
        generate_athena_ddl("eldreda_soc", "flaws_verdicts", s3_bucket, "flaws-verdicts")
    );
    println!(
        "{}\n",
        generate_cloudtrail_raw_athena_ddl(
            "eldreda_soc",
            "flaws_cloudtrail_raw",
            s3_bucket,
            "flaws-raw"
        )
    );
    println!("MSCK REPAIR TABLE eldreda_soc.flaws_verdicts;");
    println!("MSCK REPAIR TABLE eldreda_soc.flaws_cloudtrail_raw;");

    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("bench") => {
            let n = args
                .get(2)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(10_000);
            if let Err(err) = run_benchmark(n) {
                eprintln!("[LỖI BENCHMARK] {err}");
                std::process::exit(1);
            }
        }
        Some("export-cloud-lakehouse") => {
            let input_path = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("data/cases/case03/cloudtrail_telemetry.jsonl");
            let out_dir = args
                .get(3)
                .map(String::as_str)
                .unwrap_or("data/cases/case03/lakehouse_out");
            let s3_bucket = args
                .get(4)
                .map(String::as_str)
                .unwrap_or("eldreda-soc-lakehouse-demo");
            if let Err(err) = run_export_cloud_lakehouse(input_path, out_dir, s3_bucket) {
                eprintln!("[LỖI EXPORT LAKEHOUSE] {err}");
                std::process::exit(1);
            }
        }
        Some("evaluate-ocsf") => {
            let input_path = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("data/real_datasets/splunk_attack_data/splunk_ocsf.jsonl");
            if let Err(err) = run_evaluate_ocsf(input_path) {
                eprintln!("[LỖI ĐÁNH GIÁ OCSF] {err}");
                std::process::exit(1);
            }
        }
        Some("ingest-cloudtrail-archive") => {
            let archive_path = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("data/real_datasets/flaws_cloud/flaws_cloudtrail_logs.tar");
            let out_dir = args
                .get(3)
                .map(String::as_str)
                .unwrap_or("data/real_datasets/flaws_lakehouse_out");
            let s3_bucket = args
                .get(4)
                .map(String::as_str)
                .unwrap_or("eldreda-soc-lakehouse-demo");
            if let Err(err) = run_ingest_cloudtrail_archive(archive_path, out_dir, s3_bucket) {
                eprintln!("[LỖI INGEST CLOUDTRAIL ARCHIVE] {err}");
                std::process::exit(1);
            }
        }
        Some("serve") => {
            let port = args
                .get(2)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(8002);
            let state = match load_app_state() {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("[LỖI KHỞI TẠO SERVER] {err}");
                    std::process::exit(1);
                }
            };
            let host = std::env::var("ELDREDA_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
            let addr = format!("{host}:{port}");
            let listener = tokio::net::TcpListener::bind(&addr)
                .await
                .unwrap_or_else(|e| panic!("Không bind được {addr}: {e}"));
            println!("Eldreda v3.0 HTTP Ingest Server đang lắng nghe tại http://{addr}");
            println!("Endpoints: GET /health | GET /metrics | GET /api/v1/stats | GET /api/v1/soar/blocklist | POST /api/v1/ingest | POST /api/v1/policies/reload | POST /api/v1/hitl/override");
            tokio::spawn(run_background_worker(Arc::clone(&state)));
            if let Err(err) = axum::serve(listener, build_router(state)).await {
                eprintln!("[LỖI AXUM SERVER] {err}");
                std::process::exit(1);
            }
        }
        _ => run_smoke_demo(),
    }
}
