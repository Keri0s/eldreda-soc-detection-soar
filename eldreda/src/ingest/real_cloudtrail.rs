use crate::domain::{AwsCloudTrailEvent, NormalizedSecurityEvent, Severity, TelemetryPayload};
use crate::storage::parquet::CloudTrailRawRecord;
use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use serde::Deserialize;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

#[derive(Debug, Deserialize, Default)]
pub struct RawSessionIssuer {
    pub arn: Option<String>,
    #[serde(rename = "userName")]
    pub user_name: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct RawSessionContext {
    #[serde(rename = "sessionIssuer")]
    pub session_issuer: Option<RawSessionIssuer>,
}

#[derive(Debug, Deserialize, Default)]
pub struct RawAwsUserIdentity {
    #[serde(rename = "type")]
    pub user_type: Option<String>,
    pub arn: Option<String>,
    #[serde(rename = "userName")]
    pub user_name: Option<String>,
    #[serde(rename = "principalId")]
    pub principal_id: Option<String>,
    #[serde(rename = "accountId")]
    pub account_id: Option<String>,
    #[serde(rename = "sessionContext")]
    pub session_context: Option<RawSessionContext>,
}

/// Cấu trúc bản ghi AWS CloudTrail gốc ngoài đời thật (`flaws.cloud` / AWS S3 Trail / Splunk `attack_data`).
#[derive(Debug, Deserialize)]
pub struct RawAwsCloudTrailRecord {
    #[serde(rename = "eventID")]
    pub event_id: Option<String>,
    #[serde(rename = "eventTime")]
    pub event_time: Option<String>,
    #[serde(rename = "awsRegion")]
    pub aws_region: Option<String>,
    #[serde(rename = "eventSource")]
    pub event_source: Option<String>,
    #[serde(rename = "eventName")]
    pub event_name: Option<String>,
    #[serde(rename = "sourceIPAddress")]
    pub source_ip_address: Option<String>,
    #[serde(rename = "userAgent")]
    pub user_agent: Option<String>,
    #[serde(rename = "errorCode")]
    pub error_code: Option<String>,
    #[serde(rename = "errorMessage")]
    pub error_message: Option<String>,
    #[serde(rename = "requestParameters")]
    pub request_parameters: Option<serde_json::Value>,
    #[serde(rename = "userIdentity")]
    pub user_identity: Option<RawAwsUserIdentity>,
}

#[derive(Debug, Deserialize)]
struct RawCloudTrailEnvelope {
    #[serde(rename = "Records")]
    records: Vec<RawAwsCloudTrailRecord>,
}

fn non_empty(opt: Option<&String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn safe_truncate(text: String, max_chars: usize) -> String {
    if text.len() <= max_chars {
        return text;
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push_str("...[TRUNCATED]");
    out
}

/// Chuyển đổi 1 bản ghi CloudTrail gốc (nhiều trường khuyết/lồng nhau) sang chuẩn OCSF `NormalizedSecurityEvent`
/// và bản ghi phẳng `CloudTrailRawRecord` phục vụ Amazon Athena.
pub fn convert_raw_cloudtrail(
    raw: RawAwsCloudTrailRecord,
    fallback_idx: usize,
) -> (NormalizedSecurityEvent, CloudTrailRawRecord) {
    let event_id =
        non_empty(raw.event_id.as_ref()).unwrap_or_else(|| format!("ct-real-{fallback_idx:07}"));

    let timestamp: DateTime<Utc> = raw
        .event_time
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);

    let aws_region = non_empty(raw.aws_region.as_ref()).unwrap_or_else(|| "us-east-1".to_string());
    let event_source =
        non_empty(raw.event_source.as_ref()).unwrap_or_else(|| "unknown.amazonaws.com".to_string());
    let event_name = non_empty(raw.event_name.as_ref()).unwrap_or_else(|| "Unknown".to_string());
    let source_ip_address =
        non_empty(raw.source_ip_address.as_ref()).unwrap_or_else(|| "AWS Internal".to_string());

    let (user_type, user_identity_arn) = match &raw.user_identity {
        Some(ui) => {
            let utype = non_empty(ui.user_type.as_ref()).unwrap_or_else(|| "Unknown".to_string());
            let issuer_arn = ui
                .session_context
                .as_ref()
                .and_then(|sc| sc.session_issuer.as_ref())
                .and_then(|iss| {
                    non_empty(iss.arn.as_ref()).or_else(|| non_empty(iss.user_name.as_ref()))
                });

            let arn = non_empty(ui.arn.as_ref())
                .or(issuer_arn)
                .or_else(|| non_empty(ui.user_name.as_ref()))
                .or_else(|| non_empty(ui.principal_id.as_ref()))
                .or_else(|| non_empty(ui.account_id.as_ref()))
                .unwrap_or_else(|| utype.clone());
            (utype, arn)
        }
        None => ("Anonymous".to_string(), "Anonymous".to_string()),
    };

    let error_code = non_empty(raw.error_code.as_ref());

    let req_json_clean = match &raw.request_parameters {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(safe_truncate(trimmed.to_string(), 1500))
            }
        }
        Some(other) => serde_json::to_string(other)
            .ok()
            .map(|s| safe_truncate(s, 1500)),
    };

    let athena_req_params = match (&req_json_clean, non_empty(raw.user_agent.as_ref())) {
        (Some(rp), Some(ua)) => Some(safe_truncate(format!("{rp} | ua={ua}"), 1800)),
        (Some(rp), None) => Some(rp.clone()),
        (None, Some(ua)) => Some(safe_truncate(format!("ua={ua}"), 600)),
        (None, None) => None,
    };

    let severity = if error_code.is_some() {
        Severity::Low
    } else if event_name.starts_with("Get")
        || event_name.starts_with("List")
        || event_name.starts_with("Describe")
    {
        Severity::Info
    } else {
        Severity::Medium
    };

    let event_time_str = timestamp.to_rfc3339();
    let host = format!("aws-{aws_region}");

    let norm = NormalizedSecurityEvent {
        siem_mitre_ids: Vec::new(),
        event_id: event_id.clone(),
        timestamp,
        host,
        severity,
        payload: TelemetryPayload::AwsCloudTrail(AwsCloudTrailEvent {
            aws_region: aws_region.clone(),
            event_source: event_source.clone(),
            event_name: event_name.clone(),
            source_ip_address: source_ip_address.clone(),
            user_type: user_type.clone(),
            user_identity_arn: user_identity_arn.clone(),
            error_code: error_code.clone(),
            request_parameters_summary: req_json_clean,
        }),
    };

    let raw_row = CloudTrailRawRecord {
        event_id,
        event_time: event_time_str,
        aws_region,
        event_source,
        event_name,
        source_ip_address,
        user_type,
        user_identity_arn,
        error_code,
        request_parameters: athena_req_params,
    };

    (norm, raw_row)
}

/// Đọc nội dung JSON CloudTrail (dạng `{"Records": [...]}`, mảng `[...]`, hoặc JSONL từng dòng) từ bộ nhớ/luồng.
pub fn parse_cloudtrail_bytes<F>(
    bytes: &[u8],
    next_idx: &mut usize,
    on_record: &mut F,
) -> Result<usize, String>
where
    F: FnMut(NormalizedSecurityEvent, CloudTrailRawRecord),
{
    let trimmed = bytes.trim_ascii();
    if trimmed.is_empty() {
        return Ok(0);
    }

    // Trường hợp 1: Chuẩn AWS CloudTrail `{"Records": [...]}`
    if trimmed.starts_with(b"{") {
        if let Ok(env) = serde_json::from_slice::<RawCloudTrailEnvelope>(trimmed) {
            let count = env.records.len();
            for rec in env.records {
                let (norm, row) = convert_raw_cloudtrail(rec, *next_idx);
                *next_idx += 1;
                on_record(norm, row);
            }
            return Ok(count);
        }
    }

    // Trường hợp 2: Mảng JSON `[ {...}, {...} ]`
    if trimmed.starts_with(b"[") {
        if let Ok(list) = serde_json::from_slice::<Vec<RawAwsCloudTrailRecord>>(trimmed) {
            let count = list.len();
            for rec in list {
                let (norm, row) = convert_raw_cloudtrail(rec, *next_idx);
                *next_idx += 1;
                on_record(norm, row);
            }
            return Ok(count);
        }
    }

    // Trường hợp 3: JSONL (mỗi dòng 1 đối tượng CloudTrail gốc)
    let mut count = 0_usize;
    let reader = BufReader::new(trimmed);
    for (line_no, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|e| format!("Lỗi đọc dòng CloudTrail {}: {e}", line_no + 1))?;
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let rec: RawAwsCloudTrailRecord = serde_json::from_str(l)
            .map_err(|e| format!("Lỗi parse JSONL CloudTrail ở dòng {}: {e}", line_no + 1))?;
        let (norm, row) = convert_raw_cloudtrail(rec, *next_idx);
        *next_idx += 1;
        count += 1;
        on_record(norm, row);
    }
    Ok(count)
}

fn parse_tar_octal_size(field: &[u8]) -> Result<u64, String> {
    // Hỗ trợ GNU base-256 nếu bit cao nhất được bật, mặc định chuẩn POSIX octal ASCII
    if !field.is_empty() && (field[0] & 0x80) != 0 {
        let mut val = 0_u64;
        for &b in &field[1..] {
            val = (val << 8) | (b as u64);
        }
        return Ok(val);
    }
    let clean = std::str::from_utf8(field)
        .map_err(|e| format!("Header tar size không phải ASCII: {e}"))?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if clean.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(clean, 8)
        .map_err(|e| format!("Không đọc được kích thước octal '{clean}' trong tar: {e}"))
}

fn extract_tar_entry_name(header: &[u8; 512]) -> String {
    let name_part = header[0..100]
        .split(|&b| b == 0)
        .next()
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("");
    let prefix_part = header[345..500]
        .split(|&b| b == 0)
        .next()
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("");
    if prefix_part.is_empty() {
        name_part.to_string()
    } else {
        format!("{prefix_part}/{name_part}")
    }
}

/// Đọc streaming trực tiếp từ archive `.tar` (chứa các file `.json.gz` hoặc `.json` như `flaws_cloudtrail_logs.tar`),
/// hoặc từ 1 file `.json.gz` / `.json` / `.jsonl` đơn lẻ mà không cần xả ra ổ cứng.
pub fn stream_cloudtrail_from_path<F>(
    path: impl AsRef<Path>,
    mut on_record: F,
) -> Result<usize, String>
where
    F: FnMut(NormalizedSecurityEvent, CloudTrailRawRecord),
{
    let path_ref = path.as_ref();
    if path_ref.is_dir() {
        let mut entries = Vec::new();
        for entry_res in std::fs::read_dir(path_ref)
            .map_err(|e| format!("Không đọc được thư mục '{}': {e}", path_ref.display()))?
        {
            let entry = entry_res.map_err(|e| format!("Lỗi entry thư mục: {e}"))?;
            let p = entry.path();
            if p.is_file() {
                entries.push(p);
            }
        }
        entries.sort();
        let mut total = 0_usize;
        for p in entries {
            total += stream_single_file(&p, &mut on_record)?;
        }
        return Ok(total);
    }
    stream_single_file(path_ref, &mut on_record)
}

fn stream_single_file<F>(path_ref: &Path, on_record: &mut F) -> Result<usize, String>
where
    F: FnMut(NormalizedSecurityEvent, CloudTrailRawRecord),
{
    let file_name_lower = path_ref
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();

    let file = File::open(path_ref)
        .map_err(|e| format!("Không mở được file '{}': {e}", path_ref.display()))?;
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut next_idx = 0_usize;

    if file_name_lower.ends_with(".tar") {
        stream_tar_reader(&mut reader, &mut next_idx, on_record)
    } else if file_name_lower.ends_with(".gz") {
        let mut gz = GzDecoder::new(reader);
        let mut decompressed = Vec::new();
        gz.read_to_end(&mut decompressed)
            .map_err(|e| format!("Lỗi giải nén Gzip '{}': {e}", path_ref.display()))?;
        parse_cloudtrail_bytes(&decompressed, &mut next_idx, on_record)
    } else {
        let mut raw_bytes = Vec::new();
        reader
            .read_to_end(&mut raw_bytes)
            .map_err(|e| format!("Lỗi đọc file '{}': {e}", path_ref.display()))?;
        parse_cloudtrail_bytes(&raw_bytes, &mut next_idx, on_record)
    }
}

pub fn stream_tar_reader<R, F>(
    reader: &mut R,
    next_idx: &mut usize,
    on_record: &mut F,
) -> Result<usize, String>
where
    R: Read,
    F: FnMut(NormalizedSecurityEvent, CloudTrailRawRecord),
{
    let mut total_records = 0_usize;
    let mut header = [0_u8; 512];

    loop {
        let mut read_bytes = 0_usize;
        while read_bytes < 512 {
            match reader
                .read(&mut header[read_bytes..])
                .map_err(|e| format!("Lỗi đọc tar header: {e}"))?
            {
                0 => break,
                n => read_bytes += n,
            }
        }
        if read_bytes == 0 || header.iter().all(|&b| b == 0) {
            break;
        }
        if read_bytes < 512 {
            return Err("Archive .tar bị cắt cụt giữa chừng ở block header".to_string());
        }

        let size = parse_tar_octal_size(&header[124..136])?;
        let typeflag = header[156];
        let entry_name = extract_tar_entry_name(&header);
        let name_lower = entry_name.to_lowercase();
        let is_regular = typeflag == b'0' || typeflag == 0;

        {
            let mut entry_take = reader.by_ref().take(size);
            if is_regular
                && size > 0
                && (name_lower.ends_with(".json.gz") || name_lower.ends_with(".gz"))
            {
                let mut gz = GzDecoder::new(&mut entry_take);
                let mut decompressed = Vec::new();
                gz.read_to_end(&mut decompressed)
                    .map_err(|e| format!("Lỗi giải nén entry '{entry_name}' trong tar: {e}"))?;
                total_records += parse_cloudtrail_bytes(&decompressed, next_idx, on_record)?;
            } else if is_regular
                && size > 0
                && (name_lower.ends_with(".json") || name_lower.ends_with(".jsonl"))
            {
                let mut buf = Vec::with_capacity(size as usize);
                entry_take
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("Lỗi đọc entry '{entry_name}' trong tar: {e}"))?;
                total_records += parse_cloudtrail_bytes(&buf, next_idx, on_record)?;
            }
            // Luôn đọc cạn phần dư của entry (VD: Gzip trailer) để giữ chuẩn căn lề 512-byte của .tar
            std::io::copy(&mut entry_take, &mut std::io::sink())
                .map_err(|e| format!("Lỗi tua hết entry '{entry_name}': {e}"))?;
        }

        let padding = (512 - (size % 512)) % 512;
        if padding > 0 {
            let mut pad_take = reader.by_ref().take(padding);
            std::io::copy(&mut pad_take, &mut std::io::sink())
                .map_err(|e| format!("Lỗi bỏ qua padding 512-byte của '{entry_name}': {e}"))?;
        }
    }

    Ok(total_records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn test_convert_messy_anonymous_and_nested_assumed_role_cloudtrail() {
        let sample = r#"{
            "Records": [
                {
                    "eventVersion": "1.05",
                    "userIdentity": {
                        "type": "Anonymous"
                    },
                    "eventTime": "2017-02-12T20:03:24Z",
                    "eventSource": "s3.amazonaws.com",
                    "eventName": "GetObject",
                    "awsRegion": "us-west-2",
                    "sourceIPAddress": "198.51.100.88",
                    "userAgent": "[aws-cli/1.11.47 Python/2.7.12 Linux/4.4.0-kali]",
                    "requestParameters": {
                        "bucketName": "flaws.cloud",
                        "key": "secret-dd02c7c.html"
                    }
                },
                {
                    "eventID": "evt-role-imds-01",
                    "userIdentity": {
                        "type": "AssumedRole",
                        "principalId": "AROAIK234:i-09911abc",
                        "sessionContext": {
                            "sessionIssuer": {
                                "arn": "arn:aws:iam::975426262029:role/level3"
                            }
                        }
                    },
                    "eventTime": "2017-02-13T01:10:00Z",
                    "eventSource": "s3.amazonaws.com",
                    "eventName": "PutBucketAcl",
                    "awsRegion": "us-west-2",
                    "sourceIPAddress": "203.0.113.5",
                    "errorCode": "AccessDenied",
                    "requestParameters": null
                }
            ]
        }"#;

        let mut out = Vec::new();
        let mut idx = 0;
        let cnt = parse_cloudtrail_bytes(sample.as_bytes(), &mut idx, &mut |norm, raw| {
            out.push((norm, raw));
        })
        .expect("Phải parse được CloudTrail thật dạng Records");

        assert_eq!(cnt, 2);
        assert_eq!(out[0].1.user_type, "Anonymous");
        assert_eq!(out[0].1.user_identity_arn, "Anonymous");
        assert!(out[0]
            .1
            .request_parameters
            .as_deref()
            .unwrap_or("")
            .contains("secret-dd02c7c.html"));
        assert!(out[0]
            .1
            .request_parameters
            .as_deref()
            .unwrap_or("")
            .contains("ua=[aws-cli/1.11.47"));

        assert_eq!(
            out[1].1.user_identity_arn,
            "arn:aws:iam::975426262029:role/level3"
        );
        assert_eq!(out[1].1.error_code.as_deref(), Some("AccessDenied"));
    }

    #[test]
    fn test_stream_tar_containing_gzipped_cloudtrail_chunks_in_memory() {
        let chunk_json = br#"{"Records":[{"eventID":"tar-gz-1","eventTime":"2018-05-01T10:00:00Z","awsRegion":"us-west-2","eventSource":"iam.amazonaws.com","eventName":"ListUsers","sourceIPAddress":"198.51.100.12","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/backup"}}]}"#;

        let mut gz_encoder = GzEncoder::new(Vec::new(), Compression::default());
        gz_encoder.write_all(chunk_json).unwrap();
        let gz_bytes = gz_encoder.finish().unwrap();

        // Tự dựng 1 archive POSIX .tar hợp lệ trên RAM (header 512B + payload + padding + 1024B zero EOF)
        let mut tar_buf = Vec::new();
        let mut header = [0_u8; 512];
        let name = b"flaws_cloudtrail_logs/flaws_cloudtrail00.json.gz";
        header[..name.len()].copy_from_slice(name);
        let size_octal = format!("{:011o}\0", gz_bytes.len());
        header[124..136].copy_from_slice(size_octal.as_bytes());
        header[156] = b'0';

        tar_buf.extend_from_slice(&header);
        tar_buf.extend_from_slice(&gz_bytes);
        let pad = (512 - (gz_bytes.len() % 512)) % 512;
        tar_buf.extend(std::iter::repeat_n(0_u8, pad));
        tar_buf.extend(std::iter::repeat_n(0_u8, 1024));

        let mut cursor = std::io::Cursor::new(tar_buf);
        let mut idx = 0;
        let mut collected = Vec::new();
        let count = stream_tar_reader(&mut cursor, &mut idx, &mut |norm, row| {
            collected.push((norm, row));
        })
        .expect("Đọc trực tiếp .tar -> .json.gz phải thành công");

        assert_eq!(count, 1);
        assert_eq!(collected[0].0.event_id, "tar-gz-1");
        assert_eq!(collected[0].1.event_name, "ListUsers");
    }
}
