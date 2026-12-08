use chrono::{DateTime, Utc};

/// **TODO #1 của bạn:** Tạo S3 Hive Partition Key tối ưu chi phí cho Amazon Athena.
///
/// Ví dụ: `s3_partition_key("eldreda-lakehouse", 2026-11-30, "batch01")`
/// ➔ `"eldreda-lakehouse/year=2026/month=11/day=30/eldreda_batch01.parquet"`
///
/// Gợi ý từng bước:
/// 1. Cắt dấu `/` dư ở đầu/cuối `prefix`: `let clean_prefix = prefix.trim_matches('/');`
/// 2. Tách ngày chuẩn zero-padded 2 chữ số từ `ts`:
///    `let year = ts.format("%Y");`
///    `let month = ts.format("%m");`
///    `let day = ts.format("%d");`
/// 3. Nếu `clean_prefix.is_empty()`: trả `format!("year={year}/month={month}/day={day}/eldreda_{batch_id}.parquet")`
///    Ngược lại trả `format!("{clean_prefix}/year={year}/month={month}/day={day}/eldreda_{batch_id}.parquet")`.
pub fn s3_partition_key(prefix: &str, ts: DateTime<Utc>, batch_id: &str) -> String {
    let clean_prefix = prefix.trim_matches('/');
    let year = ts.format("%Y");
    let month = ts.format("%m");
    let day = ts.format("%d");
    if clean_prefix.is_empty() {
        return format!("year={year}/month={month}/day={day}/eldreda_{batch_id}.parquet");
    }
    return format!("{clean_prefix}/year={year}/month={month}/day={day}/eldreda_{batch_id}.parquet");
}

/// **TODO #2 của bạn:** Sinh câu lệnh SQL DDL tạo bảng ngoài (External Table) trên Amazon Athena
/// khớp hoàn toàn **13 cột** của `ColdParquetArchiver` (`ZSTD` + phân vùng `year, month, day`).
///
/// Gợi ý từng bước:
/// 1. Làm sạch `clean_bucket = s3_bucket.trim_matches('/')` và `clean_prefix = prefix.trim_matches('/')`.
/// 2. Tạo `location`: nếu `clean_prefix.is_empty()` là `format!("s3://{clean_bucket}/")`,
///    ngược lại là `format!("s3://{clean_bucket}/{clean_prefix}/")`.
/// 3. Dùng `format!` sinh đúng mẫu DDL chuẩn Amazon Athena (Parquet + Zstd):
///    ```rust,ignore
///    format!(
///        "CREATE EXTERNAL TABLE IF NOT EXISTS {database}.{table} (\n\
///         \tevent_id STRING,\n\
///         \ttimestamp STRING,\n\
///         \thost STRING,\n\
///         \tverdict STRING,\n\
///         \tpriority STRING,\n\
///         \tconfidence_score DOUBLE,\n\
///         \tmitre_technique STRING,\n\
///         \tsummary STRING,\n\
///         \ttier_resolved STRING,\n\
///         \tpii_masked BOOLEAN,\n\
///         \tlatency_ms DOUBLE,\n\
///         \tanalyst_override STRING,\n\
///         \tanalyst_note STRING\n\
///         )\n\
///         PARTITIONED BY (year STRING, month STRING, day STRING)\n\
///         STORED AS PARQUET\n\
///         LOCATION '{location}'\n\
///         TBLPROPERTIES ('parquet.compression'='ZSTD');"
///    )
///    ```
pub fn generate_athena_ddl(
    database: &str,
    table: &str,
    s3_bucket: &str,
    prefix: &str,
) -> String {
let clean_bucket = s3_bucket.trim_matches('/');
    let clean_prefix = prefix.trim_matches('/');
    let location = if clean_prefix.is_empty() {
        format!("s3://{clean_bucket}/")
    } else {
        format!("s3://{clean_bucket}/{clean_prefix}/")
    };

    format!(
        "CREATE EXTERNAL TABLE IF NOT EXISTS {database}.{table} (\n\
         \tevent_id STRING,\n\
         \t`timestamp` STRING,\n\
         \thost STRING,\n\
         \tverdict STRING,\n\
         \tpriority STRING,\n\
         \tconfidence_score DOUBLE,\n\
         \tmitre_technique STRING,\n\
         \tsummary STRING,\n\
         \ttier_resolved STRING,\n\
         \tpii_masked BOOLEAN,\n\
         \tlatency_ms DOUBLE,\n\
         \tanalyst_override STRING,\n\
         \tanalyst_note STRING\n\
         )\n\
         PARTITIONED BY (year STRING, month STRING, day STRING)\n\
         STORED AS PARQUET\n\
         LOCATION '{location}'\n\
         TBLPROPERTIES ('parquet.compression'='ZSTD');"
    )
}

/// Sinh câu lệnh SQL DDL cho bảng `cloudtrail_raw` chuẩn Parquet Zstd (10 cột) trên Amazon Athena.
pub fn generate_cloudtrail_raw_athena_ddl(
    database: &str,
    table: &str,
    s3_bucket: &str,
    prefix: &str,
) -> String {
    let clean_bucket = s3_bucket.trim_matches('/');
    let clean_prefix = prefix.trim_matches('/');
    let location = if clean_prefix.is_empty() {
        format!("s3://{clean_bucket}/")
    } else {
        format!("s3://{clean_bucket}/{clean_prefix}/")
    };

    format!(
        "CREATE EXTERNAL TABLE IF NOT EXISTS {database}.{table} (\n\
         \tevent_id STRING,\n\
         \tevent_time STRING,\n\
         \taws_region STRING,\n\
         \tevent_source STRING,\n\
         \tevent_name STRING,\n\
         \tsource_ip_address STRING,\n\
         \tuser_type STRING,\n\
         \tuser_identity_arn STRING,\n\
         \terror_code STRING,\n\
         \trequest_parameters STRING\n\
         )\n\
         PARTITIONED BY (year STRING, month STRING, day STRING)\n\
         STORED AS PARQUET\n\
         LOCATION '{location}'\n\
         TBLPROPERTIES ('parquet.compression'='ZSTD');"
    )
}

/// Sinh câu truy vấn mẫu Threat Hunting trên Amazon Athena (chỉ quét đúng 1 ngày -> tiết kiệm > 95% chi phí!).
pub fn sample_threat_hunting_sql(
    database: &str,
    table: &str,
    year: &str,
    month: &str,
    day: &str,
) -> String {
    format!(
        "SELECT event_id, host, verdict, priority, mitre_technique, summary\n\
         FROM {database}.{table}\n\
         WHERE year = '{year}' AND month = '{month}' AND day = '{day}'\n\
           AND (verdict = 'TRUE_POSITIVE' OR priority = 'CRITICAL')\n\
         ORDER BY timestamp DESC\n\
         LIMIT 50;"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn test_s3_hive_partition_key_formats_zero_padded_dates() {
        let dt = Utc.with_ymd_and_hms(2026, 3, 5, 14, 30, 0).unwrap();
        let key = s3_partition_key("/eldreda-lakehouse/", dt, "b001");
        assert_eq!(
            key,
            "eldreda-lakehouse/year=2026/month=03/day=05/eldreda_b001.parquet"
        );

        let root_key = s3_partition_key("", dt, "b002");
        assert_eq!(root_key, "year=2026/month=03/day=05/eldreda_b002.parquet");
    }

    #[test]
    fn test_athena_ddl_matches_all_13_parquet_columns_and_zstd() {
        let ddl = generate_athena_ddl(
            "eldreda_soc",
            "audit_verdicts",
            "eldreda-soc-lakehouse",
            "/parquet-archive/",
        );

        for col in [
            "event_id STRING",
            "confidence_score DOUBLE",
            "mitre_technique STRING",
            "pii_masked BOOLEAN",
            "latency_ms DOUBLE",
            "analyst_override STRING",
            "analyst_note STRING",
        ] {
            assert!(ddl.contains(col), "DDL thiếu cột {col}");
        }
        assert!(ddl.contains("PARTITIONED BY (year STRING, month STRING, day STRING)"));
        assert!(ddl.contains("STORED AS PARQUET"));
        assert!(ddl.contains("LOCATION 's3://eldreda-soc-lakehouse/parquet-archive/'"));
        assert!(ddl.contains("'parquet.compression'='ZSTD'"));
    }

    #[test]
    fn test_cloudtrail_raw_athena_ddl_matches_10_columns_and_zstd() {
        let ddl = generate_cloudtrail_raw_athena_ddl(
            "eldreda_soc",
            "cloudtrail_raw",
            "eldreda-soc-lakehouse",
            "/raw-cloudtrail/",
        );

        for col in [
            "event_id STRING",
            "event_time STRING",
            "aws_region STRING",
            "event_source STRING",
            "event_name STRING",
            "source_ip_address STRING",
            "user_type STRING",
            "user_identity_arn STRING",
            "error_code STRING",
            "request_parameters STRING",
        ] {
            assert!(ddl.contains(col), "CloudTrail DDL thiếu cột {col}");
        }
        assert!(ddl.contains("PARTITIONED BY (year STRING, month STRING, day STRING)"));
        assert!(ddl.contains("STORED AS PARQUET"));
        assert!(ddl.contains("LOCATION 's3://eldreda-soc-lakehouse/raw-cloudtrail/'"));
        assert!(ddl.contains("'parquet.compression'='ZSTD'"));
    }
}
