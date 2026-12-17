use crate::storage::sqlite::AuditRecord;
use arrow_array::{ArrayRef, BooleanArray, Float64Array, RecordBatch, StringArray};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::path::Path;
use std::sync::Arc;

/// Thống kê nén Cold Data Lakehouse chuẩn Apache Parquet (tương thích DuckDB & AWS Athena).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveStats {
    pub rows_archived: usize,
    pub raw_json_bytes: usize,
    pub parquet_bytes: usize,
    pub compression_ratio: f64,
    pub output_path: String,
}

/// Bản ghi sự kiện AWS CloudTrail phẳng phục vụ truy vấn Threat Hunting SQL trên Amazon Athena.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudTrailRawRecord {
    pub event_id: String,
    pub event_time: String,
    pub aws_region: String,
    pub event_source: String,
    pub event_name: String,
    pub source_ip_address: String,
    pub user_type: String,
    pub user_identity_arn: String,
    pub error_code: Option<String>,
    pub request_parameters: Option<String>,
}

pub struct ColdParquetArchiver;

impl ColdParquetArchiver {
    /// Ghi `RecordBatch` bất kỳ xuống file Cold Parquet nén Zstd và trả về thống kê nén.
    fn write_batch_zstd_parquet(
        batch: &RecordBatch,
        raw_json_bytes: usize,
        rows_archived: usize,
        output_path: &Path,
    ) -> Result<ArchiveStats, String> {
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(ZstdLevel::default()))
            .build();
        if let Some(parent) = output_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Lỗi tạo thư mục Parquet: {e}"))?;
            }
        }
        let file =
            File::create(output_path).map_err(|e| format!("Không tạo được file Parquet: {e}"))?;
        let mut writer = ArrowWriter::try_new(file, batch.schema(), Some(props))
            .map_err(|e| format!("Lỗi khởi tạo ArrowWriter: {e}"))?;
        writer
            .write(batch)
            .map_err(|e| format!("Lỗi ghi RecordBatch: {e}"))?;
        writer
            .close()
            .map_err(|e| format!("Lỗi đóng & ghi Footer Parquet: {e}"))?;
        let parquet_bytes = std::fs::metadata(output_path)
            .map(|m| m.len() as usize)
            .unwrap_or(1);
        let compression_ratio =
            ((raw_json_bytes as f64 / parquet_bytes.max(1) as f64) * 100.0).round() / 100.0;
        Ok(ArchiveStats {
            rows_archived,
            raw_json_bytes,
            parquet_bytes,
            compression_ratio,
            output_path: output_path.display().to_string(),
        })
    }

    /// Chuyển đổi mảng `AuditRecord` (hướng dòng) sang `RecordBatch` (hướng cột Arrow).
    pub fn build_record_batch(records: &[AuditRecord]) -> Result<RecordBatch, String> {
        let schema = Schema::new(vec![
            Field::new("event_id", DataType::Utf8, false),
            Field::new("timestamp", DataType::Utf8, false),
            Field::new("host", DataType::Utf8, false),
            Field::new("verdict", DataType::Utf8, false),
            Field::new("priority", DataType::Utf8, false),
            Field::new("confidence_score", DataType::Float64, false),
            Field::new("mitre_technique", DataType::Utf8, false),
            Field::new("summary", DataType::Utf8, false),
            Field::new("tier_resolved", DataType::Utf8, false),
            Field::new("pii_masked", DataType::Boolean, false),
            Field::new("latency_ms", DataType::Float64, false),
            Field::new("analyst_override", DataType::Utf8, true),
            Field::new("analyst_note", DataType::Utf8, true),
        ]);

        let event_ids = StringArray::from(
            records
                .iter()
                .map(|r| r.event_id.as_str())
                .collect::<Vec<_>>(),
        );
        let timestamps = StringArray::from(
            records
                .iter()
                .map(|r| r.timestamp.as_str())
                .collect::<Vec<_>>(),
        );
        let hosts = StringArray::from(records.iter().map(|r| r.host.as_str()).collect::<Vec<_>>());
        let verdicts = StringArray::from(
            records
                .iter()
                .map(|r| r.verdict.as_str())
                .collect::<Vec<_>>(),
        );
        let priorities = StringArray::from(
            records
                .iter()
                .map(|r| r.priority.as_str())
                .collect::<Vec<_>>(),
        );
        let confidences = Float64Array::from(
            records
                .iter()
                .map(|r| r.confidence_score)
                .collect::<Vec<_>>(),
        );
        let mitres = StringArray::from(
            records
                .iter()
                .map(|r| r.mitre_technique.as_str())
                .collect::<Vec<_>>(),
        );
        let summaries = StringArray::from(
            records
                .iter()
                .map(|r| r.summary.as_str())
                .collect::<Vec<_>>(),
        );
        let tiers = StringArray::from(
            records
                .iter()
                .map(|r| r.tier_resolved.as_str())
                .collect::<Vec<_>>(),
        );
        let pii_flags =
            BooleanArray::from(records.iter().map(|r| r.pii_masked).collect::<Vec<_>>());
        let latencies =
            Float64Array::from(records.iter().map(|r| r.latency_ms).collect::<Vec<_>>());
        let overrides = StringArray::from(
            records
                .iter()
                .map(|r| r.analyst_override.as_deref())
                .collect::<Vec<_>>(),
        );
        let notes = StringArray::from(
            records
                .iter()
                .map(|r| r.analyst_note.as_deref())
                .collect::<Vec<_>>(),
        );

        let columns: Vec<ArrayRef> = vec![
            Arc::new(event_ids),
            Arc::new(timestamps),
            Arc::new(hosts),
            Arc::new(verdicts),
            Arc::new(priorities),
            Arc::new(confidences),
            Arc::new(mitres),
            Arc::new(summaries),
            Arc::new(tiers),
            Arc::new(pii_flags),
            Arc::new(latencies),
            Arc::new(overrides),
            Arc::new(notes),
        ];

        RecordBatch::try_new(Arc::new(schema), columns)
            .map_err(|e| format!("Lỗi dựng Arrow RecordBatch: {e}"))
    }

    /// **TODO #2 của bạn:** Nén dữ liệu kiểm toán thành file Cold Apache Parquet chuẩn Zstd.
    ///
    /// Gợi ý từng bước:
    /// 1. Nếu `records.is_empty()` ➔ `return Err("Không có bản ghi nào để nén Parquet".to_string());`
    /// 2. Chuyển sang Arrow Batch: `let batch = Self::build_record_batch(records)?;`
    /// 3. Tạo cấu hình nén Zstd:
    ///    ```rust,ignore
    ///    let props = WriterProperties::builder()
    ///        .set_compression(Compression::ZSTD(ZstdLevel::default()))
    ///        .build();
    ///    ```
    /// 4. Tạo thư mục cha nếu cần, mở `File::create(path)`, ghi bằng `ArrowWriter`:
    ///    ```rust,ignore
    ///    let path_ref = output_path.as_ref();
    ///    if let Some(parent) = path_ref.parent() {
    ///        if !parent.as_os_str().is_empty() {
    ///            std::fs::create_dir_all(parent).map_err(|e| format!("Lỗi tạo thư mục Parquet: {e}"))?;
    ///        }
    ///    }
    ///    let file = File::create(path_ref).map_err(|e| format!("Không tạo được file Parquet: {e}"))?;
    ///    let mut writer = ArrowWriter::try_new(file, batch.schema(), Some(props))
    ///        .map_err(|e| format!("Lỗi khởi tạo ArrowWriter: {e}"))?;
    ///    writer.write(&batch).map_err(|e| format!("Lỗi ghi RecordBatch: {e}"))?;
    ///    writer.close().map_err(|e| format!("Lỗi đóng & ghi Footer Parquet: {e}"))?;
    ///    ```
    /// 5. Tính `raw_json_bytes = serde_json::to_vec(records).map(|b| b.len()).unwrap_or(0);`,
    ///    đọc `parquet_bytes = std::fs::metadata(path_ref).map(|m| m.len() as usize).unwrap_or(1);`,
    ///    tính `compression_ratio = ((raw_json_bytes as f64 / parquet_bytes.max(1) as f64) * 100.0).round() / 100.0;`,
    ///    và trả về `Ok(ArchiveStats { rows_archived: records.len(), raw_json_bytes, parquet_bytes, compression_ratio, output_path: path_ref.display().to_string() })`.
    pub fn archive_to_parquet(
        records: &[AuditRecord],
        output_path: impl AsRef<Path>,
    ) -> Result<ArchiveStats, String> {
        if records.is_empty() {
            return Err("Không có bản ghi nào để nén Parquet".to_string());
        }
        let batch = Self::build_record_batch(records)?;
        let raw_json_bytes = serde_json::to_vec(records).map(|b| b.len()).unwrap_or(0);
        Self::write_batch_zstd_parquet(&batch, raw_json_bytes, records.len(), output_path.as_ref())
    }

    /// Chuyển đổi mảng `CloudTrailRawRecord` sang `RecordBatch` (10 cột) phục vụ bảng Athena `cloudtrail_raw`.
    pub fn build_cloudtrail_record_batch(
        records: &[CloudTrailRawRecord],
    ) -> Result<RecordBatch, String> {
        let schema = Schema::new(vec![
            Field::new("event_id", DataType::Utf8, false),
            Field::new("event_time", DataType::Utf8, false),
            Field::new("aws_region", DataType::Utf8, false),
            Field::new("event_source", DataType::Utf8, false),
            Field::new("event_name", DataType::Utf8, false),
            Field::new("source_ip_address", DataType::Utf8, false),
            Field::new("user_type", DataType::Utf8, false),
            Field::new("user_identity_arn", DataType::Utf8, false),
            Field::new("error_code", DataType::Utf8, true),
            Field::new("request_parameters", DataType::Utf8, true),
        ]);

        let columns: Vec<ArrayRef> = vec![
            Arc::new(StringArray::from(
                records
                    .iter()
                    .map(|r| r.event_id.as_str())
                    .collect::<Vec<_>>(),
            )),
            Arc::new(StringArray::from(
                records
                    .iter()
                    .map(|r| r.event_time.as_str())
                    .collect::<Vec<_>>(),
            )),
            Arc::new(StringArray::from(
                records
                    .iter()
                    .map(|r| r.aws_region.as_str())
                    .collect::<Vec<_>>(),
            )),
            Arc::new(StringArray::from(
                records
                    .iter()
                    .map(|r| r.event_source.as_str())
                    .collect::<Vec<_>>(),
            )),
            Arc::new(StringArray::from(
                records
                    .iter()
                    .map(|r| r.event_name.as_str())
                    .collect::<Vec<_>>(),
            )),
            Arc::new(StringArray::from(
                records
                    .iter()
                    .map(|r| r.source_ip_address.as_str())
                    .collect::<Vec<_>>(),
            )),
            Arc::new(StringArray::from(
                records
                    .iter()
                    .map(|r| r.user_type.as_str())
                    .collect::<Vec<_>>(),
            )),
            Arc::new(StringArray::from(
                records
                    .iter()
                    .map(|r| r.user_identity_arn.as_str())
                    .collect::<Vec<_>>(),
            )),
            Arc::new(StringArray::from(
                records
                    .iter()
                    .map(|r| r.error_code.as_deref())
                    .collect::<Vec<_>>(),
            )),
            Arc::new(StringArray::from(
                records
                    .iter()
                    .map(|r| r.request_parameters.as_deref())
                    .collect::<Vec<_>>(),
            )),
        ];

        RecordBatch::try_new(Arc::new(schema), columns)
            .map_err(|e| format!("Lỗi dựng CloudTrail Arrow RecordBatch: {e}"))
    }

    /// Nén danh sách sự kiện CloudTrail gốc thành file Apache Parquet chuẩn Zstd cho Amazon Athena.
    pub fn archive_cloudtrail_to_parquet(
        records: &[CloudTrailRawRecord],
        output_path: impl AsRef<Path>,
    ) -> Result<ArchiveStats, String> {
        if records.is_empty() {
            return Err("Không có bản ghi CloudTrail nào để nén Parquet".to_string());
        }
        let batch = Self::build_cloudtrail_record_batch(records)?;
        let raw_json_bytes = serde_json::to_vec(records).map(|b| b.len()).unwrap_or(0);
        Self::write_batch_zstd_parquet(&batch, raw_json_bytes, records.len(), output_path.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn test_cold_parquet_zstd_writes_valid_compressed_file() {
        let records: Vec<AuditRecord> = (0..200)
            .map(|i| AuditRecord {
                event_id: format!("evt-parq-{i:04}"),
                timestamp: "2026-11-30T00:00:00Z".to_string(),
                host: "WEB-PROD-01".to_string(),
                verdict: if i % 5 == 0 {
                    "TRUE_POSITIVE".to_string()
                } else {
                    "BENIGN_PROBE".to_string()
                },
                priority: if i % 5 == 0 {
                    "CRITICAL".to_string()
                } else {
                    "LOW".to_string()
                },
                confidence_score: 0.95,
                mitre_technique: "T1190".to_string(),
                summary: "Phát hiện lưu lượng quét hoặc tấn công SQL Injection qua cổng 80"
                    .to_string(),
                tier_resolved: "tier0_fast".to_string(),
                pii_masked: false,
                latency_ms: 0.05,
                analyst_override: None,
                analyst_note: None,
            })
            .collect();

        let tmp_path = std::env::temp_dir().join("eldreda_phase5_test.parquet");
        let stats = ColdParquetArchiver::archive_to_parquet(&records, &tmp_path)
            .expect("Xuất Cold Parquet Zstd phải thành công");

        assert_eq!(stats.rows_archived, 200);
        assert!(stats.parquet_bytes > 0);
        assert!(
            stats.compression_ratio > 3.0,
            "Parquet Zstd phải nén tốt hơn 3x so với JSON gốc, đo được: {}x",
            stats.compression_ratio
        );

        let mut magic = [0_u8; 4];
        File::open(&tmp_path)
            .unwrap()
            .read_exact(&mut magic)
            .unwrap();
        assert_eq!(
            &magic, b"PAR1",
            "File Parquet chuẩn bắt buộc mở đầu bằng magic bytes PAR1"
        );

        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn test_cloudtrail_raw_parquet_zstd_writes_valid_file() {
        let records: Vec<CloudTrailRawRecord> = (0..50)
            .map(|i| CloudTrailRawRecord {
                event_id: format!("ct-parq-{i:03}"),
                event_time: "2026-12-04T04:10:00Z".to_string(),
                aws_region: "ap-southeast-1".to_string(),
                event_source: "s3.amazonaws.com".to_string(),
                event_name: "GetObject".to_string(),
                source_ip_address: "10.20.4.15".to_string(),
                user_type: "AssumedRole".to_string(),
                user_identity_arn: "arn:aws:sts::492810394821:assumed-role/eks-worker/pod-1"
                    .to_string(),
                error_code: if i % 10 == 0 {
                    Some("AccessDenied".to_string())
                } else {
                    None
                },
                request_parameters: Some("bucketName=corp-fin-settlement-logs".to_string()),
            })
            .collect();

        let tmp_path = std::env::temp_dir().join("eldreda_cloudtrail_raw_test.parquet");
        let stats = ColdParquetArchiver::archive_cloudtrail_to_parquet(&records, &tmp_path)
            .expect("Xuất CloudTrail Raw Parquet Zstd phải thành công");

        assert_eq!(stats.rows_archived, 50);
        assert!(stats.parquet_bytes > 0);

        let mut magic = [0_u8; 4];
        File::open(&tmp_path)
            .unwrap()
            .read_exact(&mut magic)
            .unwrap();
        assert_eq!(&magic, b"PAR1");

        let _ = std::fs::remove_file(&tmp_path);
    }
}
