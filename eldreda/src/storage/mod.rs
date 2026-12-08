//! Phase 5 & Stage 3: Tiered Storage — Hot SQLite HITL (`rusqlite`),
//! Cold Apache Parquet Zstd (`arrow-array`/`parquet`), Prometheus Metrics & AWS S3/Athena Lakehouse.

pub mod athena;
pub mod metrics;
pub mod parquet;
pub mod sqlite;
