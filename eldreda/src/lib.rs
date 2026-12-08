//! Thư viện lõi của **Eldreda v3.0** — tổ chức theo 5 miền nghiệp vụ (Domain-Driven Modules).
//! Trong Rust, `lib.rs` là gốc của crate thư viện; từ khóa `pub mod` giúp các module và `main.rs` dùng chung cấu trúc lõi.

pub mod domain;
pub mod ingest;
pub mod detection;
pub mod ai;
pub mod storage;
