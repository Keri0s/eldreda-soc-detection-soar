//! Phase 3: Axum Gzip Ingest (`flate2`), `DashMap` Sliding-Window Dedup,
//! PriorityQueue (`P0 > P1 > P2`) & Cross-Source Attack Chain Correlator.

pub mod api;
pub mod auth;
pub mod correlator;
pub mod dedup;
pub mod queue;
pub mod real_cloudtrail;
pub mod worker;
