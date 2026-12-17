//! Phase 1–2: Security Harness (`InputSanitizer`, `PIIMasker`), IOC TTL Decay,
//! Detection-as-Code Policy `ArcSwap` Hot-Reload & Multi-Source Sigma Matcher (`RegexSet`).

pub mod attack_ids;
mod attack_revocations;
pub mod authority;
pub mod harness;
pub mod ioc_decay;
pub mod pir;
pub mod policy;
pub mod sigma;
pub mod soar;
