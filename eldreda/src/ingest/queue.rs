use crate::detection::sigma::SigmaMatch;
use crate::domain::NormalizedSecurityEvent;
use crate::ingest::correlator::CorrelatedIncident;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Mutex;

/// Mức ưu tiên xử lý trong hàng đợi SOC: `P0Critical (0)` luôn vượt lên trước `P1High (1)` và `P2Normal (2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Priority {
    P0Critical = 0,
    P1High = 1,
    P2Normal = 2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrioritizedAlert {
    pub priority: Priority,
    pub seq: u64,
    pub event: NormalizedSecurityEvent,
    pub sigma_matches: Vec<SigmaMatch>,
    pub correlated_incident: Option<CorrelatedIncident>,
}

impl PartialEq for PrioritizedAlert {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.seq == other.seq
    }
}

impl Eq for PrioritizedAlert {}

/// `std::collections::BinaryHeap` trong Rust mặc định là Max-Heap (lấy phần tử LỚN nhất ra trước).
/// Do `P0Critical = 0 < P2Normal = 2`, ta đảo chiều so sánh (`other.cmp(self)`) để:
/// - Giá trị `priority` nhỏ hơn (`P0 = 0`) được coi là LỚN hơn và pop ra trước tiên.
/// - Nếu cùng mức ưu tiên, `seq` nhỏ hơn (vào trước) sẽ ra trước (giữ thứ tự FIFO).
impl Ord for PrioritizedAlert {
    fn cmp(&self, other: &Self) -> Ordering {
        (other.priority as u8)
            .cmp(&(self.priority as u8))
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for PrioritizedAlert {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Hàng đợi ưu tiên Thread-Safe cho Worker Triage (`P0 > P1 > P2`).
pub struct PriorityAlertQueue {
    heap: Mutex<BinaryHeap<PrioritizedAlert>>,
    next_seq: AtomicU64,
    max_len: usize,
    dropped: AtomicU64,
}

/// Sức chứa mặc định; worker nền (`ingest::worker`) xả queue liên tục nên chỉ đầy khi bị bão.
pub const DEFAULT_QUEUE_CAPACITY: usize = 10_000;

impl PriorityAlertQueue {
    pub fn new() -> Self {
        Self::with_capacity_limit(DEFAULT_QUEUE_CAPACITY)
    }

    pub fn with_capacity_limit(max_len: usize) -> Self {
        Self {
            heap: Mutex::new(BinaryHeap::new()),
            next_seq: AtomicU64::new(0),
            max_len,
            dropped: AtomicU64::new(0),
        }
    }

    /// Số alert bị bỏ vì queue đầy.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(AtomicOrdering::Relaxed)
    }

    pub fn enqueue(
        &self,
        priority: Priority,
        event: NormalizedSecurityEvent,
        sigma_matches: Vec<SigmaMatch>,
        correlated_incident: Option<CorrelatedIncident>,
    ) -> Option<u64> {
        let seq = self.next_seq.fetch_add(1, AtomicOrdering::Relaxed);
        let item = PrioritizedAlert {
            priority,
            seq,
            event,
            sigma_matches,
            correlated_incident,
        };
        let mut guard = self
            .heap
            .lock()
            .expect("PriorityAlertQueue mutex bị poisoned");
        if guard.len() >= self.max_len {
            // Queue đầy: bỏ alert mới thay vì để bộ nhớ tăng vô hạn (lệnh chặn SOAR đã chạy ở ingest).
            self.dropped.fetch_add(1, AtomicOrdering::Relaxed);
            return None;
        }
        guard.push(item);
        Some(seq)
    }

    pub fn pop(&self) -> Option<PrioritizedAlert> {
        let mut guard = self
            .heap
            .lock()
            .expect("PriorityAlertQueue mutex bị poisoned");
        guard.pop()
    }

    pub fn len(&self) -> usize {
        let guard = self
            .heap
            .lock()
            .expect("PriorityAlertQueue mutex bị poisoned");
        guard.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for PriorityAlertQueue {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Severity, WindowsSecurityEvent};
    use chrono::Utc;

    fn dummy_event(id: &str) -> NormalizedSecurityEvent {
        NormalizedSecurityEvent {
            siem_mitre_ids: Vec::new(),
            event_id: id.to_string(),
            timestamp: Utc::now(),
            host: "WEB-PROD-01".to_string(),
            severity: Severity::Info,
            payload: crate::domain::TelemetryPayload::WindowsSecurity(WindowsSecurityEvent {
                host: "WEB-PROD-01".to_string(),
                event_id: 4624,
                target_user: "svc".to_string(),
                src_ip: None,
                logon_type: Some(3),
            }),
        }
    }

    #[test]
    fn test_priority_queue_p0_jumps_ahead_of_p2_and_preserves_fifo() {
        let q = PriorityAlertQueue::new();
        q.enqueue(Priority::P2Normal, dummy_event("low-1"), vec![], None);
        q.enqueue(Priority::P1High, dummy_event("high-1"), vec![], None);
        q.enqueue(Priority::P0Critical, dummy_event("crit-1"), vec![], None);
        q.enqueue(Priority::P0Critical, dummy_event("crit-2"), vec![], None);
        q.enqueue(Priority::P2Normal, dummy_event("low-2"), vec![], None);

        assert_eq!(q.len(), 5);
        assert_eq!(q.pop().unwrap().event.event_id, "crit-1");
        assert_eq!(q.pop().unwrap().event.event_id, "crit-2");
        assert_eq!(q.pop().unwrap().event.event_id, "high-1");
        assert_eq!(q.pop().unwrap().event.event_id, "low-1");
        assert_eq!(q.pop().unwrap().event.event_id, "low-2");
        assert!(q.is_empty());
    }

    #[test]
    fn test_priority_queue_drops_new_alerts_when_full() {
        let q = PriorityAlertQueue::with_capacity_limit(2);
        assert!(q
            .enqueue(Priority::P2Normal, dummy_event("a"), vec![], None)
            .is_some());
        assert!(q
            .enqueue(Priority::P2Normal, dummy_event("b"), vec![], None)
            .is_some());
        assert!(q
            .enqueue(Priority::P0Critical, dummy_event("c"), vec![], None)
            .is_none());
        assert_eq!(q.len(), 2);
        assert_eq!(q.dropped(), 1);
    }
}
