pub mod external_queue;
pub mod git;
pub mod keep_marker;
pub mod lease;
pub mod process;
pub mod t3;
pub mod writers;

use serde::{Deserialize, Serialize};
use std::path::Path;

/// Every activity detector returns one of three states.
/// INVARIANT: ANY `Active` or `Unknown` verdict blocks mutation (fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityState {
    Active,
    Idle,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorVerdict {
    pub detector: String,
    pub state: ActivityState,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorHealth {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// Aggregated fail-closed decision across all detectors for a single candidate path.
pub fn aggregate_verdicts(verdicts: &[DetectorVerdict]) -> ActivityState {
    if verdicts.iter().any(|v| v.state == ActivityState::Active) {
        return ActivityState::Active;
    }
    if verdicts.iter().any(|v| v.state == ActivityState::Unknown) {
        return ActivityState::Unknown;
    }
    ActivityState::Idle
}

/// Returns true if `a` and `b` overlap (same path, ancestor, or descendant).
pub fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

pub fn canonical_or_raw(path: &Path) -> std::path::PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}
