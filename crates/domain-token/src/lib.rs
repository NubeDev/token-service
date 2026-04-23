//! Claim-state domain types and the [`ClaimStore`] abstraction.
//!
//! This crate is intentionally dependency-light — no I/O, no tokio, no
//! HTTP. Both `blockd` and `block-agent` implement [`ClaimStore`] against
//! their own storage backends; `service-token` drives the state machine
//! through that trait.

use serde::{Deserialize, Serialize};

// ── Domain types ──────────────────────────────────────────────────────────────

/// High-level first-boot claim state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimState {
    /// Fresh device — claim is still available.
    Unclaimed,
    /// Device has been claimed by an owner.
    Claimed,
}

/// Returns `true` when initial claim can still be performed.
pub fn can_claim(state: ClaimState) -> bool {
    matches!(state, ClaimState::Unclaimed)
}

// ── Transport DTO ─────────────────────────────────────────────────────────────

/// Serialisable summary of claim state for REST responses.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimStatus {
    /// `true` if the device has already been claimed.
    pub claimed: bool,
    /// `true` if first-boot claim can still be performed.
    pub can_claim: bool,
}

/// Build a transport DTO from a domain state value.
pub fn map_claim_status(state: ClaimState) -> ClaimStatus {
    ClaimStatus {
        claimed: matches!(state, ClaimState::Claimed),
        can_claim: can_claim(state),
    }
}

// ── Persistence abstraction ────────────────────────────────────────────────────

/// Synchronous storage abstraction for the claim lifecycle.
///
/// Implementors hold all state transitions — `service-token` only
/// drives the business rules without touching storage directly.
/// Both `blockd` (`AppState`) and `block-agent` implement this trait
/// against their own backends.
pub trait ClaimStore {
    /// The concrete error type returned by all storage operations.
    type Err: std::error::Error + Send + Sync + 'static;

    /// Returns `true` when the device has already been claimed.
    fn is_claimed(&self) -> Result<bool, Self::Err>;

    /// Returns the pending one-time claim token, or `None` when absent.
    fn read_pending_token(&self) -> Result<Option<String>, Self::Err>;

    /// Persist a new pending token (replaces any existing one).
    fn write_pending_token(&self, token: &str) -> Result<(), Self::Err>;

    /// Remove the pending token file / record after a successful claim.
    fn consume_pending_token(&self) -> Result<(), Self::Err>;

    /// Persist a completed claim.
    ///
    /// - `owner` — human-readable owner string (1–128 chars, already validated).
    /// - `owner_token_hash` — SHA-256 hex digest of the generated owner token.
    /// - `claim_id` — unique identifier for this claim event.
    /// - `epoch` — monotonic claim counter; starts at `1`.
    fn write_claimed(
        &self,
        owner: &str,
        owner_token_hash: &str,
        claim_id: &str,
        epoch: u32,
    ) -> Result<(), Self::Err>;
}

// ── Error types ────────────────────────────────────────────────────────────────

/// Errors returned by service-layer functions in `service-token`.
///
/// Generic over `E` so that consumers see precise store error types
/// without boxing.
#[derive(Debug, thiserror::Error)]
pub enum ClaimServiceError<E: std::error::Error + 'static> {
    /// Device is already claimed — the one-shot window has closed.
    #[error("device is already claimed")]
    AlreadyClaimed,
    /// No pending token exists; claim window was never opened or already consumed.
    #[error("no pending claim token")]
    NoPending,
    /// Presented claim token did not match the stored pending token.
    #[error("unauthorized: claim token mismatch")]
    Unauthorized,
    /// `owner` field failed validation.
    #[error("invalid owner: {0}")]
    InvalidOwner(String),
    /// A storage operation failed.
    #[error("store: {0}")]
    Store(#[source] E),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unclaimed_is_claimable() {
        assert!(can_claim(ClaimState::Unclaimed));
    }

    #[test]
    fn claimed_is_not_claimable() {
        assert!(!can_claim(ClaimState::Claimed));
    }

    #[test]
    fn map_claim_status_unclaimed() {
        let dto = map_claim_status(ClaimState::Unclaimed);
        assert!(!dto.claimed);
        assert!(dto.can_claim);
    }

    #[test]
    fn map_claim_status_claimed() {
        let dto = map_claim_status(ClaimState::Claimed);
        assert!(dto.claimed);
        assert!(!dto.can_claim);
    }
}
