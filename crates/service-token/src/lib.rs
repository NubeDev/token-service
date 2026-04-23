//! Claim-lifecycle service functions — transport-agnostic business logic.
//!
//! All functions are generic over `S: ClaimStore` so neither `blockd` nor
//! `block-agent` leaks storage-layer types into this crate. Each consumer
//! implements [`ClaimStore`] for its own state struct and calls these
//! functions from its handlers.
//!
//! Rule I compliance: every function does *only* business logic. No HTTP
//! types, no Axum, no SQL. The caller extracts inputs, calls a function
//! here, maps the result to a wire DTO, and returns.

use domain_token::{ClaimServiceError, ClaimState, ClaimStore};
use token_crypto as crypto;

// ── Public output types ────────────────────────────────────────────────────────

/// Result of a successful one-shot claim transition.
#[derive(Debug)]
pub struct ClaimOutput {
    /// Validated and trimmed owner string supplied by the caller.
    pub owner: String,
    /// One-time bearer owner token. Store or display — never persisted raw.
    pub owner_token: String,
}

// ── Service functions ──────────────────────────────────────────────────────────

/// Ensure a pending claim token exists for an unclaimed device.
///
/// No-ops if the device is already claimed or if a pending token is
/// already present. Writes a fresh token via [`ClaimStore::write_pending_token`]
/// only when both checks pass. Designed to be called on every startup.
pub fn ensure_claim_pending<S>(store: &S) -> Result<(), S::Err>
where
    S: ClaimStore,
{
    if store.is_claimed()? {
        return Ok(());
    }
    if store.read_pending_token()?.is_some() {
        return Ok(());
    }
    let token = crypto::generate();
    store.write_pending_token(&token)?;
    Ok(())
}

/// Regenerate the pending claim token unconditionally.
///
/// Used by factory-reset flows to reopen the claim window. Returns the
/// newly generated token so callers can log its location without needing
/// to read it back.
pub fn regenerate_claim_pending<S>(store: &S) -> Result<String, S::Err>
where
    S: ClaimStore,
{
    let token = crypto::generate();
    store.write_pending_token(&token)?;
    Ok(token)
}

/// Verify a presented owner token against the stored SHA-256 digest.
///
/// Does not touch storage — pure crypto comparison. Returns `true` on
/// a constant-time match. Callers must hold a `Claimed` record with the
/// `owner_token_hash` field populated before calling this.
pub fn owner_token_matches(owner_token_hash: &str, presented: &str) -> bool {
    let presented_hash = crypto::digest_hex(presented);
    crypto::constant_time_eq_hex(&presented_hash, owner_token_hash)
}

/// Run the complete one-shot claim transition.
///
/// Steps:
/// 1. Reject if the device is already claimed (`AlreadyClaimed`).
/// 2. Load and verify the pending claim token (`NoPending` / `Unauthorized`).
/// 3. Validate `owner` length (1–128 chars, `InvalidOwner`).
/// 4. Generate a new owner token + hash it.
/// 5. Write the claimed record via the store.
/// 6. Consume (delete) the pending token.
///
/// On success the pending token is consumed so no second claim can succeed.
pub fn claim_once<S>(
    store: &S,
    claim_token: &str,
    owner: &str,
    epoch: u32,
) -> Result<ClaimOutput, ClaimServiceError<S::Err>>
where
    S: ClaimStore,
{
    if store
        .is_claimed()
        .map_err(ClaimServiceError::Store)?
    {
        return Err(ClaimServiceError::AlreadyClaimed);
    }

    let pending = store
        .read_pending_token()
        .map_err(ClaimServiceError::Store)?
        .ok_or(ClaimServiceError::NoPending)?;

    // Constant-time comparison — avoid timing oracle on the pending token.
    if !crypto::constant_time_eq_bytes(pending.as_bytes(), claim_token.as_bytes()) {
        return Err(ClaimServiceError::Unauthorized);
    }

    let owner = owner.trim().to_string();
    if owner.is_empty() || owner.len() > 128 {
        return Err(ClaimServiceError::InvalidOwner(
            "owner must be 1..=128 chars".into(),
        ));
    }

    let owner_token = crypto::generate();
    let owner_token_hash = crypto::digest_hex(&owner_token);
    let claim_id = crypto::generate();

    store
        .write_claimed(&owner, &owner_token_hash, &claim_id, epoch)
        .map_err(ClaimServiceError::Store)?;
    store
        .consume_pending_token()
        .map_err(ClaimServiceError::Store)?;

    Ok(ClaimOutput { owner, owner_token })
}

// ── Helpers read from domain ───────────────────────────────────────────────────

/// Map a raw `(is_claimed: bool)` value to the domain enum used by DTOs.
pub fn claim_state_from_bool(is_claimed: bool) -> ClaimState {
    if is_claimed {
        ClaimState::Claimed
    } else {
        ClaimState::Unclaimed
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::convert::Infallible;

    use super::*;
    use domain_token::ClaimStore;

    // ── In-memory fake store for unit tests ───────────────────────────────────

    #[derive(Default)]
    struct FakeStore {
        claimed: Cell<bool>,
        pending: std::cell::RefCell<Option<String>>,
        last_owner: std::cell::RefCell<Option<String>>,
    }

    impl ClaimStore for FakeStore {
        type Err = Infallible;

        fn is_claimed(&self) -> Result<bool, Infallible> {
            Ok(self.claimed.get())
        }
        fn read_pending_token(&self) -> Result<Option<String>, Infallible> {
            Ok(self.pending.borrow().clone())
        }
        fn write_pending_token(&self, token: &str) -> Result<(), Infallible> {
            *self.pending.borrow_mut() = Some(token.to_string());
            Ok(())
        }
        fn consume_pending_token(&self) -> Result<(), Infallible> {
            *self.pending.borrow_mut() = None;
            Ok(())
        }
        fn write_claimed(
            &self,
            owner: &str,
            _owner_token_hash: &str,
            _claim_id: &str,
            _epoch: u32,
        ) -> Result<(), Infallible> {
            self.claimed.set(true);
            *self.last_owner.borrow_mut() = Some(owner.to_string());
            Ok(())
        }
    }

    #[test]
    fn ensure_claim_pending_writes_token_when_none_exists() {
        let store = FakeStore::default();
        assert!(store.pending.borrow().is_none());
        ensure_claim_pending(&store).unwrap();
        assert!(store.pending.borrow().is_some());
    }

    #[test]
    fn ensure_claim_pending_is_idempotent() {
        let store = FakeStore::default();
        ensure_claim_pending(&store).unwrap();
        let first = store.pending.borrow().clone().unwrap();
        ensure_claim_pending(&store).unwrap();
        let second = store.pending.borrow().clone().unwrap();
        assert_eq!(first, second, "should not overwrite an existing pending token");
    }

    #[test]
    fn ensure_claim_pending_no_ops_when_already_claimed() {
        let store = FakeStore {
            claimed: Cell::new(true),
            ..FakeStore::default()
        };
        ensure_claim_pending(&store).unwrap();
        assert!(store.pending.borrow().is_none());
    }

    #[test]
    fn regenerate_creates_distinct_tokens() {
        let store = FakeStore::default();
        let first = regenerate_claim_pending(&store).unwrap();
        let second = regenerate_claim_pending(&store).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn owner_token_matches_correct_token() {
        let token = crypto::generate();
        let hash = crypto::digest_hex(&token);
        assert!(owner_token_matches(&hash, &token));
    }

    #[test]
    fn owner_token_matches_rejects_wrong_token() {
        let token = crypto::generate();
        let hash = crypto::digest_hex(&token);
        let other = crypto::generate();
        assert!(!owner_token_matches(&hash, &other));
    }

    #[test]
    fn claim_once_succeeds_with_correct_token() {
        let store = FakeStore::default();
        ensure_claim_pending(&store).unwrap();
        let pending = store.pending.borrow().clone().unwrap();
        let out = claim_once(&store, &pending, "alice", 1).unwrap();
        assert_eq!(out.owner, "alice");
        assert_eq!(out.owner_token.len(), 43);
        // Pending token must be consumed.
        assert!(store.pending.borrow().is_none());
    }

    #[test]
    fn claim_once_rejects_wrong_token() {
        let store = FakeStore::default();
        ensure_claim_pending(&store).unwrap();
        let err = claim_once(&store, "wrong-token", "alice", 1).unwrap_err();
        assert!(matches!(err, ClaimServiceError::Unauthorized));
    }

    #[test]
    fn claim_once_rejects_second_claim() {
        let store = FakeStore::default();
        ensure_claim_pending(&store).unwrap();
        let pending = store.pending.borrow().clone().unwrap();
        claim_once(&store, &pending, "alice", 1).unwrap();
        // Re-generate so there is a token again, but device is claimed.
        regenerate_claim_pending(&store).unwrap();
        let pending2 = store.pending.borrow().clone().unwrap();
        let err = claim_once(&store, &pending2, "bob", 2).unwrap_err();
        assert!(matches!(err, ClaimServiceError::AlreadyClaimed));
    }

    #[test]
    fn claim_once_rejects_empty_owner() {
        let store = FakeStore::default();
        ensure_claim_pending(&store).unwrap();
        let pending = store.pending.borrow().clone().unwrap();
        let err = claim_once(&store, &pending, "   ", 1).unwrap_err();
        assert!(matches!(err, ClaimServiceError::InvalidOwner(_)));
    }
}
