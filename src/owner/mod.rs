//! Owner authentication. A03 owns this module; it is the only code that may mint a
//! [`VerifiedOwner`], and only after verifying a fresh owner proof.

/// Proof that the owner was authenticated for the current request. The private
/// field makes it impossible to construct outside this module. It carries no
/// bearer authority and cannot be serialized.
#[derive(Debug)]
pub struct VerifiedOwner {
    _sealed: Sealed,
}

#[derive(Debug)]
struct Sealed;

impl VerifiedOwner {
    /// The single production constructor. A03 calls it after proof verification.
    #[allow(dead_code)]
    pub(in crate::owner) fn after_owner_verification() -> Self {
        Self { _sealed: Sealed }
    }

    /// Crate unit tests stand in for A03 here.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        Self::after_owner_verification()
    }
}
