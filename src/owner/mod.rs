//! Owner access (A03). This module is the only code that may mint a
//! [`VerifiedOwner`] or a [`VerifiedOwnerCommand`], and only after verifying a fresh
//! owner proof against a one-use challenge it issued and then consumed atomically.
//!
//! Two proof kinds exist:
//!
//! - **Offline owner key.** A hybrid Ed25519 + ML-DSA-65 key whose commitment is
//!   configured at deployment ([`crate::config::OWNER_PUBLIC_KEY`]) and whose
//!   private key is held by a human-operated client. It signs the purpose-separated,
//!   length-delimited [`owner_proof_message`] directly. It authorizes recovery
//!   (first passkey, or after losing every passkey) and owner commands without a browser.
//! - **Passkeys.** WebAuthn credentials with required user verification, exact
//!   management origin and RP ID. The WebAuthn challenge is the SHA-256 of the same
//!   proof message ([`webauthn_challenge`]), so an assertion is bound to host,
//!   purpose, action, object digest, revision, nonce and expiry exactly as a key proof.
//!
//! Every message starts with a tag no device message uses, followed by a purpose tag,
//! so a device proof, or an owner proof for another purpose, never verifies here.
//!
//! Browser sessions are server-side, short and rotating. Writes require the session
//! cookie, the session's CSRF token, the exact management `Origin`, and a fresh proof
//! for the exact command. The HTTP layer (A07) uses the pure helpers in this module
//! ([`session_cookie`], [`check_origin`]) and never parses proofs itself.

mod cbor;
mod proof;
mod service;
mod session;
mod webauthn;

pub use proof::{
    CeremonyId, ObjectDigest, OwnerAction, ProofRequest, ProofScope, Purpose, owner_proof_message,
    owner_proof_message_for_host_digest, webauthn_challenge,
};
pub(crate) use service::credential_digest;
pub use service::{
    AUDIT_RETENTION, AuditRecord, Bootstrap, CHALLENGE_LIFETIME, CredentialView,
    MAX_AUDIT_FAILURES, MAX_UNBOUND_CHALLENGES, NewSession, OwnerAuthority, SessionCheck,
};
pub use session::{
    CsrfToken, ReadSession, SESSION_ABSOLUTE, SESSION_COOKIE, SESSION_IDLE, SESSION_ROTATE,
    SessionToken, WriteSession, check_origin, clear_session_cookie, session_cookie,
};
pub use webauthn::{
    Assertion, Attestation, COSE_EDDSA, COSE_ES256, CreationOptions, RelyingParty, RequestOptions,
};

use std::fmt;

use crate::store::StoreError;

/// Proof that the owner was authenticated for the current request. The private
/// field makes it impossible to construct outside this module. It carries no
/// bearer authority and cannot be serialized or cloned.
#[derive(Debug)]
pub struct VerifiedOwner {
    _sealed: Sealed,
}

#[derive(Debug)]
struct Sealed;

impl VerifiedOwner {
    /// The single production constructor, called only after proof verification.
    pub(in crate::owner) fn after_owner_verification() -> Self {
        Self { _sealed: Sealed }
    }

    /// Crate unit tests stand in for A03 here.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        Self::after_owner_verification()
    }
}

/// An owner command whose fresh proof was verified against a consumed one-use
/// challenge. It names the immutable object digest (`subject`), the action and the
/// revision the owner saw. The consumer (A04) must, inside its mutation transaction,
/// look up the object, recompute its canonical digest, require equality with
/// [`subject`](Self::subject), require [`expected_revision`](Self::expected_revision)
/// to be current, require the [`signer`](Self::signer) passkey (when one signed) to
/// still be active, and then consume the command by value. Not `Clone`, not
/// serializable, constructible only here.
#[derive(Debug)]
pub struct VerifiedOwnerCommand {
    owner: VerifiedOwner,
    subject: ObjectDigest,
    action: OwnerAction,
    expected_revision: u64,
    signer: CommandSigner,
    /// The owner session the passkey proof was made in, if any.
    session: Option<[u8; 16]>,
}

/// Which owner proof authorized a [`VerifiedOwnerCommand`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandSigner {
    /// The offline owner key bound at bootstrap.
    OwnerKey,
    /// The passkey with this credential digest (as in `CredentialView::digest`).
    Passkey(ObjectDigest),
}

impl VerifiedOwnerCommand {
    pub(in crate::owner) fn after_owner_verification(
        subject: ObjectDigest,
        action: OwnerAction,
        expected_revision: u64,
        signer: CommandSigner,
        session: Option<[u8; 16]>,
    ) -> Self {
        Self {
            owner: VerifiedOwner::after_owner_verification(),
            subject,
            action,
            expected_revision,
            signer,
            session,
        }
    }

    /// The proof that authorized this command. For a passkey, the consumer must
    /// recheck inside its own transaction that the credential is still active (see
    /// `OwnerAuthority::signer_is_active`): a passkey revoked after verification must
    /// not authorize a later mutation.
    pub fn signer(&self) -> CommandSigner {
        self.signer
    }

    pub(in crate::owner) fn session(&self) -> Option<[u8; 16]> {
        self.session
    }

    pub fn subject(&self) -> &ObjectDigest {
        &self.subject
    }

    pub fn action(&self) -> OwnerAction {
        self.action
    }

    pub fn expected_revision(&self) -> u64 {
        self.expected_revision
    }

    /// The owner capability for store methods that take [`VerifiedOwner`].
    pub fn owner(&self) -> &VerifiedOwner {
        &self.owner
    }
}

/// Owner access failures. Display never includes a presented value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerError {
    /// The owner key equals the host signing key (role confusion).
    OwnerKeyIsHostKey,
    InvalidRelyingParty,
    /// Unknown, expired, already consumed, or bound to another session. Deliberately
    /// one variant.
    UnknownCeremony,
    /// The ceremony was issued for another purpose, verifier or action.
    WrongPurpose,
    /// The owner key signature does not verify for this exact challenge.
    BadProof,
    /// `clientDataJSON` names another type or challenge.
    WrongChallenge,
    MissingOrigin,
    WrongOrigin,
    CrossOrigin,
    WrongRpId,
    UserPresence,
    UserVerification,
    BadSignature,
    /// The authenticator counter did not advance (possible cloned authenticator).
    CounterRegression,
    UnknownCredential,
    RevokedCredential,
    DuplicateCredential,
    WrongUser,
    UnsupportedAlgorithm,
    Malformed,
    /// The command's expected revision or object digest is no longer current.
    StaleRevision,
    /// The per-purpose pool of pending unauthenticated challenges is full. Nothing
    /// was evicted; retry after a pending challenge expires or is used.
    Busy,
    NoSession,
    Csrf,
    EntropyUnavailable,
    Store(StoreError),
}

impl OwnerError {
    /// Stable, value-free name recorded in audit events.
    pub fn code(&self) -> &'static str {
        match self {
            Self::OwnerKeyIsHostKey => "owner-key-is-host-key",
            Self::InvalidRelyingParty => "invalid-relying-party",
            Self::UnknownCeremony => "unknown-ceremony",
            Self::WrongPurpose => "wrong-purpose",
            Self::BadProof => "bad-proof",
            Self::WrongChallenge => "wrong-challenge",
            Self::MissingOrigin => "missing-origin",
            Self::WrongOrigin => "wrong-origin",
            Self::CrossOrigin => "cross-origin",
            Self::WrongRpId => "wrong-rp-id",
            Self::UserPresence => "user-presence",
            Self::UserVerification => "user-verification",
            Self::BadSignature => "bad-signature",
            Self::CounterRegression => "counter-regression",
            Self::UnknownCredential => "unknown-credential",
            Self::RevokedCredential => "revoked-credential",
            Self::DuplicateCredential => "duplicate-credential",
            Self::WrongUser => "wrong-user",
            Self::UnsupportedAlgorithm => "unsupported-algorithm",
            Self::Malformed => "malformed",
            Self::StaleRevision => "stale-revision",
            Self::Busy => "busy",
            Self::NoSession => "no-session",
            Self::Csrf => "csrf",
            Self::EntropyUnavailable => "entropy-unavailable",
            Self::Store(_) => "store",
        }
    }
}

impl fmt::Display for OwnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(e) => e.fmt(f),
            other => write!(f, "owner access rejected: {}", other.code()),
        }
    }
}

impl std::error::Error for OwnerError {}

impl From<StoreError> for OwnerError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<rusqlite::Error> for OwnerError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(error.into())
    }
}
