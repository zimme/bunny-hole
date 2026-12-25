//! Purpose-separated, length-delimited owner proof messages.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::identity::{EnrollmentId, Entropy, EntropyUnavailable, PublicKey, hex, push_bytes};
use crate::store::EnrollmentView;

/// Distinct from every device message tag (`carrothole/enrollment-*`,
/// `carrothole/host-*`, descriptor): a device proof can never parse as an owner proof.
const OWNER_PROOF_TAG: &[u8] = b"carrothole/owner-proof/v2";
const OBJECT_DIGEST_TAG: &[u8] = b"carrothole/owner-object/v1";

/// What a proof is for. Part of every signed message and WebAuthn challenge.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Purpose {
    /// Passkey sign-in that creates a session. Carries no command.
    SignIn,
    /// WebAuthn credential creation authorized by an earlier owner proof.
    Register,
    /// One owner write: action, object digest and expected revision.
    Command,
    /// Offline owner key only: revoke every passkey and open a registration.
    Recovery,
}

impl Purpose {
    pub fn tag(&self) -> &'static [u8] {
        self.as_str().as_bytes()
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SignIn => "sign-in",
            Self::Register => "register",
            Self::Command => "command",
            Self::Recovery => "recovery",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        [Self::SignIn, Self::Register, Self::Command, Self::Recovery]
            .into_iter()
            .find(|p| p.as_str() == text)
    }
}

/// Owner actions. The wire names are stable and appear in proofs and audit records.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OwnerAction {
    ApproveEnrollment,
    RevokeEnrollment,
    /// Create, change or revoke a durable grant (A04).
    ChangeGrant,
    /// Confirm one exact pending route request (A04).
    ConfirmRequest,
    /// Deny one exact pending route request (A04).
    DenyRequest,
    RegisterPasskey,
    RemovePasskey,
    /// Offline-key recovery: revoke all passkeys and sessions.
    RecoverAccess,
}

impl OwnerAction {
    pub const ALL: [Self; 8] = [
        Self::ApproveEnrollment,
        Self::RevokeEnrollment,
        Self::ChangeGrant,
        Self::ConfirmRequest,
        Self::DenyRequest,
        Self::RegisterPasskey,
        Self::RemovePasskey,
        Self::RecoverAccess,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ApproveEnrollment => "enrollment.approve",
            Self::RevokeEnrollment => "enrollment.revoke",
            Self::ChangeGrant => "grant.change",
            Self::ConfirmRequest => "request.confirm",
            Self::DenyRequest => "request.deny",
            Self::RegisterPasskey => "passkey.register",
            Self::RemovePasskey => "passkey.remove",
            Self::RecoverAccess => "access.recover",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.as_str() == text)
    }
}

/// SHA-256 digest of an immutable object's canonical encoding. Data, not authority.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct ObjectDigest(pub [u8; 32]);

impl ObjectDigest {
    /// Digest of `canonical` bytes under a kind label, both length delimited.
    pub fn of(kind: &str, canonical: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update((OBJECT_DIGEST_TAG.len() as u32).to_be_bytes());
        h.update(OBJECT_DIGEST_TAG);
        h.update((kind.len() as u32).to_be_bytes());
        h.update(kind.as_bytes());
        h.update((canonical.len() as u64).to_be_bytes());
        h.update(canonical);
        Self(h.finalize().into())
    }

    /// The immutable identity of an enrollment shown on the approval screen: ID,
    /// device key, label and verification phrase. Status is not included; the
    /// expected revision covers state.
    pub fn enrollment(view: &EnrollmentView) -> Self {
        Self::enrollment_parts(&view.id, &view.device, &view.label, view.phrase.as_str())
    }

    fn enrollment_parts(id: &EnrollmentId, device: &PublicKey, label: &str, phrase: &str) -> Self {
        let mut m = Vec::new();
        push_bytes(&mut m, id.as_bytes());
        push_bytes(&mut m, device.as_bytes());
        push_bytes(&mut m, label.as_bytes());
        push_bytes(&mut m, phrase.as_bytes());
        Self::of("enrollment", &m)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for ObjectDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectDigest({})", hex(&self.0))
    }
}

/// Everything a proof binds besides host, nonce and expiry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProofScope {
    pub purpose: Purpose,
    pub action: Option<OwnerAction>,
    pub subject: Option<ObjectDigest>,
    pub revision: u64,
}

/// Random opaque ceremony identifier, rendered `cer_` + 32 hex digits. Naming a
/// ceremony grants nothing: finishing it needs the proof for its stored scope.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct CeremonyId(pub(crate) [u8; 16]);

impl CeremonyId {
    pub(crate) fn random(entropy: &mut dyn Entropy) -> Result<Self, EntropyUnavailable> {
        let mut id = [0; 16];
        entropy.fill(&mut id)?;
        Ok(Self(id))
    }

    pub fn parse(text: &str) -> Option<Self> {
        let digits = text.strip_prefix("cer_")?;
        if digits.len() != 32
            || !digits
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        let mut id = [0; 16];
        for (i, out) in id.iter_mut().enumerate() {
            *out = u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(Self(id))
    }
}

impl fmt::Display for CeremonyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cer_{}", hex(&self.0))
    }
}

impl fmt::Debug for CeremonyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A challenge for the offline owner key. The client should recompute the message
/// with [`owner_proof_message`] from the scope it intends to authorize and the host
/// key it pinned, rather than sign bytes chosen by the server.
#[derive(Clone, Eq, PartialEq)]
pub struct ProofRequest {
    pub ceremony: CeremonyId,
    pub scope: ProofScope,
    pub nonce: [u8; 32],
    pub expires_at: u64,
}

impl ProofRequest {
    pub fn message(&self, host: &PublicKey) -> Vec<u8> {
        owner_proof_message(host, &self.scope, &self.nonce, self.expires_at)
    }
}

impl fmt::Debug for ProofRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProofRequest")
            .field("ceremony", &self.ceremony)
            .field("scope", &self.scope)
            .field("nonce", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Exact bytes the offline owner key signs, binding the compact 32-byte host
/// fingerprint digest so interactive terminal challenges stay small. Every field
/// is length delimited and present, so no two distinct scopes share an encoding.
pub fn owner_proof_message_for_host_digest(
    host_digest: &[u8; 32],
    scope: &ProofScope,
    nonce: &[u8; 32],
    expires_at: u64,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(256);
    push_bytes(&mut m, OWNER_PROOF_TAG);
    push_bytes(&mut m, scope.purpose.tag());
    push_bytes(&mut m, host_digest);
    push_bytes(&mut m, scope.action.map_or("", |a| a.as_str()).as_bytes());
    push_bytes(&mut m, scope.subject.as_ref().map_or(&[][..], |d| &d.0[..]));
    push_bytes(&mut m, &scope.revision.to_be_bytes());
    push_bytes(&mut m, nonce);
    push_bytes(&mut m, &expires_at.to_be_bytes());
    m
}

/// Exact bytes the offline owner key signs for a full host public key.
pub fn owner_proof_message(
    host: &PublicKey,
    scope: &ProofScope,
    nonce: &[u8; 32],
    expires_at: u64,
) -> Vec<u8> {
    owner_proof_message_for_host_digest(
        &crate::identity::host_fingerprint_digest(host),
        scope,
        nonce,
        expires_at,
    )
}

/// The WebAuthn challenge for a proof message: its SHA-256.
pub fn webauthn_challenge(message: &[u8]) -> [u8; 32] {
    Sha256::digest(message).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashboard_enrollment_subject_matches_browser() {
        let id = EnrollmentId::parse("enr_00112233445566778899aabbccddeeff").unwrap();
        let mut raw = vec![0u8; crate::identity::PUBLIC_KEY_LEN];
        raw[..32].copy_from_slice(&[
            255, 226, 21, 236, 34, 22, 21, 33, 96, 43, 12, 232, 195, 50, 185, 174, 36, 48, 199,
            167, 243, 218, 102, 95, 239, 120, 81, 103, 6, 104, 42, 220,
        ]);
        let device = PublicKey::from_slice(&raw).unwrap();
        let digest = ObjectDigest::enrollment_parts(&id, &device, "laptop", "41c9-1be2-2393-71a8");
        use crate::policy::{GrantScope, GrantSpec, Hostname, PortRange, approval_digest};
        let scopes = [
            GrantScope::Http(Hostname::parse("app.example.com").unwrap()),
            GrantScope::Tcp(PortRange::new(8000, 8000).unwrap()),
        ];
        let grants = scopes.map(|scope| GrantSpec {
            scope,
            consent: crate::Consent::Confirm,
            private_network: false,
            persistent: false,
            max_lifetime: 3600,
            quota: 1,
            expires_at: 1800000000,
        });
        assert_eq!(
            hex(crate::policy::access_extension_digest(digest, &id, &grants).as_bytes()),
            "84e31aa005bccf71ec3dbf4a3897aad39d2453082cd0c77269d522f874342ddd"
        );
        assert_eq!(
            hex(approval_digest(digest, &id, &grants).as_bytes()),
            "faf160ef498e378797c4f63ab6c514c66c8106b6176ca7aacabc6666ecd9321f"
        );
        assert_eq!(
            hex(digest.as_bytes()),
            "2bcc094af98d541a5edd02ed9b8c2f9731040f8b2539406023cd4b306ef458cb"
        );
    }
}
