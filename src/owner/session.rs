//! Owner session tokens and the pure HTTP-boundary checks A07 applies.
//!
//! The session cookie uses the `__Host-` prefix, so browsers accept it only with
//! `Secure`, `Path=/` and no `Domain`: it is host-only and never reaches an
//! application hostname. The store keeps only SHA-256 digests of session and CSRF
//! tokens.

use std::fmt;

use sha2::{Digest, Sha256};

use super::OwnerError;
use super::webauthn::RelyingParty;
use crate::identity::{Entropy, hex};

pub const SESSION_COOKIE: &str = "__Host-carrothole-owner";
/// A session ends after this many seconds without use.
pub const SESSION_IDLE: u64 = 15 * 60;
/// A session ends this many seconds after sign-in regardless of use.
pub const SESSION_ABSOLUTE: u64 = 4 * 60 * 60;
/// The session token is replaced on the first use after this many seconds.
pub const SESSION_ROTATE: u64 = 5 * 60;

const SESSION_HASH_TAG: &[u8] = b"carrothole/owner-session/v1";
const CSRF_HASH_TAG: &[u8] = b"carrothole/owner-csrf/v1";

macro_rules! secret_token {
    ($name:ident, $tag:ident) => {
        /// A 256-bit random bearer value. `Debug` never prints it.
        #[derive(Clone, Eq, PartialEq)]
        pub struct $name([u8; 32]);

        impl $name {
            pub(crate) fn random(entropy: &mut dyn Entropy) -> Result<Self, OwnerError> {
                let mut bytes = [0; 32];
                entropy
                    .fill(&mut bytes)
                    .map_err(|_| OwnerError::EntropyUnavailable)?;
                Ok(Self(bytes))
            }

            /// Parse the 64 lowercase hex digits produced by [`Self::expose`].
            pub fn parse(text: &str) -> Option<Self> {
                if text.len() != 64
                    || !text
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return None;
                }
                let mut bytes = [0; 32];
                for (i, out) in bytes.iter_mut().enumerate() {
                    *out = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
                }
                Some(Self(bytes))
            }

            /// The value to place in the cookie or page. Never log it.
            pub fn expose(&self) -> String {
                hex(&self.0)
            }

            pub(crate) fn digest(&self) -> [u8; 32] {
                let mut h = Sha256::new();
                h.update($tag);
                h.update(self.0);
                h.finalize().into()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    };
}

secret_token!(SessionToken, SESSION_HASH_TAG);
secret_token!(CsrfToken, CSRF_HASH_TAG);

/// `Set-Cookie` value for a session: host-only, Secure, HttpOnly, SameSite=Strict.
pub fn session_cookie(token: &SessionToken, max_age: u64) -> String {
    format!(
        "{SESSION_COOKIE}={}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Strict",
        token.expose()
    )
}

/// `Set-Cookie` value that removes the session cookie.
pub fn clear_session_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict")
}

/// The request `Origin` header must equal the management origin byte for byte.
/// A missing header or `null` is rejected.
pub fn check_origin(presented: Option<&str>, rp: &RelyingParty) -> Result<(), OwnerError> {
    let Some(presented) = presented else {
        return Err(OwnerError::MissingOrigin);
    };
    if presented != rp.origin() {
        return Err(OwnerError::WrongOrigin);
    }
    Ok(())
}

/// A session authenticated by its cookie. Sufficient for reads only. Its fields are
/// private and only the owner module constructs it, so holding one proves the
/// cookie was checked.
#[derive(Debug)]
pub struct ReadSession {
    expires_at: u64,
}

impl ReadSession {
    pub(in crate::owner) fn after_authentication(expires_at: u64) -> Self {
        Self { expires_at }
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// A session whose cookie, CSRF token and exact `Origin` were checked for this
/// request. Writes additionally need a fresh proof (see `OwnerAuthority::begin_command`).
/// Constructible only inside the owner module; not `Clone`.
#[derive(Debug)]
pub struct WriteSession {
    id: [u8; 16],
    expires_at: u64,
}

impl WriteSession {
    pub(in crate::owner) fn after_authentication(id: [u8; 16], expires_at: u64) -> Self {
        Self { id, expires_at }
    }

    pub(in crate::owner) fn id(&self) -> &[u8; 16] {
        &self.id
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}
