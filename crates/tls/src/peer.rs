//! Peer identifiers.

use std::fmt;

use crate::error::{Error, Result};

/// Name of an endpoint, signed into every proof.
///
/// Grammar (plan section 3.3, identical to the deployments this crate is
/// compatible with): valid UTF-8, not empty, not whitespace-only, no control
/// characters (Unicode category `Cc`). Nothing is trimmed or normalised;
/// two identifiers are equal only if their bytes are equal, and the signed
/// transcript contains the bytes verbatim. Invisible characters that are
/// not control characters (for example zero-width or other format
/// characters) are accepted, so two identifiers can look the same and
/// differ; compare and display identifiers accordingly.
///
/// Length: this type accepts up to [`PeerId::ABSOLUTE_MAX_LEN`] bytes (what
/// the wire can carry). The cap that actually applies is the one of the
/// [`Profile`](crate::Profile), by default [`PeerId::DEFAULT_MAX_LEN`]
/// (256) bytes. It is enforced when an identifier is used: when an
/// [`Endpoint`](crate::Endpoint) is configured, when a server is dialled and
/// when a message is decoded. An identifier above the cap is never encoded.
///
/// Identifiers travel inside TLS but before the server has proven anything
/// (see the crate documentation, "Limits"). Use opaque identifiers where
/// that matters.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(Box<str>);

impl PeerId {
    /// Default identifier cap of a profile, in bytes.
    pub const DEFAULT_MAX_LEN: usize = 256;
    /// Largest identifier the wire format can carry, in bytes.
    pub const ABSOLUTE_MAX_LEN: usize = 65_535;

    /// Validates `text` against the identifier grammar.
    ///
    /// # Errors
    /// [`Error::InvalidPeerId`] if the grammar is violated.
    pub fn new(text: &str) -> Result<Self> {
        if text.is_empty() {
            return Err(Error::InvalidPeerId("empty"));
        }
        if text.len() > Self::ABSOLUTE_MAX_LEN {
            return Err(Error::InvalidPeerId("longer than 65535 bytes"));
        }
        if text.chars().any(char::is_control) {
            return Err(Error::InvalidPeerId("contains control characters"));
        }
        if text.trim().is_empty() {
            return Err(Error::InvalidPeerId("whitespace only"));
        }
        Ok(Self(text.into()))
    }

    /// Validates raw bytes (must be UTF-8) against the identifier grammar.
    ///
    /// # Errors
    /// [`Error::InvalidPeerId`] if the bytes are not UTF-8 or the grammar is
    /// violated.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let text =
            std::str::from_utf8(bytes).map_err(|_| Error::InvalidPeerId("not valid utf-8"))?;
        Self::new(text)
    }

    /// The identifier as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The identifier bytes, exactly as they are signed.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub(crate) fn check_cap(&self, cap: usize) -> Result<()> {
        if self.0.len() > cap {
            return Err(Error::InvalidPeerId("longer than the profile's cap"));
        }
        Ok(())
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({:?})", &*self.0)
    }
}

impl std::str::FromStr for PeerId {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::new(text)
    }
}
