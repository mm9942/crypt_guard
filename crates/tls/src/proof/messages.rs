//! The four proof messages and their strict codecs.
//!
//! All integers are big-endian. `lp16(x)` is a `u16` length followed by the
//! bytes, `lp32(x)` a `u32` length followed by the bytes.
//!
//! ```text
//! ClientHello  01 ‖ version u16 ‖ lp16(client_id) ‖ lp16(server_id) ‖ client_nonce[32] ‖ client_time_ms u64
//! ServerHello  02 ‖ version u16 ‖ lp16(server_id) ‖ server_nonce[32] ‖ server_time_ms u64 ‖ lp32(signature)
//! ClientFinish 03 ‖ lp32(signature)
//! ServerAccept 04
//! ```
//!
//! Decoding is strict: a wrong tag, a field above its cap, an identifier
//! outside the grammar, a truncated message or trailing bytes are errors.
//! Caps are checked before anything is copied. Encoding refuses values that
//! the decoder of the same profile would refuse.
//!
//! These types are low-level. Programs normally use
//! [`Endpoint`](crate::Endpoint); the codecs are public for the fuzz targets,
//! the fixed vectors and for programs that drive the
//! [sans-IO state machine](crate::proof) themselves.

use crate::error::{Error, Result};
use crate::peer::PeerId;
use crate::profile::{Limits, NONCE_LEN};

const TAG_CLIENT_HELLO: u8 = 0x01;
const TAG_SERVER_HELLO: u8 = 0x02;
const TAG_CLIENT_FINISH: u8 = 0x03;
const TAG_SERVER_ACCEPT: u8 = 0x04;

/// First message, client to server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHello {
    /// Proof version the client speaks.
    pub version: u16,
    /// The dialling endpoint.
    pub client: PeerId,
    /// The endpoint the client means to reach.
    pub server: PeerId,
    /// Fresh client nonce.
    pub client_nonce: [u8; NONCE_LEN],
    /// Client wall-clock time, Unix milliseconds.
    pub client_time_ms: u64,
}

impl ClientHello {
    /// Encodes the message.
    ///
    /// # Errors
    /// [`Error::InvalidPeerId`] if an identifier exceeds the cap.
    pub fn encode(&self, limits: &Limits) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(
            47usize
                .saturating_add(self.client.as_bytes().len())
                .saturating_add(self.server.as_bytes().len()),
        );
        out.push(TAG_CLIENT_HELLO);
        out.extend_from_slice(&self.version.to_be_bytes());
        put_peer_id(&mut out, &self.client, limits)?;
        put_peer_id(&mut out, &self.server, limits)?;
        out.extend_from_slice(&self.client_nonce);
        out.extend_from_slice(&self.client_time_ms.to_be_bytes());
        Ok(out)
    }

    /// Decodes the message strictly.
    ///
    /// # Errors
    /// [`Error::Malformed`] for anything but a canonical encoding.
    pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        reader.expect_tag(TAG_CLIENT_HELLO)?;
        let version = reader.u16()?;
        let client = reader.peer_id(limits)?;
        let server = reader.peer_id(limits)?;
        let client_nonce = reader.nonce()?;
        let client_time_ms = reader.u64()?;
        reader.finish()?;
        Ok(Self {
            version,
            client,
            server,
            client_nonce,
            client_time_ms,
        })
    }
}

/// Second message, server to client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHello {
    /// Proof version the server speaks.
    pub version: u16,
    /// The answering endpoint.
    pub server: PeerId,
    /// Fresh server nonce.
    pub server_nonce: [u8; NONCE_LEN],
    /// Server wall-clock time, Unix milliseconds.
    pub server_time_ms: u64,
    /// Server signature over the transcript with the server role label.
    pub signature: Vec<u8>,
}

impl ServerHello {
    /// Encodes the message.
    ///
    /// # Errors
    /// [`Error::InvalidPeerId`] or [`Error::Malformed`] if a field exceeds
    /// its cap.
    pub fn encode(&self, limits: &Limits) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(
            49usize
                .saturating_add(self.server.as_bytes().len())
                .saturating_add(self.signature.len()),
        );
        out.push(TAG_SERVER_HELLO);
        out.extend_from_slice(&self.version.to_be_bytes());
        put_peer_id(&mut out, &self.server, limits)?;
        out.extend_from_slice(&self.server_nonce);
        out.extend_from_slice(&self.server_time_ms.to_be_bytes());
        put_signature(&mut out, &self.signature, limits)?;
        Ok(out)
    }

    /// Decodes the message strictly.
    ///
    /// # Errors
    /// [`Error::Malformed`] for anything but a canonical encoding.
    pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        reader.expect_tag(TAG_SERVER_HELLO)?;
        let version = reader.u16()?;
        let server = reader.peer_id(limits)?;
        let server_nonce = reader.nonce()?;
        let server_time_ms = reader.u64()?;
        let signature = reader.signature(limits)?;
        reader.finish()?;
        Ok(Self {
            version,
            server,
            server_nonce,
            server_time_ms,
            signature,
        })
    }
}

/// Third message, client to server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientFinish {
    /// Client signature over the transcript with the client role label.
    pub signature: Vec<u8>,
}

impl ClientFinish {
    /// Encodes the message.
    ///
    /// # Errors
    /// [`Error::Malformed`] if the signature exceeds the cap.
    pub fn encode(&self, limits: &Limits) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(5usize.saturating_add(self.signature.len()));
        out.push(TAG_CLIENT_FINISH);
        put_signature(&mut out, &self.signature, limits)?;
        Ok(out)
    }

    /// Decodes the message strictly.
    ///
    /// # Errors
    /// [`Error::Malformed`] for anything but a canonical encoding.
    pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        reader.expect_tag(TAG_CLIENT_FINISH)?;
        let signature = reader.signature(limits)?;
        reader.finish()?;
        Ok(Self { signature })
    }
}

/// Fourth message, server to client: the single byte `04`.
///
/// It needs no signature of its own: it arrives on the TLS session the
/// server's signature already bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ServerAccept;

impl ServerAccept {
    /// Encodes the message.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        vec![TAG_SERVER_ACCEPT]
    }

    /// Decodes the message strictly.
    ///
    /// # Errors
    /// [`Error::Malformed`] for anything but the single byte `04`.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        reader.expect_tag(TAG_SERVER_ACCEPT)?;
        reader.finish()?;
        Ok(Self)
    }
}

fn put_peer_id(out: &mut Vec<u8>, id: &PeerId, limits: &Limits) -> Result<()> {
    id.check_cap(limits.max_peer_id_len())?;
    let bytes = id.as_bytes();
    let len =
        u16::try_from(bytes.len()).map_err(|_| Error::InvalidPeerId("longer than 65535 bytes"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_signature(out: &mut Vec<u8>, signature: &[u8], limits: &Limits) -> Result<()> {
    if signature.len() > limits.max_signature_len() {
        return Err(Error::Malformed("signature too long"));
    }
    let len = u32::try_from(signature.len()).map_err(|_| Error::Malformed("signature too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(signature);
    Ok(())
}

/// Appends `u32 BE length ‖ bytes` (transcript encoding).
pub(crate) fn put_lp32(out: &mut Vec<u8>, bytes: &[u8]) {
    // Every caller passes a value whose length was validated to fit `u32`
    // (labels in `Profile`, identifiers at most 65535 bytes, 32-byte binding).
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.rest.len() < n {
            return Err(Error::Malformed("message truncated"));
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut buf = [0u8; N];
        buf.copy_from_slice(self.take(N)?);
        Ok(buf)
    }

    fn expect_tag(&mut self, tag: u8) -> Result<()> {
        match self.take(1)? {
            [found] if *found == tag => Ok(()),
            _ => Err(Error::Malformed("unexpected message type")),
        }
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn nonce(&mut self) -> Result<[u8; NONCE_LEN]> {
        self.array()
    }

    fn peer_id(&mut self, limits: &Limits) -> Result<PeerId> {
        let len = usize::from(self.u16()?);
        if len > limits.max_peer_id_len() {
            return Err(Error::Malformed("peer id too long"));
        }
        let raw = self.take(len)?;
        PeerId::from_bytes(raw).map_err(|_| Error::Malformed("peer id outside the grammar"))
    }

    fn signature(&mut self, limits: &Limits) -> Result<Vec<u8>> {
        let len = usize::try_from(self.u32()?).unwrap_or(usize::MAX);
        if len > limits.max_signature_len() {
            return Err(Error::Malformed("signature too long"));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn finish(self) -> Result<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed("trailing bytes"))
        }
    }
}
