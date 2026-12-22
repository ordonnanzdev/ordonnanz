//! Shared validation for a VLESS Encryption setting supplied in a profile.

use std::io;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

const PREFIX: &str = "mlkem768x25519plus.native.1rtt.";

/// The provider's public key for the encrypted handshake.
pub struct ClientKey(Vec<u8>);

impl ClientKey {
    /// Borrow the encoded public key sent by the provider.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Validate a profile's encrypted handshake setting. Legacy empty and `none`
/// settings return no key. Errors omit input bytes.
///
/// # Errors
/// Returns an error for an unsupported mode or malformed public key.
pub fn parse(value: Option<&str>) -> io::Result<Option<ClientKey>> {
    let Some(value) = value
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("none"))
    else {
        return Ok(None);
    };
    let error = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "VLESS Encryption requires mlkem768x25519plus.native.1rtt and one unpadded base64url public key from your provider",
        )
    };
    let key = value.strip_prefix(PREFIX).ok_or_else(error)?;
    if !matches!(key.len(), 43 | 1579) {
        return Err(error());
    }
    let bytes = URL_SAFE_NO_PAD.decode(key).map_err(|_| error())?;
    if !matches!(bytes.len(), 32 | 1184) {
        return Err(error());
    }
    Ok(Some(ClientKey(bytes)))
}
