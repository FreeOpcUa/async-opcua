mod rsa;
mod rsadh;

use opcua_types::{Error, StatusCode};
pub(crate) use rsa::RsaEncryptedKeyExchange;
pub(crate) use rsadh::{RsaDiffieHellman, FFDHE3072};

use crate::{SecureChannelRole, SymmetricKey, SymmetricKeys};

/// Lengths of the symmetric keys derived for one side of a secure channel, in bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DerivedKeyLengths {
    pub signing_key: usize,
    pub encryption_key: usize,
    pub initialization_vector: usize,
}

impl DerivedKeyLengths {
    fn total(&self) -> usize {
        self.signing_key + self.encryption_key + self.initialization_vector
    }

    /// Split derived key material into signing key, encryption key and IV, in that order.
    fn split(&self, data: &[u8]) -> SymmetricKeys {
        let (signing_key, rest) = data.split_at(self.signing_key);
        let (encryption_key, initialization_vector) = rest.split_at(self.encryption_key);
        SymmetricKeys {
            signing_key: signing_key.to_vec(),
            encryption_key: SymmetricKey::new(encryption_key.to_vec()),
            initialization_vector: initialization_vector.to_vec(),
        }
    }
}

/// Derive both sides' keys with HKDF, as for Diffie-Hellman key exchanges, see OPC UA
/// Part 6, 6.8.1 (ECC) and 6.9 (RSA-DH).
///
/// Each side's keys use the salt `length || label || own nonce || other nonce`, where
/// `length` is the number of bytes to derive as a little-endian UInt16, and `label` is
/// `opcua-client` or `opcua-server` for the side that sends with the keys. The salt is
/// also the HKDF info.
///
/// `derive` runs HKDF with the given salt over the shared secret, filling the output.
/// Taking it as a function lets each exchange keep its shared secret to itself.
pub(crate) fn derive_hkdf_keypair(
    role: SecureChannelRole,
    local_nonce: &[u8],
    remote_nonce: &[u8],
    lengths: DerivedKeyLengths,
    derive: impl Fn(&[u8], &mut [u8]) -> Result<(), Error>,
) -> Result<SymmetricKeyPair, Error> {
    let derive_for = |sender: SecureChannelRole, sender_nonce: &[u8], other_nonce: &[u8]| {
        let salt = hkdf_salt(sender, lengths.total(), sender_nonce, other_nonce)?;
        let mut data = vec![0u8; lengths.total()];
        derive(&salt, &mut data)?;
        let keys = lengths.split(&data);
        data.fill(0);
        Ok::<_, Error>(keys)
    };
    Ok(SymmetricKeyPair {
        local: derive_for(role, local_nonce, remote_nonce)?,
        remote: derive_for(role.opposite(), remote_nonce, local_nonce)?,
    })
}

/// The HKDF salt for the keys `sender` encrypts with, see [`derive_hkdf_keypair`].
fn hkdf_salt(
    sender: SecureChannelRole,
    length: usize,
    sender_nonce: &[u8],
    other_nonce: &[u8],
) -> Result<Vec<u8>, Error> {
    let length = u16::try_from(length).map_err(|_| {
        Error::new(
            StatusCode::BadInternalError,
            format!("Cannot derive {length} bytes of keys"),
        )
    })?;
    let label: &[u8] = match sender {
        SecureChannelRole::Client => b"opcua-client",
        SecureChannelRole::Server => b"opcua-server",
    };
    let mut salt = Vec::with_capacity(2 + label.len() + sender_nonce.len() + other_nonce.len());
    salt.extend_from_slice(&length.to_le_bytes());
    salt.extend_from_slice(label);
    salt.extend_from_slice(sender_nonce);
    salt.extend_from_slice(other_nonce);
    Ok(salt)
}

/// A pair of keys for use in symmetric encryption,
/// returned from a key exchange,
/// see [KeyExchange].
pub struct SymmetricKeyPair {
    /// The local keys, used for encrypting outgoing messages.
    pub local: SymmetricKeys,
    /// The remote keys, used for decrypting incomming messages.
    pub remote: SymmetricKeys,
}

/// Trait for performing an OPC-UA key exchange to derive symmetric keys.
pub trait KeyExchange: Send + Sync {
    /// Get the local nonce (public key or random bytes) to send to the other party.
    fn get_local_nonce(&self) -> Vec<u8>;

    /// For testing, set the local nonce to a specific value.
    fn set_local_nonce(&mut self, local_nonce: &[u8]);

    /// Derive the symmetric keypair from the remote nonce (public key or random bytes).
    fn derive_keypair(&self, remote_nonce: &[u8]) -> Result<SymmetricKeyPair, Error>;
}

/// Key exchange wrapper for the "None" security mode.
/// This is effectively a no-op, and will fail if the caller attempts
/// to derive keys.
pub(crate) struct NoneKeyExchange;

impl NoneKeyExchange {
    pub(crate) fn new() -> Self {
        Self
    }
}

impl KeyExchange for NoneKeyExchange {
    fn get_local_nonce(&self) -> Vec<u8> {
        Vec::new()
    }

    fn set_local_nonce(&mut self, _local_nonce: &[u8]) {}

    fn derive_keypair(&self, _remote_nonce: &[u8]) -> Result<SymmetricKeyPair, Error> {
        Err(Error::new(
            StatusCode::BadSecurityChecksFailed,
            "Key exchange not supported for None security policy",
        ))
    }
}
