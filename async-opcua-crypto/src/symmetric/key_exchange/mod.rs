mod rsa;

use opcua_types::{Error, StatusCode};
pub(crate) use rsa::RsaEncryptedKeyExchange;

use crate::AesDerivedKeys;

/// A pair of keys for use in symmetric encryption,
/// returned from a key exchange,
/// see [KeyExchange].
pub struct SymmetricKeyPair {
    /// The local keys, used for encrypting outgoing messages.
    pub local: AesDerivedKeys,
    /// The remote keys, used for decrypting incomming messages.
    pub remote: AesDerivedKeys,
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
