use opcua_types::{constants, Error, StatusCode};

pub(crate) mod aes;
pub(crate) mod rsa;
pub(crate) mod rsadh;

pub use aes::SymmetricKeys;

use crate::{
    symmetric::key_exchange::{KeyExchange, NoneKeyExchange},
    DecryptionState, EncryptionState, PrivateKey, PublicKey,
};

/// Information about padding given by the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaddingInfo {
    /// Plain text block size.
    pub block_size: usize,
    /// Minimum padding length.
    pub minimum_padding: usize,
}

/// The role in a secure channel connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureChannelRole {
    /// The application is acting as an OPC-UA client.
    Client,
    /// The application is acting as an OPC-UA server.
    Server,
}

impl SecureChannelRole {
    /// Get the opposite role.
    pub fn opposite(&self) -> Self {
        match self {
            SecureChannelRole::Client => SecureChannelRole::Server,
            SecureChannelRole::Server => SecureChannelRole::Client,
        }
    }
}

/// OPC-UA requires extra padding if the key size is > 2048 bits.
fn minimum_padding(size: usize) -> usize {
    if size <= 256 {
        1
    } else {
        2
    }
}

pub(crate) trait SecurityPolicyImpl {
    /// The type of private key used by this security policy.
    type TPrivateKey;
    /// The type of public key used by this security policy.
    type TPublicKey;

    /// The OPC-UA security policy URI for this policy.
    fn uri() -> &'static str;

    /// Whether this security policy is deprecated.
    fn is_deprecated() -> bool;

    /// Get the OPC-UA string for this policy.
    fn as_str() -> &'static str;

    /// Get the symmetric signature size in bytes.
    fn symmetric_signature_size() -> usize;

    /// Calculate the cipher text size using the given plain text size and key.
    fn calculate_cipher_text_size(plain_text_size: usize, key: &Self::TPublicKey) -> usize;

    /// Get a string representation of the asymmetric signature algorithm used by this policy.
    fn asymmetric_signature_algorithm() -> &'static str;

    /// Get a string representation of the asymmetric encryption algorithm used by this policy.
    fn asymmetric_encryption_algorithm() -> Option<&'static str>;

    /// Whether this policy uses legacy sequence numbers.
    fn uses_legacy_sequence_numbers() -> bool;

    /// Whether this policy requires the secure channel enhancements, listed in its profile.
    /// Among other things, the first OpenSecureChannel response signs the request's
    /// signature, and the session handshake signatures are bound to the secure channel.
    fn secure_channel_enhancements() -> bool {
        false
    }

    /// Hash a DER encoded certificate with the policy's CertificateThumbprintAlgorithm.
    /// Only required for policies with secure channel enhancements enabled.
    fn certificate_thumbprint(_certificate: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::new(
            StatusCode::BadSecurityPolicyRejected,
            format!(
                "Security policy {} has no certificate thumbprint algorithm",
                Self::uri()
            ),
        ))
    }

    /// Get the plain text block size used by this policy.
    fn plain_text_block_size() -> usize;

    /// Get the secure channel nonce length used by this policy.
    fn nonce_length() -> usize;

    fn symmetric_padding_info() -> Option<PaddingInfo>;

    fn asymmetric_padding_info(remote_key_size: usize) -> Option<PaddingInfo>;

    /// Sign the data in `src` using `key`, writing the output to `signature`.
    fn asymmetric_sign(
        key: &Self::TPrivateKey,
        src: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Error>;

    /// Asymmetrically sign and encrypt the data in `state`. Returns the size of the
    /// encrypted data.
    fn asymmetric_sign_and_encrypt(
        own_private_key: &Self::TPrivateKey,
        remote_public_key: &Self::TPublicKey,
        state: &mut EncryptionState<'_>,
    ) -> Result<usize, Error> {
        // Encryption changes the size of the chunk, and the signature covers the header, so
        // the header must hold the encrypted size before signing.
        let cipher_text_size =
            Self::calculate_cipher_text_size(state.encrypted_data_length(), remote_public_key);
        state.set_message_size(state.header_size() + cipher_text_size)?;

        let (sign_src, sign_dst) = state.buffers_for_asymmetric_signing();
        Self::asymmetric_sign(own_private_key, &sign_src, sign_dst)?;

        let (encrypt_src, encrypt_dst) = state.buffers_for_encryption();
        let encrypted_size = Self::asymmetric_encrypt(remote_public_key, encrypt_src, encrypt_dst)?;
        if encrypted_size != cipher_text_size {
            return Err(Error::new(
                StatusCode::BadInternalError,
                format!(
                    "Encrypted size {encrypted_size} does not match the calculated cipher text size {cipher_text_size}"
                ),
            ));
        }
        Ok(encrypted_size)
    }

    /// Verify that the data in `src` was signed using the private key for `key`.
    fn asymmetric_verify_signature(
        key: &Self::TPublicKey,
        src: &[u8],
        signature: &[u8],
    ) -> Result<(), Error>;

    /// Asymetrically encrypt the data in `src` using `key`, writing the
    /// result to `dst`.
    fn asymmetric_encrypt(
        key: &Self::TPublicKey,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<usize, Error>;

    /// Asymetrically decrypt the data in `src` using `key`, writing the
    /// result to `dst`.
    fn asymmetric_decrypt(
        key: &Self::TPrivateKey,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<usize, Error>;

    /// Decrypt the chunk in `state` using `own_private_key`, verify its signature using
    /// `remote_public_key`, and remove its padding.
    fn asymmetric_decrypt_and_verify(
        own_private_key: &Self::TPrivateKey,
        remote_public_key: &Self::TPublicKey,
        state: &mut DecryptionState<'_>,
    ) -> Result<(), Error>;

    fn begin_key_exchange(role: SecureChannelRole) -> Box<dyn KeyExchange>;

    /// Sign the data in `data` using the signing key in `keys`, writing the result to
    /// `signature`.
    fn symmetric_sign(keys: &SymmetricKeys, state: &mut EncryptionState<'_>) -> Result<(), Error>;

    /// Sign and encrypt the data in `state` using `keys`.
    fn symmetric_sign_and_encrypt(
        keys: &SymmetricKeys,
        state: &mut EncryptionState<'_>,
    ) -> Result<usize, Error>;

    /// Verify the signature of a chunk in `state` that is signed but not encrypted.
    fn symmetric_verify(keys: &SymmetricKeys, state: &mut DecryptionState<'_>)
        -> Result<(), Error>;

    /// Decrypt the chunk in `state` using `keys`, verify its signature, and remove its padding.
    fn symmetric_decrypt_and_verify(
        keys: &SymmetricKeys,
        state: &mut DecryptionState<'_>,
    ) -> Result<(), Error>;

    /// Get the length of the symmetric encryption key, in bytes.
    fn encrypting_key_length() -> usize;

    /// Validate that the given key length is valid.
    fn is_valid_key_length(length: usize) -> bool;
}

/// The OPC-UA None policy, with a stub implementation of `SecurityPolicyImpl`.
pub(crate) struct NonePolicy(());

impl SecurityPolicyImpl for NonePolicy {
    // Temp: In the future we'll want to be generic over this in the
    // secure channel state, which means we could use a zero-sized type here.
    type TPrivateKey = PrivateKey;
    type TPublicKey = PublicKey;

    fn uri() -> &'static str {
        constants::SECURITY_POLICY_NONE_URI
    }

    fn is_deprecated() -> bool {
        false
    }

    fn as_str() -> &'static str {
        constants::SECURITY_POLICY_NONE
    }

    fn asymmetric_encryption_algorithm() -> Option<&'static str> {
        None
    }

    fn asymmetric_signature_algorithm() -> &'static str {
        constants::SECURITY_POLICY_NONE
    }

    fn symmetric_signature_size() -> usize {
        0
    }

    fn uses_legacy_sequence_numbers() -> bool {
        true
    }

    fn nonce_length() -> usize {
        32
    }

    fn begin_key_exchange(_role: SecureChannelRole) -> Box<dyn KeyExchange> {
        Box::new(NoneKeyExchange::new())
    }

    fn plain_text_block_size() -> usize {
        // Not really valid, but strictly speaking the block size for None
        // is 1, since there's no blocks at all.
        1
    }

    fn asymmetric_padding_info(_remote_key_size: usize) -> Option<PaddingInfo> {
        None
    }

    fn symmetric_padding_info() -> Option<PaddingInfo> {
        None
    }

    fn is_valid_key_length(_length: usize) -> bool {
        // Should we do something else here? I don't think we care.
        true
    }

    fn calculate_cipher_text_size(_plain_text_size: usize, _key: &Self::TPublicKey) -> usize {
        panic!("Cannot encrypt using security policy None")
    }

    fn asymmetric_sign(
        _key: &Self::TPrivateKey,
        _data: &[u8],
        _out: &mut [u8],
    ) -> Result<usize, Error> {
        Err(Error::new(
            StatusCode::BadInternalError,
            "Cannot sign using security policy None",
        ))
    }

    fn asymmetric_verify_signature(
        _key: &Self::TPublicKey,
        _data: &[u8],
        _signature: &[u8],
    ) -> Result<(), Error> {
        Err(Error::new(
            StatusCode::BadInternalError,
            "Cannot verify signature using security policy None",
        ))
    }

    fn asymmetric_encrypt(
        _key: &Self::TPublicKey,
        _data: &[u8],
        _out: &mut [u8],
    ) -> Result<usize, Error> {
        Err(Error::new(
            StatusCode::BadInternalError,
            "Cannot encrypt using security policy None",
        ))
    }

    fn asymmetric_decrypt(
        _key: &Self::TPrivateKey,
        _src: &[u8],
        _dst: &mut [u8],
    ) -> Result<usize, Error> {
        Err(Error::new(
            StatusCode::BadInternalError,
            "Cannot decrypt using security policy None",
        ))
    }

    fn asymmetric_decrypt_and_verify(
        _own_private_key: &Self::TPrivateKey,
        _remote_public_key: &Self::TPublicKey,
        _state: &mut DecryptionState<'_>,
    ) -> Result<(), Error> {
        Err(Error::new(
            StatusCode::BadInternalError,
            "Cannot decrypt with the None security policy",
        ))
    }

    fn symmetric_decrypt_and_verify(
        _keys: &SymmetricKeys,
        _state: &mut DecryptionState<'_>,
    ) -> Result<(), Error> {
        Err(Error::new(
            StatusCode::BadInternalError,
            "Cannot decrypt with the None security policy",
        ))
    }

    fn symmetric_sign_and_encrypt(
        _keys: &SymmetricKeys,
        _state: &mut EncryptionState<'_>,
    ) -> Result<usize, Error> {
        Err(Error::new(
            StatusCode::BadInternalError,
            "Cannot encrypt using security policy None",
        ))
    }

    fn symmetric_sign(
        _keys: &SymmetricKeys,
        _state: &mut EncryptionState<'_>,
    ) -> Result<(), Error> {
        Err(Error::new(
            StatusCode::BadInternalError,
            "Cannot sign using security policy None",
        ))
    }

    fn symmetric_verify(
        _keys: &SymmetricKeys,
        _state: &mut DecryptionState<'_>,
    ) -> Result<(), Error> {
        Err(Error::new(
            StatusCode::BadInternalError,
            "Cannot verify signature using security policy None",
        ))
    }

    fn encrypting_key_length() -> usize {
        0
    }
}
