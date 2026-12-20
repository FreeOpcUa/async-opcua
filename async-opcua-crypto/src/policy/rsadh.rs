use std::marker::PhantomData;

use aes_gcm::{
    aead::{inout::InOutBuf, Nonce, Tag},
    AeadInOut, KeyInit,
};
use hmac::EagerHash;
use opcua_types::{Error, StatusCode};
use sha2::Sha256;

use crate::{
    policy::{
        rsa::{
            DsigRsaSha256, OaepSha256, RsaAsymmetricEncryptionAlgorithm,
            RsaAsymmetricSignatureAlgorithm,
        },
        SecurityPolicyImpl,
    },
    symmetric::{
        calculate_cipher_text_size,
        key_exchange::{RsaDiffieHellman, FFDHE3072},
    },
    DecryptionState, EncryptionState, KeySize, PrivateKey, PublicKey, SymmetricKeys,
};

pub(crate) struct RsaDhPolicy<T> {
    _phantom: PhantomData<T>,
}

/// An authenticated encryption algorithm, see OPC UA Part 6, 6.8.1.
///
/// The tag takes the place of the signature in a message chunk. In `Sign` mode the whole
/// chunk is associated data and the plain text is empty, so only the tag is produced.
pub(crate) trait AeadAlgorithm {
    #[allow(unused)]
    const URI: &'static str;
    /// Size of the authentication tag, in bytes.
    const TAG_SIZE: usize;
    /// Length of the encryption key, in bytes.
    const KEY_LENGTH: usize;
    /// Length of the initialization vector, in bytes.
    const IV_LENGTH: usize;

    /// Encrypt `src` into `dst`, which must be the same length, and write the tag, which
    /// also authenticates `aad`.
    fn seal(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        src: &[u8],
        dst: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error>;

    /// Check `tag` against `src` and `aad`, and decrypt `src` into `dst`, which must be the
    /// same length. The contents of `dst` must not be used if this fails.
    fn open(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        src: &[u8],
        tag: &[u8],
        dst: &mut [u8],
    ) -> Result<(), Error>;
}

fn aead_error(message: &'static str) -> Error {
    Error::new(StatusCode::BadInternalError, message)
}

/// Seal using any cipher from the `aead` crates.
fn aead_seal<C: KeyInit + AeadInOut>(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    src: &[u8],
    dst: &mut [u8],
    tag: &mut [u8],
) -> Result<(), Error> {
    let cipher = C::new_from_slice(key).map_err(|_| aead_error("Invalid AEAD key length"))?;
    let nonce = Nonce::<C>::try_from(iv).map_err(|_| aead_error("Invalid AEAD IV length"))?;
    let buffer = InOutBuf::new(src, dst).map_err(|_| aead_error("AEAD buffer lengths differ"))?;
    let computed = cipher
        .encrypt_inout_detached(&nonce, aad, buffer)
        .map_err(|_| aead_error("AEAD encryption failed"))?;
    if tag.len() != computed.len() {
        return Err(aead_error("Invalid AEAD tag length"));
    }
    tag.copy_from_slice(&computed);
    Ok(())
}

/// Open using any cipher from the `aead` crates.
fn aead_open<C: KeyInit + AeadInOut>(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    src: &[u8],
    tag: &[u8],
    dst: &mut [u8],
) -> Result<(), Error> {
    let cipher = C::new_from_slice(key).map_err(|_| aead_error("Invalid AEAD key length"))?;
    let nonce = Nonce::<C>::try_from(iv).map_err(|_| aead_error("Invalid AEAD IV length"))?;
    let tag = Tag::<C>::try_from(tag).map_err(|_| {
        Error::new(
            StatusCode::BadSecurityChecksFailed,
            "Invalid AEAD tag length",
        )
    })?;
    let buffer = InOutBuf::new(src, dst).map_err(|_| aead_error("AEAD buffer lengths differ"))?;
    cipher
        .decrypt_inout_detached(&nonce, aad, buffer, &tag)
        .map_err(|_| {
            Error::new(
                StatusCode::BadSecurityChecksFailed,
                "Message authentication failed",
            )
        })
}

/// AES-128-GCM, with a 96 bit IV and a 128 bit tag.
pub(crate) struct Aes128Gcm;
impl AeadAlgorithm for Aes128Gcm {
    const URI: &'static str = crate::algorithms::ENC_AES128_GCM;
    const TAG_SIZE: usize = 16;
    const KEY_LENGTH: usize = 16;
    const IV_LENGTH: usize = 12;

    fn seal(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        src: &[u8],
        dst: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        aead_seal::<aes_gcm::Aes128Gcm>(key, iv, aad, src, dst, tag)
    }

    fn open(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        src: &[u8],
        tag: &[u8],
        dst: &mut [u8],
    ) -> Result<(), Error> {
        aead_open::<aes_gcm::Aes128Gcm>(key, iv, aad, src, tag, dst)
    }
}

/// Policies using authenticated encryption algorithms and RSA Diffie Hellman
pub(crate) trait RsaDhSecurityPolicy {
    const SECURITY_POLICY: &'static str;
    const SECURITY_POLICY_URI: &'static str;
    const ASYMMETRIC_KEY_LENGTH: (usize, usize);

    type AsymmetricSignature: RsaAsymmetricSignatureAlgorithm;
    type AsymmetricEncryption: RsaAsymmetricEncryptionAlgorithm;
    type KeyDerivationHash: EagerHash;
    /// The CertificateThumbprintAlgorithm, hashing certificates in the session handshake
    /// signatures.
    type CertificateThumbprintHash: digest::Digest;
    type Aead: AeadAlgorithm;
}

impl<T: RsaDhSecurityPolicy> RsaDhPolicy<T> {
    fn verify_rsa_signature(key: &PublicKey, data: &[u8], signature: &[u8]) -> Result<(), Error> {
        if T::AsymmetricSignature::verify_signature(key, data, signature)? {
            Ok(())
        } else {
            Err(Error::new(
                StatusCode::BadSecurityChecksFailed,
                "Signature mismatch",
            ))
        }
    }
}

impl<T: RsaDhSecurityPolicy + 'static> SecurityPolicyImpl for RsaDhPolicy<T> {
    type TPrivateKey = PrivateKey;
    type TPublicKey = PublicKey;

    fn uri() -> &'static str {
        T::SECURITY_POLICY_URI
    }

    fn is_deprecated() -> bool {
        false
    }

    fn as_str() -> &'static str {
        T::SECURITY_POLICY
    }

    fn symmetric_signature_size() -> usize {
        T::Aead::TAG_SIZE
    }

    fn calculate_cipher_text_size(plain_text_size: usize, key: &Self::TPublicKey) -> usize {
        calculate_cipher_text_size::<T::AsymmetricEncryption>(key.size(), plain_text_size)
    }

    fn encrypting_key_length() -> usize {
        T::Aead::KEY_LENGTH
    }

    fn asymmetric_encryption_algorithm() -> Option<&'static str> {
        Some(T::AsymmetricEncryption::URI)
    }

    fn asymmetric_signature_algorithm() -> &'static str {
        T::AsymmetricSignature::URI
    }

    fn nonce_length() -> usize {
        FFDHE3072.nonce_length()
    }

    fn plain_text_block_size() -> usize {
        0
    }

    fn uses_legacy_sequence_numbers() -> bool {
        false
    }

    fn secure_channel_enhancements() -> bool {
        true
    }

    fn certificate_thumbprint(certificate: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(<T::CertificateThumbprintHash as digest::Digest>::digest(certificate).to_vec())
    }

    fn asymmetric_padding_info(_remote_key_size: usize) -> Option<super::PaddingInfo> {
        None
    }

    fn symmetric_padding_info() -> Option<super::PaddingInfo> {
        None
    }

    fn asymmetric_sign(
        key: &Self::TPrivateKey,
        src: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, opcua_types::Error> {
        T::AsymmetricSignature::sign(key, src, signature)
    }

    fn asymmetric_verify_signature(
        key: &Self::TPublicKey,
        src: &[u8],
        signature: &[u8],
    ) -> Result<(), opcua_types::Error> {
        Self::verify_rsa_signature(key, src, signature)
    }

    fn asymmetric_encrypt(
        key: &Self::TPublicKey,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<usize, Error> {
        key.public_encrypt::<T::AsymmetricEncryption>(src, dst)
            .map_err(|e| Error::new(StatusCode::BadUnexpectedError, e))
    }

    /// OpenSecureChannel messages are signed but not encrypted under RSA-DH, see
    /// OPC UA Part 6, 6.9. The asymmetric encryption algorithm is only used for user tokens.
    fn asymmetric_sign_and_encrypt(
        own_private_key: &Self::TPrivateKey,
        _remote_public_key: &Self::TPublicKey,
        state: &mut EncryptionState<'_>,
    ) -> Result<usize, Error> {
        let (data, signature) = state.buffers_for_asymmetric_signing();
        Self::asymmetric_sign(own_private_key, &data, signature)?;
        state.copy_data_to_output();
        Ok(state.encrypted_data_length())
    }

    fn asymmetric_decrypt(
        key: &Self::TPrivateKey,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<usize, Error> {
        key.private_decrypt::<T::AsymmetricEncryption>(src, dst)
            .map_err(|e| Error::new(StatusCode::BadSecurityChecksFailed, e))
    }

    fn asymmetric_decrypt_and_verify(
        _own_private_key: &Self::TPrivateKey,
        remote_public_key: &Self::TPublicKey,
        state: &mut DecryptionState<'_>,
    ) -> Result<(), Error> {
        state.copy_unencrypted();
        let (data, signature) = state.buffers_for_asymmetric_verification()?;
        Self::verify_rsa_signature(remote_public_key, &data, signature)?;
        state.set_verified_without_padding()
    }

    fn begin_key_exchange(role: super::SecureChannelRole) -> Box<dyn crate::KeyExchange> {
        Box::new(RsaDiffieHellman::<T>::new(role))
    }

    fn symmetric_sign_and_encrypt(
        keys: &SymmetricKeys,
        state: &mut EncryptionState<'_>,
    ) -> Result<usize, Error> {
        let iv = state.context().chunk_iv(&keys.initialization_vector)?;
        let buffers = state.buffers_for_aead_encryption();
        T::Aead::seal(
            keys.encryption_key.value(),
            &iv,
            buffers.associated_data,
            buffers.plain_text,
            buffers.cipher_text,
            buffers.tag,
        )?;
        Ok(state.encrypted_data_length())
    }

    fn symmetric_decrypt_and_verify(
        keys: &SymmetricKeys,
        state: &mut DecryptionState<'_>,
    ) -> Result<(), Error> {
        let iv = state.context().chunk_iv(&keys.initialization_vector)?;
        let buffers = state.buffers_for_aead_decryption()?;
        T::Aead::open(
            keys.encryption_key.value(),
            &iv,
            buffers.associated_data,
            buffers.cipher_text,
            buffers.tag,
            buffers.plain_text,
        )?;
        state.set_verified_after_aead();
        Ok(())
    }

    /// In `Sign` mode the whole chunk is associated data, and the plain text is empty.
    fn symmetric_sign(keys: &SymmetricKeys, state: &mut EncryptionState<'_>) -> Result<(), Error> {
        let iv = state.context().chunk_iv(&keys.initialization_vector)?;
        let (data, tag) = state.buffers_for_signing();
        T::Aead::seal(keys.encryption_key.value(), &iv, data, &[], &mut [], tag)
    }

    fn symmetric_verify(
        keys: &SymmetricKeys,
        state: &mut DecryptionState<'_>,
    ) -> Result<(), Error> {
        let iv = state.context().chunk_iv(&keys.initialization_vector)?;
        state.copy_unencrypted();
        let (data, tag) = state.buffers_for_verification()?;
        T::Aead::open(keys.encryption_key.value(), &iv, data, &[], tag, &mut [])?;
        state.set_verified_without_padding()
    }

    fn is_valid_key_length(length: usize) -> bool {
        let (min, max) = T::ASYMMETRIC_KEY_LENGTH;
        length >= min && length <= max
    }
}

/// RSA-DH AesGcm security policy.
///
/// * AsymmetricSignatureAlgorithm - [RsaSha256](http://www.w3.org/2001/04/xmldsig-more#rsa-sha256)
/// * AsymmetricEncryptionAlgorithm - [RsaOaepSha256](http://opcfoundation.org/UA/security/rsa-oaep-sha2-256)
/// * Authenticated Symmetric Algorithm - [Aes128Gcm](http://www.w3.org/2009/xmlenc11#aes128-gcm)
/// * DH Key Derivation Hash - Sha256
pub(crate) struct RsaDhAesGcm;
impl RsaDhSecurityPolicy for RsaDhAesGcm {
    const SECURITY_POLICY: &'static str = "RSA-DH-AesGcm";
    const SECURITY_POLICY_URI: &'static str =
        "http://opcfoundation.org/UA/SecurityPolicy#RSA_DH_AesGcm";
    const ASYMMETRIC_KEY_LENGTH: (usize, usize) = (2048, 4096);

    type AsymmetricSignature = DsigRsaSha256;
    type AsymmetricEncryption = OaepSha256;
    type KeyDerivationHash = Sha256;
    type CertificateThumbprintHash = Sha256;
    type Aead = Aes128Gcm;
}
