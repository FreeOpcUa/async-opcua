use std::marker::PhantomData;

use opcua_types::{Error, StatusCode};
use rsa::{Oaep, Pkcs1v15Encrypt};

use crate::{
    hash,
    policy::{
        aes::{
            Aes128Cbc, Aes256Cbc, AesSymmetricEncryptionAlgorithm, AesSymmetricSignatureAlgorithm,
            DsigHmacSha1, DsigHmacSha256,
        },
        minimum_padding, SecurityPolicyImpl,
    },
    symmetric::{calculate_cipher_text_size, key_exchange::RsaEncryptedKeyExchange},
    DecryptionState, EncryptionState, KeySize, PaddingInfo, PrivateKey, PublicKey,
    SecureChannelRole, SymmetricKeys,
};

pub(crate) struct RsaPolicy<T> {
    _phantom: PhantomData<T>,
}

pub(crate) trait RsaAsymmetricSignatureAlgorithm {
    const URI: &'static str;

    /// Sign `data` using `key`, writing the result to `out`.
    fn sign(key: &PrivateKey, data: &[u8], out: &mut [u8]) -> Result<usize, Error>;

    /// Verify the `signature` made using the private key for the public key
    /// given by `key` by signing `data`.
    fn verify_signature(key: &PublicKey, data: &[u8], signature: &[u8]) -> Result<bool, Error>;

    /// Produce a pseudo-random sequence of bytes using the PRF
    /// algorithm given in OPC-UA 6.7.5
    fn prf(secret: &[u8], seed: &[u8], length: usize) -> Vec<u8>;
}

/// RSA-SHA256 asymmetric signature algorithm
pub(crate) struct DsigRsaSha256;
impl RsaAsymmetricSignatureAlgorithm for DsigRsaSha256 {
    const URI: &'static str = crate::algorithms::DSIG_RSA_SHA256;

    fn sign(key: &PrivateKey, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        key.sign_sha256(data, out)
    }

    fn verify_signature(key: &PublicKey, data: &[u8], signature: &[u8]) -> Result<bool, Error> {
        key.verify_sha256(data, signature)
    }

    fn prf(secret: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
        hash::p_sha256(secret, seed, length)
    }
}

/// RSA-PSS-SHA256 asymmetric signature algorithm
pub(crate) struct DsigRsaPssSha256;
impl RsaAsymmetricSignatureAlgorithm for DsigRsaPssSha256 {
    const URI: &'static str = crate::algorithms::DSIG_RSA_PSS_SHA2_256;

    fn sign(key: &PrivateKey, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        key.sign_sha256_pss(data, out)
    }

    fn verify_signature(key: &PublicKey, data: &[u8], signature: &[u8]) -> Result<bool, Error> {
        key.verify_sha256_pss(data, signature)
    }

    fn prf(secret: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
        hash::p_sha256(secret, seed, length)
    }
}

/// RSA-SHA1 asymmetric signature algorithm
pub(crate) struct DsigRsaSha1;
impl RsaAsymmetricSignatureAlgorithm for DsigRsaSha1 {
    const URI: &'static str = crate::algorithms::DSIG_RSA_SHA1;

    fn sign(key: &PrivateKey, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        key.sign_sha1(data, out)
    }

    fn verify_signature(key: &PublicKey, data: &[u8], signature: &[u8]) -> Result<bool, Error> {
        key.verify_sha1(data, signature)
    }

    fn prf(secret: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
        hash::p_sha1(secret, seed, length)
    }
}

/// Trait for an RSA-based security policy supported by the library.
pub(crate) trait RsaSecurityPolicy {
    /// The name of the policy.
    const SECURITY_POLICY: &'static str;
    /// The URI of the policy, as defined in the OPC-UA standard.
    const SECURITY_POLICY_URI: &'static str;
    /// Whether the security policy is considered deprecated.
    const DEPRECATED: bool = false;
    /// Length of the secure channel nonce.
    const NONCE_LENGTH: usize;

    /// The length of the derived signature key in bytes.
    const DERIVED_SIGNATURE_KEY_LENGTH: usize;
    /// The length of the asymmetric key in bits.
    const ASYMMETRIC_KEY_LENGTH: (usize, usize);

    type SymmetricSignature: AesSymmetricSignatureAlgorithm;
    type AsymmetricSignature: RsaAsymmetricSignatureAlgorithm;
    type SymmetricEncryption: AesSymmetricEncryptionAlgorithm;
    type AsymmetricEncryption: RsaAsymmetricEncryptionAlgorithm;
}

/// Trait for an RSA-based asymmetric encryption algorithms.
pub(crate) trait RsaAsymmetricEncryptionAlgorithm {
    const URI: &'static str;
    type Padding: rsa::traits::PaddingScheme;

    fn get_padding() -> Self::Padding;

    fn get_plaintext_block_size(key_size: usize) -> usize;
}

/// PKCS1v15 asymmetric encryption algorithm
pub(crate) struct Pkcs1v15;
impl RsaAsymmetricEncryptionAlgorithm for Pkcs1v15 {
    const URI: &'static str = crate::algorithms::ENC_RSA_15;
    type Padding = Pkcs1v15Encrypt;

    fn get_padding() -> Self::Padding {
        Pkcs1v15Encrypt
    }

    fn get_plaintext_block_size(key_size: usize) -> usize {
        key_size - 11
    }
}

/// OAEP-SHA1 asymmetric encryption algorithm
pub(crate) struct OaepSha1;
impl RsaAsymmetricEncryptionAlgorithm for OaepSha1 {
    const URI: &'static str = crate::algorithms::ENC_RSA_OAEP;
    type Padding = Oaep<sha1::Sha1>;

    fn get_padding() -> Self::Padding {
        Oaep::new()
    }

    fn get_plaintext_block_size(key_size: usize) -> usize {
        key_size - 42
    }
}

/// OAEP-SHA256 asymmetric encryption algorithm
pub(crate) struct OaepSha256;
impl RsaAsymmetricEncryptionAlgorithm for OaepSha256 {
    const URI: &'static str = crate::algorithms::ENC_RSA_OAEP_SHA256;
    type Padding = Oaep<sha2::Sha256>;

    fn get_padding() -> Self::Padding {
        Oaep::new()
    }

    fn get_plaintext_block_size(key_size: usize) -> usize {
        key_size - 66
    }
}

impl<T: RsaSecurityPolicy> RsaPolicy<T> {
    fn verify_hmac(keys: &SymmetricKeys, data: &[u8], signature: &[u8]) -> Result<(), Error> {
        if T::SymmetricSignature::verify_signature(&keys.signing_key, data, signature) {
            Ok(())
        } else {
            Err(Error::new(
                StatusCode::BadSecurityChecksFailed,
                "Signature mismatch",
            ))
        }
    }
}

impl<T: RsaSecurityPolicy + 'static> SecurityPolicyImpl for RsaPolicy<T> {
    type TPrivateKey = PrivateKey;
    type TPublicKey = PublicKey;

    fn uri() -> &'static str {
        T::SECURITY_POLICY_URI
    }

    fn is_deprecated() -> bool {
        T::DEPRECATED
    }

    fn as_str() -> &'static str {
        T::SECURITY_POLICY
    }

    fn symmetric_signature_size() -> usize {
        T::SymmetricSignature::SIZE
    }

    fn calculate_cipher_text_size(plain_text_size: usize, key: &Self::TPublicKey) -> usize {
        calculate_cipher_text_size::<T::AsymmetricEncryption>(key.size(), plain_text_size)
    }

    fn encrypting_key_length() -> usize {
        T::SymmetricEncryption::KEY_LENGTH
    }

    fn asymmetric_encryption_algorithm() -> Option<&'static str> {
        Some(T::AsymmetricEncryption::URI)
    }

    fn asymmetric_signature_algorithm() -> &'static str {
        T::AsymmetricSignature::URI
    }

    fn nonce_length() -> usize {
        T::NONCE_LENGTH
    }

    fn plain_text_block_size() -> usize {
        T::SymmetricEncryption::BLOCK_SIZE
    }

    fn uses_legacy_sequence_numbers() -> bool {
        true
    }

    fn asymmetric_padding_info(remote_key_size: usize) -> Option<PaddingInfo> {
        Some(PaddingInfo {
            block_size: T::AsymmetricEncryption::get_plaintext_block_size(remote_key_size),
            minimum_padding: minimum_padding(remote_key_size),
        })
    }

    fn symmetric_padding_info() -> Option<PaddingInfo> {
        Some(PaddingInfo {
            block_size: Self::plain_text_block_size(),
            minimum_padding: minimum_padding(T::SymmetricSignature::SIZE),
        })
    }

    fn asymmetric_sign(
        key: &Self::TPrivateKey,
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        T::AsymmetricSignature::sign(key, data, out)
    }

    fn asymmetric_verify_signature(
        key: &Self::TPublicKey,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        if T::AsymmetricSignature::verify_signature(key, data, signature)? {
            Ok(())
        } else {
            Err(Error::new(
                StatusCode::BadSecurityChecksFailed,
                "Signature mismatch",
            ))
        }
    }

    fn asymmetric_encrypt(
        key: &Self::TPublicKey,
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        key.public_encrypt::<T::AsymmetricEncryption>(data, out)
            .map_err(|e| Error::new(StatusCode::BadUnexpectedError, e))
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
        own_private_key: &Self::TPrivateKey,
        remote_public_key: &Self::TPublicKey,
        state: &mut DecryptionState<'_>,
    ) -> Result<(), Error> {
        let (src, dst) = state.buffers_for_decryption();
        let decrypted_size = Self::asymmetric_decrypt(own_private_key, src, dst)?;
        state.set_decrypted_length(decrypted_size)?;

        let (data, signature) = state.buffers_for_asymmetric_verification()?;
        Self::asymmetric_verify_signature(remote_public_key, &data, signature)?;

        // The sender pads according to the size of the key it encrypts with, which is ours.
        match Self::asymmetric_padding_info(own_private_key.size()) {
            Some(padding) => state.remove_padding_after_verification(&padding),
            None => state.set_verified_without_padding(),
        }
    }

    fn begin_key_exchange(
        _role: SecureChannelRole,
    ) -> Box<dyn crate::symmetric::key_exchange::KeyExchange> {
        Box::new(RsaEncryptedKeyExchange::<T>::new())
    }

    fn symmetric_decrypt_and_verify(
        keys: &SymmetricKeys,
        state: &mut DecryptionState<'_>,
    ) -> Result<(), Error> {
        let (src, dst) = state.buffers_for_decryption();
        T::SymmetricEncryption::validate_args(src, &keys.initialization_vector, dst)?;
        let decrypted_size = T::SymmetricEncryption::decrypt(
            &keys.encryption_key,
            src,
            &keys.initialization_vector,
            dst,
        )?;
        state.set_decrypted_length(decrypted_size)?;

        let (data, signature) = state.buffers_for_verification()?;
        Self::verify_hmac(keys, data, signature)?;

        match Self::symmetric_padding_info() {
            Some(padding) => state.remove_padding_after_verification(&padding),
            None => state.set_verified_without_padding(),
        }
    }

    fn symmetric_sign_and_encrypt(
        keys: &SymmetricKeys,
        state: &mut EncryptionState<'_>,
    ) -> Result<usize, Error> {
        Self::symmetric_sign(keys, state)?;

        let (enc_src, enc_dst) = state.buffers_for_encryption();
        T::SymmetricEncryption::validate_args(enc_src, &keys.initialization_vector, enc_dst)?;
        T::SymmetricEncryption::encrypt(
            &keys.encryption_key,
            enc_src,
            &keys.initialization_vector,
            enc_dst,
        )
    }

    fn symmetric_sign(keys: &SymmetricKeys, state: &mut EncryptionState<'_>) -> Result<(), Error> {
        let (src, dst) = state.buffers_for_signing();
        T::SymmetricSignature::sign(&keys.signing_key, src, dst)
    }

    fn symmetric_verify(
        keys: &SymmetricKeys,
        state: &mut DecryptionState<'_>,
    ) -> Result<(), Error> {
        state.copy_unencrypted();
        let (data, signature) = state.buffers_for_verification()?;
        Self::verify_hmac(keys, data, signature)?;
        state.set_verified_without_padding()
    }

    fn is_valid_key_length(length: usize) -> bool {
        let (min, max) = T::ASYMMETRIC_KEY_LENGTH;
        length >= min && length <= max
    }
}

// These are constants that govern the different encryption / signing modes for OPC UA. In some
// cases these algorithm string constants will be passed over the wire and code needs to test the
// string to see if the algorithm is supported.

/// Aes128-Sha256-RsaOaep security policy
///
///   AsymmetricEncryptionAlgorithm_RSA-PKCS15-SHA2-256
///   AsymmetricSignatureAlgorithm_RSA-OAEP-SHA1
///   CertificateSignatureAlgorithm_RSA-PKCS15-SHA2-256
///   KeyDerivationAlgorithm_P-SHA2-256
///   SymmetricEncryptionAlgorithm_AES128-CBC
///   SymmetricSignatureAlgorithm_HMAC-SHA2-256
///
/// # Limits
///
///   DerivedSignatureKeyLength – 256 bits
///   AsymmetricKeyLength - 2048-4096 bits
///   SecureChannelNonceLength - 32 bytes
pub(crate) struct Aes128Sha256RsaOaep;
impl RsaSecurityPolicy for Aes128Sha256RsaOaep {
    const SECURITY_POLICY: &str = "Aes128-Sha256-RsaOaep";
    const SECURITY_POLICY_URI: &str =
        "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep";
    const NONCE_LENGTH: usize = 32;

    const DERIVED_SIGNATURE_KEY_LENGTH: usize = 32;
    const ASYMMETRIC_KEY_LENGTH: (usize, usize) = (2048, 4096);

    type AsymmetricSignature = DsigRsaSha256;
    type SymmetricSignature = DsigHmacSha256;
    type SymmetricEncryption = Aes128Cbc;
    type AsymmetricEncryption = OaepSha1;
}

/// Aes256-Sha256-RsaPss security policy
///
///   AsymmetricEncryptionAlgorithm_RSA-OAEP-SHA2-256
///   AsymmetricSignatureAlgorithm_RSA-PSS -SHA2-256
///   CertificateSignatureAlgorithm_ RSA-PKCS15-SHA2-256
///   KeyDerivationAlgorithm_P-SHA2-256
///   SymmetricEncryptionAlgorithm_AES256-CBC
///   SymmetricSignatureAlgorithm_HMAC-SHA2-256
///
/// # Limits
///
///   DerivedSignatureKeyLength – 256 bits
///   AsymmetricKeyLength - 2048-4096 bits
///   SecureChannelNonceLength - 32 bytes
pub(crate) struct Aes256Sha256RsaPss;
impl RsaSecurityPolicy for Aes256Sha256RsaPss {
    const SECURITY_POLICY: &str = "Aes256-Sha256-RsaPss";
    const SECURITY_POLICY_URI: &str =
        "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss";
    const NONCE_LENGTH: usize = 32;

    const DERIVED_SIGNATURE_KEY_LENGTH: usize = 32;
    const ASYMMETRIC_KEY_LENGTH: (usize, usize) = (2048, 4096);

    type AsymmetricSignature = DsigRsaPssSha256;
    type SymmetricSignature = DsigHmacSha256;
    type SymmetricEncryption = Aes256Cbc;
    type AsymmetricEncryption = OaepSha256;
}

/// Basic256Sha256 security policy
///
///   AsymmetricEncryptionAlgorithm_RSA-OAEP-SHA1
///   AsymmetricSignatureAlgorithm_RSA-PKCS15-SHA2-256
///   CertificateSignatureAlgorithm_RSA-PKCS15-SHA2-256
///   KeyDerivationAlgorithm_P-SHA2-256
///   SymmetricEncryptionAlgorithm_AES256-CBC
///   SymmetricSignatureAlgorithm_HMAC-SHA2-256
///
/// # Limits
///
///   DerivedSignatureKeyLength – 256 bits
///   AsymmetricKeyLength - 2048-4096 bits
///   SecureChannelNonceLength - 32 bytes
pub(crate) struct Basic256Sha256;
impl RsaSecurityPolicy for Basic256Sha256 {
    const SECURITY_POLICY: &str = "Basic256Sha256";
    const SECURITY_POLICY_URI: &str = "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256";
    const NONCE_LENGTH: usize = 32;

    const DERIVED_SIGNATURE_KEY_LENGTH: usize = 32;
    const ASYMMETRIC_KEY_LENGTH: (usize, usize) = (2048, 4096);

    type AsymmetricSignature = DsigRsaSha256;
    type SymmetricSignature = DsigHmacSha256;
    type SymmetricEncryption = Aes256Cbc;
    type AsymmetricEncryption = OaepSha1;
}

/// Basic128Rsa15 security policy (deprecated in OPC UA 1.04)
///
/// * AsymmetricSignatureAlgorithm – [RsaSha1](http://www.w3.org/2000/09/xmldsig#rsa-sha1).
/// * AsymmetricEncryptionAlgorithm – [Rsa15](http://www.w3.org/2001/04/xmlenc#rsa-1_5).
/// * SymmetricSignatureAlgorithm – [HmacSha1](http://www.w3.org/2000/09/xmldsig#hmac-sha1).
/// * SymmetricEncryptionAlgorithm – [Aes128](http://www.w3.org/2001/04/xmlenc#aes128-cbc).
/// * KeyDerivationAlgorithm – [PSha1](http://docs.oasis-open.org/ws-sx/ws-secureconversation/200512/dk/p_sha1).
///
/// # Limits
///
///   DerivedSignatureKeyLength – 128 bits
///   AsymmetricKeyLength - 1024-2048 bits
///   SecureChannelNonceLength - 16 bytes
pub(crate) struct Basic128Rsa15;
impl RsaSecurityPolicy for Basic128Rsa15 {
    const SECURITY_POLICY: &str = "Basic128Rsa15";
    const SECURITY_POLICY_URI: &str = "http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15";
    const DEPRECATED: bool = true;
    const NONCE_LENGTH: usize = 16;

    const DERIVED_SIGNATURE_KEY_LENGTH: usize = 16;
    const ASYMMETRIC_KEY_LENGTH: (usize, usize) = (1024, 2048);

    type AsymmetricSignature = DsigRsaSha1;
    type SymmetricSignature = DsigHmacSha1;
    type SymmetricEncryption = Aes128Cbc;
    type AsymmetricEncryption = Pkcs1v15;
}

/// Basic256 security policy (deprecated in OPC UA 1.04)
///
/// * AsymmetricSignatureAlgorithm – [RsaSha1](http://www.w3.org/2000/09/xmldsig#rsa-sha1).
/// * AsymmetricEncryptionAlgorithm – [RsaOaep](http://www.w3.org/2001/04/xmlenc#rsa-oaep).
/// * SymmetricSignatureAlgorithm – [HmacSha1](http://www.w3.org/2000/09/xmldsig#hmac-sha1).
/// * SymmetricEncryptionAlgorithm – [Aes256](http://www.w3.org/2001/04/xmlenc#aes256-cbc).
/// * KeyDerivationAlgorithm – [PSha1](http://docs.oasis-open.org/ws-sx/ws-secureconversation/200512/dk/p_sha1).
///
/// # Limits
///
///   DerivedSignatureKeyLength – 192 bits
///   AsymmetricKeyLength - 1024-2048 bits
///   SecureChannelNonceLength - 32 bytes
pub(crate) struct Basic256;
impl RsaSecurityPolicy for Basic256 {
    const SECURITY_POLICY: &str = "Basic256";
    const SECURITY_POLICY_URI: &str = "http://opcfoundation.org/UA/SecurityPolicy#Basic256";
    const DEPRECATED: bool = true;
    const NONCE_LENGTH: usize = 32;

    const DERIVED_SIGNATURE_KEY_LENGTH: usize = 24;
    const ASYMMETRIC_KEY_LENGTH: (usize, usize) = (1024, 2048);

    type AsymmetricSignature = DsigRsaSha1;
    type SymmetricSignature = DsigHmacSha1;
    type SymmetricEncryption = Aes256Cbc;
    type AsymmetricEncryption = OaepSha1;
}

#[cfg(test)]
mod tests {
    use crate::{
        random, ChunkContext, DecryptionState, EncryptionState, SecurityPolicy, SymmetricKey,
        SymmetricKeys, MESSAGE_SIZE_OFFSET,
    };

    /// CBC policies don't use the chunk context.
    const CONTEXT: ChunkContext = ChunkContext {
        token_id: 1,
        last_sequence_number: 1,
    };

    #[test]
    fn aes_test() {
        // Create a random 128-bit key
        let mut raw_key = [0u8; 16];
        random::bytes(&mut raw_key);

        // Create a random iv.
        let mut iv = [0u8; 16];
        random::bytes(&mut iv);

        let aes_key = SymmetricKey::new(raw_key.to_vec());

        let keys = SymmetricKeys {
            signing_key: [0u8; 16].to_vec(),
            encryption_key: aes_key,
            initialization_vector: iv.to_vec(),
        };

        let policy = SecurityPolicy::Basic128Rsa15;

        // A chunk is an unencrypted header followed by the message, padded to whole blocks.
        const HEADER_SIZE: usize = 8;
        let message = b"01234567890123450123456789012345";
        let signature_size = policy.symmetric_signature_size();
        let mut chunk = vec![0u8; HEADER_SIZE];
        chunk.extend_from_slice(message);
        let mut output = vec![0u8; 256];

        let mut state = EncryptionState::new(
            &chunk,
            &mut output,
            HEADER_SIZE,
            signature_size,
            policy.symmetric_padding_info(),
            CONTEXT,
        )
        .unwrap();
        // Symmetric encryption doesn't change the size, so the header is final.
        let header = state.data()[..HEADER_SIZE].to_vec();
        let encrypted_size = policy
            .symmetric_sign_and_encrypt(&keys, &mut state)
            .unwrap();
        assert_eq!(encrypted_size % policy.plain_block_size(), 0);
        let ciphertext = &output[HEADER_SIZE..HEADER_SIZE + encrypted_size];
        assert_ne!(&ciphertext[..message.len()], &message[..]);
        let received = [&header[..], ciphertext].concat();
        assert_eq!(
            &received[MESSAGE_SIZE_OFFSET..MESSAGE_SIZE_OFFSET + 4],
            &(received.len() as u32).to_le_bytes()
        );

        // Decrypting gives back the chunk, without padding and signature.
        let mut state =
            DecryptionState::new(&received, HEADER_SIZE, signature_size, CONTEXT).unwrap();
        policy
            .symmetric_decrypt_and_verify(&keys, &mut state)
            .unwrap();
        let decrypted = state.finish().unwrap();
        assert_eq!(&decrypted[HEADER_SIZE..], &message[..]);
        assert_eq!(
            &decrypted[MESSAGE_SIZE_OFFSET..MESSAGE_SIZE_OFFSET + 4],
            &(chunk.len() as u32).to_le_bytes()
        );

        // Any change to the received chunk, header included, fails verification.
        for i in [0, MESSAGE_SIZE_OFFSET, HEADER_SIZE, received.len() - 1] {
            let mut tampered = received.clone();
            tampered[i] ^= 1;
            let mut state =
                DecryptionState::new(&tampered, HEADER_SIZE, signature_size, CONTEXT).unwrap();
            assert!(policy
                .symmetric_decrypt_and_verify(&keys, &mut state)
                .is_err());
        }
    }
}
