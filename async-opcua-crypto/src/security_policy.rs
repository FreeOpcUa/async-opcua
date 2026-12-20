// OPCUA for Rust
// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2017-2024 Adam Lock

//! Security policy is the symmetric, asymmetric encryption / decryption + signing / verification
//! algorithms to use and enforce for the current session.
use std::fmt;
use std::str::FromStr;

use tracing::error;

use opcua_types::{constants, Error};

use crate::{
    policy::{PaddingInfo, SecureChannelRole, SecurityPolicyImpl},
    DecryptionState, EncryptionState, PrivateKey, PublicKey,
};

use crate::policy::{rsa::*, rsadh::*, NonePolicy, SymmetricKeys};

macro_rules! call_with_policy {
    (_inner $r:expr, $($p:ident: $ty:ty,)+ |$x:ident| $t:tt) => {
        match $r {
            $(
                Self::$p => {
                    type $x = $ty;
                    #[allow(unused_braces)]
                    $t
                }
            )*
            Self::Unknown => panic!("Unknown security policy"),
        }
    };

    ($r:expr, |$x:ident| $t:tt) => {
        call_with_policy!(_inner $r,
            None: NonePolicy,
            Aes128Sha256RsaOaep: RsaPolicy<Aes128Sha256RsaOaep>,
            Basic256Sha256: RsaPolicy<Basic256Sha256>,
            Aes256Sha256RsaPss: RsaPolicy<Aes256Sha256RsaPss>,
            Basic128Rsa15: RsaPolicy<Basic128Rsa15>,
            Basic256: RsaPolicy<Basic256>,
            RsaDhAesGcm: RsaDhPolicy<RsaDhAesGcm>,
            |$x| $t
        )
    };
}

/// SecurityPolicy implies what encryption and signing algorithms and their relevant key strengths
/// are used during an encrypted session.
#[derive(Debug, Clone, PartialEq, Copy)]
pub enum SecurityPolicy {
    /// Security policy is unknown, this is generally an error.
    Unknown,
    /// No security.
    None,
    /// AES128/SHA256 RSA-OAEP.
    Aes128Sha256RsaOaep,
    /// Basic256/SHA256
    Basic256Sha256,
    /// AES256/SHA256 RSA-PSS
    Aes256Sha256RsaPss,
    /// Basic128. Note that this security policy is deprecated.
    Basic128Rsa15,
    /// Basic256.
    Basic256,
    /// RSA-DH AesGcm
    RsaDhAesGcm,
}

impl fmt::Display for SecurityPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_str())
    }
}

impl FromStr for SecurityPolicy {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            constants::SECURITY_POLICY_NONE | constants::SECURITY_POLICY_NONE_URI => {
                SecurityPolicy::None
            }
            Basic128Rsa15::SECURITY_POLICY | Basic128Rsa15::SECURITY_POLICY_URI => {
                SecurityPolicy::Basic128Rsa15
            }
            Basic256::SECURITY_POLICY | Basic256::SECURITY_POLICY_URI => SecurityPolicy::Basic256,
            Basic256Sha256::SECURITY_POLICY | Basic256Sha256::SECURITY_POLICY_URI => {
                SecurityPolicy::Basic256Sha256
            }
            Aes128Sha256RsaOaep::SECURITY_POLICY | Aes128Sha256RsaOaep::SECURITY_POLICY_URI => {
                SecurityPolicy::Aes128Sha256RsaOaep
            }
            Aes256Sha256RsaPss::SECURITY_POLICY | Aes256Sha256RsaPss::SECURITY_POLICY_URI => {
                SecurityPolicy::Aes256Sha256RsaPss
            }
            RsaDhAesGcm::SECURITY_POLICY | RsaDhAesGcm::SECURITY_POLICY_URI => {
                SecurityPolicy::RsaDhAesGcm
            }
            _ => {
                error!("Specified security policy \"{}\" is not recognized", s);
                SecurityPolicy::Unknown
            }
        })
    }
}

impl From<SecurityPolicy> for String {
    fn from(v: SecurityPolicy) -> String {
        v.to_str().to_string()
    }
}

impl SecurityPolicy {
    /// Get the security policy URI from this policy.
    ///
    /// This will panic if the security policy is `Unknown`.
    pub fn to_uri(&self) -> &'static str {
        call_with_policy!(self, |T| { T::uri() })
    }

    /// Returns true if the security policy is supported. It might be recognized but be unsupported by the implementation
    pub fn is_supported(&self) -> bool {
        matches!(
            self,
            SecurityPolicy::None
                | SecurityPolicy::Basic128Rsa15
                | SecurityPolicy::Basic256
                | SecurityPolicy::Basic256Sha256
                | SecurityPolicy::Aes128Sha256RsaOaep
                | SecurityPolicy::Aes256Sha256RsaPss
                | SecurityPolicy::RsaDhAesGcm
        )
    }

    /// Returns true if the security policy has been deprecated by the OPC UA specification
    pub fn is_deprecated(&self) -> bool {
        // Since 1.04 because SHA-1 is no longer considered safe
        call_with_policy!(self, |T| { T::is_deprecated() })
    }

    /// Get a string representation of this policy.
    ///
    /// This will panic if the security policy is `Unknown`.
    pub fn to_str(&self) -> &'static str {
        call_with_policy!(self, |T| { T::as_str() })
    }

    /// Get the asymmetric encryption algorithm for this security policy.
    ///
    /// This will panic if the security policy is `Unknown` or `None`.
    pub fn asymmetric_encryption_algorithm(&self) -> Option<&'static str> {
        call_with_policy!(self, |T| { T::asymmetric_encryption_algorithm() })
    }

    /// Get the asymmetric signature algorithm for this security policy.
    ///
    /// This will panic if the security policy is `Unknown` or `None`.
    pub fn asymmetric_signature_algorithm(&self) -> &'static str {
        call_with_policy!(self, |T| { T::asymmetric_signature_algorithm() })
    }

    /// Plaintext block size in bytes.
    ///
    /// This will panic if the security policy is `Unknown` or `None`.
    pub fn plain_block_size(&self) -> usize {
        call_with_policy!(self, |T| { T::plain_text_block_size() })
    }

    /// Signature size in bytes.
    ///
    /// This will panic if the security policy is `Unknown`.
    pub fn symmetric_signature_size(&self) -> usize {
        call_with_policy!(self, |T| { T::symmetric_signature_size() })
    }

    /// Tests if the supplied key length is valid for this policy
    pub fn is_valid_keylength(&self, keylength: usize) -> bool {
        call_with_policy!(self, |T| { T::is_valid_key_length(keylength) })
    }

    /// Length of the secure channel nonce for this security policy.
    pub fn secure_channel_nonce_length(&self) -> usize {
        if matches!(self, SecurityPolicy::Unknown) {
            // Fallback, but this probably isn't valid and will fail shortly.
            return 32;
        }

        call_with_policy!(self, |T| { T::nonce_length() })
    }

    /// Get the security policy from the given URI. Returns `Unknown`
    /// if the URI does not match any known policy.
    pub fn from_uri(uri: &str) -> SecurityPolicy {
        match uri {
            constants::SECURITY_POLICY_NONE_URI => SecurityPolicy::None,
            Basic128Rsa15::SECURITY_POLICY_URI => SecurityPolicy::Basic128Rsa15,
            Basic256::SECURITY_POLICY_URI => SecurityPolicy::Basic256,
            Basic256Sha256::SECURITY_POLICY_URI => SecurityPolicy::Basic256Sha256,
            Aes128Sha256RsaOaep::SECURITY_POLICY_URI => SecurityPolicy::Aes128Sha256RsaOaep,
            Aes256Sha256RsaPss::SECURITY_POLICY_URI => SecurityPolicy::Aes256Sha256RsaPss,
            RsaDhAesGcm::SECURITY_POLICY_URI => SecurityPolicy::RsaDhAesGcm,
            _ => {
                error!(
                    "Specified security policy uri \"{}\" is not recognized",
                    uri
                );
                SecurityPolicy::Unknown
            }
        }
    }

    /// Returns whether the security policy uses legacy sequence numbers.
    pub fn legacy_sequence_numbers(&self) -> bool {
        call_with_policy!(self, |T| { T::uses_legacy_sequence_numbers() })
    }

    /// Returns whether the security policy requires the secure channel enhancements.
    /// Among other things, the first OpenSecureChannel response signs the request's
    /// signature, and the session handshake signatures are bound to the secure channel.
    pub fn secure_channel_enhancements(&self) -> bool {
        call_with_policy!(self, |T| { T::secure_channel_enhancements() })
    }

    /// Hash a DER encoded certificate with the policy's CertificateThumbprintAlgorithm, as
    /// the session handshake signatures do with the secure channel enhancements.
    pub fn certificate_thumbprint(&self, certificate: &[u8]) -> Result<Vec<u8>, Error> {
        call_with_policy!(self, |T| { T::certificate_thumbprint(certificate) })
    }

    /// Begin a key exchange.
    /// The returned exchange object will provide a local nonce that should
    /// be sent to the other party in the secure channel negotiation.
    /// Once open request/response messages have been exchanged, call
    /// `derive_keys` on the exchange object with the remote nonce
    /// received from the other party to derive the shared AES keys.
    pub fn begin_key_exchange(
        &self,
        role: SecureChannelRole,
    ) -> Box<dyn crate::symmetric::key_exchange::KeyExchange> {
        call_with_policy!(self, |T| { T::begin_key_exchange(role) })
    }

    /// Produce a signature of the data using an asymmetric key. Stores the signature in the supplied
    /// `signature` buffer. Returns the size of the signature within that buffer.
    pub fn asymmetric_sign(
        &self,
        signing_key: &PrivateKey,
        data: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Error> {
        call_with_policy!(self, |T| {
            T::asymmetric_sign(signing_key, data, signature)
        })
    }

    /// Verifies a signature of the data using an asymmetric key. In a debugging scenario, the
    /// signing key can also be supplied so that the supplied signature can be compared to a freshly
    /// generated signature.
    pub fn asymmetric_verify_signature(
        &self,
        verification_key: &PublicKey,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        call_with_policy!(self, |T| {
            T::asymmetric_verify_signature(verification_key, data, signature)
        })
    }

    /// Get information about message padding for symmetric encryption using this policy.
    pub fn symmetric_padding_info(&self) -> Option<PaddingInfo> {
        call_with_policy!(self, |T| { T::symmetric_padding_info() })
    }

    /// Get information about message padding for asymmetric encryption using this policy,
    /// requires the public key of the receiver.
    pub fn asymmetric_padding_info(&self, remote_key_size: usize) -> Option<PaddingInfo> {
        call_with_policy!(self, |T| { T::asymmetric_padding_info(remote_key_size) })
    }

    /// Calculate the size of the cipher text for asymmetric encryption.
    pub fn calculate_cipher_text_size(&self, plain_text_size: usize, key: &PublicKey) -> usize {
        call_with_policy!(self, |T| {
            T::calculate_cipher_text_size(plain_text_size, key)
        })
    }

    /// Encrypts a message using the supplied encryption key, returns the encrypted size. Destination
    /// buffer must be large enough to hold encrypted bytes including any padding.
    pub fn asymmetric_encrypt(
        &self,
        encryption_key: &PublicKey,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<usize, Error> {
        call_with_policy!(self, |T| {
            T::asymmetric_encrypt(encryption_key, src, dst)
        })
    }

    /// Sign and encrypt the message in `state`. Returns the encrypted size.
    pub fn asymmetric_sign_and_encrypt(
        &self,
        own_private_key: &PrivateKey,
        remote_public_key: &PublicKey,
        state: &mut EncryptionState<'_>,
    ) -> Result<usize, Error> {
        call_with_policy!(self, |T| {
            T::asymmetric_sign_and_encrypt(own_private_key, remote_public_key, state)
        })
    }

    /// Decrypts a message whose thumbprint matches the x509 cert and private key pair.
    ///
    /// Returns the number of decrypted bytes
    pub fn asymmetric_decrypt(
        &self,
        decryption_key: &PrivateKey,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<usize, Error> {
        call_with_policy!(self, |T| {
            T::asymmetric_decrypt(decryption_key, src, dst)
        })
    }

    /// Decrypt the chunk in `state` using our private key, verify its signature using the
    /// sender's public key, and remove its padding.
    pub fn asymmetric_decrypt_and_verify(
        &self,
        own_private_key: &PrivateKey,
        remote_public_key: &PublicKey,
        state: &mut DecryptionState<'_>,
    ) -> Result<(), Error> {
        call_with_policy!(self, |T| {
            T::asymmetric_decrypt_and_verify(own_private_key, remote_public_key, state)
        })
    }

    /// Verify the signature of a chunk in `state` that is signed but not encrypted.
    pub fn symmetric_verify(
        &self,
        keys: &SymmetricKeys,
        state: &mut DecryptionState<'_>,
    ) -> Result<(), Error> {
        call_with_policy!(self, |T| { T::symmetric_verify(keys, state) })
    }

    /// Decrypt the chunk in `state`, verify its signature, and remove its padding.
    pub fn symmetric_decrypt_and_verify(
        &self,
        keys: &SymmetricKeys,
        state: &mut DecryptionState<'_>,
    ) -> Result<(), Error> {
        call_with_policy!(self, |T| { T::symmetric_decrypt_and_verify(keys, state) })
    }

    /// Produce a signature of some data using the supplied symmetric key. Signing algorithm is determined
    /// by the security policy. Signature is stored in the supplied `signature` argument.
    pub fn symmetric_sign(
        &self,
        keys: &SymmetricKeys,
        state: &mut EncryptionState<'_>,
    ) -> Result<(), Error> {
        call_with_policy!(self, |T| { T::symmetric_sign(keys, state) })
    }

    /// Encrypt the supplied data using the supplied key storing the result in the destination.
    pub fn symmetric_sign_and_encrypt(
        &self,
        keys: &SymmetricKeys,
        state: &mut EncryptionState<'_>,
    ) -> Result<usize, Error> {
        call_with_policy!(self, |T| { T::symmetric_sign_and_encrypt(keys, state) })
    }

    /// Get the key length used for symmetric encryption.
    pub fn encrypting_key_length(&self) -> usize {
        call_with_policy!(self, |T| { T::encrypting_key_length() })
    }
}
