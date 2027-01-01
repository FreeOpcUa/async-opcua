// OPCUA for Rust
// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2017-2024 Adam Lock

//! The secure channel handles security on an OPC-UA connection.

use std::{collections::HashMap, io::Cursor, ops::Deref, sync::Arc, time::Instant};

use chrono::Duration;
use tracing::{error, trace};

use opcua_crypto::{
    CertificateStore, ChainedSecret, ChunkContext, DecryptionState, EncryptionState, KeyExchange,
    KeySize, PaddingInfo, PrivateKey, PublicKey, SecureChannelRole, SecurityPolicy,
    SessionSignatureContext, SymmetricKeys, X509,
};
use opcua_types::{
    status_code::StatusCode, ByteString, ChannelSecurityToken, ContextOwned, DateTime,
    DecodingOptions, Error, MessageSecurityMode, NamespaceMap, SimpleBinaryDecodable,
};
use parking_lot::{Mutex, RwLock};

use super::{
    message_chunk::{MessageChunk, MessageChunkHeader, MessageChunkType},
    security_header::{AsymmetricSecurityHeader, SecurityHeader, SymmetricSecurityHeader},
};

#[derive(Debug)]
struct RemoteKeys {
    keys: SymmetricKeys,
    expires_at: DateTime,
}

/// The longest secure channel token lifetime either side will use, 24 hours.
///
/// Authenticated encryption builds each chunk's initialization vector from the token and the
/// sequence number, which wraps after 2^32 chunks. Renewing the token at least this often
/// keeps the IV unique unless more than about 50,000 chunks a second are sent.
/// A server may grant a token lifetime of up to 2^32 ms, around 49 days, so a client
/// renews after 3/4 of this at the latest, whatever the server says.
pub const MAX_TOKEN_LIFETIME_MS: u32 = 24 * 60 * 60 * 1000;

/// The secure channel enhancements bind the channel to its first OpenSecureChannel
/// exchange: the response's signature also covers the request's signature, and the
/// response's signature is the channel thumbprint, which the session handshake signs.
/// Renewals sign as before.
#[derive(Debug, Default)]
struct ChannelBinding {
    /// The signature of the first OpenSecureChannel request, from when it is sent (client)
    /// or received (server), until the response.
    request_signature: Option<Vec<u8>>,
    /// The signature of the first OpenSecureChannel response.
    thumbprint: Option<Vec<u8>>,
}

/// Holds all of the security information related to this session
pub struct SecureChannel {
    // The side of the secure channel that this role belongs to, client or server
    role: SecureChannelRole,
    /// The security policy for the connection, None or Encryption/Signing settings
    security_policy: SecurityPolicy,
    /// The security mode for the connection, None, Sign, SignAndEncrypt
    security_mode: MessageSecurityMode,
    /// Secure channel id
    secure_channel_id: u32,
    /// Token creation time.
    token_created_at: DateTime,
    /// Token lifetime
    token_lifetime: u32,
    /// Token identifier
    token_id: u32,
    /// Our certificate
    cert: Option<X509>,
    /// Our private key
    private_key: Option<PrivateKey>,
    /// Their certificate
    remote_cert: Option<X509>,
    /// Their nonce provided by open secure channel
    remote_nonce: Vec<u8>,
    /// Our nonce generated while handling open secure channel
    local_nonce: Vec<u8>,
    /// State for an ongoing key exchange, if any.
    /// This is performed as part of the OpenSecureChannel process.
    /// It is initiated by the client, and completed when both sides
    /// have exchanged nonces.
    key_exchange_state: Option<Box<dyn KeyExchange>>,
    /// Set while sending and receiving OpenSecureChannel messages, which happens under a
    /// shared reference.
    channel_binding: Mutex<ChannelBinding>,
    /// The previous secret. With secure channel enhancements enabled, this is chained
    /// into the new keys.
    chained_secret: ChainedSecret,

    /// Client (i.e. other end's set of keys) Symmetric Signing Key, Encrypt Key, IV
    ///
    /// This is a map of channel token ids and their respective keys. We need to keep
    /// the old keys around as the client should accept messages secured by an expired
    /// SecurityToken for up to 25 % of the token lifetime.
    ///
    /// See the "OpenSecureChannel" section in the spec for more info:
    /// [Part 4, 5.5.2](https://reference.opcfoundation.org/Core/Part4/v105/docs/5.5.2)
    remote_keys: HashMap<u32, RemoteKeys>,
    /// Server (i.e. our end's set of keys) Symmetric Signing Key, Decrypt Key, IV
    local_keys: Option<SymmetricKeys>,
    /// Decoding options
    encoding_context: Arc<RwLock<ContextOwned>>,
}

impl SecureChannel {
    /// For testing purposes only. Creates a client role secure channel.
    #[cfg(test)]
    pub fn new_no_certificate_store() -> SecureChannel {
        Self::new_no_certificate_store_with_role(SecureChannelRole::Client)
    }

    /// For testing purposes only
    #[cfg(test)]
    pub fn new_no_certificate_store_with_role(role: SecureChannelRole) -> SecureChannel {
        SecureChannel {
            role,
            security_policy: SecurityPolicy::None,
            security_mode: MessageSecurityMode::None,
            secure_channel_id: 0,
            token_id: 0,
            token_created_at: DateTime::now(),
            token_lifetime: 0,
            local_nonce: Vec::new(),
            remote_nonce: Vec::new(),
            cert: None,
            private_key: None,
            remote_cert: None,
            local_keys: None,
            encoding_context: Default::default(),
            remote_keys: HashMap::new(),
            key_exchange_state: None,
            channel_binding: Mutex::new(ChannelBinding::default()),
            chained_secret: ChainedSecret::default(),
        }
    }

    /// Create a new secure channel with the given certificate store
    /// and role.
    pub fn new(
        certificate_store: Arc<CertificateStore>,
        role: SecureChannelRole,
        encoding_context: Arc<RwLock<ContextOwned>>,
    ) -> SecureChannel {
        let (cert, private_key) = {
            let (cert, pkey) = match certificate_store
                .read_own_key_pair(opcua_crypto::ApplicationCertificateKind::RSA)
            {
                Ok((cert, key)) => (Some(cert), Some(key)),
                Err(e) => {
                    tracing::error!(
                        "Failed to load application certificate and/or private key: {e}"
                    );
                    (None, None)
                }
            };

            (cert, pkey)
        };
        SecureChannel {
            role,
            security_mode: MessageSecurityMode::None,
            security_policy: SecurityPolicy::None,
            secure_channel_id: 0,
            token_id: 0,
            token_created_at: DateTime::now(),
            token_lifetime: 0,
            local_nonce: Vec::new(),
            remote_nonce: Vec::new(),
            cert,
            private_key,
            remote_cert: None,
            local_keys: None,
            encoding_context,
            remote_keys: HashMap::new(),
            key_exchange_state: None,
            channel_binding: Mutex::new(ChannelBinding::default()),
            chained_secret: ChainedSecret::default(),
        }
    }

    /// Return `true` if this channel is for a client.
    pub fn is_client_role(&self) -> bool {
        self.role == SecureChannelRole::Client
    }

    /// Set the application certificate.
    pub fn set_cert(&mut self, cert: Option<X509>) {
        self.cert = cert;
    }

    /// Get the application certificate.
    pub fn cert(&self) -> Option<X509> {
        self.cert.clone()
    }

    /// Set the remote certificate.
    pub fn set_remote_cert(&mut self, remote_cert: Option<X509>) {
        self.remote_cert = remote_cert;
    }

    /// Get the remote certificate.
    pub fn remote_cert(&self) -> Option<X509> {
        self.remote_cert.clone()
    }

    /// Set the application private key.
    pub fn set_private_key(&mut self, private_key: Option<PrivateKey>) {
        self.private_key = private_key;
    }

    /// Get the application private key.
    pub fn private_key(&self) -> Option<&PrivateKey> {
        self.private_key.as_ref()
    }

    /// Get the application security mode.
    pub fn security_mode(&self) -> MessageSecurityMode {
        self.security_mode
    }

    /// Set the application security mode.
    pub fn set_security_mode(&mut self, security_mode: MessageSecurityMode) {
        self.security_mode = security_mode;
    }

    /// Get the application security policy.
    pub fn security_policy(&self) -> SecurityPolicy {
        self.security_policy
    }

    /// Set the application security policy.
    pub fn set_security_policy(&mut self, security_policy: SecurityPolicy) {
        self.security_policy = security_policy;
    }

    /// Clear the configured security token.
    pub fn clear_security_token(&mut self) {
        *self.channel_binding.get_mut() = ChannelBinding::default();
        self.chained_secret = ChainedSecret::default();
        self.secure_channel_id = 0;
        self.token_id = 0;
        self.token_created_at = DateTime::now();
        self.token_lifetime = 0;
    }

    /// Set the channel security token.
    pub fn set_security_token(&mut self, channel_token: ChannelSecurityToken) {
        self.secure_channel_id = channel_token.channel_id;
        self.token_id = channel_token.token_id;
        // Use the local time for token creation instead of the time in the message,
        // as that is server time, and we want to renew based on _client_ time.
        self.token_created_at = DateTime::now();
        self.token_lifetime = channel_token.revised_lifetime.min(MAX_TOKEN_LIFETIME_MS);
    }

    /// The channel thumbprint from the secure channel enhancements: the signature of the
    /// first OpenSecureChannel response. `None` if the policy does not use the
    /// enhancements, or the channel is not open yet.
    pub fn channel_thumbprint(&self) -> Option<Vec<u8>> {
        self.channel_binding.lock().thumbprint.clone()
    }

    /// Create a partial session signature context with the parts available in the
    /// channel. The remaining parts must be provided by the session.
    pub fn session_signature_context(&self) -> SessionSignatureContext {
        let (server_channel_certificate, client_channel_certificate) = match self.role {
            SecureChannelRole::Client => (self.remote_cert.clone(), self.cert.clone()),
            SecureChannelRole::Server => (self.cert.clone(), self.remote_cert.clone()),
        };
        SessionSignatureContext {
            channel_thumbprint: self.channel_thumbprint().unwrap_or_default(),
            server_channel_certificate,
            client_channel_certificate,
            security_mode: self.security_mode,
            ..Default::default()
        }
    }

    /// Set the ID of the secure channel, this is chosen by the server.
    pub fn set_secure_channel_id(&mut self, secure_channel_id: u32) {
        self.secure_channel_id = secure_channel_id;
    }

    /// Get the ID of the secure channel on the server.
    pub fn secure_channel_id(&self) -> u32 {
        self.secure_channel_id
    }

    /// Get the time the currently active token was created.
    pub fn token_created_at(&self) -> DateTime {
        self.token_created_at
    }

    /// Get the lifetime of the active token.
    pub fn token_lifetime(&self) -> u32 {
        self.token_lifetime
    }

    /// Set the ID of the active token.
    pub fn set_token_id(&mut self, token_id: u32) {
        self.token_id = token_id;
    }

    /// Get the ID of the active token.
    pub fn token_id(&self) -> u32 {
        self.token_id
    }

    /// Set the offset in time between the clock of the server and client.
    pub fn set_client_offset(&mut self, client_offset: chrono::Duration) {
        self.encoding_context.write().options_mut().client_offset = client_offset;
    }

    /// Set the decoding options, will not change the client offset.
    pub fn set_decoding_options(&mut self, decoding_options: DecodingOptions) {
        let mut context = self.encoding_context.write();
        let offset = context.options().client_offset;
        (*context.options_mut()) = DecodingOptions {
            client_offset: offset,
            ..decoding_options
        };
    }

    /// Get a reference to the encoding context.
    pub fn context(&self) -> impl Deref<Target = ContextOwned> + '_ {
        self.encoding_context.read()
    }

    /// Get a reference counted reference to the encoding context.
    pub fn context_arc(&self) -> Arc<RwLock<ContextOwned>> {
        self.encoding_context.clone()
    }

    /// Set the namespace map.
    pub fn set_namespaces(&self, namespaces: NamespaceMap) {
        *self.encoding_context.write().namespaces_mut() = namespaces;
    }

    /// Get the decoding options.
    pub fn decoding_options(&self) -> DecodingOptions {
        self.context().options().clone()
    }

    /// Test if the secure channel token needs to be renewed. The algorithm determines it needs
    /// to be renewed if the issue period has elapsed by 75% or more.
    pub fn should_renew_security_token(&self) -> bool {
        if self.token_id() == 0 {
            false
        } else {
            // Check if secure channel 75% close to expiration in which case send a renew
            let renew_lifetime = i64::from(self.token_lifetime) * 3 / 4;
            let renew_lifetime = Duration::milliseconds(renew_lifetime);
            // Renew the token?
            DateTime::now() - self.token_created_at > renew_lifetime
        }
    }

    /// Makes a security header according to the type of message being sent, symmetric or asymmetric
    pub fn make_security_header(&self, message_type: MessageChunkType) -> SecurityHeader {
        match message_type {
            MessageChunkType::OpenSecureChannel => {
                let asymmetric_security_header = if self.security_policy == SecurityPolicy::None {
                    trace!("AsymmetricSecurityHeader security policy none");
                    AsymmetricSecurityHeader::none()
                } else {
                    let receiver_certificate_thumbprint =
                        if let Some(ref remote_cert) = self.remote_cert {
                            remote_cert.thumbprint().as_byte_string()
                        } else {
                            ByteString::null()
                        };
                    AsymmetricSecurityHeader::new(
                        self.security_policy,
                        self.cert.as_ref().unwrap(),
                        receiver_certificate_thumbprint,
                    )
                };
                trace!(
                    "AsymmetricSecurityHeader = {:?}",
                    asymmetric_security_header
                );
                SecurityHeader::Asymmetric(asymmetric_security_header)
            }
            _ => SecurityHeader::Symmetric(SymmetricSecurityHeader {
                token_id: self.token_id,
            }),
        }
    }

    /// Creates a nonce for the connection. The nonce should be the same size as the symmetric key
    pub fn begin_key_exchange(&mut self) {
        let exchange = self.security_policy.begin_key_exchange(self.role);
        self.local_nonce = exchange.get_local_nonce();
        self.key_exchange_state = Some(exchange);
    }

    #[cfg(test)]
    pub(crate) fn begin_key_exchange_with_local_nonce(&mut self, local_nonce: &[u8]) {
        let mut exchange = self.security_policy.begin_key_exchange(self.role);
        exchange.set_local_nonce(local_nonce);
        self.local_nonce = exchange.get_local_nonce();
        self.key_exchange_state = Some(exchange);
    }

    /// Sets the remote certificate
    pub fn set_remote_cert_from_byte_string(
        &mut self,
        remote_cert: &ByteString,
    ) -> Result<(), Error> {
        self.remote_cert = if remote_cert.is_null_or_empty() {
            None
        } else {
            Some(X509::from_byte_string(remote_cert)?)
        };
        Ok(())
    }

    /// Obtains the remote certificate as a byte string
    pub fn remote_cert_as_byte_string(&self) -> ByteString {
        if let Some(ref remote_cert) = self.remote_cert {
            remote_cert.as_byte_string()
        } else {
            ByteString::null()
        }
    }

    /// For secure channel requests, validate that the nonce has the correct length.
    pub fn validate_secure_channel_nonce_length(&self, nonce: &ByteString) -> Result<(), Error> {
        if self.security_policy != SecurityPolicy::None
            && nonce.len() != self.security_policy.secure_channel_nonce_length()
        {
            error!(
                "Nonce is invalid length {}, expecting {}. {:?}",
                nonce.len(),
                self.security_policy.secure_channel_nonce_length(),
                nonce
            );
            Err(Error::new(
                StatusCode::BadNonceInvalid,
                format!(
                    "Nonce is invalid length {}, expecting {}. {:?}",
                    nonce.len(),
                    self.security_policy.secure_channel_nonce_length(),
                    nonce
                ),
            ))
        } else {
            Ok(())
        }
    }

    /// Set their nonce which should be the same as the symmetric key
    pub fn set_remote_nonce_from_byte_string(
        &mut self,
        remote_nonce: &ByteString,
    ) -> Result<(), Error> {
        if let Some(ref remote_nonce) = remote_nonce.value {
            self.remote_nonce = remote_nonce.to_vec();
            Ok(())
        } else if self.security_policy != SecurityPolicy::None {
            error!("Remote nonce is invalid {:?}", remote_nonce);
            Err(Error::new(
                StatusCode::BadNonceInvalid,
                "Remote nonce is invalid",
            ))
        } else {
            Ok(())
        }
    }

    /// Part 6
    /// 6.7.5
    /// Deriving keys Once the SecureChannel is established the Messages are signed and encrypted with
    /// keys derived from the Nonces exchanged in the OpenSecureChannel call. These keys are derived by passing the Nonces to a pseudo-random function which produces a sequence of bytes from a set of inputs. A pseudo-random function is represented by the following function declaration:
    ///
    /// ```c++
    /// Byte[] PRF( Byte[] secret,  Byte[] seed,  Int32 length,  Int32 offset)
    /// ```
    ///
    /// Where length is the number of bytes to return and offset is a number of bytes from the beginning of the sequence.
    ///
    /// The lengths of the keys that need to be generated depend on the SecurityPolicy used for the channel.
    /// The following information is specified by the SecurityPolicy:
    ///
    /// a) SigningKeyLength (from the DerivedSignatureKeyLength);
    /// b) EncryptingKeyLength (implied by the SymmetricEncryptionAlgorithm);
    /// c) EncryptingBlockSize (implied by the SymmetricEncryptionAlgorithm).
    ///
    /// The parameters passed to the pseudo random function are specified in Table 33.
    ///
    /// Table 33 – Cryptography key generation parameters
    ///
    /// Key | Secret | Seed | Length | Offset
    /// ClientSigningKey | ServerNonce | ClientNonce | SigningKeyLength | 0
    /// ClientEncryptingKey | ServerNonce | ClientNonce | EncryptingKeyLength | SigningKeyLength
    /// ClientInitializationVector | ServerNonce | ClientNonce | EncryptingBlockSize | SigningKeyLength + EncryptingKeyLength
    /// ServerSigningKey | ClientNonce | ServerNonce | SigningKeyLength | 0
    /// ServerEncryptingKey | ClientNonce | ServerNonce | EncryptingKeyLength | SigningKeyLength
    /// ServerInitializationVector | ClientNonce | ServerNonce | EncryptingBlockSize | SigningKeyLength + EncryptingKeyLength
    ///
    /// The Client keys are used to secure Messages sent by the Client. The Server keys
    /// are used to secure Messages sent by the Server.
    ///
    pub fn derive_keys(&mut self) -> Result<(), Error> {
        let Some(exchange) = self.key_exchange_state.take() else {
            return Err(Error::new(
                StatusCode::BadInternalError,
                "Key exchange has not been started",
            ));
        };

        // Part 6, 6.8.1: with the secure channel enhancements, renewals chain the secret
        // the current keys were derived from into the new keys.
        let key_pair = if self.security_policy.secure_channel_enhancements() {
            exchange.derive_keypair(&self.remote_nonce, &mut self.chained_secret)
        } else {
            exchange.derive_keypair(&self.remote_nonce, &mut ChainedSecret::default())
        }?;

        self.insert_remote_keys(key_pair.remote);
        self.local_keys = Some(key_pair.local);

        Ok(())
    }

    /// Get the deadline as an [`Instant`] for token renewal, used
    /// for timeouts on the server.
    pub fn token_renewal_deadline(&self) -> Instant {
        let deadline =
            self.token_created_at + Duration::milliseconds((self.token_lifetime as i64) * 4 / 3);
        // Convert to instant by getting the time until expiration then adding that to now()
        let until_expiration = (deadline - DateTime::now()).num_milliseconds();
        if until_expiration < 0 {
            Instant::now()
        } else {
            Instant::now() + std::time::Duration::from_millis(until_expiration as u64)
        }
    }

    /// Calculates the signature size for a message depending on the supplied security header
    pub fn signature_size(&self, security_header: &SecurityHeader) -> usize {
        // Signature size in bytes
        match security_header {
            SecurityHeader::Asymmetric(security_header) => {
                if !security_header.sender_certificate.is_null() {
                    let x509 = X509::from_byte_string(&security_header.sender_certificate).unwrap();
                    x509.public_key().unwrap().size()
                } else {
                    trace!("No certificate / public key was supplied in the asymmetric security header");
                    0
                }
            }
            SecurityHeader::Symmetric(_) => {
                // Signature size comes from policy
                self.security_policy.symmetric_signature_size()
            }
        }
    }

    /// Get the plain text block size and minimum padding for this channel.
    /// Only makes sense if security policy is not None, and security mode is
    /// SignAndEncrypt
    pub fn get_padding_block_sizes(
        &self,
        security_header: &SecurityHeader,
        message_type: MessageChunkType,
    ) -> Result<Option<PaddingInfo>, Error> {
        if self.security_policy == SecurityPolicy::None
            || self.security_mode != MessageSecurityMode::SignAndEncrypt
                && !message_type.is_open_secure_channel()
        {
            return Ok(None);
        }

        match security_header {
            SecurityHeader::Asymmetric(security_header) => {
                if security_header.sender_certificate.is_null() {
                    error!("Sender has not supplied a certificate so it is doubtful that this will work");
                    Ok(Some(PaddingInfo {
                        block_size: self.security_policy.plain_block_size(),
                        minimum_padding: 1,
                    }))
                } else {
                    // Padding requires we look at the remote certificate and security policy
                    let x509 = self.remote_cert().ok_or_else(|| {
                        Error::new(
                            StatusCode::BadCertificateInvalid,
                            "Missing server certificate, this is required for asymmetric encryption"
                        )
                    })?;
                    let pk = x509.public_key()?;
                    Ok(self.security_policy.asymmetric_padding_info(pk.size()))
                }
            }
            SecurityHeader::Symmetric(_) => {
                // Plain text block size comes from policy
                Ok(self.security_policy.symmetric_padding_info())
            }
        }
    }

    fn log_crypto_data(message: &str, data: &[u8]) {
        crate::debug::log_buffer(message, data);
    }

    /// Applies security to a message chunk and yields a encrypted/signed block to be streamed.
    ///
    /// `last_sequence_number` is the sequence number of the last chunk sent on this secure
    /// channel, or 0 if there is none. Authenticated encryption uses it to build a unique
    /// initialization vector for each chunk.
    pub fn apply_security(
        &self,
        message_chunk: &MessageChunk,
        last_sequence_number: u32,
        dst: &mut [u8],
    ) -> Result<usize, StatusCode> {
        let size = if self.security_policy != SecurityPolicy::None
            && (self.security_mode == MessageSecurityMode::Sign
                || self.security_mode == MessageSecurityMode::SignAndEncrypt)
        {
            // S - Message Header
            // S - Security Header
            // S - Sequence Header - E
            // S - Body            - E
            // S - Padding         - E
            //     Signature       - E
            let chunk_info = message_chunk.chunk_info(self)?;
            let padding = self.get_padding_block_sizes(
                &chunk_info.security_header,
                chunk_info.message_header.message_type,
            )?;
            let header_size = chunk_info.sequence_header_offset;
            Self::log_crypto_data("Chunk before padding", &message_chunk.data[..]);

            // Encrypt and sign - open secure channel
            let encrypted_size = if chunk_info
                .message_header
                .message_type
                .is_open_secure_channel()
            {
                let Some(own_private_key) = self.private_key.as_ref() else {
                    return Err(StatusCode::BadInvalidState);
                };
                let Some(remote_public_key) = self
                    .remote_cert
                    .as_ref()
                    .map(|p| p.public_key())
                    .transpose()?
                else {
                    return Err(StatusCode::BadInvalidState);
                };
                let mut state = EncryptionState::new(
                    &message_chunk.data,
                    dst,
                    header_size,
                    own_private_key.size(),
                    padding,
                    Self::ASYMMETRIC_CONTEXT,
                )?;
                Self::log_crypto_data("Chunk after padding", state.data());

                // OPC-UA Part 4 6.1, when secure channel ehancements are enabled,
                // use channel bound signatures.
                let mut binding = self.channel_binding.lock();
                let binds = self.security_policy.secure_channel_enhancements()
                    && binding.thumbprint.is_none();
                if binds && self.role == SecureChannelRole::Server {
                    let Some(request_signature) = &binding.request_signature else {
                        error!("Sending an OpenSecureChannel response without a request");
                        return Err(StatusCode::BadInvalidState);
                    };
                    state.set_signed_suffix(request_signature);
                }

                let size = self.asymmetric_sign_and_encrypt(
                    &mut state,
                    own_private_key,
                    &remote_public_key,
                )?;

                if binds {
                    let signature = state.signature().to_vec();
                    match self.role {
                        SecureChannelRole::Client => binding.request_signature = Some(signature),
                        SecureChannelRole::Server => {
                            binding.request_signature = None;
                            binding.thumbprint = Some(signature);
                        }
                    }
                }
                size
            } else {
                // Symmetric encrypt and sign
                let SecurityHeader::Symmetric(security_header) = &chunk_info.security_header else {
                    return Err(StatusCode::BadInvalidState);
                };
                let mut state = EncryptionState::new(
                    &message_chunk.data,
                    dst,
                    header_size,
                    self.security_policy.symmetric_signature_size(),
                    padding,
                    ChunkContext::new(security_header.token_id, last_sequence_number),
                )?;
                Self::log_crypto_data("Chunk after padding", state.data());
                self.symmetric_sign_and_encrypt(&mut state)?
            };

            Self::log_crypto_data("Chunk after encryption", &dst[..encrypted_size]);

            encrypted_size
        } else {
            let size = message_chunk.data.len();
            if size > dst.len() {
                error!("The size of the message chunk {} exceeds the size of the destination buffer {}", size, dst.len());
                return Err(StatusCode::BadEncodingLimitsExceeded);
            }
            dst[..size].copy_from_slice(&message_chunk.data[..]);
            size
        };
        Ok(size)
    }

    /// Asymmetric (OpenSecureChannel) chunks are never protected with authenticated
    /// encryption, so the chunk context is unused.
    const ASYMMETRIC_CONTEXT: ChunkContext = ChunkContext {
        token_id: 0,
        last_sequence_number: 0,
    };

    fn decode_message_header(
        &self,
        src: &[u8],
    ) -> Result<(MessageChunkHeader, SecurityHeader, usize), Error> {
        let decoding_options = self.decoding_options();
        let mut stream = Cursor::new(&src);
        let message_header = MessageChunkHeader::decode(&mut stream, &decoding_options)?;
        let security_header = SecurityHeader::decode_from_stream(
            &mut stream,
            message_header.message_type.is_open_secure_channel(),
            &decoding_options,
        )?;
        let encrypted_data_offset = stream.position() as usize;
        if message_header.message_size as usize != src.len() {
            return Err(Error::new(
                StatusCode::BadUnexpectedError,
                format!(
                    "The message size {} is not the same as the supplied buffer {}",
                    message_header.message_size,
                    src.len()
                ),
            ));
        }

        Ok((message_header, security_header, encrypted_data_offset))
    }

    fn decrypt_open_secure_channel(
        &self,
        src: bytes::Bytes,
        security_header: SecurityHeader,
        header_size: usize,
    ) -> Result<(MessageChunk, SecurityPolicy), Error> {
        // The OpenSecureChannel is the first thing we receive so we must examine
        // the security policy and use it to determine if the packet must be decrypted.

        trace!("Decrypting OpenSecureChannel");

        // Asymmetric decrypt and verify

        let security_header = match security_header {
            SecurityHeader::Asymmetric(security_header) => security_header,
            _ => {
                return Err(Error::new(
                    StatusCode::BadUnexpectedError,
                    format!("Expected asymmetric security header, got {security_header:?}"),
                ));
            }
        };

        // The security policy dictates the encryption / signature algorithms used by the request
        let security_policy_uri = security_header.security_policy_uri.as_ref();
        let security_policy = SecurityPolicy::from_uri(security_policy_uri);

        // A renewal on an open channel keeps its policy and certificate. Check this before
        // the policy from the unauthenticated header is adopted: policy None needs no key.
        let established = self.role == SecureChannelRole::Server && self.secure_channel_id != 0;
        if established && security_policy != self.security_policy {
            return Err(Error::new(
                StatusCode::BadSecurityPolicyRejected,
                format!(
                    "OpenSecureChannel under policy \"{security_policy_uri}\" on a channel \
                     already open under {}",
                    self.security_policy
                ),
            ));
        }

        match security_policy {
            SecurityPolicy::Unknown => {
                return Err(Error::new(StatusCode::BadSecurityPolicyRejected, format!(
                        "Security policy \"{security_policy_uri}\" provided by client is unknown so it is has been rejected"
                    )));
            }
            SecurityPolicy::None => {
                // Nothing to do
                return Ok((MessageChunk { data: src }, security_policy));
            }
            _ => {}
        }

        // Asymmetric decrypt and verify

        // The OpenSecureChannel Messages are always signed and encrypted if the SecurityMode
        // is not None. Even if the SecurityMode is Sign and not SignAndEncrypt.

        // An OpenSecureChannelRequest uses Asymmetric encryption - decrypt using the server's private
        // key, verify signature with client's public key.

        // This code doesn't *care* if the cert is trusted, merely that it was used to sign the message
        if security_header.sender_certificate.is_null() {
            return Err(Error::new(
                StatusCode::BadCertificateInvalid,
                "Sender certificate is null",
            ));
        }

        let sender_certificate_len = security_header
            .sender_certificate
            .value
            .as_ref()
            .unwrap()
            .len();
        trace!(
            "Sender certificate byte length = {}",
            sender_certificate_len
        );
        let sender_certificate = X509::from_byte_string(&security_header.sender_certificate)?;

        // Part 6, 6.7.4: the client shall close the channel if the response is not signed with
        // the certificate of the server it opened the channel to. Without this, a policy whose
        // request is not encrypted, like RSA-DH, would complete its key exchange with anyone.
        // The sender certificate may be followed by its chain, so compare the leaf certificates.
        if self.role == SecureChannelRole::Client {
            let expected = self.remote_cert.as_ref().map(|c| c.as_byte_string());
            if expected.as_ref() != Some(&sender_certificate.as_byte_string()) {
                return Err(Error::new(
                    StatusCode::BadCertificateInvalid,
                    "OpenSecureChannel response is not signed by the server certificate \
                     the channel was opened to",
                ));
            }
        }

        if established {
            let expected = self.remote_cert.as_ref().map(|c| c.as_byte_string());
            if expected.as_ref() != Some(&sender_certificate.as_byte_string()) {
                return Err(Error::new(
                    StatusCode::BadCertificateInvalid,
                    "OpenSecureChannel on an open channel is not signed by the certificate \
                     the channel was opened with",
                ));
            }
        }

        let verification_key = sender_certificate.public_key()?;
        let receiver_thumbprint = security_header.receiver_certificate_thumbprint;
        trace!("Receiver thumbprint = {:?}", receiver_thumbprint);

        let msg = self.asymmetric_decrypt_and_verify(
            security_policy,
            &verification_key,
            receiver_thumbprint,
            &src,
            header_size,
        )?;

        Ok((MessageChunk { data: msg.into() }, security_policy))
    }

    fn decrypt_chunk(
        &self,
        src: bytes::Bytes,
        security_header: SecurityHeader,
        header_size: usize,
        last_sequence_number: u32,
    ) -> Result<MessageChunk, Error> {
        let SecurityHeader::Symmetric(security_header) = security_header else {
            return Err(Error::new(
                StatusCode::BadUnexpectedError,
                format!("Expected symmetric security header, got {security_header:?}"),
            ));
        };

        let data = self.symmetric_decrypt_and_verify(
            &src,
            header_size,
            ChunkContext::new(security_header.token_id, last_sequence_number),
        )?;
        Ok(MessageChunk { data: data.into() })
    }

    fn is_secure_connection(&self) -> bool {
        !matches!(self.security_policy, SecurityPolicy::None)
            && matches!(
                self.security_mode,
                MessageSecurityMode::Sign | MessageSecurityMode::SignAndEncrypt
            )
    }

    /// Decrypts and verifies the body data if the mode / policy requires it.
    ///
    /// `last_sequence_number` is the sequence number of the last chunk received on this
    /// secure channel, or 0 if there is none.
    pub fn verify_and_remove_security(
        &self,
        src: bytes::Bytes,
        last_sequence_number: u32,
    ) -> Result<MessageChunk, Error> {
        // Get message & security header from data
        let (message_header, security_header, header_size) = self.decode_message_header(&src)?;

        // S - Message Header
        // S - Security Header
        // S - Sequence Header - E
        // S - Body            - E
        // S - Padding         - E
        //     Signature       - E
        if message_header.message_type.is_open_secure_channel() {
            let (decrypted_chunk, _) =
                self.decrypt_open_secure_channel(src, security_header, header_size)?;
            Ok(decrypted_chunk)
        } else if self.is_secure_connection() {
            self.decrypt_chunk(src, security_header, header_size, last_sequence_number)
        } else {
            Ok(MessageChunk { data: src })
        }
    }

    /// Decrypts and verifies the body data if the mode / policy requires it.
    ///
    /// This is called on the server, and will also set the security policy of the channel
    /// if the message is an OpenSecureChannel request.
    ///
    /// `last_sequence_number` is the sequence number of the last chunk received on this
    /// secure channel, or 0 if there is none.
    pub fn verify_and_remove_security_server(
        &mut self,
        src: bytes::Bytes,
        last_sequence_number: u32,
    ) -> Result<MessageChunk, Error> {
        // Get message & security header from data
        let (message_header, security_header, header_size) = self.decode_message_header(&src)?;

        // S - Message Header
        // S - Security Header
        // S - Sequence Header - E
        // S - Body            - E
        // S - Padding         - E
        //     Signature       - E
        if message_header.message_type.is_open_secure_channel() {
            // The OpenSecureChannel is the first thing we receive so we must examine
            // the security policy and use it to determine if the packet must be decrypted.

            let (decrypted_chunk, security_policy) =
                self.decrypt_open_secure_channel(src, security_header, header_size)?;
            self.security_policy = security_policy;
            Ok(decrypted_chunk)
        } else if self.is_secure_connection() {
            self.decrypt_chunk(src, security_header, header_size, last_sequence_number)
        } else {
            Ok(MessageChunk { data: src })
        }
    }

    /// Use the security policy to asymmetric encrypt and sign the specified chunk of data.
    /// Signs the source data in place.
    fn asymmetric_sign_and_encrypt(
        &self,
        state: &mut EncryptionState<'_>,
        own_private_key: &PrivateKey,
        remote_public_key: &PublicKey,
    ) -> Result<usize, StatusCode> {
        // The policy sets the final message size in the header, then signs and encrypts.
        let encrypted_size = self.security_policy.asymmetric_sign_and_encrypt(
            own_private_key,
            remote_public_key,
            state,
        )?;
        state.copy_headers();

        Ok(state.header_size() + encrypted_size)
    }

    fn asymmetric_decrypt_and_verify(
        &self,
        security_policy: SecurityPolicy,
        verification_key: &PublicKey,
        receiver_thumbprint: ByteString,
        src: &[u8],
        header_size: usize,
    ) -> Result<Vec<u8>, Error> {
        // Asymmetric encrypt requires the caller supply the security policy
        if !security_policy.is_supported() {
            return Err(Error::new(StatusCode::BadSecurityPolicyRejected, format!(
                "Security policy {security_policy} is not supported by asymmetric_decrypt_and_verify and has been rejected"
            )));
        }

        // Unlike the symmetric_decrypt_and_verify, this code will ALWAYS decrypt and verify regardless
        // of security mode. This is part of the OpenSecureChannel request on a sign / signencrypt
        // mode connection.

        // The sender_certificate is is the cert used to sign the message, i.e. the client's cert
        //
        // The receiver certificate thumbprint identifies which of our certs was used by the client
        // to encrypt the message. We have to work out from the thumbprint which cert to use
        let (Some(our_cert), Some(private_key)) = (self.cert.as_ref(), self.private_key.as_ref())
        else {
            return Err(Error::new(
                StatusCode::BadNoValidCertificates,
                "No application certificate and private key to decrypt with",
            ));
        };
        if our_cert.thumbprint().value() != receiver_thumbprint.as_ref() {
            return Err(Error::new(
                StatusCode::BadNoValidCertificates,
                "Supplied thumbprint does not match application certificate's thumbprint",
            ));
        }

        // The signature is made with the sender's private key, so it is the size of their key.
        let mut state = DecryptionState::new(
            src,
            header_size,
            verification_key.size(),
            Self::ASYMMETRIC_CONTEXT,
        )?;

        let mut binding = self.channel_binding.lock();
        let binds = security_policy.secure_channel_enhancements() && binding.thumbprint.is_none();
        if binds && self.role == SecureChannelRole::Client {
            let Some(request_signature) = &binding.request_signature else {
                return Err(Error::new(
                    StatusCode::BadUnexpectedError,
                    "Received an OpenSecureChannel response without a request",
                ));
            };
            state.set_signed_suffix(request_signature);
        }

        security_policy.asymmetric_decrypt_and_verify(private_key, verification_key, &mut state)?;

        if binds {
            let signature = state.signature()?.to_vec();
            match self.role {
                SecureChannelRole::Client => {
                    binding.request_signature = None;
                    binding.thumbprint = Some(signature);
                }
                SecureChannelRole::Server => binding.request_signature = Some(signature),
            }
        }
        state.finish()
    }

    /// Get the local nonce.
    pub fn local_nonce(&self) -> &[u8] {
        &self.local_nonce
    }

    /// Get the local nonce as a byte string.
    pub fn local_nonce_as_byte_string(&self) -> ByteString {
        if self.local_nonce.is_empty() {
            ByteString::null()
        } else {
            ByteString::from(&self.local_nonce)
        }
    }

    /// Set the remote nonce.
    pub fn set_remote_nonce(&mut self, remote_nonce: &[u8]) {
        self.remote_nonce.clear();
        self.remote_nonce.extend_from_slice(remote_nonce);
    }

    /// Get the remote nonce.
    pub fn remote_nonce(&self) -> &[u8] {
        &self.remote_nonce
    }

    /// Get the remote nonce as a byte string.
    pub fn remote_nonce_as_byte_string(&self) -> ByteString {
        if self.remote_nonce.is_empty() {
            ByteString::null()
        } else {
            ByteString::from(&self.remote_nonce)
        }
    }

    fn local_keys(&self) -> &SymmetricKeys {
        self.local_keys.as_ref().unwrap()
    }

    fn insert_remote_keys(&mut self, keys: SymmetricKeys) {
        // First remove any expired keys.
        self.remote_keys
            .retain(|_, v| DateTime::now() < v.expires_at);

        let expires_at = (self.token_lifetime as f32 * 1.25).ceil();
        let expires_at = Duration::milliseconds(expires_at as i64);

        // Then insert the new keys to ensure there is
        // always at least one set of keys available.
        self.remote_keys.insert(
            self.token_id,
            RemoteKeys {
                keys,
                expires_at: self.token_created_at + expires_at,
            },
        );
    }

    fn get_remote_keys(&self, token_id: u32) -> Option<&SymmetricKeys> {
        self.remote_keys.get(&token_id).map(|k| &k.keys)
    }

    /// Encode data using security. Destination buffer is expected to be same size as src and expected
    /// to have space for for a signature if a signature is to be appended
    ///
    /// Signing is done first and then encryption
    ///
    /// S - Message Header
    /// S - Security Header
    /// S - Sequence Header - E
    /// S - Body            - E
    /// S - Padding         - E
    ///     Signature       - E
    pub fn symmetric_sign_and_encrypt(
        &self,
        state: &mut EncryptionState<'_>,
    ) -> Result<usize, StatusCode> {
        let encrypted_size = match self.security_mode {
            MessageSecurityMode::None => {
                trace!("encrypt_and_sign is doing nothing because security mode == None");
                // Just copy data to out
                state.copy_data_to_output();
                state.src_len()
            }
            MessageSecurityMode::Sign => {
                trace!("encrypt_and_sign security mode == Sign");
                self.expect_supported_security_policy();
                self.security_policy
                    .symmetric_sign(self.local_keys(), state)?;
                state.copy_data_to_output();
                state.src_len()
            }
            MessageSecurityMode::SignAndEncrypt => {
                trace!("encrypt_and_sign security mode == SignAndEncrypt");
                self.expect_supported_security_policy();

                let encrypted_size = self
                    .security_policy
                    .symmetric_sign_and_encrypt(self.local_keys(), state)?;
                state.copy_headers();

                state.header_size() + encrypted_size
            }
            MessageSecurityMode::Invalid => {
                panic!("Message security mode is invalid");
            }
        };
        Ok(encrypted_size)
    }

    /// Verify the signature of a received chunk, and decrypt it if the security mode
    /// requires it. Returns the chunk without padding or signature, with the message size
    /// in its header set to match.
    ///
    /// `context` holds the token ID from the chunk's security header, and the sequence
    /// number of the last chunk received on this secure channel.
    pub fn symmetric_decrypt_and_verify(
        &self,
        src: &[u8],
        header_size: usize,
        context: ChunkContext,
    ) -> Result<Vec<u8>, Error> {
        let encrypted = match self.security_mode {
            MessageSecurityMode::None => return Ok(src.to_vec()),
            MessageSecurityMode::Sign => false,
            MessageSecurityMode::SignAndEncrypt => true,
            MessageSecurityMode::Invalid => {
                return Err(Error::new(
                    StatusCode::BadSecurityModeRejected,
                    "Message security mode is invalid",
                ))
            }
        };
        self.expect_supported_security_policy();

        let keys = self.get_remote_keys(context.token_id).ok_or_else(|| {
            Error::new(
                StatusCode::BadSecureChannelClosed,
                format!("Missing keys for token {}", context.token_id),
            )
        })?;
        let mut state = DecryptionState::new(
            src,
            header_size,
            self.security_policy.symmetric_signature_size(),
            context,
        )?;
        if encrypted {
            self.security_policy
                .symmetric_decrypt_and_verify(keys, &mut state)?;
        } else {
            self.security_policy.symmetric_verify(keys, &mut state)?;
        }
        Self::log_crypto_data("Decrypted buffer", state.data());
        state.finish()
    }

    // Panic code which requires a policy
    fn expect_supported_security_policy(&self) {
        if !self.security_policy.is_supported() {
            panic!("Unsupported security policy");
        }
    }

    /// Set the token lifetime, at most [`MAX_TOKEN_LIFETIME_MS`].
    pub fn set_token_lifetime(&mut self, token_lifetime: u32) {
        self.token_lifetime = token_lifetime.min(MAX_TOKEN_LIFETIME_MS);
    }
}
