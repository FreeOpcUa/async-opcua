//! These tests are specifically testing secure channel behaviour of signing, encrypting, decrypting and verifying
//! chunks containing messages

use opcua_crypto::SecurityPolicy;
use tracing::{error, trace};

use crate::{
    comms::{chunker::*, sequence_number::SequenceNumberHandle},
    tests::*,
    Message,
};

fn test_symmetric_encrypt_decrypt(
    message: impl Message + PartialEq + Debug,
    security_mode: MessageSecurityMode,
    security_policy: SecurityPolicy,
) {
    let (secure_channel1, secure_channel2) = make_secure_channels(security_mode, security_policy);

    let mut chunks = Chunker::encode(
        SequenceNumberHandle::new(true),
        1,
        0,
        0,
        &secure_channel1,
        &message,
    )
    .unwrap();
    assert_eq!(chunks.len(), 1);

    {
        let chunk = &mut chunks[0];

        let mut encrypted_data = vec![0u8; chunk.data.len() + 4096];
        let encrypted_size = secure_channel1
            .apply_security(chunk, 0, &mut encrypted_data[..])
            .unwrap();
        trace!("Result of applying security = {}", encrypted_size);

        // Decrypted message should identical to original with same length and
        // no signature or padding
        let chunk2 = secure_channel2
            .verify_and_remove_security(encrypted_data[..encrypted_size].to_vec().into(), 0)
            .unwrap();

        assert_eq!(&chunk.data, &chunk2.data);
    }

    let message2 = Chunker::decode(&chunks, &secure_channel2, None).unwrap();
    assert_eq!(message, message2);
}

fn test_asymmetric_encrypt_decrypt(
    message: impl Message + PartialEq + Debug,
    security_mode: MessageSecurityMode,
    security_policy: SecurityPolicy,
) {
    // Do the test twice using a large key to a small key and vice versa so any issues with padding,
    // extra padding are caught in both directions.
    for i in 0..2 {
        // Create a cert and private key pretending to be us and them. Keysizes are different to shake out issues with
        // signature lengths. Encrypting key will be 4096 bits to test extra padding functionality.
        let (our_cert, our_key) = if i == 0 {
            make_test_cert_4096()
        } else {
            make_test_cert_2048()
        };
        //    let (our_cert, our_key) = make_test_cert_1024();
        let (their_cert, their_key) = if i == 0 {
            make_test_cert_2048()
        } else {
            make_test_cert_4096()
        };

        let mut secure_channel = SecureChannel::new_no_certificate_store();
        secure_channel.set_security_mode(security_mode);
        secure_channel.set_security_policy(security_policy);

        // First we shall sign with our private key and encrypt with their public.
        secure_channel.set_cert(Some(our_cert));
        secure_channel.set_remote_cert(Some(their_cert));
        secure_channel.set_private_key(Some(our_key));

        let mut chunks = Chunker::encode(
            SequenceNumberHandle::new(true),
            1,
            0,
            0,
            &secure_channel,
            &message,
        )
        .unwrap();
        assert_eq!(chunks.len(), 1);

        let chunk = &mut chunks[0];

        let mut encrypted_data = vec![0u8; chunk.data.len() + 4096];
        let encrypted_size = secure_channel
            .apply_security(chunk, 0, &mut encrypted_data[..])
            .unwrap();
        trace!("Result of applying security = {}", encrypted_size);

        // Now we shall try to decrypt what has been encrypted by flipping the keys around
        let tmp = secure_channel.cert();
        let remote_cert = secure_channel.remote_cert();
        secure_channel.set_cert(remote_cert);
        secure_channel.set_remote_cert(tmp);
        secure_channel.set_private_key(Some(their_key));

        // Compare up to original length
        let chunk2 = secure_channel
            .verify_and_remove_security(encrypted_data[..encrypted_size].to_vec().into(), 0)
            .unwrap();
        assert_eq!(chunk.data.len(), chunk2.data.len());
        assert_eq!(&chunk.data, &chunk2.data);
    }
}

//

#[test]
#[cfg(not(coverage))]
fn asymmetric_sign_and_encrypt_message_chunk_basic128rsa15() {
    use crate::ResponseMessage;

    let _ = Test::setup();
    error!("asymmetric_sign_and_encrypt_message_chunk_basic128rsa15");
    let m: ResponseMessage = make_open_secure_channel_response().into();
    test_asymmetric_encrypt_decrypt(
        m,
        MessageSecurityMode::SignAndEncrypt,
        SecurityPolicy::Basic128Rsa15,
    );
}

#[test]
#[cfg(not(coverage))]
fn asymmetric_sign_and_encrypt_message_chunk_basic256() {
    use crate::ResponseMessage;

    let _ = Test::setup();
    error!("asymmetric_sign_and_encrypt_message_chunk_basic256");
    let m: ResponseMessage = make_open_secure_channel_response().into();
    test_asymmetric_encrypt_decrypt(
        m,
        MessageSecurityMode::SignAndEncrypt,
        SecurityPolicy::Basic256,
    );
}

#[test]
#[cfg(not(coverage))]
fn asymmetric_sign_and_encrypt_message_chunk_basic256sha256() {
    use crate::ResponseMessage;

    let _ = Test::setup();
    error!("asymmetric_sign_and_encrypt_message_chunk_basic256sha256");
    let m: ResponseMessage = make_open_secure_channel_response().into();
    test_asymmetric_encrypt_decrypt(
        m,
        MessageSecurityMode::SignAndEncrypt,
        SecurityPolicy::Basic256Sha256,
    );
}

/// Create a message, encode it to a chunk, sign the chunk, verify the signature and decode back to message
#[test]
fn symmetric_sign_message_chunk_basic128rsa15() {
    let _ = Test::setup();
    error!("symmetric_sign_message_chunk_basic128rsa15");
    test_symmetric_encrypt_decrypt(
        make_sample_message(),
        MessageSecurityMode::Sign,
        SecurityPolicy::Basic128Rsa15,
    );
}

#[test]
fn symmetric_sign_message_chunk_basic256() {
    let _ = Test::setup();
    error!("symmetric_sign_message_chunk_basic256");
    test_symmetric_encrypt_decrypt(
        make_sample_message(),
        MessageSecurityMode::Sign,
        SecurityPolicy::Basic256,
    );
}

#[test]
fn symmetric_sign_message_chunk_basic256sha256() {
    let _ = Test::setup();
    error!("symmetric_sign_message_chunk_basic256sha256");
    test_symmetric_encrypt_decrypt(
        make_sample_message(),
        MessageSecurityMode::Sign,
        SecurityPolicy::Basic256Sha256,
    );
}

/// Create a message, encode it to a chunk, sign the chunk, encrypt, decrypt, verify the signature and decode back to message
#[test]
fn symmetric_sign_and_encrypt_message_chunk_basic128rsa15() {
    let _ = Test::setup();
    error!("symmetric_sign_and_encrypt_message_chunk_basic128rsa15");
    test_symmetric_encrypt_decrypt(
        make_sample_message(),
        MessageSecurityMode::SignAndEncrypt,
        SecurityPolicy::Basic128Rsa15,
    );
}

/// Create a message, encode it to a chunk, sign the chunk, encrypt, decrypt, verify the signature and decode back to message
#[test]
fn symmetric_sign_and_encrypt_message_chunk_basic256() {
    let _ = Test::setup();
    error!("symmetric_sign_and_encrypt_message_chunk_basic256");
    test_symmetric_encrypt_decrypt(
        make_sample_message(),
        MessageSecurityMode::SignAndEncrypt,
        SecurityPolicy::Basic256,
    );
}

/// Create a message, encode it to a chunk, sign the chunk, encrypt, decrypt, verify the signature and decode back to message
#[test]
fn symmetric_sign_and_encrypt_message_chunk_basic256sha256() {
    let _ = Test::setup();
    error!("symmetric_sign_and_encrypt_message_chunk_basic256sha256");
    test_symmetric_encrypt_decrypt(
        make_sample_message(),
        MessageSecurityMode::SignAndEncrypt,
        SecurityPolicy::Basic256Sha256,
    );
}

mod open_secure_channel_binding {
    use opcua_crypto::{KeySize, PrivateKey, SecureChannelRole, SecurityPolicy, X509};
    use opcua_types::{
        ByteString, MessageSecurityMode, OpenSecureChannelRequest, RequestHeader,
        SecurityTokenRequestType, StatusCode,
    };

    use crate::{
        comms::{
            chunker::Chunker, secure_channel::SecureChannel, sequence_number::SequenceNumberHandle,
        },
        tests::{make_open_secure_channel_response, make_test_cert_2048},
        RequestMessage, ResponseMessage,
    };

    fn channel(
        role: SecureChannelRole,
        policy: SecurityPolicy,
        own: &(X509, PrivateKey),
        remote: &X509,
    ) -> SecureChannel {
        let mut channel = SecureChannel::new_no_certificate_store_with_role(role);
        channel.set_security_mode(MessageSecurityMode::SignAndEncrypt);
        channel.set_security_policy(policy);
        channel.set_cert(Some(own.0.clone()));
        channel.set_private_key(Some(own.1.clone()));
        channel.set_remote_cert(Some(remote.clone()));
        channel
    }

    fn request(request_handle: u32) -> RequestMessage {
        OpenSecureChannelRequest {
            request_header: RequestHeader {
                request_handle,
                ..Default::default()
            },
            client_protocol_version: 0,
            request_type: SecurityTokenRequestType::Issue,
            security_mode: MessageSecurityMode::SignAndEncrypt,
            client_nonce: ByteString::null(),
            requested_lifetime: 1000,
        }
        .into()
    }

    fn response() -> ResponseMessage {
        make_open_secure_channel_response().into()
    }

    /// Encode a single chunk message and apply the channel's security to it.
    fn seal(channel: &SecureChannel, message: &impl crate::Message) -> Vec<u8> {
        let chunks =
            Chunker::encode(SequenceNumberHandle::new(false), 1, 0, 0, channel, message).unwrap();
        assert_eq!(chunks.len(), 1);
        let mut out = vec![0u8; chunks[0].data.len() + 4096];
        let size = channel.apply_security(&chunks[0], 0, &mut out).unwrap();
        out.truncate(size);
        out
    }

    /// Part 6, 6.7.5: with the secure channel enhancements, the first OpenSecureChannel
    /// response signs the request's signature too, and its signature is the channel
    /// thumbprint. Renewals sign as before.
    #[test]
    fn rsa_dh_response_signature_covers_the_request_signature() {
        let policy = SecurityPolicy::RsaDhAesGcm;
        let client_keys = make_test_cert_2048();
        let server_keys = make_test_cert_2048();
        let client = channel(
            SecureChannelRole::Client,
            policy,
            &client_keys,
            &server_keys.0,
        );
        let mut server = channel(
            SecureChannelRole::Server,
            policy,
            &server_keys,
            &client_keys.0,
        );

        server
            .verify_and_remove_security_server(seal(&client, &request(1)).into(), 0)
            .unwrap();
        let response_bytes = seal(&server, &response());

        // A client that sent a different request rejects the response.
        let other_client = channel(
            SecureChannelRole::Client,
            policy,
            &client_keys,
            &server_keys.0,
        );
        seal(&other_client, &request(2));
        let err = other_client
            .verify_and_remove_security(response_bytes.clone().into(), 0)
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BadSecurityChecksFailed);

        client
            .verify_and_remove_security(response_bytes.clone().into(), 0)
            .unwrap();

        // The RSA-DH OpenSecureChannel is not encrypted, so the signature ends the chunk.
        let signature_size = server_keys.1.size();
        let thumbprint = client.channel_thumbprint().unwrap();
        assert_eq!(
            thumbprint,
            response_bytes[response_bytes.len() - signature_size..]
        );
        assert_eq!(server.channel_thumbprint(), Some(thumbprint.clone()));

        // A renewal is signed without the request signature, and keeps the thumbprint. The
        // client would reject the response if the server signed the renewal request's
        // signature into it.
        server
            .verify_and_remove_security_server(seal(&client, &request(3)).into(), 0)
            .unwrap();
        client
            .verify_and_remove_security(seal(&server, &response()).into(), 0)
            .unwrap();
        assert_eq!(client.channel_thumbprint(), Some(thumbprint.clone()));
        assert_eq!(server.channel_thumbprint(), Some(thumbprint));
    }

    /// Policies without the enhancements have no thumbprint, and sign as before.
    #[test]
    fn basic256sha256_has_no_channel_thumbprint() {
        let policy = SecurityPolicy::Basic256Sha256;
        let client_keys = make_test_cert_2048();
        let server_keys = make_test_cert_2048();
        let client = channel(
            SecureChannelRole::Client,
            policy,
            &client_keys,
            &server_keys.0,
        );
        let mut server = channel(
            SecureChannelRole::Server,
            policy,
            &server_keys,
            &client_keys.0,
        );

        server
            .verify_and_remove_security_server(seal(&client, &request(1)).into(), 0)
            .unwrap();
        client
            .verify_and_remove_security(seal(&server, &response()).into(), 0)
            .unwrap();
        assert_eq!(client.channel_thumbprint(), None);
        assert_eq!(server.channel_thumbprint(), None);
    }

    /// Part 6, 6.7.4: the client rejects a response signed by any certificate other than
    /// that of the server it opened the channel to.
    #[test]
    fn client_rejects_a_response_from_another_certificate() {
        for policy in [SecurityPolicy::RsaDhAesGcm, SecurityPolicy::Basic256Sha256] {
            let client_keys = make_test_cert_2048();
            let server_keys = make_test_cert_2048();
            let impostor_keys = make_test_cert_2048();
            let client = channel(
                SecureChannelRole::Client,
                policy,
                &client_keys,
                &server_keys.0,
            );
            let mut impostor = channel(
                SecureChannelRole::Server,
                policy,
                &impostor_keys,
                &client_keys.0,
            );

            // The impostor answers a request addressed to it, since it cannot accept one
            // addressed to the real server.
            let decoy = channel(
                SecureChannelRole::Client,
                policy,
                &client_keys,
                &impostor_keys.0,
            );
            seal(&client, &request(1));
            impostor
                .verify_and_remove_security_server(seal(&decoy, &request(1)).into(), 0)
                .unwrap();
            let err = client
                .verify_and_remove_security(seal(&impostor, &response()).into(), 0)
                .unwrap_err();
            assert_eq!(err.status(), StatusCode::BadCertificateInvalid, "{policy}");
        }
    }

    /// A policy None OpenSecureChannel chunk must not change an open channel.
    #[test]
    fn open_secure_channel_chunk_cannot_change_an_open_channels_security() {
        let policy = SecurityPolicy::Basic256Sha256;
        let client_keys = make_test_cert_2048();
        let server_keys = make_test_cert_2048();

        let mut server = channel(
            SecureChannelRole::Server,
            policy,
            &server_keys,
            &client_keys.0,
        );
        // A channel with an id is open.
        server.set_secure_channel_id(1);

        let mut unsecured =
            SecureChannel::new_no_certificate_store_with_role(SecureChannelRole::Client);
        unsecured.set_security_mode(MessageSecurityMode::None);
        unsecured.set_security_policy(SecurityPolicy::None);
        let chunk = seal(&unsecured, &request(1));

        let err = server
            .verify_and_remove_security_server(chunk.into(), 0)
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BadSecurityPolicyRejected);
        assert_eq!(server.security_policy(), policy);
        assert_eq!(server.security_mode(), MessageSecurityMode::SignAndEncrypt);
    }

    /// A renewal signed by another certificate is refused.
    #[test]
    fn open_secure_channel_chunk_from_another_certificate_is_refused_on_an_open_channel() {
        let policy = SecurityPolicy::Basic256Sha256;
        let client_keys = make_test_cert_2048();
        let other_keys = make_test_cert_2048();
        let server_keys = make_test_cert_2048();

        let mut server = channel(
            SecureChannelRole::Server,
            policy,
            &server_keys,
            &client_keys.0,
        );
        server.set_secure_channel_id(1);
        let other = channel(
            SecureChannelRole::Client,
            policy,
            &other_keys,
            &server_keys.0,
        );

        let err = server
            .verify_and_remove_security_server(seal(&other, &request(1)).into(), 0)
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BadCertificateInvalid);
    }

    /// A renewal with the same signer and policy is still accepted.
    #[test]
    fn open_secure_channel_renewal_with_the_same_security_is_accepted() {
        let policy = SecurityPolicy::Basic256Sha256;
        let client_keys = make_test_cert_2048();
        let server_keys = make_test_cert_2048();
        let client = channel(
            SecureChannelRole::Client,
            policy,
            &client_keys,
            &server_keys.0,
        );
        let mut server = channel(
            SecureChannelRole::Server,
            policy,
            &server_keys,
            &client_keys.0,
        );
        server.set_secure_channel_id(1);

        server
            .verify_and_remove_security_server(seal(&client, &request(1)).into(), 0)
            .unwrap();
        assert_eq!(server.security_policy(), policy);
    }
}
