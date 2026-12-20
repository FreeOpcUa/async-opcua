//! The data signed in the session handshake, OPC UA Part 4, 6.1.8.

use opcua_types::{MessageSecurityMode, SignatureData};
use sha2::{Digest, Sha256};

use crate::{
    create_signature_data, tests::make_test_cert_2048, verify_signature_data, SecurityPolicy,
    SessionSignatureContext, X509,
};

struct Certs {
    server: X509,
    server_channel: X509,
    client: X509,
    client_channel: X509,
}

fn context(mode: MessageSecurityMode) -> (SessionSignatureContext, Certs) {
    // Distinct certificates, so that a swapped one shows up.
    let certs = Certs {
        server: make_test_cert_2048().0,
        server_channel: make_test_cert_2048().0,
        client: make_test_cert_2048().0,
        client_channel: make_test_cert_2048().0,
    };
    let context = SessionSignatureContext {
        channel_thumbprint: vec![1; 256],
        server_channel_certificate: Some(certs.server_channel.clone()),
        client_channel_certificate: Some(certs.client_channel.clone()),
        security_mode: mode,
        server_certificate: Some(certs.server.clone()),
        client_certificate: Some(certs.client.clone()),
        client_nonce: vec![2; 32],
    };
    (context, certs)
}

fn h(cert: &X509) -> Vec<u8> {
    Sha256::digest(cert.as_byte_string().as_ref()).to_vec()
}

fn der(cert: &X509) -> Vec<u8> {
    cert.as_byte_string().as_ref().to_vec()
}

const SERVER_NONCE: [u8; 32] = [3; 32];

#[test]
fn channel_bound_signature_data() {
    let policy = SecurityPolicy::RsaDhAesGcm;
    let (ctx, c) = context(MessageSecurityMode::SignAndEncrypt);
    let (thumbprint, client_nonce) = (vec![1u8; 256], vec![2u8; 32]);

    assert_eq!(
        ctx.server_signature_data(policy, &SERVER_NONCE).unwrap(),
        [
            thumbprint.clone(),
            client_nonce.clone(),
            h(&c.server_channel),
            h(&c.client_channel),
            SERVER_NONCE.to_vec(),
        ]
        .concat()
    );
    assert_eq!(
        ctx.client_signature_data(policy, &SERVER_NONCE).unwrap(),
        [
            thumbprint.clone(),
            SERVER_NONCE.to_vec(),
            h(&c.server),
            h(&c.server_channel),
            h(&c.client_channel),
            client_nonce.clone(),
        ]
        .concat()
    );
    assert_eq!(
        ctx.user_token_signature_data(policy, &SERVER_NONCE)
            .unwrap(),
        [
            thumbprint,
            SERVER_NONCE.to_vec(),
            h(&c.server),
            h(&c.server_channel),
            h(&c.client),
            h(&c.client_channel),
            client_nonce,
        ]
        .concat()
    );
}

#[test]
fn user_token_signature_data_without_a_secure_channel() {
    let (ctx, c) = context(MessageSecurityMode::None);
    assert_eq!(
        ctx.user_token_signature_data(SecurityPolicy::RsaDhAesGcm, &SERVER_NONCE)
            .unwrap(),
        [SERVER_NONCE.to_vec(), h(&c.server), vec![2u8; 32]].concat()
    );
}

#[test]
fn missing_certificates_hash_to_nothing() {
    let (mut ctx, c) = context(MessageSecurityMode::SignAndEncrypt);
    ctx.client_channel_certificate = None;
    assert_eq!(
        ctx.server_signature_data(SecurityPolicy::RsaDhAesGcm, &SERVER_NONCE)
            .unwrap(),
        [
            vec![1u8; 256],
            vec![2u8; 32],
            h(&c.server_channel),
            SERVER_NONCE.to_vec(),
        ]
        .concat()
    );
}

#[test]
fn legacy_signature_data() {
    let policy = SecurityPolicy::Basic256Sha256;
    let (ctx, c) = context(MessageSecurityMode::SignAndEncrypt);
    assert_eq!(
        ctx.server_signature_data(policy, &SERVER_NONCE).unwrap(),
        [der(&c.client), vec![2u8; 32]].concat()
    );
    assert_eq!(
        ctx.client_signature_data(policy, &SERVER_NONCE).unwrap(),
        [der(&c.server), SERVER_NONCE.to_vec()].concat()
    );
    assert_eq!(
        ctx.user_token_signature_data(policy, &SERVER_NONCE)
            .unwrap(),
        [der(&c.server), SERVER_NONCE.to_vec()].concat()
    );
}

/// Part 4, 7.36: the algorithm is empty with the secure channel enhancements, and ignored
/// when verifying.
#[test]
fn signature_algorithm_is_empty_with_the_enhancements() {
    let (cert, key) = make_test_cert_2048();
    let data = b"data to sign";

    let signature = create_signature_data(&key, SecurityPolicy::RsaDhAesGcm, data).unwrap();
    assert!(signature.algorithm.is_null());
    let mislabeled = SignatureData {
        algorithm: "http://example.com/not-an-algorithm".into(),
        ..signature
    };
    verify_signature_data(&mislabeled, SecurityPolicy::RsaDhAesGcm, &cert, data).unwrap();
    verify_signature_data(
        &mislabeled,
        SecurityPolicy::RsaDhAesGcm,
        &cert,
        b"other data",
    )
    .unwrap_err();

    let legacy = create_signature_data(&key, SecurityPolicy::Basic256Sha256, data).unwrap();
    assert_eq!(
        legacy.algorithm.as_ref(),
        SecurityPolicy::Basic256Sha256.asymmetric_signature_algorithm()
    );
}
