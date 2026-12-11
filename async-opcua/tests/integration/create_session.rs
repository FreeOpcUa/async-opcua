//! The server checks that the ApplicationUri of the clientDescription matches the client
//! certificate when a session is created on a secured channel (OPC UA Part 4, 5.7.2.1).

use std::{path::Path, time::Duration};

use opcua::{
    client::IdentityToken,
    crypto::{CertificateStore, SecurityPolicy, X509Data, X509},
    types::{MessageSecurityMode, StatusCode},
};

use crate::utils::{default_client, default_server, hostname, Tester};

/// Data for a certificate of the application `application_uri`. The test client is another
/// application, see `default_client`.
fn certificate_of(application_uri: &str) -> X509Data {
    X509Data {
        alt_host_names: X509Data::alt_host_names(application_uri, None, false, true, false),
        ..X509Data::sample_cert()
    }
}

/// Gives the client of `tester` a new certificate, created from `x509_data`. The client does
/// not retry, so that `create_session` returns the result of its first attempt.
fn replace_client_certificate(tester: &mut Tester, x509_data: X509Data) -> X509 {
    let pki_dir = format!("pki-client/{}", tester.test_id);
    let (certificate, _) = CertificateStore::create_certificate_and_key(
        &x509_data,
        true,
        Path::new(&format!("{pki_dir}/own/cert.der")),
        Path::new(&format!("{pki_dir}/private/private.pem")),
    )
    .unwrap();
    tester.client = default_client(tester.test_id, true)
        .session_retry_limit(0)
        .client()
        .unwrap();
    certificate
}

/// Connects with the given security and returns the result of creating the session.
async fn create_session(
    tester: &mut Tester,
    security_policy: SecurityPolicy,
    security_mode: MessageSecurityMode,
) -> StatusCode {
    let (session, event_loop) = tester
        .connect(security_policy, security_mode, IdentityToken::Anonymous)
        .await
        .unwrap();
    let event_loop = event_loop.spawn();
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::select! {
            true = session.wait_for_connection() => StatusCode::Good,
            status = event_loop => status.unwrap(),
        }
    })
    .await
    .expect("session was neither created nor rejected")
}

#[tokio::test]
async fn session_is_created_when_the_certificate_has_the_client_application_uri() {
    // Arrange: the certificate of the test client is created from its application description.
    let mut tester = Tester::new_default_server(true).await;

    // Act
    let status = create_session(
        &mut tester,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;

    // Assert
    assert_eq!(status, StatusCode::Good);
}

#[tokio::test]
async fn session_is_rejected_when_the_certificate_has_another_application_uri() {
    // Arrange: the server trusts the certificate, which is the one of another application.
    let mut tester = Tester::new_default_server(true).await;
    replace_client_certificate(&mut tester, certificate_of("urn:another_application"));

    // Act
    let status = create_session(
        &mut tester,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;

    // Assert
    assert_eq!(status, StatusCode::BadCertificateUriInvalid);
}

#[tokio::test]
async fn session_is_rejected_when_the_certificate_has_no_application_uri() {
    // Arrange: the only subject alternative name of the certificate is a host name.
    let mut tester = Tester::new_default_server(true).await;
    replace_client_certificate(
        &mut tester,
        X509Data {
            alt_host_names: vec![hostname()].into(),
            ..X509Data::sample_cert()
        },
    );

    // Act
    let status = create_session(
        &mut tester,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;

    // Assert
    assert_eq!(status, StatusCode::BadCertificateUriInvalid);
}

#[tokio::test]
async fn untrusted_certificate_is_rejected_before_its_application_uri_is_checked() {
    // Arrange: the server does not trust unknown client certificates.
    let mut tester = Tester::new(default_server().trust_client_certs(false), true).await;
    let certificate =
        replace_client_certificate(&mut tester, certificate_of("urn:another_application"));

    // Act
    let status = create_session(
        &mut tester,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;

    // Assert
    assert_eq!(status, StatusCode::BadCertificateUntrusted);
    let rejected = Path::new(&format!("pki-server/{}/rejected", tester.test_id))
        .join(CertificateStore::cert_file_name(&certificate));
    assert!(rejected.exists());
    std::fs::remove_file(rejected).unwrap();
}

#[tokio::test]
async fn application_uri_is_not_checked_without_security() {
    // Arrange
    let mut tester = Tester::new_default_server(true).await;
    replace_client_certificate(&mut tester, certificate_of("urn:another_application"));

    // Act
    let status = create_session(&mut tester, SecurityPolicy::None, MessageSecurityMode::None).await;

    // Assert
    assert_eq!(status, StatusCode::Good);
}
