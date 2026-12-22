use std::{
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use super::utils::hostname;
use async_trait::async_trait;
use bytes::BytesMut;
use log::debug;
use opcua::{
    client::{
        ClientBuilder, ClientEndpoint, ClientUserToken, IdentityToken, Session, SessionBuilder,
        UARequest,
    },
    core::comms::tcp_codec::{Message, TcpCodec},
    core::comms::tcp_types::{HelloMessage, MIN_CHUNK_SIZE},
    core::config::Config,
    crypto::{
        ApplicationCertificateKind, CertificateStore, CertificateUsage,
        CertificateValidationContext, CertificateValidator, SecurityPolicy, Thumbprint, X509,
    },
    types::{
        ApplicationDescription, ApplicationType, DecodingOptions, MessageSecurityMode, NodeId,
        ReadValueId, SimpleBinaryEncodable, StatusCode, TimestampsToReturn, VariableId, Variant,
    },
};
use opcua_client::{
    services::{ActivateSession, CreateSession, Read},
    transport::{AsyncSecureChannel, TcpConnector, TransportPollResult},
    IssuedTokenWrapper, SessionEventLoop,
};
use opcua_server::{
    authenticator::{
        issued_token_security_policy, user_pass_security_policy_id, AuthManager, Password,
        UserToken,
    },
    ServerBuilder, ServerEndpoint,
};
use opcua_types::{
    ByteString, EndpointDescription, Error, UAString, UserTokenPolicy, UserTokenType,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
};
use tokio_util::codec::Decoder;

use crate::utils::{
    client_user_token, client_x509_token, copy_shared_certs, default_client, default_server,
    test_server, Tester, CLIENT_APPLICATION_URI, CLIENT_USERPASS_ID, TEST_COUNTER,
};

#[tokio::test]
async fn hello_timeout() {
    let _ = env_logger::try_init();

    let test_id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = default_server()
        .discovery_urls(vec![format!("opc.tcp://{}:{}", hostname(), port)])
        .pki_dir(format!("./pki-server/{test_id}"))
        .hello_timeout(1);
    copy_shared_certs(test_id, &server.config().application_description());

    let (server, handle) = server.build().unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::task::spawn(server.run_with(listener));

    let _guard = handle.token().clone().drop_guard();

    let mut stream = TcpStream::connect(addr).await.unwrap();
    debug!("Connected to {addr}");

    // Wait a bit more than the hello timeout (1 second)
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let mut bytes = BytesMut::with_capacity(1024);
    let result = stream.read_buf(&mut bytes).await;
    // Should first read the error message from the server.
    let read = result.unwrap();
    assert!(read > 0);
    let mut codec = TcpCodec::new(DecodingOptions::default());
    let msg = codec.decode(&mut bytes).unwrap();
    let Some(Message::Error(msg)) = msg else {
        panic!("Expected error got {msg:?}");
    };
    assert_eq!(msg.error, StatusCode::BadTimeout);

    let result = stream.read_buf(&mut bytes).await;

    match result {
        Ok(v) => {
            if v > 0 {
                panic!("Hello timeout exceeded and socket is still open, result = {v}")
            } else {
                // From
                debug!("Client got a read of 0 bytes on the socket, so treating by terminating with success");
            }
        }
        Err(err) => {
            debug!("Client got an error {err:?} on the socket terminating successfully");
        }
    }
    debug!("Test passed, closing server");
}

#[tokio::test]
async fn disconnect_interrupts_an_unanswered_hello() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let endpoint = format!("opc.tcp://{}/", listener.local_addr().unwrap());

        let mut client = ClientBuilder::new()
            .application_name("Disconnect test")
            .application_uri("urn:opcua:disconnect-test")
            .create_sample_keypair(false)
            .client()
            .unwrap();

        let (session, driver) = client
            .connect_to_endpoint_directly(endpoint, IdentityToken::Anonymous)
            .unwrap();

        let running = driver.spawn();
        let (mut socket, _) = listener.accept().await.unwrap();

        let mut message_header = [0; 4];
        socket.read_exact(&mut message_header).await.unwrap();
        assert_eq!(&message_header, b"HELF");

        session.disconnect().await.unwrap();
        assert_eq!(running.await.unwrap(), StatusCode::Good);

        let mut hello_tail = Vec::new();
        socket.read_to_end(&mut hello_tail).await.unwrap();
    })
    .await
    .expect("disconnect must shut down the driver without a server acknowledgement");
}

#[tokio::test]
async fn get_endpoints() {
    let tester = Tester::new_default_server(false).await;
    let endpoints = tester
        .client
        .get_server_endpoints_from_url(tester.endpoint())
        .await
        .unwrap();
    assert_eq!(endpoints.len(), tester.handle.info().config.endpoints.len());
}

async fn conn_test(policy: SecurityPolicy, mode: MessageSecurityMode, token: IdentityToken) {
    let mut tester = Tester::new_default_server(false).await;
    let (session, handle) = tester.connect(policy, mode, token).await.unwrap();
    let _h = handle.spawn();

    tokio::time::timeout(Duration::from_secs(20), session.wait_for_connection())
        .await
        .unwrap();

    session
        .read(
            &[ReadValueId::from(<VariableId as Into<NodeId>>::into(
                VariableId::Server_ServiceLevel,
            ))],
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn connect_none() {
    conn_test(
        SecurityPolicy::None,
        MessageSecurityMode::None,
        IdentityToken::Anonymous,
    )
    .await;
}

#[tokio::test]
async fn connect_basic128rsa15_sign() {
    conn_test(
        SecurityPolicy::Basic128Rsa15,
        MessageSecurityMode::Sign,
        IdentityToken::Anonymous,
    )
    .await;
}

#[tokio::test]
async fn connect_basic128rsa15_sign_and_encrypt() {
    conn_test(
        SecurityPolicy::Basic128Rsa15,
        MessageSecurityMode::SignAndEncrypt,
        IdentityToken::Anonymous,
    )
    .await;
}

#[tokio::test]
async fn connect_basic256_sign() {
    conn_test(
        SecurityPolicy::Basic256,
        MessageSecurityMode::Sign,
        IdentityToken::Anonymous,
    )
    .await;
}

#[tokio::test]
async fn connect_basic256_sign_and_encrypt() {
    conn_test(
        SecurityPolicy::Basic256,
        MessageSecurityMode::SignAndEncrypt,
        IdentityToken::Anonymous,
    )
    .await;
}

#[tokio::test]
async fn connect_aes256sha256rsaoaep_sign() {
    conn_test(
        SecurityPolicy::Aes128Sha256RsaOaep,
        MessageSecurityMode::Sign,
        IdentityToken::Anonymous,
    )
    .await;
}

#[tokio::test]
async fn connect_aes256sha256rsaoaep_sign_and_encrypt() {
    conn_test(
        SecurityPolicy::Aes128Sha256RsaOaep,
        MessageSecurityMode::SignAndEncrypt,
        IdentityToken::Anonymous,
    )
    .await;
}

#[tokio::test]
async fn connect_aes256sha256rsapss_sign() {
    conn_test(
        SecurityPolicy::Aes256Sha256RsaPss,
        MessageSecurityMode::Sign,
        IdentityToken::Anonymous,
    )
    .await;
}

#[tokio::test]
async fn connect_aes256sha256rsapss_sign_and_encrypt() {
    conn_test(
        SecurityPolicy::Aes256Sha256RsaPss,
        MessageSecurityMode::SignAndEncrypt,
        IdentityToken::Anonymous,
    )
    .await;
}

#[tokio::test]
async fn connect_basic128rsa15_with_username_password() {
    conn_test(
        SecurityPolicy::Basic128Rsa15,
        MessageSecurityMode::SignAndEncrypt,
        client_user_token(),
    )
    .await;
}

#[tokio::test]
async fn connect_basic256sha256_with_username_password() {
    conn_test(
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
        client_user_token(),
    )
    .await;
}

#[tokio::test]
async fn connect_rsa_dh_aes_gcm_with_username_password() {
    conn_test(
        SecurityPolicy::RsaDhAesGcm,
        MessageSecurityMode::SignAndEncrypt,
        client_user_token(),
    )
    .await;
}

#[tokio::test]
async fn connect_rsa_dh_aes_gcm_sign() {
    conn_test(
        SecurityPolicy::RsaDhAesGcm,
        MessageSecurityMode::Sign,
        IdentityToken::Anonymous,
    )
    .await;
}

#[tokio::test]
async fn connect_rsa_dh_aes_gcm_sign_and_encrypt() {
    conn_test(
        SecurityPolicy::RsaDhAesGcm,
        MessageSecurityMode::SignAndEncrypt,
        IdentityToken::Anonymous,
    )
    .await;
}

/// Send a request and get a response that both span many chunks. Each chunk's signature
/// and encryption are separate, and with AEAD policies each chunk's IV depends on the
/// sequence number of the previous chunk sent in the same direction.
async fn multi_chunk_test(policy: SecurityPolicy, mode: MessageSecurityMode) {
    let test_id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let server = test_server()
        .send_buffer_size(MIN_CHUNK_SIZE)
        .receive_buffer_size(MIN_CHUNK_SIZE);
    let mut tester = Tester::new_custom_client(server, default_client(test_id, true)).await;
    let (session, event_loop) = tester
        .connect(policy, mode, IdentityToken::Anonymous)
        .await
        .unwrap();
    let _running = event_loop.spawn();
    assert!(session.wait_for_connection().await);

    // About 15 bytes a node in the request, and over 100 bytes of server status in each
    // value of the response: a few chunks one way, and dozens back.
    let nodes = vec![
        ReadValueId::from(<VariableId as Into<NodeId>>::into(
            VariableId::Server_ServerStatus
        ));
        2_000
    ];
    for _ in 0..3 {
        let values = session
            .read(&nodes, TimestampsToReturn::Both, 0.0)
            .await
            .unwrap();
        assert_eq!(values.len(), nodes.len());
        assert!(values.iter().all(|v| v.value.is_some()));
    }
    let _ = session.disconnect().await;
}

#[tokio::test]
async fn multi_chunk_basic256sha256_sign_and_encrypt() {
    multi_chunk_test(
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;
}

#[tokio::test]
async fn multi_chunk_rsa_dh_aes_gcm_sign() {
    multi_chunk_test(SecurityPolicy::RsaDhAesGcm, MessageSecurityMode::Sign).await;
}

#[tokio::test]
async fn multi_chunk_rsa_dh_aes_gcm_sign_and_encrypt() {
    multi_chunk_test(
        SecurityPolicy::RsaDhAesGcm,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;
}

struct EncryptingUserAuthenticator {
    authentication_count: Arc<AtomicUsize>,
    authentication_received: Arc<Notify>,
}

#[async_trait]
impl AuthManager for EncryptingUserAuthenticator {
    async fn authenticate_username_identity_token(
        &self,
        _endpoint: &ServerEndpoint,
        username: &str,
        password: &Password,
    ) -> Result<UserToken, Error> {
        self.authentication_count.fetch_add(1, Ordering::SeqCst);
        self.authentication_received.notify_one();
        if username == "test-user" && password.get() == "test-password" {
            Ok(UserToken(username.to_owned()))
        } else {
            Err(Error::new(
                StatusCode::BadIdentityTokenRejected,
                "Invalid test credentials",
            ))
        }
    }

    fn user_token_policies(&self, endpoint: &ServerEndpoint) -> Vec<UserTokenPolicy> {
        if endpoint.path != "/encrypted_user" {
            return vec![];
        }

        vec![UserTokenPolicy {
            policy_id: user_pass_security_policy_id(endpoint),
            token_type: UserTokenType::UserName,
            issued_token_type: UAString::null(),
            issuer_endpoint_url: UAString::null(),
            security_policy_uri: SecurityPolicy::Basic256Sha256.to_uri().into(),
        }]
    }
}

fn encrypted_user_token_server(authenticator: Arc<EncryptingUserAuthenticator>) -> ServerBuilder {
    let user_token_ids = [CLIENT_USERPASS_ID];
    let mut server = test_server().add_endpoint(
        "encrypted_user",
        (
            "/encrypted_user",
            SecurityPolicy::None,
            MessageSecurityMode::None,
            &user_token_ids as &[&str],
        ),
    );
    server
        .config_mut()
        .endpoints
        .get_mut("encrypted_user")
        .unwrap()
        .password_security_policy = Some(SecurityPolicy::Basic256Sha256.to_string());
    server.with_authenticator(authenticator)
}

fn reset_client_certificate_store(tester: &Tester) -> (std::path::PathBuf, std::path::PathBuf) {
    let pki_directory = std::path::PathBuf::from(format!("pki-client/{}", tester.test_id));
    let trusted_directory = pki_directory.join("trusted");
    let rejected_directory = pki_directory.join("rejected");
    for directory in [&trusted_directory, &rejected_directory] {
        if directory.exists() {
            std::fs::remove_dir_all(directory).unwrap();
        }
        std::fs::create_dir_all(directory).unwrap();
    }
    (trusted_directory, rejected_directory)
}

#[tokio::test]
async fn encrypted_username_token_over_none_validates_server_certificate() {
    let authentication_count = Arc::new(AtomicUsize::new(0));
    let authentication_received = Arc::new(Notify::new());
    let authenticator = Arc::new(EncryptingUserAuthenticator {
        authentication_count: authentication_count.clone(),
        authentication_received: authentication_received.clone(),
    });
    let server = encrypted_user_token_server(authenticator);
    let client = crate::utils::default_client(0, true)
        .trust_server_certs(false)
        .session_retry_limit(0);
    let mut tester = Tester::new_custom_client(server, client).await;
    reset_client_certificate_store(&tester);
    let (_session, event_loop) = tester
        .connect_path(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            IdentityToken::UserName("test-user".into(), "test-password".into()),
            "encrypted_user",
        )
        .await
        .unwrap();

    let event_loop = event_loop.spawn();
    tokio::select! {
        result = event_loop => {
            assert_eq!(result.unwrap(), StatusCode::BadCertificateUntrusted);
            assert_eq!(authentication_count.load(Ordering::SeqCst), 0);
        }
        _ = authentication_received.notified() => {
            panic!("server received the username token before its certificate was validated");
        }
        _ = tokio::time::sleep(Duration::from_secs(10)) => {
            panic!("session did not fail for an untrusted server certificate");
        }
    }

    let authentication_count = Arc::new(AtomicUsize::new(0));
    let authentication_received = Arc::new(Notify::new());
    let authenticator = Arc::new(EncryptingUserAuthenticator {
        authentication_count: authentication_count.clone(),
        authentication_received,
    });
    let server = encrypted_user_token_server(authenticator);
    let client = crate::utils::default_client(0, true).trust_server_certs(false);
    let mut tester = Tester::new_custom_client(server, client).await;
    let (trusted_directory, _) = reset_client_certificate_store(&tester);
    let server_certificate = X509::from_der(&std::fs::read("certs/server/cert.der").unwrap())
        .expect("test server certificate should be valid DER");
    std::fs::copy(
        "certs/server/cert.der",
        trusted_directory.join(CertificateStore::cert_file_name(&server_certificate)),
    )
    .unwrap();

    let (session, event_loop) = tester
        .connect_path(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            IdentityToken::UserName("test-user".into(), "test-password".into()),
            "encrypted_user",
        )
        .await
        .unwrap();
    let event_loop = event_loop.spawn();
    assert!(
        tokio::time::timeout(Duration::from_secs(10), session.wait_for_connection())
            .await
            .unwrap(),
        "trusted server certificate should allow the session to connect"
    );
    assert_eq!(authentication_count.load(Ordering::SeqCst), 1);
    session.disconnect().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), event_loop)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn connect_basic128rsa15_with_x509_token() {
    conn_test(
        SecurityPolicy::Basic128Rsa15,
        MessageSecurityMode::SignAndEncrypt,
        client_x509_token().unwrap(),
    )
    .await;
}

#[tokio::test]
async fn connect_rsa_dh_aes_gcm_with_x509_token() {
    conn_test(
        SecurityPolicy::RsaDhAesGcm,
        MessageSecurityMode::SignAndEncrypt,
        client_x509_token().unwrap(),
    )
    .await;
}

#[tokio::test]
async fn connect_basic128rsa_15_with_invalid_token() {
    let mut tester = Tester::new_default_server(true).await;
    let (_, handle) = tester
        .connect(
            SecurityPolicy::Basic128Rsa15,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::UserName(CLIENT_USERPASS_ID.to_owned(), "invalid".into()),
        )
        .await
        .unwrap();
    let res = handle.spawn().await.unwrap();
    assert_eq!(res, StatusCode::BadIdentityTokenRejected);
}

/// Offers X509 user tokens on `/x509_token_policy` with the given `securityPolicyUri`.
struct X509TokenPolicyAuthenticator {
    security_policy_uri: UAString,
}

#[async_trait]
impl AuthManager for X509TokenPolicyAuthenticator {
    async fn authenticate_x509_identity_token(
        &self,
        _endpoint: &ServerEndpoint,
        _signing_thumbprint: &Thumbprint,
    ) -> Result<UserToken, Error> {
        Ok(UserToken("x509".into()))
    }

    fn user_token_policies(&self, endpoint: &ServerEndpoint) -> Vec<UserTokenPolicy> {
        if endpoint.path != "/x509_token_policy" {
            return vec![];
        }

        vec![UserTokenPolicy {
            policy_id: "x509".into(),
            token_type: UserTokenType::Certificate,
            issued_token_type: UAString::null(),
            issuer_endpoint_url: UAString::null(),
            security_policy_uri: self.security_policy_uri.clone(),
        }]
    }
}

/// Activates a session on a Basic256Sha256 endpoint whose X509 user token policy has
/// `advertised_policy_uri`. If `client_signing_policy` is set, the client's copy of the
/// policy is overwritten with it, to test a client that signs with another policy.
async fn x509_token_policy_test(
    advertised_policy_uri: UAString,
    client_signing_policy: Option<SecurityPolicy>,
) -> Result<(), StatusCode> {
    x509_token_policy_test_on(
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
        advertised_policy_uri,
        client_signing_policy,
    )
    .await
}

/// [`x509_token_policy_test`] on an endpoint with the given security policy and mode.
async fn x509_token_policy_test_on(
    endpoint_policy: SecurityPolicy,
    endpoint_mode: MessageSecurityMode,
    advertised_policy_uri: UAString,
    client_signing_policy: Option<SecurityPolicy>,
) -> Result<(), StatusCode> {
    let server = test_server()
        .add_endpoint(
            "x509_token_policy",
            (
                "/x509_token_policy",
                endpoint_policy,
                endpoint_mode,
                &[] as &[&str],
            ),
        )
        .with_authenticator(Arc::new(X509TokenPolicyAuthenticator {
            security_policy_uri: advertised_policy_uri,
        }));
    let mut tester = Tester::new(server, true).await;
    let mut endpoint = tester
        .client
        .get_server_endpoints_from_url(tester.endpoint())
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.endpoint_url.as_ref().ends_with("/x509_token_policy"))
        .unwrap();
    if let Some(signing_policy) = client_signing_policy {
        for policy in endpoint.user_identity_tokens.iter_mut().flatten() {
            policy.security_policy_uri = signing_policy.to_uri().into();
        }
    }

    let (session, event_loop) = tester
        .client
        .connect_to_endpoint_directly(endpoint, client_x509_token().unwrap())
        .unwrap();
    let event_loop = event_loop.spawn();
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::select! {
            true = session.wait_for_connection() => Ok(()),
            status = event_loop => Err(status.unwrap()),
        }
    })
    .await
    .expect("session was neither activated nor rejected")
}

/// The security policy of the SecureChannel is used if the `securityPolicyUri` of the
/// user token policy is null or empty (Part 4, 7.41).
#[tokio::test]
async fn x509_token_with_null_policy_uri_uses_the_endpoint_policy() {
    x509_token_policy_test(UAString::null(), None)
        .await
        .unwrap();
}

#[tokio::test]
async fn x509_token_with_empty_policy_uri_uses_the_endpoint_policy() {
    x509_token_policy_test(UAString::from(""), None)
        .await
        .unwrap();
}

#[tokio::test]
async fn x509_token_with_null_policy_uri_rejects_another_policy() {
    let res =
        x509_token_policy_test(UAString::null(), Some(SecurityPolicy::Aes256Sha256RsaPss)).await;
    assert_eq!(res, Err(StatusCode::BadSecurityChecksFailed));
}

/// The user token signature covers the channel when the token policy has the secure
/// channel enhancements (Part 4, Table 101).
#[tokio::test]
async fn x509_token_with_rsa_dh_policy_on_an_rsa_dh_endpoint() {
    x509_token_policy_test_on(
        SecurityPolicy::RsaDhAesGcm,
        MessageSecurityMode::Sign,
        UAString::null(),
        None,
    )
    .await
    .unwrap();
}

/// Without a secure channel, a token policy with the enhancements signs only the nonces
/// and the server certificate (Part 4, Table 101).
#[tokio::test]
async fn x509_token_with_rsa_dh_policy_on_a_none_endpoint() {
    x509_token_policy_test_on(
        SecurityPolicy::None,
        MessageSecurityMode::None,
        SecurityPolicy::RsaDhAesGcm.to_uri().into(),
        None,
    )
    .await
    .unwrap();
}

/// A signature over the legacy data is rejected when the token policy has the
/// enhancements.
#[tokio::test]
async fn x509_token_signed_with_a_legacy_policy_is_rejected_by_an_rsa_dh_policy() {
    let res = x509_token_policy_test_on(
        SecurityPolicy::RsaDhAesGcm,
        MessageSecurityMode::Sign,
        UAString::null(),
        Some(SecurityPolicy::Basic256Sha256),
    )
    .await;
    assert_eq!(res, Err(StatusCode::BadSecurityChecksFailed));
}

#[tokio::test]
async fn x509_token_with_explicit_policy_uri_uses_that_policy() {
    let policy_uri = SecurityPolicy::Aes256Sha256RsaPss.to_uri();
    x509_token_policy_test(policy_uri.into(), None)
        .await
        .unwrap();
}

/// A server may send its certificate followed by the certificates that issued it (Part 6, 6.2.6),
/// and send the chain in one place but not in the other: in the endpoint description, but only its
/// own certificate in the CreateSession response. Part 4, 5.7.2.2 asks the client to check that
/// the CreateSession certificate is the one the channel was opened to, which it is.
#[tokio::test]
async fn connect_when_the_endpoint_certificate_carries_a_chain() {
    let mut tester = Tester::new_default_server(true).await;
    let mut endpoint = tester
        .client
        .get_server_endpoints_from_url(tester.endpoint())
        .await
        .unwrap()
        .into_iter()
        .find(|e| {
            e.security_policy_uri.as_ref() == SecurityPolicy::Basic256Sha256.to_uri()
                && e.security_mode == MessageSecurityMode::SignAndEncrypt
        })
        .unwrap();
    let mut chain = endpoint.server_certificate.as_ref().to_vec();
    chain.extend_from_slice(&std::fs::read("certs/client/cert.der").unwrap());
    endpoint.server_certificate = ByteString::from(chain);

    let (session, handle) = tester
        .client
        .connect_to_endpoint_directly(endpoint, IdentityToken::Anonymous)
        .unwrap();
    let _h = handle.spawn();

    let connected = tokio::time::timeout(Duration::from_secs(20), session.wait_for_connection())
        .await
        .unwrap();
    assert!(
        connected,
        "the CreateSession certificate is the leading certificate of the endpoint's chain"
    );
}

#[tokio::test]
async fn find_servers() {
    let tester = Tester::new_default_server(true).await;
    let servers = tester
        .client
        .find_servers(tester.endpoint(), None, None)
        .await
        .unwrap();
    assert_eq!(servers.len(), 1);

    let s = &servers[0];
    let discovery_urls = s.discovery_urls.as_ref().unwrap();
    assert!(!discovery_urls.is_empty());
    assert_eq!(s.application_type, ApplicationType::Server);
    assert_eq!(s.application_name.text.as_ref(), "integration_server");
    assert_eq!(s.application_uri.as_ref(), "urn:integration_server");
    assert_eq!(s.product_uri.as_ref(), "urn:integration_server Testkit");
}

/// The server is configured with a host name. A client that dials the server by its IP address
/// gets endpoint URLs and discovery URLs that name that IP address (OPC UA Part 4, 5.4.2 and
/// 5.4.4).
#[tokio::test]
async fn discovery_urls_name_the_host_the_client_dialled() {
    let tester = Tester::new_default_server(true).await;
    let dialled = format!("opc.tcp://{}", tester.addr);
    assert_ne!(tester.addr.ip().to_string(), hostname());

    let endpoints = tester
        .client
        .get_server_endpoints_from_url(format!("{dialled}/"))
        .await
        .unwrap();
    assert!(!endpoints.is_empty());
    for e in &endpoints {
        assert!(
            e.endpoint_url.as_ref().starts_with(&dialled),
            "{}",
            e.endpoint_url
        );
        for u in e.server.discovery_urls.as_ref().unwrap() {
            assert!(u.as_ref().starts_with(&dialled), "{u}");
        }
    }

    let servers = tester
        .client
        .find_servers(format!("{dialled}/"), None, None)
        .await
        .unwrap();
    assert_eq!(servers.len(), 1);
    let discovery_urls = servers[0].discovery_urls.as_ref().unwrap();
    assert!(!discovery_urls.is_empty());
    for u in discovery_urls {
        assert!(u.as_ref().starts_with(&dialled), "{u}");
    }
}

#[tokio::test]
async fn discovery_test() {
    let tester = Tester::new_default_server(true).await;
    // Get all
    let endpoints = tester
        .client
        .get_endpoints(tester.endpoint(), &[], &[])
        .await
        .unwrap();
    assert_eq!(endpoints.len(), 13);

    // Get with wrong profile URIs
    let endpoints = tester
        .client
        .get_endpoints(tester.endpoint(), &[], &["wrongwrong"])
        .await
        .unwrap();
    assert!(endpoints.is_empty());

    // Get all binary endpoints (all of them)
    let endpoints = tester
        .client
        .get_endpoints(
            tester.endpoint(),
            &[],
            &["http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary"],
        )
        .await
        .unwrap();
    assert_eq!(endpoints.len(), 13);
}

#[tokio::test]
async fn multi_client_test() {
    // Simple multi-client test, checking that we can send and receive requests with multiple clients
    // to the same server, and also that the client SDK can handle multiple sessions in the same client.
    let mut tester = Tester::new_default_server(true).await;

    let c1 = tester
        .connect_and_wait(
            SecurityPolicy::Basic128Rsa15,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::UserName(
                CLIENT_USERPASS_ID.to_owned(),
                format!("{CLIENT_USERPASS_ID}_password").into(),
            ),
        )
        .await
        .unwrap();
    // Same user token, should still be fine
    let c2 = tester
        .connect_and_wait(
            SecurityPolicy::Basic256,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::UserName(
                CLIENT_USERPASS_ID.to_owned(),
                format!("{CLIENT_USERPASS_ID}_password").into(),
            ),
        )
        .await
        .unwrap();

    // Different user, anonymous
    let c3 = tester
        .connect_and_wait(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();

    // Read the service level a few times
    let mut val = 100;
    for _ in 0..5 {
        val += 10;
        tester.handle.set_service_level(val);
        for session in &[c1.clone(), c2.clone(), c3.clone()] {
            let value = session
                .read(
                    &[ReadValueId::from(<VariableId as Into<NodeId>>::into(
                        VariableId::Server_ServiceLevel,
                    ))],
                    TimestampsToReturn::Both,
                    0.0,
                )
                .await
                .unwrap();
            let Some(Variant::Byte(v)) = value[0].value else {
                panic!("Wrong result type");
            };
            assert_eq!(val, v);
        }
    }
}

#[tokio::test]
async fn recoverable_error_test_server() {
    // Test that if we send a too large message to the server, we don't lose the connection
    // entirely.
    let mut server = test_server();
    server = server.max_array_length(50);
    let mut tester = Tester::new(server, false).await;
    let (session, lp) = tester.connect_default().await.unwrap();
    lp.spawn();
    tokio::time::timeout(Duration::from_secs(2), session.wait_for_connection())
        .await
        .unwrap();

    let ids = (0..100)
        .map(|_| {
            ReadValueId::from(<VariableId as Into<NodeId>>::into(
                VariableId::Server_ServiceLevel,
            ))
        })
        .collect::<Vec<_>>();

    let res = session
        .read(&ids, TimestampsToReturn::Both, 0.0)
        .await
        .unwrap_err();
    assert_eq!(res.status(), StatusCode::BadDecodingError);

    session
        .read(
            &[ReadValueId::from(<VariableId as Into<NodeId>>::into(
                VariableId::Server_ServiceLevel,
            ))],
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();
}

struct IssuedTokenAuthenticator;

#[async_trait]
impl AuthManager for IssuedTokenAuthenticator {
    fn user_token_policies(&self, endpoint: &ServerEndpoint) -> Vec<UserTokenPolicy> {
        if endpoint.path == "/issued_token" {
            vec![UserTokenPolicy {
                policy_id: issued_token_security_policy(endpoint),
                token_type: UserTokenType::IssuedToken,
                issued_token_type: opcua::types::issued_token_types::JSON_WEB_TOKEN.into(),
                // Yes this is JSON in a string. The real thing would have a lot more fields.
                issuer_endpoint_url: "{\"ua:tokenEndpoint\": \"example.com/token\"}".into(),
                security_policy_uri: UAString::null(),
            }]
        } else {
            vec![]
        }
    }

    async fn authenticate_issued_identity_token(
        &self,
        _endpoint: &ServerEndpoint,
        token: &ByteString,
    ) -> Result<UserToken, Error> {
        let token_str =
            String::from_utf8(token.value.clone().unwrap_or_default()).map_err(Error::decoding)?;
        if token_str == "valid" {
            Ok(UserToken("valid".into()))
        } else {
            Err(Error::new(
                StatusCode::BadIdentityTokenRejected,
                "Invalid token",
            ))
        }
    }
}

#[tokio::test]
async fn issued_token_test() {
    let server = test_server()
        .add_endpoint(
            "issued_token",
            (
                "/issued_token",
                SecurityPolicy::Aes128Sha256RsaOaep,
                MessageSecurityMode::SignAndEncrypt,
                &[] as &[&str],
            ),
        )
        .with_authenticator(Arc::new(IssuedTokenAuthenticator));
    let mut tester = Tester::new(server, false).await;
    let (session, lp) = tester
        .connect_path(
            SecurityPolicy::Aes128Sha256RsaOaep,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::IssuedToken(IssuedTokenWrapper::new_source(ByteString::from(
                "valid".as_bytes(),
            ))),
            "issued_token",
        )
        .await
        .unwrap();
    lp.spawn();
    tokio::time::timeout(Duration::from_secs(5), session.wait_for_connection())
        .await
        .unwrap();

    session
        .read(
            &[ReadValueId::from(<VariableId as Into<NodeId>>::into(
                VariableId::Server_ServiceLevel,
            ))],
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();
}

/// Open a bare secure channel to the test server, with no session. Requests on it must be
/// built manually. This is needed to send CreateSession manually, since that also updates
/// the auth token the channel uses, which would break a session managed by `Session`.
async fn bare_channel(tester: &Tester) -> (AsyncSecureChannel, EndpointDescription) {
    let endpoint: EndpointDescription = (
        &tester.endpoint() as &str,
        SecurityPolicy::None.to_str(),
        MessageSecurityMode::None,
    )
        .into();
    connect_bare_channel(tester, endpoint).await
}

/// Open a channel to `endpoint`, with no session.
async fn connect_bare_channel(
    tester: &Tester,
    endpoint: EndpointDescription,
) -> (AsyncSecureChannel, EndpointDescription) {
    let channel = tester
        .client
        .session_builder()
        .connect_to_endpoint_directly(endpoint.clone())
        .unwrap()
        .build_channel(tester.client.certificate_store().clone())
        .unwrap();
    let connector = TcpConnector::new(&tester.endpoint()).unwrap();
    let mut event_loop = channel.connect(&connector).await.unwrap();
    tokio::spawn(async move {
        while !matches!(event_loop.poll().await, TransportPollResult::Closed(_)) {}
    });
    (channel, endpoint)
}

/// Send a manual CreateSession on `channel`, returning the new session's authentication
/// token. The session is never activated.
async fn create_unactivated_session(
    tester: &Tester,
    channel: &AsyncSecureChannel,
    endpoint: &EndpointDescription,
    name: &str,
) -> Result<NodeId, Error> {
    let res = CreateSession::new_manual(
        tester.client.certificate_store(),
        endpoint,
        0,
        Duration::from_secs(5),
        NodeId::null(),
        channel.request_handle(),
    )
    .endpoint_url(tester.endpoint())
    .session_name(name)
    .session_timeout(60_000.0)
    .send(channel)
    .await?;
    Ok(res.authentication_token)
}

/// Send a manual Read of the service level on `channel`, as the session with `auth_token`.
async fn read_as(channel: &AsyncSecureChannel, auth_token: NodeId) -> Result<(), Error> {
    Read::new_manual(
        0,
        Duration::from_secs(5),
        auth_token,
        channel.request_handle(),
    )
    .node(ReadValueId::from(<VariableId as Into<NodeId>>::into(
        VariableId::Server_ServiceLevel,
    )))
    .send(channel)
    .await
    .map(|_| ())
}

/// Part 4, 5.7.2.1: before reaching the maximum number of sessions, the server closes the
/// oldest session that is not activated. If every session is activated, new sessions are
/// rejected with BadTooManySessions.
#[tokio::test]
async fn full_server_evicts_oldest_unactivated_session() {
    let server = test_server().max_sessions(2);
    let mut tester = Tester::new(server, false).await;
    let session = tester
        .connect_and_wait(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    let (channel, endpoint) = bare_channel(&tester).await;

    // One activated session, and one pending, which fills the server.
    let first = create_unactivated_session(&tester, &channel, &endpoint, "first")
        .await
        .unwrap();
    // The server is full, so the next session evicts the pending one.
    let second = create_unactivated_session(&tester, &channel, &endpoint, "second")
        .await
        .unwrap();

    {
        let mgr = tester.handle.session_manager().read();
        assert!(mgr.find_by_token(&first).is_none());
        assert!(mgr.find_by_token(&second).is_some());
    }

    // The evicted session is gone as far as the client is concerned.
    let err = read_as(&channel, first).await.unwrap_err();
    assert_eq!(err.status(), StatusCode::BadSessionIdInvalid);

    // The activated session is unaffected.
    session
        .read(
            &[ReadValueId::from(<VariableId as Into<NodeId>>::into(
                VariableId::Server_ServiceLevel,
            ))],
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();

    // Part 4, 5.7.3.1: any request other than ActivateSession or CloseSession on a session
    // that is not activated closes it.
    let err = read_as(&channel, second.clone()).await.unwrap_err();
    assert_eq!(err.status(), StatusCode::BadSessionNotActivated);
    assert!(tester
        .handle
        .session_manager()
        .read()
        .find_by_token(&second)
        .is_none());

    // Fill the server with a second activated session. With every session activated,
    // there is nothing to evict, so new sessions are rejected.
    let _session2 = tester
        .connect_and_wait(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    let err = create_unactivated_session(&tester, &channel, &endpoint, "third")
        .await
        .unwrap_err();
    assert_eq!(err.status(), StatusCode::BadTooManySessions);
}

/// Try to open a secure channel with the given endpoint description, which need not be
/// one the server offers, returning the error the server responds with.
async fn open_channel_error(tester: &Tester, endpoint: EndpointDescription) -> Error {
    let channel = tester
        .client
        .session_builder()
        .connect_to_endpoint_directly(endpoint)
        .unwrap()
        .build_channel(tester.client.certificate_store().clone())
        .unwrap();
    let connector = TcpConnector::new(&tester.endpoint()).unwrap();
    match channel.connect_no_retry(&connector).await {
        Ok(_) => panic!("Secure channel should have been rejected"),
        Err(e) => e,
    }
}

/// Part 4, 5.6.2.3: OpenSecureChannel is rejected with Bad_SecurityPolicyRejected or
/// Bad_SecurityModeRejected if no endpoint offers the requested policy, or mode.
#[tokio::test]
async fn open_secure_channel_requires_offered_security() {
    let mut server = test_server();
    server
        .config_mut()
        .endpoints
        .retain(|k, _| k == "none" || k == "basic256sha256_sign");
    let tester = Tester::new(server, false).await;

    let endpoints = tester
        .client
        .get_server_endpoints_from_url(&tester.endpoint() as &str)
        .await
        .unwrap();
    let sign = endpoints
        .iter()
        .find(|e| {
            e.security_policy_uri.as_ref() == SecurityPolicy::Basic256Sha256.to_uri()
                && e.security_mode == MessageSecurityMode::Sign
        })
        .expect("server should offer Basic256Sha256 / Sign")
        .clone();

    // The policy is offered, but not with this mode.
    let mut wrong_mode = sign.clone();
    wrong_mode.security_mode = MessageSecurityMode::SignAndEncrypt;
    let err = open_channel_error(&tester, wrong_mode).await;
    assert_eq!(err.status(), StatusCode::BadSecurityModeRejected);

    // The policy is not offered at all.
    let mut wrong_policy = sign.clone();
    wrong_policy.security_policy_uri = SecurityPolicy::Aes128Sha256RsaOaep.to_uri().into();
    let err = open_channel_error(&tester, wrong_policy).await;
    assert_eq!(err.status(), StatusCode::BadSecurityPolicyRejected);

    // The offered combination still works.
    let mut tester = tester;
    tester
        .connect_and_wait(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::Sign,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
}

/// Part 4, 5.5.1: discovery does not require message security, even if no endpoint offers
/// security policy None. A session without security is still rejected.
#[tokio::test]
async fn discovery_without_security_when_all_endpoints_are_secured() {
    let mut server = test_server();
    server
        .config_mut()
        .endpoints
        .retain(|k, _| k == "basic256sha256_sign_encrypt");
    let mut tester = Tester::new(server, true).await;

    let endpoints = tester
        .client
        .get_server_endpoints_from_url(tester.endpoint())
        .await
        .unwrap();
    assert_eq!(endpoints.len(), 1);
    assert_eq!(
        endpoints[0].security_mode,
        MessageSecurityMode::SignAndEncrypt
    );

    let unsecured = EndpointDescription::from((
        &tester.endpoint() as &str,
        SecurityPolicy::None.to_str(),
        MessageSecurityMode::None,
    ));
    let (session, event_loop) = tester
        .client
        .connect_to_endpoint_directly(unsecured, IdentityToken::Anonymous)
        .unwrap();
    let err = connect_result(session, event_loop).await.err();
    assert_eq!(err, Some(StatusCode::BadTcpEndpointUrlInvalid));
}

type SeenUsages = Arc<std::sync::Mutex<Vec<CertificateUsage>>>;

/// A validator that records the usage it was called with and returns `result` for every
/// certificate.
fn recording_validator(
    seen: &SeenUsages,
    result: Result<(), StatusCode>,
) -> impl CertificateValidator + 'static {
    let seen = seen.clone();
    move |_: &X509, context: &CertificateValidationContext<'_>| {
        seen.lock().unwrap().push(context.usage);
        result.map_err(|status| Error::new(status, "rejected by the test validator"))
    }
}

/// Waits for the session to either connect, or end with a status code.
async fn connect_result(
    session: Arc<opcua_client::Session>,
    event_loop: opcua_client::SessionEventLoop<opcua_client::transport::TcpConnector>,
) -> Result<Arc<opcua_client::Session>, StatusCode> {
    let event_loop = event_loop.spawn();
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::select! {
            true = session.wait_for_connection() => Ok(session.clone()),
            status = event_loop => Err(status.unwrap()),
        }
    })
    .await
    .expect("session was neither activated nor rejected")
}

#[tokio::test]
async fn in_memory_client_connects_sign_and_encrypt_without_pki_files() {
    let mut tester = Tester::new_default_server(true).await;
    let client_certificate = CertificateStore::read_cert(Path::new("certs/client/cert.der"))
        .expect("shared client certificate");
    let client_key = CertificateStore::read_pkey(Path::new("certs/client/private.pem"))
        .expect("shared client private key");
    let server_der = std::fs::read("certs/server/cert.der").unwrap();

    let tmp = tempfile::TempDir::new().unwrap();
    let pki_dir = tmp.path().join("must-not-exist");

    let seen: SeenUsages = Arc::default();
    let seen_inner = seen.clone();
    let expected = server_der.clone();
    let client = crate::utils::default_client(tester.test_id, true)
        .pki_dir(&pki_dir)
        .create_sample_keypair(true)
        .application_certificate(client_certificate, client_key)
        .certificate_validator(
            move |cert: &X509, context: &CertificateValidationContext<'_>| {
                seen_inner.lock().unwrap().push(context.usage);
                if cert.to_der().unwrap() == expected {
                    Ok(())
                } else {
                    Err(Error::new(
                        StatusCode::BadCertificateUntrusted,
                        "unexpected server certificate",
                    ))
                }
            },
        )
        .trust_server_certs(false)
        .client()
        .unwrap();
    tester.client = client;

    let (session, event_loop) = tester
        .connect(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    let session = connect_result(session, event_loop).await.unwrap();

    assert!(seen
        .lock()
        .unwrap()
        .contains(&CertificateUsage::SecureChannel));
    assert!(!pki_dir.exists(), "the in-memory client created PKI files");
    session.disconnect().await.unwrap();
}

#[tokio::test]
async fn certificate_validator_gates_password_on_none_channel() {
    let authentication_count = Arc::new(AtomicUsize::new(0));
    let authenticator = Arc::new(EncryptingUserAuthenticator {
        authentication_count: authentication_count.clone(),
        authentication_received: Arc::new(Notify::new()),
    });

    for accept in [false, true] {
        let seen: SeenUsages = Arc::default();
        let result = if accept {
            Ok(())
        } else {
            Err(StatusCode::BadCertificateUntrusted)
        };
        let client = crate::utils::default_client(0, true)
            .certificate_validator(recording_validator(&seen, result))
            .session_retry_limit(0);
        let mut tester =
            Tester::new_custom_client(encrypted_user_token_server(authenticator.clone()), client)
                .await;
        let (session, event_loop) = tester
            .connect_path(
                SecurityPolicy::None,
                MessageSecurityMode::None,
                IdentityToken::UserName("test-user".into(), "test-password".into()),
                "encrypted_user",
            )
            .await
            .unwrap();
        let connected = connect_result(session, event_loop).await;
        assert_eq!(
            *seen.lock().unwrap(),
            vec![CertificateUsage::UserTokenEncryption]
        );
        if accept {
            connected.unwrap().disconnect().await.unwrap();
            assert_eq!(authentication_count.load(Ordering::SeqCst), 1);
        } else {
            assert_eq!(connected.err(), Some(StatusCode::BadCertificateUntrusted));
            assert_eq!(authentication_count.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn certificate_validator_status_surfaces() {
    let seen: SeenUsages = Arc::default();
    let client = crate::utils::default_client(0, true)
        .certificate_validator(recording_validator(
            &seen,
            Err(StatusCode::BadCertificateTimeInvalid),
        ))
        .session_retry_limit(0);
    let mut tester = Tester::new_custom_client(default_server(), client).await;
    let res = match tester
        .connect(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
    {
        Ok((session, event_loop)) => connect_result(session, event_loop).await.err(),
        Err(e) => Some(e.status()),
    };
    assert_eq!(res, Some(StatusCode::BadCertificateTimeInvalid));
    assert!(!seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn x509_token_over_none_validates_server_certificate() {
    for accept in [false, true] {
        let seen: SeenUsages = Arc::default();
        let result = if accept {
            Ok(())
        } else {
            Err(StatusCode::BadCertificateUntrusted)
        };
        let client = crate::utils::default_client(0, true)
            .certificate_validator(recording_validator(&seen, result))
            .session_retry_limit(0);
        let mut tester = Tester::new_custom_client(default_server(), client).await;
        let (session, event_loop) = tester
            .connect(
                SecurityPolicy::None,
                MessageSecurityMode::None,
                client_x509_token().unwrap(),
            )
            .await
            .unwrap();
        let connected = connect_result(session, event_loop).await;
        assert_eq!(
            *seen.lock().unwrap(),
            vec![CertificateUsage::UserTokenSignature]
        );
        if accept {
            connected.unwrap().disconnect().await.unwrap();
        } else {
            assert_eq!(connected.err(), Some(StatusCode::BadCertificateUntrusted));
        }
    }
}

/// Bind to get a free port, then let go of it, so nothing is listening there.
async fn closed_port() -> u16 {
    let listener = TcpListener::bind(format!("{}:0", hostname()))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

/// The endpoints the test server really offers, with a decoy endpoint first.
///
/// A server can list several endpoints that match on url path, security policy and mode,
/// but take different user token types. The decoy is a copy of the server's None / None
/// endpoint, but it only accepts anonymous tokens, and targets a different port.
/// If the client tries to connect to that endpoint, it fails because the server
/// isn't actually listening on the given port.
async fn endpoints_with_decoy(tester: &Tester) -> (Vec<EndpointDescription>, String) {
    let real = tester
        .client
        .get_server_endpoints_from_url(tester.endpoint())
        .await
        .unwrap();
    let real_none = real
        .iter()
        .find(|e| {
            e.security_mode == MessageSecurityMode::None
                && e.security_policy_uri.as_ref() == SecurityPolicy::None.to_uri()
        })
        .expect("test server has a None / None endpoint")
        .clone();
    assert!(
        real_none
            .user_identity_tokens
            .iter()
            .flatten()
            .any(|p| p.token_type == UserTokenType::UserName),
        "the real endpoint must accept user name tokens for this test to make sense"
    );

    let mut decoy = real_none.clone();
    decoy.endpoint_url = format!("opc.tcp://{}:{}/", hostname(), closed_port().await).into();
    decoy.user_identity_tokens = Some(
        real_none
            .user_identity_tokens
            .iter()
            .flatten()
            .filter(|p| p.token_type == UserTokenType::Anonymous)
            .cloned()
            .collect(),
    );

    let mut endpoints = vec![decoy];
    endpoints.extend(real);
    (endpoints, real_none.endpoint_url.as_ref().to_owned())
}

async fn assert_connects_to(
    session: Arc<Session>,
    event_loop: SessionEventLoop<TcpConnector>,
    expected_url: &str,
) {
    assert_eq!(
        session.endpoint_info().endpoint.endpoint_url.as_ref(),
        expected_url,
        "picked an endpoint that doesn't accept the token"
    );

    let event_loop = event_loop.spawn();
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::select! {
            connected = session.wait_for_connection() => assert!(connected),
            status = event_loop => panic!("event loop ended with {}", status.unwrap()),
        }
    })
    .await
    .expect("session never connected");
    session.disconnect().await.unwrap();
}

/// Two endpoints match on url, policy and mode, but only the second takes user name tokens.
/// `connect_to_matching_endpoint` used to take the first.
#[tokio::test]
async fn matching_endpoint_skips_endpoint_without_the_token_type() {
    let tester = Tester::new(test_server(), true).await;
    let (endpoints, real_url) = endpoints_with_decoy(&tester).await;

    let (session, event_loop) = tester
        .client
        .session_builder()
        .with_endpoints(endpoints)
        .user_identity_token(client_user_token())
        .connect_to_matching_endpoint((
            tester.endpoint().as_str(),
            SecurityPolicy::None.to_str(),
            MessageSecurityMode::None,
        ))
        .unwrap()
        .build(tester.client.certificate_store().clone())
        .unwrap();

    assert_connects_to(session, event_loop, &real_url).await;
}

/// The same, for an endpoint from the client config, where the token type comes from the
/// configured user token.
#[tokio::test]
async fn configured_endpoint_skips_endpoint_without_the_token_type() {
    let tester = Tester::new(test_server(), true).await;
    let (endpoints, real_url) = endpoints_with_decoy(&tester).await;

    let mut client_endpoint = ClientEndpoint::new(tester.endpoint());
    client_endpoint.user_token_id = CLIENT_USERPASS_ID.to_owned();
    let config = default_client(tester.test_id, true)
        .user_token(
            CLIENT_USERPASS_ID,
            ClientUserToken::user_pass(
                CLIENT_USERPASS_ID,
                format!("{CLIENT_USERPASS_ID}_password"),
            ),
        )
        .endpoint("user_pass", client_endpoint)
        .into_config();

    let (session, event_loop) = SessionBuilder::new(&config)
        .with_endpoints(endpoints)
        .connect_to_endpoint_id("user_pass")
        .unwrap()
        .build(tester.client.certificate_store().clone())
        .unwrap();

    assert_connects_to(session, event_loop, &real_url).await;
}

/// `Client::connect_to_matching_endpoint` must match against the token it was given, not the
/// builder's default anonymous token, on a server whose endpoint takes no anonymous tokens.
#[tokio::test]
async fn client_matching_endpoint_uses_the_given_token() {
    let server = test_server().add_endpoint(
        "user_pass_only",
        (
            "/user_pass_only",
            SecurityPolicy::None,
            MessageSecurityMode::None,
            &[CLIENT_USERPASS_ID] as &[&str],
        ),
    );
    let mut tester = Tester::new(server, true).await;

    let (session, event_loop) = tester
        .connect_path(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            client_user_token(),
            "user_pass_only",
        )
        .await
        .unwrap();
    let url = format!("{}user_pass_only", tester.endpoint());
    assert_connects_to(session, event_loop, &url).await;

    // And an anonymous token has no endpoint to go to.
    let res = tester
        .connect_path(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            IdentityToken::Anonymous,
            "user_pass_only",
        )
        .await;
    assert!(
        res.is_err(),
        "matched an endpoint that takes no anonymous tokens"
    );
}

/// The session nonce is independent of the secure channel nonce. Basic128Rsa15 has a 16 byte
/// channel nonce, but session nonces must be at least 32 bytes (Part 4, 5.7.2.2), and
/// Diffie-Hellman policies have channel nonces of several hundred bytes.
#[tokio::test]
async fn session_nonce_length_is_independent_of_the_channel_nonce() {
    let tester = Tester::new_default_server(true).await;
    let endpoint = tester
        .client
        .get_server_endpoints_from_url(tester.endpoint())
        .await
        .unwrap()
        .into_iter()
        .find(|e| {
            e.security_mode == MessageSecurityMode::SignAndEncrypt
                && e.security_policy_uri.as_ref() == SecurityPolicy::Basic128Rsa15.to_uri()
        })
        .expect("test server has a Basic128Rsa15 endpoint");
    let (channel, endpoint) = connect_bare_channel(&tester, endpoint).await;
    assert_eq!(
        SecurityPolicy::Basic128Rsa15.secure_channel_nonce_length(),
        16
    );

    let created = CreateSession::new_manual(
        tester.client.certificate_store(),
        &endpoint,
        0,
        Duration::from_secs(5),
        NodeId::null(),
        channel.request_handle(),
    )
    .endpoint_url(tester.endpoint())
    .session_name("nonce")
    .client_cert_from_store(tester.client.certificate_store())
    .client_description(ApplicationDescription {
        application_uri: CLIENT_APPLICATION_URI.into(),
        ..Default::default()
    })
    .session_timeout(60_000.0)
    .send(&channel)
    .await
    .unwrap();
    assert_eq!(created.server_nonce.len(), 32);

    let private_key = tester
        .client
        .certificate_store()
        .read_own_pkey(ApplicationCertificateKind::RSA)
        .unwrap();
    let activated = ActivateSession::new_manual(
        endpoint,
        0,
        Duration::from_secs(5),
        created.authentication_token,
        channel.request_handle(),
    )
    .private_key(private_key)
    .send(&channel)
    .await
    .unwrap();
    assert_eq!(activated.server_nonce.len(), 32);
}

/// A connection carries one secure channel: the server refuses a second Issue on it, rather
/// than carrying the first channel's state over to the second.
#[tokio::test]
async fn second_issue_on_an_open_channel_is_rejected() {
    let tester = Tester::new_default_server(true).await;
    let (channel, _) = bare_channel(&tester).await;

    let request = opcua_types::OpenSecureChannelRequest {
        request_header: opcua_types::RequestHeader {
            request_handle: channel.request_handle(),
            timestamp: opcua_types::DateTime::now(),
            timeout_hint: 5_000,
            ..Default::default()
        },
        client_protocol_version: 0,
        request_type: opcua_types::SecurityTokenRequestType::Issue,
        security_mode: MessageSecurityMode::None,
        client_nonce: ByteString::null(),
        requested_lifetime: 60_000,
    };
    let res = channel.send(request, Duration::from_secs(5)).await;
    // Without the check, the server answers on a new channel, which the client rejects with
    // another status.
    assert_eq!(
        res.map_err(|e| e.status()).err(),
        Some(StatusCode::BadTcpSecureChannelUnknown)
    );
}

/// Read from `stream` until the codec has a whole message.
async fn read_message(
    stream: &mut TcpStream,
    codec: &mut TcpCodec,
    bytes: &mut BytesMut,
) -> Message {
    loop {
        if let Some(message) = codec.decode(bytes).unwrap() {
            return message;
        }
        let read = stream.read_buf(bytes).await.unwrap();
        assert!(
            read > 0,
            "the server closed the connection without a message"
        );
    }
}

/// OPC 10000-6 7.1.2: the ReceiveBufferSize of the Acknowledge is the largest MessageChunk the
/// server receives. A chunk whose header states more than that is refused with
/// Bad_TcpMessageTooLarge as soon as the header is there, and the connection is closed.
#[tokio::test]
async fn chunk_above_the_receive_buffer_size_is_refused() {
    let tester = Tester::new(test_server(), false).await;

    tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = TcpStream::connect(tester.addr).await.unwrap();
        let mut codec = TcpCodec::new(DecodingOptions::default());
        let mut bytes = BytesMut::with_capacity(1024);

        let hello = HelloMessage::new(&tester.endpoint(), 65535, 65535, 0, 0);
        stream.write_all(&hello.encode_to_vec()).await.unwrap();
        let Message::Acknowledge(acknowledge) =
            read_message(&mut stream, &mut codec, &mut bytes).await
        else {
            panic!("Expected an acknowledge");
        };

        // Only the header of a chunk, stating one byte more than the server receives.
        let mut header = b"MSGF".to_vec();
        header.extend_from_slice(&(acknowledge.receive_buffer_size + 1).to_le_bytes());
        stream.write_all(&header).await.unwrap();

        let Message::Error(error) = read_message(&mut stream, &mut codec, &mut bytes).await else {
            panic!("Expected an error");
        };
        assert_eq!(error.error, StatusCode::BadTcpMessageTooLarge);

        // Nothing follows the error.
        assert_eq!(stream.read_buf(&mut bytes).await.unwrap(), 0);
    })
    .await
    .expect("the server did not refuse the chunk");
}
