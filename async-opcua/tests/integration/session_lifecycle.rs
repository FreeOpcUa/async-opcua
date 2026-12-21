//! What a caller sees from a session when the event loop stops running.

use std::{
    net::SocketAddr,
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant},
};

use futures::{FutureExt, StreamExt};
use opcua::{
    client::{IdentityToken, SessionConnectMode, SessionPollResult},
    crypto::SecurityPolicy,
    types::{
        AttributeId, MessageSecurityMode, NodeId, StatusCode, TimestampsToReturn, UserTokenPolicy,
        VariableId,
    },
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::AbortHandle,
};

use crate::utils::{
    client_user_token, client_x509_token, default_client, hostname, read_value_id, test_server,
    Tester, TEST_COUNTER,
};

/// Bind to get a free port, then let go of it, so nothing is listening there.
async fn closed_port() -> u16 {
    let listener = TcpListener::bind(format!("{}:0", hostname()))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

/// With `session_retry_limit(0)` the event loop gives up after the first failed attempt and the
/// task finishes. `wait_for_connection` used to keep waiting anyway, since nothing updated the
/// session state anymore. It should say `false`.
#[tokio::test]
async fn wait_for_connection_returns_false_when_the_event_loop_has_ended() {
    let _ = env_logger::try_init();
    let test_id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let port = closed_port().await;

    let mut client = default_client(test_id, false)
        .session_retry_limit(0)
        .client()
        .unwrap();
    let (session, event_loop) = client
        .connect_to_endpoint_directly(
            (
                format!("opc.tcp://{}:{port}/", hostname()).as_str(),
                SecurityPolicy::None.to_str(),
                MessageSecurityMode::None,
                UserTokenPolicy::anonymous(),
            ),
            IdentityToken::Anonymous,
        )
        .unwrap();
    let status = event_loop.spawn();

    let connected = tokio::time::timeout(Duration::from_secs(10), session.wait_for_connection())
        .await
        .expect("wait_for_connection never returned, even though the event loop has ended");
    assert!(
        !connected,
        "there is no server, so the session can't be connected"
    );

    let status = status.await.unwrap();
    assert!(
        status.is_bad(),
        "the event loop should say why it ended, got {status}"
    );
}

/// If the task running the event loop goes away after the session connected (aborted here), the
/// session is dead. `wait_for_connection` shouldn't claim it's still connected, and `disconnect`
/// shouldn't hang waiting for a loop that isn't there.
#[tokio::test]
async fn dead_event_loop_does_not_leave_the_session_looking_connected_or_hanging() {
    let _ = env_logger::try_init();
    let mut tester = Tester::new(test_server(), false).await;
    let (session, event_loop) = tester.connect_default().await.unwrap();
    let task = event_loop.spawn();
    assert!(session.wait_for_connection().await);

    task.abort();
    let _ = task.await;

    let connected = tokio::time::timeout(Duration::from_secs(5), session.wait_for_connection())
        .await
        .expect("wait_for_connection hung after the event loop was gone");
    assert!(
        !connected,
        "the event loop is gone, the session can't still be connected"
    );

    // It's fine for this to be an error, it just has to come back.
    let _ = tokio::time::timeout(Duration::from_secs(5), session.disconnect())
        .await
        .expect("disconnect hung after the event loop was gone");
}

#[tokio::test]
async fn disconnect_returns_close_session_error_and_stops_the_driver() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut tester = Tester::new_default_server(false).await;
        let (session, driver) = tester.connect_default().await.unwrap();
        let running = driver.spawn();
        assert!(session.wait_for_connection().await);

        session.channel().set_auth_token(NodeId::null());
        let error = session
            .disconnect()
            .await
            .expect_err("server should reject CloseSession with an invalid authentication token");

        assert_eq!(error.status(), StatusCode::BadSessionIdInvalid);
        assert_eq!(running.await.unwrap(), StatusCode::Good);
    })
    .await
    .expect("disconnect must stop the driver even when CloseSession is rejected");
}

/// A TCP proxy in front of the server, so a test can cut the connection the way a network
/// failure would, without the client or server closing anything first.
struct Proxy {
    port: u16,
    connections: Arc<Mutex<Vec<AbortHandle>>>,
    accept: AbortHandle,
}

impl Proxy {
    async fn start(target: SocketAddr) -> Self {
        let listener = TcpListener::bind(format!("{}:0", hostname()))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections: Arc<Mutex<Vec<AbortHandle>>> = Arc::default();
        let conns = connections.clone();
        let accept = tokio::spawn(async move {
            loop {
                let (mut inbound, _) = listener.accept().await.unwrap();
                let task = tokio::spawn(async move {
                    let mut outbound = TcpStream::connect(target).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                });
                conns.lock().unwrap().push(task.abort_handle());
            }
        })
        .abort_handle();
        Self {
            port,
            connections,
            accept,
        }
    }

    /// Drop every connection made so far. New connections are still accepted.
    fn cut(&self) {
        for conn in self.connections.lock().unwrap().drain(..) {
            conn.abort();
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.accept.abort();
        self.cut();
    }
}

/// Connect through a proxy, cut the connection, and return how the event loop reconnected.
async fn reconnect_after_connection_loss(
    security_policy: SecurityPolicy,
    security_mode: MessageSecurityMode,
    identity_token: IdentityToken,
) -> SessionConnectMode {
    let mut tester = Tester::new(test_server(), false).await;
    let proxy = Proxy::start(tester.addr).await;

    let mut endpoint = tester
        .client
        .get_server_endpoints_from_url(tester.endpoint())
        .await
        .unwrap()
        .into_iter()
        .find(|e| {
            e.security_mode == security_mode
                && e.security_policy_uri.as_ref() == security_policy.to_uri()
        })
        .unwrap();
    endpoint.endpoint_url = format!("opc.tcp://{}:{}/", hostname(), proxy.port).into();

    let (session, event_loop) = tester
        .client
        .connect_to_endpoint_directly(endpoint, identity_token)
        .unwrap();
    let (modes_tx, mut modes) = tokio::sync::mpsc::unbounded_channel();
    let event_loop = tokio::spawn(async move {
        let mut stream = std::pin::pin!(event_loop.enter());
        while let Some(Ok(activity)) = stream.next().await {
            if let SessionPollResult::Reconnected(mode) = activity {
                let _ = modes_tx.send(mode);
            }
        }
    });
    let first = tokio::time::timeout(Duration::from_secs(10), modes.recv())
        .await
        .unwrap()
        .unwrap();
    let SessionConnectMode::NewSession(session_id) = first else {
        panic!("expected a new session on first connect, got {first:?}");
    };

    proxy.cut();

    let mode = tokio::time::timeout(Duration::from_secs(10), modes.recv())
        .await
        .expect("never reconnected")
        .unwrap();
    if let SessionConnectMode::ReactivatedSession(id) = &mode {
        assert_eq!(id, &session_id);
    }
    let _ = session.disconnect().await;
    event_loop.abort();
    mode
}

#[tokio::test]
async fn unsecured_session_is_reactivated_after_connection_loss() {
    let mode = reconnect_after_connection_loss(
        SecurityPolicy::None,
        MessageSecurityMode::None,
        client_user_token(),
    )
    .await;
    assert!(
        matches!(mode, SessionConnectMode::ReactivatedSession(_)),
        "got {mode:?}"
    );
}

/// The ActivateSession that moves the session to the new channel must be signed with the
/// session's last server nonce, not the nonce of the new channel (issue #297).
#[tokio::test]
async fn secured_session_is_reactivated_after_connection_loss() {
    let mode = reconnect_after_connection_loss(
        SecurityPolicy::Aes256Sha256RsaPss,
        MessageSecurityMode::SignAndEncrypt,
        IdentityToken::Anonymous,
    )
    .await;
    assert!(
        matches!(mode, SessionConnectMode::ReactivatedSession(_)),
        "got {mode:?}"
    );
}

/// As above, and the password is encrypted with the session nonce too.
#[tokio::test]
async fn secured_user_name_session_is_reactivated_after_connection_loss() {
    let mode = reconnect_after_connection_loss(
        SecurityPolicy::Aes256Sha256RsaPss,
        MessageSecurityMode::SignAndEncrypt,
        client_user_token(),
    )
    .await;
    assert!(
        matches!(mode, SessionConnectMode::ReactivatedSession(_)),
        "got {mode:?}"
    );
}

/// With the secure channel enhancements, the client signature in the ActivateSession that
/// moves the session covers the new channel, and the server checks it against that channel
/// (Part 4, 6.1.8).
#[tokio::test]
async fn rsa_dh_session_is_reactivated_after_connection_loss() {
    for identity_token in [client_user_token(), client_x509_token().unwrap()] {
        let mode = reconnect_after_connection_loss(
            SecurityPolicy::RsaDhAesGcm,
            MessageSecurityMode::SignAndEncrypt,
            identity_token,
        )
        .await;
        assert!(
            matches!(mode, SessionConnectMode::ReactivatedSession(_)),
            "got {mode:?}"
        );
    }
}

/// A server may refuse to move a session to a new channel. Here it must, since an
/// anonymous session cannot move to a channel using Sign (Part 4, 5.7.3.1). The client
/// then gives up on the old session and creates a new one.
#[tokio::test]
async fn refused_transfer_falls_back_to_a_new_session() {
    let mode = reconnect_after_connection_loss(
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::Sign,
        IdentityToken::Anonymous,
    )
    .await;
    assert!(
        matches!(mode, SessionConnectMode::NewSession(_)),
        "got {mode:?}"
    );
}

async fn next_connect(
    modes: &mut tokio::sync::mpsc::UnboundedReceiver<SessionConnectMode>,
) -> SessionConnectMode {
    tokio::time::timeout(Duration::from_secs(10), modes.recv())
        .await
        .expect("never connected")
        .unwrap()
}

/// A token renewal whose caller went away, on a connection that then dies before the answer
/// comes back, must not affect the next connection. The renewal is kept in flight for the next
/// caller to pick up (issue #296). After a reconnect it can only fail, and that failure must
/// neither be reported to an unrelated request nor leave the finished renewal behind to be
/// polled again at the next renewal.
#[tokio::test]
async fn renewal_left_over_from_a_lost_connection_is_discarded() {
    let lifetime_ms = 1_000;
    let test_id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let server = test_server().max_secure_channel_token_lifetime_ms(lifetime_ms);
    let client = default_client(test_id, false).channel_lifetime(lifetime_ms);
    let mut tester = Tester::new_custom_client(server, client).await;
    let proxy = Proxy::start(tester.addr).await;

    let mut endpoint = tester
        .client
        .get_server_endpoints_from_url(tester.endpoint())
        .await
        .unwrap()
        .into_iter()
        .find(|e| {
            e.security_mode == MessageSecurityMode::SignAndEncrypt
                && e.security_policy_uri.as_ref() == SecurityPolicy::Basic256Sha256.to_uri()
        })
        .unwrap();
    endpoint.endpoint_url = format!("opc.tcp://{}:{}/", hostname(), proxy.port).into();

    let (session, event_loop) = tester
        .client
        .connect_to_endpoint_directly(endpoint, IdentityToken::Anonymous)
        .unwrap();
    let (modes_tx, mut modes) = tokio::sync::mpsc::unbounded_channel();
    let running = tokio::spawn(async move {
        let mut stream = std::pin::pin!(event_loop.enter());
        while let Some(Ok(activity)) = stream.next().await {
            if let SessionPollResult::Reconnected(mode) = activity {
                let _ = modes_tx.send(mode);
            }
        }
    });
    next_connect(&mut modes).await;

    let node = read_value_id(
        AttributeId::Value,
        VariableId::Server_ServerStatus_CurrentTime,
    );
    let read = || {
        session.read(
            std::slice::from_ref(&node),
            TimestampsToReturn::Neither,
            0.0,
        )
    };

    // Past 75 % of the token's lifetime, so the next request renews it.
    tokio::time::sleep(Duration::from_millis(u64::from(lifetime_ms) * 4 / 5)).await;

    // Cut the connection, then start a renewal and drop it. The test runs on a single thread,
    // so the transport can't see the connection is gone before the renewal is queued, and the
    // renewal's answer never arrives.
    proxy.cut();
    assert!(
        read().now_or_never().is_none(),
        "the read finished in a single poll, so it never waited on the renewal"
    );

    let mode = next_connect(&mut modes).await;
    assert!(
        matches!(mode, SessionConnectMode::ReactivatedSession(_)),
        "got {mode:?}"
    );

    // Read across a couple of renewals on the new connection.
    let until = Instant::now() + Duration::from_millis(u64::from(lifetime_ms) * 3);
    let mut reads = 0;
    while Instant::now() < until {
        read()
            .await
            .unwrap_or_else(|e| panic!("read {reads} failed: {e}"));
        reads += 1;
    }
    assert!(!running.is_finished(), "the session's event loop ended");
    let _ = session.disconnect().await;
}
