//! Secure channel token renewal on an encrypted channel.

use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use futures::{FutureExt, StreamExt};
use opcua::{
    client::{IdentityToken, SessionPollResult},
    crypto::SecurityPolicy,
    types::{AttributeId, MessageSecurityMode, TimestampsToReturn, VariableId},
};

use crate::utils::{default_client, read_value_id, test_server, Tester, TEST_COUNTER};

/// Each renewal restarts the token's lifetime on the server too. The server used to keep the
/// creation time of the first token, so it measured both the renewal deadline and how long to
/// keep the previous token's keys from then: past the first lifetime it dropped the previous
/// keys as soon as a renewal came in (a client still sending on the old token got "Missing
/// decryption keys"), and closed the channel once the first token's deadline had passed, however
/// often the client renewed.
#[tokio::test]
async fn requests_keep_working_across_several_token_renewals() {
    renew_under_load(SecurityPolicy::Basic256Sha256).await;
}

/// With RSA-DH every renewal is a new Diffie-Hellman exchange, and the token ID is part of each
/// chunk's AES-GCM IV, so chunks still in flight on the previous token must be opened with that
/// token's keys and IV.
#[tokio::test]
async fn rsa_dh_requests_keep_working_across_several_token_renewals() {
    renew_under_load(SecurityPolicy::RsaDhAesGcm).await;
}

async fn renew_under_load(policy: SecurityPolicy) {
    let lifetime_ms = 1_000;
    let test_id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let server = test_server().max_secure_channel_token_lifetime_ms(lifetime_ms);
    let client = default_client(test_id, true).channel_lifetime(lifetime_ms);
    let mut tester = Tester::new_custom_client(server, client).await;
    let (session, event_loop) = tester
        .connect(
            policy,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    let running = event_loop.spawn();
    assert!(session.wait_for_connection().await);

    // Several readers keep requests in flight while the client renews every 750 ms, about
    // eight renewals in all.
    let until = Instant::now() + Duration::from_millis(u64::from(lifetime_ms) * 6);
    let readers = (0..4).map(|_| {
        let session = session.clone();
        tokio::spawn(async move {
            let node = read_value_id(
                AttributeId::Value,
                VariableId::Server_ServerStatus_CurrentTime,
            );
            let mut reads = 0;
            while Instant::now() < until {
                session
                    .read(
                        std::slice::from_ref(&node),
                        TimestampsToReturn::Neither,
                        0.0,
                    )
                    .await
                    .unwrap_or_else(|e| panic!("read {reads} failed: {e}"));
                reads += 1;
            }
            reads
        })
    });
    for reader in futures::future::join_all(readers).await {
        assert!(reader.unwrap() > 0);
    }

    assert!(
        !running.is_finished(),
        "the session's event loop ended, so the channel was lost"
    );
    let _ = session.disconnect().await;
}

/// A request whose future is dropped while it renews the token must not leave the channel with
/// mismatched keys (issue #296). The renewal stays in flight after the drop, and the next request
/// must wait for it rather than start another: a second renewal replaced the client nonce, the
/// transport then derived keys for the first answer from the second nonce, and the server
/// rejected the next message and closed the channel.
#[tokio::test]
async fn dropping_a_request_during_token_renewal_keeps_the_channel() {
    drop_request_during_renewal(SecurityPolicy::Basic256Sha256).await;
}

/// As above, but the renewal is a Diffie-Hellman exchange: keys derived from the wrong
/// client public key fail authentication rather than producing garbage.
#[tokio::test]
async fn rsa_dh_dropping_a_request_during_token_renewal_keeps_the_channel() {
    drop_request_during_renewal(SecurityPolicy::RsaDhAesGcm).await;
}

async fn drop_request_during_renewal(policy: SecurityPolicy) {
    let lifetime_ms = 1_000;
    let test_id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let server = test_server().max_secure_channel_token_lifetime_ms(lifetime_ms);
    let client = default_client(test_id, true).channel_lifetime(lifetime_ms);
    let mut tester = Tester::new_custom_client(server, client).await;
    let (session, event_loop) = tester
        .connect(
            policy,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    let (reconnects_tx, mut reconnects) = tokio::sync::mpsc::unbounded_channel();
    let running = tokio::spawn(async move {
        let mut stream = std::pin::pin!(event_loop.enter());
        while let Some(Ok(activity)) = stream.next().await {
            if let SessionPollResult::Reconnected(mode) = activity {
                let _ = reconnects_tx.send(mode);
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(5), reconnects.recv())
        .await
        .unwrap()
        .unwrap();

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

    // Poll a read once: it starts the renewal and queues the request, then waits for the
    // answer. Dropping it there is what a timeout around the request would do.
    assert!(
        read().now_or_never().is_none(),
        "the read finished in a single poll, so it never waited on the renewal"
    );

    // Keep reading across a couple more renewals.
    let until = Instant::now() + Duration::from_millis(u64::from(lifetime_ms) * 3);
    let mut reads = 0;
    while Instant::now() < until {
        read()
            .await
            .unwrap_or_else(|e| panic!("read {reads} failed: {e}"));
        reads += 1;
    }

    assert!(
        reconnects.try_recv().is_err(),
        "the session reconnected, so the channel was lost"
    );
    assert!(
        !running.is_finished(),
        "the session's event loop ended, so the channel was lost"
    );
    let _ = session.disconnect().await;
}

/// Token lifetimes are capped at 24 hours on both sides. A server may grant up to 2^32 ms,
/// and the client used to compute its renewal time as `lifetime * 3` in a `u32`, which
/// overflows above about 16.5 days: a debug build panicked on the first request.
#[tokio::test]
async fn maximum_token_lifetime_is_capped() {
    let test_id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let server = test_server().max_secure_channel_token_lifetime_ms(u32::MAX);
    let client = default_client(test_id, true).channel_lifetime(u32::MAX);
    let mut tester = Tester::new_custom_client(server, client).await;
    let (session, event_loop) = tester
        .connect(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
            IdentityToken::Anonymous,
        )
        .await
        .unwrap();
    let running = event_loop.spawn();
    assert!(session.wait_for_connection().await);

    let node = read_value_id(
        AttributeId::Value,
        VariableId::Server_ServerStatus_CurrentTime,
    );
    session
        .read(
            std::slice::from_ref(&node),
            TimestampsToReturn::Neither,
            0.0,
        )
        .await
        .unwrap();

    assert_eq!(
        session.channel().token_lifetime(),
        opcua::core::comms::secure_channel::MAX_TOKEN_LIFETIME_MS
    );

    assert!(!running.is_finished());
    let _ = session.disconnect().await;
}
