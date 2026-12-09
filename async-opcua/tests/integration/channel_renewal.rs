//! Secure channel token renewal on an encrypted channel.

use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use opcua::{
    client::IdentityToken,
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
    let lifetime_ms = 1_000;
    let test_id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let server = test_server().max_secure_channel_token_lifetime_ms(lifetime_ms);
    let client = default_client(test_id, true).channel_lifetime(lifetime_ms);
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
