use std::sync::Arc;

use opcua::{
    client::{IdentityToken, Session},
    crypto::SecurityPolicy,
    types::{
        AttributeId, MessageSecurityMode, ReadValueId, ServerState, TimestampsToReturn, VariableId,
    },
};

use crate::{client::ClientTestState, tests::client::with_session, Runner};

async fn test_connect_inner(session: Arc<Session>, _ctx: &mut ClientTestState) {
    let read = session
        .read(
            &[ReadValueId {
                node_id: VariableId::Server_ServerStatus_State.into(),
                attribute_id: AttributeId::Value as u32,
                ..Default::default()
            }],
            TimestampsToReturn::Both,
            0.0,
        )
        .await
        .unwrap();
    assert_eq!(
        read[0].value.clone().unwrap().try_cast_to::<i32>().unwrap(),
        ServerState::Running as i32
    );
}

async fn test_connect(
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    ctx: &mut ClientTestState,
) {
    with_session(
        test_connect_inner,
        policy,
        mode,
        IdentityToken::UserName("test".to_owned(), "pass".into()),
        ctx,
    )
    .await;
}

pub async fn run_connect_tests(runner: &Runner, ctx: &mut ClientTestState) {
    for (policy, mode) in [
        (SecurityPolicy::None, MessageSecurityMode::None),
        (SecurityPolicy::Basic256Sha256, MessageSecurityMode::Sign),
        (
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        ),
        (
            SecurityPolicy::Aes128Sha256RsaOaep,
            MessageSecurityMode::Sign,
        ),
        (
            SecurityPolicy::Aes128Sha256RsaOaep,
            MessageSecurityMode::SignAndEncrypt,
        ),
        (
            SecurityPolicy::Aes256Sha256RsaPss,
            MessageSecurityMode::Sign,
        ),
        (
            SecurityPolicy::Aes256Sha256RsaPss,
            MessageSecurityMode::SignAndEncrypt,
        ),
        (SecurityPolicy::Basic128Rsa15, MessageSecurityMode::Sign),
        (
            SecurityPolicy::Basic128Rsa15,
            MessageSecurityMode::SignAndEncrypt,
        ),
        (SecurityPolicy::Basic256, MessageSecurityMode::Sign),
        (
            SecurityPolicy::Basic256,
            MessageSecurityMode::SignAndEncrypt,
        ),
        (SecurityPolicy::RsaDhAesGcm, MessageSecurityMode::Sign),
        (
            SecurityPolicy::RsaDhAesGcm,
            MessageSecurityMode::SignAndEncrypt,
        ),
    ] {
        runner
            .run_test(
                &format!("Connect {policy}:{mode}"),
                test_connect(policy, mode, ctx),
            )
            .await;
    }

    for mode in [
        MessageSecurityMode::Sign,
        MessageSecurityMode::SignAndEncrypt,
    ] {
        runner
            .run_test(
                &format!("Renew RSA-DH-AesGcm:{mode} twice"),
                with_session(
                    test_renewals,
                    SecurityPolicy::RsaDhAesGcm,
                    mode,
                    IdentityToken::UserName("test".to_owned(), "pass".into()),
                    ctx,
                ),
            )
            .await;
    }
}

/// Renew an RSA-DH channel's token twice, sending a request after each renewal. With the
/// secure channel enhancements each renewal chains the secret of the previous keys into
/// the new ones (Part 6, 6.8.1), so the second renewal checks that the chained secret is
/// carried on, not just the last shared secret. The renewals are forced, since the .NET
/// server's shortest token lifetime is a minute.
async fn test_renewals(session: Arc<Session>, ctx: &mut ClientTestState) {
    let channel_id = session.channel().secure_channel_id();
    let first_token = session.channel().token_id();
    for renewal in 1..=2 {
        session.channel().renew_security_token().await.unwrap();
        assert_ne!(
            session.channel().token_id(),
            first_token,
            "renewal {renewal}"
        );
        // A request on the new keys, which fails if the two sides derived different ones.
        test_connect_inner(session.clone(), ctx).await;
        assert_eq!(
            session.channel().secure_channel_id(),
            channel_id,
            "the client reconnected after renewal {renewal}"
        );
    }
}
