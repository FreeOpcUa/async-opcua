//! Part 6, 6.7.2.2: only MSG chunks may be intermediate.

use std::{sync::Arc, time::Duration};

use futures::{SinkExt, StreamExt};
use opcua::{
    core::comms::{
        chunker::Chunker,
        message_chunk::MessageChunk,
        secure_channel::SecureChannel,
        sequence_number::SequenceNumberHandle,
        tcp_codec::{Message, TcpCodec},
        tcp_types::HelloMessage,
    },
    crypto::{CertificateStore, CertificateStoreConfig, SecureChannelRole},
    types::{
        CloseSecureChannelRequest, DecodingOptions, OpenSecureChannelRequest, RequestHeader,
        StatusCode,
    },
};
use opcua_core::{sync::RwLock, RequestMessage};
use opcua_types::{ContextOwned, NamespaceMap};
use tokio::net::TcpStream;
use tokio_util::codec::Framed;

use crate::utils::Tester;

/// Sends `request` marked as intermediate and requires `BadTcpMessageTypeInvalid`.
async fn assert_intermediate_chunk_is_rejected(request: RequestMessage) {
    let tester = Tester::new(crate::utils::default_server(), false).await;
    let stream = TcpStream::connect(tester.addr).await.unwrap();
    let mut framed = Framed::new(stream, TcpCodec::new(DecodingOptions::default()));

    let hello = HelloMessage::new(&tester.endpoint(), 65536, 65536, 0, 0);
    framed.send(Message::Hello(hello)).await.unwrap();
    let Some(Ok(Message::Acknowledge(_))) = framed.next().await else {
        panic!("expected ACK");
    };

    // No security: the server must reject the framing before it reads anything else.
    let channel = SecureChannel::new(
        Arc::new(CertificateStore::new_in_memory(
            CertificateStoreConfig::default(),
        )),
        SecureChannelRole::Client,
        Arc::new(RwLock::new(ContextOwned::new_default(
            NamespaceMap::new(),
            DecodingOptions::default(),
        ))),
    );
    let chunks =
        Chunker::encode(SequenceNumberHandle::new(true), 1, 0, 0, &channel, &request).unwrap();
    let mut data = vec![0u8; chunks[0].data.len() + 1024];
    let size = channel.apply_security(&chunks[0], 0, &mut data).unwrap();
    data.truncate(size);
    // Byte 3 of the message header is IsFinal.
    data[3] = b'C';
    let chunk = MessageChunk { data: data.into() };
    framed.send(Message::Chunk(chunk)).await.unwrap();

    match tokio::time::timeout(Duration::from_secs(5), framed.next()).await {
        Ok(Some(Ok(Message::Error(err)))) => {
            assert_eq!(err.error, StatusCode::BadTcpMessageTypeInvalid)
        }
        other => panic!("expected BadTcpMessageTypeInvalid, got {other:?}"),
    }
}

#[tokio::test]
async fn intermediate_open_secure_channel_chunk_is_rejected() {
    let request = OpenSecureChannelRequest {
        request_header: RequestHeader::default(),
        ..Default::default()
    };
    assert_intermediate_chunk_is_rejected(request.into()).await;
}

#[tokio::test]
async fn intermediate_close_secure_channel_chunk_is_rejected() {
    let request = CloseSecureChannelRequest {
        request_header: RequestHeader::default(),
    };
    assert_intermediate_chunk_is_rejected(request.into()).await;
}
