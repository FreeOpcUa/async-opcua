// OPCUA for Rust
// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2017-2024 Adam Lock

//! The codec is an implementation of a tokio Encoder/Decoder which can be used to read
//! data from the socket in terms of frames which in our case are any of the following:
//!
//! * HEL - Hello message
//! * ACK - Acknowledge message
//! * ERR - Error message
//! * MSG - Message chunk
//! * OPN - Open Secure Channel message
//! * CLO - Close Secure Channel message
use std::io;

use bytes::{BufMut, BytesMut};
use tokio_util::codec::{Decoder, Encoder};
use tracing::error;

use opcua_types::{
    encoding::{DecodingOptions, SimpleBinaryDecodable, SimpleBinaryEncodable},
    status_code::StatusCode,
};

use super::{
    message_chunk::MessageChunk,
    tcp_types::{
        AcknowledgeMessage, ErrorMessage, HelloMessage, MessageHeader, MessageType,
        ReverseHelloMessage, MESSAGE_HEADER_LEN,
    },
};

#[derive(Debug)]
/// Message type sent over OPC-UA streams.
pub enum Message {
    /// Hello message, the first part of a connection negotiation.
    Hello(HelloMessage),
    /// Acknowledge message, acceptance of negotiation.
    Acknowledge(AcknowledgeMessage),
    /// Error message, final fatal message describing reason for
    /// why the channel will be closed.
    Error(ErrorMessage),
    /// Part of a general OPC-UA message.
    Chunk(MessageChunk),
    /// Reverse Hello message, sent by the server to the client.
    ReverseHello(ReverseHelloMessage),
}

/// Implements a tokio codec that as close as possible, allows incoming data to be transformed into
/// OPC UA message chunks with no intermediate buffers. Chunks are subsequently transformed into
/// messages so there is still some buffers within message chunks, but not at the raw socket level.
pub struct TcpCodec {
    decoding_options: DecodingOptions,
}

impl Decoder for TcpCodec {
    type Item = Message;
    type Error = io::Error;

    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if buf.len() >= MESSAGE_HEADER_LEN {
            // Every OPC UA message has at least 8 bytes of header to be read to see what follows

            // Get the message header
            let message_header = {
                let mut buf = io::Cursor::new(&buf[0..MESSAGE_HEADER_LEN]);
                MessageHeader::decode(&mut buf, &self.decoding_options)?
            };

            // Once we have the header we can infer the message size required to read the rest of
            // the message. The buffer needs to have at least that amount of bytes in it for the
            // whole message to be extracted.
            let message_size = message_header.message_size as usize;
            if message_size < MESSAGE_HEADER_LEN {
                error!("Codec got an invalid message size {message_size}");
                return Err(StatusCode::BadDecodingError.into());
            }
            if buf.len() >= message_size {
                // Extract the message bytes from the buffer & decode them into a message
                let mut buf = buf.split_to(message_size);
                let message =
                    Self::decode_message(message_header, &mut buf, &self.decoding_options)
                        .map_err(|e| {
                            error!("Codec got an error {} while decoding a message", e);
                            io::Error::from(e)
                        })?;
                Ok(Some(message))
            } else {
                // Not enough bytes
                Ok(None)
            }
        } else {
            Ok(None)
        }
    }
}

impl Encoder<Message> for TcpCodec {
    type Error = io::Error;

    fn encode(&mut self, data: Message, buf: &mut BytesMut) -> Result<(), io::Error> {
        match data {
            Message::Hello(msg) => self.write(msg, buf),
            Message::Acknowledge(msg) => self.write(msg, buf),
            Message::Error(msg) => self.write(msg, buf),
            Message::Chunk(msg) => self.write(msg, buf),
            Message::ReverseHello(msg) => self.write(msg, buf),
        }
    }
}

impl TcpCodec {
    /// Constructs a new TcpCodec. The abort flag is set to terminate the codec even while it is
    /// waiting for a frame to arrive.
    pub fn new(decoding_options: DecodingOptions) -> TcpCodec {
        TcpCodec { decoding_options }
    }

    // Writes the encodable thing into the buffer.
    fn write<T>(&self, msg: T, buf: &mut BytesMut) -> Result<(), io::Error>
    where
        T: SimpleBinaryEncodable + std::fmt::Debug,
    {
        buf.reserve(msg.byte_len());
        msg.encode(&mut buf.writer()).map(|_| ()).map_err(|err| {
            error!("Error writing message {:?}, err = {}", msg, err);
            io::Error::other(format!("Error = {err}"))
        })
    }

    /// Reads a message out of the buffer, which is assumed by now to be the proper length
    fn decode_message(
        message_header: MessageHeader,
        buf: &mut BytesMut,
        decoding_options: &DecodingOptions,
    ) -> Result<Message, StatusCode> {
        let mut buf = io::Cursor::new(&buf[..]);
        match message_header.message_type {
            MessageType::Acknowledge => Ok(Message::Acknowledge(AcknowledgeMessage::decode(
                &mut buf,
                decoding_options,
            )?)),
            MessageType::Hello => Ok(Message::Hello(HelloMessage::decode(
                &mut buf,
                decoding_options,
            )?)),
            MessageType::Error => Ok(Message::Error(ErrorMessage::decode(
                &mut buf,
                decoding_options,
            )?)),
            MessageType::Chunk => Ok(Message::Chunk(MessageChunk::decode(
                &mut buf,
                decoding_options,
            )?)),
            MessageType::ReverseHello => Ok(Message::ReverseHello(ReverseHelloMessage::decode(
                &mut buf,
                decoding_options,
            )?)),
            MessageType::Invalid => {
                error!("Message type for chunk is invalid.");
                Err(StatusCode::BadCommunicationError)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;
    use opcua_crypto::SecurityPolicy;
    use opcua_types::MessageSecurityMode;
    use tokio_util::codec::{Decoder, Encoder};

    use crate::comms::{
        message_chunk::{MessageChunkType, MessageIsFinalType},
        secure_channel::SecureChannel,
    };

    use super::*;

    fn frame(message_type: &[u8; 4], message_size: u32) -> BytesMut {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(message_type);
        buf.extend_from_slice(&message_size.to_le_bytes());
        buf
    }

    #[test]
    fn rejects_frame_shorter_than_header() {
        let mut codec = TcpCodec::new(DecodingOptions::default());
        let mut buf = frame(b"MSGF", (MESSAGE_HEADER_LEN - 1) as u32);
        let err = codec.decode(&mut buf).unwrap_err();
        assert_eq!(
            err.to_string(),
            io::Error::from(StatusCode::BadDecodingError).to_string()
        );

        let mut zero_buf = frame(b"HELF", 0);
        assert!(codec.decode(&mut zero_buf).is_err());
    }

    #[test]
    fn header_only_frame_is_decoded_or_rejected() {
        // With exactly the header buffered the codec must not wait for more bytes to
        // discover that the declared size is already complete.
        let mut codec = TcpCodec::new(DecodingOptions::default());
        let mut buf = frame(b"HELF", MESSAGE_HEADER_LEN as u32);
        assert!(codec.decode(&mut buf).is_err());
    }

    #[test]
    fn partial_frame_waits_for_more_bytes() {
        let mut codec = TcpCodec::new(DecodingOptions::default());
        let mut buf = frame(b"MSGF", 24);
        assert!(codec.decode(&mut buf).unwrap().is_none());
        assert_eq!(buf.len(), MESSAGE_HEADER_LEN);
    }

    #[test]
    fn fewer_than_header_bytes_waits_without_consuming() {
        let mut codec = TcpCodec::new(DecodingOptions::default());
        for len in [0, 1, 4, MESSAGE_HEADER_LEN - 1] {
            let mut buf = BytesMut::from(&b"HELF\x10\x00\x00"[..len]);
            assert!(codec.decode(&mut buf).unwrap().is_none());
            assert_eq!(buf.len(), len);
        }
    }

    #[test]
    fn rejects_invalid_message_type() {
        let mut codec = TcpCodec::new(DecodingOptions::default());
        for bad_type in [b"FOOF", b"HELC", b"ACKA"] {
            let mut buf = frame(bad_type, MESSAGE_HEADER_LEN as u32);
            let err = codec.decode(&mut buf).unwrap_err();
            assert_eq!(
                err.to_string(),
                io::Error::from(StatusCode::BadCommunicationError).to_string()
            );
        }
    }

    #[test]
    fn rejects_frame_exceeding_max_message_size_before_buffering_body() {
        let mut codec = TcpCodec::new(DecodingOptions {
            max_message_size: 32,
            ..Default::default()
        });
        // Only the 8-byte header is present, yet declared size > max_message_size must fail immediately.
        let mut buf = frame(b"HELF", 64);
        assert!(codec.decode(&mut buf).is_err());
        assert_eq!(buf.len(), MESSAGE_HEADER_LEN);
    }

    #[test]
    fn encodes_and_decodes_all_message_variants() {
        let mut codec = TcpCodec::new(DecodingOptions::default());

        let hello = HelloMessage::new("opc.tcp://127.0.0.1:4840/", 65536, 65536, 16_777_216, 0);
        let ack = AcknowledgeMessage::new(0, 65536, 65536, 16_777_216, 16);
        let err_msg = ErrorMessage::new(StatusCode::BadTcpInternalError, "internal failure");
        let rev_hello = ReverseHelloMessage::new("urn:test:server", "opc.tcp://127.0.0.1:4840/");

        let mut sc = SecureChannel::new_no_certificate_store();
        sc.set_security_mode(MessageSecurityMode::None);
        sc.set_security_policy(SecurityPolicy::None);
        let chunk = MessageChunk::new(
            7,
            99,
            MessageChunkType::Message,
            MessageIsFinalType::Final,
            &sc,
            b"hello opc-ua",
        )
        .unwrap();
        let expected_chunk_bytes = chunk.data.clone();

        // Encode all 5 variants back-to-back into a single buffer to also exercise pipelining.
        let mut buf = BytesMut::new();
        codec
            .encode(Message::Hello(hello.clone()), &mut buf)
            .unwrap();
        codec
            .encode(Message::Acknowledge(ack.clone()), &mut buf)
            .unwrap();
        codec
            .encode(Message::Error(err_msg.clone()), &mut buf)
            .unwrap();
        codec
            .encode(Message::ReverseHello(rev_hello.clone()), &mut buf)
            .unwrap();
        codec.encode(Message::Chunk(chunk), &mut buf).unwrap();

        match codec.decode(&mut buf).unwrap() {
            Some(Message::Hello(decoded)) => assert_eq!(decoded, hello),
            other => panic!("expected Hello, got {other:?}"),
        }
        match codec.decode(&mut buf).unwrap() {
            Some(Message::Acknowledge(decoded)) => assert_eq!(decoded, ack),
            other => panic!("expected Acknowledge, got {other:?}"),
        }
        match codec.decode(&mut buf).unwrap() {
            Some(Message::Error(decoded)) => assert_eq!(decoded, err_msg),
            other => panic!("expected Error, got {other:?}"),
        }
        match codec.decode(&mut buf).unwrap() {
            Some(Message::ReverseHello(decoded)) => assert_eq!(decoded, rev_hello),
            other => panic!("expected ReverseHello, got {other:?}"),
        }
        match codec.decode(&mut buf).unwrap() {
            Some(Message::Chunk(decoded)) => assert_eq!(decoded.data, expected_chunk_bytes),
            other => panic!("expected Chunk, got {other:?}"),
        }
        assert!(codec.decode(&mut buf).unwrap().is_none());
        assert!(buf.is_empty());
    }

    #[test]
    fn decodes_frame_arriving_incrementally() {
        let mut codec = TcpCodec::new(DecodingOptions::default());
        let hello = HelloMessage::new("opc.tcp://localhost:4840/", 8192, 8192, 65536, 4);

        let mut encoded = BytesMut::new();
        codec
            .encode(Message::Hello(hello.clone()), &mut encoded)
            .unwrap();

        let split_at = encoded.len() / 2;
        let mut incoming = BytesMut::from(&encoded[..split_at]);
        assert!(codec.decode(&mut incoming).unwrap().is_none());

        incoming.extend_from_slice(&encoded[split_at..]);
        match codec.decode(&mut incoming).unwrap() {
            Some(Message::Hello(decoded)) => assert_eq!(decoded, hello),
            other => panic!("expected Hello, got {other:?}"),
        }
        assert!(incoming.is_empty());
    }
}
