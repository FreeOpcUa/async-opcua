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
    Error,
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
///
/// The codec refuses a message whose header states a size above
/// [`TcpCodec::set_max_chunk_size`], as soon as the header is there and before the rest of the
/// message is buffered. Such an error carries its status code, see [`error_status`].
pub struct TcpCodec {
    decoding_options: DecodingOptions,
    /// The largest message chunk this side receives, in bytes. 0 means no limit.
    max_chunk_size: usize,
}

/// The status code carried by an error of [`TcpCodec`], if it carries one.
///
/// A message refused for the size its header states carries `BadTcpMessageTooLarge`.
pub fn error_status(err: &io::Error) -> Option<StatusCode> {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
        .map(Error::status)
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
                // Keep the status code of the error, so that a size above the maximum
                // message size can be told from other errors, see `error_status`.
                MessageHeader::decode(&mut buf, &self.decoding_options).map_err(io::Error::other)?
            };

            // Once we have the header we can infer the message size required to read the rest of
            // the message. The buffer needs to have at least that amount of bytes in it for the
            // whole message to be extracted.
            let message_size = message_header.message_size as usize;
            if message_size < MESSAGE_HEADER_LEN {
                error!("Codec got an invalid message size {message_size}");
                return Err(StatusCode::BadDecodingError.into());
            }
            // OPC 10000-6 7.1.2: the negotiated receive buffer size is the largest
            // MessageChunk this side receives. Refuse a larger one here, before the rest of
            // it is buffered.
            if self.max_chunk_size > 0 && message_size > self.max_chunk_size {
                return Err(io::Error::other(Error::new(
                    StatusCode::BadTcpMessageTooLarge,
                    format!(
                        "Message size {} exceeds the receive buffer size {}",
                        message_size, self.max_chunk_size
                    ),
                )));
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
        TcpCodec {
            decoding_options,
            max_chunk_size: 0,
        }
    }

    /// Sets the largest message chunk this side receives, in bytes: the receive buffer size
    /// it has configured or, once the connection is negotiated, the one that was agreed.
    /// A message whose header states more is refused with `BadTcpMessageTooLarge`.
    /// 0 means no limit, which is the default.
    pub fn set_max_chunk_size(&mut self, max_chunk_size: usize) {
        self.max_chunk_size = max_chunk_size;
    }

    /// The largest message chunk this side receives, in bytes. 0 means no limit.
    pub fn max_chunk_size(&self) -> usize {
        self.max_chunk_size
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
    use tokio_util::codec::Decoder;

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
        assert!(codec.decode(&mut buf).is_err());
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
    }

    #[test]
    fn frame_above_max_chunk_size_is_refused_at_the_header() {
        let mut codec = TcpCodec::new(DecodingOptions::default());
        codec.set_max_chunk_size(8192);
        // Only the header is there: the codec must not wait for the rest.
        let mut buf = frame(b"MSGF", 8193);
        let err = codec.decode(&mut buf).unwrap_err();
        assert_eq!(error_status(&err), Some(StatusCode::BadTcpMessageTooLarge));
    }

    #[test]
    fn frame_at_max_chunk_size_passes() {
        let mut codec = TcpCodec::new(DecodingOptions::default());
        codec.set_max_chunk_size(8192);
        let mut buf = frame(b"MSGF", 8192);
        assert!(codec.decode(&mut buf).unwrap().is_none());
    }

    #[test]
    fn max_chunk_size_applies_to_every_message_type() {
        for message_type in [b"HELF", b"ACKF", b"ERRF", b"RHEF", b"OPNF", b"CLOF"] {
            let mut codec = TcpCodec::new(DecodingOptions::default());
            codec.set_max_chunk_size(8192);
            let mut buf = frame(message_type, 8193);
            let err = codec.decode(&mut buf).unwrap_err();
            assert_eq!(error_status(&err), Some(StatusCode::BadTcpMessageTooLarge));
        }
    }

    #[test]
    fn no_max_chunk_size_by_default() {
        let mut codec = TcpCodec::new(DecodingOptions::default());
        assert_eq!(codec.max_chunk_size(), 0);
        let mut buf = frame(b"MSGF", 8193);
        assert!(codec.decode(&mut buf).unwrap().is_none());
    }

    #[test]
    fn max_chunk_size_can_be_changed() {
        let mut codec = TcpCodec::new(DecodingOptions::default());
        codec.set_max_chunk_size(65535);
        let mut buf = frame(b"MSGF", 8193);
        assert!(codec.decode(&mut buf).unwrap().is_none());
        codec.set_max_chunk_size(8192);
        assert!(codec.decode(&mut buf).is_err());
    }

    #[test]
    fn frame_above_max_message_size_carries_its_status() {
        let options = DecodingOptions {
            max_message_size: 4096,
            ..Default::default()
        };
        let mut codec = TcpCodec::new(options);
        let mut buf = frame(b"MSGF", 4097);
        let err = codec.decode(&mut buf).unwrap_err();
        assert_eq!(error_status(&err), Some(StatusCode::BadTcpMessageTooLarge));
    }

    #[test]
    fn other_errors_carry_no_status() {
        let mut codec = TcpCodec::new(DecodingOptions::default());
        let mut buf = frame(b"MSGF", (MESSAGE_HEADER_LEN - 1) as u32);
        assert_eq!(error_status(&codec.decode(&mut buf).unwrap_err()), None);
    }
}
