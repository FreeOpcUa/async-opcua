use std::{borrow::Cow, ops::Range};

use opcua_types::{Error, StatusCode};

use crate::PaddingInfo;

/// Offset of the message size in a message chunk header, after the 3-byte message type and
/// the 1-byte chunk type. The message size is a little-endian `u32`.
pub const MESSAGE_SIZE_OFFSET: usize = 3 + 1;

/// Per-chunk values that authenticated encryption mixes into the initialization vector,
/// see OPC UA Part 6, 6.8.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkContext {
    /// The token ID in the chunk's security header. Asymmetric chunks have none; use 0.
    pub token_id: u32,
    /// The sequence number of the last chunk sent in the same direction on this secure
    /// channel, or 0 for the first chunk.
    pub last_sequence_number: u32,
}

impl ChunkContext {
    /// Create a chunk context.
    pub fn new(token_id: u32, last_sequence_number: u32) -> Self {
        Self {
            token_id,
            last_sequence_number,
        }
    }

    /// The initialization vector for this chunk: `base_iv` with its first 8 bytes XORed
    /// with the token ID and the last sequence number, each a little-endian UInt32.
    pub(crate) fn chunk_iv(&self, base_iv: &[u8]) -> Result<Vec<u8>, Error> {
        if base_iv.len() < 8 {
            return Err(Error::new(
                StatusCode::BadInternalError,
                format!(
                    "Initialization vector of {} bytes is too short",
                    base_iv.len()
                ),
            ));
        }
        let mut iv = base_iv.to_vec();
        let mask = self
            .token_id
            .to_le_bytes()
            .into_iter()
            .chain(self.last_sequence_number.to_le_bytes());
        for (byte, mask) in iv.iter_mut().zip(mask) {
            *byte ^= mask;
        }
        Ok(iv)
    }
}

/// Wrapper around an in-progress encryption pass. Given to the policy
/// to sign and encrypt a message chunk.
///
/// The state owns the working buffer: the chunk followed by its padding (if the policy pads)
/// and space for the signature. The message size in the chunk header is kept up to date
/// with the size of the message as it will be sent.
pub struct EncryptionState<'a> {
    src: Vec<u8>,
    dst: &'a mut [u8],
    encrypted_range: Range<usize>,
    signed_range: Range<usize>,
    context: ChunkContext,
    signed_suffix: Vec<u8>,
}

impl<'a> EncryptionState<'a> {
    /// Create a new encryption state for a message chunk.
    ///
    ///  - `chunk` is the unpadded message chunk: the message header, security header,
    ///    sequence header and body.
    ///  - `dst` is the send buffer, the target where the final message is written.
    ///  - `header_size` is the size of the headers before the encrypted range, i.e. the
    ///    offset of the sequence header.
    ///  - `signature_size` is the size of the signature appended to the chunk.
    ///  - `padding` is how the chunk must be padded before encryption, if at all.
    ///  - `context` identifies the chunk for authenticated encryption.
    pub fn new(
        chunk: &[u8],
        dst: &'a mut [u8],
        header_size: usize,
        signature_size: usize,
        padding: Option<PaddingInfo>,
        context: ChunkContext,
    ) -> Result<Self, Error> {
        if header_size < MESSAGE_SIZE_OFFSET + 4 || header_size > chunk.len() {
            return Err(Error::new(
                StatusCode::BadInternalError,
                format!(
                    "Invalid header size {header_size} for a message chunk of {} bytes",
                    chunk.len()
                ),
            ));
        }

        let padding = padding.filter(|p| p.block_size > 0);
        let padding_size = padding
            .as_ref()
            .map(|p| Self::padding_size(p, chunk.len() - header_size, signature_size))
            .unwrap_or(0);

        let mut src = Vec::with_capacity(chunk.len() + padding_size + signature_size);
        src.extend_from_slice(chunk);
        if let Some(padding) = &padding {
            Self::write_padding(&mut src, padding_size, padding.minimum_padding)?;
        }
        let signed_end = src.len();
        // Space for the signature, written when the chunk is signed.
        src.resize(signed_end + signature_size, 0);

        let mut state = Self {
            encrypted_range: header_size..src.len(),
            signed_range: 0..signed_end,
            src,
            dst,
            context,
            signed_suffix: Vec::new(),
        };
        state.set_message_size(state.src.len())?;
        Ok(state)
    }

    /// Size of the padding, including the padding size byte(s), needed to make the
    /// encrypted part of the chunk a whole number of blocks.
    fn padding_size(padding: &PaddingInfo, plain_text_size: usize, signature_size: usize) -> usize {
        let size = plain_text_size + signature_size + padding.minimum_padding;
        let extra = (padding.block_size - size % padding.block_size) % padding.block_size;
        padding.minimum_padding + extra
    }

    /// Write `padding_size` bytes of padding. Every padding byte holds the size of the
    /// padding, not counting the size byte(s). With large keys the size takes two bytes:
    /// the low byte repeated, then the high byte last.
    fn write_padding(
        buf: &mut Vec<u8>,
        padding_size: usize,
        minimum_padding: usize,
    ) -> Result<(), Error> {
        match minimum_padding {
            1 => {
                let padding_byte = ((padding_size - 1) & 0xff) as u8;
                buf.resize(buf.len() + padding_size, padding_byte);
            }
            2 => {
                let padding_byte = ((padding_size - 2) & 0xff) as u8;
                let extra_padding_byte = ((padding_size - 2) >> 8) as u8;
                buf.resize(buf.len() + padding_size - 1, padding_byte);
                buf.push(extra_padding_byte);
            }
            _ => {
                return Err(Error::new(
                    StatusCode::BadInternalError,
                    format!("Invalid minimum padding {minimum_padding}"),
                ))
            }
        }
        Ok(())
    }

    /// Set the message size in the chunk header. This must happen before signing, since
    /// the signature covers the header.
    pub fn set_message_size(&mut self, message_size: usize) -> Result<(), Error> {
        let message_size = u32::try_from(message_size).map_err(|_| {
            Error::new(
                StatusCode::BadEncodingLimitsExceeded,
                format!("Message size {message_size} does not fit in a message chunk"),
            )
        })?;
        self.src[MESSAGE_SIZE_OFFSET..MESSAGE_SIZE_OFFSET + 4]
            .copy_from_slice(&message_size.to_le_bytes());
        Ok(())
    }

    /// Get the size of the unencrypted message headers.
    pub fn header_size(&self) -> usize {
        self.encrypted_range.start
    }

    /// Copy the headers from the source buffer to the output buffer.
    pub fn copy_headers(&mut self) {
        self.dst[0..self.encrypted_range.start]
            .copy_from_slice(&self.src[0..self.encrypted_range.start]);
    }

    /// Get the length of the data to be encrypted.
    pub fn encrypted_data_length(&self) -> usize {
        self.encrypted_range.end - self.encrypted_range.start
    }

    /// The working buffer: the chunk with padding and signature, before encryption.
    pub fn data(&self) -> &[u8] {
        &self.src
    }

    /// Get the length of the working buffer.
    pub fn src_len(&self) -> usize {
        self.src.len()
    }

    /// Just copy the working buffer to the output buffer.
    /// This is used when there's no data to encrypt at all.
    pub fn copy_data_to_output(&mut self) {
        self.dst[..self.src.len()].copy_from_slice(&self.src);
    }

    /// Get the source and destination buffers for signing.
    pub(crate) fn buffers_for_signing(&mut self) -> (&mut [u8], &mut [u8]) {
        self.src.split_at_mut(self.signed_range.end)
    }

    /// Include `suffix` at the end of the data the asymmetric signature covers, without
    /// sending it. With the secure channel enhancements, the first OpenSecureChannel
    /// response signs the request's signature this way.
    pub fn set_signed_suffix(&mut self, suffix: &[u8]) {
        self.signed_suffix = suffix.to_vec();
    }

    /// The data an asymmetric signature covers, followed by the signed suffix if there is
    /// one, and where to write the signature.
    pub(crate) fn buffers_for_asymmetric_signing(&mut self) -> (Cow<'_, [u8]>, &mut [u8]) {
        let (data, signature) = self.src.split_at_mut(self.signed_range.end);
        (with_suffix(data, &self.signed_suffix), signature)
    }

    /// The signature of the chunk, once the policy has signed it.
    pub fn signature(&self) -> &[u8] {
        &self.src[self.signed_range.end..]
    }

    /// The chunk context, for building the initialization vector.
    pub(crate) fn context(&self) -> ChunkContext {
        self.context
    }

    /// Buffers for authenticated encryption: the associated data (the headers), the plain
    /// text, where to write the cipher text, and where to write the tag. The cipher text
    /// goes to the same offsets in the output as the plain text has in the working buffer,
    /// and the tag goes where the signature goes.
    pub(crate) fn buffers_for_aead_encryption(&mut self) -> AeadEncryptionBuffers<'_> {
        let header_size = self.encrypted_range.start;
        let signed_end = self.signed_range.end;
        let (out, rest) = self.dst[header_size..].split_at_mut(signed_end - header_size);
        AeadEncryptionBuffers {
            associated_data: &self.src[..header_size],
            plain_text: &self.src[header_size..signed_end],
            cipher_text: out,
            tag: &mut rest[..self.src.len() - signed_end],
        }
    }

    pub(crate) fn buffers_for_encryption(&mut self) -> (&mut [u8], &mut [u8]) {
        (
            &mut self.src[self.encrypted_range.clone()],
            &mut self.dst[self.encrypted_range.start..],
        )
    }
}

/// Wrapper around an in-progress decryption pass. Given to the policy to decrypt and verify
/// a received message chunk.
///
/// The state builds the decrypted chunk: the headers are copied as they are, and the policy
/// writes the decrypted data after them. Once the policy has verified the signature and
/// removed the padding, [`DecryptionState::finish`] returns the chunk, with the message size
/// in its header set to the size of the decrypted chunk.
pub struct DecryptionState<'a> {
    src: &'a [u8],
    dst: Vec<u8>,
    header_size: usize,
    signature_size: usize,
    context: ChunkContext,
    /// End of the message within `dst`, set once the signature is verified and the padding
    /// is removed.
    message_end: Option<usize>,
    signed_suffix: Vec<u8>,
}

impl<'a> DecryptionState<'a> {
    /// Create a new decryption state for a received message chunk.
    ///
    ///  - `chunk` is the chunk as received.
    ///  - `header_size` is the size of the headers before the encrypted range, i.e. the
    ///    offset of the sequence header.
    ///  - `signature_size` is the size of the signature at the end of the decrypted data.
    ///  - `context` identifies the chunk for authenticated encryption.
    pub fn new(
        chunk: &'a [u8],
        header_size: usize,
        signature_size: usize,
        context: ChunkContext,
    ) -> Result<Self, Error> {
        if header_size < MESSAGE_SIZE_OFFSET + 4 || header_size > chunk.len() {
            return Err(Error::new(
                StatusCode::BadDecodingError,
                format!(
                    "Invalid header size {header_size} for a message chunk of {} bytes",
                    chunk.len()
                ),
            ));
        }
        let mut dst = Vec::with_capacity(chunk.len() + MAX_BLOCK_SLACK);
        dst.extend_from_slice(&chunk[..header_size]);
        Ok(Self {
            src: chunk,
            dst,
            header_size,
            signature_size,
            context,
            message_end: None,
            signed_suffix: Vec::new(),
        })
    }

    /// Get the size of the unencrypted message headers.
    pub fn header_size(&self) -> usize {
        self.header_size
    }

    /// The decrypted chunk so far.
    pub fn data(&self) -> &[u8] {
        &self.dst
    }

    /// Take the verified chunk, with the message size in its header set to its new size.
    ///
    /// Fails if the policy did not verify the chunk.
    pub fn finish(mut self) -> Result<Vec<u8>, Error> {
        let Some(message_end) = self.message_end else {
            return Err(Error::new(
                StatusCode::BadInternalError,
                "Message chunk was not verified",
            ));
        };
        self.dst.truncate(message_end);
        let message_size = u32::try_from(message_end).map_err(|_| {
            Error::new(
                StatusCode::BadDecodingError,
                format!("Message size {message_end} does not fit in a message chunk"),
            )
        })?;
        self.dst[MESSAGE_SIZE_OFFSET..MESSAGE_SIZE_OFFSET + 4]
            .copy_from_slice(&message_size.to_le_bytes());
        Ok(self.dst)
    }

    /// The data to decrypt, and a buffer to decrypt it into. The buffer is larger than the
    /// data, since some decryption algorithms need room for an extra block.
    /// Call [`DecryptionState::set_decrypted_length`] afterwards.
    pub(crate) fn buffers_for_decryption(&mut self) -> (&[u8], &mut [u8]) {
        self.dst.resize(self.src.len() + MAX_BLOCK_SLACK, 0);
        (
            &self.src[self.header_size..],
            &mut self.dst[self.header_size..],
        )
    }

    /// The chunk context, for building the initialization vector.
    pub(crate) fn context(&self) -> ChunkContext {
        self.context
    }

    /// Buffers for authenticated decryption: the associated data (the headers), the cipher
    /// text, the tag at the end of the chunk, and where to write the plain text.
    /// Call [`DecryptionState::set_verified_after_aead`] once decryption succeeds.
    pub(crate) fn buffers_for_aead_decryption(
        &mut self,
    ) -> Result<AeadDecryptionBuffers<'_>, Error> {
        let tag_start = self
            .src
            .len()
            .checked_sub(self.signature_size)
            .filter(|start| *start >= self.header_size)
            .ok_or_else(|| {
                Error::new(
                    StatusCode::BadSecurityChecksFailed,
                    format!(
                        "Message chunk of {} bytes is too short for a {} byte tag",
                        self.src.len(),
                        self.signature_size
                    ),
                )
            })?;
        self.dst.resize(tag_start, 0);
        Ok(AeadDecryptionBuffers {
            associated_data: &self.src[..self.header_size],
            cipher_text: &self.src[self.header_size..tag_start],
            tag: &self.src[tag_start..],
            plain_text: &mut self.dst[self.header_size..],
        })
    }

    /// Mark the message as verified after authenticated decryption: everything after the
    /// headers is the message, with no padding or signature. Only call this once decryption
    /// has succeeded.
    pub(crate) fn set_verified_after_aead(&mut self) {
        self.message_end = Some(self.dst.len());
    }

    /// Set the number of bytes written to the buffer from
    /// [`DecryptionState::buffers_for_decryption`].
    pub(crate) fn set_decrypted_length(&mut self, length: usize) -> Result<(), Error> {
        let end = self.header_size + length;
        if end > self.dst.len() {
            return Err(Error::new(
                StatusCode::BadInternalError,
                format!("Decrypted length {length} is larger than the decryption buffer"),
            ));
        }
        self.dst.truncate(end);
        Ok(())
    }

    /// Use the received data as it is, for chunks that are signed but not encrypted.
    pub(crate) fn copy_unencrypted(&mut self) {
        self.dst.truncate(self.header_size);
        self.dst.extend_from_slice(&self.src[self.header_size..]);
    }

    /// The signed data and the signature, from the decrypted data. The signature is at
    /// the end, and everything before it is signed.
    pub(crate) fn buffers_for_verification(&self) -> Result<(&[u8], &[u8]), Error> {
        let signature_start = self.signature_start()?;
        Ok(self.dst.split_at(signature_start))
    }

    /// Expect `suffix` at the end of the data the asymmetric signature covers, though it
    /// was not sent, see [`EncryptionState::set_signed_suffix`].
    pub fn set_signed_suffix(&mut self, suffix: &[u8]) {
        self.signed_suffix = suffix.to_vec();
    }

    /// The data an asymmetric signature covers, followed by the signed suffix if there is
    /// one, and the signature.
    pub(crate) fn buffers_for_asymmetric_verification(
        &self,
    ) -> Result<(Cow<'_, [u8]>, &[u8]), Error> {
        let (data, signature) = self.buffers_for_verification()?;
        Ok((with_suffix(data, &self.signed_suffix), signature))
    }

    /// The signature of the chunk, once it is decrypted. Only meaningful once
    /// it is verified.
    pub fn signature(&self) -> Result<&[u8], Error> {
        Ok(self.buffers_for_verification()?.1)
    }

    fn signature_start(&self) -> Result<usize, Error> {
        self.dst
            .len()
            .checked_sub(self.signature_size)
            .filter(|start| *start >= self.header_size)
            .ok_or_else(|| {
                Error::new(
                    StatusCode::BadSecurityChecksFailed,
                    format!(
                        "Message chunk of {} bytes is too short for a {} byte signature",
                        self.dst.len(),
                        self.signature_size
                    ),
                )
            })
    }

    /// Mark the message as verified, with no padding between the message and the
    /// signature. Only call this once the signature is verified.
    pub(crate) fn set_verified_without_padding(&mut self) -> Result<(), Error> {
        self.message_end = Some(self.signature_start()?);
        Ok(())
    }

    /// Check the padding before the signature, and mark the message as verified with the
    /// message ending where the padding starts. See [`EncryptionState`] for the format.
    ///
    /// Only call this once the signature is verified: checking padding on data that is not
    /// authenticated can leak information about the plain text.
    pub(crate) fn remove_padding_after_verification(
        &mut self,
        padding: &PaddingInfo,
    ) -> Result<(), Error> {
        let padding_end = self.signature_start()?;
        let padded = &self.dst[self.header_size..padding_end];
        let padding_start = Self::padding_start(padded, padding.minimum_padding)?;
        self.message_end = Some(self.header_size + padding_start);
        Ok(())
    }

    /// Validate the padding at the end of `data`, and return where it starts.
    fn padding_start(data: &[u8], minimum_padding: usize) -> Result<usize, Error> {
        let invalid = |reason: &str| {
            Error::new(
                StatusCode::BadSecurityChecksFailed,
                format!("Invalid padding: {reason}"),
            )
        };
        let (padding_byte, padding_size) = match minimum_padding {
            1 => {
                let padding_byte = *data.last().ok_or_else(|| invalid("no padding"))?;
                (padding_byte, padding_byte as usize + 1)
            }
            2 => {
                let [.., padding_byte, extra_padding_byte] = data else {
                    return Err(invalid("no padding"));
                };
                let size = ((*extra_padding_byte as usize) << 8) + *padding_byte as usize;
                (*padding_byte, size + 2)
            }
            _ => {
                return Err(Error::new(
                    StatusCode::BadInternalError,
                    format!("Invalid minimum padding {minimum_padding}"),
                ))
            }
        };
        let padding_start = data
            .len()
            .checked_sub(padding_size)
            .ok_or_else(|| invalid("padding is longer than the message"))?;
        // Every byte holds the padding size, except the extra byte for large keys.
        let fill_end = data.len() - (minimum_padding - 1);
        if data[padding_start..fill_end]
            .iter()
            .any(|b| *b != padding_byte)
        {
            return Err(invalid("unexpected padding byte"));
        }
        Ok(padding_start)
    }
}

/// Buffers for authenticated encryption, see [`EncryptionState::buffers_for_aead_encryption`].
pub(crate) struct AeadEncryptionBuffers<'a> {
    pub associated_data: &'a [u8],
    pub plain_text: &'a [u8],
    pub cipher_text: &'a mut [u8],
    pub tag: &'a mut [u8],
}

/// Buffers for authenticated decryption, see [`DecryptionState::buffers_for_aead_decryption`].
pub(crate) struct AeadDecryptionBuffers<'a> {
    pub associated_data: &'a [u8],
    pub cipher_text: &'a [u8],
    pub tag: &'a [u8],
    pub plain_text: &'a mut [u8],
}

/// Room for an extra block when decrypting, which some algorithms need.
const MAX_BLOCK_SLACK: usize = 16;

/// `data` followed by `suffix`, copied only if there is a suffix.
fn with_suffix<'b>(data: &'b [u8], suffix: &[u8]) -> Cow<'b, [u8]> {
    if suffix.is_empty() {
        Cow::Borrowed(data)
    } else {
        let mut signed = Vec::with_capacity(data.len() + suffix.len());
        signed.extend_from_slice(data);
        signed.extend_from_slice(suffix);
        Cow::Owned(signed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: usize = 12;
    const CTX: ChunkContext = ChunkContext {
        token_id: 1,
        last_sequence_number: 1,
    };

    fn state(
        chunk_len: usize,
        signature_size: usize,
        padding: Option<PaddingInfo>,
    ) -> (Vec<u8>, Range<usize>, Range<usize>) {
        let chunk = vec![0xAAu8; chunk_len];
        let mut dst = vec![0u8; 1024];
        let state =
            EncryptionState::new(&chunk, &mut dst, HEADER, signature_size, padding, CTX).unwrap();
        (
            state.src.clone(),
            state.signed_range.clone(),
            state.encrypted_range.clone(),
        )
    }

    fn message_size(buf: &[u8]) -> u32 {
        u32::from_le_bytes(
            buf[MESSAGE_SIZE_OFFSET..MESSAGE_SIZE_OFFSET + 4]
                .try_into()
                .unwrap(),
        )
    }

    #[test]
    fn no_padding_reserves_signature_space() {
        let (src, signed, encrypted) = state(40, 16, None);
        assert_eq!(src.len(), 56);
        assert_eq!(signed, 0..40);
        assert_eq!(encrypted, HEADER..56);
        assert_eq!(message_size(&src), 56);
        assert!(src[40..].iter().all(|b| *b == 0));
    }

    #[test]
    fn single_byte_padding_fills_to_block_size() {
        // 28 bytes after the header + 20 byte signature + 1 size byte = 49, padded to 64.
        let padding = PaddingInfo {
            block_size: 16,
            minimum_padding: 1,
        };
        let (src, signed, encrypted) = state(HEADER + 28, 20, Some(padding));
        let padding_size = 16;
        assert_eq!(encrypted.len() % 16, 0);
        assert_eq!(src.len(), HEADER + 28 + padding_size + 20);
        assert_eq!(signed.end, HEADER + 28 + padding_size);
        // Every padding byte holds the padding size, not counting the size byte.
        assert!(src[HEADER + 28..signed.end]
            .iter()
            .all(|b| *b as usize == padding_size - 1));
        assert_eq!(message_size(&src) as usize, src.len());
    }

    #[test]
    fn already_aligned_still_gets_the_size_byte_and_a_full_block() {
        // 27 + 20 + 1 = 48, already a multiple of 16: just the size byte.
        let padding = PaddingInfo {
            block_size: 16,
            minimum_padding: 1,
        };
        let (src, signed, encrypted) = state(HEADER + 27, 20, Some(padding));
        assert_eq!(encrypted.len(), 48);
        assert_eq!(signed.end - (HEADER + 27), 1);
        assert_eq!(src[signed.end - 1], 0);
    }

    #[test]
    fn two_byte_padding_writes_high_byte_last() {
        // Large RSA keys: a 512 byte block, and the padding size takes two bytes.
        let padding = PaddingInfo {
            block_size: 512,
            minimum_padding: 2,
        };
        let (src, signed, encrypted) = state(HEADER + 10, 512, Some(padding));
        assert_eq!(encrypted.len() % 512, 0);
        let padding_size = signed.end - (HEADER + 10);
        let padding_len = padding_size - 2;
        assert!(padding_len > 255, "test should need the high byte");
        let padding_bytes = &src[HEADER + 10..signed.end];
        assert!(padding_bytes[..padding_size - 1]
            .iter()
            .all(|b| *b == (padding_len & 0xff) as u8));
        assert_eq!(padding_bytes[padding_size - 1], (padding_len >> 8) as u8);
    }

    #[test]
    fn rejects_chunk_shorter_than_its_headers() {
        let chunk = vec![0u8; 10];
        let mut dst = vec![0u8; 64];
        assert!(EncryptionState::new(&chunk, &mut dst, HEADER, 0, None, CTX).is_err());
        assert!(EncryptionState::new(&chunk, &mut dst, 4, 0, None, CTX).is_err());
    }

    fn decrypted(data: &[u8], signature_size: usize) -> DecryptionState<'_> {
        let mut state = DecryptionState::new(data, HEADER, signature_size, CTX).unwrap();
        state.copy_unencrypted();
        state
    }

    #[test]
    fn padding_round_trips() {
        for (body, signature_size, padding) in [
            (
                28,
                20,
                PaddingInfo {
                    block_size: 16,
                    minimum_padding: 1,
                },
            ),
            (
                27,
                20,
                PaddingInfo {
                    block_size: 16,
                    minimum_padding: 1,
                },
            ),
            (
                10,
                512,
                PaddingInfo {
                    block_size: 512,
                    minimum_padding: 2,
                },
            ),
            (
                600,
                256,
                PaddingInfo {
                    block_size: 256,
                    minimum_padding: 1,
                },
            ),
        ] {
            let mut chunk = vec![0u8; HEADER];
            chunk.extend((0..body).map(|i| i as u8));
            let mut dst = vec![0u8; 4096];
            let state =
                EncryptionState::new(&chunk, &mut dst, HEADER, signature_size, Some(padding), CTX)
                    .unwrap();
            let sent = state.data().to_vec();

            let mut state = decrypted(&sent, signature_size);
            state.remove_padding_after_verification(&padding).unwrap();
            let received = state.finish().unwrap();
            assert_eq!(&received[HEADER..], &chunk[HEADER..]);
            assert_eq!(message_size(&received) as usize, chunk.len());
        }
    }

    #[test]
    fn rejects_bad_padding() {
        let one = PaddingInfo {
            block_size: 16,
            minimum_padding: 1,
        };
        let two = PaddingInfo {
            block_size: 16,
            minimum_padding: 2,
        };
        // Header, 3 bytes of body, then 4 bytes of padding of size 3, then a 4 byte signature.
        let good = [&[0u8; HEADER][..], &[1, 2, 3], &[3, 3, 3, 3], &[9; 4]].concat();
        let mut state = decrypted(&good, 4);
        state.remove_padding_after_verification(&one).unwrap();
        assert_eq!(state.finish().unwrap().len(), HEADER + 3);

        // A padding byte that does not match.
        let wrong_byte = [&[0u8; HEADER][..], &[1, 2, 3], &[3, 7, 3, 3], &[9; 4]].concat();
        assert!(decrypted(&wrong_byte, 4)
            .remove_padding_after_verification(&one)
            .is_err());

        // Padding longer than the message, for one and two byte padding sizes.
        let too_long = [&[0u8; HEADER][..], &[200], &[9; 4]].concat();
        assert!(decrypted(&too_long, 4)
            .remove_padding_after_verification(&one)
            .is_err());
        let too_long = [&[0u8; HEADER][..], &[1, 0xff, 0xff], &[9; 4]].concat();
        assert!(decrypted(&too_long, 4)
            .remove_padding_after_verification(&two)
            .is_err());

        // No room for the padding size, or even for the signature.
        assert!(decrypted(&[&[0u8; HEADER][..], &[9; 4]].concat(), 4)
            .remove_padding_after_verification(&one)
            .is_err());
        assert!(decrypted(&[&[0u8; HEADER][..], &[9; 3]].concat(), 4)
            .buffers_for_verification()
            .is_err());
    }

    #[test]
    fn finish_requires_verification() {
        let chunk = [&[0u8; HEADER][..], &[1, 2, 3], &[9; 4]].concat();
        assert!(decrypted(&chunk, 4).finish().is_err());

        let mut state = decrypted(&chunk, 4);
        state.set_verified_without_padding().unwrap();
        let received = state.finish().unwrap();
        assert_eq!(&received[HEADER..], &[1, 2, 3]);
        assert_eq!(message_size(&received) as usize, HEADER + 3);
    }

    #[test]
    fn chunk_iv_xors_token_and_last_sequence_number() {
        let base = [0xAAu8; 12];
        let iv = ChunkContext::new(0x0403_0201, 0x0807_0605)
            .chunk_iv(&base)
            .unwrap();
        // Little-endian token ID, then little-endian last sequence number, the rest untouched.
        let expected: Vec<u8> = [1u8, 2, 3, 4, 5, 6, 7, 8]
            .iter()
            .map(|b| b ^ 0xAA)
            .chain([0xAA; 4])
            .collect();
        assert_eq!(iv, expected);
        assert!(ChunkContext::new(1, 1).chunk_iv(&[0; 7]).is_err());
    }
}
