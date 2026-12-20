use crate::{
    policy::{
        rsadh::{AeadAlgorithm, Aes128Gcm, RsaDhAesGcm, RsaDhPolicy},
        SecurityPolicyImpl,
    },
    ChunkContext, DecryptionState, EncryptionState, KeySize, SymmetricKey, SymmetricKeys,
    MESSAGE_SIZE_OFFSET,
};

use super::make_test_cert_2048;

type Policy = RsaDhPolicy<RsaDhAesGcm>;

/// Size of the unencrypted headers in the test chunks.
const HEADER_SIZE: usize = 16;

fn from_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn keys() -> SymmetricKeys {
    SymmetricKeys {
        signing_key: Vec::new(),
        encryption_key: SymmetricKey::new((1..=16).collect()),
        initialization_vector: (100..112).collect(),
    }
}

fn chunk(body: &[u8]) -> Vec<u8> {
    let mut chunk: Vec<u8> = (0..HEADER_SIZE as u8).collect();
    chunk.extend_from_slice(body);
    chunk
}

fn message_size(data: &[u8]) -> usize {
    u32::from_le_bytes(
        data[MESSAGE_SIZE_OFFSET..MESSAGE_SIZE_OFFSET + 4]
            .try_into()
            .unwrap(),
    ) as usize
}

/// Encrypt `chunk` the way core does, returning the chunk as sent.
fn encrypt(chunk: &[u8], context: ChunkContext) -> Vec<u8> {
    let mut output = vec![0u8; 1024];
    let mut state = EncryptionState::new(
        chunk,
        &mut output,
        HEADER_SIZE,
        Policy::symmetric_signature_size(),
        Policy::symmetric_padding_info(),
        context,
    )
    .unwrap();
    let encrypted_size = Policy::symmetric_sign_and_encrypt(&keys(), &mut state).unwrap();
    state.copy_headers();
    output.truncate(HEADER_SIZE + encrypted_size);
    output
}

fn decrypt(received: &[u8], context: ChunkContext) -> Result<Vec<u8>, opcua_types::Error> {
    let mut state = DecryptionState::new(
        received,
        HEADER_SIZE,
        Policy::symmetric_signature_size(),
        context,
    )?;
    Policy::symmetric_decrypt_and_verify(&keys(), &mut state)?;
    state.finish()
}

#[test]
fn aes128_gcm_known_answers() {
    // Test cases 1 and 2 from "The Galois/Counter Mode of Operation (GCM)", McGrew and Viega.
    let key = [0u8; 16];
    let iv = [0u8; 12];
    let mut tag = [0u8; 16];
    Aes128Gcm::seal(&key, &iv, &[], &[], &mut [], &mut tag).unwrap();
    assert_eq!(tag.to_vec(), from_hex("58e2fccefa7e3061367f1d57a4e7455a"));

    let mut cipher_text = [0u8; 16];
    Aes128Gcm::seal(&key, &iv, &[], &[0u8; 16], &mut cipher_text, &mut tag).unwrap();
    assert_eq!(
        cipher_text.to_vec(),
        from_hex("0388dace60b6a392f328c2b971b2fe78")
    );
    assert_eq!(tag.to_vec(), from_hex("ab6e47d42cec13bdf53a67b21257bddf"));

    let mut plain_text = [1u8; 16];
    Aes128Gcm::open(&key, &iv, &[], &cipher_text, &tag, &mut plain_text).unwrap();
    assert_eq!(plain_text, [0u8; 16]);
}

#[test]
fn aead_chunk_round_trip() {
    let context = ChunkContext::new(5, 41);
    let body = b"sequence header and a body that is not a whole number of blocks";
    let sent = encrypt(&chunk(body), context);

    // No padding: the chunk grows by exactly the tag, and the header says so.
    assert_eq!(sent.len(), HEADER_SIZE + body.len() + 16);
    assert_eq!(message_size(&sent), sent.len());
    // Headers are sent in the clear, apart from the updated message size; the rest is not.
    let headers = chunk(&[]);
    assert_eq!(
        &sent[..MESSAGE_SIZE_OFFSET],
        &headers[..MESSAGE_SIZE_OFFSET]
    );
    assert_eq!(
        &sent[MESSAGE_SIZE_OFFSET + 4..HEADER_SIZE],
        &headers[MESSAGE_SIZE_OFFSET + 4..]
    );
    assert_ne!(&sent[HEADER_SIZE..HEADER_SIZE + body.len()], &body[..]);

    let received = decrypt(&sent, context).unwrap();
    assert_eq!(&received[HEADER_SIZE..], &body[..]);
    assert_eq!(message_size(&received), received.len());
}

#[test]
fn aead_chunk_rejects_tampering() {
    let context = ChunkContext::new(5, 41);
    let sent = encrypt(&chunk(b"some body"), context);

    // A change anywhere, including the unencrypted headers, fails authentication.
    for i in [
        0,
        MESSAGE_SIZE_OFFSET + 4,
        HEADER_SIZE,
        sent.len() - 17,
        sent.len() - 1,
    ] {
        let mut tampered = sent.clone();
        tampered[i] ^= 1;
        assert!(decrypt(&tampered, context).is_err(), "byte {i}");
    }
    // Too short to hold a tag.
    assert!(decrypt(&sent[..HEADER_SIZE + 15], context).is_err());
}

#[test]
fn aead_chunk_is_bound_to_token_and_last_sequence_number() {
    let sent = encrypt(&chunk(b"some body"), ChunkContext::new(5, 41));
    // A chunk replayed or reordered on the channel is decrypted with a different context.
    assert!(decrypt(&sent, ChunkContext::new(5, 42)).is_err());
    assert!(decrypt(&sent, ChunkContext::new(6, 41)).is_err());
    assert!(decrypt(&sent, ChunkContext::new(5, 41)).is_ok());

    // The same chunk sent with another context encrypts differently.
    assert_ne!(
        sent,
        encrypt(&chunk(b"some body"), ChunkContext::new(5, 42))
    );
}

#[test]
fn aead_sign_only_round_trip() {
    let context = ChunkContext::new(7, 3);
    let chunk = chunk(b"signed but readable");
    let tag_size = Policy::symmetric_signature_size();

    let mut output = vec![0u8; 1024];
    let mut state =
        EncryptionState::new(&chunk, &mut output, HEADER_SIZE, tag_size, None, context).unwrap();
    Policy::symmetric_sign(&keys(), &mut state).unwrap();
    state.copy_data_to_output();
    let sent_len = state.src_len();
    let sent = output[..sent_len].to_vec();
    assert_eq!(sent.len(), chunk.len() + tag_size);
    // The body is sent as is.
    assert_eq!(&sent[HEADER_SIZE..chunk.len()], &chunk[HEADER_SIZE..]);

    let verify = |received: &[u8], context| {
        let mut state = DecryptionState::new(received, HEADER_SIZE, tag_size, context)?;
        Policy::symmetric_verify(&keys(), &mut state)?;
        state.finish()
    };
    let received = verify(&sent, context).unwrap();
    assert_eq!(&received[HEADER_SIZE..], &chunk[HEADER_SIZE..]);

    for i in [0, HEADER_SIZE, sent.len() - 1] {
        let mut tampered = sent.clone();
        tampered[i] ^= 1;
        assert!(verify(&tampered, context).is_err(), "byte {i}");
    }
    assert!(verify(&sent, ChunkContext::new(7, 4)).is_err());
}

#[test]
fn open_secure_channel_is_signed_but_not_encrypted() {
    let (cert, private_key) = make_test_cert_2048();
    let public_key = cert.public_key().unwrap();
    let signature_size = private_key.size();
    let context = ChunkContext::new(0, 0);
    let chunk = chunk(b"an OpenSecureChannel request with a 384 byte nonce");

    let mut output = vec![0u8; 2048];
    let mut state = EncryptionState::new(
        &chunk,
        &mut output,
        HEADER_SIZE,
        signature_size,
        Policy::asymmetric_padding_info(public_key.size()),
        context,
    )
    .unwrap();
    let size = Policy::asymmetric_sign_and_encrypt(&private_key, &public_key, &mut state).unwrap();
    state.copy_headers();
    let sent = output[..HEADER_SIZE + size].to_vec();

    // No padding and no encryption: the chunk, then the signature.
    assert_eq!(sent.len(), chunk.len() + signature_size);
    assert_eq!(message_size(&sent), sent.len());
    assert_eq!(&sent[HEADER_SIZE..chunk.len()], &chunk[HEADER_SIZE..]);

    let verify = |received: &[u8]| {
        let mut state = DecryptionState::new(received, HEADER_SIZE, signature_size, context)?;
        Policy::asymmetric_decrypt_and_verify(&private_key, &public_key, &mut state)?;
        state.finish()
    };
    let received = verify(&sent).unwrap();
    assert_eq!(&received[HEADER_SIZE..], &chunk[HEADER_SIZE..]);

    let mut tampered = sent.clone();
    tampered[HEADER_SIZE] ^= 1;
    assert!(verify(&tampered).is_err());
}
