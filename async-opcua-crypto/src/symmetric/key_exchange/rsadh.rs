//! Finite field Diffie-Hellman key exchange for the RSA-DH security policies,
//! see OPC UA Part 6, 6.9.

use std::marker::PhantomData;

use crypto_bigint::{
    modular::{FixedMontyForm, FixedMontyParams},
    zeroize::{Zeroize, Zeroizing},
    Odd, U3072,
};
use hkdf::Hkdf;
use opcua_types::{Error, StatusCode};

use super::{derive_hkdf_keypair, ChainedSecret, DerivedKeyLengths, KeyExchange, SymmetricKeyPair};
use crate::{
    policy::rsadh::{AeadAlgorithm, RsaDhSecurityPolicy},
    random, SecureChannelRole,
};

/// A finite field Diffie-Hellman group from RFC 7919, with generator 2.
pub(crate) struct FfdheGroup {
    /// The safe prime modulus.
    prime: Odd<U3072>,
    /// Size of the private exponent in bits, see RFC 7919 Appendix A.
    private_key_bits: u32,
}

impl FfdheGroup {
    /// Length of a public key, and so of the secure channel nonce, in bytes.
    pub(crate) const fn nonce_length(&self) -> usize {
        U3072::BYTES
    }
}

/// The ffdhe3072 group from RFC 7919 Appendix A.2, which OPC UA Part 6 Table 72 selects for
/// every RSA key length allowed by the RSA-DH policies.
///
/// p = 2^3072 - 2^3008 + {[2^2942 * e] + 2625351} * 2^64 - 1
pub(crate) const FFDHE3072: FfdheGroup = FfdheGroup {
    prime: Odd::<U3072>::from_be_hex(concat!(
        "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695",
        "A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617A",
        "D3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935",
        "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797A",
        "BC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4",
        "AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61",
        "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005",
        "C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035B",
        "BC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C",
        "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF",
        "5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E",
        "0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B66C62E37FFFFFFFFFFFFFFFF",
    )),
    private_key_bits: 275,
};

/// Generator of the ffdhe groups.
const GENERATOR: U3072 = U3072::from_u8(2);

/// A finite field Diffie-Hellman key exchange using [`FFDHE3072`].
///
/// The nonce is the public key, encoded big-endian and zero-padded to 384 bytes. Keys are
/// derived from the shared secret, encoded the same way, with HKDF.
pub(crate) struct RsaDiffieHellman<T: RsaDhSecurityPolicy> {
    _marker: PhantomData<fn() -> T>,
    private_key: U3072,
    local_nonce: Vec<u8>,
    role: SecureChannelRole,
}

impl<T: RsaDhSecurityPolicy> Drop for RsaDiffieHellman<T> {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

impl<T: RsaDhSecurityPolicy> RsaDiffieHellman<T> {
    pub(crate) fn new(role: SecureChannelRole) -> Self {
        Self::with_private_key(role, Self::generate_private_key())
    }

    fn with_private_key(role: SecureChannelRole, private_key: U3072) -> Self {
        let local_nonce = Self::modpow(&GENERATOR, &private_key)
            .to_be_bytes()
            .to_vec();
        Self {
            _marker: PhantomData,
            private_key,
            local_nonce,
            role,
        }
    }

    /// A random private exponent of [`FfdheGroup::private_key_bits`] bits, at least 2.
    fn generate_private_key() -> U3072 {
        let bits = FFDHE3072.private_key_bits;
        let mut bytes = Zeroizing::new([0u8; U3072::BYTES]);
        let start = U3072::BYTES - bits.div_ceil(8) as usize;
        loop {
            random::bytes(&mut bytes[start..]);
            // Clear the bits above the exponent size in the first random byte.
            bytes[start] &= 0xff >> (8 * (U3072::BYTES - start) - bits as usize);
            let key = U3072::from_be_slice(&bytes[..]);
            if key > U3072::ONE {
                return key;
            }
        }
    }

    /// `base ^ exponent mod p`, in time independent of the exponent's value.
    fn modpow(base: &U3072, exponent: &U3072) -> U3072 {
        let params = FixedMontyParams::new_vartime(FFDHE3072.prime);
        FixedMontyForm::new(base, &params)
            .pow_bounded_exp(exponent, FFDHE3072.private_key_bits)
            .retrieve()
    }

    /// Decode and validate the other side's public key: it must be exactly the size of the
    /// prime, and 1 < y < p - 1, see RFC 7919 5.1. Anything else would let the other side
    /// force a predictable shared secret.
    fn decode_remote_key(remote_nonce: &[u8]) -> Result<U3072, Error> {
        if remote_nonce.len() != U3072::BYTES {
            return Err(Error::new(
                StatusCode::BadNonceInvalid,
                format!(
                    "Diffie-Hellman public key is {} bytes, expected {}",
                    remote_nonce.len(),
                    U3072::BYTES
                ),
            ));
        }
        let key = U3072::from_be_slice(remote_nonce);
        let p_minus_one = FFDHE3072.prime.get().wrapping_sub(&U3072::ONE);
        if key <= U3072::ONE || key >= p_minus_one {
            return Err(Error::new(
                StatusCode::BadNonceInvalid,
                "Diffie-Hellman public key is out of range",
            ));
        }
        Ok(key)
    }
}

impl<T: RsaDhSecurityPolicy + 'static> KeyExchange for RsaDiffieHellman<T> {
    fn get_local_nonce(&self) -> Vec<u8> {
        self.local_nonce.clone()
    }

    /// For testing. A Diffie-Hellman nonce is a public key, which cannot be turned back into
    /// the private key, so this takes the private key instead, as big-endian bytes, and
    /// computes the nonce from it.
    fn set_local_nonce(&mut self, private_key: &[u8]) {
        let mut bytes = Zeroizing::new([0u8; U3072::BYTES]);
        bytes[U3072::BYTES - private_key.len()..].copy_from_slice(private_key);
        *self = Self::with_private_key(self.role, U3072::from_be_slice(&bytes[..]));
    }

    fn derive_keypair(
        &self,
        remote_nonce: &[u8],
        chain: &mut ChainedSecret,
    ) -> Result<SymmetricKeyPair, Error> {
        let remote_key = Self::decode_remote_key(remote_nonce)?;
        let mut shared_secret = Self::modpow(&remote_key, &self.private_key);
        // Impossible for a valid public key in the prime order subgroup, but cheap to check.
        if shared_secret == U3072::ONE {
            return Err(Error::new(
                StatusCode::BadNonceInvalid,
                "Diffie-Hellman shared secret is invalid",
            ));
        }
        let secret_bytes = Zeroizing::new(shared_secret.to_be_bytes().to_vec());
        shared_secret.zeroize();
        let secret_bytes = chain.chain(secret_bytes)?;

        let hkdf_error = |_| Error::new(StatusCode::BadInternalError, "HKDF expansion failed");
        let key_pair = derive_hkdf_keypair(
            self.role,
            &self.local_nonce,
            remote_nonce,
            DerivedKeyLengths {
                signing_key: 0,
                encryption_key: T::Aead::KEY_LENGTH,
                initialization_vector: T::Aead::IV_LENGTH,
            },
            |salt, data| {
                Hkdf::<T::KeyDerivationHash>::new(Some(salt), &secret_bytes[..])
                    .expand(salt, data)
                    .map_err(hkdf_error)
            },
        )?;
        chain.set(secret_bytes);
        Ok(key_pair)
    }
}

#[cfg(test)]
mod tests {
    use crypto_bigint::{
        modular::{FixedMontyForm, FixedMontyParams},
        U3072,
    };

    use super::{RsaDiffieHellman, FFDHE3072, GENERATOR};
    use crate::{
        policy::rsadh::RsaDhAesGcm, ChainedSecret, KeyExchange, SecureChannelRole, SymmetricKeys,
    };

    type Exchange = RsaDiffieHellman<RsaDhAesGcm>;

    fn from_hex(hex: &str) -> Vec<u8> {
        let hex = if hex.len() % 2 == 1 {
            format!("0{hex}")
        } else {
            hex.to_owned()
        };
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn assert_same_keys(a: &SymmetricKeys, b: &SymmetricKeys) {
        assert_eq!(a.signing_key, b.signing_key);
        assert_eq!(a.encryption_key.value(), b.encryption_key.value());
        assert_eq!(a.initialization_vector, b.initialization_vector);
    }

    #[test]
    fn ffdhe3072_generator_is_in_the_prime_order_subgroup() {
        // p is a safe prime, p = 2q + 1, and 2 generates the subgroup of order q, so
        // 2^q = 1 mod p. This fails for almost any mistake in the prime.
        let p = FFDHE3072.prime.get();
        let q = p.shr_vartime(1);
        let params = FixedMontyParams::new_vartime(FFDHE3072.prime);
        let result = FixedMontyForm::new(&GENERATOR, &params).pow(&q).retrieve();
        assert_eq!(result, U3072::ONE);
        // RFC 7919 primes have their top and bottom 64 bits set.
        let bytes = p.to_be_bytes();
        assert!(bytes[..8].iter().chain(&bytes[376..]).all(|b| *b == 0xff));
    }

    #[test]
    fn both_sides_derive_matching_keys() {
        let client = Exchange::new(SecureChannelRole::Client);
        let server = Exchange::new(SecureChannelRole::Server);
        assert_eq!(client.get_local_nonce().len(), 384);
        assert_ne!(client.get_local_nonce(), server.get_local_nonce());

        let client_keys = client
            .derive_keypair(&server.get_local_nonce(), &mut ChainedSecret::default())
            .unwrap();
        let server_keys = server
            .derive_keypair(&client.get_local_nonce(), &mut ChainedSecret::default())
            .unwrap();
        assert_same_keys(&client_keys.local, &server_keys.remote);
        assert_same_keys(&client_keys.remote, &server_keys.local);
        assert_ne!(
            client_keys.local.encryption_key.value(),
            client_keys.remote.encryption_key.value()
        );

        // AEAD policies derive no signing key, a 16 byte key and a 12 byte IV.
        assert!(client_keys.local.signing_key.is_empty());
        assert_eq!(client_keys.local.encryption_key.value().len(), 16);
        assert_eq!(client_keys.local.initialization_vector.len(), 12);
    }

    #[test]
    fn private_keys_are_275_bits() {
        for _ in 0..32 {
            let key = Exchange::generate_private_key();
            assert!(key.bit_width_vartime() <= 275);
            assert!(key > U3072::ONE);
        }
    }

    #[test]
    fn rejects_invalid_public_keys() {
        let exchange = Exchange::new(SecureChannelRole::Client);
        let p = FFDHE3072.prime.get().to_be_bytes().to_vec();
        let p_minus_one = FFDHE3072
            .prime
            .get()
            .wrapping_sub(&U3072::ONE)
            .to_be_bytes()
            .to_vec();
        let mut one = vec![0u8; 384];
        one[383] = 1;
        for (name, nonce) in [
            ("too short", vec![1u8; 383]),
            ("too long", vec![1u8; 385]),
            ("zero", vec![0u8; 384]),
            ("one", one),
            ("p - 1", p_minus_one),
            ("p", p),
            ("above p", vec![0xffu8; 384]),
        ] {
            let error = exchange
                .derive_keypair(&nonce, &mut ChainedSecret::default())
                .err();
            assert_eq!(
                error.map(|e| e.status()),
                Some(opcua_types::StatusCode::BadNonceInvalid),
                "{name}"
            );
        }
    }

    /// Checked against an independent implementation of the derivation: RFC 7919 ffdhe3072,
    /// the shared secret as 384 big-endian bytes, then HKDF-SHA256 with the salt
    /// `length || "opcua-client" or "opcua-server" || own nonce || other nonce` as both
    /// salt and info.
    #[test]
    fn derives_known_keys() {
        let x_client =
            from_hex("40000000000000000000000000000000000000123456789abcdef0123456789abcdef");
        let x_server =
            from_hex("4000000000000000000000000000000000000fedcba9876543210fedcba9876543210");
        let mut client = Exchange::new(SecureChannelRole::Client);
        client.set_local_nonce(&x_client);
        let mut server = Exchange::new(SecureChannelRole::Server);
        server.set_local_nonce(&x_server);

        assert_eq!(
            client.get_local_nonce()[..16],
            from_hex("98f40e049c6a0e9fb361407a7b824049")[..]
        );
        assert_eq!(
            server.get_local_nonce()[..16],
            from_hex("52cd1df6bf8bab26404dc7ac270982db")[..]
        );

        let keys = client
            .derive_keypair(&server.get_local_nonce(), &mut ChainedSecret::default())
            .unwrap();
        assert_eq!(
            keys.local.encryption_key.value(),
            &from_hex("05ca11e2471a48c9931bf1edabdec156")[..]
        );
        assert_eq!(
            keys.local.initialization_vector,
            from_hex("28caf69346d11c6b5e5fc1da")
        );
        assert_eq!(
            keys.remote.encryption_key.value(),
            &from_hex("32a941d426ecf3316d914b667bc487cf")[..]
        );
        assert_eq!(
            keys.remote.initialization_vector,
            from_hex("ee4bab6bbd72ed3d6ab1845a")
        );
    }

    fn exchange(role: SecureChannelRole, private_key: &str) -> Exchange {
        let mut exchange = Exchange::new(role);
        exchange.set_local_nonce(&from_hex(private_key));
        exchange
    }

    fn assert_client_keys(keys: &SymmetricKeys, key: &str, iv: &str) {
        assert_eq!(keys.encryption_key.value(), &from_hex(key)[..]);
        assert_eq!(keys.initialization_vector, from_hex(iv));
    }

    /// Part 6, 6.8.1: on renewal, the IKM the current keys were derived from is XORed into
    /// the new shared secret, and the result is the IKM of the new keys. Checked against an
    /// independent implementation, as above.
    #[test]
    fn renewals_chain_the_previous_secret() {
        const CLIENT_1: &str =
            "40000000000000000000000000000000000000123456789abcdef0123456789abcdef";
        const SERVER_1: &str =
            "4000000000000000000000000000000000000fedcba9876543210fedcba9876543210";
        const CLIENT_2: &str =
            "400000000000000000000000000000000000111111111111111122222222222222222";
        const SERVER_2: &str =
            "400000000000000000000000000000000000333333333333333344444444444444444";

        let mut client_chain = ChainedSecret::default();
        let mut server_chain = ChainedSecret::default();
        let mut run = |client: &str, server: &str| {
            let client = exchange(SecureChannelRole::Client, client);
            let server = exchange(SecureChannelRole::Server, server);
            let client_keys = client
                .derive_keypair(&server.get_local_nonce(), &mut client_chain)
                .unwrap();
            let server_keys = server
                .derive_keypair(&client.get_local_nonce(), &mut server_chain)
                .unwrap();
            assert_same_keys(&client_keys.local, &server_keys.remote);
            assert_same_keys(&client_keys.remote, &server_keys.local);
            client_keys.local
        };

        // The first exchange has nothing to chain.
        let keys = run(CLIENT_1, SERVER_1);
        assert_client_keys(
            &keys,
            "05ca11e2471a48c9931bf1edabdec156",
            "28caf69346d11c6b5e5fc1da",
        );
        let keys = run(CLIENT_2, SERVER_2);
        assert_client_keys(
            &keys,
            "19f892b48777914e8d9f1873fab9aa74",
            "ae4c0fd2faeb4b2fcdc51e6d",
        );
        // The chained secret carries every earlier exchange.
        let keys = run(CLIENT_2, SERVER_1);
        assert_client_keys(
            &keys,
            "3513a9186cab5aa287309b156b9d1ce6",
            "4c19ba03a5b8ccd15625d846",
        );
    }

    /// A failed exchange leaves the chained secret as it was.
    #[test]
    fn a_failed_exchange_does_not_change_the_chain() {
        let mut chain = ChainedSecret::default();
        let client = Exchange::new(SecureChannelRole::Client);
        let server = Exchange::new(SecureChannelRole::Server);
        client
            .derive_keypair(&server.get_local_nonce(), &mut chain)
            .unwrap();
        let mut after_failure = ChainedSecret::default();
        after_failure.set(chain.0.clone().unwrap());
        assert!(client
            .derive_keypair(&[0u8; 384], &mut after_failure)
            .is_err());
        assert_eq!(after_failure.0, chain.0);
    }
}
