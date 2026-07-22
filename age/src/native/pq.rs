//! The "pq" recipient type (X-Wing / ML-KEM-768 + X25519), native to age.
//!
//! This is the *anonymous* post-quantum recipient: stanzas do not carry a
//! recipient-identifying tag, so an attacker cannot tell which recipient a
//! ciphertext is for. The cost is that a decryptor must attempt full HPKE-open
//! on every stanza to learn whether it was the intended recipient — there is
//! no cheap pre-check.

use std::collections::HashSet;
use std::fmt;

use age_core::{
    format::{FileKey, Stanza},
    primitives::{bech32_decode, bech32_encode, bech32_encode_to_fmt, hpke_open, hpke_seal},
    secrecy::{zeroize::Zeroize, ExposeSecret, SecretString},
};
use base64::{prelude::BASE64_STANDARD_NO_PAD, Engine};
use hpke::{Deserializable, Serializable};
use rand::{rand_core::UnwrapErr, rngs::SysRng};

use crate::{DecryptError, EncryptError};

const RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age1pq");

// NOTE: `AGE-SECRET-KEY-PQ-` is a rage-proposed Bech32 HRP for serializing the
// software X-Wing `Identity`. As with `AGE-SECRET-KEY-TAGPQ-`, there is no
// upstream age-spec equivalent: Go age does not define a software Identity
// serialization for its post-quantum recipients. The `-PQ-` suffix was reserved
// in the tagpq design doc to avoid collision with `AGE-SECRET-KEY-TAGPQ-`.
// The payload is the 32-byte KEM seed.
const SECRET_KEY_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("AGE-SECRET-KEY-PQ-");

const MLKEM768X25519_RECIPIENT_TAG: &str = "mlkem768x25519";
const MLKEM768X25519_SALT: &str = "age-encryption.org/mlkem768x25519";

type Kem = hpke::kem::XWing;

/// The anonymous hybrid post-quantum age recipient type (X-Wing).
///
/// A ciphertext encrypted to this recipient type does not reveal which
/// recipient it is for. This offers the same privacy property as the X25519
/// recipient, but with post-quantum security.
#[derive(Clone, PartialEq)]
pub struct Recipient(<Kem as hpke::Kem>::PublicKey);

impl std::str::FromStr for Recipient {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        bech32_decode(
            s,
            |_| "invalid Bech32 encoding",
            |hrp| {
                (hrp == RECIPIENT_PREFIX)
                    .then_some(())
                    .ok_or("incorrect HRP")
            },
            |_, bytes| {
                <Kem as hpke::Kem>::PublicKey::from_bytes(&bytes.collect::<Vec<_>>())
                    .map_err(|_| "invalid recipient")
                    .map(Self)
            },
        )
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        bech32_encode_to_fmt(f, RECIPIENT_PREFIX, &self.0.to_bytes())
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl crate::Recipient for Recipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        let (enc, ct) = hpke_seal::<Kem, _>(
            &self.0,
            MLKEM768X25519_SALT.as_bytes(),
            file_key.expose_secret(),
            &mut UnwrapErr(SysRng),
        );

        let encoded_enc = BASE64_STANDARD_NO_PAD.encode(enc.to_bytes());

        Ok((
            vec![Stanza {
                tag: MLKEM768X25519_RECIPIENT_TAG.to_owned(),
                args: vec![encoded_enc],
                body: ct,
            }],
            super::label_pq_only(),
        ))
    }
}

/// The anonymous hybrid post-quantum age identity type (X-Wing), which can
/// decrypt files encrypted to the corresponding [`Recipient`].
///
/// Unlike [`crate::tagpq::Identity`], this identity type has no cheap tag
/// pre-check: it must attempt full HPKE-open on every `mlkem768x25519` stanza
/// to determine if it was the intended recipient.
///
/// # Secret-key encoding
///
/// Identities serialize to the rage-proposed Bech32 HRP `AGE-SECRET-KEY-PQ-`
/// (see [`Identity::to_string`] and [`FromStr`]). There is no upstream
/// age-spec equivalent.
///
/// [`FromStr`]: std::str::FromStr
#[derive(Clone)]
pub struct Identity {
    sk: <Kem as hpke::Kem>::PrivateKey,
}

impl std::str::FromStr for Identity {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        bech32_decode(
            s,
            |_| "invalid Bech32 encoding",
            |hrp| {
                (hrp == SECRET_KEY_PREFIX)
                    .then_some(())
                    .ok_or("incorrect HRP")
            },
            |_, bytes| {
                let mut buf = bytes.collect::<Vec<_>>();
                let identity = TryInto::<[u8; 32]>::try_into(buf.as_slice())
                    .map_err(|_| "incorrect identity length")
                    .map(|seed| Identity::from_bytes(&seed));

                buf.zeroize();

                identity
            },
        )
    }
}

impl Identity {
    /// Generates a new random X-Wing identity.
    pub fn generate() -> Self {
        let (sk, _) = <Kem as hpke::Kem>::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
        Self { sk }
    }

    /// Serializes this identity as an `AGE-SECRET-KEY-PQ-1...` string.
    pub fn to_string(&self) -> SecretString {
        let mut sk_bytes = self.sk.to_bytes();
        let mut encoded = bech32_encode(SECRET_KEY_PREFIX, &sk_bytes);
        let ret = SecretString::from(encoded.to_uppercase());

        sk_bytes.zeroize();
        encoded.zeroize();

        ret
    }

    /// Constructs an identity from its 32-byte seed.
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(seed)
            .expect("seed length is enforced by the array type");
        Self { sk }
    }

    /// Returns the recipient corresponding to this identity.
    pub fn to_public(&self) -> Recipient {
        Recipient(<Kem as hpke::Kem>::sk_to_pk(&self.sk))
    }
}

impl crate::Identity for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != MLKEM768X25519_RECIPIENT_TAG {
            return None;
        }

        // Single arg: the base64-encoded encapped key.
        let encoded_enc = match &stanza.args[..] {
            [enc] => enc,
            _ => return Some(Err(DecryptError::InvalidHeader)),
        };

        let decoded_enc = match BASE64_STANDARD_NO_PAD.decode(encoded_enc) {
            Ok(bytes) => bytes,
            Err(_) => return Some(Err(DecryptError::InvalidHeader)),
        };
        let enc = match <Kem as hpke::Kem>::EncappedKey::from_bytes(&decoded_enc) {
            Ok(enc) => enc,
            Err(_) => return Some(Err(DecryptError::InvalidHeader)),
        };

        // No tag check — must attempt full HPKE-open to know if this stanza
        // is for us.
        let pt = match hpke_open::<Kem>(
            &enc,
            &self.sk,
            MLKEM768X25519_SALT.as_bytes(),
            &stanza.body,
        ) {
            Ok(pt) => pt,
            Err(_) => return Some(Err(DecryptError::DecryptionFailed)),
        };

        Some(Ok(FileKey::init_with_mut(|file_key| {
            file_key.copy_from_slice(&pt);
        })))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Identity, Recipient};
    use crate::{Identity as _, Recipient as _};
    use age_core::{format::FileKey, secrecy::ExposeSecret};
    use rand::{rand_core::UnwrapErr, rngs::SysRng, Rng};

    fn random_identity() -> Identity {
        let mut seed = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut seed);
        Identity::from_bytes(&seed)
    }

    #[test]
    fn identity_round_trip() {
        let identity = random_identity();
        let recipient = identity.to_public();

        let file_key = FileKey::new(Box::new([7; 16]));
        let (stanzas, labels) = recipient.wrap_file_key(&file_key).unwrap();
        assert_eq!(
            labels,
            ["postquantum".to_owned()]
                .into_iter()
                .collect::<std::collections::HashSet<_>>()
        );

        let recovered = identity
            .unwrap_stanza(&stanzas[0])
            .expect("stanza was wrapped to this identity")
            .expect("decryption should succeed");
        assert_eq!(recovered.expose_secret(), file_key.expose_secret());
    }

    #[test]
    fn identity_wrong_stanza_tag() {
        let identity = random_identity();
        let stanza = age_core::format::Stanza {
            tag: "some-other-stanza".to_owned(),
            args: vec![],
            body: vec![],
        };
        assert!(identity.unwrap_stanza(&stanza).is_none());
    }

    #[test]
    fn identity_malformed_args() {
        let identity = random_identity();

        // Wrong arg count (zero args).
        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768X25519_RECIPIENT_TAG.to_owned(),
            args: vec![],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(crate::DecryptError::InvalidHeader))
        ));

        // Two args (should be one).
        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768X25519_RECIPIENT_TAG.to_owned(),
            args: vec!["AAAA".to_owned(), "AAAA".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(crate::DecryptError::InvalidHeader))
        ));

        // Arg is not valid base64.
        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768X25519_RECIPIENT_TAG.to_owned(),
            args: vec!["not base64!".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(crate::DecryptError::InvalidHeader))
        ));

        // Valid base64 but wrong length for an encapped key.
        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768X25519_RECIPIENT_TAG.to_owned(),
            args: vec!["AAAA".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(crate::DecryptError::InvalidHeader))
        ));
    }

    #[test]
    fn identity_encoding_roundtrip() {
        let identity = Identity::generate();
        let recipient = identity.to_public();

        let serialized = identity.to_string();
        let parsed: Identity = serialized.expose_secret().parse().unwrap();

        assert_eq!(parsed.to_public(), recipient);

        let file_key = FileKey::new(Box::new([7; 16]));
        let (stanzas, _) = recipient.wrap_file_key(&file_key).unwrap();
        let recovered = parsed
            .unwrap_stanza(&stanzas[0])
            .expect("stanza was wrapped to this recipient")
            .expect("decryption should succeed");
        assert_eq!(recovered.expose_secret(), file_key.expose_secret());
    }

    #[test]
    fn identity_secret_key_prefix() {
        let identity = Identity::generate();
        let serialized = identity.to_string();
        let s = serialized.expose_secret();
        assert!(
            s.starts_with("AGE-SECRET-KEY-PQ-1"),
            "expected rage-proposed PQ HRP, got: {s}",
        );
    }
}
