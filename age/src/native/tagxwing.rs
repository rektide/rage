//! The "tagxwing" recipient type — a rage-proposed tagged variant of X-Wing
//! (ML-KEM-768 + X25519), native to age.
//!
//! This mirrors [`crate::tagpq`] but uses the X-Wing KEM (X25519 classical
//! half) instead of the ML-KEM+P-256 KEM. The tag mechanism is identical: a
//! 4-byte HKDF tag derived from the encapped key and the X25519 public key
//! half of the recipient.

use std::collections::HashSet;
use std::fmt;

use age_core::{
    format::{FileKey, Stanza},
    primitives::{bech32_decode, bech32_encode, bech32_encode_to_fmt, hpke_open, hpke_seal},
    secrecy::{zeroize::Zeroize, ExposeSecret, SecretString},
};
use base64::{prelude::BASE64_STANDARD_NO_PAD, Engine};
use cipher::{KeySizeUser, typenum::Unsigned};
use hpke::{Deserializable, Serializable};
use ml_kem::{Kem as KemCore, MlKem768};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use subtle::ConstantTimeEq;

use crate::{DecryptError, EncryptError};

const RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age1tagxwing");

// NOTE: `AGE-SECRET-KEY-TAGXWING-` is a rage-proposed Bech32 HRP for
// serializing the software tagged X-Wing `Identity`. There is no upstream
// age-spec equivalent. The payload is the 32-byte KEM seed.
const SECRET_KEY_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("AGE-SECRET-KEY-TAGXWING-");

const MLKEM768X25519TAG_RECIPIENT_TAG: &str = "mlkem768x25519tag";
const MLKEM768X25519TAG_SALT: &str = "age-encryption.org/mlkem768x25519tag";

type Kem = hpke::kem::XWing;
type KemNek = <<MlKem768 as KemCore>::EncapsulationKey as KeySizeUser>::KeySize;

/// The tagged X-Wing hybrid post-quantum age recipient type.
///
/// This is a rage-proposed variant of the anonymous [`crate::pq::Recipient`]
/// (X-Wing) that adds a 4-byte recipient tag to each stanza, enabling a cheap
/// pre-decap reject. With knowledge of the recipient, it is possible to check
/// if a stanza was addressed to a specific recipient before attempting
/// decryption. This offers less privacy than [`crate::pq::Recipient`] but
/// enables efficient trial-decrypt across many identities.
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
            MLKEM768X25519TAG_SALT.as_bytes(),
            file_key.expose_secret(),
            &mut UnwrapErr(SysRng),
        );

        let kem_nek = KemNek::to_usize();
        let ikm = enc
            .to_bytes()
            .into_iter()
            .chain(super::static_tag(&self.0.to_bytes()[kem_nek..]))
            .collect::<Vec<u8>>();
        let tag = super::stanza_tag(&ikm, MLKEM768X25519TAG_SALT);

        let encoded_tag = BASE64_STANDARD_NO_PAD.encode(tag);
        let encoded_enc = BASE64_STANDARD_NO_PAD.encode(enc.to_bytes());

        Ok((
            vec![Stanza {
                tag: MLKEM768X25519TAG_RECIPIENT_TAG.to_owned(),
                args: vec![encoded_tag, encoded_enc],
                body: ct,
            }],
            super::label_pq_only(),
        ))
    }
}

/// The tagged X-Wing hybrid post-quantum age identity type, which can decrypt
/// files encrypted to the corresponding [`Recipient`].
///
/// Like [`Recipient`], this identity type uses stanzas that carry a recipient
/// tag in their args. This enables a cheap pre-decap reject: when
/// [`crate::Identity::unwrap_stanza`] is offered a stanza addressed to a
/// different recipient, it returns `None` after a single HKDF, without paying
/// for the ML-KEM + X25519 decapsulation.
///
/// # Secret-key encoding
///
/// Identities serialize to the rage-proposed Bech32 HRP
/// `AGE-SECRET-KEY-TAGXWING-` (see [`Identity::to_string`] and [`FromStr`]).
///
/// [`FromStr`]: std::str::FromStr
#[derive(Clone)]
pub struct Identity {
    sk: <Kem as hpke::Kem>::PrivateKey,
    recipient: Recipient,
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
    /// Generates a new random tagged X-Wing identity.
    pub fn generate() -> Self {
        let (sk, pk) = <Kem as hpke::Kem>::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
        Self {
            sk,
            recipient: Recipient(pk),
        }
    }

    /// Serializes this identity as an `AGE-SECRET-KEY-TAGXWING-1...` string.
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
        let recipient = Recipient(<Kem as hpke::Kem>::sk_to_pk(&sk));
        Self { sk, recipient }
    }

    /// Returns the recipient corresponding to this identity.
    pub fn to_public(&self) -> Recipient {
        self.recipient.clone()
    }
}

impl crate::Identity for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != MLKEM768X25519TAG_RECIPIENT_TAG {
            return None;
        }

        let (encoded_tag, encoded_enc) = match &stanza.args[..] {
            [tag, enc] => (tag, enc),
            _ => return Some(Err(DecryptError::InvalidHeader)),
        };

        let mut tag_buf = [0u8; 4];
        if BASE64_STANDARD_NO_PAD.decode_slice(encoded_tag, &mut tag_buf) != Ok(4) {
            return Some(Err(DecryptError::InvalidHeader));
        }

        let decoded_enc = match BASE64_STANDARD_NO_PAD.decode(encoded_enc) {
            Ok(bytes) => bytes,
            Err(_) => return Some(Err(DecryptError::InvalidHeader)),
        };
        let enc = match <Kem as hpke::Kem>::EncappedKey::from_bytes(&decoded_enc) {
            Ok(enc) => enc,
            Err(_) => return Some(Err(DecryptError::InvalidHeader)),
        };

        // Cheap tag check: compute the expected tag from
        // `enc.to_bytes() || static_tag(pk_bytes[kem_nek..])` and compare in
        // constant time. The X25519 half of the recipient public key is the
        // bytes after the ML-KEM encapsulation key prefix.
        let kem_nek = KemNek::to_usize();
        let ikm = enc
            .to_bytes()
            .into_iter()
            .chain(super::static_tag(
                &self.recipient.0.to_bytes()[kem_nek..],
            ))
            .collect::<Vec<u8>>();
        let expected_tag = super::stanza_tag(&ikm, MLKEM768X25519TAG_SALT);

        if !bool::from(tag_buf.ct_eq(&expected_tag)) {
            return None;
        }

        let pt = match hpke_open::<Kem>(
            &enc,
            &self.sk,
            MLKEM768X25519TAG_SALT.as_bytes(),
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
    fn identity_tag_mismatch_returns_none() {
        let id_a = random_identity();
        let id_b = random_identity();
        let recipient_a = id_a.to_public();

        let file_key = FileKey::new(Box::new([7; 16]));
        let (stanzas, _) = recipient_a.wrap_file_key(&file_key).unwrap();

        let result = id_b.unwrap_stanza(&stanzas[0]);
        assert!(result.is_none(), "expected None for non-matching identity");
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

        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768X25519TAG_RECIPIENT_TAG.to_owned(),
            args: vec![],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(crate::DecryptError::InvalidHeader))
        ));

        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768X25519TAG_RECIPIENT_TAG.to_owned(),
            args: vec!["AAAA".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(crate::DecryptError::InvalidHeader))
        ));

        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768X25519TAG_RECIPIENT_TAG.to_owned(),
            args: vec!["AAAA".to_owned(), "AAAA".to_owned(), "AAAA".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(crate::DecryptError::InvalidHeader))
        ));

        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768X25519TAG_RECIPIENT_TAG.to_owned(),
            args: vec!["not base64!".to_owned(), "AAAA".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(crate::DecryptError::InvalidHeader))
        ));

        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768X25519TAG_RECIPIENT_TAG.to_owned(),
            args: vec!["AAA".to_owned(), "AAAA".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(crate::DecryptError::InvalidHeader))
        ));

        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768X25519TAG_RECIPIENT_TAG.to_owned(),
            args: vec!["AAAA".to_owned(), "not base64!".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(crate::DecryptError::InvalidHeader))
        ));

        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768X25519TAG_RECIPIENT_TAG.to_owned(),
            args: vec!["AAAA".to_owned(), "AAAA".to_owned()],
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
            s.starts_with("AGE-SECRET-KEY-TAGXWING-1"),
            "expected rage-proposed TAGXWING HRP, got: {s}",
        );
    }
}
