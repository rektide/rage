//! The "tagpq" recipient type, native to age.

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

const RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age1tagpq");

// NOTE: `AGE-SECRET-KEY-TAGPQ-` is a rage-proposed Bech32 HRP for serializing
// the software `tagpq::Identity`. There is no upstream age-spec equivalent:
// Go age deliberately omits a software Identity for the tagged post-quantum
// recipient (it assumes a hardware token performs decapsulation). The HRP
// mirrors both (a) the public `age1tagpq` HRP and (b) Go age's
// `AGE-SECRET-KEY-PQ-` pattern for X-Wing; `TAGPQ` distinguishes this from a
// future X-Wing `PQ` identity. The payload is the 32-byte KEM seed (see
// `tagpq::kem::PrivateKey`'s `Serializable` impl, `OutputSize = U32`).
const SECRET_KEY_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("AGE-SECRET-KEY-TAGPQ-");

const MLKEM768P256TAG_RECIPIENT_TAG: &str = "mlkem768p256tag";
const MLKEM768P256TAG_SALT: &str = "age-encryption.org/mlkem768p256tag";

type Kem = hpke::kem::MlKem768P256;
type KemNek = <<MlKem768 as KemCore>::EncapsulationKey as KeySizeUser>::KeySize;

/// The hybrid post-quantum tagged age recipient type, designed for hardware keys where
/// decryption potentially requires user presence.
///
/// With knowledge of the recipient, it is possible to check if a stanza was addressed to
/// a specific recipient before attempting decryption. This offers less privacy than the
/// untagged recipient types.
#[derive(Clone, PartialEq)]
pub struct Recipient(<Kem as hpke::Kem>::PublicKey);

impl std::str::FromStr for Recipient {
    type Err = &'static str;

    /// Parses a recipient key from a string.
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
            MLKEM768P256TAG_SALT.as_bytes(),
            file_key.expose_secret(),
            &mut UnwrapErr(SysRng),
        );

        let kem_nek = KemNek::to_usize();
        let ikm = enc
            .to_bytes()
            .into_iter()
            .chain(super::static_tag(&self.0.to_bytes()[kem_nek..]))
            .collect::<Vec<u8>>();
        let tag = super::stanza_tag(&ikm, MLKEM768P256TAG_SALT);

        let encoded_tag = BASE64_STANDARD_NO_PAD.encode(tag);
        let encoded_enc = BASE64_STANDARD_NO_PAD.encode(enc.to_bytes());

        Ok((
            vec![Stanza {
                tag: MLKEM768P256TAG_RECIPIENT_TAG.to_owned(),
                args: vec![encoded_tag, encoded_enc],
                body: ct,
            }],
            super::label_pq_only(),
        ))
    }
}

// ----------------------------------------------------------------------------
// Identity (decrypt side)
// ----------------------------------------------------------------------------

/// The hybrid post-quantum tagged age identity type, which can decrypt files
/// encrypted to the corresponding [`Recipient`].
///
/// Like [`Recipient`], this identity type uses stanzas that carry a recipient
/// tag in their args. This enables a cheap pre-decap reject: when
/// [`crate::Identity::unwrap_stanza`] is offered a stanza addressed to a
/// different recipient, it returns `None` after a single HKDF, without paying
/// for the ML-KEM + P-256 decapsulation.
///
/// This is a software identity — an extension to the upstream `age` design,
/// which assumes a hardware token performs decryption for the tagged
/// recipients. It exists to support server-side / relay decryption use cases
/// where many identities trial-decrypt many stanzas.
///
/// # Secret-key encoding
///
/// Identities serialize to the rage-proposed Bech32 HRP `AGE-SECRET-KEY-TAGPQ-`
/// (see [`Identity::to_string`] and [`FromStr`]). There is no
/// upstream age-spec equivalent: Go age deliberately omits a software Identity
/// for the tagged post-quantum recipient.
///
/// [`FromStr`]: std::str::FromStr
#[derive(Clone)]
pub struct Identity {
    sk: <Kem as hpke::Kem>::PrivateKey,
    /// Cached derived recipient, used for the cheap tag pre-check in
    /// [`crate::Identity::unwrap_stanza`] and for [`Identity::to_public`].
    recipient: Recipient,
}

impl std::str::FromStr for Identity {
    type Err = &'static str;

    /// Parses a `tagpq` identity from its `AGE-SECRET-KEY-TAGPQ-1...` Bech32
    /// encoding. Mirrors `x25519::Identity::from_str`.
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

                // Clear intermediates
                buf.zeroize();

                identity
            },
        )
    }
}

impl Identity {
    /// Generates a new random `tagpq` identity.
    ///
    /// Mirrors `x25519::Identity::generate`.
    pub fn generate() -> Self {
        let (sk, pk) = <Kem as hpke::Kem>::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
        Self {
            sk,
            recipient: Recipient(pk),
        }
    }

    /// Serializes this identity as an `AGE-SECRET-KEY-TAGPQ-1...` string.
    ///
    /// Mirrors `x25519::Identity::to_string`. Returns a [`SecretString`] so
    /// the caller is encouraged to handle the secret material carefully.
    pub fn to_string(&self) -> SecretString {
        let mut sk_bytes = self.sk.to_bytes();
        let mut encoded = bech32_encode(SECRET_KEY_PREFIX, &sk_bytes);
        let ret = SecretString::from(encoded.to_uppercase());

        // Clear intermediates
        sk_bytes.zeroize();
        encoded.zeroize();

        ret
    }

    /// Constructs an identity from its 32-byte seed.
    ///
    /// The seed is expanded by the KEM's `derive_keypair` into the ML-KEM
    /// decapsulation key and P-256 secret key (see the `MlKem768P256` KEM in
    /// the `hpke` crate).
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(seed)
            .expect("seed length is enforced by the array type");
        let recipient = Recipient(<Kem as hpke::Kem>::sk_to_pk(&sk));
        Self { sk, recipient }
    }

    /// Returns the recipient corresponding to this identity.
    ///
    /// Mirrors `age::x25519::Identity::to_public` and Go age's
    /// `(*Identity).Recipient()`.
    pub fn to_public(&self) -> Recipient {
        self.recipient.clone()
    }
}

impl crate::Identity for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != MLKEM768P256TAG_RECIPIENT_TAG {
            return None;
        }

        // Enforce valid stanza format. As with `x25519::Identity`, a
        // malformed stanza for *this* recipient type is reported as an error
        // (the header is broken), while a structurally valid stanza addressed
        // to a *different* recipient is a silent miss (`None`).
        let (encoded_tag, encoded_enc) = match &stanza.args[..] {
            [tag, enc] => (tag, enc),
            _ => return Some(Err(DecryptError::InvalidHeader)),
        };

        // Base64-decode the 4-byte tag into a fixed buffer.
        let mut tag_buf = [0u8; 4];
        if BASE64_STANDARD_NO_PAD.decode_slice(encoded_tag, &mut tag_buf) != Ok(4) {
            return Some(Err(DecryptError::InvalidHeader));
        }

        // Base64-decode and parse the encapped key.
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
        // constant time. The P-256 half of the recipient public key is the
        // bytes after the ML-KEM encapsulation key prefix. This is the whole
        // point of the tagged format — a non-matching identity is rejected
        // here, *before* the expensive ML-KEM + P-256 decapsulation, and
        // reports `None` (not an error).
        let kem_nek = KemNek::to_usize();
        let ikm = enc
            .to_bytes()
            .into_iter()
            .chain(super::static_tag(
                &self.recipient.0.to_bytes()[kem_nek..],
            ))
            .collect::<Vec<u8>>();
        let expected_tag = super::stanza_tag(&ikm, MLKEM768P256TAG_SALT);

        if !bool::from(tag_buf.ct_eq(&expected_tag)) {
            return None;
        }

        // Tag matched — this stanza is for us. Decap and HPKE-open the file
        // key. An HPKE failure here means the stanza was corrupted after the
        // tag matched (cryptographically negligible for legitimate stanzas),
        // so we surface it as a decryption error rather than a silent miss.
        let pt = match hpke_open::<Kem>(
            &enc,
            &self.sk,
            MLKEM768P256TAG_SALT.as_bytes(),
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
    use age_core::{format::FileKey, secrecy::ExposeSecret};
    use rand::{rand_core::UnwrapErr, rngs::SysRng, Rng};

    use super::{Identity, Recipient};
    use crate::{DecryptError, Identity as _, Recipient as _};

    pub(crate) const TEST_RECIPIENT: &str = "age1tagpq1m3e4wvp6hzcrn9exhy0ae3xfx2sjymp594k3tg7j4dpmj922we65vtnmrt2pyallax8669zqkr2pmfchptr4n38kug2xmcmp3adk2lnjqu00x5kxz5pvhmrltvfh9wuq973pcx35cnq8syn9qd3tzpehgztl4xpzr3tpd67g8af9trnjpc05gh7wu536aq4qt2y8zhsm4tvrfpsfl36qs5fpzysnk3sp9w77qzeg49357xex40v4s2lvt620swyys7u8yxdcnu4rkkwxdmt55gsuc3h5c5swahnegjgqwc60hn085ec3sjztwm45l44y3j2at9t6v9zra4ek3kek6waecqm98yaxl37w0d2zra626nz63jdm5sg59w7lyptw83zm6fntd8d0x03a9z6h9prfgpygzar6zrxjcrt4cdctk2mhf95s4a6v4zklfd49xhpsaeujm57thx2x3e3hwzc86ftfhmq5mkxxz3d6r8ws24xj4qfn73eyezg2wy094e3why592pghz27ruq3vkyegrv80eftnw9wqzwgvnwyseaus0yt84fylzrpzp6x2fguxuqjmgudr8xd33qm30evdpxd3jvjg8qh4q60kyq80jgff369k7nrepdc38grd2dava520excqp0ey0x39khx8ry03yffcatgv84fsx5j49djpapedsy693zute5xv5g2ewzrlj5se7akvkc4g4vmzhputpq8eyj9wz5dz6qtn7g3cfpd95nahw4ytspan0feyye04dcylv24ege7zkaj004gjwcxqxfqu2quawa83sx452jqjn8t48czp0xspwgnmvjyhttzzy6nhq8xzkdwnvsfefkwva6asrqc93zjn4rly5gnlv93xy3uzmr39szvjnf63426qzyeyvguc4vdcquwgsxgq236afcpqz866ny4tn7ckc0umefj242rt5vtvwqzzrvfev2mpvqcufp9pqvefyv4ftyuhgausfzuaadsczeykmft5wv3frzgrcp9ztr93h478ke4t86spp2uhyjkj73mp9g92ddk2fpv7v3njzsqgwhq3789sqrgkskehn0zjscckhwftyq4vet7vrlx2hs5kd9cwnq6t0djffhh3zquh4j3p0yaj9z2rc9wykg0usqw7983rrgur9jg8rnnqypwcz2lyclnnc705fc5g3an93ps60q6mxqp85u0ewtxdjlqcks84yduft0a0g6e7naew3v9u2d08knarvajn8q3gq9pgxde3s7nx94lus48wwvw2xjm7k82tvylec2393jdsuvch2xpe77w8hpv9nvsxfsrs270njpmfvpmgyk2cffl9tjp3qqcc4dfkf5rme2dg0x7ew8g39www5smm705q5da4eqvnqwrkavtq6xje9ss38hnkglz4eddz8f5qruvqmq2ff9l22gwkv8h432rdkysy0grkul8e2fedvkyyapfxt760udcgu92m54wl9yavmj4ga3ph9r5n99cjrq6wj5v33x33fe5vkjvfwnnt40wuv2hyexc9f4ylyqv9ldqq9epd4yuv8vrsfx2qy2kqz08kqhnzspy6s0x8fa5c2xkg5y2q0rvz4vnk7rp0acg6eksc3t7cxnn8y7glkjsqja3p56uz6vvhcw55d3ysad0hvsqxpjnc7svenf2gc5xn5kyr0et2vvyruxlnpqcdpqh9pzplumy5yzjxftyzh9ujfw0jq7ee60zx2x23p0jzyh9dvmly8p9h9ysptlqu7kwnejd65dnr75a0np2fvke8xen38r57w6z3wz3mycjmmn267wwxndfh9jdps7uxtct2wwfgamkpa5ap8s96lhfjztpwcm6fguhphu38yunu2v4vz3syzrvgwtqpemkewzp766nyu6texxvjlaemnhyyqutkcy6a42vqfsz49rw5wr4gt70r4vdaasehqjg46fnyts4sthrxadfllha3avu49wsj2c4jx";
    #[test]
    fn recipient_encoding() {
        let recipient: Recipient = TEST_RECIPIENT.parse().unwrap();
        assert_eq!(recipient.to_string(), TEST_RECIPIENT);
    }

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

        // The stanza is for A; B must reject it cheaply (None, *not* an
        // error). Returning None rather than Err is the contract that lets
        // callers trial-decrypt many stanzas with many identities without
        // paying for decap on every non-matching one.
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

        // Wrong arg count (zero args).
        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768P256TAG_RECIPIENT_TAG.to_owned(),
            args: vec![],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(DecryptError::InvalidHeader))
        ));

        // Wrong arg count (one arg).
        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768P256TAG_RECIPIENT_TAG.to_owned(),
            args: vec!["AAAA".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(DecryptError::InvalidHeader))
        ));

        // Three args.
        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768P256TAG_RECIPIENT_TAG.to_owned(),
            args: vec!["AAAA".to_owned(), "AAAA".to_owned(), "AAAA".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(DecryptError::InvalidHeader))
        ));

        // Two args but the tag is not valid base64.
        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768P256TAG_RECIPIENT_TAG.to_owned(),
            args: vec!["not base64!".to_owned(), "AAAA".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(DecryptError::InvalidHeader))
        ));

        // Two args but the tag decodes to the wrong length (3 bytes, not 4).
        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768P256TAG_RECIPIENT_TAG.to_owned(),
            args: vec!["AAA".to_owned(), "AAAA".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(DecryptError::InvalidHeader))
        ));

        // Two args but the encapped key is not valid base64.
        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768P256TAG_RECIPIENT_TAG.to_owned(),
            args: vec!["AAAA".to_owned(), "not base64!".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(DecryptError::InvalidHeader))
        ));

        // Two args, both valid base64, but the encapped key is the wrong
        // length (EncappedKey::from_bytes rejects it).
        let stanza = age_core::format::Stanza {
            tag: super::MLKEM768P256TAG_RECIPIENT_TAG.to_owned(),
            args: vec!["AAAA".to_owned(), "AAAA".to_owned()],
            body: vec![],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(DecryptError::InvalidHeader))
        ));
    }

    #[test]
    fn identity_to_public() {
        let identity = random_identity();
        let recipient = identity.to_public();

        // The derived recipient's bech32 encoding round-trips.
        let recipient_str = recipient.to_string();
        let reparsed: Recipient = recipient_str.parse().unwrap();
        assert_eq!(reparsed, recipient);

        // Stanzas wrapped by the derived recipient are unwrappable by the
        // original identity.
        let file_key = FileKey::new(Box::new([42; 16]));
        let (stanzas, _) = recipient.wrap_file_key(&file_key).unwrap();
        let recovered = identity
            .unwrap_stanza(&stanzas[0])
            .expect("stanza was wrapped to this identity")
            .expect("decryption should succeed");
        assert_eq!(recovered.expose_secret(), file_key.expose_secret());
    }

    #[test]
    fn tagpq_identity_encoding_roundtrip() {
        let identity = Identity::generate();
        let recipient = identity.to_public();

        let serialized = identity.to_string();
        let parsed: Identity = serialized.expose_secret().parse().unwrap();

        // Identity is not PartialEq (mirrors x25519::Identity); compare via
        // the derived recipient, which is.
        assert_eq!(parsed.to_public(), recipient);

        // The round-tripped identity must actually decrypt: wrap a file key
        // to the original recipient and unwrap with the parsed identity.
        let file_key = FileKey::new(Box::new([7; 16]));
        let (stanzas, _) = recipient.wrap_file_key(&file_key).unwrap();
        let recovered = parsed
            .unwrap_stanza(&stanzas[0])
            .expect("stanza was wrapped to this recipient")
            .expect("decryption should succeed");
        assert_eq!(recovered.expose_secret(), file_key.expose_secret());
    }

    #[test]
    fn tagpq_identity_secret_key_prefix() {
        // The rage-proposed secret-key encoding must use the documented HRP.
        let identity = Identity::generate();
        let serialized = identity.to_string();
        let s = serialized.expose_secret();
        assert!(
            s.starts_with("AGE-SECRET-KEY-TAGPQ-1"),
            "expected rage-proposed TAGPQ HRP, got: {s}",
        );
    }
}
