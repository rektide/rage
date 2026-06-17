# Tagged Post-Quantum Software Identity for age (`mlkem768p256tag`)

**Status:** Implemented (rage uncommitted local work, June 2026). Not coordinated with upstream Go age.
**Scope:** Rust `age` library + `rage-keygen` CLI.
**Related:** rage issues [#621](https://github.com/str4d/rage/issues/621) and [#598](https://github.com/str4d/rage/issues/598); see also the [X-Wing PQ roadmap](.test-agent/pq.md) for the broader post-quantum compatibility plan.

---

## 1. Executive summary

`rage` could already encrypt a file so that it is readable by a specific holder of a tagged post-quantum recipient key (a string beginning `age1tagpq1...`). Until this work, `rage` could not decrypt those files itself: the only documented decrypt path was a hardware token. That gap mattered because the tagged post-quantum recipient is the only post-quantum recipient `rage` ships today, and a recipient type that can only encrypt-to is half a feature.

This work closes that gap by adding a **software `Identity`** for the `mlkem768p256tag` recipient. A user can now:

- Generate a tagpq keypair with `rage-keygen --tagpq`.
- Encrypt to the public recipient with the existing `rage -e -r age1tagpq1...` interface.
- Decrypt with `rage -d -i identity.txt`, using a secret key encoded with the new rage-proposed Bech32 HRP `AGE-SECRET-KEY-TAGPQ-1...`.

The implementation deliberately reuses the recipient side byte-for-byte (the wire format and the `age1tagpq1...` encoding are unchanged and remain byte-compatible with Go age). What is new is the decrypt side: a Rust `Identity` struct, a Bech32 secret-key format invented for rage (Go age deliberately omits one), and the wiring that lets `rage`'s identity-file parser dispatch a tagpq line the same way it dispatches an X25519 line.

The decrypt path also exploits the *tagged* structure of the recipient to do a **cheap 4-byte pre-check** before paying for the expensive ML-KEM + P-256 decapsulation. That matters operationally: in relay, routing, or mailbox settings, a single identity is routinely offered many stanzas not addressed to it, and a single stanza is routinely offered to many identities. Without the pre-check, every (identity, stanza) pair costs a full PQ decap; with it, the common case of "this stanza is not for me" rejects after a single HKDF. The pre-check is the reason the tagged recipient format exists, and this implementation honours it.

What this work does **not** do: it does not implement the *anonymous* X-Wing (`mlkem768x25519`) recipient that Go age ships as its main PQ recipient. That is a separate, planned effort (see the [X-Wing roadmap](.test-agent/pq.md)); this doc concerns only the tagged, ML-KEM-768 + P-256 recipient and only the software-decrypt half of it.

---

## 2. Problem introduction (background for non-specialists)

### 2.1 What age is

[age](https://age-encryption.org) is a modern file-encryption format and tool. The design goals are small surface area, no algorithm agility by default, explicit recipient identity (you encrypt to *someone*, not to a passphrase), and armor-optional binary output. The reference implementation is [Filippo Valsorda's Go `age`](https://filippo.io/age). `rage` is the Rust implementation, split into a library crate (`age`, the format and primitives) and a CLI crate (`rage`, providing `rage`, `rage-keygen`, and `rage-mount`). The canonical format specification is the [C2SP age file](https://github.com/C2SP/C2SP/blob/main/age.md).

An age file consists of a text header followed by binary payload. The header carries one or more **recipient stanzas**: each stanza is a wrapped copy of the file's symmetric key, addressed to one recipient. Any single recipient stanza is sufficient to decrypt the file. To decrypt, age tries each stanza against each available identity until one unwraps successfully.

### 2.2 Recipient types and identity types

Age is deliberately extensible at the recipient-stanza layer. The original spec defines an X25519 recipient (the classic case, anonymous, public key string begins `age1...`, secret begins `AGE-SECRET-KEY-1...`). Implementations may define additional recipient types, each with:

- A **recipient** type (public key + an encrypt routine that wraps a file key into a stanza).
- A matching **identity** type (private key + a decrypt routine that unwraps a stanza back to the file key).
- A stanza tag (the leading token inside the header that names which recipient type the stanza is for — e.g. `X25519`, `scrypt`, `ssh-ed25519`, `mlkem768p256tag`).

A recipient type is only useful when both sides exist. Encrypting to a recipient that nothing can decrypt from is a staged exercise, not a finished feature.

### 2.3 "Post-quantum" and "harvest now, decrypt later"

A "post-quantum" (PQ) cryptosystem is one whose security is believed to hold against an adversary equipped with a large general-purpose quantum computer. The relevant threat is not *today's* quantum computers — which are far too small — but the **"harvest now, decrypt later"** scenario: an adversary records today's encrypted traffic and stores it until a sufficiently large quantum computer becomes available, then retroactively decrypts it. For data with a long secrecy horizon (diplomatic, medical, infrastructure, personal), the conservative choice today is to use PQ cryptography *where the cost is bearable*, so that the harvest-now window closes immediately.

The National Institute of Standards and Technology (NIST) has standardised a set of PQ primitives, including **ML-KEM** (formerly Kyber), specified in [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf). ML-KEM is a Key Encapsulation Mechanism (KEM): roughly, a public-key primitive in which the public key can encapsulate a fresh shared secret and the private key can decapsulate it. ML-KEM-768 is the middle parameter set, chosen for the hybrid schemes described below.

### 2.4 Hybrid KEMs and why everyone uses them

A pure-PQ primitive like ML-KEM is fast and small by PQ standards but the relative-immaturity argument cuts the other way too: if a flaw is found in ML-KEM, every ciphertext encrypted purely under it is exposed. The standard answer is the **hybrid KEM**: combine a PQ primitive with a classical primitive (X25519 or P-256) such that the resulting shared secret is secure if *either* component holds. Breaking a hybrid ciphertext requires breaking both halves.

Two standardised hybrid KEMs are relevant to age:

| Hybrid KEM        | PQ half      | Classical half | Specieication |
|-------------------|--------------|----------------|---------------|
| **X-Wing**        | ML-KEM-768   | X25519         | [RFC 9779](https://www.rfc-editor.org/rfc/rfc9779) |
| **mlkem768+p256** | ML-KEM-768   | P-256          | [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) HPKE KEM (Draft `mlkem768-p256`) |

Both are used by age implementations in slightly different roles (see section 3).

### 2.5 The HPKE layer

The actual file-key wrapping inside an age recipient stanza is done with HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)): Hybrid Public Key Encryption. HPKE takes a KEM, a key-derivation function, and an AEAD, and gives you a one-shot "encrypt to this public key" primitive. age uses Base mode HPKE with HKDF-SHA256 and ChaCha20Poly1305. The KEM is what varies between recipient types — X25519 KEM for the classic recipient, X-Wing KEM for the anonymous PQ recipient, and `hpke::kem::MlKem768P256` for the tagged PQ recipient.

### 2.6 The specific gap rage had

Go age ships two post-quantum recipients:

1. **`mlkem768x25519`** (X-Wing). The "headline" PQ recipient. **Anonymous**: a ciphertext does not reveal which recipient it is for, mirroring the privacy property of the X25519 recipient.
2. **`mlkem768p256tag`**. A **tagged** variant (P-256 classical half, not X25519). Designed for **hardware-key** use cases where the device wants to know "is this stanza for me?" *before* asking the user to tap / insert / otherwise interact.

rage, prior to this work, shipped neither as a full feature: it had a **`tagpq`** module implementing `mlkem768p256tag` on the *encrypt* side (`Recipient` only), with no decryptor. So a `rage` user could not even *test* their tagpq recipient round-trip end-to-end without involving a Go-age-built binary. That is the gap closed here.

The X-Wing recipient is a separate, larger effort and is **out of scope** for this doc (see the [X-Wing roadmap](.test-agent/pq.md)).

---

## 3. Solution walk-through

### 3.1 The recipient taxonomy and the hardware-key rationale

```mermaid
flowchart TD
    AgeRecipient["age recipient types"]
    AgeRecipient --> Classical["Classical (pre-PQ)"]
    AgeRecipient --> PQ["Post-quantum hybrid"]

    Classical --> AnonX25519["X25519 (anonymous)<br/>stanza: X25519<br/>age1..."]
    Classical --> TaggedClassical["P-256 tagged<br/>stanza: p256Tag<br/>(not in rage)"]
    Classical --> Scrypt["scrypt (passphrase)"]

    PQ --> AnonXWing["X-Wing (anonymous)<br/>stanza: mlkem768x25519<br/>(not yet in rage)"]
    PQ --> TaggedMlKemP256["ML-KEM-768 + P-256 tagged<br/>stanza: mlkem768p256tag<br/>age1tagpq1..."]

    classDef done fill:#d9f5d9,stroke:#2a7a2a
    classDef partial fill:#fff2cc,stroke:#b8860b
    classDef todo fill:#f5d9d9,stroke:#a04040

    class AnonX25519,Scrypt done
    class TaggedMlKemP256 done
    class AnonXWing,TaggedClassical todo
```

The **tagged** vs **anonymous** distinction is the load-bearing architectural choice in age's PQ design, and it is independent of which hybrid KEM is in use:

- An **anonymous** recipient does not put any recipient-identifying information in the stanza. An attacker who obtains the ciphertext cannot tell which recipient it was encrypted to (among the set of all recipients using that stanza type). The cost is that a decryptor must *attempt* decapsulation on every stanza to learn whether it was the intended recipient.
- A **tagged** recipient puts a small (4-byte) derived **tag** in the stanza args. Anyone with the recipient's public key can compute the expected tag for a given stanza and compare cheaply. The cost is the privacy loss above; the benefit is that a hardware token can decide "this stanza is for me, please tap to decrypt" or "this stanza is not for me, stay silent" without performing the expensive PQ decap *and* without asking the user to interact.

The hardware-key rationale is what Go age uses to justify *only* shipping a tagged-PQ recipient and *only* with a hardware-token decryptor. The device can be handed many stanzas (because it is plugged into a hub, or because it lives in a multi-tenant KMS) and can silently skip the ones not addressed to it.

### 3.2 Why rage wanted a software Identity anyway

The hardware-only model is right for a YubiKey-style end-user decryptor but it is wrong for the **relay / routing / multi-tenant decryptor** use cases that motivates software age deployments:

- A **mail-transfer agent** that re-encrypts incoming mail to per-user recipients may need to unwrap a stanza with a service-level identity to inspect routing metadata, then re-wrap. It does not have a human at a tap prompt.
- A **logging / audit indexer** may decrypt a stream of stanzas to extract structured events for indexing, then re-encrypt at rest.
- A **backup / migration job** may decrypt-and-re-encrypt in bulk.

In every one of those settings:

1. There is no human in the loop on each decrypt.
2. The decryptor is offered *many* stanzas, the overwhelming majority of which are not for it.
3. PQ decapsulation is *expensive* — ML-KEM-768 decap is on the order of 100k cycles, several times slower than classical X25519 DH, and that is *per (identity, stanza) pair*.

Without the cheap pre-check, a relay holding N identities and offered M stanzas pays O(N·M·decap_cost) per file header. With the pre-check, the cost is O(N·M·HKDF_cost) for the common case where most pairs do not match, plus one decap on the (at most one) matching pair.

### 3.3 What "adding a software Identity" meant concretely

For the **encrypt** side nothing changed. The recipient wire format and the `age1tagpq1...` Bech32 encoding are produced exactly as before; they remain byte-compatible with Go age. See [`age/src/native/tagpq.rs` `impl Recipient for Recipient`](age/src/native/tagpq.rs) (the `wrap_file_key` method).

For the **decrypt** side the work broke into three layers, each described in detail in later sections:

1. **Library core (the `Identity` struct).** Implement `impl age::Identity for tagpq::Identity`, with the cheap tag pre-check as the central design point (see section 3.4).
2. **Library serialization.** Give the Identity a Bech32 secret-key encoding so users can write it to a file and re-read it. There is no upstream format to copy, so we propose one: `AGE-SECRET-KEY-TAGPQ-1...` (see section 4.3).
3. **CLI wiring.** Plug the new identity type into `IdentityFileEntry` so `rage -d -i identity.txt` works (see section 5), and add a `rage-keygen --tagpq` flag so users can produce one (see section 5.4).

### 3.4 The cheap tag pre-check short-circuit

This is the architectural keystone of the tagged format and the main reason a software Identity for `mlkem768p256tag` is interesting *as a tagged format* rather than as an also-ran alongside X-Wing.

```mermaid
flowchart TD
    Start["unwrap_stanza(stanza) called"] --> TagCheck{"stanza.tag ==<br/>mlkem768p256tag?"}
    TagCheck -- no --> None1["return None<br/>(silent miss)"]
    TagCheck -- yes --> ArgCheck{"exactly 2 args?"}
    ArgCheck -- no --> ErrInvalid["return Some(Err(InvalidHeader))<br/>(file is broken)"]
    ArgCheck -- yes --> Decode["b64-decode 4-byte tag,<br/>b64-decode + parse encapped key"]
    Decode --> DecodedOK{"decoded cleanly?"}
    DecodedOK -- no --> ErrInvalid
    DecodedOK -- yes --> HkdfTag["compute expected_tag =<br/>HKDF(enc.to_bytes() ||<br/>static_tag(self.ek_t))<br/>[one HKDF]"]
    HkdfTag --> CtEq{"tag_buf ct_eq expected_tag?"}
    CtEq -- no --> None2["return None<br/>(silent miss,<br/>NOT an error)"]
    CtEq -- yes --> Decap["ML-KEM + P-256<br/>decap + HPKE-open<br/>[expensive]"]
    Decap --> DecapOK{"decap OK?"}
    DecapOK -- no --> ErrDec["return Some(Err(DecryptionFailed))"]
    DecapOK -- yes --> Ok["return Some(Ok(file_key))"]

    classDef cheap fill:#d9f5d9,stroke:#2a7a2a
    classDef expensive fill:#ffe6cc,stroke:#b85c00
    classDef error fill:#f5d9d9,stroke:#a04040

    class TagCheck,ArgCheck,Decode,HkdfTag,CtEq cheap
    class Decap expensive
    class ErrInvalid,ErrDec error
```

The contract — and this is enforced rigorously in the implementation at [`age/src/native/tagpq.rs` `impl age::Identity for Identity`](age/src/native/tagpq.rs) — is:

| Outcome                                       | Returned value                       | Why                                                  |
|-----------------------------------------------|--------------------------------------|------------------------------------------------------|
| Stanza type is something else entirely        | `None`                               | Not even relevant to us.                             |
| Stanza type matches but structure is malformed| `Some(Err(InvalidHeader))`           | The file itself is broken; tell the user.            |
| Stanza type + structure valid, tag mismatch   | `None`                               | Cheap reject; this stanza is not for me.             |
| Tag matches, decap succeeds                   | `Some(Ok(file_key))`                 | We got the file key.                                 |
| Tag matches, decap fails (corruption)         | `Some(Err(DecryptionFailed))`        | Vanishingly rare for legitimate stanzas; surface it. |

The asymmetric choice between "tag mismatch → `None`" and "malformed → `Err`" is what makes trial-decrypt cheap. The next section walks through every place this distinction shows up in the code.

---

## 4. Decisions

### 4.1 KEM: upstream `hpke::kem::MlKem768P256`

rage 0.12.1 ships with `hpke` 0.14, which provides `hpke::kem::MlKem768P256` as a first-class KEM. The earlier hand-rolled KEM at `age/src/native/tagpq/kem.rs` has been deleted upstream. The Identity added here uses the upstream KEM directly — no custom KEM code is needed. The `hpke` crate's `PrivateKey` for this KEM serializes to the same 32-byte seed, so the `AGE-SECRET-KEY-TAGPQ-` encoding is unchanged.

### 4.2 No `pq` cargo feature gate

`tagpq` ships unconditionally in every build of `age`. Rationale:

- The dependency cost is already paid: `ml-kem`, `p256`, `hpke`, `sha3`, `subtle`, `base64`, `bech32` are all already in the dependency graph for the existing encrypt-side `tagpq::Recipient`, the `tag::Recipient` (P-256 tagged classical), and the X25519 recipient.
- Feature-gating only makes sense when it lets users opt out of a non-trivial code or compile-time cost. Here, opt-out would buy almost nothing.
- The existing `tagpq::Recipient` was already unconditional; making `tagpq::Identity` conditional would create a confusing shape where one half of a recipient type can be present without the other.

The `postquantum` *label* (an age-format-level concept, returned by `Recipient::wrap_file_key` to prevent mixing PQ and non-PQ recipients in one file) is still honoured exactly as before. A label is not a cargo feature; it is a runtime property of the stanzas being combined.

### 4.3 The rage-proposed `AGE-SECRET-KEY-TAGPQ-` Bech32 format

There is no upstream format to copy. Go age deliberately does not define a software Identity for `mlkem768p256tag` — its design assumes the hardware token holds the secret and never needs to serialize it to disk. So we invented a format.

The format is defined at [`age/src/native/tagpq.rs` `SECRET_KEY_PREFIX`](age/src/native/tagpq.rs):

- **HRP:** `AGE-SECRET-KEY-TAGPQ-` (the user-facing form is `AGE-SECRET-KEY-TAGPQ-1...`; the `1` is the Bech32 separator, *not* part of the HRP itself).
- **Data payload:** the 32-byte KEM seed. The `hpke::kem::MlKem768P256` `PrivateKey` carries `(seed, dk_pq, dk_t)` internally but its `Serializable` impl writes just the 32-byte seed. Decoding is therefore injective and the expensive derived state is reconstructed deterministically from the seed on read.

The naming rationale, called out in a `// NOTE:` on the constant:

- `AGE-SECRET-KEY-` mirrors the existing X25519 HRP at [`age/src/native/x25519.rs` `SECRET_KEY_PREFIX`](age/src/native/x25519.rs).
- `TAGPQ` mirrors the public recipient HRP `age1tagpq`.
- `-PQ-` (rather than `-TAGPQ-`) is reserved for the future X-Wing software identity, mirroring Go age's `AGE-SECRET-KEY-PQ-` naming for X-Wing; if and when X-Wing lands in rage, this reservation avoids a collision.

This format is a **rage-proposed extension**. It is not coordinated with Filippo's Go age, and a tagpq identity file produced by `rage-keygen --tagpq` will not be readable by Go age (Go age has no parser for it because it has no software Identity for this recipient at all). This is a one-way interop edge for now; see section 7.

### 4.4 Boxing the `TagPq` enum variant

`tagpq::Identity` is large (~3.3 KB) because it carries the ML-KEM decapsulation key. The dispatch enum is shaped like:

```rust
enum NativeIdentity {
    X25519(x25519::Identity),              // 32 bytes
    TagPq(Box<crate::tagpq::Identity>),    // 8-byte pointer, 3.3 KB on heap
}
```

defined at [`age/src/identity.rs` `enum NativeIdentity`](age/src/identity.rs). Boxing the `TagPq` variant does two things: it silences `clippy::large_enum_variant`, and more importantly it keeps `Vec<IdentityFileEntry>` small for the common case where an identity file holds only X25519 entries. The allocation cost on the tagpq path is negligible (identity files typically have a handful of entries).

### 4.5 Tag-mismatch returns `None`; malformed returns `Err`

Spelled out in the table in section 3.4 and implemented in [`age/src/native/tagpq.rs` `unwrap_stanza`](age/src/native/tagpq.rs). The asymmetry is the entire point of the tagged format. A caller iterating (identity, stanza) pairs relies on `None` for "skip silently" so it can move on without surfacing spurious errors; it relies on `Err` for "the file itself is broken" so it can stop and tell the user. Mis-classifying either case is a real bug: returning `Err` on tag mismatch would make N-identity trial-decrypt unusably noisy; returning `None` on a malformed stanza would silently hide corrupted files.

The constant-time comparison (`subtle::ConstantTimeEq`) is used for the tag check even though the stanza tag is public, to keep the pattern uniform with the rest of the file and to avoid introducing a side-channel distinguisher between "wrong tag" and "right tag, corrupted body" code paths.

---

## 5. Implementation (for future maintainers)

### 5.1 Architecture / module layout

```mermaid
flowchart LR
    subgraph Library["age crate"]
        LibRs["lib.rs<br/>(re-exports)"]
        NativeRs["native.rs<br/>(stanza_tag, static_tag,<br/>label_pq_only helpers)"]

        subgraph TagpqMod["tagpq module"]
            TagpqRs["tagpq.rs<br/>(Recipient + Identity +<br/>AGE-SECRET-KEY-TAGPQ- encoding)"]
            TagpqRs --> HpkeKem["hpke::kem::MlKem768P256<br/>(upstream KEM)"]
        end

        IdentityRs["identity.rs<br/>(IdentityFileEntry +<br/>NativeIdentity enum dispatch)"]
        Protocol["protocol.rs<br/>(Encryptor / Decryptor,<br/>uses postquantum label)"]

        LibRs --> NativeRs
        NativeRs --> TagpqMod
        NativeRs --> X25519Rs["x25519.rs (reference pattern)"]
        IdentityRs -.references.-> TagpqMod
        Protocol --> IdentityRs
    end

    subgraph CLI["rage crate"]
        RageKeygenCli["rage-keygen/cli.rs<br/>(--tagpq flag)"]
        RageKeygenMain["rage-keygen/main.rs<br/>(generate dispatch)"]
        RageMain["rage/main.rs<br/>(unchanged: -e -r / -d -i)"]
        RageKeygenMain --> TagpqMod
        RageMain --> IdentityRs
    end
```

The arrow of dependency for the new work is: `rage-keygen/main.rs` calls `age::tagpq::Identity::generate` and `age::tagpq::Identity::to_string`/`to_public`; the `rage` binary's decrypt path calls `age::IdentityFile::from_buffer` which dispatches via `IdentityFileEntry::Native(NativeIdentity::TagPq(...))`; both end up calling into the same `age::tagpq::Identity` struct that implements `age::Identity::unwrap_stanza`.

### 5.2 Key file references

| What                                                  | Where                                                                                          |
|-------------------------------------------------------|------------------------------------------------------------------------------------------------|
| `Recipient` (encrypt side, unchanged)                 | [`age/src/native/tagpq.rs`](age/src/native/tagpq.rs)   |
| `Identity` struct                                     | [`age/src/native/tagpq.rs:163`](age/src/native/tagpq.rs) |
| `impl age::Identity for Identity` (tag pre-check)     | [`age/src/native/tagpq.rs:245`](age/src/native/tagpq.rs) |
| `SECRET_KEY_PREFIX` constant + `// NOTE:`             | [`age/src/native/tagpq.rs:32`](age/src/native/tagpq.rs) |
| `impl FromStr for Identity`                           | [`age/src/native/tagpq.rs:170`](age/src/native/tagpq.rs) |
| `Identity::generate`                                  | [`age/src/native/tagpq.rs:203`](age/src/native/tagpq.rs) |
| `Identity::to_string`                                 | [`age/src/native/tagpq.rs:213`](age/src/native/tagpq.rs) |
| The hand-rolled `MlKem768P256` KEM (now upstreamed)   | `hpke::kem::MlKem768P256` (in the `hpke` crate)                                                |
| `NativeIdentity` enum                                 | [`age/src/identity.rs:31`](age/src/identity.rs)         |
| Identity-file parse dispatch (tagpq branch)           | [`age/src/identity.rs:113`](age/src/identity.rs)        |
| `--tagpq` CLI flag                                    | [`rage/src/bin/rage-keygen/cli.rs:51`](rage/src/bin/rage-keygen/cli.rs) |
| `generate(tagpq, ...)` dispatch                       | [`rage/src/bin/rage-keygen/main.rs`](rage/src/bin/rage-keygen/main.rs) |
| HPKE `seal`/`open` helpers                            | [`age-core/src/primitives.rs`](age-core/src/primitives.rs) |
| `postquantum` label + shared tag helpers              | [`age/src/native.rs`](age/src/native.rs)               |

### 5.3 Public API surface

The library exposes the following, all under the public `age::tagpq` module (re-exported at [`age/src/lib.rs`](age/src/lib.rs)):

```rust
// Encrypt side (pre-existing, unchanged wire format)
pub struct Recipient(/* ML-KEM + P-256 public key */);
impl Recipient {
    pub fn from_str(s: &str) -> Result<Self, &'static str>;  // age1tagpq1...
    pub fn to_string(&self) -> String;                       // via Display
}
impl age::Recipient for Recipient {
    fn wrap_file_key(&self, fk: &FileKey)
        -> Result<(Vec<Stanza>, HashSet<String>), EncryptError>;
}

// Decrypt side (the new software Identity)
pub struct Identity { /* sk + cached ek_t */ }
impl Identity {
    pub fn from_bytes(seed: &[u8; 32]) -> Self;              // programmatic only
    pub fn generate() -> Self;                                // random keypair
    pub fn to_public(&self) -> Recipient;
    pub fn to_string(&self) -> secrecy::SecretString;         // AGE-SECRET-KEY-TAGPQ-1...
}
impl std::str::FromStr for Identity {                        // AGE-SECRET-KEY-TAGPQ-1...
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err>;
}
impl age::Identity for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza)
        -> Option<Result<FileKey, DecryptError>>;
}
```

Two API choices mirror `x25519::Identity` deliberately and should be preserved if the API evolves:

- `to_string` is a **method**, not the `Display` trait, because it returns a `SecretString` rather than formatting into a caller-supplied writer. This nudges callers toward careful handling of the secret.
- `Identity` is **not** `PartialEq`. Round-trip tests compare via `to_public()` (which *is* `PartialEq`), mirroring x25519.

### 5.4 CLI usage

Generate a tagpq identity:

```
$ rage-keygen --tagpq -o identity.txt
Public key: age1tagpq1...

$ cat identity.txt
# created: 2026-06-17T00:48:46-04:00
# public key: age1tagpq1...
AGE-SECRET-KEY-TAGPQ-1...
```

Encrypt to the recipient, then decrypt with the identity:

```
$ RECIPIENT=$(awk '/^# public key:/ {print $3}' identity.txt)
$ echo "post-quantum hello" > plaintext.txt
$ rage -e -r "$RECIPIENT" -o file.age plaintext.txt
$ rage -d -i identity.txt file.age
post-quantum hello
```

Mixing X25519 and tagpq recipients in the same file is rejected by the `postquantum` label mechanism: a tagpq recipient stanza returns `{"postquantum"}` from `wrap_file_key`, while an X25519 recipient returns `{}`, and age requires all recipients in a single file to return identical label sets. Mixing X25519 *identities* and tagpq *identities* in a single identity file is fine — that is a property of the identity file, not of the file being decrypted.

### 5.5 Test strategy

The work is covered by five library tests (in [`age/src/native/tagpq.rs`](age/src/native/tagpq.rs) and [`age/src/identity.rs`](age/src/identity.rs) test modules) and one CLI trycmd case (in [`rage/tests/cmd/rage-keygen/`](rage/tests/cmd/rage-keygen/)):

| Test                                         | Layer                  | What it pins down                                                                        |
|----------------------------------------------|------------------------|------------------------------------------------------------------------------------------|
| `tagpq_identity_encoding_roundtrip`          | library (tagpq.rs)     | `generate` -> `to_string` -> `FromStr` produces a key that recovers the same recipient and decrypts. |
| `tagpq_identity_secret_key_prefix`           | library (tagpq.rs)     | The HRP is exactly `AGE-SECRET-KEY-TAGPQ-1`.                                             |
| `identity_file_loads_tagpq`                  | library (identity.rs)  | A lone tagpq line parses via `IdentityFile::from_buffer`; recipient round-trips.         |
| `identity_file_mixed`                        | library (identity.rs)  | An X25519 line and a tagpq line coexist in one file; both variants are populated.        |
| `tagpq_decrypt_end_to_end`                   | library (identity.rs)  | Exercises `IdentityFile::from_buffer` -> `into_identities` -> `unwrap_stanza` recovering the original FileKey. The full library path that `rage -d -i` walks. |
| `gen-stdout-tagpq.toml`                      | CLI (trycmd)           | `rage-keygen --tagpq` produces the expected stdout/stderr shape with the new HRPs.       |

The prior task's tests (also retained) pin the cryptographic contract of `unwrap_stanza` itself: `identity_round_trip`, `identity_tag_mismatch_returns_none` (the critical "returns `None`, not `Err`" assertion), `identity_wrong_stanza_tag`, `identity_malformed_args`, `identity_to_public`.

---

## 6. Status and out-of-scope

### 6.1 Done

- **Encrypt** to an `age1tagpq1...` recipient. (Pre-existing; unchanged by this work.)
- **Decrypt** an `mlkem768p256tag` stanza with a software identity, including the cheap 4-byte tag pre-check.
- **Generate** a tagpq keypair with `rage-keygen --tagpq`.
- **Serialize** the secret to `AGE-SECRET-KEY-TAGPQ-1...` and parse it back, including via the standard `IdentityFile::from_buffer` path.
- **Dispatch** in `IdentityFileEntry` alongside the existing X25519 and plugin variants.
- The end-to-end pipeline `rage-keygen --tagpq` -> `rage -e -r` -> `rage -d -i` round-trips a real plaintext, verified manually.

### 6.2 Not done (out of scope, but planned or candidate)

- **X-Wing (`mlkem768x25519`) recipient.** The standardised *anonymous* PQ recipient. Tracked separately; see the [X-Wing roadmap](.test-agent/pq.md). That work is larger because it requires defining a new recipient type and stanza format. The `hpke` 0.14 upgrade (which provides `hpke::kem::XWing`) has already landed in rage 0.12.1.
- **Cross-implementation test vectors against Go age.** Not generated. Go age has no software Identity for `mlkem768p256tag`, so there is nothing on the Go side to cross-test the decrypt path against. The encrypt side is byte-compatible with Go age (the wire format and `age1tagpq` encoding are unchanged), but that compatibility is asserted by the existing `tagpq` test suite, not re-asserted here.
- **Upstream coordination of the `AGE-SECRET-KEY-TAGPQ-` format.** Not done. The format is rage-proposed and is called out as such in the source (`// NOTE:` on `SECRET_KEY_PREFIX`). If Go age ever defines a software tagpq identity, the HRP should be revisited. The reserved `-PQ-` suffix leaves room for an upstream-coordinated X-Wing identity (`AGE-SECRET-KEY-PQ-1...`) without colliding with this format.
- **A `pq` cargo feature gate.** Deliberately not added. See section 4.2.
- **Encrypted-identity support for tagpq identities.** Not specifically tested. The encrypted-identity path in [`age/src/encrypted.rs`](age/src/encrypted.rs) works at the level of "decrypt a passphrase-encrypted identity file into identity lines, then dispatch each line"; the line-level dispatch added in [`age/src/identity.rs`](age/src/identity.rs) should pick up tagpq lines automatically, but this combination is not exercised by a test.

### 6.3 Follow-ups the maintainers may want to consider

- Coordinate the `AGE-SECRET-KEY-TAGPQ-` HRP upstream if/when a Go-age software Identity for the tagged recipient becomes plausible. Even a "we know about it, we will not break it" acknowledgement would be valuable.
- Add an integration test that exercises the encrypted-identity + tagpq combination explicitly, if the encrypted-identity path is one we care about supporting long-term.
- When the X-Wing work lands, audit the doc-comment references here that point to the hand-rolled KEM and update them to point at the then-new `hpke::kem::MlKem768P256`.

---

## References

- age format specification: [C2SP/C2SP/age.md](https://github.com/C2SP/C2SP/blob/main/age.md)
- HPKE: [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)
- X-Wing (PQ KEM): [RFC 9779](https://www.rfc-editor.org/rfc/rfc9779)
- ML-KEM: [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)
- Reference Go age: [FiloSottile/age](https://filippo.io/age)
- Rust HPKE (used here): [rozbb/rust-hpke](https://github.com/rozbb/rust-hpke)
- rage tracking issues: [#621](https://github.com/str4d/rage/issues/621), [#598](https://github.com/str4d/rage/issues/598)
- X-Wing implementation roadmap (rage local): [`pq.md`](.test-agent/pq.md)
