# Bonsai

<img src="docs/bonsai.svg" alt="Bonsai tree" width="96">

Bonsai (`ZPQ-B2SB-160`) is a hash-based post-quantum signature scheme proposed for Zcash transparent outputs. [Explore the construction and parameter choices](https://bonsai.valargroup.dev/#why).

A public key is **40 bytes** and a signature is **7,812 bytes**. A hardware wallet prepares 512 one-time keys. A custody signer prepares 65,536 to support a longer signing lifetime. Both produce signatures for the same verifier.

**Security status.** The change to BLAKE2s parents and the revised parameter block require review.

## Use

The repository contains only public test keys. Verify a signature from the repository root with Rust 1.87 or later:

```sh
cargo run --quiet --locked --bin verify -- vectors/pk.bin vectors/130.msg vectors/130.sig
```

Expected output: `Signature verified.`

As a library, `zpq_blake2_160::verify(public_key, message, signature) -> bool` takes byte slices and needs no allocator or standard library. `zpq_blake2_160::SigningKey` is the reference signer:

```rust
use zpq_blake2_160::{KeyMode, SigningKey};

let (secret, pk_seed) = ([1; 40], [3; 20]); // Public example only.
let key = SigningKey::from_seed(KeyMode::Regular, secret, pk_seed);
let signature = key.sign(b"message");
assert!(zpq_blake2_160::verify(&key.public_key(), b"message", &signature));
```

`from_seed` uses the entire 40-byte `secret` to derive each of `SK.seed` and `SK.prf` for the selected mode. It uses `pk_seed` directly as the public seed.

The reference signer and verifier use RustCrypto BLAKE2. The [Ledger test signer](docs/ledger.md) uses Thumb-2 BLAKE2s rounds for F and H. Disable default features to build just the verifier.

## Upgrading from 0.3.0

Use `zpq-blake2-160 = "0.4"` for keys with BLAKE2s parents. All five scheme labels remain at v1. The new parameter block changes the signing secrets and public roots. The wire format carries no revision, so select the implementation before verification and restore older keys with their original inputs and implementation.

For a new key, generate a fresh random `pk_seed` or derive it on a path unique to the revision, mode and key index. Reusing the same secret and public seed would reuse the public seed even though the signing secrets change.

## Parameters

| | |
| --- | --- |
| Hash width | 160 bits, BLAKE2s-256 and BLAKE2b-512 truncated |
| FORS | 18 trees of height 10, zero grinding bits |
| Hypertree | 3 layers of heights 16, 8, 8 from the top |
| One-time signatures | 53 chains of 7 steps, leading digest bit zero, digit sum 232, no checksum chains |
| Message hash | Two-stage BLAKE2b-512 over a keyed randomizer, the public key and the message itself |
| Modeled FORS lifetime at 160 classical bits | About 2^21.48 signatures for a regular key and 2^28.78 for a custody key |

## Ledger Nano S Plus

The [Thumb-2 streaming signer](docs/measurements.md#nano-s-plus-streaming-firmware) took a median of **9.56 s for fresh key setup** across three trials on a physical Nano S Plus. Across ten signatures, median signing time was **8.38 s** and p90 was **9.46 s**, including USB transfers and host cache work.

[Raw setup times](docs/ledger-parents-blake2s-setups.csv) · [Raw signing times and checksums](docs/ledger-parents-blake2s-stream.csv)

## Tests

```sh
cargo test --locked
(cd host && python3 -m unittest test_vectors test_transport test_fors_keys)
```

The Rust tests check that the files under `vectors/` are exactly what the reference signer produces, that a second verifier written in Python agrees on every labelled case, and that changing any single byte of a signature, key or message is rejected.

## Documents

- [Specification](docs/spec.md): parameters, key generation, signing, verification, signature layout, and every difference from FIPS 205.
- [Security notes](docs/security.md): security goals, signing budgets, proof assumptions, and attacks on signing devices.
- [Ledger test signer](docs/ledger.md): build the firmware and reproduce a vector in the emulator.
- [Measurements](docs/measurements.md): what was timed on a device, and on which version of the scheme.
- [Sources and licences](docs/credits.md).
- [Parameter study](https://bonsai.valargroup.dev/): why these parameters.
