# Sources and licenses

The reference code is distributed under Apache-2.0. The adapted RustCrypto code retains its upstream Apache-2.0 or MIT terms. The corresponding license texts are in [ledger/licenses](../ledger/licenses/).

- **Ledger signer and host.** Adapted from Valargroup's `ledger-pq-bench` working tree, based on `b20701a62dffe5809e1857f342cae0e6ff1e1a93` with local changes. The app entry and icon descend from Ledger's Rust app boilerplate. [Ledger template](https://github.com/LedgerHQ/app-boilerplate-rust)
- **BLAKE2.** The reference implementation uses RustCrypto BLAKE2. The streaming firmware uses Thumb-2 BLAKE2s rounds for WOTS chain hashes, FORS secrets and leaves, and binary tree parents. RustCrypto handles WOTS digit hashing, cache tags, and BLAKE2b. [RustCrypto BLAKE2](https://github.com/RustCrypto/hashes/tree/master/blake2)
- **Signature primitives.** Address encoding, hash chains and tree routines were adapted from [RustCrypto signatures](https://github.com/RustCrypto/signatures) via the [Valargroup fork](https://github.com/valargroup/signatures/tree/98213188e6333ef9eb63cdec07bf2589a5ec620f/slh-dsa). Bonsai changes the node size, tree dimensions and digit width and uses mode-specific key generation, position selection and a two-stage message digest.
- **Verifiers and vectors.** The Rust verifier and reference signer were written for this repository from the specification. The Python verifier derives from the separate hardware host implementation. The [vectors](../vectors/) are the reference signer's output.
