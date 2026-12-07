# Ledger Nano S Plus test signer

The regular-mode fixture app, `ZPQ 7812 Test`, signs numbered test messages with keys that anyone can compute. It never derives a wallet key and asks the device for no curve or derivation path. All examples use test key number zero.

The streaming app and benchmark each generate a 40-byte test secret K and a 20-byte public seed S from the fixture number. Both use the full K to derive SK.seed and SK.prf as specified in [key generation](spec.md#4-key-generation). The benchmark uses the Keystone fixture values to keep measurements comparable.

For a reproducible application hash, use a fresh checkout or move an existing `ledger/target/` aside before building. The SDK can reuse the app name from an earlier build in that directory. From the repository root, with Docker running and network access to GitHub Container Registry, GitHub and crates.io:

```sh
./ledger/build.sh
cat ledger/target/nanosplus/release/zpq-fixture.sha256
```

The streaming signer always uses Thumb-2 BLAKE2s-256 rounds for F and H on both the Nano S Plus and Flex. This covers WOTS chain starts and steps, FORS secrets and leaves, and binary parents in both trees. RustCrypto still handles WOTS digit hashing and BLAKE2b-512. The [Nano S Plus measurements](measurements.md#nano-s-plus-streaming-firmware) compare revisions of the streaming signer.

The app builds at optimization level 3 for the CPU Ledger's C SDK targets on these chips (`cortex-m35p`, no DSP, soft float, set in `ledger/.cargo/config.toml`). Build inputs and firmware outputs live under `ledger/target/`. The ELF is `ledger/target/nanosplus/release/zpq-fixture`.

To reproduce a signature, run the emulator in one terminal:

```sh
./ledger/speculos.sh
```

In another terminal, from the repository root, use Python 3.10 or later and a new output path:

```sh
python3 host/sign_fixture.py 130 ledger/target/reproduced-130.sig
cmp ledger/target/reproduced-130.sig vectors/130.sig
```

A successful comparison exits with status zero. The emulator listens on localhost port 9999. Set `APDU_PORT` on the emulator and pass `--port` to the host to choose another port. The host also supports `--usb` for an already-running research app through the optional `ledgercomm[hid]` package.

With the emulator running, `python3 host/check_emulator.py` exercises command ordering, cache hits, and recovery after a new key setup.

The same app runs on a Ledger Flex. Build it with `LEDGER_SDK_TAG=v26.6.5 ./ledger/build.sh flex` and start its emulator with `./ledger/speculos.sh flex`. Flex OS 1.6.1 runs API level 26 apps and rejects the image's API level 27 SDK with status 0x511F, hence the SDK release v26.6.5.

## Bench

The `bench` feature replaces fixture commands with timed phases for the selected suite. The host prints `PQRESULT` and `PQTRACE` lines. Build it and start its emulator, then run the host in another terminal:

```sh
LEDGER_SDK_TAG=v26.6.5 ./ledger/build.sh flex --features bench
./ledger/speculos.sh flex
python3 host/bench_ledger.py
```

On a device, sideload the app with `python3 -m ledgerblue.runScript --scp --fileName ledger/target/flex/release/zpq-fixture.apdu --elfFile ledger/target/flex/release/zpq-fixture`, approve the unsafe manager on the device, open the app and pass `--usb`. Use `--iterations` to change the default of ten fresh key setups and signatures.

A Ledger app can't read a clock while it computes. Its only time source is the 100 ms ticker event, which arrives between commands, and unprivileged code can't read SysTick or the cycle counter. So the app runs each phase of key setup and signing as a command of its own, and the host times each exchange less the median time of an empty one, which the `PQRUN` line reports. One-time public keys are computed 32 to a command, so no command runs long.

The two stream rows hash 10,000 blocks including finalization. The remaining rows measure F, H for two children and T for 53 chain ends. The host independently recomputes each result, verifies every signature and checks the first ten keys and signature fingerprints against the Rust reference. The last four bytes of each 32-byte message encode its zero-based iteration in big-endian order.

This benchmark retains the live top tree on the device. The fixture below streams its leaves to the host instead.

### Check the full BLAKE2s state

With the bench app running in Speculos, run `python3 host/check_compression.py`.
The benchmark-only command `0x47` takes a public seed, compressed address and
one or two nodes (20, 22 and 20 or 40 bytes). It returns five 32-byte values in order, the Thumb-2
and compact Rust states after the seed block, then the Thumb-2, compact Rust and
RustCrypto final digests. Each state contains eight little-endian words.

The host compares the seed states and checks all three digests against Python's
`hashlib.blake2s` before F or H discards the last 12 bytes. Inputs include repeated
byte patterns, every single-bit input and reproducible pseudorandom cases.

### Compare short hashes on the Nano S Plus

Build with `./ledger/build.sh nanosplus --features bench` and open the resulting app.
Run the same inputs through all four implementations with

```sh
python3 host/bench_ledger.py --usb --iterations 4 --backends reference fixed compact thumb
```

The order rotates after each input. Each `PQF` row times 10,000 dependent F calls,
checked against Python's hashlib. The setup and signing rows exclude this probe.
Compare matching iteration numbers, since the number of counter searches depends on the input.
Omit `--usb` to check correctness in Speculos. Emulator timings do not predict device speed.

Only the bench app accepts the implementation number in P2 of HASH and KEYGEN.
KEYGEN fixes it for that key, including signing. The choices are RustCrypto's
digest API (0), RustCrypto's final block API (1), compact Rust (2), and Thumb-2
rounds (3). The last two use their respective rounds for both the seed and final
blocks. The Thumb-2 choice uses the same short hash as the streaming app. All four use BLAKE2s-256 with a 64-byte seed block, 22-byte address
and a 20-byte or 40-byte input, then take the first 20 digest bytes. Digit hashing and
BLAKE2b use RustCrypto throughout. The Ledger app uses public test keys only.
The custom implementations have not been audited for secret handling or side channels.

For a separate library-wide comparison, rebuild with
`./ledger/build.sh nanosplus --features bench,blake2/size_opt`, install it
and run the same inputs with `--backends reference`. This changes both
BLAKE2s and BLAKE2b. Record the build flag alongside the results.

## Protocol

All commands use class 0xE0 and short APDUs.

| INS | Data | Purpose |
| --- | --- | --- |
| 0x24 | Key number, four bytes big-endian | Begin key setup. Any earlier key and signature are dropped |
| 0x27 | None | Read the next twelve public leaves of the top tree, in order. The 43rd read returns the last eight and completes the key |
| 0x2C | None | Read the seven derived right siblings, 140 bytes in increasing height order |
| 0x28 | None | Read the public key, once setup is complete |
| 0x25 | Message number, four bytes big-endian | Start a signature and return the selected top-tree leaf |
| 0x26 | Sibling path of that leaf (P1 = 1 when more follows) | The device checks the path against its own root before releasing anything |
| 0x21 | None | Read the next piece of the signature; an empty reply ends it |
| 0x29 | None (P1 = layer 0 or 1) | Compute this bottom tree's path and a tag over its root |
| 0x2B | None (P1 = page) | Read the lower tree’s 128 live leaves, twelve per page and eight on the final page |
| 0x2A | Path and tag (P1 = layer) | Reuse a path the device certified earlier in this key setup |

The device does not keep the top tree. During setup it computes the 512 public leaves one at a time, sends each to the host, and derives seven more sibling nodes to reach the height-16 root. The host rebuilds the tree from those leaves and siblings, checks that its root is the one in the public key, and from then on supplies the 320-byte sibling path in two fragments of 240 and 80 bytes. The device checks that path against its own root before it releases any part of a signature. Only public setup nodes leave the device, and commands that need a key fail with status 0x6985 until every leaf has been read.

Each lower tree has 128 live leaves. Its 160-byte path contains seven ordinary siblings and one derived right sibling. The host may cache the live leaves, the derived sibling and the device's 32-byte tag over the full root. The device draws a fresh 32-byte secret at each setup. The tag is the full native keyed BLAKE2s-256 digest under this secret, with default sequential parameters, no salt and no personalization, over `ZPQ-B2SB-160/cache-root/v1`, the 40-byte public key, one-byte layer, four-byte big-endian tree number and 20-byte root. The device verifies the full tag in constant time. A new setup invalidates all previous tags. On a later signature in the same tree the host sends the path and tag back, and the device recomputes the root from its own leaf and checks the tag before it signs that root. A rejected tag makes the host drop the entry and ask for a fresh path. The host verifies the complete signature before writing it to a new file.

## Key buffering

The reference signer compresses the padded key immediately and wipes the temporary block. The firmware uses RustCrypto’s native MAC types, which buffer the padded key until the first nonempty update. Only the randomizer clones a prepared state. It first supplies the entire 20-byte public seed, which consumes the key block and overwrites all 20 key bytes in the buffer before cloning. Keep this ordering when changing the search. The compressed state remains secret. The other keyed calls finish without cloning.

## Limits of the test signer

- **The host must keep the top leaves.** They are public, about 10 KB per key, and the device cannot sign without a path built from them. A host that loses them has to run key setup again.
- **The cache rarely helps.** A regular signature selects one of 2^16 bottom trees and one of 512 trees in the layer above. Tags expire at the next setup.
- It asks for no confirmation, does not wipe key material, and has no defence against fault injection. See the [security notes](security.md).
