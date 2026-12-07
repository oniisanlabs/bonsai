# Measurements and vectors

## Nano S Plus streaming firmware

### BLAKE2s parents in FORS and XMSS

On December 6, 2026, one physical Ledger Nano S Plus ran the streaming signer with BLAKE2b parents and then with BLAKE2s parents over USB HID. For each revision the host set up public regular fixture key zero, requested messages 130–139 in order, then repeated setup twice. The host checked every public key and signature against the corresponding Rust vectors and independently verified the signatures in Python.

| Operation | BLAKE2b parents | BLAKE2s parents | Reduction |
| --- | ---: | ---: | ---: |
| Median setup | 9.592 s | 9.562 s | 0.32% |
| Median signing | 11.253 s | 8.380 s | 25.53% |
| Mean signing | 11.278 s | 8.527 s | 24.40% |
| Signing p90 | 12.111 s | 9.465 s | 21.85% |

The timer includes USB transfer and host cache work through the final device response. Verification and CSV writes follow the timer. Each run began with an empty host cache and recorded 20 fills and zero hits. The p90 is the ninth smallest of ten times. Each signing row repeats the first setup time. The BLAKE2s parent application hash was `85083ff63b5757f7f32f9c5625d9a8513aa4ffd328b65401b65361a8e194a894`.

The signer hashes 18 × 1,023 FORS parents per signature. Its Thumb-2 BLAKE2s path now handles those parents and the XMSS parents. Both builds use v1 labels. The new parent hash name in the parameter block changes the derived secrets, randomizers and digit searches, so this comparison measures the complete revision. Individual messages can require different numbers of attempts.

- [BLAKE2b setup](ledger-parents-blake2b-setups.csv) and [signing](ledger-parents-blake2b-stream.csv) with [the prior vectors](https://github.com/valargroup/bonsai/tree/a0d7ec57a30cb14848a924ff50327aeedf23703f/vectors)
- [BLAKE2s setup](ledger-parents-blake2s-setups.csv) and [signing](ledger-parents-blake2s-stream.csv) with [the revised vectors](../vectors/)

### Thumb-2 BLAKE2s with native keyed BLAKE2 and v1 labels

On December 6, 2026, the [streaming signer](https://github.com/valargroup/bonsai/commit/787a72445d8636d368f1623747d1356ada542227) ran on a physical Ledger Nano S Plus over USB HID. The default firmware uses Thumb-2 rounds for the short BLAKE2s hash F and streams the top leaves to the host. Its application hash was `ea2b23a1f3774879e53cfdce2f69709dbc9c3d1f26dc064aea9b13f56a276284`.

| Operation | Earlier RustCrypto | Thumb-2 | Change in time | Target |
| --- | ---: | ---: | ---: | ---: |
| First fresh setup | 17.089 s | 9.587 s | −43.90% | ≤ 30 s |
| Median signing | 16.278 s | 11.266 s | −30.79% | |
| Mean signing | 16.289 s | 11.284 s | −30.73% | |
| Signing p90 | 17.131 s | 12.123 s | −29.23% | ≤ 25 s |

The [three fresh setups](ledger-thumb2-blake2-v1-setups.csv) took 9.587218, 9.597578 and 9.600698 seconds (median **9.598 s**). The table compares the first setup with the single setup in the [earlier RustCrypto run](ledger-native-blake2-v1-streaming.csv). The [signing CSV](ledger-thumb2-blake2-v1-streaming.csv) repeats that first setup time on each row. The other two setups followed the signing run.

Both runs used regular fixture key zero and signed messages 130–139 in order. The host retained an initially empty cache across the ten signatures, with 20 lower-tree fills and zero hits in each run. Timings include host cache work and USB transfers through the final device response. Verification and file writes were outside the timer. The public key and all ten 7,812-byte signatures matched the Rust fixtures byte for byte. Each signature also passed independent Python verification.

Signing took 10.510–12.295 s. The nearest-rank p90 is the ninth smallest of ten samples. Changes use the CSV values before rounding and compare separate streaming runs on one device. The small sample limits conclusions about tail latency.

### Earlier RustCrypto implementation with native keyed BLAKE2 and v1 labels

On December 6, 2026, a physical Nano S Plus running OS 1.7.0 signed public fixture messages 130–139 in order over USB HID. The [default streaming build](https://github.com/valargroup/bonsai/commit/c82fe6e98b070231eca953407be2b054b3d364fc) had application hash `c85cf6b4d20d23bdabde3bbbe796f13ad2e74396dd82a10f1ee10fef8ec9bf5d`. The separate benchmark build was excluded.

| Operation | HMAC baseline | Native keyed | Change | Target |
| --- | ---: | ---: | ---: | ---: |
| Fresh setup | 17.055 s | 17.089 s | +0.20% | ≤ 30 s |
| Median signing | 16.089 s | 16.278 s | +1.17% |  |
| Mean signing | 16.401 s | 16.289 s | -0.68% |  |
| Signing p90 | 17.512 s | 17.131 s | -2.18% | ≤ 25 s |

The [v1 native keyed samples](ledger-native-blake2-v1-streaming.csv) and [HMAC samples](ledger-blake2-streaming.csv) each repeat one fresh regular setup time across ten rows. Changes use unrounded CSV values relative to HMAC. The nearest-rank p90 is the ninth smallest time. Native signing ranged from 15.509 to 17.294 s.

The host started with an empty companion cache and kept it across all ten messages, recording 20 lower-tree fills and 0 hits. Timing included host work and USB transfers through the last device reply. The host then verified each signature independently in Python and compared the public key and every 7,812-byte signature with the Rust fixtures. Verification and file writes were outside the timer.

Compared with the earlier native keyed run using an experimental key label, setup took 0.22% longer, median signing took 0.05% longer, mean signing took 0.06% less time and p90 took 0.13% longer.

Switching from HMAC to native keyed mode changes the key, randomizer search and WOTS+C counter searches. Ten messages and one setup per build cannot isolate the cost of keyed mode or establish a repeatable speedup.

### Historical native keyed BLAKE2 with an experimental key label

The signatures and checksums in this run correspond to the earlier build linked below. That build used an experimental key derivation label and BLAKE2b parents. Its signing secrets differ from those of both builds in the parent hash comparison.

On December 6, 2026, a physical Nano S Plus running OS 1.7.0 signed public fixture messages 130–139 in order over USB HID. The [default streaming build](https://github.com/valargroup/bonsai/commit/79f60ac25483082cc2cfd4a9e44d05fd8f98fdc1) had application hash `91e5a45cdd788b5531ccbe81c8aade7ff5295bc5fbfd4a812258f48d4f50b4cc`. The separate benchmark build was excluded.

| Operation | HMAC baseline | Native keyed | Change | Target |
| --- | ---: | ---: | ---: | ---: |
| Fresh setup | 17.055 s | 17.051 s | -0.02% | ≤ 30 s |
| Median signing | 16.089 s | 16.271 s | +1.13% |  |
| Mean signing | 16.401 s | 16.300 s | -0.62% |  |
| Signing p90 | 17.512 s | 17.109 s | -2.30% | ≤ 25 s |

The [native keyed samples](ledger-native-blake2-streaming.csv) and [HMAC samples](ledger-blake2-streaming.csv) each repeat one fresh regular setup time across ten rows. Changes use unrounded CSV values relative to HMAC. The nearest-rank p90 is the ninth smallest time. Native signing ranged from 15.528 to 17.193 s.

The host started with an empty companion cache and kept it across all ten messages, recording 20 lower-tree fills and 0 hits. Timing included host work and USB transfers through the last device reply. The host then verified each signature independently in Python and compared the public key and every 7,812-byte signature with the Rust fixtures. Verification and file writes were outside the timer.

The new derivation changes the key, randomizer search and WOTS+C counter searches. Ten messages and one setup per build cannot isolate the cost of keyed mode or establish a repeatable speedup.

### HMAC baseline

On December 6, 2026, a physical Nano S Plus running OS 1.7.0 completed one fresh regular key setup and signed ten messages over USB HID. This build used HMAC for the three signing operations and cache authentication.

| Operation | Measured | Target |
| --- | ---: | ---: |
| Fresh setup | 17.05 s | ≤ 30 s |
| Median signing | 16.09 s | |
| Signing p90 | 17.51 s | ≤ 25 s |

[Raw measurements](ledger-blake2-streaming.csv) cover public fixture messages 130–139 in order. Every row repeats the same setup time. Signing averaged 16.40 s and ranged from 15.54 to 18.48 s. The nearest-rank p90 is the ninth smallest of ten observations, so this is a small sample.

The host started with an empty cache and retained it across signatures. Each signature required two lower-tree fills, for 20 fills and zero hits. Timings include USB transfers and host work through the final response. Independent verification and file writes are outside the timer. The public key and all ten 7,812-byte signatures matched that revision’s Rust vectors byte for byte. The CSV records each signature’s SHA-256 checksum.

The [streaming build](https://github.com/valargroup/bonsai/commit/546d2604e98cbd0cce48416cda35553f5c63891e) used the default Nano S Plus configuration without the `bench` feature. Its application hash was `b40e8f3145d98b93b26947eb91a1cc16f5a47a3ad37f4298dff3fdee4c554262`. The device streamed the top leaves to the host during setup and checked the path supplied by the host before signing.

## Historical SHA-2 measurements

The tables and raw samples in this section predate the move to BLAKE2. The December 2 Nano S Plus and x86-64 runs used [9458f21](https://github.com/valargroup/bonsai/commit/9458f2141fbdc5d24b4e9a4176b19fbad6adae25), with 7,860-byte signatures. The December 4 runs used 7,812-byte signatures. Neither set measures the current firmware. The [BLAKE2 comparison](https://github.com/valargroup/bonsai/pull/31) uses a separate benchmark that retains the top tree on the device.

| Quantity | Prediction | Measured | Limit |
| --- | ---: | ---: | ---: |
| Ledger Flex, fresh regular setup, December 4 signer | | 11.38 s | 30 s |
| Ledger Flex, regular signing p90, December 4 signer | | 13.36 s (30 signatures) | 25 s |
| Nano S Plus, fresh regular setup, December 4 signer | | 11.10 s | 30 s |
| Nano S Plus, regular signing p90, December 4 signer | | 13.08 s (30 signatures) | 25 s |
| Nano S Plus, fresh regular setup, December 2 build | 21.2 s | 20.33 s | 30 s |
| Nano S Plus, regular signing p90, December 2 build | 24.8 s | 23.96 s (30 signatures) | 25 s |
| Four x86-64 vCPUs without SHA-NI, fresh custody setup | 3.3 s (scaled) | 3.13 s (median of three) | 10 s |
| Four x86-64 vCPUs, custody signing | About 100 ms per signature | 142.66 ms p90 (90 signatures) | 1 s |

### December 4 signer on a Ledger Flex and a Nano S Plus

On December 4, 2026, a Ledger Flex on OS 1.6.1 ran the signer built against Ledger's C SDK release v26.6.5, application hash `24df0550e274097f279097caf31a42aaa3b948950b3e25f23c7838c8dc0efb27`. It completed fresh setup over USB in 11.384635 s with an empty companion cache, then signed messages 130 through 159 with that cache retained. Median signing was 12.12 s and nearest-rank p90 was 13.357 s. The range was 11.33–14.63 s. Timings include USB exchanges and host work through the last response, before independent verification. All 30 signatures verified, and the first ten matched the vectors of commit 7f7baa1 byte for byte. Its tree hashes and searches use this repository's own Rust ([lean.rs](https://github.com/valargroup/bonsai/blob/7f7baa1/ledger/src/scheme/lean.rs)), built at optimization level 3 for the CPU that Ledger's C SDK targets on this chip, and it links no third-party assembly.

The same day, a Nano S Plus on OS 1.7.0 ran the same tree built for it with the pinned image's SDK, application hash `63b81177e38d2d8779054533ec7921b01f44e7faa669acd10f1e4b0569d1d64a`. Setup took 11.102 s. Median signing was 11.85 s and nearest-rank p90 was 13.080 s, with a range of 11.06–14.35 s. All 30 signatures verified, the first ten matched the vectors of commit 7f7baa1, and all 30 were byte for byte the Flex's. The BLAKE2 build has new labels, public roots and signatures. The raw samples list the December 2 Nano S Plus run first, then the Flex, then this run. [Raw Ledger samples](ledger-timings.csv)

### Physical Nano S Plus, December 2

On December 2, 2026, the device completed fresh setup over USB in 20.326222 s with an empty companion cache. It then signed messages 130 through 159 with that cache retained. Median signing was 22.24 s. Nearest-rank p90 was 23.957255 s, the 27th sorted observation and 1.04 s below the limit. One signature exceeded 25 s. The range was 15.76–26.21 s. Timings include USB exchanges and host work through the last response, before independent verification. [Raw Ledger samples](ledger-timings.csv)

All 30 signatures verified. The first ten matched the Rust fixtures of that commit byte for byte, and the SHA-256 digests of all 30 matched the separate Speculos run. They do not match the current vectors, which use the new key derivation, and neither do the signature digests in the raw samples. The 320-byte top path crossed USB in two fragments. The measured Ledger application hash was `a3746593ab5810418d4bed620473bd83a0674d3f58a11fe2ce68333d7e6195fe`. The current tree builds a different application. A separate run stopped after 11 signatures when USB disconnected. Its samples are preserved separately and excluded from these figures. [Full benchmark archive](https://bonsai.valargroup.dev/7860-benchmark.zip)

### Native x86-64 custody measurements

Each trial started a fresh process on a Linux x86-64 KVM host reporting DO-Premium-Intel, pinned to CPUs 4–7 of eight vCPUs. The guest exposed no SHA-NI. The Rust 1.87.0 release executable, built from 9458f21 with the previous key derivation, had SHA-256 `7a4c51e0aeaca5ceb4c49646a27de5bc80d63766f1153ae9970daf63bfcfbe5d`. Each process built all 65,536 top leaves, retained the tree in memory and signed 30 messages, with verification outside the timer. Each trial met both limits. Across all three, the 81st sorted time was 142.661 ms. The scaled setup estimate for a SHA-NI host is 1.0 s. This trial measured only the host without SHA-NI. [Raw custody samples](custody-timings.csv)

| Trial | Fresh setup | Signing p90 |
| --- | ---: | ---: |
| A | 3.116904 s | 139.036 ms |
| B | 3.134631 s | 138.548 ms |
| C | 3.137836 s | 142.816 ms |

## Why this layout

The selected construction saves 240 bytes per signature compared with the previous 8,100-byte profile. It removes one 220-byte FORS proof and one 20-byte chain value from each of three layers, and adds two 20-byte authentication siblings. Dropping the 48-byte binding later brought the signature to 7,812 bytes. Modeled verifier work is 0.870× the historical 9,6,7,7 baseline, compared with 0.896× for the previous profile. This is a weighted hash-block count. A verifier performs 139 chain steps and one digit hash per layer. [Parameter study and measured profiles](https://bonsai.valargroup.dev/#profiles)

The smaller signature costs signing time. The previous physical Ledger run had a 22.81 s p90. In interleaved custody trials on the same host, the 8,100-byte control took 3.176 s for median setup and 99.281 ms for signing p90. The modeled regular FORS lifetime decreases from 2^22.29 to 2^21.48 signatures at 160 bits, and the custody lifetime increases from 2^28.21 to 2^28.78. Both still meet their respective floors. [Earlier device measurement](https://github.com/valargroup/bonsai/blob/81eae72e4e5d87b24aa9a31623c21b15b8c20d9e/docs/measurements.md) · [Security model](security.md)

Regular pruning leaves 512 top leaves and 128 leaves in each selected lower tree. It takes 512 randomizer candidates on average. Requiring a zero leading bit and digit sum 232 gives about 4,141 counter trials per layer. The 24.8 s prediction includes an assumed 0.1 ms per counter trial. The benchmark archive includes the observed counter and randomizer counts.

## Reproduction

- **Ledger.** Build the firmware as described in the [device guide](ledger.md). With the selected fixture running on an unlocked Nano S Plus, run `python3 host/measure_ledger.py --usb selected-ledger.csv`. For a Flex, build with `LEDGER_SDK_TAG=v26.6.5 ./ledger/build.sh flex` and add `--device Flex`. The runner starts with an empty companion cache, sets up one key and signs public fixture messages 130 through 159. Each signature passes independent verification. For the ten-message run above, stop after message 139 or use the first ten rows of the standard run. The standard runner checks those signatures against the vectors. The recorded run also counted successful cache fills (0x29) and reuses (0x2A) per signature. Signing time includes the exchanges and companion work through the final response, before independent verification.
- **Custody.** On Linux x86-64, run `cargo build --release --locked --example custody_timing`, then run `taskset -c 0-3 target/release/examples/custody_timing` using four CPUs available on that host. The harness times fresh key setup and each signature, keeps the prepared tree in memory and verifies each result outside the timer. Record the source commit, CPU model and SHA instruction availability with the CSV. For both runs the nearest-rank p90 is the 27th of 30 sorted observations.

## Historical baseline

The earlier physical Nano S Plus build took **21.14 s** to set up and **19.68 s p90** to sign 30 messages (19.08 s mean, 20.05 s maximum). Those samples belong to the earlier profile, test messages and setup protocol. Its vectors are available at commit `0c02ff2`. [Historical raw timings](hardware-timings.csv)

## Conformance vectors

The Rust reference signer generates the [binary fixtures and labeled vectors](../vectors/). The independent Python verifier checks both modes. Speculos reproduces the regular fixture byte for byte. The custody fixture exercises position bit 31. The reference tests compare serial and parallel custody setup and signing on identical inputs.
