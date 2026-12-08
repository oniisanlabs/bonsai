//! Tests of the reference signer, and the generator of the files under `vectors/`.
//!
//! `ZPQ_BLESS=1 cargo test` rewrites those files from the reference signer. Without it the
//! test fails if they differ.
use crate::hash::{fold_path, inner_hash, message_digest, message_hash, Hashes, Position, Reader};
use crate::params::{
    DIGEST_LABEL, FORS_PROOF_BYTES, FORS_TREES, HEIGHTS, KEY_LABEL, LIVE_HEIGHTS, MESSAGE_LABEL, N,
    PARAMETER_BLOCK, PRUNED_POSITION_BITS, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, WOTS_BYTES,
    WOTS_CHAINS, WOTS_COUNTER_BYTES, WOTS_DIGIT_SUM,
};
use crate::sign::derive_secrets;
use crate::{fors, verify, wots, KeyMode, SigningKey};
use blake2::{digest::Mac, Blake2bMac512};
use blake2::{Blake2b512, Blake2s256, Digest};
use core::cell::Cell;
use sha2::Sha256;
use std::{
    collections::BTreeSet,
    env, format, fs,
    path::PathBuf,
    string::{String, ToString},
    vec,
    vec::Vec,
};

#[derive(Clone, Copy)]
struct KeyInputs {
    secret: [u8; 2 * N],
    pk_seed: [u8; N],
}

const ZERO_INPUTS: KeyInputs = KeyInputs {
    secret: [0; 2 * N],
    pk_seed: [0; N],
};

/// The Ledger fixtures restart the byte counter for each 20-byte block.
fn ledger_inputs(number: u32, roles: [u8; 3]) -> KeyInputs {
    let counter = number.to_le_bytes();
    let byte = |role: u8, i: usize| role ^ counter[i % 4] ^ (i as u8).wrapping_mul(29);
    KeyInputs {
        secret: core::array::from_fn(|i| byte(roles[i / N], i % N)),
        pk_seed: core::array::from_fn(|i| byte(roles[2], i)),
    }
}

fn fixture_inputs(key_number: u32) -> KeyInputs {
    ledger_inputs(key_number, [5, 6, 7].map(|role| role ^ 0xc0))
}

/// The numbered message the firmware signs.
fn fixture_message(number: u32) -> Vec<u8> {
    let mut message = b"ZPQ-B2SB-160 fixture message no.".to_vec();
    message.extend(number.to_be_bytes());
    message
}

fn counting_inputs() -> KeyInputs {
    KeyInputs {
        secret: core::array::from_fn(|i| i as u8),
        pk_seed: core::array::from_fn(|i| (2 * N + i) as u8),
    }
}

fn key(inputs: KeyInputs) -> SigningKey {
    SigningKey::from_seed(KeyMode::Regular, inputs.secret, inputs.pk_seed)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Case {
    name: &'static str,
    comment: &'static str,
    valid: bool,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
    /// Present when the signature is the reference signer's honest output.
    inputs: Option<KeyInputs>,
}

/// The values a verifier computes on the way to the root, for debugging an implementation.
/// Computing them enforces neither the grinding rule nor the digit sum.
struct Trace {
    fors_leaves: [u32; FORS_TREES],
    hypertree_index: u32,
    fors_public_key: [u8; N],
    /// The counter of each layer's one-time signature, bottom layer first.
    counters: [u32; HEIGHTS.len()],
    /// The sum of the digits that each counter gives.
    digit_sums: [u32; HEIGHTS.len()],
    leading_zero: [bool; HEIGHTS.len()],
    omitted_siblings: Vec<String>,
    layer_roots: [[u8; N]; HEIGHTS.len()],
}

fn trace(public_key: &[u8; PUBLIC_KEY_BYTES], message: &[u8], signature: &[u8]) -> Trace {
    let hashes = Hashes::new(public_key[..N].try_into().unwrap());
    let mut signature = Reader(signature);
    let digest = message_digest(&signature.node(), public_key, message);
    let fors_public_key = fors::public_key_from_signature(&hashes, &digest, &mut signature);
    let mut signed = fors_public_key;
    let mut index = digest.index;
    let mut counters = [0; HEIGHTS.len()];
    let mut leading_zero = [false; HEIGHTS.len()];
    let mut omitted_siblings = Vec::new();
    let mut digit_sums = [0; HEIGHTS.len()];
    let layer_roots = core::array::from_fn(|layer| {
        let key = Position::new(layer, index);
        let counter = signature.take(WOTS_COUNTER_BYTES);
        let (clear, digits) = wots::digits(&hashes, key, &signed, counter);
        leading_zero[layer] = clear;
        counters[layer] = u32::from_be_bytes(counter.try_into().unwrap());
        digit_sums[layer] = wots::digit_sum(&digits);
        let leaf = wots::public_key_from_digits(&hashes, key, &digits, &mut signature);
        let path = signature.take(HEIGHTS[layer] * N);
        let live_height = LIVE_HEIGHTS[layer];
        omitted_siblings.extend(path[live_height * N..].chunks_exact(N).map(hex));
        signed = fold_path(&hashes, leaf, key.leaf, path, |height, index| {
            key.tree_node(height, index)
        });
        index = key.tree;
        signed
    });
    Trace {
        fors_leaves: digest.fors_leaves,
        hypertree_index: digest.index,
        fors_public_key,
        counters,
        digit_sums,
        leading_zero,
        omitted_siblings,
        layer_roots,
    }
}

/// Names of the cases that break the digit-sum rule, by hypertree layer.
const DIGIT_SUM_CASES: [&str; HEIGHTS.len()] = [
    "digit-sum-wrong-in-layer-0",
    "digit-sum-wrong-in-layer-1",
    "digit-sum-wrong-in-layer-2",
];

fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let mut honest = |name, comment, inputs: KeyInputs, message: Vec<u8>| {
        let key = key(inputs);
        let signature = key.sign(&message).to_vec();
        cases.push(Case {
            name,
            comment,
            valid: true,
            public_key: key.public_key().to_vec(),
            message,
            signature,
            inputs: Some(inputs),
        });
    };
    honest(
        "fixture-key-message-130",
        "The first message of the Ledger research firmware, also stored as 130.sig.",
        fixture_inputs(0),
        fixture_message(130),
    );
    honest(
        "empty-message",
        "A message of no bytes.",
        counting_inputs(),
        Vec::new(),
    );
    honest(
        "32-byte-message",
        "A message the size of a transaction digest.",
        counting_inputs(),
        (0..32).collect(),
    );
    honest(
        "long-message",
        "A 300-byte message under all-zero seeds.",
        ZERO_INPUTS,
        (0..300).map(|i| (i * 7 % 256) as u8).collect(),
    );

    let inputs = counting_inputs();
    let signer = key(inputs);
    let public_key = signer.public_key().to_vec();
    let message: Vec<u8> = (0..32).collect();
    let signature = signer.sign(&message).to_vec();
    let mut invalid = |name, comment, public_key: &[u8], message: &[u8], signature: &[u8]| {
        cases.push(Case {
            name,
            comment,
            valid: false,
            public_key: public_key.to_vec(),
            message: message.to_vec(),
            signature: signature.to_vec(),
            inputs: None,
        });
    };

    invalid(
        "signature-for-another-message",
        "A valid signature of a different message under the same key.",
        &public_key,
        &message,
        &signer.sign(b"another message"),
    );
    for (layer, name) in DIGIT_SUM_CASES.into_iter().enumerate() {
        invalid(
            name,
            "Signed with a counter whose digits do not add up to 232 in one hypertree layer \
             (0 is the bottom layer). Every hash in the signature is consistent and it \
             recovers the right root, so only the digit-sum rule rejects it.",
            &public_key,
            &message,
            &signer.sign_with(&message, |at, clear, sum| {
                clear && ((sum == WOTS_DIGIT_SUM) != (at == layer))
            }),
        );
    }

    for (layer, name) in ["high-bit-bottom", "high-bit-middle", "high-bit-top"]
        .into_iter()
        .enumerate()
    {
        invalid(
            name,
            "All digits sum to 232, but the leading digest bit is set in this layer.",
            &public_key,
            &message,
            &signer.sign_with(&message, |at, clear, sum| {
                sum == WOTS_DIGIT_SUM && (clear != (at == layer))
            }),
        );
    }

    let first_wots = N + FORS_TREES * FORS_PROOF_BYTES;
    let flips = [
        (
            "randomizer-changed",
            "One bit of the randomizer changed.",
            0,
        ),
        (
            "fors-secret-changed",
            "One bit of the first FORS secret changed.",
            N,
        ),
        (
            "fors-path-changed",
            "One bit of the first FORS sibling changed.",
            2 * N,
        ),
        (
            "one-time-counter-changed",
            "One bit of the bottom layer's counter changed.",
            first_wots + WOTS_COUNTER_BYTES - 1,
        ),
        (
            "one-time-signature-changed",
            "One bit of the first chain value of the bottom layer changed.",
            first_wots + WOTS_COUNTER_BYTES,
        ),
        (
            "hypertree-path-changed",
            "One bit of the first hypertree sibling changed.",
            first_wots + WOTS_BYTES,
        ),
        (
            "pruned-sibling-changed",
            "One bit of the last byte, in the last omitted sibling of the top authentication \
             path, changed.",
            SIGNATURE_BYTES - 1,
        ),
    ];
    for (name, comment, position) in flips {
        let mut changed = signature.clone();
        changed[position] ^= 1;
        invalid(name, comment, &public_key, &message, &changed);
    }

    let mut other_message = message.clone();
    other_message[31] ^= 1;
    invalid(
        "message-changed",
        "A valid signature checked against a message that differs in one bit.",
        &public_key,
        &other_message,
        &signature,
    );
    invalid(
        "signature-one-byte-short",
        "A valid signature without its last byte.",
        &public_key,
        &message,
        &signature[..SIGNATURE_BYTES - 1],
    );
    let mut long = signature.clone();
    long.push(0);
    invalid(
        "signature-one-byte-long",
        "A valid signature followed by one extra byte.",
        &public_key,
        &message,
        &long,
    );
    for (name, comment, position) in [
        (
            "public-seed-changed",
            "One bit of the public seed changed.",
            0,
        ),
        (
            "public-root-changed",
            "One bit of the public root changed.",
            PUBLIC_KEY_BYTES - 1,
        ),
    ] {
        let mut changed = public_key.clone();
        changed[position] ^= 1;
        invalid(name, comment, &changed, &message, &signature);
    }
    invalid(
        "public-key-one-byte-short",
        "A valid signature checked against a public key without its last byte.",
        &public_key[..PUBLIC_KEY_BYTES - 1],
        &message,
        &signature,
    );
    invalid(
        "another-key",
        "A valid signature checked against the public key of the all-zero seeds.",
        &key(ZERO_INPUTS).public_key(),
        &message,
        &signature,
    );

    // Pass over the smallest qualifying counter in the bottom layer and take the next one.
    let passed_over = Cell::new(false);
    let second_counter = signer.sign_with(&message, |at, clear, sum| {
        clear && sum == WOTS_DIGIT_SUM && (at != 0 || passed_over.replace(true))
    });
    cases.push(Case {
        name: SECOND_COUNTER_CASE,
        comment: "Valid, and verifiers must accept it. Same key and message as \
                  32-byte-message, but the bottom layer uses the second qualifying counter \
                  instead of the smallest. Signers must never produce this: together with \
                  32-byte-message it deliberately releases a second digit set from one \
                  one-time key of a public test key.",
        valid: true,
        public_key,
        message,
        signature: second_counter.to_vec(),
        inputs: None,
    });
    cases
}

/// The valid case whose bottom layer uses a counter other than the smallest.
const SECOND_COUNTER_CASE: &str = "second-counter-in-layer-0";

/// For each layer, whether the signature's counter is the smallest that gives a zero leading
/// bit and the required digit sum for the node signed there.
fn smallest_counters(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
    signature: &[u8],
) -> [bool; HEIGHTS.len()] {
    let trace = trace(public_key, message, signature);
    let hashes = Hashes::new(public_key[..N].try_into().unwrap());
    let mut index = trace.hypertree_index;
    core::array::from_fn(|layer| {
        let key = Position::new(layer, index);
        index = key.tree;
        let signed = match layer {
            0 => trace.fors_public_key,
            _ => trace.layer_roots[layer - 1],
        };
        let qualifies = |counter: u32| {
            let (clear, digits) = wots::digits(&hashes, key, &signed, &counter.to_be_bytes());
            clear && wots::digit_sum(&digits) == WOTS_DIGIT_SUM
        };
        let counter = trace.counters[layer];
        qualifies(counter) && !(0..counter).any(qualifies)
    })
}

/// The randomizer for one counter, with the BLAKE2b message laid out as the specification gives it:
/// the public seed, the message label, the message, then the counter.
fn randomizer_for(sk_prf: &[u8; N], public_key: &[u8], message: &[u8], counter: u32) -> [u8; N] {
    let mut transcript = public_key[..N].to_vec();
    transcript.extend(b"ZPQ-B2SB-160/FORS/v1");
    transcript.extend(message);
    transcript.extend(counter.to_be_bytes());
    assert_eq!(transcript.len(), 44 + message.len());
    let mut mac = Blake2bMac512::new_from_slice(sk_prf).unwrap();
    mac.update(&transcript);
    mac.finalize().into_bytes()[..N].try_into().unwrap()
}

/// The mode an honest case was signed in.
fn mode_of(case: &Case) -> KeyMode {
    if case.name == "custody-high-position" {
        KeyMode::Custody
    } else {
        KeyMode::Regular
    }
}

/// The counter that produced an honest signature's randomizer, found by trying counters upward
/// from zero with the key's SK.prf.
fn randomizer_counter(case: &Case) -> u32 {
    let secret = case.inputs.expect("an honest case").secret;
    let (_, sk_prf) = derive_secrets(&secret, mode_of(case));
    (0..1 << 20)
        .find(|&counter| {
            randomizer_for(&sk_prf, &case.public_key, &case.message, counter) == case.signature[..N]
        })
        .expect("the randomizer comes from a counter below 2^20")
}

/// A custody key's signature at a position with bit 31 set. Setup runs once with the default
/// number of workers and once on one thread, and both keys must sign identically.
fn custody_case() -> Case {
    let inputs = counting_inputs();
    let custody = SigningKey::from_seed(KeyMode::Custody, inputs.secret, inputs.pk_seed);
    let public_key = custody.public_key();
    let (message, signature) = (0u32..)
        .find_map(|i| {
            let message = fixture_message(i);
            let signature = custody.sign(&message);
            let info = trace(&public_key, &message, &signature);
            (info.hypertree_index >= 1 << 31).then_some((message, signature))
        })
        .unwrap();
    assert!(verify(&public_key, &message, &signature));
    let mut secret = inputs.secret;
    let (serial, _) = SigningKey::build(
        KeyMode::Custody,
        &mut secret,
        inputs.pk_seed,
        || 1,
        crate::trace::Stopwatch::off,
    );
    assert_eq!(serial.public_key(), public_key);
    #[cfg(feature = "std")]
    assert_eq!(serial.sign_with_workers(&message, 1), signature);
    #[cfg(not(feature = "std"))]
    assert_eq!(serial.sign(&message), signature);
    Case {
        name: "custody-high-position",
        comment: "Full top tree, position bit 31 set.",
        valid: true,
        public_key: public_key.to_vec(),
        message,
        signature: signature.to_vec(),
        inputs: Some(inputs),
    }
}

fn json(cases: &[Case]) -> String {
    let mut out = String::from("{\n  \"scheme\": \"ZPQ-B2SB-160\",\n");
    out += &format!("  \"public_key_bytes\": {PUBLIC_KEY_BYTES},\n");
    out += &format!("  \"signature_bytes\": {SIGNATURE_BYTES},\n");
    out += &format!(
        "  \"key_label\": \"{}\",\n",
        core::str::from_utf8(KEY_LABEL).unwrap()
    );
    out += &format!("  \"parameter_block\": \"{}\",\n", hex(&PARAMETER_BLOCK));
    out += &format!(
        "  \"parameter_block_blake2b\": \"{}\",\n  \"cases\": [\n",
        hex(&Blake2b512::digest(PARAMETER_BLOCK))
    );
    for (number, case) in cases.iter().enumerate() {
        let mut fields = vec![
            ("name", format!("\"{}\"", case.name)),
            ("comment", format!("\"{}\"", case.comment)),
            ("valid", case.valid.to_string()),
            ("public_key", format!("\"{}\"", hex(&case.public_key))),
            ("message", format!("\"{}\"", hex(&case.message))),
            ("signature", format!("\"{}\"", hex(&case.signature))),
        ];
        if let Some(KeyInputs { secret, pk_seed }) = case.inputs {
            let public_key = case.public_key.as_slice().try_into().unwrap();
            let trace = trace(public_key, &case.message, &case.signature);
            let roots: Vec<_> = trace.layer_roots.iter().map(|r| hex(r)).collect();
            let mode = mode_of(case);
            let custody = mode == KeyMode::Custody;
            fields.push((
                "mode",
                format!("\"{}\"", if custody { "custody" } else { "regular" }),
            ));
            if !custody {
                fields.push((
                    "omitted_siblings",
                    format!("[\"{}\"]", trace.omitted_siblings.join("\", \"")),
                ));
            }
            let (derived_sk_seed, derived_sk_prf) = derive_secrets(&secret, mode);
            fields.extend([
                ("secret", format!("\"{}\"", hex(&secret))),
                ("pk_seed", format!("\"{}\"", hex(&pk_seed))),
                (
                    "derived_sk_seed",
                    format!("\"{}\"", hex(&derived_sk_seed[..])),
                ),
                (
                    "derived_sk_prf",
                    format!("\"{}\"", hex(&derived_sk_prf[..])),
                ),
                ("randomizer_counter", randomizer_counter(case).to_string()),
                ("fors_leaves", format!("{:?}", trace.fors_leaves)),
                ("hypertree_index", trace.hypertree_index.to_string()),
                (
                    "fors_public_key",
                    format!("\"{}\"", hex(&trace.fors_public_key)),
                ),
                ("one_time_counters", format!("{:?}", trace.counters)),
                ("layer_roots", format!("[\"{}\"]", roots.join("\", \""))),
            ]);
        }
        let body: Vec<_> = fields
            .iter()
            .map(|(name, value)| format!("      \"{name}\": {value}"))
            .collect();
        let comma = if number + 1 == cases.len() { "" } else { "," };
        out += &format!("    {{\n{}\n    }}{comma}\n", body.join(",\n"));
    }
    out + "  ]\n}\n"
}

/// Every generated file under `vectors/`, by name.
fn vector_files() -> Vec<(String, Vec<u8>)> {
    let signer = key(fixture_inputs(0));
    let mut files = vec![("pk.bin".to_string(), signer.public_key().to_vec())];
    let mut sums = String::new();
    for number in 130..140 {
        let message = fixture_message(number);
        let signature = signer.sign(&message);
        assert_eq!(
            smallest_counters(&signer.public_key(), &message, &signature),
            [true; HEIGHTS.len()],
            "fixture {number}"
        );
        sums += &format!("{}  {number}.sig\n", hex(&Sha256::digest(signature)));
        files.push((format!("{number}.msg"), message));
        files.push((format!("{number}.sig"), signature.to_vec()));
    }
    files.push(("SHA256SUMS".to_string(), sums.into_bytes()));
    // The Ledger phase benchmark uses different public fixtures from the streaming app.
    let mut bench = String::new();
    for iteration in 0u32..10 {
        let signer = key(ledger_inputs(iteration, [9, 10, 11]));
        let mut message = b"keystone pq signature benchmark "[..28].to_vec();
        message.extend(iteration.to_be_bytes());
        let fingerprint = Sha256::digest(signer.sign(&message));
        bench += &format!("{} {}\n", hex(&signer.public_key()), hex(&fingerprint));
    }
    files.push(("ledger-bench.txt".to_string(), bench.into_bytes()));
    let mut cases = cases();
    cases.push(custody_case());
    files.push(("kat.json".to_string(), json(&cases).into_bytes()));
    files
}

#[test]
fn vectors_on_disk_are_the_reference_signer_output() {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors");
    for (name, contents) in vector_files() {
        let path = directory.join(&name);
        if env::var_os("ZPQ_BLESS").is_some() {
            fs::write(&path, &contents).unwrap();
        }
        assert!(
            fs::read(&path).ok().as_deref() == Some(contents.as_slice()),
            "vectors/{name} is stale: run `ZPQ_BLESS=1 cargo test` and review the change"
        );
    }
}

#[test]
fn cases_verify_as_labelled() {
    for case in cases() {
        assert_eq!(
            verify(&case.public_key, &case.message, &case.signature),
            case.valid,
            "{}",
            case.name
        );
    }
}

/// The cases built to break one rule must be right in every other respect, or a verifier
/// that skipped that rule would still reject them for another reason.
#[test]
fn each_rule_case_breaks_only_its_rule() {
    let cases = cases();
    let trace_of = |name: &str| {
        let case = cases.iter().find(|case| case.name == name).unwrap();
        assert!(!case.valid, "{name}");
        let public_key: &[u8; PUBLIC_KEY_BYTES] = case.public_key.as_slice().try_into().unwrap();
        let trace = trace(public_key, &case.message, &case.signature);
        assert_eq!(
            trace.layer_roots[HEIGHTS.len() - 1],
            public_key[N..],
            "{name}"
        );
        trace
    };

    for (layer, name) in DIGIT_SUM_CASES.into_iter().enumerate() {
        let trace = trace_of(name);
        assert!(trace.leading_zero.iter().all(|&clear| clear));
        for (at, sum) in trace.digit_sums.into_iter().enumerate() {
            assert_eq!(sum == WOTS_DIGIT_SUM, at != layer, "{name}, layer {at}");
        }
    }
    for (layer, name) in ["high-bit-bottom", "high-bit-middle", "high-bit-top"]
        .into_iter()
        .enumerate()
    {
        let trace = trace_of(name);
        assert_eq!(trace.digit_sums, [WOTS_DIGIT_SUM; HEIGHTS.len()]);
        assert_eq!(trace.leading_zero, core::array::from_fn(|at| at != layer));
    }

    let find = |name: &str| cases.iter().find(|case| case.name == name).unwrap();
    let honest = find("32-byte-message");
    let sibling = find("pruned-sibling-changed");
    let public_key = honest.public_key.as_slice().try_into().unwrap();
    let sibling_trace = trace(public_key, &honest.message, &sibling.signature);
    assert_ne!(
        sibling_trace.layer_roots[HEIGHTS.len() - 1],
        public_key[N..]
    );

    // The second-counter case differs from the honest signature of the same message only in
    // the bottom layer's counter and chain values, so it releases a second digit set from the
    // same one-time key for the same signed node.
    let bent = find(SECOND_COUNTER_CASE);
    assert!(bent.valid);
    assert_eq!(
        (&bent.public_key, &bent.message),
        (&honest.public_key, &honest.message)
    );
    let public_key: &[u8; PUBLIC_KEY_BYTES] = bent.public_key.as_slice().try_into().unwrap();
    assert_eq!(
        smallest_counters(public_key, &bent.message, &bent.signature),
        [false, true, true]
    );
    let (bent_trace, honest_trace) = (
        trace(public_key, &bent.message, &bent.signature),
        trace(public_key, &honest.message, &honest.signature),
    );
    assert!(bent_trace.counters[0] > honest_trace.counters[0]);
    assert_eq!(bent_trace.counters[1..], honest_trace.counters[1..]);
    assert_eq!(bent_trace.fors_public_key, honest_trace.fors_public_key);
    assert_eq!(bent_trace.layer_roots, honest_trace.layer_roots);
    let differing: Vec<usize> = (0..SIGNATURE_BYTES)
        .filter(|&at| bent.signature[at] != honest.signature[at])
        .collect();
    let first_wots = N + FORS_TREES * FORS_PROOF_BYTES;
    assert!(differing
        .iter()
        .all(|&at| (first_wots..first_wots + WOTS_BYTES).contains(&at)));
}

/// Every one-time key signs one fixed node, so it stays safe only if every signature through it
/// uses the same counter. The honest signer must emit the smallest qualifying counter.
#[test]
fn honest_signers_use_the_smallest_counter_in_every_layer() {
    let mut honest: Vec<Case> = cases()
        .into_iter()
        .filter(|case| case.inputs.is_some())
        .collect();
    honest.push(custody_case());
    assert!(honest.len() >= 5);
    for case in honest {
        let public_key = case.public_key.as_slice().try_into().unwrap();
        assert_eq!(
            smallest_counters(public_key, &case.message, &case.signature),
            [true; HEIGHTS.len()],
            "{}",
            case.name
        );
    }
}

#[test]
fn signs_and_verifies_messages_of_many_lengths() {
    let signer = key(counting_inputs());
    let public_key = signer.public_key();
    // Exercise BLAKE2b-512 final block boundaries in both message-dependent inputs.
    for length in [
        0, 1, 19, 20, 31, 32, 35, 36, 47, 48, 49, 83, 84, 85, 87, 88, 89, 127, 128, 129, 175, 176,
        177, 300,
    ] {
        let message: Vec<u8> = (0..length).map(|i| i as u8).collect();
        let signature = signer.sign(&message);
        assert!(verify(&public_key, &message, &signature), "length {length}");
        assert!(
            signature == signer.sign(&message),
            "signing is deterministic"
        );
        assert_eq!(
            smallest_counters(&public_key, &message, &signature),
            [true; HEIGHTS.len()],
            "length {length}"
        );
        let mut longer = message.clone();
        longer.push(0);
        assert!(!verify(&public_key, &longer, &signature), "length {length}");
    }
}

/// A traced key setup and signature give the same key and signature as the untraced calls,
/// lap each phase once, and count at least the hashes a regular key's structure needs. The
/// counters are shared with tests running alongside, so only lower bounds are exact.
#[cfg(feature = "trace")]
#[test]
fn tracing_changes_nothing_and_counts_every_hash() {
    // Each reading is one tick later, so every phase lapped once reads exactly one.
    let mut ticks = 0;
    let mut clock = || {
        ticks += 1;
        ticks
    };
    let inputs = counting_inputs();
    crate::trace::reset();
    let (traced, keygen) =
        SigningKey::from_seed_traced(KeyMode::Regular, inputs.secret, inputs.pk_seed, &mut clock);
    let one_time_key = WOTS_CHAINS as u32 * (1 + crate::params::WOTS_MAX_DIGIT);
    assert!(crate::trace::counts().f >= (1 << LIVE_HEIGHTS[2]) * one_time_key);
    assert_eq!(traced.public_key(), key(inputs).public_key());
    assert_eq!(
        (
            keygen.secrets_ns,
            keygen.top.leaves_ns,
            keygen.top.merkle_ns,
            keygen.top.pruned_ns
        ),
        (1, 1, 1, 1)
    );

    let message = fixture_message(1);
    crate::trace::reset();
    let (signature, sign) = traced.sign_traced(&message, &mut clock);
    let counts = crate::trace::counts();
    assert!(signature == traced.sign(&message));
    assert!(counts.message_digests >= sign.randomizer_tries);
    assert!(counts.digits >= sign.wots_tries.iter().sum::<u32>());
    // Both lower trees rebuild their live one-time keys.
    assert!(counts.f >= 2 * (1 << LIVE_HEIGHTS[0]) * one_time_key);
    assert!(sign.randomizer_tries >= 1 && sign.wots_tries.iter().all(|&tries| tries >= 1));
    assert_eq!((sign.randomizer_ns, sign.fors_ns, sign.paths_ns), (1, 1, 3));
    assert_eq!(sign.wots_search_ns, [1; 3]);
    assert_eq!(sign.wots_chains_ns, [1; 3]);
    for tree in sign.lower_trees {
        assert_eq!((tree.leaves_ns, tree.merkle_ns, tree.pruned_ns), (1, 1, 1));
    }
}

#[test]
fn digits_skip_exactly_the_leading_bit() {
    let seed = [7; N];
    let hashes = Hashes::new(&seed);
    let key = Position::new(1, 12345);
    for counter in 0..64u32 {
        let c = counter.to_be_bytes();
        let (clear, digits) = wots::digits(&hashes, key, &[9; N], &c);
        let digest = Blake2s256::new()
            .chain_update(crate::params::WOTS_LABEL)
            .chain_update(seed)
            .chain_update(key.address(crate::hash::Kind::WotsChain, [key.leaf, 0, 0]))
            .chain_update([9; N])
            .chain_update(c)
            .finalize();
        assert_eq!(clear, digest[0] & 0x80 == 0);
        assert_eq!(digits[0], (digest[0] as u32 >> 4) & 7);
        assert_eq!(digits[WOTS_CHAINS - 1], digest[N - 1] as u32 & 7);
    }
}

/// Key derivation hashes the parameter block, and the specification publishes that hash.
/// Changing a parameter or label on purpose changes every key: update the specification, the
/// Ledger signer's copy of the block and the vectors with it.
#[test]
fn key_derivation_binds_the_published_parameter_block() {
    assert_eq!(
        hex(&Blake2b512::digest(PARAMETER_BLOCK)),
        "c8ce70183b045a856d5bcbf135f346e0e3621f78eed239204c5fe17072a119e482ffece19df968d9443ac84164b2f608fa32b04a429de78b5cd286ef93dd63cf"
    );
    let key = counting_inputs().secret;
    let mut secrets = Vec::new();
    for mode in [KeyMode::Regular, KeyMode::Custody] {
        let derived = derive_secrets(&key, mode);
        for (role, secret) in [(0, *derived.0), (1, *derived.1)] {
            // The BLAKE2b key and message exactly as the specification lays them out.
            let mut message = b"ZPQ-B2SB-160/key/v1".to_vec();
            message.extend([mode as u8, role]);
            message.extend(Blake2b512::digest(PARAMETER_BLOCK));
            assert_eq!((key.len(), message.len()), (40, 85));
            let mut mac = Blake2bMac512::new_from_slice(&key).unwrap();
            mac.update(&message);
            assert_eq!(secret[..], mac.finalize().into_bytes()[..N]);
            // The previous parameter block ended before the parent hash name.
            // Even with identical v1 labels, neither secret may be reused.
            let previous = PARAMETER_BLOCK
                .strip_suffix(b"\x00\x00\x00\x0bBLAKE2s-256")
                .unwrap();
            let mut old = Blake2bMac512::new_from_slice(&key).unwrap();
            old.update(KEY_LABEL);
            old.update(&[mode as u8, role]);
            old.update(&Blake2b512::digest(previous));
            assert_ne!(secret[..], old.finalize().into_bytes()[..N]);
            secrets.push(secret);
        }
    }
    secrets.sort();
    secrets.dedup();
    assert_eq!(secrets.len(), 4, "every mode and role gives its own secret");
}

/// In a regular key every one-time secret comes from SK.seed, but the derived siblings, and so
/// the roots that the upper one-time keys sign, come from SK.prf. If each secret came from only
/// one half of the secret, changing the second half alone would make the same one-time keys
/// sign different roots. Both derived seeds depend on the entire secret.
#[test]
fn changing_either_secret_half_changes_every_one_time_key() {
    let inputs = counting_inputs();
    let base = key(inputs);
    let (sk_seed, sk_prf) = derive_secrets(&inputs.secret, KeyMode::Regular);
    let base_leaves: BTreeSet<_> = base.top_levels()[0].iter().collect();
    assert_eq!(base_leaves.len(), 1 << LIVE_HEIGHTS[HEIGHTS.len() - 1]);

    for offset in [0, N] {
        let mut changed = inputs;
        changed.secret[offset..offset + N].fill(0x55);
        let (new_seed, new_prf) = derive_secrets(&changed.secret, KeyMode::Regular);
        assert_ne!(sk_seed, new_seed);
        assert_ne!(sk_prf, new_prf);

        let other = key(changed);
        assert!(other.top_levels()[0]
            .iter()
            .all(|leaf| !base_leaves.contains(leaf)));
        for height in LIVE_HEIGHTS[HEIGHTS.len() - 1]..HEIGHTS[HEIGHTS.len() - 1] {
            assert_ne!(
                other.top_levels()[height][1],
                base.top_levels()[height][1],
                "derived sibling at height {height}"
            );
        }
    }
}

/// Every honest signature takes the first randomizer counter whose position the key can sign:
/// counter zero for custody, and for a regular key the first position in its live subtrees.
#[test]
fn honest_signers_take_the_first_qualifying_randomizer() {
    let mut honest: Vec<Case> = cases()
        .into_iter()
        .filter(|case| case.inputs.is_some())
        .collect();
    honest.push(custody_case());
    for case in honest {
        let secret = case.inputs.unwrap().secret;
        let (_, sk_prf) = derive_secrets(&secret, mode_of(&case));
        let counter = randomizer_counter(&case);
        let public_key: &[u8; PUBLIC_KEY_BYTES] = case.public_key.as_slice().try_into().unwrap();
        let position = |counter| {
            let randomizer = randomizer_for(&sk_prf, public_key, &case.message, counter);
            message_digest(&randomizer, public_key, &case.message).index
        };
        match mode_of(&case) {
            KeyMode::Custody => assert_eq!(counter, 0, "{}", case.name),
            KeyMode::Regular => {
                assert_eq!(position(counter) & PRUNED_POSITION_BITS, 0, "{}", case.name);
                assert!(
                    (0..counter).all(|c| position(c) & PRUNED_POSITION_BITS != 0),
                    "{}",
                    case.name
                );
            }
        }
    }
}

/// The two stages of the message digest, built byte for byte as the specification lays them out.
/// Each starts with its own 20-byte label, and the digest's input is always 128 bytes.
#[test]
fn message_hashes_follow_the_specified_layout() {
    let public_key: [u8; PUBLIC_KEY_BYTES] = core::array::from_fn(|i| i as u8);
    let randomizer = [0xa5; N];
    for message in [&b""[..], b"short", &[0x77; 48], &[0x77; 300]] {
        let inner_input = [
            b"ZPQ-B2SB-160/FORS/v1",
            &randomizer[..],
            &public_key[..],
            message,
        ]
        .concat();
        let inner: [u8; 64] = Blake2b512::digest(&inner_input).into();
        assert_eq!(inner, inner_hash(&randomizer, &public_key, message));

        let digest_input = [
            b"ZPQ-B2SB-160/DGST/v1",
            &randomizer[..],
            &public_key[..N],
            &inner[..],
            &[0; 4],
        ]
        .concat();
        let digest: [u8; 64] = Blake2b512::digest(&digest_input).into();
        assert_eq!(digest, message_hash(&randomizer, &public_key, message));

        assert_eq!(inner_input.len(), 80 + message.len());
        assert_eq!(digest_input.len(), 128);
        assert_eq!(&inner_input[..20], MESSAGE_LABEL);
        assert_eq!(&digest_input[..20], DIGEST_LABEL);
        assert_ne!(MESSAGE_LABEL, DIGEST_LABEL);
    }
}

#[test]
fn direct_digit_search_matches_the_reference_digits() {
    let hashes = Hashes::new(&[0x5a; N]);
    for (layer, index, fill) in [(0, 3, 0x11), (1, 200, 0x7e), (2, 65_535, 0xc4)] {
        let key = Position::new(layer, index);
        let message = core::array::from_fn(|i| fill ^ (i as u8).wrapping_mul(13));
        let search = wots::DigitSearch::new(&hashes.pk_seed, key, &message);
        for counter in 0..3_000u32 {
            let counter = counter.to_be_bytes();
            let (clear, digits) = wots::digits(&hashes, key, &message, &counter);
            let (direct_clear, sum, words) = search.try_counter(&counter);
            assert_eq!(
                (direct_clear, sum, wots::digits_from_words(&words)),
                (clear, wots::digit_sum(&digits), digits)
            );
        }
    }
}

/// Parallel signing must produce the exact same bytes and smallest one-time counters as serial
/// signing across worker counts and key modes.
#[cfg(feature = "std")]
#[test]
fn parallel_signing_matches_serial_across_worker_counts() {
    let inputs = counting_inputs();
    for mode in [KeyMode::Regular, KeyMode::Custody] {
        let signer = SigningKey::from_seed(mode, inputs.secret, inputs.pk_seed);
        let public_key = signer.public_key();
        for number in [130u32, 131, 132] {
            let message = fixture_message(number);
            let serial = signer.sign_with_workers(&message, 1);
            assert!(verify(&public_key, &message, &serial));
            assert_eq!(
                smallest_counters(&public_key, &message, &serial),
                [true; HEIGHTS.len()],
                "{mode:?} message {number}"
            );
            for workers in [0, 2, 3, 4, 8, 18, 64] {
                assert_eq!(
                    signer.sign_with_workers(&message, workers),
                    serial,
                    "{mode:?} message {number} workers {workers}"
                );
            }
        }
    }
}

#[test]
fn keyed_prefix_matches_rustcrypto_at_block_and_counter_boundaries() {
    use crate::backend::KeyedBlake2b;
    let mut key = [0; 40];
    key[..20].fill(0xa7);
    for key in [&key[..20], &key[..]] {
        for len in [1, 123, 124, 125, 127, 128, 129, 256, 300] {
            let message = vec![0x42; len];
            let mut prefix = KeyedBlake2b::new(key, &message[..1]);
            prefix.update(&[]);
            prefix.update(&message[1..]);
            for counter in [0u32, 255, 256, u32::MAX] {
                let mut attempt = prefix.clone();
                attempt.update(&counter.to_be_bytes());
                let mut reference = Blake2bMac512::new_from_slice(key).unwrap();
                reference.update(&message);
                reference.update(&counter.to_be_bytes());
                let mut tag = [0; 64];
                attempt.finalize_into(&mut tag);
                assert_eq!(tag[..], reference.finalize().into_bytes()[..]);
            }
        }
    }
}

/// Even when a higher counter batch finishes before a lower one, parallel search must still
/// return the globally smallest qualifying counter.
#[cfg(feature = "std")]
#[test]
fn parallel_counter_search_returns_the_smallest_match() {
    use crate::sign::find_smallest_counter_parallel;
    use std::time::Duration;

    for workers in [2, 4, 8] {
        for target in [0u32, 1, 127, 128, 129, 255, 256, 513] {
            let (found, tag) = find_smallest_counter_parallel(workers, |counter| {
                (counter == target || counter == target + 128 || counter == target + 257)
                    .then_some(counter ^ 0x5a5a_5a5a)
            });
            assert_eq!(found, target, "workers {workers}, target {target}");
            assert_eq!(tag, target ^ 0x5a5a_5a5a);
        }

        // Delay the lower matching batch so a higher batch finds its match first.
        let (found, ()) = find_smallest_counter_parallel(workers, |counter| {
            if counter == 5 {
                std::thread::sleep(Duration::from_millis(2));
            }
            (counter == 127 || counter == 256 || counter == 384).then_some(())
        });
        assert_eq!(found, 127, "workers {workers}");
    }
}

#[test]
fn key_length_and_digest_length_are_bound_by_initialization() {
    use crate::backend::KeyedBlake2b;
    // Python hashlib.blake2b with the same padded key bytes and two key lengths.
    let mut key = [0; 40];
    key[..20].fill(0xa7);
    let message = b"Bonsai";
    let mut short = [0; 64];
    KeyedBlake2b::new(&key[..20], message).finalize_into(&mut short);
    let mut long = [0; 64];
    KeyedBlake2b::new(&key, message).finalize_into(&mut long);
    assert_ne!(short, long);
    // The second half of the derivation key is present even when it is all zero.
    let (seed, _) = derive_secrets(&key, KeyMode::Regular);
    assert_eq!(hex(&seed[..]), "4ea9596e1d573a00e7004ef2706460adcf70447c");
    assert_ne!(short[..], Blake2b512::digest(message)[..]);
    assert_eq!(
        short[..20],
        [149, 6, 19, 186, 91, 93, 57, 203, 77, 37, 99, 49, 110, 26, 144, 247, 161, 112, 78, 251]
    );
    assert_eq!(
        long[..20],
        [13, 45, 68, 206, 252, 14, 136, 70, 68, 27, 105, 84, 195, 87, 48, 103, 113, 116, 248, 42]
    );
    assert_ne!(
        short[..20],
        [
            211, 135, 75, 52, 246, 18, 222, 228, 91, 197, 201, 198, 231, 197, 181, 242, 195, 246,
            19, 121
        ]
    );
}

/// Compare the cached nonfinal seed block to a one-shot digest, including
/// parent nodes, FORS roots and all WOTS+C chain endpoints.
#[test]
fn cached_seed_matches_full_blake2_inputs() {
    let seed = [0x7b; N];
    let hashes = Hashes::new(&seed);
    let address = Position::new(0, 42).tree_node(1, 3);
    let value = [0x6a; N];
    let f = Blake2s256::new()
        .chain_update(seed)
        .chain_update([0; 64 - N])
        .chain_update(address)
        .chain_update(value)
        .finalize();
    assert_eq!(hashes.f(address, &value), f[..N]);
    let right = [0xb9; N];
    for address in [address, Position::new(0, 42).fors_node(1, 3)] {
        let h = Blake2s256::new()
            .chain_update(seed)
            .chain_update([0; 64 - N])
            .chain_update(address)
            .chain_update(value)
            .chain_update(right)
            .finalize();
        assert_eq!(hashes.h(address, &value, &right), h[..N]);
        assert_ne!(hashes.h(address, &right, &value), h[..N]);
    }
    for count in [FORS_TREES, WOTS_CHAINS] {
        let nodes = vec![value; count];
        let t = Blake2b512::new()
            .chain_update(seed)
            .chain_update([0; 128 - N])
            .chain_update(address)
            .chain_update(nodes.as_flattened())
            .finalize();
        assert_eq!(hashes.t(address, &nodes), t[..N]);
    }
}
