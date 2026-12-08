//! A signing key wipes its secret seeds and its signature buffers before it frees their memory.
//!
//! The test runs under an allocator that hands out zeroed blocks and, while the test thread
//! watches, inspects byte buffers it frees. Stack copies are out of a test's reach; review covers
//! them.
#![cfg(feature = "sign")]
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use zpq_blake2_160::{KeyMode, SigningKey, SIGNATURE_BYTES};

/// The secret, its two halves and the derived seeds of the regular `vectors/kat.json` case whose
/// secret counts up from zero.
const SECRET: [u8; 40] = counting(0x00);
const K1: [u8; 20] = counting(0x00);
const K2: [u8; 20] = counting(0x14);
const PK_SEED: [u8; 20] = counting(0x28);
const SK_SEED: [u8; 20] =
    *b"\x1a\x97\xe7\x27\xfa\x21\x4e\x96\x55\x7e\x21\x34\x91\x4f\x5f\xa6\x66\xfb\xe4\x39";
const SK_PRF: [u8; 20] =
    *b"\x25\x65\x6a\xb1\xa8\xcb\x73\x1e\x6f\x89\x3e\x59\xff\xea\xba\x9c\xa7\xb4\x8a\x97";
const SECRETS: [[u8; 20]; 4] = [K1, K2, SK_SEED, SK_PRF];

const fn counting<const L: usize>(start: u8) -> [u8; L] {
    let mut bytes = [0; L];
    let mut i = 0;
    while i < L {
        bytes[i] = start + i as u8;
        i += 1;
    }
    bytes
}

thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static FREED: Cell<[usize; 4]> = const { Cell::new([0; 4]) };
}

struct Watch;

// SAFETY: every call goes to the system allocator with the same arguments.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed blocks keep every byte initialized, so `dealloc` may read the whole block.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.align() == 1 && WATCHING.try_with(Cell::get).unwrap_or(false) {
            // SAFETY: the watched signer's byte-aligned allocations contain only bytes
            // or arrays of bytes. Unused capacity starts zeroed. The outer tree vectors
            // contain pointers and are excluded by the alignment check.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            let signature_buffer = block.len() == SIGNATURE_BYTES;
            let counts = [
                block.len() == 20 && block.iter().all(|&byte| byte == 0),
                block
                    .windows(20)
                    .any(|window| SECRETS.iter().any(|s| s == window)),
                signature_buffer,
                signature_buffer && block.iter().any(|&byte| byte != 0),
            ];
            FREED.with(|freed| {
                let mut totals = freed.get();
                for (count, add) in totals.iter_mut().zip(counts) {
                    *count += usize::from(add);
                }
                freed.set(totals);
            });
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watch = Watch;

/// Count wiped seed boxes, blocks containing secrets, signature buffers and dirty signatures.
fn watch(f: impl FnOnce()) -> [usize; 4] {
    struct StopWatching;
    impl Drop for StopWatching {
        fn drop(&mut self) {
            WATCHING.set(false);
        }
    }
    FREED.set([0; 4]);
    WATCHING.set(true);
    let guard = StopWatching;
    f();
    drop(guard);
    FREED.get()
}

#[test]
fn a_key_frees_no_memory_that_holds_a_secret_or_a_signature() {
    // The test looks for the seeds that the vectors record for these inputs. Stale seeds would
    // let it pass without checking them.
    let vectors = include_str!("../vectors/kat.json");
    for (field, seed) in [("derived_sk_seed", SK_SEED), ("derived_sk_prf", SK_PRF)] {
        let hex: String = seed.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(
            vectors.contains(&format!("\"{field}\": \"{hex}\"")),
            "{field}"
        );
    }

    // The inspection finds a seed and a signature in blocks freed without a wipe, and tells a
    // wiped seed box apart.
    // `black_box` keeps the compiler from removing the allocations.
    assert_eq!(watch(|| drop(black_box(Box::new(SK_SEED)))), [0, 1, 0, 0]);
    assert_eq!(watch(|| drop(black_box(Box::new([0u8; 20])))), [1, 0, 0, 0]);
    assert_eq!(
        watch(|| drop(black_box(vec![1u8; SIGNATURE_BYTES]))),
        [0, 0, 1, 1]
    );

    let [wiped_seed_boxes, with_secret, signature_buffers, with_signature] = watch(|| {
        let key = SigningKey::from_seed(KeyMode::Regular, SECRET, PK_SEED);
        black_box(key.sign(b"use the key once"));
        drop(key);
    });
    assert_eq!(with_secret, 0, "a freed block held a secret seed");
    // Without these counts the test could pass without ever observing the buffers.
    assert_eq!(wiped_seed_boxes, 2, "both seed boxes must be wiped");
    assert_eq!(signature_buffers, 1);
    assert_eq!(
        with_signature, 0,
        "a freed signature buffer held signature bytes"
    );
}

#[cfg(feature = "trace")]
#[test]
fn unwinding_wipes_partial_and_completed_signatures() {
    let key = SigningKey::from_seed(KeyMode::Regular, SECRET, PK_SEED);
    let message = b"interrupt signing";
    let mut reads = 0;
    let _ = key.sign_traced(message, &mut || {
        reads += 1;
        reads
    });

    // The third read follows the FORS proof. The final read follows the last
    // authentication path, before the completed signature leaves the buffer.
    for stop in [3, reads] {
        let counts = watch(|| {
            let mut current = 0;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                key.sign_traced(message, &mut || {
                    current += 1;
                    if current == stop {
                        std::panic::resume_unwind(Box::new(()));
                    }
                    current
                })
            }));
            assert!(result.is_err());
        });
        assert_eq!(counts, [0, 0, 1, 0]);
    }
}
