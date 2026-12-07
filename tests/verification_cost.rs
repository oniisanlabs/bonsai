//! Isolate the global trace counters from other verification tests.
#![cfg(feature = "trace")]

use zpq_blake2_160::{trace, verify};

#[test]
fn only_public_key_lists_use_the_wide_tree_hash() {
    trace::reset();
    assert!(verify(
        include_bytes!("../vectors/pk.bin"),
        include_bytes!("../vectors/130.msg"),
        include_bytes!("../vectors/130.sig"),
    ));
    let calls = trace::counts();
    assert_eq!(calls.h, 180 + 32);
    assert_eq!(calls.t, 1 + 3);
    // Each seeded hash compresses its own public seed block once.
    assert_eq!(1 + calls.f + calls.h + 2 * calls.digits, 654);
    assert_eq!(1 + calls.t_blocks + 2 * calls.message_digests, 33);
}
