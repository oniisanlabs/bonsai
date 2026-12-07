// Exercise the firmware's exact tag calculation without the device SDK.
#[path = "../ledger/src/scheme/cache_tag.rs"]
mod cache_tag;

use blake2::digest::Mac;
use cache_tag::cache_tag;

#[test]
fn ledger_cache_tag_matches_python_and_rejects_replay() {
    let secret = core::array::from_fn(|i| i as u8);
    let public_key = core::array::from_fn(|i| i as u8);
    let root = core::array::from_fn(|i| (40 + i) as u8);
    // Python hashlib.blake2s with the transcript from docs/ledger.md:
    // data = b"ZPQ-B2SB-160/cache-root/v1" + bytes(range(40)) + b"\x01"
    // data += (0x0123).to_bytes(4, "big") + bytes(range(40, 60))
    // list(hashlib.blake2s(data, key=bytes(range(32))).digest())
    let tag = [
        235, 207, 66, 152, 17, 162, 134, 250, 163, 146, 72, 186, 32, 81, 97, 192, 27, 243, 24, 4,
        32, 30, 72, 72, 147, 115, 245, 108, 232, 231, 161, 161,
    ];
    let verify =
        |layer, tree| cache_tag(&secret, &public_key, layer, tree, &root).verify_slice(&tag);
    assert!(verify(1, 0x0123).is_ok());
    // Keep even the root identical so a missing layer or tree binding cannot hide behind it.
    assert!(verify(0, 0x0123).is_err());
    assert!(verify(1, 0x0122).is_err());
}
