//! Public deterministic fixtures. Anyone can compute these keys and sign with them.
use crate::scheme::N;

// Each fixture restarts its byte counter at each 20-byte block.
#[cfg(not(feature = "bench"))]
const ROLES: [u8; 3] = [5 ^ 0xc0, 6 ^ 0xc0, 7 ^ 0xc0];
#[cfg(feature = "bench")]
const ROLES: [u8; 3] = [9, 10, 11]; // Keystone benchmark fixtures.

fn fixture_byte(iteration: u32, block: usize, index: usize) -> u8 {
    ROLES[block] ^ iteration.to_le_bytes()[index % 4] ^ (index as u8).wrapping_mul(29)
}

pub fn secret(iteration: u32) -> [u8; 2 * N] {
    core::array::from_fn(|i| fixture_byte(iteration, i / N, i % N))
}

pub fn public_seed(iteration: u32) -> [u8; N] {
    core::array::from_fn(|i| fixture_byte(iteration, 2, i))
}

pub fn message(iteration: u32) -> [u8; 36] {
    let mut message = [0; 36];
    message[..32].copy_from_slice(b"ZPQ-B2SB-160 fixture message no.");
    message[32..].copy_from_slice(&iteration.to_be_bytes());
    message
}
