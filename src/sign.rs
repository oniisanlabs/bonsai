//! Reference key generation and signing.
//!
//! Signing is deterministic: the same key and message always give the same signature. The
//! signer retains its prepared top tree and rebuilds the selected lower trees. It wipes its seeds on
//! drop but is not hardened against side channels or fault injection.
use crate::backend::Signer;
use crate::hash::{message_digest, Address, Hashes, Kind, MessageDigest, Node, Position};
use crate::params::{
    FORS_HEIGHT, FORS_PROOF_BYTES, FORS_TREES, HEIGHTS, KEY_LABEL, LIVE_HEIGHTS, MESSAGE_LABEL, N,
    PARAMETER_BLOCK, PRUNED_NODE_LABEL, PRUNED_POSITION_BITS, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
    WOTS_CHAINS, WOTS_DIGIT_SUM, WOTS_MAX_DIGIT,
};
use crate::{fors, wots};
use alloc::{vec, vec::Vec};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

/// Every level of a Merkle tree, leaves first, root last.
type Levels = Vec<Vec<Node>>;

const TOP_LAYER: usize = HEIGHTS.len() - 1;

/// Selects the top tree built from the input seeds. Both modes share a verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyMode {
    Regular = 0,
    Custody = 1,
}

/// Derives SK.seed (role 0) and SK.prf (role 1) from both secret inputs. The HMAC key is the
/// first input followed by the second, so changing either input changes both secrets. The HMAC
/// message is the key label, the mode and role bytes, then the SHA-512 hash of the parameter
/// block, so a change to any parameter or label also gives unrelated secrets.
pub(crate) fn derive_secrets(mut first: Node, mut second: Node, mode: KeyMode) -> (Node, Node) {
    let mut key = [0; 2 * N];
    key[..N].copy_from_slice(&first);
    key[N..].copy_from_slice(&second);
    first.zeroize();
    second.zeroize();
    let parameters = Sha512::digest(PARAMETER_BLOCK);
    let derive = |role: u8| -> Node {
        let mut mac = Hmac::<Sha512>::new_from_slice(&key).unwrap();
        mac.update(KEY_LABEL);
        mac.update(&[mode as u8, role]);
        mac.update(&parameters);
        mac.finalize().into_bytes()[..N].try_into().unwrap()
    };
    let secrets = (derive(0), derive(1));
    key.zeroize();
    secrets
}

fn default_workers() -> usize {
    #[cfg(feature = "std")]
    {
        std::thread::available_parallelism().map_or(1, usize::from)
    }
    #[cfg(not(feature = "std"))]
    {
        1
    }
}

/// A signing key: two secret seeds, the public seed and the prepared top tree.
pub struct SigningKey {
    mode: KeyMode,
    sk_seed: Node,
    sk_prf: Node,
    public_key: [u8; PUBLIC_KEY_BYTES],
    hashes: Hashes<Signer>,
    top: Levels,
    workers: usize,
}

impl SigningKey {
    /// Derives the key from its three seeds. `sk_seed` and `sk_prf` are secret and together
    /// derive every secret value and randomizer. Choose a fresh uniform `pk_seed` for each
    /// key, or derive it with a keyed pseudorandom function on a path unique to that key.
    ///
    /// Regular setup builds 512 leaves. Custody setup, and signing in both modes, distribute
    /// their work across available CPUs when built with the default standard-library support.
    #[must_use]
    pub fn from_seeds(mode: KeyMode, sk_seed: Node, sk_prf: Node, pk_seed: Node) -> Self {
        Self::build(mode, sk_seed, sk_prf, pk_seed, default_workers())
    }

    /// A process that already signs on several threads should pass one worker, so that concurrent
    /// calls do not compete for the same CPUs.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn from_seeds_with_workers(
        mode: KeyMode,
        sk_seed: Node,
        sk_prf: Node,
        pk_seed: Node,
        workers: usize,
    ) -> Self {
        Self::build(mode, sk_seed, sk_prf, pk_seed, workers)
    }

    pub(crate) fn build(
        mode: KeyMode,
        sk_seed: Node,
        sk_prf: Node,
        pk_seed: Node,
        workers: usize,
    ) -> Self {
        let workers = workers.max(1);
        let (sk_seed, sk_prf) = derive_secrets(sk_seed, sk_prf, mode);
        let mut key = Self {
            mode,
            sk_seed,
            sk_prf,
            public_key: [0; PUBLIC_KEY_BYTES],
            hashes: Hashes::<Signer>::new(&pk_seed),
            top: Vec::new(),
            workers,
        };
        let top = Position::new(TOP_LAYER, 0);
        key.public_key[..N].copy_from_slice(&pk_seed);
        key.top = key.tree(top, if mode == KeyMode::Custody { workers } else { 1 });
        key.public_key[N..].copy_from_slice(root(&key.top));
        key
    }

    /// The public seed followed by the hypertree root.
    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.public_key
    }

    /// Signs the exact `message` bytes. The caller enforces the lifetime budget across all
    /// copies and restores of this key: 2^21 signatures in regular mode or 2^28 in custody mode.
    ///
    /// When built with the default standard-library support, signing distributes the FORS trees,
    /// lower hypertree layers and one-time counter searches across available CPUs while still
    /// emitting the smallest qualifying counter in every layer.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_BYTES] {
        self.sign_choosing(message, self.workers, None)
    }

    /// Signs the exact `message` bytes using up to `workers` threads (at least one). The lifetime
    /// budget given for [`Self::sign`] applies here too.
    ///
    /// The output is identical for any worker count: parallel one-time counter search always
    /// returns the smallest qualifying counter in every layer.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn sign_with_workers(&self, message: &[u8], workers: usize) -> [u8; SIGNATURE_BYTES] {
        self.sign_choosing(message, workers.max(1), None)
    }

    /// Every level of the prepared top tree, leaves first.
    #[cfg(test)]
    pub(crate) fn top_levels(&self) -> &[Vec<Node>] {
        &self.top
    }

    /// Signs with another rule for accepting a one-time counter, so tests can build signatures
    /// that break or bend that rule in one layer. Only test builds have it: an honest signer
    /// always takes the smallest qualifying counter.
    #[cfg(test)]
    pub(crate) fn sign_with(
        &self,
        message: &[u8],
        sum_ok: impl Fn(usize, bool, u32) -> bool,
    ) -> [u8; SIGNATURE_BYTES] {
        self.sign_choosing(message, 1, Some(&sum_ok))
    }

    /// Signs, giving each layer the smallest counter from zero upward that `sum_ok` accepts (or
    /// the standard honest rule when `sum_ok` is `None`).
    fn sign_choosing(
        &self,
        message: &[u8],
        workers: usize,
        sum_ok: Option<&dyn Fn(usize, bool, u32) -> bool>,
    ) -> [u8; SIGNATURE_BYTES] {
        let (randomizer, digest) = self.randomizer(message);
        let mut out = Vec::with_capacity(SIGNATURE_BYTES);
        out.extend(randomizer);

        let mut signed = self.fors_sign(&digest, workers, &mut out);
        let mut index = digest.index;
        for layer in 0..HEIGHTS.len() {
            let key = Position::new(layer, index);
            self.wots_sign(key, &signed, workers, sum_ok, &mut out);
            let rebuilt;
            let levels = if layer == TOP_LAYER {
                &self.top
            } else {
                rebuilt = self.tree(key, workers);
                &rebuilt
            };
            out.extend(sibling_path(levels, key.leaf).flatten());
            signed = *root(levels);
            index = key.tree;
        }
        out.try_into().expect("the fields add up to a signature")
    }

    /// Tries counters from zero until the position belongs to the prepared top tree. The HMAC
    /// takes the message, so the randomizer depends on it through the secret key. The counter
    /// comes last, so the HMAC state after the message is computed once and each trial appends
    /// four bytes.
    pub(crate) fn randomizer(&self, message: &[u8]) -> (Node, MessageDigest) {
        let mut mac =
            Hmac::<Sha512>::new_from_slice(&self.sk_prf).expect("HMAC takes a key of any length");
        mac.update(&self.public_key[..N]);
        mac.update(MESSAGE_LABEL);
        mac.update(message);
        for counter in 0..=u32::MAX {
            let tag = mac.clone().chain_update(counter.to_be_bytes()).finalize();
            let mut randomizer = [0; N];
            randomizer.copy_from_slice(&tag.into_bytes()[..N]);
            let digest = message_digest::<Signer>(&randomizer, &self.public_key, message);
            if digest.grind == 0
                && (self.mode == KeyMode::Custody || digest.index & PRUNED_POSITION_BITS == 0)
            {
                return (randomizer, digest);
            }
        }
        unreachable!("randomizer counter exhausted")
    }

    /// Appends eighteen FORS proofs and returns the FORS public key.
    fn fors_sign(&self, digest: &MessageDigest, workers: usize, out: &mut Vec<u8>) -> Node {
        let key = Position::new(0, digest.index);
        let mut trees = vec![([0; N], [0; FORS_PROOF_BYTES]); FORS_TREES];
        run_chunks(&mut trees, workers, |start, chunk| {
            for (offset, (root_slot, proof)) in chunk.iter_mut().enumerate() {
                let tree = start + offset;
                let first = fors::first_leaf(tree);
                let secret = |leaf: u32| {
                    let address = key.address(Kind::ForsSecret, [key.leaf, 0, first + leaf]);
                    self.hashes.f(address, &self.sk_seed)
                };
                let leaves = (0..1 << FORS_HEIGHT)
                    .map(|leaf| self.hashes.f(key.fors_node(0, first + leaf), &secret(leaf)))
                    .collect();
                let levels = merkle_levels(&self.hashes, leaves, |height, index| {
                    key.fors_node(height, (first >> height) + index)
                });
                let chosen = digest.fors_leaves[tree];
                proof[..N].copy_from_slice(&secret(chosen));
                assert_eq!(levels.len(), FORS_HEIGHT + 1, "one sibling per proof slot");
                for (slot, sibling) in proof[N..]
                    .chunks_exact_mut(N)
                    .zip(sibling_path(&levels, chosen))
                {
                    slot.copy_from_slice(sibling);
                }
                *root_slot = *root(&levels);
            }
        });
        let mut roots = [[0; N]; FORS_TREES];
        for (root_slot, (tree_root, proof)) in roots.iter_mut().zip(trees) {
            *root_slot = tree_root;
            out.extend(proof);
        }
        fors::compress_roots(&self.hashes, key, &roots)
    }

    fn wots_secret(&self, key: Position, chain: usize) -> Node {
        let address = key.address(Kind::WotsSecret, [key.leaf, chain as u32, 0]);
        self.hashes.f(address, &self.sk_seed)
    }

    fn wots_public_key(&self, key: Position) -> Node {
        let endpoints: [Node; WOTS_CHAINS] = core::array::from_fn(|chain| {
            let secret = self.wots_secret(key, chain);
            wots::chain(&self.hashes, key, chain, secret, 0, WOTS_MAX_DIGIT)
        });
        wots::compress_endpoints(&self.hashes, key, &endpoints)
    }

    /// Appends the one-time signature of `message` under the key at `key`, trying counters from
    /// zero until the digit sum qualifies. Parallel search always returns the smallest qualifying
    /// counter; a custom `sum_ok` runs serially so test predicates can inspect counters in order.
    /// A one-time key that released a second set of digits would be close to forgeable.
    fn wots_sign(
        &self,
        key: Position,
        message: &Node,
        workers: usize,
        sum_ok: Option<&dyn Fn(usize, bool, u32) -> bool>,
        out: &mut Vec<u8>,
    ) {
        let honest =
            |clear: bool, digits: &wots::Digits| clear && wots::digit_sum(digits) == WOTS_DIGIT_SUM;
        let serial = || {
            (0..=u32::MAX)
                .find_map(|counter| {
                    let counter = counter.to_be_bytes();
                    let (clear, digits) = wots::digits(&self.hashes, key, message, &counter);
                    let ok = match sum_ok {
                        Some(check) => check(key.layer, clear, wots::digit_sum(&digits)),
                        None => honest(clear, &digits),
                    };
                    ok.then_some((counter, digits))
                })
                .expect("one-time counter exhausted")
        };
        #[cfg(feature = "std")]
        let (counter, digits) = if workers > 1 && sum_ok.is_none() {
            let (counter, digits) = find_smallest_counter_parallel(workers, |counter| {
                let bytes = counter.to_be_bytes();
                let (clear, digits) = wots::digits(&self.hashes, key, message, &bytes);
                honest(clear, &digits).then_some(digits)
            });
            (counter.to_be_bytes(), digits)
        } else {
            serial()
        };
        #[cfg(not(feature = "std"))]
        let (counter, digits) = {
            let _ = workers;
            serial()
        };
        out.extend(counter);
        for (chain, digit) in digits.into_iter().enumerate() {
            let secret = self.wots_secret(key, chain);
            out.extend(wots::chain(&self.hashes, key, chain, secret, 0, digit));
        }
    }

    /// Build the live part of this tree, then fold in each omitted right sibling.
    fn tree(&self, key: Position, workers: usize) -> Levels {
        let full = HEIGHTS[key.layer];
        let live = match self.mode {
            KeyMode::Regular => LIVE_HEIGHTS[key.layer],
            KeyMode::Custody => full,
        };
        let mut levels = merkle_levels(&self.hashes, self.leaves(key, live, workers), |h, i| {
            key.tree_node(h, i)
        });
        for h in live..full {
            let mut mac = Hmac::<Sha512>::new_from_slice(&self.sk_prf).unwrap();
            mac.update(&self.public_key[..N]);
            mac.update(PRUNED_NODE_LABEL);
            mac.update(&key.tree_node(h as u32, 1));
            let pair = levels.last_mut().unwrap();
            pair.push(mac.finalize().into_bytes()[..N].try_into().unwrap());
            let parent = self.hashes.t(key.tree_node(h as u32 + 1, 0), pair);
            levels.push(vec![parent]);
        }
        levels
    }

    fn leaves(&self, key: Position, height: usize, workers: usize) -> Vec<Node> {
        let mut leaves = vec![[0; N]; 1 << height];
        run_chunks(&mut leaves, workers, |start, chunk| {
            for (offset, node) in chunk.iter_mut().enumerate() {
                *node = self.wots_public_key(Position {
                    leaf: (start + offset) as u32,
                    ..key
                });
            }
        });
        leaves
    }
}

/// Processes `items` in contiguous chunks across up to `workers` threads, the calling thread
/// among them so `workers` threads execute in parallel without oversubscribing.
fn run_chunks<T: Send>(items: &mut [T], workers: usize, fill: impl Fn(usize, &mut [T]) + Sync) {
    #[cfg(feature = "std")]
    if workers > 1 && items.len() > 1 {
        let chunk_size = items.len().div_ceil(workers);
        let threads = items.len().div_ceil(chunk_size);
        // A shared queue, so that chunks meant for a thread the system refused still get filled.
        let chunks = std::sync::Mutex::new(items.chunks_mut(chunk_size).enumerate());
        let work = || loop {
            let next = chunks.lock().unwrap().next();
            let Some((i, chunk)) = next else { break };
            fill(i * chunk_size, chunk);
        };
        std::thread::scope(|scope| {
            for _ in 1..threads {
                if std::thread::Builder::new()
                    .spawn_scoped(scope, work)
                    .is_err()
                {
                    break;
                }
            }
            work();
        });
        return;
    }
    #[cfg(not(feature = "std"))]
    let _ = workers;
    fill(0, items);
}

/// Searches `0..=u32::MAX` across up to `workers` threads and returns the smallest counter for
/// which `check` returns `Some`.
///
/// Workers claim disjoint 128-counter batches upward (`2^25` batches in all, well below
/// `u32::MAX`) and record the lowest batch containing a match via `AtomicU32::fetch_min`.
/// Every batch below that bound is still claimed and scanned upward, so the global minimum is
/// guaranteed even when a higher batch finishes first.
#[cfg(feature = "std")]
pub(crate) fn find_smallest_counter_parallel<T: Send>(
    workers: usize,
    check: impl Fn(u32) -> Option<T> + Sync,
) -> (u32, T) {
    use core::sync::atomic::{AtomicU32, Ordering};

    const BATCH_BITS: u32 = 7;
    const BATCH_SIZE: u32 = 1 << BATCH_BITS;
    const TOTAL_BATCHES: u32 = 1 << (32 - BATCH_BITS);
    // A search takes about 32 batches on average, so more threads only add start-up cost.
    const MAX_WORKERS: usize = 16;

    let next_batch = AtomicU32::new(0);
    let best_batch = AtomicU32::new(u32::MAX);

    let search = || -> Option<(u32, T)> {
        loop {
            let batch = next_batch.fetch_add(1, Ordering::Relaxed);
            if batch >= TOTAL_BATCHES || batch >= best_batch.load(Ordering::Acquire) {
                return None;
            }
            let start = batch << BATCH_BITS;
            for offset in 0..BATCH_SIZE {
                let counter = start + offset;
                if let Some(value) = check(counter) {
                    best_batch.fetch_min(batch, Ordering::AcqRel);
                    return Some((counter, value));
                }
            }
        }
    };

    let found = std::thread::scope(|scope| {
        // A refused thread is not needed: the others, or the caller alone, still scan every batch.
        let handles: Vec<_> = (1..workers.clamp(1, MAX_WORKERS))
            .map_while(|_| std::thread::Builder::new().spawn_scoped(scope, search).ok())
            .collect();
        let mut found = search();
        for handle in handles {
            if let Some(candidate) = handle.join().expect("counter search thread panicked") {
                found = match found {
                    Some(current) if current.0 <= candidate.0 => Some(current),
                    _ => Some(candidate),
                };
            }
        }
        found
    });

    found.expect("one-time counter exhausted")
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
    }
}

fn merkle_levels(
    hashes: &Hashes<Signer>,
    leaves: Vec<Node>,
    address_at: impl Fn(u32, u32) -> Address,
) -> Levels {
    let mut levels = vec![leaves];
    for height in 1.. {
        let below = &levels[levels.len() - 1];
        if below.len() == 1 {
            break;
        }
        let parents = below
            .chunks_exact(2)
            .zip(0..)
            .map(|(pair, index)| hashes.t(address_at(height, index), pair))
            .collect();
        levels.push(parents);
    }
    levels
}

/// The sibling of `leaf` and of each of its ancestors below the root, lowest first.
fn sibling_path(levels: &Levels, leaf: u32) -> impl Iterator<Item = &Node> {
    levels[..levels.len() - 1]
        .iter()
        .enumerate()
        .map(move |(height, nodes)| &nodes[((leaf >> height) ^ 1) as usize])
}

fn root(levels: &Levels) -> &Node {
    &levels[levels.len() - 1][0]
}
