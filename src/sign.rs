//! Reference key generation and signing.
//!
//! Signing is deterministic: the same key and message always give the same signature. The
//! signer retains its prepared top tree and rebuilds the selected lower trees. It wipes its seeds on
//! drop but is not hardened against side channels or fault injection.
use crate::backend::KeyedBlake2b;
use crate::hash::{message_digest, Address, Hashes, Kind, MessageDigest, Node, Position};
use crate::params::{
    FORS_HEIGHT, FORS_PROOF_BYTES, FORS_TREES, HEIGHTS, KEY_LABEL, LIVE_HEIGHTS, MESSAGE_LABEL, N,
    PARAMETER_BLOCK, PRUNED_NODE_LABEL, PRUNED_POSITION_BITS, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
    WOTS_CHAINS, WOTS_DIGIT_SUM, WOTS_MAX_DIGIT,
};
use crate::trace::{KeygenTrace, SignTrace, Stopwatch, TreeTrace};
use crate::{fors, wots};
use alloc::{boxed::Box, vec, vec::Vec};
use blake2::{Blake2b512, Digest};
use zeroize::{Zeroize, Zeroizing};

/// Every level of a Merkle tree, leaves first, root last.
type Levels = Vec<Vec<Node>>;

const TOP_LAYER: usize = HEIGHTS.len() - 1;

/// Selects the top tree built during key generation. Both modes share a verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyMode {
    Regular = 0,
    Custody = 1,
}

/// Derives SK.seed (role 0) and SK.prf (role 1) from the entire 40-byte secret. Mode, role and
/// the parameter hash separate their outputs.
///
/// The keyed BLAKE2b states and tags and both returned secrets are wiped when they go out of
/// scope.
pub(crate) fn derive_secrets(
    key: &[u8; 2 * N],
    mode: KeyMode,
) -> (Zeroizing<Node>, Zeroizing<Node>) {
    let parameters = Blake2b512::digest(PARAMETER_BLOCK);
    let derive = |role: u8| {
        let mut mac = KeyedBlake2b::new(&key[..], KEY_LABEL);
        mac.update(&[mode as u8, role]);
        mac.update(&parameters);
        let mut tag = Zeroizing::new([0; 64]);
        mac.finalize_into(&mut tag);
        let mut secret = Zeroizing::new([0; N]);
        secret.copy_from_slice(&tag[..N]);
        secret
    };
    (derive(0), derive(1))
}

// Never grow the allocation. Reallocating could free a partial signature before it is wiped.
fn append(out: &mut &mut [u8], field: &[u8]) {
    out.split_off_mut(..field.len())
        .expect("signature field exceeds the remaining space")
        .copy_from_slice(field);
}

/// A signing key: two secret seeds, the public seed and the prepared top tree.
pub struct SigningKey {
    mode: KeyMode,
    sk_seed: Box<Node>,
    sk_prf: Box<Node>,
    public_key: [u8; PUBLIC_KEY_BYTES],
    hashes: Hashes,
    top: Levels,
    workers: usize,
}

/// Borrow the original argument so unwinding wipes it in place, even if the
/// first clock read panics before key generation starts.
struct SecretInput<'a>(&'a mut [u8; 2 * N]);

impl Drop for SecretInput<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SigningKey {
    /// Derives both `SK.seed` and `SK.prf` from the full 40-byte `secret` and the selected mode.
    /// Generate the secret uniformly at random or derive it with a keyed pseudorandom function.
    /// Retain the mode for recovery. Choose a fresh uniform public seed `pk_seed` for each
    /// key, or derive it with a keyed pseudorandom function on a path unique to that key.
    /// Use separate paths across modes and scheme revisions. Key derivation uses
    /// `pk_seed` unchanged, even when the signing secrets change.
    ///
    /// Regular setup builds 512 leaves. Custody setup, and signing in both modes, distribute
    /// their work across available CPUs when built with the default standard-library support.
    ///
    /// The signer wipes its copy of `secret` even if key generation unwinds. The caller
    /// remains responsible for wiping its own copy. The key wipes both seeds on drop.
    #[must_use]
    pub fn from_seed(mode: KeyMode, mut secret: [u8; 2 * N], pk_seed: Node) -> Self {
        Self::build(mode, &mut secret, pk_seed, default_workers, Stopwatch::off).0
    }

    /// A process that already signs on several threads should pass one worker, so that concurrent
    /// calls do not compete for the same CPUs.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn from_seed_with_workers(
        mode: KeyMode,
        mut secret: [u8; 2 * N],
        pk_seed: Node,
        workers: usize,
    ) -> Self {
        Self::build(mode, &mut secret, pk_seed, || workers, Stopwatch::off).0
    }

    /// [`Self::from_seed`], also timing each phase of the key setup with `clock`, which
    /// returns nanoseconds. Gives the same key.
    #[cfg(feature = "trace")]
    #[must_use]
    pub fn from_seed_traced(
        mode: KeyMode,
        mut secret: [u8; 2 * N],
        pk_seed: Node,
        clock: &mut dyn FnMut() -> u64,
    ) -> (Self, KeygenTrace) {
        Self::build(mode, &mut secret, pk_seed, default_workers, || {
            Stopwatch::new(clock)
        })
    }

    pub(crate) fn build<'a>(
        mode: KeyMode,
        secret: &mut [u8; 2 * N],
        pk_seed: Node,
        workers: impl FnOnce() -> usize,
        start: impl FnOnce() -> Stopwatch<'a>,
    ) -> (Self, KeygenTrace) {
        let input = SecretInput(secret);
        let workers = workers().max(1);
        let stopwatch = &mut start();
        let secrets_ns;
        let mut key = {
            let (seed, prf) = derive_secrets(input.0, mode);
            drop(input);
            secrets_ns = stopwatch.lap();
            Self {
                mode,
                hashes: Hashes::new(&pk_seed),
                sk_seed: boxed(&seed),
                sk_prf: boxed(&prf),
                public_key: [0; PUBLIC_KEY_BYTES],
                top: Vec::new(),
                workers,
            }
        };
        let top = Position::new(TOP_LAYER, 0);
        key.public_key[..N].copy_from_slice(&pk_seed);
        let workers = if mode == KeyMode::Custody { workers } else { 1 };
        let (levels, top) = key.tree(top, workers, stopwatch);
        key.top = levels;
        key.public_key[N..].copy_from_slice(root(&key.top));
        (key, KeygenTrace { secrets_ns, top })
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
        let mut trace = SignTrace::default();
        self.sign_choosing(
            message,
            self.workers,
            None,
            &mut Stopwatch::off(),
            &mut trace,
        )
    }

    /// Signs the exact `message` bytes using up to `workers` threads (at least one). The lifetime
    /// budget given for [`Self::sign`] applies here too.
    ///
    /// The output is identical for any worker count: parallel one-time counter search always
    /// returns the smallest qualifying counter in every layer.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn sign_with_workers(&self, message: &[u8], workers: usize) -> [u8; SIGNATURE_BYTES] {
        let mut trace = SignTrace::default();
        self.sign_choosing(
            message,
            workers.max(1),
            None,
            &mut Stopwatch::off(),
            &mut trace,
        )
    }

    /// [`Self::sign`], also timing each phase of the signature with `clock`, which returns
    /// nanoseconds. Gives the same signature.
    #[cfg(feature = "trace")]
    #[must_use]
    pub fn sign_traced(
        &self,
        message: &[u8],
        clock: &mut dyn FnMut() -> u64,
    ) -> ([u8; SIGNATURE_BYTES], SignTrace) {
        let mut trace = SignTrace::default();
        let signature = self.sign_choosing(
            message,
            self.workers,
            None,
            &mut Stopwatch::new(clock),
            &mut trace,
        );
        (signature, trace)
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
        let mut trace = SignTrace::default();
        self.sign_choosing(message, 1, Some(&sum_ok), &mut Stopwatch::off(), &mut trace)
    }

    /// Signs, giving each layer the smallest counter from zero upward that `sum_ok` accepts (or
    /// the standard honest rule when `sum_ok` is `None`), and times each phase with `stopwatch`
    /// into `trace`. Returning only the signature keeps one copy of it on the stack, which small
    /// devices need.
    fn sign_choosing(
        &self,
        message: &[u8],
        workers: usize,
        sum_ok: Option<&dyn Fn(usize, bool, u32) -> bool>,
        stopwatch: &mut Stopwatch,
        trace: &mut SignTrace,
    ) -> [u8; SIGNATURE_BYTES] {
        let (randomizer, digest, tries) = self.randomizer(message);
        trace.randomizer_ns = stopwatch.lap();
        trace.randomizer_tries = tries;
        let mut candidate = Zeroizing::new(vec![0; SIGNATURE_BYTES]);
        let mut out = candidate.as_mut_slice();
        append(&mut out, &randomizer);

        let mut signed = self.fors_sign(&digest, workers, &mut out);
        trace.fors_ns = stopwatch.lap();
        let mut index = digest.index;
        for layer in 0..HEIGHTS.len() {
            let key = Position::new(layer, index);
            let (search_ns, tries) =
                self.wots_sign(key, &signed, workers, sum_ok, &mut out, stopwatch);
            trace.wots_search_ns[layer] = search_ns;
            trace.wots_tries[layer] = tries;
            trace.wots_chains_ns[layer] = stopwatch.lap();
            let rebuilt;
            let levels = if layer == TOP_LAYER {
                &self.top
            } else {
                let (levels, tree) = self.tree(key, workers, stopwatch);
                trace.lower_trees[layer] = tree;
                rebuilt = levels;
                &rebuilt
            };
            for node in sibling_path(levels, key.leaf) {
                append(&mut out, node);
            }
            signed = *root(levels);
            index = key.tree;
            trace.paths_ns += stopwatch.lap();
        }
        assert!(out.is_empty(), "incomplete signature");
        candidate.as_slice().try_into().unwrap()
    }

    /// Tries counters from zero until the position belongs to the prepared top tree. The BLAKE2b
    /// takes the message, so the randomizer depends on it through the secret key. The counter
    /// comes last, so the BLAKE2b state after the message is computed once and each trial appends
    /// four bytes.
    /// Returns the randomizer, its message digest and how many randomizers it tried.
    fn randomizer(&self, message: &[u8]) -> (Node, MessageDigest, u32) {
        let mut mac = KeyedBlake2b::new(&self.sk_prf[..], &self.public_key[..N]);
        mac.update(MESSAGE_LABEL);
        mac.update(message);
        for counter in 0..=u32::MAX {
            let mut attempt = mac.clone();
            attempt.update(&counter.to_be_bytes());
            let mut tag = [0; 64];
            attempt.finalize_into(&mut tag);
            let mut randomizer = [0; N];
            randomizer.copy_from_slice(&tag[..N]);
            let digest = message_digest(&randomizer, &self.public_key, message);
            if digest.grind == 0
                && (self.mode == KeyMode::Custody || digest.index & PRUNED_POSITION_BITS == 0)
            {
                return (randomizer, digest, counter.saturating_add(1));
            }
        }
        unreachable!("randomizer counter exhausted")
    }

    /// Appends eighteen FORS proofs and returns the FORS public key.
    fn fors_sign(&self, digest: &MessageDigest, workers: usize, out: &mut &mut [u8]) -> Node {
        let key = Position::new(0, digest.index);
        let mut roots = [[0; N]; FORS_TREES];
        let proofs = out
            .split_off_mut(..FORS_TREES * FORS_PROOF_BYTES)
            .expect("signature field exceeds the remaining space");
        let mut trees: Vec<_> = roots
            .iter_mut()
            .zip(proofs.chunks_exact_mut(FORS_PROOF_BYTES))
            .collect();
        run_chunks(&mut trees, workers, |start, chunk| {
            for (offset, (root_slot, proof)) in chunk.iter_mut().enumerate() {
                let tree = start + offset;
                let first = fors::first_leaf(tree);
                let chosen = digest.fors_leaves[tree];
                let (tree_root, path) = self.fors_tree(key, first, chosen);
                proof[..N].copy_from_slice(&self.fors_secret(key, first, chosen)[..]);
                proof[N..].copy_from_slice(path.as_flattened());
                **root_slot = tree_root;
            }
        });
        fors::compress_roots(&self.hashes, key, &roots)
    }

    /// Wipe the selected leaf secret after its last use.
    fn fors_secret(&self, key: Position, first: u32, leaf: u32) -> Zeroizing<Node> {
        let address = key.address(Kind::ForsSecret, [key.leaf, 0, first + leaf]);
        Zeroizing::new(self.hashes.f(address, &self.sk_seed))
    }

    /// Builds the FORS tree whose first leaf is `first` one leaf at a time, holding one waiting
    /// left node per height instead of every level, and returns its root and the sibling path
    /// of leaf `chosen`, lowest sibling first. It hashes the same nodes at the same addresses as
    /// building every level, only in a different order, so the output is the same.
    fn fors_tree(&self, key: Position, first: u32, chosen: u32) -> (Node, [Node; FORS_HEIGHT]) {
        let mut path = [[0; N]; FORS_HEIGHT];
        let mut waiting = [[0; N]; FORS_HEIGHT];
        let mut tree_root = [0; N];
        for leaf in 0..1u32 << FORS_HEIGHT {
            let secret = self.fors_secret(key, first, leaf);
            let mut node = self.hashes.f(key.fors_node(0, first + leaf), &secret);
            let (mut height, mut index) = (0, leaf);
            loop {
                if height == FORS_HEIGHT {
                    tree_root = node;
                    break;
                }
                if index == (chosen >> height) ^ 1 {
                    path[height] = node;
                }
                if index & 1 == 0 {
                    waiting[height] = node;
                    break;
                }
                index >>= 1;
                height += 1;
                node = self.hashes.h(
                    key.fors_node(height as u32, (first >> height) + index),
                    &waiting[height - 1],
                    &node,
                );
            }
        }
        (tree_root, path)
    }

    fn wots_secret(&self, key: Position, chain: usize) -> Zeroizing<Node> {
        let address = key.address(Kind::WotsSecret, [key.leaf, chain as u32, 0]);
        Zeroizing::new(self.hashes.f(address, &self.sk_seed))
    }

    /// Chain `chain` of the one-time key at `key` from its secret start to step `to`, by the
    /// steps of [`wots::chain`]. Every value below the step a signature reveals is secret, so the
    /// value stays in one place that is wiped when it goes out of scope.
    fn secret_chain(&self, key: Position, chain: usize, to: u32) -> Zeroizing<Node> {
        let mut value = self.wots_secret(key, chain);
        for step in 0..to {
            let address = key.address(Kind::WotsChain, [key.leaf, chain as u32, step]);
            *value = self.hashes.f(address, &value);
        }
        value
    }

    fn wots_public_key(&self, key: Position) -> Node {
        let endpoints: [Node; WOTS_CHAINS] =
            core::array::from_fn(|chain| *self.secret_chain(key, chain, WOTS_MAX_DIGIT));
        wots::compress_endpoints(&self.hashes, key, &endpoints)
    }

    /// Appends the one-time signature of `message` under the key at `key`, trying counters from
    /// zero until the digit sum qualifies. Parallel search always returns the smallest qualifying
    /// counter; a custom `sum_ok` runs serially so test predicates can inspect counters in order.
    /// A one-time key that released a second set of digits would be close to forgeable.
    ///
    /// Returns the time the search took by `stopwatch`, and how many counters a search in order
    /// tries.
    fn wots_sign(
        &self,
        key: Position,
        message: &Node,
        workers: usize,
        sum_ok: Option<&dyn Fn(usize, bool, u32) -> bool>,
        out: &mut &mut [u8],
        stopwatch: &mut Stopwatch,
    ) -> (u64, u32) {
        let search = wots::DigitSearch::new(&self.hashes.pk_seed, key, message);
        let serial = || {
            let rule = sum_ok.unwrap_or(&honest_counter);
            (0..=u32::MAX)
                .find_map(|counter| {
                    let counter = counter.to_be_bytes();
                    let (clear, sum, words) = search.try_counter(&counter);
                    rule(key.layer, clear, sum).then_some((counter, words))
                })
                .expect("one-time counter exhausted")
        };
        #[cfg(feature = "std")]
        let (counter, words) = if workers > 1 && sum_ok.is_none() {
            let (counter, words) = find_smallest_counter_parallel(workers, |counter| {
                let (clear, sum, words) = search.try_counter(&counter.to_be_bytes());
                honest_counter(key.layer, clear, sum).then_some(words)
            });
            (counter.to_be_bytes(), words)
        } else {
            serial()
        };
        #[cfg(not(feature = "std"))]
        let (counter, words) = {
            let _ = workers;
            serial()
        };
        let search_ns = stopwatch.lap();
        append(out, &counter);
        for (chain, digit) in wots::digits_from_words(&words).into_iter().enumerate() {
            append(out, &self.secret_chain(key, chain, digit)[..]);
        }
        (search_ns, u32::from_be_bytes(counter).saturating_add(1))
    }

    /// Build the live part of this tree, then fold in each omitted right sibling, timing each
    /// of the three with `stopwatch`.
    fn tree(
        &self,
        key: Position,
        workers: usize,
        stopwatch: &mut Stopwatch,
    ) -> (Levels, TreeTrace) {
        let full = HEIGHTS[key.layer];
        let live = match self.mode {
            KeyMode::Regular => LIVE_HEIGHTS[key.layer],
            KeyMode::Custody => full,
        };
        let leaves = self.leaves(key, live, workers);
        let leaves_ns = stopwatch.lap();
        let mut levels = merkle_levels(&self.hashes, leaves, |h, i| key.tree_node(h, i));
        let merkle_ns = stopwatch.lap();
        for h in live..full {
            let mut mac = KeyedBlake2b::new(&self.sk_prf[..], &self.public_key[..N]);
            mac.update(PRUNED_NODE_LABEL);
            mac.update(&key.tree_node(h as u32, 1));
            let pair = levels.last_mut().unwrap();
            let mut tag = [0; 64];
            mac.finalize_into(&mut tag);
            pair.push(tag[..N].try_into().unwrap());
            let parent = self
                .hashes
                .h(key.tree_node(h as u32 + 1, 0), &pair[0], &pair[1]);
            levels.push(vec![parent]);
        }
        let trace = TreeTrace {
            leaves_ns,
            merkle_ns,
            pruned_ns: stopwatch.lap(),
        };
        (levels, trace)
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

/// The rule an honest signer applies in every layer: the leading bit clear and the digits at
/// the required sum.
fn honest_counter(_layer: usize, clear: bool, sum: u32) -> bool {
    clear && sum == WOTS_DIGIT_SUM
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

/// The threads key setup and signing use by default: every available CPU.
#[cfg(feature = "std")]
fn default_workers() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// The threads key setup and signing use by default: one, without the standard library.
#[cfg(not(feature = "std"))]
fn default_workers() -> usize {
    1
}

/// A heap copy of a secret seed, written in place so that no stack temporary holds it.
fn boxed(secret: &Node) -> Box<Node> {
    let mut boxed = Box::new([0; N]);
    boxed.copy_from_slice(secret);
    boxed
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
    }
}

fn merkle_levels(
    hashes: &Hashes,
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
            .map(|(pair, index)| hashes.h(address_at(height, index), &pair[0], &pair[1]))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_fields_must_fit_in_the_remaining_space() {
        let mut candidate = [0; 4];
        let mut remaining = candidate.as_mut_slice();
        append(&mut remaining, &[1, 2]);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            append(&mut remaining, &[3, 4, 5]);
        }));
        assert!(result.is_err());
        assert_eq!(remaining, &[0, 0]);
        append(&mut remaining, &[3, 4]);
        assert!(remaining.is_empty());
        assert_eq!(candidate, [1, 2, 3, 4]);
    }

    #[test]
    fn key_generation_wipes_the_secret_if_the_first_clock_read_panics() {
        let mut secret = [0x55; 2 * N];
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            SigningKey::build(
                KeyMode::Regular,
                &mut secret,
                [0; N],
                default_workers,
                || panic!("clock failed"),
            )
        }));
        assert!(result.is_err());
        assert_eq!(secret, [0; 2 * N]);
    }

    /// Streaming a FORS tree gives the root and sibling path that building every level gives,
    /// for every leaf a signature can choose.
    #[test]
    fn streamed_fors_tree_matches_every_level_built() {
        let key = SigningKey::from_seed(KeyMode::Regular, [1; 2 * N], [3; N]);
        for (tree, index) in [(0, 0x1234_5678), (FORS_TREES - 1, 0xffff_ff00)] {
            let position = Position::new(0, index);
            let first = fors::first_leaf(tree);
            let leaves = (0..1 << FORS_HEIGHT)
                .map(|leaf| {
                    let secret = key.fors_secret(position, first, leaf);
                    key.hashes.f(position.fors_node(0, first + leaf), &secret)
                })
                .collect();
            let levels = merkle_levels(&key.hashes, leaves, |height, index| {
                position.fors_node(height, (first >> height) + index)
            });
            for chosen in 0..1 << FORS_HEIGHT {
                let (tree_root, path) = key.fors_tree(position, first, chosen);
                assert_eq!(tree_root, *root(&levels), "leaf {chosen}");
                assert!(
                    path.iter().eq(sibling_path(&levels, chosen)),
                    "leaf {chosen}"
                );
            }
        }
    }
}
