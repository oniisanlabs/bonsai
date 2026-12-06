//! Reference key generation and signing.
//!
//! Signing is deterministic: the same key and message always give the same signature. The
//! signer retains its prepared top tree and rebuilds the selected lower trees. It wipes its seeds on
//! drop but is not hardened against side channels or fault injection.
use crate::backend::{Backend, Hmac, Signer, State};
use crate::hash::{message_digest, Address, Hashes, Kind, MessageDigest, Node, Position};
use crate::params::{
    FORS_HEIGHT, FORS_PROOF_BYTES, FORS_TREES, HEIGHTS, KEY_LABEL, LIVE_HEIGHTS, MESSAGE_LABEL, N,
    PARAMETER_BLOCK, PRUNED_NODE_LABEL, PRUNED_POSITION_BITS, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
    WOTS_CHAINS, WOTS_DIGIT_SUM, WOTS_MAX_DIGIT,
};
#[cfg(feature = "trace")]
use crate::trace::KeygenTrace;
use crate::trace::{SignTrace, Stopwatch, TreeTrace};
use crate::{fors, wots};
use alloc::{vec, vec::Vec};
use zeroize::Zeroize;

/// HMAC-SHA512 on the signer's SHA-512 core.
type SignerHmac = Hmac<<Signer as Backend>::Long>;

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
    let parameters = <Signer as Backend>::Long::new().hash(&[&PARAMETER_BLOCK]);
    let derive = |role: u8| -> Node {
        let mut mac = SignerHmac::new(&key);
        mac.update(KEY_LABEL);
        mac.update(&[mode as u8, role]);
        mac.update(&parameters);
        mac.finalize()[..N].try_into().unwrap()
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
    /// Derives both `SK.seed` and `SK.prf` from the ordered pair (`first_secret`, `second_secret`)
    /// and the selected mode. Choose a fresh uniform public seed `pk_seed` for each
    /// key, or derive it with a keyed pseudorandom function on a path unique to that key.
    ///
    /// Regular setup builds 512 leaves. Custody setup, and signing in both modes, distribute
    /// their work across available CPUs when built with the default standard-library support.
    #[must_use]
    pub fn from_seeds(
        mode: KeyMode,
        first_secret: Node,
        second_secret: Node,
        pk_seed: Node,
    ) -> Self {
        let workers = default_workers();
        Self::build(mode, first_secret, second_secret, pk_seed, workers)
    }

    /// A process that already signs on several threads should pass one worker, so that concurrent
    /// calls do not compete for the same CPUs.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn from_seeds_with_workers(
        mode: KeyMode,
        first_secret: Node,
        second_secret: Node,
        pk_seed: Node,
        workers: usize,
    ) -> Self {
        Self::build(mode, first_secret, second_secret, pk_seed, workers)
    }

    /// [`Self::from_seeds`], also timing each phase of the key setup with `clock`, which
    /// returns nanoseconds. Gives the same key.
    #[cfg(feature = "trace")]
    #[must_use]
    pub fn from_seeds_traced(
        mode: KeyMode,
        first_secret: Node,
        second_secret: Node,
        pk_seed: Node,
        clock: &mut dyn FnMut() -> u64,
    ) -> (Self, KeygenTrace) {
        let workers = default_workers();
        let mut stopwatch = Stopwatch::new(clock);
        let (sk_seed, sk_prf) = derive_secrets(first_secret, second_secret, mode);
        let secrets_ns = stopwatch.lap();
        let (key, top) =
            Self::build_derived(mode, sk_seed, sk_prf, pk_seed, workers, &mut stopwatch);
        (key, KeygenTrace { secrets_ns, top })
    }

    pub(crate) fn build(
        mode: KeyMode,
        first_secret: Node,
        second_secret: Node,
        pk_seed: Node,
        workers: usize,
    ) -> Self {
        let workers = workers.max(1);
        let (sk_seed, sk_prf) = derive_secrets(first_secret, second_secret, mode);
        Self::build_derived(
            mode,
            sk_seed,
            sk_prf,
            pk_seed,
            workers,
            &mut Stopwatch::off(),
        )
        .0
    }

    /// Builds the key from the derived secret seeds, timing the top tree with `stopwatch`.
    fn build_derived(
        mode: KeyMode,
        sk_seed: Node,
        sk_prf: Node,
        pk_seed: Node,
        workers: usize,
        stopwatch: &mut Stopwatch,
    ) -> (Self, TreeTrace) {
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
        let workers = if mode == KeyMode::Custody { workers } else { 1 };
        let (levels, trace) = key.tree(top, workers, stopwatch);
        key.top = levels;
        key.public_key[N..].copy_from_slice(root(&key.top));
        (key, trace)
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
        let mut out = Vec::with_capacity(SIGNATURE_BYTES);
        out.extend(randomizer);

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
            out.extend(sibling_path(levels, key.leaf).flatten());
            signed = *root(levels);
            index = key.tree;
            trace.paths_ns += stopwatch.lap();
        }
        out.try_into().expect("the fields add up to a signature")
    }

    /// Tries counters from zero until the position belongs to the prepared top tree. The HMAC
    /// takes the message, so the randomizer depends on it through the secret key. The counter
    /// comes last, so the HMAC state after the message is computed once and each trial appends
    /// four bytes.
    /// Returns the randomizer, its message digest and how many randomizers it tried.
    fn randomizer(&self, message: &[u8]) -> (Node, MessageDigest, u32) {
        let mut mac = SignerHmac::new(&self.sk_prf);
        mac.update(&self.public_key[..N]);
        mac.update(MESSAGE_LABEL);
        mac.update(message);
        for counter in 0..=u32::MAX {
            let mut attempt = mac.clone();
            attempt.update(&counter.to_be_bytes());
            let tag = attempt.finalize();
            let mut randomizer = [0; N];
            randomizer.copy_from_slice(&tag[..N]);
            let digest = message_digest::<Signer>(&randomizer, &self.public_key, message);
            if digest.grind == 0
                && (self.mode == KeyMode::Custody || digest.index & PRUNED_POSITION_BITS == 0)
            {
                return (randomizer, digest, counter.saturating_add(1));
            }
        }
        unreachable!("randomizer counter exhausted")
    }

    /// Appends eighteen FORS proofs and returns the FORS public key.
    fn fors_sign(&self, digest: &MessageDigest, workers: usize, out: &mut Vec<u8>) -> Node {
        let key = Position::new(0, digest.index);
        let mut roots = [[0; N]; FORS_TREES];
        let proofs = out.len();
        out.resize(proofs + FORS_TREES * FORS_PROOF_BYTES, 0);
        let mut trees: Vec<_> = roots
            .iter_mut()
            .zip(out[proofs..].chunks_exact_mut(FORS_PROOF_BYTES))
            .collect();
        run_chunks(&mut trees, workers, |start, chunk| {
            for (offset, (root_slot, proof)) in chunk.iter_mut().enumerate() {
                let tree = start + offset;
                let first = fors::first_leaf(tree);
                let chosen = digest.fors_leaves[tree];
                let (tree_root, path) = self.fors_tree(key, first, chosen);
                proof[..N].copy_from_slice(&self.fors_secret(key, first, chosen));
                proof[N..].copy_from_slice(path.as_flattened());
                **root_slot = tree_root;
            }
        });
        fors::compress_roots(&self.hashes, key, &roots)
    }

    /// The secret value of leaf `leaf` of the FORS tree whose first leaf is `first`.
    fn fors_secret(&self, key: Position, first: u32, leaf: u32) -> Node {
        let address = key.address(Kind::ForsSecret, [key.leaf, 0, first + leaf]);
        self.hashes.f(address, &self.sk_seed)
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
                node = self.hashes.t(
                    key.fors_node(height as u32, (first >> height) + index),
                    &[waiting[height - 1], node],
                );
            }
        }
        (tree_root, path)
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
    ///
    /// Returns the time the search took by `stopwatch`, and how many counters a search in order
    /// tries.
    fn wots_sign(
        &self,
        key: Position,
        message: &Node,
        workers: usize,
        sum_ok: Option<&dyn Fn(usize, bool, u32) -> bool>,
        out: &mut Vec<u8>,
        stopwatch: &mut Stopwatch,
    ) -> (u64, u32) {
        let search = wots::DigitSearch::new(&self.hashes.pk_seed, key, message);
        let serial = |mut search: wots::DigitSearch| {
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
                let (clear, sum, words) = search.clone().try_counter(&counter.to_be_bytes());
                honest_counter(key.layer, clear, sum).then_some(words)
            });
            (counter.to_be_bytes(), words)
        } else {
            serial(search)
        };
        #[cfg(not(feature = "std"))]
        let (counter, words) = {
            let _ = workers;
            serial(search)
        };
        let search_ns = stopwatch.lap();
        out.extend(counter);
        for (chain, digit) in wots::digits_from_words(&words).into_iter().enumerate() {
            let secret = self.wots_secret(key, chain);
            out.extend(wots::chain(&self.hashes, key, chain, secret, 0, digit));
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
            let mut mac = SignerHmac::new(&self.sk_prf);
            mac.update(&self.public_key[..N]);
            mac.update(PRUNED_NODE_LABEL);
            mac.update(&key.tree_node(h as u32, 1));
            let pair = levels.last_mut().unwrap();
            pair.push(mac.finalize()[..N].try_into().unwrap());
            let parent = self.hashes.t(key.tree_node(h as u32 + 1, 0), pair);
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

#[cfg(test)]
mod streamed_fors_tests {
    use super::*;

    /// Streaming a FORS tree gives the root and sibling path that building every level gives,
    /// for every leaf a signature can choose.
    #[test]
    fn streamed_fors_tree_matches_every_level_built() {
        let key = SigningKey::from_seeds(KeyMode::Regular, [1; N], [2; N], [3; N]);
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
