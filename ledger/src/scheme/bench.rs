//! The Keystone Bonsai bench (`app_pq_bench` in keystone3-firmware) on a Ledger: its hash rows,
//! then regular key setup and signing, one phase per command so the host can time each. See
//! "Bench" in `docs/ledger.md`.
use super::{
    bits, find_randomizer, regular_seeds, tree_address, Key, Node, TreeHash, FORS_HEIGHT,
    FORS_TREES, HEIGHTS, LIVE_HEIGHT, LOWER_LIVE_HEIGHT, N, TOP_HEIGHT, TOTAL_HEIGHT, WOTS_BYTES,
    WOTS_CHAINS, WOTS_COUNTER_BYTES, WOTS_DIGIT_SUM, WOTS_STEPS,
};
use crate::address::{ForsTree, HashTree, WotsHash};
use crate::{fixture, AppSW};
use blake2::{Blake2b512, Blake2s256, Digest};
use core::cell::Cell;
use hybrid_array::Array;
use ledger_device_sdk::io::{ApduHeader, Comm, Command, CommandResponse};

/// The message the Keystone bench signs.
const MESSAGE: [u8; 32] = *b"keystone pq signature benchmark ";
/// Compressions in each stream row, and calls in the F and H rows.
const HASH_CALLS: u32 = 10_000;
/// Calls in the 53-node T row, nine compressions each.
const T53_CALLS: u32 = 1_000;
/// One-time public keys per command, so no command runs for more than a few seconds.
const LEAF_BATCH: usize = 32;
const TOP_LEAVES: usize = 1 << LIVE_HEIGHT;
const LOWER_LEAVES: usize = 1 << LOWER_LIVE_HEIGHT;
const LOWER_HEIGHT: usize = HEIGHTS[0] as usize;

/// The address of the node at `height` and `index` in the tree of `address`.
fn tree_node(address: &WotsHash, height: u32, index: u32) -> HashTree {
    let mut node = address.tree_adrs();
    node.tree_height.set(height);
    node.tree_index.set(index);
    node
}

/// Hash calls since the last reset, as the reference signer's `trace` feature counts them: F,
/// T, the BLAKE2b-512 blocks of T, digit hashes, message digests and H.
#[derive(Default)]
struct Counts([Cell<u32>; 6]);

const H: usize = 5;
const F: usize = 0;
const T: usize = 1;
const T_BLOCKS: usize = 2;
const DIGITS: usize = 3;
const MESSAGE_DIGESTS: usize = 4;

impl Counts {
    /// Adds `n` to counter `which`.
    fn add(&self, which: usize, n: u32) {
        self.0[which].set(self.0[which].get() + n);
    }

    /// Counts `calls` T calls over `nodes` nodes and their BLAKE2b-512 blocks after the seed block.
    fn t(&self, nodes: usize, calls: u32) {
        self.add(T, calls);
        self.add(T_BLOCKS, calls * (22 + nodes * N).div_ceil(128) as u32);
    }
}

/// Stream rows include finalization. Tree rows feed each result into the next input.
fn hash_row(row: u8, backend: u8, out: &mut [u8; 64]) -> usize {
    if row == 0 {
        let mut h = Blake2s256::new();
        for _ in 0..HASH_CALLS {
            h.update([0x5a; 64]);
        }
        return words(out, &h.finalize());
    }
    if row == 1 {
        let mut h = Blake2b512::new();
        for _ in 0..HASH_CALLS {
            h.update([0x5a; 128]);
        }
        return words(out, &h.finalize());
    }
    let hash = TreeHash::for_bench(&[0x5a; N], backend);
    let mut address = tree_address(0, 0);
    if row == 2 {
        let mut value = Array([0x3c; N]);
        for step in 0..HASH_CALLS {
            address.hash_adrs.set(step);
            value = hash.f(&address, &value);
        }
        return words(out, &value);
    }
    if row == 3 {
        let right = Array([0x3c; N]);
        let mut value = right;
        for index in 0..HASH_CALLS {
            value = hash.h(&tree_node(&address, 1, index), &value, &right);
        }
        return words(out, &value);
    }
    let mut input = [0x3c; WOTS_CHAINS * N];
    for index in 0..T53_CALLS {
        let value = hash.t(&tree_node(&address, 1, index), &input);
        input[..N].copy_from_slice(&value);
    }
    words(out, &input[..N])
}

/// Copies `bytes` to the start of `out` and returns their length.
fn words(out: &mut [u8; 64], bytes: &[u8]) -> usize {
    out[..bytes.len()].copy_from_slice(bytes);
    bytes.len()
}

/// The next piece of key setup or signing. Each STEP runs one.
#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Secrets,
    /// One batch of one-time public keys of the top tree (layer 2) or a lower tree.
    Leaves {
        layer: u8,
        batch: u8,
    },
    Merkle(u8),
    Pruned(u8),
    Randomizer,
    Fors(u8),
    Search(u8),
    Chains(u8),
    Path(u8),
    Done,
}

impl Phase {
    /// The phase after this one. Key setup ends with the top tree's derived siblings; signing
    /// ends with the top layer's path.
    fn next(self) -> Self {
        use Phase::*;
        let batches = |layer: u8| {
            let leaves = if layer == 2 { TOP_LEAVES } else { LOWER_LEAVES };
            (leaves / LEAF_BATCH) as u8
        };
        match self {
            Secrets => Leaves { layer: 2, batch: 0 },
            Leaves { layer, batch } if batch + 1 < batches(layer) => Leaves {
                layer,
                batch: batch + 1,
            },
            Leaves { layer, .. } => Merkle(layer),
            Merkle(layer) => Pruned(layer),
            Pruned(2) | Path(2) | Done => Done,
            Pruned(layer) => Path(layer),
            Randomizer => Fors(0),
            Fors(tree) if usize::from(tree) + 1 < FORS_TREES => Fors(tree + 1),
            Fors(_) => Search(0),
            Search(layer) => Chains(layer),
            Chains(2) => Path(2),
            Chains(layer) => Leaves { layer, batch: 0 },
            Path(layer) => Search(layer + 1),
        }
    }

    /// The phase and its layer or FORS tree, as the host reads them from a STEP reply.
    fn code(self) -> [u8; 2] {
        use Phase::*;
        match self {
            Secrets => [0, 0],
            Leaves { layer, .. } => [1, layer],
            Merkle(layer) => [2, layer],
            Pruned(layer) => [3, layer],
            Randomizer => [4, 0],
            Fors(tree) => [5, tree],
            Search(layer) => [6, layer],
            Chains(layer) => [7, layer],
            Path(layer) => [8, layer],
            Done => [0xff, 0],
        }
    }
}

/// The arrays of a key and a signature in progress, most of the app's memory. They live in a
/// zeroed static, so the linker counts them against the device's RAM.
struct Buffers {
    /// Every level of the live top tree, leaves first. Level `h` starts at [`top_level`].
    top: [Node; 2 * TOP_LEAVES - 1],
    /// The derived right siblings above the live top tree, lowest first.
    top_pruned: [Node; TOP_HEIGHT - LIVE_HEIGHT],
    roots: [Node; FORS_TREES],
    /// The lower tree being rebuilt: its live leaves, then each level in place.
    tree: [Node; LOWER_LEAVES],
    /// The lower tree's path, lowest sibling first.
    path: [Node; LOWER_HEIGHT],
    /// What the last STEP added to the signature.
    out: [u8; WOTS_BYTES],
}

static mut BUFFERS: Buffers = Buffers {
    top: [Array([0; N]); 2 * TOP_LEAVES - 1],
    top_pruned: [Array([0; N]); TOP_HEIGHT - LIVE_HEIGHT],
    roots: [Array([0; N]); FORS_TREES],
    tree: [Array([0; N]); LOWER_LEAVES],
    path: [Array([0; N]); LOWER_HEIGHT],
    out: [0; WOTS_BYTES],
};

/// Where level `height` of the live top tree starts in [`Buffers::top`].
fn top_level(height: usize) -> usize {
    2 * TOP_LEAVES - (2 * TOP_LEAVES >> height)
}

/// Hashes the 1,024 leaves of a FORS tree into a stack of subtree roots, writes the siblings of
/// leaf `chosen` to `path`, lowest first, and returns the root. `leaf` makes leaf `i`, `parent`
/// joins two nodes into the node at a height and an index, and `bytes` encodes a node.
fn fors_root<V: Copy + Default>(
    chosen: u32,
    path: &mut [u8],
    mut leaf: impl FnMut(u32) -> V,
    mut parent: impl FnMut(u32, u32, &V, &V) -> V,
    bytes: impl Fn(&V) -> Node,
) -> V {
    let mut stack = [V::default(); FORS_HEIGHT as usize + 1];
    let mut depth = 0;
    for i in 0..1 << FORS_HEIGHT {
        let mut node = leaf(i);
        // While the node is a right child, join it with the subtree root on its left.
        let (mut z, mut index) = (0, i);
        loop {
            if index == (chosen >> z) ^ 1 {
                path[z * N..(z + 1) * N].copy_from_slice(&bytes(&node));
            }
            if index & 1 == 0 {
                break;
            }
            depth -= 1;
            z += 1;
            index >>= 1;
            node = parent(z as u32, index, &stack[depth], &node);
        }
        stack[depth] = node;
        depth += 1;
    }
    stack[0]
}

/// A key being set up or used, and the state of the signature in progress.
struct Signer {
    /// The key as the signer keeps it. Its root is set once key setup is done.
    key: Key,
    counts: Counts,
    iteration: u32,
    phase: Phase,
    /// Randomizers tried, then counters tried in each layer.
    tries: [u32; 4],
    digest: [u8; 31],
    /// Position of the one-time key that signs next, and the node it signs.
    index: u32,
    signed: Node,
    counter: u32,
    digits: [u8; WOTS_CHAINS],
    /// Bytes of [`Buffers::out`] from the last STEP, and how many READ has sent.
    out_len: usize,
    sent: usize,
}

impl Signer {
    /// Starts key setup for one Keystone bench iteration in `slot`, replacing any earlier key.
    #[inline(never)]
    fn start(slot: &mut Option<Self>, iteration: u32, backend: u8) {
        let pk_seed = fixture::public_seed(iteration);
        *slot = Some(Self {
            key: Key {
                sk_seed: Node::default(),
                sk_prf: Node::default(),
                pk_seed: Array(pk_seed),
                root: Node::default(),
                hash: TreeHash::for_bench(&pk_seed, backend),
            },
            counts: Counts::default(),
            iteration,
            phase: Phase::Secrets,
            tries: [0; 4],
            digest: [0; 31],
            index: 0,
            signed: Node::default(),
            counter: 0,
            digits: [0; WOTS_CHAINS],
            out_len: 0,
            sent: 0,
        });
    }

    /// Starts signing the Keystone bench message, once key setup or a signature is done.
    fn start_signing(&mut self) -> Option<()> {
        (self.phase == Phase::Done).then_some(())?;
        self.counts = Counts::default();
        self.phase = Phase::Randomizer;
        self.out_len = 0;
        self.sent = 0;
        Some(())
    }

    /// Runs the next phase and returns its code, and whether more phases follow.
    #[inline(never)]
    fn step(&mut self, b: &mut Buffers) -> Option<[u8; 3]> {
        let phase = self.phase;
        // A refused STEP leaves the last phase's output to read.
        if phase == Phase::Done {
            return None;
        }
        self.out_len = 0;
        self.sent = 0;
        match phase {
            Phase::Secrets => {
                (self.key.sk_seed, self.key.sk_prf) =
                    regular_seeds(fixture::secret(self.iteration));
            }
            Phase::Leaves { layer, batch } => {
                let mut address = self.wots_address(layer.into());
                let leaves = if layer == 2 {
                    &mut b.top[..TOP_LEAVES]
                } else {
                    &mut b.tree[..]
                };
                let first = usize::from(batch) * LEAF_BATCH;
                for (leaf, slot) in (first as u32..).zip(&mut leaves[first..first + LEAF_BATCH]) {
                    address.key_pair_adrs.set(leaf);
                    *slot = self.wots_public_key(&address);
                }
            }
            Phase::Merkle(2) => {
                let address = self.wots_address(2);
                for height in 0..LIVE_HEIGHT {
                    let (below, above) = (top_level(height), top_level(height + 1));
                    for i in 0..TOP_LEAVES >> (height + 1) {
                        let pair = (&b.top[below + 2 * i], &b.top[below + 2 * i + 1]);
                        b.top[above + i] = self.parent(&address, height + 1, i, pair.0, pair.1);
                    }
                }
            }
            Phase::Merkle(layer) => {
                let address = self.wots_address(layer.into());
                let leaf = address.key_pair_adrs.get() as usize;
                for height in 0..LOWER_LIVE_HEIGHT as usize {
                    b.path[height] = b.tree[(leaf >> height) ^ 1];
                    for i in 0..LOWER_LEAVES >> (height + 1) {
                        let pair = (&b.tree[2 * i], &b.tree[2 * i + 1]);
                        b.tree[i] = self.parent(&address, height + 1, i, pair.0, pair.1);
                    }
                }
            }
            Phase::Pruned(2) => {
                let address = self.wots_address(2);
                let mut node = b.top[top_level(LIVE_HEIGHT)];
                for (height, slot) in (LIVE_HEIGHT..).zip(&mut b.top_pruned) {
                    *slot = self.key.surrogate(&address, height);
                    node = self.parent(&address, height + 1, 0, &node, slot);
                }
                self.key.root = node;
            }
            Phase::Pruned(layer) => {
                let address = self.wots_address(layer.into());
                let live = LOWER_LIVE_HEIGHT as usize;
                b.path[live] = self.key.surrogate(&address, live);
                // The layer's signature is done, so the root is what the next layer signs.
                self.signed = self.parent(&address, live + 1, 0, &b.tree[0], &b.path[live]);
            }
            Phase::Randomizer => {
                let (randomizer, digest, tries) = self.randomizer();
                self.digest = digest;
                self.tries[0] = tries;
                let fors_bits = FORS_TREES * FORS_HEIGHT as usize;
                self.index = bits(&digest, fors_bits, TOTAL_HEIGHT as usize);
                b.out[..N].copy_from_slice(&randomizer);
                self.out_len = N;
            }
            Phase::Fors(tree) => self.fors(tree.into(), b),
            Phase::Search(layer) => {
                let (counter, digits) = self.digit_search(layer.into());
                self.counter = counter;
                self.digits = digits.map(|digit| digit as u8);
                self.tries[1 + usize::from(layer)] = counter + 1;
            }
            Phase::Chains(layer) => {
                self.chains(layer.into(), &mut b.out);
                self.out_len = WOTS_BYTES;
            }
            Phase::Path(layer) => {
                let (tree, leaf) = self.position(layer.into());
                let siblings = b.out.chunks_exact_mut(N);
                if layer == 2 {
                    for (height, slot) in siblings.take(TOP_HEIGHT).enumerate() {
                        slot.copy_from_slice(match height.checked_sub(LIVE_HEIGHT) {
                            Some(i) => &b.top_pruned[i],
                            None => &b.top[top_level(height) + ((leaf as usize >> height) ^ 1)],
                        });
                    }
                    self.out_len = TOP_HEIGHT * N;
                } else {
                    for (slot, sibling) in siblings.zip(&b.path) {
                        slot.copy_from_slice(sibling);
                    }
                    self.out_len = LOWER_HEIGHT * N;
                }
                self.index = tree;
            }
            Phase::Done => unreachable!(),
        }
        self.phase = phase.next();
        let [code, arg] = phase.code();
        Some([code, arg, u8::from(self.phase != Phase::Done)])
    }

    /// The tree and the leaf in it of the one-time key that signs in `layer`.
    fn position(&self, layer: usize) -> (u32, u32) {
        let height = HEIGHTS[layer];
        (self.index >> height, self.index & ((1 << height) - 1))
    }

    /// The address of the one-time key that signs in `layer`.
    fn wots_address(&self, layer: usize) -> WotsHash {
        let (tree, leaf) = self.position(layer);
        let mut address = tree_address(layer as u32, tree);
        address.key_pair_adrs.set(leaf);
        address
    }

    /// The public leaf of the one-time key at `address`.
    // Like the other large frames here, kept out of line so it takes stack only while it runs.
    #[inline(never)]
    fn wots_public_key(&self, address: &WotsHash) -> Node {
        self.counts.add(F, WOTS_CHAINS as u32 * (WOTS_STEPS + 1));
        self.counts.t(WOTS_CHAINS, 1);
        self.key.wots_public_key(address)
    }

    /// The node at `height` and `index` in the tree of `address`, from its two children.
    fn parent(
        &self,
        address: &WotsHash,
        height: usize,
        index: usize,
        left: &Node,
        right: &Node,
    ) -> Node {
        self.counts.add(H, 1);
        let (height, index) = (height as u32, index as u32);
        self.key.parent(address, height, index, left, right)
    }

    /// Tries randomizers from counter zero until the position lies in the live subtrees.
    /// Returns the randomizer, the start of its digest and how many were tried.
    #[inline(never)]
    fn randomizer(&self) -> ([u8; N], [u8; 31], u32) {
        let (sk_prf, pk_seed, root) = (&self.key.sk_prf.0, &self.key.pk_seed.0, &self.key.root.0);
        let mut message = MESSAGE;
        message[28..].copy_from_slice(&self.iteration.to_be_bytes());
        let found = find_randomizer(sk_prf, pk_seed, root, &message);
        let found = found.expect("randomizer counter exhausted");
        self.counts.add(MESSAGE_DIGESTS, found.2);
        found
    }

    /// Signs with FORS tree `number`: writes the secret of its chosen leaf, derived again after
    /// the tree as the reference signer does, then that leaf's path. After the last tree,
    /// compresses the roots into the node layer 0 signs.
    #[inline(never)]
    fn fors(&mut self, number: usize, b: &mut Buffers) {
        let height = FORS_HEIGHT as usize;
        let chosen = bits(&self.digest, number * height, height);
        // FORS nodes are numbered across all FORS trees.
        let first = (number as u32) << FORS_HEIGHT;
        let (tree, leaf) = self.position(0);
        let address = ForsTree::new(tree.into(), leaf);
        let (secret_out, path) = b.out.split_at_mut(N);
        self.counts.add(F, (2 << FORS_HEIGHT) + 1);
        self.counts.add(H, (1 << FORS_HEIGHT) - 1);
        b.roots[number] = {
            let hash = &self.key.hash;
            let secret = |i: u32| {
                let mut secret = address.prf_adrs();
                secret.tree_index.set(first + i);
                hash.f(&secret, &self.key.sk_seed)
            };
            let (mut leaves, mut parents) = (address.clone(), address.clone());
            let root = fors_root(
                chosen,
                path,
                |i| {
                    leaves.tree_index.set(first + i);
                    hash.f(&leaves, &secret(i))
                },
                |height, index, left, right| {
                    parents.tree_height.set(height);
                    parents.tree_index.set((first >> height) + index);
                    hash.h(&parents, left, right)
                },
                |node| *node,
            );
            secret_out.copy_from_slice(&secret(chosen));
            root
        };
        self.out_len = (1 + height) * N;
        if number + 1 == FORS_TREES {
            self.counts.t(FORS_TREES, 1);
            let address = address.fors_roots();
            self.signed = self
                .key
                .hash
                .t(&address, b.roots.map(|root| root.0).as_flattened());
        }
    }

    /// Tries one-time counters from zero for the node `layer` signs. Returns the counter and the
    /// digits.
    #[inline(never)]
    fn digit_search(&self, layer: usize) -> (u32, [u32; WOTS_CHAINS]) {
        let address = self.wots_address(layer);
        let found = self.key.digit_search(&address, &self.signed);
        let (counter, digits) = found.expect("one-time counter exhausted");
        self.counts.add(DIGITS, counter + 1);
        (counter, digits)
    }

    /// Writes the one-time signature in `layer` to `out`: the counter, then each chain walked
    /// from its secret as many steps as its digit.
    #[inline(never)]
    fn chains(&self, layer: usize, out: &mut [u8]) {
        let address = self.wots_address(layer);
        out[..WOTS_COUNTER_BYTES].copy_from_slice(&self.counter.to_be_bytes());
        self.counts.add(F, WOTS_CHAINS as u32 + WOTS_DIGIT_SUM);
        let values = out[WOTS_COUNTER_BYTES..WOTS_BYTES].chunks_exact_mut(N);
        let digits = self.digits.iter().map(|&digit| u32::from(digit));
        let hash = &self.key.hash;
        for ((chain, slot), digit) in (0..).zip(values).zip(digits) {
            let secret = hash.wots_secret(&address, chain, &self.key.sk_seed);
            slot.copy_from_slice(&hash.chain(&address, chain, secret, 0..digit));
        }
    }
}

/// Bench commands, all with CLA 0xE0. See `host/bench_ledger.py`.
enum Instruction {
    /// Does nothing, so the host can time a bare exchange.
    Nop,
    /// Runs hash row P1 (0 to 4).
    Hash {
        row: u8,
        backend: u8,
    },
    Keygen(u8),
    /// Starts signing with the key just set up.
    Sign,
    /// Runs the next phase. Replies with its code, its layer or tree, and whether more follow.
    Step,
    /// Reads the next piece of what the last phase added to the signature. Empty at the end.
    Read,
    /// Replies with 80 bytes containing the public key, six hash counters and four try counts.
    Info,
    /// Compare both full chaining values on caller-supplied public F and H inputs.
    Compression,
}

impl TryFrom<ApduHeader> for Instruction {
    type Error = AppSW;

    fn try_from(header: ApduHeader) -> Result<Self, AppSW> {
        match (header.ins, header.p1, header.p2) {
            (0x40, 0, 0) => Ok(Instruction::Nop),
            (0x41, row @ 0..=4, backend @ 0..=3) => Ok(Instruction::Hash { row, backend }),
            (0x42, 0, backend @ 0..=3) => Ok(Instruction::Keygen(backend)),
            (0x43, 0, 0) => Ok(Instruction::Sign),
            (0x44, 0, 0) => Ok(Instruction::Step),
            (0x45, 0, 0) => Ok(Instruction::Read),
            (0x46, 0, 0) => Ok(Instruction::Info),
            (0x47, 0, 0) => Ok(Instruction::Compression),
            (0x40..=0x47, _, _) => Err(AppSW::WrongP1P2),
            _ => Err(AppSW::InsNotSupported),
        }
    }
}

/// Serves bench commands until the app exits.
pub fn serve(comm: &mut Comm) -> ! {
    // SAFETY: this function never returns and is the only code that names BUFFERS, so this is
    // the only reference to it.
    let buffers = unsafe { &mut *core::ptr::addr_of_mut!(BUFFERS) };
    let mut signer = None;
    loop {
        let command = comm.next_command();
        let ins = match command.decode::<Instruction>() {
            Ok(ins) => ins,
            Err(sw) => {
                let _ = comm.send(&[], sw);
                continue;
            }
        };
        match handle(command, ins, &mut signer, buffers) {
            Ok(response) => {
                let _ = response.send(AppSW::Ok);
            }
            Err(sw) => {
                let _ = comm.send(&[], sw);
            }
        }
    }
}

/// Runs one command and stages its reply.
#[inline(never)]
fn handle<'a>(
    command: Command<'a>,
    ins: Instruction,
    signer: &mut Option<Signer>,
    buffers: &mut Buffers,
) -> Result<CommandResponse<'a>, AppSW> {
    let data = command.get_data();
    let iteration = match ins {
        Instruction::Keygen(_) => {
            u32::from_be_bytes(data.try_into().map_err(|_| AppSW::WrongApduLength)?)
        }
        Instruction::Compression => {
            if !matches!(data.len(), 62 | 82) {
                return Err(AppSW::WrongApduLength);
            }
            let states = super::fast::compression_states(data);
            let mut response = command.into_response();
            response.append(states.as_flattened())?;
            return Ok(response);
        }
        _ if !data.is_empty() => return Err(AppSW::WrongApduLength),
        _ => 0,
    };
    let mut response = command.into_response();
    match ins {
        Instruction::Compression => unreachable!(),
        Instruction::Nop => {}
        Instruction::Hash { row, backend } => {
            let mut out = [0; 64];
            let len = hash_row(row, backend, &mut out);
            response.append(&out[..len])?;
        }
        Instruction::Keygen(backend) => Signer::start(signer, iteration, backend),
        Instruction::Sign => {
            signer
                .as_mut()
                .and_then(Signer::start_signing)
                .ok_or(AppSW::NotReady)?;
        }
        Instruction::Step => {
            let signer = signer.as_mut().ok_or(AppSW::NotReady)?;
            response.append(&signer.step(buffers).ok_or(AppSW::NotReady)?)?;
        }
        Instruction::Read => {
            let signer = signer.as_mut().ok_or(AppSW::NotReady)?;
            let end = signer.out_len.min(signer.sent + 255);
            response.append(&buffers.out[signer.sent..end])?;
            signer.sent = end;
        }
        Instruction::Info => {
            let signer = signer.as_ref().filter(|signer| signer.phase == Phase::Done);
            let signer = signer.ok_or(AppSW::NotReady)?;
            response.append(&signer.key.public_key())?;
            for counter in &signer.counts.0 {
                response.append(&counter.get().to_be_bytes())?;
            }
            for tries in signer.tries {
                response.append(&tries.to_be_bytes())?;
            }
        }
    }
    Ok(response)
}

impl TreeHash {
    fn for_bench(seed: &[u8; N], backend: u8) -> Self {
        Self::with_short(seed, super::fast::Short::for_bench(backend, seed))
    }
}
