# Bonsai specification

Bonsai (ZPQ-B2SB-160) is a hash-based post-quantum signature scheme proposed for Zcash transparent outputs.
It is a 160-bit-secure variant of SLH-DSA (standardized in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) catering to blockchain-orientated (sometimes Zcash-specific) constraints.

Bonsai keeps the basic SPHINCS architecture (FORS + XMSS hypertree), but makes three major changes:

- **WOTS+C**: replaces WOTS+ checksum chains with fixed-sum digit constraint, enforced through counter grinding.
- **Blockchain-aware parameter and hash function choices**: retunes the security parameters, including the FORS configuration and signing budget, to target a shorter key lifetime, smaller signature, and cheaper verification.
- **Hypertree pruning**: (optionally) allows regular wallets to store only a fraction of the one-time keys, reducing key-generation time and storage requirements at the cost of additional signing-time randomizer grinding.

The [parameter study](https://bonsai.zakura.com/#why) gives the reasoning and data behind each change, and [section 8](#8-relationship-to-fips-205) summarizes the differences from FIPS 205. The [security notes](security.md) describe the assumptions and modeled signing budgets.

## 1. Overview

This section describes Bonsai as a set of changes to SLH-DSA. It assumes that you know FIPS 205. The figure shows the full structure. Each subsection then examines one part, from the message digest up to the top tree. Each subsection uses one formula or bit layout as its anchor.

```
                        PK.root
                           /\
                          /  \
                         /    \
                        /      \
  layer 2              / h'=16  \
                      /#_________\                path       320 B
                       o                          WOTS+C   1,064 B
                       |
                       /\
                      /  \
                     /    \
  layer 1           / h'=8 \
                   /####____\                     path       160 B
                     o                            WOTS+C   1,064 B
                     |
                     /\
                    /  \
                   /    \
  layer 0         / h'=8 \
                 /####____\                       path       160 B
                   o                              WOTS+C   1,064 B
                   |
                FORS pk
                   |
     +---------+---+-----+----------------+
     |         |         |                |
     /\        /\        /\               /\
    /  \      /  \      /  \             /  \
   /a=10\    /a=10\    /a=10\   ...     /a=10\
  /______\  /______\  /______\         /______\   FORS     3,960 B
  |<------------- k = 18 trees -------------->|

  # leaves that a regular key builds      o one-time key on the signing path
```

Each triangle shows its height. The right column gives the bytes that each part adds to a signature. With the randomizer `R`, the parts sum to 7,812 bytes:

```
  R                                       20 B
  FORS      (18 x 10 + 18) x 20   =    3,960 B    18 paths of 10 nodes
                                                  and 18 revealed secrets
  paths     (16 + 8 + 8) x 20     =      640 B    one path for each layer
  WOTS+C    3 x 1,064             =    3,192 B    one signature for each layer
                                     ---------
  signature                            7,812 B
```

### 1.1 Keys, randomizer and digest

```
  PK = S || PK.root                                                20 + 20 B
  R  = first20(BLAKE2b-512(key = SK.prf, S || message label || M || be32(c)))
  I  = BLAKE2b-512(message label || R || PK || M)
  D  = BLAKE2b-512(digest label || R || S || I || four zero bytes)
```

The public key `PK` has two parts: the public seed `S` and the root `PK.root` of the top tree. Each hash output is truncated to $n = 20$ bytes.

The randomizer `R` is a hash of the message `M`, keyed by the secret `SK.prf`. It is deterministic. A regular signer increments the counter `c` to get a different `R` ([section 1.4](#14-pruned-regular-keys)).

The digest `D` follows `H_msg` of FIPS 205. It has two stages: `R`, `PK` and `M` go into `I`, then `I` goes into `D`. Each stage starts with its own label. There is no pre-hash of `M`.

The hypertree has a total height of $h = 32$, so it has $2^{32}$ bottom leaves. Each bottom leaf signs one FORS public key. Thus a key has $2^{32}$ FORS instances, and `D` selects one of them.

The signer does not store FORS secrets or one-time secrets. Each secret is a hash of `SK.seed` and an address that gives its layer, tree, leaf and index. The signer computes only the secrets that the current signature needs.

### 1.2 The digest

```
    |<------------ 180 bits ------------>|<----- 32 bits ----->|
    +-------+-------+-- ... --+----------+---------------------+---------
    |  i_0  |  i_1  |         |   i_17   |          J          | unused
    +-------+-------+-- ... --+----------+---------------------+---------
    0       10      20        170        180                   212
```

`D` has 512 bits. Signing reads the first 212 bits, most significant bit first in each byte:

- Bits 0 to 179 are the message that FORS signs. They are $k = 18$ indices, `i_0` to `i_17`, of $a = 10$ bits each. Index `i_t` selects one leaf in FORS tree `t`.
- Bits 180 to 211 are the position `J`. `J` selects one FORS instance and one path through the hypertree.
- Bonsai does not use bits 212 to 511. There is no grinding field.

FORS is the same as in FIPS 205. Only $k$ and $a$ change.

### 1.3 The hypertree

The hypertree has three XMSS layers. From the top, their heights are 16, 8 and 8. SLH-DSA-SHA2-128s and SLH-DSA-SHA2-192s use seven layers of height 9. The digest slice `J` ([section 1.2](#12-the-digest)) gives the leaf index for each layer, and the bits above a leaf index give its tree:

```
     31                           16 15            8 7             0
    +-------------------------------+---------------+---------------+
    |     leaf in layer 2 (top)     | leaf, layer 1 | leaf, layer 0 |
    +-------------------------------+---------------+---------------+
    |<----- tree in layer 1 ------>|
    |<------------- tree in layer 0 -------------->|
```

At each layer, the one-time key at the selected leaf signs one node. At layer 0, this node is the FORS public key. At layers 1 and 2, it is the root of the tree below. The signer builds the top tree once, at key generation. It builds a lower tree each time that a signature uses it. For this reason, the lower trees are short.

The one-time signature is WOTS+C with base $w = 8$. WOTS+C changes one part of WOTS+: the checksum. WOTS+ signs $\ell_1$ base-$w$ digits $d_i$ of a node. A forger can hash a revealed chain value further, which raises its digit. To stop this, WOTS+ also signs a checksum in $\ell_2$ more chains:

```math
\mathrm{csum} = \sum_{i=0}^{\ell_1 - 1} (w - 1 - d_i)
```

A raised digit lowers the checksum, and to lower a checksum digit needs a hash preimage. With $n = 20$ and $w = 8$, $\ell_1 = \lceil 160 / 3 \rceil = 54$ and $\ell_2 = \lfloor \log_2(54 \cdot 7) / 3 \rfloor + 1 = 3$.

WOTS+C removes the $\ell_2$ checksum chains. To sign a node, the signer hashes the node with a 4-byte counter into a 160-bit digit hash `G`. The leading bit of `G` must be zero, so 159 bits remain: $\ell_1 - 1 = 53$ digits $d_0, \dots, d_{52}$. The digits must also have a fixed sum:

```math
\sum_{i=0}^{52} d_i = 232
```

The signer increments the counter until `G` meets both conditions. A forger who raises one digit must lower a different digit, which needs a hash preimage. Thus the checksum is not necessary. This trades signing time for a smaller signature:

```math
1064 = \underbrace{4}_{\text{counter}} + (\ell_1 - 1) \cdot 20
```

WOTS+ with the same parameters uses $(\ell_1 + \ell_2) \cdot 20 = 1140$ bytes. The verifier checks both conditions in place of the checksum.

Every node is 20 bytes. Bonsai computes each node with BLAKE2s-256 or BLAKE2b-512, truncated to 20 bytes. The figure shows which function computes which node, and how many nodes it hashes:

```
                          node                   input                   hash
                          ---------------------  ----------------------  -----------
  XMSS, at each layer
            root
            /  \          XMSS tree node         left and right child    BLAKE2s-256
          ..    ..
         /  \
     leaf    ..           XMSS leaf = WOTS+C pk  53 chain ends           BLAKE2b-512
       |                                         (53 Winternitz chains)
  +----+----+- .. -+
  ^    ^    ^      ^      WOTS+C chain value     previous chain value    BLAKE2s-256
  |    |    |      |
  o    o    o      o      WOTS+C sk              SK.seed                 BLAKE2s-256

  FORS, at each position
      FORS pk             FORS pk                18 FORS tree roots      BLAKE2b-512
         |                                       (k = 18 trees)
  +------+------+
  /\     /\ ..  /\
 /  \   /  \   /  \       FORS tree node         left and right child    BLAKE2s-256
/____\ /____\ /____\      FORS leaf              FORS sk                 BLAKE2s-256
  o      o      o         FORS sk                SK.seed                 BLAKE2s-256
```

The number of input nodes decides the function:

**Rule: a hash uses BLAKE2s-256 only if its address and all its input nodes fit in one 64-byte block after the `S` block. That allows at most two nodes. A hash of more nodes uses BLAKE2b-512.**

As in FIPS 205, each input starts with one block that holds only the public seed `S` and zeros. The address takes 22 bytes, and two nodes take 40 bytes. These 62 bytes fit in the next 64-byte block, which is the last. Thus no intermediate hash state depends on a node.

With three or more nodes, the input spans several blocks, and the intermediate states depend on the nodes. Two inputs that collide in an intermediate state and have the same remaining bytes give the same output. A 256-bit state allows this collision in about $2^{128}$ work, below the 160-bit target. The 512-bit state of BLAKE2b-512 prevents it ([security notes](security.md#key-separation-and-message-hashing)). Only the two public-key hashes, of 18 and 53 nodes, are in this group.

FIPS 205 uses SHA-512 for parents at categories 3 and 5. Under the rule, Bonsai uses BLAKE2s-256 for parents.

### 1.4 Pruned regular keys

```
     31         25 24             16   14          8   6           0
    +-------------+-----------------+-+-------------+-+-------------+
    |0 0 0 0 0 0 0|      9 bits     |0|    7 bits   |0|    7 bits   |
    +-------------+-----------------+-+-------------+-+-------------+
      bits 31-25, 15 and 7 must be zero: (J & 0xFE008080) == 0
```

Key generation must compute `PK.root`. For a full top tree, it must build all $2^{16}$ one-time public keys. On a Nano S Plus, this would take about 20 minutes, and the leaves would use 1.3 MB of storage.

Bonsai has two key modes. A custody key builds the full trees. A regular key builds only a slice of each tree:

- In the top tree, it builds leaves 0 to 511, which is $2^9$ of $2^{16}$. It derives the 7 right siblings above them from `SK.prf`.
- In each lower tree, it builds leaves 0 to 127, which is $2^7$ of $2^8$. It derives 1 right sibling.

[Section 4](#4-key-generation) gives the derivation. A position is usable only if its leaf is in the built slice at each layer. Thus bits 31 to 25, 15 and 7 of `J` must be zero.

A regular signer increments the randomizer counter `c` ([section 1.1](#11-keys-randomizer-and-digest)) until `J` is usable. The expected number of tries is $2^{16-9} \cdot 2 \cdot 2 = 2^9 = 512$.

In exchange, key generation builds $2^7 = 128$ times fewer top keys. It takes about 9.6 s on a Nano S Plus ([measurements](measurements.md#blake2s-parents-in-fors-and-xmss)), and the top leaves use 10 KB. Derived siblings look like all other path nodes, so pruning does not change the verifier.

The cost is lifetime. A regular key signs at $2^{23}$ positions, not $2^{32}$, and its budget is $2^{21}$ signatures. A custody key accepts the first `R`, and its budget is $2^{28}$ signatures.

## 2. Parameters

| Parameter | Value |
| --- | --- |
| Node, secret and seed size | 20 bytes |
| FORS | 18 trees of height 10 |
| XMSS heights | 16, 8, 8 from the top, 32 levels in all |
| Regular live heights | 9, 7, 7 from the top (512, 128, 128 leaves per tree) |
| Grinding bits | 0 |
| One-time signature | 53 base-8 digits, seven steps per chain, leading digest bit zero and digit sum 232 |
| Counter per layer | 4 bytes, big-endian |
| Message label | ASCII `ZPQ-B2SB-160/FORS/v1` |
| Digest label | ASCII `ZPQ-B2SB-160/DGST/v1` |
| Digit label | ASCII `ZPQ-B2SB-160/WOTS/v1` |
| Derived sibling label | ASCII `ZPQ-B2SB-160/pruned-node/v1` |
| Key label | ASCII `ZPQ-B2SB-160/key/v1` |
| Public key | 40 bytes |
| Signature | 20 + 18 × 220 + 3 × 1,064 + 32 × 20 = 7,812 bytes |

All ASCII labels in this specification are literal bytes without a terminator.

## 3. Hashes and addresses

Use [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693) sequential BLAKE2s with a 32-byte digest and BLAKE2b with a 64-byte digest. Use their default parameters without salt or personalization. Take the first 20 bytes of the serialized digest only where specified. Configuring a 20-byte output would change the function. Calls are unkeyed unless a key is specified. For keyed calls, encode the exact key length in the BLAKE2 parameter word and process the zero-padded key as the first block. All keyed messages here are nonempty.

The padded public seed is a full nonfinal input block. An implementation may cache its state including the byte counter. Finalize the last block exactly once, even for the 128-byte second digest stage.

`||` concatenates bytes. `first20` keeps the first 20 bytes. `be32(x)` is x as four big-endian bytes. S is the public seed, the first half of the public key.

An address A is 22 bytes: a one-byte layer, an eight-byte big-endian tree number, a one-byte type, then three four-byte big-endian words (a, b, c). Unused words are zero. It is the compressed address of FIPS 205 with the same type numbers.

| Type | Used for | (a, b, c) |
| --- | --- | --- |
| 0 | One-time signature chain step | (leaf, chain, step) |
| 1 | Chain ends to one-time public key | (leaf, 0, 0) |
| 2 | Hypertree parent node | (0, height, index) |
| 3 | FORS leaf or parent node | (hypertree leaf, height, index) |
| 4 | FORS roots to FORS public key | (hypertree leaf, 0, 0) |
| 5 | One-time signature secret | (leaf, chain, 0) |
| 6 | FORS secret | (hypertree leaf, 0, index) |

FORS node indices count across all eighteen trees: the node at height j and position i of tree t has index t·2^(10−j) + i.

- **F**(A, X) = first20(BLAKE2s-256(S || 44 zero bytes || A || X)), for a 20-byte X.
- **H**(A, L, R) = first20(BLAKE2s-256(S || 44 zero bytes || A || L || R)). Each FORS or XMSS parent takes its 20-byte left child first, then its 20-byte right child. A node with an even index is a left child.
- **T**(A, X) = first20(BLAKE2b-512(S || 108 zero bytes || A || X)), for X of 18 FORS roots or 53 chain ends.
- **Message digest.** For caller-supplied message bytes M, I = BLAKE2b-512(message label || R || public key || M), then D = BLAKE2b-512(digest label || R || S || I || four zero bytes). The input of I is 80 bytes plus the message, and the input of D is exactly 128 bytes. The two labels differ, so the stages never share an input, whatever the length of M. The randomizer comes before the message, so two messages whose hash states collide partway through do not stay collided under a new randomizer. The public key enters I, so the same message gets unrelated digests under different keys. Read D most-significant bit first within each byte. Bits [0, 180) are eighteen ten-bit FORS indices. Bits [180, 212) are the 32-bit hypertree position J. The grinding field begins at bit 212 and has width zero. Subsequent bits are unused.
- **Digits.** For a node V signed by the one-time key at a given layer, tree and leaf, and a four-byte counter c: G = first20(BLAKE2s-256(digit label || S || A || V || c)), where A has type 0 and words (leaf, 0, 0). Require the most significant bit of G to be zero. Read bits [1, 160) in order as 53 three-bit digits, most significant first within each digit. Its input is 86 bytes and an input of F is 106, so the two can never be equal.
- **Position.** At layer ℓ with height h, a 32-bit or shorter index J names tree J >> h and leaf J mod 2^h. Layer 0 is the bottom layer.

**Separate inputs for separate roles.** Input lengths below count message bytes only. |M| is the message length.

| Call | Hash | Input, in order | Bytes |
| --- | --- | --- | ---: |
| F: chain step, FORS leaf, one-time and FORS secret | BLAKE2s-256 | S, 44 zero bytes, A, one node | 106 |
| Digit hash G | BLAKE2s-256 | digit label, S, A, signed node, counter | 86 |
| H: FORS and XMSS parents | BLAKE2s-256 | S, 44 zero bytes, A, left and right children | 126 |
| T: FORS roots, one-time public key | BLAKE2b-512 | S, 108 zero bytes, A, 18 or 53 nodes | 510 or 1,210 |
| First digest stage I | BLAKE2b-512 | message label, R, public key, M | 80 + \|M\| |
| Digest D | BLAKE2b-512 | digest label, R, S, I, four zero bytes | 128 |
| Parameter hash | BLAKE2b-512 | P | 182 |
| Secret seeds (section 4) | BLAKE2b-512 keyed by the 40-byte secret K | key label, mode, role, BLAKE2b-512(P) | 85 |
| Randomizer R | BLAKE2b-512 keyed by SK.prf | S, message label, M, counter | 44 + \|M\| |
| Derived sibling | BLAKE2b-512 keyed by SK.prf | S, derived sibling label, A | 69 |

The following distinctions separate the roles.

- The three BLAKE2s-256 calls differ in length. Within F, H and T, the address differs in type or words. The two uses of T also differ in length. The digit hash shares type 0 and words (leaf, 0, 0) with the first step of chain 0, so only its label prefix and length set it apart from F.
- I and D begin with different 20-byte labels. R, S and the public key always follow a label, so no choice of them moves one.
- BLAKE2b initializes with key length 0 for the unkeyed calls, 40 for seed derivation and 20 for the randomizer and derived siblings. These give distinct initial states even when the padded keys coincide. The mode and role bytes separate the four seed derivations. The two uses of SK.prf start with the same fixed-width S and then different labels.
- Among unkeyed calls, P begins with the big-endian encoding of 20, unlike the labels of I and D. T is longer than P and D.

Within one key, I and T cannot share an input. In bytes 0–19, equality would require the public seed of T to equal the nonzero message label. In bytes 40–59, the same seed in I would have to be zero because T pads its seed with zeros through byte 127.

Across keys, equality requires the tree key's seed to equal the message label. The digest input must have an all-zero randomizer, public seed and root (bytes 20–79). M must then equal 48 zero bytes followed by the exact address and node bytes of T. An arbitrary public-key string can encode a zero root, but producing a valid tree with that root requires a preimage of H for a fixed value. Both calls are unkeyed, so keyed initialization plays no part in this argument.

## 4. Key generation

Key generation takes a 40-byte secret K, a 20-byte public seed S and a mode. Encode regular as byte 0 and custody as byte 1. Generate K uniformly at random or derive it with a keyed pseudorandom function.

**The public seed.** S MUST be chosen uniformly at random for each key, independently of every other key, or derived from the wallet's secrets by a keyed pseudorandom function under a derivation path used for no other key. No one else may choose it or influence it. S begins every input of F, H and T and enters every digit hash, and the address in those inputs names a layer, tree, leaf, chain and step within a key but not the key itself. Two keys with one S therefore hash with the same function at every address, so each chain value, FORS leaf and tree node of one key is a second-preimage target in the same function as the other key's: an attacker attacks all of them at once, and the work to hit one falls in proportion to the number of keys that share S. A predictable S lets an attacker start that work before the key exists. Restoring the same K and S in both modes breaks this rule in the mildest way: it gives a regular and a custody key with one public seed, whose secrets are unrelated but whose hash functions are shared, which doubles the targets under that seed.

The same uniqueness requirement applies across scheme revisions. The parameter block separates the two signing secrets across revisions, but S is used directly. When creating a new key alongside a 0.3.0 key, choose a fresh random S or use a distinct wallet derivation path that includes the revision, mode and key index. The shared v1 labels alone cannot distinguish these keys.

For role byte 0 and role byte 1, compute

first20(BLAKE2b-512(key = K, message = ASCII `ZPQ-B2SB-160/key/v1` || mode byte || role byte || BLAKE2b-512(P)))

where P is the parameter block below. The key is 40 bytes. The message is 85 bytes: the 19-byte key label, the two bytes, then the 64-byte hash. Role 0 gives SK.seed and role 1 gives SK.prf. The mode must be retained for recovery.

P is 182 bytes. Encode each integer as be32 and each label and the parent hash name as its be32 length followed by its ASCII bytes. Heights are listed bottom layer first.

| Offset | Bytes | Field | Value |
| ---: | ---: | --- | ---: |
| 0 | 4 | Node size in bytes | 20 |
| 4 | 4 | FORS trees | 18 |
| 8 | 4 | FORS tree height | 10 |
| 12 | 4 | Grinding bits | 0 |
| 16 | 4 | Hypertree layers | 3 |
| 20 | 4 | Layer 0 full height | 8 |
| 24 | 4 | Layer 0 regular live height | 7 |
| 28 | 4 | Layer 1 full height | 8 |
| 32 | 4 | Layer 1 regular live height | 7 |
| 36 | 4 | Layer 2 full height | 16 |
| 40 | 4 | Layer 2 regular live height | 9 |
| 44 | 4 | Bits per digit | 3 |
| 48 | 4 | Chains per one-time signature | 53 |
| 52 | 4 | Required digit sum | 232 |
| 56 | 4 | Leading digit-hash bits required to be zero | 1 |
| 60 | 4 | Counter bytes | 4 |
| 64 | 24 | Message label, length 20 | `ZPQ-B2SB-160/FORS/v1` |
| 88 | 24 | Digest label, length 20 | `ZPQ-B2SB-160/DGST/v1` |
| 112 | 24 | Digit label, length 20 | `ZPQ-B2SB-160/WOTS/v1` |
| 136 | 31 | Derived sibling label, length 27 | `ZPQ-B2SB-160/pruned-node/v1` |
| 167 | 15 | Binary parent hash, length 11 | `BLAKE2s-256` |

BLAKE2b-512(P) is `c8ce70183b045a856d5bcbf135f346e0e3621f78eed239204c5fe17072a119e482ffece19df968d9443ac84164b2f608fa32b04a429de78b5cd286ef93dd63cf`.

P lists everything that decides which node a one-time key signs and which digits it reveals. Any change to a parameter or label in P therefore gives unrelated secrets from the same inputs. Several of these values, such as the digit sum and the live heights, change no signature byte, so without this binding a retuned parameter set could make the same one-time keys sign different nodes or digit sets. A parameter set can be retuned only by also changing the keys. All five scheme labels remain at v1. The parent hash name in P separates signing secrets from the earlier BLAKE2b parent scheme. A change to the construction that P does not describe, such as the address layout or how digits are read, MUST change the key label.

1. A one-time signature secret is F(A, SK.seed) with A of type 5 for that layer, tree, leaf and chain.
2. A one-time public key is computed from its 53 secrets. Advance each secret through seven chain steps, where step s (0 to 6) applies F with type 0 and words (leaf, chain, s). Hash the 53 chain ends in order with T at type 1. The result is a leaf of the hypertree.
3. The top tree is at layer 2, tree 0. For custody, build all 65,536 leaves and fold them to the root in index order. For regular, build only the first 512 leaves and fold them to the height-9 left subtree root. At each height h from 9 through 15, derive the right sibling as the first 20 bytes of BLAKE2b-512 keyed by SK.prf over (S || ASCII `ZPQ-B2SB-160/pruned-node/v1` || A), where A is type 2 at the current layer and tree (here layer 2, tree 0) with words (0, h, 1). Combine the accumulated left node and this sibling using H at (0, h+1, 0). The height-16 result is PK.root.
4. The public key is S || PK.root.

Both SK.seed and SK.prf depend on all 40 bytes of K. Every one-time secret comes from SK.seed, but in regular mode the derived right siblings come from SK.prf and enter the tree roots that the one-time keys of layers 1 and 2 sign. If each seed came from a separate half of K, changing only the second half would make those one-time keys sign two different roots. Here a change to either half gives unrelated SK.seed and SK.prf, so it makes a different key instead.

## 5. Signing

To sign a message M of any length:

1. For c from 0 to 2^32−1, compute R = the first 20 bytes of BLAKE2b-512 keyed by SK.prf over (S || message label || M || be32(c)). Compute D and J. Custody accepts the first candidate. Regular accepts the first J for which `(J & 0xFE008080) == 0`, about one in 512. Counting from the least significant bit as zero, bits 25–31, 15 and 7 select omitted subtrees. Exhausting a counter ends the operation without a signature.
2. **FORS.** At layer 0, tree J >> 8, leaf J mod 256, for each tree t from 0 through 17, generate the secret at absolute index x as F(A, SK.seed) with type 6 and words (hypertree leaf, 0, x). Hash that secret with F at type 3 and the same words for the leaf. Output the secret at x = 1024·t + i_t and its ten siblings from leaf to root. Use H at type 3 for parents. Hash the eighteen roots in order with T at type 4 to obtain the first signed node V.
3. **XMSS.** For layers 0, 1 and 2 take the tree and leaf from J using that layer's height. Search four-byte counters upward from zero and use the smallest for which G has a zero leading bit and its 53 digits sum to 232. This choice is a requirement, not an example (see "One counter per one-time key" below). The mean is about 4,141 trials per layer. Output the counter, each chain secret advanced by its digit, and the authentication path from leaf to root. For a regular key in either lower layer, build leaves 0 through 127 and append the omitted right sibling at height 7, index 1, using the derivation in section 4 with the current layer and tree. For custody, build all 256 lower leaves. Set V to that root and J to the tree number for the next layer.

**Why a fixed sum.** A one-time signature reveals each chain at the step given by its digit, and anyone can advance a revealed value further. A forger could therefore raise digits at will unless something forces another digit down. FIPS 205 adds checksum chains for this. Here every valid set of digits has the same sum, so raising one digit means lowering another, which would need a hash preimage. That removes the checksum chains and makes the verifier's work the same for every signature.

**One counter per one-time key.** A signer MUST use the smallest qualifying counter, searching upward from zero, at every layer of every signature. Each one-time key always signs the same node: the FORS public key at its position, or the root of the tree below it. With this rule it therefore releases exactly one set of digits, however many signatures pass through it. A one-time key that releases two different digit sets is broken. An attacker learns each chain at the lower of its two digits, and forging a one-time signature for that key then takes about 2^62 hash trials (median) instead of 2^160. After three digit sets it takes about 2^41. So a signer MUST produce the same counter for the same key and node on every implementation, build and run. A parallel search MUST return the smallest qualifying counter, not the first one any worker finds, and an interrupted search MUST NOT resume past a counter it has not checked.

Verifiers accept any qualifying counter and do not check that it is the smallest. Checking would mean recomputing the digit hash for every smaller counter, roughly 12,400 extra BLAKE2s-256 compressions per verification, many times the work of the rest of verification. The rule is therefore a requirement on signers, not a validity rule, and no verifier can detect a signer that breaks it. The [conformance vectors](../vectors/) include a valid signature that breaks it on purpose.

The randomizer search in step 1 needs no such rule. Whatever randomizer a signer picks, every one-time key on the selected path signs the same node as before: the bottom key signs the FORS public key at its position, which depends only on SK.seed, S and that position, and every key above signs a tree root. Another randomizer exposes FORS secrets for another digest, which counts against the FORS signing budget like signing one more message. Verifiers accept any randomizer. The first qualifying candidate keeps signing deterministic.

The randomizer takes M, so an attacker who chooses messages cannot predict it, and so cannot predict which FORS secrets a signature will reveal. The counter comes last, so the keyed BLAKE2b state after M is computed once per signature and each candidate hashes the final buffered bytes and counter.

**Cost of a candidate.** Prepare the keyed state once through M and clone it before appending each counter. For a 36-byte fixture message, the randomizer message occupies 80 bytes after the key block, I takes 116 bytes and D takes 128. Each needs one compression, for three BLAKE2b compressions per candidate. Longer messages can require extra blocks, including hashing M again in I on every attempt. Regular signing tries about 512 candidates on average and custody tries one. Fewer compressions per attempt need not reduce total signing time because the number of attempts changes with the derived key.

Signing is deterministic. A verifier cannot tell which counters the signer skipped: it verifies the position selected by R and checks both the leading bit and digit sum at every layer. The verifier never applies the regular signer’s live-position restriction.

**Signing budget.** A signer MUST NOT make more than 2^21 signatures with a regular key or 2^28 with a custody key. These are the required lifetimes in the [security notes](security.md#signing-lifetime). Every signature reveals FORS secrets at one position, and security falls quickly once a key has made more signatures than its budget:

| Signer | Signatures | Forger's chance per guess, averaged over keys |
| --- | ---: | ---: |
| Regular | 2^21 (budget) | 2^−162.8 |
| Regular | 2^24 | 2^−141.6 |
| Regular | 2^26 | 2^−121.0 |
| Regular | 2^28 | 2^−94.3 |
| Custody | 2^28 (budget) | 2^−163.5 |
| Custody | 2^30 | 2^−153.8 |
| Custody | 2^32 | 2^−140.8 |

The [security notes](security.md#average-and-unlucky-keys) give the model and the figures for unlucky keys. Nothing in a signature shows how many signatures its key has made, and the reference signer keeps no state, so no verifier and no signer in this repository enforces the budget: it is a requirement on whoever operates the key. At the [measured Nano S Plus median](measurements.md#blake2s-parents-in-fors-and-xmss) of 8.380 seconds per signature, continuous signing would reach 2^21 signatures in about 203 days (2^21 × 8.380 / 86,400). A software signer with a regular key can reach it. A signer that could exceed its budget SHOULD use a custody key. If even 2^28 could be exceeded, it MUST count its signatures in storage that survives restarts, update the count before it releases each signature, and stop at the budget or move to a new key.

The budget covers all copies of the same key. Concurrent signers MUST reserve capacity atomically from one count or use disjoint allocations whose sum fits the budget. Recovery MUST preserve spent reservations, including those made since a backup. If a signer cannot establish how much of its allocation remains, it MUST retire that allocation or switch to a new key.

## 6. Verification

Given a public key, a message M and a signature:

1. Require exactly 40 public-key bytes and 7,812 signature bytes.
2. Compute D using the first 20 bytes as R, the supplied public key and the exact message M. Extract all eighteen indices and the full unsigned position J.
3. Recover each FORS root. Hash its secret into a leaf with type 3 at height 0. At each subsequent height, use the low bit of the current absolute index to order the node and its sibling, shift the index right and hash the pair with H at the parent address. Compress the eighteen roots with type 4 to obtain V.
4. At each XMSS layer read the counter, derive the digits of V and reject unless the leading bit of G is zero and the digits sum to 232. Advance the supplied chains from their digits through step 7 and hash their endpoints with T at type 1. Fold the authentication path into that leaf with H at type 2. Pass the resulting V and the tree number to the next layer.
5. Accept only when the final V equals PK.root. Each valid signature takes 139 remaining chain steps per layer (53 × 7 − 232), plus one digit hash per layer.

## 7. Signature layout

Offsets are zero-based and end-exclusive. There are no headers, length prefixes, optional fields or trailing bytes.

| Bytes | Field |
| --- | --- |
| 0–20 | Randomizer R |
| 20–3980 | Eighteen FORS proofs of 220 bytes |
| 3980–5044 | Layer 0 counter and 53 chain values |
| 5044–5204 | Layer 0 path, eight siblings |
| 5204–6268 | Layer 1 counter and chain values |
| 6268–6428 | Layer 1 path, eight siblings |
| 6428–7492 | Layer 2 counter and chain values |
| 7492–7812 | Layer 2 path, sixteen siblings |

## 8. Relationship to FIPS 205

The construction retains address-separated tree hashing, chain steps and FORS proofs. Its 20-byte nodes, uneven heights, base-8 chains and bit-packed digest are specific to this profile. WOTS+C replaces checksum chains with a counter and a fixed digit sum. The selected layout opens every FORS tree and requires zero ordinary grinding bits. Regular-key pruning, mode-separated seeds and deterministic randomizer search are specified above. Like FIPS 205's pure SLH-DSA, the message hash takes the message itself after a randomizer and the public key; there is no pre-hash and no separate key and message binding. [SPHINCS+C](https://csrc.nist.gov/csrc/media/Events/2022/fourth-pqc-standardization-conference/documents/papers/sphincs-plus-c-pqc2022.pdf)

## 9. Test vectors

The [vectors](../vectors/) include ten numbered Ledger fixtures and labeled cases for both modes. The file records the key label and the parameter block P with its BLAKE2b-512 hash. In `kat.json`, `secret` encodes the 40-byte K and `pk_seed` encodes the 20-byte S in hexadecimal. Honest cases record both inputs, the derived SK.seed and SK.prf, randomizer counter, FORS indices and public key, full position, counters and all three layer roots. Regular cases also record all nine omitted siblings in wire order (one bottom, one middle, seven top). The custody case selects a position with bit 31 set. Negative cases cover an incorrect digit sum or a set leading bit in each layer, a valid signature of another message, omitted nodes, and message, key and length changes. The case `second-counter-in-layer-0` is valid and verifiers must accept it, but no signer may produce it: its bottom layer uses the second qualifying counter, so with the honest signature of the same message it releases a second digit set from one one-time key of a public test key. The Rust tests regenerate the vectors and check that every honest counter is the smallest. The independent Python implementation verifies the vectors, repeats the counter check, and rebuilds P, the derived seeds and every honest randomizer from this specification, checking that each randomizer counter is the first that qualifies.
