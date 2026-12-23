# NiPoPoW V2 certificate format

Format `v2.1`, profile `V2Production128`, Ergo mainnet. 23 December 2026. License: CC0.

This document gives the bytes, formulas and keys behind [EIP-0054](https://github.com/ergoplatform/eips/pull/111). It describes what [`ergo-nipopow-v2` v0.4.8](https://github.com/a-shannon/ergo-nipopow-v2/tree/v0.4.8) checks. The EIP says when a client must check it and what the client may conclude.

"Require", "reject" and "MUST" mark checks made by the client. **Guaranteed by the proof** marks relations that hold in every statement with a valid proof. They define what the statement means, and a client need not check them.

Appendix B describes the test vectors in [`vectors/`](vectors/).

## 1. Notation and assumptions

- `b` is the bootstrap height, `n` the certified tip, `H` the height that a caller asks about and `N` the tip of a checkpoint.
- `D(h)` is the decoded difficulty at height `h`. `W(1) = 0` and `W(h) = W(h-1) + D(h)` is the cumulative work. `T = W(n)`.
- `BEk(x)` and `LEk(x)` are unsigned `k`-bit integers, big-endian and little-endian. `u8(x)` is one byte. `||` joins bytes. Offsets start at zero. A byte range `[a,b)` excludes `b`. A height range `i..j` includes both ends.
- `B2` is unkeyed BLAKE2b with a 32-byte digest.
- Times are Unix milliseconds. Arithmetic is exact, on integers.

A file is unverified until the ZisK proof (section 3), the work audit (section 4) and the tail (section 7) have all been checked. The ZisK proof shows that the statement describes one linked chain of headers with the right difficulties. It does not check their proof of work: the audit does, on the headers it draws.

The analytical sampling error is at most `2^-128.35` with a budget of `2^80 + 1` native proof-of-work queries and `2^128 + 1` hash queries for the draws of the audit, in a model where mining time bounds the attacker's resources and one of the compared candidates is honest and recent. The ZisK STARK is rated separately at about `2^-128` in the Johnson bound regime. Together they give at most `2^-127.16`. Both figures assume collision-resistant 256-bit hashes. Neither includes a further premise, the common-prefix assumption of Ergo: honest nodes agree on blocks at depth `k0 = 64`. It is the reason for the 63 and 64 blocks in sections 8.1 and 10.2. The `confirmed_k0` level asks for these 64 blocks below a verified tip, without a condition on their work.

## 2. Certificate encoding

Integers are little-endian with a fixed width, as written by bincode 1.3.3. Fields follow each other without padding or tags. `uK` is unsigned, `iK` is two's complement. A `bool` is one byte, 0 or 1. `Vec<T>` is a `u64` count followed by its elements. A fixed array has no count.

Reject unknown ordinals, other boolean values, truncated data and trailing bytes. Do not allocate memory from a count before checking that the remaining bytes can hold that many elements.

### 2.1 Ordinals

| StructuralBackend | Logical ID | Encoded `u32` | HTTP `backend` | Accepted |
|---|---:|---:|---|---|
| OpenVmSwirlV21 | 1 | 0 | none | no |
| ZiskStirV14 | 2 | 1 | `zisk-stir` | yes |
| DualZiskV14OpenVmV21 | 3 | 2 | `dual` | yes, section 3.2 |

| ProfileId | Logical ID | Encoded `u32` | Accepted |
|---|---:|---:|---|
| V2Production | 1 | 0 | no |
| V2LegacyR15 | 2 | 1 | no |
| V2Production128 | 3 | 2 | yes |

Require `profile = V2Production128` and `sampled_eligible = true` in the certificate, and again in the statement inside any saved checkpoint.

### 2.2 V2Certificate

`X` is the first byte after the statement, `p` the length of the structural proof `pi_s`, `L = X + 8 + p`, `R` the number of records, `r[j]` the length of each raw header, `J = L + 8 + sum(44 + r[j])`, `C` the number of siblings, `K = J + 8 + 32*C` and `U` the number of untouched peaks.

| Offset | Type | Field |
|---|---|---|
| 0 | bytes[8] | magic, ASCII `NPV2MMR1` |
| 8 | u32 | StructuralBackend ordinal |
| 12 | BootstrapStatement | `x = file[12,X)` |
| X | `Vec<u8>` | `structural_proof`, `pi_s = file[X+8,L)` |
| L | `Vec<SampledLeaf>` | `audit.leaves`, R records |
| J | `Vec<bytes[32]>` | `audit.multiproof.siblings` |
| K | `Vec<bytes[32]>` | `audit.multiproof.untouched_peaks` |
| K + 8 + 32*U | | end of file |

A `SampledLeaf` is a height `u32`, `work_lo` `u128`, `work_hi` `u128` and `raw_header` `Vec<u8>` of 1 to 514 bytes. These headers have no 4-byte length, unlike those of the tail.

### 2.3 BootstrapStatement

Offsets count from the start of the file. `A` is the number of anchors, `B` the number of bands, `P = 176 + 28*A`, `E = P + 8 + 20*B` and `X = E + 113`. `statementSha256` is the SHA-256 of `x`, from the profile to the last boolean.

| Offset | Published file | Type | Field |
|---|---:|---|---|
| 12 | 12 | u32 | `profile` |
| 16 | 16 | u32 | `tip_height`, n |
| 20 | 20 | bytes[32] | `tip_id` |
| 52 | 52 | i64 | `tip_timestamp` |
| 60 | 60 | u128 | `total_work`, T |
| 76 | 76 | bytes[32] | `mmr_root` |
| 108 | 108 | u32 | `bootstrap_height`, b |
| 112 | 112 | bytes[32] | `bootstrap_id` |
| 144 | 144 | i64 | `bootstrap_timestamp` |
| 152 | 152 | u128 | `bootstrap_difficulty`, D(b) |
| 168 | 168 | `Vec<(u32,i64,u128)>` | `bootstrap_eip37_anchors`: height, timestamp, difficulty |
| P | 428 | `Vec<(u32,u128)>` | `bootstrap_modern_bands`: first height, difficulty |
| E | 636 | u128 | `following_work_f`, F |
| E + 16 | 652 | u128 | `w_b` |
| E + 32 | 668 | u128 | `a_b` |
| E + 48 | 684 | u128 | `t1` |
| E + 64 | 700 | u128 | `t2` |
| E + 80 | 716 | u128 | `u_global` |
| E + 96 | 732 | u128 | `sampled_required_work` |
| E + 112 | 748 | bool | `sampled_eligible` |

The published statement has 9 anchors and 10 bands and takes 737 bytes, so `X = 749`. Always compute these offsets from the counts.

## 3. Structural proof

With `ZiskStirV14`, `pi_s` is the ZisK file. With `DualZiskV14OpenVmV21` it is `BE32(zlen) || zisk || BE32(olen) || openvm`: both lengths are positive and nothing follows. The audit of section 4 uses these bytes exactly as they are in the file.

### 3.1 ZisK file

The file is a sequence of LE64 words. Reject an incomplete word. When the last eight bytes are ASCII `ZISKSEED`, drop the last five words (four opaque words and this marker) before the STARK verification only. `Z` is the remaining length in bytes.

| Bytes | Content |
|---|---|
| [0,8) | 1 for compressed STIR. Reject 0, uncompressed FRI. |
| [8,16) | number of public words, 68 |
| [16,48) | program key, four words |
| [48,560) | 64 outputs, each an LE64 value of at most `2^32-1` |
| [560,Z-40) | BLAKE3 STIR multiproof, at most 299,160 bytes |
| [Z-40,Z-8) | the prover's setup key, four words, not used by the client |
| [Z-8,Z) | hash family, 2 for BLAKE3 |

The 68 public words are the program key and the outputs. They and the words of the multiproof after the first one are Goldilocks elements below `2^64 - 2^32 + 1`. The first word of the multiproof is `0xffffffffffff0001`.

The client uses its own copy of these two keys.

```text
program = [11772000642296811191, 2917608110684279903,
           7269122849900466967, 12697094355253129467]
setup   = [12858410571421223333, 7366065819410512846,
           4168917461533729924, 17247924614817440033]
```

Require all of the following.

1. The program key in the file equals `program`.
2. `LE32(output[0]) || ... || LE32(output[7]) = SHA-256(x)`.
3. The ZisK v1.4.0-alpha verifier for BLAKE3 compressed STIR accepts the bytes `[8,Z-40)` with `setup`.

The root program checks the programs below it, so a client needs no other key. Whoever changes the keys in a client must first rebuild them from source (`scripts/verify_reproducible_vks.sh`). For this release the two lower programs have the keys

```text
leaf    = [6729894743773666772, 11352437898911962852,
           7890323190423858886, 1129626941119155303]
Level-1 = [13152692753993774254, 9128719786947234642,
           6922258063440026975, 14663576450590590947]
```

### 3.2 Files with two proofs

A light client checks that the two parts fill `pi_s` exactly, verifies the ZisK part as above and does not look inside the OpenVM part. It MUST report

- `verified_proof = "ZiskStirV14_only (OpenVM half unverified in light verifier)"`,
- `openvm_half_verified = false`.

For a file with the ZisK proof only, it reports `verified_proof = "ZiskStirV14"` and `openvm_half_verified = false`.

A full verifier also checks the OpenVM v2.1.0 SWIRL/WHIR proof and requires its 32 public bytes to be the same SHA-256. It needs two files of release v0.4.0, identified by their SHA-256:

| File | SHA-256 |
|---|---|
| `root-agg.vk` | `15d415ec0e8dc7910c771c0fc699b0ebec5a42512c595a8f5e9dcd962e6c1d2b` |
| `root-baseline.json` | `4e1441e68c98cf3c99aaf5095ed79f5a1e4bd0ac88c785b6ad51e6a7e0a77d58` |

The SHA-256 of the OpenVM leaf executable is `e9a785b199d26dbc99fa949291474aaea4cffe72b34592714e7ce26418f3de8e`. The OpenVM proof is rated at 100 bits of proven security.

## 4. Work audit

### 4.1 Positions

`F = W(n) - W(b+63)`, taken from the statement (`following_work_f`). Require `0 < F <= T`. The whole of `x` and `pi_s` is hashed, including the inner lengths, both proofs of a Dual file and the `ZISKSEED` words.

```text
prefix = ASCII("Ergo-NiPoPoW-V2/audit/v2/1") || 0x00 ||
         BE64(len(x)) || x || BE64(len(pi_s)) || pi_s

scale = F
repeat:
    cutoff = 2^512 - (2^512 mod scale)
    for j = 0..981:
        for attempt = 1..2:
            v = big_endian_integer(SHA-512(prefix || BE224(scale) ||
                                           BE32(j) || BE32(attempt)))
            if v < cutoff:
                emit T - scale + (v mod scale)
                continue with the next j
        reject if both attempts failed
    if scale == T: stop
    scale = min(2*scale,T)
```

The SHA-512 state after `prefix` can be kept and extended for each draw. It must not be finalized first: hashing the digest of `prefix` gives other positions. That digest, `audit_seed`, is only a diagnostic. `2*scale` can exceed 128 bits.

With `S` scales there are `982*S` draws, with possible repetitions. Sort them and keep the repetitions. The record at height `h` covers the draws in `[W(h-1),W(h))`, written `[work_lo,work_hi)` in the file. Go through the records in order and require that

- heights increase strictly and are in `2..n`;
- `work_lo < work_hi`, and `work_lo` is at least the previous `work_hi`;
- the next draw not yet covered is inside the record. The record then covers every following draw below `work_hi`;
- the header is canonical and has this height, the right version for it and valid proof of work (section 5);
- `work_hi - work_lo` is the difficulty decoded from the header;
- after the last record, no draw is left.

It follows that no record is superfluous.

### 4.2 Header tree

The records belong to a Merkle mountain range over the headers `2..n`. In this section `H` is SHA-256 and quoted text is ASCII. `G` is the 32-byte ID of the mainnet genesis header, `b0244dfc267baca974a4caee06120321562784303a8a688976ae56170e4d175b`.

```text
P32  = H("ergo-nipopow-v2/mmr-profile/v1" || 0x00 || G)
leaf = H("L" || P32 || BE32(h) || BE224(work_lo) || BE224(work_hi) ||
         BE16(len(raw_header)) || raw_header)
node = H("N" || u8(parent_level) || BE64(parent_index) || left || right)
root = H("R" || P32 || BE32(n) || u8(peak_count) || peak[0] || ... )
```

The header at height `h` is the leaf with index `h-2`. Split the `n-1` leaves from left to right into perfect trees whose sizes are the powers of two in `n-1`, largest first. A tree of `2^d` leaves has its peak at level `d`. Indices count from the start of the whole range at each level: the tree that starts at leaf `a` has its peak at index `a >> d`.

Take the trees in order. `siblings` and `untouched_peaks` are each read once, from first to last.

1. A tree without any record takes its peak from `untouched_peaks`.
2. Otherwise, start from the records in this tree. At each level below `d`, go through the known nodes by increasing index `i`. Its sibling is `i XOR 1`. Use it if it is known too, and read it from `siblings` if not. The node with the even index is on the left. The parent has index `floor(i/2)`, one level higher.
3. Require that nothing is missing, that nothing is left over and that the root of all peaks equals `mmr_root`.

The two published files have the same statement but different proof bytes, so their draws differ.

| | ZisK | Dual |
|---|---:|---:|
| Decoded file, bytes | 5,807,451 | 6,335,262 |
| `pi_s`, bytes | 251,864 | 798,178 |
| L / J / K | 252,621 / 3,789,387 / 5,807,347 | 798,935 / 4,323,278 / 6,335,158 |
| Scales / draws | 14 / 13,748 | 14 / 13,748 |
| Records | 13,353 | 13,312 |
| Siblings / untouched peaks | 63,061 / 3 | 62,871 / 3 |

## 5. Headers

### 5.1 Canonical header

A raw header has 1 to 514 bytes. Heights 1..417791 have version 1. Later heights have version 2 to 127. Below, "v1" means version 1 and "v2" means every later version. Reject anything that does not encode back to the same bytes.

| In order | Encoding |
|---|---|
| version | 1 byte |
| parentId, adProofsRoot, transactionsRoot | 32 bytes each |
| stateRoot | 33 bytes |
| timestamp | VLQ |
| extensionHash | 32 bytes |
| nBits | BE32 |
| height | VLQ, 1..2147483647 |
| votes | 3 bytes |
| unparsedBytes | not in v1. One length byte, then that many bytes. The length is 0 in versions 2 to 4. |
| pk | 33 bytes |
| w | 33 bytes, v1 only |
| nonce | 8 bytes |
| distance | v1 only. One length byte, then an unsigned big-endian number without leading zero byte. Zero has length 0. |

VLQ writes an unsigned integer in groups of 7 bits, lowest group first, with bit 7 set on every byte but the last. Zero is `00`. Reject a last group of zero after another group, more than ten bytes and values above 64 bits. A negative timestamp is written as its unsigned 64-bit pattern.

The header ID is `B2` of the whole raw header. The proof-of-work message `m` is `B2` of the bytes before `pk`.

Points are on secp256k1 in compressed form: `02` or `03`, then the 32-byte big-endian `x`, below the field prime `2^256 - 2^32 - 977` and on the curve. 33 zero bytes encode infinity. In v1, `pk` and `w` are finite. In v2, `pk` can be infinity. The group order is

```text
q = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
```

### 5.2 Proof of work

Digests are read as unsigned big-endian integers. The target is `floor(q / D(h))`, and values MUST be strictly below it. `M = BE64(0) || BE64(1) || ... || BE64(1023)` has 8,192 bytes. The table size `N` is `2^26`. In v2 it grows: for each height 614400, 665600, ... (step 51,200) up to `min(h,4198400)`, set `N = floor(N/100)*105`.

`s0 = B2(m || nonce)`. A 32-byte seed `s` gives 32 indices: with `e = s || s[0,3)`, `I[j]` is the big-endian integer in `e[j,j+4)` modulo `N`, for `j = 0..31`. Repeated indices count each time.

- **v1.** The seed is `s0`. For each index take `v = B2(BE32(I) || M || pk || m || w)`, and replace `v` by `B2(v)` as long as it is at least `q`. `f` is the sum of these values modulo `q`. With the distance `d` and the standard generator `G0`, require `d < target` and `f*w = d*G0 + pk`.
- **v2.** `element(i) = B2(BE32(i) || BE32(h) || M)[1,32)`. Let `i0` be the big-endian integer in `s0[24,32)` modulo `N`, and use the seed `B2(element(i0) || m || nonce)`. Add the 32 elements without reduction. Require `B2(BE256(sum)) < target`.

### 5.3 Difficulty

`nBits` holds an exponent `e` in its high byte. Reject it if bit `0x00800000` is set. With `m = nBits & 0x007fffff`, the difficulty is `floor(m * 256^(e-3))`. Require `1 <= D <= 2^64`. Headers keep their original four bytes, and difficulties are compared after decoding: `01010001` means 1, although 1 would be written `01010000`.

`C(v)` encodes `v >= 0` in this form and decodes it again. It keeps the three highest bytes of the shortest big-endian form of `v`, after adding a zero byte in front if the top bit is set. `C(0) = 0`.

The initial difficulty, at heights 1 and 2, is `0x011765000000`. At heights 417792 and 417793 the difficulty is `0x6f98d5000000`. At all other heights up to 844672 Ergo used an older rule, with periods of 1,024 blocks, which only the proof needs. The EIP-37 rule applies from height 844673: the difficulty changes only when the parent's height is a multiple of 128. It then follows from nine anchors, at the parent's height and the eight earlier multiples of 128.

Each pair of successive anchors gives `x`, the height of the second one, and `y = floor(D_second * 128 * 120000 / (time_second - time_first))`. The elapsed time is positive. `D` is the parent's difficulty and `p = 10^9`. Sums run over the eight pairs. `div` rounds toward zero each time.

```text
slope      = ((8*sum(x*y) - sum(x)*sum(y))*p) div (8*sum(x*x) - sum(x)^2)
intercept  = ((sum(y)*p - slope*sum(x)) div 8) div p
prediction = intercept + (slope*(x_last + 128)) div p
predictive = C(prediction if prediction > 0 else initial)
clamp(v)   = min(D + floor(D/2), max(floor(D/2), v))
average    = floor((clamp(predictive) + y_last)/2)
next       = C(clamp(average))
```

The last `y` is not passed through `C`. Before the last `C`, a step changes the difficulty by at most half. `C` then rounds down, so a decrease can be slightly larger. For example, with `D = 600` and eight intervals of 38,400,000 ms, `prediction` and `y_last` are 240, the first clamp gives 300, the average 270 and the result 300.

`next` could only be zero if the parent's difficulty were 1. This does not happen on mainnet and has no defined result here.

## 6. Values in the statement

`k0 = 64` blocks. A window has `896 + 64 = 960` blocks. The first height with its own window is `844672 + 960 = 845632`.

`g[k]` is the smallest positive integer with `g[k]^8 >= 2^k`, for `k = 0..512`. `gridceil(v)` is the first `g[k]` that is at least `v`. `Q(d) = gridceil(d + floor(d/2))`. Reject when no `g[k]` is large enough. Score sums and products stop at `2^128-1`.

| Zone | Origin height | Sampled factor mS | Exact factor mE |
|---|---|---:|---:|
| 0 | 1..417791 | 40,099 | 19,879 |
| 1 | 417792..845631 | 21,769 | 10,807 |
| 2 | 845632 and above | 4,142 | 2,083 |

### 6.1 Guaranteed by the proof

A client cannot recompute these values, because it does not have the old headers.

`U(t)` is an upper bound on difficulty up to height `t`. It is the largest of `gridceil` of the initial and reset difficulties, `Q(D(r))` for `r = 1..t` and `gridceil(Bj)` for each legacy bound `Bj` known at `t`.

There is a bound `Bj` for each multiple `j` of 1,024 with `1024 < j <= 843776`, except 417792. It is known from height `j-64`. Its anchors `a[1]..a[l]` are the positive heights among `j-8*1024, ..., j-1024` in steps of 1,024. `time(r)` is a timestamp. The 64 added to a time is 64 milliseconds, one for each header still to come. Values are exact fractions until `floor` or `ceil`.

```text
Ymax = floor(D(j-64)*120000*1024 / (time(j-64) + 64 - time(j-1024)))
Yi   = floor(D(a[i+1])*120000*1024 / (time(a[i+1]) - time(a[i])))   for i = 1..l-1
if l == 1:
    Bj = max(initial,Ymax)
else:
    ci = 2*(3*i - l - 2)/(l*(l-1))
    Bj = max(initial,ceil(sum(ci*Yi for i = 1..l-1) +
                          4*Ymax/l + 2 + 1024*(l+1)/(2*10^9)))
```

For an origin `i <= t`, let `V(i,t) = U(t)` in zones 0 and 1, and `V(i,t) = Q(max D(r) for r = i-960..t)` in zone 2. Then

```text
Score(m,f,t) = max(W(i) + m[zone(i)]*V(i,t) for i = 1..f)

w_b = W(b)                      t1 = W(417791)
a_b = Score(mE,b,b)             t2 = W(845631)
u_global = U(n)                 following_work_f = W(n) - W(b+63)
sampled_required_work = Score(mS,b+63,n)
sampled_eligible = (W(n) >= sampled_required_work)
```

The proof also guarantees that the chain starts at the mainnet genesis block, that `t1 <= 9072*u_global`, that `tip_timestamp` is the time of header `n`, that the anchors and bands are those of section 7 and that `mmr_root` commits to the headers `2..n`.

### 6.2 Checked by the client

`b >= 845632`, `sampled_eligible = true`, `0 < F <= T`, and the use of the statement in sections 4, 7 and 8.

## 7. Tail

The statement gives nine anchors, at heights `a-1024, a-896, ..., a` where `a = b - (b mod 128)`, with increasing timestamps. Its bands list the heights where a difficulty period starts, with the difficulty of each. The difficulty at `r` is that of the last band starting at or before `r`.

Require that the anchors have these heights and increasing timestamps. Require at least one band, strictly increasing starts, a first start of at most `b+1-960`, a last start of at most `b` and `D(b)` as the last difficulty.

The tail is `n-b` frames and nothing else. A frame is the length of a header as LE32, from 1 to 514, then the raw header. Start from the ID, timestamp, difficulty, anchors and work `w_b` of the bootstrap. For each height `h` from `b+1` to `n` require

- a canonical header of height `h` and version at least 2;
- the previous ID as parent and a later timestamp;
- the difficulty of section 5.3;
- valid proof of work.

Add its difficulty to the work. When `h` is a multiple of 128, it becomes the newest anchor and the oldest one is dropped.

At the end, require the height, ID and total work of the statement. A longer, shorter or partial tail is refused.

**Guaranteed by the proof.** Bands start at 844672, at 844673 and then every 128 blocks, even when the difficulty does not change. When a start `h` is added and there are more than two, the first is dropped while the second is at most `h-1088`. A statement has 9 or 10 bands.

## 8. Query height and choice of a source

### 8.1 Cold maturity

`Old(q)` covers all old origins at once.

```text
Old(q) = max(a_b, t1 + 19879*q, t2 + 10807*q, w_b + 2083*q)
```

For `H`, require `b <= H` and `f = H + 63 <= n`. Difficulties before the tail come from the bands.

```text
required = Old(Q(max D(r) for r = b+1..n))
for i = b+1..f:
    required = max(required, W(i) + 2083*Q(max D(r) for r = i-960..n))
cold_mature = (T >= required)
```

Require `cold_mature`. The last origin alone asks for `sum(D(r) for r = H+64..n) >= 2083*Q(...)`, but an earlier one can ask for more. One backward pass of maxima and one forward pass of `required` give the answer for every `H`.

At `H = b` only the bootstrap ID is known. The WebAssembly function `verifyCert` and the command `ergo-nipopow-v2-light verify-cert` refuse this height, because they report the header at `H`. The header at `H` is in the tail when `H >= b+1`, and its parent when `H >= b+2`.

`queryMatureHeight` is the greatest cold-mature `H` with a header in the tail. It says nothing about a block checked against a later tip (section 10.2).

### 8.2 Ranking certificates and comparing chains

These are two separate steps.

**Ranking certificates** picks a starting point. Choose one `H` and rank the candidates that are verified for it. The first is the one with the most certified work `T`. If equal, take the smaller `query_header_id`, the ID of the header at `H`. If equal again, take the first in the client's own order.

**Comparing chains** gives the current answer. Bring every verified candidate up to date (section 9), even if it was not ranked. A certificate with less work can lead to the better chain, and certificates of different ages can have no common `H`: the published one can be used from 1,819,645 to 1,823,986, about six days. Verify such a candidate at an `H` of its own. Two nodes that serve the same statement give the same checkpoint at `n`, but they can give different headers after it, so ask both. Take the one with the most total work at its verified tip, then the smaller tip ID.

IDs are compared as 32 unsigned bytes from first to last. Proof bytes are never compared: one statement can have many valid proofs.

**Age.** After catching up, let `t` be the timestamp of the last verified header, `now` the client's clock and `A` the wallet's limit. Reject `t > now + 1200000`. The result is current if `now - t <= A`. Otherwise, or without a clock or a limit, it is historical. `A` has no default value. The timestamp of the certificate's own tip is not used for this.

## 9. Checkpoints

A checkpoint has the statement, a tip height `N` with its ID, timestamp, difficulty, state root, transactions root and AD proofs root, the total work at `N`, the nine current anchors and `max_tail_diff = max D(r) for r = b+1..N`. How it is stored is up to the client, which must protect it from changes or verify it again from a certificate.

### 9.1 Adding headers

New headers come as frames like those of the tail, or as JSON from `GET /blocks/chainSlice`. Apply the rules of section 7 to each one, starting from the checkpoint instead of the bootstrap. There is no fixed end. When a clock `now` is available, also require `timestamp <= now + 1200000`. After the last header of each batch, require `total_work >= Old(Q(max_tail_diff))`. A client that keeps a checkpoint for an earlier header, for section 9.2, makes this check there too.

A JSON header has `version`, `timestamp`, `nBits` and `height` as integers, and `parentId`, `adProofsRoot`, `transactionsRoot`, `stateRoot`, `extensionHash`, `votes`, `powSolutions.pk` and `powSolutions.n` (the nonce) as hexadecimal. `unparsedBytes` is hexadecimal without its length byte, and empty if absent. `nBits` can be shown as a negative 32-bit integer. Build the bytes of section 5.1 and compute the ID from them. Other fields, such as `difficulty` or `size`, are not used.

Read JSON integers without rounding. Box values and token amounts can exceed `2^53`.

The reference client accepts at most 2,048 headers per live call. For offline files its limits are 16 MiB of gzip data and 32 MiB decompressed.

### 9.2 Reorganizations

Keep the current tip, up to 128 checkpoints before it and the checkpoint of the certificate. A new branch starts from one of them. If it starts elsewhere, begin again from a certificate. In both cases, verify the whole branch first. Then switch only if it has more total work than the current tip, or the same work and a smaller tip ID. The same tip changes nothing.

The check of a block (section 10) holds only while the block is known to be on the chain of the current tip. After a switch, or a restart without the old tip, this is so up to the last block known to be on both the old and the new chain, for example because its ID is in the headers of both. Check later blocks again.

## 10. Blocks

### 10.1 Headers from the tip down to the block

To check the block at `H` from a checkpoint at `N`, take the headers `N, N-1, ..., H, H-1` as frames. Require `H >= 2` and at most 8,192 headers, so `H` is at most 8,190 blocks below the tip.

The first header has the height, ID and state root of the checkpoint. Each following one is canonical, one block lower, and its ID is the `parentId` of the one before. This needs no new proof-of-work check, because the IDs lead back from a verified tip.

The header at `H` gives the transactions root, the AD proofs root and the new state root. Its parent gives the previous state root.

### 10.2 Confirmations and maturity

`D(r)` comes from these headers. `max_diff` is the largest of `max_tail_diff`, every difficulty in the statement's bands and every difficulty in the headers from `N` to `H-1`.

```text
confirmations     = N - H
confirmed_k0      = (confirmations >= 64)
q                 = Q(max_diff)
post_k0_work      = sum(D(r) for r = H+64..N) if confirmed_k0 else 0
mature_exact_tail = confirmed_k0 and post_k0_work >= 2083*q
                    and total_work >= Old(q)
```

- Below 64 confirmations, refuse the block unless the caller explicitly accepts unconfirmed blocks.
- `confirmed_k0` relies on the common-prefix assumption of section 1.
- `mature_exact_tail` adds the work conditions of the 128-bit analysis. All the assumptions of section 1 still apply, including an honest, recent candidate among those compared. If the caller requires it and it is false, refuse the block.
- These values belong to the tip at `N`. A client gives those of its current tip. A better branch can be shorter. A higher `max_diff` can raise `q`, so a mature block can lose this level until more work follows it, even when the chain only grows.
- When the checkpoint at `N` has been extended to `M` (section 9.1) and `N >= H+63`, no old header is needed: `confirmations = M - H`, `post_k0_work` grows by the difference in `total_work`, `q` becomes the larger of its old value and `Q(max_tail_diff)` at `M`, and `mature_exact_tail` follows. This also serves for a block more than 8,190 blocks below `M`.

### 10.3 The two maturity rules differ

Section 8.1 uses a separate maximum for each origin. Section 10.2 uses one maximum for the whole tail, which is simpler and stricter. On the published snapshot (`N = n = 1,827,840`) the last mature heights are therefore 1,823,986 and 1,823,662. Never use `queryMatureHeight` for the block rule.

| Rule | H | N - H | Work from H+64 | Work needed | Result |
|---|---:|---:|---:|---:|---|
| 8.1 | 1,823,986 | 3,854 | 293224676967055360 | 293156188244148224 | mature |
| 8.1 | 1,823,987 | 3,853 | 293142590042144768 | 293156188244148224 | no |
| 10.2 | 1,823,662 | 4,178 | 319711133734797312 | 319689090158915876 | mature |
| 10.2 | 1,823,663 | 4,177 | 319626544907550720 | 319689090158915876 | no |

### 10.4 What to check for each claim

Fetch `GET /blocks/<id>` with the ID found in section 10.1. Each claim has its own check, and none of them proves the others.

**State change: which boxes were spent and created.** Require `B2(adProofs.proofBytes)` to equal the AD proofs root. Build the changes from the transactions (Appendix A.3), then replay them from the state root of `H-1` to that of `H` (Appendix A.4). This proves the IDs of the boxes spent, the exact bytes of the boxes created, and that no other box changed. A box created and spent inside the block cancels out and is not seen. The transaction to which a change belongs is not proven either.

**Inclusion: transaction `X` is in the block.** The caller supplies `X` first. Fetch `GET /blocks/<id>/proofFor/<X>`. Require `leafData = X` and a valid path (Appendix A.2). Reject a path without an expected ID and an expected ID without a path. This proves the ID only.

**Content: what transaction `X` does.** Take the message that the transaction signs (Appendix A.1), require `B2(message) = X`, then parse it. The inputs, data inputs and outputs found are those of `X`. Without the hash, a node can show another transaction beside a genuine ID and path. Without the parsing, it can show other payments under the right ID, as explained below. The ID does not cover signatures.

**Whole section: order, signatures and transient boxes.** Recompute every transaction ID and witness ID, then the Merkle root (Appendix A.2). This is the only check that covers the order of transactions, the signature bytes and a box that is created and spent inside the block. The witness ID covers all the proofs of a transaction joined together, so it does not show where the proof of one input ends. This check is also needed when such a box is read as a data input: the AD proof only shows that it was absent before the block. v0.4.8 does not make this check and refuses such a block.

**Read fields from the proven bytes.** A state root or an ID commits to bytes, and these do not show where a script, a register or an extension value ends for a reader that does not parse them. A node can cut the same bytes at another place, so that its JSON shows another script, height, token list or register while every hash is correct. In a transaction it can also show other payments, since bytes inside a script, a register or an extension value can look like an output. The transaction in `vectors/tx-fields.json` pays 0.001 ERG twice, and also reads as a payment of 100 ERG to somebody else, with the same ID. Only the nanoERG value of a box checked through its own box ID cannot be shifted, because it comes first.

After checking a box or a transaction, parse the checked bytes with a complete Ergo deserializer and use every field it returns, amounts included, not those of the JSON. An object that a library builds from the JSON is not enough, even if its ID is right: some libraries keep a script that they cannot parse as raw bytes. Serialize this object, parse the result and use that.

None of these checks runs a script, verifies a signature or shows that a box is still unspent at the tip.

---

## Appendix A. Bytes of a block

### A.1 Boxes and transactions

`V(x)` is the VLQ of section 5.1. Keep the order of transactions, inputs, data inputs, outputs and tokens given by the node.

A box is

```text
V(value) || ergoTree || V(creationHeight) || u8(tokenCount) ||
(token || V(amount))* || u8(registerCount) || registers ||
transactionId || V(index)
```

`token` is the 32-byte token ID. Registers are R4 to R9 without a gap, in this order, each as its serialized constant. `index` is the position in the outputs. The box ID is `B2` of all these bytes.

The message that a transaction signs is

1. `V(inputCount)`, then for each input its 32-byte box ID, `00` for an empty proof and its context extension: one count byte, then each key (one byte) and its serialized constant, in the order used by the transaction;
2. `V(dataInputCount)`, then each 32-byte box ID;
3. `V(tokenCount)`, then each different token ID of the outputs, in order of first appearance;
4. `V(outputCount)`, then each output like a box, but with `V(position in the token list)` as `token`, and without `transactionId` and `index`.

The transaction ID is `B2` of this message. The order of extension keys matters. In JSON it is the order of the members, which some parsers lose for numeric names: `vectors/avl-small.json` has an extension with key 2 before key 0.

An Ergo library does all this. With `ergo-lib`, build the transaction from the JSON, serialize it with `sigma_serialize_bytes` and parse the result with `Transaction.sigma_parse_bytes`. Compare the `id()` of this second object with the expected ID and use its fields. The first object can have the right `id()` and the wrong outputs (section 10.4).

### A.2 Transactions root

The witness ID of a transaction is `B2` of all its input proofs (`spendingProof.proofBytes`) joined in order, without the first byte of the digest: 31 bytes. It is the hash of an empty string when there is no proof.

For `m` transactions of a modern block the Merkle tree has `2m` leaves: the 32-byte transaction IDs in order, then the 31-byte witness IDs in the same order.

- Leaf: `B2(00 || data)`.
- Two neighbours: `B2(01 || left || right)`.
- A last node without a neighbour: `B2(01 || left)`.

Repeat until one digest is left. It is the `transactionsRoot` of the header.

A `proofFor` answer has `leafData`, the transaction ID, and `levels`, pairs `[sibling, side]` from the leaf to the root. Start with the leaf hash. On side 0 the current hash is on the left, on side 1 on the right. Require 32-byte siblings, a side of 0 or 1 and at least one level. The last hash is the `transactionsRoot`. A transaction ID always has a neighbour at every level, so an empty sibling never occurs.

### A.3 State changes

Go through the transactions in order. For each one:

1. add the IDs of its data inputs to `toLookup`, with repetitions;
2. for each input, if an earlier transaction of this block created the box, cancel that creation. Otherwise add the ID to `toRemove`, and reject the block if it is already there;
3. add its outputs to the created boxes.

Require `B2(bytes) = boxId` for each created box that remains. Sort these boxes and `toRemove`, each by ID as unsigned bytes. The operations are all lookups in order, then all removals, then all insertions.

A lookup must find its box in the tree before the block. The one exception is a box that this block creates and does not spend: the proof then shows that it was absent before, and its insertion proves its content.

### A.4 AVL+ proof

A state root is `rootLabel || u8(height)`. Keys are 32-byte box IDs in unsigned order. Each leaf has a key, a value (the box) and the key of the next leaf. The first leaf has the all-zero key and an empty value. The last `nextKey` is all ones.

- Leaf label: `B2(00 || key || value || nextKey)`.
- Branch label: `B2(01 || balance || leftLabel || rightLabel)`. The balance is the height of the right side minus that of the left: `ff`, `00` or `01`.

A leaf has height 0 and a branch one more than its highest side.

The proof starts with the tree in postorder. Use a stack.

| Tag | Action |
|---|---|
| `03` | Push a hidden subtree: the next 32 bytes are its label. |
| `02` | Push a leaf: key (32 bytes), `nextKey` (32 bytes), value length (BE32), value. The key is left out when no `03` came since the previous `02`: it is then the `nextKey` of that leaf. |
| `ff`, `00`, `01` | Pop the right side, then the left side, and push their branch with this balance. |
| `04` | End of the tree. Exactly one node is left. |

Reject other tags, missing bytes and an empty stack. Require the root label of the previous state root. Its last byte is the height of the tree, and the heights below follow from the balances. Reject a proof with more levels of branches than this height.

The bytes after `04` are directions, read from the lowest bit of each byte. Reject an operation on the all-zero or all-ones key. Each operation starts at the current root and reads one bit per branch: 1 goes left, 0 goes right. It ends at a leaf with `leaf.key <= key < leaf.nextKey`. Equality means that the key is present. Otherwise it is absent.

- **Lookup** changes nothing.
- **Insert** requires absence. The leaf is replaced by a branch with two leaves: the old one, now followed by the new key, and the new one, followed by the old `nextKey`.
- **Remove** requires presence. The victim is the first leaf on the right side of the last branch where the path turned right. The leaf just before it, the last leaf on the left side of that branch, takes over its `nextKey`. If the right side is the victim alone, the branch is replaced by its left side. Otherwise the updated leaf before it takes the place of the victim, and its old place is removed: its sibling replaces their parent, or the right side replaces the whole branch when the left side was that leaf alone.

After each change recompute labels, balances and heights from the bottom up. When a balance reaches 2 or -2, rotate as in any AVL tree. For the left-heavy case, rotate right if the left child's balance is at most 0. Otherwise rotate the left child to the left first. The other case is the mirror image. A right rotation turns `((A,B),C)` into `(A,(B,C))`. An operation that needs the inside of a hidden subtree fails.

At the end, require both the label and the height of the new state root.

The reference client limits an AD proof to 4 MiB, a block to 32,768 operations, block JSON to 16 MiB and `proofFor` JSON to 1 MiB. Its WebAssembly entry takes the AD proof, box IDs and created boxes as hexadecimal in one JSON input of at most 8 MiB, so together they stay below 4 MiB.

It also refuses a proof with too many nodes. Let `ops` be the number of operations, `dels` the number of removals, `h` the height in the previous state root and `B = 1 + max(h, ceil(log2(ops)))`, with a logarithm of 0 when `ops` is 0 or 1. The tags `03`, `02`, `ff`, `00` and `01` may occur at most `(ops + dels)*(2*h + 1) + dels*(B + floor(B/2)) + 1` times in total. The formula comes from Appendix B of the [AVL+ paper](https://eprint.iacr.org/2016/994), through the `scrypto` library of Ergo nodes. A node applies it with `dels = ops`, which allows more nodes. Unused direction bits and bytes at the end are not an error.

## Appendix B. Test vectors

The files in [`vectors/`](vectors/) hold bytes in hexadecimal and integers above `2^53` as decimal strings. They describe the published snapshot unless stated otherwise.

| Files | Sections | Content |
|---|---|---|
| `artifacts.json` | EIP 4.1 | Address, size and SHA-256 of the four published files |
| `certificate.json`, `statement.json` | 2, 3 | Position and value of the fields. Positions in `envelope` count from the start of the proof they describe. |
| `zisk-stir-audit.json`, `dual-audit.json` | 4.1 | First and last draw at each scale. Records count from 0. `sortedCoordinateSha256` covers all positions in increasing order, as BE128. `emittedMapSha256` covers BE128(position) and BE32(record) in the order of the draws. |
| `sampler-edges.json` | 4.1 | Rejected draws, which are too rare to occur in a file |
| `zisk-stir-mmr.json`, `dual-mmr.json`, `mmr-small.json` | 4.2 | Peaks, and which siblings each one uses. The small tree has seven one-byte strings in place of headers. |
| `encoding.json`, `headers.json`, `daa.json` | 5, 6.1 | Integers, frames, difficulties, ten headers with their proof of work, retargets. Fields of a header are offset, size and value. The `synthetic` and `legacy` cases are invented. |
| `maturity.json` | 8.1, 10.2 | Both maturity rules around their limits |
| `ranking.json` | 8.2 | Order of certificates, with invented work and IDs |
| `gzip.json` | EIP 4 | Accepted and refused gzip files, with small limits |
| `negative.json` | 2 to 7 | One change per case, made in the decompressed file. All are refused. `reason` names the change, and `error` is a part of the message of v0.4.8. |
| `boundaries.json` | 5.1, 7, 9.1, 10, A.1 | Limits on heights, header counts and clock, and requests with or without an expected ID |
| `blocks.json`, `continuation-*.gz`, `block-*.json.gz` | 9, 10, A | 384 headers after the snapshot and three blocks with their path, changes and roots |
| `avl-small.json` | A | Two invented blocks on a small tree. In `ephemeral` a transaction reads a box created and spent in the same block. |
| `box-fields.json` | 10.4 | One real box and another reading of the same bytes |
| `tx-fields.json` | 10.4, A.1 | One invented transaction and another reading of the same bytes, both in the form of a node's answer. A wallet must show the outputs of `parsed`. |

Three programs check them:

- `packages/light-wasm/test/format-vectors.mjs` computes sections 2 to 8.1 and 10.2 from this text, except 5.2 and 6.1, then runs the WebAssembly client;
- `packages/light-wasm/test/format-pow-blocks.mjs` computes sections 5.2 and 10.4, `Bj` of section 6.1 and Appendix A from this text, without the client;
- `crates/ergo-nipopow-v2-light/tests/format_vectors.rs` runs the native client.

Some values only help to find a mistake in a new implementation, such as the steps of a proof of work or the bit offsets in an AVL proof. The client does not expose them.
