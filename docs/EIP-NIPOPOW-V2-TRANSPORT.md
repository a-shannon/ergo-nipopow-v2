# Opt-In Read-Only Node Transport for Ergo NiPoPoW V2 Certificates

- Author: A. Shannon
- Status: Proposed
- Created: 27-November-2026
- Last edited: 23-December-2026
- License: CC0
- Forking: not needed
- File format and test vectors: [NiPoPoW V2 format](https://github.com/a-shannon/ergo-nipopow-v2/blob/778ac47a9c8775a91ad654260c9b0792a8ec8167/docs/NIPOPOW-V2-FORMAT.md), called "the Format" below
- Client and verifier: [`ergo-nipopow-v2` v0.4.8](https://github.com/a-shannon/ergo-nipopow-v2/tree/v0.4.8), with a [WebAssembly package](https://www.npmjs.com/package/@ergo-nipopow-v2/light-wasm) and a [browser demo](https://a-shannon.github.io/ergo-nipopow-v2/)
- Node routes: draft [`ergoplatform/ergo#3010`](https://github.com/ergoplatform/ergo/pull/3010)

---

## 1. Abstract

This EIP adds four optional, read-only HTTP routes to Ergo full nodes. They serve **NiPoPoW V2** certificates, the recent headers that complete them and an archive for renewing them. A browser, mobile or desktop client downloads about 6 MiB, verifies it locally from genesis, then follows the chain with ordinary block headers.

Consensus, mining and existing routes do not change. A serving node stores a few static files and computes no proof. Clients do not have to trust it.

---

## 2. Motivation

A certificate with the profile `V2Production128` proves a chain of headers from genesis to a height `n`. The published one stops at `n = 1,827,840`, after 407 MiB of headers. With its tail it takes 5.99 MiB, or 6.23 MiB when it carries a second proof.

These files come from one release page today. Once nodes serve them:

1. a new client can compare several independent nodes during its first sync;
2. anyone can make a newer certificate from a 6.58 MiB archive, whose frozen proofs cover 99.5% of the history;
3. wallets can rely on fixed addresses, size limits and caching rules.

---

## 3. Client verification

MUST, SHOULD and MAY have the meaning given in BCP 14. The Format gives the exact bytes, formulas and keys.

Nothing in `/info`, in an HTTP header or in a node's JSON is a proof.

### 3.1 Certificate and tail

A client MUST NOT use a certificate unless all five checks pass. The proof shows that the headers from genesis to `n` are linked and have the right difficulties, but not their proof of work. The audit checks the work on headers drawn at random, and the tail gives every recent header.

1. **Encoding.** The file starts with `NPV2MMR1` and decodes with bincode 1.3.3, fixed-width little-endian integers and no byte left over. Its statement has the profile `V2Production128` (logical ID 3, encoded as 2) and `sampled_eligible = true`, which means enough certified work for this profile. A checkpoint is what a client saves of its verified state: the statement, a verified header and its total work (Format section 9). When loaded from storage, it gets the same two checks.
2. **Proof.** The ZisK proof is in its compressed STIR form and verifies with the client's own keys, for the SHA-256 of the exact statement bytes. The client MUST NOT take a key from a server. It refuses an uncompressed FRI proof and a file with only an OpenVM proof. When a file carries both proofs (`DualZiskV14OpenVmV21`), a light client verifies the ZisK one and MUST report `openvm_half_verified = false`. A full verifier checks both.
3. **Work audit.** From the statement and the complete proof, the client derives by hashing 982 positions at each scale of cumulative work. The file has the header that covers each position. Every such header is canonical, has valid Autolykos proof of work, spans a range of work equal to its difficulty and belongs to the header tree of the statement (`mmr_root`).
4. **Tail.** The tail has every header from `b + 1` to `n`, where `b` is the bootstrap height in the statement. Starting from the bootstrap header, each one is canonical, names the previous one as its parent and has a later timestamp, the EIP-37 difficulty that follows from the statement's anchors and valid proof of work. The last one has the height, ID and total work given in the statement.
5. **Height in use.** A header at height `H` in the tail can be relied on when `H + 63 <= n` and enough work follows it (Format section 8.1). `queryMatureHeight` is the highest such height.

The proof guarantees the other values in the statement, such as sums and maxima over old headers. Clients need not check them again.

The sampling error is at most `2^-128.35` against `2^80 + 1` proof-of-work queries, provided that one of the compared candidates is honest and recent. Format section 1 gives the complete assumptions and the separate figures for the proof systems.

### 3.2 Current and historical results

A certificate does not show that `n` is recent. The published one ends on 13 July 2026 and is still a valid starting point.

Before presenting a result as current, a client MUST follow the chain to the network's tip (section 4.6), refusing any header dated more than 20 minutes after its clock. It MUST then apply an age limit to the timestamp of the last header it verified. The wallet chooses this limit. A limit on the age of the certificate does not replace it, and would refuse good starting points.

Without an age limit or a clock it trusts, the client MUST present the result as historical.

### 3.3 Several nodes and reorganizations

A client SHOULD query at least two nodes with different operators. It drops every candidate that fails a check, brings the others up to date and keeps the one with the most total work at its verified tip. At equal work, the smaller tip ID wins. IDs are compared as unsigned bytes from first to last. If only one candidate is left, the client cannot tell whether a better chain was withheld.

Candidates can start from certificates of different ages, each verified at its own height `H`. A client MAY rank certificates to choose where to start (Format section 8.2), but MUST compare all verified candidates at their tips.

While following the chain, a client keeps its tip, up to 128 earlier checkpoints and that of the certificate. After a reorganization it verifies the other branch from one of them, or from a certificate if none connects. It MUST NOT replace its tip by one that loses under the rule above.

The check of a block holds only while the client knows that this block is on the chain of its current tip. A switch or a restart without the old tip can end this. The client MUST then check the block again.

### 3.4 Finality

With a verified tip at height `N`, a block at height `H` on its chain has `N - H` confirmations. A client MUST give finality at its current tip, not an earlier one: a better chain can be shorter, and higher difficulty asks for more work. It MUST keep three results apart.

- **Unconfirmed:** fewer than 64 confirmations. Shown only on explicit request.
- **Confirmed** (`confirmed_k0`): at least 64 confirmations, about two hours. This relies on the usual assumption that most mining power is honest.
- **Mature** (`mature_exact_tail`): the block also meets the work conditions of Format section 10.2. Like every result here, it needs an honest and recent candidate among those compared (section 3.3). It took 4,178 blocks at the published snapshot.

### 3.5 What a verified block proves

Section 4.6 describes how a client verifies a block. A wallet MUST NOT claim more than what it checked.

| Claim about block `H` | What the client needs |
|---|---|
| These boxes were spent and these were created (a box created and spent inside the block does not appear) | The AD proof, replayed from the state root of `H-1` to that of `H` |
| It contains the transaction with this ID | A Merkle path that starts from an ID the client already expects |
| This transaction has these inputs and outputs | The bytes of the transaction, which hash to this ID and which the client parses itself |
| The order of transactions, the signatures they carry, and boxes created and spent inside the block | All transaction and witness IDs, recomputed, and the Merkle root they give |

A Merkle path proves an ID, not the content that a node displays next to it. State roots and IDs commit to serialized bytes. After checking them, a wallet MUST parse these same bytes with a complete Ergo deserializer and take every field it shows from the result, amounts included. A node's JSON can divide the bytes into other fields, and so show other payments, without changing any hash (Format section 10.4).

The client does not run scripts or verify signatures. Neither does it know from this block alone that a box is still unspent. A balance needs evidence up to the current tip.

---

## 4. HTTP interface

A node with `ergo.node.nipopowV2.serve = true` serves the routes below under `/nipopow/v2/`. The setting is off by default. A static mirror can publish the same files, and clients verify them in the same way.

**Requests.** Each route accepts GET and HEAD. Names and values are case-sensitive and compared after percent-decoding. The server MUST answer 400 to an unknown, repeated or empty parameter and to a value not listed here, so that a mistyped request never returns another file. Every route except `/info` accepts `tip=<height>`, a decimal integer from 1 to 2147483647 without sign or leading zero, to ask for the snapshot at that height.

**Status codes.**

| Code | Meaning |
|---|---|
| 200 | The whole file follows |
| 304 | The client's copy, named in `If-None-Match`, is still the one served |
| 400 | Invalid parameters |
| 404 | The server does not have this file, encoding or snapshot |
| 503 | No valid bundle, node not ready, or snapshot not on the node's best chain |

A client treats any other answer as "not available here" and MUST NOT use a partial body. Ergo nodes answer 400 to unknown paths, so a 400 to `/info` without parameters means that the node does not have these routes.

**Exact bytes.** `encoding=gzip` selects a file that is itself gzip data. It is not HTTP compression. Servers and proxies MUST send the file unchanged and without `Content-Encoding`.

**Caching.** Each file has a strong `ETag`: the SHA-256 of its bytes, in lowercase hexadecimal between double quotes. `/info` needs none. Responses with status 200 or 304 carry `Cache-Control: public, no-cache, no-transform`, so a cache asks again before reusing a file. A height does not identify a file: after a reorganization or a renewed proof, the same height has other bytes. Errors carry `Cache-Control: no-store`.

**Browsers.** Responses carry `Access-Control-Allow-Origin: *` and expose `ETag, Content-Encoding, Content-Length, Cache-Control`. Preflight responses allow the `If-None-Match` header.

**Size limits.** A client MUST stop at these limits while downloading and while decompressing. It MUST refuse a gzip file with a second member or any byte after the first one.

| File | gzip | Raw or decompressed |
|---|---:|---:|
| Certificate | 12 MiB | 16 MiB |
| Tail | 8 MiB | 16 MiB |
| L1 archive | 16 MiB | 64 MiB |
| `/info` | | 64 KiB |

### 4.1 `GET /nipopow/v2/info`

Describes the snapshot served now, as JSON.

```json
{
  "specVersion": "v2.1",
  "profile": "V2Production128",
  "snapshotTipHeight": 1827840,
  "snapshotTipId": "20ed709e5e9ba0d40fa941b2de53a3cdbd5bf29950b4a40adad8d244209ff9b3",
  "bootstrapHeight": 1819644,
  "queryMatureHeight": 1823986,
  "statementSha256": "e7981fbc64af4abdd38292792584f1d9850ee6fb293f12c27f2dead07a55edbc",
  "ziskRootVk": [
    "11772000642296811191",
    "2917608110684279903",
    "7269122849900466967",
    "12697094355253129467"
  ],
  "availableBackends": ["DualZiskV14OpenVmV21", "ZiskStirV14"],
  "artifacts": {
    "dualCertGz": { "bytes": 5176961, "sha256": "0455f0be8e3d0526a9b0b5f4c86e6f8a824dc4e0934036d0b683b88de7801ba2" },
    "ziskStirCertGz": { "bytes": 4918630, "sha256": "22aa9e474bda16c32acdd8a0d5cde0c273d85892af078f01f63a88f047ecca2b" },
    "tailGz": { "bytes": 1360716, "sha256": "753ed8a27a9e4dfbcd262e2eb8c0f75b453e704fb745f31e2dbdeaed9edd40e2" },
    "ziskL1Archive": { "bytes": 6900514, "sha256": "9d938e4ccee202bba45a21c9295be96df842d1d87a3c1c31ce20d74e09b0c218" }
  },
  "nodeFullHeight": 1827976
}
```

- `ziskRootVk` is four decimal strings, because these numbers can exceed what JavaScript and signed 64-bit integers can hold.
- `artifacts` lists the files that the node stores. Raw copies, when present, are `dualCertRaw`, `ziskStirCertRaw` and `tailRaw`. A file not listed gives 404.
- `nodeFullHeight` is the height of the node's last full block.

These values are hints. A client SHOULD use them as follows.

1. Before downloading, compare `profile` and `ziskRootVk` with its own. If they differ, it cannot verify this snapshot.
2. Request each file with `tip=<snapshotTipHeight>`, then compare its size and SHA-256 with `artifacts`.
3. On any difference, drop all files of this snapshot and read `/info` again, since the node may have changed snapshots in between. If it fails again, use another node.

### 4.2 `GET /nipopow/v2/certificate?backend=zisk-stir|dual&encoding=gzip|raw`

Returns the certificate as `application/octet-stream`. The defaults are `zisk-stir` and `gzip`. A node MAY offer a single backend or encoding. All the certificates of a snapshot contain the same statement.

### 4.3 `GET /nipopow/v2/tail?encoding=gzip|raw`

Returns the headers from `bootstrapHeight + 1` to `snapshotTipHeight` as `application/octet-stream`. Each header is preceded by its length as a 4-byte little-endian integer, from 1 to 514. The default is `gzip`. The published tail has 8,196 headers.

### 4.4 `GET /nipopow/v2/l1-archive`

Optional. A certificate is built from Level-1 proofs, which each cover a range of heights. This route returns them as a `.tar.gz` archive, so that a newer certificate can be made without proving the old history again. The published one has 17 proofs, 14 of them frozen up to height 1,818,624. Verifying a certificate does not need it.

### 4.5 Checks before serving

Before a node serves a bundle, its operator MUST verify the certificate and tail with pinned keys, for example with `ergo-nipopow-v2-aggregator verify-cert`, or with `ergo-nipopow-v2-light verify-cert` when only the ZisK proof is offered.

For every request, the node MUST check that `snapshotTipId` is the header at `snapshotTipHeight` on its own best chain, and answer 503 if it is not. A new snapshot SHOULD replace the old one as a whole, for example by switching a symbolic link to a new directory. Files being served SHOULD NOT be overwritten. `/info` and each `ETag` then always describe the bytes sent.

The reference node reads one directory. Its `info.json` has the fields of section 4.1, except `nodeFullHeight`. The comments in the node's `application.conf` give the file names.

### 4.6 Following the chain and verifying blocks

This uses existing node routes. Clients read JSON integers without rounding them.

**New headers.** `GET /blocks/chainSlice?fromHeight=<h1>&toHeight=<h2>` gives the headers above `h1` up to `h2`. The client requires each height exactly once and ignores rows outside this range. It encodes every header in binary form, computes its ID and makes the same checks as in the tail (section 3.1), starting from its checkpoint. The reference client verifies at most 2,048 headers per call and then discards them.

**A block at height `H`** (`H >= 2`, at most 8,190 blocks below the verified tip):

1. Fetch the headers from the tip down to `H-1`. Each one is the parent of the one before. This authenticates the block ID, the state roots of `H-1` and `H`, and the transactions root and AD proofs root of `H`.
2. Fetch `GET /blocks/<id>` with that ID, never with a height. The BLAKE2b-256 hash of `adProofs.proofBytes` equals `adProofsRoot` in the header.
3. Replay the changes of the block on the AD proof: all data inputs, then the boxes spent, then the boxes created (Format section 10 and Appendix A). The result is exactly the state root of `H`.
4. For a transaction, fetch `GET /blocks/<id>/proofFor/<txId>` with the expected ID. `leafData` equals this ID and the path leads to the transactions root. A path without an expected ID is refused.

When a transaction reads, as a data input, a box created and spent in the same block, step 3 cannot authenticate that read. The client refuses the block unless it also verifies the whole transaction section.

An older block needs a certificate or checkpoint closer to it.

---

## 5. P2P transport

Announcing or sending certificates over the P2P network is out of scope. A later EIP can define it once these routes have been measured on mainnet nodes.

---

## 6. Compatibility and cost

- No fork. Nodes that do not enable the setting behave as before.
- Serving node: 17.5 MiB of disk for both backends, the tail and the archive, or 12.6 MiB with ZisK only. No proving.
- Client: a 5.4 MB WebAssembly file, about 0.86 MB with gzip. Following the chain costs about 0.9 MB of JSON headers a day.

---

## 7. Measurements

These were taken with versions 0.4.0 to 0.4.7 on the published snapshot. They are not requirements.

| Operation | Download | Time |
|---|---:|---:|
| First sync in V8, ZisK proof and tail | 5.99 MiB | 4.4 to 4.7 s |
| First sync, native, both proofs and tail | 6.23 MiB | 3.5 s |
| 136 to 256 new headers in V8 | | 28 to 50 ms |
| State change of one block, 2.8 to 38.7 KiB of AD proof | | 0.05 to 2 ms |
| Proof of one segment of 63 headers on 16 CPU cores, 43 GiB of RAM. A renewal needs several segments and the proofs that join them. | | 10 min 9 s |
