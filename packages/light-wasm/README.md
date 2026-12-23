# `@ergo-nipopow-v2/light-wasm`

Zero-dependency strict `V2Production128` Ergo NiPoPoW V2 WebAssembly light-client verifier for wallets (Nautilus, Minotaur, Fleet SDK dApps), browsers, and Node.js.

- **Zero runtime npm dependencies, zero prover SDK, zero JS WASM imports.**
- **Prebuilt `.wasm` included in the npm tarball:** `@ergo-nipopow-v2/light-wasm/ergo_nipopow_v2_light.wasm` (~840–865 KiB compressed in the npm tarball, built with `cargo build --locked` from source in CI with npm `--provenance` attestation — no Rust toolchain needed to install and run).
- **Pinned `v0.4.0` ZisK STIR verifying key by default:** `verifyCert` refuses custom VKs unless explicitly opting into `verifyCertUnsafeCustomVk` (`vk_pinned: false`), and explicitly reports `openvm_half_verified: false` for Dual containers.
- **Bounded streaming continuation, live WASM batch cap & 128-block fork-choice rollback:** `syncCheckpointChunked` fetches, verifies, and discards headers in bounded chunks (`<= 2,048` headers, enforcing Ergo's `+20 min` future-timestamp drift guard by default via `Date.now()`), live WASM continuation calls (`now_ms > 0`) enforce the same `<= 2,048`-header ceiling before header decoding/PoW verification, gzip decoding enforces single-member streams with zero trailing bytes, and `initSyncState` creates a `LightSyncState` with a separate anchor and room for the tip plus 128 ancestors. Pass the string returned by `initSyncState` as `syncStateJson` to `syncCheckpointChunked`. Persist the resulting `sync_state_json` and `checkpoint_json` together. Without `syncStateJson`, the sync result can contain a null `sync_state_json`. At equal height, `syncCheckpointChunked` reports a mismatch between available tip IDs without fetching a competing branch. Supply headers linked to a retained ancestor or the anchor to `advanceOrReorg`, or repeat cold verification. Greater cumulative work wins. At equal work, the smaller `tip_id` wins.
- **Panic-free, depth-bounded Ergo AVL+ `ADProofs` & Tx Merkle verification:** `verifyCheckpointBlockState` accepts at most `8,192` descending headers including the tip and the target's parent (target height at least `2`, at most `8,190` blocks behind the tip), handles external `dataInputs` (`Some(_)` required) and surviving intra-block `dataInputs` (`None` permitted strictly when authenticated by `created_boxes` and `curr_header.state_root`; ephemeral created+read+spent intra-block `dataInputs` require full `transactionsRoot` authentication), enforces `k_0 = 64` confirmations by default, and reports both `confirmed_k0` (standard PoW fork-choice depth) and `mature_exact_tail` (stateless 128-bit exact-tail maturity guard, 4,178 blocks at the published snapshot).

## Install

```bash
npm install @ergo-nipopow-v2/light-wasm
```

## Minimal Wallet / dApp Usage (Node.js >= 18 & Browsers)

The 2,048-header limit applies to one live continuation batch. `syncCheckpointChunked` also caps each catch-up call at 250,000 headers (`maxTotalHeaders` can lower this cap, not raise it). For a longer gap, request smaller spans or use a newer verified checkpoint. For untrusted downloads, use a streaming response reader. The `arrayBuffer()` fallback reads the entire body before checking its actual length, so the byte limit alone does not bound peak memory.

```js
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import {
  NiPoPoWV2Wasm,
  syncCheckpointChunked,
  fetchLiveBlockProofBundle,
} from "@ergo-nipopow-v2/light-wasm";

// 1. Load bundled pure-Rust WASM verifier (zero JS imports)
//    Node.js:
const require = createRequire(import.meta.url);
const wasmBytes = readFileSync(
  require.resolve("@ergo-nipopow-v2/light-wasm/ergo_nipopow_v2_light.wasm")
);
//    Vite / modern bundlers:
//    import wasmUrl from "@ergo-nipopow-v2/light-wasm/ergo_nipopow_v2_light.wasm?url";
//    const wasmBytes = new Uint8Array(await (await fetch(wasmUrl)).arrayBuffer());

const client = await NiPoPoWV2Wasm.load(wasmBytes);

// 2. Cold-verify 128-bit certificate + exact tail once against pinned v0.4.0 VK; persist 5.6 KiB checkpoint
// The default query height (1,823,986) belongs to this snapshot.
// For another snapshot, pass an explicit third argument to verifyCert.
// To rank several certificates, use one query height. If a certificate does not accept it,
// verify that one at its own height. In every case, run step 3 up to the tip of each node
// (count: 0). Then compare BigInt(parseJsonLosslessInts(synced.checkpoint_json).total_work)
// and, if equal, take the smaller synced.tip_id. This package exports parseJsonLosslessInts.
const cold = client.verifyCert(certGzBytes, tailGzBytes);

// 3. Catch up in bounded chunks (<= 2,048 headers/chunk, +20 min clock guard enabled by default)
const synced = await syncCheckpointChunked(client, "https://node.ergo.watch", cold.checkpoint_json, {
  count: 256,
  syncStateJson: client.initSyncState(cold.checkpoint_json),
});

// 4. Check a block at least 64 and at most 8,190 blocks behind the tip (height >= 2).
//    Read mature_exact_tail separately. The confirmation count alone does not establish it.
const targetHeight = synced.tip_height - 64;
//    To check a specific payment, pass its 64-hex tx ID as the fourth argument.
//    The default selector (index 0) is resolved by the untrusted node, so it only
//    proves inclusion of the transaction reported in verified_tx_id.
//    If you build the JSON yourself, merkle_tx_proof requires a matching expected_tx_id.
const bundle = await fetchLiveBlockProofBundle(
  "https://node.ergo.watch",
  synced.tip_height,
  targetHeight
);
const verified = client.verifyCheckpointBlockState(
  synced.checkpoint_json,
  bundle.headerChainDescU32le,
  bundle.blockProofJson
);
console.log(
  verified.height,
  verified.confirmations,
  verified.confirmed_k0,
  verified.mature_exact_tail,
  verified.next_state_root,
  verified.verified_tx_id
);
```

`verified_tx_id` shows that this ID is in the block. It does not show what the transaction does. A node's JSON can show other payments under the right ID, so parse the bytes that have this ID and use only the result. With `ergo-lib`:

```js
const fromNode = Transaction.from_json(transactionJson);
const transaction = Transaction.sigma_parse_bytes(fromNode.sigma_serialize_bytes());
if (transaction.id().to_str() !== verified.verified_tx_id) throw new Error("another transaction");
// Show the inputs and outputs of `transaction`, never those of `fromNode` or of the JSON.
```

Section 10.4 of the [format](https://github.com/a-shannon/ergo-nipopow-v2/blob/main/docs/NIPOPOW-V2-FORMAT.md) explains why.

## Optional: Rebuild the `.wasm` Binary From Source

From the repository root (`https://github.com/a-shannon/ergo-nipopow-v2`):

```bash
rustup target add wasm32-unknown-unknown
cargo build --locked -p ergo-nipopow-v2-light --no-default-features --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/ergo_nipopow_v2_light.wasm packages/light-wasm/
```

Live browser demo: https://a-shannon.github.io/ergo-nipopow-v2/
