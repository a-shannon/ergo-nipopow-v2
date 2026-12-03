# `@ergo-nipopow-v2/light-wasm`

Zero-dependency strict `V2Production128` Ergo NiPoPoW V2 WebAssembly light-client verifier for wallets (Nautilus, Minotaur, Fleet SDK dApps), browsers, and Node.js.

- **Zero runtime npm dependencies, zero prover SDK, zero JS WASM imports.**
- **Prebuilt `.wasm` included in the npm tarball:** `@ergo-nipopow-v2/light-wasm/ergo_nipopow_v2_light.wasm` (~840–865 KiB compressed in the npm tarball, built with `cargo build --locked` from source in CI with npm `--provenance` attestation — no Rust toolchain needed to install and run).
- **Pinned `v0.4.0` ZisK STIR verifying key by default:** `verifyCert` refuses custom VKs unless explicitly opting into `verifyCertUnsafeCustomVk` (`vk_pinned: false`), and explicitly reports `openvm_half_verified: false` for Dual containers.
- **Bounded streaming continuation, live WASM batch cap & 128-block fork-choice rollback:** `syncCheckpointChunked` fetches, verifies, and discards headers in bounded chunks (`<= 2,048` headers, enforcing Ergo's `+20 min` future-timestamp drift guard by default via `Date.now()`), live WASM continuation calls (`now_ms > 0`) enforce the same `<= 2,048`-header ceiling before header decoding/PoW verification, gzip decoding enforces single-member streams with zero trailing bytes, and `initSyncState` / `advanceOrReorg` supports heaviest-work reorgs within a 128-block rollback ring.
- **Panic-free, depth-bounded Ergo AVL+ `ADProofs` & Tx Merkle verification:** `verifyCheckpointBlockState` supports chains up to `8,192` headers behind tip, handles external `dataInputs` (`Some(_)` required) and surviving intra-block `dataInputs` (`None` permitted strictly when authenticated by `created_boxes` and `curr_header.state_root`; ephemeral created+read+spent intra-block `dataInputs` require full `transactionsRoot` authentication), enforces `k_0 = 64` confirmations by default, and reports both `confirmed_k0` (standard PoW fork-choice depth) and `mature_exact_tail` (stateless 128-bit exact-tail maturity guard, ~3,854 blocks).

## Install

```bash
npm install @ergo-nipopow-v2/light-wasm
```

## Minimal Wallet / dApp Usage (Node.js >= 18 & Browsers)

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
const cold = client.verifyCert(certGzBytes, tailGzBytes);

// 3. Catch up in bounded chunks (<= 2,048 headers/chunk, +20 min clock guard enabled by default)
const synced = await syncCheckpointChunked(client, "https://node.ergo.watch", cold.checkpoint_json, {
  count: 256,
  syncStateJson: client.initSyncState(cold.checkpoint_json),
});

// 4. Verify any k_0-confirmed (>= 64 confirmations) or 128-bit exact-tail mature (~3,854 conf) block
//    within 8,192 blocks of the synced tip
const targetHeight = synced.tip_height - 64;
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

## Optional: Rebuild the `.wasm` Binary From Source

From the repository root (`https://github.com/a-shannon/ergo-nipopow-v2`):

```bash
rustup target add wasm32-unknown-unknown
cargo build --locked -p ergo-nipopow-v2-light --no-default-features --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/ergo_nipopow_v2_light.wasm packages/light-wasm/
```

Live browser demo: https://a-shannon.github.io/ergo-nipopow-v2/
