// Dedicated Web Worker keeping Ergo NiPoPoW V2 WASM verification off the UI thread.
import {
  NiPoPoWV2Wasm,
  PROD128_MIN_CONFIRMATIONS,
  syncCheckpointChunked,
  fetchLiveBlockProofBundle,
} from "./nipopow-v2.js";

let wasmClient = null;
let lastWasmBytes = null;

async function ensureClient() {
  if (!wasmClient) throw new Error("WASM not initialized");
  if (wasmClient._poisoned && lastWasmBytes) {
    wasmClient = await NiPoPoWV2Wasm.load(lastWasmBytes);
  }
  return wasmClient;
}

self.onmessage = async (ev) => {
  const { id, type, payload } = ev.data;
  try {
    if (type === "init") {
      lastWasmBytes = payload.wasmBytes;
      wasmClient = await NiPoPoWV2Wasm.load(payload.wasmBytes);
      self.postMessage({
        id,
        ok: true,
        result: { instantiateMs: wasmClient.instantiateMs, rawBytes: payload.wasmBytes.byteLength },
      });
    } else if (type === "verifyCert") {
      const client = await ensureClient();
      const res = client.verifyCert(
        payload.certBytes,
        payload.tailBytes,
        payload.queryHeight ?? 1823986,
        payload.vkCsv ?? ""
      );
      const sync_state_json = client.initSyncState(res.checkpoint_json);
      self.postMessage({ id, ok: true, result: { ...res, sync_state_json } });
    } else if (type === "initSyncState") {
      const client = await ensureClient();
      const sync_state_json = client.initSyncState(payload.checkpointJson);
      self.postMessage({ id, ok: true, result: { sync_state_json } });
    } else if (type === "extendTail") {
      const client = await ensureClient();
      const res = client.extendTail(
        payload.checkpointJson,
        payload.extBytes,
        payload.nowMs !== undefined ? payload.nowMs : Date.now()
      );
      self.postMessage({ id, ok: true, result: res });
    } else if (type === "extendLiveFromNode") {
      const client = await ensureClient();
      const { nodeUrl, checkpointJson, count } = payload;
      const syncStateJson =
        payload.syncStateJson || client.initSyncState(checkpointJson);
      // Omit `nowMs` so `syncCheckpointChunked` refreshes `Date.now()` per chunk and
      // passes `syncStateJson` through `advanceOrReorg` (maintaining the 128-block rollback ring).
      const res = await syncCheckpointChunked(client, nodeUrl, checkpointJson, {
        count,
        syncStateJson,
        onProgress: (prog) => self.postMessage({ id, progress: prog }),
      });
      self.postMessage({ id, ok: true, result: res });
    } else if (type === "verifyLiveStateProof") {
      const client = await ensureClient();
      let fixtureInput = payload.fixtureBytes;
      if (payload.allowUnconfirmed || payload.ignoreClock) {
        const rawText =
          typeof fixtureInput === "string"
            ? fixtureInput
            : new TextDecoder("utf-8").decode(fixtureInput);
        const obj = JSON.parse(rawText);
        if (payload.allowUnconfirmed) obj.allow_unconfirmed = true;
        if (payload.ignoreClock) obj.ignore_clock = true;
        fixtureInput = JSON.stringify(obj);
      }
      const res = client.verifyLiveStateProof(
        payload.checkpointJson,
        payload.extBytes,
        fixtureInput,
        payload.nowMs !== undefined ? payload.nowMs : payload.ignoreClock ? 0 : Date.now()
      );
      self.postMessage({ id, ok: true, result: res });
    } else if (type === "verifyLiveBlockFromNode") {
      const client = await ensureClient();
      const {
        nodeUrl,
        checkpointJson,
        targetHeight,
        txSelector,
        allowUnconfirmed,
        requireExactTailMaturity,
      } = payload;
      const ckpt = JSON.parse(checkpointJson);
      const minConf = allowUnconfirmed ? 0 : PROD128_MIN_CONFIRMATIONS;
      const defaultH = allowUnconfirmed
        ? ckpt.tip_height
        : Math.max(2, ckpt.tip_height - PROD128_MIN_CONFIRMATIONS);
      const h = targetHeight > 0 ? targetHeight : defaultH;
      const bundle = await fetchLiveBlockProofBundle(
        nodeUrl,
        ckpt.tip_height,
        h,
        txSelector,
        minConf,
        Boolean(requireExactTailMaturity)
      );
      const res = client.verifyCheckpointBlockState(
        checkpointJson,
        bundle.headerChainDescU32le,
        bundle.blockProofJson
      );
      self.postMessage({
        id,
        ok: true,
        result: {
          ...res,
          node_reported_tx_count: bundle.nodeReportedTxCount,
        },
      });
    } else {
      throw new Error(`Unknown worker action: ${type}`);
    }
  } catch (err) {
    self.postMessage({ id, ok: false, error: err?.message || String(err) });
  }
};
