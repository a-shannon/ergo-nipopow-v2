#!/usr/bin/env node
// ==============================================================================
// Ergo NiPoPoW V2 — Real V8 WebAssembly Execution Benchmark & Verification
// ==============================================================================
// Zero npm dependencies. Instantiates the compiled `ergo_nipopow_v2_light.wasm`
// module directly inside V8 and verifies:
//   1. Cold V2Production128 verification (.gz ZisK STIR + .gz exact tail) + pinned VK refusal
//   2. Returning-user `extend-tail` & `LightSyncState` rollback ring (+136 live mainnet headers)
//   3. Live post-STARK block 1,827,976 AVL+ ADProofs & Tx Merkle (default k_0=64 refusal + opt-in)
//   4. Isolated 1-bit PoW tamper & negative clock rejection inside WebAssembly (fail-closed)
//   5. `wasm_verify_checkpoint_block_state` (expected_tx_id binding, empty txId refusal, k_0=64 &
//      exact-tail maturity guard, downgraded LightCheckpoint refusal, and zero-trap AVL DoS check)
//
// Usage:
//   node wasm/verify_v8.mjs <wasm-file> <cert-gz> <tail-gz> <ext-u32le> <live-fixture-json> [vk-csv]
// ==============================================================================

import fs from "node:fs";
import zlib from "node:zlib";
import { performance } from "node:perf_hooks";

const [wasmPath, certPath, tailPath, extPath, fixPath, vkCsv] = process.argv.slice(2);
if (!wasmPath || !certPath || !tailPath || !extPath || !fixPath) {
  console.error(
    "Usage: node wasm/verify_v8.mjs <wasm-file> <cert-bin-or-gz> <tail-u32le-or-gz> <ext-u32le> <live-fixture-json> [vk-csv]"
  );
  process.exit(2);
}

const wasmBytes = fs.readFileSync(wasmPath);
const wasmGzBytes = zlib.gzipSync(wasmBytes, { level: 9 });
console.log(
  `WASM_BINARY_SIZE: raw=${wasmBytes.length} B (${(wasmBytes.length / 1024).toFixed(1)} KiB) gzip9=${wasmGzBytes.length} B (${(wasmGzBytes.length / 1024).toFixed(1)} KiB)`
);

const tInst0 = performance.now();
const { instance } = await WebAssembly.instantiate(wasmBytes, {});
const instMs = performance.now() - tInst0;
const exp = instance.exports;
const dec = new TextDecoder("utf-8");

function allocAndCopy(bytes) {
  const ptr = exp.wasm_alloc(bytes.length) >>> 0;
  if (bytes.length > 0 && ptr === 0) throw new Error(`wasm_alloc failed for ${bytes.length} B`);
  if (bytes.length > 0) new Uint8Array(exp.memory.buffer, ptr, bytes.length).set(bytes);
  return { ptr, len: bytes.length };
}

function freeBuf(buf) {
  if (buf && buf.ptr !== 0) exp.wasm_dealloc(buf.ptr, buf.len);
}

function readOutput() {
  const ptr = exp.wasm_last_output_ptr() >>> 0;
  const len = exp.wasm_last_output_len() >>> 0;
  return dec.decode(new Uint8Array(exp.memory.buffer, ptr, len));
}

let vkBytes = new Uint8Array(0);
if (vkCsv) {
  const parts = vkCsv.trim().replace(/^\[|\]$/g, "").split(",").map((s) => BigInt(s.trim()));
  if (parts.length !== 4) throw new Error("vk-csv must have 4 u64 limbs");
  vkBytes = new Uint8Array(32);
  const dv = new DataView(vkBytes.buffer);
  for (let i = 0; i < 4; i++) {
    if (parts[i] < 0n || parts[i] > 0xffffffffffffffffn) throw new Error("vk limb out of u64 range");
    dv.setBigUint64(i * 8, parts[i], true);
  }
}

const certBytes = fs.readFileSync(certPath);
const tailBytes = fs.readFileSync(tailPath);
const extBytes = fs.readFileSync(extPath);
const fixBytes = fs.readFileSync(fixPath);
const fixObj = JSON.parse(fixBytes.toString("utf-8"));

// [1] Cold 128-bit certificate verification inside V8 WASM + pinned VK enforcement check
const bCert = allocAndCopy(certBytes);
const bTail = allocAndCopy(tailBytes);
const bVk = allocAndCopy(vkBytes);
const tCold0 = performance.now();
const rcCold = exp.wasm_verify_light_cert(bCert.ptr, bCert.len, bTail.ptr, bTail.len, 1823986, bVk.ptr, bVk.len);
const coldMs = performance.now() - tCold0;
const coldOut = readOutput();
freeBuf(bVk);
if (rcCold !== 0) {
  console.error("WASM_COLD_VERIFY_FAILED:", coldOut);
  process.exit(1);
}
const coldJson = JSON.parse(coldOut);
if (coldJson.profile !== "V2Production128" || coldJson.openvm_half_verified !== false || coldJson.vk_pinned !== true) {
  throw new Error("Unexpected coldJson metadata: " + coldOut);
}
// Verify non-pinned custom VK is rejected by wasm_verify_light_cert (Daybreak M1)
const bogusVk = new Uint8Array(32).fill(0x55);
const bBogusVk = allocAndCopy(bogusVk);
const rcBogusVk = exp.wasm_verify_light_cert(bCert.ptr, bCert.len, bTail.ptr, bTail.len, 1823986, bBogusVk.ptr, bBogusVk.len);
const bogusVkOut = readOutput();
freeBuf(bBogusVk);
freeBuf(bCert);
freeBuf(bTail);
if (rcBogusVk === 0 || !bogusVkOut.includes("wasm_verify_light_cert_unsafe_custom_vk")) {
  throw new Error("Expected custom VK refusal, got rc=" + rcBogusVk + " out=" + bogusVkOut);
}
console.log(
  `WASM_V8_COLD_VERIFY_PASS: inst=${instMs.toFixed(1)}ms cold=${(coldMs / 1000).toFixed(3)}s profile=${coldJson.profile} backend=${coldJson.backend} vk_pinned=${coldJson.vk_pinned} verified_proof="${coldJson.verified_proof}" h=${coldJson.query_height} tip=${coldJson.tip_height} draws=${coldJson.audit_draws}`
);

// [2] Returning-user extend-tail & LightSyncState bounded rollback (+136 live mainnet headers, zero STARK)
const ckptBytes = Buffer.from(coldJson.checkpoint_json, "utf-8");
const bCkpt = allocAndCopy(ckptBytes);
const bExt = allocAndCopy(extBytes);
const tExt0 = performance.now();
const rcExt = exp.wasm_extend_tail_at_time(bCkpt.ptr, bCkpt.len, bExt.ptr, bExt.len, BigInt(Date.now()));
const extMs = performance.now() - tExt0;
const extOut = readOutput();
if (rcExt !== 0) {
  console.error("WASM_EXTEND_TAIL_FAILED:", extOut);
  process.exit(1);
}
const extJson = JSON.parse(extOut);

// Verify negative now_ms rejected explicitly
const rcNegClock = exp.wasm_extend_tail_at_time(bCkpt.ptr, bCkpt.len, bExt.ptr, bExt.len, -1n);
if (rcNegClock === 0) throw new Error("Expected negative now_ms rejection!");

// Verify live WASM continuation calls enforce the <= 2,048-header cap BEFORE header verification
// while offline wrappers (now_ms = 0 / ignore_clock) retain larger offline batches
function makeDummyU32le(count) {
  const buf = Buffer.alloc(count * 5);
  for (let i = 0; i < count; i++) {
    buf.writeUInt32LE(1, i * 5);
    buf[i * 5 + 4] = 0xaa;
  }
  return buf;
}
const bDummy2049 = allocAndCopy(makeDummyU32le(2049));
const bDummy2048 = allocAndCopy(makeDummyU32le(2048));
const rcExtOver = exp.wasm_extend_tail_at_time(bCkpt.ptr, bCkpt.len, bDummy2049.ptr, bDummy2049.len, BigInt(Date.now()));
const extOverOut = readOutput();
if (rcExtOver === 0 || !extOverOut.includes("header count exceeds cap 2048")) {
  throw new Error("Expected live wasm_extend_tail_at_time >2048 rejection, got rc=" + rcExtOver + " out=" + extOverOut);
}
const rcExtAt = exp.wasm_extend_tail_at_time(bCkpt.ptr, bCkpt.len, bDummy2048.ptr, bDummy2048.len, BigInt(Date.now()));
const extAtOut = readOutput();
if (rcExtAt === 0 || extAtOut.includes("header count exceeds cap 2048") || !extAtOut.includes("exact tail verify failed")) {
  throw new Error("Expected exact-2048 batch to pass count cap and fail header decode, got rc=" + rcExtAt + " out=" + extAtOut);
}
const rcOffline2049 = exp.wasm_extend_tail(bCkpt.ptr, bCkpt.len, bDummy2049.ptr, bDummy2049.len);
const offline2049Out = readOutput();
if (rcOffline2049 === 0 || offline2049Out.includes("header count exceeds cap 2048") || !offline2049Out.includes("exact tail verify failed")) {
  throw new Error("Expected offline wasm_extend_tail to bypass 2048 live cap and reach header decode, got rc=" + rcOffline2049 + " out=" + offline2049Out);
}

// Verify LightSyncState bounded rollback init + advance inside WASM
const rcInitSync = exp.wasm_init_sync_state(bCkpt.ptr, bCkpt.len);
const syncStateInit = readOutput();
if (rcInitSync !== 0) throw new Error("wasm_init_sync_state failed: " + syncStateInit);
const bSync = allocAndCopy(Buffer.from(syncStateInit, "utf-8"));
const rcAdvOver = exp.wasm_advance_or_reorg_at_time(bSync.ptr, bSync.len, bDummy2049.ptr, bDummy2049.len, BigInt(Date.now()));
const advOverOut = readOutput();
if (rcAdvOver === 0 || !advOverOut.includes("header count exceeds cap 2048")) {
  throw new Error("Expected live wasm_advance_or_reorg_at_time >2048 rejection, got rc=" + rcAdvOver + " out=" + advOverOut);
}
const rcAdvOffline2049 = exp.wasm_advance_or_reorg_at_time(bSync.ptr, bSync.len, bDummy2049.ptr, bDummy2049.len, 0n);
const advOffline2049Out = readOutput();
if (rcAdvOffline2049 === 0 || advOffline2049Out.includes("header count exceeds cap 2048") || !advOffline2049Out.includes("exact tail verify failed")) {
  throw new Error("Expected offline wasm_advance_or_reorg_at_time(0) to reach header decode, got rc=" + rcAdvOffline2049 + " out=" + advOffline2049Out);
}
const bFixLiveOver = allocAndCopy(Buffer.from(JSON.stringify({ ...fixObj, allow_unconfirmed: true, now_ms: Date.now() }), "utf-8"));
const rcLiveOver = exp.wasm_verify_live_state_proof(bCkpt.ptr, bCkpt.len, bDummy2049.ptr, bDummy2049.len, bFixLiveOver.ptr, bFixLiveOver.len);
const liveOverOut = readOutput();
freeBuf(bFixLiveOver);
if (rcLiveOver === 0 || !liveOverOut.includes("header count exceeds cap 2048")) {
  throw new Error("Expected live wasm_verify_live_state_proof >2048 rejection, got rc=" + rcLiveOver + " out=" + liveOverOut);
}
freeBuf(bDummy2049);
freeBuf(bDummy2048);

const rcAdv = exp.wasm_advance_or_reorg_at_time(bSync.ptr, bSync.len, bExt.ptr, bExt.len, BigInt(Date.now()));
const advOut = readOutput();
freeBuf(bSync);
if (rcAdv !== 0) throw new Error("wasm_advance_or_reorg_at_time failed: " + advOut);
const advJson = JSON.parse(advOut);
if (advJson.tip_height !== 1827976 || advJson.reorg_adopted !== false) {
  throw new Error("Unexpected sync advance result: " + advOut);
}
console.log(
  `WASM_V8_EXTEND_TAIL_PASS: ${extJson.prev_tip_height} -> ${extJson.tip_height} (+${extJson.headers_verified} headers, zero STARK, sync_ring=OK, live_2048_cap=OK) elapsed=${extMs.toFixed(1)}ms tip_state_root=${extJson.tip_state_root}`
);

// [3] Live post-STARK block 1,827,976 AVL+ ADProofs & Tx Merkle proof inside V8 WASM
// First confirm omitting `now_ms` without `ignore_clock: true` is rejected fail-closed!
const fixMissingClockBytes = Buffer.from(JSON.stringify({ ...fixObj, allow_unconfirmed: true }), "utf-8");
const bFixNoClock = allocAndCopy(fixMissingClockBytes);
const rcNoClock = exp.wasm_verify_live_state_proof(bCkpt.ptr, bCkpt.len, bExt.ptr, bExt.len, bFixNoClock.ptr, bFixNoClock.len);
const noClockOut = readOutput();
freeBuf(bFixNoClock);
if (rcNoClock === 0 || !noClockOut.includes("now_ms")) {
  throw new Error("Expected wasm_verify_live_state_proof without now_ms/ignore_clock to fail closed, got rc=" + rcNoClock + " out=" + noClockOut);
}

// Next confirm 0-conf fixture WITHOUT allow_unconfirmed is rejected by default k_0=64 guard!
const fixClockOnlyBytes = Buffer.from(JSON.stringify({ ...fixObj, ignore_clock: true }), "utf-8");
const bFixDefault = allocAndCopy(fixClockOnlyBytes);
const rcLiveDefault = exp.wasm_verify_live_state_proof(bCkpt.ptr, bCkpt.len, bExt.ptr, bExt.len, bFixDefault.ptr, bFixDefault.len);
freeBuf(bFixDefault);
if (rcLiveDefault === 0) throw new Error("0-conf fixture unexpectedly passed wasm_verify_live_state_proof without allow_unconfirmed!");

// Confirm wasm_verify_live_state_proof rejects absent, null, empty, and wrong expected_tx_id fail-closed
const badLiveTx = (fixObj.merkle_tx_proof.leafData[0] === "0" ? "1" : "0") + fixObj.merkle_tx_proof.leafData.slice(1);
for (const [label, override] of [
  ["absent", { expected_tx_id: undefined }],
  ["null", { expected_tx_id: null }],
  ["empty", { expected_tx_id: "" }],
  ["wrong", { expected_tx_id: badLiveTx }],
]) {
  const bBad = allocAndCopy(Buffer.from(JSON.stringify({ ...fixObj, ...override, allow_unconfirmed: true, ignore_clock: true }), "utf-8"));
  const rcBadLive = exp.wasm_verify_live_state_proof(bCkpt.ptr, bCkpt.len, bExt.ptr, bExt.len, bBad.ptr, bBad.len);
  freeBuf(bBad);
  if (rcBadLive === 0) throw new Error(`wasm_verify_live_state_proof accepted ${label} expected_tx_id!`);
}

const fixOptInBytes = Buffer.from(JSON.stringify({ ...fixObj, allow_unconfirmed: true, ignore_clock: true }), "utf-8");
const bFix = allocAndCopy(fixOptInBytes);
const tLive0 = performance.now();
const rcLive = exp.wasm_verify_live_state_proof(bCkpt.ptr, bCkpt.len, bExt.ptr, bExt.len, bFix.ptr, bFix.len);
const liveMs = performance.now() - tLive0;
const liveOut = readOutput();
freeBuf(bFix);
if (rcLive !== 0) {
  console.error("WASM_LIVE_STATE_PROOF_FAILED:", liveOut);
  process.exit(1);
}
const liveJson = JSON.parse(liveOut);
if (liveJson.confirmed_k0 !== false || liveJson.unconfirmed_warning !== true) {
  throw new Error("Expected unconfirmed warning on 0-conf fixture: " + liveOut);
}
console.log(
  `WASM_V8_LIVE_1827976_STATE_PROOF_PASS: h=${liveJson.live_height} conf=${liveJson.confirmations} unconfirmed_warning=${liveJson.unconfirmed_warning} ad_bytes=${liveJson.ad_bytes} spent=${liveJson.spent_count} created=${liveJson.created_count} avl=${liveJson.prev_state_root.slice(0, 12)}..->${liveJson.next_state_root.slice(0, 12)}.. verified_tx=${liveJson.verified_tx_id.slice(0, 12)}.. merkle=${liveJson.tx_merkle_verified} total=${liveMs.toFixed(1)}ms`
);

// [4] Fail-closed 1-bit tamper check inside V8 WASM (flip last PoW nonce bit of block 1,827,976)
const badExt = Buffer.from(extBytes);
badExt[badExt.length - 1] ^= 0x01;
const bBadExt = allocAndCopy(badExt);
const rcBad = exp.wasm_extend_tail_at_time(bCkpt.ptr, bCkpt.len, bBadExt.ptr, bBadExt.len, BigInt(Date.now()));
const badOut = readOutput();
freeBuf(bBadExt);
if (rcBad === 0) {
  console.error("ERROR: tampered extension unexpectedly accepted inside WASM!");
  process.exit(1);
}
console.log(`WASM_V8_TAMPER_REJECTED_OK: ${badOut}`);

// [5] Negative & hardening checks: downgraded checkpoint, k_0=64, exact-tail maturity, empty expected_tx_id,
//     wrong expected_tx_id, and zero-trap AVL DoS (100 extra lookup_box_ids exhausting direction bits)
const downgradedStr = coldJson.checkpoint_json.replace('"V2Production128"', '"V2Production"');
if (downgradedStr === coldJson.checkpoint_json) {
  throw new Error("failed to construct downgraded checkpoint string");
}
const bDowngraded = allocAndCopy(Buffer.from(downgradedStr, "utf-8"));
const rcDown = exp.wasm_extend_tail(bDowngraded.ptr, bDowngraded.len, bExt.ptr, bExt.len);
const downOut = readOutput();
freeBuf(bDowngraded);
if (rcDown === 0 || !downOut.includes("unsupported profile V2Production")) {
  console.error("ERROR: expected UnsupportedProfile(V2Production), got rc=" + rcDown + " out=" + downOut);
  process.exit(1);
}
console.log(`WASM_V8_DOWNGRADED_CKPT_REJECTED_OK: ${downOut}`);

// Build descending 2-header chain [1827976, 1827975] from extBytes
const rawHdrs = [];
let pos = 0;
const extDv = new DataView(extBytes.buffer, extBytes.byteOffset, extBytes.byteLength);
while (pos < extBytes.byteLength) {
  const len = extDv.getUint32(pos, true);
  rawHdrs.push(extBytes.subarray(pos + 4, pos + 4 + len));
  pos += 4 + len;
}
const h1 = rawHdrs[rawHdrs.length - 1];
const h0 = rawHdrs[rawHdrs.length - 2];
const chainDesc = Buffer.alloc(4 + h1.length + 4 + h0.length);
chainDesc.writeUInt32LE(h1.length, 0);
Buffer.from(h1).copy(chainDesc, 4);
chainDesc.writeUInt32LE(h0.length, 4 + h1.length);
Buffer.from(h0).copy(chainDesc, 8 + h1.length);

const bCkpt1827976 = allocAndCopy(Buffer.from(extJson.checkpoint_json, "utf-8"));
const bChain = allocAndCopy(chainDesc);

// 5a. Default k_0=64 must reject 0-confirmation tip
const bBlockDefault = allocAndCopy(Buffer.from(JSON.stringify({
  ad_proofs_hex: fixObj.ad_proofs_hex,
  spent_box_ids: fixObj.spent_box_ids,
  created_boxes: fixObj.created_boxes,
  merkle_tx_proof: fixObj.merkle_tx_proof,
  expected_tx_id: fixObj.merkle_tx_proof.leafData,
}), "utf-8"));
const rcConf = exp.wasm_verify_checkpoint_block_state(bCkpt1827976.ptr, bCkpt1827976.len, bChain.ptr, bChain.len, bBlockDefault.ptr, bBlockDefault.len);
freeBuf(bBlockDefault);
if (rcConf === 0) throw new Error("0-conf tip passed default k_0=64 check!");

// 5b. Empty expected_tx_id "" must reject fail-closed (Neon M1)
const bBlockEmptyTx = allocAndCopy(Buffer.from(JSON.stringify({
  ad_proofs_hex: fixObj.ad_proofs_hex,
  spent_box_ids: fixObj.spent_box_ids,
  created_boxes: fixObj.created_boxes,
  merkle_tx_proof: null,
  expected_tx_id: "",
  min_confirmations: 0,
}), "utf-8"));
const rcEmptyTx = exp.wasm_verify_checkpoint_block_state(bCkpt1827976.ptr, bCkpt1827976.len, bChain.ptr, bChain.len, bBlockEmptyTx.ptr, bBlockEmptyTx.len);
freeBuf(bBlockEmptyTx);
if (rcEmptyTx === 0) throw new Error("empty expected_tx_id was silently coerced to None!");

// 5b2. Merkle proof with absent, null, or empty expected_tx_id must reject fail-closed
for (const [label, override] of [
  ["absent", {}],
  ["null", { expected_tx_id: null }],
  ["empty", { expected_tx_id: "" }],
]) {
  const bUnbound = allocAndCopy(Buffer.from(JSON.stringify({
    ad_proofs_hex: fixObj.ad_proofs_hex,
    spent_box_ids: fixObj.spent_box_ids,
    created_boxes: fixObj.created_boxes,
    merkle_tx_proof: fixObj.merkle_tx_proof,
    ...override,
    min_confirmations: 0,
  }), "utf-8"));
  const rcUnbound = exp.wasm_verify_checkpoint_block_state(bCkpt1827976.ptr, bCkpt1827976.len, bChain.ptr, bChain.len, bUnbound.ptr, bUnbound.len);
  freeBuf(bUnbound);
  if (rcUnbound === 0) throw new Error(`wasm_verify_checkpoint_block_state accepted ${label} expected_tx_id with Merkle proof!`);
}

// 5b3. State-only check (merkle_tx_proof: null, expected_tx_id: null) must succeed with tx_merkle_verified=false
const bStateOnly = allocAndCopy(Buffer.from(JSON.stringify({
  ad_proofs_hex: fixObj.ad_proofs_hex,
  spent_box_ids: fixObj.spent_box_ids,
  created_boxes: fixObj.created_boxes,
  merkle_tx_proof: null,
  expected_tx_id: null,
  min_confirmations: 0,
}), "utf-8"));
const rcStateOnly = exp.wasm_verify_checkpoint_block_state(bCkpt1827976.ptr, bCkpt1827976.len, bChain.ptr, bChain.len, bStateOnly.ptr, bStateOnly.len);
const stateOnlyOut = readOutput();
freeBuf(bStateOnly);
if (rcStateOnly !== 0) throw new Error("state-only checkpoint verification failed: " + stateOnlyOut);
const stateOnlyJson = JSON.parse(stateOnlyOut);
if (stateOnlyJson.tx_merkle_verified !== false || stateOnlyJson.verified_tx_id !== null) {
  throw new Error("Unexpected state-only output: " + stateOnlyOut);
}

// 5c. Wrong expected_tx_id must reject fail-closed even with min_confirmations=0
const badTx = (fixObj.merkle_tx_proof.leafData[0] === "0" ? "1" : "0") + fixObj.merkle_tx_proof.leafData.slice(1);
const bBlockWrongTx = allocAndCopy(Buffer.from(JSON.stringify({
  ad_proofs_hex: fixObj.ad_proofs_hex,
  spent_box_ids: fixObj.spent_box_ids,
  created_boxes: fixObj.created_boxes,
  merkle_tx_proof: fixObj.merkle_tx_proof,
  expected_tx_id: badTx,
  min_confirmations: 0,
}), "utf-8"));
const rcWrongTx = exp.wasm_verify_checkpoint_block_state(bCkpt1827976.ptr, bCkpt1827976.len, bChain.ptr, bChain.len, bBlockWrongTx.ptr, bBlockWrongTx.len);
freeBuf(bBlockWrongTx);
if (rcWrongTx === 0) throw new Error("mismatched expected_tx_id was accepted!");

// 5d. Zero-trap AVL DoS check (H2): 100 bogus lookup_box_ids on genuine mainnet ADProofs must return Err WITHOUT trapping WASM!
const bBlockAvlDos = allocAndCopy(Buffer.from(JSON.stringify({
  ad_proofs_hex: fixObj.ad_proofs_hex,
  lookup_box_ids: Array(100).fill(fixObj.spent_box_ids[0]),
  spent_box_ids: fixObj.spent_box_ids,
  created_boxes: fixObj.created_boxes,
  merkle_tx_proof: fixObj.merkle_tx_proof,
  expected_tx_id: fixObj.merkle_tx_proof.leafData,
  min_confirmations: 0,
}), "utf-8"));
const rcAvlDos = exp.wasm_verify_checkpoint_block_state(bCkpt1827976.ptr, bCkpt1827976.len, bChain.ptr, bChain.len, bBlockAvlDos.ptr, bBlockAvlDos.len);
const avlDosOut = readOutput();
freeBuf(bBlockAvlDos);
if (rcAvlDos === 0) throw new Error("excess lookup_box_ids unexpectedly passed!");
console.log(`WASM_V8_AVL_ZERO_TRAP_DOS_PASS: ${avlDosOut}`);

// 5e. Matching expected_tx_id with explicit min_confirmations=0 must pass (and report mature_exact_tail=false)
const bBlockOk = allocAndCopy(Buffer.from(JSON.stringify({
  ad_proofs_hex: fixObj.ad_proofs_hex,
  spent_box_ids: fixObj.spent_box_ids,
  created_boxes: fixObj.created_boxes,
  merkle_tx_proof: fixObj.merkle_tx_proof,
  expected_tx_id: fixObj.merkle_tx_proof.leafData,
  min_confirmations: 0,
}), "utf-8"));
const rcBlockOk = exp.wasm_verify_checkpoint_block_state(bCkpt1827976.ptr, bCkpt1827976.len, bChain.ptr, bChain.len, bBlockOk.ptr, bBlockOk.len);
const blockOkOut = readOutput();
freeBuf(bBlockOk);
freeBuf(bChain);
freeBuf(bCkpt1827976);
freeBuf(bCkpt);
freeBuf(bExt);
if (rcBlockOk !== 0) {
  console.error("WASM_CHECKPOINT_BLOCK_STATE_FAILED:", blockOkOut);
  process.exit(1);
}
const blockOkJson = JSON.parse(blockOkOut);
if (
  blockOkJson.verified_tx_id !== fixObj.merkle_tx_proof.leafData ||
  blockOkJson.confirmed_k0 !== false ||
  blockOkJson.mature_exact_tail !== false
) {
  throw new Error("Unexpected blockOkJson: " + blockOkOut);
}
console.log(
  `WASM_V8_CHECKPOINT_BLOCK_STATE_GUARD_PASS: h=${blockOkJson.height} conf=${blockOkJson.confirmations} confirmed_k0=${blockOkJson.confirmed_k0} mature_exact_tail=${blockOkJson.mature_exact_tail} verified_tx=${blockOkJson.verified_tx_id.slice(0, 12)}..`
);
console.log("=== WASM_V8_ALL_5_CHECKS_PASSED ===");
