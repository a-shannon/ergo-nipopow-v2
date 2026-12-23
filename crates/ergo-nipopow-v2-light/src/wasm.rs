//! Minimal zero-dependency `wasm32-unknown-unknown` C-ABI exports for executing
//! `ergo-nipopow-v2-light` directly inside V8 (Node.js, Chromium, Android WebView)
//! and any standard WebAssembly host without `wasm-bindgen` or npm toolchains.
//!
//! Host ABI contract:
//! - Callers allocate input buffers via `wasm_alloc(len)` (capped at `MAX_EXTENSION_RAW_BYTES`;
//!   returns `0` on overflow/oversized requests) and release them with `wasm_dealloc(ptr, len)`
//!   inside a `try / finally` block.
//! - Return code `0` indicates success; non-zero indicates fail-closed rejection.
//! - `wasm_last_output_ptr()` / `wasm_last_output_len()` point to UTF-8 JSON (on `0`) or
//!   UTF-8 error text (on non-zero) valid until the next output-producing call.

use std::cell::RefCell;

use ergo_nipopow_v2_core::state_proof::ErgoTxMerkleProof;
use ergo_nipopow_v2_core::tail::LightCheckpoint;

use crate::{
    extend_light_checkpoint_bytes_at_time_with_max_headers, verify_block_ad_proofs_consensus,
    verify_checkpoint_block_state_full, verify_light_certificate, verify_tx_inclusion,
    LightSyncState, MAX_EXTENSION_RAW_BYTES, MAX_JSON_INPUT_BYTES, MAX_LIVE_SYNC_CHUNK_HEADERS,
    PINNED_ZISK_ROOT_VK_PROD128, PROD128_MIN_CONFIRMATIONS,
};

thread_local! {
    static LAST_OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn set_output(bytes: Vec<u8>) {
    LAST_OUTPUT.with(|cell| {
        *cell.borrow_mut() = bytes;
    });
}

fn set_err(msg: impl AsRef<str>) -> i32 {
    set_output(msg.as_ref().as_bytes().to_vec());
    1
}

#[no_mangle]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    if len > MAX_EXTENSION_RAW_BYTES {
        return core::ptr::null_mut();
    }
    let mut buf = Vec::<u8>::new();
    if buf.try_reserve_exact(len).is_err() {
        return core::ptr::null_mut();
    }
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn wasm_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len <= MAX_EXTENSION_RAW_BYTES {
        drop(Vec::from_raw_parts(ptr, 0, len));
    }
}

#[no_mangle]
pub extern "C" fn wasm_last_output_ptr() -> *const u8 {
    LAST_OUTPUT.with(|cell| cell.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn wasm_last_output_len() -> usize {
    LAST_OUTPUT.with(|cell| cell.borrow().len())
}

unsafe fn slice_from_raw_bounded<'a>(
    ptr: *const u8,
    len: usize,
    max_len: usize,
) -> Result<&'a [u8], String> {
    if len > max_len {
        return Err(format!("input buffer {} B exceeds cap {} B", len, max_len));
    }
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err("null pointer with non-zero length".into());
    }
    Ok(std::slice::from_raw_parts(ptr, len))
}

#[derive(serde::Deserialize)]
struct WasmCreatedBox {
    box_id: String,
    raw_bytes_hex: String,
}

#[derive(serde::Deserialize)]
struct WasmMerkleProof {
    #[serde(rename = "leafData")]
    leaf_data: String,
    levels: Vec<(String, u8)>,
}

#[derive(serde::Deserialize)]
struct WasmLiveFixture {
    height: u32,
    prev_height: u32,
    ad_proofs_hex: String,
    #[serde(default)]
    lookup_box_ids: Vec<String>,
    spent_box_ids: Vec<String>,
    created_boxes: Vec<WasmCreatedBox>,
    merkle_tx_proof: WasmMerkleProof,
    #[serde(default)]
    expected_tx_id: Option<String>,
    #[serde(default)]
    min_confirmations: Option<u32>,
    #[serde(default)]
    allow_unconfirmed: bool,
    #[serde(default)]
    now_ms: Option<i64>,
    #[serde(default)]
    ignore_clock: bool,
}

#[derive(serde::Serialize)]
struct WasmColdOutput {
    profile: String,
    backend: String,
    verified_proof: String,
    vk_pinned: bool,
    dual_openvm_present: bool,
    openvm_half_verified: bool,
    query_height: u32,
    tip_height: u32,
    query_id: String,
    query_state_root: String,
    audit_draws: usize,
    checkpoint_json: String,
}

#[derive(serde::Serialize)]
struct WasmExtendOutput {
    headers_verified: usize,
    prev_tip_height: u32,
    tip_height: u32,
    tip_id: String,
    tip_state_root: String,
    checkpoint_json: String,
}

#[derive(serde::Serialize)]
struct WasmSyncOutput {
    headers_verified: usize,
    prev_tip_height: u32,
    tip_height: u32,
    tip_id: String,
    tip_state_root: String,
    total_work: String,
    reorg_adopted: bool,
    reorg_depth: u32,
    checkpoint_json: String,
    sync_state_json: String,
}

#[derive(serde::Serialize)]
struct WasmLiveStateOutput {
    live_height: u32,
    tip_height: u32,
    confirmations: u32,
    confirmed_k0: bool,
    unconfirmed_warning: bool,
    prev_state_root: String,
    next_state_root: String,
    ad_bytes: usize,
    lookup_count: usize,
    existing_lookup_count: usize,
    intra_block_lookup_count: usize,
    spent_count: usize,
    created_count: usize,
    tx_merkle_verified: bool,
    verified_tx_id: String,
}

#[derive(serde::Deserialize)]
struct WasmCheckpointBlockInput {
    ad_proofs_hex: String,
    #[serde(default)]
    lookup_box_ids: Vec<String>,
    spent_box_ids: Vec<String>,
    created_boxes: Vec<WasmCreatedBox>,
    merkle_tx_proof: Option<WasmMerkleProof>,
    #[serde(default)]
    expected_tx_id: Option<String>,
    #[serde(default)]
    min_confirmations: Option<u32>,
    #[serde(default)]
    require_exact_tail_maturity: bool,
}

#[derive(serde::Serialize)]
struct WasmCheckpointBlockOutput {
    height: u32,
    block_id: String,
    tip_height: u32,
    confirmations: u32,
    confirmed_k0: bool,
    mature_exact_tail: bool,
    post_k0_work: String,
    required_exact_tail_work: String,
    header_chain_len: usize,
    prev_state_root: String,
    next_state_root: String,
    ad_bytes: usize,
    lookup_count: usize,
    existing_lookup_count: usize,
    intra_block_lookup_count: usize,
    spent_count: usize,
    created_count: usize,
    tx_merkle_verified: bool,
    verified_tx_id: Option<String>,
}

fn hex32(s: &str) -> Result<[u8; 32], String> {
    hex::decode(s)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "expected 32-byte hex".to_string())
}

fn parse_expected_tx_id(opt: &Option<String>) -> Result<Option<[u8; 32]>, String> {
    match opt {
        Some(s) if s.is_empty() => Err(
            "expected_tx_id cannot be empty; provide a 64-hex tx ID with a Merkle proof, or omit both for state-only checks"
                .into(),
        ),
        Some(s) => hex32(s).map(Some).map_err(|e| format!("expected_tx_id: {e}")),
        None => Ok(None),
    }
}

unsafe fn verify_light_cert_impl(
    cert_ptr: *const u8,
    cert_len: usize,
    tail_ptr: *const u8,
    tail_len: usize,
    query_height: u32,
    vk_ptr: *const u8,
    vk_len: usize,
    allow_custom_vk: bool,
) -> i32 {
    let cert_bytes = match slice_from_raw_bounded(cert_ptr, cert_len, MAX_EXTENSION_RAW_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };
    let tail_bytes = match slice_from_raw_bounded(tail_ptr, tail_len, MAX_EXTENSION_RAW_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };
    let vk = if vk_len == 0 {
        PINNED_ZISK_ROOT_VK_PROD128
    } else if vk_len == 32 {
        let b = match slice_from_raw_bounded(vk_ptr, vk_len, 32) {
            Ok(v) => v,
            Err(e) => return set_err(e),
        };
        let parsed = [
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..16].try_into().unwrap()),
            u64::from_le_bytes(b[16..24].try_into().unwrap()),
            u64::from_le_bytes(b[24..32].try_into().unwrap()),
        ];
        if parsed != PINNED_ZISK_ROOT_VK_PROD128 && !allow_custom_vk {
            return set_err(
                "custom ZisK root VK rejected by pinned entrypoint; use wasm_verify_light_cert_unsafe_custom_vk only for testing",
            );
        }
        parsed
    } else {
        return set_err("vk_len must be 0 or 32 bytes");
    };

    let res = match verify_light_certificate(cert_bytes, tail_bytes, query_height, &vk) {
        Ok(v) => v,
        Err(e) => return set_err(e.to_string()),
    };
    let qh = match res.tail.query_header.as_ref() {
        Some(h) => h,
        None => return set_err("missing query header summary"),
    };
    let checkpoint_json = match serde_json::to_string(&res.tail.checkpoint) {
        Ok(s) => s,
        Err(e) => return set_err(e.to_string()),
    };
    let out = WasmColdOutput {
        profile: format!("{:?}", res.profile),
        backend: format!("{:?}", res.backend),
        verified_proof: res.verified_proof.to_string(),
        vk_pinned: res.vk_pinned,
        dual_openvm_present: res.dual_openvm_half_present,
        openvm_half_verified: res.openvm_half_verified,
        query_height: res.tail.query_height,
        tip_height: res.tail.tip_height,
        query_id: hex::encode(res.tail.query_header_id),
        query_state_root: hex::encode(qh.state_root),
        audit_draws: res.audit_draws,
        checkpoint_json,
    };
    match serde_json::to_vec(&out) {
        Ok(v) => {
            set_output(v);
            0
        }
        Err(e) => set_err(e.to_string()),
    }
}

/// Cold-verify a raw or gzip-compressed `V2Production128` certificate + exact tail inside WASM,
/// enforcing the compile-time pinned `v0.4.0` ZisK STIR root VK fail-closed.
/// Verifies the 128-bit ZisK STIR half only (`openvm_half_verified: false`).
#[no_mangle]
pub unsafe extern "C" fn wasm_verify_light_cert(
    cert_ptr: *const u8,
    cert_len: usize,
    tail_ptr: *const u8,
    tail_len: usize,
    query_height: u32,
    vk_ptr: *const u8,
    vk_len: usize,
) -> i32 {
    verify_light_cert_impl(
        cert_ptr,
        cert_len,
        tail_ptr,
        tail_len,
        query_height,
        vk_ptr,
        vk_len,
        false,
    )
}

/// Explicit testing/override entrypoint permitting a caller-supplied 32-byte ZisK root VK
/// (`vk_pinned: false` when distinct from `PINNED_ZISK_ROOT_VK_PROD128`).
#[no_mangle]
pub unsafe extern "C" fn wasm_verify_light_cert_unsafe_custom_vk(
    cert_ptr: *const u8,
    cert_len: usize,
    tail_ptr: *const u8,
    tail_len: usize,
    query_height: u32,
    vk_ptr: *const u8,
    vk_len: usize,
) -> i32 {
    verify_light_cert_impl(
        cert_ptr,
        cert_len,
        tail_ptr,
        tail_len,
        query_height,
        vk_ptr,
        vk_len,
        true,
    )
}

/// Extend a JSON `LightCheckpoint` with plain raw/gzip Ergo headers (zero STARK),
/// enforcing strict `V2Production128` profile admission, future timestamp drift
/// (`<= now_ms + 20 min` when `now_ms > 0`; pass `0` only for explicit offline replay;
/// negative `now_ms` is rejected fail-closed), and EIP-0054's `MAX_LIVE_SYNC_CHUNK_HEADERS`
/// (`2,048`) per-call header ceiling before header verification on live calls (`now_ms > 0`).
#[no_mangle]
pub unsafe extern "C" fn wasm_extend_tail_at_time(
    ckpt_ptr: *const u8,
    ckpt_len: usize,
    ext_ptr: *const u8,
    ext_len: usize,
    now_ms: i64,
) -> i32 {
    if now_ms < 0 {
        return set_err(
            "now_ms cannot be negative (pass positive epoch ms, or 0 only to opt out of clock drift for offline replay)",
        );
    }
    let ckpt_bytes = match slice_from_raw_bounded(ckpt_ptr, ckpt_len, MAX_JSON_INPUT_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };
    let ext_bytes = match slice_from_raw_bounded(ext_ptr, ext_len, MAX_EXTENSION_RAW_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };
    let ckpt: LightCheckpoint = match serde_json::from_slice(ckpt_bytes) {
        Ok(c) => c,
        Err(e) => return set_err(format!("checkpoint json: {e}")),
    };
    let (clock, max_headers) = if now_ms > 0 {
        (Some(now_ms), MAX_LIVE_SYNC_CHUNK_HEADERS)
    } else {
        (None, 200_000)
    };
    let (next, hdrs) = match extend_light_checkpoint_bytes_at_time_with_max_headers(
        &ckpt,
        ext_bytes,
        clock,
        max_headers,
    ) {
        Ok(v) => v,
        Err(e) => return set_err(e.to_string()),
    };
    let checkpoint_json = match serde_json::to_string(&next) {
        Ok(s) => s,
        Err(e) => return set_err(e.to_string()),
    };
    let out = WasmExtendOutput {
        headers_verified: hdrs.len(),
        prev_tip_height: ckpt.tip_height,
        tip_height: next.tip_height,
        tip_id: hex::encode(next.tip_id),
        tip_state_root: hex::encode(next.tip_state_root),
        checkpoint_json,
    };
    match serde_json::to_vec(&out) {
        Ok(v) => {
            set_output(v);
            0
        }
        Err(e) => set_err(e.to_string()),
    }
}

/// Offline-replay wrapper without wall-clock drift check (live callers should use `wasm_extend_tail_at_time`).
#[no_mangle]
pub unsafe extern "C" fn wasm_extend_tail(
    ckpt_ptr: *const u8,
    ckpt_len: usize,
    ext_ptr: *const u8,
    ext_len: usize,
) -> i32 {
    wasm_extend_tail_at_time(ckpt_ptr, ckpt_len, ext_ptr, ext_len, 0)
}

/// Initialize a bounded-rollback `LightSyncState` JSON from a verified `V2Production128` `LightCheckpoint`.
#[no_mangle]
pub unsafe extern "C" fn wasm_init_sync_state(ckpt_ptr: *const u8, ckpt_len: usize) -> i32 {
    let ckpt_bytes = match slice_from_raw_bounded(ckpt_ptr, ckpt_len, MAX_JSON_INPUT_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };
    let ckpt: LightCheckpoint = match serde_json::from_slice(ckpt_bytes) {
        Ok(c) => c,
        Err(e) => return set_err(format!("checkpoint json: {e}")),
    };
    let sync = match LightSyncState::from_checkpoint(ckpt) {
        Ok(s) => s,
        Err(e) => return set_err(e.to_string()),
    };
    match serde_json::to_vec(&sync) {
        Ok(v) => {
            set_output(v);
            0
        }
        Err(e) => set_err(e.to_string()),
    }
}

/// Advance or reorg a `LightSyncState` against a candidate `.u32le` header batch using
/// heaviest-total-work fork choice within the 128-block bounded rollback window.
/// Enforces EIP-0054's `MAX_LIVE_SYNC_CHUNK_HEADERS` (`2,048`) ceiling before header
/// verification on live calls (`now_ms > 0`); offline replay (`now_ms == 0`) retains the
/// full extension ceiling.
#[no_mangle]
pub unsafe extern "C" fn wasm_advance_or_reorg_at_time(
    sync_ptr: *const u8,
    sync_len: usize,
    ext_ptr: *const u8,
    ext_len: usize,
    now_ms: i64,
) -> i32 {
    if now_ms < 0 {
        return set_err("now_ms cannot be negative");
    }
    let sync_bytes = match slice_from_raw_bounded(sync_ptr, sync_len, MAX_JSON_INPUT_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };
    let ext_bytes = match slice_from_raw_bounded(ext_ptr, ext_len, MAX_EXTENSION_RAW_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };
    let mut sync: LightSyncState = match serde_json::from_slice(sync_bytes) {
        Ok(s) => s,
        Err(e) => return set_err(format!("sync state json: {e}")),
    };
    let (clock, max_headers) = if now_ms > 0 {
        (Some(now_ms), MAX_LIVE_SYNC_CHUNK_HEADERS)
    } else {
        (None, 200_000)
    };
    let step = match sync.advance_or_reorg_with_max_headers(ext_bytes, clock, max_headers) {
        Ok(v) => v,
        Err(e) => return set_err(e.to_string()),
    };
    let checkpoint_json = match serde_json::to_string(&sync.active) {
        Ok(s) => s,
        Err(e) => return set_err(e.to_string()),
    };
    let sync_state_json = match serde_json::to_string(&sync) {
        Ok(s) => s,
        Err(e) => return set_err(e.to_string()),
    };
    let out = WasmSyncOutput {
        headers_verified: step.headers_verified,
        prev_tip_height: step.prev_tip_height,
        tip_height: step.tip_height,
        tip_id: hex::encode(step.tip_id),
        tip_state_root: hex::encode(step.tip_state_root),
        total_work: step.total_work.to_string(),
        reorg_adopted: step.reorg_adopted,
        reorg_depth: step.reorg_depth,
        checkpoint_json,
        sync_state_json,
    };
    match serde_json::to_vec(&out) {
        Ok(v) => {
            set_output(v);
            0
        }
        Err(e) => set_err(e.to_string()),
    }
}

/// Post-STARK extension + fixture state-proof verification inside WASM.
/// Enforces `k_0 = 64` confirmation depth by default unless `allow_unconfirmed: true`
/// (or explicit `min_confirmations`) is set in the fixture JSON, requires strict
/// `expected_tx_id == merkle_tx_proof.leafData` binding, and reports `confirmations`,
/// `confirmed_k0`, and `unconfirmed_warning` explicitly.
#[no_mangle]
pub unsafe extern "C" fn wasm_verify_live_state_proof(
    ckpt_ptr: *const u8,
    ckpt_len: usize,
    ext_ptr: *const u8,
    ext_len: usize,
    fix_ptr: *const u8,
    fix_len: usize,
) -> i32 {
    let ckpt_bytes = match slice_from_raw_bounded(ckpt_ptr, ckpt_len, MAX_JSON_INPUT_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };
    let ext_bytes = match slice_from_raw_bounded(ext_ptr, ext_len, MAX_EXTENSION_RAW_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };
    let fix_bytes = match slice_from_raw_bounded(fix_ptr, fix_len, MAX_JSON_INPUT_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };

    let ckpt: LightCheckpoint = match serde_json::from_slice(ckpt_bytes) {
        Ok(c) => c,
        Err(e) => return set_err(format!("checkpoint json: {e}")),
    };
    let fix: WasmLiveFixture = match serde_json::from_slice(fix_bytes) {
        Ok(f) => f,
        Err(e) => return set_err(format!("fixture json: {e}")),
    };
    let (clock, max_headers) = match fix.now_ms {
        Some(v) if v < 0 => return set_err("fixture now_ms cannot be negative"),
        Some(v) if v > 0 => (Some(v), MAX_LIVE_SYNC_CHUNK_HEADERS),
        _ if fix.ignore_clock => (None, 200_000),
        _ => {
            return set_err(
                "live state proof requires positive now_ms for +20 min clock drift check (or explicit ignore_clock: true for offline fixture replay)",
            );
        }
    };
    let (next, hdrs) = match extend_light_checkpoint_bytes_at_time_with_max_headers(
        &ckpt,
        ext_bytes,
        clock,
        max_headers,
    ) {
        Ok(v) => v,
        Err(e) => return set_err(e.to_string()),
    };

    let prev_hdr = match hdrs.iter().find(|h| h.height == fix.prev_height) {
        Some(h) => h,
        None => return set_err(format!("prev_height {} not found in extension", fix.prev_height)),
    };
    let curr_hdr = match hdrs.iter().find(|h| h.height == fix.height) {
        Some(h) => h,
        None => return set_err(format!("height {} not found in extension", fix.height)),
    };
    let confirmations = next.tip_height.saturating_sub(curr_hdr.height);
    let required_conf = if fix.allow_unconfirmed {
        0
    } else {
        fix.min_confirmations.unwrap_or(PROD128_MIN_CONFIRMATIONS)
    };
    if confirmations < required_conf {
        return set_err(format!(
            "live state fixture block {} has only {} confirmations below tip {} (required >= {}; set allow_unconfirmed: true only for explicit unconfirmed inspection)",
            curr_hdr.height, confirmations, next.tip_height, required_conf
        ));
    }

    let ad_bytes = match hex::decode(&fix.ad_proofs_hex) {
        Ok(b) => b,
        Err(e) => return set_err(format!("ad_proofs_hex: {e}")),
    };
    let mut lookups = Vec::with_capacity(fix.lookup_box_ids.len());
    for s in &fix.lookup_box_ids {
        match hex32(s) {
            Ok(id) => lookups.push(id),
            Err(e) => return set_err(e),
        }
    }
    let mut spent = Vec::with_capacity(fix.spent_box_ids.len());
    for s in &fix.spent_box_ids {
        match hex32(s) {
            Ok(id) => spent.push(id),
            Err(e) => return set_err(e),
        }
    }
    let mut created = Vec::with_capacity(fix.created_boxes.len());
    for b in &fix.created_boxes {
        let id = match hex32(&b.box_id) {
            Ok(v) => v,
            Err(e) => return set_err(e),
        };
        let raw = match hex::decode(&b.raw_bytes_hex) {
            Ok(v) => v,
            Err(e) => return set_err(e.to_string()),
        };
        created.push((id, raw));
    }

    let ad_res = match verify_block_ad_proofs_consensus(
        prev_hdr,
        curr_hdr,
        &ad_bytes,
        &lookups,
        &spent,
        &created,
    ) {
        Ok(r) => r,
        Err(e) => return set_err(e.to_string()),
    };

    let leaf_data = match hex32(&fix.merkle_tx_proof.leaf_data) {
        Ok(v) => v,
        Err(e) => return set_err(e),
    };
    let exp = match parse_expected_tx_id(&fix.expected_tx_id) {
        Ok(Some(v)) => v,
        Ok(None) => return set_err("expected_tx_id is required with a Merkle proof"),
        Err(e) => return set_err(e),
    };
    if leaf_data != exp {
        return set_err(format!(
            "merkle proof leafData {} does not match requested expected_tx_id {}",
            hex::encode(leaf_data),
            hex::encode(exp)
        ));
    }
    let mut levels = Vec::with_capacity(fix.merkle_tx_proof.levels.len());
    for (h, side) in &fix.merkle_tx_proof.levels {
        match hex32(h) {
            Ok(v) => levels.push((v, *side)),
            Err(e) => return set_err(e),
        }
    }
    let tx_proof = ErgoTxMerkleProof { leaf_data, levels };
    if let Err(e) = verify_tx_inclusion(curr_hdr, &tx_proof) {
        return set_err(e.to_string());
    }

    let out = WasmLiveStateOutput {
        live_height: fix.height,
        tip_height: next.tip_height,
        confirmations,
        confirmed_k0: confirmations >= PROD128_MIN_CONFIRMATIONS,
        unconfirmed_warning: confirmations < PROD128_MIN_CONFIRMATIONS,
        prev_state_root: hex::encode(prev_hdr.state_root),
        next_state_root: hex::encode(ad_res.next_state_root),
        ad_bytes: ad_bytes.len(),
        lookup_count: lookups.len(),
        existing_lookup_count: ad_res.existing_lookup_count,
        intra_block_lookup_count: ad_res.intra_block_lookup_count,
        spent_count: spent.len(),
        created_count: created.len(),
        tx_merkle_verified: true,
        verified_tx_id: hex::encode(leaf_data),
    };
    match serde_json::to_vec(&out) {
        Ok(v) => {
            set_output(v);
            0
        }
        Err(e) => set_err(e.to_string()),
    }
}

/// Verify a block `H <= checkpoint.tip_height` directly against a verified `V2Production128`
/// `LightCheckpoint` inside WASM, enforcing:
/// - descending raw header chain `[tip_height, ..., H, H - 1]` (up to 8,192 headers)
///   authenticated by `BLAKE2b-256`,
/// - `confirmations >= min_confirmations` (defaults to `k_0 = 64`) and full exact-tail maturity
///   computation (`mature_exact_tail`, optionally enforced via `require_exact_tail_maturity`),
/// - authenticated `ADProofs` AVL+ state transition (`toLookup ++ toRemove ++ toAppend`,
///   allowing `None` strictly when the `dataInput` box ID is authenticated in `created_boxes`
///   and committed in `curr_header.state_root`),
/// - a Merkle proof and matching `expected_tx_id` together, or neither for state-only checks
///   (rejecting empty string `""`).
#[no_mangle]
pub unsafe extern "C" fn wasm_verify_checkpoint_block_state(
    ckpt_ptr: *const u8,
    ckpt_len: usize,
    chain_ptr: *const u8,
    chain_len: usize,
    block_json_ptr: *const u8,
    block_json_len: usize,
) -> i32 {
    let ckpt_bytes = match slice_from_raw_bounded(ckpt_ptr, ckpt_len, MAX_JSON_INPUT_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };
    let chain_bytes = match slice_from_raw_bounded(chain_ptr, chain_len, MAX_EXTENSION_RAW_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };
    let block_bytes = match slice_from_raw_bounded(block_json_ptr, block_json_len, MAX_JSON_INPUT_BYTES) {
        Ok(b) => b,
        Err(e) => return set_err(e),
    };

    let ckpt: LightCheckpoint = match serde_json::from_slice(ckpt_bytes) {
        Ok(c) => c,
        Err(e) => return set_err(format!("checkpoint json: {e}")),
    };
    let inp: WasmCheckpointBlockInput = match serde_json::from_slice(block_bytes) {
        Ok(v) => v,
        Err(e) => return set_err(format!("block proof json: {e}")),
    };
    let ad_bytes = match hex::decode(&inp.ad_proofs_hex) {
        Ok(b) => b,
        Err(e) => return set_err(format!("ad_proofs_hex: {e}")),
    };
    let mut lookups = Vec::with_capacity(inp.lookup_box_ids.len());
    for s in &inp.lookup_box_ids {
        match hex32(s) {
            Ok(id) => lookups.push(id),
            Err(e) => return set_err(e),
        }
    }
    let mut spent = Vec::with_capacity(inp.spent_box_ids.len());
    for s in &inp.spent_box_ids {
        match hex32(s) {
            Ok(id) => spent.push(id),
            Err(e) => return set_err(e),
        }
    }
    let mut created = Vec::with_capacity(inp.created_boxes.len());
    for b in &inp.created_boxes {
        let id = match hex32(&b.box_id) {
            Ok(v) => v,
            Err(e) => return set_err(e),
        };
        let raw = match hex::decode(&b.raw_bytes_hex) {
            Ok(v) => v,
            Err(e) => return set_err(e.to_string()),
        };
        created.push((id, raw));
    }
    let tx_proof = match inp.merkle_tx_proof {
        Some(mp) => {
            let leaf_data = match hex32(&mp.leaf_data) {
                Ok(v) => v,
                Err(e) => return set_err(e),
            };
            let mut levels = Vec::with_capacity(mp.levels.len());
            for (h, side) in &mp.levels {
                match hex32(h) {
                    Ok(v) => levels.push((v, *side)),
                    Err(e) => return set_err(e),
                }
            }
            Some(ErgoTxMerkleProof { leaf_data, levels })
        }
        None => None,
    };
    let expected_tx_id = match parse_expected_tx_id(&inp.expected_tx_id) {
        Ok(v) => v,
        Err(e) => return set_err(e),
    };
    let min_confirmations = inp.min_confirmations.unwrap_or(PROD128_MIN_CONFIRMATIONS);

    let res = match verify_checkpoint_block_state_full(
        &ckpt,
        chain_bytes,
        &ad_bytes,
        &lookups,
        &spent,
        &created,
        tx_proof.as_ref(),
        expected_tx_id,
        min_confirmations,
        inp.require_exact_tail_maturity,
    ) {
        Ok(v) => v,
        Err(e) => return set_err(e.to_string()),
    };

    let out = WasmCheckpointBlockOutput {
        height: res.height,
        block_id: hex::encode(res.block_id),
        tip_height: ckpt.tip_height,
        confirmations: res.confirmations,
        confirmed_k0: res.confirmed_k0,
        mature_exact_tail: res.mature_exact_tail,
        post_k0_work: res.post_k0_work.to_string(),
        required_exact_tail_work: res.required_exact_tail_work.to_string(),
        header_chain_len: res.header_chain_len,
        prev_state_root: hex::encode(res.prev_state_root),
        next_state_root: hex::encode(res.next_state_root),
        ad_bytes: res.ad_bytes,
        lookup_count: res.lookup_count,
        existing_lookup_count: res.existing_lookup_count,
        intra_block_lookup_count: res.intra_block_lookup_count,
        spent_count: res.spent_count,
        created_count: res.created_count,
        tx_merkle_verified: res.tx_merkle_verified,
        verified_tx_id: res.verified_tx_id.map(hex::encode),
    };
    match serde_json::to_vec(&out) {
        Ok(v) => {
            set_output(v);
            0
        }
        Err(e) => set_err(e.to_string()),
    }
}
