//! Minimal zero-prover-SDK CLI verifier for Ergo NiPoPoW V2 (`V2Production128`).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use ergo_nipopow_v2_core::state_proof::ErgoTxMerkleProof;
use ergo_nipopow_v2_core::tail::LightCheckpoint;
use ergo_nipopow_v2_light::{
    compare_peer_certificates_with_freshness, extend_light_checkpoint_bytes_at_time,
    parse_zisk_vk, verify_block_ad_proofs_consensus, verify_checkpoint_block_state_full,
    verify_light_certificate, verify_tx_inclusion, MAX_CERT_RAW_BYTES, MAX_EXTENSION_RAW_BYTES,
    MAX_JSON_INPUT_BYTES, MAX_TAIL_RAW_BYTES, PINNED_ZISK_ROOT_VK_PROD128,
    PROD128_MIN_CONFIRMATIONS,
};
use flate2::write::GzEncoder;
use flate2::Compression;

#[derive(Parser)]
#[command(
    author,
    version,
    about = "Minimal standalone Ergo NiPoPoW V2 light-client verifier (zero prover SDK, zero CUDA)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Cold-verify a 128-bit certificate (raw or .gz) + exact tail, optionally saving a ~5.6 KiB LightCheckpoint.
    VerifyCert {
        #[arg(long)]
        cert_bin: PathBuf,
        #[arg(long)]
        headers_u32le: PathBuf,
        #[arg(long, default_value_t = 1_823_986)]
        query_height: u32,
        #[arg(long)]
        zisk_root_vk: Option<String>,
        /// Explicit opt-in required to override the compile-time pinned `v0.4.0` ZisK root VK.
        #[arg(long, default_value_t = false)]
        unsafe_override_vk: bool,
        #[arg(long)]
        save_checkpoint: Option<PathBuf>,
    },
    /// Extend a previously saved LightCheckpoint with plain Ergo headers (~160 KiB/day, zero STARK download).
    ExtendTail {
        #[arg(long)]
        checkpoint_in: PathBuf,
        #[arg(long)]
        new_headers_u32le: PathBuf,
        #[arg(long)]
        checkpoint_out: PathBuf,
        /// Disable the +20 min wall-clock future-timestamp drift guard (for deterministic offline replay only).
        #[arg(long, default_value_t = false)]
        ignore_clock: bool,
    },
    /// Cold-verify certificate + exact tail, extract certified headers h-1 & h, and verify real Ergo
    /// mainnet AVL+ ADProofs UTXO state transition + transaction Merkle inclusion proof against them.
    VerifyStateProof {
        #[arg(long)]
        cert_bin: PathBuf,
        #[arg(long)]
        headers_u32le: PathBuf,
        #[arg(long)]
        state_fixture_json: PathBuf,
        #[arg(long)]
        zisk_root_vk: Option<String>,
        #[arg(long, default_value_t = false)]
        unsafe_override_vk: bool,
        /// Transaction ID you requested (64 hex). Overrides the fixture value; without it, the fixture's own expected_tx_id is used.
        #[arg(long)]
        expected_tx_id: Option<String>,
    },
    /// Extend a saved LightCheckpoint with plain post-STARK Ergo headers and verify a fixture
    /// AVL+ ADProofs UTXO state transition + Scorex Tx Merkle proof (offline/demo fixture helper).
    VerifyLiveStateProof {
        #[arg(long)]
        checkpoint_in: PathBuf,
        #[arg(long)]
        new_headers_u32le: PathBuf,
        #[arg(long)]
        state_fixture_json: PathBuf,
        /// Required confirmation depth below extended tip (defaults to 64 unless --allow-unconfirmed is set).
        #[arg(long, default_value_t = PROD128_MIN_CONFIRMATIONS)]
        min_confirmations: u32,
        /// Explicit opt-in to inspect unconfirmed tip blocks (< 64 confirmations).
        #[arg(long, default_value_t = false)]
        allow_unconfirmed: bool,
        /// Disable wall-clock future-timestamp drift check (for historical/offline fixtures).
        #[arg(long, default_value_t = false)]
        ignore_clock: bool,
        /// Transaction ID you requested (64 hex). Overrides the fixture value; without it, the fixture's own expected_tx_id is used.
        #[arg(long)]
        expected_tx_id: Option<String>,
    },
    /// Verify any block `H <= checkpoint.tip_height` against a verified LightCheckpoint using a
    /// descending raw header chain `[tip, ..., H, H-1]` (up to 8,192 headers), enforcing `k_0 = 64`
    /// confirmations by default and computing the 128-bit exact-tail maturity guard.
    VerifyCheckpointBlockState {
        #[arg(long)]
        checkpoint_in: PathBuf,
        #[arg(long)]
        header_chain_desc_u32le: PathBuf,
        #[arg(long)]
        block_proof_json: PathBuf,
        #[arg(long, default_value_t = PROD128_MIN_CONFIRMATIONS)]
        min_confirmations: u32,
        #[arg(long, default_value_t = false)]
        allow_unconfirmed: bool,
        #[arg(long, default_value_t = false)]
        require_exact_tail_maturity: bool,
        /// Transaction ID you requested (64 hex). Required when merkle_tx_proof is present; overrides the proof JSON value.
        #[arg(long)]
        expected_tx_id: Option<String>,
    },
    /// Verify multiple untrusted peer (cert, tail) bundles, reject invalid/tampered peers
    /// fail-closed, and deterministically pick the heaviest valid chain via `select_best`.
    CompareCerts {
        /// Repeatable peer candidate formatted as `<label>=<cert_path>,<tail_path>`.
        #[arg(long = "peer", required = true)]
        peers: Vec<String>,
        #[arg(long, default_value_t = 1_823_986)]
        query_height: u32,
        #[arg(long)]
        zisk_root_vk: Option<String>,
        #[arg(long, default_value_t = false)]
        unsafe_override_vk: bool,
        /// Optional maximum allowed snapshot tip age in seconds relative to local wall clock.
        #[arg(long)]
        max_tip_age_secs: Option<i64>,
        #[arg(long, default_value_t = false)]
        ignore_clock: bool,
    },
    /// Compress a certificate or header tail with pure-Rust gzip level 9 for mobile transport.
    Compress {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(serde::Deserialize)]
struct LiveStateProofFixture {
    height: u32,
    prev_height: u32,
    ad_proofs_hex: String,
    #[serde(default)]
    lookup_box_ids: Vec<String>,
    spent_box_ids: Vec<String>,
    created_boxes: Vec<RawCreatedBox>,
    merkle_tx_proof: RawMerkleProof,
    #[serde(default)]
    expected_tx_id: Option<String>,
}

#[derive(serde::Deserialize)]
struct CheckpointBlockProofFile {
    ad_proofs_hex: String,
    #[serde(default)]
    lookup_box_ids: Vec<String>,
    spent_box_ids: Vec<String>,
    created_boxes: Vec<RawCreatedBox>,
    #[serde(default)]
    merkle_tx_proof: Option<RawMerkleProof>,
    #[serde(default)]
    expected_tx_id: Option<String>,
}

#[derive(serde::Deserialize)]
struct RawCreatedBox {
    box_id: String,
    raw_bytes_hex: String,
}

#[derive(serde::Deserialize)]
struct RawMerkleProof {
    #[serde(rename = "leafData")]
    leaf_data: String,
    levels: Vec<(String, u8)>,
}

#[derive(serde::Deserialize)]
struct StateProofFixture {
    height: u32,
    ad_proofs_hex: String,
    #[serde(default)]
    lookup_box_ids: Vec<String>,
    spent_box_ids: Vec<String>,
    created_boxes: Vec<RawCreatedBox>,
    merkle_tx_proof_1823985: RawMerkleProof,
    #[serde(default)]
    expected_tx_id: Option<String>,
}

fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let meta = fs::metadata(path)?;
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "file {} size {} B exceeds cap {} B",
            path.display(),
            meta.len(),
            max_bytes
        )
        .into());
    }
    let f = File::open(path)?;
    let mut buf = Vec::new();
    f.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file {} exceeds cap {} B while reading",
            path.display(),
            max_bytes
        )
        .into());
    }
    Ok(buf)
}

fn resolve_zisk_vk(
    zisk_root_vk: Option<String>,
    unsafe_override_vk: bool,
) -> Result<[u64; 4], Box<dyn std::error::Error>> {
    match zisk_root_vk {
        None => Ok(PINNED_ZISK_ROOT_VK_PROD128),
        Some(s) => {
            let parsed = parse_zisk_vk(&s)?;
            if parsed != PINNED_ZISK_ROOT_VK_PROD128 && !unsafe_override_vk {
                return Err(
                    "custom --zisk-root-vk differs from pinned v0.4.0 production VK; pass --unsafe-override-vk only for non-production testing"
                        .into(),
                );
            }
            Ok(parsed)
        }
    }
}

fn now_epoch_ms() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as i64)
}

fn hex32(s: &str) -> Result<[u8; 32], String> {
    hex::decode(s)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "expected 32-byte hex".to_string())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::VerifyCert {
            cert_bin,
            headers_u32le,
            query_height,
            zisk_root_vk,
            unsafe_override_vk,
            save_checkpoint,
        } => {
            let t0 = Instant::now();
            let zvk = resolve_zisk_vk(zisk_root_vk, unsafe_override_vk)?;
            let cert_bytes = read_bounded_file(&cert_bin, MAX_CERT_RAW_BYTES)?;
            let tail_bytes = read_bounded_file(&headers_u32le, MAX_TAIL_RAW_BYTES)?;
            let res = verify_light_certificate(&cert_bytes, &tail_bytes, query_height, &zvk)?;
            if let Some(cp_path) = save_checkpoint {
                fs::write(&cp_path, serde_json::to_vec_pretty(&res.tail.checkpoint)?)?;
            }
            let qh = res
                .tail
                .query_header
                .as_ref()
                .ok_or("missing query header summary (query_height may equal bootstrap_height)")?;
            println!(
                "LIGHT_COLD_VERIFY_PASS: profile={:?} container={:?} verified_proof=\"{}\" vk_pinned={} dual_openvm_present={} openvm_half_verified={} h={} tip={} id={} state_root={} tx_root={} draws={} total={:.3}s",
                res.profile,
                res.backend,
                res.verified_proof,
                res.vk_pinned,
                res.dual_openvm_half_present,
                res.openvm_half_verified,
                qh.height,
                res.tail.tip_height,
                hex::encode(qh.id),
                hex::encode(qh.state_root),
                hex::encode(qh.transactions_root),
                res.audit_draws,
                t0.elapsed().as_secs_f64()
            );
        }
        Cmd::ExtendTail {
            checkpoint_in,
            new_headers_u32le,
            checkpoint_out,
            ignore_clock,
        } => {
            let t0 = Instant::now();
            let cp: LightCheckpoint =
                serde_json::from_slice(&read_bounded_file(&checkpoint_in, MAX_JSON_INPUT_BYTES)?)?;
            let old_tip = cp.tip_height;
            let raw = read_bounded_file(&new_headers_u32le, MAX_EXTENSION_RAW_BYTES)?;
            let clock = if ignore_clock { None } else { now_epoch_ms() };
            let (next, appended) = extend_light_checkpoint_bytes_at_time(&cp, &raw, clock)?;
            fs::write(&checkpoint_out, serde_json::to_vec_pretty(&next)?)?;
            println!(
                "LIGHT_EXTEND_TAIL_PASS: {} -> {} (+{} headers, {} B wire, zero STARK) tip_id={} state_root={} elapsed={:.3}s",
                old_tip,
                next.tip_height,
                appended.len(),
                raw.len(),
                hex::encode(next.tip_id),
                hex::encode(next.tip_state_root),
                t0.elapsed().as_secs_f64()
            );
        }
        Cmd::VerifyStateProof {
            cert_bin,
            headers_u32le,
            state_fixture_json,
            zisk_root_vk,
            unsafe_override_vk,
            expected_tx_id,
        } => {
            let t0 = Instant::now();
            let zvk = resolve_zisk_vk(zisk_root_vk, unsafe_override_vk)?;
            let fix: StateProofFixture = serde_json::from_slice(&read_bounded_file(
                &state_fixture_json,
                MAX_JSON_INPUT_BYTES,
            )?)?;
            let cert_bytes = read_bounded_file(&cert_bin, MAX_CERT_RAW_BYTES)?;
            let tail_bytes = read_bounded_file(&headers_u32le, MAX_TAIL_RAW_BYTES)?;
            let res = verify_light_certificate(&cert_bytes, &tail_bytes, fix.height, &zvk)?;
            let prev_hdr = res
                .tail
                .prev_query_header
                .as_ref()
                .ok_or("missing certified header h-1")?;
            let curr_hdr = res
                .tail
                .query_header
                .as_ref()
                .ok_or("missing certified header h")?;

            let ad_bytes = hex::decode(&fix.ad_proofs_hex)?;
            let lookups: Vec<[u8; 32]> = fix
                .lookup_box_ids
                .iter()
                .map(|s| hex32(s))
                .collect::<Result<Vec<_>, _>>()?;
            let spent: Vec<[u8; 32]> = fix
                .spent_box_ids
                .iter()
                .map(|s| hex32(s))
                .collect::<Result<Vec<_>, _>>()?;
            let created: Vec<([u8; 32], Vec<u8>)> = fix
                .created_boxes
                .iter()
                .map(|b| Ok((hex32(&b.box_id)?, hex::decode(&b.raw_bytes_hex)?)))
                .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;

            let t_st = Instant::now();
            let ad_res = verify_block_ad_proofs_consensus(
                prev_hdr,
                curr_hdr,
                &ad_bytes,
                &lookups,
                &spent,
                &created,
            )?;
            let tx_proof = ErgoTxMerkleProof {
                leaf_data: hex32(&fix.merkle_tx_proof_1823985.leaf_data)?,
                levels: fix
                    .merkle_tx_proof_1823985
                    .levels
                    .iter()
                    .map(|(h, s)| Ok((hex32(h)?, *s)))
                    .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?,
            };
            let exp_str = expected_tx_id
                .or(fix.expected_tx_id)
                .ok_or("expected_tx_id is required with a Merkle proof")?;
            if exp_str.is_empty() {
                return Err("expected_tx_id cannot be empty".into());
            }
            let exp = hex32(&exp_str)?;
            if tx_proof.leaf_data != exp {
                return Err("merkle proof leafData does not match expected_tx_id".into());
            }
            verify_tx_inclusion(prev_hdr, &tx_proof)?;
            let state_ms = t_st.elapsed().as_secs_f64() * 1000.0;

            // Negative tamper checks on real certified state roots (bounds-checked!)
            if !ad_bytes.is_empty() {
                let mut bad_ad = ad_bytes.clone();
                let idx = 100.min(bad_ad.len() - 1);
                bad_ad[idx] ^= 0x01;
                if verify_block_ad_proofs_consensus(
                    prev_hdr,
                    curr_hdr,
                    &bad_ad,
                    &lookups,
                    &spent,
                    &created,
                )
                .is_ok()
                {
                    return Err("TAMPER FAILED: modified ADProofs passed!".into());
                }
            }
            if let Some(first) = created.first() {
                if !first.1.is_empty() {
                    let mut bad_created = created.clone();
                    bad_created[0].1[0] ^= 0x01;
                    if verify_block_ad_proofs_consensus(
                        prev_hdr,
                        curr_hdr,
                        &ad_bytes,
                        &lookups,
                        &spent,
                        &bad_created,
                    )
                    .is_ok()
                    {
                        return Err("TAMPER FAILED: modified UTXO box passed!".into());
                    }
                }
            }
            let mut bad_tx = tx_proof.clone();
            bad_tx.leaf_data[0] ^= 0x01;
            if verify_tx_inclusion(prev_hdr, &bad_tx).is_ok() {
                return Err("TAMPER FAILED: modified tx Merkle proof passed!".into());
            }

            println!(
                "TRUSTLESS_STATE_PROOF_PASS: cert_h={} avl_transition={}->{} spent={} created={} ad_bytes={} tx_merkle_h={} verified_tx={} state_verify={:.2}ms total={:.3}s (3/3 tamper checks rejected)",
                curr_hdr.height,
                hex::encode(prev_hdr.state_root),
                hex::encode(ad_res.next_state_root),
                spent.len(),
                created.len(),
                ad_bytes.len(),
                prev_hdr.height,
                hex::encode(tx_proof.leaf_data),
                state_ms,
                t0.elapsed().as_secs_f64()
            );
        }
        Cmd::VerifyLiveStateProof {
            checkpoint_in,
            new_headers_u32le,
            state_fixture_json,
            min_confirmations,
            allow_unconfirmed,
            ignore_clock,
            expected_tx_id,
        } => {
            let t0 = Instant::now();
            let cp: LightCheckpoint =
                serde_json::from_slice(&read_bounded_file(&checkpoint_in, MAX_JSON_INPUT_BYTES)?)?;
            let ext_raw = read_bounded_file(&new_headers_u32le, MAX_EXTENSION_RAW_BYTES)?;
            let fix: LiveStateProofFixture = serde_json::from_slice(&read_bounded_file(
                &state_fixture_json,
                MAX_JSON_INPUT_BYTES,
            )?)?;
            let clock = if ignore_clock { None } else { now_epoch_ms() };
            let (next, hdrs) = extend_light_checkpoint_bytes_at_time(&cp, &ext_raw, clock)?;
            let prev_hdr = hdrs
                .iter()
                .find(|h| h.height == fix.prev_height)
                .ok_or("prev_height not found in extension")?;
            let curr_hdr = hdrs
                .iter()
                .find(|h| h.height == fix.height)
                .ok_or("height not found in extension")?;
            let confirmations = next.tip_height.saturating_sub(curr_hdr.height);
            let req_conf = if allow_unconfirmed { 0 } else { min_confirmations };
            if confirmations < req_conf {
                return Err(format!(
                    "block {} has only {} confirmations below tip {} (required >= {}; pass --allow-unconfirmed only for unconfirmed inspection)",
                    curr_hdr.height, confirmations, next.tip_height, req_conf
                )
                .into());
            }

            let ad_bytes = hex::decode(&fix.ad_proofs_hex)?;
            let lookups: Vec<[u8; 32]> = fix
                .lookup_box_ids
                .iter()
                .map(|s| hex32(s))
                .collect::<Result<Vec<_>, _>>()?;
            let spent: Vec<[u8; 32]> = fix
                .spent_box_ids
                .iter()
                .map(|s| hex32(s))
                .collect::<Result<Vec<_>, _>>()?;
            let created: Vec<([u8; 32], Vec<u8>)> = fix
                .created_boxes
                .iter()
                .map(|b| Ok((hex32(&b.box_id)?, hex::decode(&b.raw_bytes_hex)?)))
                .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;

            let t_st = Instant::now();
            let ad_res = verify_block_ad_proofs_consensus(
                prev_hdr,
                curr_hdr,
                &ad_bytes,
                &lookups,
                &spent,
                &created,
            )?;
            let tx_proof = ErgoTxMerkleProof {
                leaf_data: hex32(&fix.merkle_tx_proof.leaf_data)?,
                levels: fix
                    .merkle_tx_proof
                    .levels
                    .iter()
                    .map(|(h, s)| Ok((hex32(h)?, *s)))
                    .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?,
            };
            let exp_str = expected_tx_id
                .or(fix.expected_tx_id)
                .ok_or("expected_tx_id is required with a Merkle proof")?;
            if exp_str.is_empty() {
                return Err("expected_tx_id cannot be empty".into());
            }
            let exp = hex32(&exp_str)?;
            if tx_proof.leaf_data != exp {
                return Err("merkle proof leafData does not match expected_tx_id".into());
            }
            verify_tx_inclusion(curr_hdr, &tx_proof)?;
            let state_ms = t_st.elapsed().as_secs_f64() * 1000.0;

            if !ad_bytes.is_empty() {
                let mut bad_ad = ad_bytes.clone();
                let idx = 42.min(bad_ad.len() - 1);
                bad_ad[idx] ^= 0x01;
                if verify_block_ad_proofs_consensus(
                    prev_hdr,
                    curr_hdr,
                    &bad_ad,
                    &lookups,
                    &spent,
                    &created,
                )
                .is_ok()
                {
                    return Err("TAMPER FAILED: modified ADProofs passed!".into());
                }
            }
            if let Some(first) = created.first() {
                if !first.1.is_empty() {
                    let mut bad_created = created.clone();
                    let idx = 10.min(bad_created[0].1.len() - 1);
                    bad_created[0].1[idx] ^= 0x01;
                    if verify_block_ad_proofs_consensus(
                        prev_hdr,
                        curr_hdr,
                        &ad_bytes,
                        &lookups,
                        &spent,
                        &bad_created,
                    )
                    .is_ok()
                    {
                        return Err("TAMPER FAILED: modified created box passed!".into());
                    }
                }
            }
            let mut bad_tx = tx_proof.clone();
            bad_tx.leaf_data[0] ^= 0x01;
            if verify_tx_inclusion(curr_hdr, &bad_tx).is_ok() {
                return Err("TAMPER FAILED: modified tx proof passed!".into());
            }

            let status = if confirmations >= PROD128_MIN_CONFIRMATIONS {
                "CONFIRMED_K0"
            } else {
                "UNCONFIRMED"
            };
            println!(
                "TRUSTLESS_LIVE_TIP_STATE_PROOF_PASS: {} -> {} (+{} plain hdrs, zero STARK) live_h={} status={} conf={} avl_transition={}->{} spent={} created={} ad_bytes={} verified_tx={} state_verify={:.2}ms total={:.3}s (3/3 tamper checks rejected)",
                cp.tip_height,
                next.tip_height,
                hdrs.len(),
                curr_hdr.height,
                status,
                confirmations,
                hex::encode(prev_hdr.state_root),
                hex::encode(ad_res.next_state_root),
                spent.len(),
                created.len(),
                ad_bytes.len(),
                hex::encode(tx_proof.leaf_data),
                state_ms,
                t0.elapsed().as_secs_f64()
            );
        }
        Cmd::VerifyCheckpointBlockState {
            checkpoint_in,
            header_chain_desc_u32le,
            block_proof_json,
            min_confirmations,
            allow_unconfirmed,
            require_exact_tail_maturity,
            expected_tx_id,
        } => {
            let t0 = Instant::now();
            let cp: LightCheckpoint =
                serde_json::from_slice(&read_bounded_file(&checkpoint_in, MAX_JSON_INPUT_BYTES)?)?;
            let chain_raw = read_bounded_file(&header_chain_desc_u32le, MAX_TAIL_RAW_BYTES)?;
            let bp: CheckpointBlockProofFile = serde_json::from_slice(&read_bounded_file(
                &block_proof_json,
                MAX_JSON_INPUT_BYTES,
            )?)?;
            let ad_bytes = hex::decode(&bp.ad_proofs_hex)?;
            let lookups: Vec<[u8; 32]> = bp
                .lookup_box_ids
                .iter()
                .map(|s| hex32(s))
                .collect::<Result<Vec<_>, _>>()?;
            let spent: Vec<[u8; 32]> = bp
                .spent_box_ids
                .iter()
                .map(|s| hex32(s))
                .collect::<Result<Vec<_>, _>>()?;
            let created: Vec<([u8; 32], Vec<u8>)> = bp
                .created_boxes
                .iter()
                .map(|b| Ok((hex32(&b.box_id)?, hex::decode(&b.raw_bytes_hex)?)))
                .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
            let tx_proof = match bp.merkle_tx_proof {
                Some(mp) => Some(ErgoTxMerkleProof {
                    leaf_data: hex32(&mp.leaf_data)?,
                    levels: mp
                        .levels
                        .iter()
                        .map(|(h, s)| Ok((hex32(h)?, *s)))
                        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?,
                }),
                None => None,
            };
            let exp_tx = match expected_tx_id.or(bp.expected_tx_id) {
                Some(s) if s.is_empty() => return Err("expected_tx_id cannot be empty".into()),
                Some(s) => Some(hex32(&s)?),
                None => None,
            };
            let req_conf = if allow_unconfirmed { 0 } else { min_confirmations };
            let res = verify_checkpoint_block_state_full(
                &cp,
                &chain_raw,
                &ad_bytes,
                &lookups,
                &spent,
                &created,
                tx_proof.as_ref(),
                exp_tx,
                req_conf,
                require_exact_tail_maturity,
            )?;
            println!(
                "CHECKPOINT_BLOCK_STATE_PASS: h={} tip={} conf={} confirmed_k0={} mature_exact_tail={} post_k0_work={} required_exact_tail_work={} chain={} lookups={} (existing={}, intra={}) spent={} created={} tx_merkle={} verified_tx={} elapsed={:.3}s",
                res.height,
                cp.tip_height,
                res.confirmations,
                res.confirmed_k0,
                res.mature_exact_tail,
                res.post_k0_work,
                res.required_exact_tail_work,
                res.header_chain_len,
                res.lookup_count,
                res.existing_lookup_count,
                res.intra_block_lookup_count,
                res.spent_count,
                res.created_count,
                res.tx_merkle_verified,
                res.verified_tx_id.map(hex::encode).unwrap_or_else(|| "none".into()),
                t0.elapsed().as_secs_f64()
            );
        }
        Cmd::CompareCerts {
            peers,
            query_height,
            zisk_root_vk,
            unsafe_override_vk,
            max_tip_age_secs,
            ignore_clock,
        } => {
            let t0 = Instant::now();
            let zvk = resolve_zisk_vk(zisk_root_vk, unsafe_override_vk)?;
            let mut loaded: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::with_capacity(peers.len());
            for spec in &peers {
                let (label, paths) = spec
                    .split_once('=')
                    .ok_or("each --peer must be formatted as <label>=<cert_path>,<tail_path>")?;
                let (cert_p, tail_p) = paths
                    .split_once(',')
                    .ok_or("each --peer must be formatted as <label>=<cert_path>,<tail_path>")?;
                loaded.push((
                    label.to_string(),
                    read_bounded_file(Path::new(cert_p), MAX_CERT_RAW_BYTES)?,
                    read_bounded_file(Path::new(tail_p), MAX_TAIL_RAW_BYTES)?,
                ));
            }
            let refs: Vec<(&str, &[u8], &[u8])> = loaded
                .iter()
                .map(|(l, c, t)| (l.as_str(), c.as_slice(), t.as_slice()))
                .collect();
            if ignore_clock && max_tip_age_secs.is_some() {
                return Err(
                    "--ignore-clock cannot be combined with --max-tip-age-secs (freshness checks require wall clock)"
                        .into(),
                );
            }
            let clock = if ignore_clock { None } else { now_epoch_ms() };
            let max_age_ms = max_tip_age_secs.map(|s| s.saturating_mul(1000));
            let res = compare_peer_certificates_with_freshness(
                &refs,
                query_height,
                &zvk,
                clock,
                max_age_ms,
            )?;
            for (bad_label, reason) in &res.rejected_peers {
                println!("PEER_REJECTED_FAIL_CLOSED: peer={bad_label} reason={reason}");
            }
            println!(
                "MULTI_PEER_SELECT_BEST_PASS: winner={} (idx={}) admitted={} rejected={} work={} h={} id={} elapsed={:.3}s",
                res.winner_label,
                res.winner_index,
                res.admitted_count,
                res.rejected_peers.len(),
                res.winner_work,
                query_height,
                hex::encode(res.winner_header_id),
                t0.elapsed().as_secs_f64()
            );
        }
        Cmd::Compress { input, output } => {
            let raw = read_bounded_file(&input, MAX_EXTENSION_RAW_BYTES)?;
            let mut enc = GzEncoder::new(Vec::new(), Compression::best());
            enc.write_all(&raw)?;
            let compressed = enc.finish()?;
            fs::write(&output, &compressed)?;
            println!(
                "COMPRESSED_OK: {} ({} B) -> {} ({} B, {:.1}%)",
                input.display(),
                raw.len(),
                output.display(),
                compressed.len(),
                100.0 * compressed.len() as f64 / raw.len().max(1) as f64
            );
        }
    }
    Ok(())
}
