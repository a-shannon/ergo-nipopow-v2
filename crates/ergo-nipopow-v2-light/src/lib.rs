//! Minimal standalone Ergo NiPoPoW V2 light-client verifier (native CPU + `wasm32`).
//!
//! Deliberately carries **zero** prover SDK, **zero** CUDA, and **zero** C/C++
//! dependencies so wallets, browsers, and auditors can verify strict 128-bit
//! ZisK STIR certificates, extend returning-client checkpoints indefinitely with
//! plain headers (~160 KiB/day), and cryptographically verify Ergo transaction
//! Merkle proofs and AVL+ UTXO state proofs against certified headers.

use std::collections::HashSet;
use std::io::Read;

use bincode::Options;
use ergo_nipopow_v2_core::audit::verify_audit_bundle;
use ergo_nipopow_v2_core::certificate::{
    select_best, AdmittedCandidate, DualStructuralProof, StructuralBackend, V2Certificate,
    CERT_MAGIC,
};
use ergo_nipopow_v2_core::daa::decode_compact;
use ergo_nipopow_v2_core::header::{blake2b256, Header};
use ergo_nipopow_v2_core::mmr::sha256_bytes;
use ergo_nipopow_v2_core::profile::ProfileId;
use ergo_nipopow_v2_core::state_proof::ErgoTxMerkleProof;
use ergo_nipopow_v2_core::tail::{
    extend_checkpoint, verify_exact_tail, CertifiedHeaderSummary, LightCheckpoint, VerifiedTail,
};
use flate2::bufread::GzDecoder;
use zisk_verifier::keys::VADCOP_FINAL_COMPRESSED_VK_BLAKE3;

pub mod avl_verify;
use crate::avl_verify::{AvlOp, SafeBatchAvlVerifier};

#[cfg(target_arch = "wasm32")]
pub mod wasm;

/// Official pinned ZisK v1.4.0-alpha `agg-root` ROM root for `V2Production128` (`--remap-path-prefix` deterministic build).
pub const PINNED_ZISK_ROOT_VK_PROD128: [u64; 4] = [
    11772000642296811191,
    2917608110684279903,
    7269122849900466967,
    12697094355253129467,
];

/// Hard EIP-0054 anti-DoS payload caps enforced fail-closed before allocating/deserializing.
pub const MAX_CERT_COMPRESSED_BYTES: usize = 12 * 1024 * 1024;
pub const MAX_CERT_RAW_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TAIL_COMPRESSED_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_TAIL_RAW_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_EXTENSION_COMPRESSED_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_EXTENSION_RAW_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_HEADER_BYTES: usize = 514;
/// EIP-0054 per-call header ceiling enforced before header verification on live
/// WASM/streaming continuation entrypoints (matching `syncCheckpointChunked`).
pub const MAX_LIVE_SYNC_CHUNK_HEADERS: usize = 2_048;
/// Maximum descending header chain length (`8,192` headers ≈ 11.4 days, covering full `V2Production128`
/// exact-tail maturity lag `~3,854` blocks with headroom).
pub const MAX_HEADER_CHAIN_LEN: usize = 8192;
pub const MAX_AD_PROOFS_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_JSON_INPUT_BYTES: usize = 8 * 1024 * 1024;
/// Bounded rollback ring depth for heaviest-work fork choice in `LightSyncState`.
pub const MAX_ROLLBACK_DEPTH: usize = 128;
/// Ergo maximum allowed future header timestamp drift (+20 minutes).
pub const MAX_FUTURE_DRIFT_MS: i64 = 20 * 60 * 1000;
/// `V2Production128` common-prefix confirmation depth (`k_0 = 64`).
pub const PROD128_MIN_CONFIRMATIONS: u32 = 64;

#[derive(Debug)]
pub enum LightError {
    InvalidMagic,
    UnsupportedProfile(ProfileId),
    UnsupportedBackend(&'static str),
    Decompress(String),
    Decode(String),
    ZiskVerify(String),
    Audit(String),
    Tail(String),
    StateProof(String),
    AvlProof(String),
}

impl std::fmt::Display for LightError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "invalid V2Certificate magic"),
            Self::UnsupportedProfile(p) => write!(
                f,
                "unsupported profile {:?}: production light verifier requires V2Production128",
                p
            ),
            Self::UnsupportedBackend(msg) => write!(f, "unsupported backend: {msg}"),
            Self::Decompress(e) => write!(f, "gzip decompression failed: {e}"),
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::ZiskVerify(e) => write!(f, "ZisK 128-bit STARK verify failed: {e}"),
            Self::Audit(e) => write!(f, "128-bit PoW audit verify failed: {e}"),
            Self::Tail(e) => write!(f, "exact tail verify failed: {e}"),
            Self::StateProof(e) => write!(f, "tx Merkle proof verify failed: {e}"),
            Self::AvlProof(e) => write!(f, "AVL+ UTXO state proof verify failed: {e}"),
        }
    }
}

impl std::error::Error for LightError {}

/// Bounded single-member gzip decompression (defends against gzip bombs, unbounded memory
/// growth, and multi-member / trailing-byte parser differentials across clients).
/// Compressed streams (`0x1f 0x8b`) are bounded by `max_compressed` before inflating up to
/// `max_decompressed` and MUST consist of a single gzip member with zero trailing bytes;
/// uncompressed raw streams are bounded directly by `max_decompressed`.
pub fn decompress_if_gzip_bounded(
    bytes: &[u8],
    max_compressed: usize,
    max_decompressed: usize,
) -> Result<Vec<u8>, LightError> {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        if bytes.len() > max_compressed {
            return Err(LightError::Decompress(format!(
                "compressed payload {} B exceeds cap {} B",
                bytes.len(),
                max_compressed
            )));
        }
        let mut dec = GzDecoder::new(bytes).take((max_decompressed as u64).saturating_add(1));
        let mut out = Vec::new();
        dec.read_to_end(&mut out)
            .map_err(|e| LightError::Decompress(e.to_string()))?;
        if out.len() > max_decompressed {
            return Err(LightError::Decompress(format!(
                "decompressed payload exceeds cap {} B",
                max_decompressed
            )));
        }
        let remaining = dec.into_inner().into_inner();
        if !remaining.is_empty() {
            return Err(LightError::Decompress(format!(
                "trailing bytes ({} B) or multi-member gzip stream rejected",
                remaining.len()
            )));
        }
        Ok(out)
    } else {
        if bytes.len() > max_decompressed {
            return Err(LightError::Decompress(format!(
                "raw payload {} B exceeds cap {} B",
                bytes.len(),
                max_decompressed
            )));
        }
        Ok(bytes.to_vec())
    }
}

/// Transparently decompress gzip-framed payloads (`0x1f 0x8b`) under the default extension cap.
pub fn decompress_if_gzip(bytes: &[u8]) -> Result<Vec<u8>, LightError> {
    decompress_if_gzip_bounded(bytes, MAX_EXTENSION_COMPRESSED_BYTES, MAX_EXTENSION_RAW_BYTES)
}

/// Bounded decode of a length-prefixed `.u32le` header stream (raw or gzip-compressed),
/// enforcing `1..=514` bytes per Ergo header, checked index arithmetic, and max header count.
pub fn decode_u32le_headers_bounded(
    bytes: &[u8],
    max_compressed: usize,
    max_decompressed: usize,
    max_headers: usize,
) -> Result<Vec<Vec<u8>>, LightError> {
    let raw = decompress_if_gzip_bounded(bytes, max_compressed, max_decompressed)?;
    let mut headers = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        if headers.len() >= max_headers {
            return Err(LightError::Decode(format!(
                "header count exceeds cap {max_headers}"
            )));
        }
        let len_end = pos
            .checked_add(4)
            .ok_or_else(|| LightError::Decode("u32le header offset overflow".into()))?;
        if len_end > raw.len() {
            return Err(LightError::Decode("truncated u32le header length".into()));
        }
        let len = u32::from_le_bytes(raw[pos..len_end].try_into().unwrap()) as usize;
        if len == 0 || len > MAX_HEADER_BYTES {
            return Err(LightError::Decode(format!(
                "invalid Ergo header length {len} (expected 1..={MAX_HEADER_BYTES})"
            )));
        }
        let payload_end = len_end
            .checked_add(len)
            .ok_or_else(|| LightError::Decode("u32le payload offset overflow".into()))?;
        if payload_end > raw.len() {
            return Err(LightError::Decode("truncated u32le header payload".into()));
        }
        headers.push(raw[len_end..payload_end].to_vec());
        pos = payload_end;
    }
    Ok(headers)
}

/// Decode a length-prefixed `.u32le` header stream (raw or gzip-compressed) under default extension bounds.
pub fn decode_u32le_headers(bytes: &[u8]) -> Result<Vec<Vec<u8>>, LightError> {
    decode_u32le_headers_bounded(
        bytes,
        MAX_EXTENSION_COMPRESSED_BYTES,
        MAX_EXTENSION_RAW_BYTES,
        200_000,
    )
}

/// Parse a 4-limb comma-separated ZisK ROM root string.
pub fn parse_zisk_vk(s: &str) -> Result<[u64; 4], LightError> {
    let cleaned = s.trim().trim_start_matches('[').trim_end_matches(']');
    let limbs: Vec<u64> = cleaned
        .split(',')
        .map(|part| part.trim().parse::<u64>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| LightError::Decode(format!("invalid zisk VK '{s}': {e}")))?;
    if limbs.len() != 4 {
        return Err(LightError::Decode(
            "zisk VK must have exactly 4 comma-separated u64 limbs".into(),
        ));
    }
    Ok([limbs[0], limbs[1], limbs[2], limbs[3]])
}

/// Verify a ZisK v1.4.0-alpha 128-bit BLAKE3 STIR (`--minimal`) root proof against the pinned
/// STIR setup VK (`VADCOP_FINAL_COMPRESSED_VK_BLAKE3`), pinned `agg-root` program VK, and
/// `expected_pv = SHA-256(bincode(BootstrapStatement))`.
pub fn verify_zisk_root_proof_bytes(
    proof_bytes: &[u8],
    expected_root_vk: &[u64; 4],
    expected_pv: &[u8; 32],
) -> Result<(), LightError> {
    const SEED_TRAILER_TAG: u64 = u64::from_le_bytes(*b"ZISKSEED");
    let saved = zisk_verifier::decode_saved(proof_bytes)
        .map_err(|e| LightError::ZiskVerify(format!("decode_saved failed: {e}")))?;
    if saved.proof.hash != "blake3" {
        return Err(LightError::ZiskVerify(format!(
            "hash family must be blake3, got {}",
            saved.proof.hash
        )));
    }
    if !saved.proof.compressed {
        return Err(LightError::ZiskVerify(
            "expected STIR compressed ZisK proof (--minimal); uncompressed FRI stage is refused"
                .into(),
        ));
    }
    let setup_vk = &VADCOP_FINAL_COMPRESSED_VK_BLAKE3;
    if proof_bytes.len() % 8 != 0 {
        return Err(LightError::ZiskVerify("proof bytes not 8-byte aligned".into()));
    }
    let mut words: Vec<u64> = proof_bytes
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect();
    if words.last() == Some(&SEED_TRAILER_TAG) {
        if words.len() < 5 {
            return Err(LightError::ZiskVerify("truncated seed trailer".into()));
        }
        words.truncate(words.len() - 5);
    }
    let verified = zisk_verifier::verify_saved_words(&words, setup_vk, Some(expected_root_vk))
        .map_err(|e| LightError::ZiskVerify(format!("STARK verification failed: {e}")))?;
    let outs = verified
        .outputs_u32()
        .ok_or_else(|| LightError::ZiskVerify("missing u32 leaf outputs".into()))?;
    let mut committed = [0u8; 32];
    for i in 0..8 {
        committed[i * 4..(i + 1) * 4].copy_from_slice(&outs[i].to_le_bytes());
    }
    if committed.as_slice() != expected_pv.as_slice() {
        return Err(LightError::ZiskVerify(format!(
            "statement digest mismatch: got {}, expected {}",
            hex::encode(committed),
            hex::encode(expected_pv)
        )));
    }
    Ok(())
}

/// Complete light-client verification output.
///
/// NOTE: `ergo-nipopow-v2-light` verifies ONLY the 128-bit ZisK STIR structural proof
/// (zero OpenVM prover SDK). When inspecting a `DualZiskV14OpenVmV21` container,
/// `dual_openvm_half_present` is `true` while `openvm_half_verified` is always `false`;
/// verifying BOTH proofs requires `ergo-nipopow-v2-aggregator verify-cert`.
#[derive(Clone, Debug)]
pub struct VerifiedLightCertificate {
    pub profile: ProfileId,
    pub backend: StructuralBackend,
    pub verified_proof: &'static str,
    pub vk_pinned: bool,
    pub dual_openvm_half_present: bool,
    pub openvm_half_verified: bool,
    pub statement_sha256: [u8; 32],
    pub audit_draws: usize,
    pub tail: VerifiedTail,
}

/// Cold-verify a raw or gzip-compressed `V2Certificate` strictly against the compile-time
/// pinned `v0.4.0` production ZisK root VK (`PINNED_ZISK_ROOT_VK_PROD128`).
pub fn verify_light_certificate_pinned(
    cert_bytes: &[u8],
    tail_u32le_bytes: &[u8],
    query_height: u32,
) -> Result<VerifiedLightCertificate, LightError> {
    verify_light_certificate(
        cert_bytes,
        tail_u32le_bytes,
        query_height,
        &PINNED_ZISK_ROOT_VK_PROD128,
    )
}

/// Cold-verify a raw or gzip-compressed `V2Certificate` (`ZiskStirV14` or ZisK STIR half of
/// `DualZiskV14OpenVmV21`) plus its exact modern tail using zero prover SDK and zero GPU.
/// Enforces `cert.statement.profile == ProfileId::V2Production128`, EIP-0054 byte caps,
/// and strict non-trailing bincode decoding fail-closed.
pub fn verify_light_certificate(
    cert_bytes: &[u8],
    tail_u32le_bytes: &[u8],
    query_height: u32,
    expected_zisk_root_vk: &[u64; 4],
) -> Result<VerifiedLightCertificate, LightError> {
    let cert_raw =
        decompress_if_gzip_bounded(cert_bytes, MAX_CERT_COMPRESSED_BYTES, MAX_CERT_RAW_BYTES)?;
    let cert: V2Certificate = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_CERT_RAW_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(&cert_raw)
        .map_err(|e| LightError::Decode(format!("certificate bincode: {e}")))?;
    if cert.magic != CERT_MAGIC {
        return Err(LightError::InvalidMagic);
    }
    if cert.statement.profile != ProfileId::V2Production128 {
        return Err(LightError::UnsupportedProfile(cert.statement.profile));
    }
    let x_bytes = bincode::serialize(&cert.statement)
        .map_err(|e| LightError::Decode(format!("statement bincode: {e}")))?;
    let expected_pv = sha256_bytes(&x_bytes);

    let (dual_openvm_half_present, verified_proof) = match cert.backend {
        StructuralBackend::ZiskStirV14 => {
            verify_zisk_root_proof_bytes(&cert.structural_proof, expected_zisk_root_vk, &expected_pv)?;
            (false, "ZiskStirV14")
        }
        StructuralBackend::DualZiskV14OpenVmV21 => {
            if cert.structural_proof.len() > MAX_CERT_RAW_BYTES {
                return Err(LightError::Decode("dual structural proof exceeds cap".into()));
            }
            let dual = DualStructuralProof::decode_canonical(&cert.structural_proof)
                .map_err(|e| LightError::Decode(format!("DualStructuralProof: {e:?}")))?;
            verify_zisk_root_proof_bytes(&dual.zisk_proof, expected_zisk_root_vk, &expected_pv)?;
            (true, "ZiskStirV14_only (OpenVM half unverified in light verifier)")
        }
        StructuralBackend::OpenVmSwirlV21 => {
            return Err(LightError::UnsupportedBackend(
                "OpenVmSwirlV21 standalone requires host-aggregator; light verifier checks ZiskStirV14 and the ZisK half of DualZiskV14OpenVmV21",
            ));
        }
    };

    let audit_draws = verify_audit_bundle(&cert.statement, &x_bytes, &cert.structural_proof, &cert.audit)
        .map_err(|e| LightError::Audit(format!("{e:?}")))?;

    let expected_tail_len = cert
        .statement
        .tip_height
        .checked_sub(cert.statement.bootstrap_height)
        .ok_or_else(|| LightError::Tail("tip_height < bootstrap_height".into()))?
        as usize;
    let raw_headers = decode_u32le_headers_bounded(
        tail_u32le_bytes,
        MAX_TAIL_COMPRESSED_BYTES,
        MAX_TAIL_RAW_BYTES,
        expected_tail_len.max(16_384),
    )?;
    let tail_slice: &[Vec<u8>] = if raw_headers.len() == expected_tail_len {
        &raw_headers[..]
    } else if raw_headers.len() == cert.statement.tip_height as usize {
        &raw_headers[cert.statement.bootstrap_height as usize..]
    } else {
        return Err(LightError::Tail(format!(
            "unexpected header count {} (expected tail {} or full {})",
            raw_headers.len(),
            expected_tail_len,
            cert.statement.tip_height
        )));
    };
    let tail = verify_exact_tail(&cert.statement, tail_slice, query_height)
        .map_err(|e| LightError::Tail(format!("{e:?}")))?;

    Ok(VerifiedLightCertificate {
        profile: cert.statement.profile,
        backend: cert.backend,
        verified_proof,
        vk_pinned: *expected_zisk_root_vk == PINNED_ZISK_ROOT_VK_PROD128,
        dual_openvm_half_present,
        openvm_half_verified: false,
        statement_sha256: expected_pv,
        audit_draws,
        tail,
    })
}

/// Bounded-rollback, heaviest-work fork-choice state wrapper around `LightCheckpoint`
/// (defends returning clients against both honest tip reorgs and 1-block private lock-in
/// up to `MAX_ROLLBACK_DEPTH = 128` blocks without requiring a full cold re-verify).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct LightSyncState {
    pub anchor: LightCheckpoint,
    pub active: LightCheckpoint,
    pub recent_checkpoints: Vec<LightCheckpoint>,
}

/// Result of advancing or reorging a `LightSyncState` against a peer's header batch.
#[derive(Clone, Debug)]
pub struct SyncStepResult {
    pub headers_verified: usize,
    pub prev_tip_height: u32,
    pub tip_height: u32,
    pub tip_id: [u8; 32],
    pub tip_state_root: [u8; 33],
    pub total_work: u128,
    pub reorg_adopted: bool,
    pub reorg_depth: u32,
}

impl LightSyncState {
    pub fn from_checkpoint(checkpoint: LightCheckpoint) -> Result<Self, LightError> {
        if checkpoint.bootstrap.profile != ProfileId::V2Production128 {
            return Err(LightError::UnsupportedProfile(checkpoint.bootstrap.profile));
        }
        if !checkpoint.bootstrap.sampled_eligible {
            return Err(LightError::Tail("bootstrap checkpoint is not sampled_eligible".into()));
        }
        Ok(Self {
            anchor: checkpoint.clone(),
            active: checkpoint.clone(),
            recent_checkpoints: vec![checkpoint],
        })
    }

    fn extend_preserving_ring(
        base: &LightCheckpoint,
        headers: &[Vec<u8>],
        now_ms: Option<i64>,
    ) -> Result<(LightCheckpoint, Vec<LightCheckpoint>), LightError> {
        // Keep up to `MAX_ROLLBACK_DEPTH + 1` checkpoints (active tip + `MAX_ROLLBACK_DEPTH`
        // prior ancestors) so a full 128-block rollback always retains `tip - 128`.
        let split = headers.len().saturating_sub(MAX_ROLLBACK_DEPTH + 1);
        let mut cur = if split > 0 {
            let (mid, appended) = extend_checkpoint(base, &headers[..split])
                .map_err(|e| LightError::Tail(format!("{e:?}")))?;
            check_future_drift(&appended, now_ms)?;
            mid
        } else {
            base.clone()
        };
        let mut ring = Vec::with_capacity(headers.len() - split);
        for raw in &headers[split..] {
            let (next, appended) = extend_checkpoint(&cur, std::slice::from_ref(raw))
                .map_err(|e| LightError::Tail(format!("{e:?}")))?;
            check_future_drift(&appended, now_ms)?;
            ring.push(next.clone());
            cur = next;
        }
        Ok((cur, ring))
    }

    /// Advance the active tip or compare a valid branch starting at a retained ancestor
    /// or the separate `anchor`. Prefer greater cumulative work, then the smaller `tip_id`.
    /// The ring holds up to `129` checkpoints (the tip and `128` prior ancestors).
    ///
    /// Note: The `200,000`-header decode ceiling (still strictly bounded by
    /// `MAX_EXTENSION_COMPRESSED_BYTES = 16 MiB` / `MAX_EXTENSION_RAW_BYTES = 32 MiB`, i.e.,
    /// ~148,000 canonical Ergo headers) applies to low-level `.u32le` library inputs (including
    /// offline local batches); live WASM continuation entrypoints (`now_ms > 0`) and HTTP
    /// streaming clients (`syncCheckpointChunked`) enforce EIP-0054's tighter
    /// `MAX_LIVE_SYNC_CHUNK_HEADERS = 2,048` cap before header verification.
    pub fn advance_or_reorg(
        &mut self,
        candidate_headers_u32le: &[u8],
        now_ms: Option<i64>,
    ) -> Result<SyncStepResult, LightError> {
        self.advance_or_reorg_with_max_headers(candidate_headers_u32le, now_ms, 200_000)
    }

    /// Advance or reorg with an explicit per-call `max_headers` ceiling enforced during `.u32le`
    /// framing decode before any header decoding or Autolykos PoW verification.
    pub fn advance_or_reorg_with_max_headers(
        &mut self,
        candidate_headers_u32le: &[u8],
        now_ms: Option<i64>,
        max_headers: usize,
    ) -> Result<SyncStepResult, LightError> {
        if self.active.bootstrap.profile != ProfileId::V2Production128
            || self.anchor.bootstrap.profile != ProfileId::V2Production128
        {
            return Err(LightError::UnsupportedProfile(self.active.bootstrap.profile));
        }
        if !self.active.bootstrap.sampled_eligible || !self.anchor.bootstrap.sampled_eligible {
            return Err(LightError::Tail("sync state bootstrap is not sampled_eligible".into()));
        }
        let headers = decode_u32le_headers_bounded(
            candidate_headers_u32le,
            MAX_EXTENSION_COMPRESSED_BYTES,
            MAX_EXTENSION_RAW_BYTES,
            max_headers,
        )?;
        if headers.is_empty() {
            return Err(LightError::Tail("empty header extension".into()));
        }
        let (first_hdr, _) = Header::decode_native(&headers[0], None)
            .map_err(|e| LightError::Tail(format!("first candidate header invalid: {e:?}")))?;
        let prev_tip_height = self.active.tip_height;
        let ring_cap = MAX_ROLLBACK_DEPTH + 1;

        // Case 1: direct continuation on active tip
        if first_hdr.parent_id == self.active.tip_id
            && first_hdr.height == self.active.tip_height.saturating_add(1)
        {
            let (next, tail_ring) = Self::extend_preserving_ring(&self.active, &headers, now_ms)?;
            self.recent_checkpoints.extend(tail_ring);
            if self.recent_checkpoints.len() > ring_cap {
                let drop_n = self.recent_checkpoints.len() - ring_cap;
                self.recent_checkpoints.drain(0..drop_n);
            }
            self.active = next;
            return Ok(SyncStepResult {
                headers_verified: headers.len(),
                prev_tip_height,
                tip_height: self.active.tip_height,
                tip_id: self.active.tip_id,
                tip_state_root: self.active.tip_state_root,
                total_work: self.active.total_work,
                reorg_adopted: false,
                reorg_depth: 0,
            });
        }

        // Case 2: competing fork branching from a recent ancestor inside the rollback window
        let anc_pos = self.recent_checkpoints.iter().rposition(|c| {
            c.tip_id == first_hdr.parent_id && c.tip_height.saturating_add(1) == first_hdr.height
        });
        let anc = match anc_pos {
            Some(pos) => self.recent_checkpoints[pos].clone(),
            None if self.anchor.tip_id == first_hdr.parent_id
                && self.anchor.tip_height.saturating_add(1) == first_hdr.height =>
            {
                self.anchor.clone()
            }
            None => {
                return Err(LightError::Tail(format!(
                    "candidate header {} (parent {}) does not connect to active tip {} or any ancestor within {}-block rollback window",
                    first_hdr.height,
                    hex::encode(first_hdr.parent_id),
                    self.active.tip_height,
                    MAX_ROLLBACK_DEPTH
                )));
            }
        };
        if anc.bootstrap.profile != ProfileId::V2Production128 {
            return Err(LightError::UnsupportedProfile(anc.bootstrap.profile));
        }
        if !anc.bootstrap.sampled_eligible {
            return Err(LightError::Tail(
                "rollback ancestor bootstrap is not sampled_eligible".into(),
            ));
        }

        let (fork_tip, fork_ring) = Self::extend_preserving_ring(&anc, &headers, now_ms)?;
        let heavier = fork_tip.total_work > self.active.total_work
            || (fork_tip.total_work == self.active.total_work
                && fork_tip.tip_id < self.active.tip_id);
        if !heavier {
            return Ok(SyncStepResult {
                headers_verified: headers.len(),
                prev_tip_height,
                tip_height: self.active.tip_height,
                tip_id: self.active.tip_id,
                tip_state_root: self.active.tip_state_root,
                total_work: self.active.total_work,
                reorg_adopted: false,
                reorg_depth: 0,
            });
        }

        let reorg_depth = prev_tip_height.saturating_sub(anc.tip_height);
        if let Some(pos) = anc_pos {
            self.recent_checkpoints.truncate(pos + 1);
        } else {
            self.recent_checkpoints.clear();
            self.recent_checkpoints.push(anc);
        }
        self.recent_checkpoints.extend(fork_ring);
        if self.recent_checkpoints.len() > ring_cap {
            let drop_n = self.recent_checkpoints.len() - ring_cap;
            self.recent_checkpoints.drain(0..drop_n);
        }
        self.active = fork_tip;
        Ok(SyncStepResult {
            headers_verified: headers.len(),
            prev_tip_height,
            tip_height: self.active.tip_height,
            tip_id: self.active.tip_id,
            tip_state_root: self.active.tip_state_root,
            total_work: self.active.total_work,
            reorg_adopted: true,
            reorg_depth,
        })
    }
}

fn check_future_drift(
    appended: &[CertifiedHeaderSummary],
    now_ms: Option<i64>,
) -> Result<(), LightError> {
    if let Some(now) = now_ms {
        let max_ts = now.saturating_add(MAX_FUTURE_DRIFT_MS);
        for h in appended {
            if h.timestamp > max_ts {
                return Err(LightError::Tail(format!(
                    "header {} timestamp {} exceeds max allowed future drift {} (now {} + 20 min)",
                    h.height, h.timestamp, max_ts, now
                )));
            }
        }
    }
    Ok(())
}

/// Extend a previously verified `V2Production128` `LightCheckpoint` with plain raw Ergo headers
/// (~160 KiB/day, zero STARK download). Enforces `V2Production128` profile admission, bounded
/// decoding, and optional future-timestamp drift (`<= now_ms + 20 min`, Ergo consensus clock rule).
///
/// Note: Newly appended headers within `k_0 = 64` blocks of the resulting tip are unconfirmed;
/// downstream block/state consumers MUST check confirmation depth before treating a block as final.
pub fn extend_light_checkpoint_bytes_at_time(
    checkpoint: &LightCheckpoint,
    new_headers_u32le: &[u8],
    now_ms: Option<i64>,
) -> Result<(LightCheckpoint, Vec<CertifiedHeaderSummary>), LightError> {
    extend_light_checkpoint_bytes_at_time_with_max_headers(
        checkpoint,
        new_headers_u32le,
        now_ms,
        200_000,
    )
}

/// Extend a previously verified `V2Production128` `LightCheckpoint` with an explicit per-call
/// `max_headers` ceiling enforced before header decoding or Autolykos PoW verification.
pub fn extend_light_checkpoint_bytes_at_time_with_max_headers(
    checkpoint: &LightCheckpoint,
    new_headers_u32le: &[u8],
    now_ms: Option<i64>,
    max_headers: usize,
) -> Result<(LightCheckpoint, Vec<CertifiedHeaderSummary>), LightError> {
    if checkpoint.bootstrap.profile != ProfileId::V2Production128 {
        return Err(LightError::UnsupportedProfile(checkpoint.bootstrap.profile));
    }
    let headers = decode_u32le_headers_bounded(
        new_headers_u32le,
        MAX_EXTENSION_COMPRESSED_BYTES,
        MAX_EXTENSION_RAW_BYTES,
        max_headers,
    )?;
    let (next, appended) =
        extend_checkpoint(checkpoint, &headers).map_err(|e| LightError::Tail(format!("{e:?}")))?;
    check_future_drift(&appended, now_ms)?;
    Ok((next, appended))
}

/// Extend a previously verified `V2Production128` `LightCheckpoint` without a wall-clock check
/// (for deterministic offline replay/tests; live callers should prefer `extend_light_checkpoint_bytes_at_time`).
pub fn extend_light_checkpoint_bytes(
    checkpoint: &LightCheckpoint,
    new_headers_u32le: &[u8],
) -> Result<(LightCheckpoint, Vec<CertifiedHeaderSummary>), LightError> {
    extend_light_checkpoint_bytes_at_time(checkpoint, new_headers_u32le, None)
}

/// Detailed result of authenticated Ergo AVL+ `ADProofs` verification.
#[derive(Clone, Debug)]
pub struct VerifiedAdProofs {
    pub next_state_root: [u8; 33],
    pub existing_lookup_count: usize,
    pub intra_block_lookup_count: usize,
}

/// Verify an Ergo block's authentic AVL+ `ADProofs` state-root transition from
/// `prev_header.state_root` to `curr_header.state_root`, proving that every
/// `spent_box_ids` entry existed in the authenticated UTXO set and was removed and
/// every `created_boxes` entry (with `BLAKE2b-256(raw_bytes) == box_id`) was inserted.
pub fn verify_block_ad_proofs(
    prev_header: &CertifiedHeaderSummary,
    curr_header: &CertifiedHeaderSummary,
    ad_proofs_bytes: &[u8],
    spent_box_ids: &[[u8; 32]],
    created_boxes: &[([u8; 32], Vec<u8>)],
) -> Result<[u8; 33], LightError> {
    verify_block_ad_proofs_with_lookups(
        prev_header,
        curr_header,
        ad_proofs_bytes,
        &[],
        spent_box_ids,
        created_boxes,
    )
}

/// Authenticated Ergo AVL+ `ADProofs` verifier matching `ErgoState.stateChanges` /
/// `StateChanges.operations` (`toLookup ++ toRemove ++ toAppend`), forwarding to
/// `verify_block_ad_proofs_consensus` and returning the verified post-block `state_root`.
pub fn verify_block_ad_proofs_with_lookups(
    prev_header: &CertifiedHeaderSummary,
    curr_header: &CertifiedHeaderSummary,
    ad_proofs_bytes: &[u8],
    lookup_box_ids: &[[u8; 32]],
    spent_box_ids: &[[u8; 32]],
    created_boxes: &[([u8; 32], Vec<u8>)],
) -> Result<[u8; 33], LightError> {
    Ok(verify_block_ad_proofs_consensus(
        prev_header,
        curr_header,
        ad_proofs_bytes,
        lookup_box_ids,
        spent_box_ids,
        created_boxes,
    )?
    .next_state_root)
}

/// Authenticated Ergo AVL+ `ADProofs` verifier matching `ErgoState.scala`,
/// `StateChanges.scala`, and `DigestState.scala`:
/// - Uses the panic-free, depth-bounded, zero-`unwrap` `SafeBatchAvlVerifier` (immune to OOB,
///   malformed proof, and stack-overflow DoS on both native Rust and `wasm32`).
/// - Requires `Some(_)` (proof of pre-block existence) on every external `dataInput` lookup.
/// - Permits `None` (proof of pre-block non-existence) **only** when the `dataInput` box ID is in
///   `created_boxes`, which is cryptographically authenticated via `blake2b256(raw) == box_id`,
///   `AvlOp::Insert`, and `curr_header.state_root`. Unauthenticated caller-supplied lists are
///   never trusted; ephemeral same-block outputs (created, read as `dataInput`, and spent all in
///   the same block) require full `BlockTransactions` authentication against `transactions_root`.
pub fn verify_block_ad_proofs_consensus(
    prev_header: &CertifiedHeaderSummary,
    curr_header: &CertifiedHeaderSummary,
    ad_proofs_bytes: &[u8],
    lookup_box_ids: &[[u8; 32]],
    spent_box_ids: &[[u8; 32]],
    created_boxes: &[([u8; 32], Vec<u8>)],
) -> Result<VerifiedAdProofs, LightError> {
    if curr_header.height != prev_header.height.saturating_add(1)
        || curr_header.parent_id != prev_header.id
    {
        return Err(LightError::AvlProof(
            "curr_header is not direct child of prev_header".into(),
        ));
    }
    if ad_proofs_bytes.len() > MAX_AD_PROOFS_BYTES {
        return Err(LightError::AvlProof(format!(
            "adProofs {} B exceeds cap {} B",
            ad_proofs_bytes.len(),
            MAX_AD_PROOFS_BYTES
        )));
    }
    let ad_root = blake2b256(ad_proofs_bytes);
    if ad_root != curr_header.ad_proofs_root {
        return Err(LightError::AvlProof(format!(
            "adProofs digest mismatch: got {}, expected {}",
            hex::encode(ad_root),
            hex::encode(curr_header.ad_proofs_root)
        )));
    }
    let mut created_box_ids: HashSet<[u8; 32]> = HashSet::with_capacity(created_boxes.len());
    for (box_id, raw_bytes) in created_boxes {
        let computed = blake2b256(raw_bytes);
        if &computed != box_id {
            return Err(LightError::AvlProof(format!(
                "created boxId mismatch: blake2b(raw)={} != {}",
                hex::encode(computed),
                hex::encode(box_id)
            )));
        }
        created_box_ids.insert(*box_id);
    }

    let total_ops = lookup_box_ids
        .len()
        .checked_add(spent_box_ids.len())
        .and_then(|v| v.checked_add(created_boxes.len()))
        .ok_or_else(|| LightError::AvlProof("operation count overflow".into()))?;

    let mut verifier = SafeBatchAvlVerifier::new(
        &prev_header.state_root,
        ad_proofs_bytes,
        total_ops,
        spent_box_ids.len(),
    )
    .map_err(|e| LightError::AvlProof(format!("reconstruct_tree failed: {e}")))?;

    let mut existing_lookup_count = 0usize;
    let mut intra_block_lookup_count = 0usize;
    for data_input in lookup_box_ids {
        let found = verifier
            .perform_one_operation(&AvlOp::Lookup(data_input))
            .map_err(|e| LightError::AvlProof(format!("AVL Lookup failed: {e}")))?;
        if found.is_some() {
            existing_lookup_count += 1;
        } else if created_box_ids.contains(data_input) {
            intra_block_lookup_count += 1;
        } else {
            return Err(LightError::AvlProof(format!(
                "AVL Lookup returned None (proof of non-existence) for dataInput {} which is not in authenticated created_boxes (ephemeral created+read+spent intra-block dataInputs require full transactions_root verification)",
                hex::encode(data_input)
            )));
        }
    }
    for spent in spent_box_ids {
        verifier
            .perform_one_operation(&AvlOp::Remove(spent))
            .map_err(|e| LightError::AvlProof(format!("AVL Remove failed: {e}")))?;
    }
    for (box_id, raw_bytes) in created_boxes {
        verifier
            .perform_one_operation(&AvlOp::Insert(box_id, raw_bytes))
            .map_err(|e| LightError::AvlProof(format!("AVL Insert failed: {e}")))?;
    }

    let final_digest = verifier
        .digest()
        .map_err(|e| LightError::AvlProof(format!("final digest failed: {e}")))?;
    if final_digest != curr_header.state_root {
        return Err(LightError::AvlProof(format!(
            "AVL+ stateRoot mismatch: computed {}, expected {}",
            hex::encode(final_digest),
            hex::encode(curr_header.state_root)
        )));
    }
    Ok(VerifiedAdProofs {
        next_state_root: final_digest,
        existing_lookup_count,
        intra_block_lookup_count,
    })
}

/// Verified state-root transition & optional transaction Merkle inclusion result for a block
/// `H <= checkpoint.tip_height`.
///
/// Explicitly distinguishes TWO distinct finality levels:
/// 1. `confirmed_k0` (`confirmations >= 64`): Ergo's standard PoW common-prefix depth under
///    honest-majority / heaviest-chain fork choice (`~2 hours`).
/// 2. `mature_exact_tail`: stateless 128-bit NiPoPoW V2 exact-tail maturity guard
///    (`Σ_{r=H+k_0}^{tip} D(r) >= m_exact[2] * modern_cap(...)` plus old-origin guard,
///    `~3,854` blocks on the `v0.4.0` mainnet snapshot) under the theorem premises
///    (including an honest fresh peer candidate), without relying on `ε_CP`.
///
/// NOTE: Verifies the authenticated AVL+ UTXO state-root transition (`prev_state_root -> next_state_root`)
/// and optional requested transaction Merkle inclusion (`verified_tx_id`); does NOT execute ErgoScript.
#[derive(Clone, Debug)]
pub struct VerifiedCheckpointBlockState {
    pub height: u32,
    pub block_id: [u8; 32],
    pub confirmations: u32,
    pub confirmed_k0: bool,
    pub mature_exact_tail: bool,
    pub post_k0_work: u128,
    pub required_exact_tail_work: u128,
    pub prev_state_root: [u8; 33],
    pub next_state_root: [u8; 33],
    pub header_chain_len: usize,
    pub ad_bytes: usize,
    pub lookup_count: usize,
    pub existing_lookup_count: usize,
    pub intra_block_lookup_count: usize,
    pub spent_count: usize,
    pub created_count: usize,
    pub tx_merkle_verified: bool,
    pub verified_tx_id: Option<[u8; 32]>,
}

/// Backward-compatible entrypoint forwarding to `verify_checkpoint_block_state_full` with
/// `require_exact_tail_maturity = false`.
#[allow(clippy::too_many_arguments)]
pub fn verify_checkpoint_block_state(
    checkpoint: &LightCheckpoint,
    header_chain_desc_u32le: &[u8],
    ad_proofs_bytes: &[u8],
    lookup_box_ids: &[[u8; 32]],
    spent_box_ids: &[[u8; 32]],
    created_boxes: &[([u8; 32], Vec<u8>)],
    tx_proof: Option<&ErgoTxMerkleProof>,
    expected_tx_id: Option<[u8; 32]>,
    min_confirmations: u32,
) -> Result<VerifiedCheckpointBlockState, LightError> {
    verify_checkpoint_block_state_full(
        checkpoint,
        header_chain_desc_u32le,
        ad_proofs_bytes,
        lookup_box_ids,
        spent_box_ids,
        created_boxes,
        tx_proof,
        expected_tx_id,
        min_confirmations,
        false,
    )
}

/// Trustlessly verify a block's authenticated AVL+ state transition and optional requested
/// transaction Merkle inclusion against a verified `V2Production128` `LightCheckpoint`,
/// using a descending raw Scorex header chain `[tip_height, tip_height - 1, ..., H, H - 1]`
/// (up to `MAX_HEADER_CHAIN_LEN = 8,192` headers) bound via `BLAKE2b-256` parent hashes
/// back from `checkpoint.tip_id`.
///
/// Enforces:
/// - `checkpoint.bootstrap.profile == ProfileId::V2Production128` and `sampled_eligible == true`,
/// - `header[0].state_root == checkpoint.tip_state_root`,
/// - `confirmations = checkpoint.tip_height - H >= min_confirmations`,
/// - full exact-tail maturity guard (`mature_exact_tail`) computed and optionally enforced when
///   `require_exact_tail_maturity == true`,
/// - authenticated `dataInputs` handling via `verify_block_ad_proofs_consensus`,
/// - a Merkle proof and matching `expected_tx_id` together, or neither for state-only checks.
#[allow(clippy::too_many_arguments)]
pub fn verify_checkpoint_block_state_full(
    checkpoint: &LightCheckpoint,
    header_chain_desc_u32le: &[u8],
    ad_proofs_bytes: &[u8],
    lookup_box_ids: &[[u8; 32]],
    spent_box_ids: &[[u8; 32]],
    created_boxes: &[([u8; 32], Vec<u8>)],
    tx_proof: Option<&ErgoTxMerkleProof>,
    expected_tx_id: Option<[u8; 32]>,
    min_confirmations: u32,
    require_exact_tail_maturity: bool,
) -> Result<VerifiedCheckpointBlockState, LightError> {
    if checkpoint.bootstrap.profile != ProfileId::V2Production128 {
        return Err(LightError::UnsupportedProfile(checkpoint.bootstrap.profile));
    }
    if !checkpoint.bootstrap.sampled_eligible {
        return Err(LightError::Tail(
            "checkpoint bootstrap is not sampled_eligible".into(),
        ));
    }
    let raw_headers = decode_u32le_headers_bounded(
        header_chain_desc_u32le,
        MAX_TAIL_COMPRESSED_BYTES,
        MAX_TAIL_RAW_BYTES,
        MAX_HEADER_CHAIN_LEN,
    )?;
    if raw_headers.len() < 2 {
        return Err(LightError::Tail(
            "header_chain_desc must contain at least 2 headers ([tip, tip-1])".into(),
        ));
    }

    let mut summaries: Vec<CertifiedHeaderSummary> = Vec::with_capacity(raw_headers.len());
    let mut chain_diffs: Vec<u128> = Vec::with_capacity(raw_headers.len());
    for (idx, raw) in raw_headers.iter().enumerate() {
        let expected_id = if idx == 0 {
            checkpoint.tip_id
        } else {
            summaries[idx - 1].parent_id
        };
        let (parsed, _) = Header::decode_native(raw, Some(&expected_id))
            .map_err(|e| LightError::Tail(format!("header[{idx}] decode/id check failed: {e:?}")))?;
        let id = expected_id;
        let diff = decode_compact(parsed.n_bits)
            .map_err(|e| LightError::Tail(format!("header[{idx}] invalid nBits: {e:?}")))?;
        if idx == 0 {
            if parsed.height != checkpoint.tip_height {
                return Err(LightError::Tail(format!(
                    "header[0] height {} does not match certified checkpoint tip {}",
                    parsed.height, checkpoint.tip_height
                )));
            }
            if parsed.state_root != checkpoint.tip_state_root {
                return Err(LightError::Tail(
                    "header[0] state_root does not match certified checkpoint tip_state_root"
                        .into(),
                ));
            }
        } else {
            let child: &CertifiedHeaderSummary = &summaries[idx - 1];
            if parsed.height.saturating_add(1) != child.height {
                return Err(LightError::Tail(format!(
                    "header[{idx}] height {} does not precede child height {}",
                    parsed.height, child.height
                )));
            }
        }
        summaries.push(CertifiedHeaderSummary::from_header(&parsed, id));
        chain_diffs.push(diff);
    }

    let n = summaries.len();
    let curr_hdr = &summaries[n - 2];
    let prev_hdr = &summaries[n - 1];
    let confirmations = checkpoint.tip_height.saturating_sub(curr_hdr.height);
    if confirmations < min_confirmations {
        return Err(LightError::Tail(format!(
            "block {} has only {} confirmations below tip {} (required >= {}; pass allow_unconfirmed only for unconfirmed inspection)",
            curr_hdr.height, confirmations, checkpoint.tip_height, min_confirmations
        )));
    }

    // Compute exact-tail maturity guard (eq. 27 modern-origin requirement + old-origin guard)
    let params = checkpoint.bootstrap.profile.params();
    let mut max_window_diff = checkpoint.max_tail_diff;
    for &(_, band_diff) in &checkpoint.bootstrap.bootstrap_modern_bands {
        if band_diff > max_window_diff {
            max_window_diff = band_diff;
        }
    }
    for &d in &chain_diffs {
        if d > max_window_diff {
            max_window_diff = d;
        }
    }
    let q_cap = if max_window_diff == 0 {
        1u128
    } else {
        params
            .modern_cap(max_window_diff)
            .ok_or_else(|| LightError::Tail("exact-tail cap grid overflow".into()))?
    };
    let old_origin_required = checkpoint
        .bootstrap
        .a_b
        .max(
            checkpoint
                .bootstrap
                .t1
                .saturating_add(params.m_exact[0].saturating_mul(q_cap)),
        )
        .max(
            checkpoint
                .bootstrap
                .t2
                .saturating_add(params.m_exact[1].saturating_mul(q_cap)),
        )
        .max(
            checkpoint
                .bootstrap
                .w_b
                .saturating_add(params.m_exact[2].saturating_mul(q_cap)),
        );
    let required_exact_tail_work = params.m_exact[2].saturating_mul(q_cap);
    let post_k0_work: u128 = if confirmations >= PROD128_MIN_CONFIRMATIONS {
        // Heights r in [H + k_0, tip_height] correspond to descending indices 0..=(confirmations - k_0)
        let count = (confirmations - PROD128_MIN_CONFIRMATIONS + 1) as usize;
        chain_diffs
            .iter()
            .take(count)
            .fold(0u128, |acc, &d| acc.saturating_add(d))
    } else {
        0u128
    };
    let mature_exact_tail = confirmations >= PROD128_MIN_CONFIRMATIONS
        && post_k0_work >= required_exact_tail_work
        && checkpoint.total_work >= old_origin_required;

    if require_exact_tail_maturity && !mature_exact_tail {
        if confirmations < PROD128_MIN_CONFIRMATIONS || post_k0_work < required_exact_tail_work {
            return Err(LightError::Tail(format!(
                "block {} does not satisfy 128-bit exact-tail maturity guard (confirmations={}, post_k0_work={} < required={})",
                curr_hdr.height, confirmations, post_k0_work, required_exact_tail_work
            )));
        } else {
            return Err(LightError::Tail(format!(
                "block {} does not satisfy 128-bit exact-tail old-origin work guard (checkpoint total_work={} < required_old_origin={})",
                curr_hdr.height, checkpoint.total_work, old_origin_required
            )));
        }
    }

    let ad_res = verify_block_ad_proofs_consensus(
        prev_hdr,
        curr_hdr,
        ad_proofs_bytes,
        lookup_box_ids,
        spent_box_ids,
        created_boxes,
    )?;

    let (tx_merkle_verified, verified_tx_id) = match (tx_proof, expected_tx_id) {
        (Some(proof), Some(exp)) => {
            if proof.leaf_data != exp {
                return Err(LightError::StateProof(format!(
                    "merkle proof leafData {} does not match requested txId {}",
                    hex::encode(proof.leaf_data),
                    hex::encode(exp)
                )));
            }
            verify_tx_inclusion(curr_hdr, proof)?;
            (true, Some(proof.leaf_data))
        }
        (None, Some(exp)) => {
            return Err(LightError::StateProof(format!(
                "requested txId {} but no Merkle proof was supplied",
                hex::encode(exp)
            )));
        }
        (Some(_), None) => {
            return Err(LightError::StateProof(
                "expected_tx_id is required with a Merkle proof".into(),
            ));
        }
        (None, None) => (false, None),
    };

    Ok(VerifiedCheckpointBlockState {
        height: curr_hdr.height,
        block_id: curr_hdr.id,
        confirmations,
        confirmed_k0: confirmations >= PROD128_MIN_CONFIRMATIONS,
        mature_exact_tail,
        post_k0_work,
        required_exact_tail_work,
        prev_state_root: prev_hdr.state_root,
        next_state_root: ad_res.next_state_root,
        header_chain_len: n,
        ad_bytes: ad_proofs_bytes.len(),
        lookup_count: lookup_box_ids.len(),
        existing_lookup_count: ad_res.existing_lookup_count,
        intra_block_lookup_count: ad_res.intra_block_lookup_count,
        spent_count: spent_box_ids.len(),
        created_count: created_boxes.len(),
        tx_merkle_verified,
        verified_tx_id,
    })
}

/// Verify an Ergo transaction Merkle membership proof against a certified header's `transactions_root`.
pub fn verify_tx_inclusion(
    header: &CertifiedHeaderSummary,
    proof: &ErgoTxMerkleProof,
) -> Result<(), LightError> {
    proof
        .verify_against_header(&header.transactions_root)
        .map_err(|e| LightError::StateProof(format!("{e:?}")))
}

/// Outcome of comparing multiple untrusted peer certificates for the same query height.
#[derive(Clone, Debug)]
pub struct PeerComparisonResult {
    pub winner_index: usize,
    pub winner_label: String,
    pub winner_work: u128,
    pub winner_header_id: [u8; 32],
    pub admitted_count: usize,
    pub rejected_peers: Vec<(String, String)>,
}

/// Independently verify multiple untrusted peer `(label, cert_bytes, tail_bytes)` bundles,
/// drop invalid/tampered peers fail-closed, and deterministically pick the heaviest valid
/// `V2Production128` chain via `select_best` (breaking equal-work ties on the immutable
/// 32-byte `query_header_id` chain commitment rather than malleable proof container bytes).
pub fn compare_peer_certificates(
    candidates: &[(&str, &[u8], &[u8])],
    query_height: u32,
    expected_zisk_root_vk: &[u64; 4],
) -> Result<PeerComparisonResult, LightError> {
    compare_peer_certificates_with_freshness(
        candidates,
        query_height,
        expected_zisk_root_vk,
        None,
        None,
    )
}

/// Multi-peer certificate comparison with optional wall-clock freshness checks:
/// - rejects snapshots with `tip_timestamp > now_ms + MAX_FUTURE_DRIFT_MS`,
/// - when `max_tip_age_ms` is supplied, rejects stale snapshots with
///   `now_ms - tip_timestamp > max_tip_age_ms`.
pub fn compare_peer_certificates_with_freshness(
    candidates: &[(&str, &[u8], &[u8])],
    query_height: u32,
    expected_zisk_root_vk: &[u64; 4],
    now_ms: Option<i64>,
    max_tip_age_ms: Option<i64>,
) -> Result<PeerComparisonResult, LightError> {
    let mut verified_items: Vec<(usize, String, VerifiedLightCertificate)> = Vec::new();
    let mut rejected_peers: Vec<(String, String)> = Vec::new();

    for (idx, (label, cert_bytes, tail_bytes)) in candidates.iter().enumerate() {
        match verify_light_certificate(cert_bytes, tail_bytes, query_height, expected_zisk_root_vk)
        {
            Ok(v) => {
                if let Some(now) = now_ms {
                    let tip_ts = v.tail.checkpoint.tip_timestamp;
                    let max_ts = now.saturating_add(MAX_FUTURE_DRIFT_MS);
                    if tip_ts > max_ts {
                        rejected_peers.push((
                            (*label).to_string(),
                            format!(
                                "snapshot tip timestamp {} exceeds max future drift {}",
                                tip_ts, max_ts
                            ),
                        ));
                        continue;
                    }
                    if let Some(max_age) = max_tip_age_ms {
                        if now.saturating_sub(tip_ts) > max_age {
                            rejected_peers.push((
                                (*label).to_string(),
                                format!(
                                    "snapshot tip timestamp {} is older than max_tip_age_ms {}",
                                    tip_ts, max_age
                                ),
                            ));
                            continue;
                        }
                    }
                }
                verified_items.push((idx, (*label).to_string(), v));
            }
            Err(e) => {
                rejected_peers.push(((*label).to_string(), e.to_string()));
            }
        }
    }

    let admitted: Vec<AdmittedCandidate<'_>> = verified_items
        .iter()
        .map(|(_, _, v)| AdmittedCandidate {
            profile: v.tail.checkpoint.bootstrap.profile,
            query_height: v.tail.query_height,
            certified_work: v.tail.total_work,
            header_id: v.tail.query_header_id,
            // Tie-break strictly on the chain commitment (query_header_id), never on malleable
            // proof bytes / seed trailers (defends against equal-work proof-byte grinding).
            canonical_bytes: v.tail.query_header_id.as_slice(),
        })
        .collect();

    let best = select_best(ProfileId::V2Production128, query_height, &admitted)
        .ok_or_else(|| LightError::Decode("no valid candidate admitted".into()))?;
    let pos = admitted
        .iter()
        .position(|c| {
            c.certified_work == best.certified_work
                && c.header_id == best.header_id
                && c.canonical_bytes == best.canonical_bytes
        })
        .expect("selected candidate present");
    let (winner_index, winner_label, winner_v) = &verified_items[pos];

    Ok(PeerComparisonResult {
        winner_index: *winner_index,
        winner_label: winner_label.clone(),
        winner_work: winner_v.tail.total_work,
        winner_header_id: winner_v.tail.query_header_id,
        admitted_count: admitted.len(),
        rejected_peers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
    struct MainnetStateFixture {
        height: u32,
        prev_height: u32,
        header_id: String,
        prev_header_id: String,
        prev_state_root: String,
        next_state_root: String,
        ad_proofs_root: String,
        ad_proofs_hex: String,
        spent_box_ids: Vec<String>,
        created_boxes: Vec<RawCreatedBox>,
        merkle_tx_proof_1823985: RawMerkleProof,
        tx_root_1823985: String,
    }

    fn hex32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    fn hex33(s: &str) -> [u8; 33] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn real_mainnet_1823986_avl_adproofs_and_1823985_tx_merkle_with_negatives() {
        let fix: MainnetStateFixture =
            serde_json::from_str(include_str!("../testdata/mainnet_1823986_state_proof.json"))
                .unwrap();

        let prev_hdr = CertifiedHeaderSummary {
            height: fix.prev_height,
            id: hex32(&fix.prev_header_id),
            parent_id: [0u8; 32],
            state_root: hex33(&fix.prev_state_root),
            transactions_root: hex32(&fix.tx_root_1823985),
            ad_proofs_root: [0u8; 32],
            timestamp: 0,
            n_bits: 0,
        };
        let curr_hdr = CertifiedHeaderSummary {
            height: fix.height,
            id: hex32(&fix.header_id),
            parent_id: prev_hdr.id,
            state_root: hex33(&fix.next_state_root),
            transactions_root: [0u8; 32],
            ad_proofs_root: hex32(&fix.ad_proofs_root),
            timestamp: 0,
            n_bits: 0,
        };

        let ad_bytes = hex::decode(&fix.ad_proofs_hex).unwrap();
        let spent: Vec<[u8; 32]> = fix.spent_box_ids.iter().map(|s| hex32(s)).collect();
        let created: Vec<([u8; 32], Vec<u8>)> = fix
            .created_boxes
            .iter()
            .map(|b| (hex32(&b.box_id), hex::decode(&b.raw_bytes_hex).unwrap()))
            .collect();

        // 1. Real Ergo mainnet block 1,823,986 AVL+ ADProofs replay: stateRoot(1823985) -> stateRoot(1823986)!
        let new_root =
            verify_block_ad_proofs(&prev_hdr, &curr_hdr, &ad_bytes, &spent, &created).unwrap();
        assert_eq!(new_root, curr_hdr.state_root);

        // Negative A: 1-bit flip in ADProofs bytes -> rejected fail-closed
        let mut bad_ad = ad_bytes.clone();
        bad_ad[100] ^= 0x01;
        assert!(verify_block_ad_proofs(&prev_hdr, &curr_hdr, &bad_ad, &spent, &created).is_err());

        // Negative B: 1-bit flip in created box bytes -> rejected fail-closed
        let mut bad_created = created.clone();
        bad_created[0].1[0] ^= 0x01;
        assert!(
            verify_block_ad_proofs(&prev_hdr, &curr_hdr, &ad_bytes, &spent, &bad_created).is_err()
        );

        // Negative C: wrong expected state_root -> rejected fail-closed
        let mut bad_hdr = curr_hdr.clone();
        bad_hdr.state_root[0] ^= 0x01;
        assert!(verify_block_ad_proofs(&prev_hdr, &bad_hdr, &ad_bytes, &spent, &created).is_err());

        // 2. Real Ergo mainnet block 1,823,985 Tx Merkle inclusion proof!
        let tx_proof = ErgoTxMerkleProof {
            leaf_data: hex32(&fix.merkle_tx_proof_1823985.leaf_data),
            levels: fix
                .merkle_tx_proof_1823985
                .levels
                .iter()
                .map(|(h, s)| (hex32(h), *s))
                .collect(),
        };
        verify_tx_inclusion(&prev_hdr, &tx_proof).unwrap();

        // Negative D: 1-bit flip in tx Merkle leaf -> rejected fail-closed
        let mut bad_tx = tx_proof.clone();
        bad_tx.leaf_data[31] ^= 0x01;
        assert!(verify_tx_inclusion(&prev_hdr, &bad_tx).is_err());
    }

    #[test]
    fn real_mainnet_extend_tail_1827840_to_1827976_crossing_eip37_retarget_and_negatives() {
        let ckpt: LightCheckpoint =
            serde_json::from_str(include_str!("../testdata/checkpoint_1827840.json")).unwrap();
        let ext_bytes: &[u8] = include_bytes!("../testdata/extension_1827841_1827976.u32le");

        // Positive: advance 1,827,840 -> 1,827,976 (+136 live mainnet headers, crossing real EIP-37 retarget at 1,827,969)
        let (advanced, hdrs) = extend_light_checkpoint_bytes(&ckpt, ext_bytes).unwrap();
        assert_eq!(hdrs.len(), 136);
        assert_eq!(hdrs[127].n_bits, 105_028_762);
        assert_eq!(hdrs[128].n_bits, 105_229_481);
        assert_eq!(advanced.tip_height, 1_827_976);
        assert_eq!(
            hex::encode(advanced.tip_id),
            "681165c66cb2777f9e4508c4ccb2480d69d9106a9ca26ded37384867606a6996"
        );
        assert_eq!(
            hex::encode(advanced.tip_state_root),
            "25b40830db79b785281b2e76d9d932f97594893d420b24d7336eb7c867ef954819"
        );

        // Negative A: 1-bit flip in first header parent link -> rejected fail-closed
        let mut bad_parent = ext_bytes.to_vec();
        bad_parent[20] ^= 0x01;
        assert!(extend_light_checkpoint_bytes(&ckpt, &bad_parent).is_err());

        // Negative B: 1-bit flip in Autolykos v2 PoW nonce of final header 1,827,976 -> rejected fail-closed
        let mut bad_pow = ext_bytes.to_vec();
        let last = bad_pow.len() - 1;
        bad_pow[last] ^= 0x01;
        assert!(extend_light_checkpoint_bytes(&ckpt, &bad_pow).is_err());

        // Negative C: decode, mutate nBits of retarget header 1,827,969 (index 128), re-pack -> rejected by EIP-37 DAA
        let mut headers = decode_u32le_headers(ext_bytes).unwrap();
        assert_eq!(headers.len(), 136);
        // Header 1,827,969 is index 128; mutate its nBits field (right after extension_root)
        let h128 = &mut headers[128];
        // Find canonical big-endian bytes of 105229481 (0x06459ca9) and flip 1 bit
        let target_nbits = 105_229_481u32.to_be_bytes();
        let pos = h128
            .windows(4)
            .position(|w| w == target_nbits)
            .expect("nBits bytes present in 1,827,969");
        h128[pos + 3] ^= 0x01;
        let mut bad_daa = Vec::with_capacity(ext_bytes.len());
        for h in &headers {
            bad_daa.extend_from_slice(&(h.len() as u32).to_le_bytes());
            bad_daa.extend_from_slice(h);
        }
        assert!(extend_light_checkpoint_bytes(&ckpt, &bad_daa).is_err());
    }

    #[derive(serde::Deserialize)]
    struct LiveStateFixture {
        height: u32,
        prev_height: u32,
        ad_proofs_hex: String,
        spent_box_ids: Vec<String>,
        created_boxes: Vec<RawCreatedBox>,
        merkle_tx_proof: RawMerkleProof,
    }

    #[test]
    fn real_mainnet_live_1827976_post_stark_adproofs_and_tx_merkle_with_negatives() {
        let ckpt: LightCheckpoint =
            serde_json::from_str(include_str!("../testdata/checkpoint_1827840.json")).unwrap();
        let ext_bytes: &[u8] = include_bytes!("../testdata/extension_1827841_1827976.u32le");
        let fix: LiveStateFixture = serde_json::from_str(include_str!(
            "../testdata/mainnet_1827976_live_state_proof.json"
        ))
        .unwrap();

        // 1. Advance 1,827,840 -> 1,827,976 using plain headers only (crossing real EIP-37 retarget at 1,827,969)
        let (next_ckpt, hdrs) = extend_light_checkpoint_bytes(&ckpt, ext_bytes).unwrap();
        assert_eq!(next_ckpt.tip_height, 1_827_976);
        let prev_hdr = hdrs.iter().find(|h| h.height == fix.prev_height).unwrap();
        let curr_hdr = hdrs.iter().find(|h| h.height == fix.height).unwrap();

        // 2. Replay real mainnet block 1,827,976 ADProofs (2,828 B) bit-for-bit on the live post-STARK tip!
        let ad_bytes = hex::decode(&fix.ad_proofs_hex).unwrap();
        let spent: Vec<[u8; 32]> = fix.spent_box_ids.iter().map(|s| hex32(s)).collect();
        let created: Vec<([u8; 32], Vec<u8>)> = fix
            .created_boxes
            .iter()
            .map(|b| (hex32(&b.box_id), hex::decode(&b.raw_bytes_hex).unwrap()))
            .collect();
        let new_root =
            verify_block_ad_proofs(prev_hdr, curr_hdr, &ad_bytes, &spent, &created).unwrap();
        assert_eq!(new_root, curr_hdr.state_root);
        assert_eq!(new_root, next_ckpt.tip_state_root);

        // 3. Verify real mainnet block 1,827,976 Scorex tx Merkle inclusion proof against live tip header
        let tx_proof = ErgoTxMerkleProof {
            leaf_data: hex32(&fix.merkle_tx_proof.leaf_data),
            levels: fix
                .merkle_tx_proof
                .levels
                .iter()
                .map(|(h, s)| (hex32(h), *s))
                .collect(),
        };
        verify_tx_inclusion(curr_hdr, &tx_proof).unwrap();

        // Negatives: 1-bit tampers on ADProofs, created box, and tx Merkle leaf all fail closed
        let mut bad_ad = ad_bytes.clone();
        bad_ad[42] ^= 0x01;
        assert!(verify_block_ad_proofs(prev_hdr, curr_hdr, &bad_ad, &spent, &created).is_err());

        let mut bad_created = created.clone();
        bad_created[0].1[10] ^= 0x01;
        assert!(
            verify_block_ad_proofs(prev_hdr, curr_hdr, &ad_bytes, &spent, &bad_created).is_err()
        );

        let mut bad_tx = tx_proof.clone();
        bad_tx.leaf_data[0] ^= 0x01;
        assert!(verify_tx_inclusion(curr_hdr, &bad_tx).is_err());
    }

    #[test]
    fn multi_peer_fork_selection_prefers_heaviest_valid_and_breaks_ties() {
        let a_bytes = b"candidate-b";
        let b_bytes = b"candidate-a";
        let cands = [
            AdmittedCandidate {
                profile: ProfileId::V2Production128,
                query_height: 1_823_986,
                certified_work: 100,
                header_id: [0x11; 32],
                canonical_bytes: a_bytes,
            },
            AdmittedCandidate {
                profile: ProfileId::V2Production128,
                query_height: 1_823_986,
                certified_work: 250,
                header_id: [0x22; 32],
                canonical_bytes: a_bytes,
            },
            AdmittedCandidate {
                profile: ProfileId::V2Production128,
                query_height: 1_823_986,
                certified_work: 250,
                header_id: [0x33; 32],
                canonical_bytes: b_bytes,
            },
            AdmittedCandidate {
                profile: ProfileId::V2Production, // wrong profile -> ignored!
                query_height: 1_823_986,
                certified_work: 999_999,
                header_id: [0xff; 32],
                canonical_bytes: b_bytes,
            },
        ];
        let winner = select_best(ProfileId::V2Production128, 1_823_986, &cands).unwrap();
        assert_eq!(winner.certified_work, 250);
        assert_eq!(winner.header_id, [0x33; 32]); // equal work -> lexicographically smaller canonical_bytes ("candidate-a" < "candidate-b")
    }

    #[test]
    fn downgraded_profile_certificate_is_rejected_fail_closed() {
        use ergo_nipopow_v2_core::audit::AuditBundle;
        use ergo_nipopow_v2_core::mmr::MmrMultiproof;
        use ergo_nipopow_v2_core::segment::BootstrapStatement;

        let ckpt: LightCheckpoint =
            serde_json::from_str(include_str!("../testdata/checkpoint_1827840.json")).unwrap();
        let mut downgraded_stmt: BootstrapStatement = ckpt.bootstrap.clone();
        downgraded_stmt.profile = ProfileId::V2Production;
        let cert = V2Certificate {
            magic: CERT_MAGIC,
            backend: StructuralBackend::ZiskStirV14,
            statement: downgraded_stmt,
            structural_proof: vec![0u8; 64],
            audit: AuditBundle {
                leaves: Vec::new(),
                multiproof: MmrMultiproof {
                    siblings: Vec::new(),
                    untouched_peaks: Vec::new(),
                },
            },
        };
        let cert_bytes = bincode::serialize(&cert).unwrap();
        let err = verify_light_certificate(
            &cert_bytes,
            &[],
            1_823_986,
            &PINNED_ZISK_ROOT_VK_PROD128,
        )
        .unwrap_err();
        match err {
            LightError::UnsupportedProfile(ProfileId::V2Production) => {}
            other => panic!("expected UnsupportedProfile(V2Production), got {other:?}"),
        }
    }

    #[test]
    fn checkpoint_block_state_verifies_and_rejects_tampered_chain() {
        let ckpt_1827840: LightCheckpoint =
            serde_json::from_str(include_str!("../testdata/checkpoint_1827840.json")).unwrap();
        let ext_bytes: &[u8] = include_bytes!("../testdata/extension_1827841_1827976.u32le");
        let (ckpt_1827976, _hdrs) = extend_light_checkpoint_bytes(&ckpt_1827840, ext_bytes).unwrap();
        assert_eq!(ckpt_1827976.tip_height, 1_827_976);

        // Extract descending 2-header chain [1827976, 1827975] from extension_1827841_1827976.u32le
        let raw_hdrs = decode_u32le_headers(ext_bytes).unwrap();
        let h_1827976 = &raw_hdrs[raw_hdrs.len() - 1];
        let h_1827975 = &raw_hdrs[raw_hdrs.len() - 2];
        let mut chain_desc = Vec::new();
        chain_desc.extend_from_slice(&(h_1827976.len() as u32).to_le_bytes());
        chain_desc.extend_from_slice(h_1827976);
        chain_desc.extend_from_slice(&(h_1827975.len() as u32).to_le_bytes());
        chain_desc.extend_from_slice(h_1827975);

        let fix: serde_json::Value = serde_json::from_str(include_str!(
            "../testdata/mainnet_1827976_live_state_proof.json"
        ))
        .unwrap();
        let ad_bytes = hex::decode(fix["ad_proofs_hex"].as_str().unwrap()).unwrap();
        let spent: Vec<[u8; 32]> = fix["spent_box_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap())
            .collect();
        let created: Vec<([u8; 32], Vec<u8>)> = fix["created_boxes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                let id: [u8; 32] = hex::decode(v["box_id"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                let raw = hex::decode(v["raw_bytes_hex"].as_str().unwrap()).unwrap();
                (id, raw)
            })
            .collect();
        let mp = &fix["merkle_tx_proof"];
        let tx_proof = ErgoTxMerkleProof {
            leaf_data: hex::decode(mp["leafData"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            levels: mp["levels"]
                .as_array()
                .unwrap()
                .iter()
                .map(|pair| {
                    let h: [u8; 32] = hex::decode(pair[0].as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap();
                    let s = pair[1].as_u64().unwrap() as u8;
                    (h, s)
                })
                .collect(),
        };

        let ok = verify_checkpoint_block_state(
            &ckpt_1827976,
            &chain_desc,
            &ad_bytes,
            &[],
            &spent,
            &created,
            Some(&tx_proof),
            Some(tx_proof.leaf_data),
            0, // explicit unconfirmed tip check
        )
        .expect("genuine checkpoint block state must verify");
        assert_eq!(ok.height, 1_827_976);
        assert_eq!(ok.confirmations, 0);
        assert!(!ok.confirmed_k0);
        assert_eq!(ok.header_chain_len, 2);
        assert!(ok.tx_merkle_verified);
        assert_eq!(ok.verified_tx_id, Some(tx_proof.leaf_data));

        // A genuine path alone cannot identify the transaction the caller requested.
        assert!(matches!(
            verify_checkpoint_block_state(
                &ckpt_1827976,
                &chain_desc,
                &ad_bytes,
                &[],
                &spent,
                &created,
                Some(&tx_proof),
                None,
                0,
            ),
            Err(LightError::StateProof(_))
        ));

        // Default strict k_0 = 64 confirmations MUST reject 0-confirmation tip!
        assert!(verify_checkpoint_block_state(
            &ckpt_1827976,
            &chain_desc,
            &ad_bytes,
            &[],
            &spent,
            &created,
            Some(&tx_proof),
            Some(tx_proof.leaf_data),
            PROD128_MIN_CONFIRMATIONS,
        )
        .is_err());

        // Requested txId mismatch -> MUST reject fail-closed (GPT-6.2 H2)!
        let mut wrong_tx_id = tx_proof.leaf_data;
        wrong_tx_id[0] ^= 0x01;
        assert!(verify_checkpoint_block_state(
            &ckpt_1827976,
            &chain_desc,
            &ad_bytes,
            &[],
            &spent,
            &created,
            Some(&tx_proof),
            Some(wrong_tx_id),
            0,
        )
        .is_err());

        // Tamper 1 bit in header[0] -> must reject because BLAKE2b(header[0]) != ckpt.tip_id
        let mut bad_chain = chain_desc.clone();
        bad_chain[10] ^= 0x01;
        assert!(verify_checkpoint_block_state(
            &ckpt_1827976,
            &bad_chain,
            &ad_bytes,
            &[],
            &spent,
            &created,
            Some(&tx_proof),
            Some(tx_proof.leaf_data),
            0,
        )
        .is_err());

        // Downgraded profile checkpoint -> must reject fail-closed in BOTH block check & extend_tail!
        let mut bad_ckpt = ckpt_1827976.clone();
        bad_ckpt.bootstrap.profile = ProfileId::V2Production;
        assert!(matches!(
            verify_checkpoint_block_state(
                &bad_ckpt,
                &chain_desc,
                &ad_bytes,
                &[],
                &spent,
                &created,
                Some(&tx_proof),
                Some(tx_proof.leaf_data),
                0,
            ),
            Err(LightError::UnsupportedProfile(ProfileId::V2Production))
        ));
        let mut bad_base_ckpt = ckpt_1827840.clone();
        bad_base_ckpt.bootstrap.profile = ProfileId::V2Production;
        assert!(matches!(
            extend_light_checkpoint_bytes(&bad_base_ckpt, ext_bytes),
            Err(LightError::UnsupportedProfile(ProfileId::V2Production))
        ));

        // Future timestamp drift (> now + 20 min) MUST reject fail-closed (Claude H1)!
        assert!(extend_light_checkpoint_bytes_at_time(&ckpt_1827840, ext_bytes, Some(1_000)).is_err());
    }

    #[test]
    fn bounded_gzip_and_u32le_reject_bombs_and_oversized_headers() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        // Compress 64 KiB of zeros -> tiny gzip (~100 B), must fail against 1 KiB decompressed cap
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![0u8; 65_536]).unwrap();
        let gz = enc.finish().unwrap();
        assert!(gz.len() < 1024);
        assert!(decompress_if_gzip_bounded(&gz, 4096, 1024).is_err());

        // Exact-cap single-member gzip MUST succeed, while trailing garbage bytes and
        // multi-member concatenated gzip streams MUST fail closed (preventing parser
        // differentials against multi-member decoders).
        let exact_payload = vec![0x5au8; 1024];
        let mut enc_ok = GzEncoder::new(Vec::new(), Compression::best());
        enc_ok.write_all(&exact_payload).unwrap();
        let gz_ok = enc_ok.finish().unwrap();
        let dec_ok = decompress_if_gzip_bounded(&gz_ok, 4096, 1024).unwrap();
        assert_eq!(dec_ok, exact_payload);

        let mut gz_trailing = gz_ok.clone();
        gz_trailing.push(0x42);
        let err_trailing = decompress_if_gzip_bounded(&gz_trailing, 4096, 4096).unwrap_err();
        assert!(
            err_trailing.to_string().contains("trailing bytes"),
            "expected trailing bytes rejection, got: {err_trailing}"
        );

        let mut gz_multi = gz_ok.clone();
        gz_multi.extend_from_slice(&gz_ok);
        let err_multi = decompress_if_gzip_bounded(&gz_multi, 4096, 4096).unwrap_err();
        assert!(
            err_multi.to_string().contains("multi-member"),
            "expected multi-member rejection, got: {err_multi}"
        );

        // Uncompressed raw payload between max_compressed (1 KiB) and max_decompressed (4 KiB) MUST succeed (M6)!
        let raw_mid = vec![0x42u8; 2048];
        let out = decompress_if_gzip_bounded(&raw_mid, 1024, 4096).unwrap();
        assert_eq!(out.len(), 2048);
        // Raw payload exceeding max_decompressed MUST fail!
        let raw_big = vec![0x42u8; 4097];
        assert!(decompress_if_gzip_bounded(&raw_big, 1024, 4096).is_err());

        // Oversized header (> 514 B) in u32le frame must fail before allocating
        let mut bad_u32le = Vec::new();
        bad_u32le.extend_from_slice(&(600u32).to_le_bytes());
        bad_u32le.extend_from_slice(&vec![0u8; 600]);
        assert!(decode_u32le_headers(&bad_u32le).is_err());
    }

    #[test]
    fn avl_verifier_never_panics_on_malformed_or_exhausted_adproofs_and_handles_intra_block_data_inputs() {
        let ckpt_1827840: LightCheckpoint =
            serde_json::from_str(include_str!("../testdata/checkpoint_1827840.json")).unwrap();
        let ext_bytes: &[u8] = include_bytes!("../testdata/extension_1827841_1827976.u32le");
        let (ckpt_1827976, hdrs) = extend_light_checkpoint_bytes(&ckpt_1827840, ext_bytes).unwrap();
        let prev_hdr = hdrs.iter().find(|h| h.height == 1_827_975).unwrap();
        let curr_hdr = hdrs.iter().find(|h| h.height == 1_827_976).unwrap();

        let fix: serde_json::Value = serde_json::from_str(include_str!(
            "../testdata/mainnet_1827976_live_state_proof.json"
        ))
        .unwrap();
        let ad_bytes = hex::decode(fix["ad_proofs_hex"].as_str().unwrap()).unwrap();
        let spent: Vec<[u8; 32]> = fix["spent_box_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| hex32(v.as_str().unwrap()))
            .collect();
        let created: Vec<([u8; 32], Vec<u8>)> = fix["created_boxes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                (
                    hex32(v["box_id"].as_str().unwrap()),
                    hex::decode(v["raw_bytes_hex"].as_str().unwrap()).unwrap(),
                )
            })
            .collect();

        // 1. DoS test: feed 100 bogus lookup_box_ids on a GENUINE mainnet ADProofs whose digest matches!
        // Must return Err (directions exhausted) cleanly WITHOUT panicking!
        let bogus_lookups = vec![spent[0]; 100];
        let err = verify_block_ad_proofs_consensus(
            prev_hdr,
            curr_hdr,
            &ad_bytes,
            &bogus_lookups,
            &spent,
            &created,
        )
        .unwrap_err();
        assert!(matches!(err, LightError::AvlProof(_)));

        // 2. Direct parser fuzzing: truncated proof, bad balance byte, stack underflow, and
        // degenerate 8,000-level linear proof (stack-overflow DoS) -> all Err, zero panic/crash!
        assert!(SafeBatchAvlVerifier::new(&prev_hdr.state_root, &[], 1, 0).is_err());
        assert!(SafeBatchAvlVerifier::new(&prev_hdr.state_root, &[0x05, 0x04], 1, 0).is_err());
        assert!(SafeBatchAvlVerifier::new(&prev_hdr.state_root, &[0x00, 0x04], 1, 0).is_err());
        assert!(SafeBatchAvlVerifier::new(&prev_hdr.state_root, &ad_bytes[..10], 1, 0).is_err());
        {
            let mut linear_proof = Vec::with_capacity(33 + 8_000 * 34 + 1);
            linear_proof.push(3u8); // LABEL_IN_PACKAGED_PROOF
            linear_proof.extend_from_slice(&[0x11u8; 32]);
            for _ in 0..8_000 {
                linear_proof.push(3u8);
                linear_proof.extend_from_slice(&[0x22u8; 32]);
                linear_proof.push(0x00u8); // internal balance 0
            }
            linear_proof.push(4u8); // END_OF_TREE
            let depth_err = SafeBatchAvlVerifier::new(&prev_hdr.state_root, &linear_proof, 1_000, 1_000)
                .err()
                .expect("degenerate linear proof exceeding tree height must be rejected");
            assert!(
                depth_err.contains("depth"),
                "expected depth bound error, got: {depth_err}"
            );
        }

        // 3. Synthetic 1-leaf tree proving authenticated intra-block dataInput rule:
        // Build minimal 1-leaf tree [-inf -> +inf] with height 0 and test Lookup(missing_key):
        // - Unauthenticated forged/missing dataInput (not in pre-block tree and not in created_boxes) -> Err
        // - Authenticated surviving intra-block output (present in created_boxes & committed in post-block state_root) -> Ok
        let mut leaf_pre = Vec::new();
        leaf_pre.push(0u8);
        leaf_pre.extend_from_slice(&[0u8; 32]); // key = -inf
        leaf_pre.extend_from_slice(&[0xffu8; 32]); // next = +inf
        let root_hash = blake2b256(&leaf_pre);
        let mut start_root = [0u8; 33];
        start_root[0..32].copy_from_slice(&root_hash);
        start_root[32] = 0;

        let mut proof = Vec::new();
        proof.push(2u8); // LEAF_IN_PACKAGED_PROOF
        proof.extend_from_slice(&[0u8; 32]); // key
        proof.extend_from_slice(&[0xffu8; 32]); // next_leaf_key
        proof.extend_from_slice(&0u32.to_be_bytes()); // value len = 0
        proof.push(4u8); // END_OF_TREE_IN_PACKAGED_PROOF

        let mut synth_prev = prev_hdr.clone();
        synth_prev.state_root = start_root;
        let mut synth_curr = curr_hdr.clone();
        synth_curr.ad_proofs_root = blake2b256(&proof);
        synth_curr.state_root = start_root;

        // Forged/unauthenticated missing dataInput (not in created_boxes) -> MUST reject fail-closed
        let forged_id = [0x42u8; 32];
        assert!(verify_block_ad_proofs_consensus(
            &synth_prev,
            &synth_curr,
            &proof,
            &[forged_id],
            &[],
            &[],
        )
        .is_err());

        // Genuine surviving intra-block output committed in created_boxes & post-block state_root -> MUST accept
        let intra_raw = b"authenticated-intra-block-utxo".to_vec();
        let intra_id = blake2b256(&intra_raw);
        let mut left_pre = Vec::new();
        left_pre.push(0u8);
        left_pre.extend_from_slice(&[0u8; 32]);
        left_pre.extend_from_slice(&intra_id);
        let left_h = blake2b256(&left_pre);
        let mut right_pre = Vec::new();
        right_pre.push(0u8);
        right_pre.extend_from_slice(&intra_id);
        right_pre.extend_from_slice(&intra_raw);
        right_pre.extend_from_slice(&[0xffu8; 32]);
        let right_h = blake2b256(&right_pre);
        let mut int_pre = [0u8; 66];
        int_pre[0] = 1u8;
        int_pre[1] = 0u8;
        int_pre[2..34].copy_from_slice(&left_h);
        int_pre[34..66].copy_from_slice(&right_h);
        let mut post_root = [0u8; 33];
        post_root[0..32].copy_from_slice(&blake2b256(&int_pre));
        post_root[32] = 1;
        synth_curr.state_root = post_root;

        let ok = verify_block_ad_proofs_consensus(
            &synth_prev,
            &synth_curr,
            &proof,
            &[intra_id],
            &[],
            &[(intra_id, intra_raw)],
        )
        .expect("authenticated surviving intra-block dataInput must succeed");
        assert_eq!(ok.existing_lookup_count, 0);
        assert_eq!(ok.intra_block_lookup_count, 1);

        // 4. Exact-tail maturity guard & LightSyncState 128-block rollback ring
        let raw_hdrs = decode_u32le_headers(ext_bytes).unwrap();
        let h_1827976 = &raw_hdrs[raw_hdrs.len() - 1];
        let h_1827975 = &raw_hdrs[raw_hdrs.len() - 2];
        let mut chain_desc = Vec::new();
        chain_desc.extend_from_slice(&(h_1827976.len() as u32).to_le_bytes());
        chain_desc.extend_from_slice(h_1827976);
        chain_desc.extend_from_slice(&(h_1827975.len() as u32).to_le_bytes());
        chain_desc.extend_from_slice(h_1827975);

        let res = verify_checkpoint_block_state_full(
            &ckpt_1827976,
            &chain_desc,
            &ad_bytes,
            &[],
            &spent,
            &created,
            None,
            None,
            0,
            false,
        )
        .unwrap();
        assert!(!res.confirmed_k0);
        assert!(!res.mature_exact_tail);
        assert!(res.required_exact_tail_work > 0);
        // Requiring exact-tail maturity at 0 conf MUST fail closed!
        assert!(verify_checkpoint_block_state_full(
            &ckpt_1827976,
            &chain_desc,
            &ad_bytes,
            &[],
            &spent,
            &created,
            None,
            None,
            0,
            true,
        )
        .is_err());
        // Mismatched tip_state_root MUST fail closed!
        let mut bad_root_ckpt = ckpt_1827976.clone();
        bad_root_ckpt.tip_state_root[0] ^= 0x01;
        assert!(verify_checkpoint_block_state_full(
            &bad_root_ckpt,
            &chain_desc,
            &ad_bytes,
            &[],
            &spent,
            &created,
            None,
            None,
            0,
            false,
        )
        .is_err());

        // LightSyncState retains full 128-block rollback depth (`MAX_ROLLBACK_DEPTH + 1` entries,
        // oldest ancestor == tip - 128) and rejects tampered ancestor profile fail-closed.
        let mut sync = LightSyncState::from_checkpoint(ckpt_1827840.clone()).unwrap();
        let step1 = sync.advance_or_reorg(ext_bytes, None).unwrap();
        assert_eq!(step1.tip_height, 1_827_976);
        assert!(!step1.reorg_adopted);
        assert_eq!(sync.recent_checkpoints.len(), MAX_ROLLBACK_DEPTH + 1);
        assert_eq!(
            sync.recent_checkpoints[0].tip_height,
            1_827_976 - MAX_ROLLBACK_DEPTH as u32
        );
        // Submitting a shorter prefix from an ancestor in the ring must NOT roll back active tip
        let mut short_fork = Vec::new();
        for raw in &raw_hdrs[120..125] {
            short_fork.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            short_fork.extend_from_slice(raw);
        }
        let step2 = sync.advance_or_reorg(&short_fork, None).unwrap();
        assert!(!step2.reorg_adopted);
        assert_eq!(sync.active.tip_height, 1_827_976);
        // Tampered profile on a deserialized ancestor in `recent_checkpoints` MUST be rejected
        let mut bad_sync = sync.clone();
        let target_idx = bad_sync
            .recent_checkpoints
            .iter()
            .position(|c| c.tip_height == 1_827_840 + 120)
            .unwrap();
        bad_sync.recent_checkpoints[target_idx].bootstrap.profile = ProfileId::V2Production;
        assert!(bad_sync.advance_or_reorg(&short_fork, None).is_err());

        // Heavier branch adoption from a retained ancestor (`reorg_adopted == true`, `reorg_depth == 4`):
        // advance 5 headers (1827841..=1827845), then submit 135 headers branching off ancestor 1827841.
        let mut sync_reorg = LightSyncState::from_checkpoint(ckpt_1827840).unwrap();
        let mut first_five = Vec::new();
        for raw in &raw_hdrs[0..5] {
            first_five.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            first_five.extend_from_slice(raw);
        }
        let s_init = sync_reorg.advance_or_reorg(&first_five, None).unwrap();
        assert_eq!(s_init.tip_height, 1_827_845);
        assert!(!s_init.reorg_adopted);

        let mut heavier_branch = Vec::new();
        for raw in &raw_hdrs[1..136] {
            heavier_branch.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            heavier_branch.extend_from_slice(raw);
        }
        let s_adopt = sync_reorg.advance_or_reorg(&heavier_branch, None).unwrap();
        assert!(s_adopt.reorg_adopted);
        assert_eq!(s_adopt.reorg_depth, 4);
        assert_eq!(s_adopt.tip_height, 1_827_976);
        assert_eq!(sync_reorg.recent_checkpoints.len(), MAX_ROLLBACK_DEPTH + 1);
        assert_eq!(
            sync_reorg.recent_checkpoints[0].tip_height,
            1_827_976 - MAX_ROLLBACK_DEPTH as u32
        );
    }

    #[test]
    fn live_chunk_header_cap_rejected_before_header_verification() {
        let ckpt_1827840: LightCheckpoint =
            serde_json::from_str(include_str!("../testdata/checkpoint_1827840.json")).unwrap();
        let make_dummy_u32le = |count: usize| -> Vec<u8> {
            let mut buf = Vec::with_capacity(count * 5);
            for _ in 0..count {
                buf.extend_from_slice(&1u32.to_le_bytes());
                buf.push(0xaa);
            }
            buf
        };

        let over = make_dummy_u32le(MAX_LIVE_SYNC_CHUNK_HEADERS + 1);
        let at = make_dummy_u32le(MAX_LIVE_SYNC_CHUNK_HEADERS);

        // 2,049 frames must fail at the u32le decode cap BEFORE header verification (LightError::Decode, not Tail)
        let err_ext = extend_light_checkpoint_bytes_at_time_with_max_headers(
            &ckpt_1827840,
            &over,
            Some(1_800_000_000_000),
            MAX_LIVE_SYNC_CHUNK_HEADERS,
        )
        .unwrap_err();
        assert!(
            matches!(err_ext, LightError::Decode(ref m) if m.contains("header count exceeds cap 2048")),
            "expected Decode cap error, got: {err_ext}"
        );

        let mut sync = LightSyncState::from_checkpoint(ckpt_1827840.clone()).unwrap();
        let err_sync = sync
            .advance_or_reorg_with_max_headers(
                &over,
                Some(1_800_000_000_000),
                MAX_LIVE_SYNC_CHUNK_HEADERS,
            )
            .unwrap_err();
        assert!(
            matches!(err_sync, LightError::Decode(ref m) if m.contains("header count exceeds cap 2048")),
            "expected Decode cap error, got: {err_sync}"
        );

        // Exact boundary 2,048 frames passes the count cap and reaches header decoding (LightError::Tail)
        let err_at_ext = extend_light_checkpoint_bytes_at_time_with_max_headers(
            &ckpt_1827840,
            &at,
            Some(1_800_000_000_000),
            MAX_LIVE_SYNC_CHUNK_HEADERS,
        )
        .unwrap_err();
        assert!(
            matches!(err_at_ext, LightError::Tail(_)),
            "expected Tail header decode error at exact cap 2048, got: {err_at_ext}"
        );

        let err_at_sync = sync
            .advance_or_reorg_with_max_headers(
                &at,
                Some(1_800_000_000_000),
                MAX_LIVE_SYNC_CHUNK_HEADERS,
            )
            .unwrap_err();
        assert!(
            matches!(err_at_sync, LightError::Tail(_)),
            "expected Tail header decode error at exact cap 2048, got: {err_at_sync}"
        );
    }
}
