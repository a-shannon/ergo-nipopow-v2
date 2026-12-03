//! Independent regression tests for the EIP-0054 transport caps and the bounded
//! 128-block rollback ring of ergo-nipopow-v2-light, through the crate's public API.
//! Contributed by odiseus. Each test prints its observations as RESULT lines
//! (run with `-- --nocapture --test-threads=1` to see them).
//! The gzip bomb test reads peak RSS from /proc/self/status (Linux); the figure is
//! meaningful only when that test runs alone in its own process.

use std::io::Write;

use ergo_nipopow_v2_core::tail::LightCheckpoint;
use ergo_nipopow_v2_light::{
    decode_u32le_headers, decode_u32le_headers_bounded, decompress_if_gzip_bounded, LightError,
    LightSyncState, MAX_CERT_COMPRESSED_BYTES, MAX_CERT_RAW_BYTES, MAX_HEADER_BYTES,
    MAX_ROLLBACK_DEPTH, MAX_TAIL_COMPRESSED_BYTES, MAX_TAIL_RAW_BYTES,
};
use flate2::{write::GzEncoder, Compression, GzBuilder};

const MIB: usize = 1024 * 1024;

fn gz(data: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::best());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// gzip of `n` zero bytes, written in 1 MiB chunks so the input never sits in memory.
fn gz_zeros(n: usize) -> Vec<u8> {
    let chunk = vec![0u8; MIB];
    let mut e = GzEncoder::new(Vec::new(), Compression::best());
    let mut left = n;
    while left > 0 {
        let k = left.min(MIB);
        e.write_all(&chunk[..k]).unwrap();
        left -= k;
    }
    e.finish().unwrap()
}

fn frame(headers: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for h in headers {
        out.extend_from_slice(&(h.len() as u32).to_le_bytes());
        out.extend_from_slice(h);
    }
    out
}

fn is_decompressed_cap_err(r: &Result<Vec<u8>, LightError>) -> bool {
    matches!(r, Err(LightError::Decompress(m)) if m.starts_with("decompressed payload exceeds cap"))
}

// ---------- Transport caps ----------

#[test]
fn cap_constants_match_eip0054() {
    assert_eq!(MAX_CERT_COMPRESSED_BYTES, 12 * MIB);
    assert_eq!(MAX_CERT_RAW_BYTES, 16 * MIB);
    assert_eq!(MAX_TAIL_COMPRESSED_BYTES, 8 * MIB);
    assert_eq!(MAX_TAIL_RAW_BYTES, 16 * MIB);
    assert_eq!(MAX_HEADER_BYTES, 514);
    assert_eq!(MAX_ROLLBACK_DEPTH, 128);
    println!("RESULT constants cert=12/16MiB tail=8/16MiB header=514 ring=128 ok");
}

#[test]
fn compressed_caps_exact_and_one_over() {
    for (name, cap, raw_cap) in [
        ("cert", MAX_CERT_COMPRESSED_BYTES, MAX_CERT_RAW_BYTES),
        ("tail", MAX_TAIL_COMPRESSED_BYTES, MAX_TAIL_RAW_BYTES),
    ] {
        let payload = vec![0x42; cap - 4096];
        let encode = |builder: GzBuilder| {
            let mut encoder = builder.write(Vec::new(), Compression::none());
            encoder.write_all(&payload).unwrap();
            encoder.finish().unwrap()
        };
        let base_len = encode(GzBuilder::new()).len();
        assert!(base_len < cap);
        // The gzip comment contributes its bytes plus one NUL terminator.
        let at = encode(GzBuilder::new().comment(vec![b'x'; cap - base_len - 1]));
        let over = encode(GzBuilder::new().comment(vec![b'x'; cap - base_len]));
        assert_eq!(at.len(), cap);
        assert_eq!(over.len(), cap + 1);

        let decoded = decompress_if_gzip_bounded(&at, cap, raw_cap).unwrap();
        assert!(decoded == payload, "{name}: decoded payload differs");
        let err = decompress_if_gzip_bounded(&over, cap, raw_cap).unwrap_err();
        println!("RESULT {name}_compressed at={} accepted over={} err={err}", at.len(), over.len());
        assert!(matches!(
            err,
            LightError::Decompress(ref msg) if msg.starts_with("compressed payload ")
        ));
    }
}

#[test]
fn decompressed_caps_exact_and_one_over() {
    for (name, cap, raw_cap) in [
        ("cert", MAX_CERT_COMPRESSED_BYTES, MAX_CERT_RAW_BYTES),
        ("tail", MAX_TAIL_COMPRESSED_BYTES, MAX_TAIL_RAW_BYTES),
    ] {
        let at = decompress_if_gzip_bounded(&gz_zeros(raw_cap), cap, raw_cap);
        let over = decompress_if_gzip_bounded(&gz_zeros(raw_cap + 1), cap, raw_cap);
        println!("RESULT {name}_gz_raw_at_cap ok={} gz_raw_cap_plus1 cap_err={}", at.is_ok(), is_decompressed_cap_err(&over));
        assert_eq!(at.unwrap().len(), raw_cap);
        assert!(is_decompressed_cap_err(&over));
    }
}

#[test]
fn raw_non_gzip_cap_exact_and_one_over() {
    let at = vec![0u8; MAX_CERT_RAW_BYTES];
    let over = vec![0u8; MAX_CERT_RAW_BYTES + 1];
    let r_at = decompress_if_gzip_bounded(&at, MAX_CERT_COMPRESSED_BYTES, MAX_CERT_RAW_BYTES);
    let r_over = decompress_if_gzip_bounded(&over, MAX_CERT_COMPRESSED_BYTES, MAX_CERT_RAW_BYTES);
    println!("RESULT raw_at_cap ok={} raw_cap_plus1 msg={:?}", r_at.is_ok(), r_over.as_ref().err().map(|e| e.to_string()));
    assert_eq!(r_at.unwrap().len(), MAX_CERT_RAW_BYTES);
    assert!(matches!(r_over, Err(LightError::Decompress(ref m)) if m.starts_with("raw payload ")));
}

#[test]
fn cert_gzip_bomb_1gib_rejected() {
    let bomb = gz_zeros(1024 * MIB);
    let t = std::time::Instant::now();
    let r = decompress_if_gzip_bounded(&bomb, MAX_CERT_COMPRESSED_BYTES, MAX_CERT_RAW_BYTES);
    // Timer covers only the decoder call, not bomb generation. Peak memory is measured outside
    // the test (process max RSS) to show the decoder stops at cap + 1 instead of inflating 1 GiB.
    println!(
        "RESULT cert_bomb compressed_len={} cap_err={} decode_ms={}",
        bomb.len(),
        is_decompressed_cap_err(&r),
        t.elapsed().as_millis()
    );
    // Process peak RSS (VmHWM). Meaningful only when this test runs alone in its own process.
    let hwm_kib: u64 = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM:")).map(|l| l.to_string()))
        .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        .unwrap_or(0);
    println!("RESULT cert_bomb peak_rss_kib={hwm_kib}");
    assert!(bomb.len() <= MAX_CERT_COMPRESSED_BYTES, "bomb must pass the compressed cap to reach the inflate cap");
    assert!(is_decompressed_cap_err(&r));
}

fn is_trailing_err(r: &Result<Vec<u8>, LightError>) -> bool {
    matches!(r, Err(LightError::Decompress(m)) if m.starts_with("trailing bytes"))
}

// EIP-0054 4.2/4.3: a gzip payload is a single member with zero trailing bytes.
#[test]
fn gzip_single_member_no_trailing_bytes() {
    let payload = b"certificate-bytes".to_vec();
    let clean = gz(&payload);
    let mut garbage = clean.clone();
    garbage.extend_from_slice(b"TRAILING-GARBAGE");
    let mut one_zero = clean.clone();
    one_zero.push(0);
    let mut two_members = gz(b"first-member");
    two_members.extend_from_slice(&gz(b"second-member"));
    let dec = |b: &[u8]| decompress_if_gzip_bounded(b, MAX_CERT_COMPRESSED_BYTES, MAX_CERT_RAW_BYTES);
    let (r_clean, r_garbage, r_zero, r_two) = (dec(&clean), dec(&garbage), dec(&one_zero), dec(&two_members));
    println!(
        "RESULT gzip_single_member clean_ok={} garbage_rejected={} one_zero_byte_rejected={} two_members_rejected={}",
        r_clean.is_ok(), is_trailing_err(&r_garbage), is_trailing_err(&r_zero), is_trailing_err(&r_two)
    );
    assert_eq!(r_clean.unwrap(), payload);
    assert!(is_trailing_err(&r_garbage));
    assert!(is_trailing_err(&r_zero));
    assert!(is_trailing_err(&r_two));
    // Same rule on the tail path, which decodes through the same helper.
    let mut tail = gz(&frame(&[vec![7u8; 10]]));
    tail.push(0);
    let r_tail = decode_u32le_headers_bounded(&tail, MAX_TAIL_COMPRESSED_BYTES, MAX_TAIL_RAW_BYTES, 1_000);
    println!("RESULT tail_trailing_byte_rejected={}", r_tail.is_err());
    assert!(matches!(r_tail, Err(LightError::Decompress(ref m)) if m.starts_with("trailing bytes")));
}

#[test]
fn tail_header_frame_bounds() {
    let dec = |b: &[u8]| decode_u32le_headers_bounded(b, MAX_TAIL_COMPRESSED_BYTES, MAX_TAIL_RAW_BYTES, 1_000);
    let h514 = vec![7u8; 514];
    let h1 = vec![9u8; 1];
    let a = dec(&frame(&[h514.clone()]));
    let b = dec(&frame(&[h1.clone()]));
    let c = dec(&frame(&[vec![]]));
    let d = dec(&frame(&[vec![7u8; 515]]));
    let mut short_payload = frame(&[vec![7u8; 10]]);
    short_payload.truncate(short_payload.len() - 1);
    let short_len: Vec<_> = (1..=3).map(|n| dec(&[10u8, 0, 0, 0][..n]).is_err()).collect();
    println!(
        "RESULT frame_514 ok={} frame_1 ok={} frame_0 err={} frame_515 err={} short_payload err={} short_len_1_3 err={:?}",
        a.is_ok(), b.is_ok(), c.is_err(), d.is_err(), dec(&short_payload).is_err(), short_len
    );
    assert_eq!(a.unwrap(), vec![h514]);
    assert_eq!(b.unwrap(), vec![h1]);
    assert!(c.is_err() && d.is_err() && dec(&short_payload).is_err());
    assert!(short_len.iter().all(|e| *e));
}

// ---------- Rollback ring (real mainnet headers from the crate's testdata) ----------

fn load() -> (LightCheckpoint, Vec<Vec<u8>>) {
    let ckpt: LightCheckpoint =
        serde_json::from_str(include_str!("../testdata/checkpoint_1827840.json")).unwrap();
    let hdrs = decode_u32le_headers(include_bytes!("../testdata/extension_1827841_1827976.u32le")).unwrap();
    (ckpt, hdrs)
}

#[test]
fn ring_window_boundaries() {
    let (ckpt, hdrs) = load();
    let anchor_h = ckpt.tip_height;
    let mut st = LightSyncState::from_checkpoint(ckpt).unwrap();
    let r = st.advance_or_reorg(&frame(&hdrs), None).unwrap();
    let tip = st.active.tip_height;
    let lo = st.recent_checkpoints.first().unwrap().tip_height;
    println!(
        "RESULT advance headers={} anchor={} tip={} ring_len={} ring_lowest={} reorg={}",
        hdrs.len(), anchor_h, tip, st.recent_checkpoints.len(), lo, r.reorg_adopted
    );
    assert_eq!(st.recent_checkpoints.len(), MAX_ROLLBACK_DEPTH + 1);
    assert_eq!(lo, tip - MAX_ROLLBACK_DEPTH as u32);

    // Index i in `hdrs` holds height anchor_h + 1 + i; a batch starting at index i has parent anchor_h + i.
    let start_for_parent = |parent: u32| (parent - anchor_h) as usize;

    // Depth exactly 128 (parent = tip - 128): inside the window; same chain, so not heavier.
    let mut s128 = st.clone();
    let r128 = s128.advance_or_reorg(&frame(&hdrs[start_for_parent(tip - 128)..]), None);
    println!("RESULT depth128 ok={} reorg={:?}", r128.is_ok(), r128.as_ref().ok().map(|x| x.reorg_adopted));
    let step = r128.expect("depth-128 parent must be retained");
    assert_eq!(step.headers_verified, 128);
    assert!(!step.reorg_adopted);
    assert_eq!(step.reorg_depth, 0);
    assert_eq!(s128.active.tip_id, st.active.tip_id);

    // Depth 129 (parent = tip - 129): outside the ring and not the anchor -> must be refused.
    let mut s129 = st.clone();
    let r129 = s129.advance_or_reorg(&frame(&hdrs[start_for_parent(tip - 129)..]), None);
    println!("RESULT depth129 err={} msg={:?}", r129.is_err(), r129.as_ref().err().map(|e| e.to_string()));
    assert!(matches!(
        r129,
        Err(LightError::Tail(ref msg))
            if msg.contains("does not connect to active tip")
                && msg.contains("128-block rollback window")
    ));
    assert_eq!(s129.active.tip_id, st.active.tip_id);

    // Parent = anchor (depth tip - anchor): the anchor path, not the ring.
    let mut sa = st.clone();
    let ra = sa.advance_or_reorg(&frame(&hdrs), None);
    println!("RESULT parent_is_anchor depth={} ok={} reorg={:?}", tip - anchor_h, ra.is_ok(),
        ra.as_ref().ok().map(|x| x.reorg_adopted));
    assert!(st.recent_checkpoints.iter().all(|c| c.tip_height != anchor_h));
    let step = ra.expect("anchor must remain usable after leaving the ring");
    assert_eq!(step.headers_verified, hdrs.len());
    assert!(!step.reorg_adopted);
    assert_eq!(sa.active.tip_id, st.active.tip_id);

    // Shorter same-chain replay from inside the window (ends at tip - 40, less work) -> no reorg.
    let mut sl = st.clone();
    let il = start_for_parent(tip - 50);
    let rl = sl.advance_or_reorg(&frame(&hdrs[il..il + 10]), None);
    println!("RESULT shorter_same_chain_replay ok={} reorg={:?}", rl.is_ok(), rl.as_ref().ok().map(|x| x.reorg_adopted));
    let step = rl.expect("shorter replay inside window must be accepted as non-adopting");
    assert_eq!(step.headers_verified, 10);
    assert!(!step.reorg_adopted);
    assert_eq!(step.reorg_depth, 0);
    assert_eq!(sl.active.tip_id, st.active.tip_id);
}

#[test]
fn ring_exact_heights_over_incremental_advances() {
    let (ckpt, hdrs) = load();
    let mut st = LightSyncState::from_checkpoint(ckpt).unwrap();
    let anchor_h = st.active.tip_height;
    let mut expected_tip = anchor_h;
    for chunk in hdrs.chunks(7) {
        let step = st.advance_or_reorg(&frame(chunk), None).unwrap();
        expected_tip += chunk.len() as u32;
        assert_eq!(st.active.tip_height, expected_tip);
        assert_eq!(step.headers_verified, chunk.len());
        assert!(!step.reorg_adopted);
        let oldest = anchor_h.max(expected_tip - 128);
        let heights: Vec<_> = st.recent_checkpoints.iter().map(|c| c.tip_height).collect();
        assert_eq!(heights, (oldest..=expected_tip).collect::<Vec<_>>());
    }
    assert_eq!(expected_tip, 1_827_976);
    println!("RESULT incremental ring_len={} tip={expected_tip}", st.recent_checkpoints.len());
}
