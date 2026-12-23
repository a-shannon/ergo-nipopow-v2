//! Runs the vectors of `docs/vectors/` on functions that the JavaScript API does not expose.
//! `packages/light-wasm/test/format-vectors.mjs` covers the rest.

use ergo_nipopow_v2_core::certificate::{select_best, AdmittedCandidate, V2Certificate};
use ergo_nipopow_v2_core::daa::{
    appendix_b_legacy_bound, decode_compact, required_difficulty, DaaAnchor,
};
use ergo_nipopow_v2_core::header::{blake2b256, Header, PowSolution};
use ergo_nipopow_v2_core::mmr::{hash_leaf, mainnet_profile32, sha256_bytes, MmrMultiproof};
use ergo_nipopow_v2_core::pow::verify_header_pow;
use ergo_nipopow_v2_core::profile::ProfileId;
use ergo_nipopow_v2_core::state_proof::ErgoTxMerkleProof;
use ergo_nipopow_v2_core::tail::{verify_exact_tail, CertifiedHeaderSummary, TailError};
use ergo_nipopow_v2_light::avl_verify::{AvlOp, SafeBatchAvlVerifier};
use ergo_nipopow_v2_light::{
    decode_u32le_headers, decode_u32le_headers_bounded, decompress_if_gzip_bounded,
    verify_block_ad_proofs_consensus,
};
use serde_json::Value;

const MIB: usize = 1024 * 1024;

fn read(name: &str) -> Vec<u8> {
    let path = format!("{}/../../docs/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}
fn load(name: &str) -> Value {
    serde_json::from_slice(&read(&format!("{name}.json"))).unwrap()
}
fn list(v: &Value) -> &[Value] {
    v.as_array().unwrap()
}
/// Large integers are decimal strings.
fn int(v: &Value) -> u128 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        _ => v.as_u64().unwrap().into(),
    }
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}
fn array<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}
fn anchors(v: &Value) -> Vec<DaaAnchor> {
    let anchor = |a: &Value| DaaAnchor {
        height: int(&a[0]) as u32,
        timestamp: int(&a[1]) as i64,
        difficulty: int(&a[2]),
    };
    list(v).iter().map(anchor).collect()
}

#[test]
fn gzip_files() {
    for case in list(&load("gzip")) {
        let input = bytes(&case["hex"]);
        assert_eq!(sha256_bytes(&input), array::<32>(&case["sha256"]));
        let caps = [int(&case["compressedCap"]) as usize, int(&case["rawCap"]) as usize];
        let result = decompress_if_gzip_bounded(&input, caps[0], caps[1]);
        if case["ok"] == true {
            assert_eq!(result.unwrap(), bytes(&case["decodedHex"]), "{}", case["case"]);
        } else {
            assert!(result.is_err(), "{}", case["case"]);
        }
    }
}

#[test]
fn integers_and_frames() {
    let encoding = load("encoding");
    // Integers are read in place of the timestamp of a real header, at offset 130 on 6 bytes.
    let header = bytes(&load("headers")["tail"]["1819645"]["raw"]);
    let with_time = |vlq: Vec<u8>| [&header[..130], &vlq, &header[136..]].concat();
    for case in list(&encoding["positiveVLQ"]) {
        let raw = with_time(bytes(&case["vlq"]));
        let (decoded, _) = Header::decode_native(&raw, None).unwrap();
        assert_eq!(decoded.timestamp as u64, int(&case["unsigned"]) as u64);
        let signed = case["asSigned"].to_string().replace('"', "");
        assert_eq!(decoded.timestamp, signed.parse::<i64>().unwrap());
        assert_eq!(decoded.encode().unwrap(), raw);
    }
    for vlq in list(&encoding["invalidVLQ"]) {
        assert!(Header::decode_native(&with_time(bytes(vlq)), None).is_err(), "{vlq}");
    }
    for case in list(&encoding["frameTests"]) {
        let zeros = vec![0; int(&case["zeroPayloadBytes"]) as usize];
        let input = [bytes(&case["prefixHex"]), zeros].concat();
        let result = decode_u32le_headers_bounded(&input, MIB, MIB, 10);
        assert_eq!(case["framingOnly"], result.is_ok(), "{case}");
    }
}

#[test]
fn difficulties_and_bounds() {
    let encoding = load("encoding");
    let compact = |v: &Value| decode_compact(u32::from_be_bytes(array(v)));
    for case in list(&encoding["difficulty"]["roundTrips"]) {
        assert_eq!(compact(&case["encoded"]).unwrap(), int(&case["decoded"]));
    }
    let preserved = &encoding["difficulty"];
    assert_eq!(compact(&preserved["preservedField"]).unwrap(), int(&preserved["preservedDifficulty"]));
    for case in list(&encoding["difficulty"]["reject"]) {
        assert!(compact(case).is_err(), "{case}");
    }
    let params = ProfileId::V2Production128.params();
    for case in list(&encoding["legacy"]) {
        let bound = appendix_b_legacy_bound(
            int(&case["j"]) as u32,
            params.k0,
            int(&case["difficulty"]),
            int(&case["timestamp"]) as i64,
            &anchors(&case["anchors"]),
        );
        assert_eq!(bound.unwrap(), int(&case["Bj"]));
        assert_eq!(params.grid_ceil(int(&case["Bj"])), Some(int(&case["gridCeil"])));
    }
    assert!(params.modern_cap(int(&encoding["largestAdmissibleQInput"])).is_some());
    assert!(params.modern_cap(int(&encoding["firstGridOverflow"])).is_none());
    for case in list(&load("maturity")["gridExamples"]) {
        assert_eq!(params.modern_cap(int(&case["d"])), Some(int(&case["Q"])));
    }
    let daa = load("daa");
    for case in list(&daa["synthetic"]).iter().chain(list(&daa["release"])) {
        let anchors = anchors(&case["anchors"]);
        let next = required_difficulty(int(&case["nextHeight"]) as u32, anchors[8].difficulty, &anchors);
        assert_eq!(next.unwrap(), int(&case["result"]), "{case}");
    }
}

#[test]
fn headers_and_proof_of_work() {
    let vectors = load("headers");
    for group in ["sampledByVersion", "tail"] {
        for (name, case) in vectors[group].as_object().unwrap() {
            let raw = bytes(&case["raw"]);
            let pow = &case["pow"];
            let id = blake2b256(&raw);
            assert_eq!(id, array::<32>(&pow["headerId"]));
            let (header, _) = Header::decode_native(&raw, Some(&id)).unwrap();
            assert_eq!(header.encode().unwrap(), raw);
            header.check_era_binding().unwrap();
            let field = |name: &str| &case["fields"][name][2];
            for (name, [at, size]) in case["fields"].as_object().unwrap().iter().map(|(name, f)| {
                (name, [int(&f[0]) as usize, int(&f[1]) as usize])
            }) {
                if let Value::String(text) = field(name) {
                    assert_eq!(&hex::encode(&raw[at..at + size]), text, "{name}");
                }
            }
            assert_eq!(header.parent_id, array::<32>(field("parentId")));
            assert_eq!(header.ad_proofs_root, array::<32>(field("adProofsRoot")));
            assert_eq!(header.transactions_root, array::<32>(field("transactionsRoot")));
            assert_eq!(header.state_root, array::<33>(field("stateRoot")));
            assert_eq!(header.timestamp as u128, int(field("timestamp")));
            assert_eq!(header.height as u128, int(field("height")));
            assert_eq!(decode_compact(header.n_bits).unwrap(), int(&case["decodedDifficulty"]));
            let message_end = int(&case["fields"]["pk"][0]) as usize;
            assert_eq!(blake2b256(&raw[..message_end]), array::<32>(&pow["message"]));

            verify_header_pow(&header).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let mut other = header.clone();
            match &mut other.pow {
                PowSolution::V1 { nonce, .. } | PowSolution::V2 { nonce, .. } => nonce[7] ^= 1,
            }
            assert!(verify_header_pow(&other).is_err(), "{name}");
        }
    }
    // Extra bytes are allowed from version 5.
    let case = &load("boundaries")["extensionField"];
    let raw = bytes(&vectors["tail"][case["inputHeight"].to_string()]["raw"]);
    let at = int(&case["lengthOffset"]) as usize;
    for version in [4u8, 5] {
        let mut altered = [&raw[..at], &[1], &bytes(&case["extraHex"]), &raw[at + 1..]].concat();
        altered[0] = version;
        let accepted = Header::decode_native(&altered, None).is_ok();
        assert_eq!(case[format!("version{version}")], accepted);
    }
}

#[test]
fn header_tree() {
    let case = load("mmr-small");
    let profile = mainnet_profile32();
    let step = int(&case["workStep"]);
    let leaves: Vec<[u8; 32]> = (0u32..)
        .zip(list(&case["headerHex"]))
        .map(|(i, raw)| {
            let work = u128::from(i) * step;
            hash_leaf(&profile, i + 2, work, work + step, &bytes(raw))
        })
        .collect();
    let opened: Vec<_> = list(&case["openedLeafIndices"])
        .iter()
        .map(|i| (int(i) as u64, leaves[int(i) as usize]))
        .collect();
    let mut proof = MmrMultiproof {
        siblings: list(&case["siblings"]).iter().map(array).collect(),
        untouched_peaks: list(&case["untouchedPeaks"]).iter().map(array).collect(),
    };
    let root = array(&case["root"]);
    let verify = |proof: &MmrMultiproof| proof.verify(&profile, leaves.len() as u64, &opened, &root);
    verify(&proof).unwrap();
    proof.siblings.swap(0, 1);
    assert!(verify(&proof).is_err());
    proof.siblings.swap(0, 1);
    proof.untouched_peaks.push([0; 32]);
    assert!(verify(&proof).is_err());
}

#[test]
fn ranking() {
    let vectors = load("ranking");
    let query_height = int(&vectors["queryHeight"]) as u32;
    let candidates = list(&vectors["candidates"]);
    let ids: Vec<[u8; 32]> = candidates.iter().map(|c| array(&c["id"])).collect();
    for selection in list(&vectors["selections"]) {
        let order: Vec<usize> = list(&selection["order"])
            .iter()
            .map(|label| candidates.iter().position(|c| &c["label"] == label).unwrap())
            .collect();
        let admitted: Vec<_> = order
            .iter()
            .map(|&i| AdmittedCandidate {
                profile: ProfileId::V2Production128,
                query_height: int(&candidates[i]["query"]) as u32,
                certified_work: int(&candidates[i]["work"]),
                header_id: ids[i],
                canonical_bytes: &ids[i],
            })
            .collect();
        let best = select_best(ProfileId::V2Production128, query_height, &admitted);
        let selected = best.map(|b| admitted.iter().position(|a| std::ptr::eq(a, b)).unwrap());
        let label = selected.map_or(&Value::Null, |i| &candidates[order[i]]["label"]);
        assert_eq!(label, &selection["selected"]);
    }
}

#[test]
fn small_state_changes() {
    let vectors = load("avl-small");
    for (name, case) in vectors.as_object().unwrap() {
        let operations = &case["operations"];
        let ids = |v: &Value| list(v).iter().map(array).collect::<Vec<[u8; 32]>>();
        let created: Vec<([u8; 32], Vec<u8>)> = list(&operations["insertions"])
            .iter()
            .map(|b| (array(&b["key"]), bytes(&b["value"])))
            .collect();
        let summary = |height: u32, state: &Value| CertifiedHeaderSummary {
            height,
            id: [0; 32],
            parent_id: [0; 32],
            state_root: array(state),
            transactions_root: array(&case["transactionsRoot"]),
            ad_proofs_root: array(&case["adProofsRoot"]),
            timestamp: 0,
            n_bits: 0,
        };
        let lookups = ids(&operations["lookups"]);
        let result = verify_block_ad_proofs_consensus(
            &summary(1, &case["previousState"]),
            &summary(2, &case["resultingState"]),
            &bytes(&case["proofBytes"]),
            &lookups,
            &ids(&operations["removals"]),
            &created,
        );
        // A read of a box created and spent in the same block needs the whole transaction section.
        let transient_read = list(&operations["cancelled"])
            .iter()
            .any(|id| list(&operations["lookups"]).contains(id));
        match result {
            Ok(verified) => {
                assert!(!transient_read, "{name}");
                let new = lookups.iter().filter(|id| created.iter().any(|(key, _)| key == *id));
                assert_eq!(verified.intra_block_lookup_count, new.count());
            }
            Err(error) => {
                assert!(transient_read, "{name}: {error:?}");
                assert!(format!("{error:?}").contains("not in authenticated created_boxes"), "{error:?}");
            }
        }

        let path = ErgoTxMerkleProof {
            leaf_data: array(&case["expected_tx_id"]),
            levels: list(&case["proofFor"]["levels"])
                .iter()
                .map(|level| (array(&level[0]), int(&level[1]) as u8))
                .collect(),
        };
        assert_eq!(case["proofFor"]["leafData"], case["expected_tx_id"]);
        assert_eq!(path.compute_root().unwrap(), array::<32>(&case["transactionsRoot"]));
        let first = &case["transactions"][0]["id"];
        assert_eq!(blake2b256(&bytes(&case["firstSigningMessage"])), array::<32>(first));
    }
}

#[test]
fn mainnet_block() {
    let blocks = load("blocks");
    assert_eq!(blake2b256(&bytes(&blocks["firstRaw"])), array::<32>(&blocks["firstJson"]["id"]));
    let two_readings = load("box-fields");
    assert_eq!(blake2b256(&bytes(&two_readings["bytes"])), array::<32>(&two_readings["boxId"]));
    for example in list(&blocks["examples"]) {
        let (path, side) = (&example["proofFor"]["levels"], |level: &Value| level[1] == 0);
        let mut hash = blake2b256(&[&[0], &bytes(&example["expected_tx_id"])[..]].concat());
        let mut hashes = vec![hash];
        for level in list(path) {
            let sibling = bytes(&level[0]);
            let (left, right) = if side(level) { (&hash[..], &sibling[..]) } else { (&sibling[..], &hash[..]) };
            hash = blake2b256(&[&[1], left, right].concat());
            hashes.push(hash);
        }
        let expected: Vec<[u8; 32]> = list(&example["merkleAccumulators"]).iter().map(array).collect();
        assert_eq!(hashes, expected);
        assert_eq!(hash, array::<32>(&example["transactionsRoot"]));
    }

    // The bytes of one transaction.
    let example = &blocks["examples"][0];
    let tx = &example["transactionBytes"];
    let counted = |v: &Value| [vec![list(v).len() as u8], list(v).iter().flat_map(bytes).collect()].concat();
    let mut message = vec![list(&tx["inputs"]).len() as u8];
    for (input, extension) in list(&tx["inputs"]).iter().zip(list(&tx["contextExtensions"])) {
        message.extend([bytes(input), vec![0], bytes(extension)].concat());
    }
    for part in ["reads", "tokenTable", "indexedCandidates"] {
        message.extend(counted(&tx[part]));
    }
    assert_eq!(message, bytes(&tx["signingMessage"]));
    assert_eq!(blake2b256(&message), array::<32>(&tx["id"]));
    let witness_id = bytes(&tx["witnessId"]);
    assert_eq!(blake2b256(&bytes(&tx["proofBytes"]))[1..], witness_id);
    // The block has one transaction, so its witness ID is the neighbour of its ID.
    let neighbour = blake2b256(&[&[0], &witness_id[..]].concat());
    assert_eq!(neighbour, array::<32>(&example["proofFor"]["levels"][0][0]));
    for (output, id) in list(&tx["standalone"]).iter().zip(list(&tx["boxIds"])) {
        assert_eq!(blake2b256(&bytes(output)), array::<32>(id));
    }

    // Its state change, one operation at a time.
    let file = read(example["block"]["file"].as_str().unwrap());
    let block: Value = serde_json::from_slice(&decompress_if_gzip_bounded(&file, MIB, MIB).unwrap()).unwrap();
    let proof = bytes(&block["adProofs"]["proofBytes"]);
    assert_eq!(blake2b256(&proof), array::<32>(&example["adProofsRoot"]));
    let operations = list(&example["operations"]);
    let mut tree = SafeBatchAvlVerifier::new(
        &array(&example["previousState"]), &proof, operations.len(), 1,
    ).unwrap();
    for operation in operations {
        let key = array(&operation["key"]);
        let value = operation.get("value").map(bytes);
        let action = match &value {
            Some(value) => AvlOp::Insert(&key, value),
            None => AvlOp::Remove(&key),
        };
        tree.perform_one_operation(&action).unwrap();
        assert_eq!(tree.digest().unwrap(), array::<33>(&operation["resultingState"]));
    }
    assert_eq!(tree.digest().unwrap(), array::<33>(&example["resultingState"]));
}

#[test]
#[ignore = "needs the v0.4.0 release assets: NPV2_CERT_BIN and NPV2_TAIL_U32LE"]
fn cold_heights() {
    let file = |name| std::fs::read(std::env::var(name).expect(name)).unwrap();
    let cert: V2Certificate = bincode::deserialize(&file("NPV2_CERT_BIN")).unwrap();
    let tail = decode_u32le_headers(&file("NPV2_TAIL_U32LE")).unwrap();
    for case in list(&load("maturity")["cold"]) {
        let height = int(&case["height"]) as u32;
        match verify_exact_tail(&cert.statement, &tail, height) {
            Ok(_) => assert_eq!(case["passes"], true, "{height}"),
            Err(TailError::MaturityGuardNotSatisfied { required_work, .. }) => {
                assert_eq!(case["passes"], false, "{height}");
                assert_eq!(required_work, int(&case["required"]), "{height}");
            }
            Err(e) => panic!("{height}: {e:?}"),
        }
    }
}
