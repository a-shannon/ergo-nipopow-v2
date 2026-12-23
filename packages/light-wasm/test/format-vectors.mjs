// Checks docs/vectors/ against the formulas of docs/NIPOPOW-V2-FORMAT.md, then against the client.
// node format-vectors.mjs <wasm file> <directory with the four files of docs/vectors/artifacts.json>
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import {
  NiPoPoWV2Wasm,
  encodeErgoBoxJson,
  encodeErgoHeaderJson,
  encodeVlqUint,
  extractBlockStateChanges,
  parseJsonLosslessInts,
} from "../index.js";

const [wasmFile, releaseDir] = process.argv.slice(2);
const read = name => readFileSync(new URL("../../../docs/vectors/" + name, import.meta.url));
const load = name => JSON.parse(read(name + ".json"));
const hex = bytes => Buffer.from(bytes).toString("hex");
const BE = (value, size) => Buffer.from(BigInt(value).toString(16).padStart(2 * size, "0"), "hex");
const sha256 = (...parts) => {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest();
};
// Vectors hold large integers as decimal strings.
const plain = value =>
  Array.isArray(value)
    ? value.map(plain)
    : value && typeof value === "object"
      ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key, plain(item)]))
      : typeof value === "string" || typeof value === "boolean" ? value : String(value);
const same = (actual, expected, label) => assert.deepEqual(plain(actual), plain(expected), label);
const max = (a, b) => (a > b ? a : b);

const files = {};
const release = "https://github.com/a-shannon/ergo-nipopow-v2/releases/download/v0.4.0/";
for (const [key, { file, url, bytes, sha256: hash, ...raw }] of Object.entries(load("artifacts"))) {
  const packed = readFileSync(`${releaseDir}/${file}`);
  same([release + file, packed.length, hex(sha256(packed))], [url, bytes, hash], key);
  if (key === "ziskL1Archive") {
    same(raw, {}, key);
  } else {
    files[key] = gunzipSync(packed);
    same({ rawBytes: files[key].length, rawSha256: hex(sha256(files[key])) }, raw, key);
  }
}
same(Object.keys(files), ["ziskStirCertGz", "dualCertGz", "tailGz"]);

// Part 1: the formulas of the format, written from its text.

// Section 2.
function parseCertificate(bytes) {
  let at = 0;
  const take = size => {
    assert.ok(at + size <= bytes.length, "truncated file");
    at += size;
    return bytes.subarray(at - size, at);
  };
  const uint = size => take(size).reduceRight((sum, byte) => sum * 256n + BigInt(byte), 0n);
  const [u32, u64, u128] = [4, 8, 16].map(size => () => (size < 16 ? Number(uint(size)) : uint(size)));
  const i64 = () => Number(BigInt.asIntN(64, uint(8)));
  const id = () => hex(take(32));
  const items = (count, item) => Array.from({ length: count }, item);
  const fields = {};
  const field = (name, item) => {
    const offset = at;
    const value = item();
    fields[name] = { offset, bytes: at - offset, value };
    return value;
  };

  const magic = hex(take(8));
  const backend = u32();
  const statementAt = at;
  field("profile", u32);
  field("tip_height", u32);
  field("tip_id", id);
  field("tip_timestamp", i64);
  field("total_work", u128);
  field("mmr_root", id);
  field("bootstrap_height", u32);
  field("bootstrap_id", id);
  field("bootstrap_timestamp", i64);
  field("bootstrap_difficulty", u128);
  const anchors = field("anchor_count", u64);
  field("bootstrap_eip37_anchors", () => items(anchors, () => [u32(), i64(), u128()]));
  const bands = field("band_count", u64);
  field("bootstrap_modern_bands", () => items(bands, () => [u32(), u128()]));
  for (const name of ["following_work_f", "w_b", "a_b", "t1", "t2", "u_global", "sampled_required_work"]) {
    field(name, u128);
  }
  field("sampled_eligible", () => [false, true][take(1)[0]]);
  const x = bytes.subarray(statementAt, at);
  const proofLengthAt = at;
  const proof = take(u64());
  const leavesCountAt = at;
  const leaves = items(u64(), () => {
    const offset = at;
    return { offset, height: u32(), work_lo: u128(), work_hi: u128(), raw: take(u64()) };
  });
  const siblingsCountAt = at;
  const siblings = items(u64(), () => take(32));
  const untouchedCountAt = at;
  const untouched = items(u64(), () => take(32));
  assert.equal(at, bytes.length, "trailing bytes");
  return {
    magic, backend, fields, x, proof, leaves, siblings, untouched,
    offsets: { statementAt, proofLengthAt, proofAt: proofLengthAt + 8, leavesCountAt, siblingsCountAt, untouchedCountAt },
  };
}

// Section 3.1.
function describeZisk(zisk) {
  const words = (at, count) => Array.from({ length: count }, (_, i) => zisk.readBigUInt64LE(at + 8 * i));
  const seeded = zisk.subarray(-8).toString("latin1") === "ZISKSEED";
  const Z = zisk.length - (seeded ? 40 : 0);
  const body = zisk.subarray(560, Z - 40);
  return {
    bytes: zisk.length, sha256: hex(sha256(zisk)), flatBytes: Z,
    form: words(0, 1)[0], publics: words(8, 1)[0], program: words(16, 4), digestWords: words(48, 8),
    bodyOffset: 560, bodyBytes: body.length, bodyFirstWord: hex(body.subarray(0, 8)), bodySha256: hex(sha256(body)),
    setupOffset: Z - 40, setup: words(Z - 40, 4), tagOffset: Z - 8, tag: words(Z - 8, 1)[0],
    seedTrailer: hex(zisk.subarray(Z)),
  };
}

// Section 4.1.
const auditTag = Buffer.from("Ergo-NiPoPoW-V2/audit/v2/1\0", "latin1");
function draw(T, scale, valueOf) {
  const cutoff = 2n ** 512n - (2n ** 512n % scale);
  for (const attempt of [1, 2]) {
    const value = valueOf(attempt);
    if (value < cutoff) return { attempt, value, coordinate: T - scale + (value % scale) };
  }
  throw new Error("both attempts failed");
}
function drawAll(x, proof, F, T) {
  const prefix = createHash("sha512");
  for (const part of [auditTag, BE(x.length, 8), x, BE(proof.length, 8), proof]) prefix.update(part);
  const draws = [];
  for (let scale = F; ; scale = 2n * scale < T ? 2n * scale : T) {
    for (let j = 0; j < 982; j++) {
      const suffix = attempt => Buffer.concat([BE(scale, 28), BE(j, 4), BE(attempt, 4)]);
      const result = draw(T, scale, attempt => BigInt("0x" + prefix.copy().update(suffix(attempt)).digest("hex")));
      draws.push({ scale, j, ...result });
    }
    if (scale === T) return { auditSeed: prefix.digest("hex"), draws };
  }
}

// Section 4.2.
const genesisId = Buffer.from("b0244dfc267baca974a4caee06120321562784303a8a688976ae56170e4d175b", "hex");
const treeProfile = sha256("ergo-nipopow-v2/mmr-profile/v1\0", genesisId);
const leafHash = (height, lo, hi, raw) =>
  sha256("L", treeProfile, BE(height, 4), BE(lo, 28), BE(hi, 28), BE(raw.length, 2), raw);
function headerTree(n, opened, siblings, untouched) {
  const peaks = [];
  let firstMerge;
  let [first, nextSibling, nextPeak] = [0, 0, 0];
  for (let level = 31; level >= 0; level--) {
    const size = 2 ** level;
    if (Math.floor((n - 1) / size) % 2 === 0) continue;
    let known = new Map(opened.filter(([index]) => index >= first && index < first + size));
    const peak = { level, firstLeaf: first, opened: known.size, siblingStart: nextSibling };
    if (known.size === 0) {
      peak.untouchedIndex = nextPeak;
      known.set(0, untouched[nextPeak++]);
    } else {
      for (let below = 0; below < level; below++) {
        const parents = new Map();
        for (const [index, digest] of known) {
          const parent = Math.floor(index / 2);
          if (parents.has(parent)) continue;
          const sibling = known.get(index ^ 1) ?? siblings[nextSibling++];
          const [left, right] = index % 2 === 0 ? [digest, sibling] : [sibling, digest];
          const result = sha256("N", BE(below + 1, 1), BE(parent, 8), left, right);
          firstMerge ??= { level: below + 1, index: parent, left: hex(left), right: hex(right), result: hex(result) };
          parents.set(parent, result);
        }
        known = parents;
      }
    }
    peaks.push({ ...peak, siblingEnd: nextSibling, hash: [...known.values()][0] });
    first += size;
  }
  assert.deepEqual([nextSibling, nextPeak], [siblings.length, untouched.length], "unused hashes");
  const root = sha256("R", treeProfile, BE(n, 4), BE(peaks.length, 1), ...peaks.map(peak => peak.hash));
  return {
    profile: hex(treeProfile), firstMerge,
    peaks: peaks.map(peak => ({ ...peak, hash: hex(peak.hash) })), root: hex(root),
  };
}

// Section 5.1. Each field is [offset, size, value].
function parseHeader(raw) {
  const fields = {};
  let at = 0;
  const bytes = (name, size) => {
    const value = raw.subarray(at, at + size);
    fields[name] = [at, size, hex(value)];
    at += size;
    return value;
  };
  const vlq = name => {
    const start = at;
    let value = 0n;
    do value += BigInt(raw[at] & 0x7f) << BigInt(7 * (at - start));
    while (raw[at++] & 0x80);
    fields[name] = [start, at - start, value];
  };
  const version = bytes("version", 1)[0];
  for (const name of ["parentId", "adProofsRoot", "transactionsRoot"]) bytes(name, 32);
  bytes("stateRoot", 33);
  vlq("timestamp");
  bytes("extensionHash", 32);
  bytes("nBits", 4);
  vlq("height");
  bytes("votes", 3);
  if (version > 1) bytes("unparsedBytes", bytes("unparsedLength", 1)[0]);
  bytes("pk", 33);
  if (version === 1) bytes("w", 33);
  bytes("nonce", 8);
  if (version === 1) bytes("distance", bytes("distanceLength", 1)[0]);
  assert.equal(at, raw.length, "header length");
  return fields;
}
const difficultyOf = header => decodeDifficulty(parseInt(header.nBits[2], 16));

// Section 5.3.
function decodeDifficulty(nBits) {
  assert.equal(nBits & 0x00800000, 0, "sign bit");
  const [e, m] = [nBits >>> 24, BigInt(nBits & 0x007fffff)];
  const D = e >= 3 ? m << BigInt(8 * (e - 3)) : m >> BigInt(8 * (3 - e));
  assert.ok(D >= 1n && D <= 2n ** 64n, "difficulty out of range");
  return D;
}
function encodeDifficulty(value) {
  let digits = value.toString(16);
  if (digits.length % 2) digits = "0" + digits;
  if (parseInt(digits.slice(0, 2), 16) >= 0x80) digits = "00" + digits;
  return BE(digits.length / 2, 1).toString("hex") + digits.slice(0, 6).padEnd(6, "0");
}
const C = value => decodeDifficulty(parseInt(encodeDifficulty(value), 16));
function nextDifficulty(anchors) {
  const points = anchors.map(anchor => anchor.map(BigInt));
  const x = points.slice(1).map(point => point[0]);
  const y = points.slice(1).map((point, i) => (point[2] * 128n * 120000n) / (point[1] - points[i][1]));
  const sum = term => x.reduce((total, _, i) => total + term(x[i], y[i]), 0n);
  const [sumX, sumY, p, D] = [sum(a => a), sum((a, b) => b), 10n ** 9n, points[8][2]];
  const scaledSlope = ((8n * sum((a, b) => a * b) - sumX * sumY) * p) / (8n * sum(a => a * a) - sumX * sumX);
  const intercept = (sumY * p - scaledSlope * sumX) / 8n / p;
  const prediction = intercept + (scaledSlope * (x[7] + 128n)) / p;
  const normalizedPrediction = C(prediction > 0n ? prediction : 0x011765000000n);
  const [lower, upper] = [D / 2n, D + D / 2n];
  const clamp = value => (value < lower ? lower : value > upper ? upper : value);
  const cappedPrediction = clamp(normalizedPrediction);
  const average = (cappedPrediction + y[7]) / 2n;
  const result = C(clamp(average));
  return {
    y, scaledSlope, intercept, prediction, normalizedPrediction, lower, upper, cappedPrediction, average,
    clamped: clamp(average), result, nBits: encodeDifficulty(clamp(average)),
  };
}

// Section 6.
const grid = Array.from({ length: 513 }, (_, k) => {
  let [low, high] = [1n, 2n ** 64n];
  while (low < high) {
    const middle = (low + high) / 2n;
    if (middle ** 8n >= 2n ** BigInt(k)) high = middle;
    else low = middle + 1n;
  }
  return low;
});
const gridIndex = d => grid.findIndex(value => value >= d + d / 2n);
const Q = d => grid[gridIndex(d)];

const parsed = Object.fromEntries(["ziskStirCertGz", "dualCertGz"].map(key => [key, parseCertificate(files[key])]));
const statementVector = load("statement");
for (const [key, cert] of Object.entries(parsed)) {
  const vector = load("certificate")[key];
  same({ magic: cert.magic, backend: cert.backend, ...cert.offsets }, {
    magic: vector.magic, backend: vector.backend,
    ...Object.fromEntries(Object.keys(cert.offsets).map(name => [name, vector[name]])),
  }, key);
  same([files[key].length, hex(sha256(files[key]))], [vector.bytes, vector.sha256], key);
  same([cert.x.length, hex(sha256(cert.x))], [vector.statementBytes, vector.statementSha256], key);
  same([cert.proof.length, hex(sha256(cert.proof))], [vector.proofBytes, vector.proofSha256], key);
  same([cert.leaves.length, cert.siblings.length, cert.untouched.length], [vector.records, vector.siblings, vector.untouched]);
  for (const [name, record] of [["first", 0], ["last", cert.leaves.length - 1]]) {
    const { offset, height, work_lo, work_hi, raw } = cert.leaves[record];
    same({
      record, offset, height, work_lo, work_hi, raw_header_bytes: raw.length, raw_header_sha256: hex(sha256(raw)),
      leafHash: hex(leafHash(height, work_lo, work_hi, raw)),
    }, vector[name], key);
  }

  // The statement and the ZisK proof.
  assert.equal(hex(cert.x), statementVector.hex);
  for (const [name, { offset, bytes, value }] of Object.entries(statementVector.fields)) {
    same(cert.fields[name], { offset, bytes, value }, name);
  }
  let zisk = cert.proof;
  if (cert.backend === 2) {
    const openvmLengthAt = 4 + zisk.readUInt32BE(0);
    const openvm = zisk.subarray(openvmLengthAt + 4);
    assert.equal(openvm.length, zisk.readUInt32BE(openvmLengthAt));
    const { zisk: described, ...envelope } = vector.envelope;
    same({
      ziskLengthAt: 0, ziskAt: 4, openvmLengthAt, openvmAt: openvmLengthAt + 4, openvmBytes: openvm.length,
      openvmSha256: hex(sha256(openvm)),
    }, envelope);
    zisk = zisk.subarray(4, openvmLengthAt);
  }
  const described = describeZisk(zisk);
  same(described, vector.envelope.zisk, key);
  const digest = Buffer.alloc(32);
  described.digestWords.forEach((word, i) => digest.writeUInt32LE(Number(word), 4 * i));
  assert.deepEqual(digest, sha256(cert.x));

  // The work audit.
  const name = key === "dualCertGz" ? "dual" : "zisk-stir";
  const audit = load(name + "-audit");
  const [F, T] = ["following_work_f", "total_work"].map(field => cert.fields[field].value);
  const { auditSeed, draws } = drawAll(cert.x, cert.proof, F, T);
  const covered = cert.leaves.map(() => 0);
  let record = 0;
  const sorted = [...draws].sort((a, b) => (a.coordinate < b.coordinate ? -1 : 1));
  for (const item of sorted) {
    if (item.coordinate >= cert.leaves[record].work_hi) record++;
    const { work_lo, work_hi } = cert.leaves[record];
    assert.ok(work_lo <= item.coordinate && item.coordinate < work_hi, "position without a record");
    item.record = record;
    covered[record]++;
  }
  assert.equal(record, cert.leaves.length - 1);
  const multiplicity = {};
  for (const count of covered) multiplicity[count] = (multiplicity[count] ?? 0) + 1;
  const describeDraw = ({ j, attempt, value, coordinate, record: index }) => {
    const { height, work_lo, work_hi } = cert.leaves[index];
    return { j, attempt, digest: hex(BE(value, 64)), coordinate, record: index, height, work_lo, work_hi };
  };
  same({
    tag: hex(auditTag), prefixBytes: auditTag.length + 16 + cert.x.length + cert.proof.length,
    xLengthBE: hex(BE(cert.x.length, 8)), piLengthBE: hex(BE(cert.proof.length, 8)), auditSeed,
    drawCount: draws.length, uniqueRecords: cert.leaves.length, multiplicity,
    sortedCoordinateSha256: hex(sha256(...sorted.map(item => BE(item.coordinate, 16)))),
    emittedMapSha256: hex(sha256(...draws.flatMap(item => [BE(item.coordinate, 16), BE(item.record, 4)]))),
    scales: Array.from({ length: draws.length / 982 }, (_, i) => ({
      scale: draws[982 * i].scale, cutoffRemainder: 2n ** 512n % draws[982 * i].scale,
      first: describeDraw(draws[982 * i]), last: describeDraw(draws[982 * i + 981]),
    })),
  }, audit, name);

  // The header tree.
  const opened = cert.leaves.map(leaf => [leaf.height - 2, leafHash(leaf.height, leaf.work_lo, leaf.work_hi, leaf.raw)]);
  const tree = headerTree(cert.fields.tip_height.value, opened, cert.siblings, cert.untouched);
  same(tree, load(name + "-mmr"), name);
  assert.equal(tree.root, cert.fields.mmr_root.value);
}

for (const edge of load("sampler-edges")) {
  const run = () => draw(BigInt(edge.T), BigInt(edge.scale), attempt => BigInt(edge.attemptValues[attempt - 1]));
  same(2n ** 512n - (2n ** 512n % BigInt(edge.scale)), edge.cutoff);
  if (!edge.ok) assert.throws(run, /both attempts/);
  else same([run().attempt, run().coordinate], [edge.acceptedAttempt, edge.coordinate]);
}
{
  const small = load("mmr-small");
  const leaves = small.headerHex.map((raw, i) =>
    leafHash(i + 2, i * small.workStep, (i + 1) * small.workStep, Buffer.from(raw, "hex")));
  assert.deepEqual(leaves.map(hex), small.leafDigests);
  const tree = headerTree(small.n, small.openedLeafIndices.map(i => [i, leaves[i]]),
    small.siblings.map(item => Buffer.from(item, "hex")), small.untouchedPeaks.map(item => Buffer.from(item, "hex")));
  const { profile, firstMerge, peaks, root } = small;
  same(tree, { profile, firstMerge, peaks, root });
}

const encoding = load("encoding");
for (const { input, encoded, decoded } of encoding.difficulty.roundTrips) {
  same([encodeDifficulty(BigInt(input)), C(BigInt(input))], [encoded, decoded]);
}
{
  const { preservedField, preservedDifficulty } = encoding.difficulty;
  same(decodeDifficulty(parseInt(preservedField, 16)), preservedDifficulty);
  assert.notEqual(encodeDifficulty(BigInt(preservedDifficulty)), preservedField);
}
for (const nBits of encoding.difficulty.reject) assert.throws(() => decodeDifficulty(parseInt(nBits, 16)), nBits);
assert.ok(Q(BigInt(encoding.largestAdmissibleQInput)) && !Q(BigInt(encoding.firstGridOverflow)));
same(BigInt(encoding.largestAdmissibleQInput) + 1n, encoding.firstGridOverflow);
for (const { height, N } of encoding.nEvolution) {
  let size = 2 ** 26;
  for (let h = 614400; h <= Math.min(height, 4198400); h += 51200) size = Math.floor(size / 100) * 105;
  assert.equal(size, N, "table size at " + height);
}
assert.equal(hex(sha256(...Array.from({ length: 1024 }, (_, i) => BE(i, 8)))), encoding.Msha256);
const headers = load("headers");
for (const group of [headers.sampledByVersion, headers.tail]) {
  for (const [name, { raw, fields, decodedDifficulty }] of Object.entries(group)) {
    const header = parseHeader(Buffer.from(raw, "hex"));
    same([header, difficultyOf(header)], [fields, decodedDifficulty], "header " + name);
  }
}
const daa = load("daa");
for (const example of [...daa.synthetic, ...daa.release]) {
  const { case: label, anchors, nextHeight, ...expected } = example;
  same(nextDifficulty(anchors), expected, label ?? nextHeight);
}

// Sections 7, 8.1 and 10.2 on the published snapshot.
const maturity = load("maturity");
const boundaries = load("boundaries");
const fields = Object.fromEntries(Object.entries(parsed.ziskStirCertGz.fields).map(([name, field]) => [name, field.value]));
const [b, n, T] = [fields.bootstrap_height, fields.tip_height, fields.total_work];
const splitFrames = bytes => {
  const frames = [];
  for (let at = 0; at < bytes.length; at += frames.at(-1).length) {
    frames.push(bytes.subarray(at, at + 4 + bytes.readUInt32LE(at)));
  }
  return frames;
};
const tailFrames = splitFrames(files.tailGz);
const tailHeaders = tailFrames.map(frame => parseHeader(frame.subarray(4)));
for (const [height, { raw, frameAt, frameBytes, frameLengthLE }] of Object.entries(headers.tail)) {
  const [before, frame] = [tailFrames.slice(0, height - b - 1), tailFrames[height - b - 1]];
  same([before.reduce((sum, item) => sum + item.length, 0), frame.length - 4, hex(frame)],
    [frameAt, frameBytes, frameLengthLE + raw], "frame " + height);
}
same(Array.from({ length: 9 }, (_, i) => n - (n % 128) - 128 * (8 - i)).map(height => {
  const header = tailHeaders[height - b - 1];
  return [height, header.timestamp[2], difficultyOf(header)];
}), headers.tipAnchors, "anchors at the tip");
const difficulty = new Map();
for (let h = b + 1 - 960; h <= b; h++) {
  difficulty.set(h, fields.bootstrap_modern_bands.findLast(([start]) => start <= h)[1]);
}
tailHeaders.forEach((header, i) => difficulty.set(b + 1 + i, difficultyOf(header)));
const work = new Map([[b, fields.w_b]]);
for (let h = b + 1; h <= n; h++) work.set(h, work.get(h - 1) + difficulty.get(h));
const highest = new Map([[n + 1, 0n]]);
for (let h = n; h > b - 960; h--) highest.set(h, max(difficulty.get(h), highest.get(h + 1)));
const oldTerms = q => [fields.a_b, fields.t1 + 19879n * q, fields.t2 + 10807n * q, fields.w_b + 2083n * q];
const qTail = Q(highest.get(b + 1));
const oldRequired = oldTerms(qTail).reduce(max);
const required = new Map();
for (let i = b + 1, best = { required: oldRequired }; i <= n; i++) {
  const needed = work.get(i) + 2083n * Q(highest.get(i - 960));
  if (needed > best.required) best = { required: needed, bindingOrigin: i };
  required.set(i, best);
}
const cold = height => {
  const f = height + 63;
  const [maxDifficulty, best] = [highest.get(f - 960), required.get(f)];
  return {
    height, f, windowStart: f - 960, maxDifficulty, qFinal: Q(maxDifficulty), finalThreshold: 2083n * Q(maxDifficulty),
    postK0Work: T - work.get(f), Wf: work.get(f), bindingOrigin: best.bindingOrigin, required: best.required,
    margin: T - best.required, passes: T >= best.required,
  };
};
const maxBandDifficulty = fields.bootstrap_modern_bands.map(([, value]) => value).reduce(max);
const block = height => {
  const maxDescending = highest.get(height - 1);
  const q = Q([highest.get(b + 1), maxBandDifficulty, maxDescending].reduce(max));
  const confirmations = n - height;
  const postK0Work = confirmations >= 64 ? T - work.get(height + 63) : 0n;
  const oldBlock = oldTerms(q).reduce(max);
  return {
    height, frames: confirmations + 2, confirmations, confirmed_k0: confirmations >= 64, maxDescending, qBlock: q,
    postK0Work, threshold: 2083n * q, workMargin: postK0Work - 2083n * q, oldRequired: oldBlock, oldMargin: T - oldBlock,
    mature_exact_tail: confirmations >= 64 && postK0Work >= 2083n * q && T >= oldBlock,
  };
};
const heights = Array.from({ length: n - 63 - b }, (_, i) => b + 1 + i);
same({
  bootstrapHeight: b, tipHeight: n, tailFrames: tailFrames.length, tipWork: work.get(n), tailWork: T - fields.w_b,
  Wb63: work.get(b + 63), followingWork: T - work.get(b + 63), maxBandDifficulty, maxTailDifficulty: highest.get(b + 1),
  gridExamples: maturity.gridExamples.map(({ d }) => {
    const value = BigInt(d);
    return { d, bound: value + value / 2n, k: gridIndex(value), Q: Q(value) };
  }),
  qTail, oldTerms: oldTerms(qTail), oldRequired,
  latestCold: heights.findLast(h => cold(h).passes), latestBlock: heights.findLast(h => block(h).mature_exact_tail),
  cold: maturity.cold.map(({ height }) => cold(height)), checkpoint: maturity.checkpoint.map(({ height }) => block(height)),
}, maturity, "maturity");
same([work.get(n), T - work.get(b + 63)], [T, fields.following_work_f]);
for (const { b: height, bandStarts, anchorEnd, retargetFirst } of boundaries.bands) {
  const starts = [];
  for (let start = 844672; start <= height; start += start === 844672 ? 1 : 128) {
    starts.push(start);
    while (starts.length > 2 && starts[1] <= start - 1088) starts.shift();
  }
  same([starts, height - (height % 128), height % 128 === 0], [bandStarts, anchorEnd, retargetFirst], "bands at " + height);
}
same(fields.bootstrap_modern_bands.map(([start]) => start), boundaries.bands.find(item => item.b === b).bandStarts);

// Part 2: the client.

const client = await NiPoPoWV2Wasm.load(readFileSync(wasmFile));
const { ziskStirCertGz, dualCertGz, tailGz } = files;
const verified = client.verifyCert(ziskStirCertGz, tailGz, maturity.latestCold);
const verifiedDual = client.verifyCert(dualCertGz, tailGz, maturity.latestCold);
same([verified.verified_proof, verified.openvm_half_verified], ["ZiskStirV14", false]);
same([verifiedDual.verified_proof, verifiedDual.openvm_half_verified],
  ["ZiskStirV14_only (OpenVM half unverified in light verifier)", false]);
same([verified.tip_height, verified.query_height, verified.audit_draws], [n, maturity.latestCold, 13748]);
assert.throws(() => client.verifyCert(ziskStirCertGz, tailGz, maturity.latestCold + 1), /MaturityGuardNotSatisfied/);

for (const { artifact, offset, remove, insert, reason, error } of load("negative")) {
  const [genuine, removed] = [files[artifact], Buffer.from(remove, "hex")];
  assert.deepEqual(genuine.subarray(offset, offset + removed.length), removed, reason);
  const altered = Buffer.concat([
    genuine.subarray(0, offset), Buffer.from(insert, "hex"), genuine.subarray(offset + removed.length),
  ]);
  const pair = artifact === "tailGz" ? [ziskStirCertGz, altered] : [altered, tailGz];
  assert.throws(() => client.verifyCert(...pair, maturity.latestCold), ({ message }) => message.includes(error), reason);
  assert.equal(client._poisoned, false, reason);
}

// Section 9.
const blocks = load("blocks");
const continuationFile = read(blocks.extension.file);
const continuation = gunzipSync(continuationFile);
same([continuationFile.length, hex(sha256(continuationFile)), continuation.length, hex(sha256(continuation))],
  [blocks.extension.bytes, blocks.extension.sha256, blocks.extension.rawBytes, blocks.extension.rawSha256]);
assert.equal(hex(encodeErgoHeaderJson(blocks.firstJson)), blocks.firstRaw);
const { lastTimestamp, oldestNowAccepted, newestNowRefused } = boundaries.clock;
same([oldestNowAccepted, newestNowRefused], [lastTimestamp - 1200000, lastTimestamp - 1200001]);
assert.throws(() => client.extendTail(verified.checkpoint_json, continuation, newestNowRefused), /future/i);
const extended = client.extendTail(verified.checkpoint_json, continuation, oldestNowAccepted);
const checkpoint = parseJsonLosslessInts(extended.checkpoint_json);
same([extended.tip_height, extended.tip_id, extended.tip_state_root], [blocks.tip, blocks.tipId, blocks.tipState]);
same([checkpoint.tip_timestamp, checkpoint.total_work, checkpoint.max_tail_diff],
  [lastTimestamp, blocks.work, blocks.maxTailDifficulty]);
const continuationFrames = splitFrames(continuation);
const newHeader = height => parseHeader(continuationFrames[height - n - 1].subarray(4));
for (const { height, difficulty: expected } of blocks.retargets) {
  same([height % 128, difficultyOf(newHeader(height))], [1, expected], "difficulty at " + height);
}
for (const { count, withinLimit } of boundaries.liveChunkCounts) {
  const many = Buffer.concat(Array(count).fill(continuationFrames[0]));
  assert.throws(() => client.extendTail(verified.checkpoint_json, many, oldestNowAccepted),
    withinLimit ? /HeightOutOfRange/ : /exceeds cap 2048/);
}

// Section 10.
const descending = (frames, tip, height) => Buffer.concat(frames.slice(height - 2 - tip).reverse());
const noProof = {
  ad_proofs_hex: "", lookup_box_ids: [], spent_box_ids: [], created_boxes: [], merkle_tx_proof: null, expected_tx_id: null,
};
// The client checks the profile and sampled_eligible again in a saved checkpoint (section 2.1).
for (const [genuine, altered, error] of [
  ['"V2Production128"', '"V2Production"', /unsupported profile V2Production:/],
  ['"sampled_eligible":true', '"sampled_eligible":false', /not sampled_eligible|BootstrapNotEligible/],
]) {
  const saved = verified.checkpoint_json;
  assert.equal(saved.split(genuine).length, 2, genuine);
  const bad = saved.replace(genuine, altered);
  for (const use of [json => client.initSyncState(json), json => client.extendTail(json, Buffer.alloc(0))]) {
    use(saved);
    assert.throws(() => use(bad), error);
  }
  const chain = descending(tailFrames, n, n);
  assert.throws(() => client.verifyCheckpointBlockState(bad, chain, JSON.stringify(noProof)), error);
}
// An empty AD proof is refused only after the rules on heights and work have passed.
const ruleReached = (height, options) => {
  try {
    client.verifyCheckpointBlockState(verified.checkpoint_json, descending(tailFrames, n, height),
      JSON.stringify({ ...noProof, ...options }));
  } catch (error) {
    return error.message;
  }
};
same(boundaries.tip, n);
for (const { H, frames, depth, withinLimit, confirmed_k0 } of boundaries.windows) {
  same([n - H, n - H + 2], [depth, frames]);
  assert.match(ruleReached(H, { min_confirmations: 0 }), withinLimit ? /adProofs digest/i : /exceeds cap 8192/, "window " + H);
  if (withinLimit) {
    assert.match(ruleReached(H, { min_confirmations: 64 }), confirmed_k0 ? /adProofs digest/i : /confirmations/, "depth " + H);
  }
}
for (const { height, mature_exact_tail } of maturity.checkpoint) {
  assert.match(ruleReached(height, { min_confirmations: 0, require_exact_tail_maturity: true }),
    mature_exact_tail ? /adProofs digest/i : /maturity guard/, "maturity " + height);
}

const verifyBlock = (example, changes, options) =>
  client.verifyCheckpointBlockState(extended.checkpoint_json, descending(continuationFrames, blocks.tip, example.height),
    JSON.stringify({
      ad_proofs_hex: changes.ad_proofs_hex, lookup_box_ids: changes.lookup_box_ids,
      spent_box_ids: changes.spent_box_ids, created_boxes: changes.created_boxes, min_confirmations: 64, ...options,
    }));
const idHash = ids => hex(sha256(...ids.map(id => Buffer.from(id, "hex"))));
const blockAt = {};
for (const example of blocks.examples) {
  const packed = read(example.block.file);
  const raw = gunzipSync(packed);
  same([packed.length, hex(sha256(packed)), raw.length, hex(sha256(raw))],
    [example.block.bytes, example.block.sha256, example.block.rawBytes, example.block.rawSha256]);
  const json = parseJsonLosslessInts(raw.toString());
  const { transactions } = json.blockTransactions;
  assert.equal(transactions[example.selectedIndex].id, example.expected_tx_id);
  const [header, parent] = [newHeader(example.height), newHeader(example.height - 1)];
  same([header.adProofsRoot[2], header.transactionsRoot[2], header.stateRoot[2], parent.stateRoot[2]],
    [example.adProofsRoot, example.transactionsRoot, example.resultingState, example.previousState]);
  const chain = descending(continuationFrames, blocks.tip, example.height);
  same([splitFrames(chain).length, hex(sha256(chain))], [example.descendingFrames, example.descendingSha256]);
  const changes = extractBlockStateChanges(json);
  const created = changes.created_boxes.map(box => box.box_id);
  const cancelled = transactions.flatMap(tx => tx.outputs.map(box => box.boxId)).filter(id => !created.includes(id)).sort();
  const groups = { lookups: changes.lookup_box_ids, removals: changes.spent_box_ids, insertions: created, cancelled };
  for (const [name, ids] of Object.entries(groups)) {
    same([ids.length, idHash(ids)], [example.operationCounts[name], example.operationIdHashes[name]], name);
  }
  const result = verifyBlock(example, changes,
    { merkle_tx_proof: example.proofFor, expected_tx_id: example.expected_tx_id });
  same([result.tx_merkle_verified, result.verified_tx_id, result.confirmed_k0, result.mature_exact_tail],
    [true, example.expected_tx_id, true, false]);
  same([result.prev_state_root, result.next_state_root, result.post_k0_work, result.required_exact_tail_work],
    [example.previousState, example.resultingState, example.postK0Work, example.requiredWork]);
  blockAt[example.height] = { example, changes, transactions };
}
{
  const { example, changes } = blockAt[boundaries.selectorsHeight];
  for (const { hasProof, expectedResult, ...selector } of boundaries.selectors) {
    const run = () => verifyBlock(example, changes, { merkle_tx_proof: hasProof ? example.proofFor : null, ...selector });
    if (expectedResult === "reject") assert.throws(run, Error, JSON.stringify(selector));
    else assert.equal(run().tx_merkle_verified, expectedResult === "included");
  }
}
// JSON.parse sorts numeric member names, so the order of these keys is only visible in the text.
assert.equal(read("avl-small.json").toString().match(/"2": "0402",\s*"0": "0404"/g).length, 2);
for (const [name, example] of Object.entries(load("avl-small"))) {
  const changes = extractBlockStateChanges({
    blockTransactions: { transactions: example.transactions }, adProofs: { proofBytes: example.proofBytes },
  });
  const { lookups, removals, insertions } = example.operations;
  const created = changes.created_boxes.map(({ box_id: boxId, raw_bytes_hex: value }) => ({ key: boxId, value }));
  same([changes.lookup_box_ids, changes.spent_box_ids, created], [lookups, removals, insertions], name);
  const twice = { blockTransactions: { transactions: [example.transactions[0], ...example.transactions] } };
  assert.throws(() => extractBlockStateChanges({ ...twice, adProofs: { proofBytes: example.proofBytes } }),
    /Duplicate external spend/, name);
}
for (const { index, bytes } of boundaries.tokenIndexEncoding) assert.equal(hex(encodeVlqUint(index)), bytes);
{
  const { height, boxId, bytes, parsed: fromBytes, shown } = load("box-fields");
  const output = blockAt[height].transactions.flatMap(tx => tx.outputs).find(box => box.boxId === boxId);
  assert.equal(hex(encodeErgoBoxJson(output)), bytes);
  assert.notDeepEqual(fromBytes, shown);
  for (const box of [fromBytes, shown]) assert.equal(hex(encodeErgoBoxJson(box)), bytes);
}
console.log("FORMAT_VECTORS_OK");
