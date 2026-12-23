// Checks docs/vectors/ against sections 5.2, 6.1 and 10.4 and Appendix A of docs/NIPOPOW-V2-FORMAT.md.
// node format-pow-blocks.mjs [directory of the vectors]
// All values are computed from the text. No code of the client and no release file is used.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { gunzipSync } from "node:zlib";

const directory = process.argv[2]
  ? pathToFileURL(process.argv[2].replace(/[\\/]*$/, "/"))
  : new URL("../../../docs/vectors/", import.meta.url);
const read = name => readFileSync(new URL(name, directory));
// JSON.parse sorts numeric member names and rounds large integers. Mark the first and quote the second.
const parse = text =>
  JSON.parse(String(text).replace(/"(\d+)"\s*:/g, '"#$1":').replace(/:\s*(-?\d{16,})/g, ':"$1"'));
const load = name => parse(read(name + ".json"));
const plain = value =>
  Array.isArray(value)
    ? value.map(plain)
    : value && typeof value === "object"
      ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key, plain(item)]))
      : typeof value === "boolean" ? value : String(value);
const same = (actual, expected, label) => assert.deepEqual(plain(actual), plain(expected), label);

const hex = data => Buffer.from(data).toString("hex");
const unhex = text => Buffer.from(text, "hex");
// Joins bytes, hexadecimal text and single byte values.
const join = (...parts) =>
  Buffer.concat(parts.flat().map(part =>
    typeof part === "string" ? unhex(part) : typeof part === "number" ? Buffer.of(part) : part));
const BE = (value, size) => unhex(BigInt(value).toString(16).padStart(2 * size, "0"));
const integer = data => BigInt("0x" + (hex(data) || "0"));
const sha256 = data => createHash("sha256").update(data).digest("hex");

// BLAKE2b with a digest of 32 bytes (RFC 7693).
const mask = 2n ** 64n - 1n;
const initialState = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const wordOrder = [
  "0123456789abcdef", "ea489fd61c02b753", "b8c052fdae367194", "7931dcbe265a40f8", "905724afe1bc683d",
  "2c6a0b834d75fe19", "c51fed4a0763928b", "db7ec13950f4862a", "6fe9b308c2d714a5", "a2847615fb9e3cd0",
].map(row => [...row].map(digit => parseInt(digit, 16)));
const rotate = (word, bits) => ((word >> bits) | (word << (64n - bits))) & mask;
function B2(...parts) {
  const data = join(...parts);
  const state = [...initialState];
  state[0] ^= 0x01010020n;
  for (let start = 0; start === 0 || start < data.length; start += 128) {
    const block = Buffer.alloc(128);
    data.copy(block, 0, start);
    const words = Array.from({ length: 16 }, (_, i) => block.readBigUInt64LE(8 * i));
    const v = [...state, ...initialState];
    v[12] ^= BigInt(Math.min(data.length, start + 128));
    if (start + 128 >= data.length) v[14] ^= mask;
    const mix = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) & mask;
      v[d] = rotate(v[d] ^ v[a], 32n);
      v[c] = (v[c] + v[d]) & mask;
      v[b] = rotate(v[b] ^ v[c], 24n);
      v[a] = (v[a] + v[b] + y) & mask;
      v[d] = rotate(v[d] ^ v[a], 16n);
      v[c] = (v[c] + v[d]) & mask;
      v[b] = rotate(v[b] ^ v[c], 63n);
    };
    for (let round = 0; round < 12; round++) {
      const m = wordOrder[round % 10].map(index => words[index]);
      for (let i = 0; i < 4; i++) mix(i, 4 + i, 8 + i, 12 + i, m[2 * i], m[2 * i + 1]);
      for (let i = 0; i < 4; i++) {
        mix(i, 4 + ((i + 1) % 4), 8 + ((i + 2) % 4), 12 + ((i + 3) % 4), m[8 + 2 * i], m[9 + 2 * i]);
      }
    }
    for (let i = 0; i < 8; i++) state[i] ^= v[i] ^ v[i + 8];
  }
  return Buffer.concat(state.slice(0, 4).map(word => BE(word, 8).reverse()));
}
assert.equal(hex(B2("616263")), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");

// Section 5.2.
const q = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const p = 2n ** 256n - 2n ** 32n - 977n;
const mod = value => ((value % p) + p) % p;
function power(base, exponent) {
  let result = 1n;
  for (let square = base; exponent > 0n; exponent >>= 1n, square = mod(square * square)) {
    if (exponent & 1n) result = mod(result * square);
  }
  return result;
}
const divide = (a, b) => mod(a * power(mod(b), p - 2n));
function point(encoded) {
  const [sign, x] = [encoded[0], integer(encoded.subarray(1))];
  assert.ok((sign === 2 || sign === 3) && x < p, "compressed point");
  const y = power(mod(x ** 3n + 7n), (p + 1n) / 4n);
  assert.equal(mod(y * y), mod(x ** 3n + 7n), "point on the curve");
  return [x, Number(y % 2n) === sign - 2 ? y : p - y];
}
function add(a, b) {
  if (!a || !b) return a ?? b;
  if (a[0] === b[0] && a[1] !== b[1]) return null;
  const slope = a[0] === b[0] ? divide(3n * a[0] * a[0], 2n * a[1]) : divide(b[1] - a[1], b[0] - a[0]);
  const x = mod(slope * slope - a[0] - b[0]);
  return [x, mod(slope * (a[0] - x) - a[1])];
}
function multiply(factor, base) {
  let result = null;
  for (let double = base; factor > 0n; factor >>= 1n, double = add(double, double)) {
    if (factor & 1n) result = add(result, double);
  }
  return result;
}
const generator = point(unhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
const M = join(Array.from({ length: 1024 }, (_, i) => BE(i, 8)));
function proofOfWork(raw, fields, difficulty) {
  const field = name => unhex(fields[name][2]);
  const [version, height, target] = [raw[0], fields.height[2], q / BigInt(difficulty)];
  const [pk, nonce, m] = [field("pk"), field("nonce"), B2(raw.subarray(0, fields.pk[0]))];
  let N = 2 ** 26;
  if (version > 1) {
    for (let h = 614400; h <= Math.min(height, 4198400); h += 51200) N = Math.floor(N / 100) * 105;
  }
  const indicesOf = seed => {
    const extended = join(seed, seed.subarray(0, 3));
    return Array.from({ length: 32 }, (_, j) => extended.readUInt32BE(j) % N);
  };
  const s0 = B2(m, nonce);
  const common = { version, height, headerId: hex(B2(raw)), message: hex(m), N, target, messageNonceHash: hex(s0) };
  const describe = (seed, elementOf) => {
    const indices = indicesOf(seed);
    const elements = indices.map(elementOf);
    const sum = elements.reduce((total, element) => total + element);
    return { seed: hex(seed), indices, firstElement: elements[0], lastElement: elements[31], sum };
  };
  if (version === 1) {
    const w = field("w");
    const distance = integer(field("distance"));
    const work = describe(s0, index => {
      let digest = B2(BE(index, 4), M, pk, m, w);
      while (integer(digest) >= q) digest = B2(digest);
      return integer(digest);
    });
    const scalar = work.sum % q;
    const [left, right] = [multiply(scalar, point(w)), add(multiply(distance, generator), point(pk))];
    const equation = left[0] === right[0] && left[1] === right[1];
    assert.ok(distance < target && equation, "proof of work");
    return { ...common, ...work, distance, scalar, equation };
  }
  const element = index => B2(BE(index, 4), BE(height, 4), M).subarray(1);
  const preIndex = Number(integer(s0.subarray(24)) % BigInt(N));
  const preElement = element(preIndex);
  const work = describe(B2(preElement, m, nonce), index => integer(element(index)));
  const hit = B2(BE(work.sum, 32));
  assert.ok(integer(hit) < target, "proof of work");
  return { ...common, preIndex, preElement: hex(preElement), ...work, hit: hex(hit) };
}
const headers = load("headers");
for (const { raw, fields, decodedDifficulty, pow } of [headers.sampledByVersion, headers.tail].flatMap(Object.values)) {
  same(proofOfWork(unhex(raw), fields, decodedDifficulty), pow, "proof of work at " + pow.height);
}

// Section 6.1, the legacy bound Bj as a fraction.
for (const { j, difficulty, timestamp, anchors, Bj } of load("encoding").legacy) {
  const heights = Array.from({ length: 8 }, (_, i) => j - 1024 * (8 - i)).filter(height => height > 0);
  same(anchors.map(anchor => anchor[0]), heights);
  const [initial, l] = [0x011765000000n, BigInt(anchors.length)];
  const [times, difficulties] = [1, 2].map(column => anchors.map(anchor => BigInt(anchor[column])));
  const rate = (D, elapsed) => (D * 120000n * 1024n) / elapsed;
  const Ymax = rate(BigInt(difficulty), BigInt(timestamp) + 64n - times.at(-1));
  let bound = Ymax;
  if (l > 1n) {
    let sum = 4n * Ymax * (l - 1n) + 2n * l * (l - 1n);
    for (let i = 1; i < l; i++) sum += 2n * (3n * BigInt(i) - l - 2n) * rate(difficulties[i], times[i] - times[i - 1]);
    const divisor = 10n ** 9n * l * (l - 1n);
    bound = (10n ** 9n * sum + 512n * (l + 1n) * l * (l - 1n) + divisor - 1n) / divisor;
  }
  same(bound > initial ? bound : initial, Bj, "legacy bound " + j);
}

// Appendix A.1.
function V(value) {
  const groups = [];
  let rest = BigInt(value);
  for (; rest > 127n; rest >>= 7n) groups.push(Number(rest & 127n) | 128);
  return Buffer.from([...groups, Number(rest)]);
}
function boxBody({ value, ergoTree, creationHeight, assets, additionalRegisters }, token) {
  const names = Object.keys(additionalRegisters).sort();
  assert.deepEqual(names, names.map((_, i) => `R${4 + i}`), "registers without a gap");
  return join(
    V(value), ergoTree, V(creationHeight), assets.length, assets.flatMap(asset => [token(asset.tokenId), V(asset.amount)]),
    names.length, names.map(name => additionalRegisters[name]),
  );
}
const boxBytes = box => join(boxBody(box, id => id), box.transactionId, V(box.index));
function signedMessage({ inputs, dataInputs, outputs }) {
  const tokens = [...new Set(outputs.flatMap(box => box.assets.map(asset => asset.tokenId)))];
  const input = ({ boxId, spendingProof }) => {
    const extension = Object.entries(spendingProof.extension);
    return [boxId, 0, extension.length, ...extension.flatMap(([key, constant]) => [Number(key.slice(1)), constant])];
  };
  return join(
    V(inputs.length), inputs.flatMap(input), V(dataInputs.length), dataInputs.map(({ boxId }) => boxId),
    V(tokens.length), tokens, V(outputs.length), outputs.map(box => boxBody(box, id => V(tokens.indexOf(id)))),
  );
}
// Checks every ID of a transaction and returns the bytes of its message.
function checkTransaction(transaction) {
  const message = signedMessage(transaction);
  assert.equal(hex(B2(message)), transaction.id);
  transaction.outputs.forEach((box, index) => {
    same([hex(B2(boxBytes(box))), box.transactionId, box.index], [box.boxId, transaction.id, index]);
  });
  return hex(message);
}

// Appendix A.2.
function transactionsRoot(transactions) {
  const witnessId = ({ inputs }) => B2(inputs.map(input => input.spendingProof.proofBytes)).subarray(1);
  let row = [...transactions.map(({ id }) => id), ...transactions.map(witnessId)].map(data => B2(0, data));
  while (row.length > 1) {
    row = Array.from({ length: Math.ceil(row.length / 2) }, (_, i) => B2(1, row.slice(2 * i, 2 * i + 2)));
  }
  return hex(row[0]);
}
function pathHashes({ leafData, levels }) {
  const hashes = [B2(0, leafData)];
  for (const [sibling, side] of levels) {
    assert.ok(sibling.length === 64 && (side === 0 || side === 1));
    hashes.push(side === 0 ? B2(1, hashes.at(-1), sibling) : B2(1, sibling, hashes.at(-1)));
  }
  return hashes.map(hex);
}

// Appendix A.3.
function stateChanges(transactions) {
  const [lookups, removals, created, cancelled] = [[], new Set(), new Map(), []];
  for (const { inputs, dataInputs, outputs } of transactions) {
    lookups.push(...dataInputs.map(({ boxId }) => boxId));
    for (const { boxId } of inputs) {
      if (created.delete(boxId)) {
        cancelled.push(boxId);
      } else {
        assert.ok(!removals.has(boxId), "spent twice");
        removals.add(boxId);
      }
    }
    for (const box of outputs) created.set(box.boxId, hex(boxBytes(box)));
  }
  const insertions = [...created.keys()].sort().map(key => ({ key, value: created.get(key) }));
  return { lookups, removals: [...removals].sort(), insertions, cancelled };
}

// Appendix A.4. A hidden subtree has only a label and a height. A leaf also has a key, and a branch two sides.
const labelOf = node =>
  (node.label ??= node.key
    ? B2(0, node.key, node.value, node.nextKey)
    : B2(1, node.balance & 255, labelOf(node.left), labelOf(node.right)));
const leaf = (key, value, nextKey) => ({ key, value, nextKey, height: 0 });
const branch = (left, right) => ({
  left, right, balance: right.height - left.height, height: 1 + Math.max(left.height, right.height),
});
const open = node => {
  assert.ok(node.key || node.left, "hidden subtree");
  return node;
};
function setHeights(node, height) {
  node.height = height;
  if (node.key) assert.equal(height, 0, "height of a leaf");
  if (!node.left) return;
  assert.ok(height > 0, "more levels than the height");
  setHeights(node.left, height - 1 - Math.max(0, node.balance));
  setHeights(node.right, height - 1 + Math.min(0, node.balance));
}
function openTree(proof, state) {
  const stack = [];
  let [at, nextKey] = [0, null];
  const take = size => {
    at += size;
    assert.ok(at <= proof.length, "missing bytes");
    return proof.subarray(at - size, at);
  };
  for (let tag = take(1)[0]; tag !== 4; tag = take(1)[0]) {
    if (tag === 3) {
      stack.push({ label: take(32) });
      nextKey = null;
    } else if (tag === 2) {
      const key = nextKey ?? take(32);
      nextKey = take(32);
      stack.push(leaf(key, take(take(4).readUInt32BE()), nextKey));
    } else {
      assert.ok(tag === 255 || tag < 2, "unknown tag");
      const [right, left] = [stack.pop(), stack.pop()];
      assert.ok(left && right, "empty stack");
      stack.push({ left, right, balance: tag === 255 ? -1 : tag });
    }
  }
  const [root, ...others] = stack;
  assert.ok(root && others.length === 0, "one tree");
  assert.equal(hex(labelOf(root)), state.slice(0, 64));
  setHeights(root, parseInt(state.slice(64), 16));
  return { root, directions: proof.subarray(at), bit: 0, packedTreeBytes: at };
}
const rotateRight = ({ left, right }) => branch(open(left).left, branch(left.right, right));
const rotateLeft = ({ left, right }) => branch(branch(left, open(right).left), right.right);
function rebalance(node) {
  if (node.balance === -2) {
    return rotateRight(open(node.left).balance <= 0 ? node : branch(rotateLeft(node.left), node.right));
  }
  if (node.balance === 2) {
    return rotateLeft(open(node.right).balance >= 0 ? node : branch(node.left, rotateRight(node.right)));
  }
  return node;
}
// These two leaves keep their place, so neither balances nor heights change.
const replaceFirst = (node, first) =>
  open(node).key ? first : { ...node, label: undefined, left: replaceFirst(node.left, first) };
const replaceLast = (node, last) =>
  open(node).key ? last : { ...node, label: undefined, right: replaceLast(node.right, last) };
function takeLast(node) {
  if (open(node).key) return { last: node };
  const { last, rest } = takeLast(node.right);
  return { last, rest: rest ? rebalance(branch(node.left, rest)) : node.left };
}
function operate(tree, kind, key, value) {
  assert.ok(key !== "00".repeat(32) && key !== "ff".repeat(32));
  const path = [];
  let found = tree.root;
  while (!open(found).key) {
    const left = (tree.directions[tree.bit >> 3] >> (tree.bit & 7)) & 1;
    tree.bit++;
    path.push({ left, node: found });
    found = left ? found.left : found.right;
  }
  const [wanted, present] = [unhex(key), hex(found.key) === key];
  assert.ok(Buffer.compare(found.key, wanted) <= 0 && Buffer.compare(wanted, found.nextKey) < 0, "another leaf");
  // Puts a new node in place of the last one of the path, then recomputes the others up to the root.
  const replaceEnd = (steps, end) =>
    steps.reduceRight((below, { left, node }) =>
      rebalance(left ? branch(below, node.right) : branch(node.left, below)), end);
  if (kind === "insert") {
    assert.ok(!present, "already present");
    const before = leaf(found.key, found.value, wanted);
    tree.root = replaceEnd(path, branch(before, leaf(wanted, unhex(value), found.nextKey)));
  } else if (kind === "remove") {
    assert.ok(present, "absent");
    const top = path.findLastIndex(step => !step.left);
    const { left, right } = path[top].node;
    let end;
    if (right.key) {
      const { last } = takeLast(left);
      end = replaceLast(left, leaf(last.key, last.value, found.nextKey));
    } else {
      const { last, rest } = takeLast(left);
      const updated = replaceFirst(right, leaf(last.key, last.value, found.nextKey));
      end = rest ? rebalance(branch(rest, updated)) : updated;
    }
    tree.root = replaceEnd(path.slice(0, top), end);
  }
  return { present, leafKey: hex(found.key), nextKey: hex(found.nextKey) };
}
const stateOf = tree => hex(labelOf(tree.root)) + hex([tree.root.height]);
// The operations, with the state after each one. `transient` lists the boxes read but absent before and after.
function replay(proof, previousState, { lookups, removals, insertions }) {
  const tree = openTree(proof, previousState);
  const created = new Set(insertions.map(({ key }) => key));
  const [operations, transient] = [[], []];
  const run = (kind, key, value) => {
    const startBit = tree.bit;
    const { present, ...leaf } = operate(tree, kind, key, value);
    if (kind === "lookup" && !present && !created.has(key)) transient.push(key);
    operations.push({
      kind, key, startBit, endBit: tree.bit, ...leaf, resultingState: stateOf(tree), ...(value && { value }),
    });
  };
  for (const key of lookups) run("lookup", key);
  for (const key of removals) run("remove", key);
  for (const { key, value } of insertions) run("insert", key, value);
  const end = Math.ceil(tree.bit / 8);
  return {
    operations, transient, resultingState: stateOf(tree), directionBits: tree.bit,
    directionBytes: hex(tree.directions.subarray(0, end)), packedTreeBytes: tree.packedTreeBytes,
    unusedBytes: tree.directions.length - end,
  };
}

const { examples } = load("blocks");
for (const example of examples) {
  const label = "block " + example.height;
  const { blockTransactions, adProofs } = parse(gunzipSync(read(example.block.file)));
  const { transactions } = blockTransactions;
  const messages = transactions.map(checkTransaction);
  assert.equal(transactions[example.selectedIndex].id, example.expected_tx_id, label);
  same([example.proofFor.leafData, transactionsRoot(transactions)], [example.expected_tx_id, example.transactionsRoot], label);
  same(pathHashes(example.proofFor), example.merkleAccumulators, label);
  assert.equal(example.merkleAccumulators.at(-1), example.transactionsRoot, label);
  const proof = unhex(adProofs.proofBytes);
  assert.equal(hex(B2(proof)), example.adProofsRoot, label);

  const changes = stateChanges(transactions);
  const ids = { ...changes, insertions: changes.insertions.map(({ key }) => key), cancelled: [...changes.cancelled].sort() };
  same(Object.fromEntries(Object.entries(ids).map(([name, list]) => [name, list.length])), example.operationCounts, label);
  same(Object.fromEntries(Object.entries(ids).map(([name, list]) => [name, sha256(join(list))])), example.operationIdHashes, label);
  const result = replay(proof, example.previousState, changes);
  same([result.resultingState, result.directionBits, result.packedTreeBytes, result.unusedBytes, result.transient.length],
    [example.resultingState, example.directionBits, example.packedTreeBytes, 0, 0], label);
  if (example.operations) same(result.operations, example.operations, label);

  if (example.transactionBytes) {
    const [{ id, inputs, dataInputs, outputs }] = transactions;
    const extension = Object.entries(inputs[0].spendingProof.extension);
    assert.ok(inputs.length === 1 && extension.length === 0);
    const tokenTable = [...new Set(outputs.flatMap(box => box.assets.map(asset => asset.tokenId)))];
    const proofBytes = inputs[0].spendingProof.proofBytes;
    same({
      id, inputs: inputs.map(({ boxId }) => boxId), reads: dataInputs.map(({ boxId }) => boxId), tokenTable,
      contextExtensions: ["00"], indexedCandidates: outputs.map(box => hex(boxBody(box, token => V(tokenTable.indexOf(token))))),
      signingMessage: messages[0], proofBytes, witnessId: hex(B2(proofBytes).subarray(1)),
      standalone: outputs.map(box => hex(boxBytes(box))), boxIds: outputs.map(({ boxId }) => boxId),
    }, example.transactionBytes, label);
  }
}
for (const [name, example] of Object.entries(load("avl-small"))) {
  const { transactions, proofFor } = example;
  const messages = transactions.map(checkTransaction);
  const changes = stateChanges(transactions);
  const proof = unhex(example.proofBytes);
  const result = replay(proof, example.previousState, changes);
  same({
    transactions, selectedIndex: transactions.findIndex(({ id }) => id === proofFor.leafData),
    expected_tx_id: proofFor.leafData, proofFor, transactionsRoot: transactionsRoot(transactions),
    adProofsRoot: hex(B2(proof)), previousState: example.previousState, resultingState: result.resultingState,
    proofBytes: hex(proof), operations: changes, firstSigningMessage: messages[0],
    directionBytes: result.directionBytes, directionBits: result.directionBits,
    endBits: result.operations.map(({ endBit }) => endBit),
  }, example, name);
  assert.equal(pathHashes(proofFor).at(-1), example.transactionsRoot, name);
  same([result.unusedBytes, result.transient], [0, name === "ephemeral" ? changes.cancelled : []], name);
}

// Section 10.4: the same bytes shown as two boxes, and as two transactions.
const box = load("box-fields");
for (const reading of [box.parsed, box.shown]) assert.equal(hex(boxBytes(reading)), box.bytes);
assert.equal(hex(B2(box.bytes)), box.boxId);
const transaction = load("tx-fields");
for (const reading of [transaction.parsed, transaction.shown]) assert.equal(checkTransaction(reading), transaction.bytes);
assert.notDeepEqual(transaction.parsed.outputs, transaction.shown.outputs);

console.log("FORMAT_POW_AND_BLOCKS_OK");
