// Pass a WASM file, verified checkpoint, descending .u32le chain and valid bound proof JSON.
// Optional final argument selects raw, string or bytes. By default run all three.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { NiPoPoWV2Wasm } from "../index.js";

const [wasm, checkpointFile, chainFile, proofFile, only] = process.argv.slice(2);
const client = await NiPoPoWV2Wasm.load(readFileSync(wasm));
const checkpoint = readFileSync(checkpointFile, "utf8");
const chain = readFileSync(chainFile);
const proof = JSON.parse(readFileSync(proofFile, "utf8"));
const expected = proof.expected_tx_id;
assert.match(expected, /^[0-9a-f]{64}$/i);

function raw(json) {
  const allocations = [];
  try {
    const args = [Buffer.from(checkpoint), chain, Buffer.from(json)].flatMap(bytes => {
      const { ptr, len } = client._allocCopy(bytes, allocations);
      return [ptr, len];
    });
    const status = client.exp.wasm_verify_checkpoint_block_state(...args);
    const output = client._readOutput();
    if (status !== 0) throw new Error(output);
    return JSON.parse(output);
  } finally {
    client._freeAll(allocations);
  }
}

const calls = {
  raw,
  string: json => client.verifyCheckpointBlockState(checkpoint, chain, json),
  bytes: json => client.verifyCheckpointBlockState(checkpoint, chain, Buffer.from(json)),
};
if (only) assert.ok(Object.hasOwn(calls, only));

for (const [name, call] of Object.entries(calls)) {
  if (only && name !== only) continue;
  const verify = fields => call(JSON.stringify({ ...proof, ...fields }));
  const bound = verify({});
  assert.equal(bound.tx_merkle_verified, true);
  assert.equal(bound.verified_tx_id, expected.toLowerCase());
  for (const empty of [null, undefined]) {
    const state = verify({ expected_tx_id: empty, merkle_tx_proof: empty });
    assert.equal(state.tx_merkle_verified, false);
    assert.equal(state.verified_tx_id, null);
    assert.equal(state.next_state_root, bound.next_state_root);
  }
  const different = (expected[0] === "0" ? "1" : "0") + expected.slice(1);
  for (const id of [undefined, null, "", expected.slice(2), different]) {
    assert.throws(() => verify({ expected_tx_id: id }), name + " accepted ID " + id);
  }
  assert.throws(() => verify({ merkle_tx_proof: null }), name + " accepted ID without proof");
}
