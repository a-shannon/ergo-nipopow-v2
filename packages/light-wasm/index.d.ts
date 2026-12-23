export const MAX_CERT_COMPRESSED_BYTES: number;
export const MAX_TAIL_COMPRESSED_BYTES: number;
export const MAX_WASM_BYTES: number;
export const MAX_NODE_JSON_BYTES: number;
export const MAX_HEADER_CHAIN_LEN: number;
export const MAX_SYNC_CHUNK_HEADERS: number;
export const MAX_TOTAL_SYNC_HEADERS: number;
export const PROD128_MIN_CONFIRMATIONS: number;

export interface ErgoHeaderJson {
  id?: string;
  version: number;
  parentId: string;
  adProofsRoot: string;
  transactionsRoot: string;
  stateRoot: string;
  timestamp: number | string | bigint;
  extensionHash: string;
  nBits: number;
  height: number;
  votes: string;
  unparsedBytes?: string;
  powSolutions: {
    pk: string;
    n: string;
  };
}

export interface ErgoBoxJson {
  boxId: string;
  value: number | string | bigint;
  ergoTree: string;
  creationHeight: number;
  assets: Array<{ tokenId: string; amount: number | string | bigint }>;
  additionalRegisters?: Record<string, string>;
  transactionId: string;
  index: number;
}

export interface ExtractedBlockStateChanges {
  ad_proofs_hex: string;
  lookup_box_ids: string[];
  spent_box_ids: string[];
  created_boxes: Array<{ box_id: string; raw_bytes_hex: string }>;
  node_reported_tx_count: number;
  tx_ids: string[];
}

export interface LiveHeadersFetchResult {
  headers: ErgoHeaderJson[];
  u32le: Uint8Array;
}

export interface ChunkedSyncOptions {
  count?: number;
  chunkSize?: number;
  maxTotalHeaders?: number;
  nowMs?: number | null;
  syncStateJson?: string | null;
  onProgress?: ((p: { fetched: number; tipHeight: number; targetHeight: number }) => void) | null;
}

export interface ChunkedSyncResult {
  headers_verified: number;
  prev_tip_height: number;
  tip_height: number;
  tip_id: string;
  tip_state_root: string;
  checkpoint_json: string;
  sync_state_json: string | null;
  nodeTipHeight: number;
  nodeFullHeight: number;
  wireBytes: number;
  elapsedMs: number;
}

export interface LiveBlockProofBundle {
  blockId: string;
  targetHeight: number;
  requestedTxId: string | null;
  nodeReportedTxCount: number;
  headerChainDescU32le: Uint8Array;
  blockProofJson: string;
}

export interface VerifiedColdCert {
  profile: "V2Production128";
  backend: "ZiskStirV14" | "DualZiskV14OpenVmV21";
  verified_proof: string;
  vk_pinned: boolean;
  dual_openvm_present: boolean;
  openvm_half_verified: false;
  query_height: number;
  tip_height: number;
  query_id: string;
  query_state_root: string;
  audit_draws: number;
  checkpoint_json: string;
  elapsedMs: number;
}

export interface ExtendedTailResult {
  headers_verified: number;
  prev_tip_height: number;
  tip_height: number;
  tip_id: string;
  tip_state_root: string;
  checkpoint_json: string;
  elapsedMs: number;
}

export interface SyncStepResult {
  headers_verified: number;
  prev_tip_height: number;
  tip_height: number;
  tip_id: string;
  tip_state_root: string;
  total_work: string;
  reorg_adopted: boolean;
  reorg_depth: number;
  checkpoint_json: string;
  sync_state_json: string;
  elapsedMs: number;
}

export interface LiveStateProofResult {
  live_height: number;
  tip_height: number;
  confirmations: number;
  confirmed_k0: boolean;
  unconfirmed_warning: boolean;
  prev_state_root: string;
  next_state_root: string;
  ad_bytes: number;
  lookup_count: number;
  existing_lookup_count: number;
  intra_block_lookup_count: number;
  spent_count: number;
  created_count: number;
  tx_merkle_verified: boolean;
  verified_tx_id: string;
  elapsedMs: number;
}

export interface CheckpointBlockStateResult {
  height: number;
  block_id: string;
  tip_height: number;
  confirmations: number;
  confirmed_k0: boolean;
  mature_exact_tail: boolean;
  post_k0_work: string;
  required_exact_tail_work: string;
  header_chain_len: number;
  prev_state_root: string;
  next_state_root: string;
  ad_bytes: number;
  lookup_count: number;
  existing_lookup_count: number;
  intra_block_lookup_count: number;
  spent_count: number;
  created_count: number;
  tx_merkle_verified: boolean;
  verified_tx_id: string | null;
  elapsedMs: number;
}

export function hexToBytes(hex: string): Uint8Array;
export function bytesToHex(bytes: Uint8Array): string;
export function parseJsonLosslessInts(text: string): unknown;
export function fetchBoundedBytes(url: string, maxBytes: number, timeoutMs?: number): Promise<Uint8Array>;
export function encodeVlqUint(value: number | bigint | string): Uint8Array;
export function encodeErgoHeaderJson(header: ErgoHeaderJson): Uint8Array;
export function encodeU32leStream(headers: ErgoHeaderJson[]): Uint8Array;
export function encodeErgoBoxJson(output: ErgoBoxJson): Uint8Array;
export function extractBlockStateChanges(blockJson: unknown): ExtractedBlockStateChanges;

export function fetchLiveHeadersU32le(
  nodeUrl: string,
  fromHeightExclusive: number,
  toHeightInclusive: number,
  onProgress?: ((p: { fetched: number; tipHeight: number; targetHeight: number }) => void) | null,
  maxHeaders?: number
): Promise<LiveHeadersFetchResult>;

export function syncCheckpointChunked(
  client: NiPoPoWV2Wasm,
  nodeUrl: string,
  checkpointJson: string,
  options?: ChunkedSyncOptions
): Promise<ChunkedSyncResult>;

export function fetchLiveBlockProofBundle(
  nodeUrl: string,
  checkpointTipHeight: number,
  targetHeight: number,
  txSelector?: number | string | null,
  minConfirmations?: number,
  requireExactTailMaturity?: boolean
): Promise<LiveBlockProofBundle>;

export class NiPoPoWV2Wasm {
  readonly instantiateMs: number;

  private constructor();

  static load(wasmBytes: Uint8Array | ArrayBuffer): Promise<NiPoPoWV2Wasm>;

  verifyCert(
    certBytes: Uint8Array,
    tailBytes: Uint8Array,
    queryHeight?: number,
    vkCsv?: string,
    options?: { unsafeAllowCustomVk?: boolean }
  ): VerifiedColdCert;

  verifyCertUnsafeCustomVk(
    certBytes: Uint8Array,
    tailBytes: Uint8Array,
    queryHeight?: number,
    vkCsv?: string
  ): VerifiedColdCert;

  extendTail(
    checkpointJson: string,
    extU32leBytes: Uint8Array,
    nowMs?: number | null
  ): ExtendedTailResult;

  initSyncState(checkpointJson: string): string;

  advanceOrReorg(
    syncStateJson: string,
    extU32leBytes: Uint8Array,
    nowMs?: number | null
  ): SyncStepResult;

  /**
   * A `merkle_tx_proof` requires a matching 64-hex `expected_tx_id` in the JSON; otherwise this throws.
   */
  verifyLiveStateProof(
    checkpointJson: string,
    extU32leBytes: Uint8Array,
    fixtureJsonBytes: string | Uint8Array,
    nowMs?: number | null
  ): LiveStateProofResult;

  /**
   * A `merkle_tx_proof` requires a matching 64-hex `expected_tx_id` in the JSON; otherwise this throws.
   * Omit both (or pass null for both) for a state-only check.
   */
  verifyCheckpointBlockState(
    checkpointJson: string,
    headerChainDescU32le: Uint8Array,
    blockProofJson: string | Uint8Array
  ): CheckpointBlockStateResult;
}
