//! Panic-free, zero-`unwrap`, bounds-checked Scorex AVL+ Batch Verifier
//! implementing https://eprint.iacr.org/2016/994 for Ergo `ADProofs`.
//!
//! Replaces unchecked slice indexing and `panic!()` paths in `ergo_avltree_rust 0.1.1`
//! so malicious/untrusted node inputs can NEVER crash native callers or trap `wasm32`
//! (`panic = abort`) instances.

use ergo_nipopow_v2_core::header::blake2b256;

const KEY_LEN: usize = 32;
const DIGEST_LEN: usize = 32;

// Packaged-proof tags from Scorex `BatchAVLProver` / `BatchAVLVerifier`:
// -1 (0xff), 0 (0x00), +1 (0x01) are internal-node balances.
const LEAF_IN_PACKAGED_PROOF: u8 = 2;
const LABEL_IN_PACKAGED_PROOF: u8 = 3;
const END_OF_TREE_IN_PACKAGED_PROOF: u8 = 4;

const MAX_AVL_OPERATIONS: usize = 32_768;
const MAX_LEAF_VALUE_BYTES: usize = 4 * 1024 * 1024;
const NEG_INF_KEY: [u8; 32] = [0u8; 32];
const POS_INF_KEY: [u8; 32] = [0xffu8; 32];

#[derive(Clone, Debug)]
pub enum AvlOp<'a> {
    Lookup(&'a [u8; 32]),
    Remove(&'a [u8; 32]),
    Insert(&'a [u8; 32], &'a [u8]),
}

#[derive(Clone, Debug)]
enum Node {
    LabelOnly([u8; 32]),
    Leaf {
        key: [u8; 32],
        value: Vec<u8>,
        next_leaf_key: [u8; 32],
        label: Option<[u8; 32]>,
    },
    Internal {
        balance: i8,
        left: Box<Node>,
        right: Box<Node>,
        label: Option<[u8; 32]>,
    },
}

impl Node {
    fn is_leaf(&self) -> bool {
        matches!(self, Node::Leaf { .. })
    }

    fn label(&mut self) -> [u8; 32] {
        match self {
            Node::LabelOnly(d) => *d,
            Node::Leaf {
                key,
                value,
                next_leaf_key,
                label,
            } => {
                if let Some(d) = label {
                    return *d;
                }
                let mut buf = Vec::with_capacity(1 + KEY_LEN + value.len() + KEY_LEN);
                buf.push(0u8);
                buf.extend_from_slice(key);
                buf.extend_from_slice(value);
                buf.extend_from_slice(next_leaf_key);
                let d = blake2b256(&buf);
                *label = Some(d);
                d
            }
            Node::Internal {
                balance,
                left,
                right,
                label,
            } => {
                if let Some(d) = label {
                    return *d;
                }
                let ll = left.label();
                let rl = right.label();
                let mut buf = [0u8; 1 + 1 + DIGEST_LEN + DIGEST_LEN];
                buf[0] = 1u8;
                buf[1] = *balance as u8;
                buf[2..34].copy_from_slice(&ll);
                buf[34..66].copy_from_slice(&rl);
                let d = blake2b256(&buf);
                *label = Some(d);
                d
            }
        }
    }

    fn internal_balance(&self) -> Result<i8, String> {
        match self {
            Node::Internal { balance, .. } => {
                check_balance(*balance)?;
                Ok(*balance)
            }
            _ => Err("AVL proof malformed: expected internal node".into()),
        }
    }

    fn into_internal(self) -> Result<(i8, Box<Node>, Box<Node>), String> {
        match self {
            Node::Internal {
                balance,
                left,
                right,
                ..
            } => {
                check_balance(balance)?;
                Ok((balance, left, right))
            }
            _ => Err("AVL proof malformed: expected internal node".into()),
        }
    }

    fn make_internal(balance: i8, left: Box<Node>, right: Box<Node>) -> Result<Box<Node>, String> {
        check_balance(balance)?;
        Ok(Box::new(Node::Internal {
            balance,
            left,
            right,
            label: None,
        }))
    }
}

#[inline]
fn check_balance(b: i8) -> Result<(), String> {
    if b == -1 || b == 0 || b == 1 {
        Ok(())
    } else {
        Err(format!("AVL proof malformed: invalid balance {b}"))
    }
}

pub struct SafeBatchAvlVerifier<'a> {
    proof: &'a [u8],
    root: Option<Box<Node>>,
    height: usize,
    directions_index: usize,
    last_right_step: usize,
    replay_index: usize,
}

impl<'a> SafeBatchAvlVerifier<'a> {
    pub fn new(
        starting_digest: &[u8; 33],
        proof: &'a [u8],
        max_num_operations: usize,
        max_deletes: usize,
    ) -> Result<Self, String> {
        if max_num_operations > MAX_AVL_OPERATIONS {
            return Err(format!(
                "AVL operation count {max_num_operations} exceeds cap {MAX_AVL_OPERATIONS}"
            ));
        }
        let height = starting_digest[32] as usize;

        // Compute upper bound on nodes in proof (https://eprint.iacr.org/2016/994 Appendix B)
        let mut log_num_ops: usize = 0;
        let mut temp: usize = 1;
        while temp < max_num_operations {
            temp = temp.saturating_mul(2);
            log_num_ops = log_num_ops.saturating_add(1);
        }
        let base_h = 1usize.saturating_add(height.max(log_num_ops));
        let h_new = base_h.saturating_add(base_h / 2);
        let real_max_deletes = max_deletes.min(max_num_operations);
        let max_nodes = max_num_operations
            .saturating_add(real_max_deletes)
            .saturating_mul(height.saturating_mul(2).saturating_add(1))
            .saturating_add(real_max_deletes.saturating_mul(h_new))
            .saturating_add(1);

        let mut i: usize = 0;
        let mut num_nodes: usize = 0;
        let mut prev_leaf_next_key: Option<[u8; 32]> = None;
        // Track `(node, subtree_depth)` on the parse stack so a crafted degenerate
        // post-order proof can NEVER construct a tree deeper than `height <= 255`,
        // strictly bounding recursive `Node::label()` and `Drop` to <= 256 stack frames
        // on both native threads and 1 MiB `wasm32` stacks.
        let mut stack: Vec<(Box<Node>, usize)> = Vec::new();

        loop {
            let tag = *proof
                .get(i)
                .ok_or_else(|| "ADProofs truncated before END_OF_TREE".to_string())?;
            if tag == END_OF_TREE_IN_PACKAGED_PROOF {
                break;
            }
            i += 1;
            num_nodes = num_nodes.saturating_add(1);
            if num_nodes > max_nodes {
                return Err(format!(
                    "ADProofs node count {num_nodes} exceeds bound {max_nodes}"
                ));
            }
            match tag {
                LABEL_IN_PACKAGED_PROOF => {
                    let slice = proof
                        .get(i..i.saturating_add(DIGEST_LEN))
                        .ok_or_else(|| "ADProofs truncated inside label node".to_string())?;
                    let mut d = [0u8; 32];
                    d.copy_from_slice(slice);
                    i += DIGEST_LEN;
                    stack.push((Box::new(Node::LabelOnly(d)), 0));
                    prev_leaf_next_key = None;
                }
                LEAF_IN_PACKAGED_PROOF => {
                    let key = if let Some(prev_nk) = prev_leaf_next_key {
                        prev_nk
                    } else {
                        let slice = proof
                            .get(i..i.saturating_add(KEY_LEN))
                            .ok_or_else(|| "ADProofs truncated inside leaf key".to_string())?;
                        let mut k = [0u8; 32];
                        k.copy_from_slice(slice);
                        i += KEY_LEN;
                        k
                    };
                    let nk_slice = proof
                        .get(i..i.saturating_add(KEY_LEN))
                        .ok_or_else(|| "ADProofs truncated inside leaf nextKey".to_string())?;
                    let mut next_leaf_key = [0u8; 32];
                    next_leaf_key.copy_from_slice(nk_slice);
                    i += KEY_LEN;

                    let vl_slice = proof
                        .get(i..i.saturating_add(4))
                        .ok_or_else(|| "ADProofs truncated inside leaf value length".to_string())?;
                    let value_len = u32::from_be_bytes([
                        vl_slice[0],
                        vl_slice[1],
                        vl_slice[2],
                        vl_slice[3],
                    ]) as usize;
                    i += 4;
                    if value_len > MAX_LEAF_VALUE_BYTES {
                        return Err(format!(
                            "ADProofs leaf value length {value_len} exceeds cap {MAX_LEAF_VALUE_BYTES}"
                        ));
                    }
                    let val_end = i
                        .checked_add(value_len)
                        .ok_or_else(|| "ADProofs leaf value offset overflow".to_string())?;
                    let val_slice = proof
                        .get(i..val_end)
                        .ok_or_else(|| "ADProofs truncated inside leaf value".to_string())?;
                    i = val_end;

                    prev_leaf_next_key = Some(next_leaf_key);
                    stack.push((
                        Box::new(Node::Leaf {
                            key,
                            value: val_slice.to_vec(),
                            next_leaf_key,
                            label: None,
                        }),
                        0,
                    ));
                }
                0x00 | 0x01 | 0xff => {
                    let balance = tag as i8;
                    let (right, right_depth) = stack
                        .pop()
                        .ok_or_else(|| "ADProofs stack underflow on internal right child".to_string())?;
                    let (left, left_depth) = stack
                        .pop()
                        .ok_or_else(|| "ADProofs stack underflow on internal left child".to_string())?;
                    let depth = left_depth.max(right_depth).saturating_add(1);
                    if depth > height {
                        return Err(format!(
                            "ADProofs subtree depth {depth} exceeds starting tree height {height}"
                        ));
                    }
                    stack.push((
                        Box::new(Node::Internal {
                            balance,
                            left,
                            right,
                            label: None,
                        }),
                        depth,
                    ));
                    // Do NOT clear `prev_leaf_next_key` on internal nodes: Scorex post-order
                    // packaging omits a leaf's key whenever it is the immediate in-order
                    // successor of the previously parsed leaf across intervening internal nodes
                    // (only `LABEL_IN_PACKAGED_PROOF` skips a subtree and resets it).
                }
                other => {
                    return Err(format!(
                        "ADProofs malformed tag/balance byte 0x{other:02x} at offset {}",
                        i - 1
                    ));
                }
            }
        }

        if stack.len() != 1 {
            return Err(format!(
                "ADProofs reconstructed stack length {} != 1",
                stack.len()
            ));
        }
        let (mut root, _root_depth) = stack
            .pop()
            .ok_or_else(|| "ADProofs missing root node".to_string())?;
        let computed_start = root.label();
        if computed_start.as_slice() != &starting_digest[0..32] {
            return Err("ADProofs reconstructed tree does not match prev_header.state_root".into());
        }
        let directions_index = (i + 1)
            .checked_mul(8)
            .ok_or_else(|| "ADProofs directions bit offset overflow".to_string())?;

        Ok(Self {
            proof,
            root: Some(root),
            height,
            directions_index,
            last_right_step: 0,
            replay_index: 0,
        })
    }

    pub fn perform_one_operation(&mut self, op: &AvlOp<'_>) -> Result<Option<Vec<u8>>, String> {
        let key = match op {
            AvlOp::Lookup(k) | AvlOp::Remove(k) | AvlOp::Insert(k, _) => *k,
        };
        if *key == NEG_INF_KEY || *key == POS_INF_KEY {
            self.poison();
            return Err("AVL operation key must lie strictly between -inf and +inf".into());
        }
        self.replay_index = self.directions_index;
        self.last_right_step = 0;
        let root = match self.root.take() {
            Some(r) => r,
            None => return Err("AVL verifier tree is empty/poisoned".into()),
        };

        let step = self.apply_op(root, key, op);
        match step {
            Ok((new_root, new_height, old_val)) => {
                self.root = Some(new_root);
                self.height = new_height;
                Ok(old_val)
            }
            Err(e) => {
                self.poison();
                Err(e)
            }
        }
    }

    pub fn digest(&mut self) -> Result<[u8; 33], String> {
        if self.height >= 256 {
            return Err(format!("AVL tree height {} >= 256", self.height));
        }
        let root = self
            .root
            .as_mut()
            .ok_or_else(|| "AVL verifier produced empty digest".to_string())?;
        let mut out = [0u8; 33];
        out[0..32].copy_from_slice(&root.label());
        out[32] = self.height as u8;
        Ok(out)
    }

    fn poison(&mut self) {
        self.root = None;
        self.height = 0;
    }

    fn next_direction_is_left(&mut self) -> Result<bool, String> {
        let byte_idx = self.directions_index >> 3;
        let byte = *self
            .proof
            .get(byte_idx)
            .ok_or_else(|| "ADProofs truncated: direction bits exhausted".to_string())?;
        let bit = 1u8 << (self.directions_index & 7);
        let is_left = (byte & bit) != 0;
        if !is_left {
            self.last_right_step = self.directions_index;
        }
        self.directions_index = self
            .directions_index
            .checked_add(1)
            .ok_or_else(|| "ADProofs direction index overflow".to_string())?;
        Ok(is_left)
    }

    fn replay_comparison(&mut self) -> Result<i32, String> {
        let ret = if self.replay_index == self.last_right_step {
            0
        } else {
            let byte_idx = self.replay_index >> 3;
            let byte = *self
                .proof
                .get(byte_idx)
                .ok_or_else(|| "ADProofs truncated during deletion replay".to_string())?;
            let bit = 1u8 << (self.replay_index & 7);
            if (byte & bit) == 0 && self.replay_index < self.last_right_step {
                1
            } else {
                -1
            }
        };
        self.replay_index = self
            .replay_index
            .checked_add(1)
            .ok_or_else(|| "ADProofs replay index overflow".to_string())?;
        Ok(ret)
    }

    fn apply_op(
        &mut self,
        root: Box<Node>,
        key: &[u8; 32],
        op: &AvlOp<'_>,
    ) -> Result<(Box<Node>, usize, Option<Vec<u8>>), String> {
        let (new_root, _changed, height_increased, to_delete, old_value) =
            self.modify_helper(root, key, op, 0)?;
        if to_delete {
            let mut saved_leaf: Option<([u8; 32], Vec<u8>)> = None;
            let (post_delete, height_decreased) =
                self.delete_helper(new_root, false, &mut saved_leaf, 0)?;
            let next_height = if height_decreased {
                self.height
                    .checked_sub(1)
                    .ok_or_else(|| "AVL height underflow after delete".to_string())?
            } else {
                self.height
            };
            Ok((post_delete, next_height, old_value))
        } else {
            let next_height = if height_increased {
                let h = self
                    .height
                    .checked_add(1)
                    .ok_or_else(|| "AVL height overflow after insert".to_string())?;
                if h >= 256 {
                    return Err("AVL height exceeded 255".into());
                }
                h
            } else {
                self.height
            };
            Ok((new_root, next_height, old_value))
        }
    }

    fn modify_helper(
        &mut self,
        node: Box<Node>,
        key: &[u8; 32],
        op: &AvlOp<'_>,
        depth: usize,
    ) -> Result<(Box<Node>, bool, bool, bool, Option<Vec<u8>>), String> {
        if depth > 256 {
            return Err("ADProofs exceeded maximum recursion depth".into());
        }
        match *node {
            Node::Leaf {
                key: leaf_key,
                value: leaf_val,
                next_leaf_key,
                label,
            } => {
                if *key == leaf_key {
                    match op {
                        AvlOp::Lookup(_) => Ok((
                            Box::new(Node::Leaf {
                                key: leaf_key,
                                value: leaf_val.clone(),
                                next_leaf_key,
                                label,
                            }),
                            false,
                            false,
                            false,
                            Some(leaf_val),
                        )),
                        AvlOp::Remove(_) => Ok((
                            Box::new(Node::Leaf {
                                key: leaf_key,
                                value: leaf_val.clone(),
                                next_leaf_key,
                                label,
                            }),
                            false,
                            false,
                            true,
                            Some(leaf_val),
                        )),
                        AvlOp::Insert(_, _) => {
                            Err("AVL Insert failed: key already exists in tree".into())
                        }
                    }
                } else {
                    if !(*key > leaf_key && *key < next_leaf_key) {
                        return Err("AVL proof mismatch: key outside leaf interval".into());
                    }
                    match op {
                        AvlOp::Lookup(_) => Ok((
                            Box::new(Node::Leaf {
                                key: leaf_key,
                                value: leaf_val,
                                next_leaf_key,
                                label,
                            }),
                            false,
                            false,
                            false,
                            None,
                        )),
                        AvlOp::Remove(_) => {
                            Err("AVL Remove failed: key does not exist in tree".into())
                        }
                        AvlOp::Insert(_, new_val) => {
                            let left_leaf = Box::new(Node::Leaf {
                                key: leaf_key,
                                value: leaf_val,
                                next_leaf_key: *key,
                                label: None,
                            });
                            let right_leaf = Box::new(Node::Leaf {
                                key: *key,
                                value: new_val.to_vec(),
                                next_leaf_key,
                                label: None,
                            });
                            let split = Node::make_internal(0, left_leaf, right_leaf)?;
                            Ok((split, true, true, false, None))
                        }
                    }
                }
            }
            Node::Internal {
                balance,
                left,
                right,
                label,
            } => {
                check_balance(balance)?;
                if self.next_direction_is_left()? {
                    let (new_left, changed, child_inc, to_delete, old_val) =
                        self.modify_helper(left, key, op, depth + 1)?;
                    if !changed {
                        return Ok((
                            Box::new(Node::Internal {
                                balance,
                                left: new_left,
                                right,
                                label,
                            }),
                            false,
                            false,
                            to_delete,
                            old_val,
                        ));
                    }
                    if child_inc && balance < 0 {
                        let nl_bal = new_left.internal_balance()?;
                        if nl_bal < 0 {
                            let (_, nl_left, nl_right) = new_left.into_internal()?;
                            let new_r = Node::make_internal(0, nl_right, right)?;
                            let rotated = Node::make_internal(0, nl_left, new_r)?;
                            Ok((rotated, true, false, false, old_val))
                        } else {
                            let rotated = double_right_rotate(new_left, right)?;
                            Ok((rotated, true, false, false, old_val))
                        }
                    } else {
                        let my_inc = child_inc && balance == 0;
                        let new_bal = if child_inc { balance - 1 } else { balance };
                        let updated = Node::make_internal(new_bal, new_left, right)?;
                        Ok((updated, true, my_inc, false, old_val))
                    }
                } else {
                    let (new_right, changed, child_inc, to_delete, old_val) =
                        self.modify_helper(right, key, op, depth + 1)?;
                    if !changed {
                        return Ok((
                            Box::new(Node::Internal {
                                balance,
                                left,
                                right: new_right,
                                label,
                            }),
                            false,
                            false,
                            to_delete,
                            old_val,
                        ));
                    }
                    if child_inc && balance > 0 {
                        let nr_bal = new_right.internal_balance()?;
                        if nr_bal > 0 {
                            let (_, nr_left, nr_right) = new_right.into_internal()?;
                            let new_r = Node::make_internal(0, left, nr_left)?;
                            let rotated = Node::make_internal(0, new_r, nr_right)?;
                            Ok((rotated, true, false, false, old_val))
                        } else {
                            let rotated = double_left_rotate(left, new_right)?;
                            Ok((rotated, true, false, false, old_val))
                        }
                    } else {
                        let my_inc = child_inc && balance == 0;
                        let new_bal = if child_inc { balance + 1 } else { balance };
                        let updated = Node::make_internal(new_bal, left, new_right)?;
                        Ok((updated, true, my_inc, false, old_val))
                    }
                }
            }
            Node::LabelOnly(_) => {
                Err("AVL proof malformed: reached LabelOnly node during traversal".into())
            }
        }
    }

    fn delete_helper(
        &mut self,
        node: Box<Node>,
        delete_max: bool,
        saved_leaf: &mut Option<([u8; 32], Vec<u8>)>,
        depth: usize,
    ) -> Result<(Box<Node>, bool), String> {
        if depth > 256 {
            return Err("ADProofs exceeded maximum recursion depth in delete".into());
        }
        let direction = if delete_max {
            1
        } else {
            self.replay_comparison()?
        };
        let (balance, left, right) = node.into_internal()?;

        if direction < 0 && left.is_leaf() {
            return Err("AVL delete malformed: stepped left into leaf before target".into());
        }

        if direction >= 0 && right.is_leaf() {
            let (right_key, right_val, right_next_key) = match *right {
                Node::Leaf {
                    key,
                    value,
                    next_leaf_key,
                    ..
                } => (key, value, next_leaf_key),
                _ => return Err("AVL delete internal error".into()),
            };
            if delete_max {
                *saved_leaf = Some((right_key, right_val));
                return Ok((left, true));
            } else {
                if direction != 0 {
                    return Err("AVL delete malformed: non-zero direction at right leaf".into());
                }
                let updated_left =
                    change_next_leaf_key_of_max_node(left, right_next_key, depth + 1)?;
                return Ok((updated_left, true));
            }
        }

        if direction == 0 && left.is_leaf() {
            let (left_key, left_val) = match *left {
                Node::Leaf { key, value, .. } => (key, value),
                _ => return Err("AVL delete internal error".into()),
            };
            let updated_right =
                change_key_and_value_of_min_node(right, left_key, left_val, depth + 1)?;
            return Ok((updated_right, true));
        }

        if direction <= 0 {
            let (new_left, child_dec) =
                self.delete_helper(left, direction == 0, saved_leaf, depth + 1)?;
            let new_right = if direction == 0 {
                let (sk, sv) = saved_leaf.take().ok_or_else(|| {
                    "AVL delete malformed: deleteMax did not yield replacement leaf".to_string()
                })?;
                change_key_and_value_of_min_node(right, sk, sv, depth + 1)?
            } else {
                right
            };

            if child_dec && balance > 0 {
                let (rc_bal, rc_left, rc_right) = new_right.into_internal()?;
                if rc_bal < 0 {
                    let right_rebuilt = Node::make_internal(rc_bal, rc_left, rc_right)?;
                    let rotated = double_left_rotate(new_left, right_rebuilt)?;
                    Ok((rotated, true))
                } else {
                    let new_left_child = Node::make_internal(1 - rc_bal, new_left, rc_left)?;
                    let new_rbal = rc_bal - 1;
                    let rotated = Node::make_internal(new_rbal, new_left_child, rc_right)?;
                    Ok((rotated, new_rbal == 0))
                }
            } else {
                let new_bal = if child_dec { balance + 1 } else { balance };
                let updated = Node::make_internal(new_bal, new_left, new_right)?;
                Ok((updated, child_dec && new_bal == 0))
            }
        } else {
            let (new_right, child_dec) =
                self.delete_helper(right, delete_max, saved_leaf, depth + 1)?;
            if child_dec && balance < 0 {
                let (lc_bal, lc_left, lc_right) = left.into_internal()?;
                if lc_bal > 0 {
                    let left_rebuilt = Node::make_internal(lc_bal, lc_left, lc_right)?;
                    let rotated = double_right_rotate(left_rebuilt, new_right)?;
                    Ok((rotated, true))
                } else {
                    let new_right_child =
                        Node::make_internal(-lc_bal - 1, lc_right, new_right)?;
                    let new_rbal = 1 + lc_bal;
                    let rotated = Node::make_internal(new_rbal, lc_left, new_right_child)?;
                    Ok((rotated, new_rbal == 0))
                }
            } else {
                let new_bal = if child_dec { balance - 1 } else { balance };
                let updated = Node::make_internal(new_bal, left, new_right)?;
                Ok((updated, child_dec && new_bal == 0))
            }
        }
    }
}

fn double_left_rotate(left_child: Box<Node>, right_child: Box<Node>) -> Result<Box<Node>, String> {
    let (_, rc_left, rc_right) = right_child.into_internal()?;
    let (nr_bal, nr_left, nr_right) = rc_left.into_internal()?;
    let (new_left_bal, new_right_bal) = match nr_bal {
        0 => (0i8, 0i8),
        -1 => (0i8, 1i8),
        1 => (-1i8, 0i8),
        other => return Err(format!("AVL double_left_rotate invalid balance {other}")),
    };
    let new_left = Node::make_internal(new_left_bal, left_child, nr_left)?;
    let new_right = Node::make_internal(new_right_bal, nr_right, rc_right)?;
    Node::make_internal(0, new_left, new_right)
}

fn double_right_rotate(left_child: Box<Node>, right_child: Box<Node>) -> Result<Box<Node>, String> {
    let (_, lc_left, lc_right) = left_child.into_internal()?;
    let (nr_bal, nr_left, nr_right) = lc_right.into_internal()?;
    let (new_left_bal, new_right_bal) = match nr_bal {
        0 => (0i8, 0i8),
        -1 => (0i8, 1i8),
        1 => (-1i8, 0i8),
        other => return Err(format!("AVL double_right_rotate invalid balance {other}")),
    };
    let new_left = Node::make_internal(new_left_bal, lc_left, nr_left)?;
    let new_right = Node::make_internal(new_right_bal, nr_right, right_child)?;
    Node::make_internal(0, new_left, new_right)
}

fn change_next_leaf_key_of_max_node(
    node: Box<Node>,
    next_leaf_key: [u8; 32],
    depth: usize,
) -> Result<Box<Node>, String> {
    if depth > 256 {
        return Err("ADProofs exceeded max depth in change_next_leaf_key_of_max_node".into());
    }
    match *node {
        Node::Leaf { key, value, .. } => Ok(Box::new(Node::Leaf {
            key,
            value,
            next_leaf_key,
            label: None,
        })),
        Node::Internal {
            balance,
            left,
            right,
            ..
        } => {
            let new_right = change_next_leaf_key_of_max_node(right, next_leaf_key, depth + 1)?;
            Node::make_internal(balance, left, new_right)
        }
        Node::LabelOnly(_) => {
            Err("AVL proof malformed: reached LabelOnly in change_next_leaf_key_of_max_node".into())
        }
    }
}

fn change_key_and_value_of_min_node(
    node: Box<Node>,
    new_key: [u8; 32],
    new_value: Vec<u8>,
    depth: usize,
) -> Result<Box<Node>, String> {
    if depth > 256 {
        return Err("ADProofs exceeded max depth in change_key_and_value_of_min_node".into());
    }
    match *node {
        Node::Leaf { next_leaf_key, .. } => Ok(Box::new(Node::Leaf {
            key: new_key,
            value: new_value,
            next_leaf_key,
            label: None,
        })),
        Node::Internal {
            balance,
            left,
            right,
            ..
        } => {
            let new_left =
                change_key_and_value_of_min_node(left, new_key, new_value, depth + 1)?;
            Node::make_internal(balance, new_left, right)
        }
        Node::LabelOnly(_) => {
            Err("AVL proof malformed: reached LabelOnly in change_key_and_value_of_min_node".into())
        }
    }
}
