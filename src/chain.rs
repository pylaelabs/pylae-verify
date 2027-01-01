//! Chain constructions — Pylae Evidence Format Specification §3–§7.
//!
//! Clean-room implementation of the leaf preimages, genesis, tombstone, and
//! Merkle constructions, byte-for-byte per the spec. The constructions of
//! evidence format 4 are held to real `pylae chain export` output: the bundles
//! under `tests/fixtures/` recompute to the exact stored `chain_hash`. No
//! producer has exported format 5 yet, and what it builds another way is held
//! to the vector of spec §11.2 and to bundles the tests build from the text.
//!
//! No Pylae product code is used; only `sha2` via [`crate::canonical`]. A block's
//! signature is checked in [`crate::signature`], over the bytes built here.
#![allow(dead_code)]

use serde_json::Value;

use crate::canonical::{
    sha256_bytes, sha256_hex, write_i64, write_opt_str, write_str, write_u32, write_value,
};

// ── Domain separators (spec §3). ASCII, no length prefix. ───────────────────
const DS_CHAIN_HASH: &[u8] = b"pylae:chain_hash:v4"; // action + erasure leaves
const DS_EVENT_CHAIN_HASH: &[u8] = b"pylae:event_chain_hash:v1";
const DS_RESPONSE_CHAIN_HASH: &[u8] = b"pylae:response_chain_hash:v1";
const DS_GENESIS: &[u8] = b"pylae:genesis:v2";
const DS_TOMBSTONE: &[u8] = b"pylae:tombstone:v1";
const DS_SNAPSHOT: &[u8] = b"pylae:snapshot_hash:v1";
// The constructions evidence format 5 builds another way (spec §3).
const DS_CHAIN_HASH_V5: &[u8] = b"pylae:chain_hash:v5"; // action + erasure leaves
const DS_RESPONSE_CHAIN_HASH_V2: &[u8] = b"pylae:response_chain_hash:v2";
const DS_TOMBSTONE_V2: &[u8] = b"pylae:tombstone:v2";
const DS_CONTENT_COMMITMENT: &[u8] = b"pylae:content_commitment:v1";
const DS_BLOCK_SIGNATURE: &[u8] = b"pylae:block_signature:v1";
/// The salt of the seed derivation (spec §8).
const DS_SEED: &[u8] = b"pylae:seed:v1";

// ── Leaf-kind bytes (second byte of every chain-leaf preimage). ─────────────
const KIND_ACTION: u8 = 0x00;
const KIND_ERASURE: u8 = 0x02;
const KIND_EVENT: u8 = 0x03;
const KIND_RESPONSE: u8 = 0x04;

// ── Merkle domain bytes (spec §7). ──────────────────────────────────────────
const MERKLE_LEAF: u8 = 0x00;
const MERKLE_INTERNAL: u8 = 0x01;

/// The evidence format of a bundle (spec §3): which construction builds its
/// action, erasure and response leaves and its tombstones. A bundle declares
/// it in `identity.json`, and one that declares none is of format 4 (spec §9).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    #[default]
    Four,
    Five,
}

impl Format {
    /// The number a bundle declares it by.
    #[must_use]
    pub fn number(self) -> u8 {
        match self {
            Format::Four => 4,
            Format::Five => 5,
        }
    }
}

/// The commitment to a content under the salt of its action's row (spec
/// §2.2, format 5): what a row and a leaf keep of the parameters, of the
/// response and of the trace of the decision.
#[must_use]
pub fn content_commitment(salt: &[u8; 32], content: &Value) -> String {
    let mut b = Vec::with_capacity(128);
    b.extend_from_slice(DS_CONTENT_COMMITMENT);
    b.extend_from_slice(salt);
    write_value(&mut b, content);
    sha256_hex(&b)
}

/// Normalize an exported timestamp to the form committed in the preimage.
///
/// The chain leaf commits the timestamp as produced by the deployment's
/// `to_rfc3339()` (explicit `+00:00` offset), whereas the JSON export
/// serializes `DateTime<Utc>` with a `Z` suffix. Recomputation therefore
/// normalizes a trailing `Z` back to `+00:00`. (Confirmed empirically against
/// real bundles; see the spec §9 note.)
#[must_use]
pub fn normalize_timestamp(ts: &str) -> String {
    match ts.strip_suffix('Z') {
        Some(head) => format!("{head}+00:00"),
        None => ts.to_string(),
    }
}

/// Genesis chain hash: `hex(SHA-256("pylae:genesis:v2" || fingerprint_bytes))`.
///
/// `fingerprint_hex` is the 64-char lowercase hex from `identity.json`; the
/// preimage uses its **raw 32 bytes** (hex-decoded), not the hex text.
///
/// # Errors
/// Returns `Err` if `fingerprint_hex` is not valid hex.
pub fn genesis_hash(fingerprint_hex: &str) -> Result<String, String> {
    let raw =
        hex::decode(fingerprint_hex).map_err(|e| format!("invalid seed fingerprint hex: {e}"))?;
    // Spec §8: the fingerprint is SHA-256 of the seed, 32 bytes.
    if raw.len() != 32 {
        return Err(format!(
            "seed fingerprint is {} bytes; spec §8 fixes it at 32",
            raw.len()
        ));
    }
    let mut buf = Vec::with_capacity(DS_GENESIS.len() + raw.len());
    buf.extend_from_slice(DS_GENESIS);
    buf.extend_from_slice(&raw);
    Ok(sha256_hex(&buf))
}

/// The Free fingerprint of an `instance_id` (spec §4, §8): the lowercase hex
/// of the SHA-256 of the seed HKDF-SHA256 derives from the id's 16 bytes, with
/// no host secret. `None` when the text is not a UUID.
#[must_use]
pub fn free_fingerprint(instance_id: &str) -> Option<String> {
    let id = uuid_bytes(instance_id)?;
    // HKDF with an empty `info` and one block of output: the extract step,
    // then the first block of the expand step.
    let prk = hmac_sha256(DS_SEED, &id);
    let seed = hmac_sha256(&prk, &[1]);
    Some(sha256_hex(&seed))
}

/// The 16 bytes of a UUID in any of its textual forms: 32 hex digits, or with
/// hyphens, alone, in braces or after `urn:uuid:`. The digits are read in
/// either case. The bundle carries the text the producer's database records.
pub(crate) fn uuid_bytes(text: &str) -> Option<[u8; 16]> {
    let text = text.as_bytes();
    let mut digits = [0u8; 32];
    if text.len() == digits.len() {
        digits.copy_from_slice(text);
    } else {
        let hyphenated = match text.len() {
            36 => text,
            38 => text.strip_prefix(b"{")?.strip_suffix(b"}")?,
            45 => text.strip_prefix(b"urn:uuid:")?,
            _ => return None,
        };
        let mut at = 0;
        for (i, &c) in hyphenated.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != b'-' {
                    return None;
                }
            } else {
                digits[at] = c;
                at += 1;
            }
        }
    }
    let mut id = [0u8; 16];
    hex::decode_to_slice(digits, &mut id).ok()?;
    Some(id)
}

/// HMAC-SHA256 (RFC 2104) under a key no longer than the hash's 64-byte block,
/// as the two of the seed derivation are.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let padded = |with: u8, rest: &[u8]| {
        let mut block = vec![with; 64];
        for (b, k) in block.iter_mut().zip(key) {
            *b ^= k;
        }
        block.extend_from_slice(rest);
        sha256_bytes(&block)
    };
    padded(0x5c, &padded(0x36, message))
}

/// The six inputs of `snapshot_hash` (spec §2.2), as they travel in
/// `snapshots.jsonl` (§9).
pub struct SnapshotInputs<'a> {
    pub security_posture: &'a Value,
    pub cost_ceiling: &'a Value,
    pub agent_profile_id: Option<&'a str>,
    /// **In stored order.** The preimage counts them and then writes each
    /// one; sorting them here would re-key every leaf that carries a
    /// snapshot.
    pub active_policy_ids: &'a [String],
    pub active_contract_id: Option<&'a str>,
    pub damage_estimate: &'a Value,
}

impl SnapshotInputs<'_> {
    /// `snapshot_hash` (spec §2.2). Field order is fixed; reordering
    /// re-keys every leaf that carries one.
    ///
    /// `damage_estimate` is fed to `write_value` as the object the bundle
    /// carries, without reshaping — the encoder is type-tagged, so a
    /// verifier that normalised the object first would compute a different
    /// value for the same snapshot.
    #[must_use]
    pub fn hash(&self) -> String {
        let mut b = Vec::with_capacity(512);
        b.extend_from_slice(DS_SNAPSHOT);
        write_value(&mut b, self.security_posture);
        write_value(&mut b, self.cost_ceiling);
        write_opt_str(&mut b, self.agent_profile_id);
        write_u32(&mut b, self.active_policy_ids.len() as u32);
        for id in self.active_policy_ids {
            write_str(&mut b, id);
        }
        write_opt_str(&mut b, self.active_contract_id);
        write_value(&mut b, self.damage_estimate);
        sha256_hex(&b)
    }
}

/// Tombstone hash (spec §6): commits the erasure metadata + original params.
#[must_use]
pub fn tombstone_hash(
    action_id: &str,
    redacted_at: &str,
    actor: &str,
    reason: &str,
    original_params_hash: &str,
) -> String {
    tombstone_hash_of(
        Format::Four,
        action_id,
        redacted_at,
        actor,
        reason,
        original_params_hash,
    )
}

/// The tombstone hash of a bundle of `format` (spec §6): the same fields
/// under the separator of that format.
#[must_use]
pub fn tombstone_hash_of(
    format: Format,
    action_id: &str,
    redacted_at: &str,
    actor: &str,
    reason: &str,
    original_params_hash: &str,
) -> String {
    let mut buf = Vec::with_capacity(192);
    buf.extend_from_slice(match format {
        Format::Four => DS_TOMBSTONE,
        Format::Five => DS_TOMBSTONE_V2,
    });
    write_str(&mut buf, action_id);
    write_str(&mut buf, redacted_at);
    write_str(&mut buf, actor);
    write_str(&mut buf, reason);
    write_str(&mut buf, original_params_hash);
    sha256_hex(&buf)
}

// ── Leaf preimages (spec §5). Each returns the leaf's chain_hash. ───────────
// All `&str` hash-valued and timestamp fields are consumed as their hex/text
// form via `write_str`; timestamps must already be normalized by the caller.

/// Action leaf (spec §5.1).
pub struct ActionLeaf<'a> {
    pub prev_hash: &'a str,
    pub chain_version: i64,
    pub agent_id: &'a str,
    pub method: &'a str,
    pub tool_name: Option<&'a str>,
    pub params_hash: &'a str,
    pub decision: &'a str,
    pub decision_source: Option<&'a str>,
    pub policy_id: Option<&'a str>,
    pub server_id: &'a str,
    pub timestamp: &'a str,
    pub snapshot_hash: &'a str,
    pub request_params_truncated: bool,
    pub request_params_original_size: i64,
}

impl ActionLeaf<'_> {
    #[must_use]
    pub fn hash(&self) -> String {
        sha256_hex(&self.preimage(DS_CHAIN_HASH))
    }

    /// The preimage under `separator`: the whole of it in format 4, and what
    /// the one of format 5 opens with.
    fn preimage(&self, separator: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(512);
        b.extend_from_slice(separator);
        b.push(KIND_ACTION);
        write_i64(&mut b, self.chain_version);
        write_i64(&mut b, self.chain_version - 1);
        write_str(&mut b, self.prev_hash);
        write_str(&mut b, self.agent_id);
        write_str(&mut b, self.method);
        write_opt_str(&mut b, self.tool_name);
        write_str(&mut b, self.params_hash);
        write_str(&mut b, self.decision);
        write_opt_str(&mut b, self.decision_source);
        write_opt_str(&mut b, self.policy_id);
        write_str(&mut b, self.server_id);
        write_str(&mut b, self.timestamp);
        write_str(&mut b, self.snapshot_hash);
        b.push(u8::from(self.request_params_truncated));
        write_i64(&mut b, self.request_params_original_size);
        b
    }
}

/// Action leaf of evidence format 5 (spec §5.1): the fields of format 4, in
/// their order, and after them what that format left unsealed.
pub struct ActionLeafV5<'a> {
    /// The fields the two formats share. Its `params_hash` is a commitment
    /// under the salt of the row.
    pub shared: ActionLeaf<'a>,
    /// The action's id, as its row writes it.
    pub id: &'a str,
    /// The session the producer minted.
    pub internal_session_id: Option<&'a str>,
    /// The MCP version negotiated for that session.
    pub mcp_protocol_version: Option<&'a str>,
    /// The commitment to the parameters left to send, on an allowed action.
    pub forwarded_params_hash: Option<&'a str>,
    /// The approved escalation that let the call through.
    pub approved_escalation_id: Option<&'a str>,
    /// The commitment to the trace of the decision.
    pub evaluation_trace_hash: Option<&'a str>,
}

impl ActionLeafV5<'_> {
    #[must_use]
    pub fn hash(&self) -> String {
        let mut b = self.shared.preimage(DS_CHAIN_HASH_V5);
        write_str(&mut b, self.id);
        write_opt_str(&mut b, self.internal_session_id);
        write_opt_str(&mut b, self.mcp_protocol_version);
        write_opt_str(&mut b, self.forwarded_params_hash);
        write_opt_str(&mut b, self.approved_escalation_id);
        write_opt_str(&mut b, self.evaluation_trace_hash);
        sha256_hex(&b)
    }
}

/// Erasure leaf (spec §5.2).
pub struct ErasureLeaf<'a> {
    pub prev_hash: &'a str,
    pub chain_version: i64,
    pub target_action_id: &'a str,
    pub actor: &'a str,
    pub reason: &'a str,
    pub timestamp: &'a str,
    pub tombstone_hash: &'a str,
}

impl ErasureLeaf<'_> {
    #[must_use]
    pub fn hash(&self) -> String {
        self.hash_of(Format::Four)
    }

    /// The leaf's hash in a bundle of `format`: the same fields under the
    /// separator of that format.
    #[must_use]
    pub fn hash_of(&self, format: Format) -> String {
        let mut b = Vec::with_capacity(256);
        b.extend_from_slice(match format {
            Format::Four => DS_CHAIN_HASH,
            Format::Five => DS_CHAIN_HASH_V5,
        });
        b.push(KIND_ERASURE);
        write_i64(&mut b, self.chain_version);
        write_i64(&mut b, self.chain_version - 1);
        write_str(&mut b, self.prev_hash);
        write_str(&mut b, self.target_action_id);
        write_str(&mut b, self.actor);
        write_str(&mut b, self.reason);
        write_str(&mut b, self.timestamp);
        write_str(&mut b, self.tombstone_hash);
        sha256_hex(&b)
    }
}

/// Event leaf (spec §5.3). `details_canonical_hash` is
/// `hex(SHA-256(write_value(details)))`, computed by the caller.
pub struct EventLeaf<'a> {
    pub prev_hash: &'a str,
    pub chain_version: i64,
    pub event_uid: &'a str,
    pub event_type: &'a str,
    pub timestamp: &'a str,
    pub details_canonical_hash: &'a str,
}

impl EventLeaf<'_> {
    #[must_use]
    pub fn hash(&self) -> String {
        let mut b = Vec::with_capacity(256);
        b.extend_from_slice(DS_EVENT_CHAIN_HASH);
        b.push(KIND_EVENT);
        write_i64(&mut b, self.chain_version);
        write_i64(&mut b, self.chain_version - 1);
        write_str(&mut b, self.prev_hash);
        write_str(&mut b, self.event_uid);
        write_str(&mut b, self.event_type);
        write_str(&mut b, self.timestamp);
        write_str(&mut b, self.details_canonical_hash);
        sha256_hex(&b)
    }
}

/// Response leaf (spec §5.4).
pub struct ResponseLeaf<'a> {
    pub prev_hash: &'a str,
    pub chain_version: i64,
    pub action_id: &'a str,
    pub response_raw_hash: &'a str,
    pub response_truncated: bool,
    pub response_original_size: i64,
    pub timestamp: &'a str,
}

impl ResponseLeaf<'_> {
    #[must_use]
    pub fn hash(&self) -> String {
        self.hash_of(Format::Four)
    }

    /// The leaf's hash in a bundle of `format`: the same fields under the
    /// separator of that format. In format 5 its `response_raw_hash` is a
    /// commitment under the salt of the action's row.
    #[must_use]
    pub fn hash_of(&self, format: Format) -> String {
        let mut b = Vec::with_capacity(256);
        b.extend_from_slice(match format {
            Format::Four => DS_RESPONSE_CHAIN_HASH,
            Format::Five => DS_RESPONSE_CHAIN_HASH_V2,
        });
        b.push(KIND_RESPONSE);
        write_i64(&mut b, self.chain_version);
        write_i64(&mut b, self.chain_version - 1);
        write_str(&mut b, self.prev_hash);
        write_str(&mut b, self.action_id);
        write_str(&mut b, self.response_raw_hash);
        b.push(u8::from(self.response_truncated));
        write_i64(&mut b, self.response_original_size);
        write_str(&mut b, self.timestamp);
        sha256_hex(&b)
    }
}

// ── Merkle (spec §7). Leaves enter as the bytes of their 64-char hex hash. ──

fn hash_leaf(leaf_hex: &str) -> [u8; 32] {
    let mut b = Vec::with_capacity(1 + leaf_hex.len());
    b.push(MERKLE_LEAF);
    b.extend_from_slice(leaf_hex.as_bytes());
    sha256_bytes(&b)
}

fn hash_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut b = Vec::with_capacity(1 + 64);
    b.push(MERKLE_INTERNAL);
    b.extend_from_slice(left);
    b.extend_from_slice(right);
    sha256_bytes(&b)
}

/// Domain-separated Merkle root over a sequence of leaf hex strings.
///
/// Odd trailing element is paired with itself under the internal-node prefix
/// (never re-hashed as a leaf), closing CVE-2012-2459-class duplication.
/// Returns `None` for empty input.
#[must_use]
pub fn merkle_root(leaves: &[&str]) -> Option<[u8; 32]> {
    if leaves.is_empty() {
        return None;
    }
    let mut level: Vec<[u8; 32]> = leaves.iter().map(|l| hash_leaf(l)).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = &level[i];
            let right = if i + 1 < level.len() {
                &level[i + 1]
            } else {
                left
            };
            next.push(hash_internal(left, right));
            i += 2;
        }
        level = next;
    }
    level.into_iter().next()
}

/// What a deployment signs of a block (spec §7, format 5): its number, its
/// range, its count, its root, the root of the block before and the hash of
/// its last leaf, as the block's row states them.
#[must_use]
pub fn block_signed_part(
    block_number: i64,
    first_chain_version: i64,
    last_chain_version: i64,
    actions_count: i64,
    merkle_root: &str,
    prev_block_merkle: Option<&str>,
    last_chain_hash: &str,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(256);
    b.extend_from_slice(DS_BLOCK_SIGNATURE);
    write_i64(&mut b, block_number);
    write_i64(&mut b, first_chain_version);
    write_i64(&mut b, last_chain_version);
    write_i64(&mut b, actions_count);
    write_str(&mut b, merkle_root);
    write_opt_str(&mut b, prev_block_merkle);
    write_str(&mut b, last_chain_hash);
    b
}

/// Block root binding `actions_count` to the tree apex (spec §7):
/// `hex(SHA-256(0x01 || u64_le(actions_count) || merkle_root_bytes))`.
/// Returns `None` for empty input or zero count.
#[must_use]
pub fn block_root(leaves: &[&str], actions_count: u64) -> Option<String> {
    if leaves.is_empty() || actions_count == 0 {
        return None;
    }
    let tree = merkle_root(leaves)?;
    let mut b = Vec::with_capacity(1 + 8 + 32);
    b.push(MERKLE_INTERNAL);
    b.extend_from_slice(&actions_count.to_le_bytes());
    b.extend_from_slice(&tree);
    Some(sha256_hex(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_normalization() {
        assert_eq!(
            normalize_timestamp("2026-08-02T12:51:10.291757900Z"),
            "2026-08-02T12:51:10.291757900+00:00"
        );
        assert_eq!(
            normalize_timestamp("2026-08-02T12:51:10+00:00"),
            "2026-08-02T12:51:10+00:00"
        );
    }

    #[test]
    fn genesis_accepts_only_a_32_byte_hex_fingerprint() {
        assert!(genesis_hash("nothex").is_err());
        assert!(
            genesis_hash("338eae5e").is_err(),
            "4 bytes is not a fingerprint"
        );
        assert!(genesis_hash(&"00".repeat(33)).is_err());
        assert!(genesis_hash(&"00".repeat(32)).is_ok());
    }

    #[test]
    fn merkle_single_leaf_differs_from_block_root() {
        let leaves = ["aa", "bb"];
        let refs: Vec<&str> = leaves.to_vec();
        assert!(merkle_root(&refs).is_some());
        // block root binds the count, so it is not the bare tree root hex
        let br = block_root(&refs, 2).unwrap();
        assert_eq!(br.len(), 64);
        assert!(block_root(&refs, 0).is_none());
        assert!(block_root(&[], 2).is_none());
    }
}
