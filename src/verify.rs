//! Verification driver — Pylae Evidence Format Specification §10.
//!
//! Level 1 (STRUCTURAL, keyless): recompute every leaf, check the hash-linked
//! chain back to genesis, recompute every Merkle block root, enforce tombstone
//! consistency, resolve content-addressed config anchors, and verify the
//! bundle manifest. Level 2 (ATTRIBUTION) is seed-keyed and out of scope — it
//! is always reported as skipped.
//!
//! Which construction builds a leaf is the bundle's evidence format, the one
//! `identity.json` declares (spec §3, §9): format 4 is read as it always was,
//! and format 5 by its own constructions, with the checks it adds. With the
//! public key of the deployment, the signatures the blocks of format 5 carry
//! are checked too ([`verify_with_key`], spec §7): that is no part of Level 1,
//! which stays keyless.
//!
//! Three outcomes of Level 1 ([`Outcome`]). Any leaf/Merkle/tombstone/manifest mismatch or
//! config resolution failure is a discrepancy, and structural verification
//! fails. A slot no leaf holds is not one: at Level 1 it is a **gap** (spec
//! §10), which this level reports and does not thread linkage through, and
//! which only Level 2 can tell explained from unexplained. A bundle whose
//! only problem is gaps is therefore neither passed nor failed.
//!
//! The report also carries [`Report::allowed_actions`], which checks nothing:
//! it says which records the rows hold beside each allowed action.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::Value;

use crate::bundle::{ActionRow, BlockRow, Bundle, ErasureRow, EventRow, SnapshotRow};
use crate::canonical::{canonical_json, canonical_params_hash, canonical_value_hash, sha256_hex};
use crate::chain::{
    block_root, block_signed_part, content_commitment, free_fingerprint, genesis_hash,
    normalize_timestamp, tombstone_hash_of, uuid_bytes, ActionLeaf, ActionLeafV5, ErasureLeaf,
    EventLeaf, Format, ResponseLeaf, SnapshotInputs,
};
use crate::records::{beside_allowed_actions, AllowedActions};
use crate::signature::PublicKey;

/// The highest slot and the highest block number a chain writes: 2^53 − 1,
/// the largest integer every JSON reader holds exactly, far past any slot a
/// deployment stamps. With 1, the bounds of every slot and block number this
/// verifier takes from a row. A value outside them is reported and is never
/// used as a bound of what to read.
pub const DOMAIN_MAX: i64 = (1 << 53) - 1;

#[derive(Default)]
pub struct Report {
    /// The evidence format the bundle was read as (spec §9).
    pub format: Format,
    pub genesis_error: Option<String>,
    /// The chain is read from the Free fingerprint of the bundle's own
    /// `instance_id`, and not from the declared one (spec §4).
    pub began_on_free: Option<BeganOnFree>,
    pub manifest_problems: Vec<String>,
    pub leaf_count: usize,
    /// `leaf_count` by class: they add up to it.
    pub leaves_by_class: LeavesByClass,
    pub leaf_mismatches: Vec<String>,
    /// Leaves the walk could not recompute because no predecessor hash was
    /// available. Kept apart from `leaf_mismatches`: nothing was found wrong
    /// with them, but nothing was checked either, and the leaf-recomputation
    /// line must not claim otherwise.
    pub leaves_not_recomputed: Vec<String>,
    /// Slots no leaf holds, each named by the leaf after it: gaps at Level 1
    /// (spec §10), never threaded and never a discrepancy by themselves.
    pub linkage_gaps: Vec<String>,
    pub block_count: usize,
    pub block_problems: Vec<String>,
    /// Report-only lines about the blocks, such as a file out of order.
    pub block_notes: Vec<String>,
    /// Sealed blocks with a slot of their range no leaf holds: not intact,
    /// and their roots not judged, since whether the lost leaf entered the
    /// root the evidence does not say. Gaps at Level 1 (spec §10).
    pub blocks_short_of_a_leaf: Vec<i64>,
    pub tombstone_count: usize,
    pub tombstone_problems: Vec<String>,
    /// Report-only lines about erased rows, such as a column an older
    /// producer did not clear (spec §6).
    pub erasure_notes: Vec<String>,
    pub snapshot_count: usize,
    pub snapshot_problems: Vec<String>,
    /// Distinct content hashes the chain says a complete archive would
    /// hold (spec §9.2). Not the same as `config_resolved`, which counts
    /// rows that re-derived: an archive can be fully self-consistent and
    /// still be missing what the chain anchored.
    pub config_anchors: usize,
    /// Of `config_anchors`, how many have no row in the archive.
    pub config_anchors_without_row: usize,
    pub config_resolved: usize,
    pub config_unresolved: Vec<String>, // report-only limitations (e.g. manifest kind)
    pub config_problems: Vec<String>,   // genuine resolution failures (tamper)
    /// Level 1's MAY (spec §10): leaves next to a slot no leaf holds that the
    /// values a claim states for the slot locate — the leaf before, held to
    /// the claim's `prev_hash`, or the leaf after, recomputed against its
    /// stamp. Claims are read without their signatures, so this never passes
    /// or fails anything: it says where to look.
    pub located: Vec<i64>,
    /// Report-only lines about the claims Level 1 reads.
    pub claim_notes: Vec<String>,
    /// The allowed actions, by the records the rows hold beside each (spec
    /// §10). Report-only: neither [`Report::discrepancies`] nor
    /// [`Report::outcome`] reads it.
    pub allowed_actions: AllowedActions,
    /// How many blocks carry a signature, in a bundle of format 5 (spec §7).
    /// Format 4 has none.
    pub signed_blocks: usize,
    /// What the public key given found of those signatures. `None` without a
    /// key: no signature is then judged.
    pub signatures: Option<Signatures>,
}

/// What a public key says of the signatures the blocks carry (spec §7).
#[derive(Debug, Default)]
pub struct Signatures {
    /// How many blocks carry a signature, and how many of those verify.
    pub carried: usize,
    pub verified: usize,
    /// A signature that does not verify with the key, and a block with none
    /// after one that carries one: discrepancies, each naming its block.
    pub problems: Vec<String>,
    /// The blocks with no signature before the first that carries one.
    pub notes: Vec<String>,
    /// The slots of the leaves a signature that verifies covers, in runs, and
    /// those of every other leaf.
    pub covered: Vec<(i64, i64)>,
    pub uncovered: Vec<(i64, i64)>,
}

/// Why a chain is read from the Free fingerprint: the record of the move from
/// it to the declared one, and what the walk found of the two leaves that
/// reading rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeganOnFree {
    /// The highest slot that holds such a record.
    pub slot: i64,
    /// The record's leaf recomputed, and no other row claims its slot.
    pub record_recomputed: bool,
    /// The first leaf recomputed, and so links to the Free genesis, and no
    /// other row claims its slot.
    pub first_leaf_recomputed: bool,
}

/// The leaves placed, by class: one per slot, so they add up to
/// [`Report::leaf_count`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LeavesByClass {
    pub actions: usize,
    pub responses: usize,
    pub erasures: usize,
    pub events: usize,
}

/// What Level 1 concludes about a bundle, and what a public key adds to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Every keyless check holds, and every slot from genesis to the last
    /// leaf holds a leaf.
    Ok,
    /// No check found a discrepancy, and slots no leaf holds leave linkage
    /// unproven across them. Neither passed nor failed: whether something
    /// explains each gap is a Level 2 question (spec §10).
    Gaps,
    /// A check found a discrepancy.
    Failed,
    /// Only with a public key: no check found a discrepancy, and no block
    /// carries a signature, so nothing was checked against the key. It goes
    /// before [`Outcome::Gaps`], which the report then names too.
    Unsigned,
}

impl Report {
    /// Structural verification passes only if every keyless check holds.
    /// Config *unresolved* items are report-only (spec §9.2) and do not gate;
    /// config *problems* (a row that no longer re-hashes to its own address) do.
    ///
    /// Snapshot problems gate for the reason §2.2 gives: the action leaf
    /// commits to the snapshot *hash*, so a producer-side change to one of
    /// its inputs recomputes clean at every other level. This is the only
    /// check that sees it.
    #[must_use]
    pub fn structural_passed(&self) -> bool {
        self.outcome() == Outcome::Ok
    }

    /// The discrepancies found, gaps aside: Level 1's, and those of the
    /// signatures when a key was given.
    #[must_use]
    pub fn discrepancies(&self) -> usize {
        let of_signatures = self.signatures.as_ref().map_or(0, |s| s.problems.len());
        self.structural_discrepancies() + of_signatures
    }

    /// The discrepancies Level 1 found.
    fn structural_discrepancies(&self) -> usize {
        self.manifest_problems.len()
            + self.leaf_mismatches.len()
            + self.block_problems.len()
            + self.tombstone_problems.len()
            + self.snapshot_problems.len()
            + self.config_problems.len()
            + usize::from(self.genesis_error.is_some())
    }

    /// What the run concludes: Level 1's conclusion and, with a key, what the
    /// signatures add to it. A discrepancy of either fails it; with none, a
    /// bundle no block of which carries a signature was not checked against
    /// the key, which goes before its gaps.
    #[must_use]
    pub fn outcome(&self) -> Outcome {
        match (self.level_one(), &self.signatures) {
            (Outcome::Failed, _) | (_, None) => self.level_one(),
            (_, Some(signatures)) if !signatures.problems.is_empty() => Outcome::Failed,
            (_, Some(signatures)) if signatures.carried == 0 => Outcome::Unsigned,
            (level_one, Some(_)) => level_one,
        }
    }

    /// What Level 1 concludes: a discrepancy fails it; otherwise gaps leave
    /// it neither passed nor failed; otherwise it passes.
    #[must_use]
    pub fn level_one(&self) -> Outcome {
        if self.structural_discrepancies() > 0 {
            Outcome::Failed
        } else if !self.linkage_gaps.is_empty() || !self.blocks_short_of_a_leaf.is_empty() {
            Outcome::Gaps
        } else if !self.leaves_not_recomputed.is_empty() {
            // A leaf nothing explains leaving unchecked: not a gap's.
            Outcome::Failed
        } else {
            Outcome::Ok
        }
    }
}

/// A chain leaf, borrowing its source row.
enum Leaf<'b> {
    Action(&'b ActionRow),
    Erasure(&'b ErasureRow),
    Event(&'b EventRow),
    Response(&'b ActionRow),
}

impl<'b> Leaf<'b> {
    fn stored_hash(&self) -> Option<&'b str> {
        match self {
            Leaf::Action(a) => a.chain_hash.as_deref(),
            Leaf::Erasure(e) => Some(&e.chain_hash),
            Leaf::Event(e) => e.chain_hash.as_deref(),
            Leaf::Response(a) => a.response_chain_hash.as_deref(),
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            Leaf::Action(_) => "action",
            Leaf::Erasure(_) => "erasure",
            Leaf::Event(_) => "event",
            Leaf::Response(_) => "response",
        }
    }
    /// Whether the row carries everything its preimage folds besides the
    /// predecessor: an event row without its uid does not.
    fn recomputable(&self) -> bool {
        !matches!(self, Leaf::Event(e) if e.event_uid.is_none())
    }
}

/// Whether `v` is a slot or a block number a chain writes.
pub(crate) fn in_domain(v: i64) -> bool {
    (1..=DOMAIN_MAX).contains(&v)
}

/// Place `leaf` in its slot: reported instead when the slot is out of the
/// domain, and recorded as doubled when another leaf holds it already.
fn place<'b>(
    index: &mut BTreeMap<i64, Leaf<'b>>,
    doubled: &mut BTreeSet<i64>,
    r: &mut Report,
    cv: i64,
    leaf: Leaf<'b>,
    duplicate: &str,
) {
    if !in_domain(cv) {
        r.leaf_mismatches.push(format!(
            "chain_version {cv} ({}): outside the domain of a slot, 1 to {DOMAIN_MAX}",
            leaf.kind()
        ));
        return;
    }
    if index.insert(cv, leaf).is_some() {
        doubled.insert(cv);
        r.leaf_mismatches
            .push(format!("chain_version {cv}: {duplicate}"));
    }
}

/// The event type that records the move of a deployment from Free to Pro.
const IDENTITY_UPGRADED: &str = "chain.identity_upgraded";

/// The fingerprint the chain is read from (spec §4), and the slot of the
/// record that says so when it is not the declared one.
///
/// It is the Free fingerprint of the bundle's own `instance_id` when a leaf
/// records the move from it to `declared`, and `declared` in every other case.
/// The Free one is computed here and only compared with the record's: a record
/// decides which of the two it is, never its value. Whether the record's leaf
/// holds is the walk's to find, like any leaf's: an altered one fails the
/// bundle, and one after an empty slot leaves it with a gap.
fn beginning(b: &Bundle, declared: &str) -> (String, Option<i64>) {
    let free = b
        .identity
        .instance_id
        .as_deref()
        .and_then(free_fingerprint)
        .filter(|free| !free.eq_ignore_ascii_case(declared));
    if let Some(free) = free {
        let names = |e: &EventRow, field: &str, fingerprint: &str| {
            e.details.get(field).and_then(Value::as_str) == Some(fingerprint)
        };
        let slot = b
            .events
            .iter()
            .filter(|e| {
                e.event_type == IDENTITY_UPGRADED
                    && in_domain(e.chain_version)
                    && names(e, "old_fingerprint", &free)
                    && names(e, "new_fingerprint", declared)
            })
            .map(|e| e.chain_version)
            .max();
        if slot.is_some() {
            return (free, slot);
        }
    }
    (declared.to_string(), None)
}

pub fn verify(b: &Bundle) -> Report {
    verify_with_key(b, None)
}

/// [`verify`], and with `key`, the public key of the bundle's deployment got
/// by another way, what the signatures of its blocks say (spec §7).
pub fn verify_with_key(b: &Bundle, key: Option<&PublicKey>) -> Report {
    let format = b.format;
    // ── MANIFEST integrity (spec §9.1) ─────────────────────────────────────
    let mut r = Report {
        format,
        manifest_problems: b.verify_manifest(),
        allowed_actions: beside_allowed_actions(b),
        ..Default::default()
    };

    // ── Genesis (spec §4) ──────────────────────────────────────────────────
    // The declared fingerprint has to be one, wherever the chain began.
    let mut move_recorded_at: Option<i64> = None;
    let genesis = match b.identity.stored_seed_fingerprint.as_deref() {
        Some(declared) => match genesis_hash(declared).and_then(|_| {
            let (fingerprint, slot) = beginning(b, declared);
            move_recorded_at = slot;
            genesis_hash(&fingerprint)
        }) {
            Ok(g) => Some(g),
            Err(e) => {
                r.genesis_error = Some(e);
                None
            }
        },
        None => {
            r.genesis_error = Some("identity.json has no stored_seed_fingerprint".into());
            None
        }
    };

    // ── Index leaves by chain_version; detect collisions ───────────────────
    let mut index: BTreeMap<i64, Leaf> = BTreeMap::new();
    // Slots two leaves claim. Neither leaf is what a block's last_chain_hash
    // is held to (spec §7): the collision is the finding.
    let mut doubled: BTreeSet<i64> = BTreeSet::new();

    // Erasure lookup by the action it targets (tombstone resolution, spec §6).
    let era_by_target: HashMap<&str, &ErasureRow> = b
        .erasures
        .iter()
        .map(|e| (e.target_action_id.as_str(), e))
        .collect();

    let mut seen_action_ids: HashSet<&str> = HashSet::new();
    for a in &b.actions {
        // Every lookup below keys actions by `id` (tombstones, snapshots);
        // two rows under one id would let those lookups answer for either.
        if !seen_action_ids.insert(a.id.as_str()) {
            r.leaf_mismatches.push(format!(
                "action {}: two rows in actions.jsonl share this id",
                a.id
            ));
        }
        // A row with neither slot holds no leaf at all, which no producer
        // writes (spec §9): reported, never passed over.
        if a.chain_version.is_none() && a.response_chain_version.is_none() {
            r.leaf_mismatches.push(format!(
                "action {}: holds no leaf, neither its own slot nor a response's (spec §9)",
                a.id
            ));
        }
        // Format 5: the session a row names beside the one its leaf seals is
        // that same session (spec §9).
        if format == Format::Five && a.chain_version.is_some() && !names_its_own_session(a) {
            r.leaf_mismatches.push(format!(
                "action {}: session_id names another session than internal_session_id, the \
                 one its leaf seals (spec §9)",
                a.id
            ));
        }
        // Format 5: an action that is not erased carries its salt, whatever it
        // holds. The leaf may still recompute, when it was truncated, and one
        // after an empty slot is not recomputed at all. A marker no erasure
        // leaf goes with does not make it an erased one (spec §6).
        if format == Format::Five
            && a.chain_version.is_some()
            && (a.redacted_marker_hash.is_none() || !era_by_target.contains_key(a.id.as_str()))
            && salt_of(a).is_none()
        {
            r.leaf_mismatches.push(format!(
                "action {}: not erased, and carries no {SALT} of 32 bytes in hex (spec §9)",
                a.id
            ));
        }
        // A row without its slot holds no action leaf: its only leaf is its
        // response, placed below (spec §9).
        if let Some(cv) = a.chain_version {
            place(
                &mut index,
                &mut doubled,
                &mut r,
                cv,
                Leaf::Action(a),
                "duplicate leaf",
            );
        }
        if let Some(rcv) = a.response_chain_version {
            place(
                &mut index,
                &mut doubled,
                &mut r,
                rcv,
                Leaf::Response(a),
                "duplicate response leaf",
            );
        }
    }
    for e in &b.erasures {
        place(
            &mut index,
            &mut doubled,
            &mut r,
            e.chain_version,
            Leaf::Erasure(e),
            "duplicate leaf",
        );
    }
    for e in &b.events {
        place(
            &mut index,
            &mut doubled,
            &mut r,
            e.chain_version,
            Leaf::Event(e),
            "duplicate leaf",
        );
    }
    r.leaf_count = index.len();
    // By class, over the leaves placed: one per slot, so the four add up to
    // `leaf_count` even where two leaves claim a slot.
    for leaf in index.values() {
        match leaf {
            Leaf::Action(_) => r.leaves_by_class.actions += 1,
            Leaf::Response(_) => r.leaves_by_class.responses += 1,
            Leaf::Erasure(_) => r.leaves_by_class.erasures += 1,
            Leaf::Event(_) => r.leaves_by_class.events += 1,
        }
    }

    // ── What the bundle says of itself twice (spec §9) ─────────────────────
    // The manifest and identity.json name one producer; the report prints
    // the manifest's, which is the one the erasure rule judges by.
    if b.identity.tool_version != b.manifest.tool_version {
        r.manifest_problems.push(format!(
            "MANIFEST.json and identity.json name different producer versions, {:?} and {:?} \
             (spec §9)",
            b.manifest.tool_version, b.identity.tool_version
        ));
    }

    // Stored hash by version, for O(1) predecessor lookup during the walk.
    let stored_by_cv: HashMap<i64, &str> = index
        .iter()
        .filter_map(|(cv, l)| l.stored_hash().map(|h| (*cv, h)))
        .collect();

    // ── Chain walk: recompute every leaf and check linkage (spec §5, §10) ──
    // The slots whose leaf recomputed: a claim is read only from one of them.
    let mut recomputed_clean: BTreeSet<i64> = BTreeSet::new();
    for (&cv, leaf) in &index {
        let stored = match leaf.stored_hash() {
            Some(h) => h,
            None => {
                r.leaf_mismatches.push(format!(
                    "chain_version {cv} ({}): missing chain_hash",
                    leaf.kind()
                ));
                continue;
            }
        };
        if !leaf.recomputable() {
            r.leaf_mismatches.push(format!(
                "chain_version {cv} ({}): missing event_uid",
                leaf.kind()
            ));
            continue;
        }
        let prev: &str = if cv == 1 {
            match genesis.as_deref() {
                Some(g) => g,
                None => {
                    // The genesis error is recorded on its own line; this
                    // records that the first leaf was therefore not checked.
                    r.leaves_not_recomputed.push(format!(
                        "chain_version 1 ({}): no genesis hash",
                        leaf.kind()
                    ));
                    continue;
                }
            }
        } else {
            match stored_by_cv.get(&(cv - 1)) {
                Some(h) => h,
                // A row holds the slot before, with no hash to chain onto:
                // that row is the finding, and this slot is not a gap's.
                None if index.contains_key(&(cv - 1)) => {
                    r.leaves_not_recomputed.push(format!(
                        "chain_version {cv} ({}): the leaf at {} has no chain_hash",
                        leaf.kind(),
                        cv - 1
                    ));
                    continue;
                }
                None => {
                    r.linkage_gaps
                        .push(format!("chain_version {cv}: no predecessor at {}", cv - 1));
                    r.leaves_not_recomputed.push(format!(
                        "chain_version {cv} ({}): no predecessor at {}",
                        leaf.kind(),
                        cv - 1
                    ));
                    continue;
                }
            }
        };

        match recompute_leaf(format, leaf, prev, &era_by_target, &mut r) {
            Ok(recomputed) if recomputed == stored => {
                recomputed_clean.insert(cv);
            }
            Ok(_) => r.leaf_mismatches.push(format!(
                "chain_version {cv} ({}): recomputed hash != stored",
                leaf.kind()
            )),
            // The row cannot feed the leaf's preimage: no hash of it is the
            // stored one.
            Err(why) => r.leaf_mismatches.push(format!(
                "chain_version {cv} ({}): recomputed hash != stored ({why})",
                leaf.kind()
            )),
        }
    }

    // A slot two leaves claim is a finding, and says of neither that it holds.
    let holds = |slot: i64| recomputed_clean.contains(&slot) && !doubled.contains(&slot);
    r.began_on_free = move_recorded_at.map(|slot| BeganOnFree {
        slot,
        record_recomputed: holds(slot),
        first_leaf_recomputed: holds(1),
    });

    // ── Level 1's MAY (spec §10): what claims locate around a gap ──────────
    let witnesses = level_one_witnesses(&b.events, &recomputed_clean, &mut r);
    let mut located: BTreeSet<i64> = BTreeSet::new();
    for (&slot, witness) in &witnesses {
        if index.contains_key(&slot) {
            continue;
        }
        if let (Some(prev), Some(before)) = (&witness.prev, stored_by_cv.get(&(slot - 1))) {
            if *before != prev.as_str() {
                located.insert(slot - 1);
            }
        }
        if let Some(next) = slot.checked_add(1) {
            if let (Some(after), Some(stored)) = (index.get(&next), stored_by_cv.get(&next)) {
                let recomputed = |r: &mut Report| {
                    recompute_leaf(format, after, &witness.stamp, &era_by_target, r)
                };
                if after.recomputable() && recomputed(&mut r).ok().as_deref() != Some(*stored) {
                    located.insert(next);
                }
            }
        }
    }
    r.located = located.into_iter().collect();
    if !r.located.is_empty() {
        r.claim_notes.push(format!(
            "leaves next to a slot no leaf holds that the values a claim states for the slot \
             locate: {} (claims are read without their signatures, which Level 1 does not \
             check: the slot stays a gap, and this says where to look)",
            r.located
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    // ── Tombstone consistency (spec §6) ────────────────────────────────────
    r.tombstone_count = b.erasures.len();
    let action_by_id: HashMap<&str, &ActionRow> =
        b.actions.iter().map(|a| (a.id.as_str(), a)).collect();
    for e in &b.erasures {
        let recomputed = recomputed_tombstone(format, e);
        if recomputed != e.tombstone_hash {
            r.tombstone_problems.push(format!(
                "erasure of {}: tombstone_hash does not recompute",
                e.target_action_id
            ));
        }
        // An erasure whose action holds no leaf, neither its own slot nor a
        // response's, finds no row: the bundle carries none for it (spec §9).
        if let Some(a) = action_by_id.get(e.target_action_id.as_str()) {
            match a.redacted_marker_hash.as_deref() {
                Some(m) if m == recomputed => {}
                Some(_) => r.tombstone_problems.push(format!(
                    "action {}: redacted_marker_hash != recomputed tombstone",
                    e.target_action_id
                )),
                None => r.tombstone_problems.push(format!(
                    "action {}: erased but carries no redacted_marker_hash",
                    e.target_action_id
                )),
            }
        }
    }
    // What an erased row still carries (spec §6: a partial erasure MUST be
    // surfaced). Judged against the producer that exported the bundle,
    // which may be later than the one that erased: a column an older
    // producer did not clear is a note when the exporter predates clearing
    // it, and a failure otherwise.
    let exporter = version_triple(&b.manifest.tool_version);
    for a in b
        .actions
        .iter()
        .filter(|a| a.redacted_marker_hash.is_some())
    {
        let carried: Vec<(&str, [u64; 3])> = cleared_by_erasure(format)
            .filter(|(column, _)| cleared_column(a, column).is_some())
            .collect();
        if carried.is_empty() {
            continue;
        }
        let columns = carried
            .iter()
            .map(|(column, _)| *column)
            .collect::<Vec<_>>()
            .join(", ");
        if carried
            .iter()
            .all(|(_, since)| exporter.is_some_and(|v| v < *since))
        {
            r.erasure_notes.push(format!(
                "action {}: erased, and still carries {columns}, which Pylae {} — the version \
                 that exported this bundle — did not clear on erasure (spec §6): reported, \
                 not a failure",
                a.id, b.manifest.tool_version
            ));
        } else {
            r.tombstone_problems.push(format!(
                "action {}: erased, and still carries {columns} (spec §6: a partial erasure)",
                a.id
            ));
        }
    }

    // ── Snapshots (spec §2.2 + §9) ─────────────────────────────────────────
    //
    // The action leaf commits to `snapshot_hash`, never to the values behind
    // it, so every other Level 1 check passes over a snapshot whose inputs
    // were edited to keep the same recorded hash. Recomputing from
    // `snapshots.jsonl` is what sees it — and the file has to be there for
    // the recomputation to exist at all, which is why §9 makes a committed
    // hash with no row an invariant violation rather than an absent
    // snapshot.
    r.snapshot_count = b.snapshots.len();
    let mut snapshot_by_action: HashMap<&str, &SnapshotRow> = HashMap::new();
    for s in &b.snapshots {
        if snapshot_by_action.insert(s.action_id.as_str(), s).is_some() {
            r.snapshot_problems.push(format!(
                "action {}: two rows in snapshots.jsonl claim the same action",
                s.action_id
            ));
        }
    }
    for a in &b.actions {
        let committed = a.snapshot_hash.as_deref().unwrap_or("");
        match (committed.is_empty(), snapshot_by_action.get(a.id.as_str())) {
            // The ordinary case: no snapshot was bound, the leaf carries
            // the empty sentinel, and no row exists.
            (true, None) => {}
            (true, Some(_)) => r.snapshot_problems.push(format!(
                "action {}: ships a snapshot row but its leaf commits the empty hash \
                 (spec §9: a row appears if and only if the action carried a snapshot)",
                a.id
            )),
            (false, None) => r.snapshot_problems.push(format!(
                "action {}: commits snapshot {} and ships no row — the producer published \
                 a commitment whose inputs the recipient does not hold",
                a.id,
                short(committed)
            )),
            (false, Some(s)) => {
                let recomputed = SnapshotInputs {
                    security_posture: &s.security_posture,
                    cost_ceiling: &s.cost_ceiling,
                    agent_profile_id: s.agent_profile_id.as_deref(),
                    active_policy_ids: &s.active_policy_ids,
                    active_contract_id: s.active_contract_id.as_deref(),
                    damage_estimate: &s.damage_estimate,
                }
                .hash();
                if recomputed != committed {
                    r.snapshot_problems.push(format!(
                        "action {}: snapshot inputs recompute to {} but the leaf commits {}",
                        a.id,
                        short(&recomputed),
                        short(committed)
                    ));
                } else if s.snapshot_hash != committed {
                    // The row's own hash column contradicts the leaf even
                    // though the inputs reproduce the leaf. Reported
                    // separately: nothing is forged, but the bundle carries
                    // two answers and a reader could believe either.
                    r.snapshot_problems.push(format!(
                        "action {}: snapshots.jsonl records {} where the leaf commits {}",
                        a.id,
                        short(&s.snapshot_hash),
                        short(committed)
                    ));
                }
            }
        }
    }

    // Spec §9: a snapshot row appears if and only if its action carried a
    // snapshot. The loop above walks actions, so a row naming no action at
    // all is only visible from this side.
    let action_ids: HashSet<&str> = b.actions.iter().map(|a| a.id.as_str()).collect();
    for s in &b.snapshots {
        if !action_ids.contains(s.action_id.as_str()) {
            r.snapshot_problems.push(format!(
                "snapshots.jsonl: row for action {} which no row of actions.jsonl holds",
                s.action_id
            ));
        }
    }

    // ── Merkle blocks (spec §7) ────────────────────────────────────────────
    //
    // Every value of a header is the producer's word. None of them is a bound
    // of what to read: a block's leaves are the rows its range holds, read
    // by row, so a forged range costs what the bundle's rows do.
    r.block_count = b.blocks.len();
    let mut numbers: BTreeMap<i64, usize> = BTreeMap::new();
    for bl in &b.blocks {
        *numbers.entry(bl.block_number).or_insert(0) += 1;
    }
    for (number, times) in &numbers {
        if *times > 1 {
            r.block_problems.push(format!(
                "block {number}: block_number appears {times} times in blocks.jsonl"
            ));
        }
    }
    if b.blocks
        .windows(2)
        .any(|pair| pair[0].block_number > pair[1].block_number)
    {
        r.block_notes.push(
            "blocks.jsonl is not in ascending block_number order (spec §9 has the producer \
             write it unique and ascending): verified in that order"
                .to_string(),
        );
    }
    let mut blocks: Vec<&BlockRow> = b.blocks.iter().collect();
    blocks.sort_by_key(|bl| bl.block_number);
    let mut prev_merkle: Option<&str> = None;
    for bl in &blocks {
        if header_out_of_domain(bl) {
            r.block_problems.push(format!(
                "block {}: its header holds a block number or a slot outside 1 to \
                 {DOMAIN_MAX}, or a range that ends before it starts: nothing in the bundle \
                 is held to it",
                bl.block_number
            ));
        } else {
            let (first, last) = (bl.first_chain_version, bl.last_chain_version);
            let span = last - first + 1;
            if bl.actions_count < 1 || bl.actions_count > span {
                r.block_problems.push(format!(
                    "block {}: its header claims {} leaves over a range of {span} slot(s)",
                    bl.block_number, bl.actions_count
                ));
            }
            let held: Vec<i64> = index.range(first..=last).map(|(cv, _)| *cv).collect();
            let leaves: Vec<&str> = held
                .iter()
                .filter_map(|cv| stored_by_cv.get(cv).copied())
                .collect();
            // Spec §10, Sealing: a slot in the block's range that no leaf holds
            // makes the block not intact, and its root is not judged. A leaf
            // sealed before its row was lost entered the root, and a slot held
            // by nothing at sealing did not; the evidence does not say which,
            // so a root that does not recompute is no mismatch here. At Level 1
            // the block is a gap, named.
            let empty = runs_without_leaf(&held, first, last);
            if empty.is_empty() {
                match u64::try_from(bl.actions_count)
                    .ok()
                    .and_then(|count| block_root(&leaves, count))
                {
                    Some(root) if root == bl.merkle_root => {}
                    Some(_) => r.block_problems.push(format!(
                        "block {}: Merkle/block root mismatch",
                        bl.block_number
                    )),
                    None => r.block_problems.push(format!(
                        "block {}: empty or zero-count leaf set",
                        bl.block_number
                    )),
                }
            } else {
                r.blocks_short_of_a_leaf.push(bl.block_number);
                r.block_notes.push(format!(
                    "block {}: slot(s) {} in its range hold no leaf: the block is not intact, \
                     and its root is not judged (spec §10)",
                    bl.block_number,
                    format_runs(&empty)
                ));
            }
            // Spec §7: a last slot two leaves hold has no one leaf to hold
            // the header to; the collision is reported as such, once.
            if !doubled.contains(&last) {
                if let Some(h) = stored_by_cv.get(&last) {
                    if *h != bl.last_chain_hash {
                        r.block_problems.push(format!(
                            "block {}: last_chain_hash != leaf at last version",
                            bl.block_number
                        ));
                    }
                }
            }
        }
        // Sealed-block linkage: each block commits its predecessor's root.
        if bl.prev_block_merkle.as_deref() != prev_merkle {
            r.block_problems.push(format!(
                "block {}: prev_block_merkle breaks block linkage",
                bl.block_number
            ));
        }
        prev_merkle = Some(&bl.merkle_root);
    }
    // The sealed frontier identity.json records is the highest slot a block
    // whose header is in the domain reaches, 0 with none (spec §9), as the
    // producer computes it. Dropping blocks from the end leaves it behind.
    let frontier = blocks
        .iter()
        .filter(|bl| !header_out_of_domain(bl))
        .map(|bl| bl.last_chain_version)
        .max()
        .unwrap_or(0);
    match b.identity.last_sealed_version {
        Some(recorded) if recorded == frontier => {}
        Some(recorded) => r.block_problems.push(format!(
            "identity.json records last_sealed_version {recorded}, and the blocks reach {frontier} \
             (spec §9)"
        )),
        None => r.block_problems.push(format!(
            "identity.json has no last_sealed_version, and the blocks reach {frontier} (spec §9)"
        )),
    }

    // ── Block signatures (spec §7) ─────────────────────────────────────────
    //
    // Format 4 has none: whatever a block row of it carries under that name
    // is not read, and with a key nothing of it was checked against the key.
    if format == Format::Five {
        r.signed_blocks = blocks
            .iter()
            .filter(|bl| bl.format_5.signature.is_some())
            .count();
    }
    r.signatures = key.map(|key| match format {
        Format::Four => Signatures::default(),
        Format::Five => {
            let slots: Vec<i64> = index.keys().copied().collect();
            check_signatures(key, &blocks, &slots, &stored_by_cv, holds)
        }
    });

    // ── Config anchors (spec §9.2, report-only) ────────────────────────────
    for c in &b.configs {
        let resolved = match c.kind.as_str() {
            "effective_rules" => sha256_hex(c.content.as_bytes()) == c.content_hash,
            "cve_feed" => match serde_json::from_str::<serde_json::Value>(&c.content) {
                Ok(v) => canonical_value_hash(&v) == c.content_hash,
                Err(_) => false,
            },
            // Spec §9.2. This derivation is **keyless** and always has
            // been: the manifest hash is SHA-256 of the canonical JSON of
            // the payload, and the payload is obtainable from the archived
            // content without any signature. Earlier text here declared it
            // "not reconstructible from the bundle alone" and reported
            // every manifest row unresolved, so the one row an attacker
            // could swap was the one row nobody checked.
            "manifest" => match manifest_payload(&c.content) {
                Ok(payload) => match canonical_json(&payload) {
                    Ok(cj) => sha256_hex(cj.as_bytes()) == c.content_hash,
                    // The §2.2 bound: a form this spec does not define.
                    // Unresolved, not failed — guessing one would mint an
                    // address the publisher never computed.
                    Err(why) => {
                        r.config_unresolved
                            .push(format!("manifest {}: {why}", short(&c.content_hash)));
                        continue;
                    }
                },
                Err(why) => {
                    r.config_problems
                        .push(format!("manifest {}: {why}", short(&c.content_hash)));
                    continue;
                }
            },
            other => {
                r.config_unresolved
                    .push(format!("unknown config kind '{other}'"));
                continue;
            }
        };
        if resolved {
            r.config_resolved += 1;
        } else {
            r.config_problems.push(format!(
                "config {} ({}): content does not re-hash to its address",
                c.kind,
                short(&c.content_hash)
            ));
        }
    }

    // ── Config anchors (spec §9.2 + §9.3) ──────────────────────────────────
    //
    // `config_archive.jsonl` is the archive, and an archive cannot say what
    // is missing from it. The *anchors* — which hashes a complete archive
    // would hold — are carried by a `compliance.config_active` leaf, and
    // that leaf is part of the chain precisely so dropping an anchor is not
    // a silent edit: alter the value and `details_canonical_hash` stops
    // reproducing, remove the event and its slot has no leaf.
    //
    // A verifier that skips this checks only the rows it was handed, which
    // is the producer's choice of what to hand over.
    let archived: HashSet<&str> = b.configs.iter().map(|c| c.content_hash.as_str()).collect();
    let (anchors, missing_anchor_leaf) = collect_config_anchors(&b.events);
    if let Some(note) = missing_anchor_leaf {
        r.config_unresolved.push(note);
    }
    r.config_anchors = anchors.len();
    for (hash, label) in &anchors {
        if !archived.contains(hash.as_str()) {
            r.config_anchors_without_row += 1;
            // Informative, never a verdict (spec §9.2): a database
            // predating the archive has nothing to offer, and the absence
            // says so. What it must not do is pass silently.
            r.config_unresolved.push(format!(
                "{label} {}: anchored by the chain, no row in config_archive.jsonl",
                short(hash)
            ));
        }
    }

    r
}

/// What `key` says of the signatures `blocks` carry, in ascending block
/// number (spec §7), and which of the leaves in `slots`, ascending, they cover.
///
/// A leaf is covered when it recomputed (`holds`) and is reached, going back
/// slot by slot through leaves that recomputed, from the last slot of a block
/// whose signature verifies and whose `last_chain_hash` is that leaf's. The
/// signature fixes the hash of the block's last leaf, and a leaf that
/// recomputes folds the hash of the one before it: with no slot empty, that
/// ties every leaf below, those of blocks with no signature included. The leaf
/// after an empty slot is not recomputed, and there the reach of a signature
/// ends.
fn check_signatures(
    key: &PublicKey,
    blocks: &[&BlockRow],
    slots: &[i64],
    stored_by_cv: &HashMap<i64, &str>,
    holds: impl Fn(i64) -> bool,
) -> Signatures {
    let mut found = Signatures::default();
    let mut before_the_first: Vec<i64> = Vec::new();
    // The last slot of each block a signature that verifies ties to its leaf.
    let mut signed_ends: BTreeSet<i64> = BTreeSet::new();
    for bl in blocks {
        let Some(signature) = &bl.format_5.signature else {
            if found.carried == 0 {
                before_the_first.push(bl.block_number);
            } else {
                found.problems.push(format!(
                    "block {}: carries no signature, and a block before it carries one",
                    bl.block_number
                ));
            }
            continue;
        };
        found.carried += 1;
        let signed = block_signed_part(
            bl.block_number,
            bl.first_chain_version,
            bl.last_chain_version,
            bl.actions_count,
            &bl.merkle_root,
            bl.prev_block_merkle.as_deref(),
            &bl.last_chain_hash,
        );
        // A signature that is not 64 bytes in hex is one that does not verify.
        if !signature.as_str().is_some_and(|s| key.signed(&signed, s)) {
            found.problems.push(format!(
                "block {}: its signature does not verify with this key",
                bl.block_number
            ));
            continue;
        }
        found.verified += 1;
        let last = bl.last_chain_version;
        if !header_out_of_domain(bl)
            && stored_by_cv.get(&last) == Some(&bl.last_chain_hash.as_str())
        {
            signed_ends.insert(last);
        }
    }
    if found.carried > 0 && !before_the_first.is_empty() {
        found.notes.push(format!(
            "block(s) {} carry no signature, and come before the first block that carries one",
            format_runs(&runs_of(&before_the_first))
        ));
    }
    let mut covered: Vec<i64> = Vec::new();
    let mut uncovered: Vec<i64> = Vec::new();
    // The slot the walk back from a covered leaf reaches next.
    let mut reached: Option<i64> = None;
    for &slot in slots.iter().rev() {
        if holds(slot) && (reached == Some(slot) || signed_ends.contains(&slot)) {
            covered.push(slot);
            reached = Some(slot - 1);
        } else {
            uncovered.push(slot);
            reached = None;
        }
    }
    covered.reverse();
    uncovered.reverse();
    found.covered = runs_of(&covered);
    found.uncovered = runs_of(&uncovered);
    found
}

/// The runs of consecutive numbers in `ascending`. They are a bundle's word,
/// a block number among them, and may be any integer.
fn runs_of(ascending: &[i64]) -> Vec<(i64, i64)> {
    let mut runs: Vec<(i64, i64)> = Vec::new();
    for &n in ascending {
        match runs.last_mut() {
            Some((_, last)) if n.checked_sub(*last).is_some_and(|apart| apart <= 1) => *last = n,
            _ => runs.push((n, n)),
        }
    }
    runs
}

/// Whether the session a row names, when it names one, is the one its leaf
/// seals (spec §9, format 5): the same text, or the same UUID written another
/// way. A row that names none says nothing to hold.
fn names_its_own_session(a: &ActionRow) -> bool {
    let Some(named) = &a.format_5.session_id else {
        return true;
    };
    let sealed = a
        .format_5
        .internal_session_id
        .as_ref()
        .and_then(Value::as_str);
    match (named.as_str(), sealed) {
        (Some(named), Some(sealed)) => {
            named == sealed || uuid_bytes(named).is_some_and(|id| Some(id) == uuid_bytes(sealed))
        }
        _ => false,
    }
}

/// The tombstone an erasure row's own fields recompute to (spec §6) in a
/// bundle of `format`, which is the one it stores when the row was not altered.
pub(crate) fn recomputed_tombstone(format: Format, e: &ErasureRow) -> String {
    tombstone_hash_of(
        format,
        &e.target_action_id,
        &normalize_timestamp(&e.timestamp),
        &e.actor,
        &e.reason,
        &e.original_params_hash,
    )
}

/// The columns an erasure clears (spec §6), each with the first producer
/// version whose erasure clears it. A row an older producer erased can still
/// carry one: earlier releases cleared five, 0.2.1 the three after them, and
/// 0.2.5 the stored response's digest, which no preimage consumes.
pub(crate) const CLEARED_BY_ERASURE: [(&str, [u64; 3]); 9] = [
    ("request_params", [0, 0, 0]),
    ("response_summary", [0, 0, 0]),
    ("evaluation_trace", [0, 0, 0]),
    ("pii_detected", [0, 0, 0]),
    ("metadata", [0, 0, 0]),
    ("resource_uri", [0, 2, 1]),
    ("prompt_name", [0, 2, 1]),
    ("security_flags", [0, 2, 1]),
    ("response_hash", [0, 2, 5]),
];

/// The column evidence format 5 adds to those an erasure clears: the salt of
/// the row's content commitments (spec §6). While it is there, whoever holds a
/// candidate for an erased content can still confirm it.
pub(crate) const SALT: &str = "commitment_salt";

/// The columns an erasure clears in a bundle of `format`, each with the first
/// producer version whose erasure clears it.
fn cleared_by_erasure(format: Format) -> impl Iterator<Item = (&'static str, [u64; 3])> {
    let salt = (format == Format::Five).then_some((SALT, [0, 0, 0]));
    CLEARED_BY_ERASURE.into_iter().chain(salt)
}

/// The value an erased row still carries in `column`, if any.
fn cleared_column<'a>(a: &'a ActionRow, column: &str) -> Option<&'a Value> {
    match column {
        "request_params" => a.request_params.as_ref(),
        "response_summary" => a.response_summary.as_ref(),
        "evaluation_trace" => a.evaluation_trace.as_ref(),
        "pii_detected" => a.pii_detected.as_ref(),
        "metadata" => a.metadata.as_ref(),
        "resource_uri" => a.resource_uri.as_ref(),
        "prompt_name" => a.prompt_name.as_ref(),
        "security_flags" => a.security_flags.as_ref(),
        "response_hash" => a.response_hash.as_ref(),
        SALT => a.format_5.commitment_salt.as_ref(),
        _ => None,
    }
}

/// `"0.2.1"` → `[0, 2, 1]`; a pre-release or build suffix is ignored. `None`
/// for anything else, which then predates nothing.
fn version_triple(v: &str) -> Option<[u64; 3]> {
    let core = v.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let triple = [
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next().unwrap_or("0").parse().ok()?,
    ];
    if parts.next().is_some() {
        return None;
    }
    Some(triple)
}

/// Whether a block's header holds a value no chain writes: a number outside
/// 1 to [`DOMAIN_MAX`], or a range that starts below slot 1, ends past
/// [`DOMAIN_MAX`] or ends before it starts.
pub(crate) fn header_out_of_domain(bl: &BlockRow) -> bool {
    !in_domain(bl.block_number)
        || bl.first_chain_version < 1
        || bl.last_chain_version > DOMAIN_MAX
        || bl.first_chain_version > bl.last_chain_version
}

/// Event type whose payload claims the slots of leaves that never landed
/// (spec §9.3).
const CHAIN_GAP_EVENT: &str = "proxy.chain_gap";

/// Every array of a `proxy.chain_gap` payload whose entries claim a slot,
/// with the leaf hash stamped into it and the hash it chained onto
/// (spec §9.3).
const CLAIM_PATHS: [&[&str]; 5] = [
    &["insert_failed_non_buffered", "drops"],
    &["by_reason", "buffer_overflow", "drops"],
    &["by_reason", "return_to_front_overflow", "drops"],
    &["by_reason", "max_retries_exceeded", "drops"],
    &["system_event_drops", "drops"],
];

/// What claims state of one slot: its stamp, and the hash it chained onto
/// when they say.
struct Witness {
    stamp: String,
    prev: Option<String>,
}

/// The claims Level 1 reads, by slot: every entry of a `proxy.chain_gap`
/// leaf that recomputed (an entry missing its slot or its hash, or with a
/// `prev_hash` that is not a hash, claims nothing). A slot claims state two
/// ways is no slot's witness, whatever the order they were read in, and so
/// is one whose stamp the next slot's witness chains onto another way:
/// nothing tells which is right (spec §9.3).
fn level_one_witnesses(
    events: &[EventRow],
    recomputed_clean: &BTreeSet<i64>,
    r: &mut Report,
) -> BTreeMap<i64, Witness> {
    let mut witnesses: BTreeMap<i64, Witness> = BTreeMap::new();
    let mut disputed: BTreeSet<i64> = BTreeSet::new();
    let mut without_prev = 0usize;
    for e in events
        .iter()
        .filter(|e| e.event_type == CHAIN_GAP_EVENT && recomputed_clean.contains(&e.chain_version))
    {
        for path in CLAIM_PATHS {
            let mut node = Some(&e.details);
            for key in path {
                node = node.and_then(|n| n.get(*key));
            }
            let Some(drops) = node.and_then(Value::as_array) else {
                continue;
            };
            for drop in drops {
                let (Some(slot), Some(stamp)) = (
                    drop.get("chain_version").and_then(Value::as_i64),
                    drop.get("stamp_hash").and_then(Value::as_str),
                ) else {
                    continue;
                };
                // A record explains only what came before it: a slot at or
                // above its carrier's is no claim of it (spec §9.3).
                if !in_domain(slot) || slot >= e.chain_version {
                    continue;
                }
                let prev = match drop.get("prev_hash") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(prev)) if !prev.is_empty() => Some(prev.clone()),
                    Some(_) => continue,
                };
                if prev.is_none() {
                    without_prev += 1;
                }
                if disputed.contains(&slot) {
                    continue;
                }
                let witness = Witness {
                    stamp: stamp.to_string(),
                    prev,
                };
                match witnesses.entry(slot) {
                    std::collections::btree_map::Entry::Vacant(free) => {
                        free.insert(witness);
                    }
                    std::collections::btree_map::Entry::Occupied(mut held) => {
                        let agrees = held.get().stamp == witness.stamp
                            && match (&held.get().prev, &witness.prev) {
                                (Some(mine), Some(theirs)) => mine == theirs,
                                _ => true,
                            };
                        if agrees {
                            if held.get().prev.is_none() {
                                held.get_mut().prev = witness.prev;
                            }
                        } else {
                            held.remove();
                            disputed.insert(slot);
                        }
                    }
                }
            }
        }
    }
    let contradicted: Vec<i64> = witnesses
        .iter()
        .filter(|(slot, witness)| {
            slot.checked_add(1)
                .and_then(|next| witnesses.get(&next))
                .and_then(|after| after.prev.as_ref())
                .is_some_and(|prev| *prev != witness.stamp)
        })
        .map(|(slot, _)| *slot)
        .collect();
    for slot in contradicted {
        witnesses.remove(&slot);
    }
    if without_prev > 0 {
        r.claim_notes.push(format!(
            "{without_prev} claim(s) of a slot state no prev_hash, as producers wrote them \
             before product version 0.2.2: the leaf before their slot is not held to them"
        ));
    }
    witnesses
}

/// Event type carrying the active configuration's anchors (spec §9.3).
const CONFIG_ANCHOR_EVENT: &str = "compliance.config_active";
/// Event type carrying a demoted tool pin's rule-set fingerprints (§9.3).
const PIN_DEMOTED_EVENT: &str = "pin.demoted_pending_revalidation";

/// Collect the content hashes the chain anchors, by the rule of spec §9.2:
/// the `compliance.config_active` leaf with the **highest `chain_version`**
/// — the chain's own order, so two verifiers pick the same one — plus the
/// rule-set fingerprints any demoted tool pin names.
///
/// Returns the anchors keyed by hash (so one hash anchored twice is one
/// anchor) and, when the bundle carries no `compliance.config_active` leaf,
/// the note that says so. That case is a real deployment state, not damage:
/// a deployment with no usable identity emits no such event. It is reported
/// rather than passed over, because "the archive is complete" and "nothing
/// told me what complete means" are different answers. The anchors a
/// demoted pin names are collected either way.
fn collect_config_anchors(events: &[EventRow]) -> (BTreeMap<String, &'static str>, Option<String>) {
    let mut anchors: BTreeMap<String, &'static str> = BTreeMap::new();

    let note = match events
        .iter()
        .filter(|e| e.event_type == CONFIG_ANCHOR_EVENT)
        .max_by_key(|e| e.chain_version)
    {
        Some(latest) => {
            if let Some(h) = latest
                .details
                .pointer("/manifest/manifest_hash")
                .and_then(serde_json::Value::as_str)
            {
                anchors.insert(h.to_string(), "active manifest");
            }
            if let Some(h) = latest
                .details
                .get("rules_fingerprint")
                .and_then(serde_json::Value::as_str)
            {
                anchors.insert(h.to_string(), "active effective rules");
            }
            None
        }
        None => Some(
            "no compliance.config_active leaf: the active configuration names no anchors, so \
             the config archive cannot be checked for completeness (spec §9.2)"
                .to_string(),
        ),
    };

    // Pin fingerprints surface only for pins that were demoted, so they
    // are not a pin list and §9.2 says they must not be read as one. They
    // are still anchors when they appear, with or without the leaf above.
    for e in events.iter().filter(|e| e.event_type == PIN_DEMOTED_EVENT) {
        for field in ["prev_rules_version", "current_rules_version"] {
            if let Some(h) = e.details.get(field).and_then(serde_json::Value::as_str) {
                anchors
                    .entry(h.to_string())
                    .or_insert("tool pin rules_version");
            }
        }
    }

    (anchors, note)
}

/// First 12 characters of a hash, for report lines. Cut at a character, never
/// inside one: the hash is the bundle's word and need not be ASCII.
fn short(hash: &str) -> &str {
    match hash.char_indices().nth(12) {
        Some((end, _)) => &hash[..end],
        None => hash,
    }
}

/// Obtain a manifest payload from an archived `config_archive` body, by the
/// rule of spec §9.2.
///
/// `content` starting with `{` is the canonical payload JSON itself — an
/// embedded snapshot, which has no publisher envelope. Otherwise it is a
/// compact JWS and the payload is its middle segment, base64url without
/// padding. **The signature is not needed and MUST NOT be required**: the
/// derivation is keyless and belongs to Level 1.
///
/// The discriminator is structural rather than a `.` scan: `{` is not in the
/// base64url alphabet, while canonical JSON contains dots inside float
/// values.
///
/// # Errors
/// Returns `Err` when the body is neither parseable JSON nor a compact JWS
/// whose payload segment decodes to JSON. That is a failure and not a
/// limitation: the row is content-addressed, so a body that cannot even
/// produce a payload cannot re-derive its own key.
fn manifest_payload(content: &str) -> Result<serde_json::Value, String> {
    if content.starts_with('{') {
        return serde_json::from_str(content)
            .map_err(|e| format!("embedded payload is not valid JSON: {e}"));
    }
    serde_json::from_slice(&jws_payload(content)?)
        .map_err(|e| format!("JWS payload is not valid JSON: {e}"))
}

/// The payload bytes of a compact JWS: its middle segment, decoded. The one
/// extraction both the read of the bundle and the check of the address use,
/// so neither looks at bytes the other does not.
///
/// # Errors
/// Returns `Err` when `content` has no payload segment, or one that is not
/// base64url.
pub(crate) fn jws_payload(content: &str) -> Result<Vec<u8>, String> {
    let mut segments = content.split('.');
    let (_header, payload) = match (segments.next(), segments.next()) {
        (Some(h), Some(p)) if !h.is_empty() && !p.is_empty() => (h, p),
        _ => return Err("content is neither an embedded payload nor a compact JWS".into()),
    };
    base64url_decode(payload).map_err(|e| format!("JWS payload segment does not decode: {e}"))
}

/// base64url decode without padding (RFC 4648 §5), hand-rolled to keep this
/// crate's dependency surface at the cryptography it cannot reimplement.
///
/// Rejects padding, non-alphabet bytes, and a trailing group of one
/// character — which encodes no byte and is how a truncated segment shows up.
fn base64url_decode(s: &str) -> Result<Vec<u8>, String> {
    fn sextet(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err("truncated base64url group".into());
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut acc: u32 = 0;
        for &c in chunk {
            let v = sextet(c).ok_or_else(|| format!("byte {c:#04x} is not base64url"))?;
            acc = (acc << 6) | v;
        }
        // A short final chunk carries 6 bits per character; shift the
        // accumulator up so the bytes land in the high end of the group.
        let bits = chunk.len() * 6;
        acc <<= 24 - bits;
        let produced = bits / 8;
        for i in 0..produced {
            out.push(((acc >> (16 - 8 * i)) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// Recompute a leaf's chain_hash from the bundle row, by the constructions of
/// `format`. `prev` is the predecessor leaf's stored hash (or genesis for
/// chain_version 1). `Err` says why the row cannot feed its leaf's preimage,
/// which only an action leaf of format 5 can say.
fn recompute_leaf(
    format: Format,
    leaf: &Leaf<'_>,
    prev: &str,
    era_by_target: &HashMap<&str, &ErasureRow>,
    r: &mut Report,
) -> Result<String, &'static str> {
    Ok(match leaf {
        Leaf::Action(a) if format == Format::Five => {
            return recompute_action_v5(a, prev, era_by_target)
        }
        Leaf::Action(a) => {
            let ts = normalize_timestamp(&a.timestamp);
            let snapshot_hash = a.snapshot_hash.as_deref().unwrap_or("");
            let params_hash = resolve_params_hash(a, era_by_target, r);
            ActionLeaf {
                prev_hash: prev,
                // An action leaf is placed only at its own slot, so the row
                // has one.
                chain_version: a.chain_version.unwrap_or_default(),
                agent_id: &a.agent_id,
                method: &a.method,
                tool_name: a.tool_name.as_deref(),
                params_hash: &params_hash,
                decision: &a.decision,
                decision_source: a.decision_source.as_deref(),
                policy_id: a.policy_id.as_deref(),
                server_id: &a.server_id,
                timestamp: &ts,
                snapshot_hash,
                request_params_truncated: a.request_params_truncated.unwrap_or(false),
                request_params_original_size: a.request_params_original_size.unwrap_or(0),
            }
            .hash()
        }
        Leaf::Erasure(e) => {
            let ts = normalize_timestamp(&e.timestamp);
            ErasureLeaf {
                prev_hash: prev,
                chain_version: e.chain_version,
                target_action_id: &e.target_action_id,
                actor: &e.actor,
                reason: &e.reason,
                timestamp: &ts,
                tombstone_hash: &e.tombstone_hash,
            }
            .hash_of(format)
        }
        Leaf::Event(e) => {
            let ts = normalize_timestamp(&e.timestamp);
            let dch = canonical_value_hash(&e.details);
            EventLeaf {
                prev_hash: prev,
                chain_version: e.chain_version,
                event_uid: e.event_uid.as_deref().unwrap_or_default(),
                event_type: &e.event_type,
                timestamp: &ts,
                details_canonical_hash: &dch,
            }
            .hash()
        }
        Leaf::Response(a) => {
            let ts = a
                .response_chain_timestamp
                .as_deref()
                .map(normalize_timestamp)
                .unwrap_or_default();
            ResponseLeaf {
                prev_hash: prev,
                chain_version: a.response_chain_version.unwrap_or_default(),
                action_id: &a.id,
                response_raw_hash: a.response_raw_hash.as_deref().unwrap_or(""),
                response_truncated: a.response_truncated.unwrap_or(false),
                response_original_size: a.response_original_size.unwrap_or(0),
                timestamp: &ts,
            }
            .hash_of(format)
        }
    })
}

/// The hash of an action leaf of format 5 (spec §5.1), fed by the rule of spec
/// §9. Its `params_hash` and the commitment to the trace of the decision are
/// taken as the row writes them only where the content cannot serve: truncated
/// away, or erased under a tombstone that verifies. Everywhere else they are
/// recomputed from the content the row holds, under the salt of the row, which
/// is what sees a content or a trace that was edited. The other fields format 5
/// adds are folded as the row writes them.
fn recompute_action_v5(
    a: &ActionRow,
    prev: &str,
    era_by_target: &HashMap<&str, &ErasureRow>,
) -> Result<String, &'static str> {
    fn text(value: &Option<Value>) -> Result<Option<&str>, &'static str> {
        match value {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(_) => Err("a field its leaf seals holds what is not text"),
        }
    }
    let salt = salt_of(a);
    let commitment = |content: &Value| {
        let salt = salt.ok_or("its row holds a content, and no salt to commit it under")?;
        Ok::<_, &'static str>(content_commitment(&salt, content))
    };
    let erasure = a
        .redacted_marker_hash
        .as_deref()
        .zip(era_by_target.get(a.id.as_str()))
        .filter(|(marker, e)| {
            let tombstone = recomputed_tombstone(Format::Five, e);
            tombstone == e.tombstone_hash && tombstone == *marker
        })
        .map(|(_, e)| *e);
    let truncated = a.request_params_truncated.unwrap_or(false);
    let params_hash = match (&a.request_params_raw_hash, erasure, &a.request_params) {
        (Some(raw), _, _) if truncated => raw.clone(),
        (Some(raw), Some(_), _) => raw.clone(),
        (None, Some(e), _) => e.original_params_hash.clone(),
        (_, None, None) => String::new(),
        (_, None, Some(params)) => commitment(params)?,
    };
    let trace_hash = match (erasure, &a.evaluation_trace) {
        (Some(_), _) => text(&a.format_5.evaluation_trace_hash)?.map(str::to_string),
        (None, None) => None,
        (None, Some(trace)) => Some(commitment(trace)?),
    };
    let ts = normalize_timestamp(&a.timestamp);
    Ok(ActionLeafV5 {
        shared: ActionLeaf {
            prev_hash: prev,
            // An action leaf is placed only at its own slot, so the row has
            // one.
            chain_version: a.chain_version.unwrap_or_default(),
            agent_id: &a.agent_id,
            method: &a.method,
            tool_name: a.tool_name.as_deref(),
            params_hash: &params_hash,
            decision: &a.decision,
            decision_source: a.decision_source.as_deref(),
            policy_id: a.policy_id.as_deref(),
            server_id: &a.server_id,
            timestamp: &ts,
            snapshot_hash: a.snapshot_hash.as_deref().unwrap_or(""),
            request_params_truncated: truncated,
            request_params_original_size: a.request_params_original_size.unwrap_or(0),
        },
        id: &a.id,
        internal_session_id: text(&a.format_5.internal_session_id)?,
        mcp_protocol_version: text(&a.format_5.mcp_protocol_version)?,
        forwarded_params_hash: text(&a.format_5.forwarded_params_hash)?,
        approved_escalation_id: text(&a.format_5.approved_escalation_id)?,
        evaluation_trace_hash: trace_hash.as_deref(),
    }
    .hash())
}

/// The salt of a row's content commitments: 32 bytes, which the row writes in
/// hex. `None` when the row carries none, or what it carries is not one.
fn salt_of(a: &ActionRow) -> Option<[u8; 32]> {
    let mut salt = [0u8; 32];
    hex::decode_to_slice(a.format_5.commitment_salt.as_ref()?.as_str()?, &mut salt).ok()?;
    Some(salt)
}

/// Resolve an action's params_hash in format 4, by the normative rule of spec §9:
///
///  1. `request_params_truncated` → `request_params_raw_hash`, the pre-truncation
///     commitment the leaf carries. Past the producer's threshold `request_params`
///     holds a `{"truncated": true, "size": N}` marker, so re-hashing it cannot
///     reproduce the leaf.
///  2. erased with a tombstone that verifies against both stored copies (spec §6)
///     → the raw commitment if present, else the tombstone's `original_params_hash`.
///     The raw one is more faithful: a truncated action's tombstone commits the
///     marker's hash.
///  3. otherwise hash the current params.
///
/// Case 3 is deliberately not served from the commitment column. Re-hashing the
/// stored payload is what catches an out-of-band rewrite of `request_params`;
/// preferring the column unconditionally would accept a forged payload under a
/// leaf that still verifies.
///
/// Selection is independent of the tombstone verdict: that verdict is an integrity
/// signal about the erasure record, reported by the erasure pass (spec §6).
fn resolve_params_hash(
    a: &ActionRow,
    era_by_target: &HashMap<&str, &ErasureRow>,
    _r: &mut Report,
) -> String {
    if a.request_params_truncated.unwrap_or(false) {
        if let Some(raw) = a.request_params_raw_hash.as_deref() {
            return raw.to_string();
        }
    }
    if let (Some(marker), Some(e)) = (
        a.redacted_marker_hash.as_deref(),
        era_by_target.get(a.id.as_str()),
    ) {
        let th = recomputed_tombstone(Format::Four, e);
        if th == e.tombstone_hash && th == marker {
            return a
                .request_params_raw_hash
                .clone()
                .unwrap_or_else(|| e.original_params_hash.clone());
        }
    }
    canonical_params_hash(a.request_params.as_ref())
}

/// The runs of slots in `[first, last]` that `held` — the ascending slots of
/// the range some leaf holds — leaves empty. Computed from the rows, never
/// slot by slot, so a range of any width costs what its leaves do.
fn runs_without_leaf(held: &[i64], first: i64, last: i64) -> Vec<(i64, i64)> {
    let mut runs = Vec::new();
    // The next slot a run may start at; none past the top of the range.
    let mut start = Some(first);
    for &slot in held {
        if let Some(from) = start.filter(|from| *from < slot) {
            runs.push((from, slot - 1));
        }
        start = slot.checked_add(1);
    }
    if let Some(from) = start.filter(|from| *from <= last) {
        runs.push((from, last));
    }
    runs
}

/// `[(3, 5), (9, 9)]` → `"3–5, 9"`.
pub(crate) fn format_runs(runs: &[(i64, i64)]) -> String {
    runs.iter()
        .map(|(from, to)| {
            if from == to {
                from.to_string()
            } else {
                format!("{from}–{to}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Block numbers are read from the bundle, and the two ends of the
    /// integers are no run.
    #[test]
    fn numbers_far_apart_are_runs_of_their_own() {
        assert_eq!(runs_of(&[1, 2, 3, 7]), vec![(1, 3), (7, 7)]);
        assert_eq!(
            runs_of(&[i64::MIN, -1, 0, i64::MAX]),
            vec![(i64::MIN, i64::MIN), (-1, 0), (i64::MAX, i64::MAX)]
        );
    }

    /// The fixtures only ever leave single empty slots, so the run-joining
    /// branch is exercised here or nowhere. Runs come from the slots held,
    /// never from walking the range.
    #[test]
    fn empty_slots_print_as_runs() {
        assert_eq!(format_runs(&runs_without_leaf(&[], 30, 30)), "30");
        assert_eq!(
            format_runs(&runs_without_leaf(&[1, 2, 6, 7, 8, 10], 1, 10)),
            "3–5, 9"
        );
        assert_eq!(format_runs(&runs_without_leaf(&[3], 1, 5)), "1–2, 4–5");
        assert!(runs_without_leaf(&[4, 5, 6], 4, 6).is_empty());
        assert_eq!(
            runs_without_leaf(&[DOMAIN_MAX], 1, DOMAIN_MAX),
            vec![(1, DOMAIN_MAX - 1)],
            "a range as wide as the domain costs one held slot"
        );
    }

    /// The exporter's version decides what an erased row may still carry, so
    /// a version that does not read as one predates nothing.
    #[test]
    fn a_producer_version_reads_as_three_numbers_or_not_at_all() {
        assert_eq!(version_triple("0.2.1"), Some([0, 2, 1]));
        assert_eq!(version_triple("0.2"), Some([0, 2, 0]));
        assert_eq!(version_triple("0.2.2-dev"), Some([0, 2, 2]));
        assert_eq!(version_triple(""), None);
        assert_eq!(version_triple("0.2.x"), None);
        assert_eq!(version_triple("0.2.1.4"), None);
        assert!(version_triple("0.2.0") < Some([0, 2, 1]));
    }

    /// RFC 4648 §10 vectors, which cover the three final-group shapes the
    /// decoder has to get right. A JWS payload segment lands on whichever
    /// of them its length implies, and the fixture only ever exercises
    /// one — so a bug in the other two ships invisibly behind a bundle
    /// that happens to verify.
    #[test]
    fn base64url_decodes_every_final_group_shape() {
        for (enc, dec) in [
            ("", ""),
            ("Zg", "f"),
            ("Zm8", "fo"),
            ("Zm9v", "foo"),
            ("Zm9vYg", "foob"),
            ("Zm9vYmE", "fooba"),
            ("Zm9vYmFy", "foobar"),
        ] {
            assert_eq!(
                base64url_decode(enc).expect("valid base64url"),
                dec.as_bytes(),
                "{enc} did not decode to {dec}"
            );
        }
    }

    /// The URL-safe alphabet is the whole reason this is not plain
    /// base64: sextets 62 and 63 are `-` and `_` here and `+` and `/`
    /// there. A decoder built on the standard table rejects a real JWS
    /// segment, or worse, silently accepts one carrying `+` or `/`.
    #[test]
    fn the_alphabet_is_url_safe_and_only_url_safe() {
        assert_eq!(base64url_decode("____").unwrap(), vec![0xff, 0xff, 0xff]);
        assert_eq!(base64url_decode("----").unwrap(), vec![0xfb, 0xef, 0xbe]);
        assert!(base64url_decode("++++").is_err());
        assert!(base64url_decode("////").is_err());
    }

    /// Padding is not part of the compact serialization, and a trailing
    /// group of one character encodes no byte at all — it is what a
    /// truncated segment looks like. Both are refused rather than
    /// silently producing a shorter payload, because a payload that
    /// decodes to *something* will be parsed, hashed, and reported as an
    /// address mismatch: a tamper verdict on what is actually a
    /// malformed row.
    #[test]
    fn padding_and_a_truncated_group_are_refused() {
        assert!(base64url_decode("Zg==").is_err());
        assert!(base64url_decode("Zm9vYg==").is_err());
        assert!(base64url_decode("Z").is_err());
        assert!(base64url_decode("Zm9vYg#").is_err());
        assert!(base64url_decode("Zm9v\u{e9}").is_err());
    }

    /// A bundle that names no anchors says so, instead of reading as an
    /// archive with nothing missing.
    ///
    /// This is a real deployment state rather than damage — a deployment
    /// with no usable identity emits no `compliance.config_active` leaf —
    /// and it cannot be produced by editing a fixture: the leaf is part of
    /// the chain, so removing it leaves a slot with no leaf and the
    /// linkage check fires first. Hence a unit test on the collection
    /// itself.
    #[test]
    fn a_bundle_with_no_anchor_leaf_reports_that_it_has_none() {
        let (anchors, note) = collect_config_anchors(&[]);
        assert!(anchors.is_empty());
        let note = note.expect("the absence must be reported, not passed over");
        assert!(note.contains("no compliance.config_active"), "{note}");
    }

    /// One hash anchored twice is one anchor, and the leaf with the
    /// highest `chain_version` is the one that counts — the chain's own
    /// order, so two verifiers reading the same bundle pick the same leaf.
    #[test]
    fn the_latest_anchor_leaf_wins_and_duplicates_collapse() {
        let row = |cv: i64, manifest: &str, rules: &str| EventRow {
            id: format!("id{cv}"),
            event_type: CONFIG_ANCHOR_EVENT.to_string(),
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            details: serde_json::json!({
                "manifest": {"manifest_hash": manifest},
                "rules_fingerprint": rules,
            }),
            chain_version: cv,
            chain_hash: None,
            event_uid: None,
            signature: None,
        };
        // The OLDER leaf first, deliberately. With the newest first, "the
        // first one in the file" and "the highest chain_version" are the
        // same leaf and the test cannot tell the two rules apart — which
        // is how this assertion looked satisfied while it was not.
        let events = vec![row(4, "cc", "dd"), row(9, "aa", "bb")];
        let (anchors, note) = collect_config_anchors(&events);
        assert!(note.is_none());
        assert_eq!(anchors.len(), 2);
        assert!(anchors.contains_key("aa") && anchors.contains_key("bb"));
        assert!(
            !anchors.contains_key("cc"),
            "the older leaf must not contribute"
        );

        // The same hash in both fields is one anchor.
        let (one, _) = collect_config_anchors(&[row(1, "same", "same")]);
        assert_eq!(one.len(), 1);
    }

    /// The §9.2 discriminator, both ways round. `{` is not in the
    /// base64url alphabet and canonical JSON contains dots inside float
    /// values, which is why the rule is structural rather than a scan
    /// for `.`.
    #[test]
    fn the_manifest_body_discriminator_is_structural() {
        let embedded = manifest_payload(r#"{"a":1.5}"#).expect("embedded payload");
        assert_eq!(embedded["a"], serde_json::json!(1.5));

        // A canonical payload carrying a float: dots, and still not a JWS.
        let with_dots = manifest_payload(r#"{"x":1.0,"y":2.0}"#).expect("still embedded");
        assert_eq!(with_dots["y"], serde_json::json!(2.0));

        // A body that is neither.
        assert!(manifest_payload("not-a-jws").is_err());
        assert!(manifest_payload("").is_err());
    }
}
