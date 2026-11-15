# Pylae audit-chain evidence bundle

## Contents

- Sealed blocks: 1
- Action rows (an action leaf, a response leaf or both): 4
- Forensic snapshots (the inputs of snapshot_hash, §2.2): 3
- Event leaves: 11
- Erasure leaves: 0
- Archived configuration artifacts: 4
- Last sealed chain version: 16
- Stamped-but-unsealed leaves (included, flagged): 1
- Records outside the chain (in this database, not in this bundle): events 0, responses 0. They hold no chain slot — events written while the chain could not stamp them, responses recorded without a response leaf — so neither level below checks them, and deleting one leaves no trace: this is a lower bound.

Erased actions appear as their tombstones; original payloads are not part of this bundle and cannot be reconstructed from it.
If a daemon was running during the export, the bundle and this report are the database at one moment, fixed just after `exported_at`: everything committed before `exported_at` is here, nothing committed after that moment is, and a record being written at that moment is a gap at each level.

## Level 1 — Structural verification (keyless)

SHA-256 linkage recomputed across the exported window, every sealed block's Merkle root recomputed from its leaves, the tombstone rule applied, and every anchored configuration resolved.

- Reads as: PASSED (every Level 1 check holds and every slot holds a leaf; the signatures, and what explains a slot no leaf holds, are Level 2's)
- Leaves that do not recompute, or sit in a slot no chain stamps: none
- Slots two leaves hold: none
- Slots no leaf holds (gaps at this level; Level 2 checks what explains them): 0
- Block roots recomputed and matching: 1
- Blocks whose root does not match: none
- Blocks whose root is not judged — a slot of their range holds no leaf, and the root does not recompute without it: none
- Blocks that report a slot without a leaf, their root not judged though it recomputes from the leaves present, or a duplicate: none
- Blocks that could not be read to recompute: none
- Blocks whose last chain hash is not what the leaf that alone holds their last slot stores: none
- Blocks whose header cannot hold (a number or a slot outside the domain, no leaf, a range that ends before it starts, more leaves than slots): none
- Breaks between consecutive blocks (a link to another root, two blocks claiming one slot, or slots between two blocks that leaves hold): none
- Tombstone rule: held
- Config resolution: held
- Leaves the values a claim states for a slot the bundle lacks locate (claims read without their signatures, from event leaves that recompute): none. Those slots stay gaps at this level; Level 2 checks the claims.
- Slots of the last sealed block (#1) that no leaf holds and no claim names: none. The export reads no running process: a slot still on its way to the store when the bundle was taken reads the same way.

## Level 2 — Signature attribution

NOT VERIFIED HERE: the signing seed is not derivable in this environment (the deployment's host_secret is required and was not readable). Signature attribution can be performed in the deployment environment or by a party holding the deployment's key material.

## Beside both levels — the deployment's own checks

Not part of either level: the evidence format does not define them, so a verifier holding only this bundle cannot repeat them. Each stored response that was neither truncated nor erased is recomputed against the hash its response leaf committed to; the content in force is held to the record of its sealed decisions.

- Outcome: NOT VERIFIED (the content in force is held to decisions only the deployment's key verifies)
- Content in force held to the record of its decisions: not checked here: its decisions verify only under the deployment's key
- Responses that do not match their leaf: none
- Actions without a chain slot: 1 of 4 (coverage 75.00%)
- Of the 100 most recent actions, without a chain slot: 1

## Config resolution

Every anchored configuration hash (active manifest, effective rules, pin fingerprints) resolves to archived content that re-derives its own address.
