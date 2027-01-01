# pylae-verify

**Check a [Pylae](https://pylae.net) evidence bundle yourself, without a Pylae account, key
or binary.**

Pylae is a closed-source governance proxy for MCP/AI agents. Its audit evidence is exported
as a bundle (`pylae chain export`). `pylae-verify` re-checks that bundle using the published
[evidence format specification](./docs/EVIDENCE-FORMAT.md) and SHA-256, and tells you what
it could and could not establish. It reads evidence formats 4 and 5, and says which one it
read; every Pylae release up to 0.2.7 exports format 4. It is written for auditors, DPOs and
security reviewers, and is Apache-2.0.

## Try it

```bash
cargo build --release
./target/release/pylae-verify tests/fixtures/demo-bundle
```

```
pylae-verify 0.2.0 — structural verification (evidence format spec 0.3)
bundle: tests/fixtures/demo-bundle
exported by Pylae 0.2.1
read as evidence format 4
leaves: 65 (actions 50, responses 0, erasures 13, events 2) · blocks: 2 · snapshots: 0 · config artifacts: 4

Level 1 — structural (keyless):
  [ok]   genesis
  [ok]   bundle manifest (SHA-256 of every file)
  [ok]   chain linkage (no gaps)
  [ok]   leaf recomputation (all leaves re-hash)
  [ok]   Merkle blocks (roots + actions_count binding)
  [note] blocks.jsonl is not in ascending block_number order (spec §9 has the producer write it unique and ascending): verified in that order
  [ok]   tombstone consistency (GDPR erasure)
  [ok]   forensic snapshots (inputs recompute their hash)
  [ok]   config anchors (content-addressed)
  [ok]   config anchors named by the chain: 2, 0 without a row (spec §9.2)
  [note] allowed actions in this bundle's sealed blocks: 39, by the records the rows hold for each — as the rows state it; Level 1 shows the bundle consistent, not who wrote it (spec §10)
           - more than one record: 0
           - none of these records: 39, at slots 2, 4–5, 7–28, 31–35, 37–42, 46–47, 49; this note does not say what became of each
           - outside every sealed block of this bundle, so not counted above: 0

Level 2 — attribution (authorship / anti-operator tamper):
  [skip] requires the per-deployment seed; not verifiable by a third party (spec §8, §10)

RESULT: OK — structural integrity verified (65 leaves, 2 blocks).
```

The last note finds no record beside any of the 39 allowed actions because this bundle was
generated with no server behind it: no request was sent, and no response was recorded.

Now change one byte. The first action was recorded in 2026, and this edit backdates it to 2025:

```bash
cp -r tests/fixtures/demo-bundle tampered
sed -i '0,/"timestamp":"2026-/s//"timestamp":"2025-/' tampered/actions.jsonl   # macOS: use gsed
./target/release/pylae-verify tampered; echo "exit=$?"
```

```
Level 1 — structural (keyless):
  [ok]   genesis
  [FAIL] bundle manifest (SHA-256 of every file)
           - actions.jsonl: sha256 mismatch
  [ok]   chain linkage (no gaps)
  [FAIL] leaf recomputation (all leaves re-hash)
           - chain_version 1 (action): recomputed hash != stored
  [ok]   Merkle blocks (roots + actions_count binding)
  ...
RESULT: FAILED — 2 discrepancy(ies) found. This bundle is not intact.
exit=1
```

Two checks fail, and each does so on its own:

- **Manifest.** The file no longer matches the SHA-256 that `MANIFEST.json` lists for it.
- **Leaf recomputation.** The action's leaf hash is recomputed from its contents and no
  longer matches the stored `chain_hash`.

Someone who edits a row usually rewrites `MANIFEST.json` too. When they do, the leaf check
still fails here, because `timestamp` is a field the action leaf commits (spec §5.1). The
test
`tampering_an_action_is_caught_by_leaf_recomputation` in
[`tests/integration.rs`](./tests/integration.rs) does exactly that. The Merkle blocks stay
`[ok]` because blocks fold the stored leaf hashes (spec §7), and this edit changed the row,
not its stored hash.

An edit to a column no leaf commits passes instead. An action row carries the fields its leaf
folds (spec §5.1) and operational columns beside them, which spec §9 tells a verifier to
ignore. In this bundle, which is of evidence format 4, change `resource_uri`, `session_id`,
`model_id`, `evaluation_trace` or `latency_us`, rewrite the manifest, and the bundle verifies
clean. The test
`an_operational_column_edited_under_a_rewritten_manifest_verifies_clean` does that, and
`a_committed_field_edited_under_a_rewritten_manifest_fails` checks the opposite for every
field §5.1 folds.

Evidence format 5 seals more. Its action leaf also folds the action's `id`, the session Pylae
minted for it, the MCP version of that session, the approval that let the call through, and
commitments to the parameters left to send and to `evaluation_trace`; and a `session_id` that
names another session than the sealed one is a discrepancy. So in a bundle of format 5 an
edited `evaluation_trace` no longer passes, nor a `session_id` changed to another session;
emptying `session_id` still does, and so do edits to `resource_uri`, `model_id` and
`latency_us`. Format 5 also keeps a commitment under a salt where format 4
keeps a bare hash of the parameters and of the response, and an erasure clears the salt
(spec §2.2, §6).

## What each check establishes, and what it does not

Everything below needs no key, so any reader of the bundle can run it. The checks are
**Level 1, structural** (spec §10), except the last two rows. The records beside an allowed
action are a note, which checks nothing. The comparison with an earlier bundle is this tool's
own, not the format's, and it runs only with `--earlier`.

| Check | Establishes | Does not establish |
|---|---|---|
| **Reading** (§9) | every row of a `.jsonl` file is one JSON object, as are `MANIFEST.json`, each entry of its `files`, and `identity.json`; and no JSON object of the bundle repeats a member name, at any depth, in `MANIFEST.json`, `identity.json`, a `.jsonl` file, or a document `config_archive.jsonl` embeds (its `content` when that is JSON, and the payload of a manifest's JWS). A bundle where either fails is unreadable (exit 2), and the error names the file and the line | who wrote the file, or what its strings say. Text an agent or a server sent is a string, and is not opened as JSON. An embedded document that is broken for another reason is left to the config anchors check (§9.2); the header of a JWS is not read. |
| **Bundle manifest** (§9.1) | every file matches the SHA-256 and size in `MANIFEST.json`, every file the export always writes is listed, and a `snapshots.jsonl` on disk is listed; `identity.json` names the manifest's `tool_version` (§9). Only the files §9 lists are opened: an entry naming any other path is a discrepancy, and nothing is opened for it. A bundle folder that is a link, or one of the files §9 lists that is a link or not a regular file, leaves the bundle unreadable (exit 2); a bundle copied as links reads once copied as files, with `cp -rL` on Unix or `robocopy /E` on Windows | anything, if the editor also rewrote the manifest. The manifest is not signed, and neither is `identity.json`: an editor who rewrites both keeps them in step. |
| **Genesis** (§4) | the chain starts at the genesis hash of the deployment fingerprint in `identity.json` or, when a `chain.identity_upgraded` leaf records that the deployment moved to that fingerprint from Free, at that of the Free fingerprint, which is recomputed from the `instance_id` in `identity.json`; the report then names that leaf, and says that the chain began on Free only when its first leaf links there | that `identity.json` names the deployment you think it does, or who wrote the record of the move: a record added to a chain that began on Free, naming whatever fingerprint `identity.json` is rewritten to declare, passes, with `--earlier` too. A chain that began on Free and moved to Pro is reported as not intact, even when it is whole, if `identity.json` does not carry the `instance_id` it began under. |
| **Chain linkage** (§5, §10) | each leaf's predecessor is the leaf before it, back to genesis. A slot no leaf holds is reported as a **gap**: not threaded, and not a discrepancy, because only Level 2 can tell whether a signed record explains it. A `proxy.chain_gap` leaf that recomputes may claim such a slot; its claim, read without its signature, locates a leaf beside the slot that is not what the claim says, and a claim with no `prev_hash`, as producers before product version 0.2.2 wrote them, is noted. A claim is read only from a leaf above the slot it names (§9.3, §10, the MAY) | that the whole chain was not rebuilt from scratch. Every hash here is keyless, so anyone who can rewrite the rows can recompute all of them. A claim proves nothing at this level: the slot stays a gap. |
| **Leaf recomputation** (§5) | every action, erasure, event and response leaf re-hashes from its row, by the constructions of the evidence format the bundle declares (§3, §9), and an action row with no slot of its own carries only its response leaf (§9); a leaf with no predecessor to recompute against is named as not recomputed, never counted as passing. In format 5, an action that is not erased and carries no salt is a discrepancy, and so is a `session_id` that names another session than the sealed one | the truth of what a row records, or anything its leaf does not fold. A leaf commits the fields spec §5 lists, not the row as written: an action row's operational columns, such as `model_id`, and in format 4 `session_id`, verify clean after an edit under a rewritten manifest. So does an edited `response_summary`, the stored response: its leaf commits `response_raw_hash`, and `pylae-verify` does not hold one to the other. `pylae chain export` does, beside both levels, for a response that was not truncated; what the row keeps of a truncated one is checked by neither. |
| **Merkle blocks** (§7) | each sealed block's root recomputes from its leaves and is bound to `actions_count`; blocks link to each other; a sealed block with a slot of its range that no leaf holds is a gap, named: not intact, and its root not judged, since whether the lost leaf entered it the evidence does not say (§10); a block number two rows hold fails, and a `blocks.jsonl` out of ascending order is a note; a header holding a number or a slot outside 1 to 2^53 − 1, or a range that ends before it starts, is reported and never read as a bound. A block's leaves are read by the rows its range holds, so a forged range costs what the bundle does; `identity.json`'s `last_sealed_version` is the highest slot a block reaches (§9) | that the blocks match any copy you received earlier: that is what `--earlier` compares. Dropping blocks from the end is seen only while `identity.json` is not rewritten too. |
| **Tombstones** (§6) | each GDPR erasure's `tombstone_hash` recomputes and matches the `redacted_marker_hash` on the action it erased; an erased action without that marker is reported; an erased row that still carries a column the erasure clears, in format 5 the salt of its commitments among them, is a partial erasure, reported as a note when the Pylae version that exported the bundle predates clearing that column | the erased content. It is gone by design, and only its hash commitment remains. The check runs from each erasure to its action, not the other way round: in format 4 a marker added to a row that no erasure targets can pass. In format 5 it does not on a row with an action leaf, which without its salt is reported as not erased, and with it as a partial erasure. |
| **Forensic snapshots** (§2.2, §9) | each `snapshot_hash` recomputes from the six inputs the bundle ships | that the inputs were right when they were captured. The action leaf commits to the snapshot's *hash*, so an edited input is invisible to the leaf check. The test `editing_a_snapshot_input_is_caught_only_by_the_snapshot_recompute` shows that this check catches it. |
| **Config anchors** (§9.2) | every archived config (effective rules, CVE feed, rule manifest as payload or JWS) re-hashes to its own address, and the anchors come from a `compliance.config_active` leaf in the chain (its signature is Level 2 material and is not checked here), so a dropped archive row is reported | completeness. An anchored hash with no row is reported as a note, not a failure (spec §9.2). Tool pins are not exported; the rule-set fingerprints a demoted pin names are anchors too, and a missing one is reported like the others. |
| **Records beside an allowed action** (§9.3, §10), a note | which records the rows hold for each allowed action in a sealed block: its response leaf, or an event that says its delivery is uncertain, its response was not sealed, or its request was not sent. It counts the actions with none and with more than one, gives their slots, and says how many allowed actions are in no block. The verdict and the exit code do not depend on it | what became of a call. An action with none of these records may have been sent and answered, and a response leaf does not say whether the server or Pylae answered. In format 4 no leaf seals which action a response belongs to; in format 5 the action leaf and the response leaf both seal the action's `id`. In both, a response-not-sealed event names a slot, which another row may hold when the action's own was never written. The note is worth no more than what Level 1 concluded, which its first line says. |
| **Block signatures** (`--key`, §7.1), format 5 | with the public key of the deployment, which you got from it by another way than the bundle: each signature a block carries verifies with that key, over the block's number, range, count, root, link to the block before and last leaf hash; no block lacks one after a block that carries one; and which slots hold a leaf a signature covers, and which are under none. A signature covers the leaves that recompute back from the last slot of its block, through the blocks before it, as far as slot 1 when no slot is empty | anything against whoever holds the deployment's host secret, the operator included, who can sign any chain; anything about the leaves after the last signed block, or about blocks missing from the end; or anything across a slot no leaf holds: a signature covers neither the leaf after it nor those before it. A deployment with no host secret signs nothing, and a bundle of format 4 has no signature: with a key the result is then `UNSIGNED`, exit 3. Without `--key` no signature is judged, and a chain rebuilt whole passes, as it always has. |
| **An earlier bundle** (`--earlier`) | every row of a bundle you kept is in this one, in the six `.jsonl` files, and every column of it says the same, sealed by a leaf or not. A row that differs and holds a value that cannot be read, such as a number no double has, counts as changed. What Pylae writes to an action after storing it is a note, with the slots, and not a change: for a call that was let through, its response, if it had none, and PII types and security flags, merged into the ones it had; the settlement of a cost it had reserved; and an erasure that this bundle carries and whose tombstone recomputes, which clears nine columns once, and in format 5 the salt with them (spec §6). The earlier bundle goes through Level 1 on its own, in one line | who changed a row, or why: a database put back from a backup lacks rows too. Nor that Pylae made a write that is a note: one made by hand in the same form is the same note, with the same exit code. `REPORT.md` and `identity.json` are not compared, and the report says so. A column this version does not know is not judged, and is named only when its row differs. Nothing is said of a slot that is a gap in the earlier bundle. |

## What it does not do

- **Level 2, attribution: skipped.** Authorship and protection against tampering by the
  operator are keyed to a per-deployment seed (spec §8). A keyless verifier reports this
  level as skipped and never as passed (spec §10). On the Free tier the seed can be derived
  from the `instance_id` in the bundle itself, so even with the seed, this layer
  establishes integrity, not authenticity (spec §8).
- **It does not re-derive decisions.** An action row records its `decision` and a
  `policy_id`, but the bundle does not archive policy content: the `config_archive` kinds
  are `effective_rules`, `cve_feed` and `manifest` (spec §9.2). This tool can confirm that
  the recorded decision was not altered after the fact. It cannot confirm the decision was
  the right one under the policy in force.
- **It does not judge the bundle as a whole** beyond the checks above. `REPORT.md` inside
  a bundle is the producer's statement. This tool verifies its bytes against the manifest
  but does not read its claims.
- **`--earlier` reaches as far as the last copy kept by someone other than the operator.**
  Whatever came after that copy can still be rebuilt. The copy is worth what its keeper is
  worth, and it is enough for them to keep the SHA-256 of its `MANIFEST.json`, which covers
  every other file: the report prints that hash for the earlier bundle it was given. A new
  database is another chain, and is not comparable with the one before it. Both bundles are
  loaded whole in memory.

## Install

From source, with Rust 1.89 or later:

```bash
cargo install --locked --path .
```

### Verify a release binary

Release archives are built and signed by [`.github/workflows/release.yml`](./.github/workflows/release.yml)
with [cosign](https://docs.sigstore.dev/) keyless signing. The first release is v0.2.0.

Each archive ships with a `.sigstore.json` bundle. To check one:

```bash
cosign verify-blob \
  --bundle pylae-verify-v0.2.0-x86_64-unknown-linux-musl.tar.gz.sigstore.json \
  --certificate-identity "https://github.com/pylaelabs/pylae-verify/.github/workflows/release.yml@refs/tags/v0.2.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  pylae-verify-v0.2.0-x86_64-unknown-linux-musl.tar.gz
```

This establishes that the archive was produced by that workflow file, run from that tag of
this repository. It does not establish that the workflow is correct. For that, read it, or
build from source at the same tag.

## Usage

```bash
pylae chain export --out ./evidence   # on the Pylae host
pylae-verify ./evidence               # anywhere
```

With a bundle of the same deployment that you kept from before, `--earlier` also says whether
anything in it is missing from the new one, or changed:

```bash
pylae-verify --earlier ./evidence-kept ./evidence
```

The option goes before or after the folder, once, and takes the argument after it as it is.
After `--` there are no options.

With the public key of the deployment, `--key` also checks the signatures its blocks carry,
in a bundle of evidence format 5, and says which slots they cover:

```bash
pylae-verify --key <64 hexadecimal digits> ./evidence
```

Get the key from the deployment by another way than the bundle, and before you need it: a
key that comes with the evidence proves nothing. `--key` goes once, like `--earlier`, and
with it too: the key is then held to the bundle verified, not to the earlier one.

| Exit code | Meaning | With `--earlier` | With `--key` |
|---|---|---|---|
| `0` | structural verification passed, or `--help` / `--version` asked for | the bundle passed, and no row of the earlier one is missing or changed, other than as the notes say | the bundle passed, and every signature its blocks carry verifies; the report says which slots they cover |
| `1` | a discrepancy was found; the report names it | also when a row of the earlier bundle is missing or changed, or that bundle is not intact | also when a signature does not verify with the key, or a block has none after one that carries one |
| `2` | usage error, or the bundle could not be read, or it declares an evidence format this version does not read: it says so, and not that the bundle was altered | also when the earlier bundle could not be read, or declares such a format | also when what follows `--key` is not a public key |
| `3` | no discrepancy, and slots no leaf holds remain — gaps that leave linkage unproven across them, or a sealed block whose root is then not judged: neither passed nor failed (spec §10) | the same, of the later bundle; a gap in the earlier one is a note | also when no block carries a signature, so nothing was checked against the key: `UNSIGNED`, which goes before the gaps |

Scripts should read the exit code. The report text is not a stable interface.

## Specification and versioning

[`docs/EVIDENCE-FORMAT.md`](./docs/EVIDENCE-FORMAT.md) is the contract. It is currently
**version 0.3, draft**. `pylae-verify --version` prints the spec version this build
implements. [`tests/spec.rs`](./tests/spec.rs) fails if that version differs from the
document's header, and it recomputes the conformance vectors of §2.3 and §11.2 from the
document text.
Spec §11 states that an implementation which cannot reproduce §2.3 is not conformant.

How the spec, the constructions and this tool are versioned, and what this build does with
input from a newer format, is in [`VERSIONING.md`](./VERSIONING.md).

The spec is meant for anyone who wants to write another verifier. This one depends on
`sha2`, `serde`, `serde_json`, `hex` and, for `--key`, `ed25519-dalek`
([`Cargo.toml`](./Cargo.toml)), and on no Pylae crate.

## Test fixtures

Both bundles under `tests/fixtures/` are written by the producer's own export path, from deployments its test generators build.

`demo-bundle` is frozen: it is the bundle Pylae 0.2.1 exported, kept as the evidence an older
producer left, which every later release of this tool must still read. It covers breadth: 50
action leaves, 13 erasures, a signed event leaf and sealed blocks. Its archived CVE feed
(`config_archive.jsonl`, kind `cve_feed`) is the placeholder list Pylae 0.2.1 shipped: all but
one of its entries name an advisory that does not exist or that concerns other software.
`conformance-bundle` is regenerated from the producer's tree. Both are of evidence format 4.
The bundles of format 5 the tests read are built by the tests themselves, leaf by leaf from
the specification, and spec §11.2 publishes a vector of that format.

```bash
# in the Pylae core repo
PYLAE_FIXTURE_OUT=<empty-dir> cargo test --bin pylae emit_conformance_fixture -- --ignored
```

It covers the shapes a demo run never produces: a truncated request payload, a captured
response leaf, a forensic snapshot with its inputs, all four content-addressed referents, a
signed leaf of each type spec 0.2 adds to the signed list, and an action row whose only leaf
is its response. Each generator asserts the shapes it exists to provide, so a
fixture that stops carrying one fails when it is generated instead of silently making a
test vacuous.

Neither fixture can exercise Level 2. Both generators pin the deployment fingerprint to 32 zero
bytes, and no seed derivable from either bundle reproduces its event signatures. The genesis
check passes on them, but it binds each chain to that zero fingerprint and not to a deployment.

## License

Apache License 2.0. See [`LICENSE`](./LICENSE). The Pylae product is proprietary and
licensed separately. The verifier and the evidence format are open.
