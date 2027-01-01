# Versioning

Three things carry a version, and they move independently.

| What | Where it is written | Current |
|---|---|---|
| The evidence format specification | header of [`docs/EVIDENCE-FORMAT.md`](./docs/EVIDENCE-FORMAT.md) | 0.3 (draft) |
| Each cryptographic construction | its domain separator, spec §3 (`pylae:chain_hash:v4` and `pylae:chain_hash:v5`, `pylae:genesis:v2`, …) | per construction |
| The evidence format of a bundle | `evidence_format` in its `identity.json`, spec §9; none declared is format 4 | 4 and 5 are read |
| This tool | `Cargo.toml`, printed by `pylae-verify --version` | 0.2.0 |

`pylae-verify --version` prints the tool version and the spec version it implements. A
test (`tests/spec.rs`) reads the header of the vendored spec and fails if the two disagree,
and reproduces the conformance vectors of §2.3 and §11.2 from the document text rather than
from a copy.

## What a bundle does and does not say about its format

A bundle of evidence format 5 declares it: `identity.json` carries `"evidence_format": 5`.
One that declares nothing is of format 4, the only one there was before the field existed.
The format says which construction builds the action, erasure and response leaves and the
tombstone (spec §3); it is not the version of this specification, and neither is
`tool_version`, which `identity.json` and `MANIFEST.json` carry and which is the version of
the Pylae product that exported the bundle. Per spec §11, a verifier selects each
construction by the persisted version or kind, never by guessing, and never tries a second
construction where the first does not recompute.

What this build does with input it was not written for:

| Input | Behaviour | Source |
|---|---|---|
| A field it does not know, on any line | ignored, and with `--earlier` named only when the row differs, not compared; a name repeated in its object, or in any object inside it, leaves the bundle unreadable, exit 2 | spec §9 |
| A row of a `.jsonl` file, a `MANIFEST.json` or an entry of its `files`, or an `identity.json`, that is not a JSON object, such as a list of its values | rejected: unreadable, exit 2 | spec §9 |
| An `event_type` whose payload it does not interpret | hashed as part of the leaf, not interpreted | spec §9, `events.jsonl` |
| A record beside an allowed action (spec §9.3) that names no action of the bundle | hashed as any leaf; counted beside no action, and not a failure | spec §10 |
| A `config_archive.jsonl` row of unknown `kind` | reported as a note (`unknown config kind`), not a failure; a name repeated in an object of its `content`, when that is JSON, leaves the bundle unreadable, exit 2 | `src/verify.rs`, spec §9 |
| An `identity.json` that declares an evidence format other than 4 or 5 | not verified: exit 2, with the format it declares and the ones this version reads; it is not called altered, and nothing else of it is judged | spec §9 |
| An `evidence_format` that is not an integer of 64 bits | `identity.json` is unreadable, exit 2 | spec §9 |
| A leaf produced under a domain separator other than the one §3 gives for the format the bundle declares | leaf recomputation fails; the bundle is reported **not intact** | spec §11 |
| A `signature` on a block of a bundle of format 4 | not read: format 4 has none, and with `--key` the result is `UNSIGNED` | spec §7.1 |
| `blocks.jsonl` out of ascending `block_number` order | verified in ascending order; a note | spec §9 |
| A `block_number` two rows of `blocks.jsonl` hold | a discrepancy, named as such | spec §9 |
| A `MANIFEST.json` entry naming anything but one of the files spec §9 lists, or naming `MANIFEST.json` itself | a discrepancy; nothing is opened for it | spec §9.1 |
| The bundle folder, or a file spec §9 lists, that is a link or not a regular file | rejected: unreadable, exit 2 | spec §9.1 |
| An `identity.json` whose `last_sealed_version` is not the highest block's, or is absent, or whose `tool_version` is not the manifest's | a discrepancy | spec §9 |
| A slot, a block number or a block range outside 1 to 2^53 − 1 | a discrepancy, and never read as a bound | `src/verify.rs` (`DOMAIN_MAX`) |
| An event row with a slot and a `null` `event_uid` or `chain_hash` | a leaf that does not recompute, not an unreadable bundle | spec §9 |
| A `proxy.chain_gap` claim with no `prev_hash` (written before product version 0.2.2) | read; a note says the leaf before its slot is not held to it | spec §9.3, §10 |
| A `proxy.chain_gap` claim of a slot at or above its own leaf's | not read | spec §9.3 |
| An action row with a null `chain_version` (its only leaf is its response, spec 0.2) | its response leaf is read, and no action leaf | spec §9 |
| A sealed block with a slot of its range no leaf holds | a gap, the block named and its root not judged; exit 3 when nothing else is wrong | spec §10 |
| An erased row still carrying a column the exporting version did not yet clear | a note, not a failure | spec §6 |

A bundle that declares a newer format is told apart from an altered one: this verifier says
that it cannot verify it. A leaf built with another construction than the one of the format
its bundle declares is not: it fails like a tampered one.

## The policy

**Specification.** `MAJOR.MINOR`.

- While the major version is `0` the document is a draft (its header says so) and any
  release may change anything.
- From `1.0`:
  - **Minor** — a change that alters no preimage, no domain separator and no canonical
    encoding, and that a verifier of the same major version can meet without misreporting.
    This covers clarifications of which stored value feeds an unchanged construction (spec
    §9, the `params_hash` rule, is an example), new event types, new optional fields, and new
    `config_archive` kinds (an older verifier reports them as notes; see the table above).
  - **Major** — any change to a preimage, a domain separator, the canonical encodings (§2),
    the Merkle construction (§7), a field becoming required, or a new file in the bundle
    (§9), whose entry a verifier of the same major version reports as a discrepancy. Spec
    §11 already requires the affected separator to be bumped in the same change.
- The conformance vectors (§2.3, §11.1) are normative. A change that alters them is a
  change to the construction.

**Tool.** Semantic versioning over these interfaces:

- the exit codes: `0` structural verification passed (and `--help` or `--version` asked
  for), `1` a discrepancy was found, `2` usage error or unreadable bundle, `3` no
  discrepancy, and slots no leaf holds remain — gaps that leave linkage unproven across
  them, or a sealed block whose root is then not judged (spec §10). In 0.2.0, `3`
  arrived (a bundle whose only problem is gaps exited `1` before it), `--help` and `-h`
  moved from `2` to `0`, and a second argument, ignored before, became a usage error;
- the option `--earlier <earlier-bundle-dir>`: its name, the value it takes, and what the
  exit codes say with it — `1` also when a row of the earlier bundle is missing or changed,
  or that bundle is not intact, `2` also when it could not be read, and `3` of the later
  bundle alone;
- the option `--key <public-key>`: its name, the value it takes, and what the exit codes say
  with it — `1` also when a block signature does not verify with the key, or a block has
  none after one that carries one, `2` also when its value is not a public key, and `3`
  also when no block carries a signature, which goes before the gaps;
- the spec versions and the evidence formats it reads.

The human-readable report text is **not** a stable interface; scripts should read the exit
code.

- **Patch** — fixes that change no verdict on a conformant bundle.
- **Minor** — support for a new minor spec version, new checks that report notes only, or a
  new option: a run that does not use it keeps its verdict and its exit code.
- **Major** — dropping support for any spec version or construction version, or a change to
  the exit codes.

**Old evidence.** Once a release verifies a construction version, later releases of the
same tool major version keep verifying it. Evidence exported years ago must still be
checkable with a current binary.

## Where the spec comes from

`docs/EVIDENCE-FORMAT.md` is published here, next to the code that implements it.
The Pylae product team writes it. A change to it lands in this repository as its own commit,
together with the code and tests that implement the change, so the document's version and the
spec version this tool prints move in the same commit. The tool's own version moves
separately.
