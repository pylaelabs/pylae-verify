# Pylae Evidence Format Specification

*Version 0.3 (draft) · derived from the reference implementation at the product version after 0.2.6 · status: DRAFT: while its major version is 0, any version of this document may change anything.*

This document specifies the on-disk format and cryptographic construction of a Pylae
**evidence bundle** — the output of `pylae chain export` — in enough detail for an
independent implementation (`pylae-verify`, Apache-2.0) to re-check it **without access to
the Pylae source code and without any secret key**.

It is the contract that makes Pylae's "closed core, open verification" model real: trust in
the evidence rests on the public constructions below, not on the closed binary.

> **Scope of independent verification.** Everything a third party can verify **keyless** is
> specified normatively in §2–§7 (the *structural* layer). The *attribution* layer (§8) is
> keyed to a per-deployment secret and is **not** independently verifiable by a third party;
> it is described but not offered as a third-party guarantee. See §8 and §10.

---

## 1. Primitives and notation

- **Hash:** SHA-256. `H(x)` denotes the 32-byte SHA-256 digest of byte string `x`.
- **Hex:** lowercase, unpadded. A "hash string" is the 64-character lowercase hex of a
  32-byte digest. `hex(b)` = lowercase hex of bytes `b`; `unhex(s)` its inverse.
- **Integers in preimages:** fixed-width **little-endian**. `u32le(n)`, `i64le(n)`,
  `u64le(n)` denote the 4- or 8-byte little-endian encodings. `bool` encodes as a single
  byte `0x00` / `0x01`.
- **`||`** is byte concatenation. **ASCII string literals** in preimages (e.g.
  `"pylae:chain_hash:v4"`) are their raw UTF-8 bytes with **no** length prefix and **no**
  terminator.
- All timestamps are RFC 3339 / ISO 8601 UTC strings and enter preimages as strings (§2).

---

## 2. Canonical encoding

Every variable-length value that enters a preimage is encoded with a single length-prefixed
binary scheme (never via a JSON serializer's text form). Two helpers:

```
write_str(s)      := u32le(len(utf8(s))) || utf8(s)
write_opt_str(o)  := 0x00                      if o is None
                     0x01 || write_str(s)       if o is Some(s)
```

`write_opt_str` distinguishes `None` (`0x00`) from `Some("")` (`0x01 || u32le(0)`).

### 2.1 Canonical JSON-value encoding — `write_value`

Used for structured fields (request params, security posture, cost ceiling, damage
estimate, config archive content). Recursively:

| Value | Encoding |
|---|---|
| null | `0x60` |
| false | `0x50` |
| true | `0x51` |
| string `s` | `0x30 \|\| write_str(s)` |
| number, **integer token**, fits `i64` | `0x41 \|\| i64le(n)` |
| number, **integer token**, fits `u64` (not `i64`) | `0x42 \|\| u64le(n)` |
| number, anything else | `0x43 \|\| f64le(n)` (IEEE-754 little-endian) |
| array `[v0..]` | `0x20 \|\| u32le(count) \|\| write_value(v0) \|\| …` |
| object | `0x10 \|\| u32le(count) \|\| (write_str(key) \|\| write_value(val))*` with **keys sorted** ascending by Unicode code point |

**The tag follows the JSON token, not the value**, and this is the single portability trap
in this section. `1` and `1.0` are different numbers here: the first encodes
`0x41 || i64le(1)`, the second `0x43 || f64le(1.0)`, and they hash differently. A number
written with a fraction or an exponent is a float token whatever its value — `1.0` is a
float token, not an integer that happens to have a fraction.

The three rows are tried **in order**, and the third is a genuine fallback rather than "the
float case": an *integer* token too large for `u64` does not fit either of the first two and
so takes `0x43` as well, encoded as the nearest double.

| token in the document | tag |
|---|---|
| `1` | `0x41` |
| `18446744073709551615` (fits `u64`, not `i64`) | `0x42` |
| `99999999999999999999` (integer token, exceeds `u64`) | `0x43` |
| `1.0` | `0x43` |

A verifier therefore MUST read the bundle with a parser that keeps integer and float
tokens apart, or take the token from the text itself. Several common ones do not: JavaScript's
`JSON.parse` and Go's `encoding/json` into `interface{}` both collapse `1` and `1.0` to one
double. §2.3 publishes a vector that fails immediately on such a reader rather than at a
customer's bundle, and §11 makes it a conformance requirement.

**`f64le(n)` is the double nearest the token (normative).** The `0x43` payload is the
IEEE-754 binary64 value nearest the token's exact decimal value, ties to even. That is also
the value a producer's shortest-round-trip serializer writes back out. A reader whose
decimal-to-double conversion is not correctly rounded misreads some full-precision tokens by
one unit in the last place, and hashes a different value. For example, `serde_json` without
its `float_roundtrip` feature misreads about one in ten of the doubles it writes itself. The
failure is silent until a bundle happens to carry such a token, so a producer and a verifier
MUST both read correctly rounded, or they agree only by luck.

Object keys are always sorted; arrays preserve order.

### 2.2 Derived hashes

- **`canonical_value_hash(v)`** := `hex(H(write_value(v)))`.
- **`canonical_json(v)`** — a *textual* canonical form, used only by the manifest hash
  (§9.2). It is **not** `write_value`: that one is binary and type-tagged, this one is JSON
  text. Both exist because the manifest hash is computed over a JSON document the publisher
  signed, and its preimage has to stay JSON.

  ```
  object  → "{" || ( canonical_json_string(key) || ":" || canonical_json(val) ) joined by ","  || "}"
              with keys sorted ascending by Unicode code point
  array   → "[" || canonical_json(v0) || "," || ... || "]"          order preserved
  string  → canonical_json_string(s)   — RFC 8259 §7 escaping, shortest form:
              only `"` `\` and U+0000–U+001F are escaped; `\b \f \n \r \t` use their
              two-character forms, every other control character uses `\u00XX` lowercase hex
  bool    → "true" | "false"
  null    → "null"
  number  → integer token → its exact decimal digits, no sign for zero, no fraction,
              no exponent;
            float token   → the **shortest decimal string that round-trips** to the same
              IEEE-754 double, **with a `.0` suffix when the value is integral**,
              and no exponent — see the bound below
  ```

  No whitespace anywhere. The branch is chosen by the token, exactly as in §2.1 — an
  integral float is a **float token**, so it keeps its fraction. **This is the rule a
  verifier is most likely to get wrong**: `min_chain_coverage` is a float token whose value
  is 99, and it serializes `99.0`, not `99`. A JavaScript verifier using `String(n)`
  produces `99` and will compute a different manifest hash for every bundle; Python's `repr`
  happens to agree. §2.3 publishes the vector.

  **Bound (normative).** The decimal-without-exponent form does not exist for every double:
  past a magnitude the shortest round-tripping form switches to exponential notation, and
  where it switches is a property of the producer's formatter rather than of this format. So
  the rule above is not extended to cover it. Instead: **a manifest payload MUST NOT carry a
  number whose shortest round-tripping form requires an exponent.** Every float the payload
  carries today is a small ratio or percentage (`min_chain_coverage`, the rubric bands), and
  a verifier that encounters an exponent in a canonical form MUST report the row unresolved
  rather than guess a form. This bounds the construction instead of specifying something a
  third party could not reproduce; `canonical_json` is used only here (§9.2), so the bound
  costs nothing elsewhere.
- **`params_hash(params)`** := `""` (the empty string) when `params` is absent; otherwise
  `canonical_value_hash(params)`. The empty-string sentinel is unambiguous because
  `params_hash` is itself length-prefixed wherever it is consumed. In evidence format 5 (§3)
  it is `""` when `params` is absent and otherwise the content commitment below.
- **`content_commitment(salt, v)`** (evidence format 5) :=
  `hex(H( "pylae:content_commitment:v1" || salt || write_value(v) ))`, where `salt` is 32 raw
  bytes with no length prefix. It is what format 5 keeps of a content where format 4 keeps
  its bare hash. The row of an action carries one salt, `commitment_salt` (§9), and under it
  are committed the action's params, the params left to send, its response and the trace of
  its decision. Whoever holds a content and the salt recomputes its commitment. Without the
  salt, which an erasure clears (§6), a candidate content cannot be held against it. §11.2
  publishes a vector.
- **`snapshot_hash`** commits the contemporaneous forensic snapshot. Preimage (fixed field
  order — reordering re-keys every leaf):
  ```
  "pylae:snapshot_hash:v1"
    || write_value(security_posture)
    || write_value(cost_ceiling)
    || write_opt_str(agent_profile_id)
    || u32le(count(active_policy_ids)) || write_str(id)*     // in stored order
    || write_opt_str(active_contract_id)
    || write_value(damage_estimate)
  ```
  `snapshot_hash` := `hex(H(preimage))`.

  **The inputs travel in the bundle (`snapshots.jsonl`, §9), and a verifier MUST recompute
  from them.** Comparing the result against the `snapshot_hash` in `actions.jsonl` is the
  only check that sees a snapshot altered after the fact: the action leaf commits to the
  *hash*, so a producer-side change to an input that leaves the hash alone recomputes clean
  at every other level. A verifier that carries the file and never recomputes it reports a
  bundle as intact on the strength of a commitment it did not check — a mismatch here is a
  Level 1 failure, like any other recomputation that does not reproduce.

### 2.3 Conformance vector — canonical encoding

Both encoders over one object carrying both number tokens. **These values are normative.**

```
input            {"float":1.0,"int":1}

write_value      100200000005000000666c6f617443000000000000f03f03000000696e74410100000000000000
  hex(H(...))    de789bfc10c30559c6087d3df7dbb5bc7eee0f3401d46576fce25ab66b09b55d

canonical_json   {"float":1.0,"int":1}
  hex(H(...))    049a286599a6c0887e4bce2e4505ab4cee4faff27488688ebba3dfa0f8addb69
```

Read the binary form against §2.1: `10` opens the object, `02000000` counts its two
members, and the keys appear **sorted** (`float` before `int`). Then `float` takes
`43` + `000000000000f03f` — the IEEE-754 bytes of 1.0 — while `int` takes `41` +
`0100000000000000`. **The two members hold the same numeric value and encode differently.**

An implementation whose JSON reader collapses the two tokens cannot produce either line: it
sees one object with two equal numbers, and emits either two `41`s or two `43`s. That is the
point of pairing them — the failure lands here, on a published vector, instead of on a
bundle whose agent happened to send `1.0`.

---

## 3. Domain separators

All ASCII, raw bytes, no length prefix. Changing any string re-keys every artifact under it.

**Evidence formats.** A bundle is of one evidence format, which its `identity.json` declares
as the integer `evidence_format` (§9); a bundle that declares none is of format 4. The format
says which construction builds the action leaf, the erasure leaf, the response leaf and the
tombstone, and its number is the version in the separator of the action leaf. Format 5 adds
the content commitment (§2.2) and the block signature (§7). Genesis, the event leaf, the
snapshot, the Merkle constructions and the attribution layer are the same in both. Where this
document gives a construction once, it holds for both formats; where it gives two, it says
which format each is of.

| Constant | Value |
|---|---|
| Action/erasure leaf, format 4 | `pylae:chain_hash:v4` |
| Action/erasure leaf, format 5 | `pylae:chain_hash:v5` |
| Genesis | `pylae:genesis:v2` |
| Tombstone, format 4 | `pylae:tombstone:v1` |
| Tombstone, format 5 | `pylae:tombstone:v2` |
| Event leaf | `pylae:event_chain_hash:v1` |
| Response leaf, format 4 | `pylae:response_chain_hash:v1` |
| Response leaf, format 5 | `pylae:response_chain_hash:v2` |
| Content commitment, format 5 | `pylae:content_commitment:v1` |
| Block signature, format 5 | `pylae:block_signature:v1` |
| Snapshot | `pylae:snapshot_hash:v1` |
| Event HMAC key (HKDF info) — *attribution* | `pylae:event_hmac:v1` |
| Event HMAC preimage — *attribution* | `pylae:event_preimage:v1` |
| Event UID — *attribution* | `pylae:event_uid:v1` |
| Deployment Ed25519 key (HKDF info) — *attribution* | `pylae:deployment_sign:v1` |
| Seed (HKDF **salt**, not info) — *attribution* | `pylae:seed:v1` |
| WAL-intent row MAC — *attribution* | `pylae:wal_intent:v2` |

**Leaf-kind bytes** (second byte of every chain-leaf preimage):

| Kind | Byte |
|---|---|
| Action | `0x00` |
| Erasure | `0x02` |
| Event | `0x03` |
| Response | `0x04` |

**Merkle domain bytes:** leaf `0x00`, internal `0x01`.

The response leaf and the tombstone fold the same fields in both formats. Their separators
differ all the same, because what feeds one of their fields does: a content commitment in
format 5, a bare hash in format 4. A separator means one construction, so no leaf of one
format recomputes in the other.

---

## 4. Genesis

The chain's first predecessor hash binds it to the deployment fingerprint:

```
genesis      := H( "pylae:genesis:v2" || fingerprint_bytes )
genesis_hash := hex(genesis)
```

`fingerprint_bytes` are the raw bytes of the deployment fingerprint the chain began under. A
fingerprint is derived from the `instance_id` and, on Pro, the host secret (§8). `identity.json`
declares the one the deployment had when the bundle was exported (`stored_seed_fingerprint`). It
is also the one the chain began under, unless the deployment began on Free and moved to Pro: the
move changes the fingerprint and rewrites no leaf, so the first leaf still links to the genesis of
the Free fingerprint.

The **Free fingerprint** of an `instance_id` is `hex(SHA-256(seed))`, with the seed of §8 and no
host secret: computing it needs no key. §11.1 publishes one, and its genesis.

**Which fingerprint a chain is read from (normative).** A verifier MUST start from the Free
fingerprint of the `instance_id` in `identity.json` when `events.jsonl` carries a
`chain.identity_upgraded` leaf (§9.3) whose `new_fingerprint` is `stored_seed_fingerprint` and
whose `old_fingerprint` is that Free fingerprint; and from `stored_seed_fingerprint` in every
other case.

- It MUST compute the Free fingerprint, and MUST NOT take `old_fingerprint` from the record
  unchecked: the chain would then begin wherever the record says.
- The record counts whatever its slot, in a block or not. There may be several: a move that was
  cut short leaves its record, and the one that completes writes another.
- The record's leaf is recomputed in the walk like any other (§10). One that does not recompute
  is a discrepancy, and one whose predecessor is missing is a gap's: neither passes.
- An `instance_id` that is `null`, or is not a UUID, has no Free fingerprint. A UUID is 32 hex
  digits, in either case, alone or with hyphens; only the form with hyphens may also be in
  braces or after a lower-case `urn:uuid:`.

A chain whose first leaf does not link to the genesis so found MUST NOT validate here: it is
another deployment's, it was altered, or `identity.json` does not carry the `instance_id` it began
under. A producer exports `instance_id` as `null` when its database records none, so the chain of
a deployment that moved from Free to Pro may be whole and its bundle not show it.

This says where the chain begins, and not who wrote it. Nothing here is checked with a key, so
whoever can rewrite the rows can also add a record of a move from Free to a chain that
began there, and declare the fingerprint it names. The declared fingerprint is not proved by the
bundle.

---

## 5. Chain leaves

Each recorded row is a **leaf** with a `chain_version` (monotonic position), a `prev_version`
(by construction `chain_version - 1`), and a `prev_hash` (the predecessor leaf's hash string,
or `genesis_hash` for the first). `prev_hash`, `params_hash`, `snapshot_hash`, and all other
hash-valued fields enter preimages as their **hex strings** via `write_str`.

Every leaf hash := `hex(H(preimage))`. The four preimages, each as format 4 builds it, and
then what format 5 changes in it:

### 5.1 Action leaf (`0x00`)
```
"pylae:chain_hash:v4" || 0x00
  || i64le(chain_version) || i64le(prev_version) || write_str(prev_hash)
  || write_str(agent_id) || write_str(method) || write_opt_str(tool_name)
  || write_str(params_hash) || write_str(decision) || write_opt_str(decision_source)
  || write_opt_str(policy_id) || write_str(server_id) || write_str(timestamp)
  || write_str(snapshot_hash)
  || bool(request_params_truncated) || i64le(request_params_original_size)
```

`params_hash` here always commits the params **as they arrived**, before the producer
applied any truncation — `request_params_truncated` and `request_params_original_size`
record that truncation happened without changing what was committed. §9 gives the
normative rule for recovering that value from a bundle.

**Format 5.** The same fields, in the same order, under `"pylae:chain_hash:v5"`, and after
them:

```
  || write_str(id) || write_opt_str(internal_session_id)
  || write_opt_str(mcp_protocol_version) || write_opt_str(forwarded_params_hash)
  || write_opt_str(approved_escalation_id) || write_opt_str(evaluation_trace_hash)
```

- `params_hash` is the content commitment (§2.2) to the params as they arrived, under the salt
  of the action's row; `""` when there are none.
- `id` is the action's own, and `internal_session_id` the session the producer minted for the
  connection the call came on: both in the hyphenated lower-case text the row carries. A row
  also carries `session_id`, the session the client named, which is null over stdio. No leaf
  folds it, and §9 holds it to the sealed one.
- `mcp_protocol_version` is the MCP version negotiated for that session.
- `forwarded_params_hash` is the commitment, under the same salt, to the params the producer
  left to send once it had applied its policies. It is present when the sealed `decision` is
  `allow`, `""` when there are no params, and absent on every other decision. It equals
  `params_hash` if and only if what was left to send is what arrived. It does not say that a
  request was sent (§9.3).
- `approved_escalation_id` is the id of the approved escalation that let the call through,
  whatever the final decision; absent when there was none. The producer mints it, it names
  nobody, and an erasure keeps it (§6).
- `evaluation_trace_hash` is the commitment, under the same salt, to `evaluation_trace`, the
  breakdown of the decision the row carries, taken as a value (`write_value`) and not as its
  text; absent when the row carries no trace.

### 5.2 Erasure leaf (`0x02`)
```
"pylae:chain_hash:v4" || 0x02
  || i64le(chain_version) || i64le(prev_version) || write_str(prev_hash)
  || write_str(target_action_id) || write_str(actor) || write_str(reason)
  || write_str(timestamp) || write_str(tombstone_hash)
```
`actor` is opaque to the leaf and to the tombstone (§6), which fold the same text; §9 says what
a producer writes in it.

**Format 5.** The same fields under `"pylae:chain_hash:v5"`.

### 5.3 Event leaf (`0x03`)
```
"pylae:event_chain_hash:v1" || 0x03
  || i64le(chain_version) || i64le(prev_version) || write_str(prev_hash)
  || write_str(event_uid) || write_str(event_type) || write_str(timestamp)
  || write_str(details_canonical_hash)
```
`details_canonical_hash` = `hex(H(write_value(details)))`. `event_uid` is defined in §8; a
keyless verifier treats it as an opaque string it reads off the row (the leaf hash still
binds it structurally).

### 5.4 Response leaf (`0x04`)
```
"pylae:response_chain_hash:v1" || 0x04
  || i64le(chain_version) || i64le(prev_version) || write_str(prev_hash)
  || write_str(action_id) || write_str(response_raw_hash)
  || bool(response_truncated) || i64le(response_original_size) || write_str(timestamp)
```

**Format 5.** The same fields under `"pylae:response_chain_hash:v2"`. `response_raw_hash` is
the content commitment (§2.2) to the response, under the salt of the row of the action it
answers.

The verifier selects the preimage by the leaf's **persisted kind**, never by heuristic. The
distinct domain separator + kind byte make a forged payload of one kind unable to collide
with another.

---

## 6. Tombstones (GDPR erasure)

Erasure redacts an action's params in place while keeping the chain recomputable. The
redaction is closed by a tombstone:

```
tombstone_hash := hex(H(
    "pylae:tombstone:v1"
      || write_str(action_id) || write_str(redacted_at) || write_str(actor)
      || write_str(reason) || write_str(original_params_hash) ))
```

`tombstone_hash` is stored in **two** places: the action row (`redacted_marker_hash`) and
the matching erasure event (`tombstone_hash`), and is folded into the erasure leaf (§5.2).

**Format 5.** The same fields under `"pylae:tombstone:v2"`. `original_params_hash` is the
commitment the action's row carried to its params (§2.2), copied as it was.

**What the redaction clears, and what it cannot (normative).** The redaction nulls
`request_params`, `response_summary`, `evaluation_trace`, `pii_detected`, `metadata`,
`resource_uri`, `prompt_name`, `security_flags` and `response_hash`, and sets the four
`redacted_*` marker fields — `redacted_marker_hash`, `redacted_at`, `redacted_actor` and
`redacted_reason` — in the same transaction. In format 5 it nulls a tenth column with them,
`commitment_salt`: an erased row that still carries its salt is one whose content a candidate
can still be held against. A row carrying one set without the other is a
partial erasure and MUST be surfaced. The rule is exhaustive in both directions:

- a row with any marker set MUST have all four set, MUST have every cleared column null, the
  nine of format 4 or the ten of format 5, and MUST be the target of an erasure leaf (§5.2) — a
  marker with no erasure is an erasure the chain never recorded;
- a row that an erasure leaf targets MUST carry the markers.

**Rows from earlier producers.** Producers before 0.2.1 did not clear `resource_uri`,
`prompt_name` and `security_flags`, and producers before 0.2.5 did not clear `response_hash`.
A verifier judges a bundle by the producer that exported it, `tool_version` in
`MANIFEST.json`: an erased row that still carries a column its exporter did not yet clear is a
note, not a discrepancy. The erasure leaf does not record which producer performed the
erasure, so a row erased by an earlier producer and exported by a later one reads as a partial
erasure: a limit of the format.

Each failing row is surfaced once, naming what it lacks. These are Level 1 checks: every
field they read is in the bundle and none needs a key.

The boundary is not a policy choice: **a field committed by the action leaf preimage (§5.1)
cannot be cleared without making that leaf unrecomputable.** Every field §5.1 folds is
therefore retained by construction, and a conforming producer MUST NOT null one. The list
is §5.1's and is not repeated here: an enumeration copied into this section is an
enumeration that can fall behind the preimage, and a verifier reading a short copy would
report a committed field as one the redaction merely chose to keep. Of what §5.1 folds,
`params_hash` is derived (§9) and `prev_hash`, `prev_version` and `snapshot_hash` are not
columns of the action row; the rest — `chain_version`, `agent_id`, `method`, `tool_name`,
`decision`, `decision_source`, `policy_id`, `server_id`, `timestamp`,
`request_params_truncated` and `request_params_original_size` — are the columns an erasure
cannot touch. In format 5 so are the six that format adds to the leaf: `id`,
`internal_session_id`, `mcp_protocol_version`, `forwarded_params_hash`,
`approved_escalation_id` and `evaluation_trace_hash`. A deployment that needs one of those
fields to be erasable has to stop
committing it in the preimage — a domain-separator version bump under §11, not an erasure
change. Producers MUST NOT write into a committed field content of the call that can be a
person's data and that they also expose in an erasable column: the erasable copy is cleared,
the committed copy is not, and the tombstone then attests a destruction that did not happen.
The name of the tool called, an identifier the producer mints (`policy_id`,
`approved_escalation_id`) and the word that names a control (`decision_source`) are not such
content and MAY appear in both; an erasure keeps the committed copy, and this section lists
it among what it keeps. A commitment under the row's salt MAY stay, because the erasure
clears the salt.

**What an erased row leaves to hold a candidate against.** In format 4 the row of an erased
action keeps `request_params_raw_hash` and `response_raw_hash`, and its erasure keeps
`original_params_hash`: bare hashes of the content, which whoever holds a candidate for that
content confirms it against. In format 5 those values, and `forwarded_params_hash` and
`evaluation_trace_hash` with them, are commitments under a salt the erasure cleared: what the
row, the erasure and the chain keep confirms no candidate. The size of the params and of the
response stays sealed. And the format does not reach what holds the content itself: a bundle
or a copy made before the erasure carries content and salt; and another action that is the
same call, and is not erased, carries the same params. The action that opened an escalation,
the calls that joined it and the call its approval let through are the same call, and
`approved_escalation_id`, which an erasure keeps, ties the last of them to that escalation.

**How an erased row reads (normative).** The columns §5.1 commits are kept by construction;
every other column the row still carries is kept only because the redaction does not name
it, and a verifier MUST NOT report the two alike. What the redaction destroys is the evaluation's
inputs and its trace — the columns listed above — and not the coarse grounds of the call:
`decision_source` names which control decided (a policy, a contract, the cost ceiling, a cost
that could not be resolved, the blast-radius scorer, the security posture), `policy_id` names
the rule that matched when one did, and the bundle ships no rule catalogue, so that identifier
names a rule without disclosing it. In format 5 the row also keeps `approved_escalation_id`,
which approval let the call through when one did, and the commitments to what was erased.
An erased action that carried a forensic snapshot still ships it in
`snapshots.jsonl` (§9), `damage_estimate` included. A verifier that renders an erased action
MUST mark it as erased — the row carries `redacted_marker_hash` (§9) and its tombstone
resolves under the rule below — and MUST NOT present what the row still carries as content
the erasure left standing: it is the fact of a decision and the coarse grounds of it, not a
finding about the subject, and a verifier's report that presents it as the latter overstates
what the evidence holds.

**Resolution rule (normative).** When recomputing an *erased* action's leaf, the verifier
recomputes `tombstone_hash` from the erasure event's own fields and:

- **Verified** — recompute equals BOTH stored copies. The erasure is legitimate.
- **Inconsistent** — recompute disagrees with either copy. MUST be surfaced.
- **NotErased** — neither a marker on the row nor an erasure event targeting it → ordinary
  path. One without the other is not NotErased: it is the partial erasure the rule above
  surfaces.

The verdict is an integrity signal about the erasure record itself and MUST be reported on
its own terms. Which stored value supplies the action's `params_hash` is a **separate**
decision, governed by §9. A verifier that has the raw commitment therefore still recomputes
an erased leaf correctly while reporting `Inconsistent`; the two signals are independent,
and conflating them would report a tampered tombstone as generic chain damage.

This is how an out-of-band SQL wipe or a hand-forged tombstone is caught rather than
silently accepted.

---

## 7. Merkle blocks

Sealed blocks commit ranges of leaves. Leaves enter the tree as the **bytes of their
64-char hex hash string**.

```
hash_leaf(leaf_hex)      := H( 0x00 || utf8(leaf_hex) )            // 32 bytes
hash_internal(l, r)      := H( 0x01 || l || r )                    // l,r,result: 32 raw bytes
```

`merkle_root(leaves)`: build levels bottom-up; at each level pair `(level[i], level[i+1])`;
for an **odd** trailing element, pair it with **itself** under `hash_internal` (never
re-hashed as a leaf). Empty input has no root.

**Block root** binds the leaf count:
```
block_root := hex(H( 0x01 || u64le(actions_count) || merkle_root_bytes ))
```
where `merkle_root_bytes` are the 32 raw bytes of `merkle_root(leaves)`. A block whose stored
`actions_count` does not match its leaf set fails — this closes CVE-2012-2459-class odd-leaf
duplication. Each block row also carries `prev_block_merkle`, `first_chain_version`,
`last_chain_version` and `last_chain_hash`, and in format 5 `signature` (below).

**Last chain hash (normative).** When one leaf alone holds a block's `last_chain_version`,
the block's `last_chain_hash` MUST equal the `chain_hash` that leaf stores, and a block where
it does not is not intact. Neither the block root nor `prev_block_merkle` covers
`last_chain_hash`, so without a key this comparison is the only check of it; the block
signature of format 5 covers it. Where no leaf holds that slot,
or more than one does, what the slot lacks or doubles is what is reported (§10).

**Membership (normative).** A leaf belongs to a block **if and only if its own chain slot
falls in `[first_chain_version, last_chain_version]`**. The slot of the Response leaf (§5.4)
is `response_chain_version`, **not** the `chain_version` of the action row that carries it —
one row holds two leaves in two unrelated slots, and a block that contains one need not
contain the other. A call sealed in the last slot of block N whose response is stamped into
block N+1 contributes its Action leaf to N and its Response leaf to N+1; a verifier that
harvests the response off the rows it loaded by `chain_version` gets both blocks wrong, and
its two failures look sound: a leaf too many in N (`actions_count` binds the root, so the
root mismatches) and a slot with no leaf in N+1.

### 7.1 Block signature (format 5)

A deployment that holds a host secret signs each block it seals, from the moment its chain
is under the identity of that secret, with its Ed25519 key (`k_sig`, §8), over:

```
"pylae:block_signature:v1"
  || i64le(block_number) || i64le(first_chain_version) || i64le(last_chain_version)
  || i64le(actions_count) || write_str(merkle_root)
  || write_opt_str(prev_block_merkle) || write_str(last_chain_hash)
```

`signature` in `blocks.jsonl` is the 64 bytes of the signature in hex, or null. A deployment
with no host secret signs no block, and the blocks a deployment sealed before it moved from
Free to Pro (§4) carry none. A block row may also carry `first_action_id`, `last_action_id`
and `created_at`: they are not signed, and no check reads them. The root does not cover the
block's number, its range, its link or its last hash, and the signature covers all of them. A
block that is renumbered no longer verifies; and a block taken from between two others leaves
the next one linked to a root that is not there, a link that cannot be rewritten without
breaking that block's signature. Block numbers need not be consecutive: a producer may skip
one.

**Checking a signature (normative).** A signature is checked with the public key of the
deployment, 32 bytes, which a verifier is given. It MUST NOT take the key from the bundle:
whoever writes a bundle again writes their own. Verification is strict: a key or a signature
of small order, and a signature not in canonical form, do not verify. A verifier given no
key judges no signature, and says that it checked none. Given one, on a bundle of format 5:

- a signature that does not verify is a discrepancy, and its block is named: one made with
  another key or over other values, and a `signature` that is not 64 bytes in hex. When no
  signature of the bundle verifies, the key may be another deployment's, and a verifier says
  that too;
- a block with no signature after a block that carries one is a discrepancy, named;
- the blocks with no signature before the first that carries one are named in a note, which
  does not say why they carry none;
- when no block carries a signature, or the bundle has no block, nothing was checked against
  the key, and a verifier MUST NOT report the bundle as passed (§10, UNSIGNED). A bundle of
  format 4 has no block signature, and gets that result.

**What a signature covers (normative).** A leaf is **covered** when it recomputes (§10) and
is reached, going back slot by slot through leaves that recompute, with no slot empty, from
the last slot of a block whose signature verifies and whose `last_chain_hash` is the hash of
the leaf in that slot. The signature fixes the hash of the block's last leaf, and a leaf
that recomputes folds the hash of the leaf before it. So the leaves of the blocks before a
signed one are covered too, those of blocks with no signature included, back to slot 1.
Every other leaf is under no signature. A verifier that checks signatures MUST say which
slots are covered and which are under none.

- The leaves after the last block whose signature verifies are under none. Blocks taken
  from the end of a bundle are not seen: the last covered slot is lower, and no more.
- The leaf after a slot no leaf holds is not recomputed (§10). A signature does not reach
  it, nor any leaf before it: those are covered only by a signed block that ends before the
  empty slot. Whoever lacks the key can make such a slot by removing a row, and the leaves
  that are then under no signature are no longer shown unchanged. The result is GAPS, never
  PASSED, and it is not told apart from an honest loss.
- A signature proves nothing against whoever holds the host secret, the operator included,
  who can sign any chain. What a covered leaf shows is that it was not changed, since its
  block was signed, by anyone who did not hold that secret.

**External seal.** A later version of this document MAY give a block row an optional field
for a seal made outside the deployment, by a timestamp authority or a transparency log. No
producer writes one, and nothing in this version reads one.

---

## 8. Attribution layer (seed-keyed — NOT third-party verifiable)

This layer proves *authorship / anti-operator tamper* and is **keyed to a per-deployment
secret** — the seed, derived as `HKDF(instance_id || host_secret)`. It is documented for
completeness; it is **not** part of the keyless guarantee.

> **This layer is qualified by tier, and the qualification is load-bearing.**
> The host secret exists only on Pro. On Free the seed is derived from the `instance_id`
> alone — and §9 records the `instance_id` inside `identity.json`, in the bundle itself. So
> on Free the seed is reconstructible by anyone holding a bundle, and with it every key
> below: the event HMAC key, the `event_uid` construction, and the Ed25519 deployment key.
>
> The consequence, stated without softening: **on Free this layer establishes integrity,
> not authenticity.** A recipient can confirm the chain is internally consistent; they
> cannot distinguish it from one a third party minted, because they can mint one too. A
> party without the seed cannot forge it — but on Free, holding the bundle *is* holding the
> seed. Only on Pro does "without the seed" describe a bundle recipient.
>
> A chain that began on Free and moved to Pro (§4) has both. Its signed events up to the
> `chain.identity_upgraded` of the move that completed, that one included, are signed under the
> Free seed, with the Free fingerprint in their preimage, and what this section says of Free
> holds for them; the later ones are signed under the Pro seed.
>
> The keyless guarantees of §§1–7 are unaffected: they depend on hash linkage and Merkle
> recomputation, not on the seed.

- **Key ladder (normative).** Every key in this layer descends from the seed by a fixed
  path, and the two HKDF steps are **different constructions**. Using one where the other
  belongs yields a different key and every tag below then fails.

  ```
  seed  := HKDF-SHA256(salt = "pylae:seed:v1",                     // extract-then-expand
                       ikm  = instance_id_bytes(16) || host_secret(32, Pro only),
                       info = "", L = 32)
  k_evt := HKDF-Expand-SHA256(prk = seed, info = "pylae:event_hmac:v1",      L = 32)
  k_sig := HKDF-Expand-SHA256(prk = seed, info = "pylae:deployment_sign:v1", L = 32)
  ```

  The seed step is full HKDF, and the separator is the **salt** — `info` is empty. The
  `ikm` is the UUID's 16 raw bytes (not its text form) followed, on Pro only, by the
  32 host-secret bytes. The subkey steps are **HKDF-Expand only**: the seed is the PRK
  and there is no extract. `fingerprint` := `hex(SHA-256(seed))`, which is the value
  `identity.json` carries as `stored_seed_fingerprint`.
- **Signed events.** `system_events` used as chain-gap / erasure justifications are signed
  with HMAC-SHA256 under `k_evt`, over this preimage:

  ```
  event_preimage := "pylae:event_preimage:v1"
                      || u32le(len(event_type)) || utf8(event_type)
                      || u32le(len(timestamp))  || utf8(timestamp)
                      || fingerprint_raw                       // 32 bytes, NO length prefix
                      || u32le(len(details_canonical_bytes)) || details_canonical_bytes
  ```

  Three things here are easy to get wrong, and each one produces a tag that does not
  validate against a correct implementation:

  1. **The fingerprint enters raw and unprefixed.** §2 length-prefixes every
     *variable*-width value; this one is fixed-width at 32 bytes and carries no prefix.
  2. **`details_canonical_bytes` is `write_value(details)` — the canonical *bytes*, not a
     hash.** It is **not** `details_canonical_hash` (§5.3), which is the hex SHA-256 of
     those same bytes. The two names are one word apart, their contents are unrelated, and
     the name used here is the producer's own so the two sides can be grepped against each
     other.
  3. **The `v1:` prefix is not part of the tag.** The `signature` column is the literal
     ASCII `v1:` followed by `hex(HMAC-SHA256(k_evt, event_preimage))`. A verifier strips
     the prefix, rejects an unknown one rather than guessing, and compares the tag bytes
     in constant time.

  `timestamp` is the deployment's `to_rfc3339()` form with an explicit `+00:00` offset —
  the same normalization §9 pins for leaves, and `events.jsonl` serializes it with a `Z`
  that a verifier MUST map back before rebuilding this preimage. `k_evt` lives in memory
  only, zeroized on drop, never persisted and never exported.

  **Which events carry a signature (normative).** The `signature` column is not part of any
  leaf (§5.3). Nulling it therefore breaks nothing at Level 1, and a verifier that treated
  an unsigned row as merely unsigned would let anyone holding the bundle edit a signed
  event, recompute the chain and drop the tag. So the set of signed types is part of the
  format.

  A deployment holds `k_evt` whenever it has an `instance_id`. A producer holding `k_evt`
  signs every event whose `event_type` is in the list below. At Level 2, a listed event with
  a null `signature` MUST be reported as a discrepancy, on the same footing as a tag that
  does not verify. Events of any other type are unsigned by design; a verifier hashes them
  without looking for a tag. Adding a type to this list is a minor version of this document
  (a verifier that does not know the new type reads it as unsigned, which is the pre-change
  behaviour). Removing one is a major version.

  `actions.retention_backlog`, `agent.binding_released`, `agent.unauthenticated_claim`,
  `api_key.lifecycle`, `apply.executed`, `approval_token.unsalted`,
  `audit_chain.integrity_check_failed`, `audit_chain.integrity_restored`, `auto_remediation`,
  `auto_remediation_dismissed`, `chain.audit_completed`, `chain.finding_observed`,
  `chain.gap_attested`, `chain.identity_upgraded`, `chain.snapshot_read_failed`,
  `chain.tombstone_inconsistency`, `chain.unattributed_rows`, `chain.writer_changed`,
  `compliance.chain_indeterminate_threshold_exceeded`, `compliance.config_active`,
  `compliance.full_recompute_costly`, `contract.changed`, `cost_ceiling.config_changed`,
  `dismissal.created`, `escalation.approval_attempt_failed`,
  `escalation.approval_attempts_limited`, `escalation.approved`, `escalation.expired`,
  `escalation.rejected`, `escalation.token_regenerated`, `escalation.token_revealed`,
  `gdpr_erasure`, `kill_switch.journal_recovered`, `kill_switch_activated`,
  `kill_switch_deactivated`, `license.cached_grant_boot`,
  `license.host_secret_blob_refreshed`, `manifest.runtime_coverage`, `parasitic_detected`,
  `pii.detected`, `pin.demoted_pending_revalidation`, `pin.persist_failed`, `pin.relabeled`,
  `pin.revalidated_to_quarantined`, `pin.revalidated_to_trusted`, `policy.changed`,
  `policy.engine_behind`, `policy.engine_caught_up`, `policy_deleted`, `policy_disabled`,
  `policy_enabled`, `posture_auto_changed`, `posture_changed`, `posture_reset_to_auto`,
  `proxy.action_not_sent`, `proxy.agent_status_indeterminate`, `proxy.boot`, `proxy.boot_without_defenses`,
  `proxy.buffer_gap_window`, `proxy.chain_gap`, `proxy.panic`, `proxy.payload_truncated`,
  `proxy.response_leaf_withheld`, `proxy.store_degraded`, `proxy.store_recovery`,
  `proxy.upstream_delivery_indeterminate`, `server_quarantine.blocked`,
  `server_quarantine.captured_post_facto`, `storage.log_truncation_receipt`, `tool_excluded`.

  `compliance.full_recompute_costly` stays listed although producers no longer emit it:
  removing a type is a major version.
- **`event_uid`** := the first 32 characters of
  `hex(SHA-256("pylae:event_uid:v1" || k_evt || event_preimage))` — the same preimage
  bytes, with the key **inside the hash** rather than used as an HMAC key. Opaque without
  the key, and no substitute for the signature: it is an identifier, not a proof.
- **Gap attribution.** A slot whose leaf was stamped but whose row never landed is explained
  by a signed chain-gap event that names it with the `stamp_hash` its leaf was given (§9.3):
  the record threads linkage through the slot, or records it as dropped (§10). What that record proves is
  qualified by tier, and the qualification is the same one this section opens with.
  **On Pro it establishes that the attribution came from the deployment holding the host
  secret. On Free it establishes nothing about who wrote it.**
  On Free the record does the job it exists for: it distinguishes an *honest* gap — a crash,
  a terminally failed INSERT, a disk that filled — from an unexplained hole, and it carries
  the hash that keeps linkage verifiable across the slot. It does **not** survive an
  adversary holding the bundle. That adversary holds the seed, and can mint the same record
  for a slot they emptied themselves. A conforming verifier reading a Free bundle MUST
  report what such a record explains as *origin not authenticated* — never as *verified*,
  and never as evidence that the slot was lost rather than removed.
  This record lives in this layer, not in §§1–7: the keyless guarantees are unaffected by
  it, and a verifier that ignores the attribution entirely still reports the gap.
- **Producer rule for gap attribution (normative).** A producer MUST NOT emit an attributed
  gap record carrying a `stamp_hash` it did not itself compute. Where the hash is recovered
  after a crash from a local write-ahead record rather than held in memory, that record MUST
  be authenticated as the producer's own before its hash is copied into signed evidence
  — the signature otherwise certifies only that the deployment repeated a value, not that
  the value is the hash of a leaf the deployment ever stamped. A producer that cannot
  authenticate the record MUST leave the slot unexplained, which is the honest verdict and
  the one a verifier already knows how to report. Pylae authenticates the record with an
  HMAC over its five columns (`chain_version`, `leaf_kind`, `natural_id`, `chain_hash` and
  `prev_hash`) plus the deployment fingerprint, under the same key that signs the events
  (domain-separated as `pylae:wal_intent:v2`); the tier qualification above
  applies unchanged, since a tag is worth exactly what the seed behind it is worth.
  **A tag alone establishes origin, not freshness.** A producer that mints one per
  write-ahead record and deletes the record when the write lands leaves each record
  replayable for as long as an adversary can observe it, so an adversary who can both
  read and write the producer's store can re-present a captured record for a leaf they
  later remove. Closing it needs a freshness binding an adversary holding the store
  cannot reproduce. **This format does not specify one, and a verifier cannot check
  freshness from a bundle** — so the rule stands regardless of producer: a verifier MUST
  NOT read an attributed gap as proof that the slot was lost rather than removed.
  Pylae's producer binds freshness outside the store: a slot is explained only if the
  deployment listed it as outstanding in an authenticated record kept beside the key,
  never in the database, and populated only from what the deployment's own processes
  opened first-hand: what the running process opened, and what the previous run's record
  listed and its boot could not settle. What that leaves is a slot settled after the last
  checkpoint of a run that then ends uncleanly; a slot that an earlier run's record lists,
  while that record is still beside the key; and the standing fact that whoever holds the
  producer's filesystem holds its key. The database names which record a boot reads, and
  the owner removes the earlier ones once the database names its own; one is left behind
  when a removal fails, when a run ends before removing it, or when a process that has
  lost the chain writes its own again, and whoever writes the database can then name it in
  place of the current one.
- **Insurability report (Ed25519).** One of the two artifacts checked with the deployment's
  public key; the other is the block signature of format 5 (§7.1), made with the same key. It
  is **not part of the evidence bundle** — `pylae chain export` does not write
  it — and it is specified here because §8 is where every seed-keyed construction lives.
  Signed with `k_sig` used directly as the Ed25519 secret-scalar seed, so the keypair is
  deterministic per deployment and a broker re-fetching a report sees a stable key. The
  preimage is `write_value` (§2.1) over this object, and because `write_value` **sorts
  object keys**, what is load-bearing is the field *set and names*, not the order they
  appear in below:

  ```
  { "scheme": "ed25519-v1", "generated_at": <rfc3339>, "pylae_version": <string>,
    "fingerprint": <hex(SHA-256(seed))>,
    "deployment_overview": …, "governance_controls": …, "security_posture": …,
    "cost_controls": …, "compliance_status": …, "audit_chain": …,
    "safety_infrastructure": …, "incident_history": …, "health_score": … }
  ```

  `signature` and `signing_pubkey` are base64 of the raw 64- and 32-byte values.

  **`signing_pubkey` is not in the preimage, and that bounds what the signature proves.**
  A verifier checking the report against the key the report itself carries learns that
  those bytes were signed by *some* key — not by this deployment's. Establishing origin
  requires knowing the deployment's public key beforehand. Checking `fingerprint` against
  a bundle from the same deployment does not establish it: `fingerprint` is covered, but it
  is not secret — `identity.json` carries it as `stored_seed_fingerprint` — so a report
  signed under any key can carry the right one. This format does not anchor the public key
  to the chain, and a reader should not treat the report as self-authenticating.

**Roadmap (out of scope for this version):** anchoring block roots to an RFC 3161 timestamp
or a transparency log would extend independent verification to tampering by the operator. The
block signature of format 5 (§7.1) does not: it is made with a key the operator holds, and
shows only that whoever changed a covered leaf held it. Until then, do not claim a third
party can prove the operator did not recompute their own chain.

---

## 9. The evidence bundle

`pylae chain export` writes a directory (refuses a non-empty one) containing:

| File | Contents |
|---|---|
| `blocks.jsonl` | one sealed block per line, each `block_number` once, by `block_number` ascending |
| `actions.jsonl` | the action rows the chain holds an action leaf of, by `chain_version` ascending; then the rows whose only leaf is their response, by `response_chain_version` ascending (below) |
| `events.jsonl` | every event row that holds a slot, whatever its type, by `chain_version` ascending from the lowest |
| `snapshots.jsonl` | the forensic snapshot behind every non-empty `snapshot_hash` |
| `erasures.jsonl` | erasure leaves (an erased action's cleared content appears nowhere; the row itself still ships in `actions.jsonl`, emptied) |
| `config_archive.jsonl` | content-addressed referents (see §9.2) |
| `identity.json` | `{ stored_seed_fingerprint, instance_id, last_sealed_version, exported_at, tool_version }`, and from format 5 on `evidence_format` |
| `REPORT.md` | human-readable summary + which verification level was achieved |
| `MANIFEST.json` | written **last**; `{ created_at, tool_version, files: [{name, sha256, bytes}] }` covering every other file |

Each `*.jsonl` line is one JSON object. A leaf's `prev_hash` and `prev_version` are **not**
stored in the row — they are derived from the walk (the predecessor leaf's `chain_hash`, or
the genesis hash for `chain_version == 1`). The following field mapping is **confirmed against
real `pylae chain export` output** for format 4. What it says of format 5 is not: no producer
has exported that format yet, and it is held to the vector of §11.2 and to bundles built from
this text. The reference implementation is `pylae-verify`'s `bundle.rs`.

**What a bullet lists.** Each bullet names every field a verifier **consumes** — nothing
required to recompute or to report is omitted. A line MAY carry more than the bullet
lists (`actions.jsonl` in particular serializes the whole action row, operational columns
included), and a verifier MUST ignore fields it does not know rather than reject the line.
An unknown field is not a conformance failure; a **missing** listed field is, except in the
three payloads §9.3 lists as records beside an allowed action, where it is none.

**One reading per byte (normative).** A JSON object that repeats a member name, at any
depth, is malformed. This holds in every bundle file and in every JSON document a bundle
embeds as a string (`config_archive.jsonl` `content`, a manifest's JWS payload). A verifier
MUST reject it and MUST NOT pick one of the values. Common parsers keep the last value
silently and some keep the first. So a repeated key inside a hashed value such as
`request_params` can recompute cleanly under one reader while showing a different value to
another. The leaf would then vouch for a reading that the person holding the file does not
see. A producer never emits a repeated name, because it serializes from a map. A repeated
name is therefore not a variant to tolerate: the file was written by something other than
the producer.

- **`actions.jsonl`:** `id`, `chain_version` (nullable, below), `agent_id`, `method`, `tool_name` (nullable),
  `request_params` (nullable object), `request_params_raw_hash` (nullable), `decision`,
  `decision_source` (nullable), `policy_id` (nullable), `server_id`, `timestamp`,
  `request_params_truncated` (nullable → `false`), `request_params_original_size`
  (nullable → `0`), the four erasure markers `redacted_marker_hash`, `redacted_at`,
  `redacted_actor` and `redacted_reason` (nullable; set together on erased actions), the
  nine columns an erasure clears (§6: `request_params` above, plus `response_summary`,
  `evaluation_trace`, `pii_detected`, `metadata`, `resource_uri`, `prompt_name`,
  `security_flags`, `response_hash`, each nullable), `chain_hash` (nullable, below), plus
  response-leaf fields `response_chain_version`, `response_raw_hash`, `response_truncated`,
  `response_original_size`, `response_chain_timestamp`, `response_chain_hash`. In format 5
  also `session_id`, `internal_session_id`, `mcp_protocol_version`, `forwarded_params_hash`,
  `approved_escalation_id` and `evaluation_trace_hash` (each nullable, §5.1), and
  `commitment_salt`, 32 bytes in hex, null on an erased action: the tenth column an erasure
  clears (§6).
  - **A response without its action leaf (normative for the producer).** The chain can
    stamp the response of an action it did not stamp. After the rows with an action leaf,
    the file carries every action row whose only leaf is its response leaf, an action with no
    `chain_version`: `chain_version` and
    `chain_hash` null, `response_chain_version` set, by `response_chain_version` ascending.
    Such a row has no action leaf, and its response leaf is read as any other (§5.4). A row
    with `chain_version` set and `chain_hash` null is a leaf that does not recompute. A row
    with neither `chain_version` nor `response_chain_version` holds no leaf: no producer
    writes one, and a verifier MUST report it as a discrepancy.
  - `params_hash` (§5.1) is **derived**, by this rule (normative):
    1. when `request_params_truncated` is true → `request_params_raw_hash`. Past the
       producer's truncation threshold `request_params` holds a `{"truncated": true,
       "size": N}` marker and not the payload, so re-hashing it cannot reproduce the leaf.
    2. otherwise, when the action is erased and its tombstone verifies (§6) →
       `request_params_raw_hash` if present, else the tombstone's `original_params_hash`.
       The raw commitment is the more faithful of the two, because the tombstone of a
       truncated action commits the marker's hash rather than the payload's.
    3. otherwise → `canonical_params_hash(request_params)`.

    Case 3 is the common one, and it is deliberately **not** served from
    `request_params_raw_hash`. Re-hashing the stored payload is what detects an out-of-band
    rewrite of `request_params`; a verifier that preferred the commitment column
    unconditionally would accept a forged payload under a leaf that still verifies. The
    commitment is consulted only where the stored payload cannot serve — truncated away, or
    erased.

    **This rule changes no preimage and no domain separator.** It states which stored value
    feeds an unchanged construction, so evidence produced before this clarification stays
    valid under it.

    **In format 5** the three cases are the same, and the third is
    `content_commitment(commitment_salt, request_params)` (§2.2), `""` when the row holds no
    params. What feeds the other fields format 5 adds to the leaf (normative):
    - `evaluation_trace_hash` is derived by the same rule without its first case, since a
      trace is not truncated: on an erased action whose tombstone verifies (§6), the value
      the row writes; on every other, `content_commitment(commitment_salt,
      evaluation_trace)`, absent when the row holds no trace. A trace edited in a row that
      was not erased is thus a leaf that does not recompute, with no check of its own. As
      with the params, the `evaluation_trace_hash` and the `request_params_raw_hash` written
      in a row that still holds its content are not what feeds the leaf.
    - `id`, `internal_session_id`, `mcp_protocol_version`, `forwarded_params_hash` and
      `approved_escalation_id` feed it as the row writes them. A reader who wants to know
      whether the params left to send are the ones that arrived compares
      `forwarded_params_hash` with the commitment to the params: they are equal if and only
      if so.
    - A row with an action leaf that is not erased MUST carry `commitment_salt`. One that
      does not is a discrepancy, whatever content it holds, and whether or not its leaf can
      be recomputed.
    - `session_id`, when a row with an action leaf carries one, MUST name the session
      `internal_session_id` names: the same text, or the same UUID written another way (§4
      gives the forms). One that names another, or stands beside no `internal_session_id`,
      is a discrepancy. A null `session_id` is held to nothing: emptying it is not seen, and the sealed session
      is still there.
  - `snapshot_hash` (§5.1) is the empty string `""` when the action carried no forensic
    snapshot (the stamp-path sentinel). When it carried one, the value MUST be emitted here
    and the snapshot itself MUST appear in `snapshots.jsonl`; a bundle that omits the hash
    cannot recompute those action leaves, and one that omits the snapshot publishes a
    commitment whose inputs the recipient does not hold.
- **`snapshots.jsonl`:** `action_id`, `chain_version`, `security_posture` (object),
  `cost_ceiling` (object), `agent_profile_id` (nullable), `active_policy_ids` (array of
  UUID strings, **in stored order**), `active_contract_id` (nullable), `damage_estimate`
  (object), `snapshot_hash`, `created_at`.

  These are the six inputs of `snapshot_hash` (§2.2) plus the hash they produce, so the
  construction is recomputable from the bundle alone. **A row appears here if and only if
  the action carried a snapshot.** An action whose `actions.jsonl` `snapshot_hash` is the
  empty string has no row here and that is the ordinary case; an action with a **non-empty**
  `snapshot_hash` and no row here is an invariant violation, and a verifier MUST report it
  rather than treat the snapshot as absent — the producer committed to a snapshot it did not
  ship.

  `damage_estimate` is carried as the object `write_value` consumes; a verifier feeds it
  straight into the preimage without reshaping it.
- **`erasures.jsonl`:** `target_action_id`, `actor`, `reason`, `timestamp`, `chain_version`,
  `tombstone_hash`, `original_params_hash`, `chain_hash`. `actor` says who erased, and no
  verification step interprets it: for an erasure asked for over the control API,
  `key:<key id>:<key fingerprint>`, the two values the `actor` of a decision carries (§9.3), so
  `key:` and a UUID, `:` and the rest, which holds `:` itself; for one the retention period
  brings, `system:retention`. The demo writes authors of its own. Producers up to product
  version 0.2.6 wrote the name of the API key instead, which two keys may share.
- **`events.jsonl`:** `id`, `event_uid`, `event_type`, `timestamp`, `details` (object),
  `signature` (nullable), `chain_version`, `chain_hash`. The file carries every event row
  that holds a slot, whatever its type and wherever the slot is: an event of a type that is
  never stamped, or one in a slot below 1, is no leaf the producer wrote, and a verifier
  finds it only if the bundle carries it. `event_uid` and `chain_hash` are null on a row
  that lacks them, which a verifier reports as a leaf that does not recompute.
  `details_canonical_hash` (§5.3) = `canonical_value_hash(details)`, and `signature` is the
  `v1:`-prefixed tag §8 specifies — the column Level 2 verifies, without which an
  attributed gap cannot be checked at all.
  - `details` is opaque to the leaf hash — it is fed to `write_value` whole — but it is **not**
    opaque to verification. Eight event types carry fields a verifier reads, and **§9.3 gives
    their shape**: five feed the checks of §4, §9.2 and §10, and three feed only a note, *The records
    beside an allowed action* (§10), which a verifier MAY leave out. Every other event type's
    `details` is informational and a verifier hashes it without interpreting it.
- **`blocks.jsonl`:** `block_number`, `merkle_root` (this **is** the `actions_count`-bound
  block root of §7), `prev_block_merkle` (nullable), `actions_count`, `first_chain_version`,
  `last_chain_version`, `last_chain_hash`. `first_chain_version` and `last_chain_version` are
  **normative**: together they are the block's slot range, and §7 Membership decides from them
  alone which leaves the verifier folds into the root. In format 5 also `signature`
  (nullable, §7.1). A producer writes each `block_number`
  once, by `block_number` ascending (normative for the producer). A verifier MUST report a
  `block_number` two lines hold as a discrepancy; it MAY verify a file out of order by
  sorting it, and reports the order as a note.

**What `identity.json` says of the rest (normative).** Its `last_sealed_version` is the
highest `last_chain_version` of a block whose header is in the domain (§10), 0 with none, and
its `tool_version` is the one `MANIFEST.json` carries. A verifier MUST report as a
discrepancy a bundle where either differs, or whose `identity.json` lacks
`last_sealed_version`.

**The evidence format (normative).** `evidence_format` in `identity.json` is an integer token
(§2.1) of 64 bits. A bundle without the member is of format 4; a producer of format 5 writes
`5`. A verifier reads it before any row, builds every leaf by that format, and says which format it
read. It MUST NOT try the construction of another format where one does not recompute. A
bundle that declares a format the verifier does not read cannot be verified by it: the
verifier MUST say so, MUST NOT report the bundle as altered, and judges nothing else of it.
A member that holds anything but such a token leaves `identity.json` unreadable.

Declaring another format than the one a bundle was made with never makes it pass when it
holds an action leaf, a response leaf or an erasure leaf: the separator is inside each of
those hashes. The two formats build an event leaf alike, so a bundle of events alone
recomputes under either, and declared as format 4 it only loses the checks format 5 adds.
Nothing seals `identity.json` (§9.1), and this is no protection against whoever rebuilds the
chain whole.

**Timestamp normalization.** The chain leaf commits the timestamp in the deployment's
`to_rfc3339()` form (explicit `+00:00` offset); the JSON export serializes `DateTime<Utc>`
with a `Z` suffix. A verifier MUST map a trailing `Z` to `+00:00` before recomputing. (An
exporter MAY instead emit the `+00:00` form directly; this spec pins the preimage form.)

### 9.1 Integrity of the bundle itself
Recompute `sha256` and `bytes` for every entry in `MANIFEST.json`; any mismatch means the
bundle was altered after export. `MANIFEST.json` is written last and lists all other files.
Each entry names one of the files §9 lists other than `MANIFEST.json`. For an entry, a
verifier MUST NOT open any path but that file of the bundle folder: an entry naming anything
else is a discrepancy. A verifier MUST NOT follow a link, or read anything but a regular file,
in the bundle folder: it MUST reject a bundle whose folder is a link, or one of whose files
that §9 lists is a link or not a regular file.

### 9.2 Config resolution
Each `config_archive.jsonl` row carries at least `{ content_hash, kind, content }` — the
three fields resolution consumes — where `content` is the archived configuration serialized
as a JSON string. Its `content_hash` re-derives from
`content` by `kind` (confirmed against real bundles):

- `kind == "effective_rules"` → `hex(SHA-256(content_bytes))` — the SHA-256 of the exact
  serialized string.
- `kind == "cve_feed"` → `canonical_value_hash(parse(content))`.
- `kind == "manifest"` → `hex(SHA-256(canonical_json(payload)))`, where `payload` is the
  manifest payload obtained from `content` as follows:
  - `content` starting with `{` is the canonical payload JSON itself (an embedded snapshot,
    which has no publisher envelope). Parse it.
  - otherwise `content` is a compact JWS. Take its **payload** segment, base64url-decode it
    (no padding) and parse that. The signature is **not** needed and MUST NOT be required:
    this derivation is keyless and belongs to Level 1.

  The discriminator is structural rather than a `.` scan: `{` is not in the base64url
  alphabet, while canonical JSON contains dots inside float values.

  Note the re-canonicalisation. The hash is **not** SHA-256 of the literal bytes the
  publisher signed — those are re-serialized through `canonical_json` first. A verifier that
  hashes the decoded bytes verbatim computes a different value for every fetched manifest.

  **And `payload` here is the parsed JSON document, not a model of it.** A verifier in a
  typed language will be tempted to deserialize the payload into its own struct and
  canonicalize that. It must not: any field the struct does not declare is dropped and any
  field it defaults is filled back in, so the hash lands on a document the publisher never
  signed. Two payloads differing only in fields one implementation defaults would then
  share an address. Canonicalize the parsed JSON, whatever it contains.

  This bullet previously declared the manifest hash *"**not** reconstructible from the bundle
  alone"* and told a keyless verifier to report it unresolved. That was false: the derivation
  above is keyless and has been in the core throughout. A verifier written against the old
  text reported every manifest row as unresolved and therefore never checked it.

**Where the anchored hashes come from.** The rows in `config_archive.jsonl` are the
*archive*; the *anchors* — which hashes a complete archive would have to contain — are
carried by a chain leaf, so that removing an anchor is not a silent edit. They are read from
the `compliance.config_active` event in `events.jsonl` (§9.3) with the **highest
`chain_version`** — the chain's own order, so two verifiers pick the same one — taking its
`details.manifest.manifest_hash` and its `details.rules_fingerprint`. Because that event is a
chain leaf, altering either value breaks the leaf's `details_canonical_hash` and deleting the
event leaves a slot with no leaf; a verifier therefore holds the anchor list on the same
footing as any other leaf content.

**What is not in the bundle, and must not be assumed.** A deployment also anchors the
`rules_version_at_pin` of each tool pin. Tool pins are **not** exported, so a bundle carries
no record of which pin fingerprints exist, and a verifier MUST NOT report the archive as
complete on the strength of resolving the two anchors above. A producer's `REPORT.md` may
list pin anchors it resolved from its own database; that is the producer's statement, not a
checkable one, and nothing in this format makes it so.

Resolution distinguishes two outcomes, and only one of them is a verdict. An anchored hash
with **no row** is informative: a database predating the archive has nothing to offer, and
the absence says so. A row whose `content` does not re-derive its own `content_hash` is a
**failure** — the row is content-addressed, so the two disagreeing means the body was
replaced after the chain anchored the key, and no signature covers that.

### 9.3 Event payloads a verifier consumes

Five `event_type` values carry a structured `details` that verification depends on, and three
more carry fields that feed only a note (*Records beside an allowed action*, below). This
section gives the fields a verifier **consumes**; as everywhere in §9, a payload MAY carry
more than is listed and a verifier MUST ignore what it does not know. In the five, a
**missing** listed field is a malformed payload, and the rule for each type says what to do
about it. In the three, it is no failure: the record names no action, except an indeterminate
delivery that lacks only `action_chain_version`, which is joined by its `action_id` (below).

**`proxy.chain_gap`** — the producer's record of chain slots it consumed and could not fill.
§10 makes this Level 2 material: the record is only trustworthy once the event's signature
verifies. Top-level keys are `total_dropped`, `first_dropped_at`, `last_dropped_at`,
`by_reason`, `system_event_drops`, `out_of_chain_stamped_drops` and
`insert_failed_non_buffered`. The last is the one that names orphaned slots:

```
insert_failed_non_buffered: { count: integer, drops: [ … ] }
  each drop — consumed:     { chain_version: integer,
                              stamp_hash:    64-char hex — the consumed slot's leaf hash,
                              prev_hash:     64-char hex, null or absent — the hash that
                                             stamp chained onto, the slot before's,
                              attempted_at:  RFC 3339,
                              identifying:   { leaf_kind: string,
                                               audited_mutation: true, or absent, … } }
  each drop — informational: { source: "live" | "boot_replay" }
```

`identifying.audited_mutation` is `true` only on a `system_event` whose row was to land with
an audited change it records, in one write.

Each of the five groups whose entries claim a slot — `insert_failed_non_buffered`, the three
`by_reason` buckets and `system_event_drops` — carries, for the slot it claims, the
`stamp_hash` its leaf was given and the `prev_hash` that stamp chained onto.

`identifying.leaf_kind` names what the missing leaf would have been — `action`, `erasure`,
`response`, `system_event`, `boot_event`, `panic_event`, `chain_gap_event`. The remaining
per-kind fields carry that kind's natural identifier where one exists (`target_action_id` for
an erasure, `action_id` for a response, `boot_id` for a boot event; `chain_gap_event` has
none), which a verifier MAY use to correlate and MUST NOT require.

A drop reconstructed at boot (`source: "boot_replay"`) carries less. Its `leaf_kind` is one of
`action`, `response`, `erasure` and `system_event`: it names the kind of leaf, not the event
type, so every event leaf — boot, panic and chain-gap included — is `system_event` there. Its
identifier is that row's own id: `action_id`
for an action or a response (a response also repeats its slot as `response_chain_version`),
`event_id` for an event, and for an erasure the erasure event's own id as `erasure_event_id`,
not the erased action's. Its `attempted_at` is when the drop was reconstructed, not when the
write was lost. Evidence from earlier builds shaped these drops differently: an erasure
carried its event's own id under `target_action_id`, and an action or an event was labelled
`chain_gap_event`. For a `boot_replay` drop a verifier MUST NOT read `target_action_id` as
the id of an erased action.

`source` is listed apart because **no verification step depends on it**: it says whether the
slot was consumed by the running process or reconstructed at boot replay, which an auditor can
use to place the loss in a process lifetime and which nothing in Level 1 or Level 2 depends on.
It is published here so that a field already travelling in signed evidence is not a field only
the producer knows how to read — not to make it a requirement. A verifier that correlates
identifiers reads it only to apply the `boot_replay` rule above; otherwise treat it as
informational, and do not reject a drop that omits it.

The three `by_reason` buckets and `system_event_drops` record a slot whose row the producer
abandoned before writing it. They attribute the gap to a reason and carry no `identifying`
object:

```
by_reason: { buffer_overflow | return_to_front_overflow | max_retries_exceeded:
             { count: integer, drops: [ … ] } }
  each drop — consumed:      { chain_version: integer, or null when the producer did not know it,
                               stamp_hash:    64-char hex, or null — the dropped leaf's hash,
                               prev_hash:     64-char hex, null or absent — the hash it chained onto,
                               attempted_at:  RFC 3339 — the dropped leaf's own time }
  each drop — informational: { agent_id, server_id, method, tool_name }

system_event_drops: { count: integer, drops: [ … ] }
  each drop — consumed:      { chain_version: integer,
                               stamp_hash:    64-char hex — the dropped event's hash,
                               prev_hash:     64-char hex, null or absent — the hash it chained onto,
                               dropped_at:    RFC 3339 — the dropped event's own time,
                               reason:        "buffer_overflow" | "return_to_front_overflow"
                                              | "max_retries_exceeded" }
  each drop — informational: { event_type, actor, target_type, target_id }
```

A slot named in either records a drop: the leaf was stamped, and the producer gave up on its
row. Where the seed can be rebuilt from the bundle, it reads *origin not authenticated* like
anything a record explains (§8).

A drop explains its slot only with its `stamp_hash`, and then whatever its date: a drop is
dated by the leaf it lost, which concurrency can place after the leaf that follows it. A
`by_reason` drop whose `chain_version` or `stamp_hash` is null or absent explains nothing; a
verifier MAY show it beside a nearby gap, need not show one whose `method` is empty, and MUST
NOT explain a gap with it.

**What a record explains (normative).**
- **Each drop entry is one record.** The same slot named twice is two records. This holds
  whether the two entries are in one event or two, in the same group or different ones, and
  with the same reason or different ones.
- **Which records count.** A record counts only from a `proxy.chain_gap` leaf whose signature
  verifies under the identity the deployment held at that leaf (§8), and that holds a slot of
  1 or more above the slot the record names. There is no rule of dates.
- **The class.** A slot that `insert_failed_non_buffered` names is **threaded** when the lost
  leaf recorded nothing that happened — an erasure, or a `system_event` whose
  `identifying.audited_mutation` is `true`, whose row was to land with what it records — and
  **dropped** otherwise: an action, a response, any other event. A slot a `by_reason` or a
  `system_event_drops` record names is dropped. Records of one slot that agree join, and the
  slot takes the first class among them in this order: threaded, then dropped.
- **Both neighbours.** A record binds the slots beside its own: the leaf of the slot before,
  or the stamp a record states for it, is held to the record's `prev_hash`, and the leaf of
  the slot after is recomputed against its `stamp_hash`. A leaf that is not what a record
  says is a leaf mismatch; the record is still read. In a run of consecutive recorded slots,
  each stamp is held this way to the `prev_hash` of the record after it. A record with no
  `prev_hash`, as producers before product version 0.2.2 wrote them, leaves the slot before
  it unchecked, and a verifier says so.
- **Conflicts.** Records that state one slot's `stamp_hash` or `prev_hash` two ways, and a
  record whose `stamp_hash` the `prev_hash` of the record of the next slot or the
  `before_hash` of a loss attested from the next slot states another way, are no record of
  the slot. A verifier MUST NOT choose one by the order they appear in: two orderings of the
  same evidence would then reach two verdicts. The slot reads as attested if an attestation
  covers it, and as unexplained otherwise.

> **Anti-wildcard rule (normative).** A bucket whose `count` is greater than zero and whose
> `drops` array is empty is a **synthesised wildcard**: a claim to explain slots without
> naming any. A verifier MUST reject the whole event rather than treat the claim as
> attribution, and the same holds for an `insert_failed_non_buffered` drop missing
> `chain_version`, `stamp_hash`, `attempted_at` or `identifying.leaf_kind`, for a `by_reason`
> drop missing `attempted_at`, and for a `system_event_drops` drop missing `chain_version`,
> `dropped_at` or a `reason` listed above. Without this rule a single event claiming
> `count: 500` and nothing else would attribute five hundred gaps — which is the one thing
> attribution must never be able to do cheaply.
>
> The rule covers the groups that name slots: `insert_failed_non_buffered`, the `by_reason`
> buckets and `system_event_drops`. `out_of_chain_stamped_drops` names none and is not
> consumed. Pylae's own verifier also sets aside the whole event when `by_reason` is absent or
> not an object, when a `by_reason` bucket has no `drops` array, when another group claims a
> `count` above zero with no `drops` array, when an `insert_failed_non_buffered` drop's
> `stamp_hash` is empty or not a string, when a drop of any group carries a `stamp_hash` or a
> `prev_hash` that is neither null nor a non-empty string, when an
> `insert_failed_non_buffered` drop's `identifying.audited_mutation` is present and not a
> boolean, when a drop's `attempted_at` or `dropped_at` is present but not RFC 3339, when a `chain_version` in `insert_failed_non_buffered` or
> `system_event_drops` is not an integer, and when `identifying` is not an object or its
> `leaf_kind` not a string. A verifier SHOULD do the same, so that two verifiers reach one
> verdict on one payload. An earlier text of this rule listed `identifying.leaf_kind` without
> saying which group it belongs to: it applies to `insert_failed_non_buffered` only, and the
> other groups carry no `identifying` object.

**`chain.gap_attested`** — the operator's declaration that a run of slots nothing explains was
lost. The producer writes it only when an operator asks, with the token a boot printed on
finding those slots: on the command line of the next boot after one that refused to start over
them, or to the control plane of a `pylae start` that holds the chain without serving until they
are attested. It writes one event per run, signed and stamped above the run. §10 makes it Level 2
material, like `proxy.chain_gap`. Consumed fields, all required:

```
lost_from:      integer, at least 1 — the first lost slot
lost_to:        integer, at least lost_from — the last lost slot
resume_version: integer, above lost_to and below the event's own chain_version —
                the first slot above the run that something occupies
resume_hash:    string — that occupant's chain hash
resume_digest:  string — that occupant's content digest (below)
reason:         non-empty string — why the operator says the slots were lost
```

A `chain.gap_attested` payload may also carry `before_hash`, written since product version
0.2.2: the hash of slot
`lost_from − 1` as the boot that attested the run held it, a leaf's or a stamp a record states.
A Level 2 verifier holds that slot to it: a leaf there that is not what `before_hash` says is a
mismatch, and a record of that slot whose `stamp_hash` it contradicts is no record of the slot
(above). An attestation without it binds only the side after the run.

The payload also carries `channel`, how the operator asked: `cli` on the command line of the
boot, `api` on the control plane of a boot holding the chain for it, with `key_id`, the API key
that sent it; and `actor` and `affected`, as every record of a decision does (below). None of
them is consumed.

The occupant of `resume_version` has no predecessor to recompute against, so the attestation
binds it. For a leaf, `resume_digest` is its leaf hash (§5) recomputed with the ASCII string
`pylae:gap-attested` as predecessor hash and `resume_version − 1` as predecessor version; for a
slot the producer carried without a row, it repeats `resume_hash`. A Level 2 verifier MUST
recompute the digest of a leaf at `resume_version` and report that leaf as a mismatch when the
digest or the leaf's stored hash differs from the attestation's: it changed after the loss was
attested. Other attested slots may sit between `lost_to` and `resume_version`.

A payload missing a listed field, or with `lost_from` above `lost_to`, `resume_version` at or
below `lost_to`, or `resume_version` not below the event's own slot, is malformed, and a
verifier MUST set the whole event aside. An attestation always postdates the run it attests,
and nothing here reads a date.

**`compliance.config_active`** — the anchor for the active configuration (§9.2). Consumed
fields: `manifest.manifest_hash` and `rules_fingerprint`, both lowercase hex. The payload also
carries `manifest` metadata (`kid`, `schema_version`, `issued_at`, `expires_at`, `source`),
the active `thresholds`, and `shipped_defaults_delta` — per-axis `(current, shipped)` pairs
for any threshold the deployment relaxed below the shipped baseline, which an auditor reads
directly rather than by resolving the manifest. With a host secret it also carries
`config_file_hmac`, lowercase hex of an HMAC-SHA256 over the bytes of the `pylae.yaml` the boot
read, keyed with HKDF-SHA256 of the host secret alone (salt `pylae:config_digest:v1`, empty info,
32 bytes): only a holder of the secret can check a file against it, and it is not consumed. A
deployment with no usable identity emits no such event; its absence is reported as "no anchor
for this window", never as "no divergence".

**`pin.demoted_pending_revalidation`** — a tool pin that stopped being trusted because the
rule set moved under it. Consumed fields: `server_name`, `tool_name`, `prev_rules_version`,
`current_rules_version`, `pin_version`. The two `*_rules_version` values are effective-rules
fingerprints and may be resolved against `config_archive.jsonl` exactly like the anchors of
§9.2 — but see the note there: they surface only for pins that were demoted, so they are not
a complete pin list and MUST NOT be read as one.

**`chain.identity_upgraded`** — the deployment moved from Free to Pro, and its fingerprint
changed. Consumed: `old_fingerprint` and `new_fingerprint`, each the 64-char lowercase hex of a
fingerprint, compared as text. The record decides which fingerprint the chain is read from (§4),
and is read at Level 1, without its signature. One that lacks either field, or whose pair is not
the one §4 asks for, decides nothing: its leaf is hashed like any other.

**Other signed records.** Every listed type (§8) but the five above and the three of the next
heading carries a `details` no verification step consumes beyond the leaf hash and the
signature, and a verifier hashes it without interpreting it. Among them:
`chain.writer_changed`, the new owner's record of how it took the
chain, which says how the previous owner left (`handover`, an additive field) or why its slot
was taken (`reclaimed_because`, additive too); `actions.retention_backlog`, a retention pass that left rows past their
horizon, with its `reason`; `chain.audit_completed`, the record of a full audit a running
deployment made; `chain.finding_observed`, what the live check saw that the record did not yet
hold; and `storage.log_truncation_receipt`, a truncation of the write-ahead log and the erasures
it covers.

**Records beside an allowed action.** Three types say something of one allowed action, and feed
only the note of §10, *The records beside an allowed action*, which passes and fails nothing.
Consumed are `action_chain_version`, in the three, and `action_id`, in the first two; every other
field of theirs is informational.

An action leaf is stamped before its request is sent, so a `decision` of `allow` says that the
producer decided to send it, and not that it did. Two records say more of one action, which
each names in `action_chain_version`, the `chain_version` its leaf was stamped with, and in
`action_id`, its row's `id`, which the action leaf commits to in format 5, and no leaf does
in format 4. If the action's row was never
written, that slot does not hold its leaf: it holds none, or the leaf of another row, which has
another `id` and of which the record says nothing, and a `proxy.chain_gap` record is what
accounts for the leaf that is missing. A producer writes at most one of the two for an action:

- `proxy.action_not_sent`: the request did not leave for its server. Of an action that lists
  what a server offers, which may take several requests, one per page, it says that none of them
  left. Its `details` are `action_chain_version`, an integer, `action_id`, and `reason`:
  - `not_recorded`: the producer refused the call because the action's row was not on disk;
  - `not_delivered`: the transport established that the request was not delivered, and it was not
    sent again with success;
  - `held_back`: the request was not delivered, and once connected again the producer refused to
    send it;
  - `listing_abandoned`: a listing of several servers was answered, because of another server,
    before this one was asked.
- `proxy.upstream_delivery_indeterminate`: the request may have reached its server, and the
  producer read no MCP answer to it: none came, or what came was not one, an HTTP error among
  them. Of an action that lists what a server offers, it speaks of the last page asked for: those
  before it were answered. Its `details` are `action_chain_version` and `action_id`, both null
  when the producer failed to record the action and sent its request all the same; `server`,
  `method` and `tool`, the last null when the request names none; `delivery`, always
  `indeterminate`; and `reason`, present only as `message_too_large`, when the server answered
  with more than the producer reads. Producers up to product version 0.2.6 wrote it without
  `action_chain_version`, so it is joined to its action by `action_id`; they added `error`, the
  text of the failure, and wrote no record of either type for a listing.

The third says that a response has no leaf:

- `proxy.response_leaf_withheld`: the producer had a response to record for the action, the
  server's or its own, and sealed no response leaf for it, because it had not confirmed that the
  action's row was written. Its `details` are `action_chain_version`, an integer; `transport`; and
  `row_written`, whether the response was written to the action's row all the same, unsealed. It
  carries no `action_id`. If the action's row was never written and another row holds that slot,
  nothing in the record tells it: it names a slot, and not a row.

An action with one of the first two records may also hold a response: it is then the answer the
producer gave in the server's place. Without either of the two, the response of an action that lists what a
server offers may still be the producer's: when a listing fails because of another server or of
a later page, or leaves a server out after a page of it was answered, the producer's answer is
recorded also for a server that had answered, and no record says so. **The absence of both
records does not prove that the request was sent.** A producer that stops between the action's
leaf and the record leaves neither, and producers up to product version 0.2.6 did not write the
first.

The three records are the producer's account. Recomputing their leaves does not show that what
they say is true, and a verifier that reports what they say reports it as the producer's statement.

**Records of a decision.** Twenty-six of the listed types record a decision that an API key can
take over the control API: `agent.binding_released`, `api_key.lifecycle`, `apply.executed`,
`auto_remediation_dismissed`, `chain.gap_attested`, `contract.changed`,
`cost_ceiling.config_changed`, `dismissal.created`, `escalation.approval_attempt_failed`,
`escalation.approval_attempts_limited`, `escalation.approved`, `escalation.rejected`,
`escalation.token_regenerated`, `escalation.token_revealed`, `gdpr_erasure`,
`kill_switch_activated`, `kill_switch_deactivated`, `pin.relabeled`,
`pin.revalidated_to_quarantined`, `pin.revalidated_to_trusted`, `policy.changed`,
`policy_deleted`, `policy_disabled`, `policy_enabled`, `posture_changed` and
`posture_reset_to_auto`. The `details` of each carry two objects beside its own fields, so the
leaf commits who decided and on what:

```
actor:    { channel:         "api" | "policy_file" | "demo" | "cli",
            key_id:          the UUID of the API key — with "api", and only then,
            key_fingerprint: "sha256:" and the first 16 characters of the keyed hash the
                             producer stored for that key at that moment — likewise }
affected: { type: "global" | "agent" | "server" | "policy" | "contract" | "cost_ceiling"
                  | "tool_pin" | "posture" | "remediation" | "api_key" | "recommendation"
                  | "escalation" | "audit_chain",
            id:   string, absent when it has none,
            name: string, the name used to decide, absent when it has none }
```

- `channel` is how the decision came. A record born without a key says which channel it was: a
  policy file, the demo or, for `chain.gap_attested` alone, the command line. A key created at
  the producer's first start, or created or revoked on the command line, leaves no
  `api_key.lifecycle`.
- What there is only one of — the global kill switch, the posture, the cost ceiling — carries
  `type` alone. The `name` of a `contract` is its agent, that of a `tool_pin` is
  `<server>/<tool>`, and that of an `audit_chain` the run of slots, `<lost_from>-<lost_to>`. The
  `id` of a `recommendation` is its `rec_id`, 64 hex characters; every other is a UUID. An
  `agent` or a `server` without `id` is a name no row answered to, or one the producer could not
  look up: `target_resolved` says which. A `tool_pin` without `id` is one the decision created,
  and an `api_key` without `name` is an id no key had, or a key whose name is empty.
- `via`, which some of these records carry, says what operation made the change, and `channel`
  what way it came: `api`, `update` and `apply` come with the channel `api`, `file_sync` with
  `policy_file`, and `demo` with `demo`. A record of a policy or of a contract without `via`
  came with `api`.
- The `approver` of an escalation's record names the same key as its `actor`.

`pin.relabeled` is an operator's restriction of a tool pin, to `quarantined` or to `revoked`,
and never a return to trust, which is `pin.revalidated_to_trusted`. It carries `method`,
always `operator_relabel`, `server_name`, `tool_name`, `previous_status`, what the database
said, null for a pin born there; `enforced_status`, what the producer was applying until then,
null when it applied none; and `new_status`. The restriction is in force before its record is
written and does not depend on it, so **the order of a pin's leaves is not the order its changes
were applied in, and the last one does not prove the status in force.**

**The absence of a record does not prove that no decision was taken.** Several take effect
before their record is written, and a record written unsealed is not in the bundle.
`kill_switch.journal_recovered`, which a start seals for a stop its journal on disk still held,
is not one of the twenty-six: it names the key that asked by its name only, in `triggered_by`.

A verifier consumes neither object. They are the producer's account of who asked, with the
origin the signature gives them (§8) and no more: recomputing the leaf shows that the record
agrees with the chain, not that the holder of that key took the decision. Only the producer can
match a fingerprint to a key, and not once a rotation of the secret that keys the hash has
replaced the hash it stored. The bundle says whose key a `key_id` is only where a record gives
its name: an `api_key.lifecycle` of that key, or one that writes the name before the id, as
`resolved_by` does in `escalation.approved`. Producers up to product version 0.2.6 wrote neither
object, and no `pin.relabeled`.

---

## 10. Verification levels (what a verifier reports)

- **Level 1 — STRUCTURAL (keyless, always available).** Recompute every leaf hash (§5) in
  `chain_version` order, checking each `prev_hash` links to the predecessor (first → genesis
  §4); recompute every block's Merkle and block root, and hold its `last_chain_hash` to its
  last leaf (§7); enforce the tombstone rule (§6) and config resolution (§9.2); verify
  `MANIFEST.json` (§9.1), and hold `identity.json` to the blocks and to the manifest (§9).
  Every construction is the one of the evidence format the bundle declares (§9).
  Level 1 concludes one of three:
  - **PASSED** — every check holds, and every slot up to the highest a leaf holds holds one;
  - **GAPS** — no check fails, and slots no leaf holds remain. A gap is neither passed nor
    failed: whether something explains it is Level 2's question;
  - **FAILED** — a check does not hold, named. Gaps beside it change nothing.

  It proves **structural integrity**: the chain is internally consistent and no leaf,
  ordering, block, or anchored config was altered without detection. It does not prove who
  wrote it: whoever can rewrite every row can recompute every keyless hash.
- **The domain.** A slot and a block number are integers from 1 to 2^53 − 1, the largest
  integer every JSON reader holds exactly. A leaf in a slot outside the domain, and a block
  header with a number, a slot or a range outside it, or a range that ends before it starts,
  are discrepancies, and a verifier MUST NOT use such a value as a bound of what it reads.
- **Level 2 — ATTRIBUTION (seed-required).** Verify HMAC event signatures and the Ed25519
  report (§8), and what signed records explain (below). Only possible for a party holding
  the deployment seed (or the seed-derived material). A keyless verifier MUST report this
  level as **skipped**, never as passed, and MUST NOT claim `intact` on the strength of
  Level 1 alone where signed leaves are present. Level 2 concludes **PASSED** (every check of
  both levels holds, and every slot holds a leaf or is threaded), **NOT INTACT** (nothing
  contradicts itself, and slots remain that records explain as dropped, that only an
  attestation accounts for, or that sit in a sealed block, below) or **FAILED**.

**With the public key of the deployment (format 5).** The block signatures of §7.1 are
checked with a public key the verifier is given. That check is neither level: Level 1 stays
keyless, and Level 2 needs the seed. It adds one result, **UNSIGNED**: no check failed, and no
block carries a signature, so nothing was checked against the key. The results go in this
order: FAILED, UNSIGNED, GAPS.

- A signature that does not verify, and a block with none after one that carries one, are
  discrepancies like any other: FAILED.
- UNSIGNED goes before GAPS, and names the gaps too. With a discrepancy the result is FAILED,
  and the report still says that no block carries a signature.
- With signatures that verify and gaps, the result is GAPS, and the report says which slots
  the signatures cover and which are under none (§7.1).
- A chain rebuilt whole by someone without the host secret does not pass with the key: the
  signatures it had do not verify over the new blocks, signatures made with another key do
  not verify, and with none the result is UNSIGNED. Without the key it passes, as every
  keyless check does for whoever rewrites every row.

**Gaps, and what explains them.** A `chain_version` that no leaf of any kind holds is a
**gap**. Signed records explain gaps (§9.3): a slot is **threaded** when the record of a lost
leaf that recorded nothing that happened names it, and **dropped** when the record of a drop,
or of a lost leaf that recorded something, names it. It is **attested** when no record
explains it and a signed `chain.gap_attested` covers it, and **unexplained** otherwise. A
threaded or dropped slot is **attributed**: explained by a record. Records that disagree
explain nothing (§9.3). Explanation and attestation are Level 2
material, because what a record says is only trustworthy if its signature verifies:

- At **Level 1** a verifier has no verified record. It MUST report the slot as a gap and MUST
  NOT thread linkage through it, whatever a payload appears to say. It MAY read the claims of
  §9.3 without their signatures, each from a carrier above the slot it names, to say where to
  look: of a slot no leaf holds, the leaf before
  that is not what a record's `prev_hash` says, and the leaf after that does not recompute
  from its `stamp_hash`, are **located**; records that disagree locate nothing. This reading
  passes and fails nothing. Neither does the note below, *The records beside an allowed action*,
  which reads three other records without their signatures.
- At **Level 2** each record binds both neighbours of its slot (§9.3). A **threaded** slot is
  not a gap: linkage goes through it. A **dropped** slot is explained and is a gap all the
  same: the lost leaf recorded something that happened, so the chain is not intact. Where
  the seed was reconstructible from the bundle itself (Free — §8), a verifier MUST label what
  records explain **origin not authenticated**, never *verified*.
- An **attested** slot is accounted for by the operator's word, not explained. A verifier MUST
  NOT report it as intact or as threaded, MUST NOT thread linkage through it, and reports the
  leaf after the run as it reports the leaf after any gap, re-anchored and not verified; at
  Level 2 it also holds that leaf, and the slot before the run, to the attestation (§9.3).
  Where the seed was reconstructible, it labels the slot **attested, origin not
  authenticated**. A slot a leaf holds is not a gap, whatever an attestation claims.
- An **unexplained** slot is a discrepancy at Level 2.

**Sealing.** A sealed block whose range holds a slot no leaf holds is not intact at either
level. Whether the lost leaf entered the root, the evidence does not say: a leaf sealed
before its row was lost entered it, and a slot held by nothing when the block was sealed did
not. So a verifier MUST NOT report the root of such a block as a mismatch, nor as verified:
it is **not judged**. At Level 1 the block is named, and the level concludes GAPS unless a
check fails. At Level 2 it is **NOT INTACT** whatever signed record explains the slot, since
no record restores a root, and the verdict names those blocks: a signed record or a declared
loss accounts for each. A root that
does not recompute from leaves that hold every slot of its range is a mismatch at both
levels.

**The records beside an allowed action.** A `decision` of `allow` does not say what became of the
request (§9.3). A verifier MAY say which records the bundle holds beside each allowed action. It
is a **note**: it checks nothing, and no verdict and no exit status depends on it. A verifier that
gives it MUST count by these rules, so that two verifiers give the same counts.

- **Which actions.** A row of `actions.jsonl`, erased or not, with `decision` equal to `allow` and
  a `chain_version` in the domain. It is **counted** when a block whose header is in the domain has
  that slot in its range, and otherwise it is **outside every sealed block**. A row with no
  `chain_version` holds no action leaf and is neither, and so is one whose slot is outside the
  domain, which is a discrepancy already.
- **Which records accompany it.** Leaves in any slot of the domain, in a block or in none:
  - its **response leaf**: the one of its own row, in `response_chain_version`;
  - each **indeterminate-delivery event** (`proxy.upstream_delivery_indeterminate`) and each
    **not-sent event** (`proxy.action_not_sent`) whose `action_chain_version` is the action's slot
    and whose `action_id` is its row's `id`: with another `id`, the record speaks of another row
    (§9.3). An indeterminate delivery whose `action_chain_version` is null, or absent, as in those
    producers up to product version 0.2.6 wrote, is joined by `action_id` alone;
  - each **response-not-sealed event** (`proxy.response_leaf_withheld`) whose
    `action_chain_version` is the action's slot.

  An `action_chain_version` is a slot only as an integer token (§2.1): `5.0` is none. An event that
  names no action of the bundle this way accompanies none. Where two rows hold what an event names,
  which is a discrepancy already, it accompanies both. Two events of one type are two records. A
  response lost and declared in a `proxy.chain_gap` is not one: its slot is a gap, and is reported
  as such.
- **What the note says.** How many actions are counted; how many have each combination of records,
  and at which slots; how many have **more than one record**; how many have **none of these
  records**, and at which slots; and how many allowed actions are outside every sealed block, with
  the first and the last of their slots. The last three are said also when they are zero. The slots
  of the counted actions with a response leaf and nothing else MAY be left out: they are those of
  the counted actions that no other line gives. The records are named as above in bold, in the
  order response leaf, indeterminate-delivery event, response-not-sealed event, not-sent event.
  More than one record is ordinary: an action not sent may hold the answer the producer gave in
  the server's place. An indeterminate delivery and a not-sent event of one action are not, since
  a producer writes at most one of the two, and the note marks them as contradicting each other.
- **What it is worth.** It describes the rows as they stand and is worth no more than the level
  that read them. At Level 1 the events are read without their signatures, and a leaf beside a gap
  as its row states it. The note says this itself, by what Level 1 concluded: with PASSED, that
  Level 1 shows the bundle consistent and not who wrote it; with GAPS or FAILED, that it has not
  shown even that.
- **What the join does not establish.** In format 4 an action leaf does not commit to its row's
  `id` (§5.1), so
  no leaf seals which action a response belongs to, nor an indeterminate delivery joined by
  `action_id` alone: whoever can write the rows can exchange the `id` and the response of two
  actions, and every leaf still recomputes. Every leaf recomputes too when the `id` of one action is
  changed, in its row and in its snapshot: an event that names the action by slot and `id` then
  accompanies none, and the action may be counted with none of these records. In format 5 the
  action leaf and the response leaf both commit to that `id` (§5.1, §5.4), and neither change
  recomputes. In both formats a
  response-not-sealed event is joined by slot alone, and may speak of an action whose row was
  never written and whose slot another row holds (§9.3).
- **What a record does not say.** A response leaf does not say who answered, the server or the
  producer. The note names records and does not read `reason`: an indeterminate delivery with
  `message_too_large` is a call the server answered.
- **What the absence of a record does not say.** That an action has none of these records proves
  neither that its request was sent nor that it was not, nor that it had no answer. The request may
  have been in flight when the bundle was exported. The action may have been erased before its
  response arrived, or the response, or the record itself, may have been written unsealed or not
  written. And producers up to product version 0.2.6 did not record that a request was not sent.

A conformant verifier states which level it achieved and never conflates the two.

---

## 11. Versioning and conformance

- Each domain separator carries an explicit version (`:v1`, `:v2`, `:v4`, `:v5`). A leaf
  stamped under one separator does not validate under another even if the row survives
  — this is deliberate anti-replay. A verifier MUST select the construction by the persisted
  version/kind, never by guessing. For the constructions that differ between evidence formats
  (§3), the persisted version is the format the bundle declares (§9).
- **Adding a type of sealed record.** Every new type is an event leaf (§5.3) in a slot: this
  format has no fifth kind of leaf, and adding a type changes the construction of no leaf
  that exists. What its `details` carry is never erased, so they MUST NOT carry content of a
  person, other than the identifiers of an operator that `actor` and `affected` already seal
  (§9.3). When the record speaks of an action, it names it by `action_chain_version`, the
  action's slot. A verifier that does not know the type hashes its leaf and does not
  interpret it, and gives the bundle the result and the exit status it gives the same bundle
  with a type it knows and does not interpret in that slot.
- **Observations of an effect.** A sealed record written after an action MAY say what was
  later observed of its effect, by the rule above and with no change of format. It is an
  **observation**, never a verification: the producer's account of what it saw. Its `details`
  carry neither the repository nor the number of what was observed. It is tied to a contract
  only by an explicit rule, never because a name matches. No producer emits one in this
  version.
- A conformant verifier MUST read JSON with a parser that keeps **integer and float tokens
  apart** (§2.1), or recover the token from the raw text. This is not a preference about
  types: `1` and `1.0` are distinct inputs to both canonical encoders, so a reader that
  collapses them computes different hashes for leaves and manifests alike. §2.3 is the
  vector that detects it; an implementation that cannot reproduce §2.3 is not conformant,
  whatever else it passes.
- A conformant verifier MUST convert each number token to the double nearest it, correctly
  rounded (§2.1). A reader that is not correctly rounded agrees with the producer only on
  the tokens it happens to read right; §2.1 names one that misreads about one full-precision
  decimal in ten.
- A conformant verifier MUST: recompute all Level-1 constructions exactly as specified;
  report a discrepancy on any leaf, Merkle, block-count, block-link, tombstone, or manifest
  mismatch; report a gap as a gap, never as passing nor, at Level 1, as a
  discrepancy (§10); and report Level 2 as skipped when the seed is absent. Threading a slot
  at Level 2 is not a linkage mismatch, and the root of a sealed block with a slot no leaf
  holds is not judged at either level (§10).
- This spec is versioned independently of the product. Breaking changes bump the affected
  domain separators and this document's version.

### 11.1 Conformance vector — attribution layer

Every step of §8's key ladder and event preimage, from a synthetic Free-tier deployment.
Free is used deliberately: with no host secret, the whole ladder is reproducible from the
`instance_id` alone, so an implementer can check each intermediate value rather than only
the final tag. **These values are normative.** The `details` below is chosen to exercise the
MAC, not to model a §9.3 payload; attribution would set it aside.

Matching the tag does imply the steps above it matched — that is what a MAC is for. The
intermediates are published because matching is not the interesting case: an implementation
that gets the tag wrong learns nothing from the tag about *which* step was wrong, and the
plausible mistakes here are several layers deep. Comparing downward stops at the first line
that differs.

```
instance_id     00000000-0000-4000-8000-000000000001
host_secret     (none — Free)
event_type      "proxy.chain_gap"
timestamp       "2026-01-01T00:00:00+00:00"
details         {"reason":"insert_failed_non_buffered","slot":7}

seed            3ae943125a572662cae5dce362ca6706d25d6e4e6869e8d57205b3dd8a9c59a9
fingerprint     6521cb9a40bbeb79c04fabdf3af3d5719e5ef058c4356c4100ab1b0d9da8d138
genesis_hash    e87b52457ad45d67f24247dc28b7c953b7248028e4667ceb117813071bdc3fc2
k_evt           be1a64857c6838cfd945a74843e0345f0b68a2b4d5258aa2a0abc96851f9253a
details_canonical_bytes
                100200000006000000726561736f6e301a000000696e736572745f6661696c65645f6e6f6e5f627566666572656404000000736c6f74410700000000000000
event_preimage  70796c61653a6576656e745f707265696d6167653a76310f00000070726f78792e636861696e5f67617019000000323032362d30312d30315430303a30303a30302b30303a30306521cb9a40bbeb79c04fabdf3af3d5719e5ef058c4356c4100ab1b0d9da8d1383f000000100200000006000000726561736f6e301a000000696e736572745f6661696c65645f6e6f6e5f627566666572656404000000736c6f74410700000000000000
signature       v1:3a981d7d47ac8cb114230d3635da6db6c88ee63e43f78fc2eddcb9f0f0f71d7d
event_uid       bfd8139ced6bb4f3bd4f74d9a7fda9b5
k_sig pubkey    zjLdQmprTuSqbXdiF9t9eke9QcWOJNSUv/37ql59aeM=   (base64, Ed25519)
```

Reading `details_canonical_bytes` against §2.1 is the fastest way to catch the two mistakes that
produce a wrong preimage: `10` opens the object with `02000000` for its two members, whose
keys appear **sorted** (`reason` before `slot`), and `41 0700000000000000` encodes `7` as a
tagged `i64le` rather than as the text `7`. `genesis_hash` is the genesis of §4 for this
fingerprint: where the chain of this deployment begins, whatever fingerprint it has later.

**These values pin the construction, not just the output.** Any change to a separator, to
either HKDF form, to the preimage layout or to `write_value` changes them. That is the
intent: a producer that alters the construction must bump the affected separator in §3 and
republish this vector, which is what keeps `:v1` meaning one thing.

### 11.2 Conformance vector — evidence format 5

One action of format 5 that an approved escalation let through, its response, its erasure,
and the block that seals the three, signed. **These values are normative.** The fingerprint
is 32 zero bytes, as in the fixtures of `pylae-verify`, and the salt, the ids and the signing
key are made up for the vector: `signing_seed` is the 32 bytes Ed25519 derives the key pair
from (RFC 8032), where a deployment uses `k_sig` (§8). Each line is `name value`, and a value
that is absent from a preimage is written `(none)`.

```
fingerprint             0000000000000000000000000000000000000000000000000000000000000000
genesis_hash            53419b0caaea9d0a7ad890d6dfe5cbad9127721d39f5d3690184c07c923d9447
commitment_salt         d31303f104651b2c818f93b0b644acb2d9a05194bca2d67ae38ea92200290360

request_params          {"n":1,"path":"/tmp/a"}
params_commitment       86b0d8331e083ad62625d52d9fc35feb3c734e2c831e8d453902015613adef65
evaluation_trace        {"final_decision":"allow","policy_name":"writes"}
trace_commitment        6791c1aa36d727ad0bd20a613d2fd3d69d27500cc3ae7fa25fd3f75e95974b97
response                {"data":"ok"}
response_commitment     418cde6b041113f9a341f56fb2975a68d98b923e64e3b4453748093cf69ff622

action.chain_version    1
action.agent_id         agent
action.method           tools/call
action.tool_name        write_file
action.decision         allow
action.decision_source  escalation_approved
action.policy_id        (none)
action.server_id        server
action.timestamp        2026-01-01T00:00:00+00:00
action.snapshot_hash    ""
action.request_params_truncated      false
action.request_params_original_size  23
action.id                            01a30000-0000-7000-8000-000000000001
action.internal_session_id           01a30000-0000-7000-9000-0000000000aa
action.mcp_protocol_version          2025-06-18
action.approved_escalation_id        01a30000-0000-7000-a000-0000000000cc
action_leaf             2da11db870e5c6fae765f014b987529b5160b2a1a19cfd71cf92ecc3b88ee088

response.chain_version  2
response.response_truncated          false
response.response_original_size      13
response.timestamp      2026-01-01T00:00:00+00:00
response_leaf           a8601baa4d8b113323e6b9d93a60d24177341f97327838642cda62d41a834f71

erasure.chain_version   3
erasure.actor           system:retention
erasure.reason          retention
erasure.timestamp       2026-01-01T00:00:00+00:00
tombstone_hash          d16e12bbc74c875d8752baed03c2452cbfda6cf0e771ec0b4dd8cd67addc1e94
erasure_leaf            f4e3aac862a941a950b5b5194395346ef4ebe5fb98c12893c0a17aff192cfd63

block.block_number      1
block.first_chain_version            1
block.last_chain_version             3
block.actions_count     3
block.prev_block_merkle (none)
block.merkle_root       560c3760b088b2441c66d070988bf561ec84dc6b487e18597670252283b2bd68
signed_bytes            70796c61653a626c6f636b5f7369676e61747572653a763101000000000000000100000000000000030000000000000003000000000000004000000035363063333736306230383862323434316336366430373039383862663536316563383464633662343837653138353937363730323532323833623262643638004000000066346533616163383632613934316139353062356235313934333935333436656634656265356662393863313238393363306131376166663139326366643633
signing_seed            0707070707070707070707070707070707070707070707070707070707070707
public_key              ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c
signature               beca8c62d4c970c9240b5b42fed10775afc546d8ae47a727ecf785e362ef19778881a0de0cfac6bceca2498698b600c7e39193ccda24f31e992b4f9b0937360c
```

The action leaf folds `params_commitment` twice: as `params_hash`, and as
`forwarded_params_hash`, because what was left to send is what arrived. Its
`evaluation_trace_hash` is `trace_commitment`, the response leaf folds `response_commitment`
and the action's `id`, and the tombstone folds that `id`, the erasure's timestamp, actor and
reason, and `params_commitment` as `original_params_hash`. The three leaves link from
`genesis_hash` in the order of their slots, and the block's `last_chain_hash` is
`erasure_leaf`. Once erased, the row carries neither `request_params`, `evaluation_trace` nor
`commitment_salt`, and its leaf recomputes from the commitments it kept (§9).

*Report issues to security@pylae.net.*
