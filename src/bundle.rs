//! Evidence-bundle reading and parsing — Pylae Evidence Format Spec §9.
//!
//! Reads a `pylae chain export` directory into typed rows. Only the fields the
//! verifier needs are deserialized; the exporter's other columns are ignored,
//! except for their member names: an object that repeats one, at any depth of
//! any file or embedded document, leaves the bundle unreadable. So does a row,
//! a document or an entry of the manifest's `files` that is not a JSON object.
//! All I/O and parsing is fallible — nothing here panics on malformed input.
#![allow(dead_code)]

use serde::de::value::MapAccessDeserializer;
use serde::de::{Error as _, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Number, Value};
use std::borrow::Cow;
use std::collections::HashSet;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use crate::canonical::sha256_hex;
use crate::chain::Format;
use crate::verify::jws_payload;

/// A `T` written as a JSON object. The reader serde derives for a struct also
/// takes a list of its values in the order the struct declares them, which is
/// this program's order and no part of the format (spec §9).
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Members<T> {
            type Value = T;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object (spec §9)")
            }
            fn visit_map<A: MapAccess<'de>>(self, members: A) -> Result<T, A::Error> {
                T::deserialize(MapAccessDeserializer::new(members))
            }
        }
        deserializer.deserialize_map(Members(PhantomData)).map(Self)
    }
}

// ── MANIFEST.json ───────────────────────────────────────────────────────────
#[derive(Debug, Deserialize)]
pub struct Manifest {
    #[serde(deserialize_with = "entries")]
    pub files: Vec<ManifestEntry>,
    /// The version of the Pylae product that wrote the bundle — the exporter's,
    /// which is not necessarily the version that performed an erasure in it.
    #[serde(default)]
    pub tool_version: String,
}

#[derive(Debug, Deserialize)]
pub struct ManifestEntry {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

fn entries<'de, D: Deserializer<'de>>(files: D) -> Result<Vec<ManifestEntry>, D::Error> {
    let files: Vec<Object<ManifestEntry>> = Deserialize::deserialize(files)?;
    Ok(files.into_iter().map(|Object(entry)| entry).collect())
}

// ── identity.json ───────────────────────────────────────────────────────────
#[derive(Debug, Deserialize)]
pub struct Identity {
    pub stored_seed_fingerprint: Option<String>,
    pub instance_id: Option<String>,
    /// The sealed frontier the producer recorded: the highest
    /// `last_chain_version` of a block whose header is in the domain, 0 with
    /// none (spec §9). `None` when the field is absent, which no producer
    /// writes.
    #[serde(default)]
    pub last_sealed_version: Option<i64>,
    #[serde(default)]
    pub tool_version: String,
    /// The evidence format the bundle declares (spec §9): an integer token.
    /// `None` when the member is absent, which is how a bundle of format 4
    /// reads. Anything but an integer in its place, `null` included, leaves
    /// `identity.json` unreadable.
    #[serde(default, deserialize_with = "integer")]
    pub evidence_format: Option<Number>,
}

/// A number written as an integer token (spec §2.1).
fn integer<'de, D: Deserializer<'de>>(value: D) -> Result<Option<Number>, D::Error> {
    let number = Number::deserialize(value)?;
    if number.is_f64() {
        return Err(D::Error::custom(
            "evidence_format is not an integer of 64 bits",
        ));
    }
    Ok(Some(number))
}

/// The format a bundle is read as, by what its `identity.json` declares: 4
/// with nothing declared. `Err` says that this version does not read the
/// format declared, and so cannot verify the bundle. That is no finding
/// about the bundle, and no verdict is given of it.
fn format_declared(declared: Option<&Number>) -> Result<Format, String> {
    match declared.map(|format| (format, format.as_u64())) {
        None | Some((_, Some(4))) => Ok(Format::Four),
        Some((_, Some(5))) => Ok(Format::Five),
        Some((format, _)) => Err(format!(
            "this bundle declares evidence format {format}, and this version of pylae-verify \
             reads 4 and 5. It cannot be verified with this version; nothing here says it was \
             altered."
        )),
    }
}

/// Refuses a bundle whose `identity.json` declares a format this version does
/// not read, looking at that member alone: the rest of the document, like
/// every other file, may then have a shape this version does not know, and
/// is not judged. A document this cannot read, or that declares no such
/// format, is left to the typed read.
fn refuse_a_format_not_read(identity: Option<&[u8]>) -> Result<(), String> {
    #[derive(Deserialize)]
    struct Declared {
        #[serde(default)]
        evidence_format: Option<Number>,
    }
    let Some(identity) = identity.filter(|bytes| repeated_name(bytes).is_none()) else {
        return Ok(());
    };
    match serde_json::from_slice::<Object<Declared>>(identity) {
        Ok(Object(Declared {
            evidence_format: Some(format),
        })) if !format.is_f64() => format_declared(Some(&format)).map(|_| ()),
        _ => Ok(()),
    }
}

// ── Leaf rows ───────────────────────────────────────────────────────────────
#[derive(Debug, Deserialize)]
pub struct ActionRow {
    pub id: String,
    /// The action leaf's slot. Null on a row whose only leaf is its response:
    /// the chain stamped the response of an action it did not stamp (spec §9).
    #[serde(default)]
    pub chain_version: Option<i64>,
    pub agent_id: String,
    pub method: String,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub request_params: Option<Value>,
    /// The hash of the params as they arrived, before the producer applied any
    /// truncation — the value the leaf committed (spec §9, precedence rule 1).
    /// Absent on rows written before the producer recorded it.
    #[serde(default)]
    pub request_params_raw_hash: Option<String>,
    pub decision: String,
    #[serde(default)]
    pub decision_source: Option<String>,
    #[serde(default)]
    pub policy_id: Option<String>,
    pub server_id: String,
    pub timestamp: String,
    /// What only format 5 reads of the row ([`added_by_format_5`]).
    #[serde(skip)]
    pub format_5: ActionColumnsOfFormat5,
    /// Present once the exporter includes it (spec §9 / snapshot gap). Absent
    /// rows verify with the empty-sentinel snapshot the stamp path uses.
    #[serde(default)]
    pub snapshot_hash: Option<String>,
    #[serde(default)]
    pub request_params_truncated: Option<bool>,
    #[serde(default)]
    pub request_params_original_size: Option<i64>,
    /// Set on an erased action; drives tombstone resolution (spec §6).
    #[serde(default)]
    pub redacted_marker_hash: Option<String>,
    /// Null with `chain_version` on a response-only row. With a slot and no
    /// hash, the row is a leaf that does not recompute.
    #[serde(default)]
    pub chain_hash: Option<String>,
    // Response-leaf fields (spec §5.4); all absent when no response was captured.
    #[serde(default)]
    pub response_chain_version: Option<i64>,
    #[serde(default)]
    pub response_raw_hash: Option<String>,
    #[serde(default)]
    pub response_truncated: Option<bool>,
    #[serde(default)]
    pub response_original_size: Option<i64>,
    #[serde(default)]
    pub response_chain_timestamp: Option<String>,
    #[serde(default)]
    pub response_chain_hash: Option<String>,
    // The columns an erasure clears (spec §6). Read only to check that an
    // erased row no longer carries them. No leaf commits any of them, except
    // `evaluation_trace` in format 5 (spec §5.1).
    #[serde(default)]
    pub response_summary: Option<Value>,
    #[serde(default)]
    pub evaluation_trace: Option<Value>,
    #[serde(default)]
    pub pii_detected: Option<Value>,
    #[serde(default)]
    pub metadata: Option<Value>,
    #[serde(default)]
    pub resource_uri: Option<Value>,
    #[serde(default)]
    pub prompt_name: Option<Value>,
    #[serde(default)]
    pub security_flags: Option<Value>,
    #[serde(default)]
    pub response_hash: Option<Value>,
}

/// What evidence format 5 adds to the action leaf, or holds the row to (spec
/// §5.1, §9), whatever the type of each value. All absent in format 4, where
/// no check reads them: like any column a verifier does not consume, nothing
/// written in one leaves a bundle of that format unreadable.
#[derive(Debug, Default, Deserialize)]
pub struct ActionColumnsOfFormat5 {
    /// The session the client named. Null over stdio.
    #[serde(default)]
    pub session_id: Option<Value>,
    /// The session the producer minted.
    #[serde(default)]
    pub internal_session_id: Option<Value>,
    #[serde(default)]
    pub mcp_protocol_version: Option<Value>,
    /// The commitment to the parameters left to send, on an allowed action.
    #[serde(default)]
    pub forwarded_params_hash: Option<Value>,
    /// The approved escalation that let the call through.
    #[serde(default)]
    pub approved_escalation_id: Option<Value>,
    /// The commitment to `evaluation_trace`, which an erasure keeps.
    #[serde(default)]
    pub evaluation_trace_hash: Option<Value>,
    /// The salt of the row's content commitments, 32 bytes in hex. An erasure
    /// clears it with the content (spec §6).
    #[serde(default)]
    pub commitment_salt: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub struct ErasureRow {
    pub id: String,
    pub target_action_id: String,
    pub actor: String,
    pub reason: String,
    pub timestamp: String,
    pub chain_version: i64,
    pub tombstone_hash: String,
    pub original_params_hash: String,
    pub chain_hash: String,
}

#[derive(Debug, Deserialize)]
pub struct EventRow {
    pub id: String,
    pub event_type: String,
    pub timestamp: String,
    pub details: Value,
    pub chain_version: i64,
    /// Nullable on the wire: the export writes a slotted event row as it
    /// finds it, and one without its hash or its uid is a leaf that does not
    /// recompute, which the walk reports — never a bundle that cannot be read.
    #[serde(default)]
    pub chain_hash: Option<String>,
    #[serde(default)]
    pub event_uid: Option<String>,
    /// The `v1:`-prefixed HMAC tag of spec §8. Nullable: a leaf stamped
    /// without a signing context carries none.
    ///
    /// Level 2 is out of scope for this verifier, so nothing here checks
    /// it — but §9 lists it as a field of `events.jsonl`, and a reader
    /// that does not even deserialize a listed field cannot report that
    /// it went missing. Carrying it keeps that reportable, and lets a
    /// caller distinguish a signed anchor from an unsigned one.
    #[serde(default)]
    pub signature: Option<String>,
}

/// One row of `snapshots.jsonl` (spec §9): the six inputs of
/// `snapshot_hash` plus the hash they produce, so the construction is
/// recomputable from the bundle alone.
#[derive(Debug, Deserialize)]
pub struct SnapshotRow {
    pub action_id: String,
    #[serde(default)]
    pub chain_version: i64,
    pub security_posture: Value,
    pub cost_ceiling: Value,
    #[serde(default)]
    pub agent_profile_id: Option<String>,
    /// In stored order — the preimage writes them as they arrive.
    #[serde(default)]
    pub active_policy_ids: Vec<String>,
    #[serde(default)]
    pub active_contract_id: Option<String>,
    pub damage_estimate: Value,
    pub snapshot_hash: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct BlockRow {
    pub block_number: i64,
    pub merkle_root: String,
    pub prev_block_merkle: Option<String>,
    /// Signed, so a header claiming a negative count is a block the verifier
    /// reports rather than a bundle it cannot read.
    pub actions_count: i64,
    pub first_chain_version: i64,
    pub last_chain_version: i64,
    pub last_chain_hash: String,
    /// What only format 5 reads of the row ([`added_by_format_5`]).
    #[serde(skip)]
    pub format_5: BlockColumnsOfFormat5,
}

/// What evidence format 5 adds to a block. Absent in format 4, as with
/// [`ActionColumnsOfFormat5`].
#[derive(Debug, Default, Deserialize)]
pub struct BlockColumnsOfFormat5 {
    /// The deployment's signature over the block (spec §7): 64 bytes in hex,
    /// null on a block that carries none. Kept as the row writes it: one that
    /// is not that text is a signature that does not verify.
    #[serde(default)]
    pub signature: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub struct ConfigRow {
    pub content_hash: String,
    pub kind: String,
    pub content: String,
}

// ── The bundle ──────────────────────────────────────────────────────────────
pub struct Bundle {
    /// The folder as it was given, which is what the report prints.
    pub dir: PathBuf,
    /// The evidence format the bundle is read as: the one `identity.json`
    /// declares, 4 when it declares none (spec §9).
    pub format: Format,
    pub manifest: Manifest,
    pub identity: Identity,
    pub actions: Vec<ActionRow>,
    pub erasures: Vec<ErasureRow>,
    pub events: Vec<EventRow>,
    pub blocks: Vec<BlockRow>,
    pub configs: Vec<ConfigRow>,
    pub snapshots: Vec<SnapshotRow>,
    /// What each file `MANIFEST.json` covers held when [`Bundle::load`] read
    /// it: its SHA-256 and size, `None` when absent. The manifest is held to
    /// these bytes, the ones the rows were parsed from, and no file is
    /// opened twice.
    covered: Vec<(&'static str, Option<(String, u64)>)>,
}

/// A bundle and what it was read from, which comparing it with another one
/// needs ([`crate::compare`]).
pub struct BundleWithText {
    pub bundle: Bundle,
    /// The SHA-256 of `MANIFEST.json` as it was read. The manifest covers
    /// every other file, so this hash alone tells one export from any other.
    pub manifest_sha256: String,
    /// The manifest's `created_at`, `None` when it holds no such string.
    pub created_at: Option<String>,
    texts: Vec<(&'static str, String)>,
}

/// What [`Bundle::load`] lets go of and [`BundleWithText::load`] keeps: the
/// bytes of `MANIFEST.json` and the text of each `.jsonl` file.
#[derive(Default)]
struct Kept {
    manifest: Vec<u8>,
    texts: Vec<(&'static str, String)>,
}

/// Whether one file of the bundle, by a name spec §9 lists, is present, read
/// without following a link (`symlink_metadata`): `false` when absent. A link
/// of any kind, a folder, a device or a FIFO is refused, unopened, and the
/// bundle is then unreadable (spec §9.1). On Windows a junction or a symbolic
/// link is a link, and a cloud placeholder or a compressed file is a regular
/// file, as std reads them.
fn bundle_file_present(dir: &Path, name: &'static str) -> Result<bool, String> {
    match std::fs::symlink_metadata(dir.join(name)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{name}: {e}")),
        Ok(meta) if !meta.file_type().is_file() => Err(format!(
            "{name} is not a regular file of the bundle folder (a link, a folder, a device or \
             a FIFO): not opened (spec §9.1)"
        )),
        Ok(_) => Ok(true),
    }
}

/// One file of the bundle, read only if [`bundle_file_present`] says it is
/// a regular file: `None` when absent. A file that cannot be read leaves the
/// bundle unreadable.
fn read_bundle_file(dir: &Path, name: &'static str) -> Result<Option<Vec<u8>>, String> {
    if !bundle_file_present(dir, name)? {
        return Ok(None);
    }
    std::fs::read(dir.join(name))
        .map(Some)
        .map_err(|e| format!("{name}: {e}"))
}

/// A member name an object holds twice, and where in the document the second
/// of the two starts.
struct Repeat {
    name: String,
    at: usize,
}

/// The first member name, in document order, that an object of `json` repeats
/// (spec §9): at any depth, names compared decoded, the content of every
/// other string left unread. `None` when nothing is repeated, and when `json`
/// is not a JSON document, which is for the caller's own read to judge.
///
/// WHY: the parser checks the grammar and this only looks for names, so no
/// value is read differently for having been looked at, and a value the typed
/// read ignores or cannot hold (a number no double holds, a lone surrogate,
/// any nesting) hides no repeat. Neither pass recurses. A name is kept as its
/// position while its object is open, and decoded once the object closes, so
/// the cost in time and in memory stays linear in the document.
fn repeated_name(json: &[u8]) -> Option<Repeat> {
    serde_json::from_slice::<IgnoredAny>(json).ok()?;
    // Where each name of the objects still open starts, and, for each of
    // those objects, how many names were there before its own.
    let mut names: Vec<usize> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let mut first: Option<usize> = None;
    let mut at = 0;
    while let Some(byte) = json.get(at) {
        match byte {
            b'"' => {
                let end = string_end(json, at);
                // In a document, only a member name has a colon after it.
                let next = json[end..]
                    .iter()
                    .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
                if next == Some(&b':') {
                    names.push(at);
                }
                at = end;
                continue;
            }
            b'{' => open.push(names.len()),
            b'}' => {
                let own = names.drain(open.pop().unwrap_or(0)..);
                let mut seen = HashSet::new();
                let second = own
                    .into_iter()
                    .find(|at| !seen.insert(member_name(json, *at)));
                first = first.into_iter().chain(second).min();
            }
            _ => {}
        }
        at += 1;
    }
    first.map(|at| Repeat {
        name: String::from_utf8_lossy(&member_name(json, at).unwrap_or_default()).into_owned(),
        at,
    })
}

/// Where the string that opens at `at` ends: the position after its closing
/// quote.
fn string_end(json: &[u8], at: usize) -> usize {
    let mut i = at + 1;
    while let Some(byte) = json.get(i) {
        match byte {
            b'"' => return i + 1,
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
    json.len()
}

/// The string that opens at `at`, decoded to bytes, so that a lone surrogate,
/// which no `String` holds, has one form however it is spelled. The parser
/// decodes every string its grammar accepts; were one refused, `None` would
/// stand for it, and two of them would count as a repeat.
fn member_name(json: &[u8], at: usize) -> Option<Cow<'_, [u8]>> {
    struct Bytes;
    impl<'de> Visitor<'de> for Bytes {
        type Value = Cow<'de, [u8]>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a member name")
        }
        fn visit_borrowed_bytes<E>(self, bytes: &'de [u8]) -> Result<Self::Value, E> {
            Ok(Cow::Borrowed(bytes))
        }
        fn visit_bytes<E>(self, bytes: &[u8]) -> Result<Self::Value, E> {
            Ok(Cow::Owned(bytes.to_vec()))
        }
    }
    serde_json::Deserializer::from_slice(&json[at..])
        .deserialize_bytes(Bytes)
        .ok()
}

/// The first name repeated in a document a config row embeds (spec §9): its
/// `content`, whatever its kind, or the payload of a manifest's JWS. A body
/// that is broken for another reason has none, and is left to the check of the
/// config anchors (spec §9.2).
fn repeated_name_in_content(row: &ConfigRow) -> Option<Repeat> {
    repeated_name(row.content.as_bytes()).or_else(|| {
        if row.kind != "manifest" || row.content.starts_with('{') {
            return None;
        }
        let payload = jws_payload(&row.content).ok()?;
        // The grammar check does not look at the encoding of a string.
        repeated_name(std::str::from_utf8(&payload).ok()?.as_bytes())
    })
}

/// Why `file` cannot be read: `object`, on its line `line`, repeats a name.
fn malformed(file: &str, line: usize, object: &str, repeat: &Repeat) -> String {
    format!(
        "{file} line {line}: malformed: {object} repeats the member name \"{}\" (spec §9)",
        repeat.name
    )
}

fn parse_json<T: for<'de> Deserialize<'de>>(name: &str, bytes: Option<&[u8]>) -> Result<T, String> {
    let bytes = bytes.ok_or_else(|| format!("{name}: absent from the bundle folder"))?;
    if let Some(repeat) = repeated_name(bytes) {
        let line = 1 + bytes[..repeat.at].iter().filter(|b| **b == b'\n').count();
        return Err(malformed(name, line, "an object", &repeat));
    }
    let Object(document) =
        serde_json::from_slice(bytes).map_err(|e| format!("parse {name}: {e}"))?;
    Ok(document)
}

/// The columns `T` that format 5 adds to the row in `line`, and none in format
/// 4. Read apart from the row, so that format 4 does not read them at all.
fn added_by_format_5<T: Default + for<'de> Deserialize<'de>>(
    format: Format,
    line: &str,
) -> serde_json::Result<T> {
    match format {
        Format::Four => Ok(T::default()),
        Format::Five => serde_json::from_str(line),
    }
}

/// Parse a JSONL file into typed rows. An absent file is treated as empty
/// (the exporter always writes the file, possibly zero-length); the manifest
/// check reports a required one that is missing. `complete` reads what the row
/// takes from its line by the format of the bundle. `embedded` finds a name
/// repeated in a document the row carries as a string. The text goes to
/// `kept` when there is one.
fn parse_jsonl<T: for<'de> Deserialize<'de>>(
    name: &'static str,
    bytes: Option<Vec<u8>>,
    kept: &mut Option<&mut Kept>,
    complete: impl Fn(&mut T, &str) -> serde_json::Result<()>,
    embedded: impl Fn(&T) -> Option<Repeat>,
) -> Result<Vec<T>, String> {
    let Some(bytes) = bytes else {
        return Ok(Vec::new());
    };
    let text = String::from_utf8(bytes).map_err(|e| format!("{name}: not UTF-8: {e}"))?;
    let mut out = Vec::new();
    for (number, line) in rows_of(&text) {
        if let Some(repeat) = repeated_name(line.as_bytes()) {
            return Err(malformed(name, number, "an object", &repeat));
        }
        let Object(row) = serde_json::from_str(line)
            .and_then(|Object(mut row)| complete(&mut row, line).map(|()| Object(row)))
            .map_err(|e| format!("{name} line {number}: {e}"))?;
        if let Some(repeat) = embedded(&row) {
            let object = "an object of the document in its content";
            return Err(malformed(name, number, object, &repeat));
        }
        out.push(row);
    }
    if let Some(kept) = kept {
        kept.texts.push((name, text));
    }
    Ok(out)
}

/// The rows of a JSONL text: every line that is not blank, with its number.
fn rows_of(text: &str) -> impl Iterator<Item = (usize, &str)> {
    (1..)
        .zip(text.lines())
        .filter(|(_, line)| !line.trim().is_empty())
}

/// Files `pylae chain export` always writes (spec §9), other than
/// `MANIFEST.json` itself.
const REQUIRED_FILES: [&str; 7] = [
    "blocks.jsonl",
    "actions.jsonl",
    "events.jsonl",
    "erasures.jsonl",
    "config_archive.jsonl",
    "identity.json",
    "REPORT.md",
];

/// Files a bundle may lack. `snapshots.jsonl` is absent from bundles
/// exported before it existed (spec §9); when present it is consumed, so it
/// must be covered like any other.
const OPTIONAL_FILES: [&str; 1] = ["snapshots.jsonl"];

/// Whether `dir`, read without following a link, is a folder and not a link
/// to one (spec §9.1). Its trailing separators are dropped first: with them,
/// a POSIX `lstat` resolves the link it was asked not to follow.
fn check_bundle_folder(dir: &Path) -> Result<(), String> {
    let bare: PathBuf = dir.components().collect();
    let meta = std::fs::symlink_metadata(&bare)
        .map_err(|e| format!("cannot read the bundle folder {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "the bundle folder {} is a link (a symbolic link or a junction): not followed \
             (spec §9.1). Pass the folder it points to, or copy it",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!("not a directory: {}", dir.display()));
    }
    Ok(())
}

impl Bundle {
    /// Load and parse a bundle directory. Fails on any read or parse error,
    /// on an object that repeats a member name, in a file or in a document
    /// `config_archive.jsonl` embeds (spec §9), and on a folder, or a file
    /// spec §9 lists, that is a link or not a regular file (spec §9.1). Each
    /// file is read once.
    pub fn load(dir: &Path) -> Result<Self, String> {
        Self::load_keeping(dir, None)
    }

    fn load_keeping(dir: &Path, mut kept: Option<&mut Kept>) -> Result<Self, String> {
        check_bundle_folder(dir)?;
        // Every file spec §9 lists is typed before any is opened, so a link
        // leaves the bundle unreadable whichever file it is, `REPORT.md`
        // included. Then each is read, hashed and parsed in turn, and its
        // bytes are let go before the next is read, unless `kept` takes them:
        // without it the bundle is never held twice in memory.
        for name in ["MANIFEST.json"]
            .into_iter()
            .chain(REQUIRED_FILES)
            .chain(OPTIONAL_FILES)
        {
            bundle_file_present(dir, name)?;
        }
        let mut covered: Vec<(&'static str, Option<(String, u64)>)> = Vec::new();
        let mut read = |name: &'static str| -> Result<Option<Vec<u8>>, String> {
            let bytes = read_bundle_file(dir, name)?;
            covered.push((
                name,
                bytes.as_deref().map(|b| (sha256_hex(b), b.len() as u64)),
            ));
            Ok(bytes)
        };
        let manifest_bytes = read_bundle_file(dir, "MANIFEST.json")?;
        let manifest = parse_json("MANIFEST.json", manifest_bytes.as_deref());
        // The format declared goes before everything else, the manifest
        // included: of a format this version does not read, nothing is judged.
        let identity_bytes = match (read("identity.json"), &manifest) {
            (Ok(bytes), _) => bytes,
            (Err(_), Err(manifest)) => return Err(manifest.clone()),
            (Err(identity), Ok(_)) => return Err(identity),
        };
        refuse_a_format_not_read(identity_bytes.as_deref())?;
        let manifest = manifest?;
        if let Some(kept) = &mut kept {
            kept.manifest = manifest_bytes.unwrap_or_default();
        }
        let identity: Identity = parse_json("identity.json", identity_bytes.as_deref())?;
        let format = format_declared(identity.evidence_format.as_ref())?;
        let bytes = read("actions.jsonl")?;
        let actions = parse_jsonl(
            "actions.jsonl",
            bytes,
            &mut kept,
            |row: &mut ActionRow, line| {
                row.format_5 = added_by_format_5(format, line)?;
                Ok(())
            },
            |_| None,
        )?;
        let bytes = read("erasures.jsonl")?;
        let erasures = parse_jsonl("erasures.jsonl", bytes, &mut kept, |_, _| Ok(()), |_| None)?;
        let bytes = read("events.jsonl")?;
        let events = parse_jsonl("events.jsonl", bytes, &mut kept, |_, _| Ok(()), |_| None)?;
        let bytes = read("blocks.jsonl")?;
        let blocks = parse_jsonl(
            "blocks.jsonl",
            bytes,
            &mut kept,
            |row: &mut BlockRow, line| {
                row.format_5 = added_by_format_5(format, line)?;
                Ok(())
            },
            |_| None,
        )?;
        let bytes = read("config_archive.jsonl")?;
        let configs = parse_jsonl(
            "config_archive.jsonl",
            bytes,
            &mut kept,
            |_, _| Ok(()),
            repeated_name_in_content,
        )?;
        // Absent on bundles exported before the file existed. Those carry no
        // `snapshot_hash` either, so the empty vec is the truthful reading; a
        // bundle that DOES commit to a snapshot and ships no row is caught by
        // the verifier, not here.
        let bytes = read("snapshots.jsonl")?;
        let snapshots = parse_jsonl("snapshots.jsonl", bytes, &mut kept, |_, _| Ok(()), |_| None)?;
        // Not parsed: only its bytes are held to the manifest.
        read("REPORT.md")?;
        Ok(Self {
            dir: dir.to_path_buf(),
            format,
            manifest,
            identity,
            actions,
            erasures,
            events,
            blocks,
            configs,
            snapshots,
            covered,
        })
    }

    /// The SHA-256 and size of a file the manifest covers, as `load` read
    /// it; `None` when the file is absent or `name` is none of them.
    fn covered(&self, name: &str) -> Option<&(String, u64)> {
        self.covered
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, d)| d.as_ref())
    }

    /// Verify every file listed in `MANIFEST.json` against its recorded
    /// SHA-256 and byte length (spec §9.1), over the bytes `load` read.
    /// An entry may name only one of the files spec §9 lists, other than
    /// `MANIFEST.json`, compared exactly; any other name is a discrepancy and
    /// nothing is opened for it. Returns the list of mismatches.
    pub fn verify_manifest(&self) -> Vec<String> {
        let mut problems = Vec::new();

        // Spec §9: MANIFEST.json covers every other file. A file the
        // verifier consumes but the manifest does not list is outside the
        // digest; a required file that is absent would otherwise be read as
        // empty, and an empty file verifies trivially.
        let listed: std::collections::HashSet<&str> = self
            .manifest
            .files
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        for name in REQUIRED_FILES {
            if !listed.contains(name) {
                problems.push(format!(
                    "{name}: required by spec §9 but not listed in MANIFEST.json"
                ));
            }
        }
        for name in OPTIONAL_FILES {
            if self.covered(name).is_some() && !listed.contains(name) {
                problems.push(format!("{name}: present but not listed in MANIFEST.json"));
            }
        }
        for e in &self.manifest.files {
            // Exactly one of the files spec §9 lists, and the path opened is
            // that file's, never the entry's: nothing a bundle names is
            // opened (spec §9.1).
            let Some(name) = REQUIRED_FILES
                .into_iter()
                .chain(OPTIONAL_FILES)
                .find(|n| *n == e.name)
            else {
                problems.push(format!(
                    "{:?}: an entry naming no file of the bundle that MANIFEST.json covers \
                     (spec §9.1): a discrepancy, not opened",
                    e.name
                ));
                continue;
            };
            match self.covered(name) {
                Some((sha256, bytes)) => {
                    if *bytes != e.bytes {
                        problems.push(format!("{name}: size {bytes} != manifest {}", e.bytes));
                    }
                    if *sha256 != e.sha256 {
                        problems.push(format!("{name}: sha256 mismatch"));
                    }
                }
                None => problems.push(format!(
                    "{name}: listed in MANIFEST.json, and absent from the bundle folder"
                )),
            }
        }
        problems
    }
}

impl BundleWithText {
    /// [`Bundle::load`], keeping what the bundle is read from. Each file is
    /// read once.
    pub fn load(dir: &Path) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Dated {
            created_at: Option<String>,
        }
        let mut kept = Kept::default();
        let bundle = Bundle::load_keeping(dir, Some(&mut kept))?;
        // Read apart from the manifest's own fields, so that a date of
        // another type does not make a bundle unreadable here alone.
        let dated: Option<Dated> = serde_json::from_slice(&kept.manifest).ok();
        Ok(Self {
            bundle,
            manifest_sha256: sha256_hex(&kept.manifest),
            created_at: dated.and_then(|d| d.created_at),
            texts: kept.texts,
        })
    }

    /// The rows of a `.jsonl` file as text, in the order of the bundle's typed
    /// rows. An absent file has none.
    pub(crate) fn rows(&self, name: &str) -> impl Iterator<Item = &str> {
        let text = self.texts.iter().find(|(n, _)| *n == name);
        rows_of(text.map_or("", |(_, text)| text)).map(|(_, line)| line)
    }
}
