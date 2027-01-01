//! Bundles of evidence formats 4 and 5, built leaf by leaf from the
//! specification of each. Every construction is written out here and none is
//! taken from the verifier's code: a bundle that this builder and the binary
//! agree on is one two implementations of the same text agree on.
//!
//! Format 5 differs from format 4 in this, and in nothing else:
//!
//! - `identity.json` declares it, in `evidence_format`;
//! - what an action or a response leaves of its content (`request_params_raw_hash`,
//!   `forwarded_params_hash`, `response_raw_hash`, `evaluation_trace_hash`) is a
//!   commitment under a salt of the action's row, which an erasure clears;
//! - the action leaf also folds the action's id, its session, the MCP version
//!   of that session, the parameters left to send, the approval that let the
//!   call through and the trace of the decision;
//! - a block may carry a signature.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// The text of a time in a bundle, and the one its leaf folds (spec §9).
const TIMESTAMP: &str = "2026-01-01T00:00:00Z";
const TIMESTAMP_IN_A_LEAF: &str = "2026-01-01T00:00:00+00:00";

pub const FINGERPRINT: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const SESSION: &str = "01a30000-0000-7000-9000-0000000000aa";
pub const OTHER_SESSION: &str = "01a30000-0000-7000-9000-0000000000bb";
pub const APPROVAL: &str = "01a30000-0000-7000-a000-0000000000cc";
pub const OTHER_APPROVAL: &str = "01a30000-0000-7000-a000-0000000000dd";
pub const MCP_VERSION: &str = "2025-06-18";

// ── The encodings of §2 ────────────────────────────────────────────────────

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// A preimage: a domain separator, then its fields in order.
pub struct Preimage(Vec<u8>);

impl Preimage {
    pub fn new(separator: &str) -> Self {
        Self(separator.as_bytes().to_vec())
    }

    fn byte(mut self, b: u8) -> Self {
        self.0.push(b);
        self
    }

    fn flag(self, b: bool) -> Self {
        self.byte(u8::from(b))
    }

    pub fn int(mut self, n: i64) -> Self {
        self.0.extend(n.to_le_bytes());
        self
    }

    fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend(bytes);
        self
    }

    pub fn str(mut self, s: &str) -> Self {
        write_str(&mut self.0, s);
        self
    }

    pub fn opt(self, s: Option<&str>) -> Self {
        match s {
            None => self.byte(0),
            Some(s) => self.byte(1).str(s),
        }
    }

    fn value(mut self, v: &Value) -> Self {
        write_value(&mut self.0, v);
        self
    }

    pub fn hash(&self) -> String {
        sha256_hex(&self.0)
    }
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    out.extend((s.len() as u32).to_le_bytes());
    out.extend(s.as_bytes());
}

fn write_value(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => out.push(0x60),
        Value::Bool(b) => out.push(0x50 + u8::from(*b)),
        Value::String(s) => {
            out.push(0x30);
            write_str(out, s);
        }
        Value::Number(n) => {
            // The bundles built here carry integers and nothing else.
            out.push(0x41);
            out.extend(n.as_i64().expect("an integer").to_le_bytes());
        }
        Value::Array(items) => {
            out.push(0x20);
            out.extend((items.len() as u32).to_le_bytes());
            for item in items {
                write_value(out, item);
            }
        }
        Value::Object(members) => {
            let mut members: Vec<_> = members.iter().collect();
            members.sort_by_key(|(name, _)| name.as_str());
            out.push(0x10);
            out.extend((members.len() as u32).to_le_bytes());
            for (name, value) in members {
                write_str(out, name);
                write_value(out, value);
            }
        }
    }
}

pub fn canonical_value_hash(v: &Value) -> String {
    Preimage(Vec::new()).value(v).hash()
}

/// The commitment to a content under the salt of its action's row.
pub fn content_commitment(salt: &[u8; 32], v: &Value) -> String {
    Preimage::new("pylae:content_commitment:v1")
        .raw(salt)
        .value(v)
        .hash()
}

fn genesis(fingerprint: &str) -> String {
    let raw = hex::decode(fingerprint).expect("a fingerprint in hex");
    Preimage::new("pylae:genesis:v2").raw(&raw).hash()
}

/// The root a block of these leaves holds (spec §7).
fn block_root(leaves: &[String]) -> String {
    let node = |parts: &[&[u8]]| -> [u8; 32] { Sha256::digest(parts.concat()).into() };
    let mut level: Vec<[u8; 32]> = leaves.iter().map(|l| node(&[&[0], l.as_bytes()])).collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| node(&[&[1], &pair[0], pair.last().expect("a pair")]))
            .collect();
    }
    hex::encode(node(&[
        &[1],
        &(leaves.len() as u64).to_le_bytes(),
        &level[0],
    ]))
}

/// The public key of a deployment, as `--key` takes it.
pub fn public_key(secret: u8) -> String {
    hex::encode(key(secret).verifying_key().to_bytes())
}

fn key(secret: u8) -> SigningKey {
    SigningKey::from_bytes(&[secret; 32])
}

/// What a deployment signs of a block row.
pub fn signed_part(block: &Value) -> Preimage {
    let int = |name: &str| block[name].as_i64().expect("an integer");
    Preimage::new("pylae:block_signature:v1")
        .int(int("block_number"))
        .int(int("first_chain_version"))
        .int(int("last_chain_version"))
        .int(int("actions_count"))
        .str(block["merkle_root"].as_str().expect("a root"))
        .opt(block["prev_block_merkle"].as_str())
        .str(block["last_chain_hash"].as_str().expect("a hash"))
}

pub fn sign(secret: u8, part: &Preimage) -> String {
    hex::encode(key(secret).sign(&part.0).to_bytes())
}

// ── A bundle, leaf by leaf ─────────────────────────────────────────────────

/// A call, before it is stamped.
#[derive(Clone)]
pub struct Call {
    pub method: &'static str,
    pub tool: Option<&'static str>,
    pub params: Option<Value>,
    /// What the policies left to send, when it is not what arrived.
    pub left_to_send: Option<Value>,
    pub decision: &'static str,
    pub source: &'static str,
    pub trace: Option<Value>,
    pub approval: Option<&'static str>,
    pub internal_session: Option<&'static str>,
    /// The session the client named: null over stdio.
    pub session: Option<&'static str>,
    pub mcp_version: Option<&'static str>,
    /// The row holds a marker in the place of the parameters.
    pub truncated: bool,
    pub snapshot: bool,
}

/// An allowed call over HTTP, with parameters and a trace of its decision.
pub fn call() -> Call {
    Call {
        method: "tools/call",
        tool: Some("write_file"),
        params: Some(json!({ "path": "/tmp/a", "n": 1 })),
        left_to_send: None,
        decision: "allow",
        source: "policy",
        trace: Some(json!({ "final_decision": "allow", "policy_name": "writes" })),
        approval: None,
        internal_session: Some(SESSION),
        session: Some(SESSION),
        mcp_version: Some(MCP_VERSION),
        truncated: false,
        snapshot: false,
    }
}

impl Call {
    pub fn over_stdio(mut self) -> Self {
        self.session = None;
        self
    }

    pub fn blocked(mut self) -> Self {
        self.decision = "block";
        self.trace = Some(json!({ "final_decision": "block", "policy_name": "no writes" }));
        self
    }

    pub fn approved(mut self) -> Self {
        self.source = "escalation_approved";
        self.approval = Some(APPROVAL);
        self
    }
}

#[derive(Clone)]
pub struct Chain {
    /// The construction of the leaves: 4 or 5.
    built: i64,
    pub identity: Value,
    genesis: String,
    /// The stamp of each slot, from slot 1, carried or lost.
    stamps: Vec<String>,
    pub actions: Vec<Value>,
    pub events: Vec<Value>,
    pub erasures: Vec<Value>,
    pub snapshots: Vec<Value>,
    pub blocks: Vec<Value>,
    /// Whether a content is committed under the salt of its row, as format 5
    /// says, or by its bare hash.
    pub salted: bool,
    /// The secret of the key that signs each block sealed from now on.
    pub signer: Option<u8>,
}

impl Chain {
    /// A chain built and declared as evidence format `built`.
    pub fn new(built: i64) -> Self {
        assert!(built == 4 || built == 5);
        let mut identity = json!({
            "stored_seed_fingerprint": FINGERPRINT,
            "instance_id": null,
            "last_sealed_version": 0,
            "exported_at": TIMESTAMP,
            "tool_version": "synthetic",
        });
        if built == 5 {
            identity["evidence_format"] = 5.into();
        }
        Self {
            built,
            identity,
            genesis: genesis(FINGERPRINT),
            stamps: Vec::new(),
            actions: Vec::new(),
            events: Vec::new(),
            erasures: Vec::new(),
            snapshots: Vec::new(),
            blocks: Vec::new(),
            salted: built == 5,
            signer: None,
        }
    }

    /// The same chain, declaring another format, or none.
    pub fn declaring(&self, format: Option<Value>) -> Self {
        let mut other = self.clone();
        let identity = other.identity.as_object_mut().expect("an object");
        match format {
            Some(format) => identity.insert("evidence_format".to_string(), format),
            None => identity.remove("evidence_format"),
        };
        other
    }

    /// Read from the genesis of `began`, in a bundle that declares `declared`.
    pub fn began(mut self, began: &str, declared: &str, instance_id: &str) -> Self {
        self.genesis = genesis(began);
        self.identity["stored_seed_fingerprint"] = declared.into();
        self.identity["instance_id"] = instance_id.into();
        self
    }

    pub fn next(&self) -> i64 {
        self.stamps.len() as i64 + 1
    }

    pub fn id(slot: i64) -> String {
        format!("01a30000-0000-7000-8000-{slot:012}")
    }

    /// The salt of the action stamped at `slot`.
    pub fn salt(slot: i64) -> [u8; 32] {
        Sha256::digest(format!("the salt of the action at slot {slot}")).into()
    }

    /// What the row and the leaf keep of a content of the action at `slot`.
    fn kept(&self, slot: i64, content: &Value) -> String {
        if self.salted {
            content_commitment(&Self::salt(slot), content)
        } else {
            canonical_value_hash(content)
        }
    }

    fn separator(&self, five: &str, four: &str) -> Preimage {
        Preimage::new(if self.built == 5 { five } else { four })
    }

    /// Opens the preimage of the next leaf, of this kind.
    fn leaf(&self, separator: Preimage, kind: u8) -> Preimage {
        let prev = self.stamps.last().unwrap_or(&self.genesis);
        separator
            .byte(kind)
            .int(self.next())
            .int(self.next() - 1)
            .str(prev)
    }

    fn stamp(&mut self, leaf: &Preimage) -> String {
        self.stamps.push(leaf.hash());
        leaf.hash()
    }

    pub fn action(&mut self, call: &Call) -> i64 {
        let slot = self.next();
        let id = Self::id(slot);
        let params = call.params.as_ref();
        let params_hash = params.map(|p| self.kept(slot, p));
        let left_to_send = call.left_to_send.as_ref().map(|p| self.kept(slot, p));
        let forwarded = (call.decision == "allow")
            .then(|| left_to_send.or(params_hash.clone()).unwrap_or_default());
        let trace_hash = call.trace.as_ref().map(|t| self.kept(slot, t));
        let size = params.map_or(0, |p| p.to_string().len() as i64);
        let snapshot_hash = if call.snapshot {
            self.snapshot(slot)
        } else {
            String::new()
        };

        let mut leaf = self
            .leaf(
                self.separator("pylae:chain_hash:v5", "pylae:chain_hash:v4"),
                0,
            )
            .str("agent")
            .str(call.method)
            .opt(call.tool)
            .str(params_hash.as_deref().unwrap_or(""))
            .str(call.decision)
            .opt(Some(call.source))
            .opt(None)
            .str("server")
            .str(TIMESTAMP_IN_A_LEAF)
            .str(&snapshot_hash)
            .flag(call.truncated)
            .int(size);
        if self.built == 5 {
            leaf = leaf
                .str(&id)
                .opt(call.internal_session)
                .opt(call.mcp_version)
                .opt(forwarded.as_deref())
                .opt(call.approval)
                .opt(trace_hash.as_deref());
        }
        let stamp = self.stamp(&leaf);

        let stored_params = if call.truncated {
            Some(json!({ "truncated": true, "size": size }))
        } else {
            call.params.clone()
        };
        let mut row = json!({
            "id": id,
            "agent_id": "agent",
            "server_id": "server",
            "session_id": call.session,
            "internal_session_id": call.internal_session,
            "method": call.method,
            "tool_name": call.tool,
            "resource_uri": null,
            "prompt_name": null,
            "model_id": "a-model",
            "request_params": stored_params,
            "response_summary": null,
            "response_hash": null,
            "decision": call.decision,
            "policy_id": null,
            "metadata": null,
            "decision_source": call.source,
            "chain_hash": stamp,
            "chain_version": slot,
            "evaluation_trace": call.trace,
            "pii_detected": null,
            "security_flags": null,
            "redacted_at": null,
            "redacted_actor": null,
            "redacted_reason": null,
            "redacted_marker_hash": null,
            "timestamp": TIMESTAMP,
            "request_params_truncated": call.truncated,
            "request_params_original_size": size,
            "request_params_raw_hash": params_hash,
            "response_chain_hash": null,
            "response_chain_version": null,
            "response_raw_hash": null,
            "response_truncated": null,
            "response_original_size": null,
            "response_chain_timestamp": null,
            "snapshot_hash": snapshot_hash,
        });
        if self.built == 5 {
            row["mcp_protocol_version"] = json!(call.mcp_version);
            row["forwarded_params_hash"] = json!(forwarded);
            row["approved_escalation_id"] = json!(call.approval);
            row["evaluation_trace_hash"] = json!(trace_hash);
            row["commitment_salt"] = hex::encode(Self::salt(slot)).into();
        }
        self.actions.push(row);
        slot
    }

    fn snapshot(&mut self, slot: i64) -> String {
        let posture = json!({ "level": "NORMAL" });
        let ceiling = json!({ "enabled": false });
        let damage = json!({ "amount_microcents": 0 });
        let hash = Preimage::new("pylae:snapshot_hash:v1")
            .value(&posture)
            .value(&ceiling)
            .opt(None)
            .raw(&0u32.to_le_bytes())
            .opt(None)
            .value(&damage)
            .hash();
        self.snapshots.push(json!({
            "action_id": Self::id(slot),
            "chain_version": slot,
            "security_posture": posture,
            "cost_ceiling": ceiling,
            "agent_profile_id": null,
            "active_policy_ids": [],
            "active_contract_id": null,
            "damage_estimate": damage,
            "snapshot_hash": hash,
            "created_at": TIMESTAMP,
        }));
        hash
    }

    /// The response of the action stamped at `action`, in the next slot.
    pub fn response(&mut self, action: i64) -> i64 {
        let slot = self.next();
        let content = json!({ "data": "ok" });
        let raw = self.kept(action, &content);
        let size = content.to_string().len() as i64;
        let leaf = self
            .leaf(
                self.separator(
                    "pylae:response_chain_hash:v2",
                    "pylae:response_chain_hash:v1",
                ),
                4,
            )
            .str(&Self::id(action))
            .str(&raw)
            .flag(false)
            .int(size)
            .str(TIMESTAMP_IN_A_LEAF);
        let stamp = self.stamp(&leaf);
        let row = self.row(action);
        row["response_summary"] = content;
        row["response_chain_hash"] = stamp.into();
        row["response_chain_version"] = slot.into();
        row["response_raw_hash"] = raw.into();
        row["response_truncated"] = false.into();
        row["response_original_size"] = size.into();
        row["response_chain_timestamp"] = TIMESTAMP_IN_A_LEAF.into();
        slot
    }

    pub fn event(&mut self, event_type: &str, details: Value) -> i64 {
        let slot = self.next();
        let leaf = self
            .leaf(Preimage::new("pylae:event_chain_hash:v1"), 3)
            .str(&format!("uid-{slot}"))
            .str(event_type)
            .str(TIMESTAMP_IN_A_LEAF)
            .str(&canonical_value_hash(&details));
        let stamp = self.stamp(&leaf);
        self.events.push(json!({
            "id": format!("row-{slot}"),
            "event_type": event_type,
            "timestamp": TIMESTAMP,
            "details": details,
            "signature": null,
            "event_uid": format!("uid-{slot}"),
            "chain_hash": stamp,
            "chain_version": slot,
        }));
        slot
    }

    pub fn filler(&mut self) -> i64 {
        self.event("test.event", json!({}))
    }

    /// Erases the action at `action`: its content and, in format 5, the salt of
    /// what is left of it.
    pub fn erase(&mut self, action: i64) -> i64 {
        let slot = self.next();
        let (actor, reason) = ("system:retention", "retention");
        let row = self.row(action);
        let original = row["request_params_raw_hash"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let tombstone = self
            .separator("pylae:tombstone:v2", "pylae:tombstone:v1")
            .str(&Self::id(action))
            .str(TIMESTAMP_IN_A_LEAF)
            .str(actor)
            .str(reason)
            .str(&original)
            .hash();
        let leaf = self
            .leaf(
                self.separator("pylae:chain_hash:v5", "pylae:chain_hash:v4"),
                2,
            )
            .str(&Self::id(action))
            .str(actor)
            .str(reason)
            .str(TIMESTAMP_IN_A_LEAF)
            .str(&tombstone);
        let stamp = self.stamp(&leaf);
        let built = self.built;
        let row = self.row(action);
        for cleared in [
            "request_params",
            "response_summary",
            "evaluation_trace",
            "pii_detected",
            "metadata",
            "resource_uri",
            "prompt_name",
            "security_flags",
            "response_hash",
        ] {
            row[cleared] = Value::Null;
        }
        if built == 5 {
            row["commitment_salt"] = Value::Null;
        }
        row["redacted_marker_hash"] = tombstone.clone().into();
        row["redacted_at"] = TIMESTAMP.into();
        row["redacted_actor"] = actor.into();
        row["redacted_reason"] = reason.into();
        self.erasures.push(json!({
            "id": Self::id(slot),
            "target_action_id": Self::id(action),
            "actor": actor,
            "reason": reason,
            "timestamp": TIMESTAMP,
            "chain_hash": stamp,
            "chain_version": slot,
            "tombstone_hash": tombstone,
            "original_params_hash": original,
        }));
        slot
    }

    /// Seals every slot no block holds in the next block, signed when the
    /// deployment has a key.
    pub fn seal(&mut self) -> &mut Self {
        let first = self
            .blocks
            .last()
            .map_or(1, |b| b["last_chain_version"].as_i64().expect("a slot") + 1);
        let last = self.next() - 1;
        let leaves = &self.stamps[first as usize - 1..];
        let mut block = json!({
            "block_number": self.blocks.len() + 1,
            "merkle_root": block_root(leaves),
            "prev_block_merkle": self.blocks.last().map(|b| b["merkle_root"].clone()),
            "actions_count": leaves.len(),
            "first_chain_version": first,
            "last_chain_version": last,
            "last_chain_hash": leaves.last(),
        });
        if self.built == 5 {
            block["signature"] = json!(self.signer.map(|s| sign(s, &signed_part(&block))));
        }
        self.blocks.push(block);
        self.identity["last_sealed_version"] = last.into();
        self
    }

    /// The response of an action the chain did not stamp: the row holds one
    /// leaf, its response.
    pub fn response_alone(&mut self) -> i64 {
        let mut unstamped = self.clone();
        let slot = unstamped.action(&call());
        let mut row = unstamped.actions.pop().expect("a row");
        row["chain_version"] = Value::Null;
        row["chain_hash"] = Value::Null;
        self.actions.push(row);
        assert_eq!(self.response(slot), slot);
        slot
    }

    /// The row of the action stamped at `slot`.
    pub fn row(&mut self, slot: i64) -> &mut Value {
        self.actions
            .iter_mut()
            .find(|a| a["id"] == Self::id(slot))
            .expect("the action's row")
    }

    /// The same bundle with one value of the row of the action at `slot`
    /// changed. Whoever writes it makes the manifest again, and no hash of the
    /// chain.
    pub fn changing(&self, slot: i64, column: &str, value: Value) -> Self {
        let mut other = self.clone();
        let row = other.row(slot);
        assert_ne!(row[column], value, "{column} at slot {slot} changes");
        row[column] = value;
        other
    }

    /// The leaf at `slot` is lost: the bundle does not carry it.
    pub fn lose(&mut self, slot: i64) {
        self.events.retain(|e| e["chain_version"] != slot);
        self.actions.retain(|a| a["chain_version"] != slot);
    }

    /// Writes the bundle, with the manifest of what it holds.
    pub fn write(&self) -> Written {
        let lines = |rows: &[Value]| -> String { rows.iter().map(|r| format!("{r}\n")).collect() };
        write_files(&[
            ("blocks.jsonl", lines(&self.blocks)),
            ("actions.jsonl", lines(&self.actions)),
            ("events.jsonl", lines(&self.events)),
            ("snapshots.jsonl", lines(&self.snapshots)),
            ("erasures.jsonl", lines(&self.erasures)),
            ("config_archive.jsonl", String::new()),
            ("identity.json", self.identity.to_string()),
            ("REPORT.md", "synthetic\n".to_string()),
        ])
    }
}

pub fn write_files(files: &[(&str, String)]) -> Written {
    static WRITTEN: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pylae-verify-format-{}-{}",
        std::process::id(),
        WRITTEN.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the bundle directory");
    let mut entries = Vec::new();
    for (name, content) in files {
        std::fs::write(dir.join(name), content).expect("write a bundle file");
        let mut entry = Map::new();
        entry.insert("name".to_string(), json!(name));
        entry.insert("sha256".to_string(), json!(sha256_hex(content.as_bytes())));
        entry.insert("bytes".to_string(), json!(content.len()));
        entries.push(Value::Object(entry));
    }
    let manifest = json!({
        "created_at": TIMESTAMP,
        "tool_version": "synthetic",
        "files": entries,
    });
    std::fs::write(dir.join("MANIFEST.json"), manifest.to_string()).expect("write MANIFEST");
    Written(dir)
}

pub struct Written(PathBuf);

impl Written {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Written {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One of everything an export holds, in two blocks and one leaf after them.
/// The slots of its actions are the constants below.
pub fn deployment(built: i64) -> Chain {
    deployment_signed_by(built, None)
}

pub const ALLOWED: i64 = 2;
pub const BLOCKED_OVER_STDIO: i64 = 4;
pub const APPROVED: i64 = 5;
pub const TRUNCATED: i64 = 7;
pub const WITHOUT_PARAMS: i64 = 8;
pub const ERASED: i64 = 9;
pub const LAST_SLOT: i64 = 13;
/// The first and the last slot of each block.
pub const BLOCKS: [(i64, i64); 2] = [(1, 8), (9, 12)];

pub fn deployment_signed_by(built: i64, signer: Option<u8>) -> Chain {
    let mut c = Chain::new(built);
    c.signer = signer;
    c.filler();
    let mut with_snapshot = call();
    with_snapshot.snapshot = true;
    assert_eq!(c.action(&with_snapshot), ALLOWED);
    c.response(ALLOWED);
    assert_eq!(c.action(&call().over_stdio().blocked()), BLOCKED_OVER_STDIO);
    assert_eq!(c.action(&call().approved()), APPROVED);
    c.response(APPROVED);
    let mut truncated = call();
    truncated.truncated = true;
    assert_eq!(c.action(&truncated), TRUNCATED);
    let listing = Call {
        method: "tools/list",
        tool: None,
        params: None,
        trace: None,
        mcp_version: None,
        ..call()
    };
    assert_eq!(c.action(&listing), WITHOUT_PARAMS);
    c.seal();
    assert_eq!(c.action(&call().approved()), ERASED);
    c.response(ERASED);
    c.erase(ERASED);
    c.filler();
    c.seal();
    assert_eq!(c.filler(), LAST_SLOT);
    c
}
