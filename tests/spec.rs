//! The vendored specification and this implementation agree.
//!
//! `docs/EVIDENCE-FORMAT.md` is the contract this verifier claims to implement.
//! These tests read it from disk rather than restating it, so editing the
//! document without the code (or the code without the document) fails here.

use ed25519_dalek::{Signer, SigningKey};
use pylae_verify::canonical::{canonical_json, sha256_hex, write_value};
use pylae_verify::chain::{
    block_root, block_signed_part, content_commitment, genesis_hash, tombstone_hash_of, ActionLeaf,
    ActionLeafV5, ErasureLeaf, Format, ResponseLeaf,
};
use pylae_verify::signature::PublicKey;
use pylae_verify::SPEC_VERSION;
use serde_json::Value;

fn spec() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/EVIDENCE-FORMAT.md");
    std::fs::read_to_string(path)
        .expect("docs/EVIDENCE-FORMAT.md is vendored in the repo")
        // A Windows checkout may carry CRLF; the vector blocks are parsed by line.
        .replace("\r\n", "\n")
}

/// The fenced block that follows `heading`, one `(label, value)` per line.
fn vector(spec: &str, heading: &str) -> Vec<(String, String)> {
    let after = &spec[spec.find(heading).expect("section heading present")..];
    let open = after.find("```\n").expect("vector block opens") + 4;
    let body = &after[open..];
    let body = &body[..body.find("```").expect("vector block closes")];
    body.lines()
        .filter_map(|l| {
            let l = l.trim();
            let (k, v) = l.split_once(char::is_whitespace)?;
            Some((k.to_string(), v.trim().to_string()))
        })
        .collect()
}

#[test]
fn the_header_names_the_version_this_build_implements() {
    let spec = spec();
    let first = spec
        .lines()
        .find(|l| l.starts_with("*Version "))
        .expect("version line");
    assert!(
        first.starts_with(&format!("*Version {SPEC_VERSION} ")),
        "SPEC_VERSION is {SPEC_VERSION} but the vendored spec says: {first}"
    );
}

/// §2.3 as printed in the document, not as copied into a unit test. Lines
/// are, in order: input, write_value, its hash, canonical_json, its hash.
#[test]
fn the_vendored_section_2_3_vector_is_what_this_code_produces() {
    let spec = spec();
    let lines = vector(&spec, "### 2.3 Conformance vector");
    let get = |i: usize, label: &str| {
        let (k, v) = &lines[i];
        assert_eq!(k, label, "§2.3 line {i} changed shape");
        v.clone()
    };

    let input: Value = serde_json::from_str(&get(0, "input")).expect("§2.3 input parses");
    let mut buf = Vec::new();
    write_value(&mut buf, &input);
    assert_eq!(hex::encode(&buf), get(1, "write_value"));
    assert_eq!(sha256_hex(&buf), get(2, "hex(H(...))"));

    let cj = canonical_json(&input).expect("§2.3 input needs no exponent");
    assert_eq!(cj, get(3, "canonical_json"));
    assert_eq!(sha256_hex(cj.as_bytes()), get(4, "hex(H(...))"));
}

/// §11.2 as printed in the document: every value of evidence format 5 it
/// publishes is the one this code gives for the inputs beside it.
#[test]
fn the_vendored_section_11_2_vector_is_what_this_code_produces() {
    let spec = spec();
    let lines = vector(&spec, "### 11.2 Conformance vector");
    let get = |label: &str| -> &str {
        let found = lines.iter().find(|(k, _)| k == label);
        &found.unwrap_or_else(|| panic!("§11.2 gives {label}")).1
    };
    // A value absent from a preimage, and one that is the empty string.
    let opt = |label: &str| Some(get(label)).filter(|v| *v != "(none)");
    let text = |label: &str| get(label).trim_matches('"');
    let int = |label: &str| get(label).parse::<i64>().expect("an integer");
    let flag = |label: &str| get(label).parse::<bool>().expect("a boolean");
    let json = |label: &str| serde_json::from_str::<Value>(get(label)).expect("JSON");

    let genesis = genesis_hash(get("fingerprint")).expect("a fingerprint");
    assert_eq!(genesis, get("genesis_hash"));
    let mut salt = [0u8; 32];
    hex::decode_to_slice(get("commitment_salt"), &mut salt).expect("a salt");
    for (content, commitment) in [
        ("request_params", "params_commitment"),
        ("evaluation_trace", "trace_commitment"),
        ("response", "response_commitment"),
    ] {
        assert_eq!(
            content_commitment(&salt, &json(content)),
            get(commitment),
            "{commitment}"
        );
    }

    let action = ActionLeafV5 {
        shared: ActionLeaf {
            prev_hash: &genesis,
            chain_version: int("action.chain_version"),
            agent_id: get("action.agent_id"),
            method: get("action.method"),
            tool_name: opt("action.tool_name"),
            params_hash: get("params_commitment"),
            decision: get("action.decision"),
            decision_source: opt("action.decision_source"),
            policy_id: opt("action.policy_id"),
            server_id: get("action.server_id"),
            timestamp: get("action.timestamp"),
            snapshot_hash: text("action.snapshot_hash"),
            request_params_truncated: flag("action.request_params_truncated"),
            request_params_original_size: int("action.request_params_original_size"),
        },
        id: get("action.id"),
        internal_session_id: opt("action.internal_session_id"),
        mcp_protocol_version: opt("action.mcp_protocol_version"),
        forwarded_params_hash: Some(get("params_commitment")),
        approved_escalation_id: opt("action.approved_escalation_id"),
        evaluation_trace_hash: Some(get("trace_commitment")),
    }
    .hash();
    assert_eq!(action, get("action_leaf"));

    let response = ResponseLeaf {
        prev_hash: &action,
        chain_version: int("response.chain_version"),
        action_id: get("action.id"),
        response_raw_hash: get("response_commitment"),
        response_truncated: flag("response.response_truncated"),
        response_original_size: int("response.response_original_size"),
        timestamp: get("response.timestamp"),
    }
    .hash_of(Format::Five);
    assert_eq!(response, get("response_leaf"));

    let tombstone = tombstone_hash_of(
        Format::Five,
        get("action.id"),
        get("erasure.timestamp"),
        get("erasure.actor"),
        get("erasure.reason"),
        get("params_commitment"),
    );
    assert_eq!(tombstone, get("tombstone_hash"));
    let erasure = ErasureLeaf {
        prev_hash: &response,
        chain_version: int("erasure.chain_version"),
        target_action_id: get("action.id"),
        actor: get("erasure.actor"),
        reason: get("erasure.reason"),
        timestamp: get("erasure.timestamp"),
        tombstone_hash: &tombstone,
    }
    .hash_of(Format::Five);
    assert_eq!(erasure, get("erasure_leaf"));

    let count = int("block.actions_count");
    let root = block_root(&[&action, &response, &erasure], count as u64).expect("a root");
    assert_eq!(root, get("block.merkle_root"));
    let signed = block_signed_part(
        int("block.block_number"),
        int("block.first_chain_version"),
        int("block.last_chain_version"),
        count,
        &root,
        opt("block.prev_block_merkle"),
        &erasure,
    );
    assert_eq!(hex::encode(&signed), get("signed_bytes"));
    let key = PublicKey::from_hex(get("public_key")).expect("a public key");
    assert!(
        key.signed(&signed, get("signature")),
        "the signature verifies"
    );
    assert!(
        !key.signed(&signed[1..], get("signature")),
        "and over those bytes alone"
    );
    // The key pair and the signature are the ones the seed gives (RFC 8032).
    let mut seed = [0u8; 32];
    hex::decode_to_slice(get("signing_seed"), &mut seed).expect("a seed");
    let pair = SigningKey::from_bytes(&seed);
    assert_eq!(
        hex::encode(pair.verifying_key().to_bytes()),
        get("public_key")
    );
    assert_eq!(hex::encode(pair.sign(&signed).to_bytes()), get("signature"));
}
