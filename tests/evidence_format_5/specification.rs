//! The document in the repository describes what these bundles are built with.

use serde_json::json;

use crate::build::{
    call, content_commitment, public_key, sha256_hex, sign, signed_part, Chain, Preimage,
};

fn document() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/EVIDENCE-FORMAT.md");
    std::fs::read_to_string(path).expect("the specification")
}

/// The text of a section, from its heading to the next of its level.
fn section(document: &str, heading: &str) -> String {
    let from = document
        .find(heading)
        .unwrap_or_else(|| panic!("no {heading}"));
    let body = &document[from + heading.len()..];
    body[..body.find("\n## ").unwrap_or(body.len())].to_string()
}

/// **Promise:** the specification gives the constructions of both formats: an
/// old bundle stays verifiable from the document.
#[test]
fn the_specification_gives_the_separators_of_both_formats() {
    let document = document();
    let missing: Vec<&str> = [
        "evidence_format",
        "pylae:chain_hash:v4",
        "pylae:chain_hash:v5",
        "pylae:response_chain_hash:v1",
        "pylae:response_chain_hash:v2",
        "pylae:tombstone:v1",
        "pylae:tombstone:v2",
        "pylae:content_commitment:v1",
        "pylae:block_signature:v1",
    ]
    .into_iter()
    .filter(|text| !document.contains(text))
    .collect();
    assert!(missing.is_empty(), "the specification lacks {missing:?}");
}

/// **Promise:** the specification names, among what an erasure cannot take away,
/// the fields the leaf of format 5 seals, and the salt among what it does.
#[test]
fn the_section_on_erasures_names_the_new_fields_and_the_salt() {
    let erasures = section(&document(), "\n## 6. ");
    let missing: Vec<&str> = [
        "`id`",
        "`internal_session_id`",
        "`mcp_protocol_version`",
        "`approved_escalation_id`",
        "`commitment_salt`",
    ]
    .into_iter()
    .filter(|field| !erasures.contains(field))
    .collect();
    assert!(missing.is_empty(), "§6 lacks {missing:?}");
}

/// **Guarantee:** the constructions these bundles are built with, over one input
/// each, are the ones another program gives: these values were computed from the
/// same text by one that shares no code with this.
#[test]
fn the_constructions_are_those_a_second_program_gives() {
    let salt = Chain::salt(1);
    assert_eq!(
        hex::encode(salt),
        "d31303f104651b2c818f93b0b644acb2d9a05194bca2d67ae38ea92200290360"
    );
    assert_eq!(
        content_commitment(&salt, &json!({ "path": "/tmp/a", "n": 1 })),
        "86b0d8331e083ad62625d52d9fc35feb3c734e2c831e8d453902015613adef65"
    );
    let mut c = Chain::new(5);
    c.signer = Some(7);
    c.action(&call().approved());
    c.response(1);
    c.erase(1);
    c.seal();
    assert_eq!(
        c.actions[0]["chain_hash"],
        "2da11db870e5c6fae765f014b987529b5160b2a1a19cfd71cf92ecc3b88ee088"
    );
    assert_eq!(
        c.actions[0]["response_chain_hash"],
        "a8601baa4d8b113323e6b9d93a60d24177341f97327838642cda62d41a834f71"
    );
    assert_eq!(
        c.erasures[0]["tombstone_hash"],
        "d16e12bbc74c875d8752baed03c2452cbfda6cf0e771ec0b4dd8cd67addc1e94"
    );
    assert_eq!(
        c.erasures[0]["chain_hash"],
        "f4e3aac862a941a950b5b5194395346ef4ebe5fb98c12893c0a17aff192cfd63"
    );
    assert_eq!(
        c.blocks[0]["merkle_root"],
        "560c3760b088b2441c66d070988bf561ec84dc6b487e18597670252283b2bd68"
    );
    assert_eq!(
        signed_part(&c.blocks[0]).hash(),
        "ee7940969d199e6cc29eed13faef06794a93078da44781062874e36b7ab4a4c2"
    );
    assert_eq!(
        public_key(7),
        "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
    );
    let signature = sign(7, &signed_part(&c.blocks[0]));
    assert_eq!(c.blocks[0]["signature"], signature.as_str());
    assert_eq!(
        sha256_hex(signature.as_bytes()),
        "1f520f6de6531fa6f4d7bad01222ba2a9b5b8200e861fff3f19cadf19a644f94"
    );
    assert_eq!(
        Preimage::new("").hash(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}
