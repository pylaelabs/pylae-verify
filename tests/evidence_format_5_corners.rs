//! What evidence format 5 asks for where the leaf alone does not show it: the
//! salt a row carries until its action is erased, the leaf a block signature
//! is tied to, a signature taken away since an earlier export, the format
//! declared beside files of a shape this version does not know, a call whose
//! parameters were changed before they were sent, and signatures that are not
//! the strict ones of format 5.

#[allow(dead_code)]
#[path = "evidence_format_5/build.rs"]
mod build;

use std::ffi::OsStr;
use std::process::Command;

use build::{call, public_key, sign, signed_part, write_files, Chain};
use pylae_verify::signature::PublicKey;
use serde_json::{json, Value};

fn run<S: AsRef<OsStr>>(args: &[S]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .args(args)
        .output()
        .expect("run pylae-verify");
    let said = [out.stdout, out.stderr].concat();
    (
        out.status.code(),
        String::from_utf8_lossy(&said).into_owned(),
    )
}

fn verify(c: &Chain) -> (Option<i32>, String) {
    run(&[c.write().path()])
}

#[track_caller]
fn names_the_missing_salt(c: &Chain, slot: i64) {
    let (code, report) = verify(c);
    assert_eq!(code, Some(1), "{report}");
    let line = format!(
        "action {}: not erased, and carries no commitment_salt",
        Chain::id(slot)
    );
    assert!(report.contains(&line), "{report}");
}

/// **Promise:** a truncated action with no trace, whose leaf is fed by the
/// commitment its row writes and recomputes without the salt, does not pass
/// without it.
///
/// **Kill mutation:** leave the salt to the recomputation of the leaf.
#[test]
fn a_truncated_action_without_its_salt_does_not_pass() {
    let mut truncated = call();
    truncated.truncated = true;
    truncated.trace = None;
    let mut c = Chain::new(5);
    let slot = c.action(&truncated);
    assert_eq!(verify(&c).0, Some(0), "before any change");
    names_the_missing_salt(&c.changing(slot, "commitment_salt", Value::Null), slot);
}

/// **Promise:** the leaf after a slot no leaf holds is not recomputed, and an
/// action there without its salt is a discrepancy all the same, and not a gap.
#[test]
fn an_action_without_its_salt_after_an_empty_slot_is_not_a_gap() {
    let mut c = Chain::new(5);
    c.filler();
    let lost = c.filler();
    let slot = c.action(&call());
    c.lose(lost);
    assert_eq!(verify(&c).0, Some(3), "a gap and nothing else");
    names_the_missing_salt(&c.changing(slot, "commitment_salt", Value::Null), slot);
}

/// Two signed blocks of two events each. `first` is what the first one says.
fn two_signed_blocks(first: &str) -> Chain {
    let mut c = Chain::new(5);
    c.signer = Some(7);
    c.event("test.event", first.into());
    c.filler();
    c.seal();
    c.filler();
    c.filler();
    c.seal();
    c
}

/// **Promise:** a signature that verifies covers the leaf whose hash it was made
/// over, and not whatever leaf holds its slot now: over a chain written again,
/// the blocks the deployment signed cover nothing.
///
/// **Kill mutation:** take the leaf in the last slot of a signed block without
/// holding it to the block's `last_chain_hash`.
#[test]
fn the_signed_blocks_of_another_chain_cover_nothing() {
    let honest = two_signed_blocks("as it was");
    let mut rewritten = two_signed_blocks("as it is now");
    rewritten.blocks.clone_from(&honest.blocks);
    let (code, report) = run(&[
        OsStr::new("--key"),
        public_key(7).as_ref(),
        rewritten.write().path().as_ref(),
    ]);
    assert_eq!(code, Some(1), "{report}");
    for line in [
        "each of the 2 signature(s) the blocks carry verifies",
        "signed with this key: no slot",
        "under no signature: slots 1-4",
    ] {
        assert!(report.contains(line), "{line}:\n{report}");
    }
}

/// **Promise:** held to an earlier export, a signature taken away is a change,
/// also that of the first signed block, which on its own reads as one that
/// never had it.
///
/// **Kill mutation:** leave `signature` out of the columns compared.
#[test]
fn a_signature_taken_away_since_an_earlier_export_is_a_change() {
    let earlier = two_signed_blocks("as it was");
    let mut later = earlier.clone();
    later.blocks[0]["signature"] = Value::Null;
    let key = public_key(7);
    let later = later.write();
    let alone = run(&[OsStr::new("--key"), key.as_ref(), later.path().as_ref()]);
    assert_eq!(alone.0, Some(0), "on its own:\n{}", alone.1);
    let earlier = earlier.write();
    let (code, report) = run(&["--earlier".as_ref(), earlier.path(), later.path()]);
    assert_eq!(code, Some(1), "{report}");
    assert!(report.contains("blocks: signature changed"), "{report}");
}

/// **Promise:** a format this version does not read is said also where
/// `identity.json` or the manifest have a shape this version does not know.
///
/// **Kill mutation:** read the format only once every other member is read.
#[test]
fn an_unknown_format_is_said_beside_files_of_another_shape() {
    let identity = r#"{"evidence_format":7,"instance_id":{"now":"an object"}}"#;
    let written = write_files(&[("identity.json", identity.to_string())]);
    let unknown = "error: this bundle declares evidence format 7,";
    let (code, said) = run(&[written.path()]);
    assert_eq!(code, Some(2), "{said}");
    assert!(said.starts_with(unknown), "{said}");

    let manifest = written.path().join("MANIFEST.json");
    std::fs::write(manifest, r#"{"tree":{}}"#).expect("write the manifest");
    let (code, said) = run(&[written.path()]);
    assert_eq!(code, Some(2), "{said}");
    assert!(said.starts_with(unknown), "{said}");
}

/// **Promise:** the parameters left to send need not be the ones that arrived:
/// a call the policies changed is intact, and what its row says was left to
/// send is sealed.
///
/// **Kill mutation:** hold `forwarded_params_hash` to the commitment to the
/// parameters.
#[test]
fn a_call_changed_before_it_was_sent_is_intact_and_sealed() {
    let mut changed = call();
    changed.left_to_send = Some(json!({ "path": "/srv/a", "n": 1 }));
    let mut c = Chain::new(5);
    let slot = c.action(&changed);
    let row = c.row(slot).clone();
    assert_ne!(row["forwarded_params_hash"], row["request_params_raw_hash"]);
    let (code, report) = verify(&c);
    assert_eq!(code, Some(0), "{report}");
    let as_it_arrived = row["request_params_raw_hash"].clone();
    let (code, report) = verify(&c.changing(slot, "forwarded_params_hash", as_it_arrived));
    assert_eq!(code, Some(1), "{report}");
}

/// **Promise:** a bundle of format 4 has no block signature: one written in a
/// row of it, though it verifies with the key, is not read, and nothing of the
/// bundle counts as checked against the key.
///
/// **Kill mutation:** check the signatures of a bundle of format 4 too.
#[test]
fn a_signature_in_a_bundle_of_format_4_is_not_read() {
    let mut c = Chain::new(4);
    c.filler();
    c.seal();
    let signature = sign(7, &signed_part(&c.blocks[0]));
    c.blocks[0]["signature"] = signature.into();
    let (code, report) = run(&[
        OsStr::new("--key"),
        public_key(7).as_ref(),
        c.write().path().as_ref(),
    ]);
    assert_eq!(code, Some(3), "{report}");
    assert!(report.contains("RESULT: UNSIGNED"), "{report}");
    assert!(!report.contains("signed with this key"), "{report}");
}

/// **Promise:** verification is strict. This signature satisfies the equation
/// of RFC 8032 over its message, and its first half is the identity, a point of
/// small order: it does not verify.
///
/// **Kill mutation:** `verify` in the place of `verify_strict`.
#[test]
fn a_signature_of_small_order_does_not_verify() {
    let key = PublicKey::from_hex(&public_key(7)).expect("a key");
    let identity = format!("01{}", "00".repeat(31));
    let rest = "c76d1f3212ecf8da373e21a5de7bcc9145598fd06a18f0723f121fb05d5b9106";
    assert!(!key.signed(b"a message", &format!("{identity}{rest}")));
}
