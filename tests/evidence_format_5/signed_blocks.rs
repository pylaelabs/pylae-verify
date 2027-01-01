//! What `--key` adds. Whoever got the public key of a deployment by another way
//! learns which leaves its block signatures cover, that none of those changed
//! since it was signed, which blocks carry no signature or one that is not
//! valid, and which slots no signature covers.

use std::collections::BTreeSet;
use std::ffi::OsStr;

use serde_json::{json, Value};

use crate::build::{
    call, deployment, deployment_signed_by, public_key, sign, signed_part, Chain, Preimage,
    ALLOWED, BLOCKED_OVER_STDIO, BLOCKS, LAST_SLOT, OTHER_SESSION,
};
use crate::{run, verify, verify_with_key, Ran};

/// The secrets of the deployment and of another one.
const DEPLOYMENT: u8 = 7;
const ANOTHER: u8 = 9;

const SIGNED: &str = "signed with this key: ";
const UNSIGNED: &str = "under no signature: ";
const NOT_THIS_KEY: &str =
    "no signature verifies with this key: it may be another deployment's key";
const NOTHING_SIGNED: &str = "RESULT: UNSIGNED — no discrepancy found, and no block carries a \
                              signature: nothing was checked against the key.";

fn key() -> String {
    public_key(DEPLOYMENT)
}

/// Four blocks of three events each, then two that no block holds.
fn four_blocks(signed: [bool; 4]) -> Chain {
    let mut c = Chain::new(5);
    for signed in signed {
        c.signer = signed.then_some(DEPLOYMENT);
        for _ in 0..3 {
            c.filler();
        }
        c.seal();
    }
    c.filler();
    c.filler();
    c
}

impl Ran {
    /// Whether a line of the report names block `n` and speaks of signatures.
    fn names_the_signature_of_block(&self, n: i64) -> bool {
        self.stdout.lines().any(|line| {
            let words: Vec<&str> = line
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|w| !w.is_empty())
                .collect();
            line.contains("sign")
                && !line.contains("slots")
                && words.iter().any(|w| w.starts_with("block"))
                && words.contains(&n.to_string().as_str())
        })
    }

    /// The slots said to be signed, and those said to be under no signature.
    #[track_caller]
    fn covers(&self, signed: &[i64], unsigned: &[i64], case: &str) -> &Self {
        let set = |slots: &[i64]| slots.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(
            self.slots(SIGNED),
            Some(set(signed)),
            "{case}, the signed slots:\n{}",
            self.stdout
        );
        assert_eq!(
            self.slots(UNSIGNED).unwrap_or_default(),
            set(unsigned),
            "{case}, the slots under no signature:\n{}",
            self.stdout
        );
        self
    }
}

fn slots(first: i64, last: i64) -> Vec<i64> {
    (first..=last).collect()
}

// ── What a signature that is valid says ────────────────────────────────────

/// **Promise:** with the key of the deployment, a bundle whose blocks are signed
/// is intact, and the report says in two lines which slots are signed and which
/// no signature covers.
///
/// **Kill mutation:** count the leaves after the last signed block as signed.
#[test]
fn the_report_says_which_slots_are_signed_and_which_are_not() {
    let ran = verify_with_key(&four_blocks([true; 4]), &key());
    ran.concludes(0, "OK", "every block signed");
    for line in [
        "signed with this key: slots 1-12",
        "under no signature: slots 13-14",
    ] {
        assert!(ran.stdout.contains(line), "{line}:\n{}", ran.stdout);
    }

    let last = slots(LAST_SLOT, LAST_SLOT);
    verify_with_key(&deployment_signed_by(5, Some(DEPLOYMENT)), &key())
        .concludes(0, "OK", "a leaf of every kind")
        .covers(&slots(1, LAST_SLOT - 1), &last, "a leaf of every kind");
}

/// **Promise:** blocks before the first signed one carry no signature and are
/// named in a note: nothing fails, and the signature that follows covers their
/// leaves, which the chain ties to it.
///
/// **Kill mutations:** fail on them; leave them out of the report; count as
/// signed only the slots of the signed blocks.
#[test]
fn blocks_before_the_first_signed_one_are_a_note_and_their_leaves_are_covered() {
    let ran = verify_with_key(&four_blocks([false, false, true, true]), &key());
    ran.concludes(0, "OK", "signed from block 3").covers(
        &slots(1, 12),
        &[13, 14],
        "signed from block 3",
    );
    for block in [1, 2] {
        assert!(
            ran.names_the_signature_of_block(block),
            "block {block} is named:\n{}",
            ran.stdout
        );
    }
}

/// **Promise:** in the chain of a deployment that began without a host secret
/// and moved to one, what is signed reaches slot 1.
#[test]
fn what_is_signed_reaches_slot_1_in_a_chain_that_began_on_free() {
    // The published pair of the specification, §11.1.
    let id = "00000000-0000-4000-8000-000000000001";
    let free = "6521cb9a40bbeb79c04fabdf3af3d5719e5ef058c4356c4100ab1b0d9da8d138";
    let pro = "c5".repeat(32);
    let mut c = Chain::new(5).began(free, &pro, id);
    c.action(&call());
    c.event(
        "chain.identity_upgraded",
        json!({
            "old_fingerprint": free,
            "new_fingerprint": pro,
            "tier_from": "free",
            "tier_to": "pro",
            "organization": null,
        }),
    );
    c.seal();
    c.signer = Some(DEPLOYMENT);
    c.action(&call());
    c.seal();
    let ran = verify_with_key(&c, &key());
    ran.concludes(0, "OK", "began on Free")
        .covers(&[1, 2, 3], &[], "began on Free");
    assert!(ran.names_the_signature_of_block(1), "{}", ran.stdout);
}

// ── A signature that is not there, or not valid ────────────────────────────

/// **Promise:** a signature that is not valid with the key is a discrepancy, and
/// its block is named: another key's, another block's, one edited, one cut
/// short, and what is no signature.
///
/// **Kill mutations:** note it and pass; skip a signature that is not 64 bytes
/// in hex as if it were absent.
#[test]
fn a_signature_that_is_not_valid_is_a_discrepancy_and_names_its_block() {
    let whole = four_blocks([true; 4]);
    verify_with_key(&whole, &key()).concludes(0, "OK", "before any change");
    let good = |n: usize| whole.blocks[n]["signature"].as_str().expect("a signature");
    // In the first block an absent signature is a note: one that is not valid
    // must not be taken for it.
    for at in [0, 2] {
        let mut edited = good(at).to_string();
        edited.replace_range(0..1, if edited.starts_with('0') { "1" } else { "0" });
        for (case, signature) in [
            (
                "another key's",
                sign(ANOTHER, &signed_part(&whole.blocks[at])),
            ),
            ("another block's", good(1).to_string()),
            ("one edited", edited),
            ("one cut short", good(at)[..126].to_string()),
            ("no signature at all", "signed".to_string()),
            ("an empty one", String::new()),
        ] {
            let block = at as i64 + 1;
            let case = format!("{case}, in block {block}");
            let mut c = whole.clone();
            c.blocks[at]["signature"] = signature.into();
            let ran = verify_with_key(&c, &key());
            ran.concludes(1, "FAILED", &case);
            assert!(
                ran.names_the_signature_of_block(block),
                "{case}: the block is named:\n{}",
                ran.stdout
            );
            assert!(
                !ran.stdout.contains(NOT_THIS_KEY),
                "{case}: others verify with it:\n{}",
                ran.stdout
            );
            // The last block is signed, and its signature covers all before.
            ran.covers(&slots(1, 12), &[13, 14], &case);
        }
    }
}

/// **Promise:** the leaves after the last block whose signature is valid are
/// under none.
///
/// **Kill mutation:** cover up to the last block that carries a signature.
#[test]
fn a_last_signature_that_is_not_valid_covers_nothing() {
    let mut c = four_blocks([true; 4]);
    c.blocks[3]["signature"] = sign(ANOTHER, &signed_part(&c.blocks[3])).into();
    verify_with_key(&c, &key())
        .concludes(1, "FAILED", "the last signature is another key's")
        .covers(
            &slots(1, 9),
            &slots(10, 14),
            "the last signature is another key's",
        );
}

/// **Promise:** when no signature is valid with the key, that is said, and that
/// the key may be another deployment's.
#[test]
fn a_key_that_verifies_no_signature_may_be_another_deployments() {
    let ran = verify_with_key(&four_blocks([true; 4]), &public_key(ANOTHER));
    ran.concludes(1, "FAILED", "another deployment's key");
    assert!(ran.stdout.contains(NOT_THIS_KEY), "{}", ran.stdout);
    assert_eq!(ran.slots(SIGNED), None, "{}", ran.stdout);
    for block in 1..=4 {
        assert!(ran.names_the_signature_of_block(block), "{}", ran.stdout);
    }
}

/// **Promise:** a block with no signature after a signed one is a discrepancy,
/// and is named: whoever takes a signature away does not get it to pass.
///
/// **Kill mutation:** treat every block with no signature alike.
#[test]
fn a_block_with_no_signature_after_a_signed_one_is_a_discrepancy() {
    for (case, signed, block, reach) in [
        ("in between", [true, false, true, true], 2, 12),
        ("the last one", [true, true, true, false], 4, 9),
    ] {
        let ran = verify_with_key(&four_blocks(signed), &key());
        ran.concludes(1, "FAILED", case)
            .covers(&slots(1, reach), &slots(reach + 1, 14), case);
        assert!(
            ran.names_the_signature_of_block(block),
            "{case}:\n{}",
            ran.stdout
        );
    }
}

/// **Promise:** a signature is over the block's number, range, count, root, the
/// root of the block before and the hash of its last leaf. A signature over
/// anything else, one of them left as it was not, is not valid.
///
/// **Kill mutations:** leave any of the seven out of what is verified, or
/// reorder them.
#[test]
fn a_signature_is_over_the_seven_values_of_its_block() {
    let whole = four_blocks([true; 4]);
    verify_with_key(&whole, &key()).concludes(0, "OK", "over the seven values");
    for (field, other) in [
        ("block_number", json!(3)),
        ("first_chain_version", json!(5)),
        ("last_chain_version", json!(7)),
        ("actions_count", json!(4)),
        ("merkle_root", json!("ab".repeat(32))),
        ("prev_block_merkle", Value::Null),
        ("last_chain_hash", json!("ab".repeat(32))),
    ] {
        let mut signed = whole.blocks[1].clone();
        assert_ne!(signed[field], other);
        signed[field] = other;
        let mut c = whole.clone();
        c.blocks[1]["signature"] = sign(DEPLOYMENT, &signed_part(&signed)).into();
        let ran = verify_with_key(&c, &key());
        ran.concludes(1, "FAILED", &format!("signed over another {field}"));
        assert!(
            ran.names_the_signature_of_block(2),
            "{field}:\n{}",
            ran.stdout
        );
    }
    let mut c = whole.clone();
    let root = c.blocks[1]["merkle_root"]
        .as_str()
        .expect("a root")
        .to_string();
    c.blocks[1]["signature"] = sign(DEPLOYMENT, &Preimage::new("").str(&root)).into();
    verify_with_key(&c, &key()).concludes(1, "FAILED", "signed over the root alone");
}

/// **Promise:** whoever rewrites the whole chain without the secret does not get
/// it to pass with the key: with the old signatures, signed again by another
/// key, or with none.
///
/// **Outside the promise, and held as such:** without the key it passes, as it
/// always has.
#[test]
fn a_chain_rewritten_whole_passes_without_the_key_and_not_with_it() {
    let build = |signer, session| {
        let mut c = Chain::new(5);
        c.signer = signer;
        for _ in 0..2 {
            let mut call = call().over_stdio();
            call.internal_session = Some(session);
            c.action(&call);
            c.filler();
            c.seal();
        }
        c
    };
    let honest = build(Some(DEPLOYMENT), crate::build::SESSION);
    verify_with_key(&honest, &key()).concludes(0, "OK", "as the deployment signed it");

    let unsigned = build(None, OTHER_SESSION);
    let mut with_the_old = unsigned.clone();
    for (block, old) in with_the_old.blocks.iter_mut().zip(&honest.blocks) {
        block["signature"] = old["signature"].clone();
    }
    let resigned = build(Some(ANOTHER), OTHER_SESSION);
    for (case, c, code, result) in [
        ("with the old signatures", &with_the_old, 1, "FAILED"),
        ("signed by another key", &resigned, 1, "FAILED"),
        ("with none", &unsigned, 3, "UNSIGNED"),
    ] {
        verify(c).concludes(0, "OK", case);
        verify_with_key(c, &key()).concludes(code, result, case);
    }
}

/// **Outside the promise, and held as such:** the leaves after the last signed
/// block can be written again, and blocks missing from the end are not seen. The
/// report says where what is signed ends.
#[test]
fn what_follows_the_last_signed_block_is_not_protected() {
    let mut c = four_blocks([true, true, false, false]);
    c.blocks.truncate(2);
    c.events.truncate(6);
    c.identity["last_sealed_version"] = 6.into();
    verify_with_key(&c, &key())
        .concludes(0, "OK", "two blocks missing at the end")
        .covers(&slots(1, 6), &[], "two blocks missing at the end");
}

// ── Slots no leaf holds ────────────────────────────────────────────────────

/// **Promise:** where a slot holds no leaf, the signatures after it do not cover
/// the leaf that follows it nor any before; those before are covered only by a
/// signed block that ends before the slot.
///
/// **Kill mutation:** cover every slot up to the last signed block whatever is
/// missing.
#[test]
fn a_signature_does_not_reach_across_a_slot_no_leaf_holds() {
    let whole = four_blocks([true; 4]);
    for (lost, signed, unsigned) in [
        // Of block 2, slots 4 to 6: slot 4 is before the gap and after block 1.
        (5, vec![1, 2, 3, 7, 8, 9, 10, 11, 12], vec![4, 6, 13, 14]),
        // Of block 1: nothing signed ends before it.
        (2, slots(4, 12), vec![1, 3, 13, 14]),
    ] {
        let mut c = whole.clone();
        c.lose(lost);
        let case = format!("slot {lost} lost");
        let ran = verify_with_key(&c, &key());
        ran.concludes(3, "GAPS", &case);
        let mut said = ran.slots(SIGNED).expect("the signed slots");
        said.remove(&lost);
        assert_eq!(
            said,
            signed.into_iter().collect(),
            "{case}:\n{}",
            ran.stdout
        );
        let mut said = ran.slots(UNSIGNED).expect("the slots under none");
        said.remove(&lost);
        assert_eq!(
            said,
            unsigned.into_iter().collect(),
            "{case}:\n{}",
            ran.stdout
        );
    }
}

// ── Nothing signed ─────────────────────────────────────────────────────────

/// **Promise:** when no block carries a signature, or there is no block, nothing
/// was checked against the key, and that is the result: exit 3, in either
/// format.
///
/// **Kill mutation:** conclude OK.
#[test]
fn a_bundle_with_no_signature_is_not_ok_with_a_key() {
    let mut without_blocks = Chain::new(5);
    without_blocks.filler();
    for (case, c) in [
        ("no block signed", deployment(5)),
        ("no block", without_blocks),
        ("format 4", deployment(4)),
    ] {
        verify(&c).concludes(0, "OK", case);
        let ran = verify_with_key(&c, &key());
        ran.concludes(3, "UNSIGNED", case);
        assert_eq!(ran.result(), NOTHING_SIGNED, "{case}");
        assert_eq!(ran.slots(SIGNED), None, "{case}:\n{}", ran.stdout);
    }
}

/// **Promise:** a discrepancy goes before that result, and that result before
/// the gaps.
///
/// **Kill mutation:** swap any two of the three.
#[test]
fn a_discrepancy_goes_before_unsigned_and_unsigned_before_gaps() {
    let whole = deployment(5);
    let mut short = whole.clone();
    short.lose(BLOCKED_OVER_STDIO);
    verify(&short).concludes(3, "GAPS", "a gap, without a key");
    verify_with_key(&short, &key()).concludes(3, "UNSIGNED", "a gap and no signature");
    let altered = short.changing(ALLOWED, "tool_name", "read_file".into());
    verify_with_key(&altered, &key()).concludes(1, "FAILED", "altered, and no signature");
}

/// **Promise:** without `--key` no signature is judged: a bundle that carries
/// one that is not valid gets the result of its structure.
#[test]
fn without_a_key_no_signature_is_judged() {
    let mut c = four_blocks([true, false, true, true]);
    c.blocks[2]["signature"] = sign(ANOTHER, &signed_part(&c.blocks[2])).into();
    let ran = verify(&c);
    ran.concludes(0, "OK", "no key");
    assert_eq!(ran.slots(SIGNED), None, "{}", ran.stdout);
}

// ── The command line ───────────────────────────────────────────────────────

/// **Promise:** with `--earlier`, the key is held to the bundle verified and not
/// to the earlier one, and a row missing or changed is a failure before
/// anything the key says.
///
/// **Kill mutations:** hold the key to the earlier bundle; let `UNSIGNED` hide a
/// row that is missing.
#[test]
fn with_an_earlier_bundle_the_key_is_held_to_the_one_verified() {
    let signed = four_blocks([true; 4]);
    let earlier_of = |c: &Chain| {
        let mut earlier = c.clone();
        earlier.events.truncate(6);
        earlier.blocks.truncate(2);
        earlier.identity["last_sealed_version"] = 6.into();
        earlier
    };
    // Exported before anything was sealed: on its own, nothing of it is signed.
    let mut before_any_block = earlier_of(&signed);
    before_any_block.events.truncate(2);
    before_any_block.blocks.clear();
    before_any_block.identity["last_sealed_version"] = 0.into();
    let mut unsigned = signed.clone();
    for block in &mut unsigned.blocks {
        block["signature"] = Value::Null;
    }
    let compare = |earlier: &Chain, later: &Chain| {
        let (earlier, later) = (earlier.write(), later.write());
        run(&[
            OsStr::new("--key"),
            key().as_ref(),
            "--earlier".as_ref(),
            earlier.path().as_ref(),
            later.path().as_ref(),
        ])
    };
    compare(&earlier_of(&signed), &signed)
        .concludes(0, "OK", "both signed")
        .covers(&slots(1, 12), &[13, 14], "both signed");
    compare(&earlier_of(&unsigned), &unsigned).concludes(3, "UNSIGNED", "neither signed");

    // More rows than the later bundle holds: some are missing from it.
    let mut longer = signed.clone();
    longer.filler();
    compare(&longer, &signed).concludes(1, "FAILED", "a row missing, signed");
    let mut longer = unsigned.clone();
    longer.filler();
    compare(&longer, &unsigned).concludes(1, "FAILED", "a row missing, and no signature");

    compare(&before_any_block, &signed)
        .concludes(0, "OK", "the earlier one has no block")
        .covers(&slots(1, 12), &[13, 14], "the earlier one has no block");
}

/// **Promise:** `--key` takes 64 hexadecimal digits, once, before or after the
/// folder. Anything else is a usage error, exit 2, and nothing is verified.
///
/// **Kill mutations:** go on without a key that does not read; let the second of
/// two keys win.
#[test]
fn the_key_is_64_hexadecimal_digits_and_goes_once() {
    let written = four_blocks([true; 4]).write();
    let dir = written.path().to_str().expect("a path in Unicode");
    let key = key();
    for args in [
        vec!["--key", &key, dir],
        vec![dir, "--key", &key],
        vec!["--key", &key, "--", dir],
    ] {
        run(&args).concludes(0, "OK", &format!("{args:?}"));
    }
    let long = format!("{key}00");
    let not_hex = "zz".repeat(32);
    for args in [
        vec![dir, "--key"],
        vec!["--key", dir],
        vec!["--key", &key],
        vec!["--key", &key[..62], dir],
        vec!["--key", &long, dir],
        vec!["--key", &not_hex, dir],
        vec!["--key", "", dir],
        vec!["--key", &key, "--key", &key, dir],
    ] {
        let ran = run(&args);
        assert_eq!(ran.code, Some(2), "{args:?}:\n{}", ran.all());
        assert!(
            ran.stdout.is_empty() && ran.stderr.contains("Usage"),
            "{args:?}:\n{}",
            ran.all()
        );
    }
    let help = run(&["--help"]);
    assert!(help.stdout.contains("--key"), "{}", help.stdout);
}

/// The deployment these tests build has the blocks they speak of.
#[test]
fn the_deployment_has_two_blocks_and_a_leaf_after_them() {
    let c = deployment_signed_by(5, Some(DEPLOYMENT));
    let ranges: Vec<(i64, i64)> = c
        .blocks
        .iter()
        .map(|b| {
            let slot = |name: &str| b[name].as_i64().expect("a slot");
            (slot("first_chain_version"), slot("last_chain_version"))
        })
        .collect();
    assert_eq!(ranges, BLOCKS);
    assert_eq!(c.next() - 1, LAST_SLOT);
}
