//! One reading per byte (spec §9): a bundle in which a JSON object repeats a
//! member name is refused with exit code 2, naming the file and the line,
//! whichever file or embedded document the object is in, at any depth. So is a
//! bundle with a list for a row of a `.jsonl` file, for the document of a
//! `.json` one or for an entry of the manifest's `files`.
//!
//! Each bundle is a copy of a fixture with one edit and its manifest rebuilt.
//! The same edit without the repeat, or without the list, is run beside it, so
//! that is the only thing that can have refused the bundle. These tests run the
//! built binary.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use pylae_verify::canonical::{
    canonical_json, canonical_params_hash, canonical_value_hash, sha256_hex,
};
use pylae_verify::chain::{normalize_timestamp, ActionLeaf, EventLeaf};
use serde_json::{json, Value};

const CONFORMANCE: &str = "tests/fixtures/conformance-bundle";
const DEMO: &str = "tests/fixtures/demo-bundle";

/// Every JSON file of a bundle, the fixture that has rows in it, and the line
/// the tests edit: never the first of a file with more than one.
const JSON_FILES: [(&str, &str, usize); 8] = [
    ("MANIFEST.json", CONFORMANCE, 1),
    ("identity.json", CONFORMANCE, 1),
    ("actions.jsonl", CONFORMANCE, 2),
    ("blocks.jsonl", DEMO, 2),
    ("config_archive.jsonl", CONFORMANCE, 3),
    ("erasures.jsonl", DEMO, 5),
    ("events.jsonl", CONFORMANCE, 4),
    ("snapshots.jsonl", CONFORMANCE, 2),
];

/// Two members no reader declares, under two names and under one.
const DISTINCT: &str = r#""note":1,"other":2"#;
const REPEATED: &str = r#""note":1,"note":2"#;

// ── The files of the bundle ────────────────────────────────────────────────

/// A name repeated in the outermost object of `file` refuses the bundle.
fn refused_at_the_root_of(file: &str) {
    let (_, sample, line) = JSON_FILES
        .into_iter()
        .find(|(name, _, _)| *name == file)
        .expect("a JSON file of the bundle");
    let with = |members: &str| {
        let b = Edited::of(sample);
        b.edit_line(file, line, |row| appended(row, members));
        b.run()
    };
    with(DISTINCT).exits(0);
    with(REPEATED).refused(file, line);
}

#[test]
fn a_repeated_name_in_the_manifest_refuses_the_bundle() {
    refused_at_the_root_of("MANIFEST.json");
}

#[test]
fn a_repeated_name_in_the_identity_refuses_the_bundle() {
    refused_at_the_root_of("identity.json");
}

#[test]
fn a_repeated_name_in_an_action_row_refuses_the_bundle() {
    refused_at_the_root_of("actions.jsonl");
}

#[test]
fn a_repeated_name_in_a_block_row_refuses_the_bundle() {
    refused_at_the_root_of("blocks.jsonl");
}

#[test]
fn a_repeated_name_in_a_config_row_refuses_the_bundle() {
    refused_at_the_root_of("config_archive.jsonl");
}

#[test]
fn a_repeated_name_in_an_erasure_row_refuses_the_bundle() {
    refused_at_the_root_of("erasures.jsonl");
}

#[test]
fn a_repeated_name_in_an_event_row_refuses_the_bundle() {
    refused_at_the_root_of("events.jsonl");
}

#[test]
fn a_repeated_name_in_a_snapshot_row_refuses_the_bundle() {
    refused_at_the_root_of("snapshots.jsonl");
}

#[test]
fn every_json_file_of_the_fixtures_is_one_these_tests_edit() {
    let mut found = BTreeSet::new();
    for sample in [CONFORMANCE, DEMO] {
        for e in std::fs::read_dir(sample).expect("read fixture") {
            let name = e.expect("entry").file_name().into_string().expect("name");
            if name.ends_with(".json") || name.ends_with(".jsonl") {
                found.insert(name);
            }
        }
    }
    let edited: BTreeSet<String> = JSON_FILES.iter().map(|(n, _, _)| (*n).into()).collect();
    assert_eq!(found, edited);
}

#[test]
fn a_repeated_field_the_format_lists_refuses_the_bundle_in_every_file() {
    for ((file, sample, line), field) in JSON_FILES.into_iter().zip([
        "tool_version",
        "instance_id",
        "agent_id",
        "merkle_root",
        "kind",
        "actor",
        "event_type",
        "snapshot_hash",
    ]) {
        let b = Edited::of(sample);
        b.edit_line(file, line, |row| {
            let value = parsed(row)[field].clone();
            assert!(value.is_string(), "{file} line {line} has no {field}");
            appended(row, &format!("\"{field}\":{value}"))
        });
        b.run().refused(file, line);
    }
}

#[test]
fn a_name_repeated_with_the_same_value_refuses_the_bundle() {
    let b = Edited::of(CONFORMANCE);
    b.edit_line("events.jsonl", 2, |row| {
        appended(row, r#""note":1,"note":1"#)
    });
    b.run().refused("events.jsonl", 2);
}

// ── At any depth ───────────────────────────────────────────────────────────

#[test]
fn a_repeated_name_in_a_nested_object_refuses_the_bundle() {
    // The value the row was written with stays last, so the repeat is the
    // only thing wrong with the bundle.
    for (sample, file, line, member) in [
        (CONFORMANCE, "actions.jsonl", 2, "request_params"),
        (CONFORMANCE, "actions.jsonl", 4, "response_summary"),
        (CONFORMANCE, "actions.jsonl", 2, "evaluation_trace"),
        (CONFORMANCE, "events.jsonl", 11, "details"),
        (CONFORMANCE, "snapshots.jsonl", 3, "security_posture"),
        (CONFORMANCE, "snapshots.jsonl", 3, "damage_estimate"),
        (CONFORMANCE, "config_archive.jsonl", 4, "metadata"),
    ] {
        let b = Edited::of(sample);
        b.edit_line(file, line, |row| {
            let row_value = parsed(row);
            let name = row_value[member]
                .as_object()
                .and_then(|o| o.keys().next())
                .unwrap_or_else(|| panic!("{file} line {line}: {member} has no member"));
            let opening = format!("\"{member}\":{{");
            replaced(row, &opening, &format!("{opening}\"{name}\":\"another\","))
        });
        b.run().refused(file, line);
    }
}

#[test]
fn a_repeated_name_in_an_object_inside_an_array_refuses_the_bundle() {
    // An entry of the manifest's `files`.
    let entry = |members: &str| {
        let b = Edited::of(CONFORMANCE);
        b.edit_line("MANIFEST.json", 1, |text| {
            replaced(text, r#""files":[{"#, &format!("\"files\":[{{{members},"))
        });
        b.run()
    };
    entry(DISTINCT).exits(0);
    entry(REPEATED).refused("MANIFEST.json", 1);

    // The second object of an array.
    for (file, line) in [("identity.json", 1), ("events.jsonl", 7)] {
        let list = |members: &str| {
            let b = Edited::of(CONFORMANCE);
            b.edit_line(file, line, |row| {
                appended(row, &format!("\"list\":[{{\"note\":0}},{{{members}}}]"))
            });
            b.run()
        };
        list(DISTINCT).exits(0);
        list(REPEATED).refused(file, line);
    }
}

#[test]
fn a_repeated_name_two_hundred_levels_down_refuses_the_bundle() {
    let with = |members: &str| {
        let b = Edited::of(CONFORMANCE);
        b.edit_line("actions.jsonl", 3, |row| {
            appended(row, &format!("\"deep\":{}", deep(members)))
        });
        b.run()
    };
    with(DISTINCT).exits(0);
    with(REPEATED).refused("actions.jsonl", 3);

    let content = |members: &str| {
        let b = Edited::of(CONFORMANCE);
        let line = b.archive("effective_rules", &deep(members));
        (b.run(), line)
    };
    content(DISTINCT).0.exits(0);
    let (ran, line) = content(REPEATED);
    ran.refused("config_archive.jsonl", line);
}

// ── The line ───────────────────────────────────────────────────────────────

#[test]
fn the_line_named_is_the_file_s_blank_lines_included() {
    let with = |members: &str| {
        let b = Edited::of(CONFORMANCE);
        b.edit_line("events.jsonl", 3, |row| {
            format!("\n\n{}", appended(row, members))
        });
        b.run()
    };
    with(DISTINCT).exits(0);
    with(REPEATED).refused("events.jsonl", 5);
}

#[test]
fn a_file_of_one_document_written_over_several_lines_names_the_line_of_the_repeat() {
    for file in ["MANIFEST.json", "identity.json"] {
        let with = |members: &str| {
            let b = Edited::of(CONFORMANCE);
            // The object that repeats a name is whole on line 3.
            b.edit_line(file, 1, |text| {
                let rest = text.strip_prefix('{').expect("an object");
                format!("{{\n\n\"extra\":{{{members}}},\n{rest}")
            });
            b.run()
        };
        with(DISTINCT).exits(0);
        with(REPEATED).refused(file, 3);
    }
}

#[test]
fn a_repeat_written_over_several_lines_names_the_line_of_the_second_name() {
    for file in ["MANIFEST.json", "identity.json"] {
        // The names are on lines 2, 4 and 5, after an escaped line break that
        // starts no line. The repeat inside the value of the third comes later.
        let with = |second: &str, third: &str, inner: &str| {
            let b = Edited::of(CONFORMANCE);
            b.edit_line(file, 1, |text| {
                let rest = text.strip_prefix('{').expect("an object");
                format!(
                    "{{\n\"note\":\"\\n\",\n\n\"{second}\":2,\n\"{third}\":{{\"x\":1,\n\"{inner}\":2}},\n{rest}"
                )
            });
            b.run()
        };
        with("other", "third", "y").exits(0);
        with("note", "third", "y").refused(file, 4);
        with("note", "note", "y").refused(file, 4);
        with("other", "note", "x").refused(file, 5);
        with("other", "third", "x").refused(file, 6);
    }
}

// ── Names are compared decoded ─────────────────────────────────────────────

#[test]
fn two_spellings_of_one_name_are_a_repeat() {
    for (one, other) in [
        ("a", r"\u0061"),
        ("é", r"\u00e9"),
        ("😀", r"\ud83d\ude00"),
        ("/", r"\/"),
        (r#"\""#, r"\u0022"),
        (r"\ud800", r"\uD800"),
        ("", ""),
    ] {
        let members = format!("\"{one}\":1,\"{other}\":2");
        let b = Edited::of(CONFORMANCE);
        b.edit_line("events.jsonl", 3, |row| appended(row, &members));
        b.run().refused("events.jsonl", 3);

        let b = Edited::of(CONFORMANCE);
        let line = b.archive("effective_rules", &format!("{{{members}}}"));
        b.run().refused("config_archive.jsonl", line);
    }
}

#[test]
fn names_that_differ_or_sit_in_different_objects_are_no_repeat() {
    let object = concat!(
        r#"{"a":{"a":{"a":1}},"b":[{"a":1},{"a":2}],"c":{"a":1},"A":1,"#,
        // An escaped backslash, not an escaped `a`.
        r#""\\u0061":1,"#,
        r#""\ud800":1,"\\ud800":1,"#,
        // One character, and the letter with a combining accent.
        r#""\u00e9":1,"e\u0301":1,"#,
        r#""":1," ":1,"text":"a","list":["a","a"]}"#
    );
    let b = Edited::of(CONFORMANCE);
    for (file, line) in [("identity.json", 1), ("events.jsonl", 3)] {
        b.edit_line(file, line, |row| {
            appended(row, &format!("\"extra\":{object}"))
        });
    }
    b.archive("effective_rules", object);
    b.run().exits(0);
}

// ── The documents config_archive.jsonl embeds ──────────────────────────────

#[test]
fn a_repeated_name_in_archived_content_refuses_the_bundle_whatever_its_kind() {
    // The repeat is on the content's own fourth line, which is not the line
    // of config_archive.jsonl the refusal names.
    for kind in ["effective_rules", "cve_feed", "manifest", "a_later_kind"] {
        let with = |members: &str| {
            let b = Edited::of(CONFORMANCE);
            let line = b.archive(kind, &format!("{{\n\"list\":\n[\n{{{members}}}]}}"));
            (b.run(), line)
        };
        with(DISTINCT).0.exits(0);
        let (ran, line) = with(REPEATED);
        assert_eq!(line, 5, "the row follows the fixture's four");
        ran.refused("config_archive.jsonl", line);
    }
}

#[test]
fn a_repeated_name_in_a_signed_manifest_s_payload_refuses_the_bundle() {
    for (distinct, repeated) in [
        (format!("{{{DISTINCT}}}"), format!("{{{REPEATED}}}")),
        (
            format!("{{\"rules\":[{{{DISTINCT}}}]}}"),
            format!("{{\"rules\":[{{{REPEATED}}}]}}"),
        ),
    ] {
        let with = |payload: &str| {
            let b = Edited::of(CONFORMANCE);
            let address = manifest_address(payload);
            let line = b.archive_at(&address, "manifest", &signed(payload.as_bytes()));
            (b.run(), line)
        };
        with(&distinct).0.exits(0);
        let (ran, line) = with(&repeated);
        ran.refused("config_archive.jsonl", line);
    }
}

#[test]
fn a_repeat_in_archived_content_names_the_line_of_the_file_blank_lines_included() {
    let signed_payload = |members: &str| signed(format!("{{{members}}}").as_bytes());
    let plain = |members: &str| format!("{{{members}}}");
    let with = |kind: &str, address: &str, content: &str| {
        let b = Edited::of(CONFORMANCE);
        let line = b.archive_at(address, kind, content);
        b.edit_line("config_archive.jsonl", line, |row| format!("\n\n{row}"));
        (b.run(), line + 2)
    };
    for (kind, content) in [
        ("a_later_kind", &plain as &dyn Fn(&str) -> String),
        ("manifest", &signed_payload),
    ] {
        let address = manifest_address(&plain(DISTINCT));
        with(kind, &address, &content(DISTINCT)).0.exits(0);
        let (ran, line) = with(kind, &address, &content(REPEATED));
        ran.refused("config_archive.jsonl", line);
    }
}

#[test]
fn the_header_of_a_jws_and_a_jws_that_is_no_manifest_are_not_read() {
    let object = format!("{{{REPEATED}}}");
    let payload = format!("{{{DISTINCT}}}");
    let b = Edited::of(CONFORMANCE);
    b.archive_at(
        &manifest_address(&payload),
        "manifest",
        &format!(
            "{}.{}.{}",
            base64url(object.as_bytes()),
            base64url(payload.as_bytes()),
            base64url(b"signature")
        ),
    );
    b.archive("effective_rules", &signed(object.as_bytes()));
    b.archive("a_later_kind", &signed(object.as_bytes()));
    b.run().exits(0);
}

#[test]
fn archived_content_that_opens_with_a_space_is_still_json() {
    let with = |members: &str| {
        let b = Edited::of(CONFORMANCE);
        let line = b.archive("manifest", &format!(" {{{members}}}"));
        (b.run(), line)
    };
    // Neither an embedded payload nor a compact JWS (spec §9.2).
    with(DISTINCT).0.exits(1);
    let (ran, line) = with(REPEATED);
    ran.refused("config_archive.jsonl", line);
}

#[test]
fn an_embedded_document_broken_for_another_reason_is_a_discrepancy() {
    for (what, kind, content) in broken_documents(r#""note":1"#) {
        let b = Edited::of(CONFORMANCE);
        b.archive_at(&sha256_hex(b"an address"), kind, &content);
        println!("{what}");
        b.run().exits(1);
    }
    // A whole document under an address that is not its own.
    let b = Edited::of(CONFORMANCE);
    b.archive_at(&sha256_hex(b"an address"), "effective_rules", "{}");
    b.run().exits(1);
}

#[test]
fn an_embedded_text_that_is_not_json_is_judged_as_broken_even_if_it_repeats_a_name() {
    for (what, kind, content) in broken_documents(REPEATED) {
        let b = Edited::of(CONFORMANCE);
        b.archive_at(&sha256_hex(b"an address"), kind, &content);
        println!("{what}");
        b.run().exits(1);
    }
}

#[test]
fn archived_content_that_is_not_json_and_is_not_read_as_json_changes_nothing() {
    for content in ["", "plain text", "min_agents: 1\nmin_agents: 2\n"] {
        let b = Edited::of(CONFORMANCE);
        b.archive("effective_rules", content);
        b.archive("a_later_kind", content);
        b.run().exits(0);
    }
}

#[test]
fn content_of_an_unknown_kind_is_a_note_unless_it_is_json_that_repeats_a_name() {
    let with = |content: &str| {
        let b = Edited::of(CONFORMANCE);
        let line = b.archive_at(&sha256_hex(b"an address"), "a_later_kind", content);
        (b.run(), line)
    };
    let nested = |members: &str| format!("{{\"a\":1,\"b\":[{{{members}}}]}}");
    // Whole or cut short, under an address that is not its own.
    let whole = nested(DISTINCT);
    let cut_short = format!("{{{DISTINCT}");
    let cut_short_after_a_repeat = format!("{{{REPEATED}");
    for content in [&whole, &cut_short, &cut_short_after_a_repeat] {
        let (ran, _) = with(content);
        ran.exits(0);
        let note = "unknown config kind 'a_later_kind'";
        assert!(ran.stdout.contains(note), "{content}: {}", ran.stdout);
    }
    let (ran, line) = with(&nested(REPEATED));
    ran.refused("config_archive.jsonl", line);
}

#[test]
fn a_signed_manifest_whose_payload_does_not_decode_is_reported_for_that() {
    for members in [DISTINCT, REPEATED] {
        let whole = signed(format!("{{{members}}}").as_bytes());
        let (header, rest) = whole.split_once('.').expect("a compact JWS");
        let b = Edited::of(CONFORMANCE);
        let address = sha256_hex(b"an address");
        b.archive_at(&address, "manifest", &format!("{header}.*{rest}"));
        let ran = b.run();
        ran.exits(1);
        let reason = "JWS payload segment does not decode";
        assert!(ran.stdout.contains(reason), "{}", ran.stdout);
    }
}

// ── What a parser cannot hold is still JSON ────────────────────────────────

#[test]
fn a_value_no_parser_holds_hides_no_repeat_and_is_none() {
    for value in ["1e400", r#""\ud800""#, &deep(r#""x":1"#)] {
        let object = |members: &str| format!("{{\"value\":{value},{members}}}");

        // In a member the format does not list, and in content only hashed.
        let ignored = |members: &str| {
            let b = Edited::of(CONFORMANCE);
            b.edit_line("events.jsonl", 2, |row| {
                appended(row, &format!("\"extra\":{}", object(members)))
            });
            b.run()
        };
        ignored(DISTINCT).exits(0);
        ignored(REPEATED).refused("events.jsonl", 2);

        // In a document the verifier has to parse.
        let parsed = |members: &str| {
            let b = Edited::of(CONFORMANCE);
            let address = sha256_hex(b"an address");
            let line = b.archive_at(&address, "cve_feed", &object(members));
            (b.run(), line)
        };
        parsed(DISTINCT).0.exits(1);
        let (ran, line) = parsed(REPEATED);
        ran.refused("config_archive.jsonl", line);

        // In the payload of a signed manifest.
        let payload = |members: &str| {
            let b = Edited::of(CONFORMANCE);
            let address = sha256_hex(b"an address");
            let content = signed(object(members).as_bytes());
            let line = b.archive_at(&address, "manifest", &content);
            (b.run(), line)
        };
        payload(DISTINCT).0.exits(1);
        let (ran, line) = payload(REPEATED);
        ran.refused("config_archive.jsonl", line);
    }
}

#[test]
fn a_repeat_beside_bytes_that_are_not_utf8_refuses_the_bundle() {
    let b = Edited::of(CONFORMANCE);
    let text = b.read("MANIFEST.json");
    let rest = text.strip_prefix('{').expect("an object");
    let mut bytes = b"{\"extra\":{\"text\":\"\xff\",".to_vec();
    bytes.extend_from_slice(format!("{REPEATED}}},{rest}").as_bytes());
    std::fs::write(b.0.join("MANIFEST.json"), bytes).expect("write the manifest");
    let ran = b.run();
    ran.refused("MANIFEST.json", 1);
    // For the name, not for the encoding.
    assert!(ran.stderr.contains("\"note\""), "{}", ran.stderr);
}

#[test]
fn a_repeat_under_four_hundred_thousand_levels_refuses_the_bundle() {
    let levels = 200_000;
    let with = |members: &str| {
        let b = Edited::of(CONFORMANCE);
        let content = format!(
            "{}{{{members}}}{}",
            "{\"in\":[".repeat(levels),
            "]}".repeat(levels)
        );
        let line = b.archive("effective_rules", &content);
        (b.run(), line)
    };
    with(DISTINCT).0.exits(0);
    let (ran, line) = with(REPEATED);
    ran.refused("config_archive.jsonl", line);
}

#[test]
fn a_repeated_name_is_printed_with_its_control_characters_escaped() {
    let b = Edited::of(CONFORMANCE);
    b.edit_line("events.jsonl", 2, |row| {
        appended(row, r#""\u001b[2J\n":1,"\u001b[2J\n":2"#)
    });
    let ran = b.run();
    ran.refused("events.jsonl", 2);
    assert!(!ran.stderr.contains('\u{1b}'), "{:?}", ran.stderr);
    assert_eq!(ran.stderr.lines().count(), 1, "{:?}", ran.stderr);
}

// ── A repeat beside something else ─────────────────────────────────────────

#[test]
fn a_repeat_refuses_the_bundle_whatever_else_is_wrong_with_it() {
    // Beside a leaf that does not recompute.
    let with = |members: &str| {
        let b = Edited::of(CONFORMANCE);
        b.edit_line("actions.jsonl", 1, |row| {
            replaced(row, r#""timestamp":"2026-"#, r#""timestamp":"2025-"#)
        });
        b.edit_line("events.jsonl", 6, |row| appended(row, members));
        b.run()
    };
    with(DISTINCT).exits(1);
    with(REPEATED).refused("events.jsonl", 6);

    // In content whose address is not its own.
    let with = |members: &str| {
        let b = Edited::of(CONFORMANCE);
        let address = sha256_hex(b"an address");
        let line = b.archive_at(&address, "effective_rules", &format!("{{{members}}}"));
        (b.run(), line)
    };
    with(DISTINCT).0.exits(1);
    let (ran, line) = with(REPEATED);
    ran.refused("config_archive.jsonl", line);
}

// ── What an agent or a server sent is text ─────────────────────────────────

#[test]
fn text_that_looks_like_json_with_a_repeat_is_not_read_as_json() {
    let text = r#"{"amount":1,"amount":2,"list":[{"a":1,"a":2}]}"#;

    // Appended leaf by leaf, so each member is judged on its own.
    let b = Edited::of(CONFORMANCE);
    b.append_action(&json!({ "body": text }), &json!(null));
    b.run().exits(0);

    let b = Edited::of(CONFORMANCE);
    b.append_action(
        &json!({}),
        &json!({ "content": [{ "type": "text", "text": text }] }),
    );
    b.run().exits(0);

    let b = Edited::of(CONFORMANCE);
    b.append_action(&json!({}), &json!(text));
    b.run().exits(0);

    let b = Edited::of(CONFORMANCE);
    b.append_event(&json!({ "reason": text }));
    b.run().exits(0);

    // Nor is a string inside a document config_archive.jsonl embeds.
    let b = Edited::of(CONFORMANCE);
    b.archive("effective_rules", &json!({ "note": text }).to_string());
    b.run().exits(0);
}

// ── An object, and not a list of its values ────────────────────────────────

/// The fields the reader declares of the object each of [`JSON_FILES`] names,
/// in its order: the list of their values is the one that a reader of fields by
/// position takes for the object.
const DECLARED: [&str; 8] = [
    "files tool_version",
    "stored_seed_fingerprint instance_id last_sealed_version tool_version",
    "id chain_version agent_id method tool_name request_params request_params_raw_hash decision \
     decision_source policy_id server_id timestamp snapshot_hash request_params_truncated \
     request_params_original_size redacted_marker_hash chain_hash response_chain_version \
     response_raw_hash response_truncated response_original_size response_chain_timestamp \
     response_chain_hash response_summary evaluation_trace pii_detected metadata resource_uri \
     prompt_name security_flags response_hash",
    "block_number merkle_root prev_block_merkle actions_count first_chain_version \
     last_chain_version last_chain_hash",
    "content_hash kind content",
    "id target_action_id actor reason timestamp chain_version tombstone_hash \
     original_params_hash chain_hash",
    "id event_type timestamp details chain_version chain_hash event_uid signature",
    "action_id chain_version security_posture cost_ceiling agent_profile_id active_policy_ids \
     active_contract_id damage_estimate snapshot_hash created_at",
];

fn listed(object: &Value, fields: &str) -> Value {
    fields.split(' ').map(|f| object[f].clone()).collect()
}

#[test]
fn a_list_for_a_row_a_document_or_an_entry_of_files_refuses_the_bundle() {
    let mut ran = Vec::new();
    for ((file, sample, line), fields) in JSON_FILES.into_iter().zip(DECLARED) {
        // Below a blank line, with space around it.
        let with = |edit: &dyn Fn(&str) -> String| {
            let b = Edited::of(sample);
            b.edit_line(file, line, |row| format!("\n\t {}\t ", edit(row)));
            b.run()
        };
        with(&|row| appended(row, r#""note":1e400"#)).exits(0);
        let list = with(&|row| listed(&parsed(row), fields).to_string());
        ran.push((file, file, line + 1, list));
    }
    let b = Edited::of(CONFORMANCE);
    b.edit_line("MANIFEST.json", 1, |text| {
        let mut manifest = parsed(text);
        let files = manifest["files"].as_array_mut().expect("files");
        let entry = files.last_mut().expect("an entry");
        *entry = listed(entry, "name sha256 bytes");
        manifest.to_string()
    });
    ran.push(("an entry of files", "MANIFEST.json", 1, b.run()));

    let read = ran.iter().filter(|(_, _, _, ran)| ran.code == 0);
    let read: Vec<_> = read.map(|(what, _, _, _)| *what).collect();
    assert!(read.is_empty(), "a list was read for the object: {read:?}");
    for (_, file, line, ran) in ran {
        if file.ends_with(".jsonl") {
            ran.refused(file, line);
        } else {
            ran.refused_in(file);
        }
    }
}

// ── Bundles that repeat nothing ────────────────────────────────────────────

#[test]
fn the_fixtures_repeat_no_name_and_verify() {
    for sample in [CONFORMANCE, DEMO] {
        Edited::of(sample).run().exits(0);
    }
}

// ── Generated documents ────────────────────────────────────────────────────

#[test]
fn generated_documents_are_refused_exactly_when_an_object_repeats_a_name() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut clean, mut repeating) = (Vec::new(), Vec::new());
    while clean.len() < 200 {
        let text = generated(&mut rng, false).0;
        clean.push(text);
    }
    while repeating.len() < 60 {
        let (text, repeats) = generated(&mut rng, true);
        if repeats {
            repeating.push(text);
        }
    }

    let b = Edited::of(CONFORMANCE);
    for text in &clean {
        b.archive("effective_rules", text);
    }
    b.run().exits(0);

    for text in &repeating {
        println!("{text}");
        let b = Edited::of(CONFORMANCE);
        let line = b.archive("effective_rules", text);
        b.run().refused("config_archive.jsonl", line);
    }
}

/// A fixed-seed xorshift: the same documents on every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 33) as usize % n
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
}

/// A JSON object, and whether an object in it repeats a name. With `repeats`
/// off, none does.
fn generated(rng: &mut Rng, repeats: bool) -> (String, bool) {
    let (mut out, mut repeated) = (String::new(), false);
    write_object(rng, 0, repeats, &mut out, &mut repeated);
    (out, repeated)
}

fn write_object(rng: &mut Rng, depth: usize, repeats: bool, out: &mut String, repeated: &mut bool) {
    let mut used: BTreeSet<Vec<u16>> = BTreeSet::new();
    out.push('{');
    write_space(rng, out);
    let mut first = true;
    for _ in 0..rng.below(4) + usize::from(depth == 0) {
        let name = name(rng);
        if !used.insert(name.clone()) {
            if !repeats {
                continue;
            }
            *repeated = true;
        }
        if !first {
            out.push(',');
            write_space(rng, out);
        }
        first = false;
        write_string(rng, &name, out);
        write_space(rng, out);
        out.push(':');
        write_space(rng, out);
        write_any(rng, depth + 1, repeats, out, repeated);
        write_space(rng, out);
    }
    out.push('}');
}

fn write_any(rng: &mut Rng, depth: usize, repeats: bool, out: &mut String, repeated: &mut bool) {
    match rng.below(if depth < 5 { 6 } else { 3 }) {
        0 => out.push_str(rng.pick(&["0", "-0.0", "1e400", "123456789012345678901234567890"])),
        1 => out.push_str(rng.pick(&["true", "false", "null"])),
        2 => {
            let text = name(rng);
            write_string(rng, &text, out);
        }
        3 | 4 => write_object(rng, depth, repeats, out, repeated),
        _ => {
            out.push('[');
            for i in 0..rng.below(4) {
                if i > 0 {
                    out.push(',');
                }
                write_space(rng, out);
                write_any(rng, depth + 1, repeats, out, repeated);
                write_space(rng, out);
            }
            out.push(']');
        }
    }
}

/// A name, as UTF-16 units: names that hold JSON's own punctuation, and one
/// that is half of a surrogate pair.
fn name(rng: &mut Rng) -> Vec<u16> {
    let names = [
        "a", "b", "", "\"", "\\", "{", "}", "[", ":", "\":", "a\":1", "\\u0061", "é", "😀",
    ];
    match rng.below(names.len() + 1) {
        i if i < names.len() => names[i].encode_utf16().collect(),
        _ => vec![0xd800],
    }
}

/// `units` as a JSON string, each character written raw or escaped.
fn write_string(rng: &mut Rng, units: &[u16], out: &mut String) {
    out.push('"');
    for c in char::decode_utf16(units.iter().copied()) {
        match c {
            Ok(c) if rng.below(2) == 0 => {
                if matches!(c, '"' | '\\') {
                    out.push('\\');
                }
                out.push(c);
            }
            Ok(c) => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    write_escape(rng, *unit, out);
                }
            }
            Err(lone) => write_escape(rng, lone.unpaired_surrogate(), out),
        }
    }
    out.push('"');
}

fn write_escape(rng: &mut Rng, unit: u16, out: &mut String) {
    out.push_str(&match rng.below(2) {
        0 => format!("\\u{unit:04x}"),
        _ => format!("\\u{unit:04X}"),
    });
}

fn write_space(rng: &mut Rng, out: &mut String) {
    out.push_str(rng.pick(&["", "", " ", "\t", "\n", "\r"]));
}

// ── Edits ──────────────────────────────────────────────────────────────────

fn parsed(text: &str) -> Value {
    serde_json::from_str(text).expect("a JSON document")
}

/// `object` with `members` written after its last one.
fn appended(object: &str, members: &str) -> String {
    let open = object.strip_suffix('}').expect("an object");
    format!("{open},{members}}}")
}

/// `text` with the one `from` it holds replaced.
fn replaced(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "one {from} in {text}");
    text.replacen(from, to, 1)
}

/// An object holding `members`, inside 200 more, objects and arrays in turn.
fn deep(members: &str) -> String {
    format!(
        "{}{{{members}}}{}",
        "{\"in\":[".repeat(100),
        "]}".repeat(100)
    )
}

/// The address of a manifest (spec §9.2), as a reader that keeps the last
/// value of a repeated name computes it.
fn manifest_address(payload: &str) -> String {
    sha256_hex(
        canonical_json(&parsed(payload))
            .expect("canonical form")
            .as_bytes(),
    )
}

/// A compact JWS over `payload`. Its signature is not one: Level 1 needs none.
fn signed(payload: &[u8]) -> String {
    format!(
        "{}.{}.{}",
        base64url(br#"{"alg":"EdDSA"}"#),
        base64url(payload),
        base64url(b"signature")
    )
}

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(group);
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(bits >> (18 - 6 * i)) as usize & 63]));
        }
    }
    out
}

/// Embedded texts that are no JSON document, each with `members` written
/// before what breaks it: what it is, its kind, its content.
fn broken_documents(members: &str) -> Vec<(&'static str, &'static str, String)> {
    let cut = format!("{{{members}");
    let mut not_utf8 = format!("{{{members},\"text\":\"").into_bytes();
    not_utf8.extend_from_slice(b"\xff\"}");
    let whole = signed(format!("{{{members}}}").as_bytes());
    let (header, rest) = whole.split_once('.').expect("a compact JWS");
    vec![
        ("a feed cut short", "cve_feed", format!("[{cut}")),
        ("an embedded manifest cut short", "manifest", cut.clone()),
        (
            "a whole object and more text",
            "manifest",
            format!("{{{members}}} more"),
        ),
        ("a payload cut short", "manifest", signed(cut.as_bytes())),
        ("a payload that is not UTF-8", "manifest", signed(&not_utf8)),
        (
            "a payload that is not base64url",
            "manifest",
            format!("{header}.*{rest}"),
        ),
    ]
}

/// What a run of the binary gave.
struct Ran {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Ran {
    #[track_caller]
    fn exits(&self, code: i32) {
        assert_eq!(self.code, code, "{}{}", self.stdout, self.stderr);
    }

    /// Exit code 2, no passing verdict, and an error that names `file`.
    #[track_caller]
    fn refused_in(&self, file: &str) {
        let said = format!("{}{}", self.stdout, self.stderr);
        assert_eq!(self.code, 2, "{file}: {said}");
        assert!(!said.contains("RESULT: OK"), "{said}");
        assert!(self.stderr.contains(file), "names {file}: {said}");
    }

    /// [`Ran::refused_in`], and an error that names `line` too, as `line N` or
    /// as `file:N`.
    #[track_caller]
    fn refused(&self, file: &str, line: usize) {
        self.refused_in(file);
        let names = |place: &str| {
            self.stderr
                .match_indices(place)
                .any(|(at, _)| !self.stderr[at + place.len()..].starts_with(char::is_numeric))
        };
        assert!(
            names(&format!("line {line}")) || names(&format!("{file}:{line}")),
            "names line {line} of {file}: {}",
            self.stderr
        );
    }
}

/// A fixture copy in a temp directory, removed on drop.
struct Edited(PathBuf);

impl Edited {
    fn of(sample: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pylae-verify-one-reading-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        for e in std::fs::read_dir(sample).expect("read fixture") {
            let e = e.expect("entry");
            std::fs::copy(e.path(), dir.join(e.file_name())).expect("copy");
        }
        Self(dir)
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).expect("read a bundle file")
    }

    /// Write one file, and hold the manifest to its new bytes.
    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).expect("write a bundle file");
        if name == "MANIFEST.json" {
            return;
        }
        let mut manifest = parsed(&self.read("MANIFEST.json"));
        let entry = manifest["files"]
            .as_array_mut()
            .expect("files")
            .iter_mut()
            .find(|e| e["name"] == name)
            .expect("entry");
        entry["sha256"] = sha256_hex(text.as_bytes()).into();
        entry["bytes"] = text.len().into();
        self.write("MANIFEST.json", &manifest.to_string());
    }

    /// Rewrite line `line` of `name`, counted from 1.
    fn edit_line(&self, name: &str, line: usize, edit: impl Fn(&str) -> String) {
        let text = self.read(name);
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        lines[line - 1] = edit(&lines[line - 1]);
        self.write(name, &(lines.join("\n") + "\n"));
    }

    /// Append a config row under the address its content re-derives (spec
    /// §9.2), and return its line.
    fn archive(&self, kind: &str, content: &str) -> usize {
        let address = match kind {
            "cve_feed" => canonical_value_hash(&parsed(content)),
            "manifest" => manifest_address(content),
            _ => sha256_hex(content.as_bytes()),
        };
        self.archive_at(&address, kind, content)
    }

    fn archive_at(&self, address: &str, kind: &str, content: &str) -> usize {
        let row = json!({ "content_hash": address, "kind": kind, "content": content });
        let text = format!("{}{row}\n", self.read("config_archive.jsonl"));
        self.write("config_archive.jsonl", &text);
        text.lines().count()
    }

    /// The last slot of the chain, and the hash of the leaf in it.
    fn last_leaf(&self) -> (i64, String) {
        let last = parsed(
            self.read("events.jsonl")
                .lines()
                .last()
                .expect("an event row"),
        );
        (
            last["chain_version"].as_i64().expect("slot"),
            last["chain_hash"].as_str().expect("hash").to_string(),
        )
    }

    /// Chain one more event onto the last leaf.
    fn append_event(&self, details: &Value) {
        let (last, prev) = self.last_leaf();
        let timestamp = "2026-12-01T00:00:00Z";
        let hash = EventLeaf {
            prev_hash: &prev,
            chain_version: last + 1,
            event_uid: "uid",
            event_type: "proxy.boot",
            timestamp: &normalize_timestamp(timestamp),
            details_canonical_hash: &canonical_value_hash(details),
        }
        .hash();
        let row = json!({
            "id": "row", "event_type": "proxy.boot", "timestamp": timestamp,
            "details": details, "signature": null, "event_uid": "uid",
            "chain_hash": hash, "chain_version": last + 1,
        });
        let text = format!("{}{row}\n", self.read("events.jsonl"));
        self.write("events.jsonl", &text);
    }

    /// Chain one more action onto the last leaf, before the rows that hold
    /// only a response.
    fn append_action(&self, request_params: &Value, response_summary: &Value) {
        let (last, prev) = self.last_leaf();
        let timestamp = "2026-12-01T00:00:00Z";
        let hash = ActionLeaf {
            prev_hash: &prev,
            chain_version: last + 1,
            agent_id: "agent",
            method: "tools/call",
            tool_name: Some("ping"),
            params_hash: &canonical_params_hash(Some(request_params)),
            decision: "allow",
            decision_source: None,
            policy_id: None,
            server_id: "server",
            timestamp: &normalize_timestamp(timestamp),
            snapshot_hash: "",
            request_params_truncated: false,
            request_params_original_size: 0,
        }
        .hash();
        let row = json!({
            "id": "row", "agent_id": "agent", "server_id": "server",
            "method": "tools/call", "tool_name": "ping", "decision": "allow",
            "request_params": request_params, "response_summary": response_summary,
            "timestamp": timestamp, "snapshot_hash": "",
            "chain_hash": hash, "chain_version": last + 1,
        });
        let text = self.read("actions.jsonl");
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        lines.insert(lines.len() - 1, row.to_string());
        self.write("actions.jsonl", &(lines.join("\n") + "\n"));
    }

    fn run(&self) -> Ran {
        let out = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
            .arg(&self.0)
            .output()
            .expect("run pylae-verify");
        Ran {
            code: out.status.code().expect("exit code"),
            stdout: String::from_utf8(out.stdout).expect("utf-8 report"),
            stderr: String::from_utf8(out.stderr).expect("utf-8 errors"),
        }
    }
}

impl Drop for Edited {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
