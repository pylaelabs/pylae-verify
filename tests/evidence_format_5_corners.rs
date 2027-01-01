//! What evidence format 5 asks for where the leaf alone does not show it: the
//! format declared beside files of a shape this version does not know, and a
//! call whose parameters were changed before they were sent.

#[allow(dead_code)]
#[path = "evidence_format_5/build.rs"]
mod build;

use std::ffi::OsStr;
use std::process::Command;

use build::{call, write_files, Chain};
use serde_json::json;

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
