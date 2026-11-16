//! The command line: help is asked for and given, on stdout, with exit 0;
//! anything but one bundle folder is a usage error, exit 2, with the usage
//! on stderr; and an argument that is not Unicode is a usage error too, never
//! a crash.
//!
//! Each test runs the binary with a deadline, stdin closed, stdout and stderr
//! read apart.

use std::ffi::OsString;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DEMO: &str = "tests/fixtures/demo-bundle";
const DEADLINE: Duration = Duration::from_secs(30);

struct Ran {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(args: &[OsString], tag: &str) -> Ran {
    let base = std::env::temp_dir().join(format!("pylae-verify-cli-{tag}-{}", std::process::id()));
    let out_path = base.with_extension("out");
    let err_path = base.with_extension("err");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(
            std::fs::File::create(&out_path).expect("stdout file"),
        ))
        .stderr(Stdio::from(
            std::fs::File::create(&err_path).expect("stderr file"),
        ))
        .spawn()
        .expect("spawn pylae-verify");
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll") {
            break status;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{tag}: pylae-verify did not finish within {DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let read = |p: &std::path::Path| {
        let s = String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default()).into_owned();
        let _ = std::fs::remove_file(p);
        s
    };
    Ran {
        code: status.code().expect("an exit code"),
        stdout: read(&out_path),
        stderr: read(&err_path),
    }
}

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

/// **Guarantee:** help asked for is given: `--help` and `-h` exit 0, with
/// the usage on stdout.
#[test]
fn help_asked_for_is_given_on_stdout_with_exit_0() {
    let mut wrong = Vec::new();
    for flag in ["--help", "-h"] {
        let ran = run(&args(&[flag]), flag.trim_start_matches('-'));
        if ran.code != 0 || !ran.stdout.contains("Usage") {
            wrong.push(format!(
                "{flag}: exit {}, usage on stdout: {}",
                ran.code,
                ran.stdout.contains("Usage")
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// **Guarantee:** anything but one bundle folder is a usage error, exit 2,
/// with the usage on stderr: no argument, two arguments in either order with
/// an option, and an option this build does not know.
#[test]
fn anything_but_one_bundle_folder_is_a_usage_error() {
    let cases: [(&[&str], &str); 5] = [
        (&[], "no argument"),
        (&[DEMO, DEMO], "two folders"),
        (&[DEMO, "--json"], "a folder and an option"),
        (&["--json", DEMO], "an unknown option and a folder"),
        (&["-dir"], "an unknown option alone"),
    ];
    let mut wrong = Vec::new();
    for (i, (list, what)) in cases.iter().enumerate() {
        let ran = run(&args(list), &format!("usage-{i}"));
        if ran.code != 2 || !ran.stderr.contains("Usage") {
            wrong.push(format!(
                "{what}: exit {}, usage on stderr: {}",
                ran.code,
                ran.stderr.contains("Usage")
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "usage errors must exit 2, with the usage on stderr: {wrong:?}"
    );
}

/// **Control:** one bundle folder verifies.
#[test]
fn one_bundle_folder_is_verified() {
    let ran = run(&args(&[DEMO]), "one-folder");
    assert_eq!(ran.code, 0, "{}{}", ran.stdout, ran.stderr);
}

/// **Guarantee:** a folder given after `--` is a folder, even one whose name
/// starts with `-`: `pylae-verify -- <dir>` verifies it.
#[test]
fn a_folder_after_double_dash_is_verified() {
    let ran = run(&args(&["--", DEMO]), "double-dash");
    assert_eq!(ran.code, 0, "{}{}", ran.stdout, ran.stderr);
}

/// The characters a terminal acts on or shows as something else, raw in
/// `out`.
fn raw_control(out: &str) -> Vec<String> {
    out.chars()
        .filter(|c| {
            let u = *c as u32;
            (u < 0x20 && *c != '\n' && *c != '\r')
                || (0x7f..=0x9f).contains(&u)
                || matches!(
                    u,
                    0x061c | 0x200e | 0x200f | 0x202a..=0x202e | 0x2066..=0x2069 | 0x2028 | 0x2029
                )
        })
        .map(|c| format!("U+{:04X}", c as u32))
        .collect()
}

/// **Guarantee:** an unknown option is named escaped in the usage error: an
/// option carrying an escape sequence and a right-to-left override reaches
/// the terminal with neither raw.
#[test]
fn an_unknown_option_reaches_the_terminal_escaped() {
    let ran = run(
        &args(&["-x\u{1b}[2JINJECTED\u{202e}"]),
        "unknown-option-escaped",
    );
    assert_eq!(ran.code, 2, "premise: a usage error\n{}", ran.stderr);
    assert!(
        ran.stderr.contains("INJECTED"),
        "premise: the option is named\n{}",
        ran.stderr
    );
    let raw = raw_control(&format!("{}{}", ran.stdout, ran.stderr));
    assert!(
        raw.is_empty(),
        "the output carries raw {raw:?}\n{}",
        ran.stderr
    );
}

/// **Guarantee:** an argument that is not Unicode does not crash the
/// verifier (exit 101): it is a path, and one that names nothing is an
/// unreadable bundle, exit 2. On Unix, bytes that are not UTF-8.
#[cfg(unix)]
#[test]
fn an_argument_that_is_not_unicode_does_not_crash_the_verifier() {
    use std::os::unix::ffi::OsStringExt;
    let arg = OsString::from_vec(vec![b'b', 0xff, 0xfe, b'x']);
    let ran = run(&[arg], "not-unicode");
    assert_eq!(ran.code, 2, "{}{}", ran.stdout, ran.stderr);
}

/// **Guarantee:** an argument that is not Unicode does not crash the
/// verifier (exit 101): it is a path, and one that names nothing is an
/// unreadable bundle, exit 2. On Windows, a lone surrogate.
#[cfg(windows)]
#[test]
fn an_argument_that_is_not_unicode_does_not_crash_the_verifier() {
    use std::os::windows::ffi::OsStringExt;
    let arg = OsString::from_wide(&[u16::from(b'b'), 0xD800, u16::from(b'x')]);
    let ran = run(&[arg], "not-unicode");
    assert_eq!(ran.code, 2, "{}{}", ran.stdout, ran.stderr);
}

/// **Guarantee, on Linux:** a real bundle folder whose name is not UTF-8 is
/// verified: a copy of the demo under such a name gives exit 0. Linux file
/// systems take any byte in a name but `/` and NUL, so such a folder can be
/// made there; the APFS of macOS refuses a name that is not UTF-8, so on
/// macOS there is no such folder to verify.
#[cfg(target_os = "linux")]
#[test]
fn a_bundle_folder_whose_name_is_not_unicode_is_verified() {
    use std::os::unix::ffi::OsStringExt;
    let parent =
        std::env::temp_dir().join(format!("pylae-verify-cli-bytes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).expect("a parent");
    let dir = parent.join(OsString::from_vec(vec![b'b', 0xff, 0xfe, b'x']));
    std::fs::create_dir_all(&dir).expect("the folder");
    for e in std::fs::read_dir(DEMO).expect("read the fixture") {
        let e = e.expect("an entry");
        std::fs::copy(e.path(), dir.join(e.file_name())).expect("copy");
    }
    let ran = run(&[dir.into_os_string()], "not-unicode-folder");
    let _ = std::fs::remove_dir_all(&parent);
    assert_eq!(ran.code, 0, "{}{}", ran.stdout, ran.stderr);
}
