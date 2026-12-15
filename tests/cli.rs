//! Black-box tests of the `windig` binary that do not need a network.

use std::process::Command;

fn windig(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_windig"))
        .args(args)
        .output()
        .expect("run windig")
}

#[test]
fn version() {
    let o = windig(&["--version"]);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("windig "));
}

#[test]
fn help_mentions_core_features() {
    let o = windig(&["-h"]);
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success());
    for k in [
        "+short",
        "+trace",
        "+dnssec",
        "+tls",
        "+https",
        "-x",
        "EXIT CODES",
    ] {
        assert!(s.contains(k), "help should mention {k}");
    }
}

#[test]
fn usage_errors_exit_1() {
    for args in [
        &["example.com", "+bogus"][..],
        &["-z"],
        &["example.com", "nonsense"],
        &["-x", "nope"],
    ] {
        let o = windig(args);
        assert_eq!(o.status.code(), Some(1), "args {args:?}");
        assert!(!o.stderr.is_empty());
    }
}

#[test]
fn bad_name_exits_1() {
    let o = windig(&["a..b", "@127.0.0.1"]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn unreachable_server_exits_9() {
    // Nothing listens on this loopback port; UDP yields "connection refused" or a timeout.
    let o = windig(&[
        "example.com",
        "@127.0.0.1",
        "-p",
        "9",
        "+time=1",
        "+tries=1",
    ]);
    assert_eq!(o.status.code(), Some(9));
}
