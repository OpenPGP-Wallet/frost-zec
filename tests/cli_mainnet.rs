//! New groups are refused on Mainnet (README, "Do not deploy"): `keygen`,
//! `interop dkg`, `qr setup` and `qr recover` stop at once, before they write
//! anything or wait for another device. A Mainnet group created before can
//! still move its funds out: after a lost device, the seat left and member 3
//! sign the sweep with `qr sign-local`, whichever seat is left. Each command
//! that shows or uses such a group asks to empty it.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use frost_zec::{check, keys, pczt_io};
use zcash_protocol::consensus::NetworkType;

/// From what the tool says each time it shows or uses a group on Mainnet.
const EMPTY_IT: &str = "move all of it to an ordinary Ironwood address";

/// A fresh, empty folder for one test.
fn fresh(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("frost-zec-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn frost_zec(dir: &Path, args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_frost-zec"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

/// Waits for each process, at most a minute in all, and requires success.
fn wait(children: Vec<Child>) {
    let deadline = Instant::now() + Duration::from_secs(60);
    for mut child in children {
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "a frost-zec process failed: {status}");
                break;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("a frost-zec process hung");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Runs `frost-zec` in `dir`, requires success, and returns its standard output.
fn output(dir: &Path, args: &[&str]) -> String {
    let ran = Command::new(env!("CARGO_BIN_EXE_frost-zec"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        ran.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    String::from_utf8(ran.stdout).unwrap()
}

/// Runs `frost-zec` in `dir` and requires that it fails within 20 seconds (a
/// command that was not refused would wait for another device). Returns what
/// it wrote on standard error.
fn refused(dir: &Path, args: &[&str]) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_frost-zec"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("{args:?} was not refused: it waited");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut stderr).unwrap();
    assert!(!status.success(), "{args:?} succeeded");
    stderr
}

fn seat_field(dir: &Path, field: &str) -> String {
    let seat: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("seat.json")).unwrap()).unwrap();
    seat[field].as_str().unwrap().to_string()
}

#[test]
fn new_groups_are_refused_on_mainnet() {
    let root = fresh("main-refused");
    for args in [
        &["keygen", "--network", "main"][..],
        &["keygen", "--network", "main", "--force"],
        &[
            "interop",
            "dkg",
            "--network",
            "main",
            "--dir",
            "exchange",
            "--out",
            "vault",
        ],
        &[
            "qr",
            "setup",
            "--as",
            "coordinator",
            "--network",
            "main",
            "--state",
            "c",
            "--via",
            "via",
            "--yes",
        ],
        &[
            "qr",
            "setup",
            "--as",
            "cosigner",
            "--network",
            "main",
            "--state",
            "s",
            "--via",
            "via",
            "--yes",
        ],
    ] {
        let said = refused(&root, args);
        assert!(
            said.contains("new FROST groups are refused on Mainnet"),
            "{args:?}: {said}"
        );
    }
    // Nothing was written, and nothing was sent to another device.
    for name in ["data", "exchange", "vault", "c", "s", "via"] {
        assert!(!root.join(name).exists(), "{name} was created");
    }

    // Testnet works as before.
    wait(vec![frost_zec(&root, &["keygen", "--network", "test"])]);
    let group: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("data/group.json")).unwrap()).unwrap();
    assert_eq!(group["network"], "test");
    let _ = std::fs::remove_dir_all(&root);
}

/// Whoever has a group on Mainnet is asked to empty it, each time the tool shows
/// the group or restores one of its members. A testnet group comes without the
/// warning, and neither is said to be recoverable.
#[test]
fn a_mainnet_group_comes_with_a_warning() {
    let root = fresh("main-warning");
    output(&root, &["keygen", "--network", "test"]);
    let exported = output(&root, &["backup", "export", "--as", "3"]);
    let string = exported
        .lines()
        .find(|line| line.starts_with("zkfrost1"))
        .unwrap();
    std::fs::write(root.join("member3.txt"), string).unwrap();
    let shown = || {
        let group: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.join("data/group.json")).unwrap()).unwrap();
        let ufvk = group["ufvk"].as_str().unwrap();
        let restore = ["backup", "restore", "--in", "member3.txt", "--ufvk", ufvk];
        [output(&root, &["info"]), output(&root, &restore)]
    };
    for said in shown() {
        assert!(!said.contains("WARNING"), "{said}");
        assert!(!said.contains("recoverable"), "{said}");
    }
    as_mainnet(&root.join("data/group.json"));
    for said in shown() {
        assert!(said.contains(EMPTY_IT), "{said}");
        assert!(!said.contains("recoverable"), "{said}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// A Mainnet group from an earlier release: a recovery, which would create a
/// new group, is refused for both roles; the seat left and member 3 sweep the
/// funds to an ordinary address instead, whether the seat left is the
/// co-signer's (the coordinator is lost) or the coordinator's.
#[test]
fn a_mainnet_group_from_before_sweeps_out_but_cannot_recover() {
    let root = fresh("main-sweep");
    // Set up on testnet with member 3 as a bare string (--backup-plain, test
    // networks only), then rewritten as the Mainnet seats an earlier release
    // wrote. The string itself names no network.
    wait(vec![
        frost_zec(
            &root,
            &[
                "qr",
                "setup",
                "--as",
                "coordinator",
                "--network",
                "test",
                "--state",
                "c",
                "--via",
                "via",
                "--yes",
            ],
        ),
        frost_zec(
            &root,
            &[
                "qr",
                "setup",
                "--as",
                "cosigner",
                "--network",
                "test",
                "--state",
                "s",
                "--via",
                "via",
                "--yes",
                "--backup-plain",
            ],
        ),
    ]);
    assert!(!output(&root, &["qr", "info", "--state", "s"]).contains(EMPTY_IT));
    as_mainnet(&root.join("c/seat.json"));
    as_mainnet(&root.join("s/seat.json"));
    assert!(output(&root, &["qr", "info", "--state", "s"]).contains(EMPTY_IT));
    let cosigner_seat = std::fs::read(root.join("s/seat.json")).unwrap();

    // A recovery is refused for both roles; the coordinator's before it reads
    // the backup (the file it names does not exist).
    for args in [
        &[
            "qr",
            "recover",
            "--as",
            "cosigner",
            "--state",
            "s2",
            "--old-state",
            "s",
            "--via",
            "via2",
            "--yes",
        ][..],
        &[
            "qr",
            "recover",
            "--as",
            "coordinator",
            "--network",
            "main",
            "--state",
            "c2",
            "--old-state",
            "restored",
            "--backup",
            "no-such-backup.zkfrost",
            "--via",
            "via2",
            "--yes",
        ],
    ] {
        let said = refused(&root, args);
        assert!(
            said.contains("a recovery creates a new FROST group") && said.contains("sign-local"),
            "{args:?}: {said}"
        );
    }
    assert_eq!(
        std::fs::read(root.join("s/seat.json")).unwrap(),
        cosigner_seat,
        "the co-signer's seat is untouched"
    );
    for name in ["s2", "c2", "restored", "via2"] {
        assert!(!root.join(name).exists(), "{name} was created");
    }

    // The sweep: the whole note, less the fee, to an ordinary address.
    let (network, fvk) = keys::parse_ufvk(&seat_field(&root.join("s"), "ufvk")).unwrap();
    assert_eq!(network, NetworkType::Main);
    let mut sweep = honest(&fvk, text_memo("sweep"));
    sweep.outputs[0].value = SPEND - fee(2);
    sweep.outputs.truncate(1);
    std::fs::write(
        root.join("sweep.pczt"),
        pczt_io::serialize(build(&fvk, sweep)).unwrap(),
    )
    .unwrap();
    for (seat, member) in [("s", 2), ("c", 1)] {
        let out = format!("swept-by-{seat}.pczt");
        let ran = Command::new(env!("CARGO_BIN_EXE_frost-zec"))
            .current_dir(&root)
            .args([
                "qr",
                "sign-local",
                "--state",
                seat,
                "--backup",
                "s/member3-backup.txt",
                "--pczt",
                "sweep.pczt",
                "--out",
                &out,
                "--yes",
            ])
            .output()
            .unwrap();
        assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        let shown = String::from_utf8_lossy(&ran.stdout);
        assert!(
            shown.contains(&format!("members {member} and 3")),
            "{shown}"
        );
        assert!(
            shown.contains(&check::amount(SPEND - fee(2), NetworkType::Main)),
            "{shown}"
        );
        assert!(shown.contains(EMPTY_IT), "{shown}");
        let signed = pczt_io::parse(&std::fs::read(root.join(&out)).unwrap()).unwrap();
        assert!(
            pczt_io::spends_to_sign(&signed).is_err(),
            "the sweep is signed from {seat}"
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}
