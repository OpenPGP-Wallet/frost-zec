//! The `frost-zec qr` commands as two separate processes, a coordinator and a
//! co-signer, exchanging UR text files: pairing, key generation, then a
//! signing session over a real PCZT.

mod common;

use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use common::*;
use frost_zec::{keys, pczt_io};

fn frost_zec(args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_frost-zec"))
        .args(args)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

/// [`frost_zec`] with what it prints kept in `log`: what the user would read.
fn frost_zec_logged(args: &[&str], log: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_frost-zec"))
        .args(args)
        .stdout(std::fs::File::create(log).unwrap())
        .spawn()
        .unwrap()
}

/// Waits for both processes, at most a minute, and requires success.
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

/// Waits for each process, at most a minute, and returns whether it succeeded.
fn outcomes(children: Vec<Child>) -> Vec<bool> {
    let deadline = Instant::now() + Duration::from_secs(60);
    children
        .into_iter()
        .map(|mut child| {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status.success();
                }
                if Instant::now() > deadline {
                    let _ = child.kill();
                    panic!("a frost-zec process hung");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })
        .collect()
}

fn seat_field(dir: &Path, field: &str) -> String {
    let seat: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("seat.json")).unwrap()).unwrap();
    seat[field].as_str().unwrap().to_string()
}

#[test]
fn two_processes_pair_generate_keys_and_sign() {
    let root = std::env::temp_dir().join(format!("frost-zec-cli-qr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (via, c, s) = (
        root.join("via"),
        root.join("coordinator"),
        root.join("cosigner"),
    );
    let (via, c, s) = (
        via.to_str().unwrap(),
        c.to_str().unwrap(),
        s.to_str().unwrap(),
    );

    wait(vec![
        frost_zec(&[
            "qr",
            "setup",
            "--as",
            "coordinator",
            "--network",
            "test",
            "--state",
            c,
            "--via",
            via,
            "--yes",
        ]),
        frost_zec(&[
            "qr",
            "setup",
            "--as",
            "cosigner",
            "--network",
            "test",
            "--state",
            s,
            "--via",
            via,
            "--yes",
        ]),
    ]);
    let address = seat_field(Path::new(c), "address");
    assert_eq!(address, seat_field(Path::new(s), "address"));
    // Member 3 is encrypted at once; no bare string is left.
    assert!(Path::new(s).join("member3-backup.zkfrost").exists());
    assert!(!Path::new(s).join("member3-backup.txt").exists());
    let file = std::fs::read(Path::new(s).join("member3-backup.zkfrost")).unwrap();
    assert!(file.starts_with(b"ZKFROSTB"));
    assert!(!file.windows(8).any(|w| w == b"zkfrost1"));

    // The co-signer can show its acknowledgement again; a coordinator cannot.
    let ack = Path::new(via).join("6-cosigner-done.ur");
    let _ = std::fs::remove_file(&ack);
    wait(vec![frost_zec(&["qr", "done", "--state", s, "--via", via])]);
    assert!(ack.exists());
    let status = Command::new(env!("CARGO_BIN_EXE_frost-zec"))
        .args(["qr", "done", "--state", c, "--via", via])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
    let _ = std::fs::remove_file(&ack);

    // New groups are refused on Mainnet, but a Mainnet group created before
    // still signs: from here on, both seats are Mainnet seats as an earlier
    // release wrote them.
    as_mainnet(&Path::new(c).join("seat.json"));
    as_mainnet(&Path::new(s).join("seat.json"));

    let (_, fvk) = keys::parse_ufvk(&seat_field(Path::new(c), "ufvk")).unwrap();
    let pczt = pczt_io::serialize(build(&fvk, honest(&fvk, text_memo("rent")))).unwrap();
    let (input, output) = (root.join("unsigned.pczt"), root.join("signed.pczt"));
    std::fs::write(&input, pczt).unwrap();
    wait(vec![
        frost_zec(&[
            "qr", "sign", "--as", "cosigner", "--state", s, "--via", via, "--yes",
        ]),
        frost_zec(&[
            "qr",
            "sign",
            "--as",
            "coordinator",
            "--state",
            c,
            "--via",
            via,
            "--pczt",
            input.to_str().unwrap(),
            "--out",
            output.to_str().unwrap(),
        ]),
    ]);
    let signed = pczt_io::parse(&std::fs::read(&output).unwrap()).unwrap();
    assert!(
        pczt_io::spends_to_sign(&signed).is_err(),
        "every spend is signed"
    );

    // With a standing policy the payment breaks, the co-signer refuses without
    // asking: it sends the refusal and succeeds, the coordinator gets no
    // signature.
    let policy = root.join("policy.json");
    std::fs::write(&policy, r#"{"network": "main", "per_payment_cap_zat": 1}"#).unwrap();
    let refused = root.join("refused.pczt");
    let said = root.join("coordinator-stderr.txt");
    let finished = outcomes(vec![
        frost_zec(&[
            "qr",
            "sign",
            "--as",
            "cosigner",
            "--state",
            s,
            "--via",
            via,
            "--policy",
            policy.to_str().unwrap(),
        ]),
        Command::new(env!("CARGO_BIN_EXE_frost-zec"))
            .args([
                "qr",
                "sign",
                "--as",
                "coordinator",
                "--state",
                c,
                "--via",
                via,
                "--pczt",
                input.to_str().unwrap(),
                "--out",
                refused.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::fs::File::create(&said).unwrap())
            .spawn()
            .unwrap(),
    ]);
    assert_eq!(
        finished,
        vec![true, false],
        "co-signer refuses, coordinator fails"
    );
    assert!(!refused.exists(), "no signed PCZT after a refusal");
    // Refused by the policy, not declined at a prompt nobody answered.
    let said = std::fs::read_to_string(&said).unwrap();
    assert!(said.contains("policy"), "{said}");

    // A policy written for another network stops the co-signer as it loads,
    // before it reads any request.
    let testnet = root.join("testnet-policy.json");
    std::fs::write(&testnet, r#"{"network": "test", "per_payment_cap_zat": 1}"#).unwrap();
    let said = root.join("cosigner-stderr.txt");
    let finished = outcomes(vec![
        Command::new(env!("CARGO_BIN_EXE_frost-zec"))
            .args([
                "qr",
                "sign",
                "--as",
                "cosigner",
                "--state",
                s,
                "--via",
                via,
                "--policy",
                testnet.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::fs::File::create(&said).unwrap())
            .spawn()
            .unwrap(),
    ]);
    assert_eq!(finished, vec![false], "the co-signer stops at load");
    let said = std::fs::read_to_string(&said).unwrap();
    assert!(said.contains("network"), "{said}");
    let _ = std::fs::remove_dir_all(&root);
}

/// Runs `frost-zec` to the end and returns its standard output.
fn run(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_frost-zec"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).to_string()
}

/// The coordinator is lost (spec § 7.2): a new one restores member 3 from a
/// backup file, pairs with the co-signer, checks the old group it describes,
/// and the two create a new account. The old account is then swept to the
/// new one, signed by the restored member 3 and the co-signer's member 2. On
/// testnet: a recovery creates a new group, which is refused on Mainnet.
#[test]
fn a_lost_coordinator_is_replaced_and_the_old_account_swept() {
    let root = std::env::temp_dir().join(format!("frost-zec-cli-recover-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    // The co-signer's output is logged under it before either process creates it.
    std::fs::create_dir_all(&root).unwrap();
    let dir = |name: &str| root.join(name).to_str().unwrap().to_string();
    let (via, c, s) = (dir("via"), dir("coordinator"), dir("cosigner"));

    // The old account.
    wait(vec![
        frost_zec(&[
            "qr",
            "setup",
            "--as",
            "coordinator",
            "--network",
            "test",
            "--state",
            &c,
            "--via",
            &via,
            "--yes",
        ]),
        frost_zec_logged(
            &[
                "qr",
                "setup",
                "--as",
                "cosigner",
                "--network",
                "test",
                "--state",
                &s,
                "--via",
                &via,
                "--yes",
            ],
            &root.join("cosigner-setup.log"),
        ),
    ]);
    let old_address = seat_field(Path::new(&c), "address");
    let old_ufvk = seat_field(Path::new(&s), "ufvk");
    let old_pairing = seat_field(Path::new(&s), "pairing");

    // Without --backup-plain the co-signer writes member 3 as a profile 1 file
    // under a passphrase it generates and shows once (spec § 7.1).
    let log = std::fs::read_to_string(root.join("cosigner-setup.log")).unwrap();
    let passphrase = log
        .lines()
        .skip_while(|l| !l.contains("shown only now"))
        .skip(1)
        .find(|l| !l.trim().is_empty())
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(passphrase.split(' ').count(), 12);
    std::fs::write(dir("passphrase.txt"), passphrase).unwrap();
    std::fs::copy(
        format!("{s}/member3-backup.zkfrost"),
        dir("member3.zkfrost"),
    )
    .unwrap();

    // The coordinator is lost: a new one recovers with the co-signer.
    let (via2, c2, c_old, s2) = (
        dir("via2"),
        dir("coordinator2"),
        dir("restored"),
        dir("cosigner2"),
    );
    wait(vec![
        frost_zec(&[
            "qr",
            "recover",
            "--as",
            "coordinator",
            "--network",
            "test",
            "--state",
            &c2,
            "--old-state",
            &c_old,
            "--backup",
            &dir("member3.zkfrost"),
            "--passphrase-file",
            &dir("passphrase.txt"),
            "--via",
            &via2,
            "--yes",
        ]),
        frost_zec(&[
            "qr",
            "recover",
            "--as",
            "cosigner",
            "--state",
            &s2,
            "--old-state",
            &s,
            "--via",
            &via2,
            "--yes",
        ]),
    ]);
    let new_address = seat_field(Path::new(&c2), "address");
    assert_eq!(new_address, seat_field(Path::new(&s2), "address"));
    assert_ne!(new_address, old_address);
    assert_eq!(seat_field(Path::new(&c_old), "address"), old_address);
    assert_ne!(
        seat_field(Path::new(&s), "pairing"),
        old_pairing,
        "the co-signer forgot the lost device's pairing"
    );

    // The sweep: the old account's note, less the fee, to the new account.
    let (_, old_fvk) = keys::parse_ufvk(&old_ufvk).unwrap();
    let (_, new_fvk) = keys::parse_ufvk(&seat_field(Path::new(&c2), "ufvk")).unwrap();
    let mut sweep = honest(&old_fvk, text_memo("sweep"));
    sweep.outputs[0].to = new_fvk.address_at(0u32, orchard::keys::Scope::External);
    sweep.outputs[0].value = SPEND - fee(2);
    sweep.outputs.truncate(1);
    let pczt = pczt_io::serialize(build(&old_fvk, on_testnet(sweep))).unwrap();
    let (input, output) = (root.join("sweep.pczt"), root.join("swept.pczt"));
    std::fs::write(&input, pczt).unwrap();
    let sign_old = |input: &Path, output: &Path, log: &Path| {
        wait(vec![
            frost_zec_logged(
                &[
                    "qr", "sign", "--as", "cosigner", "--state", &s, "--via", &via2, "--yes",
                ],
                log,
            ),
            frost_zec(&[
                "qr",
                "sign",
                "--as",
                "coordinator",
                "--state",
                &c_old,
                "--via",
                &via2,
                "--pczt",
                input.to_str().unwrap(),
                "--out",
                output.to_str().unwrap(),
            ]),
        ]);
        std::fs::read_to_string(log).unwrap()
    };
    let shown = sign_old(&input, &output, &root.join("sweep.log"));
    let signed = pczt_io::parse(&std::fs::read(&output).unwrap()).unwrap();
    assert!(
        pczt_io::spends_to_sign(&signed).is_err(),
        "the sweep is signed"
    );
    assert!(
        shown.contains("every payment goes to the new account set up in the recovery")
            && !shown.contains("WARNING: this account was recovered"),
        "{shown}"
    );

    // A coordinator that sends the old funds elsewhere is flagged before the
    // user approves.
    let elsewhere = honest(&old_fvk, text_memo("not the sweep"));
    let (input, output) = (
        root.join("elsewhere.pczt"),
        root.join("elsewhere-signed.pczt"),
    );
    std::fs::write(
        &input,
        pczt_io::serialize(build(&old_fvk, on_testnet(elsewhere))).unwrap(),
    )
    .unwrap();
    let shown = sign_old(&input, &output, &root.join("elsewhere.log"));
    assert!(
        shown.contains("WARNING: this account was recovered") && shown.contains(&new_address),
        "{shown}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The co-signer is lost (spec § 7.2): the coordinator restores member 3 and
/// signs the sweep with members 1 and 3 itself, after the usual checks. A
/// backup string from another group is refused.
#[test]
fn a_lost_cosigner_is_replaced_by_member_3_on_the_coordinator() {
    let root = std::env::temp_dir().join(format!("frost-zec-cli-local-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dir = |name: &str| root.join(name).to_str().unwrap().to_string();
    let setup = |c: &str, s: &str, via: &str| {
        wait(vec![
            frost_zec(&[
                "qr",
                "setup",
                "--as",
                "coordinator",
                "--network",
                "test",
                "--state",
                c,
                "--via",
                via,
                "--yes",
            ]),
            frost_zec(&[
                "qr",
                "setup",
                "--as",
                "cosigner",
                "--network",
                "test",
                "--state",
                s,
                "--via",
                via,
                "--yes",
                "--backup-plain",
            ]),
        ]);
    };
    let (c, s) = (dir("coordinator"), dir("cosigner"));
    setup(&c, &s, &dir("via"));

    let (_, fvk) = keys::parse_ufvk(&seat_field(Path::new(&c), "ufvk")).unwrap();
    let mut sweep = honest(&fvk, text_memo("sweep"));
    sweep.outputs[0].value = SPEND - fee(2);
    sweep.outputs.truncate(1);
    let input = root.join("sweep.pczt");
    std::fs::write(
        &input,
        pczt_io::serialize(build(&fvk, on_testnet(sweep))).unwrap(),
    )
    .unwrap();
    let output = root.join("swept.pczt");
    run(&[
        "qr",
        "sign-local",
        "--state",
        &c,
        "--backup",
        &format!("{s}/member3-backup.txt"),
        "--pczt",
        input.to_str().unwrap(),
        "--out",
        output.to_str().unwrap(),
        "--yes",
    ]);
    let signed = pczt_io::parse(&std::fs::read(&output).unwrap()).unwrap();
    assert!(
        pczt_io::spends_to_sign(&signed).is_err(),
        "the sweep is signed"
    );

    // Another group's member 3 is refused before anything is signed.
    let (c2, s2) = (dir("coordinator2"), dir("cosigner2"));
    setup(&c2, &s2, &dir("via2"));
    let refused = Command::new(env!("CARGO_BIN_EXE_frost-zec"))
        .args([
            "qr",
            "sign-local",
            "--state",
            &c,
            "--backup",
            &format!("{s2}/member3-backup.txt"),
            "--pczt",
            input.to_str().unwrap(),
            "--out",
            root.join("never.pczt").to_str().unwrap(),
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(!root.join("never.pczt").exists());
    let _ = std::fs::remove_dir_all(&root);
}

/// `--backup-plain` writes member 3 unencrypted, so it is refused on Mainnet
/// before any pairing starts (spec § 7.1: a setup file is encrypted under a
/// generated passphrase).
#[test]
fn a_plain_backup_is_refused_on_mainnet() {
    let root = std::env::temp_dir().join(format!("frost-zec-plain-main-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let state = root.join("cosigner");
    let mut child = Command::new(env!("CARGO_BIN_EXE_frost-zec"))
        .args([
            "qr",
            "setup",
            "--as",
            "cosigner",
            "--network",
            "main",
            "--backup-plain",
            "--state",
            state.to_str().unwrap(),
            "--via",
            root.join("exchange").to_str().unwrap(),
            "--yes",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Refused before pairing: it ends at once instead of waiting for a peer.
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("--backup-plain on Mainnet was not refused: the co-signer waited to pair");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut stderr).unwrap();
    assert!(!status.success());
    assert!(stderr.contains("test networks only"), "{stderr}");
    assert!(!state.join("member3-backup.txt").exists());
    let _ = std::fs::remove_dir_all(&root);
}
