//! `frost-zec backup protect | open | words | from-words`: a member backup
//! string through both profiles and back, as a user would run them. Then
//! `backup file | restore | export --v2`: a member through the draft's
//! version 2 and back.

use std::fs;
use std::path::Path;
use std::process::Command;

use frost_zec::{backup, dkg, keys, signing};
use zcash_protocol::consensus::NetworkType;

fn frost_zec(args: &[&str]) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_frost-zec"))
        .args(args)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout).to_string()
        + &String::from_utf8_lossy(&output.stderr);
    (output.status.success(), text)
}

/// Runs `frost-zec` in `dir`, where `data/` holds a group's keys.
fn frost_zec_in(dir: &Path, args: &[&str]) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_frost-zec"))
        .current_dir(dir)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout).to_string()
        + &String::from_utf8_lossy(&output.stderr);
    (output.status.success(), text)
}

#[test]
fn a_member_through_both_profiles_and_back() {
    let root = std::env::temp_dir().join(format!("frost-zec-cli-backup-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let path = |name: &str| root.join(name).to_str().unwrap().to_string();

    let (key_packages, public_key_package) = dkg::run(3, 2).unwrap();
    let ak = signing::group_ak(&public_key_package).unwrap();
    let sk: [u8; 32] = rand::random();
    let fvk = keys::derive(&sk, &ak).unwrap().fvk;
    let ufvk = keys::ufvk(&fvk, NetworkType::Test).unwrap();
    let string = backup::Backup::new(key_packages.values().last().unwrap(), 3, &sk)
        .unwrap()
        .encode()
        .unwrap();
    fs::write(path("member3.txt"), format!("{string}\n")).unwrap();

    // Profile 1: protect, then open with the passphrase shown once.
    let (ok, out) = frost_zec(&[
        "backup",
        "protect",
        "--in",
        &path("member3.txt"),
        "--ufvk",
        &ufvk,
        "--birthday",
        "4600000",
        "--label",
        "test group",
        "--out",
        &path("member3.zkfrost"),
    ]);
    assert!(ok, "{out}");
    let passphrase = out
        .lines()
        .skip_while(|l| !l.starts_with("passphrase"))
        .find(|l| l.starts_with("  "))
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(passphrase.split_whitespace().count(), 12);
    assert!(
        !fs::read(path("member3.zkfrost"))
            .unwrap()
            .windows(7)
            .any(|w| w == b"zkfrost")
    );
    fs::write(path("passphrase.txt"), &passphrase).unwrap();
    let (ok, out) = frost_zec(&[
        "backup",
        "open",
        "--in",
        &path("member3.zkfrost"),
        "--passphrase-file",
        &path("passphrase.txt"),
        "--out",
        &path("opened.txt"),
    ]);
    assert!(ok, "{out}");
    assert!(
        out.contains("member 3, threshold 2 of 3, network Test"),
        "{out}"
    );
    assert!(out.contains("birthday height: 4600000"), "{out}");
    assert_eq!(
        fs::read_to_string(path("opened.txt")).unwrap().trim(),
        string
    );
    fs::write(path("wrong.txt"), "not the passphrase").unwrap();
    let (ok, _) = frost_zec(&[
        "backup",
        "open",
        "--in",
        &path("member3.zkfrost"),
        "--passphrase-file",
        &path("wrong.txt"),
    ]);
    assert!(!ok);

    // Profile 2: the words, numbered as printed, then back to the string.
    let (ok, out) = frost_zec(&["backup", "words", "--in", &path("member3.txt")]);
    assert!(ok, "{out}");
    let numbered: Vec<&str> = out
        .lines()
        .filter(|l| {
            l.trim_start()
                .split('.')
                .next()
                .is_some_and(|n| n.trim().parse::<u32>().is_ok())
        })
        .collect();
    assert_eq!(numbered.len(), 51, "{out}");
    fs::write(path("words.txt"), numbered.join("\n")).unwrap();
    let (ok, out) = frost_zec(&[
        "backup",
        "from-words",
        "--in",
        &path("words.txt"),
        "--ufvk",
        &ufvk,
        "--out",
        &path("from-words.txt"),
    ]);
    assert!(ok, "{out}");
    assert_eq!(
        fs::read_to_string(path("from-words.txt")).unwrap().trim(),
        string
    );

    // One word miscopied in the sk part: found with the viewing key.
    let mut words: Vec<String> = numbered
        .iter()
        .map(|l| l.split_whitespace().last().unwrap().to_string())
        .collect();
    words[45] = if words[45] == "zoo" {
        "abandon".into()
    } else {
        "zoo".into()
    };
    fs::write(path("miscopied.txt"), words.join(" ")).unwrap();
    let (ok, out) = frost_zec(&[
        "backup",
        "from-words",
        "--in",
        &path("miscopied.txt"),
        "--ufvk",
        &ufvk,
        "--out",
        &path("corrected.txt"),
    ]);
    if ok {
        assert!(out.contains("miscopied"), "{out}");
        assert_eq!(
            fs::read_to_string(path("corrected.txt")).unwrap().trim(),
            string
        );
    } else {
        // Rarely, two corrections fit: the tool says so rather than guess.
        assert!(out.contains("corrections of one word fit"), "{out}");
    }
    let (ok, _) = frost_zec(&["backup", "from-words", "--in", &path("miscopied.txt")]);
    assert!(
        !ok,
        "without the viewing key, a miscopied word is only reported"
    );
    let _ = Path::new(&root).exists() && fs::remove_dir_all(&root).is_ok();
}

/// The line that follows `label` in the tool's output, indented by two spaces.
fn shown_once(out: &str, label: &str) -> String {
    out.lines()
        .skip_while(|l| !l.starts_with(label))
        .find(|l| l.starts_with("  "))
        .unwrap()
        .trim()
        .to_string()
}

#[test]
fn a_member_through_a_version_2_backup_file_and_back() {
    let root = std::env::temp_dir().join(format!("frost-zec-cli-backup2-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let (group, other) = (root.join("group"), root.join("other"));
    fs::create_dir_all(&group).unwrap();
    fs::create_dir_all(&other).unwrap();
    for dir in [&group, &other] {
        let (ok, out) = frost_zec_in(dir, &["keygen", "--network", "test"]);
        assert!(ok, "{out}");
    }
    let key_file = group.join("data").join("participant-2.key");
    let original = fs::read(&key_file).unwrap();

    // A backup file for a new backup mnemonic, shown once.
    let (ok, out) = frost_zec_in(
        &group,
        &[
            "backup",
            "file",
            "--as",
            "2",
            "--birthday",
            "4600000",
            "--out",
            "member2-key.zbackup",
        ],
    );
    assert!(ok, "{out}");
    let words = shown_once(&out, "backup mnemonic");
    assert_eq!(words.split_whitespace().count(), 13);
    assert!(words.starts_with("zbackup "));
    fs::write(root.join("words.txt"), format!("{words}\n")).unwrap();
    let words_file = root.join("words.txt").to_str().unwrap().to_string();

    // An age file whose one stanza that gives the file key is post-quantum.
    let file = fs::read(group.join("member2-key.zbackup")).unwrap();
    assert!(file.starts_with(b"age-encryption.org/v1\n"));
    let header = String::from_utf8_lossy(&file[..file.len().min(4096)]).to_string();
    let stanzas: Vec<&str> = header.lines().filter(|l| l.starts_with("-> ")).collect();
    assert_eq!(
        stanzas
            .iter()
            .filter(|l| l.starts_with("-> mlkem768x25519 "))
            .count(),
        1
    );
    for known in ["-> X25519 ", "-> scrypt ", "-> ssh-", "-> piv-p256 "] {
        assert!(!stanzas.iter().any(|l| l.starts_with(known)), "{header}");
    }
    // The member is inside, not next to it.
    assert!(!file.windows(7).any(|w| w == b"zkfrost"));

    // The stored key is lost: the file and the words put it back, the same
    // bytes as before, after the checks against the group in data/.
    fs::write(&key_file, "00").unwrap();
    let restore = [
        "backup",
        "restore",
        "--in",
        "member2-key.zbackup",
        "--mnemonic-file",
        &words_file,
        "--save",
    ];
    let (ok, out) = frost_zec_in(&group, &restore);
    assert!(ok, "{out}");
    assert!(
        out.contains("member 2, threshold 2 of 3, network Test"),
        "{out}"
    );
    assert!(out.contains("birthday height: 4600000"), "{out}");
    assert!(out.contains("matches the group commitment"), "{out}");
    assert!(out.contains("saved as participant 2"), "{out}");
    assert_eq!(fs::read(&key_file).unwrap(), original);

    // Another group refuses it, and keeps its own key.
    let other_key = other.join("data").join("participant-2.key");
    let before = fs::read(&other_key).unwrap();
    fs::copy(
        group.join("member2-key.zbackup"),
        other.join("member2-key.zbackup"),
    )
    .unwrap();
    let (ok, out) = frost_zec_in(&other, &restore);
    assert!(!ok && out.contains("belongs to another group"), "{out}");
    assert_eq!(fs::read(&other_key).unwrap(), before);

    // Other words do not open it, and a miscopied word is told apart.
    let zero = "zbackup abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    fs::write(root.join("zero.txt"), zero).unwrap();
    let (ok, out) = frost_zec_in(
        &group,
        &[
            "backup",
            "restore",
            "--in",
            "member2-key.zbackup",
            "--mnemonic-file",
            root.join("zero.txt").to_str().unwrap(),
        ],
    );
    assert!(
        !ok && out.contains("does not open the backup file"),
        "{out}"
    );
    let mut miscopied: Vec<&str> = words.split_whitespace().collect();
    miscopied[5] = if miscopied[5] == "zoo" { "zone" } else { "zoo" };
    fs::write(root.join("miscopied.txt"), miscopied.join(" ")).unwrap();
    let (ok, out) = frost_zec_in(
        &group,
        &[
            "backup",
            "restore",
            "--in",
            "member2-key.zbackup",
            "--mnemonic-file",
            root.join("miscopied.txt").to_str().unwrap(),
        ],
    );
    // One time in 16 the checksum fits a changed word: the file still stays shut.
    assert!(
        !ok && (out.contains("a word is wrong") || out.contains("does not open the backup file")),
        "{out}"
    );

    // A damaged file is refused: one flipped bit in what is encrypted.
    let mut damaged = file.clone();
    let last = damaged.len() - 20;
    damaged[last] ^= 1;
    fs::write(group.join("damaged.zbackup"), &damaged).unwrap();
    let (ok, out) = frost_zec_in(
        &group,
        &[
            "backup",
            "restore",
            "--in",
            "damaged.zbackup",
            "--mnemonic-file",
            &words_file,
        ],
    );
    assert!(!ok && out.contains("damaged"), "{out}");

    // The text form, for the same mnemonic: `backup open` reads it too.
    let (ok, out) = frost_zec_in(
        &group,
        &[
            "backup",
            "file",
            "--as",
            "2",
            "--mnemonic-file",
            &words_file,
            "--text",
            "--out",
            "member2-text-key.zbackup",
        ],
    );
    assert!(ok && !out.contains("zbackup "), "{out}");
    let text = fs::read_to_string(group.join("member2-text-key.zbackup")).unwrap();
    assert!(text.starts_with("-----BEGIN AGE ENCRYPTED FILE-----\n"));
    assert!(text.ends_with("-----END AGE ENCRYPTED FILE-----\n"));
    let (ok, out) = frost_zec_in(
        &group,
        &[
            "backup",
            "open",
            "--in",
            "member2-text-key.zbackup",
            "--mnemonic-file",
            &words_file,
        ],
    );
    assert!(ok, "{out}");
    assert!(out.contains("member 2, threshold 2 of 3"), "{out}");
    assert!(out.contains("birthday height: unknown"), "{out}");
    // An existing file is never replaced.
    let (ok, out) = frost_zec_in(
        &group,
        &[
            "backup",
            "file",
            "--as",
            "2",
            "--out",
            "member2-key.zbackup",
        ],
    );
    assert!(!ok && out.contains("exists already"), "{out}");

    // A version 2 string restores without the viewing key, and says that it
    // carries nothing to check the share against.
    let (ok, out) = frost_zec_in(&group, &["backup", "export", "--as", "3", "--v2"]);
    assert!(ok, "{out}");
    let string = out.lines().find(|l| l.starts_with("zkfrost1")).unwrap();
    assert_eq!(string.len(), 186);
    fs::write(group.join("member3.txt"), format!("{string}\n")).unwrap();
    let (ok, out) = frost_zec_in(&group, &["backup", "restore", "--in", "member3.txt"]);
    assert!(ok, "{out}");
    assert!(
        out.contains("member 3, threshold 2 of 3, network Test"),
        "{out}"
    );
    assert!(out.contains("no group commitment"), "{out}");
    let (ok, out) = frost_zec_in(
        &group,
        &[
            "backup",
            "restore",
            "--in",
            "member3.txt",
            "--network",
            "main",
        ],
    );
    assert!(!ok && out.contains("is for Testnet"), "{out}");
    let (ok, out) = frost_zec_in(
        &group,
        &["backup", "restore", "--in", "member3.txt", "--save"],
    );
    assert!(ok && out.contains("saved as participant 3"), "{out}");

    let _ = Path::new(&root).exists() && fs::remove_dir_all(&root).is_ok();
}
