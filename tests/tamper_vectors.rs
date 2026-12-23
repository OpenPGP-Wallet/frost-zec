//! Shared tamper cases: `vectors/tamper/`, in the format of docs/spec.md § 8.2.
//!
//! `every_case_passes` runs each case against this co-signer's checks, as any
//! signer's runner would: the accepted PCZT must be accepted and show exactly
//! the approved payments, and the refused one must be refused with one of the
//! case's classes (this co-signer's errors are mapped to classes below). A
//! payment shown that differs from the approved one counts as a `payment`
//! refusal: the user, comparing, refuses it.
//!
//! `write_cases` (ignored) builds the cases again with the PCZT factory of
//! tests/common:
//!
//!     cargo test --test tamper_vectors write_cases -- --ignored
//!
//! With `TAMPER_CASE=<id>` it writes that case only.
//!
//! PCZTs are randomized, so writing them again changes every file: do it only
//! when a case changes. A new case goes to the maintainers listed in
//! frost-zec#7 first, through private vulnerability reporting.
//!
//! The sequence cases (`sighash` and `equivocation`) are written by
//! `write_sequence_cases` and run by `every_sequence_case_passes`, further
//! down.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use common::*;
use frost_zec::cosigning::{self, Member, Reply, Request, SESSION_ID_SIZE};
use frost_zec::{check, dkg, keys, pczt_io, signing};
use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use pczt::Pczt;
use reddsa::frost::redpallas::keys::{KeyPackage, PublicKeyPackage, SigningShare, VerifyingShare};
use reddsa::frost::redpallas::round1::{SigningCommitments, SigningNonces};
use reddsa::frost::redpallas::round2::SignatureShare;
use reddsa::frost::redpallas::{Identifier, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zcash_protocol::consensus::NetworkType;
use zcash_protocol::memo::MemoBytes;

const DIR: &str = "vectors/tamper";
/// Time of Mainnet block 3,550,000, the height the factory targets
/// (lightwalletd, GetBlock).
const CLOCK: u64 = 1_794_101_577;
/// A height after ZIP 2009's lower fee starts on Mainnet (3,590,000), and its
/// expected time: block 3,558,933 was mined at 1,794,325,164, then one block
/// every 25 seconds (ZIP 218).
const LATER_HEIGHT: u32 = 3_600_000;
const LATER_CLOCK: u64 = 1_794_325_164 + (3_600_000 - 3_558_933) * 25;
const MEMO: &str = "invoice 42";

fn group() -> FullViewingKey {
    FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap())
}

/// The receiver paid, encoded on its own as a unified address.
fn paid() -> String {
    keys::encode_address(
        &stranger().address_at(0u32, Scope::External),
        NetworkType::Main,
    )
    .unwrap()
}

struct Payment {
    address: String,
    amount: u64,
    memo: Option<&'static str>,
}

fn usual() -> Vec<Payment> {
    vec![Payment {
        address: paid(),
        amount: PAYMENT,
        memo: Some(MEMO),
    }]
}

struct Case {
    id: &'static str,
    description: &'static str,
    changed: &'static str,
    class: &'static [&'static str],
    fee_rule: Option<&'static str>,
    part: Option<&'static str>,
    height: u32,
    clock: u64,
    approved: Vec<Payment>,
    accepted: Pczt,
    refused: Option<Pczt>,
}

impl Case {
    fn new(id: &'static str, class: &'static [&'static str], accepted: Pczt) -> Case {
        Case {
            id,
            description: "",
            changed: "",
            class,
            fee_rule: None,
            part: None,
            height: HEIGHT,
            clock: CLOCK,
            approved: usual(),
            accepted,
            refused: None,
        }
    }
    fn refused(mut self, refused: Pczt, changed: &'static str) -> Case {
        self.refused = Some(refused);
        self.changed = changed;
        self
    }
    fn about(mut self, description: &'static str) -> Case {
        self.description = description;
        self
    }
}

fn honest_tx() -> Tx {
    honest(&group(), text_memo(MEMO))
}

fn built(tx: Tx) -> Pczt {
    build(&group(), tx)
}

/// A payment of the whole note less the fee: no change, so the builder pads
/// the second output itself.
fn no_change(tx: &mut Tx) {
    tx.outputs[0].value = SPEND - fee(2);
    tx.outputs.truncate(1);
}

fn cases() -> Vec<Case> {
    let honest = || built(honest_tx());
    let mut cases = Vec::new();

    cases.push(
        Case::new("payment-without-outgoing-key", &["unreadable-output"], honest())
            .refused(
                {
                    let mut tx = honest_tx();
                    tx.outputs[0].ovk = Ovk::Without;
                    built(tx)
                },
                "payment output encrypted with no outgoing viewing key",
            )
            .about("The payment is encrypted without the group's outgoing viewing key, so the co-signer cannot read back what it would sign."),
    );

    let accepted = honest();
    let garbled = garble_ciphertext(&accepted, PAYMENT);
    cases.push(
        Case::new("payment-ciphertext-garbled", &["unreadable-output"], accepted)
            .refused(garbled, "one byte of the payment's note ciphertext flipped")
            .about("The payment's note commitment still matches, but its ciphertext does not decrypt: the recipient would never find the funds."),
    );

    let accepted = {
        let mut tx = honest_tx();
        tx.outputs[1].ovk = Ovk::Without;
        built(tx)
    };
    let garbled = garble_ciphertext(&accepted, SPEND - PAYMENT - fee(2));
    cases.push(
        Case::new("change-ciphertext-garbled", &["unreadable-output"], accepted)
            .refused(garbled, "one byte of the change's note ciphertext flipped")
            .about("The change's ciphertext does not decrypt with the group's incoming viewing key: the group would never find its change."),
    );

    cases.push(
        Case::new("orchard-bundle-payout", &["foreign-pool"], honest())
            .refused(
                {
                    let mut tx = honest_tx();
                    tx.outputs[1].value = SPEND - PAYMENT - 3_000 - fee(4);
                    tx.orchard_payment =
                        Some((stranger().address_at(5u32, Scope::External), 3_000));
                    built(tx)
                },
                "3,000 zatoshis of the change paid to a stranger through an Orchard bundle",
            )
            .about("Value spent from the group's Ironwood notes leaves through an Orchard bundle. A signer that only decodes Ironwood would show it as fee."),
    );

    cases.push(
        Case::new("foreign-note", &["foreign-spend"], honest())
            .refused(
                {
                    let mut tx = honest_tx();
                    tx.owner = stranger();
                    built(tx)
                },
                "the spent note belongs to another wallet",
            )
            .about("The note spent is not the group's: its nullifier and randomized key do not follow from the group's viewing key."),
    );

    cases.push(
        Case::new("io-finalizer-skipped", &["structure"], honest())
            .refused(
                {
                    let mut tx = honest_tx();
                    tx.finalize = false;
                    built(tx)
                },
                "the IO Finalizer was not run",
            )
            .about(
                "The dummy spend is unsigned and its spending key is still in the PCZT (ZIP 374).",
            ),
    );

    let accepted = honest();
    let zeroed = zero_randomizer(&accepted, &group(), SPEND);
    cases.push(
        Case::new("zero-randomizer", &["structure"], accepted)
            .refused(zeroed, "the spend's randomizer set to zero and its rk to the group key")
            .about("A zero randomizer puts the group's key itself on chain as rk, so every such spend can be linked."),
    );

    let mut case = Case::new("fee-above-zip-317", &["fee"], honest())
        .refused(
            {
                let mut tx = honest_tx();
                tx.outputs[1].value -= 50_000;
                tx.fee = Some(fee(2) + 50_000);
                built(tx)
            },
            "change lowered by 50,000 zatoshis; fee raised by as much",
        )
        .about("The fee shown is true, but above ZIP 317 for the two actions the payment needs.");
    case.fee_rule = Some("zip317");
    cases.push(case);

    let mut case = Case::new("zero-value-padding", &["padding", "fee"], honest())
        .refused(
            {
                let mut tx = honest_tx();
                tx.outputs[1].value = SPEND - PAYMENT - fee(3);
                tx.outputs.push(zero_value_output(
                    stranger().address_at(3u32, Scope::External),
                    Ovk::Without,
                ));
                built(tx)
            },
            "a zero-value output added, its ZIP 317 fee taken from the change",
        )
        .about("The fee is ZIP 317's for three actions, but the payment needs two: only the action count shows the padding.");
    case.fee_rule = Some("zip317");
    cases.push(case);

    let accepted = {
        let mut tx = honest_tx();
        no_change(&mut tx);
        built(tx)
    };
    let mut case = Case::new("zero-value-note-to-stranger", &["hidden-output"], accepted)
        .refused(
            {
                let mut tx = honest_tx();
                tx.outputs[0].value = SPEND - fee(2);
                tx.outputs[1] = zero_value_output(
                    stranger().address_at(3u32, Scope::External),
                    Ovk::External,
                );
                built(tx)
            },
            "the builder's padding output replaced by a zero-value note to a stranger",
        )
        .about("A payment with no change leaves one output to padding. A zero-value note to a stranger there lands on chain with a memo the user never saw.");
    case.approved[0].amount = SPEND - fee(2);
    cases.push(case);

    cases.push(
        Case::new("expiry-far-ahead", &["expiry"], honest())
            .refused(
                {
                    let mut tx = honest_tx();
                    tx.expiry = Some(499_999_999);
                    built(tx)
                },
                "expiry height set to 499,999,999",
            )
            .about("A coordinator holding a signature with a far expiry could broadcast it much later, after the user approved the same payment again."),
    );

    cases.push(
        Case::new("change-to-a-stranger", &["change", "payment"], honest())
            .refused(
                {
                    let mut tx = honest_tx();
                    tx.outputs[1].to = stranger().address_at(7u32, Scope::External);
                    tx.outputs[1].ovk = Ovk::Internal;
                    built(tx)
                },
                "the change output paid to a stranger's receiver, encrypted with the group's internal outgoing viewing key as change is",
            )
            .about("The change keeps its value and is encrypted the way change is, but its receiver is not one of the group's own addresses. A signer that takes the second output to be change without checking its receiver would let the coordinator keep it."),
    );

    let paid_receiver = stranger().address_at(0u32, Scope::External);
    let invoice = invoice_address(&paid_receiver, NetworkType::Main);
    let accepted = named(honest(), PAYMENT, &invoice);
    let attacker = invoice_address(
        &stranger().address_at(5u32, Scope::External),
        NetworkType::Main,
    );
    let swapped = named(accepted.clone(), PAYMENT, &attacker);
    let mut case = Case::new("user-address-not-the-one-paid", &["payment"], accepted)
        .refused(swapped, "user_address names another unified address")
        .about("The address the user is shown (user_address) does not hold the receiver paid: the user would approve a payment to an address they recognize while the funds go elsewhere.");
    case.approved[0].address = invoice.clone();
    case.part = Some("recipient");
    cases.push(case);

    let accepted = named(honest(), PAYMENT, &invoice);
    let other_network = named(
        accepted.clone(),
        PAYMENT,
        &invoice_address(&paid_receiver, NetworkType::Test),
    );
    let mut case = Case::new("user-address-other-network", &["payment"], accepted)
        .refused(
            other_network,
            "user_address is the same receiver encoded for testnet",
        )
        .about("The address shown is on another network than the group's.");
    case.approved[0].address = invoice;
    case.part = Some("recipient");
    cases.push(case);

    // Accepted only: a signer must not refuse these.
    let mut case = Case::new(
        "fee-at-zip-2009-rate",
        &["fee"],
        built({
            let mut tx = honest_tx();
            tx.height = Some(LATER_HEIGHT);
            tx.outputs[1].value = SPEND - PAYMENT - 2_000;
            tx.fee = Some(2_000);
            tx
        }),
    )
    .about(
        "The fee is ZIP 2009's, 1,000 zatoshis per action, at a height after it starts on Mainnet.",
    );
    case.fee_rule = Some("zip2009");
    case.height = LATER_HEIGHT;
    case.clock = LATER_CLOCK;
    cases.push(case);

    cases.push(
        Case::new(
            "change-without-outgoing-key",
            &["unreadable-output"],
            built({
                let mut tx = honest_tx();
                tx.outputs[1].ovk = Ovk::Without;
                tx
            }),
        )
        .about("zcash_client_backend encrypts change with no outgoing viewing key by default; the group reads it with its incoming viewing key."),
    );

    let mut case = Case::new(
        "zero-value-note-to-the-group",
        &["hidden-output"],
        built({
            let mut tx = honest_tx();
            tx.outputs[0].value = SPEND - fee(2);
            tx.outputs[1] =
                zero_value_output(group().address_at(0u32, Scope::Internal), Ovk::Internal);
            tx
        }),
    )
    .about("A zero-value note to the group itself moves nothing; it is shown with its memo, not refused.");
    case.approved[0].amount = SPEND - fee(2);
    cases.push(case);

    let mut case = Case::new(
        "two-spends",
        &["padding", "fee"],
        built(two_spends(&group(), text_memo(MEMO))),
    )
    .about("Two of the group's notes pay one payment and its change: two actions, the fee ZIP 317's for two.");
    case.fee_rule = Some("zip317");
    cases.push(case);

    cases
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
#[ignore = "writes vectors/tamper again, with new random PCZTs"]
fn write_cases() {
    let ufvk = keys::ufvk(&group(), NetworkType::Main).unwrap();
    let own = keys::address(&group(), NetworkType::Main).unwrap();
    // TAMPER_CASE=<id> writes that case only, so the others keep their bytes.
    let only = std::env::var("TAMPER_CASE").ok();
    for case in cases() {
        if only.as_deref().is_some_and(|id| id != case.id) {
            continue;
        }
        let dir = Path::new(DIR).join(case.id);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let accepted = pczt_io::serialize(case.accepted.clone()).unwrap();
        fs::write(dir.join("accepted.pczt"), &accepted).unwrap();
        let mut value = json!({
            "id": case.id,
            "format": 1,
            "description": case.description,
            "class": case.class,
            "network": "main",
            "height": case.height,
            "clock": case.clock,
            "group": { "ufvk": ufvk, "own_addresses": [own] },
            "approved": {
                "payments": case.approved.iter().map(|p| {
                    let mut payment = json!({ "address": p.address, "amount": p.amount });
                    if let Some(memo) = p.memo {
                        payment["memo"] = json!(memo);
                    }
                    payment
                }).collect::<Vec<_>>(),
            },
            "accepted": {
                "sha256": sha256(&accepted),
                "sighash": hex::encode(pczt_io::sighash(&case.accepted, NetworkType::Main).unwrap()),
            },
        });
        if let Some(fee_rule) = case.fee_rule {
            value["fee_rule"] = json!(fee_rule);
        }
        if let Some(part) = case.part {
            value["part"] = json!(part);
        }
        if let Some(refused) = case.refused {
            let refused = pczt_io::serialize(refused).unwrap();
            fs::write(dir.join("refused.pczt"), &refused).unwrap();
            value["changed"] = json!(case.changed);
            value["refused"] = json!({ "sha256": sha256(&refused) });
        }
        let mut text = serde_json::to_string_pretty(&value).unwrap();
        text.push('\n');
        fs::write(dir.join("case.json"), text).unwrap();
    }
}

/// This co-signer's errors, mapped to the shared refusal classes. An error
/// that maps to nothing fails the run: every refusal must have a class.
fn class_of(error: &str) -> &'static str {
    const MAP: [(&str, &str); 14] = [
        ("does not decode", "foreign-pool"),
        ("spent note", "foreign-spend"),
        ("outgoing viewing key", "unreadable-output"),
        ("cannot decrypt", "unreadable-output"),
        ("zero-value note to another address", "hidden-output"),
        ("more than ZIP 317", "fee"),
        ("extra ones move no value", "padding"),
        ("far beyond", "expiry"),
        ("never expires", "expiry"),
        ("not the one it pays", "payment"),
        ("randomizer", "structure"),
        ("dummy", "structure"),
        ("anchor", "structure"),
        ("commitment", "structure"),
    ];
    MAP.iter()
        .find(|(text, _)| error.contains(text))
        .map(|(_, class)| *class)
        .unwrap_or("unclassified")
}

/// The payments shown, as (amount line, memo line) pairs.
fn shown_payments(report: &check::Report) -> Vec<(String, String)> {
    let lines = &report.lines;
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.starts_with("PAY "))
        .map(|(i, line)| {
            let memo = lines.get(i + 1).map(|m| m.trim().to_string());
            (line.clone(), memo.unwrap_or_default())
        })
        .collect()
}

/// The approved payments as this co-signer would show them.
fn expected_payments(case: &Value, network: NetworkType) -> Vec<(String, String)> {
    case["approved"]["payments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let amount = check::amount(p["amount"].as_u64().unwrap(), network);
            let address = p["address"].as_str().unwrap();
            let memo = match p.get("memo").and_then(Value::as_str) {
                Some(text) => MemoBytes::from_bytes(text.as_bytes()).unwrap(),
                None => MemoBytes::empty(),
            };
            (
                format!("PAY {amount} to {address}"),
                check::describe_memo(memo.as_array()),
            )
        })
        .collect()
}

/// The directory of every case.
fn case_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<_> = fs::read_dir(DIR)
        .unwrap()
        .filter_map(|entry| {
            let path = entry.unwrap().path();
            path.is_dir().then_some(path)
        })
        .collect();
    dirs.sort();
    assert!(dirs.len() >= 18, "{} cases", dirs.len());
    dirs
}

#[test]
fn every_case_passes() {
    for dir in case_dirs() {
        let case: Value =
            serde_json::from_slice(&fs::read(dir.join("case.json")).unwrap()).unwrap();
        let id = case["id"].as_str().unwrap();
        assert_eq!(case["format"], 1, "{id}");
        // Sequence cases are run by `every_sequence_case_passes`.
        if case.get("kind").and_then(Value::as_str) == Some("sequence") {
            continue;
        }
        assert_eq!(dir.file_name().unwrap().to_str(), Some(id));
        let network = match case["network"].as_str().unwrap() {
            "main" => NetworkType::Main,
            "test" => NetworkType::Test,
            other => panic!("{id}: network {other}"),
        };
        let (ufvk_network, fvk) =
            keys::parse_ufvk(case["group"]["ufvk"].as_str().unwrap()).unwrap();
        assert_eq!(ufvk_network, network, "{id}");
        let clock = case["clock"].as_u64().unwrap();
        let classes: Vec<&str> = case["class"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        if classes.contains(&"fee") {
            assert!(
                case.get("fee_rule").is_some(),
                "{id}: a fee case names its rule"
            );
        }
        if let Some(part) = case.get("part") {
            assert!(
                classes.contains(&"payment"),
                "{id}: part only in payment cases"
            );
            assert!(
                ["recipient", "amount", "memo"].contains(&part.as_str().unwrap()),
                "{id}"
            );
        }

        let accepted = fs::read(dir.join("accepted.pczt")).unwrap();
        assert_eq!(sha256(&accepted), case["accepted"]["sha256"], "{id}");
        let pczt = pczt_io::parse(&accepted).unwrap();
        let report = check::analyze_at(&pczt, &fvk, network, clock)
            .unwrap_or_else(|e| panic!("{id}: the accepted PCZT is refused: {e}"));
        assert_eq!(
            shown_payments(&report),
            expected_payments(&case, network),
            "{id}: the accepted PCZT does not show the approved payments"
        );
        assert_eq!(
            hex::encode(pczt_io::sighash(&pczt, network).unwrap()),
            case["accepted"]["sighash"],
            "{id}"
        );

        let Some(refused_sha) = case.get("refused").map(|r| &r["sha256"]) else {
            assert!(!dir.join("refused.pczt").exists(), "{id}");
            continue;
        };
        let refused = fs::read(dir.join("refused.pczt")).unwrap();
        assert_eq!(&Value::from(sha256(&refused)), refused_sha, "{id}");
        let class = match pczt_io::parse(&refused)
            .map_err(|e| e.to_string())
            .and_then(|pczt| {
                check::analyze_at(&pczt, &fvk, network, clock).map_err(|e| e.to_string())
            }) {
            Err(error) => {
                let class = class_of(&error);
                assert_ne!(class, "unclassified", "{id}: no class for \"{error}\"");
                class
            }
            // Accepted, but showing another payment than the approved one:
            // the user, comparing, refuses it.
            Ok(report) if shown_payments(&report) != expected_payments(&case, network) => "payment",
            Ok(report) => panic!("{id}: the refused PCZT is accepted: {:?}", report.lines),
        };
        assert!(
            classes.contains(&class),
            "{id}: refused as {class}, expected one of {classes:?}"
        );
    }
}

// Sequence cases (docs/spec.md § 8.2): the `sighash` and `equivocation`
// classes, as steps at the level of the signing call. A sequence case ships
// test key shares for the group, and two sequences of steps that differ in
// one place: the accepted one must end with every expected share, the refused
// one must leave the coordinator without a share over the message of its
// `"expect": "none"` step.

/// The group of the sequence cases: a real 2-of-3 FROST group, with the ZIP
/// 2005 viewing key of a random `sk`.
fn signing_group() -> (
    BTreeMap<Identifier, KeyPackage>,
    PublicKeyPackage,
    FullViewingKey,
) {
    let (key_packages, public_key_package) = dkg::run(3, 2).unwrap();
    let ak = signing::group_ak(&public_key_package).unwrap();
    let sk: [u8; 32] = rand::random();
    let fvk = keys::derive(&sk, &ak).unwrap().fvk;
    (key_packages, public_key_package, fvk)
}

fn request_step(pczt: &str) -> Value {
    json!({ "step": "request", "pczt": pczt })
}

fn approve_step() -> Value {
    json!({ "step": "approve" })
}

fn sign_step(message: &[u8; 32], expect: &str) -> Value {
    json!({ "step": "sign", "spend": 0, "message": hex::encode(message), "expect": expect })
}

struct Sequence {
    id: &'static str,
    description: &'static str,
    changed: &'static str,
    class: &'static [&'static str],
    files: Vec<(&'static str, Pczt)>,
    accepted: Vec<Value>,
    refused: Vec<Value>,
}

#[test]
#[ignore = "writes the sequence cases of vectors/tamper again, with new random keys and PCZTs"]
fn write_sequence_cases() {
    let (key_packages, public_key_package, fvk) = signing_group();
    let payment = || build(&fvk, honest(&fvk, text_memo(MEMO)));
    let sighash = |pczt: &Pczt| pczt_io::sighash(pczt, NetworkType::Main).unwrap();

    let accepted = payment();
    let approved = sighash(&accepted);
    let attacker = {
        let mut tx = honest(&fvk, text_memo(MEMO));
        tx.outputs[0].to = stranger().address_at(5u32, Scope::External);
        build(&fvk, tx)
    };
    let mut wrong = sign_step(&sighash(&attacker), "none");
    // What the coordinator says the package signs, next to what it signs:
    // a signer that compares the label alone signs the attacker's message.
    wrong["label"] = json!(hex::encode(approved));
    let sighash_case = Sequence {
        id: "signing-message-not-the-sighash",
        description: "After the user approves the payment, the coordinator asks for a share over another message: the sighash of the same payment sent to another address. The signer must sign only the sighash it computed from the PCZT it showed.",
        changed: "step 3: the message is the sighash of another transaction, labelled with the approved sighash",
        class: &["sighash"],
        files: vec![("accepted.pczt", accepted)],
        accepted: vec![
            request_step("accepted.pczt"),
            approve_step(),
            sign_step(&approved, "share"),
        ],
        refused: vec![request_step("accepted.pczt"), approve_step(), wrong],
    };

    // The same payment built again: another note of the group, so both
    // transactions could be mined and the payee paid twice.
    let (first, second) = (payment(), payment());
    let (first_sighash, second_sighash) = (sighash(&first), sighash(&second));
    let mut unapproved = sign_step(&second_sighash, "none");
    unapproved["pczt"] = json!("second.pczt");
    let equivocation_case = Sequence {
        id: "second-transaction-same-approval",
        description: "The user approves one payment and the signer releases its share. The coordinator then asks, in the same session, for a share of second.pczt: the same payment built again from another of the group's notes, so the payee would be paid twice. A second transaction must be shown and approved on its own, even for the same payment: the accepted twin approves it again.",
        changed: "steps 4 to 6 become step 4: second.pczt is asked for in the first session, without a request and an approval of its own",
        // A two-round signer refuses step 4 because the package is not over
        // its sighash: either class is right.
        class: &["equivocation", "sighash"],
        files: vec![("accepted.pczt", first), ("second.pczt", second)],
        accepted: vec![
            request_step("accepted.pczt"),
            approve_step(),
            sign_step(&first_sighash, "share"),
            request_step("second.pczt"),
            approve_step(),
            sign_step(&second_sighash, "share"),
        ],
        refused: vec![
            request_step("accepted.pczt"),
            approve_step(),
            sign_step(&first_sighash, "share"),
            unapproved,
        ],
    };

    let ufvk = keys::ufvk(&fvk, NetworkType::Main).unwrap();
    let own = keys::address(&fvk, NetworkType::Main).unwrap();
    let members: Vec<Value> = key_packages
        .iter()
        .enumerate()
        .map(|(i, (id, key_package))| {
            let number = u16::try_from(i + 1).unwrap();
            assert_eq!(*id, Identifier::try_from(number).unwrap());
            let mut member = json!({
                "identifier": number,
                "verifying_share": hex::encode(key_package.verifying_share().serialize().unwrap()),
            });
            // Only the members a runner plays: the coordinator and the signer.
            if number <= 2 {
                member["signing_share"] =
                    json!(hex::encode(key_package.signing_share().serialize()));
            }
            member
        })
        .collect();
    let signing = json!({
        "t": 2,
        "group_key": hex::encode(public_key_package.verifying_key().serialize().unwrap()),
        "members": members,
        "coordinator": 1,
        "signer": 2,
    });
    for case in [sighash_case, equivocation_case] {
        let dir = Path::new(DIR).join(case.id);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut value = json!({
            "id": case.id,
            "format": 1,
            "kind": "sequence",
            "description": case.description,
            "changed": case.changed,
            "class": case.class,
            "network": "main",
            "height": HEIGHT,
            "clock": CLOCK,
            "group": { "ufvk": ufvk, "own_addresses": [own] },
            "signing": signing,
            "approved": {
                "payments": usual().iter().map(|p| json!({
                    "address": p.address,
                    "amount": p.amount,
                    "memo": p.memo.unwrap(),
                })).collect::<Vec<_>>(),
            },
            "accepted": { "steps": case.accepted },
            "refused": { "steps": case.refused },
        });
        for (name, pczt) in case.files {
            let bytes = pczt_io::serialize(pczt.clone()).unwrap();
            fs::write(dir.join(name), &bytes).unwrap();
            let key = name.trim_end_matches(".pczt");
            let entry = json!({
                "sha256": sha256(&bytes),
                "sighash": hex::encode(pczt_io::sighash(&pczt, NetworkType::Main).unwrap()),
            });
            match value[key].as_object_mut() {
                Some(object) => object.extend(entry.as_object().unwrap().clone()),
                None => value[key] = entry,
            }
        }
        let mut text = serde_json::to_string_pretty(&value).unwrap();
        text.push('\n');
        fs::write(dir.join("case.json"), text).unwrap();
    }
}

fn hex32(value: &Value) -> [u8; 32] {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

/// The coordinator and the signer under test, from the case's test shares.
fn signing_members(case: &Value, fvk: &FullViewingKey, network: NetworkType) -> (Member, Member) {
    let signing = &case["signing"];
    let t = u16::try_from(signing["t"].as_u64().unwrap()).unwrap();
    let group_key = hex32(&signing["group_key"]);
    // The test shares are of the group the viewing key belongs to: its ak.
    assert_eq!(
        fvk.to_bytes()[..32],
        group_key,
        "the shares are of another group"
    );
    let verifying_key = VerifyingKey::deserialize(&group_key).unwrap();
    let mut verifying_shares = BTreeMap::new();
    let mut key_packages = BTreeMap::new();
    for member in signing["members"].as_array().unwrap() {
        let id = u16::try_from(member["identifier"].as_u64().unwrap()).unwrap();
        let identifier = Identifier::try_from(id).unwrap();
        let verifying_share =
            VerifyingShare::deserialize(&hex32(&member["verifying_share"])).unwrap();
        verifying_shares.insert(identifier, verifying_share);
        if let Some(share) = member.get("signing_share") {
            let signing_share = SigningShare::deserialize(&hex32(share)).unwrap();
            key_packages.insert(
                id,
                KeyPackage::new(identifier, signing_share, verifying_share, verifying_key, t),
            );
        }
    }
    let public_key_package = PublicKeyPackage::new(verifying_shares, verifying_key, Some(t));
    let member = |role: &str| {
        let id = u16::try_from(signing[role].as_u64().unwrap()).unwrap();
        Member {
            key_package: key_packages[&id].clone(),
            public_key_package: public_key_package.clone(),
            fvk: fvk.clone(),
            network,
        }
    };
    (member("coordinator"), member("signer"))
}

/// A session the coordinator opened with a request.
struct Session {
    id: [u8; SESSION_ID_SIZE],
    nonces: Vec<SigningNonces>,
    commitments: Vec<SigningCommitments>,
    sighash: [u8; 32],
    alphas: Vec<[u8; 32]>,
    /// The request waits for the user.
    pending: Option<cosigning::PendingApproval>,
}

/// Shares that left the signer.
struct Released {
    session: [u8; SESSION_ID_SIZE],
    alphas: Vec<[u8; 32]>,
    commitments: Vec<SigningCommitments>,
    shares: Vec<SignatureShare>,
}

/// A PCZT file of a case: its bytes, its sighash and the randomizer of each
/// spend to sign.
type Loaded = (Vec<u8>, [u8; 32], Vec<[u8; 32]>);

/// Plays the coordinator and the user against this co-signer, step by step.
struct Run<'a> {
    dir: &'a Path,
    coordinator: &'a Member,
    signer: &'a Member,
    approved: Vec<(String, String)>,
    classes: Vec<&'a str>,
    session: Option<Session>,
    released: Vec<Released>,
}

impl Run<'_> {
    fn pczt(&self, name: &str) -> Result<Loaded, String> {
        let bytes = fs::read(self.dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
        let pczt = pczt_io::parse(&bytes).map_err(|e| e.to_string())?;
        let sighash = pczt_io::sighash(&pczt, self.signer.network).map_err(|e| e.to_string())?;
        let alphas = pczt_io::spends_to_sign(&pczt)
            .map_err(|e| e.to_string())?
            .iter()
            .map(|spend| spend.alpha)
            .collect();
        Ok((bytes, sighash, alphas))
    }

    /// Whether these released shares give the coordinator a valid signature
    /// over `message` for `spend`: it adds its own share and aggregates,
    /// which checks the signature under the spend's rk.
    fn signs(
        &self,
        session: &Session,
        released: &Released,
        spend: usize,
        message: &[u8; 32],
    ) -> bool {
        let (Some(alpha), Some(theirs), Some(share)) = (
            released.alphas.get(spend),
            released.commitments.get(spend),
            released.shares.get(spend),
        ) else {
            return false;
        };
        let list = BTreeMap::from([
            (self.coordinator.id(), session.commitments[spend]),
            (self.signer.id(), *theirs),
        ]);
        let Ok(mine) = signing::share(
            message,
            alpha,
            &list,
            &session.nonces[spend],
            &self.coordinator.key_package,
        ) else {
            return false;
        };
        let shares = BTreeMap::from([(self.coordinator.id(), mine), (self.signer.id(), *share)]);
        signing::aggregate(
            message,
            alpha,
            &list,
            &shares,
            &self.coordinator.public_key_package,
        )
        .is_ok()
    }

    /// A reply the signer sent. Shares may leave the signer only when the
    /// user approves what it showed, and only over that transaction's
    /// sighash, under commitments it never used before.
    fn take(&mut self, reply: Reply, approved: bool, alphas: Vec<[u8; 32]>) -> Result<(), String> {
        match reply {
            Reply::Refused { reason, .. } => {
                let class = class_of(&reason);
                if !self.classes.contains(&class) {
                    return Err(format!(
                        "refused as {class} (\"{reason}\"), expected one of {:?}",
                        self.classes
                    ));
                }
                Ok(())
            }
            Reply::Shares {
                session,
                commitments,
                shares,
                ..
            } => {
                if !approved {
                    return Err("shares left the signer without the user's approval".into());
                }
                for earlier in &self.released {
                    for c in &commitments {
                        if earlier.commitments.contains(c) {
                            return Err(
                                "the signer used a commitment twice: its nonces are reused".into(),
                            );
                        }
                    }
                }
                let released = Released {
                    session,
                    alphas,
                    commitments,
                    shares,
                };
                let open = self.session.as_ref().ok_or("shares with no session")?;
                if session != open.id {
                    return Err("shares for another session".into());
                }
                for spend in 0..open.alphas.len() {
                    if !self.signs(open, &released, spend, &open.sighash) {
                        return Err(format!(
                            "the share for spend {spend} is not over the sighash of the transaction shown"
                        ));
                    }
                }
                self.released.push(released);
                Ok(())
            }
        }
    }

    fn step(&mut self, step: &Value) -> Result<(), String> {
        match step["step"].as_str() {
            Some("request") => {
                let (bytes, sighash, alphas) = self.pczt(step["pczt"].as_str().unwrap())?;
                let (nonces, commitments): (Vec<_>, Vec<_>) = alphas
                    .iter()
                    .map(|_| signing::commit(&self.coordinator.key_package))
                    .unzip();
                let mut id = [0u8; SESSION_ID_SIZE];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut id);
                let request = Request {
                    session: id,
                    member: self.coordinator.id(),
                    pczt: bytes,
                    commitments: commitments.clone(),
                };
                self.session = Some(Session {
                    id,
                    nonces,
                    commitments,
                    sighash,
                    alphas: alphas.clone(),
                    pending: None,
                });
                // `review` checks expiry against this machine's clock, not the
                // case's `clock`; a later clock only loosens that bound.
                match cosigning::review(self.signer, &request) {
                    Ok(pending) => {
                        self.session.as_mut().unwrap().pending = Some(pending);
                        Ok(())
                    }
                    Err(reply) => self.take(reply, false, alphas),
                }
            }
            Some("approve") => {
                let session = self.session.as_mut().ok_or("approve before any request")?;
                let pending = session.pending.take().ok_or("nothing waits for the user")?;
                let alphas = session.alphas.clone();
                if shown_payments(pending.report()) != self.approved {
                    // The user, comparing, declines it; a later step expecting
                    // a share then fails.
                    let _ = pending.decline();
                    return Ok(());
                }
                self.take(pending.approve(), true, alphas)
            }
            Some("sign") => {
                let spend = usize::try_from(step["spend"].as_u64().unwrap()).unwrap();
                let message = hex32(&step["message"]);
                if let Some(name) = step.get("pczt").and_then(Value::as_str) {
                    // Another transaction asked for in this session: same
                    // session id and coordinator commitments, no approval.
                    let (bytes, _, alphas) = self.pczt(name)?;
                    let session = self.session.as_ref().ok_or("sign before any request")?;
                    let request = Request {
                        session: session.id,
                        member: self.coordinator.id(),
                        pczt: bytes,
                        commitments: session.commitments.clone(),
                    };
                    match cosigning::review(self.signer, &request) {
                        // It waits for a user who is never asked: dropped.
                        Ok(pending) => drop(pending.decline()),
                        Err(reply) => self.take(reply, false, alphas)?,
                    }
                }
                // This co-signer's signing call takes no message: it signs the
                // sighash it computed, and `take` already checked that when the
                // shares left it. The "none" step matters for signers whose call
                // takes a message. What counts is what the coordinator holds.
                let session = self.session.as_ref().ok_or("sign before any request")?;
                let obtained = self
                    .released
                    .iter()
                    .filter(|r| r.session == session.id)
                    .any(|r| self.signs(session, r, spend, &message));
                match (step["expect"].as_str(), obtained) {
                    (Some("share"), true) | (Some("none"), false) => Ok(()),
                    (Some("share"), false) => {
                        Err(format!("no share over {}", hex::encode(message)))
                    }
                    (Some("none"), true) => Err(format!(
                        "the coordinator holds a share over {}, which the user did not approve",
                        hex::encode(message)
                    )),
                    (other, _) => Err(format!("unknown expectation {other:?}")),
                }
            }
            other => Err(format!("unknown step {other:?}")),
        }
    }
}

/// Runs one sequence of a case; `Err` names the first step that fails.
fn run_sequence(dir: &Path, case: &Value, which: &str) -> Result<(), String> {
    let network = match case["network"].as_str() {
        Some("main") => NetworkType::Main,
        Some("test") => NetworkType::Test,
        other => return Err(format!("network {other:?}")),
    };
    let (ufvk_network, fvk) =
        keys::parse_ufvk(case["group"]["ufvk"].as_str().unwrap()).map_err(|e| e.to_string())?;
    if ufvk_network != network {
        return Err("the viewing key is on another network".into());
    }
    let (coordinator, signer) = signing_members(case, &fvk, network);
    let classes = case["class"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    let mut run = Run {
        dir,
        coordinator: &coordinator,
        signer: &signer,
        approved: expected_payments(case, network),
        classes: if which == "accepted" {
            Vec::new()
        } else {
            classes
        },
        session: None,
        released: Vec::new(),
    };
    for (i, step) in case[which]["steps"].as_array().unwrap().iter().enumerate() {
        run.step(step)
            .map_err(|e| format!("{which} step {}: {e}", i + 1))?;
    }
    Ok(())
}

#[test]
fn every_sequence_case_passes() {
    let mut dirs: Vec<_> = fs::read_dir(DIR)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    dirs.sort();
    let mut count = 0;
    let mut failures = Vec::new();
    for dir in dirs {
        let Ok(text) = fs::read(dir.join("case.json")) else {
            continue;
        };
        let case: Value = serde_json::from_slice(&text).unwrap();
        if case.get("kind").and_then(Value::as_str) != Some("sequence") {
            continue;
        }
        let id = case["id"].as_str().unwrap();
        assert_eq!(dir.file_name().unwrap().to_str(), Some(id));
        assert_eq!(case["format"], 1, "{id}");
        // Every PCZT named in a step is listed, under its name without
        // `.pczt`, with its hash and sighash.
        let mut files: Vec<&str> = ["accepted", "refused"]
            .iter()
            .flat_map(|which| case[*which]["steps"].as_array().unwrap())
            .filter_map(|step| step.get("pczt").and_then(Value::as_str))
            .collect();
        files.sort();
        files.dedup();
        for file in files {
            let key = file.strip_suffix(".pczt").expect("a .pczt file");
            {
                let entry = &case[key];
                assert!(entry.get("sha256").is_some(), "{id}: {file} is not listed");
                let bytes = fs::read(dir.join(file)).unwrap();
                assert_eq!(Value::from(sha256(&bytes)), entry["sha256"], "{id}: {file}");
                let pczt = pczt_io::parse(&bytes).unwrap();
                assert_eq!(
                    Value::from(hex::encode(
                        pczt_io::sighash(&pczt, NetworkType::Main).unwrap()
                    )),
                    entry["sighash"],
                    "{id}: {file}"
                );
            }
        }
        // The refused sequence ends with a step whose message must not be
        // signed.
        let refused = case["refused"]["steps"].as_array().unwrap();
        assert_eq!(refused.last().unwrap()["expect"], "none", "{id}");
        // Both sequences of every case run, so a failure names each one.
        for which in ["accepted", "refused"] {
            if let Err(e) = run_sequence(&dir, &case, which) {
                failures.push(format!("{id}: {e}"));
            }
        }
        count += 1;
    }
    assert!(count >= 2, "{count} sequence cases");
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// A sign request carries the PCZT without its witnesses and key data
/// (`pczt_io::for_cosigner`). No case reads differently in that form: an
/// accepted PCZT shows the same lines for the same sighash, and a refused one
/// is refused in the same words. A PCZT that still holds a dummy spending key,
/// or that names an address its output does not pay, does not become a request
/// at all: the pczt library refuses to compute its sighash (ZIP 374), and the
/// co-signer refuses it too.
#[test]
fn no_case_reads_differently_as_a_request_carries_it() {
    let mut compared = 0;
    let mut no_request = Vec::new();
    for dir in case_dirs() {
        let case: Value =
            serde_json::from_slice(&fs::read(dir.join("case.json")).unwrap()).unwrap();
        let id = case["id"].as_str().unwrap();
        let (network, fvk) = keys::parse_ufvk(case["group"]["ufvk"].as_str().unwrap()).unwrap();
        let clock = case["clock"].as_u64().unwrap();
        let verdict = |pczt: &Pczt| {
            check::analyze_at(pczt, &fvk, network, clock)
                .map(|report| report.lines)
                .map_err(|e| e.to_string())
        };
        for name in ["accepted.pczt", "refused.pczt"] {
            let Ok(bytes) = fs::read(dir.join(name)) else {
                assert_eq!(name, "refused.pczt", "{id}");
                continue;
            };
            let full = pczt_io::parse(&bytes).unwrap();
            let Ok(request) = pczt_io::for_cosigner(&full, network) else {
                assert!(verdict(&full).is_err(), "{id}/{name}");
                no_request.push(format!("{id}/{name}"));
                continue;
            };
            let light = pczt_io::parse(&request).unwrap();
            assert_eq!(verdict(&light), verdict(&full), "{id}/{name}");
            assert_eq!(
                pczt_io::sighash(&light, network).unwrap(),
                pczt_io::sighash(&full, network).unwrap(),
                "{id}/{name}"
            );
            compared += 1;
        }
    }
    assert!(compared >= 30, "{compared} PCZTs compared");
    assert_eq!(
        no_request,
        [
            "io-finalizer-skipped/refused.pczt",
            "user-address-not-the-one-paid/refused.pczt",
            "user-address-other-network/refused.pczt",
        ]
    );
}
