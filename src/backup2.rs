//! Version 2 of the member backup, from the version 2 text of the draft ZIP
//! (zcash/zips#1413): the payload, the envelope that carries it with its
//! items, and the restore. `backup_file` encrypts an envelope.
//!
//! A version 2 payload restores on its own: next to the member's identifier,
//! the threshold, the group size and the signing share, it holds the network,
//! a birthday height, and either `sk` with `ak` or the group's Orchard full
//! viewing key.
//!
//! ```text
//! 0x02 | key source | network | t | n | identifier form | identifier (1 or 32)
//! | signing share (32) | birthday height (4, little-endian)
//! | sk (32) and ak (32), or ak, nk and rivk (96)
//! ```
//!
//! An envelope is `0x8A "ZFB" | 0x01 | wrapper id 0x00 | payload | items`. An
//! item is a typecode, a length (both compactSize) and a value; items follow a
//! version 2 payload only, in increasing order of typecode.
//!
//! Not implemented: the payload kept in two parts ("Keeping the secret fields
//! apart" in the draft), and the registered items of other wallets, which are
//! read and skipped.
//!
//! The draft is not final. This module follows the text of 2026-12-05 and its
//! two version 2 test vectors.

use std::error::Error;
use std::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};
use bech32::{Bech32m, Hrp, primitives::decode::CheckedHrpstring};
use ff::{Field, PrimeField};
use frost::keys::{KeyPackage, PublicKeyPackage, SigningShare, VerifyingShare};
use frost::{Identifier, VerifyingKey};
use orchard::keys::{FullViewingKey, SpendingKey};
use pasta_curves::group::{Curve, Group, GroupEncoding};
use pasta_curves::pallas;
use reddsa::frost::redpallas as frost;
use zcash_protocol::consensus::NetworkType;
use zeroize::{Zeroize, Zeroizing};

use crate::backup::{self, Backup};
use crate::keys;

const VERSION: u8 = 2;
/// The first bytes of an envelope: `0x8A`, then `ZFB`.
pub const ENVELOPE_MAGIC: [u8; 4] = [0x8a, 0x5a, 0x46, 0x42];
const CONTAINER_VERSION: u8 = 1;
const WRAPPER_NONE: u8 = 0;
/// The text of every envelope starts with this.
pub const ENVELOPE_TEXT_PREFIX: &str = "ilpGQgE";
/// The largest typecode an item can have (the bound of ZIP 316).
pub const MAX_TYPECODE: u32 = 0x0200_0000;
/// The typecode of the group commitment item.
pub const ITEM_GROUP_COMMITMENT: u32 = 0x01;
/// Typecodes that are never assigned: each wallet tags its own values.
pub const PRIVATE_USE: std::ops::RangeInclusive<u32> = 0xc0..=0xfc;
/// An envelope holds a payload and a few items; anything far larger is not one.
const MAX_ENVELOPE_LEN: usize = 64 * 1024;

/// Where `nk` and `rivk` come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySource {
    /// ZIP 2005 derivation from `sk` and `ak`: quantum recoverable notes.
    Zip2005,
    /// Zkool's derivation from before ZIP 2005: the notes are not.
    Legacy,
    /// The payload holds the viewing key and no `sk`.
    ViewingKeyOnly,
}

impl KeySource {
    fn byte(self) -> u8 {
        match self {
            KeySource::Zip2005 => 0,
            KeySource::Legacy => 1,
            KeySource::ViewingKeyOnly => 2,
        }
    }
}

/// A member's identifier: the short form whenever it is an integer from 1 to
/// 255, the full form (a Pallas scalar, little-endian) otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberId {
    /// An integer from 1 to 255.
    Short(u8),
    /// Any other Pallas scalar, in its canonical 32 bytes.
    Full([u8; 32]),
}

impl MemberId {
    /// The identifier of a FROST member, in the form the payload requires.
    pub fn of(identifier: &Identifier) -> Result<MemberId, Box<dyn Error>> {
        let bytes: [u8; 32] = identifier
            .serialize()
            .try_into()
            .map_err(|_| "identifier is not 32 bytes")?;
        Ok(match small_integer(&bytes) {
            Some(i) => MemberId::Short(i),
            None => MemberId::Full(bytes),
        })
    }

    /// The FROST identifier.
    pub fn identifier(&self) -> Result<Identifier, Box<dyn Error>> {
        Ok(match self {
            MemberId::Short(i) => Identifier::try_from(u16::from(*i))?,
            MemberId::Full(bytes) => Identifier::deserialize(bytes)?,
        })
    }

    fn scalar(&self) -> Option<pallas::Scalar> {
        match self {
            MemberId::Short(i) => Some(pallas::Scalar::from(u64::from(*i))),
            MemberId::Full(bytes) => pallas::Scalar::from_repr(*bytes).into(),
        }
    }
}

/// The integer of the short form, or the 32 bytes of the full form in
/// hexadecimal.
impl fmt::Display for MemberId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemberId::Short(i) => write!(f, "{i}"),
            MemberId::Full(bytes) => bytes.iter().try_for_each(|b| write!(f, "{b:02x}")),
        }
    }
}

/// The integer value of 32 little-endian bytes, when it is from 1 to 255.
fn small_integer(bytes: &[u8; 32]) -> Option<u8> {
    (bytes[0] != 0 && bytes[1..].iter().all(|&b| b == 0)).then_some(bytes[0])
}

/// What the end of a version 2 payload holds.
#[derive(Clone, PartialEq, Eq)]
pub enum GroupKey {
    /// `sk` and the group's `ak`; `nk` and `rivk` are derived from them.
    FromSk {
        /// `true` for Zkool's derivation from before ZIP 2005.
        legacy: bool,
        /// The group's `sk`. Secret.
        sk: [u8; 32],
        /// The group verifying key.
        ak: [u8; 32],
    },
    /// The raw Orchard full viewing key (`ak`, `nk`, `rivk`), for a group
    /// that has no `sk`.
    ViewingKey([u8; 96]),
}

/// What a version 2 payload carries. Secret: wiped when dropped, and left out
/// of its `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct BackupV2 {
    /// The network of the group. Mainnet or Testnet: the draft gives Regtest
    /// no value.
    pub network: NetworkType,
    /// The threshold, 2 to `n`.
    pub t: u8,
    /// The group size.
    pub n: u8,
    /// The member's identifier.
    pub id: MemberId,
    /// The member's signing share. Secret.
    pub share: [u8; 32],
    /// No block below this height holds a transaction of the group; 0 when
    /// unknown.
    pub birthday: u32,
    /// `sk` and `ak`, or the viewing key.
    pub group_key: GroupKey,
}

impl fmt::Debug for BackupV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupV2")
            .field("key_source", &self.key_source())
            .field("network", &self.network)
            .field("t", &self.t)
            .field("n", &self.n)
            .field("id", &self.id)
            .field("birthday", &self.birthday)
            .field("share", &"<redacted>")
            .field("group_key", &"<redacted>")
            .finish()
    }
}

impl Drop for BackupV2 {
    fn drop(&mut self) {
        self.share.zeroize();
        match &mut self.group_key {
            GroupKey::FromSk { sk, .. } => sk.zeroize(),
            GroupKey::ViewingKey(fvk) => fvk.zeroize(),
        }
    }
}

fn network_byte(network: NetworkType) -> Result<u8, Box<dyn Error>> {
    match network {
        NetworkType::Main => Ok(0),
        NetworkType::Test => Ok(1),
        NetworkType::Regtest => {
            Err("a version 2 backup names Mainnet or Testnet, not Regtest".into())
        }
    }
}

/// The length of a version 2 payload with this key source and identifier form.
fn payload_len(key_source: u8, id_form: u8) -> usize {
    let id = if id_form == 0 { 1 } else { 32 };
    let key = if key_source == 2 { 96 } else { 64 };
    6 + id + 32 + 4 + key
}

impl BackupV2 {
    /// The backup of one member, with the group's `sk` under the ZIP 2005
    /// derivation: what this crate's groups use.
    pub fn new(
        key_package: &KeyPackage,
        n: u16,
        sk: &[u8; 32],
        network: NetworkType,
        birthday: u32,
    ) -> Result<BackupV2, Box<dyn Error>> {
        network_byte(network)?;
        let share: [u8; 32] = key_package
            .signing_share()
            .serialize()
            .try_into()
            .map_err(|_| "signing share is not 32 bytes")?;
        let ak: [u8; 32] = key_package
            .verifying_key()
            .serialize()?
            .try_into()
            .map_err(|_| "group key is not 32 bytes")?;
        Ok(BackupV2 {
            network,
            t: u8::try_from(*key_package.min_signers())?,
            n: u8::try_from(n)?,
            id: MemberId::of(key_package.identifier())?,
            share,
            birthday,
            group_key: GroupKey::FromSk {
                legacy: false,
                sk: *sk,
                ak,
            },
        })
    }

    /// Where `nk` and `rivk` come from.
    pub fn key_source(&self) -> KeySource {
        match &self.group_key {
            GroupKey::FromSk { legacy: false, .. } => KeySource::Zip2005,
            GroupKey::FromSk { legacy: true, .. } => KeySource::Legacy,
            GroupKey::ViewingKey(_) => KeySource::ViewingKeyOnly,
        }
    }

    /// The 32 bytes of `ak`.
    pub fn ak(&self) -> [u8; 32] {
        match &self.group_key {
            GroupKey::FromSk { ak, .. } => *ak,
            GroupKey::ViewingKey(fvk) => fvk[..32].try_into().expect("32 bytes"),
        }
    }

    /// The group's `sk`, when the payload holds one.
    pub fn sk(&self) -> Option<&[u8; 32]> {
        match &self.group_key {
            GroupKey::FromSk { sk, .. } => Some(sk),
            GroupKey::ViewingKey(_) => None,
        }
    }

    /// The payload bytes. Secret: wiped when dropped.
    ///
    /// Refuses what a decoder would reject, so that every payload written here
    /// can be read back: a threshold outside 2..=n, an identifier of zero, a
    /// full identifier that is not canonical or that the short form holds.
    pub fn payload(&self) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
        check_threshold(self.t, self.n)?;
        check_identifier(&self.id)?;
        let mut payload = Zeroizing::new(Vec::with_capacity(170));
        payload.extend_from_slice(&[
            VERSION,
            self.key_source().byte(),
            network_byte(self.network)?,
            self.t,
            self.n,
        ]);
        match &self.id {
            MemberId::Short(i) => payload.extend_from_slice(&[0, *i]),
            MemberId::Full(bytes) => {
                payload.push(1);
                payload.extend_from_slice(bytes);
            }
        }
        payload.extend_from_slice(&self.share);
        payload.extend_from_slice(&self.birthday.to_le_bytes());
        match &self.group_key {
            GroupKey::FromSk { sk, ak, .. } => {
                payload.extend_from_slice(sk);
                payload.extend_from_slice(ak);
            }
            GroupKey::ViewingKey(fvk) => payload.extend_from_slice(fvk),
        }
        Ok(payload)
    }

    /// Reads a version 2 payload, under rules 3 to 7 of the draft's Decoding,
    /// in that order. It checks the encoding and nothing else: [`restore`]
    /// checks the keys.
    pub fn from_payload(payload: &[u8]) -> Result<BackupV2, Box<dyn Error>> {
        // Rule 3. An empty payload has no version: it fails the length rule.
        match payload.first() {
            None => return Err("the backup holds no bytes".into()),
            Some(&VERSION) => {}
            Some(other) => {
                return Err(format!("backup version {other} is not a version 2 payload").into());
            }
        }
        // Rule 4, on the bytes the payload has: an unknown value is reported as
        // such, a truncated payload as damaged (rule 5).
        let key_source = payload.get(1).copied();
        if key_source.is_some_and(|v| v > 2) {
            return Err(format!("unknown key source {:#04x}", key_source.unwrap_or(0)).into());
        }
        let network = match payload.get(2) {
            None => None,
            Some(0) => Some(NetworkType::Main),
            Some(1) => Some(NetworkType::Test),
            Some(other) => return Err(format!("unknown network {other:#04x}").into()),
        };
        let id_form = payload.get(5).copied();
        if id_form.is_some_and(|v| v > 1) {
            return Err(format!("unknown identifier form {:#04x}", id_form.unwrap_or(0)).into());
        }
        // Rule 5.
        let (Some(key_source), Some(network), Some(id_form)) = (key_source, network, id_form)
        else {
            return Err(format!(
                "the backup holds {} bytes: too short for a version 2 payload",
                payload.len()
            )
            .into());
        };
        let expected = payload_len(key_source, id_form);
        if payload.len() != expected {
            return Err(format!(
                "the backup holds {} bytes instead of {expected}",
                payload.len()
            )
            .into());
        }
        // Rule 6.
        let (t, n) = (payload[3], payload[4]);
        check_threshold(t, n)?;
        // Rule 7.
        let (id, rest) = if id_form == 0 {
            (MemberId::Short(payload[6]), &payload[7..])
        } else {
            (MemberId::Full(payload[6..38].try_into()?), &payload[38..])
        };
        check_identifier(&id)?;
        let share: [u8; 32] = rest[..32].try_into()?;
        let birthday = u32::from_le_bytes(rest[32..36].try_into()?);
        let key = &rest[36..];
        let group_key = if key_source == 2 {
            GroupKey::ViewingKey(key.try_into()?)
        } else {
            GroupKey::FromSk {
                legacy: key_source == 1,
                sk: key[..32].try_into()?,
                ak: key[32..].try_into()?,
            }
        };
        Ok(BackupV2 {
            network,
            t,
            n,
            id,
            share,
            birthday,
            group_key,
        })
    }

    /// The member backup string: Bech32m, lowercase, 186 to 286 characters.
    /// Secret. A string never carries items: an envelope does.
    pub fn encode(&self) -> Result<Zeroizing<String>, Box<dyn Error>> {
        Ok(Zeroizing::new(bech32::encode::<Bech32m>(
            Hrp::parse(backup::HRP)?,
            &self.payload()?,
        )?))
    }

    /// Reads a version 2 member backup string, as it is given: a space or a
    /// line break before or after it is rejected, as the draft requires of a
    /// decoder. A wallet removes them before it calls this.
    pub fn decode(text: &str) -> Result<BackupV2, Box<dyn Error>> {
        BackupV2::from_payload(&string_payload(text)?)
    }
}

fn check_threshold(t: u8, n: u8) -> Result<(), Box<dyn Error>> {
    if t < 2 || t > n {
        return Err(format!("invalid backup: threshold {t} of {n}").into());
    }
    Ok(())
}

fn check_identifier(id: &MemberId) -> Result<(), Box<dyn Error>> {
    match id {
        MemberId::Short(0) => Err("invalid backup: member identifier 0".into()),
        MemberId::Short(_) => Ok(()),
        MemberId::Full(bytes) => {
            if *bytes == [0; 32] {
                return Err("invalid backup: member identifier 0".into());
            }
            if bool::from(pallas::Scalar::from_repr(*bytes).is_none()) {
                return Err(
                    "invalid backup: the member identifier is not a canonical scalar".into(),
                );
            }
            if small_integer(bytes).is_some() {
                return Err(
                    "invalid backup: a member identifier from 1 to 255 takes the short form".into(),
                );
            }
            Ok(())
        }
    }
}

/// The payload of a member backup string of either version: Bech32m, the
/// prefix `zkfrost`, at most 4 padding bits and all of them zero.
pub fn string_payload(text: &str) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
    let checked = CheckedHrpstring::new::<Bech32m>(text)
        .map_err(|e| format!("not a valid backup string: {e}"))?;
    if checked.hrp().to_lowercase() != backup::HRP {
        return Err("not a FROST member backup string".into());
    }
    checked
        .validate_segwit_padding()
        .map_err(|e| format!("not a valid backup string: {e}"))?;
    Ok(Zeroizing::new(checked.byte_iter().collect()))
}

/// A payload of either version.
#[derive(Debug, PartialEq, Eq)]
pub enum Payload {
    /// Zkool's `zkfrost` payload: restoring needs the group's viewing key.
    V1(Backup),
    /// A payload that restores on its own.
    V2(BackupV2),
}

impl Payload {
    /// Reads a payload given as bytes: the format version first, so that a
    /// later version is reported as unsupported rather than as corrupt.
    pub fn from_bytes(payload: &[u8]) -> Result<Payload, Box<dyn Error>> {
        match payload.first() {
            None => Err("the backup holds no bytes".into()),
            Some(1) => Ok(Payload::V1(Backup::from_payload(payload)?)),
            Some(&VERSION) => Ok(Payload::V2(BackupV2::from_payload(payload)?)),
            Some(other) => Err(format!("backup version {other} is not supported").into()),
        }
    }

    /// Reads a member backup string of either version, as it is given.
    pub fn decode(text: &str) -> Result<Payload, Box<dyn Error>> {
        Payload::from_bytes(&string_payload(text)?)
    }

    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
        match self {
            Payload::V1(backup) => Ok(Zeroizing::new(backup.payload().to_vec())),
            Payload::V2(backup) => backup.payload(),
        }
    }
}

/// Optional data that an envelope carries after a version 2 payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// 1 to [`MAX_TYPECODE`].
    pub typecode: u32,
    /// The value, whose layout the typecode fixes.
    pub value: Vec<u8>,
}

/// A payload and its items, in the clear.
#[derive(Debug, PartialEq, Eq)]
pub struct Envelope {
    /// The payload.
    pub payload: Payload,
    /// The items, in increasing order of typecode. None after a version 1
    /// payload.
    pub items: Vec<Item>,
}

fn push_compact_size(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=0xfc => out.push(value as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

/// Reads a compactSize in its shortest form, and returns what follows it.
fn read_compact_size<'a>(bytes: &'a [u8], what: &str) -> Result<(u64, &'a [u8]), Box<dyn Error>> {
    let truncated = || format!("the envelope ends inside an item's {what}");
    let (&first, rest) = bytes.split_first().ok_or_else(truncated)?;
    let (width, least): (usize, u64) = match first {
        0xfd => (2, 0xfd),
        0xfe => (4, 0x1_0000),
        0xff => (8, 0x1_0000_0000),
        small => return Ok((u64::from(small), rest)),
    };
    if rest.len() < width {
        return Err(truncated().into());
    }
    let mut le = [0u8; 8];
    le[..width].copy_from_slice(&rest[..width]);
    let value = u64::from_le_bytes(le);
    if value < least {
        return Err(format!("an item's {what} is not in its shortest form").into());
    }
    Ok((value, &rest[width..]))
}

/// The points of a group commitment item: `t - 1` Pallas points, none of them
/// the zero point.
fn commitment_points(value: &[u8], t: u8) -> Result<Vec<pallas::Point>, Box<dyn Error>> {
    if value.len() != 32 * (usize::from(t) - 1) {
        return Err(format!(
            "the group commitment holds {} bytes instead of {}",
            value.len(),
            32 * (usize::from(t) - 1)
        )
        .into());
    }
    value
        .as_chunks::<32>()
        .0
        .iter()
        .map(|bytes| {
            let point: Option<pallas::Point> = pallas::Point::from_bytes(bytes).into();
            match point {
                Some(point) if !bool::from(point.is_identity()) => Ok(point),
                Some(_) => Err("the group commitment holds the zero point".into()),
                None => Err("the group commitment holds bytes that are not a Pallas point".into()),
            }
        })
        .collect()
}

impl Envelope {
    /// An envelope with a payload and no item.
    pub fn new(payload: Payload) -> Envelope {
        Envelope {
            payload,
            items: Vec::new(),
        }
    }

    /// The envelope a wallet writes for one member of a ZIP 2005 group: the
    /// version 2 payload, and the group commitment computed from the group's
    /// public key package, so that a restore can check the signing share.
    pub fn of_member(
        key_package: &KeyPackage,
        public_key_package: &PublicKeyPackage,
        sk: &[u8; 32],
        network: NetworkType,
        birthday: u32,
    ) -> Result<Envelope, Box<dyn Error>> {
        let n = u16::try_from(public_key_package.verifying_shares().len())?;
        let backup = BackupV2::new(key_package, n, sk, network, birthday)?;
        let shares: Vec<(Identifier, VerifyingShare)> = public_key_package
            .verifying_shares()
            .iter()
            .map(|(id, share)| (*id, *share))
            .collect();
        let commitment = group_commitment(&backup.ak(), backup.t, &shares)?;
        Ok(Envelope {
            payload: Payload::V2(backup),
            items: vec![Item {
                typecode: ITEM_GROUP_COMMITMENT,
                value: commitment,
            }],
        })
    }

    /// The value of the item with this typecode, if the envelope carries it.
    pub fn item(&self, typecode: u32) -> Option<&[u8]> {
        self.items
            .iter()
            .find(|item| item.typecode == typecode)
            .map(|item| item.value.as_slice())
    }

    /// The envelope's bytes, under wrapper `0x00`. Secret.
    ///
    /// Refuses what the draft forbids an encoder: an item after a version 1
    /// payload, items out of order, a typecode this crate has no right to
    /// write (unassigned, reserved, or registered to another wallet), a
    /// private-use value without its 4-byte tag, and a group commitment that
    /// does not match the payload's signing share.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
        let mut out = Zeroizing::new(Vec::new());
        out.extend_from_slice(&ENVELOPE_MAGIC);
        out.extend_from_slice(&[CONTAINER_VERSION, WRAPPER_NONE]);
        out.extend_from_slice(&self.payload.bytes()?);
        let backup = match &self.payload {
            Payload::V2(backup) => backup,
            Payload::V1(_) if self.items.is_empty() => return Ok(out),
            Payload::V1(_) => return Err("a version 1 payload carries no item".into()),
        };
        let mut previous = 0u32;
        for item in &self.items {
            if item.typecode <= previous {
                return Err("items go in strictly increasing order of typecode".into());
            }
            previous = item.typecode;
            if item.typecode == ITEM_GROUP_COMMITMENT {
                check_commitment(backup, &item.value)?;
            } else if PRIVATE_USE.contains(&item.typecode) {
                if item.value.len() < 4 {
                    return Err("a private-use item starts with a 4-byte tag".into());
                }
            } else {
                return Err(format!(
                    "this crate does not write items of typecode {:#04x}",
                    item.typecode
                )
                .into());
            }
            push_compact_size(&mut out, u64::from(item.typecode));
            push_compact_size(&mut out, item.value.len() as u64);
            out.extend_from_slice(&item.value);
        }
        Ok(out)
    }

    /// Reads an envelope, under the draft's Decoding rules. Items of a
    /// typecode this crate does not know are kept as they are, and skipped by
    /// [`restore`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Envelope, Box<dyn Error>> {
        if bytes.len() > MAX_ENVELOPE_LEN {
            return Err("too large to be a backup envelope".into());
        }
        if bytes.len() < 4 || bytes[..4] != ENVELOPE_MAGIC {
            return Err("not a backup envelope".into());
        }
        if bytes.len() < 6 {
            return Err("the envelope is too short".into());
        }
        // The container version before the wrapper, so that an envelope of a
        // later version is reported as unsupported rather than as corrupt.
        if bytes[4] != CONTAINER_VERSION {
            return Err(format!("envelope version {} is not supported", bytes[4]).into());
        }
        if bytes[5] != WRAPPER_NONE {
            return Err(format!("envelope wrapper {:#04x} is not supported", bytes[5]).into());
        }
        let contents = &bytes[6..];
        // The payload is the start of the contents. When the contents end
        // before the bytes that give its length, or are shorter than that
        // length, the payload is the whole contents and fails its own rules.
        let length = match contents.first() {
            Some(1) => Some(backup::PAYLOAD_LEN),
            Some(&VERSION) => match (contents.get(1), contents.get(5)) {
                (Some(&key_source), Some(&id_form)) if key_source <= 2 && id_form <= 1 => {
                    Some(payload_len(key_source, id_form))
                }
                _ => None,
            },
            _ => None,
        };
        let split = length
            .filter(|&l| l <= contents.len())
            .unwrap_or(contents.len());
        let (payload, mut rest) = contents.split_at(split);
        let payload = Payload::from_bytes(payload)?;
        let backup = match &payload {
            Payload::V2(backup) => backup,
            Payload::V1(_) if rest.is_empty() => return Ok(Envelope::new(payload)),
            Payload::V1(_) => return Err("bytes follow a version 1 payload".into()),
        };
        let mut items = Vec::new();
        let mut previous = 0u64;
        while !rest.is_empty() {
            let (typecode, after) = read_compact_size(rest, "typecode")?;
            if typecode == 0 || typecode > u64::from(MAX_TYPECODE) {
                return Err(format!("item typecode {typecode:#x} is not allowed").into());
            }
            if typecode <= previous {
                return Err("items are not in strictly increasing order of typecode".into());
            }
            previous = typecode;
            let (length, after) = read_compact_size(after, "length")?;
            let length = usize::try_from(length)
                .ok()
                .filter(|&l| l <= after.len())
                .ok_or("the envelope ends inside an item's value")?;
            let (value, after) = after.split_at(length);
            let typecode = typecode as u32;
            if typecode == ITEM_GROUP_COMMITMENT {
                commitment_points(value, backup.t)?;
            } else if PRIVATE_USE.contains(&typecode) && value.len() < 4 {
                return Err("a private-use item is shorter than its 4-byte tag".into());
            }
            items.push(Item {
                typecode,
                value: value.to_vec(),
            });
            rest = after;
        }
        Ok(Envelope { payload, items })
    }

    /// The text of an envelope: its bytes in base64url, without padding.
    /// Secret.
    pub fn to_text(&self) -> Result<Zeroizing<String>, Box<dyn Error>> {
        Ok(Zeroizing::new(Base64UrlUnpadded::encode_string(
            &self.to_bytes()?,
        )))
    }

    /// Reads the text of an envelope: ASCII whitespace anywhere is ignored,
    /// the standard alphabet is accepted as well as the URL-safe one, with or
    /// without `=` padding.
    pub fn from_text(text: &str) -> Result<Envelope, Box<dyn Error>> {
        let mut compact = Zeroizing::new(String::with_capacity(text.len()));
        compact.extend(text.chars().filter(|c| !c.is_ascii_whitespace()));
        let standard = compact.contains(['+', '/']);
        if standard && compact.contains(['-', '_']) {
            return Err("the envelope's text mixes two base64 alphabets".into());
        }
        let padding = compact.len() - compact.trim_end_matches('=').len();
        if padding > 0 && (padding > 2 || !compact.len().is_multiple_of(4)) {
            return Err("the envelope's text has wrong base64 padding".into());
        }
        let url: Zeroizing<String> = Zeroizing::new(
            compact
                .trim_end_matches('=')
                .chars()
                .map(|c| match c {
                    '+' => '-',
                    '/' => '_',
                    other => other,
                })
                .collect(),
        );
        let bytes = Zeroizing::new(
            Base64UrlUnpadded::decode_vec(&url)
                .map_err(|_| "neither a member backup string nor the base64 of an envelope")?,
        );
        Envelope::from_bytes(&bytes)
    }
}

/// The member's verifying share computed from the group commitment:
/// `Y_i = sum of [i^k] Phi_k`, where `Phi_0` is the point `ak` encodes.
fn verifying_share_from_commitment(
    ak: &[u8; 32],
    points: &[pallas::Point],
    id: &MemberId,
) -> Result<pallas::Point, Box<dyn Error>> {
    let phi_0: Option<pallas::Point> = pallas::Point::from_bytes(ak).into();
    let phi_0 = phi_0.ok_or("ak is not the encoding of a Pallas point")?;
    let i = id.scalar().ok_or("the member identifier is not a scalar")?;
    let mut power = pallas::Scalar::ONE;
    let mut sum = phi_0;
    for point in points {
        power *= i;
        sum += *point * power;
    }
    Ok(sum)
}

/// Step 5 of the draft's version 2 restore: the signing share, multiplied by
/// the Orchard spend authorization base point, is the member's verifying share
/// under the group commitment.
fn check_commitment(backup: &BackupV2, value: &[u8]) -> Result<(), Box<dyn Error>> {
    let points = commitment_points(value, backup.t)?;
    let expected = verifying_share_from_commitment(&backup.ak(), &points, &backup.id)?;
    let share = SigningShare::deserialize(&backup.share)
        .map_err(|_| "the backup holds an invalid signing share")?;
    let actual = VerifyingShare::from(share).serialize()?;
    if actual.as_slice() != expected.to_affine().to_bytes().as_slice() {
        return Err("the signing share does not match the group commitment stored with it".into());
    }
    Ok(())
}

/// The group commitment item of a group, from the verifying shares of its
/// members: the points `Phi_1 .. Phi_{t-1}` of the one polynomial of degree
/// `t - 1` that gives every member its verifying share and `ak` at zero.
///
/// `shares` are the members' identifiers and verifying shares, as a group's
/// public key package holds them. All of them must lie on that polynomial.
pub fn group_commitment(
    ak: &[u8; 32],
    t: u8,
    shares: &[(Identifier, VerifyingShare)],
) -> Result<Vec<u8>, Box<dyn Error>> {
    check_threshold(t, t)?;
    let t = usize::from(t);
    if shares.len() < t - 1 {
        return Err("too few verifying shares to compute the group commitment".into());
    }
    let phi_0: Option<pallas::Point> = pallas::Point::from_bytes(ak).into();
    let phi_0 = phi_0.ok_or("ak is not the encoding of a Pallas point")?;
    let mut known: Vec<(pallas::Scalar, pallas::Point)> = Vec::new();
    for (identifier, share) in shares {
        let id: [u8; 32] = identifier
            .serialize()
            .try_into()
            .map_err(|_| "identifier is not 32 bytes")?;
        let x: Option<pallas::Scalar> = pallas::Scalar::from_repr(id).into();
        let bytes: [u8; 32] = share
            .serialize()?
            .try_into()
            .map_err(|_| "verifying share is not 32 bytes")?;
        let y: Option<pallas::Point> = pallas::Point::from_bytes(&bytes).into();
        known.push((
            x.ok_or("identifier is not a scalar")?,
            y.ok_or("verifying share is not a Pallas point")?,
        ));
    }
    // The polynomial in the exponent goes through (0, ak) and the first t - 1
    // members. Its coefficients are the Lagrange basis polynomials, expanded,
    // times these points.
    let mut nodes: Vec<(pallas::Scalar, pallas::Point)> = vec![(pallas::Scalar::ZERO, phi_0)];
    nodes.extend(known.iter().take(t - 1).copied());
    let mut coefficients = vec![pallas::Point::identity(); t];
    for (j, (x_j, y_j)) in nodes.iter().enumerate() {
        // basis(x) = product over m != j of (x - x_m) / (x_j - x_m)
        let mut basis = vec![pallas::Scalar::ONE];
        let mut denominator = pallas::Scalar::ONE;
        for (m, (x_m, _)) in nodes.iter().enumerate() {
            if m == j {
                continue;
            }
            denominator *= *x_j - *x_m;
            let mut next = vec![pallas::Scalar::ZERO; basis.len() + 1];
            for (k, c) in basis.iter().enumerate() {
                next[k] -= *c * *x_m;
                next[k + 1] += *c;
            }
            basis = next;
        }
        let inverse: Option<pallas::Scalar> = denominator.invert().into();
        let inverse = inverse.ok_or("two members have the same identifier")?;
        for (k, c) in basis.iter().enumerate() {
            coefficients[k] += *y_j * (*c * inverse);
        }
    }
    let mut value = Vec::with_capacity(32 * (t - 1));
    for point in &coefficients[1..] {
        if bool::from(point.is_identity()) {
            return Err("the group commitment would hold the zero point".into());
        }
        value.extend_from_slice(&point.to_affine().to_bytes());
    }
    // Every member, not only the t - 1 used above, must be on the polynomial.
    let points = commitment_points(&value, t as u8)?;
    for (x, y) in &known {
        let mut power = pallas::Scalar::ONE;
        let mut sum = phi_0;
        for point in &points {
            power *= *x;
            sum += *point * power;
        }
        if sum != *y {
            return Err("the verifying shares are not those of one group".into());
        }
    }
    Ok(value)
}

/// A member rebuilt from a version 2 payload.
pub struct RestoredV2 {
    /// What the payload holds.
    pub backup: BackupV2,
    /// The member's key package, rebuilt from the share and the group key.
    pub key_package: KeyPackage,
    /// The group's full viewing key.
    pub fvk: FullViewingKey,
    /// `true` when the envelope carried a group commitment and the signing
    /// share matches it. `false` when it carried none: the share is then
    /// checked against nothing but what the wallet already knows.
    pub commitment_checked: bool,
}

impl RestoredV2 {
    /// What a wallet has to tell its user about this payload, if anything.
    pub fn warning(&self) -> Option<&'static str> {
        match self.backup.key_source() {
            KeySource::Zip2005 => None,
            KeySource::Legacy => Some(
                "this group uses the derivation from before ZIP 2005: its notes are not quantum recoverable",
            ),
            KeySource::ViewingKeyOnly => {
                Some("this backup holds no sk: it cannot recover the group's notes under ZIP 2005")
            }
        }
    }
}

/// Rebuilds a member from a version 2 payload and the items that came with it
/// (steps 2 to 5 of the draft's "Restore, version 2"). `network` is the
/// wallet's. `ufvk`, when the wallet was given the group's viewing key, must
/// be the key the payload gives.
///
/// The restore proves that the payload is consistent, not that it is the
/// group's: before it shows an address to receive funds, a wallet checks the
/// viewing key against a source the member trusts (step 6).
pub fn restore(
    backup: BackupV2,
    items: &[Item],
    network: NetworkType,
    ufvk: Option<&str>,
) -> Result<RestoredV2, Box<dyn Error>> {
    // Step 2.
    if backup.network != network {
        return Err(format!(
            "this backup is for {}, not for this wallet's network",
            match backup.network {
                NetworkType::Main => "Mainnet",
                _ => "Testnet",
            }
        )
        .into());
    }
    // Step 3.
    let signing_share = SigningShare::deserialize(&backup.share)
        .map_err(|_| "the backup holds an invalid signing share")?;
    if backup.share == [0; 32] {
        return Err("the backup holds a signing share of zero".into());
    }
    if let Some(sk) = backup.sk()
        && bool::from(SpendingKey::from_bytes(*sk).is_none())
    {
        return Err("the backup holds an invalid sk".into());
    }
    // Step 4: the recorded derivation, and no other.
    let fvk = match &backup.group_key {
        GroupKey::FromSk {
            legacy: false,
            sk,
            ak,
        } => keys::derive(sk, ak)?.fvk,
        GroupKey::FromSk {
            legacy: true,
            sk,
            ak,
        } => keys::derive_legacy(sk, ak)?,
        GroupKey::ViewingKey(bytes) => FullViewingKey::from_bytes(bytes)
            .ok_or("the backup holds an invalid full viewing key")?,
    };
    if let Some(ufvk) = ufvk {
        let (_, given) = keys::parse_ufvk(ufvk)?;
        if given != fvk {
            return Err(
                "this backup belongs to another group: it does not give this viewing key".into(),
            );
        }
    }
    // Step 5.
    let commitment = items
        .iter()
        .find(|item| item.typecode == ITEM_GROUP_COMMITMENT);
    if let Some(item) = commitment {
        check_commitment(&backup, &item.value)?;
    }
    let ak = backup.ak();
    let key_package = KeyPackage::new(
        backup.id.identifier()?,
        signing_share,
        VerifyingShare::from(signing_share),
        VerifyingKey::deserialize(&ak)?,
        u16::from(backup.t),
    );
    Ok(RestoredV2 {
        backup,
        key_package,
        fvk,
        commitment_checked: commitment.is_some(),
    })
}

/// Checks a restored member against the group's public key package: the
/// group key, the member's verifying share, the threshold and the group size.
/// A wallet that still has the package calls this before the restored member
/// replaces a stored key.
pub fn check_member(
    restored: &RestoredV2,
    public_key_package: &PublicKeyPackage,
) -> Result<(), Box<dyn Error>> {
    let key_package = &restored.key_package;
    let b = &restored.backup;
    if key_package.verifying_key() != public_key_package.verifying_key() {
        return Err("the backup's ak is not this group's key".into());
    }
    let expected = public_key_package
        .verifying_shares()
        .get(key_package.identifier())
        .ok_or_else(|| format!("member {} is not in this group", b.id))?;
    if expected != key_package.verifying_share() {
        return Err(format!(
            "member {}'s signing share does not match the group's verifying share",
            b.id
        )
        .into());
    }
    if usize::from(b.n) != public_key_package.verifying_shares().len()
        || public_key_package
            .min_signers()
            .is_some_and(|t| t != u16::from(b.t))
    {
        return Err(format!("threshold {} of {} does not match this group", b.t, b.n).into());
    }
    Ok(())
}

/// The forms a backup can be given in, told apart by their first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// A member backup string, `zkfrost1...`.
    String,
    /// An envelope, as bytes.
    Envelope,
    /// The base64 text of an envelope.
    EnvelopeText,
    /// A backup file: an age file.
    BackupFile,
    /// The ASCII armor of a backup file.
    BackupFileText,
    /// The remaining part of a payload kept in two parts, as bytes or as
    /// text. Not read by this crate.
    RemainingPart,
    /// A payload, as bytes.
    Payload,
}

/// Which form `input` has, from its first bytes; `None` when it has none of
/// them. Whitespace before the text of an envelope or of a backup file is
/// allowed, as their decoders ignore it.
pub fn form(input: &[u8]) -> Option<Form> {
    const REMAINING_MAGIC: [u8; 4] = [0x8a, 0x5a, 0x46, 0x52];
    if input.starts_with(&ENVELOPE_MAGIC) {
        return Some(Form::Envelope);
    }
    if input.starts_with(&REMAINING_MAGIC) {
        return Some(Form::RemainingPart);
    }
    if input.starts_with(b"age-encryption.org/v1") {
        return Some(Form::BackupFile);
    }
    if input.starts_with(b"zkfrost1") || input.starts_with(b"ZKFROST1") {
        return Some(Form::String);
    }
    let start = input
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(input.len());
    let text = &input[start..];
    if text.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----") {
        return Some(Form::BackupFileText);
    }
    if text.starts_with(ENVELOPE_TEXT_PREFIX.as_bytes()) {
        return Some(Form::EnvelopeText);
    }
    if text.starts_with(b"ilpGUgE") {
        return Some(Form::RemainingPart);
    }
    matches!(input.first(), Some(1) | Some(&VERSION)).then_some(Form::Payload)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{dkg, signing};

    // The two version 2 vectors of the draft ("Test vectors for version 2").
    const A_PAYLOAD: &str = "020000020300012caaa5adfcad8ac0bb8c50dcdbbc1e954825be403f97f44bc1d6c543e15d4f3be032290024cf13c724758886048e05834d5d0a644e9c8e155d7e0bac3f25586b6caa11c3a0dffa5f21db1b2c6cc72d9b6af9d777884c2c7d3e06ad479732bec46cee110d";
    const A_STRING: &str = "zkfrost1qgqqqqsrqqqje2494h72mzkqhwx9phxmhs0f2jp9heqrl9l5f0qad32ru9w57wlqxg5sqfx0z0rjgavgsczgupvrf4ws5ezwnj8p2ht7pwkr7f2cddk25ywr5r0l5hepmvdjcmx89kdk47whw7yyctra8cr263uhx2lvgm8wzyxsk7mugr";
    const A_UFVK: &str = "uview1mvknnjr2s9cuc7z5kjsd3twesswde37tpfw2z4v5a8jmsnwdwsg8sc2hdq302ud7j57d7dvmmt6mtc6c3fk7zkdyx5mrhq8fvyw8xp0dlgzl8kkwawt9j7m9z5adwpuskfscg5fyrpc0sca8lydtxfw7hfaaydtg88ayqj6y89a9jllhupn3hzgp7vq6d";
    const B_PAYLOAD: &str = "0202010305010001000000000000000000000000000000000000000000000000000000000000564f68c2939b5efe65c64d7fe0322e7aaebd7377cace2dbaf5dd3994fc8adc2400000000ad41d8ea8eaf287da6792d386d19e5238f5270ae710802c012f1bbac99e113109e4098939d8c69ce2e246d921bb3d7252a42f9aed39c81245c10606e92eb2922e22aa26359b531bd3e0118a865c7f33d2dda5fd7e30d8497d3bb7bf10fb46325";
    const B_STRING: &str = "zkfrost1qgpqzqc9qyqqzqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq4j0drpf8x67lejuvntluqezu74wh4eh0jkw9ka0thfejn7g4hpyqqqqqq9dg8vw4r409p76v7fd8pk3nefr3af8ptn3pqpvqyh3hwkfncgnzz0ypxynnkxxnn3wy3keyxan6ujj5she4mfeeqfytsgxqm5jav5j9c325f34ndf3h5lqzx9gvhrlx0fdmf0a0ccdsjta8wmm7y8mgce9kskuxa";
    /// The version 1 string of the same member as A.
    const V1_STRING: &str = "zkfrost1qyqsyqev42j6ml9d3tqthrzsmndmc854fqjmuspljl6yhswkc4p7zh208vjv7y78y36c3psy3czcxn2apfjya8ywz4whuzav8uj4s6mv4gguxm4ktp7";
    /// A version 1 payload whose first byte was changed to 0x02: the string
    /// the version 1 vectors expect to be rejected as "version 2".
    const V1_WITH_VERSION_2: &str = "zkfrost1qgqsyqev42j6ml9d3tqthrzsmndmc854fqjmuspljl6yhswkc4p7zh208vjv7y78y36c3psy3czcxn2apfjya8ywz4whuzav8uj4s6mv4gguxtl2y2v";

    fn hex32(text: &str) -> [u8; 32] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    fn error_of<T>(result: Result<T, Box<dyn Error>>) -> String {
        match result {
            Ok(_) => panic!("accepted"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn reads_and_writes_the_draft_vectors() {
        let a = BackupV2::decode(A_STRING).unwrap();
        assert_eq!(a.key_source(), KeySource::Zip2005);
        assert_eq!(a.network, NetworkType::Main);
        assert_eq!((a.t, a.n), (2, 3));
        assert_eq!(a.id, MemberId::Short(1));
        assert_eq!(a.birthday, 2_700_000);
        assert_eq!(
            a.share,
            hex32("2caaa5adfcad8ac0bb8c50dcdbbc1e954825be403f97f44bc1d6c543e15d4f3b")
        );
        assert_eq!(
            a.sk(),
            Some(&hex32(
                "24cf13c724758886048e05834d5d0a644e9c8e155d7e0bac3f25586b6caa11c3"
            ))
        );
        assert_eq!(
            a.ak(),
            hex32("a0dffa5f21db1b2c6cc72d9b6af9d777884c2c7d3e06ad479732bec46cee110d")
        );
        assert_eq!(hex::encode(a.payload().unwrap().as_slice()), A_PAYLOAD);
        assert_eq!(a.payload().unwrap().len(), 107);
        assert_eq!(a.encode().unwrap().as_str(), A_STRING);
        assert_eq!(A_STRING.len(), 186);
        assert_eq!(
            BackupV2::from_payload(&hex::decode(A_PAYLOAD).unwrap()).unwrap(),
            a
        );

        let b = BackupV2::decode(B_STRING).unwrap();
        assert_eq!(b.key_source(), KeySource::ViewingKeyOnly);
        assert_eq!(b.network, NetworkType::Test);
        assert_eq!((b.t, b.n), (3, 5));
        let mut id = [0u8; 32];
        id[1] = 1; // 256, little-endian
        assert_eq!(b.id, MemberId::Full(id));
        assert_eq!(b.birthday, 0);
        assert_eq!(b.sk(), None);
        assert_eq!(hex::encode(b.payload().unwrap().as_slice()), B_PAYLOAD);
        assert_eq!(b.payload().unwrap().len(), 170);
        assert_eq!(b.encode().unwrap().as_str(), B_STRING);
        assert_eq!(B_STRING.len(), 286);

        // Uppercase is the same string; mixed case is not Bech32m.
        assert_eq!(BackupV2::decode(&A_STRING.to_uppercase()).unwrap(), a);
        let mixed = format!("{}{}", &A_STRING[..40], A_STRING[40..].to_uppercase());
        assert!(BackupV2::decode(&mixed).is_err());
        // The decoder reads the string as it is given.
        assert!(BackupV2::decode(&format!("{A_STRING}\n")).is_err());
        assert!(BackupV2::decode(&format!(" {A_STRING}")).is_err());

        // Either version through one entry point.
        assert_eq!(Payload::decode(A_STRING).unwrap(), Payload::V2(a));
        assert!(matches!(Payload::decode(V1_STRING), Ok(Payload::V1(_))));
    }

    /// The draft: this string is now read as a version 2 payload and is
    /// rejected at rule 4, for its network byte, not for its version.
    #[test]
    fn the_old_version_2_reject_vector_fails_rule_4() {
        let error = error_of(BackupV2::decode(V1_WITH_VERSION_2));
        assert!(error.contains("unknown network 0x02"), "{error}");
    }

    #[test]
    fn restores_the_draft_vectors() {
        let a = BackupV2::decode(A_STRING).unwrap();
        let restored = restore(a.clone(), &[], NetworkType::Main, None).unwrap();
        assert_eq!(
            keys::ufvk(&restored.fvk, NetworkType::Main).unwrap(),
            A_UFVK
        );
        assert!(restored.warning().is_none());
        assert!(!restored.commitment_checked);
        assert_eq!(*restored.key_package.min_signers(), 2);
        // With the group's viewing key, which must be the one the payload gives.
        restore(a.clone(), &[], NetworkType::Main, Some(A_UFVK)).unwrap();
        let other = keys::ufvk(
            &keys::derive(&[7; 32], &a.ak()).unwrap().fvk,
            NetworkType::Main,
        )
        .unwrap();
        let error = error_of(restore(a.clone(), &[], NetworkType::Main, Some(&other)));
        assert!(error.contains("another group"), "{error}");
        // Step 2: another network.
        let error = error_of(restore(a.clone(), &[], NetworkType::Test, None));
        assert!(error.contains("Mainnet"), "{error}");
        // The legacy derivation is the recorded one or it is not tried.
        let mut legacy = a.clone();
        if let GroupKey::FromSk { legacy, .. } = &mut legacy.group_key {
            *legacy = true;
        }
        let restored = restore(legacy, &[], NetworkType::Main, None).unwrap();
        assert_ne!(
            keys::ufvk(&restored.fvk, NetworkType::Main).unwrap(),
            A_UFVK
        );
        assert!(
            restored
                .warning()
                .unwrap()
                .contains("not quantum recoverable")
        );

        // B holds a viewing key and no sk: it restores, and the wallet says so.
        let b = BackupV2::decode(B_STRING).unwrap();
        let restored = restore(b, &[], NetworkType::Test, None).unwrap();
        assert!(restored.warning().unwrap().contains("holds no sk"));
        assert_eq!(
            restored.fvk.to_bytes().as_slice(),
            &hex::decode(B_PAYLOAD).unwrap()[74..]
        );
    }

    #[test]
    fn rejects_a_share_or_keys_that_do_not_restore() {
        let a = BackupV2::decode(A_STRING).unwrap();
        let mut zero = a.clone();
        zero.share = [0; 32];
        assert!(error_of(restore(zero, &[], NetworkType::Main, None)).contains("zero"));
        let mut not_canonical = a.clone();
        not_canonical.share = [0xff; 32];
        assert!(restore(not_canonical, &[], NetworkType::Main, None).is_err());
        // An ak with the sign bit set is not a spend validating key.
        let mut odd = a.clone();
        if let GroupKey::FromSk { ak, .. } = &mut odd.group_key {
            ak[31] |= 0x80;
        }
        assert!(restore(odd, &[], NetworkType::Main, None).is_err());
        // A viewing key that is not one.
        let mut b = BackupV2::decode(B_STRING).unwrap();
        b.group_key = GroupKey::ViewingKey([0xff; 96]);
        assert!(restore(b, &[], NetworkType::Test, None).is_err());
    }

    #[test]
    fn decoding_rules_in_their_order() {
        let a = hex::decode(A_PAYLOAD).unwrap();
        let with = |at: usize, value: u8| {
            let mut bytes = a.clone();
            bytes[at] = value;
            bytes
        };
        let decode = |bytes: &[u8]| error_of(BackupV2::from_payload(bytes));

        // Rule 3.
        assert!(decode(&[]).contains("no bytes"));
        assert!(decode(&with(0, 3)).contains("version 3"));
        assert!(decode(&with(0, 1)).contains("version 1"));
        // Rule 4, each field, and before the length rule.
        assert!(decode(&with(1, 3)).contains("unknown key source"));
        assert!(decode(&with(2, 2)).contains("unknown network"));
        assert!(decode(&with(5, 2)).contains("unknown identifier form"));
        assert!(decode(&with(1, 3)[..50]).contains("unknown key source"));
        // Rule 5: a truncated payload is damaged, whatever it lacks.
        for len in 1..6 {
            assert!(decode(&a[..len]).contains("too short"), "{len}");
        }
        assert!(decode(&a[..106]).contains("instead of 107"));
        assert!(decode(&[&a[..], &[0]].concat()).contains("instead of 107"));
        // Key source 0x02 and the full form change the length.
        assert!(decode(&with(1, 2)).contains("instead of 139"));
        assert!(decode(&with(5, 1)).contains("instead of 138"));
        // Rule 6.
        assert!(decode(&with(3, 1)).contains("threshold 1 of 3"));
        assert!(decode(&with(3, 4)).contains("threshold 4 of 3"));
        assert!(decode(&with(4, 0)).contains("threshold 2 of 0"));
        // Rule 7, short form. The identifier is not compared with n.
        assert!(decode(&with(6, 0)).contains("identifier 0"));
        assert_eq!(
            BackupV2::from_payload(&with(6, 200)).unwrap().id,
            MemberId::Short(200)
        );

        // Rule 7, full form.
        let b = hex::decode(B_PAYLOAD).unwrap();
        let with_id = |id: [u8; 32]| {
            let mut bytes = b.clone();
            bytes[6..38].copy_from_slice(&id);
            bytes
        };
        assert!(decode(&with_id([0; 32])).contains("identifier 0"));
        let mut small = [0u8; 32];
        small[0] = 255;
        assert!(decode(&with_id(small)).contains("short form"));
        assert!(decode(&with_id([0xff; 32])).contains("not a canonical scalar"));
        // The order of the scalar field itself is not canonical; 256 is fine.
        let modulus = hex32("0100000021eb468cdda89409fc98462200000000000000000000000000000040");
        assert!(decode(&with_id(modulus)).contains("not a canonical scalar"));
        assert!(BackupV2::from_payload(&b).is_ok());

        // The writer refuses what the reader rejects.
        let mut bad = BackupV2::from_payload(&a).unwrap();
        bad.t = 1;
        assert!(bad.payload().is_err());
        let mut bad = BackupV2::from_payload(&a).unwrap();
        bad.id = MemberId::Full(small);
        assert!(bad.payload().is_err());
        let mut bad = BackupV2::from_payload(&a).unwrap();
        bad.network = NetworkType::Regtest;
        assert!(bad.payload().is_err());
    }

    #[test]
    fn member_identifiers_take_the_form_the_draft_requires() {
        let one = Identifier::try_from(1u16).unwrap();
        assert_eq!(MemberId::of(&one).unwrap(), MemberId::Short(1));
        let last_short = Identifier::try_from(255u16).unwrap();
        assert_eq!(MemberId::of(&last_short).unwrap(), MemberId::Short(255));
        let first_full = Identifier::try_from(256u16).unwrap();
        let id = MemberId::of(&first_full).unwrap();
        assert!(matches!(id, MemberId::Full(_)));
        assert_eq!(id.identifier().unwrap(), first_full);
        assert_eq!(MemberId::Short(1).identifier().unwrap(), one);
    }

    #[test]
    fn envelope_round_trip_and_text() {
        let a = BackupV2::decode(A_STRING).unwrap();
        let envelope = Envelope::new(Payload::V2(a.clone()));
        let bytes = envelope.to_bytes().unwrap();
        assert_eq!(&bytes[..6], &[0x8a, 0x5a, 0x46, 0x42, 1, 0]);
        assert_eq!(hex::encode(&bytes[6..]), A_PAYLOAD);
        assert_eq!(Envelope::from_bytes(&bytes).unwrap(), envelope);
        assert_eq!(form(&bytes), Some(Form::Envelope));

        let text = envelope.to_text().unwrap();
        assert!(text.starts_with("ilpGQgEA"));
        assert!(!text.contains('='));
        assert_eq!(Envelope::from_text(&text).unwrap(), envelope);
        assert_eq!(form(text.as_bytes()), Some(Form::EnvelopeText));
        // Whitespace anywhere, the standard alphabet, with or without padding.
        let spaced = format!("  {}\r\n{}\n", &text[..30], &text[30..]);
        assert_eq!(Envelope::from_text(&spaced).unwrap(), envelope);
        let standard = text.replace('-', "+").replace('_', "/");
        assert_eq!(Envelope::from_text(&standard).unwrap(), envelope);
        let padded = format!("{}{}", text.as_str(), "=".repeat((4 - text.len() % 4) % 4));
        assert_eq!(Envelope::from_text(&padded).unwrap(), envelope);
        assert!(Envelope::from_text(&format!("{}=", padded)).is_err());
        assert!(Envelope::from_text(A_STRING).is_err());
        assert!(Envelope::from_text("").is_err());

        // A version 1 payload travels in an envelope too, without items.
        let v1 = Backup::from_payload(
            &[&[1u8, 1, 2, 3][..], &a.share[..], &a.sk().unwrap()[..]].concat(),
        )
        .unwrap();
        let envelope = Envelope::new(Payload::V1(v1));
        let bytes = envelope.to_bytes().unwrap();
        assert_eq!(bytes.len(), 6 + 68);
        assert_eq!(Envelope::from_bytes(&bytes).unwrap(), envelope);
        let error = error_of(Envelope::from_bytes(
            &[&bytes[..], &[0xc0, 4, 1, 2, 3, 4]].concat(),
        ));
        assert!(error.contains("follow a version 1 payload"), "{error}");
        let with_item = Envelope {
            payload: envelope.payload,
            items: vec![Item {
                typecode: 0xc0,
                value: vec![1, 2, 3, 4],
            }],
        };
        assert!(with_item.to_bytes().is_err());
    }

    #[test]
    fn envelope_decoding_rules() {
        let a = hex::decode(A_PAYLOAD).unwrap();
        let envelope = |header: &[u8], rest: &[u8]| [header, rest].concat();
        let ok_header = [0x8a, 0x5a, 0x46, 0x42, 1, 0];
        let read = |bytes: &[u8]| error_of(Envelope::from_bytes(bytes));

        assert!(read(&a).contains("not a backup envelope"));
        assert!(read(&[0x8a, 0x5a, 0x46]).contains("not a backup envelope"));
        assert!(read(&[0x8a, 0x5a, 0x46, 0x42, 1]).contains("too short"));
        assert!(
            read(&envelope(&[0x8a, 0x5a, 0x46, 0x42, 2, 0], &a))
                .contains("version 2 is not supported")
        );
        assert!(read(&envelope(&[0x8a, 0x5a, 0x46, 0x42, 1, 1], &a)).contains("wrapper 0x01"));
        // The payload fails its own rules, as outside an envelope.
        assert!(read(&ok_header).contains("no bytes"));
        assert!(read(&envelope(&ok_header, &[3; 80])).contains("version 3 is not supported"));
        assert!(read(&envelope(&ok_header, &a[..40])).contains("instead of 107"));
        assert!(read(&envelope(&ok_header, &a[..4])).contains("too short"));
        let mut unknown = a.clone();
        unknown[1] = 9;
        assert!(read(&envelope(&ok_header, &unknown)).contains("unknown key source"));

        let items = |bytes: &[u8]| read(&envelope(&ok_header, &[&a[..], bytes].concat()));
        // Typecodes.
        assert!(items(&[0x00, 0x00]).contains("typecode 0x0 is not allowed"));
        assert!(items(&[0xfe, 0x01, 0x00, 0x00, 0x02, 0x00]).contains("is not allowed"));
        assert!(
            items(&[0xfd, 0xc0, 0x00, 0x04, 1, 2, 3, 4])
                .contains("typecode is not in its shortest form")
        );
        assert!(items(&[0xfd]).contains("ends inside an item's typecode"));
        assert!(items(&[0xfe, 0x00, 0x00]).contains("ends inside an item's typecode"));
        // Order.
        assert!(items(&[0xc1, 4, 1, 2, 3, 4, 0xc0, 4, 1, 2, 3, 4]).contains("increasing order"));
        assert!(items(&[0xc0, 4, 1, 2, 3, 4, 0xc0, 4, 1, 2, 3, 4]).contains("increasing order"));
        // Lengths and values.
        assert!(items(&[0xc0]).contains("ends inside an item's length"));
        assert!(
            items(&[0xc0, 0xfd, 0x04, 0x00, 1, 2, 3, 4])
                .contains("length is not in its shortest form")
        );
        assert!(items(&[0xc0, 5, 1, 2, 3, 4]).contains("ends inside an item's value"));
        assert!(
            items(&[0xc0, 0xff, 0, 0, 0, 0, 1, 0, 0, 0]).contains("ends inside an item's value")
        );
        assert!(items(&[0xc0, 3, 1, 2, 3]).contains("4-byte tag"));
        // The group commitment of a 2-of-3 group is one point.
        assert!(items(&[0x01, 0]).contains("0 bytes instead of 32"));
        assert!(items(&[&[0x01, 32][..], &[0u8; 32]].concat()).contains("zero point"));
        assert!(items(&[&[0x01, 32][..], &[0xffu8; 32]].concat()).contains("not a Pallas point"));

        // Items this crate does not know are read, kept and skipped.
        let bytes = envelope(
            &ok_header,
            &[
                &a[..],
                &[
                    0x02, 1, 9, 0x80, 0, 0xc0, 4, 1, 2, 3, 4, 0xfd, 0x00, 0x01, 2, 7, 7,
                ],
            ]
            .concat(),
        );
        let read = Envelope::from_bytes(&bytes).unwrap();
        let typecodes: Vec<u32> = read.items.iter().map(|item| item.typecode).collect();
        assert_eq!(typecodes, [0x02, 0x80, 0xc0, 0x100]);
        assert_eq!(read.item(0xc0), Some(&[1u8, 2, 3, 4][..]));
        assert_eq!(read.item(ITEM_GROUP_COMMITMENT), None);
        let Payload::V2(backup) = &read.payload else {
            panic!("version 2 expected")
        };
        let restored = restore(backup.clone(), &read.items, NetworkType::Main, None).unwrap();
        assert!(!restored.commitment_checked);
        // But this crate does not write them: 0x02 is unassigned, 0x80 is
        // another wallet's, 0x100 is reserved.
        assert!(read.to_bytes().is_err());
        let private_only = Envelope {
            payload: Payload::V2(backup.clone()),
            items: vec![Item {
                typecode: 0xc0,
                value: vec![1, 2, 3, 4],
            }],
        };
        let bytes = private_only.to_bytes().unwrap();
        assert_eq!(&bytes[6 + 107..], &[0xc0, 4, 1, 2, 3, 4]);
        assert_eq!(Envelope::from_bytes(&bytes).unwrap(), private_only);
    }

    fn group(n: u16, t: u16) -> (BTreeMap<Identifier, KeyPackage>, PublicKeyPackage, [u8; 32]) {
        let (key_packages, public_key_package) = dkg::run(n, t).unwrap();
        let ak = signing::group_ak(&public_key_package).unwrap();
        (key_packages, public_key_package, ak)
    }

    fn shares_of(public_key_package: &PublicKeyPackage) -> Vec<(Identifier, VerifyingShare)> {
        public_key_package
            .verifying_shares()
            .iter()
            .map(|(id, share)| (*id, *share))
            .collect()
    }

    /// The group commitment computed from the public key package gives every
    /// member its verifying share, and a restored group signs.
    #[test]
    fn group_commitment_checks_every_member() {
        for (n, t) in [(3u16, 2u16), (5, 3), (4, 4)] {
            let (key_packages, public_key_package, ak) = group(n, t);
            let sk = keys::contributory_sk(&[rand::random(), rand::random()]);
            let commitment =
                group_commitment(&ak, t as u8, &shares_of(&public_key_package)).unwrap();
            assert_eq!(commitment.len(), 32 * (t as usize - 1));
            // Any t - 1 members give the same commitment.
            let mut reversed = shares_of(&public_key_package);
            reversed.reverse();
            assert_eq!(
                group_commitment(&ak, t as u8, &reversed).unwrap(),
                commitment
            );

            let mut restored = BTreeMap::new();
            for key_package in key_packages.values() {
                let backup =
                    BackupV2::new(key_package, n, &sk, NetworkType::Test, 123_456).unwrap();
                let envelope = Envelope {
                    payload: Payload::V2(backup),
                    items: vec![Item {
                        typecode: ITEM_GROUP_COMMITMENT,
                        value: commitment.clone(),
                    }],
                };
                let read = Envelope::from_text(&envelope.to_text().unwrap()).unwrap();
                assert_eq!(read, envelope);
                let Payload::V2(backup) = read.payload else {
                    panic!("version 2 expected")
                };
                let member = restore(backup, &read.items, NetworkType::Test, None).unwrap();
                assert!(member.commitment_checked);
                assert_eq!(member.key_package, *key_package);
                assert_eq!(member.backup.birthday, 123_456);
                assert_eq!(member.fvk, keys::derive(&sk, &ak).unwrap().fvk);
                restored.insert(*member.key_package.identifier(), member.key_package);
            }
            let ids: Vec<_> = restored.keys().copied().take(t as usize).collect();
            let signers = ids.iter().map(|id| (*id, restored[id].clone())).collect();
            signing::sign(
                &rand::random(),
                &signing::random_alpha(),
                &signers,
                &public_key_package,
            )
            .unwrap();
        }
    }

    /// Against FROST's own commitment: a trusted dealer returns, with each
    /// share, the commitment of the polynomial it chose. The item is its
    /// points after the first, as the draft defines it.
    #[test]
    fn group_commitment_is_the_dealers_commitment() {
        use frost::keys::{IdentifierList, generate_with_dealer};
        for (n, t) in [(3u16, 2u16), (5, 3)] {
            let (shares, public_key_package) =
                generate_with_dealer(n, t, IdentifierList::Default, rand::thread_rng()).unwrap();
            let ak = signing::group_ak(&public_key_package).unwrap();
            let computed = group_commitment(&ak, t as u8, &shares_of(&public_key_package)).unwrap();
            for share in shares.values() {
                let points = share.commitment().serialize().unwrap();
                assert_eq!(points.len(), t as usize);
                assert_eq!(points[0], ak);
                assert_eq!(points[1..].concat(), computed);
            }
        }
    }

    #[test]
    fn a_share_that_does_not_match_its_commitment_is_refused() {
        let (key_packages, public_key_package, ak) = group(3, 2);
        let sk = keys::contributory_sk(&[rand::random(), rand::random()]);
        let commitment = group_commitment(&ak, 2, &shares_of(&public_key_package)).unwrap();
        let mut members = key_packages.values();
        let (first, second) = (members.next().unwrap(), members.next().unwrap());
        let backup = BackupV2::new(first, 3, &sk, NetworkType::Main, 0).unwrap();
        let item = |value: Vec<u8>| Item {
            typecode: ITEM_GROUP_COMMITMENT,
            value,
        };

        // The share of another member under this member's identifier.
        let mut swapped = backup.clone();
        swapped.share = BackupV2::new(second, 3, &sk, NetworkType::Main, 0)
            .unwrap()
            .share;
        let error = error_of(restore(
            swapped.clone(),
            &[item(commitment.clone())],
            NetworkType::Main,
            None,
        ));
        assert!(
            error.contains("does not match the group commitment"),
            "{error}"
        );
        // Without the item, nothing in the payload shows it.
        assert!(restore(swapped.clone(), &[], NetworkType::Main, None).is_ok());
        // And the writer refuses to export such an envelope.
        let envelope = Envelope {
            payload: Payload::V2(swapped),
            items: vec![item(commitment.clone())],
        };
        assert!(envelope.to_bytes().is_err());

        // The commitment from before the sign of the group key was fixed: the
        // same point, negated.
        let point: Option<pallas::Point> =
            pallas::Point::from_bytes(&commitment[..].try_into().unwrap()).into();
        let negated = (-point.unwrap()).to_affine().to_bytes().to_vec();
        assert!(restore(backup.clone(), &[item(negated)], NetworkType::Main, None).is_err());
        // The commitment of another group.
        let (_, other_public, other_ak) = group(3, 2);
        let other = group_commitment(&other_ak, 2, &shares_of(&other_public)).unwrap();
        assert!(restore(backup.clone(), &[item(other)], NetworkType::Main, None).is_err());
        // A wrong length for this threshold.
        let long = [&commitment[..], &commitment[..]].concat();
        assert!(restore(backup, &[item(long)], NetworkType::Main, None).is_err());

        // Verifying shares that are not those of one group give no commitment.
        let mut mixed = shares_of(&public_key_package);
        mixed[2].1 = shares_of(&other_public)[2].1;
        assert!(group_commitment(&ak, 2, &mixed).is_err());
        assert!(group_commitment(&ak, 2, &[]).is_err());
    }

    #[test]
    fn the_public_key_package_catches_what_a_payload_alone_cannot() {
        let (key_packages, public_key_package, _) = group(3, 2);
        let (_, other_group, _) = group(3, 2);
        let sk = keys::contributory_sk(&[rand::random(), rand::random()]);
        let mut members = key_packages.values();
        let (first, second) = (members.next().unwrap(), members.next().unwrap());
        let backup = BackupV2::new(first, 3, &sk, NetworkType::Main, 0).unwrap();

        let restored = restore(backup.clone(), &[], NetworkType::Main, None).unwrap();
        check_member(&restored, &public_key_package).unwrap();
        let error = error_of(check_member(&restored, &other_group));
        assert!(error.contains("not this group's key"), "{error}");

        // Another member's share: with no group commitment the restore passes.
        let mut swapped = backup.clone();
        swapped.share = BackupV2::new(second, 3, &sk, NetworkType::Main, 0)
            .unwrap()
            .share;
        let restored = restore(swapped, &[], NetworkType::Main, None).unwrap();
        let error = error_of(check_member(&restored, &public_key_package));
        assert!(
            error.contains("does not match the group's verifying share"),
            "{error}"
        );

        // A group size the group does not have.
        let mut larger = backup.clone();
        larger.n = 4;
        let restored = restore(larger, &[], NetworkType::Main, None).unwrap();
        let error = error_of(check_member(&restored, &public_key_package));
        assert!(error.contains("does not match this group"), "{error}");
    }

    #[test]
    fn forms_are_told_apart_by_their_first_bytes() {
        assert_eq!(form(A_STRING.as_bytes()), Some(Form::String));
        assert_eq!(form(A_STRING.to_uppercase().as_bytes()), Some(Form::String));
        assert_eq!(form(&hex::decode(A_PAYLOAD).unwrap()), Some(Form::Payload));
        assert_eq!(form(&[1; 68]), Some(Form::Payload));
        assert_eq!(form(b"age-encryption.org/v1\n-> x"), Some(Form::BackupFile));
        assert_eq!(
            form(b"\n  -----BEGIN AGE ENCRYPTED FILE-----\n"),
            Some(Form::BackupFileText)
        );
        assert_eq!(
            form(&[0x8a, 0x5a, 0x46, 0x52, 1, 0]),
            Some(Form::RemainingPart)
        );
        assert_eq!(form(b"ilpGUgEA"), Some(Form::RemainingPart));
        assert_eq!(form(b" ilpGQgEAAg"), Some(Form::EnvelopeText));
        assert_eq!(form(b"hello"), None);
        assert_eq!(form(b""), None);
    }
}
