//! Backup files, from the version 2 text of the draft ZIP (zcash/zips#1413):
//! an age file whose plaintext is an envelope (see [`crate::backup2`]),
//! encrypted for recipients of the age type `mlkem768x25519`, the hybrid of
//! ML-KEM-768 and X25519 also named X-Wing. A file recorded today stays
//! closed to an adversary who can compute discrete logarithms later.
//!
//! The key that opens a file is 32 bytes, an age identity, derived from one
//! of two secrets:
//!
//! - a wallet seed, so that a user who keeps a seed has nothing new to keep:
//!   the ZIP 325 private-use key `m_metadata / 325' / coin_type' / 0' / 0' /
//!   (0x7FFFFFFF', "ZcashFROSTMemberBackupV1")`;
//! - a backup mnemonic made for backups only: 16 random bytes, shown as the
//!   word `zbackup` and 12 BIP 39 words, hashed with BLAKE2b-256 under the
//!   personalization `ZcashFROSTAgeKey`.
//!
//! No passphrase: the draft lists passphrase encryption as an open issue.
//! [`crate::profiles`] keeps this crate's own passphrase-encrypted file.
//!
//! The draft is not final. This module follows the text of 2026-12-05 and its
//! test vectors for the two derivations and for the file name.

use std::error::Error;
use std::io::{Read, Write};
use std::str::FromStr;

use base64ct::{Base64, Base64Unpadded, Encoding};
use bech32::{Bech32, Hrp};
use sha2::{Digest, Sha256};
use zcash_protocol::consensus::NetworkType;
use zeroize::{Zeroize, Zeroizing};
use zip32::ChildIndex;
use zip32::fingerprint::SeedFingerprint;
use zip32::registered::{PathElement, SecretKey};

use crate::backup2::Envelope;
use crate::profiles::wordlist;

/// The first word of a backup mnemonic. It is not a BIP 39 word, so a wallet
/// given the 13 words as a seed phrase rejects them.
pub const MNEMONIC_WORD: &str = "zbackup";
/// The subject of the ZIP 325 private-use key. The same for every wallet,
/// byte for byte: the number at its end is the version of the derivation.
pub const SEED_SUBJECT: &[u8] = b"ZcashFROSTMemberBackupV1";
/// The extension of a backup file's name.
pub const FILE_EXTENSION: &str = ".zbackup";
const ARMOR_BEGIN: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
const ARMOR_END: &str = "-----END AGE ENCRYPTED FILE-----";
const STANZA_TAG: &str = "mlkem768x25519";
/// The encapsulated key of an `mlkem768x25519` stanza: ML-KEM-768's
/// ciphertext and an X25519 share.
const ENCAPSULATED_KEY_LEN: usize = 1120;
/// The body of such a stanza: the 16-byte file key and its tag.
const STANZA_BODY_LEN: usize = 32;
/// A backup file holds an envelope and a few stanzas; anything far larger is
/// not one.
const MAX_FILE_LEN: usize = 256 * 1024;

/// The 16 bytes of a backup mnemonic. Secret: wiped when dropped.
pub struct BackupMnemonic(Zeroizing<[u8; 16]>);

impl BackupMnemonic {
    /// A new backup mnemonic, from the system's random number generator. It
    /// is never derived from a passphrase or chosen by the user.
    pub fn generate() -> BackupMnemonic {
        BackupMnemonic(Zeroizing::new(rand::random()))
    }

    /// The backup mnemonic with these 16 bytes.
    pub fn from_bytes(bytes: [u8; 16]) -> BackupMnemonic {
        BackupMnemonic(Zeroizing::new(bytes))
    }

    /// The 13 words to show the user: `zbackup`, then the 12 words BIP 39
    /// gives for the 16 bytes as entropy, in lowercase. Secret.
    pub fn to_words(&self) -> Zeroizing<String> {
        // 128 bits of entropy and the first 4 bits of their SHA-256.
        let mut bits = Zeroizing::new([0u8; 17]);
        bits[..16].copy_from_slice(self.0.as_slice());
        bits[16] = Sha256::digest(self.0.as_slice())[0] & 0xf0;
        let words = wordlist();
        let mut text = Zeroizing::new(String::from(MNEMONIC_WORD));
        for word in 0..12 {
            let mut index = 0usize;
            for bit in word * 11..word * 11 + 11 {
                index = (index << 1) | usize::from((bits[bit / 8] >> (7 - bit % 8)) & 1);
            }
            text.push(' ');
            text.push_str(words[index]);
        }
        text
    }

    /// Reads the 13 words: case is ignored, any run of whitespace is one
    /// separator. Rejects anything but `zbackup` followed by 12 BIP 39 words
    /// whose checksum matches.
    pub fn from_words(text: &str) -> Result<BackupMnemonic, Box<dyn Error>> {
        let lower = Zeroizing::new(text.to_lowercase());
        let given: Vec<&str> = lower.split_whitespace().collect();
        if given.len() != 13 || given[0] != MNEMONIC_WORD {
            return Err(format!(
                "a backup mnemonic is the word {MNEMONIC_WORD} followed by 12 words"
            )
            .into());
        }
        let words = wordlist();
        let mut bits = Zeroizing::new([0u8; 17]);
        for (position, word) in given[1..].iter().enumerate() {
            let index = words
                .binary_search(word)
                .map_err(|_| format!("word {} is not in the BIP 39 list", position + 1))?;
            for offset in 0..11 {
                if (index >> (10 - offset)) & 1 == 1 {
                    let bit = position * 11 + offset;
                    bits[bit / 8] |= 1 << (7 - bit % 8);
                }
            }
        }
        let mut entropy = Zeroizing::new([0u8; 16]);
        entropy.copy_from_slice(&bits[..16]);
        if bits[16] != Sha256::digest(entropy.as_slice())[0] & 0xf0 {
            return Err(
                "the checksum of the backup mnemonic does not match: a word is wrong".into(),
            );
        }
        Ok(BackupMnemonic(entropy))
    }
}

/// The key that opens a backup file: the 32 bytes of an age identity of type
/// `mlkem768x25519`. Secret: wiped when dropped.
pub struct BackupKey(Zeroizing<[u8; 32]>);

impl BackupKey {
    /// The key derived from a wallet seed of 32 to 252 bytes, for `network`.
    /// The account is 0 whatever account the wallet uses, and the coin type
    /// is in the path: a seed gives another key on each network.
    pub fn from_seed(seed: &[u8], network: NetworkType) -> Result<BackupKey, Box<dyn Error>> {
        let coin_type = match network {
            NetworkType::Main => 133,
            NetworkType::Test => 1,
            NetworkType::Regtest => {
                return Err("a backup key is derived for Mainnet or Testnet, not Regtest".into());
            }
        };
        let key = SecretKey::from_subpath(
            b"MetadataKeys",
            seed,
            325,
            &[
                PathElement::new(ChildIndex::hardened(coin_type), &[]),
                PathElement::new(ChildIndex::hardened(0), &[]),
                PathElement::new(ChildIndex::hardened(0), &[]),
                PathElement::new(ChildIndex::PRIVATE_USE, SEED_SUBJECT),
            ],
        )
        .map_err(|_| "a wallet seed is 32 to 252 bytes")?;
        Ok(BackupKey(Zeroizing::new(*key.data())))
    }

    /// The key derived from a backup mnemonic. The 12 words are never used as
    /// a wallet seed, and BIP 39's own seed derivation is not applied.
    pub fn from_mnemonic(mnemonic: &BackupMnemonic) -> BackupKey {
        let digest = blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"ZcashFROSTAgeKey")
            .hash(mnemonic.0.as_slice());
        BackupKey(Zeroizing::new(
            digest.as_bytes().try_into().expect("32-byte hash"),
        ))
    }

    /// Any 32 bytes are an identity.
    pub fn from_bytes(bytes: [u8; 32]) -> BackupKey {
        BackupKey(Zeroizing::new(bytes))
    }

    /// The identity in the text form of age, `AGE-SECRET-KEY-PQ-1...`. Secret.
    pub fn identity_text(&self) -> Zeroizing<String> {
        let hrp = Hrp::parse("age-secret-key-pq-").expect("valid prefix");
        let mut lower =
            bech32::encode::<Bech32>(hrp, self.0.as_slice()).expect("32 bytes fit in Bech32");
        let upper = Zeroizing::new(lower.to_uppercase());
        lower.zeroize();
        upper
    }

    /// The recipient of this key in the text form of age, `age1pq1...`. Not
    /// secret: whoever has it can write a backup file for this key.
    pub fn recipient_text(&self) -> Result<String, Box<dyn Error>> {
        Ok(self.identity()?.to_public().to_string())
    }

    fn identity(&self) -> Result<age::pq::Identity, Box<dyn Error>> {
        age::pq::Identity::from_str(&self.identity_text())
            .map_err(|e| format!("not a backup key: {e}").into())
    }
}

/// Writes a backup file that each of `keys` opens: an age file with one
/// `mlkem768x25519` stanza per key, whose plaintext is the envelope under
/// wrapper `0x00`.
///
/// The file is opened again with every key before it is returned: a backup
/// that cannot be read is never handed over.
pub fn encrypt(envelope: &Envelope, keys: &[&BackupKey]) -> Result<Vec<u8>, Box<dyn Error>> {
    if keys.is_empty() {
        return Err("a backup file needs at least one key".into());
    }
    let plaintext = envelope.to_bytes()?;
    let recipients: Vec<age::pq::Recipient> = keys
        .iter()
        .map(|key| key.identity().map(|identity| identity.to_public()))
        .collect::<Result<_, _>>()?;
    let encryptor = age::Encryptor::with_recipients(
        recipients
            .iter()
            .map(|recipient| recipient as &dyn age::Recipient),
    )
    .map_err(|e| format!("backup file: {e}"))?;
    let mut file = Vec::new();
    let mut writer = encryptor.wrap_output(&mut file)?;
    writer.write_all(&plaintext)?;
    writer.finish()?;
    for key in keys {
        if *open(&file, key)? != *plaintext {
            return Err("the backup file does not give back what was written".into());
        }
    }
    Ok(file)
}

/// Opens a backup file with `key` and reads its envelope, under the draft's
/// rules for a decoder.
pub fn decrypt(file: &[u8], key: &BackupKey) -> Result<Envelope, Box<dyn Error>> {
    Envelope::from_bytes(&open(file, key)?)
}

/// The plaintext of a backup file.
fn open(file: &[u8], key: &BackupKey) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
    if file.len() > MAX_FILE_LEN {
        return Err("too large to be a backup file".into());
    }
    check_stanzas(file)?;
    let identity = key.identity()?;
    let decryptor = age::Decryptor::new(file).map_err(|e| format!("not a backup file: {e}"))?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|e| match e {
            age::DecryptError::NoMatchingKeys => {
                "this key does not open the backup file".to_string()
            }
            other => format!("the backup file does not open: {other}"),
        })?;
    let mut plaintext = Zeroizing::new(Vec::new());
    reader
        .read_to_end(&mut plaintext)
        .map_err(|e| format!("the backup file is damaged: {e}"))?;
    Ok(plaintext)
}

/// Rejects a file one of whose `mlkem768x25519` stanzas is not well formed:
/// exactly one argument, the canonical unpadded base64 of 1120 bytes, and a
/// body of 32 bytes. Every stanza of that type is checked, not only the one
/// that opens the file. Stanzas of other types are skipped, and whether the
/// rest is an age file is left to the age library.
fn check_stanzas(file: &[u8]) -> Result<(), Box<dyn Error>> {
    let malformed = || "the backup file holds a malformed mlkem768x25519 stanza";
    // The header is text and ends at the line that starts with "---".
    let mut lines = file.split(|&b| b == b'\n');
    let mut line = lines.next();
    while let Some(current) = line {
        if current.starts_with(b"---") {
            return Ok(());
        }
        line = lines.next();
        let Some(arguments) = current.strip_prefix(b"-> ") else {
            continue;
        };
        let mut arguments = arguments.split(|&b| b == b' ');
        if arguments.next() != Some(STANZA_TAG.as_bytes()) {
            continue;
        }
        let (Some(encapsulated), None) = (arguments.next(), arguments.next()) else {
            return Err(malformed().into());
        };
        let encapsulated = std::str::from_utf8(encapsulated).map_err(|_| malformed())?;
        let decoded = Base64Unpadded::decode_vec(encapsulated).map_err(|_| malformed())?;
        if decoded.len() != ENCAPSULATED_KEY_LEN {
            return Err(malformed().into());
        }
        // The body: lines of 64 characters, then one shorter line that ends it.
        let mut body = String::new();
        loop {
            let Some(part) = line else {
                return Err(malformed().into());
            };
            line = lines.next();
            body.push_str(std::str::from_utf8(part).map_err(|_| malformed())?);
            if part.len() < 64 {
                break;
            }
            if part.len() > 64 || body.len() > 64 {
                return Err(malformed().into());
            }
        }
        let decoded = Base64Unpadded::decode_vec(&body).map_err(|_| malformed())?;
        if decoded.len() != STANZA_BODY_LEN {
            return Err(malformed().into());
        }
    }
    Ok(())
}

/// The text form of a backup file: the ASCII armor of the age specification,
/// in lines of 64 characters that each end with a line feed.
pub fn to_text(file: &[u8]) -> String {
    let encoded = Base64::encode_string(file);
    let mut text = String::with_capacity(encoded.len() + encoded.len() / 64 + 80);
    text.push_str(ARMOR_BEGIN);
    text.push('\n');
    for line in encoded.as_bytes().chunks(64) {
        text.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        text.push('\n');
    }
    text.push_str(ARMOR_END);
    text.push('\n');
    text
}

/// Reads the text form of a backup file. ASCII whitespace before the first
/// line and after the last is ignored, and a line can end with a line feed or
/// with a carriage return and a line feed. Anything else is rejected: other
/// text before or after, a line longer than 64 characters, a line other than
/// the last one shorter than 64, an empty line, or base64 that is not
/// canonical.
pub fn from_text(text: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let wrong = || "not the text of a backup file";
    let trimmed = text.trim_matches(|c: char| c.is_ascii_whitespace());
    let mut lines: Vec<&str> = trimmed
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    if lines.len() < 3 || lines.first() != Some(&ARMOR_BEGIN) || lines.pop() != Some(ARMOR_END) {
        return Err(wrong().into());
    }
    let body = &lines[1..];
    let mut encoded = String::new();
    for (position, line) in body.iter().enumerate() {
        let last = position + 1 == body.len();
        if line.is_empty() || line.len() > 64 || (!last && line.len() != 64) {
            return Err(wrong().into());
        }
        encoded.push_str(line);
    }
    Ok(Base64::decode_vec(&encoded).map_err(|_| wrong())?)
}

/// What the name of a backup file says about the key that opens it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameHint {
    /// A wallet seed, whose fingerprint starts with these 8 characters.
    Seed(String),
    /// A backup mnemonic.
    Mnemonic,
    /// Nothing: try every key.
    None,
}

/// The 8 characters that name a wallet seed in a file name: the start, after
/// `zip32seedfp1`, of the text form of its ZIP 32 seed fingerprint.
pub fn seed_tag(seed: &[u8]) -> Result<String, Box<dyn Error>> {
    let fingerprint = SeedFingerprint::from_seed(seed).ok_or("a wallet seed is 32 to 252 bytes")?;
    let text = fingerprint.to_string();
    let tag = text
        .strip_prefix("zip32seedfp1")
        .and_then(|rest| rest.get(..8))
        .ok_or("unexpected text form of a seed fingerprint")?;
    Ok(tag.to_string())
}

/// The name of a backup file whose key comes from this wallet seed:
/// `<prefix>-seed-<tag>.zbackup`. The tag links the backup files of one seed,
/// and whoever knows that seed's fingerprint recognises them.
pub fn seed_file_name(prefix: &str, seed: &[u8]) -> Result<String, Box<dyn Error>> {
    Ok(format!("{prefix}-seed-{}{FILE_EXTENSION}", seed_tag(seed)?))
}

/// The name of a backup file whose key comes from a backup mnemonic:
/// `<prefix>-key.zbackup`.
pub fn mnemonic_file_name(prefix: &str) -> String {
    format!("{prefix}-key{FILE_EXTENSION}")
}

/// Reads a file name without regard to case. A hint only: a user can rename a
/// file, so a backup file is never rejected for its name. The name says which
/// key to try first.
pub fn name_hint(name: &str) -> NameHint {
    let lower = name.to_lowercase();
    let Some(stem) = lower.strip_suffix(FILE_EXTENSION) else {
        return NameHint::None;
    };
    if stem.ends_with("-key") {
        return NameHint::Mnemonic;
    }
    match stem.rsplit_once("-seed-") {
        Some((_, tag)) if tag.len() == 8 && tag.is_ascii() => NameHint::Seed(tag.to_string()),
        _ => NameHint::None,
    }
}

#[cfg(test)]
mod tests {
    use age::secrecy::ExposeSecret;

    use super::*;
    use crate::backup2::{BackupV2, Item, Payload};

    // The draft's "Test vectors for the backup file".
    const SEED_MAINNET: &str =
        "AGE-SECRET-KEY-PQ-1S9DDNTSD7VDF83JPUVNG7ZJH9442TPWU52GJGF4TQMDWCHCS3G4Q2H5CFH";
    const SEED_TESTNET: &str =
        "AGE-SECRET-KEY-PQ-1R9N6ARVSZG2KF2TK74UENF9DRA93ML0WHHCGZGR7XDVDKM50PC6QK2UNLN";
    const SEED_FILE_NAME: &str = "x-seed-natt0kp8.zbackup";
    const ZERO_MNEMONIC: &str = "zbackup abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const ZERO_MNEMONIC_KEY: &str =
        "AGE-SECRET-KEY-PQ-1SHSSJLC0H5ALRZ5X37TNKM3V657LEYN5H2Q5PGA8Z06HE5VFVULSLYN8SQ";
    /// Vector A of the draft's version 2 payloads.
    const A_STRING: &str = "zkfrost1qgqqqqsrqqqje2494h72mzkqhwx9phxmhs0f2jp9heqrl9l5f0qad32ru9w57wlqxg5sqfx0z0rjgavgsczgupvrf4ws5ezwnj8p2ht7pwkr7f2cddk25ywr5r0l5hepmvdjcmx89kdk47whw7yyctra8cr263uhx2lvgm8wzyxsk7mugr";

    fn vector_seed() -> Vec<u8> {
        (0u8..64).collect()
    }

    fn envelope() -> Envelope {
        Envelope {
            payload: Payload::V2(BackupV2::decode(A_STRING).unwrap()),
            items: vec![Item {
                typecode: 0xc0,
                value: b"test and more".to_vec(),
            }],
        }
    }

    fn error_of<T>(result: Result<T, Box<dyn Error>>) -> String {
        match result {
            Ok(_) => panic!("accepted"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn derives_the_keys_of_the_draft_vectors() {
        let seed = vector_seed();
        let mainnet = BackupKey::from_seed(&seed, NetworkType::Main).unwrap();
        let testnet = BackupKey::from_seed(&seed, NetworkType::Test).unwrap();
        assert_eq!(mainnet.identity_text().as_str(), SEED_MAINNET);
        assert_eq!(testnet.identity_text().as_str(), SEED_TESTNET);
        assert_eq!(seed_file_name("x", &seed).unwrap(), SEED_FILE_NAME);

        let mnemonic = BackupMnemonic::from_bytes([0; 16]);
        assert_eq!(mnemonic.to_words().as_str(), ZERO_MNEMONIC);
        let key = BackupKey::from_mnemonic(&BackupMnemonic::from_words(ZERO_MNEMONIC).unwrap());
        assert_eq!(key.identity_text().as_str(), ZERO_MNEMONIC_KEY);

        // The text this module writes is the text the age library writes.
        for key in [&mainnet, &testnet, &key] {
            let identity = key.identity().unwrap();
            assert_eq!(
                identity.to_string().expose_secret(),
                key.identity_text().as_str()
            );
            assert!(key.recipient_text().unwrap().starts_with("age1pq1"));
        }

        // A wallet seed is 32 to 252 bytes, and Regtest has no key.
        assert!(BackupKey::from_seed(&[1; 31], NetworkType::Main).is_err());
        assert!(BackupKey::from_seed(&[1; 253], NetworkType::Main).is_err());
        assert!(BackupKey::from_seed(&[1; 32], NetworkType::Main).is_ok());
        assert!(BackupKey::from_seed(&[1; 252], NetworkType::Main).is_ok());
        assert!(BackupKey::from_seed(&seed, NetworkType::Regtest).is_err());
        assert!(seed_file_name("x", &[1; 31]).is_err());
    }

    #[test]
    fn backup_mnemonic_reading_rules() {
        for _ in 0..50 {
            let mnemonic = BackupMnemonic::generate();
            let words = mnemonic.to_words();
            assert_eq!(words.split(' ').count(), 13);
            assert_eq!(words.as_str(), words.to_lowercase());
            let read = BackupMnemonic::from_words(&words).unwrap();
            assert_eq!(*read.0, *mnemonic.0);
        }
        // Case, and any whitespace between, before and after the words.
        let messy = format!(
            "  {}\t\n",
            ZERO_MNEMONIC.to_uppercase().replace(' ', "  \n ")
        );
        assert_eq!(*BackupMnemonic::from_words(&messy).unwrap().0, [0; 16]);

        let read = |text: &str| error_of(BackupMnemonic::from_words(text).map(|_| ()));
        let twelve = ZERO_MNEMONIC.strip_prefix("zbackup ").unwrap();
        assert!(read(twelve).contains("followed by 12 words"));
        assert!(read(&format!("{ZERO_MNEMONIC} about")).contains("followed by 12 words"));
        assert!(read(&format!("abandon {twelve}")).contains("followed by 12 words"));
        assert!(read(&ZERO_MNEMONIC.replace("about", "abouts")).contains("word 12 is not"));
        assert!(read(&ZERO_MNEMONIC.replace("about", "zbackup")).contains("word 12 is not"));
        assert!(read(&ZERO_MNEMONIC.replace("about", "abandon")).contains("checksum"));
        // The first word is not a BIP 39 word: no wallet takes the 13 words
        // as a seed phrase.
        assert!(wordlist().binary_search(&MNEMONIC_WORD).is_err());
        // The key is not what BIP 39 would derive from the 12 words.
        assert_eq!(MNEMONIC_WORD, "zbackup");
    }

    #[test]
    fn a_backup_file_opens_with_each_of_its_keys_and_no_other() {
        let seed_key = BackupKey::from_seed(&vector_seed(), NetworkType::Main).unwrap();
        let mnemonic_key = BackupKey::from_mnemonic(&BackupMnemonic::generate());
        let other = BackupKey::from_mnemonic(&BackupMnemonic::generate());
        let envelope = envelope();

        let file = encrypt(&envelope, &[&seed_key, &mnemonic_key]).unwrap();
        assert!(file.starts_with(b"age-encryption.org/v1\n-> mlkem768x25519 "));
        assert_eq!(
            crate::backup2::form(&file),
            Some(crate::backup2::Form::BackupFile)
        );
        let stanzas = file
            .split(|&b| b == b'\n')
            .filter(|line| line.starts_with(b"-> mlkem768x25519 "))
            .count();
        assert_eq!(stanzas, 2);
        assert_eq!(decrypt(&file, &seed_key).unwrap(), envelope);
        assert_eq!(decrypt(&file, &mnemonic_key).unwrap(), envelope);
        let error = error_of(decrypt(&file, &other));
        assert!(error.contains("does not open"), "{error}");
        // The key of the other network is another key.
        let testnet = BackupKey::from_seed(&vector_seed(), NetworkType::Test).unwrap();
        assert!(decrypt(&file, &testnet).is_err());

        // Two files for the same key and envelope differ: nothing links them.
        let again = encrypt(&envelope, &[&seed_key]).unwrap();
        assert_ne!(again, encrypt(&envelope, &[&seed_key]).unwrap());
        assert!(encrypt(&envelope, &[]).is_err());

        // Any changed byte of the payload part is caught.
        let header_end = file.windows(4).position(|w| w == b"\n---").unwrap();
        for at in [header_end + 60, file.len() - 20, file.len() - 1] {
            let mut damaged = file.clone();
            damaged[at] ^= 1;
            assert!(decrypt(&damaged, &seed_key).is_err(), "byte {at}");
        }
        assert!(decrypt(&file[..file.len() - 1], &seed_key).is_err());
        assert!(decrypt(b"", &seed_key).is_err());
        assert!(decrypt(A_STRING.as_bytes(), &seed_key).is_err());
    }

    /// What is inside has to be an envelope: an age file for the right key
    /// that holds anything else is not a backup file.
    #[test]
    fn the_plaintext_must_be_an_envelope() {
        let key = BackupKey::from_mnemonic(&BackupMnemonic::generate());
        let seal = |plaintext: &[u8]| {
            let recipient = key.identity().unwrap().to_public();
            let encryptor =
                age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                    .unwrap();
            let mut file = Vec::new();
            let mut writer = encryptor.wrap_output(&mut file).unwrap();
            writer.write_all(plaintext).unwrap();
            writer.finish().unwrap();
            file
        };
        let bytes = envelope().to_bytes().unwrap();
        assert_eq!(decrypt(&seal(&bytes), &key).unwrap(), envelope());
        // The payload alone, the text of the envelope, an envelope under
        // another wrapper, nothing.
        assert!(error_of(decrypt(&seal(&bytes[6..]), &key)).contains("not a backup envelope"));
        let text = envelope().to_text().unwrap();
        assert!(decrypt(&seal(text.as_bytes()), &key).is_err());
        let mut wrapped = bytes.to_vec();
        wrapped[5] = 1;
        assert!(error_of(decrypt(&seal(&wrapped), &key)).contains("wrapper 0x01"));
        assert!(decrypt(&seal(b""), &key).is_err());
    }

    #[test]
    fn a_malformed_stanza_is_refused_wherever_it_is() {
        let key = BackupKey::from_mnemonic(&BackupMnemonic::generate());
        let file = encrypt(&envelope(), &[&key]).unwrap();
        let text = |file: &[u8]| String::from_utf8_lossy(file).into_owned();
        let header_end = file.windows(4).position(|w| w == b"\n---").unwrap() + 1;
        let (header, rest) = file.split_at(header_end);
        let header = text(header);
        let lines: Vec<&str> = header.lines().collect();
        // age-encryption.org/v1, the stanza line, its body, and maybe a stanza
        // of another type that the library adds.
        assert!(lines[1].starts_with("-> mlkem768x25519 "));
        assert_eq!(lines[2].len(), 43);
        let rebuild = |changed: Vec<String>| {
            let mut bytes = (changed.join("\n") + "\n").into_bytes();
            bytes.extend_from_slice(rest);
            bytes
        };
        let malformed = |bytes: &[u8]| {
            let error = error_of(decrypt(bytes, &key));
            assert!(error.contains("malformed mlkem768x25519 stanza"), "{error}");
        };
        let owned = || lines.iter().map(|l| l.to_string()).collect::<Vec<_>>();

        // A second argument.
        let mut changed = owned();
        changed[1] = format!("{} extra", lines[1]);
        malformed(&rebuild(changed));
        // No argument.
        let mut changed = owned();
        changed[1] = "-> mlkem768x25519".to_string();
        malformed(&rebuild(changed));
        // An encapsulated key one byte short.
        let mut changed = owned();
        changed[1] = lines[1][..lines[1].len() - 2].to_string();
        malformed(&rebuild(changed));
        // Padded base64.
        let mut changed = owned();
        changed[1] = format!("{}==", &lines[1][..lines[1].len() - 2]);
        malformed(&rebuild(changed));
        // A body that is not 32 bytes.
        let mut changed = owned();
        changed[2] = lines[2][..39].to_string();
        malformed(&rebuild(changed));
        // A second stanza of the type, malformed, after the one that opens
        // the file: it is not skipped.
        let mut changed = owned();
        changed.insert(3, "-> mlkem768x25519 AAAA".to_string());
        changed.insert(4, lines[2].to_string());
        malformed(&rebuild(changed));
        // A stanza of another type is not this module's business: the file is
        // then refused by the library, for the header's MAC.
        let mut changed = owned();
        changed.insert(3, "-> other-type AAAA".to_string());
        changed.insert(4, "AAAA".to_string());
        let error = error_of(decrypt(&rebuild(changed), &key));
        assert!(!error.contains("malformed mlkem768x25519"), "{error}");
        // Untouched, the header still opens.
        assert!(decrypt(&rebuild(owned()), &key).is_ok());
    }

    #[test]
    fn text_form_reading_rules() {
        let key = BackupKey::from_mnemonic(&BackupMnemonic::generate());
        let file = encrypt(&envelope(), &[&key]).unwrap();
        let text = to_text(&file);
        assert!(text.starts_with("-----BEGIN AGE ENCRYPTED FILE-----\n"));
        assert!(text.ends_with("\n-----END AGE ENCRYPTED FILE-----\n"));
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[1..lines.len() - 2].iter().all(|l| l.len() == 64));
        assert!((1..=64).contains(&lines[lines.len() - 2].len()));
        assert_eq!(from_text(&text).unwrap(), file);
        assert_eq!(
            crate::backup2::form(text.as_bytes()),
            Some(crate::backup2::Form::BackupFileText)
        );
        assert_eq!(
            decrypt(&from_text(&text).unwrap(), &key).unwrap(),
            envelope()
        );

        // Whitespace around, and both line endings.
        assert_eq!(from_text(&format!("\n \t{text}\n\n ")).unwrap(), file);
        assert_eq!(from_text(&text.replace('\n', "\r\n")).unwrap(), file);
        assert_eq!(from_text(text.trim_end()).unwrap(), file);

        let refused = |text: &str| assert!(from_text(text).is_err(), "{text}");
        refused(&format!("backup of member 1\n{text}"));
        refused(&format!("{text}see you\n"));
        refused(&text.replacen('\n', "\n\n", 2));
        refused(&text.replace("-----END AGE ENCRYPTED FILE-----", ""));
        refused(&text.replace("BEGIN AGE", "BEGIN  AGE"));
        refused("");
        refused("-----BEGIN AGE ENCRYPTED FILE-----\n-----END AGE ENCRYPTED FILE-----\n");
        // A line longer than 64 characters, and a short line before the last.
        let rebuilt = |body: Vec<String>| {
            format!(
                "{}
{}
{}
",
                lines[0],
                body.join(
                    "
"
                ),
                lines[lines.len() - 1]
            )
        };
        let body: Vec<String> = lines[1..lines.len() - 1]
            .iter()
            .map(|l| l.to_string())
            .collect();
        assert!(body.len() > 3);
        assert_eq!(from_text(&rebuilt(body.clone())).unwrap(), file);
        let mut long = body.clone();
        let second = long.remove(1);
        long[0].push_str(&second);
        refused(&rebuilt(long));
        let mut short = body.clone();
        let moved = short[0].split_off(60);
        short.insert(1, moved);
        refused(&rebuilt(short));
        // A character outside the alphabet.
        let mut foreign = body.clone();
        foreign[0].replace_range(0..1, "*");
        refused(&rebuilt(foreign));
        // Base64 that is not canonical, and base64 without its padding.
        let tiny = |body: &str| {
            format!(
                "-----BEGIN AGE ENCRYPTED FILE-----
{body}
-----END AGE ENCRYPTED FILE-----
"
            )
        };
        assert_eq!(from_text(&tiny("QQ==")).unwrap(), b"A");
        refused(&tiny("QR=="));
        refused(&tiny("QQ"));
        refused(&tiny("QQ=="[..3].as_ref()));
    }

    #[test]
    fn file_names_are_a_hint_only() {
        let seed = vector_seed();
        assert_eq!(seed_tag(&seed).unwrap(), "natt0kp8");
        assert_eq!(
            name_hint(&seed_file_name("my group", &seed).unwrap()),
            NameHint::Seed("natt0kp8".into())
        );
        assert_eq!(
            name_hint("X-SEED-NATT0KP8.ZBACKUP"),
            NameHint::Seed("natt0kp8".into())
        );
        assert_eq!(mnemonic_file_name("x"), "x-key.zbackup");
        assert_eq!(name_hint("x-key.zbackup"), NameHint::Mnemonic);
        assert_eq!(name_hint("Member-1-KEY.zbackup"), NameHint::Mnemonic);
        for name in [
            "backup.zbackup",
            "x-seed-natt0kp.zbackup",
            "x-seed-natt0kp88.zbackup",
            "x-seed-natt0kp8.txt",
            "x-key.age",
            "",
        ] {
            assert_eq!(name_hint(name), NameHint::None, "{name}");
        }
    }
}
