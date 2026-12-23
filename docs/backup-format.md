# FROST member backup for shielded Zcash: a common format (draft)

Status: discussion draft. The ZIP, co-owned with aryaethn, is open as
[zcash/zips#1432](https://github.com/zcash/zips/pull/1432) and is the reference. Comments welcome.

## Why

Every FROST wallet for shielded ZEC has its own member backup: Zkool has the `zkfrost` string
([zkool2#1337](https://github.com/hhanh00/zkool2/pull/1337), shipped in Zkool 6.35.0), Zafe an
encrypted file, Konclave a share export. A member can't restore their seat in another app. The goal is a small common format that
any app can read, with room for app-specific data.

## What a member backup holds

Exactly what is needed to rebuild one member, nothing else:

| Field | Size | Notes |
|---|---|---|
| participant identifier | see below | the member's FROST identifier |
| `t`, `n` | 1 byte each | threshold and group size |
| signing share | 32 bytes | the member's share of `ask` |
| `sk` | 32 bytes | the group's shared Orchard spending key; `nk` and `rivk` are derived from it, the legacy way or under ZIP 2005 (`use_qsk = true`, which also gives `qsk` and `qk`, and uses `ak` for `rivk`) |

`ak` is not stored: it comes from the group's UFVK, which the restore asks for. The format does not
care how `sk` was agreed (mailbox addresses in Zkool, COCKTAIL-DKG elsewhere), only what is kept.

Version 1 doesn't say which derivation the group uses. Zkool writes the same string for its legacy
groups and for its ZIP 2005 ones, and the restore tells them apart by checking both against the UFVK.
For a legacy group the string is a device-loss backup only: the notes are not quantum recoverable.

## Encoding

A bech32m string with the human-readable part `zkfrost` (no 90-character limit, as in ZIP 316)
whose payload starts with a version byte.
Version 1 is byte-for-byte Zkool's 68-byte `zkfrost` payload (version, id, t, n, share, sk), so
existing Zkool backups stay valid. The payload names no network and the prefix is the same on
mainnet and testnet: the UFVK gives the network, and the restore's check against it catches a string
from another group on either network.

As ZIP 173 requires, the bits left over when the string is converted back to bytes must be at most 4
and all zero (a version 1 string leaves 1 bit). Decoders that drop them unchecked accept a second
spelling of the same payload. Zkool 6.35.0 does; 6.36.0 has the fix
([zkool2#1468](https://github.com/hhanh00/zkool2/pull/1468)), and frost-zec rejects it.

The stored share is the one that matches the `ak` in the UFVK. Key generation can output a group key
with an odd y-coordinate, which Orchard does not accept; the group key and every share are then
negated. reddsa does this at the end of its DKG and dealer key generation (the one Zkool calls), and
frost-client does it after the DKG. aryaethn forced DKGs whose raw group key came out odd: Zkool's
and frost-client's shares were byte-identical, both rebuilt from the share and signed under `ak`,
and the unflipped share failed. An app on plain frost-core that skips the flip would export a wrong
share about half the time.

## Restore

Inputs: the string and the group's UFVK. Refuse a share that is not a canonical scalar, or is zero
(its verifying share is the identity, which ZIP 312 does not allow). Recompute `nk` and `rivk` from
`sk` and `ak` under each known derivation (legacy and ZIP 2005): the one that matches the UFVK is the
group's. If none matches, refuse the string (it belongs to another group). Then rebuild the key
package from the identifier, the share, `t` and `ak`.

The UFVK check proves `sk`, not the share. A wrong share is caught at the first signing, when the
signers' verifying shares, which travel with their commitments, are interpolated against `ak`. So the
format relies on the signing messages carrying verifying shares, even though the transport is out of
scope here.

Nor does it prove `ak`. Every member knows `sk`, so one of them can build a UFVK around an `ak` of
its own that passes the check, and the restored wallet would then show addresses that member alone
can spend from. Take the UFVK from the member's own export. When the group's public key package is
at hand, check the share, `ak` and `t` against it: frost-zec does this before `backup restore
--save` replaces a stored key.

## Optional profiles

Selected by the version byte, never the baseline:

- **Passphrase.** The payload is encrypted with a memory-hard KDF (e.g. Argon2id) and an AEAD (e.g.
  XChaCha20-Poly1305). Being symmetric, it stays safe after a discrete-log break. A leaked string is
  useless without the passphrase; a forgotten passphrase loses the backup.
- **Shamir share of `sk`.** A t-of-n share of `sk` (byte-wise over GF(256), as in SLIP-39) instead of
  `sk` itself, so one leaked string doesn't give `qsk`. It only helps if `sk` can't be rederived from
  data the devices keep (it can in Zkool), `sk` still exists in full during setup and when the
  recovery proof is made, and it departs from ZIP 2005's "every participant holds `qsk`". The restore
  can no longer check the string against the UFVK by itself.

## Open points

- **Identifier encoding.** Zkool uses a 1-byte identifier (1 to n). frost-client derives a full
  32-byte scalar as `Identifier::derive(session_id || pubkey)`, and Zafe as
  `Identifier::derive("Zafe member identifier v1" || vault_id || identity_pk)`. With two of the three
  implementations on full identifiers, a type byte followed by a short or a full identifier is needed
  for their groups to fit.
- **Birthday height.** Left out of the string: zcash/zips#1401 proposes to carry it in the UFVK, which
  the restore already needs. Until then, Zkool restores from Orchard activation by default (block
  1,687,104 on mainnet), and a Zkool ZIP 2005 group (dkg-2, from zkool2#1337) can start at Ironwood
  activation (block 3,428,143), since such groups were created after NU6.3.
- **Derivation profile.** Version 1 doesn't record the derivation: a restore finds it by trying each
  known one against the UFVK, which works only while there are few of them and the UFVK is at hand.
  The group descriptor should record it as an explicit identifier instead (Zafe already keeps
  `use_qsk` in its vault descriptor), so the same envelope stays valid if another derivation scheme
  appears later (raised by benjoshyo on the forum thread). This is separate from how `sk` is agreed,
  which the format still leaves open.
- **Test vectors** for each later version (version 1: see below).

The version 2 text answers the first three (next section).

## Version 2 (draft)

A version 2 of the format is under discussion in
[zcash/zips#1413](https://github.com/zcash/zips/issues/1413). It is not final, and the pull request
above holds version 1 only. frost-zec implements the text as it stood on 2026-12-05 so that the
draft can be tried: [src/backup2.rs](../src/backup2.rs) and
[src/backup_file.rs](../src/backup_file.rs). If the draft changes, what was written with this code
may no longer be read by the final format: do not make it your only backup.

What version 2 changes:

- **The payload restores on its own.** It names the network, records where `nk` and `rivk` come
  from (ZIP 2005, Zkool's older derivation, or a stored viewing key for a group that has no `sk`),
  carries `ak` and a birthday height, and holds the identifier in a short form (1 to 255) or in full
  (32 bytes). There are four layouts, of 107 to 170 bytes, so a string has 186 to 286 characters. The
  restore applies the recorded derivation and no other. It no longer needs the UFVK; when it is given
  one, that must be the key the payload gives.
- **An envelope carries optional items after the payload.** It is `0x8A "ZFB"`, a container version,
  a wrapper byte, the payload, then the items (typecode, length, value) in increasing order of
  typecode. Its text is base64url and starts with `ilpGQgE`. frost-zec writes one item, the group
  commitment: the `t - 1` points that, with `ak`, give every member's verifying share. With it the
  restore checks the signing share at once, instead of at the first signing. A string never carries
  items, so a restore from a string checks the share against nothing.
- **A backup file is an age file** whose plaintext is an envelope, written for recipients of the
  age type `mlkem768x25519` only (ML-KEM-768 with X25519). A copy of the file made today stays closed
  to someone who can compute discrete logarithms later, which a file under X25519 alone would not.
  There is no passphrase. The key that opens the file is an age identity, derived from a wallet seed
  (a ZIP 325 private-use key, so a user who keeps a seed has nothing new to keep) or from a backup
  mnemonic: 16 random bytes, shown as the word `zbackup` followed by 12 BIP 39 words. The command-line
  tool uses a backup mnemonic; the seed derivation is in the library for wallets.

```bash
cargo run -- backup export --as 2 --v2 --birthday <height>    # a version 2 string
cargo run -- backup file --as 2 --birthday <height> --out member-2-key.zbackup   # shows the 13 words once
cargo run -- backup restore --in member-2-key.zbackup --save  # asks for the 13 words
```

The draft names a file opened by a backup mnemonic `<prefix>-key.zbackup`, and one opened by a
wallet seed `<prefix>-seed-<8 characters of the seed's fingerprint>.zbackup`. The name is a hint for
which key to try, never a condition: a renamed file opens the same.

Checked against the draft's test vectors: the two version 2 payloads and their strings, the keys
that one seed gives on Mainnet and on Testnet, the file name for that seed, and the key of the
all-zero backup mnemonic. On groups made by this crate's DKG, the group commitment computed from the
members' verifying shares is checked against every member's signing share, and on a dealer's group
it equals the commitment the dealer publishes.

In a recovery ([docs/spec.md](spec.md) § 7.2), a new coordinator can restore the lost
coordinator's own member from such a file, in place of member 3: `recovery::restore_member_v2`
checks it against the co-signer's description of the old group, and the old account is swept as
after any loss.

Not implemented: the payload kept in two parts ("Keeping the secret fields apart" in the draft),
passphrase encryption (an open issue of the draft), and the items registered to other wallets, which
are read and skipped.

Checked by hand against the `age` tool, version 1.4.0 (5 December 2026, its Windows build), in
both directions. The tool opens a file written by this code, in bytes and in the text form, and
gives the envelope this code reads, byte for byte. This code restores a member from a file the tool
wrote for the same recipient, with and without `-a`, and the restored key file is the original one.
`age-keygen -y` gives the recipient this code computes, for a key from a backup mnemonic and for a
key from a seed. `age-inspect` lists the recipient types `mlkem768x25519` and one grease stanza, and
reports post-quantum encryption. The tool is not part of the test suite, which runs both directions
against the Rust `age` crate (0.13.0).

## Implementations and test vectors

Version 1 is implemented by Zkool (`rust/src/frost/backup.rs`, released in
6.35.0) and by frost-zec ([src/backup.rs](../src/backup.rs), commands
`backup export` and `backup restore`), written separately.
[tests/fixtures/frost-member-backup-vectors.json](../tests/fixtures/frost-member-backup-vectors.json)
covers a ZIP 2005 group, a legacy group with the ZIP 2005 key Zkool's upgrade
builds from the same `sk` and `ak`, a 3-of-5 group, an uppercase string, 17
strings to reject and three cases that the restore must reject.
[tools/zip-vectors](../tools/zip-vectors) generates it, checks it against
Zkool's own decoder and derivation matcher (Zkool 6.35.0 rejects every bad
string except the two padding cases and the threshold of 1; 6.36.0 rejects
those too), and checks that
every t-subset of members restored from their strings signs under `ak`.

[tests/fixtures/zcash-test-vectors](../tests/fixtures/zcash-test-vectors) holds
the same kinds of cases as generated by the Python code proposed in
[zcash/zcash-test-vectors#136](https://github.com/zcash/zcash-test-vectors/pull/136). The tests of [src/backup.rs](../src/backup.rs) and
tools/zip-vectors check them too.

## Out of scope

How `sk` is agreed, the DKG, and the signing transport. One note on transport: Zkool's memo
transport had to split its signing package into one memo per signer, because a single 512-byte memo
stopped fitting at t = 4 (zkool2#1339, fixed by #1342); its round-1 DKG message still caps t at 13.
Signing messages should stay independent of the transport (QR codes or files have no such limit).

Related: zkool2#1338 (open) proposes to reduce a Zkool member's stored state to the `zkfrost` payload
plus `ak`, the DKG version and a mailbox seed, which matches the content above.
