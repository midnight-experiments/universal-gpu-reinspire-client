//! A wallet's keys, derived as the web wallet derives them (`src/keys.ts` of `umbra-web-client`, `keysFromSecret`):
//!
//! 1. a mnemonic's words are trimmed, lower-cased and joined by single spaces, and refused unless they are a valid
//!    BIP-39 English phrase of 12 to 24 words; its BIP-39 seed has no passphrase;
//! 2. the wallet SDK's HD derivation (`WalletSeeds.fromMasterSeed`): BIP-32 over secp256k1 at `m/44'/2400'/0'/role/0`,
//!    role 3 the Zswap seed, role 2 the Dust seed, role 0 the Night seed;
//! 3. the ledger's `ZswapSecretKeys.fromSeed` and `DustSecretKey.fromSeed`, and the Night signing key: the Night seed
//!    itself, a BIP-340 (Schnorr) key, as `signingKeyFromBip340`; the unshielded address is
//!    `addressFromKey(signatureVerifyingKey(nightSeed))`.
//!
//! A 32-byte Zswap seed in hex is taken too: shielded only, no Dust key, no Night key and no unshielded address.
//!
//! `WalletKeys` keeps the secret keys inside Rust: Swift holds a handle and passes it to the functions that need a
//! secret (`scan`, `pads`, `coinNullifier`, `dustNullifier`, `successorDustUtxo`, `draftTransfer`, whose unproved
//! transaction carries the coin and Dust secret keys to the prover, see `transfer.rs`; `draftUnshieldedTransfer`, which
//! signs with the Night key, see `unshielded.rs`). One secret is given out: `gpu_scan_secret`, the scan's scalar, for a
//! scan on the GPU (see there). The Zswap and Dust secret keys, the Night signing key and the scan's secret are zeroed
//! when the handle is dropped; the seeds, the mnemonic's words and the BIP-32 keys of the derivation are zeroed as soon
//! as the keys are made. Copies the compiler makes on the stack are not reached.

use crate::{PsError, bytes32, failed, to_hex};
use base_crypto::signatures::SigningKey;
use bech32::{Bech32m, Hrp};
use bip32::{ChildNumber, XPrv};
use bip39::{Language, Mnemonic};
use coin_structure::coin::UserAddress;
use ledger::dust::{DustPublicKey, DustSecretKey};
use rand::RngCore;
use serialize::Serializable;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use transient_crypto::curve::EmbeddedFr;
use transient_crypto::encryption;
use zeroize::{Zeroize, Zeroizing};
use zswap::keys::{SecretKeys, Seed};

/// The roles of the wallet SDK's `Roles`.
const ROLE_NIGHT_EXTERNAL: u32 = 0;
const ROLE_DUST: u32 = 2;
const ROLE_ZSWAP: u32 = 3;

/// A wallet's keys. The secrets stay here; the public keys, addresses and identifier are given out.
#[derive(uniffi::Object)]
pub struct WalletKeys {
    zswap: SecretKeys,
    /// The encryption secret key's scalar, 32 bytes little-endian: the secret the scan and the pads take.
    scan_secret: Zeroizing<[u8; 32]>,
    dust: Option<DustSecretKey>,
    /// The Night signing key, whose verifying key gives the unshielded address: what signs an unshielded spend.
    /// `k256`'s Schnorr key zeroes its scalar when dropped.
    night: Option<SigningKey>,
    coin_public_key: [u8; 32],
    encryption_public_key: [u8; 32],
    dust_public_key: Option<[u8; 32]>,
    unshielded_address: Option<[u8; 32]>,
    wallet_id: String,
}

/// A wallet's three addresses on one network, bech32m as the wallet SDK writes them. The unshielded and Dust addresses
/// are absent for a wallet opened from a Zswap seed.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct WalletAddresses {
    pub shielded: String,
    pub unshielded: Option<String>,
    pub dust: Option<String>,
}

#[uniffi::export]
impl WalletKeys {
    /// The keys of a secret as a person types it, as `keysFromSecret`: 64 hex digits (with or without `0x`) are a Zswap
    /// seed; anything else is read as a mnemonic.
    #[uniffi::constructor]
    pub fn from_secret(secret: String) -> Result<Arc<Self>, PsError> {
        let secret = Zeroizing::new(secret);
        let text = secret.trim();
        let digits = text.strip_prefix("0x").unwrap_or(text);
        if digits.len() == 64 && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            let seed = seed_from_hex(digits);
            return Ok(Arc::new(Self::from_seeds(&seed, None, None)?));
        }
        Self::from_mnemonic(text.to_string())
    }

    /// The keys of a BIP-39 mnemonic of 12 to 24 words: the Zswap, Dust and Night seeds of its HD tree.
    #[uniffi::constructor]
    pub fn from_mnemonic(mnemonic: String) -> Result<Arc<Self>, PsError> {
        let mnemonic = Zeroizing::new(mnemonic);
        let parsed = parse_mnemonic(&mnemonic)?;
        // `Mnemonic` is zeroed when dropped (bip39's `zeroize` feature).
        let master = Zeroizing::new(parsed.to_seed(""));
        drop(parsed);
        let zswap = hd_seed(&master, ROLE_ZSWAP)?;
        let dust = hd_seed(&master, ROLE_DUST)?;
        let night = hd_seed(&master, ROLE_NIGHT_EXTERNAL)?;
        Ok(Arc::new(Self::from_seeds(&zswap, Some(&dust), Some(&night))?))
    }

    /// The keys of a 32-byte Zswap seed: shielded only.
    #[uniffi::constructor]
    pub fn from_zswap_seed(seed: Vec<u8>) -> Result<Arc<Self>, PsError> {
        let seed = Zeroizing::new(seed);
        let seed = Zeroizing::new(bytes32(&seed, "a Zswap seed")?);
        Ok(Arc::new(Self::from_seeds(&seed, None, None)?))
    }

    /// The coin public key, 32 bytes (the bytes of the ledger package's `coinPublicKey` hex).
    pub fn coin_public_key(&self) -> Vec<u8> {
        self.coin_public_key.to_vec()
    }

    /// The encryption public key, 32 bytes (the bytes of the ledger package's `encryptionPublicKey` hex).
    pub fn encryption_public_key(&self) -> Vec<u8> {
        self.encryption_public_key.to_vec()
    }

    /// The Dust public key, a field element, 32 bytes little-endian; absent for a wallet opened from a Zswap seed.
    pub fn dust_public_key(&self) -> Option<Vec<u8>> {
        self.dust_public_key.map(|key| key.to_vec())
    }

    /// The unshielded (Night) address, 32 bytes; absent for a wallet opened from a Zswap seed.
    pub fn unshielded_address(&self) -> Option<Vec<u8>> {
        self.unshielded_address.map(|address| address.to_vec())
    }

    /// The name of the wallet's stored data, as `src/keys.ts` computes it: the first 24 hex digits of the SHA-256 of
    /// `<coin public key hex>/<encryption public key hex>/<Dust public key in hex, no leading zeros; empty without>`.
    /// A digest of public keys, never a secret.
    pub fn wallet_id(&self) -> String {
        self.wallet_id.clone()
    }

    /// The wallet's addresses on `network` (`preprod`, `preview`, `mainnet`, `undeployed`, …), as `addressesOf`: the
    /// prefix is `mn_<kind>` on `mainnet` and `mn_<kind>_<network>` elsewhere.
    pub fn addresses(&self, network: String) -> Result<WalletAddresses, PsError> {
        let mut shielded = [0u8; 64];
        shielded[..32].copy_from_slice(&self.coin_public_key);
        shielded[32..].copy_from_slice(&self.encryption_public_key);
        Ok(WalletAddresses {
            shielded: bech32m(&prefix("shield-addr", &network), &shielded)?,
            unshielded: self
                .unshielded_address
                .map(|a| bech32m(&prefix("addr", &network), &a))
                .transpose()?,
            dust: self
                .dust_public_key
                .map(|k| bech32m(&prefix("dust", &network), &scale_compact(&k)))
                .transpose()?,
        })
    }

    /// Whether the wallet has a Dust key (it was opened from a mnemonic).
    pub fn has_dust(&self) -> bool {
        self.dust.is_some()
    }

    /// The encryption secret key's scalar, 32 bytes little-endian: what a scan on the GPU takes (the iOS app's Metal
    /// scan), which this library cannot run. It is the only secret this library gives out. Whoever holds it can find
    /// this wallet's shielded coins in the commitments file and read them (their type, value and nonce); it cannot
    /// spend them, which takes the coin secret key, and it gives nothing of the Dust or unshielded keys. A caller holds
    /// it for one scan and zeroes its copy; it is never stored, logged or sent. The copy this returns is made by the
    /// bindings and is not zeroed when they free it.
    pub fn gpu_scan_secret(&self) -> Vec<u8> {
        self.scan_secret.to_vec()
    }
}

impl WalletKeys {
    fn from_seeds(
        zswap_seed: &[u8; 32],
        dust_seed: Option<&[u8; 32]>,
        night_seed: Option<&[u8; 32]>,
    ) -> Result<Self, PsError> {
        let zswap = SecretKeys::from(Seed::from(*zswap_seed));
        let scan_secret = Zeroizing::new(zswap.encryption_secret_key.repr());
        let mut encryption = Vec::with_capacity(32);
        zswap.enc_public_key().serialize(&mut encryption).map_err(failed)?;
        let encryption_public_key = bytes32(&encryption, "the encryption public key")?;
        // As the web wallet checks the scalar it takes for the scan: it is canonical, and it gives the encryption
        // public key (`G × secret`, what the kernel's `public_key` computes).
        let from_scalar: Option<encryption::SecretKey> = encryption::SecretKey::from_repr(&scan_secret).into();
        let mut check = Vec::with_capacity(32);
        if let Some(key) = from_scalar {
            key.public_key().serialize(&mut check).map_err(failed)?;
        }
        if EmbeddedFr::from_le_bytes(&scan_secret[..]).is_none() || check != encryption {
            return Err(failed(
                "the encryption secret key's scalar does not give the encryption public key",
            ));
        }
        let dust = dust_seed.map(DustSecretKey::derive_secret_key);
        let dust_public_key = dust.as_ref().map(|key| -> Result<[u8; 32], PsError> {
            bytes32(&DustPublicKey::from(key.clone()).0.as_le_bytes(), "the Dust public key")
        });
        let dust_public_key = dust_public_key.transpose()?;
        let night = night_seed
            .map(|seed| SigningKey::from_bytes(seed).map_err(|_| failed("the Night seed is not a signing key")))
            .transpose()?;
        let unshielded_address = night.as_ref().map(|key| UserAddress::from(key.verifying_key()).0.0);
        let coin_public_key = zswap.coin_public_key().0.0;
        let wallet_id = wallet_id_of(&coin_public_key, &encryption_public_key, dust_public_key.as_ref());
        Ok(WalletKeys {
            zswap,
            scan_secret,
            dust,
            night,
            coin_public_key,
            encryption_public_key,
            dust_public_key,
            unshielded_address,
            wallet_id,
        })
    }

    /// The scan's secret as the scalar `pss-kernel` takes.
    pub(crate) fn scan_scalar(&self) -> Result<EmbeddedFr, PsError> {
        EmbeddedFr::from_le_bytes(&self.scan_secret[..]).ok_or_else(|| failed("the scan secret is not a scalar"))
    }

    pub(crate) fn zswap(&self) -> &SecretKeys {
        &self.zswap
    }

    pub(crate) fn dust(&self) -> Result<&DustSecretKey, PsError> {
        self.dust
            .as_ref()
            .ok_or_else(|| failed("this wallet has no Dust key (it was opened from a Zswap seed)"))
    }

    /// The Night signing key, with the unshielded address it gives (32 bytes).
    pub(crate) fn night(&self) -> Result<(&SigningKey, [u8; 32]), PsError> {
        match (&self.night, self.unshielded_address) {
            (Some(key), Some(address)) => Ok((key, address)),
            _ => Err(failed(
                "this wallet has no unshielded key (it was opened from a Zswap seed)",
            )),
        }
    }
}

/// 24 new words: 256 bits from the system's random source, as the wallet SDK's `generateMnemonicWords()`. The words
/// are joined by single spaces.
#[uniffi::export]
pub fn new_mnemonic() -> Result<String, PsError> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(&mut entropy[..])
        .map_err(|_| failed("the system's random source failed"))?;
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy[..]).map_err(failed)?;
    Ok(mnemonic.to_string())
}

/// Whether `mnemonic` is a phrase `WalletKeys.fromMnemonic` takes (after trimming, lower-casing and joining its words).
#[uniffi::export]
pub fn mnemonic_is_valid(mnemonic: String) -> bool {
    let mnemonic = Zeroizing::new(mnemonic);
    parse_mnemonic(&mnemonic).is_ok()
}

/// A mnemonic's words joined by single spaces, as `normalized` in `src/keys.ts`, parsed; or a refusal.
fn parse_mnemonic(text: &str) -> Result<Mnemonic, PsError> {
    let lower = Zeroizing::new(text.trim().to_lowercase());
    let words = Zeroizing::new(lower.split_whitespace().collect::<Vec<_>>().join(" "));
    Mnemonic::parse_in(Language::English, words.as_str())
        .map_err(|_| failed("the mnemonic is not a valid BIP-39 phrase"))
}

/// The private key at `m/44'/2400'/0'/role/0` of a BIP-39 seed's HD tree: a wallet seed.
fn hd_seed(master: &[u8; 64], role: u32) -> Result<Zeroizing<[u8; 32]>, PsError> {
    let path = [
        ChildNumber(44 | ChildNumber::HARDENED_FLAG),
        ChildNumber(2400 | ChildNumber::HARDENED_FLAG),
        ChildNumber(ChildNumber::HARDENED_FLAG),
        ChildNumber(role),
        ChildNumber(0),
    ];
    // Each intermediate key's private part is zeroed when dropped (k256's `SigningKey`).
    let mut key =
        XPrv::new(&master[..]).map_err(|_| failed("the mnemonic's seed is not one a BIP-32 tree can be built from"))?;
    for child in path {
        key = key
            .derive_child(child)
            .map_err(|_| failed("BIP-32 gives no key at the wallet's path"))?;
    }
    Ok(Zeroizing::new(key.to_bytes()))
}

fn seed_from_hex(digits: &str) -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    let nibble = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c - b'A' + 10,
    };
    for (i, pair) in digits.as_bytes().chunks_exact(2).enumerate() {
        seed[i] = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    seed
}

fn wallet_id_of(coin: &[u8; 32], encryption: &[u8; 32], dust: Option<&[u8; 32]>) -> String {
    let dust_hex = dust.map(|key| integer_hex(key)).unwrap_or_default();
    let text = format!("{}/{}/{dust_hex}", to_hex(coin), to_hex(encryption));
    to_hex(&Sha256::digest(text.as_bytes()))[..24].to_string()
}

/// A 32-byte little-endian integer as JavaScript's `bigint.toString(16)` writes it: lower-case, no leading zeros.
fn integer_hex(le: &[u8; 32]) -> String {
    let big_endian: Vec<u8> = le.iter().rev().copied().collect();
    let digits = to_hex(&big_endian);
    match digits.trim_start_matches('0') {
        "" => "0".to_string(),
        rest => rest.to_string(),
    }
}

pub(crate) fn prefix(kind: &str, network: &str) -> String {
    if network == "mainnet" {
        format!("mn_{kind}")
    } else {
        format!("mn_{kind}_{network}")
    }
}

/// Bech32m with no length limit, as `bech32m.encode(prefix, bech32m.toWords(data), false)` of `@scure/base`.
fn bech32m(prefix: &str, data: &[u8]) -> Result<String, PsError> {
    let hrp = Hrp::parse(prefix).map_err(|_| failed(format!("{prefix:?} is not a bech32 prefix")))?;
    bech32::encode::<Bech32m>(hrp, data).map_err(failed)
}

/// A non-negative integer, 32 bytes little-endian, in SCALE compact encoding, as the wallet SDK's `DustAddress`
/// writes a Dust public key (`scaleCompact` in `src/keys.ts`).
pub(crate) fn scale_compact(le: &[u8; 32]) -> Vec<u8> {
    let length = le.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    let small = || le[..8].iter().rev().fold(0u64, |v, b| (v << 8) | *b as u64);
    if length <= 4 {
        let value = small();
        if value < 1 << 6 {
            return vec![(value as u8) << 2];
        }
        if value < 1 << 14 {
            return (((value << 2) | 1) as u16).to_le_bytes().to_vec();
        }
        if value < 1 << 30 {
            return (((value << 2) | 2) as u32).to_le_bytes().to_vec();
        }
    }
    let mut out = Vec::with_capacity(1 + length);
    out.push((((length - 4) as u8) << 2) | 3);
    out.extend_from_slice(&le[..length]);
    out
}

impl Drop for WalletKeys {
    fn drop(&mut self) {
        // `SecretKeys`, `DustSecretKey` and the Night `SigningKey` zero themselves when dropped, and `scan_secret` is
        // `Zeroizing`; the public parts are cleared too, so nothing of the wallet is left behind in the handle's memory.
        self.coin_public_key.zeroize();
        self.encryption_public_key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_compact_follows_the_web_wallet() {
        let le = |v: u64| {
            let mut out = [0u8; 32];
            out[..8].copy_from_slice(&v.to_le_bytes());
            out
        };
        assert_eq!(scale_compact(&le(0)), [0]);
        assert_eq!(scale_compact(&le(63)), [252]);
        assert_eq!(scale_compact(&le(64)), [1, 1]);
        assert_eq!(scale_compact(&le((1 << 14) - 1)), [0xfd, 0xff]);
        assert_eq!(scale_compact(&le(1 << 14)), [2, 0, 1, 0]);
        assert_eq!(scale_compact(&le((1 << 30) - 1)), [0xfe, 0xff, 0xff, 0xff]);
        assert_eq!(scale_compact(&le(1 << 30)), [3, 0, 0, 0, 0x40]);
        assert_eq!(
            scale_compact(&le(u64::MAX)),
            [0x13, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
        let mut full = [0xabu8; 32];
        full[31] = 0x07;
        let encoded = scale_compact(&full);
        assert_eq!(encoded[0], ((32 - 4) << 2) | 3);
        assert_eq!(&encoded[1..], &full[..]);
    }

    #[test]
    fn integer_hex_is_bigint_to_string_16() {
        let mut le = [0u8; 32];
        assert_eq!(integer_hex(&le), "0");
        le[0] = 0x0f;
        assert_eq!(integer_hex(&le), "f");
        le[1] = 0x01;
        assert_eq!(integer_hex(&le), "10f");
    }
}
