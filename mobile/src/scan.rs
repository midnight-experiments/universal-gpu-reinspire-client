//! The scan of `file/commitments` and the pads of a ciphertext, over the scan kernel (`../../scan/kernel`, `pss-kernel`)
//! built natively: the same Rust as the WebAssembly the web wallet runs through `scan/web/kernel.ts`, with the same
//! inputs and results. The secret is the wallet's encryption secret key's scalar, which stays in `WalletKeys`.

use crate::{PsError, WalletKeys, bytes32, failed};
use std::sync::Arc;

/// Bytes of one entry of `file/commitments` (36): the compressed point of the output's ciphertext (32) and the first 4
/// bytes of its element 0.
#[uniffi::export]
pub fn scan_entry_bytes() -> u32 {
    pss_kernel::ENTRY_BYTES as u32
}

/// The positions, relative to `entries` and in order, of the 36-byte entries that pass the ownership test for the
/// wallet's key: an entry's 4 bytes equal the first 4 of the pad `Poseidon(Poseidon(k*.u, k*.v), 0)` of its point,
/// `k* = point × secret`, and the point is one the ledger accepts. An entry of 36 zero bytes never matches. As
/// `Kernel.scan(entries, secret)`. One thread; a caller splits a long file over its cores.
#[uniffi::export]
pub fn scan(entries: Vec<u8>, keys: Arc<WalletKeys>) -> Result<Vec<u32>, PsError> {
    let entry = pss_kernel::ENTRY_BYTES;
    if entries.len() % entry != 0 {
        return Err(failed(format!(
            "scan entries must be a whole number of {entry}-byte entries, got {} bytes",
            entries.len()
        )));
    }
    if entries.len() / entry > u32::MAX as usize {
        return Err(failed("a scan takes at most 2^32 - 1 entries"));
    }
    Ok(pss_kernel::scan_slice(&entries, &keys.scan_scalar()?))
}

/// The six pads `Poseidon(k, i)`, `i = 0 … 5`, of a ciphertext's 32-byte point for the wallet's key, 6 × 32 bytes
/// little-endian; `nil` for a point the ledger refuses. As `Kernel.pads(point, secret)`.
#[uniffi::export]
pub fn pads(point: Vec<u8>, keys: Arc<WalletKeys>) -> Result<Option<Vec<u8>>, PsError> {
    let point = bytes32(&point, "a point")?;
    let pads = pss_kernel::pads_of(&point, &keys.scan_scalar()?);
    Ok(pads.map(|pads| pads.iter().flat_map(|pad| pad.as_le_bytes()).collect()))
}
