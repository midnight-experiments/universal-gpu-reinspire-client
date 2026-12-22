//! The iOS library of the PIR wallet: one static library, with UniFFI bindings for Swift, holding what the wallet's
//! Swift code cannot do itself.
//!
//! - the IPIR+SP client (`PsClient`, `PsRequest`, `requestBytes`, `responseBytes`, `masksBytes`): `../../uniffi/src/
//!   pir.rs`, the same source as the `ps-client` crate of the root workspace;
//! - a wallet's keys (`WalletKeys`, `newMnemonic`, `mnemonicIsValid`): `keys.rs`;
//! - the scan of the commitments file and the pads of a ciphertext (`scan`, `pads`): `scan.rs`, over the scan kernel;
//! - the ledger's functions the sync needs (`coinCommitment`, `coinNullifier`, the five Dust functions, the tree
//!   hashes): `ledger.rs`;
//! - the unproved transaction of a shielded transfer with its Dust fee (`draftTransfer`), a proved transaction's hash
//!   (`transactionHash`), and the wallet's check of a proved transaction before it goes to the node
//!   (`checkWellFormed`): `transfer.rs`;
//! - the Dust chains that pay a fee, chosen among those that can pay as midnight-wallet chooses them, and the intent
//!   that spends them (`FeeShare`, what each chain pays): `fee.rs`;
//! - the unproved transaction of an unshielded transfer, signed with the wallet's Night key, with its Dust fee
//!   (`draftUnshieldedTransfer`): `unshielded.rs`;
//! - with the feature `prover`, the ledger's own prover (`provingMaterialFiles`, `ProvingMaterial`, `prove`): `prove.rs`;
//!   and the proofs of a transfer, and of a dApp's fee and circuits, at a proof server: the bodies of their requests
//!   and what is made of the answers (`ProofServerRequests`, `circuitCheckBody`, `circuitCheckAnswer`,
//!   `circuitProveBody`, `circuitProofAnswer`): `prove_server.rs`;
//! - the global allocator, which clears every block the library's heap frees, so no freed block holds a secret:
//!   `clearing.rs`.
//!
//! Conventions of every function: bytes are `Vec<u8>` (`Data` in Swift); a field element (a Dust public key, a Dust
//! nonce, commitment or nullifier, a tree node) is its 32 bytes little-endian, as the web wallet's `bigIntToLe(x, 32)`;
//! an integer that can pass 2^64 (a coin's value, a Dust value, a fee) is a decimal string; a time is in seconds since
//! 1970. A refusal is `PsError.Failed(reason)`, whose reason never holds a secret.

uniffi::setup_scaffolding!();

#[path = "../../uniffi/src/pir.rs"]
mod pir;

mod balance;
#[cfg(feature = "check")]
pub mod check;
#[cfg(feature = "prover")]
mod circuits;
mod clearing;
mod fee;
mod keys;
mod ledger;
#[cfg(feature = "prover")]
mod prove;
#[cfg(feature = "proof-server")]
mod prove_server;
mod scan;
mod transfer;
mod unshielded;

pub use balance::*;
#[cfg(feature = "prover")]
pub use circuits::*;
pub use fee::*;
pub use keys::*;
pub use ledger::*;
pub use pir::*;
#[cfg(feature = "prover")]
pub use prove::*;
#[cfg(feature = "proof-server")]
pub use prove_server::*;
pub use scan::*;
pub use transfer::*;
pub use unshielded::*;

use transient_crypto::curve::Fr;

/// `bytes` as 32 bytes, or a refusal naming `what`.
pub(crate) fn bytes32(bytes: &[u8], what: &str) -> Result<[u8; 32], PsError> {
    bytes
        .try_into()
        .map_err(|_| failed(format!("{what} must be 32 bytes, got {}", bytes.len())))
}

/// 32 bytes little-endian as a field element of BLS12-381's scalar field, or a refusal when they are not canonical.
pub(crate) fn field(bytes: &[u8], what: &str) -> Result<Fr, PsError> {
    Fr::from_le_bytes(&bytes32(bytes, what)?).ok_or_else(|| failed(format!("{what} is not a field element")))
}

/// A field element as its 32 bytes little-endian.
pub(crate) fn field_bytes(value: Fr) -> Vec<u8> {
    value.as_le_bytes()
}

/// A decimal string as a `u128`: digits only, at least one.
pub(crate) fn decimal_u128(text: &str, what: &str) -> Result<u128, PsError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(failed(format!("{what} must be a decimal integer, got {text:?}")));
    }
    text.parse()
        .map_err(|_| failed(format!("{what} does not fit in 128 bits")))
}

/// Lower-case hex.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
