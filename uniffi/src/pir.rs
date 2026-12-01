//! The IPIR+SP client's UniFFI layer over `ipir-sp-client`'s `Client` (no server code linked). The crate that includes
//! this module calls `uniffi::setup_scaffolding!()` at its root: `ps-client` (`uniffi/src/lib.rs`, Android and the
//! round trips) and `ps-client-mobile` (`mobile/src/lib.rs`, the iOS library, which adds the keys, the scan and the
//! ledger's functions).
//!
//! - `PsClient::new(rows, cols, masks)`: expands the table's public setup (the profile `ipir-sp-1`, which depends on
//!   the rows alone) and loads its masks.
//! - `PsClient::request(row)`: a request for `row`, with a fresh secret and key from the platform's cryptographic
//!   source (the `getrandom` crate: the OS source on iOS and Android).
//! - `PsClient::decode(request, answer)`: the row's cells, `u16` little-endian.

use ipir_sp_client::{Client, RequestState, TableSetup, profile};
use std::sync::Arc;

/// Every refusal the bindings raise: the reason, in words, never a secret.
#[derive(Debug, uniffi::Error)]
pub enum PsError {
    Failed { reason: String },
}

impl std::fmt::Display for PsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PsError::Failed { reason } => f.write_str(reason),
        }
    }
}

impl std::error::Error for PsError {}

pub(crate) fn failed(message: impl ToString) -> PsError {
    PsError::Failed {
        reason: message.to_string(),
    }
}

/// One table's client: the expanded setup and the table's masks, with their transforms cached.
#[derive(uniffi::Object)]
pub struct PsClient {
    inner: Client,
}

/// One request's private state and the bytes to send.
#[derive(uniffi::Object)]
pub struct PsRequest {
    state: RequestState,
}

#[uniffi::export]
impl PsRequest {
    /// The request bytes to send.
    pub fn bytes(&self) -> Vec<u8> {
        self.state.bytes().to_vec()
    }
}

#[uniffi::export]
impl PsClient {
    #[uniffi::constructor]
    pub fn new(rows: u32, cols: u32, masks: Vec<u8>) -> Result<Arc<Self>, PsError> {
        let setup = TableSetup::new(rows as usize, cols as usize).map_err(failed)?;
        Ok(Arc::new(Self {
            inner: Client::new(setup, &masks).map_err(failed)?,
        }))
    }

    /// The setup identifier (32 bytes).
    pub fn setup_id(&self) -> Vec<u8> {
        self.inner.setup().id().to_vec()
    }

    /// A request for `row` with a fresh secret.
    pub fn request(&self, row: u32) -> Result<Arc<PsRequest>, PsError> {
        Ok(Arc::new(PsRequest {
            state: self.inner.request(row as usize).map_err(failed)?,
        }))
    }

    /// Decodes the answer to `request` into the row's cells, `u16` little-endian (`2 × cols` bytes).
    pub fn decode(&self, request: Arc<PsRequest>, answer: Vec<u8>) -> Result<Vec<u8>, PsError> {
        let row = self.inner.decode(&request.state, &answer).map_err(failed)?;
        Ok(row.iter().flat_map(|cell| cell.to_le_bytes()).collect())
    }
}

/// Bytes of one request to a table of `rows` rows.
#[uniffi::export]
pub fn request_bytes(rows: u32) -> u32 {
    profile::request_bytes(rows as usize) as u32
}

/// Bytes of one answer from a table of `cols` columns.
#[uniffi::export]
pub fn response_bytes(cols: u32) -> u32 {
    profile::response_bytes(cols as usize) as u32
}

/// Bytes of a table's published masks.
#[uniffi::export]
pub fn masks_bytes(cols: u32) -> u32 {
    profile::masks_bytes(cols as usize) as u32
}
