//! The wallet's half of IPIR+SP for the private sync: the production profile `ipir-sp-1`, a table's public setup, a
//! request for one row with its keys, and the decoding of the answer to that row's cells.
//!
//! A thin layer over the vendored `ipir-native-client` (`../vendor/ORIGIN.md`), with no server code: the wallet's
//! WebAssembly (`../wasm/`) links only this, and the server's tests build their requests with it.
//!
//! Every table's setup is `NativePublicSetup::new_without_columns` of the profile, with 32 zero bytes as seed and as
//! snapshot (`../patches/0001-setup-without-columns.patch`): it depends on the rows, not on the column count, so a
//! request's bytes do not depend on the column count either. Decoding does: an answer carries one coefficient a
//! column, and a request's state decodes only answers of the width its [`Client`] was made for. A wallet that wants
//! the same row of a wider table makes a client for that width; from the same randomness it gets the same request.
//!
//! - [`profile`]: the profile's constants, and every byte length as a function of a table's shape.
//! - [`TableSetup`]: a table's public setup, from its shape.
//! - [`Client`]: one table's published masks; it makes requests and decodes their answers.
//! - [`RequestState`]: one request's bytes and its secret.
//!
//! A table is `rows × cols` cells of 16 bits, column-major on the server: cell (row, col) is `cells[col * rows + row]`.
//! One request reads one whole row.
//!
//! What decoding checks, and what it does not: an answer is decoded only if it has the length of the table's width,
//! names the table's setup and carries the SHA-256 of the request it answers, and the request's state was prepared
//! with the masks it is decoded with. All of that is public, so it binds an answer to a setup and a request, not to a
//! table's contents, to its masks or to a height. Nothing authenticates the answer's body: a server can send any body
//! under a right header, and masks of the same setup with other contents (another table of the same rows, or the same
//! table at another height) are accepted. Either way decoding gives other cells with no error. The cells are
//! unauthenticated until the caller checks them against something it trusts: a path against the manifest's root, a
//! record against what the wallet knows. As upstream says (`reinspiring/SECURITY.md`), an application must not expose
//! secret-dependent response-validation behaviour to a malicious server.

#![forbid(unsafe_code)]

use ipir_native_client::{
    NativeParams, NativePreparedPublished, NativeProfile, NativePublicSetup, NativePublished,
    NativeRequest, ReinspiringError, SecretDistribution,
};
#[cfg(feature = "seeded-requests")]
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use std::fmt;

/// The profile `ipir-sp-1` (the manifest's `profile.name`): its constants and the byte lengths they give.
pub mod profile {
    /// The profile's name in the manifest.
    pub const NAME: &str = "ipir-sp-1";
    /// Ring dimension d: a column block is this many columns, and rows and columns are multiples of it.
    pub const RING: usize = 2048;
    /// log2 of the modulus q.
    pub const Q_BITS: usize = 54;
    /// log2 of the plaintext modulus p: a cell is 16 bits.
    pub const P_BITS: usize = 16;
    /// Bits a key digit (gadget base 2^19).
    pub const GADGET_BITS: usize = 19;
    /// Key digits (gadget length).
    pub const GADGET_DIGITS: usize = 2;
    /// Bits of each published mask coefficient; two masks a column.
    pub const MASK_BITS: usize = 29;
    /// Bits of each query coefficient, one a row (nearest rounding).
    pub const QUERY_BITS: usize = 49;
    /// Bits of each answer coefficient, one a column.
    pub const RESPONSE_BITS: usize = 22;
    /// The most rows of a table: upstream's correctness certificate for 49-bit queries ends here.
    pub const MAX_ROWS: usize = 32_768;
    /// The most cells of a table (upstream's server stores a cell in two bytes and refuses more).
    pub const MAX_CELLS: usize = 1 << 30;
    /// A cell decodes correctly while its phase error is below 2 to this power, q / 2p.
    pub const PHASE_LIMIT_LOG2: u32 = (Q_BITS - P_BITS - 1) as u32;
    /// Every request, answer and mask file starts with a 4-byte magic and the 32-byte setup identifier.
    pub const HEADER_BYTES: usize = 36;
    /// Bytes of the evaluation key in each request: `GADGET_DIGITS × RING` coefficients of `Q_BITS` bits (27,648).
    pub const KEY_BYTES: usize = GADGET_DIGITS * RING * Q_BITS / 8;
    /// Bytes of an answer's binding to its request: the request's SHA-256.
    pub const REQUEST_DIGEST_BYTES: usize = 32;
    /// The seed every table's setup is expanded with: 32 zero bytes.
    pub const SETUP_SEED: [u8; 32] = [0; 32];
    /// The snapshot every table's setup is expanded with: 32 zero bytes.
    pub const SETUP_SNAPSHOT: [u8; 32] = [0; 32];
    /// Bytes of randomness one request draws: the key of the ChaCha20 stream its secret, key and query come from.
    pub const RANDOMNESS_BYTES: usize = 32;

    /// Bytes of one request to a table of `rows` rows: header, key, one query coefficient a row.
    pub const fn request_bytes(rows: usize) -> usize {
        HEADER_BYTES + KEY_BYTES + (QUERY_BITS * rows).div_ceil(8)
    }

    /// Bytes of one answer from a table of `cols` columns: header, the request's SHA-256, one coefficient a column.
    pub const fn response_bytes(cols: usize) -> usize {
        HEADER_BYTES + REQUEST_DIGEST_BYTES + (RESPONSE_BITS * cols).div_ceil(8)
    }

    /// Bytes of a table's published masks: header, then two masks of one coefficient a column (all first masks, then
    /// all second masks).
    pub const fn masks_bytes(cols: usize) -> usize {
        HEADER_BYTES + (2 * MASK_BITS * cols).div_ceil(8)
    }

    /// The row counts the profile allows: the multiples of [`RING`] up to [`MAX_ROWS`], 16 values.
    pub fn row_counts() -> impl Iterator<Item = usize> {
        (1..=MAX_ROWS / RING).map(|k| k * RING)
    }
}

use profile::*;

/// An error from this crate or from the upstream crates beneath it. Its text says what was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<ReinspiringError> for Error {
    fn from(error: ReinspiringError) -> Self {
        Self(format!("IPIR+SP: {error}"))
    }
}

/// Checks a row count: a non-zero multiple of [`profile::RING`], at most [`profile::MAX_ROWS`].
pub fn check_rows(rows: usize) -> Result<(), Error> {
    if rows == 0 || !rows.is_multiple_of(RING) || rows > MAX_ROWS {
        return Err(Error::new(format!(
            "a table's rows must be a multiple of {RING} from {RING} to {MAX_ROWS}, got {rows}"
        )));
    }
    Ok(())
}

/// Checks a column count: a non-zero multiple of [`profile::RING`], at most [`profile::MAX_CELLS`] / `RING`.
pub fn check_cols(cols: usize) -> Result<(), Error> {
    if cols == 0 || !cols.is_multiple_of(RING) || cols > MAX_CELLS / RING {
        return Err(Error::new(format!(
            "a table's columns must be a multiple of {RING} from {RING} to {}, got {cols}",
            MAX_CELLS / RING
        )));
    }
    Ok(())
}

/// Checks a table's shape: [`check_rows`], [`check_cols`], and at most [`profile::MAX_CELLS`] cells.
pub fn check_shape(rows: usize, cols: usize) -> Result<(), Error> {
    check_rows(rows)?;
    check_cols(cols)?;
    // In u64: on wasm32 a `usize` holds 2^32 at most, and 32,768 × 524,288 is 2^34.
    if rows as u64 * cols as u64 > MAX_CELLS as u64 {
        return Err(Error::new(format!(
            "a table holds at most 2^30 cells, {rows} × {cols} is more"
        )));
    }
    Ok(())
}

/// The upstream profile of `ipir-sp-1` at one shape: two-mask output, masks published at 29 bits, 49-bit queries
/// (nearest), 22-bit answers. The server builds its tables from the same profile.
pub fn native_profile(rows: usize, cols: usize) -> Result<NativeProfile, Error> {
    check_shape(rows, cols)?;
    let packing = NativeParams::new(
        RING,
        Q_BITS as u32,
        P_BITS as u32,
        GADGET_BITS as u32,
        GADGET_DIGITS,
        SecretDistribution::Gaussian,
    )?;
    // Two-mask output first: it decides which transport widths the later setter accepts.
    let profile = NativeProfile::new(packing, rows, cols)?
        .with_two_mask_output()?
        .with_published_mask_bits(MASK_BITS)?;
    if profile.query_bits() != QUERY_BITS
        || profile.response_bits() != RESPONSE_BITS
        || profile.is_dithered_query()
    {
        return Err(Error::new(
            "the upstream profile's transport widths differ from ipir-sp-1's",
        ));
    }
    Ok(profile)
}

/// A table's public setup: the profile at the table's shape, expanded without the column count from the zero seed
/// and snapshot. The server and every wallet expand the same setup; its identifier is in every request, answer and
/// mask file.
pub struct TableSetup {
    native: NativePublicSetup,
}

impl TableSetup {
    /// Expands the setup of a `rows × cols` table. Fails on a shape [`check_shape`] refuses.
    pub fn new(rows: usize, cols: usize) -> Result<Self, Error> {
        Ok(Self {
            native: NativePublicSetup::new_without_columns(
                native_profile(rows, cols)?,
                SETUP_SEED,
                SETUP_SNAPSHOT,
            ),
        })
    }

    pub fn rows(&self) -> usize {
        self.native.profile().rows()
    }

    pub fn cols(&self) -> usize {
        self.native.profile().cols()
    }

    /// The setup identifier: SHA-256 of the profile and the rows, not the column count
    /// (`docs/private-sync/ipir-sp/setup-identifier.md`).
    pub fn id(&self) -> [u8; 32] {
        self.native.id()
    }

    pub fn request_bytes(&self) -> usize {
        request_bytes(self.rows())
    }

    pub fn response_bytes(&self) -> usize {
        response_bytes(self.cols())
    }

    pub fn masks_bytes(&self) -> usize {
        masks_bytes(self.cols())
    }

    /// The upstream setup, for code that builds a server over the same setup.
    pub fn native(&self) -> &NativePublicSetup {
        &self.native
    }

    /// The upstream setup, by value (upstream's `NativeServer::build` takes it so).
    pub fn into_native(self) -> NativePublicSetup {
        self.native
    }

    /// The bytes of a request for `row` whose secret, key and query come from `randomness`, without a state to decode
    /// its answer. Equal to [`Client::request_from_randomness`]'s bytes, and to a [`Client::request`] whose platform
    /// source gave these 32 bytes. For tests and test vectors: only with the feature `seeded-requests`, off by default,
    /// so that a wallet's build has no entry that takes a request's randomness from its caller.
    #[cfg(feature = "seeded-requests")]
    pub fn request_from_randomness(
        &self,
        row: usize,
        randomness: [u8; 32],
    ) -> Result<Vec<u8>, Error> {
        self.check_row(row)?;
        let request = NativeRequest::generate_with_rng(
            &self.native,
            row,
            &mut ChaCha20Rng::from_seed(randomness),
        )?;
        Ok(request.bytes().to_vec())
    }

    /// Refuses a row outside the table. The message gives the table's rows, never the row: the row is the one value
    /// a request hides, and messages are logged.
    fn check_row(&self, row: usize) -> Result<(), Error> {
        if row >= self.rows() {
            return Err(Error::new(format!(
                "the row asked for is outside a table of {} rows",
                self.rows()
            )));
        }
        Ok(())
    }
}

/// The wallet's side of one table: its setup and its published masks, with the masks' transforms cached.
pub struct Client {
    setup: TableSetup,
    prepared: NativePreparedPublished,
}

/// One request: the bytes to send, and its secret. It decodes only an answer that carries these bytes' SHA-256, only
/// through the [`Client`] that made it (whose masks it was prepared with). It holds the secret until it is dropped;
/// upstream erases the secret and the decoding's products then.
pub struct RequestState {
    request: NativeRequest,
    rows: usize,
    cols: usize,
}

impl RequestState {
    /// The request's bytes ([`profile::request_bytes`] of the table's rows).
    pub fn bytes(&self) -> &[u8] {
        self.request.bytes()
    }

    /// The shape of the table whose client made it.
    pub fn shape(&self) -> (usize, usize) {
        (self.rows, self.cols)
    }
}

impl Client {
    /// Loads a table's published masks. Fails unless they are this setup's: their length is the shape's and they
    /// carry the setup's identifier.
    pub fn new(setup: TableSetup, masks: &[u8]) -> Result<Self, Error> {
        if masks.len() != setup.masks_bytes() {
            return Err(Error::new(format!(
                "the masks of a {} × {} table are {} bytes, got {}",
                setup.rows(),
                setup.cols(),
                setup.masks_bytes(),
                masks.len()
            )));
        }
        let published = NativePublished::from_bytes(&setup.native, masks).map_err(|e| {
            Error::new(format!(
                "these masks are not those of a {} × {} table of this profile ({e})",
                setup.rows(),
                setup.cols()
            ))
        })?;
        let prepared = published.prepare(&setup.native)?;
        Ok(Self { setup, prepared })
    }

    pub fn setup(&self) -> &TableSetup {
        &self.setup
    }

    /// A request for `row` with a fresh secret and key, drawn from the platform's cryptographic source (`getrandom`;
    /// in the WebAssembly, the host's `env.fill_random`).
    pub fn request(&self, row: usize) -> Result<RequestState, Error> {
        self.setup.check_row(row)?;
        self.prepare(NativeRequest::generate(&self.setup.native, row)?)
    }

    /// A request for `row` whose secret, key and query come from `randomness`. For tests only: a wallet's secret must
    /// never come from anything another party can know or see twice. Only with the feature `seeded-requests`, off by
    /// default.
    #[cfg(feature = "seeded-requests")]
    pub fn request_from_randomness(
        &self,
        row: usize,
        randomness: [u8; 32],
    ) -> Result<RequestState, Error> {
        self.setup.check_row(row)?;
        self.prepare(NativeRequest::generate_with_rng(
            &self.setup.native,
            row,
            &mut ChaCha20Rng::from_seed(randomness),
        )?)
    }

    /// Decodes the answer to `state`'s request into the row's `cols` cells.
    ///
    /// It refuses an answer of another length, one that names another setup or carries another request's SHA-256, and
    /// a state prepared with other masks. These checks bind the answer to this setup and this request, not to the
    /// table's contents, its masks or a height: a forged body under a right header, or this client's masks taken from
    /// another table of the same setup, decodes with no error to other cells. The cells are unauthenticated until the
    /// caller checks them (a path against the manifest's root, a record against what the wallet knows), and an
    /// application must not expose secret-dependent response-validation behaviour to a malicious server (upstream's
    /// `reinspiring/SECURITY.md`).
    pub fn decode(&self, state: &RequestState, answer: &[u8]) -> Result<Vec<u16>, Error> {
        let (rows, cols) = (self.setup.rows(), self.setup.cols());
        if state.shape() != (rows, cols) {
            return Err(Error::new(format!(
                "this request state was made for a {} × {} table, not this {rows} × {cols} one",
                state.rows, state.cols
            )));
        }
        if answer.len() != self.setup.response_bytes() {
            return Err(Error::new(format!(
                "an answer from a table of {cols} columns is {} bytes, got {}",
                self.setup.response_bytes(),
                answer.len()
            )));
        }
        state
            .request
            .decode_prepared(&self.prepared, answer)
            .map_err(|e| {
                Error::new(format!(
                    "this answer is not bound to this request: it names another setup or another request, or the \
                     request was prepared with other masks ({e})"
                ))
            })?
            .into_iter()
            .map(|cell| {
                u16::try_from(cell).map_err(|_| Error::new("a decoded cell is not 16 bits"))
            })
            .collect()
    }

    /// Caches the request's share of the decoding before it is sent, so that decoding its answer is quick.
    fn prepare(&self, mut request: NativeRequest) -> Result<RequestState, Error> {
        request.prepare_decode(&self.prepared)?;
        Ok(RequestState {
            request,
            rows: self.setup.rows(),
            cols: self.setup.cols(),
        })
    }
}
