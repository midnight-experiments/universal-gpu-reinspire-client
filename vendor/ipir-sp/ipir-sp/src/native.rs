//! Native client protocol re-exports and the IPIR database evaluator.

use ipir_native_client::wire::{decode, down, encode, packed_len, up};
pub use ipir_native_client::{
    NativePreparedPublished, NativeProfile, NativePublicSetup, NativePublished, NativeRequest,
};
use rayon::prelude::*;
use reinspiring::{lift_ntt::LiftContext, native::NativeKeys, ReinspiringError};
// UmbraDB patch 0005: a column block's packing state, the value the answer with chosen states takes, is named from
// here too; it is written to bytes and read back.
use memmap2::MmapMut;
pub use reinspiring::native::NativePreprocessed;
use reinspiring::prepared_native;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

/// Disjoint timing stages for the complete server response.
#[derive(Debug, Default)]
pub struct NativeTiming {
    /// Parsing and query expansion.
    pub deserialize: Duration,
    /// Database matrix-vector product.
    pub matrix_vector: Duration,
    /// All output packing blocks.
    pub packing: Duration,
    /// Modulus switching and encoding.
    pub serialization: Duration,
}

/// Offline build durations. Hint and packing are summed over output blocks
/// (block-seconds, comparable across concurrency); layout and total are wall time.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeOfflineTiming {
    /// Database-by-query-mask hint construction, summed over blocks.
    pub hints: Duration,
    /// Packing preprocessing (mask trace and matrix compilation), summed over blocks.
    pub packing: Duration,
    /// Conversion of the database into scan tiles.
    pub layout: Duration,
    /// Complete build.
    pub total: Duration,
}

/// Database entries retained in their storage width. 8-bit plaintexts may use
/// one byte per entry; wider plaintexts always use u16.
enum NativeDatabase {
    U16(Vec<u16>),
    U8(Vec<u8>),
}

/// Plaintext word types the server can store and scan.
trait DatabaseEntry: Copy + Send + Sync + Into<u64> + Into<i128> {
    fn interleave(band: &mut [Self], rows: usize);
    fn wrap(db: Vec<Self>) -> NativeDatabase;
}
impl DatabaseEntry for u16 {
    fn interleave(band: &mut [Self], rows: usize) {
        reinspiring::native_kernel::PreparedU16Query::interleave_columns(band, rows)
    }
    fn wrap(db: Vec<Self>) -> NativeDatabase {
        NativeDatabase::U16(db)
    }
}
impl DatabaseEntry for u8 {
    fn interleave(band: &mut [Self], rows: usize) {
        reinspiring::native_kernel::PreparedU16Query::interleave_u8_columns(band, rows)
    }
    fn wrap(db: Vec<Self>) -> NativeDatabase {
        NativeDatabase::U8(db)
    }
}

/// Immutable database and compiled public preprocessing. Supported SIMD hosts
/// retain byte-plane tiles; other hosts retain the column-major input layout.
pub struct NativeServer {
    setup: NativePublicSetup,
    db: NativeDatabase,
    interleaved: bool,
    pre: Vec<NativePreprocessed>,
    offline: NativeOfflineTiming,
}
/// Offline public bounds for one response block. These are certificate inputs,
/// not a claim of a particular failure probability.
pub struct NativeBlockNoise {
    /// Compiled packing weights, combining reused secret coefficients.
    pub packing: reinspiring::noise::NativeNoiseAnalysis,
    /// Envelope of database weights on independent query-error samples.
    pub query: reinspiring::noise::WeightNorms,
}
impl NativeServer {
    /// Screen counterfactual gadgets on a selected public output block.
    /// Results are offline bounds, never executable profiles or certificates.
    pub fn screen_gadgets(
        setup: &NativePublicSetup,
        db: &[u16],
        block: usize,
        mut emit: impl FnMut([u32; 2], NativeBlockNoise),
    ) -> Result<(), ReinspiringError> {
        let p = setup.profile();
        let d = p.packing().d();
        if db.len() != p.rows() * p.cols()
            || db.iter().any(|&x| x as u64 >= p.packing().p())
            || block >= p.cols() / d
        {
            return Err(err("invalid research snapshot"));
        }
        let lift = LiftContext::new(d, p.packing().q())?;
        let polys = lift.prepare_public_dot(
            setup.query_masks(),
            (p.packing().p() - 1).min(p.packing().q() / 2),
        )?;
        let masks = (block * d..(block + 1) * d)
            .into_par_iter()
            .map(|col| {
                let words = db[col * p.rows()..(col + 1) * p.rows()]
                    .chunks_exact(d)
                    .map(|p| p.iter().map(|&x| x as u64).collect())
                    .collect::<Vec<_>>();
                lift.public_dot(&polys, &words)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let query = db[block * d * p.rows()..(block + 1) * d * p.rows()]
            .chunks_exact(p.rows())
            .map(|col| reinspiring::noise::WeightNorms::measure(col.iter().map(|&x| x as i128)))
            .fold(
                reinspiring::noise::WeightNorms::default(),
                reinspiring::noise::WeightNorms::envelope,
            );
        for a in 16..=22 {
            for b in 16..=22 {
                emit(
                    [a, b],
                    NativeBlockNoise {
                        packing: NativePreprocessed::screen_gadget(
                            setup.packing_setup(),
                            &masks,
                            [a, b],
                        )?,
                        query,
                    },
                );
            }
        }
        Ok(())
    }

    /// Build all public preprocessing; the database must contain canonical Z_p values.
    /// Process output blocks sequentially to bound peak scratch memory.
    pub fn build(setup: NativePublicSetup, db: Vec<u16>) -> Result<Self, ReinspiringError> {
        Self::build_with_concurrency(setup, db, 1)
    }
    /// Build with at most `concurrent_blocks` output blocks in flight. Each
    /// block also uses the current Rayon pool. Larger batches trade peak
    /// scratch memory for throughput; zero is rejected before any work.
    pub fn build_with_concurrency(
        setup: NativePublicSetup,
        db: Vec<u16>,
        concurrent_blocks: usize,
    ) -> Result<Self, ReinspiringError> {
        Self::require_u16(&setup)?;
        Self::build_internal(setup, db, concurrent_blocks, false).map(|(server, _)| server)
    }
    /// Build with snapshot-specific noise statistics. Analyze blocks serially to
    /// limit scratch memory; no statistics or secret state enter the online path.
    pub fn build_analyzed(
        setup: NativePublicSetup,
        db: Vec<u16>,
    ) -> Result<(Self, Vec<NativeBlockNoise>), ReinspiringError> {
        Self::require_u16(&setup)?;
        Self::build_internal(setup, db, 1, true)
    }
    /// Build an 8-bit database stored one byte per entry (p <= 2^8). Same
    /// arithmetic, setup and responses as the u16 builder for the same entries;
    /// it halves database memory and scans one byte plane.
    pub fn build_u8_with_concurrency(
        setup: NativePublicSetup,
        db: Vec<u8>,
        concurrent_blocks: usize,
    ) -> Result<Self, ReinspiringError> {
        Self::require_u8(&setup)?;
        Self::build_internal(setup, db, concurrent_blocks, false).map(|(server, _)| server)
    }
    /// 8-bit storage with snapshot-specific noise statistics.
    pub fn build_u8_analyzed(
        setup: NativePublicSetup,
        db: Vec<u8>,
    ) -> Result<(Self, Vec<NativeBlockNoise>), ReinspiringError> {
        Self::require_u8(&setup)?;
        Self::build_internal(setup, db, 1, true)
    }
    /// The profile admits 2^31 entries at p <= 2^8 because 8-bit storage
    /// holds one byte per entry; two-byte storage keeps the 2^30 (2 GiB) limit.
    fn require_u16(setup: &NativePublicSetup) -> Result<(), ReinspiringError> {
        if setup.profile().rows() * setup.profile().cols() > 1 << 30 {
            return Err(err(
                "more than 2^30 entries require 8-bit storage (build_u8_*)",
            ));
        }
        Ok(())
    }
    fn require_u8(setup: &NativePublicSetup) -> Result<(), ReinspiringError> {
        if setup.profile().packing().p() > 256 {
            return Err(err("8-bit storage requires p <= 2^8"));
        }
        Ok(())
    }
    fn build_internal<T: DatabaseEntry>(
        setup: NativePublicSetup,
        mut db: Vec<T>,
        concurrent_blocks: usize,
        analyze: bool,
    ) -> Result<(Self, Vec<NativeBlockNoise>), ReinspiringError> {
        let total_start = Instant::now();
        if concurrent_blocks == 0 {
            return Err(err("zero preprocessing concurrency"));
        }
        let p = setup.profile();
        let d = p.packing().d();
        let q = p.packing().q();
        if db.len() != p.rows() * p.cols()
            || db.iter().any(|&x| Into::<u64>::into(x) >= p.packing().p())
        {
            return Err(err("database shape or plaintext range mismatch"));
        }
        let mut offline = NativeOfflineTiming::default();
        let lift = LiftContext::new(d, q)?;
        let public_polys =
            lift.prepare_public_dot(setup.query_masks(), (p.packing().p() - 1).min(q / 2))?;
        let mut pre = Vec::with_capacity(p.cols() / d);
        let mut analyses = Vec::new();
        for start in (0..p.cols() / d).step_by(concurrent_blocks) {
            let end = start.saturating_add(concurrent_blocks).min(p.cols() / d);
            let batch: Result<Vec<_>, _> = (start..end)
                .into_par_iter()
                .map(|block| {
                    let hint_start = Instant::now();
                    let masks: Result<Vec<_>, _> = (block * d..(block + 1) * d)
                        .into_par_iter()
                        .map(|col| {
                            let coeffs: Vec<Vec<u64>> = db[col * p.rows()..(col + 1) * p.rows()]
                                .chunks_exact(d)
                                .map(|poly| poly.iter().map(|&x| x.into()).collect())
                                .collect();
                            lift.public_dot(&public_polys, &coeffs)
                        })
                        .collect();
                    let masks = masks?;
                    let hint = hint_start.elapsed();
                    let pack_start = Instant::now();
                    let timed = |(pre, analysis)| (pre, analysis, hint, pack_start.elapsed());
                    if analyze {
                        let (pre, mut packing) = if p.is_two_mask() {
                            NativePreprocessed::build_two_mask_analyzed_with_screens(
                                setup.packing_setup(),
                                &masks,
                                p.public_mask_screens(),
                            )?
                        } else {
                            NativePreprocessed::build_analyzed(setup.packing_setup(), &masks)?
                        };
                        // 54 is lossless: the analysis weights already apply.
                        if p.published_mask_bits() != 64 && p.published_mask_bits() != 54 {
                            packing.weights = packing
                                .public_mask_screens
                                .iter()
                                .find(|(bits, _)| *bits as usize == p.published_mask_bits())
                                .ok_or_else(|| err("missing rounded-mask noise analysis"))?
                                .1;
                        }
                        let query = db[block * d * p.rows()..(block + 1) * d * p.rows()]
                            .chunks_exact(p.rows())
                            .map(|col| {
                                reinspiring::noise::WeightNorms::measure(
                                    col.iter().map(|&x| Into::<i128>::into(x)),
                                )
                            })
                            .fold(reinspiring::noise::WeightNorms::default(), |a, b| {
                                a.envelope(b)
                            });
                        Ok(timed((pre, Some(NativeBlockNoise { packing, query }))))
                    } else {
                        (if p.is_two_mask() {
                            NativePreprocessed::build_two_mask(setup.packing_setup(), &masks)
                        } else {
                            NativePreprocessed::build(setup.packing_setup(), &masks)
                        })
                        .map(|pre| timed((pre, None)))
                    }
                })
                .collect();
            for (block, analysis, hint, packing) in batch? {
                pre.push(block);
                offline.hints += hint;
                offline.packing += packing;
                if let Some(analysis) = analysis {
                    analyses.push(analysis);
                }
            }
        }
        let layout_start = Instant::now();
        let interleaved = p.rows() % 4 == 0
            && p.cols() % 16 == 0
            && reinspiring::native_kernel::PreparedU16Query::supports_interleaved();
        if interleaved {
            db.par_chunks_mut(p.rows() * 16)
                .for_each(|band| T::interleave(band, p.rows()));
        }
        offline.layout = layout_start.elapsed();
        offline.total = total_start.elapsed();
        Ok((
            Self {
                setup,
                db: T::wrap(db),
                interleaved,
                pre,
                offline,
            },
            analyses,
        ))
    }
    /// Bytes retained for database entries (1 per entry for 8-bit storage, else 2).
    pub fn database_bytes(&self) -> usize {
        match &self.db {
            NativeDatabase::U16(x) => x.len() * 2,
            NativeDatabase::U8(x) => x.len(),
        }
    }
    /// Whether entries are stored one byte each.
    pub fn is_u8_storage(&self) -> bool {
        matches!(self.db, NativeDatabase::U8(_))
    }
    /// Storage width chosen for each output block's compiled packing matrix.
    pub fn matrix_storage(&self) -> Vec<reinspiring::native_matrix::NativeMatrixStorage> {
        self.pre.iter().map(|p| p.matrix_storage()).collect()
    }
    /// Signed width of each block's compiled matrix entries. Diagnostic: scans
    /// every retained matrix once.
    pub fn matrix_magnitude_bits(&self) -> Vec<u32> {
        self.pre.iter().map(|p| p.matrix_magnitude_bits()).collect()
    }
    /// Offline build durations.
    pub fn offline_timing(&self) -> NativeOfflineTiming {
        self.offline
    }
    /// Publish setup-bound c1 rows.
    pub fn published(&self) -> NativePublished {
        NativePublished::from_masks(
            &self.setup,
            self.pre.iter().map(|block| block.mask().to_vec()).collect(),
            self.setup.profile().is_two_mask().then(|| {
                self.pre
                    .iter()
                    .map(|block| block.other_mask().unwrap().to_vec())
                    .collect()
            }),
        )
        .expect("server preprocessing produces canonical masks for its setup")
    }

    /// Public setup for clients; reconstructible from its seed and snapshot ID.
    pub fn setup(&self) -> &NativePublicSetup {
        &self.setup
    }
    /// Retained compiled coefficient bytes, excluding database and NTT tables.
    pub fn coefficient_bytes(&self) -> usize {
        self.pre.iter().map(|p| p.coefficient_bytes()).sum()
    }
    /// Parse, execute, and serialize a complete versioned response.
    pub fn respond(&self, bytes: &[u8]) -> Result<(Vec<u8>, NativeTiming), ReinspiringError> {
        // UmbraDB patch 0004: upstream's stages are the three steps below, which give the same bytes.
        let start = Instant::now();
        let request = self.read_request(bytes)?;
        let deserialize = start.elapsed();
        let t = Instant::now();
        let intermediate = self.first_pass(&request)?;
        let matrix_vector = t.elapsed();
        let (out, timing) = self.pack_response(&request, &intermediate)?;
        Ok((
            out,
            NativeTiming {
                deserialize,
                matrix_vector,
                ..timing
            },
        ))
    }

    /// UmbraDB patch 0004: the parsing stage of [`NativeServer::respond`]: the request's length, magic and setup
    /// identifier checked, its packing keys, and its query lifted to q. The request keeps its SHA-256, which the
    /// answer's header carries.
    // UmbraDB patch 0005: the lines are [`NativeServerRequest::read`]'s, for this table's setup.
    pub fn read_request(&self, bytes: &[u8]) -> Result<NativeServerRequest, ReinspiringError> {
        NativeServerRequest::read(&self.setup, bytes)
    }

    /// UmbraDB patch 0004: the first pass of [`NativeServer::respond`], its database scan: for every column c,
    /// `Σ_r query[r] · cell[r][c]` modulo q, as `u64` words in `[0, q)`, read from the cells as stored.
    /// [`NativeServer::take_back`] corrects it; [`NativeServer::pack_response`] finishes the answer from it.
    pub fn first_pass(&self, request: &NativeServerRequest) -> Result<Vec<u64>, ReinspiringError> {
        self.check_request(request)?;
        let p = self.setup.profile();
        let prepared_query = &request.prepared_query;
        let mut intermediate = vec![0; p.cols()];
        match (&self.db, self.interleaved) {
            (NativeDatabase::U16(db), true) => intermediate
                .par_chunks_mut(16)
                .zip(db.par_chunks(p.rows() * 16))
                .for_each(|(out, db)| prepared_query.multiply_interleaved(db, out)),
            (NativeDatabase::U16(db), false) => intermediate
                .par_iter_mut()
                .zip(db.par_chunks_exact(p.rows()))
                .for_each(|(out, col)| *out = prepared_query.dot(col)),
            (NativeDatabase::U8(db), true) => intermediate
                .par_chunks_mut(16)
                .zip(db.par_chunks(p.rows() * 16))
                .for_each(|(out, db)| prepared_query.multiply_interleaved_u8(db, out)),
            (NativeDatabase::U8(db), false) => intermediate
                .par_iter_mut()
                .zip(db.par_chunks_exact(p.rows()))
                .for_each(|(out, col)| *out = prepared_query.dot_u8(col)),
        }
        Ok(intermediate)
    }

    /// UmbraDB patch 0004: the packing and serialization stages of [`NativeServer::respond`], from a first pass of
    /// this table for `request` (one word a column, as [`NativeServer::first_pass`] gives it): every column block
    /// packed with the table's own compiled state, then encoded. Its timing holds the packing and the serialization.
    pub fn pack_response(
        &self,
        request: &NativeServerRequest,
        intermediate: &[u64],
    ) -> Result<(Vec<u8>, NativeTiming), ReinspiringError> {
        // UmbraDB patch 0005: the packing and encoding lines are [`pack_blocks`]'s, over the table's own states.
        self.check_request(request)?;
        if intermediate.len() != self.setup.profile().cols() {
            return Err(err("first pass of another width"));
        }
        let blocks: Vec<&NativePreprocessed> = self.pre.iter().collect();
        pack_blocks(&self.setup, request, intermediate, &blocks)
    }
}

/// UmbraDB patch 0005: answer as the table was at an earlier state, from the table as it is: the first pass over the
/// current cells, the cells changed since taken back ([`NativeServer::take_back`]), and each column block packed with
/// the packing state chosen for it, its own or one kept from that state ([`pack_blocks`]).
impl NativeServer {
    /// The packing and serialization stages of an answer, as [`NativeServer::pack_response`], with each column block
    /// packed by the state chosen for it: `chosen[i]` for block `i`, or the table's own state of that block where it
    /// is `None`. `chosen.len()` blocks are answered, one at least and at most the table's: fewer when the table has
    /// gained blocks since the state answered for. `intermediate` is a first pass of this table (one word a column of
    /// its current width) with `changes` taken back ([`NativeServer::take_back`]); only the answered blocks' words are
    /// read.
    ///
    /// `None` is refused for an answered block that has a change whose earlier value differs from the cell's value
    /// now: that block's cells are not those of the state answered for, so neither are its hints nor its packing state,
    /// and the table's own state would pack it into an answer that decodes to other cells, with nothing to show it.
    /// Such a block takes the state it had then, kept when it was compiled again.
    pub fn pack_response_with(
        &self,
        request: &NativeServerRequest,
        intermediate: &[u64],
        changes: &[NativeCellChange],
        chosen: &[Option<&NativePreprocessed>],
    ) -> Result<(Vec<u8>, NativeTiming), ReinspiringError> {
        self.check_request(request)?;
        if intermediate.len() != self.setup.profile().cols() {
            return Err(err("first pass of another width"));
        }
        self.check_chosen(changes, chosen)?;
        self.pack_chosen(request, intermediate, chosen)
    }

    /// The whole answer to `bytes` as the table was before `changes`: [`NativeServer::read_request`],
    /// [`NativeServer::first_pass`] over the current cells, [`NativeServer::take_back`] of `changes` (each changed cell
    /// once, with its value at that state), and [`NativeServer::pack_response_with`] with `chosen` (for each block
    /// answered, its packing state at that state, or `None` where it is the table's own, refused for a block that
    /// changed). With the packing states and the changes of an earlier state, the bytes are those a table built whole
    /// at that state gives to the same request: the header carries the setup identifier, which a setup without the
    /// column count keeps at every width, and the request's SHA-256. The timing holds the four stages; the first
    /// pass's includes the taking back.
    pub fn respond_earlier(
        &self,
        bytes: &[u8],
        changes: &[NativeCellChange],
        chosen: &[Option<&NativePreprocessed>],
    ) -> Result<(Vec<u8>, NativeTiming), ReinspiringError> {
        self.check_chosen(changes, chosen)?;
        let start = Instant::now();
        let request = self.read_request(bytes)?;
        let deserialize = start.elapsed();
        let t = Instant::now();
        let mut intermediate = self.first_pass(&request)?;
        self.take_back(&request, &mut intermediate, changes)?;
        let matrix_vector = t.elapsed();
        let (out, timing) = self.pack_chosen(&request, &intermediate, chosen)?;
        Ok((
            out,
            NativeTiming {
                deserialize,
                matrix_vector,
                ..timing
            },
        ))
    }

    /// Column block `index`'s packing state, read only: what [`packing_state_to_bytes`] writes, and what
    /// [`NativeServer::replace_block`] hands back when the block is compiled again.
    pub fn packing_state(&self, index: usize) -> Option<&NativePreprocessed> {
        self.pre.get(index)
    }

    // The blocks answered are one at least and at most the table's, and none answered with the table's own state has
    // changed since the state answered for: a change in it whose earlier value is not the cell's value now. A change
    // outside the table is refused as `take_back` refuses it; one in a block not answered, or in a block given its
    // state, is not read.
    fn check_chosen(
        &self,
        changes: &[NativeCellChange],
        chosen: &[Option<&NativePreprocessed>],
    ) -> Result<(), ReinspiringError> {
        if chosen.is_empty() || chosen.len() > self.pre.len() {
            return Err(err(
                "the column blocks answered must be one at least and at most the table's",
            ));
        }
        let p = self.setup.profile();
        let (rows, cols, d) = (p.rows(), p.cols(), p.packing().d());
        for change in changes {
            let (row, col) = (change.row as usize, change.col as usize);
            if row >= rows || col >= cols {
                return Err(err(
                    "cell change outside the table's shape or plaintext range",
                ));
            }
            let block = col / d;
            if matches!(chosen.get(block), Some(None))
                && self.stored_cell(row, col) != u64::from(change.before)
            {
                return Err(err(&format!(
                    "column block {block} changed since the state answered for (the cell at row {row}, column \
                     {col}), so it is packed with its packing state of then, not the table's own"
                )));
            }
        }
        Ok(())
    }

    // Packs the blocks answered, each with the state chosen for it or the table's own, after `check_chosen`.
    fn pack_chosen(
        &self,
        request: &NativeServerRequest,
        intermediate: &[u64],
        chosen: &[Option<&NativePreprocessed>],
    ) -> Result<(Vec<u8>, NativeTiming), ReinspiringError> {
        let blocks: Vec<&NativePreprocessed> = chosen
            .iter()
            .zip(&self.pre)
            .map(|(given, own)| given.unwrap_or(own))
            .collect();
        let d = self.setup.profile().packing().d();
        pack_blocks(
            &self.setup,
            request,
            &intermediate[..blocks.len() * d],
            &blocks,
        )
    }
}

/// UmbraDB patch 0005: the packing and serialization stages of an answer, apart from any table: `intermediate` is a
/// first pass for `request` (one word a column, `[0, q)`), cut into blocks of `d` words, and block `i` is packed with
/// `blocks[i]`'s compiled state, then all are encoded as [`NativeServer::respond`] encodes them (the setup identifier
/// and the request's SHA-256 in the header). `blocks.len()` blocks are answered and `intermediate` must be that wide;
/// the setup's column count is not read. These are upstream's lines from `respond`: the request's packing keys are
/// prepared once, on the first block's state, and shared by all blocks, since they depend on the packing setup and
/// the output mode only, never on a block's masks or matrix; a state compiled for another setup is refused by its own
/// check of the keys. So the states may come from different heights of one table: the table's current ones, ones
/// taken out of it ([`NativeServer::replace_block`]), or ones read back from bytes ([`packing_state_from_bytes`]).
pub fn pack_blocks(
    setup: &NativePublicSetup,
    request: &NativeServerRequest,
    intermediate: &[u64],
    blocks: &[&NativePreprocessed],
) -> Result<(Vec<u8>, NativeTiming), ReinspiringError> {
    let p = setup.profile();
    let q = p.packing().q();
    let d = p.packing().d();
    if request.id != setup.id() || request.query.len() != p.rows() {
        return Err(err("request read for another setup"));
    }
    if blocks.is_empty() {
        return Err(err("no column block to answer"));
    }
    if blocks.len().checked_mul(d) != Some(intermediate.len()) {
        return Err(err("first pass of another width"));
    }
    let t = Instant::now();
    let prepared_keys = blocks[0].prepare_keys(&request.keys)?;
    let bodies: Result<Vec<Vec<u64>>, _> = blocks
        .par_iter()
        .zip(intermediate.par_chunks_exact(d))
        .map(|(pre, b)| -> Result<Vec<u64>, ReinspiringError> {
            let pending = pre.prepare_pack(&prepared_keys)?;
            if p.is_two_mask() {
                Ok(pending.finish_two_mask(b)?.rows().2.to_vec())
            } else {
                Ok(pending.finish(b)?.rows().1.to_vec())
            }
        })
        .collect();
    let bodies = bodies?;
    let packing = t.elapsed();
    let t = Instant::now();
    let bodies: Vec<_> = bodies.into_iter().flatten().collect();
    let mut out = if p.is_two_mask() {
        b"RNR2".to_vec()
    } else {
        b"RNR1".to_vec()
    };
    out.extend(setup.id());
    out.extend(request.digest);
    out.extend(encode(
        &down(&bodies, q, p.response_bits()),
        p.response_bits(),
    ));
    Ok((
        out,
        NativeTiming {
            packing,
            serialization: t.elapsed(),
            ..NativeTiming::default()
        },
    ))
}

/// UmbraDB patch 0005: the first eight bytes of a stored packing state ([`packing_state_to_bytes`]).
pub const PACKING_STATE_MAGIC: &[u8; 8] = b"IPSPBLK1";

// The stored packing state's header before the packing parameters' encoding: the magic, the setup identifier, the
// label's SHA-256, the rows, the masks a column and the encoding's length.
const PACKING_STATE_FIXED: usize = 96;

/// UmbraDB patch 0005: one column block's packing state written to bytes, to be kept (on disk, by a table that answers
/// at earlier heights) and read back by [`packing_state_from_bytes`]. `state` must have been compiled for `setup`'s
/// packing setup (its identifier hashes the public setup's, so the rows and the profile too); a state of another setup
/// is refused. `label` names the state's place, which the setup cannot: the table layer gives the table's name, the
/// block's index and the height the state belongs to (or a digest of them), and reads it back under the label it
/// expects. It is not empty. All integers are little-endian:
///
/// | Bytes | What |
/// |---|---|
/// | 8 | [`PACKING_STATE_MAGIC`], `IPSPBLK1` |
/// | 32 | the public setup identifier ([`NativePublicSetup::id`]) |
/// | 32 | the label's SHA-256 |
/// | 8 | the rows |
/// | 8 | the masks a column: 2 for a two-mask profile, 1 for one |
/// | 8 | E, the length of the packing parameters' encoding (`NativeParams::encoding`) |
/// | E, then zeros to a multiple of 8 | that encoding |
/// | 8 | N, the payload's length |
/// | 32 | the SHA-256 of every byte before it and of the payload |
/// | N | the payload: upstream's `reinspiring::prepared_native::write` of the one block (`RNMAP002` or `RNMAP001`, the block count 1, the packing setup identifier, both masks, the compiled matrix as signed 32- or 64-bit words, and a one-mask profile's leftover) |
///
/// At the production profile (d 2,048, two masks of 2,048 words, a matrix of 2,048 × 4,096 words of 32 bits) the
/// header is 232 bytes and the payload 33,587,256: 33,587,488 bytes a block. The words do not depend on how the host
/// stores the matrix (bit-packed on AVX-512 VBMI hosts), so a state written on one host is read on any other, and one
/// state and label give one sequence of bytes.
///
/// What the header tells apart without the label: the profile and the row count, and nothing else. Every table has
/// the same seeds, and the setup without the column count ([`NativePublicSetup::new_without_columns`]) leaves the
/// width out of the identifier, so every block of every table of one row count, at every height, has the same setup
/// identifier and the same packing setup, and its state is accepted by every such table. The label is what ties a
/// state to its table, block and height.
pub fn packing_state_to_bytes(
    setup: &NativePublicSetup,
    state: &NativePreprocessed,
    label: &[u8],
) -> Result<Vec<u8>, ReinspiringError> {
    if label.is_empty() {
        return Err(err(
            "a packing state's label names its table, block and height; it is empty",
        ));
    }
    let p = setup.profile();
    let encoding = p.packing().encoding();
    let head = PACKING_STATE_FIXED + encoding.len().next_multiple_of(8) + 40;
    let (d, ell) = (p.packing().d(), p.packing().ell());
    let mut out = Vec::with_capacity(head + 56 + 16 * d + 4 * d * d * ell);
    out.extend_from_slice(PACKING_STATE_MAGIC);
    out.extend_from_slice(&setup.id());
    out.extend_from_slice(&Sha256::digest(label));
    out.extend_from_slice(&(p.rows() as u64).to_le_bytes());
    out.extend_from_slice(&packing_state_masks(p).to_le_bytes());
    out.extend_from_slice(&(encoding.len() as u64).to_le_bytes());
    out.extend_from_slice(&encoding);
    out.resize(head, 0); // the encoding's padding, then the payload's length and the digest, written below
    prepared_native::write(&mut out, std::slice::from_ref(state))
        .map_err(|e| err(&format!("packing state not written: {e}")))?;
    let payload = &out[head..];
    // Upstream's payload names the output mode and the packing setup's identifier.
    let magic: &[u8; 8] = if p.is_two_mask() {
        b"RNMAP002"
    } else {
        b"RNMAP001"
    };
    if payload.get(..8) != Some(&magic[..])
        || payload.get(16..48) != Some(&setup.packing_setup().id()[..])
    {
        return Err(err("packing state compiled for another setup"));
    }
    let length = (payload.len() as u64).to_le_bytes();
    out[head - 40..head - 32].copy_from_slice(&length);
    let digest = packing_state_digest(&out, head);
    out[head - 32..head].copy_from_slice(&digest);
    Ok(out)
}

/// UmbraDB patch 0005: a packing state written by [`packing_state_to_bytes`], read back for a table of `setup` under
/// the `label` it was written with. The header is checked first, so a state that does not belong is refused with what
/// differs: the profile (the packing parameters or the masks a column), the row count, the setup identifier (a table
/// of other seeds, or a setup that hashes the column count), the encoding's padding (which is zeros), or the label (a
/// state of another block, another table or another height). Then the payload's length (a truncated state, or bytes
/// after it) and the SHA-256 of the header and the payload (a damaged one), and upstream's reader
/// (`reinspiring::prepared_native::read`), which checks the payload's own magic, the packing setup's identifier,
/// every mask word and the matrix's shape. The words are copied once, into an anonymous read-only mapping the state
/// keeps; the state packs as the one written did, word for word.
pub fn packing_state_from_bytes(
    setup: &NativePublicSetup,
    bytes: &[u8],
    label: &[u8],
) -> Result<NativePreprocessed, ReinspiringError> {
    if label.is_empty() {
        return Err(err(
            "a packing state's label names its table, block and height; it is empty",
        ));
    }
    let p = setup.profile();
    let word = |at: usize| -> u64 { u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) };
    if bytes.len() < PACKING_STATE_FIXED || bytes[..8] != PACKING_STATE_MAGIC[..] {
        return Err(err("not a stored packing state, or one cut short"));
    }
    let encoding_len = usize::try_from(word(88)).unwrap_or(usize::MAX);
    let head = encoding_len
        .checked_next_multiple_of(8)
        .and_then(|x| x.checked_add(PACKING_STATE_FIXED + 40))
        .filter(|&head| head <= bytes.len())
        .ok_or_else(|| err("stored packing state cut short in its header"))?;
    let encoding = &bytes[PACKING_STATE_FIXED..PACKING_STATE_FIXED + encoding_len];
    if encoding != p.packing().encoding() || word(80) != packing_state_masks(p) {
        return Err(err(
            "stored packing state of another profile (packing parameters or masks a column)",
        ));
    }
    if word(72) != p.rows() as u64 {
        return Err(err(&format!(
            "stored packing state of another row count: {} rows, the table has {}",
            word(72),
            p.rows()
        )));
    }
    if bytes[8..40] != setup.id() {
        return Err(err("stored packing state of another setup identifier"));
    }
    if bytes[PACKING_STATE_FIXED + encoding_len..head - 40]
        .iter()
        .any(|&x| x != 0)
    {
        return Err(err(
            "stored packing state malformed: the padding after its packing parameters is not zeros",
        ));
    }
    if bytes[40..72] != Sha256::digest(label)[..] {
        return Err(err(
            "stored packing state of another label: written for another table, block or height",
        ));
    }
    let payload = &bytes[head..];
    if payload.is_empty() || word(head - 40) != payload.len() as u64 {
        return Err(err(&format!(
            "stored packing state of {} payload bytes where its header says {}: cut short, or bytes after it",
            payload.len(),
            word(head - 40)
        )));
    }
    if packing_state_digest(bytes, head)[..] != bytes[head - 32..head] {
        return Err(err(
            "stored packing state damaged: its SHA-256 does not match",
        ));
    }
    let mut map = MmapMut::map_anon(payload.len())
        .map_err(|e| err(&format!("no memory for the packing state: {e}")))?;
    map.copy_from_slice(payload);
    let map = map
        .make_read_only()
        .map_err(|e| err(&format!("packing state not made read only: {e}")))?;
    let mut states = prepared_native::read(map, 0, setup.packing_setup(), 1)
        .map_err(|e| err(&format!("stored packing state refused by its reader: {e}")))?;
    Ok(states.pop().expect("one state read"))
}

// The stored digest: the SHA-256 of the header up to the digest and of the payload after it, `head` the header's
// length.
fn packing_state_digest(bytes: &[u8], head: usize) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(&bytes[..head - 32]);
    digest.update(&bytes[head..]);
    digest.finalize().into()
}

// The masks a column of a profile's answer, as a stored packing state names them.
fn packing_state_masks(p: &NativeProfile) -> u64 {
    if p.is_two_mask() {
        2
    } else {
        1
    }
}

/// UmbraDB patch 0004: a request read by [`NativeServer::read_request`], for the setup identifier and the row count of
/// the table that read it: its packing keys (the uploaded ciphertext bodies; no client secret), its query lifted to q,
/// and its SHA-256. A table of the same setup identifier and rows accepts it; with a setup that does not hash the
/// column count ([`NativePublicSetup::new_without_columns`]), that is a table of any width.
pub struct NativeServerRequest {
    id: [u8; 32],
    keys: NativeKeys,
    query: Vec<u64>,
    prepared_query: reinspiring::native_kernel::PreparedU16Query,
    digest: [u8; 32],
}

impl NativeServerRequest {
    /// The setup identifier the request was read for.
    pub fn setup_id(&self) -> [u8; 32] {
        self.id
    }
    /// Rows of the table the request selects from: one query word a row.
    pub fn rows(&self) -> usize {
        self.query.len()
    }

    /// UmbraDB patch 0005: reads a request for a table of `setup`, without the table: upstream's checks and decoding
    /// from `respond` (the request's length for the rows, its magic and setup identifier; its packing keys; its query
    /// lifted to q) and its SHA-256. [`NativeServer::read_request`] is this for the table's setup.
    pub fn read(setup: &NativePublicSetup, bytes: &[u8]) -> Result<Self, ReinspiringError> {
        let p = setup.profile();
        let q = p.packing().q();
        let d = p.packing().d();
        let half = p.packing().ell() * d;
        let kg_len = packed_len(half, q.trailing_zeros() as usize);
        let keys_len = if p.is_two_mask() {
            kg_len
        } else if p.request_magic() == b"RNQ1" {
            packed_len(2 * half, p.kh_bits())
        } else {
            kg_len + packed_len(half, p.kh_bits())
        };
        if bytes.len() != 36 + keys_len + packed_len(p.rows(), p.query_bits())
            || &bytes[..4] != p.request_magic()
            || bytes[4..36] != setup.id()
        {
            return Err(err("request/profile/setup mismatch"));
        }
        let words = if p.is_two_mask() {
            decode(&bytes[36..36 + keys_len], half, q.trailing_zeros() as usize)?
        } else if p.request_magic() == b"RNQ1" {
            decode(&bytes[36..36 + keys_len], 2 * half, p.kh_bits())?
        } else {
            let mut words = decode(&bytes[36..36 + kg_len], half, q.trailing_zeros() as usize)?;
            words.extend(up(
                &decode(&bytes[36 + kg_len..36 + keys_len], half, p.kh_bits())?,
                q,
                p.kh_bits(),
            ));
            words
        };
        let keys = if p.is_two_mask() {
            NativeKeys::from_kg_words(setup.packing_setup(), &words)?
        } else {
            NativeKeys::from_words(setup.packing_setup(), &words)?
        };
        let query = up(
            &decode(&bytes[36 + keys_len..], p.rows(), p.query_bits())?,
            q,
            p.query_bits(),
        );
        let prepared_query = reinspiring::native_kernel::PreparedU16Query::new(&query, q)?;
        Ok(NativeServerRequest {
            id: setup.id(),
            keys,
            query,
            prepared_query,
            digest: Sha256::digest(bytes).into(),
        })
    }

    /// UmbraDB patch 0005: the query's words lifted to q, one a row, in `[0, q)`: what a first pass multiplies each
    /// column by, and what taking a cell back multiplies its change by ([`NativeServer::take_back`]).
    pub fn query(&self) -> &[u64] {
        &self.query
    }

    /// UmbraDB patch 0005: the query prepared for upstream's scan kernels (`dot`, `multiply_interleaved`), so a table
    /// kept outside [`NativeServer`] runs the first pass [`NativeServer::first_pass`] runs.
    pub fn prepared_query(&self) -> &reinspiring::native_kernel::PreparedU16Query {
        &self.prepared_query
    }
}

/// UmbraDB patch 0004: one cell to take back from a first pass ([`NativeServer::take_back`]): its row and column in the
/// table, whatever layout the scan reads, and its value at the earlier state. Its value now is the table's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NativeCellChange {
    /// The cell's row.
    pub row: u32,
    /// The cell's column.
    pub col: u32,
    /// The cell's value at the earlier state: zero for a cell written since (an empty cell is zero), the earlier
    /// value for a cell changed in place.
    pub before: u16,
}

/// UmbraDB patch 0003: one column block of a table, compiled alone by [`NativeServer::compile_block`]: its cells,
/// column-major, and its packing state, for the setup identifier and the row count it was compiled for.
///
/// A block's hints read only its own columns and the setup's query polynomials, and its packing state only its hints
/// and the packing setup; neither the block's position nor the table's width enters, except through the setup
/// identifier. With a setup that does not hash the column count
/// ([`NativePublicSetup::new_without_columns`]), the identifier is the same at every width, so one compiled block goes
/// into a table of any width ([`NativeServer::from_blocks`], [`NativeServer::replace_block`],
/// [`NativeServer::push_block`]) and gives the bytes a whole build of that table gives.
pub struct NativeServerBlock {
    id: [u8; 32],
    rows: usize,
    cells: Vec<u16>,
    pre: NativePreprocessed,
    offline: NativeOfflineTiming,
}

impl NativeServerBlock {
    /// The setup identifier the block was compiled for.
    pub fn setup_id(&self) -> [u8; 32] {
        self.id
    }
    /// Rows of the block.
    pub fn rows(&self) -> usize {
        self.rows
    }
    /// The block's compile: hints, packing (mask trace and matrix compilation) and the whole compile, wall time. Its
    /// layout is zero: the cells are re-tiled when the block goes into a table.
    pub fn offline_timing(&self) -> NativeOfflineTiming {
        self.offline
    }
    /// The block's packing state, read only, so a program can compare compiles word for word. Not part of the API:
    /// compiled for the crate's tests and with the feature `checks` only.
    #[cfg(any(test, feature = "checks"))]
    #[doc(hidden)]
    pub fn preprocessed(&self) -> &NativePreprocessed {
        &self.pre
    }
}

/// UmbraDB patch 0003: compile one column block alone, and put separately compiled blocks into a table, by the calls
/// [`NativeServer::build_with_concurrency`] makes for each block. Nothing it computes changes.
impl NativeServer {
    /// The hints of one column block: for each of its `d` columns, the column's `rows / d` polynomials dotted with the
    /// setup's query polynomials (`LiftContext::public_dot`), `d` words each. `cells` holds the block's `rows * d`
    /// canonical plaintexts, column-major (`cells[col * rows + row]`).
    pub fn block_hints(
        setup: &NativePublicSetup,
        cells: &[u16],
    ) -> Result<Vec<Vec<u64>>, ReinspiringError> {
        Self::check_block(setup, cells)?;
        let (lift, public_polys) = Self::hint_context(setup)?;
        Self::hints_of(setup, &lift, &public_polys, cells)
    }

    /// Compile one column block alone: its hints, then its packing state
    /// (`NativePreprocessed::build_two_mask`, or `build` for a one-mask profile). `cells` holds the block's
    /// `rows * d` canonical plaintexts, column-major. The block keeps them and the setup identifier.
    pub fn compile_block(
        setup: &NativePublicSetup,
        cells: Vec<u16>,
    ) -> Result<NativeServerBlock, ReinspiringError> {
        let total_start = Instant::now();
        Self::check_block(setup, &cells)?;
        let p = setup.profile();
        let (lift, public_polys) = Self::hint_context(setup)?;
        let hint_start = Instant::now();
        let masks = Self::hints_of(setup, &lift, &public_polys, &cells)?;
        let hints = hint_start.elapsed();
        let pack_start = Instant::now();
        let pre = if p.is_two_mask() {
            NativePreprocessed::build_two_mask(setup.packing_setup(), &masks)?
        } else {
            NativePreprocessed::build(setup.packing_setup(), &masks)?
        };
        let packing = pack_start.elapsed();
        Ok(NativeServerBlock {
            id: setup.id(),
            rows: p.rows(),
            cells,
            pre,
            offline: NativeOfflineTiming {
                hints,
                packing,
                layout: Duration::ZERO,
                total: total_start.elapsed(),
            },
        })
    }

    /// A table from separately compiled column blocks, in order. The setup's width must be `blocks.len()` blocks, and
    /// every block compiled for a setup with this identifier and row count. The cells are put together and re-tiled
    /// as [`NativeServer::build_with_concurrency`] does, so the table answers as a whole build of the same cells
    /// does. Its offline timing sums the blocks' compiles and adds the assembly.
    pub fn from_blocks(
        setup: NativePublicSetup,
        blocks: Vec<NativeServerBlock>,
    ) -> Result<Self, ReinspiringError> {
        let start = Instant::now();
        Self::require_u16(&setup)?;
        let p = setup.profile();
        let d = p.packing().d();
        if blocks.is_empty() || blocks.len().checked_mul(d) != Some(p.cols()) {
            return Err(err("column block count does not match the setup's columns"));
        }
        for block in &blocks {
            Self::check_member(&setup, block)?;
        }
        let mut offline = NativeOfflineTiming::default();
        let mut db = Vec::with_capacity(p.rows() * p.cols());
        let mut pre = Vec::with_capacity(blocks.len());
        for block in blocks {
            db.extend_from_slice(&block.cells);
            offline.hints += block.offline.hints;
            offline.packing += block.offline.packing;
            offline.total += block.offline.total;
            pre.push(block.pre);
        }
        let layout_start = Instant::now();
        let interleaved = Self::interleaves(p);
        if interleaved {
            db.par_chunks_mut(p.rows() * 16)
                .for_each(|band| <u16 as DatabaseEntry>::interleave(band, p.rows()));
        }
        offline.layout = layout_start.elapsed();
        offline.total += start.elapsed();
        Ok(Self {
            setup,
            db: NativeDatabase::U16(db),
            interleaved,
            pre,
            offline,
        })
    }

    /// Replaces column block `index` with a block compiled for this table's setup identifier and row count; the
    /// other blocks' cells and packing state are not touched. The offline timing adds the block's compile.
    ///
    /// UmbraDB patch 0005: returns the packing state it replaces (0003 dropped it), so a table that answers at earlier
    /// states keeps it ([`NativeServer::pack_response_with`], [`packing_state_to_bytes`]).
    pub fn replace_block(
        &mut self,
        index: usize,
        block: NativeServerBlock,
    ) -> Result<NativePreprocessed, ReinspiringError> {
        let start = Instant::now();
        let (rows, d) = (
            self.setup.profile().rows(),
            self.setup.profile().packing().d(),
        );
        if index >= self.pre.len() {
            return Err(err("column block index out of range"));
        }
        Self::check_member(&self.setup, &block)?;
        if self.interleaved && d % 16 != 0 {
            return Err(err("re-tiled column blocks must be whole 16-column bands"));
        }
        let NativeDatabase::U16(db) = &mut self.db else {
            return Err(err("column blocks hold 16-bit cells"));
        };
        let region = &mut db[index * d * rows..(index + 1) * d * rows];
        region.copy_from_slice(&block.cells);
        let layout_start = Instant::now();
        if self.interleaved {
            region
                .par_chunks_mut(rows * 16)
                .for_each(|band| <u16 as DatabaseEntry>::interleave(band, rows));
        }
        let replaced = std::mem::replace(&mut self.pre[index], block.pre);
        self.offline.hints += block.offline.hints;
        self.offline.packing += block.offline.packing;
        self.offline.layout += layout_start.elapsed();
        self.offline.total += block.offline.total + start.elapsed();
        Ok(replaced)
    }

    /// Adds one column block at the end. `setup` is the wider table's: the same identifier and row count, one block
    /// more. Only a setup that does not hash the column count keeps its identifier across widths
    /// ([`NativePublicSetup::new_without_columns`]); with any other the call is refused, because the blocks the table
    /// has would no longer match the setup. The offline timing adds the block's compile.
    pub fn push_block(
        &mut self,
        setup: NativePublicSetup,
        block: NativeServerBlock,
    ) -> Result<(), ReinspiringError> {
        let start = Instant::now();
        let (rows, d) = (
            self.setup.profile().rows(),
            self.setup.profile().packing().d(),
        );
        if setup.id() != self.setup.id()
            || setup.profile().rows() != rows
            || setup.profile().cols() != self.setup.profile().cols() + d
        {
            return Err(err(
                "the wider setup must keep the setup identifier and add one column block",
            ));
        }
        Self::require_u16(&setup)?;
        Self::check_member(&setup, &block)?;
        let interleaved = Self::interleaves(setup.profile());
        if interleaved != self.interleaved || (interleaved && d % 16 != 0) {
            return Err(err("re-tiled column blocks must be whole 16-column bands"));
        }
        let NativeDatabase::U16(db) = &mut self.db else {
            return Err(err("column blocks hold 16-bit cells"));
        };
        let old = db.len();
        db.extend_from_slice(&block.cells);
        let layout_start = Instant::now();
        if interleaved {
            db[old..]
                .par_chunks_mut(rows * 16)
                .for_each(|band| <u16 as DatabaseEntry>::interleave(band, rows));
        }
        self.pre.push(block.pre);
        self.setup = setup;
        self.offline.hints += block.offline.hints;
        self.offline.packing += block.offline.packing;
        self.offline.layout += layout_start.elapsed();
        self.offline.total += block.offline.total + start.elapsed();
        Ok(())
    }

    /// Each column block's packing state, in order, read only, so a program can compare tables word for word. Not
    /// part of the API.
    #[doc(hidden)]
    pub fn preprocessed(&self) -> &[NativePreprocessed] {
        &self.pre
    }

    /// The cells as stored (column-major, or re-tiled where the host's scan uses tiles), for 16-bit storage; read
    /// only, so a program can compare tables. Not part of the API: compiled for the crate's tests and with the feature
    /// `checks` only.
    #[cfg(any(test, feature = "checks"))]
    #[doc(hidden)]
    pub fn stored_cells(&self) -> Option<&[u16]> {
        match &self.db {
            NativeDatabase::U16(x) => Some(x),
            NativeDatabase::U8(_) => None,
        }
    }

    // The block's shape and plaintext range, as `build_internal` checks the whole table's.
    fn check_block(setup: &NativePublicSetup, cells: &[u16]) -> Result<(), ReinspiringError> {
        let p = setup.profile();
        if cells.len() != p.rows() * p.packing().d()
            || cells.iter().any(|&x| u64::from(x) >= p.packing().p())
        {
            return Err(err("column block shape or plaintext range mismatch"));
        }
        Ok(())
    }

    // The block was compiled for this setup's identifier and row count.
    fn check_member(
        setup: &NativePublicSetup,
        block: &NativeServerBlock,
    ) -> Result<(), ReinspiringError> {
        if block.id != setup.id() || block.rows != setup.profile().rows() {
            return Err(err("column block compiled for another setup"));
        }
        Ok(())
    }

    // The lift context and the prepared query polynomials, as `build_internal` makes them.
    fn hint_context(
        setup: &NativePublicSetup,
    ) -> Result<(LiftContext, reinspiring::lift_ntt::PreparedPublicDot), ReinspiringError> {
        let p = setup.profile();
        let (d, q) = (p.packing().d(), p.packing().q());
        let lift = LiftContext::new(d, q)?;
        let public_polys =
            lift.prepare_public_dot(setup.query_masks(), (p.packing().p() - 1).min(q / 2))?;
        Ok((lift, public_polys))
    }

    // One hint a column of the block, as `build_internal` computes them.
    fn hints_of(
        setup: &NativePublicSetup,
        lift: &LiftContext,
        public_polys: &reinspiring::lift_ntt::PreparedPublicDot,
        cells: &[u16],
    ) -> Result<Vec<Vec<u64>>, ReinspiringError> {
        let p = setup.profile();
        let d = p.packing().d();
        (0..d)
            .into_par_iter()
            .map(|col| {
                let coeffs: Vec<Vec<u64>> = cells[col * p.rows()..(col + 1) * p.rows()]
                    .chunks_exact(d)
                    .map(|poly| poly.iter().map(|&x| x.into()).collect())
                    .collect();
                lift.public_dot(public_polys, &coeffs)
            })
            .collect()
    }

    // Whether a table of this profile is re-tiled for the host's scan, as `build_internal` decides. The patch's tests
    // can force either layout on any host, so the re-tiling below runs where the host would not pick it.
    fn interleaves(p: &NativeProfile) -> bool {
        #[cfg(test)]
        let tiles = compile_one_block_tests::FORCED_LAYOUT
            .get()
            .unwrap_or_else(reinspiring::native_kernel::PreparedU16Query::supports_interleaved);
        #[cfg(not(test))]
        let tiles = reinspiring::native_kernel::PreparedU16Query::supports_interleaved();
        p.rows().is_multiple_of(4) && p.cols().is_multiple_of(16) && tiles
    }
}

/// UmbraDB patch 0004: take cells back from a first pass, so that it is the first pass of the table as it was before
/// they changed. Nothing here knows heights: the caller names the cells and their earlier values.
impl NativeServer {
    /// Below this many changes they are taken back on the calling thread; from it on, the table is read in parallel.
    /// Measured on 16 cores: below about 2^17 changes, starting the threads costs more than the reads they share.
    const PARALLEL_TAKE_BACK: usize = 1 << 17;

    /// Takes `changes` back from `intermediate`, a first pass of this table for `request`
    /// ([`NativeServer::first_pass`]). For each change the cell's value now is read from the table, wherever its
    /// layout keeps it, and `intermediate[col] ← (intermediate[col] − query[row] · (now − before)) mod q`, in the
    /// first pass's own arithmetic (`u64` words; q is a power of two, so it divides 2^64). After it, `intermediate` is
    /// word for word the first pass of the table with each named cell at `before`.
    ///
    /// Each cell is named at most once, with its value at the earlier state. A build with debug assertions refuses a
    /// cell named twice; a release build does not look for repeats (that would cost a set of the changes) and takes
    /// such a cell back twice. A change outside the table's rows, columns or plaintext range is refused, and so is a
    /// first pass of another width or a request read for another setup. Every change is checked before any word is written, so a refused
    /// call leaves `intermediate` as it was. An empty list returns at once. The cost is one table read and one
    /// multiply-add a change, never a pass over the table, and the table is not copied.
    pub fn take_back(
        &self,
        request: &NativeServerRequest,
        intermediate: &mut [u64],
        changes: &[NativeCellChange],
    ) -> Result<(), ReinspiringError> {
        self.check_request(request)?;
        let p = self.setup.profile();
        if intermediate.len() != p.cols() {
            return Err(err("first pass of another width"));
        }
        if changes.is_empty() {
            return Ok(());
        }
        if cfg!(debug_assertions) {
            let mut named = std::collections::HashSet::with_capacity(changes.len());
            if let Some(again) = changes.iter().find(|c| !named.insert((c.row, c.col))) {
                return Err(err(&format!(
                    "the cell at row {}, column {} is named twice",
                    again.row, again.col
                )));
            }
        }
        let (rows, cols, plaintext) = (p.rows(), p.cols(), p.packing().p());
        // query[row] · (now − before) modulo 2^64, the difference taken as a two's-complement word.
        let difference = |change: &NativeCellChange| -> Result<u64, ReinspiringError> {
            let (row, col) = (change.row as usize, change.col as usize);
            if row >= rows || col >= cols || u64::from(change.before) >= plaintext {
                return Err(err(
                    "cell change outside the table's shape or plaintext range",
                ));
            }
            let now = self.stored_cell(row, col);
            Ok(request.query[row].wrapping_mul(now.wrapping_sub(u64::from(change.before))))
        };
        let differences: Vec<u64> = if changes.len() < Self::PARALLEL_TAKE_BACK {
            changes.iter().map(difference).collect::<Result<_, _>>()?
        } else {
            changes
                .par_iter()
                .map(difference)
                .collect::<Result<_, _>>()?
        };
        let mask = p.packing().q() - 1;
        for (change, x) in changes.iter().zip(differences) {
            let word = &mut intermediate[change.col as usize];
            *word = word.wrapping_sub(x) & mask;
        }
        Ok(())
    }

    // The request was read for this setup's identifier and row count.
    fn check_request(&self, request: &NativeServerRequest) -> Result<(), ReinspiringError> {
        if request.id != self.setup.id() || request.query.len() != self.setup.profile().rows() {
            return Err(err("request read for another setup"));
        }
        Ok(())
    }

    // A cell's value as stored: column-major, or in the tiles the interleaved scan reads
    // (`PreparedU16Query::interleave_columns`, `interleave_u8_columns`). There, band `col / 16` of 16 columns starts at
    // `(col / 16) * rows * 16`, and in it the tile of rows `g..g + 4` (g = row − row % 4) at `g * 16`. For 16-bit
    // cells, column c of the band has its four rows' low bytes in the tile's words `2c` and `2c + 1` (row `g + 2j + i`
    // in byte i of word `2c + j`) and their high bytes 32 words on; for 8-bit cells, bytes `4c..4c + 4` of the tile.
    fn stored_cell(&self, row: usize, col: usize) -> u64 {
        let rows = self.setup.profile().rows();
        if !self.interleaved {
            return match &self.db {
                NativeDatabase::U16(db) => u64::from(db[col * rows + row]),
                NativeDatabase::U8(db) => u64::from(db[col * rows + row]),
            };
        }
        let (c, k) = (col % 16, row % 4);
        let tile = (col / 16) * rows * 16 + (row - k) * 16;
        match &self.db {
            NativeDatabase::U16(db) => {
                let (word, shift) = (tile + 2 * c + k / 2, 8 * (k % 2));
                let low = (db[word] >> shift) & 255;
                let high = (db[word + 32] >> shift) & 255;
                u64::from(low | (high << 8))
            }
            NativeDatabase::U8(db) => u64::from(db[tile + 4 * c + k]),
        }
    }
}

fn err(s: &str) -> ReinspiringError {
    ReinspiringError::InvalidParams(s.into())
}

#[cfg(test)]
mod compile_one_block_tests {
    // UmbraDB patch 0003: a table compiled block by block equals one compiled whole.
    use super::*;
    use reinspiring::native::{NativeParams, SecretDistribution};
    use std::cell::Cell;

    thread_local! {
        // The scan layout `NativeServer::interleaves` gives on this test's thread: forced, or the host's (`None`).
        pub(super) static FORCED_LAYOUT: Cell<Option<bool>> = const { Cell::new(None) };
    }

    fn profile(cols: usize) -> NativeProfile {
        let pack = NativeParams::new(16, 54, 16, 19, 2, SecretDistribution::Gaussian).unwrap();
        NativeProfile::new(pack, 32, cols).unwrap()
    }

    fn cells(cols: usize, salt: u64) -> Vec<u16> {
        (0..32 * cols as u64)
            .map(|i| (i.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(salt) >> 48) as u16)
            .collect()
    }

    fn assert_same(a: &NativeServer, b: &NativeServer) {
        assert_eq!(a.setup().id(), b.setup().id());
        assert_eq!(a.stored_cells(), b.stored_cells());
        assert_eq!(a.published().to_bytes(), b.published().to_bytes());
        assert_eq!(a.preprocessed().len(), b.preprocessed().len());
        for (x, y) in a.preprocessed().iter().zip(b.preprocessed()) {
            assert_eq!(x.mask(), y.mask());
            assert_eq!(x.other_mask(), y.other_mask());
            assert_eq!(x.matrix_storage(), y.matrix_storage());
            assert_eq!(x.matrix().to_compiled().data, y.matrix().to_compiled().data);
        }
    }

    #[test]
    fn blocks_compiled_alone_equal_a_whole_build() {
        let (blocks, d, rows) = (3, 16, 32);
        let all = cells(blocks * d, 1);
        let whole = NativeServer::build(
            NativePublicSetup::new_without_columns(profile(blocks * d), [3; 32], [5; 32]),
            all.clone(),
        )
        .unwrap();
        let one = NativePublicSetup::new_without_columns(profile(d), [3; 32], [5; 32]);
        let compiled: Vec<_> = all
            .chunks_exact(d * rows)
            .map(|c| NativeServer::compile_block(&one, c.to_vec()).unwrap())
            .collect();
        assert_eq!(
            NativeServer::block_hints(&one, &all[..d * rows])
                .unwrap()
                .len(),
            d
        );
        let wide = NativePublicSetup::new_without_columns(profile(blocks * d), [3; 32], [5; 32]);
        let assembled = NativeServer::from_blocks(wide, compiled).unwrap();
        assert_same(&assembled, &whole);

        // Replace the middle block with other cells: equal to a whole build of the changed cells.
        let mut changed = all.clone();
        let other = cells(d, 9);
        changed[d * rows..2 * d * rows].copy_from_slice(&other);
        let mut table = assembled;
        table
            .replace_block(1, NativeServer::compile_block(&one, other).unwrap())
            .unwrap();
        let rebuilt = NativeServer::build(
            NativePublicSetup::new_without_columns(profile(blocks * d), [3; 32], [5; 32]),
            changed.clone(),
        )
        .unwrap();
        assert_same(&table, &rebuilt);

        // Grow by one block: equal to a whole build of four blocks.
        let extra = cells(d, 17);
        let wider = NativePublicSetup::new_without_columns(profile(4 * d), [3; 32], [5; 32]);
        table
            .push_block(
                wider,
                NativeServer::compile_block(&one, extra.clone()).unwrap(),
            )
            .unwrap();
        changed.extend_from_slice(&extra);
        let grown = NativeServer::build(
            NativePublicSetup::new_without_columns(profile(4 * d), [3; 32], [5; 32]),
            changed,
        )
        .unwrap();
        assert_same(&table, &grown);
    }

    #[test]
    fn blocks_of_another_setup_are_refused() {
        let d = 16;
        let one = NativePublicSetup::new_without_columns(profile(d), [3; 32], [5; 32]);
        let block = || NativeServer::compile_block(&one, cells(d, 2)).unwrap();
        // A setup that hashes the column count has another identifier.
        let bound = NativePublicSetup::new(profile(2 * d), [3; 32], [5; 32]);
        assert!(NativeServer::from_blocks(bound, vec![block(), block()]).is_err());
        // The block count must match the width.
        let wide = NativePublicSetup::new_without_columns(profile(2 * d), [3; 32], [5; 32]);
        assert!(NativeServer::from_blocks(wide, vec![block()]).is_err());
        // A table of `new` setups cannot grow: the wider setup's identifier differs.
        let narrow = NativePublicSetup::new(profile(d), [3; 32], [5; 32]);
        let own = NativeServer::compile_block(&narrow, cells(d, 2)).unwrap();
        let mut table = NativeServer::from_blocks(narrow, vec![own]).unwrap();
        let wider = NativePublicSetup::new(profile(2 * d), [3; 32], [5; 32]);
        let more = NativeServer::compile_block(&wider, cells(d, 3)).unwrap();
        assert!(table.push_block(wider, more).is_err());
        // Out of range, wrong shape, plaintext out of range.
        assert!(table.replace_block(1, block()).is_err());
        assert!(NativeServer::compile_block(&one, cells(d, 2)[1..].to_vec()).is_err());
        let narrow = NativePublicSetup::new_without_columns(
            NativeProfile::new(
                NativeParams::new(16, 54, 8, 19, 2, SecretDistribution::Gaussian).unwrap(),
                32,
                d,
            )
            .unwrap(),
            [3; 32],
            [5; 32],
        );
        assert!(NativeServer::compile_block(&narrow, vec![256; 32 * d]).is_err());
    }

    // A whole build whose cells are laid out again in the layout asked for, whatever the host picked: its packing
    // state does not depend on the layout.
    fn whole_in_layout(blocks: usize, all: &[u16], tiles: bool) -> NativeServer {
        let setup = NativePublicSetup::new_without_columns(profile(blocks * 16), [3; 32], [5; 32]);
        let mut server = NativeServer::build(setup, all.to_vec()).unwrap();
        let mut db = all.to_vec();
        if tiles {
            db.par_chunks_mut(32 * 16)
                .for_each(|band| <u16 as DatabaseEntry>::interleave(band, 32));
        }
        server.db = NativeDatabase::U16(db);
        server.interleaved = tiles;
        server
    }

    // In both scan layouts, whichever the host would pick: blocks put together, a block replaced and a block added
    // are laid out as a whole build laid out in that layout, and answer as it does.
    #[test]
    fn blocks_go_into_a_table_in_either_layout() {
        let (d, rows) = (16, 32);
        let one = NativePublicSetup::new_without_columns(profile(d), [3; 32], [5; 32]);
        let request = |blocks: usize| {
            let setup =
                NativePublicSetup::new_without_columns(profile(blocks * d), [3; 32], [5; 32]);
            let mut rng =
                <rand_chacha::ChaCha20Rng as rand_chacha::rand_core::SeedableRng>::from_seed(
                    [7; 32],
                );
            NativeRequest::generate_with_rng(&setup, 9, &mut rng).unwrap()
        };
        for tiles in [false, true] {
            FORCED_LAYOUT.set(Some(tiles));
            let mut all = cells(3 * d, 21);
            let compiled: Vec<_> = all
                .chunks_exact(d * rows)
                .map(|c| NativeServer::compile_block(&one, c.to_vec()).unwrap())
                .collect();
            let wide = NativePublicSetup::new_without_columns(profile(3 * d), [3; 32], [5; 32]);
            let mut table = NativeServer::from_blocks(wide, compiled).unwrap();
            assert_eq!(table.interleaved, tiles);
            assert_eq!(table.stored_cells() == Some(&all[..]), !tiles);
            let whole = whole_in_layout(3, &all, tiles);
            assert_same(&table, &whole);
            let asked = request(3);
            assert_eq!(
                table.respond(asked.bytes()).unwrap().0,
                whole.respond(asked.bytes()).unwrap().0
            );

            let other = cells(d, 23);
            all[2 * d * rows..].copy_from_slice(&other);
            table
                .replace_block(2, NativeServer::compile_block(&one, other).unwrap())
                .unwrap();
            let whole = whole_in_layout(3, &all, tiles);
            assert_same(&table, &whole);
            assert_eq!(
                table.respond(asked.bytes()).unwrap().0,
                whole.respond(asked.bytes()).unwrap().0
            );

            let extra = cells(d, 25);
            let wider = NativePublicSetup::new_without_columns(profile(4 * d), [3; 32], [5; 32]);
            table
                .push_block(
                    wider,
                    NativeServer::compile_block(&one, extra.clone()).unwrap(),
                )
                .unwrap();
            all.extend_from_slice(&extra);
            let whole = whole_in_layout(4, &all, tiles);
            assert_same(&table, &whole);
            let asked = request(4);
            assert_eq!(
                table.respond(asked.bytes()).unwrap().0,
                whole.respond(asked.bytes()).unwrap().0
            );
        }
        FORCED_LAYOUT.set(None);
    }
}

#[cfg(test)]
mod take_back_tests {
    // UmbraDB patch 0004: cells taken back from a first pass give the first pass of the table before they changed, in
    // both layouts the scan reads and both storages, whichever the host would pick.
    use super::*;
    use rand_chacha::{
        rand_core::{RngCore, SeedableRng},
        ChaCha20Rng,
    };
    use reinspiring::native::{NativeParams, SecretDistribution};

    const D: usize = 16;

    // d = 16, q = 2^54, p = 2^8 for 8-bit storage or 2^16; one mask; without the column count.
    fn setup(rows: usize, cols: usize, bytes: bool) -> NativePublicSetup {
        let p_bits = if bytes { 8 } else { 16 };
        let pack = NativeParams::new(D, 54, p_bits, 19, 2, SecretDistribution::Gaussian).unwrap();
        NativePublicSetup::new_without_columns(
            NativeProfile::new(pack, rows, cols).unwrap(),
            [3; 32],
            [5; 32],
        )
    }

    // A table of `cells` (column-major) whose scan reads the storage and the layout asked for, whatever the host
    // picks: built, then its cells laid out again. Its packing state does not depend on the layout.
    fn table(
        rows: usize,
        cols: usize,
        cells: &[u16],
        bytes: bool,
        interleaved: bool,
    ) -> NativeServer {
        let narrow = || cells.iter().map(|&x| x as u8).collect::<Vec<u8>>();
        let mut server = if bytes {
            NativeServer::build_u8_with_concurrency(setup(rows, cols, true), narrow(), 1).unwrap()
        } else {
            NativeServer::build(setup(rows, cols, false), cells.to_vec()).unwrap()
        };
        server.db = if bytes {
            let mut db = narrow();
            if interleaved {
                db.par_chunks_mut(rows * 16)
                    .for_each(|band| <u8 as DatabaseEntry>::interleave(band, rows));
            }
            NativeDatabase::U8(db)
        } else {
            let mut db = cells.to_vec();
            if interleaved {
                db.par_chunks_mut(rows * 16)
                    .for_each(|band| <u16 as DatabaseEntry>::interleave(band, rows));
            }
            NativeDatabase::U16(db)
        };
        server.interleaved = interleaved;
        server
    }

    fn mask(bytes: bool) -> u16 {
        if bytes {
            0xff
        } else {
            0xffff
        }
    }

    // A table's cells at the earlier state: random in the first `filled` columns, zeros after (empty cells are zeros).
    fn earlier(rows: usize, cols: usize, filled: usize, bytes: bool, stream: u64) -> Vec<u16> {
        let mut rng = ChaCha20Rng::seed_from_u64(stream);
        (0..rows * cols)
            .map(|i| {
                if i / rows < filled {
                    rng.next_u32() as u16 & mask(bytes)
                } else {
                    0
                }
            })
            .collect()
    }

    // Writes `len` cells at `row`, columns `col..col + len`, each with a value other than the one it had, and returns
    // the changes that take them back: each cell with its value before the write.
    fn write(
        cells: &mut [u16],
        rows: usize,
        (row, col, len): (usize, usize, usize),
        bytes: bool,
        rng: &mut ChaCha20Rng,
    ) -> Vec<NativeCellChange> {
        (col..col + len)
            .map(|c| {
                let i = c * rows + row;
                let before = cells[i];
                while cells[i] == before {
                    cells[i] = rng.next_u32() as u16 & mask(bytes);
                }
                NativeCellChange {
                    row: row as u32,
                    col: c as u32,
                    before,
                }
            })
            .collect()
    }

    fn request(rows: usize, cols: usize, bytes: bool, row: usize, stream: u8) -> NativeRequest {
        let mut rng = ChaCha20Rng::from_seed([stream; 32]);
        NativeRequest::generate_with_rng(&setup(rows, cols, bytes), row, &mut rng).unwrap()
    }

    #[test]
    fn cells_are_read_where_each_layout_keeps_them() {
        let (rows, cols) = (32, 3 * D);
        for bytes in [false, true] {
            let cells = earlier(rows, cols, cols, bytes, 1);
            let mut passes = Vec::new();
            for interleaved in [false, true] {
                let server = table(rows, cols, &cells, bytes, interleaved);
                if !bytes {
                    // The tiles are another order than the columns.
                    assert_eq!(server.stored_cells() == Some(&cells[..]), !interleaved);
                }
                for col in 0..cols {
                    for row in 0..rows {
                        assert_eq!(
                            server.stored_cell(row, col),
                            u64::from(cells[col * rows + row]),
                            "bytes {bytes}, interleaved {interleaved}, row {row}, col {col}"
                        );
                    }
                }
                let read = server
                    .read_request(request(rows, cols, bytes, 7, 1).bytes())
                    .unwrap();
                passes.push(server.first_pass(&read).unwrap());
            }
            // Both scans give the same first pass.
            assert_eq!(passes[0], passes[1]);
        }
    }

    // From a table with records appended (in one block, across a block edge, and in every row when the rows allow
    // it) and cells changed in place, the changes taken back give the earlier table's first pass, word for word.
    fn appended_and_changed_cells_are_taken_back(rows: usize) {
        let cols = 4 * D;
        for bytes in [false, true] {
            let then_cells = earlier(rows, cols, 20, bytes, rows as u64);
            let mut now_cells = then_cells.clone();
            let mut rng = ChaCha20Rng::seed_from_u64(7);
            let mut changes = Vec::new();
            for row in [0, 1, rows / 2, rows - 1] {
                changes.extend(write(&mut now_cells, rows, (row, 21, 5), bytes, &mut rng));
                changes.extend(write(
                    &mut now_cells,
                    rows,
                    (row, 2 * D - 2, 5),
                    bytes,
                    &mut rng,
                ));
            }
            if rows >= 2048 {
                // Cells in every row: at 8,192 rows more changes than the serial path takes.
                let len = if rows >= 8192 { 17 } else { 3 };
                for row in 0..rows {
                    changes.extend(write(&mut now_cells, rows, (row, 40, len), bytes, &mut rng));
                }
                assert_eq!(
                    changes.len() >= NativeServer::PARALLEL_TAKE_BACK,
                    rows >= 8192
                );
            }
            changes.extend(write(&mut now_cells, rows, (3, 2, 2), bytes, &mut rng));
            changes.extend(write(
                &mut now_cells,
                rows,
                (rows - 2, 17, 2),
                bytes,
                &mut rng,
            ));
            let mut wanted = Vec::new();
            for interleaved in [false, true] {
                let then = table(rows, cols, &then_cells, bytes, interleaved);
                let now = table(rows, cols, &now_cells, bytes, interleaved);
                for (row, stream) in [(0, 1), (rows / 2, 2), (rows - 1, 3)] {
                    let request = request(rows, cols, bytes, row, stream);
                    let then_read = then.read_request(request.bytes()).unwrap();
                    let now_read = now.read_request(request.bytes()).unwrap();
                    let want = then.first_pass(&then_read).unwrap();
                    let mut got = now.first_pass(&now_read).unwrap();
                    assert_ne!(got, want);
                    now.take_back(&now_read, &mut got, &changes).unwrap();
                    assert!(
                        got == want,
                        "{rows} rows, bytes {bytes}, interleaved {interleaved}, request row {row}"
                    );
                    wanted.push(want);
                }
            }
            // The two layouts' first passes are the same words.
            assert_eq!(wanted[..3], wanted[3..]);
        }
    }

    #[test]
    fn appended_and_changed_cells_are_taken_back_at_32_rows() {
        appended_and_changed_cells_are_taken_back(32);
    }

    #[test]
    fn appended_and_changed_cells_are_taken_back_at_2048_rows() {
        appended_and_changed_cells_are_taken_back(2048);
    }

    #[test]
    fn appended_and_changed_cells_are_taken_back_at_8192_rows() {
        appended_and_changed_cells_are_taken_back(8192);
    }

    #[test]
    fn refused_changes_leave_the_first_pass_as_it_was() {
        // 8-bit cells (p = 2^8), so a value can be outside the plaintext range.
        let (rows, cols) = (32, 2 * D);
        let cells = earlier(rows, cols, cols, true, 9);
        let server = table(rows, cols, &cells, true, false);
        let asked = request(rows, cols, true, 5, 4);
        let read = server.read_request(asked.bytes()).unwrap();
        let first = server.first_pass(&read).unwrap();
        // The steps are `respond`.
        assert_eq!(
            server.pack_response(&read, &first).unwrap().0,
            server.respond(asked.bytes()).unwrap().0
        );

        let now = cells[rows + 1];
        let fine = NativeCellChange {
            row: 1,
            col: 1,
            before: now ^ 1,
        };
        let bad = [
            NativeCellChange {
                row: rows as u32,
                col: 0,
                before: 0,
            },
            NativeCellChange {
                row: 0,
                col: cols as u32,
                before: 0,
            },
            NativeCellChange {
                row: u32::MAX,
                col: u32::MAX,
                before: 0,
            },
            NativeCellChange {
                row: 0,
                col: 0,
                before: 256,
            },
        ];
        for bad in bad {
            // A change that is fine comes first: nothing is written before every change is checked, on either path.
            for count in [1, NativeServer::PARALLEL_TAKE_BACK] {
                let mut changes = vec![fine; count];
                changes.push(bad);
                let mut x = first.clone();
                assert!(server.take_back(&read, &mut x, &changes).is_err());
                assert_eq!(x, first);
            }
        }
        // An empty list changes nothing; a cell taken back to its value now changes nothing.
        let mut x = first.clone();
        server.take_back(&read, &mut x, &[]).unwrap();
        assert_eq!(x, first);
        let same = NativeCellChange {
            before: now,
            ..fine
        };
        server.take_back(&read, &mut x, &[same]).unwrap();
        assert_eq!(x, first);
        // One wrong earlier value gives another first pass, in that column only.
        server.take_back(&read, &mut x, &[fine]).unwrap();
        let differ: Vec<usize> = (0..cols).filter(|&c| x[c] != first[c]).collect();
        assert_eq!(differ, [1]);
        // A first pass of another width, and a request read for another row count.
        let mut short = first[..cols - 1].to_vec();
        assert!(server.take_back(&read, &mut short, &[fine]).is_err());
        assert!(server.pack_response(&read, &short).is_err());
        let other_cells = earlier(2 * rows, cols, cols, true, 9);
        let other = table(2 * rows, cols, &other_cells, true, false);
        let other_read = other
            .read_request(request(2 * rows, cols, true, 5, 4).bytes())
            .unwrap();
        let mut x = first.clone();
        assert!(server.take_back(&other_read, &mut x, &[fine]).is_err());
        assert!(server.first_pass(&other_read).is_err());
        assert!(server.pack_response(&other_read, &first).is_err());
        assert_eq!(x, first);
        assert_eq!((read.rows(), read.setup_id()), (rows, server.setup().id()));
    }

    // With debug assertions on, a cell named twice among the changes is refused and the first pass is left as it was;
    // a release build does not look, and takes it back twice.
    #[test]
    fn a_cell_named_twice_is_refused_with_debug_assertions() {
        let (rows, cols) = (32, 2 * D);
        let cells = earlier(rows, cols, cols, false, 11);
        let server = table(rows, cols, &cells, false, false);
        let read = server
            .read_request(request(rows, cols, false, 3, 6).bytes())
            .unwrap();
        let first = server.first_pass(&read).unwrap();
        let at = |row: u32, col: u32| NativeCellChange {
            row,
            col,
            before: cells[col as usize * rows + row as usize] ^ 1,
        };
        let twice = [at(2, 5), at(7, 20), at(2, 5)];
        let mut x = first.clone();
        let result = server.take_back(&read, &mut x, &twice);
        if cfg!(debug_assertions) {
            let e = result.expect_err("refused").to_string();
            assert!(e.contains("row 2, column 5 is named twice"), "{e}");
            assert_eq!(x, first);
        } else {
            result.unwrap();
            let mut once = first.clone();
            server.take_back(&read, &mut once, &twice[..2]).unwrap();
            assert_ne!(x, once);
        }
        // The same cell in another column, or another row, is not a repeat.
        let mut x = first.clone();
        server
            .take_back(&read, &mut x, &[at(2, 5), at(3, 5), at(2, 6)])
            .unwrap();
    }
}

#[cfg(test)]
mod chosen_state_tests {
    // UmbraDB patch 0005: an answer at an earlier state, made from the table as it is now with the packing states kept
    // from then, equals the answer of the table built whole at that state, in a two-mask and a one-mask profile; a
    // packing state written to bytes and read back packs as before, and one of another table is refused.
    use super::*;
    use rand_chacha::{
        rand_core::{RngCore, SeedableRng},
        ChaCha20Rng,
    };
    use reinspiring::native::{NativeParams, SecretDistribution};

    const D: usize = 16;
    const ROWS: usize = 32;

    // d = 16, q = 2^54, cells of `p_bits` bits, without the column count; two masks or one.
    fn setup_of(
        rows: usize,
        cols: usize,
        p_bits: u32,
        two_mask: bool,
        seed: u8,
    ) -> NativePublicSetup {
        let pack = NativeParams::new(D, 54, p_bits, 19, 2, SecretDistribution::Gaussian).unwrap();
        let mut profile = NativeProfile::new(pack, rows, cols).unwrap();
        if two_mask {
            profile = profile.with_two_mask_output().unwrap();
        }
        NativePublicSetup::new_without_columns(profile, [seed; 32], [5; 32])
    }

    fn setup(blocks: usize, two_mask: bool) -> NativePublicSetup {
        setup_of(ROWS, blocks * D, 16, two_mask, 3)
    }

    // A table's cells, column-major.
    #[derive(Clone)]
    struct Cells(Vec<u16>);

    impl Cells {
        // `filled` columns of random cells in a table of `blocks` blocks, zeros after.
        fn new(blocks: usize, filled: usize, rng: &mut ChaCha20Rng) -> Self {
            let mut cells = Self(vec![0; blocks * D * ROWS]);
            for col in 0..filled {
                for row in 0..ROWS {
                    cells.write(row, col, 1, rng);
                }
            }
            cells
        }
        fn blocks(&self) -> usize {
            self.0.len() / (D * ROWS)
        }
        fn widen(&mut self, blocks: usize) {
            self.0.resize(blocks * D * ROWS, 0);
        }
        // Writes `len` cells of `row` from column `col` on, each nonzero and other than it was.
        fn write(&mut self, row: usize, col: usize, len: usize, rng: &mut ChaCha20Rng) {
            for c in col..col + len {
                let i = c * ROWS + row;
                let before = self.0[i];
                while self.0[i] == before || self.0[i] == 0 {
                    self.0[i] = rng.next_u32() as u16;
                }
            }
        }
        fn block(&self, block: usize) -> Vec<u16> {
            self.0[block * D * ROWS..(block + 1) * D * ROWS].to_vec()
        }
        fn table(&self, two_mask: bool) -> NativeServer {
            NativeServer::build(setup(self.blocks(), two_mask), self.0.clone()).unwrap()
        }
        // The cells that differ from `earlier`'s (zeros past its width), each with its value there.
        fn since(&self, earlier: &Cells) -> Vec<NativeCellChange> {
            (0..self.0.len())
                .filter_map(|i| {
                    let before = earlier.0.get(i).copied().unwrap_or(0);
                    (self.0[i] != before).then_some(NativeCellChange {
                        row: (i % ROWS) as u32,
                        col: (i / ROWS) as u32,
                        before,
                    })
                })
                .collect()
        }
        fn row(&self, row: usize) -> Vec<u64> {
            (0..self.0.len() / ROWS)
                .map(|col| u64::from(self.0[col * ROWS + row]))
                .collect()
        }
    }

    fn request(blocks: usize, two_mask: bool, row: usize, stream: u8) -> NativeRequest {
        let mut rng = ChaCha20Rng::from_seed([stream; 32]);
        NativeRequest::generate_with_rng(&setup(blocks, two_mask), row, &mut rng).unwrap()
    }

    fn round_trip(
        setup: &NativePublicSetup,
        state: &NativePreprocessed,
        label: &[u8],
    ) -> NativePreprocessed {
        let bytes = packing_state_to_bytes(setup, state, label).unwrap();
        packing_state_from_bytes(setup, &bytes, label).unwrap()
    }

    // States A (two blocks), B (block 0 changed in place and appended to), C (a cell of block 1 changed in place, a
    // record across the edge of blocks 1 and 2, cells in block 3: the table grew by two blocks). The table is followed
    // from A to C block by block, keeping the state each compile replaces: block 0's at A (kept at B) and block 1's at
    // A and B (kept at C).
    fn earlier_states_are_answered(two_mask: bool) {
        let mut rng = ChaCha20Rng::seed_from_u64(0x0905);
        // A: the first 12 columns of block 0 and the first 4 of block 1 (columns 16 to 19) hold cells.
        let mut a = Cells::new(2, 12, &mut rng);
        for row in 0..ROWS {
            a.write(row, D, 4, &mut rng);
        }
        let mut table = a.table(two_mask);
        let one = setup(1, two_mask);

        // B: in block 0 only.
        let mut b = a.clone();
        b.write(3, 2, 3, &mut rng);
        b.write(7, 12, 4, &mut rng);
        assert_eq!(
            b.since(&a).iter().map(|c| c.col as usize / D).max(),
            Some(0)
        );
        let kept_at_b = table
            .replace_block(0, NativeServer::compile_block(&one, b.block(0)).unwrap())
            .unwrap();

        // C: in blocks 1 to 3 only; block 1's cell at column 17 held a value at A.
        let mut c = b.clone();
        c.widen(4);
        c.write(1, 17, 1, &mut rng);
        c.write(9, 2 * D - 3, 6, &mut rng);
        c.write(4, 3 * D + 2, 3, &mut rng);
        assert!(c.since(&b).iter().all(|x| x.col as usize >= D));
        let kept_at_c = table
            .replace_block(1, NativeServer::compile_block(&one, c.block(1)).unwrap())
            .unwrap();
        for block in [2, 3] {
            table
                .push_block(
                    setup(block + 1, two_mask),
                    NativeServer::compile_block(&one, c.block(block)).unwrap(),
                )
                .unwrap();
        }
        let stored = [
            round_trip(&one, &kept_at_b, b"table t, block 0, state A"),
            round_trip(&one, &kept_at_c, b"table t, block 1, state B"),
        ];

        // The table at C answers at C as a whole build of C's cells.
        let now = request(4, two_mask, 9, 1);
        assert_eq!(now.bytes(), request(2, two_mask, 9, 1).bytes());
        assert!(
            table.respond(now.bytes()).unwrap().0
                == c.table(two_mask).respond(now.bytes()).unwrap().0
        );

        let q = setup(1, two_mask).profile().packing().q();
        for (kept_b, kept_c) in [(&kept_at_b, &kept_at_c), (&stored[0], &stored[1])] {
            let earlier: [(&str, &Cells, [Option<&NativePreprocessed>; 2]); 2] = [
                ("A", &a, [Some(kept_b), Some(kept_c)]),
                ("B", &b, [None, Some(kept_c)]),
            ];
            for (name, state, chosen) in earlier {
                let whole = state.table(two_mask);
                let changes = c.since(state);
                for (row, stream) in [(0, 2), (3, 3), (9, 4), (ROWS - 1, 5)] {
                    let asked = request(2, two_mask, row, stream);
                    let (want, _) = whole.respond(asked.bytes()).unwrap();
                    let (got, _) = table
                        .respond_earlier(asked.bytes(), &changes, &chosen)
                        .unwrap();
                    assert!(got == want, "{name}, row {row}, two masks {two_mask}");
                    assert_eq!(
                        got.len(),
                        68 + packed_len(2 * D, setup(2, two_mask).profile().response_bits())
                    );
                    assert_eq!(
                        asked.decode(&whole.published(), &got).unwrap(),
                        state.row(row)
                    );

                    // The same without the table's own steps: the request read for the narrower setup, a first pass
                    // and its taking back over the cells column-major, and the blocks packed with the chosen states.
                    let narrow = setup(2, two_mask);
                    let read = NativeServerRequest::read(&narrow, asked.bytes()).unwrap();
                    let mut pass: Vec<u64> =
                        c.0.chunks_exact(ROWS)
                            .map(|col| read.prepared_query().dot(col))
                            .collect();
                    assert!(pass == table.first_pass(&read).unwrap());
                    for change in &changes {
                        let (row, col) = (change.row as usize, change.col as usize);
                        let now = u64::from(c.0[col * ROWS + row]);
                        let x = read.query()[row]
                            .wrapping_mul(now.wrapping_sub(u64::from(change.before)));
                        pass[col] = pass[col].wrapping_sub(x) & (q - 1);
                    }
                    let blocks: Vec<&NativePreprocessed> = chosen
                        .iter()
                        .enumerate()
                        .map(|(i, given)| given.unwrap_or_else(|| table.packing_state(i).unwrap()))
                        .collect();
                    assert!(
                        pack_blocks(&narrow, &read, &pass[..2 * D], &blocks)
                            .unwrap()
                            .0
                            == want
                    );

                    // Block 0 changed since A, so at A the table's own state is refused for it, by the whole answer
                    // and by the packing step. Packed with that state all the same, block 0's part of the answer
                    // decodes to other cells, without an error: what the refusal keeps from a wallet.
                    if name == "A" {
                        let wrong = [None, Some(kept_c)];
                        let refused = table
                            .respond_earlier(asked.bytes(), &changes, &wrong)
                            .expect_err("the table's own state refused for a changed block")
                            .to_string();
                        assert!(refused.contains("column block 0 changed"), "{refused}");
                        let mut taken_back = table.first_pass(&read).unwrap();
                        table.take_back(&read, &mut taken_back, &changes).unwrap();
                        assert!(table
                            .pack_response_with(&read, &taken_back, &changes, &wrong)
                            .is_err());
                        let current = [table.packing_state(0).unwrap(), kept_c];
                        let (other, _) =
                            pack_blocks(&narrow, &read, &pass[..2 * D], &current).unwrap();
                        assert!(other != want);
                        let decoded = asked.decode(&whole.published(), &other).unwrap();
                        assert!(decoded[..D] != state.row(row)[..D]);
                        assert_eq!(decoded[D..], state.row(row)[D..]);
                    }
                }
            }
        }
    }

    #[test]
    fn earlier_states_are_answered_with_two_masks() {
        earlier_states_are_answered(true);
    }

    #[test]
    fn earlier_states_are_answered_with_one_mask() {
        earlier_states_are_answered(false);
    }

    #[test]
    fn packing_states_of_another_table_are_refused() {
        const LABEL: &[u8] = b"table t, block 0, height 7";
        for two_mask in [true, false] {
            let mut rng = ChaCha20Rng::seed_from_u64(0x0906);
            let one = setup(1, two_mask);
            let block = NativeServer::compile_block(&one, Cells::new(1, D, &mut rng).0).unwrap();
            let state = block.preprocessed();
            let bytes = packing_state_to_bytes(&one, state, LABEL).unwrap();
            assert_eq!(&bytes[..8], PACKING_STATE_MAGIC);
            // Read back for a table of any width: the same masks and words, and the same bytes written again.
            let back = packing_state_from_bytes(&setup(3, two_mask), &bytes, LABEL).unwrap();
            assert_eq!(back.mask(), state.mask());
            assert_eq!(back.other_mask(), state.other_mask());
            assert_eq!(
                back.matrix().to_compiled().data,
                state.matrix().to_compiled().data
            );
            assert_eq!(packing_state_to_bytes(&one, &back, LABEL).unwrap(), bytes);

            let refused_as = |setup: &NativePublicSetup, bytes: &[u8], label: &[u8], why: &str| {
                let e = packing_state_from_bytes(setup, bytes, label)
                    .err()
                    .expect("refused")
                    .to_string();
                assert!(e.contains(why), "{why}: {e}");
            };
            let refused = |setup: &NativePublicSetup, bytes: &[u8], why: &str| {
                refused_as(setup, bytes, LABEL, why)
            };

            // The label ties a state to its place. With the seeds and the row count shared, the setup tells apart no
            // two blocks, tables or heights: a state of other cells under the same label is read (the limit of the
            // header without it), and under its own label it is refused where another is asked.
            let other_cells = Cells::new(1, D - 3, &mut rng).0;
            let other = NativeServer::compile_block(&one, other_cells).unwrap();
            let unlabelled_limit =
                packing_state_to_bytes(&one, other.preprocessed(), LABEL).unwrap();
            assert!(packing_state_from_bytes(&one, &unlabelled_limit, LABEL).is_ok());
            for (label, place) in [
                (
                    &b"table t, block 1, height 7"[..],
                    "another block of the table",
                ),
                (
                    &b"table u, block 0, height 7"[..],
                    "a block of another table",
                ),
                (
                    &b"table t, block 0, height 8"[..],
                    "the block at another height",
                ),
            ] {
                let elsewhere = packing_state_to_bytes(&one, other.preprocessed(), label).unwrap();
                assert!(
                    packing_state_from_bytes(&one, &elsewhere, label).is_ok(),
                    "{place}"
                );
                refused(&one, &elsewhere, "another label");
                refused_as(&one, &bytes, label, "another label");
            }
            assert!(packing_state_to_bytes(&one, state, b"").is_err());
            refused_as(&one, &bytes, b"", "label");
            // The digest covers the header too, and the header's padding is zeros.
            let encoding = one.profile().packing().encoding().len();
            assert!(
                !encoding.is_multiple_of(8),
                "the encoding is followed by padding"
            );
            let head = 96 + encoding.next_multiple_of(8) + 40;
            assert_eq!(bytes[40..72], Sha256::digest(LABEL)[..]);
            let mut digest = Sha256::new();
            digest.update(&bytes[..head - 32]);
            digest.update(&bytes[head..]);
            assert_eq!(bytes[head - 32..head], digest.finalize()[..]);
            let mut padded = bytes.clone();
            padded[96 + encoding] = 1;
            refused(&one, &padded, "padding");
            refused(
                &setup_of(2 * ROWS, D, 16, two_mask, 3),
                &bytes,
                "another row count",
            );
            refused(
                &setup_of(ROWS, D, 16, two_mask, 4),
                &bytes,
                "another setup identifier",
            );
            let bound = NativePublicSetup::new(one.profile().clone(), [3; 32], [5; 32]);
            refused(&bound, &bytes, "another setup identifier");
            refused(&setup(1, !two_mask), &bytes, "another profile");
            refused(
                &setup_of(ROWS, D, 8, two_mask, 3),
                &bytes,
                "another profile",
            );
            for len in [
                0,
                7,
                8,
                95,
                96,
                100,
                head - 1,
                head,
                bytes.len() / 2,
                bytes.len() - 1,
            ] {
                refused(&one, &bytes[..len], "cut short");
            }
            let mut longer = bytes.clone();
            longer.push(0);
            refused(&one, &longer, "bytes after it");
            let mut damaged = bytes.clone();
            *damaged.last_mut().unwrap() ^= 1;
            refused(&one, &damaged, "SHA-256");
            let mut magic = bytes.clone();
            magic[0] ^= 1;
            refused(&one, &magic, "not a stored packing state");
            let mut rows = bytes.clone();
            rows[72] ^= 1;
            refused(&one, &rows, "another row count");
            let mut label = bytes.clone();
            label[40] ^= 1;
            refused(&one, &label, "another label");
            // A state is written only for the setup it was compiled for.
            assert!(
                packing_state_to_bytes(&setup_of(ROWS, D, 16, two_mask, 4), state, LABEL).is_err()
            );
            assert!(packing_state_to_bytes(&setup(1, !two_mask), state, LABEL).is_err());
        }
    }

    #[test]
    fn the_steps_give_respond_and_refuse_what_does_not_fit() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x0907);
        let cells = Cells::new(3, 3 * D - 5, &mut rng);
        let table = cells.table(true);
        let asked = request(3, true, 5, 9);
        let (want, _) = table.respond(asked.bytes()).unwrap();
        let read = table.read_request(asked.bytes()).unwrap();
        let free = NativeServerRequest::read(table.setup(), asked.bytes()).unwrap();
        assert_eq!(
            (free.setup_id(), free.rows(), free.digest),
            (read.setup_id(), read.rows(), read.digest)
        );
        assert_eq!(free.query(), read.query());
        let pass = table.first_pass(&read).unwrap();
        let none: [Option<&NativePreprocessed>; 4] = [None; 4];
        assert!(table.pack_response(&read, &pass).unwrap().0 == want);
        assert!(
            table
                .pack_response_with(&read, &pass, &[], &none[..3])
                .unwrap()
                .0
                == want
        );
        assert!(
            table
                .respond_earlier(asked.bytes(), &[], &none[..3])
                .unwrap()
                .0
                == want
        );
        let own: Vec<&NativePreprocessed> =
            (0..3).map(|i| table.packing_state(i).unwrap()).collect();
        assert!(table.packing_state(3).is_none());
        assert!(pack_blocks(table.setup(), &free, &pass, &own).unwrap().0 == want);
        let given: Vec<Option<&NativePreprocessed>> = own.iter().map(|&x| Some(x)).collect();
        assert!(
            table
                .pack_response_with(&read, &pass, &[], &given)
                .unwrap()
                .0
                == want
        );
        // The first two blocks alone: the answer of the table of those two.
        let narrower = Cells(cells.0[..2 * D * ROWS].to_vec()).table(true);
        assert!(
            table
                .pack_response_with(&read, &pass, &[], &none[..2])
                .unwrap()
                .0
                == narrower.respond(asked.bytes()).unwrap().0
        );

        // No block, more blocks than the table has, a first pass of another width.
        assert!(table.pack_response_with(&read, &pass, &[], &[]).is_err());
        assert!(table.pack_response_with(&read, &pass, &[], &none).is_err());
        assert!(table.respond_earlier(asked.bytes(), &[], &none).is_err());
        assert!(table
            .pack_response_with(&read, &pass[..2 * D], &[], &none[..2])
            .is_err());
        assert!(pack_blocks(table.setup(), &read, &pass[..2 * D], &own).is_err());
        assert!(pack_blocks(table.setup(), &read, &[], &[]).is_err());
        // A state compiled for another setup, first or later; a request read for another setup.
        let other = setup_of(ROWS, D, 16, true, 4);
        let stranger = NativeServer::compile_block(&other, cells.block(0)).unwrap();
        assert!(table
            .pack_response_with(&read, &pass, &[], &[Some(stranger.preprocessed())])
            .is_err());
        assert!(table
            .pack_response_with(&read, &pass, &[], &[None, Some(stranger.preprocessed())])
            .is_err());
        assert!(NativeServerRequest::read(&other, asked.bytes()).is_err());
        let mut rng = ChaCha20Rng::from_seed([9; 32]);
        let foreign = NativeRequest::generate_with_rng(&other, 5, &mut rng).unwrap();
        let foreign = NativeServerRequest::read(&other, foreign.bytes()).unwrap();
        assert!(pack_blocks(table.setup(), &foreign, &pass, &own).is_err());
        assert!(table
            .pack_response_with(&foreign, &pass, &[], &none[..3])
            .is_err());

        // The table's own state is refused for an answered block whose cell differs from its value then, and only
        // there: a cell named at its value now changes nothing, a block given a state is not read, and a block not
        // answered is left out. A change outside the table is refused.
        let (row, col) = (5usize, D + 3);
        let now = cells.0[col * ROWS + row];
        let at = |before: u16| NativeCellChange {
            row: row as u32,
            col: col as u32,
            before,
        };
        let unchanged = [at(now)];
        assert!(
            table
                .respond_earlier(asked.bytes(), &unchanged, &none[..3])
                .unwrap()
                .0
                == want
        );
        let changed = [at(now ^ 1)];
        for (refused, whole) in [
            (
                table.respond_earlier(asked.bytes(), &changed, &none[..3]),
                "the whole answer",
            ),
            (
                table.pack_response_with(&read, &pass, &changed, &none[..3]),
                "the packing step",
            ),
        ] {
            let e = refused.expect_err(whole).to_string();
            assert!(e.contains("column block 1 changed"), "{whole}: {e}");
            assert!(
                e.contains(&format!("row {row}, column {col}")),
                "{whole}: {e}"
            );
        }
        let given_1 = [None, Some(own[1]), None];
        assert!(table
            .respond_earlier(asked.bytes(), &changed, &given_1)
            .is_ok());
        assert!(table
            .pack_response_with(&read, &pass, &changed, &given_1)
            .is_ok());
        assert!(table
            .respond_earlier(asked.bytes(), &changed, &none[..1])
            .is_ok());
        let outside = NativeCellChange {
            row: ROWS as u32,
            col: 0,
            before: 0,
        };
        assert!(table
            .respond_earlier(asked.bytes(), &[outside], &none[..3])
            .is_err());
        assert!(table
            .pack_response_with(&read, &pass, &[outside], &none[..3])
            .is_err());
    }
}
