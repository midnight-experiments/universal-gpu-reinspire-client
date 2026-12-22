//! The library's global allocator: every block the Rust heap frees is cleared before it is released, so no freed block
//! of the library holds a secret (spec 00105, A1). It covers the buffers that cross between the apps and the library
//! both ways (UniFFI frees them as they are, `RustBuffer::destroy`), the drafts' own vectors and the blocks they grow
//! through while a transaction is written, the words, the scan's secret and pads, the proof server's request bodies,
//! and the copies the ledger and the prover make and free. Nothing is exported: the bindings and the apps are as
//! before.
//!
//! - **Freeing**: the block's bytes are set to zero, then it goes back to the system's allocator.
//! - **Moving** (`realloc`): a new block is taken, the bytes copied, and the old block freed as above. The system's
//!   `realloc` is not called, as it may move a block and free the old one as it is.
//! - **Taking** a block is the system's allocator's, as before.
//!
//! The library can hold no other global allocator, and neither can a binary or an app's Rust code linked with it.
//! The platforms' own copies of a secret (Swift's `Data` and `String`, Kotlin's `ByteArray` and `String`) are not on
//! this heap and stay the apps' to clear.

use std::alloc::{GlobalAlloc, Layout, System};

/// The system's allocator, with every block cleared before it is released.
pub struct ClearingAllocator;

#[global_allocator]
static ALLOCATOR: ClearingAllocator = ClearingAllocator;

/// Sets `size` bytes at `ptr` to zero, in a way the compiler keeps although the block is released right after.
///
/// # Safety
/// `ptr` must be valid for writes of `size` bytes.
#[inline(always)]
unsafe fn clear(ptr: *mut u8, size: usize) {
    unsafe { std::ptr::write_bytes(ptr, 0, size) };
    // An empty assembly block given the pointer, which may read the memory it points to: the zeros must be written
    // before it, so the compiler cannot drop them as stores to memory that is about to be freed.
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "arm", target_arch = "x86"))]
    unsafe {
        std::arch::asm!("/* {0} */", in(reg) ptr, options(nostack, preserves_flags, readonly));
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "arm", target_arch = "x86")))]
    std::hint::black_box(ptr);
}

unsafe impl GlobalAlloc for ClearingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        #[cfg(test)]
        let clearing = hook::clearing();
        #[cfg(not(test))]
        let clearing = true;
        if clearing {
            unsafe { clear(ptr, layout.size()) };
        }
        #[cfg(test)]
        unsafe {
            hook::freed(ptr, layout.size())
        };
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // The caller guarantees `new_size`, rounded up to the alignment, does not overflow `isize`.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        let new_ptr = unsafe { self.alloc(new_layout) };
        if !new_ptr.is_null() {
            unsafe {
                std::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
        }
        new_ptr
    }
}

/// For the tests only (never in the library the apps link): a switch that turns the clearing off, the test's positive
/// control, and a hook that sees each freed block after it is cleared and before it is released, and searches it for
/// the markers a test gives. Both act on the thread that sets them alone, so other tests running meanwhile are neither
/// searched nor left uncleared. The hook takes no memory of the heap and holds no lock while a block is freed.
#[cfg(test)]
pub(crate) mod hook {
    use std::cell::Cell;
    use std::marker::PhantomData;
    use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

    /// How many markers a test can give, and how many blocks holding one the hook records.
    pub(crate) const MARKERS: usize = 8;
    pub(crate) const RECORDED: usize = 1024;

    thread_local! {
        /// Whether this thread's frees go uncleared, and whether the hook searches them.
        static CLEARING_OFF: Cell<bool> = const { Cell::new(false) };
        static ARMED: Cell<bool> = const { Cell::new(false) };
    }
    /// Each marker: its bytes (owned by the test, alive while armed) and its length; a length of 0 is no marker.
    static MARKER_PTR: [AtomicPtr<u8>; MARKERS] = [const { AtomicPtr::new(std::ptr::null_mut()) }; MARKERS];
    static MARKER_LEN: [AtomicUsize; MARKERS] = [const { AtomicUsize::new(0) }; MARKERS];
    static FOUND: [AtomicBool; MARKERS] = [const { AtomicBool::new(false) }; MARKERS];
    /// The blocks a marker was found in, by address.
    static BLOCKS: [AtomicPtr<u8>; RECORDED] = [const { AtomicPtr::new(std::ptr::null_mut()) }; RECORDED];
    static BLOCKS_USED: AtomicUsize = AtomicUsize::new(0);
    /// One test at a time gives markers and arms the hook.
    static EXCLUSIVE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Held by a test for as long as it uses the hook or the switch.
    pub(crate) fn exclusive() -> std::sync::MutexGuard<'static, ()> {
        EXCLUSIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whether this thread's frees are cleared. A thread being torn down is cleared.
    pub(super) fn clearing() -> bool {
        !CLEARING_OFF.try_with(Cell::get).unwrap_or(false)
    }

    /// Turns the clearing on or off on this thread, until the hook is disarmed (or the test unwinds), which turns it
    /// on again.
    pub(crate) fn set_clearing(on: bool) {
        CLEARING_OFF.with(|off| off.set(!on));
    }

    /// Gives marker `slot` the bytes at `bytes`, which must stay alive and unchanged while the hook is armed.
    pub(crate) fn set_marker(slot: usize, bytes: &[u8]) {
        MARKER_LEN[slot].store(0, Ordering::Release);
        MARKER_PTR[slot].store(bytes.as_ptr().cast_mut(), Ordering::Release);
        MARKER_LEN[slot].store(bytes.len(), Ordering::Release);
    }

    /// The hook, armed on this thread until `disarm`; dropped (a test that unwinds), it disarms all the same, forgets
    /// the markers and turns the clearing on again.
    pub(crate) struct Armed {
        /// Bound to the thread that armed it.
        _thread: PhantomData<*const ()>,
    }

    /// Starts searching this thread's freed blocks, the findings of an earlier search forgotten.
    pub(crate) fn arm() -> Armed {
        for found in &FOUND {
            found.store(false, Ordering::Release);
        }
        for block in &BLOCKS {
            block.store(std::ptr::null_mut(), Ordering::Release);
        }
        BLOCKS_USED.store(0, Ordering::Release);
        ARMED.with(|armed| armed.set(true));
        Armed { _thread: PhantomData }
    }

    impl Armed {
        /// Stops searching and gives which markers were found and the blocks they were found in.
        pub(crate) fn disarm(self) -> ([bool; MARKERS], Vec<usize>) {
            ARMED.with(|armed| armed.set(false));
            let found = std::array::from_fn(|slot| FOUND[slot].load(Ordering::Acquire));
            let used = BLOCKS_USED.load(Ordering::Acquire).min(RECORDED);
            let blocks = BLOCKS[..used]
                .iter()
                .map(|b| b.load(Ordering::Acquire) as usize)
                .collect();
            (found, blocks)
        }
    }

    impl Drop for Armed {
        fn drop(&mut self) {
            ARMED.with(|armed| armed.set(false));
            for slot in 0..MARKERS {
                MARKER_LEN[slot].store(0, Ordering::Release);
                MARKER_PTR[slot].store(std::ptr::null_mut(), Ordering::Release);
            }
            CLEARING_OFF.with(|off| off.set(false));
        }
    }

    /// Called by `dealloc` for every block, after it is cleared and before it is released.
    ///
    /// # Safety
    /// `ptr` must be valid for reads and writes of `size` bytes.
    pub(super) unsafe fn freed(ptr: *mut u8, size: usize) {
        if !ARMED.try_with(Cell::get).unwrap_or(false) || size == 0 {
            return;
        }
        // A block can hold bytes never written (a vector's spare room, a structure's padding), which Rust code may not
        // read. An assembly block that may write the block stands between: what it leaves is the bytes the machine
        // holds, which this function then reads.
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "arm", target_arch = "x86"))]
        unsafe {
            std::arch::asm!("/* {0} */", in(reg) ptr, options(nostack, preserves_flags));
        }
        let block = unsafe { std::slice::from_raw_parts(ptr, size) };
        let mut holds = false;
        for slot in 0..MARKERS {
            let len = MARKER_LEN[slot].load(Ordering::Acquire);
            if len == 0 || len > size {
                continue;
            }
            let marker = MARKER_PTR[slot].load(Ordering::Acquire);
            if marker.is_null() {
                continue;
            }
            let marker = unsafe { std::slice::from_raw_parts(marker, len) };
            if contains(block, marker) {
                FOUND[slot].store(true, Ordering::Release);
                holds = true;
            }
        }
        if holds {
            let i = BLOCKS_USED.fetch_add(1, Ordering::AcqRel);
            if i < RECORDED {
                BLOCKS[i].store(ptr, Ordering::Release);
            }
        }
    }

    fn contains(block: &[u8], marker: &[u8]) -> bool {
        let first = marker[0];
        let last_start = block.len() - marker.len();
        let mut i = 0;
        while i <= last_start {
            if block[i] == first && &block[i..i + marker.len()] == marker {
                return true;
            }
            i += 1;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::hook;
    use crate::check::{case_coins, dust_fees, shielded_spend, transfer_request};
    use crate::{PsError, WalletKeys};
    use serialize::Serializable;
    use std::ffi::c_void;
    use std::sync::Arc;
    use transient_crypto::repr::FieldRepr;
    use uniffi::{Lower, RustBuffer, RustCallStatus, RustCallStatusCode};

    type Tag = crate::UniFfiTag;

    /// A marker held on the stack, so that no freed block of the heap holds a copy of it but the ones under test.
    struct Marker {
        bytes: [u8; 512],
        len: usize,
    }

    impl Marker {
        fn of(source: &[u8]) -> Marker {
            let mut bytes = [0u8; 512];
            bytes[..source.len()].copy_from_slice(source);
            Marker {
                bytes,
                len: source.len(),
            }
        }
        fn bytes(&self) -> &[u8] {
            &self.bytes[..self.len]
        }
    }

    /// A field-element value as the ledger serializes it inside a transaction: its field elements, each serialized.
    fn serialized_field_repr(value: &impl FieldRepr) -> Vec<u8> {
        let mut elements = Vec::new();
        value.field_repr(&mut elements);
        let mut bytes = Vec::new();
        for element in elements {
            element.serialize(&mut bytes).unwrap();
        }
        bytes
    }

    fn status() -> RustCallStatus {
        RustCallStatus::default()
    }

    fn ok(status: &RustCallStatus, what: &str) {
        assert!(
            matches!(status.code, RustCallStatusCode::Success),
            "{what} failed through the bindings"
        );
    }

    /// The bytes of a buffer the bindings hand out, read in place.
    fn view(buffer: &RustBuffer) -> &[u8] {
        unsafe { std::slice::from_raw_parts(buffer.data_pointer(), buffer.len()) }
    }

    fn holds(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn free(buffer: RustBuffer) {
        let mut s = status();
        unsafe { crate::ffi_ps_client_rustbuffer_free(buffer, &mut s) };
        ok(&s, "rustbuffer_free");
    }

    fn keys_pointer(keys: &Arc<WalletKeys>) -> *const c_void {
        <Arc<WalletKeys> as Lower<Tag>>::lower(keys.clone())
    }

    /// The inputs of the transfer fixture's first case, lowered as the apps pass them.
    struct Lowered {
        shielded: RustBuffer,
        dust: RustBuffer,
        network: RustBuffer,
        request: RustBuffer,
        parameters: RustBuffer,
        now: u64,
    }

    fn reference() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/transfer/reference.json")).unwrap()
    }

    fn lowered(reference: &serde_json::Value) -> Lowered {
        let case = &reference["cases"][0];
        Lowered {
            shielded: <crate::ShieldedSpend as Lower<Tag>>::lower(
                shielded_spend(reference, &case_coins(case).unwrap()).unwrap(),
            ),
            dust: <Vec<crate::DustFee> as Lower<Tag>>::lower(dust_fees(reference).unwrap()),
            network: <String as Lower<Tag>>::lower(reference["network"].as_str().unwrap().to_string()),
            request: <crate::TransferRequest as Lower<Tag>>::lower(transfer_request(case).unwrap()),
            parameters: <Vec<u8> as Lower<Tag>>::lower(
                hex::decode(reference["ledgerParameters"].as_str().unwrap()).unwrap(),
            ),
            now: reference["now"].as_u64().unwrap(),
        }
    }

    /// The slots of the markers.
    const COIN_KEY: usize = 0;
    const DUST_KEY: usize = 1;
    const WORDS: usize = 2;
    const SCAN_SECRET: usize = 3;
    const PADS: usize = 4;
    const NAMES: [&str; 5] = [
        "the coin secret key",
        "the Dust secret key",
        "the new words",
        "the scan secret",
        "the pads",
    ];

    /// One pass of the exports that carry a secret, through the bindings' scaffolding, each result's buffer freed with
    /// `rustbuffer_free` as the apps free it, while the hook searches every freed block. Gives which markers were found,
    /// the blocks they were found in, and the addresses of the buffers handed out.
    fn run(keys: &Arc<WalletKeys>, markers: &[Marker; 5], lowered: Lowered, words: &mut Marker) -> ([bool; 5], Vec<usize>, Vec<usize>) {
        for slot in [COIN_KEY, DUST_KEY, SCAN_SECRET, PADS] {
            hook::set_marker(slot, markers[slot].bytes());
        }
        let point = <Vec<u8> as Lower<Tag>>::lower(keys.encryption_public_key());
        let mut handed_out = Vec::new();
        let armed = hook::arm();

        // The draft: its unproved transaction holds the coin and Dust secret keys.
        let mut s = status();
        let draft = crate::uniffi_ps_client_fn_func_draft_transfer(
            keys_pointer(keys),
            lowered.shielded,
            lowered.dust,
            lowered.network,
            lowered.request,
            lowered.parameters,
            lowered.now,
            &mut s,
        );
        ok(&s, "draftTransfer");
        assert!(holds(view(&draft), markers[COIN_KEY].bytes()), "the draft holds the coin secret key");
        assert!(holds(view(&draft), markers[DUST_KEY].bytes()), "the draft holds the Dust secret key");
        handed_out.push(view(&draft).as_ptr() as usize);
        free(draft);

        // New words, read from their buffer into the stack before it is freed.
        let mut s = status();
        let new = crate::uniffi_ps_client_fn_func_new_mnemonic(&mut s);
        ok(&s, "newMnemonic");
        *words = Marker::of(view(&new));
        assert!(words.len > 100, "24 words");
        hook::set_marker(WORDS, words.bytes());
        handed_out.push(view(&new).as_ptr() as usize);
        free(new);

        // The scan secret.
        let mut s = status();
        let secret = crate::uniffi_ps_client_fn_method_walletkeys_gpu_scan_secret(keys_pointer(keys), &mut s);
        ok(&s, "gpuScanSecret");
        assert!(holds(view(&secret), markers[SCAN_SECRET].bytes()));
        handed_out.push(view(&secret).as_ptr() as usize);
        free(secret);

        // The pads of a point (the wallet's own encryption public key, a point the ledger takes).
        let mut s = status();
        let pads = crate::uniffi_ps_client_fn_func_pads(point, keys_pointer(keys), &mut s);
        ok(&s, "pads");
        assert!(holds(view(&pads), markers[PADS].bytes()));
        handed_out.push(view(&pads).as_ptr() as usize);
        free(pads);

        let (found, blocks) = armed.disarm();
        (std::array::from_fn(|i| found[i]), blocks, handed_out)
    }

    /// SC-003: with keys from a fixed test seed (the transfer fixture's made-up mnemonic), a transfer is drafted, new words
    /// made, the scan secret and the pads read, each through the bindings' scaffolding, and their buffers freed through
    /// `rustbuffer_free`. The hook searches every block freed meanwhile, after it is cleared: none holds the coin or Dust
    /// secret key as the draft serializes them, the words, the scan secret or the pads. With the clearing off (the
    /// positive control), each is found, and each buffer handed out is among the blocks found.
    #[test]
    fn no_freed_block_holds_a_secret_and_each_does_with_the_clearing_off() -> Result<(), PsError> {
        let _exclusive = hook::exclusive();
        let reference = reference();
        let keys = WalletKeys::from_secret(reference["secret"].as_str().unwrap().into())?;
        let mut markers: [Marker; 5] = std::array::from_fn(|_| Marker::of(&[]));
        markers[COIN_KEY] = Marker::of(&serialized_field_repr(&keys.zswap().coin_secret_key));
        markers[DUST_KEY] = Marker::of(&serialized_field_repr(keys.dust()?));
        markers[SCAN_SECRET] = Marker::of(&keys.gpu_scan_secret());
        let pads = crate::pads(keys.encryption_public_key(), keys.clone())?.expect("the key is a point");
        assert_eq!(pads.len(), 192);
        markers[PADS] = Marker::of(&pads);
        drop(pads);
        assert!(markers.iter().enumerate().all(|(i, m)| i == WORDS || m.len >= 31));

        let mut words = Marker::of(&[]);
        let (found, blocks, _) = run(&keys, &markers, lowered(&reference), &mut words);
        for (slot, name) in NAMES.iter().enumerate() {
            assert!(!found[slot], "{name} found in a freed block with the clearing on");
        }
        assert!(blocks.is_empty());

        hook::set_clearing(false);
        let lowered_off = lowered(&reference);
        let (found, blocks, handed_out) = run(&keys, &markers, lowered_off, &mut words);
        hook::set_clearing(true);
        for (slot, name) in NAMES.iter().enumerate() {
            assert!(found[slot], "{name} not found with the clearing off: the control does not see it");
        }
        for (i, address) in handed_out.iter().enumerate() {
            assert!(
                blocks.contains(address),
                "the buffer of {} handed out was not among the blocks found",
                ["the draft", "the words", "the scan secret", "the pads"][i]
            );
        }
        drop(keys);
        Ok(())
    }

    /// A block that moves (`realloc`) is cleared as it is freed: a vector holding a marker grows past its block, the old
    /// block is freed, and the hook finds the marker in it only with the clearing off.
    #[test]
    fn a_block_that_moves_is_cleared_as_it_is_freed() {
        let _exclusive = hook::exclusive();
        let marker = Marker::of(b"a marker that stands for a secret, 48 bytes long");
        for clearing in [true, false] {
            let mut grown: Vec<u8> = Vec::with_capacity(64);
            grown.extend_from_slice(marker.bytes());
            let before = grown.as_ptr() as usize;
            hook::set_clearing(clearing);
            hook::set_marker(0, marker.bytes());
            let armed = hook::arm();
            grown.reserve(1 << 20);
            let (found, blocks) = armed.disarm();
            hook::set_clearing(true);
            assert_ne!(grown.as_ptr() as usize, before, "the block moved");
            assert_eq!(&grown[..marker.len], marker.bytes(), "the bytes moved with it");
            assert_eq!(found[0], !clearing, "clearing {clearing}");
            assert_eq!(blocks.contains(&before), !clearing, "clearing {clearing}");
            grown.fill(0);
        }
    }
}
