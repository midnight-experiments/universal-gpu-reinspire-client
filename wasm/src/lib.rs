//! The wallet's IPIR+SP client as WebAssembly (`../ipir-sp-client.wasm`, built by `../../build.sh wasm`; TypeScript
//! layer `src/private-sync/ipir-sp/client/`; the ABI function by function in `docs/private-sync/ipir-sp/wasm-client.md`).
//!
//! No wasm-bindgen: C-ABI exports over linear memory, and one import, `env.fill_random(ptr, len)`, which the host
//! answers from its cryptographic source (`crypto.getRandomValues`). Every request draws its 32 bytes of randomness
//! through it as its first draw. The upstream crates also draw from it when they build their NTT tables (spiral-rs's
//! search for a primitive root, which keeps the smallest root whatever it drew), so it must work for calls that make
//! no request too.
//!
//! The import cannot report failure, so each draw is checked here: the buffer is zeroed before the host is called,
//! and a draw of 16 bytes or more that comes back all zero, or equal to the previous such draw, is refused. This
//! guards against a host that writes nothing or repeats itself at once; it is not a test of the source: a host that
//! cycles through two values, or a seeded generator that is not cryptographic, passes it. Only the previous draw's
//! SHA-256 is kept. A refused draw for a request fails that request ("OS entropy unavailable"); the instance stays
//! usable. A refused draw inside the upstream crates (their NTT tables) cannot be reported and aborts the call, so
//! `client_new`, the call that builds those tables, first draws twice through the same check and refuses with an error
//! when either draw is refused: a host that writes nothing, or gives the same bytes twice, gets that error and no
//! client, and the instance stays usable. A host that fails only later, inside the upstream crates' own draw, still
//! makes that call trap.
//!
//! | export | does |
//! |---|---|
//! | `alloc(len) → ptr`, `dealloc(ptr, len)` | memory for inputs and outputs (8-byte aligned; 0 when it cannot) |
//! | `request_bytes(rows)`, `response_bytes(cols)`, `masks_bytes(cols)` | the profile's lengths; 0 for a count it refuses |
//! | `client_new(rows, cols, masks, masks_len) → client` | expand the table's setup, load and cache its masks |
//! | `request_new(client, row, out, out_len) → state` | a request for `row` with fresh randomness, its bytes to `out` |
//! | `decode(client, state, answer, answer_len, out, out_len) → status` | the row's cells, `u16` little-endian, to `out`; a decoded state is freed |
//! | `request_free(state)`, `client_free(client)` | release (freeing a client frees its request states) |
//! | `error_ptr()`, `error_len()` | the last failure's message (UTF-8) |
//!
//! The module also exports what the toolchain adds and nothing calls: the functions `__getrandom_custom` and
//! `__getrandom_v03_custom` (the two `getrandom` versions' entries to the draw above, which must be linked by those
//! names; a host that calls them draws from its own import and moves the stored digest) and the globals `__data_end`
//! and `__heap_base`. The TypeScript layer refuses a module whose exports are not exactly these and the ones above.
//!
//! A request state holds the request's secret until it is freed: by `request_free`, by `client_free` of its client, or
//! by a `decode` that succeeds. Upstream erases the secret and the decoding's products when the state is dropped.
//!
//! A client and a request state are opaque, non-zero `u32` handles into tables inside the module, never addresses, and
//! a handle is never given twice. So a freed or unknown handle, a state given as a client, or a state used with
//! another client is refused with an error, not read as memory. A failure returns a 0 handle, a 0 length or the status
//! -1, sets the message, and leaves the instance usable. A panic aborts (the `wasm` profile): the call traps, and the
//! instance must not be used again.
//!
//! The host must not call into the module from inside `env.fill_random`.

use ipir_sp_client::{check_cols, check_rows, profile, Client, RequestState, TableSetup};
use std::alloc::Layout;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod entropy {
    use sha2::{Digest, Sha256};
    use std::sync::Mutex;

    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        /// Fills `len` bytes at `dest` from the host's cryptographic source.
        fn fill_random(dest: *mut u8, len: usize);
    }

    /// Draws shorter than this are not checked (an all-zero draw of 16 bytes has probability 2^-128).
    const CHECKED: usize = 16;

    /// SHA-256 of the previous checked draw.
    static PREVIOUS: Mutex<[u8; 32]> = Mutex::new([0; 32]);

    /// Fills `len` bytes at `dest` from the host; false (and the bytes zeroed) when the draw cannot be fresh.
    ///
    /// # Safety
    /// `dest` addresses `len` writable bytes (possibly uninitialised).
    unsafe fn draw(dest: *mut u8, len: usize) -> bool {
        unsafe {
            std::ptr::write_bytes(dest, 0, len);
            fill_random(dest, len);
        }
        if len < CHECKED {
            return true;
        }
        let bytes = unsafe { std::slice::from_raw_parts_mut(dest, len) };
        let digest: [u8; 32] = Sha256::digest(&*bytes).into();
        let mut previous = PREVIOUS.lock().unwrap_or_else(|e| e.into_inner());
        let fresh = bytes.iter().any(|&b| b != 0) && digest != *previous;
        *previous = digest;
        if !fresh {
            bytes.fill(0);
        }
        fresh
    }

    /// Whether the host's source passes the check of [`draw`] twice in a row: two draws of 32 bytes, the second
    /// compared with the first. Called before the upstream crates draw where a refusal would abort.
    pub(crate) fn host_ready() -> bool {
        let mut probe = [0u8; 32];
        // SAFETY: `probe` is 32 writable bytes.
        unsafe { draw(probe.as_mut_ptr(), probe.len()) && draw(probe.as_mut_ptr(), probe.len()) }
    }

    // getrandom 0.2 (rand 0.8 and the crates on it: spiral-rs's NTT tables).
    fn host(dest: &mut [u8]) -> Result<(), getrandom02::Error> {
        if unsafe { draw(dest.as_mut_ptr(), dest.len()) } {
            Ok(())
        } else {
            Err(std::num::NonZeroU32::new(getrandom02::Error::CUSTOM_START)
                .unwrap()
                .into())
        }
    }
    getrandom02::register_custom_getrandom!(host);

    /// getrandom 0.3 (rand 0.9's `OsRng`: the randomness of each request), chosen by
    /// `--cfg getrandom_backend="custom"`.
    ///
    /// # Safety
    /// `dest` addresses `len` writable bytes (possibly uninitialised).
    #[no_mangle]
    unsafe extern "Rust" fn __getrandom_v03_custom(
        dest: *mut u8,
        len: usize,
    ) -> Result<(), getrandom03::Error> {
        if unsafe { draw(dest, len) } {
            Ok(())
        } else {
            Err(getrandom03::Error::new_custom(0))
        }
    }
}

/// Outside the WebAssembly (the crate's own tests) there is no host to check.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
mod entropy {
    pub(crate) fn host_ready() -> bool {
        true
    }
}

/// A request's state, with the handle of the client that made it.
struct Request {
    client: u32,
    state: RequestState,
}

/// The clients and request states of this instance, by handle. Handles count up from 1 and are never given twice.
struct Handles {
    next: u32,
    clients: BTreeMap<u32, Rc<Client>>,
    requests: BTreeMap<u32, Rc<Request>>,
}

impl Handles {
    const fn new() -> Self {
        Self {
            next: 1,
            clients: BTreeMap::new(),
            requests: BTreeMap::new(),
        }
    }

    /// A new handle. After 2^32 - 1 handles an instance refuses every call that makes one; no test reaches that, as it
    /// would take that many calls.
    fn take(&mut self) -> Result<u32, String> {
        if self.next == 0 {
            return Err("this instance has given out every handle; load a new one".into());
        }
        let handle = self.next;
        self.next = self.next.wrapping_add(1);
        Ok(handle)
    }

    fn client(&self, handle: u32) -> Result<Rc<Client>, String> {
        self.clients
            .get(&handle)
            .cloned()
            .ok_or_else(|| format!("no client {handle}: it was freed, or never made"))
    }

    fn request(&self, handle: u32) -> Result<Rc<Request>, String> {
        self.requests
            .get(&handle)
            .cloned()
            .ok_or_else(|| format!("no request state {handle}: it was freed, or never made"))
    }
}

thread_local! {
    static HANDLES: RefCell<Handles> = const { RefCell::new(Handles::new()) };
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Runs `body` on the handles. The borrow ends before any call that may reach the host.
fn with_handles<T>(body: impl FnOnce(&mut Handles) -> T) -> T {
    HANDLES.with(|handles| body(&mut handles.borrow_mut()))
}

/// The result of an export's body; on failure the message is kept for `error_ptr` / `error_len`.
fn outcome<T>(result: Result<T, String>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(message) => {
            LAST_ERROR.with(|last| *last.borrow_mut() = message);
            None
        }
    }
}

/// Bytes of the module's memory.
fn memory_bytes() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        core::arch::wasm32::memory_size(0) as u64 * 65_536
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        u64::MAX
    }
}

/// Refuses a region that is not inside the module's memory.
fn check_region(at: usize, len: u32, what: &str) -> Result<(), String> {
    if len > 0 && (at == 0 || at as u64 + len as u64 > memory_bytes()) {
        return Err(format!(
            "{what}: {len} bytes at {at} are not inside the module's memory"
        ));
    }
    Ok(())
}

/// The `len` bytes at `ptr`.
///
/// # Safety
/// The bytes, once inside the module's memory, are not written while the slice lives.
unsafe fn input<'a>(ptr: *const u8, len: u32, what: &str) -> Result<&'a [u8], String> {
    check_region(ptr as usize, len, what)?;
    Ok(if len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    })
}

/// The `len` writable bytes at `ptr`.
///
/// # Safety
/// The bytes, once inside the module's memory, are not otherwise read or written while the slice lives.
unsafe fn output<'a>(ptr: *mut u8, len: u32, what: &str) -> Result<&'a mut [u8], String> {
    check_region(ptr as usize, len, what)?;
    Ok(if len == 0 {
        &mut []
    } else {
        unsafe { std::slice::from_raw_parts_mut(ptr, len as usize) }
    })
}

fn layout(len: u32) -> Option<Layout> {
    Layout::from_size_align((len as usize).max(1), 8).ok()
}

/// Reserves `len` bytes (8-byte aligned) and returns their address, or 0 when it cannot. Freed only by `dealloc`.
#[no_mangle]
pub extern "C" fn alloc(len: u32) -> *mut u8 {
    let ptr = layout(len).map_or(std::ptr::null_mut(), |layout| unsafe {
        std::alloc::alloc(layout)
    });
    if ptr.is_null() {
        outcome::<()>(Err(format!("cannot reserve {len} bytes")));
    }
    ptr
}

/// Releases the `len` bytes at `ptr` that `alloc(len)` returned. A 0 address is ignored.
///
/// # Safety
/// `ptr` and `len` come from one `alloc` call, and the bytes are not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: u32) {
    if let (false, Some(reserved)) = (ptr.is_null(), layout(len)) {
        unsafe { std::alloc::dealloc(ptr, reserved) };
    }
}

/// Bytes of one request to a table of `rows` rows; 0 when the profile refuses `rows`.
#[no_mangle]
pub extern "C" fn request_bytes(rows: u32) -> u32 {
    outcome(check_rows(rows as usize).map_err(|e| e.to_string()))
        .map_or(0, |()| profile::request_bytes(rows as usize) as u32)
}

/// Bytes of one answer from a table of `cols` columns; 0 when the profile refuses `cols`.
#[no_mangle]
pub extern "C" fn response_bytes(cols: u32) -> u32 {
    outcome(check_cols(cols as usize).map_err(|e| e.to_string()))
        .map_or(0, |()| profile::response_bytes(cols as usize) as u32)
}

/// Bytes of the published masks of a table of `cols` columns; 0 when the profile refuses `cols`.
#[no_mangle]
pub extern "C" fn masks_bytes(cols: u32) -> u32 {
    outcome(check_cols(cols as usize).map_err(|e| e.to_string()))
        .map_or(0, |()| profile::masks_bytes(cols as usize) as u32)
}

/// Expands the setup of a `rows × cols` table and loads its published masks (`masks_len` bytes at `masks`). Returns
/// the client's handle, or 0.
///
/// # Safety
/// `masks` addresses `masks_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn client_new(rows: u32, cols: u32, masks: *const u8, masks_len: u32) -> u32 {
    let result = (|| -> Result<u32, String> {
        let masks = unsafe { input(masks, masks_len, "the masks")? };
        // Expanding the setup draws inside the upstream crates, where a refused draw aborts: check the host first.
        if !entropy::host_ready() {
            return Err("the host's random source (env.fill_random) wrote nothing, or gave the same bytes twice: \
                        no table was opened"
                .into());
        }
        let client = TableSetup::new(rows as usize, cols as usize)
            .and_then(|setup| Client::new(setup, masks))
            .map_err(|e| e.to_string())?;
        with_handles(|handles| -> Result<u32, String> {
            let handle = handles.take()?;
            handles.clients.insert(handle, Rc::new(client));
            Ok(handle)
        })
    })();
    outcome(result).unwrap_or(0)
}

/// Frees a client and every request state it made. An unknown handle is ignored.
#[no_mangle]
pub extern "C" fn client_free(client: u32) {
    with_handles(|handles| {
        handles.clients.remove(&client);
        handles
            .requests
            .retain(|_, request| request.client != client);
    });
}

/// Makes a request for `row` with fresh randomness and writes its bytes to `out`, which must hold exactly
/// `request_bytes(rows)`. Returns the request state's handle, or 0.
///
/// # Safety
/// `out` addresses `out_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn request_new(client: u32, row: u32, out: *mut u8, out_len: u32) -> u32 {
    let result = (|| -> Result<u32, String> {
        let table = with_handles(|handles| handles.client(client))?;
        let length = table.setup().request_bytes();
        if out_len as usize != length {
            return Err(format!(
                "a request to a table of {} rows is {length} bytes, the buffer is {out_len}",
                table.setup().rows()
            ));
        }
        let out = unsafe { output(out, out_len, "the request's buffer")? };
        let state = table.request(row as usize).map_err(|e| e.to_string())?;
        out.copy_from_slice(state.bytes());
        with_handles(|handles| -> Result<u32, String> {
            let handle = handles.take()?;
            handles
                .requests
                .insert(handle, Rc::new(Request { client, state }));
            Ok(handle)
        })
    })();
    outcome(result).unwrap_or(0)
}

/// Frees a request state. An unknown handle is ignored.
#[no_mangle]
pub extern "C" fn request_free(state: u32) {
    with_handles(|handles| handles.requests.remove(&state));
}

/// Decodes the answer (`answer_len` bytes at `answer`) to the request of `state`, made by `client`, and writes the
/// row's cells to `out` (`2 × cols` bytes, `u16` little-endian). Returns 0, or -1. On 0 the state is freed, so its
/// secret goes as soon as its answer is decoded; after -1 it stays, and `request_free` frees it.
///
/// The checks bind the answer to the table's setup and to this request (its SHA-256), and the state to the masks it was
/// prepared with; nothing authenticates the answer's body or the masks' contents, so a forged body or masks of another
/// table of the same setup decode with 0 to other cells. The cells are unauthenticated until the caller checks them.
///
/// # Safety
/// `answer` addresses `answer_len` readable bytes; `out` addresses `out_len` writable bytes, apart from them.
#[no_mangle]
pub unsafe extern "C" fn decode(
    client: u32,
    state: u32,
    answer: *const u8,
    answer_len: u32,
    out: *mut u8,
    out_len: u32,
) -> i32 {
    let result = (|| -> Result<(), String> {
        let (table, request) = with_handles(|handles| -> Result<_, String> {
            Ok((handles.client(client)?, handles.request(state)?))
        })?;
        if request.client != client {
            return Err(format!(
                "request state {state} was made by client {}, not client {client}",
                request.client
            ));
        }
        let cols = table.setup().cols();
        if out_len as usize != 2 * cols {
            return Err(format!(
                "a row of a table of {cols} columns is {} bytes, the buffer is {out_len}",
                2 * cols
            ));
        }
        let answer = unsafe { input(answer, answer_len, "the answer")? };
        let out = unsafe { output(out, out_len, "the row's buffer")? };
        let cells = table
            .decode(&request.state, answer)
            .map_err(|e| e.to_string())?;
        for (to, cell) in out.chunks_exact_mut(2).zip(cells) {
            to.copy_from_slice(&cell.to_le_bytes());
        }
        // Decoded: the state's work is done. Dropping the last reference erases its secret.
        drop(request);
        with_handles(|handles| handles.requests.remove(&state));
        Ok(())
    })();
    outcome(result).map_or(-1, |()| 0)
}

/// Address of the last failure's message.
#[no_mangle]
pub extern "C" fn error_ptr() -> *const u8 {
    LAST_ERROR.with(|last| last.borrow().as_ptr())
}

/// Length in bytes of the last failure's message.
#[no_mangle]
pub extern "C" fn error_len() -> u32 {
    LAST_ERROR.with(|last| last.borrow().len() as u32)
}
