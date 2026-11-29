//! Helpers shared by the ported modules.
//!
//! These exist because the same few C idioms recur in every ported
//! file: asserting with `lose()`, plus the word size and the allocator
//! symbols the unit tests stub out.

#![allow(dead_code)] // not every module uses every helper

pub const N_WORD_BYTES: usize = core::mem::size_of::<usize>();
/// log2(N_WORD_BYTES): shift amount for word-indexed access.
pub const WORD_SHIFT: u32 = N_WORD_BYTES.trailing_zeros();

/// Abort the runtime with a NUL-terminated message, the way the C code
/// calls lose().  Never returns.
///
/// In test builds this is a panic instead, since there is no C runtime
/// to link against.
pub fn lose(msg: &'static [u8]) -> ! {
    // SAFETY: the message is NUL-terminated by construction (callers
    // pass either a literal with a trailing \0 or a constant that
    // ends in one).
    #[cfg(not(test))]
    // SAFETY: per the enclosing function's contract.
    unsafe {
        unsafe extern "C" {
            fn lose(fmt: *const core::ffi::c_char, ...) -> !;
        }
        lose(msg.as_ptr() as *const core::ffi::c_char)
    }
    #[cfg(test)]
    {
        panic!("{}", core::str::from_utf8(msg).unwrap_or("lose"));
    }
}

/// The C code's gc_assert, without the COMPILING_TESTS distinction.
#[track_caller]
pub fn gc_assert(cond: bool, msg: &'static [u8]) {
    if !cond {
        lose(msg)
    }
}


/// Stand-ins for the C runtime symbols, so that `cargo test` can link
/// the modules standalone.  Only the symbols actually referenced by
/// the unit tests are provided.
#[cfg(test)]
pub mod test_stubs {
    /// A bump allocator out of a static arena.  The table allocator
    /// keeps freed blocks around to hand them out again, so a real
    /// allocator would look like a leak (and Miri reports leaks);
    /// carving blocks out of a static array avoids that entirely.
    #[repr(align(4096))]
    struct Pool([u8; 8 << 20]);

    static mut POOL: Pool = Pool([0; 8 << 20]);
    /// Start clear of the 4KB boundary so the size header the
    /// allocator writes just before a block has room.
    static mut NEXT: usize = 4096;

    #[unsafe(no_mangle)]
    pub extern "C" fn os_allocate(len: usize) -> *mut u8 {
        let page = 4096;
        let rounded = (len + page - 1) & !(page - 1);
        // SAFETY: the pool is only used by the hopscotch unit test,
        // which runs single-threaded within its test function.
        unsafe {
            let base = core::ptr::addr_of_mut!(POOL.0) as *mut u8;
            assert!(NEXT + rounded <= 8 << 20, "test pool exhausted");
            let block = base.add(NEXT);
            NEXT += rounded;
            block
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn os_deallocate(_addr: *mut u8, _len: usize) {
        // No-op by design: the allocator caches freed blocks.
    }

    #[unsafe(no_mangle)]
    pub static os_reported_page_size: i32 = 4096;

    // The C objhash hooks, replaced by Rust only in a later commit.
    #[unsafe(no_mangle)]
    pub extern "C" fn vector_eql(_a: usize, _b: usize) -> i32 {
        0
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn sxhash_simple_string_key(_key: usize) -> u32 {
        0
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn vector_sxhash(_arg: usize) -> u32 {
        0
    }
}
