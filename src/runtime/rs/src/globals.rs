//! Port of globals.c: variables everybody looks at.
//!
//! These are the runtime's cross-module variables - the space boundaries
//! and free pointers, the live-thread list, the package vector - plus the
//! one function that initializes the few that have to start out zeroed.
//! C still reads and writes every one of them by name, so each keeps its
//! C name and its exact C type; a mismatch would be silent corruption
//! rather than a compile error.
//!
//! sb_current_thread() is the one thing that stays in C: it is
//! get_sb_vm_thread(), a compiler-specific TLS read (see os-common.c).
//!
//! Only the threaded variant is ported: without threads, globals.c also
//! defines foreign_function_call_active and two current_*_stack_pointer
//! variables, and globals_init has to set them up differently.  That build
//! keeps the C file (see RUST_PORTED_SRC).

#![cfg(lisp_feature_sb_thread)]

use core::ffi::c_void;

use crate::support::{Lispobj, N_WORD_BYTES};

/// bytes_per_tls_symbol: one word per symbol, or two with indirect TLS
/// loads (x86-64), where a symbol's value cell is addressed through the
/// thread's TLS block.
#[cfg(lisp_feature_tls_load_indirect)]
pub(crate) const BYTES_PER_TLS_SYMBOL: i32 = (N_WORD_BYTES * 2) as i32;
#[cfg(not(lisp_feature_tls_load_indirect))]
pub(crate) const BYTES_PER_TLS_SYMBOL: i32 = N_WORD_BYTES as i32;

// The space boundaries and free pointers are filled in by validate() and
// coreparse(), so they all start null.
#[unsafe(no_mangle)]
pub static mut read_only_space_free_pointer: *mut Lispobj = core::ptr::null_mut();
#[unsafe(no_mangle)]
pub static mut static_space_free_pointer: *mut Lispobj = core::ptr::null_mut();
#[unsafe(no_mangle)]
pub static mut static_space_trailer_start: *mut Lispobj = core::ptr::null_mut();

#[cfg(lisp_feature_darwin_jit)]
#[unsafe(no_mangle)]
pub static mut static_code_space_free_pointer: *mut Lispobj = core::ptr::null_mut();

/// The start of the linkage space, which on x86-64 and with immobile space
/// is a tagged address rather than a plain one.
#[cfg(any(lisp_feature_x86_64, lisp_feature_immobile_space))]
#[unsafe(no_mangle)]
pub static mut ALIEN_LINKAGE_SPACE_START: Lispobj = 0;

#[cfg(lisp_feature_immobile_space)]
#[unsafe(no_mangle)]
pub static mut fixedobj_free_pointer: *mut Lispobj = core::ptr::null_mut();

#[unsafe(no_mangle)]
pub static mut undefined_alien_address: *mut c_void = core::ptr::null_mut();
#[unsafe(no_mangle)]
pub static mut anon_dynamic_space_start: *mut c_void = core::ptr::null_mut();

/// The end of the immobile text mapped from disk, equivalently where the
/// code allocator hands out new objects.  Meaningful only with immobile
/// space.
#[unsafe(no_mangle)]
pub static mut tlsf_mem_start: *mut Lispobj = core::ptr::null_mut();

/// The Lisp value of `*id->package*`: a simple-vector of packages, indexed
/// by package id.
#[unsafe(no_mangle)]
pub static mut lisp_package_vector: Lispobj = 0;

/// A tagged pointer to a `struct arena` (a Lisp defstruct); the chain ends
/// with NIL.
#[unsafe(no_mangle)]
pub static mut arena_chain: Lispobj = 0;

#[unsafe(no_mangle)]
pub static mut permgen_bounds: [usize; 2] = [0; 2];
#[unsafe(no_mangle)]
pub static mut permgen_space_free_pointer: *mut Lispobj = core::ptr::null_mut();

#[cfg(lisp_feature_cheneygc)]
#[unsafe(no_mangle)]
pub static mut DYNAMIC_0_SPACE_START: usize = 0;
#[cfg(lisp_feature_cheneygc)]
#[unsafe(no_mangle)]
pub static mut DYNAMIC_1_SPACE_START: usize = 0;
#[cfg(not(lisp_feature_cheneygc))]
#[unsafe(no_mangle)]
pub static mut DYNAMIC_SPACE_START: usize = 0;

#[unsafe(no_mangle)]
pub static mut READ_ONLY_SPACE_START: usize = 0;
#[unsafe(no_mangle)]
pub static mut READ_ONLY_SPACE_END: usize = 0;

/// With relocatable static space the start is chosen at load time; without
/// it, genesis has fixed the address and the symbol does not exist.
#[cfg(lisp_feature_relocatable_static_space)]
#[unsafe(no_mangle)]
pub static mut STATIC_SPACE_START: usize = 0;

#[unsafe(no_mangle)]
pub static mut asm_routines_start: usize = 0;
#[unsafe(no_mangle)]
pub static mut asm_routines_end: usize = 0;

#[unsafe(no_mangle)]
pub static mut FIXEDOBJ_SPACE_START: usize = 0;
#[unsafe(no_mangle)]
pub static mut TEXT_SPACE_START: usize = 0;
#[unsafe(no_mangle)]
pub static mut text_space_highwatermark: *mut Lispobj = core::ptr::null_mut();

/// Without immobile space the text space size is only known once the core
/// has been read; with it, immobile-space.c initializes it from genesis.
#[cfg(not(lisp_feature_immobile_space))]
#[unsafe(no_mangle)]
pub static mut text_space_size: u32 = 0;

/// This thread, for the pthreads TLS lookup.  With compiler TLS the C code
/// declares `__thread struct thread *current_thread` instead, which Rust
/// cannot define on stable, so that one definition stays in globals.c; on
/// Windows the runtime uses a different slot.
#[cfg(all(not(lisp_feature_win32), not(lisp_feature_gcc_tls)))]
#[unsafe(no_mangle)]
pub static mut current_thread: libc::pthread_key_t = 0;

#[unsafe(no_mangle)]
pub static mut all_threads: *mut c_void = core::ptr::null_mut();

/// The size of a thread's TLS area, in bytes; the same for every thread.
#[unsafe(no_mangle)]
pub static mut dynamic_values_bytes: i32 = 4096 * BYTES_PER_TLS_SYMBOL;

/// The control frame pointer of the current thread, on the architectures
/// that keep one.
#[cfg(any(lisp_feature_x86, lisp_feature_x86_64))]
#[unsafe(no_mangle)]
pub static mut current_control_frame_pointer: *mut Lispobj = core::ptr::null_mut();

/// globals_init(): the few variables that are not set up by validate() or
/// coreparse(), and so have to be cleared here.
#[unsafe(no_mangle)]
pub extern "C" fn globals_init() {
    // SAFETY: called once from initialize_lisp, before any thread other
    // than the initial one exists.
    unsafe {
        // On the x86oids the runtime always considers itself to be in Lisp
        // code (see the comment in interrupt.c's
        // fake_foreign_function_call), so the frame pointer starts null.
        #[cfg(any(lisp_feature_x86, lisp_feature_x86_64))]
        {
            current_control_frame_pointer = core::ptr::null_mut();
        }
    }
}

// The remaining gc-common globals.  C code still reads and writes these by
// name; the weak-object table is zero-initialized and later passed to
// hopscotch_create by gc_common_init.
#[unsafe(no_mangle)]
pub static mut dynamic_space_size: usize =
    crate::genesis::DEFAULT_DYNAMIC_SPACE_SIZE as usize;
#[unsafe(no_mangle)]
pub static mut gc_copied_nwords: usize = 0;
#[unsafe(no_mangle)]
pub static mut gc_in_situ_live_nwords: usize = 0;
#[unsafe(no_mangle)]
pub static mut sb_sprof_enabled: core::ffi::c_int = 0;
#[unsafe(no_mangle)]
pub static mut bytes_consed_between_gcs: usize = 12 * 1024 * 1024;
#[unsafe(no_mangle)]
pub static mut weak_pointer_chain: *mut core::ffi::c_void =
    core::ptr::without_provenance_mut(1);
#[unsafe(no_mangle)]
pub static mut weak_vectors: *mut core::ffi::c_void = core::ptr::null_mut();
#[unsafe(no_mangle)]
pub static mut weak_hash_tables: *mut core::ffi::c_void = core::ptr::null_mut();
#[unsafe(no_mangle)]
pub static mut weak_objects: core::mem::MaybeUninit<crate::hopscotch::HopscotchTable> =
    core::mem::MaybeUninit::uninit();
#[unsafe(no_mangle)]
pub static mut n_unboxed_instances: core::ffi::c_int = 0;

#[unsafe(no_mangle)]
pub static mut verify_gens: u8 = (crate::genesis::HIGHEST_NORMAL_GENERATION + 2) as u8;
#[unsafe(no_mangle)]
pub static mut pre_verify_gen_0: core::ffi::c_int = 0;
#[unsafe(no_mangle)]
pub static mut hexdump_enabled: core::ffi::c_int = 0;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tls_area_holds_a_page_of_symbols() {
        // 4096 slots, each one or two words.  (Read once: these are the
        // runtime's own variables, which C may write at any time in a real
        // image.)
        // SAFETY: a plain global, read here outside any runtime.
        let bytes = unsafe { dynamic_values_bytes };
        assert_eq!(bytes, 4096 * BYTES_PER_TLS_SYMBOL);
        assert!(bytes > 0);
    }
}
