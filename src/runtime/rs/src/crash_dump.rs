//! crash-dump.h: the header a crash dump starts with, as the loader in ldb.rs
//! reads it.
//!
//! The writer is still C - monitor.c has it, and the C loader uses it - so
//! these are a second statement of the same layout.  The size the C compiler
//! reports is what keeps them honest: rs-offsets.c emits it and the assertions
//! at the bottom of this file check it, so a field added to the header breaks
//! the build here rather than producing a dump that loads but is wrong.

use core::ffi::{c_char, c_void};

use crate::offsets::{SIZEOF_CRASH_PREAMBLE, SIZEOF_CRASH_THREAD_PREAMBLE};
use crate::support::Lispobj;

/// One space's start and length, and the dynspace's page counts: what the
/// loader needs to map them back where the writer found them.
#[repr(C)]
#[derive(Debug)]
pub struct CrashPreamble {
    pub signature: usize,
    pub linkage_start: usize,
    pub linkage_nbytes: usize,
    pub static_start: usize,
    pub static_nbytes: usize,
    pub static_freeptr: usize,
    pub readonly_start: usize,
    pub readonly_nbytes: usize,
    pub permgen_start: usize,
    pub permgen_nbytes: usize,
    pub dynspace_start: usize,
    pub dynspace_npages_total: i64,
    pub dynspace_npages_used: i64,
    pub card_size: i32,
    pub card_table_nbits: i32,
    pub fixedobj_start: usize,
    pub fixedobj_size: usize,
    pub fixedobj_free_pointer: usize,
    pub text_start: usize,
    pub text_size: usize,
    pub tlsf_mem_start: *mut Lispobj,
    pub text_space_highwatermark: *mut Lispobj,
    pub sentinel_block: [Lispobj; 3],
    pub tlsf_control_address: *mut c_void,
    pub nthreads: i32,
    pub tls_size: i32,
    pub lisp_package_vector: Lispobj,
    pub sizeof_context: i32,
    pub tlsf_control_size: i32,
    pub sprof_enabled: c_char,
    pub pin_dynspace_code: c_char,
}

/// Where one thread's context and stacks are in the file, and how long they
/// are.  `has_context` is 0 or 1.
#[repr(C)]
#[derive(Debug)]
pub struct CrashThreadPreamble {
    pub address: usize,
    pub has_context: usize,
    pub control_stack_nbytes: usize,
    pub binding_stack_nbytes: usize,
}

unsafe extern "C" {
    /// crash-dump.h: the marker that says the file and this loader agree.
    #[link_name = "CRASH_PREAMBLE_SIGNATURE"]
    pub static CRASH_PREAMBLE_SIGNATURE: usize;
}

// The layouts have to be the C compiler's, or a field would be read from the
// wrong place in the file.
const _: () = assert!(
    core::mem::size_of::<CrashPreamble>() == SIZEOF_CRASH_PREAMBLE,
    "CrashPreamble does not match struct crash_preamble"
);
const _: () = assert!(
    core::mem::size_of::<CrashThreadPreamble>() == SIZEOF_CRASH_THREAD_PREAMBLE,
    "CrashThreadPreamble does not match struct crash_thread_preamble"
);
