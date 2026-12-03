//! main.c: the process entry point.
//!
//! SBCL's main hands control to initialize_lisp and considers a return an
//! error.  The C source stays in the tree for C-only builds; this module is
//! linked when the Rust runtime supplies the entry point.
//!
//! TRACE_MMAP_SYSCALLS is a local debugging CFLAGS switch, not a build
//! feature, so the Rust entry point carries only the normal startup path.

use core::ffi::{c_char, c_int};

use crate::support::lose;

/// `main`.
///
/// # Safety
///
/// Called once by the C library with the process arguments; the start-up
/// driver consumes them before returning.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn main(
    argc: c_int,
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
) -> c_int {
    // SAFETY: main is called exactly once with the process argument vectors.
    unsafe { crate::runtime::initialize_lisp(argc, argv, envp) };
    lose(b"unexpected return from initial thread in main()\0")
}
