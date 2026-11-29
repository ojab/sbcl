//! Rust portions of the SBCL C runtime.
//!
//! Everything here is `no_std`: the runtime provides its own threads,
//! signal handling and allocation, and Rust code must not drag in
//! libc initializers or an unwinding runtime.  Exported functions
//! keep the C names and signatures declared by the corresponding
//! headers in src/runtime/, so C call sites are unchanged.
//! Each ported C file gets one module named after it.

#![no_std]

// The vendored libc crate is a dependency from this commit on; nothing
// uses it until the first port that calls into libc, so name it here to
// keep cargo from reporting an unused dependency.
use libc as _;

/// Constants and feature flags extracted from genesis/sbcl.h by
/// build.rs.
mod genesis {
    #![allow(dead_code)] // not every module needs every constant
    include!(concat!(env!("OUT_DIR"), "/genesis.rs"));
}

mod hopscotch;
mod hopscotch_objhash;
mod math;
mod murmur_hash;
mod support;

// Available to #[cfg(test)] code only (the test harness links std
// anyway); the shipped library remains no_std.
#[cfg(test)]
extern crate std;

// The test harness links std, which provides its own panic handler.
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe extern "C" {
        fn abort() -> !;
    }
    // SAFETY: abort() is provided by libc, which the runtime links
    // against; it never returns.  (Calling an extern function is one
    // of the few things that inherently require unsafe here; the
    // other is dereferencing C-provided pointers at the FFI entry
    // points.)
    // SAFETY: abort has no preconditions.
    unsafe { abort() }
}

// With panic=abort nothing ever unwinds, but precompiled core
// objects reference this symbol via a weak DW.ref entry, which the
// C toolchain's linker insists on resolving.  It is never called.
#[cfg(not(test))]
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() {}

