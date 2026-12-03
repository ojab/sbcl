//! Rust portions of the SBCL C runtime.
//!
//! Everything here is `no_std`: the runtime provides its own threads,
//! signal handling and allocation, and Rust code must not drag in
//! libc initializers or an unwinding runtime.  Exported functions
//! keep the C names and signatures declared by the corresponding
//! headers in src/runtime/, so C call sites are unchanged.
//! Each ported C file gets one module named after it.

#![no_std]
// The ldb build has no startup driver: initialize_lisp and the constants it
// uses are compiled out, which leaves those items unreferenced.  Allowing
// dead code there is cheaper to read than a cfg on each one.
#![cfg_attr(feature = "ldb", allow(dead_code))]

/// Constants and feature flags extracted from genesis/sbcl.h by
/// build.rs.
mod genesis {
    #![allow(dead_code)] // not every module needs every constant
    #![allow(non_upper_case_globals)] // genesis names some flags like Lisp
    include!(concat!(env!("OUT_DIR"), "/genesis.rs"));
}

/// Struct offsets and sizes emitted by rs-offsets.c (via build.rs).
mod offsets {
    #![allow(dead_code)] // not every module needs every offset
    include!(concat!(env!("OUT_DIR"), "/offsets.rs"));
}

// breakpoint.c is ported for the configuration whose find_code looks the pc
// up in the code table, and which keeps multiple values off the thread:
// reg_LRA architectures, win32, builds without the linkage space and the
// tls-based-mv-return builds keep the C file.
#[cfg(all(
    lisp_feature_x86_64,
    lisp_feature_linkage_space,
    not(lisp_feature_win32),
    not(lisp_feature_tls_based_mv_return)
))]
mod breakpoint;
// backtrace.c's x86-64 frame-pointer walk; the other architectures' frame
// layouts and the libunwind/backtrace-on-signal builds keep the C file.
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    not(lisp_feature_backtrace_on_signal),
    not(lisp_feature_libunwind)
))]
mod backtrace;
// dynbind.c's threaded variant; the single-threaded one stays in C.
#[cfg(lisp_feature_sb_thread)]
mod coalesce;
mod dynbind;
mod elfcore;
// funcall.c's non-threaded, non-x86-64 variant (its callback trampoline
// needs the static symbol linkage machinery) stays in C.
mod crash_dump;
#[cfg(any(lisp_feature_sb_thread, lisp_feature_x86_64))]
mod funcall;
mod hopscotch;
mod hopscotch_objhash;
#[cfg(feature = "ldb")]
mod ldb;
mod math;
mod monitor;
mod murmur_hash;
mod support;
// os-common.c's portable half; the rest (semaphores, dlopen, core
// mapping, guard pages, the ELF core writer) stays in C, and so does the
// Windows variant of what is here.
#[cfg(not(lisp_feature_win32))]
mod os_common;
// largefile.c's wrappers forward to the C library on a 64-bit target; the
// 32-bit build, whose off_t needs the lseek64 family, keeps the C file.
#[cfg(all(lisp_feature_largefile, target_pointer_width = "64"))]
mod largefile;
// The Linux OS layer is ported for x86-64: the other architectures find a
// fault address with a function rather than siginfo's field, and keep the C
// file.
#[cfg(all(lisp_feature_linux, lisp_feature_x86_64))]
mod linux_os;
// linux-mman.c needs the mmap system call, which is what the use-sys-mmap
// feature selects; a linux build without it keeps the C file.
#[cfg(all(lisp_feature_linux, lisp_feature_use_sys_mmap))]
mod linux_mman;
mod parse;
// print.c's non-recursive half: dyndebug_init, the string and classoid
// name accessors, and the printer's bookkeeping.  print_obj and the
// per-widetag printers stay in C.
mod print;
mod regnames;
// coreparse.c's gencgc/ELF build; the other platforms keep the C file.
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_immobile_space
))]
mod coreparse;
// thread.c's Linux x86-64 signal-driven build; the safepoint build keeps the
// C file, and the ldb crate supplies the stubs ldb needs.
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_immobile_space,
    lisp_feature_sb_thread,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_ultrafutex),
    not(lisp_feature_os_thread_stack),
    not(lisp_feature_nonstop_foreign_call),
    not(feature = "ldb")
))]
mod thread;
// save.c's gencgc build; a cheneygc build and win32 keep the C file.
#[cfg(all(lisp_feature_generational, not(lisp_feature_win32)))]
mod save;
// stop-the-world.c's GCSIGNAL build; the safepoint build stops the world in
// safepoint.c, and the ldb build has no world to stop and stubs it.
#[cfg(all(
    lisp_feature_sb_thread,
    not(lisp_feature_sb_safepoint),
    not(feature = "ldb")
))]
mod stop_the_world;
// globals.c's non-threaded variant stays in C.
#[cfg(lisp_feature_sb_thread)]
mod globals;
// runtime.c's option parsing: the win32 variant calls CommandLineToArgvW,
// so it stays in C.
#[cfg(not(lisp_feature_win32))]
mod runtime;
// main.c's normal entry point; the standalone ldb and C-only builds keep
// their own main.
#[cfg(all(not(feature = "ldb"), not(test)))]
mod main_entry;
// run-program.c is unix-only (win32 has its own spawn in C).
#[cfg(not(lisp_feature_win32))]
mod run_program;
mod sc_offset;
mod search;
// sprof.c's x86-64 gencgc build: the signal handler's sample store and the
// allocation profiler's frame walk.  Other platforms keep the C file.
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational
))]
mod sprof;
// alloc.c's threaded x86-64 gencgc build with system TLABs and the
// relocatable static space.  The other configurations keep the C file.
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational,
    lisp_feature_linkage_space,
    lisp_feature_immobile_space,
    lisp_feature_relocatable_static_space,
    lisp_feature_system_tlabs,
    lisp_feature_c_stack_is_control_stack,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_nonstop_foreign_call)
))]
mod alloc;
// arena.c's Linux x86-64 GENCGC build with the tiny futex lock; other
// configurations and mark-region keep the C file.
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational,
    lisp_feature_immobile_space,
    lisp_feature_sb_futex,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_mark_region_gc)
))]
mod arena;
#[cfg(all(lisp_feature_linux, lisp_feature_x86_64, lisp_feature_sb_thread,
    lisp_feature_generational, lisp_feature_immobile_space,
    lisp_feature_relocatable_static_space, not(lisp_feature_sb_safepoint),
    not(lisp_feature_mark_region_gc)))]
mod immobile_space;
// The first gc-common.c group: permgen remset and linkage-cell sweeping.
// The rest of the file is in gc-common-remainder.c until ported.
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational,
    lisp_feature_immobile_space,
    lisp_feature_relocatable_static_space,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_mark_region_gc)
))]
mod gc_common;
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational,
    lisp_feature_immobile_space,
    lisp_feature_relocatable_static_space,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_mark_region_gc)
))]
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational,
    lisp_feature_immobile_space,
    lisp_feature_relocatable_static_space,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_mark_region_gc)
))]
mod gencgc;
mod fullcgc;
// traceroot.c's Linux x86-64 GENCGC build with the C stack as the control
// stack; other configurations keep the C file.
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational,
    lisp_feature_immobile_space,
    lisp_feature_soft_card_marks,
    lisp_feature_c_stack_is_control_stack,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_mark_region_gc)
))]
mod traceroot;
// x86-64-arch.c's Linux x86-64 build with linkage/immobile space, soft card
// marks, futexes and INT3 breakpoints.  Other configurations keep the C file.
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational,
    lisp_feature_immobile_space,
    lisp_feature_relocatable_static_space,
    lisp_feature_c_stack_is_control_stack,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_mark_region_gc)
))]
mod interrupt;
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_linkage_space,
    lisp_feature_immobile_space,
    lisp_feature_soft_card_marks,
    lisp_feature_sb_futex,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_ud2_breakpoints),
    not(lisp_feature_int4_breakpoints)
))]
mod x86_64_arch;
#[cfg(not(lisp_feature_darwin_jit))]
mod stringspace;
mod var_io;
mod vars;
// var-io.c's ZSTD half; only compiled with sb-core-compression.
#[cfg(lisp_feature_sb_core_compression)]
mod var_io_compress;
// wrap.c's unix half; the win32 half stays in C.
#[cfg(not(lisp_feature_win32))]
mod wrap;
#[cfg(all(lisp_feature_linux, lisp_feature_x86_64))]
mod x86_64_linux_os;
// time.c's win32 variant is not ported; see GNUmakefile, which keys
// the C_SRC filtering off the same feature.
#[cfg(not(lisp_feature_win32))]
mod time;

// Available to #[cfg(test)] code only (the test harness links std
// anyway); the shipped library remains no_std.
#[cfg(test)]
extern crate std;

// The test harness links std, which provides its own panic handler.
#[cfg(not(test))]
struct PanicMessage {
    bytes: [u8; 512],
    len: usize,
}

#[cfg(not(test))]
impl core::fmt::Write for PanicMessage {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.bytes.len() - self.len);
        self.bytes[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    use core::fmt::Write;

    let mut message = PanicMessage {
        bytes: [0; 512],
        len: 0,
    };
    let _ = writeln!(message, "{}", info.message());
    unsafe extern "C" {
        fn abort() -> !;
    }
    // SAFETY: the message buffer is local and valid for LEN bytes; fd 2 is
    // stderr, which the runtime may have, and write never retains the
    // pointer.
    unsafe {
        libc::write(2, message.bytes.as_ptr().cast(), message.len);
        abort()
    }
}

// With panic=abort nothing ever unwinds, but precompiled core
// objects reference this symbol via a weak DW.ref entry, which the
// C toolchain's linker insists on resolving.  It is never called.
#[cfg(not(test))]
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() {}
