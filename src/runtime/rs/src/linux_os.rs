//! linux-os.c: the Linux system interface - futexes, the personality
//! dance, and the memory-fault handler.
//!
//! The x86-64 build only: arch_get_bad_addr is a macro over siginfo on
//! Intel, while the other architectures call a function to find the fault
//! address, and they keep the C file.

#![cfg(all(lisp_feature_linux, lisp_feature_x86_64))]

use core::ffi::{c_char, c_int, c_long, c_ulong, c_void};
use core::ptr::null_mut;

use crate::genesis::{LOWTAG_MASK, OTHER_POINTER_LOWTAG, SIMPLE_BASE_STRING_WIDETAG};
use crate::offsets::{INSTALL_SIG_MEMORY_FAULT_HANDLER, OFFSET_SIGINFO__SI_ADDR};
use crate::support::{Lispobj, errno, native_pointer, widetag_of};

unsafe extern "C" {
    fn allocate_hardwired_spaces(soft: bool) -> bool;
    fn lisp_memory_fault_error(context: *mut c_void, addr: *mut c_void);
    fn gencgc_handle_wp_violation(context: *mut c_void, addr: *mut c_void) -> c_int;
    fn handle_tls_deref_trap(context: *mut c_void, addr: *mut c_void) -> c_int;
    fn diagnose_arena_fault(context: *mut c_void, addr: *mut c_char) -> c_int;
    fn handle_guard_page_triggered(context: *mut c_void, addr: *mut c_void) -> bool;
    fn ll_install_handler(
        signal: c_int,
        handler: Option<unsafe extern "C" fn(c_int, *mut c_void, *mut c_void)>,
    );
    fn execv(path: *const c_char, argv: *const *const c_char) -> c_int;
    static mut environ: *mut *mut c_char;
}

/// The futex operations, from the kernel's linux/futex.h; that header is not
/// installed in userspace, which is the C's excuse for not grovelling them.
const FUTEX_WAIT: c_int = 0;
const FUTEX_WAKE: c_int = 1;
const FUTEX_WAIT_PRIVATE: c_int = FUTEX_WAIT + 128;
const FUTEX_WAKE_PRIVATE: c_int = FUTEX_WAKE + 128;

/// ADDR_NO_RANDOMIZE, from <sys/personality.h>.
const ADDR_NO_RANDOMIZE: c_int = 0x0040000;
/// The query the personality call answers with the current persona.
const PERSONALITY_QUERY: c_ulong = 0xffff_ffff;

/// Not static so that Lisp may query it.
#[unsafe(no_mangle)]
pub static mut futex_private_supported_p: bool = false;

/// `sb_GetTID`: gettid(2), which glibc only grew in 2.30.
#[allow(non_snake_case)]
#[unsafe(no_mangle)]
pub extern "C" fn sb_GetTID() -> c_int {
    // SAFETY: gettid takes no arguments.
    unsafe { libc::syscall(libc::SYS_gettid) as c_int }
}

/// `sys_futex`: the futex system call.
///
/// # Safety
///
/// FUTEX must point at the word the operation is about.
unsafe fn sys_futex(
    futex: *mut c_int,
    op: c_int,
    val: c_int,
    rel: *mut libc::timespec,
) -> c_int {
    // SAFETY: per the contract.
    unsafe { libc::syscall(libc::SYS_futex, futex, op, val, rel) as c_int }
}

fn futex_wait_op() -> c_int {
    // SAFETY: a plain read of a bool that only futex_init writes.
    if unsafe { futex_private_supported_p } {
        FUTEX_WAIT_PRIVATE
    } else {
        FUTEX_WAIT
    }
}

fn futex_wake_op() -> c_int {
    // SAFETY: as for futex_wait_op.
    if unsafe { futex_private_supported_p } {
        FUTEX_WAKE_PRIVATE
    } else {
        FUTEX_WAKE
    }
}

/// `futex_init`: note whether private futexes work, dying if the kernel has
/// no futex support at all.
///
/// # Safety
///
/// Runs once, before any thread uses a futex.
unsafe fn futex_init() {
    // SAFETY: the address of a local is a valid futex word.
    unsafe {
        let mut x: c_int = 0;
        sys_futex(&mut x, FUTEX_WAIT, 1, null_mut());
        if errno() == libc::ENOSYS {
            crate::support::lose(
                b"This version of SBCL is compiled with threading support, but your kernel\n\
                  is too old to support this. Please use a more recent kernel or\n\
                  a version of SBCL without threading support.\0",
            );
        }
        sys_futex(&mut x, FUTEX_WAIT_PRIVATE, 1, null_mut());
        futex_private_supported_p = errno() == libc::EWOULDBLOCK;
    }
}

/// `futex_name`: the Lisp name of the object whose lock word this is, for a
/// debugger to look at.
///
/// # Safety
///
/// LOCK_WORD must point at a lock word, or at least at readable memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn futex_name(lock_word: *mut c_int) -> *mut c_char {
    debug_assert!(!lock_word.is_null(), "lock_word must be non-null");
    // SAFETY: per the contract; the word after the lock word may name it.
    unsafe {
        let name = *((lock_word as *const Lispobj).add(1));
        if name & LOWTAG_MASK as Lispobj == OTHER_POINTER_LOWTAG as Lispobj
            && widetag_of(native_pointer(name)) == SIMPLE_BASE_STRING_WIDETAG
        {
            native_pointer(name).add(crate::offsets::OFFSET_VECTOR__DATA) as *mut c_char
        } else {
            null_mut()
        }
    }
}

/// `futex_wait`: wait for the lock word to change, or time out.
///
/// # Safety
///
/// LOCK_WORD must point at a lock word.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn futex_wait(
    lock_word: *mut c_int,
    oldval: c_int,
    sec: c_long,
    usec: c_ulong,
) -> c_int {
    debug_assert!(!lock_word.is_null(), "lock_word must be non-null");
    // SAFETY: per the contract.
    let t = unsafe {
        if sec < 0 {
            sys_futex(lock_word, futex_wait_op(), oldval, null_mut())
        } else {
            let mut timeout = libc::timespec {
                tv_sec: sec as libc::time_t,
                tv_nsec: usec as libc::c_long * 1000,
            };
            sys_futex(lock_word, futex_wait_op(), oldval, &mut timeout)
        }
    };
    if t == 0 {
        0
    } else if errno() == libc::ETIMEDOUT {
        1
    } else if errno() == libc::EINTR {
        2
    } else {
        // EWOULDBLOCK and others: the lock has to be checked.
        -1
    }
}

/// `futex_wake`.
///
/// # Safety
///
/// LOCK_WORD must point at a lock word.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn futex_wake(lock_word: *mut c_int, n: c_int) -> c_int {
    debug_assert!(!lock_word.is_null(), "lock_word must be non-null");
    // SAFETY: per the contract.
    unsafe { sys_futex(lock_word, futex_wake_op(), n, null_mut()) }
}

/// `os_init`.
#[unsafe(no_mangle)]
pub extern "C" fn os_init() {
    // SAFETY: once, before the runtime starts using futexes.
    unsafe { futex_init() }
}

/// `os_preinit`: try to get the spaces at their hardwired addresses, and if
/// that fails because of address space randomization, disable it and
/// re-execute.  Returns 1 if the hardwired spaces were allocated.
///
/// # Safety
///
/// The process's entry path, called once before anything else.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_preinit(
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
) -> c_int {
    // SAFETY: per the contract; the environment calls are the C library's.
    unsafe {
        if !libc::getenv(c"SBCL_IS_RESTARTING".as_ptr()).is_null() {
            // We restarted due to previously enabled ASLR; reenable it for
            // fork()ed children.
            let pers = libc::personality(PERSONALITY_QUERY);
            libc::personality((pers & !ADDR_NO_RANDOMIZE) as c_ulong);
            libc::unsetenv(c"SBCL_IS_RESTARTING".as_ptr());
            return 0;
        }

        // If the hardwired spaces can be had, there is no need for the
        // re-exec trick, since dynamic space is relocatable.
        if allocate_hardwired_spaces(false) {
            return 1;
        }

        // Disable memory randomization by setting a personality flag and
        // re-executing: the memory maps that can conflict with the spaces
        // have already been made.
        let pers = libc::personality(PERSONALITY_QUERY);
        if pers & ADDR_NO_RANDOMIZE == 0 {
            let retval = libc::personality((pers | ADDR_NO_RANDOMIZE) as c_ulong);
            // Some kernels claim success without changing the persona;
            // querying it avoids an infinite re-exec loop.
            let newpers = libc::personality(PERSONALITY_QUERY);
            if libc::getenv(c"SBCL_IS_RESTARTING".as_ptr()).is_null()
                && retval != -1
                && newpers != pers
            {
                // Use /proc/self/exe rather than reconstructing the path
                // from PATH and argv[0], and follow the symlink so top(1)
                // does not show the process as "exe".
                let mut runtime = [0 as c_char; libc::PATH_MAX as usize + 1];
                let i = libc::readlink(
                    c"/proc/self/exe".as_ptr(),
                    runtime.as_mut_ptr(),
                    libc::PATH_MAX as usize,
                );
                if i != -1 {
                    environ = envp;
                    libc::setenv(c"SBCL_IS_RESTARTING".as_ptr(), c"T".as_ptr(), 1);
                    runtime[i as usize] = 0;
                    execv(runtime.as_ptr(), argv as *const *const c_char);
                }
            }
        }
        0
    }
}

/// `arch_get_bad_addr`, which on x86 is the fault address the kernel put in
/// the siginfo.
///
/// # Safety
///
/// INFO must be the siginfo a signal handler was given.
unsafe fn arch_get_bad_addr(
    _signal: c_int,
    info: *mut c_void,
    _context: *mut c_void,
) -> *mut c_void {
    debug_assert!(!info.is_null(), "info must be non-null");
    // SAFETY: per the contract; the offset is offsetof(siginfo_t, si_addr).
    unsafe {
        ((info as *const u8).add(OFFSET_SIGINFO__SI_ADDR) as *const *mut c_void).read_unaligned()
    }
}

/// `fallback_sigsegv_handler`: report the fault, in Lisp.
///
/// # Safety
///
/// A signal handler's arguments.
unsafe extern "C" fn fallback_sigsegv_handler(
    signal: c_int,
    info: *mut c_void,
    context: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        lisp_memory_fault_error(context, arch_get_bad_addr(signal, info, context));
    }
}

/// Settable by the user, as in the C.
#[unsafe(no_mangle)]
pub static mut sbcl_fallback_sigsegv_handler: Option<
    unsafe extern "C" fn(c_int, *mut c_void, *mut c_void),
> = Some(fallback_sigsegv_handler);

/// `sigsegv_handler`: is the fault one the runtime knows how to fix, or is
/// it the user's?
///
/// # Safety
///
/// A signal handler's arguments.
unsafe extern "C" fn sigsegv_handler(signal: c_int, info: *mut c_void, context: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let addr = arch_get_bad_addr(signal, info, context);

        if gencgc_handle_wp_violation(context, addr) != 0 {
            return;
        }
        if handle_tls_deref_trap(context, addr) != 0 {
            return;
        }
        if diagnose_arena_fault(context, addr as *mut c_char) != 0 {
            return;
        }
        if !handle_guard_page_triggered(context, addr)
            && let Some(handler) = sbcl_fallback_sigsegv_handler
        {
            handler(signal, info, context);
        }
    }
}

/// `os_install_interrupt_handlers`.
#[unsafe(no_mangle)]
pub extern "C" fn os_install_interrupt_handlers() {
    if INSTALL_SIG_MEMORY_FAULT_HANDLER != 0 {
        // SAFETY: sigsegv_handler has the handler ABI ll_install_handler
        // takes, and SIG_MEMORY_FAULT is the signal it belongs to.
        unsafe { ll_install_handler(crate::offsets::SIG_MEMORY_FAULT as c_int, Some(sigsegv_handler)) }
    }
}

/// `os_get_runtime_executable_path`: the running executable's path, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_get_runtime_executable_path() -> *mut c_char {
    // SAFETY: readlink only writes within the buffer.
    unsafe {
        let mut path = [0 as c_char; libc::PATH_MAX as usize + 1];
        let size = libc::readlink(
            c"/proc/self/exe".as_ptr(),
            path.as_mut_ptr(),
            path.len() - 1,
        );
        if size < 0 {
            null_mut()
        } else {
            path[size as usize] = 0;
            crate::os_common::copied_string(path.as_mut_ptr())
        }
    }
}
