//! interrupt.c: signal setup, deferred interrupts, trap handling and the
//! control, binding and alien stack guard pages.
//!
//! This is the Linux x86-64, threaded, GCSIGNAL build: the C file's win32
//! half, its safepoint branches and its other architectures' context
//! layouts stay in C.

#![cfg(all(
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

use core::ffi::{c_char, c_int, c_uint, c_void};

use crate::genesis::{
    FUN_POINTER_LOWTAG, LOWTAG_MASK, OTHER_POINTER_LOWTAG, SAP_WIDETAG,
};
use crate::offsets::{
    BINDING_STACK_SIZE, MAX_INTERRUPTS, NSIG, OFFSET_EXTRA_THREAD_DATA__INTERRUPT_DATA,
    OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS, OFFSET_INTERRUPT_DATA__GC_BLOCKED_DEFERRABLES,
    OFFSET_INTERRUPT_DATA__PENDING_HANDLER, OFFSET_INTERRUPT_DATA__PENDING_INFO,
    OFFSET_INTERRUPT_DATA__PENDING_MASK, OFFSET_INTERRUPT_DATA__PENDING_SIGNAL,
    OFFSET_THREAD__ALIEN_STACK_START, OFFSET_THREAD__BINDING_STACK_START,
    OFFSET_THREAD__CONTROL_STACK_START, OFFSET_THREAD__FFCALL_ACTIVE_P,
    OFFSET_THREAD__PSEUDO_ATOMIC_BITS, OFFSET_THREAD__STATE_WORD,
    OFFSET_THREAD_STATE_WORD__ALIEN_STACK_GUARD_PAGE_PROTECTED,
    OFFSET_THREAD_STATE_WORD__BINDING_STACK_GUARD_PAGE_PROTECTED,
    OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED,
    OFFSET_THREAD_STATE_WORD__USER_THREAD_P, REAL_SIGSET_SIZE_BYTES, SIG_MEMORY_FAULT,
    SIG_STOP_FOR_GC, TLS_ALLOW_WITH_INTERRUPTS, TLS_GC_INHIBIT, TLS_GC_PENDING,
    TLS_INTERRUPT_PENDING, TLS_INTERRUPTS_ENABLED, TLS_IN_WITHOUT_GCING,
    TLS_STOP_FOR_GC_PENDING,
};
use crate::support::{Lispobj, errno, fixnum_value, lisp_t, lose, lose_int, nil, set_errno};

type SigSet = libc::sigset_t;
type InterruptHandler = unsafe extern "C" fn(c_int, *mut c_void, *mut c_void);

const EMPTY_SIGSET: SigSet = unsafe { core::mem::zeroed() };

#[unsafe(no_mangle)]
pub static mut internal_errors_enabled: c_int = 0;

static mut INTERRUPT_LOW_LEVEL_HANDLERS: [Option<InterruptHandler>; NSIG] = [None; NSIG];
static mut OLD_LL_SIGACTIONS: [libc::sigaction; NSIG] = unsafe { core::mem::zeroed() };

/// The Lisp function for each signal, as installed by install_handler.
#[unsafe(no_mangle)]
pub static mut lisp_sig_handlers: [Lispobj; NSIG] = [0; NSIG];

/// The set of signals whose delivery may be deferred until Lisp is ready.
#[unsafe(no_mangle)]
pub static mut deferrable_sigset: SigSet = EMPTY_SIGSET;
/// The set of signals blocked while entering foreign code.
#[unsafe(no_mangle)]
pub static mut blockable_sigset: SigSet = EMPTY_SIGSET;
/// The set of signals a newly-created thread starts with.
#[unsafe(no_mangle)]
pub static mut thread_start_sigset: SigSet = EMPTY_SIGSET;
/// The set of signals that stop the world for a garbage collection.
#[unsafe(no_mangle)]
pub static mut gc_sigset: SigSet = EMPTY_SIGSET;

unsafe extern "C" {
    fn sb_current_thread() -> *mut c_void;
    static mut dynamic_values_bytes: c_int;
    fn arch_pseudo_atomic_atomic(thread: *mut c_void) -> bool;
    fn arch_set_pseudo_atomic_interrupted(thread: *mut c_void);
    fn arch_clear_pseudo_atomic_interrupted(thread: *mut c_void);
    fn arch_skip_instruction(context: *mut c_void);
    fn arch_handle_breakpoint(context: *mut c_void);
    fn arch_handle_fun_end_breakpoint(context: *mut c_void);
    fn arch_handle_single_step_trap(context: *mut c_void, trap: c_int);
    fn bind_tls_cell(symbol: c_uint, value: Lispobj, thread: *mut c_void);
    fn unbind(thread: *mut c_void);
    fn maybe_gc(context: *mut c_void) -> bool;
    fn sig_stop_for_gc_handler(signal: c_int, info: *mut c_void, context: *mut c_void);
    fn describe_internal_error(context: *mut c_void);
    fn corruption_warning(fmt: *const c_char, ...);
    #[link_name = "corruption_warning_and_maybe_lose"]
    fn corruption_warning_and_maybe_lose_fmt(fmt: *mut c_char, ...);
    #[link_name = "lose"]
    fn lose_formatted(fmt: *const c_char, ...) -> !;
    fn maybe_lose();
    fn print_pthread_self_name();
    fn component_ptr_from_pc(pc: *mut c_char) -> *mut Lispobj;
    fn do_pending_interrupt();
    fn post_signal_tramp();
    fn sigprof_handler(signal: c_int, info: *mut c_void, context: *mut c_void);
    fn call_into_lisp(fun: Lispobj, args: *mut Lispobj, nargs: c_int) -> Lispobj;
    static mut gc_active_p: u8;
    static mut lose_on_corruption_p: c_int;
    static mut memory_fault_emulation_trap: *mut c_char;
    static mut linkage_space: *mut Lispobj;
    static mut undefined_alien_address: *mut c_void;
}

use crate::globals::{READ_ONLY_SPACE_START, read_only_space_free_pointer};
use crate::os_common::{
    os_context_pc, os_reported_page_size, os_vm_page_size, set_os_context_pc,
    protect_alien_stack_guard_page, protect_alien_stack_return_guard_page,
    protect_binding_stack_guard_page, protect_binding_stack_return_guard_page,
    protect_control_stack_guard_page, protect_control_stack_return_guard_page,
};
use crate::x86_64_arch::os_context_flags_addr;
use crate::x86_64_linux_os::{
    os_context_register_addr, os_context_sigmask_addr, os_context_sp_addr, os_restore_fp_control,
};

/// `sigset_t` operations, which are C functions on this target.
#[inline]
unsafe fn sigset_empty(set: *mut SigSet) {
    // SAFETY: per the caller's contract.
    unsafe { libc::sigemptyset(set) };
}

#[inline]
unsafe fn sigset_add(set: *mut SigSet, signal: c_int) {
    // SAFETY: per the caller's contract.
    unsafe { libc::sigaddset(set, signal) };
}

#[inline]
unsafe fn sigset_delete(set: *mut SigSet, signal: c_int) {
    // SAFETY: per the caller's contract.
    unsafe { libc::sigdelset(set, signal) };
}

#[inline]
unsafe fn sigset_member(set: *const SigSet, signal: c_int) -> bool {
    // SAFETY: per the caller's contract.
    unsafe { libc::sigismember(set, signal) != 0 }
}

/// `sigmask_logior`.
///
/// # Safety
///
/// DEST and SOURCE must be valid signal sets.
unsafe fn sigmask_logior(dest: *mut SigSet, source: *const SigSet) {
    // SAFETY: per the contract.
    unsafe {
        for signal in 1..=libc::SIGRTMAX() {
            if sigset_member(source, signal) {
                sigset_add(dest, signal);
            }
        }
    }
}

/// `sigmask_logandc`.
///
/// # Safety
///
/// DEST and SOURCE must be valid signal sets.
unsafe fn sigmask_logandc(dest: *mut SigSet, source: *const SigSet) {
    // SAFETY: per the contract.
    unsafe {
        for signal in 1..=libc::SIGRTMAX() {
            if sigset_member(source, signal) {
                sigset_delete(dest, signal);
            }
        }
    }
}

/// `sigcopyset`: the C copies only REAL_SIGSET_SIZE_BYTES, not the whole
/// glibc 1024-bit set.
///
/// # Safety
///
/// TO and FROM must point at readable/writable signal sets.
unsafe fn sigcopyset(to: *mut SigSet, from: *const SigSet) {
    // SAFETY: per the contract.
    unsafe {
        core::ptr::copy_nonoverlapping(
            from.cast::<u8>(),
            to.cast::<u8>(),
            REAL_SIGSET_SIZE_BYTES,
        )
    }
}

/// A pointer to the current thread's extra data.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn extra_data(thread: *mut c_void) -> *mut u8 {
    // SAFETY: per the contract; dynamic_values_bytes is set at startup.
    unsafe { (thread as *mut u8).add(dynamic_values_bytes as usize) }
}

/// The current thread's `interrupt_data`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn interrupt_data(thread: *mut c_void) -> *mut u8 {
    // SAFETY: per the contract.
    unsafe { extra_data(thread).add(OFFSET_EXTRA_THREAD_DATA__INTERRUPT_DATA) }
}

/// The word at OFFSET in the thread's TLS block.
///
/// # Safety
///
/// THREAD must be a live thread, and OFFSET one of the TLS indices.
unsafe fn read_tls(thread: *mut c_void, offset: usize) -> Lispobj {
    // SAFETY: per the contract.
    unsafe { (thread as *const u8).add(offset).cast::<Lispobj>().read() }
}

/// As for read_tls, but a store.
unsafe fn write_tls(thread: *mut c_void, offset: usize, value: Lispobj) {
    // SAFETY: per the contract.
    unsafe { (thread as *mut u8).add(offset).cast::<Lispobj>().write(value) }
}

/// The byte at OFFSET in the thread's state_word.
///
/// # Safety
///
/// THREAD must be a live thread, and OFFSET one of the state_word fields.
unsafe fn state_byte(thread: *mut c_void, offset: usize) -> u8 {
    // SAFETY: per the contract.
    unsafe { (thread as *const u8).add(OFFSET_THREAD__STATE_WORD + offset).read() }
}

/// As for state_byte, but a store.
unsafe fn set_state_byte(thread: *mut c_void, offset: usize, value: u8) {
    // SAFETY: per the contract.
    unsafe { (thread as *mut u8).add(OFFSET_THREAD__STATE_WORD + offset).write(value) }
}

/// `get_pseudo_atomic_interrupted`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn pseudo_atomic_interrupted(thread: *mut c_void) -> bool {
    // SAFETY: per the contract; the low bit is the interrupted flag.
    unsafe {
        (thread as *const u8)
            .add(OFFSET_THREAD__PSEUDO_ATOMIC_BITS)
            .cast::<usize>()
            .read()
            & 1
            != 0
    }
}

/// `foreign_function_call_active_p` on x86-64.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn foreign_function_call_active(thread: *mut c_void) -> bool {
    // SAFETY: per the contract.
    unsafe { (thread as *const u8).add(OFFSET_THREAD__FFCALL_ACTIVE_P).cast::<Lispobj>().read() != 0 }
}

/// `lisp_thread_p`: whether the signal interrupted a thread that has entered
/// Lisp (as opposed to a foreign thread).
fn lisp_thread_p() -> bool {
    // SAFETY: sb_current_thread reads the runtime's TLS key.
    unsafe { !sb_current_thread().is_null() }
}

/// `readonly_space_p`.
///
/// # Safety
///
/// Reads the runtime's read-only space bounds, which validate() sets.
unsafe fn readonly_space_p(ptr: usize) -> bool {
    // SAFETY: plain globals set at startup.
    unsafe { ptr >= READ_ONLY_SPACE_START && ptr < read_only_space_free_pointer as usize }
}

/// `functionp`.
fn functionp(obj: Lispobj) -> bool {
    obj & LOWTAG_MASK as Lispobj == FUN_POINTER_LOWTAG as Lispobj
}

/// `StaticSymbolFunction`: the function cell of a static symbol, tagged for
/// the Lisp call ABI.
///
/// # Safety
///
/// INDEX must be a static-symbol fname index.
unsafe fn static_symbol_function(index: usize) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let entry = linkage_space.add(index).read();
        if entry == 0 {
            0
        } else {
            entry - 2 * core::mem::size_of::<Lispobj>() as Lispobj
                + FUN_POINTER_LOWTAG as Lispobj
        }
    }
}

/// `resignal_to_lisp_thread`.
///
/// # Safety
///
/// A signal handler's arguments.
unsafe fn resignal_to_lisp_thread(signal: c_int, context: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        if !sigset_member(core::ptr::addr_of!(deferrable_sigset), signal) {
            corruption_warning_and_maybe_lose_fmt(
                c"Received signal %d @ %lx in non-lisp tid %d, resignaling to a lisp thread."
                    .as_ptr() as *mut c_char,
                signal,
                os_context_pc(context) as libc::c_ulong,
                crate::linux_os::sb_GetTID(),
            );
        }
        let mut sigset = EMPTY_SIGSET;
        sigset_empty(&mut sigset);
        for i in 1..NSIG as c_int {
            if INTERRUPT_LOW_LEVEL_HANDLERS[i as usize].is_some()
                || lisp_sig_handlers[i as usize] != 0
            {
                sigset_add(&mut sigset, i);
            }
        }
        libc::pthread_sigmask(0, &sigset, core::ptr::null_mut());
        sigmask_logior(os_context_sigmask_addr(context).cast(), &sigset);
        libc::kill(libc::getpid(), signal);
    }
}

/// `sigset_tostring`.
///
/// # Safety
///
/// RESULT must have room for RESULT_LENGTH bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigset_tostring(
    sigset: *const SigSet,
    result: *mut c_char,
    result_length: c_int,
) {
    debug_assert!(!result.is_null(), "result must be non-null");
    // SAFETY: per the contract.
    unsafe {
        if sigset.is_null() {
            libc::strcpy(result, c"nil".as_ptr());
            return;
        }
        if *(sigset.cast::<u32>()) == u32::MAX {
            libc::strcpy(result, c"All".as_ptr());
            return;
        }
        *result = b'{' as c_char;
        let mut len = 1usize;
        for i in 1..=libc::SIGRTMAX() {
            if sigset_member(sigset, i) {
                if len as c_int > result_length - 5 {
                    libc::strcpy(result, c"too many to list".as_ptr());
                    return;
                }
                let format = if len > 1 { c",%d" } else { c"%d" };
                let n = libc::snprintf(
                    result.add(len),
                    (result_length - len as c_int).max(0) as usize,
                    format.as_ptr(),
                    i,
                );
                if n > 0 {
                    len += n as usize;
                }
            }
        }
        *result.add(len) = b'}' as c_char;
        *result.add(len + 1) = 0;
    }
}

/// `sigaddset_deferrable`.
///
/// # Safety
///
/// S must be a valid signal set.
unsafe fn sigaddset_deferrable(s: *mut SigSet) {
    // SAFETY: per the contract.
    unsafe {
        for signal in [
            libc::SIGHUP,
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGQUIT,
            libc::SIGALRM,
            libc::SIGURG,
            libc::SIGTSTP,
            libc::SIGCHLD,
            libc::SIGIO,
            libc::SIGXCPU,
            libc::SIGXFSZ,
            libc::SIGVTALRM,
            libc::SIGWINCH,
        ] {
            sigset_add(s, signal);
        }
    }
}

/// `sigaddset_gc`.
///
/// # Safety
///
/// S must be a valid signal set.
unsafe fn sigaddset_gc(s: *mut SigSet) {
    // SAFETY: per the contract.
    unsafe { sigset_add(s, SIG_STOP_FOR_GC as c_int) };
}

/// `sigaddset_blockable`.
///
/// # Safety
///
/// S must be a valid signal set.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigaddset_blockable(s: *mut SigSet) {
    debug_assert!(!s.is_null(), "signal set must be non-null");
    // SAFETY: per the contract.
    unsafe {
        sigaddset_deferrable(s);
        sigaddset_gc(s);
        sigset_add(s, libc::SIGPIPE);
        sigset_add(s, libc::SIGPROF);
    }
}

/// `deferrables_blocked_p`.
///
/// # Safety
///
/// SIGSET may be null, or must point at a valid signal set.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn deferrables_blocked_p(sigset: *mut SigSet) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let mut current = EMPTY_SIGSET;
        let sigset = if sigset.is_null() {
            libc::pthread_sigmask(0, core::ptr::null(), &mut current);
            &mut current
        } else {
            sigset
        };
        let expected_mask = 0x3ffu32;
        let mask = (sigset_member(sigset, libc::SIGHUP) as u32) << 9
            | (sigset_member(sigset, libc::SIGINT) as u32) << 8
            | (sigset_member(sigset, libc::SIGTERM) as u32) << 7
            | (sigset_member(sigset, libc::SIGQUIT) as u32) << 6
            | (sigset_member(sigset, libc::SIGURG) as u32) << 5
            | (sigset_member(sigset, libc::SIGTSTP) as u32) << 4
            | (sigset_member(sigset, libc::SIGCHLD) as u32) << 3
            | (sigset_member(sigset, libc::SIGXFSZ) as u32) << 2
            | (sigset_member(sigset, libc::SIGVTALRM) as u32) << 1
            | sigset_member(sigset, libc::SIGWINCH) as u32;
        let relevant_bits = expected_mask
            ^ if sigset_member(core::ptr::addr_of!(deferrable_sigset), libc::SIGCHLD) {
                0
            } else {
                1 << 3
            };
        if (mask & relevant_bits) == (expected_mask & relevant_bits) {
            return true;
        }
        if mask & relevant_bits == 0 {
            return false;
        }
        let mut buf = [0 as c_char; 3 * NSIG];
        sigset_tostring(sigset, buf.as_mut_ptr(), buf.len() as c_int);
        lose_formatted(
            c"deferrable signals partially blocked: {%s}".as_ptr(),
            buf.as_ptr(),
        );
    }
}

/// `check_deferrables_unblocked_or_lose`.
///
/// # Safety
///
/// SIGSET may be null, or must point at a valid signal set.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn check_deferrables_unblocked_or_lose(sigset: *mut SigSet) {
    // SAFETY: per the contract.
    unsafe {
        if deferrables_blocked_p(sigset) {
            lose(b"deferrables blocked\0");
        }
    }
}

/// `check_deferrables_blocked_or_lose`.
///
/// # Safety
///
/// SIGSET may be null, or must point at a valid signal set.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn check_deferrables_blocked_or_lose(sigset: *mut SigSet) {
    // SAFETY: per the contract.
    unsafe {
        if !deferrables_blocked_p(sigset) {
            lose(b"deferrables unblocked\0");
        }
    }
}

/// `assert_blockables_blocked`.
///
/// # Safety
///
/// Called on a thread whose state_word is live.
unsafe fn assert_blockables_blocked() {
    // SAFETY: per the contract.
    unsafe {
        let mut mask = EMPTY_SIGSET;
        libc::pthread_sigmask(0, core::ptr::null(), &mut mask);
        if !(sigset_member(&mask, SIG_STOP_FOR_GC as c_int)
            && sigset_member(&mask, libc::SIGHUP)
            && sigset_member(&mask, libc::SIGPIPE))
        {
            lose(b"blockables unblocked\0");
        }
    }
}

/// `check_gc_signals_unblocked_or_lose`.
///
/// # Safety
///
/// SIGSET may be null, or must point at a valid signal set.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn check_gc_signals_unblocked_or_lose(sigset: *mut SigSet) {
    // SAFETY: per the contract.
    unsafe {
        let mut current = EMPTY_SIGSET;
        let sigset = if sigset.is_null() {
            libc::pthread_sigmask(0, core::ptr::null(), &mut current);
            &mut current
        } else {
            sigset
        };
        if sigset_member(sigset, SIG_STOP_FOR_GC as c_int) {
            lose(b"gc signals blocked\0");
        }
    }
}

/// `block_deferrable_signals`.
///
/// # Safety
///
/// OLD may be null, or must have room for a signal set.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn block_deferrable_signals(old: *mut SigSet) {
    // SAFETY: per the contract.
    unsafe {
        libc::pthread_sigmask(
            libc::SIG_BLOCK,
            core::ptr::addr_of!(deferrable_sigset),
            old,
        );
    }
}

/// `block_blockable_signals`.
///
/// # Safety
///
/// OLD may be null, or must have room for a signal set.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn block_blockable_signals(old: *mut SigSet) {
    // SAFETY: per the contract.
    unsafe {
        libc::pthread_sigmask(
            libc::SIG_BLOCK,
            core::ptr::addr_of!(blockable_sigset),
            old,
        );
    }
}

/// `unblock_deferrable_signals`.
///
/// # Safety
///
/// WHERE may be null, or must point at a writable signal set.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unblock_deferrable_signals(where_: *mut SigSet) {
    // SAFETY: per the contract.
    unsafe {
        if interrupt_handler_pending_p() {
            lose(b"unblock_deferrable_signals: losing proposition\0");
        }
        check_gc_signals_unblocked_or_lose(where_);
        let thread = sb_current_thread();
        let mut localmask;
        let sigset = if state_byte(thread, OFFSET_THREAD_STATE_WORD__USER_THREAD_P) != 0 {
            core::ptr::addr_of!(deferrable_sigset)
        } else {
            localmask = deferrable_sigset;
            sigset_delete(&mut localmask, libc::SIGALRM);
            &localmask
        };
        if where_.is_null() {
            libc::pthread_sigmask(libc::SIG_UNBLOCK, sigset, core::ptr::null_mut());
        } else {
            sigmask_logandc(where_, sigset);
        }
    }
}

/// `unblock_gc_stop_signal`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unblock_gc_stop_signal() {
    // SAFETY: the C library's signal call.
    unsafe {
        libc::pthread_sigmask(
            libc::SIG_UNBLOCK,
            core::ptr::addr_of!(gc_sigset),
            core::ptr::null_mut(),
        );
    }
}

/// `unblock_signals_in_context_and_maybe_warn`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
unsafe fn unblock_signals_in_context_and_maybe_warn(context: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let sigset = os_context_sigmask_addr(context).cast::<SigSet>();
        if sigset_member(sigset, SIG_STOP_FOR_GC as c_int) {
            corruption_warning_and_maybe_lose_fmt(
                c"Enabling blocked gc signals to allow returning to Lisp without risking\ngc deadlocks. Since GC signals are only blocked in signal handlers when \nthey are not safe to interrupt at all, this is a pretty severe occurrence.\n"
                    .as_ptr() as *mut c_char,
            );
            sigset_delete(sigset, SIG_STOP_FOR_GC as c_int);
        }
        if !interrupt_handler_pending_p() {
            unblock_deferrable_signals(sigset);
        }
    }
}

/// `maybe_save_gc_mask_and_block_deferrables`.
///
/// # Safety
///
/// CONTEXT may be null, or must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn maybe_save_gc_mask_and_block_deferrables(context: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let thread = sb_current_thread();
        let data = interrupt_data(thread);
        let mut oldset = EMPTY_SIGSET;
        block_blockable_signals(&mut oldset);
        if data.add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER).cast::<usize>().read() == 0
            && data
                .add(OFFSET_INTERRUPT_DATA__GC_BLOCKED_DEFERRABLES)
                .read()
                == 0
        {
            data.add(OFFSET_INTERRUPT_DATA__GC_BLOCKED_DEFERRABLES).write(1);
            if !context.is_null() {
                let sigset = os_context_sigmask_addr(context).cast::<SigSet>();
                sigcopyset(
                    data.add(OFFSET_INTERRUPT_DATA__PENDING_MASK).cast(),
                    sigset,
                );
                sigaddset_deferrable(sigset);
                libc::pthread_sigmask(libc::SIG_SETMASK, &oldset, core::ptr::null_mut());
                return;
            } else {
                sigcopyset(
                    data.add(OFFSET_INTERRUPT_DATA__PENDING_MASK).cast(),
                    &oldset,
                );
                unblock_gc_stop_signal();
                return;
            }
        }
        libc::pthread_sigmask(libc::SIG_SETMASK, &oldset, core::ptr::null_mut());
    }
}

/// `in_leaving_without_gcing_race_p`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn in_leaving_without_gcing_race_p(thread: *mut c_void) -> bool {
    // SAFETY: per the contract.
    unsafe {
        read_tls(thread, TLS_IN_WITHOUT_GCING) != nil()
            && read_tls(thread, TLS_INTERRUPTS_ENABLED) != nil()
            && read_tls(thread, TLS_GC_INHIBIT) == nil()
            && (read_tls(thread, TLS_GC_PENDING) != nil()
                || read_tls(thread, TLS_STOP_FOR_GC_PENDING) != nil())
    }
}

/// `check_interrupt_context_or_lose`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
unsafe fn check_interrupt_context_or_lose(context: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let thread = sb_current_thread();
        let data = interrupt_data(thread);
        let interrupt_deferred_p =
            data.add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER).cast::<usize>().read() != 0;
        let interrupt_pending = read_tls(thread, TLS_INTERRUPT_PENDING) != nil();
        let sigset = os_context_sigmask_addr(context).cast::<SigSet>();
        let interrupts_enabled = read_tls(thread, TLS_INTERRUPTS_ENABLED) != nil();
        let gc_inhibit = read_tls(thread, TLS_GC_INHIBIT) != nil();
        let gc_pending = read_tls(thread, TLS_GC_PENDING) == lisp_t();
        let pseudo_atomic_interrupted = pseudo_atomic_interrupted(thread);
        let in_race_p = in_leaving_without_gcing_race_p(thread);
        let safepoint_active = false;
        if interrupt_deferred_p
            && !(!interrupts_enabled || pseudo_atomic_interrupted || in_race_p)
        {
            lose(b"Stray deferred interrupt.\0");
        }
        if gc_pending
            && !(pseudo_atomic_interrupted || gc_inhibit || in_race_p || safepoint_active)
        {
            lose(b"GC_PENDING, but why?\0");
        }
        let stop_for_gc_pending = read_tls(thread, TLS_STOP_FOR_GC_PENDING) != nil();
        if stop_for_gc_pending
            && !(pseudo_atomic_interrupted || gc_inhibit || in_race_p || safepoint_active)
        {
            lose(b"STOP_FOR_GC_PENDING, but why?\0");
        }
        if pseudo_atomic_interrupted
            && !(gc_pending || stop_for_gc_pending || interrupt_deferred_p)
        {
            lose(b"pseudo_atomic_interrupted, but why?\0");
        }
        if interrupt_pending && !interrupt_deferred_p {
            lose(b"INTERRUPT_PENDING but not pending handler.\0");
        }
        if data
            .add(OFFSET_INTERRUPT_DATA__GC_BLOCKED_DEFERRABLES)
            .read()
            != 0
            && interrupt_pending
        {
            lose(b"gc_blocked_deferrables and interrupt pending.\0");
        }
        if data
            .add(OFFSET_INTERRUPT_DATA__GC_BLOCKED_DEFERRABLES)
            .read()
            != 0
        {
            check_deferrables_blocked_or_lose(sigset);
        }
        if interrupt_pending
            || interrupt_deferred_p
            || data
                .add(OFFSET_INTERRUPT_DATA__GC_BLOCKED_DEFERRABLES)
                .read()
                != 0
        {
            check_deferrables_blocked_or_lose(sigset);
        } else {
            check_deferrables_unblocked_or_lose(sigset);
            check_gc_signals_unblocked_or_lose(sigset);
        }
    }
}

/// `save_interrupt_context`.
///
/// # Safety
///
/// THREAD must be the current thread and CONTEXT a live signal context.
unsafe fn save_interrupt_context(thread: *mut c_void, context: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let context_index = fixnum_value(read_tls(thread, crate::offsets::TLS_FREE_INTERRUPT_CONTEXT_INDEX));
        if context_index >= MAX_INTERRUPTS as isize {
            lose_int(
                b"maximum interrupt nesting depth (%d) exceeded\0",
                MAX_INTERRUPTS as c_int,
            );
        }
        bind_tls_cell(
            crate::offsets::TLS_FREE_INTERRUPT_CONTEXT_INDEX as c_uint,
            ((context_index + 1) as usize) << 1,
            thread,
        );
        extra_data(thread)
            .add(OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS)
            .cast::<*mut c_void>()
            .add(context_index as usize)
            .write(context);
    }
}

/// `drop_interrupt_context`.
///
/// # Safety
///
/// THREAD must be the current thread.
unsafe fn drop_interrupt_context(thread: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let index =
            fixnum_value(read_tls(thread, crate::offsets::TLS_FREE_INTERRUPT_CONTEXT_INDEX)) - 1;
        extra_data(thread)
            .add(OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS)
            .cast::<*mut c_void>()
            .add(index as usize)
            .write(core::ptr::null_mut());
        unbind(thread);
    }
}

/// `fake_foreign_function_call_noassert`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fake_foreign_function_call_noassert(context: *mut c_void) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let thread = sb_current_thread();
        save_interrupt_context(thread, context);
    }
}

/// `fake_foreign_function_call`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fake_foreign_function_call(context: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        assert_blockables_blocked();
        fake_foreign_function_call_noassert(context);
    }
}

/// `undo_fake_foreign_function_call`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn undo_fake_foreign_function_call(_context: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let thread = sb_current_thread();
        block_blockable_signals(core::ptr::null_mut());
        write_tls(thread, OFFSET_THREAD__FFCALL_ACTIVE_P, 0);
        drop_interrupt_context(thread);
    }
}

/// `save_context_for_ldb`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
unsafe fn save_context_for_ldb(context: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let thread = sb_current_thread();
        if !foreign_function_call_active(thread) {
            fake_foreign_function_call(context);
        } else {
            save_interrupt_context(thread, context);
        }
    }
}

/// `interrupt_internal_error`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interrupt_internal_error(context: *mut c_void, continuable: bool) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let mut sap = Sap {
            header: ((1 << 8) | SAP_WIDETAG) as Lispobj,
            pointer: context,
        };
        let context_sap = (&mut sap as *mut Sap as usize + OTHER_POINTER_LOWTAG as usize) as Lispobj;
        fake_foreign_function_call(context);
        if internal_errors_enabled == 0 {
            describe_internal_error(context);
            lose(b"internal error too early in init, can't recover\0");
        }
        libc::pthread_sigmask(
            libc::SIG_SETMASK,
            os_context_sigmask_addr(context).cast(),
            core::ptr::null_mut(),
        );
        crate::funcall::funcall2(
            static_symbol_function(crate::offsets::INTERNAL_ERROR_FNAME_INDEX),
            context_sap,
            if continuable { lisp_t() } else { nil() },
        );
        undo_fake_foreign_function_call(context);
        if continuable {
            arch_skip_instruction(context);
        }
    }
}

/// `interrupt_handler_pending_p`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interrupt_handler_pending_p() -> bool {
    // SAFETY: the current thread is live.
    unsafe {
        interrupt_data(sb_current_thread())
            .add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER)
            .cast::<usize>()
            .read()
            != 0
    }
}

/// `interrupt_handle_pending`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interrupt_handle_pending(context: *mut c_void) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let thread = sb_current_thread();
        let data = interrupt_data(thread);
        if arch_pseudo_atomic_atomic(thread) {
            lose(b"Handling pending interrupt in pseudo atomic.\0");
        }
        assert_blockables_blocked();
        if data
            .add(OFFSET_INTERRUPT_DATA__GC_BLOCKED_DEFERRABLES)
            .read()
            != 0
        {
            if data.add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER).cast::<usize>().read() != 0 {
                lose(b"GC blocked deferrables but still got a pending handler.\0");
            }
            if read_tls(thread, TLS_GC_INHIBIT) != nil() {
                lose(b"GC blocked deferrables while GC is inhibited.\0");
            }
            sigcopyset(
                os_context_sigmask_addr(context).cast(),
                data.add(OFFSET_INTERRUPT_DATA__PENDING_MASK).cast(),
            );
            data.add(OFFSET_INTERRUPT_DATA__GC_BLOCKED_DEFERRABLES).write(0);
        }
        if read_tls(thread, TLS_GC_INHIBIT) == nil() {
            let original_pending_handler =
                data.add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER).cast::<usize>().read();
            if read_tls(thread, TLS_STOP_FOR_GC_PENDING) != nil() {
                arch_clear_pseudo_atomic_interrupted(thread);
                sig_stop_for_gc_handler(SIG_STOP_FOR_GC as c_int, core::ptr::null_mut(), context);
            } else if read_tls(thread, TLS_GC_PENDING) == lisp_t() {
                if data.add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER).cast::<usize>().read() != 0 {
                    bind_tls_cell(TLS_ALLOW_WITH_INTERRUPTS as c_uint, nil(), thread);
                    bind_tls_cell(TLS_INTERRUPTS_ENABLED as c_uint, nil(), thread);
                }
                arch_clear_pseudo_atomic_interrupted(thread);
                if !maybe_gc(context) {
                    lose(b"GC not inhibited but maybe_gc did not GC.\0");
                }
                if data.add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER).cast::<usize>().read() != 0 {
                    unbind(thread);
                    unbind(thread);
                }
            } else if read_tls(thread, TLS_GC_PENDING) != nil() {
                lose(b"Trapping to run pending handler while GC in progress.\0");
            }
            assert_blockables_blocked();
            if read_tls(thread, TLS_GC_PENDING) != nil() {
                lose(b"GC_PENDING after doing gc.\0");
            }
            if read_tls(thread, TLS_STOP_FOR_GC_PENDING) != nil() {
                lose(b"STOP_FOR_GC_PENDING after doing gc.\0");
            }
            if original_pending_handler
                != data.add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER).cast::<usize>().read()
            {
                lose(b"pending handler changed in gc\0");
            }
        }
        if read_tls(thread, TLS_INTERRUPTS_ENABLED) != nil()
            && data.add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER).cast::<usize>().read() != 0
        {
            write_tls(thread, TLS_INTERRUPT_PENDING, nil());
            arch_clear_pseudo_atomic_interrupted(thread);
            sigcopyset(
                os_context_sigmask_addr(context).cast(),
                data.add(OFFSET_INTERRUPT_DATA__PENDING_MASK).cast(),
            );
            run_deferred_handler(data, context);
        }
        if pseudo_atomic_interrupted(thread) {
            lose(b"pseudo_atomic_interrupted after interrupt_handle_pending\0");
        }
    }
}

/// `interrupt_handle_now`.
///
/// # Safety
///
/// A signal handler's arguments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interrupt_handle_now(
    signal: c_int,
    info: *mut c_void,
    context: *mut c_void,
) {
    debug_assert!(signal > 0 && signal < NSIG as c_int, "signal out of range");
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let handler = lisp_sig_handlers[signal as usize];
        if !functionp(handler) {
            return;
        }
        assert_blockables_blocked();
        let thread = sb_current_thread();
        if sigset_member(core::ptr::addr_of!(deferrable_sigset), signal) {
            if read_tls(thread, TLS_INTERRUPTS_ENABLED) == nil() {
                lose(b"interrupts not enabled\0");
            }
            if arch_pseudo_atomic_atomic(thread) {
                lose(b"in pseudo atomic section\0");
            }
        }
        let were_in_lisp = !foreign_function_call_active(thread);
        if were_in_lisp {
            fake_foreign_function_call_noassert(context);
        }
        unblock_gc_stop_signal();
        let mut context_sap = Sap {
            header: ((1 << 8) | SAP_WIDETAG) as Lispobj,
            pointer: context,
        };
        let context_sap = (&mut context_sap as *mut Sap as usize + OTHER_POINTER_LOWTAG as usize)
            as Lispobj;
        let mut info_sap = Sap {
            header: ((1 << 8) | SAP_WIDETAG) as Lispobj,
            pointer: info,
        };
        let info_sap =
            (&mut info_sap as *mut Sap as usize + OTHER_POINTER_LOWTAG as usize) as Lispobj;
        crate::funcall::funcall3(handler, (signal as usize) << 1, info_sap, context_sap);
        if were_in_lisp {
            undo_fake_foreign_function_call(context);
        }
    }
}

/// `run_deferred_handler`.
///
/// # Safety
///
/// DATA must be the current thread's interrupt data, and CONTEXT a live
/// signal context.
unsafe fn run_deferred_handler(data: *mut u8, context: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let handler = data
            .add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER)
            .cast::<usize>()
            .read();
        data.add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER)
            .cast::<usize>()
            .write(0);
        let signal = data
            .add(OFFSET_INTERRUPT_DATA__PENDING_SIGNAL)
            .cast::<c_int>()
            .read();
        let info = data.add(OFFSET_INTERRUPT_DATA__PENDING_INFO).cast::<c_void>();
        (core::mem::transmute::<usize, InterruptHandler>(handler))(signal, info, context);
    }
}

/// `store_signal_data_for_later`.
///
/// # Safety
///
/// DATA must be the current thread's interrupt data, HANDLER a live signal
/// handler and CONTEXT a live signal context.
unsafe fn store_signal_data_for_later(
    data: *mut u8,
    handler: usize,
    signal: c_int,
    info: *const c_void,
    context: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        if context.is_null()
            || handler == 0
            || data.add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER).cast::<usize>().read() != 0
        {
            lose(b"can't defer signal\0");
        }
        data.add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER)
            .cast::<usize>()
            .write(handler);
        data.add(OFFSET_INTERRUPT_DATA__PENDING_SIGNAL)
            .cast::<c_int>()
            .write(signal);
        if info.is_null() {
            core::ptr::write_bytes(
                data.add(OFFSET_INTERRUPT_DATA__PENDING_INFO),
                0,
                core::mem::size_of::<libc::siginfo_t>(),
            );
        } else {
            core::ptr::copy_nonoverlapping(
                info.cast::<u8>(),
                data.add(OFFSET_INTERRUPT_DATA__PENDING_INFO),
                core::mem::size_of::<libc::siginfo_t>(),
            );
        }
        sigcopyset(
            data.add(OFFSET_INTERRUPT_DATA__PENDING_MASK).cast(),
            os_context_sigmask_addr(context).cast(),
        );
        sigaddset_deferrable(os_context_sigmask_addr(context).cast());
    }
}

/// `can_handle_now`.
///
/// # Safety
///
/// DATA must be the current thread's interrupt data, and CONTEXT a live
/// signal context.
unsafe fn can_handle_now(
    handler: InterruptHandler,
    data: *mut u8,
    signal: c_int,
    info: *const c_void,
    context: *mut c_void,
) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let thread = sb_current_thread();
        if read_tls(thread, TLS_INTERRUPT_PENDING) != nil() {
            lose(b"interrupt already pending when signal received\0");
        }
        if data.add(OFFSET_INTERRUPT_DATA__PENDING_HANDLER).cast::<usize>().read() != 0 {
            lose(b"there is a pending handler already (PA)\0");
        }
        if data
            .add(OFFSET_INTERRUPT_DATA__GC_BLOCKED_DEFERRABLES)
            .read()
            != 0
        {
            lose(b"can_handle_now: gc_blocked_deferrables true\0");
        }
        let mut answer = true;
        if read_tls(thread, TLS_INTERRUPTS_ENABLED) == nil()
            || in_leaving_without_gcing_race_p(thread)
        {
            store_signal_data_for_later(data, handler as usize, signal, info, context);
            write_tls(thread, TLS_INTERRUPT_PENDING, lisp_t());
            answer = false;
        } else if arch_pseudo_atomic_atomic(thread) {
            store_signal_data_for_later(data, handler as usize, signal, info, context);
            arch_set_pseudo_atomic_interrupted(thread);
            answer = false;
        }
        check_interrupt_context_or_lose(context);
        answer
    }
}

/// `maybe_now_maybe_later`.
///
/// # Safety
///
/// A signal handler's arguments.
unsafe extern "C" fn maybe_now_maybe_later(
    signal: c_int,
    info: *mut c_void,
    void_context: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        let saved_errno = errno();
        os_restore_fp_control(void_context);
        if lisp_thread_p() {
            let thread = sb_current_thread();
            let data = interrupt_data(thread);
            if can_handle_now(interrupt_handle_now, data, signal, info, void_context) {
                interrupt_handle_now(signal, info, void_context);
            }
        } else {
            resignal_to_lisp_thread(signal, void_context);
        }
        set_errno(saved_errno);
    }
}

/// `interrupt_handle_now_handler`.
///
/// # Safety
///
/// A signal handler's arguments.
unsafe extern "C" fn interrupt_handle_now_handler(
    signal: c_int,
    info: *mut c_void,
    void_context: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        let saved_errno = errno();
        os_restore_fp_control(void_context);
        if lisp_thread_p() {
            if signal == libc::SIGILL || signal == libc::SIGBUS {
                if lose_on_corruption_p != 0 || gc_active_p != 0 {
                    save_context_for_ldb(void_context);
                }
                corruption_warning_and_maybe_lose_fmt(
                    c"Signal %d received (PC: %p)".as_ptr() as *mut c_char,
                    signal,
                    os_context_pc(void_context) as *mut c_void,
                );
            }
            interrupt_handle_now(signal, info, void_context);
        } else {
            resignal_to_lisp_thread(signal, void_context);
        }
        set_errno(saved_errno);
    }
}

/// `arrange_return_to_c_function`.
///
/// # Safety
///
/// CONTEXT must be a live signal context; FUNPTR is the C function to run
/// when the signal returns, and FUNCTION its Lisp argument.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arrange_return_to_c_function(
    context: *mut c_void,
    funptr: unsafe extern "C" fn(Lispobj, *mut Lispobj, c_int) -> Lispobj,
    function: Lispobj,
) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        check_gc_signals_unblocked_or_lose(os_context_sigmask_addr(context).cast());
        let sp = os_context_register_addr(context, 4).read() as *mut usize;
        sp.sub(18).write(post_signal_tramp as *const () as usize);
        for i in 0..16usize {
            sp.sub(17 - i)
                .write(os_context_register_addr(context, 15 - i as c_int).read() as usize);
        }
        sp.sub(3).write(os_context_flags_addr(context).read() as usize);
        sp.sub(2).write(os_context_register_addr(context, 5).read() as usize);
        sp.sub(1).write(os_context_pc(context));
        os_context_register_addr(context, 7).write(function as i64);
        os_context_register_addr(context, 6).write(0);
        os_context_register_addr(context, 2).write(0);
        set_os_context_pc(context, funptr as usize);
        os_context_register_addr(context, 1).write(0);
        os_context_register_addr(context, 5).write(sp.sub(2) as i64);
        os_context_register_addr(context, 4).write(sp.sub(18) as i64);
    }
}

/// `arrange_return_to_lisp_function`.
///
/// # Safety
///
/// CONTEXT must be a live signal context and FUNCTION a Lisp function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arrange_return_to_lisp_function(context: *mut c_void, function: Lispobj) {
    // SAFETY: per the contract.
    unsafe { arrange_return_to_c_function(context, call_into_lisp, function) }
}

/// `lower_thread_control_stack_guard_page`.
///
/// # Safety
///
/// TH must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lower_thread_control_stack_guard_page(th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    // SAFETY: per the contract.
    unsafe {
        protect_control_stack_guard_page(0, th);
        protect_control_stack_return_guard_page(1, th);
        set_state_byte(
            th,
            OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED,
            0,
        );
        info_guard_page(b"Control stack guard page unprotected\0");
    }
}

/// `reset_thread_control_stack_guard_page`.
///
/// # Safety
///
/// TH must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn reset_thread_control_stack_guard_page(th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let control_start = (th as *mut u8)
            .add(OFFSET_THREAD__CONTROL_STACK_START)
            .cast::<*mut u8>()
            .read();
        core::ptr::write_bytes(
            control_start.add(os_reported_page_size as usize),
            0,
            os_vm_page_size,
        );
        protect_control_stack_guard_page(1, th);
        protect_control_stack_return_guard_page(0, th);
        set_state_byte(
            th,
            OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED,
            1,
        );
        info_guard_page(b"Control stack guard page reprotected\0");
    }
}

/// `lower_thread_alien_stack_guard_page`.
///
/// # Safety
///
/// TH must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lower_thread_alien_stack_guard_page(th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    // SAFETY: per the contract.
    unsafe {
        protect_alien_stack_guard_page(0, th);
        protect_alien_stack_return_guard_page(1, th);
        set_state_byte(
            th,
            OFFSET_THREAD_STATE_WORD__ALIEN_STACK_GUARD_PAGE_PROTECTED,
            0,
        );
        info_guard_page(b"Alien stack guard page unprotected\0");
    }
}

/// `reset_thread_alien_stack_guard_page`.
///
/// # Safety
///
/// TH must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn reset_thread_alien_stack_guard_page(th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    // SAFETY: per the contract.
    unsafe {
        protect_alien_stack_guard_page(1, th);
        protect_alien_stack_return_guard_page(0, th);
        set_state_byte(
            th,
            OFFSET_THREAD_STATE_WORD__ALIEN_STACK_GUARD_PAGE_PROTECTED,
            1,
        );
        info_guard_page(b"Alien stack guard page reprotected\0");
    }
}

/// `lower_thread_binding_stack_guard_page`.
///
/// # Safety
///
/// TH must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lower_thread_binding_stack_guard_page(th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    // SAFETY: per the contract.
    unsafe {
        protect_binding_stack_guard_page(0, th);
        protect_binding_stack_return_guard_page(1, th);
        set_state_byte(
            th,
            OFFSET_THREAD_STATE_WORD__BINDING_STACK_GUARD_PAGE_PROTECTED,
            0,
        );
        info_guard_page(b"Binding stack guard page unprotected\0");
    }
}

/// `reset_thread_binding_stack_guard_page`.
///
/// # Safety
///
/// TH must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn reset_thread_binding_stack_guard_page(th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    // SAFETY: per the contract.
    unsafe {
        protect_binding_stack_guard_page(1, th);
        protect_binding_stack_return_guard_page(0, th);
        set_state_byte(
            th,
            OFFSET_THREAD_STATE_WORD__BINDING_STACK_GUARD_PAGE_PROTECTED,
            1,
        );
        info_guard_page(b"Binding stack guard page reprotected\0");
    }
}

/// Print an INFO line the way the C guard-page code does.
fn info_guard_page(message: &'static [u8]) {
    // SAFETY: stderr is open, and the message is NUL-terminated.
    unsafe {
        libc::fputs(message.as_ptr().cast(), crate::os_common::sb_stderr());
        print_pthread_self_name();
        libc::fputc(b'\n' as c_int, crate::os_common::sb_stderr());
    }
}

/// `handle_guard_page_triggered`.
///
/// # Safety
///
/// CONTEXT must be a live signal context, and ADDR the fault address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn handle_guard_page_triggered(
    context: *mut c_void,
    addr: usize,
) -> bool {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let th = sb_current_thread();
        let astk_guard_size = os_reported_page_size as usize;
        let bstk_guard_size = os_reported_page_size as usize;
        let cstk_guard_size = os_vm_page_size;
        let control_start = (th as *const u8)
            .add(OFFSET_THREAD__CONTROL_STACK_START)
            .cast::<*mut c_void>()
            .read() as usize;
        if addr >= control_start && addr < control_start + os_reported_page_size as usize {
            fake_foreign_function_call(context);
            lose(b"Control stack exhausted\0");
        } else if addr >= control_start + os_reported_page_size as usize
            && addr < control_start + os_reported_page_size as usize + cstk_guard_size
        {
            if gc_active_p != 0 {
                fake_foreign_function_call(context);
                lose(b"Control stack exhausted with gc_active_p\0");
            }
            if arch_pseudo_atomic_atomic(th) {
                fake_foreign_function_call(context);
                lose(b"Control stack exhausted while pseudo-atomic\0");
            }
            if lose_on_corruption_p != 0 {
                fake_foreign_function_call(context);
                lose(b"Control stack exhausted\0");
            }
            if state_byte(
                th,
                OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED,
            ) == 0
            {
                lose(b"control_stack_guard_page_protected NIL\0");
            }
            lower_thread_control_stack_guard_page(th);
            unblock_signals_in_context_and_maybe_warn(context);
            arrange_return_to_lisp_function(
                context,
                static_symbol_function(crate::offsets::CONTROL_STACK_EXHAUSTED_ERROR_FNAME_INDEX),
            );
            return true;
        } else if addr >= control_start + os_reported_page_size as usize + os_vm_page_size
            && addr
                < control_start + os_reported_page_size as usize + os_vm_page_size + cstk_guard_size
        {
            if state_byte(
                th,
                OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED,
            ) != 0
            {
                lose(b"control_stack_guard_page_protected not NIL\0");
            }
            reset_thread_control_stack_guard_page(th);
            return true;
        }

        let binding_start = (th as *const u8)
            .add(OFFSET_THREAD__BINDING_STACK_START)
            .cast::<*mut c_void>()
            .read() as usize;
        let binding_guard = binding_start + BINDING_STACK_SIZE - os_reported_page_size as usize;
        if addr >= binding_guard && addr < binding_guard + bstk_guard_size {
            lose(b"Binding stack exhausted\0");
        } else if addr >= binding_guard - os_reported_page_size as usize
            && addr < binding_guard - os_reported_page_size as usize + bstk_guard_size
        {
            lower_thread_binding_stack_guard_page(th);
            if lose_on_corruption_p != 0 {
                fake_foreign_function_call(context);
                lose(b"Binding stack exhausted\0");
            }
            unblock_signals_in_context_and_maybe_warn(context);
            arrange_return_to_lisp_function(
                context,
                static_symbol_function(crate::offsets::BINDING_STACK_EXHAUSTED_ERROR_FNAME_INDEX),
            );
            return true;
        } else if addr >= binding_guard - 2 * os_reported_page_size as usize
            && addr < binding_guard - 2 * os_reported_page_size as usize + bstk_guard_size
        {
            reset_thread_binding_stack_guard_page(th);
            return true;
        }

        let alien_start = (th as *const u8)
            .add(OFFSET_THREAD__ALIEN_STACK_START)
            .cast::<*mut c_void>()
            .read() as usize;
        if addr >= alien_start && addr < alien_start + astk_guard_size {
            lose(b"Alien stack exhausted\0");
        } else if addr >= alien_start + os_reported_page_size as usize
            && addr < alien_start + os_reported_page_size as usize + astk_guard_size
        {
            lower_thread_alien_stack_guard_page(th);
            unblock_signals_in_context_and_maybe_warn(context);
            arrange_return_to_lisp_function(
                context,
                static_symbol_function(crate::offsets::ALIEN_STACK_EXHAUSTED_ERROR_FNAME_INDEX),
            );
            return true;
        } else if addr >= alien_start + 2 * os_reported_page_size as usize
            && addr < alien_start + 2 * os_reported_page_size as usize + astk_guard_size
        {
            reset_thread_alien_stack_guard_page(th);
            return true;
        } else if addr >= undefined_alien_address as usize
            && addr < undefined_alien_address as usize + os_reported_page_size as usize
        {
            arrange_return_to_lisp_function(
                context,
                static_symbol_function(
                    crate::offsets::UNDEFINED_ALIEN_VARIABLE_ERROR_FNAME_INDEX,
                ),
            );
            return true;
        }
        false
    }
}

/// `restore_sbcl_signals`.
#[allow(clippy::needless_range_loop)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn restore_sbcl_signals() {
    // SAFETY: per the contract.
    unsafe {
        for signal in 0..NSIG {
            if let Some(handler) = INTERRUPT_LOW_LEVEL_HANDLERS[signal] {
                ll_install_handler(signal as c_int, Some(handler));
            }
        }
    }
}

/// `ll_signal_is_for_lisp`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
unsafe fn ll_signal_is_for_lisp(signal: c_int, context: *mut c_void) -> bool {
    // SAFETY: per the contract.
    unsafe {
        if signal != libc::SIGILL && signal != libc::SIGTRAP {
            return true;
        }
        let mut pc = os_context_pc(context);
        if signal == libc::SIGTRAP {
            pc -= 1;
        }
        if crate::os_common::gc_managed_heap_space_p(pc) {
            return true;
        }
        pc == do_pending_interrupt as *const () as usize
    }
}

/// `low_level_handle_now_handler`.
///
/// # Safety
///
/// A signal handler's arguments.
unsafe extern "C" fn low_level_handle_now_handler(
    signal: c_int,
    info: *mut c_void,
    void_context: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        let saved_errno = errno();
        os_restore_fp_control(void_context);
        let old = &OLD_LL_SIGACTIONS[signal as usize];
        let in_lisp_thread = lisp_thread_p();
        if in_lisp_thread && ll_signal_is_for_lisp(signal, void_context) {
            INTERRUPT_LOW_LEVEL_HANDLERS[signal as usize]
                .expect("low-level signal handler missing")(signal, info, void_context);
        } else if old.sa_sigaction == libc::SIG_IGN {
        } else if old.sa_sigaction != libc::SIG_DFL {
            if old.sa_flags & libc::SA_SIGINFO != 0 {
                let handler: unsafe extern "C" fn(c_int, *mut c_void, *mut c_void) =
                    core::mem::transmute(old.sa_sigaction);
                handler(signal, info, void_context);
            } else {
                let handler: unsafe extern "C" fn(c_int) =
                    core::mem::transmute(old.sa_sigaction);
                handler(signal);
            }
        } else if in_lisp_thread {
            lose(b"Unhandled signal in foreign code\0");
        } else {
            lose(b"Can't handle signal in non-lisp thread\0");
        }
        set_errno(saved_errno);
    }
}

/// `ll_install_handler`.
///
/// # Safety
///
/// SIGNAL must be a valid signal number, and HANDLER a signal handler or
/// None for SIG_DFL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ll_install_handler(signal: c_int, handler: Option<InterruptHandler>) {
    // SAFETY: per the contract.
    unsafe {
        if signal < 0
            || signal >= NSIG as c_int
            || sigset_member(core::ptr::addr_of!(deferrable_sigset), signal)
        {
            lose_int(b"ll_install_handler: bad signal %d\0", signal);
        }
        let mut sa: libc::sigaction = core::mem::zeroed();
        if handler.is_none() {
            sa.sa_sigaction = libc::SIG_DFL;
        } else {
            sa.sa_sigaction = low_level_handle_now_handler as *const () as usize;
        }
        sa.sa_mask = blockable_sigset;
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART | libc::SA_NODEFER;
        if signal == SIG_MEMORY_FAULT as c_int || signal == libc::SIGSEGV {
            sa.sa_flags |= libc::SA_ONSTACK;
        }
        libc::sigaction(signal, &sa, &raw mut OLD_LL_SIGACTIONS[signal as usize]);
        INTERRUPT_LOW_LEVEL_HANDLERS[signal as usize] = handler;
    }
}

/// `install_handler`, called from Lisp.
///
/// # Safety
///
/// SIGNAL must be a valid signal number, and HANDLER a Lisp function or one
/// of the abstract SIG_DFL/SIG_IGN values.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn install_handler(signal: c_int, handler: Lispobj) {
    debug_assert!(signal >= 0 && signal < NSIG as c_int, "signal out of range");
    // SAFETY: per the contract.
    unsafe {
        let mut sa: libc::sigaction = core::mem::zeroed();
        if INTERRUPT_LOW_LEVEL_HANDLERS[signal as usize].is_some() {
            lisp_sig_handlers[signal as usize] = if functionp(handler) { handler } else { 0 };
        } else if signal == libc::SIGPROF {
            if handler != 0 {
                sa.sa_sigaction = sigprof_handler as *const () as usize;
            } else {
                sa.sa_sigaction = libc::SIG_DFL;
            }
            sa.sa_mask = blockable_sigset;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
            libc::sigaction(signal, &sa, core::ptr::null_mut());
        } else {
            if handler == 0 || handler == 1 {
                sa.sa_sigaction = if handler != 0 { libc::SIG_IGN } else { libc::SIG_DFL };
                libc::sigaction(signal, &sa, core::ptr::null_mut());
                lisp_sig_handlers[signal as usize] = 0;
                return;
            }
            sa.sa_sigaction = if sigset_member(core::ptr::addr_of!(deferrable_sigset), signal) {
                maybe_now_maybe_later as *const () as usize
            } else {
                interrupt_handle_now_handler as *const () as usize
            };
            sa.sa_mask = blockable_sigset;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART | libc::SA_NODEFER;
            lisp_sig_handlers[signal as usize] = handler;
            libc::sigaction(signal, &sa, core::ptr::null_mut());
        }
    }
}

/// `sigabrt_handler`.
///
/// # Safety
///
/// A signal handler's arguments.
unsafe extern "C" fn sigabrt_handler(
    _signal: c_int,
    _info: *mut c_void,
    context: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        save_context_for_ldb(context);
        lose(b"SIGABRT received.\0");
    }
}

/// `interrupt_init`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interrupt_init() {
    // SAFETY: per the contract; this runs once during startup.
    unsafe {
        sigset_empty(core::ptr::addr_of_mut!(deferrable_sigset));
        sigset_empty(core::ptr::addr_of_mut!(blockable_sigset));
        sigset_empty(core::ptr::addr_of_mut!(gc_sigset));
        sigaddset_deferrable(core::ptr::addr_of_mut!(deferrable_sigset));
        sigaddset_blockable(core::ptr::addr_of_mut!(blockable_sigset));
        sigaddset_gc(core::ptr::addr_of_mut!(gc_sigset));
        sigaddset_deferrable(core::ptr::addr_of_mut!(thread_start_sigset));
        sigset_add(core::ptr::addr_of_mut!(thread_start_sigset), libc::SIGPROF);
        ll_install_handler(libc::SIGABRT, Some(sigabrt_handler));
    }
}

/// The `struct sap` the C builds on the stack for a signal context.
#[repr(C, align(16))]
struct Sap {
    header: Lispobj,
    pointer: *mut c_void,
}

/// `lisp_memory_fault_warning`.
///
/// # Safety
///
/// CONTEXT must be a live signal context; ADDR the fault address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lisp_memory_fault_warning(context: *mut c_void, addr: *mut c_void) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        if !readonly_space_p(addr as usize) {
            let pc = os_context_pc(context) as *mut c_char;
            let code = component_ptr_from_pc(pc);
            let offset = if code.is_null() {
                0
            } else {
                pc as usize - code as usize
            };
            if offset != 0 {
                corruption_warning(
                    c"Memory fault at %p (pc=%p [code %p+0x%X ID 0x%x], fp=%p, sp=%p) tid %d"
                        .as_ptr(),
                    addr,
                    pc,
                    code,
                    offset as c_uint,
                    crate::backtrace::code_serialno(code as *const c_void),
                    os_context_register_addr(context, 5).read() as *mut c_void,
                    os_context_sp_addr(context).read() as *mut c_void,
                    crate::linux_os::sb_GetTID(),
                );
            } else {
                corruption_warning(
                    c"Memory fault at %p (pc=%p, fp=%p, sp=%p) tid %d".as_ptr(),
                    addr,
                    pc,
                    os_context_register_addr(context, 5).read() as *mut c_void,
                    os_context_sp_addr(context).read() as *mut c_void,
                    crate::linux_os::sb_GetTID(),
                );
            }
            if lose_on_corruption_p != 0 || gc_active_p != 0 {
                save_context_for_ldb(context);
            }
            maybe_lose();
        }
    }
}

/// `siginfo_code`.
///
/// # Safety
///
/// INFO must point at a valid siginfo_t.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn siginfo_code(info: *mut libc::siginfo_t) -> c_int {
    debug_assert!(!info.is_null(), "siginfo must be non-null");
    // SAFETY: per the contract.
    unsafe { (*info).si_code }
}

/// `lisp_memory_fault_error`.
///
/// # Safety
///
/// CONTEXT must be a live signal context; ADDR the fault address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lisp_memory_fault_error(context: *mut c_void, addr: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        lisp_memory_fault_warning(context, addr);
        if memory_fault_emulation_trap.is_null() {
            lose(b"memory fault in cold-load\0");
        }
        let mut sp = os_context_sp_addr(context).read() as *mut usize;
        sp = sp.sub(1);
        sp.write(os_context_pc(context));
        sp = sp.sub(1);
        sp.write(addr as usize);
        os_context_sp_addr(context).write(sp as i64);
        set_os_context_pc(context, memory_fault_emulation_trap as usize);
    }
}

/// `handle_memory_fault_emulation_trap`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn handle_memory_fault_emulation_trap(context: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let mut sp = os_context_sp_addr(context).read() as *mut usize;
        let addr = sp.read() as *mut c_void;
        sp = sp.add(1);
        set_os_context_pc(context, sp.read());
        sp = sp.add(1);
        os_context_sp_addr(context).write(sp as i64);
        let thread = sb_current_thread();
        let in_lisp = !foreign_function_call_active(thread);
        if in_lisp {
            fake_foreign_function_call(context);
        }
        libc::pthread_sigmask(
            libc::SIG_SETMASK,
            os_context_sigmask_addr(context).cast(),
            core::ptr::null_mut(),
        );
        let mut context_sap = Sap {
            header: ((1 << 8) | SAP_WIDETAG) as Lispobj,
            pointer: context,
        };
        let context_sap = (&mut context_sap as *mut Sap as usize + OTHER_POINTER_LOWTAG as usize)
            as Lispobj;
        let mut addr_sap = Sap {
            header: ((1 << 8) | SAP_WIDETAG) as Lispobj,
            pointer: addr,
        };
        let addr_sap =
            (&mut addr_sap as *mut Sap as usize + OTHER_POINTER_LOWTAG as usize) as Lispobj;
        crate::funcall::funcall2(
            static_symbol_function(crate::offsets::MEMORY_FAULT_ERROR_FNAME_INDEX),
            context_sap,
            addr_sap,
        );
        if in_lisp {
            undo_fake_foreign_function_call(context);
        }
    }
}

/// `unhandled_trap_error`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
unsafe fn unhandled_trap_error(context: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let mut sap = Sap {
            header: ((1 << 8) | SAP_WIDETAG) as Lispobj,
            pointer: context,
        };
        let context_sap = (&mut sap as *mut Sap as usize + OTHER_POINTER_LOWTAG as usize) as Lispobj;
        fake_foreign_function_call(context);
        libc::pthread_sigmask(
            libc::SIG_SETMASK,
            os_context_sigmask_addr(context).cast(),
            core::ptr::null_mut(),
        );
        crate::funcall::funcall1(
            static_symbol_function(crate::offsets::UNHANDLED_TRAP_ERROR_FNAME_INDEX),
            context_sap,
        );
        lose(b"UNHANDLED-TRAP-ERROR fell through\0");
    }
}

/// `handle_trap`.
///
/// # Safety
///
/// CONTEXT must be a live signal context; TRAP is the trap number.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn handle_trap(context: *mut c_void, trap: c_int) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let trap = if trap >= crate::offsets::TRAP_ERROR as c_int {
            crate::offsets::TRAP_ERROR as c_int
        } else {
            trap
        };
        match trap {
            x if x == crate::offsets::TRAP_PENDING_INTERRUPT as c_int => {
                arch_skip_instruction(context);
                interrupt_handle_pending(context);
            }
            x if x == crate::offsets::TRAP_ERROR as c_int
                || x == crate::offsets::TRAP_CERROR as c_int
                || x == crate::offsets::TRAP_INVALID_ARG_COUNT as c_int
                || x == crate::offsets::TRAP_UNINITIALIZED_LOAD as c_int =>
            {
                interrupt_internal_error(
                    context,
                    x == crate::offsets::TRAP_CERROR as c_int
                        || x == crate::offsets::TRAP_UNINITIALIZED_LOAD as c_int,
                );
            }
            x if x == crate::offsets::TRAP_BREAKPOINT as c_int => arch_handle_breakpoint(context),
            x if x == crate::offsets::TRAP_FUN_END_BREAKPOINT as c_int => {
                arch_handle_fun_end_breakpoint(context)
            }
            x if x == crate::offsets::TRAP_SINGLE_STEP_AROUND as c_int
                || x == crate::offsets::TRAP_SINGLE_STEP_BEFORE as c_int =>
            {
                arch_handle_single_step_trap(context, trap)
            }
            x if x == crate::offsets::TRAP_MEMORY_FAULT_EMULATION as c_int => {
                handle_memory_fault_emulation_trap(context)
            }
            x if x == crate::offsets::TRAP_HALT as c_int => {
                fake_foreign_function_call(context);
                lose(b"%%PRIMITIVE HALT called; the party is over.\0");
            }
            _ => unhandled_trap_error(context),
        }
    }
}

/// `sb_toggle_sigprof`.
///
/// # Safety
///
/// CONTEXT may be null, or must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_toggle_sigprof(context: *mut c_void, block: c_int) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        if context.is_null() {
            let mut sigset = EMPTY_SIGSET;
            let mut old = EMPTY_SIGSET;
            sigset_empty(&mut sigset);
            sigset_add(&mut sigset, libc::SIGPROF);
            libc::pthread_sigmask(
                if block != 0 { libc::SIG_BLOCK } else { libc::SIG_UNBLOCK },
                &sigset,
                &mut old,
            );
            sigset_member(&old, libc::SIGPROF) as c_int
        } else {
            if block != 0 {
                lose(b"GC invariant lost in sb_toggle_sigprof\0");
            }
            let thread = sb_current_thread();
            let free_index = fixnum_value(read_tls(thread, crate::offsets::TLS_FREE_INTERRUPT_CONTEXT_INDEX));
            let context = if free_index > 0 {
                let saved = extra_data(thread)
                    .add(OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS)
                    .cast::<*mut c_void>()
                    .read();
                if saved.is_null() {
                    lose(b"GC invariant lost: null sigcontext\0");
                }
                saved
            } else {
                context
            };
            let mask = os_context_sigmask_addr(context).cast::<SigSet>();
            let was_blocked = sigset_member(mask, libc::SIGPROF);
            if block != 0 {
                sigset_add(mask, libc::SIGPROF);
            } else {
                sigset_delete(mask, libc::SIGPROF);
            }
            was_blocked as c_int
        }
    }
}
