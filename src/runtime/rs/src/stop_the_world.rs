//! stop-the-world.c: halting every other thread for a GC, and letting it
//! run again.
//!
//! The mechanism is signal-driven (this is the GCSIGNAL build, not the
//! safepoint one): gc_stop_the_world sends SIG_STOP_FOR_GC to each thread,
//! whose handler waits on the semaphores in the thread's extra data until
//! gc_start_the_world changes its state back to RUNNING.  A thread's state
//! is the one byte in state_word; all the transitions happen under the
//! state_sem, and the two gates next to it wake the threads that wait for a
//! transition.
//!
//! The ldb build has no threads to stop and provides these functions as
//! stubs of its own, so this module is compiled only for sbcl.

#![cfg(all(
    lisp_feature_sb_thread,
    not(lisp_feature_sb_safepoint),
    not(feature = "ldb")
))]

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use crate::offsets::{
    OFFSET_EXTRA_THREAD_DATA__INTERRUPT_DATA, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_RUNNING_SEM,
    OFFSET_EXTRA_THREAD_DATA__STATE_NOT_RUNNING_WAITCOUNT,
    OFFSET_EXTRA_THREAD_DATA__STATE_NOT_STOPPED_SEM,
    OFFSET_EXTRA_THREAD_DATA__STATE_NOT_STOPPED_WAITCOUNT, OFFSET_EXTRA_THREAD_DATA__STATE_SEM,
    OFFSET_INTERRUPT_DATA__GC_BLOCKED_DEFERRABLES, OFFSET_INTERRUPT_DATA__PENDING_MASK,
    OFFSET_THREAD__FFCALL_ACTIVE_P, OFFSET_THREAD__NEXT, OFFSET_THREAD__OS_THREAD,
    OFFSET_THREAD__PSEUDO_ATOMIC_BITS, OFFSET_THREAD__STATE_WORD,
    OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED, OFFSET_THREAD_STATE_WORD__STATE,
    REAL_SIGSET_SIZE_BYTES, STATE_DEAD, STATE_RUNNING, STATE_STOPPED, TLS_GC_INHIBIT,
    TLS_GC_PENDING, TLS_STOP_FOR_GC_PENDING,
};
use crate::runtime::SigSet;
use crate::support::{Lispobj, gc_assert, lisp_t, lose, lose_int, lose_str, nil};

unsafe extern "C" {
    fn sb_current_thread() -> *mut c_void;
    static mut all_threads_lock: libc::pthread_mutex_t;
    static dynamic_values_bytes: c_int;
    fn block_blockable_signals(old: *mut SigSet);
    fn maybe_save_gc_mask_and_block_deferrables(context: *mut c_void);
    fn fake_foreign_function_call(context: *mut c_void);
    fn undo_fake_foreign_function_call(context: *mut c_void);
    fn arch_pseudo_atomic_atomic(thread: *mut c_void) -> bool;
    fn arch_set_pseudo_atomic_interrupted(thread: *mut c_void);
    fn scrub_thread_control_stack(thread: *mut c_void);
    fn thread_accrue_stw_time(
        thread: *mut c_void,
        begin: *mut libc::timespec,
        end: *mut libc::timespec,
    );
    fn os_sem_wait(sem: *mut c_void);
    fn os_sem_post(sem: *mut c_void);
}

// The pause statistics that thread.c owns.  A Rust build on x86-64
// defines them in thread.rs; a build that keeps the C thread.c defines
// them there.  gc-stats.h enables the accounting on 64-bit Linux.
#[cfg(all(
    lisp_feature_linux,
    lisp_feature_sb_thread,
    target_pointer_width = "64"
))]
unsafe extern "C" {
    static mut gc_start_time: libc::timespec;
    static mut stw_elapsed: core::ffi::c_long;
    static mut stw_min_duration: core::ffi::c_long;
    static mut stw_max_duration: core::ffi::c_long;
    static mut stw_sum_duration: core::ffi::c_long;
    static mut gc_min_duration: core::ffi::c_long;
    static mut gc_max_duration: core::ffi::c_long;
    static mut gc_sum_duration: core::ffi::c_long;
    static mut n_gcs_done: c_int;
}

/// The address of the field at OFFSET past the thread struct.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn past_thread(thread: *mut c_void, offset: usize) -> *mut u8 {
    // SAFETY: per the contract; the offset is the field's.
    unsafe { (thread as *mut u8).add(offset) }
}

/// `thread_extra_data`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn extra_data(thread: *mut c_void) -> *mut u8 {
    // SAFETY: per the contract; dynamic_values_bytes is set at startup.
    unsafe { (thread as *mut u8).add(*core::ptr::addr_of!(dynamic_values_bytes) as usize) }
}

/// The thread's TLS word whose index is TLS_OFFSET.
///
/// # Safety
///
/// THREAD must be a live thread, and TLS_OFFSET one of the symbol indices.
unsafe fn read_tls(thread: *mut c_void, tls_offset: usize) -> Lispobj {
    // SAFETY: per the contract.
    unsafe { (thread as *const u8).add(tls_offset).cast::<Lispobj>().read() }
}

/// `write_TLS`.
///
/// # Safety
///
/// As for read_tls.
unsafe fn write_tls(thread: *mut c_void, tls_offset: usize, value: Lispobj) {
    // SAFETY: per the contract.
    unsafe { (thread as *mut u8).add(tls_offset).cast::<Lispobj>().write(value) }
}

/// `get_thread_state`: the state byte, read atomically as the C's
/// compare-and-swap does.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn get_thread_state(thread: *mut c_void) -> c_int {
    // SAFETY: per the contract; the byte is the state_word's state field.
    unsafe {
        AtomicU8::from_ptr(
            past_thread(thread, OFFSET_THREAD__STATE_WORD + OFFSET_THREAD_STATE_WORD__STATE),
        )
        .load(Ordering::SeqCst) as c_int
    }
}

/// `thread->state_word.state = state`, done under state_sem as in the C.
///
/// # Safety
///
/// THREAD must be a live thread, and the caller must hold its state_sem.
unsafe fn set_thread_state_byte(thread: *mut c_void, state: c_char) {
    // SAFETY: per the contract.
    unsafe {
        past_thread(thread, OFFSET_THREAD__STATE_WORD + OFFSET_THREAD_STATE_WORD__STATE)
            .write(state as u8)
    }
}

/// `get_pseudo_atomic_atomic`, from pseudo-atomic.h.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn pseudo_atomic_atomic(thread: *mut c_void) -> bool {
    // SAFETY: per the contract.
    unsafe {
        AtomicUsize::from_ptr(
            past_thread(thread, OFFSET_THREAD__PSEUDO_ATOMIC_BITS) as *mut usize,
        )
        .load(Ordering::SeqCst)
            & !1
            != 0
    }
}

/// `clear_pseudo_atomic_interrupted`, from pseudo-atomic.h.
///
/// # Safety
///
/// THREAD must be a live thread, and must not be in a pseudo-atomic.
unsafe fn clear_pseudo_atomic_interrupted(thread: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        if pseudo_atomic_atomic(thread) {
            lose(b"clear_pseudo_atomic_interrupted in pseudo atomic\0");
        }
        AtomicUsize::from_ptr(
            past_thread(thread, OFFSET_THREAD__PSEUDO_ATOMIC_BITS) as *mut usize,
        )
        .fetch_and(!1, Ordering::SeqCst);
    }
}

/// `foreign_function_call_active_p`, from globals.h: on x86-64 that is the
/// ffcall_active_p word, which is true when nonzero.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn foreign_function_call_active(thread: *mut c_void) -> bool {
    // SAFETY: per the contract.
    unsafe {
        (past_thread(thread, OFFSET_THREAD__FFCALL_ACTIVE_P) as *const Lispobj).read() != 0
    }
}

/// The address of the extra data's semaphore at OFFSET.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn semaphore(thread: *mut c_void, offset: usize) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe { extra_data(thread).add(offset).cast() }
}

/// The wait count at OFFSET, in the extra data.
///
/// # Safety
///
/// THREAD must be a live thread, and the caller must hold its state_sem.
unsafe fn waitcount(thread: *mut c_void, offset: usize) -> *mut u32 {
    // SAFETY: per the contract.
    unsafe { extra_data(thread).add(offset).cast() }
}

/// The pointer to the next thread in the all_threads list.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn next_thread(thread: *mut c_void) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe { (past_thread(thread, OFFSET_THREAD__NEXT) as *const *mut c_void).read() }
}

/// `set_thread_state`: move a thread to STATE, waking whoever waits for the
/// transition, with all of it under the thread's state_sem.
///
/// # Safety
///
/// THREAD must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn set_thread_state(
    thread: *mut c_void,
    state: c_char,
    signals_already_blocked: bool,
) {
    debug_assert!(!thread.is_null(), "thread must be non-null");
    // SAFETY: per the contract; the C library's signal calls are safe to make.
    unsafe {
        let mut old = core::mem::MaybeUninit::<SigSet>::uninit();
        if !signals_already_blocked {
            block_blockable_signals(old.as_mut_ptr());
        }
        let state_sem = semaphore(thread, OFFSET_EXTRA_THREAD_DATA__STATE_SEM);
        os_sem_wait(state_sem);
        if past_thread(
            thread,
            OFFSET_THREAD__STATE_WORD + OFFSET_THREAD_STATE_WORD__STATE,
        )
        .read()
            != state as u8
        {
            if state == STATE_STOPPED as c_char || state == STATE_DEAD as c_char {
                let waiters =
                    waitcount(thread, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_RUNNING_WAITCOUNT).read();
                *waitcount(thread, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_RUNNING_WAITCOUNT) = 0;
                let gate = semaphore(thread, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_RUNNING_SEM);
                for _ in 0..waiters {
                    os_sem_post(gate);
                }
            }
            if state == STATE_RUNNING as c_char || state == STATE_DEAD as c_char {
                let waiters =
                    waitcount(thread, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_STOPPED_WAITCOUNT).read();
                *waitcount(thread, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_STOPPED_WAITCOUNT) = 0;
                let gate = semaphore(thread, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_STOPPED_SEM);
                for _ in 0..waiters {
                    os_sem_post(gate);
                }
            }
            set_thread_state_byte(thread, state);
        }
        os_sem_post(state_sem);
        if !signals_already_blocked {
            libc::pthread_sigmask(
                libc::SIG_SETMASK,
                old.as_ptr().cast(),
                core::ptr::null_mut(),
            );
        }
    }
}

/// `thread_wait_until_not`: wait until the thread is in a state other than
/// UNDESIRED, and return what it is now.
///
/// # Safety
///
/// THREAD must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn thread_wait_until_not(
    undesired_state: c_int,
    thread: *mut c_void,
) -> c_int {
    debug_assert!(!thread.is_null(), "thread must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let mut old = core::mem::MaybeUninit::<SigSet>::uninit();
        block_blockable_signals(old.as_mut_ptr());
        loop {
            let state_sem = semaphore(thread, OFFSET_EXTRA_THREAD_DATA__STATE_SEM);
            os_sem_wait(state_sem);
            // The semaphore synchronizes the memory the C comments about.
            let ending_state = get_thread_state(thread);
            let mut wait_sem: *mut c_void = core::ptr::null_mut();
            if ending_state == undesired_state {
                if undesired_state == STATE_RUNNING as c_int {
                    wait_sem = semaphore(thread, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_RUNNING_SEM);
                    let count =
                        waitcount(thread, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_RUNNING_WAITCOUNT);
                    *count += 1;
                } else if undesired_state == STATE_STOPPED as c_int {
                    wait_sem = semaphore(thread, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_STOPPED_SEM);
                    let count =
                        waitcount(thread, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_STOPPED_WAITCOUNT);
                    *count += 1;
                } else {
                    lose_int(b"thread_wait_until_not: invalid argument %d\0", ending_state);
                }
            }
            os_sem_post(state_sem);
            if wait_sem.is_null() {
                libc::pthread_sigmask(
                libc::SIG_SETMASK,
                old.as_ptr().cast(),
                core::ptr::null_mut(),
            );
                return ending_state;
            }
            os_sem_wait(wait_sem);
        }
    }
}

/// `sig_stop_for_gc_handler`: a GC wants the world to stop.  Defer it if the
/// thread cannot stop yet, otherwise enter the stopped state and wait to be
/// let go.
///
/// # Safety
///
/// A signal handler's arguments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sig_stop_for_gc_handler(
    _signal: c_int,
    _info: *mut c_void,
    context: *mut c_void,
) {
    // SAFETY: per the contract; the thread's own state and TLS.
    unsafe {
        let thread = sb_current_thread();

        // Test GC_INHIBIT first, else every pseudo-atomic would trap.
        if read_tls(thread, TLS_GC_INHIBIT) != nil() {
            write_tls(thread, TLS_STOP_FOR_GC_PENDING, lisp_t());
            return;
        } else if arch_pseudo_atomic_atomic(thread) {
            write_tls(thread, TLS_STOP_FOR_GC_PENDING, lisp_t());
            arch_set_pseudo_atomic_interrupted(thread);
            maybe_save_gc_mask_and_block_deferrables(context);
            return;
        }

        if past_thread(
            thread,
            OFFSET_THREAD__STATE_WORD + OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED,
        )
        .read()
            == 0
        {
            crate::os_common::protect_control_stack_return_guard_page(0, thread);
        }

        let was_in_lisp = !foreign_function_call_active(thread);
        if was_in_lisp {
            fake_foreign_function_call(context);
        }

        write_tls(thread, TLS_GC_PENDING, nil());
        write_tls(thread, TLS_STOP_FOR_GC_PENDING, nil());

        // A pseudo-atomic section may have asked for a GC and blocked the
        // deferrables; tidy that up before stopping.
        let interrupt_data = extra_data(thread).add(OFFSET_EXTRA_THREAD_DATA__INTERRUPT_DATA);
        if interrupt_data
            .add(OFFSET_INTERRUPT_DATA__GC_BLOCKED_DEFERRABLES)
            .read()
            != 0
        {
            clear_pseudo_atomic_interrupted(thread);
            let pending_mask = interrupt_data.add(OFFSET_INTERRUPT_DATA__PENDING_MASK);
            libc::memcpy(
                crate::x86_64_linux_os::os_context_sigmask_addr(context).cast(),
                pending_mask.cast(),
                REAL_SIGSET_SIZE_BYTES,
            );
            interrupt_data
                .add(OFFSET_INTERRUPT_DATA__GC_BLOCKED_DEFERRABLES)
                .write(0);
        }

        if get_thread_state(thread) != STATE_RUNNING as c_int {
            lose_int(b"stop_for_gc: bad thread state: %d\0", get_thread_state(thread));
        }

        let mut begin_pause = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut begin_pause);
        set_thread_state(thread, STATE_STOPPED as c_char, false);

        scrub_thread_control_stack(thread);

        let my_state = thread_wait_until_not(STATE_STOPPED as c_int, thread);
        thread_accrue_stw_time(thread, &mut begin_pause, core::ptr::null_mut());

        if past_thread(
            thread,
            OFFSET_THREAD__STATE_WORD + OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED,
        )
        .read()
            == 0
        {
            crate::os_common::protect_control_stack_return_guard_page(1, thread);
        }

        if my_state != STATE_RUNNING as c_int {
            lose_int(b"stop_for_gc: bad state on wakeup: %d\0", my_state);
        }

        if was_in_lisp {
            undo_fake_foreign_function_call(context);
        }
    }
}

/// When the stop-the-world began, for the measurement the C keeps.
static mut STW_BEGIN_REALTIME: libc::timespec = libc::timespec {
    tv_sec: 0,
    tv_nsec: 0,
};
static mut STW_BEGIN_CPUTIME: libc::timespec = libc::timespec {
    tv_sec: 0,
    tv_nsec: 0,
};

/// The os_thread value of a thread, for pthread_kill.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn os_thread_of(thread: *mut c_void) -> libc::pthread_t {
    // SAFETY: per the contract.
    unsafe { (past_thread(thread, OFFSET_THREAD__OS_THREAD) as *const libc::pthread_t).read() }
}

/// `gc_stop_the_world`: signal every other thread to stop, then wait for
/// each one to say it has.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_stop_the_world() {
    // SAFETY: per the contract; runs on the GC's own thread.
    unsafe {
        // The thread doing the stopping does not run the handler on itself;
        // count it as paused from the moment it starts.
        libc::clock_gettime(
            libc::CLOCK_MONOTONIC,
            core::ptr::addr_of_mut!(STW_BEGIN_REALTIME),
        );
        libc::clock_gettime(
            libc::CLOCK_THREAD_CPUTIME_ID,
            core::ptr::addr_of_mut!(STW_BEGIN_CPUTIME),
        );

        let me = sb_current_thread();
        let rc = libc::pthread_mutex_lock(core::ptr::addr_of_mut!(all_threads_lock));
        gc_assert(rc == 0, b"GC invariant lost: all_threads_lock\0");

        // Keep threads from registering with GC while the world is stopped,
        // and send each one the stop signal.  (The C's foreign-call arm is
        // compiled out without NONSTOP_FOREIGN_CALL.)
        let mut th = crate::globals::all_threads;
        while !th.is_null() {
            if th != me {
                gc_assert(os_thread_of(th) != 0, b"GC invariant lost: os_thread\0");
                let state_sem = semaphore(th, OFFSET_EXTRA_THREAD_DATA__STATE_SEM);
                os_sem_wait(state_sem);
                let state = get_thread_state(th);
                if state == STATE_RUNNING as c_int {
                    let rc = libc::pthread_kill(os_thread_of(th), crate::offsets::SIG_STOP_FOR_GC as c_int);
                    if rc != 0 {
                        lose_str(b"cannot suspend thread: \0", libc::strerror(rc));
                    }
                }
                os_sem_post(state_sem);
            }
            th = next_thread(th);
        }
        let mut th = crate::globals::all_threads;
        while !th.is_null() {
            if th != me {
                thread_wait_until_not(STATE_RUNNING as c_int, th);
            }
            th = next_thread(th);
        }

        #[cfg(all(
            lisp_feature_linux,
            lisp_feature_sb_thread,
            target_pointer_width = "64"
        ))]
        {
            // The world is stopped: that ends the stop phase and starts
            // the collector's own time for this cycle.
            let mut stw_end_time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut stw_end_time);
            stw_elapsed = (stw_end_time.tv_sec - STW_BEGIN_REALTIME.tv_sec) * 1_000_000_000
                + (stw_end_time.tv_nsec - STW_BEGIN_REALTIME.tv_nsec);
            gc_start_time = stw_end_time;
        }
    }
}

/// `gc_start_the_world`: put every stopped thread back to running.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_start_the_world() {
    // SAFETY: per the contract; runs on the GC's own thread.
    unsafe {
        #[cfg(all(
            lisp_feature_linux,
            lisp_feature_sb_thread,
            target_pointer_width = "64"
        ))]
        {
            let mut gc_end_time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut gc_end_time);
            let gc_elapsed = (gc_end_time.tv_sec - gc_start_time.tv_sec) * 1_000_000_000
                + (gc_end_time.tv_nsec - gc_start_time.tv_nsec);
            if stw_elapsed < 0 || gc_elapsed < 0 {
                let errmsg = b"GC: Negative times?\n";
                let _ = libc::write(2, errmsg.as_ptr().cast(), errmsg.len());
            } else {
                stw_sum_duration += stw_elapsed;
                if stw_elapsed < stw_min_duration {
                    stw_min_duration = stw_elapsed;
                }
                if stw_elapsed > stw_max_duration {
                    stw_max_duration = stw_elapsed;
                }
                gc_sum_duration += gc_elapsed;
                if gc_elapsed < gc_min_duration {
                    gc_min_duration = gc_elapsed;
                }
                if gc_elapsed > gc_max_duration {
                    gc_max_duration = gc_elapsed;
                }
                n_gcs_done += 1;
            }
        }

        let me = sb_current_thread();
        // A thread created while the world was stopped waits on the
        // all_threads lock, so it cannot appear in the list here.
        let mut th = crate::globals::all_threads;
        while !th.is_null() {
            gc_assert(os_thread_of(th) != 0, b"GC invariant lost: os_thread\0");
            if th != me {
                let state = get_thread_state(th);
                if state != STATE_DEAD as c_int {
                    if state != STATE_STOPPED as c_int {
                        lose_int(b"gc_start_the_world: bad thread state %d\0", state);
                    }
                    set_thread_state(th, STATE_RUNNING as c_char, false);
                }
            }
            th = next_thread(th);
        }

        let rc = libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(all_threads_lock));
        gc_assert(rc == 0, b"GC invariant lost: all_threads_lock\0");
        thread_accrue_stw_time(me, core::ptr::addr_of_mut!(STW_BEGIN_REALTIME), core::ptr::addr_of_mut!(STW_BEGIN_CPUTIME));
    }
}
