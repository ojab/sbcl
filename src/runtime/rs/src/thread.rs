//! thread.c: making, attaching and retiring Lisp threads.
//!
//! A new Lisp thread gets a struct thread (with its stacks and extra data),
//! a thread instance visible to Lisp, a signal stack, and a pthread that
//! runs new_thread_trampoline.  A foreign thread that calls into Lisp gets
//! attached lazily (callback_wrapper_trampoline) and detached when it
//! returns.  Retired threads are parked on a recycle list so that their
//! struct thread can be reused by the next thread.
//!
//! The x86-64 Linux, threaded, GCSIGNAL build: the other configurations keep
//! the C file.

#![cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    not(lisp_feature_sb_safepoint),
    not(feature = "ldb")
))]
#![allow(non_upper_case_globals)] // the pause-statistics variables keep C's names

use core::ffi::{c_char, c_int, c_long, c_uint, c_void};
use core::mem::MaybeUninit;

use crate::genesis::{
    FUN_POINTER_LOWTAG, INSTANCE_POINTER_LOWTAG, INSTANCE_WIDETAG, LOWTAG_MASK,
    OTHER_POINTER_LOWTAG, SIMPLE_ARRAY_UNSIGNED_BYTE_64_WIDETAG, SIMPLE_VECTOR_WIDETAG,
};
use crate::offsets::{
    OFFSET_ALLOC_REGION__END_ADDR, OFFSET_ALLOC_REGION__FREE_POINTER,
    OFFSET_EXTRA_THREAD_DATA__SPROF_SEM, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_RUNNING_SEM,
    OFFSET_EXTRA_THREAD_DATA__STATE_NOT_STOPPED_SEM, OFFSET_EXTRA_THREAD_DATA__STATE_SEM,
    OFFSET_THREAD__CONTROL_STACK_END, OFFSET_THREAD__CONTROL_STACK_START,
    OFFSET_THREAD__LISP_THREAD, OFFSET_THREAD__MIXED_TLAB, OFFSET_THREAD__NEXT,
    OFFSET_THREAD__OS_ADDRESS, OFFSET_THREAD__OS_THREAD, OFFSET_THREAD__PREV,
    OFFSET_THREAD__SPROF_ENABLE, OFFSET_THREAD_INSTANCE__ALLOC_HISTOGRAM,
    OFFSET_THREAD_INSTANCE__EPHEMERAL_P, OFFSET_THREAD_INSTANCE__INTERRUPTIONS,
    OFFSET_THREAD_INSTANCE__OS_TID, OFFSET_THREAD_INSTANCE__STARTUP_INFO,
    OFFSET_THREAD_INSTANCE__UW_CONTROL_STACK_END, OFFSET_THREAD_INSTANCE__UW_CONTROL_STACK_START,
    OFFSET_THREAD_INSTANCE__UW_OS_THREAD, OFFSET_THREAD_INSTANCE__UW_PRIMITIVE_THREAD,
    OFFSET_THREAD_INSTANCE___NAME, OFFSET_THREAD_INSTANCE___VISIBLE,
    OFFSET_THREAD_INSTANCE__WAITING_FOR,
    OFFSET_THREAD_STATE_WORD__ALIEN_STACK_GUARD_PAGE_PROTECTED,
    OFFSET_THREAD_STATE_WORD__BINDING_STACK_GUARD_PAGE_PROTECTED,
    OFFSET_THREAD_STATE_WORD__USER_THREAD_P, OFFSET_VECTOR__DATA, OFFSET_VECTOR__LENGTH_,
    SIG_STOP_FOR_GC, SIZEOF_EXTRA_THREAD_DATA, SIZEOF_THREAD, SIZEOF_THREAD_INSTANCE, STATE_DEAD,
};
use crate::runtime::SigSet;
use crate::support::{
    Lispobj, gc_assert, header_widetag, lisp_t, lose, lose_str, native_pointer, nil,
};

unsafe extern "C" {
    fn sb_current_thread() -> *mut c_void;
    fn sb_assign_current_thread(thread: *mut c_void);
    fn alloc_thread_struct(memory: *mut c_void, stack_size: c_uint) -> *mut c_void;
    fn free_thread_struct(thread: *mut c_void);
    fn calc_altstack_end(thread: *mut c_void) -> *mut c_void;
    fn arch_os_thread_init(thread: *mut c_void) -> c_int;
    fn arch_os_thread_cleanup(thread: *mut c_void) -> c_int;
    fn block_blockable_signals(old: *mut SigSet);
    fn block_deferrable_signals(old: *mut SigSet);
    fn unblock_gc_stop_signal();
    fn gc_close_thread_regions(thread: *mut c_void, flags: c_int);
    fn collector_alloc_fallback(
        region: *mut c_void,
        nbytes: isize,
        page_type: c_int,
    ) -> *mut c_void;
    fn funcall_alien_callback(a0: Lispobj, a1: Lispobj, a2: Lispobj, thread: *mut c_void);
    fn call_into_lisp_first_time(fun: Lispobj, args: *mut Lispobj, nargs: c_int) -> Lispobj;
    fn reset_thread_control_stack_guard_page(thread: *mut c_void);
    fn reset_thread_alien_stack_guard_page(thread: *mut c_void);
    fn reset_thread_binding_stack_guard_page(thread: *mut c_void);
    static gc_sigset: SigSet;
    static mut thread_control_stack_size: c_uint;
}

/// The thread list's lock, and the locks the recycle list and the GC use.
#[unsafe(no_mangle)]
pub static mut all_threads_lock: libc::pthread_mutex_t = libc::PTHREAD_MUTEX_INITIALIZER;
static mut RECYCLEBIN_LOCK: libc::pthread_mutex_t = libc::PTHREAD_MUTEX_INITIALIZER;
static mut IN_GC_LOCK: libc::pthread_mutex_t = libc::PTHREAD_MUTEX_INITIALIZER;

/// The attributes new Lisp threads are made with; Lisp adjusts the stack
/// size through this object.
#[unsafe(no_mangle)]
pub static mut new_lisp_thread_attr: MaybeUninit<libc::pthread_attr_t> = MaybeUninit::uninit();

/// The GC pause statistics `reset_gc_stats` enables.  C and Lisp refer to
/// these by name, and stop-the-world.c updates them.
#[unsafe(no_mangle)]
pub static mut show_gc_stats: c_int = 0;
#[unsafe(no_mangle)]
pub static mut n_gcs_done: c_int = 0;

/// When the world finished stopping, for the collector's own timing.
#[unsafe(no_mangle)]
pub static mut gc_start_time: libc::timespec = libc::timespec { tv_sec: 0, tv_nsec: 0 };
/// The length of the stop phase of the current collection.
#[unsafe(no_mangle)]
pub static mut stw_elapsed: c_long = 0;
/// The pause statistics `summarize_gc_stats` reports.  A Rust build defines
/// them here; a build that keeps the C thread.c defines them there, and
/// stop-the-world.rs refers to both by these names.
#[unsafe(no_mangle)]
pub static mut stw_min_duration: c_long = c_long::MAX;
#[unsafe(no_mangle)]
pub static mut stw_max_duration: c_long = 0;
#[unsafe(no_mangle)]
pub static mut stw_sum_duration: c_long = 0;
#[unsafe(no_mangle)]
pub static mut gc_min_duration: c_long = c_long::MAX;
#[unsafe(no_mangle)]
pub static mut gc_max_duration: c_long = 0;
#[unsafe(no_mangle)]
pub static mut gc_sum_duration: c_long = 0;

/// The retired threads waiting to be reused.
static mut RECYCLEBIN_THREADS: *mut c_void = core::ptr::null_mut();

/// `init_thread_data`, from thread.h.
#[repr(C)]
struct InitThreadData {
    oldset: SigSet,
}

const _: () = assert!(core::mem::size_of::<InitThreadData>() == 128);

/// The field at OFFSET of BASE.
///
/// # Safety
///
/// BASE + OFFSET must be readable as a word.
unsafe fn field(base: *const c_void, offset: usize) -> Lispobj {
    debug_assert!(!base.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { (base as *const u8).add(offset).cast::<Lispobj>().read_unaligned() }
}

/// The field at OFFSET of BASE, written.
///
/// # Safety
///
/// BASE + OFFSET must be writable as a word.
unsafe fn set_field(base: *mut c_void, offset: usize, value: Lispobj) {
    debug_assert!(!base.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { (base as *mut u8).add(offset).cast::<Lispobj>().write_unaligned(value) }
}

/// `make_lispobj`.
fn make_lispobj(ptr: *const c_void, lowtag: usize) -> Lispobj {
    ptr as Lispobj | lowtag
}

/// ALIGN_UP.
fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

/// `INSTANCE(x)`: the instance a tagged instance pointer refers to.
fn instance(obj: Lispobj) -> *mut c_void {
    (obj - INSTANCE_POINTER_LOWTAG as Lispobj) as *mut c_void
}

/// The thread a thread instance refers to.
///
/// # Safety
///
/// THREAD must be the current thread, in a state where its instance exists.
unsafe fn lisp_thread_instance(thread: *mut c_void) -> *mut c_void {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { instance(field(thread, OFFSET_THREAD__LISP_THREAD)) }
}

/// `link_thread`: put TH at the head of all_threads.
///
/// # Safety
///
/// TH must be a live thread, and all_threads_lock held.
unsafe fn link_thread(th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let all = crate::globals::all_threads;
        if !all.is_null() {
            set_field(all, OFFSET_THREAD__PREV, th as Lispobj);
        }
        set_field(th, OFFSET_THREAD__NEXT, all as Lispobj);
        set_field(th, OFFSET_THREAD__PREV, 0);
        crate::globals::all_threads = th;
    }
}

/// `unlink_thread`.
///
/// # Safety
///
/// TH must be on the list, and all_threads_lock held.
unsafe fn unlink_thread(th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let prev = field(th, OFFSET_THREAD__PREV) as *mut c_void;
        let next = field(th, OFFSET_THREAD__NEXT) as *mut c_void;
        if !prev.is_null() {
            set_field(prev, OFFSET_THREAD__NEXT, next as Lispobj);
        } else {
            crate::globals::all_threads = next;
        }
        if !next.is_null() {
            set_field(next, OFFSET_THREAD__PREV, prev as Lispobj);
        }
    }
}

/// `sb_get_os_thread_id`.
#[unsafe(no_mangle)]
pub extern "C" fn sb_get_os_thread_id() -> c_int {
    // SAFETY: gettid has no preconditions.
    let tid = crate::linux_os::sb_GetTID();
    gc_assert(tid != 0, b"GC invariant lost: thread id\0");
    // The check makes LLVM infer a disjoint (empty) return range for this
    // function, which made release callers treat the return as unreachable.
    // Hide the value from that inference.
    core::hint::black_box(tid)
}

/// `summarize_gc_stats`, registered with atexit.
extern "C" fn summarize_gc_stats() {
    // SAFETY: the statistics are plain globals.
    unsafe {
        if show_gc_stats != 0 && n_gcs_done != 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"\nGC: stw_delay=%ld,%ld,%ld \u{b5}s (min,avg,max) pause=%ld,%ld,%ld \u{b5}s (sum=%ld) over %d GCs\n".as_ptr(),
                stw_min_duration / 1000,
                stw_sum_duration / n_gcs_done as c_long / 1000,
                stw_max_duration / 1000,
                gc_min_duration / 1000,
                gc_sum_duration / n_gcs_done as c_long / 1000,
                gc_max_duration / 1000,
                gc_sum_duration / 1000,
                n_gcs_done,
            );
        }
    }
}

/// `reset_gc_stats`.
#[unsafe(no_mangle)]
pub extern "C" fn reset_gc_stats() {
    // SAFETY: plain globals.
    unsafe {
        stw_min_duration = c_long::MAX;
        stw_max_duration = 0;
        stw_sum_duration = 0;
        gc_min_duration = c_long::MAX;
        gc_max_duration = 0;
        gc_sum_duration = 0;
        n_gcs_done = 0;
        show_gc_stats = 1;
    }
}

/// `asan_lisp_thread_cleanup`.
#[unsafe(no_mangle)]
pub extern "C" fn asan_lisp_thread_cleanup() {
    // SAFETY: the lock is a plain mutex.
    unsafe {
        let _ = libc::pthread_mutex_lock(core::ptr::addr_of_mut!(all_threads_lock));
        let _ = libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(all_threads_lock));
    }
}

/// `gc_general_alloc`, from gencgc-impl.h: the fast path only; the slow
/// path is the collector's.
///
/// # Safety
///
/// REGION must be a thread's alloc region.
unsafe fn gc_general_alloc(region: *mut c_void, nbytes: isize, page_type: c_int) -> *mut c_void {
    debug_assert!(!region.is_null(), "allocation region must be non-null");
    debug_assert!(nbytes >= 0, "allocation size must be non-negative");

    // SAFETY: per the contract.
    unsafe {
        let free = field(region, OFFSET_ALLOC_REGION__FREE_POINTER) as *mut c_void;
        let end = field(region, OFFSET_ALLOC_REGION__END_ADDR) as *mut c_void;
        let new_free = (free as *mut u8).offset(nbytes);
        if new_free <= end as *mut u8 {
            set_field(region, OFFSET_ALLOC_REGION__FREE_POINTER, new_free as Lispobj);
            free
        } else {
            collector_alloc_fallback(region, nbytes, page_type)
        }
    }
}

/// `cons_lisp_thread`: the Lisp-visible thread instance, and its allocation
/// histogram, allocated out of the thread's own mixed region.
///
/// # Safety
///
/// THREAD must be a live thread whose alloc region is usable.
unsafe fn cons_lisp_thread(thread: *mut c_void) -> Lispobj {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let region = (thread as *mut u8).add(OFFSET_THREAD__MIXED_TLAB).cast::<c_void>();
        let nbytes = align_up(SIZEOF_THREAD, 16) as isize;
        let instance = gc_general_alloc(region, nbytes, 3);
        let payload_len = (SIZEOF_THREAD_INSTANCE >> 3) - 1;
        set_field(
            instance,
            0,
            ((payload_len << 10) | INSTANCE_WIDETAG as usize) as Lispobj,
        );
        set_field(instance, OFFSET_THREAD_INSTANCE___NAME, nil());
        set_field(instance, OFFSET_THREAD_INSTANCE__EPHEMERAL_P, nil());
        set_field(instance, OFFSET_THREAD_INSTANCE__UW_PRIMITIVE_THREAD, thread as Lispobj);
        set_field(instance, OFFSET_THREAD_INSTANCE__UW_OS_THREAD, field(thread, OFFSET_THREAD__OS_THREAD));
        set_field(
            instance,
            OFFSET_THREAD_INSTANCE__UW_CONTROL_STACK_START,
            field(thread, OFFSET_THREAD__CONTROL_STACK_START),
        );
        set_field(
            instance,
            OFFSET_THREAD_INSTANCE__UW_CONTROL_STACK_END,
            field(thread, OFFSET_THREAD__CONTROL_STACK_END),
        );
        set_field(instance, OFFSET_THREAD_INSTANCE___VISIBLE, 1 << 1);
        set_field(instance, OFFSET_THREAD_INSTANCE__INTERRUPTIONS, nil());
        set_field(instance, OFFSET_THREAD_INSTANCE__WAITING_FOR, nil());
        set_field(instance, OFFSET_THREAD_INSTANCE__ALLOC_HISTOGRAM, nil());
        let v = gc_general_alloc(region, (2 + 96) * 8, 3);
        set_field(v, 0, SIMPLE_ARRAY_UNSIGNED_BYTE_64_WIDETAG as Lispobj);
        set_field(v, OFFSET_VECTOR__LENGTH_, 96 << 1);
        set_field(
            instance,
            OFFSET_THREAD_INSTANCE__ALLOC_HISTOGRAM,
            make_lispobj(v, OTHER_POINTER_LOWTAG as usize),
        );
        make_lispobj(instance, INSTANCE_POINTER_LOWTAG as usize)
    }
}

/// `os_thread_init`: the thread's signal stack.
///
/// # Safety
///
/// THREAD must be a newly allocated thread.
unsafe fn os_thread_init(thread: *mut c_void) -> c_int {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if arch_os_thread_init(thread) == 0 {
            return 0;
        }
        let base = (thread as *mut u8)
            .add(crate::globals::dynamic_values_bytes as usize)
            .add(align_up(SIZEOF_EXTRA_THREAD_DATA, 8));
        let end = calc_altstack_end(thread) as *mut u8;
        let stack = libc::stack_t {
            ss_sp: base.cast(),
            ss_flags: 0,
            ss_size: end as usize - base as usize,
        };
        if libc::sigaltstack(&stack, core::ptr::null_mut()) < 0 {
            lose_str(
                b"Cannot sigaltstack: %s\0",
                libc::strerror(*libc::__errno_location()),
            );
        }
        1
    }
}

/// `create_main_lisp_thread`: the runtime's first thread.
///
/// # Safety
///
/// Called once at startup, from initialize_lisp.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn create_main_lisp_thread(function: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        let th = alloc_thread_struct(core::ptr::null_mut(), thread_control_stack_size);
        if th.is_null()
            || os_thread_init(th) == 0
            || libc::pthread_attr_init(
                core::ptr::addr_of_mut!(new_lisp_thread_attr).cast(),
            ) != 0
        {
            lose(b"can't create initial thread\0");
        }
        set_field(th, OFFSET_THREAD__SPROF_ENABLE, 1 << 1);
        set_field(th, OFFSET_THREAD__OS_THREAD, libc::pthread_self() as Lispobj);
        sb_assign_current_thread(th);
        link_thread(th);
        set_field(th, OFFSET_THREAD__LISP_THREAD, cons_lisp_thread(th));
        set_field(
            lisp_thread_instance(th),
            OFFSET_THREAD_INSTANCE__OS_TID,
            (sb_get_os_thread_id() as Lispobj) << 1,
        );
        libc::atexit(summarize_gc_stats);
        call_into_lisp_first_time(function, core::ptr::null_mut(), 0);
        unregister_thread(th, core::ptr::null_mut());
    }
}

/// `sb_posix_after_fork`: refresh the tid the instance records.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_posix_after_fork() {
    // SAFETY: the current thread is live after the fork.
    unsafe {
        let th = sb_current_thread();
        set_field(
            lisp_thread_instance(th),
            OFFSET_THREAD_INSTANCE__OS_TID,
            (sb_get_os_thread_id() as Lispobj) << 1,
        );
    }
}

/// `init_new_thread`: install the thread as current, with its signal stack,
/// and put it on the all_threads list.
///
/// # Safety
///
/// TH must be a newly allocated thread; SCRIBBLE may be null.
unsafe fn init_new_thread(th: *mut c_void, _scribble: *mut InitThreadData) {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        sb_assign_current_thread(th);
        if os_thread_init(th) == 0 {
            lose(b"os_thread_init failed\0");
        }
        let rc = libc::pthread_mutex_lock(core::ptr::addr_of_mut!(all_threads_lock));
        gc_assert(rc == 0, b"GC invariant lost: all_threads_lock\0");
        link_thread(th);
        let _ = libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(all_threads_lock));
    }
}

/// `unregister_thread`: retire a thread - after its state goes DEAD, take it
/// off the list and free what it owns.
///
/// # Safety
///
/// TH must be the current thread, and its Lisp side finished.
unsafe fn unregister_thread(th: *mut c_void, _scribble: *mut InitThreadData) {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        block_blockable_signals(core::ptr::null_mut());
        gc_close_thread_regions(th, 1 | 4);
        crate::stop_the_world::set_thread_state(th, STATE_DEAD as c_char, true);
        let rc = libc::pthread_mutex_lock(core::ptr::addr_of_mut!(all_threads_lock));
        gc_assert(rc == 0, b"GC invariant lost: all_threads_lock\0");
        unlink_thread(th);
        let _ = libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(all_threads_lock));
        arch_os_thread_cleanup(th);
        let semaphores = (th as *mut u8).add(crate::globals::dynamic_values_bytes as usize);
        crate::os_common::os_sem_destroy(semaphores.add(OFFSET_EXTRA_THREAD_DATA__SPROF_SEM).cast());
        crate::os_common::os_sem_destroy(semaphores.add(OFFSET_EXTRA_THREAD_DATA__STATE_SEM).cast());
        crate::os_common::os_sem_destroy(
            semaphores.add(OFFSET_EXTRA_THREAD_DATA__STATE_NOT_RUNNING_SEM).cast(),
        );
        crate::os_common::os_sem_destroy(
            semaphores.add(OFFSET_EXTRA_THREAD_DATA__STATE_NOT_STOPPED_SEM).cast(),
        );
        let state = (th as *const u8).add(crate::offsets::OFFSET_THREAD__STATE_WORD);
        if state.read() == 0 {
            reset_thread_control_stack_guard_page(th);
        }
        if state.add(OFFSET_THREAD_STATE_WORD__ALIEN_STACK_GUARD_PAGE_PROTECTED)
            .read()
            == 0
        {
            reset_thread_alien_stack_guard_page(th);
        }
        if state
            .add(OFFSET_THREAD_STATE_WORD__BINDING_STACK_GUARD_PAGE_PROTECTED)
            .read()
            == 0
        {
            reset_thread_binding_stack_guard_page(th);
        }
        sb_assign_current_thread(core::ptr::null_mut());
    }
}

/// `new_thread_trampoline`: a new pthread's entry point.
///
/// # Safety
///
/// ARG must be the struct thread the thread was created with.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn new_thread_trampoline(arg: *mut c_void) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        let th = arg;
        set_field(th, OFFSET_THREAD__OS_THREAD, libc::pthread_self() as Lispobj);
        let lispthread = lisp_thread_instance(th);
        if field(lispthread, OFFSET_THREAD_INSTANCE__EPHEMERAL_P) == lisp_t() {
            *((th as *mut u8).add(
                crate::offsets::OFFSET_THREAD__STATE_WORD
                    + OFFSET_THREAD_STATE_WORD__USER_THREAD_P,
            )) = 0;
        }
        let startup_info = native_pointer(field(lispthread, OFFSET_THREAD_INSTANCE__STARTUP_INFO));
        gc_assert(
            header_widetag(field(startup_info.cast(), 0)) == SIMPLE_VECTOR_WIDETAG,
            b"GC invariant lost: startup info is not a simple vector\0",
        );
        let startfun = field(
            startup_info.add(OFFSET_VECTOR__DATA) as *mut c_void,
            0,
        );
        gc_assert(
            startfun & LOWTAG_MASK as Lispobj == FUN_POINTER_LOWTAG as Lispobj,
            b"GC invariant lost: thread start is not a function\0",
        );
        set_field(
            th,
            OFFSET_THREAD__CONTROL_STACK_END,
            core::ptr::addr_of!(arg) as Lispobj + 8,
        );
        init_new_thread(th, core::ptr::null_mut());
        set_field(
            lispthread,
            OFFSET_THREAD_INSTANCE__OS_TID,
            (sb_get_os_thread_id() as Lispobj) << 1,
        );
        crate::funcall::funcall1(startfun, lispthread as Lispobj);
        unregister_thread(th, core::ptr::null_mut());
        core::ptr::null_mut()
    }
}

/// `sb_set_os_thread_name`: give the OS thread a name, if it fits.
///
/// # Safety
///
/// NAME must point into a Lisp string's data.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_set_os_thread_name(name: *mut c_char) {
    // SAFETY: per the contract.
    unsafe {
        let v = name.sub(OFFSET_VECTOR__DATA);
        let len = (field(v.cast(), OFFSET_VECTOR__LENGTH_) >> 1) as isize;
        if len <= 15 {
            let _ = libc::pthread_setname_np(libc::pthread_self(), name);
        }
    }
}

/// `get_recyclebin_item`: a retired thread's memory, or null.
///
/// # Safety
///
/// Takes the recycle lock, so not from a signal handler.
unsafe fn get_recyclebin_item() -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        let rc = libc::pthread_mutex_lock(core::ptr::addr_of_mut!(RECYCLEBIN_LOCK));
        gc_assert(rc == 0, b"GC invariant lost: recyclebin_lock\0");
        let mut result = core::ptr::null_mut();
        if !RECYCLEBIN_THREADS.is_null() {
            result = RECYCLEBIN_THREADS;
            RECYCLEBIN_THREADS = field(result, OFFSET_THREAD__NEXT) as *mut c_void;
        }
        let _ = libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(RECYCLEBIN_LOCK));
        if !result.is_null() {
            let os_address = field(result, OFFSET_THREAD__OS_ADDRESS) as *mut c_void;
            let binding = field(result, crate::offsets::OFFSET_THREAD__BINDING_STACK_START);
            let stack_size = (binding as *mut u8).offset_from(os_address as *mut u8) as usize;
            if stack_size as u32 != thread_control_stack_size {
                free_thread_struct(result);
                return core::ptr::null_mut();
            }
            return os_address;
        }
        core::ptr::null_mut()
    }
}

/// `put_recyclebin_item`.
///
/// # Safety
///
/// TH must be a retired thread whose memory can be reused.
unsafe fn put_recyclebin_item(th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let rc = libc::pthread_mutex_lock(core::ptr::addr_of_mut!(RECYCLEBIN_LOCK));
        gc_assert(rc == 0, b"GC invariant lost: recyclebin_lock\0");
        set_field(th, OFFSET_THREAD__NEXT, RECYCLEBIN_THREADS as Lispobj);
        RECYCLEBIN_THREADS = th;
        let _ = libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(RECYCLEBIN_LOCK));
    }
}

/// `empty_thread_recyclebin`: free every retired thread's memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn empty_thread_recyclebin() {
    // SAFETY: per the contract.
    unsafe {
        if RECYCLEBIN_THREADS.is_null() {
            return;
        }
        let mut old = MaybeUninit::<SigSet>::uninit();
        block_deferrable_signals(old.as_mut_ptr());
        if libc::pthread_mutex_trylock(core::ptr::addr_of_mut!(RECYCLEBIN_LOCK)) == 0 {
            let mut this = RECYCLEBIN_THREADS;
            while !this.is_null() {
                let next = field(this, OFFSET_THREAD__NEXT) as *mut c_void;
                free_thread_struct(this);
                this = next;
            }
            RECYCLEBIN_THREADS = core::ptr::null_mut();
            let _ = libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(RECYCLEBIN_LOCK));
        }
        libc::pthread_sigmask(libc::SIG_SETMASK, old.as_ptr().cast(), core::ptr::null_mut());
    }
}

/// `attach_os_thread`: give a foreign thread that calls into Lisp a struct
/// thread, reusing a retired one if possible.
///
/// # Safety
///
/// SCRIBBLE must be writable; the caller must be on the foreign thread.
unsafe fn attach_os_thread(scribble: *mut InitThreadData) {
    debug_assert!(!scribble.is_null(), "thread data must be non-null");

    // SAFETY: per the contract.
    unsafe {
        block_deferrable_signals(core::ptr::addr_of_mut!((*scribble).oldset));
        let recycled_memory = get_recyclebin_item();
        let th = alloc_thread_struct(recycled_memory, thread_control_stack_size);
        unblock_gc_stop_signal();
        set_field(th, OFFSET_THREAD__OS_THREAD, libc::pthread_self() as Lispobj);
        let mut attr = MaybeUninit::<libc::pthread_attr_t>::zeroed();
        libc::pthread_attr_init(attr.as_mut_ptr());
        let _ = libc::pthread_getattr_np(libc::pthread_self(), attr.as_mut_ptr());
        let mut stack_addr: *mut c_void = core::ptr::null_mut();
        let mut stack_size: usize = 0;
        let _ = libc::pthread_attr_getstack(attr.as_mut_ptr(), &mut stack_addr, &mut stack_size);
        libc::pthread_attr_destroy(attr.as_mut_ptr());
        set_field(th, OFFSET_THREAD__CONTROL_STACK_START, stack_addr as Lispobj);
        set_field(
            th,
            OFFSET_THREAD__CONTROL_STACK_END,
            stack_addr as Lispobj + stack_size,
        );
        init_new_thread(th, scribble);
    }
}

/// `detach_os_thread`: retire the foreign thread's struct thread.
///
/// # Safety
///
/// SCRIBBLE must be the one attach_os_thread filled in.
unsafe fn detach_os_thread(scribble: *mut InitThreadData) {
    debug_assert!(!scribble.is_null(), "thread data must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let th = sb_current_thread();
        unregister_thread(th, scribble);
        let mut pending = MaybeUninit::<SigSet>::uninit();
        libc::sigpending(pending.as_mut_ptr().cast());
        if libc::sigismember(pending.as_ptr().cast(), SIG_STOP_FOR_GC as c_int) != 0 {
            let mut sig: c_int = 0;
            let rc = libc::sigwait(
                core::ptr::addr_of!(gc_sigset).cast::<libc::sigset_t>(),
                &mut sig,
            );
            gc_assert(
                rc == 0 && sig == SIG_STOP_FOR_GC as c_int,
                b"GC invariant lost: sigwait\0",
            );
        }
        put_recyclebin_item(th);
        libc::pthread_sigmask(
            libc::SIG_SETMASK,
            core::ptr::addr_of!((*scribble).oldset).cast(),
            core::ptr::null_mut(),
        );
    }
}

/// `callback_wrapper_trampoline`: the entry point the alien-callback
/// trampolines jump to; a thread that is not yet known to the runtime gets
/// attached first.
///
/// # Safety
///
/// Called from generated code with the callback's arguments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn callback_wrapper_trampoline(a0: Lispobj, a1: Lispobj, a2: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        let th = sb_current_thread();
        if th.is_null() {
            let mut scribble = MaybeUninit::<InitThreadData>::zeroed();
            attach_os_thread(scribble.as_mut_ptr());
            let cell = crate::coreparse::linkage_space.add(14).read();
            let fun = if cell != 0 { cell - 2 * 8 + 11 } else { 0 };
            crate::funcall::funcall3(fun, a0, a1, a2);
            detach_os_thread(scribble.as_mut_ptr());
            return;
        }
        funcall_alien_callback(a0, a1, a2, th);
    }
}

/// The pthread entry point libc's type wants: a safe function that calls
/// the trampoline.
extern "C" fn pthread_trampoline(arg: *mut c_void) -> *mut c_void {
    // SAFETY: ARG is the struct thread the thread was created with.
    unsafe { new_thread_trampoline(arg) }
}

/// `create_lisp_thread`: start the pthread for a new Lisp thread.
///
/// # Safety
///
/// LISPTHREAD must be a thread instance and ARG its struct thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn create_lisp_thread(lispthread: Lispobj, arg: *mut c_void) -> c_int {
    debug_assert_ne!(lispthread, 0, "thread instance must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let instance = instance(lispthread);
        libc::pthread_create(
            (instance as *mut u8)
                .add(OFFSET_THREAD_INSTANCE__UW_OS_THREAD)
                .cast::<libc::pthread_t>(),
            core::ptr::addr_of!(new_lisp_thread_attr).cast(),
            pthread_trampoline,
            arg,
        )
    }
}

/// `try_acquire_gc_lock`.
#[unsafe(no_mangle)]
pub extern "C" fn try_acquire_gc_lock() -> c_int {
    // SAFETY: a plain mutex.
    unsafe {
        (libc::pthread_mutex_trylock(core::ptr::addr_of_mut!(IN_GC_LOCK)) == 0) as c_int
    }
}

/// `release_gc_lock`.
#[unsafe(no_mangle)]
pub extern "C" fn release_gc_lock() -> c_int {
    // SAFETY: a plain mutex.
    unsafe { (libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(IN_GC_LOCK)) == 0) as c_int }
}

/// `sb_thread_kill`.
///
/// # Safety
///
/// THREAD must be a live pthread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_thread_kill(thread: libc::pthread_t, sig: c_int) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let mut old = MaybeUninit::<SigSet>::uninit();
        block_blockable_signals(old.as_mut_ptr());
        let ret = libc::pthread_kill(thread, sig);
        libc::pthread_sigmask(libc::SIG_SETMASK, old.as_ptr().cast(), core::ptr::null_mut());
        ret
    }
}

/// `thread_yield`.
#[unsafe(no_mangle)]
pub extern "C" fn thread_yield() -> c_int {
    // SAFETY: sched_yield has no preconditions.
    unsafe { libc::sched_yield() }
}
