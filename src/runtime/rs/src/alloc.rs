//! alloc.c: the allocation slow paths, thread-struct allocator, and the
//! assorted runtime helpers that live beside them.
//!
//! The Lisp allocator's bump path calls alloc()/alloc_list() when a TLAB is
//! exhausted; they forward to gencgc's lisp_alloc with the region selected
//! by the system/user flag.  Code and funinstance allocation serialize on
//! code_allocator_lock.  sync_close_regions closes TLABs, optionally
//! consuming their remainder, and the thread allocator lays out the stacks,
//! TLS area, extra data and altstack as the picture in thread.h shows.
//!
//! This is the threaded x86-64 gencgc build with system TLABs and the
//! relocatable static space; the other configurations keep the C file.

#![cfg(all(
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

use core::ffi::{c_char, c_int, c_long, c_uint, c_void};
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::genesis::{
    CODE_HEADER_WIDETAG, LIST_POINTER_LOWTAG, LOWTAG_MASK, OTHER_POINTER_LOWTAG,
    SIMPLE_VECTOR_WIDETAG,
};
use crate::offsets::{
    LARGE_OBJECT_SIZE, MOVABLE, OFFSET_ALLOC_REGION__END_ADDR, OFFSET_ALLOC_REGION__FREE_POINTER,
    OFFSET_ALLOC_REGION__START_ADDR, OFFSET_CODE__BOXED_SIZE,
    OFFSET_EXTRA_THREAD_DATA__ARENA_SAVEAREA, OFFSET_EXTRA_THREAD_DATA__SPROF_SEM,
    OFFSET_EXTRA_THREAD_DATA__STATE_NOT_RUNNING_SEM, OFFSET_EXTRA_THREAD_DATA__STATE_NOT_STOPPED_SEM,
    OFFSET_EXTRA_THREAD_DATA__STATE_SEM, OFFSET_GENERATION__BYTES_ALLOCATED,
    OFFSET_GENERATION__CUM_SUM_BYTES_ALLOCATED, OFFSET_THREAD__ALIEN_STACK_POINTER,
    OFFSET_THREAD__ALIEN_STACK_START, OFFSET_THREAD__ARENA, OFFSET_THREAD__BINDING_STACK_POINTER,
    OFFSET_THREAD__BINDING_STACK_START, OFFSET_THREAD__BOXED_TLAB, OFFSET_THREAD__CONS_TLAB,
    OFFSET_THREAD__CONTROL_STACK_END, OFFSET_THREAD__CONTROL_STACK_START,
    OFFSET_THREAD__FFCALL_ACTIVE_P, OFFSET_THREAD__MIXED_TLAB, OFFSET_THREAD__NEXT,
    OFFSET_THREAD__NO_TLS_VALUE_MARKER, OFFSET_THREAD__OS_ADDRESS, OFFSET_THREAD__OS_THREAD,
    OFFSET_THREAD__PROFILE_DATA, OFFSET_THREAD__PSEUDO_ATOMIC_BITS, OFFSET_THREAD__SPROF_DATA,
    OFFSET_THREAD__SPROF_ENABLE, OFFSET_THREAD__STATE_WORD, OFFSET_THREAD__STEPPING,
    OFFSET_THREAD__SYMBOL_TLAB, OFFSET_THREAD__SYS_CONS_TLAB, OFFSET_THREAD__SYS_MIXED_TLAB,
    OFFSET_THREAD__THIS, OFFSET_THREAD__TLS_SIZE,
    OFFSET_THREAD_STATE_WORD__ALIEN_STACK_GUARD_PAGE_PROTECTED,
    OFFSET_THREAD_STATE_WORD__BINDING_STACK_GUARD_PAGE_PROTECTED,
    OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED,
    OFFSET_THREAD_STATE_WORD__STATE, OFFSET_THREAD_STATE_WORD__USER_THREAD_P,
    OFFSET_VECTOR__LENGTH_, PAGE_TYPE_CODE, PAGE_TYPE_CONS, PAGE_TYPE_MIXED,
    SIZEOF_ALLOC_REGION, SIZEOF_EXTRA_THREAD_DATA, SIZEOF_GENERATION, SIZEOF_THREAD, STATE_RUNNING,
    THREAD_CSP_PAGE_SIZE, CONS_PAGE_USABLE_BYTES, HEAP_EXHAUSTED_ERROR_FNAME_INDEX,
    TLS_ALLOW_WITH_INTERRUPTS, TLS_CURRENT_CATCH_BLOCK, TLS_CURRENT_UNWIND_PROTECT_BLOCK,
    TLS_FREE_INTERRUPT_CONTEXT_INDEX, TLS_GC_INHIBIT, TLS_GC_PENDING, TLS_GC_PIN_CODE_PAGES,
    TLS_INTERRUPTS_ENABLED, TLS_INTERRUPT_PENDING, TLS_IN_WITHOUT_GCING,
    TLS_PINNED_OBJECTS, TLS_STOP_FOR_GC_PENDING, TLS_UNBLOCK_DEFERRABLES_ON_ENABLING_INTERRUPTS_P,
    TLS_UNWEAKENED_VECTORS,
};
use crate::support::{
    Lispobj, N_WORD_BYTES, WORD_SHIFT, gc_assert, lisp_t, lose, native_pointer, nil, widetag_of,
};

const NO_TLS_VALUE_MARKER: Lispobj = !0;
const LOCK_PAGE_TABLE: c_int = 1;
const LOCK_CODE_ALLOCATOR: c_int = 2;
const CONSUME_REMAINDER: c_int = 4;

#[repr(C)]
pub struct CloseRegionArg {
    pub r: *mut c_void,
    pub type_: c_int,
}

/// `thread_extra_data`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn extra_data(thread: *mut c_void) -> *mut u8 {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { (thread as *mut u8).add(crate::globals::dynamic_values_bytes as usize) }
}

/// Read a word of the thread struct.
///
/// # Safety
///
/// THREAD + OFFSET must be readable.
unsafe fn field(thread: *const c_void, offset: usize) -> Lispobj {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { (thread as *const u8).add(offset).cast::<Lispobj>().read() }
}

/// Write a word of the thread struct.
///
/// # Safety
///
/// THREAD + OFFSET must be writable.
unsafe fn set_field(thread: *mut c_void, offset: usize, value: Lispobj) {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { (thread as *mut u8).add(offset).cast::<Lispobj>().write(value) }
}

/// `write_TLS_index`.
///
/// # Safety
///
/// THREAD must be a live thread, INDEX a TLS byte offset.
unsafe fn write_tls(thread: *mut c_void, index: usize, value: Lispobj) {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { (thread as *mut u8).add(index).cast::<Lispobj>().write(value) }
}

/// `read_TLS`.
///
/// # Safety
///
/// THREAD must be a live thread, INDEX a TLS byte offset.
pub(crate) unsafe fn read_tls(thread: *const c_void, index: usize) -> Lispobj {
    // SAFETY: per the contract.
    unsafe { (thread as *const u8).add(index).cast::<Lispobj>().read() }
}

fn make_lispobj(ptr: *mut c_void, lowtag: usize) -> Lispobj {
    ptr as Lispobj | lowtag
}

fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

fn align_down(value: usize, alignment: usize) -> usize {
    value & !(alignment - 1)
}

unsafe extern "C" {
    fn sb_current_thread() -> *mut c_void;
    fn sb_binding_stack_size() -> usize;
    fn sb_alien_stack_size() -> usize;
    fn sb_alt_stack_size() -> usize;
    fn lisp_alloc(
        flags: c_int,
        region: *mut c_void,
        nbytes: isize,
        page_type: c_int,
        thread: *mut c_void,
    ) -> *mut c_void;
    fn gc_close_region(region: *mut c_void, page_type: c_int);
    fn deposit_filler(from: *mut c_char, to: *mut c_char);
    fn acquire_gc_page_table_lock();
    fn release_gc_page_table_lock();
    fn block_blockable_signals(old: *mut crate::runtime::SigSet);
    fn protect_control_stack_hard_guard_page(protect: c_int, thread: *mut c_void);
    fn protect_control_stack_guard_page(protect: c_int, thread: *mut c_void);
    fn protect_binding_stack_hard_guard_page(protect: c_int, thread: *mut c_void);
    fn protect_binding_stack_guard_page(protect: c_int, thread: *mut c_void);
    fn protect_alien_stack_hard_guard_page(protect: c_int, thread: *mut c_void);
    fn protect_alien_stack_guard_page(protect: c_int, thread: *mut c_void);
    fn os_alloc_gc_space(
        space_id: c_int,
        attributes: c_int,
        addr: *mut u8,
        len: usize,
    ) -> *mut u8;
    fn os_allocate(len: usize) -> *mut u8;
    fn os_deallocate(addr: *mut u8, len: usize);
    fn os_sem_init(sem: *mut c_void, value: c_uint);
    fn gc_gen_report_to_file(filedes: c_int, file: *mut libc::FILE);
    fn do_pending_interrupt();
    fn corruption_warning_and_maybe_lose(fmt: *mut c_char, ...);
    static mut gc_alloc_region: u8;
    static mut generations: u8;
    static mut dynamic_space_size: usize;
    static mut bytes_allocated: usize;
    static mut auto_gc_trigger: usize;
    static mut bytes_consed_between_gcs: usize;
    static mut gc_active_p: u8;
}

/// `code_region`, from gencgc-alloc-region.h: element 3 of the shared
/// allocation regions.
///
/// # Safety
///
/// gencgc is initialized.
unsafe fn code_region() -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        core::ptr::addr_of_mut!(gc_alloc_region)
            .add(3 * SIZEOF_ALLOC_REGION)
            .cast()
    }
}

/// `allocate_hardwired_spaces`.  On x86-64 with the relocatable static space
/// and immobile space every preinit entry is compiled out, so there is
/// nothing to map.
#[unsafe(no_mangle)]
pub extern "C" fn allocate_hardwired_spaces(_hard_failp: bool) -> bool {
    true
}

/// `atomic_bump_static_space_free_ptr`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn atomic_bump_static_space_free_ptr(nbytes: c_int) -> *mut Lispobj {
    debug_assert!(nbytes > 0, "bump size must be positive");

    // SAFETY: per the contract.
    unsafe {
        gc_assert(
            (nbytes & LOWTAG_MASK as c_int) == 0,
            b"GC invariant lost: static space align\0",
        );
        let mut claimed = crate::globals::static_space_free_pointer;
        let limit = crate::globals::static_space_trailer_start;
        let counter = AtomicUsize::from_ptr(
            core::ptr::addr_of_mut!(crate::globals::static_space_free_pointer).cast(),
        );
        loop {
            let new = (claimed as usize).wrapping_add(nbytes as usize) as *mut Lispobj;
            // Fail if space exhausted or bogusly wrapped around.
            if new > limit || new < claimed {
                return core::ptr::null_mut();
            }
            match counter.compare_exchange(
                claimed as usize,
                new as usize,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return claimed,
                Err(old) => claimed = old as *mut Lispobj,
            }
        }
    }
}

/// `simple_vector_p`.
fn simple_vector_p(obj: Lispobj) -> bool {
    (obj & LOWTAG_MASK as Lispobj) == OTHER_POINTER_LOWTAG as Lispobj
        // SAFETY: the lowtag says OBJ points at an object.
        && unsafe { widetag_of(native_pointer(obj)) } == SIMPLE_VECTOR_WIDETAG
}

/// `vector_len` of a tagged vector.
///
/// # Safety
///
/// OBJ must be a simple-vector.
unsafe fn tagged_vector_len(obj: Lispobj) -> isize {
    // SAFETY: per the contract.
    unsafe {
        let v = native_pointer(obj);
        ((v.add(OFFSET_VECTOR__LENGTH_) as *const Lispobj).read() as isize)
            >> crate::genesis::N_FIXNUM_TAG_BITS
    }
}

/// Work space for the deterministic allocation profiler.
#[unsafe(no_mangle)]
pub static mut alloc_profile_buffer: *mut c_void = core::ptr::null_mut();
static mut PROFILE_BUFFER_SIZE: usize = 0;
#[unsafe(no_mangle)]
pub static mut alloc_profile_data: Lispobj = 0;
#[unsafe(no_mangle)]
pub static mut alloc_profiling: c_int = 0;
#[unsafe(no_mangle)]
pub static mut alloc_profiler_lock: libc::pthread_mutex_t = libc::PTHREAD_MUTEX_INITIALIZER;
#[unsafe(no_mangle)]
pub static mut code_allocator_lock: libc::pthread_mutex_t = libc::PTHREAD_MUTEX_INITIALIZER;
#[unsafe(no_mangle)]
pub static mut max_alloc_point_counters: c_uint = 0;
#[unsafe(no_mangle)]
pub static mut close_region_nfillers: c_int = 0;
#[unsafe(no_mangle)]
pub static mut close_region_tot_bytes_wasted: usize = 0;
#[unsafe(no_mangle)]
pub static mut gc_logfile: *mut c_char = core::ptr::null_mut();

/// `mutex_acquire`, asserting success as the C does.
///
/// # Safety
///
/// LOCK must be an initialized mutex.
unsafe fn mutex_acquire(lock: *mut libc::pthread_mutex_t) {
    debug_assert!(!lock.is_null(), "mutex must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let rc = libc::pthread_mutex_lock(lock);
        gc_assert(rc == 0, b"GC invariant lost: mutex_acquire\0");
    }
}

/// `mutex_release`, asserting success.
///
/// # Safety
///
/// LOCK must be an initialized, held mutex.
unsafe fn mutex_release(lock: *mut libc::pthread_mutex_t) {
    debug_assert!(!lock.is_null(), "mutex must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let rc = libc::pthread_mutex_unlock(lock);
        gc_assert(rc == 0, b"GC invariant lost: mutex_release\0");
    }
}

/// `for_each_thread` over all_threads.
///
/// # Safety
///
/// Callers hold all_threads_lock, or the world is stopped.
unsafe fn each_thread(mut f: impl FnMut(*mut c_void)) {
    // SAFETY: per the contract.
    unsafe {
        let mut th = crate::globals::all_threads;
        while !th.is_null() {
            f(th);
            th = field(th, OFFSET_THREAD__NEXT) as *mut c_void;
        }
    }
}

/// `allocation_profiler_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allocation_profiler_start() {
    // SAFETY: per the contract.
    unsafe {
        mutex_acquire(core::ptr::addr_of_mut!(alloc_profiler_lock));
        if alloc_profiling == 0 && simple_vector_p(alloc_profile_data) {
            max_alloc_point_counters = tagged_vector_len(alloc_profile_data) as u32 / 2;
            let size = N_WORD_BYTES * max_alloc_point_counters as usize;
            let mut old_buffer = core::ptr::null_mut();
            if size != PROFILE_BUFFER_SIZE {
                PROFILE_BUFFER_SIZE = size;
                old_buffer = alloc_profile_buffer;
                alloc_profile_buffer = os_allocate(size).cast();
                libc::printf(
                    c"using %d cells (0x%lX bytes) for profile buffer @ %p\n".as_ptr(),
                    max_alloc_point_counters,
                    size as c_long,
                    alloc_profile_buffer,
                );
            }
            alloc_profiling = 1;
            let mut n = 0;
            each_thread(|th| {
                set_field(th, OFFSET_THREAD__PROFILE_DATA, alloc_profile_buffer as Lispobj);
                n += 1;
            });
            libc::printf(
                c"allocation profiler: %d thread%s\n".as_ptr(),
                n,
                if n > 1 {
                    c"s".as_ptr()
                } else {
                    c"".as_ptr()
                },
            );
            if !old_buffer.is_null() {
                libc::printf(c"WARNING: Unsafely changed alloc profile buffer\n".as_ptr());
                os_deallocate(alloc_profile_buffer.cast(), PROFILE_BUFFER_SIZE);
            }
        } else if alloc_profiling != 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"allocation profiler already started\n".as_ptr(),
            );
        } else {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"profile metadata not created\n".as_ptr(),
            );
        }
        mutex_release(core::ptr::addr_of_mut!(alloc_profiler_lock));
        libc::fflush(crate::os_common::sb_stdout());
    }
}

/// `allocation_profiler_stop`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allocation_profiler_stop() {
    // SAFETY: per the contract.
    unsafe {
        mutex_acquire(core::ptr::addr_of_mut!(alloc_profiler_lock));
        if alloc_profiling != 0 {
            alloc_profiling = 0;
            each_thread(|th| set_field(th, OFFSET_THREAD__PROFILE_DATA, 0));
        } else {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"allocation profiler not started\n".as_ptr(),
            );
        }
        mutex_release(core::ptr::addr_of_mut!(alloc_profiler_lock));
    }
}

/// `find_page_index`, from gc.h.
///
/// # Safety
///
/// Reads plain globals.
unsafe fn find_page_index(addr: usize) -> c_int {
    // SAFETY: plain globals.
    unsafe {
        if addr >= crate::globals::DYNAMIC_SPACE_START {
            let index =
                (addr - crate::globals::DYNAMIC_SPACE_START) / crate::genesis::GENCGC_PAGE_BYTES as usize;
            if index < page_table_pages as usize {
                return index as c_int;
            }
        }
        -1
    }
}

unsafe extern "C" {
    static mut page_table_pages: c_int;
}

/// `sync_close_regions`.
///
/// # Safety
///
/// A must point at COUNT close-region arguments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sync_close_regions(
    block_signals: c_int,
    options: c_int,
    a: *mut CloseRegionArg,
    count: c_int,
) {
    debug_assert!(count >= 0, "count must be non-negative");
    debug_assert!(count == 0 || !a.is_null(), "argument array must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let mut savedmask: libc::sigset_t = core::mem::zeroed();
        if block_signals != 0 {
            block_blockable_signals(core::ptr::addr_of_mut!(savedmask).cast());
        }
        if options & LOCK_CODE_ALLOCATOR != 0 {
            mutex_acquire(core::ptr::addr_of_mut!(code_allocator_lock));
        }
        if options & LOCK_PAGE_TABLE != 0 {
            acquire_gc_page_table_lock();
        }
        for i in 0..count {
            let arg = &*a.add(i as usize);
            let p = find_page_index(field(arg.r, OFFSET_ALLOC_REGION__START_ADDR));
            if p < 0 {
                continue;
            }
            if options & CONSUME_REMAINDER != 0 {
                let freeptr = field(arg.r, OFFSET_ALLOC_REGION__FREE_POINTER);
                let new_end = if arg.type_ == PAGE_TYPE_CONS as c_int {
                    align_down(freeptr, crate::genesis::GENCGC_PAGE_BYTES as usize)
                        + CONS_PAGE_USABLE_BYTES
                } else {
                    align_up(freeptr, crate::genesis::GENCGC_PAGE_BYTES as usize)
                };
                deposit_filler(freeptr as *mut c_char, new_end as *mut c_char);
                set_field(arg.r, OFFSET_ALLOC_REGION__FREE_POINTER, new_end);
                close_region_nfillers += 1;
                close_region_tot_bytes_wasted += new_end - freeptr;
            }
            if field(arg.r, OFFSET_ALLOC_REGION__START_ADDR) != 0 {
                gc_close_region(arg.r, arg.type_);
            }
        }
        if options & LOCK_PAGE_TABLE != 0 {
            release_gc_page_table_lock();
        }
        if options & LOCK_CODE_ALLOCATOR != 0 {
            mutex_release(core::ptr::addr_of_mut!(code_allocator_lock));
        }
        if block_signals != 0 {
            libc::pthread_sigmask(
                libc::SIG_SETMASK,
                core::ptr::addr_of!(savedmask),
                core::ptr::null_mut(),
            );
        }
    }
}

#[inline]
unsafe fn close_region(th: *mut c_void, offset: usize, type_: c_int) -> CloseRegionArg {
    debug_assert!(!th.is_null(), "thread must be non-null");

    CloseRegionArg {
        r: unsafe { (th as *mut u8).add(offset).cast() },
        type_,
    }
}

/// `close_current_thread_tlab`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn close_current_thread_tlab() {
    // SAFETY: per the contract.
    unsafe {
        let self_ = sb_current_thread();
        let mut argv = [
            close_region(self_, OFFSET_THREAD__MIXED_TLAB, PAGE_TYPE_MIXED as c_int),
            close_region(self_, OFFSET_THREAD__CONS_TLAB, PAGE_TYPE_CONS as c_int),
            close_region(self_, OFFSET_THREAD__SYS_MIXED_TLAB, PAGE_TYPE_MIXED as c_int),
            close_region(self_, OFFSET_THREAD__SYS_CONS_TLAB, PAGE_TYPE_CONS as c_int),
        ];
        sync_close_regions(1, LOCK_PAGE_TABLE, argv.as_mut_ptr(), argv.len() as c_int);
    }
}

/// `close_code_region`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn close_code_region() {
    // SAFETY: per the contract.
    unsafe {
        let mut argv = [CloseRegionArg {
            r: code_region(),
            type_: PAGE_TYPE_CODE as c_int,
        }];
        sync_close_regions(
            1,
            LOCK_PAGE_TABLE | LOCK_CODE_ALLOCATOR,
            argv.as_mut_ptr(),
            1,
        );
    }
}

/// `gc_close_thread_regions`.
///
/// # Safety
///
/// TH must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_close_thread_regions(th: *mut c_void, locking: c_int) {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let mut argv = [
            close_region(th, OFFSET_THREAD__MIXED_TLAB, PAGE_TYPE_MIXED as c_int),
            close_region(th, OFFSET_THREAD__CONS_TLAB, PAGE_TYPE_CONS as c_int),
            close_region(th, OFFSET_THREAD__SYS_MIXED_TLAB, PAGE_TYPE_MIXED as c_int),
            close_region(th, OFFSET_THREAD__SYS_CONS_TLAB, PAGE_TYPE_CONS as c_int),
        ];
        sync_close_regions(0, locking, argv.as_mut_ptr(), argv.len() as c_int);
    }
}

/// `alloc`.
///
/// # Safety
///
/// Called from the allocation VOPs in Lisp.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alloc(nbytes: isize, sys: c_int) -> *mut Lispobj {
    debug_assert!(nbytes >= 0, "allocation size must be non-negative");

    // SAFETY: per the contract.
    unsafe {
        let self_ = sb_current_thread();
        let region = if sys != 0 {
            (self_ as *mut u8).add(OFFSET_THREAD__SYS_MIXED_TLAB)
        } else {
            (self_ as *mut u8).add(OFFSET_THREAD__MIXED_TLAB)
        };
        let largep = (nbytes >= LARGE_OBJECT_SIZE as isize) as c_int;
        lisp_alloc(largep | sys, region.cast(), nbytes, PAGE_TYPE_MIXED as c_int, self_).cast()
    }
}

/// `alloc_list`.
///
/// # Safety
///
/// Called from the allocation VOPs in Lisp.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alloc_list(nbytes: isize, sys: c_int) -> *mut Lispobj {
    debug_assert!(nbytes >= 0, "allocation size must be non-negative");

    // SAFETY: per the contract.
    unsafe {
        let self_ = sb_current_thread();
        let region = if sys != 0 {
            (self_ as *mut u8).add(OFFSET_THREAD__SYS_CONS_TLAB)
        } else {
            (self_ as *mut u8).add(OFFSET_THREAD__CONS_TLAB)
        };
        lisp_alloc(sys, region.cast(), nbytes, PAGE_TYPE_CONS as c_int, self_).cast()
    }
}

/// `alloc_code_object`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alloc_code_object(total_words: c_uint, boxed: c_uint) -> Lispobj {
    debug_assert!(total_words > 0, "code object must have a header");
    debug_assert!(boxed <= total_words, "boxed words exceed the object");

    // SAFETY: per the contract.
    unsafe {
        let th = sb_current_thread();
        let nbytes = total_words as isize * N_WORD_BYTES as isize;
        mutex_acquire(core::ptr::addr_of_mut!(code_allocator_lock));
        let code = lisp_alloc(
            (nbytes >= LARGE_OBJECT_SIZE as isize) as c_int,
            code_region(),
            nbytes,
            PAGE_TYPE_CODE as c_int,
            th,
        );
        let header = ((total_words as u64) << 32) | CODE_HEADER_WIDETAG as u64;
        (code as *mut u64).write(header);
        mutex_release(core::ptr::addr_of_mut!(code_allocator_lock));

        // GC mustn't see uninitialized data, and the word past the boxed
        // words holds the count of following absolute jump addresses.
        let zero_from = (code as *mut Lispobj).add(2);
        let zero_words = (1u32.wrapping_add(boxed).wrapping_sub(2)) as usize;
        core::ptr::write_bytes(zero_from, 0, zero_words);

        set_field(code, OFFSET_CODE__BOXED_SIZE, boxed as Lispobj * N_WORD_BYTES);
        (code as *mut Lispobj).add(total_words as usize - 1).write(0);
        make_lispobj(code, OTHER_POINTER_LOWTAG as usize)
    }
}

/// `alloc_funinstance`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alloc_funinstance(nbytes: isize) -> Lispobj {
    debug_assert!(nbytes > 0, "funinstance size must be positive");

    // SAFETY: per the contract.
    unsafe {
        let th = sb_current_thread();
        mutex_acquire(core::ptr::addr_of_mut!(code_allocator_lock));
        let mem = lisp_alloc(0, code_region(), nbytes, PAGE_TYPE_CODE as c_int, th);
        mutex_release(core::ptr::addr_of_mut!(code_allocator_lock));
        core::ptr::write_bytes(mem, 0, nbytes as usize);
        mem as Lispobj
    }
}

/// `PREPARE_LIST_ALLOCATION`, in the system-TLAB build.
///
/// # Safety
///
/// SELF must be the current thread.
unsafe fn prepare_list_allocation(
    self_: *mut c_void,
    sys: c_int,
    nbytes: isize,
) -> (*mut c_void, c_int) {
    debug_assert!(!self_.is_null(), "thread must be non-null");
    debug_assert!(nbytes >= 0, "list size must be non-negative");

    // SAFETY: per the contract.
    unsafe {
        let region = if sys != 0 {
            (self_ as *mut u8).add(OFFSET_THREAD__SYS_CONS_TLAB)
        } else {
            (self_ as *mut u8).add(OFFSET_THREAD__CONS_TLAB)
        };
        let arena = field(self_, OFFSET_THREAD__ARENA);
        let mut partial_request: isize = if arena != 0 && sys == 0 {
            nbytes
        } else {
            field(region.cast(), OFFSET_ALLOC_REGION__END_ADDR) as isize
                - field(region.cast(), OFFSET_ALLOC_REGION__FREE_POINTER) as isize
        };
        gc_assert(
            nbytes >= partial_request,
            b"GC invariant lost: list allocation size\0",
        );
        if partial_request == 0 {
            partial_request = CONS_PAGE_USABLE_BYTES as isize;
        }
        (region.cast(), partial_request as c_int)
    }
}

/// `make_list`.
///
/// # Safety
///
/// Called from Lisp with a fixnum element count.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn make_list(nelts: isize, element: Lispobj, sys: c_int) -> Lispobj {
    debug_assert!(nelts >= 0, "element count must be non-negative");

    // SAFETY: per the contract.
    unsafe {
        let self_ = sb_current_thread();
        let mut nbytes = nelts << WORD_SHIFT;
        let (region, mut partial_request) = prepare_list_allocation(self_, sys, nbytes);
        let mut result: Lispobj = 0;
        let mut tail: *mut Lispobj = core::ptr::addr_of_mut!(result);
        loop {
            if nbytes < partial_request as isize {
                partial_request = nbytes as c_int;
            }
            let c = lisp_alloc(sys, region, partial_request as isize, PAGE_TYPE_CONS as c_int, self_);
            if c.is_null() {
                gc_assert(
                    field(self_, OFFSET_THREAD__ARENA) != 0,
                    b"GC invariant lost: cons allocation\0",
                );
                return 0;
            }
            *tail = make_lispobj(c, LIST_POINTER_LOWTAG as usize);
            let ncells = partial_request >> (1 + WORD_SHIFT);
            nbytes -= N_WORD_BYTES as isize * 2 * ncells as isize;
            let mut cell = c as *mut u8;
            let limit = cell.add(ncells as usize * 2 * N_WORD_BYTES);
            while cell < limit {
                (cell as *mut Lispobj).write(element);
                ((cell as *mut Lispobj).add(1)).write(make_lispobj(
                    cell.add(2 * N_WORD_BYTES).cast(),
                    LIST_POINTER_LOWTAG as usize,
                ));
                cell = cell.add(2 * N_WORD_BYTES);
            }
            tail = cell.sub(2 * N_WORD_BYTES).add(N_WORD_BYTES).cast();
            partial_request = CONS_PAGE_USABLE_BYTES as c_int;
            if nbytes == 0 {
                break;
            }
        }
        *tail = nil();
        result
    }
}

/// `listify_rest_arg`.
///
/// # Safety
///
/// CONTEXT points at NELTS words on the control stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn listify_rest_arg(
    nelts: isize,
    mut context: *mut Lispobj,
    sys: c_int,
) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let self_ = sb_current_thread();
        let mut nbytes = nelts << WORD_SHIFT;
        let (region, mut partial_request) = prepare_list_allocation(self_, sys, nbytes);
        let mut result: Lispobj = 0;
        let mut tail: *mut Lispobj = core::ptr::addr_of_mut!(result);
        loop {
            if nbytes < partial_request as isize {
                partial_request = nbytes as c_int;
            }
            let c = lisp_alloc(sys, region, partial_request as isize, PAGE_TYPE_CONS as c_int, self_);
            if c.is_null() {
                gc_assert(
                    field(self_, OFFSET_THREAD__ARENA) != 0,
                    b"GC invariant lost: rest arg allocation\0",
                );
                return 0;
            }
            *tail = make_lispobj(c, LIST_POINTER_LOWTAG as usize);
            let ncells = partial_request >> (1 + WORD_SHIFT);
            nbytes -= N_WORD_BYTES as isize * 2 * ncells as isize;
            let mut cell = c as *mut u8;
            let mut left = ncells;
            while left != 0 {
                (cell as *mut Lispobj).write(*context);
                context = context.sub(1);
                ((cell as *mut Lispobj).add(1)).write(make_lispobj(
                    cell.add(2 * N_WORD_BYTES).cast(),
                    LIST_POINTER_LOWTAG as usize,
                ));
                cell = cell.add(2 * N_WORD_BYTES);
                left -= 1;
            }
            tail = cell.sub(2 * N_WORD_BYTES).add(N_WORD_BYTES).cast();
            partial_request = CONS_PAGE_USABLE_BYTES as c_int;
            if nbytes == 0 {
                break;
            }
        }
        *tail = nil();
        result
    }
}

/// `generation_average_age`.
///
/// # Safety
///
/// Reads the generations array.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn generation_average_age(gen_index: u8) -> f64 {
    // SAFETY: per the contract.
    unsafe {
        let generation = core::ptr::addr_of_mut!(generations)
            .add(gen_index as usize * SIZEOF_GENERATION);
        let bytes =
            (generation.add(OFFSET_GENERATION__BYTES_ALLOCATED) as *const u64).read();
        if bytes == 0 {
            return 0.0;
        }
        let cum = (generation.add(OFFSET_GENERATION__CUM_SUM_BYTES_ALLOCATED) as *const u64)
            .read();
        cum as f64 / bytes as f64
    }
}

/// `write_generation_stats`.
///
/// # Safety
///
/// FILE must be an open stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn write_generation_stats(file: *mut libc::FILE) {
    // SAFETY: per the contract.
    unsafe { gc_gen_report_to_file(-1, file) }
}

/// `log_generation_stats`.
///
/// # Safety
///
/// LOGFILE and HEADER are C strings or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn log_generation_stats(logfile: *mut c_char, header: *mut c_char) {
    // SAFETY: per the contract.
    unsafe {
        if !logfile.is_null() {
            let log = libc::fopen(logfile, c"a".as_ptr());
            if !log.is_null() {
                libc::fprintf(log, c"%s\n".as_ptr(), header);
                write_generation_stats(log);
                libc::fclose(log);
            } else {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c"Could not open gc logfile: %s\n".as_ptr(),
                    logfile,
                );
                libc::fflush(crate::os_common::sb_stderr());
            }
        }
    }
}

/// `print_generation_stats`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn print_generation_stats() {
    // SAFETY: per the contract.
    unsafe { write_generation_stats(crate::os_common::sb_stderr()) }
}

/// `write_heap_exhaustion_report`.
///
/// # Safety
///
/// FILE is an open stream and THREAD may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn write_heap_exhaustion_report(
    file: *mut libc::FILE,
    available: c_long,
    requested: c_long,
    thread: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        libc::fprintf(
            file,
            c"Heap exhausted during %s: %ld bytes available, %ld requested.\n".as_ptr(),
            if gc_active_p != 0 {
                c"garbage collection".as_ptr()
            } else {
                c"allocation".as_ptr()
            },
            available,
            requested,
        );
        write_generation_stats(file);
        libc::fprintf(file, c"GC control variables:\n".as_ptr());
        libc::fprintf(
            file,
            c"   *GC-INHIBIT* = %s\n   *GC-PENDING* = %s\n".as_ptr(),
            if read_tls(thread, TLS_GC_INHIBIT) != nil() {
                c"true".as_ptr()
            } else {
                c"false".as_ptr()
            },
            {
                let pending = read_tls(thread, TLS_GC_PENDING);
                if pending == lisp_t() {
                    c"true".as_ptr()
                } else if pending == nil() {
                    c"false".as_ptr()
                } else {
                    c"in progress".as_ptr()
                }
            },
        );
        libc::fprintf(
            file,
            c"   *STOP-FOR-GC-PENDING* = %s\n".as_ptr(),
            if read_tls(thread, TLS_STOP_FOR_GC_PENDING) != nil() {
                c"true".as_ptr()
            } else {
                c"false".as_ptr()
            },
        );
        libc::fprintf(file, c"Collection trigger variables:\n".as_ptr());
        libc::fprintf(
            file,
            c"   dynamic_space_size = %zd\n   bytes_allocated = %zd\n   auto_gc_trigger = %zd\n   bytes_consed_between_gcs = %zd\n".as_ptr(),
            dynamic_space_size as isize,
            bytes_allocated as isize,
            auto_gc_trigger as isize,
            bytes_consed_between_gcs as isize,
        );
    }
}

/// `report_heap_exhaustion`.
///
/// # Safety
///
/// TH may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn report_heap_exhaustion(
    available: c_long,
    requested: c_long,
    th: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        if !gc_logfile.is_null() {
            let log = libc::fopen(gc_logfile, c"a".as_ptr());
            if !log.is_null() {
                write_heap_exhaustion_report(log, available, requested, th);
                libc::fclose(log);
            } else {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c"Could not open gc logfile: %s\n".as_ptr(),
                    gc_logfile,
                );
                libc::fflush(crate::os_common::sb_stderr());
            }
        }
        write_heap_exhaustion_report(
            crate::os_common::sb_stderr(),
            available,
            requested,
            th,
        );
    }
}

/// `get_pseudo_atomic_atomic`, x86-64.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn get_pseudo_atomic_atomic(thread: *const c_void) -> bool {
    // SAFETY: per the contract.
    unsafe { field(thread, OFFSET_THREAD__PSEUDO_ATOMIC_BITS) & !1 != 0 }
}

/// `clear_pseudo_atomic_atomic`, x86-64.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn clear_pseudo_atomic_atomic(thread: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        AtomicUsize::from_ptr(
            (thread as *mut u8)
                .add(OFFSET_THREAD__PSEUDO_ATOMIC_BITS)
                .cast(),
        )
        .fetch_and(1, Ordering::SeqCst);
    }
}

/// `get_pseudo_atomic_interrupted`, x86-64.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn get_pseudo_atomic_interrupted(thread: *const c_void) -> bool {
    // SAFETY: per the contract.
    unsafe { field(thread, OFFSET_THREAD__PSEUDO_ATOMIC_BITS) & 1 != 0 }
}

/// `gc_heap_exhausted_error_or_lose`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_heap_exhausted_error_or_lose(available: isize, requested: isize) {
    // SAFETY: per the contract.
    unsafe {
        let thread = sb_current_thread();
        report_heap_exhaustion(available as c_long, requested as c_long, thread);
        if gc_active_p != 0 || available == 0 {
            lose(b"Heap exhausted, game over.\0");
        } else {
            release_gc_page_table_lock();
            gc_assert(
                get_pseudo_atomic_atomic(thread),
                b"GC invariant lost: heap exhausted not in PA\0",
            );
            clear_pseudo_atomic_atomic(thread);
            if get_pseudo_atomic_interrupted(thread) {
                do_pending_interrupt();
            }
            if read_tls(thread, TLS_INTERRUPTS_ENABLED) == nil() {
                corruption_warning_and_maybe_lose(
                    c"Signalling HEAP-EXHAUSTED in a WITHOUT-INTERRUPTS.".as_ptr() as *mut c_char,
                );
            }
            crate::funcall::funcall2(
                crate::breakpoint::static_symbol_function(
                    HEAP_EXHAUSTED_ERROR_FNAME_INDEX as u32,
                ),
                available as Lispobj,
                requested as Lispobj,
            );
            lose(b"HEAP-EXHAUSTED-ERROR fell through\0");
        }
    }
}

/// The `THREAD_STRUCT_SIZE` macro.
///
/// # Safety
///
/// The shim accessors are plain constants.
unsafe fn thread_struct_size(control_stack_size: usize) -> usize {
    // SAFETY: per the contract.
    unsafe {
        control_stack_size
            + sb_binding_stack_size()
            + sb_alien_stack_size()
            + THREAD_CSP_PAGE_SIZE
            + crate::globals::dynamic_values_bytes as usize
            + SIZEOF_EXTRA_THREAD_DATA
            + sb_alt_stack_size()
    }
}

/// `alloc_thread_struct`: lay out a thread's stacks, TLS and extra data.
///
/// # Safety
///
/// SPACES is null or a recycled thread region of the requested size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alloc_thread_struct(
    mut spaces: *mut c_void,
    control_stack_size_arg: c_uint,
) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        let page = crate::os_common::os_reported_page_size as usize;
        let control_stack_size = control_stack_size_arg as usize;
        gc_assert(
            control_stack_size & (page - 1) == 0,
            b"GC invariant lost: control stack align\0",
        );
        gc_assert(
            sb_binding_stack_size() & (page - 1) == 0,
            b"GC invariant lost: binding stack align\0",
        );
        gc_assert(
            sb_alien_stack_size() & (page - 1) == 0,
            b"GC invariant lost: alien stack align\0",
        );

        let is_recycled = !spaces.is_null();
        if !is_recycled {
            spaces = os_alloc_gc_space(
                crate::genesis::THREAD_STRUCT_CORE_SPACE_ID as c_int,
                MOVABLE as c_int,
                core::ptr::null_mut(),
                thread_struct_size(control_stack_size),
            )
            .cast();
            if spaces.is_null() {
                return core::ptr::null_mut();
            }
        }

        let csp_page = (spaces as *mut u8)
            .add(control_stack_size + sb_binding_stack_size() + sb_alien_stack_size());
        let th = csp_page.add(THREAD_CSP_PAGE_SIZE) as *mut c_void;

        // Zero the struct and fill the dynamically-assigned TLS cells with
        // the no-value marker.
        core::ptr::write_bytes(th, 0, SIZEOF_THREAD);
        let tls_size = crate::globals::dynamic_values_bytes as usize;
        core::ptr::write_bytes(
            (th as *mut u8).add(SIZEOF_THREAD),
            (NO_TLS_VALUE_MARKER & 0xFF) as u8,
            tls_size - SIZEOF_THREAD,
        );
        set_field(th, OFFSET_THREAD__TLS_SIZE, tls_size);

        set_field(th, OFFSET_THREAD__OS_ADDRESS, spaces as Lispobj);
        set_field(th, OFFSET_THREAD__CONTROL_STACK_START, spaces as Lispobj);
        let binding_start =
            (spaces as *mut u8).add(control_stack_size) as *mut c_void;
        set_field(th, OFFSET_THREAD__BINDING_STACK_START, binding_start as Lispobj);
        set_field(
            th,
            OFFSET_THREAD__CONTROL_STACK_END,
            binding_start as Lispobj,
        );

        if is_recycled
            && libc::madvise(
                spaces,
                csp_page as usize - spaces as usize,
                libc::MADV_DONTNEED,
            ) != 0
        {
            lose(b"madvise failed\0");
        }

        let state_word = (th as *mut u8).add(OFFSET_THREAD__STATE_WORD);
        state_word
            .add(OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED)
            .write(1u8);
        state_word
            .add(OFFSET_THREAD_STATE_WORD__ALIEN_STACK_GUARD_PAGE_PROTECTED)
            .write(1u8);
        state_word
            .add(OFFSET_THREAD_STATE_WORD__BINDING_STACK_GUARD_PAGE_PROTECTED)
            .write(1u8);

        let alien_start =
            (binding_start as *mut u8).add(sb_alien_stack_size()) as *mut c_void;
        set_field(th, OFFSET_THREAD__ALIEN_STACK_START, alien_start as Lispobj);

        if !is_recycled {
            if control_stack_size != 0 {
                protect_control_stack_hard_guard_page(1, th);
                protect_control_stack_guard_page(1, th);
            }
            protect_binding_stack_hard_guard_page(1, th);
            protect_binding_stack_guard_page(1, th);
            protect_alien_stack_hard_guard_page(1, th);
            protect_alien_stack_guard_page(1, th);
        }

        set_field(th, OFFSET_THREAD__BINDING_STACK_POINTER, binding_start as Lispobj);
        set_field(th, OFFSET_THREAD__THIS, th as Lispobj);
        set_field(th, OFFSET_THREAD__OS_THREAD, 0);
        set_field(
            th,
            OFFSET_THREAD__PROFILE_DATA,
            if alloc_profiling != 0 {
                alloc_profile_buffer as Lispobj
            } else {
                0
            },
        );

        let extra = extra_data(th);
        core::ptr::write_bytes(extra, 0, SIZEOF_EXTRA_THREAD_DATA);
        os_sem_init(extra.add(OFFSET_EXTRA_THREAD_DATA__STATE_SEM).cast(), 1);
        os_sem_init(
            extra.add(OFFSET_EXTRA_THREAD_DATA__STATE_NOT_RUNNING_SEM).cast(),
            0,
        );
        os_sem_init(
            extra.add(OFFSET_EXTRA_THREAD_DATA__STATE_NOT_STOPPED_SEM).cast(),
            0,
        );
        os_sem_init(extra.add(OFFSET_EXTRA_THREAD_DATA__SPROF_SEM).cast(), 0);
        set_field(th, OFFSET_THREAD__SPROF_DATA, 0);
        set_field(th, OFFSET_THREAD__SPROF_ENABLE, 0);

        state_word.add(OFFSET_THREAD_STATE_WORD__STATE).write(STATE_RUNNING as u8);
        state_word
            .add(OFFSET_THREAD_STATE_WORD__USER_THREAD_P)
            .write(1u8);

        set_field(
            th,
            OFFSET_THREAD__ALIEN_STACK_POINTER,
            (alien_start as *mut u8).add(sb_alien_stack_size()) as Lispobj,
        );
        set_field(th, OFFSET_THREAD__PSEUDO_ATOMIC_BITS, 0);

        for offset in [
            OFFSET_THREAD__BOXED_TLAB,
            OFFSET_THREAD__CONS_TLAB,
            OFFSET_THREAD__MIXED_TLAB,
            OFFSET_THREAD__SYMBOL_TLAB,
            OFFSET_THREAD__SYS_MIXED_TLAB,
            OFFSET_THREAD__SYS_CONS_TLAB,
        ] {
            let region = (th as *mut u8).add(offset).cast::<c_void>();
            set_field(region, OFFSET_ALLOC_REGION__FREE_POINTER, 0x1000);
            set_field(region, OFFSET_ALLOC_REGION__END_ADDR, 0x1000);
            set_field(region, OFFSET_ALLOC_REGION__START_ADDR, 0);
        }

        set_field(th, OFFSET_THREAD__FFCALL_ACTIVE_P, 0);

        write_tls(th, TLS_FREE_INTERRUPT_CONTEXT_INDEX, 0);
        write_tls(th, TLS_ALLOW_WITH_INTERRUPTS, lisp_t());
        write_tls(
            th,
            TLS_UNBLOCK_DEFERRABLES_ON_ENABLING_INTERRUPTS_P,
            nil(),
        );
        write_tls(th, TLS_INTERRUPTS_ENABLED, lisp_t());
        write_tls(th, TLS_INTERRUPT_PENDING, nil());
        write_tls(th, TLS_IN_WITHOUT_GCING, nil());
        write_tls(th, TLS_GC_INHIBIT, nil());
        write_tls(th, TLS_GC_PENDING, nil());
        write_tls(th, TLS_STOP_FOR_GC_PENDING, nil());
        write_tls(th, TLS_UNWEAKENED_VECTORS, nil());
        write_tls(th, TLS_PINNED_OBJECTS, nil());
        write_tls(th, TLS_GC_PIN_CODE_PAGES, 0);
        write_tls(th, TLS_CURRENT_CATCH_BLOCK, 0);
        write_tls(th, TLS_CURRENT_UNWIND_PROTECT_BLOCK, 0);

        set_field(th, OFFSET_THREAD__NO_TLS_VALUE_MARKER, NO_TLS_VALUE_MARKER);
        set_field(th, OFFSET_THREAD__STEPPING, 0);
        th
    }
}

/// `calc_altstack_end`.
///
/// # Safety
///
/// THREAD must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn calc_altstack_end(thread: *mut c_void) -> *mut c_void {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        (thread as *mut u8)
            .add(crate::globals::dynamic_values_bytes as usize)
            .add(SIZEOF_EXTRA_THREAD_DATA)
            .add(sb_alt_stack_size()) as *mut c_void
    }
}

/// `free_thread_struct`.
///
/// # Safety
///
/// TH must be a thread struct allocated by alloc_thread_struct.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free_thread_struct(th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let extra = extra_data(th);
        let savearea = field(extra.cast(), OFFSET_EXTRA_THREAD_DATA__ARENA_SAVEAREA);
        if savearea != 0 {
            libc::free(savearea as *mut c_void);
        }
        let os_address = field(th, OFFSET_THREAD__OS_ADDRESS);
        os_deallocate(
            os_address as *mut u8,
            calc_altstack_end(th) as usize - os_address,
        );
    }
}

/// `on_altstack_p`.
///
/// # Safety
///
/// TH must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn on_altstack_p(th: *mut c_void, esp: *mut c_void) -> c_int {
    debug_assert!(!th.is_null() && !esp.is_null(), "thread and stack pointer must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let start = (th as *mut u8).add(crate::globals::dynamic_values_bytes as usize);
        let end = start.add(sb_alt_stack_size());
        (start as usize <= esp as usize && (esp as usize) < end as usize) as c_int
    }
}
