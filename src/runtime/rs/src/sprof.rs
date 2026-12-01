//! sprof.c: the statistical profiler's sample store and SIGPROF handler.
//!
//! Each profiled thread owns a bucket array and a growable trace buffer.
//! A sample is a stack trace (or, for the allocation profiler, the frame
//! that overflowed an allocation region); traces are hashed, stabilized
//! from raw PCs to code-serial/offset pairs when the code can move, and
//! stored in a chained hash table.  A per-thread lock in extra_thread_data
//! arbitrates between the signal handler and acquire_sprof_data, using the
//! sprof_sem to wait out a handler that is mid-sample.
//!
//! This is the x86-64, 64-bit, gencgc build; the other frame layouts and
//! the cheneygc page-table test keep the C file.

#![cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational
))]

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use crate::genesis::{GENCGC_PAGE_BYTES, PSEUDO_STATIC_GENERATION};
use crate::offsets::{
    OFFSET_EXTRA_THREAD_DATA__SPROF_LOCK, OFFSET_EXTRA_THREAD_DATA__SPROF_SEM,
    OFFSET_PAGE__GEN, OFFSET_THREAD__CONTROL_STACK_END, OFFSET_THREAD__CONTROL_STACK_START,
    OFFSET_THREAD__SPROF_DATA, OFFSET_THREAD__SPROF_ENABLE, SIZEOF_PAGE,
};
use crate::os_common::os_context_pc;
use crate::support::{Lispobj, gc_assert};
use crate::x86_64_linux_os::{os_context_fp_addr, os_context_sigmask_addr, os_context_sp_addr};

const ELEMENT_SIZE: usize = 8;
const TRACE_BUFFER_LEN: usize = 300;
const MAX_RECORDED_TRACE_LEN: usize = 62;
const N_BUCKETS: usize = 0x10000;
const HASH_MASK: u32 = (N_BUCKETS - 1) as u32;
const CAPACITY_MAX: u32 = 8 * 1024 * 1024;
const INITIAL_FREE_POINTER: u32 = 2;
const TRACE_PREFIX_ELEMENTS: u32 = 2;

const LOCKED_BY_SELF: c_int = 1;
const LOCKED_BY_OTHER: c_int = 2;
const LOCK_CONTENDED: c_int = LOCKED_BY_SELF | LOCKED_BY_OTHER;

/// The 2-element header of a thread's profiling buffer, followed by traces.
#[repr(C)]
struct SprofData {
    buckets: *mut u32,
    free_pointer: u32,
    capacity: u32,
}

/// One stored trace, in the same eight-byte elements as the C.
#[repr(C)]
struct Trace {
    next: u32,
    multiplicity: u32,
    header: u64,
    locs: [u64; TRACE_BUFFER_LEN],
}

/// `trace_len`: the low half of the header.
///
/// # Safety
///
/// TRACE must point at a trace.
unsafe fn trace_len(trace: *const Trace) -> i32 {
    // SAFETY: per the contract.
    unsafe { (*trace).header as i32 }
}

/// `store_trace_header`.
///
/// # Safety
///
/// TRACE must point at a writable trace.
unsafe fn store_trace_header(trace: *mut Trace, hash: u32, len: u32) {
    // SAFETY: per the contract.
    unsafe { (*trace).header = ((hash as u64) << 32) | len as u64 }
}

/// `STORE_PC`.
///
/// # Safety
///
/// TRACE must point at a trace and I must be in its buffer.
unsafe fn store_pc(trace: *mut Trace, i: usize, value: u64) {
    // SAFETY: per the contract.
    unsafe { (*trace).locs[i] = value }
}

/// `STORE_REL_PC`: a code serial number and offset, with bit 63 marking it.
///
/// # Safety
///
/// TRACE must point at a trace and I must be in its buffer.
unsafe fn store_rel_pc(trace: *mut Trace, i: usize, serial: u32, offset: u64) {
    // SAFETY: per the contract.
    unsafe { (*trace).locs[i] = (1u64 << 63) | (offset << 32) | serial as u64 }
}

/// `sprof_data_trace`: element INDEX of DATA, as a trace.
///
/// # Safety
///
/// DATA must be a profiling buffer and INDEX must be in it.
unsafe fn sprof_data_trace(data: *mut SprofData, index: u32) -> *mut Trace {
    // SAFETY: per the contract.
    unsafe { (data as *mut u8).add(index as usize * ELEMENT_SIZE) as *mut Trace }
}

/// `field` of the thread struct.
///
/// # Safety
///
/// THREAD + OFFSET must be readable as a word.
unsafe fn field(thread: *const c_void, offset: usize) -> Lispobj {
    // SAFETY: per the contract.
    unsafe { (thread as *const u8).add(offset).cast::<Lispobj>().read() }
}

/// Write a word of the thread struct.
///
/// # Safety
///
/// THREAD + OFFSET must be writable as a word.
unsafe fn set_field(thread: *mut c_void, offset: usize, value: Lispobj) {
    // SAFETY: per the contract.
    unsafe { (thread as *mut u8).add(offset).cast::<Lispobj>().write(value) }
}

/// `thread_extra_data`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn extra_data(thread: *mut c_void) -> *mut u8 {
    // SAFETY: per the contract.
    unsafe { (thread as *mut u8).add(crate::globals::dynamic_values_bytes as usize) }
}

/// `&SPROF_LOCK(th)`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn sprof_lock(thread: *mut c_void) -> *mut c_int {
    // SAFETY: per the contract.
    unsafe { extra_data(thread).add(OFFSET_EXTRA_THREAD_DATA__SPROF_LOCK).cast() }
}

/// `&extra_thread_data(th)->sprof_sem`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn sprof_sem(thread: *mut c_void) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe { extra_data(thread).add(OFFSET_EXTRA_THREAD_DATA__SPROF_SEM).cast() }
}

/// `in_stack_range`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn in_stack_range(pc: u64, thread: *const c_void) -> bool {
    // SAFETY: per the contract.
    unsafe {
        pc >= field(thread, OFFSET_THREAD__CONTROL_STACK_START) as u64
            && pc < field(thread, OFFSET_THREAD__CONTROL_STACK_END) as u64
    }
}

/// `word_mix`: the WORD-MIX algorithm from src/code/string-hash.
fn word_mix(x: u64, y: u64) -> u64 {
    let mul = 3622009729038463111u64 & u32::MAX as u64;
    let xor = 608948948376289905u64 & u32::MAX as u64;
    let xy = x.wrapping_mul(mul).wrapping_add(y);
    xor ^ xy ^ (xy >> 5)
}

/// `compute_hash`.
fn compute_hash(elements: &[u64], len: usize) -> u32 {
    let mut hash = len as u64;
    for &element in &elements[..len] {
        hash = word_mix(hash, element);
    }
    crate::murmur_hash::murmur3_fmix64(hash) as u32
}

/// `trace_equal`.
///
/// # Safety
///
/// A and B must point at traces.
unsafe fn trace_equal(a: *const Trace, b: *const Trace) -> bool {
    // SAFETY: per the contract.
    unsafe {
        if (*a).header != (*b).header {
            return false;
        }
        let len = trace_len(a) as usize;
        let a_locs = core::slice::from_raw_parts((*a).locs.as_ptr(), len);
        let b_locs = core::slice::from_raw_parts((*b).locs.as_ptr(), len);
        a_locs == b_locs
    }
}

/// `hash_get`.
///
/// # Safety
///
/// DATA must be a profiling buffer and TRACE a trace to compare against.
unsafe fn hash_get(
    data: *mut SprofData,
    trace: *const Trace,
    hash: u32,
) -> *mut u32 {
    // SAFETY: per the contract.
    unsafe {
        let index = (hash & HASH_MASK) as usize;
        let mut entry = *(*data).buckets.add(index);
        while entry != 0 {
            let key = sprof_data_trace(data, entry);
            if trace_equal(key, trace) {
                return core::ptr::addr_of_mut!((*key).multiplicity);
            }
            entry = (*key).next;
        }
        core::ptr::null_mut()
    }
}

/// `hash_insert`.
///
/// # Safety
///
/// DATA must be a profiling buffer with room for TRACE, and TRACE readable.
unsafe fn hash_insert(
    data: *mut SprofData,
    trace: *const Trace,
    hash: u32,
) -> *mut u32 {
    // SAFETY: per the contract.
    unsafe {
        let n_elements = TRACE_PREFIX_ELEMENTS + trace_len(trace) as u32;
        let copy = sprof_data_trace(data, (*data).free_pointer);
        core::ptr::copy_nonoverlapping(
            trace.cast::<u8>(),
            copy.cast::<u8>(),
            n_elements as usize * ELEMENT_SIZE,
        );
        (*copy).multiplicity = 0;
        let index = (hash & HASH_MASK) as usize;
        (*copy).next = *(*data).buckets.add(index);
        *(*data).buckets.add(index) = (*data).free_pointer;
        (*data).free_pointer += n_elements;
        core::ptr::addr_of_mut!((*copy).multiplicity)
    }
}

// The page table globals `find_page_index` reads.
unsafe extern "C" {
    static mut page_table: *mut u8;
    static mut page_table_pages: c_int;
    static mut gc_active_p: u8;
    fn sb_current_thread() -> *mut c_void;
    fn component_ptr_from_pc(pc: *mut c_char) -> *mut Lispobj;
    fn os_allocate(len: usize) -> *mut u8;
    fn os_deallocate(addr: *mut u8, len: usize);
    fn os_sem_wait(sem: *mut c_void);
    fn os_sem_post(sem: *mut c_void);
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
                (addr - crate::globals::DYNAMIC_SPACE_START) / GENCGC_PAGE_BYTES as usize;
            if index < page_table_pages as usize {
                return index as c_int;
            }
        }
        -1
    }
}

/// `unstable_program_counter_p`.
///
/// # Safety
///
/// Reads the page table.
unsafe fn unstable_program_counter_p(addr: u64) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let page = find_page_index(addr as usize);
        page >= 0
            && *page_table.add(page as usize * SIZEOF_PAGE + OFFSET_PAGE__GEN)
                != PSEUDO_STATIC_GENERATION as u8
    }
}

/// `stabilize`: express movable PCs as code serial + offset, in place.
///
/// # Safety
///
/// TRACE must point at a trace with valid locations.
unsafe fn stabilize(trace: *mut Trace) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let len = trace_len(trace);
        let mut changed = false;
        let mut i: i32 = 0;
        while i < len {
            let pc = (*trace).locs[i as usize];
            if unstable_program_counter_p(pc) {
                let code = component_ptr_from_pc(pc as *mut c_char) as *const c_void;
                if !code.is_null() {
                    store_rel_pc(
                        trace,
                        i as usize,
                        crate::backtrace::code_serialno(code),
                        pc - code as u64,
                    );
                    changed = true;
                } else {
                    // Can't have any unstable locations in the result.
                    store_pc(trace, i as usize, u64::MAX);
                }
            }
            i += 1;
        }
        changed
    }
}

/// `gather_trace_from_context`: the PC and rbp chain of a signal context.
///
/// # Safety
///
/// THREAD must be live, CONTEXT a live signal context, and TRACE writable.
unsafe fn gather_trace_from_context(
    thread: *mut c_void,
    context: *mut c_void,
    trace: *mut Trace,
    limit: c_int,
) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let pc = os_context_pc(context) as u64;
        let mut len: c_int = 1;
        store_pc(trace, 0, pc);

        let mut fp = *os_context_fp_addr(context) as *mut u64;
        let sp = *os_context_sp_addr(context) as *mut u64;
        let stack_end = field(thread, OFFSET_THREAD__CONTROL_STACK_END) as u64;

        if fp as usize >= sp as usize && (fp as usize) < stack_end as usize {
            loop {
                let prev_fp = *fp;
                let mut prev_pc = *fp.add(1);
                // If this can't possibly be a valid program counter, change
                // it to the "unknown" value.
                if (prev_pc as i64) < 0 {
                    prev_pc = u64::MAX;
                }
                store_pc(trace, len as usize, prev_pc);
                len += 1;
                if len == limit {
                    break;
                }
                // Ensure the next FP and PC are reasonable.
                if prev_fp <= fp as u64
                    || prev_fp >= stack_end
                    || in_stack_range(prev_pc, thread)
                {
                    break;
                }
                fp = prev_fp as *mut u64;
            }
        }
        len
    }
}

/// `gather_trace_from_frame`: the chain starting at FP.
///
/// # Safety
///
/// THREAD must be live, FP a plausible frame pointer, TRACE writable.
unsafe fn gather_trace_from_frame(
    thread: *mut c_void,
    mut fp: *mut u64,
    trace: *mut Trace,
    limit: c_int,
) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let mut len: c_int = 0;
        let start = field(thread, OFFSET_THREAD__CONTROL_STACK_START) as u64;
        let end = field(thread, OFFSET_THREAD__CONTROL_STACK_END) as u64;
        if fp as usize >= start as usize && (fp as usize) < end as usize {
            loop {
                let prev_fp = *fp;
                let mut prev_pc = *fp.add(1);
                if (prev_pc as i64) < 0 {
                    prev_pc = u64::MAX;
                }
                store_pc(trace, len as usize, prev_pc);
                len += 1;
                if len == limit {
                    break;
                }
                if prev_fp <= fp as u64 || prev_fp >= end || in_stack_range(prev_pc, thread) {
                    break;
                }
                fp = prev_fp as *mut u64;
            }
        }
        len
    }
}

/// `initialize_sprof_data`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn initialize_sprof_data(thread: *mut c_void) -> *mut SprofData {
    // SAFETY: per the contract.
    unsafe {
        let buckets = os_allocate(N_BUCKETS * core::mem::size_of::<u32>());
        if buckets.is_null() {
            return core::ptr::null_mut();
        }
        let capacity: u32 = 128 * 1024;
        let data = os_allocate(capacity as usize * ELEMENT_SIZE) as *mut SprofData;
        if data.is_null() {
            os_deallocate(buckets, N_BUCKETS * core::mem::size_of::<u32>());
            return core::ptr::null_mut();
        }
        (*data).capacity = capacity;
        (*data).free_pointer = INITIAL_FREE_POINTER;
        (*data).buckets = buckets.cast();
        set_field(thread, OFFSET_THREAD__SPROF_DATA, data as Lispobj);
        data
    }
}

/// `enlarge_buffer`.
///
/// # Safety
///
/// CURRENT must be a profiling buffer.
unsafe fn enlarge_buffer(current: *mut SprofData, new_capacity: u32) -> *mut SprofData {
    // SAFETY: per the contract.
    unsafe {
        let new_buffer = os_allocate(new_capacity as usize * ELEMENT_SIZE) as *mut SprofData;
        core::ptr::copy_nonoverlapping(
            current.cast::<u8>(),
            new_buffer.cast::<u8>(),
            (*current).free_pointer as usize * ELEMENT_SIZE,
        );
        os_deallocate(
            current.cast(),
            (*current).capacity as usize * ELEMENT_SIZE,
        );
        (*new_buffer).capacity = new_capacity;
        new_buffer
    }
}

/// `RELEASE_LOCK`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn release_lock(thread: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let lock = AtomicI32::from_ptr(sprof_lock(thread));
        let old = lock
            .compare_exchange(LOCKED_BY_SELF, 0, Ordering::SeqCst, Ordering::SeqCst)
            .unwrap_or_else(|old| old);
        if old == LOCK_CONTENDED {
            let old = lock
                .compare_exchange(
                    LOCK_CONTENDED,
                    LOCKED_BY_OTHER,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .unwrap_or_else(|old| old);
            gc_assert(old == LOCK_CONTENDED, b"GC invariant lost: sprof lock\0");
            os_sem_post(sprof_sem(thread));
        }
    }
}

/// `sb_sprof_trace_ct` and its limit; Lisp sets the limit.
#[unsafe(no_mangle)]
pub static mut sb_sprof_trace_ct: c_int = 0;
#[unsafe(no_mangle)]
pub static mut sb_sprof_trace_ct_max: c_int = 0;

/// `collect_backtrace`.
///
/// # Safety
///
/// THREAD must be a live thread; CONTEXT_OR_FP is a signal context if
/// CONTEXTP, else a frame pointer.
unsafe fn collect_backtrace(
    thread: *mut c_void,
    contextp: bool,
    context_or_fp: *mut c_void,
) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let trace_ct = AtomicI32::from_ptr(core::ptr::addr_of_mut!(sb_sprof_trace_ct));
        let old = trace_ct.fetch_add(1, Ordering::SeqCst);
        if old >= sb_sprof_trace_ct_max {
            trace_ct.fetch_sub(1, Ordering::SeqCst);
            return -1; // sample limit exceeded
        }

        let mut trace = core::mem::MaybeUninit::<Trace>::zeroed();
        let trace = trace.as_mut_ptr();
        let mut len = if contextp {
            gather_trace_from_context(thread, context_or_fp, trace, TRACE_BUFFER_LEN as c_int)
        } else {
            gather_trace_from_frame(
                thread,
                context_or_fp as *mut u64,
                trace,
                TRACE_BUFFER_LEN as c_int,
            )
        };
        if len < 1 {
            return len;
        }
        if len as usize > MAX_RECORDED_TRACE_LEN {
            // "hot_end ... elision_marker ... cold_end"
            let midpoint = MAX_RECORDED_TRACE_LEN / 2;
            let suffix = midpoint - 1;
            store_pc(trace, midpoint, u64::MAX);
            core::ptr::copy(
                (*trace).locs.as_ptr().add(len as usize - suffix),
                (*trace).locs.as_mut_ptr().add(midpoint + 1),
                suffix,
            );
            len = MAX_RECORDED_TRACE_LEN as c_int;
        }

        let mut hash = compute_hash(&(*trace).locs, len as usize);
        store_trace_header(trace, hash, len as u32);

        // Try to acquire the lock.
        if AtomicI32::from_ptr(sprof_lock(thread))
            .compare_exchange(0, LOCKED_BY_SELF, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return -2; // already locked
        }

        let mut data = field(thread, OFFSET_THREAD__SPROF_DATA) as *mut SprofData;
        if data.is_null() {
            data = initialize_sprof_data(thread);
        }
        debug_assert!(!data.is_null(), "sprof data allocation failed");

        let mut pcount = hash_get(data, trace, hash);
        if pcount.is_null() {
            if stabilize(trace) {
                hash = compute_hash(&(*trace).locs, len as usize);
                store_trace_header(trace, hash, len as u32);
                pcount = hash_get(data, trace, hash);
            }
            if pcount.is_null() {
                let n_elements = TRACE_PREFIX_ELEMENTS + len as u32;
                let capacity = (*data).capacity;
                if (*data).free_pointer + n_elements > capacity {
                    if capacity == CAPACITY_MAX {
                        return 0;
                    }
                    // Prefer dropping the sample to making more system calls
                    // while a reader waits.
                    if AtomicI32::from_ptr(sprof_lock(thread)).load(Ordering::SeqCst)
                        & LOCKED_BY_OTHER
                        != 0
                    {
                        return 0;
                    }
                    data = enlarge_buffer(data, 2 * capacity);
                    set_field(thread, OFFSET_THREAD__SPROF_DATA, data as Lispobj);
                }
                pcount = hash_insert(data, trace, hash);
            }
        }
        *pcount = (*pcount).wrapping_add(1);
        1
    }
}

/// `diagnose_failure`: disable a thread's sampler at the memory limit.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn diagnose_failure(thread: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let data = field(thread, OFFSET_THREAD__SPROF_DATA) as *const SprofData;
        if !data.is_null() && (*data).capacity == CAPACITY_MAX {
            set_field(thread, OFFSET_THREAD__SPROF_ENABLE, 0);
            let mut msg = [0 as c_char; 100];
            let n = libc::snprintf(
                msg.as_mut_ptr(),
                msg.len(),
                c"WARNING: pthread %p disabled sprof sampler to limit memory use\n".as_ptr(),
                libc::pthread_self() as *mut c_void,
            );
            if n > 0 {
                libc::write(2, msg.as_ptr().cast(), n as usize);
            }
        }
    }
}

/// `record_backtrace_from_context`.
///
/// # Safety
///
/// CONTEXT must be a live signal context and THREAD a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn record_backtrace_from_context(
    context: *mut c_void,
    thread: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        let success = collect_backtrace(thread, true, context) == 1;
        release_lock(thread);
        if !success {
            diagnose_failure(thread);
        }
    }
}

/// `sigprof_handler`: the SIGPROF handler.
///
/// # Safety
///
/// Called from a signal handler with a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigprof_handler(
    sig: c_int,
    _info: *mut c_void,
    context: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        if gc_active_p != 0 {
            return; // no mem barrier needed to read this
        }
        let saved_errno = *libc::__errno_location();
        let thread = sb_current_thread();
        // We can only profile Lisp threads.
        if !thread.is_null() {
            if field(thread, OFFSET_THREAD__SPROF_ENABLE) != 0 {
                record_backtrace_from_context(context, thread);
            } else {
                // Block further signals on return from the handler.
                libc::sigaddset(os_context_sigmask_addr(context).cast(), sig);
            }
        }
        *libc::__errno_location() = saved_errno;
    }
}

/// `allocator_record_backtrace`: a sample taken when an allocation region
/// overflows, rather than from a signal.
///
/// # Safety
///
/// FRAME_PTR must be a plausible frame pointer and THREAD a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allocator_record_backtrace(
    frame_ptr: *mut c_void,
    thread: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        let success = collect_backtrace(thread, false, frame_ptr) == 1;
        release_lock(thread);
        if !success {
            diagnose_failure(thread);
        }
    }
}

/// `acquire_sprof_data`: take a thread's buffer, waiting out a sample in
/// progress, and return it (or null).
///
/// # Safety
///
/// THREAD must be a live thread, and the caller must hold its TLS lock.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn acquire_sprof_data(thread: *mut c_void) -> usize {
    // SAFETY: per the contract.
    unsafe {
        let lock = AtomicI32::from_ptr(sprof_lock(thread));
        let old = lock.fetch_or(LOCKED_BY_OTHER, Ordering::SeqCst);
        if old != 0 {
            gc_assert(old == LOCKED_BY_SELF, b"GC invariant lost: sprof lock bits\0");
            // A profiled thread posts when its handler observes both bits.
            os_sem_wait(sprof_sem(thread));
            gc_assert(
                lock.load(Ordering::SeqCst) == LOCKED_BY_OTHER,
                b"GC invariant lost: sprof lock wait\0",
            );
        }
        let data_slot = (thread as *mut u8)
            .add(OFFSET_THREAD__SPROF_DATA)
            .cast::<usize>();
        let retval = AtomicUsize::from_ptr(data_slot).load(Ordering::SeqCst);
        if retval != 0 {
            AtomicUsize::from_ptr(data_slot).store(0, Ordering::SeqCst);
        }
        lock.fetch_and(0, Ordering::SeqCst);
        retval
    }
}
