//! arena.c: arenas, the malloc'd regions outside the GC's spaces.
//!
//! An arena is a chain of memory blocks whose objects the GC treats as roots.
//! Allocation claims subranges of the current block with a CAS on its free
//! pointer; when a block is full, Lisp is asked to grow the arena (the tiny
//! lock stays held while it decides).  The liveness and stray-pointer tools
//! mark the arena, trace from the stacks, and turn unreachable objects into
//! fillers.
//!
//! This is the Linux x86-64 GENCGC build with the tiny futex lock; other
//! configurations and the mark-region collector keep the C file.

#![cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational,
    lisp_feature_immobile_space,
    lisp_feature_sb_futex,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_mark_region_gc)
))]

use core::ffi::{c_char, c_int, c_long, c_ulong, c_void};
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use crate::genesis::{
    FILLER_WIDETAG, INSTANCE_LENGTH_SHIFT, INSTANCE_POINTER_LOWTAG, INSTANCE_WIDETAG,
    LOWTAG_MASK, SIMPLE_BASE_STRING_WIDETAG, WEAK_POINTER_WIDETAG,
};
use crate::hopscotch::{HOPSCOTCH_HASH_FUN_DEFAULT, HopscotchTable};
use crate::offsets::{
    FREE_TLS_INDEX_VALUE_OFFSET,
    OFFSET_ALLOC_REGION__END_ADDR, OFFSET_ALLOC_REGION__FREE_POINTER,
    OFFSET_ALLOC_REGION__START_ADDR, OFFSET_ARENA__HIDDEN, OFFSET_ARENA__LINK,
    OFFSET_ARENA__USERDATA, OFFSET_ARENA__UW_BYTES_WASTED, OFFSET_ARENA__UW_CURRENT_BLOCK,
    OFFSET_ARENA__UW_FIRST_BLOCK, OFFSET_ARENA__UW_GROWTH_AMOUNT, OFFSET_ARENA__UW_HUGE_OBJECTS,
    OFFSET_ARENA__UW_LENGTH,
    OFFSET_ARENA__UW_ORIGINAL_SIZE,
    OFFSET_EXTRA_THREAD_DATA__CONS_PAGE_HINT, OFFSET_EXTRA_THREAD_DATA__MIXED_PAGE_HINT,
    OFFSET_HASH_TABLE__NEXT_WEAK_HASH_TABLE, OFFSET_THREAD__ARENA, OFFSET_THREAD__BINDING_STACK_POINTER,
    OFFSET_THREAD__BINDING_STACK_START, OFFSET_THREAD__CONS_TLAB,
    OFFSET_THREAD__CONTROL_STACK_END, OFFSET_THREAD__CONTROL_STACK_START,
    OFFSET_THREAD__LISP_THREAD, OFFSET_THREAD__MIXED_TLAB, OFFSET_THREAD__NEXT,
    OFFSET_THREAD__STATE_WORD, OFFSET_THREAD_STATE_WORD__STATE, OFFSET_VECTOR__DATA,
    REG_SP, SIZEOF_ALLOC_REGION, SIZEOF_ARENA, WEAK_VECTOR_VISITED_BIT,
};
use crate::support::{
    Lispobj, N_WORD_BITS, N_WORD_BYTES, WORD_SHIFT, gc_assert, header_widetag, is_cons_half,
    is_lisp_pointer, lisp_t, lose, native_pointer, nil, object_size, widetag_of,
};
use crate::x86_64_linux_os::{os_context_register_addr, visit_context_registers};

const CHUNK_ALIGN: usize = 4096;
const ARENA_MEMBLK_SIZE: usize = 40;
const WEAK_POINTER_CHAIN_END: Lispobj = 1;
const WORD_BITS: usize = N_WORD_BITS as usize;

#[repr(C)]
struct ArenaMemblk {
    freeptr: *mut u8,
    limit: *mut u8,
    next: *mut ArenaMemblk,
    allocator_base: *mut u8,
    markbits: *mut usize,
}

const _: () = assert!(core::mem::size_of::<ArenaMemblk>() == ARENA_MEMBLK_SIZE);
const _: () = assert!(SIZEOF_ARENA == 128);

unsafe extern "C" {
    fn sb_current_thread() -> *mut c_void;
    fn acquire_gc_page_table_lock();
    fn release_gc_page_table_lock();
    fn gc_close_region(region: *mut c_void, page_type: c_int);
    fn gc_close_thread_regions(thread: *mut c_void, locking: c_int);
    fn heap_scavenge(start: *mut Lispobj, end: *mut Lispobj);
    fn os_allocate(len: usize) -> *mut u8;
    fn os_deallocate(addr: *mut u8, len: usize);
    fn futex_wait(lock: *mut c_int, val: c_int, sec: c_long, usec: c_ulong) -> c_int;
    fn futex_wake(lock: *mut c_int, n: c_int) -> c_int;
    fn futex_wait_allowing_gc(lock: *mut c_int, val: c_int) -> c_int;
    fn prepare_for_full_mark_phase();
    fn execute_full_mark_phase();
    fn dispose_markbits();
    fn gc_set_traced_arena(arena: *mut c_void);
    fn gc_trace_from_specified_roots(roots: *mut HopscotchTable);
    fn gc_dispose_private_pages();
    fn dynamic_space_obj_from_ambiguous_ptr(word: *mut c_void, page: c_int) -> Lispobj;
    fn immobile_space_obj_from_ambiguous_ptr(addr: *mut c_void, match_gen: c_int) -> Lispobj;
    static mut stray_pointer_detector_fn: Option<unsafe extern "C" fn(Lispobj) -> c_int>;
    static mut stray_pointer_source_obj: Lispobj;
    static mut weak_hash_tables: *mut c_void;
    static mut weak_pointer_chain: *mut c_void;
    static mut weak_vectors: *mut c_void;
    static mut weak_objects: HopscotchTable;
    fn gc_stop_the_world();
    fn gc_start_the_world();
    fn lisp_memory_fault_error(context: *mut c_void, addr: *mut c_void);
    static mut from_space: c_char;
    static mut gencgc_verbose: c_int;
    static mut gc_alloc_region: u8;
    static scavtab: [unsafe extern "C" fn(*mut Lispobj, Lispobj) -> isize; 256];
    static mut widetag_lowtag: [u8; 256];
    static mut page_table_pages: c_int;
}

/// `ARENA(x)`.
fn arena_of(tagged: Lispobj) -> *mut c_void {
    (tagged - INSTANCE_POINTER_LOWTAG as Lispobj) as *mut c_void
}

/// `arena_word`.
///
/// # Safety
///
/// A + OFFSET must be readable.
unsafe fn arena_word(a: *const c_void, offset: usize) -> Lispobj {
    debug_assert!(!a.is_null(), "arena must be non-null");

    // SAFETY: per the contract.
    unsafe { (a as *const u8).add(offset).cast::<Lispobj>().read_unaligned() }
}

/// `set_arena_word`.
///
/// # Safety
///
/// A + OFFSET must be writable.
unsafe fn set_arena_word(a: *mut c_void, offset: usize, value: Lispobj) {
    debug_assert!(!a.is_null(), "arena must be non-null");

    // SAFETY: per the contract.
    unsafe { (a as *mut u8).add(offset).cast::<Lispobj>().write_unaligned(value) }
}

/// `arena_mutex`.
unsafe fn arena_mutex(a: *mut c_void) -> *mut AtomicI32 {
    debug_assert!(!a.is_null(), "arena must be non-null");

    // SAFETY: the mutex follows the arena struct, aligned to 16.
    unsafe { (a as *mut u8).add(ALIGN_UP_SIZEOF_ARENA).cast() }
}

const ALIGN_UP_SIZEOF_ARENA: usize = (SIZEOF_ARENA + 15) & !15;

/// `ALIGN_UP`.
fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

/// `ALIGN_DOWN`.
fn align_down(value: usize, alignment: usize) -> usize {
    value & !(alignment - 1)
}

/// `cmpxchg` from tiny-lock.h.
unsafe fn cmpxchg(l: *mut AtomicI32, old: c_int, new: c_int) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        match (*l).compare_exchange_weak(old, new, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => old,
            Err(actual) => actual,
        }
    }
}

/// `acquire_lock`.
///
/// # Safety
///
/// The arena lock must be initialized.
unsafe fn acquire_lock(a: *mut c_void) {
    debug_assert!(!a.is_null(), "arena must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let l = arena_mutex(a);
        let mut c = cmpxchg(l, 0, 1);
        if c != 0 {
            loop {
                if c == 2 || cmpxchg(l, 1, 2) != 0 {
                    futex_wait(l.cast(), 2, -1, 0);
                }
                c = cmpxchg(l, 0, 2);
                if c == 0 {
                    break;
                }
            }
        }
    }
}

/// `acquire_lock_allowing_gc`.
///
/// # Safety
///
/// The arena lock must be initialized, and this must be called in
/// pseudo-atomic.
unsafe fn acquire_lock_allowing_gc(a: *mut c_void) {
    debug_assert!(!a.is_null(), "arena must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let l = arena_mutex(a);
        let mut c = cmpxchg(l, 0, 1);
        if c != 0 {
            loop {
                if c == 2 || cmpxchg(l, 1, 2) != 0 {
                    futex_wait_allowing_gc(l.cast(), 2);
                }
                c = cmpxchg(l, 0, 2);
                if c == 0 {
                    break;
                }
            }
        }
    }
}

/// `release_lock`.
///
/// # Safety
///
/// The arena lock must be held.
unsafe fn release_lock(a: *mut c_void) {
    debug_assert!(!a.is_null(), "arena must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let l = arena_mutex(a);
        if (*l).fetch_sub(1, Ordering::SeqCst) != 1 {
            (*l).store(0, Ordering::SeqCst);
            futex_wake(l.cast(), 1);
        }
    }
}

/// `gc_set_region_empty`.
///
/// # Safety
///
/// REGION must be an alloc_region.
unsafe fn gc_set_region_empty(region: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        set_field(region, OFFSET_ALLOC_REGION__FREE_POINTER, 0x1000);
        set_field(region, OFFSET_ALLOC_REGION__END_ADDR, 0x1000);
        set_field(region, OFFSET_ALLOC_REGION__START_ADDR, 0);
    }
}

/// Read a word of the thread struct.
///
/// # Safety
///
/// TH + OFFSET must be readable.
unsafe fn field(th: *const c_void, offset: usize) -> Lispobj {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { (th as *const u8).add(offset).cast::<Lispobj>().read_unaligned() }
}

/// Write a word of the thread struct.
///
/// # Safety
///
/// TH + OFFSET must be writable.
unsafe fn set_field(th: *mut c_void, offset: usize, value: Lispobj) {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { (th as *mut u8).add(offset).cast::<Lispobj>().write_unaligned(value) }
}

/// `thread_extra_data`.
///
/// # Safety
///
/// TH must be a live thread.
unsafe fn extra_data(th: *mut c_void) -> *mut u8 {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { (th as *mut u8).add(crate::globals::dynamic_values_bytes as usize) }
}

/// `each_thread`.
///
/// # Safety
///
/// Holds all_threads_lock, or the world is stopped.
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

/// `read_TLS`.
///
/// # Safety
///
/// TH must be a live thread.
unsafe fn read_tls(th: *const c_void, index: usize) -> Lispobj {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { (th as *const u8).add(index).cast::<Lispobj>().read() }
}

/// `nth_interrupt_context`.
///
/// # Safety
///
/// TH must be a live thread and N in range.
unsafe fn nth_interrupt_context(th: *const c_void, n: c_int) -> *mut c_void {
    debug_assert!(!th.is_null(), "thread must be non-null");
    debug_assert!(n >= 0, "context index must be non-negative");

    // SAFETY: per the contract.
    unsafe {
        let base = (th as *const u8)
            .add(crate::globals::dynamic_values_bytes as usize)
            .add(crate::offsets::OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS)
            .cast::<*mut c_void>();
        *base.add(n as usize)
    }
}

/// `compute_lispobj`, from lispobj.h.
///
/// # Safety
///
/// BASE must point at an object header.
unsafe fn compute_lispobj(base: *const Lispobj) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        base as Lispobj | (widetag_lowtag[(*base) & LOWTAG_MASK as usize] as Lispobj
            & LOWTAG_MASK as Lispobj)
    }
}

/// `is_header`, from lispobj.h.
fn is_header(word: Lispobj) -> bool {
    (unsafe { widetag_lowtag[word & LOWTAG_MASK as Lispobj] } & 0x80) != 0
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

/// `memblk_set_markbit`.
///
/// # Safety
///
/// BLK's markbits must be allocated.
unsafe fn memblk_set_markbit(blk: *mut ArenaMemblk, obj: *mut Lispobj) {
    debug_assert!(!blk.is_null() && !obj.is_null(), "block and object must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let offset = dword_index(obj as usize, (*blk).allocator_base);
        *(*blk).markbits.add(offset / WORD_BITS) |= 1usize << (offset % WORD_BITS);
    }
}

/// `memblk_get_markbit`.
///
/// # Safety
///
/// BLK's markbits must be allocated.
unsafe fn memblk_get_markbit(blk: *mut ArenaMemblk, obj: *mut Lispobj) -> bool {
    debug_assert!(!blk.is_null() && !obj.is_null(), "block and object must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let offset = dword_index(obj as usize, (*blk).allocator_base);
        ((*(*blk).markbits.add(offset / WORD_BITS) >> (offset % WORD_BITS)) & 1) != 0
    }
}

/// `dword_index`.
fn dword_index(ptr: usize, base: *mut u8) -> usize {
    (ptr.wrapping_sub(base as usize)) >> (1 + WORD_SHIFT)
}

/// `compute_bitmap_bytes`.
///
/// # Safety
///
/// BLK must be a memblk.
unsafe fn compute_bitmap_bytes(blk: *const ArenaMemblk) -> usize {
    debug_assert!(!blk.is_null(), "block must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let nbytes = (*blk).limit as usize - (*blk).allocator_base as usize;
        let nconses = nbytes / (2 * N_WORD_BYTES);
        let nmarkbits = align_up(nconses, WORD_BITS);
        align_up(nmarkbits / 8, 4096)
    }
}

/// `sbcl_new_arena`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sbcl_new_arena(size: usize, hidable: c_int) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let arena = libc::malloc(size) as *mut u8;
        if arena.is_null() {
            lose(b"Fatal: arena memory exhausted\0");
        }
        core::ptr::write_bytes(arena, 0, SIZEOF_ARENA);
        (arena as *mut Lispobj).write(
            ((SIZEOF_ARENA / N_WORD_BYTES) << INSTANCE_LENGTH_SHIFT) | INSTANCE_WIDETAG as usize,
        );
        let mut block = arena.add(ALIGN_UP_SIZEOF_ARENA) as *mut ArenaMemblk;
        // The tiny lock precedes the first memblk.
        (block as *mut u32).write(0);
        block = (block as *mut u8).add(16) as *mut ArenaMemblk;
        let mem_base = (block as *mut u8).add(ARENA_MEMBLK_SIZE);
        let alignment = if hidable != 0 { CHUNK_ALIGN } else { 2 * N_WORD_BYTES };
        let aligned_mem_base = align_up(mem_base as usize, alignment) as *mut u8;
        (*block).freeptr = aligned_mem_base;
        (*block).allocator_base = aligned_mem_base;
        let limit = arena.add(size);
        (*block).limit = align_down(limit as usize, alignment) as *mut u8;
        (*block).next = core::ptr::null_mut();
        (*block).markbits = core::ptr::null_mut();
        set_arena_word(arena as *mut c_void, OFFSET_ARENA__UW_ORIGINAL_SIZE, size);
        set_arena_word(arena as *mut c_void, OFFSET_ARENA__UW_LENGTH, size);
        set_arena_word(
            arena as *mut c_void,
            OFFSET_ARENA__UW_CURRENT_BLOCK,
            block as Lispobj,
        );
        set_arena_word(
            arena as *mut c_void,
            OFFSET_ARENA__UW_FIRST_BLOCK,
            block as Lispobj,
        );
        set_arena_word(
            arena as *mut c_void,
            OFFSET_ARENA__HIDDEN,
            if hidable != 0 { nil() } else { 0 },
        );
        arena as Lispobj | INSTANCE_POINTER_LOWTAG as Lispobj
    }
}

/// `arena_release_memblks`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arena_release_memblks(arena_taggedptr: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        let arena = arena_of(arena_taggedptr);
        let hidden = arena_word(arena, OFFSET_ARENA__HIDDEN);
        if hidden != 0 {
            let old = AtomicUsize::from_ptr(
                (arena as *mut u8).add(OFFSET_ARENA__HIDDEN).cast(),
            )
            .compare_exchange(nil(), lisp_t(), Ordering::SeqCst, Ordering::SeqCst)
            .unwrap_or_else(|old| old);
            gc_assert(
                old == nil(),
                b"GC invariant lost: arena hidden state\0",
            );
        }
        acquire_lock(arena);
        let first = arena_word(arena, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
        let mut block = (*first).next;
        while !block.is_null() {
            let next = (*block).next;
            libc::free(block.cast());
            block = next;
        }
        set_arena_word(
            arena,
            OFFSET_ARENA__UW_CURRENT_BLOCK,
            first as Lispobj,
        );
        (*first).freeptr = (*first).allocator_base;
        (*first).next = core::ptr::null_mut();
        let mut block =
            arena_word(arena, OFFSET_ARENA__UW_HUGE_OBJECTS) as *mut ArenaMemblk;
        while !block.is_null() {
            let next = (*block).next;
            libc::free(block.cast());
            block = next;
        }
        set_arena_word(arena, OFFSET_ARENA__UW_HUGE_OBJECTS, 0);
        set_arena_word(
            arena,
            OFFSET_ARENA__UW_LENGTH,
            arena_word(arena, OFFSET_ARENA__UW_ORIGINAL_SIZE),
        );
        if arena_word(arena, OFFSET_ARENA__HIDDEN) == lisp_t() {
            set_arena_word(arena, OFFSET_ARENA__HIDDEN, nil());
        }
        release_lock(arena);
    }
}

/// `sbcl_delete_arena`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sbcl_delete_arena(arena_taggedptr: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        arena_release_memblks(arena_taggedptr);
        let arena = arena_of(arena_taggedptr);
        let link = arena_word(arena, OFFSET_ARENA__LINK);
        if link != 0 {
            acquire_gc_page_table_lock();
            if arena_taggedptr == crate::globals::arena_chain {
                crate::globals::arena_chain = if link == nil() { 0 } else { link };
            } else {
                let mut prev = native_pointer(crate::globals::arena_chain) as *mut c_void;
                while arena_word(prev, OFFSET_ARENA__LINK) != arena_taggedptr {
                    let prev_link = arena_word(prev, OFFSET_ARENA__LINK);
                    if prev_link == 0 || prev_link == nil() {
                        lose(b"Arena chain corrupted\0");
                    }
                    prev = native_pointer(prev_link) as *mut c_void;
                }
                set_arena_word(prev, OFFSET_ARENA__LINK, link);
            }
            release_gc_page_table_lock();
        }
        libc::free(arena.cast());
    }
}

/// `close_heap_region`.
///
/// # Safety
///
/// R must be an alloc_region.
unsafe fn close_heap_region(r: *mut c_void, page_type: c_int) -> c_int {
    debug_assert!(!r.is_null(), "region must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if field(r, OFFSET_ALLOC_REGION__START_ADDR) != 0 {
            let result = find_page_index(field(r, OFFSET_ALLOC_REGION__START_ADDR));
            gc_close_region(r, page_type);
            result
        } else {
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub static mut inhibit_arena_use: c_int = 0;

/// `switch_to_arena`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn switch_to_arena(arena_taggedptr: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        if inhibit_arena_use != 0 {
            return;
        }
        let arena = native_pointer(arena_taggedptr) as *mut c_void;
        let th = sb_current_thread();
        let extra = extra_data(th);
        if !arena.is_null() {
            if field(th, OFFSET_THREAD__ARENA) != 0 {
                lose(b"arena error: can't switch from an arena\0");
            }
            acquire_gc_page_table_lock();
            if arena_word(arena, OFFSET_ARENA__LINK) == 0 {
                set_arena_word(
                    arena,
                    OFFSET_ARENA__LINK,
                    if crate::globals::arena_chain != 0 {
                        crate::globals::arena_chain
                    } else {
                        nil()
                    },
                );
                crate::globals::arena_chain = arena_taggedptr;
            }
            let mixed_hint = close_heap_region(
                (th as *mut u8).add(OFFSET_THREAD__MIXED_TLAB).cast(),
                crate::offsets::PAGE_TYPE_MIXED as c_int,
            );
            let cons_hint = close_heap_region(
                (th as *mut u8).add(OFFSET_THREAD__CONS_TLAB).cast(),
                crate::offsets::PAGE_TYPE_CONS as c_int,
            );
            (extra.add(OFFSET_EXTRA_THREAD_DATA__MIXED_PAGE_HINT) as *mut c_int)
                .write(mixed_hint);
            (extra.add(OFFSET_EXTRA_THREAD_DATA__CONS_PAGE_HINT) as *mut c_int)
                .write(cons_hint);
            release_gc_page_table_lock();
        } else {
            gc_assert(
                field(th, OFFSET_THREAD__ARENA) != 0,
                b"GC invariant lost: arena switch\0",
            );
            gc_set_region_empty((th as *mut u8).add(OFFSET_THREAD__MIXED_TLAB).cast());
            gc_set_region_empty((th as *mut u8).add(OFFSET_THREAD__CONS_TLAB).cast());
        }
        set_field(th, OFFSET_THREAD__ARENA, arena_taggedptr);
    }
}

/// `extend_lisp_arena`.
///
/// # Safety
///
/// The arena's lock must be held.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn extend_lisp_arena(
    a: *mut c_void,
    request: c_long,
    oversized: c_int,
) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        let hidable = arena_word(a, OFFSET_ARENA__HIDDEN) == nil();
        let alloc_size = if oversized != 0 {
            if hidable {
                request + 3 * CHUNK_ALIGN as c_long
            } else {
                request + ARENA_MEMBLK_SIZE as c_long + 2 * N_WORD_BYTES as c_long
            }
        } else {
            gc_assert(
                request == arena_word(a, OFFSET_ARENA__UW_GROWTH_AMOUNT) as c_long,
                b"GC invariant lost: arena growth\0",
            );
            request
        };
        let new_mem = libc::malloc(alloc_size as usize) as *mut u8;
        if new_mem.is_null() {
            release_lock(a);
            lose(b"Fatal: arena memory exhausted and could not obtain more memory\0");
        }
        let extension = new_mem as *mut ArenaMemblk;
        let mem_base = new_mem.add(ARENA_MEMBLK_SIZE);
        let alignment = if hidable { CHUNK_ALIGN } else { 2 * N_WORD_BYTES };
        let aligned_mem_base = align_up(mem_base as usize, alignment) as *mut u8;
        (*extension).freeptr = aligned_mem_base;
        (*extension).allocator_base = aligned_mem_base;
        let limit = new_mem.add(alloc_size as usize);
        (*extension).limit = align_down(limit as usize, alignment) as *mut u8;
        (*extension).markbits = core::ptr::null_mut();
        set_arena_word(
            a,
            OFFSET_ARENA__UW_LENGTH,
            arena_word(a, OFFSET_ARENA__UW_LENGTH)
                .wrapping_add(request as usize),
        );
        if oversized != 0 {
            let usable = (*extension).limit as isize - aligned_mem_base as isize;
            if request as isize > usable {
                lose(b"alignment glitch\0");
            }
            (*extension).next =
                arena_word(a, OFFSET_ARENA__UW_HUGE_OBJECTS) as *mut ArenaMemblk;
            set_arena_word(a, OFFSET_ARENA__UW_HUGE_OBJECTS, extension as Lispobj);
            release_lock(a);
            core::ptr::write_bytes(aligned_mem_base, 0, request as usize);
            return aligned_mem_base.cast();
        }
        (*extension).next = core::ptr::null_mut();
        let current = arena_word(a, OFFSET_ARENA__UW_CURRENT_BLOCK) as *mut ArenaMemblk;
        (*current).next = extension;
        set_arena_word(a, OFFSET_ARENA__UW_CURRENT_BLOCK, extension as Lispobj);
        release_lock(a);
        core::ptr::null_mut()
    }
}

/// `memblk_claim_subrange`.
///
/// # Safety
///
/// A must be a live arena and MEM one of its blocks.
unsafe fn memblk_claim_subrange(
    a: *mut c_void,
    mem: *mut ArenaMemblk,
    nbytes: isize,
    page_type: c_int,
) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        let mut where_ = (*mem).freeptr;
        loop {
            let new_freeptr = where_.offset(nbytes);
            if new_freeptr > (*mem).limit {
                acquire_lock_allowing_gc(a);
                let actual_current_block =
                    arena_word(a, OFFSET_ARENA__UW_CURRENT_BLOCK) as *mut ArenaMemblk;
                if mem != actual_current_block {
                    release_lock(a);
                    return memblk_claim_subrange(a, actual_current_block, nbytes, page_type);
                }
                return core::ptr::null_mut();
            }
            let slot = core::ptr::addr_of_mut!((*mem).freeptr).cast::<usize>();
            let old = AtomicUsize::from_ptr(slot)
                .compare_exchange(
                    where_ as usize,
                    new_freeptr as usize,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .unwrap_or_else(|old| old);
            if old == where_ as usize {
                break;
            }
            where_ = old as *mut u8;
        }
        let filler = if page_type == crate::offsets::PAGE_TYPE_CONS as c_int {
            255
        } else {
            0
        };
        core::ptr::write_bytes(where_, filler, nbytes as usize);
        where_.cast()
    }
}

/// `claim_new_subrange`.
///
/// # Safety
///
/// A must be a live arena.
unsafe fn claim_new_subrange(
    a: *mut c_void,
    nbytes: isize,
    page_type: c_int,
) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        memblk_claim_subrange(
            a,
            arena_word(a, OFFSET_ARENA__UW_CURRENT_BLOCK) as *mut ArenaMemblk,
            nbytes,
            page_type,
        )
    }
}

/// `handle_arena_alloc`.
///
/// # Safety
///
/// TH must be current and REGION its alloc region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn handle_arena_alloc(
    th: *mut c_void,
    region: *mut c_void,
    page_type: c_int,
    nbytes: isize,
) -> *mut Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let avail = field(region, OFFSET_ALLOC_REGION__END_ADDR) as isize
            - field(region, OFFSET_ALLOC_REGION__FREE_POINTER) as isize;
        let min_keep = if page_type == crate::offsets::PAGE_TYPE_CONS as c_int {
            4 * 2 * N_WORD_BYTES as isize
        } else {
            128
        };
        let in_use_arena = arena_of(field(th, OFFSET_THREAD__ARENA));
        if avail < min_keep && nbytes <= 65536 {
            AtomicUsize::from_ptr(
                (in_use_arena as *mut u8)
                    .add(OFFSET_ARENA__UW_BYTES_WASTED)
                    .cast(),
            )
            .fetch_add(avail as usize, Ordering::SeqCst);
            let total_request = nbytes + 8192;
            let object = claim_new_subrange(in_use_arena, total_request, page_type);
            if object.is_null() {
                return core::ptr::null_mut();
            }
            let object = object as *mut u8;
            set_field(region, OFFSET_ALLOC_REGION__START_ADDR, object as Lispobj);
            set_field(
                region,
                OFFSET_ALLOC_REGION__END_ADDR,
                object.add(total_request as usize) as Lispobj,
            );
            set_field(
                region,
                OFFSET_ALLOC_REGION__FREE_POINTER,
                object.add(nbytes as usize) as Lispobj,
            );
            return object.cast();
        }
        claim_new_subrange(in_use_arena, nbytes, page_type).cast()
    }
}

/// `acquire_lisp_arena_lock`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn acquire_lisp_arena_lock(arena: *mut c_void) {
    // SAFETY: per the contract.
    unsafe { acquire_lock(arena) }
}

/// `release_lisp_arena_lock`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn release_lisp_arena_lock(arena: *mut c_void) {
    // SAFETY: per the contract.
    unsafe { release_lock(arena) }
}

/// `arena_bytes_used`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arena_bytes_used(arena_taggedptr: Lispobj) -> c_long {
    // SAFETY: per the contract.
    unsafe {
        let arena = arena_of(arena_taggedptr);
        acquire_lock(arena);
        let mut sum: c_long = 0;
        let mut block = arena_word(arena, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
        loop {
            sum += ((*block).freeptr as isize - (*block).allocator_base as isize) as c_long;
            block = (*block).next;
            if block.is_null() {
                break;
            }
        }
        block = arena_word(arena, OFFSET_ARENA__UW_HUGE_OBJECTS) as *mut ArenaMemblk;
        while !block.is_null() {
            sum += ((*block).limit as isize - (*block).allocator_base as isize) as c_long;
            block = (*block).next;
        }
        release_lock(arena);
        sum
    }
}

#[unsafe(no_mangle)]
pub static mut scavenge_arenas: c_int = 1;

/// `gc_scavenge_arenas`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_scavenge_arenas() {
    // SAFETY: per the contract.
    unsafe {
        if scavenge_arenas == 0 {
            if gencgc_verbose != 0 {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c"GC will NOT scavenge arena contents\n".as_ptr(),
                );
            }
            return;
        }
        let mut chain = crate::globals::arena_chain;
        if chain != 0 {
            loop {
                let a = native_pointer(chain) as *mut c_void;
                if arena_word(a, OFFSET_ARENA__HIDDEN) != lisp_t() {
                    let mut block =
                        arena_word(a, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
                    loop {
                        if gencgc_verbose != 0 {
                            libc::fprintf(
                                crate::os_common::sb_stderr(),
                                c"Arena @ %p: scavenging %p..%p\n".as_ptr(),
                                a,
                                (*block).allocator_base,
                                (*block).freeptr,
                            );
                        }
                        heap_scavenge(
                            (*block).allocator_base.cast(),
                            (*block).freeptr.cast(),
                        );
                        block = (*block).next;
                        if block.is_null() {
                            break;
                        }
                    }
                    let mut block =
                        arena_word(a, OFFSET_ARENA__UW_HUGE_OBJECTS) as *mut ArenaMemblk;
                    while !block.is_null() {
                        let obj = (*block).allocator_base as *mut Lispobj;
                        let header = *obj;
                        (scavtab[header_widetag(header) as usize])(obj, header);
                        block = (*block).next;
                    }
                }
                chain = arena_word(a, OFFSET_ARENA__LINK);
                if chain == nil() {
                    break;
                }
            }
        }
    }
}

/// `find_containing_arena`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn find_containing_arena(ptr: Lispobj) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        if crate::globals::arena_chain == 0 {
            return 0;
        }
        let mut chain = crate::globals::arena_chain;
        loop {
            let arena = arena_of(chain);
            let mut block =
                arena_word(arena, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
            loop {
                if block as usize <= ptr && ptr < (*block).freeptr as usize {
                    return chain;
                }
                block = (*block).next;
                if block.is_null() {
                    break;
                }
            }
            chain = arena_word(arena, OFFSET_ARENA__LINK);
            if chain == nil() {
                break;
            }
        }
        0
    }
}

static mut SEARCHRESULT: (*mut Lispobj, c_int) = (core::ptr::null_mut(), 0);
static mut TARGET_ARENA: Lispobj = 0;

/// `interesting_arena_pointer_p`.
///
/// # Safety
///
/// Reads arena_chain.
unsafe fn interesting_arena_pointer_p(ptr: Lispobj) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let arena = if is_lisp_pointer(ptr) {
            find_containing_arena(ptr)
        } else {
            0
        };
        if arena == 0 {
            return false;
        }
        if ptr == arena {
            return false;
        }
        if TARGET_ARENA != 0 && TARGET_ARENA != arena {
            return false;
        }
        true
    }
}

/// `add_to_result`.
///
/// # Safety
///
/// SEARCHRESULT.v must be a vector.
unsafe fn add_to_result(val: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        let (v, count) = SEARCHRESULT;
        let v = v as *mut u8;
        let len = ((v.add(8) as *const Lispobj).read() as isize) >> 1;
        if count >= len as c_int {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"WARNING: out of buffer space\n".as_ptr(),
            );
        } else {
            let data = v.add(OFFSET_VECTOR__DATA) as *mut Lispobj;
            data.add(count as usize).write(val);
            SEARCHRESULT = (v as *mut Lispobj, count + 1);
        }
    }
}

/// `record_if_points_to_arena_interior`.
unsafe extern "C" fn record_if_points_to_arena_interior(ptr: Lispobj) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        if !interesting_arena_pointer_p(ptr) {
            return 0;
        }
        add_to_result(stray_pointer_source_obj);
        0
    }
}

/// `valid_arena_obj_ptr_p`.
///
/// # Safety
///
/// PTR may be a pointer.
unsafe fn valid_arena_obj_ptr_p(ptr: Lispobj) -> bool {
    // SAFETY: per the contract.
    unsafe {
        if (ptr & LOWTAG_MASK as Lispobj) == 7 {
            return is_cons_half(ptr);
        }
        is_header(*native_pointer(ptr).cast::<Lispobj>())
    }
}

/// `scan_thread_control_stack` (diagnostic; prints only).
///
/// # Safety
///
/// [START, END) is a thread's control stack.
unsafe fn scan_thread_control_stack(start: *mut Lispobj, end: *mut Lispobj, lispthread: Lispobj) {
    debug_assert!(!start.is_null() && !end.is_null(), "stack range must be non-null");
    debug_assert!(start as usize <= end as usize, "stack range must be ordered");

    // SAFETY: per the contract.
    unsafe {
        let mut where_ = start;
        while where_ < end {
            let word = *where_;
            if is_lisp_pointer(word)
                && interesting_arena_pointer_p(word)
                && valid_arena_obj_ptr_p(word)
            {
                libc::printf(
                    c"lispthread %p, word @ %p -> %p\n".as_ptr(),
                    lispthread as *mut c_void,
                    where_,
                    word as *mut c_void,
                );
            }
            where_ = where_.add(1);
        }
    }
}

/// `scan_thread_words`.
///
/// # Safety
///
/// [START, END) is a word range in a live thread.
unsafe fn scan_thread_words(start: *mut Lispobj, end: *mut Lispobj) {
    debug_assert!(!start.is_null() && !end.is_null(), "word range must be non-null");
    debug_assert!(start as usize <= end as usize, "word range must be ordered");

    // SAFETY: per the contract.
    unsafe {
        gc_assert(
            crate::globals::arena_chain != 0,
            b"GC invariant lost: no arena chain\0",
        );
        let mut where_ = start;
        while where_ < end {
            let word = *where_;
            if interesting_arena_pointer_p(word) {
                add_to_result(where_ as Lispobj);
            }
            where_ = where_.add(1);
        }
    }
}

/// `find_dynspace_to_arena_ptrs`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn find_dynspace_to_arena_ptrs(
    arena: Lispobj,
    result_buffer: Lispobj,
) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        gc_stop_the_world();
        if crate::globals::arena_chain == 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"No arenas to examine\n".as_ptr(),
            );
            gc_start_the_world();
            return 0;
        }
        TARGET_ARENA = arena;
        SEARCHRESULT = ((result_buffer - 15) as *mut Lispobj, 0);
        stray_pointer_detector_fn = Some(record_if_points_to_arena_interior);

        prepare_for_full_mark_phase();
        libc::fprintf(
            crate::os_common::sb_stderr(),
            c"Checking threads...\n".as_ptr(),
        );
        each_thread(|th| {
            if field(th, OFFSET_THREAD__STATE_WORD + OFFSET_THREAD_STATE_WORD__STATE) != 0
                && field(th, OFFSET_THREAD__STATE_WORD + OFFSET_THREAD_STATE_WORD__STATE)
                    == crate::offsets::STATE_DEAD as Lispobj
            {
                return;
            }
            stray_pointer_source_obj = th as Lispobj;
            if th == sb_current_thread() {
                scan_thread_control_stack(
                    core::ptr::addr_of!(arena) as *mut Lispobj,
                    field(th, OFFSET_THREAD__CONTROL_STACK_END) as *mut Lispobj,
                    field(th, OFFSET_THREAD__LISP_THREAD),
                );
            } else {
                let ici = (read_tls(
                    th,
                    crate::offsets::FREE_INTERRUPT_CONTEXT_INDEX_TLSINDEX,
                ) as isize)
                    >> 1;
                if ici == 0 {
                    lose(b"can't find interrupt context\0");
                }
                let sp = (*os_context_register_addr(
                    nth_interrupt_context(th, ici as c_int - 1),
                    REG_SP as c_int,
                )) as *mut Lispobj;
                scan_thread_control_stack(
                    sp,
                    field(th, OFFSET_THREAD__CONTROL_STACK_END) as *mut Lispobj,
                    field(th, OFFSET_THREAD__LISP_THREAD),
                );
            }
            scan_thread_words(
                field(th, OFFSET_THREAD__BINDING_STACK_START) as *mut Lispobj,
                field(th, OFFSET_THREAD__BINDING_STACK_POINTER) as *mut Lispobj,
            );
            let from = (th as *mut u8).add(OFFSET_THREAD__LISP_THREAD) as *mut Lispobj;
            let slot = (crate::globals::STATIC_SPACE_START + FREE_TLS_INDEX_VALUE_OFFSET)
                as *const Lispobj;
            let to = (slot.read() + th as usize) as *mut Lispobj;
            scan_thread_words(from, to);
        });
        libc::fprintf(
            crate::os_common::sb_stderr(),
            c"Checking dynamic space...\n".as_ptr(),
        );
        execute_full_mark_phase();
        dispose_markbits();
        gc_start_the_world();
        let result = SEARCHRESULT.1;
        stray_pointer_detector_fn = None;
        SEARCHRESULT = (core::ptr::null_mut(), 0);
        TARGET_ARENA = 0;
        result
    }
}

/// `count_arena_objects`.
///
/// # Safety
///
/// ARENA must be an arena instance.
unsafe fn count_arena_objects(arena: Lispobj, nchunks: *mut c_int) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let a = arena_of(arena);
        let mut blk = arena_word(a, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
        let mut nobjects = 0;
        let mut chunks = 0;
        loop {
            chunks += 1;
            let mut where_ = align_up(blk as usize + ARENA_MEMBLK_SIZE, CHUNK_ALIGN)
                as *mut Lispobj;
            let limit = (*blk).freeptr as *mut Lispobj;
            while where_ < limit {
                if *where_ == usize::MAX {
                    where_ = where_.add(2);
                } else {
                    nobjects += 1;
                    where_ = where_.add(object_size(where_) as usize);
                }
            }
            blk = (*blk).next;
            if blk.is_null() {
                break;
            }
        }
        *nchunks = chunks;
        nobjects
    }
}

/// `arena_mprotect`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arena_mprotect(arena: Lispobj, option: c_int) {
    // SAFETY: per the contract.
    unsafe {
        if option != 0 {
            let mut nchunks = 0;
            let count = count_arena_objects(arena, &mut nchunks);
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"arena_mprotect %p: %d objects in %d chunk(s)\n".as_ptr(),
                arena as *mut c_void,
                count,
                nchunks,
            );
        }
        let prot = if option != 0 {
            libc::PROT_NONE
        } else {
            libc::PROT_READ | libc::PROT_WRITE
        };
        let a = arena_of(arena);
        let mut blk = arena_word(a, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
        loop {
            let base = align_up(blk as usize + ARENA_MEMBLK_SIZE, CHUNK_ALIGN) as *mut c_void;
            let limit = (*blk).limit as usize;
            libc::mprotect(base, limit - base as usize, prot);
            blk = (*blk).next;
            if blk.is_null() {
                break;
            }
        }
    }
}

/// `arena_find_containing_object`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arena_find_containing_object(
    arena: Lispobj,
    ptr: *mut c_char,
) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let a = arena_of(arena);
        let mut blk = arena_word(a, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
        loop {
            let mut where_ = align_up(blk as usize + ARENA_MEMBLK_SIZE, CHUNK_ALIGN)
                as *mut Lispobj;
            let limit = (*blk).freeptr as *mut Lispobj;
            while where_ < limit {
                if *where_ == usize::MAX {
                    where_ = where_.add(2);
                } else {
                    let objsize = object_size(where_);
                    if ptr as usize >= where_ as usize
                        && (ptr as usize) < where_ as usize + objsize as usize
                    {
                        return compute_lispobj(where_);
                    }
                    where_ = where_.add(objsize as usize);
                }
            }
            blk = (*blk).next;
            if blk.is_null() {
                break;
            }
        }
        0
    }
}


/// `diagnose_arena_fault`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn diagnose_arena_fault(
    context: *mut c_void,
    addr: *mut c_char,
) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        if crate::globals::arena_chain == 0 {
            return 0;
        }
        let arena = find_containing_arena(addr as Lispobj);
        let th = sb_current_thread();
        let instance = native_pointer(field(th, OFFSET_THREAD__LISP_THREAD)) as *const c_void;
        let name = (instance as *const u8)
            .add(crate::offsets::OFFSET_THREAD_INSTANCE___NAME)
            .cast::<Lispobj>()
            .read();
        let mut c_string: *mut c_char = core::ptr::null_mut();
        if name != nil() {
            let string = native_pointer(name) as *mut u8;
            if header_widetag((string as *const Lispobj).read()) == SIMPLE_BASE_STRING_WIDETAG {
                c_string = string.add(OFFSET_VECTOR__DATA) as *mut c_char;
            }
        }
        libc::fprintf(
            crate::os_common::sb_stderr(),
            c"trying diagnose_arena_fault(%p,'%s')\n".as_ptr(),
            addr,
            c_string,
        );
        if arena == 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"fault is not in an arena\n".as_ptr(),
            );
            libc::fflush(crate::os_common::sb_stderr());
            return 0;
        }
        let hidden = arena_word(arena_of(arena), OFFSET_ARENA__HIDDEN) == lisp_t();
        libc::fprintf(
            crate::os_common::sb_stderr(),
            c"fault in arena %p [%s]\n".as_ptr(),
            arena as *mut c_void,
            if hidden {
                c"HIDDEN".as_ptr()
            } else {
                c"visible".as_ptr()
            },
        );
        libc::fflush(crate::os_common::sb_stderr());
        if !hidden {
            return 0;
        }
        arena_mprotect(arena, 0);
        libc::fprintf(
            crate::os_common::sb_stderr(),
            c"unprotected OK\n".as_ptr(),
        );
        libc::fflush(crate::os_common::sb_stderr());
        let obj = arena_find_containing_object(arena, addr);
        if obj == 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"could not find containing lispobj\n".as_ptr(),
            );
            libc::fflush(crate::os_common::sb_stderr());
            return 0;
        }
        libc::fprintf(
            crate::os_common::sb_stderr(),
            c"access of object @ %p\n".as_ptr(),
            obj as *mut c_void,
        );
        libc::fflush(crate::os_common::sb_stderr());
        lisp_memory_fault_error(context, addr.cast());
        1
    }
}

/// `find_potential_root`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn find_potential_root(word: Lispobj, arena: *mut c_void) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let page = find_page_index(word);
        if page >= 0 {
            return dynamic_space_obj_from_ambiguous_ptr(word as *mut c_void, page);
        }
        if crate::support::immobile_space_p(word) {
            return immobile_space_obj_from_ambiguous_ptr(word as *mut c_void, -1);
        }
        if !is_lisp_pointer(word) {
            return 0;
        }
        let mut blk = arena_word(arena, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
        loop {
            if word >= (*blk).allocator_base as Lispobj && word < (*blk).freeptr as Lispobj {
                let candidate = native_pointer(word) as *mut Lispobj;
                if memblk_get_markbit(blk, candidate) && word == compute_lispobj(candidate) {
                    return word;
                }
                return 0;
            }
            blk = (*blk).next;
            if blk.is_null() {
                break;
            }
        }
        let mut blk = arena_word(arena, OFFSET_ARENA__UW_HUGE_OBJECTS) as *mut ArenaMemblk;
        while !blk.is_null() {
            let candidate = (*blk).allocator_base as *mut Lispobj;
            if widetag_of(candidate.cast()) != FILLER_WIDETAG
                && word == compute_lispobj(candidate)
            {
                return word;
            }
            blk = (*blk).next;
        }
        0
    }
}

struct VisitorArg {
    arena: *mut c_void,
    roots: *mut HopscotchTable,
    registerp: c_int,
}

/// `consider_potential_root`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn consider_potential_root(word: i64, void_arg: *mut c_void) {
    // SAFETY: per the contract.
    unsafe {
        let arg = &mut *(void_arg as *mut VisitorArg);
        let taggedptr = find_potential_root(word as Lispobj, arg.arena);
        if taggedptr != 0 {
            let _ = crate::hopscotch::hopscotch_put(arg.roots, taggedptr, 1);
        }
    }
}

/// `determine_stack_roots`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn determine_stack_roots(
    th: *mut c_void,
    cur_thread_approx_stackptr: *mut Lispobj,
    arena: *mut c_void,
    roots: *mut HopscotchTable,
) {
    // SAFETY: per the contract.
    unsafe {
        let mut arg = VisitorArg {
            arena,
            roots,
            registerp: 1,
        };
        let is_cur_thread = th == sb_current_thread();
        let mut esp: *mut Lispobj = if is_cur_thread {
            cur_thread_approx_stackptr
        } else {
            usize::MAX as *mut Lispobj
        };
        let n_contexts =
            ((read_tls(th, crate::offsets::FREE_INTERRUPT_CONTEXT_INDEX_TLSINDEX) as isize) >> 1)
                as c_int;
        let mut i = n_contexts - 1;
        while i >= 0 {
            let c = nth_interrupt_context(th, i);
            visit_context_registers(Some(consider_potential_root), c, &mut arg as *mut _ as *mut c_void);
            let esp1 = (*os_context_register_addr(c, REG_SP as c_int)) as *mut Lispobj;
            if is_cur_thread {
                gc_assert(
                    esp1 as usize >= esp as usize,
                    b"GC invariant lost: stack context order\0",
                );
            } else if esp1 as usize >= field(th, OFFSET_THREAD__CONTROL_STACK_START)
                && (esp1 as usize) < field(th, OFFSET_THREAD__CONTROL_STACK_END)
                && (esp1 as usize) < esp as usize
            {
                esp = esp1;
            }
            i -= 1;
        }
        arg.registerp = 0;
        let mut ptr = esp;
        let end = field(th, OFFSET_THREAD__CONTROL_STACK_END) as *mut Lispobj;
        while ptr < end {
            consider_potential_root(*ptr as i64, &mut arg as *mut _ as *mut c_void);
            ptr = ptr.add(1);
        }
    }
}

/// `in_arena_p`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn in_arena_p(obj: Lispobj, arena: *mut c_void) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let mut b = arena_word(arena, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
        loop {
            if obj >= (*b).allocator_base as Lispobj && obj < (*b).freeptr as Lispobj {
                return 1;
            }
            b = (*b).next;
            if b.is_null() {
                break;
            }
        }
        let mut b = arena_word(arena, OFFSET_ARENA__UW_HUGE_OBJECTS) as *mut ArenaMemblk;
        while !b.is_null() {
            if obj >= (*b).allocator_base as Lispobj && obj < (*b).freeptr as Lispobj {
                return 1;
            }
            b = (*b).next;
        }
        0
    }
}

/// `markedp_in_arena`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn markedp_in_arena(obj: Lispobj, arena: *mut c_void) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let mut b = arena_word(arena, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
        loop {
            if obj >= (*b).allocator_base as Lispobj && obj < (*b).freeptr as Lispobj {
                let mark_index = dword_index(obj, (*b).allocator_base);
                return ((*(*b).markbits.add(mark_index / WORD_BITS)
                    >> (mark_index % WORD_BITS))
                    & 1) as c_int;
            }
            b = (*b).next;
            if b.is_null() {
                break;
            }
        }
        let mut b = arena_word(arena, OFFSET_ARENA__UW_HUGE_OBJECTS) as *mut ArenaMemblk;
        while !b.is_null() {
            if obj >= (*b).allocator_base as Lispobj && obj < (*b).limit as Lispobj {
                return ((*b).markbits as usize != 0) as c_int;
            }
            b = (*b).next;
        }
        -1
    }
}

/// `arena_set_mark_bit`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arena_set_mark_bit(obj: Lispobj, arena: *mut c_void) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let mut b = arena_word(arena, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
        loop {
            if obj >= (*b).allocator_base as Lispobj && obj < (*b).freeptr as Lispobj {
                let mark_index = dword_index(obj, (*b).allocator_base);
                let wordindex = mark_index / WORD_BITS;
                let bit = mark_index % WORD_BITS;
                let was_marked = ((*(*b).markbits.add(wordindex) >> bit) & 1) != 0;
                if !was_marked {
                    *(*b).markbits.add(wordindex) |= 1usize << bit;
                }
                return was_marked as c_int;
            }
            b = (*b).next;
            if b.is_null() {
                break;
            }
        }
        let mut b = arena_word(arena, OFFSET_ARENA__UW_HUGE_OBJECTS) as *mut ArenaMemblk;
        while !b.is_null() {
            if obj >= (*b).allocator_base as Lispobj && obj < (*b).limit as Lispobj {
                let was_marked = (*b).markbits as usize != 0;
                if !was_marked {
                    (*b).markbits = core::ptr::without_provenance_mut(1);
                }
                return was_marked as c_int;
            }
            b = (*b).next;
        }
        -1
    }
}

/// `compute_lisp_arena_liveness`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn compute_lisp_arena_liveness(
    arena: *mut c_void,
    cur_thread_approx_stackptr: *mut Lispobj,
    output: *mut Lispobj,
) {
    // SAFETY: per the contract.
    unsafe {
        let code_reg = core::ptr::addr_of_mut!(gc_alloc_region)
            .add(3 * SIZEOF_ALLOC_REGION)
            .cast::<c_void>();
        if field(code_reg, OFFSET_ALLOC_REGION__START_ADDR) != 0 {
            gc_close_region(code_reg, crate::offsets::PAGE_TYPE_CODE as c_int);
        }
        each_thread(|th| {
            gc_close_thread_regions(th, 0);
            let mixed = (th as *mut u8).add(OFFSET_THREAD__MIXED_TLAB).cast::<c_void>();
            let free = field(mixed, OFFSET_ALLOC_REGION__FREE_POINTER);
            let end = field(mixed, OFFSET_ALLOC_REGION__END_ADDR);
            if free < end && in_arena_p(free, arena) != 0 {
                core::ptr::write_bytes(free as *mut u8, 0xFF, (end - free) as usize);
            }
        });
        let mut blk = arena_word(arena, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
        loop {
            let bitmap_size = compute_bitmap_bytes(blk);
            (*blk).markbits = os_allocate(bitmap_size).cast();
            if gencgc_verbose != 0 {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c"blk is %lx bytes, will use bitmap size %d @ %p\n".as_ptr(),
                    (*blk).limit as isize - (*blk).allocator_base as isize,
                    bitmap_size,
                    (*blk).markbits,
                );
            }
            let mut where_ = (*blk).allocator_base as *mut Lispobj;
            let limit = (*blk).freeptr as *mut Lispobj;
            while where_ < limit {
                if *where_ == usize::MAX {
                    where_ = where_.add(2);
                } else {
                    if widetag_of(where_.cast()) != FILLER_WIDETAG {
                        memblk_set_markbit(blk, where_);
                    }
                    where_ = where_.add(object_size(where_) as usize);
                }
            }
            blk = (*blk).next;
            if blk.is_null() {
                break;
            }
        }
        let mut blk = arena_word(arena, OFFSET_ARENA__UW_HUGE_OBJECTS) as *mut ArenaMemblk;
        while !blk.is_null() {
            gc_assert(
                (*blk).markbits.is_null(),
                b"GC invariant lost: huge markbits\0",
            );
            let allocated_obj = (*blk).allocator_base as *mut Lispobj;
            let obj_end = allocated_obj.add(object_size(allocated_obj) as usize);
            (*blk).freeptr = obj_end.cast();
            if gencgc_verbose != 0 {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c" huge @ %p (%ld bytes wasted)\n".as_ptr(),
                    allocated_obj,
                    (*blk).limit as isize - obj_end as isize,
                );
            }
            blk = (*blk).next;
        }
        from_space = -1;
        let mut stack_roots = HopscotchTable::default();
        crate::hopscotch::hopscotch_create(
            &mut stack_roots,
            HOPSCOTCH_HASH_FUN_DEFAULT,
            0,
            32,
            0,
        );
        let userdata = arena_word(arena, OFFSET_ARENA__USERDATA);
        if is_lisp_pointer(userdata) {
            let _ = crate::hopscotch::hopscotch_put(&mut stack_roots, userdata, 1);
        }
        each_thread(|th| {
            if field(th, OFFSET_THREAD__STATE_WORD + OFFSET_THREAD_STATE_WORD__STATE)
                == crate::offsets::STATE_DEAD as Lispobj
            {
                return;
            }
            determine_stack_roots(th, cur_thread_approx_stackptr, arena, &mut stack_roots);
        });
        let mut blk = arena_word(arena, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
        loop {
            let bitmap_size = compute_bitmap_bytes(blk);
            libc::madvise((*blk).markbits.cast(), bitmap_size, libc::MADV_DONTNEED);
            blk = (*blk).next;
            if blk.is_null() {
                break;
            }
        }
        gc_set_traced_arena(arena);
        gc_trace_from_specified_roots(&mut stack_roots);
        gc_set_traced_arena(core::ptr::null_mut());
        let mut nobjects = 0;
        let mut nhuge = 0;
        let mut nreachable = 0;
        let mut nhuge_reachable = 0;
        let mut sum_nwords: isize = 0;
        let mut nwords_reachable: isize = 0;
        let mut blk = arena_word(arena, OFFSET_ARENA__UW_FIRST_BLOCK) as *mut ArenaMemblk;
        loop {
            let mut where_ = (*blk).allocator_base as *mut Lispobj;
            let limit = (*blk).freeptr as *mut Lispobj;
            while where_ < limit {
                if *where_ == usize::MAX {
                    where_ = where_.add(2);
                } else {
                    nobjects += 1;
                    let size = object_size(where_);
                    sum_nwords += size;
                    if memblk_get_markbit(blk, where_) {
                        nreachable += 1;
                        nwords_reachable += size;
                    } else if widetag_of(where_.cast()) != FILLER_WIDETAG {
                        *where_ = make_filler_header(size);
                        core::ptr::write_bytes(where_.add(1) as *mut u8, 0xFF, (size as usize - 1) * N_WORD_BYTES);
                    }
                    where_ = where_.add(size as usize);
                }
            }
            let bitmap_size = compute_bitmap_bytes(blk);
            os_deallocate((*blk).markbits.cast(), bitmap_size);
            (*blk).markbits = core::ptr::null_mut();
            blk = (*blk).next;
            if blk.is_null() {
                break;
            }
        }
        let mut blk = arena_word(arena, OFFSET_ARENA__UW_HUGE_OBJECTS) as *mut ArenaMemblk;
        while !blk.is_null() {
            nhuge += 1;
            let allocated_obj = (*blk).allocator_base as *mut Lispobj;
            let size = ((*blk).freeptr as *mut Lispobj).offset_from(allocated_obj) as isize;
            sum_nwords += size;
            if !(*blk).markbits.is_null() {
                nhuge_reachable += 1;
                nwords_reachable += size;
            } else if widetag_of(allocated_obj.cast()) != FILLER_WIDETAG {
                *allocated_obj = make_filler_header(size);
                core::ptr::write_bytes(allocated_obj.add(1) as *mut u8, 0xFF, (size as usize - 1) * N_WORD_BYTES);
            }
            (*blk).markbits = core::ptr::null_mut();
            blk = (*blk).next;
        }
        each_thread(|th| {
            let mixed = (th as *mut u8).add(OFFSET_THREAD__MIXED_TLAB).cast::<c_void>();
            let free = field(mixed, OFFSET_ALLOC_REGION__FREE_POINTER);
            let end = field(mixed, OFFSET_ALLOC_REGION__END_ADDR);
            if free < end && in_arena_p(free, arena) != 0 {
                core::ptr::write_bytes(free as *mut u8, 0, (end - free) as usize);
            }
            let cons = (th as *mut u8).add(OFFSET_THREAD__CONS_TLAB).cast::<c_void>();
            let free = field(cons, OFFSET_ALLOC_REGION__FREE_POINTER);
            let end = field(cons, OFFSET_ALLOC_REGION__END_ADDR);
            if free < end && in_arena_p(free, arena) != 0 {
                core::ptr::write_bytes(free as *mut u8, 0xFF, (end - free) as usize);
            }
        });
        output.write(make_fixnum(nobjects as isize));
        output.add(1).write(make_fixnum(nreachable as isize));
        output.add(2).write(make_fixnum(sum_nwords) * N_WORD_BYTES);
        output.add(3).write(make_fixnum(nwords_reachable) * N_WORD_BYTES);
        output.add(4).write(make_fixnum(nhuge as isize));
        output.add(5).write(make_fixnum(nhuge_reachable as isize));

        let mut table = weak_hash_tables;
        while !table.is_null() {
            let next = (table as *const u8)
                .add(OFFSET_HASH_TABLE__NEXT_WEAK_HASH_TABLE)
                .cast::<Lispobj>()
                .read_unaligned() as *mut c_void;
            ((table as *mut u8).add(OFFSET_HASH_TABLE__NEXT_WEAK_HASH_TABLE) as *mut Lispobj)
                .write(nil());
            table = next;
        }
        weak_hash_tables = core::ptr::null_mut();

        let mut wp = weak_pointer_chain;
        while wp as usize != WEAK_POINTER_CHAIN_END {
            gc_assert(
                widetag_of(wp.cast()) == WEAK_POINTER_WIDETAG,
                b"GC invariant lost: weak pointer\0",
            );
            let header = (wp as *const Lispobj).read();
            let next_wp = (header >> 16) as *mut c_void;
            (wp as *mut Lispobj).write(header & 0xFFFF);
            wp = next_wp;
        }
        weak_pointer_chain = core::ptr::without_provenance_mut(WEAK_POINTER_CHAIN_END);

        let mut vectors = weak_vectors;
        while !vectors.is_null() {
            let vector = (vectors as *const Lispobj).read() as *mut Lispobj;
            let next = (vectors as *const u8)
                .add(8)
                .cast::<Lispobj>()
                .read_unaligned() as *mut c_void;
            let header = vector.read();
            gc_assert(
                header & WEAK_VECTOR_VISITED_BIT != 0,
                b"GC invariant lost: weak vector visited\0",
            );
            vector.write(header ^ WEAK_VECTOR_VISITED_BIT);
            vectors = next;
        }
        weak_vectors = core::ptr::null_mut();

        if weak_objects.count != 0 {
            crate::hopscotch::hopscotch_reset(core::ptr::addr_of_mut!(weak_objects));
        }
        gc_dispose_private_pages();
        dispose_markbits();
    }
}

fn make_fixnum(n: isize) -> Lispobj {
    (n as usize) << crate::genesis::N_FIXNUM_TAG_BITS
}

fn make_filler_header(n: isize) -> Lispobj {
    ((n as u64) << 32 | FILLER_WIDETAG as u64) as Lispobj
}
