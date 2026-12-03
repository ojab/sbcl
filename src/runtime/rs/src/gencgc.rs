//! gencgc.c: page allocation for the generational collector.
//!
//! This file starts the gencgc port with the allocation-region machinery.
//! The rest of gencgc.c remains in the C remainder until its groups move
//! here; see GNUmakefile.

#![cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational,
    lisp_feature_immobile_space,
    lisp_feature_relocatable_static_space,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_mark_region_gc)
))]
// TODO: wrap the remaining unsafe operations in explicit blocks.
#![allow(unsafe_op_in_unsafe_fn)]

use core::ffi::{c_char, c_int, c_uint, c_void};

use crate::genesis::{
    BIGNUM_WIDETAG, CHARACTER_WIDETAG, CLOSURE_WIDETAG, CODE_HEADER_WIDETAG,
    COMPLEX_BASE_STRING_WIDETAG, CONS_SIZE, FILLER_WIDETAG, FDEFN_WIDETAG,
    FUNCALLABLE_INSTANCE_WIDETAG, FUN_POINTER_LOWTAG, GENCGC_CARD_BYTES,
    GENCGC_PAGE_BYTES, GENCGC_CARD_SHIFT, GENCGC_PAGE_SHIFT, HIGHEST_NORMAL_GENERATION,
    INSTANCE_POINTER_LOWTAG, INSTANCE_WIDETAG, LIST_POINTER_LOWTAG, LOWTAG_MASK,
    OTHER_IMMEDIATE_0_LOWTAG, OTHER_POINTER_LOWTAG, PSEUDO_STATIC_GENERATION,
    SAP_WIDETAG, SIMPLE_FUN_WIDETAG, SIMPLE_VECTOR_WIDETAG, SINGLE_FLOAT_WIDETAG,
    SYMBOL_WIDETAG, UNBOUND_MARKER_WIDETAG, WIDETAG_MASK,
    ARRAY_FLAGS_POSITION, flag_VectorAddrHashing, flag_VectorHashing, flag_VectorWeak,
};
use crate::offsets::{
    FREE_PAGE_FLAG, GENCGC_PAGE_WORDS, LARGE_OBJECT_SIZE, MAX_CONSES_PER_PAGE,
    NUM_GENERATIONS, OFFSET_ALLOC_REGION__END_ADDR, OFFSET_ALLOC_REGION__FREE_POINTER,
    OFFSET_ALLOC_REGION__START_ADDR, OFFSET_EXTRA_THREAD_DATA__CONS_PAGE_HINT,
    OFFSET_EXTRA_THREAD_DATA__MIXED_PAGE_HINT, OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS,
    OFFSET_FDEFN__FUN, OFFSET_FDEFN__NAME,
    OFFSET_GENERATION__BYTES_ALLOCATED,
    OFFSET_GENERATION__CUM_SUM_BYTES_ALLOCATED, OFFSET_GENERATION__GC_TRIGGER,
    OFFSET_GENERATION__MINIMUM_AGE_BEFORE_GC, OFFSET_GENERATION__NUM_GC,
    OFFSET_GENERATION__NUMBER_OF_GCS_BEFORE_PROMOTION, OFFSET_SIMPLE_FUN__INSTS,
    OFFSET_SIMPLE_FUN__SELF, OFFSET_SOLIST_NODE___NODE_NEXT, OFFSET_SOLIST_NODE__SO_KEY,
    OFFSET_SYMBOL__FDEFN, OFFSET_SYMBOL__INFO, OFFSET_SYMBOL__NAME, OFFSET_SYMBOL__VALUE,
    OFFSET_LAYOUT__UW_ID_WORD0, OFFSET_THREAD__BINDING_STACK_POINTER,
    OFFSET_THREAD__BINDING_STACK_START, OFFSET_THREAD__CONTROL_STACK_END,
    OFFSET_THREAD__CONTROL_STACK_START, OFFSET_THREAD__LISP_THREAD, OFFSET_THREAD__NEXT,
    OFFSET_THREAD__STATE_WORD, OFFSET_THREAD__ARENA, OFFSET_THREAD__SPROF_ENABLE,
    OFFSET_THREAD_INSTANCE__STARTUP_INFO,
    OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED,
    OFFSET_THREAD_STATE_WORD__STATE, OFFSET_CONS__CAR, OFFSET_CONS__CDR,
    OFFSET_VECTOR__DATA, OFFSET_VECTOR__LENGTH_, NIL_SYMBOL_SLOTS_END_OFFSET,
    NIL_SYMBOL_SLOTS_OFFSET, NSIG, STARTING_THREADS_VALUE_OFFSET,
    STATIC_SPACE_OBJECTS_OFFSET, T_SYMBOL_SLOTS_END_OFFSET, T_SYMBOL_SLOTS_OFFSET,
    THREAD_PAGE_FLAG, TLS_GC_PIN_CODE_PAGES, TLS_GC_INHIBIT, TLS_GC_PENDING,
    FREE_TLS_INDEX_VALUE_OFFSET, FREE_INTERRUPT_CONTEXT_INDEX_TLSINDEX, REG_SP,
    OFFSET_CODE__DEBUG_INFO, OFFSET_PAGE__GEN, OFFSET_PAGE__SCAN_START_OFFSET_,
    OFFSET_PAGE__TYPE, OFFSET_PAGE__WORDS_USED, OPEN_REGION_PAGE_FLAG, PAGE_TYPE_BOXED, PAGE_TYPE_CODE,
    PAGE_TYPE_CONS, PAGE_TYPE_MASK, PAGE_TYPE_MIXED, PAGE_TYPE_SMALL_MIXED,
    PAGE_TYPE_UNBOXED, PAGE_WORDS_USED_MASK, SCRATCH_GENERATION, SINGLE_OBJECT_FLAG,
    SIZEOF_GENERATION, SIZEOF_PAGE, WORD_SHIFT,
};
use crate::gc_common::{gc_search_space3, page_address};
use crate::support::{
    Lispobj, N_WORD_BYTES, fixnum_value, fixnump, gc_assert, header_widetag, instance_layout, is_cons_half,
    bitmap_logbitp, code_header_words, forwarding_pointer_p, forwarding_pointer_value,
    instanceoid_widetag_p, is_lisp_pointer, layout_bitmap, layout_object, leaf_obj_widetag_p,
    lose, lose_int, lisp_t, native_pointer, nil, object_size, widetag_of,
};

const PAGE_TYPE_UNBOXED_U32: c_int = PAGE_TYPE_UNBOXED as c_int;
const PAGE_TYPE_BOXED_U32: c_int = PAGE_TYPE_BOXED as c_int;
const PAGE_TYPE_MIXED_U32: c_int = PAGE_TYPE_MIXED as c_int;
const PAGE_TYPE_SMALL_MIXED_U32: c_int = PAGE_TYPE_SMALL_MIXED as c_int;
const PAGE_TYPE_CONS_U32: c_int = PAGE_TYPE_CONS as c_int;
const PAGE_TYPE_CODE_U32: c_int = PAGE_TYPE_CODE as c_int;
const OPEN_REGION_FLAG: c_int = OPEN_REGION_PAGE_FLAG as c_int;
const SINGLE_FLAG: c_int = SINGLE_OBJECT_FLAG as c_int;
const NUM_NEW_AREAS: usize = 512;

unsafe extern "C" {
    fn sb_current_thread() -> *mut c_void;
    fn gc_heap_exhausted_error_or_lose(available: isize, requested: isize) -> !;
    fn sb_gc_copy_object(
        object: Lispobj,
        nwords: usize,
        region: *mut c_void,
        page_type: c_int,
    ) -> Lispobj;
    fn os_allocate(size: usize) -> *mut u8;
    fn os_deallocate(addr: *mut u8, size: usize);
}

unsafe extern "C" {
    static mut widetag_names: [*const core::ffi::c_char; 64];
    static mut pre_verify_gen_0: c_int;
    static mut dynamic_space_size: usize;
    static mut bytes_consed_between_gcs: usize;
    static mut finalizer_thread_runflag: c_int;
}

#[unsafe(no_mangle)]
pub static mut page_table: *mut u8 = core::ptr::null_mut();
#[unsafe(no_mangle)]
pub static mut page_table_pages: c_int = 0;
#[unsafe(no_mangle)]
pub static mut gc_page_pins: *mut u8 = core::ptr::null_mut();
#[unsafe(no_mangle)]
pub static mut gc_active_p: bool = false;
#[unsafe(no_mangle)]
pub static mut bytes_allocated: usize = 0;
#[unsafe(no_mangle)]
pub static mut auto_gc_trigger: usize = 0;
#[unsafe(no_mangle)]
pub static mut gc_card_mark: *mut u8 = core::ptr::null_mut();
#[unsafe(no_mangle)]
pub static mut gc_card_table_mask: isize = 0;
#[unsafe(no_mangle)]
pub static mut gc_card_table_nbits: c_int = 0;
#[unsafe(no_mangle)]
pub static mut from_space: c_char = 0;
#[unsafe(no_mangle)]
pub static mut new_space: c_char = 0;
#[unsafe(no_mangle)]
pub static mut conservative_stack: bool = true;
#[unsafe(no_mangle)]
pub static mut pinned_objects: crate::hopscotch::HopscotchTable =
    crate::hopscotch::HopscotchTable::ZERO;
#[unsafe(no_mangle)]
pub static mut root_boxed_words_scanned: c_int = 0;
#[unsafe(no_mangle)]
pub static mut root_vector_words_scanned: c_int = 0;
#[unsafe(no_mangle)]
pub static mut root_mixed_words_scanned: c_int = 0;
#[unsafe(no_mangle)]
pub static mut gc_pin_count: c_int = 0;
#[unsafe(no_mangle)]
pub static mut gc_pinned_nwords: usize = 0;
#[unsafe(no_mangle)]
pub static mut gencgc_verbose: c_int = 0;
#[unsafe(no_mangle)]
pub static mut save_lisp_gc_iteration: c_int = 0;
#[unsafe(no_mangle)]
pub static mut n_lisp_gcs: c_int = 0;
#[unsafe(no_mangle)]
pub static mut small_generation_limit: c_char = 1;
#[unsafe(no_mangle)]
pub static mut large_allocation: usize = 0;
#[unsafe(no_mangle)]
pub static mut lisp_init_function: Lispobj = 0;
#[unsafe(no_mangle)]
pub static mut gencgc_alloc_profiler: c_int = 0;
#[unsafe(no_mangle)]
pub static mut show_gc_generation_throughput: c_int = 0;
#[unsafe(no_mangle)]
pub static mut tot_gc_nsec: core::ffi::c_long = 0;


#[repr(C)]
pub struct AllocRegion {
    pub free_pointer: *mut c_void,
    pub end_addr: *mut c_void,
    pub start_addr: *mut c_void,
}

#[unsafe(no_mangle)]
pub static mut gc_alloc_region: [AllocRegion; 6] = [const {
    AllocRegion {
        free_pointer: core::ptr::null_mut(),
        end_addr: core::ptr::null_mut(),
        start_addr: core::ptr::null_mut(),
    }
}; 6];

#[unsafe(no_mangle)]
pub static mut generations: [u64; NUM_GENERATIONS * SIZEOF_GENERATION / 8] =
    [0; NUM_GENERATIONS * SIZEOF_GENERATION / 8];

#[unsafe(no_mangle)]
pub static mut next_free_page: c_int = 0;

#[unsafe(no_mangle)]
pub static mut gencgc_oldest_gen_to_gc: c_char = HIGHEST_NORMAL_GENERATION as c_char;

#[unsafe(no_mangle)]
pub static mut gc_alloc_generation: c_char = 0;
static mut ALLOC_START_PAGES: [c_int; 8] = [0; 8];
static mut MAX_ALLOC_START_PAGE: c_int = 0;

#[unsafe(no_mangle)]
pub static mut gencgc_alloc_start_page: c_int = 0;

#[unsafe(no_mangle)]
pub static mut free_pages_lock: libc::pthread_mutex_t = libc::PTHREAD_MUTEX_INITIALIZER;

#[unsafe(no_mangle)]
pub static mut record_new_regions_below: c_int = 0;

#[unsafe(no_mangle)]
pub static mut dynspace_codeblob_tree_snapshot: Lispobj = 0;

#[unsafe(no_mangle)]
pub static mut pin_all_dynamic_space_code: c_int = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct NewArea {
    page: c_int,
    offset: usize,
    size: usize,
}

static mut NEW_AREAS_1: [NewArea; NUM_NEW_AREAS] =
    [NewArea { page: 0, offset: 0, size: 0 }; NUM_NEW_AREAS];
static mut NEW_AREAS_2: [NewArea; NUM_NEW_AREAS] =
    [NewArea { page: 0, offset: 0, size: 0 }; NUM_NEW_AREAS];

#[unsafe(no_mangle)]
static mut new_areas: *mut NewArea = core::ptr::null_mut();
#[unsafe(no_mangle)]
static mut new_areas_index: c_int = 0;
#[unsafe(no_mangle)]
pub static mut new_areas_index_hwm: c_int = 0;
#[unsafe(no_mangle)]
pub static mut new_unboxed_areas: c_int = 0;

#[unsafe(no_mangle)]
pub extern "C" fn acquire_gc_page_table_lock() {
    // SAFETY: the lock is initialized statically.
    unsafe {
        libc::pthread_mutex_lock(core::ptr::addr_of_mut!(free_pages_lock));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn release_gc_page_table_lock() {
    // SAFETY: the lock is initialized statically.
    unsafe {
        libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(free_pages_lock));
    }
}

unsafe fn acquire_free_pages_lock() {
    acquire_gc_page_table_lock();
}
unsafe fn release_free_pages_lock() {
    release_gc_page_table_lock();
}

#[inline]
unsafe fn page_ptr(page: c_int) -> *mut u8 {
    debug_assert!(
        page >= 0 && page <= unsafe { page_table_pages },
        "page index {page} outside [0, {}]",
        unsafe { page_table_pages }
    );
    unsafe { page_table.add(page as usize * SIZEOF_PAGE) }
}

unsafe fn page_type_of(page: c_int) -> u8 {
    unsafe { *page_ptr(page).add(OFFSET_PAGE__TYPE) }
}

unsafe fn set_page_type(page: c_int, value: u8) {
    unsafe { *page_ptr(page).add(OFFSET_PAGE__TYPE) = value };
}

unsafe fn page_gen(page: c_int) -> c_char {
    unsafe { *page_ptr(page).add(OFFSET_PAGE__GEN).cast::<c_char>() }
}

unsafe fn set_page_gen(page: c_int, value: c_char) {
    unsafe { *page_ptr(page).add(OFFSET_PAGE__GEN).cast::<c_char>() = value };
}

unsafe fn page_words_used(page: c_int) -> usize {
    let word = unsafe { page_ptr(page).add(OFFSET_PAGE__WORDS_USED).cast::<u16>().read_unaligned() };
    ((word & PAGE_WORDS_USED_MASK as u16) >> PAGE_WORDS_USED_MASK.trailing_zeros()) as usize
}

unsafe fn page_bytes_used(page: c_int) -> usize {
    unsafe { page_words_used(page) << WORD_SHIFT }
}

unsafe fn set_page_bytes_used(page: c_int, value: usize) {
    debug_assert!(value <= GENCGC_PAGE_BYTES as usize, "bytes used exceeds a page");
    debug_assert_eq!(value & (N_WORD_BYTES - 1), 0, "bytes used must be word-aligned");
    let slot = unsafe { page_ptr(page).add(OFFSET_PAGE__WORDS_USED).cast::<u16>() };
    let old = unsafe { slot.read_unaligned() };
    let mask = PAGE_WORDS_USED_MASK as u16;
    unsafe {
        slot.write_unaligned(
            (old & !mask)
                | ((((value >> WORD_SHIFT) as u16) << PAGE_WORDS_USED_MASK.trailing_zeros()) & mask),
        )
    };
}

unsafe fn page_free_p(page: c_int) -> bool {
    debug_assert!(page >= -1, "page index below the preceding sentinel");
    if page < 0 {
        return true;
    }
    unsafe { page_type_of(page) as u32 == FREE_PAGE_FLAG as u32 }
}

unsafe fn page_single_obj_p(page: c_int) -> bool {
    debug_assert!(page >= -1);
    if page < 0 {
        return false;
    }
    debug_assert!(page < unsafe { page_table_pages });
    unsafe { page_type_of(page) as u32 & SINGLE_OBJECT_FLAG as u32 != 0 }
}

unsafe fn page_scan_start(page: c_int) -> *mut u8 {
    unsafe { page_address(page).sub(page_scan_start_offset(page)) }
}

unsafe fn set_page_need_to_zero(page: c_int, value: bool) {
    let slot = unsafe { page_ptr(page).add(OFFSET_PAGE__WORDS_USED).cast::<u16>() };
    let old = unsafe { slot.read_unaligned() };
    unsafe { slot.write_unaligned((old & !1) | value as u16) };
}

unsafe fn page_starts_contiguous_block_p(page: c_int) -> bool {
    unsafe { page_ptr(page).add(OFFSET_PAGE__SCAN_START_OFFSET_).cast::<u32>().read_unaligned() == 0 }
}

unsafe fn set_page_scan_start_offset(page: c_int, offset: usize) {
    let scaled = if offset != 0 && offset.is_multiple_of(GENCGC_PAGE_BYTES as usize) {
        (offset >> (GENCGC_PAGE_SHIFT as usize - 1)) | 1
    } else {
        offset >> WORD_SHIFT
    };
    let scaled = scaled.min(u32::MAX as usize) as u32;
    unsafe {
        page_ptr(page).add(OFFSET_PAGE__SCAN_START_OFFSET_).cast::<u32>().write_unaligned(scaled)
    };
}

unsafe fn page_scan_start_offset(page: c_int) -> usize {
    let raw = unsafe {
        page_ptr(page).add(OFFSET_PAGE__SCAN_START_OFFSET_).cast::<u32>().read_unaligned()
    };
    if raw != u32::MAX {
        return ((raw & !1) as usize)
            << if raw & 1 != 0 { GENCGC_PAGE_SHIFT as usize - 1 } else { WORD_SHIFT };
    }
    let mut total = 0usize;
    loop {
        let index = page - total as c_int;
        let value = unsafe {
            page_ptr(index).add(OFFSET_PAGE__SCAN_START_OFFSET_).cast::<u32>().read_unaligned()
        };
        total += (value >> 1) as usize;
        if value != u32::MAX {
            return total << GENCGC_PAGE_SHIFT;
        }
    }
}

fn boxed_type_p(page_type: c_int) -> bool {
    page_type & PAGE_TYPE_MASK as c_int > PAGE_TYPE_UNBOXED_U32
}

fn is_code_type(page_type: c_int) -> bool {
    page_type & PAGE_TYPE_MASK as c_int == PAGE_TYPE_CODE_U32
}

#[inline]
unsafe fn region_field(region: *mut u8, offset: usize) -> *mut c_void {
    unsafe { *(region.add(offset).cast::<*mut c_void>()) }
}

#[inline]
unsafe fn set_region_field(region: *mut u8, offset: usize, value: *mut c_void) {
    unsafe { *(region.add(offset).cast::<*mut c_void>()) = value };
}

unsafe fn region_start(region: *mut u8) -> *mut c_void {
    unsafe { region_field(region, OFFSET_ALLOC_REGION__START_ADDR) }
}

unsafe fn region_end(region: *mut u8) -> *mut c_void {
    unsafe { region_field(region, OFFSET_ALLOC_REGION__END_ADDR) }
}

unsafe fn region_free(region: *mut u8) -> *mut c_void {
    unsafe { region_field(region, OFFSET_ALLOC_REGION__FREE_POINTER) }
}

unsafe fn set_region_start(region: *mut u8, value: *mut c_void) {
    unsafe { set_region_field(region, OFFSET_ALLOC_REGION__START_ADDR, value) };
}

unsafe fn set_region_end(region: *mut u8, value: *mut c_void) {
    unsafe { set_region_field(region, OFFSET_ALLOC_REGION__END_ADDR, value) };
}

unsafe fn set_region_free(region: *mut u8, value: *mut c_void) {
    unsafe { set_region_field(region, OFFSET_ALLOC_REGION__FREE_POINTER, value) };
}

unsafe fn add_generation_bytes(generation: c_char, bytes: usize) {
    debug_assert!(
        generation >= 0 && (generation as usize) < NUM_GENERATIONS,
        "generation {generation} out of range"
    );
    let base = core::ptr::addr_of_mut!(generations).cast::<u8>();
    let slot = unsafe {
        base.add(generation as usize * SIZEOF_GENERATION + OFFSET_GENERATION__BYTES_ALLOCATED)
            .cast::<u64>()
    };
    unsafe { *slot += bytes as u64 };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn reset_page_flags(page: c_int) {
    debug_assert!(
        page >= 0 && page < unsafe { page_table_pages },
        "reset_page_flags({page}) outside the page table"
    );
    unsafe {
        page_ptr(page).add(OFFSET_PAGE__SCAN_START_OFFSET_).cast::<u32>().write_unaligned(0);
        set_page_type(page, FREE_PAGE_FLAG as u8);
        *gc_page_pins.add(page as usize) = 0;
        let card = (page_address(page) as usize >> GENCGC_CARD_SHIFT)
            & gc_card_table_mask as usize;
        for i in 0..(GENCGC_PAGE_BYTES / GENCGC_CARD_BYTES) as usize {
            *gc_card_mark.add(card + i) = 0;
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ext_find_page_index(addr: *mut c_void) -> c_int {
    crate::gc_common::find_page_index(addr)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn get_alloc_start_page(page_type: u32) -> c_int {
    debug_assert!(page_type <= 7, "bad page type {page_type}");
    if page_type > 7 {
        lose(b"bad page_type\\0");
    }
    let global_start = unsafe { ALLOC_START_PAGES[page_type as usize] };
    let thread = unsafe { sb_current_thread() };
    if !thread.is_null() {
        let extra = unsafe {
            thread.add(crate::globals::dynamic_values_bytes as usize)
        };
        let (offset, applies) = match page_type as c_int {
            PAGE_TYPE_MIXED_U32 => (OFFSET_EXTRA_THREAD_DATA__MIXED_PAGE_HINT, true),
            PAGE_TYPE_CONS_U32 => (OFFSET_EXTRA_THREAD_DATA__CONS_PAGE_HINT, true),
            _ => (0, false),
        };
        if applies {
            let hint = unsafe { extra.add(offset).cast::<c_int>().read_unaligned() };
            if hint > 0 && hint <= global_start {
                unsafe { extra.add(offset).cast::<c_int>().write_unaligned(-1) };
                return hint;
            }
        }
    }
    global_start
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn set_alloc_start_page(page_type: u32, page: c_int) {
    debug_assert!(page_type <= 7, "bad page type {page_type}");
    debug_assert!(page >= 0, "negative page index {page}");
    if page_type > 7 {
        lose(b"bad page_type\\0");
    }
    unsafe {
        if page > MAX_ALLOC_START_PAGE {
            MAX_ALLOC_START_PAGE = page;
        }
        ALLOC_START_PAGES[page_type as usize] = page;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn reset_alloc_start_pages() {
    let initial = unsafe { gencgc_alloc_start_page };
    unsafe {
        ALLOC_START_PAGES = [initial; 8];
        MAX_ALLOC_START_PAGE = initial;
    }
}

unsafe fn page_extensible_p(index: c_int, generation: c_char, page_type: c_int) -> bool {
    let attributes = unsafe { *page_ptr(index).add(OFFSET_PAGE__TYPE).cast::<i16>() };
    let expected = ((generation as i16) << 8) | page_type as i16;
    attributes == expected
        && page_cards_all_marked_nonsticky(index) != 0
}

unsafe fn find_single_page(page_type: c_int, nbytes: isize, generation: c_char) -> c_int {
    debug_assert!(page_type == PAGE_TYPE_CONS_U32 || page_type == PAGE_TYPE_SMALL_MIXED_U32);
    debug_assert!(nbytes >= 0, "negative allocation size");
    debug_assert!(
        generation >= 0 && (generation as usize) < NUM_GENERATIONS,
        "generation {generation} out of range"
    );
    let mut page = unsafe { ALLOC_START_PAGES[page_type as usize] };
    let usage_allowance = if page_type == PAGE_TYPE_CONS_U32 {
        debug_assert!(nbytes <= crate::offsets::CONS_PAGE_USABLE_BYTES as isize);
        (CONS_SIZE as isize * MAX_CONSES_PER_PAGE as isize) - (nbytes >> WORD_SHIFT)
    } else {
        debug_assert!(page_type == PAGE_TYPE_SMALL_MIXED_U32);
        GENCGC_PAGE_BYTES as isize / N_WORD_BYTES as isize - (nbytes >> WORD_SHIFT)
    };
    while page < unsafe { page_table_pages } {
        if unsafe { page_words_used(page) as isize <= usage_allowance }
            && (unsafe { page_free_p(page) }
                || unsafe { page_extensible_p(page, generation, page_type) })
        {
            return page;
        }
        page += 1;
    }
    let mut min_used = GENCGC_PAGE_WORDS as isize;
    page = unsafe { ALLOC_START_PAGES[page_type as usize] };
    while page < unsafe { page_table_pages } {
        let used = unsafe { page_words_used(page) as isize };
        if used < min_used && unsafe { page_extensible_p(page, generation, page_type) } {
            min_used = used;
        }
        page += 1;
    }
    let mut bytes_avail = if page_type == PAGE_TYPE_CONS_U32 {
        crate::offsets::CONS_PAGE_USABLE_BYTES as isize - (min_used << WORD_SHIFT)
    } else {
        GENCGC_PAGE_BYTES as isize - (min_used << WORD_SHIFT)
    };
    if bytes_avail < 0 {
        bytes_avail = 0;
    }
    unsafe { gc_heap_exhausted_error_or_lose(bytes_avail, nbytes) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_alloc_new_region(
    nbytes: isize,
    page_type: c_int,
    alloc_region: *mut u8,
    unlock: c_int,
) -> *mut c_void {
    debug_assert!(nbytes >= 0, "negative allocation size");
    debug_assert!(page_type > 0 && page_type <= 7, "invalid page type {page_type}");
    debug_assert!(!alloc_region.is_null(), "null allocation region");
    debug_assert_eq!(
        alloc_region as usize % core::mem::align_of::<AllocRegion>(),
        0,
        "misaligned allocation region"
    );
    debug_assert!(unlock == 0 || unlock == 1, "unlock must be a boolean");
    debug_assert!(unsafe { region_start(alloc_region).is_null() }, "region must be closed");
    if page_type == PAGE_TYPE_CONS_U32 || page_type == PAGE_TYPE_SMALL_MIXED_U32 {
        debug_assert!(unlock == 0, "single-page region must not unlock");
        let page = unsafe { find_single_page(page_type, nbytes, gc_alloc_generation) };
        if page + 1 > unsafe { next_free_page } {
            unsafe { next_free_page = page + 1 };
        }
        unsafe {
            set_page_gen(page, gc_alloc_generation);
            set_page_type(page, (OPEN_REGION_FLAG | page_type) as u8);
        }
        if unsafe { page_words_used(page) } == 0 {
            unsafe { crate::gc_common::prepare_pages(true, page, page, page_type, gc_alloc_generation) };
        }
        debug_assert!(unsafe {
            page_scan_start_offset(page) == 0
        });
        let start = unsafe { page_address(page).add(page_bytes_used(page)) };
        let end = if page_type == PAGE_TYPE_CONS_U32 {
            unsafe { page_address(page).add(crate::offsets::CONS_PAGE_USABLE_BYTES).cast() }
        } else {
            {
                let start_addr = start as usize;
                let aligned = start_addr & !(GENCGC_CARD_BYTES as usize - 1);
                (aligned + GENCGC_CARD_BYTES as usize) as *mut c_void
            }
        };
        unsafe {
            set_region_start(alloc_region, start.cast());
            set_region_end(alloc_region, end);
            set_region_free(alloc_region, start.cast());
        }
        debug_assert_eq!({ crate::gc_common::find_page_index(start.cast()) }, page);
        return unsafe { region_free(alloc_region) };
    }

    let mut first_page = unsafe { get_alloc_start_page(page_type as u32) };
    let last_page = unsafe {
        gc_find_freeish_pages(
            &mut first_page,
            nbytes,
            (if nbytes >= GENCGC_PAGE_BYTES as isize { SINGLE_FLAG } else { 0 })
                | page_type,
            gc_alloc_generation,
        )
    };
    let start = unsafe { page_address(first_page).add(page_bytes_used(first_page)) };
    unsafe {
        set_region_start(alloc_region, start.cast());
        set_region_free(alloc_region, start.cast());
        set_region_end(alloc_region, page_address(last_page + 1).cast());
    }
    debug_assert_eq!({ crate::gc_common::find_page_index(start.cast()) }, first_page);
    if unsafe { page_words_used(first_page) } != 0 {
        debug_assert_eq!(unsafe { page_type_of(first_page) as c_int }, page_type);
        let generation = unsafe { gc_alloc_generation };
        debug_assert_eq!(unsafe { page_gen(first_page) }, generation);
    } else {
        unsafe { set_page_gen(first_page, gc_alloc_generation) };
    }
    unsafe { set_page_type(first_page, (OPEN_REGION_FLAG | page_type) as u8) };
    let mut i = first_page + 1;
    while i <= last_page {
        unsafe {
            set_page_type(i, (OPEN_REGION_FLAG | page_type) as u8);
            set_page_gen(i, gc_alloc_generation);
            set_page_scan_start_offset(i, page_address(i) as usize - start as usize);
        }
        i += 1;
    }
    if unlock != 0 {
        unsafe { release_free_pages_lock() };
    }
    let mut first = first_page;
    if unsafe { page_words_used(first_page) } != 0 {
        first += 1;
    }
    if first <= last_page {
        unsafe { crate::gc_common::prepare_pages(true, first, last_page, page_type, gc_alloc_generation) };
    }
    unsafe { region_free(alloc_region) }
}

#[inline]
fn npage_bytes(npages: c_int) -> usize {
    GENCGC_PAGE_BYTES as usize * npages as usize
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn add_new_area(first_page: c_int, offset: usize, size: usize) {
    debug_assert!(first_page >= 0, "negative page index");
    debug_assert!(offset <= GENCGC_PAGE_BYTES as usize, "area offset exceeds a page");
    if first_page >= unsafe { record_new_regions_below } {
        return;
    }
    let index = unsafe { new_areas_index };
    if index as usize >= NUM_NEW_AREAS {
        return;
    }
    let new_area_start = npage_bytes(first_page) + offset;
    let mut i = index - 1;
    let mut c = 0;
    while i >= 0 && c < 8 {
        let area = unsafe { *new_areas.add(i as usize) };
        let area_end = npage_bytes(area.page) + area.offset + area.size;
        if new_area_start == area_end {
            unsafe { (*new_areas.add(i as usize)).size += size };
            return;
        }
        i -= 1;
        c += 1;
    }
    let slot = unsafe { new_areas.add(index as usize) };
    unsafe {
        (*slot).page = first_page;
        (*slot).offset = offset;
        (*slot).size = size;
        new_areas_index = index + 1;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_close_region(alloc_region: *mut u8, page_type: c_int) { {
    debug_assert!(!alloc_region.is_null(), "null allocation region");
    debug_assert_eq!(
        alloc_region as usize % core::mem::align_of::<AllocRegion>(),
        0,
        "misaligned allocation region"
    );
    debug_assert!(page_type > 0 && page_type <= 7, "invalid page type {page_type}");
    debug_assert!(!region_start(alloc_region).is_null(), "region is already closed");
    let first_page = { crate::gc_common::find_page_index(region_start(alloc_region)) };
    debug_assert!(first_page >= 0, "region start is outside dynamic space");
    let mut type_ = { page_type_of(first_page) as c_int };
    debug_assert!(type_ & OPEN_REGION_FLAG != 0);
    let page_base = { page_address(first_page) };
    let orig_first_page_bytes_used = { page_bytes_used(first_page) };
    debug_assert_eq!({ region_start(alloc_region) }, page_base.add(orig_first_page_bytes_used).cast());
    type_ ^= OPEN_REGION_FLAG;
    set_page_type(first_page, type_ as u8);

    let mut next_page = first_page + 1;
    let free_pointer = { region_free(alloc_region) };
    if free_pointer != { region_start(alloc_region) } {
        if orig_first_page_bytes_used == 0 {
            debug_assert!({ page_starts_contiguous_block_p(first_page) });
        }
        debug_assert_eq!({ page_type_of(first_page) as c_int }, page_type);
        debug_assert_eq!({ page_gen(first_page) }, { gc_alloc_generation });
        let mut bytes_used = free_pointer as usize - page_base as usize;
        let mut more = bytes_used > GENCGC_PAGE_BYTES as usize;
        if more {
            bytes_used = GENCGC_PAGE_BYTES as usize;
        }
        set_page_bytes_used(first_page, bytes_used);
        let mut region_size = bytes_used - orig_first_page_bytes_used;
        while more {
            debug_assert_eq!(
                { page_type_of(next_page) as c_int },
                (OPEN_REGION_FLAG) | page_type
            );
            set_page_type(next_page, ({ page_type_of(next_page) } as c_int ^ OPEN_REGION_FLAG) as u8);
            debug_assert_eq!({ page_words_used(next_page) }, 0);
            debug_assert_eq!({ page_gen(next_page) }, { gc_alloc_generation });
            let page_base = { page_address(next_page) };
            debug_assert_eq!(
                { page_scan_start_offset(next_page) },
                page_base as usize - { region_start(alloc_region) } as usize
            );
            bytes_used = free_pointer as usize - page_base as usize;
            more = bytes_used > GENCGC_PAGE_BYTES as usize;
            if more {
                bytes_used = GENCGC_PAGE_BYTES as usize;
            }
            set_page_bytes_used(next_page, bytes_used);
            region_size += bytes_used;
            next_page += 1;
        }
        debug_assert_eq!(
            free_pointer as usize - { region_start(alloc_region) } as usize,
            region_size
        );
        {
            bytes_allocated += region_size;
            add_generation_bytes(gc_alloc_generation, region_size);
            set_alloc_start_page(page_type as u32, next_page - 1);
        }
        if boxed_type_p(page_type) {
            add_new_area(first_page, orig_first_page_bytes_used, region_size);
        } else {
            new_unboxed_areas = 1;
        }
    } else if orig_first_page_bytes_used == 0 {
        reset_page_flags(first_page);
    }

    let region_last_page =
        { crate::gc_common::find_page_index(region_end(alloc_region).cast::<u8>().sub(1).cast()) };
    while next_page <= region_last_page {
        debug_assert_eq!({ page_words_used(next_page) }, 0);
        reset_page_flags(next_page);
        next_page += 1;
    }
    {
        set_region_free(alloc_region, 0x1000 as *mut c_void);
        set_region_end(alloc_region, 0x1000 as *mut c_void);
        set_region_start(alloc_region, core::ptr::null_mut());
    }
}}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_alloc_large(nbytes: isize, page_type: c_int) -> *mut c_void {
    debug_assert!(nbytes >= 0, "negative allocation size");
    debug_assert!(page_type > 0 && page_type <= 7, "invalid page type {page_type}");
    let mut page_type = page_type;
    if page_type == PAGE_TYPE_BOXED_U32 || page_type == PAGE_TYPE_SMALL_MIXED_U32 {
        page_type = PAGE_TYPE_MIXED_U32;
    }
    let locked = !unsafe { gc_active_p };
    if locked {
        unsafe { acquire_free_pages_lock() };
    }
    let mut first_page = unsafe { MAX_ALLOC_START_PAGE };
    let last_page = unsafe {
        gc_find_freeish_pages(
            &mut first_page,
            nbytes,
            SINGLE_FLAG | page_type,
            gc_alloc_generation,
        )
    };
    unsafe { MAX_ALLOC_START_PAGE = last_page };
    let mut page = first_page;
    while page <= last_page {
        debug_assert_eq!(unsafe { page_words_used(page) }, 0);
        unsafe {
            set_page_type(page, (SINGLE_FLAG | page_type) as u8);
            set_page_gen(page, gc_alloc_generation);
        }
        page += 1;
    }
    let nwords = nbytes as usize >> WORD_SHIFT;
    let addr = { page_address(first_page) };
    unsafe { *addr.cast::<Lispobj>() = make_filler_header(nwords) };
    let mut scan_start_offset = 0usize;
    page = first_page;
    while page < last_page {
        unsafe {
            set_page_scan_start_offset(page, scan_start_offset);
            set_page_bytes_used(page, GENCGC_PAGE_BYTES as usize);
        }
        scan_start_offset += GENCGC_PAGE_BYTES as usize;
        page += 1;
    }
    let final_bytes_used = nbytes as usize - scan_start_offset;
    unsafe {
        set_page_scan_start_offset(last_page, scan_start_offset);
        set_page_bytes_used(last_page, final_bytes_used);
        bytes_allocated += nbytes as usize;
        add_generation_bytes(gc_alloc_generation, nbytes as usize);
    }
    if locked {
        unsafe { release_free_pages_lock() };
    }
    unsafe { crate::gc_common::prepare_pages(false, first_page, last_page, page_type, gc_alloc_generation) };
    if boxed_type_p(page_type) {
        unsafe { add_new_area(first_page, 0, nbytes as usize) };
    } else {
        unsafe { new_unboxed_areas = 1 };
    }
    unsafe { *addr.cast::<Lispobj>() = 0 };
    addr.cast()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_find_freeish_pages(
    restart_page_ptr: *mut c_int,
    nbytes: isize,
    page_type: c_int,
    generation: c_char,
) -> c_int {
    debug_assert!(!restart_page_ptr.is_null(), "null restart page pointer");
    debug_assert!(nbytes >= 0, "negative allocation size");
    debug_assert!(
        page_type & !(SINGLE_OBJECT_FLAG as c_int | PAGE_TYPE_MASK as c_int) == 0,
        "invalid page type flags {page_type}"
    );
    debug_assert!(
        generation >= 0 && (generation as usize) < NUM_GENERATIONS,
        "generation {generation} out of range"
    );
    let mut most_bytes_found_from = 0;
    let mut most_bytes_found_to = 0;
    let mut first_page = unsafe { *restart_page_ptr };
    let nbytes_goal = nbytes;
    let mut bytes_found: isize;
    let mut most_bytes_found = 0isize;
    let multi_object = page_type & SINGLE_FLAG == 0;
    let page_type = page_type & !(SINGLE_FLAG);
    while first_page < unsafe { page_table_pages } {
        if unsafe { page_free_p(first_page) } {
            debug_assert_eq!(unsafe { page_words_used(first_page) }, 0);
            bytes_found = GENCGC_PAGE_BYTES as isize;
        } else if multi_object {
            bytes_found = GENCGC_PAGE_BYTES as isize
                - unsafe { page_bytes_used(first_page) } as isize;
            if bytes_found <= 0
                || !unsafe { page_extensible_p(first_page, generation, page_type) }
            {
                first_page += 1;
                continue;
            }
            if bytes_found < nbytes && !is_code_type(page_type) {
                if bytes_found > most_bytes_found {
                    most_bytes_found = bytes_found;
                }
                first_page += 1;
                continue;
            }
        } else {
            first_page += 1;
            continue;
        }
        let mut last_page = first_page + 1;
        while bytes_found < nbytes_goal
            && unsafe { page_free_p(last_page) }
            && last_page < unsafe { page_table_pages }
        {
            bytes_found += GENCGC_PAGE_BYTES as isize;
            debug_assert_eq!(unsafe { page_words_used(last_page) }, 0);
            last_page += 1;
        }
        if bytes_found > most_bytes_found {
            most_bytes_found = bytes_found;
            most_bytes_found_from = first_page;
            most_bytes_found_to = last_page;
        }
        if bytes_found >= nbytes_goal {
            break;
        }
        first_page = last_page;
    }
    let restart_page = first_page + 1;
    if most_bytes_found < nbytes {
        debug_assert!(restart_page >= unsafe { page_table_pages });
        unsafe { gc_heap_exhausted_error_or_lose(most_bytes_found, nbytes) };
    }
    debug_assert!(most_bytes_found_to != 0);
    if most_bytes_found_to > unsafe { next_free_page } {
        unsafe { next_free_page = most_bytes_found_to };
    }
    unsafe { *restart_page_ptr = most_bytes_found_from };
    most_bytes_found_to - 1
}

unsafe fn new_region(region: *mut u8, nbytes: isize, page_type: c_int) -> *mut c_void {
    debug_assert!(!region.is_null(), "null allocation region");
    debug_assert!(nbytes >= 0, "negative allocation size");
    debug_assert!(page_type > 0 && page_type <= 7, "invalid page type {page_type}");
    if !unsafe { region_start(region) }.is_null() {
        unsafe { gc_close_region(region, page_type) };
    }
    let new_obj = unsafe { gc_alloc_new_region(nbytes, page_type, region, 0) };
    unsafe { set_region_free(region, new_obj.cast::<u8>().offset(nbytes).cast()) };
    debug_assert!(unsafe { region_free(region) } <= unsafe { region_end(region) });
    new_obj
}

#[inline]
fn align_down(value: usize, alignment: usize) -> usize {
    value & !(alignment - 1)
}

#[inline]
fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn collector_alloc_fallback(
    region: *mut u8,
    nbytes: isize,
    page_type: c_int,
) -> *mut c_void {
    debug_assert!(!region.is_null(), "null allocation region");
    debug_assert!(nbytes >= 0, "negative allocation size");
    debug_assert!(page_type > 0 && page_type <= 7, "invalid page type {page_type}");
    if nbytes >= LARGE_OBJECT_SIZE as isize {
        return unsafe { gc_alloc_large(nbytes, page_type) };
    }
    if page_type != PAGE_TYPE_SMALL_MIXED_U32 {
        return unsafe { new_region(region, nbytes, page_type) };
    }

    const SMALL_MIXED_NWORDS_LIMIT: isize = 10;
    const SMALL_MIXED_NBYTES_LIMIT: isize =
        SMALL_MIXED_NWORDS_LIMIT * N_WORD_BYTES as isize;
    if nbytes > GENCGC_CARD_BYTES as isize {
        return unsafe { new_region(mixed_region(), nbytes, PAGE_TYPE_MIXED_U32) };
    }
    if unsafe { region_start(region) }.is_null() {
        let request = if nbytes > SMALL_MIXED_NBYTES_LIMIT {
            SMALL_MIXED_NBYTES_LIMIT
        } else {
            nbytes
        };
        let new_obj = unsafe { gc_alloc_new_region(request, page_type, region, 0) };
        let new_freeptr = new_obj.cast::<u8>().wrapping_offset(nbytes);
        if new_freeptr <= unsafe { region_end(region) }.cast() {
            unsafe { set_region_free(region, new_freeptr.cast()) };
            return new_obj;
        }
    }
    let fpi = unsafe { crate::gc_common::find_page_index(region_start(region)) };
    let lpi = unsafe {
        crate::gc_common::find_page_index(region_end(region).cast::<u8>().sub(1).cast())
    };
    debug_assert_eq!(fpi, lpi);
    debug_assert!(unsafe { page_type_of(fpi) as c_int & OPEN_REGION_FLAG } != 0);
    let mut page_base = align_down(unsafe { region_start(region) } as usize, GENCGC_PAGE_BYTES as usize);
    let mut next_card = align_up(unsafe { region_free(region) } as usize, GENCGC_CARD_BYTES as usize);
    if next_card < page_base + GENCGC_PAGE_BYTES as usize {
        let fill_nbytes = next_card as isize - unsafe { region_free(region) } as isize;
        if fill_nbytes != 0 {
            let fill_nwords = fill_nbytes >> WORD_SHIFT;
            if fill_nwords >= SMALL_MIXED_NWORDS_LIMIT {
                return unsafe { new_region(mixed_region(), nbytes, PAGE_TYPE_MIXED_U32) };
            }
            unsafe { *region_free(region).cast::<Lispobj>() = make_filler_header(fill_nwords as usize) };
        }
        unsafe { set_region_end(region, (next_card + GENCGC_CARD_BYTES as usize) as *mut c_void) };
        let new_obj = next_card as *mut c_void;
        unsafe { set_region_free(region, (next_card as isize + nbytes) as *mut c_void) };
        debug_assert!(unsafe { region_free(region) } <= unsafe { region_end(region) });
        return new_obj;
    }
    if nbytes > SMALL_MIXED_NBYTES_LIMIT {
        return unsafe { new_region(mixed_region(), nbytes, PAGE_TYPE_MIXED_U32) };
    }
    if !unsafe { region_start(region) }.is_null() {
        unsafe { gc_close_region(region, page_type) };
    }
    let mut new_obj = unsafe { gc_alloc_new_region(nbytes, page_type, region, 0) };
    let new_freeptr = new_obj.cast::<u8>().wrapping_offset(nbytes);
    if new_freeptr <= unsafe { region_end(region) }.cast() {
        unsafe { set_region_free(region, new_freeptr.cast()) };
    } else {
        next_card = align_up(new_obj as usize, GENCGC_CARD_BYTES as usize);
        page_base = align_down(unsafe { region_start(region) } as usize, GENCGC_PAGE_BYTES as usize);
        debug_assert!(next_card < page_base + GENCGC_PAGE_BYTES as usize);
        let fill_nbytes = next_card as isize - new_obj as isize;
        if fill_nbytes != 0 {
            let fill_nwords = fill_nbytes >> WORD_SHIFT;
            unsafe { *region_free(region).cast::<Lispobj>() = make_filler_header(fill_nwords as usize) };
        }
        unsafe { set_region_end(region, (next_card + GENCGC_CARD_BYTES as usize) as *mut c_void) };
        new_obj = next_card as *mut c_void;
        unsafe { set_region_free(region, (next_card as isize + nbytes) as *mut c_void) };
        debug_assert!(unsafe { region_free(region) } <= unsafe { region_end(region) });
    }
    new_obj
}

fn mixed_region() -> *mut u8 {
    core::ptr::addr_of_mut!(gc_alloc_region).cast::<u8>()
}

fn make_filler_header(nwords: usize) -> Lispobj {
    ((nwords as Lispobj) << 32) | crate::genesis::FILLER_WIDETAG as Lispobj
}

unsafe fn generation_bytes_allocated(generation: c_char) -> *mut u64 {
    debug_assert!(
        generation >= 0 && (generation as usize) < NUM_GENERATIONS,
        "generation {generation} out of range"
    );
    let base = core::ptr::addr_of_mut!(generations).cast::<u8>();
    unsafe {
        base.add(generation as usize * SIZEOF_GENERATION + OFFSET_GENERATION__BYTES_ALLOCATED)
            .cast::<u64>()
    }
}

/// # Safety
///
/// PAGE, PAGE_TYPE and GEN must describe one page of a single-object
/// allocation, and that page must still belong to FROM-SPACE.
unsafe fn check_and_set_pte_fields(
    page: c_int,
    first_page: c_int,
    old_allocated: c_int,
    new_allocated: c_int,
    new_gen: c_char,
) {
    debug_assert_eq!(unsafe { page_type_of(page) as c_int }, old_allocated);
    debug_assert_eq!(unsafe { page_gen(page) as c_int }, unsafe { from_space } as c_int);
    debug_assert_eq!(
        unsafe { page_scan_start_offset(page) },
        npage_bytes(page - first_page),
        "page does not start a contiguous block"
    );
    unsafe {
        set_page_gen(page, new_gen);
        set_page_type(page, new_allocated as u8);
    }
}

/// Free trailing pages of a shrunken large object and reassign the
/// generation / page type of the pages it keeps.
///
/// # Safety
///
/// FIRST_PAGE starts a single-object allocation containing an object of
/// NWORDS words.  NEW_GEN is a valid generation and NEW_ALLOCATED is a
/// valid page type (possibly with SINGLE_OBJECT_FLAG).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adjust_obj_ptes(
    first_page: c_int,
    nwords: isize,
    new_gen: c_char,
    new_allocated: c_int,
) -> usize {
    debug_assert!(first_page >= 0, "negative page index");
    debug_assert!(nwords > 0, "object must occupy at least one word");
    debug_assert!(
        new_gen >= 0 && (new_gen as usize) < NUM_GENERATIONS,
        "generation {new_gen} out of range"
    );
    let old_allocated = unsafe { page_type_of(first_page) as c_int };
    let mut remaining_bytes = nwords * N_WORD_BYTES as isize;
    let n_full_pages = nwords / (GENCGC_PAGE_BYTES as isize / N_WORD_BYTES as isize);
    let excess = remaining_bytes as usize & (GENCGC_PAGE_BYTES as usize - 1);
    let final_page = first_page + (n_full_pages as c_int - 1) + (excess != 0) as c_int;

    if (!(n_full_pages != 0)
        || unsafe { page_words_used(first_page + n_full_pages as c_int - 1) }
            == GENCGC_PAGE_WORDS)
        && (excess == 0 || unsafe { page_bytes_used(final_page) } == excess)
        && unsafe { page_starts_contiguous_block_p(1 + final_page) }
    {
        if old_allocated == new_allocated {
            for page in first_page..=final_page {
                unsafe { set_page_gen(page, new_gen) };
            }
        } else {
            for page in first_page..=final_page {
                unsafe {
                    set_page_type(page, new_allocated as u8);
                    set_page_gen(page, new_gen);
                }
            }
        }
        return 0;
    }

    debug_assert!(unsafe { page_starts_contiguous_block_p(first_page) });
    let mut page = first_page;
    while remaining_bytes > GENCGC_PAGE_BYTES as isize {
        debug_assert_eq!(
            unsafe { page_words_used(page) },
            GENCGC_PAGE_WORDS,
            "interior page of a large object is not full"
        );
        unsafe {
            check_and_set_pte_fields(
                page,
                first_page,
                old_allocated,
                new_allocated,
                new_gen,
            )
        };
        remaining_bytes -= GENCGC_PAGE_BYTES as isize;
        page += 1;
    }

    debug_assert!(unsafe { page_bytes_used(page) } as isize >= remaining_bytes);
    unsafe {
        check_and_set_pte_fields(page, first_page, old_allocated, new_allocated, new_gen)
    };

    let mut prev_bytes_used = unsafe { page_bytes_used(page) };
    unsafe { set_page_bytes_used(page, remaining_bytes as usize) };
    let mut bytes_freed = prev_bytes_used - remaining_bytes as usize;

    page += 1;
    while prev_bytes_used == GENCGC_PAGE_BYTES as usize
        && unsafe { page_gen(page) as c_int } == unsafe { from_space } as c_int
        && unsafe { page_type_of(page) as c_int } == old_allocated
        && unsafe { page_scan_start_offset(page) } == npage_bytes(page - first_page)
    {
        debug_assert!(page_cards_all_marked_nonsticky(page) != 0);
        // The tail of a shrunken object must already have been zeroed.
        let words = page_address(page).cast::<Lispobj>();
        for i in 0..(GENCGC_PAGE_BYTES as usize / N_WORD_BYTES) {
            debug_assert_eq!(
                unsafe { words.add(i).read_unaligned() },
                0,
                "non-zeroed trailer of shrunken object"
            );
        }
        prev_bytes_used = unsafe { page_bytes_used(page) };
        unsafe { set_page_need_to_zero(page, true) };
        unsafe { set_page_bytes_used(page, 0) };
        unsafe { reset_page_flags(page) };
        bytes_freed += prev_bytes_used;
        page += 1;
    }

    debug_assert!(bytes_freed != 0, "shrinking freed no bytes");
    bytes_freed
}

/// `copy_potential_large_object`: promote a large object in place, or
/// copy it normally.
///
/// # Safety
///
/// OBJECT is a tagged pointer into FROM-SPACE and NWORDS is its even
/// object size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn copy_potential_large_object(
    object: Lispobj,
    nwords: isize,
    region: *mut c_void,
    page_type: c_int,
) -> Lispobj {
    debug_assert!(is_lisp_pointer(object), "object must be tagged");
    debug_assert!(nwords > 0 && nwords & 1 == 0, "object size must be even");
    let first_page = crate::gc_common::find_page_index(object as *mut c_void);
    debug_assert!(first_page >= 0, "object is not in dynamic space");
    debug_assert_eq!(
        unsafe { page_gen(first_page) as c_int },
        unsafe { from_space } as c_int,
        "object is not in from-space"
    );

    let nbytes = nwords as usize * N_WORD_BYTES;
    let page_bytes = GENCGC_PAGE_BYTES as usize;
    let rounded = (nbytes + page_bytes - 1) & !(page_bytes - 1);
    if unsafe { page_single_obj_p(first_page) }
        && (nbytes >= LARGE_OBJECT_SIZE || rounded - nbytes < rounded / 128)
    {
        let mut page_type = page_type;
        if page_type == PAGE_TYPE_BOXED_U32 || page_type == PAGE_TYPE_SMALL_MIXED_U32 {
            page_type = PAGE_TYPE_MIXED_U32;
        }
        let new_allocated = SINGLE_FLAG | page_type;
        let new_gen = unsafe { new_space };
        let bytes_freed = unsafe { adjust_obj_ptes(first_page, nwords, new_gen, new_allocated) };

        unsafe {
            *generation_bytes_allocated(from_space) -= (bytes_freed + nbytes) as u64;
            *generation_bytes_allocated(new_gen) += nbytes as u64;
            bytes_allocated -= bytes_freed;
            crate::globals::gc_in_situ_live_nwords += nbytes >> WORD_SHIFT;
        }
        if boxed_type_p(page_type) {
            unsafe { add_new_area(first_page, 0, nbytes) };
        } else {
            unsafe { new_unboxed_areas = 1 };
        }
        return object;
    }
    unsafe { sb_gc_copy_object(object, nwords as usize, region, page_type) }
}

/// Copy an unboxed object into the unboxed allocation region.
///
/// # Safety
///
/// OBJECT is a tagged pointer into FROM-SPACE and NWORDS is its object
/// size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn copy_unboxed_object(object: Lispobj, nwords: isize) -> Lispobj {
    debug_assert!(is_lisp_pointer(object), "object must be tagged");
    debug_assert!(nwords > 0, "object must occupy at least one word");
    let region = unsafe { core::ptr::addr_of_mut!(gc_alloc_region[2]).cast::<c_void>() };
    unsafe {
        sb_gc_copy_object(object, nwords as usize, region, PAGE_TYPE_UNBOXED_U32)
    }
}

fn gc_search_space(start: *mut Lispobj, pointer: *mut c_void) -> *mut Lispobj {
    // SAFETY: START begins a space and POINTER is inside it.
    unsafe {
        gc_search_space3(
            pointer,
            start,
            (1 + ((pointer as Lispobj) | LOWTAG_MASK as Lispobj)) as *mut c_void,
        )
    }
}

fn static_symbol_value(offset: usize) -> Lispobj {
    // SAFETY: static space is mapped.
    unsafe { *((crate::globals::STATIC_SPACE_START + offset) as *const Lispobj) }
}

/// Find the object containing POINTER in dynamic space.
///
/// # Safety
///
/// POINTER may be any address, including one outside dynamic space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn search_dynamic_space(pointer: *mut c_void) -> *mut Lispobj {
    let page_index = crate::gc_common::find_page_index(pointer);
    if unsafe { page_free_p(page_index) } {
        return core::ptr::null_mut();
    }

    let page_type = unsafe { page_type_of(page_index) as c_int } & PAGE_TYPE_MASK as c_int;
    if page_type == PAGE_TYPE_CODE_U32
        && unsafe { page_gen(page_index) as c_int } == 0
    {
        let snapshot = unsafe { dynspace_codeblob_tree_snapshot };
        let tree = if snapshot != 0 {
            snapshot
        } else {
            static_symbol_value(crate::offsets::DYNSPACE_CODEBLOB_TREE_VALUE_OFFSET)
        };
        let node = unsafe {
            crate::search::brothertree_find_lesseql(pointer as usize, tree)
        };
        if node != nil() {
            let found = unsafe {
                *((node - BINARY_NODE_LOWTAG + 8) as *const *mut Lispobj)
            };
            let widetag = unsafe { widetag_of(found.cast()) };
            if widetag != CODE_HEADER_WIDETAG && widetag != FUNCALLABLE_INSTANCE_WIDETAG {
                lose(b"header not OK for code page\0");
            }
            let nwords = unsafe { object_size(found) };
            let upper_bound = unsafe { found.add(nwords as usize) };
            if pointer < upper_bound.cast() {
                return found;
            }
        }
    }

    let limit = unsafe {
        page_address(page_index).add(page_bytes_used(page_index))
    };
    if pointer > limit.cast() {
        return core::ptr::null_mut();
    }
    let start = if page_type == PAGE_TYPE_SMALL_MIXED_U32 || page_type == PAGE_TYPE_CONS_U32 {
        ((pointer as usize) & !(GENCGC_CARD_BYTES as usize - 1)) as *mut Lispobj
    } else {
        unsafe { page_scan_start(page_index).cast() }
    };
    gc_search_space(start, pointer)
}

const AMBIGUOUS_POINTER: Lispobj = 1;
// binary_node is a struct instance, and INSTANCE() strips its 3 lowtag bits.
const BINARY_NODE_LOWTAG: Lispobj = 3;

fn lowtag_of(obj: Lispobj) -> u32 {
    (obj & LOWTAG_MASK as Lispobj) as u32
}

fn make_lispobj(ptr: *const u8, lowtag: u32) -> Lispobj {
    ptr as Lispobj | lowtag as Lispobj
}

fn listp(obj: Lispobj) -> bool {
    lowtag_of(obj) == LIST_POINTER_LOWTAG
}

fn other_immediate_lowtag_p(header: Lispobj) -> bool {
    (lowtag_of(header) & 3) == OTHER_IMMEDIATE_0_LOWTAG
}

fn compute_lispobj(base: *const Lispobj) -> Lispobj {
    let widetag = unsafe { *base } & WIDETAG_MASK as Lispobj;
    // SAFETY: the generated table has one entry per widetag byte.
    let lowtag = crate::gc_common::widetag_lowtag[widetag] & LOWTAG_MASK as u8;
    make_lispobj(base.cast(), lowtag as u32)
}

fn widetag_good_for_boxed_page_p(widetag: u32) -> bool {
    (crate::offsets::WIDETAG_GOOD_FOR_BOXED_PAGE_MASK >> (widetag >> 2)) & 1 != 0
}

fn specialized_vector_widetag_p(widetag: u32) -> bool {
    (crate::offsets::SPECIALIZED_VECTOR_WIDETAG_MASK >> (widetag >> 2)) & 1 != 0
}

fn instruction_ptr_p(pointer: *mut c_char, start: *mut Lispobj) -> bool {
    // SAFETY: START is an object start.
    unsafe {
        widetag_of(start.cast()) == CODE_HEADER_WIDETAG
            && pointer as usize >= crate::gc_common::code_text_start(start) as usize
    }
}

fn plausible_tag_p(addr: Lispobj) -> bool {
    // SAFETY: ADDR is within a page whose used bytes cover it.
    unsafe {
        if listp(addr) {
            let cons = native_pointer(addr).cast::<Lispobj>();
            let car = *cons;
            let cdr = *cons.add(1);
            return is_cons_half(car) && is_cons_half(cdr) && car != Lispobj::MAX;
        }
        let widetag = widetag_of(native_pointer(addr));
        other_immediate_lowtag_p(widetag as Lispobj)
            && lowtag_of(addr)
                == (crate::gc_common::widetag_lowtag[widetag as usize] & LOWTAG_MASK as u8) as u32
    }
}

fn lowtag_ok_for_page_type(ptr: Lispobj, page_type: c_int) -> bool {
    if lowtag_of(ptr) == LIST_POINTER_LOWTAG {
        page_type == PAGE_TYPE_CONS_U32
    } else {
        page_type != PAGE_TYPE_CONS_U32
    }
}

fn potential_largeobj_p(widetag: u32) -> bool {
    widetag == BIGNUM_WIDETAG
        || widetag == CODE_HEADER_WIDETAG
        || (SIMPLE_VECTOR_WIDETAG..COMPLEX_BASE_STRING_WIDETAG).contains(&widetag)
}

fn compacting_p() -> bool {
    unsafe { from_space >= 0 }
}

fn immune_set_memberp(page: c_int) -> bool {
    unsafe {
        page_gen(page) as c_int != from_space as c_int
            || (*gc_page_pins.add(page as usize) != 0
                && (page_single_obj_p(page)
                    || (is_code_type(page_type_of(page) as c_int)
                        && pin_all_dynamic_space_code != 0)))
    }
}

/// Conservative root filter: return 0, AMBIGUOUS_POINTER, or a tagged
/// pointer that must be pinned.
///
/// # Safety
///
/// ADDR_PAGE_INDEX must be the page containing ADDR and must not be -1.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn conservative_root_p(addr: Lispobj, addr_page_index: c_int) -> Lispobj {
    debug_assert!(addr_page_index >= 0);
    debug_assert!(addr_page_index < unsafe { page_table_pages });
    let page_type = unsafe { page_type_of(addr_page_index) as c_int };
    let enforce_lowtag = !is_code_type(page_type);
    if (addr & (GENCGC_PAGE_BYTES as usize - 1))
        >= unsafe { page_bytes_used(addr_page_index) }
        || (!is_lisp_pointer(addr) && enforce_lowtag)
        || (compacting_p() && immune_set_memberp(addr_page_index))
    {
        return 0;
    }
    debug_assert_eq!(page_type & OPEN_REGION_FLAG, 0);

    if unsafe { page_single_obj_p(addr_page_index) } {
        let object_start = unsafe { page_scan_start(addr_page_index).cast::<Lispobj>() };
        let widetag = unsafe { widetag_of(object_start.cast()) };
        let tagged = make_lispobj(object_start.cast(), OTHER_POINTER_LOWTAG);
        if instruction_ptr_p(addr as *mut c_char, object_start)
            || (potential_largeobj_p(widetag) && tagged == addr)
        {
            return tagged;
        }
        return 0;
    }

    if is_code_type(page_type) {
        let object_start = unsafe { search_dynamic_space(addr as *mut c_void) };
        debug_assert!(!object_start.is_null(), "code pointer not found");
        let widetag = unsafe { widetag_of(object_start.cast()) };
        let tagged = make_lispobj(object_start.cast(), OTHER_POINTER_LOWTAG);
        if widetag == CODE_HEADER_WIDETAG {
            if instruction_ptr_p(addr as *mut c_char, object_start) || tagged == addr {
                return tagged;
            }
            return 0;
        }
        if widetag == FUNCALLABLE_INSTANCE_WIDETAG {
            let fun = make_lispobj(object_start.cast(), FUN_POINTER_LOWTAG);
            let start = object_start as Lispobj;
            if (addr >= start + 2 * N_WORD_BYTES as Lispobj
                && addr < start + 4 * N_WORD_BYTES as Lispobj)
                || addr == start + N_WORD_BYTES as Lispobj
                || addr == fun
            {
                return fun;
            }
        }
        return 0;
    }

    if page_type == PAGE_TYPE_BOXED_U32 {
        let native = native_pointer(addr);
        let widetag = unsafe { widetag_of(native) };
        if other_immediate_lowtag_p(widetag as Lispobj)
            && widetag_good_for_boxed_page_p(widetag)
            && compute_lispobj(native.cast()) == addr
        {
            return addr;
        }
        return 0;
    }

    if unsafe { widetag_of(native_pointer(addr)) } != FILLER_WIDETAG
        && lowtag_ok_for_page_type(addr, page_type)
        && plausible_tag_p(addr)
    {
        return AMBIGUOUS_POINTER;
    }
    0
}

/// Resolve an ambiguous pointer to a large object in dynamic space.
///
/// # Safety
///
/// PAGE must be the page containing WORD.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dynamic_space_obj_from_ambiguous_ptr(
    word: *mut c_void,
    page: c_int,
) -> Lispobj {
    debug_assert!(page >= 0 && page < unsafe { page_table_pages });
    debug_assert_eq!(crate::gc_common::find_page_index(word), page);
    let object = unsafe { conservative_root_p(word as Lispobj, page) };
    if object != 0 {
        if object != AMBIGUOUS_POINTER {
            return object;
        }
        let found = unsafe { search_dynamic_space(word) };
        if !found.is_null()
            && unsafe { widetag_of(found.cast()) } != FILLER_WIDETAG
            && compute_lispobj(found) == word as Lispobj
        {
            return word as Lispobj;
        }
    }
    0
}

/// Shrink and/or retype a large vector or bignum during root pinning.
///
/// # Safety
///
/// WHERE is the object at FIRST_PAGE and NWORDS is its current size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn maybe_adjust_large_object(
    obj: *mut Lispobj,
    first_page: c_int,
    nwords: isize,
) {
    debug_assert!(!obj.is_null(), "object must not be null");
    debug_assert!(first_page >= 0 && first_page < unsafe { page_table_pages });
    debug_assert!(nwords > 0, "object must occupy at least one word");
    let widetag = unsafe { widetag_of(obj.cast()) };
    let page_type = if widetag == SIMPLE_VECTOR_WIDETAG {
        SINGLE_FLAG | PAGE_TYPE_MIXED_U32
    } else if specialized_vector_widetag_p(widetag) || widetag == BIGNUM_WIDETAG {
        SINGLE_FLAG | PAGE_TYPE_UNBOXED_U32
    } else {
        return;
    };
    let bytes_freed = unsafe { adjust_obj_ptes(first_page, nwords, from_space, page_type) };
    unsafe {
        *generation_bytes_allocated(from_space) -= bytes_freed as u64;
        bytes_allocated -= bytes_freed;
    }
}

/// True if PAGE ends a contiguous block of objects.
#[inline]
unsafe fn page_ends_contiguous_block_p(page: c_int, _generation: c_char) -> bool {
    unsafe {
        page_words_used(page) < GENCGC_PAGE_WORDS
            || page_starts_contiguous_block_p(page + 1)
    }
}

// gc_page_pins uses 0xFF for a page that is entirely pinned.
const PAGE_PINNED: u8 = 0xFF;

/// Free all pages still in from_space after live objects have been moved.
///
/// # Safety
///
/// Called during collection after the newspace has been scavenged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free_oldspace() {
    let mut bytes_freed = 0usize;
    let mut page = 0;
    while page < unsafe { next_free_page } {
        unsafe {
            if page_gen(page) as c_int == from_space as c_int {
                debug_assert!(
                    page_cards_all_marked_nonsticky(page) != 0,
                    "freeing page with unmarked cards"
                );
                let used = page_words_used(page);
                if used != 0 {
                    set_page_need_to_zero(page, true);
                }
                set_page_bytes_used(page, 0);
                reset_page_flags(page);
                bytes_freed += used << WORD_SHIFT;
            }
        }
        page += 1;
    }
    unsafe {
        *generation_bytes_allocated(from_space) -= bytes_freed as u64;
        bytes_allocated -= bytes_freed;
    }
}

/// Free the pages occupied by a large object.
///
/// # Safety
///
/// WHERE and END must delimit a live large object in dynamic space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free_large_object(where_: *mut Lispobj, end: *mut Lispobj) {
    debug_assert!(!where_.is_null() && !end.is_null(), "null object bounds");
    debug_assert!(where_ < end, "empty object range");
    let first = crate::gc_common::find_page_index(where_.cast());
    let last = unsafe { crate::gc_common::find_page_index(end.cast::<u8>().sub(1).cast()) };
    debug_assert!(first >= 0 && last >= first);
    let g = unsafe { page_gen(first) };
    debug_assert!(
        unsafe { page_ends_contiguous_block_p(last, g) },
        "large object does not end its region"
    );

    // Perform all assertions before clobbering anything.
    let mut page = first;
    while page <= last {
        unsafe {
            debug_assert!(page_single_obj_p(page), "large object page is not single-object");
            debug_assert_eq!(page_gen(page), g, "large object spans generations");
            debug_assert_eq!(page_scan_start(page), where_.cast::<u8>());
        }
        page += 1;
    }

    let mut bytes_freed = 0usize;
    page = first;
    while page <= last {
        unsafe {
            let used = page_words_used(page);
            if used != 0 {
                set_page_need_to_zero(page, true);
            }
            set_page_bytes_used(page, 0);
            reset_page_flags(page);
            bytes_freed += used << WORD_SHIFT;
        }
        page += 1;
    }
    unsafe {
        *generation_bytes_allocated(g) -= bytes_freed as u64;
        bytes_allocated -= bytes_freed;
    }
}

/// Call PROC for each contiguous range in GENERATION; stop when it returns
/// non-zero.
///
/// # Safety
///
/// PROC must be a valid C callback. GENERATION is -1 or a real generation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn walk_generation(
    proc: unsafe extern "C" fn(*mut Lispobj, *mut Lispobj, *mut c_void) -> usize,
    generation: c_char,
    extra: *mut c_void,
) -> usize {
    debug_assert!(
        generation >= -1 && generation < NUM_GENERATIONS as c_char,
        "generation {generation} out of range"
    );
    let genmask: i32 = if generation >= 0 {
        1 << generation
    } else {
        -1
    };
    let mut i = 0;
    while i < unsafe { next_free_page } {
        unsafe {
            if page_words_used(i) != 0 && ((1 << page_gen(i)) & genmask) != 0 {
                debug_assert!(
                    page_starts_contiguous_block_p(i),
                    "generation range does not start a block"
                );
                let mut last_page = i;
                while !page_ends_contiguous_block_p(last_page, page_gen(i)) {
                    last_page += 1;
                }
                let result = proc(
                    page_address(i).cast(),
                    page_address(last_page)
                        .cast::<Lispobj>()
                        .add(page_words_used(last_page)),
                    extra,
                );
                if result != 0 {
                    return result;
                }
                i = last_page;
            }
        }
        i += 1;
    }
    0
}

/// Close the six collector allocation regions, updating the page table.
///
/// # Safety
///
/// Must be called on the collector thread while the page table is locked as
/// required by the caller.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_close_collector_regions(flag: c_int) {
    unsafe fn close(index: usize, page_type: c_int) {
        let region = core::ptr::addr_of_mut!(gc_alloc_region[index]).cast::<u8>();
        if !unsafe { region_start(region) }.is_null() {
            unsafe { gc_close_region(region, page_type) };
        }
    }
    unsafe {
        close(3, flag | PAGE_TYPE_CODE_U32);
        close(4, PAGE_TYPE_BOXED_U32);
        close(2, PAGE_TYPE_UNBOXED_U32);
        close(0, PAGE_TYPE_MIXED_U32);
        close(1, PAGE_TYPE_SMALL_MIXED_U32);
        close(5, PAGE_TYPE_CONS_U32);
    }
}

/// Move entirely-pinned pages into new_space without copying them.
///
/// # Safety
///
/// Called during collection after root pinning.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn move_pinned_pages_to_newspace() {
    debug_assert!(unsafe { from_space } >= 0 && unsafe { new_space } >= 0);
    let mut i = 0;
    while i < unsafe { next_free_page } {
        unsafe {
            if *gc_page_pins.add(i as usize) == PAGE_PINNED
                && page_gen(i) as c_int == from_space as c_int
                && (page_single_obj_p(i)
                    || (is_code_type(page_type_of(i) as c_int)
                        && pin_all_dynamic_space_code != 0))
            {
                set_page_gen(i, new_space);
                let used = page_bytes_used(i);
                *generation_bytes_allocated(new_space) += used as u64;
                *generation_bytes_allocated(from_space) -= used as u64;
            }
        }
        i += 1;
    }
}

#[inline]
unsafe fn page_boxed_p(page: c_int) -> bool {
    // Ignore SINGLE_OBJECT_FLAG and OPEN_REGION_PAGE_FLAG, as the C helper does.
    unsafe { page_type_of(page) as c_int & PAGE_TYPE_MASK as c_int > 1 }
}

unsafe fn assign_page_card_marks(page: c_int, value: u8) {
    let card = unsafe { crate::gc_common::page_to_card_index(page as usize) };
    let ncards = (GENCGC_PAGE_BYTES / GENCGC_CARD_BYTES) as usize;
    unsafe { core::ptr::write_bytes(gc_card_mark.add(card), value, ncards) };
}

/// Full scan of one newspace generation.
///
/// # Safety
///
/// Called while the page table describes a scavengeable newspace generation.
unsafe fn newspace_full_scavenge(generation: c_char) {
    let mut i = 0;
    while i < unsafe { next_free_page } {
        unsafe {
            if page_gen(i) == generation
                && page_boxed_p(i)
                && page_words_used(i) != 0
                && crate::gc_common::cardseq_any_marked(
                    crate::gc_common::page_to_card_index(i as usize),
                )
            {
                let mut last_page = i;
                while !page_ends_contiguous_block_p(last_page, generation) {
                    last_page += 1;
                }
                record_new_regions_below = 1 + last_page;
                crate::gc_common::heap_scavenge(
                    page_scan_start(i).cast(),
                    page_address(last_page)
                        .cast::<Lispobj>()
                        .add(page_words_used(last_page)),
                );
                i = last_page;
            }
        }
        i += 1;
    }
    unsafe { record_new_regions_below = 1 + page_table_pages };
}

/// Scavenge a newspace generation to a fixed point.
///
/// # Safety
///
/// Called during collection with all collector regions closed and the page
/// table in a consistent state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scavenge_newspace(generation: c_char) {
    unsafe { gc_close_collector_regions(0) };
    debug_assert_eq!(unsafe { new_areas_index }, 0);
    unsafe {
        new_areas = core::ptr::addr_of_mut!(NEW_AREAS_1).cast();
        new_unboxed_areas = 0;
        newspace_full_scavenge(generation);
        gc_close_collector_regions(0);
    }

    loop {
        unsafe {
            if new_areas_index == 0
                && new_unboxed_areas == 0
                && crate::immobile_space::immobile_worklist_is_empty() != 0
            {
                if !crate::gc_common::test_weak_triggers(None, None) {
                    break;
                }
                gc_close_collector_regions(0);
                if new_areas_index == 0
                    && crate::immobile_space::immobile_worklist_is_empty() != 0
                {
                    if new_unboxed_areas != 0 {
                        new_unboxed_areas = 0;
                        continue;
                    }
                    break;
                }
            }

            let previous_new_areas = new_areas;
            let previous_new_areas_index = new_areas_index;
            if new_areas_index > new_areas_index_hwm {
                new_areas_index_hwm = new_areas_index;
            }

            new_areas = if new_areas == core::ptr::addr_of_mut!(NEW_AREAS_1).cast() {
                core::ptr::addr_of_mut!(NEW_AREAS_2).cast()
            } else {
                core::ptr::addr_of_mut!(NEW_AREAS_1).cast()
            };
            new_areas_index = 0;
            new_unboxed_areas = 0;

            crate::immobile_space::drain_immobile_space_worklist();
            if previous_new_areas_index >= NUM_NEW_AREAS as c_int {
                newspace_full_scavenge(generation);
            } else {
                let mut area = 0;
                while area < previous_new_areas_index {
                    let entry = *previous_new_areas.add(area as usize);
                    debug_assert_eq!(entry.size % (2 * N_WORD_BYTES), 0);
                    let start = page_address(entry.page).add(entry.offset);
                    crate::gc_common::heap_scavenge(
                        start.cast(),
                        start.add(entry.size).cast(),
                    );
                    area += 1;
                }
            }
            gc_close_collector_regions(0);
        }
    }

    unsafe {
        record_new_regions_below = 0;
        new_areas = core::ptr::null_mut();
        new_areas_index = 0;
    }
}

/// Remove write protection from all from_space pages.
///
/// # Safety
///
/// Called at the start of collection, before newspace scavenging.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unprotect_oldspace() {
    unsafe {
        if conservative_stack && from_space == 0 {
            return;
        }
        let mut page = 0;
        while page < next_free_page {
            if page_words_used(page) != 0 && page_gen(page) == from_space {
                assign_page_card_marks(page, 0); // CARD_MARKED
            }
            page += 1;
        }
    }
}

/// Write-protect the boxed pages of a generation.
///
/// # Safety
///
/// GENERATION is a real generation other than zero, scratch, or
/// pseudo-static.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn write_protect_generation_pages(generation: c_char) {
    debug_assert!(generation != 0);
    debug_assert!(generation as c_int != SCRATCH_GENERATION as c_int);
    debug_assert!(generation as c_int != PSEUDO_STATIC_GENERATION as c_int);
    let mut page = 0;
    while page < unsafe { next_free_page } {
        unsafe {
            if page_gen(page) == generation
                && page_boxed_p(page)
                && page_words_used(page) != 0
            {
                let card = crate::gc_common::page_to_card_index(page as usize);
                let ncards = (GENCGC_PAGE_BYTES / GENCGC_CARD_BYTES) as usize;
                for offset in 0..ncards {
                    let mark = gc_card_mark.add(card + offset);
                    if *mark != 2 {
                        *mark = 0xff;
                    }
                }
            }
        }
        page += 1;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_introspect_pinnedp(obj: Lispobj) -> c_int {
    unsafe { crate::hopscotch::hopscotch_containsp(core::ptr::addr_of_mut!(pinned_objects), obj) }
}

/// Pin OBJECT, and every embedded simple-fun when it is a code object.
///
/// # Safety
///
/// OBJECT must be a pointer into from_space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pin_object(object: Lispobj) {
    debug_assert!(is_lisp_pointer(object), "pinned object must be tagged");
    if !compacting_p() {
        unsafe { crate::fullcgc::gc_mark_obj(object) };
        return;
    }

    let object_start = native_pointer(object).cast::<Lispobj>() as *mut Lispobj;
    let page = crate::gc_common::find_page_index(object_start.cast());
    debug_assert!(page >= 0 && page < unsafe { page_table_pages });

    if unsafe { page_single_obj_p(page) } {
        if unsafe { *gc_page_pins.add(page as usize) } != 0 {
            return;
        }
        let nwords = unsafe { object_size(object_start.cast()) };
        unsafe { maybe_adjust_large_object(object_start, page, nwords) };
        let last_page = unsafe {
            crate::gc_common::find_page_index(object_start.add(nwords as usize - 1).cast())
        };
        let mut p = page;
        while p <= last_page {
            unsafe { *gc_page_pins.add(p as usize) = PAGE_PINNED };
            p += 1;
        }
        return;
    }

    let table = core::ptr::addr_of_mut!(pinned_objects);
    if unsafe { crate::hopscotch::hopscotch_containsp(table, object) } != 0 {
        return;
    }
    unsafe { crate::hopscotch::hopscotch_insert(table, object, 1) };

    let pin_stride = GENCGC_PAGE_BYTES as Lispobj / 8;
    let mut addr_lowpart = object & (GENCGC_PAGE_BYTES as Lispobj - 1);
    unsafe {
        *gc_page_pins.add(page as usize) |= (1u8) << (addr_lowpart / pin_stride);
    }

    let maybe_code = native_pointer(object).cast::<Lispobj>();
    let debug_info = unsafe {
        maybe_code
            .cast::<u8>()
            .add(OFFSET_CODE__DEBUG_INFO)
            .cast::<Lispobj>()
            .read_unaligned()
    };
    if unsafe { widetag_of(maybe_code.cast()) } == CODE_HEADER_WIDETAG && debug_info != 0 {
        let nfuns = unsafe { crate::gc_common::code_n_funs(maybe_code) };
        let insts = unsafe { crate::gc_common::code_text_start(maybe_code) };
        let fun_table = unsafe { crate::gc_common::code_fun_table(maybe_code) };
        let mut i = 0;
        while i < nfuns {
            let offset = unsafe { *fun_table.sub(1 + i as usize) };
            let fun = unsafe { insts.add(offset as usize) };
            let tagged_fun = make_lispobj(fun, FUN_POINTER_LOWTAG);
            unsafe { crate::hopscotch::hopscotch_insert(table, tagged_fun, 1) };
            let fun_page = crate::gc_common::find_page_index(fun.cast());
            debug_assert!(fun_page >= 0 && fun_page < page_table_pages);
            addr_lowpart = tagged_fun & (GENCGC_PAGE_BYTES as Lispobj - 1);
            unsafe {
                *gc_page_pins.add(fun_page as usize) |= (1u8) << (addr_lowpart / pin_stride);
            }
            i += 1;
        }
    }
}

const CARDS_PER_PAGE: usize = (GENCGC_PAGE_BYTES / GENCGC_CARD_BYTES) as usize;
const CARD_MARKED: u8 = 0;
const STICKY_MARK: u8 = 2;
const CARD_UNMARKED: u8 = 0xff;

/// `fun_code_header`.
///
/// # Safety
///
/// FUN must point at a simple-fun header.
unsafe fn fun_code_header(fun: *const u8) -> *mut Lispobj {
    let header = unsafe { core::ptr::read_unaligned(fun.cast::<u32>()) };
    unsafe { (fun as *mut Lispobj).sub((header >> 8) as usize) }
}

#[cfg(lisp_feature_soft_card_marks)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn impart_mark_stickiness(word: Lispobj) {
    let page = crate::gc_common::find_page_index(word as *mut c_void);
    if page >= 0
        && unsafe { page_boxed_p(page) }
        && word & (GENCGC_PAGE_BYTES as Lispobj - 1) < unsafe { page_bytes_used(page) } as Lispobj
        && unsafe { page_gen(page) } != 0
        && lowtag_ok_for_page_type(word, unsafe { page_type_of(page) } as c_int)
        && plausible_tag_p(word)
    {
        if lowtag_of(word) == OTHER_POINTER_LOWTAG
            && unsafe { widetag_of(native_pointer(word)) } == SIMPLE_VECTOR_WIDETAG
        {
            let generation = unsafe { page_gen(page) };
            let mut p = page;
            loop {
                let card = unsafe { crate::gc_common::page_to_card_index(p as usize) };
                let mut i = 0;
                while i < CARDS_PER_PAGE {
                    unsafe {
                        if *gc_card_mark.add(card + i) == CARD_MARKED {
                            *gc_card_mark.add(card + i) = STICKY_MARK;
                        }
                    }
                    i += 1;
                }
                if unsafe { page_ends_contiguous_block_p(p, generation) } {
                    return;
                }
                p += 1;
            }
        } else {
            let card = unsafe { crate::gc_common::addr_to_card_index(word) };
            unsafe {
                if *gc_card_mark.add(card) == CARD_MARKED {
                    *gc_card_mark.add(card) = STICKY_MARK;
                }
            }
        }
    }
}

/// Conservative-root callback used by the stack scanner.
///
/// # Safety
///
/// WORD must come from a stack or register scan; ARG is either the
/// scanner's thread argument or the sentinel 1 for a register context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn preserve_pointer(word: usize, arg: *mut c_void) {
    let contextp = arg as usize == 1;
    let page = crate::gc_common::find_page_index(word as *mut c_void);
    if page < 0 {
        if crate::support::immobile_space_p(word) {
            unsafe { crate::immobile_space::immobile_space_preserve_pointer(word as *mut c_void) };
        }
        return;
    }

    // Registers can hold untagged instance pointers.  Tag it here so that
    // pinned_objects always contains usable tagged pointers.
    let mut word = word;
    let page_type = unsafe { page_type_of(page) } as c_int;
    if contextp
        && lowtag_of(word) == 0
        && (page_type == PAGE_TYPE_MIXED_U32 || page_type == PAGE_TYPE_SMALL_MIXED_U32)
        && unsafe { widetag_of(word as *const u8) } == INSTANCE_WIDETAG
    {
        word |= INSTANCE_POINTER_LOWTAG as usize;
    }

    let object = unsafe { conservative_root_p(word as Lispobj, page) };
    if object == 0 {
        return;
    }
    if object != AMBIGUOUS_POINTER {
        unsafe { pin_object(object) };
        return;
    }

    if compacting_p() {
        let table = core::ptr::addr_of_mut!(pinned_objects);
        if unsafe { crate::hopscotch::hopscotch_containsp(table, word) } == 0 {
            unsafe { crate::hopscotch::hopscotch_insert(table, word, 1) };
            let addr_lowpart = word & (GENCGC_PAGE_BYTES as usize - 1);
            let pin_stride = GENCGC_PAGE_BYTES as usize / 8;
            unsafe {
                *gc_page_pins.add(page as usize) |= (1u8) << (addr_lowpart / pin_stride);
            }
        }
        return;
    }

    let found = unsafe {
        crate::gencgc::search_dynamic_space(word as *mut c_void)
    };
    if !found.is_null() {
        unsafe { crate::fullcgc::gc_mark_obj(compute_lispobj(found)) };
    }
}

/// Sticky-mark-aware conservative-root callback.
///
/// # Safety
///
/// Same contract as `preserve_pointer`.
#[cfg(lisp_feature_soft_card_marks)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sticky_preserve_pointer(register_word: usize, arg: *mut c_void) {
    if is_lisp_pointer(register_word) {
        unsafe { impart_mark_stickiness(register_word) };
    }
    unsafe { preserve_pointer(register_word, arg) };
}

/// Pin an exact root, mapping an interior simple-fun pointer to its code.
///
/// # Safety
///
/// OBJ must be a lispobj observed in a root.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pin_exact_root(obj: Lispobj) {
    if !is_lisp_pointer(obj) || !compacting_p() {
        return;
    }
    let page = crate::gc_common::find_page_index(obj as *mut c_void);
    if page < 0 {
        if crate::support::immobile_space_p(obj) {
            unsafe { crate::immobile_space::immobile_space_preserve_pointer(obj as *mut c_void) };
        }
        return;
    }
    if immune_set_memberp(page) {
        return;
    }

    let object_start = native_pointer(obj);
    let mut obj = obj;
    if unsafe { widetag_of(object_start) } == SIMPLE_FUN_WIDETAG {
        obj = make_lispobj(
            unsafe { fun_code_header(object_start) }.cast::<u8>(),
            OTHER_POINTER_LOWTAG,
        );
    }
    unsafe { pin_object(obj) };
}

/// # Safety
///
/// PTR may be any word from the heap; non-pointers are simply accepted.
unsafe fn ptr_ok_to_writeprotect(ptr: Lispobj, generation: c_char) -> bool {
    let index = crate::gc_common::find_page_index(ptr as *mut c_void);
    if index != -1 {
        let pointee_gen = unsafe { page_gen(index) };
        if (pointee_gen < generation || pointee_gen as c_int == SCRATCH_GENERATION as c_int)
            && (unsafe { page_type_of(index) } as c_int & OPEN_REGION_PAGE_FLAG as c_int != 0
                || ptr & (GENCGC_PAGE_BYTES as Lispobj - 1)
                    < unsafe { page_bytes_used(index) } as Lispobj)
        {
            return false;
        }
    } else if crate::support::immobile_space_p(ptr)
        && other_immediate_lowtag_p(unsafe { *native_pointer(ptr).cast::<Lispobj>() })
    {
        let header = unsafe { *native_pointer(ptr).cast::<Lispobj>() };
        let mut pointee_gen = generation;
        if header_widetag(header) == SIMPLE_FUN_WIDETAG {
            if is_lisp_pointer(ptr) && lowtag_of(ptr) == FUN_POINTER_LOWTAG {
                let fun = (ptr - FUN_POINTER_LOWTAG as Lispobj) as *const u8;
                let code = unsafe { fun_code_header(fun) };
                if crate::support::immobile_space_p(code as Lispobj)
                    && unsafe { widetag_of(code.cast()) } == CODE_HEADER_WIDETAG
                {
                    pointee_gen = unsafe { crate::immobile_space::immobile_obj_generation(code) } as c_char;
                }
            }
        } else {
            pointee_gen = unsafe {
                crate::immobile_space::immobile_obj_generation(native_pointer(ptr).cast())
            } as c_char;
        }
        if pointee_gen < generation || pointee_gen as c_int == SCRATCH_GENERATION as c_int {
            return false;
        }
    }
    true
}

/// Helper for `update_writeprotection`: find an old-to-young pointer.
///
/// # Safety
///
/// WHERE and LIMIT must bound a contiguous range of objects.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn range_dirty_p(
    where_: *mut Lispobj,
    limit: *mut Lispobj,
    generation: c_char,
) -> *mut Lispobj {
    debug_assert!(!where_.is_null() && !limit.is_null(), "null range bounds");
    debug_assert!(where_ as usize <= limit as usize, "range bounds are reversed");
    let mut where_ = where_;
    while where_ < limit {
        let mut word = unsafe { *where_ };
        let nwords;
        if is_cons_half(word) {
            if is_lisp_pointer(word) && !unsafe { ptr_ok_to_writeprotect(word, generation) } {
                return where_;
            }
            word = unsafe { *where_.add(1) };
            if is_lisp_pointer(word) && !unsafe { ptr_ok_to_writeprotect(word, generation) } {
                return where_;
            }
            nwords = 2;
        } else {
            let widetag = unsafe { widetag_of(where_.cast()) };
            nwords = unsafe { object_size(where_.cast()) };
            if crate::support::leaf_obj_widetag_p(widetag) {
                where_ = unsafe { where_.add(nwords as usize) };
                continue;
            }
            if crate::support::instanceoid_widetag_p(widetag) {
                let layout = unsafe { instance_layout(where_.cast()) };
                if layout != 0 {
                    if !unsafe { ptr_ok_to_writeprotect(layout, generation) } {
                        return where_;
                    }
                    if unsafe { crate::gc_common::lockfree_list_node_layout_p(layout_object(layout)) }
                        && !unsafe { ptr_ok_to_writeprotect(*where_.add(1), generation) }
                    {
                        return where_;
                    }
                }
            } else if widetag == SYMBOL_WIDETAG || widetag == FDEFN_WIDETAG {
                let index = unsafe { crate::immobile_space::fdefn_linkage_index(where_.cast()) };
                let function = unsafe { crate::immobile_space::linkage_cell_function(index) };
                if !unsafe { ptr_ok_to_writeprotect(function, generation) } {
                    return where_;
                }
            }
            let mut index = 1;
            while index < nwords {
                if is_lisp_pointer(unsafe { *where_.add(index as usize) })
                    && !unsafe { ptr_ok_to_writeprotect(*where_.add(index as usize), generation) }
                {
                    return where_;
                }
                index += 1;
            }
        }
        where_ = unsafe { where_.add(nwords as usize) };
    }
    core::ptr::null_mut()
}

#[inline]
unsafe fn cardseq_any_sticky_mark(card: usize) -> bool {
    let mut i = 0;
    while i < CARDS_PER_PAGE {
        if unsafe { *gc_card_mark.add(card + i) } == STICKY_MARK {
            return true;
        }
        i += 1;
    }
    false
}

/// Write-protect a range of pages when no young pointer witnesses remain.
///
/// # Safety
///
/// FIRST_PAGE..=LAST_PAGE must describe live boxed pages, and WHERE..LIMIT
/// must describe the objects being protected.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn update_writeprotection(
    first_page: c_int,
    last_page: c_int,
    where_: *mut Lispobj,
    limit: *mut Lispobj,
) -> *mut Lispobj {
    debug_assert!(first_page >= 0 && first_page <= last_page);
    debug_assert!(last_page < page_table_pages);
    debug_assert!(where_ as usize <= limit as usize, "range bounds are reversed");
    debug_assert!(unsafe { !page_free_p(first_page) });
    debug_assert!(unsafe { page_words_used(first_page) } != 0);
    if !unsafe { page_boxed_p(first_page) } {
        return core::ptr::null_mut();
    }

    let mut page = first_page;
    while page <= last_page {
        if unsafe { cardseq_any_sticky_mark(crate::gc_common::page_to_card_index(page as usize)) } {
            return core::ptr::null_mut();
        }
        page += 1;
    }

    let witness = unsafe { range_dirty_p(where_, limit, page_gen(first_page)) };
    if !witness.is_null() {
        return witness;
    }

    page = first_page;
    while page <= last_page {
        unsafe { assign_page_card_marks(page, CARD_UNMARKED) };
        page += 1;
    }
    core::ptr::null_mut()
}

const WORDS_PER_CARD: usize = GENCGC_CARD_BYTES as usize / N_WORD_BYTES;

#[inline]
fn card_dirtyp(card: usize) -> bool {
    unsafe { *gc_card_mark.add(card) != CARD_UNMARKED }
}

#[inline]
fn card_stickymarked_p(card: usize) -> bool {
    unsafe { *gc_card_mark.add(card) == STICKY_MARK }
}

/// Scan a contiguous block of boxed pages card by card, carrying the
/// previous card's dirty state across page boundaries.
///
/// # Safety
///
/// PAGE must start a contiguous boxed block in a generation being collected.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scan_boxed_root_cards_spanning(page: c_int, generation: c_char) -> c_int {
    let mut page = page;
    let mut prev_marked = false;
    loop {
        debug_assert!(page >= 0 && page < page_table_pages);
        let start_base = page_address(page).cast::<Lispobj>();
        let limit = unsafe { start_base.add(page_words_used(page)) };
        let mut card = unsafe { crate::gc_common::addr_to_card_index(start_base as usize) };
        if prev_marked || unsafe { crate::gc_common::cardseq_any_marked(card) } {
            let mut start = start_base;
            let mut j = 0;
            while j < CARDS_PER_PAGE {
                let marked = card_dirtyp(card);
                if marked || prev_marked {
                    let mut end = unsafe { start.add(WORDS_PER_CARD) };
                    if end > limit {
                        end = limit;
                    }
                    let dirty = unsafe {
                        crate::gc_common::descriptors_scavenge(
                            start,
                            end,
                            generation,
                            card_stickymarked_p(card) as c_int,
                        )
                    };
                    unsafe {
                        root_boxed_words_scanned += end.offset_from(start) as c_int;
                    }
                    let mark = unsafe { *gc_card_mark.add(card) };
                    unsafe {
                        *gc_card_mark.add(card) = if mark != STICKY_MARK {
                            if dirty != 0 { CARD_MARKED } else { CARD_UNMARKED }
                        } else {
                            STICKY_MARK
                        };
                    }
                    prev_marked = marked;
                }
                card += 1;
                start = unsafe { start.add(WORDS_PER_CARD) };
                j += 1;
            }
        }
        page += 1;
        if unsafe { page_ends_contiguous_block_p(page - 1, generation) } {
            return page;
        }
    }
}

/// Scan cons pages or pages holding a large scannable vector.
///
/// # Safety
///
/// PAGE must start a contiguous block of conses or a large vector page.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scan_boxed_root_cards_non_spanning(
    page: c_int,
    generation: c_char,
) -> c_int {
    let mut page = page;
    loop {
        debug_assert!(page >= 0 && page < page_table_pages);
        let start_base = page_address(page).cast::<Lispobj>();
        let mut card = unsafe { crate::gc_common::addr_to_card_index(start_base as usize) };
        if unsafe { crate::gc_common::cardseq_any_marked(card) } {
            let limit = unsafe { start_base.add(page_words_used(page)) };
            let mut start = start_base;
            let mut j = 0;
            while j < CARDS_PER_PAGE {
                if card_dirtyp(card) {
                    let mut end = unsafe { start.add(WORDS_PER_CARD) };
                    if end > limit {
                        end = limit;
                    }
                    let dirty = unsafe {
                        crate::gc_common::descriptors_scavenge(
                            start,
                            end,
                            generation,
                            card_stickymarked_p(card) as c_int,
                        )
                    };
                    unsafe {
                        root_vector_words_scanned += end.offset_from(start) as c_int;
                        if dirty == 0 {
                            *gc_card_mark.add(card) = CARD_UNMARKED;
                        }
                    }
                }
                card += 1;
                start = unsafe { start.add(WORDS_PER_CARD) };
                j += 1;
            }
        }
        page += 1;
        if unsafe { page_ends_contiguous_block_p(page - 1, generation) } {
            return page;
        }
    }
}

/// Scan SMALL_MIXED root cards object-by-object.
///
/// # Safety
///
/// PAGE must start a contiguous SMALL_MIXED block in a collected generation.
#[cfg(lisp_feature_soft_card_marks)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scan_mixed_root_cards(page: c_int, generation: c_char) -> c_int {
    let mut page = page;
    loop {
        debug_assert!(page >= 0 && page < page_table_pages);
        let start_base = page_address(page).cast::<Lispobj>();
        let mut card = unsafe { crate::gc_common::addr_to_card_index(start_base as usize) };
        if unsafe { crate::gc_common::cardseq_any_marked(card) } {
            let limit = unsafe { start_base.add(page_words_used(page)) };
            let mut start = start_base;
            let mut j = 0;
            while j < CARDS_PER_PAGE {
                if card_dirtyp(card) {
                    if start < limit {
                        unsafe { crate::gc_common::heap_scavenge(start, limit) };
                        if !card_stickymarked_p(card)
                            && unsafe { range_dirty_p(start, limit, generation) }.is_null()
                        {
                            unsafe { *gc_card_mark.add(card) = CARD_UNMARKED };
                        }
                    } else {
                        unsafe { *gc_card_mark.add(card) = CARD_UNMARKED };
                    }
                }
                card += 1;
                start = unsafe { start.add(WORDS_PER_CARD) };
                j += 1;
            }
        }
        page += 1;
        if unsafe { page_ends_contiguous_block_p(page - 1, generation) } {
            return page;
        }
    }
}

#[inline]
fn header_rememberedp(header: Lispobj) -> bool {
    const OBJ_WRITTEN_FLAG: Lispobj = 0x40;
    header & (OBJ_WRITTEN_FLAG << 24) != 0
}

/// True for a single-object page holding a normal simple-vector,
/// including a sufficiently full address-insensitive k/v vector.
///
/// # Safety
///
/// PAGE must be a single-object page.
unsafe fn large_scannable_vector_p(page: c_int) -> bool {
    debug_assert!(page >= 0 && page < page_table_pages);
    debug_assert!(unsafe { page_single_obj_p(page) });
    let header = unsafe { *page_address(page).cast::<Lispobj>() };
    if header_widetag(header) == SIMPLE_VECTOR_WIDETAG {
        let mask = ((flag_VectorWeak | flag_VectorAddrHashing) as Lispobj)
            << ARRAY_FLAGS_POSITION;
        if header & mask != 0 {
            return false;
        }
        if header & ((flag_VectorHashing as Lispobj) << ARRAY_FLAGS_POSITION) != 0 {
            let data = unsafe { page_address(page).cast::<Lispobj>().add(2) };
            if unsafe { crate::support::fixnum_value(*data) }
                < (GENCGC_PAGE_BYTES / N_WORD_BYTES as u32) as isize
            {
                return false;
            }
        }
        return true;
    }
    false
}

/// Re-protect a range of code pages when no young pointers remain.
///
/// # Safety
///
/// FIRST_PAGE..=LAST_PAGE must be code pages, and START..LIMIT objects.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn update_code_writeprotection(
    first_page: c_int,
    last_page: c_int,
    start: *mut Lispobj,
    limit: *mut Lispobj,
) {
    debug_assert!(first_page >= 0 && first_page <= last_page);
    debug_assert!(last_page < page_table_pages);
    debug_assert!(start as usize <= limit as usize, "range bounds are reversed");
    let mut i = first_page;
    while i <= last_page {
        debug_assert!(unsafe { is_code_type(page_type_of(i) as c_int) });
        if unsafe { cardseq_any_sticky_mark(crate::gc_common::page_to_card_index(i as usize)) } {
            return;
        }
        i += 1;
    }

    let mut where_ = start;
    while where_ < limit {
        let nwords = unsafe { object_size(where_.cast()) };
        match unsafe { widetag_of(where_.cast()) } {
            CODE_HEADER_WIDETAG => {
                if header_rememberedp(unsafe { *where_ }) {
                    return;
                }
            }
            FUNCALLABLE_INSTANCE_WIDETAG
                if !unsafe { range_dirty_p(where_, where_.add(nwords as usize), page_gen(first_page)) }
                    .is_null() =>
            {
                return;
            }
            _ => {}
        }
        where_ = unsafe { where_.add(nwords as usize) };
    }

    i = first_page;
    while i <= last_page {
        unsafe { assign_page_card_marks(i, CARD_UNMARKED) };
        i += 1;
    }
}

/// Scan the older generations' dirty cards and write-protect clean ranges.
///
/// # Safety
///
/// Called during a compacting collection with a valid page table.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scavenge_root_gens(from: c_char) {
    debug_assert!(compacting_p());
    let mut i = 0;
    let limit = unsafe { next_free_page };
    while i < limit {
        let generation = unsafe { page_gen(i) };
        if generation < from
            || generation as c_int == SCRATCH_GENERATION as c_int
            || !unsafe { page_boxed_p(i) }
            || unsafe { page_words_used(i) } == 0
        {
            i += 1;
            continue;
        }

        debug_assert!(unsafe { page_starts_contiguous_block_p(i) });
        let page_type = unsafe { page_type_of(i) } as c_int;
        if page_type == PAGE_TYPE_BOXED_U32 {
            i = unsafe { scan_boxed_root_cards_spanning(i, generation) };
        } else if page_type == PAGE_TYPE_CONS_U32
            || (unsafe { page_single_obj_p(i) } && unsafe { large_scannable_vector_p(i) })
        {
            i = unsafe { scan_boxed_root_cards_non_spanning(i, generation) };
        } else if page_type == PAGE_TYPE_SMALL_MIXED_U32 {
            i = unsafe { scan_mixed_root_cards(i, generation) };
        } else {
            let mut last_page = i;
            let mut marked = false;
            loop {
                let card = unsafe { crate::gc_common::page_to_card_index(last_page as usize) };
                marked = marked || unsafe { crate::gc_common::cardseq_any_marked(card) };
                if unsafe { page_ends_contiguous_block_p(last_page, generation) } {
                    break;
                }
                last_page += 1;
            }
            if marked {
                let start = page_address(i).cast::<Lispobj>();
                let limit = unsafe {
                    page_address(last_page)
                        .cast::<Lispobj>()
                        .add(page_words_used(last_page))
                };
                unsafe {
                    root_mixed_words_scanned += limit.offset_from(start) as c_int;
                    crate::gc_common::heap_scavenge(start, limit);
                }
                if unsafe { is_code_type(page_type_of(i) as c_int) } {
                    unsafe { update_code_writeprotection(i, last_page, start, limit) };
                } else {
                    unsafe { update_writeprotection(i, last_page, start, limit) };
                }
            }
            i = last_page + 1;
        }
    }
}

/// Pin entries from the thread's explicit *Pinned-Objects* list.
///
/// # Safety
///
/// TH is a live thread and its TLS pin list is valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scan_explicit_pins(th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    let mut pin_list = unsafe { crate::alloc::read_tls(th, crate::offsets::TLS_PINNED_OBJECTS) };
    while pin_list != nil() {
        debug_assert!(listp(pin_list), "explicit pin list is not a list");
        let cons = native_pointer(pin_list).cast::<Lispobj>();
        let object = unsafe { *cons.add(crate::offsets::OFFSET_CONS__CAR / N_WORD_BYTES) };
        unsafe { pin_exact_root(object) };
        if lowtag_of(object) == INSTANCE_POINTER_LOWTAG {
            let instance = native_pointer(object);
            let layout = unsafe { instance_layout(instance) };
            if layout != 0
                && unsafe { crate::gc_common::lockfree_list_node_layout_p(layout_object(layout)) }
            {
                let successor = unsafe { *instance.cast::<Lispobj>().add(1) };
                if successor != 0 && fixnump(successor) {
                    unsafe { pin_exact_root(successor | INSTANCE_POINTER_LOWTAG as Lispobj) };
                }
            }
        }
        pin_list = unsafe { *cons.add(crate::offsets::OFFSET_CONS__CDR / N_WORD_BYTES) };
    }
}

/// The generation containing OBJ, or DEFAULTVAL when it is not a heap object.
///
/// # Safety
///
/// OBJ is a lispobj and the heap is live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_gen_of(obj: Lispobj, defaultval: c_int) -> c_char {
    let page = crate::gc_common::find_page_index(obj as *mut c_void);
    if page >= 0 {
        return unsafe { page_gen(page) };
    }
    if crate::support::immobile_space_p(obj) {
        return unsafe {
            crate::immobile_space::immobile_obj_generation(
                crate::immobile_space::base_pointer(obj).cast(),
            )
        } as c_char;
    }
    defaultval as c_char
}

const ARTIFICIALLY_HIGH_GEN: c_int = 8;

unsafe fn pinned_p(obj: Lispobj, page: c_int) -> bool {
    if unsafe { page_single_obj_p(page) } {
        return false;
    }
    let pins = unsafe { *gc_page_pins.add(page as usize) };
    if pins == 0 {
        return false;
    }
    let addr_lowpart = obj & (GENCGC_PAGE_BYTES as Lispobj - 1);
    let subpage = addr_lowpart / (GENCGC_PAGE_BYTES as Lispobj / 8);
    pins & (1u8 << subpage) != 0
        && unsafe {
            crate::hopscotch::hopscotch_containsp(
                core::ptr::addr_of_mut!(pinned_objects),
                obj,
            )
        } != 0
}

/// True when OBJ is strictly younger than B, treating scratch as oldspace.
///
/// # Safety
///
/// OBJ must have survived scavenging if it is in from_space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn obj_gen_lessp(obj: Lispobj, b: c_char) -> bool {
    let mut a = unsafe { gc_gen_of(obj, ARTIFICIALLY_HIGH_GEN) };
    if a == unsafe { from_space } {
        debug_assert!(unsafe {
            pinned_p(obj, crate::gc_common::find_page_index(obj as *mut c_void))
        });
        a = unsafe { new_space };
    }
    if a as c_int == SCRATCH_GENERATION as c_int {
        a = unsafe { from_space };
    }
    a < b
}

/// Zero the unused tail of every allocated GC page, including alignment pages
/// beyond next_free_page that the core dump writes at backend granularity.
///
/// # Safety
///
/// Called only from gc_and_save, after the heap has stopped changing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zero_all_free_ranges() {
    debug_assert!(unsafe { next_free_page } >= 0);
    let alignment = if crate::genesis::BACKEND_PAGE_BYTES > GENCGC_PAGE_BYTES {
        (crate::genesis::BACKEND_PAGE_BYTES / GENCGC_PAGE_BYTES) as c_int
    } else {
        1
    };
    let limit = (unsafe { next_free_page } + alignment - 1) & !(alignment - 1);
    let mut i = 0;
    while i < limit {
        let start = page_address(i);
        let end = unsafe { start.add(GENCGC_PAGE_BYTES as usize) };
        let used = unsafe { page_bytes_used(i) };
        let used_start = unsafe { start.add(used) };
        unsafe { core::ptr::write_bytes(used_start, 0, end.offset_from(used_start) as usize) };
        i += 1;
    }
}


const SMALL_MAX_PINS: usize = 200;
static mut SMALL_PINS_VECTOR: [Lispobj; SMALL_MAX_PINS] = [0; SMALL_MAX_PINS];
static mut GC_FILTERED_PINS: *mut Lispobj = core::ptr::null_mut();
static mut PINS_ALLOC_SIZE: usize = 0;

unsafe fn widetag_name(index: usize) -> *const core::ffi::c_char {
    let base = core::ptr::addr_of!(widetag_names).cast::<*const core::ffi::c_char>();
    // SAFETY: INDEX is a widetag shifted by two, hence below the table length.
    unsafe { base.add(index).read() }
}

unsafe fn adjust_gen_usage(page: c_int, bytes_moved: &mut usize) {
    let from = unsafe { from_space };
    let to = unsafe { new_space };
    gc_assert(
        unsafe { page_gen(page) == from },
        b"pinned page is not in from_space\0",
    );
    *bytes_moved += unsafe { page_bytes_used(page) };
    unsafe { set_page_gen(page, to) };
}

/// Coalesce ambiguous pins into object base addresses and discard bad keys.
///
/// # Safety
///
/// Called during a compacting collection after root scanning.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refine_ambiguous_roots() {
    let pre_deletion_count = unsafe { (*core::ptr::addr_of_mut!(pinned_objects)).count };
    debug_assert!(pre_deletion_count >= 0);
    unsafe { gc_pin_count = pre_deletion_count };
    if pre_deletion_count == 0 {
        return;
    }

    let workspace = if (pre_deletion_count as usize) < SMALL_MAX_PINS {
        core::ptr::addr_of_mut!(SMALL_PINS_VECTOR).cast::<Lispobj>()
    } else {
        let size = align_up(
            (pre_deletion_count as usize + 1) * N_WORD_BYTES,
            crate::genesis::BACKEND_PAGE_BYTES as usize,
        );
        let allocated = unsafe { os_allocate(size) }.cast::<Lispobj>();
        gc_assert(!allocated.is_null(), b"unable to allocate pin workspace\0");
        unsafe { PINS_ALLOC_SIZE = size };
        allocated
    };
    unsafe { GC_FILTERED_PINS = workspace };

    let table = core::ptr::addr_of_mut!(pinned_objects);
    let keys = unsafe { (*table).keys };
    let max_key_index = unsafe { (*table).mask as c_int + (*table).hop_range - 1 };
    let mut count = 0usize;
    let mut index = max_key_index;
    while index >= 0 {
        let key = unsafe { *keys.add(index as usize) };
        if key != 0 {
            gc_assert(is_lisp_pointer(key), b"pin key is not a pointer\0");
            // Preserve only object base addresses, including "false" pointers.
            if listp(key) || unsafe { widetag_of(native_pointer(key)) } != SIMPLE_FUN_WIDETAG {
                unsafe { *workspace.add(count) = key };
                count += 1;
            }
        }
        index -= 1;
    }
    unsafe { crate::gc_common::gc_heapsort_uwords(workspace, count as c_int) };

    // For each run of keys sharing a page_scan_start, walk the heap once and
    // intersect the visited objects with the sorted ambiguous roots.
    let mut where_ = 0usize;
    let mut previous_scan_start = 0usize;
    let mut removed = false;
    let mut index = 0usize;
    while index < count {
        let key = unsafe { *workspace.add(index) };
        let key_addr = native_pointer(key) as usize;
        let page = crate::gc_common::find_page_index(key_addr as *mut c_void);
        gc_assert(page >= 0, b"pin is outside dynamic space\0");
        let scan_start = unsafe { page_scan_start(page) } as usize;
        if scan_start != previous_scan_start {
            where_ = scan_start;
            previous_scan_start = scan_start;
        }
        loop {
            if where_ < key_addr {
                let size = unsafe { object_size(where_ as *mut usize) };
                gc_assert(size > 0, b"invalid object size in pin walk\0");
                where_ += size as usize * N_WORD_BYTES;
            } else if where_ == key_addr {
                break;
            } else {
                unsafe { *workspace.add(index) = 0 };
                removed = true;
                break;
            }
        }
        index += 1;
    }

    if removed {
        let mut new_index = 0usize;
        let mut index = 0usize;
        while index < count {
            let key = unsafe { *workspace.add(index) };
            if key != 0 {
                unsafe { *workspace.add(new_index) = key };
                new_index += 1;
            }
            index += 1;
        }
        gc_assert(new_index < count, b"pin filtering removed nothing\0");
        count = new_index;
    }
    unsafe { gc_pin_count = count as c_int };

    if unsafe { gencgc_verbose } & 4 == 0 {
        return;
    }
    libc::fprintf(
        crate::os_common::sb_stderr(),
        c"Sorted pin list (%d):\n".as_ptr(),
        count as c_int,
    );
    const NCOLUMNS: usize = 4;
    let nrows = count.div_ceil(NCOLUMNS);
    let mut row = 0usize;
    while row < nrows {
        let mut col = 0usize;
        while col < NCOLUMNS {
            let index = col * nrows + row;
            if index < count {
                let key = unsafe { *workspace.add(index) };
                let obj = native_pointer(key) as *mut Lispobj;
                let word = unsafe { *obj };
                let mut description = [0u8; 24];
                // SAFETY: DESCRIPTION is large enough for the short literal.
                unsafe {
                    libc::strcpy(description.as_mut_ptr().cast(), c"cons".as_ptr());
                }
                if crate::gc_common::is_header(word) {
                    let name = unsafe { widetag_name((header_widetag(word) >> 2) as usize) };
                    // SAFETY: the format and arguments agree, and the buffer is
                    // large enough to truncate safely.
                    unsafe {
                        libc::snprintf(
                            description.as_mut_ptr().cast(),
                            description.len(),
                            c"%s,%ldw".as_ptr(),
                            name,
                            object_size(obj) as libc::c_long,
                        );
                    }
                }
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c" %lx: %-24s".as_ptr(),
                    obj as usize as libc::c_ulong,
                    description.as_ptr(),
                );
            }
            col += 1;
        }
        libc::fputc(b'\n' as c_int, crate::os_common::sb_stderr());
        row += 1;
    }
}

/// Scavenge the objects named by the refined pin list.
///
/// # Safety
///
/// Called after refine_ambiguous_roots with a valid filtered pin list.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scavenge_pinned_ranges() {
    debug_assert!(
        unsafe { gc_pin_count } == 0 || !unsafe { GC_FILTERED_PINS }.is_null(),
        "pin list is present but has no storage"
    );
    let mut nwords = 0usize;
    let mut i = 0;
    while i < unsafe { gc_pin_count } {
        let key = unsafe { *GC_FILTERED_PINS.add(i as usize) };
        gc_assert(is_lisp_pointer(key), b"filtered pin is not a pointer\0");
        let obj = native_pointer(key) as *mut Lispobj;
        if listp(key) {
            nwords += unsafe { crate::gc_common::scavenge(obj, 2) } as usize;
        } else {
            let header = unsafe { *obj };
            nwords += unsafe { crate::gc_common::scavenge_object(obj, header) } as usize;
        }
        i += 1;
    }
    unsafe { gc_pinned_nwords = nwords };
}

/// Deposit FILLER_WIDETAG objects covering dead regions.
///
/// # Safety
///
/// FROM..TO must be an ordered range of dead objects in one GC page.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn deposit_filler(from: *mut core::ffi::c_char, to: *mut core::ffi::c_char) {
    let start = from as usize;
    let end = to as usize;
    let nbytes = end.wrapping_sub(start);
    if nbytes == 0 {
        return;
    }
    gc_assert(nbytes < isize::MAX as usize, b"negative filler range\0");
    let mut nwords = nbytes >> crate::support::WORD_SHIFT;
    gc_assert(nwords - 1 <= 0x7f_ffff, b"filler object is too large\0");
    let page = crate::gc_common::find_page_index(from.cast());
    gc_assert(page >= 0, b"filler is outside dynamic space\0");
    gc_assert(
        crate::gc_common::find_page_index((end - 1) as *mut c_void) == page,
        b"filler spans multiple pages\0",
    );

    let page_type = unsafe { page_type_of(page) };
    if page_type as u32 == PAGE_TYPE_BOXED as u32 {
        // SAFETY: the range is writable and nbytes bytes long.
        unsafe { core::ptr::write_bytes(start as *mut u8, 0, nbytes) };
    }
    // SAFETY: START is aligned for a lispobj and lies in the page.
    unsafe { *(start as *mut Lispobj) = make_filler_header(nwords) };

    if page_type as u32 == PAGE_TYPE_BOXED as u32
        || page_type as u32 == PAGE_TYPE_CONS as u32
        || page_type as u32 == PAGE_TYPE_SMALL_MIXED as u32
    {
        let last_card = unsafe { crate::gc_common::addr_to_card_index(end - 1) };
        let mut card_start = start;
        while unsafe { crate::gc_common::addr_to_card_index(card_start) } != last_card {
            card_start = align_down(
                card_start,
                crate::genesis::GENCGC_CARD_BYTES as usize,
            ) + crate::genesis::GENCGC_CARD_BYTES as usize;
            nwords = (end - card_start) >> crate::support::WORD_SHIFT;
            // SAFETY: CARD_START is a card-aligned address before END.
            unsafe { *(card_start as *mut Lispobj) = make_filler_header(nwords) };
        }
    }
}

/// Replace dead objects on partially pinned pages with fillers.
///
/// # Safety
///
/// Called during a compacting collection after pinned ranges are scavenged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn obliterate_nonpinned_words() {
    if unsafe { gc_pin_count } == 0 {
        return;
    }
    let keys = unsafe { GC_FILTERED_PINS };
    debug_assert!(!keys.is_null(), "pin count without pin storage");
    let n_pins = unsafe { gc_pin_count } as usize;
    // A sentinel avoids a boundary test on the last iteration; the
    // workspace always has room for one extra word.
    unsafe { *keys.add(n_pins) = !0usize };

    let page_bytes = GENCGC_PAGE_BYTES as usize;
    let mut fill_from = align_down(unsafe { *keys }, page_bytes);
    let mut bytes_moved = 0usize;
    let mut i = 0usize;
    while i < n_pins {
        let obj = native_pointer(unsafe { *keys.add(i) }) as *mut Lispobj;
        let begin_page = crate::gc_common::find_page_index(obj.cast());
        gc_assert(begin_page >= 0, b"pin is outside dynamic space\0");
        // Cover the dead range preceding this object.
        unsafe { deposit_filler(fill_from as *mut core::ffi::c_char, obj.cast()) };
        if fill_from == align_down(obj as usize, page_bytes) {
            unsafe { adjust_gen_usage(begin_page, &mut bytes_moved) };
            // The scan start must not reach back into oldspace pages that
            // are about to be freed.
            unsafe { set_page_scan_start_offset(begin_page, 0) };
        }

        let nwords = unsafe { object_size(obj) } as usize;
        gc_assert(nwords > 0, b"pinned object has no size\0");
        let obj_end = obj as usize + nwords * N_WORD_BYTES;
        let end_page = crate::gc_common::find_page_index((obj_end - 1) as *mut c_void);
        gc_assert(end_page >= begin_page, b"pinned object spans backwards\0");
        if end_page > begin_page {
            let scan_start = unsafe { page_scan_start(begin_page) } as usize;
            let mut index = begin_page + 1;
            while index <= end_page {
                let offset = page_address(index) as usize - scan_start;
                unsafe { set_page_scan_start_offset(index, offset) };
                unsafe { adjust_gen_usage(index, &mut bytes_moved) };
                index += 1;
            }
        }

        let obj_end_pageaddr = align_down(obj_end - 1, page_bytes);
        let next_key = unsafe { *keys.add(i + 1) };
        if next_key < obj_end_pageaddr + page_bytes {
            // The next pin starts on the same page this object ends on.
            fill_from = obj_end;
        } else {
            let used_end = obj_end_pageaddr + unsafe { page_bytes_used(end_page) };
            unsafe { deposit_filler(obj_end as *mut core::ffi::c_char, used_end as *mut core::ffi::c_char) };
            fill_from = align_down(next_key, page_bytes);
        }
        i += 1;
    }

    unsafe {
        *generation_bytes_allocated(from_space) -= bytes_moved as u64;
        *generation_bytes_allocated(new_space) += bytes_moved as u64;
    }

    if unsafe { PINS_ALLOC_SIZE } != 0 {
        unsafe { os_deallocate(GC_FILTERED_PINS.cast(), PINS_ALLOC_SIZE) };
        unsafe {
            GC_FILTERED_PINS = core::ptr::null_mut();
            gc_pin_count = 0;
            PINS_ALLOC_SIZE = 0;
        }
    }
}

/// Print a breakdown of pinned large and small objects.
///
/// # Safety
///
/// Called during a compacting collection with a valid page table.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn show_pinnedobj_count() {
    let from = unsafe { from_space };
    let mut nwords: c_int = 0;
    let mut n_pinned_largeobj: c_int = 0;
    let mut page: c_int = 0;
    while page < unsafe { next_free_page } {
        if unsafe { page_gen(page) } == from
            && unsafe { *gc_page_pins.add(page as usize) } != 0
            && unsafe { page_single_obj_p(page) }
        {
            nwords += unsafe { page_words_used(page) } as c_int;
            if unsafe { page_starts_contiguous_block_p(page) } {
                n_pinned_largeobj += 1;
            }
        }
        page += 1;
    }
    let small = unsafe { (*core::ptr::addr_of_mut!(pinned_objects)).count };
    libc::fprintf(
        crate::os_common::sb_stderr(),
        c"/pinned objects(g%d): large=%d (%d words), small=%d\n".as_ptr(),
        from as c_int,
        n_pinned_largeobj,
        nwords,
        small,
    );
}


unsafe fn thread_field(th: *const c_void, offset: usize) -> usize {
    debug_assert!(!th.is_null(), "thread must be non-null");
    // SAFETY: the caller passes a field offset within struct thread.
    unsafe { (th as *const u8).add(offset).cast::<usize>().read_unaligned() }
}

unsafe fn nth_interrupt_context(th: *mut c_void, n: c_int) -> *mut c_void {
    debug_assert!(!th.is_null(), "thread must be non-null");
    debug_assert!(n >= 0, "context index must be non-negative");
    // SAFETY: TH is a live thread and N is below its free context index.
    unsafe {
        let contexts = (th as *mut u8)
            .add(crate::globals::dynamic_values_bytes as usize)
            .add(OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS)
            .cast::<*mut c_void>();
        *contexts.add(n as usize)
    }
}

unsafe extern "C" fn preserve_context(register: i64, arg: *mut c_void) {
    // SAFETY: the context scanner supplies a register-sized word.
    unsafe { preserve_pointer(register as usize, arg) };
}

#[cfg(lisp_feature_soft_card_marks)]
unsafe extern "C" fn sticky_preserve_context(register: i64, arg: *mut c_void) {
    // SAFETY: the context scanner supplies a register-sized word.
    unsafe { sticky_preserve_pointer(register as usize, arg) };
}

/// Conservatively visit a thread's control stack from STACKPTR.
///
/// # Safety
///
/// TH must be a live thread and STACKPTR must point into its control stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn visit_thread_stack_ranges(th: *mut c_void, stackptr: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    let low1 = unsafe { thread_field(th, OFFSET_THREAD__CONTROL_STACK_START) };
    let high1 = unsafe { thread_field(th, OFFSET_THREAD__CONTROL_STACK_END) };
    let low2 = unsafe { thread_field(th, OFFSET_THREAD__BINDING_STACK_START) };
    let high2 = th as usize + unsafe { crate::globals::dynamic_values_bytes } as usize;
    debug_assert!(high1 >= low1, "control stack bounds are reversed");
    debug_assert!(high2 >= low2, "binding stack bounds are reversed");

    let single_range = high1 == low2;
    let mut ptr = stackptr as usize;
    while ptr < high1 {
        // SAFETY: PTR is a word in the thread's control stack.
        let word = unsafe { *(ptr as *const Lispobj) };
        if word >= crate::genesis::BACKEND_PAGE_BYTES as Lispobj {
            let points_at_self = if single_range {
                low1 <= word && word < high2
            } else {
                (low1 <= word && word < high1) || (low2 <= word && word < high2)
            };
            if !points_at_self {
                // SAFETY: WORD is an untagged stack word; preserve_pointer
                // applies the usual conservative filtering.
                unsafe { preserve_pointer(word, core::ptr::null_mut()) };
            }
        }
        ptr += N_WORD_BYTES;
    }
}

/// Conservatively scan a thread's stack and interrupt contexts.
///
/// # Safety
///
/// TH must be a live stopped thread, and CUR_THREAD_APPROX_STACKPTR must
/// point into its control stack when TH is the current thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn conservative_stack_scan(
    th: *mut c_void,
    generation: c_char,
    cur_thread_approx_stackptr: *mut Lispobj,
) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    #[cfg(lisp_feature_soft_card_marks)]
    let context_method: Option<unsafe extern "C" fn(i64, *mut c_void)> = if generation == 0 {
        Some(sticky_preserve_context)
    } else {
        Some(preserve_context)
    };
    #[cfg(not(lisp_feature_soft_card_marks))]
    let context_method: Option<unsafe extern "C" fn(i64, *mut c_void)> = Some(preserve_context);

    let mut esp = usize::MAX;
    let n_contexts = unsafe {
        fixnum_value(crate::alloc::read_tls(
            th,
            FREE_INTERRUPT_CONTEXT_INDEX_TLSINDEX,
        ))
    } as c_int;
    debug_assert!(n_contexts >= 0, "negative interrupt context count");
    let control_start = unsafe { thread_field(th, OFFSET_THREAD__CONTROL_STACK_START) };
    let control_end = unsafe { thread_field(th, OFFSET_THREAD__CONTROL_STACK_END) };
    let mut i = n_contexts - 1;
    while i >= 0 {
        let context = unsafe { nth_interrupt_context(th, i) };
        debug_assert!(!context.is_null(), "null interrupt context");
        // SAFETY: CONTEXT is a live signal context.
        unsafe { crate::x86_64_linux_os::visit_context_registers(context_method, context, core::ptr::without_provenance_mut::<c_void>(1)) };
        let esp1 = unsafe {
            *crate::x86_64_linux_os::os_context_register_addr(context, REG_SP as c_int)
        } as usize;
        if esp1 >= control_start && esp1 < control_end && esp1 < esp {
            esp = esp1;
        }
        i -= 1;
    }
    if th == unsafe { sb_current_thread() } {
        let approximate = cur_thread_approx_stackptr as usize;
        if approximate < esp {
            esp = approximate;
        }
    }
    if esp == 0 || esp == usize::MAX {
        lose(b"garbage_collect: no SP known for thread\0");
    }
    unsafe { visit_thread_stack_ranges(th, esp as *mut c_void) };
}



unsafe fn generation_field(generation: c_char, offset: usize) -> *mut u8 {
    debug_assert!(
        generation >= 0 && (generation as usize) < NUM_GENERATIONS,
        "generation {generation} out of range"
    );
    unsafe {
        core::ptr::addr_of_mut!(generations)
            .cast::<u8>()
            .add(generation as usize * SIZEOF_GENERATION + offset)
    }
}

unsafe fn generation_num_gc(generation: c_char) -> c_int {
    unsafe { generation_field(generation, OFFSET_GENERATION__NUM_GC).cast::<c_int>().read() }
}

unsafe fn generation_bytes_allocated_value(generation: c_char) -> usize {
    unsafe {
        generation_field(generation, OFFSET_GENERATION__BYTES_ALLOCATED)
            .cast::<usize>()
            .read()
    }
}

unsafe fn generation_gc_trigger(generation: c_char) -> usize {
    unsafe {
        generation_field(generation, OFFSET_GENERATION__GC_TRIGGER)
            .cast::<usize>()
            .read()
    }
}

unsafe fn generation_cum_sum(generation: c_char) -> *mut usize {
    unsafe {
        generation_field(generation, OFFSET_GENERATION__CUM_SUM_BYTES_ALLOCATED)
            .cast::<usize>()
    }
}

unsafe fn generation_minimum_age(generation: c_char) -> f64 {
    unsafe {
        generation_field(generation, OFFSET_GENERATION__MINIMUM_AGE_BEFORE_GC)
            .cast::<f64>()
            .read()
    }
}

unsafe fn generation_gcs_before_promotion(generation: c_char) -> c_int {
    unsafe {
        generation_field(generation, OFFSET_GENERATION__NUMBER_OF_GCS_BEFORE_PROMOTION)
            .cast::<c_int>()
            .read()
    }
}

fn find_next_free_page() -> c_int {
    let mut last_page = -1;
    let mut i = 0;
    while i < unsafe { next_free_page } {
        if unsafe { page_words_used(i) } != 0 {
            last_page = i;
        }
        i += 1;
    }
    last_page + 1
}

/// Initialize the GC's global data structures.
///
/// # Safety
///
/// Called once during runtime startup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_init() {
    unsafe {
        crate::hopscotch::hopscotch_create(
            core::ptr::addr_of_mut!(pinned_objects),
            crate::hopscotch::HOPSCOTCH_HASH_FUN_DEFAULT,
            0,
            32,
            0,
        );
    }
}

/// A memory fault outside dynamic space is not ours to handle.
///
/// # Safety
///
/// ADDR may be any address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unhandled_sigmemoryfault(_addr: *mut c_void) {}

/// Handle a write-protect fault in dynamic space.
///
/// # Safety
///
/// CONTEXT must be a signal context belonging to this thread.
#[cfg(lisp_feature_soft_card_marks)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gencgc_handle_wp_violation(
    context: *mut c_void,
    fault_addr: *mut c_void,
) -> c_int {
    let page_index = crate::gc_common::find_page_index(fault_addr);
    if page_index == -1 {
        unsafe { unhandled_sigmemoryfault(fault_addr) };
        return 0;
    }

    debug_assert!(!context.is_null(), "fault context must be non-null");
    unsafe { crate::interrupt::fake_foreign_function_call(context) };
    unsafe extern "C" {
        fn lose(fmt: *const core::ffi::c_char, ...) -> !;
    }
    // SAFETY: the message's single format directive matches the argument.
    unsafe { lose(c"misuse of mprotect() on dynamic space @ %p".as_ptr(), fault_addr) }
}

unsafe fn thread_state_guard_page_protected(th: *mut c_void) -> u8 {
    unsafe {
        (th as *const u8)
            .add(
                OFFSET_THREAD__STATE_WORD
                    + OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED,
            )
            .read()
    }
}

unsafe fn ensure_code_region_closed() {
    let region = core::ptr::addr_of_mut!(gc_alloc_region[3]);
    if unsafe { (*region).start_addr }.is_null() {
        return;
    }
    unsafe { gc_close_region(region.cast(), PAGE_TYPE_CODE as c_int) };
}

/// Collect all generations newer than LAST_GEN.
///
/// # Safety
///
/// Must be called with the world stopped and all allocation regions closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn collect_garbage(last_gen: c_char) {
    debug_assert!(
        last_gen >= 0 && last_gen as c_int <= 1 + PSEUDO_STATIC_GENERATION as c_int,
        "last_gen out of range"
    );
    unsafe { n_lisp_gcs += 1 };
    let mut last_gen = last_gen;
    let mut gc_mark_only = false;

    unsafe { crate::alloc::log_generation_stats(crate::alloc::gc_logfile, c"=== GC Start ===".as_ptr().cast_mut()) };
    unsafe { gc_active_p = true };

    if last_gen as c_int == 1 + PSEUDO_STATIC_GENERATION as c_int {
        // Pseudo-static space undergoes a non-moving collection.
        last_gen = PSEUDO_STATIC_GENERATION as c_char;
        gc_mark_only = true;
    } else if last_gen as c_int > 1 + PSEUDO_STATIC_GENERATION as c_int {
        last_gen = 0;
    }

    // Flush per-thread allocation regions, updating the page table.
    let mut th = crate::globals::all_threads;
    while !th.is_null() {
        unsafe { crate::alloc::gc_close_thread_regions(th, 0) };
        th = unsafe { (th as *const u8).add(OFFSET_THREAD__NEXT).cast::<*mut c_void>().read() };
    }

    let current = unsafe { sb_current_thread() };
    if !current.is_null() && unsafe { thread_state_guard_page_protected(current) } == 0 {
        unsafe { crate::os_common::protect_control_stack_return_guard_page(0, current) };
    }

    unsafe { ensure_code_region_closed() };
    if unsafe { gencgc_verbose } > 2 {
        libc::fprintf(
            crate::os_common::sb_stderr(),
            c"[%d] BEGIN gc(%d)\n".as_ptr(),
            unsafe { n_lisp_gcs },
            last_gen as c_int,
        );
    }

    // Unprotect the in-use immobile fixedobj range; scavenging may write it.
    if unsafe { crate::globals::FIXEDOBJ_SPACE_START } != 0 {
        let start = crate::globals::FIXEDOBJ_SPACE_START;
        let end = unsafe { crate::globals::fixedobj_free_pointer } as usize;
        if end > start {
            unsafe {
                crate::os_common::os_protect(
                    start as *mut c_void,
                    end - start,
                    crate::offsets::OS_VM_PROT_ALL as c_int,
                )
            };
        }
    }

    let approx = (&last_gen as *const c_char as usize) & !(N_WORD_BYTES - 1);
    let approx = approx as *mut Lispobj;
    if unsafe { pre_verify_gen_0 } != 0 {
        unsafe { crate::gc_common::hexdump_and_verify_heap(approx, VERIFY_PRE_GC) };
    }
    if unsafe { gencgc_verbose } > 1 {
        libc::fprintf(crate::os_common::sb_stderr(), c"Pre-GC:\n".as_ptr());
        unsafe { crate::alloc::print_generation_stats() };
    }

    let tree_slot = (crate::globals::STATIC_SPACE_START
        + crate::offsets::DYNSPACE_CODEBLOB_TREE_VALUE_OFFSET)
        as *mut Lispobj;
    unsafe {
        dynspace_codeblob_tree_snapshot = *tree_slot;
        *tree_slot = nil();
    }
    unsafe { crate::gc_common::scrub_control_stacks() };

    let initial_nfp = unsafe { next_free_page };
    if gc_mark_only {
        unsafe { garbage_collect_generation(PSEUDO_STATIC_GENERATION as c_char, 0, approx) };
    } else {
        let mut generation: c_char = 0;
        let mut raise: c_int;
        let mut more: c_int = 0;

        loop {
            if more != 0 || generation >= unsafe { gencgc_oldest_gen_to_gc } {
                raise = 0;
                more = 0;
            } else {
                raise = (generation < last_gen
                    || unsafe { generation_num_gc(generation) } >= unsafe {
                        generation_gcs_before_promotion(generation)
                    }) as c_int;
                if raise == 0 && generation == last_gen {
                    more = (2 * unsafe { large_allocation }
                        >= unsafe { dynamic_space_size - bytes_allocated })
                        as c_int;
                    raise = more;
                }
            }

            if raise == 1 {
                let cum = unsafe { generation_cum_sum(generation + 1) };
                unsafe {
                    *cum += generation_bytes_allocated_value(generation + 1);
                }
            }

            unsafe { garbage_collect_generation(generation, raise, approx) };
            unsafe { *generation_cum_sum(generation) = 0 };

            if unsafe { gencgc_verbose } > 1 {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c"Post-GC(gen=%d):\n".as_ptr(),
                    generation as c_int,
                );
                unsafe { crate::alloc::print_generation_stats() };
            }

            generation += 1;
            let again = generation <= unsafe { gencgc_oldest_gen_to_gc }
                && (generation < last_gen
                    || more != 0
                    || (raise != 0
                        && unsafe { generation_bytes_allocated_value(generation) }
                            > unsafe { generation_gc_trigger(generation) }
                        && unsafe { crate::alloc::generation_average_age(generation as u8) }
                            > unsafe { generation_minimum_age(generation) }));
            if !again {
                break;
            }
        }

        let gen_to_wp = if raise != 0 { generation } else { generation - 1 };
        if gen_to_wp > 0 {
            let mut i = 0;
            while i < gen_to_wp {
                if unsafe { generation_bytes_allocated_value(i) } != 0 {
                    lose(b"trying to write-protect a nonempty generation\0");
                }
                i += 1;
            }
            unsafe { write_protect_generation_pages(gen_to_wp) };
        }

        // Turn sticky card marks back into ordinary marks.
        let mut page = 0;
        while page < unsafe { next_free_page } {
            let mut card = unsafe { crate::gc_common::page_to_card_index(page as usize) };
            let mut j = 0;
            while j < CARDS_PER_PAGE {
                let mark = unsafe { gc_card_mark.add(card) };
                if unsafe { *mark } == STICKY_MARK {
                    unsafe { *mark = CARD_MARKED };
                }
                card += 1;
                j += 1;
            }
            page += 1;
        }

        // Remember the high-water mark before compressing the page range.
        if unsafe { next_free_page } > HIGH_WATER_MARK {
            HIGH_WATER_MARK = unsafe { next_free_page };
        }
        unsafe { next_free_page = find_next_free_page() };

        let space = unsafe { dynamic_space_size - bytes_allocated };
        unsafe {
            auto_gc_trigger = bytes_allocated
                + if bytes_consed_between_gcs <= space {
                    bytes_consed_between_gcs
                } else {
                    space / 2
                };
        }

        if unsafe { gencgc_verbose } != 0 {
            let mut buf = [0i8; 64];
            let n = unsafe {
                libc::snprintf(
                    buf.as_mut_ptr(),
                    buf.len(),
                    c"Next gc when %zu bytes have been consed\n".as_ptr(),
                    auto_gc_trigger,
                )
            };
            if n > 0 {
                unsafe { libc::write(2, buf.as_ptr().cast(), n as usize) };
            }
        }

        if generation > unsafe { small_generation_limit } {
            if unsafe { next_free_page } > HIGH_WATER_MARK {
                HIGH_WATER_MARK = unsafe { next_free_page };
            }
            unsafe { crate::gc_common::remap_free_pages(0, HIGH_WATER_MARK) };
            HIGH_WATER_MARK = 0;
        }

        unsafe { large_allocation = 0 };
    }

    unsafe { crate::immobile_space::write_protect_immobile_space() };

    if !current.is_null() && unsafe { thread_state_guard_page_protected(current) } == 0 {
        unsafe { crate::os_common::protect_control_stack_return_guard_page(1, current) };
    }

    unsafe { gc_active_p = false };
    unsafe {
        crate::alloc::log_generation_stats(
            crate::alloc::gc_logfile,
            c"=== GC End ===".as_ptr().cast_mut(),
        )
    };

    if unsafe { finalizer_thread_runflag } != 0 {
        let newval = unsafe { finalizer_thread_runflag }.wrapping_add(1);
        unsafe { finalizer_thread_runflag = if newval != 0 { newval } else { 1 } };
    }

    let max_nfp = core::cmp::max(initial_nfp, unsafe { next_free_page });
    if max_nfp > 0 {
        unsafe { core::ptr::write_bytes(gc_page_pins, 0, max_nfp as usize) };
    }
    unsafe { crate::gc_common::sweep_linkage_space() };
    unsafe {
        from_space = -1;
        new_space = 0;
    }
}

static mut HIGH_WATER_MARK: c_int = 0;

const VERIFY_PRE_GC: c_int = 1 << 5;
const VERIFY_POST_GC: c_int = 1 << 6;


unsafe fn thread_state(th: *mut c_void) -> u8 {
    unsafe {
        (th as *const u8)
            .add(OFFSET_THREAD__STATE_WORD + OFFSET_THREAD_STATE_WORD__STATE)
            .read()
    }
}

fn functionp(obj: Lispobj) -> bool {
    (obj & LOWTAG_MASK as Lispobj) == FUN_POINTER_LOWTAG as Lispobj
}

fn simple_vector_p(obj: Lispobj) -> bool {
    is_lisp_pointer(obj)
        && unsafe { widetag_of(native_pointer(obj)) } == SIMPLE_VECTOR_WIDETAG
}

unsafe fn vector_len(vector: Lispobj) -> usize {
    // length_ is a tagged fixnum in a full word.
    unsafe { *native_pointer(vector).add(OFFSET_VECTOR__LENGTH_).cast::<Lispobj>() >> 1 }
}

unsafe fn assert_regions_closed() {
    let mut bits = 0usize;
    let base = core::ptr::addr_of_mut!(gc_alloc_region).cast::<u8>();
    let mut i = 0;
    while i < 6 {
        bits |= unsafe {
            base.add(i * core::mem::size_of::<AllocRegion>() + OFFSET_ALLOC_REGION__START_ADDR)
                .cast::<usize>()
                .read()
        };
        i += 1;
    }
    gc_assert(bits == 0, b"allocation regions must be closed\0");
}

/// Garbage collect one generation.
///
/// # Safety
///
/// Called by collect_garbage with the world stopped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn garbage_collect_generation(
    generation: c_char,
    raise: c_int,
    cur_thread_approx_stackptr: *mut Lispobj,
) {
    if unsafe { gencgc_verbose } > 2 {
        libc::fprintf(
            crate::os_common::sb_stderr(),
            c"BEGIN gc_gen(%d,%d)\n".as_ptr(),
            generation as c_int,
            raise,
        );
    }

    gc_assert(
        generation as c_int <= PSEUDO_STATIC_GENERATION as c_int,
        b"generation out of range\0",
    );
    gc_assert(
        raise == 0 || (generation as c_int) < HIGHEST_NORMAL_GENERATION as c_int,
        b"the oldest generation cannot be raised\0",
    );
    gc_assert(
        unsafe { crate::globals::weak_hash_tables }.is_null(),
        b"weak hash tables survived the previous GC\0",
    );
    if raise == 0 {
        gc_assert(
            unsafe { generation_bytes_allocated_value(SCRATCH_GENERATION as c_char) } == 0,
            b"scratch generation is not empty\0",
        );
    }

    unsafe { crate::hopscotch::hopscotch_reset(core::ptr::addr_of_mut!(pinned_objects)) };

    unsafe { pin_all_dynamic_space_code = 0 };
    let mut th = crate::globals::all_threads;
    while !th.is_null() {
        if unsafe { thread_state(th) } != crate::offsets::STATE_DEAD as u8
            && fixnum_value(unsafe { crate::alloc::read_tls(th, TLS_GC_PIN_CODE_PAGES) }) & 1 != 0
        {
            unsafe { pin_all_dynamic_space_code = 1 };
            break;
        }
        th = unsafe { (th as *const u8).add(OFFSET_THREAD__NEXT).cast::<*mut c_void>().read() };
    }

    let original_alloc_generation = unsafe { gc_alloc_generation };
    if (generation as c_int) < PSEUDO_STATIC_GENERATION as c_int {
        unsafe {
            from_space = generation;
            new_space = if raise != 0 {
                generation + 1
            } else {
                SCRATCH_GENERATION as c_char
            };
            gc_alloc_generation = new_space;
        }
        unsafe { reset_alloc_start_pages() };

        if unsafe { pin_all_dynamic_space_code } != 0 {
            let mut i = 0;
            while i < unsafe { next_free_page } {
                if unsafe { page_gen(i) } == unsafe { from_space }
                    && is_code_type(unsafe { page_type_of(i) } as c_int)
                    && unsafe { page_words_used(i) } != 0
                {
                    unsafe { *gc_page_pins.add(i as usize) = PAGE_PINNED };
                }
                i += 1;
            }
        }

        unsafe { unprotect_oldspace() };
    } else {
        gc_assert(
            unsafe { pin_all_dynamic_space_code } == 0,
            b"pinning all code is unsupported in a full GC\0",
        );
        unsafe {
            from_space = -1;
            new_space = -1;
        }
        unsafe { crate::fullcgc::prepare_for_full_mark_phase() };
    }

    if unsafe { conservative_stack } {
        let mut th = crate::globals::all_threads;
        while !th.is_null() {
            if unsafe { thread_state(th) } != crate::offsets::STATE_DEAD as u8 {
                unsafe { scan_explicit_pins(th) };
                // On x86-64 the control stack is the C stack and this is the
                // non-precise stack scanner; no code-selective pinning is
                // needed beyond it.
                unsafe { conservative_stack_scan(th, generation, cur_thread_approx_stackptr) };
            }
            th = unsafe { (th as *const u8).add(OFFSET_THREAD__NEXT).cast::<*mut c_void>().read() };
        }
    }

    let mut pin_list =
        unsafe { *((crate::globals::STATIC_SPACE_START + STARTING_THREADS_VALUE_OFFSET) as *const Lispobj) };
    while pin_list != nil() {
        let cons = native_pointer(pin_list);
        let thing = unsafe { *cons.add(OFFSET_CONS__CAR).cast::<Lispobj>() };
        pin_list = unsafe { *cons.add(OFFSET_CONS__CDR).cast::<Lispobj>() };
        if thing == 0 {
            continue;
        }
        gc_assert(
            (thing & LOWTAG_MASK as Lispobj) == INSTANCE_POINTER_LOWTAG as Lispobj,
            b"starting-threads entry is not an instance\0",
        );
        let lispthread = (thing - INSTANCE_POINTER_LOWTAG as Lispobj) as *const u8;
        let info = unsafe {
            *lispthread
                .add(OFFSET_THREAD_INSTANCE__STARTUP_INFO)
                .cast::<Lispobj>()
        };
        if is_lisp_pointer(info) {
            gc_assert(simple_vector_p(info), b"startup info is not a simple-vector\0");
            gc_assert(unsafe { vector_len(info) } >= 1, b"empty startup info\0");
            let fun = unsafe {
                *native_pointer(info)
                    .add(OFFSET_VECTOR__DATA)
                    .cast::<Lispobj>()
            };
            gc_assert(functionp(fun), b"startup function is not a function\0");
            unsafe {
                pin_exact_root(fun);
                pin_exact_root(thing);
                pin_exact_root(info);
            }
        }
    }

    unsafe { refine_ambiguous_roots() };

    if unsafe { gencgc_verbose } > 1 && compacting_p() {
        unsafe { show_pinnedobj_count() };
    }

    if compacting_p() {
        unsafe { move_pinned_pages_to_newspace() };
    }

    // Scavenge the Lisp functions of the interrupt handlers.
    if compacting_p() {
        unsafe {
            crate::gc_common::scavenge(
                core::ptr::addr_of_mut!(crate::interrupt::lisp_sig_handlers).cast::<Lispobj>(),
                NSIG as isize,
            )
        };
    } else {
        unsafe {
            crate::fullcgc::gc_mark_range(
                core::ptr::addr_of_mut!(crate::interrupt::lisp_sig_handlers).cast::<Lispobj>(),
                NSIG as core::ffi::c_long,
            )
        };
    }

    // Scavenge binding stacks and TLS.
    let mut th = crate::globals::all_threads;
    while !th.is_null() {
        if unsafe { thread_state(th) } != crate::offsets::STATE_DEAD as u8 {
            let start = unsafe {
                (th as *const u8)
                    .add(OFFSET_THREAD__BINDING_STACK_START)
                    .cast::<*mut Lispobj>()
                    .read()
            };
            let end = unsafe {
                (th as *const u8)
                    .add(OFFSET_THREAD__BINDING_STACK_POINTER)
                    .cast::<*mut Lispobj>()
                    .read()
            };
            unsafe {
                crate::gc_common::bindingstack_vals_visit(
                    start,
                    end,
                    if compacting_p() {
                        None
                    } else {
                        Some(crate::fullcgc::gc_mark_obj)
                    },
                )
            };

            let from = unsafe { (th as *mut u8).add(OFFSET_THREAD__LISP_THREAD) }.cast::<Lispobj>();
            let to = (static_symbol_value(FREE_TLS_INDEX_VALUE_OFFSET) as usize
                + th as usize) as *mut Lispobj;
            let nwords = ((to as usize - from as usize) / N_WORD_BYTES) as isize;
            if compacting_p() {
                unsafe { crate::gc_common::scavenge(from, nwords) };
            } else {
                unsafe { crate::fullcgc::gc_mark_range(from, nwords as core::ffi::c_long) };
            }
        }
        th = unsafe { (th as *const u8).add(OFFSET_THREAD__NEXT).cast::<*mut c_void>().read() };
    }

    if compacting_p() {
        unsafe {
            crate::gc_common::heap_scavenge(
                (crate::globals::STATIC_SPACE_START + T_SYMBOL_SLOTS_OFFSET) as *mut Lispobj,
                (crate::globals::STATIC_SPACE_START + T_SYMBOL_SLOTS_END_OFFSET) as *mut Lispobj,
            );
            crate::gc_common::heap_scavenge(
                (crate::globals::STATIC_SPACE_START + NIL_SYMBOL_SLOTS_OFFSET) as *mut Lispobj,
                (crate::globals::STATIC_SPACE_START + NIL_SYMBOL_SLOTS_END_OFFSET) as *mut Lispobj,
            );
            crate::gc_common::heap_scavenge(
                (crate::globals::STATIC_SPACE_START + STATIC_SPACE_OBJECTS_OFFSET) as *mut Lispobj,
                crate::globals::static_space_free_pointer,
            );
        }

        unsafe { crate::arena::gc_scavenge_arenas() };

        unsafe {
            crate::immobile_space::scavenge_immobile_roots(
                generation + 1,
                SCRATCH_GENERATION as c_char,
            )
        };
        unsafe { scavenge_root_gens(generation + 1 + raise as c_char) };
        unsafe { scavenge_pinned_ranges() };

        if unsafe { lisp_init_function } != 0 {
            unsafe { crate::gc_common::scavenge(core::ptr::addr_of_mut!(lisp_init_function), 1) };
        }
        if unsafe { crate::globals::lisp_package_vector } != 0 {
            unsafe {
                crate::gc_common::scavenge(
                    core::ptr::addr_of_mut!(crate::globals::lisp_package_vector),
                    1,
                )
            };
        }
        if unsafe { crate::alloc::alloc_profile_data } != 0 {
            unsafe {
                crate::gc_common::scavenge(
                    core::ptr::addr_of_mut!(crate::alloc::alloc_profile_data),
                    1,
                )
            };
        }

        // Enliven every page of code if SB-SPROF was used.
        if unsafe { crate::globals::sb_sprof_enabled } != 0 {
            let mut first = 0;
            while first < unsafe { next_free_page } {
                if unsafe { page_gen(first) } != unsafe { from_space }
                    || !is_code_type(unsafe { page_type_of(first) } as c_int)
                    || unsafe { page_words_used(first) } == 0
                {
                    first += 1;
                    continue;
                }
                let mut last = first;
                while !unsafe { page_ends_contiguous_block_p(last, from_space) } {
                    last += 1;
                }
                gc_assert(
                    unsafe { page_starts_contiguous_block_p(first) },
                    b"SPROF code range does not start a block\0",
                );
                let mut where_ = page_address(first).cast::<Lispobj>();
                let limit = unsafe {
                    page_address(last)
                        .cast::<Lispobj>()
                        .add(page_words_used(last))
                };
                while where_ < limit {
                    if unsafe { forwarding_pointer_p(where_.cast()) } {
                        let copy = native_pointer(unsafe {
                            forwarding_pointer_value(where_.cast())
                        });
                        where_ = unsafe { where_.add(object_size(copy as *mut usize) as usize) };
                    } else {
                        let nwords = unsafe { object_size(where_.cast::<usize>()) } as usize;
                        if unsafe { widetag_of(where_.cast()) } == CODE_HEADER_WIDETAG
                            && unsafe { *where_.add(1) } != 0
                            && unsafe {
                                crate::backtrace::code_serialno(where_.cast())
                            } != 0
                        {
                            let mut ptr = make_lispobj(where_.cast(), OTHER_POINTER_LOWTAG);
                            unsafe { crate::gc_common::scavenge(&mut ptr, 1) };
                        }
                        where_ = unsafe { where_.add(nwords) };
                    }
                }
                first = last + 1;
            }
        }

        unsafe { scavenge_newspace(new_space) };
        if unsafe { save_lisp_gc_iteration } == 2 {
            unsafe { finish_code_metadata() };
        }

        unsafe {
            crate::gc_common::bindingstack_syms_fix();
            crate::gc_common::smash_weak_pointers();
            gc_dispose_private_pages();
            crate::gc_common::cull_weak_hash_tables(
                core::ptr::addr_of!(crate::gc_common::weak_ht_alivep_funs)
                    .cast::<Option<unsafe extern "C" fn(Lispobj, Lispobj) -> c_int>>(),
            );
            crate::gc_common::scan_finalizers();
            obliterate_nonpinned_words();
            crate::immobile_space::sweep_immobile_space(raise);
            assert_regions_closed();
            crate::hopscotch::hopscotch_log_stats(
                core::ptr::addr_of_mut!(pinned_objects),
                c"pins".as_ptr().cast_mut(),
            );
            free_oldspace();
        }

        let g = generation as c_char;
        if raise == 0 {
            let mut i = 0;
            while i < unsafe { next_free_page } {
                if unsafe { page_gen(i) } == SCRATCH_GENERATION as c_char {
                    unsafe { set_page_gen(i, generation) };
                }
                i += 1;
            }
            gc_assert(
                unsafe { generation_bytes_allocated_value(g) } == 0,
                b"collected generation is not empty\0",
            );
            unsafe {
                *generation_bytes_allocated(g) =
                    *generation_bytes_allocated(SCRATCH_GENERATION as c_char);
                *generation_bytes_allocated(SCRATCH_GENERATION as c_char) = 0;
            }
        }

        unsafe { reset_alloc_start_pages() };

        let bytes = unsafe { generation_bytes_allocated_value(g) };
        unsafe {
            *generation_field(g, OFFSET_GENERATION__GC_TRIGGER).cast::<usize>() =
                bytes + bytes_consed_between_gcs;
            *generation_field(g, OFFSET_GENERATION__NUM_GC).cast::<c_int>() =
                if raise != 0 {
                    0
                } else {
                    1 + generation_num_gc(g)
                };
        }
    } else {
        unsafe { crate::fullcgc::execute_full_mark_phase() };
        unsafe { crate::fullcgc::execute_full_sweep_phase() };
    }

    unsafe { dynspace_codeblob_tree_snapshot = 0 };
    if generation as u8 >= unsafe { crate::globals::verify_gens } {
        unsafe {
            crate::gc_common::hexdump_and_verify_heap(
                cur_thread_approx_stackptr,
                VERIFY_POST_GC | ((generation as c_int) << 1) | raise,
            )
        };
    }

    unsafe { crate::globals::n_unboxed_instances = 0 };
    unsafe { gc_alloc_generation = original_alloc_generation };
}

const SYSTEM_ALLOCATION_FLAG: c_int = 2;

unsafe fn write_tls(thread: *mut c_void, index: usize, value: Lispobj) {
    debug_assert!(!thread.is_null(), "thread must be non-null");
    // SAFETY: THREAD is live and INDEX names a TLS word.
    unsafe { (thread as *mut u8).add(index).cast::<Lispobj>().write(value) };
}

/// `trigger_gc`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn trigger_gc(thread: *mut c_void) {
    // SAFETY: the thread is live.
    unsafe {
        if crate::alloc::read_tls(thread, TLS_GC_PENDING) == nil() {
            write_tls(thread, TLS_GC_PENDING, lisp_t());
            if crate::alloc::read_tls(thread, TLS_GC_INHIBIT) == nil() {
                crate::x86_64_arch::arch_set_pseudo_atomic_interrupted(thread);
                crate::interrupt::maybe_save_gc_mask_and_block_deferrables(core::ptr::null_mut());
            }
        }
    }
}

/// `ensure_region_closed`.
///
/// # Safety
///
/// REGION must be an alloc region.
unsafe fn ensure_region_closed(region: *mut u8, page_type: c_int) {
    // SAFETY: per the contract.
    unsafe {
        if !region_start(region).is_null() {
            gc_close_region(region, page_type);
        }
    }
}

/// `lisp_alloc`.
///
/// # Safety
///
/// REGION and THREAD must belong to the current allocation context and
/// NBYTES must be a positive, word-aligned request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lisp_alloc(
    flags: c_int,
    region: *mut c_void,
    nbytes: isize,
    page_type: c_int,
    thread: *mut c_void,
) -> *mut c_void {
    let region = region.cast::<u8>();
    gc_assert(nbytes > 0, b"lisp_alloc: non-positive allocation size\0");
    gc_assert(
        unsafe { region_free(region) as usize } & LOWTAG_MASK as usize == 0
            && (nbytes as usize) & LOWTAG_MASK as usize == 0,
        b"lisp_alloc: misaligned allocation\0",
    );

    #[cfg(lisp_feature_system_tlabs)]
    if page_type != PAGE_TYPE_CODE_U32
        && unsafe { thread_field(thread, OFFSET_THREAD__ARENA) } != 0
        && flags & SYSTEM_ALLOCATION_FLAG == 0
    {
        // SAFETY: the arena belongs to the current thread.
        return unsafe { crate::arena::handle_arena_alloc(thread, region.cast(), page_type, nbytes) }
            .cast();
    }

    unsafe {
        let slow_path = (thread as *mut u8)
            .add(crate::offsets::OFFSET_THREAD__SLOW_PATH_ALLOCS)
            .cast::<Lispobj>();
        slow_path.write(slow_path.read() + 1);
    }
    if nbytes as usize > unsafe { large_allocation } {
        unsafe { large_allocation = nbytes as usize };
    }

    let end = unsafe { region_end(region) };
    let free = unsafe { region_free(region) };
    let new_free_pointer = unsafe { (free as *mut u8).add(nbytes as usize) };
    if (new_free_pointer as usize) <= end as usize {
        unsafe { set_region_free(region, new_free_pointer.cast()) };
        gc_assert(
            page_type == PAGE_TYPE_CONS_U32 || page_type == PAGE_TYPE_CODE_U32,
            b"lisp_alloc: unexpected small-region overflow\0",
        );
        return free;
    }

    let mut trigger_bytes: usize = 0;
    if nbytes as usize >= unsafe { bytes_consed_between_gcs } {
        trigger_bytes = nbytes as usize;
    }
    if unsafe { auto_gc_trigger } != 0
        && unsafe { bytes_allocated } + trigger_bytes > unsafe { auto_gc_trigger }
    {
        unsafe { trigger_gc(thread) };
    }

    if page_type != PAGE_TYPE_CODE_U32
        && unsafe { gencgc_alloc_profiler } != 0
        && unsafe { thread_field(thread, OFFSET_THREAD__SPROF_ENABLE) } != 0
    {
        let mut frame: *mut c_void;
        // SAFETY: this build preserves frame pointers.
        unsafe {
            core::arch::asm!("mov {}, rbp", out(reg) frame,
                             options(nomem, nostack, preserves_flags));
            crate::sprof::allocator_record_backtrace(frame, thread);
        }
    }

    if flags & 1 != 0 {
        return unsafe { gc_alloc_large(nbytes, page_type) };
    }

    unsafe { acquire_free_pages_lock() };
    unsafe { ensure_region_closed(region, page_type) };
    let release = (page_type != PAGE_TYPE_CONS_U32) as c_int;
    let new_obj = unsafe { gc_alloc_new_region(nbytes, page_type, region, release) };
    unsafe { set_region_free(region, (new_obj as *mut u8).add(nbytes as usize).cast()) };
    let end = unsafe { region_end(region) } as usize;
    let free = unsafe { region_free(region) } as usize;
    gc_assert(end >= free, b"lisp_alloc: region end precedes free pointer\0");
    let mut remaining = (end - free) as c_int;

    if flags & SYSTEM_ALLOCATION_FLAG != 0 {
        remaining = 256;
    }

    if page_type == PAGE_TYPE_CONS_U32 {
        if remaining <= CONS_SIZE as c_int * N_WORD_BYTES as c_int {
            unsafe { gc_close_region(region, page_type) };
            unsafe { gc_alloc_new_region(4 * N_WORD_BYTES as isize, page_type, region, 0) };
        }
        unsafe { release_free_pages_lock() };
    } else if remaining <= 4 * N_WORD_BYTES as c_int
        && unsafe { libc::pthread_mutex_trylock(core::ptr::addr_of_mut!(free_pages_lock)) } == 0
    {
        unsafe { gc_close_region(region, page_type) };
        unsafe { gc_alloc_new_region(6 * N_WORD_BYTES as isize, page_type, region, 1) };
    }

    new_obj
}

const LATERBLOCKSIZE: usize = 50000;

#[repr(C)]
struct Later {
    next: *mut Later,
    list: [*mut Lispobj; LATERBLOCKSIZE],
    count: c_int,
}

static mut LATER_BLOCKS: *mut Later = core::ptr::null_mut();

unsafe fn delay_code_metadata_scavenge(code: *mut Lispobj) {
    let mut block = unsafe { LATER_BLOCKS };
    if block.is_null() || unsafe { (*block).count as usize } == LATERBLOCKSIZE {
        let new_block = unsafe { libc::calloc(1, core::mem::size_of::<Later>()) } as *mut Later;
        gc_assert(!new_block.is_null(), b"unable to allocate code metadata block\0");
        unsafe {
            (*new_block).next = LATER_BLOCKS;
            LATER_BLOCKS = new_block;
        }
        block = new_block;
    }
    let count = unsafe { (*block).count as usize };
    unsafe {
        (*block).list[count] = code;
        (*block).count += 1;
    }
}

unsafe fn clear_written_flag(object: *mut Lispobj) {
    // Little-endian layout: the written flag is bit 6 of byte 3.
    let byte = unsafe { object.cast::<u8>().add(3) };
    unsafe { *byte &= !0x40 };
}

/// Scavenge any code metadata that was deferred during save.
///
/// # Safety
///
/// Called during a collection with the heap stopped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn finish_code_metadata() {
    unsafe { save_lisp_gc_iteration = 3 };
    let mut block = unsafe { LATER_BLOCKS };
    while !block.is_null() {
        let mut i = 0;
        while i < unsafe { (*block).count as usize } {
            let code = unsafe { (*block).list[i] };
            gc_assert(
                !crate::support::forwarding_pointer_p(code.cast()),
                b"code metadata was forwarded\0",
            );
            // The first two words are non-pointers, then debug-info and fixups.
            unsafe { crate::gc_common::scavenge(code.add(2), 2) };
            unsafe { clear_written_flag(code) };
            i += 1;
        }
        block = unsafe { (*block).next };
    }
    unsafe { scavenge_newspace(new_space) };
}

/// Scavenge the boxed portion of a code component.
///
/// # Safety
///
/// OBJECT must point at a code header and HEADER must be its first word.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_code_blob(object: *mut Lispobj, header: Lispobj) -> isize {
    debug_assert!(!object.is_null(), "code object must be non-null");
    let nboxed = unsafe { crate::support::code_header_words(object.cast()) };
    let total = unsafe { crate::gc_common::code_total_nwords(object) } as isize;
    if nboxed == 0 {
        return total;
    }

    let mut my_gen = unsafe { gc_gen_of(object as Lispobj, ARTIFICIALLY_HIGH_GEN) };
    if (my_gen as c_int) < ARTIFICIALLY_HIGH_GEN
        && (my_gen as c_int & 7) == unsafe { from_space } as c_int
    {
        // Pinned from-space objects are logically in newspace already.
        gc_assert(
            unsafe {
                pinned_p(
                    make_lispobj(object.cast(), OTHER_POINTER_LOWTAG),
                    crate::gc_common::find_page_index(object.cast()),
                )
            },
            b"from-space code object is not pinned\0",
        );
        my_gen = unsafe { new_space };
    }

    let in_static = object as usize >= crate::globals::STATIC_SPACE_START
        && (object as usize) < unsafe { crate::globals::static_space_free_pointer } as usize;
    if header_rememberedp(header) || my_gen == unsafe { new_space } || in_static {
        if unsafe { save_lisp_gc_iteration } == 2
            && lowtag_of(unsafe { *object.add(3) }) == INSTANCE_POINTER_LOWTAG
        {
            // Defer debug-info until the end of the heap walk.
            unsafe { crate::gc_common::scavenge(object.add(4), (nboxed - 4) as isize) };
            unsafe { delay_code_metadata_scavenge(object) };
        } else {
            unsafe { crate::gc_common::scavenge(object.add(2), (nboxed - 2) as isize) };
        }

        unsafe { crate::gc_common::scav_code_linkage_cells(object) };

        // If any function redirects outside this code object, all entry points
        // must be examined; otherwise trans_code fixed them up already.
        if unsafe { *object >> 16 } & 0xff == 1 {
            let nfuns = unsafe { crate::gc_common::code_n_funs(object) };
            if nfuns > 0 {
                let insts = unsafe { crate::gc_common::code_text_start(object) };
                let offsets = unsafe { crate::gc_common::code_fun_table(object) };
                let mut i = 0;
                while i < nfuns {
                    let offset = unsafe { *offsets.sub(1 + i as usize) };
                    let fun = unsafe { insts.add(offset as usize) }.cast::<Lispobj>();
                    gc_assert(
                        unsafe { widetag_of(fun.cast()) } == SIMPLE_FUN_WIDETAG,
                        b"code trailer offset does not name a simple-fun\0",
                    );
                    let self_slot = unsafe {
                        fun.cast::<u8>()
                            .add(OFFSET_SIMPLE_FUN__SELF)
                            .cast::<Lispobj>()
                    };
                    let self_ = unsafe { *self_slot };
                    let base_self = fun as usize + OFFSET_SIMPLE_FUN__INSTS;
                    if self_ != 0 && self_ != base_self as Lispobj {
                        let target = self_ - OFFSET_SIMPLE_FUN__INSTS as Lispobj
                            + FUN_POINTER_LOWTAG as Lispobj;
                        let mut new = target;
                        unsafe { crate::gc_common::scavenge(&mut new, 1) };
                        if new != target {
                            unsafe {
                                *self_slot = new - FUN_POINTER_LOWTAG as Lispobj
                                    + OFFSET_SIMPLE_FUN__INSTS as Lispobj
                            };
                        }
                    }
                    i += 1;
                }
            }
        }

        if unsafe { save_lisp_gc_iteration } == 2 {
            return total;
        }

        // For non-newspace code, look for old-to-young pointers.
        if my_gen != unsafe { new_space } {
            let mut where_ = unsafe { object.add(2) };
            let end = unsafe { object.add(nboxed) };
            while where_ < end {
                let ptr = unsafe { *where_ };
                if is_lisp_pointer(ptr) && unsafe { obj_gen_lessp(ptr, my_gen) } {
                    return total;
                }
                where_ = unsafe { where_.add(1) };
            }
        }
        unsafe { clear_written_flag(object) };
    }
    total
}

/// Log a transport operation when GC logging is enabled.
///
/// # Safety
///
/// OLD must be an object in dynamic space and NEW its destination.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn really_note_transporting(
    old: Lispobj,
    _new: *mut c_void,
    _nwords: isize,
) {
    let page = crate::gc_common::find_page_index(old as *mut c_void);
    gc_assert(page >= 0, b"transporting pointer is outside dynamic space\0");
    let limit = page_address(page) as usize + unsafe { page_bytes_used(page) };
    gc_assert(old < limit, b"transporting pointer is outside its page\0");
}



/// `count_immobile_objects`.
///
/// # Safety
///
/// The immobile spaces are initialized.
unsafe fn count_immobile_objects(generation: c_int, res: &mut [c_int; 3]) -> bool {
    let mut where_ = unsafe { crate::globals::FIXEDOBJ_SPACE_START } as *mut Lispobj;
    let fixedobj_end = unsafe { crate::globals::fixedobj_free_pointer };
    if !where_.is_null() {
        while where_ < fixedobj_end {
            if unsafe { crate::immobile_space::immobile_obj_generation(where_) } == generation {
                match unsafe { widetag_of(where_.cast()) } {
                    INSTANCE_WIDETAG => res[0] += 1,
                    SYMBOL_WIDETAG => res[1] += 1,
                    _ => {}
                }
            }
            where_ = unsafe { where_.add(object_size(where_.cast()) as usize) };
        }
    }
    where_ = unsafe { crate::globals::TEXT_SPACE_START } as *mut Lispobj;
    let text_end = unsafe { crate::globals::text_space_highwatermark };
    while where_ < text_end {
        if unsafe { widetag_of(where_.cast()) } != FILLER_WIDETAG
            && unsafe { crate::immobile_space::immobile_obj_generation(where_) } == generation
        {
            res[2] += 1;
        }
        where_ = unsafe { where_.add(object_size(where_.cast()) as usize) };
    }
    res[0] | res[1] | res[2] != 0
}

/// `count_generation_pages`.
///
/// # Safety
///
/// The page table is initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn count_generation_pages(
    generation: c_char,
    n_dirty: *mut c_int,
) -> c_int {
    let mut total: c_int = 0;
    let mut dirty: c_int = 0;
    let mut i: c_int = 0;
    while i < unsafe { next_free_page } {
        if !unsafe { page_free_p(i) } && unsafe { page_gen(i) } == generation {
            total += 1;
            let mut card = unsafe { crate::gc_common::page_to_card_index(i as usize) };
            let mut j = 0;
            while j < CARDS_PER_PAGE {
                if card_dirtyp(card) {
                    dirty += 1;
                }
                card += 1;
                j += 1;
            }
        }
        i += 1;
    }
    if !n_dirty.is_null() {
        unsafe { *n_dirty = (dirty + CARDS_PER_PAGE as c_int - 1) / CARDS_PER_PAGE as c_int };
    }
    total
}

unsafe fn report_output(filedes: c_int, file: *mut libc::FILE, bytes: &[u8]) {
    if !file.is_null() {
        unsafe {
            libc::fwrite(
                bytes.as_ptr().cast::<c_void>(),
                1,
                bytes.len(),
                file,
            )
        };
    }
    if filedes >= 0 {
        unsafe { libc::write(filedes, bytes.as_ptr().cast::<c_void>(), bytes.len()) };
    }
}

/// `gc_gen_report_to_file`.
///
/// # Safety
///
/// FILE must be a writable stream, or FILEDES a writable descriptor.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_gen_report_to_file(filedes: c_int, file: *mut libc::FILE) {
    let header1 = *b"     | Immobile Objects |\n";
    unsafe { report_output(filedes, file, &header1) };
    let header2 = *b" Gen layout symbol   code  Boxed   Cons    Raw   Code  SmMix  Mixed  LgRaw LgCode  LgMix Waste%       Alloc        Trig   Dirty GCs Mem-age\n";
    unsafe { report_output(filedes, file, &header2) };

    let mut immobile_matrix = [[0 as c_int; 3]; 8];
    let mut immobile_totals = [0 as c_int; 3];
    let mut have_immobile_obj: c_int = 0;
    let mut gen_num: c_int = 0;
    while gen_num <= 6 {
        if unsafe { count_immobile_objects(gen_num, &mut immobile_matrix[gen_num as usize]) } {
            have_immobile_obj |= 1 << gen_num;
        }
        immobile_totals[0] += immobile_matrix[gen_num as usize][0];
        immobile_totals[1] += immobile_matrix[gen_num as usize][1];
        immobile_totals[2] += immobile_matrix[gen_num as usize][2];
        gen_num += 1;
    }
    let mut begin: c_int = 0;
    while begin <= PSEUDO_STATIC_GENERATION as c_int {
        if (have_immobile_obj >> begin) & 1 != 0
            || unsafe { generation_bytes_allocated_value(begin as c_char) } != 0
        {
            break;
        }
        begin += 1;
    }
    let mut end: c_int = SCRATCH_GENERATION as c_int;
    while end >= 0 {
        if unsafe { generation_bytes_allocated_value(end as c_char) } != 0 {
            break;
        }
        end -= 1;
    }

    let mut linebuf = [0 as c_char; 180];
    let mut coltot = [0 as c_int; 9];
    let mut eden_words_allocated: usize = 0;
    let mut eden_pages: c_int = 0;
    gen_num = begin;
    while gen_num <= end {
        let mut pagect = [0 as c_int; 9];
        let objct = immobile_matrix[gen_num as usize];
        if gen_num == 0 {
            let mut page: c_int = 0;
            while page < unsafe { next_free_page } {
                if unsafe { page_gen(page) } == 0
                    && unsafe { page_type_of(page) } as usize & THREAD_PAGE_FLAG != 0
                {
                    let column = match unsafe { page_type_of(page) } as usize
                        & !(THREAD_PAGE_FLAG)
                    {
                        PAGE_TYPE_BOXED => 0,
                        PAGE_TYPE_CONS => 1,
                        PAGE_TYPE_CODE => 3,
                        PAGE_TYPE_MIXED => 5,
                        _ => {
                            lose_int(b"Bad eden page subtype: %x\0", unsafe { page_type_of(page) } as c_int);
                        }
                    };
                    pagect[column] += 1;
                    coltot[column] += 1;
                    eden_pages += 1;
                    eden_words_allocated += unsafe { page_words_used(page) };
                }
                page += 1;
            }
            let waste = npage_bytes(eden_pages)
                .wrapping_sub(eden_words_allocated << WORD_SHIFT);
            let pct_waste = if eden_pages > 0 {
                waste as f64 / npage_bytes(eden_pages) as f64 * 100.0
            } else {
                0.0
            };
            if eden_pages != 0 {
                unsafe { libc::printf(c"HORKED\n".as_ptr()) };
                let objct3 = immobile_matrix[(gen_num as usize + 1).min(7)][0];
                let linelen = unsafe {
                    libc::snprintf(
                        linebuf.as_mut_ptr(),
                        linebuf.len(),
                        c"  E %6d %6d %6d %6d %7d%7d%14d%14d%28.1f %11lu\n".as_ptr(),
                        objct[0],
                        objct[1],
                        objct[2],
                        objct3,
                        pagect[0],
                        pagect[1],
                        pagect[3],
                        pagect[5],
                        pct_waste,
                        eden_words_allocated << WORD_SHIFT,
                    )
                } as usize;
                unsafe {
                    report_output(
                        filedes,
                        file,
                        core::slice::from_raw_parts(linebuf.as_ptr().cast::<u8>(), linelen),
                    )
                };
            }
            pagect = [0; 9];
        }
        let mut words_allocated: usize = 0;
        let mut tot_pages: c_int = 0;
        let mut page: c_int = 0;
        while page < unsafe { next_free_page } {
            if !unsafe { page_free_p(page) }
                && unsafe { page_gen(page) } as c_int == gen_num
                && unsafe { page_type_of(page) } as usize & THREAD_PAGE_FLAG == 0
            {
                let kind = unsafe { page_type_of(page) } as usize
                    & (SINGLE_OBJECT_FLAG | PAGE_TYPE_MASK);
                let column = match kind {
                    PAGE_TYPE_BOXED => 0,
                    PAGE_TYPE_CONS => 1,
                    PAGE_TYPE_UNBOXED => 2,
                    PAGE_TYPE_CODE => 3,
                    PAGE_TYPE_SMALL_MIXED => 4,
                    PAGE_TYPE_MIXED => 5,
                    x if x == SINGLE_OBJECT_FLAG | PAGE_TYPE_UNBOXED => 6,
                    x if x == SINGLE_OBJECT_FLAG | PAGE_TYPE_CODE => 7,
                    x if x == SINGLE_OBJECT_FLAG | PAGE_TYPE_MIXED => 8,
                    _ => {
                        lose_int(
                            b"Invalid page type %#x\0",
                            unsafe { page_type_of(page) } as c_int,
                        );
                    }
                };
                pagect[column] += 1;
                coltot[column] += 1;
                tot_pages += 1;
                words_allocated += unsafe { page_words_used(page) };
            }
            page += 1;
        }
        let generation = gen_num as c_char;
        if gen_num == 0 {
            gc_assert(
                unsafe { generation_bytes_allocated_value(generation) }
                    == (words_allocated + eden_words_allocated) << WORD_SHIFT,
                b"generation 0 allocation accounting mismatch\0",
            );
        }
        let mut n_dirty: c_int = 0;
        unsafe { count_generation_pages(generation, &mut n_dirty) };
        let waste = npage_bytes(tot_pages)
            .wrapping_sub(words_allocated << WORD_SHIFT);
        let pct_waste = if tot_pages > 0 {
            waste as f64 / npage_bytes(tot_pages) as f64 * 100.0
        } else {
            0.0
        };
        let mut linelen = unsafe {
            libc::snprintf(
                linebuf.as_mut_ptr(),
                linebuf.len(),
                c"  %d %6d %6d %6d%7d%7d%7d%7d%7d%7d%7d%7d%7d %6.1f %11lu %11lu".as_ptr(),
                gen_num,
                objct[0],
                objct[1],
                objct[2],
                pagect[0],
                pagect[1],
                pagect[2],
                pagect[3],
                pagect[4],
                pagect[5],
                pagect[6],
                pagect[7],
                pagect[8],
                pct_waste,
                words_allocated << WORD_SHIFT,
                generation_gc_trigger(generation),
            )
        } as usize;
        if gen_num == 0 {
            let extra = b"       -";
            unsafe {
                core::ptr::copy_nonoverlapping(
                    extra.as_ptr().cast::<c_char>(),
                    linebuf.as_mut_ptr().add(linelen),
                    extra.len(),
                )
            };
            linelen += extra.len();
        } else {
            linelen += unsafe {
                libc::snprintf(
                    linebuf.as_mut_ptr().add(linelen),
                    linebuf.len() - linelen,
                    c" %7d".as_ptr(),
                    n_dirty,
                )
            } as usize;
        }
        linelen += unsafe {
            libc::snprintf(
                linebuf.as_mut_ptr().add(linelen),
                linebuf.len() - linelen,
                c" %3d %7.4f\n".as_ptr(),
                generation_num_gc(generation),
                crate::alloc::generation_average_age(generation as u8),
            )
        } as usize;
        unsafe {
            report_output(
                filedes,
                file,
                core::slice::from_raw_parts(linebuf.as_ptr().cast::<u8>(), linelen),
            )
        };
        gen_num += 1;
    }
    let mut tot_pages: c_int = 0;
    for column in coltot {
        tot_pages += column;
    }
    let waste = npage_bytes(tot_pages).wrapping_sub(unsafe { bytes_allocated });
    let pct_waste = if npage_bytes(tot_pages) > 0 {
        waste as f64 / npage_bytes(tot_pages) as f64 * 100.0
    } else {
        0.0
    };
    let heap_use_frac = 100.0 * unsafe { bytes_allocated } as f64
        / unsafe { dynamic_space_size } as f64;
    let linelen = unsafe {
        libc::snprintf(
            linebuf.as_mut_ptr(),
            linebuf.len(),
            c"Tot %6d %6d %6d%7d%7d%7d%7d%7d%7d%7d%7d%7d %6.1f%12lu [%.1f%% of %lu max]\n".as_ptr(),
            immobile_totals[0],
            immobile_totals[1],
            immobile_totals[2],
            coltot[0],
            coltot[1],
            coltot[2],
            coltot[3],
            coltot[4],
            coltot[5],
            coltot[6],
            coltot[7],
            coltot[8],
            pct_waste,
            bytes_allocated,
            heap_use_frac,
            dynamic_space_size,
        )
    } as usize;
    unsafe {
        report_output(
            filedes,
            file,
            core::slice::from_raw_parts(linebuf.as_ptr().cast::<u8>(), linelen),
        )
    };
}



/// `page_cards_all_marked_nonsticky`.
#[unsafe(no_mangle)]
pub extern "C" fn page_cards_all_marked_nonsticky(page: c_int) -> c_int {
    unsafe {
        crate::gc_common::cardseq_all_marked_nonsticky(
            crate::gc_common::page_to_card_index(page as usize),
        ) as c_int
    }
}

unsafe fn unboxed_region() -> *mut u8 {
    core::ptr::addr_of_mut!(gc_alloc_region)
        .cast::<u8>()
        .wrapping_add(2 * core::mem::size_of::<AllocRegion>())
}

/// `gc_general_alloc`, from gencgc-impl.h.
unsafe fn gc_general_alloc(region: *mut u8, nbytes: isize, page_type: c_int) -> *mut u8 {
    let free = unsafe { region_free(region) } as *mut u8;
    let new_free = unsafe { free.add(nbytes as usize) };
    if new_free as usize <= unsafe { region_end(region) } as usize {
        unsafe { set_region_free(region, new_free.cast()) };
        return free;
    }
    unsafe { collector_alloc_fallback(region, nbytes, page_type) }.cast()
}

/// `sb_gc_alloc_unboxed`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_gc_alloc_unboxed(nbytes: usize) -> *mut u8 {
    unsafe { gc_general_alloc(unboxed_region(), nbytes as isize, PAGE_TYPE_UNBOXED_U32) }
}

/// `ensure_region_closed_unboxed`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ensure_region_closed_unboxed() {
    unsafe { ensure_region_closed(unboxed_region(), PAGE_TYPE_UNBOXED_U32) };
}


/// `gc_show_pte`.
///
/// # Safety
///
/// F must be an open stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_show_pte(obj: Lispobj, f: *mut libc::FILE) {
    let mut marks = [0 as c_char; 1 + CARDS_PER_PAGE];
    let mut page = crate::gc_common::find_page_index(obj as *mut c_void);
    if page >= 0 {
        unsafe {
            libc::fprintf(
                f,
                c"page %d base %p gen %d type %x ss %p used %x".as_ptr(),
                page,
                page_address(page),
                page_gen(page) as c_int,
                page_type_of(page) as c_uint,
                page_scan_start(page),
                page_bytes_used(page) as c_uint,
            );
            if page_starts_contiguous_block_p(page) {
                libc::fprintf(f, c" startsblock".as_ptr());
            }
            if page_ends_contiguous_block_p(page, page_gen(page)) {
                libc::fprintf(f, c" endsblock".as_ptr());
            }
            libc::fprintf(
                f,
                c" (%s)\n".as_ptr(),
                crate::gc_common::page_card_mark_string(page as usize, marks.as_mut_ptr()),
            );
        }
        return;
    }
    page = crate::immobile_space::find_text_page_index(obj as *mut c_void);
    if page >= 0 {
        let mut genstring = [0 as c_char; 9];
        let gens = unsafe { *crate::immobile_space::text_page_genmask.add(page as usize) };
        for (i, slot) in genstring.iter_mut().take(8).enumerate() {
            *slot = if gens & (1 << i) != 0 {
                b'0' as c_char + i as c_char
            } else {
                b'-' as c_char
            };
        }
        unsafe {
            libc::fprintf(
                f,
                c"page %d (v) base %p gens %s ss=%p%s\n".as_ptr(),
                page,
                crate::immobile_space::text_page_address(page),
                genstring.as_ptr(),
                crate::immobile_space::text_page_scan_start(page),
                if card_markedp(obj as *mut c_void) {
                    c"".as_ptr()
                } else {
                    c" WP".as_ptr()
                },
            );
        }
        return;
    }
    page = crate::immobile_space::find_fixedobj_page_index(obj as *mut c_void);
    if page >= 0 {
        unsafe {
            libc::fprintf(
                f,
                c"page %d (f) align %d gens %x%s\n".as_ptr(),
                page,
                crate::immobile_space::fixedobj_page_obj_align(page) >> WORD_SHIFT,
                crate::immobile_space::fixedobj_page_gens(page) as c_int,
                if card_markedp(obj as *mut c_void) {
                    c"".as_ptr()
                } else {
                    c" WP".as_ptr()
                },
            );
        }
        return;
    }
    unsafe { libc::fprintf(f, c"not in GC'ed space\n".as_ptr()) };
}

const GC_PRIVATE_CONS_GENERATION: c_char = PSEUDO_STATIC_GENERATION as c_char;
static mut PRIVATE_CONS_PAGE_CHAIN: c_int = -1;
static mut PRIVATE_CONS_RECYCLE_LIST: *mut Lispobj = core::ptr::null_mut();

/// `private_cons_impl`: a cons from the GC's private page chain.
unsafe fn private_cons_impl() -> *mut Lispobj {
    let mut page = unsafe { PRIVATE_CONS_PAGE_CHAIN };
    if page >= 0 {
        let bytes_used = unsafe { page_bytes_used(page) };
        if bytes_used < GENCGC_PAGE_BYTES as usize {
            let cons = unsafe { page_address(page).add(bytes_used) }.cast::<Lispobj>();
            unsafe { set_page_bytes_used(page, bytes_used + 2 * N_WORD_BYTES) };
            return cons;
        }
    }
    page = unsafe { get_alloc_start_page(PAGE_TYPE_UNBOXED as u32) };
    let last_page = unsafe {
        gc_find_freeish_pages(
            &mut page,
            GENCGC_PAGE_BYTES as isize,
            SINGLE_FLAG | PAGE_TYPE_UNBOXED_U32,
            GC_PRIVATE_CONS_GENERATION,
        )
    };
    unsafe { set_alloc_start_page(PAGE_TYPE_UNBOXED as u32, page) };
    gc_assert(last_page == page, b"private cons page spans multiple pages\0");
    unsafe {
        set_page_gen(page, GC_PRIVATE_CONS_GENERATION);
        set_page_type(page, PAGE_TYPE_UNBOXED as u8);
        crate::gc_common::prepare_pages(true, page, page, PAGE_TYPE_UNBOXED_U32, -1);
    }
    let page_header = page_address(page).cast::<Lispobj>();
    let tail = unsafe { PRIVATE_CONS_PAGE_CHAIN };
    unsafe {
        *page_header = 0;
        *page_header.add(1) = if tail >= 0 {
            page_address(tail) as Lispobj
        } else {
            0
        };
        PRIVATE_CONS_PAGE_CHAIN = page;
    }
    let bytes_used = 2 * N_WORD_BYTES;
    let cons = unsafe { page_header.add(2) };
    unsafe { set_page_bytes_used(page, bytes_used + 2 * N_WORD_BYTES) };
    cons
}

/// `gc_private_cons`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_private_cons(car: usize, cdr: usize) -> usize {
    let mut cons = unsafe { PRIVATE_CONS_RECYCLE_LIST };
    if !cons.is_null() {
        unsafe { PRIVATE_CONS_RECYCLE_LIST = *cons.add(1) as *mut Lispobj };
    } else {
        cons = unsafe { private_cons_impl() };
    }
    unsafe {
        *cons = car as Lispobj;
        *cons.add(1) = cdr as Lispobj;
    }
    cons as usize
}

/// `gc_private_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_private_free(list: *mut Lispobj) {
    let head = list;
    let mut list = list;
    while unsafe { *list.add(1) } != 0 {
        list = unsafe { *list.add(1) as *mut Lispobj };
    }
    unsafe {
        *list.add(1) = PRIVATE_CONS_RECYCLE_LIST as Lispobj;
        PRIVATE_CONS_RECYCLE_LIST = head;
    }
}

/// `gc_dispose_private_pages`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_dispose_private_pages() {
    unsafe { PRIVATE_CONS_RECYCLE_LIST = core::ptr::null_mut() };
    if unsafe { PRIVATE_CONS_PAGE_CHAIN } >= 0 {
        let mut list = unsafe { page_address(PRIVATE_CONS_PAGE_CHAIN) }.cast::<Lispobj>();
        while !list.is_null() {
            let index = crate::gc_common::find_page_index(list.cast());
            let next = unsafe { *list.add(1) } as *mut Lispobj;
            unsafe {
                set_page_need_to_zero(index, true);
                set_page_bytes_used(index, 0);
                reset_page_flags(index);
            }
            list = next;
        }
        unsafe { PRIVATE_CONS_PAGE_CHAIN = -1 };
    }
}

const VERIFY_VERBOSE: usize = 1 << 4;
const VERIFY_AGGRESSIVE: usize = 1 << 7;
const VERIFY_TAGS: usize = 1 << 8;
const VERIFY_QUICK: usize = 1 << 9;
const VERIFY_FINAL: usize = 1 << 10;
const VERIFY_DONT_LOSE: usize = 1 << 11;
const VERIFYING_GENERATIONAL: usize = 1 << 12;
const VERIFYING_UNFORMATTED: usize = 1 << 13;
const VERIFY_PRINT_HEADER_ON_FAILURE: usize = 1 << 14;
const MAX_ERR_OBJS: usize = 5;

#[repr(C)]
struct VerifyState {
    object_addr: *mut Lispobj,
    object_header: Lispobj,
    flags: usize,
    object_gen: c_char,
    min_pointee_gen: c_char,
    nerrors: c_int,
    err_objs: [Lispobj; MAX_ERR_OBJS],
}

fn is_lisp_immediate(obj: Lispobj) -> bool {
    let widetag = header_widetag(obj);
    fixnump(obj)
        || widetag == CHARACTER_WIDETAG
        || (N_WORD_BYTES == 8 && widetag == SINGLE_FLOAT_WIDETAG)
        || widetag == UNBOUND_MARKER_WIDETAG
}

unsafe fn is_in_static_space(object: *mut Lispobj) -> bool {
    object as usize >= unsafe { crate::globals::STATIC_SPACE_START }
        && (object as usize) < unsafe { crate::globals::static_space_free_pointer } as usize
}

fn points_to_asm_code_p(ptr: usize) -> bool {
    unsafe {
        crate::globals::asm_routines_start <= ptr && ptr < crate::globals::asm_routines_end
    }
}

unsafe fn card_markedp(addr: *mut c_void) -> bool {
    if crate::support::immobile_space_p(addr as Lispobj) {
        return !unsafe { crate::immobile_space::immobile_card_protected_p(addr) };
    }
    unsafe {
        *gc_card_mark.add(crate::gc_common::addr_to_card_index(addr as usize))
            != CARD_UNMARKED
    }
}

unsafe fn layout_depth_n_id(n: usize, layout: *const u8) -> i32 {
    // SAFETY: the layout has an id vector.
    unsafe {
        layout
            .add(OFFSET_LAYOUT__UW_ID_WORD0)
            .cast::<i32>()
            .add(n - 2)
            .read_unaligned()
    }
}

unsafe fn finalizer_node_layout_p(layout: *const u8) -> bool {
    // FINALIZER_NODE_LAYOUT_ID from genesis/instance.h.
    unsafe { layout_depth_n_id(6, layout) == -121 }
}

/// `note_failure`.
unsafe fn note_failure(
    thing: Lispobj,
    where_: *mut Lispobj,
    state: *mut VerifyState,
    why: *const core::ffi::c_char,
) {
    let state = unsafe { &mut *state };
    if state.flags & VERIFY_PRINT_HEADER_ON_FAILURE != 0 {
        if state.flags & VERIFY_PRE_GC as usize != 0 {
            libc::fprintf(crate::os_common::sb_stderr(), c"pre-GC failure\n".as_ptr());
        }
        if state.flags & VERIFY_POST_GC as usize != 0 {
            libc::fprintf(crate::os_common::sb_stderr(), c"post-GC failure\n".as_ptr());
        }
        state.flags &= !VERIFY_PRINT_HEADER_ON_FAILURE;
    }
    if !state.object_addr.is_null() {
        let obj = crate::gc_common::compute_lispobj(state.object_addr);
        let pg = crate::gc_common::find_page_index(state.object_addr.cast());
        unsafe {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"Ptr %p @ %lx (lispobj %lx,pg%d,h=%lx) sees %s\n".as_ptr(),
                thing as *mut c_void,
                where_ as usize,
                obj,
                pg as c_int,
                *native_pointer(obj).cast::<Lispobj>(),
                why,
            );
        }
        for i in 0..MAX_ERR_OBJS {
            if state.err_objs[i] == 0 {
                state.err_objs[i] = state.object_addr as usize;
                break;
            }
        }
    } else {
        unsafe {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"Ptr %p @ %lx sees %s\n".as_ptr(),
                thing as *mut c_void,
                where_ as usize,
                why,
            );
        }
    }
}

/// `verify_pointer`.
unsafe fn verify_pointer(
    thing: Lispobj,
    where_: *mut Lispobj,
    state: *mut VerifyState,
) -> c_int {
    macro_rules! fail_if {
        ($cond:expr, $why:expr) => {
            if $cond {
                unsafe { (*state).nerrors += 1 };
                if unsafe { (*state).nerrors } > 25 {
                    return 1;
                }
                unsafe { note_failure(thing, where_, state, $why) };
            }
        };
    }

    if !is_lisp_pointer(thing) {
        fail_if!(!is_lisp_immediate(thing), c"strange non-pointer".as_ptr());
        return 0;
    }
    let source_page_index = crate::gc_common::find_page_index(where_.cast());
    let target_page_index = crate::gc_common::find_page_index(thing as *mut c_void);
    let source_is_generational = source_page_index >= 0
        || crate::support::immobile_space_p(where_ as Lispobj);
    if !(target_page_index >= 0 || crate::support::immobile_space_p(thing)) {
        return 0;
    }
    if unsafe { (*state).flags } & VERIFY_TAGS != 0 && target_page_index >= 0 {
        if listp(thing) {
            let cons = native_pointer(thing).cast::<Lispobj>();
            fail_if!(
                !(is_cons_half(unsafe { *cons }) && is_cons_half(unsafe { *cons.add(1) })),
                c"non-cons".as_ptr()
            );
        } else {
            let native = native_pointer(thing).cast::<u8>();
            let widetag = unsafe { widetag_of(native) } as usize;
            let expected = (crate::gc_common::widetag_lowtag[widetag]
                & LOWTAG_MASK as u8) as u32;
            fail_if!(expected != lowtag_of(thing), c"incompatible widetag".as_ptr());
        }
    }
    let to_gen = if points_to_asm_code_p(thing) {
        unsafe {
            gc_gen_of(
                make_lispobj(
                    crate::globals::asm_routines_start as *const u8,
                    OTHER_POINTER_LOWTAG,
                ),
                0,
            )
        }
    } else {
        unsafe { gc_gen_of(thing, ARTIFICIALLY_HIGH_GEN as c_int) }
    };
    if to_gen < unsafe { (*state).min_pointee_gen } {
        unsafe { (*state).min_pointee_gen = to_gen };
    }
    if unsafe { (*state).flags } & VERIFY_QUICK != 0 {
        return 0;
    }
    if target_page_index >= 0 {
        fail_if!(
            unsafe { page_free_p(target_page_index) },
            c"free page".as_ptr()
        );
        fail_if!(
            unsafe { page_type_of(target_page_index) } as c_int & OPEN_REGION_FLAG == 0
                && (thing & (GENCGC_PAGE_BYTES as Lispobj - 1))
                    >= unsafe { page_bytes_used(target_page_index) } as Lispobj,
            c"unallocated space".as_ptr()
        );
    } else {
        fail_if!(
            !other_immediate_lowtag_p(unsafe { *native_pointer(thing).cast::<Lispobj>() }),
            c"trashed object".as_ptr()
        );
    }
    fail_if!(
        unsafe { *native_pointer(thing).cast::<Lispobj>() } == 1,
        c"forwarding ptr".as_ptr()
    );
    fail_if!(
        unsafe { crate::globals::READ_ONLY_SPACE_START } <= where_ as usize
            && (where_ as usize) < unsafe { crate::globals::read_only_space_free_pointer } as usize,
        c"dynamic space from RO space".as_ptr()
    );
    if header_widetag(unsafe { (*state).object_header }) == CODE_HEADER_WIDETAG
        && !unsafe { is_in_static_space((*state).object_addr) }
        && to_gen < unsafe { (*state).object_gen }
    {
        fail_if!(
            !unsafe { card_markedp((*state).object_addr.cast()) },
            c"younger obj from WP'd code header page".as_ptr()
        );
        if !header_rememberedp(unsafe { (*state).object_header }) {
            lose(b"code header page points to a younger object\0");
        }
    } else if unsafe { (*state).flags } & VERIFYING_GENERATIONAL != 0
        && to_gen < unsafe { (*state).object_gen }
        && source_is_generational
    {
        let marked = unsafe { card_markedp(where_.cast()) }
            || (unsafe { (*state).object_header } != 0
                && header_widetag(unsafe { (*state).object_header }) != SIMPLE_VECTOR_WIDETAG
                && unsafe { card_markedp((*state).object_addr.cast()) });
        fail_if!(!marked, c"younger obj from WP page".as_ptr());
    }
    let valid = if unsafe { (*state).flags } & VERIFY_AGGRESSIVE != 0 {
        (unsafe { crate::gc_common::valid_tagged_pointer_p(thing) }) != 0
    } else {
        plausible_tag_p(thing)
    };
    fail_if!(
        !valid && !crate::os_common::is_in_stack_space(thing),
        c"junk".as_ptr()
    );
    0
}

/// `verify_range`: the heap-walk callback.
unsafe extern "C" fn verify_range(
    start: *mut Lispobj,
    end: *mut Lispobj,
    arg: *mut c_void,
) -> usize {
    let state = arg.cast::<VerifyState>();
    let mut where_ = start;
    if unsafe { (*state).flags } & VERIFYING_GENERATIONAL != 0
        && crate::gc_common::find_page_index(start.cast()) >= 0
    {
        let page = crate::gc_common::find_page_index(start.cast());
        if unsafe { page_type_of(page) } as c_int == PAGE_TYPE_CONS_U32 {
            gc_assert(
                unsafe { page_words_used(page) }
                    <= MAX_CONSES_PER_PAGE * CONS_SIZE as usize,
                b"cons page holds too many conses\0",
            );
        }
    }
    if unsafe { (*state).flags } & VERIFYING_UNFORMATTED != 0 {
        while where_ < end {
            if unsafe { *where_ } != !0 {
                let result = unsafe { verify_pointer(*where_, where_, state) };
                if result != 0 {
                    return result as usize;
                }
            }
            where_ = unsafe { where_.add(1) };
        }
        return 0;
    }
    while where_ < end {
        let word = unsafe { *where_ };
        let widetag = if crate::gc_common::is_header(word) {
            header_widetag(word)
        } else {
            LIST_POINTER_LOWTAG
        };
        let nwords = unsafe { object_size(where_.cast()) };
        unsafe {
            (*state).object_addr = where_;
            (*state).object_header = if is_cons_half(word) { 0 } else { word };
        }
        if unsafe { (*state).flags } & VERIFYING_GENERATIONAL != 0 {
            let pg = crate::gc_common::find_page_index(where_.cast());
            unsafe {
                (*state).object_gen = if pg >= 0 {
                    page_gen(pg)
                } else {
                    gc_gen_of(where_ as Lispobj, ARTIFICIALLY_HIGH_GEN as c_int)
                }
            };
            if widetag != FILLER_WIDETAG && pg >= 0 {
                if unsafe { (*state).object_header } != 0 {
                    gc_assert(
                        unsafe { page_type_of(pg) } as c_int != PAGE_TYPE_CONS_U32,
                        b"headered object on cons page\0",
                    );
                } else if unsafe { page_type_of(pg) } as c_int != PAGE_TYPE_CONS_U32
                    && is_cons_half(unsafe { where_.read() })
                {
                    gc_assert(
                        unsafe { acceptable_filler_cons_p(where_) },
                        b"unacceptable cons filler\0",
                    );
                }
                if widetag == CODE_HEADER_WIDETAG {
                    if !is_code_type(unsafe { page_type_of(pg) } as c_int) {
                        lose(b"object is code on non-code page\0");
                    }
                } else if widetag != FUNCALLABLE_INSTANCE_WIDETAG
                    && is_code_type(unsafe { page_type_of(pg) } as c_int) {
                        lose(b"object is non-code on code page\0");
                    }
            }
        }
        if unsafe { (*state).object_header } == 0 {
            if unsafe { verify_pointer(*where_, where_, state) } != 0
                || unsafe { verify_pointer(*where_.add(1), where_.add(1), state) } != 0
            {
                break;
            }
        } else if widetag == FILLER_WIDETAG {
            // Do nothing.
        } else if !(other_immediate_lowtag_p(widetag as Lispobj)
            && crate::gc_common::widetag_lowtag[widetag as usize] & LOWTAG_MASK as u8 != 0)
        {
            lose(b"Unhandled widetag\0");
        } else if leaf_obj_widetag_p(widetag) {
            let strict_containment = unsafe { (*state).flags } & VERIFY_FINAL != 0;
            if strict_containment
                && unsafe { gencgc_verbose } != 0
                && widetag == SAP_WIDETAG
                && unsafe { *where_.add(1) } != 0
            {
                unsafe {
                    libc::fprintf(
                        crate::os_common::sb_stderr(),
                        c"\nStrange SAP %p -> %p\n".as_ptr(),
                        where_,
                        *where_.add(1) as *mut c_void,
                    );
                }
            }
        } else if unsafe { verify_headered_object(where_, nwords, state) } != 0 {
            break;
        }
        where_ = unsafe { where_.add(nwords as usize) };
    }
    0
}

unsafe fn acceptable_filler_cons_p(where_: *mut Lispobj) -> bool {
    let car = unsafe { *where_ };
    let cdr = unsafe { *where_.add(1) };
    (car == 0 && cdr == 0)
        || (car == !0 && cdr == !0)
        || (car == !0 && cdr == 0)
}

/// `verify_headered_object`.
unsafe fn verify_headered_object(
    object: *mut Lispobj,
    nwords: isize,
    state: *mut VerifyState,
) -> c_int {
    macro_rules! check {
        ($ptr:expr, $where:expr) => {
            if verify_pointer($ptr, $where, state) != 0 {
                return 1;
            }
        };
    }
    let widetag = unsafe { widetag_of(object.cast()) };
    if instanceoid_widetag_p(widetag) {
        let layout = instance_layout(object.cast());
        if layout != 0 {
            check!(layout, object.cast::<u8>().add(4).cast::<Lispobj>());
            let layout_ptr = layout_object(layout);
            let (bits, bitmap_words) = unsafe { layout_bitmap(layout_ptr) };
            if unsafe { crate::gc_common::lockfree_list_node_layout_p(layout_ptr) } {
                let node = object.cast::<u8>();
                let next = unsafe {
                    *node.add(OFFSET_SOLIST_NODE___NODE_NEXT).cast::<Lispobj>()
                };
                if fixnump(next) && next != 0 {
                    check!(
                        next | INSTANCE_POINTER_LOWTAG as Lispobj,
                        node.add(OFFSET_SOLIST_NODE___NODE_NEXT).cast::<Lispobj>()
                    );
                }
                if unsafe { finalizer_node_layout_p(layout_ptr) } {
                    let so_key = unsafe {
                        *node.add(OFFSET_SOLIST_NODE__SO_KEY).cast::<Lispobj>()
                    };
                    if so_key != 0 && !fixnump(next) {
                        gc_assert(
                            fixnump(so_key),
                            b"finalizer key is not a fixnum\0",
                        );
                        let key =
                            crate::gc_common::compute_lispobj(so_key as *mut Lispobj);
                        check!(
                            key,
                            node.add(OFFSET_SOLIST_NODE__SO_KEY).cast::<Lispobj>()
                        );
                    }
                }
            }
            let mut i = 0usize;
            while i < (nwords as usize - 1) {
                if unsafe { bitmap_logbitp(i, bits, bitmap_words) } {
                    check!(*object.add(1 + i), object.add(1 + i));
                }
                i += 1;
            }
        }
        return 0;
    }
    if widetag == CODE_HEADER_WIDETAG {
        gc_assert(
            fixnump(unsafe { *object.add(1) }),
            b"code boxed size is not a fixnum\0",
        );
        let nheader_words = unsafe { code_header_words(object.cast()) };
        unsafe { (*state).min_pointee_gen = ARTIFICIALLY_HIGH_GEN as c_char };
        let mut i = 2usize;
        while i < nheader_words {
            check!(*object.add(i), object.add(i));
            i += 1;
        }
        let nfuns = unsafe { crate::gc_common::code_n_funs(object) };
        if nfuns > 0 {
            let insts = unsafe { crate::gc_common::code_text_start(object) };
            let offsets = unsafe { crate::gc_common::code_fun_table(object) };
            let layout_of_function =
                unsafe { crate::globals::FIXEDOBJ_SPACE_START } as Lispobj + 0x183;
            let mut i = 0isize;
            while i < nfuns {
                let offset = unsafe { *offsets.sub(1 + i as usize) };
                let fheader = unsafe { insts.add(offset as usize) };
                gc_assert(
                    unsafe { widetag_of(fheader) } == SIMPLE_FUN_WIDETAG,
                    b"code trailer offset does not name a simple-fun\0",
                );
                let layout = unsafe { instance_layout(fheader) };
                gc_assert(
                    layout == 0 || layout == layout_of_function,
                    b"simple-fun layout mismatch\0",
                );
                i += 1;
            }
        }
        return 0;
    }
    if widetag == CLOSURE_WIDETAG && unsafe { *object.add(1) } != 0 {
        let sf = (unsafe { *object.add(1) } - 2 * N_WORD_BYTES as Lispobj) as *const u8;
        gc_assert(
            header_widetag(unsafe { *sf.cast::<Lispobj>() }) == SIMPLE_FUN_WIDETAG,
            b"closure function is not a simple-fun\0",
        );
        let code = unsafe { fun_code_header(sf) };
        gc_assert(
            header_widetag(unsafe { *code }) == CODE_HEADER_WIDETAG,
            b"simple-fun does not belong to a code component\0",
        );
    }
    if widetag == SYMBOL_WIDETAG {
        let symbol = object.cast::<u8>();
        check!(
            *symbol.add(OFFSET_SYMBOL__VALUE).cast::<Lispobj>(),
            symbol.add(OFFSET_SYMBOL__VALUE).cast::<Lispobj>()
        );
        check!(
            *symbol.add(OFFSET_SYMBOL__FDEFN).cast::<Lispobj>(),
            symbol.add(OFFSET_SYMBOL__FDEFN).cast::<Lispobj>()
        );
        check!(
            *symbol.add(OFFSET_SYMBOL__INFO).cast::<Lispobj>(),
            symbol.add(OFFSET_SYMBOL__INFO).cast::<Lispobj>()
        );
        let index = unsafe { crate::gc_common::symbol_linkage_index(object) };
        check!(
            crate::immobile_space::linkage_cell_function(index),
            symbol.add(OFFSET_SYMBOL__FDEFN).cast::<Lispobj>()
        );
        check!(
            *symbol.add(OFFSET_SYMBOL__NAME).cast::<Lispobj>(),
            symbol.add(OFFSET_SYMBOL__NAME).cast::<Lispobj>()
        );
        return 0;
    }
    if widetag == FDEFN_WIDETAG {
        let fdefn = object.cast::<u8>();
        check!(
            *fdefn.add(OFFSET_FDEFN__NAME).cast::<Lispobj>(),
            fdefn.add(OFFSET_FDEFN__NAME).cast::<Lispobj>()
        );
        check!(
            *fdefn.add(OFFSET_FDEFN__FUN).cast::<Lispobj>(),
            fdefn.add(OFFSET_FDEFN__FUN).cast::<Lispobj>()
        );
        let index = unsafe { crate::gc_common::fdefn_linkage_index(object) };
        check!(
            crate::immobile_space::linkage_cell_function(index),
            fdefn.add(OFFSET_FDEFN__FUN).cast::<Lispobj>()
        );
        return 0;
    }
    let mut i = 1usize;
    while i < nwords as usize {
        check!(*object.add(i), object.add(i));
        i += 1;
    }
    0
}

/// `verify`: run one range with temporary flags.
unsafe fn verify(
    start: *mut Lispobj,
    end: *mut Lispobj,
    state: *mut VerifyState,
    flags: usize,
) -> c_int {
    let saved = unsafe { (*state).flags };
    unsafe { (*state).flags |= flags };
    let result = unsafe { verify_range(start, end, state.cast()) } as c_int;
    unsafe { (*state).flags = saved };
    result
}

/// `verify_heap`.
///
/// # Safety
///
/// The heap must be stopped, and APPROX must be a plausible stack pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn verify_heap(
    cur_thread_approx_stackptr: *mut Lispobj,
    flags: c_int,
) -> c_int {
    let flags = flags as usize;
    let verbose = unsafe { gencgc_verbose } != 0 || flags & VERIFY_VERBOSE != 0;
    let mut state = VerifyState {
        object_addr: core::ptr::null_mut(),
        object_header: 0,
        flags,
        object_gen: 0,
        min_pointee_gen: 0,
        nerrors: 0,
        err_objs: [0; MAX_ERR_OBJS],
    };
    let state_ptr = &mut state as *mut VerifyState;
    if verbose {
        if flags & VERIFY_PRE_GC as usize != 0 {
            unsafe {
                libc::fprintf(crate::os_common::sb_stderr(), c"Verify before GC".as_ptr());
            }
        } else if flags & VERIFY_POST_GC as usize != 0 {
            unsafe {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c"Verify after GC(%d,%d)".as_ptr(),
                    ((flags >> 1) & 7) as c_int,
                    (flags & 1) as c_int,
                );
            }
        } else {
            unsafe {
                libc::fprintf(crate::os_common::sb_stderr(), c"Heap check".as_ptr());
            }
        }
    } else {
        state.flags |= VERIFY_PRINT_HEADER_ON_FAILURE;
    }

    let mut failed = false;
    if verbose {
        unsafe {
            libc::fprintf(crate::os_common::sb_stderr(), c" [immobile]".as_ptr());
        }
    }
    if unsafe { verify(
        crate::globals::FIXEDOBJ_SPACE_START as *mut Lispobj,
        crate::globals::fixedobj_free_pointer,
        state_ptr,
        flags | VERIFYING_GENERATIONAL,
    ) } != 0
    {
        failed = true;
    }
    if !failed
        && unsafe { verify(
            crate::globals::TEXT_SPACE_START as *mut Lispobj,
            crate::globals::text_space_highwatermark,
            state_ptr,
            flags | VERIFYING_GENERATIONAL,
        ) } != 0
    {
        failed = true;
    }

    unsafe {
        (*state_ptr).object_addr = core::ptr::null_mut();
        (*state_ptr).object_gen = 0;
    }
    let mut th = unsafe { crate::globals::all_threads };
    while !failed && !th.is_null() {
        if unsafe { thread_state(th) } != crate::offsets::STATE_DEAD as u8 {
            if verbose {
                unsafe {
                    libc::fprintf(
                        crate::os_common::sb_stderr(),
                        c" [thread bindings]".as_ptr(),
                    );
                }
            }
            let start = unsafe {
                thread_field(th, OFFSET_THREAD__BINDING_STACK_START) as *mut Lispobj
            };
            let end = unsafe {
                thread_field(th, OFFSET_THREAD__BINDING_STACK_POINTER) as *mut Lispobj
            };
            if unsafe { verify(start, end, state_ptr, VERIFYING_UNFORMATTED) } != 0 {
                failed = true;
                break;
            }
            if verbose {
                unsafe {
                    libc::fprintf(crate::os_common::sb_stderr(), c" [thread TLS]".as_ptr());
                }
            }
            let tls_start = unsafe {
                (th as *mut u8).add(OFFSET_THREAD__LISP_THREAD).cast::<Lispobj>()
            };
            let tls_end = ({ static_symbol_value(FREE_TLS_INDEX_VALUE_OFFSET) }
                as usize
                + th as usize) as *mut Lispobj;
            if unsafe { verify(tls_start, tls_end, state_ptr, VERIFYING_UNFORMATTED) } != 0 {
                failed = true;
                break;
            }
        }
        th = unsafe {
            (th as *const u8)
                .add(OFFSET_THREAD__NEXT)
                .cast::<*mut c_void>()
                .read()
        };
    }
    if !failed {
        if verbose {
            unsafe {
                libc::fprintf(crate::os_common::sb_stderr(), c" [RO]".as_ptr());
            }
        }
        if unsafe { verify(
            crate::globals::READ_ONLY_SPACE_START as *mut Lispobj,
            crate::globals::read_only_space_free_pointer,
            state_ptr,
            0,
        ) } != 0
        {
            failed = true;
        }
    }
    if !failed {
        if verbose {
            unsafe {
                libc::fprintf(crate::os_common::sb_stderr(), c" [static]".as_ptr());
            }
        }
        if unsafe { verify(
            (crate::globals::STATIC_SPACE_START + NIL_SYMBOL_SLOTS_OFFSET) as *mut Lispobj,
            (crate::globals::STATIC_SPACE_START + NIL_SYMBOL_SLOTS_END_OFFSET) as *mut Lispobj,
            state_ptr,
            0,
        ) } != 0
        {
            failed = true;
        }
        if !failed
            && unsafe { verify(
                (crate::globals::STATIC_SPACE_START + STATIC_SPACE_OBJECTS_OFFSET)
                    as *mut Lispobj,
                crate::globals::static_space_free_pointer,
                state_ptr,
                0,
            ) } != 0
        {
            failed = true;
        }
    }
    if !failed {
        if verbose {
            unsafe {
                libc::fprintf(crate::os_common::sb_stderr(), c" [permgen]".as_ptr());
            }
        }
        if unsafe { verify(
            crate::globals::permgen_bounds[0] as *mut Lispobj,
            crate::globals::permgen_space_free_pointer,
            state_ptr,
            0,
        ) } != 0
        {
            failed = true;
        }
    }
    if !failed {
        if verbose {
            unsafe {
                libc::fprintf(crate::os_common::sb_stderr(), c" [dynamic]".as_ptr());
            }
        }
        unsafe { (*state_ptr).flags |= VERIFYING_GENERATIONAL };
        unsafe {
            walk_generation(
                verify_range,
                -1,
                state_ptr.cast(),
            );
        }
    }
    if verbose && state.nerrors == 0 {
        unsafe {
            libc::fprintf(crate::os_common::sb_stderr(), c" passed\n".as_ptr());
        }
    }
    if state.nerrors != 0 && flags & VERIFY_DONT_LOSE == 0 {
        lose_int(b"Verify failed: %d errors\0", state.nerrors);
    }
    let _ = cur_thread_approx_stackptr;
    state.nerrors
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genesis::{
        INSTANCE_POINTER_LOWTAG, LIST_POINTER_LOWTAG, SIMPLE_ARRAY_NIL_WIDETAG,
        SIMPLE_ARRAY_WIDETAG, SIMPLE_BIT_VECTOR_WIDETAG, SIMPLE_VECTOR_WIDETAG,
    };

    #[test]
    fn cons_pages_only_take_list_pointers() {
        let list = LIST_POINTER_LOWTAG as Lispobj;
        let instance = INSTANCE_POINTER_LOWTAG as Lispobj;
        assert!(lowtag_ok_for_page_type(list, PAGE_TYPE_CONS_U32));
        assert!(!lowtag_ok_for_page_type(list, PAGE_TYPE_MIXED_U32));
        assert!(!lowtag_ok_for_page_type(instance, PAGE_TYPE_CONS_U32));
        assert!(lowtag_ok_for_page_type(instance, PAGE_TYPE_MIXED_U32));
    }

    #[test]
    fn specialized_vector_mask_uses_the_widetag_shift() {
        assert!(specialized_vector_widetag_p(SIMPLE_ARRAY_NIL_WIDETAG));
        assert!(specialized_vector_widetag_p(SIMPLE_BIT_VECTOR_WIDETAG));
        assert!(!specialized_vector_widetag_p(SIMPLE_ARRAY_WIDETAG));
        assert!(!specialized_vector_widetag_p(SIMPLE_VECTOR_WIDETAG));
        assert!(!specialized_vector_widetag_p(0));
    }

    #[test]
    fn large_object_predicate_covers_the_c_macro() {
        assert!(potential_largeobj_p(BIGNUM_WIDETAG));
        assert!(potential_largeobj_p(CODE_HEADER_WIDETAG));
        assert!(potential_largeobj_p(SIMPLE_VECTOR_WIDETAG));
        assert!(!potential_largeobj_p(FILLER_WIDETAG));
    }
}
