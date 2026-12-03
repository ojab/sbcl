//! immobile-space.c: fixed-placement objects (layouts, symbols, code blobs).
//!
//! Fixed-size objects live on sparse pages whose page table records the object
//! spacing and generation mask; variable-size code blobs are managed by the
//! TLSF allocator in the text space above the pseudostatic core.  This is the
//! allocator, root scanner and sweeper for those spaces, plus the save-time
//! defragmenter.
//!
//! The collector and page table stay in C.  This is the Linux x86-64 GENCGC
//! build with relocatable static space; other configurations keep the C file.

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

use core::ffi::{c_char, c_int, c_long, c_void};
use core::ptr::{addr_of_mut, null_mut};
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::genesis::{
    CLOSURE_WIDETAG, CODE_HEADER_WIDETAG, COMPLEX_ARRAY_WIDETAG,
    COMPLEX_BASE_STRING_WIDETAG, COMPLEX_BIT_VECTOR_WIDETAG, COMPLEX_CHARACTER_STRING_WIDETAG, COMPLEX_RATIONAL_WIDETAG,
    COMPLEX_VECTOR_WIDETAG, FDEFN_WIDETAG, FILLER_WIDETAG, FUNCALLABLE_INSTANCE_WIDETAG,
    FUN_POINTER_LOWTAG, IMMOBILE_CARD_BYTES, INSTANCE_POINTER_LOWTAG, INSTANCE_WIDETAG,
    LOWTAG_MASK, N_FIXNUM_TAG_BITS, OTHER_POINTER_LOWTAG,
    PACKAGE_ID_KEYWORD, PACKAGE_ID_NONE, PSEUDO_STATIC_GENERATION, RATIO_WIDETAG,
    SIMPLE_ARRAY_UNSIGNED_BYTE_32_WIDETAG, SIMPLE_ARRAY_WIDETAG, SIMPLE_VECTOR_WIDETAG,
    SYMBOL_WIDETAG, VALUE_CELL_WIDETAG, WEAK_POINTER_WIDETAG,
};
use crate::offsets::{
    OFFSET_CODE__BOXED_SIZE, OFFSET_CODE__FIXUPS, OFFSET_FDEFN__BITS, OFFSET_FDEFN__FUN,
    OFFSET_FDEFN__NAME, OFFSET_SYMBOL__FDEFN, OFFSET_SYMBOL__INFO, OFFSET_SYMBOL__NAME,
    OFFSET_SYMBOL__VALUE, OFFSET_VECTOR__DATA, OFFSET_VECTOR__LENGTH_,
    SYMBOL_PACKAGE_ID_OFFSET,
};
use crate::support::{
    Lispobj, N_WORD_BYTES, WORD_SHIFT, bitmap_logbitp, forwarding_pointer_p,
    forwarding_pointer_value, gc_assert, header_widetag, instance_layout,
    layout_bitmap, layout_depth2_id, lose, native_pointer, nil, object_size, widetag_of,
};

const WORDS_PER_PAGE: usize = IMMOBILE_CARD_BYTES as usize / N_WORD_BYTES;
const WRITE_PROTECT: u32 = 0x80;
const WRITE_PROTECT_CLEARED: u32 = 0x40;
const IMMOBILE_OBJ_VISITED_FLAG: u8 = 0x10;
const OBJ_WRITTEN_FLAG: u8 = 0x40;
const FORWARDING_HEADER: Lispobj = 1;
const BLOCK_HEADER_FREE_BIT: Lispobj = 1 << 8;
const BLOCK_HEADER_PREV_FREE_BIT: Lispobj = 1 << 9;
const MAX_ALLOCATOR_SIZE_CLASSES: usize = 10;
const MAX_LAYOUT_DEFRAG_SIZE_CLASSES: usize = 21;
const N_SYMBOL_KINDS: usize = 4;
const QBLOCK_BYTES: usize = 16384;
const QBLOCK_CAPACITY: usize = 1 + (QBLOCK_BYTES - 24) / N_WORD_BYTES;
const CORE_PAGE_GENERATION: u8 = PSEUDO_STATIC_GENERATION as u8;

#[repr(C)]
pub struct FixedobjPage {
    free_index: u32,
    attr: u32,
}

impl FixedobjPage {
    fn flags(&self) -> u32 {
        self.attr & 0xff
    }
    fn set_flags(&mut self, value: u32) {
        self.attr = (self.attr & !0xff) | (value & 0xff);
    }
    fn gens(&self) -> u8 {
        (self.attr >> 24) as u8
    }
    fn set_gens(&mut self, value: u8) {
        self.attr = (self.attr & 0x00ff_ffff) | ((value as u32) << 24);
    }
    fn obj_align_words(&self) -> u32 {
        (self.attr >> 8) & 0xff
    }
    fn set_obj_align_words(&mut self, value: u32) {
        self.attr = (self.attr & !0x0000_ff00) | ((value & 0xff) << 8);
    }
}

#[repr(C)]
struct Qblock {
    count: c_int,
    tail: c_int,
    next: *mut Qblock,
    elements: [Lispobj; 1],
}

#[repr(C)]
struct UnboundedQueue {
    head_block: *mut Qblock,
    tail_block: *mut Qblock,
    recycler: *mut Qblock,
    tot_count: c_long,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Tempspace {
    start: *mut u8,
    n_bytes: c_long,
}

#[unsafe(no_mangle)]
pub static mut text_space_size: c_int = crate::genesis::TEXT_SPACE_SIZE as c_int;
#[unsafe(no_mangle)]
pub static mut immobile_space_lower_bound: Lispobj = 0;
#[unsafe(no_mangle)]
pub static mut immobile_space_max_offset: Lispobj = 0;
#[unsafe(no_mangle)]
pub static mut immobile_range_1_max_offset: Lispobj = 0;
#[unsafe(no_mangle)]
pub static mut immobile_range_2_min_offset: Lispobj = 0;
#[unsafe(no_mangle)]
pub static mut fixedobj_page_hint: [u32; MAX_ALLOCATOR_SIZE_CLASSES] =
    [0; MAX_ALLOCATOR_SIZE_CLASSES];
#[unsafe(no_mangle)]
pub static mut immobile_alloc_collisions: c_long = 0;
#[unsafe(no_mangle)]
pub static mut fixedobj_pages: *mut FixedobjPage = null_mut();
#[unsafe(no_mangle)]
pub static mut text_page_genmask: *mut u8 = null_mut();
#[unsafe(no_mangle)]
pub static mut tlsf_page_sso: *mut u16 = null_mut();
#[unsafe(no_mangle)]
pub static mut text_page_touched_bits: *mut u32 = null_mut();
#[unsafe(no_mangle)]
pub static mut codeblob_freelist: Lispobj = 0;
#[unsafe(no_mangle)]
pub static mut tlsf_control: *mut c_void = null_mut();
#[unsafe(no_mangle)]
pub static mut immobile_space_reloc_index: *mut Lispobj = null_mut();
#[unsafe(no_mangle)]
pub static mut immobile_space_relocs: *mut Lispobj = null_mut();
#[unsafe(no_mangle)]
pub static mut code_component_order: *mut Lispobj = null_mut();

static mut N_BITMAP_ELTS: c_int = 0;
static mut WORKLIST: UnboundedQueue = UnboundedQueue {
    head_block: null_mut(),
    tail_block: null_mut(),
    recycler: null_mut(),
    tot_count: 0,
};
static mut PAGE_ATTRIBUTES_VALID: c_int = 0;
static mut LOADED_CODEBLOB_OFFSETS: *mut u32 = null_mut();
static mut LOADED_CODEBLOB_OFFSETS_LEN: c_int = 0;
static mut FIXEDOBJ_TEMPSPACE: Tempspace = Tempspace {
    start: null_mut(),
    n_bytes: 0,
};
static mut TEXT_TEMPSPACE: Tempspace = Tempspace {
    start: null_mut(),
    n_bytes: 0,
};

unsafe extern "C" {
    fn tlsf_size() -> usize;
    fn tlsf_create(mem: *mut c_void) -> *mut c_void;
    fn tlsf_add_pool(tlsf: *mut c_void, mem: *mut c_void, bytes: usize) -> *mut c_void;
    fn tlsf_malloc(tlsf: *mut c_void, size: usize) -> *mut c_void;
    fn tlsf_free(tlsf: *mut c_void, ptr: *mut c_void);
    fn tlsf_pool_shrink(tlsf: *mut c_void, space_end: *mut c_void, amount: usize) -> *mut c_void;
    fn checked_malloc(size: usize) -> *mut c_void;
    fn os_allocate(len: usize) -> *mut u8;
    fn os_deallocate(addr: *mut u8, len: usize);
    fn gc_managed_heap_space_p(addr: Lispobj) -> bool;
    fn bsearch_greatereql_uint32(item: u32, array: *mut u32, n: c_int) -> c_int;
    fn bsearch_lesseql_uint32(item: u32, array: *mut u32, n: c_int) -> c_int;
    fn brothertree_find_lesseql(key: Lispobj, tree: Lispobj) -> Lispobj;
    fn gc_mark_obj(thing: Lispobj);
    fn gc_search_space3(
        pointer: *mut c_void,
        start: *mut Lispobj,
        limit: *mut c_void,
    ) -> *mut Lispobj;
    fn properly_tagged_p_internal(pointer: Lispobj, start: *mut Lispobj) -> c_int;
    fn sb_gc_alloc_unboxed(nbytes: usize) -> *mut u8;
    fn ensure_region_closed_unboxed();
    fn sb_page_gen(page: c_int) -> c_int;
    static mut scavtab: [unsafe extern "C" fn(*mut Lispobj, Lispobj) -> isize; 256];
    static mut sizetab: [Option<unsafe extern "C" fn(*mut Lispobj) -> isize>; 256];
    static widetag_lowtag: [u8; 256];
    static mut fixedobj_free_pointer: *mut Lispobj;
    static mut text_space_highwatermark: *mut Lispobj;
    static mut tlsf_mem_start: *mut Lispobj;
    static mut linkage_space: *mut Lispobj;
    static mut from_space: c_char;
    static mut new_space: c_char;
    static mut gencgc_verbose: c_int;
    static mut sb_sprof_enabled: c_int;
    static mut read_only_space_free_pointer: *mut Lispobj;
    static mut static_space_free_pointer: *mut Lispobj;
    static mut page_table_pages: c_int;
    static mut next_free_page: c_int;
    static mut asm_routines_start: Lispobj;
    static mut asm_routines_end: Lispobj;
}

fn lowtag_of(obj: Lispobj) -> u32 {
    (obj & LOWTAG_MASK as Lispobj) as u32
}

fn make_lispobj(ptr: *const u8, lowtag: u32) -> Lispobj {
    ptr as Lispobj | lowtag as Lispobj
}

fn make_fixnum(n: isize) -> Lispobj {
    ((n as usize) << N_FIXNUM_TAG_BITS) as Lispobj
}

unsafe fn word(ptr: *const c_void, offset: usize) -> Lispobj {
    debug_assert!(!ptr.is_null(), "word pointer must be non-null");

    // SAFETY: the caller guarantees the slot.
    unsafe { (ptr as *const u8).add(offset).cast::<Lispobj>().read_unaligned() }
}

fn is_header(value: Lispobj) -> bool {
    // SAFETY: plain table, byte index.
    (unsafe { widetag_lowtag[value & 0xff] } & 0x80) != 0
}

fn other_immediate_lowtag_p(value: Lispobj) -> bool {
    (lowtag_of(value) & 3) == 1
}

unsafe fn compute_lispobj(base: *const Lispobj) -> Lispobj {
    debug_assert!(!base.is_null(), "object must be non-null");

    // SAFETY: BASE points at a header.
    unsafe {
        base as Lispobj
            | (widetag_lowtag[*base & 0xff] as Lispobj & LOWTAG_MASK as Lispobj)
    }
}

fn fixnump(value: Lispobj) -> bool {
    value & 1 == 0
}

fn fixnum_value(value: Lispobj) -> isize {
    (value as isize) >> N_FIXNUM_TAG_BITS
}

/// `code_total_nwords`.
unsafe fn code_total_nwords(code: *const Lispobj) -> usize {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: CODE points at a code header.
    unsafe { *code >> 32 }
}

/// `code_boxed_len`.
unsafe fn code_boxed_len(code: *const Lispobj) -> usize {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: CODE points at a code header.
    unsafe { (word(code.cast(), OFFSET_CODE__BOXED_SIZE) & 0xFFFF_FFFF) as usize }
}

/// `code_header_words`.
unsafe fn code_header_words(code: *const Lispobj) -> usize {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: as above.
    unsafe { code_boxed_len(code) >> WORD_SHIFT }
}

/// `code_text_start`.
unsafe fn code_text_start(code: *const Lispobj) -> *mut u8 {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: as above.
    unsafe { (code as *mut u8).add(code_boxed_len(code)) }
}

/// `code_fun_table`.
unsafe fn code_fun_table(code: *const Lispobj) -> *mut u32 {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: as above.
    unsafe {
        (code as *mut u8)
            .add(code_total_nwords(code) * N_WORD_BYTES - 4)
            .cast()
    }
}

/// `code_jumptable_start`.
unsafe fn code_jumptable_start(code: *const Lispobj) -> *mut Lispobj {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: as above.
    unsafe {
        if word(code.cast(), OFFSET_CODE__BOXED_SIZE) != 0 {
            code_text_start(code).cast()
        } else {
            null_mut()
        }
    }
}

fn make_filler_header(nwords: usize) -> Lispobj {
    ((nwords as u64) << 32) as Lispobj | FILLER_WIDETAG as Lispobj
}

pub(crate) fn fixedobj_page_address(page: c_int) -> *mut u8 {
    // SAFETY: plain globals.
    unsafe {
        (crate::globals::FIXEDOBJ_SPACE_START + page as usize * IMMOBILE_CARD_BYTES as usize)
            as *mut u8
    }
}

pub(crate) fn text_page_address(page: c_int) -> *mut u8 {
    // SAFETY: plain globals.
    unsafe {
        (crate::globals::TEXT_SPACE_START + page as usize * IMMOBILE_CARD_BYTES as usize)
            as *mut u8
    }
}

pub(crate) fn find_fixedobj_page_index(addr: *mut c_void) -> c_int {
    // SAFETY: plain globals.
    unsafe {
        let addr = addr as usize;
        if addr >= crate::globals::FIXEDOBJ_SPACE_START {
            let index = (addr - crate::globals::FIXEDOBJ_SPACE_START)
                / IMMOBILE_CARD_BYTES as usize;
            if index
                < crate::genesis::FIXEDOBJ_SPACE_SIZE as usize / IMMOBILE_CARD_BYTES as usize
            {
                return index as c_int;
            }
        }
        -1
    }
}

pub(crate) fn find_text_page_index(addr: *mut c_void) -> c_int {
    // SAFETY: plain globals.
    unsafe {
        let addr = addr as usize;
        if addr >= crate::globals::TEXT_SPACE_START {
            let offset = addr - crate::globals::TEXT_SPACE_START;
            if offset >= text_space_size as usize {
                return -1;
            }
            return (offset / IMMOBILE_CARD_BYTES as usize) as c_int;
        }
        -1
    }
}

fn fixedobj_page(page: c_int) -> *mut FixedobjPage {
    // SAFETY: page index is in range.
    unsafe { fixedobj_pages.add(page as usize) }
}

fn fixedobj_page_wp(page: c_int) -> bool {
    // SAFETY: page index is in range.
    unsafe { (*fixedobj_page(page)).flags() & WRITE_PROTECT != 0 }
}

fn set_wp_flag(page: c_int, bits: u32) {
    // SAFETY: page index is in range.
    unsafe { (*fixedobj_page(page)).set_flags(bits) }
}

pub(crate) fn fixedobj_page_gens(page: c_int) -> u8 {
    // SAFETY: page index is in range.
    unsafe { (*fixedobj_page(page)).gens() }
}

pub(crate) fn fixedobj_page_obj_align(page: c_int) -> c_int {
    // SAFETY: page index is in range.
    unsafe { ((*fixedobj_page(page)).obj_align_words() << WORD_SHIFT) as c_int }
}

fn fixedobj_page_full(page: c_int) -> bool {
    // SAFETY: page index is in range.
    unsafe { (*fixedobj_page(page)).free_index >= IMMOBILE_CARD_BYTES }
}

fn set_page_full(page: c_int) {
    // SAFETY: page index is in range.
    unsafe { (*fixedobj_page(page)).free_index = IMMOBILE_CARD_BYTES }
}

fn compute_fixedobj_limit(base: *mut u8, spacing_bytes: c_int) -> *mut Lispobj {
    // SAFETY: pointer arithmetic within the page.
    unsafe { base.add(IMMOBILE_CARD_BYTES as usize - spacing_bytes as usize).cast() }
}

fn calc_max_used_fixedobj_page() -> c_int {
    // SAFETY: fixedobj_free_pointer is a global.
    unsafe { find_fixedobj_page_index(fixedobj_free_pointer.sub(1).cast()) }
}

fn calc_max_used_text_page() -> c_int {
    // SAFETY: text_space_highwatermark is a global.
    unsafe { find_text_page_index(text_space_highwatermark.sub(1).cast()) }
}

/// `immobile_obj_gen_bits`.
pub(crate) unsafe fn immobile_obj_gen_bits(obj: *const Lispobj) -> c_int {
    debug_assert!(!obj.is_null(), "object must be non-null");

    // SAFETY: OBJ points at a header.
    unsafe { ((*obj >> 24) & 0x1f) as c_int }
}

/// `immobile_obj_generation`.
pub(crate) unsafe fn immobile_obj_generation(obj: *const Lispobj) -> c_int {
    // SAFETY: as above.
    unsafe { immobile_obj_gen_bits(obj) & 0xf }
}

/// `assign_generation`.
unsafe fn assign_generation(obj: *mut Lispobj, generation: u8) {
    debug_assert!(!obj.is_null(), "object must be non-null");

    // SAFETY: OBJ points at a header.
    unsafe {
        let bytes = obj as *mut u8;
        *bytes.add(3) = (*bytes.add(3) & 0xe0) | (generation & 0x1f);
    }
}

/// `assign_widetag` on a little-endian header word.
unsafe fn assign_widetag(obj: *mut Lispobj, widetag: u8) {
    debug_assert!(!obj.is_null(), "object must be non-null");

    // SAFETY: OBJ points at a header.
    unsafe { *(obj as *mut u8) = widetag };
}

fn header_rememberedp(header: Lispobj) -> bool {
    header & ((OBJ_WRITTEN_FLAG as Lispobj) << 24) != 0
}

fn text_page_touched(page: c_int) -> bool {
    // SAFETY: the bitmap is allocated.
    unsafe { (*text_page_touched_bits.add((page / 32) as usize) >> (page & 31)) & 1 != 0 }
}

fn clear_text_page_touched(page: c_int) {
    // SAFETY: the bitmap is allocated.
    unsafe {
        let slot = text_page_touched_bits.add((page / 32) as usize);
        *slot &= !(1u32 << (page & 31));
    }
}

fn fun_taggedptr_from_self(self_: Lispobj) -> Lispobj {
    self_ - 2 * N_WORD_BYTES as Lispobj + FUN_POINTER_LOWTAG as Lispobj
}

fn fun_self_from_taggedptr(fun: Lispobj) -> Lispobj {
    fun - FUN_POINTER_LOWTAG as Lispobj + 2 * N_WORD_BYTES as Lispobj
}

fn instanceoid_widetag_p(widetag: u32) -> bool {
    (widetag | 4) == FUNCALLABLE_INSTANCE_WIDETAG
}

fn set_forwarding_pointer(addr: *mut Lispobj, copy: Lispobj) {
    // SAFETY: ADDR is an object header.
    unsafe {
        *addr = FORWARDING_HEADER;
        *addr.add(1) = copy;
    }
}

fn follow_fp(ptr: Lispobj) -> Lispobj {
    // SAFETY: plain forwarding test.
    unsafe {
        let base = native_pointer(ptr);
        if forwarding_pointer_p(base) {
            forwarding_pointer_value(base)
        } else {
            ptr
        }
    }
}

pub(crate) unsafe fn base_pointer(ptr: Lispobj) -> *mut Lispobj {
    // SAFETY: PTR is a Lisp pointer.
    unsafe {
        let base = native_pointer(ptr) as *mut Lispobj;
        let widetag = widetag_of(base as *const u8);
        if widetag == crate::genesis::SIMPLE_FUN_WIDETAG {
            let header = (*base) as u32;
            base.sub((header >> 8) as usize)
        } else {
            base
        }
    }
}

fn gc_queue_init(q: *mut UnboundedQueue) {
    // SAFETY: storage is writable.
    unsafe {
        let block = os_allocate(QBLOCK_BYTES) as *mut Qblock;
        (*q).head_block = block;
        (*q).tail_block = block;
        (*q).recycler = null_mut();
        (*block).next = null_mut();
        (*block).tail = 0;
        (*block).count = 0;
    }
}

unsafe fn gc_queue_empty_recyclebin(q: *mut UnboundedQueue) {
    // SAFETY: q is live.
    unsafe {
        gc_assert((*q).head_block == (*q).tail_block, b"queue not empty\0");
        let mut block = (*q).recycler;
        while !block.is_null() {
            let next = (*block).next;
            os_deallocate(block.cast(), QBLOCK_BYTES);
            block = next;
        }
        (*q).recycler = null_mut();
    }
}

fn gc_worklist_enqueue(q: *mut UnboundedQueue, elt: Lispobj) {
    // SAFETY: q is live.
    unsafe {
        let mut block = (*q).tail_block;
        if (*block).count == QBLOCK_CAPACITY as c_int {
            let mut next = (*q).recycler;
            if next.is_null() {
                next = os_allocate(QBLOCK_BYTES) as *mut Qblock;
            } else {
                (*q).recycler = (*next).next;
            }
            (*block).next = next;
            block = next;
            (*block).next = null_mut();
            (*block).tail = 0;
            (*block).count = 0;
            (*q).tail_block = block;
        }
        *(*block).elements.as_mut_ptr().add((*block).tail as usize) = elt;
        (*block).tail += 1;
        if (*block).tail == QBLOCK_CAPACITY as c_int {
            (*block).tail = 0;
        }
        (*block).count += 1;
    }
}

unsafe fn gc_worklist_dequeue(q: *mut UnboundedQueue) -> Lispobj {
    // SAFETY: the queue is non-empty.
    unsafe {
        let block = (*q).head_block;
        gc_assert((*block).count != 0, b"empty worklist\0");
        let index = (*block).tail - (*block).count;
        let result = *(*block).elements.as_mut_ptr().add(
            (index + if index < 0 { QBLOCK_CAPACITY as c_int } else { 0 }) as usize,
        );
        (*block).count -= 1;
        if (*block).count == 0 {
            let next = (*block).next;
            if !next.is_null() {
                (*q).head_block = next;
                (*block).next = (*q).recycler;
                (*q).recycler = block;
            }
        }
        result
    }
}

unsafe fn set_visited(obj: *mut Lispobj) {
    debug_assert!(!obj.is_null(), "object must be non-null");

    // SAFETY: OBJ points at a header.
    unsafe {
        let bytes = obj as *mut u8;
        *bytes.add(3) |= IMMOBILE_OBJ_VISITED_FLAG;
    }
}

/// `immobile_card_protected_p`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn immobile_card_protected_p(addr: *mut c_void) -> bool {
    let page = find_text_page_index(addr);
    if page >= 0 {
        return !text_page_touched(page);
    }
    let page = find_fixedobj_page_index(addr);
    if page >= 0 {
        return fixedobj_page_wp(page);
    }
    lose(b"immobile_card_protected_p: not in immobile space\0")
}

/// `tlsf_alloc_codeblob`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tlsf_alloc_codeblob(
    tlsf: *mut c_void,
    requested_nwords: c_int,
    boxed: u32,
) -> *mut c_void {
    debug_assert!(!tlsf.is_null(), "tlsf pool must be non-null");
    debug_assert!(requested_nwords > 1, "code blob must hold a header");
    debug_assert!((boxed as c_int) < requested_nwords, "boxed words exceed the blob");

    // SAFETY: the TLSF control and text space are initialized.
    unsafe {
        let size = ((requested_nwords - 1) as usize) << WORD_SHIFT;
        let result = tlsf_malloc(tlsf, size);
        if result.is_null() {
            return null_mut();
        }
        let c = (result as *mut Lispobj).sub(1);
        gc_assert(c as usize & LOWTAG_MASK as usize == 0, b"misaligned codeblob\0");
        assign_widetag(c, CODE_HEADER_WIDETAG as u8);
        core::ptr::write_bytes(c.add(2), 0, (1 + boxed as isize - 2) as usize);
        *c.add(1) = boxed as Lispobj * N_WORD_BYTES as Lispobj;
        let nwords = code_total_nwords(c);
        *c.add(nwords - 1) = 0;
        let end = c.add(nwords);
        if end > text_space_highwatermark {
            text_space_highwatermark = end;
        }
        let tlsf_page =
            (c as usize - tlsf_mem_start as usize) / IMMOBILE_CARD_BYTES as usize;
        let offset = c as usize & (IMMOBILE_CARD_BYTES as usize - 1);
        if offset < *tlsf_page_sso.add(tlsf_page) as usize {
            *tlsf_page_sso.add(tlsf_page) = offset as u16;
        }
        *text_page_genmask.add(find_text_page_index(c.cast()) as usize) |= 1;
        c.cast()
    }
}

/// `tlsf_unalloc_codeblob`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tlsf_unalloc_codeblob(tlsf: *mut c_void, code: *mut Lispobj) {
    debug_assert!(!tlsf.is_null() && !code.is_null(), "pool and code must be non-null");

    // SAFETY: CODE is a live TLSF code blob.
    unsafe {
        let nwords = code_total_nwords(code);
        let end = code.add(nwords);
        if end == text_space_highwatermark {
            if *code & BLOCK_HEADER_PREV_FREE_BIT != 0 {
                text_space_highwatermark = (*code.sub(1)) as *mut Lispobj;
                text_space_highwatermark = text_space_highwatermark.add(1);
            } else {
                text_space_highwatermark = code;
            }
            gc_assert(
                text_space_highwatermark as usize & LOWTAG_MASK as usize == 0,
                b"misaligned text high water mark\0",
            );
        }
        let tlsf_page =
            (code as usize - tlsf_mem_start as usize) / IMMOBILE_CARD_BYTES as usize;
        let offset = code as usize & (IMMOBILE_CARD_BYTES as usize - 1);
        if offset == *tlsf_page_sso.add(tlsf_page) as usize {
            let mut next = end;
            if *next & BLOCK_HEADER_FREE_BIT != 0 {
                next = next.add(code_total_nwords(next));
                gc_assert(*next & BLOCK_HEADER_FREE_BIT == 0, b"adjacent free blocks\0");
            }
            if ((next as usize) ^ (code as usize)) / IMMOBILE_CARD_BYTES as usize == 0 {
                *tlsf_page_sso.add(tlsf_page) =
                    (next as usize & (IMMOBILE_CARD_BYTES as usize - 1)) as u16;
            } else {
                *tlsf_page_sso.add(tlsf_page) = u16::MAX;
                *text_page_genmask.add(find_text_page_index(code.cast()) as usize) = 0;
            }
        }
        tlsf_free(tlsf, code.add(1).cast());
    }
}

fn cas_u32(ptr: *mut u32, old: u32, new: u32) -> u32 {
    // SAFETY: caller supplies an aligned atomic word.
    unsafe {
        AtomicU32::from_ptr(ptr)
            .compare_exchange(old, new, Ordering::SeqCst, Ordering::SeqCst)
            .unwrap_or_else(|v| v)
    }
}

fn cas_u64(ptr: *mut u64, old: u64, new: u64) -> u64 {
    // SAFETY: caller supplies an aligned atomic word.
    unsafe {
        AtomicU64::from_ptr(ptr)
            .compare_exchange(old, new, Ordering::SeqCst, Ordering::SeqCst)
            .unwrap_or_else(|v| v)
    }
}

fn fetch_or_u8(ptr: *mut u8, value: u8) -> u8 {
    // SAFETY: caller supplies an aligned atomic byte.
    unsafe { AtomicU8::from_ptr(ptr).fetch_or(value, Ordering::SeqCst) }
}

/// `get_freeish_page`.
unsafe fn get_freeish_page(hint_page: c_int, attributes: u32) -> c_int {
    // SAFETY: the page table is allocated.
    unsafe {
        let mut page = hint_page;
        let mut best_genmask: u8 = 0xff;
        let mut best_page: c_int = -1;
        let npages = crate::genesis::FIXEDOBJ_SPACE_SIZE as c_int / IMMOBILE_CARD_BYTES as c_int;
        loop {
            let p = fixedobj_page(page);
            let mut page_attr_packed = (*p).attr;
            if page_attr_packed == 0 {
                page_attr_packed = cas_u32(&mut (*p).attr, 0, attributes);
                if page_attr_packed == 0 {
                    let new_free_pointer = fixedobj_page_address(page + 1).cast::<Lispobj>();
                    let ap = AtomicPtr::<Lispobj>::from_ptr(addr_of_mut!(
                        fixedobj_free_pointer
                    ));
                    let mut old = ap.load(Ordering::SeqCst);
                    loop {
                        if new_free_pointer as usize <= old as usize {
                            break;
                        }
                        match ap.compare_exchange(
                            old,
                            new_free_pointer,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(_) => break,
                            Err(actual) => old = actual,
                        }
                    }
                    return page;
                }
            }
            if ((page_attr_packed & 0xffff00) == attributes) && !fixedobj_page_full(page) {
                let gens = (*p).gens();
                if gens < (1u8 << PSEUDO_STATIC_GENERATION) {
                    return page;
                } else if gens < best_genmask {
                    best_genmask = gens;
                    best_page = page;
                }
            }
            page += 1;
            if page >= npages {
                page = 0;
            }
            if page == hint_page {
                break;
            }
        }
        if best_page >= 0 {
            return best_page;
        }
        lose(b"No more immobile pages available\0")
    }
}

/// `alloc_immobile_fixedobj`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alloc_immobile_fixedobj(
    size_class: c_int,
    spacing_words: c_int,
    header: Lispobj,
) -> Lispobj {
    // SAFETY: the page table and Lisp's pseudo-atomic section are live.
    unsafe {
        let size_class = fixnum_value(size_class as Lispobj);
        let spacing_words = fixnum_value(spacing_words as Lispobj);
        let page_attributes = (spacing_words as u32) << 8;
        let spacing_in_bytes = (spacing_words as usize) << WORD_SHIFT;
        let npages = crate::genesis::FIXEDOBJ_SPACE_SIZE as c_int / IMMOBILE_CARD_BYTES as c_int;

        let mut page = *addr_of_mut!(fixedobj_page_hint).cast::<u32>().add(size_class as usize);
        if page == 0 {
            page = get_freeish_page(0, page_attributes) as u32;
            let slot = addr_of_mut!(fixedobj_page_hint).cast::<u32>().add(size_class as usize);
            cas_u32(slot, 0, page);
        }
        loop {
            let page_i = page as c_int;
            let page_data = fixedobj_page_address(page_i);
            let limit =
                page_data.add(IMMOBILE_CARD_BYTES as usize - spacing_in_bytes);
            let mut obj_ptr =
                page_data.add((*fixedobj_page(page_i)).free_index as usize);
            while obj_ptr <= limit {
                let obj = obj_ptr.cast::<Lispobj>();
                let word = *obj;
                let next_obj_ptr = obj_ptr.add(spacing_in_bytes);
                if fixnump(word)
                    && cas_u64(obj.cast(), word as u64, header as u64) == word as u64
                {
                    let new_free_index = (next_obj_ptr as isize + word as isize
                        - page_data as isize) as u32;
                    (*fixedobj_page(page_i)).free_index = new_free_index;
                    fetch_or_u8(
                        &mut (*(fixedobj_page(page_i) as *mut u8).add(7)),
                        1,
                    );
                    return compute_lispobj(obj);
                }
                let next_free =
                    page_data.add((*fixedobj_page(page_i)).free_index as usize);
                obj_ptr = if next_free > next_obj_ptr {
                    next_free
                } else {
                    next_obj_ptr
                };
            }
            set_page_full(page_i);
            let old_page = page;
            page = get_freeish_page(
                if page_i + 1 >= npages { 0 } else { page_i + 1 },
                page_attributes,
            ) as u32;
            cas_u32(
                addr_of_mut!(fixedobj_page_hint).cast::<u32>().add(size_class as usize),
                old_page,
                page,
            );
        }
    }
}

/// `enliven_immobile_obj`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn enliven_immobile_obj(ptr: *mut Lispobj, rescan: c_int) {
    debug_assert!(!ptr.is_null(), "object must be non-null");

    // SAFETY: PTR is an immobile object header.
    unsafe {
        let wt = widetag_of(ptr.cast());
        gc_assert(wt != crate::genesis::SIMPLE_FUN_WIDETAG, b"simple-fun in enliven\0");
        gc_assert(wt != FILLER_WIDETAG, b"filler in enliven\0");
        gc_assert(
            immobile_obj_gen_bits(ptr) == from_space as c_int,
            b"wrong generation in enliven\0",
        );
        let pointerish = !crate::support::leaf_obj_widetag_p(wt);
        let mut bits = if pointerish { 0 } else { IMMOBILE_OBJ_VISITED_FLAG };
        if wt == CODE_HEADER_WIDETAG {
            bits |= OBJ_WRITTEN_FLAG;
        }
        assign_generation(ptr, bits | new_space as u8);
        let mut page_index = find_fixedobj_page_index(ptr.cast());
        let mut is_text = false;
        if page_index < 0 {
            page_index = find_text_page_index(ptr.cast());
            gc_assert(page_index >= 0, b"not immobile in enliven\0");
            *text_page_genmask.add(page_index as usize) |= 1 << (new_space as u8);
            is_text = true;
        } else {
            (*fixedobj_page(page_index)).set_gens(
                (*fixedobj_page(page_index)).gens() | (1 << (new_space as u8)),
            );
        }
        if rescan == 0 {
            if pointerish {
                if is_text {
                    *text_page_touched_bits.add((page_index / 32) as usize) |=
                        1u32 << (page_index & 31);
                } else {
                    set_wp_flag(page_index, WRITE_PROTECT_CLEARED);
                }
            }
            return;
        }
        if pointerish {
            gc_worklist_enqueue(addr_of_mut!(WORKLIST), ptr as Lispobj);
        }
    }
}

/// `text_page_scan_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn text_page_scan_start(page: c_int) -> *mut Lispobj {
    // SAFETY: text space tables are initialized.
    unsafe {
        let pagebase = text_page_address(page);
        if (pagebase as usize) < (tlsf_mem_start as usize) {
            let data = LOADED_CODEBLOB_OFFSETS;
            let index = bsearch_greatereql_uint32(
                (pagebase as usize - crate::globals::TEXT_SPACE_START) as u32,
                data,
                LOADED_CODEBLOB_OFFSETS_LEN,
            );
            let mut start: *mut Lispobj = null_mut();
            if index >= 0 {
                start = (crate::globals::TEXT_SPACE_START + *data.add(index as usize) as usize)
                    as *mut Lispobj;
            }
            return if !start.is_null()
                && (start as usize) < pagebase as usize + IMMOBILE_CARD_BYTES as usize
            {
                start
            } else {
                null_mut()
            };
        }
        if pagebase > text_space_highwatermark as *mut u8 {
            return null_mut();
        }
        let tlsf_page = (pagebase as usize - tlsf_mem_start as usize)
            / IMMOBILE_CARD_BYTES as usize;
        let sso = *tlsf_page_sso.add(tlsf_page) as usize;
        if sso < IMMOBILE_CARD_BYTES as usize {
            pagebase.add(sso).cast()
        } else {
            null_mut()
        }
    }
}

/// `search_immobile_code`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn search_immobile_code(ptr: *mut c_char) -> *mut Lispobj {
    // SAFETY: text space is mapped.
    unsafe {
        if (ptr as usize) < crate::globals::TEXT_SPACE_START {
            return null_mut();
        }
        let mut candidate: *mut Lispobj = null_mut();
        if (ptr as usize) < (tlsf_mem_start as usize) {
            let data = LOADED_CODEBLOB_OFFSETS;
            let index = bsearch_lesseql_uint32(
                (ptr as usize - crate::globals::TEXT_SPACE_START) as u32,
                data,
                LOADED_CODEBLOB_OFFSETS_LEN,
            );
            if index >= 0 {
                candidate = (crate::globals::TEXT_SPACE_START + *data.add(index as usize) as usize)
                    as *mut Lispobj;
            }
        } else if (ptr as usize) < (text_space_highwatermark as usize) {
            let tree = static_symbol_value(crate::offsets::IMMOBILE_CODEBLOB_TREE_VALUE_OFFSET);
            let node = brothertree_find_lesseql(ptr as usize as Lispobj, tree);
            if node != nil() {
                candidate = (word(
                    (node - INSTANCE_POINTER_LOWTAG as Lispobj) as *const c_void,
                    8,
                )) as *mut Lispobj;
            }
        }
        if !candidate.is_null() && widetag_of(candidate.cast()) == CODE_HEADER_WIDETAG {
            let nwords = code_total_nwords(candidate);
            if (ptr as usize) < candidate as usize + nwords * N_WORD_BYTES {
                return candidate;
            }
        }
        null_mut()
    }
}

unsafe fn static_symbol_value(offset: usize) -> Lispobj {
    // SAFETY: static space is mapped.
    unsafe { *((crate::globals::STATIC_SPACE_START + offset) as *const Lispobj) }
}

unsafe fn set_static_symbol_value(offset: usize, value: Lispobj) {
    // SAFETY: static space is mapped.
    unsafe { *((crate::globals::STATIC_SPACE_START + offset) as *mut Lispobj) = value };
}

/// `immobile_space_obj_from_ambiguous_ptr`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn immobile_space_obj_from_ambiguous_ptr(
    addr: *mut c_void,
    match_gen: c_int,
) -> Lispobj {
    // SAFETY: page tables are live.
    unsafe {
        let page_index = find_fixedobj_page_index(addr);
        if page_index >= 0 {
            let mask = (*fixedobj_page(page_index)).gens();
            if mask == 0 || (match_gen >= 0 && ((mask >> match_gen) & 1) == 0) {
                return 0;
            }
            let spacing = fixedobj_page_obj_align(page_index) as usize;
            if spacing == 0 {
                return 0;
            }
            let obj_index =
                (addr as usize & (IMMOBILE_CARD_BYTES as usize - 1)) / spacing;
            let page_start = addr as usize & !(IMMOBILE_CARD_BYTES as usize - 1);
            let object_start = (page_start + obj_index * spacing) as *mut Lispobj;
            if !fixnump(*object_start) && properly_tagged_descriptor_p(addr, object_start) {
                return addr as Lispobj;
            }
            return 0;
        }
        if (addr as usize >= tlsf_mem_start as usize) || match_gen < 0 {
            let object_start = search_immobile_code(addr.cast());
            if !object_start.is_null()
                && (properly_tagged_descriptor_p(addr, object_start)
                    || instruction_ptr_p(addr.cast(), object_start))
            {
                return make_lispobj(object_start.cast(), OTHER_POINTER_LOWTAG);
            }
        }
        0
    }
}

/// `immobile_space_preserve_pointer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn immobile_space_preserve_pointer(addr: *mut c_void) -> bool {
    // SAFETY: the world is stopped.
    unsafe {
        let obj = immobile_space_obj_from_ambiguous_ptr(addr, from_space as c_int);
        if obj == 0 {
            return false;
        }
        if (from_space as c_int) < 0 {
            gc_mark_obj(obj);
        } else if immobile_obj_gen_bits(native_pointer(obj).cast()) == from_space as c_int {
            enliven_immobile_obj(native_pointer(obj).cast_mut().cast(), 0);
        }
        true
    }
}

/// `immobile_worklist_is_empty`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn immobile_worklist_is_empty() -> c_int {
    // SAFETY: the worklist is initialized.
    unsafe { ((*WORKLIST.head_block).count == 0) as c_int }
}

/// `drain_immobile_space_worklist`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drain_immobile_space_worklist() {
    // SAFETY: the worklist is initialized.
    unsafe {
        while (*WORKLIST.head_block).count != 0 {
            let obj = gc_worklist_dequeue(addr_of_mut!(WORKLIST)) as *mut Lispobj;
            if immobile_obj_gen_bits(obj) & IMMOBILE_OBJ_VISITED_FLAG as c_int == 0 {
                set_visited(obj);
                let header = *obj;
                scavtab[header_widetag(header) as usize](obj, header);
            }
        }
    }
}

/// `scavenge_immobile_roots`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scavenge_immobile_roots(
    min_gen: c_char,
    max_gen: c_char,
) {
    // SAFETY: a collection is in progress.
    unsafe {
        let genmask = ((1 << (max_gen as c_int - min_gen as c_int + 1)) - 1)
            << min_gen as c_int;
        let max_fixed = calc_max_used_fixedobj_page();
        let mut page: c_int = 0;
        while page <= max_fixed {
            if fixedobj_page_wp(page)
                || ((*fixedobj_page(page)).gens() as c_int & genmask) == 0
            {
                page += 1;
                continue;
            }
            let spacing = fixedobj_page_obj_align(page);
            let mut obj = fixedobj_page_address(page).cast::<Lispobj>();
            let limit = compute_fixedobj_limit(fixedobj_page_address(page), spacing);
            loop {
                if !fixnump(*obj) {
                    let generation = immobile_obj_gen_bits(obj);
                    if (genmask >> generation) & 1 != 0 {
                        if generation == new_space as c_int {
                            set_visited(obj);
                        }
                        let header = *obj;
                        scavtab[header_widetag(header) as usize](obj, header);
                    }
                }
                obj = (obj as *mut u8).add(spacing as usize).cast();
                if obj > limit {
                    break;
                }
            }
            page += 1;
        }

        let max_text = calc_max_used_text_page();
        page = 0;
        while page <= max_text {
            if !text_page_touched(page)
                || (*text_page_genmask.add(page as usize) as c_int & genmask) == 0
            {
                page += 1;
                continue;
            }
            let mut obj = text_page_scan_start(page);
            if obj.is_null() {
                page += 1;
                continue;
            }
            loop {
                let mut limit = text_page_address(page).cast::<Lispobj>().add(WORDS_PER_PAGE);
                if limit > text_space_highwatermark {
                    limit = text_space_highwatermark;
                }
                while obj < limit {
                    let header = *obj;
                    let generation = immobile_obj_gen_bits(obj);
                    let n_words = if (genmask >> generation) & 1 != 0 {
                        if generation == new_space as c_int {
                            set_visited(obj);
                        }
                        scavtab[header_widetag(header) as usize](obj, header)
                    } else {
                        object_size(obj)
                    };
                    obj = obj.add(n_words as usize);
                }
                if obj == text_space_highwatermark {
                    page = -1;
                    break;
                }
                page = find_text_page_index(obj.cast());
                if !(page > 0
                    && (*text_page_genmask.add(page as usize) as c_int & genmask) != 0
                    && text_page_touched(page))
                {
                    break;
                }
            }
            if page < 0 {
                break;
            }
        }

        if sb_sprof_enabled != 0 {
            let mut where_ = crate::globals::TEXT_SPACE_START as *mut Lispobj;
            let limit = text_space_highwatermark;
            while where_ < limit {
                if widetag_of(where_.cast()) == CODE_HEADER_WIDETAG
                    && immobile_obj_gen_bits(where_) == from_space as c_int
                    && code_serialno(where_) != 0
                {
                    enliven_immobile_obj(where_, 1);
                }
                where_ = where_.add(object_size(where_) as usize);
            }
        }
        drain_immobile_space_worklist();
    }
}

/// `write_protect_immobile_space`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn write_protect_immobile_space() {}

unsafe fn pointee_gen(thing: Lispobj, keep_gen: c_int, new_gen: c_int) -> c_int {
    // SAFETY: the heap is live.
    unsafe {
        let to_page = find_dynamic_page_index(thing as *mut c_void);
        let mut generation: c_int = 127;
        if to_page >= 0 {
            generation = sb_page_gen(to_page);
            if generation == PSEUDO_STATIC_GENERATION as c_int + 1 {
                generation = new_gen;
            }
        } else if crate::support::immobile_space_p(thing) {
            generation = immobile_obj_gen_bits(base_pointer(thing));
            if generation == keep_gen {
                generation = new_gen;
            }
        }
        generation
    }
}

fn find_dynamic_page_index(addr: *mut c_void) -> c_int {
    // SAFETY: plain globals.
    unsafe {
        let addr = addr as usize;
        if addr >= crate::globals::DYNAMIC_SPACE_START {
            let index = (addr - crate::globals::DYNAMIC_SPACE_START)
                / crate::genesis::GENCGC_PAGE_BYTES as usize;
            if index < page_table_pages as usize {
                return index as c_int;
            }
        }
        -1
    }
}

fn dynamic_space_highwatermark() -> *mut Lispobj {
    // SAFETY: plain globals.
    unsafe {
        ((next_free_page as usize) * crate::genesis::GENCGC_PAGE_BYTES as usize
            + crate::globals::DYNAMIC_SPACE_START) as *mut Lispobj
    }
}

pub(crate) fn properly_tagged_descriptor_p(pointer: *mut c_void, start: *mut Lispobj) -> bool {
    // SAFETY: START is an object start.
    unsafe {
        crate::support::is_lisp_pointer(pointer as Lispobj)
            && properly_tagged_p_internal(pointer as Lispobj, start) != 0
    }
}

fn instruction_ptr_p(pointer: *mut c_char, start: *mut Lispobj) -> bool {
    // SAFETY: START is an object start.
    unsafe {
        widetag_of(start.cast()) == CODE_HEADER_WIDETAG
            && pointer as usize >= code_text_start(start) as usize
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

fn code_serialno(code: *mut Lispobj) -> u32 {
    // SAFETY: CODE is a code object.
    unsafe {
        let table = code_jumptable_start(code);
        if table.is_null() {
            0
        } else {
            (*table >> 32) as u32
        }
    }
}

unsafe fn younger_p(thing: Lispobj, generation: c_int, keep_gen: c_int, new_gen: c_int) -> bool {
    // SAFETY: heap is live.
    unsafe {
        crate::support::is_lisp_pointer(thing)
            && pointee_gen(thing, keep_gen, new_gen) < generation
    }
}

/// `fixedobj_points_to_younger_p`.
pub(crate) unsafe fn fdefn_linkage_index(fdefn: *const c_void) -> c_int {
    // SAFETY: FDEFN has a bits slot.
    unsafe {
        let bits = word(fdefn, OFFSET_FDEFN__BITS);
        ((bits >> WORD_SHIFT) & ((1 << crate::offsets::N_LINKAGE_INDEX_BITS) - 1)) as c_int
    }
}

unsafe fn symbol_linkage_index(symbol: *const c_void) -> c_int {
    // SAFETY: SYMBOL points at a symbol.
    unsafe {
        if symbol as usize
            == crate::globals::STATIC_SPACE_START + crate::offsets::NIL_SYMBOL_SLOTS_OFFSET
        {
            return 0;
        }
        fdefn_linkage_index(symbol)
    }
}

pub(crate) unsafe fn linkage_cell_function(index: c_int) -> Lispobj {
    // SAFETY: the linkage cell index is valid.
    unsafe {
        if index == 0 {
            return 0;
        }
        let value = *linkage_space.add(index as usize);
        if value == 0 {
            0
        } else {
            value - 2 * N_WORD_BYTES as Lispobj + FUN_POINTER_LOWTAG as Lispobj
        }
    }
}

fn layoutp(thing: Lispobj) -> bool {
    // SAFETY: THING is a Lisp object.
    unsafe {
        if lowtag_of(thing) != INSTANCE_POINTER_LOWTAG {
            return false;
        }
        let layout = instance_layout((thing - INSTANCE_POINTER_LOWTAG as Lispobj) as *const u8);
        if layout == 0 {
            return false;
        }
        layout_depth2_id(native_pointer(layout)) == crate::offsets::LAYOUT_LAYOUT_ID as i32
    }
}

unsafe fn fixedobj_points_to_younger_p(
    obj: *mut Lispobj,
    n_words: c_int,
    generation: c_int,
    keep_gen: c_int,
    new_gen: c_int,
) -> bool {
    // SAFETY: OBJ points at a fixedobj object.
    unsafe {
        match widetag_of(obj.cast()) {
            SYMBOL_WIDETAG => {
                let sym_base = obj as *const u8;
                let idx = fdefn_linkage_index(sym_base.cast());
                younger_p(word(obj.cast(), OFFSET_SYMBOL__VALUE), generation, keep_gen, new_gen)
                    || younger_p(word(obj.cast(), OFFSET_SYMBOL__INFO), generation, keep_gen, new_gen)
                    || younger_p(word(obj.cast(), OFFSET_SYMBOL__FDEFN), generation, keep_gen, new_gen)
                    || younger_p(linkage_cell_function(idx), generation, keep_gen, new_gen)
            }
            INSTANCE_WIDETAG => {
                let layout = instance_layout(obj.cast());
                if layout == 0 {
                    return false;
                }
                if younger_p(layout, generation, keep_gen, new_gen) {
                    return true;
                }
                let (bits, nbits) = layout_bitmap(native_pointer(layout));
                gc_assert(nbits == 1, b"layout bitmap not one word\0");
                gc_assert(*bits != -1, b"layout bitmap is default\0");
                let mut mask = *bits;
                let mut where_ = obj.add(1);
                let limit = obj.add(n_words as usize);
                while where_ < limit {
                    if mask & 1 != 0 && younger_p(*where_, generation, keep_gen, new_gen) {
                        return true;
                    }
                    where_ = where_.add(1);
                    mask >>= 1;
                }
                false
            }
            _ => lose(b"Unhandled widetag in fixedobj_points_to_younger\0"),
        }
    }
}

unsafe fn can_wp_fixedobj_page(page: c_int, keep_gen: c_int, new_gen: c_int) -> bool {
    // SAFETY: page table is live.
    unsafe {
        let spacing = fixedobj_page_obj_align(page);
        let mut obj = fixedobj_page_address(page).cast::<Lispobj>();
        let limit = compute_fixedobj_limit(fixedobj_page_address(page), spacing);
        loop {
            if !fixnump(*obj)
                && fixedobj_points_to_younger_p(
                    obj,
                    object_size(obj) as c_int,
                    immobile_obj_generation(obj),
                    keep_gen,
                    new_gen,
                )
            {
                return false;
            }
            obj = (obj as *mut u8).add(spacing as usize).cast();
            if obj > limit {
                break;
            }
        }
        true
    }
}

unsafe fn can_wp_text_page(page: c_int) -> bool {
    // SAFETY: text space is mapped.
    unsafe {
        let begin = text_page_address(page).cast::<Lispobj>();
        let end = begin.add(WORDS_PER_PAGE);
        let mut obj = text_page_scan_start(page);
        while obj < end {
            gc_assert(other_immediate_lowtag_p(*obj), b"not a text header\0");
            if widetag_of(obj.cast()) == CODE_HEADER_WIDETAG && header_rememberedp(*obj) {
                return false;
            }
            obj = obj.add(object_size(obj) as usize);
        }
        true
    }
}

unsafe fn sweep_fixedobj_pages(raise: c_int) {
    // SAFETY: page tables are live.
    unsafe {
        let relevant_genmask = (1 << from_space) | (1 << new_space);
        let keep_gen = IMMOBILE_OBJ_VISITED_FLAG as c_int | new_space as c_int;
        let discard_gen = from_space as c_int;
        let new_gen = from_space.wrapping_add((raise != 0) as i8);

        let max_page = calc_max_used_fixedobj_page();
        let mut page: c_int = 0;
        while page <= max_page {
            if (*fixedobj_page(page)).gens() as c_int & relevant_genmask == 0 {
                if !fixedobj_page_wp(page)
                    && (*fixedobj_page(page)).gens() > 1
                    && can_wp_fixedobj_page(page, keep_gen, new_gen as c_int)
                {
                    set_wp_flag(page, WRITE_PROTECT);
                }
                page += 1;
                continue;
            }
            let spacing = fixedobj_page_obj_align(page);
            let page_base = fixedobj_page_address(page);
            let limit = compute_fixedobj_limit(page_base, spacing);
            let mut obj = page_base.cast::<Lispobj>();
            let mut hole: *mut Lispobj = null_mut();
            let mut any_kept = 0;
            let mut wp_it = !fixedobj_page_wp(page);
            loop {
                let mut trash = false;
                if fixnump(*obj) {
                    trash = true;
                } else {
                    let generation = immobile_obj_gen_bits(obj);
                    if generation == discard_gen {
                        core::ptr::write_bytes(obj as *mut u8, 0, spacing as usize);
                        trash = true;
                    } else if generation == keep_gen {
                        assign_generation(obj, new_gen as u8);
                        any_kept = -1;
                    } else if wp_it
                        && fixedobj_points_to_younger_p(
                            obj,
                            object_size(obj) as c_int,
                            generation,
                            keep_gen,
                            new_gen as c_int,
                        )
                    {
                        wp_it = false;
                    }
                }
                if trash {
                    if !hole.is_null() {
                        *hole = (obj as isize
                            - (hole as isize + spacing as isize)) as Lispobj;
                    } else {
                        (*fixedobj_page(page)).free_index =
                            (obj as usize - page_base as usize) as u32;
                    }
                    hole = obj;
                }
                obj = (obj as *mut u8).add(spacing as usize).cast();
                if obj > limit {
                    break;
                }
            }
            if !hole.is_null() {
                *hole = (obj as isize - (hole as isize + spacing as isize)) as Lispobj;
            }
            let mut mask = (*fixedobj_page(page)).gens() as c_int & !(1 << from_space);
            if raise != 0 {
                mask |= (1i32 << (from_space.wrapping_add(1))) & any_kept;
            } else {
                mask = (mask & !(1 << new_space)) | ((1 << from_space) & any_kept);
            }
            if mask != 0 {
                (*fixedobj_page(page)).set_gens(mask as u8);
                if wp_it {
                    set_wp_flag(page, WRITE_PROTECT);
                }
            } else {
                (*fixedobj_page(page)).attr = 0;
            }
            page += 1;
        }
        core::ptr::write_bytes(
            addr_of_mut!(fixedobj_page_hint).cast::<u32>(),
            0,
            MAX_ALLOCATOR_SIZE_CLASSES,
        );
    }
}

unsafe fn sweep_text_pages(raise: c_int) {
    // SAFETY: text tables are live.
    unsafe {
        let mut freelist: *mut Lispobj = null_mut();
        let mut freelist_tail: *mut Lispobj = null_mut();
        let relevant_genmask = (1 << from_space) | (1 << new_space);
        let keep_gen = IMMOBILE_OBJ_VISITED_FLAG as c_int | new_space as c_int;
        let discard_gen = from_space as c_int;
        let new_gen = from_space.wrapping_add((raise != 0) as i8);

        let max_page = calc_max_used_text_page();
        let free_pointer = text_space_highwatermark;
        let mut page: c_int = 0;
        while page <= max_page {
            let genmask = *text_page_genmask.add(page as usize) as c_int;
            if genmask & relevant_genmask == 0 {
                if text_page_touched(page)
                    && *text_page_genmask.add(page as usize) > 1
                    && can_wp_text_page(page)
                {
                    clear_text_page_touched(page);
                }
                page += 1;
                continue;
            }
            let mut obj = text_page_scan_start(page);
            gc_assert(!obj.is_null(), b"no text scan start\0");
            let page_base = text_page_address(page).cast::<Lispobj>();
            let mut limit = page_base.add(WORDS_PER_PAGE);
            if limit > free_pointer {
                limit = free_pointer;
            }
            let mut any_kept = 0;
            let mut wp_it = text_page_touched(page);
            while obj < limit {
                let word = *obj;
                let size = object_size(obj);
                if header_widetag(word) == FILLER_WIDETAG {
                } else if immobile_obj_gen_bits(obj) == discard_gen {
                    gc_assert(
                        header_widetag(word) == CODE_HEADER_WIDETAG,
                        b"non-code in text space\0",
                    );
                    assign_widetag(obj, FILLER_WIDETAG as u8);
                    let bytes = obj as *mut u8;
                    *bytes.add(2) = 0;
                    *bytes.add(3) = 0;
                    if !freelist.is_null() {
                        *freelist_tail.add(1) = obj as Lispobj;
                    } else {
                        freelist = obj;
                    }
                    freelist_tail = obj;
                } else if immobile_obj_gen_bits(obj) == keep_gen {
                    assign_generation(obj, new_gen as u8);
                    any_kept = -1;
                } else if wp_it && header_rememberedp(*obj) {
                    wp_it = false;
                }
                obj = obj.add(size as usize);
            }
            let mut mask = *text_page_genmask.add(page as usize) as c_int & !(1 << from_space);
            if raise != 0 {
                mask |= (1i32 << (from_space.wrapping_add(1))) & any_kept;
            } else {
                mask = (mask & !(1 << new_space)) | ((1 << from_space) & any_kept);
            }
            *text_page_genmask.add(page as usize) = mask as u8;
            if mask != 0 && wp_it {
                clear_text_page_touched(page);
            }
            page += 1;
        }
        if !freelist_tail.is_null() {
            *freelist_tail.add(1) = codeblob_freelist;
            codeblob_freelist = freelist as Lispobj;
        }
    }
}

/// `sweep_immobile_space`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sweep_immobile_space(raise: c_int) {
    // SAFETY: the world is stopped.
    unsafe {
        gc_assert(
            (*WORKLIST.head_block).count == 0,
            b"immobile worklist not empty\0",
        );
        gc_queue_empty_recyclebin(addr_of_mut!(WORKLIST));
        sweep_fixedobj_pages(raise);
        sweep_text_pages(raise);
    }
}

/// `gc_init_immobile`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_init_immobile() {
    // SAFETY: called once at startup.
    unsafe {
        let n_fixedobj_pages =
            crate::genesis::FIXEDOBJ_SPACE_SIZE as usize / IMMOBILE_CARD_BYTES as usize;
        fixedobj_pages = libc::calloc(n_fixedobj_pages, core::mem::size_of::<FixedobjPage>())
            .cast();
        gc_assert(!fixedobj_pages.is_null(), b"fixedobj page table\0");
        let n_text_pages = text_space_size as usize / IMMOBILE_CARD_BYTES as usize;
        N_BITMAP_ELTS = ((n_text_pages + 31) & !31) as c_int / 32;
        text_page_touched_bits =
            libc::calloc(N_BITMAP_ELTS as usize, core::mem::size_of::<u32>()).cast();
        gc_assert(!text_page_touched_bits.is_null(), b"text touched bits\0");
        core::ptr::write_bytes(text_page_touched_bits, 0xff, N_BITMAP_ELTS as usize);
        text_page_genmask = libc::calloc(n_text_pages, 1).cast();
        tlsf_control = checked_malloc(tlsf_size());
        tlsf_create(tlsf_control);
        gc_queue_init(addr_of_mut!(WORKLIST));
    }
}

/// `immobile_space_coreparse`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn immobile_space_coreparse(fixedobj_len: Lispobj, text_len: Lispobj) {
    // SAFETY: the core has just been mapped.
    unsafe {
        let generation = CORE_PAGE_GENERATION;
        gc_init_immobile();

        let n_pages = (fixedobj_len / IMMOBILE_CARD_BYTES as Lispobj) as c_int;
        let mut page: c_int = 0;
        while page < n_pages {
            let page_data = fixedobj_page_address(page).cast::<Lispobj>();
            let mut word_idx = 0usize;
            while word_idx < WORDS_PER_PAGE {
                let obj = page_data.add(word_idx);
                let header = *obj;
                if !fixnump(header) {
                    gc_assert(other_immediate_lowtag_p(*obj), b"bad fixedobj header\0");
                    let size = object_size(obj);
                    let p = fixedobj_page(page);
                    (*p).set_obj_align_words(size as u32);
                    (*p).set_gens((*p).gens() | (1 << immobile_obj_gen_bits(obj)));
                    if generation != 0 {
                        (*p).set_flags(WRITE_PROTECT);
                    }
                    break;
                }
                word_idx += 1;
            }
            page += 1;
        }

        if crate::globals::TEXT_SPACE_START == 0 {
            crate::globals::TEXT_SPACE_START = text_space_highwatermark as usize;
            text_space_size = 0;
            PAGE_ATTRIBUTES_VALID = 1;
            return;
        }
        gc_assert(
            !text_space_highwatermark.is_null()
                && (text_space_highwatermark as usize)
                    <= crate::globals::TEXT_SPACE_START + text_len,
            b"bad text high water mark\0",
        );
        gc_assert(
            (text_space_highwatermark as usize + IMMOBILE_CARD_BYTES as usize - 1)
                & !(IMMOBILE_CARD_BYTES as usize - 1)
                == text_space_highwatermark as usize,
            b"unaligned text high water mark\0",
        );
        tlsf_mem_start = text_space_highwatermark;
        let blob_vec = static_symbol_value(crate::offsets::IMMOBILE_CODEBLOB_VECTOR_VALUE_OFFSET);
        let v = native_pointer(blob_vec) as *mut Lispobj;
        gc_assert(
            widetag_of(v.cast()) == SIMPLE_ARRAY_UNSIGNED_BYTE_32_WIDETAG,
            b"codeblob vector is not a u32 vector\0",
        );
        if (v as usize) < crate::globals::READ_ONLY_SPACE_START
            || (v as usize) >= crate::globals::READ_ONLY_SPACE_END
        {
            gc_assert(
                CORE_PAGE_GENERATION == PSEUDO_STATIC_GENERATION as u8,
                b"codeblob vector generation\0",
            );
        }
        if gencgc_verbose != 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"pseudostatic codeblob vector is %p\n".as_ptr(),
                v,
            );
        }
        LOADED_CODEBLOB_OFFSETS =
            (v as *mut u8).add(OFFSET_VECTOR__DATA).cast();
        LOADED_CODEBLOB_OFFSETS_LEN =
            ((*(v as *mut u8).add(OFFSET_VECTOR__LENGTH_).cast::<Lispobj>() as isize)
                >> N_FIXNUM_TAG_BITS) as c_int;

        let n_pages = (text_space_highwatermark as usize
            - crate::globals::TEXT_SPACE_START)
            / IMMOBILE_CARD_BYTES as usize;
        let mut page = 0usize;
        while page < n_pages {
            if !text_page_scan_start(page as c_int).is_null() {
                *text_page_genmask.add(page) |= 1 << generation;
            }
            page += 1;
        }

        let tlsf_memory_end = crate::globals::TEXT_SPACE_START + text_space_size as usize;
        let tlsf_memory_size = tlsf_memory_end - tlsf_mem_start as usize;
        tlsf_add_pool(
            tlsf_control,
            tlsf_mem_start.cast(),
            tlsf_memory_size,
        );
        let n_tlsf_pages = tlsf_memory_size / IMMOBILE_CARD_BYTES as usize;
        tlsf_page_sso = checked_malloc(n_tlsf_pages * core::mem::size_of::<u16>()).cast();
        core::ptr::write_bytes(tlsf_page_sso, 0xff, n_tlsf_pages);

        if generation != 0 {
            let mut p = 0usize;
            while p <= n_pages {
                *text_page_touched_bits.add(p / 32) &= !(1u32 << (p & 31));
                p += 1;
            }
        }
        PAGE_ATTRIBUTES_VALID = 1;
    }
}

/// `deport_codeblob_offsets_from_heap`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn deport_codeblob_offsets_from_heap() {
    // SAFETY: called before the final GC.
    unsafe {
        let nbytes = core::mem::size_of::<u32>() * LOADED_CODEBLOB_OFFSETS_LEN as usize;
        let copy = checked_malloc(nbytes).cast::<u32>();
        core::ptr::copy_nonoverlapping(LOADED_CODEBLOB_OFFSETS, copy, LOADED_CODEBLOB_OFFSETS_LEN as usize);
        LOADED_CODEBLOB_OFFSETS = copy;
        set_static_symbol_value(crate::offsets::IMMOBILE_CODEBLOB_VECTOR_VALUE_OFFSET, nil());
        let limit = calc_max_used_fixedobj_page();
        let mut page: c_int = 0;
        while page <= limit {
            set_wp_flag(page, WRITE_PROTECT_CLEARED);
            page += 1;
        }
    }
}

/// `prepare_immobile_space_for_final_gc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prepare_immobile_space_for_final_gc() {
    // SAFETY: called before the final GC.
    unsafe {
        gc_assert(
            !gc_managed_heap_space_p(LOADED_CODEBLOB_OFFSETS as Lispobj),
            b"codeblob offsets on heap\0",
        );
        let mut page: c_int = 0;
        let mut page_base = fixedobj_page_address(0);
        while (page_base as usize) < (fixedobj_free_pointer as usize) {
            let mut obj = page_base.cast::<Lispobj>();
            let limit = (obj as usize + IMMOBILE_CARD_BYTES as usize) as *mut Lispobj;
            let spacing = (fixedobj_page_obj_align(page) >> WORD_SHIFT) as usize;
            if spacing != 0 {
                while obj < limit {
                    if other_immediate_lowtag_p(*obj)
                        && immobile_obj_gen_bits(obj) != 0
                    {
                        assign_generation(obj, 0);
                    }
                    obj = obj.add(spacing);
                }
                (*fixedobj_page(page)).set_gens(1);
            }
            page_base = page_base.add(IMMOBILE_CARD_BYTES as usize);
            page += 1;
        }

        let mut obj = crate::globals::TEXT_SPACE_START as *mut Lispobj;
        let limit = text_space_highwatermark;
        let npages = (((limit as usize + IMMOBILE_CARD_BYTES as usize - 1)
            & !(IMMOBILE_CARD_BYTES as usize - 1))
            - crate::globals::TEXT_SPACE_START)
            / IMMOBILE_CARD_BYTES as usize;
        core::ptr::write_bytes(text_page_genmask, 0, npages);
        while obj < limit {
            if widetag_of(obj.cast()) != FILLER_WIDETAG {
                assign_generation(obj, 0);
                *text_page_genmask.add(find_text_page_index(obj.cast()) as usize) = 1;
            }
            obj = obj.add(object_size(obj) as usize);
        }
        set_static_symbol_value(crate::offsets::IMMOBILE_CODEBLOB_TREE_VALUE_OFFSET, nil());
    }
}

/// `compute_codeblob_offsets_nwords`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn compute_codeblob_offsets_nwords(pcount: *mut c_int) -> c_int {
    // SAFETY: text space is mapped.
    unsafe {
        let mut count = 0;
        let mut obj = crate::globals::TEXT_SPACE_START as *mut Lispobj;
        while obj < text_space_highwatermark {
            count += 1;
            obj = obj.add(object_size(obj) as usize);
        }
        if !pcount.is_null() {
            *pcount = count;
        }
        let n_data_words = ((count + 1) & !1) >> 1;
        2 + ((n_data_words + 1) & !1)
    }
}

/// `prepare_immobile_space_for_save`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prepare_immobile_space_for_save(verbose: bool) {
    // SAFETY: the world is stopped for saving.
    unsafe {
        if verbose {
            libc::printf(c"[defragmenting immobile space... ".as_ptr());
        }
        defrag_immobile_space(verbose);

        let mut obj = crate::globals::FIXEDOBJ_SPACE_START as *mut Lispobj;
        let limit = fixedobj_free_pointer;
        while obj < limit {
            if other_immediate_lowtag_p(*obj) {
                assign_generation(obj, PSEUDO_STATIC_GENERATION as u8);
            }
            obj = obj.add(object_size(obj) as usize);
        }
        obj = crate::globals::TEXT_SPACE_START as *mut Lispobj;
        while obj < text_space_highwatermark {
            *obj &= !(BLOCK_HEADER_PREV_FREE_BIT as Lispobj);
            assign_generation(obj, PSEUDO_STATIC_GENERATION as u8);
            obj = obj.add(object_size(obj) as usize);
        }

        let mut codeblob_count: c_int = 0;
        let vector_nwords = compute_codeblob_offsets_nwords(&mut codeblob_count);
        let v: *mut u8;
        if read_only_space_free_pointer as usize > crate::globals::READ_ONLY_SPACE_START {
            v = read_only_space_free_pointer.cast();
            read_only_space_free_pointer = read_only_space_free_pointer
                .add(vector_nwords as usize);
            if read_only_space_free_pointer as usize > crate::globals::READ_ONLY_SPACE_END {
                lose(b"Didn't reserve enough R/O space?\0");
            }
        } else {
            let p = sb_gc_alloc_unboxed(vector_nwords as usize * N_WORD_BYTES);
            ensure_region_closed_unboxed();
            v = p;
            let vector_end = (v as *mut Lispobj).add(vector_nwords as usize);
            let aligned_end = (vector_end as usize + crate::genesis::BACKEND_PAGE_BYTES as usize - 1)
                & !(crate::genesis::BACKEND_PAGE_BYTES as usize - 1);
            core::ptr::write_bytes(
                vector_end as *mut u8,
                0,
                aligned_end - vector_end as usize,
            );
        }
        *v.cast::<Lispobj>() = SIMPLE_ARRAY_UNSIGNED_BYTE_32_WIDETAG as Lispobj;
        *v.add(OFFSET_VECTOR__LENGTH_).cast::<Lispobj>() = make_fixnum(codeblob_count as isize);
        set_static_symbol_value(
            crate::offsets::IMMOBILE_CODEBLOB_VECTOR_VALUE_OFFSET,
            make_lispobj(v, OTHER_POINTER_LOWTAG),
        );
        let mut data = v.add(OFFSET_VECTOR__DATA).cast::<u32>();
        obj = crate::globals::TEXT_SPACE_START as *mut Lispobj;
        while obj < text_space_highwatermark {
            *data = (obj as usize - crate::globals::TEXT_SPACE_START) as u32;
            data = data.add(1);
            obj = obj.add(object_size(obj) as usize);
        }
        let aligned_hwm = ((text_space_highwatermark as usize + IMMOBILE_CARD_BYTES as usize - 1)
            & !(IMMOBILE_CARD_BYTES as usize - 1)) as *mut Lispobj;
        if text_space_highwatermark < aligned_hwm {
            *text_space_highwatermark = make_filler_header(
                (aligned_hwm as usize - text_space_highwatermark as usize) / N_WORD_BYTES,
            );
            text_space_highwatermark = aligned_hwm;
        }
        if verbose {
            libc::printf(c"done]\n".as_ptr());
        }
    }
}

/// `search_immobile_space`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn search_immobile_space(pointer: *mut c_void) -> *mut Lispobj {
    // SAFETY: the heap is mapped.
    unsafe {
        if (pointer as usize) >= crate::globals::TEXT_SPACE_START
            && (pointer as usize) < text_space_highwatermark as usize
        {
            if PAGE_ATTRIBUTES_VALID == 0 {
                lose(b"Can't search\0");
            }
            return search_immobile_code(pointer.cast());
        }
        if (pointer as usize) >= crate::globals::FIXEDOBJ_SPACE_START
            && (pointer as usize) < fixedobj_free_pointer as usize
        {
            let page_index = find_fixedobj_page_index(pointer);
            let page_base = (pointer as usize) & !(IMMOBILE_CARD_BYTES as usize - 1);
            if PAGE_ATTRIBUTES_VALID != 0 && page_index >= 0 {
                let spacing = fixedobj_page_obj_align(page_index);
                if spacing == 0 {
                    return null_mut();
                }
                let index = (pointer as usize - page_base) / spacing as usize;
                let obj = (page_base + spacing as usize * index) as *mut Lispobj;
                let end = if !FIXEDOBJ_TEMPSPACE.start.is_null() {
                    (obj as *mut u8).add(spacing as usize)
                } else {
                    (obj as *mut u8).add(object_size(obj) as usize * N_WORD_BYTES)
                };
                if (pointer as usize) < end as usize {
                    return obj;
                }
            } else {
                return gc_search_space(page_base as *mut Lispobj, pointer);
            }
        }
        null_mut()
    }
}

unsafe fn tempspace_addr(address: *mut c_void) -> *mut Lispobj {
    // SAFETY: the address is in immobile space.
    unsafe {
        gc_assert(
            crate::support::immobile_space_p(address as Lispobj),
            b"tempspace address not immobile\0",
        );
        if find_fixedobj_page_index(address) >= 0 {
            if FIXEDOBJ_TEMPSPACE.n_bytes == 0 {
                return address.cast();
            }
            let byte_index = address as usize - crate::globals::FIXEDOBJ_SPACE_START;
            gc_assert(
                byte_index < FIXEDOBJ_TEMPSPACE.n_bytes as usize,
                b"fixed tempspace overflow\0",
            );
            FIXEDOBJ_TEMPSPACE.start.add(byte_index).cast()
        } else {
            let byte_index = address as usize - crate::globals::TEXT_SPACE_START;
            gc_assert(
                byte_index < TEXT_TEMPSPACE.n_bytes as usize,
                b"text tempspace overflow\0",
            );
            TEXT_TEMPSPACE.start.add(byte_index).cast()
        }
    }
}

unsafe fn copy_back(
    space_start: Lispobj,
    tempspace: *mut Tempspace,
    pfree: *mut *mut Lispobj,
) {
    // SAFETY: the tempspace holds the relocated space.
    unsafe {
        let old_free = *pfree;
        let old_usage = old_free as usize - space_start;
        let new_usage = (*tempspace).n_bytes as usize;
        core::ptr::copy_nonoverlapping((*tempspace).start, space_start as *mut u8, new_usage);
        let end = space_start + new_usage;
        if new_usage < old_usage {
            core::ptr::write_bytes(end as *mut u8, 0, old_usage - new_usage);
        }
        *pfree = end as *mut Lispobj;
    }
}

fn tempspace_p(addr: *mut u8) -> bool {
    // SAFETY: plain state.
    unsafe {
        (!FIXEDOBJ_TEMPSPACE.start.is_null()
            && addr >= FIXEDOBJ_TEMPSPACE.start
            && (addr as usize) < FIXEDOBJ_TEMPSPACE.start as usize + FIXEDOBJ_TEMPSPACE.n_bytes as usize)
            || (!TEXT_TEMPSPACE.start.is_null()
                && addr >= TEXT_TEMPSPACE.start
                && (addr as usize) < TEXT_TEMPSPACE.start as usize + TEXT_TEMPSPACE.n_bytes as usize)
    }
}

fn known_space_p(ptr: Lispobj) -> bool {
    // SAFETY: plain state.
    unsafe {
        find_dynamic_page_index(ptr as *mut c_void) >= 0
            || tempspace_p(ptr as *mut u8)
            || crate::support::immobile_space_p(ptr)
            || (crate::globals::STATIC_SPACE_START
                + crate::genesis::STATIC_SPACE_OBJECTS_OFFSET as usize
                <= ptr
                && ptr < crate::globals::STATIC_SPACE_START
                    + crate::genesis::STATIC_SPACE_SIZE as usize)
    }
}

fn forwardable_ptr_p(ptr: Lispobj) -> bool {
    // SAFETY: heap is live.
    unsafe {
        crate::support::is_lisp_pointer(ptr)
            && known_space_p(ptr)
            && forwarding_pointer_p(native_pointer(ptr))
    }
}

unsafe fn adjust_words(where_: *mut Lispobj, n_words: isize) {
    // SAFETY: the range is live.
    unsafe {
        let mut i = 0;
        while i < n_words {
            let ptr = *where_.add(i as usize);
            if forwardable_ptr_p(ptr) {
                *where_.add(i as usize) = forwarding_pointer_value(native_pointer(ptr));
            }
            i += 1;
        }
    }
}

unsafe fn adjust_closure_entrypoint(slot: *mut Lispobj) {
    // SAFETY: SLOT is a closure's fun word.
    unsafe {
        let raw = *slot;
        if asm_routines_start <= raw && raw < asm_routines_end {
            return;
        }
        let mut simple_fun = fun_taggedptr_from_self(raw);
        adjust_words(&mut simple_fun, 1);
        *slot = fun_self_from_taggedptr(simple_fun);
    }
}

unsafe fn fix_object_layout(obj: *mut Lispobj) -> *mut Lispobj {
    // SAFETY: OBJ is an instance.
    unsafe {
        gc_assert(instanceoid_widetag_p(widetag_of(obj.cast())), b"not an instance\0");
        let mut layout = instance_layout(obj.cast());
        if layout == 0 {
            return null_mut();
        }
        if forwarding_pointer_p(native_pointer(layout)) {
            layout = forwarding_pointer_value(native_pointer(layout));
            *(obj as *mut u8).add(4).cast::<u32>() = layout as u32;
        }
        let native_layout = tempspace_addr(native_pointer(layout) as *mut c_void);
        gc_assert(
            header_widetag(*native_layout) == INSTANCE_WIDETAG,
            b"layout is not an instance\0",
        );
        native_layout
    }
}

unsafe fn apply_absolute_fixups(fixups: Lispobj, code: *mut Lispobj) {
    // SAFETY: CODE is a code header and FIXUPS its packed stream.
    unsafe {
        let mut unpacker = core::mem::MaybeUninit::<crate::var_io::VarintUnpacker>::uninit();
        crate::var_io::varint_unpacker_init(unpacker.as_mut_ptr(), fixups);
        let unpacker = unpacker.as_mut_ptr();
        crate::var_io::skip_data_stream(unpacker);
        let instructions = code_text_start(code);
        let mut prev_loc: c_int = 0;
        let mut loc: c_int = 0;
        while crate::var_io::varint_unpack(unpacker, &mut loc) == 1 && loc != 0 {
            loc += prev_loc;
            prev_loc = loc;
            let fixup_where = instructions.add(loc as usize);
            let ptr = (fixup_where as *const u32).read_unaligned() as Lispobj;
            if crate::support::is_lisp_pointer(ptr) {
                let fixed = follow_fp(ptr);
                if fixed != ptr {
                    (fixup_where as *mut u32).write_unaligned(fixed as u32);
                }
                continue;
            }
            if find_fixedobj_page_index(ptr as *mut c_void) < 0 {
                lose(b"strange absolute fixup\0");
            }
            let header_addr = search_immobile_space(ptr as *mut c_void);
            gc_assert(!header_addr.is_null(), b"no header for absolute fixup\0");
            if !forwarding_pointer_p(header_addr.cast()) {
                continue;
            }
            let fpval = forwarding_pointer_value(header_addr.cast());
            let widetag = widetag_of(tempspace_addr(native_pointer(fpval) as *mut c_void).cast());
            if widetag != SYMBOL_WIDETAG {
                lose(b"Expected symbol in absolute fixup\0");
            }
            (fixup_where as *mut u32).write_unaligned(
                (ptr - header_addr as Lispobj + native_pointer(fpval) as Lispobj) as u32,
            );
        }
    }
}

unsafe fn adjust_linkage_cell(linkage_index: c_int) {
    // SAFETY: the linkage space is live.
    unsafe {
        if linkage_index == 0 {
            return;
        }
        let entrypoint = *linkage_space.add(linkage_index as usize);
        if entrypoint == 0 || find_dynamic_page_index(entrypoint as *mut c_void) >= 0 {
            return;
        }
        let base = (entrypoint - 2 * N_WORD_BYTES as Lispobj) as *mut Lispobj;
        gc_assert(forwarding_pointer_p(base.cast()), b"linkage base not forwarded\0");
        let fp = forwarding_pointer_value(base.cast());
        gc_assert(
            lowtag_of(fp) == FUN_POINTER_LOWTAG
                && widetag_of(tempspace_addr(native_pointer(fp) as *mut c_void).cast())
                    == crate::genesis::SIMPLE_FUN_WIDETAG,
            b"linkage target not a simple-fun\0",
        );
        *linkage_space.add(linkage_index as usize) = native_pointer(fp) as Lispobj + 2 * N_WORD_BYTES as Lispobj;
    }
}

fn fun_self_from_baseptr_typed(fun: *mut Lispobj) -> Lispobj {
    fun as Lispobj + 2 * N_WORD_BYTES as Lispobj
}

unsafe fn fixup_space(mut where_: *mut Lispobj, n_words: usize) {
    // SAFETY: the range is a heap space.
    unsafe {
        let end = where_.add(n_words);
        while where_ < end {
            gc_assert(!forwarding_pointer_p(where_.cast()), b"forwarding object in fixup\0");
            let header_word = *where_;
            if !is_header(header_word) {
                adjust_words(where_, 2);
                where_ = where_.add(2);
                continue;
            }
            let size = object_size(where_);
            match header_widetag(header_word) {
                INSTANCE_WIDETAG | FUNCALLABLE_INSTANCE_WIDETAG => {
                    let slots = where_.add(1);
                    let layout = fix_object_layout(where_);
                    if !layout.is_null() {
                        let (bits, nbits) = layout_bitmap(layout.cast());
                        let mut i = 0;
                        while i < size - 1 {
                            if bitmap_logbitp(i as usize, bits, nbits) {
                                adjust_words(slots.add(i as usize), 1);
                            }
                            i += 1;
                        }
                    }
                }
                CODE_HEADER_WIDETAG => {
                    let header_words = code_header_words(where_);
                    if header_words >= 2 {
                        adjust_words(where_.add(2), header_words as isize - 2);
                    }
                    let fixups = *where_.add(OFFSET_CODE__FIXUPS / N_WORD_BYTES);
                    apply_absolute_fixups(fixups, where_);
                }
                CLOSURE_WIDETAG => {
                    adjust_closure_entrypoint(where_.add(1));
                    adjust_words(where_.add(2), size - 2);
                }
                FDEFN_WIDETAG => {
                    adjust_words(where_.add(OFFSET_FDEFN__NAME / N_WORD_BYTES), 1);
                    adjust_words(where_.add(OFFSET_FDEFN__FUN / N_WORD_BYTES), 1);
                    let idx = fdefn_linkage_index(where_.cast());
                    adjust_linkage_cell(idx);
                }
                SYMBOL_WIDETAG => {
                    adjust_words(where_.add(OFFSET_SYMBOL__VALUE / N_WORD_BYTES), 1);
                    adjust_words(where_.add(OFFSET_SYMBOL__FDEFN / N_WORD_BYTES), 1);
                    let idx = symbol_linkage_index(where_.cast());
                    adjust_linkage_cell(idx);
                }
                SIMPLE_VECTOR_WIDETAG
                    if (header_word & ((2 as Lispobj) << crate::genesis::ARRAY_FLAGS_POSITION))
                        != 0 =>
                {
                    let data = where_.add(2);
                    let hwm = fixnum_value(*data) as usize;
                    let mut needs_rehash = false;
                    let mut i = 1usize;
                    while i <= hwm {
                        let p = *data.add(2 * i);
                        if forwardable_ptr_p(p) {
                            *data.add(2 * i) = forwarding_pointer_value(native_pointer(p));
                            needs_rehash = true;
                        }
                        let p = *data.add(2 * i + 1);
                        if forwardable_ptr_p(p) {
                            *data.add(2 * i + 1) = forwarding_pointer_value(native_pointer(p));
                        }
                        i += 1;
                    }
                    if needs_rehash {
                        *data.add(1) |= make_fixnum(1);
                    }
                }
                SIMPLE_VECTOR_WIDETAG
                | SIMPLE_ARRAY_WIDETAG
                | COMPLEX_BASE_STRING_WIDETAG
                | COMPLEX_BIT_VECTOR_WIDETAG
                | COMPLEX_CHARACTER_STRING_WIDETAG
                | COMPLEX_VECTOR_WIDETAG
                | COMPLEX_ARRAY_WIDETAG
                | VALUE_CELL_WIDETAG
                | WEAK_POINTER_WIDETAG
                | RATIO_WIDETAG
                | COMPLEX_RATIONAL_WIDETAG => {
                    adjust_words(where_.add(1), size - 1);
                }
                _ => {
                    if !crate::support::leaf_obj_widetag_p(header_widetag(header_word)) {
                        lose(b"Unhandled widetag in fixup_space\0");
                    }
                }
            }
            where_ = where_.add(size as usize);
        }
    }
}

unsafe fn get_load_address(old: *mut Lispobj) -> *mut Lispobj {
    // SAFETY: OLD is an old-space object header.
    unsafe {
        if forwarding_pointer_p(old.cast()) {
            return native_pointer(forwarding_pointer_value(old.cast())).cast_mut().cast();
        }
        gc_assert(widetag_of(old.cast()) == FILLER_WIDETAG, b"not forwarded or filler\0");
        null_mut()
    }
}

fn lowtag_for_widetag(widetag: u32) -> u32 {
    // SAFETY: plain table.
    unsafe { widetag_lowtag[widetag as usize] as u32 & LOWTAG_MASK }
}

fn symbol_package_id(symbol: *const c_void) -> u16 {
    // SAFETY: SYMBOL points at a symbol.
    unsafe {
        (symbol as *const u8)
            .add(SYMBOL_PACKAGE_ID_OFFSET)
            .cast::<u16>()
            .read_unaligned()
    }
}

unsafe fn symbol_schar(v: *const c_void, index: isize) -> u8 {
    // SAFETY: V points at a simple-base-string.
    unsafe { *(v as *const u8).add(OFFSET_VECTOR__DATA + index as usize) }
}

unsafe fn classify_symbol(obj: *mut Lispobj) -> c_int {
    // SAFETY: OBJ is a symbol.
    unsafe {
        if symbol_package_id(obj.cast()) as u32 == PACKAGE_ID_NONE {
            return 0;
        }
        if symbol_package_id(obj.cast()) as u32 == PACKAGE_ID_KEYWORD {
            return 1;
        }
        let name = *obj.add(OFFSET_SYMBOL__NAME / N_WORD_BYTES);
        let name = native_pointer(name);
        let len = (*name.add(OFFSET_VECTOR__LENGTH_).cast::<Lispobj>() as isize)
            >> N_FIXNUM_TAG_BITS;
        if len >= 2 && symbol_schar(name.cast(), 0) == b'*'
            && symbol_schar(name.cast(), len - 1) == b'*'
        {
            return 2;
        }
        3
    }
}

fn calc_n_fixedobj_pages(n_objects: c_int, words_per_object: c_int) -> c_int {
    let words_per_object = (words_per_object + 1) & !1;
    let objects_per_page = WORDS_PER_PAGE as c_int / words_per_object;
    (n_objects + objects_per_page - 1) / objects_per_page
}

unsafe fn place_fixedobj(
    obj: *mut Lispobj,
    size_in_bytes: c_int,
    alloc_ptrs: *mut *mut u8,
    symbol_alloc_ptrs: *mut *mut u8,
) {
    // SAFETY: the object is being copied into the tempspace.
    unsafe {
        let word = *obj;
        let widetag = header_widetag(word);
        let alloc_ptr: *mut *mut u8 = if widetag == SYMBOL_WIDETAG {
            symbol_alloc_ptrs.add(classify_symbol(obj) as usize)
        } else {
            alloc_ptrs.add((widetag >> 2) as usize)
        };
        let mut new = *alloc_ptr;
        let page_end = ((new as usize & !(IMMOBILE_CARD_BYTES as usize - 1))
            + IMMOBILE_CARD_BYTES as usize) as *mut u8;
        let space_avail = (page_end as isize - new as isize) - size_in_bytes as isize;
        if space_avail < 0 {
            new = page_end;
        }
        gc_assert(*tempspace_addr(new.cast()) == 0, b"clobbering fixedobj tempspace\0");
        core::ptr::copy_nonoverlapping(obj, tempspace_addr(new.cast()), size_in_bytes as usize / N_WORD_BYTES);
        set_forwarding_pointer(obj, make_lispobj(new, lowtag_for_widetag(widetag)));
        *alloc_ptr = new.add(size_in_bytes as usize);
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SizeClass {
    alloc_ptr: *mut u8,
    count: c_int,
}

fn layout_size_class_nwords(index: c_int) -> c_int {
    8 + 2 * index
}

fn nwords_to_layout_size_class(nwords: u32) -> c_int {
    let index = if nwords <= 8 { 0 } else { (nwords - 8) / 2 };
    if index >= MAX_LAYOUT_DEFRAG_SIZE_CLASSES as u32 {
        lose(b"Oversized layout: can't defragment\0");
    }
    index as c_int
}

unsafe fn place_layout(
    obj: *mut Lispobj,
    size_classes: *mut SizeClass,
    alloc_ptr: *mut *mut u8,
    alloc_ptr_limit: *mut u8,
) {
    // SAFETY: OBJ is a layout being defragmented.
    unsafe {
        let nwords = 1 + (crate::support::instance_length(*obj) | 1);
        let class_index = nwords_to_layout_size_class(nwords as u32);
        let class = size_classes.add(class_index as usize);
        if (*class).count == 0 {
            gc_assert(*alloc_ptr <= alloc_ptr_limit, b"layout alloc overflow\0");
            (*class).alloc_ptr = *alloc_ptr;
            (*class).count = (IMMOBILE_CARD_BYTES >> WORD_SHIFT) as c_int / nwords as c_int;
            *alloc_ptr = (*alloc_ptr).add(IMMOBILE_CARD_BYTES as usize);
        } else {
            gc_assert(!(*class).alloc_ptr.is_null(), b"null layout class\0");
            gc_assert((*class).count > 0, b"empty layout class\0");
        }
        (*class).count -= 1;
        let new = (*class).alloc_ptr;
        gc_assert(*tempspace_addr(new.cast()) == 0, b"clobbering layout tempspace\0");
        core::ptr::copy_nonoverlapping(obj, tempspace_addr(new.cast()).cast(), nwords as usize);
        set_forwarding_pointer(obj, make_lispobj(new, INSTANCE_POINTER_LOWTAG));
        (*class).alloc_ptr =
            new.add((layout_size_class_nwords(class_index) as usize) << WORD_SHIFT);
    }
}

unsafe fn defrag_immobile_space(verbose: bool) {
    // SAFETY: the world is stopped and saving.
    unsafe {
        let components = code_component_order;
        let mut obj_type_histo = [0 as c_int; 64];
        let mut sym_kind_histo = [(0 as c_int, 0 as c_int); N_SYMBOL_KINDS];
        let mut layout_size_class = [SizeClass { alloc_ptr: null_mut(), count: 0 };
            MAX_LAYOUT_DEFRAG_SIZE_CLASSES];

        let defrag_base = crate::globals::FIXEDOBJ_SPACE_START as *mut u8;
        let mut page_index = find_fixedobj_page_index(defrag_base.cast());
        let max_used_fixedobj_page = calc_max_used_fixedobj_page();
        while page_index <= max_used_fixedobj_page {
            let spacing = fixedobj_page_obj_align(page_index);
            if spacing != 0 {
                let mut obj = fixedobj_page_address(page_index).cast::<Lispobj>();
                let limit = compute_fixedobj_limit(fixedobj_page_address(page_index), spacing);
                loop {
                    let word = *obj;
                    if !fixnump(word) {
                        let widetag = header_widetag(word);
                        let size = sizetab[widetag as usize].unwrap()(obj) as c_int;
                        obj_type_histo[(widetag / 4) as usize] += 1;
                        if widetag == SYMBOL_WIDETAG {
                            let kind = classify_symbol(obj) as usize;
                            sym_kind_histo[kind].1 += 1;
                            if sym_kind_histo[kind].0 == 0 {
                                sym_kind_histo[kind].0 = size;
                            }
                            gc_assert(sym_kind_histo[kind].0 == size, b"symbol size differs\0");
                        } else if widetag == INSTANCE_WIDETAG {
                            gc_assert(
                                layoutp(make_lispobj(obj.cast(), INSTANCE_POINTER_LOWTAG)),
                                b"not a layout on fixedobj page\0",
                            );
                            let class_index = nwords_to_layout_size_class(size as u32);
                            layout_size_class[class_index as usize].count += 1;
                        } else {
                            lose(b"Unexpected header on fixedobj page\0");
                        }
                    }
                    obj = (obj as *mut u8).add(spacing as usize).cast();
                    if obj > limit {
                        break;
                    }
                }
            }
            page_index += 1;
        }

        let mut n_layout_pages = 0;
        let mut class_index = 0;
        while class_index < MAX_LAYOUT_DEFRAG_SIZE_CLASSES {
            let count = layout_size_class[class_index].count;
            n_layout_pages += calc_n_fixedobj_pages(count, layout_size_class_nwords(class_index as c_int));
            layout_size_class[class_index].count = 0;
            class_index += 1;
        }

        let mut layout_alloc_ptr = defrag_base;
        let mut symbol_alloc_ptrs = [null_mut::<u8>(); N_SYMBOL_KINDS + 1];
        symbol_alloc_ptrs[0] = layout_alloc_ptr.add(n_layout_pages as usize * IMMOBILE_CARD_BYTES as usize);
        let mut i = 0;
        while i < N_SYMBOL_KINDS {
            symbol_alloc_ptrs[i + 1] = symbol_alloc_ptrs[i].add(
                calc_n_fixedobj_pages(sym_kind_histo[i].1, sym_kind_histo[i].0) as usize
                    * IMMOBILE_CARD_BYTES as usize,
            );
            i += 1;
        }
        FIXEDOBJ_TEMPSPACE.n_bytes =
            symbol_alloc_ptrs[N_SYMBOL_KINDS] as c_long
                - crate::globals::FIXEDOBJ_SPACE_START as c_long;
        FIXEDOBJ_TEMPSPACE.start =
            libc::calloc(FIXEDOBJ_TEMPSPACE.n_bytes as usize, 1).cast();
        core::ptr::copy_nonoverlapping(
            crate::globals::FIXEDOBJ_SPACE_START as *const u8,
            FIXEDOBJ_TEMPSPACE.start,
            defrag_base as usize - crate::globals::FIXEDOBJ_SPACE_START,
        );

        let mut n_code_components = 0;
        let mut n_code_bytes = 0usize;
        if !components.is_null() {
            let mut i = 0;
            while *components.add(i * 2) != 0 {
                let addr = (*components.add(i * 2) - OTHER_POINTER_LOWTAG as Lispobj)
                    as *mut Lispobj;
                let widetag = widetag_of(addr.cast());
                gc_assert(
                    widetag == CODE_HEADER_WIDETAG || widetag == FILLER_WIDETAG,
                    b"bad code component\0",
                );
                let mut new_vaddr: Lispobj = 0;
                if widetag == CODE_HEADER_WIDETAG {
                    n_code_components += 1;
                    new_vaddr = crate::globals::TEXT_SPACE_START + n_code_bytes;
                    n_code_bytes += (sizetab[widetag as usize].unwrap()(addr) as usize) << WORD_SHIFT;
                }
                *components.add(i * 2 + 1) = new_vaddr;
                i += 1;
            }
        }
        TEXT_TEMPSPACE.n_bytes = n_code_bytes as c_long;
        TEXT_TEMPSPACE.start = libc::calloc(n_code_bytes, 1).cast();

        if verbose {
            libc::printf(
                c"(inst,code,sym)=%d+%d+%d... ".as_ptr(),
                obj_type_histo[(INSTANCE_WIDETAG / 4) as usize],
                obj_type_histo[(CODE_HEADER_WIDETAG / 4) as usize] + n_code_components,
                obj_type_histo[(SYMBOL_WIDETAG / 4) as usize],
            );
        }

        if !components.is_null() {
            let mut i = 0;
            while *components.add(i * 2) != 0 {
                let new_vaddr = *components.add(i * 2 + 1);
                if new_vaddr != 0 {
                    let addr = (*components.add(i * 2) - OTHER_POINTER_LOWTAG as Lispobj)
                        as *mut Lispobj;
                    gc_assert(widetag_of(addr.cast()) == CODE_HEADER_WIDETAG, b"not code\0");
                    let copy = tempspace_addr(new_vaddr as *mut c_void);
                    core::ptr::copy_nonoverlapping(
                        addr,
                        copy,
                        object_size(addr) as usize,
                    );
                    let displacement = new_vaddr as isize - addr as isize;
                    let code_words = code_total_nwords(addr);
                    let fun_table = code_fun_table(addr);
                    let trailer = *(addr as *const u8)
                        .add(code_words * N_WORD_BYTES - 2)
                        .cast::<u16>();
                    if trailer != 0 {
                        let nfuns = ((*(fun_table as *const u16)) >> 5) as usize;
                        let insts = code_text_start(addr);
                        let offsets = fun_table.sub(1);
                        let mut index = 0usize;
                        while index < nfuns {
                            let fun = insts.add(*offsets.sub(index) as usize).cast::<Lispobj>();
                            let new_fun = (fun as *mut u8).offset(displacement).cast::<Lispobj>();
                            *tempspace_addr(new_fun.cast()).add(1) =
                                fun_self_from_baseptr_typed(new_fun);
                            set_forwarding_pointer(
                                fun,
                                make_lispobj(new_fun.cast(), FUN_POINTER_LOWTAG),
                            );
                            index += 1;
                        }
                    }
                    let jump_table = code_jumptable_start(
                        tempspace_addr(new_vaddr as *mut c_void),
                    );
                    if !jump_table.is_null() {
                        let count = *jump_table & 0x3fff;
                        let mut j = 1usize;
                        while j < count {
                            if *jump_table.add(j) != 0 {
                                *jump_table.add(j) = (*jump_table.add(j) as isize)
                                    .wrapping_add(displacement) as Lispobj;
                            }
                            j += 1;
                        }
                    }
                    set_forwarding_pointer(
                        addr,
                        make_lispobj(new_vaddr as *const u8, OTHER_POINTER_LOWTAG),
                    );
                }
                i += 1;
            }
        }

        let mut alloc_ptrs = [null_mut::<u8>(); 64];
        alloc_ptrs[(INSTANCE_WIDETAG / 4) as usize] = layout_alloc_ptr;
        page_index = find_fixedobj_page_index(defrag_base.cast());
        while page_index <= max_used_fixedobj_page {
            let spacing = fixedobj_page_obj_align(page_index);
            if spacing != 0 {
                let mut obj = fixedobj_page_address(page_index).cast::<Lispobj>();
                let limit = compute_fixedobj_limit(fixedobj_page_address(page_index), spacing);
                loop {
                    if !fixnump(*obj) {
                        if widetag_of(obj.cast()) == INSTANCE_WIDETAG {
                            place_layout(
                                obj,
                                layout_size_class.as_mut_ptr(),
                                &mut layout_alloc_ptr,
                                symbol_alloc_ptrs[0],
                            );
                        } else {
                            place_fixedobj(
                                obj,
                                spacing,
                                alloc_ptrs.as_mut_ptr(),
                                symbol_alloc_ptrs.as_mut_ptr(),
                            );
                        }
                    }
                    obj = (obj as *mut u8).add(spacing as usize).cast();
                    if obj > limit {
                        break;
                    }
                }
            }
            page_index += 1;
        }

        if !immobile_space_reloc_index.is_null() {
            let mut i = 0usize;
            while *immobile_space_reloc_index.add(i * 2) != 0 {
                let code =
                    *immobile_space_reloc_index.add(i * 2) - OTHER_POINTER_LOWTAG as Lispobj;
                let load_addr = if code >= crate::globals::READ_ONLY_SPACE_START
                    && code < crate::globals::READ_ONLY_SPACE_END
                {
                    code
                } else {
                    get_load_address(code as *mut Lispobj) as Lispobj
                };
                if load_addr != 0 {
                    let mut reloc_index =
                        *immobile_space_reloc_index.add(i * 2 + 1);
                    let end_reloc_index =
                        *immobile_space_reloc_index.add(i * 2 + 3);
                    while reloc_index < end_reloc_index {
                        let offset = *immobile_space_relocs.add(reloc_index);
                        let inst_addr = (code as *mut u8).add(offset);
                        let mut target_adjust: Lispobj = 0;
                        let target = *immobile_space_relocs.add(reloc_index + 1);
                        if target != 0 {
                            let npobj = native_pointer(target) as *mut Lispobj;
                            if forwarding_pointer_p(npobj.cast()) {
                                target_adjust = forwarding_pointer_value(npobj.cast())
                                    .wrapping_sub(target);
                            }
                        }
                        let fixup_loc = if crate::support::immobile_space_p(inst_addr as Lispobj) {
                            tempspace_addr((inst_addr as isize - code as isize
                                + load_addr as isize) as *mut c_void) as *mut u8
                        } else {
                            inst_addr
                        };
                        let old = (fixup_loc as *const u32).read_unaligned() as Lispobj;
                        (fixup_loc as *mut u32).write_unaligned(
                            old.wrapping_add(target_adjust)
                                .wrapping_add(code.wrapping_sub(load_addr)) as u32,
                        );
                        reloc_index += 2;
                    }
                }
                i += 1;
            }
            libc::free(immobile_space_relocs.cast());
            libc::free(immobile_space_reloc_index.cast());
        }

        fixup_space(
            (crate::globals::STATIC_SPACE_START
                + crate::genesis::STATIC_SPACE_OBJECTS_OFFSET as usize)
                as *mut Lispobj,
            (static_space_free_pointer as usize
                - (crate::globals::STATIC_SPACE_START
                    + crate::genesis::STATIC_SPACE_OBJECTS_OFFSET as usize))
                >> WORD_SHIFT,
        );
        fixup_space(
            FIXEDOBJ_TEMPSPACE.start.cast(),
            FIXEDOBJ_TEMPSPACE.n_bytes as usize >> WORD_SHIFT,
        );
        fixup_space(
            TEXT_TEMPSPACE.start.cast(),
            TEXT_TEMPSPACE.n_bytes as usize >> WORD_SHIFT,
        );
        fixup_space(
            crate::globals::DYNAMIC_SPACE_START as *mut Lispobj,
            (dynamic_space_highwatermark() as usize - crate::globals::DYNAMIC_SPACE_START)
                >> WORD_SHIFT,
        );

        copy_back(
            crate::globals::FIXEDOBJ_SPACE_START as Lispobj,
            addr_of_mut!(FIXEDOBJ_TEMPSPACE),
            addr_of_mut!(fixedobj_free_pointer),
        );
        copy_back(
            crate::globals::TEXT_SPACE_START as Lispobj,
            addr_of_mut!(TEXT_TEMPSPACE),
            addr_of_mut!(text_space_highwatermark),
        );
        libc::free(components.cast());

        PAGE_ATTRIBUTES_VALID = 0;
        libc::free(FIXEDOBJ_TEMPSPACE.start.cast());
        libc::free(TEXT_TEMPSPACE.start.cast());
        FIXEDOBJ_TEMPSPACE.start = null_mut();
        TEXT_TEMPSPACE.start = null_mut();
    }
}

/// `dump_immobile_fixedobjs`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dump_immobile_fixedobjs(
    mut where_: *mut Lispobj,
    end: *mut Lispobj,
    f: *mut libc::FILE,
) {
    debug_assert!(!where_.is_null() && !end.is_null() && !f.is_null(), "dump arguments must be non-null");
    debug_assert!(where_ as usize <= end as usize, "dump range must be ordered");

    // SAFETY: the range is fixedobj space.
    unsafe {
        let mut prev_page_base = 0usize;
        while where_ < end {
            let aligned = where_ as usize & !(IMMOBILE_CARD_BYTES as usize - 1);
            if aligned != prev_page_base {
                let page = find_fixedobj_page_index(where_.cast());
                libc::fprintf(
                    f,
                    c"page @ %p: gens=%x free=%x%s\n".as_ptr(),
                    aligned as *mut c_void,
                    (*fixedobj_page(page)).gens() as u32,
                    (*fixedobj_page(page)).free_index as u32,
                    if (*fixedobj_page(page)).flags() & 0x80 != 0 {
                        c" WP".as_ptr()
                    } else {
                        c"".as_ptr()
                    },
                );
                prev_page_base = aligned;
            }
            libc::fprintf(f, c"%lx: %lx\n".as_ptr(), where_ as usize, *where_);
            where_ = where_.add(object_size(where_) as usize);
        }
    }
}

/// `dump_immobile_text`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dump_immobile_text(
    mut where_: *mut Lispobj,
    end: *mut Lispobj,
    f: *mut libc::FILE,
) {
    debug_assert!(!where_.is_null() && !end.is_null() && !f.is_null(), "dump arguments must be non-null");
    debug_assert!(where_ as usize <= end as usize, "dump range must be ordered");

    // SAFETY: the range is text space.
    unsafe {
        let mut prevpage = -1;
        while where_ < end {
            let page = find_text_page_index(where_.cast());
            if page != prevpage {
                libc::fprintf(
                    f,
                    c"page %d @ %p ss=%p%s\n".as_ptr(),
                    page,
                    text_page_address(page),
                    text_page_scan_start(page),
                    if text_page_touched(page) { c"" } else { c" WP" }.as_ptr(),
                );
                prevpage = page;
            }
            libc::fprintf(f, c"%p: %lx\n".as_ptr(), where_, *where_);
            where_ = where_.add(object_size(where_) as usize);
        }
    }
}

/// `expropriate_memory_from_tlsf`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn expropriate_memory_from_tlsf(amount: usize) -> *mut c_void {
    // SAFETY: TLSF is initialized.
    unsafe {
        let end = (crate::globals::TEXT_SPACE_START + text_space_size as usize) as *mut c_void;
        tlsf_pool_shrink(tlsf_control, end, amount)
    }
}

/// `layout_slot_set`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn layout_slot_set(layout: Lispobj, newval: Lispobj, slot: c_int) {
    debug_assert_ne!(layout, 0, "layout must be non-null");
    debug_assert!(slot >= 0, "slot index must be non-negative");

    // SAFETY: LAYOUT is a layout instance.
    unsafe {
        let i = layout - INSTANCE_POINTER_LOWTAG as Lispobj;
        let page = find_fixedobj_page_index(i as *mut c_void);
        set_wp_flag(page, WRITE_PROTECT_CLEARED);
        *((i as *mut u8).add(8 + slot as usize * N_WORD_BYTES) as *mut Lispobj) = newval;
    }
}

/// `layout_slot_cas`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn layout_slot_cas(
    layout: Lispobj,
    old: Lispobj,
    new: Lispobj,
    slot: c_int,
) -> Lispobj {
    debug_assert_ne!(layout, 0, "layout must be non-null");
    debug_assert!(slot >= 0, "slot index must be non-negative");

    // SAFETY: LAYOUT is a layout instance.
    unsafe {
        let i = layout - INSTANCE_POINTER_LOWTAG as Lispobj;
        let page = find_fixedobj_page_index(i as *mut c_void);
        set_wp_flag(page, WRITE_PROTECT_CLEARED);
        let ptr = (i as *mut u8).add(8 + slot as usize * N_WORD_BYTES) as *mut u64;
        AtomicU64::from_ptr(ptr)
            .compare_exchange(old as u64, new as u64, Ordering::SeqCst, Ordering::SeqCst)
            .unwrap_or_else(|v| v) as Lispobj
    }
}
