//! coreparse.c: reading a core file back into a running runtime.
//!
//! The core was written by save.c (now rs/src/save.rs): header entries, then
//! each space's bytes, the linkage table, and the page table.  Getting it
//! back is: map each space where_ the core wants it (or relocate everything
//! if not), copy the bytes in, adjust every pointer whose space moved,
//! rebuild the page table and card marks, and set up the TLS map.
//!
//! The ELF flavour: an executable with an embedded core declares
//! lisp_code_start/end, and those spaces are not copied at all.

#![cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_immobile_space
))]

use core::ffi::{c_char, c_int, c_void};

use crate::genesis::{
    CODE_HEADER_WIDETAG, COMPLEX_ARRAY_WIDETAG, COMPLEX_BASE_STRING_WIDETAG,
    COMPLEX_BIT_VECTOR_WIDETAG, COMPLEX_RATIONAL_WIDETAG, COMPLEX_VECTOR_WIDETAG,
    FDEFN_WIDETAG, FIXEDOBJ_SPACE_SIZE, FUNCALLABLE_INSTANCE_WIDETAG,
    CLOSURE_WIDETAG, GC_STRATEGY_ID, GENCGC_PAGE_BYTES, GENCGC_PAGE_SHIFT, INSTANCE_WIDETAG,
    LOWTAG_MASK,
    OTHER_IMMEDIATE_0_LOWTAG,
    OTHER_POINTER_LOWTAG, RATIO_WIDETAG, SAP_WIDETAG, SIMPLE_ARRAY_UNSIGNED_BYTE_64_WIDETAG,
    SIMPLE_ARRAY_WIDETAG, SIMPLE_FUN_WIDETAG, SIMPLE_VECTOR_WIDETAG, STATIC_SPACE_OBJECTS_OFFSET,
    STATIC_SPACE_SIZE, SYMBOL_WIDETAG, VALUE_CELL_WIDETAG, WEAK_POINTER_WIDETAG, WIDETAG_MASK,
};
use crate::offsets::{
    FREE_TLS_INDEX_OFFSET, OFFSET_CODE__BOXED_SIZE,
    OFFSET_CODE__DEBUG_INFO, OFFSET_CODE__FIXUPS, OFFSET_CONS__CAR,
    OFFSET_CONS__CDR, OFFSET_FDEFN__FUN, OFFSET_FDEFN__NAME,
    OFFSET_GENERATION__BYTES_ALLOCATED, OFFSET_GENERATION__BYTES_CONSED_BETWEEN_GC,
    OFFSET_GENERATION__CUM_SUM_BYTES_ALLOCATED, OFFSET_GENERATION__GC_TRIGGER,
    OFFSET_GENERATION__MINIMUM_AGE_BEFORE_GC, OFFSET_GENERATION__NUMBER_OF_GCS_BEFORE_PROMOTION,
    OFFSET_GENERATION__NUM_GC, OFFSET_PAGE__GEN, OFFSET_PAGE__SCAN_START_OFFSET_,
    OFFSET_PAGE__TYPE, OFFSET_PAGE__WORDS_USED, OFFSET_SIMPLE_FUN__INSTS, OFFSET_SIMPLE_FUN__SELF,
    OFFSET_HASH_TABLE__PAIRS, OFFSET_SYMBOL__FDEFN, OFFSET_SYMBOL__HASH, OFFSET_SYMBOL__INFO,
    OFFSET_SYMBOL__NAME,
    OFFSET_SYMBOL__VALUE, OFFSET_VECTOR__DATA, OFFSET_VECTOR__LENGTH_,
    LINKAGE_NAME_MAP_OFFSET, NIL_SYMBOL_SLOTS_END_OFFSET, NIL_SYMBOL_SLOTS_OFFSET,
    PAGE_WORDS_USED_MASK, RUNTIME_OPTIONS_MAGIC, RUNTIME_OPTIONS_WORDS, SIZEOF_ALLOC_REGION,
    SIZEOF_COREFILE_PTE,
    SIZEOF_GENERATION, SIZEOF_INITFUNCTIONS, SIZEOF_PAGE, SYMBOL_TLS_INDEX_OFFSET,
    T_SYMBOL_SLOTS_END_OFFSET, T_SYMBOL_SLOTS_OFFSET, TLS_SYMBOL_MAP_OFFSET,
};
use crate::os_common::{checked_malloc, os_protect, os_vm_page_size};
use crate::support::{
    Lispobj, bitmap_logbitp, fixnum_value, gc_assert, header_widetag, instance_layout,
    is_lisp_pointer, layout_bitmap, layout_object, leaf_obj_widetag_p, lose, lose_int,
    lose_size, native_pointer, next_object, nil, object_size, widetag_of,
};

/// The alignment editcore pads an ELF core's text to, exactly as the C's
/// literal 4096.
const ELF_CORE_ALIGNMENT: usize = 4096;

/// MAX_CORE_SPACE_ID + 1, the space table's size.
const N_SPACES: usize = 8;
/// The first linkage cell that holds a function rather than nothing.
const FIRST_USABLE_LINKAGE_ELT: usize = 1;
unsafe extern "C" {
    fn sb_lisp_code_in_elf() -> c_int;
    fn sb_alien_linkage_values() -> *mut Lispobj;
    fn sb_lisp_code_start() -> *mut Lispobj;
    fn sb_lisp_jit_code() -> *mut Lispobj;
    fn sb_lisp_code_end() -> *mut Lispobj;
    static build_id: c_char;

    fn coreparse_alloc_space(
        space_id: c_int,
        attr: c_int,
        addr: *mut c_void,
        size: usize,
    ) -> *mut c_void;
    fn varint_unpacker_init(unpacker: *mut crate::var_io::VarintUnpacker, integer: usize);
    fn varint_unpack(unpacker: *mut crate::var_io::VarintUnpacker, result: *mut c_int) -> c_int;
    fn skip_data_stream(unpacker: *mut crate::var_io::VarintUnpacker);
    fn decode_fdefn_rawfun(fdefn: *mut c_void) -> Lispobj;
    fn symbol_name(symbol: *mut Lispobj) -> *mut u8;

    fn gc_common_init();
    fn immobile_space_coreparse(fixedobj_len: usize, text_len: usize);
    fn tune_asm_routines_for_microarch();
    fn gcbarrier_patch_code(where_: *mut c_void, nbits: c_int);
    fn print_generation_stats();

    static widetag_lowtag: [u8; 256];
    static mut page_table: *mut u8;
    static mut page_table_pages: c_int;
    static mut next_free_page: c_int;
    static mut bytes_allocated: usize;
    static mut bytes_consed_between_gcs: usize;
    static mut dynamic_space_size: usize;
    static mut gc_card_table_nbits: c_int;
    static mut gc_card_table_mask: usize;
    static mut gc_card_mark: *mut c_void;
    static mut gc_page_pins: *mut u8;
    static mut generations: [u8; 0];
    static mut gc_alloc_region: [u8; 0];
    static mut static_space_free_pointer: *mut Lispobj;
    static mut read_only_space_free_pointer: *mut Lispobj;
    static mut fixedobj_free_pointer: *mut Lispobj;
    static mut text_space_highwatermark: *mut Lispobj;
    static mut static_space_trailer_start: *mut Lispobj;
    static mut asm_routines_start: *mut Lispobj;
    static mut asm_routines_end: *mut Lispobj;
    static mut text_space_size: u32;
    static mut immobile_space_lower_bound: usize;
    static mut immobile_space_max_offset: usize;
    static mut immobile_range_1_max_offset: usize;
    static mut immobile_range_2_min_offset: usize;
    static mut STATIC_SPACE_START: usize;
    static mut FIXEDOBJ_SPACE_START: usize;
    static mut DYNAMIC_SPACE_START: usize;
    static mut READ_ONLY_SPACE_START: usize;
    static mut READ_ONLY_SPACE_END: usize;
    static mut TEXT_SPACE_START: usize;
}

/// The linkage table, its length, and the count the core wanted; save.rs and
/// os_common.rs read them.
#[unsafe(no_mangle)]
pub static mut linkage_space: *mut Lispobj = core::ptr::null_mut();
#[unsafe(no_mangle)]
pub static mut linkage_table_count: c_int = 0;
/// The count as the core wanted it, before relocation emptied any cells.
#[allow(non_upper_case_globals)]
#[unsafe(no_mangle)]
pub static mut initial_linkage_table_count: c_int = 0;

/// The TLS index to symbol map, and where_ its indices start.
#[unsafe(no_mangle)]
pub static mut tlsindex_to_symbol_map: *mut Lispobj = core::ptr::null_mut();
#[unsafe(no_mangle)]
pub static mut tls_map_starting_offset: c_int = 0;

/// `search_for_embedded_core`: find a core in an executable - at its start,
/// appended at the end, or in an ELF section.  Returns the offset, or -1.
///
/// # Safety
///
/// FILENAME must be a readable file; MEMSIZE_OPTIONS may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn search_for_embedded_core(
    filename: *mut c_char,
    memsize_options: *mut crate::runtime::MemSizeOptions,
) -> i64 {
    // SAFETY: per the contract.
    unsafe {
        let mut header: Lispobj = 0;
        let lispobj_size = core::mem::size_of::<Lispobj>();
        let fd = libc::open(filename, 0);
        if fd < 0 {
            return -1;
        }
        if libc::read(fd, (&mut header) as *mut Lispobj as *mut c_void, lispobj_size)
            == lispobj_size as isize
            && header == 0x5342_434c
        {
            libc::close(fd);
            return 0;
        }
        let mut core_start: i64 = -1;
        'lose: {
            if libc::lseek(fd, -(lispobj_size as i64), libc::SEEK_END) < 0
                || libc::read(fd, (&mut header) as *mut Lispobj as *mut c_void, lispobj_size)
                    != lispobj_size as isize
            {
                break 'lose;
            }
            if header == 0x5342_434c {
                if libc::lseek(
                    fd,
                    -((lispobj_size + 8) as i64),
                    libc::SEEK_END,
                ) < 0
                    || libc::read(
                        fd,
                        (&mut core_start) as *mut i64 as *mut c_void,
                        8,
                    ) != 8
                {
                    break 'lose;
                }
                if libc::lseek(fd, core_start, libc::SEEK_SET) != core_start
                    || libc::read(fd, (&mut header) as *mut Lispobj as *mut c_void, lispobj_size)
                        != lispobj_size as isize
                    || header != 0x5342_434c
                {
                    core_start = -1;
                }
            }
            if core_start < 0 && !memsize_options.is_null() {
                core_start = crate::elfcore::search_for_elf_core(fd);
                if core_start == 0
                    || libc::lseek(fd, core_start, libc::SEEK_SET) != core_start
                    || libc::read(fd, (&mut header) as *mut Lispobj as *mut c_void, lispobj_size)
                        != lispobj_size as isize
                    || header != 0x5342_434c
                {
                    core_start = -1;
                }
            }
            if core_start > 0 && !memsize_options.is_null() {
                let mut optarray = [0i64; RUNTIME_OPTIONS_WORDS];
                if libc::read(
                    fd,
                    optarray.as_mut_ptr().cast(),
                    core::mem::size_of_val(&optarray),
                ) == core::mem::size_of_val(&optarray) as isize
                    && optarray[0] as Lispobj == RUNTIME_OPTIONS_MAGIC
                {
                    (*memsize_options).dynamic_space_size = optarray[2] as usize;
                    (*memsize_options).thread_control_stack_size = optarray[3] as usize;
                    (*memsize_options).thread_tls_bytes = optarray[4] as usize;
                    (*memsize_options).present_in_core =
                        if optarray[1] == RUNTIME_OPTIONS_WORDS as i64 { 1 } else { 2 };
                }
            }
        }
        libc::close(fd);
        core_start
    }
}

/// `lisp_code_in_elf`: is this runtime an executable with an embedded core?
#[unsafe(no_mangle)]
pub extern "C" fn lisp_code_in_elf() -> c_int {
    // SAFETY: the shim's weak reference is 0 when there is no ELF core.
    unsafe { sb_lisp_code_in_elf() }
}

/// `get_alien_linkage_table_initializer`: where_ the ELF core put the alien
/// linkage values, or null.
#[unsafe(no_mangle)]
pub extern "C" fn get_alien_linkage_table_initializer() -> *mut Lispobj {
    // SAFETY: as for lisp_code_in_elf.
    unsafe { sb_alien_linkage_values() }
}

/// The value of the field at OFFSET from BASE.
///
/// # Safety
///
/// BASE + OFFSET must be readable as a word.
unsafe fn field(base: *const c_void, offset: usize) -> Lispobj {
    debug_assert!(!base.is_null(), "object must be non-null");

    // SAFETY: per the contract.
    unsafe { (base as *const u8).add(offset).cast::<Lispobj>().read_unaligned() }
}

/// The value of the field at OFFSET from BASE, written.
///
/// # Safety
///
/// BASE + OFFSET must be writable as a word.
unsafe fn set_field(base: *mut c_void, offset: usize, value: Lispobj) {
    debug_assert!(!base.is_null(), "object must be non-null");

    // SAFETY: per the contract.
    unsafe { (base as *mut u8).add(offset).cast::<Lispobj>().write_unaligned(value) }
}

/// `make_lispobj`.
fn make_lispobj(ptr: *const c_void, lowtag: usize) -> Lispobj {
    (ptr as Lispobj) | lowtag
}

/// `lowtag_of`.
fn lowtag_of(obj: Lispobj) -> usize {
    obj & LOWTAG_MASK as Lispobj
}

/// The layout packed into an instance's header word (its high half, as the
/// compact header stores a 32-bit offset there).
///
/// # Safety
///
/// OBJ must point at an instance.
unsafe fn layout_word(obj: *const u8) -> Lispobj {
    debug_assert!(!obj.is_null(), "layout must be non-null");

    // SAFETY: per the contract.
    unsafe { (obj.add(4) as *const u32).read_unaligned() as Lispobj }
}

/// `compute_lispobj`: tag a header's object by its widetag's lowtag.
///
/// # Safety
///
/// BASE must point at the first word of an object.
unsafe fn compute_lispobj(base: *mut Lispobj) -> Lispobj {
    debug_assert!(!base.is_null(), "object must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let widetag = *base & WIDETAG_MASK as Lispobj;
        make_lispobj(base.cast(), (widetag_lowtag[widetag] & LOWTAG_MASK as u8) as usize)
    }
}

/// `is_header`: does this word's widetag mark the start of a headered object?
///
/// # Safety
///
/// Reads only the static widetag table.
unsafe fn is_header(word: Lispobj) -> bool {
    // SAFETY: a 256-byte table indexed by an 8-bit widetag.
    unsafe { widetag_lowtag[word & WIDETAG_MASK as Lispobj] & 0x80 != 0 }
}

/// `other_immediate_lowtag_p`.
fn other_immediate_lowtag_p(header: Lispobj) -> bool {
    (lowtag_of(header) & 3) == OTHER_IMMEDIATE_0_LOWTAG as usize
}

/// `tls_index_of`: the TLS index a symbol's header packs.
///
/// # Safety
///
/// SYMBOL must point at a symbol struct.
unsafe fn tls_index_of(symbol: *const c_void) -> usize {
    debug_assert!(!symbol.is_null(), "symbol must be non-null");

    // SAFETY: per the contract; on x86-64 the index is the header's high half.
    unsafe { (symbol as *const u8).add(SYMBOL_TLS_INDEX_OFFSET).cast::<u32>().read_unaligned() as usize }
}

/// `code_total_nwords`.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_total_nwords(code: *const c_void) -> usize {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: per the contract.
    unsafe { (field(code, 0) >> 32) as usize }
}

/// `code_boxed_len`.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_boxed_len(code: *const c_void) -> usize {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: per the contract.
    unsafe { (field(code, OFFSET_CODE__BOXED_SIZE) & 0xFFFF_FFFF) as usize }
}

/// `code_header_words`.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_header_words(code: *const c_void) -> isize {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: per the contract.
    unsafe { (code_boxed_len(code) >> 3) as isize }
}

/// `code_trailer_len`.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_trailer_len(code: *const c_void) -> u16 {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let p = (code as *const u8)
            .add(code_total_nwords(code) * 8)
            .sub(2) as *const u16;
        p.read_unaligned()
    }
}

/// `code_text_start`.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_text_start(code: *const c_void) -> *mut u8 {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: per the contract.
    unsafe { (code as *mut u8).add(code_boxed_len(code)) }
}

/// `code_jumptable_start`: the text start, unless the boxed size is unset.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_jumptable_start(code: *const c_void) -> *mut Lispobj {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if field(code, OFFSET_CODE__BOXED_SIZE) != 0 {
            code_text_start(code).cast()
        } else {
            core::ptr::null_mut()
        }
    }
}

/// `jumptable_count`.
///
/// # Safety
///
/// TABLE must be a jump table or null.
unsafe fn jumptable_count(table: *const Lispobj) -> u32 {
    debug_assert!(!table.is_null(), "jump table must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if table.is_null() {
            0
        } else {
            (table.read_unaligned() & 0x3FFF) as u32
        }
    }
}

/// `code_fun_table`.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_fun_table(code: *const c_void) -> *const u32 {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: per the contract.
    unsafe {
        (code as *const u8)
            .add(code_total_nwords(code) * 8)
            .sub(4) as *const u32
    }
}

/// `code_n_funs`.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_n_funs(code: *const c_void) -> u32 {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if code_trailer_len(code) == 0 {
            0
        } else {
            (code_fun_table(code).cast::<u16>().read_unaligned() >> 5) as u32
        }
    }
}

/// `vector_len`.
///
/// # Safety
///
/// V must point at a vector.
unsafe fn vector_len(v: *const c_void) -> isize {
    debug_assert!(!v.is_null(), "vector must be non-null");

    // SAFETY: per the contract.
    unsafe { (field(v, OFFSET_VECTOR__LENGTH_) >> 1) as isize }
}

/// `symbol_linkage_index`, from symbol-tls.inc.
///
/// # Safety
///
/// S must point at a symbol.
unsafe fn symbol_linkage_index(s: *const c_void) -> u32 {
    debug_assert!(!s.is_null(), "symbol must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if s as usize == crate::support::static_space_address(crate::offsets::NIL_SYMBOL_SLOTS_OFFSET) {
            return 0;
        }
        let bits = field(s, OFFSET_SYMBOL__INFO);
        ((bits >> 3) & ((1 << crate::offsets::N_LINKAGE_INDEX_BITS) - 1)) as u32
    }
}

/// A heap relocation: the ranges that moved, and the symbol-hash fixup.
pub struct HeapAdjust {
    ranges: [Range; N_SPACES],
    n_ranges: c_int,
    n_relocs_abs: c_int,
    n_relocs_rel: c_int,
    symhash_adjust: usize,
}

#[derive(Clone, Copy, Default)]
struct Range {
    start: Lispobj,
    end: Lispobj,
    delta: isize,
}

/// `calc_adjustment`: how far X moved, or 0.
///
/// # Safety
///
/// ADJ must be a heap adjustment, and the ranges whatever set_adjustment set.
unsafe fn calc_adjustment(adj: *const HeapAdjust, x: Lispobj) -> isize {
    debug_assert!(!adj.is_null(), "adjustment table must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let adj = &*adj;
        for j in (0..adj.n_ranges as usize).rev() {
            let range = adj.ranges[j];
            if range.start <= x && x < range.end {
                return range.delta;
            }
        }
        0
    }
}

/// `adjust_word`.
///
/// # Safety
///
/// As for calc_adjustment.
unsafe fn adjust_word(adj: *const HeapAdjust, word: Lispobj) -> Lispobj {
    debug_assert!(!adj.is_null(), "adjustment table must be non-null");

    // SAFETY: per the contract.
    unsafe { word.wrapping_add(calc_adjustment(adj, word) as Lispobj) }
}

/// `adjust_word_at`.
///
/// # Safety
///
/// WHERE must be a writable word, and ADJ a heap adjustment.
unsafe fn adjust_word_at(where_: *mut Lispobj, adj: *const HeapAdjust) {
    debug_assert!(!where_.is_null() && !adj.is_null(), "slot and adjustment table must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let word = where_.read_unaligned();
        let adjustment = calc_adjustment(adj, word);
        if adjustment != 0 {
            where_.write_unaligned(word.wrapping_add(adjustment as Lispobj));
        }
    }
}

/// `adjust_pointers`.
///
/// # Safety
///
/// WHERE must be NWORDS writable words, and ADJ a heap adjustment.
unsafe fn adjust_pointers(where_: *mut Lispobj, n_words: isize, adj: *const HeapAdjust) {
    debug_assert!(!where_.is_null() && !adj.is_null(), "range and adjustment table must be non-null");

    // SAFETY: per the contract.
    unsafe {
        for i in 0..n_words {
            let p = where_.add(i as usize);
            let word = p.read_unaligned();
            if is_lisp_pointer(word) {
                let adjustment = calc_adjustment(adj, word);
                if adjustment != 0 {
                    p.write_unaligned(word.wrapping_add(adjustment as Lispobj));
                }
            }
        }
    }
}

/// `dynamic_space_highwatermark`, from gencgc-impl.h.
///
/// # Safety
///
/// Reads plain globals.
unsafe fn dynamic_space_highwatermark() -> *mut Lispobj {
    // SAFETY: plain globals.
    unsafe {
        (DYNAMIC_SPACE_START + next_free_page as usize * GENCGC_PAGE_BYTES as usize)
            as *mut Lispobj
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
        if addr >= DYNAMIC_SPACE_START {
            let index = (addr - DYNAMIC_SPACE_START) / GENCGC_PAGE_BYTES as usize;
            if index < page_table_pages as usize {
                return index as c_int;
            }
        }
        -1
    }
}

/// `set_page_scan_start_offset` for the condensed page table.
///
/// # Safety
///
/// PAGE must index the page table.
unsafe fn set_page_scan_start_offset(page: c_int, offset: usize) {
    // SAFETY: per the contract.
    unsafe {
        let lsb = (offset != 0 && offset & (GENCGC_PAGE_BYTES as usize - 1) == 0) as u32;
        let shift = if lsb != 0 { 14 } else { 3 };
        let scaled = ((offset >> shift) as u32) | lsb;
        let page_entry = page_table.add(page as usize * SIZEOF_PAGE);
        (page_entry.add(OFFSET_PAGE__SCAN_START_OFFSET_) as *mut u32).write_unaligned(scaled);
    }
}

/// `gc_init_region`, from gencgc-alloc-region.h.
///
/// # Safety
///
/// REGION must point at an abort region.
unsafe fn gc_init_region(region: *mut u8) {
    debug_assert!(!region.is_null(), "region must be non-null");

    // SAFETY: per the contract.
    unsafe {
        (region.add(0) as *mut usize).write(0x1000);
        (region.add(8) as *mut usize).write(0x1000);
        (region.add(16) as *mut usize).write(0);
    }
}

/// `set_adjustment`: note that space ID moved from where_ the core wanted it.
///
/// # Safety
///
/// SPACES and ADJ must be the loader's tables.
unsafe fn set_adjustment(spaces: *const CoreparseSpace, adj: *mut HeapAdjust, id: usize, actual_addr: usize) {
    debug_assert!(!spaces.is_null() && !adj.is_null(), "space table must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let space = &*spaces.add(id);
        let desired_addr = space.base;
        let mut len = space.len as isize;
        let delta = if len != 0 {
            actual_addr as isize - desired_addr as isize
        } else {
            0
        };
        if delta == 0 {
            return;
        }
        if id == 2 {
            let nil_want = desired_addr as Lispobj + crate::offsets::NIL_OFFSET;
            let nil_have = actual_addr as Lispobj + crate::offsets::NIL_OFFSET;
            (*adj).symhash_adjust = (nil_want ^ nil_have) & 0xFFFF_FFFF_FFC0_0003;
            len = STATIC_SPACE_SIZE as isize;
        }
        let j = (*adj).n_ranges as usize;
        (*adj).ranges[j] = Range {
            start: desired_addr as Lispobj,
            end: (desired_addr as isize + len) as Lispobj,
            delta,
        };
        (*adj).n_ranges = j as c_int + 1;
    }
}

/// `adjust_code_refs`: adjust the absolute 32-bit fixups in a code object.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn adjust_code_refs(adj: *const HeapAdjust, code: *const c_void) {
    debug_assert!(!adj.is_null() && !code.is_null(), "adjustment and code must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let instructions = code_text_start(code);
        let mut unpacker = core::mem::MaybeUninit::<crate::var_io::VarintUnpacker>::uninit();
        varint_unpacker_init(unpacker.as_mut_ptr(), field(code, OFFSET_CODE__FIXUPS));
        let unpacker = unpacker.as_mut_ptr();
        skip_data_stream(unpacker);
        let mut prev_loc = 0;
        let mut loc: c_int = 0;
        while varint_unpack(unpacker, &mut loc) != 0 && loc != 0 {
            loc += prev_loc;
            prev_loc = loc;
            let fixup_where = instructions.add(loc as usize) as *mut u32;
            let ptr = fixup_where.read_unaligned() as Lispobj;
            let adjusted = ptr.wrapping_add(calc_adjustment(adj, ptr) as Lispobj);
            if adjusted > 0xFFFF_FFFF {
                crate::support::lose_size(
                    b"Absolute fixup exceeds 32 bits\0",
                    fixup_where as usize,
                );
            }
            if adjusted != ptr {
                fixup_where.write_unaligned(adjusted as u32);
            }
        }
    }
}

/// `fix_fun_header_layout`: adjust the layout packed in a simple-fun header.
///
/// # Safety
///
/// FUN must point at a simple-fun.
unsafe fn fix_fun_header_layout(fun: *mut Lispobj, adj: *const HeapAdjust) {
    debug_assert!(!fun.is_null() && !adj.is_null(), "function and adjustment must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let slot = (fun as *mut u8).add(4) as *mut u32;
        let ptr = slot.read_unaligned() as Lispobj;
        let adjusted = adjust_word(adj, ptr);
        if adjusted != ptr {
            slot.write_unaligned(adjusted as u32);
        }
    }
}

/// `fix_space`: walk one space, adjusting the pointers of every object.
///
/// # Safety
///
/// START..END must be a decoded space, and ADJ the relocation.
unsafe fn fix_space(start: usize, end: *mut Lispobj, adj: *mut HeapAdjust) {
    debug_assert!(!end.is_null() && !adj.is_null(), "space and adjustment must be non-null");

    // SAFETY: per the contract.
    unsafe {
        (*adj).n_relocs_abs = 0;
        (*adj).n_relocs_rel = 0;
        let mut where_ = next_object(start as *mut Lispobj, 0, end);
        let mut nwords: isize;
        while !where_.is_null() {
            let word = where_.read_unaligned();
            if !is_header(word) {
                adjust_pointers(where_, 2, adj);
                nwords = 2;
                where_ = next_object(where_, nwords as usize, end);
                continue;
            }
            let widetag = header_widetag(word);
            nwords = object_size(where_);
            match widetag as usize {
                x if x == FUNCALLABLE_INSTANCE_WIDETAG as usize => {
                    adjust_word_at(where_.add(1), adj);
                    let layout = instance_layout(where_ as *const u8);
                    let adjusted_layout = adjust_word(adj, layout);
                    if adjusted_layout != layout {
                        ((where_ as *mut u8).add(4) as *mut u32)
                            .write_unaligned(adjusted_layout as u32);
                    }
                    let (bits, bitmap_nwords) = layout_bitmap(layout_object(adjusted_layout));
                    let slots = where_.add(1);
                    for i in 0..(nwords - 1) {
                        if bitmap_logbitp(i as usize, bits, bitmap_nwords) {
                            adjust_pointers(slots.add(i as usize), 1, adj);
                        }
                    }
                }
                x if x == INSTANCE_WIDETAG as usize => {
                    let layout = instance_layout(where_ as *const u8);
                    let adjusted_layout = adjust_word(adj, layout);
                    if adjusted_layout != layout {
                        ((where_ as *mut u8).add(4) as *mut u32)
                            .write_unaligned(adjusted_layout as u32);
                    }
                    let (bits, bitmap_nwords) = layout_bitmap(layout_object(adjusted_layout));
                    let slots = where_.add(1);
                    for i in 0..(nwords - 1) {
                        if bitmap_logbitp(i as usize, bits, bitmap_nwords) {
                            adjust_pointers(slots.add(i as usize), 1, adj);
                        }
                    }
                }
                x if x == SYMBOL_WIDETAG as usize => {
                    let s = where_ as *mut u8;
                    let hash = (s.add(OFFSET_SYMBOL__HASH) as *mut Lispobj).read_unaligned();
                    (s.add(OFFSET_SYMBOL__HASH) as *mut Lispobj)
                        .write_unaligned(hash ^ (*adj).symhash_adjust);
                    let name = field(s.cast(), OFFSET_SYMBOL__NAME);
                    let adjusted_name = adjust_word(adj, name);
                    if adjusted_name != name {
                        set_field(s.cast(), OFFSET_SYMBOL__NAME, adjusted_name);
                    }
                    adjust_pointers(s.add(OFFSET_SYMBOL__VALUE).cast(), 1, adj);
                    adjust_pointers(s.add(OFFSET_SYMBOL__INFO).cast(), 1, adj);
                    adjust_pointers(s.add(OFFSET_SYMBOL__FDEFN).cast(), 1, adj);
                }
                x if x == FDEFN_WIDETAG as usize => {
                    let f = where_ as *mut u8;
                    adjust_pointers(f.add(OFFSET_FDEFN__NAME).cast(), 1, adj);
                    adjust_pointers(f.add(OFFSET_FDEFN__FUN).cast(), 1, adj);
                }
                x if x == CODE_HEADER_WIDETAG as usize => {
                    let code = where_ as *const c_void;
                    adjust_pointers(where_.add(2), code_header_words(code) - 2, adj);
                    let jump_table = code_jumptable_start(code);
                    let count = jumptable_count(jump_table);
                    for i in 1..count as usize {
                        adjust_word_at(jump_table.add(i), adj);
                    }
                    let n_funs = code_n_funs(code);
                    if n_funs > 0 {
                        let insts = code_text_start(code);
                        let offsets = code_fun_table(code).sub(1);
                        for i in 0..n_funs as usize {
                            let fun = insts.add(offsets.sub(i).read_unaligned() as usize)
                                as *mut Lispobj;
                            gc_assert(
                                widetag_of(fun as *const u8) == SIMPLE_FUN_WIDETAG,
                                b"GC invariant lost: bad simple-fun widetag\0",
                            );
                            fix_fun_header_layout(fun, adj);
                            let self_slot = fun.cast::<u8>().add(OFFSET_SIMPLE_FUN__SELF);
                            let insts_addr = fun.cast::<u8>().add(OFFSET_SIMPLE_FUN__INSTS) as Lispobj;
                            if (self_slot as *const Lispobj).read_unaligned() != insts_addr {
                                (self_slot as *mut Lispobj).write_unaligned(insts_addr);
                            }
                        }
                    }
                    adjust_code_refs(adj, code);
                }
                x if x == CLOSURE_WIDETAG as usize => {
                    fix_fun_header_layout(where_, adj);
                    adjust_word_at(where_.add(1), adj);
                    adjust_pointers(where_.add(1), nwords - 1, adj);
                }
                x if x == SIMPLE_VECTOR_WIDETAG as usize => {
                    if (word as c_int) & ((crate::genesis::flag_VectorAddrHashing
                        << crate::genesis::ARRAY_FLAGS_POSITION) as c_int)
                        != 0
                    {
                        let v = where_ as *mut c_void;
                        let len = vector_len(v);
                        gc_assert(len >= 5, b"GC invariant lost: hash-table vector too short\0");
                        let data = (v as *mut u8).add(OFFSET_VECTOR__DATA) as *mut Lispobj;
                        adjust_pointers(data.add(len as usize - 1), 1, adj);
                        let hwm = fixnum_value(data.read_unaligned());
                        let mut needs_rehash = false;
                        let mut entry = data.add(2);
                        let stop = data.add(2 * (hwm as usize + 1));
                        while entry < stop {
                            let ptr = entry.read_unaligned();
                            if is_lisp_pointer(ptr) {
                                let delta = calc_adjustment(adj, ptr);
                                if delta != 0 {
                                    entry.write_unaligned(ptr.wrapping_add(delta as Lispobj));
                                    needs_rehash = true;
                                }
                            }
                            let ptr = entry.add(1).read_unaligned();
                            if is_lisp_pointer(ptr) {
                                let delta = calc_adjustment(adj, ptr);
                                if delta != 0 {
                                    entry.add(1).write_unaligned(ptr.wrapping_add(delta as Lispobj));
                                }
                            }
                            entry = entry.add(2);
                        }
                        if needs_rehash {
                            let rehash = data.add(1);
                            rehash.write_unaligned(rehash.read_unaligned() | 2);
                        }
                    } else {
                        adjust_pointers(where_.add(1), nwords - 1, adj);
                    }
                }
                #[cfg(has_character_strings)]
                x if x == crate::genesis::COMPLEX_CHARACTER_STRING_WIDETAG as usize => {
                    adjust_pointers(where_.add(1), nwords - 1, adj);
                }
                x if x == SIMPLE_ARRAY_WIDETAG as usize
                    || x == COMPLEX_BASE_STRING_WIDETAG as usize
                    || x == COMPLEX_BIT_VECTOR_WIDETAG as usize
                    || x == COMPLEX_VECTOR_WIDETAG as usize
                    || x == COMPLEX_ARRAY_WIDETAG as usize
                    || x == VALUE_CELL_WIDETAG as usize
                    || x == WEAK_POINTER_WIDETAG as usize
                    || x == RATIO_WIDETAG as usize
                    || x == COMPLEX_RATIONAL_WIDETAG as usize =>
                {
                    adjust_pointers(where_.add(1), nwords - 1, adj);
                }
                x if x == SAP_WIDETAG as usize => {
                    let high = ((where_ as *const u8).add(4) as *const u32).read_unaligned();
                    if high != 0 {
                        where_
                            .add(1)
                            .write_unaligned(STATIC_SPACE_START + high as usize);
                    } else {
                        let delta = calc_adjustment(adj, where_.add(1).read_unaligned());
                        if delta != 0 && crate::runtime::lisp_startup_options.noinform == 0 {
                            libc::fprintf(
                                crate::os_common::sb_stderr(),
                                c"WARNING: SAP at %p -> %p in relocatable core\n".as_ptr(),
                                where_,
                                where_.add(1).read_unaligned() as *const c_void,
                            );
                        }
                    }
                }
                _ => {
                    if other_immediate_lowtag_p(widetag as Lispobj)
                        && leaf_obj_widetag_p(widetag)
                    {
                        // Leaf: nothing to adjust.
                    } else {
                        libc::fprintf(
                            crate::os_common::sb_stderr(),
                            c"DBG unrecognized widetag=%lx word=%lx leaf=%d oi=%d\n".as_ptr(),
                            widetag as libc::c_ulong,
                            word,
                            leaf_obj_widetag_p(widetag) as c_int,
                            other_immediate_lowtag_p(widetag as Lispobj) as c_int,
                        );
                        crate::support::lose_size(
                            b"Unrecognized heap object\0",
                            where_ as usize,
                        );
                    }
                }
            }
            where_ = next_object(where_, nwords as usize, end);
        }
    }
}

/// `relocate_heap`.
///
/// # Safety
///
/// The spaces must be mapped and ADJ the adjustments.
unsafe fn relocate_heap(adj: *mut HeapAdjust) {
    debug_assert!(!adj.is_null(), "adjustment table must be non-null");

    // SAFETY: per the contract.
    unsafe {
        for i in FIRST_USABLE_LINKAGE_ELT..linkage_table_count as usize {
            let cell = linkage_space.add(i);
            let word = cell.read_unaligned();
            if word & 1 != 0 {
                cell.write_unaligned(word.wrapping_sub(1) + TEXT_SPACE_START);
            }
            adjust_word_at(cell, adj);
        }
        if (*adj).n_ranges == 0 {
            return;
        }
        fix_space(
            STATIC_SPACE_START + T_SYMBOL_SLOTS_OFFSET,
            (STATIC_SPACE_START + T_SYMBOL_SLOTS_END_OFFSET) as *mut Lispobj,
            adj,
        );
        fix_space(
            STATIC_SPACE_START + NIL_SYMBOL_SLOTS_OFFSET,
            (STATIC_SPACE_START + NIL_SYMBOL_SLOTS_END_OFFSET) as *mut Lispobj,
            adj,
        );
        set_field(native_pointer(nil()) as *mut c_void, OFFSET_CONS__CAR, nil());
        fix_space(
            STATIC_SPACE_START + STATIC_SPACE_OBJECTS_OFFSET as usize,
            static_space_free_pointer,
            adj,
        );
        fix_space(FIXEDOBJ_SPACE_START, fixedobj_free_pointer, adj);
        fix_space(DYNAMIC_SPACE_START, dynamic_space_highwatermark().cast(), adj);
        fix_space(TEXT_SPACE_START, text_space_highwatermark, adj);

        // Update the static-space asm routine indirection vector.
        let v = static_space_trailer_start as *mut c_void;
        gc_assert(
            widetag_of(v.cast()) == SIMPLE_ARRAY_UNSIGNED_BYTE_64_WIDETAG,
            b"GC invariant lost: static trailer is not a ub64 vector\0",
        );
        let c = asm_routines_start as *const c_void;
        let jump_table = code_jumptable_start(c);
        let vect_len = vector_len(v);
        let data = (v as *mut u8).add(OFFSET_VECTOR__DATA) as *mut Lispobj;
        let mut j = 0;
        while j < vect_len && data.add(j as usize).read_unaligned() != 0 {
            data.add(j as usize)
                .write_unaligned(jump_table.add(1 + j as usize).read_unaligned());
            j += 1;
        }
    }
}

/// `calc_asm_routine_bounds`.
#[unsafe(no_mangle)]
pub extern "C" fn calc_asm_routine_bounds() {
    // SAFETY: writes globals the loader owns at this point.
    unsafe {
        asm_routines_start = TEXT_SPACE_START as *mut Lispobj;
        asm_routines_end = asm_routines_start
            .cast::<u8>()
            .add(8 * object_size(asm_routines_start) as usize)
            .cast();
    }
}

/// `calc_immobile_space_bounds`.
#[unsafe(no_mangle)]
pub extern "C" fn calc_immobile_space_bounds() {
    // SAFETY: writes globals the loader owns at this point.
    unsafe {
        let mut range1 = (FIXEDOBJ_SPACE_START, FIXEDOBJ_SPACE_START + FIXEDOBJ_SPACE_SIZE as usize);
        let mut range2 = (TEXT_SPACE_START, TEXT_SPACE_START + text_space_size as usize);
        if range1.0 == 0 {
            immobile_space_lower_bound = range2.0;
            immobile_space_max_offset = range2.1 - range2.0;
            immobile_range_1_max_offset = immobile_space_max_offset;
            immobile_range_2_min_offset = immobile_space_max_offset;
            return;
        }
        if range2.0 < range1.0 {
            core::mem::swap(&mut range1, &mut range2);
        }
        immobile_space_lower_bound = range1.0;
        immobile_space_max_offset = range2.1 - range1.0;
        immobile_range_1_max_offset = range1.1 - range1.0;
        immobile_range_2_min_offset = range2.0 - range1.0;
    }
}

/// The loader's table of spaces.
#[derive(Clone, Copy)]
pub struct CoreparseSpace {
    id: c_int,
    desired_size: usize,
    len: usize,
    base: usize,
    pfree_pointer: *mut *mut Lispobj,
}

/// `init_coreparse_spaces`: an N_SPACES table with the given entries in it.
///
/// # Safety
///
/// INPUT must hold N entries.
unsafe fn init_coreparse_spaces(n: usize, input: *const CoreparseSpace) -> *mut CoreparseSpace {
    debug_assert!(n <= N_SPACES, "too many core spaces");
    debug_assert!(n == 0 || !input.is_null(), "space table must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let output = checked_malloc(core::mem::size_of::<CoreparseSpace>() * N_SPACES)
            as *mut CoreparseSpace;
        core::ptr::write_bytes(output as *mut u8, 0, core::mem::size_of::<CoreparseSpace>() * N_SPACES);
        for i in 0..n {
            let entry = &*input.add(i);
            core::ptr::write(output.add(entry.id as usize), *entry);
        }
        output
    }
}

/// `process_directory`: map and read every space, then set up the
/// adjustments for the ones that moved.
///
/// # Safety
///
/// ENTRY must point at COUNT directory entries, and the tables be the
/// loader's.
#[allow(clippy::too_many_arguments)]
unsafe fn process_directory(
    count: c_int,
    entry: *const Lispobj,
    linkage_table_data_page: isize,
    fd: c_int,
    file_offset: i64,
    merge_core_pages: c_int,
    spaces: *mut CoreparseSpace,
    adj: *mut HeapAdjust,
) {
    debug_assert!(count >= 0, "directory count must be non-negative");
    debug_assert!(count == 0 || !entry.is_null(), "directory entries must be non-null");
    debug_assert!(fd >= 0, "core file descriptor must be valid");
    debug_assert!(!spaces.is_null() && !adj.is_null(), "space tables must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let code_start = sb_lisp_code_start();
        if !code_start.is_null() {
            TEXT_SPACE_START = code_start as usize;
            text_space_highwatermark = sb_lisp_jit_code();
            text_space_size = (sb_lisp_code_end() as usize - TEXT_SPACE_START) as u32;
            (*spaces.add(5)).len = text_space_size as usize;
            if (text_space_highwatermark as usize) < TEXT_SPACE_START
                || (sb_lisp_code_end() as usize) & (ELF_CORE_ALIGNMENT - 1) != 0
            {
                lose(
                    b"ELF core alignment bug. Check for proper padding in 'editcore'\0",
                );
            }
            os_protect(
                TEXT_SPACE_START as *mut c_void,
                text_space_size as usize,
                0x7,
            );
        }
        let mut count = count;
        let mut entry = entry;
        while count > 0 {
            count -= 1;
            let id_with_flags = entry.read_unaligned();
            let addr = entry.add(3).read_unaligned();
            let nwords = entry.add(1).read_unaligned();
            let data_page = entry.add(2).read_unaligned();
            let page_count = entry.add(4).read_unaligned();
            entry = entry.add(5);

            let mut id = id_with_flags as c_int;
            let compressed = id & 8 != 0;
            id -= compressed as c_int;
            if !(1..=7).contains(&id) {
                lose_int(b"unknown space ID\0", id);
            }
            let space = &mut *spaces.add(id as usize);
            space.base = addr;
            let len = os_vm_page_size * page_count;
            if id == 1 && len > dynamic_space_size {
                lose_size(
                    b"dynamic space too small for core\0",
                    len >> 10,
                );
            }
            if id == 3 || id == 2 {
                if len != 0 {
                    if len > space.desired_size {
                        space.desired_size = len;
                    }
                } else {
                    if id == 2 {
                        lose(b"Static space size is 0?\0");
                    }
                    READ_ONLY_SPACE_START = addr;
                    READ_ONLY_SPACE_END = addr;
                }
            }
            let mut addr = addr;
            if len != 0 {
                space.len = len;
                let request = space.desired_size;
                let sub_2gb_flag = request & 1;
                let request = request & !1;
                let attr = if sub_2gb_flag != 0 { 1 | 2 } else { 1 };
                addr = coreparse_alloc_space(id, attr, addr as *mut c_void, request) as usize;
                match id {
                    6 => {
                        // permgen (not built here)
                    }
                    2 => STATIC_SPACE_START = addr,
                    3 => {
                        READ_ONLY_SPACE_START = addr;
                        READ_ONLY_SPACE_END = addr + len;
                    }
                    4 => {
                        if addr + request > 0x8000_0000 {
                            lose(b"Won't map immobile space above 2GB\0");
                        }
                        FIXEDOBJ_SPACE_START = addr;
                    }
                    5 => TEXT_SPACE_START = addr,
                    1 => {
                        let aligned_start = (addr + GENCGC_PAGE_BYTES as usize - 1)
                            & !(GENCGC_PAGE_BYTES as usize - 1);
                        if aligned_start > addr {
                            dynamic_space_size -= GENCGC_PAGE_BYTES as usize;
                            page_table_pages -= 1;
                        }
                        gc_assert(
                            dynamic_space_size
                                == (page_table_pages as usize) * GENCGC_PAGE_BYTES as usize,
                            b"GC invariant lost: dynamic space size\0",
                        );
                        DYNAMIC_SPACE_START = aligned_start;
                        addr = aligned_start;
                    }
                    _ => {}
                }
                let offset = (os_vm_page_size * (1 + data_page)) as i64;
                if compressed {
                    lose(b"This runtime was not built with zstd-compressed core support... aborting\0");
                } else {
                    crate::elfcore::load_core_bytes(
                        fd,
                        (offset + file_offset) as libc::off_t,
                        addr as *mut c_void,
                        len,
                        (id == 3) as c_int,
                    );
                }
                if merge_core_pages == 1 || (merge_core_pages == -1 && compressed) {
                    let _ = libc::madvise(addr as *mut c_void, len, libc::MADV_DONTNEED);
                }
            }
            let free_pointer = (addr as *mut Lispobj).add(nwords);
            match id {
                1 => {
                    let bytes = ((nwords << 3) + GENCGC_PAGE_BYTES as usize - 1)
                        & !(GENCGC_PAGE_BYTES as usize - 1);
                    next_free_page = (bytes / GENCGC_PAGE_BYTES as usize) as c_int;
                }
                _ => {
                    let p = space.pfree_pointer;
                    if !p.is_null() && (*p).is_null() {
                        *p = free_pointer;
                    }
                }
            }
        }
        if linkage_table_count != 0 {
            let filepos = file_offset
                + ((1 + linkage_table_data_page) as i64) * os_vm_page_size as i64;
            gc_assert(
                crate::os_common::os_reported_page_size != 0,
                b"GC invariant lost: os_reported_page_size\0",
            );
            if linkage_space as usize & (crate::os_common::os_reported_page_size as usize - 1) == 0 {
                crate::elfcore::load_core_bytes(
                    fd,
                    filepos as libc::off_t,
                    linkage_space.cast(),
                    ((linkage_table_count as usize * 8) + os_vm_page_size - 1)
                        & !(os_vm_page_size - 1),
                    0,
                );
            } else {
                let old = libc::lseek(fd, 0, libc::SEEK_CUR);
                libc::lseek(fd, filepos as libc::off_t, libc::SEEK_SET);
                let nread = libc::read(
                    fd,
                    linkage_space.cast(),
                    linkage_table_count as usize * 8,
                );
                gc_assert(
                    nread == linkage_table_count as isize * 8,
                    b"GC invariant lost: linkage table read\0",
                );
                libc::lseek(fd, old, libc::SEEK_SET);
            }
        }
        calc_asm_routine_bounds();
        set_adjustment(spaces, adj, 3, READ_ONLY_SPACE_START);
        set_adjustment(spaces, adj, 1, DYNAMIC_SPACE_START);
        set_adjustment(spaces, adj, 2, STATIC_SPACE_START);
        set_adjustment(spaces, adj, 4, FIXEDOBJ_SPACE_START);
        if crate::elfcore::apply_pie_relocs(
            (TEXT_SPACE_START as isize - (*spaces.add(5)).base as isize) as libc::c_long,
            (DYNAMIC_SPACE_START as isize - (*spaces.add(1)).base as isize) as libc::c_long,
            fd,
        ) == 0
        {
            set_adjustment(spaces, adj, 5, TEXT_SPACE_START);
        }
    }
}

/// `compute_card_table_size`: size the card table for the core.
///
/// # Safety
///
/// Writes the GC's globals.
unsafe fn compute_card_table_size(saved_card_mask_nbits: c_int) -> bool {
    // SAFETY: per the contract.
    unsafe {
        gc_card_table_nbits = saved_card_mask_nbits;
        page_table_pages = (dynamic_space_size / GENCGC_PAGE_BYTES as usize) as c_int;
        gc_assert(
            dynamic_space_size == (page_table_pages as usize) * GENCGC_PAGE_BYTES as usize,
            b"GC invariant lost: dynamic space size\0",
        );
        let mut nbits = 13;
        let mut num_gc_cards: isize = 1 << nbits;
        while num_gc_cards / 32 < page_table_pages as isize {
            nbits += 1;
            num_gc_cards <<= 1;
        }
        if nbits > 31 {
            lose(b"dynamic space too large\0");
        }
        let mut patch_card_index_mask_fixups = false;
        if nbits > gc_card_table_nbits {
            gc_card_table_nbits = nbits;
            patch_card_index_mask_fixups = true;
        }
        num_gc_cards = 1 << gc_card_table_nbits;
        gc_card_table_mask = (num_gc_cards - 1) as usize;
        patch_card_index_mask_fixups
    }
}

/// `gc_allocate_ptes`: allocate the page table and card marks.
///
/// # Safety
///
/// Runs once, after the dynamic space is mapped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_allocate_ptes() {
    // SAFETY: per the contract.
    unsafe {
        if find_page_index(usize::MAX) >= 0 {
            lose(b"dynamic space too large\0");
        }
        bytes_consed_between_gcs = dynamic_space_size / 20;
        if bytes_consed_between_gcs < 1024 * 1024 {
            bytes_consed_between_gcs = 1024 * 1024;
        }
        page_table = libc::calloc(
            page_table_pages as usize + 2,
            core::mem::size_of::<u8>() * SIZEOF_PAGE,
        ) as *mut u8;
        gc_assert(!page_table.is_null(), b"GC invariant lost: page table\0");
        // page_table[0].generation = 9, before the bump.
        (page_table.add(OFFSET_PAGE__GEN)).write(9);
        page_table = page_table.add(SIZEOF_PAGE);
        gc_page_pins = libc::calloc(page_table_pages as usize, 1) as *mut u8;
        gc_assert(!gc_page_pins.is_null(), b"GC invariant lost: page pins\0");
        let num_gc_cards = 1 + gc_card_table_mask;
        gc_card_mark = (STATIC_SPACE_START + STATIC_SPACE_SIZE as usize) as *mut c_void;
        libc::memset(gc_card_mark, 0, num_gc_cards);
        gc_common_init();
        for i in 0..crate::offsets::NUM_GENERATIONS {
            let generation = (core::ptr::addr_of_mut!(generations) as *mut u8)
                .add(i * SIZEOF_GENERATION);
            (generation.add(OFFSET_GENERATION__BYTES_ALLOCATED) as *mut usize).write(0);
            (generation.add(OFFSET_GENERATION__GC_TRIGGER) as *mut usize).write(2_000_000);
            (generation.add(OFFSET_GENERATION__NUM_GC) as *mut c_int).write(0);
            (generation.add(OFFSET_GENERATION__CUM_SUM_BYTES_ALLOCATED) as *mut usize).write(0);
            (generation.add(OFFSET_GENERATION__BYTES_CONSED_BETWEEN_GC) as *mut usize)
                .write(bytes_consed_between_gcs / 5);
            (generation.add(OFFSET_GENERATION__NUMBER_OF_GCS_BEFORE_PROMOTION) as *mut c_int).write(1);
            (generation.add(OFFSET_GENERATION__MINIMUM_AGE_BEFORE_GC) as *mut f64).write(0.75);
        }
        for i in [0usize, 1, 4, 2, 3, 5] {
            gc_init_region(
                (core::ptr::addr_of_mut!(gc_alloc_region) as *mut u8)
                    .add(i * SIZEOF_ALLOC_REGION),
            );
        }
    }
}

/// `gengcbarrier_patch_code_range`.
///
/// # Safety
///
/// START..LIMIT must be a decoded space.
unsafe fn gengcbarrier_patch_code_range(start: usize, limit: *mut Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        let mut unpacker = core::mem::MaybeUninit::<crate::var_io::VarintUnpacker>::uninit();
        let unpacker = unpacker.as_mut_ptr();
        let mut where_ = next_object(start as *mut Lispobj, 0, limit);
        while !where_.is_null() {
            let obj = where_ as *const u8;
            if widetag_of(obj) == CODE_HEADER_WIDETAG {
                let code = obj.cast::<c_void>();
                if field(code, OFFSET_CODE__FIXUPS) != 0 {
                    varint_unpacker_init(unpacker, field(code, OFFSET_CODE__FIXUPS));
                    skip_data_stream(unpacker);
                    skip_data_stream(unpacker);
                    let instructions = code_text_start(code);
                    let mut prev_loc = 0;
                    let mut loc: c_int = 0;
                    while varint_unpack(unpacker, &mut loc) != 0 && loc != 0 {
                        loc += prev_loc;
                        prev_loc = loc;
                        gcbarrier_patch_code(
                            instructions.add(loc as usize).cast(),
                            gc_card_table_nbits,
                        );
                    }
                }
            }
            where_ = next_object(where_, object_size(where_) as usize, limit);
        }
    }
}

/// `gc_load_corefile_ptes`: read the page table and everything that depends
/// on it.
///
/// # Safety
///
/// FD must be the core file positioned at OFFSET, and the spaces decoded.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_load_corefile_ptes(
    n_ptes: Lispobj,
    total_bytes: Lispobj,
    offset: i64,
    fd: c_int,
    spaces: *mut CoreparseSpace,
    adj: *mut HeapAdjust,
    patchp: bool,
) {
    debug_assert!(fd >= 0, "core file descriptor must be valid");
    debug_assert!(!spaces.is_null() && !adj.is_null(), "space tables must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if next_free_page as Lispobj != n_ptes {
            lose_size(b"n_PTEs does not match the dynamic space\0", n_ptes);
        }
        gc_allocate_ptes();
        if libc::lseek(fd, offset as libc::off_t, libc::SEEK_SET) != offset as libc::off_t {
            lose(b"failed seek\0");
        }
        gc_assert(
            ((n_ptes * SIZEOF_COREFILE_PTE + 7) & !7) == total_bytes,
            b"GC invariant lost: page table size\0",
        );
        let mut data = [0u8; 8192];
        let max_pages_per_read = data.len() / SIZEOF_COREFILE_PTE;
        let mut page: c_int = 0;
        let generation: i8 = 6;
        while (page as usize) < n_ptes {
            let pages_remaining = n_ptes - page as usize;
            let npages = pages_remaining.min(max_pages_per_read);
            let bytes = npages * SIZEOF_COREFILE_PTE;
            if libc::read(fd, data.as_mut_ptr().cast(), bytes) != bytes as isize {
                lose(b"failed read\0");
            }
            for i in 0..npages {
                let pte = data.as_ptr().add(i * SIZEOF_COREFILE_PTE);
                let sso = pte.cast::<u64>().read_unaligned() as usize;
                let words_used = pte.add(8).cast::<u16>().read_unaligned();
                let page_type = ((words_used & 1 != 0) as u8) << 4 | (sso as u8 & 0x07);
                let page_entry = page_table.add(page as usize * SIZEOF_PAGE);
                *page_entry.add(OFFSET_PAGE__TYPE) = page_type;
                let words_used = words_used & !1;
                if page_type == 0 {
                    page += 1;
                    continue;
                }
                gc_assert(words_used != 0, b"GC invariant lost: empty page\0");
                let page_words_word = page_entry
                    .add(OFFSET_PAGE__WORDS_USED)
                    .cast::<u16>();
                // Write words_used_ into the bitfield storage, keeping the
                // low need_zerofill bit clear.
                let shift = PAGE_WORDS_USED_MASK.trailing_zeros();
                page_words_word.write_unaligned((words_used & 0x7FFF) << shift);
                set_page_scan_start_offset(page, sso & !0x07);
                *page_entry.add(OFFSET_PAGE__GEN) = generation as u8;
                bytes_allocated += (words_used as usize) << 3;
                page += 1;
            }
        }
        let gen_slot = (core::ptr::addr_of_mut!(generations) as *mut u8)
            .add(generation as usize * SIZEOF_GENERATION
                + OFFSET_GENERATION__BYTES_ALLOCATED);
        gen_slot.cast::<usize>().write(bytes_allocated);
        gc_assert(
            bytes_allocated <= n_ptes * GENCGC_PAGE_BYTES as usize,
            b"GC invariant lost: more bytes than pages\0",
        );
        // permgen_bounds[1] is the permgen free pointer (no permgen here).
        relocate_heap(adj);
        immobile_space_coreparse((*spaces.add(4)).len, (*spaces.add(5)).len);
        calc_immobile_space_bounds();
        tune_asm_routines_for_microarch();
        if patchp {
            gengcbarrier_patch_code_range(READ_ONLY_SPACE_START, read_only_space_free_pointer);
            gengcbarrier_patch_code_range(STATIC_SPACE_START, static_space_free_pointer);
            gengcbarrier_patch_code_range(
                DYNAMIC_SPACE_START,
                (DYNAMIC_SPACE_START + next_free_page as usize * GENCGC_PAGE_BYTES as usize)
                    as *mut Lispobj,
            );
            gengcbarrier_patch_code_range(TEXT_SPACE_START, text_space_highwatermark);
        }
        if generation != 0 {
            for p in 0..next_free_page {
                let used = (page_table
                    .add(p as usize * SIZEOF_PAGE + OFFSET_PAGE__WORDS_USED)
                    .cast::<u16>()
                    .read_unaligned() as u32)
                    & PAGE_WORDS_USED_MASK as u32;
                if used != 0 {
                    libc::memset(
                        (gc_card_mark as *mut u8).add(
                            ((DYNAMIC_SPACE_START + p as usize * GENCGC_PAGE_BYTES as usize) >> 10)
                                & gc_card_table_mask,
                        )
                        .cast(),
                        0xff,
                        32,
                    );
                }
            }
        }
    }
}

/// `construct_tls_map`: build the TLS index to symbol map.
///
/// # Safety
///
/// Runs after the page table is loaded and the spaces relocated.
unsafe fn construct_tls_map(starting_tlsoffset: c_int) {
    // SAFETY: per the contract.
    unsafe {
        let map_nbytes = 8 * (crate::globals::dynamic_values_bytes as usize / 16);
        tlsindex_to_symbol_map = checked_malloc(map_nbytes) as *mut Lispobj;
        libc::memset(tlsindex_to_symbol_map.cast(), 0xff, map_nbytes);
        set_field(
            crate::support::static_space_address(TLS_SYMBOL_MAP_OFFSET) as *mut c_void,
            OFFSET_SYMBOL__VALUE,
            tlsindex_to_symbol_map as Lispobj,
        );
        let shift = 4;
        for p in 0..page_table_pages {
            let type_ = *page_table.add(p as usize * SIZEOF_PAGE + OFFSET_PAGE__TYPE);
            if type_ & 15 != 4 {
                continue;
            }
            let start = DYNAMIC_SPACE_START + p as usize * GENCGC_PAGE_BYTES as usize;
            let end = (start + GENCGC_PAGE_BYTES as usize) as *mut Lispobj;
            let mut where_ = next_object(start as *mut Lispobj, 0, end);
            while !where_.is_null() {
                if widetag_of(where_.cast()) == SYMBOL_WIDETAG {
                    let offset = tls_index_of(where_.cast());
                    if offset >= starting_tlsoffset as usize {
                        tlsindex_to_symbol_map.add(offset >> shift).write(
                            make_lispobj(where_.cast(), OTHER_POINTER_LOWTAG as usize),
                        );
                    }
                }
                where_ = next_object(where_, object_size(where_) as usize, end);
            }
        }
        let mut where_ = FIXEDOBJ_SPACE_START as *mut Lispobj;
        let end = fixedobj_free_pointer;
        while where_ < end {
            if widetag_of(where_.cast()) == SYMBOL_WIDETAG {
                let offset = tls_index_of(where_.cast());
                if offset >= starting_tlsoffset as usize {
                    tlsindex_to_symbol_map.add(offset >> shift).write(
                        make_lispobj(where_.cast(), OTHER_POINTER_LOWTAG as usize),
                    );
                }
            }
            where_ = where_.add(object_size(where_) as usize);
        }
        tls_map_starting_offset = starting_tlsoffset;
    }
}

/// `load_core_file`: the entry point coreparse.c exports.
///
/// # Safety
///
/// FILE must be a core file this runtime can load.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn load_core_file(
    file: *mut c_char,
    file_offset: i64,
    merge_core_pages: c_int,
) -> crate::runtime::InitFunctions {
    debug_assert!(!file.is_null(), "core filename must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let fd = libc::open(file, 0);
        let mut initfun: crate::runtime::InitFunctions = core::mem::zeroed();
        let mut adj: HeapAdjust = core::mem::zeroed();
        adj.n_ranges = 0;
        let mut linkage_table_data_page: isize = -1;
        if fd < 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"could not open file \"%s\"\n".as_ptr(),
                file,
            );
            libc::perror(c"open".as_ptr());
            libc::exit(1);
        }
        libc::lseek(fd, file_offset as libc::off_t, libc::SEEK_SET);
        let header = libc::calloc(os_vm_page_size, 1) as *mut Lispobj;
        let count = libc::read(fd, header.cast(), os_vm_page_size);
        if count < os_vm_page_size as isize {
            lose(b"premature end of core file\0");
        }
        let mut ptr = header;
        let mut val = ptr.read_unaligned();
        ptr = ptr.add(1);
        if val != 0x5342_434c {
            lose_size(b"invalid magic number in core\0", val);
        }
        let mut defined_spaces: [CoreparseSpace; 5] = [
            CoreparseSpace {
                id: 3,
                desired_size: 0,
                len: 0,
                base: READ_ONLY_SPACE_START,
                pfree_pointer: core::ptr::addr_of_mut!(read_only_space_free_pointer),
            },
            CoreparseSpace {
                id: 2,
                desired_size: STATIC_SPACE_SIZE as usize,
                len: 0,
                base: STATIC_SPACE_START,
                pfree_pointer: core::ptr::addr_of_mut!(static_space_free_pointer),
            },
            CoreparseSpace {
                id: 4,
                desired_size: FIXEDOBJ_SPACE_SIZE as usize | 1,
                len: 0,
                base: 0,
                pfree_pointer: core::ptr::addr_of_mut!(fixedobj_free_pointer),
            },
            CoreparseSpace {
                id: 5,
                desired_size: 167_772_160,
                len: 0,
                base: TEXT_SPACE_START,
                pfree_pointer: core::ptr::addr_of_mut!(text_space_highwatermark),
            },
            CoreparseSpace {
                id: 1,
                desired_size: dynamic_space_size,
                len: 0,
                base: 0,
                pfree_pointer: core::ptr::null_mut(),
            },
        ];
        let spaces = init_coreparse_spaces(defined_spaces.len(), defined_spaces.as_mut_ptr());
        let mut patch_card_marking_instructions = false;
        loop {
            val = ptr.read_unaligned();
            ptr = ptr.add(1);
            let len = ptr.read_unaligned();
            ptr = ptr.add(1);
            // The end marker has no length word; C's unsigned arithmetic
            // wraps and the match returns before the skip.
            let mut remaining_len = len.wrapping_sub(2);
            match val {
                x if x == crate::genesis::BUILD_ID_CORE_ENTRY_TYPE_CODE as Lispobj => {
                    if ptr.read_unaligned() != GC_STRATEGY_ID as Lispobj {
                        lose(b"GC strategy mismatch\0");
                    }
                    patch_card_marking_instructions =
                        compute_card_table_size(ptr.add(1).read_unaligned() as c_int);
                    let stringlen = ptr.add(3).read_unaligned();
                    ptr = ptr.add(4);
                    remaining_len -= 4;
                    gc_assert(
                        remaining_len * 8 >= stringlen,
                        b"GC invariant lost: build id length\0",
                    );
                    let build_id_ptr = (&raw const build_id).cast::<c_char>();
                    let idlen = libc::strlen(build_id_ptr);
                    if stringlen != idlen as Lispobj
                        || libc::memcmp(ptr.cast(), build_id_ptr.cast(), stringlen) != 0
                    {
                        lose_size(b"core was built for a different runtime\0", stringlen);
                    }
                }
                x if x == crate::genesis::STATIC_CONSTANTS_CORE_ENTRY_TYPE_CODE as Lispobj => {
                    let nwords = remaining_len;
                    let base = (STATIC_SPACE_START + STATIC_SPACE_SIZE as usize
                        - nwords * 8) as *mut Lispobj;
                    static_space_trailer_start = base;
                    libc::memcpy(base.cast(), ptr.cast(), nwords * 8);
                }
                x if x == crate::genesis::DIRECTORY_CORE_ENTRY_TYPE_CODE as Lispobj => {
                    process_directory(
                        (remaining_len / 5) as c_int,
                        ptr,
                        linkage_table_data_page,
                        fd,
                        file_offset,
                        merge_core_pages,
                        spaces,
                        &mut adj,
                    );
                }
                x if x == crate::genesis::LISP_LINKAGE_SPACE_CORE_ENTRY_TYPE_CODE as Lispobj => {
                    linkage_table_count = ptr.read_unaligned() as c_int;
                    linkage_table_data_page = ptr.add(1).read_unaligned() as isize;
                    linkage_space = ptr.add(2).read_unaligned() as *mut Lispobj;
                    if !linkage_space.is_null() {
                        initial_linkage_table_count = linkage_table_count;
                    }
                }
                x if x == crate::genesis::PAGE_TABLE_CORE_ENTRY_TYPE_CODE as Lispobj => {
                    gc_load_corefile_ptes(
                        ptr.read_unaligned(),
                        ptr.add(1).read_unaligned(),
                        (file_offset
                            + ((ptr.add(2).read_unaligned() + 1) as i64) * os_vm_page_size as i64)
                            as i64,
                        fd,
                        spaces,
                        &mut adj,
                        patch_card_marking_instructions,
                    );
                }
                x if x == crate::genesis::INITIAL_FUN_CORE_ENTRY_TYPE_CODE as Lispobj => {
                    core::ptr::copy_nonoverlapping(
                        ptr.cast::<u8>(),
                        (&mut initfun) as *mut _ as *mut u8,
                        SIZEOF_INITFUNCTIONS,
                    );
                    initfun.c_linkage_vector = adjust_word(&adj, initfun.c_linkage_vector);
                    initfun.lispfun = adjust_word(&adj, initfun.lispfun);
                }
                x if x == crate::genesis::END_CORE_ENTRY_TYPE_CODE as Lispobj => {
                    libc::free(header.cast());
                    libc::close(fd);
                    let free_tls_index = field(
                        crate::support::static_space_address(FREE_TLS_INDEX_OFFSET)
                            as *const c_void,
                        OFFSET_SYMBOL__VALUE,
                    );
                    if free_tls_index >= crate::globals::dynamic_values_bytes as usize {
                        crate::globals::dynamic_values_bytes =
                            (free_tls_index as i32) * 2;
                    }
                    construct_tls_map(initfun.tls_map_starting_offset as c_int);
                    if widetag_of(native_pointer(initfun.lispfun))
                        == SIMPLE_FUN_WIDETAG
                        && crate::runtime::lisp_startup_options.noinform == 0
                    {
                        libc::fprintf(
                            crate::os_common::sb_stderr(),
                            c"Initial page table:\n".as_ptr(),
                        );
                        print_generation_stats();
                    }
                    sanity_check_loaded_core(initfun.lispfun);
                    libc::free(spaces.cast());
                    return initfun;
                }
                x if x == RUNTIME_OPTIONS_MAGIC => {}
                _ => lose_size(b"unknown core header entry\0", val),
            }
            ptr = ptr.add(remaining_len as usize);
        }
    }
}

/// `get_asm_routine_by_name`: find an assembler routine in the asm routines
/// component's name table.
///
/// # Safety
///
/// NAME must be a C string, and the asm routines component loaded.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn get_asm_routine_by_name(name: *const c_char, index: *mut c_int) -> *mut c_char {
    debug_assert!(!name.is_null(), "routine name must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let code = asm_routines_start as *const c_void;
        let ht = field(code, OFFSET_CODE__DEBUG_INFO);
        if ht != 0 {
            let table =
                native_pointer(field(native_pointer(ht).cast(), OFFSET_HASH_TABLE__PAIRS))
                    as *mut c_void;
            let len = vector_len(table);
            let data = (table as *mut u8).add(OFFSET_VECTOR__DATA) as *mut Lispobj;
            let mut i = 2;
            while i < len as usize {
                let sym = data.add(i).read_unaligned();
                if lowtag_of(sym) == OTHER_POINTER_LOWTAG as usize
                    && widetag_of(native_pointer(sym)) == SYMBOL_WIDETAG
                {
                    let sym_struct = native_pointer(sym);
                    let sym_name = symbol_name(sym_struct as *mut Lispobj);
                    if libc::strcmp(name, sym_name.add(OFFSET_VECTOR__DATA).cast()) == 0 {
                        let value = data.add(i + 1).read_unaligned();
                        if !index.is_null() {
                            let cons = native_pointer(value);
                            let cdr = field(cons.cast(), OFFSET_CONS__CDR);
                            let cdr = field(native_pointer(cdr).cast(), OFFSET_CONS__CDR);
                            *index = fixnum_value(cdr) as c_int;
                        }
                        let cons = native_pointer(value);
                        let car = field(cons.cast(), OFFSET_CONS__CAR);
                        return code_text_start(code).add(fixnum_value(car) as usize) as *mut c_char;
                    }
                }
                i += 2;
            }
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"WARNING: get_asm_routine_by_name(%s) failed\n".as_ptr(),
                name,
            );
        }
        if !index.is_null() {
            *index = 0;
        }
        core::ptr::null_mut()
    }
}

/// `asm_routine_poke`: overwrite a byte of an assembler routine.
///
/// # Safety
///
/// ROUTINE must name a routine, and the asm routines are writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn asm_routine_poke(routine: *const c_char, offset: c_int, byte: c_char) {
    debug_assert!(!routine.is_null(), "routine name must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let address = get_asm_routine_by_name(routine, core::ptr::null_mut());
        if !address.is_null() {
            *address.add(offset as usize) = byte;
        }
    }
}

/// `grvisit_context`.
pub struct GrvisitContext {
    seen: *mut crate::hopscotch::HopscotchTable,
    action: Option<unsafe extern "C" fn(Lispobj, *mut c_void)>,
    data: *mut c_void,
    depth: c_int,
    maxdepth: c_int,
}

/// `trace_sym`.
///
/// # Safety
///
/// SYM must point at a symbol, and CONTEXT a traversal.
unsafe fn trace_sym(ptr: Lispobj, sym: *mut c_void, context: *mut GrvisitContext) {
    // SAFETY: per the contract.
    unsafe {
        for offset in [OFFSET_SYMBOL__NAME, OFFSET_SYMBOL__VALUE, OFFSET_SYMBOL__INFO, OFFSET_SYMBOL__FDEFN] {
            let slot = field(sym, offset);
            if is_lisp_pointer(slot) {
                graph_visit(ptr, slot, context);
            }
        }
    }
}

/// `graph_visit`: walk the object graph from PTR.
///
/// # Safety
///
/// PTR must be a heap object or NIL, and CONTEXT a traversal.
unsafe fn graph_visit(referer: Lispobj, ptr: Lispobj, context: *mut GrvisitContext) {
    // SAFETY: per the contract.
    unsafe {
        if ptr == 0xFFFF_FFFF_DEAD_BEEF {
            lose_size(b"object contains a garbage word\0", referer);
        }
        let mut ptr = ptr;
        if lowtag_of(ptr) == 0xB && widetag_of(fun_function(ptr).cast()) == SIMPLE_FUN_WIDETAG {
            ptr = fun_code_tagged(fun_function(ptr));
        }
        if crate::hopscotch::hopscotch_get((*context).seen, ptr, 0) != 0 {
            return;
        }
        (*context).depth += 1;
        if (*context).depth > (*context).maxdepth {
            (*context).maxdepth = (*context).depth;
        }
        crate::hopscotch::hopscotch_insert((*context).seen, ptr, 1);
        if let Some(action) = (*context).action {
            action(ptr, (*context).data);
        }
        if lowtag_of(ptr) == 7 {
            let cons = native_pointer(ptr);
            let car = field(cons.cast(), OFFSET_CONS__CAR);
            if is_lisp_pointer(car) {
                graph_visit(ptr, car, context);
            }
            let cdr = field(cons.cast(), OFFSET_CONS__CDR);
            if is_lisp_pointer(cdr) {
                graph_visit(ptr, cdr, context);
            }
        } else {
            let obj = native_pointer(ptr);
            match widetag_of(obj) as usize {
                x if x == SIMPLE_VECTOR_WIDETAG as usize => {
                    let header = field(obj.cast(), 0);
                    let weak = (header
                        & (((1 << crate::genesis::flag_VectorWeak)
                            | (1 << crate::genesis::flag_VectorHashing))
                            << crate::genesis::ARRAY_FLAGS_POSITION))
                        == ((1 << crate::genesis::flag_VectorWeak)
                            << crate::genesis::ARRAY_FLAGS_POSITION);
                    if !weak {
                        let v = obj;
                        let len = vector_len(v.cast());
                        let data = obj.add(OFFSET_VECTOR__DATA) as *mut Lispobj;
                        for i in 0..len {
                            let item = data.add(i as usize).read_unaligned();
                            if is_lisp_pointer(item) {
                                graph_visit(ptr, item, context);
                            }
                        }
                    }
                }
                x if x == FUNCALLABLE_INSTANCE_WIDETAG as usize
                    || x == INSTANCE_WIDETAG as usize =>
                {
                    let layout = layout_word(obj);
                    graph_visit(ptr, layout, context);
                    let nwords = object_size(obj as *mut usize);
                    let (bits, bitmap_nwords) = layout_bitmap(layout_object(layout));
                    for i in 0..(nwords - 1) {
                        if bitmap_logbitp(i as usize, bits, bitmap_nwords) {
                            let item = obj.add(8 + (i as usize) * 8);
                            let value = (item as *const Lispobj).read_unaligned();
                            if is_lisp_pointer(value) {
                                graph_visit(ptr, value, context);
                            }
                        }
                    }
                    if layout != 0 && finalizer_node_layout_p(layout_object(layout)) {
                        let node = obj;
                        let node_next = field(node.cast(), 8);
                        if node_next != 0 && lowtag_of(node_next) == 0 {
                            let candidate = node_next | 3;
                            if is_lisp_pointer(candidate) {
                                graph_visit(ptr, candidate, context);
                            }
                        }
                        let so_key = field(node.cast(), 24);
                        if so_key != 0 {
                            let candidate = compute_lispobj(so_key as *mut Lispobj);
                            if is_lisp_pointer(candidate) {
                                graph_visit(ptr, candidate, context);
                            }
                        }
                    }
                }
                x if x == CODE_HEADER_WIDETAG as usize => {
                    let nwords = code_header_words(obj.cast());
                    for i in 2..nwords {
                        let item = (obj as *const Lispobj).add(i as usize).read_unaligned();
                        if is_lisp_pointer(item) {
                            graph_visit(ptr, item, context);
                        }
                    }
                    trace_linkage_cells(field(obj.cast(), OFFSET_CODE__FIXUPS), ptr, context);
                }
                x if x == SIMPLE_FUN_WIDETAG as usize => {
                    let fun_self = field(obj.cast(), OFFSET_SIMPLE_FUN__SELF);
                    let code = fun_self.wrapping_sub(2 * 8) + 0xB;
                    graph_visit(ptr, code, context);
                    let nwords = (field(obj.cast(), 0) & 0x7FFF) | 1;
                    for i in 2..=nwords {
                        let item = (obj as *const Lispobj).add(i).read_unaligned();
                        if is_lisp_pointer(item) {
                            graph_visit(ptr, item, context);
                        }
                    }
                }
                x if x == SYMBOL_WIDETAG as usize => {
                    trace_sym(ptr, obj as *mut c_void, context);
                    let index = symbol_linkage_index(obj.cast());
                    let linked = if index != 0 {
                        let cell = linkage_space.add(index as usize).read_unaligned();
                        if cell != 0 {
                            cell.wrapping_sub(2 * 8) + 11
                        } else {
                            0
                        }
                    } else {
                        0
                    };
                    if is_lisp_pointer(linked) {
                        graph_visit(ptr, linked, context);
                    }
                }
                x if x == FDEFN_WIDETAG as usize => {
                    let f = obj.cast();
                    let name = field(f, OFFSET_FDEFN__NAME);
                    if is_lisp_pointer(name) {
                        graph_visit(ptr, name, context);
                    }
                    let fun = field(f, OFFSET_FDEFN__FUN);
                    if is_lisp_pointer(fun) {
                        graph_visit(ptr, fun, context);
                    }
                    let raw = decode_fdefn_rawfun(f as *mut c_void);
                    if is_lisp_pointer(raw) {
                        graph_visit(ptr, raw, context);
                    }
                }
                _ => {
                    let widetag = widetag_of(obj);
                    if !leaf_obj_widetag_p(widetag) && widetag != 89 {
                        let nwords = object_size(obj as *mut usize);
                        for i in 1..nwords {
                            let item = (obj as *const Lispobj).add(i as usize).read_unaligned();
                            if is_lisp_pointer(item) {
                                graph_visit(ptr, item, context);
                            }
                        }
                    }
                }
            }
        }
        (*context).depth -= 1;
    }
}

/// `FUNCTION(ptr)`: the simple-fun a fun pointer refers to.
fn fun_function(ptr: Lispobj) -> *mut u8 {
    (ptr.wrapping_sub(0xB)) as *mut u8
}

/// `fun_code_tagged(...)`: the code object a simple-fun belongs to.
fn fun_code_tagged(fun: *mut u8) -> Lispobj {
    let header = unsafe { (fun as *const Lispobj).read_unaligned() };
    let offset = (header as u32) >> 8;
    // fun_code_header subtracts words, not bytes.
    let code = unsafe { fun.sub(offset as usize * 8) };
    make_lispobj(code.cast(), OTHER_POINTER_LOWTAG as usize)
}

/// `layout_depthN_id`, via the layout's id vector.
///
/// # Safety
///
/// LAYOUT must point at a layout.
unsafe fn layout_depth_n_id(n: usize, layout: *const u8) -> i32 {
    // SAFETY: per the contract.
    unsafe {
        let vector = layout.add(crate::offsets::OFFSET_LAYOUT__UW_ID_WORD0) as *const i32;
        vector.add(n - 2).read_unaligned()
    }
}

/// `finalizer_node_layout_p`.
///
/// # Safety
///
/// LAYOUT must point at a layout.
unsafe fn finalizer_node_layout_p(layout: *const u8) -> bool {
    // SAFETY: per the contract.
    unsafe { layout_depth_n_id(6, layout) == -121 }
}

/// `trace_linkage_cells`.
///
/// # Safety
///
/// PACKED_INT must be a code object's fixups, and CONTEXT a traversal.
unsafe fn trace_linkage_cells(packed_int: Lispobj, codeblob: Lispobj, context: *mut GrvisitContext) {
    // SAFETY: per the contract.
    unsafe {
        const SMALLVEC_ELTS: usize = (32768 - OFFSET_VECTOR__DATA) / 8;
        if packed_int == 0 {
            return;
        }
        let name_map = field(
            crate::support::static_space_address(LINKAGE_NAME_MAP_OFFSET) as *const c_void,
            OFFSET_SYMBOL__VALUE,
        );
        if name_map == 9 {
            return;
        }
        gc_assert(
            {
                let obj = native_pointer(name_map);
                lowtag_of(name_map) == OTHER_POINTER_LOWTAG as usize
                    && widetag_of(obj) == SIMPLE_VECTOR_WIDETAG
            },
            b"GC invariant lost: linkage name map\0",
        );
        let outer = native_pointer(name_map).cast::<c_void>();
        let mut unpacker = core::mem::MaybeUninit::<crate::var_io::VarintUnpacker>::uninit();
        let unpacker = unpacker.as_mut_ptr();
        varint_unpacker_init(unpacker, packed_int);
        let mut prev_index = 0;
        let mut index: c_int = 0;
        while varint_unpack(unpacker, &mut index) != 0 && index != 0 {
            index += prev_index;
            prev_index = index;
            let high = index as usize / SMALLVEC_ELTS;
            let low = index as usize % SMALLVEC_ELTS;
            let smallvec = ((outer as *const u8).add(OFFSET_VECTOR__DATA) as *const Lispobj)
                .add(high)
                .read_unaligned();
            gc_assert(
                lowtag_of(smallvec) == OTHER_POINTER_LOWTAG as usize,
                b"GC invariant lost: linkage name small vector\0",
            );
            let inner = native_pointer(smallvec);
            let name = (inner.add(OFFSET_VECTOR__DATA) as *const Lispobj)
                .add(low)
                .read_unaligned();
            gc_assert(is_lisp_pointer(name), b"GC invariant lost: linkage name\0");
            graph_visit(codeblob, name, context);
        }
    }
}

/// `visit_heap_from_static_roots`: the root tracing the heap verifier uses.
///
/// # Safety
///
/// REACHED must be a usable hopscotch table, and ACTION/DATA whatever the
/// caller wants called for each visited object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn visit_heap_from_static_roots(
    reached: *mut crate::hopscotch::HopscotchTable,
    action: Option<unsafe extern "C" fn(Lispobj, *mut c_void)>,
    data: *mut c_void,
) -> *mut GrvisitContext {
    // SAFETY: per the contract.
    unsafe {
        crate::hopscotch::hopscotch_create(reached, 1, 0, 1 << 18, 0);
        let context = libc::malloc(core::mem::size_of::<GrvisitContext>()) as *mut GrvisitContext;
        (*context).seen = reached;
        (*context).action = action;
        (*context).data = data;
        (*context).depth = 0;
        (*context).maxdepth = 0;
        trace_sym(
            nil(),
            crate::support::static_space_address(NIL_SYMBOL_SLOTS_OFFSET) as *mut c_void,
            context,
        );
        let mut where_ =
            (STATIC_SPACE_START + STATIC_SPACE_OBJECTS_OFFSET as usize) as *mut Lispobj;
        let end = static_space_free_pointer;
        while where_ < end {
            graph_visit(0, compute_lispobj(where_), context);
            where_ = where_.add(object_size(where_) as usize);
        }
        context
    }
}

/// `sanity_check_loaded_core` (compiled out unless DEBUG_CORE_LOADING).
fn sanity_check_loaded_core(_initial_function: Lispobj) {}

/// `page_scan_start_offset`, from gencgc-impl.h: decode the condensed
/// representation into a real byte offset.
///
/// # Safety
///
/// INDEX must be in the page table.
unsafe fn page_scan_start_offset(index: c_int) -> usize {
    // SAFETY: per the contract.
    unsafe {
        let stored = (page_table
            .add(index as usize * SIZEOF_PAGE + OFFSET_PAGE__SCAN_START_OFFSET_)
            as *const u32)
            .read_unaligned();
        if stored != u32::MAX {
            ((stored & !1) as usize)
                << (if stored & 1 != 0 {
                    GENCGC_PAGE_SHIFT - 1
                } else {
                    3
                })
        } else {
            let mut total: c_int = 0;
            loop {
                let lookback = index - total;
                let offset = (page_table
                    .add(lookback as usize * SIZEOF_PAGE + OFFSET_PAGE__SCAN_START_OFFSET_)
                    as *const u32)
                    .read_unaligned();
                total += (offset >> 1) as c_int;
                if offset != u32::MAX {
                    break;
                }
            }
            (total as usize) << GENCGC_PAGE_SHIFT
        }
    }
}

/// `gc_store_corefile_ptes`: write the page table for save.c.
///
/// # Safety
///
/// PTES must hold next_free_page entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_store_corefile_ptes(ptes: *mut c_void) {
    debug_assert!(unsafe { next_free_page } <= 0 || !ptes.is_null(), "page table output must be non-null");

    // SAFETY: per the contract.
    unsafe {
        for i in 0..next_free_page {
            let page = page_table.add(i as usize * SIZEOF_PAGE);
            let sso = page_scan_start_offset(i) as u64;
            let type_ = *page.add(OFFSET_PAGE__TYPE);
            let raw = (page.add(OFFSET_PAGE__WORDS_USED) as *const u16).read_unaligned();
            // The page table keeps the count in a bitfield above the
            // need-zerofill bit; the core stores the count itself.
            let words_used = (raw & PAGE_WORDS_USED_MASK as u16)
                >> PAGE_WORDS_USED_MASK.trailing_zeros();
            let entry = (ptes as *mut u8).add(i as usize * SIZEOF_COREFILE_PTE);
            entry.cast::<u64>().write_unaligned(sso | (type_ & 0x07) as u64);
            entry
                .add(8)
                .cast::<u16>()
                .write_unaligned(words_used | (type_ & 16 != 0) as u16);
        }
    }
}

/// The layout id vector's first word offset, used by layout_depth_n_id.
const _: () = assert!(crate::offsets::OFFSET_LAYOUT__UW_ID_WORD0 > 0);
/// SIZEOF_ALLOC_REGION is used by gc_allocate_ptes.
const _: () = assert!(SIZEOF_ALLOC_REGION > 0);
/// SIZEOF_INITFUNCTIONS is used by load_core_file.
const _: () = assert!(SIZEOF_INITFUNCTIONS > 0);
/// The traversal context is handed back to C, which allocates it here.
const _: () = assert!(core::mem::size_of::<GrvisitContext>() > 0);
