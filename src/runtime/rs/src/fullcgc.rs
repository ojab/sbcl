//! fullcgc.c: the mark-and-sweep collector used for full collections and
//! for tracing from an arena's roots.
//!
//! This is the Linux x86-64 GENCGC build: the mark region collector and the
//! architectures without the immobile spaces keep the C file.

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

use core::ffi::{c_int, c_long, c_void};

use crate::genesis::{
    CODE_HEADER_WIDETAG, FUN_POINTER_LOWTAG, FILLER_WIDETAG, FIXEDOBJ_SPACE_SIZE, GENCGC_PAGE_BYTES,
    IMMOBILE_CARD_BYTES, INSTANCE_POINTER_LOWTAG, LIST_POINTER_LOWTAG,
    OTHER_POINTER_LOWTAG, SIMPLE_FUN_WIDETAG, SIMPLE_VECTOR_WIDETAG, SYMBOL_WIDETAG,
    CLOSURE_WIDETAG, FDEFN_WIDETAG, WEAK_POINTER_WIDETAG,
};
use crate::offsets::{
    FREE_TLS_INDEX_OFFSET, LINKAGE_NAME_MAP_VALUE_OFFSET, OFFSET_CLOSURE__FUN,
    OFFSET_CODE__FIXUPS, OFFSET_FDEFN__FUN, OFFSET_FDEFN__NAME, OFFSET_HASH_TABLE__NEXT_WEAK_HASH_TABLE,
    OFFSET_HASH_TABLE__UW_FLAGS, OFFSET_PAGE__SCAN_START_OFFSET_, OFFSET_PAGE__TYPE,
    OFFSET_PAGE__WORDS_USED, OFFSET_SYMBOL__FDEFN, OFFSET_SYMBOL__INFO, OFFSET_SYMBOL__NAME,
    OFFSET_SYMBOL__VALUE, OFFSET_THREAD__BINDING_STACK_POINTER, OFFSET_THREAD__BINDING_STACK_START,
    OFFSET_THREAD__LISP_THREAD, OFFSET_THREAD__NEXT, OFFSET_VECTOR__DATA, OFFSET_VECTOR__LENGTH_,
    PAGE_WORDS_USED_MASK, SIZEOF_PAGE, T_SYMBOL_SLOTS_OFFSET, NIL_SYMBOL_SLOTS_OFFSET,
    WEAK_VECTOR_VISITED_BIT,
};
use crate::support::{
    Lispobj, N_WORD_BYTES, bitmap_logbitp, code_header_words, fixnump, gc_assert, header_widetag,
    instance_layout, instanceoid_length, instanceoid_widetag_p, is_lisp_pointer, layout_bitmap,
    layout_object, leaf_obj_widetag_p, native_pointer, nil, object_size, object_words,
    static_space_address, widetag_of, WORD_SHIFT,
};

unsafe extern "C" {
    static mut all_threads: *mut c_void;
    static mut dynamic_space_size: usize;
    static mut fixedobj_free_pointer: *mut Lispobj;
    static mut text_space_highwatermark: *mut Lispobj;
    static mut text_page_genmask: *mut u8;
    static mut tlsf_mem_start: *mut Lispobj;
    static mut page_table: *mut u8;
    static mut next_free_page: c_int;
    static mut gencgc_verbose: c_int;
    static mut lisp_init_function: Lispobj;
    static mut alloc_profile_data: Lispobj;
    static mut lisp_package_vector: Lispobj;
    static mut permgen_space_free_pointer: *mut Lispobj;
    static mut static_space_free_pointer: *mut Lispobj;
    static mut weak_pointer_chain: *mut c_void;
    static mut weak_vectors: *mut c_void;
    static mut weak_hash_tables: *mut c_void;
    static mut codeblob_freelist: Lispobj;
    static mut lisp_sig_handlers: [Lispobj; NSIG];

    fn in_arena_p(pointer: Lispobj, arena: *mut c_void) -> c_int;
    fn arena_set_mark_bit(pointer: Lispobj, arena: *mut c_void) -> c_int;
    fn markedp_in_arena(pointer: Lispobj, arena: *mut c_void) -> c_int;
    fn gc_dispose_private_pages();
    fn scan_finalizers();
    fn walk_generation(
        proc: unsafe extern "C" fn(*mut Lispobj, *mut Lispobj, *mut c_void) -> usize,
        generation: i8,
        arg: *mut c_void,
    ) -> usize;
    fn free_large_object(start: *mut Lispobj, end: *mut Lispobj);
    fn cull_weak_hash_tables(
        alivep: *const Option<unsafe extern "C" fn(Lispobj, Lispobj) -> c_int>,
    );
    fn test_weak_triggers(
        predicate: Option<unsafe extern "C" fn(Lispobj) -> bool>,
        mark: Option<unsafe extern "C" fn(Lispobj)>,
    ) -> bool;
    fn bindingstack_vals_visit(
        start: *mut Lispobj,
        end: *mut Lispobj,
        fun: Option<unsafe extern "C" fn(Lispobj)>,
    );
    fn scan_weak_hashtable(
        hash_table: *mut u8,
        predicate: Option<unsafe extern "C" fn(Lispobj, Lispobj) -> c_int>,
        scav_entry: Option<unsafe extern "C" fn(*mut Lispobj)>,
    ) -> bool;
    fn add_to_weak_vector_list(vector: *mut Lispobj, header: Lispobj);
    fn hopscotch_destroy(ht: *mut c_void);
    fn os_allocate(size: usize) -> *mut u8;
    fn os_deallocate(addr: *mut u8, size: usize);
}

use crate::gc_common::{
    code_fun_table, code_n_funs, code_text_start, compute_lispobj, find_page_index, is_header,
    lockfree_list_node_layout_p, page_address, symbol_linkage_index, fdefn_linkage_index,
};
use crate::immobile_space::{
    find_fixedobj_page_index, find_text_page_index, fixedobj_page_address, fixedobj_page_obj_align,
    immobile_obj_gen_bits,
};
use crate::offsets::NSIG;

const QBLOCK_BYTES: usize = 16384;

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

const QBLOCK_CAPACITY: usize = 1 + (QBLOCK_BYTES - core::mem::size_of::<Qblock>()) / N_WORD_BYTES;

static mut WORK_QUEUE: UnboundedQueue = UnboundedQueue {
    head_block: core::ptr::null_mut(),
    tail_block: core::ptr::null_mut(),
    recycler: core::ptr::null_mut(),
    tot_count: 0,
};
static mut LEAF_MARKED: c_int = 0;
static mut ARENA: *mut c_void = core::ptr::null_mut();
static mut FULLCGCMARKS: *mut usize = core::ptr::null_mut();
static mut MARKBITS_SIZE: usize = 0;
static mut FIXEDOBJ_INDEX_BIT_BIAS: isize = 0;
static mut TEXT_INDEX_BIT_BIAS: isize = 0;

/// `stray_pointer_source_obj`.
#[unsafe(no_mangle)]
pub static mut stray_pointer_source_obj: Lispobj = 0;
/// `stray_pointer_detector_fn`.
#[unsafe(no_mangle)]
pub static mut stray_pointer_detector_fn: Option<unsafe extern "C" fn(Lispobj) -> c_int> = None;

/// `gc_set_traced_arena`.
///
/// # Safety
///
/// A must be an arena, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_set_traced_arena(a: *mut c_void) {
    // SAFETY: a plain global.
    unsafe { ARENA = a };
}

/// `gc_enqueue`.
///
/// # Safety
///
/// OBJECT must be a Lisp pointer that is not a simple-fun.
unsafe fn gc_enqueue(object: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        gc_assert(is_lisp_pointer(object), b"enqueue of non-pointer\0");
        gc_assert(
            widetag_of(native_pointer(object)) != SIMPLE_FUN_WIDETAG,
            b"enqueue of simple-fun\0",
        );
        gc_worklist_enqueue(core::ptr::addr_of_mut!(WORK_QUEUE), object);
    }
}

/// `gc_dequeue`.
///
/// # Safety
///
/// The work queue must not be empty.
unsafe fn gc_dequeue() -> Lispobj {
    // SAFETY: per the contract.
    unsafe { gc_worklist_dequeue(core::ptr::addr_of_mut!(WORK_QUEUE)) }
}

fn dword_index(ptr: usize, base: usize) -> isize {
    ((ptr - base) >> (1 + WORD_SHIFT)) as isize
}

/// `ptr_to_bit_index`.
///
/// # Safety
///
/// POINTER must be a tagged Lisp object.
unsafe fn ptr_to_bit_index(pointer: Lispobj) -> isize {
    // SAFETY: per the contract.
    unsafe {
        if pointer == nil() {
            return -1;
        }
        let mut page = find_page_index(pointer as *mut c_void);
        if page >= 0 {
            return dword_index(
                pointer,
                crate::globals::DYNAMIC_SPACE_START,
            );
        }
        page = find_fixedobj_page_index(pointer as *mut c_void);
        if page >= 0 {
            return dword_index(pointer, crate::globals::FIXEDOBJ_SPACE_START)
                + FIXEDOBJ_INDEX_BIT_BIAS;
        }
        page = find_text_page_index(pointer as *mut c_void);
        if page >= 0 {
            return dword_index(pointer, crate::globals::TEXT_SPACE_START)
                + TEXT_INDEX_BIT_BIAS;
        }
        -1
    }
}

/// `pointer_survived_gc_yet`.
///
/// # Safety
///
/// The mark phase must have allocated its bit table.
unsafe fn pointer_survived_gc_yet(pointer: Lispobj) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let mark_index = ptr_to_bit_index(pointer);
        if mark_index < 0 {
            if !ARENA.is_null() {
                return markedp_in_arena(pointer, ARENA) != 0;
            }
            return true;
        }
        let word = mark_index as usize / 64;
        let bit = mark_index as usize % 64;
        ((*FULLCGCMARKS.add(word)) >> bit) & 1 != 0
    }
}

unsafe extern "C" fn pointer_survived_gc_yet_c(pointer: Lispobj) -> bool {
    // SAFETY: per the contract.
    unsafe { pointer_survived_gc_yet(pointer) }
}

/// `fullcgc_lispobj_livep`.
///
/// # Safety
///
/// Called during a full collection.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fullcgc_lispobj_livep(pointer: Lispobj) -> bool {
    // SAFETY: per the contract.
    unsafe { pointer_survived_gc_yet(pointer) }
}

/// `dump_marked_objects`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dump_marked_objects() {
    // SAFETY: the page table and mark bits are live during a collection.
    unsafe {
        libc::fprintf(crate::os_common::sb_stderr(), c"Marked objects:\n".as_ptr());
        let mut first = 0;
        let mut n = 0;
        while first < next_free_page {
            let last = contiguous_block_final_page(first);
            let mut where_ = page_address(first).cast::<Lispobj>();
            let limit = page_address(last)
                .cast::<Lispobj>()
                .add(page_words_used(last));
            while where_ < limit {
                let obj = compute_lispobj(where_);
                if pointer_survived_gc_yet(obj) {
                    n += 1;
                    libc::fprintf(
                        crate::os_common::sb_stderr(),
                        c" %lx\n".as_ptr(),
                        obj as libc::c_ulong,
                    );
                }
                where_ = where_.add(object_size(where_) as usize);
            }
            first = 1 + last;
        }
        libc::fprintf(
            crate::os_common::sb_stderr(),
            c"Total: %d\n".as_ptr(),
            n,
        );
    }
}

/// `__mark_obj`.
///
/// # Safety
///
/// POINTER must be a tagged Lisp object.
unsafe fn mark_obj(mut pointer: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        let base = native_pointer(pointer);
        let mut widetag;
        let mark_index = ptr_to_bit_index(pointer);
        if mark_index < 0 {
            if !ARENA.is_null() {
                let result = arena_set_mark_bit(pointer, ARENA);
                if result == 0 {
                    widetag = widetag_of(base);
                    if listp(pointer) || !leaf_obj_widetag_p(widetag) {
                        gc_enqueue(pointer);
                    } else {
                        LEAF_MARKED = 1;
                    }
                    return;
                }
            }
            let detector = *core::ptr::addr_of!(stray_pointer_detector_fn);
            if let Some(detector) = detector {
                detector(pointer);
            }
            return;
        }
        let mut wordindex = mark_index as usize / 64;
        let mut mark_index = mark_index;
        let bitmask = 1usize << (mark_index as usize % 64);
        if *FULLCGCMARKS.add(wordindex) & bitmask != 0 {
            return;
        }
        let mut base = base;
        widetag = widetag_of(base);
        if widetag == SIMPLE_FUN_WIDETAG {
            let codeblob = fun_code_header(base);
            mark_index -= ((base as usize - codeblob as usize) >> (1 + WORD_SHIFT)) as isize;
            wordindex = mark_index as usize / 64;
            base = codeblob.cast::<u8>();
            pointer = make_lispobj(base, OTHER_POINTER_LOWTAG);
            widetag = CODE_HEADER_WIDETAG;
        }
        *FULLCGCMARKS.add(wordindex) |= 1usize << (mark_index as usize % 64);
        if widetag == CODE_HEADER_WIDETAG {
            let nfuns = code_n_funs(base as *const Lispobj);
            if nfuns > 0 {
                let insts = code_text_start(base as *const Lispobj);
                let offsets = code_fun_table(base as *const Lispobj).sub(1);
                let mut i = 0;
                while i < nfuns {
                    let fun = insts.add(core::ptr::read_unaligned(offsets.offset(-i)) as usize);
                    gc_assert(
                        widetag_of(fun) == SIMPLE_FUN_WIDETAG,
                        b"bad simple-fun in code\0",
                    );
                    let offset = ((fun as usize - base as usize) >> (1 + WORD_SHIFT)) as isize;
                    let funmark = mark_index + offset;
                    *FULLCGCMARKS.add(funmark as usize / 64)
                        |= 1usize << (funmark as usize % 64);
                    i += 1;
                }
            }
        }
        if listp(pointer) || !leaf_obj_widetag_p(widetag) {
            gc_enqueue(pointer);
        } else {
            LEAF_MARKED = 1;
        }
    }
}

/// `gc_mark_obj`.
///
/// # Safety
///
/// A full collection's mark phase must be running.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_mark_obj(thing: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        if is_lisp_pointer(thing) {
            mark_obj(thing);
        }
    }
}

/// `gc_mark_obj_no_enq`.
///
/// # Safety
///
/// THING must be a heap pointer and the mark table must exist.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mark_obj_no_enq(thing: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        gc_assert(is_lisp_pointer(thing), b"gc_mark_obj_no_enq of non-pointer\0");
        let mark_index = ptr_to_bit_index(thing);
        let wordindex = mark_index as usize / 64;
        let bit = 1usize << (mark_index as usize % 64);
        *FULLCGCMARKS.add(wordindex) |= bit;
    }
}

/// The C name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_mark_obj_no_enq(thing: Lispobj) {
    // SAFETY: per the contract.
    unsafe { mark_obj_no_enq(thing) }
}

/// `mark_pair`.
///
/// # Safety
///
/// WHERE must point at a cons.
unsafe fn mark_pair(where_: *mut Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        gc_mark_obj(*where_);
        gc_mark_obj(*where_.add(1));
    }
}

/// `gc_mark_range`.
///
/// # Safety
///
/// WHERE must have COUNT readable words.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_mark_range(where_: *mut Lispobj, count: c_long) {
    debug_assert!(count >= 0 && (count == 0 || !where_.is_null()), "bad mark range");
    // SAFETY: per the contract.
    unsafe {
        let mut i = 0;
        while i < count {
            gc_mark_obj(*where_.add(i as usize));
            i += 1;
        }
    }
}

fn listp(obj: Lispobj) -> bool {
    obj & crate::genesis::LOWTAG_MASK as Lispobj == LIST_POINTER_LOWTAG as Lispobj
}

fn make_lispobj(ptr: *const u8, lowtag: u32) -> Lispobj {
    ptr as Lispobj | lowtag as Lispobj
}

/// `fun_code_header`.
///
/// # Safety
///
/// FUN must point at a simple-fun header.
unsafe fn fun_code_header(fun: *const u8) -> *mut Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let header = *fun.cast::<u32>();
        (fun as *mut Lispobj).sub((header >> 8) as usize)
    }
}

/// `vector_len`.
///
/// # Safety
///
/// V must point at a vector.
unsafe fn vector_len(v: *const Lispobj) -> isize {
    // SAFETY: per the contract.
    unsafe {
        (*(v as *const u8)
            .add(OFFSET_VECTOR__LENGTH_)
            .cast::<Lispobj>() as isize)
            >> crate::genesis::N_FIXNUM_TAG_BITS
    }
}

/// `vector_flagp`.
fn vector_flagp(header: Lispobj, flag: Lispobj) -> bool {
    header & (flag << crate::genesis::ARRAY_FLAGS_POSITION) != 0
}

/// `hashtable_weakp`.
///
/// # Safety
///
/// HT must point at a hash-table instance.
unsafe fn hashtable_weakp(ht: *const u8) -> bool {
    // SAFETY: per the contract.
    unsafe {
        (*(ht.add(OFFSET_HASH_TABLE__UW_FLAGS)).cast::<u32>()
            & crate::offsets::HASHTABLE_WEAKP_MASK as u32)
            != 0
    }
}

/// `hashtable_weakness`.
///
/// # Safety
///
/// HT must point at a hash-table instance.
unsafe fn hashtable_weakness(ht: *const u8) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        (*(ht.add(OFFSET_HASH_TABLE__UW_FLAGS)).cast::<u32>()
            >> crate::offsets::HASHTABLE_WEAKNESS_SHIFT) as c_int
    }
}

/// `linkage_cell_function`.
///
/// # Safety
///
/// INDEX must be a static-symbol linkage index.
unsafe fn linkage_cell_function(index: c_int) -> Lispobj {
    // SAFETY: linkage_space is set by the core loader.
    unsafe {
        if index == 0 {
            return 0;
        }
        let entry = *crate::coreparse::linkage_space.add(index as usize);
        if entry == 0 {
            0
        } else {
            entry - 2 * N_WORD_BYTES as Lispobj + crate::genesis::FUN_POINTER_LOWTAG as Lispobj
        }
    }
}

/// `weakptr_vectorp`.
fn weakptr_vectorp(header: Lispobj) -> bool {
    header & 0x100 == 0
}

/// `interesting_pointer_p`.
///
/// # Safety
///
/// The mark phase must be prepared.
unsafe fn interesting_pointer_p(pointer: Lispobj) -> bool {
    // SAFETY: per the contract.
    unsafe {
        ptr_to_bit_index(pointer) >= 0 || (!ARENA.is_null() && in_arena_p(pointer, ARENA) != 0)
    }
}

/// `TRACE_PAIR` for weak hash tables.
unsafe extern "C" fn trace_object_pair(where_: *mut Lispobj) {
    // SAFETY: per the contract.
    unsafe { mark_pair(where_) }
}

/// `trace_object_using_layout`.
///
/// # Safety
///
/// WHERE must be an instance-like object with NSLOTS slots.
unsafe fn trace_object_using_layout(layout: Lispobj, where_: *mut Lispobj, nslots: c_int) {
    // SAFETY: per the contract.
    unsafe {
        if layout == 0 {
            return;
        }
        gc_mark_obj(layout);
        let layout_ptr = layout_object(layout);
        if lockfree_list_node_layout_p(layout_ptr) {
            let next = *where_.add(1);
            if fixnump(next) && next != 0 {
                gc_mark_obj(next | INSTANCE_POINTER_LOWTAG as Lispobj);
            }
        }
        let (bits, _nwords) = layout_bitmap(layout_ptr);
        let mut i = 0;
        while i < nslots as usize {
            let slot = where_.add(1 + i);
            if bitmap_logbitp(i, bits, _nwords) && is_lisp_pointer(*slot) {
                gc_mark_obj(*slot);
            }
            i += 1;
        }
    }
}

/// `trace_object`.
///
/// # Safety
///
/// WHERE must point at an object.
unsafe fn trace_object(where_: *mut Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        let header = *where_;
        let widetag = header_widetag(header);
        if instanceoid_widetag_p(widetag) {
            trace_object_using_layout(
                instance_layout(where_ as *const u8),
                where_,
                instanceoid_length(header) as c_int,
            );
            return;
        }
        let mut scan_from: isize = 1;
        let mut scan_to = object_words(where_);
        match widetag {
            w if w == SIMPLE_VECTOR_WIDETAG => {
                if (*core::ptr::addr_of!(stray_pointer_detector_fn)).is_none()
                    && vector_flagp(header, crate::genesis::flag_VectorWeak as Lispobj)
                {
                    if !vector_flagp(header, crate::genesis::flag_VectorHashing as Lispobj) {
                        add_to_weak_vector_list(where_, header);
                        return;
                    }
                    let v = where_;
                    let plhash_table = v.add(
                        OFFSET_VECTOR__DATA / N_WORD_BYTES
                            + (vector_len(v) - 1) as usize,
                    );
                    let lhash_table = *plhash_table;
                    gc_mark_obj(lhash_table);
                    let hash_table = native_pointer(lhash_table) as *mut u8;
                    gc_assert(hashtable_weakp(hash_table), b"vector's hash-table is not weak\0");
                    gc_assert(
                        (*(hash_table.add(OFFSET_HASH_TABLE__NEXT_WEAK_HASH_TABLE)
                            .cast::<Lispobj>())) == nil(),
                        b"weak hash-table already queued\0",
                    );
                    let weakness = hashtable_weakness(hash_table);
                    let mut defer = true;
                    if weakness != 0 {
                        defer = scan_weak_hashtable(
                            hash_table,
                            ALIVEP_FUNS[weakness as usize],
                            Some(trace_object_pair),
                        );
                    }
                    if defer {
                        *(hash_table.add(OFFSET_HASH_TABLE__NEXT_WEAK_HASH_TABLE)
                            .cast::<Lispobj>()) = weak_hash_tables as Lispobj;
                        weak_hash_tables = hash_table as *mut c_void;
                    }
                    return;
                }
            }
            w if w == CLOSURE_WIDETAG => {
                let self_slot = where_.add(OFFSET_CLOSURE__FUN / N_WORD_BYTES);
                gc_mark_obj(*self_slot - 2 * N_WORD_BYTES as Lispobj + FUN_POINTER_LOWTAG as Lispobj);
                scan_from = 2;
            }
            w if w == CODE_HEADER_WIDETAG => {
                scan_to = code_header_words(where_ as *const u8) as isize;
                let code = where_;
                let smallvec_elts = (GENCGC_PAGE_BYTES as usize - OFFSET_VECTOR__DATA)
                    / N_WORD_BYTES;
                let linkages = *(code as *const u8).add(OFFSET_CODE__FIXUPS).cast::<Lispobj>();
                if linkages != 0 {
                    let name_map = *(crate::globals::STATIC_SPACE_START as *const Lispobj)
                        .add(LINKAGE_NAME_MAP_VALUE_OFFSET / N_WORD_BYTES);
                    gc_assert(
                        name_map & crate::genesis::LOWTAG_MASK as Lispobj
                            == OTHER_POINTER_LOWTAG as Lispobj,
                        b"linkage name map is not a vector\0",
                    );
                    let outer = native_pointer(name_map);
                    let mut unpacker = core::mem::zeroed::<crate::var_io::VarintUnpacker>();
                    crate::var_io::varint_unpacker_init(&mut unpacker, linkages);
                    let mut prev = 0i32;
                    loop {
                        let mut delta = 0i32;
                        if crate::var_io::varint_unpack(&mut unpacker, &mut delta) == 0
                            || delta == 0
                        {
                            break;
                        }
                        let index = prev + delta;
                        prev = index;
                        let high = index as u32 as usize / smallvec_elts;
                        let low = index as u32 as usize % smallvec_elts;
                        let smallvec = *outer
                            .add(OFFSET_VECTOR__DATA)
                            .cast::<Lispobj>()
                            .add(high);
                        gc_assert(
                            smallvec & crate::genesis::LOWTAG_MASK as Lispobj
                                == OTHER_POINTER_LOWTAG as Lispobj,
                            b"linkage name smallvec is not a vector\0",
                        );
                        let inner = native_pointer(smallvec);
                        gc_mark_obj(*inner.add(OFFSET_VECTOR__DATA).cast::<Lispobj>().add(low));
                    }
                }
            }
            w if w == SYMBOL_WIDETAG => {
                let s = where_ as *const u8;
                gc_mark_obj(*s.add(OFFSET_SYMBOL__NAME).cast::<Lispobj>());
                gc_mark_obj(*s.add(OFFSET_SYMBOL__VALUE).cast::<Lispobj>());
                gc_mark_obj(*s.add(OFFSET_SYMBOL__INFO).cast::<Lispobj>());
                gc_mark_obj(*s.add(OFFSET_SYMBOL__FDEFN).cast::<Lispobj>());
                gc_mark_obj(linkage_cell_function(symbol_linkage_index(where_)));
                return;
            }
            w if w == FDEFN_WIDETAG => {
                let f = where_ as *const u8;
                gc_mark_obj(*f.add(OFFSET_FDEFN__NAME).cast::<Lispobj>());
                gc_mark_obj(*f.add(OFFSET_FDEFN__FUN).cast::<Lispobj>());
                gc_mark_obj(linkage_cell_function(fdefn_linkage_index(where_)));
                return;
            }
            w if w == WEAK_POINTER_WIDETAG => {
                let value_slot = where_.add(1);
                if (*core::ptr::addr_of!(stray_pointer_detector_fn)).is_some() {
                    gc_mark_obj(*value_slot);
                } else if weakptr_vectorp(header) {
                    add_to_weak_vector_list(where_, header);
                } else if is_lisp_pointer(*value_slot) && interesting_pointer_p(*value_slot) {
                    crate::gc_common::add_to_weak_pointer_chain(where_);
                }
                return;
            }
            _ => {
                if leaf_obj_widetag_p(widetag) {
                    return;
                }
            }
        }
        let mut i = scan_from;
        while i < scan_to {
            gc_mark_obj(*where_.add(i as usize));
            i += 1;
        }
    }
}

/// `prepare_for_full_mark_phase`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prepare_for_full_mark_phase() {
    // SAFETY: called at the start of a collection, with the world stopped.
    unsafe {
        gc_queue_init(core::ptr::addr_of_mut!(WORK_QUEUE));
        let nbits_dynamic = (dynamic_space_size / (2 * N_WORD_BYTES)) as isize;
        let nbits_fixedobj = (FIXEDOBJ_SPACE_SIZE as usize / (2 * N_WORD_BYTES)) as isize;
        let nbits_text = (crate::immobile_space::text_space_size as usize / (2 * N_WORD_BYTES)) as isize;
        FIXEDOBJ_INDEX_BIT_BIAS = nbits_dynamic;
        TEXT_INDEX_BIT_BIAS = FIXEDOBJ_INDEX_BIT_BIAS + nbits_fixedobj;
        let nbytes = (nbits_dynamic + nbits_fixedobj + nbits_text) as usize / 8;
        let pagesize = crate::os_common::os_reported_page_size as usize;
        MARKBITS_SIZE = (nbytes + pagesize - 1) & !(pagesize - 1);
        FULLCGCMARKS = os_allocate(MARKBITS_SIZE).cast();
    }
}

/// `enqueue_static_like_range`.
///
/// # Safety
///
/// [WHERE, END) must be a static-like space.
unsafe fn enqueue_static_like_range(where_: *mut Lispobj, end: *mut Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        let mut where_ = where_;
        while where_ < end {
            let obj = compute_lispobj(where_);
            gc_enqueue(obj);
            where_ = where_.add(if listp(obj) { 2 } else { object_words(where_) as usize });
        }
    }
}

/// `test_all_weak_triggers`.
unsafe fn test_all_weak_triggers() -> bool {
    // SAFETY: the weak table is live.
    unsafe {
        loop {
            LEAF_MARKED = 0;
            if test_weak_triggers(
                Some(pointer_survived_gc_yet_c),
                Some(gc_mark_obj),
            ) {
                if (*WORK_QUEUE.head_block).count != 0 {
                    return true;
                }
                if LEAF_MARKED != 0 {
                    continue;
                }
            }
            return false;
        }
    }
}

/// `execute_full_mark_phase`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn execute_full_mark_phase() {
    // SAFETY: the world is stopped.
    unsafe {
        let mut before: libc::rusage = core::mem::zeroed();
        let mut after: libc::rusage = core::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut before);
        trace_object(static_space_address(T_SYMBOL_SLOTS_OFFSET) as *mut Lispobj);
        trace_object(static_space_address(NIL_SYMBOL_SLOTS_OFFSET) as *mut Lispobj);
        enqueue_static_like_range(
            static_space_address(0) as *mut Lispobj,
            static_space_free_pointer,
        );
        enqueue_static_like_range(
            crate::globals::permgen_bounds[0] as *mut Lispobj,
            permgen_space_free_pointer,
        );
        gc_mark_obj(lisp_package_vector);
        gc_mark_obj(lisp_init_function);
        gc_mark_obj(alloc_profile_data);
        loop {
            let ptr = gc_dequeue();
            stray_pointer_source_obj = ptr;
            if !listp(ptr) {
                trace_object(native_pointer(ptr) as *mut Lispobj);
            } else {
                mark_pair((ptr - LIST_POINTER_LOWTAG as Lispobj) as *mut Lispobj);
            }
            if (*WORK_QUEUE.head_block).count == 0 && !test_all_weak_triggers() {
                break;
            }
        }
        stray_pointer_source_obj = 0;
        gc_queue_destroy(core::ptr::addr_of_mut!(WORK_QUEUE));
        libc::getrusage(libc::RUSAGE_SELF, &mut after);
        if gencgc_verbose != 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"[Mark phase: ET=%f+%f sys+usr]\n".as_ptr(),
                timediff(before.ru_stime, after.ru_stime),
                timediff(before.ru_utime, after.ru_utime),
            );
        }
    }
}

fn timediff(before: libc::timeval, after: libc::timeval) -> libc::c_double {
    ((after.tv_sec - before.tv_sec) as libc::c_double
        + (after.tv_usec - before.tv_usec) as libc::c_double / 1_000_000.0)
        / 1.0
}

/// `local_smash_weak_pointers`.
unsafe fn local_smash_weak_pointers() {
    // SAFETY: the world is stopped after marking.
    unsafe {
        let mut wp = weak_pointer_chain as *mut Lispobj;
        while wp as usize != 1 {
            gc_assert(
                widetag_of(wp.cast()) == WEAK_POINTER_WIDETAG,
                b"bad weak pointer in chain\0",
            );
            let next = (*wp >> 16) as *mut Lispobj;
            *wp &= 0xffff;
            let pointee = *wp.add(1);
            gc_assert(is_lisp_pointer(pointee), b"weak pointer to non-pointer\0");
            if !pointer_survived_gc_yet(pointee) {
                *wp.add(1) = crate::genesis::UNBOUND_MARKER_WIDETAG as Lispobj;
            }
            wp = next;
        }
        weak_pointer_chain = core::ptr::without_provenance_mut(1);

        let mut vectors = weak_vectors as *mut Lispobj;
        while !vectors.is_null() {
            let vector = *vectors as *mut Lispobj;
            vectors = *vectors.add(1) as *mut Lispobj;
            let header = *vector;
            gc_assert(
                header & WEAK_VECTOR_VISITED_BIT as Lispobj != 0,
                b"weak vector not visited\0",
            );
            *vector ^= WEAK_VECTOR_VISITED_BIT as Lispobj;
            let len = vector_len(vector);
            let data = vector.add(OFFSET_VECTOR__DATA / N_WORD_BYTES);
            let mut i = 0;
            while i < len {
                let obj = *data.add(i as usize);
                if is_lisp_pointer(obj) && !pointer_survived_gc_yet(obj) {
                    *data.add(i as usize) = nil();
                }
                i += 1;
            }
        }
        weak_vectors = core::ptr::null_mut();
    }
}

fn page_type(page: c_int) -> u8 {
    // SAFETY: the caller passes a live page index.
    unsafe { *page_table.add(page as usize * SIZEOF_PAGE + OFFSET_PAGE__TYPE) }
}

fn page_words_used(page: c_int) -> usize {
    // SAFETY: the caller passes a live page index.
    unsafe {
        let raw = *(page_table.add(page as usize * SIZEOF_PAGE + OFFSET_PAGE__WORDS_USED)
            .cast::<u16>());
        (raw & PAGE_WORDS_USED_MASK as u16) as usize
    }
}

fn page_scan_start(page: c_int) -> u32 {
    // SAFETY: the caller passes a live page index.
    unsafe {
        *(page_table.add(page as usize * SIZEOF_PAGE + OFFSET_PAGE__SCAN_START_OFFSET_)
            .cast::<u32>())
    }
}

fn page_starts_contiguous_block(page: c_int) -> bool {
    page_scan_start(page) == 0
}

fn page_ends_contiguous_block(page: c_int) -> bool {
    page_words_used(page) < (GENCGC_PAGE_BYTES as usize / N_WORD_BYTES)
        || page_starts_contiguous_block(page + 1)
}

fn contiguous_block_final_page(first: c_int) -> c_int {
    let mut last = first;
    while !page_ends_contiguous_block(last) {
        last += 1;
    }
    last
}

/// `sweep_fixedobj_pages`.
unsafe fn sweep_fixedobj_pages() {
    // SAFETY: the world is stopped and the page table is live.
    unsafe {
        let space_base = crate::globals::FIXEDOBJ_SPACE_START;
        let bitmap_index_bias = FIXEDOBJ_INDEX_BIT_BIAS;
        let mut page = 0;
        loop {
            let mut obj = fixedobj_page_address(page).cast::<Lispobj>();
            if obj >= fixedobj_free_pointer {
                break;
            }
            let spacing = fixedobj_page_obj_align(page);
            if spacing == 0 {
                page += 1;
                continue;
            }
            let nwords = spacing as usize >> WORD_SHIFT;
            let limit = (obj as *mut u8)
                .add(IMMOBILE_CARD_BYTES as usize)
                .sub(spacing as usize)
                .cast::<Lispobj>();
            while obj <= limit {
                let header = *obj;
                if !fixnump(header) {
                    let index = bitmap_index_bias
                        + ((obj as usize - space_base) >> (1 + WORD_SHIFT)) as isize;
                    let livep = *FULLCGCMARKS.add(index as usize / 64)
                        & (1usize << (index as usize % 64));
                    if livep == 0 {
                        core::ptr::write_bytes(obj, 0, nwords);
                    }
                }
                obj = (obj as *mut u8).add(spacing as usize).cast();
            }
            page += 1;
        }
    }
}

/// `clobber_headered_object`.
///
/// # Safety
///
/// ADDR must point at a dead headered object.
unsafe fn clobber_headered_object(addr: *mut Lispobj, nwords: isize) {
    // SAFETY: per the contract.
    unsafe {
        let page = find_page_index(addr.cast());
        if page < 0 {
            if widetag_of(addr.cast()) == CODE_HEADER_WIDETAG {
                let bytes = addr as *mut u8;
                *bytes = FILLER_WIDETAG as u8;
                *bytes.add(2) = 0;
                *bytes.add(3) = 0;
                if addr >= tlsf_mem_start {
                    *addr.add(1) = codeblob_freelist;
                    codeblob_freelist = addr as Lispobj;
                }
            }
        } else if page_type(page) & crate::offsets::PAGE_TYPE_MASK as u8
            == crate::offsets::PAGE_TYPE_CODE as u8
        {
            *addr = make_filler_header(nwords as usize);
            *addr.add(1) = 0;
        } else {
            core::ptr::write_bytes(addr, 0, nwords as usize);
        }
    }
}

fn make_filler_header(nwords: usize) -> Lispobj {
    ((nwords as u64) << 32) as Lispobj | FILLER_WIDETAG as Lispobj
}

/// `sweep`.
///
/// # Safety
///
/// [WHERE, END) is a region of the heap.
unsafe fn sweep(where_: *mut Lispobj, end: *mut Lispobj, _arg: *mut c_void) -> usize {
    // SAFETY: per the contract.
    unsafe {
        let mut space_base = crate::globals::DYNAMIC_SPACE_START;
        let mut bitmap_index_bias = 0isize;
        if find_page_index(where_.cast()) < 0 {
            gc_assert(
                find_text_page_index(where_.cast()) >= 0,
                b"sweep of non-text immobile page\0",
            );
            space_base = crate::globals::TEXT_SPACE_START;
            bitmap_index_bias = TEXT_INDEX_BIT_BIAS;
        }
        let mut where_ = where_;
        while where_ < end {
            let word = *where_;
            let index = bitmap_index_bias
                + ((where_ as usize - space_base) >> (1 + WORD_SHIFT)) as isize;
            let livep = *FULLCGCMARKS.add(index as usize / 64)
                & (1usize << (index as usize % 64));
            let nwords;
            if is_header(word) {
                nwords = object_size(where_);
                if livep == 0 && header_widetag(word) != FILLER_WIDETAG {
                    clobber_headered_object(where_, nwords);
                }
            } else {
                nwords = 2;
                if livep == 0 {
                    *where_ = usize::MAX;
                    *where_.add(1) = usize::MAX;
                }
            }
            where_ = where_.add(nwords as usize);
        }
        0
    }
}

/// `sweep_possibly_large`.
unsafe extern "C" fn sweep_possibly_large(
    where_: *mut Lispobj,
    end: *mut Lispobj,
    arg: *mut c_void,
) -> usize {
    // SAFETY: walk_generation passes a live region.
    unsafe {
        let page = find_page_index(where_.cast());
        if page_type(page) & crate::offsets::SINGLE_OBJECT_FLAG as u8 != 0 {
            if !pointer_survived_gc_yet(where_ as Lispobj) {
                free_large_object(where_, end);
            }
        } else {
            sweep(where_, end, arg);
        }
        0
    }
}

/// `dispose_markbits`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dispose_markbits() {
    // SAFETY: the mark table is ours.
    unsafe {
        os_deallocate(FULLCGCMARKS.cast(), MARKBITS_SIZE);
        FULLCGCMARKS = core::ptr::null_mut();
        MARKBITS_SIZE = 0;
    }
}

/// `execute_full_sweep_phase`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn execute_full_sweep_phase() {
    // SAFETY: the world is stopped.
    unsafe {
        let mut words_zeroed = [0 as c_long; 1 + 6];
        local_smash_weak_pointers();
        gc_dispose_private_pages();
        cull_weak_hash_tables(ALIVEP_FUNS.as_ptr());
        scan_finalizers();
        core::ptr::write_bytes(
            words_zeroed.as_mut_ptr(),
            0,
            words_zeroed.len(),
        );
        sweep_fixedobj_pages();
        sweep(
            crate::globals::TEXT_SPACE_START as *mut Lispobj,
            text_space_highwatermark,
            words_zeroed.as_mut_ptr().cast(),
        );
        let aligned = (text_space_highwatermark as usize + IMMOBILE_CARD_BYTES as usize - 1)
            & !(IMMOBILE_CARD_BYTES as usize - 1);
        let npages = (aligned - crate::globals::TEXT_SPACE_START) / IMMOBILE_CARD_BYTES as usize;
        core::ptr::write_bytes(text_page_genmask, 0, npages);
        let mut where_ = crate::globals::TEXT_SPACE_START as *mut Lispobj;
        while where_ < text_space_highwatermark {
            if widetag_of(where_.cast()) == CODE_HEADER_WIDETAG {
                let page = find_text_page_index(where_.cast());
                *text_page_genmask.add(page as usize) |=
                    1 << immobile_obj_gen_bits(where_) as u8;
            }
            where_ = where_.add(object_size(where_) as usize);
        }
        walk_generation(sweep_possibly_large, -1, words_zeroed.as_mut_ptr().cast());
        if gencgc_verbose != 0 {
            libc::fprintf(crate::os_common::sb_stderr(), c"[Sweep phase: ".as_ptr());
            let mut i = 6;
            while i >= 0 {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c"%ld%s".as_ptr(),
                    words_zeroed[i as usize],
                    if i != 0 { c"+".as_ptr() } else { c"".as_ptr() },
                );
                i -= 1;
            }
            libc::fprintf(crate::os_common::sb_stderr(), c" words zeroed]\n".as_ptr());
        }
        dispose_markbits();
    }
}

/// `gc_trace_from_specified_roots`.
///
/// # Safety
///
/// ROOTS must be a live hopscotch table.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_trace_from_specified_roots(roots: *mut c_void) {
    debug_assert!(!roots.is_null(), "roots must be non-null");
    // SAFETY: per the contract.
    unsafe {
        prepare_for_full_mark_phase();
        let table = roots.cast::<crate::hopscotch::HopscotchTable>();
        if !table.is_null() {
            let t = &*table;
            let mut index = t.mask as i32 + t.hop_range - 1;
            while index >= 0 {
                let ptr = *t.keys.add(index as usize);
                if ptr != 0 {
                    gc_mark_obj(ptr);
                }
                index -= 1;
            }
        }
        hopscotch_destroy(roots);
        gc_mark_range(
            core::ptr::addr_of_mut!(lisp_sig_handlers).cast::<Lispobj>(),
            NSIG as c_long,
        );
        let mut th = all_threads;
        while !th.is_null() {
            let start = *(th as *const u8)
                .add(OFFSET_THREAD__BINDING_STACK_START)
                .cast::<*mut Lispobj>();
            let bsp = *(th as *const u8)
                .add(OFFSET_THREAD__BINDING_STACK_POINTER)
                .cast::<*mut Lispobj>();
            bindingstack_vals_visit(start, bsp, Some(gc_mark_obj));
            let from = (th as *mut u8)
                .add(OFFSET_THREAD__LISP_THREAD)
                .cast::<Lispobj>();
            let free_tls_index = *(static_space_address(FREE_TLS_INDEX_OFFSET)
                as *const u8)
                .add(OFFSET_SYMBOL__VALUE)
                .cast::<Lispobj>();
            let to = (th as *mut u8).add(free_tls_index);
            let nwords = (to as isize - from as isize) / N_WORD_BYTES as isize;
            gc_mark_range(from, nwords as c_long);
            th = *(th as *const u8)
                .add(OFFSET_THREAD__NEXT)
                .cast::<*mut c_void>();
        }
        execute_full_mark_phase();
    }
}

/// The four weak-hash-table liveness predicates.
static ALIVEP_FUNS: [Option<unsafe extern "C" fn(Lispobj, Lispobj) -> c_int>; 4] = [
    Some(survived_gc_yet_and),
    Some(survived_gc_yet_key),
    Some(survived_gc_yet_value),
    Some(survived_gc_yet_or),
];

unsafe extern "C" fn survived_gc_yet_key(key: Lispobj, _value: Lispobj) -> c_int {
    // SAFETY: per the contract.
    unsafe { (!is_lisp_pointer(key) || pointer_survived_gc_yet(key)) as c_int }
}

unsafe extern "C" fn survived_gc_yet_value(_key: Lispobj, value: Lispobj) -> c_int {
    // SAFETY: per the contract.
    unsafe { (!is_lisp_pointer(value) || pointer_survived_gc_yet(value)) as c_int }
}

unsafe extern "C" fn survived_gc_yet_and(key: Lispobj, value: Lispobj) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let key_nonpointer = !is_lisp_pointer(key);
        let val_nonpointer = !is_lisp_pointer(value);
        ((key_nonpointer || pointer_survived_gc_yet(key))
            && (val_nonpointer || pointer_survived_gc_yet(value))) as c_int
    }
}

unsafe extern "C" fn survived_gc_yet_or(key: Lispobj, value: Lispobj) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let key_nonpointer = !is_lisp_pointer(key);
        let val_nonpointer = !is_lisp_pointer(value);
        if key_nonpointer || val_nonpointer {
            return 1;
        }
        (pointer_survived_gc_yet(key) || pointer_survived_gc_yet(value)) as c_int
    }
}

// ------------------------------------------------------------------
// The queue from queue.h.

unsafe fn gc_queue_init(q: *mut UnboundedQueue) {
    // SAFETY: Q is a queue.
    unsafe {
        let block = os_allocate(QBLOCK_BYTES).cast::<Qblock>();
        (*q).head_block = block;
        (*q).tail_block = block;
        (*q).recycler = core::ptr::null_mut();
        (*block).next = core::ptr::null_mut();
        (*block).tail = 0;
        (*block).count = 0;
    }
}

unsafe fn gc_queue_empty_recyclebin(q: *mut UnboundedQueue) {
    // SAFETY: Q is a queue.
    unsafe {
        gc_assert((*q).head_block == (*q).tail_block, b"queue heads differ\0");
        let mut block = (*q).recycler;
        while !block.is_null() {
            let next = (*block).next;
            os_deallocate(block.cast(), QBLOCK_BYTES);
            block = next;
        }
        (*q).recycler = core::ptr::null_mut();
    }
}

unsafe fn gc_queue_destroy(q: *mut UnboundedQueue) {
    // SAFETY: Q is a queue.
    unsafe {
        gc_queue_empty_recyclebin(q);
        os_deallocate((*q).head_block.cast(), QBLOCK_BYTES);
        (*q).head_block = core::ptr::null_mut();
        (*q).tail_block = core::ptr::null_mut();
    }
}

unsafe fn gc_worklist_enqueue(q: *mut UnboundedQueue, elt: Lispobj) {
    // SAFETY: Q is a queue.
    unsafe {
        let mut block = (*q).tail_block;
        if (*block).count as usize == QBLOCK_CAPACITY {
            let mut next = (*q).recycler;
            if next.is_null() {
                next = os_allocate(QBLOCK_BYTES).cast();
            } else {
                (*q).recycler = (*next).next;
            }
            (*block).next = next;
            block = next;
            (*block).next = core::ptr::null_mut();
            (*block).tail = 0;
            (*block).count = 0;
            (*q).tail_block = block;
        }
        core::ptr::addr_of_mut!((*block).elements)
            .cast::<Lispobj>()
            .add((*block).tail as usize)
            .write(elt);
        (*block).tail += 1;
        if (*block).tail as usize == QBLOCK_CAPACITY {
            (*block).tail = 0;
        }
        (*block).count += 1;
    }
}

unsafe fn gc_worklist_dequeue(q: *mut UnboundedQueue) -> Lispobj {
    // SAFETY: Q is a queue.
    unsafe {
        let block = (*q).head_block;
        gc_assert((*block).count != 0, b"dequeue from empty queue\0");
        let index = (*block).tail - (*block).count;
        let slot = index + if index < 0 { QBLOCK_CAPACITY as c_int } else { 0 };
        let object = core::ptr::addr_of_mut!((*block).elements)
            .cast::<Lispobj>()
            .add(slot as usize)
            .read();
        (*block).count -= 1;
        if (*block).count == 0 {
            let next = (*block).next;
            if !next.is_null() {
                (*q).head_block = next;
                (*block).next = (*q).recycler;
                (*q).recycler = block;
            }
        }
        object
    }
}
