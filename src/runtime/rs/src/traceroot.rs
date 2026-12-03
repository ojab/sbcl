//! traceroot.c: the reverse-heap liveness tracker behind SEARCH-ROOTS.
//!
//! Given a list of weak pointers, find for each one a shortest path from a
//! GC root (a thread's stack, bindings or TLS, or a tenured/static object)
//! to the value the weak pointer points at.  The path is returned as a Lisp
//! list of (kind thread slot) followed by (object . wordindex) conses.
//!
//! The search inverts the heap: every pointer edge is recorded in a
//! hopscotch table keyed by its target, with a linked list of sources in a
//! scratchpad, then the graph is walked breadth-first with layers.  The
//! collector itself (spaces, generations, mark phase) stays in C; this is
//! the Linux x86-64 GENCGC build with the C stack as the control stack.
//! Other configurations keep the C file.

#![cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational,
    lisp_feature_immobile_space,
    lisp_feature_soft_card_marks,
    lisp_feature_c_stack_is_control_stack,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_mark_region_gc)
))]

use core::ffi::{c_char, c_int, c_long, c_void};
use core::ptr::null_mut;

use crate::genesis::{
    STATIC_SPACE_OBJECTS_OFFSET,
    ARRAY_FLAGS_POSITION, CLOSURE_WIDETAG, CODE_HEADER_WIDETAG, COMPLEX_RATIONAL_WIDETAG, CONS_SIZE, FILLER_WIDETAG,
    FDEFN_WIDETAG, FUNCALLABLE_INSTANCE_WIDETAG, FUN_POINTER_LOWTAG, GENCGC_CARD_SHIFT,
    HIGHEST_NORMAL_GENERATION, INSTANCE_POINTER_LOWTAG, INSTANCE_WIDETAG, LIST_POINTER_LOWTAG,
    LOWTAG_MASK, N_FIXNUM_TAG_BITS, N_WIDETAG_BITS, OTHER_POINTER_LOWTAG, RATIO_WIDETAG,
    SAP_SIZE, SAP_WIDETAG, SIMPLE_BASE_STRING_WIDETAG, SIMPLE_FUN_WIDETAG, SIMPLE_VECTOR_WIDETAG,
    SYMBOL_WIDETAG, UNBOUND_MARKER_WIDETAG, WEAK_POINTER_WIDETAG, WIDETAG_MASK,
};
use crate::hopscotch::{
    HOPSCOTCH_HASH_FUN_DEFAULT, HOPSCOTCH_HASH_FUN_MIX, HopscotchTable, hopscotch_containsp,
    hopscotch_create, hopscotch_destroy, hopscotch_get, hopscotch_get_ref, hopscotch_insert,
    hopscotch_put, hopscotch_reset,
};
use crate::offsets::{
    FREE_TLS_INDEX_VALUE_OFFSET, NIL_SYMBOL_SLOTS_END_OFFSET, NIL_SYMBOL_SLOTS_OFFSET,
    OFFSET_ALLOC_REGION__END_ADDR, OFFSET_ALLOC_REGION__FREE_POINTER,
    OFFSET_ALLOC_REGION__START_ADDR, OFFSET_CLOSURE__FUN, OFFSET_CONS__CAR, OFFSET_CONS__CDR,
    OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS, OFFSET_HASH_TABLE__UW_FLAGS,
    OFFSET_PACKAGE___NAME, OFFSET_SAP__POINTER, OFFSET_SYMBOL__FDEFN, OFFSET_SYMBOL__INFO,
    OFFSET_SYMBOL__NAME, OFFSET_SYMBOL__VALUE, SYMBOL_TLS_INDEX_OFFSET, SYMBOL_TLS_INDEX_SHIFT,
    SYMBOL_TLS_INDEX_WIDTH, OFFSET_THREAD__BINDING_STACK_POINTER, OFFSET_THREAD__BINDING_STACK_START,
    OFFSET_THREAD__CONTROL_STACK_END, OFFSET_THREAD__LISP_THREAD, OFFSET_THREAD__NEXT, OFFSET_VECTOR__DATA,
    OFFSET_VECTOR__LENGTH_, OFFSET_WEAK_POINTER__VALUE, PAGE_TYPE_CODE, PAGE_TYPE_CONS,
    SIZEOF_ALLOC_REGION, TLS_FREE_INTERRUPT_CONTEXT_INDEX,
};
use crate::support::{
    Lispobj, N_WORD_BYTES, bitmap_logbitp, code_header_words, fixnum_value,
    gc_assert, header_widetag, immobile_space_p, instance_layout, is_lisp_pointer, layout_bitmap,
    layout_depth2_id, lose, native_pointer, nil, object_size, widetag_of,
};
use crate::x86_64_linux_os::{os_context_fp_addr, os_context_sp_addr, visit_context_registers};

const ROOT_KIND_HEAP: c_int = 0;
const ROOT_KIND_CONTROL_STACK: c_int = 1;
const ROOT_KIND_BINDING_STACK: c_int = 2;
const ROOT_KIND_TLS: c_int = 3;
const NODE_SIZE: usize = 12; // struct { lispobj object; int wordindex; } __attribute__((packed))

type TracerootPointer = usize;

#[repr(C)]
struct Layer {
    nodes: *mut Node,
    next: *mut Layer,
    count: c_int,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Node {
    object: Lispobj,
    wordindex: c_int,
}

const _: () = assert!(core::mem::size_of::<Node>() == NODE_SIZE);

#[repr(C)]
#[derive(Clone, Copy)]
struct Scratchpad {
    base: *mut u8,
    free: *mut u8,
    end: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ScanState {
    n_objects: c_long,
    n_scanned_words: c_long,
    n_immediates: c_long,
    n_pointers: c_long,
    record_ptrs: c_int,
    inverted_heap: *mut HopscotchTable,
    scratchpad: Scratchpad,
    ignored_objects: Lispobj,
    keep_leaves: c_int,
}

/// The result of looking for a root.
struct ThreadRef {
    value: Lispobj,
    kind: c_int,
    thread: *mut c_void,
    pc: *mut c_char,
    tls_index: Lispobj,
}

unsafe extern "C" {
    fn sb_current_thread() -> *mut c_void;
    fn gc_gen_of(obj: Lispobj, defaultval: c_int) -> c_char;
    static mut gencgc_oldest_gen_to_gc: c_char;
    fn decode_fdefn_rawfun(fdefn: *mut c_void) -> Lispobj;
    fn search_all_gc_spaces(ptr: *mut c_void) -> *mut Lispobj;
    #[link_name = "walk_generation"]
    fn walk_generation_c(
        proc: unsafe extern "C" fn(*mut Lispobj, *mut Lispobj, *mut c_void) -> usize,
        generation: c_char,
        extra: *mut c_void,
    ) -> usize;
    fn gc_close_region(region: *mut c_void, page_type: c_int);
    fn gc_close_thread_regions(thread: *mut c_void, locking: c_int);
    fn collector_alloc_fallback(region: *mut c_void, nbytes: isize, page_type: c_int) -> *mut c_void;
    fn os_allocate(len: usize) -> *mut u8;
    fn os_deallocate(addr: *mut u8, len: usize);
    fn instance_classoid_name(instance: *const Lispobj) -> *const Lispobj;
    static widetag_names: [*const c_char; 64];
    static widetag_lowtag: [u8; 256];
    static mut gc_alloc_region: u8;
    static mut gc_card_mark: *mut u8;
    static gc_card_table_mask: isize;
    static os_reported_page_size: c_int;
    static mut static_space_free_pointer: *mut Lispobj;
    static mut fixedobj_free_pointer: *mut Lispobj;
    static mut text_space_highwatermark: *mut Lispobj;
    static mut page_table_pages: c_int;
}

#[unsafe(no_mangle)]
pub static mut heap_trace_verbose: c_int = 0;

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
            .add(OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS)
            .cast::<*mut c_void>();
        *base.add(n as usize)
    }
}

/// Read a word of a C struct.
///
/// # Safety
///
/// P + OFFSET must be readable as a Lispobj.
unsafe fn field(p: *const c_void, offset: usize) -> Lispobj {
    debug_assert!(!p.is_null(), "struct pointer must be non-null");

    // SAFETY: per the contract.
    unsafe { (p as *const u8).add(offset).cast::<Lispobj>().read_unaligned() }
}

/// Write a word of a C struct.
///
/// # Safety
///
/// P + OFFSET must be writable as a Lispobj.
unsafe fn set_field(p: *mut c_void, offset: usize, value: Lispobj) {
    debug_assert!(!p.is_null(), "struct pointer must be non-null");

    // SAFETY: per the contract.
    unsafe { (p as *mut u8).add(offset).cast::<Lispobj>().write_unaligned(value) }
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

fn listp(obj: Lispobj) -> bool {
    lowtag_of(obj) == LIST_POINTER_LOWTAG
}

fn instancep(obj: Lispobj) -> bool {
    lowtag_of(obj) == INSTANCE_POINTER_LOWTAG
}

fn functionp(obj: Lispobj) -> bool {
    lowtag_of(obj) == FUN_POINTER_LOWTAG
}

fn other_pointer_p(obj: Lispobj) -> bool {
    lowtag_of(obj) == OTHER_POINTER_LOWTAG
}

fn non_nil_symbol_p(obj: Lispobj) -> bool {
    // SAFETY: OBJ is a Lisp object.
    other_pointer_p(obj) && unsafe { widetag_of(native_pointer(obj)) } == SYMBOL_WIDETAG
}

/// `is_header`.
fn is_header(word: Lispobj) -> bool {
    // SAFETY: index is masked to 0..15.
    (unsafe { widetag_lowtag[word & WIDETAG_MASK as Lispobj] } & 0x80) != 0
}

/// `other_immediate_lowtag_p`.
fn other_immediate_lowtag_p(header: Lispobj) -> bool {
    (lowtag_of(header) & 3) == 1
}

/// `compute_lispobj`.
///
/// # Safety
///
/// BASE must point at an object header.
unsafe fn compute_lispobj(base: *const Lispobj) -> Lispobj {
    debug_assert!(!base.is_null(), "object must be non-null");

    // SAFETY: per the contract.
    unsafe {
        base as Lispobj | (widetag_lowtag[(*base) & WIDETAG_MASK as Lispobj] as Lispobj
            & LOWTAG_MASK as Lispobj)
    }
}

/// `leaf_obj_widetag_p`.
fn leaf_obj_widetag_p(widetag: u32) -> bool {
    ((0x3FFFFFA3E001690u64 >> (widetag >> 2)) & 1) != 0
}

/// `find_page_index`, from gencgc-impl.h.
///
/// # Safety
///
/// Plain globals only.
unsafe fn find_page_index(addr: usize) -> c_int {
    // SAFETY: plain globals.
    unsafe {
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

/// `readonly_space_p`.
///
/// # Safety
///
/// Plain globals only.
unsafe fn readonly_space_p(x: Lispobj) -> bool {
    // SAFETY: plain globals.
    unsafe { x >= crate::globals::READ_ONLY_SPACE_START && x < crate::globals::READ_ONLY_SPACE_END }
}

/// `relevant_ptr_p`.
///
/// # Safety
///
/// Plain globals and X.
unsafe fn relevant_ptr_p(x: Lispobj) -> bool {
    // SAFETY: per the callers' contract.
    unsafe { find_page_index(x) >= 0 || immobile_space_p(x) || readonly_space_p(x) }
}

/// `lockfree_list_node_layout_p` via its layout id.
///
/// # Safety
///
/// LAYOUT must point at a layout.
unsafe fn lockfree_list_node_layout_p(layout: *const u8) -> bool {
    // SAFETY: per the contract.
    unsafe { layout_depth2_id(layout) == crate::offsets::LFLIST_NODE_LAYOUT_ID as i32 }
}

/// `traceroot_gen_of`.
///
/// # Safety
///
/// OBJ must be a Lisp object (it is only called on pointers).
unsafe fn traceroot_gen_of(obj: Lispobj) -> c_int {
    // SAFETY: per the contract.
    unsafe { gc_gen_of(obj, -1) as c_int }
}

/// `canonical_obj`: a simple-fun stands for its code component.
///
/// # Safety
///
/// OBJ must be a Lisp object.
unsafe fn canonical_obj(obj: Lispobj) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        if functionp(obj) {
            let fun = native_pointer(obj);
            if widetag_of(fun) == SIMPLE_FUN_WIDETAG {
                return fun_code_tagged(fun as *mut u8);
            }
        }
        obj
    }
}

/// `fun_code_tagged`.
///
/// # Safety
///
/// FUN must point at a simple-fun.
unsafe fn fun_code_tagged(fun: *mut u8) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let header = (fun as *const Lispobj).read_unaligned();
        let offset = (header as u32) >> 8;
        let code = fun.sub(offset as usize * N_WORD_BYTES);
        make_lispobj(code, OTHER_POINTER_LOWTAG)
    }
}

/// `fun_taggedptr_from_self`.
fn fun_taggedptr_from_self(self_: Lispobj) -> Lispobj {
    self_ - 2 * N_WORD_BYTES as Lispobj + FUN_POINTER_LOWTAG as Lispobj
}

/// `vector_len`.
///
/// # Safety
///
/// V must point at a vector.
unsafe fn vector_len(v: *const c_void) -> isize {
    debug_assert!(!v.is_null(), "vector must be non-null");

    // SAFETY: per the contract.
    unsafe { (field(v, OFFSET_VECTOR__LENGTH_) as isize) >> N_FIXNUM_TAG_BITS }
}

/// `VectorWeak` / `VectorHashing` flag test.
fn vector_flagp(header: Lispobj, flag: Lispobj) -> bool {
    (header & (flag << ARRAY_FLAGS_POSITION)) != 0
}

/// `classify_obj`: a printable name for a containing object.
///
/// # Safety
///
/// PTR must be a Lisp pointer.
unsafe fn classify_obj(ptr: Lispobj) -> *const c_char {
    static mut BUF: [c_char; 8] = [0; 8];
    // SAFETY: per the contract.
    unsafe {
        match lowtag_of(ptr) {
            INSTANCE_POINTER_LOWTAG => {
                let name = instance_classoid_name(native_pointer(ptr).cast());
                if !name.is_null() && widetag_of(name.cast()) == SIMPLE_BASE_STRING_WIDETAG {
                    return name.cast::<u8>().add(2 * N_WORD_BYTES) as *const c_char;
                }
            }
            LIST_POINTER_LOWTAG => return c"cons".as_ptr(),
            FUN_POINTER_LOWTAG | OTHER_POINTER_LOWTAG => {
                return widetag_names[(widetag_of(native_pointer(ptr)) >> 2) as usize];
            }
            _ => {}
        }
        let buf = core::ptr::addr_of_mut!(BUF).cast::<c_char>();
        libc::sprintf(buf, c"#x%x".as_ptr(), widetag_of(native_pointer(ptr)));
        buf
    }
}

/// `add_to_layer`.
///
/// # Safety
///
/// OBJ points at an object, LAYER and CAPACITY are valid.
unsafe fn add_to_layer(
    obj: *mut Lispobj,
    wordindex: c_int,
    layer: *mut Layer,
    capacity: *mut c_int,
) {
    // SAFETY: per the contract.
    unsafe {
        let ptr = compute_lispobj(obj);
        let staticp = (ptr as usize) <= crate::globals::STATIC_SPACE_START
            + crate::genesis::STATIC_SPACE_SIZE as usize;
        let generation = if staticp {
            -1
        } else {
            traceroot_gen_of(ptr)
        };
        if heap_trace_verbose > 2 {
            let g = if staticp { b'S' as c_int } else { b'0' as c_int + generation };
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"  add_to_layer(%p,%d) = %s,g%c -> %p\n".as_ptr(),
                ptr as *mut c_void,
                wordindex,
                classify_obj(ptr),
                g,
                *obj.add(wordindex as usize) as *mut c_void,
            );
        }
        let count = (*layer).count;
        if count >= *capacity {
            *capacity = if *capacity != 0 { 2 * *capacity } else { 4 };
            let new = libc::realloc(
                (*layer).nodes.cast(),
                *capacity as usize * NODE_SIZE,
            ) as *mut Node;
            (*layer).nodes = new;
        }
        let node = (*layer).nodes.add(count as usize);
        (*node).object = ptr;
        (*node).wordindex = wordindex;
        (*layer).count = count + 1;
    }
}

/// `find_ref`: the word of SOURCE which references TARGET, or -1.
///
/// # Safety
///
/// SOURCE must point at an object.
unsafe fn find_ref(source: *mut Lispobj, target: Lispobj) -> c_int {
    debug_assert!(!source.is_null(), "source must be non-null");

    // SAFETY: per the contract.
    unsafe {
        macro_rules! check_ptr {
            ($index:expr, $value:expr) => {
                if canonical_obj($value) == target {
                    return $index;
                }
            };
        }

        let word = *source;
        if !is_header(word) {
            check_ptr!(0, *source);
            check_ptr!(1, *source.add(1));
            return -1;
        }
        let mut scan_limit = object_size(source);
        let widetag = widetag_of(source.cast());
        match widetag {
            INSTANCE_WIDETAG | FUNCALLABLE_INSTANCE_WIDETAG => {
                let layout = instance_layout(source.cast());
                check_ptr!(0, layout);
                if layout != 0 {
                    let (bits, nwords) = layout_bitmap(native_pointer(layout));
                    let mut i = 1;
                    while i < scan_limit {
                        if bitmap_logbitp((i - 1) as usize, bits, nwords) {
                            check_ptr!(i as c_int, *source.add(i as usize));
                        }
                        i += 1;
                    }
                }
                return -1;
            }
            CLOSURE_WIDETAG => {
                check_ptr!(
                    1,
                    fun_taggedptr_from_self(field(source.cast(), OFFSET_CLOSURE__FUN))
                );
            }
            CODE_HEADER_WIDETAG => {
                scan_limit = code_header_words(source.cast()) as isize;
            }
            SYMBOL_WIDETAG => {
                check_ptr!((OFFSET_SYMBOL__VALUE / N_WORD_BYTES) as c_int, field(source.cast(), OFFSET_SYMBOL__VALUE));
                check_ptr!((OFFSET_SYMBOL__INFO / N_WORD_BYTES) as c_int, field(source.cast(), OFFSET_SYMBOL__INFO));
                check_ptr!((OFFSET_SYMBOL__FDEFN / N_WORD_BYTES) as c_int, field(source.cast(), OFFSET_SYMBOL__FDEFN));
                check_ptr!((OFFSET_SYMBOL__NAME / N_WORD_BYTES) as c_int, field(source.cast(), OFFSET_SYMBOL__NAME));
                return -1;
            }
            FDEFN_WIDETAG => {
                check_ptr!(3, decode_fdefn_rawfun(source.cast()));
                scan_limit = 3;
            }
            _ => {}
        }
        let mut i = 1;
        while i < scan_limit {
            check_ptr!(i as c_int, *source.add(i as usize));
            i += 1;
        }
        -1
    }
}

/// `interestingp`.
///
/// # Safety
///
/// TARGETS must be a live table.
unsafe fn interestingp(ptr: Lispobj, targets: *mut HopscotchTable) -> bool {
    // SAFETY: per the contract.
    unsafe { is_lisp_pointer(ptr) && hopscotch_containsp(targets, ptr) != 0 }
}

/// `valid_ambiguous_pointer_p`: does PTR start an object, possibly interior?
///
/// # Safety
///
/// PTR is a word from a stack or register.
unsafe fn valid_ambiguous_pointer_p(ptr: Lispobj, registerp: c_int) -> *mut Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let start = search_all_gc_spaces(ptr as *mut c_void);
        if start.is_null() {
            return null_mut();
        }
        if compute_lispobj(start) == ptr {
            return start;
        }
        let widetag = widetag_of(start.cast());
        if widetag == CODE_HEADER_WIDETAG || widetag == FUNCALLABLE_INSTANCE_WIDETAG {
            return start;
        }
        if registerp != 0
            && widetag == INSTANCE_WIDETAG
            && ptr == start as Lispobj
            && instance_layout(start.cast()) != 0
            && lockfree_list_node_layout_p(native_pointer(instance_layout(start.cast())))
        {
            return start;
        }
        null_mut()
    }
}

#[unsafe(no_mangle)]
static mut cur_thread_stackptr_at_entry: usize = 0;

/// `get_register_context`.
///
/// # Safety
///
/// TH must be a live thread.
unsafe fn get_register_context(th: *mut c_void) -> *mut c_void {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if th != sb_current_thread()
            && read_tls(th, TLS_FREE_INTERRUPT_CONTEXT_INDEX) == make_fixnum(1)
        {
            return nth_interrupt_context(th, 0);
        }
        null_mut()
    }
}

/// `get_stackptr`.
///
/// # Safety
///
/// TH must be a live thread.
unsafe fn get_stackptr(th: *mut c_void) -> *mut Lispobj {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if th == sb_current_thread() {
            return cur_thread_stackptr_at_entry as *mut Lispobj;
        }
        #[cfg(lisp_feature_nonstop_foreign_call)]
        {
            let csp = field(th, crate::offsets::OFFSET_THREAD__CONTROL_STACK_POINTER);
            if csp != 0 {
                return csp as *mut Lispobj;
            }
        }
        let context = get_register_context(th);
        if !context.is_null() {
            return *os_context_sp_addr(context) as *mut Lispobj;
        }
        lose(b"No stack pointer for thread\0")
    }
}

/// `deduce_thread_pc`: find the return address of the frame containing ADDR.
///
/// # Safety
///
/// TH must be a live thread; ADDR a stack address.
unsafe fn deduce_thread_pc(th: *mut c_void, addr: *mut *mut c_void) -> *mut c_char {
    // SAFETY: per the contract.
    unsafe {
        let mut fp: *mut usize;
        core::arch::asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags));
        let mut return_pc: *mut c_char = null_mut();
        if th != sb_current_thread() {
            let i = fixnum_value(read_tls(th, TLS_FREE_INTERRUPT_CONTEXT_INDEX));
            let c = nth_interrupt_context(th, i as c_int - 1);
            fp = *os_context_fp_addr(c) as *mut usize;
        }
        loop {
            if (addr as usize) < fp as usize {
                return return_pc;
            }
            let prev_fp = *fp;
            if prev_fp == 0
                || prev_fp < fp as usize
                || prev_fp >= field(th, OFFSET_THREAD__CONTROL_STACK_END)
            {
                return null_mut();
            }
            return_pc = *fp.add(1) as *mut c_char;
            fp = prev_fp as *mut usize;
        }
    }
}

/// `deduce_thread`: the thread whose control stack holds POINTER.
///
/// # Safety
///
/// The world must be stopped.
unsafe fn deduce_thread(pointer: usize, pc: *mut *mut c_char) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        *pc = null_mut();
        let mut th = crate::globals::all_threads;
        while !th.is_null() {
            let mut stackptr = get_stackptr(th);
            let end = field(th, OFFSET_THREAD__CONTROL_STACK_END) as *mut Lispobj;
            while (stackptr as usize) < (end as usize) {
                let obj = valid_ambiguous_pointer_p(*stackptr, 0);
                if !obj.is_null() && compute_lispobj(obj) == pointer {
                    *pc = deduce_thread_pc(th, stackptr.cast());
                    return th;
                }
                stackptr = stackptr.add(1);
            }
            th = field(th, OFFSET_THREAD__NEXT) as *mut c_void;
        }
        null_mut()
    }
}

/// `tls_index_of`.
///
/// # Safety
///
/// S must point at a symbol.
unsafe fn tls_index_of(s: *const c_void) -> u32 {
    // SAFETY: per the contract.
    unsafe {
        let bits = (s as *const u8)
            .add(SYMBOL_TLS_INDEX_OFFSET)
            .cast::<u32>()
            .read_unaligned();
        let mask = if SYMBOL_TLS_INDEX_WIDTH >= 32 {
            u32::MAX
        } else {
            (1u32 << SYMBOL_TLS_INDEX_WIDTH) - 1
        };
        (bits >> SYMBOL_TLS_INDEX_SHIFT) & mask
    }
}

/// `tls_index_ok`: is TLSINDEX not one of the ignored symbols?
///
/// # Safety
///
/// IGNORED_OBJECTS is 0 or a vector.
unsafe fn tls_index_ok(tlsindex: Lispobj, ignored_objects: *mut Lispobj) -> bool {
    // SAFETY: per the contract.
    unsafe {
        if !ignored_objects.is_null() {
            let len = vector_len(ignored_objects.cast());
            let mut i = len - 1;
            while i >= 0 {
                let x = *(ignored_objects as *const u8).add(OFFSET_VECTOR__DATA + i as usize * N_WORD_BYTES).cast::<Lispobj>();
                if non_nil_symbol_p(x) && tls_index_of(native_pointer(x).cast()) == tlsindex as u32 {
                    return false;
                }
                i -= 1;
            }
        }
        true
    }
}

/// `table_intersect`: any key common to both tables.
///
/// # Safety
///
/// Both tables must be live.
unsafe fn table_intersect(
    mut tbl1: *mut HopscotchTable,
    mut tbl2: *mut HopscotchTable,
) -> usize {
    // SAFETY: per the contract.
    unsafe {
        if (*tbl2).count < (*tbl1).count {
            core::mem::swap(&mut tbl1, &mut tbl2);
        }
        let mut i = (*tbl1).max_key_index();
        while i >= 0 {
            let key = *(*tbl1).keys.add(i as usize);
            if key != 0 && hopscotch_containsp(tbl2, key) != 0 {
                return key;
            }
            i -= 1;
        }
        0
    }
}

/// `examine_threads`.
///
/// # Safety
///
/// The world must be stopped and the tables live.
unsafe fn examine_threads(
    targets: *mut HopscotchTable,
    stack_roots: *mut HopscotchTable,
    ignored_objects: *mut Lispobj,
) -> ThreadRef {
    // SAFETY: per the contract.
    unsafe {
        let mut result = ThreadRef {
            value: 0,
            kind: ROOT_KIND_HEAP,
            thread: null_mut(),
            pc: null_mut(),
            tls_index: 0,
        };

        let root = table_intersect(targets, stack_roots);
        if root != 0 {
            let mut pc: *mut c_char = null_mut();
            result.thread = deduce_thread(root, &mut pc);
            result.kind = ROOT_KIND_CONTROL_STACK;
            result.value = root;
            result.pc = pc;
            return result;
        }

        let mut th = crate::globals::all_threads;
        while !th.is_null() {
            // Thread-local storage.
            result.kind = ROOT_KIND_TLS;
            let free_tls_slot = (crate::globals::STATIC_SPACE_START + FREE_TLS_INDEX_VALUE_OFFSET)
                as *const Lispobj;
            let end = (free_tls_slot.read() + th as usize) as *mut Lispobj;
            let mut where_ = (th as *mut u8).add(OFFSET_THREAD__LISP_THREAD) as *mut Lispobj;
            while (where_ as usize) < (end as usize) {
                if interestingp(*where_, targets)
                    && tls_index_ok(
                        (where_ as usize - th as usize) as Lispobj,
                        ignored_objects,
                    )
                {
                    result.thread = th;
                    result.tls_index = (where_ as usize - th as usize) as Lispobj;
                    result.value = *where_;
                    return result;
                }
                where_ = where_.add(1);
            }

            // Binding stack.
            result.kind = ROOT_KIND_BINDING_STACK;
            let mut where_ =
                field(th, OFFSET_THREAD__BINDING_STACK_START) as *mut Lispobj;
            let end = field(th, OFFSET_THREAD__BINDING_STACK_POINTER) as *mut Lispobj;
            while (where_ as usize) < (end as usize) {
                if interestingp(*where_, targets) {
                    result.thread = th;
                    result.tls_index = *where_.add(1);
                    result.value = *where_;
                    return result;
                }
                where_ = where_.add(2);
            }

            th = field(th, OFFSET_THREAD__NEXT) as *mut c_void;
        }
        result.kind = ROOT_KIND_HEAP;
        result
    }
}

/// `free_graph`.
///
/// # Safety
///
/// LAYER must be a chain from malloc.
unsafe fn free_graph(mut layer: *mut Layer) {
    // SAFETY: per the contract.
    unsafe {
        while !layer.is_null() {
            libc::free((*layer).nodes.cast());
            let next = (*layer).next;
            libc::free(layer.cast());
            layer = next;
        }
    }
}

/// `find_node`.
///
/// # Safety
///
/// LAYER must be live.
unsafe fn find_node(layer: *const Layer, ptr: Lispobj) -> *mut Node {
    // SAFETY: per the contract.
    unsafe {
        let mut i = (*layer).count - 1;
        while i >= 0 {
            let node = (*layer).nodes.add(i as usize);
            if (*node).object == ptr {
                return node;
            }
            i -= 1;
        }
        null_mut()
    }
}

/// `maybe_show_object_name`: print a symbol's package-qualified name.
///
/// # Safety
///
/// OBJ must be a Lisp object and STREAM writable.
unsafe fn maybe_show_object_name(obj: Lispobj, stream: *mut libc::FILE) {
    // SAFETY: per the contract.
    unsafe {
        if lowtag_of(obj) == OTHER_POINTER_LOWTAG
            && widetag_of(native_pointer(obj)) == SYMBOL_WIDETAG
        {
            libc::fputc(b',' as c_int, stream);
            let package = crate::backtrace::symbol_package(native_pointer(obj).cast());
            if package == nil() {
                libc::fprintf(stream, c"#:".as_ptr());
            } else {
                let package_name = field(native_pointer(package).cast(), OFFSET_PACKAGE___NAME);
                crate::print::safely_show_lstring(
                    native_pointer(package_name).cast(),
                    0,
                    stream,
                );
                libc::fputs(c"::".as_ptr(), stream);
            }
            let name = crate::print::symbol_name(native_pointer(obj).cast());
            crate::print::safely_show_lstring(name.cast(), 0, stream);
        }
    }
}

/// `root_p`: is stopping at PTR acceptable under CRITERION?
///
/// # Safety
///
/// PTR must be a Lisp pointer.
unsafe fn root_p(ptr: Lispobj, criterion: c_int) -> bool {
    // SAFETY: per the contract.
    unsafe {
        if ptr >= crate::globals::STATIC_SPACE_START
            && ptr < crate::globals::STATIC_SPACE_START + crate::genesis::STATIC_SPACE_SIZE as usize
        {
            return true;
        }
        criterion < 2
            && traceroot_gen_of(ptr)
                > (if criterion != 0 {
                    HIGHEST_NORMAL_GENERATION as c_int
                } else {
                    gencgc_oldest_gen_to_gc as c_int
                })
    }
}

/// An alloc_region by index in gc_alloc_region[].
fn alloc_region(index: usize) -> *mut u8 {
    // SAFETY: the array is a plain global of six regions.
    unsafe { core::ptr::addr_of_mut!(gc_alloc_region).add(index * SIZEOF_ALLOC_REGION) }
}

/// `gc_general_alloc`, from gencgc-impl.h.
///
/// # Safety
///
/// REGION must be a collector alloc region.
unsafe fn gc_general_alloc(region: *mut u8, nbytes: isize, page_type: c_int) -> *mut u8 {
    // SAFETY: per the contract.
    unsafe {
        let free = field(region.cast(), OFFSET_ALLOC_REGION__FREE_POINTER) as *mut u8;
        let new_free = free.add(nbytes as usize);
        if new_free <= field(region.cast(), OFFSET_ALLOC_REGION__END_ADDR) as *mut u8 {
            set_field(
                region.cast(),
                OFFSET_ALLOC_REGION__FREE_POINTER,
                new_free as Lispobj,
            );
            return free;
        }
        collector_alloc_fallback(region.cast(), nbytes, page_type) as *mut u8
    }
}

/// `mkcons`.
///
/// # Safety
///
/// Allocation may run; the caller must be in the GC's allocation context.
unsafe fn mkcons(car: Lispobj, cdr: Lispobj) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let cons = gc_general_alloc(
            alloc_region(5),
            (CONS_SIZE as isize) * N_WORD_BYTES as isize,
            PAGE_TYPE_CONS as c_int,
        );
        (cons.add(OFFSET_CONS__CAR).cast::<Lispobj>()).write_unaligned(car);
        (cons.add(OFFSET_CONS__CDR).cast::<Lispobj>()).write_unaligned(cdr);
        make_lispobj(cons, LIST_POINTER_LOWTAG)
    }
}

/// `liststar3`.
///
/// # Safety
///
/// As for mkcons.
unsafe fn liststar3(x: Lispobj, y: Lispobj, z: Lispobj) -> Lispobj {
    // SAFETY: per the contract.
    unsafe { mkcons(x, mkcons(y, z)) }
}

/// `make_sap`.
///
/// # Safety
///
/// As for mkcons.
unsafe fn make_sap(value: *mut c_char) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let sap = gc_general_alloc(
            alloc_region(2),
            (SAP_SIZE as isize) * N_WORD_BYTES as isize,
            crate::offsets::PAGE_TYPE_UNBOXED as c_int,
        );
        (sap.cast::<Lispobj>()).write_unaligned(
            ((1usize << N_WIDETAG_BITS) | SAP_WIDETAG as usize) as Lispobj,
        );
        (sap.add(OFFSET_SAP__POINTER).cast::<*mut c_char>()).write_unaligned(value);
        make_lispobj(sap, OTHER_POINTER_LOWTAG)
    }
}

/// `trace1`: find a shortest path to OBJECT.
///
/// # Safety
///
/// The world must be stopped and the tables/scratchpad live.
#[allow(clippy::too_many_arguments)]
unsafe fn trace1(
    object: Lispobj,
    targets: *mut HopscotchTable,
    visited: *mut HopscotchTable,
    graph: *mut HopscotchTable,
    scratchpad: *mut Scratchpad,
    ignored_objects: *mut Lispobj,
    stack_roots: *mut HopscotchTable,
    criterion: c_int,
) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let mut anchor: *mut Node = null_mut();
        let mut top_layer: *mut Layer = null_mut();
        let mut layer_capacity: c_int;

        hopscotch_put(targets, object, 1);
        let mut thread_ref: Lispobj = 0;
        let mut examined: ThreadRef;
        loop {
            examined = examine_threads(targets, stack_roots, ignored_objects);
            if examined.value != 0 {
                thread_ref = examined.value;
                break;
            }
            let layer = libc::malloc(core::mem::size_of::<Layer>()) as *mut Layer;
            (*layer).nodes = null_mut();
            (*layer).count = 0;
            (*layer).next = top_layer;
            top_layer = layer;
            layer_capacity = 0;
            if heap_trace_verbose != 0 {
                libc::printf(c"Next layer: Looking for %d object(s)\n".as_ptr(), (*targets).count);
            }
            let mut i = (*targets).max_key_index();
            while i >= 0 {
                let target = *(*targets).keys.add(i as usize);
                i -= 1;
                if target == 0 {
                    continue;
                }
                let mut list = hopscotch_get(graph, target, 0) as TracerootPointer;
                if heap_trace_verbose > 1 {
                    let mut list1 = list;
                    libc::fprintf(
                        crate::os_common::sb_stderr(),
                        c"target=%p srcs=".as_ptr(),
                        target as *mut c_void,
                    );
                    while list1 != 0 {
                        let cell = (*scratchpad).base.add(list1).cast::<TracerootPointer>();
                        let ptr = cell.read() as *mut Lispobj;
                        if hopscotch_containsp(visited, ptr as Lispobj) != 0 {
                            libc::fprintf(
                                crate::os_common::sb_stderr(),
                                c"%p ".as_ptr(),
                                ptr as *mut c_void,
                            );
                        } else {
                            let nwords = object_size(ptr);
                            libc::fprintf(
                                crate::os_common::sb_stderr(),
                                c"%p+%d ".as_ptr(),
                                ptr as *mut c_void,
                                nwords as c_int,
                            );
                        }
                        list1 = cell.add(1).read();
                    }
                    libc::fputc(b'\n' as c_int, crate::os_common::sb_stderr());
                }
                while list != 0 && anchor.is_null() {
                    let cell = (*scratchpad).base.add(list).cast::<TracerootPointer>();
                    let ptr = cell.read() as *mut Lispobj;
                    list = cell.add(1).read();
                    if hopscotch_containsp(visited, ptr as Lispobj) != 0 {
                        continue;
                    }
                    let wordindex = find_ref(ptr, target);
                    if wordindex == -1 {
                        if heap_trace_verbose != 0 {
                            libc::fprintf(
                                crate::os_common::sb_stderr(),
                                c"Strange: no ref from %p to %p\n".as_ptr(),
                                ptr as *mut c_void,
                                target as *mut c_void,
                            );
                        }
                        continue;
                    }
                    hopscotch_insert(visited, ptr as Lispobj, 1);
                    add_to_layer(ptr, wordindex, top_layer, &mut layer_capacity);
                    if root_p(ptr as Lispobj, criterion) {
                        if heap_trace_verbose != 0 {
                            libc::fprintf(
                                crate::os_common::sb_stderr(),
                                c"Stopping at %p: tenured\n".as_ptr(),
                                ptr as *mut c_void,
                            );
                        }
                        anchor = (*top_layer).nodes.add(((*top_layer).count - 1) as usize);
                    }
                }
            }
            if (*top_layer).count == 0 {
                if heap_trace_verbose != 0 {
                    libc::fprintf(
                        crate::os_common::sb_stderr(),
                        c"Failure tracing from %p. Current targets:\n".as_ptr(),
                        object as *mut c_void,
                    );
                    let mut i = (*targets).max_key_index();
                    while i >= 0 {
                        let target = *(*targets).keys.add(i as usize);
                        if target != 0 {
                            libc::fprintf(
                                crate::os_common::sb_stderr(),
                                c"%p".as_ptr(),
                                target as *mut c_void,
                            );
                            libc::fprintf(
                                crate::os_common::sb_stderr(),
                                c"(g%d,".as_ptr(),
                                traceroot_gen_of(target),
                            );
                            libc::fputs(classify_obj(target), crate::os_common::sb_stderr());
                            maybe_show_object_name(target, crate::os_common::sb_stderr());
                            libc::fprintf(
                                crate::os_common::sb_stderr(),
                                c") ".as_ptr(),
                            );
                        }
                        i -= 1;
                    }
                    libc::fputc(b'\n' as c_int, crate::os_common::sb_stderr());
                }
                free_graph(top_layer);
                return 0;
            }
            if heap_trace_verbose > 1 {
                libc::printf(
                    c"Found %d object(s)\n".as_ptr(),
                    (*top_layer).count,
                );
            }
            if !anchor.is_null() {
                break;
            }
            hopscotch_reset(targets);
            let nodes = (*top_layer).nodes;
            let mut i = (*top_layer).count - 1;
            while i >= 0 {
                let ptr = (*nodes.add(i as usize)).object;
                hopscotch_put(targets, ptr, 1);
                i -= 1;
            }
        }

        let path_node;
        let mut path;
        if thread_ref != 0 {
            if !top_layer.is_null() {
                anchor = find_node(top_layer, thread_ref);
                gc_assert(!anchor.is_null(), b"traceroot: no anchor\0");
            }
            if examined.kind == ROOT_KIND_BINDING_STACK || examined.kind == ROOT_KIND_TLS {
                path_node = liststar3(
                    make_fixnum(examined.kind as isize),
                    examined.thread as Lispobj,
                    examined.tls_index,
                );
            } else {
                path_node = liststar3(
                    make_fixnum(examined.kind as isize),
                    examined.thread as Lispobj,
                    make_sap(examined.pc),
                );
            }
        } else {
            if heap_trace_verbose != 0 {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c"Anchor object is @ %p. word[%d]\n".as_ptr(),
                    native_pointer((*anchor).object) as *mut c_void,
                    (*anchor).wordindex,
                );
            }
            path_node = liststar3(0, 0, 0);
        }

        path = mkcons(path_node, nil());
        while !top_layer.is_null() {
            let next = *anchor;
            let ptr = next.object;
            let wordindex = next.wordindex;
            path = mkcons(mkcons(ptr, make_fixnum(wordindex as isize)), path);
            let mut target = *native_pointer(ptr).cast::<Lispobj>().add(wordindex as usize);
            if wordindex == 0 && (instancep(ptr) || functionp(ptr)) {
                target = instance_layout(native_pointer(ptr));
            } else if wordindex == 1
                && functionp(ptr)
                && widetag_of(native_pointer(ptr)) == CLOSURE_WIDETAG
            {
                target = fun_taggedptr_from_self(target);
            } else if wordindex == 3
                && lowtag_of(ptr) == OTHER_POINTER_LOWTAG
                && widetag_of(native_pointer(ptr)) == FDEFN_WIDETAG
            {
                target = decode_fdefn_rawfun(native_pointer(ptr).cast_mut().cast());
            }
            target = canonical_obj(target);
            let next_layer = (*top_layer).next;
            libc::free((*top_layer).nodes.cast());
            libc::free(top_layer.cast());
            top_layer = next_layer;
            if !top_layer.is_null() {
                anchor = find_node(top_layer, target);
                gc_assert(!anchor.is_null(), b"traceroot: no anchor in layer\0");
            } else {
                gc_assert(object == target, b"traceroot: path does not end at object\0");
            }
        }
        path
    }
}

/// `record_ptr`: add SOURCE to the inverted-heap list keyed by TARGET.
///
/// # Safety
///
/// SS and its scratchpad/inverted heap must be live.
unsafe fn record_ptr(source: *mut Lispobj, target: Lispobj, ss: *mut ScanState) -> bool {
    // SAFETY: per the contract.
    unsafe {
        if (*ss).keep_leaves == 0
            && !listp(target)
            && leaf_obj_widetag_p(widetag_of(native_pointer(target)))
        {
            return false;
        }
        let target = canonical_obj(target);
        let new_cell = (*ss).scratchpad.free.cast::<TracerootPointer>();
        let next = new_cell.add(2);
        gc_assert(
            (next as *mut u8) <= (*ss).scratchpad.end,
            b"undersized scratchpad\0",
        );
        (*ss).scratchpad.free = next as *mut u8;
        if (*ss).scratchpad.free > (*ss).scratchpad.end {
            lose(b"undersized scratchpad\0");
        }
        new_cell.write(source as TracerootPointer);
        let valref = hopscotch_get_ref((*ss).inverted_heap, target).cast::<TracerootPointer>();
        new_cell.add(1).write(*valref);
        *valref = new_cell as usize - (*ss).scratchpad.base as usize;
        true
    }
}

/// `ignorep`.
///
/// # Safety
///
/// IGNORED_OBJECTS must be a vector.
unsafe fn ignorep(base_ptr: *mut Lispobj, ignored_objects: Lispobj) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let v = native_pointer(ignored_objects);
        let len = vector_len(v.cast());
        let data = v.cast::<u8>().add(OFFSET_VECTOR__DATA).cast::<Lispobj>();
        let mut i = len - 1;
        while i >= 0 {
            if native_pointer(*data.add(i as usize)) == base_ptr.cast() {
                return true;
            }
            i -= 1;
        }
        false
    }
}

/// The per-range tallies of build_refs.
#[derive(Default)]
struct Tally {
    n_scanned_words: c_long,
    n_immediates: c_long,
    n_pointers: c_long,
}

/// `check_ptr`, as used by build_refs.
///
/// # Safety
///
/// WHERE points at an object; SS live.
unsafe fn note_ptr(ss: *mut ScanState, where_: *mut Lispobj, x: Lispobj, t: &mut Tally) {
    // SAFETY: per the contract.
    unsafe {
        if (*ss).record_ptrs == 0 {
            t.n_scanned_words += 1;
            if !is_lisp_pointer(x) {
                t.n_immediates += 1;
            } else if relevant_ptr_p(x) {
                t.n_pointers += 1;
            }
        } else if is_lisp_pointer(x) && relevant_ptr_p(x) {
            record_ptr(where_, x, ss);
        }
    }
}

/// `build_refs` for one object: scan it, returning its word count.
///
/// # Safety
///
/// WHERE points at an object and SS is live.
unsafe fn scan_object(where_: *mut Lispobj, ss: *mut ScanState) -> isize {
    debug_assert!(!where_.is_null() && !ss.is_null(), "object and state must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if (*ss).ignored_objects != 0 && ignorep(where_, (*ss).ignored_objects) {
            return object_size(where_);
        }
        let mut tally = Tally::default();
        let nwords;
        let word = *where_;
        let mut scan_generic = true;
        let mut scan_limit;

        if !is_header(word) {
            nwords = 2;
            note_ptr(ss, where_, *where_, &mut tally);
            note_ptr(ss, where_, *where_.add(1), &mut tally);
        } else {
            nwords = object_size(where_);
            scan_limit = nwords;
            let widetag = header_widetag(word);
            if leaf_obj_widetag_p(widetag) {
                scan_generic = false;
            } else {
                match widetag {
                    INSTANCE_WIDETAG | FUNCALLABLE_INSTANCE_WIDETAG => {
                        let layout = instance_layout(where_.cast());
                        note_ptr(ss, where_, layout, &mut tally);
                        if layout != 0 {
                            let (bits, nbits) = layout_bitmap(native_pointer(layout));
                            let mut i = 1;
                            while i < scan_limit {
                                if bitmap_logbitp((i - 1) as usize, bits, nbits) {
                                    note_ptr(ss, where_, *where_.add(i as usize), &mut tally);
                                }
                                i += 1;
                            }
                        }
                        scan_generic = false;
                    }
                    CLOSURE_WIDETAG => {
                        note_ptr(
                            ss,
                            where_,
                            fun_taggedptr_from_self(field(where_.cast(), OFFSET_CLOSURE__FUN)),
                            &mut tally,
                        );
                    }
                    CODE_HEADER_WIDETAG => {
                        scan_limit = code_header_words(where_.cast()) as isize;
                    }
                    SYMBOL_WIDETAG => {
                        note_ptr(ss, where_, field(where_.cast(), OFFSET_SYMBOL__VALUE), &mut tally);
                        note_ptr(ss, where_, field(where_.cast(), OFFSET_SYMBOL__INFO), &mut tally);
                        note_ptr(ss, where_, field(where_.cast(), OFFSET_SYMBOL__FDEFN), &mut tally);
                        note_ptr(ss, where_, field(where_.cast(), OFFSET_SYMBOL__NAME), &mut tally);
                        scan_generic = false;
                    }
                    FDEFN_WIDETAG => {
                        note_ptr(ss, where_, decode_fdefn_rawfun(where_.cast()), &mut tally);
                        scan_limit = 3;
                    }
                    SIMPLE_VECTOR_WIDETAG => {
                        if vector_flagp(word, 1) {
                            if !vector_flagp(word, 4) {
                                scan_generic = false;
                            } else {
                                let data = where_.add(2);
                                let kv_vector_len = vector_len(where_.cast());
                                let lhash_table =
                                    *data.add(kv_vector_len as usize - 1);
                                gc_assert(instancep(lhash_table), b"not an instance\0");
                                let hash_table = native_pointer(lhash_table);
                                let weakness =
                                    ((field(hash_table.cast(), OFFSET_HASH_TABLE__UW_FLAGS)
                                        as u64)
                                        >> 6) as c_int;
                                let high_water_mark = fixnum_value(*data);
                                if weakness == 1 || weakness == 2 {
                                    let start = if weakness == 1 { 3 } else { 2 };
                                    let end = 2 * (high_water_mark + 1);
                                    let mut i = start;
                                    while i < end {
                                        note_ptr(
                                            ss,
                                            where_,
                                            *data.add(i as usize),
                                            &mut tally,
                                        );
                                        i += 2;
                                    }
                                    scan_generic = false;
                                }
                            }
                        }
                    }
                    FILLER_WIDETAG => {
                        scan_generic = false;
                    }
                    _ => {
                        if !(other_immediate_lowtag_p(widetag as Lispobj)
                            && (widetag_lowtag[widetag as usize] & LOWTAG_MASK as u8) != 0)
                        {
                            lose(b"Unknown widetag\0");
                        }
                        if widetag == WEAK_POINTER_WIDETAG
                            || widetag == COMPLEX_RATIONAL_WIDETAG
                            || widetag == RATIO_WIDETAG
                        {
                            scan_generic = false;
                        }
                    }
                }
            }
            if scan_generic {
                if widetag == SIMPLE_VECTOR_WIDETAG && (*ss).record_ptrs != 0 {
                    let mut prev_interesting_ptr: Lispobj = 0;
                    let mut i = 1;
                    while i < scan_limit {
                        let pointer = *where_.add(i as usize);
                        if is_lisp_pointer(pointer)
                            && relevant_ptr_p(pointer)
                            && pointer != prev_interesting_ptr
                            && record_ptr(where_, pointer, ss)
                        {
                            prev_interesting_ptr = pointer;
                        }
                        i += 1;
                    }
                } else {
                    let mut i = 1;
                    while i < scan_limit {
                        note_ptr(ss, where_, *where_.add(i as usize), &mut tally);
                        i += 1;
                    }
                }
            }
        }
        if (*ss).record_ptrs == 0 {
            (*ss).n_objects += 1;
            (*ss).n_scanned_words += tally.n_scanned_words;
            (*ss).n_immediates += tally.n_immediates;
            (*ss).n_pointers += tally.n_pointers;
        }
        nwords
    }
}

/// `build_refs`: walk a range of objects.
unsafe extern "C" fn build_refs(
    mut where_: *mut Lispobj,
    end: *mut Lispobj,
    arg: *mut c_void,
) -> usize {
    // SAFETY: the caller provides a valid range and scan state.
    unsafe {
        let ss = arg as *mut ScanState;
        where_ = next_object(where_, 0, end);
        while !where_.is_null() {
            let nwords = scan_object(where_, ss);
            where_ = next_object(where_, nwords as usize, end);
        }
        0
    }
}

/// `next_object`.
fn next_object(previous: *mut Lispobj, size: usize, end: *mut Lispobj) -> *mut Lispobj {
    debug_assert!(!previous.is_null() && !end.is_null(), "range must be non-null");
    debug_assert!(previous as usize <= end as usize, "range must be ordered");

    // The C comparison is `previous + size >= end`, which also excludes a
    // final object that ends exactly at END.
    if (previous as usize) + size * N_WORD_BYTES >= end as usize {
        null_mut()
    } else {
        // SAFETY: the caller only advances within the range.
        unsafe { previous.add(size) }
    }
}

/// `show_tally`.
///
/// # Safety
///
/// SS must be live.
unsafe fn show_tally(
    old: (c_long, c_long, c_long, c_long),
    ss: *const ScanState,
    space: &core::ffi::CStr,
) {
    // SAFETY: per the contract.
    unsafe {
        if heap_trace_verbose != 0 && (*ss).record_ptrs == 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"%s space: %ld objs, %ld ptrs, %ld immediates\n".as_ptr(),
                space.as_ptr(),
                (*ss).n_objects - old.0,
                (*ss).n_pointers - old.3,
                ((*ss).n_scanned_words - (*ss).n_pointers)
                    - (old.1 - old.3),
            );
        }
    }
}

/// `scan_spaces`.
///
/// # Safety
///
/// SS must be live.
unsafe fn scan_spaces(ss: *mut ScanState) {
    debug_assert!(!ss.is_null(), "scan state must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let old = ((*ss).n_objects, (*ss).n_scanned_words, (*ss).n_immediates, (*ss).n_pointers);
        build_refs(
            (crate::globals::STATIC_SPACE_START + NIL_SYMBOL_SLOTS_OFFSET) as *mut Lispobj,
            (crate::globals::STATIC_SPACE_START + NIL_SYMBOL_SLOTS_END_OFFSET) as *mut Lispobj,
            ss.cast(),
        );
        build_refs(
            (crate::globals::STATIC_SPACE_START + STATIC_SPACE_OBJECTS_OFFSET as usize)
                as *mut Lispobj,
            static_space_free_pointer,
            ss.cast(),
        );
        show_tally(old, ss, c"static");

        let old = ((*ss).n_objects, (*ss).n_scanned_words, (*ss).n_immediates, (*ss).n_pointers);
        build_refs(
            (crate::globals::FIXEDOBJ_SPACE_START) as *mut Lispobj,
            fixedobj_free_pointer,
            ss.cast(),
        );
        show_tally(old, ss, c"fixedobj");

        let old = ((*ss).n_objects, (*ss).n_scanned_words, (*ss).n_immediates, (*ss).n_pointers);
        build_refs(
            (crate::globals::TEXT_SPACE_START) as *mut Lispobj,
            text_space_highwatermark,
            ss.cast(),
        );
        show_tally(old, ss, c"text");

        let old = ((*ss).n_objects, (*ss).n_scanned_words, (*ss).n_immediates, (*ss).n_pointers);
        let _ = walk_generation_c(build_refs, -1, ss.cast());
        show_tally(old, ss, c"dynamic");
    }
}

/// `compute_heap_inverse`.
///
/// # Safety
///
/// The world must be stopped.
unsafe fn compute_heap_inverse(
    keep_leaves: bool,
    ignored_objects: Lispobj,
    scratchpad: *mut Scratchpad,
) -> *mut HopscotchTable {
    // SAFETY: per the contract.
    unsafe {
        let mut ss = ScanState {
            n_objects: 0,
            n_scanned_words: 0,
            n_immediates: 0,
            n_pointers: 0,
            record_ptrs: 0,
            inverted_heap: null_mut(),
            scratchpad: Scratchpad {
                base: null_mut(),
                free: null_mut(),
                end: null_mut(),
            },
            ignored_objects,
            keep_leaves: keep_leaves as c_int,
        };
        if heap_trace_verbose != 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"Pass 1: Counting heap objects...\n".as_ptr(),
            );
        }
        scan_spaces(&mut ss);
        let mut size: i32 = 1 << 19;
        while ss.n_objects > size as c_long {
            size <<= 1;
        }
        if heap_trace_verbose != 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"Pass 2: Inverting heap. Initial size=%d objects\n".as_ptr(),
                size,
            );
        }
        ss.inverted_heap = libc::malloc(core::mem::size_of::<HopscotchTable>())
            as *mut HopscotchTable;
        hopscotch_create(
            ss.inverted_heap,
            HOPSCOTCH_HASH_FUN_MIX,
            core::mem::size_of::<TracerootPointer>() as i32,
            size,
            0,
        );
        let scratchpad_min_size =
            (1 + ss.n_pointers as usize) * 2 * core::mem::size_of::<TracerootPointer>();
        let pagesize = os_reported_page_size as usize;
        let scratchpad_size = (scratchpad_min_size + pagesize - 1) & !(pagesize - 1);
        ss.scratchpad.base = os_allocate(scratchpad_size);
        gc_assert(!ss.scratchpad.base.is_null(), b"scratchpad allocation failed\0");
        ss.scratchpad.free =
            ss.scratchpad.base.add(2 * core::mem::size_of::<TracerootPointer>());
        ss.scratchpad.end = ss.scratchpad.base.add(scratchpad_size);
        if heap_trace_verbose != 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"Scratchpad: %lu bytes\n".as_ptr(),
                scratchpad_size as core::ffi::c_ulong,
            );
        }
        let mut before: libc::rusage = core::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut before);
        ss.record_ptrs = 1;
        scan_spaces(&mut ss);
        *scratchpad = ss.scratchpad;
        let mut after: libc::rusage = core::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut after);
        if heap_trace_verbose != 0 {
            let count = (*ss.inverted_heap).count;
            let capacity = 1 + (*ss.inverted_heap).max_key_index();
            let timediff = |a: libc::timeval, b: libc::timeval| {
                (a.tv_sec - b.tv_sec) * 1_000_000 + (a.tv_usec - b.tv_usec)
            };
            let stime = timediff(after.ru_stime, before.ru_stime) as f64;
            let utime = timediff(after.ru_utime, before.ru_utime) as f64;
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"Inverted heap: ct=%d, cap=%d, LF=%f ET=%f+%f sys+usr=%f\n".as_ptr(),
                count,
                capacity,
                100.0 * count as f64 / (if capacity > 0 { capacity } else { 1 }) as f64,
                stime / 1_000_000.0,
                utime / 1_000_000.0,
                (stime + utime) / 1_000_000.0,
            );
        }
        ss.inverted_heap
    }
}

/// `add_to_roots`: a stack root or register root.
unsafe extern "C" fn add_to_roots(word: i64, arg: *mut c_void) {
    // SAFETY: the caller passes a valid stack / context.
    unsafe {
        let obj = valid_ambiguous_pointer_p(word as Lispobj, 1);
        if !obj.is_null() {
            hopscotch_put(arg.cast(), compute_lispobj(obj), 1);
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
        if field(region.cast(), OFFSET_ALLOC_REGION__START_ADDR) != 0 {
            gc_close_region(region.cast(), page_type);
        }
    }
}

/// `vector_notice_pointer_store`, with soft card marks.
///
/// # Safety
///
/// ADDR is a slot in a vector.
unsafe fn vector_notice_pointer_store(addr: *mut Lispobj) {
    // SAFETY: the card table is a plain global array.
    unsafe {
        let card = ((addr as usize) >> GENCGC_CARD_SHIFT) & gc_card_table_mask as usize;
        if *gc_card_mark.add(card) == 0xff {
            *gc_card_mark.add(card) = 0;
        }
    }
}

/// `CONS(x)->car`.
///
/// # Safety
///
/// LIST must be a list pointer.
unsafe fn cons_car(list: Lispobj) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        native_pointer(list)
            .add(OFFSET_CONS__CAR)
            .cast::<Lispobj>()
            .read_unaligned()
    }
}

/// `CONS(x)->cdr`.
///
/// # Safety
///
/// LIST must be a list pointer.
unsafe fn cons_cdr(list: Lispobj) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        native_pointer(list)
            .add(OFFSET_CONS__CDR)
            .cast::<Lispobj>()
            .read_unaligned()
    }
}

/// `gc_pathfind_aux`.
///
/// # Safety
///
/// Must be called inside WITHOUT-GCING with the world stopped; STACKPTR is
/// the current stack pointer to start the current thread's stack walk at.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_pathfind_aux(
    stackptr: *mut Lispobj,
    input: Lispobj,
    results: Lispobj,
    ignored_objects: Lispobj,
    criterion: c_int,
) -> c_int {
    debug_assert!(!stackptr.is_null(), "stack pointer must be non-null");

    // SAFETY: per the contract.
    unsafe {
        cur_thread_stackptr_at_entry = stackptr as usize;
        let mut n_inputs = 0;
        let mut n_live = 0;
        let mut n_bad = 0;
        let mut n_imm = 0;
        let mut include_leaves = false;

        let mut list = input;
        while list != nil() && listp(list) {
            n_inputs += 1;
            let car = cons_car(list);
            if !other_pointer_p(car) || widetag_of(native_pointer(car)) != WEAK_POINTER_WIDETAG {
                n_bad += 1;
                list = cons_cdr(list);
                continue;
            }
            let wpval = field(native_pointer(car).cast(), OFFSET_WEAK_POINTER__VALUE);
            if is_lisp_pointer(wpval) {
                n_live += 1;
                if !listp(wpval)
                    && leaf_obj_widetag_p(widetag_of(native_pointer(wpval)))
                {
                    include_leaves = true;
                }
            } else if wpval != UNBOUND_MARKER_WIDETAG as Lispobj {
                n_imm += 1;
            }
            list = cons_cdr(list);
        }

        if !listp(list)
            || n_bad != 0
            || !other_pointer_p(results)
            || widetag_of(native_pointer(results)) != SIMPLE_VECTOR_WIDETAG
        {
            if heap_trace_verbose != 0 {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c"; Bad value in liveness tracker\n".as_ptr(),
                );
            }
            return -1;
        }
        if heap_trace_verbose != 0 {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"; Liveness tracking: %d/%d live objects".as_ptr(),
                n_live,
                n_inputs,
            );
            if n_imm != 0 {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c" (ignored %d non-pointers)".as_ptr(),
                    n_imm,
                );
            }
            libc::fputc(b'\n' as c_int, crate::os_common::sb_stderr());
        }
        if n_live == 0 {
            return 0;
        }

        let mut th = crate::globals::all_threads;
        while !th.is_null() {
            gc_close_thread_regions(th, 0);
            th = field(th, OFFSET_THREAD__NEXT) as *mut c_void;
        }
        ensure_region_closed(alloc_region(3), PAGE_TYPE_CODE as c_int);

        let mut roots: HopscotchTable = core::mem::zeroed();
        hopscotch_create(&mut roots, HOPSCOTCH_HASH_FUN_DEFAULT, 0, 32, 0);

        let mut th = crate::globals::all_threads;
        while !th.is_null() {
            let mut stackptr = get_stackptr(th);
            let context = get_register_context(th);
            if !context.is_null() {
                visit_context_registers(
                    Some(add_to_roots),
                    context,
                    &mut roots as *mut HopscotchTable as *mut c_void,
                );
            }
            let end = field(th, OFFSET_THREAD__CONTROL_STACK_END) as *mut Lispobj;
            while (stackptr as usize) < (end as usize) {
                let word = *stackptr;
                let obj = valid_ambiguous_pointer_p(word, 0);
                if !obj.is_null() {
                    if heap_trace_verbose > 3 {
                        libc::fprintf(
                            crate::os_common::sb_stderr(),
                            c"  %p: %lx = %lx %s\n".as_ptr(),
                            stackptr as *mut c_void,
                            word,
                            compute_lispobj(obj),
                            if lowtag_of(compute_lispobj(obj)) == LIST_POINTER_LOWTAG {
                                c"".as_ptr()
                            } else {
                                widetag_names[(widetag_of(obj.cast()) >> 2) as usize]
                            },
                        );
                    }
                    hopscotch_put(&mut roots, compute_lispobj(obj), 1);
                }
                stackptr = stackptr.add(1);
            }
            th = field(th, OFFSET_THREAD__NEXT) as *mut c_void;
        }

        let mut scratchpad = Scratchpad {
            base: null_mut(),
            free: null_mut(),
            end: null_mut(),
        };
        let inverted_heap = compute_heap_inverse(include_leaves, ignored_objects, &mut scratchpad);

        let mut visited: HopscotchTable = core::mem::zeroed();
        let mut targets: HopscotchTable = core::mem::zeroed();
        hopscotch_create(&mut visited, HOPSCOTCH_HASH_FUN_MIX, 0, 32, 0);
        hopscotch_create(&mut targets, HOPSCOTCH_HASH_FUN_MIX, 0, 32, 0);

        let mut n_found = 0;
        let mut weak_pointers = input;
        let mut i = 0;
        let vdata = native_pointer(results).cast::<u8>().add(OFFSET_VECTOR__DATA).cast::<Lispobj>().cast_mut();
        loop {
            gc_assert(
                i < vector_len(native_pointer(results).cast()) as usize,
                b"results vector too small\0",
            );
            let car = cons_car(weak_pointers);
            let value = field(native_pointer(car).cast(), OFFSET_WEAK_POINTER__VALUE);
            weak_pointers = cons_cdr(weak_pointers);
            if is_lisp_pointer(value) {
                if heap_trace_verbose != 0 {
                    libc::fprintf(
                        crate::os_common::sb_stderr(),
                        c"Target=%p (%s)\n".as_ptr(),
                        value as *mut c_void,
                        classify_obj(value),
                    );
                }
                hopscotch_reset(&mut visited);
                hopscotch_reset(&mut targets);
                let path = trace1(
                    canonical_obj(value),
                    &mut targets,
                    &mut visited,
                    inverted_heap,
                    &mut scratchpad,
                    native_pointer(ignored_objects).cast_mut().cast(),
                    &mut roots,
                    criterion,
                );
                let elt = vdata.add(i);
                vector_notice_pointer_store(elt);
                *elt = path;
                if path != 0 {
                    n_found += 1;
                }
            }
            i += 1;
            if weak_pointers == nil() {
                break;
            }
        }
        cur_thread_stackptr_at_entry = 0;

        ensure_region_closed(alloc_region(2), crate::offsets::PAGE_TYPE_UNBOXED as c_int);
        ensure_region_closed(alloc_region(5), PAGE_TYPE_CONS as c_int);

        os_deallocate(scratchpad.base, scratchpad.end.offset_from(scratchpad.base) as usize);
        hopscotch_destroy(inverted_heap);
        libc::free(inverted_heap.cast());
        hopscotch_destroy(&mut visited);
        hopscotch_destroy(&mut targets);

        n_found
    }
}

/// `gc_pathfind`.
///
/// # Safety
///
/// Must be called inside WITHOUT-GCING with the world stopped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_pathfind(
    input: Lispobj,
    results: Lispobj,
    ignored_objects: Lispobj,
    criterion: c_int,
) -> c_int {
    debug_assert_ne!(ignored_objects, 0, "ignored-objects table must be non-null");

    // SAFETY: the caller guarantees the GC state; INPUT is a stack object.
    unsafe {
        gc_pathfind_aux(
            &input as *const Lispobj as *mut Lispobj,
            input,
            results,
            ignored_objects,
            criterion,
        )
    }
}
