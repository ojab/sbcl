//! gc-common.c: the collector's shared scavenging, transport, weak-object,
//! linkage, stack-scrubbing and heap-verification code.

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

use core::ffi::{c_char, c_int, c_void};

use crate::offsets::{
    CODE_SLOTS_PER_SIMPLE_FUN, FINALIZERS_TRIGGERED_VALUE_OFFSET,
    FINALIZER_REHASHLIST_VALUE_OFFSET, FINALIZER_STORE_VALUE_OFFSET,
    LFLIST_TAIL_ATOM_OFFSET, LINKAGE_NAME_MAP_VALUE_OFFSET, OFFSET_ALLOC_REGION__END_ADDR,
    OFFSET_ALLOC_REGION__FREE_POINTER, OFFSET_ALLOC_REGION__START_ADDR, OFFSET_CODE__DEBUG_INFO,
    OFFSET_CLOSURE__FUN, OFFSET_COMPILED_DEBUG_INFO__REST, OFFSET_HASH_TABLE___COUNT,
    OFFSET_HASH_TABLE__HASH_VECTOR, OFFSET_HASH_TABLE__INDEX_VECTOR,
    OFFSET_HASH_TABLE__NEXT_VECTOR, OFFSET_HASH_TABLE__NEXT_WEAK_HASH_TABLE,
    OFFSET_HASH_TABLE__PAIRS, OFFSET_HASH_TABLE__SMASHED_CELLS,
    OFFSET_HASH_TABLE__UW_FLAGS, OFFSET_THREAD__FFCALL_ACTIVE_P,
    OFFSET_THREAD__LISP_THREAD, OFFSET_THREAD_INSTANCE__UW_PRIMITIVE_THREAD,
    N_WORD_BITS, OFFSET_ARRAY__DATA, OFFSET_ARRAY__DISPLACED_FROM,
    OFFSET_ARRAY__DISPLACED_P, OFFSET_CODE__BOXED_SIZE, OFFSET_LAYOUT__SW_FLAGS,
    OFFSET_FUNCALLABLE_INSTANCE__FUNCTION, OFFSET_FUNCALLABLE_INSTANCE__INSTWORD1,
    OFFSET_FUNCALLABLE_INSTANCE__TRAMPOLINE, OFFSET_SIMPLE_FUN__INSTS,
    OFFSET_SIMPLE_FUN__SELF, FUN_HEADER_NWORDS_MASK,
    OFFSET_GENERATION__BYTES_ALLOCATED, NUM_GENERATIONS,
    PAGE_TYPE_BOXED, PAGE_TYPE_CODE, PAGE_TYPE_MASK, PAGE_TYPE_SMALL_MIXED,
    PAGE_TYPE_UNBOXED,
    POST_GC_FNAME_INDEX, SIZEOF_ARRAY, SIZEOF_GENERATION,
    HOPSCOTCH_HASH_FUN_DEFAULT, OFFSET_THREAD_INSTANCE___NAME,
    OTHER_IMMEDIATE_0_LOWTAG, SIZEOF_BINDING,
    RUN_GC_HOOKS_VALUE_OFFSET, SUB_GC_FNAME_INDEX, TLS_ALLOW_WITH_INTERRUPTS,
    TLS_INTERRUPTS_ENABLED, WORD_SHIFT,
    OFFSET_SOLIST_NODE___NODE_NEXT, OFFSET_SOLIST_NODE__NODE_HASH,
    OFFSET_SOLIST_NODE__SO_DATA, OFFSET_SOLIST_NODE__SO_KEY,
    OFFSET_SPLIT_ORDERED_LIST__HEAD, OFFSET_SPLIT_ORDERED_LIST__UW_COUNT, OFFSET_VECTOR__DATA,
    OFFSET_VECTOR__LENGTH_, PAGE_TYPE_CONS, PAGE_TYPE_MIXED, SIZEOF_ALLOC_REGION,
    WEAK_VECTOR_VISITED_BIT,
};
use crate::genesis::{
    ARRAY_FLAGS_POSITION, ARRAY_RANK_POSITION, FILLER_WIDETAG, FUN_POINTER_LOWTAG,
    GENCGC_PAGE_BYTES, INSTANCE_DATA_START, INSTANCE_POINTER_LOWTAG, INSTANCE_WIDETAG,
    LIST_POINTER_LOWTAG, LOWTAG_MASK, MAXIMUM_BIGNUM_LENGTH, N_FIXNUM_TAG_BITS,
    N_LOWTAG_BITS, N_WIDETAG_BITS, OTHER_POINTER_LOWTAG, PSEUDO_STATIC_GENERATION,
    FDEFN_SIZE, FUNCALLABLE_INSTANCE_WIDETAG, GENCGC_CARD_BYTES, SHORT_HEADER_MAX_WORDS, SIMPLE_FUN_WIDETAG, SYMBOL_SIZE,
    VECTOR_ALLOC_MIXED_REGION_BIT,
    WEAK_POINTER_SIZE, flag_HashSlotPresent, flag_VectorAddrHashing,
    flag_VectorHashing, flag_VectorWeak, STRICTLY_BOXED_FLAG,
    SIMPLE_ARRAY_UNSIGNED_BYTE_32_WIDETAG, SIMPLE_BASE_STRING_WIDETAG,
    SIMPLE_VECTOR_WIDETAG, SYMBOL_WIDETAG, UNBOUND_MARKER_WIDETAG,
    WEAK_POINTER_WIDETAG, WIDETAG_MASK,
};
include!(concat!(env!("OUT_DIR"), "/gc_tables.rs"));

use crate::support::{
    Lispobj, N_WORD_BYTES, fixnum_value, fixnump, forwarding_pointer_p, instanceoid_widetag_p, lisp_t,
    forwarding_pointer_value, gc_assert, header_widetag, immobile_space_p, is_lisp_pointer, lose,
    native_pointer, nil, object_size, widetag_of,
};

fn compacting_p() -> bool {
    // SAFETY: plain global.
    unsafe { from_space >= 0 }
}

pub(crate) fn find_page_index(addr: *mut c_void) -> c_int {
    // SAFETY: plain globals.
    unsafe {
        let addr = addr as usize;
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

pub(crate) fn compute_lispobj(base: *const Lispobj) -> Lispobj {
    // SAFETY: BASE points at a header.
    unsafe {
        base as Lispobj
            | (widetag_lowtag[*base & 0xff] as Lispobj & 0xf)
    }
}

unsafe fn base_pointer(ptr: Lispobj) -> *mut Lispobj {
    // SAFETY: PTR is a Lisp pointer.
    unsafe {
        let base = native_pointer(ptr) as *mut Lispobj;
        if widetag_of(base.cast()) == crate::genesis::SIMPLE_FUN_WIDETAG {
            let header = (*base) as u32;
            base.sub((header >> 8) as usize)
        } else {
            base
        }
    }
}

unsafe fn pointee_alive(pointer: Lispobj) -> bool {
    // SAFETY: the heap is live.
    unsafe {
        let page = find_page_index(pointer as *mut c_void);
        if page >= 0 {
            return sb_page_gen(page) != from_space as c_int
                || forwarding_pointer_p(native_pointer(pointer))
                || sb_pinned_p(pointer, page) != 0;
        }
        if immobile_space_p(pointer) {
            return ((*base_pointer(pointer) >> 24) & 0x1f) as c_int != from_space as c_int;
        }
        true
    }
}

unsafe fn alloc_cons() -> *mut Lispobj {
    // SAFETY: GC allocation is active.
    unsafe {
        let region = core::ptr::addr_of_mut!(gc_alloc_region)
            .add(5 * SIZEOF_ALLOC_REGION)
            .cast::<c_void>();
        let free = (region as *mut u8)
            .add(OFFSET_ALLOC_REGION__FREE_POINTER)
            .cast::<*mut u8>()
            .read();
        let end = (region as *mut u8)
            .add(OFFSET_ALLOC_REGION__END_ADDR)
            .cast::<*mut u8>()
            .read();
        let nbytes = 2 * N_WORD_BYTES;
        let new_free = free.add(nbytes);
        if new_free <= end {
            (region as *mut u8)
                .add(OFFSET_ALLOC_REGION__FREE_POINTER)
                .cast::<*mut u8>()
                .write(new_free);
            free.cast()
        } else {
            collector_alloc_fallback(region, nbytes as isize, PAGE_TYPE_CONS as c_int).cast()
        }
    }
}

unsafe fn push_in_ordinary_list(list_holder: usize, element: Lispobj) {
    // SAFETY: the list holder is a static symbol value slot.
    unsafe {
        let cons = alloc_cons();
        *cons = element;
        let slot = (crate::globals::STATIC_SPACE_START + list_holder) as *mut Lispobj;
        let old = *slot;
        *cons.add(1) = old;
        let new = cons as Lispobj | crate::genesis::LIST_POINTER_LOWTAG as Lispobj;
        let atomic = core::sync::atomic::AtomicUsize::from_ptr(slot);
        let actual = atomic.compare_exchange(
            old,
            new,
            core::sync::atomic::Ordering::SeqCst,
            core::sync::atomic::Ordering::SeqCst,
        );
        gc_assert(actual.is_ok(), b"finalizer list CAS failed\0");
        if !compacting_p() {
            gc_mark_obj_no_enq(new);
        }
    }
}

unsafe fn push_in_alist(list_holder: usize, key: Lispobj, val: Lispobj) {
    // SAFETY: as for push_in_ordinary_list.
    unsafe {
        let cons = alloc_cons();
        *cons = key;
        *cons.add(1) = val;
        let pair = cons as Lispobj | crate::genesis::LIST_POINTER_LOWTAG as Lispobj;
        if !compacting_p() {
            gc_mark_obj_no_enq(pair);
        }
        push_in_ordinary_list(list_holder, pair);
    }
}

unsafe fn obj_alivep(obj_base: *mut Lispobj) -> bool {
    // SAFETY: OBJ_BASE points at an object.
    unsafe {
        let obj = compute_lispobj(obj_base);
        if compacting_p() {
            pointee_alive(obj)
        } else {
            fullcgc_lispobj_livep(obj)
        }
    }
}

const NO_TLS_VALUE_MARKER: Lispobj = !0;

unsafe fn from_space_p(obj: Lispobj) -> bool {
    // SAFETY: page tables are live.
    unsafe {
        let page = find_page_index(obj as *mut c_void);
        page >= 0 && sb_page_gen(page) == from_space as c_int && sb_pinned_p(obj, page) == 0
    }
}

unsafe fn new_space_p(obj: Lispobj) -> bool {
    // SAFETY: page tables are live.
    unsafe {
        let page = find_page_index(obj as *mut c_void);
        sb_page_gen(page) == new_space as c_int
    }
}

unsafe fn test_weak_cell(
    cell: *mut Lispobj,
    pointee: Lispobj,
    broken: Lispobj,
    strict: bool,
) {
    // SAFETY: CELL is a weak slot.
    unsafe {
        let native = native_pointer(pointee);
        if from_space_p(pointee) {
            *cell = if forwarding_pointer_p(native) {
                forwarding_pointer_value(native)
            } else {
                broken
            };
            return;
        }
        if immobile_space_p(pointee) {
            if ((*base_pointer(pointee) >> 24) & 0x1f) as c_int == from_space as c_int {
                *cell = broken;
            }
            return;
        }
        if strict && !new_space_p(pointee) {
            lose(b"unbreakable weak pointer\0");
        }
    }
}

/// `add_to_weak_vector_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn add_to_weak_vector_list(
    vector: *mut Lispobj,
    header: Lispobj,
) {
    // SAFETY: VECTOR is a weak vector being scanned.
    unsafe {
        let visited = WEAK_VECTOR_VISITED_BIT as Lispobj;
        if header & visited == 0 {
            let cons = gc_private_cons(vector as usize, weak_vectors as usize);
            weak_vectors = cons as *mut c_void;
            *vector |= visited;
        }
    }
}

/// `smash_weak_pointers`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn smash_weak_pointers() {
    // SAFETY: the world is stopped, after the mark phase.
    unsafe {
        let mut wp = weak_pointer_chain;
        while wp as Lispobj != 1 {
            gc_assert(
                widetag_of(wp.cast()) == WEAK_POINTER_WIDETAG,
                b"bad weak pointer in chain\0",
            );
            let next = (*wp >> 16) as *mut Lispobj;
            *wp &= 0xffff;
            let val = *wp.add(1);
            gc_assert(is_lisp_pointer(val), b"weak pointer to non-pointer\0");
            test_weak_cell(
                wp.add(1),
                val,
                UNBOUND_MARKER_WIDETAG as Lispobj,
                true,
            );
            wp = next;
        }
        weak_pointer_chain = core::ptr::without_provenance_mut(1);

        let mut vectors = weak_vectors as *mut Lispobj;
        while !vectors.is_null() {
            let vector = *vectors as *mut Lispobj;
            vectors = *vectors.add(1) as *mut Lispobj;
            let header = *vector;
            let visited = WEAK_VECTOR_VISITED_BIT as Lispobj;
            gc_assert(header & visited != 0, b"weak vector not visited\0");
            *vector = header ^ visited;
            let len = (*vector.add(OFFSET_VECTOR__LENGTH_ / N_WORD_BYTES) as isize)
                >> N_FIXNUM_TAG_BITS;
            let data = vector.add(OFFSET_VECTOR__DATA / N_WORD_BYTES);
            let mut i = 0isize;
            while i < len {
                let val = *data.add(i as usize);
                if is_lisp_pointer(val) {
                    test_weak_cell(data.add(i as usize), val, nil(), false);
                }
                i += 1;
            }
        }
        weak_vectors = core::ptr::null_mut();

        let map = crate::coreparse::tlsindex_to_symbol_map;
        if map.is_null() {
            return;
        }
        let n = crate::globals::dynamic_values_bytes / crate::globals::BYTES_PER_TLS_SYMBOL;
        let mut i = 0;
        while i < n {
            let symbol = *map.add(i as usize);
            if symbol != NO_TLS_VALUE_MARKER {
                test_weak_cell(map.add(i as usize), symbol, NO_TLS_VALUE_MARKER, false);
            }
            i += 1;
        }
    }
}

const SCRATCH_GENERATION: c_int = PSEUDO_STATIC_GENERATION as c_int + 1;
const MAGIC_HASH_VECTOR_VALUE: u32 = 0xBFFF_FFFF;

#[repr(C)]
struct Cons {
    car: usize,
    cdr: usize,
}

fn make_fixnum(n: isize) -> Lispobj {
    (n as Lispobj) << N_FIXNUM_TAG_BITS
}

unsafe fn get_array_data(array: Lispobj, widetag: u32) -> *mut Lispobj {
    // SAFETY: pointer validation only.
    unsafe {
        if is_lisp_pointer(array) && widetag_of(native_pointer(array)) == widetag {
            (native_pointer(array) as *mut Lispobj).add(2)
        } else {
            lose(b"bad array type\0")
        }
    }
}

unsafe fn vector_len(v: *mut u8) -> isize {
    // SAFETY: V points at a vector.
    unsafe { (*(v.add(OFFSET_VECTOR__LENGTH_) as *const Lispobj) as isize) >> 1 }
}

unsafe fn add_trigger(triggering_object: Lispobj, plivened_object: *mut Lispobj) {
    // SAFETY: table and cons allocator are initialized.
    unsafe {
        if is_lisp_pointer(*plivened_object) {
            let old = crate::hopscotch::hopscotch_get(
                core::ptr::addr_of_mut!(weak_objects),
                triggering_object,
                0,
            );
            let cons = gc_private_cons(plivened_object as usize, old as usize);
            crate::hopscotch::hopscotch_put(
                core::ptr::addr_of_mut!(weak_objects),
                triggering_object,
                cons as isize,
            );
        }
    }
}

unsafe fn add_kv_triggers(pair: *mut Lispobj, weakness: c_int) {
    // SAFETY: PAIR is a key/value cell in a live vector.
    unsafe {
        if weakness & 1 != 0 {
            add_trigger(*pair, pair.add(1));
        }
        if weakness & 2 != 0 {
            add_trigger(*pair.add(1), pair);
        }
    }
}

fn stable_eql_hash_p(obj: Lispobj) -> bool {
    (obj & LOWTAG_MASK as Lispobj) == OTHER_POINTER_LOWTAG as Lispobj
        && unsafe { widetag_of(native_pointer(obj)) <= SYMBOL_WIDETAG }
}

unsafe fn should_rehash(
    oldkey: Lispobj,
    newkey: Lispobj,
    hashvals: *mut u32,
    hv_index: usize,
    rehash: bool,
    eql_hashing: bool,
) -> bool {
    // SAFETY: HASHVALS has an entry for HV_INDEX when non-null.
    unsafe {
        newkey != oldkey
            && if hashvals.is_null() {
                rehash || !eql_hashing || !stable_eql_hash_p(newkey)
            } else {
                *hashvals.add(hv_index) == MAGIC_HASH_VECTOR_VALUE
            }
    }
}

/// `test_weak_triggers`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn test_weak_triggers(
    predicate: Option<unsafe extern "C" fn(Lispobj) -> bool>,
    mark: Option<unsafe extern "C" fn(Lispobj)>,
) -> bool {
    // SAFETY: weak object table is initialized.
    unsafe {
        let table = &mut *core::ptr::addr_of_mut!(weak_objects);
        let old_count = table.count;
        if old_count == 0 {
            return false;
        }
        let values = table.values as *mut *mut Cons;
        let predicate = predicate.unwrap_or(taggedptr_alivep);
        let mut index = table.max_key_index();
        while index >= 0 {
            let trigger_obj = *table.keys.add(index as usize);
            if trigger_obj != 0 {
                gc_assert(is_lisp_pointer(trigger_obj), b"trigger not pointer\0");
                if predicate(trigger_obj) {
                    let mut chain = *values.add(index as usize);
                    gc_assert(!chain.is_null(), b"empty trigger chain\0");
                    while !chain.is_null() {
                        let plivened_obj = (*chain).car as *mut Lispobj;
                        let mut livened_obj = *plivened_obj;
                        if let Some(mark) = mark {
                            mark(livened_obj);
                        } else {
                            scavenge(&mut livened_obj, 1);
                        }
                        chain = (*chain).cdr as *mut Cons;
                    }
                    gc_private_free(*values.add(index as usize) as *mut c_void);
                    crate::hopscotch::hopscotch_delete(
                        core::ptr::addr_of_mut!(weak_objects),
                        trigger_obj,
                    );
                    let table = &mut *core::ptr::addr_of_mut!(weak_objects);
                    if table.count == 0 {
                        crate::hopscotch::hopscotch_reset(core::ptr::addr_of_mut!(weak_objects));
                        return true;
                    }
                    gc_assert(table.count > 0, b"negative weak count\0");
                }
            }
            index -= 1;
        }
        (*core::ptr::addr_of!(weak_objects)).count != old_count
    }
}

pub(crate) unsafe extern "C" fn taggedptr_alivep(obj: Lispobj) -> bool {
    // SAFETY: reads GC globals.
    unsafe {
        let page = find_page_index(obj as *mut c_void);
        if page >= 0 {
            return sb_page_gen(page) != from_space as c_int
                || forwarding_pointer_p(native_pointer(obj))
                || sb_pinned_p(obj, page) != 0;
        }
        if immobile_space_p(obj) {
            return ((*base_pointer(obj) >> 24) & 0x1f) as c_int != from_space as c_int;
        }
        true
    }
}

/// `scan_weak_hashtable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scan_weak_hashtable(
    hash_table: *mut u8,
    predicate: Option<unsafe extern "C" fn(Lispobj, Lispobj) -> c_int>,
    scav_entry: Option<unsafe extern "C" fn(*mut Lispobj)>,
) -> bool {
    // SAFETY: HASH_TABLE is a live hash-table instance.
    unsafe {
        let pairs = *(hash_table.add(OFFSET_HASH_TABLE__PAIRS) as *const Lispobj);
        let data = get_array_data(pairs, SIMPLE_VECTOR_WIDETAG);
        let kv_length = vector_len(native_pointer(pairs) as *mut u8);
        let hash_vector = *(hash_table.add(OFFSET_HASH_TABLE__HASH_VECTOR) as *const Lispobj);
        let next_vector = *(hash_table.add(OFFSET_HASH_TABLE__NEXT_VECTOR) as *const Lispobj);
        let mut hashvals = core::ptr::null_mut();
        if hash_vector != nil() {
            hashvals = get_array_data(hash_vector, SIMPLE_ARRAY_UNSIGNED_BYTE_32_WIDETAG) as *mut u32;
            gc_assert(
                vector_len(native_pointer(hash_vector) as *mut u8)
                    == vector_len(native_pointer(next_vector) as *mut u8),
                b"hash/next vector length mismatch\0",
            );
        }
        gc_assert(
            2 * vector_len(native_pointer(next_vector) as *mut u8) + 1 == kv_length,
            b"next vector/kv length mismatch\0",
        );

        let uw_flags = *(hash_table.add(OFFSET_HASH_TABLE__UW_FLAGS) as *const u32);
        let weakness = (uw_flags >> 6) as c_int;
        let eql_hashing = ((uw_flags >> 4) & 3) == 1;
        let predicate = predicate.expect("weak hashtable without liveness predicate");
        let scav_entry = scav_entry.expect("weak hashtable without scavenger");
        let mut any_deferred = false;
        let mut rehash = false;
        let hwm = fixnum_value(*data) as usize;
        let mut i = 1;
        while i <= hwm {
            let key = *data.add(2 * i);
            let value = *data.add(2 * i + 1);
            if is_lisp_pointer(key | value) {
                if predicate(key, value) == 0 {
                    add_kv_triggers(data.add(2 * i), weakness);
                    any_deferred = true;
                } else {
                    scav_entry(data.add(2 * i));
                    if should_rehash(key, *data.add(2 * i), hashvals, i, rehash, eql_hashing) {
                        rehash = true;
                    }
                }
            }
            i += 1;
        }
        if rehash {
            *data.add(1) |= make_fixnum(1);
        }
        any_deferred
    }
}

pub(crate) fn page_address(page: c_int) -> *mut u8 {
    // SAFETY: plain globals.
    unsafe {
        (crate::globals::DYNAMIC_SPACE_START
            + page as usize * crate::genesis::GENCGC_PAGE_BYTES as usize) as *mut u8
    }
}

fn npage_bytes(n: c_int) -> usize {
    n as usize * crate::genesis::GENCGC_PAGE_BYTES as usize
}

unsafe fn memset_page_range(byte: c_int, start: c_int, end: c_int) {
    // SAFETY: the pages are mapped.
    unsafe {
        if start <= end {
            core::ptr::write_bytes(page_address(start), byte as u8, npage_bytes(1 + end - start));
        }
    }
}

unsafe fn zero_range_with_mmap(addr: *mut c_void, length: usize) {
    // SAFETY: the range is mapped; Linux MADV_DONTNEED zero-fills.
    unsafe {
        if (addr as usize) >= crate::globals::anon_dynamic_space_start as usize {
            if libc::madvise(addr, length, libc::MADV_DONTNEED) != 0 {
                lose(b"madvise failed\0");
            }
        } else {
            core::ptr::write_bytes(addr as *mut u8, 0, length);
        }
    }
}

/// `prepare_pages`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prepare_pages(
    _commit: bool,
    start: c_int,
    end: c_int,
    page_type: c_int,
    generation: c_char,
) {
    // SAFETY: the page range is mapped.
    unsafe {
        gc_assert(end >= start, b"prepare_pages: bad range\0");
        let usable_by_lisp = generation == 0
            || (generation as c_int == SCRATCH_GENERATION && from_space == 0);
        if page_type == PAGE_TYPE_MIXED as c_int && usable_by_lisp {
            let mut i = start;
            while i <= end {
                if sb_page_need_to_zero(i) != 0 {
                    memset_page_range(0, i, i);
                    sb_set_page_need_to_zero(i, 0);
                }
                i += 1;
            }
        }
    }
}

unsafe fn release_page_range(from: c_int, to: c_int) {
    // SAFETY: the range is mapped.
    unsafe {
        let granularity = crate::genesis::BACKEND_PAGE_BYTES as usize;
        let start = page_address(from);
        let end = page_address(to + 1);
        let aligned_start = (start as usize + granularity - 1) & !(granularity - 1);
        let aligned_end = end as usize & !(granularity - 1);
        if aligned_start < aligned_end {
            zero_range_with_mmap(aligned_start as *mut c_void, aligned_end - aligned_start);
            core::ptr::write_bytes(start, 0, aligned_start - start as usize);
            core::ptr::write_bytes(aligned_end as *mut u8, 0, end as usize - aligned_end);
        } else {
            memset_page_range(0, from, to);
        }
        let mut i = from;
        while i <= to {
            sb_set_page_need_to_zero(i, 0);
            i += 1;
        }
    }
}

/// `remap_free_pages`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn remap_free_pages(from: c_int, to: c_int) {
    // SAFETY: the page range is mapped.
    unsafe {
        let mut first_page = from;
        while first_page <= to {
            if sb_page_free_p(first_page) == 0 || sb_page_need_to_zero(first_page) == 0 {
                first_page += 1;
                continue;
            }
            let mut last_page = first_page + 1;
            while last_page <= to
                && sb_page_free_p(last_page) != 0
                && sb_page_need_to_zero(last_page) != 0
            {
                last_page += 1;
            }
            release_page_range(first_page, last_page - 1);
            first_page = last_page;
        }
    }
}


unsafe extern "C" fn pair_follow_fps(entry: *mut Lispobj) {
    // SAFETY: ENTRY is a KV pair in a vector.
    unsafe {
        let mut obj = *entry;
        if is_lisp_pointer(obj)
            && find_page_index(obj as *mut c_void) >= 0
            && forwarding_pointer_p(native_pointer(obj))
        {
            *entry = forwarding_pointer_value(native_pointer(obj));
        }
        obj = *entry.add(1);
        if is_lisp_pointer(obj)
            && find_page_index(obj as *mut c_void) >= 0
            && forwarding_pointer_p(native_pointer(obj))
        {
            *entry.add(1) = forwarding_pointer_value(native_pointer(obj));
        }
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn cull_weak_hash_table_bucket(
    hash_table: *mut u8,
    bucket: u32,
    mut index: u32,
    kv_vector: *mut Lispobj,
    next_vector: *mut u32,
    hash_vector: *mut u32,
    alivep_test: unsafe extern "C" fn(Lispobj, Lispobj) -> c_int,
    fix_pointers: Option<unsafe extern "C" fn(*mut Lispobj)>,
    mut rehash: bool,
) -> bool {
    // SAFETY: the vectors and table belong to a live hash table.
    unsafe {
        let empty_symbol = UNBOUND_MARKER_WIDETAG as Lispobj;
        let uw_flags = *(hash_table.add(OFFSET_HASH_TABLE__UW_FLAGS) as *const u32);
        let eql_hashing = ((uw_flags >> 4) & 3) == 1;
        let count_slot = hash_table.add(OFFSET_HASH_TABLE___COUNT) as *mut Lispobj;
        let smashed_slot = hash_table.add(OFFSET_HASH_TABLE__SMASHED_CELLS) as *mut Lispobj;
        while index != 0 {
            let key = *kv_vector.add(2 * index as usize);
            let value = *kv_vector.add(2 * index as usize + 1);
            if key == empty_symbol && value == empty_symbol {
                index = *next_vector.add(index as usize);
                continue;
            }
            if alivep_test(key, value) == 0 {
                gc_assert(key != empty_symbol, b"dead pair has empty key\\0");
                gc_assert(value != empty_symbol, b"dead pair has empty value\\0");
                gc_assert(*count_slot > 0, b"non-positive hash table count\\0");
                *kv_vector.add(2 * index as usize) = empty_symbol;
                *kv_vector.add(2 * index as usize + 1) = empty_symbol;
                sb_ensure_non_ptr_word_writable(count_slot as *mut c_void);
                *count_slot -= make_fixnum(1);

                let cons = if (index & !0x3FFF) | (bucket & !0x3FFF) != 0 {
                    let cons = sb_gc_cons_alloc(2 * core::mem::size_of::<Cons>() as isize)
                        as *mut Cons;
                    (*cons).car = make_lispobj(cons.add(1) as *const u8, LIST_POINTER_LOWTAG);
                    (*cons.add(1)).car = make_fixnum(index as isize);
                    (*cons.add(1)).cdr = make_fixnum(bucket as isize);
                    if !compacting_p() {
                        gc_mark_obj_no_enq((*cons).car as Lispobj);
                    }
                    cons
                } else {
                    let cons = sb_gc_cons_alloc(core::mem::size_of::<Cons>() as isize) as *mut Cons;
                    (*cons).car = (((index as usize) << 14) | bucket as usize) << N_FIXNUM_TAG_BITS;
                    cons
                };
                (*cons).cdr = *smashed_slot;
                sb_notice_pointer_store(hash_table as *mut c_void, smashed_slot as *mut c_void);
                *smashed_slot = make_lispobj(cons as *const u8, LIST_POINTER_LOWTAG);
                if !compacting_p() {
                    gc_mark_obj_no_enq(*smashed_slot);
                }
            } else {
                if let Some(fix_pointers) = fix_pointers {
                    let oldkey = *kv_vector.add(2 * index as usize);
                    fix_pointers(kv_vector.add(2 * index as usize));
                    if should_rehash(
                        oldkey,
                        *kv_vector.add(2 * index as usize),
                        hash_vector,
                        index as usize,
                        rehash,
                        eql_hashing,
                    ) {
                        rehash = true;
                    }
                }
            }
            index = *next_vector.add(index as usize);
        }
        rehash
    }
}

unsafe fn cull_weak_hash_table(
    hash_table: *mut u8,
    alivep_test: unsafe extern "C" fn(Lispobj, Lispobj) -> c_int,
    fix_pointers: Option<unsafe extern "C" fn(*mut Lispobj)>,
) {
    // SAFETY: HASH_TABLE is a live weak hash table.
    unsafe {
        let pairs = *(hash_table.add(OFFSET_HASH_TABLE__PAIRS) as *const Lispobj);
        let index_vector =
            *(hash_table.add(OFFSET_HASH_TABLE__INDEX_VECTOR) as *const Lispobj);
        let next_vector = *(hash_table.add(OFFSET_HASH_TABLE__NEXT_VECTOR) as *const Lispobj);
        let hash_vector = *(hash_table.add(OFFSET_HASH_TABLE__HASH_VECTOR) as *const Lispobj);
        let kv_vector = get_array_data(pairs, SIMPLE_VECTOR_WIDETAG);
        let index_data = get_array_data(index_vector, SIMPLE_ARRAY_UNSIGNED_BYTE_32_WIDETAG)
            as *mut u32;
        let n_buckets = vector_len(native_pointer(index_vector) as *mut u8);
        let next_data = get_array_data(next_vector, SIMPLE_ARRAY_UNSIGNED_BYTE_32_WIDETAG)
            as *mut u32;
        let hash_data = if hash_vector != nil() {
            get_array_data(hash_vector, SIMPLE_ARRAY_UNSIGNED_BYTE_32_WIDETAG) as *mut u32
        } else {
            core::ptr::null_mut()
        };
        let mut rehash = false;
        let mut i = 0;
        while i < n_buckets {
            if cull_weak_hash_table_bucket(
                hash_table,
                i as u32,
                *index_data.add(i as usize),
                kv_vector,
                next_data,
                hash_data,
                alivep_test,
                fix_pointers,
                rehash,
            ) {
                rehash = true;
            }
            i += 1;
        }
        if rehash {
            *kv_vector.add(1) |= make_fixnum(1);
        }
    }
}

/// `cull_weak_hash_tables`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cull_weak_hash_tables(
    alivep: *const Option<unsafe extern "C" fn(Lispobj, Lispobj) -> c_int>,
) {
    // SAFETY: called between scavenging and the end of GC.
    unsafe {
        let mut table = weak_hash_tables;
        while !table.is_null() {
            let next = *(table.add(OFFSET_HASH_TABLE__NEXT_WEAK_HASH_TABLE) as *const *mut u8);
            *(table.add(OFFSET_HASH_TABLE__NEXT_WEAK_HASH_TABLE) as *mut Lispobj) = nil();
            let uw_flags = *(table.add(OFFSET_HASH_TABLE__UW_FLAGS) as *const u32);
            let weakness = (uw_flags >> 6) as usize;
            gc_assert(weakness <= 3, b"bad weakness\\0");
            let alivep_test = (*alivep.add(weakness)).expect("missing alivep function");
            let fix_pointers = if compacting_p() {
                Some(pair_follow_fps as unsafe extern "C" fn(*mut Lispobj))
            } else {
                None
            };
            cull_weak_hash_table(table, alivep_test, fix_pointers);
            table = next;
        }
        weak_hash_tables = core::ptr::null_mut();
        let table = &mut *core::ptr::addr_of_mut!(weak_objects);
        if table.count != 0 {
            crate::hopscotch::hopscotch_reset(core::ptr::addr_of_mut!(weak_objects));
        }
        sb_ensure_cons_region_closed();
    }
}

unsafe fn can_invoke_post_gc(thread: *mut c_void, context_sigmask: *mut libc::sigset_t) -> bool {
    // SAFETY: THREAD is the current thread and the mask belongs to CONTEXT.
    unsafe {
        let lisp_thread =
            *((thread as *mut u8).add(OFFSET_THREAD__LISP_THREAD) as *const Lispobj);
        if lisp_thread == 0 {
            return false;
        }
        let lispthread = (lisp_thread - INSTANCE_POINTER_LOWTAG as Lispobj) as *mut u8;
        if *(lispthread.add(OFFSET_THREAD_INSTANCE__UW_PRIMITIVE_THREAD) as *const Lispobj) == 0 {
            return false;
        }
        !deferrables_blocked_p(context_sigmask)
    }
}

/// `maybe_gc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn maybe_gc(context: *mut c_void) -> bool {
    // SAFETY: CONTEXT is the interrupted Lisp context.
    unsafe {
        let thread = sb_current_thread();
        let ffcall =
            *((thread as *mut u8).add(OFFSET_THREAD__FFCALL_ACTIVE_P) as *const Lispobj);
        let were_in_lisp = ffcall == 0;
        if were_in_lisp {
            fake_foreign_function_call(context);
        }

        check_gc_signals_unblocked_or_lose(os_context_sigmask_addr(context));
        unblock_gc_stop_signal();

        let sub_gc = crate::breakpoint::static_symbol_function(SUB_GC_FNAME_INDEX as u32);
        let gc_happened = funcall1(sub_gc, 0);
        if gc_happened == lisp_t()
            && (crate::alloc::read_tls(thread, TLS_INTERRUPTS_ENABLED) != nil()
                || crate::alloc::read_tls(thread, TLS_ALLOW_WITH_INTERRUPTS) != nil())
        {
            let context_sigmask = os_context_sigmask_addr(context);
            if can_invoke_post_gc(thread, context_sigmask) {
                libc::pthread_sigmask(libc::SIG_SETMASK, context_sigmask, core::ptr::null_mut());
                check_gc_signals_unblocked_or_lose(core::ptr::null_mut());
                let post_gc = crate::breakpoint::static_symbol_function(POST_GC_FNAME_INDEX as u32);
                funcall0(post_gc);
            }
        }

        if were_in_lisp {
            undo_fake_foreign_function_call(context);
        } else {
            block_blockable_signals(core::ptr::null_mut());
        }

        gc_happened != nil()
    }
}

fn run_gc_hooks_value() -> *mut Lispobj {
    crate::support::static_space_address(RUN_GC_HOOKS_VALUE_OFFSET) as *mut Lispobj
}

/// `finalizer_thread_wait`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn finalizer_thread_wait() {
    // SAFETY: the C-owned mutex and condvar are initialized.
    unsafe {
        libc::pthread_mutex_lock(core::ptr::addr_of_mut!(finalizer_mutex));
        if finalizer_thread_runflag != 0 && *run_gc_hooks_value() == 0 {
            libc::pthread_cond_wait(
                core::ptr::addr_of_mut!(finalizer_condvar),
                core::ptr::addr_of_mut!(finalizer_mutex),
            );
        }
        libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(finalizer_mutex));
    }
}

/// `finalizer_thread_wake`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn finalizer_thread_wake(run_hooks: c_int) {
    // SAFETY: the C-owned mutex and condvar are initialized.
    unsafe {
        if run_hooks != 0 {
            libc::pthread_mutex_lock(core::ptr::addr_of_mut!(finalizer_mutex));
            // This has to be atomic because the finalizer thread does not
            // acquire the mutex when decrementing.
            (*(run_gc_hooks_value() as *const core::sync::atomic::AtomicUsize)).fetch_add(
                make_fixnum(1),
                core::sync::atomic::Ordering::SeqCst,
            );
            libc::pthread_cond_broadcast(core::ptr::addr_of_mut!(finalizer_condvar));
            libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(finalizer_mutex));
        } else {
            libc::pthread_cond_broadcast(core::ptr::addr_of_mut!(finalizer_condvar));
        }
    }
}

/// `finalizer_thread_stop`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn finalizer_thread_stop() {
    // SAFETY: the C-owned mutex and condvar are initialized.
    unsafe {
        libc::pthread_mutex_lock(core::ptr::addr_of_mut!(finalizer_mutex));
        finalizer_thread_runflag = 0;
        libc::pthread_cond_broadcast(core::ptr::addr_of_mut!(finalizer_condvar));
        libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(finalizer_mutex));
    }
}

/// `scav1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav1(addr: *mut Lispobj, object: Lispobj) {
    debug_assert!(!addr.is_null(), "scavenge slot must be non-null");

    // SAFETY: ADDR points at a slot containing OBJECT.
    unsafe {
        let page = find_page_index(object as *mut c_void);
        if sb_page_gen(page) as c_int == from_space as c_int {
            if forwarding_pointer_p(native_pointer(object)) {
                *addr = forwarding_pointer_value(native_pointer(object));
            } else if sb_pinned_p(object, page) == 0 {
                let index = ((object >> (N_LOWTAG_BITS - 2)) & 3) as u32;
                scav_ptr[index as usize].unwrap()(addr, object);
            }
        } else if page < 0 && immobile_space_p(object) {
            let ptr = base_pointer(object);
            if ((*ptr >> 24) & 0x1f) as c_int == from_space as c_int {
                enliven_immobile_obj(ptr, 1);
            }
        }
    }
}

/// `scavenge`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scavenge(start: *mut Lispobj, n_words: isize) -> isize {
    debug_assert!(
        n_words <= 0 || !start.is_null(),
        "a non-empty range must be non-null"
    );

    // SAFETY: [START, START+NWORDS) is a boxed heap region.
    unsafe {
        let mut i = 0;
        while i < n_words {
            let object = *start.add(i as usize);
            if is_lisp_pointer(object) {
                scav1(start.add(i as usize), object);
            }
            i += 1;
        }
        n_words
    }
}

/// Scavenge the single object at WHERE, whose header word is HEADER.
///
/// # Safety
///
/// WHERE must point at a valid object header, and HEADER must be that
/// header word.
pub(crate) unsafe fn scavenge_object(where_: *mut Lispobj, header: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");
    debug_assert_eq!(unsafe { *where_ }, header, "object header mismatch");
    // SAFETY: per the contract; the scavenger for this widetag accepts objects
    // of that type.
    unsafe { scavtab[header_widetag(header) as usize].unwrap()(where_, header) }
}

/// `gc_scav_pair`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_scav_pair(where_: *mut Lispobj) {
    debug_assert!(!where_.is_null(), "cons must be non-null");

    // SAFETY: WHERE points at a cons cell.
    unsafe {
        let key = *where_;
        if is_lisp_pointer(key) {
            scav1(where_, key);
        }
        let value = *where_.add(1);
        if is_lisp_pointer(value) {
            scav1(where_.add(1), value);
        }
    }
}

unsafe fn scavenge_immobile_descriptor(ptr: Lispobj) -> c_int {
    // SAFETY: PTR is a tagged immobile-space object.
    unsafe {
        let base = base_pointer(ptr);
        let genbits = ((*base >> 24) & 0x1f) as c_int;
        let mut pointee_gen = genbits & 0xf;
        if pointee_gen == from_space as c_int {
            pointee_gen = new_space as c_int;
        }
        if genbits == from_space as c_int {
            enliven_immobile_obj(base, 1);
        }
        pointee_gen
    }
}

unsafe fn make_cons_list(copy: *mut Cons, cdr: Lispobj) {
    // SAFETY: COPY is a fresh cons.
    unsafe {
        (*copy).cdr = cdr;
    }
}

unsafe fn trans_list(object: Lispobj) -> Lispobj {
    // SAFETY: OBJECT is an unforwarded from-space cons.
    unsafe {
        let copy = sb_gc_cons_alloc(core::mem::size_of::<Cons>() as isize) as *mut Cons;
        let new_list_pointer = make_lispobj(copy as *const u8, LIST_POINTER_LOWTAG);
        let native = (object - LIST_POINTER_LOWTAG as Lispobj) as *mut Cons;
        (*copy).car = (*native).car;
        let mut cdr = (*native).cdr;
        crate::support::set_forwarding_pointer(native as *mut u8, new_list_pointer);
        let mut tail = copy;
        while (cdr & LOWTAG_MASK as Lispobj) == LIST_POINTER_LOWTAG as Lispobj && from_space_p(cdr) {
            let native_cdr = (cdr - LIST_POINTER_LOWTAG as Lispobj) as *mut Cons;
            if forwarding_pointer_p(native_cdr as *const u8) {
                cdr = forwarding_pointer_value(native_cdr as *const u8);
                break;
            }
            let cdr_copy = sb_gc_cons_alloc(core::mem::size_of::<Cons>() as isize) as *mut Cons;
            (*cdr_copy).car = (*native_cdr).car;
            let next = (*native_cdr).cdr;
            let tagged_copy = make_lispobj(cdr_copy as *const u8, LIST_POINTER_LOWTAG);
            (*tail).cdr = tagged_copy;
            crate::support::set_forwarding_pointer(native_cdr as *mut u8, tagged_copy);
            tail = cdr_copy;
            cdr = next;
        }
        make_cons_list(tail, cdr);
        new_list_pointer
    }
}

/// `scav_list_pointer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_list_pointer(where_: *mut Lispobj, object: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "list slot must be non-null");
    debug_assert!(is_lisp_pointer(object), "list object must be tagged");

    // SAFETY: OBJECT is a list pointer in from-space.
    unsafe {
        let copy = trans_list(object);
        *where_ = copy;
        1
    }
}

/// `heap_scavenge`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn heap_scavenge(start: *mut Lispobj, end: *mut Lispobj) {
    debug_assert!(!start.is_null() && !end.is_null(), "range must be non-null");
    debug_assert!(start as usize <= end as usize, "range must be ordered");

    // SAFETY: [START, END) is a heap region that may contain object headers.
    unsafe {
        let mut object_ptr = start;
        while object_ptr < end {
            let object = *object_ptr;
            if ((object & LOWTAG_MASK as Lispobj) & 3)
                == OTHER_IMMEDIATE_0_LOWTAG as Lispobj
            {
                let nwords = scavtab[header_widetag(object) as usize].unwrap()(object_ptr, object);
                object_ptr = object_ptr.add(nwords as usize);
            } else {
                gc_scav_pair(object_ptr);
                object_ptr = object_ptr.add(2);
            }
        }
        if object_ptr != end {
            lose(b"heap_scavenge failure\0");
        }
    }
}

/// `bindingstack_vals_visit`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bindingstack_vals_visit(
    where_: *mut Lispobj,
    end: *mut Lispobj,
    fun: Option<unsafe extern "C" fn(Lispobj)>,
) {
    debug_assert!(!where_.is_null() && !end.is_null(), "binding stack must be non-null");
    debug_assert!(where_ as usize <= end as usize, "binding stack must be ordered");

    // SAFETY: [WHERE, END) is the binding stack.
    unsafe {
        let mut binding = where_ as *mut u8;
        while (binding as *mut Lispobj) < end {
            let value = *(binding as *mut Lispobj);
            if is_lisp_pointer(value) {
                if let Some(fun) = fun {
                    fun(value);
                } else {
                    scav1(binding as *mut Lispobj, value);
                }
            }
            binding = binding.add(SIZEOF_BINDING);
        }
    }
}

/// `descriptors_scavenge`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn descriptors_scavenge(
    start: *mut Lispobj,
    end: *mut Lispobj,
    generation: c_char,
    mut dirty: c_int,
) -> c_int {
    debug_assert!(!start.is_null(), "descriptor range must be non-null");

    // SAFETY: [START, END) is a boxed root range.
    unsafe {
        let mut where_ = start;
        while where_ < end {
            let mut ptr = *where_;
            let mut pointee_gen = 8;
            if is_lisp_pointer(ptr) {
                let page = find_page_index(ptr as *mut c_void);
                if page >= 0 {
                    pointee_gen = sb_page_gen(page);
                    if pointee_gen == from_space as c_int {
                        pointee_gen = new_space as c_int;
                        if forwarding_pointer_p(native_pointer(ptr)) {
                            *where_ = forwarding_pointer_value(native_pointer(ptr));
                        } else if sb_pinned_p(ptr, page) == 0 {
                            let index = ((ptr >> (N_LOWTAG_BITS - 2)) & 3) as u32;
                            scav_ptr[index as usize].unwrap()(where_, ptr);
                        }
                    }
                } else if immobile_space_p(ptr) {
                    pointee_gen = scavenge_immobile_descriptor(ptr);
                }
            } else if instanceoid_widetag_p((ptr & WIDETAG_MASK as Lispobj) as u32) {
                ptr >>= 32;
                if ptr != 0 {
                    pointee_gen = scavenge_immobile_descriptor(ptr);
                }
            } else {
                if header_widetag(ptr) == FILLER_WIDETAG {
                    where_ = where_.add((ptr >> 32) - 1);
                }
                where_ = where_.add(1);
                continue;
            }
            if pointee_gen < generation as c_int
                || pointee_gen == 1 + PSEUDO_STATIC_GENERATION as c_int
            {
                dirty = 1;
            }
            where_ = where_.add(1);
        }
        dirty
    }
}


fn vector_length(where_: *mut Lispobj) -> usize {
    // SAFETY: WHERE is a vector header.
    unsafe { (*(where_.add(1)) as isize >> 1) as usize }
}

fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

fn boxed_nwords(header: Lispobj) -> usize {
    ((header >> N_WIDETAG_BITS) & 0x7f_ffff) | 1
}

fn short_boxed_nwords(header: Lispobj) -> usize {
    ((header >> N_WIDETAG_BITS) & SHORT_HEADER_MAX_WORDS as Lispobj) | 1
}

fn array_header_nwords(header: Lispobj) -> usize {
    let rank = ((header >> ARRAY_RANK_POSITION) as u8).wrapping_add(1);
    align_up(SIZEOF_ARRAY / N_WORD_BYTES + rank as usize - 1, 2)
}

fn bignum_nwords(header: Lispobj) -> usize {
    let ndigits = (header >> N_WIDETAG_BITS) & MAXIMUM_BIGNUM_LENGTH as Lispobj;
    1 + (ndigits | 1)
}


fn unboxed_nwords(header: Lispobj) -> usize {
    align_up(((header >> N_WIDETAG_BITS) & 0xff) + 1, 2)
}

unsafe fn alloc_region(index: c_int) -> *mut c_void {
    // SAFETY: the runtime's static region array is initialized.
    unsafe { sb_alloc_region(index) }
}

unsafe fn copy_boxed(object: Lispobj, nwords: usize) -> Lispobj {
    // SAFETY: standard collector transport.
    unsafe { sb_gc_copy_object(object, nwords, alloc_region(4), PAGE_TYPE_BOXED as c_int) }
}

unsafe fn copy_small_mixed(object: Lispobj, nwords: usize) -> Lispobj {
    // SAFETY: standard collector transport.
    unsafe {
        sb_gc_copy_object(
            object,
            nwords,
            alloc_region(1),
            PAGE_TYPE_SMALL_MIXED as c_int,
        )
    }
}

unsafe fn copy_unboxed(object: Lispobj, nwords: usize) -> Lispobj {
    // SAFETY: standard collector transport.
    unsafe { sb_copy_unboxed_object(object, nwords as isize) }
}

unsafe fn copy_large_or_unboxed(object: Lispobj, nwords: usize, region: c_int, page_type: usize) -> Lispobj {
    // SAFETY: standard collector transport.
    unsafe {
        sb_copy_potential_large_object(
            object,
            nwords as isize,
            alloc_region(region),
            page_type as c_int,
        )
    }
}

/// `scav_boxed` / `size_boxed`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_boxed(where_: *mut Lispobj, header: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is a boxed object.
    unsafe { 1 + scavenge(where_.add(1), boxed_nwords(header) as isize) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_boxed(where_: *mut Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is a boxed object header.
    unsafe { 1 + boxed_nwords(*where_) as isize }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_short_boxed(where_: *mut Lispobj, header: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is a short boxed object.
    unsafe { 1 + scavenge(where_.add(1), short_boxed_nwords(header) as isize) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_short_boxed(where_: *mut Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is a short boxed object header.
    unsafe { 1 + short_boxed_nwords(*where_) as isize }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trans_boxed(object: Lispobj) -> Lispobj {
    // SAFETY: OBJECT is an unforwarded boxed object.
    unsafe {
        copy_boxed(
            object,
            1 + boxed_nwords(*(native_pointer(object) as *const Lispobj)),
        )
    }
}

/// `scav_lose`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_lose(_where: *mut Lispobj, _object: Lispobj) -> isize {
    lose(b"no scavenge function for object\0")
}

/// `scav_filler` / `size_filler`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_filler(_where: *mut Lispobj, object: Lispobj) -> isize {
    if N_WORD_BYTES == 8 {
        (object >> 32) as isize
    } else {
        (object >> N_WIDETAG_BITS) as isize
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_filler(where_: *mut Lispobj) -> isize {
    // SAFETY: WHERE is a filler header.
    unsafe {
        if N_WORD_BYTES == 8 {
            (*where_ >> 32) as isize
        } else {
            (*where_ >> N_WIDETAG_BITS) as isize
        }
    }
}

/// `scav_immediate`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_immediate(where_: *mut Lispobj, _object: Lispobj) -> isize {
    // SAFETY: WHERE is a pair of words.
    unsafe {
        let object = *where_.add(1);
        if is_lisp_pointer(object) {
            scav1(where_.add(1), object);
        }
        2
    }
}

/// Array header scav/trans/size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_array(where_: *mut Lispobj, header: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is an array header.
    unsafe {
        let data = where_.add(OFFSET_ARRAY__DATA / N_WORD_BYTES);
        scav1(data, *data);
        let displaced_p = where_.add(OFFSET_ARRAY__DISPLACED_P / N_WORD_BYTES);
        scav1(displaced_p, *displaced_p);
        let displaced_from = where_.add(OFFSET_ARRAY__DISPLACED_FROM / N_WORD_BYTES);
        scav1(displaced_from, *displaced_from);
        array_header_nwords(header) as isize
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trans_array(object: Lispobj) -> Lispobj {
    // SAFETY: OBJECT is an unforwarded array header.
    unsafe {
        let header = *(native_pointer(object) as *const Lispobj);
        copy_boxed(object, array_header_nwords(header))
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_array(where_: *mut Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is an array header.
    unsafe { array_header_nwords(*where_) as isize }
}

/// Bignum scav/trans/size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_bignum(_where: *mut Lispobj, header: Lispobj) -> isize {
    bignum_nwords(header) as isize
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_bignum(where_: *mut Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is a bignum header.
    unsafe { bignum_nwords(*where_) as isize }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trans_bignum(object: Lispobj) -> Lispobj {
    // SAFETY: OBJECT is an unforwarded bignum.
    unsafe {
        let nwords = bignum_nwords(*(native_pointer(object) as *const Lispobj));
        copy_large_or_unboxed(object, nwords, 2, PAGE_TYPE_UNBOXED)
    }
}

/// Unboxed scav/trans/size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_unboxed(_where: *mut Lispobj, object: Lispobj) -> isize {
    unboxed_nwords(object) as isize
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_unboxed(where_: *mut Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is an unboxed object header.
    unsafe { unboxed_nwords(*where_) as isize }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trans_unboxed(object: Lispobj) -> Lispobj {
    // SAFETY: OBJECT is an unforwarded unboxed object.
    unsafe {
        let nwords = unboxed_nwords(*(native_pointer(object) as *const Lispobj));
        copy_unboxed(object, nwords)
    }
}

/// `trans_ratio_or_complex`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trans_ratio_or_complex(object: Lispobj) -> Lispobj {
    // SAFETY: OBJECT is an unforwarded ratio or complex.
    unsafe {
        let x = native_pointer(object) as *const Lispobj;
        let a = *x.add(1);
        let b = *x.add(2);
        if fixnump(a) && fixnump(b) {
            copy_unboxed(object, 4)
        } else {
            copy_boxed(object, 4)
        }
    }
}

/// Vector scav/trans/size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trans_vector_t(object: Lispobj) -> Lispobj {
    // SAFETY: OBJECT is an unforwarded vector.
    unsafe {
        let where_ = native_pointer(object) as *mut Lispobj;
        let length = vector_length(where_);
        let mask = VECTOR_ALLOC_MIXED_REGION_BIT as Lispobj
            | ((flag_VectorWeak as Lispobj) << ARRAY_FLAGS_POSITION);
        let (region, page_type): (c_int, usize) = if length == 0 {
            (2, PAGE_TYPE_UNBOXED)
        } else if *where_ & mask != 0 {
            (1, PAGE_TYPE_SMALL_MIXED)
        } else {
            (4, PAGE_TYPE_BOXED)
        };
        copy_large_or_unboxed(object, align_up(length + 2, 2), region, page_type)
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_vector_t(where_: *mut Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    align_up(vector_length(where_) + 2, 2) as isize
}

fn nwords(x: usize, n_bits: usize) -> usize {
    if n_bits <= N_WORD_BITS {
        let elements_per_word = N_WORD_BITS / n_bits;
        align_up(x, elements_per_word) / elements_per_word
    } else {
        x * (n_bits / N_WORD_BITS)
    }
}

fn specialized_scav(nwords: usize) -> isize {
    align_up(nwords + 2, 2) as isize
}

unsafe fn specialized_trans(object: Lispobj, nwords: usize) -> Lispobj {
    // SAFETY: OBJECT is an unforwarded specialized vector.
    unsafe { copy_large_or_unboxed(object, align_up(nwords + 2, 2), 2, PAGE_TYPE_UNBOXED) }
}

macro_rules! specialized_vector {
    ($scav:ident, $trans:ident, $size:ident, $nwords:expr) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $scav(where_: *mut Lispobj, _header: Lispobj) -> isize {
            let length = vector_length(where_);
            specialized_scav($nwords(length))
        }
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $trans(object: Lispobj) -> Lispobj {
            let where_ = native_pointer(object) as *mut Lispobj;
            let length = vector_length(where_);
            unsafe { specialized_trans(object, $nwords(length)) }
        }
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $size(where_: *mut Lispobj) -> isize {
            let length = vector_length(where_);
            align_up($nwords(length) + 2, 2) as isize
        }
    };
}

specialized_vector!(scav_vector_nil, trans_vector_nil, size_vector_nil, |_length| 0);
specialized_vector!(scav_vector_bit, trans_vector_bit, size_vector_bit, |length| nwords(length, 1));
specialized_vector!(scav_base_string, trans_base_string, size_base_string, |length| nwords(length + 1, 8));
specialized_vector!(scav_vector_unsigned_byte_2, trans_vector_unsigned_byte_2, size_vector_unsigned_byte_2, |length| nwords(length, 2));
specialized_vector!(scav_vector_unsigned_byte_4, trans_vector_unsigned_byte_4, size_vector_unsigned_byte_4, |length| nwords(length, 4));
specialized_vector!(scav_vector_unsigned_byte_8, trans_vector_unsigned_byte_8, size_vector_unsigned_byte_8, |length| nwords(length, 8));
specialized_vector!(scav_vector_unsigned_byte_16, trans_vector_unsigned_byte_16, size_vector_unsigned_byte_16, |length| nwords(length, 16));
specialized_vector!(scav_vector_unsigned_byte_32, trans_vector_unsigned_byte_32, size_vector_unsigned_byte_32, |length| nwords(length, 32));
specialized_vector!(scav_vector_unsigned_byte_64, trans_vector_unsigned_byte_64, size_vector_unsigned_byte_64, |length| nwords(length, 64));
specialized_vector!(scav_vector_unsigned_byte_128, trans_vector_unsigned_byte_128, size_vector_unsigned_byte_128, |length| nwords(length, 128));

/// Weak pointer scav/trans/size.
unsafe fn weak_pointer_vector_p(where_: *mut Lispobj) -> bool {
    // SAFETY: WHERE is a weak pointer header.
    unsafe { *where_ & 0x100 == 0 }
}

pub(crate) unsafe fn add_to_weak_pointer_chain(wp: *mut Lispobj) {
    // SAFETY: WP is a weak pointer header in newspace.
    unsafe {
        let next = weak_pointer_chain as usize;
        *wp = ((next as Lispobj) << 16) | (*wp & 0xffff);
        weak_pointer_chain = wp;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_weakptr(where_: *mut Lispobj, _object: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is a weak pointer or weak vector header.
    unsafe {
        if weak_pointer_vector_p(where_) {
            add_to_weak_vector_list(where_, *where_);
            return size_vector_t(where_);
        }
        let wp = where_ as *mut u8;
        if (*where_ >> 16) == 0 {
            let pointee = *where_.add(1);
            let breakable = is_lisp_pointer(pointee)
                && (from_space_p(pointee)
                    || (immobile_space_p(pointee)
                        && ((*base_pointer(pointee) >> 24) & 0x1f) as c_int
                            == from_space as c_int));
            if breakable {
                if forwarding_pointer_p(native_pointer(pointee)) {
                    *where_.add(1) = forwarding_pointer_value(native_pointer(pointee));
                } else {
                    add_to_weak_pointer_chain(where_);
                }
            }
        }
        let _ = wp;
        align_up(WEAK_POINTER_SIZE as usize, 2) as isize
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn trans_weakptr(object: Lispobj) -> Lispobj {
    // SAFETY: OBJECT is an unforwarded weak pointer.
    unsafe {
        let where_ = (object - OTHER_POINTER_LOWTAG as Lispobj) as *mut Lispobj;
        if weak_pointer_vector_p(where_) {
            copy_large_or_unboxed(object, size_vector_t(where_) as usize, 1, PAGE_TYPE_SMALL_MIXED)
        } else {
            copy_small_mixed(object, align_up(WEAK_POINTER_SIZE as usize, 2))
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_weakptr(where_: *mut Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is a weak pointer header.
    unsafe {
        if weak_pointer_vector_p(where_) {
            size_vector_t(where_)
        } else {
            align_up(WEAK_POINTER_SIZE as usize, 2) as isize
        }
    }
}


fn instance_length(header: Lispobj) -> usize {
    let extra = (((header as u32) >> 10) & ((header as u32) >> 9) & 1) as usize;
    ((((header as u32) >> 10) & 0x3fff) as usize) + extra
}

fn funinstance_length(header: Lispobj) -> usize {
    (header >> N_WIDETAG_BITS) & SHORT_HEADER_MAX_WORDS as Lispobj
}

pub(crate) unsafe fn lockfree_list_node_layout_p(layout: *const u8) -> bool {
    // SAFETY: LAYOUT is a live layout object.
    unsafe {
        crate::support::layout_depth2_id(layout)
            == crate::offsets::LFLIST_NODE_LAYOUT_ID as i32
    }
}

/// `scav_closure`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_closure(where_: *mut Lispobj, header: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is a closure header.
    unsafe {
        let fun_slot = where_.add(OFFSET_CLOSURE__FUN / N_WORD_BYTES);
        if *fun_slot != 0 {
            let fun = *fun_slot - 2 * N_WORD_BYTES as Lispobj
                + FUN_POINTER_LOWTAG as Lispobj;
            let mut newfun = fun;
            scavenge(&mut newfun, 1);
            if newfun != fun {
                *fun_slot = newfun - FUN_POINTER_LOWTAG as Lispobj
                    + 2 * N_WORD_BYTES as Lispobj;
            }
        }
        let payload_words = short_boxed_nwords(header);
        scavenge(
            where_.add(2),
            payload_words as isize - 1,
        );
        1 + payload_words as isize
    }
}

/// `scav_instance` / `size_instance`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_instance(where_: *mut Lispobj, header: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is an instance header.
    unsafe {
        let mut nslots = instance_length(header) as isize;
        let total_nwords = 1 + (nslots | 1);
        let mut layoutptr = crate::support::instance_layout(where_ as *const u8);
        if layoutptr == 0 {
            return total_nwords;
        }
        let old = layoutptr;
        scav1(&mut layoutptr, layoutptr);
        if layoutptr != old {
            sb_set_instance_layout(where_, layoutptr);
        }
        let layout = (layoutptr - 3) as *const u8;
        let (bits, nwords) = crate::support::layout_bitmap(layout);
        let mut mask = *bits;
        if nwords == 1 {
            if mask == (-1isize) << INSTANCE_DATA_START {
                scavenge(
                    where_.add(1 + INSTANCE_DATA_START as usize),
                    nslots,
                );
                return total_nwords;
            }
            if mask == 0 {
                return total_nwords;
            }
        }
        if lockfree_list_node_layout_p(layout) {
            let next_slot =
                where_.add(OFFSET_SOLIST_NODE___NODE_NEXT / N_WORD_BYTES) as *mut Lispobj;
            let next = *next_slot;
            if fixnump(next) && next != 0 {
                let descriptor = next | INSTANCE_POINTER_LOWTAG as Lispobj;
                let mut fixed = descriptor;
                scav1(&mut fixed, fixed);
                if fixed != descriptor {
                    *next_slot = fixed & !(LOWTAG_MASK as Lispobj);
                }
            }
        }
        let mut where_ = where_.add(1);
        let end_word_index = nwords - 1;
        if end_word_index != 0 {
            let mut bitmap_word_index = 0u32;
            loop {
                if nslots < N_WORD_BITS as isize {
                    lose(b"Mutated structure layout\0");
                }
                nslots -= N_WORD_BITS as isize;
                let limit = where_.add(N_WORD_BITS);
                loop {
                    if mask & 1 != 0 {
                        let obj = *where_;
                        if is_lisp_pointer(obj) {
                            scav1(where_, obj);
                        }
                    }
                    mask >>= 1;
                    where_ = where_.add(1);
                    if where_ >= limit {
                        break;
                    }
                }
                bitmap_word_index += 1;
                mask = *bits.add(bitmap_word_index as usize);
                if bitmap_word_index == end_word_index {
                    break;
                }
            }
        }
        let count = if nslots <= N_WORD_BITS as isize {
            nslots
        } else {
            N_WORD_BITS as isize
        };
        let limit = where_.add(count as usize);
        while where_ < limit {
            if mask & 1 != 0 {
                let obj = *where_;
                if is_lisp_pointer(obj) {
                    scav1(where_, obj);
                }
            }
            mask >>= 1;
            where_ = where_.add(1);
        }
        nslots -= count;
        if mask < 0 && nslots != 0 {
            scavenge(where_, nslots);
        }
        total_nwords
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_instance(where_: *mut Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is an instance header.
    unsafe { 1 + (instance_length(*where_) as isize | 1) }
}

/// `scav_funinstance`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_funinstance(where_: *mut Lispobj, header: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is a funcallable-instance header.
    unsafe {
        let nslots = funinstance_length(header);
        let mut layoutptr = crate::support::instance_layout(where_ as *const u8);
        if layoutptr == 0 {
            return 1 + (nslots | 1) as isize;
        }
        let old = layoutptr;
        scav1(&mut layoutptr, layoutptr);
        if layoutptr != old {
            sb_set_instance_layout(where_, layoutptr);
        }
        let firstword =
            where_.add(OFFSET_FUNCALLABLE_INSTANCE__FUNCTION / N_WORD_BYTES);
        let lastword = where_.add(nslots + 1);
        scavenge(firstword, lastword.offset_from(firstword));
        1 + (nslots | 1) as isize
    }
}


/// `scav_symbol` / `trans_symbol` / `size_symbol`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_symbol(where_: *mut Lispobj, _header: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is a symbol header.
    unsafe {
        scavenge(where_.add(2), 3);
        let tagged = make_lispobj(where_ as *const u8, OTHER_POINTER_LOWTAG);
        scav_linkage_cell(symbol_linkage_index(
            crate::support::native_pointer(tagged).cast(),
        ));
        let name_slot = where_.add(5);
        let name = *name_slot;
        let mut new_name = name;
        scavenge(&mut new_name, 1);
        if new_name != name {
            *name_slot = new_name;
        }
        align_up(SYMBOL_SIZE as usize, 2) as isize
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trans_symbol(object: Lispobj) -> Lispobj {
    // SAFETY: OBJECT is an unforwarded symbol.
    unsafe { copy_small_mixed(object, align_up(SYMBOL_SIZE as usize, 2)) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_symbol(_where: *mut Lispobj) -> isize {
    align_up(SYMBOL_SIZE as usize, 2) as isize
}

/// `scav_fdefn` / `trans_fdefn` / `size_fdefn`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_fdefn(where_: *mut Lispobj, _object: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "object must be non-null");

    // SAFETY: WHERE is an fdefn header.
    unsafe {
        scavenge(where_.add(2), 2);
        scav_linkage_cell(fdefn_linkage_index(where_));
        FDEFN_SIZE as isize
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trans_fdefn(object: Lispobj) -> Lispobj {
    // SAFETY: OBJECT is an unforwarded fdefn.
    unsafe { copy_small_mixed(object, FDEFN_SIZE as usize) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_fdefn(_where: *mut Lispobj) -> isize {
    FDEFN_SIZE as isize
}

/// `scav_other_pointer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_other_pointer(where_: *mut Lispobj, object: Lispobj) -> isize {
    // SAFETY: OBJECT is an unforwarded other-pointer.
    unsafe {
        let first_pointer = (object - OTHER_POINTER_LOWTAG as Lispobj) as *mut Lispobj;
        let tag = widetag_of(first_pointer as *const u8);
        let index = if tag & 3 == 1 { tag >> 2 } else { 0 };
        let copy = transother[index as usize].unwrap()(object);
        if copy != object {
            crate::support::set_forwarding_pointer(first_pointer as *mut u8, copy);
            *where_ = copy;
        }
        1
    }
}

/// `trans_lose`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trans_lose(_object: Lispobj) -> Lispobj {
    lose(b"no transport function for object\0")
}

/// `size_lose`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_lose(_where: *mut Lispobj) -> isize {
    lose(b"no size function for object\0")
}


const WEAKNESS_KEY_AND_VALUE: c_int = 0;

unsafe fn scan_nonweak_kv_vector(
    kv_vector: *mut Lispobj,
    scav_entry: unsafe extern "C" fn(*mut Lispobj),
) {
    debug_assert!(!kv_vector.is_null(), "kv vector must be non-null");

    // SAFETY: KV_VECTOR is a live hashing vector.
    unsafe {
        let data = kv_vector.add(2);
        if *kv_vector & ((flag_VectorAddrHashing as Lispobj) << ARRAY_FLAGS_POSITION) == 0 {
            scavenge(data.add(2), fixnum_value(*data) * 2);
            return;
        }
        let kv_length = vector_length(kv_vector);
        let mut kv_supplement = *data.add(kv_length - 1);
        let mut eql_hashing = false;
        if (kv_supplement & LOWTAG_MASK as Lispobj) == INSTANCE_POINTER_LOWTAG as Lispobj {
            let ht = native_pointer(kv_supplement);
            let uw_flags = *(ht.add(OFFSET_HASH_TABLE__UW_FLAGS) as *const u32);
            eql_hashing = (uw_flags >> 4) & 3 == 1;
            kv_supplement =
                *(ht.add(OFFSET_HASH_TABLE__HASH_VECTOR) as *const Lispobj);
        } else if kv_supplement == lisp_t() {
            eql_hashing = true;
            kv_supplement = nil();
        }
        let mut hashvals = core::ptr::null_mut();
        if kv_supplement != nil() {
            hashvals = get_array_data(kv_supplement, SIMPLE_ARRAY_UNSIGNED_BYTE_32_WIDETAG)
                as *mut u32;
            gc_assert(
                2 * vector_length(native_pointer(kv_supplement) as *mut Lispobj) + 1
                    == kv_length,
                b"hash vector/kv length mismatch\0",
            );
        }
        let mut rehash = false;
        let hwm = fixnum_value(*data) as usize;
        let mut i = 1;
        while i <= hwm {
            let key = *data.add(2 * i);
            let value = *data.add(2 * i + 1);
            if is_lisp_pointer(key | value) {
                scav_entry(data.add(2 * i));
                if should_rehash(
                    key,
                    *data.add(2 * i),
                    hashvals,
                    i,
                    rehash,
                    eql_hashing,
                ) {
                    rehash = true;
                }
            }
            i += 1;
        }
        if rehash {
            *data.add(1) |= make_fixnum(1);
        }
    }
}

/// `scav_vector_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_vector_t(where_: *mut Lispobj, header: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "vector must be non-null");

    // SAFETY: WHERE is a hashing/simple vector header.
    unsafe {
        let length = vector_length(where_);
        let normal = |where_: *mut Lispobj, length: usize| {
            scavenge(where_.add(2), length as isize);
        };
        if header & ((0x07 as Lispobj) << ARRAY_FLAGS_POSITION) == 0 {
            normal(where_, length);
            return align_up(length + 2, 2) as isize;
        }
        let weak = (flag_VectorWeak as Lispobj) << ARRAY_FLAGS_POSITION;
        let hashing = (flag_VectorHashing as Lispobj) << ARRAY_FLAGS_POSITION;
        if header & (weak | hashing) == weak {
            add_to_weak_vector_list(where_, header);
            return align_up(length + 2, 2) as isize;
        }
        let data = where_.add(2);
        gc_assert(fixnump(*data.add(1)), b"rehash stamp is not a fixnum\0");
        scavenge(data.add(length - 1), 1);
        if header & (flag_VectorWeak as Lispobj) << ARRAY_FLAGS_POSITION == 0 {
            scan_nonweak_kv_vector(where_, gc_scav_pair);
            return align_up(length + 2, 2) as isize;
        }
        let ltable = *data.add(length - 1);
        if !is_lisp_pointer(ltable) {
            normal(where_, length);
            return align_up(length + 2, 2) as isize;
        }
        let hash_table = native_pointer(ltable);
        let ht_header = *(hash_table as *const Lispobj);
        if (ht_header & WIDETAG_MASK as Lispobj) != INSTANCE_WIDETAG as Lispobj {
            lose(b"hash table not instance\0");
        }
        let uw_flags = *(hash_table.add(OFFSET_HASH_TABLE__UW_FLAGS) as *const u32);
        gc_assert(uw_flags & 8 != 0, b"hash table is not weak\0");
        scav_instance(
            hash_table as *mut Lispobj,
            *(hash_table as *const Lispobj),
        );
        let pairs = *(hash_table.add(OFFSET_HASH_TABLE__PAIRS) as *const Lispobj);
        if where_ != native_pointer(pairs) as *mut Lispobj {
            lose(b"hash_table table!=this table\0");
        }
        let next_slot = hash_table.add(OFFSET_HASH_TABLE__NEXT_WEAK_HASH_TABLE);
        if *(next_slot as *const Lispobj) == nil() {
            let weakness = (uw_flags >> 6) as usize;
            let mut defer = true;
            if weakness as c_int != WEAKNESS_KEY_AND_VALUE {
                let alivep = weak_ht_alivep_funs[weakness].expect("missing alivep function");
                defer = scan_weak_hashtable(
                    hash_table as *mut u8,
                    Some(alivep),
                    Some(gc_scav_pair),
                );
            }
            if defer {
                *(next_slot as *mut Lispobj) = weak_hash_tables as Lispobj;
                weak_hash_tables = hash_table as *mut u8;
            }
        }
        align_up(length + 2, 2) as isize
    }
}


unsafe fn trans_code(code: *mut Lispobj) -> *mut Lispobj {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: CODE is a code header or an already-forwarded code object.
    unsafe {
        if forwarding_pointer_p(code as *const u8) {
            return native_pointer(forwarding_pointer_value(code as *const u8)) as *mut Lispobj;
        }
        let nwords = code_total_nwords(code);
        let l_code = make_lispobj(code as *const u8, OTHER_POINTER_LOWTAG);
        let l_new_code = sb_copy_potential_large_object(
            l_code,
            nwords as isize,
            alloc_region(3),
            PAGE_TYPE_CODE as c_int,
        );
        if l_new_code == l_code {
            return code;
        }
        crate::support::set_forwarding_pointer(code as *mut u8, l_new_code);
        let new_code = native_pointer(l_new_code) as *mut Lispobj;
        let displacement = l_new_code as isize - l_code as isize;

        let boxed_size = *(new_code.add(OFFSET_CODE__BOXED_SIZE / N_WORD_BYTES));
        if boxed_size != 0 {
            let jump_table = code_text_start(new_code) as *mut Lispobj;
            let count = (*jump_table & 0x3fff) as usize;
            let mut i = 1;
            while i < count {
                let entry = jump_table.add(i);
                if *entry != 0 {
                    *entry = (*entry as isize).wrapping_add(displacement) as Lispobj;
                }
                i += 1;
            }
        }

        let nfuns = code_n_funs(new_code);
        if nfuns > 0 {
            let insts = code_text_start(new_code);
            let offsets = code_fun_table(new_code);
            let mut i = 0isize;
            while i < nfuns {
                let offset = *offsets.sub(1 + i as usize);
                let new_fun = insts.add(offset as usize);
                let old_fun = new_fun.offset(-displacement);
                let old_self = *(old_fun.add(OFFSET_SIMPLE_FUN__SELF) as *const Lispobj);
                let old_base = old_fun.add(OFFSET_SIMPLE_FUN__INSTS) as Lispobj;
                if old_base == old_self {
                    let new_base = new_fun.add(OFFSET_SIMPLE_FUN__INSTS) as Lispobj;
                    *(new_fun.add(OFFSET_SIMPLE_FUN__SELF) as *mut Lispobj) = new_base;
                    crate::support::set_forwarding_pointer(
                        old_fun,
                        make_lispobj(new_fun, FUN_POINTER_LOWTAG),
                    );
                }
                i += 1;
            }
        }
        sb_os_flush_icache(
            code_text_start(new_code) as *mut c_void,
            sb_code_text_size(new_code) as usize,
        );
        new_code
    }
}

/// `scav_fun_pointer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_fun_pointer(where_: *mut Lispobj, object: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "function slot must be non-null");
    debug_assert!(is_lisp_pointer(object), "function object must be tagged");

    // SAFETY: OBJECT is a function pointer.
    unsafe {
        let fun = (object - FUN_POINTER_LOWTAG as Lispobj) as *mut Lispobj;
        let widetag = widetag_of(fun as *const u8);
        let copy;
        if widetag == SIMPLE_FUN_WIDETAG {
            let offset =
                ((*fun >> N_WIDETAG_BITS) & FUN_HEADER_NWORDS_MASK) * N_WORD_BYTES;
            let code = trans_code((fun as *mut u8).sub(offset) as *mut Lispobj);
            copy = make_lispobj((code as *mut u8).add(offset), FUN_POINTER_LOWTAG);
        } else {
            let (region, page_type) = if widetag == FUNCALLABLE_INSTANCE_WIDETAG {
                (3, PAGE_TYPE_CODE as c_int)
            } else {
                (4, PAGE_TYPE_BOXED as c_int)
            };
            copy = sb_gc_copy_object(
                object,
                1 + short_boxed_nwords(*fun),
                alloc_region(region),
                page_type,
            );
            gc_assert(copy != object, b"copy did not move\0");
            if widetag == FUNCALLABLE_INSTANCE_WIDETAG {
                let old = fun as *mut u8;
                let new = native_pointer(copy);
                let old_trampoline =
                    *(old.add(OFFSET_FUNCALLABLE_INSTANCE__TRAMPOLINE) as *const Lispobj);
                if old_trampoline
                    == old.add(OFFSET_FUNCALLABLE_INSTANCE__INSTWORD1) as Lispobj
                {
                    *(new.add(OFFSET_FUNCALLABLE_INSTANCE__TRAMPOLINE) as *mut Lispobj) =
                        new.add(OFFSET_FUNCALLABLE_INSTANCE__INSTWORD1) as Lispobj;
                }
            }
            crate::support::set_forwarding_pointer(fun as *mut u8, copy);
        }
        if copy != object {
            *where_ = copy;
        }
        1
    }
}

/// `trans_code_blob`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trans_code_blob(object: Lispobj) -> Lispobj {
    debug_assert!(is_lisp_pointer(object), "code object must be tagged");

    // SAFETY: OBJECT is an unforwarded code-blob pointer.
    unsafe {
        let code = trans_code(native_pointer(object) as *mut Lispobj);
        make_lispobj(code as *const u8, OTHER_POINTER_LOWTAG)
    }
}

/// `size_code_blob`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn size_code_blob(where_: *mut Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "code must be non-null");

    // SAFETY: WHERE is a code header.
    unsafe { code_total_nwords(where_) as isize }
}


unsafe fn set_forwarding_pointer_resized(
    addr: *mut Lispobj,
    new: Lispobj,
    old_nwords: u32,
) {
    // SAFETY: ADDR is an from-space object header.
    unsafe {
        *addr = 1 | ((old_nwords as Lispobj) << N_WIDETAG_BITS);
        *addr.add(1) = new;
    }
}

unsafe fn copy_instance(object: Lispobj) -> Lispobj {
    debug_assert!(is_lisp_pointer(object), "instance must be tagged");

    // SAFETY: OBJECT is an unforwarded instance pointer.
    unsafe {
        let instance = (object - INSTANCE_POINTER_LOWTAG as Lispobj) as *mut Lispobj;
        let header = *instance;
        let original_length = instance_length(header) as isize;
        let mut region = 1;
        let mut page_type = PAGE_TYPE_SMALL_MIXED as c_int;
        let layout_tag = crate::support::instance_layout(instance as *const u8);
        let layout = if layout_tag != 0 {
            crate::support::layout_object(layout_tag)
        } else {
            core::ptr::null()
        };
        if !layout.is_null() {
            let layout_gen = if crate::immobile_space::find_fixedobj_page_index(
                layout as *mut c_void,
            ) != 0
            {
                crate::immobile_space::immobile_obj_generation(layout as *const Lispobj)
            } else {
                0
            };
            let (bits, nwords) = crate::support::layout_bitmap(layout);
            let words_per_card = (GENCGC_CARD_BYTES >> WORD_SHIFT) as isize;
            if layout_gen == PSEUDO_STATIC_GENERATION as c_int
                && *bits == 0
                && nwords == 1
            {
                page_type = PAGE_TYPE_UNBOXED as c_int;
                region = 2;
            } else if original_length < words_per_card {
                let flags = *(layout.add(OFFSET_LAYOUT__SW_FLAGS) as *const u32);
                if flags & STRICTLY_BOXED_FLAG != 0 {
                    page_type = PAGE_TYPE_BOXED as c_int;
                    region = 4;
                }
            }
        }

        let copy;
        if ((header >> N_WIDETAG_BITS) & 3) == 1 {
            let old_nwords = 1 + (original_length | 1);
            let new_length = original_length + (original_length & 1);
            copy = sb_gc_copy_object_resizing(
                object,
                1 + (new_length | 1),
                alloc_region(region),
                page_type,
                old_nwords as c_int,
            );
            let base = native_pointer(copy) as *mut Lispobj;
            let mut hash = crate::murmur_hash::murmur3_fmix64(object as u64);
            hash = (hash << (N_FIXNUM_TAG_BITS + 1)) >> 1;
            *base.add(original_length as usize + 1) = hash as Lispobj;
            if original_length & 1 != 0 {
                *base.add(original_length as usize + 2) = 0;
            }
            *base |= 1 << flag_HashSlotPresent;
            set_forwarding_pointer_resized(
                instance,
                copy,
                old_nwords as u32,
            );
        } else {
            let nwords = 1 + (original_length | 1);
            copy = sb_gc_copy_object(
                object,
                nwords as usize,
                alloc_region(region),
                page_type,
            );
            crate::support::set_forwarding_pointer(instance as *mut u8, copy);
        }
        copy
    }
}

/// `scav_instance_pointer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_instance_pointer(where_: *mut Lispobj, object: Lispobj) -> isize {
    debug_assert!(!where_.is_null(), "instance slot must be non-null");
    debug_assert_eq!(
        object & LOWTAG_MASK as Lispobj,
        INSTANCE_POINTER_LOWTAG as Lispobj,
        "instance pointer lowtag"
    );

    // SAFETY: OBJECT is an instance pointer.
    unsafe {
        let copy = copy_instance(object);
        *where_ = copy;
        let mut node = (copy - INSTANCE_POINTER_LOWTAG as Lispobj) as *mut Lispobj;
        let mut layout = crate::support::instance_layout(node as *const u8);
        if layout != 0 {
            let mut layout_ptr = crate::support::layout_object(layout);
            if forwarding_pointer_p(layout_ptr) {
                layout = forwarding_pointer_value(layout_ptr);
            }
            layout_ptr = crate::support::layout_object(layout);
            if lockfree_list_node_layout_p(layout_ptr) {
                let mut next = *node.add(OFFSET_SOLIST_NODE___NODE_NEXT / N_WORD_BYTES);
                while (next & LOWTAG_MASK as Lispobj)
                    == INSTANCE_POINTER_LOWTAG as Lispobj
                    && from_space_p(next)
                    && !forwarding_pointer_p(native_pointer(next))
                {
                    let c = copy_instance(next);
                    *node.add(OFFSET_SOLIST_NODE___NODE_NEXT / N_WORD_BYTES) = c;
                    node = (c - INSTANCE_POINTER_LOWTAG as Lispobj) as *mut Lispobj;
                    next = *node.add(OFFSET_SOLIST_NODE___NODE_NEXT / N_WORD_BYTES);
                }
            }
        }
        1
    }
}


#[unsafe(no_mangle)]
pub static mut gc_activitylog_file: *mut libc::FILE = core::ptr::null_mut();

/// `gc_activitylog`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_activitylog() -> *mut libc::FILE {
    // SAFETY: standard C stdio, guarded by the C-compatible static.
    unsafe {
        if gc_activitylog_file.is_null() {
            gc_activitylog_file = libc::fopen(c"gc-action.log".as_ptr(), c"w".as_ptr());
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"opened gc-action.log\n".as_ptr(),
            );
        }
        gc_activitylog_file
    }
}

/// `bindingstack_syms_fix`: a no-op with SB-THREAD, where the symbol half is
/// a TLS index rather than a descriptor.
#[unsafe(no_mangle)]
pub extern "C" fn bindingstack_syms_fix() {}

unsafe extern "C" fn weak_key_alivep(key: Lispobj, _value: Lispobj) -> c_int {
    unsafe { (!is_lisp_pointer(key) || taggedptr_alivep(key)) as c_int }
}
unsafe extern "C" fn weak_value_alivep(_key: Lispobj, value: Lispobj) -> c_int {
    unsafe { (!is_lisp_pointer(value) || taggedptr_alivep(value)) as c_int }
}
unsafe extern "C" fn weak_and_alivep(key: Lispobj, value: Lispobj) -> c_int {
    unsafe {
        ((!is_lisp_pointer(key) || taggedptr_alivep(key))
            && (!is_lisp_pointer(value) || taggedptr_alivep(value))) as c_int
    }
}
unsafe extern "C" fn weak_or_alivep(key: Lispobj, value: Lispobj) -> c_int {
    unsafe {
        if !is_lisp_pointer(key) || !is_lisp_pointer(value) {
            1
        } else {
            (taggedptr_alivep(key) || taggedptr_alivep(value)) as c_int
        }
    }
}

#[unsafe(no_mangle)]
pub static mut weak_ht_alivep_funs:
    [Option<unsafe extern "C" fn(Lispobj, Lispobj) -> c_int>; 4] = [
    Some(weak_and_alivep),
    Some(weak_key_alivep),
    Some(weak_value_alivep),
    Some(weak_or_alivep),
];


/// `fdefn_linkage_index`.
pub(crate) unsafe fn fdefn_linkage_index(fdefn: *const Lispobj) -> c_int {
    debug_assert!(!fdefn.is_null(), "fdefn must be non-null");

    // SAFETY: FDEFN points at an fdefn.
    unsafe {
        let bits = *fdefn.cast::<u8>().add(crate::offsets::OFFSET_FDEFN__BITS).cast::<Lispobj>();
        ((bits >> WORD_SHIFT) & ((1 << crate::offsets::N_LINKAGE_INDEX_BITS) - 1)) as c_int
    }
}

/// `symbol_linkage_index`.
pub(crate) unsafe fn symbol_linkage_index(symbol: *const Lispobj) -> c_int {
    debug_assert!(!symbol.is_null(), "symbol must be non-null");

    // SAFETY: SYMBOL points at a symbol.
    unsafe {
        if symbol as usize
            == crate::globals::STATIC_SPACE_START + crate::offsets::NIL_SYMBOL_SLOTS_OFFSET
        {
            0
        } else {
            fdefn_linkage_index(symbol)
        }
    }
}

/// `scav_linkage_cell`.
unsafe fn scav_linkage_cell(index: c_int) {
    // SAFETY: a live, nonzero linkage index names a linkage cell.
    unsafe {
        if index == 0 {
            return;
        }
        let entrypoint = *crate::coreparse::linkage_space.add(index as usize);
        if entrypoint == 0 {
            return;
        }
        let taggedptr =
            entrypoint - 2 * N_WORD_BYTES as Lispobj + FUN_POINTER_LOWTAG as Lispobj;
        let mut new = taggedptr;
        scav1(&mut new, new);
        if new != taggedptr {
            *crate::coreparse::linkage_space.add(index as usize) =
                new + (entrypoint - taggedptr);
        }
    }
}


/// `scav_code_linkage_cells`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scav_code_linkage_cells(code: *mut Lispobj) {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: CODE points at a code object header.
    unsafe {
        let smallvec_elts = (crate::genesis::GENCGC_PAGE_BYTES as usize
            - crate::offsets::OFFSET_VECTOR__DATA)
            / N_WORD_BYTES;
        let fixups = core::ptr::read_volatile(
            code.cast::<u8>()
                .add(crate::offsets::OFFSET_CODE__FIXUPS)
                .cast::<Lispobj>(),
        );
        if fixups == 0 {
            return;
        }
        let name_map = *(crate::globals::STATIC_SPACE_START as *const Lispobj)
            .add(crate::offsets::LINKAGE_NAME_MAP_VALUE_OFFSET / N_WORD_BYTES);
        assert_eq!(
            name_map & (LOWTAG_MASK as Lispobj),
            OTHER_POINTER_LOWTAG as Lispobj
        );
        let outer = crate::support::native_pointer(name_map);
        let mut unpacker = core::mem::zeroed::<crate::var_io::VarintUnpacker>();
        crate::var_io::varint_unpacker_init(&mut unpacker, fixups as usize);
        let mut prev_index = 0i32;
        loop {
            let mut delta = 0i32;
            if crate::var_io::varint_unpack(&mut unpacker, &mut delta) == 0 || delta == 0 {
                break;
            }
            let index = prev_index + delta;
            prev_index = index;
            let high = index as u32 as usize / smallvec_elts;
            let low = index as u32 as usize % smallvec_elts;
            let smallvec = core::ptr::read_volatile(
                outer.add(crate::offsets::OFFSET_VECTOR__DATA)
                    .cast::<Lispobj>()
                    .add(high),
            );
            assert_eq!(
                smallvec & (LOWTAG_MASK as Lispobj),
                OTHER_POINTER_LOWTAG as Lispobj
            );
            let inner = crate::support::native_pointer(smallvec);
            scavenge(
                (inner as *mut u8)
                    .add(crate::offsets::OFFSET_VECTOR__DATA)
                    .cast::<Lispobj>()
                    .add(low),
                1,
            );
        }
    }
}

/// `decode_fdefn_rawfun`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn decode_fdefn_rawfun(fdefn: *mut Lispobj) -> Lispobj {
    debug_assert!(!fdefn.is_null(), "fdefn must be non-null");

    // SAFETY: FDEFN points at an fdefn.
    unsafe {
        let index = fdefn_linkage_index(fdefn);
        if index != 0 {
            entrypoint_taggedptr(*crate::coreparse::linkage_space.add(index as usize))
        } else {
            0
        }
    }
}

unsafe extern "C" {
    fn entrypoint_taggedptr(entrypoint: usize) -> Lispobj;
}


/// `sb_set_instance_layout`: compact instance headers keep the layout in the
/// low half of the first word.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_set_instance_layout(where_: *mut Lispobj, layout: Lispobj) {
    debug_assert!(!where_.is_null(), "instance must be non-null");

    // SAFETY: WHERE points at an instance header.
    unsafe { *where_.cast::<u8>().add(4).cast::<u32>() = layout as u32 }
}

/// `sb_code_text_size`: the unboxed byte count of a code object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_code_text_size(code: *mut Lispobj) -> c_int {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: CODE points at a code object.
    unsafe { crate::print::code_text_size(code) as c_int }
}


/// `CONTROL_STACK_RETURN_GUARD_PAGE(th)`, plus one more guard when the
/// return guard is not currently protected.
unsafe fn scrub_guard_upper(th: *mut u8) -> usize {
    // SAFETY: TH is a live thread.
    unsafe {
        let start = *th.add(crate::offsets::OFFSET_THREAD__CONTROL_STACK_START)
            .cast::<usize>();
        let protected = *th
            .add(crate::offsets::OFFSET_THREAD__STATE_WORD)
            .add(crate::offsets::OFFSET_THREAD_STATE_WORD__CONTROL_STACK_GUARD_PAGE_PROTECTED);
        start
            + crate::os_common::os_reported_page_size as usize
            + crate::os_common::os_vm_page_size
            + if protected != 0 {
                0
            } else {
                crate::os_common::os_vm_page_size
            }
    }
}

unsafe extern "C" {
    fn arch_scrub_control_stack(guard_upper_bound: usize);
}

/// `scrub_thread_control_stack`.  Naked so that arch_scrub_control_stack
/// sees the caller's RSP, exactly as the C's zero-frame tail call does.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn scrub_thread_control_stack(th: *mut c_void) {
    core::arch::naked_asm!(
        "call {helper}",
        "mov rdi, rax",
        "jmp {arch}",
        helper = sym scrub_guard_upper,
        arch = sym arch_scrub_control_stack,
    )
}

/// `scrub_control_stack`.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn scrub_control_stack() {
    core::arch::naked_asm!(
        "call {current}",
        "mov rdi, rax",
        "jmp {scrub}",
        current = sym sb_current_thread,
        scrub = sym scrub_thread_control_stack,
    )
}

/// `scrub_control_stacks`, for the C-stack build: scrub this thread's stack.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn scrub_control_stacks() {
    core::arch::naked_asm!(
        "lea rax, [rip + {flag}]",
        "cmp byte ptr [rax], 0",
        "je 2f",
        "jmp {scrub}",
        "2:",
        "ret",
        flag = sym conservative_stack,
        scrub = sym scrub_control_stack,
    )
}

unsafe extern "C" {
    #[allow(non_upper_case_globals)]
    static mut conservative_stack: u8;
}

/// `addr_to_card_index`.
pub(crate) unsafe fn addr_to_card_index(addr: usize) -> usize {
    // SAFETY: the card table mask and marks are initialized at startup.
    unsafe {
        (addr >> crate::genesis::GENCGC_CARD_SHIFT) & gc_card_table_mask
    }
}

/// `page_to_card_index`.
pub(crate) unsafe fn page_to_card_index(page: usize) -> usize {
    unsafe { addr_to_card_index(crate::globals::DYNAMIC_SPACE_START + page * GENCGC_PAGE_BYTES as usize) }
}

unsafe fn cardseq_all_marked_nonsticky(card: usize) -> bool {
    // SAFETY: CARD indexes the card-mark array.
    unsafe {
        let mark = gc_card_mark.add(card).cast::<u64>();
        (mark.read() | mark.add(1).read() | mark.add(2).read() | mark.add(3).read()) == 0
    }
}

pub(crate) unsafe fn cardseq_any_marked(card: usize) -> bool {
    // SAFETY: CARD indexes the card-mark array.
    unsafe {
        let mark = gc_card_mark.add(card).cast::<u64>();
        (mark.read() & mark.add(1).read() & mark.add(2).read() & mark.add(3).read())
            != u64::MAX
    }
}

/// `page_card_mark_string`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn page_card_mark_string(page: usize, result: *mut c_char) -> *mut c_char {
    debug_assert!(page < unsafe { page_table_pages as usize }, "page index out of range");
    debug_assert!(!result.is_null(), "result buffer must be non-null");

    // SAFETY: RESULT has room for CARDS_PER_PAGE+1 bytes.
    unsafe {
        let card = page_to_card_index(page);
        if cardseq_all_marked_nonsticky(card) {
            *result = b'*' as c_char;
            *result.add(1) = 0;
        } else if !cardseq_any_marked(card) {
            *result = b'-' as c_char;
            *result.add(1) = 0;
        } else {
            let marks = gc_card_mark.add(card);
            for i in 0..(GENCGC_PAGE_BYTES / GENCGC_CARD_BYTES) as usize {
                let c = match *marks.add(i) {
                    0 => b'*',
                    2 => b'S',
                    0xff => b'-',
                    _ => b'?',
                };
                *result.add(i) = c as c_char;
            }
            *result.add((GENCGC_PAGE_BYTES / GENCGC_CARD_BYTES) as usize) = 0;
        }
        result
    }
}

/// `dump_completely_p`.
unsafe fn dump_completely_p(obj: *mut Lispobj, state: *mut c_void) -> bool {
    // SAFETY: STATE is null or a verify_state.
    unsafe {
        if state.is_null() {
            let pg = find_page_index(obj.cast());
            return (10470..=10485).contains(&pg);
        }
        let errs = state
            .cast::<u8>()
            .add(crate::offsets::OFFSET_VERIFY_STATE__ERR_OBJS)
            .cast::<Lispobj>();
        (0..5).any(|i| errs.add(i).read() == obj as Lispobj)
    }
}

/// `nth_interrupt_context`.
unsafe fn nth_interrupt_context(thread: *const c_void, n: c_int) -> *mut c_void {
    // SAFETY: THREAD is live and N is in range.
    unsafe {
        let base = (thread as *const u8)
            .add(crate::globals::dynamic_values_bytes as usize)
            .add(crate::offsets::OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS)
            .cast::<*mut c_void>();
        *base.add(n as usize)
    }
}

/// `hexdump_control_stacks`.
unsafe fn hexdump_control_stacks(approximate_stackptr: *mut c_void, stream: *mut libc::FILE) {
    // SAFETY: the thread list is stable while the world is stopped.
    unsafe {
        let mut th = crate::globals::all_threads;
        while !th.is_null() {
            let state = *(th as *const u8)
                .add(crate::offsets::OFFSET_THREAD__STATE_WORD)
                .add(crate::offsets::OFFSET_THREAD_STATE_WORD__STATE);
            if state as Lispobj != crate::offsets::STATE_DEAD as Lispobj {
                let stackptr = if th == sb_current_thread() {
                    approximate_stackptr as *mut Lispobj
                } else {
                    let ici = fixnum_value(crate::alloc::read_tls(
                        th,
                        crate::offsets::FREE_INTERRUPT_CONTEXT_INDEX_TLSINDEX,
                    )) as c_int
                        - 1;
                    let c = nth_interrupt_context(th, ici);
                    *crate::x86_64_linux_os::os_context_register_addr(
                        c,
                        crate::offsets::REG_SP as c_int,
                    ) as *mut Lispobj
                };
                let mut where_ = *(th as *const u8)
                    .add(crate::offsets::OFFSET_THREAD__CONTROL_STACK_END)
                    .cast::<*mut Lispobj>();
                libc::fprintf(stream, c"\nThread @ %p\n".as_ptr(), th);
                where_ = where_.sub(1);
                while where_ >= stackptr {
                    let word = *where_;
                    if !fixnump(word) && crate::os_common::gc_managed_addr_p(word) {
                        libc::fprintf(stream, c"  %p: %lx\n".as_ptr(), where_, word);
                    }
                    where_ = where_.sub(1);
                }
            }
            th = *(th as *const u8)
                .add(crate::offsets::OFFSET_THREAD__NEXT)
                .cast::<*mut c_void>();
        }
    }
}

unsafe fn page_words_used(page: usize) -> usize {
    debug_assert!(page < unsafe { page_table_pages as usize + 2 }, "page index out of range");

    // SAFETY: PAGE is a page index.
    unsafe {
        (page_table
            .add(page * crate::offsets::SIZEOF_PAGE + crate::offsets::OFFSET_PAGE__WORDS_USED)
            .cast::<u16>()
            .read_unaligned()) as usize
    }
}

unsafe fn page_bytes_used(page: usize) -> usize {
    unsafe { page_words_used(page) << WORD_SHIFT }
}


unsafe fn page_starts_contiguous_block_p(page: usize) -> bool {
    // SAFETY: PAGE is a page index.
    unsafe {
        page_table
            .add(page * crate::offsets::SIZEOF_PAGE + crate::offsets::OFFSET_PAGE__SCAN_START_OFFSET_)
            .cast::<u32>()
            .read_unaligned()
            == 0
    }
}

unsafe fn page_ends_contiguous_block_p(page: usize) -> bool {
    unsafe {
        page_words_used(page) < GENCGC_PAGE_BYTES as usize / N_WORD_BYTES
            || page_starts_contiguous_block_p(page + 1)
    }
}

/// `hexdump_spaces`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hexdump_spaces(
    state: *mut c_void,
    reason: *const c_char,
    pathname: *const c_char,
) {
    debug_assert!(!reason.is_null() && !pathname.is_null(), "hexdump strings must be non-null");

    // SAFETY: PATHNAME is a valid C path.
    unsafe {
        let f = libc::fopen(pathname, c"w".as_ptr());
        if f.is_null() {
            lose(b"hexdump: cannot open output file\n");
        }
        libc::fprintf(f, c"Fixedobj space:\n".as_ptr());
        crate::immobile_space::dump_immobile_fixedobjs(
            crate::globals::FIXEDOBJ_SPACE_START as *mut Lispobj,
            crate::globals::fixedobj_free_pointer,
            f,
        );
        libc::fprintf(
            f,
            c"Text space (tlsf mem @ %p):\n".as_ptr(),
            crate::globals::tlsf_mem_start,
        );
        crate::immobile_space::dump_immobile_text(
            crate::globals::TEXT_SPACE_START as *mut Lispobj,
            crate::globals::text_space_highwatermark,
            f,
        );

        libc::fprintf(f, c"Dynamic space:\n".as_ptr());
        let mut firstpage = 0usize;
        while firstpage < next_free_page as usize {
            let mut lastpage = firstpage;
            while !page_ends_contiguous_block_p(lastpage) {
                lastpage += 1;
            }
            if page_bytes_used(firstpage) == 0 {
                firstpage = lastpage + 1;
                continue;
            }
            let base = page_address(firstpage as c_int).cast::<Lispobj>();
            let limit = page_address(lastpage as c_int)
                .cast::<Lispobj>()
                .add(page_words_used(lastpage));
            let generation = *page_table
                .add(firstpage * crate::offsets::SIZEOF_PAGE + crate::offsets::OFFSET_PAGE__GEN);
            let ptype = *page_table
                .add(firstpage * crate::offsets::SIZEOF_PAGE + crate::offsets::OFFSET_PAGE__TYPE);
            libc::fprintf(
                f,
                c"range %d:%d (%p:%p) t%d g%d ".as_ptr(),
                firstpage as c_int,
                lastpage as c_int,
                base,
                limit,
                ptype as c_int,
                generation as c_int,
            );
            for p in firstpage..=lastpage {
                let mut marks = [0 as c_char; 33];
                libc::fputc(
                    if p == firstpage { b'(' as c_int } else { b' ' as c_int },
                    f,
                );
                page_card_mark_string(p, marks.as_mut_ptr());
                libc::fprintf(f, c"%s".as_ptr(), marks.as_ptr());
            }
            libc::fprintf(f, c")\n".as_ptr());

            let mut where_ = crate::support::next_object(base, 0, limit);
            while !where_.is_null() {
                let nwords = object_size(where_);
                if widetag_of(where_.cast()) == FILLER_WIDETAG {
                    let end = where_.add(*where_ >> 32);
                    libc::fprintf(
                        f,
                        c" %06x: fill to %p\n".as_ptr(),
                        (where_ as usize & 0xffffff) as c_int,
                        end,
                    );
                } else if dump_completely_p(where_, state) {
                    for i in 0..nwords {
                        let mut word = *where_.add(i as usize);
                        if i == 0 {
                            libc::fprintf(
                                f,
                                c" %06x: ".as_ptr(),
                                ((where_ as usize + i as usize * N_WORD_BYTES) & 0xffffff) as c_int,
                            );
                        } else {
                            libc::fprintf(
                                f,
                                c"   %04x: ".as_ptr(),
                                ((where_ as usize + i as usize * N_WORD_BYTES) & 0xffff) as c_int,
                            );
                        }
                        if word == nil() {
                            libc::fprintf(f, c"nil".as_ptr());
                        } else {
                            libc::fprintf(f, c"%lx".as_ptr(), word);
                        }
                        if i == 0 && header_widetag(word) == INSTANCE_WIDETAG {
                            word >>= 32;
                        }
                        if is_lisp_pointer(word)
                            && (find_page_index(word as *mut c_void) >= 0
                                || immobile_space_p(word))
                        {
                            libc::fprintf(
                                f,
                                c" (g%d)".as_ptr(),
                                gc_gen_of(word, 0xff) as c_int,
                            );
                        }
                        libc::fprintf(f, c"\n".as_ptr());
                    }
                } else {
                    let mut min_gen = 8;
                    let mut prefix = b' ' as c_int;
                    if widetag_of(where_.cast()) == crate::genesis::CODE_HEADER_WIDETAG
                        && (*where_ & (0x40 << 24)) != 0
                    {
                        prefix = b'#' as c_int;
                    } else if (*gc_card_mark.add(addr_to_card_index(where_ as usize)))
                        != 0xff
                    {
                        prefix = b'|' as c_int;
                    }
                    libc::fprintf(
                        f,
                        c"%c%06x: %lx".as_ptr(),
                        prefix,
                        (where_ as usize & 0xffffff) as c_int,
                        *where_,
                    );
                    let mut boxed_nwords = nwords;
                    if widetag_of(where_.cast()) == crate::genesis::CODE_HEADER_WIDETAG {
                        boxed_nwords =
                            crate::support::code_header_words(where_.cast()) as isize;
                    }
                    for i in 0..boxed_nwords {
                        let word = *where_.add(i as usize);
                        let pointee_page = find_page_index(word as *mut c_void);
                        if is_lisp_pointer(word) && pointee_page >= 0 {
                            let pg = *page_table.add(
                                pointee_page as usize * crate::offsets::SIZEOF_PAGE
                                    + crate::offsets::OFFSET_PAGE__GEN,
                            );
                            if (pg as c_int) < min_gen {
                                min_gen = pg as c_int;
                            }
                        }
                    }
                    if min_gen != 8 {
                        libc::fprintf(f, c" (>g%d)\n".as_ptr(), min_gen);
                    } else {
                        libc::fprintf(f, c"\n".as_ptr());
                    }
                }
                where_ = crate::support::next_object(where_, nwords as usize, limit);
            }
            libc::fprintf(f, c"--\n".as_ptr());
            firstpage = lastpage + 1;
        }
        hexdump_control_stacks(
            &reason as *const *const c_char as *mut c_void,
            f,
        );
        libc::fclose(f);
        libc::fprintf(
            crate::os_common::sb_stderr(),
            c"%s: wrote [%s]\n".as_ptr(),
            reason,
            pathname,
        );
    }
}

static mut HEXDUMP_COUNTER: c_int = 0;

/// `hexdump_and_verify_heap`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hexdump_and_verify_heap(
    cur_thread_approx_stackptr: *mut Lispobj,
    flags: c_int,
) -> c_int {
    // SAFETY: the heap is stopped for the caller's verification pass.
    unsafe {
        if crate::globals::hexdump_enabled != 0 {
            HEXDUMP_COUNTER += 1;
            let mut path = [0 as c_char; 100];
            libc::snprintf(
                path.as_mut_ptr(),
                path.len(),
                c"/var/tmp/heap-%d-%d.txt".as_ptr(),
                libc::getpid(),
                HEXDUMP_COUNTER,
            );
            let reason = if flags & (1 << 6) != 0 {
                c"post-GC".as_ptr()
            } else {
                c"pre-GC".as_ptr()
            };
            hexdump_spaces(core::ptr::null_mut(), reason, path.as_ptr());
        }
        verify_heap(cur_thread_approx_stackptr, flags)
    }
}

unsafe extern "C" {
    fn verify_heap(cur_thread_approx_stackptr: *mut Lispobj, flags: c_int) -> c_int;
    fn gc_gen_of(obj: Lispobj, defaultval: c_int) -> c_char;
    static mut gc_card_mark: *mut u8;
    static mut gc_card_table_mask: usize;
    static mut page_table: *mut u8;
}


/// `thread_accrue_stw_time`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn thread_accrue_stw_time(
    opaque_thread: *mut c_void,
    begin_real: *mut libc::timespec,
    begin_cpu: *mut libc::timespec,
) {
    debug_assert!(!opaque_thread.is_null(), "thread must be non-null");
    debug_assert!(!begin_real.is_null(), "real-time start must be non-null");

    // SAFETY: OPAQUE_THREAD is a live struct thread; the instance is pinned
    // while the world is stopped.
    unsafe {
        let th = opaque_thread as *mut u8;
        let lisp_thread = *(th.add(crate::offsets::OFFSET_THREAD__LISP_THREAD))
            .cast::<Lispobj>();
        if lisp_thread == 0 {
            return;
        }
        let ti = native_pointer(lisp_thread).cast::<u8>() as *mut u8;
        let mut now: libc::timespec = core::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now);
        let elapsed = timespec_diff(begin_real, &now) as Lispobj;
        let max = ti.add(crate::offsets::OFFSET_THREAD_INSTANCE__UW_MAX_STW_PAUSE).cast::<Lispobj>();
        if elapsed > *max {
            *max = elapsed;
        }
        *ti.add(crate::offsets::OFFSET_THREAD_INSTANCE__UW_SUM_STW_PAUSE)
            .cast::<Lispobj>() += elapsed;
        *ti.add(crate::offsets::OFFSET_THREAD_INSTANCE__UW_CT_STW_PAUSES)
            .cast::<Lispobj>() += 1;
        if !begin_cpu.is_null() {
            libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut now);
            // A thread's CPU clock can appear to go backwards by a few
            // microseconds across a stop; clamp rather than wrap the word.
            let elapsed = timespec_diff(begin_cpu, &now).max(0);
            *ti.add(crate::offsets::OFFSET_THREAD_INSTANCE__UW_GC_VIRTUAL_TIME)
                .cast::<Lispobj>() += elapsed as Lispobj;
        }
    }
}

unsafe fn timespec_diff(begin: *const libc::timespec, end: *const libc::timespec) -> i64 {
    unsafe { (end.read().tv_sec - begin.read().tv_sec) * 1_000_000_000 + (end.read().tv_nsec - begin.read().tv_nsec) }
}

/// `sized_widetag_p`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sized_widetag_p(widetag: u8) -> bool {
    sized_widetag[widetag as usize]
}

/// `gc_common_init`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_common_init() {
    // SAFETY: called once during runtime startup, before GC uses the table.
    unsafe {
        crate::hopscotch::hopscotch_init();
        crate::hopscotch::hopscotch_create(
            core::ptr::addr_of_mut!(weak_objects),
            HOPSCOTCH_HASH_FUN_DEFAULT as c_int,
            N_WORD_BYTES as c_int,
            32,
            0,
        );
    }
}

/// `primitive_object_size`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn primitive_object_size(ptr: Lispobj) -> usize {
    debug_assert!(is_lisp_pointer(ptr), "object must be tagged");

    // SAFETY: PTR is a valid tagged object pointer.
    unsafe { object_size(native_pointer(ptr) as *mut usize) as usize * N_WORD_BYTES }
}

/// `vm_thread_name`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vm_thread_name(th: *mut c_void) -> *mut c_char {
    debug_assert!(!th.is_null(), "thread must be non-null");

    // SAFETY: TH is a live thread or null; strings are in static space.
    unsafe {
        if th.is_null() {
            return c"non-lisp".as_ptr() as *mut c_char;
        }
        let lisp_thread =
            *((th as *mut u8).add(OFFSET_THREAD__LISP_THREAD) as *const Lispobj);
        let lispthread = (lisp_thread - INSTANCE_POINTER_LOWTAG as Lispobj) as *mut u8;
        let name = *(lispthread.add(OFFSET_THREAD_INSTANCE___NAME) as *const Lispobj);
        if is_lisp_pointer(name) && widetag_of(native_pointer(name)) == SIMPLE_BASE_STRING_WIDETAG {
            (native_pointer(name) as *mut u8).add(OFFSET_VECTOR__DATA) as *mut c_char
        } else {
            c"?".as_ptr() as *mut c_char
        }
    }
}

/// `valid_tagged_pointer_p`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn valid_tagged_pointer_p(pointer: Lispobj) -> c_int {
    // SAFETY: only reads the page table and heap headers.
    unsafe {
        let page = find_page_index(pointer as *mut c_void);
        if page >= 0 && (sb_page_type(page) & PAGE_TYPE_MASK as c_int) == PAGE_TYPE_BOXED as c_int {
            let wordindex = (pointer & (GENCGC_PAGE_BYTES as Lispobj - 1)) >> WORD_SHIFT;
            return (wordindex < sb_page_words_used(page) as Lispobj
                && is_header(*(native_pointer(pointer) as *const Lispobj))
                && make_lispobj(
                    native_pointer(pointer),
                    widetag_lowtag[*(native_pointer(pointer) as *const Lispobj)
                        & WIDETAG_MASK as Lispobj] as u32
                        & LOWTAG_MASK,
                ) == pointer) as c_int;
        }
        let start = search_all_gc_spaces(pointer as *mut c_void);
        if !start.is_null() {
            return crate::immobile_space::properly_tagged_descriptor_p(
                pointer as *mut c_void,
                start,
            ) as c_int;
        }
        0
    }
}

/// `lisp_component_ptr_from_pc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lisp_component_ptr_from_pc(pc: *mut c_char) -> *mut Lispobj {
    // SAFETY: PC is the address passed to the existing search helper.
    unsafe { component_ptr_from_pc(pc) }
}

/// `lisp_valid_tagged_pointer_p`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lisp_valid_tagged_pointer_p(pointer: Lispobj) -> c_int {
    // SAFETY: forwards to the validating predicate.
    unsafe { valid_tagged_pointer_p(pointer) }
}

/// `recompute_gen_bytes_allocated`, used by standalone ldb.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn recompute_gen_bytes_allocated() {
    // SAFETY: called only while the heap and page table are loaded and stable.
    unsafe {
        let mut generation = 0;
        while generation < NUM_GENERATIONS {
            *((core::ptr::addr_of_mut!(generations) as *mut u8)
                .add(generation * SIZEOF_GENERATION + OFFSET_GENERATION__BYTES_ALLOCATED)
                .cast::<usize>()) = 0;
            generation += 1;
        }
        let mut page = 0;
        while page < next_free_page {
            let page_gen = sb_page_gen(page) as usize;
            let slot = (core::ptr::addr_of_mut!(generations) as *mut u8)
                .add(page_gen * SIZEOF_GENERATION + OFFSET_GENERATION__BYTES_ALLOCATED)
                .cast::<usize>();
            *slot += sb_page_bytes_used(page);
            page += 1;
        }
        let mut total = 0usize;
        generation = 0;
        while generation < NUM_GENERATIONS {
            total += *((core::ptr::addr_of_mut!(generations) as *mut u8)
                .add(generation * SIZEOF_GENERATION + OFFSET_GENERATION__BYTES_ALLOCATED)
                .cast::<usize>());
            generation += 1;
        }
        bytes_allocated = total;
    }
}

/// `scan_finalizers`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scan_finalizers() {
    // SAFETY: the world is stopped.
    unsafe {
        let store = *((crate::globals::STATIC_SPACE_START + FINALIZER_STORE_VALUE_OFFSET)
            as *const Lispobj);
        gc_assert(
            (store & 0xf) == crate::genesis::INSTANCE_POINTER_LOWTAG as Lispobj,
            b"finalizer store is not an instance\0",
        );
        let solist = native_pointer(store);
        let head = (solist.add(OFFSET_SPLIT_ORDERED_LIST__HEAD) as *const Lispobj).read_unaligned();
        let mut node = (native_pointer(head).add(OFFSET_SOLIST_NODE___NODE_NEXT)
            as *const Lispobj)
            .read_unaligned();
        let tail = crate::globals::STATIC_SPACE_START + LFLIST_TAIL_ATOM_OFFSET;
        while node != tail {
            let this = (node - crate::genesis::INSTANCE_POINTER_LOWTAG as Lispobj) as *mut u8;
            let next = (this.add(OFFSET_SOLIST_NODE___NODE_NEXT) as *const Lispobj)
                .read_unaligned();
            if fixnump(next) {
                let hash = (this.add(OFFSET_SOLIST_NODE__NODE_HASH) as *const Lispobj)
                    .read_unaligned();
                gc_assert(hash & 2 != 0, b"deleted dummy node\0");
                node = next | crate::genesis::INSTANCE_POINTER_LOWTAG as Lispobj;
                continue;
            }
            let hash = (this.add(OFFSET_SOLIST_NODE__NODE_HASH) as *const Lispobj)
                .read_unaligned();
            if hash & 2 == 0 {
                // dummy node
            } else {
                let key_base = (this.add(OFFSET_SOLIST_NODE__SO_KEY) as *const Lispobj)
                    .read_unaligned() as *mut Lispobj;
                let data = (this.add(OFFSET_SOLIST_NODE__SO_DATA) as *const Lispobj)
                    .read_unaligned();
                if forwarding_pointer_p(key_base.cast()) {
                    push_in_alist(
                        FINALIZER_REHASHLIST_VALUE_OFFSET,
                        forwarding_pointer_value(key_base.cast()),
                        data,
                    );
                    (this.add(OFFSET_SOLIST_NODE___NODE_NEXT) as *mut Lispobj).write_unaligned(
                        next & !(crate::genesis::LOWTAG_MASK as Lispobj),
                    );
                    let count = solist.add(OFFSET_SPLIT_ORDERED_LIST__UW_COUNT)
                        as *mut Lispobj;
                    count.write_unaligned(count.read_unaligned() - 1);
                } else if !obj_alivep(key_base) {
                    push_in_ordinary_list(FINALIZERS_TRIGGERED_VALUE_OFFSET, data);
                    (this.add(OFFSET_SOLIST_NODE___NODE_NEXT) as *mut Lispobj).write_unaligned(
                        next & !(crate::genesis::LOWTAG_MASK as Lispobj),
                    );
                    let count = solist.add(OFFSET_SPLIT_ORDERED_LIST__UW_COUNT)
                        as *mut Lispobj;
                    count.write_unaligned(count.read_unaligned() - 1);
                }
            }
            node = next;
        }
        let region = core::ptr::addr_of_mut!(gc_alloc_region)
            .add(5 * SIZEOF_ALLOC_REGION)
            .cast::<c_void>();
        if (region as *const u8)
            .add(OFFSET_ALLOC_REGION__START_ADDR)
            .cast::<Lispobj>()
            .read()
            != 0
        {
            gc_close_region(region, PAGE_TYPE_CONS as c_int);
        }
    }
}

const REMSET_GLOBAL_MAX: usize = 20000;

unsafe extern "C" {
    fn search_all_gc_spaces(ptr: *mut c_void) -> *mut Lispobj;
    fn gc_mark_obj_no_enq(thing: Lispobj);
    fn fullcgc_lispobj_livep(thing: Lispobj) -> bool;
    fn collector_alloc_fallback(
        region: *mut c_void,
        nbytes: isize,
        page_type: c_int,
    ) -> *mut c_void;
    fn gc_close_region(region: *mut c_void, page_type: c_int);
    fn sb_page_gen(page: c_int) -> c_int;
    fn sb_pinned_p(obj: Lispobj, page: c_int) -> c_int;
    fn sb_page_need_to_zero(page: c_int) -> c_int;
    fn sb_set_page_need_to_zero(page: c_int, value: c_int);
    fn sb_page_free_p(page: c_int) -> c_int;
    fn sb_page_type(page: c_int) -> c_int;
    fn sb_page_words_used(page: c_int) -> c_int;
    fn sb_page_bytes_used(page: c_int) -> usize;
    static mut weak_objects: crate::hopscotch::HopscotchTable;
    fn gc_private_cons(car: usize, cdr: usize) -> usize;
    fn gc_private_free(cons: *mut c_void);
    fn sb_notice_pointer_store(base: *mut c_void, slot: *mut c_void);
    fn sb_ensure_non_ptr_word_writable(addr: *mut c_void);
    fn sb_ensure_cons_region_closed();
    fn sb_alloc_region(index: c_int) -> *mut c_void;
    fn sb_gc_copy_object(object: Lispobj, nwords: usize, region: *mut c_void, page_type: c_int) -> Lispobj;
    fn sb_copy_potential_large_object(object: Lispobj, nwords: isize, region: *mut c_void, page_type: c_int) -> Lispobj;
    fn sb_copy_unboxed_object(object: Lispobj, nwords: isize) -> Lispobj;
    fn sb_gc_copy_object_resizing(
        object: Lispobj,
        nwords: isize,
        region: *mut c_void,
        page_type: c_int,
        old_nwords: c_int,
    ) -> Lispobj;
    fn sb_os_flush_icache(start: *mut c_void, len: usize);
    fn enliven_immobile_obj(ptr: *mut Lispobj, rescan: c_int);
    fn sb_gc_cons_alloc(nbytes: isize) -> *mut c_void;
    fn sb_current_thread() -> *mut c_void;
    fn fake_foreign_function_call(context: *mut c_void);
    fn undo_fake_foreign_function_call(context: *mut c_void);
    fn block_blockable_signals(old: *mut libc::sigset_t);
    fn os_context_sigmask_addr(context: *mut c_void) -> *mut libc::sigset_t;
    fn check_gc_signals_unblocked_or_lose(sigmask: *mut libc::sigset_t);
    fn unblock_gc_stop_signal();
    fn deferrables_blocked_p(sigmask: *mut libc::sigset_t) -> bool;
    fn funcall0(function: Lispobj) -> Lispobj;
    fn funcall1(function: Lispobj, arg0: Lispobj) -> Lispobj;
    static mut weak_hash_tables: *mut u8;
    static mut gc_alloc_region: u8;
    static mut from_space: c_char;
    static mut new_space: c_char;
    static mut page_table_pages: c_int;
    static mut next_free_page: c_int;
    static mut bytes_allocated: usize;
    static mut generations: [u8; 0];
    static mut finalizer_mutex: libc::pthread_mutex_t;
    static mut finalizer_condvar: libc::pthread_cond_t;
    static mut finalizer_thread_runflag: c_int;
    static mut weak_pointer_chain: *mut Lispobj;
    static mut weak_vectors: *mut c_void;
}

pub(crate) fn is_header(word: Lispobj) -> bool {
    // SAFETY: the table is indexed by a byte.
    (widetag_lowtag[word & 0xff] & 0x80) != 0
}

fn make_lispobj(ptr: *const u8, lowtag: u32) -> Lispobj {
    ptr as Lispobj | lowtag as Lispobj
}

fn functionp(obj: Lispobj) -> bool {
    (obj & 0xf) == crate::genesis::FUN_POINTER_LOWTAG as Lispobj
}

pub(crate) unsafe fn code_total_nwords(code: *const Lispobj) -> usize {
    // SAFETY: CODE is a code header.
    unsafe { *code >> 32 }
}

pub(crate) unsafe fn code_fun_table(code: *const Lispobj) -> *mut u32 {
    // SAFETY: as above.
    unsafe {
        (code as *mut u8)
            .add(code_total_nwords(code) * N_WORD_BYTES - 4)
            .cast()
    }
}

pub(crate) unsafe fn code_text_start(code: *const Lispobj) -> *mut u8 {
    // SAFETY: as above.
    unsafe {
        let boxed = *((code as *const u8).add(crate::offsets::OFFSET_CODE__BOXED_SIZE)
            .cast::<Lispobj>()) & 0xffff_ffff;
        (code as *mut u8).add(boxed)
    }
}

pub(crate) unsafe fn code_n_funs(code: *const Lispobj) -> isize {
    // SAFETY: as above.
    unsafe {
        let total = code_total_nwords(code);
        let trailer = *((code as *const u8).add(total * N_WORD_BYTES - 2).cast::<u16>());
        if trailer == 0 {
            0
        } else {
            ((*code_fun_table(code).cast::<u16>()) >> 5) as isize
        }
    }
}

/// `component_ptr_from_pc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn component_ptr_from_pc(pc: *mut c_char) -> *mut Lispobj {
    // SAFETY: PC is a code address.
    unsafe {
        let object = search_all_gc_spaces(pc.cast());
        if !object.is_null() && widetag_of(object.cast()) == crate::genesis::CODE_HEADER_WIDETAG {
            object
        } else {
            core::ptr::null_mut()
        }
    }
}

/// `simple_fun_name_from_pc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn simple_fun_name_from_pc(
    pc: *mut c_char,
    pfun: *mut *mut Lispobj,
) -> Lispobj {
    // SAFETY: PC is a code address and PFUN optional.
    unsafe {
        let code = component_ptr_from_pc(pc);
        if code.is_null() {
            return 0;
        }
        let insts = code_text_start(code);
        let offsets = code_fun_table(code).sub(1);
        let mut i = code_n_funs(code) - 1;
        while i >= 0 {
            let fun = insts.add(*offsets.sub(i as usize) as usize).cast::<Lispobj>();
            if (fun as *mut c_char) < pc {
                if !pfun.is_null() {
                    *pfun = fun;
                }
                let cdi = native_pointer(*code.add(OFFSET_CODE__DEBUG_INFO / N_WORD_BYTES));
                let fundata = cdi.add(OFFSET_COMPILED_DEBUG_INFO__REST);
                return fundata
                    .add(i as usize * CODE_SLOTS_PER_SIMPLE_FUN * N_WORD_BYTES)
                    .cast::<Lispobj>()
                    .read_unaligned();
            }
            i -= 1;
        }
        0
    }
}

/// `gc_search_space3`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_search_space3(
    pointer: *mut c_void,
    start: *mut Lispobj,
    limit: *mut c_void,
) -> *mut Lispobj {
    // SAFETY: the range is a space.
    unsafe {
        if (pointer as usize) < start as usize || pointer as usize >= limit as usize {
            return core::ptr::null_mut();
        }
        let mut where_ = next_object(start, 0, limit);
        while !where_.is_null() {
            let count = object_size(where_) as usize;
            if (pointer as usize) < where_ as usize + count * N_WORD_BYTES {
                return where_;
            }
            where_ = next_object(where_, count, limit);
        }
        core::ptr::null_mut()
    }
}

fn next_object(previous: *mut Lispobj, size: usize, limit: *mut c_void) -> *mut Lispobj {
    // SAFETY: the range is valid.
    unsafe {
        if previous.add(size) as usize >= limit as usize {
            core::ptr::null_mut()
        } else {
            previous.add(size)
        }
    }
}

/// `simple_fun_index`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn simple_fun_index(code: *mut Lispobj, fun: *mut Lispobj) -> c_int {
    // SAFETY: CODE is a code object.
    unsafe {
        let mut min = 0isize;
        let mut max = code_n_funs(code) - 1;
        let instruction_area = code_text_start(code);
        let offsets = code_fun_table(code).sub(1);
        while min <= max {
            let midpoint = (min + max) >> 1;
            let guess = instruction_area
                .add(*offsets.sub(midpoint as usize) as usize)
                .cast::<Lispobj>();
            if guess == fun {
                return midpoint as c_int;
            }
            if guess > fun {
                max = midpoint - 1;
            } else {
                min = midpoint + 1;
            }
        }
        -1
    }
}

/// `properly_tagged_p_internal`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn properly_tagged_p_internal(
    pointer: Lispobj,
    start_addr: *mut Lispobj,
) -> c_int {
    // SAFETY: START_ADDR is an object start.
    unsafe {
        let word = *start_addr;
        if !is_header(word) {
            return (make_lispobj(start_addr.cast(), crate::genesis::LIST_POINTER_LOWTAG)
                == pointer) as c_int;
        }
        let widetag = header_widetag(word);
        let lowtag = (widetag_lowtag[widetag as usize] & 0xf) as u32;
        if lowtag != 0 && make_lispobj(start_addr.cast(), lowtag) == pointer {
            return 1;
        }
        if widetag == crate::genesis::CODE_HEADER_WIDETAG
            && *start_addr.add(crate::offsets::OFFSET_CODE__DEBUG_INFO / N_WORD_BYTES) != 0
            && functionp(pointer)
        {
            let potential_fun =
                (pointer - crate::genesis::FUN_POINTER_LOWTAG as Lispobj) as *mut Lispobj;
            if widetag_of(potential_fun.cast()) == crate::genesis::SIMPLE_FUN_WIDETAG
                && simple_fun_index(start_addr, potential_fun) >= 0
            {
                return 1;
            }
        }
        0
    }
}

/// `gc_heapsort_uwords`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_heapsort_uwords(array: *mut Lispobj, length: c_int) {
    // SAFETY: ARRAY has LENGTH elements.
    unsafe {
        let mut start = (length - 2) / 2;
        while start >= 0 {
            sift_down(array, start, length - 1);
            start -= 1;
        }
        let mut end = length - 1;
        while end > 0 {
            let tmp = *array;
            *array = *array.add(end as usize);
            *array.add(end as usize) = tmp;
            end -= 1;
            sift_down(array, 0, end);
        }
    }
}

unsafe fn sift_down(array: *mut Lispobj, start: c_int, end: c_int) {
    // SAFETY: per the caller.
    unsafe {
        let mut root = start;
        while root * 2 < end {
            let mut child = root * 2 + 1;
            if child < end && *array.add(child as usize) < *array.add((child + 1) as usize)
            {
                child += 1;
            }
            if *array.add(root as usize) < *array.add(child as usize) {
                let temp = *array.add(root as usize);
                *array.add(root as usize) = *array.add(child as usize);
                *array.add(child as usize) = temp;
                root = child;
            } else {
                return;
            }
        }
    }
}

#[unsafe(no_mangle)]
pub static mut permgen_remset: [Lispobj; REMSET_GLOBAL_MAX] = [0; REMSET_GLOBAL_MAX];
#[unsafe(no_mangle)]
pub static mut permgen_remset_count: c_int = 0;
#[unsafe(no_mangle)]
pub static mut remset_transfer_list: Lispobj = 0;

unsafe fn remset_append1(x: Lispobj) {
    // SAFETY: the remset is a fixed global array.
    unsafe {
        let n = permgen_remset_count as usize;
        if n == REMSET_GLOBAL_MAX {
            lose(b"global remset overflow\0");
        }
        permgen_remset[n] = x;
        permgen_remset_count += 1;
    }
}

/// `remset_union`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn remset_union(mut remset: Lispobj) {
    // SAFETY: REMSET is 0 or a chain of vectors.
    unsafe {
        while remset != 0 {
            let v = native_pointer(remset);
            let data = v.add(OFFSET_VECTOR__DATA);
            let count = fixnum_value(data.cast::<Lispobj>().read_unaligned());
            let mut i = 0isize;
            while i < count {
                let x = data
                    .add((i as usize + 2) * N_WORD_BYTES)
                    .cast::<Lispobj>()
                    .read_unaligned();
                remset_append1(x);
                i += 1;
            }
            remset = data
                .add(N_WORD_BYTES)
                .cast::<Lispobj>()
                .read_unaligned();
        }
    }
}

/// `remember_all_permgen`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn remember_all_permgen() {
    // SAFETY: plain globals and the fixed remset.
    unsafe {
        crate::globals::permgen_bounds[1] = crate::globals::permgen_bounds[0];
        core::ptr::write_bytes(
            core::ptr::addr_of_mut!(permgen_remset).cast::<Lispobj>(),
            0,
            permgen_remset_count as usize,
        );
        permgen_remset_count = 0;
    }
}

/// `illegal_linkage_space_call`.
#[unsafe(no_mangle)]
pub extern "C" fn illegal_linkage_space_call() {
    lose(b"jumped via obsolete linkage entry\0")
}

/// `sweep_linkage_space`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sweep_linkage_space() {
    // SAFETY: the name map and linkage space are live.
    unsafe {
        let map = *((crate::globals::STATIC_SPACE_START + LINKAGE_NAME_MAP_VALUE_OFFSET)
            as *const Lispobj);
        if map == 0 {
            return;
        }
        let outer = native_pointer(map);
        let outer_len =
            (outer.add(OFFSET_VECTOR__LENGTH_).cast::<Lispobj>().read_unaligned() as isize)
                >> N_FIXNUM_TAG_BITS;
        let mut linkage_index = 0usize;
        let mut index1 = 0isize;
        while index1 < outer_len {
            let v = outer
                .add(OFFSET_VECTOR__DATA + index1 as usize * N_WORD_BYTES)
                .cast::<Lispobj>()
                .read_unaligned();
            if v == 0 {
                break;
            }
            let inner = native_pointer(v);
            let limit =
                (inner.add(OFFSET_VECTOR__LENGTH_).cast::<Lispobj>().read_unaligned() as isize)
                    >> N_FIXNUM_TAG_BITS;
            let mut index2 = 0isize;
            while index2 < limit {
                let name = inner
                    .add(OFFSET_VECTOR__DATA + index2 as usize * N_WORD_BYTES)
                    .cast::<Lispobj>()
                    .read_unaligned();
                let space = crate::coreparse::linkage_space;
                if !space.is_null()
                    && name == nil()
                    && *space.add(linkage_index) != 0
                {
                    *space.add(linkage_index) =
                        illegal_linkage_space_call as *const c_void as Lispobj;
                }
                linkage_index += 1;
                index2 += 1;
            }
            index1 += 1;
        }
    }
}
