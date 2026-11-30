//! Port of coalesce.c: share equal constant vectors before a core is
//! saved.
//!
//! Saving walks every space of the heap looking for vectors the compiler
//! marked as shareable (and vector-like numbers), and maps each to its
//! first equal twin with a hopscotch table keyed by the vector's address
//! and compared by contents.  Every pointer in a slot then points at the
//! surviving copy, so the saved image is smaller.
//!
//! This runs on every save (see save.c), after a GC has removed the
//! garbage, so the full test suite's save/load round trips are its test:
//! tests/dump.impure-cload.lisp compares two compiled literals for EQ,
//! which only holds if the coalescing pass found them equal.

use core::ffi::c_char;

use crate::genesis::{
    ARRAY_FLAGS_POSITION, BIGNUM_WIDETAG, GENCGC_PAGE_BYTES, CODE_HEADER_WIDETAG, COMPLEX_DOUBLE_FLOAT_WIDETAG,
    COMPLEX_RATIONAL_WIDETAG, COMPLEX_SINGLE_FLOAT_WIDETAG, DOUBLE_FLOAT_WIDETAG,
    FUNCALLABLE_INSTANCE_WIDETAG, INSTANCE_LENGTH_MASK, INSTANCE_LENGTH_SHIFT, LOWTAG_MASK,
    N_FIXNUM_TAG_BITS, OTHER_POINTER_LOWTAG, RATIO_WIDETAG, SIMPLE_BASE_STRING_WIDETAG,
    SIMPLE_VECTOR_WIDETAG, SYMBOL_WIDETAG, VECTOR_SHAREABLE, VECTOR_SHAREABLE_NONSTD,
    WIDETAG_MASK,
};
#[cfg(has_character_strings)]
use crate::genesis::SIMPLE_CHARACTER_STRING_WIDETAG;
#[cfg(not(target_pointer_width = "64"))]
use crate::genesis::SINGLE_FLOAT_WIDETAG;
use crate::hopscotch::{
    HOPSCOTCH_VECTOR_HASH, HopscotchTable, hopscotch_create, hopscotch_destroy, hopscotch_get,
    hopscotch_insert,
};
use crate::offsets::{
    OFFSET_CODE__BOXED_SIZE, OFFSET_LAYOUT__SW_FLAGS, OFFSET_SYMBOL__NAME, SIZEOF_LAYOUT,
};
use crate::support::{
    Lispobj, N_WORD_BYTES, WORD_SHIFT, fixnump, header_widetag, instance_layout, lose,
    native_pointer, nil, object_words, widetag_of,
};

/// The layout id vector has room for this many ids before the bitmap
/// starts later; see get_layout_bitmap in instance.inc.
const LAYOUT_ID_VECTOR_FIXED_CAPACITY: isize = 7;

/// N_WORD_BITS: how many bits a bitmap word holds.
const N_WORD_BITS: u32 = (N_WORD_BYTES * 8) as u32;

unsafe extern "C" {
    // globals.h: the space boundaries the walk covers.
    static READ_ONLY_SPACE_START: usize;
    static READ_ONLY_SPACE_END: usize;
    static read_only_space_free_pointer: *mut Lispobj;
    static STATIC_SPACE_START: usize;
    static static_space_free_pointer: *mut Lispobj;
    static permgen_bounds: [usize; 2];
    static permgen_space_free_pointer: *mut Lispobj;
    #[cfg(lisp_feature_immobile_space)]
    static FIXEDOBJ_SPACE_START: usize;
    #[cfg(lisp_feature_immobile_space)]
    static fixedobj_free_pointer: *mut Lispobj;
    #[cfg(lisp_feature_immobile_space)]
    static TEXT_SPACE_START: usize;
    #[cfg(lisp_feature_immobile_space)]
    static text_space_highwatermark: *mut Lispobj;

    // globals.h: dynamic space's start, for find_page_index().
    static DYNAMIC_SPACE_START: usize;
    // gc.h: the page table's extent, for find_page_index().
    static page_table_pages: i32;
    // immobile-space.c: the two ranges that immobile_space_p() tests.
    #[cfg(lisp_feature_immobile_space)]
    static immobile_space_lower_bound: usize;
    #[cfg(lisp_feature_immobile_space)]
    static immobile_space_max_offset: usize;
    #[cfg(lisp_feature_immobile_space)]
    static immobile_range_1_max_offset: usize;
    #[cfg(lisp_feature_immobile_space)]
    static immobile_range_2_min_offset: usize;
    // save.c: how aggressively to coalesce (set from Lisp).
    static gc_coalesce_string_literals: c_char;
    // lispobj.h / gc-common.c: the lowtag of each widetag, with the sign
    // bit marking a byte that can start an object (is_header).
    static widetag_lowtag: [u8; 256];
    // os-common.c
    fn gc_managed_heap_space_p(addr: Lispobj) -> bool;
    // gencgc-impl.h: walk every object of one generation.
    fn walk_generation(
        proc: unsafe extern "C" fn(*mut Lispobj, *mut Lispobj, *mut core::ffi::c_void) -> usize,
        generation: i8,
        extra: *mut core::ffi::c_void,
    ) -> usize;
}

/// is_header(): could WORD be an object header rather than half a cons?
fn is_header(word: Lispobj) -> bool {
    // SAFETY: a plain static array, indexed by a byte.
    unsafe { widetag_lowtag[word & WIDETAG_MASK as usize] & 0x80 != 0 }
}

/// leaf_obj_widetag_p(): an object with no pointers to follow.
fn leaf_obj_widetag_p(widetag: u32) -> bool {
    (crate::offsets::LEAF_OBJ_WIDETAG_MASK >> (widetag >> 2)) & 1 != 0
}

/// specialized_vector_widetag_p(): a vector of something other than
/// T, i.e. one whose elements are not all pointers.
fn specialized_vector_widetag_p(widetag: u32) -> bool {
    (crate::offsets::SPECIALIZED_VECTOR_WIDETAG_MASK >> (widetag >> 2)) & 1 != 0
}

/// instanceoid_widetag_p(): an instance or a funcallable instance.
fn instanceoid_widetag_p(widetag: u32) -> bool {
    // These two widetags differ in the selector bit; see instance.inc.
    (widetag | (1 << 2)) == FUNCALLABLE_INSTANCE_WIDETAG
}

/// find_page_index(): the index of the page holding ADDR, or -1 (gc.h).
fn find_page_index(addr: *const u8) -> i32 {
    // SAFETY: plain globals.
    unsafe {
        let addr = addr as usize;
        if addr >= DYNAMIC_SPACE_START {
            let index = (addr - DYNAMIC_SPACE_START) / GENCGC_PAGE_BYTES as usize;
            if index < page_table_pages as usize {
                return index as i32;
            }
        }
    }
    -1
}

/// immobile_space_p(): is OBJ inside one of the two immobile ranges?
#[cfg(lisp_feature_immobile_space)]
fn immobile_space_p(obj: Lispobj) -> bool {
    // SAFETY: plain globals.
    unsafe {
        let offset = obj.wrapping_sub(immobile_space_lower_bound);
        if offset >= immobile_space_max_offset {
            return false;
        }
        !(immobile_range_1_max_offset <= offset && offset < immobile_range_2_min_offset)
    }
}

#[cfg(not(lisp_feature_immobile_space))]
fn immobile_space_p(_obj: Lispobj) -> bool {
    false
}

/// gcable_pointer_p(): a pointer the GC would move, i.e. in dynamic
/// space or in immobile space.
fn gcable_pointer_p(pointer: Lispobj) -> bool {
    find_page_index(pointer as *const u8) >= 0 || immobile_space_p(pointer)
}

/// coalescible_number_p(): a number whose representation can be shared.
///
/// # Safety
///
/// WHERE must point at an object header.
unsafe fn coalescible_number_p(where_: *const Lispobj) -> bool {
    // SAFETY: per the contract.
    let widetag = unsafe { widetag_of(where_ as *const u8) };
    let coalescible = widetag == BIGNUM_WIDETAG
        // Ratios and complex integers holding bignums would not compare
        // equal after coalescing their parts, so only accept fixnums.
        || ((widetag == RATIO_WIDETAG || widetag == COMPLEX_RATIONAL_WIDETAG)
            // SAFETY: per the enclosing function's contract.
            && unsafe { fixnump(*where_.add(1)) && fixnump(*where_.add(2)) })
        || widetag == DOUBLE_FLOAT_WIDETAG
        || widetag == COMPLEX_SINGLE_FLOAT_WIDETAG
        || widetag == COMPLEX_DOUBLE_FLOAT_WIDETAG;
    // Single floats are only a boxed object on 32-bit builds.
    #[cfg(not(target_pointer_width = "64"))]
    let coalescible = coalescible || widetag == SINGLE_FLOAT_WIDETAG;
    coalescible
}

/// eql_comparable_p(): fixnums, bignums, strings and symbols, i.e. the
/// elements that may live in a vector that gets shared.  Strings count
/// because they are coalesced before they are compared.
fn eql_comparable_p(obj: Lispobj) -> bool {
    if fixnump(obj) || obj == nil() {
        return true;
    }
    if obj & LOWTAG_MASK as Lispobj != OTHER_POINTER_LOWTAG as Lispobj {
        return false;
    }
    // SAFETY: a tagged pointer to a heap object.
    let widetag = unsafe { widetag_of(native_pointer(obj)) };
    let comparable = widetag == BIGNUM_WIDETAG
        || widetag == SYMBOL_WIDETAG
        || widetag == SIMPLE_BASE_STRING_WIDETAG;
    #[cfg(has_character_strings)]
    let comparable = comparable || widetag == SIMPLE_CHARACTER_STRING_WIDETAG;
    comparable
}

/// vector_isevery(): does PRED hold for every element of V?
///
/// # Safety
///
/// V must point at a simple vector.
unsafe fn vector_isevery(pred: fn(Lispobj) -> bool, v: *const u8) -> bool {
    debug_assert!(!v.is_null(), "vector must be non-null");
    // SAFETY: per the contract.
    let len = unsafe { vector_length(v) };
    debug_assert!(len < isize::MAX as usize, "vector length must fit");
    // SAFETY: the payload is LEN lispobj words, per the vector's header.
    let elements = unsafe {
        core::slice::from_raw_parts(v.add(2 * N_WORD_BYTES).cast::<Lispobj>(), len)
    };
    // From the last element back, as the C loop did.
    elements.iter().rev().all(|&element| pred(element))
}

/// struct vector's length word, as a count.
///
/// # Safety
///
/// V must point at a vector.
unsafe fn vector_length(v: *const u8) -> usize {
    // SAFETY: per the contract; the length is a fixnum.
    (unsafe { *v.add(N_WORD_BYTES).cast::<isize>() } >> N_FIXNUM_TAG_BITS) as usize
}

/// The next object after WHERE in [.., LIMIT), or null at the end.  This
/// is gencgc's next_object(): sizes are in words.
fn next_object(where_: *mut Lispobj, nwords: usize, limit: *mut Lispobj) -> *mut Lispobj {
    debug_assert!(!where_.is_null() && !limit.is_null(), "range must be non-null");
    debug_assert!(
        where_ as usize <= limit as usize,
        "the range must be walked forwards"
    );
    let next = where_.wrapping_add(nwords);
    if next as usize >= limit as usize {
        core::ptr::null_mut()
    } else {
        next
    }
}

/// The layout bitmap: a pointer map at the end of a layout, one bit per
/// instance slot.  (get_layout_bitmap in instance.inc.)
///
/// # Safety
///
/// LAYOUT must point at a struct layout.
unsafe fn layout_bitmap(layout: *const u8) -> (*const isize, u32) {
    debug_assert!(!layout.is_null(), "layout must be non-null");
    // SAFETY: per the contract.
    let flags = unsafe { *layout.add(OFFSET_LAYOUT__SW_FLAGS).cast::<isize>() };
    // Depthoid is in the upper half of the flags, as a fixnum.
    let depthoid = flags >> (32 + N_FIXNUM_TAG_BITS);
    let extra_id_words = if depthoid > LAYOUT_ID_VECTOR_FIXED_CAPACITY {
        // ALIGN_UP(depthoid - capacity, 2) / 2: rounded up to an even
        // count of id words.
        ((depthoid - LAYOUT_ID_VECTOR_FIXED_CAPACITY + 1) & !1) / 2
    } else {
        0
    };
    // The two bits for stable address-based hashing are never set in a
    // layout, so the baseline payload is the layout minus its header.
    const BASELINE_PAYLOAD_WORDS: isize = (SIZEOF_LAYOUT / N_WORD_BYTES) as isize - 1;
    // SAFETY: a layout's header word.
    let header = unsafe { *layout.cast::<Lispobj>() };
    let payload_words = ((header >> INSTANCE_LENGTH_SHIFT) & INSTANCE_LENGTH_MASK as usize) as isize;
    // SAFETY: the bitmap follows the layout and any id words.
    let bits = unsafe { layout.add(SIZEOF_LAYOUT).cast::<isize>().offset(extra_id_words) };
    let nwords = payload_words - BASELINE_PAYLOAD_WORDS - extra_id_words;
    // NWORDS may be 0 for a layout whose instances have no slots; the
    // walk then asks about no slots either.
    debug_assert!(
        nwords >= 0,
        "a layout's payload cannot be smaller than the layout itself"
    );
    (bits, nwords as u32)
}

/// bitmap_logbitp(): is the INDEXth bit of BITMAP set?  Slots past the
/// end are all boxed, which the C code signals with a negative last word.
///
/// # Safety
///
/// BITS must point at NWORDS words.
unsafe fn bitmap_logbitp(index: usize, bits: *const isize, nwords: u32) -> bool {
    debug_assert!(!bits.is_null(), "bitmap must be non-null");
    // The caller only asks about an instance that has slots, which means
    // the layout had at least one bitmap word.
    debug_assert!(nwords > 0, "bitmap must cover at least one word");
    let word_index = index / N_WORD_BITS as usize;
    let bit_index = index % N_WORD_BITS as usize;
    // SAFETY: per the contract.
    unsafe {
        if word_index >= nwords as usize {
            return *bits.add(nwords as usize - 1) < 0;
        }
        (*bits.add(word_index) >> bit_index) & 1 != 0
    }
}

/// code_header_words(): the size of a code object, in words.
///
/// # Safety
///
/// CODE must point at a code header.
unsafe fn code_header_words(code: *const u8) -> usize {
    debug_assert!(!code.is_null(), "code must be non-null");
    // SAFETY: per the contract.
    let boxed_size = unsafe { *code.add(OFFSET_CODE__BOXED_SIZE).cast::<Lispobj>() };
    (boxed_size & 0xFFFF_FFFF) >> WORD_SHIFT
}

/// coalesce_obj(): replace the object at WHERE with an equal one already
/// seen, or record it in HT.
///
/// # Safety
///
/// WHERE must be a readable and writable slot holding a lispobj; HT must
/// be a hashset created by hopscotch_create.
unsafe fn coalesce_obj(where_: *mut Lispobj, ht: *mut HopscotchTable) {
    debug_assert!(!where_.is_null(), "slot must be non-null");
    debug_assert!(!ht.is_null(), "table must be non-null");
    let mut ptr = unsafe { *where_ }; // SAFETY: per the enclosing function's contract.
    if ptr & LOWTAG_MASK as Lispobj != OTHER_POINTER_LOWTAG as Lispobj
        // SAFETY: a heap object pointer, which is what the predicate wants.
        || !unsafe { gc_managed_heap_space_p(ptr) }
    {
        return;
    }
    // The aggressiveness level: 1 shares +VECTOR-SHAREABLE+ vectors, and
    // more than 1 also shares +VECTOR-SHAREABLE-NONSTD+.
    // SAFETY: a plain global set by Lisp.
    let aggressiveness = unsafe { gc_coalesce_string_literals };
    let mask = if aggressiveness > 1 {
        ((VECTOR_SHAREABLE | VECTOR_SHAREABLE_NONSTD) as usize) << ARRAY_FLAGS_POSITION
    } else {
        (VECTOR_SHAREABLE as usize) << ARRAY_FLAGS_POSITION
    };
    let obj = native_pointer(ptr) as *mut Lispobj;
    let header = unsafe { *obj }; // SAFETY: per the enclosing function's contract.
    let widetag = header_widetag(header);
    let shareable = if header & mask != 0 {
        (widetag == SIMPLE_VECTOR_WIDETAG
            // SAFETY: the object is a simple vector, per the widetag.
            && unsafe { vector_isevery(eql_comparable_p, obj as *const u8) })
            || specialized_vector_widetag_p(widetag)
    } else {
        false
    };
    // SAFETY: a heap object header, per the widetag just read.
    if !shareable && !unsafe { coalescible_number_p(obj) } {
        return;
    }
    if widetag == SIMPLE_VECTOR_WIDETAG {
        // SAFETY: a simple vector.
        let len = unsafe { vector_length(obj as *const u8) };
        for index in 0..len {
            // SAFETY: each element is a lispobj slot of the vector, whose
            // payload starts two words in.
            unsafe { coalesce_obj(obj.add(2 + index), ht) };
        }
    }
    // SAFETY: HT is a hashset keyed by object address.
    match unsafe { hopscotch_get(ht, obj as usize, 0) } {
        0 => {
            // Not seen before: remember it.
            // SAFETY: per the enclosing function's contract.
            unsafe { hopscotch_insert(ht, obj as usize, 1) };
        }
        index => {
            // SAFETY: hopscotch_get returned the 1-based index of the key.
            let first = unsafe { *(*ht).keys.add(index as usize - 1) };
            ptr = first + OTHER_POINTER_LOWTAG as Lispobj;
            // SAFETY: plain globals.
            unsafe {
                // Coalescing must not introduce a read-only pointer to
                // dynamic space, which the GC could not trace.
                if where_ as usize >= READ_ONLY_SPACE_START
                    && (where_ as usize) < READ_ONLY_SPACE_END
                    && gcable_pointer_p(ptr)
                {
                    lose(b"Coalesce produced RO->DS ptr\0");
                }
                *where_ = ptr;
            }
        }
    }
}

/// coalesce_range(): the walk over one range of a space.  Shared with
/// walk_generation by way of the C callback signature.
///
/// # Safety
///
/// [WHERE, LIMIT) must be a walkable range of lisp objects, and ARG a
/// hashset created by hopscotch_create.
unsafe extern "C" fn coalesce_range(
    where_: *mut Lispobj,
    limit: *mut Lispobj,
    arg: *mut core::ffi::c_void,
) -> usize {
    debug_assert!(!arg.is_null(), "the table must be passed through");
    let ht = arg as *mut HopscotchTable;
    let mut where_ = next_object(where_, 0, limit);
    while !where_.is_null() {
        let word = unsafe { *where_ }; // SAFETY: per the enclosing function's contract.
        if is_header(word) {
            let widetag = header_widetag(word);
            // SAFETY: a header word, so the sizer applies.
            let nwords = unsafe { object_words(where_) } as usize;
            let next = next_object(where_, nwords, limit);
            if leaf_obj_widetag_p(widetag) {
                // Nothing in it to follow.
                where_ = next;
                continue;
            }
            let mut coalesce_nwords = nwords;
            if instanceoid_widetag_p(widetag) {
                // Follow the slots the layout's bitmap says are boxed.
                // SAFETY: an instance header.
                let layout = unsafe { instance_layout(where_ as *const u8) };
                // SAFETY: a tagged layout pointer.
                let (bits, bitmap_words) =
                    unsafe { layout_bitmap(crate::support::layout_object(layout)) };
                for index in 0..nwords - 1 {
                    // SAFETY: the bitmap describes the instance's slots.
                    if unsafe { bitmap_logbitp(index, bits, bitmap_words) } {
                        unsafe { coalesce_obj(where_.add(1 + index), ht) };
                    }
                }
                where_ = next;
                continue;
            }
            if widetag == SYMBOL_WIDETAG {
                // The name is the only pointer slot worth visiting.
                // (decode_symbol_name and set_symbol_name are the
                // identity in this build.)
                // SAFETY: a symbol; its name slot is a lispobj.
                let name = unsafe { (where_ as *mut u8).add(OFFSET_SYMBOL__NAME).cast::<Lispobj>() };
                unsafe { coalesce_obj(name, ht) };
                where_ = next;
                continue;
            }
            if widetag == CODE_HEADER_WIDETAG {
                // SAFETY: a code header.
                coalesce_nwords = unsafe { code_header_words(where_ as *const u8) };
            }
            for index in 1..coalesce_nwords {
                // SAFETY: the header said how many words there are.
                unsafe { coalesce_obj(where_.add(index), ht) };
            }
            where_ = next;
        } else {
            // A cons: no header, two words, both of them pointers or
            // fixnums to consider.
            // SAFETY: per the enclosing function's contract.
            unsafe {
                coalesce_obj(where_, ht);
                coalesce_obj(where_.add(1), ht);
            }
            where_ = next_object(where_, 2, limit);
        }
    }
    0
}

/// Remove a static-space-relative address from its offset in a
/// space whose start is only known at run time.
fn static_space_address(offset: usize) -> *mut Lispobj {
    // SAFETY: a plain global, set at startup.
    unsafe { (STATIC_SPACE_START + offset) as *mut Lispobj }
}

/// coalesce_similar_objects(): share every equal shareable vector in
/// every space.  save.c calls this once per save, after a GC, and Lisp
/// calls it directly for the non-generational save path (src/code/save.lisp).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn coalesce_similar_objects() {
    let mut ht = HopscotchTable::default();
    let table = &mut ht as *mut HopscotchTable as *mut core::ffi::c_void;
    // SAFETY: a fresh table; the ranges below are the spaces' own, and
    // each walk callback uses the table the same way.
    unsafe {
        hopscotch_create(&mut ht, HOPSCOTCH_VECTOR_HASH, 0, 1 << 17, 0);
        coalesce_range(
            READ_ONLY_SPACE_START as *mut Lispobj,
            read_only_space_free_pointer,
            table,
        );
        #[cfg(lisp_feature_x86_64)]
        {
            // The two vitals areas of static space: their pointers must
            // be followed even though they are not part of the space's
            // object walk proper.
            coalesce_range(
                static_space_address(crate::offsets::T_SYMBOL_SLOTS_OFFSET),
                static_space_address(crate::offsets::T_SYMBOL_SLOTS_END_OFFSET),
                table,
            );
        }
        coalesce_range(
            static_space_address(crate::offsets::NIL_SYMBOL_SLOTS_OFFSET),
            static_space_address(crate::offsets::NIL_SYMBOL_SLOTS_END_OFFSET),
            table,
        );
        coalesce_range(
            static_space_address(crate::genesis::STATIC_SPACE_OBJECTS_OFFSET as usize),
            static_space_free_pointer,
            table,
        );
        if permgen_bounds[0] != 0 {
            coalesce_range(permgen_bounds[0] as *mut Lispobj, permgen_space_free_pointer, table);
        }
        #[cfg(lisp_feature_immobile_space)]
        {
            coalesce_range(FIXEDOBJ_SPACE_START as *mut Lispobj, fixedobj_free_pointer, table);
            coalesce_range(TEXT_SPACE_START as *mut Lispobj, text_space_highwatermark, table);
        }
        #[cfg(lisp_feature_generational)]
        walk_generation(coalesce_range, -1, table);
        #[cfg(not(lisp_feature_generational))]
        coalesce_range(current_dynamic_space, get_alloc_pointer(), table);
        hopscotch_destroy(&mut ht);
    }
}

#[cfg(not(lisp_feature_generational))]
unsafe extern "C" {
    static current_dynamic_space: *mut Lispobj;
    fn get_alloc_pointer() -> *mut Lispobj;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_object_stops_at_the_limit() {
        let mut space = [0usize; 8];
        let start = space.as_mut_ptr();
        // SAFETY: both ends are within the array.
        let limit = unsafe { start.add(8) };
        assert_eq!(next_object(start, 0, limit), start);
        // SAFETY: as above.
        assert_eq!(next_object(start, 3, limit), unsafe { start.add(3) });
        // Reaching the limit means the range is over, not that an object
        // starts there.
        assert!(next_object(start, 8, limit).is_null());
        assert!(next_object(start, 9, limit).is_null());
    }

    #[test]
    fn bitmap_bits_are_per_word_and_indexed_by_slot() {
        let words: [isize; 2] = [0b101, 0];
        let bits = words.as_ptr();
        // SAFETY: two words, as declared.
        unsafe {
            assert!(bitmap_logbitp(0, bits, 2));
            assert!(!bitmap_logbitp(1, bits, 2));
            assert!(bitmap_logbitp(2, bits, 2));
            assert!(!bitmap_logbitp(63, bits, 2));
            // The second word starts at slot 64.
            assert!(!bitmap_logbitp(64, bits, 2));
        }
    }

    #[test]
    fn bitmap_past_the_last_word_follows_its_sign() {
        let all_boxed: [isize; 1] = [-1];
        let none_boxed: [isize; 1] = [0];
        // SAFETY: one word each.
        unsafe {
            // Past the end of the map every slot is boxed, which the C
            // code signals by making the last word negative.
            assert!(bitmap_logbitp(64, all_boxed.as_ptr(), 1));
            assert!(!bitmap_logbitp(64, none_boxed.as_ptr(), 1));
        }
    }
}
