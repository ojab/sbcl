//! Port of stringspace.c: purify at save time.
//!
//! Two passes over the whole heap, in opposite directions:
//!
//!  - `prepare_readonly_space` sizes read-only space, moves the immutable
//!    objects that live in dynamic space into it (symbol names first, so
//!    that they are contiguous and APROPOS-LIST can find the end), then
//!    repoints everything at the copies and leaves fillers behind.
//!  - `move_rospace_to_dynamic` is the reverse, for the case where an
//!    image is saved without purification: everything that purify had
//!    moved is brought back into dynamic space before the core is written.
//!
//! Both run once per save, from save.c, so every save - including the
//! bootstrap's - exercises them.

use core::ffi::c_int;

use crate::genesis::{
    ARRAY_FLAGS_POSITION, BACKEND_PAGE_BYTES, COMPLEX_BASE_STRING_WIDETAG,
    COMPLEX_DOUBLE_FLOAT_WIDETAG, COMPLEX_RATIONAL_WIDETAG, COMPLEX_SINGLE_FLOAT_WIDETAG,
    CODE_HEADER_WIDETAG, DOUBLE_FLOAT_WIDETAG, FDEFN_WIDETAG, FILLER_WIDETAG,
    IMMOBILE_CARD_BYTES, INSTANCE_DATA_START, INSTANCE_WIDETAG, N_WIDETAG_BITS, N_FIXNUM_TAG_BITS,
    OTHER_POINTER_LOWTAG, RATIO_WIDETAG, READ_ONLY_CORE_SPACE_ID, SAP_SIZE, SAP_WIDETAG,
    SIMPLE_ARRAY_NIL_WIDETAG, SIMPLE_VECTOR_WIDETAG, SYMBOL_WIDETAG, VECTOR_SHAREABLE,
    VECTOR_SHAREABLE_NONSTD, flag_VectorAddrHashing,
};
use crate::offsets::{
    FD_STREAM_BUFFER_LAYOUT_ID, MOVABLE, NIL_SYMBOL_SLOTS_END_OFFSET, NIL_SYMBOL_SLOTS_OFFSET,
    OBJ_WRITTEN_FLAG, OFFSET_SYMBOL__INFO, OFFSET_SYMBOL__NAME, OFFSET_SYMBOL__VALUE,
};
#[cfg(lisp_feature_x86_64)]
use crate::offsets::{T_SYMBOL_SLOTS_END_OFFSET, T_SYMBOL_SLOTS_OFFSET};
use crate::support::{
    Lispobj, N_WORD_BYTES, WORD_SHIFT, bitmap_logbitp, code_header_words, fixnump, follow_fp,
    forwarding_pointer_value, forwarding_pointer_p, gc_assert, instance_layout,
    instanceoid_length, instanceoid_widetag_p, is_cons_half, is_lisp_pointer, layout_bitmap,
    layout_depth2_id, layout_object, leaf_obj_widetag_p, lose, native_pointer, next_object,
    object_size, object_words, set_forwarding_pointer, widetag_of,
};

/// The two flags a shareable vector carries in its header.
const SHAREABLE: usize = (VECTOR_SHAREABLE | VECTOR_SHAREABLE_NONSTD) as usize;

unsafe extern "C" {
    // globals.h: the spaces' boundaries and free pointers.
    static mut READ_ONLY_SPACE_START: usize;
    static mut READ_ONLY_SPACE_END: usize;
    static mut read_only_space_free_pointer: *mut Lispobj;
    static STATIC_SPACE_START: usize;
    static static_space_free_pointer: *mut Lispobj;
    static permgen_bounds: [usize; 2];
    static permgen_space_free_pointer: *mut Lispobj;
    #[cfg(lisp_feature_immobile_space)]
    static FIXEDOBJ_SPACE_START: usize;
    #[cfg(lisp_feature_immobile_space)]
    static fixedobj_free_pointer: *mut Lispobj;
    static TEXT_SPACE_START: usize;
    static text_space_highwatermark: *mut Lispobj;
    // gencgc-impl.h / save.c
    static save_lisp_gc_iteration: c_int;
    #[cfg(lisp_feature_immobile_space)]
    static text_space_size: u32;
    #[cfg(lisp_feature_immobile_space)]
    static text_page_touched_bits: *mut u32;
    static mut pre_verify_gen_0: c_int;
    // gencgc.c: the card marks, which are touched by test_dirty_all_gc_cards.
    static mut gc_card_mark: *mut u8;
    static gc_card_table_nbits: c_int;
    static gc_card_table_mask: isize;
    static DYNAMIC_SPACE_START: usize;
    // os.h
    fn os_alloc_gc_space(
        space_id: c_int,
        attributes: c_int,
        addr: *mut u8,
        length: usize,
    ) -> *mut u8;
    fn os_deallocate(addr: *mut u8, length: usize);
    // gc-common.c
    fn gc_managed_heap_space_p(addr: Lispobj) -> bool;
    // gencgc.c: allocate NBYTES in the unboxed region (gc_general_alloc is
    // a static inline, so this one call crosses over).
    fn sb_gc_alloc_unboxed(nbytes: usize) -> *mut u8;
    fn ensure_region_closed_unboxed();
    // gencgc-impl.h: walk every object of one generation.
    fn walk_generation(
        proc: unsafe extern "C" fn(*mut Lispobj, *mut Lispobj, *mut core::ffi::c_void) -> usize,
        generation: i8,
        extra: *mut core::ffi::c_void,
    ) -> usize;
    // immobile-space.c
    #[cfg(lisp_feature_immobile_space)]
    fn compute_codeblob_offsets_nwords(count: *mut c_int) -> c_int;
    #[cfg(lisp_feature_immobile_space)]
    fn deport_codeblob_offsets_from_heap();
    // os-common.c: the stream the progress messages go to.
    fn sb_stderr() -> *mut libc::FILE;
}

/// Write a progress message to stderr, the way the C code's fprintf calls
/// did.  Only the `print` argument of the entry points turns these on,
/// and save.c always passes 0.
fn note(format: &core::ffi::CStr) {
    // SAFETY: stderr is open for the life of the process, and the format
    // is a literal with no directives.
    unsafe { libc::fprintf(sb_stderr(), format.as_ptr()) };
}

/// The same, with the byte count purify reports.
fn note_bytes(format: &core::ffi::CStr, bytes: c_int) {
    // SAFETY: as for note(); the format has one %d.
    unsafe { libc::fprintf(sb_stderr(), format.as_ptr(), bytes) };
}

/// readonly_space_p(): is PTR the tagged address of something that purify
/// moved?
fn readonly_space_p(ptr: Lispobj) -> bool {
    // SAFETY: plain globals.
    unsafe { ptr >= READ_ONLY_SPACE_START && (ptr as *const Lispobj) < read_only_space_free_pointer }
}

/// make_lispobj(): tag an object address.
fn make_lispobj(address: *mut Lispobj) -> Lispobj {
    address as Lispobj + OTHER_POINTER_LOWTAG as Lispobj
}

/// make_filler_header(): the header of a filler object of NWORDS words.
/// On 64-bit targets the length lives in the upper half of the header, as
/// it does for code; elsewhere it follows the widetag.
fn make_filler_header(nwords: usize) -> Lispobj {
    // The C code has a TODO about huge fillers overflowing the size field;
    // in a debug build, at least say so.
    debug_assert!(nwords < 1 << 31, "a filler must fit its size field");
    if N_WORD_BYTES == 8 {
        (nwords << 32) | FILLER_WIDETAG as usize
    } else {
        (nwords << N_WIDETAG_BITS) | FILLER_WIDETAG as usize
    }
}

/// What a visitor does to one pointer: return PTR unchanged, or its
/// replacement.
type Visit = fn(Lispobj, Lispobj) -> Lispobj;

/// What a walk does to one object.
type Walk = unsafe fn(*mut Lispobj, Lispobj);

/// Apply a visitor to every pointer word of an object.  Unlike the other
/// object traversers, this one only cares about words that can be
/// repointed to or from read-only space, so fdefns, closure functions
/// and the like are skipped.
///
/// # Safety
///
/// OBJECT must point at an object of a space being walked, and FUNC must
/// be able to handle any pointer it is given.
unsafe fn visit_pointer_words(object: *mut Lispobj, func: Visit, arg: Lispobj) {
    debug_assert!(!object.is_null(), "object must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let fix = |slot: *mut Lispobj| {
            let ptr = *slot;
            if is_lisp_pointer(ptr) && gc_managed_heap_space_p(ptr) {
                let new = func(ptr, arg);
                if new != ptr {
                    *slot = new;
                }
            }
        };
        if is_cons_half(*object) {
            fix(object);
            fix(object.add(1));
            return;
        }
        let widetag = widetag_of(object as *const u8);
        if leaf_obj_widetag_p(widetag) {
            return;
        }
        if instanceoid_widetag_p(widetag) {
            let layout = instance_layout(object as *const u8);
            if layout != 0 {
                let (bits, bitmap_words) = layout_bitmap(layout_object(layout));
                let nslots = instanceoid_length(*object);
                for index in 0..nslots {
                    if bitmap_logbitp(index as usize, bits, bitmap_words) {
                        fix(object.add(1 + index as usize));
                    }
                }
            }
        } else if widetag == SIMPLE_VECTOR_WIDETAG {
            let length = vector_length(object);
            let mut rehash = false;
            for index in 0..length {
                let slot = object.add(2 + index);
                let old = *slot;
                if !(is_lisp_pointer(old) && gc_managed_heap_space_p(old)) {
                    continue;
                }
                let new = func(old, arg);
                if new != old {
                    *slot = new;
                    rehash = true;
                }
            }
            // An address-sensitive hash vector has to be marked for
            // rehashing if a key moved, because it will not move again in
            // the final GC.
            let addr_hashing = (flag_VectorAddrHashing as Lispobj) << ARRAY_FLAGS_POSITION;
            if *object & addr_hashing != 0 && rehash {
                *object.add(1) = 1 << N_FIXNUM_TAG_BITS;
            }
        } else if widetag == SYMBOL_WIDETAG {
            fix(object.add(OFFSET_SYMBOL__VALUE / N_WORD_BYTES));
            fix(object.add(OFFSET_SYMBOL__INFO / N_WORD_BYTES));
            // The name was reassigned when moving from dynamic to read-only
            // space, but not yet when moving back.
            let name = *object.add(OFFSET_SYMBOL__NAME / N_WORD_BYTES);
            gc_assert(is_lisp_pointer(name), b"a symbol's name is a pointer\0");
            *object.add(OFFSET_SYMBOL__NAME / N_WORD_BYTES) = func(name, arg);
        } else if widetag == FDEFN_WIDETAG {
            // Nothing to do.
        } else if widetag == CODE_HEADER_WIDETAG {
            // The first four slots are header, boxed size, fixups and
            // debug info; the rest can be pointers.
            let boxed = code_header_words(object as *const u8);
            for index in 2..boxed {
                fix(object.add(index));
            }
        } else {
            let size = object_words(object);
            for index in 1..size as usize {
                fix(object.add(index));
            }
        }
    }
}

/// The length of a simple vector, in words.
///
/// # Safety
///
/// V must point at a simple vector.
unsafe fn vector_length(v: *const Lispobj) -> usize {
    // SAFETY: per the contract; the length is a fixnum.
    (unsafe { *v.add(1).cast::<isize>() } >> crate::genesis::N_FIXNUM_TAG_BITS) as usize
}

/// readonly_unboxed_obj_p(): is OBJ immutable, i.e. can it move to
/// read-only space?
///
/// # Safety
///
/// OBJ must point at an object.
unsafe fn readonly_unboxed_obj_p(obj: *const Lispobj) -> bool {
    // SAFETY: per the contract.
    unsafe {
        if forwarding_pointer_p(obj as *const u8) || is_cons_half(*obj) {
            return false;
        }
        let widetag = widetag_of(obj as *const u8);
        match widetag {
            BIGNUM | DOUBLE_FLOAT | COMPLEX_SINGLE_FLOAT | COMPLEX_DOUBLE_FLOAT
            | SIMPLE_ARRAY_NIL => return true,
            RATIO | COMPLEX_RATIONAL => return fixnump(*obj.add(1)) && fixnump(*obj.add(2)),
            SAP_WIDETAG => {
                #[cfg(lisp_feature_x86_64)]
                if *obj.add(1).cast::<u32>() != 0 {
                    // The high half of a SAP's header marks it adjustable.
                    return false;
                }
                return true;
            }
            _ => {}
        }
        if widetag > SIMPLE_VECTOR_WIDETAG && widetag < COMPLEX_BASE_STRING_WIDETAG {
            // A zero-length vector can never be written into.
            if vector_length(obj) == 0 {
                return true;
            }
            if *obj & (SHAREABLE << ARRAY_FLAGS_POSITION) != 0 {
                return true;
            }
        }
        if widetag == SIMPLE_VECTOR_WIDETAG {
            let length = vector_length(obj);
            if length == 0 {
                return true;
            }
            // A shareable vector with no pointer elements at all can go.
            if *obj & (SHAREABLE << ARRAY_FLAGS_POSITION) != 0 {
                for index in 0..length {
                    if is_lisp_pointer(*obj.add(2 + index)) {
                        return false;
                    }
                }
                return true;
            }
        }
    }
    false
}

/// Widetag constants under the names the C switch used.
const BIGNUM: u32 = crate::genesis::BIGNUM_WIDETAG;
const DOUBLE_FLOAT: u32 = DOUBLE_FLOAT_WIDETAG;
const COMPLEX_SINGLE_FLOAT: u32 = COMPLEX_SINGLE_FLOAT_WIDETAG;
const COMPLEX_DOUBLE_FLOAT: u32 = COMPLEX_DOUBLE_FLOAT_WIDETAG;
const SIMPLE_ARRAY_NIL: u32 = SIMPLE_ARRAY_NIL_WIDETAG;
const RATIO: u32 = RATIO_WIDETAG;
const COMPLEX_RATIONAL: u32 = COMPLEX_RATIONAL_WIDETAG;
#[cfg(not(target_pointer_width = "64"))]
const SINGLE_FLOAT: u32 = SINGLE_FLOAT_WIDETAG;

/// careful_object_size(): the size of OBJ, following a forwarding pointer
/// if there is one.
///
/// Only safe for objects whose size does not change when forwarded:
/// instances can grow when gencgc adds a stable hash slot.
///
/// # Safety
///
/// OBJ must point at an object in a walkable space.
unsafe fn careful_object_size(obj: *mut Lispobj) -> usize {
    // SAFETY: per the contract.
    unsafe {
        let obj = if forwarding_pointer_p(obj as *const u8) {
            native_pointer(forwarding_pointer_value(obj as *const u8)) as *mut Lispobj
        } else {
            obj
        };
        object_size(obj) as usize
    }
}

/// Walk [START, END), calling FUN on every object.
///
/// # Safety
///
/// The range must be a walkable range of objects in one space.
unsafe fn walk_range(start: *mut Lispobj, end: *mut Lispobj, func: Walk, arg: Lispobj) {
    debug_assert!(!start.is_null() && !end.is_null(), "a range has bounds");
    // SAFETY: per the contract.
    unsafe {
        let mut where_ = next_object(start, 0, end);
        while !where_.is_null() {
            func(where_, arg);
            where_ = next_object(where_, careful_object_size(where_), end);
        }
    }
}

/// The callback walk_generation wants, carrying FUN and ARG.
#[repr(C)]
struct RangeWalk {
    func: Walk,
    arg: Lispobj,
}

/// # Safety
///
/// ARG must be the RangeWalk to apply to [WHERE, LIMIT).
unsafe extern "C" fn walk_range_wrapper(
    where_: *mut Lispobj,
    limit: *mut Lispobj,
    arg: *mut core::ffi::c_void,
) -> usize {
    let walk = arg as *const RangeWalk;
    debug_assert!(!walk.is_null(), "the walk description must be passed through");
    // SAFETY: per the contract.
    unsafe { walk_range(where_, limit, (*walk).func, (*walk).arg) };
    0
}

/// Call FUN on every object in every space.
///
/// # Safety
///
/// As for walk_range.
unsafe fn walk_all_gc_spaces(func: Walk, arg: Lispobj) {
    // SAFETY: the space boundaries are the runtime's own.
    unsafe {
        #[cfg(lisp_feature_x86_64)]
        walk_range(
            (STATIC_SPACE_START + T_SYMBOL_SLOTS_OFFSET) as *mut Lispobj,
            (STATIC_SPACE_START + T_SYMBOL_SLOTS_END_OFFSET) as *mut Lispobj,
            func,
            arg,
        );
        walk_range(
            (STATIC_SPACE_START + NIL_SYMBOL_SLOTS_OFFSET) as *mut Lispobj,
            (STATIC_SPACE_START + NIL_SYMBOL_SLOTS_END_OFFSET) as *mut Lispobj,
            func,
            arg,
        );
        walk_range(
            (STATIC_SPACE_START + crate::genesis::STATIC_SPACE_OBJECTS_OFFSET as usize)
                as *mut Lispobj,
            static_space_free_pointer,
            func,
            arg,
        );
        if permgen_bounds[0] != 0 {
            walk_range(
                permgen_bounds[0] as *mut Lispobj,
                permgen_space_free_pointer,
                func,
                arg,
            );
        }
        #[cfg(lisp_feature_immobile_space)]
        walk_range(FIXEDOBJ_SPACE_START as *mut Lispobj, fixedobj_free_pointer, func, arg);
        if TEXT_SPACE_START != 0 {
            walk_range(TEXT_SPACE_START as *mut Lispobj, text_space_highwatermark, func, arg);
        }
        let walk = RangeWalk { func, arg };
        walk_generation(
            walk_range_wrapper,
            -1,
            &walk as *const RangeWalk as *mut core::ffi::c_void,
        );
    }
}

/// readonlyize(): copy an object into read-only space and leave a
/// forwarding pointer behind.
///
/// # Safety
///
/// OBJ must point at an object that readonly_unboxed_obj_p accepts.
unsafe fn readonlyize(obj: *mut Lispobj) -> Lispobj {
    // SAFETY: per the contract; the copy is at the free pointer, whose
    // upper bound is checked.
    unsafe {
        let nwords = object_size(obj) as usize;
        let copy = read_only_space_free_pointer;
        let new_free_pointer = copy.add(nwords);
        if new_free_pointer as usize > READ_ONLY_SPACE_END {
            lose(b"overran R/O space?\0");
        }
        read_only_space_free_pointer = new_free_pointer;
        core::ptr::copy_nonoverlapping(obj, copy, nwords);
        let new = make_lispobj(copy);
        set_forwarding_pointer(obj as *mut u8, new);
        new
    }
}

/// ensure_symbol_name_forwarded(): move a symbol's name into read-only
/// space if it is shareable, so that all names are contiguous.
///
/// # Safety
///
/// OBJ must point at an object in a walkable space.
unsafe fn ensure_symbol_name_forwarded(obj: *mut Lispobj, _arg: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        if widetag_of(obj as *const u8) != SYMBOL_WIDETAG {
            return;
        }
        let name_slot = obj.add(OFFSET_SYMBOL__NAME / N_WORD_BYTES);
        let name = native_pointer(*name_slot) as *mut Lispobj;
        let forwarded = forwarding_pointer_p(name as *const u8);
        if forwarded || (*name & (SHAREABLE << ARRAY_FLAGS_POSITION)) != 0 {
            *name_slot = if forwarded {
                forwarding_pointer_value(name as *const u8)
            } else {
                readonlyize(name)
            };
        }
    }
}

/// follow_ro_fp(): the copy of an object that purify moved.
fn follow_ro_fp(ptr: Lispobj, _arg: Lispobj) -> Lispobj {
    // SAFETY: PTR is a heap pointer, per the visitor.
    unsafe { follow_fp(ptr) }
}

/// follow_rospace_ptrs(): repoint OBJ's words at the read-only copies.
///
/// # Safety
///
/// OBJ must point at an object in a walkable space.
unsafe fn follow_rospace_ptrs(obj: *mut Lispobj, _arg: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        if !forwarding_pointer_p(obj as *const u8) {
            visit_pointer_words(obj, follow_ro_fp, 0);
        }
    }
}

/// insert_filler(): replace an object that purify moved with a filler.
///
/// # Safety
///
/// OBJ must point at an object in a walkable space.
unsafe fn insert_filler(obj: *mut Lispobj, _arg: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        if forwarding_pointer_p(obj as *const u8) {
            let moved = native_pointer(forwarding_pointer_value(obj as *const u8)) as *mut Lispobj;
            let nwords = object_size(moved) as usize;
            *obj = make_filler_header(nwords);
        }
    }
}

/// prepare_readonly_space(): size read-only space, move the immutable
/// objects into it, and repoint everything at the copies.
///
/// When PURIFY is false, read-only space is only given a page, because
/// some architectures need one to exist.
#[unsafe(no_mangle)]
pub extern "C" fn prepare_readonly_space(purify: c_int, print: c_int) {
    debug_assert!(
        purify == 0 || purify == 1,
        "purify is really a flag, even though it is passed as an int"
    );
    // SAFETY: the space's own globals, and the walks below are the
    // read-only-space surgery this function exists for.
    unsafe {
        gc_assert(
            read_only_space_free_pointer as usize == READ_ONLY_SPACE_START,
            b"read-only space is empty before purifying\0",
        );
        if purify == 0 {
            let size = BACKEND_PAGE_BYTES as usize;
            READ_ONLY_SPACE_START = os_alloc_gc_space(
                READ_ONLY_CORE_SPACE_ID as c_int,
                MOVABLE as c_int,
                (DYNAMIC_SPACE_START as *mut u8).wrapping_sub(size),
                size,
            ) as usize;
            READ_ONLY_SPACE_END = READ_ONLY_SPACE_START + size;
            read_only_space_free_pointer = READ_ONLY_SPACE_START as *mut Lispobj;
            return;
        }
        if print != 0 {
            note(c"purify: calculating size ... ");
        }
        // 1. Sum the sizes of the immutable objects, which can only be in
        // dynamic space.  The two extra words are the delimiter vector.
        let mut sum_words: usize = 2;
        walk_generation(
            sum_readonly_sizes,
            -1,
            &mut sum_words as *mut usize as *mut core::ffi::c_void,
        );
        #[cfg(lisp_feature_immobile_space)]
        {
            sum_words += compute_codeblob_offsets_nwords(core::ptr::null_mut()) as usize;
        }
        sum_words += 2;
        let sum_bytes = sum_words << WORD_SHIFT;
        if print != 0 {
            note_bytes(c"%d bytes\n", sum_bytes as c_int);
        }
        let size = (sum_bytes + BACKEND_PAGE_BYTES as usize - 1) & !(BACKEND_PAGE_BYTES as usize - 1);
        READ_ONLY_SPACE_START = os_alloc_gc_space(
            READ_ONLY_CORE_SPACE_ID as c_int,
            MOVABLE as c_int,
            (DYNAMIC_SPACE_START as *mut u8).wrapping_sub(size),
            size,
        ) as usize;
        READ_ONLY_SPACE_END = READ_ONLY_SPACE_START + sum_bytes;
        read_only_space_free_pointer = READ_ONLY_SPACE_START as *mut Lispobj;

        // 2. Forward all symbol names so that they are placed contiguously.
        if print != 0 {
            note(c"purify: forwarding symbol names");
        }
        walk_all_gc_spaces(ensure_symbol_name_forwarded, 0);

        // A delimiter object between the names and everything else, so
        // that APROPOS-LIST can find where the strings end.
        *read_only_space_free_pointer = SIMPLE_VECTOR_WIDETAG as Lispobj;
        read_only_space_free_pointer = read_only_space_free_pointer.add(2);

        // 3. Forward everything else.
        if print != 0 {
            note(c"purify: forwarding other data");
        }
        walk_generation(readonlyize_range, -1, core::ptr::null_mut());

        // 4. Repoint every object at the copies, and fill the holes.
        if print != 0 {
            note(c"purify: fixing all pointers");
        }
        walk_all_gc_spaces(follow_rospace_ptrs, 0);
        walk_all_gc_spaces(insert_filler, 0);
    }
}

/// sum_readonly_sizes(): add the sizes of the immutable objects in
/// [WHERE, LIMIT) to the counter in ARG.
///
/// # Safety
///
/// ARG must be a *mut usize; [WHERE, LIMIT) must be walkable.
unsafe extern "C" fn sum_readonly_sizes(
    where_: *mut Lispobj,
    limit: *mut Lispobj,
    arg: *mut core::ffi::c_void,
) -> usize {
    debug_assert!(!where_.is_null(), "where_ must be non-null");
    debug_assert!(!limit.is_null(), "limit must be non-null");
    debug_assert!(!arg.is_null(), "arg must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let total = arg as *mut usize;
        let mut where_ = next_object(where_, 0, limit);
        while !where_.is_null() {
            let nwords = object_size(where_) as usize;
            if readonly_unboxed_obj_p(where_) {
                *total += nwords;
            }
            where_ = next_object(where_, nwords, limit);
        }
    }
    0
}

/// readonlyize_range(): move the immutable objects in [WHERE, LIMIT) into
/// read-only space.
///
/// # Safety
///
/// [WHERE, LIMIT) must be walkable.
unsafe extern "C" fn readonlyize_range(
    where_: *mut Lispobj,
    limit: *mut Lispobj,
    _arg: *mut core::ffi::c_void,
) -> usize {
    debug_assert!(!where_.is_null(), "where_ must be non-null");
    debug_assert!(!limit.is_null(), "limit must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let mut where_ = next_object(where_, 0, limit);
        while !where_.is_null() {
            if readonly_unboxed_obj_p(where_) {
                readonlyize(where_);
            }
            where_ = next_object(where_, careful_object_size(where_), limit);
        }
    }
    0
}

/// follow_shadow_fp(): the dynamic-space object that a read-only pointer
/// was copied to, per the shadow map purify's reverse pass builds.
fn follow_shadow_fp(ptr: Lispobj, arg: Lispobj) -> Lispobj {
    if !readonly_space_p(ptr) {
        return ptr;
    }
    let shadow = arg as *mut Lispobj;
    let base = native_pointer(ptr) as *const Lispobj;
    // SAFETY: the displacement is within the shadow map, which is as long
    // as the used part of read-only space.
    unsafe {
        let displacement = base as usize - READ_ONLY_SPACE_START;
        *shadow.add(displacement / N_WORD_BYTES)
    }
}

/// undo_rospace_ptrs(): repoint OBJ's words from read-only space to the
/// dynamic-space copies.
///
/// # Safety
///
/// OBJ must point at an object in a walkable space, and ARG must be the
/// shadow map.
unsafe fn undo_rospace_ptrs(obj: *mut Lispobj, arg: Lispobj) {
    // SAFETY: per the contract.
    unsafe { visit_pointer_words(obj, follow_shadow_fp, arg) };
}

/// nuke_fd_stream_buffer(): clear the buffer of an fd-stream, whose SAP
/// would point into the unmapped read-only space.
///
/// # Safety
///
/// OBJ must point at an object in a walkable space; NULLSAP is the sap to
/// store.
unsafe fn nuke_fd_stream_buffer(obj: *mut Lispobj, nullsap: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        if widetag_of(obj as *const u8) != INSTANCE_WIDETAG {
            return;
        }
        let layout = instance_layout(obj as *const u8);
        if layout != 0 && layout_depth2_id(layout_object(layout)) == FD_STREAM_BUFFER_LAYOUT_ID as i32 {
            *obj.add(1 + INSTANCE_DATA_START as usize) = nullsap;
        }
    }
}

/// move_rospace_to_dynamic(): the reverse of purify, for saving without
/// purifying.  Everything in read-only space is copied back into dynamic
/// space and the space is released.
#[unsafe(no_mangle)]
pub extern "C" fn move_rospace_to_dynamic(_print: c_int) {
    // SAFETY: the space's own globals; the source objects are the ones
    // purify put there, and the copies are unboxed dynamic space.
    unsafe {
        #[cfg(lisp_feature_immobile_space)]
        deport_codeblob_offsets_from_heap();
        let usage = read_only_space_free_pointer as usize - READ_ONLY_SPACE_START;
        // The shadow map is indexed by word, as the space is a word array.
        debug_assert!(usage.is_multiple_of(N_WORD_BYTES), "read-only space is word aligned");
        if usage == 0 {
            return;
        }
        // The forwarding pointers cannot go in read-only space, which is
        // about to be unmapped, so they go beside it.
        let shadow_base = libc::calloc(usage, 1) as *mut Lispobj;
        gc_assert(!shadow_base.is_null(), b"shadow map allocation failed\0");
        let mut shadow_cursor = shadow_base;
        let mut where_ = READ_ONLY_SPACE_START as *mut Lispobj;
        while (where_ as usize) < read_only_space_free_pointer as usize {
            let nwords = object_words(where_) as usize;
            let new = sb_gc_alloc_unboxed(nwords * N_WORD_BYTES) as *mut Lispobj;
            core::ptr::copy_nonoverlapping(where_, new, nwords);
            *shadow_cursor = make_lispobj(new);
            where_ = where_.add(nwords);
            shadow_cursor = shadow_cursor.add(nwords);
        }
        // A sap pointing to null, which becomes the buffer sap of any
        // fd-stream that did not become garbage in the final GC.
        let nullsap = sb_gc_alloc_unboxed(SAP_SIZE as usize * N_WORD_BYTES) as *mut Lispobj;
        *nullsap = ((1 << N_WIDETAG_BITS) | SAP_WIDETAG as usize) as Lispobj;
        *nullsap.add(1) = 0;
        ensure_region_closed_unboxed();
        os_deallocate(
            READ_ONLY_SPACE_START as *mut u8,
            READ_ONLY_SPACE_END - READ_ONLY_SPACE_START,
        );
        walk_all_gc_spaces(undo_rospace_ptrs, shadow_base as Lispobj);
        // Set it empty.
        read_only_space_free_pointer = READ_ONLY_SPACE_START as *mut Lispobj;
        // Once more around dynamic space, clobbering file stream buffers.
        if save_lisp_gc_iteration == 1 {
            let walk = RangeWalk {
                func: nuke_fd_stream_buffer,
                arg: make_lispobj(nullsap),
            };
            walk_generation(
                walk_range_wrapper,
                -1,
                &walk as *const RangeWalk as *mut core::ffi::c_void,
            );
        }
    }
}

/// test_dirty_all_gc_cards(): make every card look dirty, for the
/// hide-packages test, which calls move_rospace_to_dynamic and cannot run
/// with heap verification otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn test_dirty_all_gc_cards() {
    // SAFETY: the card marks and the spaces' globals are the runtime's.
    unsafe {
        #[cfg(lisp_feature_immobile_space)]
        {
            let n_text_pages = text_space_size as usize / IMMOBILE_CARD_BYTES as usize;
            let n_bitmap_elts = n_text_pages.div_ceil(32);
            core::ptr::write_bytes(
                text_page_touched_bits,
                0xFF,
                n_bitmap_elts,
            );
            let mut where_ = TEXT_SPACE_START as *mut Lispobj;
            while (where_ as usize) < text_space_highwatermark as usize {
                if widetag_of(where_ as *const u8) == CODE_HEADER_WIDETAG {
                    *where_ |= (OBJ_WRITTEN_FLAG as Lispobj) << 24;
                }
                where_ = where_.add(object_size(where_) as usize);
            }
        }
        #[cfg(lisp_feature_soft_card_marks)]
        core::ptr::write_bytes(gc_card_mark, 0, 1usize << gc_card_table_nbits);
        // Only code pages are touched without soft card marks: the others
        // get write-protect faults.
        let mask = gc_card_table_mask as usize;
        walk_generation(dirty_code_range, -1, mask as *mut core::ffi::c_void);
        pre_verify_gen_0 = 1;
    }
}

/// dirty_code_range(): mark the cards of the code objects in
/// [WHERE, LIMIT) dirty.
///
/// # Safety
///
/// [WHERE, LIMIT) must be walkable, and ARG the card table mask.
unsafe extern "C" fn dirty_code_range(
    where_: *mut Lispobj,
    limit: *mut Lispobj,
    arg: *mut core::ffi::c_void,
) -> usize {
    debug_assert!(!where_.is_null(), "where_ must be non-null");
    debug_assert!(!limit.is_null(), "limit must be non-null");
    debug_assert!(!arg.is_null(), "arg must be non-null");
    // SAFETY: per the enclosing function's contract.
    unsafe {
        #[cfg(lisp_feature_soft_card_marks)]
        let _ = arg;
        #[cfg(not(lisp_feature_soft_card_marks))]
        let mask = arg as usize;
        let mut where_ = next_object(where_, 0, limit);
        while !where_.is_null() {
            if widetag_of(where_ as *const u8) == CODE_HEADER_WIDETAG {
                #[cfg(not(lisp_feature_soft_card_marks))]
                {
                    // addr_to_card_index(): the card table covers dynamic
                    // space, so the shift is from the space's start.
                    let index = ((where_ as usize) >> crate::genesis::GENCGC_CARD_SHIFT) & mask;
                    *gc_card_mark.add(index) = 1;
                }
                *where_ |= (OBJ_WRITTEN_FLAG as Lispobj) << 24;
            }
            where_ = next_object(where_, object_size(where_) as usize, limit);
        }
    }
    0
}
