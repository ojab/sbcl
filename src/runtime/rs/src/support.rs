//! Helpers shared by the ported modules.
//!
//! These exist because the same few C idioms recur in every ported
//! file: asserting with `lose()`, finding a widetag in a header word,
//! and decoding fixnums.  Keeping one definition means one place to
//! get the endian/tagging logic right.

#![allow(dead_code)] // not every module uses every helper

use crate::genesis::{CONS_SIZE, LOWTAG_MASK, N_FIXNUM_TAG_BITS, WIDETAG_MASK};

unsafe extern "C" {
    static sizetab: [Option<unsafe extern "C" fn(*mut usize) -> isize>; 256];
}

/// A Lisp object as the C runtime carries it: a tagged word.
pub type Lispobj = usize;

pub const N_WORD_BYTES: usize = core::mem::size_of::<usize>();
/// How many bits a bitmap word holds.
pub const N_WORD_BITS: u32 = (N_WORD_BYTES * 8) as u32;
/// log2(N_WORD_BYTES): shift amount for word-indexed access.
pub const WORD_SHIFT: u32 = N_WORD_BYTES.trailing_zeros();

/// Abort the runtime with a NUL-terminated message, the way the C code
/// calls lose().  Never returns.
///
/// In test builds this is a panic instead, since there is no C runtime
/// to link against.
pub fn lose(msg: &'static [u8]) -> ! {
    // SAFETY: the message is NUL-terminated by construction (callers
    // pass either a literal with a trailing \0 or a constant that
    // ends in one).
    #[cfg(not(test))]
    // SAFETY: per the enclosing function's contract.
    unsafe {
        unsafe extern "C" {
            fn lose(fmt: *const core::ffi::c_char, ...) -> !;
        }
        lose(msg.as_ptr() as *const core::ffi::c_char)
    }
    #[cfg(test)]
    {
        panic!("{}", core::str::from_utf8(msg).unwrap_or("lose"));
    }
}

/// lose() with the one size argument its message needs (a "%zu").
/// Never returns.
pub fn lose_size(msg: &'static [u8], value: usize) -> ! {
    // SAFETY: as for lose(); the message's single format directive
    // matches the one argument passed.
    #[cfg(not(test))]
    // SAFETY: per the enclosing function's contract.
    unsafe {
        unsafe extern "C" {
            fn lose(fmt: *const core::ffi::c_char, ...) -> !;
        }
        lose(msg.as_ptr() as *const core::ffi::c_char, value)
    }
    #[cfg(test)]
    {
        panic!(
            "{} (size {})",
            core::str::from_utf8(msg).unwrap_or("lose"),
            value
        );
    }
}

/// lose() with the one string argument its message needs (a "%s").
/// Never returns.
pub fn lose_str(msg: &'static [u8], arg: *const core::ffi::c_char) -> ! {
    // SAFETY: as for lose(); the message's single format directive
    // matches the one argument passed.
    #[cfg(not(test))]
    // SAFETY: per the enclosing function's contract.
    unsafe {
        unsafe extern "C" {
            fn lose(fmt: *const core::ffi::c_char, ...) -> !;
        }
        lose(msg.as_ptr() as *const core::ffi::c_char, arg)
    }
    #[cfg(test)]
    {
        let _ = arg;
        lose(msg)
    }
}

/// lose() with two string arguments, for a "%s" ... "%s" message.
/// Never returns.
pub fn lose_str2(
    msg: &'static [u8],
    arg1: *const core::ffi::c_char,
    arg2: *const core::ffi::c_char,
) -> ! {
    // SAFETY: as for lose(); the message's two format directives match
    // the two arguments passed.
    #[cfg(not(test))]
    // SAFETY: per the enclosing function's contract.
    unsafe {
        unsafe extern "C" {
            fn lose(fmt: *const core::ffi::c_char, ...) -> !;
        }
        lose(msg.as_ptr() as *const core::ffi::c_char, arg1, arg2)
    }
    #[cfg(test)]
    {
        let (_, _) = (arg1, arg2);
        lose(msg)
    }
}

/// lose() with the one integer argument its message needs (e.g. "%d").
/// Never returns.
pub fn lose_int(msg: &'static [u8], value: i32) -> ! {
    // SAFETY: as for lose(); the message's single format directive
    // matches the one argument passed.
    #[cfg(not(test))]
    // SAFETY: per the enclosing function's contract.
    unsafe {
        unsafe extern "C" {
            fn lose(fmt: *const core::ffi::c_char, ...) -> !;
        }
        lose(msg.as_ptr() as *const core::ffi::c_char, value)
    }
    #[cfg(test)]
    {
        panic!(
            "{} (value {})",
            core::str::from_utf8(msg).unwrap_or("lose"),
            value
        );
    }
}

/// The C code's gc_assert, without the COMPILING_TESTS distinction.
#[track_caller]
pub fn gc_assert(cond: bool, msg: &'static [u8]) {
    if !cond {
        lose(msg)
    }
}

unsafe extern "C" {
    /// globals.h: static space's start, which is only known at run time.
    static STATIC_SPACE_START: usize;
}

/// NIL: the static-space symbol, whose address is only known at load time.
pub fn nil() -> Lispobj {
    // SAFETY: a plain global, set at startup.
    unsafe { STATIC_SPACE_START + crate::offsets::NIL_OFFSET }
}

/// T: the other static-space symbol the printer compares against.
pub fn lisp_t() -> Lispobj {
    // SAFETY: a plain global, set at startup.
    unsafe { STATIC_SPACE_START + crate::offsets::LISP_T_OFFSET }
}

/// A static-space address, for the comparisons the headers make by offset.
pub fn static_space_address(offset: usize) -> usize {
    // SAFETY: a plain global, set at startup.
    unsafe { STATIC_SPACE_START + offset }
}

/// specialized_vector_widetag_p(): the widetags that are vectors of one
/// element type, from the mask genesis gives them.
pub fn specialized_vector_widetag_p(widetag: u8) -> bool {
    widetag >= 0x85
        && (crate::offsets::SPECIALIZED_VECTOR_WIDETAG_MASK >> ((widetag as u32 - 0x80) >> 2))
            & 1
            != 0
}

/// is_lisp_pointer() on a 64-bit build.
#[inline]
pub fn is_lisp_pointer(obj: Lispobj) -> bool {
    obj & 3 == 3
}

/// native_pointer(): drop the lowtag.
#[inline]
pub fn native_pointer(obj: Lispobj) -> *const u8 {
    (obj & !(LOWTAG_MASK as Lispobj)) as *const u8
}

/// forwarding_pointer_p(): has the object at PTR already been moved?
///
/// # Safety
///
/// PTR must point at an object header.
pub unsafe fn forwarding_pointer_p(ptr: *const u8) -> bool {
    debug_assert!(!ptr.is_null(), "object must be non-null");
    // SAFETY: per the contract.  On 64-bit little-endian targets only the
    // first byte is examined: the upper bytes may hold the original size.
    unsafe { *ptr == 1 }
}

/// forwarding_pointer_value(): where the object at PTR was moved to.
///
/// # Safety
///
/// PTR must be a forwarded object.
pub unsafe fn forwarding_pointer_value(ptr: *const u8) -> Lispobj {
    debug_assert!(
        // SAFETY: per the enclosing function's contract.
        unsafe { forwarding_pointer_p(ptr) },
        "only a forwarded object has a new address"
    );
    // SAFETY: per the contract; the new address follows the marker.
    unsafe { *ptr.add(N_WORD_BYTES).cast::<Lispobj>() }
}

/// set_forwarding_pointer(): record that the object at PTR moved to NEW.
///
/// # Safety
///
/// PTR must point at an object header that is writable, and NEW must be
/// the tagged address of its copy.
pub unsafe fn set_forwarding_pointer(ptr: *mut u8, new: Lispobj) {
    debug_assert!(!ptr.is_null(), "object must be non-null");
    debug_assert!(is_lisp_pointer(new), "the copy must be tagged");
    // SAFETY: per the contract.
    unsafe {
        // The object may already be forwarded; stomping is fine, as the C
        // code explains, because code can be forwarded via any pointer into
        // it.
        *ptr = 1;
        *ptr.add(N_WORD_BYTES).cast::<Lispobj>() = new;
    }
}

unsafe extern "C" {
    // immobile-space.c: the two ranges immobile_space_p() tests.
    #[cfg(lisp_feature_immobile_space)]
    static immobile_space_lower_bound: usize;
    #[cfg(lisp_feature_immobile_space)]
    static immobile_space_max_offset: usize;
    #[cfg(lisp_feature_immobile_space)]
    static immobile_range_1_max_offset: usize;
    #[cfg(lisp_feature_immobile_space)]
    static immobile_range_2_min_offset: usize;
}

/// immobile_space_p(): is OBJ inside one of the two immobile ranges?
#[cfg(lisp_feature_immobile_space)]
pub fn immobile_space_p(obj: Lispobj) -> bool {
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
pub fn immobile_space_p(_obj: Lispobj) -> bool {
    false
}

/// is_cons_half(): could WORD be either half of a cons?  The more
/// stringent of the two tests, for words that are only potentially the
/// start of an object.
pub fn is_cons_half(word: Lispobj) -> bool {
    if fixnump(word) || is_lisp_pointer(word) {
        return true;
    }
    let widetag = header_widetag(word);
    // Widening here is what C does with an int compared against widetags.
    widetag == crate::genesis::CHARACTER_WIDETAG
        || (N_WORD_BYTES == 8 && widetag == crate::genesis::SINGLE_FLOAT_WIDETAG)
        || widetag == crate::genesis::UNBOUND_MARKER_WIDETAG
}

/// instanceoid_length(): the payload length of an instance or funcallable
/// instance, in words.  (instance.inc)
pub fn instanceoid_length(header: Lispobj) -> isize {
    const FUNINSTANCE_SELECTOR_BIT: usize = 1 << 2;
    if header & FUNINSTANCE_SELECTOR_BIT != 0 {
        // A funcallable instance keeps a short header: the length is the
        // rest of the header word, masked to the short-header width.
        ((header >> crate::genesis::N_WIDETAG_BITS) & crate::genesis::SHORT_HEADER_MAX_WORDS as usize)
            as isize
    } else {
        instance_length(header)
    }
}

/// instance_length(): the physical length of an instance, in words.
/// (instance.inc)
pub fn instance_length(header: Lispobj) -> isize {
    // Byte 3 of the header holds the immobile generation and visited bit,
    // and an odd payload in hashed-and-moved state leaves an extra word.
    let extra = ((header as u32 >> 10) & ((header as u32) >> 9) & 1) as isize;
    (((header as u32) >> crate::genesis::INSTANCE_LENGTH_SHIFT
        & crate::genesis::INSTANCE_LENGTH_MASK) as isize)
        + extra
}

/// follow_fp(): the newspace copy if PTR is already forwarded.
///
/// # Safety
///
/// PTR must be a possibly-tagged pointer into a managed space (not null).
#[inline]
pub unsafe fn follow_fp(ptr: Lispobj) -> Lispobj {
    debug_assert!(is_lisp_pointer(ptr), "follow_fp wants a pointer");
    // SAFETY: per the contract.
    unsafe {
        let native = native_pointer(ptr);
        if forwarding_pointer_p(native) {
            forwarding_pointer_value(native)
        } else {
            ptr
        }
    }
}

/// LAYOUT(obj): the layout object behind a tagged layout pointer.
///
/// # Safety
///
/// TAGGED must be a tagged pointer to a layout (in immobile space).
#[inline]
pub fn layout_object(tagged: Lispobj) -> *const u8 {
    (tagged - crate::genesis::INSTANCE_POINTER_LOWTAG as Lispobj) as *const u8
}

/// layout_depth2_id(): the id a layout keeps for its depth-2 ancestor.
///
/// # Safety
///
/// LAYOUT must point at a struct layout.
#[inline]
pub unsafe fn layout_depth2_id(layout: *const u8) -> i32 {
    debug_assert!(!layout.is_null(), "layout must be non-null");
    // SAFETY: the caller passes a layout.
    unsafe { *layout.add(crate::offsets::OFFSET_LAYOUT__UW_ID_WORD0).cast::<i32>() }
}

/// instance_layout(): with compact instance headers the layout's tagged
/// address sits in the high half of the header word.  Layouts live in
/// immobile space below 4GB, so the address fits in 32 bits.
///
/// # Safety
///
/// OBJ must point at an instance header.
#[inline]
pub unsafe fn instance_layout(obj: *const u8) -> Lispobj {
    debug_assert!(!obj.is_null(), "instance must be non-null");
    // SAFETY: per the contract.
    unsafe { *obj.add(4).cast::<u32>() as Lispobj }
}

/// The next object after WHERE in [.., LIMIT), or null at the end.  This
/// is gencgc's next_object(): sizes are in words.
pub fn next_object(where_: *mut Lispobj, nwords: usize, limit: *mut Lispobj) -> *mut Lispobj {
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

/// The layout id vector has room for this many ids before the bitmap
/// starts later; see get_layout_bitmap in instance.inc.
const LAYOUT_ID_VECTOR_FIXED_CAPACITY: isize = 7;

/// The layout bitmap: a pointer map at the end of a layout, one bit per
/// instance slot.  (get_layout_bitmap in instance.inc.)
///
/// # Safety
///
/// LAYOUT must point at a struct layout.
pub unsafe fn layout_bitmap(layout: *const u8) -> (*const isize, u32) {
    debug_assert!(!layout.is_null(), "layout must be non-null");
    // SAFETY: per the contract.
    let flags = unsafe { *layout.add(crate::offsets::OFFSET_LAYOUT__SW_FLAGS).cast::<isize>() };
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
    const BASELINE_PAYLOAD_WORDS: isize = (crate::offsets::SIZEOF_LAYOUT / N_WORD_BYTES) as isize - 1;
    // SAFETY: a layout's header word.
    let header = unsafe { *layout.cast::<Lispobj>() };
    let payload_words = ((header >> crate::genesis::INSTANCE_LENGTH_SHIFT) & crate::genesis::INSTANCE_LENGTH_MASK as usize) as isize;
    // SAFETY: the bitmap follows the layout and any id words.
    let bits = unsafe { layout.add(crate::offsets::SIZEOF_LAYOUT).cast::<isize>().offset(extra_id_words) };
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
pub unsafe fn bitmap_logbitp(index: usize, bits: *const isize, nwords: u32) -> bool {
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
pub unsafe fn code_header_words(code: *const u8) -> usize {
    debug_assert!(!code.is_null(), "code must be non-null");
    // SAFETY: per the contract.
    let boxed_size = unsafe { *code.add(crate::offsets::OFFSET_CODE__BOXED_SIZE).cast::<Lispobj>() };
    (boxed_size & 0xFFFF_FFFF) >> WORD_SHIFT
}

/// leaf_obj_widetag_p(): an object with no pointers to follow.
pub fn leaf_obj_widetag_p(widetag: u32) -> bool {
    (crate::offsets::LEAF_OBJ_WIDETAG_MASK >> (widetag >> 2)) & 1 != 0
}

/// instanceoid_widetag_p(): an instance or a funcallable instance.
pub fn instanceoid_widetag_p(widetag: u32) -> bool {
    // These two widetags differ in the selector bit; see instance.inc.
    (widetag | (1 << 2)) == crate::genesis::FUNCALLABLE_INSTANCE_WIDETAG
}

/// The widetag stored in an object header.  OBJ must point at the
/// header word; on big-endian targets the widetag is its last byte.
///
/// # Safety
///
/// OBJ must point to a readable object header.
pub unsafe fn widetag_of(obj: *const u8) -> u32 {
    #[cfg(lisp_feature_little_endian)]
    // SAFETY: per the contract.
    unsafe {
        *obj as u32
    }
    #[cfg(not(lisp_feature_little_endian))]
    // SAFETY: as above.
    unsafe {
        (*obj.add(N_WORD_BYTES - 1)) as u32
    }
}

/// The object's total size in words, per the C runtime's sizetab[].
///
/// # Safety
///
/// OBJ must point at a real Lisp object header.
pub unsafe fn object_words(obj: *mut usize) -> isize {
    debug_assert!(!obj.is_null(), "object must be non-null");
    // SAFETY: per the contract.
    let widetag = unsafe { widetag_of(obj as *const u8) } as usize;
    // SAFETY: as above; the widetag indexes the table.
    match unsafe { sizetab[widetag] } {
        // SAFETY: per the contract, the sizer applies to OBJ.
        Some(f) => unsafe { f(obj) },
        // The C code calls through unconditionally; a missing entry is
        // a bug.  There is nothing to unwind to in the runtime, so
        // report it the way the C code does.
        None => lose(b"null sizetab entry\0"),
    }
}

/// The C runtime's object_size(): like object_words, but a NULL sizetab
/// entry means the "object" is a cons, which has no header and so no
/// widetag of its own.  Heap-walking code must use this.
///
/// # Safety
///
/// OBJ must point into a heap range of the kind the caller is walking.
pub unsafe fn object_size(obj: *mut usize) -> isize {
    debug_assert!(!obj.is_null(), "object must be non-null");
    // SAFETY: per the contract.
    let widetag = unsafe { widetag_of(obj as *const u8) } as usize;
    // SAFETY: as above; the widetag indexes the table.
    match unsafe { sizetab[widetag] } {
        // SAFETY: the sizer applies to OBJ.
        Some(f) => unsafe { f(obj) },
        None => CONS_SIZE as isize,
    }
}

/// The widetag of a header word that has already been loaded.
pub fn header_widetag(header: usize) -> u32 {
    (header & WIDETAG_MASK as usize) as u32
}

/// True if OBJ (a lispobj) is a fixnum.
pub fn fixnump(obj: usize) -> bool {
    obj & ((1 << N_FIXNUM_TAG_BITS) - 1) == 0
}

/// The value of a tagged fixnum.
pub fn fixnum_value(obj: usize) -> isize {
    (obj as isize) >> N_FIXNUM_TAG_BITS
}

/// The value of a fixnum stored in the length word of a vector.
///
/// # Safety
///
/// P must point at a readable fixnum word.
pub unsafe fn fixnum_at(p: *const usize) -> isize {
    // SAFETY: per the contract.
    unsafe { fixnum_value(*p) }
}

/// The C library's errno for this thread.
pub fn errno() -> i32 {
    // SAFETY: __errno_location always returns a valid thread-local pointer.
    unsafe { *libc::__errno_location() }
}

/// Set this thread's errno.
pub fn set_errno(value: i32) {
    // SAFETY: as above.
    unsafe { *libc::__errno_location() = value };
}

/// Write VALUE's decimal digits into the end of BUFFER and return them,
/// the way printf("%d") would render it.
pub fn format_int(value: i32, buffer: &mut [u8; 12]) -> &[u8] {
    let mut start = buffer.len();
    let negative = value < 0;
    let mut magnitude = value.unsigned_abs();
    loop {
        start -= 1;
        buffer[start] = b'0' + (magnitude % 10) as u8;
        magnitude /= 10;
        if magnitude == 0 {
            break;
        }
    }
    if negative {
        start -= 1;
        buffer[start] = b'-';
    }
    &buffer[start..]
}

#[cfg(test)]
mod format_tests {
    use super::format_int;

    #[test]
    fn format_int_renders_decimal() {
        let mut buffer = [0u8; 12];
        assert_eq!(format_int(0, &mut buffer), b"0");
        assert_eq!(format_int(7, &mut buffer), b"7");
        assert_eq!(format_int(42, &mut buffer), b"42");
        assert_eq!(format_int(-7, &mut buffer), b"-7");
        assert_eq!(format_int(i32::MIN, &mut buffer), b"-2147483648");
    }
}

/// Stand-ins for the C runtime symbols, so that `cargo test` can link
/// the modules standalone.  Only the symbols actually referenced by
/// the unit tests are provided.
#[cfg(test)]
pub mod test_stubs {
    use super::N_WORD_BYTES;
    use crate::genesis::N_FIXNUM_TAG_BITS;

    /// A bump allocator out of a static arena.  The table allocator
    /// keeps freed blocks around to hand them out again, so a real
    /// allocator would look like a leak (and Miri reports leaks);
    /// carving blocks out of a static array avoids that entirely.
    #[repr(align(4096))]
    struct Pool([u8; 8 << 20]);

    static mut POOL: Pool = Pool([0; 8 << 20]);
    /// Start clear of the 4KB boundary so the size header the
    /// allocator writes just before a block has room.
    static mut NEXT: usize = 4096;

    #[unsafe(no_mangle)]
    pub extern "C" fn os_allocate(len: usize) -> *mut u8 {
        let page = 4096;
        let rounded = (len + page - 1) & !(page - 1);
        // SAFETY: the pool is only used by the hopscotch unit test,
        // which runs single-threaded within its test function.
        unsafe {
            let base = core::ptr::addr_of_mut!(POOL.0) as *mut u8;
            assert!(NEXT + rounded <= 8 << 20, "test pool exhausted");
            let block = base.add(NEXT);
            NEXT += rounded;
            block
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn os_deallocate(_addr: *mut u8, _len: usize) {
        // No-op by design: the allocator caches freed blocks.
    }

    /// Per-widetag size function that assumes a byte-sized payload,
    /// which fits the fake objects the unit tests build.
    unsafe extern "C" fn test_size(obj: *mut usize) -> isize {
        // SAFETY: OBJ points at a fake object with a fixnum length.
        let len = unsafe { (*obj.add(1) as isize) >> N_FIXNUM_TAG_BITS } as usize;
        (2 + len.div_ceil(N_WORD_BYTES)) as isize
    }

    #[unsafe(no_mangle)]
    pub static sizetab: [Option<unsafe extern "C" fn(*mut usize) -> isize>; 256] =
        [Some(test_size); 256];
}
