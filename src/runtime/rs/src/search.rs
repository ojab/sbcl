//! Port of the space-search half of search.c: locating the object that
//! contains an interior pointer, and finding symbols by name.
//!
//! The heap walks themselves stay in C: `gc_search_space3` for "which
//! object contains this address", and `walk_generation` for the
//! page-accurate walk used when the range is all of dynamic space.
//! Everything else - the space boundary checks, the object-by-object
//! scan for a symbol name, and the binary searches over code-blob
//! tables - is here.

use core::ffi::{c_char, c_int, c_void};

use crate::genesis::{
    GENCGC_PAGE_BYTES, INSTANCE_LENGTH_MASK, INSTANCE_LENGTH_SHIFT, INSTANCE_POINTER_LOWTAG,
    INSTANCE_WIDETAG, LIST_POINTER_LOWTAG, LOWTAG_MASK, N_FIXNUM_TAG_BITS,
    OTHER_POINTER_LOWTAG, SIMPLE_BASE_STRING_WIDETAG, SIMPLE_VECTOR_WIDETAG, SYMBOL_WIDETAG,
    UNBOUND_MARKER_WIDETAG, WIDETAG_MASK,
};
use crate::offsets::{
    BROTHERTREE_UNARY_NODE_LAYOUT_ID, OFFSET_PACKAGE__EXTERNAL_SYMBOLS,
    OFFSET_PACKAGE__ID, OFFSET_PACKAGE__INTERNAL_SYMBOLS, OFFSET_SYMBOL_TABLE___CELLS,
    PACKAGE_LAYOUT_ID, LFLIST_TAIL_ATOM_OFFSET, NIL_OFFSET, OFFSET_BINARY_NODE___LEFT, OFFSET_BINARY_NODE___RIGHT,
    OFFSET_BINARY_NODE__UW_KEY, OFFSET_LAYOUT__UW_ID_WORD0, OFFSET_SOLIST_NODE___NODE_NEXT,
    OFFSET_SOLIST_NODE__NODE_HASH, OFFSET_SOLIST_NODE__SO_KEY,
    OFFSET_SPLIT_ORDERED_LIST__BINS, OFFSET_UNARY_NODE__CHILD, SIZEOF_BINARY_NODE,
};
#[cfg(has_character_strings)]
use crate::genesis::SIMPLE_CHARACTER_STRING_WIDETAG;
use crate::support::{N_WORD_BYTES, gc_assert, lose, lose_int, object_size, widetag_of};

type Lispobj = usize;

/// struct vector: two header words, then the data.
const VECTOR_LENGTH: usize = N_WORD_BYTES;
const VECTOR_DATA: usize = 2 * N_WORD_BYTES;

unsafe extern "C" {
    // gc-common.c: which object in [START, LIMIT) contains POINTER.
    fn gc_search_space3(
        pointer: *mut c_void,
        start: *mut Lispobj,
        limit: *mut c_void,
    ) -> *mut Lispobj;
    // gencgc/mark-region: the dynamic-space walker.
    fn search_dynamic_space(pointer: *mut c_void) -> *mut Lispobj;
    #[cfg(lisp_feature_immobile_space)]
    fn search_immobile_space(pointer: *mut c_void) -> *mut Lispobj;
    // gencgc-impl.h: walk all objects of one generation.
    fn walk_generation(
        proc: unsafe extern "C" fn(*mut Lispobj, *mut Lispobj, *mut c_void) -> usize,
        generation: i8, // generation_index_t
        extra: *mut c_void,
    ) -> usize;
    // symbol-tls.inc
    fn symbol_name(sym: *mut Lispobj) -> *mut u8; // struct vector*
    // os.h
    fn gc_managed_addr_p(addr: Lispobj) -> bool;
    // globals.c
    static READ_ONLY_SPACE_START: usize;
    static read_only_space_free_pointer: *mut Lispobj;
    static STATIC_SPACE_START: usize;
    static static_space_free_pointer: *mut Lispobj;
    static DYNAMIC_SPACE_START: usize;
    #[cfg(lisp_feature_generational)]
    static next_free_page: c_int;
    #[cfg(not(lisp_feature_generational))]
    static current_dynamic_space: *mut Lispobj;
    #[cfg(not(lisp_feature_generational))]
    fn get_alloc_pointer() -> *mut Lispobj;
    // globals.c
    #[cfg(not(lisp_feature_immobile_space))]
    static TEXT_SPACE_START: usize;
    #[cfg(not(lisp_feature_immobile_space))]
    static text_space_highwatermark: *mut Lispobj;
}

/// NIL: the static-space symbol, whose address is only known at load time.
#[inline]
fn nil() -> Lispobj {
    // SAFETY: a plain global, set at startup.
    unsafe { STATIC_SPACE_START + NIL_OFFSET }
}

/// dynamic_space_highwatermark(): the allocation pointer of dynamic
/// space, rounded to a page.
#[cfg(lisp_feature_generational)]
fn dynamic_space_highwatermark() -> usize {
    // SAFETY: plain globals.
    unsafe { next_free_page as usize * GENCGC_PAGE_BYTES as usize + DYNAMIC_SPACE_START }
}

#[cfg(not(lisp_feature_generational))]
fn dynamic_space_highwatermark() -> usize {
    // SAFETY: plain globals / accessor.
    unsafe { get_alloc_pointer() as usize }
}

/// Is POINTER inside [START, END)?
#[inline]
fn in_range(pointer: usize, start: usize, end: usize) -> bool {
    pointer >= start && pointer < end
}

/// The object containing POINTER in read-only space.
fn search_read_only_space(pointer: *mut c_void) -> Option<*mut Lispobj> {
    // SAFETY: reading the runtime's own space boundaries.
    unsafe {
        let start = READ_ONLY_SPACE_START;
        let end = read_only_space_free_pointer as usize;
        if !in_range(pointer as usize, start, end) {
            return None;
        }
        let object = gc_search_space3(pointer, start as *mut Lispobj, end as *mut c_void);
        (!object.is_null()).then_some(object)
    }
}

/// The object containing POINTER in static space.
fn search_static_space(pointer: *mut c_void) -> Option<*mut Lispobj> {
    // SAFETY: reading the runtime's own space boundaries.
    unsafe {
        let start = STATIC_SPACE_START; // STATIC_SPACE_OBJECTS_OFFSET is 0
        let end = static_space_free_pointer as usize;
        if !in_range(pointer as usize, start, end) {
            return None;
        }
        Some(gc_search_space3(pointer, start as *mut Lispobj, end as *mut c_void))
            .filter(|p| !p.is_null())
    }
}

/// For builds without immobile space, code lives in its own space and is
/// found by binary-searching the sorted table of code base offsets.
///
/// # Safety
///
/// As for search_read_only_space.
#[cfg(not(lisp_feature_immobile_space))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn search_codeblob_offsets(pointer: *mut c_void) -> *mut Lispobj {
    debug_assert!(!pointer.is_null(), "pointer must be non-null");
    // SAFETY: per the contract; the table is a vector of offsets.
    unsafe {
        let base = TEXT_SPACE_START;
        if (pointer as usize) < base || pointer as usize >= text_space_highwatermark as usize {
            return core::ptr::null_mut();
        }
        let v = base as *const u8;
        let len = *(v.add(VECTOR_LENGTH).cast::<Lispobj>()) as isize >> crate::genesis::N_FIXNUM_TAG_BITS;
        let data = v.add(VECTOR_DATA);
        let offset = pointer as usize - base;
        let index = if N_WORD_BYTES == 8 {
            bsearch_lesseql_uword(offset, data as *const usize, len as c_int)
        } else {
            bsearch_lesseql_uint32(
                offset as u32,
                data as *const u32,
                len as c_int,
            )
        };
        if index >= 0 {
            let value = if N_WORD_BYTES == 8 {
                *(data as *const usize).add(index as usize)
            } else {
                *(data as *const u32).add(index as usize) as usize
            };
            let object = (base + value) as *mut Lispobj;
            debug_assert_eq!(widetag_of(object as *const u8), CODE_HEADER_WIDETAG);
            return object;
        }
        core::ptr::null_mut()
    }
}

#[cfg(not(lisp_feature_immobile_space))]
use crate::genesis::CODE_HEADER_WIDETAG;

/// The object containing POINTER, searching every GC-managed space.
///
/// # Safety
///
/// As for search_read_only_space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn search_all_gc_spaces(pointer: *mut c_void) -> *mut Lispobj {
    // A null pointer is not a mistake here: the backtrace printer asks about a
    // frame with no program counter, and the answer is "no object".
    // SAFETY: per the contract.
    unsafe {
        let start = search_dynamic_space(pointer);
        if !start.is_null() {
            return start;
        }
        #[cfg(lisp_feature_immobile_space)]
        {
            let start = search_immobile_space(pointer);
            if !start.is_null() {
                return start;
            }
        }
        #[cfg(not(lisp_feature_immobile_space))]
        {
            let start = search_codeblob_offsets(pointer);
            if !start.is_null() {
                return start;
            }
        }
        match search_static_space(pointer) {
            Some(start) => start,
            None => search_read_only_space(pointer).unwrap_or(core::ptr::null_mut()),
        }
    }
}

// ------------------------------------------------------------------
// Package / symbol-table lookup: get_package_by_id and find_symbol,
// reached from save.c, coreparse.c and backtrace.c.

/// The cdr word of a cons cell (the car is at offset 0).
const CONS_CDR: usize = N_WORD_BYTES;

unsafe extern "C" {
    // globals.c: the Lisp `*id->package*` value, a simple-vector indexed
    // by package id.  Zero until a core has been loaded.
    static mut lisp_package_vector: Lispobj;
}

/// The struct behind a tagged instance pointer.
#[inline]
fn instance_base(tagged: Lispobj) -> *const u8 {
    (tagged - INSTANCE_POINTER_LOWTAG as Lispobj) as *const u8
}

/// Is OBJ's lowtag TAG?
#[inline]
fn has_lowtag(obj: Lispobj, tag: u32) -> bool {
    obj & LOWTAG_MASK as Lispobj == tag as Lispobj
}

/// simple_vector_p().
#[inline]
fn is_simple_vector(obj: Lispobj) -> bool {
    has_lowtag(obj, OTHER_POINTER_LOWTAG)
        // SAFETY: a pointer of the right lowtag.
        && unsafe { widetag_of(native_pointer(obj)) } == SIMPLE_VECTOR_WIDETAG
}

/// barrier_load(): load a slot, following a forwarding pointer if it
/// holds one.  The package lookup runs during core save and load, when
/// the object it is reading may already have moved.
///
/// # Safety
///
/// SLOT must point at a readable lispobj slot.
#[inline]
unsafe fn barrier_load(slot: *const Lispobj) -> Lispobj {
    // SAFETY: per the contract.
    let value = unsafe { *slot };
    if is_lisp_pointer(value) {
        // SAFETY: the slot holds a pointer into a managed space.
        unsafe { follow_fp(value) }
    } else {
        value
    }
}

/// Does SYM have NAME as its name?  As in the C code, only a base string
/// matches; a character string of the same characters does not.
///
/// # Safety
///
/// SYM must be a tagged pointer to a symbol.
unsafe fn sym_stringeq(sym: Lispobj, name: &[u8]) -> bool {
    // SAFETY: per the contract.
    let string = unsafe { symbol_name(native_pointer(sym) as *mut Lispobj) };
    if string.is_null() {
        return false;
    }
    // SAFETY: symbol_name returned the symbol's name vector.
    unsafe {
        widetag_of(string) == SIMPLE_BASE_STRING_WIDETAG
            && name_vector_len(string) == name.len()
            && core::slice::from_raw_parts(string.add(VECTOR_DATA), name.len()) == name
    }
}

/// search_package_symbols(): NAME interned in PACKAGE, looked for in the
/// internal and then the external symbols.  Only a linear scan is
/// possible: Lisp's string hash is not available to the runtime.
///
/// # Safety
///
/// PACKAGE must be a tagged pointer to a package instance.
unsafe fn search_package_symbols(package: Lispobj, name: &[u8]) -> Option<*mut Lispobj> {
    let pkg = instance_base(package);
    for slot in [OFFSET_PACKAGE__INTERNAL_SYMBOLS, OFFSET_PACKAGE__EXTERNAL_SYMBOLS] {
        // SAFETY: the package's symbol_table slots.
        let table = unsafe { barrier_load(pkg.add(slot).cast::<Lispobj>()) };
        let table = instance_base(table);
        gc_assert(
            // SAFETY: a tagged instance pointer.
            unsafe { widetag_of(table) } == INSTANCE_WIDETAG,
            b"package symbol table is not an instance\0",
        );
        // SAFETY: the symbol_table's _cells slot holds (SYMBOLS . VECTOR).
        let cells = unsafe { barrier_load(table.add(OFFSET_SYMBOL_TABLE___CELLS).cast::<Lispobj>()) };
        gc_assert(has_lowtag(cells, LIST_POINTER_LOWTAG), b"package cells are not a list\0");
        // SAFETY: the cdr of that cons.
        let symbols =
            unsafe { barrier_load(native_pointer(cells).add(CONS_CDR).cast::<Lispobj>()) };
        gc_assert(is_simple_vector(symbols), b"package symbols are not a vector\0");
        let v = native_pointer(symbols);
        // SAFETY: a vector.
        let len = unsafe { name_vector_len(v) };
        for index in (0..len).rev() {
            // SAFETY: a data word of a vector of LEN words.
            let thing = unsafe { *v.add(VECTOR_DATA + index * N_WORD_BYTES).cast::<Lispobj>() };
            if has_lowtag(thing, OTHER_POINTER_LOWTAG)
                // SAFETY: a tagged other-pointer object.
                && unsafe { widetag_of(native_pointer(thing)) } == SYMBOL_WIDETAG
                // SAFETY: a symbol, per the widetag check.
                && unsafe { sym_stringeq(thing, name) }
            {
                return Some(native_pointer(thing) as *mut Lispobj);
            }
        }
    }
    None
}

/// The heap-walk callback for when the package vector does not exist yet:
/// a package instance whose id is the argument.
unsafe extern "C" fn bruteforce_findpkg_by_id(
    start: *mut Lispobj,
    limit: *mut Lispobj,
    arg: *mut c_void,
) -> usize {
    debug_assert!(!start.is_null(), "start must be non-null");
    debug_assert!(!limit.is_null(), "limit must be non-null");
    debug_assert!(!arg.is_null(), "arg must be non-null");
    let id = arg as usize; // the fixnum the caller passed
    let mut where_ = start;
    loop {
        // next_object(): a region is [START, LIMIT) of objects.
        if where_ >= limit {
            return 0;
        }
        // SAFETY: WHERE is an object header inside the region.
        let found = unsafe {
            widetag_of(where_ as *const u8) == INSTANCE_WIDETAG && {
                let layout = instance_layout(where_ as *const u8);
                layout != 0
                    && layout_depth2_id(layout_object(layout)) == PACKAGE_LAYOUT_ID
                    && *(where_ as *const u8).add(OFFSET_PACKAGE__ID).cast::<Lispobj>() == id
            }
        };
        if found {
            return where_ as Lispobj + INSTANCE_POINTER_LOWTAG as Lispobj;
        }
        // SAFETY: WHERE is an object, so its size is known.
        let next = unsafe { (where_ as *mut u8).add(object_size(where_) as usize * N_WORD_BYTES) };
        where_ = next as *mut Lispobj;
    }
}

/// get_package_by_id(): the package whose id is ID.  The Lisp-side vector
/// is the fast path; walking the heap is only needed while loading or
/// saving a core.
#[unsafe(no_mangle)]
pub extern "C" fn get_package_by_id(id: c_int) -> Lispobj {
    // SAFETY: reading a global slot, as the C code does.
    unsafe {
        let vector = barrier_load(core::ptr::addr_of!(lisp_package_vector));
        if vector == 0 {
            // SAFETY: the callback walks each generation's regions.
            let found = walk_generation(
                bruteforce_findpkg_by_id,
                -1,
                ((id as usize) << N_FIXNUM_TAG_BITS) as *mut c_void,
            );
            if is_lisp_pointer(found) {
                return found;
            }
            lose(b"get_package_by_id: no package vector\0");
        }
        let vector = native_pointer(vector);
        let len = name_vector_len(vector);
        if id < 0 || id as usize >= len {
            lose_int(b"can't decode package ID %d\0", id);
        }
        barrier_load(vector.add(VECTOR_DATA + id as usize * N_WORD_BYTES).cast::<Lispobj>())
    }
}

/// find_symbol(): NAME interned in PACKAGE, as a native pointer, or NULL.
/// save.c uses this to reach the runtime's own symbols by name.
///
/// # Safety
///
/// SYMBOL_NAME must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn find_symbol(
    symbol_name: *const c_char,
    package: Lispobj,
) -> *mut Lispobj {
    if package == 0 {
        return core::ptr::null_mut();
    }
    debug_assert!(!symbol_name.is_null(), "find_symbol: null name");
    // SAFETY: a NUL-terminated string, per the contract.
    let name = unsafe { core::ffi::CStr::from_ptr(symbol_name) }.to_bytes();
    // SAFETY: PACKAGE is a tagged package instance, per the caller.
    unsafe { search_package_symbols(package, name) }.unwrap_or(core::ptr::null_mut())
}

/// ASCII-only toupper, matching what the C code's toupper() does for the
/// ASCII characters a symbol name can contain.
#[inline]
fn ascii_toupper(c: u32) -> u32 {
    if (b'a' as u32..=b'z' as u32).contains(&c) {
        c - 32
    } else {
        c
    }
}

/// Compare UCS4 characters against ASCII bytes, with the same notion of
/// equality the C code had (lengths are compared by the caller).
fn eq_ucs4_ascii(chars: &[u32], name: &[u8], ignore_case: bool) -> bool {
    chars.len() == name.len()
        && chars.iter().zip(name).all(|(&c, &b)| {
            if ignore_case {
                ascii_toupper(c) == ascii_toupper(b as u32)
            } else {
                c == b as u32
            }
        })
}

/// The argument passed to walk_generation when searching all of dynamic
/// space: the name and the case-folding flag.
#[repr(C)]
struct SymbolSearch {
    name: *const u8,
    len: usize,
    ignore_case: bool,
}

unsafe extern "C" fn search_symbol_aux(
    start: *mut Lispobj,
    end: *mut Lispobj,
    arg: *mut c_void,
) -> Lispobj {
    debug_assert!(!start.is_null(), "start must be non-null");
    debug_assert!(!end.is_null(), "end must be non-null");
    debug_assert!(!arg.is_null(), "arg must be non-null");
    // SAFETY: ARG is the SymbolSearch we passed to walk_generation, and
    // its name outlives the walk.
    let ss = unsafe { &*(arg as *const SymbolSearch) };
    // SAFETY: the range is valid and initialized, as the caller guarantees.
    let name = unsafe { core::slice::from_raw_parts(ss.name, ss.len) };
    // SAFETY: forwarded from the caller's contract.
    unsafe {
        search_for_symbol(name, start, end, ss.ignore_case).map_or(0, |p| p as Lispobj)
    }
}

/// Find a symbol named NAME in [START, END).  Only Rust calls this now,
/// so the name is a slice rather than a C string.
///
/// # Safety
///
/// [START, END) must be a valid range of Lisp objects, or all of dynamic
/// space (see below).
pub(crate) unsafe fn search_for_symbol(
    name: &[u8],
    start: *mut Lispobj,
    end: *mut Lispobj,
    ignore_case: bool,
) -> Option<*mut Lispobj> {
    debug_assert!(!name.is_empty(), "an empty name can match nothing");

    #[cfg(lisp_feature_generational)]
    {
        // This walk is not safe on pages dirtied with unboxed words, and
        // pages are no longer pre-zeroed, so defer to the space walker
        // when the range is all of dynamic space.
        // SAFETY: reading the space globals and handing the walker a
        // callback plus its own argument.
        let is_all_of_dynamic_space = unsafe {
            start as usize == DYNAMIC_SPACE_START
                && end as usize == dynamic_space_highwatermark()
        };
        if is_all_of_dynamic_space {
            let mut ss = SymbolSearch {
                name: name.as_ptr(),
                len: name.len(),
                ignore_case,
            };
            // SAFETY: as above; SS outlives the call.
            let found = unsafe {
                walk_generation(
                    search_symbol_aux,
                    -1,
                    &mut ss as *mut SymbolSearch as *mut c_void,
                )
            };
            return (found != 0).then_some(found as *mut Lispobj);
        }
    }

    // SAFETY: per the contract.
    unsafe {
        let mut where_ = start;
        while (where_ as usize) < (end as usize) {
            if widetag_of(where_ as *const u8) == SYMBOL_WIDETAG
                && name_len_matches(where_, name.len())
                && let Some(object) = symbol_named(where_, name, ignore_case)
            {
                return Some(object);
            }
            where_ = (where_ as *mut u8).add(object_size(where_) as usize * N_WORD_BYTES)
                as *mut Lispobj;
        }
        None
    }
}

/// The element count of a vector, from its fixnum length word.
///
/// # Safety
///
/// V must point at a struct vector.
#[inline]
unsafe fn name_vector_len(v: *const u8) -> usize {
    // SAFETY: per the contract.
    unsafe {
        (*v.add(VECTOR_LENGTH).cast::<Lispobj>() as isize >> crate::genesis::N_FIXNUM_TAG_BITS)
            as usize
    }
}

/// Does the symbol's name-vector have LEN bytes?
///
/// # Safety
///
/// SYMBOL must point at a symbol.
#[inline]
unsafe fn name_len_matches(symbol: *const Lispobj, len: usize) -> bool {
    // SAFETY: per the contract; symbol_name returns null for a name that
    // is not a vector yet (uninterned in a partially-built core).
    let string = unsafe { symbol_name(symbol as *mut Lispobj) };
    // SAFETY: per the enclosing function's contract.
    !string.is_null() && unsafe { name_vector_len(string) } == len
}

/// The symbol itself if its name-vector equals NAME.
///
/// # Safety
///
/// SYMBOL must point at a symbol whose name vector was just checked to be
/// the right length.
#[inline]
unsafe fn symbol_named(
    symbol: *const Lispobj,
    name: &[u8],
    ignore_case: bool,
) -> Option<*mut Lispobj> {
    // SAFETY: per the contract.
    unsafe {
        let string = symbol_name(symbol as *mut Lispobj);
        if !gc_managed_addr_p(string as Lispobj) {
            return None;
        }
        let data = string.add(VECTOR_DATA);
        let matches = match widetag_of(string) {
            SIMPLE_BASE_STRING_WIDETAG => {
                let bytes = core::slice::from_raw_parts(data, name.len());
                if ignore_case {
                    bytes.eq_ignore_ascii_case(name)
                } else {
                    bytes == name
                }
            }
            #[cfg(has_character_strings)]
            SIMPLE_CHARACTER_STRING_WIDETAG => {
                let chars =
                    core::slice::from_raw_parts(data as *const u32, name.len());
                eq_ucs4_ascii(chars, name, ignore_case)
            }
            _ => false,
        };
        matches.then_some(symbol as *mut Lispobj)
    }
}

// ------------------------------------------------------------------
// Binary search over sorted code-blob tables.  Pure array searching.

macro_rules! bsearch_impl {
    ($name:ident, $type:ty, $lesseq:expr) => {
        /// # Safety
        ///
        /// ARRAY must hold NELEMENTS elements.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(item: $type, array: *const $type, nelements: c_int) -> c_int {
            debug_assert!(
                nelements >= 0,
                "nelements must not be negative"
            );
            debug_assert!(
                nelements == 0 || !array.is_null(),
                "array must be non-null when nelements > 0"
            );
            // SAFETY: per the contract.
            let array = unsafe { core::slice::from_raw_parts(array, nelements.max(0) as usize) };
            let mut low: c_int = 0;
            let mut high: c_int = nelements - 1;
            while low <= high {
                // Overflow is not a concern at this table size.
                let mid = (low + high) / 2;
                let probe = array[mid as usize];
                if probe < item {
                    low = mid + 1;
                } else if probe > item {
                    high = mid - 1;
                } else {
                    return mid;
                }
            }
            if $lesseq {
                if high >= 0 { high } else { -1 }
            } else if low < nelements {
                low
            } else {
                -1
            }
        }
    };
}

bsearch_impl!(bsearch_lesseql_uword, usize, true);
bsearch_impl!(bsearch_greatereql_uword, usize, false);

#[cfg(target_pointer_width = "64")]
bsearch_impl!(bsearch_lesseql_uint32, u32, true);
#[cfg(target_pointer_width = "64")]
bsearch_impl!(bsearch_greatereql_uint32, u32, false);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bsearch_exact() {
        let array = [10usize, 20, 30, 40];
        // SAFETY: the array is live and the length matches.
        unsafe {
            assert_eq!(bsearch_lesseql_uword(20, array.as_ptr(), 4), 1);
            assert_eq!(bsearch_greatereql_uword(20, array.as_ptr(), 4), 1);
        }
    }

    #[test]
    fn bsearch_between() {
        let array = [10usize, 20, 30, 40];
        // SAFETY: as above.
        unsafe {
            assert_eq!(bsearch_lesseql_uword(25, array.as_ptr(), 4), 1);
            assert_eq!(bsearch_greatereql_uword(25, array.as_ptr(), 4), 2);
        }
    }

    #[test]
    fn bsearch_below_and_above() {
        let array = [10usize, 20, 30, 40];
        // SAFETY: as above.
        unsafe {
            assert_eq!(bsearch_lesseql_uword(5, array.as_ptr(), 4), -1);
            assert_eq!(bsearch_greatereql_uword(5, array.as_ptr(), 4), 0);
            assert_eq!(bsearch_lesseql_uword(50, array.as_ptr(), 4), 3);
            assert_eq!(bsearch_greatereql_uword(50, array.as_ptr(), 4), -1);
        }
    }

    #[test]
    fn bsearch_empty() {
        let array = [0usize; 1];
        // SAFETY: zero elements, so the pointer is never dereferenced.
        unsafe {
            assert_eq!(bsearch_lesseql_uword(10, array.as_ptr(), 0), -1);
            assert_eq!(bsearch_greatereql_uword(10, array.as_ptr(), 0), -1);
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn bsearch_u32_halfwords() {
        let array = [0u32, 0x100, 0x200];
        // SAFETY: as above.
        unsafe {
            assert_eq!(bsearch_lesseql_uint32(0x180, array.as_ptr(), 3), 1);
            assert_eq!(bsearch_greatereql_uint32(0x180, array.as_ptr(), 3), 2);
        }
    }
}

// ------------------------------------------------------------------
// Instance/layout helpers for the tree and list searches.

/// LAYOUT(obj): the layout object behind a tagged layout pointer.
///
/// # Safety
///
/// TAGGED must be a tagged pointer to a layout (in immobile space).
#[inline]
unsafe fn layout_object(tagged: Lispobj) -> *const u8 {
    (tagged - INSTANCE_POINTER_LOWTAG as Lispobj) as *const u8
}

/// layout_depth2_id(): the id a layout keeps for its depth-2 ancestor.
///
/// # Safety
///
/// LAYOUT must point at a struct layout.
#[inline]
unsafe fn layout_depth2_id(layout: *const u8) -> i32 {
    // SAFETY: the caller passes a layout.
    unsafe { *layout.add(OFFSET_LAYOUT__UW_ID_WORD0).cast::<i32>() }
}

/// instance_layout(): with compact instance headers the layout's tagged
/// address sits in the high half of the header word.  Layouts live in
/// immobile space below 4GB, so the address fits in 32 bits.
///
/// # Safety
///
/// OBJ must point at an instance header.
#[inline]
unsafe fn instance_layout(obj: *const u8) -> Lispobj {
    // SAFETY: per the contract.
    unsafe { *obj.add(4).cast::<u32>() as Lispobj }
}

/// is_lisp_pointer() on a 64-bit build.
#[inline]
fn is_lisp_pointer(obj: Lispobj) -> bool {
    obj & 3 == 3
}

/// native_pointer(): drop the lowtag.
#[inline]
fn native_pointer(obj: Lispobj) -> *const u8 {
    (obj & !(LOWTAG_MASK as Lispobj)) as *const u8
}

/// follow_fp(): the newspace copy if PTR is already forwarded.
///
/// # Safety
///
/// PTR must be a possibly-tagged pointer into a managed space (not null).
#[inline]
unsafe fn follow_fp(ptr: Lispobj) -> Lispobj {
    debug_assert!(is_lisp_pointer(ptr), "follow_fp wants a pointer");
    // SAFETY: per the contract.
    unsafe {
        let native = native_pointer(ptr);
        // On 64-bit little-endian targets only the first byte is examined:
        // the upper bytes may hold the original object size.
        if *native == 1 {
            *native.add(N_WORD_BYTES).cast::<Lispobj>()
        } else {
            ptr
        }
    }
}

/// A binary_node is a "fringe" node when it stores fewer payload words
/// than a full internal node would.
///
/// # Safety
///
/// NODE must point at a binary_node.
#[inline]
unsafe fn fringe_node_p(node: *const u8) -> bool {
    const INTERNAL_NODE_PAYLOAD_WORDS: u32 =
        (SIZEOF_BINARY_NODE / N_WORD_BYTES) as u32 - 1;
    // SAFETY: per the contract.
    let header = unsafe { *node.cast::<Lispobj>() };
    let payload_words =
        ((header >> INSTANCE_LENGTH_SHIFT) as u32) & INSTANCE_LENGTH_MASK;
    payload_words < INTERNAL_NODE_PAYLOAD_WORDS
}

/// The key-based searches over an immutable brothertree of code objects.
/// These run during GC, where nodes may already have been forwarded, so
/// every pointer read here goes through follow_fp.
///
/// # Safety
///
/// TREE must be NIL or a tagged brothertree node.
#[inline]
unsafe fn brothertree_step(tree: &mut Lispobj) -> Option<*const u8> {
    // SAFETY: per the contract.
    unsafe {
        *tree = follow_fp(*tree);
        let instance = native_pointer(*tree);
        let layout = follow_fp(instance_layout(instance));
        let id = layout_depth2_id(layout_object(layout));
        if id == BROTHERTREE_UNARY_NODE_LAYOUT_ID as i32 {
            *tree = *instance.add(OFFSET_UNARY_NODE__CHILD).cast::<Lispobj>();
            None
        } else {
            Some(instance)
        }
    }
}

/// What the caller wants out of the walk: nothing (an exact match), or
/// the closest node on one side of the key.
#[derive(Clone, Copy, PartialEq)]
enum Bound {
    /// Return only an exact match (brothertree_find_eql).
    Exact,
    /// On a miss, return the greatest key <= the one sought.
    LessEql,
    /// On a miss, return the least key >= the one sought.
    GreatEql,
}

/// Walk the tree comparing KEY at each binary node, remembering the
/// last node on the wanted side of KEY.  All three entry points below
/// differ only in BOUND.
///
/// # Safety
///
/// TREE must be NIL or a tagged brothertree node.
#[inline]
unsafe fn brothertree_walk(key: usize, mut tree: Lispobj, bound: Bound) -> usize {
    let mut best = nil();
    // SAFETY: per the contract.
    unsafe {
        while tree != nil() {
            let Some(node) = brothertree_step(&mut tree) else {
                continue; // unary node: descend to its child
            };
            // `tree` now holds the followed (possibly forwarded) pointer,
            // which is what a bound records as its best candidate.
            let tagged = tree;
            let node_key = *node.add(OFFSET_BINARY_NODE__UW_KEY).cast::<usize>();
            if node_key == key {
                return tree;
            }
            // Unless a fringe node, read the left and right pointers.
            let (left, right) = if fringe_node_p(node) {
                (nil(), nil())
            } else {
                (
                    *node.add(OFFSET_BINARY_NODE___LEFT).cast::<Lispobj>(),
                    *node.add(OFFSET_BINARY_NODE___RIGHT).cast::<Lispobj>(),
                )
            };
            if key < node_key {
                // Everything to the left is smaller than KEY; on the way
                // down, a GreatEql search keeps this node as its best.
                tree = left;
                if bound == Bound::GreatEql {
                    best = tagged;
                }
            } else {
                tree = right;
                if bound == Bound::LessEql {
                    best = tagged;
                }
            }
        }
        if bound == Bound::Exact {
            0
        } else {
            best
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn brothertree_find_eql(key: usize, tree: Lispobj) -> usize {
    // SAFETY: per the contract.
    unsafe { brothertree_walk(key, tree, Bound::Exact) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn brothertree_find_lesseql(key: usize, tree: Lispobj) -> usize {
    // SAFETY: per the contract.
    unsafe { brothertree_walk(key, tree, Bound::LessEql) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn brothertree_find_greatereql(key: usize, tree: Lispobj) -> usize {
    // SAFETY: per the contract.
    unsafe { brothertree_walk(key, tree, Bound::GreatEql) }
}

/// Find KEY in an address-based split-ordered list.  Unlike the Lisp
/// algorithm this does not help along a pending deletion by completing
/// it with a compare-and-swap; deleted nodes not yet snipped out are
/// simply ignored.
///
/// # Safety
///
/// SOLIST must point at a struct split_ordered_list.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn split_ordered_list_find(
    solist: *const u8,
    key: Lispobj,
) -> *mut u8 {
    debug_assert!(!solist.is_null(), "solist must be non-null");
    // SAFETY: per the contract; SOLIST->bins is a cons of (bins . shift).
    unsafe {
        let bins_and_shift = native_pointer(*solist.add(OFFSET_SPLIT_ORDERED_LIST__BINS).cast::<Lispobj>());
        let bins = native_pointer(*bins_and_shift.cast::<Lispobj>());
        let shift = (*bins_and_shift.add(N_WORD_BYTES).cast::<Lispobj>() as isize)
            >> crate::genesis::N_FIXNUM_TAG_BITS;
        // see MULTIPLICATIVE-HASH in src/code/solist.lisp
        let prod = 11400714819323198485u64.wrapping_mul(key as u64);
        let full_hash = ((prod >> (1 + crate::genesis::N_FIXNUM_TAG_BITS)) as Lispobj) | 1;
        let mut bin_index = full_hash >> shift;
        let data = bins.add(VECTOR_DATA);
        let mut nodeptr = *data.cast::<Lispobj>().add(bin_index);
        while (nodeptr & WIDETAG_MASK as Lispobj) == UNBOUND_MARKER_WIDETAG as Lispobj {
            bin_index -= 1;
            nodeptr = *data.cast::<Lispobj>().add(bin_index);
        }
        let mut node = native_pointer(nodeptr);
        let hash_as_fixnum = full_hash << crate::genesis::N_FIXNUM_TAG_BITS;
        let tail_atom = (STATIC_SPACE_START + LFLIST_TAIL_ATOM_OFFSET) as Lispobj;
        loop {
            // node_hash / so_key / _node_next are lispobjs at the
            // documented offsets.
            let node_hash = *node.add(OFFSET_SOLIST_NODE__NODE_HASH).cast::<Lispobj>();
            let so_key = *node.add(OFFSET_SOLIST_NODE__SO_KEY).cast::<Lispobj>();
            let next = *node.add(OFFSET_SOLIST_NODE___NODE_NEXT).cast::<Lispobj>();
            if node_hash == hash_as_fixnum && so_key == key && (next & LOWTAG_MASK as Lispobj) != 0
            {
                // possible hit, and the node is not deleted
                return node as *mut u8;
            }
            if node_hash > hash_as_fixnum || next == tail_atom {
                return core::ptr::null_mut();
            }
            node = native_pointer(next);
        }
    }
}
