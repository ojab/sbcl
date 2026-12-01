//! print.c: the object printer, its string and name accessors, and the
//! dyndebug flags.
//!
//! print_obj is the hub.  It prints an object's tag line and then calls one
//! of two printers chosen by the object's lowtag - the verbose one, which
//! descends, or the brief one, which only names the object - and those
//! recurse through print_obj, so they are one unit.  The two tables that do
//! the choosing are generated C (genesis/print.inc); see PRINTER_FOR.
//!
//! The genesis headers define the layouts these read as static inline
//! functions and macros, so a few one-line shims at the end of print.c hand
//! over the ones that are not just a field at an offset: the printer's
//! jmp_buf, the instance length, the code trailer walk, the symbol accessors
//! whose meaning depends on the build, and the layout bitmap.

// The unsafe blocks in the printers document what each call requires even
// though the enclosing function is unsafe: keep the lint on so that they
// stay, and so that a missing one is caught.
#![warn(unsafe_op_in_unsafe_fn)]

use core::ffi::{CStr, c_char, c_int, c_uint, c_void};
use core::ptr;

use crate::genesis::{
    BIGNUM_WIDETAG, CHARACTER_WIDETAG, CLOSURE_WIDETAG, CODE_HEADER_WIDETAG, COMPLEX_RATIONAL_WIDETAG,
    COMPLEX_DOUBLE_FLOAT_WIDETAG, COMPLEX_SINGLE_FLOAT_WIDETAG, CONS_SIZE, DOUBLE_FLOAT_WIDETAG,
    DSD_INDEX_SHIFT, DSD_RAW_TYPE_MASK, FDEFN_WIDETAG, FUNCALLABLE_INSTANCE_WIDETAG,
    FUN_POINTER_LOWTAG, INSTANCE_DATA_START, INSTANCE_POINTER_LOWTAG, LIST_POINTER_LOWTAG,
    LOWTAG_MASK, N_FIXNUM_TAG_BITS, OTHER_POINTER_LOWTAG, RATIO_WIDETAG,
    SAP_WIDETAG, SIMPLE_ARRAY_UNSIGNED_BYTE_32_WIDETAG, SIMPLE_BASE_STRING_WIDETAG,
    SIMPLE_BIT_VECTOR_WIDETAG, SIMPLE_FUN_WIDETAG, SIMPLE_VECTOR_WIDETAG, SYMBOL_WIDETAG,
    UNBOUND_MARKER_WIDETAG, VALUE_CELL_WIDETAG, WEAK_POINTER_WIDETAG, WIDETAG_MASK,
};
use crate::os_common::gc_managed_addr_p;
use crate::support::nil;
use crate::support::N_WORD_BYTES;
use crate::offsets::{
    OFFSET_CLASSOID__NAME, OFFSET_CONS__CAR, OFFSET_CONS__CDR,
    OFFSET_DEFSTRUCT_DESCRIPTION__SLOTS, OFFSET_DEFSTRUCT_SLOT_DESCRIPTION__BITS,
    OFFSET_FDEFN__NAME, OFFSET_INSTANCE__SLOTS, OFFSET_LAYOUT___INFO,
    OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_BACKTRACE_WHEN_LOST,
    OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_GENCGC_VERBOSE,
    OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_IO, OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_MISC,
    OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_PAGEFAULTS,
    OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_RUNTIME_LINK,
    OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_SAFEPOINTS, OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_SEH,
    OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_SLEEP_WHEN_LOST, OFFSET_LAYOUT__CLASSOID,
    OFFSET_SYMBOL__NAME, OFFSET_VECTOR__DATA, OFFSET_VECTOR__LENGTH_, SIZEOF_DYNDEBUG_CONFIG,
    LOWTAG_NAMES, WIDETAG_NAMES, CODE_SLOTS, CLOSURE_SLOTS, COMPLEX_SLOTS, FDEFN_SLOTS,
    FUNCALLABLE_INSTANCE_SLOTS, RATIO_SLOTS, SIMPLE_FUN_SLOTS, SYMBOL_SLOTS, VALUE_CELL_SLOTS,
    WEAK_POINTER_SLOTS,
};
use crate::support::Lispobj;

unsafe extern "C" {
    // runtime.h: the flag struct that C reads through odxprint, and the
    // GENCGC verbosity dyndebug_init can turn on.
    static mut dyndebug_config: u8;
    static mut gencgc_verbose: c_int;
    // os-common.c
    fn sb_stderr() -> *mut libc::FILE;
    // os-common.c / print shims
    fn checked_malloc(size: usize) -> *mut c_void;
}

// ------------------------------------------------------------------
// dyndebug_init: SBCL_DYNDEBUG__<FLAG> and SBCL_DYNDEBUG.

/// One entry of the flag table: the field's offset in struct
/// dyndebug_config and the name SBCL_DYNDEBUG uses for it.
struct Flag {
    offset: usize,
    name: &'static [u8],
}

/// The order is the order the C code initialises them in, which is what
/// decides where "all" stops and where the help text breaks.
const FLAGS: &[Flag] = &[
    Flag { offset: OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_GENCGC_VERBOSE, name: b"gencgc_verbose" },
    Flag { offset: OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_SAFEPOINTS, name: b"safepoints" },
    Flag { offset: OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_SEH, name: b"seh" },
    Flag { offset: OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_MISC, name: b"misc" },
    Flag { offset: OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_PAGEFAULTS, name: b"pagefaults" },
    Flag { offset: OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_IO, name: b"io" },
    Flag { offset: OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_RUNTIME_LINK, name: b"runtime_link" },
    Flag {
        offset: OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_BACKTRACE_WHEN_LOST,
        name: b"backtrace_when_lost",
    },
    Flag {
        offset: OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_SLEEP_WHEN_LOST,
        name: b"sleep_when_lost",
    },
];

/// How many of them "all" turns on: the output flags, which are all but the
/// last two.
const N_OUTPUT_FLAGS: usize = 7;

/// Write BYTES to STREAM.
fn fwrite(stream: *mut libc::FILE, bytes: &[u8]) {
    if stream.is_null() || bytes.is_empty() {
        return;
    }
    // SAFETY: BYTES is valid for its length; the stream is open.
    unsafe { libc::fwrite(bytes.as_ptr().cast(), 1, bytes.len(), stream) };
}

/// Set one flag of struct dyndebug_config.
///
/// # Safety
///
/// OFFSET must be one of the flag offsets; the struct is a global.
unsafe fn set_flag(offset: usize, value: c_int) {
    // SAFETY: per the contract; the struct is `int`-aligned at every offset
    // in FLAGS.
    unsafe { *(core::ptr::addr_of_mut!(dyndebug_config).cast::<u8>().add(offset).cast::<c_int>()) = value };
}

/// The value of an environment variable, as bytes, or the empty string.
///
/// # Safety
///
/// The environment is not modified while the result is used.
unsafe fn getenv<'a>(name: &CStr) -> &'a [u8] {
    // SAFETY: the caller's contract; getenv returns null or a NUL-terminated
    // string that outlives the borrow.
    let value = unsafe { libc::getenv(name.as_ptr()) };
    if value.is_null() {
        b""
    } else {
        // SAFETY: as above.
        unsafe { CStr::from_ptr(value).to_bytes() }
    }
}

/// dyndebug_init(): read the SBCL_DYNDEBUG__<FLAG> variables, then the
/// SBCL_DYNDEBUG list, which is space-separated flag names or "all".
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dyndebug_init() {
    debug_assert_eq!(
        FLAGS.len() * core::mem::size_of::<c_int>(),
        SIZEOF_DYNDEBUG_CONFIG,
        "every field of struct dyndebug_config has a flag"
    );
    // SBCL_DYNDEBUG__<FLAG>: on if set to anything non-empty.
    for flag in FLAGS {
        let mut variable = [0u8; 64];
        let prefix = b"SBCL_DYNDEBUG__";
        variable[..prefix.len()].copy_from_slice(prefix);
        for (i, &byte) in flag.name.iter().enumerate() {
            variable[prefix.len() + i] = byte.to_ascii_uppercase();
        }
        let end = prefix.len() + flag.name.len();
        debug_assert!(end < variable.len(), "the variable name has room");
        // Nothing is written past END, so the buffer is NUL-terminated.
        // SAFETY: as above; the buffer's last byte is 0.
        let set = unsafe {
            let name = CStr::from_bytes_with_nul(&variable[..=end]).expect("NUL-terminated");
            !getenv(name).is_empty()
        };
        // SAFETY: FLAG.offset is a flag offset.
        unsafe { set_flag(flag.offset, set as c_int) };
    }
    // SAFETY: getenv returns a NUL-terminated string or null, which is checked.
    let list = unsafe { getenv(c"SBCL_DYNDEBUG") };
    if !list.is_empty() {
        let mut error = false;
        // strtok(3) with " " as the delimiter: runs of spaces are skipped,
        // and there is never an empty token.
        for token in list.split(|&b| b == b' ').filter(|t| !t.is_empty()) {
            if token == b"all" {
                for flag in &FLAGS[..N_OUTPUT_FLAGS] {
                    // SAFETY: FLAG.offset is a flag offset.
                    unsafe { set_flag(flag.offset, 1) };
                }
                continue;
            }
            match FLAGS.iter().find(|flag| flag.name == token) {
                // SAFETY: FLAG.offset is a flag offset.
                Some(flag) => unsafe { set_flag(flag.offset, 1) },
                None => {
                    // SAFETY: per the enclosing function's contract.
                    let stderr = unsafe { sb_stderr() };
                    fwrite(stderr, b"No such dyndebug flag: `");
                    fwrite(stderr, token);
                    fwrite(stderr, b"'\n");
                    error = true;
                }
            }
        }
        if error {
            let stderr = unsafe { sb_stderr() }; // SAFETY: per the enclosing function's contract.
            fwrite(stderr, b"Valid flags are:\n");
            fwrite(stderr, b"  all  ;enables all of the following:\n");
            for (index, flag) in FLAGS.iter().enumerate() {
                if index == N_OUTPUT_FLAGS {
                    fwrite(stderr, b"Additional options:\n");
                }
                fwrite(stderr, b"  ");
                fwrite(stderr, flag.name);
                fwrite(stderr, b"\n");
            }
        }
    }
    if cfg!(lisp_feature_generational) {
        // SAFETY: FLAGS[0] is dyndebug_gencgc_verbose.
        let verbose = unsafe {
            *(core::ptr::addr_of_mut!(dyndebug_config)
                .cast::<u8>()
                .add(OFFSET_DYNDEBUG_CONFIG__DYNDEBUG_GENCGC_VERBOSE)
                .cast::<c_int>())
        };
        if verbose != 0 {
            // SAFETY: a runtime global; startup is single-threaded.
            unsafe { gencgc_verbose = 1 };
        }
    }
}

// ------------------------------------------------------------------
// Predicates and field readers over a tagged object.

pub fn lowtag_of(obj: Lispobj) -> usize {
    obj & LOWTAG_MASK as usize
}

fn is_list(obj: Lispobj) -> bool {
    lowtag_of(obj) == LIST_POINTER_LOWTAG as usize
}

fn is_instance(obj: Lispobj) -> bool {
    lowtag_of(obj) == INSTANCE_POINTER_LOWTAG as usize
}

fn is_other_pointer(obj: Lispobj) -> bool {
    lowtag_of(obj) == OTHER_POINTER_LOWTAG as usize
}

/// native_pointer(): the object's address, with its tag removed.
fn native_pointer(obj: Lispobj) -> *const Lispobj {
    (obj & !(LOWTAG_MASK as usize)) as *const Lispobj
}

/// widetag_of(): the low byte of an object's header word.
///
/// # Safety
///
/// PTR must point at a readable object header.
unsafe fn widetag_of(ptr: *const Lispobj) -> u8 {
    // SAFETY: per the contract.
    unsafe { *(ptr.cast::<u8>()) }
}

/// A field of an object, at a byte offset from its base.
///
/// # Safety
///
/// PTR must point at the object, and OFFSET must be a field of it.
unsafe fn field<T: Copy>(ptr: *const Lispobj, offset: usize) -> T {
    // SAFETY: per the contract.
    unsafe { *ptr.cast::<u8>().add(offset).cast::<T>() }
}

/// forwarding_pointer_p(): has the object here been moved already?  The
/// low byte of the first word says so, because no widetag is 1.
///
/// # Safety
///
/// PTR must point at a readable object header.
unsafe fn forwarding_pointer_p(ptr: *const Lispobj) -> bool {
    // SAFETY: per the contract.
    unsafe { ptr.cast::<u8>().read() == 1 }
}

/// following_pointer_value(): where the object was moved to.
///
/// # Safety
///
/// PTR must be a forwarding pointer.
unsafe fn forwarding_pointer_value(ptr: *const Lispobj) -> Lispobj {
    // SAFETY: per the contract.
    unsafe { ptr.add(1).read() }
}

/// follow_fp(): where the object is now, whether or not it has moved.
///
/// # Safety
///
/// OBJ must be a pointer into a managed space.
unsafe fn follow_fp(obj: Lispobj) -> Lispobj {
    let ptr = native_pointer(obj);
    // SAFETY: per the contract.
    if unsafe { forwarding_pointer_p(ptr) } {
        // SAFETY: just checked.
        unsafe { forwarding_pointer_value(ptr) }
    } else {
        obj
    }
}

/// vector_len(): the length of a vector or string.
///
/// # Safety
///
/// VECTOR must point at a vector.
unsafe fn vector_len(vector: *const Lispobj) -> isize {
    // The length word is a fixnum.
    // SAFETY: per the enclosing function's contract.
    (unsafe { field::<Lispobj>(vector, OFFSET_VECTOR__LENGTH_) } >> N_FIXNUM_TAG_BITS as usize) as isize
}

// ------------------------------------------------------------------
// Strings.

/// show_lstring(): print a Lisp string, optionally quoted and escaped.
/// This is the one that trusts its argument; safely_show_lstring is the one
/// that checks.
///
/// # Safety
///
/// STRING must point at a simple-base-string or simple-character-string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn show_lstring(string: *const Lispobj, quotes: c_int, stream: *mut libc::FILE) {
    debug_assert!(!string.is_null(), "string must be non-null");
    debug_assert!(!stream.is_null(), "stream must be non-null");
    let quotes = quotes != 0;
    let mut wide = false;
    if cfg!(has_character_strings)
        // SAFETY: per the contract.
        && unsafe { widetag_of(string) } == crate::genesis::SIMPLE_CHARACTER_STRING_WIDETAG as u8
    {
        wide = true;
        if quotes {
            // An arbitrary notational convention, as in the C code.
            // SAFETY: per the enclosing function's contract.
            unsafe { libc::fputc(b'u' as c_int, stream) };
        }
    }
    if quotes {
        // SAFETY: STREAM is open; putc has no other preconditions.
        unsafe { libc::fputc(b'"' as c_int, stream) };
    }
    // SAFETY: per the contract.
    let length = unsafe { vector_len(string) };
    for i in 0..length {
        // SAFETY: I is within the string's data.
        let ch = unsafe {
            if wide {
                field::<u32>(string, OFFSET_VECTOR__DATA + (i as usize) * 4)
            } else {
                field::<u8>(string, OFFSET_VECTOR__DATA + i as usize) as u32
            }
        };
        if (32..127).contains(&ch) {
            // SAFETY: STREAM is open.
            unsafe {
                if quotes && (ch == b'"' as u32 || ch == b'\\' as u32) {
                    libc::fputc(b'\\' as c_int, stream);
                }
                libc::fputc(ch as c_int, stream);
            }
        } else {
            let mut buffer = [0u8; 12];
            let hex = format_hex_escape(ch, &mut buffer);
            // SAFETY: STREAM is open.
            fwrite(stream, hex);
        }
    }
    if quotes {
        // SAFETY: STREAM is open.
        unsafe { libc::fputc(b'"' as c_int, stream) };
    }
}

/// The C's `\\U%08X` / `\\u%04X` / `\\x%02X` escapes, in a buffer.
fn format_hex_escape(ch: u32, buffer: &mut [u8; 12]) -> &[u8] {
    let (prefix, digits): (&[u8], usize) = if ch > 0xffff {
        (b"\\U", 8)
    } else if ch > 0xff {
        (b"\\u", 4)
    } else {
        (b"\\x", 2)
    };
    buffer[..prefix.len()].copy_from_slice(prefix);
    for i in 0..digits {
        let nibble = (ch >> (4 * (digits - 1 - i))) & 0xF;
        buffer[prefix.len() + i] = if nibble < 10 {
            b'0' + nibble as u8
        } else {
            b'A' + (nibble - 10) as u8
        };
    }
    &buffer[..prefix.len() + digits]
}

/// safely_show_lstring(): show_lstring for a string that may have moved, or
/// say what kind of object it is instead.
///
/// # Safety
///
/// STRING must point at a readable object header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn safely_show_lstring(
    string: *const Lispobj,
    quotes: c_int,
    stream: *mut libc::FILE,
) {
    debug_assert!(!string.is_null(), "string must be non-null");
    debug_assert!(!stream.is_null(), "stream must be non-null");
    // SAFETY: per the contract.
    let string = unsafe {
        if forwarding_pointer_p(string) {
            native_pointer(forwarding_pointer_value(string))
        } else {
            string
        }
    };
    // SAFETY: as above.
    let widetag = unsafe { widetag_of(string) };
    let is_string = widetag == SIMPLE_BASE_STRING_WIDETAG as u8
        || (cfg!(has_character_strings)
            && widetag == crate::genesis::SIMPLE_CHARACTER_STRING_WIDETAG as u8);
    if is_string {
        // SAFETY: it is a string, per the widetag.
        unsafe { show_lstring(string, quotes, stream) };
    } else {
        let mut buffer = [0u8; 20];
        let message = format_widetag_report(widetag, &mut buffer);
        // SAFETY: STREAM is open.
        fwrite(stream, message);
    }
}

/// "#<[widetag=%02X]>"
fn format_widetag_report(widetag: u8, buffer: &mut [u8; 20]) -> &[u8] {
    let prefix = b"#<[widetag=";
    buffer[..prefix.len()].copy_from_slice(prefix);
    let mut at = prefix.len();
    for shift in [4, 0] {
        let nibble = (widetag >> shift) & 0xF;
        buffer[at] = if nibble < 10 {
            b'0' + nibble
        } else {
            b'A' + (nibble - 10)
        };
        at += 1;
    }
    buffer[at..at + 2].copy_from_slice(b"]>");
    &buffer[..at + 2]
}

/// simple_base_stringize(): a malloced C string with the contents of a Lisp
/// string, with characters that are not ASCII replaced by '?'.
///
/// # Safety
///
/// STRING must point at a simple string.  The caller frees the result.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn simple_base_stringize(string: *const Lispobj) -> *mut c_char {
    // SAFETY: per the contract.
    let length = unsafe { vector_len(string) } as usize;
    // SAFETY: checked_malloc has no preconditions.
    let buffer = unsafe { checked_malloc(length + 1) }.cast::<u8>();
    if cfg!(has_character_strings) {
        // SAFETY: per the contract.
        if unsafe { widetag_of(string) } != SIMPLE_BASE_STRING_WIDETAG as u8 {
            debug_assert!(length < isize::MAX as usize, "a string's length fits");
            for i in 0..length {
                // SAFETY: I is within the string's data.
                let ch = unsafe { field::<u32>(string, OFFSET_VECTOR__DATA + i * 4) };
                // SAFETY: BUFFER has LENGTH + 1 bytes.
                unsafe { buffer.add(i).write(if ch < 128 { ch as u8 } else { b'?' }) };
            }
            // SAFETY: as above.
            unsafe { buffer.add(length).write(0) };
            return buffer.cast();
        }
    }
    // SAFETY: BUFFER has LENGTH + 1 bytes and the string's data LENGTH.
    unsafe {
        core::ptr::copy_nonoverlapping(
            string.cast::<u8>().add(OFFSET_VECTOR__DATA),
            buffer,
            length,
        );
        buffer.add(length).write(0);
    }
    buffer.cast()
}

// ------------------------------------------------------------------
// The classoid name accessors, which are careful about moving GCs: each
// follows a forwarding pointer before reading a slot.

/// symbol_name(): the string naming SYMBOL, or null if it has none.
///
/// # Safety
///
/// SYMBOL must point at a symbol.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symbol_name(symbol: *const Lispobj) -> *const Lispobj {
    debug_assert!(!symbol.is_null(), "symbol must be non-null");
    // SAFETY: per the contract.
    let symbol = unsafe {
        if forwarding_pointer_p(symbol) {
            native_pointer(forwarding_pointer_value(symbol))
        } else {
            symbol
        }
    };
    // SAFETY: as above; NAME is the symbol's name slot.
    let name: Lispobj = unsafe { field(symbol, OFFSET_SYMBOL__NAME) };
    if !is_other_pointer(name) {
        return core::ptr::null();
    }
    // decode_symbol_name is the identity on every build that has this
    // layout; the string is followed in case it moved.
    // SAFETY: NAME is a pointer to a string object.
    unsafe { native_pointer(follow_fp(name)) }
}

/// classoid_name(): the string naming CLASSoid, via its name symbol.
///
/// # Safety
///
/// CLASSOID must point at a classoid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn classoid_name(classoid: *const Lispobj) -> *const Lispobj {
    debug_assert!(!classoid.is_null(), "classoid must be non-null");
    // SAFETY: per the contract.
    let classoid = unsafe {
        if forwarding_pointer_p(classoid) {
            native_pointer(forwarding_pointer_value(classoid))
        } else {
            classoid
        }
    };
    // SAFETY: as above; classoids are named by symbols even though a class
    // name is arbitrary in theory.
    let symbol: Lispobj = unsafe { field(classoid, OFFSET_CLASSOID__NAME) };
    if !is_other_pointer(symbol) {
        return core::ptr::null();
    }
    // SAFETY: SYMBOL is a pointer to a symbol.
    unsafe { symbol_name(native_pointer(symbol)) }
}

/// layout_classoid_name(): the name of a layout's classoid.
///
/// # Safety
///
/// LAYOUT must point at a layout.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn layout_classoid_name(layout: *const Lispobj) -> *const Lispobj {
    debug_assert!(!layout.is_null(), "layout must be non-null");
    // SAFETY: per the contract.
    let layout = unsafe {
        if forwarding_pointer_p(layout) {
            native_pointer(forwarding_pointer_value(layout))
        } else {
            layout
        }
    };
    // SAFETY: as above.
    let classoid: Lispobj = unsafe { field(layout, OFFSET_LAYOUT__CLASSOID) };
    if !is_instance(classoid) {
        return core::ptr::null();
    }
    // SAFETY: CLASSOID is a pointer to a classoid.
    unsafe { classoid_name(native_pointer(classoid)) }
}

/// instance_classoid_name(): the name of an instance's layout's classoid.
///
/// # Safety
///
/// INSTANCE must point at an instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn instance_classoid_name(instance: *const Lispobj) -> *const Lispobj {
    debug_assert!(!instance.is_null(), "instance must be non-null");
    // SAFETY: per the contract.
    let instance = unsafe {
        if forwarding_pointer_p(instance) {
            native_pointer(forwarding_pointer_value(instance))
        } else {
            instance
        }
    };
    // SAFETY: as above.
    let layout: Lispobj = unsafe { crate::support::instance_layout(instance as *const u8) };
    if !is_instance(layout) {
        return core::ptr::null();
    }
    // SAFETY: LAYOUT is a pointer to a layout.
    unsafe { layout_classoid_name(native_pointer(layout)) }
}

// ------------------------------------------------------------------
// reset_printer stays in C: the state it resets belongs to print_obj, which
// is still there.

/// print_list_car_ptrs(): the addresses of a list's cars, which is what
/// verify_lisp_hashtable and friends print when they cannot print the
/// objects themselves.
///
/// # Safety
///
/// OBJ must be a Lisp object, and STREAM open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn print_list_car_ptrs(obj: Lispobj, stream: *mut libc::FILE) {
    debug_assert!(!stream.is_null(), "stream must be non-null");
    let nil = nil();
    if obj == nil {
        // SAFETY: STREAM is open.
        fwrite(stream, b"NIL");
        return;
    }
    let mut separator = b'(';
    let mut length = 0;
    let mut obj = obj;
    loop {
        length += 1;
        if length > 20 {
            // SAFETY: STREAM is open.
            fwrite(stream, b"...)");
            return;
        }
        // SAFETY: OBJ is a cons, per the loop test.
        let car: Lispobj = unsafe { field(native_pointer(obj), OFFSET_CONS__CAR) };
        // The C prints these with "%p", which is the C library's rendering
        // of a pointer, (nil) included.
        // SAFETY: STREAM is open, and the format has one %c and one %p.
        unsafe {
            libc::fprintf(
                stream,
                c"%c%p".as_ptr(),
                separator as c_int,
                car as *mut c_void,
            )
        };
        // SAFETY: as above.
        let cdr: Lispobj = unsafe { field(native_pointer(obj), OFFSET_CONS__CDR) };
        obj = cdr;
        separator = b' ';
        if obj == nil || !is_list(obj) {
            break;
        }
    }
    if obj != nil {
        // SAFETY: STREAM is open.
        unsafe { libc::fprintf(stream, c" . %p".as_ptr(), obj as *mut c_void) };
    }
    // SAFETY: STREAM is open.
    unsafe { libc::fputc(b')' as c_int, stream) };
}


// ------------------------------------------------------------------
// The printer.
//
// print_obj is the hub: it prints an object's tag line and then calls one of
// two functions chosen by the object's lowtag - the verbose one, which
// descends, or the brief one, which only names the object.  Those functions
// recurse through print_obj, so they and the state they share are one unit.
//
// The two tables that do the choosing are generated C (genesis/print.inc).
// A table of C function pointers has no counterpart that could be "read from
// the header", so the choice is expressed here as it is in that file, and
// `the_dispatch_table_matches_genesis` pins it.

/// print.c's `struct iochannel`: where printing goes and where the "More?"
/// prompt reads its answer from.
#[repr(C)]
pub struct Iochannel {
    pub out: *mut libc::FILE,
    pub input: *mut libc::FILE,
}

unsafe extern "C" {
    // The printer's own state that has to stay on the C side of the
    // boundary: the jmp_buf the "More?" abort unwinds to, and the one
    // predicate the genesis headers define.
    // A symbol's package is C's to answer (the header's ways of finding it
    // are four variants deep), and the linkage space is where a symbol's
    // function lives in a linkage build.
    fn symbol_package(symbol: *const Lispobj) -> Lispobj;
    static mut linkage_space: *mut Lispobj;
    // gc-common.c / gencgc.c
    static sizetab: [Option<unsafe extern "C" fn(*mut Lispobj) -> isize>; 256];
    fn sized_widetag_p(widetag: u8) -> bool;
    // backtrace.c
    fn debug_function_name_from_pc(code: *const Lispobj, pc: *const c_void) -> Lispobj;
    // runtime.c / os-common.c
    fn sb_stdout() -> *mut libc::FILE;
    fn sb_stdin() -> *mut libc::FILE;
    fn sb_current_thread() -> *mut c_void;
    // vars.c (rs/src/vars.rs)
    fn lookup_by_obj(obj: Lispobj) -> *mut c_void;
    fn define_var(name: *mut c_char, obj: Lispobj, permanent: bool) -> *mut c_void;
    fn var_name(var: *mut c_void) -> *mut c_char;
    fn var_clock(var: *mut c_void) -> isize;
    fn var_setclock(var: *mut c_void, value: isize);
    // libc, declared here because the vendored libc crate has no setjmp.
    fn setjmp(env: *mut c_void) -> c_int;
    fn longjmp(env: *mut c_void, value: c_int) -> !;
}

// The printer's state.  print.c keeps the same values as statics, and they
// are statics here for the same reason: the monitor prints on one thread, and
// "More?" and the shared-structure clock are per-printer-session state.
static mut MAX_LINES: c_int = 20;
static mut CUR_LINES: c_int = 0;
static mut MAX_DEPTH: c_int = 5;
static mut BRIEF_DEPTH: c_int = 2;
static mut CUR_DEPTH: c_int = 0;
static mut MAX_LENGTH: c_int = 5;
static mut DONT_DESCEND: bool = false;
static mut SKIP_NEWLINE: bool = false;
static mut CUR_CLOCK: isize = 0;

/// The two dispatch tables of genesis/print.inc, as the classification they
/// encode: even lowtags are fixnums, the four other-immediate lowtags are
/// other immediates, and the pointer lowtags each have their own printer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Printer {
    Fixnum,
    OtherImm,
    Struct,
    List,
    FunOrOtherPtr,
}

/// The printer for LOWTAG, which is what print_fns[lowtag] and
/// brief_fns[lowtag] name in genesis/print.inc.
fn printer_for(lowtag: usize) -> Printer {
    if lowtag & 1 == 0 {
        // A fixnum, or one of the tags the C calls "pad": all handled by the
        // fixnum printer, which checks.
        Printer::Fixnum
    } else if lowtag & 3 == 1 {
        Printer::OtherImm
    } else {
        match lowtag {
            x if x == INSTANCE_POINTER_LOWTAG as usize => Printer::Struct,
            x if x == LIST_POINTER_LOWTAG as usize => Printer::List,
            _ => Printer::FunOrOtherPtr,
        }
    }
}

/// The names genesis gives the lowtags (genesis/tagnames.h).
fn lowtag_name(lowtag: usize) -> &'static CStr {
    LOWTAG_NAMES[lowtag]
}

/// The names genesis gives the widetags.
fn widetag_name(widetag: u8) -> &'static CStr {
    WIDETAG_NAMES[(widetag >> 2) as usize]
}

/// fixnum_value().
fn fixnum_value(obj: Lispobj) -> isize {
    (obj as isize) >> (N_FIXNUM_TAG_BITS as usize)
}

/// fixnump().
fn fixnump(obj: Lispobj) -> bool {
    obj & ((1 << N_FIXNUM_TAG_BITS) - 1) == 0
}

/// header_widetag().
fn header_widetag(header: Lispobj) -> usize {
    header & WIDETAG_MASK as usize
}

/// other_immediate_lowtag_p(): the four other-immediate lowtags are spaced
/// four apart, so their distinguishing bits are the low two.
fn other_immediate_lowtag_p(header: Lispobj) -> bool {
    lowtag_of(header) & 3 == 1
}

/// is_lisp_pointer(): something with pointer nature, tagged or cons.
fn is_lisp_pointer(obj: Lispobj) -> bool {
    obj & 3 == 3
}


/// The `More?` abort's buffer, in glibc's `jmp_buf` layout: print_to_iochan
/// sets it and the reader's abort longjmps back to it.
#[allow(non_upper_case_globals)]
static mut PRINT_JMP_BUF: [u64; 25] = [0; 25];

/// `symbol_package_id()`: an unaligned 16-bit load from wherever the header
/// keeps the package id, which the C compiler reports.
///
/// # Safety
///
/// SYMBOL must point at a symbol.
unsafe fn symbol_package_id(symbol: *const Lispobj) -> u32 {
    // SAFETY: per the contract; the C reads this unaligned too.
    unsafe {
        let p = (symbol as *const u8).add(crate::offsets::SYMBOL_PACKAGE_ID_OFFSET);
        core::ptr::read_unaligned(p as *const u16) as u32
    }
}

/// `tls_index_of()`: the symbol's TLS index, out of the header's spare bits.
///
/// # Safety
///
/// SYMBOL must point at a symbol.
unsafe fn symbol_tls_index(symbol: *const Lispobj) -> u32 {
    // SAFETY: per the contract.
    unsafe {
        let p = (symbol as *const u8).add(crate::offsets::SYMBOL_TLS_INDEX_OFFSET);
        let word = if crate::offsets::SYMBOL_TLS_INDEX_WIDTH == 16 {
            core::ptr::read_unaligned(p as *const u16) as u32
        } else {
            core::ptr::read_unaligned(p as *const u32)
        };
        word >> crate::offsets::SYMBOL_TLS_INDEX_SHIFT
    }
}

/// `symbol_linkage_index()`: the fdefn's linkage cell, except that NIL's is
/// zero whatever its hash slot happens to hold.
///
/// # Safety
///
/// SYMBOL must point at a symbol.
unsafe fn symbol_linkage_index(symbol: *const Lispobj) -> u32 {
    // SAFETY: per the contract.
    unsafe {
        if cfg!(lisp_feature_linkage_space) {
            if symbol as usize
                == crate::support::static_space_address(crate::offsets::NIL_SYMBOL_SLOTS_OFFSET)
            {
                return 0;
            }
            let bits: Lispobj = field(symbol, crate::offsets::OFFSET_FDEFN__BITS);
            let mask = (1u64 << crate::offsets::N_LINKAGE_INDEX_BITS) - 1;
            ((bits as u64 >> 3) & mask) as u32
        } else {
            0
        }
    }
}

/// `linkage_entry()`: the function a linkage cell holds, if the index is one.
///
/// # Safety
///
/// The linkage space must be mapped, which it is when a symbol has a cell.
unsafe fn linkage_entry(index: u32) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        if cfg!(lisp_feature_linkage_space)
            && (index as u64) < (1u64 << crate::offsets::N_LINKAGE_INDEX_BITS)
        {
            *linkage_space.add(index as usize)
        } else {
            0
        }
    }
}

/// `code_total_nwords()`: the object's size in words, from its header.
pub(crate) fn code_total_nwords(header: Lispobj) -> usize {
    if cfg!(target_pointer_width = "64") {
        header >> 32
    } else {
        (header >> crate::genesis::N_WIDETAG_BITS) & 0x3FFFFF
    }
}

/// `code_total_nwords` of the object CODE points at.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_words(code: *const Lispobj) -> usize {
    // SAFETY: per the contract.
    unsafe { code_total_nwords(core::ptr::read_unaligned(code)) }
}

/// `code_boxed_len()`: the boxed size, in bytes.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_boxed_len(code: *const Lispobj) -> usize {
    // SAFETY: per the contract.
    unsafe {
        let boxed: Lispobj = field(code, crate::offsets::OFFSET_CODE__BOXED_SIZE);
        (boxed & 0xFFFF_FFFF) as usize
    }
}

/// `code_trailer_len()`: the size of the trailer at the end of the object.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_trailer_len(code: *const Lispobj) -> u16 {
    // SAFETY: per the contract.
    unsafe {
        let p = (code as *const u8)
            .add(code_words(code) * N_WORD_BYTES)
            .sub(2) as *const u16;
        core::ptr::read_unaligned(p)
    }
}

/// `code_text_start()`: where the instructions begin.
///
/// # Safety
///
/// CODE must point at a code object.
pub(crate) unsafe fn code_text_start(code: *const Lispobj) -> *mut u8 {
    // SAFETY: per the contract.
    unsafe { (code as *mut u8).add(code_boxed_len(code)) }
}

/// `code_text_size()`: the length in bytes of the unboxed portion of a code
/// object, excluding the trailer.  A trap's offset into the text is checked
/// against it.
///
/// # Safety
///
/// CODE must point at a code object.
pub(crate) unsafe fn code_text_size(code: *const Lispobj) -> usize {
    // SAFETY: per the contract.
    unsafe {
        code_words(code) * N_WORD_BYTES - code_boxed_len(code) - code_trailer_len(code) as usize
    }
}

/// `code_fun_table()`: the trailer's last 4-byte word, just past the offsets.
///
/// # Safety
///
/// CODE must point at a code object with a trailer.
unsafe fn code_fun_table(code: *const Lispobj) -> *const u32 {
    // SAFETY: per the contract.
    unsafe {
        (code as *const u8)
            .add(code_words(code) * N_WORD_BYTES)
            .sub(4) as *const u32
    }
}

/// `code_n_funs()`: how many functions the trailer describes.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_n_funs(code: *const Lispobj) -> u32 {
    // SAFETY: per the contract.
    unsafe {
        if code_trailer_len(code) == 0 {
            return 0;
        }
        // The count is a 16-bit field in the trailer's last word.
        (core::ptr::read_unaligned(code_fun_table(code) as *const u16) >> 5) as u32
    }
}

/// `for_each_simple_fun`, one function at a time: the index'th fun in the
/// code object's table, or null past the end.  Its offsets are bytes into
/// the instructions, stored just before the fun table, newest first.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_fun(code: *const Lispobj, index: c_int) -> *const Lispobj {
    // SAFETY: per the contract.
    unsafe {
        if index < 0 || index >= code_n_funs(code) as c_int {
            return ptr::null();
        }
        let offset = core::ptr::read_unaligned(code_fun_table(code).sub(1 + index as usize));
        code_text_start(code).add(offset as usize) as *const Lispobj
    }
}

/// `fun_code_header()`: the code object a simple-fun belongs to.
///
/// # Safety
///
/// FUN must point at a simple function.
unsafe fn fun_code(fun: *const Lispobj) -> *const Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let header = core::ptr::read_unaligned(fun) as u32;
        (fun as *const Lispobj).sub((header >> 8) as usize)
    }
}

/// make_lispobj().
fn make_lispobj(ptr: *const Lispobj, lowtag: usize) -> Lispobj {
    ptr as Lispobj | lowtag
}

/// object_size(): the size table's answer for a headered object, or the size
/// of a cons for the widetags that table does not know.
///
/// # Safety
///
/// PTR must point at an object.
unsafe fn object_size(ptr: *const Lispobj) -> isize {
    // SAFETY: per the contract.
    let widetag = unsafe { widetag_of(ptr) };
    match unsafe { sizetab[widetag as usize] } {
        // SAFETY: the table's function for this widetag.
        Some(size_of_object) => unsafe { size_of_object(ptr.cast_mut()) },
        None => CONS_SIZE as isize,
    }
}

/// `IO.out` from the C code: where this printer prints.
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn out(io: *mut Iochannel) -> *mut libc::FILE {
    // SAFETY: per the contract.
    unsafe { (*io).out }
}

/// `IO.in`.
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn input(io: *mut Iochannel) -> *mut libc::FILE {
    // SAFETY: per the contract.
    unsafe { (*io).input }
}

/// Write BYTES as they are.
///
/// # Safety
///
/// STREAM must be open.
unsafe fn puts_bytes(stream: *mut libc::FILE, bytes: &[u8]) {
    fwrite(stream, bytes);
}

/// Print a C string.
///
/// # Safety
///
/// STREAM must be open.
unsafe fn puts_cstr(stream: *mut libc::FILE, string: &CStr) {
    fwrite(stream, string.to_bytes());
}

/// indent(): CUR_DEPTH * 2 spaces, 64 to a write as the C does.
fn indent(mut n: c_int, stream: *mut libc::FILE) {
    const SPACES: [u8; 64] = [b' '; 64];
    // SAFETY: puts_bytes writes to an open stream.
    while n > 64 {
        unsafe { puts_bytes(stream, &SPACES) };
        n -= 64;
    }
    if n != 0 {
        // SAFETY: as above.
        unsafe { puts_bytes(stream, &SPACES[64 - n as usize..]) };
    }
}

/// continue_p(): is the printer allowed to go on?  If NEWLINE, this is where
/// a line ends, and where the printer stops to ask after MAX_LINES of them.
/// Answering "no" abandons the whole object, which is what the longjmp is
/// for.
///
/// # Safety
///
/// IO must be a live channel, and must be the one print_to_iochan set up.
unsafe fn continue_p(newline: bool, io: *mut Iochannel) -> bool {
    // SAFETY: these are the printer's statics; the monitor is one thread.
    unsafe {
        if CUR_DEPTH >= MAX_DEPTH || DONT_DESCEND {
            return false;
        }
        if newline {
            if SKIP_NEWLINE {
                SKIP_NEWLINE = false;
            } else {
                libc::fputc(b'\n' as c_int, out(io));
            }
            if CUR_LINES >= MAX_LINES {
                let stream = out(io);
                puts_bytes(stream, b"More? [y] ");
                libc::fflush(stream);
                let mut buffer = [0u8; 256];
                if !libc::fgets(buffer.as_mut_ptr().cast(), 256, input(io)).is_null() {
                    if buffer[0] == b'n' || buffer[0] == b'N' {
                        // Unwind to print_to_iochan's setjmp, exactly as the
                        // C does.  Nothing between here and there owns a
                        // value that needs dropping.
                        longjmp(&raw mut PRINT_JMP_BUF as *mut c_void, 1);
                    }
                    CUR_LINES = 0;
                } else {
                    puts_bytes(stream, b"\nUnable to read response, assuming y.\n");
                    CUR_LINES = 0;
                }
            }
        }
        true
    }
}

/// newline(): end a line, optionally labelled.
///
/// # Safety
///
/// STREAM must be open.
unsafe fn newline(label: Option<&CStr>, stream: *mut libc::FILE) {
    // SAFETY: the printer's own counter; one thread.
    unsafe { CUR_LINES += 1 };
    if let Some(label) = label {
        // SAFETY: STREAM is open.
        unsafe { puts_cstr(stream, label) };
    }
    // SAFETY: as above.
    unsafe {
        libc::fputc(b'\t' as c_int, stream);
        indent(CUR_DEPTH * 2, stream);
    }
}

/// NEWLINE_OR_RETURN from print.c: end the line, or give up on this object.
///
/// # Safety
///
/// IO must be a live channel, as print_obj's callers have.
unsafe fn continue_and_newline(io: *mut Iochannel) -> bool {
    // SAFETY: per the contract.
    unsafe {
        if continue_p(true, io) {
            newline(None, out(io));
            true
        } else {
            false
        }
    }
}

/// The macro form of the above.  The unsafe work is in the function so that
/// the macro body contains no unsafe operation of its own: every use is
/// already inside an unsafe block.
macro_rules! newline_or_return {
    ($io:expr) => {
        if !continue_and_newline($io) {
            return;
        }
    };
}

/// brief_fixnum().
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn brief_fixnum(obj: Lispobj, io: *mut Iochannel) {
    if !fixnump(obj) {
        // SAFETY: per the contract.
        return unsafe { print_unknown(obj, io) };
    }
    // SAFETY: IO is a live channel, per the contract.
    unsafe { print_integer(fixnum_value(obj), b"", io) };
}

/// print_fixnum().
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn print_fixnum(obj: Lispobj, io: *mut Iochannel) {
    if !fixnump(obj) {
        // SAFETY: per the contract.
        return unsafe { print_unknown(obj, io) };
    }
    // SAFETY: IO is a live channel, per the contract.
    unsafe { print_integer(fixnum_value(obj), b": ", io) };
}

/// The decimal rendering both fixnum printers use.
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn print_integer(value: isize, prefix: &[u8], io: *mut Iochannel) {
    let mut buffer = [0u8; 24];
    let digits = format_isize(value, &mut buffer);
    // SAFETY: per the contract.
    unsafe {
        let stream = out(io);
        puts_bytes(stream, prefix);
        puts_bytes(stream, digits);
    }
}

/// "%d" for an isize, into the end of BUFFER.
fn format_isize(value: isize, buffer: &mut [u8; 24]) -> &[u8] {
    let mut at = buffer.len();
    let negative = value < 0;
    // isize::MIN negates to itself, so work in unsigned.
    let mut magnitude = value.unsigned_abs();
    loop {
        at -= 1;
        buffer[at] = b'0' + (magnitude % 10) as u8;
        magnitude /= 10;
        if magnitude == 0 {
            break;
        }
    }
    if negative {
        at -= 1;
        buffer[at] = b'-';
    }
    &buffer[at..]
}

/// print_unknown().
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn print_unknown(obj: Lispobj, io: *mut Iochannel) {
    // SAFETY: STREAM is open; the format has one %p.
    unsafe {
        libc::fprintf(out(io), c"unknown object: %p".as_ptr(), obj as *mut c_void);
    }
}

/// brief_otherimm(): a character, the unbound marker, or the widetag's name.
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn brief_otherimm(obj: Lispobj, io: *mut Iochannel) {
    let widetag = header_widetag(obj);
    // SAFETY: per the contract.
    unsafe {
        let stream = out(io);
        // The character's code is whatever is in the rest of the word; the C
        // does not mask it either.
        if widetag == CHARACTER_WIDETAG as usize {
            let character = (obj >> 8) as u32;
            puts_bytes(stream, b"#\\");
            let name: Option<&[u8]> = match character {
                0 => Some(b"Nul"),
                10 => Some(b"Newline"),
                8 => Some(b"Backspace"),
                0o177 => Some(b"Delete"),
                _ => None,
            };
            match name {
                Some(name) => puts_bytes(stream, name),
                None if character < 32 => {
                    libc::fputc(b'^' as c_int, stream);
                    libc::fputc((character + 64) as c_int, stream);
                }
                None if character < 128 => {
                    libc::fputc(character as c_int, stream);
                }
                None => {
                    libc::fprintf(stream, c"U+%X".as_ptr(), character);
                }
            }
        } else if widetag == UNBOUND_MARKER_WIDETAG as usize {
            puts_bytes(stream, b"<unbound marker>");
        } else {
            puts_cstr(stream, widetag_name(widetag as u8));
        }
    }
}

/// print_otherimm(): an immediate, in detail.
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn print_otherimm(obj: Lispobj, io: *mut Iochannel) {
    let widetag = header_widetag(obj);
    // SAFETY: per the contract.
    unsafe {
        let stream = out(io);
        puts_bytes(stream, b", ");
        puts_cstr(stream, widetag_name(widetag as u8));
        match widetag {
            x if x == CHARACTER_WIDETAG as usize => {
                puts_bytes(stream, b": ");
                brief_otherimm(obj, io);
            }
            x if x == SAP_WIDETAG as usize || x == UNBOUND_MARKER_WIDETAG as usize => {}
            _ => {
                libc::fprintf(stream, c": data=%lx".as_ptr(), (obj >> 8) as u64);
            }
        }
    }
}

/// brief_list().
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn brief_list(obj: Lispobj, io: *mut Iochannel) {
    let nil = nil();
    if obj == nil {
        // SAFETY: per the contract.
        unsafe { puts_bytes(out(io), b"NIL") };
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        let stream = out(io);
        libc::fputc(b'(' as c_int, stream);
        let mut obj = obj;
        let mut space = false;
        let mut length = 0;
        while is_list(obj) {
            if space {
                libc::fputc(b' ' as c_int, stream);
            }
            length += 1;
            if length >= MAX_LENGTH {
                puts_bytes(stream, b"...");
                obj = nil;
                break;
            }
            let car: Lispobj = field(native_pointer(obj), OFFSET_CONS__CAR);
            print_obj(ptr::null(), car, io);
            let cdr: Lispobj = field(native_pointer(obj), OFFSET_CONS__CDR);
            obj = cdr;
            space = true;
            if obj == nil {
                break;
            }
        }
        if obj != nil {
            puts_bytes(stream, b" . ");
            print_obj(ptr::null(), obj, io);
        }
        libc::fputc(b')' as c_int, stream);
    }
}

/// print_list().
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn print_list(obj: Lispobj, io: *mut Iochannel) {
    let nil = nil();
    if obj == nil {
        // SAFETY: per the contract.
        unsafe { puts_bytes(out(io), b" (NIL)") };
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        let car: Lispobj = field(native_pointer(obj), OFFSET_CONS__CAR);
        print_obj(c"car: ".as_ptr(), car, io);
        let cdr: Lispobj = field(native_pointer(obj), OFFSET_CONS__CDR);
        print_obj(c"cdr: ".as_ptr(), cdr, io);
    }
}

/// brief_struct(): an instance, named by its layout's classoid.
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn brief_struct(obj: Lispobj, io: *mut Iochannel) {
    // SAFETY: per the contract.
    let stream = unsafe { out(io) };
    // SAFETY: OBJ is an instance.
    let instance = native_pointer(obj);
    // SAFETY: as above.
    let name = unsafe { instance_classoid_name(instance) };
    // SAFETY: as above.
    let layout: Lispobj = unsafe { crate::support::instance_layout(instance as *const u8) };
    if !name.is_null() {
        // SAFETY: NAME is a string.
        let namestring = unsafe { simple_base_stringize(name) };
        // SAFETY: STREAM is open; the format has two directives.
        unsafe {
            libc::fprintf(
                stream,
                c"#<ptr to %lx %s instance>".as_ptr(),
                layout as u64,
                namestring,
            );
            // The C compares the result against the string's data to know
            // whether it malloced it.
            if namestring as usize != (name as usize) + OFFSET_VECTOR__DATA {
                libc::free(namestring.cast());
            }
        }
    } else {
        // SAFETY: STREAM is open.
        unsafe { libc::fprintf(stream, c"#<ptr to %lx instance>".as_ptr(), layout as u64) };
    }
}

/// tagged_slot_p(): is slot SLOT_INDEX of an instance tagged?  A defstruct
/// description knows, when there is one; the layout's bitmap is the fallback,
/// which is why it is only the fallback.
///
/// # Safety
///
/// LAYOUT must point at a layout.
unsafe fn tagged_slot_p(layout: *const Lispobj, slot_index: c_int) -> bool {
    // SAFETY: per the contract.
    let info: Lispobj = unsafe { field(layout, OFFSET_LAYOUT___INFO) };
    if is_instance(info) {
        // SAFETY: INFO is an instance pointer.
        unsafe {
            let description = native_pointer(info);
            let mut slots: Lispobj = field(description, OFFSET_DEFSTRUCT_DESCRIPTION__SLOTS);
            let nil = nil();
            while slots != nil && is_list(slots) {
                let slot: Lispobj = field(native_pointer(slots), OFFSET_CONS__CAR);
                if is_instance(slot) {
                    let bits: Lispobj = field(
                        native_pointer(slot),
                        OFFSET_DEFSTRUCT_SLOT_DESCRIPTION__BITS,
                    );
                    let bits = fixnum_value(bits);
                    if (bits >> (DSD_INDEX_SHIFT as usize)) as c_int == slot_index {
                        return bits & DSD_RAW_TYPE_MASK as isize == 0;
                    }
                }
                slots = field(native_pointer(slots), OFFSET_CONS__CDR);
            }
        }
    }
    // SAFETY: as above.
    unsafe {
        let (bits, nwords) = crate::support::layout_bitmap(layout as *const u8);
        crate::support::bitmap_logbitp(slot_index as usize, bits, nwords)
    }
}

/// print_struct(): an instance, slot by slot.
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn print_struct(obj: Lispobj, io: *mut Iochannel) {
    // SAFETY: per the contract.
    unsafe {
        let instance = native_pointer(obj);
        let layout: Lispobj = crate::support::instance_layout(instance as *const u8);
        print_obj(c"type: ".as_ptr(), layout, io);
        let length = crate::support::instance_length(instance.read());
        let mut slot_index = INSTANCE_DATA_START as c_uint;
        while (slot_index as isize) < length {
            let mut label = [0u8; 16];
            let label = format_slot_label(slot_index, &mut label);
            let value: Lispobj = field(instance, OFFSET_INSTANCE__SLOTS + slot_index as usize * 8);
            if layout != 0 && tagged_slot_p(native_pointer(layout), slot_index as c_int) {
                print_obj(label.as_ptr().cast(), value, io);
            } else {
                let stream = out(io);
                newline(None, stream);
                puts_bytes(stream, b"\n\t    ");
                // The label is NUL-terminated for print_obj; this path writes
                // it with fwrite, so leave the terminator out.
                puts_bytes(stream, &label[..label.len() - 1]);
                libc::fprintf(stream, c"0x%lx [raw]".as_ptr(), value as u64);
            }
            slot_index += 1;
        }
    }
}

/// "slot %d: " into BUFFER, NUL-terminated for print_obj.
fn format_slot_label(index: c_uint, buffer: &mut [u8; 16]) -> &[u8] {
    let prefix = b"slot ";
    buffer[..prefix.len()].copy_from_slice(prefix);
    let mut at = prefix.len();
    let mut digits = [0u8; 10];
    let mut count = 0;
    let mut value = index;
    loop {
        digits[count] = b'0' + (value % 10) as u8;
        value /= 10;
        count += 1;
        if value == 0 {
            break;
        }
    }
    while count > 0 {
        count -= 1;
        buffer[at] = digits[count];
        at += 1;
    }
    buffer[at..at + 2].copy_from_slice(b": ");
    at += 2;
    buffer[at] = 0;
    &buffer[..=at]
}

/// brief_fun_or_otherptr(): a symbol, a string, or an object named by its
/// widetag.
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn brief_fun_or_otherptr(obj: Lispobj, io: *mut Iochannel) {
    // SAFETY: per the contract.
    unsafe {
        let stream = out(io);
        let ptr = native_pointer(obj);
        let header: Lispobj = ptr.read();
        let widetag = header_widetag(header);
        match widetag {
            x if x == SYMBOL_WIDETAG as usize => {
                if symbol_package(ptr) == nil() {
                    puts_bytes(stream, b"#:");
                }
                let name = symbol_name(ptr);
                if !name.is_null() {
                    show_lstring(name, 0, stream);
                }
            }
            x if x == SIMPLE_BASE_STRING_WIDETAG as usize => {
                show_lstring(ptr, 1, stream);
            }
            x if cfg!(has_character_strings)
                && x == crate::genesis::SIMPLE_CHARACTER_STRING_WIDETAG as usize =>
            {
                show_lstring(ptr, 1, stream);
            }
            _ => {
                puts_bytes(stream, b"#<ptr to ");
                brief_otherimm(header, io);
                if widetag == FDEFN_WIDETAG as usize {
                    let name: Lispobj = field(ptr, OFFSET_FDEFN__NAME);
                    if lowtag_of(name) == OTHER_POINTER_LOWTAG as usize
                        && widetag_of(native_pointer(name)) == SYMBOL_WIDETAG as u8
                    {
                        puts_bytes(stream, b" for ");
                        let string = symbol_name(native_pointer(name));
                        if !string.is_null() {
                            safely_show_lstring(string, 0, stream);
                        }
                    }
                }
                libc::fputc(b'>' as c_int, stream);
            }
        }
    }
}

/// print_slots(): print COUNT slots of an object, labelled by the genesis
/// names in SLOTS (NULL meaning "no name").
///
/// # Safety
///
/// PTR must point at the first slot, and have COUNT of them.
unsafe fn print_slots(
    slots: &[&'static CStr],
    count: c_int,
    ptr: *const Lispobj,
    io: *mut Iochannel,
) {
    let mut ptr = ptr;
    let mut remaining = count;
    let mut index = 0;
    while remaining > 0 {
        // SAFETY: per the contract.
        let word: Lispobj = unsafe { ptr.read() };
        match slots.get(index).copied() {
            Some(label) => {
                // A kludge for encoded slots: the boxed size is in the low
                // half of its word.
                let label_bytes = label.to_bytes();
                let word = if cfg!(target_pointer_width = "64") && label_bytes == b"boxed_size: " {
                    word & 0xFFFF_FFFF
                } else {
                    word
                };
                // SAFETY: as above.
                unsafe { print_obj(label.as_ptr(), word, io) };
            }
            // SAFETY: as above.
            None => unsafe { print_obj(c"???: ".as_ptr(), word, io) },
        }
        ptr = unsafe { ptr.add(1) }; // SAFETY: per the enclosing function's contract.
        index += 1;
        remaining -= 1;
    }
}

/// print_fun_or_otherptr(): the big one, a case per widetag.
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn print_fun_or_otherptr(obj: Lispobj, io: *mut Iochannel) {
    // SAFETY: per the contract.
    unsafe {
        let stream = out(io);
        let base = native_pointer(obj);
        if base.is_null() {
            puts_bytes(stream, b" (NULL Pointer)");
            return;
        }
        let header: Lispobj = base.read();
        let widetag = header_widetag(header) as u8;
        let mut count = if sized_widetag_p(widetag) {
            object_size(base) as c_int - 1
        } else {
            0
        };
        // The C bumps the pointer past the header before switching.
        let ptr = base.add(1);

        print_obj(c"header: ".as_ptr(), header, io);
        if !other_immediate_lowtag_p(header) {
            newline_or_return!(io);
            puts_bytes(stream, b"(invalid header object)");
            return;
        }

        match widetag as usize {
            x if x == BIGNUM_WIDETAG as usize => {
                let mut digits = ptr.add(count as usize);
                newline_or_return!(io);
                puts_bytes(stream, b"0x");
                while count > 0 {
                    count -= 1;
                    digits = digits.sub(1);
                    libc::fprintf(
                        stream,
                        if count != 0 { c"%016lx_" } else { c"%016lx" }.as_ptr(),
                        digits.read() as u64,
                    );
                }
            }
            x if x == RATIO_WIDETAG as usize => {
                print_slots(&RATIO_SLOTS, count, ptr, io);
            }
            x if x == COMPLEX_RATIONAL_WIDETAG as usize => {
                print_slots(&COMPLEX_SLOTS, count, ptr, io);
            }
            x if x == SYMBOL_WIDETAG as usize => {
                print_slots(&SYMBOL_SLOTS, count, ptr, io);
                let symbol = base;
                let function = field(symbol, crate::offsets::OFFSET_SYMBOL__FDEFN);
                if function != nil() {
                    print_obj(c"fun: ".as_ptr(), function, io);
                }
                let tlsindex = symbol_tls_index(symbol);
                let thread = sb_current_thread();
                if !thread.is_null() && tlsindex != 0 {
                    let value: Lispobj = *thread.cast::<u8>().add(tlsindex as usize).cast();
                    print_obj(c"tlsval: ".as_ptr(), value, io);
                }
                if cfg!(lisp_feature_compact_symbol) {
                    let pkgid = (symbol_package_id(symbol) as isize) << N_FIXNUM_TAG_BITS;
                    print_obj(c"package_id: ".as_ptr(), pkgid as Lispobj, io);
                }
                if cfg!(lisp_feature_linkage_space) {
                    let index = symbol_linkage_index(symbol);
                    libc::fprintf(
                        stream,
                        c"\nindex: %x linkage_table[index]: %p".as_ptr(),
                        index,
                        linkage_entry(index) as *mut c_void,
                    );
                }
            }
            x if x == DOUBLE_FLOAT_WIDETAG as usize => {
                newline_or_return!(io);
                libc::fprintf(stream, c"%g".as_ptr(), field::<f64>(base, 8));
            }
            x if x == COMPLEX_SINGLE_FLOAT_WIDETAG as usize => {
                newline_or_return!(io);
                libc::fprintf(stream, c"%g".as_ptr(), field::<f32>(base, 8) as f64);
                newline_or_return!(io);
                libc::fprintf(stream, c"%g".as_ptr(), field::<f32>(base, 12) as f64);
            }
            x if x == COMPLEX_DOUBLE_FLOAT_WIDETAG as usize => {
                newline_or_return!(io);
                libc::fprintf(stream, c"%g".as_ptr(), field::<f64>(base, 16));
                newline_or_return!(io);
                libc::fprintf(stream, c"%g".as_ptr(), field::<f64>(base, 24));
            }
            x if x == SIMPLE_BASE_STRING_WIDETAG as usize => {
                newline_or_return!(io);
                show_lstring(base, 1, stream);
            }
            x if cfg!(has_character_strings)
                && x == crate::genesis::SIMPLE_CHARACTER_STRING_WIDETAG as usize =>
            {
                newline_or_return!(io);
                show_lstring(base, 1, stream);
            }
            x if x == SIMPLE_VECTOR_WIDETAG as usize => {
                newline_or_return!(io);
                let length = vector_len(base);
                libc::fprintf(stream, c"length = %ld".as_ptr(), length as i64);
                let mut element = ptr.add(1);
                let mut index = 0;
                let mut remaining = length;
                while remaining > 0 {
                    let mut label = [0u8; 16];
                    let label = format_index_label(index, &mut label);
                    print_obj(label.as_ptr().cast(), element.read(), io);
                    element = element.add(1);
                    index += 1;
                    remaining -= 1;
                }
            }
            x if x == SIMPLE_BIT_VECTOR_WIDETAG as usize => {
                newline_or_return!(io);
                let length = vector_len(base);
                libc::fprintf(stream, c"length = %ld : ".as_ptr(), length as i64);
                let bits_to_print = if length < N_WORD_BYTES as isize * 8 {
                    length
                } else {
                    N_WORD_BYTES as isize * 8
                };
                let mut word = ptr.add(1).read();
                for i in 0..bits_to_print {
                    libc::fputc(if word & 1 != 0 { b'1' } else { b'0' } as c_int, stream);
                    if i % 8 == 7 {
                        libc::fputc(b'_' as c_int, stream);
                    }
                    word >>= 1;
                }
                if bits_to_print < length {
                    puts_bytes(stream, b"...");
                }
                putc_newline(stream);
            }
            x if x == CODE_HEADER_WIDETAG as usize => {
                count = crate::support::code_header_words(base as *const u8) as c_int;
                let n_funs = {
                    let mut n_funs = 0;
                    while !code_fun(base, n_funs).is_null() {
                        n_funs += 1;
                    }
                    n_funs
                };
                for fun_index in 0..n_funs {
                    let fun = code_fun(base, fun_index);
                    let mut label = [0u8; 16];
                    let label = format_fun_label(fun_index, &mut label);
                    print_obj(
                        label.as_ptr().cast(),
                        make_lispobj(fun, FUN_POINTER_LOWTAG as usize),
                        io,
                    );
                }
                print_slots(&CODE_SLOTS, count - 1, ptr, io);
            }
            x if x == SIMPLE_FUN_WIDETAG as usize => {
                let fun = base;
                let code = fun_code(fun);
                print_obj(
                    c"code: ".as_ptr(),
                    make_lispobj(code, OTHER_POINTER_LOWTAG as usize),
                    io,
                );
                print_slots(&SIMPLE_FUN_SLOTS, SIMPLE_FUN_SLOTS.len() as c_int, ptr, io);
                let name = debug_function_name_from_pc(code, fun.add(2).cast());
                print_obj(c"name: ".as_ptr(), name, io);
            }
            x if x == CLOSURE_WIDETAG as usize => {
                print_slots(&CLOSURE_SLOTS, count, ptr, io);
            }
            x if x == FUNCALLABLE_INSTANCE_WIDETAG as usize => {
                print_slots(&FUNCALLABLE_INSTANCE_SLOTS, count, ptr, io);
            }
            x if x == VALUE_CELL_WIDETAG as usize => {
                print_slots(&VALUE_CELL_SLOTS, 1, ptr, io);
            }
            x if x == SAP_WIDETAG as usize => {
                newline_or_return!(io);
                libc::fprintf(stream, c"%p".as_ptr(), ptr.read() as *mut c_void);
            }
            x if x == WEAK_POINTER_WIDETAG as usize => {
                print_slots(&WEAK_POINTER_SLOTS, 1, ptr, io);
            }
            x if x == CHARACTER_WIDETAG as usize || x == UNBOUND_MARKER_WIDETAG as usize => {
                newline_or_return!(io);
                puts_bytes(stream, b"pointer to an immediate?");
            }
            x if x == FDEFN_WIDETAG as usize => {
                print_slots(&FDEFN_SLOTS, count, ptr, io);
            }
            x if x == SIMPLE_ARRAY_UNSIGNED_BYTE_32_WIDETAG as usize => {
                newline_or_return!(io);
                let length = vector_len(base);
                let data = ptr.add(1);
                puts_bytes(stream, b"#(");
                let mut i = 0;
                while i < length {
                    let value: u32 = field(data, i as usize * 4);
                    // The C passes a uint32_t to "%d", which prints it as a
                    // signed value; keep that.
                    libc::fprintf(
                        stream,
                        if i > 0 { c" %d" } else { c"%d" }.as_ptr(),
                        value as i32,
                    );
                    if i == 255 && length > 256 {
                        puts_bytes(stream, b" ...");
                        break;
                    }
                    i += 1;
                }
                libc::fputc(b')' as c_int, stream);
            }
            _ => {
                newline_or_return!(io);
                if crate::support::specialized_vector_widetag_p(widetag) {
                    libc::fprintf(
                        stream,
                        c"length = %ld".as_ptr(),
                        vector_len(base) as i64,
                    );
                } else {
                    puts_bytes(stream, b"Unknown header object?");
                }
            }
        }
    }
}

/// Put a newline in.
///
/// # Safety
///
/// STREAM must be open.
unsafe fn putc_newline(stream: *mut libc::FILE) {
    // SAFETY: per the contract.
    unsafe { libc::fputc(b'\n' as c_int, stream) };
}

/// "%d: " into BUFFER, NUL-terminated for print_obj.
fn format_index_label(index: c_int, buffer: &mut [u8; 16]) -> &[u8] {
    let mut at = 0;
    let mut digits = [0u8; 10];
    let mut count = 0;
    let mut value = index.unsigned_abs();
    loop {
        digits[count] = b'0' + (value % 10) as u8;
        value /= 10;
        count += 1;
        if value == 0 {
            break;
        }
    }
    if index < 0 {
        buffer[at] = b'-';
        at += 1;
    }
    while count > 0 {
        count -= 1;
        buffer[at] = digits[count];
        at += 1;
    }
    buffer[at..at + 2].copy_from_slice(b": ");
    at += 2;
    buffer[at] = 0;
    &buffer[..=at]
}

/// "f[%d]: " into BUFFER, NUL-terminated for print_obj.
fn format_fun_label(index: c_int, buffer: &mut [u8; 16]) -> &[u8] {
    buffer[0] = b'f';
    buffer[1] = b'[';
    let mut at = 2;
    let mut digits = [0u8; 10];
    let mut count = 0;
    let mut value = index.unsigned_abs();
    loop {
        digits[count] = b'0' + (value % 10) as u8;
        value /= 10;
        count += 1;
        if value == 0 {
            break;
        }
    }
    while count > 0 {
        count -= 1;
        buffer[at] = digits[count];
        at += 1;
    }
    buffer[at..at + 3].copy_from_slice(b"]: ");
    at += 3;
    buffer[at] = 0;
    &buffer[..=at]
}

/// print_obj(): print one object, or name it briefly if it is too deep.
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn print_obj(prefix: *const c_char, obj: Lispobj, io: *mut Iochannel) {
    // SAFETY: these are the printer's statics; the monitor is one thread.
    let mut var = unsafe { lookup_by_obj(obj) };
    let verbose = unsafe { CUR_DEPTH < BRIEF_DEPTH };
    // SAFETY: per the contract.
    if !unsafe { continue_p(verbose, io) } {
        return;
    }
    // SAFETY: per the enclosing function's contract.
    unsafe {
        if !var.is_null() && var_clock(var) == CUR_CLOCK {
            DONT_DESCEND = true;
        }
        if var.is_null() && is_lisp_pointer(obj) {
            var = define_var(ptr::null_mut(), obj, false);
        }
        if !var.is_null() {
            var_setclock(var, CUR_CLOCK);
        }
    }
    let lowtag = lowtag_of(obj);
    let printer = printer_for(lowtag);
    // SAFETY: per the contract.
    unsafe {
        let stream = out(io);
        CUR_DEPTH += 1;
        if verbose {
            if !var.is_null() {
                let mut buffer = [0u8; 256];
                let name = var_name(var);
                let label = format_var_label(name, &mut buffer);
                newline(Some(label), stream);
            } else {
                newline(None, stream);
            }
            libc::fprintf(
                stream,
                c"%s0x%08lx: ".as_ptr(),
                if prefix.is_null() { c"".as_ptr() } else { prefix },
                obj as u64,
            );
            if CUR_DEPTH < BRIEF_DEPTH {
                puts_cstr(stream, lowtag_name(lowtag));
                if obj == crate::support::lisp_t() {
                    puts_bytes(stream, b" (T)");
                }
            }
        } else if DONT_DESCEND && !var.is_null() {
            puts_bytes(stream, b"$");
            puts_cstr(stream, CStr::from_ptr(var_name(var)));
        } else if !var.is_null() {
            puts_bytes(stream, b"$");
            puts_cstr(stream, CStr::from_ptr(var_name(var)));
            puts_bytes(stream, b"=");
        }

        // The two tables differ only in which printer they name, so the
        // choice collapses to verbose or brief.  When the object is printed
        // briefly the C leaves its function pointer unset if the object is
        // one it must not descend into, and then prints nothing more; that
        // check is in the brief branch only.
        let descend = verbose && CUR_DEPTH < BRIEF_DEPTH;
        let brief_prints_nothing = !verbose && DONT_DESCEND && !var.is_null();
        if !brief_prints_nothing {
            if is_lisp_pointer(obj) && !gc_managed_addr_p(obj) {
                puts_bytes(stream, b"(bad-address)");
            } else {
                dispatch(printer, descend, obj, io);
            }
        }
        CUR_DEPTH -= 1;
        DONT_DESCEND = false;
    }
}

/// Call the printer for PRINTER, verbose or brief.
///
/// # Safety
///
/// IO must be a live channel.
unsafe fn dispatch(printer: Printer, verbose: bool, obj: Lispobj, io: *mut Iochannel) {
    // SAFETY: per the contract; all of these take a live channel.
    unsafe {
        match (printer, verbose) {
            (Printer::Fixnum, true) => print_fixnum(obj, io),
            (Printer::Fixnum, false) => brief_fixnum(obj, io),
            (Printer::OtherImm, true) => print_otherimm(obj, io),
            (Printer::OtherImm, false) => brief_otherimm(obj, io),
            (Printer::Struct, true) => print_struct(obj, io),
            (Printer::Struct, false) => brief_struct(obj, io),
            (Printer::List, true) => print_list(obj, io),
            (Printer::List, false) => brief_list(obj, io),
            (Printer::FunOrOtherPtr, true) => print_fun_or_otherptr(obj, io),
            (Printer::FunOrOtherPtr, false) => brief_fun_or_otherptr(obj, io),
        }
    }
}

/// "$<name>=" into BUFFER, NUL-terminated.
fn format_var_label(name: *mut c_char, buffer: &mut [u8; 256]) -> &CStr {
    buffer[0] = b'$';
    let mut at = 1;
    if !name.is_null() {
        // SAFETY: NAME is a NUL-terminated string from the variable table.
        let bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
        let room = buffer.len() - 3;
        let length = bytes.len().min(room);
        buffer[at..at + length].copy_from_slice(&bytes[..length]);
        at += length;
    }
    buffer[at] = b'=';
    at += 1;
    buffer[at] = 0;
    // SAFETY: BUFFER is NUL-terminated at AT.
    unsafe { CStr::from_bytes_with_nul_unchecked(&buffer[..=at]) }
}

/// reset_printer(): start a new object with a fresh clock, which is how
/// shared structure is recognised within one object.
#[unsafe(no_mangle)]
pub extern "C" fn reset_printer() {
    // SAFETY: the printer's statics; the monitor is one thread.
    unsafe {
        CUR_CLOCK += 1;
        CUR_LINES = 0;
        DONT_DESCEND = false;
    }
}

/// print_to_iochan(): print OBJ to IO, and put a newline after it.
///
/// # Safety
///
/// IO must be a live channel.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn print_to_iochan(obj: Lispobj, io: *mut Iochannel) {
    debug_assert!(!io.is_null(), "io must be non-null");
    // SAFETY: the printer's statics; the monitor is one thread.
    unsafe {
        SKIP_NEWLINE = true;
        CUR_DEPTH = 0;
        MAX_DEPTH = 5;
        MAX_LINES = 20;
        // The "More?" abort unwinds to here.  This is the one place that
        // depends on setjmp/longjmp: the frames between here and continue_p
        // own no values that need dropping.
        if setjmp(&raw mut PRINT_JMP_BUF as *mut c_void) == 0 {
            print_obj(ptr::null(), obj, io);
        }
        libc::fputc(b'\n' as c_int, out(io));
    }
}

/// print(): the entry point meant to be called from Lisp, printing to
/// stdout.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn print(obj: Lispobj) {
    // SAFETY: the standard streams are open for the life of the process.
    let mut io = Iochannel {
        out: unsafe { sb_stdout() },
        input: unsafe { sb_stdin() }, // SAFETY: per the enclosing function's contract.
    };
    // SAFETY: IO is initialized.
    unsafe { print_to_iochan(obj, &mut io) };
}

/// brief_print(): print OBJ without descending.
///
/// # Safety
///
/// IO must be a live channel.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn brief_print(obj: Lispobj, io: *mut Iochannel) {
    debug_assert!(!io.is_null(), "io must be non-null");
    // SAFETY: the printer's statics; the monitor is one thread.
    unsafe {
        SKIP_NEWLINE = true;
        CUR_DEPTH = 0;
        MAX_DEPTH = 1;
        MAX_LINES = 5000;
        CUR_LINES = 0;
        print_obj(ptr::null(), obj, io);
        libc::fputc(b'\n' as c_int, out(io));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dispatch_table_matches_genesis() {
        // genesis/print.inc's print_fns and brief_fns, transcribed: even
        // lowtags are fixnums, 1/5/9/13 are the other immediates, and the
        // pointer lowtags are 3 instance, 7 list, 11 and 15 pointer.
        use Printer::*;
        let expected = [
            Fixnum, OtherImm, Fixnum, Struct, Fixnum, OtherImm, Fixnum, List,
            Fixnum, OtherImm, Fixnum, FunOrOtherPtr, Fixnum, OtherImm, Fixnum, FunOrOtherPtr,
        ];
        for (lowtag, printer) in expected.iter().enumerate() {
            assert_eq!(printer_for(lowtag), *printer, "lowtag {lowtag}");
        }
        // The names the printer prints for those lowtags are genesis's too.
        assert_eq!(LOWTAG_NAMES.len(), 16);
        assert_eq!(LOWTAG_NAMES[7].to_bytes(), b"list pointer");
        assert_eq!(WIDETAG_NAMES[11].to_bytes(), b"symbol");
    }

    #[test]
    fn hex_escapes_match_printf() {
        let mut buffer = [0u8; 12];
        assert_eq!(format_hex_escape(0x7f, &mut buffer), b"\\x7F");
        assert_eq!(format_hex_escape(0x100, &mut buffer), b"\\u0100");
        assert_eq!(format_hex_escape(0x1_f600, &mut buffer), b"\\U0001F600");
    }

    #[test]
    fn the_widetag_report_pads_to_two_digits() {
        let mut buffer = [0u8; 20];
        assert_eq!(format_widetag_report(0x29, &mut buffer), b"#<[widetag=29]>");
        assert_eq!(format_widetag_report(0x05, &mut buffer), b"#<[widetag=05]>");
    }

    #[test]
    fn integers_print_as_printf_would() {
        let mut buffer = [0u8; 24];
        assert_eq!(format_isize(0, &mut buffer), b"0");
        assert_eq!(format_isize(42, &mut buffer), b"42");
        assert_eq!(format_isize(-42, &mut buffer), b"-42");
        // The two extremes, which are where a naive implementation wraps.
        assert_eq!(
            format_isize(isize::MAX, &mut buffer),
            b"9223372036854775807"
        );
        assert_eq!(
            format_isize(isize::MIN, &mut buffer),
            b"-9223372036854775808"
        );
    }

    #[test]
    fn slot_labels_grow_with_the_index() {
        let mut buffer = [0u8; 16];
        assert_eq!(format_slot_label(0, &mut buffer), b"slot 0: \0");
        assert_eq!(format_slot_label(9, &mut buffer), b"slot 9: \0");
        assert_eq!(format_slot_label(10, &mut buffer), b"slot 10: \0");
        assert_eq!(format_slot_label(1234, &mut buffer), b"slot 1234: \0");
    }

    #[test]
    fn index_labels_count_up() {
        let mut buffer = [0u8; 16];
        assert_eq!(format_index_label(0, &mut buffer), b"0: \0");
        assert_eq!(format_index_label(29, &mut buffer), b"29: \0");
        assert_eq!(format_index_label(1000, &mut buffer), b"1000: \0");
    }

    #[test]
    fn fun_labels_count_up() {
        let mut buffer = [0u8; 16];
        assert_eq!(format_fun_label(0, &mut buffer), b"f[0]: \0");
        assert_eq!(format_fun_label(12, &mut buffer), b"f[12]: \0");
    }

    #[test]
    fn variable_labels_are_dollar_name_equals() {
        let mut buffer = [0u8; 256];
        assert_eq!(format_var_label(c"3".as_ptr().cast_mut(), &mut buffer).to_bytes(), b"$3=");
        assert_eq!(format_var_label(ptr::null_mut(), &mut buffer).to_bytes(), b"$=");
        // A name longer than the buffer is truncated rather than overrunning
        // it, which is what the C's sprintf would have done the other way.
        let mut long = [b'x'; 300];
        long[299] = 0;
        let label = format_var_label(long.as_mut_ptr().cast(), &mut buffer);
        assert_eq!(label.to_bytes().len(), 256 - 2 + 1, "truncated to the buffer");
        assert!(label.to_bytes().starts_with(b"$xxx"));
        assert!(label.to_bytes().ends_with(b"="));
    }

    #[test]
    fn the_tag_predicates_agree_with_the_lowtags() {
        // The four pointer lowtags, and a fixnum.
        assert_eq!(lowtag_of((LIST_POINTER_LOWTAG as Lispobj) | 0x1000), LIST_POINTER_LOWTAG as usize);
        assert!(is_list((LIST_POINTER_LOWTAG as Lispobj) | 0x1000));
        assert!(!is_list((INSTANCE_POINTER_LOWTAG as Lispobj) | 0x1000));
        assert!(is_instance((INSTANCE_POINTER_LOWTAG as Lispobj) | 0x1000));
        assert!(is_other_pointer((OTHER_POINTER_LOWTAG as Lispobj) | 0x1000));
        assert!(is_lisp_pointer((FUN_POINTER_LOWTAG as Lispobj) | 0x1000));
        assert!(!is_lisp_pointer(42));
        assert!(fixnump(42));
        assert!(!fixnump(43));
        assert_eq!(fixnum_value(42), 42 / (1 << N_FIXNUM_TAG_BITS) as isize);
        assert_eq!(native_pointer(0x1000 | LIST_POINTER_LOWTAG as Lispobj) as usize, 0x1000);
        assert_eq!(make_lispobj(0x1000 as *const Lispobj, LIST_POINTER_LOWTAG as usize), 0x1000 | LIST_POINTER_LOWTAG as Lispobj);
        // The other-immediate lowtags are the odd tags that are not a
        // pointer tag; the header word of an object is one of them.
        assert!(other_immediate_lowtag_p(header_of(SYMBOL_WIDETAG, 1)));
        assert!(!other_immediate_lowtag_p(42));
    }

    /// A header word with WIDETAG and PAYLOAD, the way a heap object starts.
    fn header_of(widetag: u32, payload: u64) -> Lispobj {
        ((payload as Lispobj) << 8) | widetag as Lispobj
    }

    #[test]
    fn headers_and_lengths_are_read_from_an_object() {
        // A fake simple-vector: header, then a length fixnum, then data.
        let mut object = [0 as Lispobj; 4];
        object[0] = header_of(SIMPLE_VECTOR_WIDETAG, 0);
        object[1] = (3 as Lispobj) << N_FIXNUM_TAG_BITS;
        object[2] = 1 << N_FIXNUM_TAG_BITS;
        object[3] = 2 << N_FIXNUM_TAG_BITS;
        // SAFETY: OBJECT is a live array.
        unsafe {
            assert_eq!(widetag_of(object.as_ptr()), SIMPLE_VECTOR_WIDETAG as u8);
            assert_eq!(vector_len(object.as_ptr()), 3);
            assert_eq!(field::<Lispobj>(object.as_ptr(), OFFSET_VECTOR__DATA), object[2]);
            assert_eq!(
                field::<Lispobj>(object.as_ptr(), OFFSET_VECTOR__DATA + 8),
                object[3]
            );
        }
    }

    #[test]
    fn a_forwarding_pointer_is_recognised() {
        // A moved object: the first byte of where it was says so, and the
        // word after it is where it went.
        let mut object = [0 as Lispobj; 2];
        object[0] = 1;
        object[1] = 0x1234;
        // An object that has not moved starts with a widetag instead.
        let mut unmoved = [0 as Lispobj; 2];
        unmoved[0] = header_of(SIMPLE_VECTOR_WIDETAG, 0);
        // SAFETY: both are live arrays.
        unsafe {
            assert!(forwarding_pointer_p(object.as_ptr()));
            assert_eq!(forwarding_pointer_value(object.as_ptr()), 0x1234);
            assert!(!forwarding_pointer_p(unmoved.as_ptr()));
        }
        // follow_fp takes a lispobj and casts it back to a pointer, which
        // Miri rejects without -Zmiri-permissive-provenance; the ldb test
        // exercises it against a real heap.
        let _ = follow_fp as unsafe fn(Lispobj) -> Lispobj;
    }

    #[test]
    fn the_slot_names_are_genesis_s() {
        assert_eq!(SYMBOL_SLOTS.len(), 5);
        assert_eq!(SYMBOL_SLOTS[0].to_bytes(), b"hash: ");
        assert_eq!(SYMBOL_SLOTS[4].to_bytes(), b"name: ");
        assert_eq!(CODE_SLOTS.len(), 3);
        assert_eq!(CODE_SLOTS[0].to_bytes(), b"boxed_size: ");
        assert_eq!(SIMPLE_FUN_SLOTS.len(), 1);
        assert_eq!(WIDETAG_NAMES[SIMPLE_VECTOR_WIDETAG as usize >> 2].to_bytes(), b"simple-vec");
    }

    #[test]
    fn the_flag_table_covers_the_whole_struct() {
        // dyndebug_init asserts this at runtime; the test keeps the two in
        // step without needing a runtime.
        assert_eq!(
            FLAGS.len() * core::mem::size_of::<c_int>(),
            SIZEOF_DYNDEBUG_CONFIG
        );
        assert_eq!(FLAGS[0].name, b"gencgc_verbose");
        assert_eq!(FLAGS[N_OUTPUT_FLAGS].name, b"backtrace_when_lost");
    }
}
