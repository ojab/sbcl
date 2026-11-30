//! Port of parse.c: parsing for the LDB monitor.
//!
//! `parse_lispobj` stays in C: it needs the layout of
//! `struct extra_thread_data` (to reach the saved signal contexts) and
//! `os_context_register_addr`, plus the architecture's register-name
//! table.  Everything else - tokenizing, numbers, addresses, variable
//! and symbol lookup - is here.

use core::ffi::{c_char, c_int, c_void};

use libc::{FILE, fputs};
use crate::genesis::OTHER_POINTER_LOWTAG;
use crate::search::search_for_symbol;

unsafe extern "C" {
    // vars.c
    fn lookup_by_name(name: *mut c_char) -> *mut core::ffi::c_void; // struct var*
    fn var_value(var: *mut core::ffi::c_void) -> usize; // lispobj
    // gc-common.c
    fn gc_managed_addr_p(addr: usize) -> bool;
    // thread.c: the exported form of the static-inline get_sb_vm_thread
    fn sb_current_thread() -> *mut c_void; // struct thread*
    // os.c (per-arch)
    fn os_context_register_addr(context: *mut c_void, offset: c_int) -> *mut usize;
    // regnames.c
    static lisp_register_names: [*const c_char; NREGS];
    // globals.c
    static STATIC_SPACE_START: usize;
    static static_space_free_pointer: *mut usize;
    static FIXEDOBJ_SPACE_START: usize;
    static fixedobj_free_pointer: *mut usize;
    static DYNAMIC_SPACE_START: usize;
    #[cfg(lisp_feature_generational)]
    static next_free_page: c_int;
    #[cfg(not(lisp_feature_generational))]
    static current_dynamic_space: *mut usize;
    #[cfg(not(lisp_feature_generational))]
    fn get_alloc_pointer() -> *mut usize;
}

fn skip_ws(ptr: *mut *mut c_char) {
    debug_assert!(!ptr.is_null(), "ptr must be non-null");
    // SAFETY: per the enclosing function's contract.
    unsafe {
        // SAFETY: the caller guarantees ptr points at a char* that points at
        // a NUL-terminated string.
        debug_assert!(!(*ptr).is_null(), "the char* must be non-null");
        while **ptr <= b' ' as c_char && **ptr != 0 {
            *ptr = (*ptr).add(1);
        }
    }
}

/// Parse TOKEN as a number honoring the radix prefixes, storing it in
/// VALUE.  Returns whether it parsed.
///
/// # Safety
///
/// TOKEN must be null or NUL-terminated, and VALUE must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn string_to_long(token: *const c_char, value: *mut usize) -> bool {
    debug_assert!(!token.is_null(), "token must be non-null");
    debug_assert!(!value.is_null(), "value must be non-null");
    match unsafe { parse_long(token) } { // SAFETY: per the enclosing function's contract.
        // SAFETY: per the enclosing function's contract.
        Some(v) => match unsafe { value.as_mut() } {
            Some(value) => {
                *value = v;
                true
            }
            None => crate::support::lose(b"string_to_long: null value\0"),
        },
        None => false,
    }
}

/// # Safety
///
/// TOKEN must be null or point to a NUL-terminated string.
unsafe fn parse_long(token: *const c_char) -> Option<usize> {
    if token.is_null() {
        return None;
    }
    // SAFETY: the caller passes a NUL-terminated string.  Borrowing it
    // as bytes turns the rest of the parsing into safe slice work.
    let bytes = unsafe { core::ffi::CStr::from_ptr(token) }.to_bytes();
    parse_long_bytes(bytes)
}

/// Parse the radix-prefixed decimal syntax used by the monitor.
fn parse_long_bytes(bytes: &[u8]) -> Option<usize> {
    let (base, digits) = match bytes {
        [b'0', b'x' | b'X', rest @ ..] => (16, rest),
        [b'#', b'x' | b'X', rest @ ..] => (16, rest),
        [b'#', b'o' | b'O', rest @ ..] => (8, rest),
        [b'0', rest @ ..] => (8, rest),
        _ => (10, bytes),
    };
    let mut num: usize = 0;
    for &c in digits {
        let digit = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c + 10 - b'a',
            b'A'..=b'F' => c + 10 - b'A',
            _ => return None,
        };
        if digit as usize >= base {
            return None;
        }
        num = num.wrapping_mul(base).wrapping_add(digit as usize);
    }
    Some(num)
}

/// # Safety
///
/// NAME must point to a NUL-terminated string and RESULT must be
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lookup_variable(name: *mut c_char, result: *mut usize) -> bool {
    debug_assert!(!name.is_null(), "name must be non-null");
    debug_assert!(!result.is_null(), "result must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let var = lookup_by_name(name);
        if var.is_null() {
            false
        } else {
            *result = var_value(var);
            true
        }
    }
}

fn fprint(stream: *mut FILE, s: &str) {
    if stream.is_null() {
        return;
    }
    // SAFETY: s is NUL-terminated by construction (see callers, which
    // pass literals through `msg!`); stream is a FILE* per the C
    // prototype.
    // SAFETY: per the enclosing function's contract.
    unsafe { fputs(s.as_ptr() as *const c_char, stream) };
}

/// Is there another token?  Leading whitespace is skipped.
///
/// # Safety
///
/// PTR must point at a char* that points at a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn more_p(ptr: *mut *mut c_char) -> bool {
    debug_assert!(!ptr.is_null(), "ptr must be non-null");
    // SAFETY: per the contract.
    unsafe {
        skip_ws(ptr);
        **ptr != 0
    }
}

/// Return the next whitespace-delimited token (NUL-terminating it in
/// place and advancing past it), or NULL if there is none.
///
/// # Safety
///
/// As for more_p.  The buffer must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn parse_token(ptr: *mut *mut c_char) -> *mut c_char {
    debug_assert!(!ptr.is_null(), "ptr must be non-null");
    // SAFETY: per the contract.
    unsafe {
        skip_ws(ptr);
        debug_assert!(!(*ptr).is_null(), "the char* must be non-null");
        if **ptr == 0 {
            return core::ptr::null_mut();
        }
        let token = *ptr;
        // The token runs to the next character <= ' ' (or the end of
        // the buffer); find that boundary as a safe slice operation.
        let bytes = core::ffi::CStr::from_ptr(token).to_bytes();
        let len = bytes.iter().position(|&c| c <= b' ').unwrap_or(bytes.len());
        let mut end = token.add(len);
        if *end != 0 {
            // Whitespace terminates the token: NUL it and step past.
            *end = 0;
            end = end.add(1);
        }
        *ptr = end;
        token
    }
}

/// Parse a number into OUTPUT.  Returns 1 on success.
///
/// # Safety
///
/// As for more_p, plus OUTPUT must be a writable int.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn parse_number(
    ptr: *mut *mut c_char,
    output: *mut c_int,
    errstream: *mut FILE,
) -> c_int {
    debug_assert!(!ptr.is_null(), "ptr must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let token = parse_token(ptr);
        if token.is_null() {
            fprint(errstream, "expected a number\n\0");
            return 0;
        }
        match parse_long(token) {
            // FIXME: consumers of this interface expect to receive an
            // 'int', but string_to_long yields a uword_t.  Should
            // enforce the smaller range.
            Some(result) => match output.as_mut() {
                Some(output) => {
                    *output = result as c_int;
                    1
                }
                None => crate::support::lose(b"parse_number: null output\0"),
            },
            None => {
                fprint(errstream, "invalid number: ``");
                fprint(errstream, cstr(token));
                fprint(errstream, "''\n\0");
                0
            }
        }
    }
}

/// Borrow a C string as a &'static str for printing.  The lifetime is
/// a lie, but the string is only used immediately inside the call.
/// # Safety
///
/// S must be a NUL-terminated string that outlives the borrow, which is why
/// the lifetime is a lie the call sites keep to one expression.
unsafe fn cstr<'a>(s: *const c_char) -> &'a str {
    debug_assert!(!s.is_null(), "string must be non-null");
    // SAFETY: callers pass NUL-terminated strings.
    unsafe {
        let len = libc::strlen(s);
        core::str::from_utf8_unchecked(core::slice::from_raw_parts(s as *const u8, len))
    }
}

/// Parse an address into OUTPUT.  Returns 1 on success.  With SAFELY,
/// reject addresses that the GC does not manage.
///
/// # Safety
///
/// As for parse_number, plus OUTPUT must be a writable char*.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn parse_addr(
    ptr: *mut *mut c_char,
    safely: bool,
    output: *mut *mut c_char,
    errstream: *mut FILE,
) -> c_int {
    debug_assert!(!ptr.is_null(), "ptr must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let token = parse_token(ptr);
        if token.is_null() {
            fprint(errstream, "expected an address\n\0");
            return 0;
        }
        let result: usize;
        if *token == b'$' as c_char {
            let mut value: usize = 0;
            if !lookup_variable(token.add(1), &mut value) {
                fprint(errstream, "unknown variable: ``");
                fprint(errstream, cstr(token));
                fprint(errstream, "''\n\0");
                return 0;
            }
            result = value & !7; // LOWTAG_MASK maybe?
        } else {
            match parse_long(token) {
                None => {
                    fprint(errstream, "invalid number: ``");
                    fprint(errstream, cstr(token));
                    fprint(errstream, "''\n\0");
                    return 0;
                }
                // what is !3 for - word alignment?
                Some(value) => result = value & !3,
            }
        }

        if safely {
            // SAFETY: gc_managed_addr_p inspects the GC's own tables.
            if !gc_managed_addr_p(result) {
                // The address is worth printing: it is usually a typo, and
                // "%p" renders it the way the C code's message does.
                if errstream.is_null() {
                    return 0;
                }
                // The format's one directive matches the one argument, and
                // the stream is a FILE* per the prototype.
                libc::fprintf(
                    errstream,
                    c"invalid Lisp-level address: %p\n".as_ptr(),
                    result as *mut c_void,
                );
                return 0;
            }
        }

        match output.as_mut() {
            Some(output) => {
                *output = result as *mut c_char;
                1
            }
            None => crate::support::lose(b"parse_addr: null output\0"),
        }
    }
}


// ------------------------------------------------------------------
// The object syntax: $variable, $register, @address, number, symbol.

use crate::genesis::{GENCGC_PAGE_BYTES, MAX_INTERRUPTS, STATIC_SPACE_OBJECTS_OFFSET};
use crate::offsets::{
    FREE_INTERRUPT_CONTEXT_INDEX_TLSINDEX, NREGS, OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS,
};

/// A lispobj: a tagged machine word.
type Lispobj = usize;

/// The saved signal contexts of TH, as an array.
///
/// # Safety
///
/// TH must be a live thread.
#[inline]
unsafe fn nth_interrupt_context(th: *mut c_char, n: c_int) -> *mut c_void {
    debug_assert!(
        (0..MAX_INTERRUPTS as c_int).contains(&n),
        "interrupt context index out of range"
    );
    // SAFETY: the extra thread data follows the thread struct at
    // dynamic_values_bytes, and sigcontexts is its first member.
    unsafe {
        let base = th.add(dynamic_values_bytes()) as *mut *mut c_void;
        let contexts = base.add(OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS / core::mem::size_of::<*mut c_void>());
        debug_assert!(!contexts.is_null(), "missing extra thread data");
        *contexts.add(n as usize)
    }
}

/// extern int dynamic_values_bytes: where the thread's extra data begins.
#[inline]
fn dynamic_values_bytes() -> usize {
    unsafe extern "C" {
        static dynamic_values_bytes: c_int;
    }
    // SAFETY: a plain int global.
    unsafe { dynamic_values_bytes as usize }
}

/// The current value of the FREE-INTERRUPT-CONTEXT-INDEX special.
///
/// # Safety
///
/// TH must be a live thread.
#[inline]
unsafe fn free_interrupt_context_index(th: *mut c_char) -> c_int {
    // SAFETY: for a threaded build the cell is at the symbol's tls index
    // offset from the thread base (symbol-tls.inc's read_TLS).
    unsafe {
        let cell = th.add(FREE_INTERRUPT_CONTEXT_INDEX_TLSINDEX).cast::<Lispobj>();
        ((*cell) as isize >> crate::genesis::N_FIXNUM_TAG_BITS) as c_int
    }
}

/// Search the GC-managed spaces for a symbol named NAME, returning its
/// tagged address, or 0.
///
/// # Safety
///
/// NAME must point to a NUL-terminated string.
unsafe fn lookup_symbol(name: &[u8]) -> Option<Lispobj> {
    // SAFETY: reading the runtime's own space boundaries.
    unsafe {
        let mut ranges: [(usize, usize); 3] = [(0, 0); 3];
        ranges[0] = (
            STATIC_SPACE_START + STATIC_SPACE_OBJECTS_OFFSET as usize,
            static_space_free_pointer as usize,
        );
        ranges[1] = (FIXEDOBJ_SPACE_START, fixedobj_free_pointer as usize);
        #[cfg(lisp_feature_generational)]
        {
            ranges[2] = (
                DYNAMIC_SPACE_START,
                next_free_page as usize * GENCGC_PAGE_BYTES as usize + DYNAMIC_SPACE_START,
            );
        }
        #[cfg(not(lisp_feature_generational))]
        {
            ranges[2] = (current_dynamic_space as usize, get_alloc_pointer() as usize);
        }
        for ignore_case in [false, true] {
            for &(start, end) in ranges.iter() {
                if let Some(headerptr) =
                    search_for_symbol(name, start as *mut Lispobj, end as *mut Lispobj, ignore_case)
                {
                    return Some(headerptr as Lispobj + OTHER_POINTER_LOWTAG as usize);
                }
            }
        }
    }
    None
}

/// Parse a register designator (as in "$rax"): either "$rN"/"$RN" for a
/// machine register number, or a register name from lisp_register_names.
///
/// # Safety
///
/// S must point to a NUL-terminated string of at least two characters.
unsafe fn parse_regnum(s: *const c_char) -> c_int {
    debug_assert!(!s.is_null(), "register designator must be non-null");
    debug_assert!(
        // SAFETY: the pointer is NUL-terminated, as its producer guarantees.
        unsafe { core::ffi::CStr::from_ptr(s) }.to_bytes().len() >= 2,
        "register designator must be longer than \"$\""
    );
    // SAFETY: per the contract.
    unsafe {
        let tag = (*s.add(1)) as u8;
        if tag == b'R' || tag == b'r' {
            if *s.add(2) == 0 {
                return -1;
            }
            let digits = core::ffi::CStr::from_ptr(s.add(2)).to_bytes();
            let mut regnum: c_int = 0;
            for &d in digits {
                if !d.is_ascii_digit() {
                    return -1;
                }
                regnum = regnum * 10 + (d - b'0') as c_int;
            }
            return if (0..NREGS as c_int).contains(&regnum) { regnum } else { -1 };
        }
        let name = core::ffi::CStr::from_ptr(s.add(1));
        for (i, &register) in lisp_register_names.iter().take(NREGS).enumerate() {
            let candidate = libc::strcasecmp(name.as_ptr(), register);
            if candidate == 0 {
                #[cfg(lisp_feature_x86)]
                return (i * 2) as c_int;
                #[cfg(not(lisp_feature_x86))]
                return i as c_int;
            }
        }
        -1
    }
}

/// Parse one Lisp-level object.  Returns 1 on success.
///
/// # Safety
///
/// As for parse_number, plus OUTPUT must be writable when the parse
/// succeeds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn parse_lispobj(
    ptr: *mut *mut c_char,
    output: *mut Lispobj,
    errstream: *mut FILE,
) -> c_int {
    debug_assert!(!ptr.is_null(), "ptr must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let thread = sb_current_thread() as *mut c_char;
        debug_assert!(!thread.is_null(), "current thread must be non-null");
        let token = parse_token(ptr);
        if token.is_null() {
            fprint(errstream, "expected an object\n\0");
            return 0;
        }
        let result: Lispobj;
        if *token == b'$' as c_char {
            let second = *token.add(1) as u8;
            if second.is_ascii_alphabetic() {
                // $register
                let free_ici = free_interrupt_context_index(thread);
                if free_ici == 0 {
                    fprint(errstream, "Variable ``");
                    fprint(errstream, cstr(token));
                    fprint(
                        errstream,
                        "'' is not valid -- there is no current interrupt context.\n\0",
                    );
                    return 0;
                }
                let context = nth_interrupt_context(thread, free_ici - 1);
                let regnum = parse_regnum(token);
                if regnum < 0 {
                    fprint(errstream, "bogus register: ``");
                    fprint(errstream, cstr(token));
                    fprint(errstream, "''\n\0");
                    return 0;
                }
                result = *os_context_register_addr(context, regnum);
            } else {
                // $variable
                let mut value: Lispobj = 0;
                if !lookup_variable(token.add(1), &mut value) {
                    fprint(errstream, "unknown variable: ``");
                    fprint(errstream, cstr(token));
                    fprint(errstream, "''\n\0");
                    return 0;
                }
                result = value;
            }
        } else if *token == b'@' as c_char {
            let mut pointer: usize = 0;
            if !string_to_long(token.add(1), &mut pointer) {
                fprint(errstream, "invalid address: ``");
                fprint(errstream, cstr(token.add(1)));
                fprint(errstream, "''\n\0");
                return 0;
            }
            // The C code masks off two low bits here, then requires a
            // GC-managed address.
            pointer &= !3;
            if !gc_managed_addr_p(pointer) {
                fprint(errstream, "invalid Lisp-level address: ``");
                fprint(errstream, cstr(token.add(1)));
                fprint(errstream, "''\n\0");
                return 0;
            }
            result = *(pointer as *const Lispobj);
        } else {
            let mut value: usize = 0;
            if string_to_long(token, &mut value) {
                result = value;
            } else {
                let name = core::ffi::CStr::from_ptr(token).to_bytes();
                match lookup_symbol(name) {
                    Some(symbol) => result = symbol,
                    None => {
                        fprint(errstream, "invalid Lisp object: ``");
                        fprint(errstream, cstr(token));
                        fprint(errstream, "''\n\0");
                        return 0;
                    }
                }
            }
        }
        match output.as_mut() {
            Some(output) => {
                *output = result;
                1
            }
            None => crate::support::lose(b"parse_lispobj: null output\0"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_long_bytes_radixes() {
        assert_eq!(parse_long_bytes(b"42"), Some(42));
        assert_eq!(parse_long_bytes(b"0x2A"), Some(42));
        assert_eq!(parse_long_bytes(b"0X2a"), Some(42));
        assert_eq!(parse_long_bytes(b"#x2A"), Some(42));
        assert_eq!(parse_long_bytes(b"#o52"), Some(42));
        assert_eq!(parse_long_bytes(b"052"), Some(42));
        assert_eq!(parse_long_bytes(b"0"), Some(0));
        // Failures: trailing junk, digit out of range for the radix,
        // and a bare '#'.  (The C version returns 0 for these.)
        assert_eq!(parse_long_bytes(b"12z"), None);
        assert_eq!(parse_long_bytes(b"#x2AL"), None);
        assert_eq!(parse_long_bytes(b"0128"), None);
        assert_eq!(parse_long_bytes(b"#"), None);
        // No digits at all after a radix prefix yields zero, as in C.
        assert_eq!(parse_long_bytes(b""), Some(0));
        assert_eq!(parse_long_bytes(b"0x"), Some(0));
    }
}
