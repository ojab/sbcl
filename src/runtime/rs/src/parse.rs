//! Port of parse.c: parsing for the LDB monitor.
//!
//! `parse_lispobj` stays in C: it needs the layout of
//! `struct extra_thread_data` (to reach the saved signal contexts) and
//! `os_context_register_addr`, plus the architecture's register-name
//! table.  Everything else - tokenizing, numbers, addresses, variable
//! and symbol lookup - is here.

use core::ffi::{c_char, c_int};

use libc::{FILE, fputs};

unsafe extern "C" {
    // vars.c
    fn lookup_by_name(name: *mut c_char) -> *mut core::ffi::c_void; // struct var*
    fn var_value(var: *mut core::ffi::c_void) -> usize; // lispobj
    // gc-common.c
    fn gc_managed_addr_p(addr: usize) -> bool;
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
                fprint(errstream, "invalid Lisp-level address\n\0");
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
