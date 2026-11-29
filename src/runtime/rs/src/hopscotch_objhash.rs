//! Port of hopscotch-objhash.c: hashing and comparison of Lisp
//! objects, used as the 'hash' and 'compare' hooks of the hopscotch
//! table (see hopscotch.rs).
//!
//! These functions interpret raw Lisp object memory: a "vector" is
//! [widetag word][fixnum-shifted length word][data...] (struct vector
//! in genesis/vector.h), and per-widetag sizes come from the C
//! runtime's sizetab[].  All raw-pointer interpretation is confined
//! to the small accessors below.

use crate::genesis::{
    COMPLEX_DOUBLE_FLOAT_WIDETAG, SIMPLE_ARRAY_WIDETAG, SIMPLE_BASE_STRING_WIDETAG,
    WIDETAG_MASK,
};
#[cfg(has_character_strings)]
use crate::genesis::SIMPLE_CHARACTER_STRING_WIDETAG;
use crate::hopscotch::hmix;
use crate::murmur_hash::murmur_hash3;
use crate::support::{N_WORD_BYTES, fixnum_at, header_widetag, widetag_of};

unsafe extern "C" {
    /// gc-common.c: per-widetag object size functions.
    static sizetab: [Option<unsafe extern "C" fn(*mut usize) -> isize>; 256];
}

// ------------------------------------------------------------------
// Object accessors (struct vector, lispobj.h helpers).

/// vector_len(): the length word is a fixnum.
///
/// # Safety
///
/// OBJ must point at a vector object.
unsafe fn vector_len(obj: *const usize) -> isize {
    // SAFETY: per the contract.
    unsafe { fixnum_at(obj.add(1)) }
}

/// The object's total size in words, per the C runtime.
unsafe fn object_words(widetag: u32, obj: *mut usize) -> isize {
    debug_assert!(widetag <= 0xFF, "widetag out of range");
    debug_assert!(!obj.is_null(), "object must be non-null");
    // SAFETY: per the caller's contract, OBJ really has the given
    // widetag, so its sizer applies; the table index is in range.
    match unsafe { sizetab[widetag as usize] } {
        Some(f) => unsafe { f(obj) },
        // The C code calls through unconditionally; a missing entry is
        // a bug.  There is nothing to unwind to in the runtime, so
        // report it the way the C code does.
        None => crate::support::lose(b"null sizetab entry\0"),
    }
}

/// # Safety
///
/// A and B must be readable for N bytes.
unsafe fn bytes_eq(a: *const u8, b: *const u8, n: usize) -> bool {
    // SAFETY: the caller guarantees both ranges are readable.
    unsafe {
        core::slice::from_raw_parts(a, n) == core::slice::from_raw_parts(b, n)
    }
}

// ------------------------------------------------------------------
// String hashing.  Same as SB-KERNEL:%SXHASH-SIMPLE-STRING.

fn sxhash_simple_string(obj: *const usize) -> usize {
    let mut result: usize = 0;
    // SAFETY: obj is a simple string.
    let len = unsafe { vector_len(obj) };
    // SAFETY: data starts after the 2-word header.
    let data = unsafe { obj.add(2) as *const u8 };
    macro_rules! mix {
        ($ch:expr) => {{
            result = result.wrapping_add($ch as usize);
            result = result.wrapping_add(result << 10);
            result ^= result >> 6;
        }};
    }
    // SAFETY: per the enclosing function's contract.
    match unsafe { widetag_of(obj as *const u8) } {
        #[cfg(has_character_strings)]
        w if w == SIMPLE_CHARACTER_STRING_WIDETAG => {
            // SAFETY: LEN 32-bit characters follow the header.
            for &c in unsafe { core::slice::from_raw_parts(data as *const u32, len as usize) } {
                mix!(c);
            }
        }
        w if w == SIMPLE_BASE_STRING_WIDETAG => {
            // SAFETY: LEN bytes follow the header.
            for &c in unsafe { core::slice::from_raw_parts(data, len as usize) } {
                mix!(c);
            }
        }
        _ => (),
    }
    result = result.wrapping_add(result << 3);
    result ^= result >> 11;
    result ^= result << 15;
    result & (!0usize >> (1 + crate::genesis::N_FIXNUM_TAG_BITS))
}

pub(crate) unsafe extern "C" fn sxhash_simple_string_key(key: usize) -> u32 {
    check_object_address(key);
    sxhash_simple_string(key as *const usize) as u32
}

/// The table keys are untagged object addresses, which must at least be
/// word-aligned and non-null.
#[inline]
fn check_object_address(key: usize) {
    debug_assert!(key != 0, "object address must be non-null");
    debug_assert!(key.is_multiple_of(N_WORD_BYTES), "object address must be word-aligned");
}

// ------------------------------------------------------------------
// General vector hashing and comparison.

/// This works on vector-like objects, which includes most numerics.
pub(crate) unsafe extern "C" fn vector_sxhash(arg: usize) -> u32 {
    check_object_address(arg);
    let object = arg as *mut usize;
    // SAFETY: object points at a vector-like Lisp object.
    let header = unsafe { *object };
    let widetag = header_widetag(header);
    let nwords = unsafe { object_words(widetag, object) };
    // Mix words.  At present this works correctly only for
    // specialized vectors, general vectors with eq-comparable
    // elements, and numbers that do not contain pointers.
    let seed = if widetag >= SIMPLE_ARRAY_WIDETAG {
        hmix(widetag as usize)
    } else {
        // Ignore vector header data bits except for the widetag.
        hmix(header & 0xFFFF_FFFF)
    };
    // SAFETY: hash all words but the first (i.e. including the length
    // word), exactly as the C code did.
    let body = unsafe {
        core::slice::from_raw_parts(object.add(1) as *const u8, (nwords - 1) as usize * N_WORD_BYTES)
    };
    murmur_hash3(body, seed)
}

/// Compare vectors elementwise for EQLness.  This is unlike EQUAL
/// because it works on any specialized vector, and unlike EQUALP
/// because it compares strings case-sensitively.  Note: this works
/// on most numbers too, not just vectors.
pub(crate) unsafe extern "C" fn vector_eql(arg1: usize, arg2: usize) -> i32 {
    check_object_address(arg1);
    check_object_address(arg2);
    if arg1 == arg2 {
        return 1;
    }
    let obj1 = arg1 as *mut usize;
    let obj2 = arg2 as *mut usize;
    // SAFETY: both point at Lisp objects.
    let header1 = unsafe { *obj1 };
    if ((header1 ^ unsafe { *obj2 }) & WIDETAG_MASK as usize) != 0 {
        return 0; // not eql - different type objects
    }
    let widetag1 = header_widetag(header1);
    let nwords = unsafe { object_words(widetag1, obj1) };
    // ASSUMPTION: the range of number widetags ends with
    // (COMPLEX DOUBLE-FLOAT).
    if widetag1 <= COMPLEX_DOUBLE_FLOAT_WIDETAG {
        // All words must match exactly.  Start by comparing the
        // length (as encoded in the header) since we don't yet know
        // that obj2 occupies the correct number of words.
        // SAFETY: both objects have the same widetag, so NWORDS words,
        // and OBJ2 points at a readable header.
        return unsafe {
            header1 == *obj2
                && bytes_eq(
                    obj1.add(1) as *const u8,
                    obj2.add(1) as *const u8,
                    (nwords - 1) as usize * N_WORD_BYTES,
                )
        } as i32;
    }
    // Vector elements must have already been coalesced when
    // comparing simple-vectors for similarity.  Note that only
    // vectors marked "shareable" will get here, so no hash-table
    // storage vectors or anything of that nature.
    // SAFETY: data starts after the 2-word header (ASSUMPTION: exactly
    // 2 non-data words); both objects have NWORDS words.
    unsafe {
        (vector_len(obj1) == vector_len(obj2)
            && bytes_eq(
                obj1.add(2) as *const u8,
                obj2.add(2) as *const u8,
                (nwords - 2) as usize * N_WORD_BYTES,
            )) as i32
    }
}

// ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genesis::SIMPLE_BASE_STRING_WIDETAG;

    /// Build a fake simple-base-string object in Rust memory:
    /// [widetag][fixnum length][data...].
    fn fake_base_string(bytes: &[u8]) -> [usize; 4] {
        let mut obj = [0usize; 4];
        obj[0] = SIMPLE_BASE_STRING_WIDETAG as usize;
        obj[1] = bytes.len() << crate::genesis::N_FIXNUM_TAG_BITS;
        // SAFETY: 4 words hold up to 16 data bytes; tests use fewer.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                obj.as_mut_ptr().add(2) as *mut u8,
                bytes.len(),
            )
        };
        obj
    }

    // Golden values produced by the C implementation
    // (sxhash_simple_string_key / vector_sxhash) on the same object
    // contents; content-only, so they are address-independent.
    #[test]
    fn string_hash_golden() {
        let foo = fake_base_string(b"foo");
        assert_eq!(
            sxhash_simple_string(foo.as_ptr()) as u32,
            0x8A48_F8DD
        );
        let hello = fake_base_string(b"hello, world");
        assert_eq!(
            sxhash_simple_string(hello.as_ptr()) as u32,
            0x6207_4495
        );
    }

    #[test]
    fn eql() {
        let a = fake_base_string(b"foo");
        let b = fake_base_string(b"foo");
        let c = fake_base_string(b"bar");
        let d = fake_base_string(b"fo");
        // SAFETY: all are valid fake base strings.
        unsafe {
            assert_eq!(vector_eql(a.as_ptr() as usize, b.as_ptr() as usize), 1);
            // same object
            assert_eq!(vector_eql(a.as_ptr() as usize, a.as_ptr() as usize), 1);
            assert_eq!(vector_eql(a.as_ptr() as usize, c.as_ptr() as usize), 0);
            assert_eq!(vector_eql(a.as_ptr() as usize, d.as_ptr() as usize), 0);
        }
    }
}
