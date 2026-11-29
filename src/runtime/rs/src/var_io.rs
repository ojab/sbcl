//! Port of var-io.c: variable-length integer encoding, used for
//! compressed debug info (see {READ,WRITE}-VAR-INTEGER in
//! src/code/debug-var-io.lisp, which must stay in sync).
//!
//! The ZSTD-based vector (de)compression at the bottom of var-io.c is
//! still in C: it needs core-file vector layouts and per-thread ZSTD
//! state.

use crate::genesis::{BIGNUM_WIDETAG, N_WIDETAG_BITS, OTHER_POINTER_LOWTAG};
use crate::support::{N_WORD_BYTES, fixnum_value, fixnump, gc_assert, widetag_of};
/// Lowtag field width (4 bits on every supported target).
const LOWTAG_MASK: usize = 0xF;

/// Must match `struct varint_unpacker` in var-io.h: callers in C
/// (gc-common.c, x86-arch.c) allocate it on their stack.
///
/// Note: for a fixnum source, `data` points back into this very struct
/// (at `word`).  Callers must therefore keep using the same raw pointer
/// between varint_unpacker_init and varint_unpack; taking a fresh
/// `&mut` of the struct in between would invalidate that pointer under
/// the aliasing rules.
#[repr(C)]
pub struct VarintUnpacker {
    data: *mut u8, // pointer to stream of bytes
    index: i32,    // byte index from start of data
    limit: i32,    // ending value for 'index'
    word: usize,   // scratch word used only if the input was a fixnum
}

/// Read a variable-length encoded 32-bit integer from SOURCE and
/// return its value.
///
/// If OFFSET is not NULL, start decoding at OFFSET bytes from SOURCE
/// and increment the value pointed to by OFFSET by the length of the
/// encoded representation.
///
/// # Safety
///
/// SOURCE must point to a readable varint; OFFSET, if non-null, must
/// be a valid pointer to a readable and writable int.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn read_var_integer(source: *mut u8, offset: *mut i32) -> i32 {
    // Caller contract: SOURCE points at a readable, terminated varint;
    // OFFSET, if non-null, is readable and writable.
    debug_assert!(!source.is_null(), "source must be non-null");
    // SAFETY: the caller guarantees SOURCE is readable up to the
    // terminator, and OFFSET (when non-null) is a valid int.  All three
    // accesses below rest on that one contract.
    // SAFETY: per the enclosing function's contract.
    unsafe {
        let start = if offset.is_null() { 0 } else { *offset as isize };
        let mut i = start;
        let mut result: i32 = 0;
        let mut k = 0;
        loop {
            let octet = *source.offset(i);
            i += 1;
            result |= ((octet & 0x7f) as i32) << k;
            if octet & 0x80 == 0 {
                break;
            }
            k += 7;
        }
        if !offset.is_null() {
            *offset = i as i32;
        }
        result
    }
}

/// # Safety
///
/// As for read_var_integer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn skip_var_string(source: *mut u8, offset: *mut i32) {
    debug_assert!(!source.is_null(), "source must be non-null");
    // SAFETY: forwarded from the caller's contract; every read below
    // rests on the same guarantee.
    unsafe {
        let len = read_var_integer(source, offset);
        for _ in 0..len {
            read_var_integer(source, offset);
        }
    }
}

/// Fetch the byte at INDEX from DATA, honoring the word order of a
/// bignum's digits (little-endian words, machine-native within each
/// word).
///
/// # Safety
///
/// DATA must be readable at INDEX (see the callers).
unsafe fn byte_at(data: *const u8, index: isize, limit: isize) -> u8 {
    debug_assert!(index >= 0 && index < limit, "byte index out of range");
    #[cfg(lisp_feature_little_endian)]
    // SAFETY: per the contract.
    unsafe {
        *data.offset(index)
    }
    #[cfg(not(lisp_feature_little_endian))]
    // SAFETY: as above; the digits are word-aligned.
    unsafe {
        let word_index = index / N_WORD_BYTES as isize;
        let byte_index = index % N_WORD_BYTES as isize;
        ((data.add(word_index as usize * N_WORD_BYTES) as *const usize).read_unaligned()
            >> (byte_index * 8)) as u8
    }
}

/// Initialize UNPACKER to stream varints from INTEGER, which must be a
/// fixnum or a bignum.
///
/// # Safety
///
/// UNPACKER must point to a writable struct varint_unpacker.  If
/// INTEGER is a bignum it must stay live (and pinned, if the GC can
/// move it) while the unpacker is used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn varint_unpacker_init(unpacker: *mut VarintUnpacker, integer: usize) {
    debug_assert!(!unpacker.is_null(), "unpacker must be non-null");
    // Fields are accessed through raw places rather than a &mut: the
    // fixnum case stores a pointer *into this struct* in `data`, and a
    // later &mut reborrow of the struct would invalidate that pointer
    // under the aliasing rules.
    if fixnump(integer) {
        // SAFETY: the caller provides a valid unpacker; addr_of_mut!
        // does not create a reference.
        unsafe {
            core::ptr::addr_of_mut!((*unpacker).word).write(fixnum_value(integer) as usize);
            core::ptr::addr_of_mut!((*unpacker).limit).write(N_WORD_BYTES as i32);
            core::ptr::addr_of_mut!((*unpacker).data)
                .write(core::ptr::addr_of_mut!((*unpacker).word) as *mut u8);
        }
    } else {
        let lowtag = integer & LOWTAG_MASK;
        let native = integer - OTHER_POINTER_LOWTAG as usize;
        gc_assert(
            lowtag == OTHER_POINTER_LOWTAG as usize
                // SAFETY: per the enclosing function's contract.
                && unsafe { widetag_of(native as *const u8) } == BIGNUM_WIDETAG,
            b"varint_unpacker_init: neither fixnum nor bignum\n",
        );
        // struct bignum { lispobj header; sword_t digits[1]; }
        // SAFETY: the object was just verified to be a bignum; the
        // fields are written through raw places, see above.
        unsafe {
            let header = *(native as *const usize);
            core::ptr::addr_of_mut!((*unpacker).word).write(0);
            core::ptr::addr_of_mut!((*unpacker).limit).write(
                ((header >> N_WIDETAG_BITS) as isize * N_WORD_BYTES as isize) as i32,
            );
            // Digits follow the header word.
            core::ptr::addr_of_mut!((*unpacker).data)
                .write((native as *mut u8).add(N_WORD_BYTES));
        }
    }
    // SAFETY: the caller provides a valid unpacker.
    unsafe { core::ptr::addr_of_mut!((*unpacker).index).write(0) };
}

/// Fetch the next varint from UNPACKER into RESULT.  Returns 1 for
/// success, 0 for EOF.  Because there is no length prefix on the
/// number of varints encoded, spurious trailing zeros might be
/// observed; the consumer can circumvent that by storing a count as
/// the first value in the series.
///
/// # Safety
///
/// UNPACKER must have been initialized, and RESULT must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn varint_unpack(unpacker: *mut VarintUnpacker, result: *mut i32) -> i32 {
    // SAFETY: the caller provides an initialized unpacker.  Fields are
    // read and written through raw places: `data` may point into this
    // very struct, so no &mut reborrow may be made.
    debug_assert!(!unpacker.is_null(), "unpacker must be non-null");
    debug_assert!(!result.is_null(), "result must be non-null");
    // SAFETY: per the enclosing function's contract.
    unsafe {
        let mut index = core::ptr::addr_of!((*unpacker).index).read();
        let limit = core::ptr::addr_of!((*unpacker).limit).read();
        let data = core::ptr::addr_of!((*unpacker).data).read();
        debug_assert!(index >= 0 && index <= limit, "unpacker index out of range");
        debug_assert!(limit == 0 || !data.is_null(), "data must be non-null");
        if index >= limit {
            return 0;
        }
        let mut accumulator: i32 = 0;
        let mut shift = 0;
        loop {
            let byte = byte_at(data, index as isize, limit as isize);
            index += 1;
            accumulator |= ((byte & 0x7F) as i32) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            gc_assert(
                index < limit,
                b"varint_unpack: truncated bignum digit stream\n",
            );
            shift += 7;
        }
        core::ptr::addr_of_mut!((*unpacker).index).write(index);
        // The only remaining unsafe operation for the out-parameter is
        // turning the pointer into a reference.
        match result.as_mut() {
            Some(result) => *result = accumulator,
            None => crate::support::lose(b"varint_unpack: null result\0"),
        }
    }
    1
}

/// # Safety
///
/// As for varint_unpack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn skip_data_stream(unpacker: *mut VarintUnpacker) {
    debug_assert!(!unpacker.is_null(), "unpacker must be non-null");
    let mut val: i32 = 0;
    // Read elements until seeing a 0.
    // SAFETY: forwarded from the caller's contract.
    while unsafe { varint_unpack(unpacker, &mut val) } == 1 && val != 0 {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genesis::N_FIXNUM_TAG_BITS;
    use std::vec;
    use std::vec::Vec;

    #[test]
    fn read_var_integer_roundtrip() {
        // Encoding used by write_var_integer: 7 bits per byte, low
        // group first, continuation bit on all but the last.
        fn encode(mut v: u32, out: &mut Vec<u8>) {
            loop {
                let next = v >> 7;
                out.push(((v & 0x7F) | if next != 0 { 0x80 } else { 0 }) as u8);
                v = next;
                if v == 0 {
                    break;
                }
            }
        }
        for v in [0u32, 1, 127, 128, 300, 16383, 16384, 0x7FFF_FFFF, 0xFFFF_FFFF] {
            let mut bytes = Vec::new();
            encode(v, &mut bytes);
            let mut offset: i32 = 0;
            // SAFETY: bytes is a live buffer of the encoded value.
            let got = unsafe { read_var_integer(bytes.as_mut_ptr(), &mut offset) };
            assert_eq!(offset as usize, bytes.len(), "value {:#x}", v);
            // The C result type is a signed int.
            assert_eq!(got as u32, v, "value {:#x}", v);
        }
    }

    #[test]
    fn unpack_fixnum() {
        // A fixnum source exposes exactly one word of data.
        // Word #x0180 has bytes #x80 #x01, which encode 128.
        let tagged = 0x0180usize << N_FIXNUM_TAG_BITS;
        // SAFETY: zeroed is a valid starting state; the tagged value
        // is a fixnum, so no heap objects are referenced.
        let mut u: VarintUnpacker = unsafe { core::mem::zeroed() };
        // A raw pointer, as in C: `data` points back into `u` for a
        // fixnum source, so no &mut may be formed in between.
        let up = core::ptr::addr_of_mut!(u);
        // SAFETY: per the enclosing function's contract.
        unsafe { varint_unpacker_init(up, tagged) };
        assert_eq!(u.limit as usize, N_WORD_BYTES);
        let mut result: i32 = -1;
        // SAFETY: u is initialized and result is writable.
        unsafe {
            assert_eq!(varint_unpack(up, &mut result), 1);
            assert_eq!(result, 128);
            assert_eq!(varint_unpack(up, &mut result), 1);
            assert_eq!(result, 0); // zeros, not EOF
            // Consume the rest of the word, then EOF.
            while varint_unpack(up, &mut result) == 1 {}
            assert_eq!(varint_unpack(up, &mut result), 0);
        }
    }

    #[test]
    fn skip_stream_stops_at_zero() {
        // Bytes 5 6 7 0 ... : skipping stops after the terminating 0.
        let word = 5usize | 6 << 8 | 7 << 16;
        let tagged = word << N_FIXNUM_TAG_BITS;
        // SAFETY: as above.
        let mut u: VarintUnpacker = unsafe { core::mem::zeroed() };
        let up = core::ptr::addr_of_mut!(u);
        // SAFETY: per the enclosing function's contract.
        unsafe {
            varint_unpacker_init(up, tagged);
            skip_data_stream(up);
            assert_eq!(u.index, 4);
        }
    }

    #[test]
    fn skip_whole_var_string() {
        // length 3, then three varints, then a trailing one.
        let mut bytes = vec![3u8, 10, 20, 30, 99];
        let mut offset: i32 = 0;
        // SAFETY: bytes is live for the duration of the calls.
        unsafe { skip_var_string(bytes.as_mut_ptr(), &mut offset) };
        assert_eq!(offset, 4);
        // SAFETY: as above.
        assert_eq!(unsafe { read_var_integer(bytes.as_mut_ptr(), &mut offset) }, 99);
        assert_eq!(offset, 5);
    }

    #[test]
    fn skip_empty_var_string() {
        let mut bytes = vec![0u8, 5];
        let mut offset: i32 = 0;
        // SAFETY: as above.
        unsafe { skip_var_string(bytes.as_mut_ptr(), &mut offset) };
        assert_eq!(offset, 1);
    }
}
