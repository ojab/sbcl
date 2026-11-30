//! Port of the ZSTD half of var-io.c: compressed core images.
//!
//! `compress_vector` squeezes one core space into itself (the vector is
//! a scratch copy, not a live Lisp object) and `decompress_vector`
//! regenerates it on load.  Only compiled with sb-core-compression.
//!
//! The C file also has a `ZSTD_STATIC_LINKING_ONLY` variant of
//! decompress_vector, which parses the frame header and borrows a
//! per-thread ZSTD_DCtx so that a backtrace taken inside the GC is less
//! likely to deadlock.  Nothing in the build defines that macro, so that
//! variant is not compiled anywhere; this port keeps the path that is
//! actually used.

use core::ffi::{c_char, c_int, c_void};

use crate::genesis::{
    SIMPLE_ARRAY_SIGNED_BYTE_8_WIDETAG, SIMPLE_ARRAY_UNSIGNED_BYTE_8_WIDETAG, N_FIXNUM_TAG_BITS,
    OTHER_POINTER_LOWTAG,
};
use crate::support::{N_WORD_BYTES, gc_assert, widetag_of};

type Lispobj = usize;

// struct vector { lispobj header; lispobj length_; uword_t data[1]; }
// (see genesis/vector.h): two header words, then the data.
const VECTOR_DATA: usize = 2 * N_WORD_BYTES;

unsafe extern "C" {
    fn ZSTD_compressBound(src_size: usize) -> usize;
    fn ZSTD_compress(
        dst: *mut c_void,
        dst_capacity: usize,
        src: *const c_void,
        src_size: usize,
        level: c_int,
    ) -> usize;
    fn ZSTD_decompress(
        dst: *mut c_void,
        dst_capacity: usize,
        src: *const c_void,
        compressed_size: usize,
    ) -> usize;
    fn ZSTD_isError(code: usize) -> core::ffi::c_uint;
    fn ZSTD_getErrorName(code: usize) -> *const c_char;
    /// interr.c: prints and dies.  Variadic, as the C code calls it.
    fn lose(fmt: *const c_char, ...) -> !;
}

/// The vector object at the tagged address OBJ.
///
/// # Safety
///
/// OBJ must be a (possibly tagged) pointer to a vector.
#[inline]
fn vector_base(obj: Lispobj) -> *mut u8 {
    // VECTOR() subtracts the lowtag.
    (obj - OTHER_POINTER_LOWTAG as Lispobj) as *mut u8
}

/// # Safety
///
/// V must point at a vector.
#[inline]
unsafe fn vector_len(v: *const u8) -> usize {
    // SAFETY: the length word is the second word, a fixnum.
    unsafe { (*v.add(N_WORD_BYTES).cast::<Lispobj>() as isize >> N_FIXNUM_TAG_BITS) as usize }
}

/// # Safety
///
/// V must point at a vector.
#[inline]
fn vector_data(v: *const u8) -> *mut u8 {
    // The data follows the two header words.
    v.wrapping_add(VECTOR_DATA) as *mut u8
}

/// Replace the widetag in a vector's header, leaving its other bits.
///
/// # Safety
///
/// V must point at a vector header.
#[inline]
unsafe fn assign_widetag(v: *mut u8, tag: u8) {
    // SAFETY: the widetag is the low byte of the header word on
    // little-endian targets and the last byte on big-endian ones (see
    // assign_widetag in lispobj.h).
    #[cfg(lisp_feature_little_endian)]
    // SAFETY: V points at the header word.
    unsafe {
        *v = tag
    };
    #[cfg(not(lisp_feature_little_endian))]
    // SAFETY: per the enclosing function's contract.
    unsafe {
        *v.add(N_WORD_BYTES - 1) = tag
    };
}

/// Write LENGTH's fixnum-encoded form into the vector's length word.
///
/// # Safety
///
/// V must point at a vector header.
#[inline]
unsafe fn set_vector_len(v: *mut u8, length: usize) {
    // SAFETY: as above.
    unsafe { *v.add(N_WORD_BYTES).cast::<Lispobj>() = length << N_FIXNUM_TAG_BITS };
}

/// The 7-bits-per-byte encoding used by the compressed core prefix.
///
/// # Safety
///
/// OUTPUT must have room for five bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pack_varint(mut input: core::ffi::c_uint, output: *mut c_char) -> c_int {
    debug_assert!(!output.is_null(), "output must be non-null");
    let mut i = 0;
    loop {
        let next = input >> 7;
        let byte = (input & 0x7F) | if next != 0 { 0x80 } else { 0 };
        // SAFETY: OUTPUT has room for five bytes per the contract, and
        // a 32-bit value needs at most five.
        unsafe { *output.add(i) = byte as c_char };
        i += 1;
        input = next;
        if input == 0 {
            break;
        }
    }
    i as c_int
}

/// Compress the core-space vector VECTOR in place, keeping the result
/// only if it is actually smaller.  Returns 1 if it was compressed.
///
/// # Safety
///
/// VECTOR must be a tagged pointer to a simple (unsigned-byte 8) vector
/// whose bytes above USED_LENGTH are zero, and it must not be a live
/// Lisp object (save.c passes a scratch copy).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn compress_vector(vector: Lispobj, mut used_length: usize) -> c_int {
    debug_assert!(vector != 0, "vector must be a tagged pointer");
    // SAFETY: per the contract.
    unsafe {
        let v = vector_base(vector);
        gc_assert(
            widetag_of(v) == SIMPLE_ARRAY_UNSIGNED_BYTE_8_WIDETAG,
            b"compress_vector: not an (unsigned-byte 8) vector\n",
        );
        let data = vector_data(v);
        debug_assert!(
            used_length <= vector_len(v),
            "used_length exceeds the vector's length"
        );
        debug_assert!(
            (used_length..vector_len(v)).all(|i| *data.add(i) == 0),
            "bytes above used_length must be zero"
        );

        let mut prefix = [0 as c_char; 5];
        let prefix_length = pack_varint(used_length as core::ffi::c_uint, prefix.as_mut_ptr()) as usize;
        let buf_size = ZSTD_compressBound(used_length);
        let buf = libc::malloc(buf_size);
        if buf.is_null() {
            crate::support::lose(b"compress_vector: out of memory\0");
        }
        let mut new_length = ZSTD_compress(buf, buf_size, data as *const c_void, used_length, 22);
        if ZSTD_isError(new_length) != 0 {
            libc::free(buf);
            return 0;
        }
        let mut compressed = 0;
        if prefix_length + new_length < used_length {
            assign_widetag(v, SIMPLE_ARRAY_SIGNED_BYTE_8_WIDETAG as u8);
            core::ptr::copy_nonoverlapping(prefix.as_ptr() as *const u8, data, prefix_length);
            core::ptr::copy_nonoverlapping(buf as *const u8, data.add(prefix_length), new_length);
            new_length += prefix_length;
            // Zero the leftover, from the end of the compressed data up
            // to the old used_length.
            core::ptr::write_bytes(data.add(new_length), 0, used_length - new_length);
            used_length = new_length;
            compressed = 1;
        }
        // The length is assigned regardless of whether compression
        // occurred: the physical vector can be shrunk either way, since
        // vector-push-extend overallocates.
        set_vector_len(v, used_length);
        libc::free(buf);
        compressed
    }
}

/// Regenerate a compressed core-space vector into OUTPUT_BUFFER.
/// Returns 1.
///
/// # Safety
///
/// L_INPUT must be a tagged pointer to a (signed-byte 8) vector holding
/// at least INPUT_OFFSET bytes; OUTPUT_BUFFER must have room for
/// BUFFER_LENGTH bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn decompress_vector(
    l_input: Lispobj,
    input_offset: c_int,
    output_buffer: *mut u8,
    buffer_length: c_int,
) -> c_int {
    debug_assert!(l_input != 0, "input vector must be a tagged pointer");
    debug_assert!(!output_buffer.is_null(), "output_buffer must be non-null");
    debug_assert!(buffer_length >= 0, "buffer_length must not be negative");
    // SAFETY: per the contract.
    unsafe {
        let iv = vector_base(l_input);
        let src = vector_data(iv).add(input_offset as usize);
        let compressedsize = vector_len(iv) - input_offset as usize;
        debug_assert!(
            (input_offset as usize) <= vector_len(iv),
            "input_offset beyond the vector"
        );
        let result = ZSTD_decompress(
            output_buffer as *mut c_void,
            buffer_length as usize,
            src as *const c_void,
            compressedsize,
        );
        if result != buffer_length as usize {
            lose(
                c"Zstd uncompressed size is wrong for input %p: %ld vs %d (%s)\n".as_ptr(),
                l_input as *const c_void,
                result,
                buffer_length,
                ZSTD_getErrorName(result),
            );
        }
    }
    1
}
