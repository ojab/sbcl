//! Port of murmur_hash.c: MurmurHash3, from the gRPC project
//! (Apache-2.0).
//
// Semantics notes for parity with the C version:
//  - Each 4-byte block is interpreted in *native* byte order,
//    matching the C `memcpy(&k1, keyptr, 4)` (all currently supported
//    little-endian targets get the spec's little-endian
//    interpretation; big-endian targets get exactly what the C code
//    produced there).
//  - The key may be unaligned (hopscotch.c hashes payload pointers).

use core::ffi::c_void;

const C1: u32 = 0xcc9e_2d51;
const C2: u32 = 0x1b87_3593;

#[inline(always)]
fn scramble(mut k1: u32) -> u32 {
    k1 = k1.wrapping_mul(C1);
    k1 = k1.rotate_left(15);
    k1.wrapping_mul(C2)
}

/// Safe core of gpr_murmur_hash3.
fn murmur_hash3(bytes: &[u8], seed: u32) -> u32 {
    let mut h1 = seed;

    // body
    let (words, tail) = bytes.as_chunks::<4>();
    for &chunk in words {
        let k1 = u32::from_ne_bytes(chunk);
        h1 ^= scramble(k1);
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }

    // tail
    let mut k1: u32 = 0;
    if tail.len() >= 3 {
        k1 ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k1 ^= (tail[1] as u32) << 8;
    }
    if !tail.is_empty() {
        k1 ^= tail[0] as u32;
        h1 ^= scramble(k1);
    }

    // finalization
    h1 ^= bytes.len() as u32;
    murmur3_fmix32(h1)
}

/// Compute the hash of KEY (LEN bytes) with the given SEED.
/// (see murmur_hash.h)
///
/// # Safety
///
/// KEY must point to LEN readable bytes.  It may be unaligned, and
/// may be null if LEN is 0 (the pointer is not touched in that case).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gpr_murmur_hash3(key: *const c_void, len: usize, seed: u32) -> u32 {
    // Caller contract: LEN readable bytes at KEY.
    debug_assert!(len == 0 || !key.is_null(), "key must be non-null when len > 0");
    debug_assert!(len <= isize::MAX as usize, "len must fit in a pointer offset");
    if len == 0 {
        return murmur_hash3(&[], seed);
    }
    // SAFETY: the C caller guarantees KEY is valid for LEN bytes, and
    // LEN /= 0 implies KEY is non-null here.  As a *const u8 slice it
    // needs no particular alignment.
    let bytes = unsafe { core::slice::from_raw_parts(key as *const u8, len) };
    murmur_hash3(bytes, seed)
}

#[unsafe(no_mangle)]
pub extern "C" fn murmur3_fmix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

#[cfg(target_pointer_width = "64")]
#[unsafe(no_mangle)]
pub extern "C" fn murmur3_fmix64(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    h
}

#[cfg(test)]
mod tests {
    // Same vectors as tests/murmur-hash.pure.lisp; the "foo"/"hello"
    // values are published MurmurHash3 x86_32 vectors.
    use super::*;

    fn hash(bytes: &[u8], seed: u32) -> u32 {
        murmur_hash3(bytes, seed)
    }

    #[test]
    fn golden() {
        assert_eq!(hash(b"", 0), 0x0000_0000);
        assert_eq!(hash(b"foo", 0), 0xf6a5_c420);
        assert_eq!(hash(b"hello", 0), 0x248b_fa47);
    }

    #[test]
    fn blocks_and_tails() {
        let bytes: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
        let cases: [(usize, u32, u32); 18] = [
            (0, 0, 0x0000_0000),
            (0, 42, 0x087f_cd5c),
            (1, 0, 0xe45a_d1ab),
            (1, 42, 0x5ac2_a8a6),
            (2, 0, 0x64c7_667e),
            (2, 42, 0x631b_8b84),
            (3, 0, 0x80d1_d204),
            (3, 42, 0x2be8_24df),
            (4, 0, 0x3e34_9da5),
            (4, 42, 0xffda_2176),
            (5, 0, 0xa291_b9c8),
            (5, 42, 0x687d_6842),
            (6, 0, 0xd7bf_b23e),
            (6, 42, 0x0fc7_8dc9),
            (7, 0, 0xfc58_97b5),
            (7, 42, 0xe783_1cf2),
            (8, 0, 0x0d4b_1fbb),
            (8, 42, 0x469c_56c9),
        ];
        for (len, seed, expected) in cases {
            assert_eq!(hash(&bytes[..len], seed), expected, "len={} seed={}", len, seed);
        }
    }

    #[test]
    fn unaligned() {
        let mut buf = [0u8; 4];
        buf[1..4].copy_from_slice(b"foo");
        assert_eq!(hash(&buf[1..4], 0), 0xf6a5_c420);
    }

    #[test]
    fn ffi_entry() {
        // The only unsafe in the tests: calling the extern wrapper.
        let buf = *b"foo";
        let h = unsafe { gpr_murmur_hash3(buf.as_ptr() as *const c_void, 3, 0) };
        assert_eq!(h, 0xf6a5_c420);
        // LEN 0 must not touch the pointer at all.
        let h = unsafe { gpr_murmur_hash3(core::ptr::null(), 0, 42) };
        assert_eq!(h, 0x087f_cd5c);
    }

    #[test]
    fn fmix() {
        assert_eq!(murmur3_fmix32(0), 0);
        assert_eq!(murmur3_fmix32(1), 0x514e_28b7);
        assert_eq!(murmur3_fmix32(0xdead_beef), 0x0de5_c6a9);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(murmur3_fmix64(0), 0);
            assert_eq!(murmur3_fmix64(1), 0xb456_bcfc_34c2_cb2c);
            assert_eq!(murmur3_fmix64(0xdead_beef_cafe_babe), 0x7082_9950_08f0_c48c);
        }
    }
}
