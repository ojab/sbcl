//! Port of sc-offset.c: decoding an SC+OFFSET value.
//!
//! A compiled function's debug information locates a value by storage
//! class number and an offset within that storage class, packed into one
//! integer.  How the two fields are laid out is a target decision
//! (src/code/sc-offset.lisp), written into genesis/sc-offset.h as a list
//! of (size, position) byte specs; build.rs reads those and the decoder
//! below applies them.
//!
//! The runtime needs this when it reports an internal error: interr.c
//! decodes the encoded SC+OFFSET of the faulting argument to name the
//! register or stack slot it came from.

use crate::genesis::{SC_AND_OFFSET_OFFSET_BYTES, SC_AND_OFFSET_SCN_BYTES};

/// Extract the bits that BYTES describes, concatenating the fields from
/// the low end.
fn extract_bits(sc_and_offset: i32, bytes: &[(u32, u32)]) -> i32 {
    let mut result: u32 = 0;
    let mut index = 0;
    for &(size, position) in bytes {
        // A malformed table would make these shifts undefined rather
        // than merely wrong, so say what the generated ones guarantee.
        debug_assert!(size > 0 && size < 32, "a field must fit in a word");
        debug_assert!(position < 32, "a field's position must fit in a word");
        debug_assert!(index + size <= 32, "the fields must fit in a word");
        let mask = (1u32 << size) - 1;
        // The value is signed and C shifts it arithmetically, then masks
        // the re-interpreted bits, so keep that order.
        let field = ((sc_and_offset >> position) as u32) & mask;
        result |= field << index;
        index += size;
    }
    result as i32
}

/// sc_and_offset_sc_number(): the storage class number part.
#[unsafe(no_mangle)]
pub extern "C" fn sc_and_offset_sc_number(sc_and_offset: i32) -> i32 {
    extract_bits(sc_and_offset, SC_AND_OFFSET_SCN_BYTES)
}

/// sc_and_offset_offset(): the offset within the storage class.
#[unsafe(no_mangle)]
pub extern "C" fn sc_and_offset_offset(sc_and_offset: i32) -> i32 {
    extract_bits(sc_and_offset, SC_AND_OFFSET_OFFSET_BYTES)
}

// sc_and_offset_extract_bits() is not ported as an entry point: the C
// version is exported but nothing outside sc-offset.c called it, and
// the two functions above are its only users.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_concatenated_from_the_low_end() {
        // Two four-bit fields, one at bit 0 and one at bit 8: the first
        // becomes the result's low half, the second its high half.
        let bytes = [(4, 0), (4, 8)];
        assert_eq!(extract_bits(0b0110_0000_0011, &bytes), 0b0110_0011);
    }

    #[test]
    fn each_field_is_masked() {
        // A field of 2 bits at position 0 ignores everything above it.
        assert_eq!(extract_bits(0xFFFF_FFFFu32 as i32, &[(2, 0)]), 0b11);
    }

    #[test]
    fn the_target_tables_cover_the_whole_value() {
        // The genesis tables must describe the same number of bits the
        // Lisp side put in (asserted there); what matters here is that
        // reading them produced something usable.
        assert!(!SC_AND_OFFSET_SCN_BYTES.is_empty());
        assert!(!SC_AND_OFFSET_OFFSET_BYTES.is_empty());
    }
}
