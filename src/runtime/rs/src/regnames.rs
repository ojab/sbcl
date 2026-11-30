//! Port of regnames.c: the machine register names.
//!
//! The monitor prints a thread's registers by these names, and the address
//! parser accepts "$rax" and the like, so the names must be the very ones
//! the Lisp side writes into genesis/regnames.h - build.rs reads them from
//! there rather than repeating them.

use core::ffi::c_char;

use crate::genesis::REGNAMES;
use crate::offsets::NREGS;

// The array must have exactly one name per machine register.
const _: () = assert!(REGNAMES.len() == NREGS);

/// lisp_register_names: the names, as the C code declares them -
/// `char *lisp_register_names[]`, an array of pointers into static
/// storage that nothing writes through.
#[repr(transparent)]
pub struct RegisterNames(pub [*const c_char; NREGS]);

// SAFETY: the array holds pointers to 'static C strings and is never
// written, so sharing it between threads is fine (which is what a `static`
// requires; the C variable is not even const-qualified).
unsafe impl Sync for RegisterNames {}

/// The C code reads this array directly, so the symbol keeps its name and
/// the wrapper is layout-transparent.
#[unsafe(no_mangle)]
pub static lisp_register_names: RegisterNames = RegisterNames(register_pointers());

/// The pointers to the names, for the static initializer.
const fn register_pointers() -> [*const c_char; NREGS] {
    let mut pointers = [core::ptr::null(); NREGS];
    let mut index = 0;
    while index < NREGS {
        pointers[index] = REGNAMES[index].as_ptr();
        index += 1;
    }
    pointers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_register_has_a_name() {
        for name in REGNAMES {
            assert!(!name.to_bytes().is_empty());
        }
    }

    #[test]
    fn the_array_points_at_the_names() {
        for index in 0..NREGS {
            // SAFETY: the static holds valid pointers to C strings.
            let pointed_at = unsafe { core::ffi::CStr::from_ptr(lisp_register_names.0[index]) };
            assert_eq!(pointed_at, REGNAMES[index]);
        }
    }
}
