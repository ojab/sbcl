//! Helpers shared by the ported modules.
//!
//! These exist because the same few C idioms recur in every ported
//! file, most notably asserting with `lose()`.

#![allow(dead_code)] // not every module uses every helper

pub fn lose(msg: &'static [u8]) -> ! {
    // SAFETY: the message is NUL-terminated by construction (callers
    // pass either a literal with a trailing \0 or a constant that
    // ends in one).
    #[cfg(not(test))]
    // SAFETY: per the enclosing function's contract.
    unsafe {
        unsafe extern "C" {
            fn lose(fmt: *const core::ffi::c_char, ...) -> !;
        }
        lose(msg.as_ptr() as *const core::ffi::c_char)
    }
    #[cfg(test)]
    {
        panic!("{}", core::str::from_utf8(msg).unwrap_or("lose"));
    }
}

/// The C code's gc_assert, without the COMPILING_TESTS distinction.
#[track_caller]
pub fn gc_assert(cond: bool, msg: &'static [u8]) {
    if !cond {
        lose(msg)
    }
}

