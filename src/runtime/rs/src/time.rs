//! Port of time.c: time support routines that are easier to do
//! outside Lisp.
//!
//! Unix only: the win32 variant of time.c (which has to cope with a
//! localtime() that can't handle times before the epoch, and lacks
//! the _r functions) is not ported, and stays in the C build there.

use libc::{c_int, c_uint, time_t, tm};

/// Return the timezone offset in seconds WEST of UTC at the given
/// time, storing the DST flag through DST.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn get_timezone(when: time_t, dst: *mut c_uint) -> c_int {
    // Caller contract: DST is a writable unsigned int.
    debug_assert!(!dst.is_null(), "dst must be non-null");
    // SAFETY: all-zero bits are a valid value of this C type.
    let mut ltm: tm = unsafe { core::mem::zeroed() };
    // SAFETY: ltm is a valid out-pointer.  A failure return
    // (out-of-range time) leaves the zeroed struct, which is a
    // defined result unlike the C code's uninitialized one.
    // SAFETY: per the enclosing function's contract.
    unsafe { libc::localtime_r(&when, &mut ltm) };
    // The only unsafe operation is the pointer-to-reference
    // conversion; the store itself is safe.
    match unsafe { dst.as_mut() } { // SAFETY: per the enclosing function's contract.
        Some(dst) => *dst = ltm.tm_isdst as c_uint,
        None => crate::support::lose(b"get_timezone: null dst\0"),
    }

    #[cfg(any(lisp_feature_linux, lisp_feature_bsd))]
    {
        -(ltm.tm_gmtoff as c_int)
    }
    #[cfg(not(any(lisp_feature_linux, lisp_feature_bsd)))]
    {
        // No tm_gmtoff: compute the difference from UTC by hand.
        // SAFETY: all-zero bits are a valid value of this C type.
        let mut gtm: tm = unsafe { core::mem::zeroed() };
        // SAFETY: as above.
        unsafe { libc::gmtime_r(&when, &mut gtm) };
        let gsec = ((gtm.tm_hour * 60) + gtm.tm_min) * 60 + gtm.tm_sec;
        let lsec = ((ltm.tm_hour * 60) + ltm.tm_min) * 60 + ltm.tm_sec;
        let mut sw = gsec - lsec;
        if (gtm.tm_wday + 1) % 7 == ltm.tm_wday {
            sw -= 24 * 3600;
        } else if gtm.tm_wday == (ltm.tm_wday + 1) % 7 {
            sw += 24 * 3600;
        }
        sw
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" {
        // Not provided by the libc crate.
        fn tzset();
    }

    // TZ is process-global state, so all assertions live in one
    // test; nothing else in the test binary reads it.
    //
    // Not runnable under Miri: it needs libc's timezone state (tzset
    // and the TZ environment), which Miri does not model.  The ABI
    // tests in tests/timezone.impure.lisp cover this function fully.
    #[cfg_attr(miri, ignore = "needs libc tzset/TZ state")]
    #[test]
    fn utc() {
        // SAFETY: valid NUL-terminated strings.
        unsafe {
            libc::setenv(
                c"TZ".as_ptr(),
                c"UTC0".as_ptr(),
                1,
            );
            tzset();
            let mut dst: c_uint = 99;
            assert_eq!(get_timezone(0, &mut dst), 0);
            assert_eq!(dst, 0);
            assert_eq!(get_timezone(1_000_000_000, &mut dst), 0);
            assert_eq!(dst, 0);
        }
    }
}
