//! largefile.c: the SUSv2 large-file wrappers.
//!
//! On a 64-bit target every one of these is a one-line forward to the C
//! library function of the same name: off_t is already 64 bits, and the
//! wrappers exist only because a 32-bit build's off_t is not.  The 32-bit
//! build, whose wrappers otherwise have to call lseek64 and friends, keeps
//! the C file.

#![cfg(all(lisp_feature_largefile, target_pointer_width = "64"))]

use core::ffi::{c_char, c_int, c_void};

/// `lseek_largefile`.
///
/// # Safety
///
/// As for lseek.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lseek_largefile(
    fildes: c_int,
    offset: libc::off_t,
    whence: c_int,
) -> libc::off_t {
    // SAFETY: per the contract.
    unsafe { libc::lseek(fildes, offset, whence) }
}

/// `truncate_largefile`.
///
/// # Safety
///
/// As for truncate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn truncate_largefile(path: *const c_char, length: libc::off_t) -> c_int {
    // SAFETY: per the contract.
    unsafe { libc::truncate(path, length) }
}

/// `ftruncate_largefile`.
///
/// # Safety
///
/// As for ftruncate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftruncate_largefile(fd: c_int, length: libc::off_t) -> c_int {
    // SAFETY: per the contract.
    unsafe { libc::ftruncate(fd, length) }
}

/// `mmap_largefile`.
///
/// # Safety
///
/// As for mmap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mmap_largefile(
    start: *mut c_void,
    length: usize,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: libc::off_t,
) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe { libc::mmap(start, length, prot, flags, fd, offset) }
}

/// `stat_largefile`.
///
/// # Safety
///
/// As for stat.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stat_largefile(
    file_name: *const c_char,
    buf: *mut libc::stat,
) -> c_int {
    // SAFETY: per the contract.
    unsafe { libc::stat(file_name, buf) }
}

/// `fstat_largefile`.
///
/// # Safety
///
/// As for fstat.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fstat_largefile(filedes: c_int, buf: *mut libc::stat) -> c_int {
    // SAFETY: per the contract.
    unsafe { libc::fstat(filedes, buf) }
}

/// `lstat_largefile`.
///
/// # Safety
///
/// As for lstat.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lstat_largefile(
    file_name: *const c_char,
    buf: *mut libc::stat,
) -> c_int {
    // SAFETY: per the contract.
    unsafe { libc::lstat(file_name, buf) }
}

/// `readdir_largefile`.
///
/// # Safety
///
/// As for readdir64.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn readdir_largefile(dir: *mut libc::DIR) -> *mut libc::dirent64 {
    // SAFETY: per the contract.
    unsafe { libc::readdir64(dir) }
}
