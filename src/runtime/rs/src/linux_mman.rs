//! linux-mman.c: where the runtime's spaces get their memory.
//!
//! Every space is one anonymous, uncommitted mapping, placed where the
//! caller asks or wherever the kernel likes.  When the kernel says there is
//! no room to be had, the runtime looks for a hole itself, reading
//! /proc/self/maps, before it gives up - the file's own comment explains why
//! MAP_32BIT and friends make mmap under Linux report ENOMEM even when a
//! usable gap exists.
//!
//! The mappings come from the mmap system call rather than the C library, as
//! the C does: a malloc implementation may interpose mmap() and take a lock
//! around it, and the GC must never wait for a lock the GC's own thread
//! might hold.

use core::ffi::{c_char, c_int, c_ulong, c_void};
use core::ptr::null_mut;

use crate::genesis::{IMMOBILE_FIXEDOBJ_CORE_SPACE_ID, THREAD_STRUCT_CORE_SPACE_ID};

/// The address below which a hole hunt's result has to stay, because what
/// asks for one asks for 32-bit addressability.
const TWO_GB_LIM: usize = 0x8000_0000;

// os.h's space attributes and protections, and the mman flags the C
// headers may or may not have; rs-offsets.c emits 0 for a flag the
// platform lacks, which is how the C's #ifdefs spell themselves here.
const IS_GUARD_PAGE: c_int = crate::offsets::IS_GUARD_PAGE as c_int;
const ALLOCATE_LOW: c_int = crate::offsets::ALLOCATE_LOW as c_int;
const MOVABLE: c_int = crate::offsets::MOVABLE as c_int;
const OS_VM_PROT_ALL: c_int = crate::offsets::OS_VM_PROT_ALL as c_int;
const OS_VM_PROT_NONE: c_int = crate::offsets::OS_VM_PROT_NONE as c_int;
const MAP_STACK: c_int = crate::offsets::MAP_STACK as c_int;
const MAP_32BIT: c_int = crate::offsets::MAP_32BIT as c_int;
const MAP_FIXED_NOREPLACE: c_int = crate::offsets::MAP_FIXED_NOREPLACE as c_int;

unsafe extern "C" {
    // The stdio the failure paths use; the crate's own standard library
    // counterpart is no_std.
    fn fopen(path: *const c_char, mode: *const c_char) -> *mut libc::FILE;
    fn fclose(stream: *mut libc::FILE) -> c_int;
    fn fgets(buffer: *mut c_char, size: c_int, stream: *mut libc::FILE) -> *mut c_char;
    fn getc(stream: *mut libc::FILE) -> c_int;
    fn fprintf(stream: *mut c_void, format: *const c_char, ...) -> c_int;
    fn snprintf(buffer: *mut c_char, size: usize, format: *const c_char, ...) -> c_int;
    fn perror(message: *const c_char);
    fn strtoul(string: *const c_char, end: *mut *mut c_char, base: c_int) -> c_ulong;
    fn madvise(addr: *mut c_void, len: usize, advice: c_int) -> c_int;
}

/// `sbcl_mmap`: the mmap system call (mmap2 where the word size wants the
/// offset split), bypassing the C library.
///
/// # Safety
///
/// The arguments are mmap's, and the result is a mapping or MAP_FAILED.
unsafe fn sbcl_mmap(
    addr: *mut c_void,
    length: usize,
    protection: c_int,
    flags: c_int,
    fd: c_int,
    offset: i64,
) -> *mut c_void {
    // SAFETY: per the contract.
    #[cfg(target_pointer_width = "64")]
    let result = unsafe { libc::syscall(libc::SYS_mmap, addr, length, protection, flags, fd, offset) };
    // SAFETY: per the contract.
    #[cfg(not(target_pointer_width = "64"))]
    let result =
        unsafe { libc::syscall(libc::SYS_mmap2, addr, length, protection, flags, fd, offset) };
    result as *mut c_void
}

/// `sbcl_munmap`: the munmap system call.
///
/// # Safety
///
/// ADDR and LENGTH must describe a mapping.
unsafe fn sbcl_munmap(addr: *mut c_void, length: usize) -> c_int {
    // SAFETY: per the contract.
    unsafe { libc::syscall(libc::SYS_munmap, addr, length) as c_int }
}

/// `dumpmaps`: put /proc/self/maps on stderr, for when mapping failed and
/// the reason is not in errno.
///
/// # Safety
///
/// Runs at any time; it only reads the process's own maps file.
unsafe fn dumpmaps() {
    // SAFETY: per the contract.
    unsafe {
        let maps = fopen(c"/proc/self/maps".as_ptr(), c"r".as_ptr());
        if !maps.is_null() {
            let header: &[u8] = b"Dump of /proc/self/maps:\n";
            libc::write(libc::STDERR_FILENO, header.as_ptr().cast(), header.len());
            let mut line = [0u8; 512];
            while !fgets(line.as_mut_ptr().cast(), line.len() as c_int, maps).is_null() {
                let length = libc::strlen(line.as_ptr().cast());
                libc::write(libc::STDERR_FILENO, line.as_ptr().cast(), length);
            }
            fclose(maps);
        } else {
            // Couldn't read that virtual file?  Just wow.
            let mut message = [0u8; 40];
            let length = snprintf(
                message.as_mut_ptr().cast(),
                message.len(),
                c"errno %d opening maps\n".as_ptr(),
                *libc::__errno_location(),
            );
            libc::write(libc::STDERR_FILENO, message.as_ptr().cast(), length as usize);
        }
    }
}

/// `try_find_hole`: mmap LEN into the first gap in /proc/self/maps that is
/// big enough and below TWO_GB_LIM, or return null.
///
/// # Safety
///
/// Takes a mapping of the requested size; the caller owns it.
unsafe fn try_find_hole(len: usize) -> *mut c_void {
    debug_assert!(len > 0, "hole size must be positive");

    // MAP_FIXED_NOREPLACE is the point of the exercise: without it the
    // kernel may place the mapping anywhere, and the holes read from the
    // maps file are not holes at all.
    let flags =
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE | MAP_FIXED_NOREPLACE;
    // SAFETY: per the contract.
    unsafe {
        let file = fopen(c"/proc/self/maps".as_ptr(), c"r".as_ptr());
        if file.is_null() {
            return null_mut();
        }
        let mut line = [0 as c_char; 36];
        let mut previous_high = 0usize;
        while !fgets(line.as_mut_ptr(), line.len() as c_int, file).is_null() {
            let mut endptr1: *mut c_char = null_mut();
            let mut endptr2: *mut c_char = null_mut();
            let low = strtoul(line.as_ptr(), &mut endptr1, 16) as usize;
            let high = strtoul(endptr1.add(1), &mut endptr2, 16) as usize;
            if *endptr1 != b'-' as c_char || *endptr2 != b' ' as c_char {
                break; // didn't parse correctly
            }
            let gap = low.wrapping_sub(previous_high);
            if gap >= len {
                // The first line of the maps file: try below it.  Any
                // other: try above the range before it.
                let addr = if previous_high == 0 {
                    (low.wrapping_sub(len)) as *mut c_void
                } else {
                    previous_high as *mut c_void
                };
                let actual = sbcl_mmap(
                    addr,
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    flags,
                    -1,
                    0,
                );
                if actual != libc::MAP_FAILED && actual as usize + len <= TWO_GB_LIM {
                    fclose(file);
                    return actual;
                }
                // Maybe unmap.  Probably occurs only if the FIXED_NOREPLACE
                // flag doesn't exist.
                if actual != libc::MAP_FAILED {
                    sbcl_munmap(actual, len);
                }
            }
            if high >= TWO_GB_LIM {
                break;
            }
            previous_high = high;
            loop {
                let ch = getc(file);
                if ch == libc::EOF || ch == b'\n' as c_int {
                    break;
                }
            }
        }
        fclose(file);
        null_mut()
    }
}

/// `os_alloc_gc_space`: map a space of the GC's, with the fallback that
/// hunts for a hole when the kernel reports none.
///
/// # Safety
///
/// ADDR must be null or a hint the caller may or may not get; LEN is the
/// size of the space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_alloc_gc_space(
    space_id: c_int,
    attributes: c_int,
    addr: *mut c_void,
    len: usize,
) -> *mut c_void {
    debug_assert!(len > 0, "space size must be positive");

    let protection = if attributes & IS_GUARD_PAGE != 0 {
        OS_VM_PROT_NONE
    } else {
        OS_VM_PROT_ALL
    };
    let attributes = attributes & !IS_GUARD_PAGE;
    let mut flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;
    // Stacks want no huge pages: a thread uses a few small pages at the
    // logical top of its stacks, and 2MiB pages would cost RSS and the time
    // to zero-fill for memory that is never touched.  MAP_STACK implies
    // NOHUGEPAGE only from Linux 6.8, so madvise below does it as well.
    let is_thread_memory = space_id == THREAD_STRUCT_CORE_SPACE_ID as c_int;
    if is_thread_memory && MAP_STACK != 0 {
        flags |= MAP_STACK;
    }
    if attributes & ALLOCATE_LOW != 0 && MAP_32BIT != 0 {
        flags |= MAP_32BIT;
    }
    // SAFETY: per the contract.
    unsafe {
        let mut actual = sbcl_mmap(addr, len, protection, flags, -1, 0);

        if actual == libc::MAP_FAILED && space_id == IMMOBILE_FIXEDOBJ_CORE_SPACE_ID as c_int {
            actual = try_find_hole(len);
            if actual.is_null() {
                // Ensure printing of the maps file.
                *libc::__errno_location() = libc::ENOMEM;
                actual = libc::MAP_FAILED;
            }
        }

        if actual == libc::MAP_FAILED {
            if *libc::__errno_location() == libc::ENOMEM {
                fprintf(
                    crate::os_common::sb_stderr().cast(),
                    c"os_alloc_gc_space(%d,%d,%p,%zu) failed with ENOMEM\n".as_ptr(),
                    space_id,
                    attributes,
                    addr,
                    len,
                );
            } else {
                perror(c"mmap".as_ptr());
            }
            dumpmaps();
            return null_mut(); // caller should check this
        }

        // If requested addr was 0, the MOVABLE attribute means nothing.
        if !addr.is_null() && attributes & MOVABLE == 0 && addr != actual {
            fprintf(
                crate::os_common::sb_stderr().cast(),
                c"mmap: wanted %lu bytes at %p, actually mapped at %p\n".as_ptr(),
                len as c_ulong,
                addr,
                actual,
            );
            dumpmaps();
            return null_mut();
        }

        // In case the kernel does not infer NOHUGEPAGE from MAP_STACK, do
        // it ourselves.  Failure is harmless, e.g. EINVAL from a kernel
        // built without CONFIG_TRANSPARENT_HUGEPAGE.
        if is_thread_memory {
            madvise(actual, len, libc::MADV_NOHUGEPAGE);
        }

        actual
    }
}
