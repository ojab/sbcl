//! The portable half of os-common.c.
//!
//! os-common.c is a grab bag: page and stack sizes, errno, semaphores,
//! dlopen, core mapping, signal-context accessors, guard pages, and the ELF
//! core writer.  What is here is the part that is not OS-, arch- or
//! file-format-specific: the sizes and flags the runtime publishes, the
//! predicates that ask "is this address managed by the runtime", the
//! allocation helpers, and errno.  The rest stays in C, which is where the
//! kernel interfaces and the arch macros live.
//!
//! The variables are C's own (C reads and writes them by name), so they
//! keep their C types; the sizes they start at are C macros that a build
//! can override with CFLAGS, so they come from rs-offsets.c rather than
//! being repeated.

#![cfg(not(lisp_feature_win32))]

use core::ffi::{c_int, c_uint, c_void};

use crate::genesis::{BACKEND_PAGE_BYTES, STATIC_SPACE_SIZE};
use crate::offsets::{
    ALIEN_STACK_SIZE, BINDING_STACK_SIZE, DEFAULT_CONTROL_STACK_SIZE,
    INSTALL_SIG_MEMORY_FAULT_HANDLER, OFFSET_THREAD__CONTROL_STACK_END,
    OFFSET_THREAD__CONTROL_STACK_START, OFFSET_THREAD__BINDING_STACK_START, OFFSET_THREAD__NEXT,
};
use crate::support::{Lispobj, immobile_space_p, lose_size};

/// os_vm_page_size: the pages the runtime manages its spaces in, which
/// need not be the OS's (see the comment in os-common.c).  Everything that
/// rounds an address to a page uses this.
#[unsafe(no_mangle)]
pub static mut os_vm_page_size: usize = BACKEND_PAGE_BYTES as usize;

/// os_reported_page_size: what the OS says its page size is, which is what
/// the kernel would really like to be asked for.
#[unsafe(no_mangle)]
pub static mut os_reported_page_size: c_int = 0;

/// The stack sizes new threads get.  These may be changed at runtime, but
/// not concurrently with MAKE-THREAD or a foreign callback.
#[unsafe(no_mangle)]
pub static mut thread_control_stack_size: c_uint = DEFAULT_CONTROL_STACK_SIZE as c_uint;
#[unsafe(no_mangle)]
pub static mut thread_binding_stack_size: c_uint = BINDING_STACK_SIZE as c_uint;
/// Exposed to Lisp for pthread_create when the control stack is not the C
/// stack.
#[unsafe(no_mangle)]
pub static mut thread_alien_stack_size: c_uint = ALIEN_STACK_SIZE as c_uint;

/// Expose to Lisp the value of the preprocessor define.  Don't touch!
#[unsafe(no_mangle)]
pub static mut install_sig_memory_fault_handler: c_int = INSTALL_SIG_MEMORY_FAULT_HANDLER as c_int;

/// With the address sanitizer the signal contexts need indirection this
/// early in startup; see the comment in os-common.c.
#[unsafe(no_mangle)]
pub static mut enable_tls_indirection_preinit: core::ffi::c_char =
    crate::offsets::ADDRESS_SANITIZER as core::ffi::c_char;

unsafe extern "C" {
    // globals.h: the spaces the predicates below test, and the thread list.
    static READ_ONLY_SPACE_START: usize;
    static READ_ONLY_SPACE_END: usize;
    static STATIC_SPACE_START: usize;
    static DYNAMIC_SPACE_START: usize;
    static mut dynamic_space_size: usize;
    #[cfg(not(lisp_feature_immobile_space))]
    static TEXT_SPACE_START: usize;
    #[cfg(not(lisp_feature_immobile_space))]
    static text_space_highwatermark: *mut Lispobj;
    #[cfg(lisp_feature_permgen)]
    static permgen_bounds: [usize; 2];
    #[cfg(lisp_feature_permgen)]
    static permgen_space_free_pointer: *mut Lispobj;
    #[cfg(lisp_feature_darwin_jit)]
    static STATIC_CODE_SPACE_START: usize;
    #[cfg(lisp_feature_darwin_jit)]
    static STATIC_CODE_SPACE_END: usize;
    static all_threads: *mut c_void;
}

/// sb_query_os_page_size(): ask the OS what its page size is.  Called once
/// at startup, before anything else wants it.
#[unsafe(no_mangle)]
pub extern "C" fn sb_query_os_page_size() {
    // SAFETY: a plain global; getpagesize has no preconditions.
    unsafe {
        // getpagesize(), which the vendored libc does not declare, is
        // sysconf(_SC_PAGESIZE).
        os_reported_page_size = libc::sysconf(libc::_SC_PAGESIZE) as c_int;
    }
}

/// The start of a struct thread's field at OFFSET, as a pointer to it.
///
/// # Safety
///
/// THREAD must be null or a live thread.
unsafe fn thread_field<T>(thread: *mut c_void, offset: usize) -> *mut T {
    // SAFETY: per the contract.
    unsafe { thread.cast::<u8>().add(offset).cast::<T>() }
}

/// The thread after THREAD in the runtime's list, or null at the end.
///
/// # Safety
///
/// THREAD must be null or a live thread.
unsafe fn next_thread(thread: *mut c_void) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe { *thread_field::<*mut c_void>(thread, OFFSET_THREAD__NEXT) }
}

/// gc_managed_heap_space_p(): is ADDR inside one of the spaces the GC
/// manages?  (Not a stack, and not necessarily a valid object.)
#[unsafe(no_mangle)]
pub extern "C" fn gc_managed_heap_space_p(addr: Lispobj) -> bool {
    // SAFETY: plain globals.
    unsafe {
        if (READ_ONLY_SPACE_START..READ_ONLY_SPACE_END).contains(&addr)
            || (STATIC_SPACE_START..STATIC_SPACE_START + STATIC_SPACE_SIZE as usize).contains(&addr)
        {
            return true;
        }
        #[cfg(lisp_feature_generational)]
        if (DYNAMIC_SPACE_START..DYNAMIC_SPACE_START + dynamic_space_size).contains(&addr) {
            return true;
        }
        #[cfg(lisp_feature_immobile_space)]
        if immobile_space_p(addr) {
            return true;
        }
        #[cfg(not(lisp_feature_generational))]
        {
            if (DYNAMIC_0_SPACE_START..DYNAMIC_0_SPACE_START + dynamic_space_size).contains(&addr)
                || (DYNAMIC_1_SPACE_START..DYNAMIC_1_SPACE_START + dynamic_space_size).contains(&addr)
            {
                return true;
            }
        }
        // Builds without immobile space keep code in its own space.
        #[cfg(not(lisp_feature_immobile_space))]
        if (TEXT_SPACE_START..text_space_highwatermark as usize).contains(&addr) {
            return true;
        }
        #[cfg(lisp_feature_permgen)]
        if (permgen_bounds[0]..permgen_space_free_pointer as usize).contains(&addr) {
            return true;
        }
        #[cfg(lisp_feature_darwin_jit)]
        if (STATIC_CODE_SPACE_START..STATIC_CODE_SPACE_END).contains(&addr) {
            return true;
        }
    }
    false
}

/// is_in_stack_space(): is PTR inside any thread's control stack?  Note
/// that the C code compares the end inclusively.
#[unsafe(no_mangle)]
pub extern "C" fn is_in_stack_space(ptr: Lispobj) -> bool {
    // SAFETY: the thread list is the runtime's; each entry is a live
    // thread while we walk it (the caller holds the world, or is one
    // thread looking at itself).
    // SAFETY: per the enclosing function's contract.
    unsafe {
        let mut thread = all_threads;
        while !thread.is_null() {
            let start = *thread_field::<*mut Lispobj>(thread, OFFSET_THREAD__CONTROL_STACK_START)
                as usize;
            let end = *thread_field::<*mut Lispobj>(thread, OFFSET_THREAD__CONTROL_STACK_END)
                as usize;
            if (start..=end).contains(&ptr) {
                return true;
            }
            thread = next_thread(thread);
        }
    }
    false
}

/// gc_managed_addr_p(): is ADDR inside a managed space or a thread's
/// stacks?  This is the test for "the runtime could plausibly have put
/// something here", used when guessing whether a word is a pointer.
#[unsafe(no_mangle)]
pub extern "C" fn gc_managed_addr_p(addr: Lispobj) -> bool {
    if gc_managed_heap_space_p(addr) {
        return true;
    }
    // SAFETY: as for is_in_stack_space.
    unsafe {
        let mut thread = all_threads;
        while !thread.is_null() {
            let control_start =
                *thread_field::<*mut Lispobj>(thread, OFFSET_THREAD__CONTROL_STACK_START) as usize;
            let control_end =
                *thread_field::<*mut Lispobj>(thread, OFFSET_THREAD__CONTROL_STACK_END) as usize;
            if (control_start..control_end).contains(&addr) {
                return true;
            }
            let binding_start =
                *thread_field::<*mut Lispobj>(thread, OFFSET_THREAD__BINDING_STACK_START) as usize;
            if (binding_start..binding_start + BINDING_STACK_SIZE).contains(&addr) {
                return true;
            }
            thread = next_thread(thread);
        }
    }
    false
}

/// checked_malloc(): malloc, or lose.  The C code's callers-free-what-they
/// -get arrangement is unchanged; this only reports failure instead of
/// handing back null.
#[unsafe(no_mangle)]
pub extern "C" fn checked_malloc(size: usize) -> *mut c_void {
    // SAFETY: malloc's own contract.
    let result = unsafe { libc::malloc(size) };
    if result.is_null() {
        lose_size(b"malloc(%zu) failure\0", size);
    }
    result
}

/// copied_string(): a malloced copy of a C string.
///
/// # Safety
///
/// STRING must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn copied_string(string: *mut core::ffi::c_char) -> *mut core::ffi::c_char {
    debug_assert!(!string.is_null(), "copied_string wants a string");
    // SAFETY: per the contract.
    unsafe {
        let length = libc::strlen(string);
        let copy = checked_malloc(length + 1).cast::<core::ffi::c_char>();
        libc::memcpy(
            copy.cast(),
            string.cast(),
            length + 1,
        );
        copy
    }
}

/// os_get_errno(): the C library's errno, for Lisp.
#[unsafe(no_mangle)]
pub extern "C" fn os_get_errno() -> c_int {
    crate::support::errno()
}

/// os_set_errno(): set errno from Lisp.
#[unsafe(no_mangle)]
pub extern "C" fn os_set_errno(new_errno: c_int) {
    crate::support::set_errno(new_errno);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sizes_start_where_the_c_macros_say() {
        // SAFETY: these are read outside any runtime, so nothing else can
        // be touching them.  (Copying them out first avoids holding a
        // reference to a mutable static.)
        // SAFETY: per the enclosing function's contract.
        let (control, binding, alien, page, handler, sanitizer) = unsafe {
            (
                thread_control_stack_size,
                thread_binding_stack_size,
                thread_alien_stack_size,
                os_vm_page_size,
                install_sig_memory_fault_handler,
                enable_tls_indirection_preinit,
            )
        };
        assert_eq!(control, DEFAULT_CONTROL_STACK_SIZE as c_uint);
        assert_eq!(binding, BINDING_STACK_SIZE as c_uint);
        assert_eq!(alien, ALIEN_STACK_SIZE as c_uint);
        assert_eq!(page, BACKEND_PAGE_BYTES as usize);
        assert_eq!(handler, INSTALL_SIG_MEMORY_FAULT_HANDLER as c_int);
        assert_eq!(sanitizer, crate::offsets::ADDRESS_SANITIZER as core::ffi::c_char);
    }
}
