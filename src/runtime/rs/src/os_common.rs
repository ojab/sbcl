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
    INSTALL_SIG_MEMORY_FAULT_HANDLER, MADV_GUARD_INSTALL, MADV_GUARD_REMOVE,
    OFFSET_THREAD__ALIEN_STACK_START, OFFSET_THREAD__BINDING_STACK_START,
    OFFSET_THREAD__CONTROL_STACK_END, OFFSET_THREAD__CONTROL_STACK_START, OFFSET_THREAD__NEXT,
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

/// The page sizes a thread's guards are computed from: thread.h's
/// STACK_GUARD_SIZE is os_vm_page_size, and the guards' own sizes are either
/// that or what the OS reports.
struct PageSizes {
    vm: usize,
    os: usize,
}

impl PageSizes {
    /// # Safety
    ///
    /// Reads the two globals; callers must not be racing a write of them
    /// (only startup sets them).
    unsafe fn of() -> Self {
        // SAFETY: per the contract.
        unsafe {
            PageSizes {
                vm: os_vm_page_size,
                os: os_reported_page_size as usize,
            }
        }
    }
}

/// The parts of a thread's layout that thread.h's guard page macros read.
struct Stacks {
    control_start: usize,
    control_end: usize,
    binding_start: usize,
    alien_start: usize,
}

impl Stacks {
    /// # Safety
    ///
    /// THREAD must be a live thread.
    unsafe fn of(thread: *mut c_void) -> Self {
        // The stack fields are `lispobj *`, i.e. plain pointers.
        /// # Safety
        ///
        /// THREAD must be live and OFFSET a `lispobj *` field of it.
        unsafe fn field(thread: *mut c_void, offset: usize) -> usize {
            // SAFETY: the caller's contract says this is a live thread.
            unsafe { *thread_field::<*mut Lispobj>(thread, offset) as usize }
        }
        // SAFETY: the fields are read per the contract; the caller holds
        // (or is) the thread.
        unsafe {
            Stacks {
                control_start: field(thread, OFFSET_THREAD__CONTROL_STACK_START),
                control_end: field(thread, OFFSET_THREAD__CONTROL_STACK_END),
                binding_start: field(thread, OFFSET_THREAD__BINDING_STACK_START),
                alien_start: field(thread, OFFSET_THREAD__ALIEN_STACK_START),
            }
        }
    }
}

/// Which way a stack grows.  thread.h selects the control stack's guard
/// addresses with LISP_FEATURE_STACK_GROWS_DOWNWARD_NOT_UPWARD; this is that
/// choice as a value, so both branches can be tested on either platform.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Growth {
    Downward,
    Upward,
}

/// The direction this runtime was built for.
const GROWTH: Growth = if cfg!(lisp_feature_stack_grows_downward_not_upward) {
    Growth::Downward
} else {
    Growth::Upward
};

/// A thread's guard pages, named as thread.h names them.  Each one is a
/// single page, protected with either PROT_NONE or (for the control stack's
/// return guard) PROT_READ.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Guard {
    ControlStackHard,
    ControlStackSoft,
    ControlStackReturn,
    BindingStackHard,
    BindingStackSoft,
    BindingStackReturn,
    AlienStackHard,
    AlienStackSoft,
    AlienStackReturn,
}

impl Guard {
    /// The byte address of this guard page, as thread.h computes it.  (Not
    /// `pub`: the tests are the only other user.)  The
    /// control stack's guards depend on which way the stack grows; the
    /// binding stack's are the top three pages of its region (it grows up)
    /// and the alien stack's are its first three (it grows up too).
    fn address(self, growth: Growth, stacks: &Stacks, pages: &PageSizes) -> usize {
        let control_hard = match growth {
            Growth::Downward => stacks.control_start,
            Growth::Upward => stacks.control_end - pages.os,
        };
        let control_soft = match growth {
            Growth::Downward => control_hard + pages.os,
            Growth::Upward => control_hard - pages.vm,
        };
        let control_return = match growth {
            Growth::Downward => control_soft + pages.vm,
            Growth::Upward => control_soft - pages.vm,
        };
        let binding_hard = stacks.binding_start + BINDING_STACK_SIZE - pages.os;
        let binding_soft = binding_hard - pages.os;
        let alien_hard = stacks.alien_start;
        let alien_soft = alien_hard + pages.os;
        match self {
            Guard::ControlStackHard => control_hard,
            Guard::ControlStackSoft => control_soft,
            Guard::ControlStackReturn => control_return,
            Guard::BindingStackHard => binding_hard,
            Guard::BindingStackSoft => binding_soft,
            Guard::BindingStackReturn => binding_soft - pages.os,
            Guard::AlienStackHard => alien_hard,
            Guard::AlienStackSoft => alien_soft,
            Guard::AlienStackReturn => alien_soft + pages.os,
        }
    }

    /// How much of the guard is protected: the control stack's soft and
    /// return guards cover a whole runtime page, because that is how large a
    /// dynamic-extent vector may be without probing the stack; the rest use
    /// the OS's page size.
    fn size(self, pages: &PageSizes) -> usize {
        match self {
            Guard::ControlStackSoft | Guard::ControlStackReturn => pages.vm,
            _ => pages.os,
        }
    }

    /// The protection the guard asks for: everything but the control stack's
    /// return guard, which is left readable so that a stack probe can tell
    /// how far it got.
    fn flags(self) -> c_int {
        match self {
            Guard::ControlStackReturn => libc::PROT_READ,
            _ => libc::PROT_NONE,
        }
    }
}

/// protect_guard_page(): take a page's protection away, or give it back.
/// madvise is better than mprotect where it is available: it marks pages
/// non-present without splitting the mapping, so a thread's stacks stay one
/// VMA instead of being broken up by their guards.
///
/// # Safety
///
/// PAGE must be page-aligned and SIZE a whole number of pages inside one
/// mapping.
unsafe fn protect_guard_page(page: usize, protect_p: bool, flags: c_int, size: usize) {
    debug_assert!(page != 0, "no guard page");
    debug_assert!(size != 0, "an empty guard is no guard");
    if flags == libc::PROT_NONE {
        // MADV_GUARD_* are Linux 6.13's; rs-offsets.c writes 0 when the
        // headers do not have them, and madvise never takes 0 as an advice.
        let advice = if protect_p {
            MADV_GUARD_INSTALL
        } else {
            MADV_GUARD_REMOVE
        };
        if advice != 0 {
            // SAFETY: madvise has no preconditions beyond a valid range; a
            // failure (an old kernel, say) just means falling back.
            if unsafe { libc::madvise(page as *mut c_void, size, advice as c_int) } == 0 {
                return;
            }
        }
    }
    let prot = if protect_p {
        flags
    } else {
        libc::PROT_READ | libc::PROT_WRITE
    };
    // SAFETY: as above, and os_protect reports its own failures.
    unsafe { os_protect(page as *mut c_void, size, prot) }
}

/// Protect or deprotect one of THREAD's guard pages.
///
/// # Safety
///
/// THREAD must be a live thread, and on a build where the C stack is the
/// control stack there are no control stack guards to move.
unsafe fn protect(guard: Guard, protect_p: bool, thread: *mut c_void) {
    debug_assert!(!thread.is_null(), "guard pages belong to a thread");
    let stacks = unsafe { Stacks::of(thread) }; // SAFETY: per the enclosing function's contract.
    let pages = unsafe { PageSizes::of() }; // SAFETY: per the enclosing function's contract.
    let address = guard.address(GROWTH, &stacks, &pages);
    // SAFETY: per the contract.
    unsafe { protect_guard_page(address, protect_p, guard.flags(), guard.size(&pages)) }
}

/// The nine entry points, called from alloc.c, gencgc.c, gc-common.c and
/// interrupt.c.
macro_rules! guard_page_functions {
    ($($name:ident => $guard:ident),* $(,)?) => {
        $(
            /// # Safety
            ///
            /// THREAD must be a live thread.
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $name(protect_p: c_int, thread: *mut c_void) {
                // SAFETY: per the contract.
                unsafe { protect(Guard::$guard, protect_p != 0, thread) }
            }
        )*
    };
}

guard_page_functions! {
    protect_control_stack_hard_guard_page => ControlStackHard,
    protect_control_stack_guard_page => ControlStackSoft,
    protect_control_stack_return_guard_page => ControlStackReturn,
    protect_binding_stack_hard_guard_page => BindingStackHard,
    protect_binding_stack_guard_page => BindingStackSoft,
    protect_binding_stack_return_guard_page => BindingStackReturn,
    protect_alien_stack_hard_guard_page => AlienStackHard,
    protect_alien_stack_guard_page => AlienStackSoft,
    protect_alien_stack_return_guard_page => AlienStackReturn,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A layout with the sizes a real x86-64 thread has, so the arithmetic
    /// below can be read against thread.h's macros.
    fn layout() -> (Stacks, PageSizes) {
        (
            Stacks {
                control_start: 0x1000_0000,
                control_end: 0x1020_0000, // 2MiB up
                binding_start: 0x1020_0000, // right above the control stack
                alien_start: 0x1030_0000,   // 1MiB up
            },
            PageSizes {
                vm: 0x8000,
                os: 0x1000,
            },
        )
    }

    #[test]
    fn a_downward_stack_is_guarded_below_its_start() {
        let (stacks, pages) = layout();
        let address = |guard: Guard| guard.address(Growth::Downward, &stacks, &pages);
        // The hard guard is the low end of the stack, the soft guard one OS
        // page above it, and the return guard one runtime page above that.
        assert_eq!(address(Guard::ControlStackHard), 0x1000_0000);
        assert_eq!(address(Guard::ControlStackSoft), 0x1000_1000);
        assert_eq!(address(Guard::ControlStackReturn), 0x1000_9000);
    }

    #[test]
    fn an_upward_stack_is_guarded_below_its_end() {
        let (stacks, pages) = layout();
        let address = |guard: Guard| guard.address(Growth::Upward, &stacks, &pages);
        assert_eq!(address(Guard::ControlStackHard), 0x101f_f000);
        assert_eq!(address(Guard::ControlStackSoft), 0x101f_7000);
        assert_eq!(address(Guard::ControlStackReturn), 0x101e_f000);
    }

    #[test]
    fn the_binding_and_alien_stacks_are_guarded_the_same_way_either_direction() {
        let (stacks, pages) = layout();
        for growth in [Growth::Downward, Growth::Upward] {
            let address = |guard: Guard| guard.address(growth, &stacks, &pages);
            // The binding stack grows up, so its guards are the top three
            // pages of its 1MiB region, below its end.
            let end = stacks.binding_start + BINDING_STACK_SIZE;
            assert_eq!(address(Guard::BindingStackHard), end - pages.os);
            assert_eq!(address(Guard::BindingStackSoft), end - 2 * pages.os);
            assert_eq!(address(Guard::BindingStackReturn), end - 3 * pages.os);
            // The alien stack's are its first three pages.
            assert_eq!(address(Guard::AlienStackHard), stacks.alien_start);
            assert_eq!(address(Guard::AlienStackSoft), stacks.alien_start + pages.os);
            assert_eq!(address(Guard::AlienStackReturn), stacks.alien_start + 2 * pages.os);
        }
    }

    #[test]
    fn only_the_control_stacks_soft_and_return_guards_are_a_runtime_page_long() {
        let (_, pages) = layout();
        for guard in [
            Guard::ControlStackSoft,
            Guard::ControlStackReturn,
        ] {
            assert_eq!(guard.size(&pages), pages.vm);
        }
        for guard in [
            Guard::ControlStackHard,
            Guard::BindingStackHard,
            Guard::BindingStackSoft,
            Guard::BindingStackReturn,
            Guard::AlienStackHard,
            Guard::AlienStackSoft,
            Guard::AlienStackReturn,
        ] {
            assert_eq!(guard.size(&pages), pages.os);
        }
    }

    #[test]
    fn only_the_control_stacks_return_guard_stays_readable() {
        for guard in [
            Guard::ControlStackHard,
            Guard::ControlStackSoft,
            Guard::BindingStackHard,
            Guard::BindingStackSoft,
            Guard::BindingStackReturn,
            Guard::AlienStackHard,
            Guard::AlienStackSoft,
            Guard::AlienStackReturn,
        ] {
            assert_eq!(guard.flags(), libc::PROT_NONE);
        }
        assert_eq!(Guard::ControlStackReturn.flags(), libc::PROT_READ);
    }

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

// ------------------------------------------------------------------
// The rest of os-common.c that is C only for want of a declaration: the
// stdio streams, one dlsym, the semaphore wrappers and the program counter of
// a signal context.  The offset of the latter, and sizeof(sem_t), are what the
// compiler reports (rs-offsets.c); nothing here states a layout.

unsafe extern "C" {
    static mut stdin: *mut libc::FILE;
    static mut stdout: *mut libc::FILE;
    static mut stderr: *mut libc::FILE;
    fn dlsym(handle: *mut c_void, name: *const core::ffi::c_char) -> *mut c_void;
    fn sem_init(sem: *mut c_void, pshared: c_int, value: c_uint) -> c_int;
    fn sem_wait(sem: *mut c_void) -> c_int;
    fn sem_post(sem: *mut c_void) -> c_int;
    fn sem_destroy(sem: *mut c_void) -> c_int;
    fn strerror(errnum: c_int) -> *const core::ffi::c_char;
}

/// `sb_stdout`: the C library's stream, so that the Rust output is buffered and
/// ordered with whatever the C code prints.
///
/// # Safety
///
/// The C library's streams are always present.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_stdout() -> *mut libc::FILE {
    // SAFETY: per the contract.
    unsafe { stdout }
}

/// `sb_stderr`.
///
/// # Safety
///
/// As for sb_stdout.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_stderr() -> *mut libc::FILE {
    // SAFETY: per the contract.
    unsafe { stderr }
}

/// `sb_stdin`.
///
/// # Safety
///
/// As for sb_stdout.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_stdin() -> *mut libc::FILE {
    // SAFETY: per the contract.
    unsafe { stdin }
}

/// `os_dlsym_default`: a symbol from the process's own namespace.
///
/// # Safety
///
/// NAME must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_dlsym_default(name: *mut core::ffi::c_char) -> *mut c_void {
    debug_assert!(!name.is_null(), "name must be non-null");
    // SAFETY: per the contract; an empty handle means the process itself.
    unsafe { dlsym(core::ptr::null_mut(), name) }
}

/// `os_unlink_runtime`: nothing to do, and the C said so too.
///
/// # Safety
///
/// No preconditions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_unlink_runtime() {}

/// The C's way of reporting a failed C library call: the message errno gives.
fn lose_errno(what: &'static [u8]) -> ! {
    let errnum = crate::support::errno();
    // SAFETY: strerror returns a NUL-terminated string for any int.
    let message = unsafe { strerror(errnum) };
    crate::support::lose_str(what, message)
}

/// `os_sem_init`: a process-private semaphore, or a report of why not.
///
/// # Safety
///
/// SEM must point at storage for a semaphore.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_sem_init(sem: *mut c_void, value: c_uint) {
    debug_assert!(!sem.is_null(), "sem must be non-null");
    // SAFETY: per the contract.
    unsafe {
        if sem_init(sem, 0, value) == -1 {
            lose_errno(b"os_sem_init(%p, %u): %s\n\0");
        }
    }
}

/// `os_sem_wait`, retrying on EINTR as the C does.
///
/// # Safety
///
/// SEM must be an initialized semaphore.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_sem_wait(sem: *mut c_void) {
    debug_assert!(!sem.is_null(), "sem must be non-null");
    // SAFETY: per the contract.
    unsafe {
        while sem_wait(sem) == -1 {
            // EINTR is the only reason to try again.
            if crate::support::errno() != 4 {
                lose_errno(b"os_sem_wait(%p): %s\n\0");
            }
        }
    }
}

/// `os_sem_post`.
///
/// # Safety
///
/// SEM must be an initialized semaphore.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_sem_post(sem: *mut c_void) {
    debug_assert!(!sem.is_null(), "sem must be non-null");
    // SAFETY: per the contract.
    unsafe {
        if sem_post(sem) == -1 {
            lose_errno(b"os_sem_post(%p): %s\n\0");
        }
    }
}

/// `os_sem_destroy`.
///
/// # Safety
///
/// SEM must be an initialized semaphore nobody else holds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_sem_destroy(sem: *mut c_void) {
    debug_assert!(!sem.is_null(), "sem must be non-null");
    // SAFETY: per the contract.
    unsafe {
        if sem_destroy(sem) == -1 {
            lose_errno(b"os_sem_destroy(%p): %s\n\0");
        }
    }
}

/// `os_context_pc`: where a signal context keeps the program counter.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_context_pc(context: *mut c_void) -> usize {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract; the offset comes from OS_CONTEXT_PC itself.
    unsafe {
        core::ptr::read_unaligned(
            (context as *const u8).add(crate::offsets::OFFSET_OS_CONTEXT_PC) as *const usize,
        )
    }
}

/// `set_os_context_pc`.
///
/// # Safety
///
/// As for os_context_pc.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn set_os_context_pc(context: *mut c_void, pc: usize) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        core::ptr::write_unaligned(
            (context as *mut u8).add(crate::offsets::OFFSET_OS_CONTEXT_PC) as *mut usize,
            pc,
        )
    }
}

/// `os_context_pc_addr`: the address of that word, for code that writes
/// through it.
///
/// # Safety
///
/// As for os_context_pc.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_context_pc_addr(context: *mut c_void) -> *mut usize {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe { (context as *mut u8).add(crate::offsets::OFFSET_OS_CONTEXT_PC) as *mut usize }
}

// ------------------------------------------------------------------
// Allocation, protection and the codeblob copy.


/// `os_allocate`: anonymous memory, from the system call rather than the C
/// library, whose mmap may be interposed (and may take a lock).
///
/// # Safety
///
/// No preconditions; the caller owns what comes back and frees it with
/// os_deallocate.
// The unit tests bring their own bump allocator (support::test_stubs):
// hopscotch's table frees nothing by design, so a real allocator would make
// the test look like a leak, and the allocation is not what it tests.
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_allocate(len: usize) -> *mut c_void {
    // SAFETY: mmap takes six words; a null address and offset ask for
    // whatever the kernel chooses, and MAP_ANONYMOUS needs no descriptor.
    let answer = unsafe {
        libc::syscall(
            libc::SYS_mmap,
            core::ptr::null_mut::<c_void>(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1 as c_int,
            0 as libc::off_t,
        )
    } as *mut c_void;
    if answer as isize == -1 {
        // MAP_FAILED; the C returned zero here.
        return core::ptr::null_mut();
    }
    answer
}

/// `os_deallocate`.
///
/// # Safety
///
/// ADDR and LEN must describe a mapping from os_allocate.
// As for os_allocate: the unit tests bring their own.
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_deallocate(addr: *mut c_void, len: usize) {
    // SAFETY: per the contract; munmap wants two words.
    unsafe {
        libc::syscall(libc::SYS_munmap, addr, len);
    }
}

/// `os_protect`: change a mapping's protection, refusing to do so for the
/// dynamic space, whose pages the garbage collector protects itself.
///
/// # Safety
///
/// ADDRESS and LENGTH must name a mapping this process owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_protect(address: *mut c_void, length: usize, prot: c_int) {
    // SAFETY: per the contract.
    unsafe {
        #[cfg(lisp_feature_soft_card_marks)]
        {
            // The C's assertion, including its guard against a core still
            // being parsed (DYNAMIC_SPACE_START is not set yet).
            if DYNAMIC_SPACE_START != 0 && crate::coalesce::find_page_index(address as *const u8) >= 0 {
                crate::support::lose(b"unexpected call to os_protect with software card marks\n\0");
            }
        }
        if libc::mprotect(address, length, prot) < 0 {
            let errnum = crate::support::errno();
            #[cfg(target_os = "linux")]
            if errnum == libc::ENOMEM {
                crate::support::lose(
                    b"An mprotect call failed with ENOMEM. This probably means that the maximum amount\n\
                      of separate memory mappings was exceeded. To increase the limit, raise\n\
                      /proc/sys/vm/max_map_count, or build SBCL with a larger GENCGC-PAGE-BYTES.\n\0",
                );
            }
            // SAFETY: the C library's stderr is always there.
            libc::fprintf(
                sb_stderr(),
                c"mprotect(%p,%lx,%d) error %d\n".as_ptr(),
                address,
                length as libc::c_ulong,
                prot,
                errnum,
            );
            crate::support::lose(b"mprotect failed\n\0");
        }
    }
}

/// `duplicate_codeblob_offheap`: a copy of CODE outside the heap, on a word
/// boundary but never on a double-word one, so that a heap scan cannot
/// mistake the copy for the object it came from.
///
/// # Safety
///
/// CODE must be a code object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn duplicate_codeblob_offheap(code: Lispobj) -> *mut Lispobj {
    debug_assert!(
        code & 15 == crate::genesis::OTHER_POINTER_LOWTAG as Lispobj,
        "code must be a pointer"
    );
    // SAFETY: per the contract.
    unsafe {
        let body = (code - crate::genesis::OTHER_POINTER_LOWTAG as Lispobj) as *mut Lispobj;
        let header: Lispobj = core::ptr::read_unaligned(body as *const Lispobj);
        let nwords = crate::print::code_total_nwords(header);
        let mem = checked_malloc((nwords + 1) * core::mem::size_of::<Lispobj>()) as *mut Lispobj;
        if (mem as usize) & 7 != 0 {
            crate::support::lose(b"this is unexpected\n\0");
        }
        // One word in, unless that would be double-word aligned, so that the
        // copy's lowtag word is never a plausible object header.
        let copy = (mem as *mut u8).add((mem as usize) & core::mem::size_of::<Lispobj>());
        core::ptr::copy_nonoverlapping(body as *const u8, copy, nwords * core::mem::size_of::<Lispobj>());
        mem
    }
}

/// `os_link_runtime`: resolve the foreign symbols the image needs, from the
/// words the system linker filled in where there is a prelinked table, and by
/// looking names up otherwise.
///
/// # Safety
///
/// VECTOR must be the linkage-info vector, and COUNT how many of its entries
/// to resolve when there is no prelinked table.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_link_runtime(vector: Lispobj, count: Lispobj) {
    // SAFETY: per the contract.
    unsafe {
        let data = crate::support::native_pointer(vector)
            .add(crate::offsets::OFFSET_VECTOR__DATA) as *const Lispobj;
        let mut name_index = 2;
        let mut linkage_index = 0;
        let table = get_alien_linkage_table_initializer();
        if !table.is_null() {
            // Every entry in the linkage vector counts as pre-linked.
            let mut n = crate::support::fixnum_value(core::ptr::read_unaligned(data)) as c_int;
            alien_linkage_table_n_prelinked = n;
            while n != 0 {
                n -= 1;
                let name = core::ptr::read_unaligned(data.add(name_index));
                debug_assert_eq!(
                    crate::support::fixnum_value(core::ptr::read_unaligned(data.add(1 + name_index)))
                        as c_int,
                    linkage_index,
                    "linkage entries are numbered in order"
                );
                let is_data = listp(name);
                let symbol_name = if is_data {
                    core::ptr::read_unaligned(crate::support::native_pointer(name) as *const Lispobj)
                } else {
                    name
                };
                debug_assert!(simple_base_string_p(symbol_name), "linkage names are base strings");
                // SAFETY: the initializer has one word per entry.
                arch_write_linkage_table_entry(
                    linkage_index,
                    core::ptr::read_unaligned(table.add(linkage_index as usize)) as *mut c_void,
                    is_data,
                );
                linkage_index += 1;
                name_index += 2;
            }
        } else {
            // No prelinked table: look up exactly COUNT names.
            let mut n = count as c_int;
            alien_linkage_table_n_prelinked = n;
            while n != 0 {
                n -= 1;
                let item = core::ptr::read_unaligned(data.add(name_index));
                let is_data = listp(item);
                let symbol_name = if is_data {
                    core::ptr::read_unaligned(crate::support::native_pointer(item) as *const Lispobj)
                } else {
                    item
                };
                let namechars = crate::support::native_pointer(symbol_name)
                    .add(crate::offsets::OFFSET_VECTOR__DATA) as *mut core::ffi::c_char;
                let result = os_dlsym_default(namechars);
                if result.is_null() {
                    // The C warns and leaves the entry unwritten, so that a
                    // missing symbol is reported when it is first called.
                    // SAFETY: stderr is always available, and the format
                    // matches the arguments.
                    libc::fprintf(
                        sb_stderr(),
                        c"Missing required foreign symbol '%s'\n".as_ptr(),
                        namechars,
                    );
                } else {
                    // SAFETY: per the C's own contract.
                    arch_write_linkage_table_entry(linkage_index, result, is_data);
                }
                linkage_index += 1;
                name_index += 2;
            }
        }
    }
}

/// `listp()`: a cons, or NIL.  The mask is the full lowtag one (15), so that
/// an other-pointer (15) is not mistaken for a list pointer (7).
fn listp(obj: Lispobj) -> bool {
    obj & 15 == crate::genesis::LIST_POINTER_LOWTAG as Lispobj
}

/// `simple_base_string_p()`: a simple-base-string, whose bytes follow the
/// vector's header.
///
/// # Safety
///
/// OBJ must be a pointer to an object.
unsafe fn simple_base_string_p(obj: Lispobj) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let header: Lispobj = core::ptr::read_unaligned(crate::support::native_pointer(obj) as *const Lispobj);
        crate::support::header_widetag(header) as u32 == crate::genesis::SIMPLE_BASE_STRING_WIDETAG
    }
}

unsafe extern "C" {
    /// The words a linker resolved for the alien linkage table, or null when
    /// this build has none (rs-offsets' off_gc case).
    fn get_alien_linkage_table_initializer() -> *const usize;
    /// Write one entry of the alien linkage table.
    fn arch_write_linkage_table_entry(index: c_int, value: *mut c_void, is_data: bool);
}

/// `libpath`: the contrib directory's place relative to the runtime's home.
///
/// The C build defines this in os-common.c along with the rest of the file's
/// globals; with the file ported, it is here.  C reads it through an
/// `extern char libpath[]`, so the name and the array shape matter.
#[unsafe(no_mangle)]
pub static mut libpath: [u8; 12] = *b"../lib/sbcl\0";

/// `sbcl_runtime_home`: where the runtime found itself.  initialize_lisp sets
/// it, and the core search reads it.
#[unsafe(no_mangle)]
pub static mut sbcl_runtime_home: *mut core::ffi::c_char = core::ptr::null_mut();

/// How many of the alien linkage table's entries came pre-linked; save.c
/// records it in the core.
#[unsafe(no_mangle)]
pub static mut alien_linkage_table_n_prelinked: c_int = 0;
