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
    // os_protect stays in C: it holds the software-card-marks assertion,
    // which needs gc.h's find_page_index (a static inline), and it goes
    // through sys_mmap.inc's sbcl_mprotect.
    fn os_protect(address: *mut c_void, length: usize, prot: c_int);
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
