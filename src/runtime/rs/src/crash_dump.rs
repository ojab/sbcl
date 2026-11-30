//! crash-dump.h: the header a crash dump starts with, as the loader in
//! ldb.rs reads it.
//!
//! The writer is C (crash-dump.c), so these are a second statement of the
//! same layout.  What keeps them honest is the size the C compiler reports:
//! rs-offsets.c emits it and the assertions at the bottom of this file check
//! it, so a field added to the header breaks the build here rather than
//! producing a dump that loads but is wrong.

use core::ffi::{c_char, c_int, c_void};

use crate::offsets::{SIZEOF_CRASH_PREAMBLE, SIZEOF_CRASH_THREAD_PREAMBLE};
use crate::support::{Lispobj, N_WORD_BYTES};

/// One space's start and length, and the dynspace's page counts: what the
/// loader needs to map them back where the writer found them.
#[repr(C)]
#[derive(Debug)]
pub struct CrashPreamble {
    pub signature: usize,
    pub linkage_start: usize,
    pub linkage_nbytes: usize,
    pub static_start: usize,
    pub static_nbytes: usize,
    pub static_freeptr: usize,
    pub readonly_start: usize,
    pub readonly_nbytes: usize,
    pub permgen_start: usize,
    pub permgen_nbytes: usize,
    pub dynspace_start: usize,
    pub dynspace_npages_total: i64,
    pub dynspace_npages_used: i64,
    pub card_size: i32,
    pub card_table_nbits: i32,
    pub fixedobj_start: usize,
    pub fixedobj_size: usize,
    pub fixedobj_free_pointer: usize,
    pub text_start: usize,
    pub text_size: usize,
    pub tlsf_mem_start: *mut Lispobj,
    pub text_space_highwatermark: *mut Lispobj,
    pub sentinel_block: [Lispobj; 3],
    pub tlsf_control_address: *mut c_void,
    pub nthreads: i32,
    pub tls_size: i32,
    pub lisp_package_vector: Lispobj,
    pub sizeof_context: i32,
    pub tlsf_control_size: i32,
    pub sprof_enabled: c_char,
    pub pin_dynspace_code: c_char,
}

/// Where one thread's context and stacks are in the file, and how long they
/// are.  `has_context` is 0 or 1.
#[repr(C)]
#[derive(Debug)]
pub struct CrashThreadPreamble {
    pub address: usize,
    pub has_context: usize,
    pub control_stack_nbytes: usize,
    pub binding_stack_nbytes: usize,
}

unsafe extern "C" {
    // The spaces the writer snapshots and the GC's own state, all plain
    // globals; and the three facts only C can state (the page table's entry
    // sizes, the TLS length, and how a dump is framed).
    static mut STATIC_SPACE_START: usize;
    static mut DYNAMIC_SPACE_START: usize;
    static mut READ_ONLY_SPACE_START: usize;
    static mut static_space_free_pointer: *mut Lispobj;
    static mut read_only_space_free_pointer: *mut Lispobj;
    static mut permgen_bounds: [usize; 2];
    static mut permgen_space_free_pointer: *mut Lispobj;
    static mut linkage_space: *mut Lispobj;
    static mut next_free_page: i64;
    static mut dynamic_space_size: usize;
    static mut page_table: *mut c_void;
    static mut gc_card_mark: *mut u8;
    static mut gc_card_table_nbits: i32;
    static mut gc_card_table_mask: i64;
    #[cfg(lisp_feature_mark_region_gc)]
    static mut allocation_bitmap: *mut u8;
    #[cfg(lisp_feature_mark_region_gc)]
    static mut line_bytemap: *mut u8;
    #[cfg(lisp_feature_mark_region_gc)]
    static mut line_count: i64;
    #[cfg(lisp_feature_immobile_space)]
    #[link_name = "FIXEDOBJ_SPACE_START"]
    static mut FIXEDOBJ_SPACE_START: usize;
    #[cfg(lisp_feature_immobile_space)]
    #[link_name = "TEXT_SPACE_START"]
    static mut TEXT_SPACE_START: usize;
    #[cfg(lisp_feature_immobile_space)]
    static mut fixedobj_free_pointer: *mut Lispobj;
    #[cfg(lisp_feature_immobile_space)]
    static mut text_space_highwatermark: *mut Lispobj;
    #[cfg(lisp_feature_immobile_space)]
    static mut text_space_size: u32;
    #[cfg(lisp_feature_immobile_space)]
    static mut fixedobj_pages: *mut u8;
    #[cfg(lisp_feature_immobile_space)]
    static mut text_page_genmask: *mut u8;
    #[cfg(lisp_feature_immobile_space)]
    static mut text_page_touched_bits: *mut i32;
    #[cfg(lisp_feature_immobile_space)]
    static mut tlsf_page_sso: *mut i16;
    #[cfg(lisp_feature_immobile_space)]
    static mut tlsf_mem_start: *mut Lispobj;
    #[cfg(lisp_feature_immobile_space)]
    static mut tlsf_control: *mut c_void;
    #[cfg(lisp_feature_immobile_space)]
    fn tlsf_size() -> usize;
    static mut lisp_package_vector: Lispobj;
    static mut sb_sprof_enabled: c_char;
    static mut pin_all_dynamic_space_code: c_int;
    static mut all_threads: *mut c_void;
    static mut dynamic_values_bytes: i32;
    fn sb_current_thread() -> *mut c_void;
    fn gc_stop_the_world();
    fn gc_start_the_world();
    fn gc_close_thread_regions(th: *mut c_void, flag: i32);
    fn gc_close_collector_regions(flag: i32);
    fn os_context_register_addr(context: *mut c_void, offset: i32) -> *mut Lispobj;
    fn open(path: *const c_char, flags: i32, ...) -> i32;
    fn write(fd: i32, buf: *const c_void, n: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn _exit(status: i32) -> !;
    fn fprintf(stream: *mut c_void, format: *const c_char, ...) -> i32;
    fn snprintf(buf: *mut c_char, n: usize, format: *const c_char, ...) -> i32;
    fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
    static mut stderr: *mut c_void;
}

/// The word at a byte offset from BASE.
///
/// # Safety
///
/// BASE must be readable at OFFSET.
unsafe fn arg_at(base: *const c_void, offset: usize) -> usize {
    // SAFETY: per the contract.
    unsafe { core::ptr::read_unaligned((base as *const u8).add(offset) as *const usize) }
}

/// `read_TLS()`: a symbol's thread-local value.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn read_tls(thread: *mut c_void, tlsindex: usize) -> Lispobj {
    // SAFETY: per the contract.
    unsafe { core::ptr::read_unaligned((thread as *mut u8).add(tlsindex) as *const Lispobj) }
}

/// `nth_interrupt_context()`: one of a thread's saved contexts.
///
/// # Safety
///
/// TH must be a live thread.
unsafe fn nth_context(th: *mut c_void, index: i32) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        let extra = (th as *mut u8).add(dynamic_values_bytes as usize);
        core::ptr::read_unaligned(extra.add(index as usize * N_WORD_BYTES) as *const *mut c_void)
    }
}

/// `suspend_other_threads`: the heap holds still while it is written.
///
/// # Safety
///
/// Called from the debugger, which owns the world.
pub unsafe fn suspend_world() {
    // SAFETY: per the contract.
    unsafe {
        gc_stop_the_world();
        // Each thread's stop-for-gc handler could close its own region; this
        // loop does it instead, as the C does.
        let mut th = all_threads;
        while !th.is_null() {
            gc_close_thread_regions(th, 0);
            th = arg_at(th, crate::offsets::OFFSET_THREAD__NEXT) as *mut c_void;
        }
        gc_close_collector_regions(0);
    }
}

/// `unsuspend_other_threads`.
///
/// # Safety
///
/// As above.
pub unsafe fn unsuspend_world() {
    // SAFETY: per the contract.
    unsafe { gc_start_the_world() }
}

/// The writer's state: how many bytes it has written, where, and whether to
/// say so.
struct FileWriter {
    total: i64,
    fd: i32,
    verbose: bool,
}

/// `checked_write`: one labelled section, refusing a short write.
///
/// # Safety
///
/// BUF must be readable for NBYTES.
unsafe fn checked_write(
    section: &[u8],
    writer: &mut FileWriter,
    buf: *const c_void,
    nbytes: usize,
) {
    // SAFETY: per the contract.
    unsafe {
        let mut label = [0 as c_char; 8];
        let n = section.len().min(8);
        core::ptr::copy_nonoverlapping(section.as_ptr() as *const c_char, label.as_mut_ptr(), n);
        if write(writer.fd, label.as_ptr() as *const c_void, 8) != 8
            || write(writer.fd, buf, nbytes) != nbytes as isize
        {
            crate::support::lose(b"short write\n");
        }
        if writer.verbose {
            fprintf(
                stderr,
                c"%.8s: %lx bytes\n".as_ptr(),
                section.as_ptr() as *const c_char,
                (nbytes + 8) as i64,
            );
        }
        writer.total += (nbytes + 8) as i64;
    }
}

/// `save_gc_crashdump`: write the heap out as a file ldb can load.
///
/// # Safety
///
/// Called with the world stopped, so that the heap holds still while it is
/// copied.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn save_gc_crashdump(
    pathname: *mut c_char,
    cur_thread_approx_stackptr: *mut Lispobj,
    verbose: bool,
) {
    debug_assert!(!pathname.is_null(), "pathname must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let fd = open(pathname, 0o1 | 0o100 | 0o1000, 0o666); // O_WRONLY|O_CREAT|O_TRUNC
        let mut nthreads = 0;
        let mut th = all_threads;
        while !th.is_null() {
            nthreads += 1;
            th = arg_at(th, crate::offsets::OFFSET_THREAD__NEXT) as *mut c_void;
        }
        if verbose {
            fprintf(stderr, c"save: %d threads\n".as_ptr(), nthreads);
        }
        let nbytes_heap = next_free_page as usize * crate::genesis::GENCGC_PAGE_BYTES as usize;
        // SYMBOL(FREE_TLS_INDEX)->value: the thread's TLS length, a fixnum in
        // the symbol's value slot.
        let free_tls_index =
            (STATIC_SPACE_START + crate::offsets::FREE_TLS_INDEX_OFFSET) as *const Lispobj;
        let nbytes_tls = crate::support::fixnum_value(arg_at(
            free_tls_index as *const c_void,
            crate::offsets::OFFSET_SYMBOL__VALUE,
        )) as i32;

        let mut preamble: CrashPreamble = core::mem::zeroed();
        preamble.signature = CRASH_PREAMBLE_SIGNATURE;
        preamble.linkage_start = linkage_space as usize;
        preamble.linkage_nbytes = crate::offsets::LISP_LINKAGE_SPACE_SIZE;
        preamble.static_start = STATIC_SPACE_START;
        // Checking all of static space is easier than separating out the
        // constants at the end.
        preamble.static_nbytes = crate::genesis::STATIC_SPACE_SIZE as usize;
        preamble.static_freeptr = static_space_free_pointer as usize;
        preamble.readonly_start = READ_ONLY_SPACE_START;
        preamble.readonly_nbytes = read_only_space_free_pointer as usize - READ_ONLY_SPACE_START;
        preamble.permgen_start = permgen_bounds[0];
        preamble.permgen_nbytes = permgen_space_free_pointer as usize - permgen_bounds[0];
        preamble.dynspace_start = DYNAMIC_SPACE_START;
        preamble.dynspace_npages_total =
            (dynamic_space_size / crate::genesis::GENCGC_PAGE_BYTES as usize) as i64;
        preamble.dynspace_npages_used = next_free_page;
        preamble.card_size = crate::genesis::GENCGC_CARD_BYTES as i32;
        preamble.card_table_nbits = gc_card_table_nbits;
        preamble.nthreads = nthreads;
        preamble.tls_size = nbytes_tls;
        preamble.lisp_package_vector = lisp_package_vector;
        preamble.sprof_enabled = sb_sprof_enabled;
        preamble.pin_dynspace_code = pin_all_dynamic_space_code as c_char;
        preamble.sizeof_context = crate::offsets::SIZEOF_OS_CONTEXT as i32;

        #[cfg(lisp_feature_immobile_space)]
        {
            let tlsf_memory_end = TEXT_SPACE_START + text_space_size as usize;
            preamble.fixedobj_start = FIXEDOBJ_SPACE_START;
            preamble.fixedobj_size = crate::genesis::FIXEDOBJ_SPACE_SIZE as usize;
            preamble.fixedobj_free_pointer = fixedobj_free_pointer as usize;
            preamble.text_start = TEXT_SPACE_START;
            preamble.text_size = text_space_size as usize;
            preamble.text_space_highwatermark = text_space_highwatermark;
            preamble.tlsf_mem_start = tlsf_mem_start;
            preamble.tlsf_control_address = tlsf_control;
            preamble.tlsf_control_size = tlsf_size() as i32;
            memcpy(
                preamble.sentinel_block.as_mut_ptr() as *mut c_void,
                (tlsf_memory_end - 3 * N_WORD_BYTES) as *const c_void,
                3 * N_WORD_BYTES,
            );
        }

        let mut writer = FileWriter {
            total: 0,
            fd,
            verbose,
        };
        checked_write(
            b"preamble",
            &mut writer,
            &preamble as *const _ as *const c_void,
            core::mem::size_of::<CrashPreamble>(),
        );
        checked_write(
            b"linkage",
            &mut writer,
            linkage_space as *const c_void,
            preamble.linkage_nbytes,
        );
        checked_write(
            b"static",
            &mut writer,
            STATIC_SPACE_START as *const c_void,
            preamble.static_nbytes,
        );
        checked_write(
            b"R/O",
            &mut writer,
            READ_ONLY_SPACE_START as *const c_void,
            preamble.readonly_nbytes,
        );
        checked_write(
            b"perm",
            &mut writer,
            preamble.permgen_start as *const c_void,
            preamble.permgen_nbytes,
        );
        checked_write(
            b"dynamic",
            &mut writer,
            DYNAMIC_SPACE_START as *const c_void,
            nbytes_heap,
        );
        checked_write(
            b"PTE",
            &mut writer,
            page_table,
            crate::offsets::SIZEOF_PAGE * next_free_page as usize,
        );
        checked_write(
            b"cardmark",
            &mut writer,
            gc_card_mark as *const c_void,
            1 + gc_card_table_mask as usize,
        );
        #[cfg(lisp_feature_mark_region_gc)]
        {
            checked_write(
                b"allocated",
                &mut writer,
                allocation_bitmap as *const c_void,
                (next_free_page as usize).div_ceil(8),
            );
            checked_write(
                b"linemap",
                &mut writer,
                line_bytemap as *const c_void,
                line_count as usize,
            );
        }
        #[cfg(lisp_feature_immobile_space)]
        {
            let mut usage = fixedobj_free_pointer as usize - FIXEDOBJ_SPACE_START;
            checked_write(
                b"fixedobj",
                &mut writer,
                FIXEDOBJ_SPACE_START as *const c_void,
                usage,
            );
            let total_npages = crate::genesis::FIXEDOBJ_SPACE_SIZE as usize
                / crate::genesis::IMMOBILE_CARD_BYTES as usize;
            checked_write(
                b"fixedobj_PTE",
                &mut writer,
                fixedobj_pages as *const c_void,
                total_npages * crate::offsets::SIZEOF_FIXEDOBJ_PAGE,
            );
            usage = text_space_highwatermark as usize - TEXT_SPACE_START;
            checked_write(
                b"text",
                &mut writer,
                TEXT_SPACE_START as *const c_void,
                usage + 3 * N_WORD_BYTES,
            );
            let total_npages =
                text_space_size as usize / crate::genesis::IMMOBILE_CARD_BYTES as usize;
            let n_bitmap_elts = total_npages.div_ceil(32);
            checked_write(
                b"text_gen",
                &mut writer,
                text_page_genmask as *const c_void,
                total_npages,
            );
            checked_write(
                b"text_WP",
                &mut writer,
                text_page_touched_bits as *const c_void,
                n_bitmap_elts * core::mem::size_of::<i32>(),
            );
            checked_write(
                b"TLSF_control",
                &mut writer,
                tlsf_control,
                preamble.tlsf_control_size as usize,
            );
            let tlsf_memory_size =
                TEXT_SPACE_START + text_space_size as usize - tlsf_mem_start as usize;
            let n_tlsf_pages = tlsf_memory_size / crate::genesis::IMMOBILE_CARD_BYTES as usize;
            checked_write(
                b"TLSF_sso",
                &mut writer,
                tlsf_page_sso as *const c_void,
                n_tlsf_pages * core::mem::size_of::<i16>(),
            );
        }

        let mut th = all_threads;
        while !th.is_null() {
            let next = arg_at(th, crate::offsets::OFFSET_THREAD__NEXT) as *mut c_void;
            let ici = crate::support::fixnum_value(read_tls(
                th,
                crate::offsets::TLS_FREE_INTERRUPT_CONTEXT_INDEX,
            )) as i32;
            let context = nth_context(th, 0);
            let sp: usize;
            if ici != 0 {
                #[cfg(lisp_feature_c_stack_is_control_stack)]
                {
                    sp = *os_context_register_addr(context, crate::offsets::REG_SP as i32);
                }
                #[cfg(not(lisp_feature_c_stack_is_control_stack))]
                {
                    sp =
                        *os_context_register_addr(context, crate::offsets::REG_CSP as i32) as usize;
                }
            } else if arg_at(th, crate::offsets::OFFSET_THREAD__STATE_WORD)
                == crate::offsets::STATE_DEAD
            {
                debug_assert_eq!(
                    arg_at(th, crate::offsets::OFFSET_THREAD__BINDING_STACK_POINTER),
                    arg_at(th, crate::offsets::OFFSET_THREAD__BINDING_STACK_START),
                    "a dead thread's binding stack must be its start"
                );
                // FIXME: assumes the stack grows down
                sp = arg_at(th, crate::offsets::OFFSET_THREAD__CONTROL_STACK_END);
            } else if th != sb_current_thread() {
                let mut msg = [0 as c_char; 80];
                let n = snprintf(
                    msg.as_mut_ptr(),
                    msg.len(),
                    c"thread %p state %d - No stackptr for crash dump\n".as_ptr(),
                    th,
                    arg_at(th, crate::offsets::OFFSET_THREAD__STATE_WORD) as i32,
                );
                write(2, msg.as_ptr() as *const c_void, n as usize);
                _exit(1);
            } else {
                #[cfg(lisp_feature_c_stack_is_control_stack)]
                {
                    sp = cur_thread_approx_stackptr as usize;
                }
                #[cfg(not(lisp_feature_c_stack_is_control_stack))]
                {
                    sp = arg_at(th, crate::offsets::OFFSET_THREAD__CONTROL_STACK_POINTER);
                }
            }
            #[cfg(lisp_feature_c_stack_is_control_stack)]
            let (nbytes_control_stack, nbytes_binding_stack) = (
                arg_at(th, crate::offsets::OFFSET_THREAD__CONTROL_STACK_END) - sp, // grows down
                arg_at(th, crate::offsets::OFFSET_THREAD__BINDING_STACK_POINTER)
                    - arg_at(th, crate::offsets::OFFSET_THREAD__BINDING_STACK_START),
            );
            #[cfg(not(lisp_feature_c_stack_is_control_stack))]
            let (nbytes_control_stack, nbytes_binding_stack) = (
                sp - arg_at(th, crate::offsets::OFFSET_THREAD__CONTROL_STACK_START), // grows up
                arg_at(th, crate::offsets::OFFSET_THREAD__BINDING_STACK_POINTER)
                    - arg_at(th, crate::offsets::OFFSET_THREAD__BINDING_STACK_START),
            );
            let thread_preamble = CrashThreadPreamble {
                address: th as usize,
                has_context: if ici != 0 { 1 } else { 0 },
                control_stack_nbytes: nbytes_control_stack,
                binding_stack_nbytes: nbytes_binding_stack,
            };
            checked_write(
                b"thread",
                &mut writer,
                &thread_preamble as *const _ as *const c_void,
                core::mem::size_of::<CrashThreadPreamble>(),
            );
            // 0 or 1 contexts, then the control stack, the binding stack, and
            // the thread's TLS.
            if ici != 0 {
                checked_write(
                    b" ctxt",
                    &mut writer,
                    context,
                    preamble.sizeof_context as usize,
                );
            }
            #[cfg(lisp_feature_c_stack_is_control_stack)]
            checked_write(
                b" stack",
                &mut writer,
                sp as *const c_void,
                nbytes_control_stack,
            );
            #[cfg(not(lisp_feature_c_stack_is_control_stack))]
            checked_write(
                b" stack",
                &mut writer,
                arg_at(th, crate::offsets::OFFSET_THREAD__CONTROL_STACK_START) as *const c_void,
                nbytes_control_stack,
            );
            checked_write(
                b" bindings",
                &mut writer,
                arg_at(th, crate::offsets::OFFSET_THREAD__BINDING_STACK_START) as *const c_void,
                nbytes_binding_stack,
            );
            checked_write(b" TLS", &mut writer, th, nbytes_tls as usize);
            th = next;
        }
        checked_write(
            b"sig",
            &mut writer,
            c"SB.Crash".as_ptr() as *const c_void,
            8,
        );
        close(fd);
        if verbose {
            fprintf(stderr, c"Total: %ld bytes\n".as_ptr(), writer.total);
        }
    }
}

/// The marker that says a file's sections are the ones this loader wants: the
/// two header sizes, so that adding a field to either is a signature mismatch
/// rather than a misread.
pub const CRASH_PREAMBLE_SIGNATURE: usize =
    (SIZEOF_CRASH_PREAMBLE << 16) | SIZEOF_CRASH_THREAD_PREAMBLE;

// The layouts have to be the C compiler's, or a field would be read from the
// wrong place in the file.
const _: () = assert!(
    core::mem::size_of::<CrashPreamble>() == SIZEOF_CRASH_PREAMBLE,
    "CrashPreamble does not match struct crash_preamble"
);
const _: () = assert!(
    core::mem::size_of::<CrashThreadPreamble>() == SIZEOF_CRASH_THREAD_PREAMBLE,
    "CrashThreadPreamble does not match struct crash_thread_preamble"
);
