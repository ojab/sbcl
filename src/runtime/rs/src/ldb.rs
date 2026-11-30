//! ldb.c: the standalone low-level debugger's own code - loading a crash
//! dump back into a fresh process, the runtime functions a process that never
//! starts Lisp has to stub out, and main().
//!
//! Only the ldb binary has this module: it is compiled with the `ldb` cargo
//! feature, so that the same library can serve sbcl, where a second main()
//! would be one too many.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

use crate::crash_dump::{CrashPreamble, CrashThreadPreamble, CRASH_PREAMBLE_SIGNATURE};
use crate::genesis::{
    DEFAULT_DYNAMIC_SPACE_SIZE, DYNAMIC_CORE_SPACE_ID, FIXEDOBJ_SPACE_SIZE, GENCGC_CARD_BYTES,
    GENCGC_PAGE_BYTES, IMMOBILE_CARD_BYTES, IMMOBILE_FIXEDOBJ_CORE_SPACE_ID,
    IMMOBILE_TEXT_CORE_SPACE_ID, PERMGEN_CORE_SPACE_ID, READ_ONLY_CORE_SPACE_ID,
    STATIC_CORE_SPACE_ID, STATIC_SPACE_SIZE,
};
use crate::support::{gc_assert, lose, Lispobj, N_WORD_BYTES};

// The C globals: the spaces this process maps the dump into, the GC's tables,
// the thread chain, and the entry points all of that lives in.
#[allow(non_upper_case_globals)]
unsafe extern "C" {
    // globals.h: the spaces this process maps the dump into.
    static mut STATIC_SPACE_START: usize;
    static mut DYNAMIC_SPACE_START: usize;
    static mut READ_ONLY_SPACE_START: usize;
    #[link_name = "READ_ONLY_SPACE_END"]
    static mut READ_ONLY_SPACE_END: usize;
    static mut permgen_bounds: [usize; 2];
    static mut FIXEDOBJ_SPACE_START: usize;
    static mut TEXT_SPACE_START: usize;
    static mut static_space_free_pointer: *mut Lispobj;
    static mut read_only_space_free_pointer: *mut Lispobj;
    static mut permgen_space_free_pointer: *mut Lispobj;
    static mut fixedobj_free_pointer: *mut Lispobj;
    static mut text_space_highwatermark: *mut Lispobj;
    static mut text_space_size: u32;
    static mut next_free_page: i64;
    static mut page_table_pages: i64;
    static mut dynamic_space_size: usize;
    static mut page_table: *mut c_void;
    static mut gc_card_mark: *mut u8;
    static mut gc_card_table_nbits: c_int;
    static mut gc_card_table_mask: i64;
    static mut linkage_space: *mut Lispobj;
    #[cfg(lisp_feature_mark_region_gc)]
    static mut allocation_bitmap: *mut u8;
    #[cfg(lisp_feature_mark_region_gc)]
    static mut line_bytemap: *mut u8;
    #[cfg(lisp_feature_mark_region_gc)]
    static mut line_count: i64;
    static mut fixedobj_pages: *mut c_void;
    static mut text_page_genmask: *mut u8;
    static mut text_page_touched_bits: *mut c_int;
    static mut tlsf_page_sso: *mut i16;
    static mut tlsf_mem_start: *mut Lispobj;
    static mut tlsf_control: *mut c_void;
    static mut all_threads: *mut c_void;
    static mut gencgc_verbose: c_int;
    static mut lisp_package_vector: Lispobj;
    static mut sb_sprof_enabled: c_char;

    // The runtime's own entry points.
    fn os_alloc_gc_space(space_id: c_int, attributes: c_int, addr: *mut u8, length: usize) -> *mut u8;
    fn gc_allocate_ptes();
    fn gc_init();
    fn recompute_gen_bytes_allocated();
    fn print_generation_stats();
    fn gc_init_immobile();
    fn calc_immobile_space_bounds();
    fn write_protect_immobile_space();
    fn os_preinit(argv: *mut *mut c_char, envp: *mut *mut c_char) -> bool;
    fn sb_query_os_page_size();
    fn calc_asm_routine_bounds();
    fn ldb_monitor();
    fn setjmp(env: *mut c_void) -> c_int;

    fn sb_assign_current_thread(th: *mut c_void);
    fn alloc_thread_struct(spaces: *mut c_void, control_stack_size: u32) -> *mut c_void;
    fn protect_control_stack_hard_guard_page(dummy: *mut c_void, th: *mut c_void);
    fn protect_control_stack_guard_page(dummy: *mut c_void, th: *mut c_void);
    fn protect_binding_stack_hard_guard_page(dummy: *mut c_void, th: *mut c_void);
    fn protect_binding_stack_guard_page(dummy: *mut c_void, th: *mut c_void);
    fn search_dynamic_space(pointer: *mut c_void) -> *mut Lispobj;
    static mut thread_control_stack_size: u32;
    static mut dynamic_values_bytes: i32;
    fn os_context_register_addr(context: *mut c_void, offset: i32) -> *mut Lispobj;
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, n: usize) -> isize;
    fn close(fd: c_int) -> c_int;
    fn malloc(size: usize) -> *mut c_void;
    fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
    fn strncmp(a: *const c_char, b: *const c_char, n: usize) -> c_int;
    fn fprintf(stream: *mut c_void, format: *const c_char, ...) -> c_int;
    fn printf(format: *const c_char, ...) -> c_int;
    fn putc(c: c_int, stream: *mut c_void) -> c_int;
    fn exit(status: c_int) -> !;
    static mut stderr: *mut c_void;
}

/// `lisp_startup_options`, which coreparse.c refers to: a struct with one
/// char in it, and the size the C compiler reports is asserted below.
#[unsafe(no_mangle)]
pub static mut lisp_startup_options: [u8; 1] = [0];

/// `sbcl_runtime`, which os-common.c refers to: the name the runtime was
/// started under, and nothing in ldb sets it.
#[unsafe(no_mangle)]
pub static mut sbcl_runtime: *mut c_char = core::ptr::null_mut();

/// glibc x86-64's `jmp_buf`: `struct __jmp_buf_tag[1]`, which is the mangle
/// state, the signal mask and the mask-saved flag.
#[repr(C, align(8))]
pub struct JmpBuf([u64; 25]);

/// Where `lose()` longjmps back to.  interr.c refers to it by name.
#[unsafe(no_mangle)]
pub static mut ldb_toplevel: JmpBuf = JmpBuf([0; 25]);

/// How many words' worth of shift a byte count is.
const WORD_SHIFT: u32 = 3;



/// The word at a byte offset from BASE.
///
/// # Safety
///
/// BASE must be readable at OFFSET.
unsafe fn arg_at(base: *const c_void, offset: usize) -> usize {
    // SAFETY: per the contract.
    unsafe { core::ptr::read_unaligned((base as *const u8).add(offset) as *const usize) }
}

/// `write_TLS()`: a symbol's thread-local value.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn write_tls(thread: *mut c_void, tlsindex: usize, value: Lispobj) {
    // SAFETY: per the contract.
    unsafe { core::ptr::write_unaligned((thread as *mut u8).add(tlsindex) as *mut Lispobj, value) }
}

/// `alloc_thread_struct` plus the guard pages that come with it: the loader
/// has no thread machinery of its own, so it borrows the runtime's.
///
/// # Safety
///
/// Called once per thread of the dump, before the heap is walked.
unsafe fn alloc_thread() -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        let th = alloc_thread_struct(ptr::null_mut(), thread_control_stack_size);
        protect_control_stack_hard_guard_page(ptr::null_mut(), th);
        protect_control_stack_guard_page(ptr::null_mut(), th);
        protect_binding_stack_hard_guard_page(ptr::null_mut(), th);
        protect_binding_stack_guard_page(ptr::null_mut(), th);
        th
    }
}

/// Put the dump's stack pointer where the context will look for it.
///
/// # Safety
///
/// CONTEXT must be a live interrupt context.
unsafe fn fixup_context(context: *mut c_void, stackptr: *mut usize) {
    // SAFETY: per the contract.
    unsafe {
        #[cfg(lisp_feature_c_stack_is_control_stack)]
        {
            *os_context_register_addr(context, crate::offsets::REG_SP as i32) = stackptr as usize;
            debug_assert_eq!(
                *os_context_register_addr(context, crate::offsets::REG_SP as i32),
                stackptr as usize,
                "the stack pointer must be where the context keeps its registers"
            );
        }
        #[cfg(not(lisp_feature_c_stack_is_control_stack))]
        {
            *os_context_register_addr(context, crate::offsets::REG_CSP as i32) = stackptr as usize;
        }
    }
}

/// `struct thread` as the dump left it, so the loader can restore the parts
/// that are the *process's* rather than the dump's.
///
/// # Safety
///
/// TH must be a live thread.
unsafe fn capture_thread(th: *mut c_void, preserve: *mut u8) {
    // SAFETY: per the contract.
    unsafe {
        core::ptr::copy_nonoverlapping(
            th as *const u8,
            preserve,
            crate::offsets::SIZEOF_THREAD,
        )
    }
}

/// Copy the dump's thread struct back over the fresh one, but keep the fresh
/// allocation regions: the rest of the dump is read into them.
///
/// # Safety
///
/// TH must be a live thread and PRESERVE a capture of it.
unsafe fn restore_thread(th: *mut c_void, preserve: *mut u8) {
    // SAFETY: per the contract.
    unsafe {
        for offset in [
            crate::offsets::OFFSET_THREAD__BOXED_TLAB,
            crate::offsets::OFFSET_THREAD__CONS_TLAB,
            crate::offsets::OFFSET_THREAD__MIXED_TLAB,
            crate::offsets::OFFSET_THREAD__SYMBOL_TLAB,
            crate::offsets::OFFSET_THREAD__SYS_MIXED_TLAB,
            crate::offsets::OFFSET_THREAD__SYS_CONS_TLAB,
        ] {
            let region = crate::offsets::SIZEOF_ALLOC_REGION;
            core::ptr::copy_nonoverlapping(
                (th as *const u8).add(offset),
                preserve.add(offset),
                region,
            );
        }
        core::ptr::copy_nonoverlapping(
            preserve as *const u8,
            th as *mut u8,
            crate::offsets::SIZEOF_THREAD - N_WORD_BYTES,
        );
    }
}

/// The name of the Lisp thread TH stands for, or null.
///
/// # Safety
///
/// TH must be a live thread.
unsafe fn thread_lisp_name(th: *mut c_void) -> *mut c_char {
    // SAFETY: per the contract.
    unsafe {
        let lisp_thread = arg_at(th, crate::offsets::OFFSET_THREAD__LISP_THREAD);
        if lisp_thread == 0
            || lisp_thread & crate::genesis::LOWTAG_MASK as usize
                != crate::genesis::INSTANCE_POINTER_LOWTAG as usize
        {
            return core::ptr::null_mut();
        }
        let instance =
            (lisp_thread - crate::genesis::INSTANCE_POINTER_LOWTAG as usize) as *const c_void;
        let name = arg_at(instance, crate::offsets::OFFSET_THREAD_INSTANCE___NAME) as Lispobj;
        if name == 0 || !crate::os_common::gc_managed_addr_p(name) {
            return core::ptr::null_mut();
        }
        let header: Lispobj =
            core::ptr::read_unaligned(crate::support::native_pointer(name) as *const Lispobj);
        if crate::support::header_widetag(header) as u32 != crate::genesis::SIMPLE_BASE_STRING_WIDETAG
        {
            return core::ptr::null_mut();
        }
        (crate::support::native_pointer(name) as *mut u8).add(crate::offsets::OFFSET_VECTOR__DATA)
            as *mut c_char
    }
}

/// `find_page_index()`: which page of dynamic space ADDR is in, or -1.
///
/// # Safety
///
/// Dynamic space must be mapped.
unsafe fn find_page_index(addr: *const c_void) -> i64 {
    // SAFETY: per the contract.
    unsafe {
        let index =
            ((addr as usize).wrapping_sub(DYNAMIC_SPACE_START)) / GENCGC_PAGE_BYTES as usize;
        if index < page_table_pages as usize {
            index as i64
        } else {
            -1
        }
    }
}

/// `is_code(page_table[i].type)`: whether that page holds code.
///
/// # Safety
///
/// Dynamic space must be mapped and INDEX a page within it.
unsafe fn page_type_is_code(index: i64) -> bool {
    // SAFETY: per the contract.
    unsafe {
        if index < 0 {
            return false;
        }
        let entry = (page_table as *const u8).add(index as usize * crate::offsets::SIZEOF_PAGE);
        let page_type = *entry.add(crate::offsets::OFFSET_PAGE__TYPE);
        (page_type & crate::offsets::PAGE_TYPE_MASK as u8) == crate::offsets::PAGE_TYPE_CODE as u8
    }
}

/// `checked_read`: a labelled section of the dump, refusing a file whose
/// sections are not the ones this loader needs.
///
/// # Safety
///
/// BUF must be writable for N bytes, or null when N is zero.
unsafe fn checked_read(section: &[u8], fd: c_int, buf: *mut c_void, n: usize) -> usize {
    // SAFETY: per the contract.
    unsafe {
        let mut label = [0 as c_char; 8];
        if read(fd, label.as_mut_ptr() as *mut c_void, 8) != 8
            || strncmp(label.as_ptr(), section.as_ptr() as *const c_char, 8) != 0
        {
            lose(b"section messup\n");
        }
        if n != 0 {
            if read(fd, buf, n) != n as isize {
                lose(b"read failed\n");
            }
            fprintf(
                stderr,
                c"%s: %zx bytes\n".as_ptr(),
                section.as_ptr() as *const c_char,
                n + 8,
            );
        }
        n + 8
    }
}

/// `load_gc_crashdump`: map the spaces back where the writer found them, fill
/// them from the file, and let the allocator and the GC know about it.
///
/// # Safety
///
/// Called once, before anything else touches the heap.
pub unsafe extern "C" fn load_gc_crashdump(pathname: *mut c_char) -> c_int {
    debug_assert!(!pathname.is_null(), "pathname must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let fd = open(pathname, 0 /* O_RDONLY */);
        if fd < 0 {
            fprintf(stderr, c"can't open %s\n".as_ptr(), pathname);
            exit(1);
        }
        let mut preamble: CrashPreamble = core::mem::zeroed();
        let mut thread_preamble: CrashThreadPreamble = core::mem::zeroed();
        checked_read(b"preamble\0", fd, &mut preamble as *mut _ as *mut c_void, core::mem::size_of::<CrashPreamble>());
        printf(
            c"static=%lx nbytes=%x\n".as_ptr(),
            preamble.static_start,
            preamble.static_nbytes as c_int,
        );
        printf(
            c"heap_start=%lx npages=%d\n".as_ptr(),
            preamble.dynspace_start,
            preamble.dynspace_npages_used as c_int,
        );
        // pin_dynspace_code is for display only: it is recomputed from the
        // threads' values of *GC-PIN-CODE-PAGES*.
        printf(
            c"sprof_enabled=%d pin_dynspace_code=%d packages=%p\n".as_ptr(),
            preamble.sprof_enabled as c_int,
            preamble.pin_dynspace_code as c_int,
            preamble.lisp_package_vector as *mut c_void,
        );
        lisp_package_vector = preamble.lisp_package_vector;
        sb_sprof_enabled = preamble.sprof_enabled;
        if preamble.signature != CRASH_PREAMBLE_SIGNATURE {
            lose(b"Can't load crashdump: bad header\n");
        }
        if preamble.card_size as u32 != GENCGC_CARD_BYTES {
            lose(b"Can't load crashdump: memory parameters differ\n");
        }
        gc_card_table_nbits = preamble.card_table_nbits;
        gc_card_table_mask = (1i64 << gc_card_table_nbits) - 1;

        // linkage space
        linkage_space = os_alloc_gc_space(
            0,
            0,
            preamble.linkage_start as *mut u8,
            preamble.linkage_nbytes,
        ).cast::<Lispobj>();
        checked_read(
            b"linkage\0",
            fd,
            linkage_space as *mut c_void,
            preamble.linkage_nbytes,
        );

        // static and read-only
        STATIC_SPACE_START = os_alloc_gc_space(
            STATIC_CORE_SPACE_ID as c_int,
            0,
            preamble.static_start as *mut u8,
            STATIC_SPACE_SIZE as usize + (1 + gc_card_table_mask as usize),
        ).cast::<u8>() as usize;
        printf(
            c"static: wanted %lx got %lx\n".as_ptr(),
            preamble.static_start,
            STATIC_SPACE_START,
        );
        checked_read(
            b"static\0",
            fd,
            STATIC_SPACE_START as *mut c_void,
            preamble.static_nbytes,
        );
        static_space_free_pointer = (preamble.static_freeptr - preamble.static_start
            + STATIC_SPACE_START) as *mut Lispobj;
        if preamble.readonly_nbytes == 0 {
            checked_read(b"R/O\0", fd, ptr::null_mut(), 0);
        } else {
            let actual = os_alloc_gc_space(
                READ_ONLY_CORE_SPACE_ID as c_int,
                0,
                preamble.readonly_start as *mut u8,
                align_up(preamble.readonly_nbytes, 4096),
            );
            if actual as usize != preamble.readonly_start {
                fprintf(
                    stderr,
                    c"WARNING: wanted R/O space @ %p but got %p\n".as_ptr(),
                    preamble.readonly_start as *mut c_void,
                    actual,
                );
            }
            checked_read(b"R/O\0", fd, actual.cast::<c_void>(), preamble.readonly_nbytes);
            READ_ONLY_SPACE_START = actual as usize;
            READ_ONLY_SPACE_END = READ_ONLY_SPACE_START + preamble.readonly_nbytes;
            read_only_space_free_pointer = READ_ONLY_SPACE_END as *mut Lispobj;
        }
        if preamble.permgen_nbytes == 0 {
            checked_read(b"perm\0", fd, ptr::null_mut(), 0);
        } else {
            let actual = os_alloc_gc_space(
                PERMGEN_CORE_SPACE_ID as c_int,
                0,
                preamble.permgen_start as *mut u8,
                align_up(preamble.permgen_nbytes, 4096),
            );
            if actual as usize != preamble.permgen_start {
                lose(b"Couldn't map permgen as required\n");
            }
            checked_read(b"perm\0", fd, preamble.permgen_start as *mut c_void, preamble.permgen_nbytes);
            permgen_bounds[0] = preamble.permgen_start;
            permgen_space_free_pointer =
                (preamble.permgen_start + preamble.permgen_nbytes) as *mut Lispobj;
        }

        // dynamic space, its page table, and the card marks
        page_table_pages = preamble.dynspace_npages_total;
        gc_allocate_ptes();
        dynamic_space_size = preamble.dynspace_npages_total as usize * GENCGC_PAGE_BYTES as usize;
        next_free_page = preamble.dynspace_npages_used;
        DYNAMIC_SPACE_START = preamble.dynspace_start;
        let dynspace_nbytes = preamble.dynspace_npages_used as usize * GENCGC_PAGE_BYTES as usize;
        let dynspace = os_alloc_gc_space(
            DYNAMIC_CORE_SPACE_ID as c_int,
            0,
            preamble.dynspace_start as *mut u8,
            DEFAULT_DYNAMIC_SPACE_SIZE as usize,
        );
        if dynspace as usize != preamble.dynspace_start {
            lose(b"Didn't map dynamic space where expected\n");
        }
        DYNAMIC_SPACE_START = dynspace as usize;
        checked_read(b"dynamic\0", fd, dynspace.cast::<c_void>(), dynspace_nbytes);
        fprintf(
            stderr,
            c"snapshot: %ld pages in use (%ld bytes)\n".as_ptr(),
            next_free_page,
            dynspace_nbytes as i64,
        );
        checked_read(
            b"PTE\0",
            fd,
            page_table,
            crate::offsets::SIZEOF_PAGE * next_free_page as usize,
        );
        checked_read(
            b"cardmark\0",
            fd,
            gc_card_mark as *mut c_void,
            1 + gc_card_table_mask as usize,
        );
        // The GC has to know how big dynamic space is, so this is after the
        // preamble rather than before it.
        gc_init();
        #[cfg(lisp_feature_mark_region_gc)]
        {
            checked_read(
                b"allocated\0",
                fd,
                allocation_bitmap as *mut c_void,
                bitmap_size(next_free_page as usize),
            );
            checked_read(b"linemap\0", fd, line_bytemap as *mut c_void, line_count as usize);
        }
        recompute_gen_bytes_allocated();
        print_generation_stats();

        // immobile space
        gc_assert(preamble.fixedobj_size as u32 == FIXEDOBJ_SPACE_SIZE, b"fixedobj size differs\n");
        gc_assert(preamble.text_size as usize == text_space_size as usize, b"text size differs\n");
        FIXEDOBJ_SPACE_START = preamble.fixedobj_start;
        TEXT_SPACE_START = preamble.text_start;
        fixedobj_free_pointer = preamble.fixedobj_free_pointer as *mut Lispobj;
        text_space_highwatermark = preamble.text_space_highwatermark as *mut Lispobj;
        os_alloc_gc_space(
            IMMOBILE_FIXEDOBJ_CORE_SPACE_ID as c_int,
            0,
            FIXEDOBJ_SPACE_START as *mut u8,
            FIXEDOBJ_SPACE_SIZE as usize,
        );
        os_alloc_gc_space(
            IMMOBILE_TEXT_CORE_SPACE_ID as c_int,
            0,
            TEXT_SPACE_START as *mut u8,
            text_space_size as usize,
        );
        gc_init_immobile();
        calc_immobile_space_bounds();
        let mut usage = fixedobj_free_pointer as usize - FIXEDOBJ_SPACE_START;
        checked_read(b"fixedobj\0", fd, FIXEDOBJ_SPACE_START as *mut c_void, usage);
        let total_npages = FIXEDOBJ_SPACE_SIZE as usize / IMMOBILE_CARD_BYTES as usize;
        checked_read(
            b"fixedobj_PTE\0",
            fd,
            fixedobj_pages,
            total_npages * crate::offsets::SIZEOF_FIXEDOBJ_PAGE,
        );
        usage = text_space_highwatermark as usize - TEXT_SPACE_START;
        let tlsf_memory_end = (TEXT_SPACE_START + text_space_size as usize) as *mut c_char;
        tlsf_mem_start = preamble.tlsf_mem_start as *mut Lispobj;
        fprintf(stderr, c"tlsf_mem_start=%p\n".as_ptr(), tlsf_mem_start);
        let tlsf_memory_size = tlsf_memory_end as usize - tlsf_mem_start as usize;
        checked_read(
            b"text\0",
            fd,
            TEXT_SPACE_START as *mut c_void,
            usage + 3 * N_WORD_BYTES,
        );
        memcpy(
            tlsf_memory_end.sub(3 * N_WORD_BYTES) as *mut c_void,
            preamble.sentinel_block.as_ptr() as *const c_void,
            3 * N_WORD_BYTES,
        );
        let total_npages = text_space_size as usize / IMMOBILE_CARD_BYTES as usize;
        let n_bitmap_elts = align_up(total_npages, 32) / 32;
        checked_read(
            b"text_gen\0",
            fd,
            text_page_genmask as *mut c_void,
            total_npages,
        );
        checked_read(
            b"text_WP\0",
            fd,
            text_page_touched_bits as *mut c_void,
            n_bitmap_elts * core::mem::size_of::<c_int>(),
        );
        // The TLSF control was mapped by gc_init_immobile.
        fprintf(
            stderr,
            c"TLSF control was @ %p, currently @ %p\n".as_ptr(),
            preamble.tlsf_control_address,
            tlsf_control,
        );
        checked_read(
            b"TLSF_control\0",
            fd,
            tlsf_control,
            preamble.tlsf_control_size as usize,
        );
        let n_tlsf_pages = tlsf_memory_size / IMMOBILE_CARD_BYTES as usize;
        fprintf(stderr, c"%d TLSF pages\n".as_ptr(), n_tlsf_pages);
        tlsf_page_sso = malloc(n_tlsf_pages * core::mem::size_of::<i16>()) as *mut i16;
        checked_read(
            b"TLSF_sso\0",
            fd,
            tlsf_page_sso as *mut c_void,
            n_tlsf_pages * core::mem::size_of::<i16>(),
        );
        write_protect_immobile_space();

        // the threads, each with its context, its stacks and its TLS
        fprintf(stderr, c"%d threads:\n".as_ptr(), preamble.nthreads);
        let mut threads: *mut c_void = ptr::null_mut();
        for _ in 0..preamble.nthreads {
            let th = alloc_thread();
            *(th as *mut u8).add(crate::offsets::OFFSET_THREAD__PREV).cast::<*mut c_void>() = ptr::null_mut();
            *(th as *mut u8).add(crate::offsets::OFFSET_THREAD__NEXT).cast::<*mut c_void>() = threads;
            if !threads.is_null() {
                *(threads as *mut u8).add(crate::offsets::OFFSET_THREAD__PREV).cast::<*mut c_void>() = th;
            }
            threads = th;
            checked_read(
                b"thread\0",
                fd,
                &mut thread_preamble as *mut _ as *mut c_void,
                core::mem::size_of::<CrashThreadPreamble>(),
            );
            let stackptr = (arg_at(th, crate::offsets::OFFSET_THREAD__CONTROL_STACK_END) as *mut usize)
                .cast::<u8>()
                .sub(thread_preamble.control_stack_nbytes) as *mut usize;
            let context = malloc(preamble.sizeof_context as usize);
            *( (th as *mut u8).add(dynamic_values_bytes as usize) as *mut *mut c_void ) = context;
            if thread_preamble.has_context != 0 {
                checked_read(b" ctxt\0", fd, context, preamble.sizeof_context as usize);
            }
            fixup_context(context, stackptr);
            checked_read(
                b" stack\0",
                fd,
                stackptr as *mut c_void,
                thread_preamble.control_stack_nbytes,
            );
            checked_read(
                b" bindings\0",
                fd,
                arg_at(th, crate::offsets::OFFSET_THREAD__BINDING_STACK_START) as *mut c_void,
                thread_preamble.binding_stack_nbytes,
            );
            // The dump's thread struct is copied over this one, but the
            // allocation regions have to be the fresh ones or the rest of the
            // dump has nowhere to go.
            let mut preserve = [0usize; 64];
            capture_thread(th, preserve.as_mut_ptr() as *mut u8);
            checked_read(b" TLS\0", fd, th, preamble.tls_size as usize);
            restore_thread(th, preserve.as_mut_ptr() as *mut u8);
            write_tls(
            th,
            crate::offsets::TLS_FREE_INTERRUPT_CONTEXT_INDEX,
            1usize << crate::genesis::N_FIXNUM_TAG_BITS,
        );
            let cname = thread_lisp_name(th);
            fprintf(
                stderr,
                c"thread @ %p originally %p, %d bind_stk words, %d val_stk words '%s'\n".as_ptr(),
                th,
                thread_preamble.address as *mut c_void,
                (thread_preamble.binding_stack_nbytes >> WORD_SHIFT) as c_int,
                (thread_preamble.control_stack_nbytes >> WORD_SHIFT) as c_int,
                cname,
            );
            // What the stack holds that the heap does not know any more: not
            // necessarily an error, so only counted and shown.
            let nwords = (thread_preamble.control_stack_nbytes >> WORD_SHIFT) as usize;
            let mut n_definitely_valid = 0;
            let mut n_dangling = 0;
            for wordindex in 0..nwords {
                let word = *stackptr.add(wordindex);
                if DYNAMIC_SPACE_START <= word
                    && word < DYNAMIC_SPACE_START + dynamic_space_size
                    && (is_lisp_pointer(word)
                        || page_type_is_code(find_page_index(word as *const c_void)))
                {
                    let found = search_dynamic_space(word as *mut c_void);
                    if found.is_null() {
                        fprintf(
                            stderr,
                            c" ! sp[%5d] = %lx (not found)\n".as_ptr(),
                            wordindex as c_int,
                            word,
                        );
                        n_dangling += 1;
                    } else {
                        n_definitely_valid += 1;
                    }
                }
            }
            fprintf(stderr, c"%d valid pointers".as_ptr(), n_definitely_valid);
            if n_dangling != 0 {
                fprintf(stderr, c" (%d dangling)".as_ptr(), n_dangling);
            }
            putc(b'\n' as c_int, stderr);
        }
        let mut signature = [0 as c_char; 8];
        checked_read(b"sig\0", fd, signature.as_mut_ptr() as *mut c_void, 8);
        gc_assert(strncmp(signature.as_ptr(), c"SB.Crash".as_ptr(), 8) == 0, b"bad trailer\n");
        let mut extra: c_char = 0;
        gc_assert(read(fd, &mut extra as *mut c_char as *mut c_void, 1) == 0, b"trailing bytes\n");
        close(fd);
        all_threads = threads;
        sb_assign_current_thread(threads);
        0
    }
}

fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

/// `bitmap_size`: how many bytes a bitmap over N items takes.
#[cfg(lisp_feature_mark_region_gc)]
fn bitmap_size(n: usize) -> usize {
    (n + 7) / 8
}

fn is_lisp_pointer(obj: usize) -> bool {
    obj & 3 == 3
}

/// The runtime functions a process without Lisp has to provide.  sbcl gets
/// these from thread.c and stop-the-world.c, which ldb does not link.
///
/// # Safety
///
/// Unreachable in practice: they exist to satisfy the linker.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_stop_the_world() {}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_start_the_world() {}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn set_thread_state(
    thread: *mut c_void,
    state: c_char,
    sigblocked: bool,
) {
    debug_assert!(!thread.is_null(), "thread must be non-null");
    let _ = (thread, state, sigblocked);
    lose(b"can't set_thread_state\n");
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn thread_wait_until_not(undesired_state: c_int, thread: *mut c_void) -> c_int {
    debug_assert!(!thread.is_null(), "thread must be non-null");
    let _ = (undesired_state, thread);
    lose(b"can't thread_wait\n");
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sig_stop_for_gc_handler(
    signal: c_int,
    info: *mut c_void,
    context: *mut c_void,
) {
    debug_assert!(!context.is_null(), "context must be non-null");
    let _ = (signal, info, context);
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn handle_foreign_call_trigger(
    context: *mut c_void,
    fault_address: *mut c_void,
) -> c_int {
    debug_assert!(!context.is_null(), "context must be non-null");
    let _ = (context, fault_address);
    0
}
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn callback_wrapper_trampoline(arg0: Lispobj, arg1: Lispobj, arg2: Lispobj) {
    let _ = (arg0, arg1, arg2);
}

/// `main`: page size, then the dump, then the monitor.
///
/// # Safety
///
/// The process's entry point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn main(argc: c_int, argv: *mut *mut c_char, envp: *mut *mut c_char) -> c_int {
    debug_assert!(!argv.is_null(), "argv must be non-null");
    // SAFETY: per the contract.
    unsafe {
        if argc != 2 {
            fprintf(stderr, c"Usage: ldb crashdump\n".as_ptr());
            return 1;
        }
        sb_query_os_page_size();
        if setjmp(&raw mut ldb_toplevel as *mut c_void) == 0 {
            let have_hardwired_spaces = os_preinit(argv, envp);
            // Unlike ordinary startup, where personality() may turn ASLR off,
            // this cannot proceed if the preinit fails.
            if !have_hardwired_spaces {
                lose(b"failed to preinit\n");
            }
            load_gc_crashdump(*argv.add(1));
        } else {
            fprintf(
                stderr,
                c"lose() was called while loading the crashdump. Exiting\n".as_ptr(),
            );
            exit(1);
        }
        calc_asm_routine_bounds();
        gencgc_verbose = 1;
        if setjmp(&raw mut ldb_toplevel as *mut c_void) != 0 {
            fprintf(stderr, c"Back in ldb, hope everything's Ok\n".as_ptr());
        }
        ldb_monitor();
        0
    }
}
