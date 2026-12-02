//! The low-level debugger: monitor.c's commands, read one at a time from a
//! command line and run against the heap they were given.
//!
//! The commands share the parsing in `parse` and the printing in `print`;
//! what is here is the dispatch and the commands themselves.  Anything that
//! needs a header's idea of a field or a macro is a small C function (in
//! monitor.c, compiled into both builds), because the layouts come from
//! genesis and only the C compiler knows them.

use crate::genesis::{CONS_SIZE, GENCGC_PAGE_BYTES, WIDETAG_MASK};
use crate::offsets::{OFFSET_CONS__CAR, OFFSET_CONS__CDR, WIDETAG_NAMES};
use crate::os_common::{gc_managed_addr_p, gc_managed_heap_space_p};
use crate::parse::{more_p, parse_addr, parse_number, parse_token};
use crate::print::{Iochannel, lowtag_of};
use crate::support::{Lispobj, N_WORD_BYTES, header_widetag, is_lisp_pointer, layout_object};
use libc::{FILE, c_char, c_int, c_void};

/// LOWTAG_MASK: the tag bits of a lispobj.
const LOWTAG_MASK: usize = 7;

unsafe extern "C" {
    // The runtime's own entry points and globals.  What used to be one C
    // function per field is field arithmetic over offsets the C compiler
    // reports (see rs-offsets.c), so this is only the things that really
    // are C's: a function call, a global, or a TLS slot.
    fn gc_gen_of(obj: Lispobj, defaultval: c_int) -> i8;
    #[cfg(lisp_feature_mark_region_gc)]
    fn allocation_bit_marked(addr: *const c_void) -> bool;
    static mut sizetab: [Option<unsafe extern "C" fn(*mut Lispobj) -> isize>; 256];
    static mut widetag_lowtag: [u8; 256];
    fn sb_current_thread() -> *mut c_void;
    fn sb_assign_current_thread(thread: *mut c_void);
    fn os_context_register_addr(context: *mut c_void, offset: c_int) -> *mut Lispobj;
    static mut dynamic_values_bytes: c_int;
    static mut gc_active_p: bool;
    static mut from_space: i8;
    static mut new_space: i8;
    static mut gc_activitylog_file: *mut FILE;
    static mut gencgc_verbose: c_int;
    static mut pre_verify_gen_0: c_int;
    static mut verify_gens: i8;
    static mut heap_trace_verbose: c_int;
    static mut all_threads: *mut c_void;
    static mut page_table_pages: i64;
    static mut DYNAMIC_SPACE_START: usize;
    static mut gc_alloc_region: u8;
    #[cfg(lisp_feature_immobile_space)]
    static mut tlsf_control: *mut c_void;
    #[cfg(lisp_feature_immobile_space)]
    static mut tlsf_mem_start: *mut Lispobj;
    #[cfg(lisp_feature_immobile_space)]
    #[link_name = "FIXEDOBJ_SPACE_START"]
    static mut FIXEDOBJ_SPACE_START: usize;
    #[cfg(lisp_feature_immobile_space)]
    static mut fixedobj_free_pointer: *mut Lispobj;
    #[cfg(lisp_feature_backtrace_on_signal)]
    fn libunwind_backtrace(th: *mut c_void, file: *mut FILE);
    #[cfg(lisp_feature_immobile_space)]
    fn tlsf_dump_pool(control: *mut c_void, mem: *mut Lispobj, name: *const c_char);
}

/// The word at BYTE offset OFFSET from BASE.
///
/// # Safety
///
/// BASE must be readable at OFFSET.
unsafe fn arg_at(base: *const c_void, offset: usize) -> usize {
    // SAFETY: per the contract.
    unsafe { core::ptr::read_unaligned((base as *const u8).add(offset) as *const usize) }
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
            ((addr as usize).wrapping_sub(DYNAMIC_SPACE_START)) / (GENCGC_PAGE_BYTES as usize);
        if index < page_table_pages as usize {
            index as i64
        } else {
            -1
        }
    }
}

/// `is_header()`: is this word an object header rather than a cons's car?
///
/// # Safety
///
/// The widetag table is read only.
unsafe fn is_header(word: Lispobj) -> bool {
    // SAFETY: per the contract.
    unsafe { widetag_lowtag[word & WIDETAG_MASK as Lispobj] & 0x80 != 0 }
}

/// `compute_lispobj()`: the tagged lispobj at a native address.
///
/// # Safety
///
/// BASE must point at an object.
unsafe fn compute_lispobj(base: *mut Lispobj) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let header = core::ptr::read_unaligned(base);
        make_lispobj(
            base,
            (widetag_lowtag[(header & WIDETAG_MASK as Lispobj) as usize] & LOWTAG_MASK as u8)
                as usize,
        )
    }
}

/// `headerobj_size2()`: the size of the object with this header, from the
/// genesis size table.
///
/// # Safety
///
/// WHERE must point at an object with that header.
unsafe fn headerobj_size2(where_: *mut Lispobj, header: u32) -> isize {
    // SAFETY: per the contract.
    unsafe {
        match sizetab[(header as usize) & WIDETAG_MASK as usize] {
            Some(f) => f(where_),
            None => CONS_SIZE as isize,
        }
    }
}

/// `read_TLS()`: a symbol's thread-local value, at the offset genesis gives
/// the symbol's TLS slot.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn read_tls(thread: *mut c_void, tlsindex: usize) -> Lispobj {
    // SAFETY: per the contract.
    unsafe { core::ptr::read_unaligned((thread as *mut u8).add(tlsindex) as *const Lispobj) }
}

/// `write_TLS()`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn write_tls(thread: *mut c_void, tlsindex: usize, value: Lispobj) {
    // SAFETY: per the contract.
    unsafe { core::ptr::write_unaligned((thread as *mut u8).add(tlsindex) as *mut Lispobj, value) }
}

/// `free_ici`: how many interrupt contexts the thread has.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn free_ici(thread: *mut c_void) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        crate::support::fixnum_value(read_tls(
            thread,
            crate::offsets::TLS_FREE_INTERRUPT_CONTEXT_INDEX,
        )) as c_int
    }
}

/// `nth_interrupt_context()`: one of the thread's saved contexts.
///
/// # Safety
///
/// THREAD must be a live thread and INDEX one it has.
unsafe fn nth_context(thread: *mut c_void, index: c_int) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        let extra = (thread as *mut u8).add(dynamic_values_bytes as usize);
        core::ptr::read_unaligned(extra.add(index as usize * N_WORD_BYTES) as *const *mut c_void)
    }
}

/// The name of the Lisp thread TH stands for, or null: the dump (and a live
/// image) can have a thread whose Lisp object is gone or unnamed.
///
/// # Safety
///
/// TH must be a live thread.
unsafe fn thread_name(th: *mut c_void) -> *mut c_char {
    // SAFETY: per the contract.
    unsafe {
        let lisp_thread = arg_at(th, crate::offsets::OFFSET_THREAD__LISP_THREAD);
        if !crate::support::is_lisp_pointer(lisp_thread)
            || (lisp_thread as Lispobj) & LOWTAG_MASK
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
        // simple_base_string_p(): a simple-base-string, whose data starts at
        // the vector's payload.
        let header: Lispobj =
            core::ptr::read_unaligned(crate::support::native_pointer(name) as *const Lispobj);
        if crate::support::header_widetag(header) as u32
            != crate::genesis::SIMPLE_BASE_STRING_WIDETAG
        {
            return core::ptr::null_mut();
        }
        (crate::support::native_pointer(name) as *mut u8).add(crate::offsets::OFFSET_VECTOR__DATA)
            as *mut c_char
    }
}

/// One of a thread's allocation regions, by the offset of the region in the
/// thread struct: its free pointer, its end and its start.
///
/// # Safety
///
/// THREAD must be live and OFFSET one genesis gave for a region.
unsafe fn thread_region(thread: *mut c_void, offset: usize) -> [*mut usize; 3] {
    // SAFETY: per the contract.
    unsafe {
        [
            arg_at(
                thread as *const c_void,
                offset + crate::offsets::OFFSET_ALLOC_REGION__START_ADDR,
            ) as *mut usize,
            arg_at(
                thread as *const c_void,
                offset + crate::offsets::OFFSET_ALLOC_REGION__END_ADDR,
            ) as *mut usize,
            arg_at(
                thread as *const c_void,
                offset + crate::offsets::OFFSET_ALLOC_REGION__FREE_POINTER,
            ) as *mut usize,
        ]
    }
}

/// `visible()`: a byte the terminal can show, or a space.
fn visible(c: u8) -> c_int {
    if !(b' '..=b'~').contains(&c) {
        b' ' as c_int
    } else {
        c as c_int
    }
}

/// `valid_widetag_p()`: an other-immediate widetag is one spaced four apart,
/// so the low two bits are what distinguishes it.
fn valid_widetag_p(widetag: u8) -> bool {
    widetag & 3 == 1
}

/// The word at BYTE offset OFFSET from BASE.  (A lispobj* + n advances n
/// words; the genesis offsets are byte counts.)
///
/// # Safety
///
/// BASE must be readable at OFFSET.
unsafe fn field_at(base: *const Lispobj, offset: usize) -> Lispobj {
    // SAFETY: per the contract.
    unsafe { core::ptr::read_unaligned((base as *const u8).add(offset) as *const Lispobj) }
}

/// `listp()`: a cons, or NIL.
fn is_list(obj: Lispobj) -> bool {
    lowtag_of(obj) == crate::genesis::LIST_POINTER_LOWTAG as usize
}

/// `make_lispobj()`: a pointer with a lowtag.
fn make_lispobj(ptr: *const Lispobj, lowtag: usize) -> Lispobj {
    ptr as Lispobj | lowtag
}

/// The widetag's name from the genesis table, for the decoder.
fn widetag_name(widetag: usize) -> *const c_char {
    WIDETAG_NAMES[(widetag >> 2) & (WIDETAG_NAMES.len() - 1)].as_ptr()
}

/// Whether the next three bytes at PTR are PREFIX; C's `strncmp(ptr, p, 3)`.
///
/// # Safety
///
/// PTR must be readable up to its first NUL.
unsafe fn starts_with(ptr: *const c_char, prefix: &[u8]) -> bool {
    // SAFETY: the caller says the string is readable; strncmp stops at a NUL
    // too, which is what this does by comparing through to the terminator.
    unsafe {
        let mut i = 0;
        while i < prefix.len() {
            let c = *ptr.add(i) as u8;
            if c != prefix[i] {
                return false;
            }
            if c == 0 {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// `dump`: memory as words, with the characters they happen to spell, the
/// generation of a pointer, and - if asked - the boundaries of the objects.
///
/// The address and count carry over from one use to the next, as they do in
/// C: `dump` with no arguments shows the COUNT words after the last one
/// shown.
///
/// # Safety
///
/// PTR must point at a command line and IO at a live channel, as for any
/// command.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_dump_cmd(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(!ptr.is_null(), "ptr must be non-null");
    debug_assert!(!io.is_null(), "io must be non-null");
    // SAFETY: per the contract.
    unsafe {
        static mut LAST_ADDR: *mut c_char = core::ptr::null_mut();
        static mut LAST_COUNT: c_int = 20;

        let out: *mut FILE = (*io).out;
        let mut addr: *mut c_char = LAST_ADDR;
        let mut count: c_int = LAST_COUNT;
        let mut force = false;
        let mut decode = false;

        if more_p(ptr) {
            while !(*ptr).is_null() {
                if starts_with(*ptr, b"-f ") {
                    force = true;
                    *ptr = (*ptr).add(3);
                } else if starts_with(*ptr, b"-d ") {
                    decode = true;
                    *ptr = (*ptr).add(3);
                } else {
                    break;
                }
            }
            if parse_addr(ptr, !force, &mut addr, out) == 0 {
                return 0;
            }
            if more_p(ptr) && parse_number(ptr, &mut count, out) == 0 {
                return 0;
            }
        }

        if count == 0 {
            libc::fputs(c"COUNT must be non-zero.\n".as_ptr(), out);
            return 0;
        }

        LAST_COUNT = count;

        let displacement: isize = if count > 0 {
            N_WORD_BYTES as isize
        } else {
            count = -count;
            -(N_WORD_BYTES as isize)
        };

        let aligned = (addr as usize) & LOWTAG_MASK == 0;
        if decode && (!aligned || displacement < 0) {
            libc::fputs(
                c"Sorry, can only decode if aligned and stepping forward\n".as_ptr(),
                out,
            );
            decode = false;
        }
        let mut next_object: *mut Lispobj = if decode {
            addr as *mut Lispobj
        } else {
            core::ptr::null_mut()
        };

        while count > 0 {
            count -= 1;
            libc::fprintf(out, c"%p: ".as_ptr(), addr as *const c_void);
            if force || gc_managed_addr_p(addr as Lispobj) {
                let word = core::ptr::read(addr as *const u64);
                let bytes = core::slice::from_raw_parts(addr as *const u8, N_WORD_BYTES);
                libc::fprintf(
                    out,
                    c"0x%016lx | %c%c%c%c%c%c%c%c".as_ptr(),
                    word as libc::c_ulong,
                    visible(bytes[0]),
                    visible(bytes[1]),
                    visible(bytes[2]),
                    visible(bytes[3]),
                    visible(bytes[4]),
                    visible(bytes[5]),
                    visible(bytes[6]),
                    visible(bytes[7]),
                );
                // A pointer's generation, so that a stale one stands out; left
                // blank otherwise so that the column lines up.
                if aligned {
                    let pointer = core::ptr::read(addr as *const Lispobj);
                    let generation = if is_lisp_pointer(pointer) && gc_managed_heap_space_p(pointer)
                    {
                        gc_gen_of(pointer, 99) as c_int
                    } else {
                        99
                    };
                    if generation != 99 {
                        libc::fprintf(out, c" | %d".as_ptr(), generation);
                    } else {
                        libc::fputs(c"    ".as_ptr(), out);
                    }
                }
                if aligned && find_page_index(addr as *const c_void) != -1 {
                    // Whether the page has been written since the last GC.
                    #[cfg(lisp_feature_mark_region_gc)]
                    libc::fputs(
                        if cfg!(lisp_feature_mark_region_gc)
                            && allocation_bit_marked(addr as *const c_void)
                        {
                            c" *".as_ptr()
                        } else {
                            c"  ".as_ptr()
                        },
                        out,
                    );
                }
                if decode && addr as *mut Lispobj == next_object {
                    let word = core::ptr::read(addr as *const Lispobj);
                    let widetag = header_widetag(word);
                    // Only decode a widetag whose size function exists: a
                    // wrong one would crash rather than print.
                    if word != 0
                        && !is_lisp_pointer(word)
                        && valid_widetag_p((widetag & 0xff) as u8)
                    {
                        libc::fprintf(out, c" %s".as_ptr(), widetag_name(widetag as usize));
                        let n = headerobj_size2(next_object, widetag as u32);
                        next_object = next_object.add(n as usize);
                    } else if !is_header(word) {
                        next_object = next_object.add(CONS_SIZE as usize);
                    } else {
                        // Weirdness: stop decoding rather than guess.
                        decode = false;
                    }
                }
                libc::fputc(b'\n' as c_int, out);
            } else {
                libc::fputs(c"invalid Lisp-level address\n".as_ptr(), out);
            }
            addr = (addr as isize + displacement) as *mut c_char;
        }

        LAST_ADDR = addr;
        0
    }
}

unsafe extern "C" {
    // From gc.h and print.h: the code containing a program counter, a
    // page-table entry for an address, and Lisp's own backtrace printer.
    fn component_ptr_from_pc(pc: *mut c_char) -> *mut Lispobj;
    fn gc_show_pte(obj: Lispobj, file: *mut FILE);
    fn print_lisp_backtrace(frames: c_int, file: *mut FILE);
    // compute_lispobj() is a static inline over the space starts.
}

/// `print`: one object, in full.
///
/// # Safety
///
/// PTR must point at a command line and IO at a live channel.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_print_cmd(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    let mut obj: Lispobj = 0;
    unsafe {
        if crate::parse::parse_lispobj(ptr, &mut obj, (*io).out) != 0 {
            crate::print::print_to_iochan(obj, io);
        }
        0
    }
}

/// `code`: the code object containing a program counter.
///
/// # Safety
///
/// As for `print`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_print_code(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    let mut obj: Lispobj = 0;
    unsafe {
        if crate::parse::parse_lispobj(ptr, &mut obj, (*io).out) != 0 {
            let code = component_ptr_from_pc(obj as *mut c_char);
            if !code.is_null() {
                crate::print::print_to_iochan(
                    make_lispobj(code, crate::genesis::OTHER_POINTER_LOWTAG as usize),
                    io,
                );
            }
        }
        0
    }
}

/// `pte`: the page table entry for an address.
///
/// # Safety
///
/// As for `print`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_pte_cmd(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    let mut obj: Lispobj = 0;
    unsafe {
        if crate::parse::parse_lispobj(ptr, &mut obj, (*io).out) != 0 {
            gc_show_pte(obj, (*io).out);
        }
        0
    }
}

/// `search`: the object containing an address, if any.
///
/// # Safety
///
/// As for `print`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_search_cmd(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    unsafe {
        let out = (*io).out;
        let mut addr: *mut c_char = core::ptr::null_mut();
        if parse_addr(ptr, true, &mut addr, out) == 0 {
            return 0;
        }
        let obj = crate::search::search_all_gc_spaces(addr as *mut c_void);
        if obj.is_null() {
            libc::fputs(c"Not found\n".as_ptr(), out);
        } else {
            libc::fprintf(
                out,
                c"#x%lx\n".as_ptr(),
                compute_lispobj(obj) as libc::c_ulong,
            );
        }
        0
    }
}

/// `backtrace`: up to N frames of the current thread.
///
/// # Safety
///
/// As for `print`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_backtrace_cmd(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    unsafe {
        let out = (*io).out;
        let mut n: c_int = 100;
        if more_p(ptr) && parse_number(ptr, &mut n, out) == 0 {
            return 0;
        }
        libc::fputs(c"Backtrace:\n".as_ptr(), out);
        print_lisp_backtrace(n, out);
        0
    }
}

/// `flush`: throw away the parse tokens' storage.
///
/// # Safety
///
/// PTR and IO are unused, as in C.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_flush_cmd(_ptr: *mut *mut c_char, _io: *mut Iochannel) -> c_int {
    crate::vars::flush_vars();
    0
}

/// `exit`: leave the monitor, and with it the debugger.
///
/// # Safety
///
/// PTR and IO are unused.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_exit_cmd(_ptr: *mut *mut c_char, _io: *mut Iochannel) -> c_int {
    1
}

/// `quit`: ask first, then exit.
///
/// # Safety
///
/// As for `print`; the channel's input is read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_quit_cmd(_ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(!io.is_null(), "io must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let out = (*io).out;
        libc::fputs(c"Really quit? [y] ".as_ptr(), out);
        libc::fflush(out);
        let mut buf = [0 as c_char; 10];
        if libc::fgets(buf.as_mut_ptr(), buf.len() as c_int, (*io).input).is_null() {
            libc::fputs(c"\nUnable to read response, assuming y.\n".as_ptr(), out);
            libc::exit(1);
        }
        let first = buf[0] as u8;
        if first == b'y' || first == b'Y' || first == b'\n' {
            libc::exit(1);
        }
        0
    }
}

/// `regs`: the current thread's stack pointers.
///
/// # Safety
///
/// IO must be a live channel.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_regs_cmd(_ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(!io.is_null(), "io must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let out = (*io).out;
        libc::fprintf(
            out,
            c"CSP\t=\t%p   ".as_ptr(),
            arg_at(
                sb_current_thread(),
                crate::offsets::OFFSET_THREAD__CONTROL_STACK_POINTER,
            ) as *mut c_void,
        );
        libc::fprintf(
            out,
            c"BSP\t=\t%p\n".as_ptr(),
            arg_at(
                sb_current_thread(),
                crate::offsets::OFFSET_THREAD__BINDING_STACK_POINTER,
            ) as *mut c_void,
        );
        0
    }
}

/// `print_context()`: one interrupted state, register by register.
///
/// # Safety
///
/// CONTEXT must be a live interrupt context and IO a live channel.
unsafe fn print_context(context: *mut c_void, io: *mut Iochannel) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let out = (*io).out;
        let names = crate::regnames::lisp_register_names.0;
        for (index, name) in names.iter().enumerate() {
            libc::fprintf(out, c"%s:\t".as_ptr(), *name);
            crate::print::brief_print(
                *os_context_register_addr(context, index as c_int) as Lispobj,
                io,
            );
        }
        // On this arch the program counter is one of the registers above.
    }
}

/// `context`: one of the thread's interrupt contexts, the newest by default.
///
/// # Safety
///
/// As for `regs`; the command line is read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_print_context_cmd(
    ptr: *mut *mut c_char,
    io: *mut Iochannel,
) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    unsafe {
        let out = (*io).out;
        let free_ici = free_ici(sb_current_thread());
        if more_p(ptr) {
            let mut index: c_int = 0;
            if parse_number(ptr, &mut index, out) == 0 {
                return 0;
            }
            if index >= 0 && index < free_ici {
                libc::fprintf(
                    out,
                    c"There are %d interrupt contexts.\n".as_ptr(),
                    free_ici,
                );
                libc::fprintf(out, c"printing context %d\n".as_ptr(), index);
                print_context(nth_context(sb_current_thread(), index), io);
            } else {
                // The C prints this one to stdout rather than to the channel;
                // same text, the place it comes out is the only difference.
                libc::printf(c"There are %d interrupt contexts.\n".as_ptr(), free_ici);
            }
        } else if free_ici == 0 {
            libc::fputs(c"There are no interrupt contexts.\n".as_ptr(), out);
        } else {
            libc::fprintf(
                out,
                c"There are %d interrupt contexts.\n".as_ptr(),
                free_ici,
            );
            libc::fprintf(out, c"printing context %d\n".as_ptr(), free_ici - 1);
            print_context(nth_context(sb_current_thread(), free_ici - 1), io);
        }
        0
    }
}

/// `set_context`: make an older interrupt context the current one.
///
/// # Safety
///
/// As for `regs`; the command line is read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_set_context_cmd(
    ptr: *mut *mut c_char,
    io: *mut Iochannel,
) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    unsafe {
        let out = (*io).out;
        let free_ici = free_ici(sb_current_thread());
        let mut index: c_int = 0;
        if parse_number(ptr, &mut index, out) == 0 {
            return 0;
        }
        // An index outside the contexts this thread has would leave the
        // monitor pointing at one that does not exist, and the next command
        // to read a context would run off the end of the array.
        if index < 0 || index >= free_ici {
            libc::fprintf(
                out,
                c"There are %d interrupt contexts.\n".as_ptr(),
                free_ici,
            );
            return 0;
        }
        write_tls(
            sb_current_thread(),
            crate::offsets::TLS_FREE_INTERRUPT_CONTEXT_INDEX,
            (index as usize + 1) << crate::genesis::N_FIXNUM_TAG_BITS,
        );
        0
    }
}

/// A command: its name as typed, its help line if it has one, and its body.
struct Command {
    name: &'static core::ffi::CStr,
    help: Option<&'static core::ffi::CStr>,
    body: unsafe extern "C" fn(*mut *mut c_char, *mut Iochannel) -> c_int,
}

/// The command table, in the order `help` lists it.
static COMMANDS: &[Command] = &[
    // Commands with no help string are all at-your-own-risk.
    Command {
        name: c"help",
        help: Some(c"Display this help information."),
        body: help_cmd,
    },
    Command {
        name: c"?",
        help: Some(c"(an alias for help)"),
        body: help_cmd,
    },
    Command {
        name: c"backtrace",
        help: Some(c"Backtrace up to N frames."),
        body: sb_mon_backtrace_cmd,
    },
    Command {
        name: c"btthread",
        help: Some(c"Backtrace specified thread"),
        body: sb_mon_threadbt_cmd,
    },
    Command {
        name: c"call",
        help: Some(c"Call FUNCTION with ARG1, ARG2, ..."),
        body: sb_mon_call_cmd,
    },
    Command {
        name: c"catchers",
        help: Some(c"Print a list of all the active catchers."),
        body: sb_mon_catchers_cmd,
    },
    Command {
        name: c"context",
        help: Some(c"Print interrupt context number I."),
        body: sb_mon_print_context_cmd,
    },
    Command {
        name: c"set_context",
        help: Some(c"Set the current context."),
        body: sb_mon_set_context_cmd,
    },
    Command {
        name: c"dump",
        help: Some(c"Dump memory starting at ADDRESS for COUNT words."),
        body: sb_mon_dump_cmd,
    },
    Command {
        name: c"d",
        help: Some(c"(an alias for dump)"),
        body: sb_mon_dump_cmd,
    },
    Command {
        name: c"exit",
        help: Some(c"Exit this instance of the monitor."),
        body: sb_mon_exit_cmd,
    },
    Command {
        name: c"findpath",
        help: Some(c"Find path to an object."),
        body: sb_mon_findpath_cmd,
    },
    Command {
        name: c"flush",
        help: Some(c"Flush all temp variables."),
        body: sb_mon_flush_cmd,
    },
    Command {
        name: c"hashtable",
        help: Some(c"Dump a hashtable in detail."),
        body: sb_mon_hashtable_cmd,
    },
    Command {
        name: c"layouts",
        help: Some(c"Dump LAYOUT instances."),
        body: sb_mon_layouts_cmd,
    },
    Command {
        name: c"print",
        help: Some(c"Print object at ADDRESS."),
        body: sb_mon_print_cmd,
    },
    Command {
        name: c"p",
        help: Some(c"(an alias for print)"),
        body: sb_mon_print_cmd,
    },
    Command {
        name: c"code",
        help: Some(c"Print the code object at ADDRESS."),
        body: sb_mon_print_code,
    },
    Command {
        name: c"pte",
        help: Some(c"Page table entry for address"),
        body: sb_mon_pte_cmd,
    },
    Command {
        name: c"quit",
        help: Some(c"Quit."),
        body: sb_mon_quit_cmd,
    },
    Command {
        name: c"regs",
        help: Some(c"Display current Lisp registers."),
        body: sb_mon_regs_cmd,
    },
    Command {
        name: c"search",
        help: Some(c"Search heap for object."),
        body: sb_mon_search_cmd,
    },
    // A snapshot, best effort.
    Command {
        name: c"save",
        help: None,
        body: sb_mon_save_cmd,
    },
    Command {
        name: c"gc_and_save",
        help: None,
        body: sb_mon_gc_and_save_cmd,
    },
    Command {
        name: c"threads",
        help: Some(c"List threads"),
        body: sb_mon_threads_cmd,
    },
    // (unsafely) dump TLSF structures
    Command {
        name: c"tlsfdump",
        help: None,
        body: sb_mon_tlsf_cmd,
    },
    Command {
        name: c"verify",
        help: Some(c"Check heap invariants"),
        body: sb_mon_verify_cmd,
    },
    // This is not the right way to invoke GC.
    Command {
        name: c"gc",
        help: None,
        body: sb_mon_gc_cmd,
    },
];

/// `help`: every command that has something to say for itself.
///
/// # Safety
///
/// IO must be a live channel.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn help_cmd(_ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(!io.is_null(), "io must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let out = (*io).out;
        for command in COMMANDS {
            if let Some(help) = command.help {
                libc::fprintf(
                    out,
                    c"%s\t%s\n".as_ptr(),
                    command.name.as_ptr(),
                    help.as_ptr(),
                );
            }
        }
        0
    }
}

/// The monitor's read-eval-print loop: a prompt, a line, the longest command
/// name the line starts with, and that command.
///
/// # Safety
///
/// IO.in must be a readable stream.
unsafe fn monitor_loop(io: Iochannel) -> c_int {
    debug_assert!(
        !io.out.is_null() && !io.input.is_null(),
        "io must be a live channel"
    );
    // SAFETY: per the contract.
    unsafe {
        let mut io = io;
        let mut buf = [0 as c_char; 256];
        loop {
            libc::fputs(c"ldb> ".as_ptr(), io.out);
            libc::fflush(io.out);
            if libc::fgets(buf.as_mut_ptr(), buf.len() as c_int, io.input).is_null() {
                return 0;
            }
            let mut line = buf.as_mut_ptr();
            let token = parse_token(&mut line);
            if token.is_null() {
                continue;
            }
            // SAFETY: parse_token stops at a NUL.
            let token = core::ffi::CStr::from_ptr(token);
            let mut found: Option<&Command> = None;
            let mut ambiguous = false;
            for command in COMMANDS {
                if token == command.name {
                    found = Some(command);
                    ambiguous = false;
                    break;
                }
                // A prefix of the command's name, as strncmp(token, name,
                // strlen(token)) would have it.
                if command.name.to_bytes().starts_with(token.to_bytes()) {
                    if found.is_some() {
                        ambiguous = true;
                    } else {
                        found = Some(command);
                    }
                }
            }
            if ambiguous {
                libc::fprintf(io.out, c"``%s'' is ambiguous.\n".as_ptr(), token.as_ptr());
            } else if let Some(command) = found {
                crate::print::reset_printer();
                if (command.body)(&mut line, &mut io) != 0 {
                    return 1;
                }
            } else {
                libc::fprintf(
                    io.out,
                    c"unknown command: ``%s''\n".as_ptr(),
                    token.as_ptr(),
                );
            }
        }
    }
}

/// `ldb_monitor()`: the debugger's entry point, from the runtime or from ldb.
///
/// # Safety
///
/// Called once, with the runtime otherwise stopped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ldb_monitor() {
    // SAFETY: per the contract.
    unsafe {
        let mut io = Iochannel {
            out: core::ptr::null_mut(),
            input: core::ptr::null_mut(),
        };
        libc::printf(
            c"Welcome to LDB, a low-level debugger for the Lisp runtime environment.\n".as_ptr(),
        );
        if gc_active_p as c_int != 0 {
            libc::printf(
                c"(GC in progress, oldspace=%d, newspace=%d)\n".as_ptr(),
                from_space as c_int,
                new_space as c_int,
            );
        }
        if !gc_activitylog_file.is_null() {
            libc::fflush(gc_activitylog_file);
        }
        if io.out.is_null() {
            io.out = sb_stderr();
            io.input = sb_stdin();
            let tty = libc::fopen(c"/dev/tty".as_ptr(), c"r+".as_ptr());
            if tty.is_null() {
                libc::perror(c"Error opening /dev/tty".as_ptr());
            } else {
                io.out = tty;
                io.input = tty;
            }
        }
        if monitor_loop(io) == 0 {
            libc::exit(1);
        }
    }
}

unsafe extern "C" {
    fn sb_stderr() -> *mut FILE;
    fn sb_stdin() -> *mut FILE;
}

unsafe extern "C" {
    // The GC's own entry points, and the two symbols the monitor has to look
    // at to invoke them the way the debugger wants to.
    fn verify_heap(to: *mut Lispobj, flags: c_int) -> c_int;
    fn collect_garbage(last_gen: c_int);
}

/// `verify`: check the heap's invariants.
///
/// # Safety
///
/// Called with the world stopped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_verify_cmd(_ptr: *mut *mut c_char, _io: *mut Iochannel) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        gencgc_verbose = 1;
        crate::crash_dump::suspend_world();
        verify_heap(core::ptr::null_mut(), 0);
        crate::crash_dump::unsuspend_world();
        0
    }
}

/// `gc`: a full or partial collection, as `verify` wants to see it.
///
/// # Safety
///
/// Called with the world stopped; the command line is read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_gc_cmd(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    unsafe {
        let mut last_gen: c_int = 0;
        if more_p(ptr) && parse_number(ptr, &mut last_gen, (*io).out) == 0 {
            return 0;
        }
        gencgc_verbose = 2;
        pre_verify_gen_0 = 1;
        verify_gens = 0;
        crate::crash_dump::suspend_world();
        collect_garbage(last_gen);
        crate::crash_dump::unsuspend_world();
        0
    }
}

/// `tlsfdump`: the immobile space allocator's own idea of itself.
///
/// # Safety
///
/// Unsafe by nature, as the C says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_tlsf_cmd(_ptr: *mut *mut c_char, _io: *mut Iochannel) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        #[cfg(lisp_feature_immobile_space)]
        tlsf_dump_pool(tlsf_control, tlsf_mem_start, c"/dev/tty".as_ptr());
        0
    }
}

/// `call`: a Lisp function, a symbol, or an fdefn, with up to three
/// arguments.
///
/// # Safety
///
/// The object called must be callable, and the world stopped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_call_cmd(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    unsafe {
        let out = (*io).out;
        let mut thing: Lispobj = 0;
        crate::parse::parse_lispobj(ptr, &mut thing, out);
        let function: Lispobj;
        if lowtag_of(thing) == crate::genesis::OTHER_POINTER_LOWTAG as usize {
            let object = crate::support::native_pointer(thing) as *const Lispobj;
            let widetag = crate::support::widetag_of(object as *const u8) as u8;
            if widetag as u32 == crate::genesis::SYMBOL_WIDETAG {
                function = field_at(
                    crate::support::native_pointer(thing) as *const Lispobj,
                    crate::offsets::OFFSET_SYMBOL__FDEFN,
                );
                // An undefined function is NIL, but with linkage space a
                // symbol whose cell was never filled in has 0 there, which
                // is not a function either.
                if function == crate::support::nil() || function == 0 {
                    libc::fprintf(
                        out,
                        c"Symbol 0x%08lx is undefined.\n".as_ptr(),
                        thing as libc::c_ulong,
                    );
                    return 0;
                }
            } else if widetag as u32 == crate::genesis::FDEFN_WIDETAG {
                function = field_at(
                    crate::support::native_pointer(thing) as *const Lispobj,
                    crate::offsets::OFFSET_FDEFN__FUN,
                );
                if function == crate::support::nil() || function == 0 {
                    libc::fprintf(
                        out,
                        c"Fdefn 0x%08lx is undefined.\n".as_ptr(),
                        thing as libc::c_ulong,
                    );
                    return 0;
                }
            } else {
                libc::fprintf(
                    out,
                    c"0x%08lx is not a function pointer, symbol, or fdefn object.\n".as_ptr(),
                    thing as libc::c_ulong,
                );
                return 0;
            }
        } else if lowtag_of(thing) != crate::genesis::FUN_POINTER_LOWTAG as usize {
            libc::fprintf(
                out,
                c"0x%08lx is not a function pointer, symbol, or fdefn object.\n".as_ptr(),
                thing as libc::c_ulong,
            );
            return 0;
        } else {
            function = thing;
        }

        let mut args = [0 as Lispobj; 3];
        let mut numargs = 0;
        while more_p(ptr) {
            if numargs >= 3 {
                libc::fputs(
                    c"too many arguments (no more than 3 supported)\n".as_ptr(),
                    out,
                );
                return 0;
            }
            crate::parse::parse_lispobj(ptr, &mut args[numargs], out);
            numargs += 1;
        }

        let result = match numargs {
            0 => crate::funcall::funcall0(function),
            1 => crate::funcall::funcall1(function, args[0]),
            2 => crate::funcall::funcall2(function, args[0], args[1]),
            3 => crate::funcall::funcall3(function, args[0], args[1], args[2]),
            _ => crate::support::lose(b"unsupported arg count made it past validity check?!\n"),
        };
        crate::print::print_to_iochan(result, io);
        0
    }
}

/// One allocation region as `list_lisp_threads` shows it: where the region
/// is, and its three pointers.
struct Region([*mut c_void; 4]);

/// The four allocation regions a thread has, in the order the C listed them.
const THREAD_REGIONS: [(&core::ffi::CStr, usize); 4] = [
    (c"usr cons ", crate::offsets::OFFSET_THREAD__CONS_TLAB),
    (c"usr mix  ", crate::offsets::OFFSET_THREAD__MIXED_TLAB),
    (c"sys cons ", crate::offsets::OFFSET_THREAD__SYS_CONS_TLAB),
    (c"sys mix  ", crate::offsets::OFFSET_THREAD__SYS_MIXED_TLAB),
];

/// The six global allocation regions, likewise.
const GLOBAL_REGIONS: [&core::ffi::CStr; 6] = [
    c"mixed    ",
    c"smallmix ",
    c"unboxed  ",
    c"code     ",
    c"boxed    ",
    c"cons     ",
];

impl Region {
    /// A thread's i'th allocation region.
    ///
    /// # Safety
    ///
    /// TH must be a live thread.
    unsafe fn of_thread(th: *mut c_void, index: usize) -> Self {
        // SAFETY: per the contract.
        unsafe {
            let (_, offset) = THREAD_REGIONS[index];
            let region = thread_region(th, offset);
            Region([
                (th as *mut u8).add(offset) as *mut c_void,
                region[0] as *mut c_void,
                region[1] as *mut c_void,
                region[2] as *mut c_void,
            ])
        }
    }

    /// The i'th of the six global allocation regions.
    ///
    /// # Safety
    ///
    /// The allocator's regions must be in use.
    unsafe fn of_global(index: usize) -> Self {
        // SAFETY: per the contract.
        unsafe {
            let base = &raw mut gc_alloc_region;
            let offset = index * crate::offsets::SIZEOF_ALLOC_REGION;
            let region = base.add(offset);
            Region([
                region as *mut c_void,
                arg_at(
                    region as *const c_void,
                    crate::offsets::OFFSET_ALLOC_REGION__START_ADDR,
                ) as *mut c_void,
                arg_at(
                    region as *const c_void,
                    crate::offsets::OFFSET_ALLOC_REGION__END_ADDR,
                ) as *mut c_void,
                arg_at(
                    region as *const c_void,
                    crate::offsets::OFFSET_ALLOC_REGION__FREE_POINTER,
                ) as *mut c_void,
            ])
        }
    }

    /// `show_tlab`: the label, then the region and its pointers.
    ///
    /// # Safety
    ///
    /// F must be a writable stream.
    unsafe fn show(&self, label: &core::ffi::CStr, f: *mut FILE) {
        // SAFETY: per the contract.
        unsafe {
            libc::fprintf(
                f,
                c"  %s @ %p: %p %p %p\n".as_ptr(),
                label.as_ptr(),
                self.0[0],
                self.0[1],
                self.0[2],
                self.0[3],
            );
        }
    }
}

/// `list_lisp_threads`: every thread, and with REGIONS its allocation
/// regions as well.
///
/// # Safety
///
/// F must be a writable stream.  Called from save.c too, hence the name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn list_lisp_threads(regions: c_int, f: *mut FILE) {
    debug_assert!(!f.is_null(), "f must be non-null");
    // SAFETY: per the contract.
    unsafe {
        libc::fputs(c"(thread*, pthread, sb-thread:thread, name)\n".as_ptr(), f);
        let mut th = all_threads;
        while !th.is_null() {
            let pthread = arg_at(th, crate::offsets::OFFSET_THREAD__OS_THREAD);
            let instance = arg_at(th, crate::offsets::OFFSET_THREAD__LISP_THREAD)
                .wrapping_sub(crate::genesis::INSTANCE_POINTER_LOWTAG as usize)
                as *mut c_void;
            let name = thread_name(th);
            libc::fprintf(
                f,
                c"%p %p %p \"%s\"\n".as_ptr(),
                th,
                pthread as *mut c_void,
                instance,
                if name.is_null() {
                    core::ptr::null()
                } else {
                    name
                },
            );
            if regions != 0 {
                for (index, (label, _)) in THREAD_REGIONS.iter().enumerate() {
                    Region::of_thread(th, index).show(label, f);
                }
            }
            th = arg_at(th, crate::offsets::OFFSET_THREAD__NEXT) as *mut c_void;
        }
        if regions != 0 {
            libc::fputs(c"global regions:\n".as_ptr(), f);
            for (index, label) in GLOBAL_REGIONS.iter().enumerate() {
                Region::of_global(index).show(label, f);
            }
        }
    }
}

/// `threads`: the list, with the regions if asked for them.
///
/// # Safety
///
/// As for `print`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_threads_cmd(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    unsafe {
        let mut regions = false;
        if more_p(ptr) && starts_with(*ptr, b"-r") {
            regions = true;
        }
        list_lisp_threads(regions as c_int, (*io).out);
        0
    }
}

/// `catchers`: the chain of catch blocks the thread has active.
///
/// # Safety
///
/// As for `print`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_catchers_cmd(_ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(!io.is_null(), "io must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let out = (*io).out;
        let thread = sb_current_thread();
        let mut catch = read_tls(thread, crate::offsets::TLS_CURRENT_CATCH_BLOCK) as *mut c_void;
        if catch.is_null() {
            libc::fputs(c"There are no active catchers!\n".as_ptr(), out);
            return 0;
        }
        while !catch.is_null() {
            libc::fprintf(
                out,
                c"%p:\n\tuwp  : %p\n\tfp   : %p\n\tcode : %p\n\tentry: %p\n\ttag: ".as_ptr(),
                catch,
                arg_at(catch, crate::offsets::OFFSET_CATCH_BLOCK__UWP) as *mut c_void,
                arg_at(catch, crate::offsets::OFFSET_CATCH_BLOCK__CFP) as *mut c_void,
                component_ptr_from_pc(
                    arg_at(catch, crate::offsets::OFFSET_CATCH_BLOCK__ENTRY_PC) as *mut c_char
                ),
                arg_at(catch, crate::offsets::OFFSET_CATCH_BLOCK__ENTRY_PC) as *mut c_void,
            );
            crate::print::brief_print(arg_at(catch, crate::offsets::OFFSET_CATCH_BLOCK__TAG), io);
            catch =
                arg_at(catch, crate::offsets::OFFSET_CATCH_BLOCK__PREVIOUS_CATCH) as *mut c_void;
        }
        0
    }
}

/// `btthread`: another thread's backtrace, if this build has unwinding.
///
/// # Safety
///
/// As for `print`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_threadbt_cmd(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    unsafe {
        let out = (*io).out;
        // The line is parsed whether or not this build can unwind: an
        // address that is not one is refused either way, as in C.
        let mut all = false;
        let mut addr: *mut c_char = core::ptr::null_mut();
        if starts_with(*ptr, b"all") {
            all = true;
        } else if parse_addr(ptr, true, &mut addr, out) == 0 {
            return 0;
        }
        #[cfg(lisp_feature_backtrace_on_signal)]
        {
            if all {
                let mut th = all_threads;
                while !th.is_null() {
                    libunwind_backtrace(th, out);
                    th = arg_at(th, crate::offsets::OFFSET_THREAD__NEXT) as *mut c_void;
                }
                return 0;
            }
            let mut th = all_threads;
            while !th.is_null() {
                if th as *mut c_char == addr {
                    libunwind_backtrace(th, out);
                    return 0;
                }
                th = arg_at(th, crate::offsets::OFFSET_THREAD__NEXT) as *mut c_void;
            }
            libc::fprintf(out, c"%p is not a thread\n".as_ptr(), addr);
        }
        #[cfg(not(lisp_feature_backtrace_on_signal))]
        {
            let _ = (all, addr);
            libc::fputs(c"Unsupported\n".as_ptr(), out);
        }
        0
    }
}

unsafe extern "C" {
    // The path finder, and the two thread/save entry points around it.
    fn gc_pathfind_aux(
        stackptr: *mut Lispobj,
        target: Lispobj,
        result: Lispobj,
        context: Lispobj,
        depth: c_int,
    ) -> c_int;
    fn gc_and_save(
        name: *mut c_char,
        gc_before_save: bool,
        dont_save_lisp: bool,
        dont_save_foreign: bool,
        dont_save_memory: bool,
        generation: c_int,
        threads: c_int,
    );
}

/// `findpath`: the shortest path of heap words from the stack to an object.
///
/// # Safety
///
/// As for `print`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_findpath_cmd(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    unsafe {
        let out = (*io).out;
        // Keep the path finder from seeing whatever the parse itself
        // allocates: the stack it scans starts here.
        let stackptr = &ptr as *const *mut *mut c_char as *mut Lispobj;
        // A weak pointer cannot live on the stack, or the finder might see
        // its value slot; malloc it, overaligned as the C does.
        let layout = N_WORD_BYTES;
        let mem = libc::malloc(layout + N_WORD_BYTES);
        debug_assert!(!mem.is_null(), "malloc failed");
        let wp = if mem as usize & LOWTAG_MASK != 0 {
            (mem as *mut u8).add(N_WORD_BYTES) as *mut Lispobj
        } else {
            mem as *mut Lispobj
        };
        // struct weak_pointer: the header, then the value.
        // WEAK_POINTER_SIZE words: the header, then the value.
        let size = 1usize << 8;
        *wp = size | crate::genesis::WEAK_POINTER_WIDETAG as usize;
        let value = wp.add(1);

        let mut result = [0 as Lispobj; 4]; // header, length, data[0], padding
        if crate::parse::parse_lispobj(ptr, value, out) != 0 {
            // A one-cons list holding the weak pointer.
            let mut list = [0 as Lispobj; 2];
            list[0] = make_lispobj(wp, crate::genesis::OTHER_POINTER_LOWTAG as usize);
            list[1] = crate::support::nil();
            // A simple vector of one element to receive the path.
            result[0] = crate::genesis::SIMPLE_VECTOR_WIDETAG as Lispobj;
            result[1] = 1usize << crate::genesis::N_FIXNUM_TAG_BITS; // a fixnum one
            result[2] = 0;

            crate::crash_dump::suspend_world();
            let save = heap_trace_verbose;
            heap_trace_verbose = 4;
            gc_pathfind_aux(
                stackptr,
                make_lispobj(list.as_ptr(), crate::genesis::LIST_POINTER_LOWTAG as usize),
                make_lispobj(
                    result.as_ptr(),
                    crate::genesis::OTHER_POINTER_LOWTAG as usize,
                ),
                0,
                2,
            );
            heap_trace_verbose = save;
            crate::crash_dump::unsuspend_world();

            let mut path = result[2];
            if is_list(path) {
                libc::fputs(c"Answer:\n".as_ptr(), out);
                while path != crate::support::nil() {
                    let pair = crate::support::native_pointer(path);
                    let car =
                        core::ptr::read_unaligned(pair.add(OFFSET_CONS__CAR) as *const Lispobj);
                    let cdr =
                        core::ptr::read_unaligned(pair.add(OFFSET_CONS__CDR) as *const Lispobj);
                    if !is_list(cdr) {
                        // An object and the word index in it.
                        libc::fprintf(out, c" %lx word %d\n".as_ptr(), car, cdr as c_int);
                    }
                    path = cdr;
                }
            }
        }
        libc::free(mem);
        0
    }
}

/// `save`: a crash dump of this heap, then keep going.
///
/// # Safety
///
/// As for `print`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_save_cmd(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    unsafe {
        let name = parse_token(ptr);
        if name.is_null() {
            libc::fputs(c"Need filename\n".as_ptr(), (*io).out);
            return 0;
        }
        // The dump wants to know where this thread's stack ends.
        let frame = &ptr as *const *mut *mut c_char as *mut Lispobj;
        crate::crash_dump::suspend_world();
        crate::crash_dump::save_gc_crashdump(name, frame, true);
        crate::crash_dump::unsuspend_world();
        0
    }
}

/// `gc_and_save`: save through the GC, which does not come back.
///
/// # Safety
///
/// As for `print`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_gc_and_save_cmd(
    ptr: *mut *mut c_char,
    io: *mut Iochannel,
) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    unsafe {
        let name = parse_token(ptr);
        if name.is_null() {
            libc::fputs(c"Need filename\n".as_ptr(), (*io).out);
            return 0;
        }
        sb_assign_current_thread(all_threads);
        gc_and_save(name, false, false, false, false, 0, 0);
        0
    }
}

unsafe extern "C" {
    // Walking a generation, and naming a classoid.
    fn walk_generation(
        fun: unsafe extern "C" fn(*mut Lispobj, *mut Lispobj, *mut c_void) -> usize,
        generation: i8,
        arg: *mut c_void,
    ) -> usize;
    fn classoid_name(classoid: *mut Lispobj) -> *mut Lispobj;
}

/// The two passes `layouts` makes: collect the classoids first, then print,
/// so that a layout can be marked as sharing its classoid.
struct LayoutCollection {
    list: *mut c_void,
    passno: c_int,
    ostream: *mut FILE,
}

/// `display_layouts`: one marked object at a time, for `walk_generation`.
///
/// # Safety
///
/// WHERE..LIMIT must be a run of marked objects and ARG a
/// LayoutCollection.
unsafe extern "C" fn display_layouts(
    where_: *mut Lispobj,
    limit: *mut Lispobj,
    arg: *mut c_void,
) -> usize {
    debug_assert!(!where_.is_null(), "where_ must be non-null");
    debug_assert!(!limit.is_null(), "limit must be non-null");
    debug_assert!(!arg.is_null(), "arg must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let collection = arg as *mut LayoutCollection;
        // Skip to the first marked object.
        let mut where_ = crate::support::next_object(where_, 0, limit);
        while !where_.is_null() {
            let next = crate::support::next_object(
                where_,
                crate::support::object_size(where_) as usize,
                limit,
            );
            let widetag = crate::support::widetag_of(where_ as *const u8);
            let layout = crate::support::instance_layout(where_ as *const u8);
            if widetag == crate::genesis::INSTANCE_WIDETAG
                && layout != 0
                && crate::support::layout_depth2_id(layout_object(layout))
                    == crate::offsets::LAYOUT_LAYOUT_ID as i32
            {
                let l = where_;
                let classoid = crate::support::native_pointer(field_at(
                    l,
                    crate::offsets::OFFSET_LAYOUT__CLASSOID,
                ));
                if (*collection).passno == 1 {
                    // Collect the classoids; a pair of words each.
                    let pair = libc::malloc(2 * N_WORD_BYTES) as *mut Lispobj;
                    debug_assert!(!pair.is_null(), "malloc failed");
                    *pair = classoid as Lispobj;
                    *pair.add(1) = (*collection).list as Lispobj;
                    (*collection).list = pair as *mut c_void;
                } else {
                    let count = count_layout_occurs(classoid as Lispobj, (*collection).list);
                    let name = classoid_name(classoid as *mut Lispobj);
                    let name_bytes = if crate::support::header_widetag(core::ptr::read_unaligned(
                        name as *const Lispobj,
                    )) as u32
                        == crate::genesis::SIMPLE_BASE_STRING_WIDETAG
                    {
                        name as *mut u8
                    } else {
                        c"?".as_ptr() as *mut u8
                    };
                    libc::fprintf(
                        (*collection).ostream,
                        c"%c %p %16lx %16lx %p %lx %s\n".as_ptr(),
                        (if count > 1 { b'*' } else { b' ' }) as c_int,
                        l,
                        field_at(l, crate::offsets::OFFSET_LAYOUT__CLOS_HASH) as libc::c_ulong,
                        field_at(l, crate::offsets::OFFSET_LAYOUT__UW_ID_WORD0) as libc::c_ulong,
                        classoid,
                        field_at(l, crate::offsets::OFFSET_LAYOUT__INVALID) as libc::c_ulong,
                        // The name is a C string unless it is not a base
                        // string, in which case it is the "?" above.
                        if core::ptr::read_unaligned(name as *const Lispobj) != 0
                            && name_bytes == c"?".as_ptr() as *mut u8
                        {
                            name_bytes
                        } else {
                            name_bytes.add(crate::offsets::OFFSET_VECTOR__DATA)
                        },
                    );
                }
            }
            where_ = next;
        }
        0
    }
}

/// `count_layout_occurs`: how many layouts already point at this classoid.
///
/// # Safety
///
/// LIST must be a chain of two-word conses.
unsafe fn count_layout_occurs(x: Lispobj, list: *mut c_void) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let mut count = 0;
        let mut list = list as *mut Lispobj;
        while !list.is_null() {
            if *list == x {
                count += 1;
            }
            list = *list.add(1) as *mut Lispobj;
        }
        count
    }
}

/// `layouts`: every layout in the heap, with its classoid and name, marking
/// the ones that share a classoid with an asterisk.
///
/// # Safety
///
/// As for `print`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_layouts_cmd(_ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(!io.is_null(), "io must be non-null");
    // SAFETY: per the contract.
    unsafe {
        libc::fputs(
            c"Dup, Layout, Hash, ID_Word, Classoid, Invalid, Name\n".as_ptr(),
            (*io).out,
        );
        let mut collection = LayoutCollection {
            list: core::ptr::null_mut(),
            passno: 0,
            ostream: (*io).out,
        };
        for passno in 1..=2 {
            collection.passno = passno;
            walk_generation(
                display_layouts,
                -1,
                &mut collection as *mut _ as *mut c_void,
            );
            display_layouts(
                FIXEDOBJ_SPACE_START as *mut Lispobj,
                fixedobj_free_pointer,
                &mut collection as *mut _ as *mut c_void,
            );
        }
        let mut pair = collection.list as *mut Lispobj;
        while !pair.is_null() {
            let next = *pair.add(1) as *mut Lispobj;
            libc::free(pair as *mut c_void);
            pair = next;
        }
        0
    }
}

unsafe extern "C" {
    // The hash table's flags, the pair count, and a vector's length.
    fn funcall1(function: Lispobj, arg: Lispobj) -> Lispobj;
    fn funcall2(function: Lispobj, arg0: Lispobj, arg1: Lispobj) -> Lispobj;
}

/// `verify_lisp_hashtable`: walk a table's pairs, show each key's hash and
/// the chain of cells the index vector leads to, and count the ones whose
/// chain does not contain a match (which is a bug in the table, or in the
/// heap the dump captured).
///
/// # Safety
///
/// HT must point at a hash table, and FILE be writable or null.
// The C monitor exported this and both the heap verifier and the test suite
// call it by name, so it keeps the C ABI and the symbol.
// The suite calls it with a null FILE to get the count alone, which is why
// every write below is conditional - writing to a null stream faults in the C
// library rather than doing nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn verify_lisp_hashtable(ht: *const c_void, file: *mut FILE) -> c_int {
    debug_assert!(!ht.is_null(), "ht must be non-null");
    // SAFETY: per the contract.
    unsafe {
        macro_rules! say {
            ($($arg:tt)*) => {
                if !file.is_null() {
                    libc::fprintf(file, $($arg)*);
                }
            };
        }
        let mut errors = 0;
        let read = |offset: usize| field_at(ht as *const Lispobj, offset);
        // The table's fields, by their genesis offsets.
        let pairs = read(crate::offsets::OFFSET_HASH_TABLE__PAIRS);
        let hash_vector = read(crate::offsets::OFFSET_HASH_TABLE__HASH_VECTOR);
        let index_vector = read(crate::offsets::OFFSET_HASH_TABLE__INDEX_VECTOR);
        let next_vector = read(crate::offsets::OFFSET_HASH_TABLE__NEXT_VECTOR);
        let test_fun = read(crate::offsets::OFFSET_HASH_TABLE__TEST_FUN);
        let hash_fun = read(crate::offsets::OFFSET_HASH_TABLE__HASH_FUN);
        let count = crate::support::fixnum_value(read(crate::offsets::OFFSET_HASH_TABLE___COUNT));
        // The slot is untagged: -1 marks a flat table, and a non-negative
        // state is a raw number that only gets a tag when passed on.
        let state = read(crate::offsets::OFFSET_HASH_TABLE__SW__HASH_FUN_STATE) as isize;
        let vector_data = |vector: Lispobj| -> *const u32 {
            crate::support::native_pointer(vector).add(crate::offsets::OFFSET_VECTOR__DATA)
                as *const u32
        };
        let data = vector_data(pairs) as *const Lispobj;
        // A table that has not been hashed yet has no hash vector.
        let hvdata = if hash_vector != crate::support::nil() {
            vector_data(hash_vector)
        } else {
            core::ptr::null()
        };
        let ivdata = vector_data(index_vector);
        let nvdata = vector_data(next_vector);
        let ivmask = (crate::support::fixnum_value(field_at(
            crate::support::native_pointer(index_vector) as *const Lispobj,
            crate::offsets::OFFSET_VECTOR__LENGTH_,
        )) as u32)
            - 1;
        // data[0] is the high-water mark; a flat table stops there and has
        // nothing to check.
        let hwm = crate::support::fixnum_value(core::ptr::read_unaligned(data)) as c_int;

        let kinds = [c"EQ", c"EQL", c"EQUAL", c"EQUALP"];
        let flags = field_at(ht as *const Lispobj, crate::offsets::OFFSET_HASH_TABLE__UW_FLAGS);
        let kind = ((flags >> 4) & 3) as c_int;
        say!(
            c"Table %p Kind=%d=%s State=%ld Weak=%d Count=%d HWM=%d rehash=%d\n".as_ptr(),
            ht,
            kind,
            kinds[kind as usize].as_ptr(),
            state as libc::c_long,
            (flags & 8) as c_int,
            count as c_int,
            hwm,
            core::ptr::read_unaligned(data.add(1)) as c_int
        );
        // Flat tables are just vectors; nothing to check.
        if state != -1 {
            for j in 1..=hwm {
                let key = core::ptr::read_unaligned(data.add(2 * j as usize));
                let value = core::ptr::read_unaligned(data.add(2 * j as usize + 1));
                if header_widetag(key) as u32 == crate::genesis::UNBOUND_MARKER_WIDETAG
                    || header_widetag(value) as u32 == crate::genesis::UNBOUND_MARKER_WIDETAG
                {
                    say!(c"[%4d] %12lx %16lx\n".as_ptr(), j, key, value);
                    continue;
                }
                let stored = !hvdata.is_null()
                    && core::ptr::read_unaligned(hvdata.add(j as usize)) != 0xFFFFFFFF;
                let hash: u32 = if stored {
                    let h = core::ptr::read_unaligned(hvdata.add(j as usize));
                    // The hash as stored.
                    say!(
                        c"[%4d] %12lx %16lx  %08x %4x (".as_ptr(),
                        j,
                        key,
                        value,
                        h,
                        h & ivmask
                    );
                    h
                } else {
                    // The hash, then its fuzzed form.
                    let h = if state >= 0 {
                        crate::support::fixnum_value(funcall2(
                            hash_fun,
                            key,
                            ((state as usize) << crate::genesis::N_FIXNUM_TAG_BITS) as Lispobj,
                        )) as u32
                    } else {
                        crate::support::fixnum_value(funcall1(hash_fun, key)) as u32
                    };
                    say!(
                        c"[%4d] %12lx %16lx %016lx (".as_ptr(),
                        j,
                        key,
                        value,
                        h as libc::c_ulong
                    );
                    h
                };
                // The chain of cells that hash to this bucket.
                let mut cell =
                    core::ptr::read_unaligned(ivdata.add((hash & ivmask) as usize)) as usize;
                while cell != 0 {
                    say!(c"%d".as_ptr(), cell);
                    let matchp =
                        funcall2(test_fun, key, core::ptr::read_unaligned(data.add(cell * 2)));
                    if matchp != crate::support::nil() {
                        say!(c"\u{2713}".as_ptr());
                        break;
                    }
                    cell = core::ptr::read_unaligned(nvdata.add(cell)) as usize;
                    if cell != 0 {
                        say!(c" ".as_ptr());
                    }
                }
                if cell == 0 {
                    errors += 1;
                }
                say!(if cell != 0 { c")\n".as_ptr() } else { c") *\n".as_ptr() });
            }
        }
        errors
    }
}

/// `hashtable`: one table, key by key.
///
/// # Safety
///
/// As for `print`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mon_hashtable_cmd(ptr: *mut *mut c_char, io: *mut Iochannel) -> c_int {
    debug_assert!(
        !ptr.is_null() && !io.is_null(),
        "ptr and io must be non-null"
    );
    // SAFETY: per the contract.
    let mut obj: Lispobj = 0;
    unsafe {
        if crate::parse::parse_lispobj(ptr, &mut obj, (*io).out) != 0 {
            let errors = verify_lisp_hashtable(
                crate::support::native_pointer(obj) as *const c_void,
                (*io).out,
            );
            if errors != 0 {
                libc::fprintf((*io).out, c"Errors: %d\n".as_ptr(), errors);
            }
        }
        0
    }
}
