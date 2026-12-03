//! backtrace.c: the printable Lisp/foreign call chain, the debug-function
//! name lookup it uses, and the runtime's own stack helpers.
//!
//! This is the x86-64 branch: a Lisp backtrace is the rbp chain, whose
//! frames the GC keeps on the control stack.  The other architectures' frame
//! layouts, and the builds that unwind with libunwind or install the
//! backtrace-on-signal handler, keep the C file.

#![cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    not(lisp_feature_backtrace_on_signal),
    not(lisp_feature_libunwind)
))]

use core::ffi::{c_char, c_int, c_void};

use crate::genesis::{
    INSTANCE_POINTER_LOWTAG, LIST_POINTER_LOWTAG, LOWTAG_MASK, OTHER_POINTER_LOWTAG,
    PACKAGE_ID_KEYWORD, PACKAGE_ID_LISP, PACKAGE_ID_NONE, PACKAGE_ID_USER,
    PACKED_DEBUG_FUN_BLOCKS_BIT, PACKED_DEBUG_FUN_BSP_SAVE_LOC_BIT,
    PACKED_DEBUG_FUN_CLOSURE_SAVE_LOC_BIT, PACKED_DEBUG_FUN_KEY_ARG_KEYWORD,
    PACKED_DEBUG_FUN_KEY_ARG_PACKAGED, PACKED_DEBUG_FUN_KEY_ARG_UNINTERNED,
    PACKED_DEBUG_FUN_NON_MINIMAL_ARGUMENTS_BIT, PACKED_DEBUG_FUN_PREVIOUS_NAME,
    PACKED_DEBUG_FUN_RETURNS_BYTE_MASK, PACKED_DEBUG_FUN_RETURNS_BYTE_POSITION,
    PACKED_DEBUG_FUN_RETURNS_FIXED, PACKED_DEBUG_FUN_RETURNS_SPECIFIED,
    PACKED_DEBUG_FUN_RETURNS_STANDARD, PACKED_DEBUG_FUN_TLF_NUMBER_BIT,
    PACKED_DEBUG_FUN_VARIABLES_BIT, SIMPLE_BASE_STRING_WIDETAG, SIMPLE_VECTOR_WIDETAG, SYMBOL_WIDETAG,
};
#[cfg(has_character_strings)]
use crate::genesis::SIMPLE_CHARACTER_STRING_WIDETAG;
use crate::offsets::{
    FREE_INTERRUPT_CONTEXT_INDEX_TLSINDEX, OFFSET_CODE__BOXED_SIZE, OFFSET_CODE__DEBUG_INFO,
    OFFSET_COMPILED_DEBUG_INFO__CONTEXTS, OFFSET_COMPILED_DEBUG_INFO__FUN_MAP,
    OFFSET_COMPILED_DEBUG_INFO__NAME, OFFSET_CONS__CAR, OFFSET_CONS__CDR,
    OFFSET_EXTRA_THREAD_DATA__INTERRUPT_DATA, OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS,
    OFFSET_HASH_TABLE__PAIRS, OFFSET_INTERRUPT_DATA__PENDING_HANDLER, OFFSET_PACKAGE___NAME,
    OFFSET_THREAD__CONTROL_STACK_END, OFFSET_THREAD__CONTROL_STACK_START, OFFSET_VECTOR__DATA,
    OFFSET_VECTOR__LENGTH_, SIZEOF_EXTRA_THREAD_DATA, TLS_GC_INHIBIT, TLS_GC_PENDING,
    TLS_INTERRUPTS_ENABLED, TLS_STOP_FOR_GC_PENDING,
};
use crate::support::{
    Lispobj, N_WORD_BYTES, fixnum_value, fixnump, follow_fp, header_widetag, is_lisp_pointer,
    lose, lisp_t, native_pointer, nil, widetag_of,
};
use crate::os_common::os_context_pc;
use crate::x86_64_linux_os::os_context_fp_addr;

unsafe extern "C" {
    fn sb_current_thread() -> *mut c_void;
    fn component_ptr_from_pc(pc: *mut c_char) -> *mut Lispobj;
    fn calc_altstack_end(thread: *mut c_void) -> *mut c_void;
    fn sigset_tostring(sigset: *const c_void, result: *mut c_char, result_length: c_int);
}

/// The `Dl_info` that glibc's `dladdr` fills.
#[repr(C)]
struct DlInfo {
    dli_fname: *const c_char,
    dli_fbase: *mut c_void,
    dli_sname: *const c_char,
    dli_saddr: *mut c_void,
}

unsafe extern "C" {
    fn dladdr(addr: *const c_void, info: *mut DlInfo) -> c_int;
}

/// The word at OFFSET of BASE.
///
/// # Safety
///
/// BASE + OFFSET must be a readable lispobj.
unsafe fn word(base: *const c_void, offset: usize) -> Lispobj {
    debug_assert!(!base.is_null(), "object must be non-null");

    // SAFETY: per the contract.
    unsafe { (base as *const u8).add(offset).cast::<Lispobj>().read_unaligned() }
}

/// The address of the word at OFFSET of BASE.
///
/// # Safety
///
/// BASE + OFFSET must be within the object.
unsafe fn word_addr(base: *const c_void, offset: usize) -> *const Lispobj {
    debug_assert!(!base.is_null(), "object must be non-null");

    // SAFETY: per the contract.
    unsafe { (base as *const u8).add(offset).cast::<Lispobj>() }
}

/// `barrier_load`: read a slot, following a forwarding pointer.
///
/// # Safety
///
/// SLOT must be readable and, if it holds a pointer, that pointer must point
/// into a managed space.
unsafe fn barrier_load(slot: *const Lispobj) -> Lispobj {
    debug_assert!(!slot.is_null(), "slot must be non-null");

    // SAFETY: per the contract.
    let value = unsafe { *slot };
    if is_lisp_pointer(value) {
        // SAFETY: the slot holds a pointer into a managed space.
        unsafe { follow_fp(value) }
    } else {
        value
    }
}

/// `vector_len`.
///
/// # Safety
///
/// V must point at a vector.
unsafe fn vector_len(v: *const c_void) -> isize {
    debug_assert!(!v.is_null(), "vector must be non-null");

    // SAFETY: per the contract.
    unsafe { (word(v, OFFSET_VECTOR__LENGTH_) as isize) >> crate::genesis::N_FIXNUM_TAG_BITS }
}

/// The data words of a vector.
///
/// # Safety
///
/// V must point at a vector.
unsafe fn vector_data(v: *const c_void) -> *const Lispobj {
    debug_assert!(!v.is_null(), "vector must be non-null");

    // SAFETY: per the contract.
    unsafe { (v as *const u8).add(OFFSET_VECTOR__DATA).cast() }
}

/// `string_widetag_p`.
fn string_widetag_p(widetag: u32) -> bool {
    let mut string = widetag == SIMPLE_BASE_STRING_WIDETAG;
    #[cfg(has_character_strings)]
    {
        string = string || widetag == SIMPLE_CHARACTER_STRING_WIDETAG;
    }
    string
}

/// `schar`: one character of a Lisp string, as a code point.
///
/// # Safety
///
/// V must point at a string and I must be less than its length.
unsafe fn schar(v: *const c_void, i: isize) -> u32 {
    debug_assert!(!v.is_null(), "string must be non-null");
    debug_assert!(i >= 0, "string index must be non-negative");

    // SAFETY: per the contract.
    unsafe {
        let data = (v as *const u8).add(OFFSET_VECTOR__DATA);
        if widetag_of(v as *const u8) == SIMPLE_BASE_STRING_WIDETAG {
            *data.add(i as usize) as u32
        } else {
            (data.add(4 * i as usize) as *const u32).read_unaligned()
        }
    }
}

/// `print_string`: a Lisp string with unicode escapes, to F.
///
/// # Safety
///
/// V must point at a Lisp string.
unsafe fn print_string(v: *const c_void, f: *mut libc::FILE) {
    debug_assert!(!v.is_null() && !f.is_null(), "string and stream must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let widetag = widetag_of(v as *const u8);
        if !string_widetag_p(widetag) {
            libc::fprintf(f, c"<??? type %d>".as_ptr(), widetag as c_int);
            return;
        }
        let n = vector_len(v);
        let mut i = 0;
        while i < n {
            let c = schar(v, i);
            if c > 0xFFFF {
                libc::fprintf(f, c"\\U%08x".as_ptr(), c as c_int);
            } else if c > 0x7F {
                libc::fprintf(f, c"\\u%04x".as_ptr(), c as c_int);
            } else {
                if c == '\\' as u32 || c == '"' as u32 {
                    libc::fputc('\\' as c_int, f);
                }
                libc::fputc(c as c_int, f);
            }
            i += 1;
        }
    }
}

/// `debug_print`: print a Lisp string to stderr.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn debug_print(string: Lispobj) -> Lispobj {
    // SAFETY: the argument is a Lisp string.
    unsafe {
        let v = (string - OTHER_POINTER_LOWTAG as Lispobj) as *const c_void;
        print_string(v, crate::os_common::sb_stderr());
        libc::fputc('\n' as c_int, crate::os_common::sb_stderr());
        libc::fflush(crate::os_common::sb_stderr());
    }
    0
}

/// `symbol_package_id`: the id in the symbol header, where the compiler
/// keeps it.
///
/// # Safety
///
/// SYMBOL must point at a symbol.
unsafe fn symbol_package_id(symbol: *const c_void) -> u32 {
    debug_assert!(!symbol.is_null(), "symbol must be non-null");

    // SAFETY: per the contract; the C reads this unaligned too.
    unsafe {
        let p = (symbol as *const u8).add(crate::offsets::SYMBOL_PACKAGE_ID_OFFSET);
        core::ptr::read_unaligned(p as *const u16) as u32
    }
}

/// `symbol_package`: the package a symbol belongs to.
///
/// # Safety
///
/// S must point at a symbol.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symbol_package(s: *const c_void) -> Lispobj {
    debug_assert!(!s.is_null(), "symbol must be non-null");

    static mut WARNED: c_int = 0;
    // SAFETY: the package vector is a plain global.
    unsafe {
        if crate::globals::lisp_package_vector == 0 {
            if WARNED == 0 {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c"Warning: lisp package array is not initialized for C\n".as_ptr(),
                );
                WARNED = 1;
            }
            return nil();
        }
        crate::search::get_package_by_id(symbol_package_id(s) as c_int)
    }
}

/// `print_entry_name`: a function name, symbol, string or fixnum, as the
/// backtrace shows it.
///
/// # Safety
///
/// NAME must be a valid lispobj, and F an open stream.
unsafe fn print_entry_name(name: Lispobj, f: *mut libc::FILE) {
    // SAFETY: per the contract.
    unsafe {
        if (name & LOWTAG_MASK as Lispobj) == LIST_POINTER_LOWTAG as Lispobj {
            libc::fputc('(' as c_int, f);
            let mut name = name;
            while name != nil() {
                if (name & LOWTAG_MASK as Lispobj) != LIST_POINTER_LOWTAG as Lispobj {
                    libc::fprintf(
                        f,
                        c"%p: unexpected lowtag while printing a cons\n".as_ptr(),
                        name as *const c_void,
                    );
                    return;
                }
                let cons = (name - LIST_POINTER_LOWTAG as Lispobj) as *const c_void;
                print_entry_name(barrier_load(word_addr(cons, OFFSET_CONS__CAR)), f);
                name = barrier_load(word_addr(cons, OFFSET_CONS__CDR));
                if name != nil() {
                    libc::fputc(' ' as c_int, f);
                }
            }
            libc::fputc(')' as c_int, f);
        } else if (name & LOWTAG_MASK as Lispobj) == OTHER_POINTER_LOWTAG as Lispobj {
            let symbol = (name - OTHER_POINTER_LOWTAG as Lispobj) as *const c_void;
            let widetag = header_widetag(word(symbol, 0));
            if widetag == SYMBOL_WIDETAG {
                let prefix: Option<&core::ffi::CStr> = match symbol_package_id(symbol) {
                    PACKAGE_ID_NONE => Some(c"#:"),
                    PACKAGE_ID_LISP => Some(c""),
                    PACKAGE_ID_USER => Some(c"CL-USER::"),
                    PACKAGE_ID_KEYWORD => Some(c":"),
                    _ => None,
                };
                if let Some(prefix) = prefix {
                    libc::fputs(prefix.as_ptr(), f);
                } else {
                    let package = native_pointer(symbol_package(symbol)) as *const c_void;
                    let name_ptr = barrier_load(word_addr(package, OFFSET_PACKAGE___NAME));
                    if name_ptr != 0 {
                        print_string((name_ptr - OTHER_POINTER_LOWTAG as Lispobj) as *const c_void, f);
                    }
                    libc::fputs(c"::".as_ptr(), f);
                }
                let symbol_name = crate::print::symbol_name(symbol.cast());
                print_string(symbol_name as *const c_void, f);
            } else if widetag == SIMPLE_BASE_STRING_WIDETAG {
                libc::fputc('"' as c_int, f);
                print_string(symbol, f);
                libc::fputc('"' as c_int, f);
            } else {
                #[cfg(has_character_strings)]
                if widetag == SIMPLE_CHARACTER_STRING_WIDETAG {
                    libc::fputc('"' as c_int, f);
                    print_string(symbol, f);
                    libc::fputc('"' as c_int, f);
                    return;
                }
                libc::fprintf(f, c"<??? type %d>".as_ptr(), widetag as c_int);
            }
        } else if fixnump(name) {
            libc::fprintf(f, c"%d".as_ptr(), fixnum_value(name) as c_int);
        } else {
            libc::fprintf(
                f,
                c"<??? lowtag %d>".as_ptr(),
                (name & LOWTAG_MASK as Lispobj) as c_int,
            );
        }
    }
}

/// `code_text_start`.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_text_start(code: *const c_void) -> *const u8 {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let boxed = word(code, OFFSET_CODE__BOXED_SIZE) & 0xFFFF_FFFF;
        (code as *const u8).add(boxed as usize)
    }
}

/// `code_total_nwords`.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_total_nwords(code: *const c_void) -> usize {
    debug_assert!(!code.is_null(), "code must be non-null");

    // SAFETY: per the contract.
    unsafe { (word(code, 0) >> 32) as usize }
}

/// `code_serialno`.
///
/// # Safety
///
/// CODE must point at a code object.
pub(crate) unsafe fn code_serialno(code: *const c_void) -> u32 {
    // SAFETY: per the contract.
    unsafe {
        let boxed = word(code, OFFSET_CODE__BOXED_SIZE) & 0xFFFF_FFFF;
        if boxed == 0 {
            return 0;
        }
        let table = code_text_start(code);
        (*(table as *const u64) >> 32) as u32
    }
}

/// `asm_routine_name`: the name of an assembler routine, from the hash
/// table hanging off the asm routines' code object.
///
/// # Safety
///
/// PC must be inside the asm routines, and HT null or a hash table whose
/// pairs vector holds `(name from . to)` entries.
unsafe fn asm_routine_name(pc: *const c_char, ht: *const c_void) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let code = crate::globals::asm_routines_start as *const c_void;
        let offset = pc as isize - code_text_start(code) as isize;

        if !ht.is_null() {
            let pairs = barrier_load(word_addr(ht, OFFSET_HASH_TABLE__PAIRS));
            let v = (pairs - OTHER_POINTER_LOWTAG as Lispobj) as *const c_void;
            let len = vector_len(v);
            let data = vector_data(v);
            let mut i: isize = 2;
            while i < len {
                let entry = barrier_load(data.add((i + 1) as usize));
                if (entry & LOWTAG_MASK as Lispobj) == LIST_POINTER_LOWTAG as Lispobj {
                    let cons = (entry - LIST_POINTER_LOWTAG as Lispobj) as *const c_void;
                    let cdr = barrier_load(word_addr(cons, OFFSET_CONS__CDR));
                    let cdr_cons = (cdr - LIST_POINTER_LOWTAG as Lispobj) as *const c_void;
                    let from = fixnum_value(barrier_load(word_addr(cons, OFFSET_CONS__CAR)));
                    let to = fixnum_value(barrier_load(word_addr(cdr_cons, OFFSET_CONS__CAR)));
                    if offset >= from && offset <= to {
                        return barrier_load(data.add(i as usize));
                    }
                }
                i += 2;
            }
        }
        0
    }
}

/// `debug_function_name_from_pc`: the name of the function containing PC,
/// from the code object's packed debug info.
///
/// # Safety
///
/// CODE must point at a code object containing PC.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn debug_function_name_from_pc(
    code: *const c_void,
    pc: *const c_void,
) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        let di_tagged = word(code, OFFSET_CODE__DEBUG_INFO);
        if (di_tagged & LOWTAG_MASK as Lispobj) != INSTANCE_POINTER_LOWTAG as Lispobj {
            return 0;
        }
        let di = native_pointer(di_tagged) as *const c_void;

        if (pc as usize) >= crate::globals::asm_routines_start
            && (pc as usize) < crate::globals::asm_routines_end
        {
            return asm_routine_name(pc as *const c_char, di);
        }

        let offset = (pc as usize).wrapping_sub(code_text_start(code) as usize);
        let fun_map = barrier_load(word_addr(di, OFFSET_COMPILED_DEBUG_INFO__FUN_MAP));
        let v = (fun_map - OTHER_POINTER_LOWTAG as Lispobj) as *const c_void;
        let len = vector_len(v);
        let map = vector_data(v) as *mut u8;

        let mut code_start_pc: u64 = 0;
        let mut _start_pc: u64 = 0;
        let mut elsewhere_pc: u64 = 0;
        let mut first_elsewhere_pc: u64 = 0;
        let mut last_name: Lispobj = 0;
        let mut name = word(di, OFFSET_COMPILED_DEBUG_INFO__NAME);

        let mut i: i32 = 0;
        let mut done = false;
        while (i as isize) < len {
            let options = *map.add(i as usize);
            i += 1;
            let flags = *map.add(i as usize);
            i += 1;
            let vars_p = (flags as u32 & PACKED_DEBUG_FUN_VARIABLES_BIT) != 0;
            let blocks_p = (flags as u32 & PACKED_DEBUG_FUN_BLOCKS_BIT) != 0;

            if (flags as u32 & PACKED_DEBUG_FUN_PREVIOUS_NAME) == 0 {
                let contexts = word(di, OFFSET_COMPILED_DEBUG_INFO__CONTEXTS);
                if is_lisp_pointer(contexts)
                    && widetag_of(native_pointer(contexts)) == SIMPLE_VECTOR_WIDETAG
                {
                    let contexts_vec =
                        (contexts - OTHER_POINTER_LOWTAG as Lispobj) as *const c_void;
                    let index = crate::var_io::read_var_integer(map, &mut i);
                    name = barrier_load(vector_data(contexts_vec).add(index as usize));
                } else {
                    crate::var_io::read_var_integer(map, &mut i);
                    name = contexts;
                }
            }

            if vars_p {
                let n = crate::var_io::read_var_integer(map, &mut i);
                i += n;
            }
            if blocks_p {
                let n = crate::var_io::read_var_integer(map, &mut i);
                i += n;
            }
            if (flags as u32 & PACKED_DEBUG_FUN_TLF_NUMBER_BIT) != 0 {
                crate::var_io::read_var_integer(map, &mut i);
            }
            if vars_p && (flags as u32 & PACKED_DEBUG_FUN_NON_MINIMAL_ARGUMENTS_BIT) != 0 {
                let n = crate::var_io::read_var_integer(map, &mut i);
                let mut idx = 0;
                while idx < n {
                    let arg = crate::var_io::read_var_integer(map, &mut i);
                    if arg == PACKED_DEBUG_FUN_KEY_ARG_PACKAGED as i32 {
                        crate::var_io::skip_var_string(map, &mut i);
                        crate::var_io::skip_var_string(map, &mut i);
                    } else if arg == PACKED_DEBUG_FUN_KEY_ARG_KEYWORD as i32
                        || arg == PACKED_DEBUG_FUN_KEY_ARG_UNINTERNED as i32
                    {
                        crate::var_io::skip_var_string(map, &mut i);
                    }
                    idx += 1;
                }
            }

            match (options as u32 & PACKED_DEBUG_FUN_RETURNS_BYTE_MASK)
                >> PACKED_DEBUG_FUN_RETURNS_BYTE_POSITION
            {
                PACKED_DEBUG_FUN_RETURNS_STANDARD | PACKED_DEBUG_FUN_RETURNS_FIXED => {}
                PACKED_DEBUG_FUN_RETURNS_SPECIFIED => {
                    let n = crate::var_io::read_var_integer(map, &mut i);
                    let mut idx = 0;
                    while idx < n {
                        crate::var_io::read_var_integer(map, &mut i);
                        idx += 1;
                    }
                }
                _ => {}
            }

            // FP_AND_PC_STANDARD_SAVE is defined in this build, so the five
            // return-pc/fp/lra-saved-pc/cfp-saved-pc varints are not here.
            if (flags as u32 & PACKED_DEBUG_FUN_CLOSURE_SAVE_LOC_BIT) != 0 {
                crate::var_io::read_var_integer(map, &mut i);
            }
            if (flags as u32 & PACKED_DEBUG_FUN_BSP_SAVE_LOC_BIT) != 0 {
                crate::var_io::read_var_integer(map, &mut i);
            }
            code_start_pc = code_start_pc.wrapping_add(
                crate::var_io::read_var_integer(map, &mut i) as i64 as u64,
            );
            _start_pc = code_start_pc.wrapping_add(
                crate::var_io::read_var_integer(map, &mut i) as i64 as u64,
            );
            elsewhere_pc = elsewhere_pc.wrapping_add(
                crate::var_io::read_var_integer(map, &mut i) as i64 as u64,
            );

            if first_elsewhere_pc != 0 {
                if offset as u64 >= first_elsewhere_pc && (offset as u64) < elsewhere_pc {
                    done = true;
                    break;
                }
            } else {
                first_elsewhere_pc = elsewhere_pc;
            }
            if (offset as u64) < code_start_pc {
                done = true;
                break;
            }
            last_name = name;
        }

        if !done && i as isize != len {
            lose(b"failed to parse debug function name\0");
        }
        last_name
    }
}

/// `lisp_backtrace`: the old entry point, printing to stdout.
#[unsafe(no_mangle)]
pub extern "C" fn lisp_backtrace(nframes: c_int) {
    // SAFETY: the current thread is live.
    unsafe {
        print_lisp_backtrace(nframes, crate::os_common::sb_stdout());
    }
}

/// `print_backtrace_frame`: one frame line.
///
/// # Safety
///
/// PC and FP describe a live frame, and F is an open stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn print_backtrace_frame(
    pc: *mut c_char,
    fp: *mut c_void,
    i: c_int,
    f: *mut libc::FILE,
) {
    // SAFETY: per the contract.
    unsafe {
        if i != -1 {
            libc::fprintf(f, c"%4d: fp=%p pc=%p ".as_ptr(), i, fp, pc);
        }

        let code = component_ptr_from_pc(pc) as *const c_void;
        if !code.is_null() {
            let mut name = debug_function_name_from_pc(code, pc.cast());
            if name != 0 {
                name = barrier_load(core::ptr::addr_of!(name));
                print_entry_name(name, f);
            } else {
                libc::fprintf(f, c"{code_serialno=%x}".as_ptr(), code_serialno(code));
            }
        } else if crate::os_common::gc_managed_heap_space_p(pc as usize) {
            libc::fprintf(f, c"(unknown lisp object)".as_ptr());
        } else {
            let mut info = DlInfo {
                dli_fname: core::ptr::null(),
                dli_fbase: core::ptr::null_mut(),
                dli_sname: core::ptr::null(),
                dli_saddr: core::ptr::null_mut(),
            };
            if dladdr(pc.cast(), &mut info) != 0 {
                libc::fprintf(f, c"Foreign function %s".as_ptr(), info.dli_sname);
            } else {
                libc::fprintf(f, c"Foreign function".as_ptr());
            }
        }
        libc::fputc('\n' as c_int, f);
    }
}

/// `calc_altstack_base`, from thread.h.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn calc_altstack_base(thread: *const c_void) -> *const c_void {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        (thread as *const u8)
            .add(crate::globals::dynamic_values_bytes as usize)
            .add((SIZEOF_EXTRA_THREAD_DATA + 7) & !7) as *const c_void
    }
}

/// `altstack_pointer_p`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn altstack_pointer_p(thread: *const c_void, p: *const c_void) -> bool {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        p as usize > calc_altstack_base(thread) as usize
            && p as usize <= calc_altstack_end(thread as *mut c_void) as usize
    }
}

/// `stack_pointer_p`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn stack_pointer_p(thread: *const c_void, p: *const c_void) -> bool {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let alignment = core::mem::size_of::<*mut c_void>();
        if altstack_pointer_p(thread, p) {
            return true;
        }
        let stack_start = if altstack_pointer_p(
            thread,
            core::ptr::addr_of!(p) as *const c_void,
        ) {
            word(thread, OFFSET_THREAD__CONTROL_STACK_START) as *const c_void
        } else {
            core::ptr::addr_of!(p) as *const c_void
        };
        p as usize >= stack_start as usize
            && (p as usize) < word(thread, OFFSET_THREAD__CONTROL_STACK_END)
            && (p as usize & (alignment - 1)) == 0
    }
}

/// `ra_pointer_p`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn ra_pointer_p(thread: *const c_void, ra: *const c_void) -> bool {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { !stack_pointer_p(thread, ra) }
}

/// `x86_call_context`: step one frame up the rbp chain.
///
/// # Safety
///
/// THREAD must be a live thread; FP must be a plausible frame pointer.
unsafe fn x86_call_context(
    thread: *const c_void,
    fp: *const c_void,
    ra: *mut *mut c_void,
    ocfp: *mut *mut c_void,
) -> bool {
    // SAFETY: per the contract.
    unsafe {
        if !stack_pointer_p(thread, fp) {
            return false;
        }
        let c_ocfp = *(fp as *const *mut c_void);
        let c_ra = *((fp as *const *mut c_void).add(1));
        let valid = c_ocfp as usize > fp as usize
            && stack_pointer_p(thread, c_ocfp)
            && ra_pointer_p(thread, c_ra);
        if valid {
            *ra = c_ra;
            *ocfp = c_ocfp;
            true
        } else {
            false
        }
    }
}

/// `describe_thread_state`: the runtime's state, for a debugger.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn describe_thread_state() {
    // SAFETY: the current thread is live.
    unsafe {
        let thread = sb_current_thread();
        let data = (thread as *const u8)
            .add(crate::globals::dynamic_values_bytes as usize)
            .add(OFFSET_EXTRA_THREAD_DATA__INTERRUPT_DATA);

        let mut mask: libc::sigset_t = core::mem::zeroed();
        libc::pthread_sigmask(libc::SIG_BLOCK, core::ptr::null(), &mut mask);
        let mut string = [0 as c_char; 180];
        sigset_tostring(
            core::ptr::addr_of!(mask).cast(),
            string.as_mut_ptr(),
            string.len() as c_int,
        );
        if string[0] != 0 {
            libc::printf(c"Signal mask: %s\n".as_ptr(), string.as_ptr());
        }
        libc::printf(c"Specials:\n".as_ptr());
        libc::printf(
            c" *GC-INHIBIT* = %s\n".as_ptr(),
            if read_tls(thread, TLS_GC_INHIBIT) == lisp_t() {
                c"T".as_ptr()
            } else {
                c"NIL".as_ptr()
            },
        );
        libc::printf(
            c" *GC-PENDING* = %s\n".as_ptr(),
            if read_tls(thread, TLS_GC_PENDING) == lisp_t() {
                c"T".as_ptr()
            } else {
                c"NIL".as_ptr()
            },
        );
        libc::printf(
            c" *INTERRUPTS-ENABLED* = %s\n".as_ptr(),
            if read_tls(thread, TLS_INTERRUPTS_ENABLED) == lisp_t() {
                c"T".as_ptr()
            } else {
                c"NIL".as_ptr()
            },
        );
        libc::printf(
            c" *STOP-FOR-GC-PENDING* = %s\n".as_ptr(),
            if read_tls(thread, TLS_STOP_FOR_GC_PENDING) == lisp_t() {
                c"T".as_ptr()
            } else {
                c"NIL".as_ptr()
            },
        );
        libc::printf(
            c"Pending handler = %p\n".as_ptr(),
            word(data.cast(), OFFSET_INTERRUPT_DATA__PENDING_HANDLER) as *const c_void,
        );
    }
}

/// `print_backtrace_from_fp`: walk FP's chain for up to NFRAMES frames.
///
/// # Safety
///
/// TH must be a live thread, FP a plausible frame pointer, and F an open
/// stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn print_backtrace_from_fp(
    th: *mut c_void,
    fp: *mut c_void,
    nframes: c_int,
    start: c_int,
    f: *mut libc::FILE,
) {
    // SAFETY: per the contract.
    unsafe {
        let mut fp = fp;
        let mut i = start;
        while i < nframes {
            let mut ra: *mut c_void = core::ptr::null_mut();
            let mut next_fp: *mut c_void = core::ptr::null_mut();
            if !x86_call_context(th, fp, &mut ra, &mut next_fp) {
                break;
            }
            print_backtrace_frame(ra as *mut c_char, next_fp, i, f);
            fp = next_fp;
            i += 1;
        }
        libc::fflush(f);
    }
}

/// `backtrace_from_fp`: print to stdout, for gdb.
///
/// # Safety
///
/// FP must be a plausible frame pointer in the current thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn backtrace_from_fp(fp: *mut c_void, nframes: c_int, start: c_int) {
    // SAFETY: the current thread is live.
    unsafe {
        print_backtrace_from_fp(
            sb_current_thread(),
            fp,
            nframes,
            start,
            crate::os_common::sb_stdout(),
        );
    }
}

/// `print_backtrace_from_context`.
///
/// # Safety
///
/// CONTEXT must be a live signal context and F an open stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn print_backtrace_from_context(
    context: *mut c_void,
    nframes: c_int,
    f: *mut libc::FILE,
) {
    // SAFETY: per the contract.
    unsafe {
        let fp = *os_context_fp_addr(context) as *mut c_void;
        print_backtrace_frame(os_context_pc(context) as *mut c_char, fp, 0, f);
        print_backtrace_from_fp(sb_current_thread(), fp, nframes - 1, 1, f);
    }
}

/// `read_TLS`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn read_tls(thread: *const c_void, index: usize) -> Lispobj {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { (thread as *const u8).add(index).cast::<Lispobj>().read() }
}

/// `nth_interrupt_context`.
///
/// # Safety
///
/// THREAD must be a live thread and N in range.
unsafe fn nth_interrupt_context(thread: *const c_void, n: c_int) -> *mut c_void {
    debug_assert!(!thread.is_null(), "thread must be non-null");
    debug_assert!(n >= 0, "context index must be non-negative");

    // SAFETY: per the contract.
    unsafe {
        let base = (thread as *const u8)
            .add(crate::globals::dynamic_values_bytes as usize)
            .add(OFFSET_EXTRA_THREAD_DATA__SIGCONTEXTS)
            .cast::<*mut c_void>();
        *base.add(n as usize)
    }
}

/// `print_lisp_backtrace`: the Lisp backtrace, from the interrupted
/// context if there is one, else from the current frame.
///
/// # Safety
///
/// F must be an open stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn print_lisp_backtrace(nframes: c_int, f: *mut libc::FILE) {
    // SAFETY: the current thread is live.
    unsafe {
        let thread = sb_current_thread();
        let free_ici = fixnum_value(read_tls(thread, FREE_INTERRUPT_CONTEXT_INDEX_TLSINDEX)) as c_int;
        if free_ici != 0 {
            let context = nth_interrupt_context(thread, free_ici - 1);
            print_backtrace_from_context(context, nframes, f);
        } else {
            let fp: *mut c_void;
            core::arch::asm!("mov {}, rbp", out(reg) fp,
                             options(nomem, nostack, preserves_flags));
            print_backtrace_from_fp(thread, fp, nframes, 0, f);
        }
    }
}

/// `simple_fun_index_from_pc`: the index of the simple-fun containing PC.
///
/// # Safety
///
/// CODE must point at a code object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn simple_fun_index_from_pc(code: *mut c_void, pc: *mut c_char) -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let code = code as *const c_void;
        let text = code_text_start(code);
        let total = code_total_nwords(code);
        let trailer_len =
            (*((code as *const u8).add(total * N_WORD_BYTES - 2) as *const u16)).to_le();
        let n_funs = if trailer_len == 0 {
            0
        } else {
            (*((code as *const u8).add(total * N_WORD_BYTES - 4) as *const u16)).to_le() >> 5
        };
        let offsets = (code as *const u8).add(total * N_WORD_BYTES - 8) as *const u32;
        let mut index = n_funs as i32 - 1;
        while index >= 0 {
            let base = text.add(
                (*offsets.offset(-(index as isize))).to_le() as usize,
            );
            if pc as usize >= base as usize {
                return index;
            }
            index -= 1;
        }
        -1
    }
}

/// `sbcl_have_libunwind`.
#[unsafe(no_mangle)]
pub extern "C" fn sbcl_have_libunwind() -> c_int {
    0
}

/// `sb_unw_init`, without libunwind: never reached.
#[unsafe(no_mangle)]
pub extern "C" fn sb_unw_init(_a: *mut c_void, _b: *mut c_void) -> c_int {
    lose(b"unw_init\0")
}

/// `sb_unw_get_proc_name`, without libunwind: never reached.
#[unsafe(no_mangle)]
pub extern "C" fn sb_unw_get_proc_name(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: c_int,
    _d: *mut c_void,
) -> c_int {
    lose(b"unw_get_proc_name\0")
}

/// `sb_unw_step`, without libunwind: never reached.
#[unsafe(no_mangle)]
pub extern "C" fn sb_unw_step(_a: *mut c_void) -> c_int {
    lose(b"unw_step\0")
}

/// `sb_unw_get_pc`, without libunwind: never reached.
#[unsafe(no_mangle)]
pub extern "C" fn sb_unw_get_pc(_a: *mut c_void, _b: *mut c_void) -> c_int {
    lose(b"unw_get_pc\0")
}
