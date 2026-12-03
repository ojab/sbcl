//! x86-64-arch.c: the x86-64 half of the runtime's machine-dependent code.
//!
//! This is the Linux, GCSIGNAL, immobile-space, linkage-space build: CPU
//! feature detection and the asm-routine patch used at startup and image
//! save; the signal context's flags word; INT3 breakpoints, single stepping
//! and the trap/ILL handlers; the WRMSR-free FPU mode save/restore; the
//! linkage table's jumps; the entry points into assembly's call_into_lisp;
//! the core's space allocator; the futex wait that leaves pseudo-atomic;
//! the TLS-dereference trap; and the allocation profiler's self-modifying
//! instrumentation.

#![cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_linkage_space,
    lisp_feature_immobile_space,
    lisp_feature_soft_card_marks,
    lisp_feature_sb_futex,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_ud2_breakpoints),
    not(lisp_feature_int4_breakpoints)
))]

use core::ffi::{c_char, c_int, c_long, c_uint, c_void};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::genesis::{
    ALIEN_LINKAGE_TABLE_ENTRY_SIZE, FUNCALLABLE_INSTANCE_WIDETAG, FUN_POINTER_LOWTAG,
    IMMOBILE_CARD_BYTES, IMMOBILE_TEXT_CORE_SPACE_ID, LOWTAG_MASK, N_FIXNUM_TAG_BITS,
    OTHER_POINTER_LOWTAG, SIMPLE_FUN_WIDETAG, STATIC_CORE_SPACE_ID, STATIC_SPACE_SIZE,
    trap_Breakpoint, trap_Cerror, trap_Error, trap_FunEndBreakpoint, trap_Halt,
    trap_InvalidArgCount, trap_PendingInterrupt, trap_SingleStepAround,
    trap_SingleStepBefore, trap_UninitializedLoad, UNBOUND_MARKER_WIDETAG,
};
use crate::offsets::{
    ALIEN_LINKAGE_SPACE_SIZE, CALLBACK_WRAPPER_TRAMPOLINE_VALUE_OFFSET,
    LISP_LINKAGE_SPACE_SIZE, N_PROFILE_SITES_VALUE_OFFSET,
    OFFSET_CODE__BOXED_SIZE, OFFSET_CODE__DEBUG_INFO, OFFSET_COMPILED_DEBUG_INFO__EH_LOCS,
    OFFSET_THREAD__CONTROL_STACK_POINTER,
    OFFSET_THREAD__PSEUDO_ATOMIC_BITS, OFFSET_VECTOR__DATA, OFFSET_VECTOR__LENGTH_,
    REG_EFL, SIZEOF_STATIC_TRAILER_CONSTANTS,
};
use crate::genesis::GENCGC_CARD_SHIFT;
use crate::support::{
    Lispobj, N_WORD_BYTES, WORD_SHIFT, fixnum_value, forwarding_pointer_p,
    forwarding_pointer_value, gc_assert, lose, native_pointer, nil, widetag_of,
};
use crate::x86_64_linux_os::os_context_sp_addr;

const INT3_INST: u8 = 0xCC;
const INTO_INST: u8 = 0xCE;
const UD2_INST: u16 = 0x0b0f;
const BREAKPOINT_WIDTH: c_int = 1;
const LOCK_PREFIX: u64 = 0xF0;
const STATIC_TRAILER_CONSTANTS_SIZE: usize = SIZEOF_STATIC_TRAILER_CONSTANTS;

#[unsafe(no_mangle)]
pub static mut memory_fault_emulation_trap: *mut c_char = core::ptr::null_mut();
#[unsafe(no_mangle)]
pub static mut single_stepping: *mut c_uint = core::ptr::null_mut();
#[unsafe(no_mangle)]
pub static mut aggressive_scrub_control_stack: c_int = 0;
#[unsafe(no_mangle)]
pub static mut cpuid_fn1_ecx: c_uint = 0;
#[unsafe(no_mangle)]
pub static mut avx_supported: c_int = 0;
#[unsafe(no_mangle)]
pub static mut avx2_supported: c_int = 0;
#[unsafe(no_mangle)]
pub static mut avx512_supported: c_int = 0;
#[unsafe(no_mangle)]
pub static mut avx512fp16_supported: c_int = 0;
#[unsafe(no_mangle)]
pub static mut avx10_supported: c_int = 0;
#[unsafe(no_mangle)]
pub static mut avx10_version: c_int = 0;
#[unsafe(no_mangle)]
pub static mut avx10_128_supported: c_int = 0;
#[unsafe(no_mangle)]
pub static mut avx10_256_supported: c_int = 0;
#[unsafe(no_mangle)]
pub static mut avx10_512_supported: c_int = 0;

unsafe extern "C" {
    fn sb_current_thread() -> *mut c_void;
    fn component_ptr_from_pc(pc: *mut c_char) -> *mut Lispobj;
    fn skip_internal_error(context: *mut c_void);
    fn handle_trap(context: *mut c_void, trap: c_int);
    fn interrupt_handle_pending(context: *mut c_void);
    fn fake_foreign_function_call(context: *mut c_void);
    fn ll_install_handler(
        signal: c_int,
        handler: Option<unsafe extern "C" fn(c_int, *mut c_void, *mut c_void)>,
    );
    fn os_alloc_gc_space(
        space_id: c_int,
        attributes: c_int,
        addr: *mut u8,
        len: usize,
    ) -> *mut u8;
    fn call_into_lisp_(
        fun: Lispobj,
        args: *mut Lispobj,
        nargs: c_int,
        thread: *mut c_void,
    ) -> Lispobj;
    fn call_into_lisp_first_time_(
        fun: Lispobj,
        args: *mut Lispobj,
        nargs: c_int,
        thread: *mut c_void,
    ) -> Lispobj;
    fn callback_wrapper_trampoline(a0: Lispobj, a1: Lispobj, a2: Lispobj);
    static mut gc_card_mark: *mut u8;
    static mut gc_card_table_mask: usize;
    static mut text_page_touched_bits: *mut u32;
    static mut text_space_size: u32;
}

struct StaticTrailerConstants {
    lisp_linkage_table: u64,
    alien_linkage_table: u64,
    #[allow(dead_code)]
    function_layout: u64,
    msan_xor_constant: u64,
    text_space_addr: u64,
    text_card_count: u64,
    text_card_marks: u64,
    cpu_feature_bits: u64,
}

const _: () = assert!(
    core::mem::size_of::<StaticTrailerConstants>() == STATIC_TRAILER_CONSTANTS_SIZE
);

/// The constants block at the end of static space.
///
/// # Safety
///
/// The static space must be mapped.
unsafe fn static_trailer() -> *mut StaticTrailerConstants {
    // SAFETY: per the contract.
    unsafe {
        (crate::globals::STATIC_SPACE_START + STATIC_SPACE_SIZE as usize
            - STATIC_TRAILER_CONSTANTS_SIZE) as *mut StaticTrailerConstants
    }
}

/// The value slot of a static symbol at a genesis offset.
///
/// # Safety
///
/// The static space must be mapped.
unsafe fn static_symbol_value(offset: usize) -> *mut Lispobj {
    // SAFETY: per the contract.
    unsafe { (crate::globals::STATIC_SPACE_START + offset) as *mut Lispobj }
}

/// `cpuid`.  The intrinsic keeps LLVM's rbx reservation out of the way.
///
/// # Safety
///
/// Only valid on x86-64.
unsafe fn cpuid(info: u32, subinfo: u32, eax: &mut u32, ebx: &mut u32, ecx: &mut u32, edx: &mut u32) {

    let r = if subinfo == 0 {
        core::arch::x86_64::__cpuid(info)
    } else {
        core::arch::x86_64::__cpuid_count(info, subinfo)
    };
    *eax = r.eax;
    *ebx = r.ebx;
    *ecx = r.ecx;
    *edx = r.edx;
}

/// `xgetbv` with XCR0.
///
/// # Safety
///
/// Only valid when OSXSAVE is present.
unsafe fn xgetbv(eax: &mut u32, edx: &mut u32) {

    // SAFETY: per the contract.
    unsafe {
        core::arch::asm!("xgetbv", in("ecx") 0u32, out("eax") *eax, out("edx") *edx);
    }
}

/// `detect_cpu_features`.
unsafe fn detect_cpu_features() -> c_int {
    // SAFETY: per the contract.
    unsafe {
        let mut eax = 0;
        let mut ebx = 0;
        let mut ecx = 0;
        let mut edx = 0;
        let mut bits: c_int = 0;
        cpuid(0, 0, &mut eax, &mut ebx, &mut ecx, &mut edx);
        let max_basic_leaf = eax;
        if max_basic_leaf < 1 {
            return bits;
        }
        cpuid(1, 0, &mut eax, &mut ebx, &mut ecx, &mut edx);
        cpuid_fn1_ecx = ecx;
        if ecx & (1 << 23) != 0 {
            bits |= 1 << 1; // POPCNT
        }
        let avx_mask = 0x1800_0000;
        if ecx & avx_mask != avx_mask {
            return bits;
        }
        let mut xcr0 = 0;
        let mut xcr0_hi = 0;
        xgetbv(&mut xcr0, &mut xcr0_hi);
        if xcr0 & 0x06 != 0x06 {
            return bits;
        }
        avx_supported = 1;

        if max_basic_leaf < 7 {
            return bits;
        }
        cpuid(7, 0, &mut eax, &mut ebx, &mut ecx, &mut edx);
        let max_subleaf_7 = eax;
        if ebx & 0x20 != 0 {
            avx2_supported = 1;
            bits |= 1;
        }
        if ebx & (1 << 16) != 0 && xcr0 & 0xE6 == 0xE6 {
            avx512_supported = 1;
            bits |= 1 << 2;
            if edx & (1 << 23) != 0 {
                avx512fp16_supported = 1;
                bits |= 1 << 6;
            }
        }
        if max_subleaf_7 < 1 || max_basic_leaf < 0x24 {
            return bits;
        }
        cpuid(7, 1, &mut eax, &mut ebx, &mut ecx, &mut edx);
        if edx & (1 << 19) == 0 {
            return bits;
        }
        cpuid(0x24, 0, &mut eax, &mut ebx, &mut ecx, &mut edx);
        avx10_version = (ebx & 0xFF) as c_int;
        if avx10_version < 1 {
            return bits;
        }
        avx10_supported = 1;
        bits |= 1 << 3;
        if avx10_version >= 2 {
            bits |= 1 << 4;
        }
        if ebx & (1 << 16) != 0 {
            avx10_128_supported = 1;
        }
        if ebx & (1 << 17) != 0 {
            avx10_256_supported = 1;
        }
        if ebx & (1 << 18) != 0 && xcr0 & 0xE6 == 0xE6 {
            avx10_512_supported = 1;
            bits |= 1 << 5;
        }
        bits
    }
}

/// `tune_asm_routines_for_microarch`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tune_asm_routines_for_microarch() {
    // SAFETY: per the contract.
    unsafe {
        memory_fault_emulation_trap =
            crate::coreparse::get_asm_routine_by_name(c"MEMORY-FAULT-TRAP".as_ptr(), core::ptr::null_mut());

        let callback = callback_wrapper_trampoline as *const () as usize;
        static_symbol_value(CALLBACK_WRAPPER_TRAMPOLINE_VALUE_OFFSET).write(callback);

        let consts = static_trailer();
        (*consts).lisp_linkage_table = crate::coreparse::linkage_space as u64;
        (*consts).function_layout =
            (crate::globals::FIXEDOBJ_SPACE_START as u64 + 0x183) << 32;
        (*consts).alien_linkage_table = crate::globals::ALIEN_LINKAGE_SPACE_START as u64;
        (*consts).msan_xor_constant = 0x5000_0000_0000;
        (*consts).text_space_addr = crate::globals::TEXT_SPACE_START as u64;
        (*consts).text_card_count =
            (text_space_size / IMMOBILE_CARD_BYTES) as u64;
        (*consts).text_card_marks = text_page_touched_bits as u64;
        (*consts).cpu_feature_bits = detect_cpu_features() as u64;

        let asm_routine =
            crate::coreparse::get_asm_routine_by_name(c"VECTOR-FILL/T".as_ptr(), core::ptr::null_mut())
                as *mut u8;
        if asm_routine.is_null() {
            return;
        }
        let expected = [
            0x48u8, 0x81, 0xF9, 0xBC, 0x02, 0x00, 0x00, 0xEB, 0x10,
        ];
        let found = core::slice::from_raw_parts(asm_routine.add(0x5A), expected.len());
        if found != expected {
            lose(b"VECTOR-FILL/T does not match expectation\0");
        }

        let mut eax = 0;
        let mut ebx = 0;
        let mut ecx = 0;
        let mut edx = 0;
        cpuid(0, 0, &mut eax, &mut ebx, &mut ecx, &mut edx);
        if eax >= 7 {
            cpuid(7, 0, &mut eax, &mut ebx, &mut ecx, &mut edx);
            if ebx & (1 << 9) != 0 {
                // Enhanced REP MOVSB/STOSB: change JMP to JL.
                crate::coreparse::asm_routine_poke(c"VECTOR-FILL/T".as_ptr(), 0x61, 0x7C);
            }
        }
    }
}

/// `untune_asm_routines_for_microarch`: undo the patches so the core is
/// generic again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn untune_asm_routines_for_microarch() {
    // SAFETY: per the contract.
    unsafe {
        let seh =
            crate::coreparse::get_asm_routine_by_name(c"SEH-TRAMPOLINE".as_ptr(), core::ptr::null_mut())
                as *mut u8;
        let jmp_inst = seh.add(8);
        let disp = (jmp_inst.add(2) as *const i32).read_unaligned();
        let indirect_addr = jmp_inst.add(6).offset(disp as isize);
        core::ptr::write_bytes(indirect_addr.sub(16), 0, 24);
        crate::coreparse::asm_routine_poke(c"VECTOR-FILL/T".as_ptr(), 0x61, 0xEBu8 as c_char);

        let consts = static_trailer();
        core::ptr::write_bytes(consts.cast::<u8>(), 0, STATIC_TRAILER_CONSTANTS_SIZE);
        static_symbol_value(CALLBACK_WRAPPER_TRAMPOLINE_VALUE_OFFSET).write(0);
    }
}

/// `os_context_flags_addr`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_context_flags_addr(context: *mut c_void) -> *mut i64 {
    debug_assert!(!context.is_null(), "signal context must be non-null");

    // SAFETY: per the contract; EFLAGS is gregs[17] on Linux, not one of the
    // instruction-encoded general registers.
    unsafe { crate::x86_64_linux_os::greg_addr(context, REG_EFL) }
}

/// `arch_skip_instruction`.
///
/// # Safety
///
/// CONTEXT must be a live signal context pointing at a trap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_skip_instruction(context: *mut c_void) {
    debug_assert!(!context.is_null(), "signal context must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let pc = crate::os_common::os_context_pc(context) as *mut u8;
        let code = *pc as i32;
        crate::os_common::set_os_context_pc(context, pc as usize + 1);
        match code {
            x if x == trap_Error as i32 || x == trap_Cerror as i32 => {
                skip_internal_error(context)
            }
            x if x == trap_UninitializedLoad as i32 => {
                crate::os_common::set_os_context_pc(context, pc as usize + 2);
            }
            x if x == trap_Breakpoint as i32
                || x == trap_FunEndBreakpoint as i32
                || x == trap_PendingInterrupt as i32
                || x == trap_Halt as i32
                || x == trap_SingleStepAround as i32
                || x == trap_SingleStepBefore as i32
                || x == trap_InvalidArgCount as i32 => {}
            _ => {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c"[arch_skip_inst invalid code %ld\n]\n".as_ptr(),
                    code as c_long,
                );
            }
        }
    }
}

/// `arch_internal_error_arguments`.
///
/// # Safety
///
/// CONTEXT must be a live signal context pointing at an error trap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_internal_error_arguments(context: *mut c_void) -> *mut u8 {
    debug_assert!(!context.is_null(), "signal context must be non-null");

    // SAFETY: per the contract.
    unsafe { (crate::os_common::os_context_pc(context) as *mut u8).add(1) }
}

/// `get_pseudo_atomic_atomic`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn get_pseudo_atomic_atomic(thread: *const c_void) -> bool {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { field(thread, OFFSET_THREAD__PSEUDO_ATOMIC_BITS) & !1 != 0 }
}

/// `set_pseudo_atomic_interrupted`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn set_pseudo_atomic_interrupted(thread: *mut c_void) {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if !get_pseudo_atomic_atomic(thread) {
            lose(b"set_pseudo_atomic_interrupted not in pseudo atomic\0");
        }
        AtomicUsize::from_ptr(
            (thread as *mut u8)
                .add(OFFSET_THREAD__PSEUDO_ATOMIC_BITS)
                .cast(),
        )
        .fetch_or(1, Ordering::SeqCst);
    }
}

/// `clear_pseudo_atomic_interrupted`.
///
/// # Safety
///
/// THREAD must be a live thread.
unsafe fn clear_pseudo_atomic_interrupted(thread: *mut c_void) {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if get_pseudo_atomic_atomic(thread) {
            lose(b"clear_pseudo_atomic_interrupted in pseudo atomic\0");
        }
        AtomicUsize::from_ptr(
            (thread as *mut u8)
                .add(OFFSET_THREAD__PSEUDO_ATOMIC_BITS)
                .cast(),
        )
        .fetch_and(!1, Ordering::SeqCst);
    }
}

/// Read a word of the thread struct.
///
/// # Safety
///
/// THREAD + OFFSET must be readable.
unsafe fn field(thread: *const c_void, offset: usize) -> Lispobj {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe { (thread as *const u8).add(offset).cast::<Lispobj>().read() }
}

/// `arch_pseudo_atomic_atomic`.
///
/// # Safety
///
/// THREAD must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_pseudo_atomic_atomic(thread: *mut c_void) -> bool {
    // SAFETY: per the contract.
    unsafe { get_pseudo_atomic_atomic(thread) }
}

/// `arch_set_pseudo_atomic_interrupted`.
///
/// # Safety
///
/// THREAD must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_set_pseudo_atomic_interrupted(thread: *mut c_void) {
    // SAFETY: per the contract.
    unsafe { set_pseudo_atomic_interrupted(thread) }
}

/// `arch_clear_pseudo_atomic_interrupted`.
///
/// # Safety
///
/// THREAD must be a live thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_clear_pseudo_atomic_interrupted(thread: *mut c_void) {
    // SAFETY: per the contract.
    unsafe { clear_pseudo_atomic_interrupted(thread) }
}

/// `arch_install_breakpoint`.
///
/// # Safety
///
/// PC must point at writable code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_install_breakpoint(pc: *mut c_void) -> c_uint {
    debug_assert!(!pc.is_null(), "breakpoint address must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let result = (pc as *const u32).read_unaligned();
        *(pc as *mut u8) = INT3_INST;
        *((pc as *mut u8).add(1)) = trap_Breakpoint as u8;
        result
    }
}

/// `arch_remove_breakpoint`.
///
/// # Safety
///
/// PC must point at code, ORIG the value install returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_remove_breakpoint(pc: *mut c_void, orig_inst: c_uint) {
    debug_assert!(!pc.is_null(), "breakpoint address must be non-null");

    // SAFETY: per the contract.
    unsafe {
        *(pc as *mut u8) = orig_inst as u8;
        *((pc as *mut u8).add(1)) = (orig_inst >> 8) as u8;
    }
}

/// `arch_do_displaced_inst`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_do_displaced_inst(context: *mut c_void, orig_inst: c_uint) {
    debug_assert!(!context.is_null(), "signal context must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let pc = crate::os_common::os_context_pc(context) as *mut c_void;
        arch_remove_breakpoint(pc, orig_inst);
        *os_context_flags_addr(context) |= 0x100;
        single_stepping = pc as *mut c_uint;
    }
}

/// `arch_handle_breakpoint`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_handle_breakpoint(context: *mut c_void) {
    debug_assert!(!context.is_null(), "signal context must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let pc = crate::os_common::os_context_pc(context) - BREAKPOINT_WIDTH as usize;
        crate::os_common::set_os_context_pc(context, pc);
        crate::breakpoint::handle_breakpoint(context);
    }
}

/// `arch_handle_fun_end_breakpoint`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_handle_fun_end_breakpoint(context: *mut c_void) {
    debug_assert!(!context.is_null(), "signal context must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let pc = crate::os_common::os_context_pc(context) - BREAKPOINT_WIDTH as usize;
        crate::os_common::set_os_context_pc(context, pc);
        let new_pc = crate::breakpoint::handle_fun_end_breakpoint(context);
        crate::os_common::set_os_context_pc(context, new_pc as usize);
    }
}

/// `arch_handle_single_step_trap`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_handle_single_step_trap(context: *mut c_void, trap: c_int) {
    debug_assert!(!context.is_null(), "signal context must be non-null");

    // SAFETY: per the contract.
    unsafe {
        arch_skip_instruction(context);
        // On x86-64 the fdefn/function is in RAX, so the offset is 0.
        crate::breakpoint::handle_single_step_trap(context, trap, 0);
    }
}

/// `restore_breakpoint_from_single_step`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn restore_breakpoint_from_single_step(context: *mut c_void) {
    debug_assert!(!context.is_null(), "signal context must be non-null");

    // SAFETY: per the contract.
    unsafe {
        *os_context_flags_addr(context) &= !0x100;
        let pc = crate::os_common::os_context_pc(context);
        if pc > single_stepping as usize
            && pc <= single_stepping as usize + BREAKPOINT_WIDTH as usize
        {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"warning: couldn't reinstall breakpoint\n".as_ptr(),
            );
        } else {
            arch_install_breakpoint(single_stepping.cast());
        }
        single_stepping = core::ptr::null_mut();
    }
}

/// `sigtrap_handler`.
///
/// # Safety
///
/// Signal-handler entry point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigtrap_handler(
    _signal: c_int,
    _info: *mut c_void,
    context: *mut c_void,
) {
    debug_assert!(!context.is_null(), "signal context must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if !single_stepping.is_null() {
            restore_breakpoint_from_single_step(context);
            return;
        }
        let th = sb_current_thread();
        (th as *mut u8)
            .add(OFFSET_THREAD__CONTROL_STACK_POINTER)
            .cast::<Lispobj>()
            .write(*os_context_sp_addr(context) as usize);
        let trap = *(crate::os_common::os_context_pc(context) as *const u8);
        handle_trap(context, trap as c_int);
    }
}

/// `sigill_handler`.
///
/// # Safety
///
/// Signal-handler entry point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigill_handler(
    _signal: c_int,
    _siginfo: *mut c_void,
    context: *mut c_void,
) {
    debug_assert!(!context.is_null(), "signal context must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let pc = crate::os_common::os_context_pc(context) as *mut u8;
        if (pc as *const u16).read_unaligned() == UD2_INST {
            crate::os_common::set_os_context_pc(context, pc as usize + 2);
            // UD2 ends a pseudo-atomic sequence; no trap code follows.
            interrupt_handle_pending(context);
            return;
        }
        if *pc == INTO_INST {
            crate::os_common::set_os_context_pc(context, pc as usize + 1);
            sigtrap_handler(_signal, _siginfo, context);
            return;
        }
        fake_foreign_function_call(context);
        crate::x86_64_linux_os::sb_dump_mcontext(c"SIGILL received".as_ptr() as *mut c_char, context);
        lose(b"Unhandled SIGILL.\0");
    }
}

/// `arch_install_interrupt_handlers`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_install_interrupt_handlers() {
    // SAFETY: per the contract.
    unsafe {
        ll_install_handler(libc::SIGILL, Some(sigill_handler));
        ll_install_handler(libc::SIGTRAP, Some(sigtrap_handler));
    }
}

/// `arch_write_linkage_table_entry`.
///
/// # Safety
///
/// The alien linkage space must be mapped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_write_linkage_table_entry(
    index: c_int,
    target_addr: *mut c_void,
    datap: c_int,
) {
    debug_assert!(index >= 0, "linkage index must be non-negative");
    debug_assert!(!target_addr.is_null(), "linkage target must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let entries_per_group: usize = 16;
        let entry_size = ALIEN_LINKAGE_TABLE_ENTRY_SIZE as usize;
        let major_index = index as u32 as usize / entries_per_group;
        let minor_index = index as u32 as usize % entries_per_group;
        let group_base = crate::globals::ALIEN_LINKAGE_SPACE_START
            + major_index * entries_per_group * entry_size;
        let data = group_base + minor_index * 8;
        (data as *mut u64).write(target_addr as u64);
        let inst_offset = entries_per_group * N_WORD_BYTES + minor_index * 8;
        let inst = (inst_offset + group_base) as *mut u8;
        if datap != 0 {
            (inst as *mut u64).write(0x0000_0000_0084_1F0F); // 8-byte NOP
        } else {
            (inst as *mut u64).write(0x9066_0000_0000_25FF); // JMP [RIP+disp] + NOP
            let disp = data as isize - (inst as isize + 6);
            (inst.add(2) as *mut u32).write_unaligned(disp as i32 as u32);
        }
    }
}

/// `arch_get_fp_modes`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_get_fp_modes() -> c_uint {
    // SAFETY: per the contract.
    unsafe {
        let mut x87: u16 = 0;
        let mut mxcsr: u32 = 0;
        core::arch::asm!("fnstsw ax", out("ax") x87, options(nomem, nostack, preserves_flags));
        core::arch::asm!("stmxcsr [{0}]", in(reg) &mut mxcsr, options(nostack));
        let mut result = x87 as u32;
        result &= 0x3F;
        result |= mxcsr;
        result ^ (0x3F << 7)
    }
}

/// `arch_set_fp_modes`.
///
/// # Safety
///
/// Only valid in floating-point code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_set_fp_modes(mut mxcsr: c_uint) {
    #[repr(C)]
    struct FpEnv {
        cw: u16,
        unused1: u16,
        sw: u16,
        unused2: u16,
        other_regs: [u32; 5],
    }
    // SAFETY: per the contract.
    unsafe {
        mxcsr ^= 0x3F << 7;
        let mut env: FpEnv = core::mem::zeroed();
        core::arch::asm!("fnstenv [{0}]", in(reg) &mut env, options(nostack));
        env.cw = 0x300
            | ((mxcsr >> 7) & 0x3F) as u16
            | ((((mxcsr >> 13) & 0x3) as u16) << 10);
        env.sw &= !0x3F;
        env.sw |= (mxcsr & 0x3F) as u16;
        core::arch::asm!("fldenv [{0}]", in(reg) &env, options(nostack));
        let temp = mxcsr;
        core::arch::asm!("ldmxcsr [{0}]", in(reg) &temp, options(nostack));
    }
}

/// `entrypoint_taggedptr`.
///
/// # Safety
///
/// ENTRYPOINT is a simple-fun or funinstance entry address or 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn entrypoint_taggedptr(entrypoint: usize) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        if entrypoint == 0
            || (crate::globals::asm_routines_start <= entrypoint
                && entrypoint < crate::globals::asm_routines_end)
        {
            return 0;
        }
        let phdr = (entrypoint - 2 * N_WORD_BYTES) as *const u8;
        if forwarding_pointer_p(phdr) {
            gc_assert(
                (forwarding_pointer_value(phdr) & LOWTAG_MASK as Lispobj)
                    == FUN_POINTER_LOWTAG as Lispobj,
                b"GC invariant lost: entrypoint forwarding\0",
            );
        } else {
            let widetag = widetag_of(phdr);
            gc_assert(
                widetag == SIMPLE_FUN_WIDETAG || widetag == FUNCALLABLE_INSTANCE_WIDETAG,
                b"GC invariant lost: entrypoint widetag\0",
            );
        }
        phdr as Lispobj | FUN_POINTER_LOWTAG as Lispobj
    }
}

/// `claim_index` for the allocation profiler.
///
/// # Safety
///
/// The runtime is initialized.
unsafe fn claim_index(qty: c_int) -> c_uint {
    debug_assert!(qty > 0, "claim size must be positive");

    static mut WARNING_ISSUED: bool = false;
    // SAFETY: per the contract.
    unsafe {
        let slot = static_symbol_value(N_PROFILE_SITES_VALUE_OFFSET);
        let value = *slot;
        let index = fixnum_value(value) as u32;
        *slot = (value as isize + ((qty as isize) << N_FIXNUM_TAG_BITS)) as Lispobj;
        if (fixnum_value(*slot) as u32) <= crate::alloc::max_alloc_point_counters {
            return index;
        }
        if !WARNING_ISSUED {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"allocation profile buffer overflowed\n".as_ptr(),
            );
            WARNING_ISSUED = true;
        }
        0
    }
}

/// `vector_notice_pointer_store`, under soft card marks.
///
/// # Safety
///
/// ADDR must be in dynamic or immobile space.
unsafe fn vector_notice_pointer_store(addr: *mut Lispobj) {
    debug_assert!(!addr.is_null(), "slot must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let card = (addr as usize >> GENCGC_CARD_SHIFT) & gc_card_table_mask;
        if *gc_card_mark.add(card) == 0xFF {
            *gc_card_mark.add(card) = 0; // CARD_MARKED
        }
    }
}

/// `instrumentp`.
///
/// # Safety
///
/// SP is a pointer into a call frame, PC/OLD_WORD writable.
unsafe fn instrumentp(
    sp: *mut usize,
    pc: *mut *mut usize,
    old_word: *mut usize,
) -> bool {
    // SAFETY: per the contract.
    unsafe {
        libc::pthread_mutex_lock(core::ptr::addr_of_mut!(crate::alloc::alloc_profiler_lock));
        let next_pc = *sp;
        let return_pc = next_pc & !7;
        let word = *(return_pc as *const u64);
        let opcode = word & 0xFF;
        *sp = return_pc;
        if opcode == LOCK_PREFIX {
            return false;
        }
        *pc = return_pc as *mut usize;
        *old_word = word as usize;
        true
    }
}

/// `record_pc`.
///
/// # Safety
///
/// The allocation profiler metadata vector must exist.
unsafe fn record_pc(pc: *mut u8, index: u32, sizedp: bool) {
    debug_assert!(!pc.is_null(), "pc must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let code = component_ptr_from_pc(pc as *mut c_char);
        if code.is_null() {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"can't identify code @ %p\n".as_ptr(),
                pc,
            );
        }
        let v = (crate::alloc::alloc_profile_data - OTHER_POINTER_LOWTAG as Lispobj) as *mut u8;
        let data = v.add(OFFSET_VECTOR__DATA) as *mut Lispobj;
        let mut index = index << 1;
        if sizedp {
            data.add(index as usize).write(nil());
            data.add(index as usize + 1).write(nil());
            index += 2;
        }
        if !code.is_null() {
            vector_notice_pointer_store(data.add(index as usize));
            data.add(index as usize)
                .write(code as Lispobj | OTHER_POINTER_LOWTAG as Lispobj);
            data.add(index as usize + 1)
                .write(((pc as Lispobj).wrapping_sub(code as Lispobj)) << N_FIXNUM_TAG_BITS);
        } else {
            gc_assert(
                (pc as usize & LOWTAG_MASK as usize) == 0,
                b"GC invariant lost: profile pc lowtag\0",
            );
            data.add(index as usize).write((usize::MAX) << N_FIXNUM_TAG_BITS);
            data.add(index as usize + 1).write(pc as Lispobj);
        }
    }
}

/// `allocation_tracker_counted`.
///
/// # Safety
///
/// SP is a pointer into a call frame.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allocation_tracker_counted(sp: *mut usize) {
    debug_assert!(!sp.is_null(), "stack pointer must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let mut pc: *mut usize = core::ptr::null_mut();
        let mut word_at_pc: usize = 0;
        if instrumentp(sp, &mut pc, &mut word_at_pc) {
            let mut index = claim_index(1);
            if index == 0 {
                index = 2; // reserved overflow counter for fixed-size alloc
            }
            let disp = index as u64 * 8;
            let base_reg = if word_at_pc as u64 & 0xff == 0xE8 {
                (word_at_pc as u64 >> 56) as u32
            } else {
                lose(b"Unexpected instruction format\0");
            };
            let new_inst = 0xF0u64
                | (((0x48 | (base_reg >> 3)) as u64) << 8)
                | (0xFF << 16)
                | (((0x80 + (base_reg & 7)) as u64) << 24)
                | (disp << 32);
            let atomic = AtomicU64::from_ptr(pc.cast());
            if atomic
                .compare_exchange(word_at_pc as u64, new_inst, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                lose(b"alloc profiler failed to rewrite instruction\0");
            }
            if index != 2 {
                record_pc(pc.cast(), index, false);
            }
        }
        libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(crate::alloc::alloc_profiler_lock));
    }
}

/// `allocation_tracker_sized`.
///
/// # Safety
///
/// SP is a pointer into a call frame.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allocation_tracker_sized(sp: *mut usize) {
    debug_assert!(!sp.is_null(), "stack pointer must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let mut pc: *mut usize = core::ptr::null_mut();
        let mut word_at_pc: usize = 0;
        if instrumentp(sp, &mut pc, &mut word_at_pc) {
            let index = claim_index(2);
            let word_after_pc = *pc.add(1);
            let pair = (word_at_pc as u64 >> 56) as u32;
            let base_reg = pair & 0xf;
            let size_reg = pair >> 4;
            let disp = index as u64 * 8;
            let new_inst1 = 0xF0u64
                | (((0x48 | (base_reg >> 3)) as u64) << 8)
                | (0xFF << 16)
                | (((0x80 + (base_reg & 7)) as u64) << 24)
                | (disp << 32);
            let prefix = 0x48 | ((size_reg >> 3) << 2) | (base_reg >> 3);
            let modrm = 0x80 | ((size_reg & 7) << 3) | (base_reg & 7);
            let disp = (1 + index) as u64 * 8;
            let new_inst2 = 0xF0u64
                | ((prefix as u64) << 8)
                | (0x01 << 16)
                | ((modrm as u64) << 24)
                | (disp << 32);
            let atomic = AtomicU64::from_ptr(pc.add(1).cast());
            if atomic
                .compare_exchange(
                    word_after_pc as u64,
                    new_inst2,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_err()
                || AtomicU64::from_ptr(pc.cast())
                    .compare_exchange(
                        word_at_pc as u64,
                        new_inst1,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    )
                    .is_err()
            {
                lose(b"alloc profiler failed to rewrite instructions\0");
            }
            if index != 0 {
                record_pc(pc.cast(), index, true);
            }
        }
        libc::pthread_mutex_unlock(core::ptr::addr_of_mut!(crate::alloc::alloc_profiler_lock));
    }
}

/// `call_into_lisp`.
///
/// # Safety
///
/// FUN/ARGS/NARGS are a Lisp function call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn call_into_lisp(
    fun: Lispobj,
    args: *mut Lispobj,
    nargs: c_int,
) -> Lispobj {
    debug_assert_ne!(fun, 0, "function must be non-null");
    debug_assert!(nargs >= 0, "argument count must be non-negative");
    debug_assert!(nargs == 0 || !args.is_null(), "argument vector must be non-null");

    // SAFETY: per the contract.
    unsafe { call_into_lisp_(fun, args, nargs, sb_current_thread()) }
}

/// `call_into_lisp_first_time`.
///
/// # Safety
///
/// FUN/ARGS/NARGS are the initial function call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn call_into_lisp_first_time(
    fun: Lispobj,
    args: *mut Lispobj,
    nargs: c_int,
) -> Lispobj {
    debug_assert_ne!(fun, 0, "function must be non-null");
    debug_assert!(nargs >= 0, "argument count must be non-negative");
    debug_assert!(nargs == 0 || !args.is_null(), "argument vector must be non-null");

    // SAFETY: per the contract.
    unsafe { call_into_lisp_first_time_(fun, args, nargs, sb_current_thread()) }
}

/// `coreparse_alloc_space`.
///
/// # Safety
///
/// Called by the core loader for a space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn coreparse_alloc_space(
    space_id: c_int,
    attr: c_int,
    addr: *mut c_void,
    size: usize,
) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        if size == 0 {
            return addr;
        }
        let mut extra_below: isize = 0;
        let mut extra_above: isize = 0;
        if crate::coreparse::lisp_code_in_elf() == 0 {
            if space_id == IMMOBILE_TEXT_CORE_SPACE_ID as c_int {
                extra_below =
                    (LISP_LINKAGE_SPACE_SIZE + ALIEN_LINKAGE_SPACE_SIZE) as isize;
            }
        } else if space_id == STATIC_CORE_SPACE_ID as c_int {
            extra_below = ALIEN_LINKAGE_SPACE_SIZE as isize;
        }
        if space_id == STATIC_CORE_SPACE_ID as c_int {
            let page = crate::os_common::os_reported_page_size as usize;
            let cards = 1 + gc_card_table_mask;
            extra_above = ((cards + page - 1) & !(page - 1)) as isize;
        }

        let mut addr = addr as usize;
        addr = addr.wrapping_sub(extra_below as usize);
        let total = size
            .wrapping_add(extra_below as usize)
            .wrapping_add(extra_above as usize);
        let result = os_alloc_gc_space(space_id, attr, addr as *mut u8, total);
        if result.is_null() {
            lose(b"Can't allocate space\0");
        }
        let mut result_addr = result as usize;
        if extra_below != 0 {
            if extra_below > ALIEN_LINKAGE_SPACE_SIZE as isize {
                crate::coreparse::linkage_space = result as *mut Lispobj;
            }
            result_addr = result_addr.wrapping_add(extra_below as usize);
            crate::globals::ALIEN_LINKAGE_SPACE_START =
                result_addr.wrapping_sub(ALIEN_LINKAGE_SPACE_SIZE);
        }
        result_addr as *mut c_void
    }
}

/// `futex_wait_allowing_gc`.
///
/// # Safety
///
/// LOCK_WORD must point at a lock word; called in pseudo-atomic.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn futex_wait_allowing_gc(
    lock_word: *mut c_int,
    oldval: c_int,
) -> c_int {
    debug_assert!(!lock_word.is_null(), "lock word must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let th = sb_current_thread();
        let bits = (th as *mut u8).add(OFFSET_THREAD__PSEUDO_ATOMIC_BITS);
        gc_assert(
            (*bits.cast::<Lispobj>() & !1) == th as Lispobj,
            b"GC invariant lost: futex pseudo-atomic\0",
        );
        let atomic = AtomicUsize::from_ptr(bits.cast());
        let old = atomic.fetch_xor(th as usize, Ordering::SeqCst);
        let new = old ^ th as usize;
        if new == 0 {
            let result = crate::linux_os::futex_wait(lock_word, oldval, -1, 0);
            bits.cast::<Lispobj>().write(th as Lispobj);
            return result;
        }
        core::arch::asm!("ud2");
        let result = crate::linux_os::futex_wait(lock_word, oldval, -1, 0);
        bits.cast::<Lispobj>().write(th as Lispobj);
        result
    }
}

/// `code_text_start`.
///
/// # Safety
///
/// CODE must point at a code object.
unsafe fn code_text_start(code: *const c_void) -> *const u8 {
    // SAFETY: per the contract.
    unsafe {
        let boxed = (code as *const u8)
            .add(OFFSET_CODE__BOXED_SIZE)
            .cast::<Lispobj>()
            .read_unaligned()
            & 0xFFFF_FFFF;
        (code as *const u8).add(boxed)
    }
}

/// `vector_len` of a native vector.
///
/// # Safety
///
/// V must point at a vector.
unsafe fn vector_len(v: *const c_void) -> isize {
    // SAFETY: per the contract.
    unsafe {
        ((v as *const u8).add(OFFSET_VECTOR__LENGTH_).cast::<Lispobj>().read() as isize)
            >> N_FIXNUM_TAG_BITS
    }
}

/// `handle_tls_deref_trap`.
///
/// # Safety
///
/// CONTEXT is a live signal context, ADDR the fault address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn handle_tls_deref_trap(
    context: *mut c_void,
    addr: *mut c_void,
) -> c_int {
    debug_assert!(!context.is_null(), "signal context must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let mut pc = crate::os_common::os_context_pc(context) as *mut u8;
        if !(addr.is_null() && crate::os_common::gc_managed_heap_space_p(pc as usize)) {
            return 0;
        }

        let variant = if *pc == 0x48 || *pc == 0x4D
            && *pc.add(1) == 0x8B
            && (*pc.add(2) & 0o300) == 0o100
            && *pc.add(3) == 1
        {
            1 // MOV
        } else if *pc == 0x80
            && (*pc.add(1) & 0o370) == 0o170
            && *pc.add(2) == 1
            && *pc.add(3) == UNBOUND_MARKER_WIDETAG as u8
        {
            2
        } else if *pc == 0x41
            && *pc.add(1) == 0x80
            && (*pc.add(2) & 0o370) == 0o170
            && *pc.add(3) == 1
            && *pc.add(4) == UNBOUND_MARKER_WIDETAG as u8
        {
            3
        } else {
            return 0;
        };

        let code = component_ptr_from_pc(pc as *mut c_char) as *const c_void;
        if code.is_null() {
            return 0;
        }
        let cdi = native_pointer(
            (code as *const u8)
                .add(OFFSET_CODE__DEBUG_INFO)
                .cast::<Lispobj>()
                .read_unaligned(),
        ) as *const c_void;
        let eh_locs = (cdi as *const u8)
            .add(OFFSET_COMPILED_DEBUG_INFO__EH_LOCS)
            .cast::<Lispobj>()
            .read();
        if eh_locs == nil() {
            return 0;
        }
        let eh_vec = (eh_locs - OTHER_POINTER_LOWTAG as Lispobj) as *const c_void;
        let data = (eh_vec as *const u8)
            .add(OFFSET_VECTOR__DATA)
            .cast::<u32>();
        let pc_offset = (pc as usize).wrapping_sub(code_text_start(code) as usize) as u32;
        let n = vector_len(eh_vec) as c_int;
        let i = crate::search::bsearch_greatereql_uint32(pc_offset, data, n);
        if i < 0 || *data.add(i as usize) != pc_offset {
            return 0;
        }

        let disp = match variant {
            1..=3 => {
                pc = pc.sub(7);
                (pc.add(3) as *const i32).read_unaligned()
            }
            _ => return 0,
        };
        let logical_index = (disp >> (1 + WORD_SHIFT)) as usize;
        let symbol = *crate::coreparse::tlsindex_to_symbol_map.add(logical_index);
        gc_assert(
            symbol != !0,
            b"GC invariant lost: tls symbol map entry\0",
        );
        let th = sb_current_thread();
        let pcell = (disp as isize + th as isize) as *mut Lispobj;
        let value = *pcell.add(1);
        if value != !0 {
            lose(b"TLS should not trap on thread-locally bound symbol\0");
        }
        *pcell = symbol;
        crate::os_common::set_os_context_pc(context, pc as usize);
        1
    }
}

/// `gcbarrier_patch_code`.
///
/// # Safety
///
/// WHERE must be writable code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gcbarrier_patch_code(where_: *mut c_void, nbits: c_int) {
    // SAFETY: per the contract.
    unsafe {
        (where_ as *mut u32).write_unaligned((1u32 << nbits) - 1);
    }
}
