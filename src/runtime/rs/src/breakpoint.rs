//! breakpoint.c: installing traps, and handing a trapped context to Lisp.
//!
//! What a trap does is the same on every platform: find the code object the
//! program counter is in, turn the counter into an offset into it, and call
//! HANDLE-BREAKPOINT with the two and with the context as an SAP.  What
//! differs is where the code object comes from.  This module is the
//! x86-64-with-linkage-space flavour, where the code object is found by
//! looking the pc up in the code table; the architectures that keep the
//! return address in reg_LRA read the CODE register instead, and they keep
//! the C file.

use core::ffi::{c_char, c_int, c_uint, c_void};

use crate::funcall::{funcall2, funcall3};
use crate::genesis::{
    FUN_POINTER_LOWTAG, HAVE_GC_STW_SIGNAL, LOWTAG_MASK, N_FIXNUM_TAG_BITS, N_WIDETAG_BITS,
    OTHER_POINTER_LOWTAG, SAP_WIDETAG,
};
use crate::offsets::{
    HANDLE_BREAKPOINT_FNAME_INDEX, HANDLE_SINGLE_STEP_TRAP_FNAME_INDEX, OFFSET_CODE__CONSTANTS,
};
use crate::print::{code_text_size, code_text_start};
use crate::runtime::SigSet;
use crate::support::{Lispobj, N_WORD_BYTES, fixnum_value, native_pointer, nil};

unsafe extern "C" {
    fn arch_install_breakpoint(pc: *mut c_void) -> c_uint;
    fn arch_remove_breakpoint(pc: *mut c_void, orig_inst: c_uint);
    fn arch_do_displaced_inst(context: *mut c_void, orig_inst: c_uint);
    fn component_ptr_from_pc(pc: *mut c_char) -> *mut Lispobj;
    fn fake_foreign_function_call(context: *mut c_void);
    fn undo_fake_foreign_function_call(context: *mut c_void);
    fn unblock_gc_stop_signal();
    fn os_context_sigmask_addr(context: *mut c_void) -> *mut SigSet;
    // thread_sigmask is a macro in runtime.h: pthread_sigmask when the build
    // has threads, sigprocmask when it does not.
    #[cfg(lisp_feature_sb_thread)]
    fn pthread_sigmask(how: c_int, set: *const SigSet, old: *mut SigSet) -> c_int;
    #[cfg(not(lisp_feature_sb_thread))]
    fn sigprocmask(how: c_int, set: *const SigSet, old: *mut SigSet) -> c_int;
    static mut linkage_space: *mut Lispobj;
}

/// `thread_sigmask`: the signal-mask call the context's mask is installed
/// with.
///
/// # Safety
///
/// SET, if not null, must point at a signal set.
unsafe fn thread_sigmask(how: c_int, set: *const SigSet, old: *mut SigSet) -> c_int {
    #[cfg(lisp_feature_sb_thread)]
    // SAFETY: per the contract.
    let result = unsafe { pthread_sigmask(how, set, old) };
    #[cfg(not(lisp_feature_sb_thread))]
    // SAFETY: per the contract.
    let result = unsafe { sigprocmask(how, set, old) };
    result
}

/// REAL_LRA_SLOT: the first constant of a fun-end trampoline's code object.
const REAL_LRA_SLOT: usize = 0;

/// SIG_SETMASK, from signal.h.
const SIG_SETMASK: c_int = 2;

/// DX_ALLOC_SAP: a SAP object on the stack, built exactly as the C macro
/// does - header word, pointer, 16-byte alignment - and handed to Lisp as
/// a pointer to itself.
///
/// Lisp may use it only for the duration of the call: the storage is this
/// frame's, and it is gone when the trap handler returns.  The address
/// escapes into a call the compiler cannot see through, so the local is
/// kept in place for as long as the call can reach it.
#[repr(C, align(16))]
struct DxSap {
    header: Lispobj,
    pointer: *mut c_void,
}

impl DxSap {
    fn new(pointer: *mut c_void) -> Self {
        Self {
            header: ((1 << N_WIDETAG_BITS) | SAP_WIDETAG) as Lispobj,
            pointer,
        }
    }

    fn lispobj(&self) -> Lispobj {
        (self as *const Self as Lispobj) | OTHER_POINTER_LOWTAG as Lispobj
    }
}

/// `StaticSymbolFunction(name)`: the function a static symbol's linkage cell
/// holds, tagged as a fun pointer, or 0 when the cell is empty.
///
/// # Safety
///
/// The linkage space must be mapped, which it is once a core is loaded.
pub(crate) unsafe fn static_symbol_function(index: u32) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        if index == 0 {
            return 0;
        }
        let cell = *linkage_space.add(index as usize);
        if cell == 0 {
            0
        } else {
            cell - 2 * N_WORD_BYTES + FUN_POINTER_LOWTAG as Lispobj
        }
    }
}

/// `compute_pc`: where PC_OFFSET bytes into a code object's text is.
///
/// # Safety
///
/// CODE_OBJ must be a code object.
unsafe fn compute_pc(code_obj: Lispobj, pc_offset: c_int) -> *mut c_void {
    debug_assert_eq!(
        code_obj & LOWTAG_MASK as Lispobj,
        OTHER_POINTER_LOWTAG as Lispobj,
        "compute_pc needs a code object"
    );
    // SAFETY: per the contract.
    unsafe { code_text_start(native_pointer(code_obj) as *const Lispobj).offset(pc_offset as isize).cast() }
}

/// The value of the constant C's `codeptr->constants[n]` names.
///
/// # Safety
///
/// CODEPTR must point at a code object.
unsafe fn code_constant(codeptr: *const Lispobj, index: usize) -> Lispobj {
    // SAFETY: per the contract; constants are part of the object.
    unsafe {
        core::ptr::read_unaligned(
            (codeptr as *const u8)
                .add(OFFSET_CODE__CONSTANTS)
                .add(index * N_WORD_BYTES) as *const Lispobj,
        )
    }
}

/// `compute_offset`: PC_OFFSET of the context's pc into CODE, as a fixnum,
/// or 0 when the pc is not in that code object.
///
/// # Safety
///
/// CONTEXT must be a live signal context, and CODE a code object or NIL.
unsafe fn compute_offset(context: *mut c_void, code: Lispobj) -> Lispobj {
    // SAFETY: per the contract.
    unsafe {
        if code != nil() {
            let pc = crate::os_common::os_context_pc(context);
            let codeptr = native_pointer(code) as *const Lispobj;
            let code_start = code_text_start(codeptr) as usize;
            // C assigns the difference to an int and compares that, so a pc
            // far past the code's start wraps negative and is not in it.
            let offset = pc.wrapping_sub(code_start) as u32 as c_int;
            if pc >= code_start && offset < code_text_size(codeptr) as c_int {
                return make_fixnum(offset as isize);
            }
        }
        0
    }
}

/// A fixnum holding VALUE.
fn make_fixnum(value: isize) -> Lispobj {
    (value as Lispobj) << N_FIXNUM_TAG_BITS
}

/// `unblock_gc_stop_signal`, where the build has a stop-for-GC signal: a
/// trap handler may run with it blocked, and a GC that started meanwhile
/// would wait for this thread.  (A safepoint build has no such signal; the
/// C's HAVE_GC_STW_SIGNAL is 0 there.)
///
/// # Safety
///
/// The signal set it unblocks is interrupt.c's own.
unsafe fn unblock_gc_stop_signal_if_any() {
    if HAVE_GC_STW_SIGNAL != 0 {
        // SAFETY: per the contract.
        unsafe { unblock_gc_stop_signal() }
    }
}

/// The mask, and the call to Lisp, that both trap handlers open with: a
/// trapped thread runs with the signals of the context it trapped in, and
/// recursion is allowed because the debugger itself may break.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
unsafe fn allow_recursive_traps(context: *mut c_void) {
    // SAFETY: per the contract; the context owns the signal mask that
    // thread_sigmask is handed.
    unsafe {
        thread_sigmask(
            SIG_SETMASK,
            os_context_sigmask_addr(context),
            core::ptr::null_mut(),
        );
    }
}

/// `breakpoint_install`.
///
/// # Safety
///
/// CODE_OBJ must be a code object, and PC_OFFSET a byte offset into it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn breakpoint_install(code_obj: Lispobj, pc_offset: c_int) -> c_uint {
    // SAFETY: per the contract.
    unsafe { arch_install_breakpoint(compute_pc(code_obj, pc_offset)) }
}

/// `breakpoint_remove`.
///
/// # Safety
///
/// As for breakpoint_install; ORIG_INST must be what install returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn breakpoint_remove(
    code_obj: Lispobj,
    pc_offset: c_int,
    orig_inst: c_uint,
) {
    // SAFETY: per the contract.
    unsafe { arch_remove_breakpoint(compute_pc(code_obj, pc_offset), orig_inst) }
}

/// `breakpoint_do_displaced_inst`.
///
/// # Safety
///
/// CONTEXT must be a live signal context, and ORIG_INST the instruction a
/// displaced breakpoint saved.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn breakpoint_do_displaced_inst(context: *mut c_void, orig_inst: c_uint) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe { arch_do_displaced_inst(context, orig_inst) }
}

/// `find_code`: the code object around the context's pc, tagged, or NIL.
///
/// interr.c calls this too, which is why it keeps its C name and signature.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn find_code(context: *mut c_void) -> Lispobj {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let codeptr = component_ptr_from_pc(crate::os_common::os_context_pc(context) as *mut c_char);
        if codeptr.is_null() {
            nil()
        } else {
            codeptr as Lispobj + OTHER_POINTER_LOWTAG as Lispobj
        }
    }
}

/// `handle_breakpoint`: an int3 trap landed in the code object around the
/// context's pc; hand it to Lisp's debugger.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn handle_breakpoint(context: *mut c_void) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.  The SAP object lives in this frame, which
    // outlives the call that sees it.
    unsafe {
        let context_sap = DxSap::new(context);
        fake_foreign_function_call(context);
        unblock_gc_stop_signal_if_any();
        let code = find_code(context);
        // The thread runs with the trapped context's mask, so a breakpoint
        // here is not blocked: the debugger may break inside the debugger.
        allow_recursive_traps(context);
        funcall3(
            static_symbol_function(HANDLE_BREAKPOINT_FNAME_INDEX as u32),
            compute_offset(context, code),
            code,
            context_sap.lispobj(),
        );
        undo_fake_foreign_function_call(context);
    }
}

/// `handle_fun_end_breakpoint`: a function is returning into a trampoline
/// that trapped, and Lisp is about to see where it would have gone.  The
/// address to resume at is the trampoline's recorded return, which this
/// returns so the arch code can put it in the context's pc.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn handle_fun_end_breakpoint(context: *mut c_void) -> *mut c_void {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.  The SAP object lives in this frame, which
    // outlives the call that sees it.
    unsafe {
        let context_sap = DxSap::new(context);
        fake_foreign_function_call(context);
        unblock_gc_stop_signal_if_any();
        let code = find_code(context);
        let codeptr = native_pointer(code) as *const Lispobj;
        allow_recursive_traps(context);
        funcall3(
            static_symbol_function(HANDLE_BREAKPOINT_FNAME_INDEX as u32),
            compute_offset(context, code),
            code,
            context_sap.lispobj(),
        );
        // Read before undo: the debugger has had its chance to move things.
        let lra = code_constant(codeptr, REAL_LRA_SLOT);
        undo_fake_foreign_function_call(context);
        compute_pc(lra, fixnum_value(code_constant(codeptr, REAL_LRA_SLOT + 1)) as c_int)
    }
}

/// `handle_single_step_trap`: the single stepper's trap.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn handle_single_step_trap(
    context: *mut c_void,
    kind: c_int,
    register_offset: c_int,
) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        fake_foreign_function_call(context);
        thread_sigmask(
            SIG_SETMASK,
            os_context_sigmask_addr(context),
            core::ptr::null_mut(),
        );
        funcall2(
            static_symbol_function(HANDLE_SINGLE_STEP_TRAP_FNAME_INDEX as u32),
            make_fixnum(kind as isize),
            make_fixnum(register_offset as isize),
        );
        undo_fake_foreign_function_call(context);
    }
}
