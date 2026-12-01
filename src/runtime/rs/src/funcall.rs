//! Port of funcall.c: the bridge from C into Lisp.
//!
//! C knows nothing about the calling convention call_into_lisp expects,
//! so each entry point copies its arguments into an array and hands that
//! over.  Where the array lives depends on the platform: on builds whose
//! control stack is the C stack (`:c-stack-is-control-stack`, which
//! includes this x86-64 one) the arguments are simply local variables,
//! and on the others they are pushed onto the Lisp control stack that
//! the current thread's control_stack_pointer points into.
//!
//! These are hot: gc-common.c reaches SUB-GC and POST-GC through
//! funcall1 and funcall0, so every collection runs through here.
//!
//! Not ported: the non-threaded, non-x86-64 callback trampoline, which
//! needs the static-symbol linkage machinery.  Those builds keep the C
//! file (see functional GNUmakefile's RUST_PORTED_SRC), and this module
//! is compiled only for the configurations that no longer need it.

#![cfg(any(lisp_feature_sb_thread, lisp_feature_x86_64))]

use core::ffi::c_int;

use crate::support::Lispobj;

// call_into_lisp is assembly with its own idea of the C calling
// convention: on x86-64 it is declared sysv_abi, so that it agrees with
// the System V one even where the platform's default differs.
// On Linux the C's sysv_abi is just the C ABI, and the Rust definition in
// x86_64_arch.rs is extern "C"; declaring this one sysv64 made ThinLTO treat
// the call as unreachable when it was inlined into new_thread_trampoline.
#[cfg(all(lisp_feature_x86_64, lisp_feature_linux))]
unsafe extern "C" {
    fn call_into_lisp(function: Lispobj, args: *mut Lispobj, nargs: c_int) -> Lispobj;
}

#[cfg(all(lisp_feature_x86_64, not(lisp_feature_linux)))]
unsafe extern "sysv64" {
    fn call_into_lisp(function: Lispobj, args: *mut Lispobj, nargs: c_int) -> Lispobj;
}

#[cfg(not(lisp_feature_x86_64))]
unsafe extern "C" {
    fn call_into_lisp(function: Lispobj, args: *mut Lispobj, nargs: c_int) -> Lispobj;
}

// Where the arguments go: on builds whose control stack is the C stack
// (`:c-stack-is-control-stack`, as on x86-64 and arm64) they are simply
// an array of locals, and otherwise they are pushed onto the Lisp
// control stack that this thread's control_stack_pointer points into.
// This mirrors funcall.c's #if, and both paths are compiled either way,
// so the one that this platform does not use is still type-checked.
const ARGS_ON_C_STACK: bool = cfg!(any(
    lisp_feature_c_stack_is_control_stack,
    lisp_feature_arm64,
    lisp_feature_arm
));

unsafe extern "C" {
    // globals.c: this thread, a TLS read that stays in C.  Only the
    // control-stack path below wants it.  (An opaque struct thread*,
    // declared as parse.rs does.)
    fn sb_current_thread() -> *mut core::ffi::c_void;
}

/// Call FUNCTION with the first NARGS of ARGS.
///
/// # Safety
///
/// FUNCTION must be a callable Lisp function and NARGS <= ARGS's length.
#[inline]
unsafe fn call_with_args(function: Lispobj, args: &mut [Lispobj; 3], nargs: usize) -> Lispobj {
    debug_assert!(nargs <= args.len(), "funcall takes at most three arguments");
    if ARGS_ON_C_STACK {
        // SAFETY: the caller provides a function and NARGS arguments,
        // which is what call_into_lisp takes.
        unsafe { call_into_lisp(function, args.as_mut_ptr(), nargs as c_int) }
    } else {
        // SAFETY: the current thread's control stack pointer is a valid
        // pointer into its control stack, with room for three arguments
        // (call_into_lisp unbalances it by exactly NARGS).
        // SAFETY: per the enclosing function's contract.
        unsafe {
            let thread = sb_current_thread().cast::<u8>();
            let stack_pointer = thread
                .add(crate::offsets::OFFSET_THREAD__CONTROL_STACK_POINTER)
                .cast::<*mut Lispobj>();
            let lisp_args = *stack_pointer;
            *stack_pointer = lisp_args.add(nargs);
            for (index, &arg) in args.iter().take(nargs).enumerate() {
                *lisp_args.add(index) = arg;
            }
            call_into_lisp(function, lisp_args, nargs as c_int)
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn funcall0(function: Lispobj) -> Lispobj {
    // No arguments are read, so the array is only there to keep the
    // signature uniform.
    // SAFETY: FUNCTION is callable, and nothing is read from the array.
    unsafe { call_with_args(function, &mut [0; 3], 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn funcall1(function: Lispobj, arg0: Lispobj) -> Lispobj {
    // SAFETY: as for funcall0.
    unsafe { call_with_args(function, &mut [arg0, 0, 0], 1) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn funcall2(function: Lispobj, arg0: Lispobj, arg1: Lispobj) -> Lispobj {
    // SAFETY: as for funcall0.
    unsafe { call_with_args(function, &mut [arg0, arg1, 0], 2) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn funcall3(
    function: Lispobj,
    arg0: Lispobj,
    arg1: Lispobj,
    arg2: Lispobj,
) -> Lispobj {
    // SAFETY: as for funcall0.
    unsafe { call_with_args(function, &mut [arg0, arg1, arg2], 3) }
}
