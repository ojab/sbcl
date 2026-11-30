//! Port of dynbind.c: dynamic binding of special variables from C.
//!
//! Only the sb-thread variant is ported.  It needs no symbol layout:
//! for a threaded build the "symbol" stored on the binding stack is a
//! thread-local storage index, and the value cell is simply that index
//! added to the thread pointer (see value_address in the C file).
//!
//! Everything here works on the binding stack, which is a per-thread
//! array of `struct binding`.  The offsets come from rs-offsets.c via
//! build.rs, so the layout knowledge is generated, not duplicated.

use core::ffi::{c_uint, c_void};

use crate::genesis::UNBOUND_MARKER_WIDETAG;
use crate::offsets::{
    OFFSET_BINDING__SYMBOL, OFFSET_BINDING__VALUE, OFFSET_THREAD__BINDING_STACK_POINTER,
    OFFSET_THREAD__BINDING_STACK_START, SIZEOF_BINDING,
};

type Lispobj = usize;

/// Base of the current thread's binding stack.
///
/// # Safety
///
/// TH must be a live struct thread.
#[inline]
unsafe fn binding_stack_pointer(th: *mut u8) -> *mut u8 {
    // SAFETY: TH points at a struct thread; the offset is generated.
    unsafe { *th.add(OFFSET_THREAD__BINDING_STACK_POINTER).cast::<*mut u8>() }
}

#[inline]
/// # Safety
///
/// TH must be a live thread, and P a valid binding stack pointer for it.
unsafe fn set_binding_stack_pointer(th: *mut u8, p: *mut u8) {
    // SAFETY: as above.
    unsafe { *th.add(OFFSET_THREAD__BINDING_STACK_POINTER).cast::<*mut u8>() = p };
}

/// The bottom of the binding stack, for bounds assertions.
#[inline]
/// # Safety
///
/// TH must be a live thread.
unsafe fn binding_stack_start(th: *mut u8) -> *mut u8 {
    // SAFETY: as above.
    unsafe { *th.add(OFFSET_THREAD__BINDING_STACK_START).cast::<*mut u8>() }
}

/// Read one of a binding's two slots.
///
/// # Safety
///
/// B must point at a struct binding.
#[inline]
unsafe fn binding_slot(b: *mut u8, offset: usize) -> *mut Lispobj {
    // SAFETY: callers pass the offsets OFFSET_BINDING__*.
    unsafe { b.add(offset).cast::<Lispobj>() }
}

/// Check the caller's thread pointer and the resulting stack position.
///
/// # Safety
///
/// TH must be a live thread (it is dereferenced).
#[inline]
unsafe fn check_thread(th: *mut u8) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    // SAFETY: per the enclosing function's contract.
    let bsp = unsafe { binding_stack_pointer(th) };
    debug_assert!(!bsp.is_null(), "binding stack pointer must be non-null");
    debug_assert!(
        // SAFETY: per the enclosing function's contract.
        bsp as usize >= unsafe { binding_stack_start(th) } as usize,
        "binding stack underflow"
    );
}

/// Specially bind SYMBOL to VALUE.  In a threaded build SYMBOL is
/// already a thread-local storage index.
///
/// # Safety
///
/// TH must be the current thread, and SYMBOL a TLS index belonging to
/// it; the binding stack must have room.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bind_tls_cell(symbol: c_uint, value: Lispobj, th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    debug_assert!(
        (symbol as usize).is_multiple_of(core::mem::size_of::<Lispobj>()),
        "tls index must be word-aligned"
    );
    let th = th as *mut u8;
    // SAFETY: TH is the current thread per the contract.
    unsafe {
        check_thread(th);
        let binding = binding_stack_pointer(th);
        set_binding_stack_pointer(th, binding.add(SIZEOF_BINDING));
        *binding_slot(binding, OFFSET_BINDING__SYMBOL) = symbol as Lispobj;
        let cell = th.add(symbol as usize).cast::<Lispobj>();
        *binding_slot(binding, OFFSET_BINDING__VALUE) = *cell;
        *cell = value;
    }
}

/// Undo the most recent binding.
///
/// # Safety
///
/// TH must be the current thread, with at least one binding active.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unbind(th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    let th = th as *mut u8;
    // SAFETY: TH is the current thread per the contract.
    unsafe {
        check_thread(th);
        let binding = binding_stack_pointer(th).sub(SIZEOF_BINDING);
        debug_assert!(
            binding as usize >= binding_stack_start(th) as usize,
            "unbinding an empty binding stack"
        );
        // On sb-thread the saved "symbol" is the tls index.
        let symbol = *binding_slot(binding, OFFSET_BINDING__SYMBOL);
        debug_assert!(
            symbol != 0,
            "unbinding a slot that no bind filled (unbalanced unbind)"
        );
        let cell = th.add(symbol).cast::<Lispobj>();
        *cell = *binding_slot(binding, OFFSET_BINDING__VALUE);
        *binding_slot(binding, OFFSET_BINDING__SYMBOL) = 0;
        *binding_slot(binding, OFFSET_BINDING__VALUE) = 0;
        set_binding_stack_pointer(th, binding);
    }
}

/// Undo every binding down to BSP.
///
/// # Safety
///
/// TH must be the current thread and BSP a binding stack position
/// within it, at or below the current pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unbind_to_here(bsp: *mut Lispobj, th: *mut c_void) {
    debug_assert!(!th.is_null(), "thread must be non-null");
    debug_assert!(!bsp.is_null(), "target binding stack pointer must be non-null");
    let th = th as *mut u8;
    let target = bsp as usize;
    // SAFETY: TH is the current thread per the contract.
    unsafe {
        check_thread(th);
        let start = binding_stack_start(th) as usize;
        debug_assert!(target >= start, "target is below the binding stack");
        let mut binding = binding_stack_pointer(th);
        debug_assert!(
            target <= binding as usize,
            "target is above the current binding stack pointer"
        );
        while target < binding as usize {
            binding = binding.sub(SIZEOF_BINDING);
            let symbol = *binding_slot(binding, OFFSET_BINDING__SYMBOL);
            if symbol != 0 {
                if symbol != UNBOUND_MARKER_WIDETAG as Lispobj {
                    let cell = th.add(symbol).cast::<Lispobj>();
                    *cell = *binding_slot(binding, OFFSET_BINDING__VALUE);
                }
                *binding_slot(binding, OFFSET_BINDING__SYMBOL) = 0;
                *binding_slot(binding, OFFSET_BINDING__VALUE) = 0;
            }
        }
        set_binding_stack_pointer(th, binding);
    }
}
