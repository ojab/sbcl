//! x86-64-linux-os.c: the signal context of the Linux x86-64 build, field
//! by field.
//!
//! Everything here is either an offset into the `ucontext_t` the kernel
//! hands a signal handler (all emitted by rs-offsets.c from the C headers)
//! or the register-number translation between the instruction encoding and
//! glibc's `gregs` order.

#![cfg(all(lisp_feature_linux, lisp_feature_x86_64))]

use core::ffi::{c_char, c_int, c_uint, c_void};
use core::ptr::null_mut;

use crate::offsets::{
    OFFSET_FPSTATE__CWD, OFFSET_FPSTATE__MXCSR, OFFSET_FPSTATE___XMM, OFFSET_UCONTEXT__FPREGS,
    OFFSET_UCONTEXT__GREG0, OFFSET_UCONTEXT__UC_SIGMASK, OFFSET_XSTATE__YMMH, REG_EFL, REG_R10,
    REG_R11, REG_R12, REG_R13, REG_R14, REG_R15, REG_R8, REG_R9, REG_RAX, REG_RBP, REG_RBX,
    REG_RCX, REG_RDI, REG_RDX, REG_RIP, REG_RSI, REG_RSP, SIZEOF_GREG, SIZEOF__XMMREG,
};

unsafe extern "C" {
    fn snprintf(buffer: *mut c_char, size: usize, format: *const c_char, ...) -> c_int;
    fn sigset_tostring(sigset: *const c_void, result: *mut c_char, result_length: c_int);
    /// Declared here rather than taken from libc, which declares the math
    /// functions on some targets only.
    fn acos(x: f64) -> f64;
}

/// `greg_t`.
type Greg = i64;

/// The address of the context's greg number INDEX.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
pub(crate) unsafe fn greg_addr(context: *mut c_void, index: usize) -> *mut Greg {
    // SAFETY: per the contract; the offset comes from the C compiler.
    unsafe {
        (context as *mut u8)
            .add(OFFSET_UCONTEXT__GREG0 + index * SIZEOF_GREG)
            .cast()
    }
}

/// The greg number INDEX of the context.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
unsafe fn greg(context: *mut c_void, index: usize) -> Greg {
    // SAFETY: per the contract.
    unsafe { greg_addr(context, index).read_unaligned() }
}

/// This array is indexed by the encoding of the register in an instruction.
const REGMAP: [usize; 16] = [
    REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI, REG_R8, REG_R9,
    REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15,
];

const GPRNAMES: [&core::ffi::CStr; 16] = [
    c"rax", c"rcx", c"rdx", c"rbx", c"rsp", c"rbp", c"rsi", c"rdi", c"r8", c"r9", c"r10",
    c"r11", c"r12", c"r13", c"r14", c"r15",
];
const FPRNAMES: [&core::ffi::CStr; 16] = [
    c"xmm0", c"xmm1", c"xmm2", c"xmm3", c"xmm4", c"xmm5", c"xmm6", c"xmm7", c"xmm8", c"xmm9",
    c"xmm10", c"xmm11", c"xmm12", c"xmm13", c"xmm14", c"xmm15",
];
const FLAGBITS: [Option<&core::ffi::CStr>; 12] = [
    Some(c"CF"),
    None,
    Some(c"PF"),
    None,
    Some(c"AF"),
    None,
    Some(c"ZF"),
    Some(c"SF"),
    Some(c"TF"),
    Some(c"IF"),
    Some(c"DF"),
    Some(c"OF"),
];

/// The `uc_mcontext.fpregs` pointer of the context.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
unsafe fn fpregs(context: *mut c_void) -> *mut u8 {
    // SAFETY: per the contract.
    unsafe {
        ((context as *const u8).add(OFFSET_UCONTEXT__FPREGS) as *const *mut u8).read_unaligned()
    }
}

/// `arch_os_thread_init` has nothing to do on this platform.
///
/// # Safety
///
/// THREAD must be a thread being initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_os_thread_init(_thread: *mut c_void) -> c_int {
    1
}

/// `arch_os_thread_cleanup` likewise.
///
/// # Safety
///
/// THREAD must be a defunct thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arch_os_thread_cleanup(_thread: *mut c_void) -> c_int {
    1
}

/// `visit_context_registers`: hand every register, in glibc's gregset order,
/// to P.  Even a register Lisp never uses may hold a C pointer into the heap,
/// so all of them are visited.
///
/// # Safety
///
/// CONTEXT must be a live signal context, and P a function of two arguments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn visit_context_registers(
    p: Option<unsafe extern "C" fn(Greg, *mut c_void)>,
    context: *mut c_void,
    arg: *mut c_void,
) {
    debug_assert!(p.is_some(), "visit_context_registers wants a visitor");
    debug_assert!(!context.is_null(), "context must be non-null");
    let Some(p) = p else { return };
    // SAFETY: per the contract.
    unsafe {
        p(greg(context, REG_RIP), arg);
        p(greg(context, REG_R8), arg);
        p(greg(context, REG_R9), arg);
        p(greg(context, REG_R10), arg);
        p(greg(context, REG_R11), arg);
        p(greg(context, REG_R12), arg);
        p(greg(context, REG_R13), arg);
        p(greg(context, REG_R14), arg);
        p(greg(context, REG_R15), arg);
        p(greg(context, REG_RDI), arg);
        p(greg(context, REG_RSI), arg);
        p(greg(context, REG_RBX), arg);
        p(greg(context, REG_RDX), arg);
        p(greg(context, REG_RAX), arg);
        p(greg(context, REG_RCX), arg);
    }
}

/// `sb_dump_mcontext`: the registers and the signal mask of a killed thread,
/// for a post-mortem.  Written with one write() so that threads killed
/// together do not interleave their output.
///
/// # Safety
///
/// CONTEXT must be a live signal context, and REASON a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_dump_mcontext(reason: *mut c_char, context: *mut c_void) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let mut obuf = [0 as c_char; 2048];
        let mut smallbuf = [0 as c_char; 100];
        let flags = greg(context, REG_EFL) as u64;

        // The flag names, space-separated from the second byte on.
        let mut ptr = 0usize;
        for bit in (0..=11).rev() {
            if let Some(name) = FLAGBITS[bit]
                && flags & (1 << bit) != 0
            {
                let n = snprintf(
                    smallbuf.as_mut_ptr().add(ptr),
                    smallbuf.len() - ptr,
                    c" %s".as_ptr(),
                    name.as_ptr(),
                );
                if n > 0 {
                    ptr = (ptr + n as usize).min(smallbuf.len());
                }
            }
        }

        let mut remaining = obuf.len();
        let n = snprintf(
            obuf.as_mut_ptr(),
            remaining,
            c" tid %d CPU state (%s): PC=%lx Flags={%s}\n".as_ptr(),
            crate::linux_os::sb_GetTID(),
            reason,
            greg(context, REG_RIP) as libc::c_ulong,
            smallbuf.as_ptr().add(1),
        );
        let mut ptr = n.max(0) as usize;
        remaining = obuf.len().wrapping_sub(ptr);

        // GPRs.
        for i in 0..2 {
            for j in 0..8 {
                let n = snprintf(
                    obuf.as_mut_ptr().add(ptr),
                    remaining,
                    c" %16s".as_ptr(),
                    GPRNAMES[i * 8 + j].as_ptr(),
                );
                if n > 0 {
                    ptr = (ptr + n as usize).min(obuf.len());
                }
                remaining = obuf.len().wrapping_sub(ptr);
            }
            if remaining != 0 {
                obuf[ptr] = b'\n' as c_char;
                ptr += 1;
                remaining = obuf.len().wrapping_sub(ptr);
            }
            for j in 0..8 {
                let n = snprintf(
                    obuf.as_mut_ptr().add(ptr),
                    remaining,
                    c" %16lX".as_ptr(),
                    greg(context, REGMAP[i * 8 + j]) as libc::c_ulong,
                );
                if n > 0 {
                    ptr = (ptr + n as usize).min(obuf.len());
                }
                remaining = obuf.len().wrapping_sub(ptr);
            }
            if remaining != 0 {
                obuf[ptr] = b'\n' as c_char;
                ptr += 1;
                remaining = obuf.len().wrapping_sub(ptr);
            }
        }

        // FPRs; the element order the C prints is reversed.
        let fp = fpregs(context);
        for i in 0..4 {
            for j in 0..4 {
                let n = snprintf(
                    obuf.as_mut_ptr().add(ptr),
                    remaining,
                    c"  %32s".as_ptr(),
                    FPRNAMES[i * 4 + j].as_ptr(),
                );
                if n > 0 {
                    ptr = (ptr + n as usize).min(obuf.len());
                }
                remaining = obuf.len().wrapping_sub(ptr);
            }
            if remaining != 0 {
                obuf[ptr] = b'\n' as c_char;
                ptr += 1;
                remaining = obuf.len().wrapping_sub(ptr);
            }
            for j in 0..4 {
                let element = fp.add(OFFSET_FPSTATE___XMM + (i * 4 + j) * SIZEOF__XMMREG)
                    as *const u32;
                let n = snprintf(
                    obuf.as_mut_ptr().add(ptr),
                    remaining,
                    c"  %08X%08X%08X%08X".as_ptr(),
                    element.add(3).read(),
                    element.add(2).read(),
                    element.add(1).read(),
                    element.read(),
                );
                if n > 0 {
                    ptr = (ptr + n as usize).min(obuf.len());
                }
                remaining = obuf.len().wrapping_sub(ptr);
            }
            if remaining != 0 {
                obuf[ptr] = b'\n' as c_char;
                ptr += 1;
                remaining = obuf.len().wrapping_sub(ptr);
            }
        }

        sigset_tostring(
            (context as *const u8).add(OFFSET_UCONTEXT__UC_SIGMASK).cast(),
            smallbuf.as_mut_ptr(),
            smallbuf.len() as c_int,
        );
        let n = snprintf(
            obuf.as_mut_ptr().add(ptr),
            remaining,
            c"sigmask=%s\n".as_ptr(),
            smallbuf.as_ptr(),
        );
        if n > 0 {
            ptr = (ptr + n as usize).min(obuf.len());
        }

        libc::write(libc::STDERR_FILENO, obuf.as_ptr().cast(), ptr);
    }
}

/// `os_context_register_addr`: the address of a register, by its instruction
/// encoding, or null.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_context_register_addr(
    context: *mut c_void,
    offset: c_int,
) -> *mut Greg {
    debug_assert!(!context.is_null(), "context must be non-null");
    if (0..16).contains(&offset) {
        // SAFETY: per the contract.
        unsafe { greg_addr(context, REGMAP[offset as usize]) }
    } else {
        null_mut()
    }
}

/// `os_context_sp_addr`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_context_sp_addr(context: *mut c_void) -> *mut Greg {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe { greg_addr(context, REG_RSP) }
}

/// `os_context_fp_addr`.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_context_fp_addr(context: *mut c_void) -> *mut Greg {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe { greg_addr(context, REG_RBP) }
}

/// The mask of bits that differ between the Lisp view of the FP control word
/// and the hardware's, so that the Lisp bits are the ones the machine checks.
const FP_CONTROL_MASK: u32 = 0x3F << 7;

/// `os_context_fp_control`: the FP control word, in Lisp's encoding.
///
/// # Safety
///
/// CONTEXT must be a live signal context with an FP area.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_context_fp_control(context: *mut c_void) -> c_uint {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let csr = (fpregs(context).add(OFFSET_FPSTATE__MXCSR) as *const u32).read_unaligned();
        csr ^ FP_CONTROL_MASK
    }
}

/// `os_context_set_fp_control`.
///
/// # Safety
///
/// As for os_context_fp_control.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_context_set_fp_control(context: *mut c_void, value: c_uint) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        (fpregs(context).add(OFFSET_FPSTATE__MXCSR) as *mut u32)
            .write_unaligned(value ^ FP_CONTROL_MASK);
    }
}

/// `os_context_float_register_addr`.
///
/// # Safety
///
/// CONTEXT must be a live signal context with an FP area.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_context_float_register_addr(
    context: *mut c_void,
    offset: c_int,
) -> *mut Greg {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        fpregs(context).add(OFFSET_FPSTATE___XMM + offset as usize * SIZEOF__XMMREG) as *mut Greg
    }
}

/// `os_context_ymm_register_addr`: the upper half of a YMM register, which
/// lives past the XMM area in the xstate.
///
/// # Safety
///
/// CONTEXT must be a live signal context with an FP area.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_context_ymm_register_addr(
    context: *mut c_void,
    offset: c_int,
) -> *mut Greg {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.  Each YMM upper half is 16 bytes.
    unsafe { fpregs(context).add(OFFSET_XSTATE__YMMH + offset as usize * 16) as *mut Greg }
}

// The xstate feature numbers, from the kernel's x86 FPU ABI.
const XFEATURE_YMM: i32 = 2;
const XFEATURE_KMM: i32 = 5;
const XFEATURE_ZMM: i32 = 6;
const XFEATURE_ZMMHI: i32 = 7;

/// ALIGN_UP, for the xstate offsets.
fn align_up(value: i32, alignment: i32) -> i32 {
    (value + alignment - 1) & !(alignment - 1)
}

/// `_xfeature_offset`: where an extended xstate feature begins, or a
/// negative value when the area does not hold it.
fn xfeature_offset(xcomp_bv: u64, xfeature: i32) -> i32 {
    // Bit 63 of the compaction bitmap says the kernel is in compacted mode.
    if xcomp_bv & (1u64 << 63) == 0 {
        match xfeature {
            XFEATURE_YMM => 576,
            XFEATURE_KMM => 1088,
            XFEATURE_ZMM => 1152,
            XFEATURE_ZMMHI => 2112,
            _ => -1,
        }
    } else {
        // Not currently allocated or tracked.
        if xcomp_bv & (1u64 << xfeature) == 0 {
            return -2;
        }
        // Packed streams start immediately after the 64-byte XSAVE header.
        let mut offset = 512 + 64;
        for i in 2..xfeature {
            if xcomp_bv & (1u64 << i) != 0 {
                if i == XFEATURE_ZMM || i == XFEATURE_ZMMHI {
                    offset = align_up(offset, 64);
                }
                match i {
                    XFEATURE_YMM => offset += 256,  // 16 bytes * 16 registers
                    XFEATURE_KMM => offset += 64,   //  8 bytes * 8  registers
                    XFEATURE_ZMM => offset += 512,  // 32 bytes * 16 registers
                    XFEATURE_ZMMHI => offset += 1024, // 64 bytes * 16 registers
                    _ => {}
                }
            }
        }
        if xfeature == XFEATURE_ZMM || xfeature == XFEATURE_ZMMHI {
            offset = align_up(offset, 64);
        }
        offset
    }
}

/// `os_context_zmm_register_addr`: a ZMM register, wherever the xstate keeps
/// it, or null when it is not saved.
///
/// # Safety
///
/// CONTEXT must be a live signal context, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_context_zmm_register_addr(
    context: *mut c_void,
    reg: c_int,
) -> *mut u32 {
    if context.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        let fp = fpregs(context);
        if fp.is_null() {
            return null_mut();
        }

        // The tracking vector is in the XSAVE header, at offset 520.
        let xcomp_bv = (fp.add(512 + 8) as *const u64).read_unaligned();

        if (0..16).contains(&reg) {
            let offset = xfeature_offset(xcomp_bv, XFEATURE_ZMM);
            if offset < 0 {
                return null_mut();
            }
            return fp.add(offset as usize + reg as usize * 32) as *mut u32;
        } else if (16..32).contains(&reg) {
            let offset = xfeature_offset(xcomp_bv, XFEATURE_ZMMHI);
            if offset < 0 {
                return null_mut();
            }
            return fp.add(offset as usize + (reg as usize - 16) * 64) as *mut u32;
        }
        null_mut()
    }
}

/// `os_context_sigmask_addr`: where the context keeps the signal mask.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_context_sigmask_addr(
    context: *mut c_void,
) -> *mut crate::runtime::SigSet {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe { (context as *mut u8).add(OFFSET_UCONTEXT__UC_SIGMASK).cast() }
}

/// `os_restore_fp_control`: put the context's FP control words back into the
/// FPU, as a signal return would.
///
/// # Safety
///
/// CONTEXT must be a live signal context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_restore_fp_control(context: *mut c_void) {
    debug_assert!(!context.is_null(), "context must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let fp = fpregs(context);
        if !fp.is_null() {
            // Reset the exception flags and restore the control flags on
            // the SSE2 FPU, and the x87 one.
            let temp: u32 = (fp.add(OFFSET_FPSTATE__MXCSR) as *const u32).read_unaligned()
                & !0x3F;
            core::arch::asm!("ldmxcsr [{0}]", in(reg) &temp, options(nostack, readonly));
            core::arch::asm!(
                "fldcw [{0}]",
                in(reg) fp.add(OFFSET_FPSTATE__CWD),
                options(nostack, readonly)
            );
        }
    }
}

/// `os_flush_icache`: x86 has no instruction cache to flush.
///
/// # Safety
///
/// The arguments are unused.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn os_flush_icache(_address: *mut c_void, _length: usize) {}

/// The executable must depend on libm observably, or os_link_runtime() would
/// report a missing foreign symbol for every libm function the core mentions;
/// any one symbol is enough to resolve them all.
/// The anchor's type: an address, which is what the C's `long` holds.
#[repr(transparent)]
pub struct Anchor(*const c_void);
// SAFETY: a constant that is never written; it only records an address.
unsafe impl Sync for Anchor {}

#[unsafe(no_mangle)]
pub static libm_anchor: Anchor = Anchor(acos as *const c_void);
