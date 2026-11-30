//! Port of vars.c: the table of `$name` variables.
//!
//! The monitor and the printer give each object they print a label that
//! can be used to refer to it again, and this is the two-way index for
//! those labels: one hash chain keyed by name, one keyed by the object's
//! address, and a linked list threaded through both.  A variable is a
//! monitor convenience, so the table is small, unshared state; the C code
//! read and wrote it without any locking and this does the same.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr;

use crate::support::{Lispobj, format_int};

const NAME_BUCKETS: usize = 31;
const OBJ_BUCKETS: usize = 31;

/// One variable: what `$name` refers to.
#[repr(C)]
pub(crate) struct Var {
    obj: Lispobj,
    /// Called to refresh OBJ before it is read, if the variable tracks
    /// something (nothing does at present; the C code kept the hook).
    update_fn: Option<unsafe extern "C" fn(*mut Var) -> Lispobj>,
    /// The name, a NUL-terminated copy owned by this variable.
    name: *mut c_char,
    clock: isize,
    /// Whether OBJ is indexed in the object table, which happens for the
    /// first variable defined for an object.
    map_back: bool,
    /// Whether the variable survives flush_vars.
    permanent: bool,
    /// Next in the name chain.
    nnext: *mut Var,
    /// Next in the object chain.
    onext: *mut Var,
}

/// The name table; every variable is in this one.
static mut NAME_HASH: [*mut Var; NAME_BUCKETS] = [ptr::null_mut(); NAME_BUCKETS];
/// The object table; only variables with map_back are in it.
static mut OBJ_HASH: [*mut Var; OBJ_BUCKETS] = [ptr::null_mut(); OBJ_BUCKETS];
/// Numbers the variables that are defined without a name.
static mut TEMP_COUNTER: c_int = 1;

unsafe extern "C" {
    // runtime.h
    fn checked_malloc(size: usize) -> *mut c_void;
}

/// The C code's hash_name(): a shift-xor over the bytes, folded back to
/// 24 bits each round and reduced to the bucket count.
fn hash_name(name: &[u8]) -> usize {
    let mut value: usize = 0;
    for &byte in name {
        if byte == 0 {
            break;
        }
        value = (value << 1) ^ byte as usize;
        // The mask is "1 - (1 << 24)" sign-extended, as C computes it:
        // it keeps bit 0 and clears bits 1 to 23.
        value = (value & 1usize.wrapping_sub(1 << 24)) ^ (value >> 24);
    }
    value % NAME_BUCKETS
}

/// The bucket an object's address hashes to.
fn hash_obj(obj: Lispobj) -> usize {
    obj % OBJ_BUCKETS
}

/// The name of VAR, as bytes, for hashing and comparison.
///
/// # Safety
///
/// VAR must be a live variable.
unsafe fn var_name_bytes(var: *const Var) -> &'static [u8] {
    debug_assert!(
        // SAFETY: per the enclosing function's contract.
        unsafe { !(*var).name.is_null() },
        "a variable always has a name"
    );
    // SAFETY: per the contract; the name is NUL-terminated by make_var.
    unsafe { CStr::from_ptr((*var).name) }.to_bytes()
}

/// find_by_name(): the variable called NAME, if any.
///
/// # Safety
///
/// The table must not be modified during the walk.
unsafe fn find_by_name(name: &[u8]) -> *mut Var {
    // SAFETY: the table is our own state.
    unsafe {
        let mut var = NAME_HASH[hash_name(name)];
        while !var.is_null() {
            if var_name_bytes(var) == name {
                return var;
            }
            var = (*var).nnext;
        }
    }
    ptr::null_mut()
}

/// find_by_obj(): the variable defined for OBJ, if any.
///
/// # Safety
///
/// As for find_by_name.
unsafe fn find_by_obj(obj: Lispobj) -> *mut Var {
    // SAFETY: the table is our own state.
    unsafe {
        let mut var = OBJ_HASH[hash_obj(obj)];
        while !var.is_null() {
            if (*var).obj == obj {
                return var;
            }
            var = (*var).onext;
        }
    }
    ptr::null_mut()
}

/// flush_vars(): forget every variable that is not permanent, and number
/// the ones defined from here on from 1 again.
#[unsafe(no_mangle)]
pub extern "C" fn flush_vars() {
    // SAFETY: the table and every variable in it are this module's; the
    // monitor does not run commands concurrently with itself.
    unsafe {
        // Every variable is in the name table, so freeing those frees the
        // object table too.
        let mut permanent: *mut Var = ptr::null_mut();
        // Raw pointer arithmetic over the buckets: a mutable static
        // cannot be borrowed, and each head is replaced below.
        let buckets = ptr::addr_of_mut!(NAME_HASH).cast::<*mut Var>();
        for offset in 0..NAME_BUCKETS {
            let mut var = *buckets.add(offset);
            while !var.is_null() {
                let next = (*var).nnext;
                if (*var).permanent {
                    (*var).nnext = permanent;
                    permanent = var;
                } else {
                    libc::free((*var).name.cast());
                    libc::free(var.cast());
                }
                var = next;
            }
        }
        // memset: every bucket is empty again.  (One array of nulls each,
        // written through a raw pointer because a mutable static cannot be
        // borrowed.)
        ptr::write_bytes(ptr::addr_of_mut!(NAME_HASH), 0, 1);
        ptr::write_bytes(ptr::addr_of_mut!(OBJ_HASH), 0, 1);
        TEMP_COUNTER = 1;
        // The survivors are in a list of their own now; index them again.
        while !permanent.is_null() {
            let var = permanent;
            permanent = (*var).nnext;
            let index = hash_name(var_name_bytes(var));
            (*var).nnext = NAME_HASH[index];
            NAME_HASH[index] = var;
            if (*var).map_back {
                let index = hash_obj((*var).obj);
                (*var).onext = OBJ_HASH[index];
                OBJ_HASH[index] = var;
            }
        }
    }
}

/// lookup_by_name(): the variable called NAME, or null.
///
/// # Safety
///
/// NAME must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lookup_by_name(name: *mut c_char) -> *mut Var {
    debug_assert!(!name.is_null(), "name must be non-null");
    // SAFETY: a NUL-terminated string, per the contract.
    let name = unsafe { CStr::from_ptr(name) }.to_bytes();
    // SAFETY: no variable is added or removed during the walk.
    unsafe { find_by_name(name) }
}

/// lookup_by_obj(): the variable defined for the object at OBJ.
///
/// # Safety
///
/// As for lookup_by_name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lookup_by_obj(obj: Lispobj) -> *mut Var {
    // SAFETY: no variable is added or removed during the walk.
    unsafe { find_by_obj(obj) }
}

/// make_var(): allocate a variable, keeping a copy of NAME (or naming it
/// after a counter if NAME is null), and put it in the name table.
///
/// # Safety
///
/// NAME must be null or a NUL-terminated string.
unsafe fn make_var(name: *mut c_char, permanent: bool) -> *mut Var {
    // A generated name is at most "-2147483648" plus a NUL.
    let mut number = [0u8; 12];
    // SAFETY: NAME is null or a NUL-terminated string, per the contract.
    let name: &[u8] = unsafe {
        if name.is_null() {
            let counter = TEMP_COUNTER;
            TEMP_COUNTER += 1;
            format_int(counter, &mut number)
        } else {
            CStr::from_ptr(name).to_bytes()
        }
    };
    // SAFETY: the allocations are the sizes asked for; CHECKED_MALLOC
    // reports failure itself.
    unsafe {
        let var = checked_malloc(core::mem::size_of::<Var>()).cast::<Var>();
        let copy = checked_malloc(name.len() + 1).cast::<c_char>();
        ptr::copy_nonoverlapping(name.as_ptr().cast::<c_char>(), copy, name.len());
        *copy.add(name.len()) = 0;
        (*var).name = copy;
        (*var).clock = 0;
        (*var).permanent = permanent;
        (*var).map_back = false;
        let index = hash_name(name);
        (*var).nnext = NAME_HASH[index];
        NAME_HASH[index] = var;
        var
    }
}

/// define_var(): make NAME refer to OBJ.  A null name asks for the next
/// generated one.
///
/// # Safety
///
/// NAME must be null or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn define_var(name: *mut c_char, obj: Lispobj, permanent: bool) -> *mut Var {
    // SAFETY: per the contract.
    let var = unsafe { make_var(name, permanent) };
    // SAFETY: VAR was just allocated; the object table gets it only if
    // this object has no variable yet, so that a lookup by object names
    // the first variable defined for it.
    // SAFETY: per the enclosing function's contract.
    unsafe {
        (*var).obj = obj;
        (*var).update_fn = None;
        if find_by_obj(obj).is_null() {
            (*var).map_back = true;
            let index = hash_obj(obj);
            (*var).onext = OBJ_HASH[index];
            OBJ_HASH[index] = var;
        }
    }
    var
}

/// var_name(): the variable's name, as a C string.
///
/// # Safety
///
/// VAR must be a live variable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn var_name(var: *mut Var) -> *mut c_char {
    debug_assert!(!var.is_null(), "var must be non-null");
    // SAFETY: per the contract.
    unsafe { (*var).name }
}

/// var_value(): the object the variable refers to.
///
/// # Safety
///
/// VAR must be a live variable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn var_value(var: *mut Var) -> Lispobj {
    debug_assert!(!var.is_null(), "var must be non-null");
    // SAFETY: per the contract.
    unsafe {
        if let Some(update_fn) = (*var).update_fn {
            (*var).obj = update_fn(var);
        }
        (*var).obj
    }
}

/// var_clock(): the variable's clock, which the printer compares against
/// the object's age to decide whether the label is still current.
///
/// # Safety
///
/// VAR must be a live variable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn var_clock(var: *mut Var) -> isize {
    debug_assert!(!var.is_null(), "var must be non-null");
    // SAFETY: per the contract.
    unsafe { (*var).clock }
}

/// var_setclock(): record that the variable's label is current.
///
/// # Safety
///
/// VAR must be a live variable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn var_setclock(var: *mut Var, value: isize) {
    debug_assert!(!var.is_null(), "var must be non-null");
    // SAFETY: per the contract.
    unsafe { (*var).clock = value };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_hash_mask_is_the_c_expression() {
        // "1 - (1 << 24)" is an int in C; converting it to the unsigned
        // word sign-extends it, so the mask keeps bit 0 and bits 24 and
        // up.  (Getting this wrong would change nothing that the outside
        // world can see, since the same function both fills and searches
        // the table, but it is the one subtle line in the file.)
        assert_eq!(1usize.wrapping_sub(1 << 24), 0xFFFF_FFFF_FF00_0001);
    }

    #[test]
    fn buckets_are_in_range() {
        for name in [&b""[..], b"a", b"pi/var", b"a-considerably-longer-name"] {
            assert!(hash_name(name) < NAME_BUCKETS);
        }
        assert!(hash_obj(0) < OBJ_BUCKETS);
    }
}
