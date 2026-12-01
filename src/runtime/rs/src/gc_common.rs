//! gc-common.c: the first ported group, the permgen remembered set and the
//! linkage-cell sweep.  The rest of the collector stays in
//! gc-common-remainder.c until its groups are ported.

#![cfg(all(
    lisp_feature_linux,
    lisp_feature_x86_64,
    lisp_feature_sb_thread,
    lisp_feature_generational,
    lisp_feature_immobile_space,
    lisp_feature_relocatable_static_space,
    not(lisp_feature_sb_safepoint),
    not(lisp_feature_mark_region_gc)
))]

use core::ffi::{c_int, c_void};

use crate::offsets::{LINKAGE_NAME_MAP_VALUE_OFFSET, OFFSET_VECTOR__DATA, OFFSET_VECTOR__LENGTH_};
use crate::genesis::N_FIXNUM_TAG_BITS;
use crate::support::{Lispobj, N_WORD_BYTES, fixnum_value, lose, native_pointer, nil};

const REMSET_GLOBAL_MAX: usize = 20000;

#[unsafe(no_mangle)]
pub static mut permgen_remset: [Lispobj; REMSET_GLOBAL_MAX] = [0; REMSET_GLOBAL_MAX];
#[unsafe(no_mangle)]
pub static mut permgen_remset_count: c_int = 0;
#[unsafe(no_mangle)]
pub static mut remset_transfer_list: Lispobj = 0;

unsafe fn remset_append1(x: Lispobj) {
    // SAFETY: the remset is a fixed global array.
    unsafe {
        let n = permgen_remset_count as usize;
        if n == REMSET_GLOBAL_MAX {
            lose(b"global remset overflow\0");
        }
        permgen_remset[n] = x;
        permgen_remset_count += 1;
    }
}

/// `remset_union`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn remset_union(mut remset: Lispobj) {
    // SAFETY: REMSET is 0 or a chain of vectors.
    unsafe {
        while remset != 0 {
            let v = native_pointer(remset);
            let data = v.add(OFFSET_VECTOR__DATA);
            let count = fixnum_value(data.cast::<Lispobj>().read_unaligned());
            let mut i = 0isize;
            while i < count {
                let x = data
                    .add((i as usize + 2) * N_WORD_BYTES)
                    .cast::<Lispobj>()
                    .read_unaligned();
                remset_append1(x);
                i += 1;
            }
            remset = data
                .add(N_WORD_BYTES)
                .cast::<Lispobj>()
                .read_unaligned();
        }
    }
}

/// `remember_all_permgen`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn remember_all_permgen() {
    // SAFETY: plain globals and the fixed remset.
    unsafe {
        crate::globals::permgen_bounds[1] = crate::globals::permgen_bounds[0];
        core::ptr::write_bytes(
            core::ptr::addr_of_mut!(permgen_remset).cast::<Lispobj>(),
            0,
            permgen_remset_count as usize,
        );
        permgen_remset_count = 0;
    }
}

/// `illegal_linkage_space_call`.
#[unsafe(no_mangle)]
pub extern "C" fn illegal_linkage_space_call() {
    lose(b"jumped via obsolete linkage entry\0")
}

/// `sweep_linkage_space`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sweep_linkage_space() {
    // SAFETY: the name map and linkage space are live.
    unsafe {
        let map = *((crate::globals::STATIC_SPACE_START + LINKAGE_NAME_MAP_VALUE_OFFSET)
            as *const Lispobj);
        if map == 0 {
            return;
        }
        let outer = native_pointer(map);
        let outer_len =
            (outer.add(OFFSET_VECTOR__LENGTH_).cast::<Lispobj>().read_unaligned() as isize)
                >> N_FIXNUM_TAG_BITS;
        let mut linkage_index = 0usize;
        let mut index1 = 0isize;
        while index1 < outer_len {
            let v = outer
                .add(OFFSET_VECTOR__DATA + index1 as usize * N_WORD_BYTES)
                .cast::<Lispobj>()
                .read_unaligned();
            if v == 0 {
                break;
            }
            let inner = native_pointer(v);
            let limit =
                (inner.add(OFFSET_VECTOR__LENGTH_).cast::<Lispobj>().read_unaligned() as isize)
                    >> N_FIXNUM_TAG_BITS;
            let mut index2 = 0isize;
            while index2 < limit {
                let name = inner
                    .add(OFFSET_VECTOR__DATA + index2 as usize * N_WORD_BYTES)
                    .cast::<Lispobj>()
                    .read_unaligned();
                let space = crate::coreparse::linkage_space;
                if !space.is_null()
                    && name == nil()
                    && *space.add(linkage_index) != 0
                {
                    *space.add(linkage_index) =
                        illegal_linkage_space_call as *const c_void as Lispobj;
                }
                linkage_index += 1;
                index2 += 1;
            }
            index1 += 1;
        }
    }
}
