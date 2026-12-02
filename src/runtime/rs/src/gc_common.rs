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

use core::ffi::{c_char, c_int, c_void};

use crate::offsets::{
    CODE_SLOTS_PER_SIMPLE_FUN, LINKAGE_NAME_MAP_VALUE_OFFSET, OFFSET_CODE__DEBUG_INFO,
    OFFSET_COMPILED_DEBUG_INFO__REST, OFFSET_VECTOR__DATA, OFFSET_VECTOR__LENGTH_,
};
use crate::genesis::N_FIXNUM_TAG_BITS;
use crate::support::{
    Lispobj, N_WORD_BYTES, fixnum_value, header_widetag, lose, native_pointer, nil,
    object_size, widetag_of,
};

const REMSET_GLOBAL_MAX: usize = 20000;

unsafe extern "C" {
    fn search_all_gc_spaces(ptr: *mut c_void) -> *mut Lispobj;
    static widetag_lowtag: [u8; 256];
}

fn is_header(word: Lispobj) -> bool {
    // SAFETY: the table is indexed by a byte.
    (unsafe { widetag_lowtag[word & 0xff] } & 0x80) != 0
}

fn make_lispobj(ptr: *const u8, lowtag: u32) -> Lispobj {
    ptr as Lispobj | lowtag as Lispobj
}

fn functionp(obj: Lispobj) -> bool {
    (obj & 0xf) == crate::genesis::FUN_POINTER_LOWTAG as Lispobj
}

unsafe fn code_total_nwords(code: *const Lispobj) -> usize {
    // SAFETY: CODE is a code header.
    unsafe { *code >> 32 }
}

unsafe fn code_fun_table(code: *const Lispobj) -> *mut u32 {
    // SAFETY: as above.
    unsafe {
        (code as *mut u8)
            .add(code_total_nwords(code) * N_WORD_BYTES - 4)
            .cast()
    }
}

unsafe fn code_text_start(code: *const Lispobj) -> *mut u8 {
    // SAFETY: as above.
    unsafe {
        let boxed = *((code as *const u8).add(crate::offsets::OFFSET_CODE__BOXED_SIZE)
            .cast::<Lispobj>()) & 0xffff_ffff;
        (code as *mut u8).add(boxed)
    }
}

unsafe fn code_n_funs(code: *const Lispobj) -> isize {
    // SAFETY: as above.
    unsafe {
        let total = code_total_nwords(code);
        let trailer = *((code as *const u8).add(total * N_WORD_BYTES - 2).cast::<u16>());
        if trailer == 0 {
            0
        } else {
            ((*code_fun_table(code).cast::<u16>()) >> 5) as isize
        }
    }
}

/// `component_ptr_from_pc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn component_ptr_from_pc(pc: *mut c_char) -> *mut Lispobj {
    // SAFETY: PC is a code address.
    unsafe {
        let object = search_all_gc_spaces(pc.cast());
        if !object.is_null() && widetag_of(object.cast()) == crate::genesis::CODE_HEADER_WIDETAG {
            object
        } else {
            core::ptr::null_mut()
        }
    }
}

/// `simple_fun_name_from_pc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn simple_fun_name_from_pc(
    pc: *mut c_char,
    pfun: *mut *mut Lispobj,
) -> Lispobj {
    // SAFETY: PC is a code address and PFUN optional.
    unsafe {
        let code = component_ptr_from_pc(pc);
        if code.is_null() {
            return 0;
        }
        let insts = code_text_start(code);
        let offsets = code_fun_table(code).sub(1);
        let mut i = code_n_funs(code) - 1;
        while i >= 0 {
            let fun = insts.add(*offsets.sub(i as usize) as usize).cast::<Lispobj>();
            if (fun as *mut c_char) < pc {
                if !pfun.is_null() {
                    *pfun = fun;
                }
                let cdi = native_pointer(*code.add(OFFSET_CODE__DEBUG_INFO / N_WORD_BYTES));
                let fundata = cdi.add(OFFSET_COMPILED_DEBUG_INFO__REST);
                return fundata
                    .add(i as usize * CODE_SLOTS_PER_SIMPLE_FUN * N_WORD_BYTES)
                    .cast::<Lispobj>()
                    .read_unaligned();
            }
            i -= 1;
        }
        0
    }
}

/// `gc_search_space3`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_search_space3(
    pointer: *mut c_void,
    start: *mut Lispobj,
    limit: *mut c_void,
) -> *mut Lispobj {
    // SAFETY: the range is a space.
    unsafe {
        if (pointer as usize) < start as usize || pointer as usize >= limit as usize {
            return core::ptr::null_mut();
        }
        let mut where_ = next_object(start, 0, limit);
        while !where_.is_null() {
            let count = object_size(where_) as usize;
            if (pointer as usize) < where_ as usize + count * N_WORD_BYTES {
                return where_;
            }
            where_ = next_object(where_, count, limit);
        }
        core::ptr::null_mut()
    }
}

fn next_object(previous: *mut Lispobj, size: usize, limit: *mut c_void) -> *mut Lispobj {
    // SAFETY: the range is valid.
    unsafe {
        if previous.add(size) as usize >= limit as usize {
            core::ptr::null_mut()
        } else {
            previous.add(size)
        }
    }
}

/// `simple_fun_index`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn simple_fun_index(code: *mut Lispobj, fun: *mut Lispobj) -> c_int {
    // SAFETY: CODE is a code object.
    unsafe {
        let mut min = 0isize;
        let mut max = code_n_funs(code) - 1;
        let instruction_area = code_text_start(code);
        let offsets = code_fun_table(code).sub(1);
        while min <= max {
            let midpoint = (min + max) >> 1;
            let guess = instruction_area
                .add(*offsets.sub(midpoint as usize) as usize)
                .cast::<Lispobj>();
            if guess == fun {
                return midpoint as c_int;
            }
            if guess > fun {
                max = midpoint - 1;
            } else {
                min = midpoint + 1;
            }
        }
        -1
    }
}

/// `properly_tagged_p_internal`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn properly_tagged_p_internal(
    pointer: Lispobj,
    start_addr: *mut Lispobj,
) -> c_int {
    // SAFETY: START_ADDR is an object start.
    unsafe {
        let word = *start_addr;
        if !is_header(word) {
            return (make_lispobj(start_addr.cast(), crate::genesis::LIST_POINTER_LOWTAG)
                == pointer) as c_int;
        }
        let widetag = header_widetag(word);
        let lowtag = (widetag_lowtag[widetag as usize] & 0xf) as u32;
        if lowtag != 0 && make_lispobj(start_addr.cast(), lowtag) == pointer {
            return 1;
        }
        if widetag == crate::genesis::CODE_HEADER_WIDETAG
            && *start_addr.add(crate::offsets::OFFSET_CODE__DEBUG_INFO / N_WORD_BYTES) != 0
            && functionp(pointer)
        {
            let potential_fun =
                (pointer - crate::genesis::FUN_POINTER_LOWTAG as Lispobj) as *mut Lispobj;
            if widetag_of(potential_fun.cast()) == crate::genesis::SIMPLE_FUN_WIDETAG
                && simple_fun_index(start_addr, potential_fun) >= 0
            {
                return 1;
            }
        }
        0
    }
}

/// `gc_heapsort_uwords`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_heapsort_uwords(array: *mut Lispobj, length: c_int) {
    // SAFETY: ARRAY has LENGTH elements.
    unsafe {
        let mut start = (length - 2) / 2;
        while start >= 0 {
            sift_down(array, start, length - 1);
            start -= 1;
        }
        let mut end = length - 1;
        while end > 0 {
            let tmp = *array;
            *array = *array.add(end as usize);
            *array.add(end as usize) = tmp;
            end -= 1;
            sift_down(array, 0, end);
        }
    }
}

unsafe fn sift_down(array: *mut Lispobj, start: c_int, end: c_int) {
    // SAFETY: per the caller.
    unsafe {
        let mut root = start;
        while root * 2 < end {
            let mut child = root * 2 + 1;
            if child < end && *array.add(child as usize) < *array.add((child + 1) as usize)
            {
                child += 1;
            }
            if *array.add(root as usize) < *array.add(child as usize) {
                let temp = *array.add(root as usize);
                *array.add(root as usize) = *array.add(child as usize);
                *array.add(child as usize) = temp;
                root = child;
            } else {
                return;
            }
        }
    }
}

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
