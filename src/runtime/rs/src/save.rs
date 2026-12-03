//! save.c: writing the running image out as a core file.
//!
//! A core is a magic word, a build-id entry, a directory of space entries,
//! each space's bytes laid out on page boundaries, the linkage-space table,
//! the page table, and an end marker.  The reader is coreparse.c; the
//! structures both sides agree on are in core.h.
//!
//! The ELF path (core_format 2) writes the same core, then hands it to the
//! ELF writer (rs/src/elfcore.rs) along with the C symbol names the core
//! mentions.

#![cfg(all(lisp_feature_generational, not(lisp_feature_win32)))]

use core::ffi::{c_char, c_int, c_void};

use crate::genesis::{
    BUILD_ID_CORE_ENTRY_TYPE_CODE, DIRECTORY_CORE_ENTRY_TYPE_CODE, END_CORE_ENTRY_TYPE_CODE,
    INITIAL_FUN_CORE_ENTRY_TYPE_CODE, LOWTAG_MASK, LISP_LINKAGE_SPACE_CORE_ENTRY_TYPE_CODE,
    OTHER_POINTER_LOWTAG, PACKAGE_ID_KERNEL, PACKAGE_ID_SYS, PAGE_TABLE_CORE_ENTRY_TYPE_CODE,
    STATIC_CONSTANTS_CORE_ENTRY_TYPE_CODE, STATIC_SPACE_SIZE,
};
use crate::offsets::{
    OFFSET_ALLOC_REGION__START_ADDR, OFFSET_GENERATION__BYTES_ALLOCATED,
    OFFSET_PAGE__GEN, OFFSET_PAGE__TYPE, OFFSET_PAGE__WORDS_USED, OFFSET_SYMBOL__VALUE,
    OFFSET_THREAD__BINDING_STACK_START, OFFSET_THREAD__CURRENT_CATCH_BLOCK,
    OFFSET_THREAD__CURRENT_UNWIND_PROTECT_BLOCK, OFFSET_THREAD__LISP_THREAD,
    OFFSET_THREAD__NEXT, OFFSET_VECTOR__DATA, OFFSET_VECTOR__LENGTH_, PAGE_WORDS_USED_MASK,
    RUNTIME_OPTIONS_MAGIC, RUNTIME_OPTIONS_WORDS, SIZEOF_ALLOC_REGION, SIZEOF_CORE_ENTRY_ELT,
    SIZEOF_COREFILE_PTE, SIZEOF_GENERATION, SIZEOF_LISP_SIG_HANDLERS, SIZEOF_PAGE, TLS_PINNED_OBJECTS,
};
use crate::os_common::{
    checked_malloc, os_unlink_runtime, os_vm_page_size, sb_stderr, thread_control_stack_size,
};
use crate::support::{Lispobj, fixnum_value, nil, native_pointer};

/// No core compression was requested (the ABI's INT_MIN).
const COMPRESSION_LEVEL_NONE: c_int = c_int::MIN;

/// The core file's first word, "SBCL" little-endian.
const CORE_MAGIC: Lispobj = 0x5342_434c;

/// The word at OFFSET from BASE.
///
/// # Safety
///
/// BASE + OFFSET must be readable as a word.
unsafe fn word_at(base: *mut c_void, offset: usize) -> Lispobj {
    debug_assert!(!base.is_null(), "object must be non-null");

    // SAFETY: per the contract.
    unsafe { (base as *mut u8).add(offset).cast::<Lispobj>().read_unaligned() }
}

/// The word at OFFSET from BASE, written.
///
/// # Safety
///
/// BASE + OFFSET must be writable as a word.
unsafe fn set_word_at(base: *mut c_void, offset: usize, value: Lispobj) {
    debug_assert!(!base.is_null(), "object must be non-null");

    // SAFETY: per the contract.
    unsafe { (base as *mut u8).add(offset).cast::<Lispobj>().write_unaligned(value) }
}

unsafe extern "C" {
    fn find_symbol(name: *const c_char, package: Lispobj) -> *mut Lispobj;
    fn get_package_by_id(id: c_int) -> Lispobj;
    fn unbind_to_here(bsp: *mut Lispobj, thread: *mut c_void);
    fn gc_store_corefile_ptes(ptes: *mut c_void);
    fn illegal_linkage_space_call();
    fn coalesce_similar_objects();
    fn move_rospace_to_dynamic(flag: c_int);
    fn prepare_immobile_space_for_final_gc();
    fn prepare_immobile_space_for_save(verbose: bool);
    fn prepare_readonly_space(purify: bool, flag: c_int);
    fn zero_all_free_ranges();
    fn untune_asm_routines_for_microarch();
    fn collect_garbage(generation: c_int);
    fn verify_heap(generation: *mut Lispobj, flags: c_int) -> c_int;
    fn gc_close_thread_regions(thread: *mut c_void, flag: c_int);
    fn gc_close_collector_regions(flag: c_int);
    fn search_for_embedded_core(
        filename: *mut c_char,
        memsize_options: *mut crate::runtime::MemSizeOptions,
    ) -> i64;
    fn sb_current_thread() -> *mut c_void;
    static mut page_table: *mut u8;
    static mut generations: [u8; 0];
    static mut next_free_page: c_int;
    static mut dynamic_space_size: usize;
    static mut gc_card_table_nbits: c_int;
    static mut linkage_space: *mut Lispobj;
    static mut linkage_table_count: c_int;
    static mut alien_linkage_table_n_prelinked: c_int;
    static mut fixedobj_free_pointer: *mut Lispobj;
    static mut static_space_free_pointer: *mut Lispobj;
    static mut read_only_space_free_pointer: *mut Lispobj;
    static mut text_space_highwatermark: *mut Lispobj;
    static mut static_space_trailer_start: *mut Lispobj;
    static mut lisp_sig_handlers: [u8; 0];
    static mut conservative_stack: bool;
    static mut gencgc_oldest_gen_to_gc: i8;
    static mut pre_verify_gen_0: c_int;
    static mut save_lisp_gc_iteration: c_int;
    static mut gencgc_alloc_start_page: c_int;
    static mut gc_alloc_region: [u8; 0];
    static mut lisp_init_function: Lispobj;
    static mut lisp_package_vector: Lispobj;
    static mut alloc_profile_data: Lispobj;
    static mut tlsindex_to_symbol_map: *mut Lispobj;
    static mut tls_map_starting_offset: c_int;
    static build_id: c_char;
    static mut STATIC_SPACE_START: usize;
    static mut FIXEDOBJ_SPACE_START: usize;
    static mut DYNAMIC_SPACE_START: usize;
    static mut READ_ONLY_SPACE_START: usize;
    static mut TEXT_SPACE_START: usize;
}

/// Whether the final GCs coalesce similar string literals; Lisp sets it.
#[unsafe(no_mangle)]
pub static mut gc_coalesce_string_literals: c_char = 0;

/// The `noinform` startup option, in its C spelling.
fn noinform() -> bool {
    // SAFETY: a plain global, set during startup.
    unsafe { crate::runtime::lisp_startup_options.noinform != 0 }
}

/// `RUNTIME_OPTIONS_WORDS`, the option array's full length.
fn runtime_options_words() -> usize {
    RUNTIME_OPTIONS_WORDS
}

/// `write_lispobj`.
///
/// # Safety
///
/// FILE must be a writable core file.
unsafe fn write_lispobj(obj: Lispobj, file: *mut libc::FILE) {
    debug_assert!(!file.is_null(), "stream must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if libc::fwrite(&obj as *const Lispobj as *const c_void, SIZEOF_CORE_ENTRY_ELT, 1, file)
            != 1
        {
            libc::perror(c"error writing to core file".as_ptr());
        }
    }
}

/// `write_memsize_options`.
///
/// # Safety
///
/// FILE must be a writable core file.
unsafe fn write_memsize_options(file: *mut libc::FILE, options: c_int) {
    debug_assert!(!file.is_null(), "stream must be non-null");

    let size = (runtime_options_words() as c_int + options - 1) as usize;
    let array: [Lispobj; 6] = [
        RUNTIME_OPTIONS_MAGIC,
        size as Lispobj,
        // SAFETY: plain globals, set during startup.
        unsafe { dynamic_space_size } as Lispobj,
        // SAFETY: a plain global, set during startup.
        unsafe { thread_control_stack_size } as Lispobj,
        // SAFETY: a plain global, set during startup.
        unsafe { crate::globals::dynamic_values_bytes } as Lispobj,
        0,
    ];
    // SAFETY: per the contract.
    unsafe {
        if libc::fwrite(
            array.as_ptr() as *const c_void,
            SIZEOF_CORE_ENTRY_ELT,
            size,
            file,
        ) != size
        {
            libc::perror(c"Error writing runtime options to file".as_ptr());
        }
    }
}

/// `write_bytes_to_file`.
///
/// # Safety
///
/// FILE must be a writable core file, and ADDR readable for BYTES.
unsafe fn write_bytes_to_file(
    file: *mut libc::FILE,
    addr: *mut c_char,
    bytes: usize,
    compression: c_int,
) {
    debug_assert!(!file.is_null(), "stream must be non-null");
    debug_assert!(!addr.is_null(), "data must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if compression == COMPRESSION_LEVEL_NONE {
            let mut remaining = bytes;
            let mut addr = addr;
            while remaining > 0 {
                let count = libc::fwrite(addr as *const c_void, 1, remaining, file);
                if count > 0 {
                    remaining -= count;
                    addr = addr.add(count);
                } else {
                    libc::perror(c"error writing to core file".as_ptr());
                    crate::support::lose(b"core file is incomplete or corrupt\0");
                }
            }
        } else {
            crate::support::lose(b"zstd-compressed core support not built in this runtime\0");
        }
        if libc::fflush(file) != 0 {
            libc::perror(c"error writing to core file".as_ptr());
            crate::support::lose(b"core file is incomplete or corrupt\0");
        }
    }
}

/// ALIGN_UP.
fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

/// `write_bytes`: put BYTES at the next page boundary of FILE, and return
/// the data page number for the core directory.
///
/// # Safety
///
/// FILE must be a writable core file, and ADDR readable for BYTES.
unsafe fn write_bytes(
    file: *mut libc::FILE,
    addr: *mut c_char,
    bytes: usize,
    file_offset: libc::off_t,
    compression: c_int,
) -> libc::c_long {
    debug_assert!(!file.is_null(), "stream must be non-null");
    debug_assert!(!addr.is_null(), "data must be non-null");

    // SAFETY: per the contract.
    unsafe {
        libc::fflush(file);
        let here = libc::ftell(file);
        libc::fseek(file, 0, libc::SEEK_END);
        let pages = os_vm_page_size;
        let data = align_up(libc::ftell(file) as usize, pages) as libc::c_long;
        libc::fseek(file, data, libc::SEEK_SET);
        write_bytes_to_file(file, addr, bytes, compression);
        libc::fseek(file, here, libc::SEEK_SET);
        (data - file_offset) / pages as libc::c_long - 1
    }
}

/// `output_space`: one directory entry and the space's bytes.
///
/// # Safety
///
/// FILE must be a writable core file, and ADDR..END readable.
unsafe fn output_space(
    file: *mut libc::FILE,
    id: c_int,
    addr: *mut Lispobj,
    end: *mut Lispobj,
    file_offset: libc::off_t,
    core_compression_level: c_int,
) {
    debug_assert!(!file.is_null(), "stream must be non-null");

    let names: [&core::ffi::CStr; 7] = [
        c"",
        c"dynamic",
        c"static",
        c"read-only",
        c"fixedobj",
        c"text",
        c"permgen",
    ];
    let compressed_flag = if core_compression_level != COMPRESSION_LEVEL_NONE {
        8
    } else {
        0
    };
    // SAFETY: per the contract.
    unsafe {
        write_lispobj((id | compressed_flag) as Lispobj, file);
        let words = (end as usize - addr as usize) / core::mem::size_of::<Lispobj>();
        write_lispobj(words as Lispobj, file);
        let bytes = words * core::mem::size_of::<Lispobj>();
        if !noinform() {
            libc::printf(
                c"writing %lu bytes from the %s space at %p\n".as_ptr(),
                bytes as libc::c_ulong,
                names[id as usize].as_ptr(),
                addr as *const c_void,
            );
        }
        let aligned = align_up(bytes, os_vm_page_size);
        if aligned > bytes && id != 3 {
            libc::memset(
                (addr as *mut u8).add(bytes).cast(),
                0,
                aligned - bytes,
            );
        }
        let data = write_bytes(file, addr.cast(), aligned, file_offset, core_compression_level);
        write_lispobj(data as Lispobj, file);
        write_lispobj(addr as Lispobj, file);
        write_lispobj(bytes.div_ceil(os_vm_page_size) as Lispobj, file);
    }
}

/// `open_core_for_saving`.
///
/// # Safety
///
/// FILENAME must be a C string in a writable filesystem.
unsafe fn open_core_for_saving(filename: *mut c_char) -> *mut libc::FILE {
    debug_assert!(!filename.is_null(), "core filename must be non-null");

    // SAFETY: per the contract.
    unsafe {
        libc::unlink(filename);
        libc::fopen(filename, c"wb".as_ptr())
    }
}

/// `unwind_binding_stack`: discard the saved Lisp state that must not come
/// back, and clobber the globals the save protocol names.
///
/// # Safety
///
/// THREAD must be the current thread, stopped for the save.
unsafe fn unwind_binding_stack(thread: *mut c_void) {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let verbose = !noinform();
        if verbose {
            libc::printf(c"[undoing binding stack and other enclosing state... ".as_ptr());
            libc::fflush(crate::os_common::sb_stdout());
        }
        let bsp = word_at(thread, OFFSET_THREAD__BINDING_STACK_START) as *mut Lispobj;
        unbind_to_here(bsp, thread);
        set_word_at(thread, OFFSET_THREAD__CURRENT_CATCH_BLOCK, 0);
        set_word_at(thread, OFFSET_THREAD__CURRENT_UNWIND_PROTECT_BLOCK, 0);

        let name = c"+SAVE-LISP-CLOBBERED-GLOBALS+";
        let sym = find_symbol(name.as_ptr(), get_package_by_id(PACKAGE_ID_KERNEL as c_int));
        let value = if sym.is_null() {
            0
        } else {
            word_at(sym.cast(), OFFSET_SYMBOL__VALUE)
        };
        // A simple vector: header, length_, data.
        let is_vector = value & LOWTAG_MASK as Lispobj == OTHER_POINTER_LOWTAG as Lispobj
            && crate::support::widetag_of(native_pointer(value)) == crate::genesis::SIMPLE_VECTOR_WIDETAG;
        if sym.is_null() || !is_vector {
            libc::fprintf(
                sb_stderr(),
                c"warning: bad value in %s\n".as_ptr(),
                name.as_ptr(),
            );
        } else {
            let vector = native_pointer(value);
            let length = (word_at(vector as *mut c_void, OFFSET_VECTOR__LENGTH_) >> 1) as isize;
            for i in (0..length).rev() {
                let symbol = word_at(
                    vector as *mut c_void,
                    OFFSET_VECTOR__DATA + i as usize * core::mem::size_of::<Lispobj>(),
                );
                set_word_at(
                    native_pointer(symbol) as *mut c_void,
                    OFFSET_SYMBOL__VALUE,
                    9,
                );
            }
        }
        lisp_package_vector = 0;
        alloc_profile_data = 0;
        libc::free(tlsindex_to_symbol_map.cast());
        tlsindex_to_symbol_map = core::ptr::null_mut();
        if verbose {
            libc::printf(c"done]\n".as_ptr());
        }
    }
}

/// `write_static_space_constants`.
///
/// # Safety
///
/// FILE must be a writable core file.
unsafe fn write_static_space_constants(file: *mut libc::FILE) {
    debug_assert!(!file.is_null(), "stream must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let ptr = static_space_trailer_start;
        let nwords = (STATIC_SPACE_START + STATIC_SPACE_SIZE as usize - ptr as usize)
            / core::mem::size_of::<Lispobj>();
        write_lispobj(STATIC_CONSTANTS_CORE_ENTRY_TYPE_CODE as Lispobj, file);
        write_lispobj(2 + nwords as Lispobj, file);
        if libc::fwrite(ptr as *const c_void, 8, nwords, file) != nwords {
            libc::perror(c"error writing to core file".as_ptr());
        }
    }
}

/// The hash table in `*LINKAGE-INFO*` and the `pairs` vector.
///
/// # Safety
///
/// Runs while the image is intact, before the core is written.
unsafe fn linkage_info() -> (Lispobj, isize) {
    // SAFETY: per the contract.
    unsafe {
        let sym = find_symbol(
            c"*LINKAGE-INFO*".as_ptr(),
            get_package_by_id(PACKAGE_ID_SYS as c_int),
        );
        let value = word_at(sym.cast(), OFFSET_SYMBOL__VALUE);
        // VALUE is a cons: (hash-table . something).
        let car = word_at(native_pointer(value) as *mut c_void, 0);
        let ht = native_pointer(car) as *mut c_void;
        (
            word_at(ht, crate::offsets::OFFSET_HASH_TABLE__PAIRS),
            fixnum_value(word_at(ht, crate::offsets::OFFSET_HASH_TABLE___COUNT)),
        )
    }
}

/// `required_foreign_symbols`: the pairs vector alone.
///
/// # Safety
///
/// As for linkage_info.
unsafe fn required_foreign_symbols() -> Lispobj {
    // SAFETY: per the contract.
    unsafe { linkage_info().0 }
}

/// `save_to_filehandle`: write the core.
///
/// # Safety
///
/// FILE must be a writable core file, and the runtime stopped in its
/// post-final-GC state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn save_to_filehandle(
    file: *mut libc::FILE,
    filename: *mut c_char,
    init_function: Lispobj,
    make_executable: bool,
    save_runtime_options: c_int,
    core_compression_level: c_int,
) {
    // SAFETY: per the contract.
    unsafe {
        let verbose = !noinform();
        if verbose {
            libc::printf(c"[saving current Lisp image into %s:\n".as_ptr(), filename);
            libc::fflush(crate::os_common::sb_stdout());
        }
        let core_start_pos = libc::ftell(file);
        write_lispobj(CORE_MAGIC, file);
        if save_runtime_options != 0 {
            write_memsize_options(file, save_runtime_options);
        }
        let stringlen = libc::strlen((&raw const build_id).cast()) as c_int;
        let string_words = ((stringlen as usize + SIZEOF_CORE_ENTRY_ELT - 1)
            & !(SIZEOF_CORE_ENTRY_ELT - 1))
            / SIZEOF_CORE_ENTRY_ELT;
        let mut pad = string_words * SIZEOF_CORE_ENTRY_ELT - stringlen as usize;
        write_lispobj(BUILD_ID_CORE_ENTRY_TYPE_CODE as Lispobj, file);
        write_lispobj(6 + string_words as Lispobj, file);
        write_lispobj(1, file);
        write_lispobj(gc_card_table_nbits as Lispobj, file);
        write_lispobj(nil(), file);
        write_lispobj(stringlen as Lispobj, file);
        let mut nwrote = libc::fwrite(
            (&raw const build_id).cast(),
            1,
            stringlen as usize,
            file,
        ) as c_int;
        while pad > 0 {
            nwrote += (libc::fputc(0xff, file) != -1) as c_int;
            pad -= 1;
        }
        if nwrote as usize != SIZEOF_CORE_ENTRY_ELT * string_words {
            libc::perror(c"error writing to core file".as_ptr());
        }

        for i in 1..linkage_table_count {
            let illegal = illegal_linkage_space_call as unsafe extern "C" fn() as usize;
            if *linkage_space.add(i as usize) == illegal {
                *linkage_space.add(i as usize) = 0;
            }
        }
        let nbytes = align_up((linkage_table_count as usize) << 3, 32768);
        if !noinform() {
            libc::printf(
                c"writing %lu bytes from the %s space at %p\n".as_ptr(),
                nbytes as libc::c_ulong,
                c"linkage".as_ptr(),
                linkage_space as *const c_void,
            );
        }
        write_lispobj(LISP_LINKAGE_SPACE_CORE_ENTRY_TYPE_CODE as Lispobj, file);
        write_lispobj(5, file);
        write_lispobj(linkage_table_count as Lispobj, file);
        let data_page = write_bytes(
            file,
            linkage_space.cast(),
            nbytes,
            core_start_pos,
            COMPRESSION_LEVEL_NONE,
        );
        write_lispobj(data_page as Lispobj, file);
        write_lispobj(0, file);
        write_lispobj(DIRECTORY_CORE_ENTRY_TYPE_CODE as Lispobj, file);
        let spacecount_pos = libc::ftell(file);
        write_lispobj(0, file);
        let mut count = 0;
        output_space(
            file,
            4,
            FIXEDOBJ_SPACE_START as *mut Lispobj,
            fixedobj_free_pointer,
            core_start_pos,
            core_compression_level,
        );
        count += 1;
        output_space(
            file,
            2,
            STATIC_SPACE_START as *mut Lispobj,
            static_space_free_pointer,
            core_start_pos,
            core_compression_level,
        );
        count += 1;
        output_space(
            file,
            1,
            DYNAMIC_SPACE_START as *mut Lispobj,
            (next_free_page as usize * 32768 + DYNAMIC_SPACE_START) as *mut Lispobj,
            core_start_pos,
            core_compression_level,
        );
        count += 1;
        output_space(
            file,
            3,
            READ_ONLY_SPACE_START as *mut Lispobj,
            read_only_space_free_pointer,
            core_start_pos,
            core_compression_level,
        );
        count += 1;
        output_space(
            file,
            5,
            TEXT_SPACE_START as *mut Lispobj,
            text_space_highwatermark,
            core_start_pos,
            core_compression_level,
        );
        count += 1;
        write_static_space_constants(file);

        write_lispobj(INITIAL_FUN_CORE_ENTRY_TYPE_CODE as Lispobj, file);
        write_lispobj(6, file);
        write_lispobj(alien_linkage_table_n_prelinked as Lispobj, file);
        write_lispobj(required_foreign_symbols(), file);
        write_lispobj(tls_map_starting_offset as Lispobj, file);
        write_lispobj(init_function, file);
        {
            let ptes_nbytes = next_free_page as usize * SIZEOF_COREFILE_PTE;
            let aligned_size = align_up(ptes_nbytes, 8);
            let data = checked_malloc(aligned_size) as *mut u8;
            libc::memset(data.add(aligned_size - 8).cast(), 0, 8);
            gc_store_corefile_ptes(data.cast());
            write_lispobj(PAGE_TABLE_CORE_ENTRY_TYPE_CODE as Lispobj, file);
            write_lispobj(5, file);
            write_lispobj(next_free_page as Lispobj, file);
            write_lispobj(aligned_size as Lispobj, file);
            let offset = write_bytes(
                file,
                data.cast(),
                aligned_size,
                core_start_pos,
                COMPRESSION_LEVEL_NONE,
            );
            write_lispobj(offset as Lispobj, file);
        }
        write_lispobj(END_CORE_ENTRY_TYPE_CODE as Lispobj, file);
        libc::fseek(file, spacecount_pos, libc::SEEK_SET);
        write_lispobj(2 + count * 5, file);
        libc::fseek(file, 0, libc::SEEK_END);
        if libc::fwrite(
            &core_start_pos as *const libc::off_t as *const c_void,
            core::mem::size_of::<libc::off_t>(),
            1,
            file,
        ) != 1
        {
            libc::perror(c"Error writing core starting position to file".as_ptr());
            libc::fclose(file);
        } else {
            write_lispobj(CORE_MAGIC, file);
            libc::fclose(file);
        }
        if make_executable {
            libc::chmod(filename, 0o755);
        }
        if verbose {
            libc::printf(c"done]\n".as_ptr());
        }
    }
}

/// `check_runtime_build_id`: is the build id somewhere in BUF?
///
/// # Safety
///
/// BUF must be readable for SIZE bytes.
unsafe fn check_runtime_build_id(buf: *mut c_void, size: usize) -> bool {
    debug_assert!(!buf.is_null(), "buffer must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let build_id_ptr = (&raw const build_id).cast::<c_char>();
        let idlen = libc::strlen(build_id_ptr) - 1;
        let mut buf = buf as *const c_char;
        let mut size = size;
        loop {
            let pos = libc::memchr(buf.cast(), build_id_ptr.read() as c_int, size) as *const c_char;
            if pos.is_null() {
                return false;
            }
            size -= (pos as usize + 1) - buf as usize;
            buf = pos.add(1);
            if idlen <= size && libc::memcmp(buf.cast(), build_id_ptr.add(1).cast(), idlen) == 0 {
                return true;
            }
        }
    }
}

/// `load_runtime`: the runtime executable's bytes, for a prepended core.
///
/// # Safety
///
/// RUNTIME_PATH must be a readable executable.
unsafe fn load_runtime(runtime_path: *mut c_char, size_out: *mut usize) -> *mut c_void {
    debug_assert!(!runtime_path.is_null() && !size_out.is_null(), "runtime path and size must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let core_offset = search_for_embedded_core(runtime_path, core::ptr::null_mut());
        let input = libc::fopen(runtime_path, c"rb".as_ptr());
        if input.is_null() {
            libc::fprintf(
                sb_stderr(),
                c"Unable to open runtime: %s\n".as_ptr(),
                runtime_path,
            );
            return core::ptr::null_mut();
        }
        libc::fseek(input, 0, libc::SEEK_END);
        let mut size = libc::ftell(input) as usize;
        libc::fseek(input, 0, libc::SEEK_SET);
        if core_offset != -1 && size > core_offset as usize {
            size = core_offset as usize;
        }
        let buf: *mut c_void = checked_malloc(size);
        if libc::fread(buf, 1, size, input) != size {
            libc::fprintf(sb_stderr(), c"Premature EOF while reading runtime.\n".as_ptr());
            libc::fclose(input);
            libc::free(buf);
            return core::ptr::null_mut();
        }
        if !check_runtime_build_id(buf, size) {
            libc::fprintf(
                sb_stderr(),
                c"Failed to locate current build_id in runtime: %s\n".as_ptr(),
                runtime_path,
            );
            libc::fclose(input);
            libc::free(buf);
            return core::ptr::null_mut();
        }
        libc::fclose(input);
        *size_out = size;
        buf
    }
}

/// `save_runtime_to_filehandle`.
///
/// # Safety
///
/// OUTPUT must be writable, and RUNTIME readable for RUNTIME_SIZE bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn save_runtime_to_filehandle(
    output: *mut libc::FILE,
    runtime: *mut c_void,
    runtime_size: usize,
    _application_type: c_int,
) -> bool {
    debug_assert!(!output.is_null() && !runtime.is_null(), "runtime image and stream must be non-null");

    // SAFETY: per the contract.
    unsafe {
        if libc::fwrite(runtime, 1, runtime_size, output) != runtime_size {
            libc::perror(c"Error saving runtime".as_ptr());
            return false;
        }
        let padding = (os_vm_page_size - (runtime_size % os_vm_page_size)) & !os_vm_page_size;
        if padding > 0 {
            let padbytes = checked_malloc(padding);
            libc::memset(padbytes, 0, padding);
            if libc::fwrite(padbytes, 1, padding, output) != padding {
                libc::perror(c"Error saving runtime".as_ptr());
                libc::free(padbytes);
                return false;
            }
            libc::free(padbytes);
        }
        true
    }
}

/// `prepare_to_save`: the check that only one thread is running, the runtime
/// bytes when prepending, and the new core file.
///
/// # Safety
///
/// FILENAME must be a writable path; the out parameters must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prepare_to_save(
    filename: *mut c_char,
    prepend_runtime: bool,
    runtime_bytes: *mut *mut c_void,
    runtime_size: *mut usize,
) -> *mut libc::FILE {
    // SAFETY: per the contract.
    unsafe {
        if word_at(crate::globals::all_threads, OFFSET_THREAD__NEXT) != 0 {
            crate::monitor::list_lisp_threads(0, sb_stderr());
            libc::fprintf(
                sb_stderr(),
                c"Can't save image with more than one executing thread\n".as_ptr(),
            );
            return core::ptr::null_mut();
        }
        if prepend_runtime {
            if crate::runtime::sbcl_runtime.is_null() {
                libc::fprintf(sb_stderr(), c"Unable to get default runtime path.\n".as_ptr());
                return core::ptr::null_mut();
            }
            *runtime_bytes = load_runtime(crate::runtime::sbcl_runtime, runtime_size);
            if (*runtime_bytes).is_null() {
                return core::ptr::null_mut();
            }
        }
        let file = open_core_for_saving(filename);
        if file.is_null() {
            libc::free(*runtime_bytes);
            libc::perror(filename);
            return core::ptr::null_mut();
        }
        file
    }
}

/// The bitfield word of page INDEX.
///
/// # Safety
///
/// The page table must be allocated and INDEX in range.
unsafe fn page_words_used(index: c_int) -> u32 {
    // SAFETY: per the contract.
    unsafe {
        let word = (page_table.add(index as usize * SIZEOF_PAGE + OFFSET_PAGE__WORDS_USED)
            as *const u16)
            .read_unaligned() as u32;
        (word & PAGE_WORDS_USED_MASK as u32) >> PAGE_WORDS_USED_MASK.trailing_zeros()
    }
}

/// `prepare_dynamic_space_for_final_gc`.
///
/// # Safety
///
/// THREAD must be the current thread, stopped for the save.
unsafe fn prepare_dynamic_space_for_final_gc(thread: *mut c_void) {
    debug_assert!(!thread.is_null(), "thread must be non-null");

    // SAFETY: per the contract.
    unsafe {
        prepare_immobile_space_for_final_gc();
        for i in 0..next_free_page {
            let page = page_table.add(i as usize * SIZEOF_PAGE);
            let type_off = page.add(OFFSET_PAGE__TYPE);
            *type_off &= !16;
            if *type_off & 15 == 1 {
                *type_off = 3;
            }
            let gen_off = page.add(OFFSET_PAGE__GEN);
            let generation = *gen_off as i8;
            if generation != 0 {
                *gen_off = 0;
                let used = (page_words_used(i) << 3) as usize;
                let generations_base = (&raw mut generations) as *mut u8;
                let gen_slot = generations_base.add(
                    generation as usize * SIZEOF_GENERATION
                        + OFFSET_GENERATION__BYTES_ALLOCATED,
                );
                let bytes = gen_slot.cast::<usize>();
                *bytes = (*bytes).wrapping_sub(used);
                let gen0_slot = generations_base.add(OFFSET_GENERATION__BYTES_ALLOCATED);
                let gen0_bytes = gen0_slot.cast::<usize>();
                *gen0_bytes = (*gen0_bytes).wrapping_add(used);
            }
        }
        let start = (thread as *mut u8).add(OFFSET_THREAD__LISP_THREAD);
        let end = (thread as *mut u8).add(crate::globals::dynamic_values_bytes as usize);
        libc::memset(start.cast(), 0, end as usize - start as usize);
        let mut th = crate::globals::all_threads;
        while !th.is_null() {
            set_word_at(th, TLS_PINNED_OBJECTS, nil());
            th = word_at(th, OFFSET_THREAD__NEXT) as *mut c_void;
        }
    }
}

/// `gc_and_save`: the whole save protocol - final GCs, coalescing, and the
/// core write.  Never returns; the image is done.
///
/// # Safety
///
/// Called from Lisp with the world stopped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gc_and_save(
    filename: *mut c_char,
    core_format: c_int,
    purify: bool,
    save_runtime_options: c_int,
    compressed: bool,
    compression_level: c_int,
    application_type: c_int,
) {
    // SAFETY: per the contract.
    unsafe {
        let prepend_runtime = core_format == 1;
        let elf_object = core_format == 2;
        let mut runtime_bytes: *mut c_void = core::ptr::null_mut();
        let mut runtime_size: usize = 0;
        let verbose = !noinform();
        let mut filename = filename;
        if !elf_object {
            filename = libc::strdup(filename);
        } else {
            let len = libc::strlen(filename) as usize + 5;
            let copy = checked_malloc(len) as *mut c_char;
            libc::snprintf(copy, len, c"%s.tmp".as_ptr(), filename);
            filename = copy;
        }
        let file = prepare_to_save(filename, prepend_runtime, &mut runtime_bytes, &mut runtime_size);
        if file.is_null() {
            if !filename.is_null() {
                libc::free(filename.cast());
            }
            return;
        }
        libc::memset(
            (&raw mut lisp_sig_handlers).cast(),
            0,
            SIZEOF_LISP_SIG_HANDLERS,
        );
        conservative_stack = false;
        gencgc_oldest_gen_to_gc = 0;
        let thread = sb_current_thread();
        gc_close_thread_regions(thread, 0);
        gc_close_collector_regions(0);
        unwind_binding_stack(thread);
        let start = (thread as *mut u8).add(OFFSET_THREAD__LISP_THREAD);
        let end = (thread as *mut u8).add(crate::globals::dynamic_values_bytes as usize);
        libc::memset(start.cast(), 0, end as usize - start as usize);
        set_word_at(thread, TLS_PINNED_OBJECTS, nil());
        pre_verify_gen_0 = 1;
        save_lisp_gc_iteration = 1;
        move_rospace_to_dynamic(0);
        prepare_immobile_space_for_final_gc();
        prepare_dynamic_space_for_final_gc(thread);
        gencgc_alloc_start_page = next_free_page;
        collect_garbage(0);
        verify_heap(core::ptr::null_mut(), 1 << 6);
        if gc_coalesce_string_literals != 0 && verbose {
            libc::printf(c"[coalescing similar vectors... ".as_ptr());
            libc::fflush(crate::os_common::sb_stdout());
        }
        coalesce_similar_objects();
        if gc_coalesce_string_literals != 0 && verbose {
            libc::printf(c"done]\n".as_ptr());
        }
        collect_garbage(1 + 6);
        prepare_readonly_space(purify, 0);
        if verbose {
            libc::printf(c"[performing final GC...".as_ptr());
            libc::fflush(crate::os_common::sb_stdout());
        }
        prepare_dynamic_space_for_final_gc(thread);
        save_lisp_gc_iteration = 2;
        gencgc_alloc_start_page = 0;
        collect_garbage(0);
        for i in 0..6 {
            let regions = (&raw mut gc_alloc_region) as *const u8;
            let region = regions
                .add(i * SIZEOF_ALLOC_REGION + OFFSET_ALLOC_REGION__START_ADDR)
                .cast::<usize>()
                .read_unaligned() as *const u8;
            if !region.is_null() {
                crate::support::lose(b"GC invariant lost: alloc region not empty\0");
            }
        }
        verify_heap(core::ptr::null_mut(), (1 << 10) | (1 << 9));
        if verbose {
            libc::printf(c" done]\n".as_ptr());
        }
        zero_all_free_ranges();
        crate::support::gc_assert(
            !crate::support::immobile_space_p(lisp_init_function),
            b"lisp_init_function must not be in immobile space\0",
        );
        prepare_immobile_space_for_save(verbose);
        untune_asm_routines_for_microarch();
        os_unlink_runtime();
        if prepend_runtime {
            save_runtime_to_filehandle(file, runtime_bytes, runtime_size, application_type);
        }
        let mut elf_c_symbols: *mut *mut c_char = core::ptr::null_mut();
        let mut n_symbols: c_int = 0;
        if elf_object {
            let (pairs, count) = linkage_info();
            n_symbols = count as c_int;
            if verbose {
                libc::printf(c"[linkage info: %d symbols]\n".as_ptr(), n_symbols);
                libc::fflush(crate::os_common::sb_stdout());
            }
            elf_c_symbols = libc::calloc(n_symbols as usize, core::mem::size_of::<*mut c_char>())
                as *mut *mut c_char;
            let kvv = native_pointer(pairs) as *mut u8;
            for i in 0..n_symbols as usize {
                let mut key = word_at(
                    kvv.cast(),
                    OFFSET_VECTOR__DATA + ((1 + i) << 1) * core::mem::size_of::<Lispobj>(),
                );
                if key & LOWTAG_MASK as Lispobj == crate::genesis::LIST_POINTER_LOWTAG as Lispobj {
                    // A cons: take its car.
                    key = word_at(native_pointer(key) as *mut c_void, 0);
                }
                let c_symbol = native_pointer(key);
                *elf_c_symbols.add(i) = c_symbol.add(OFFSET_VECTOR__DATA) as *mut c_char;
            }
        }
        save_to_filehandle(
            file,
            filename,
            lisp_init_function,
            prepend_runtime,
            save_runtime_options,
            if compressed {
                compression_level
            } else {
                COMPRESSION_LEVEL_NONE
            },
        );
        if elf_object {
            let file = libc::fopen(filename, c"r".as_ptr());
            libc::unlink(filename);
            let len = libc::strlen(filename);
            filename.add(len - 4).write(0);
            libc::fseek(file, 0, libc::SEEK_END);
            crate::elfcore::generate_elfcore_obj(filename, file, elf_c_symbols, n_symbols);
            if verbose {
                libc::printf(c"[Converted to ELF]\n".as_ptr());
            }
        }
        libc::exit(0);
    }
}
