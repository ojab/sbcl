//! The ELF half of os-common.c: reading a core out of an ELF container, fixing
//! up relocations after a PIE executable moved, and writing the container.
//!
//! The structures are the System V ABI's, and the constants and sizes come
//! from the system's own <elf.h> by way of rs-offsets.c.

use crate::os_common::checked_malloc;
use crate::support::Lispobj;
use core::ffi::{c_int, c_void};
use libc::FILE;

/// One ELF64 file header.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Ehdr {
    pub e_ident: [u8; 16],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

/// One section header.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Shdr {
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: u64,
}

/// One symbol table entry.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Sym {
    pub st_name: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
    pub st_value: u64,
    pub st_size: u64,
}

/// One relocation with an addend.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Rela {
    pub r_offset: u64,
    pub r_info: u64,
    pub r_addend: i64,
}

const _: () = assert!(core::mem::size_of::<Elf64Ehdr>() == crate::offsets::SIZEOF_ELF64_EHDR);
const _: () = assert!(core::mem::size_of::<Elf64Shdr>() == crate::offsets::SIZEOF_ELF64_SHDR);
const _: () = assert!(core::mem::size_of::<Elf64Sym>() == crate::offsets::SIZEOF_ELF64_SYM);
const _: () = assert!(core::mem::size_of::<Elf64Rela>() == crate::offsets::SIZEOF_ELF64_RELA);

/// `ELF64_R_INFO(sym, type)`: the symbol and relocation type packed into the
/// one word the format gives them.
fn elf64_r_info(sym: u64, kind: u32) -> u64 {
    (sym << 32) | kind as u64
}

/// `ELF64_ST_INFO(bind, type)`.
fn elf64_st_info(bind: u8, kind: u8) -> u8 {
    (bind << 4) | (kind & 0xf)
}

/// Where a PIE core's relocation section is, once a search has found it.
static mut LISP_REL_SECTION_OFFSET: i64 = 0;
static mut LISP_REL_SECTION_SIZE: i64 = 0;

/// `add_string`: append STR to BUFFER, return its offset, and advance the
/// running size.
///
/// # Safety
///
/// BUFFER must have room for STR and its terminator at *CURRENT_SIZE, and STR
/// must be a NUL-terminated string.
unsafe fn add_string(
    buffer: *mut core::ffi::c_char,
    current_size: *mut u32,
    str: *const core::ffi::c_char,
) -> u32 {
    debug_assert!(!buffer.is_null() && !current_size.is_null() && !str.is_null(), "string table arguments must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let offset = *current_size;
        let dst = buffer.add(offset as usize);
        let mut i = 0;
        loop {
            let byte = *str.add(i);
            *dst.add(i) = byte;
            i += 1;
            if byte == 0 {
                break;
            }
        }
        *current_size += i as u32;
        offset
    }
}

/// `put_section`: write NMEMB items of SIZE bytes at OFFSET.
///
/// # Safety
///
/// F must be a stream open for writing, and DATA must hold NMEMB * SIZE bytes.
unsafe fn put_section(f: *mut FILE, offset: libc::c_long, data: *mut c_void, size: c_int, nmemb: c_int) {
    debug_assert!(!f.is_null(), "stream must be non-null");
    debug_assert!(size >= 0 && nmemb >= 0, "section sizes must be non-negative");
    debug_assert!(size == 0 || nmemb == 0 || !data.is_null(), "section data must be non-null");

    // SAFETY: per the contract.
    unsafe {
        libc::fseek(f, offset, libc::SEEK_SET);
        libc::fwrite(data, size as usize, nmemb as usize, f);
    }
}

/// `search_for_elf_core`: find the section holding the core, and note where the
/// relocation section is while looking (there may be none).
///
/// # Safety
///
/// FD must be open for reading.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn search_for_elf_core(fd: c_int) -> i64 {
    debug_assert!(fd >= 0, "file descriptor must be valid");

    // SAFETY: per the contract.
    unsafe {
        let mut ehdr: Elf64Ehdr = core::mem::zeroed();
        if libc::lseek(fd, 0, libc::SEEK_SET) != 0
            || libc::read(
                fd,
                &mut ehdr as *mut Elf64Ehdr as *mut c_void,
                core::mem::size_of::<Elf64Ehdr>(),
            ) != core::mem::size_of::<Elf64Ehdr>() as libc::ssize_t
        {
            libc::fprintf(
                crate::os_common::sb_stderr(),
                c"failed to read elf header\n".as_ptr(),
            );
            return 0;
        }
        let mut result: u64 = 0;
        let mut shstrtab: *mut core::ffi::c_char = core::ptr::null_mut();
        let nbytes = ehdr.e_shentsize as usize * ehdr.e_shnum as usize;
        let shdrs = checked_malloc(nbytes) as *mut u8;
        if !shdrs.is_null()
            && libc::lseek(fd, ehdr.e_shoff as i64, libc::SEEK_SET) == ehdr.e_shoff as i64
            && libc::read(fd, shdrs as *mut c_void, nbytes) == nbytes as libc::ssize_t
        {
            let shdr = shdrs
                .add(ehdr.e_shentsize as usize * ehdr.e_shstrndx as usize)
                as *const Elf64Shdr;
            let sh_size = core::ptr::read_unaligned(core::ptr::addr_of!((*shdr).sh_size));
            let sh_offset = core::ptr::read_unaligned(core::ptr::addr_of!((*shdr).sh_offset));
            shstrtab = checked_malloc(sh_size as usize) as *mut core::ffi::c_char;
            if !shstrtab.is_null()
                && libc::lseek(fd, sh_offset as i64, libc::SEEK_SET) == sh_offset as i64
                && libc::read(fd, shstrtab as *mut c_void, sh_size as usize) == sh_size as libc::ssize_t
            {
                // Section 0 is the null section.
                for i in 1..ehdr.e_shnum {
                    let h = shdrs.add(ehdr.e_shentsize as usize * i as usize) as *const Elf64Shdr;
                    let h = core::ptr::read_unaligned(h);
                    let name = shstrtab.add(h.sh_name as usize);
                    if libc::strcmp(name, c"lisp.core".as_ptr()) == 0 {
                        // There can be only one.
                        crate::support::gc_assert(result == 0, b"duplicate lisp.core section\n");
                        result = h.sh_offset;
                        if LISP_REL_SECTION_OFFSET != 0 {
                            break;
                        }
                    } else if libc::strcmp(name, c"lisp.rel".as_ptr()) == 0 {
                        crate::support::gc_assert(
                            LISP_REL_SECTION_OFFSET == 0,
                            b"duplicate lisp.rel section\n",
                        );
                        LISP_REL_SECTION_OFFSET = h.sh_offset as i64;
                        LISP_REL_SECTION_SIZE = h.sh_size as i64;
                        if result != 0 {
                            break;
                        }
                    }
                }
            }
        }
        if !shstrtab.is_null() {
            libc::free(shstrtab as *mut c_void);
        }
        if !shdrs.is_null() {
            libc::free(shdrs as *mut c_void);
        }
        result as i64
    }
}

/// `apply_pie_relocs`: if only the code space moved, patch the addresses the
/// relocation section lists; otherwise let coreparse do it.
///
/// # Safety
///
/// FD must be open for reading, at whatever position.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apply_pie_relocs(
    code_space_translation: libc::c_long,
    dynamic_space_translation: libc::c_long,
    fd: c_int,
) -> c_int {
    debug_assert!(fd >= 0, "file descriptor must be valid");

    // SAFETY: per the contract.
    unsafe {
        if dynamic_space_translation != 0 || LISP_REL_SECTION_SIZE == 0 {
            return 0;
        }
        let n_relocs = (LISP_REL_SECTION_SIZE / core::mem::size_of::<libc::c_long>() as i64) as c_int;
        let ptrs = checked_malloc(n_relocs as usize * core::mem::size_of::<libc::c_long>())
            as *mut *mut libc::c_long;
        if ptrs.is_null() {
            return 0;
        }
        let mut success = 0;
        if libc::lseek(fd, LISP_REL_SECTION_OFFSET, libc::SEEK_SET) == LISP_REL_SECTION_OFFSET
            && libc::read(
                fd,
                ptrs as *mut c_void,
                LISP_REL_SECTION_SIZE as usize,
            ) == LISP_REL_SECTION_SIZE as libc::ssize_t
        {
            // Element 0 of the array is not used.
            for i in 1..n_relocs as usize {
                let vaddr = core::ptr::read_unaligned(ptrs.add(i));
                *vaddr += code_space_translation;
            }
            success = 1;
        }
        libc::free(ptrs as *mut c_void);
        success
    }
}

/// `generate_elfcore_obj`: wrap an already written core in an ELF object whose
/// relocation section names the foreign symbols it needs.
///
/// # Safety
///
/// FILENAME must be a writable path, INPUT_CORE a stream of the core just
/// written, and SYMBOL_NAMES an array of SYMBOL_COUNT NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn generate_elfcore_obj(
    filename: *const core::ffi::c_char,
    input_core: *mut FILE,
    symbol_names: *mut *mut core::ffi::c_char,
    symbol_count: c_int,
) {
    debug_assert!(!filename.is_null() && !input_core.is_null(), "filename and core stream must be non-null");
    debug_assert!(symbol_count >= 0, "symbol count must be non-negative");
    debug_assert!(symbol_count == 0 || !symbol_names.is_null(), "symbol names must be non-null");

    // SAFETY: per the contract.
    unsafe {
        let word = core::mem::size_of::<Lispobj>();
        let align_up = |n: i64| (n + word as i64 - 1) & !(word as i64 - 1);
        let core_size = libc::ftell(input_core);
        libc::rewind(input_core);

        // Section header string table.
        let mut shstrtab = [0 as core::ffi::c_char; 256];
        let mut shstr_size: u32 = 0;
        add_string(shstrtab.as_mut_ptr(), &mut shstr_size, c"".as_ptr());
        let core_shname = add_string(shstrtab.as_mut_ptr(), &mut shstr_size, c"lisp.core".as_ptr());
        let table_shname = add_string(shstrtab.as_mut_ptr(), &mut shstr_size, c".data".as_ptr());
        let rela_shname =
            add_string(shstrtab.as_mut_ptr(), &mut shstr_size, c".rela.data".as_ptr());
        let note_shname =
            add_string(shstrtab.as_mut_ptr(), &mut shstr_size, c".note.GNU-stack".as_ptr());
        let shstr_shname =
            add_string(shstrtab.as_mut_ptr(), &mut shstr_size, c".shstrtab".as_ptr());
        let sym_shname = add_string(shstrtab.as_mut_ptr(), &mut shstr_size, c".symtab".as_ptr());
        let str_shname = add_string(shstrtab.as_mut_ptr(), &mut shstr_size, c".strtab".as_ptr());

        // String table: the anchor symbol first, then one name per symbol.
        let anchor = c"alien_linkage_values";
        let mut strtab_size = 1 + anchor.to_bytes_with_nul().len() as u32;
        for i in 0..symbol_count as usize {
            let name = core::ptr::read_unaligned(symbol_names.add(i));
            strtab_size += libc::strlen(name) as u32 + 1;
        }
        let strtab = checked_malloc(strtab_size as usize) as *mut core::ffi::c_char;
        let mut str_ct: u32 = 0;
        add_string(strtab, &mut str_ct, c"".as_ptr());
        let anchor_strname = add_string(strtab, &mut str_ct, anchor.as_ptr());

        // Symbol table: 0 null, 1 the anchor, 2.. the undefined imports.
        let total_elf_syms = symbol_count + 2;
        let sym_size = core::mem::size_of::<Elf64Sym>();
        let elf_syms = libc::calloc(total_elf_syms as usize, sym_size) as *mut Elf64Sym;
        (*elf_syms.add(1)).st_name = anchor_strname;
        (*elf_syms.add(1)).st_info = elf64_st_info(1, 0);
        (*elf_syms.add(1)).st_shndx = 2;
        (*elf_syms.add(1)).st_size = 0;
        for i in 0..symbol_count as usize {
            let name = core::ptr::read_unaligned(symbol_names.add(i));
            (*elf_syms.add(i + 2)).st_name = add_string(strtab, &mut str_ct, name);
            (*elf_syms.add(i + 2)).st_info = elf64_st_info(1, 0);
            (*elf_syms.add(i + 2)).st_shndx = crate::offsets::SHN_UNDEF as u16;
        }
        crate::support::gc_assert(str_ct == strtab_size, b"string table size mismatch\n");

        // The alien linkage values themselves, and one relocation per word.
        let table_data_size = symbol_count as usize * word;
        let table_data = libc::calloc(symbol_count as usize, 8) as *mut u64;
        let rela_size = core::mem::size_of::<Elf64Rela>();
        let relocs = libc::calloc(symbol_count as usize, rela_size) as *mut Elf64Rela;
        for i in 0..symbol_count as usize {
            (*relocs.add(i)).r_offset = i as u64 * 8;
            (*relocs.add(i)).r_info = elf64_r_info(i as u64 + 2, crate::offsets::OUR_RELOC_KIND as u32);
            (*relocs.add(i)).r_addend = 0;
        }

        // Where each part goes: the core first, on a 32K boundary, then the
        // table, relocations, note, string tables and section headers.
        let core_alignment = crate::offsets::CORE_ALIGNMENT as i64;
        let core_offset = core_alignment;
        let table_offset = core_offset + core_size;
        let rela_offset = table_offset + align_up(table_data_size as i64);
        let note_offset = rela_offset + align_up(symbol_count as i64 * rela_size as i64);
        let shstr_offset = note_offset;
        let sym_offset = shstr_offset + align_up(shstr_size as i64);
        let str_offset = sym_offset + align_up(total_elf_syms as i64 * sym_size as i64);
        let header_table_offset = str_offset + align_up(strtab_size as i64);

        let shdr_size = core::mem::size_of::<Elf64Shdr>();
        let mut shdr = [Elf64Shdr {
            sh_name: 0,
            sh_type: 0,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: 0,
            sh_size: 0,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 0,
            sh_entsize: 0,
        }; 8];
        let progbits = crate::offsets::SHT_PROGBITS as u32;
        let strtab_type = crate::offsets::SHT_STRTAB as u32;
        shdr[1] = Elf64Shdr {
            sh_name: core_shname,
            sh_type: progbits,
            sh_flags: (crate::offsets::SHF_ALLOC | crate::offsets::SHF_GNU_RETAIN) as u64,
            sh_offset: core_offset as u64,
            sh_size: core_size as u64,
            sh_addralign: core_alignment as u64,
            ..shdr[1]
        };
        shdr[2] = Elf64Shdr {
            sh_name: table_shname,
            sh_type: progbits,
            sh_flags: (crate::offsets::SHF_ALLOC | crate::offsets::SHF_WRITE) as u64,
            sh_offset: table_offset as u64,
            sh_size: table_data_size as u64,
            sh_addralign: 8,
            ..shdr[2]
        };
        shdr[3] = Elf64Shdr {
            sh_name: rela_shname,
            sh_type: crate::offsets::SHT_RELA as u32,
            sh_offset: rela_offset as u64,
            sh_size: symbol_count as u64 * rela_size as u64,
            sh_link: 6,
            sh_info: 2,
            sh_entsize: rela_size as u64,
            ..shdr[3]
        };
        shdr[4] = Elf64Shdr {
            sh_name: note_shname,
            sh_type: progbits,
            sh_offset: note_offset as u64,
            ..shdr[4]
        };
        shdr[5] = Elf64Shdr {
            sh_name: shstr_shname,
            sh_type: strtab_type,
            sh_offset: shstr_offset as u64,
            sh_size: shstr_size as u64,
            ..shdr[5]
        };
        shdr[6] = Elf64Shdr {
            sh_name: sym_shname,
            sh_type: crate::offsets::SHT_SYMTAB as u32,
            sh_offset: sym_offset as u64,
            sh_size: total_elf_syms as u64 * sym_size as u64,
            sh_link: 7,
            sh_info: 1,
            sh_entsize: sym_size as u64,
            ..shdr[6]
        };
        shdr[7] = Elf64Shdr {
            sh_name: str_shname,
            sh_type: strtab_type,
            sh_offset: str_offset as u64,
            sh_size: strtab_size as u64,
            ..shdr[7]
        };

        let mut ehdr: Elf64Ehdr = core::mem::zeroed();
        ehdr.e_ident[0] = 0x7f;
        ehdr.e_ident[1] = b'E';
        ehdr.e_ident[2] = b'L';
        ehdr.e_ident[3] = b'F';
        ehdr.e_ident[4] = crate::offsets::ELFCLASS64 as u8;
        ehdr.e_ident[5] = crate::offsets::ELFDATA2LSB as u8;
        ehdr.e_ident[6] = crate::offsets::EV_CURRENT as u8;
        ehdr.e_type = crate::offsets::ET_REL as u16;
        ehdr.e_machine = crate::offsets::ELF_MACHINE as u16;
        ehdr.e_version = crate::offsets::EV_CURRENT as u32;
        ehdr.e_ehsize = core::mem::size_of::<Elf64Ehdr>() as u16;
        ehdr.e_shentsize = shdr_size as u16;
        ehdr.e_shnum = 8;
        ehdr.e_shstrndx = 5;
        ehdr.e_shoff = header_table_offset as u64;

        let f = libc::fopen(filename, c"wb".as_ptr());
        crate::support::gc_assert(!f.is_null(), b"cannot open elfcore\n");
        let mut buffer = [0u8; 4096];
        libc::fwrite(
            &ehdr as *const Elf64Ehdr as *const c_void,
            1,
            core::mem::size_of::<Elf64Ehdr>(),
            f,
        );
        libc::fseek(f, core_offset, libc::SEEK_SET);
        loop {
            let nread = libc::fread(buffer.as_mut_ptr() as *mut c_void, 1, buffer.len(), input_core);
            if nread == 0 {
                break;
            }
            libc::fwrite(buffer.as_ptr() as *const c_void, 1, nread, f);
        }

        put_section(f, table_offset, table_data as *mut c_void, 1, table_data_size as c_int);
        put_section(f, rela_offset, relocs as *mut c_void, rela_size as c_int, symbol_count);
        put_section(f, shstr_offset, shstrtab.as_mut_ptr() as *mut c_void, 1, shstr_size as c_int);
        put_section(f, sym_offset, elf_syms as *mut c_void, sym_size as c_int, total_elf_syms);
        put_section(f, str_offset, strtab as *mut c_void, 1, strtab_size as c_int);
        put_section(f, header_table_offset, shdr.as_mut_ptr() as *mut c_void, shdr_size as c_int, 8);
        libc::fclose(f);
    }
}

/// `load_core_bytes`: map a piece of the core file at ADDR, with the
/// protection the space it belongs to needs.
///
/// # Safety
///
/// FD must be open for reading, and ADDR either null or a free range of LEN
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn load_core_bytes(
    fd: c_int,
    offset: libc::off_t,
    addr: *mut c_void,
    len: usize,
    is_readonly_space: c_int,
) -> *mut c_void {
    debug_assert!(fd >= 0, "file descriptor must be valid");

    // SAFETY: per the contract.
    unsafe {
        // If mapping to an OS-chosen address, the assumption is that nothing
        // executes or writes there; the null-address case is 'editcore', which
        // does write, so it asks for read/write.
        let readonly = is_readonly_space != 0;
        let protection = if !addr.is_null() {
            if readonly {
                libc::PROT_READ
            } else {
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC
            }
        } else {
            libc::PROT_READ | libc::PROT_WRITE
        };
        let mut sharing = libc::MAP_PRIVATE;
        if readonly {
            sharing = libc::MAP_SHARED;
        }
        let flags = sharing | if addr.is_null() { 0 } else { libc::MAP_FIXED };
        // The system call, for the reason os_allocate uses it.
        let actual = libc::syscall(libc::SYS_mmap, addr, len, protection, flags, fd, offset)
            as *mut c_void;
        if actual as isize == -1 {
            let errnum = crate::support::errno();
            if errnum == libc::ENOMEM {
                libc::fprintf(
                    crate::os_common::sb_stderr(),
                    c"load_core_bytes: mmap(%p,%zu,...) failed with ENOMEM\n".as_ptr(),
                    addr,
                    len,
                );
            } else {
                libc::perror(c"mmap".as_ptr());
            }
            crate::support::lose(b"load_core_bytes failed\n\0");
        } else if !addr.is_null() && addr != actual {
            crate::support::lose(b"load_core_bytes: mapped at the wrong address\n\0");
        }
        actual
    }
}
