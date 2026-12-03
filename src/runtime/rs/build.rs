//! Extract the few build-generated constants and feature flags that
//! the Rust runtime code needs from genesis/sbcl.h (produced by the
//! SBCL build's genesis step, present by the time the runtime is
//! compiled).  This is deliberately a minimal line parser, not a C
//! preprocessor.

use std::env;
use std::fs;
use std::path::Path;

const HEADER: &str = "../genesis/sbcl.h";
/// The SC+OFFSET encoding tables, also written by genesis.
const SC_OFFSET_HEADER: &str = "../genesis/sc-offset.h";
/// The machine register names, also written by genesis.
const REGNAMES_HEADER: &str = "../genesis/regnames.h";
/// Struct offsets and sizes, emitted by rs-offsets.c.
const OFFSETS: &str = "../../../output/rust-offsets.h"; // from src/runtime/rs

fn find_define(text: &str, name: &str) -> Option<u64> {
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() == Some("#define") && it.next() == Some(name) {
            let tok = it.next()?; // e.g. "10", "0x4", "32768LU"
            // Strip a trailing C comment and integer suffixes (U, L, UL,
            // LLU ...), which the genesis header uses for uword_t values.
            let tok = tok.trim_end_matches(['/', '*']);
            let tok = tok.trim_end_matches(['u', 'U', 'l', 'L']);
            return if let Some(hex) = tok.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).ok()
            } else {
                tok.parse().ok()
            };
        }
    }
    None
}

/// Collect every `#define RUST_<NAME> <value>` into a Rust constant of
/// the same name.
/// Find a `#define NAME "literal"` and return the contents of the quotes.
fn find_string_define<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() == Some("#define") && it.next() == Some(name) {
            let rest = line.split_once(name)?.1.trim();
            let rest = rest.strip_prefix('"')?.split('"').next()?;
            return Some(rest);
        }
    }
    None
}

/// Read one of genesis/sc-offset.h's tables of (size, position) pairs.
///
/// These describe how an SC+OFFSET value packs a storage class number and
/// an offset, and they are what sc-offset.c's decoder walks; the
/// alternative would be to duplicate the numbers, which is exactly the
/// thing that must not happen.
fn sc_offset_bytes(text: &str, name: &str) -> Vec<(u32, u32)> {
    let start = text
        .find(&format!("{name}[] = {{"))
        .unwrap_or_else(|| panic!("{name} not found in {}", SC_OFFSET_HEADER));
    let table = &text[start..];
    let end = table.find("};").unwrap_or_else(|| panic!("{name} is unterminated"));
    let mut pairs = Vec::new();
    for entry in table[..end].split('{').skip(1) {
        // Fragments alternate: the whitespace between braces, then an
        // entry, and so on.  Entries are the ones that close.
        let Some(close) = entry.find('}') else {
            continue;
        };
        let fields = &entry[..close];
        let mut numbers = fields.split(',').map(|field| {
            field
                .trim()
                .parse::<u32>()
                .unwrap_or_else(|_| panic!("bad {name} field: {field}"))
        });
        let size = numbers.next().expect("size");
        let position = numbers.next().expect("position");
        pairs.push((size, position));
    }
    if pairs.is_empty() {
        panic!("{name} is empty");
    }
    pairs
}

/// Read genesis/regnames.h's REGNAMES macro, which is the Lisp side's list
/// of register names, written out as string literals across continued
/// lines.
fn register_names(text: &str) -> Vec<String> {
    let start = text
        .find("#define REGNAMES")
        .unwrap_or_else(|| panic!("REGNAMES not found in {}", REGNAMES_HEADER));
    let mut macro_text = String::new();
    for line in text[start..].lines() {
        macro_text.push_str(line);
        macro_text.push('\n');
        if !line.trim_end().ends_with('\\') {
            break;
        }
    }
    let mut names = Vec::new();
    let mut rest = macro_text.as_str();
    while let Some(open) = rest.find('"') {
        let after = &rest[open + 1..];
        let close = after
            .find('"')
            .unwrap_or_else(|| panic!("unterminated string in REGNAMES"));
        names.push(after[..close].to_string());
        rest = &after[close + 1..];
    }
    if names.is_empty() {
        panic!("REGNAMES is empty");
    }
    names
}

/// Render (size, position) pairs as a Rust slice constant.
fn render_pairs(pairs: &[(u32, u32)]) -> String {
    pairs
        .iter()
        .map(|(size, position)| format!("({size}, {position})"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn gc_table_entries(text: &str, marker: &str, len: usize) -> Vec<String> {
    let start = text
        .find(marker)
        .unwrap_or_else(|| panic!("{marker} not found in gc-tables.h"));
    let brace = text[start..].find('{').unwrap() + start;
    let end = text[brace..].find("};").unwrap() + brace;
    let entries: Vec<String> = text[brace + 1..end]
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    assert_eq!(entries.len(), len, "{marker} entry count");
    entries
}

fn emit_gc_tables() {
    const TABLES: &str = "../genesis/gc-tables.h";
    let text = fs::read_to_string(TABLES).unwrap_or_else(|e| {
        panic!("cannot read {TABLES}: {e}; genesis must run before cargo")
    });
    println!("cargo:rerun-if-changed={TABLES}");
    let mut out = String::from(
        "unsafe extern \"C\" { fn scav_code_blob(where_: *mut Lispobj, object: Lispobj) -> isize; }\n\
         type ScavFn = Option<unsafe extern \"C\" fn(*mut Lispobj, Lispobj) -> isize>;\n\
         type SizeFn = Option<unsafe extern \"C\" fn(*mut Lispobj) -> isize>;\n\
         type TransFn = Option<unsafe extern \"C\" fn(Lispobj) -> Lispobj>;\n",
    );
    let emit = |out: &mut String, name: &str, ty: &str, text: &str, marker: &str, len: usize| {
        let linkage = if name == "sizetab" {
            // The unit-test stubs provide a fake sizetab under cfg(test).
            "#[cfg_attr(not(test), unsafe(no_mangle))]"
        } else {
            "#[unsafe(no_mangle)]"
        };
        out.push_str(&format!(
            "{linkage}\n#[allow(non_upper_case_globals, dead_code)]\npub static {name}: [{ty}; {len}] = [\n"
        ));
        for entry in gc_table_entries(text, marker, len) {
            let val = match entry.as_str() {
                "scav_code_blob" => "Some(scav_code_blob)".to_string(),
                "size_pointer" | "size_immediate" => "None".to_string(),
                _ => format!("Some(crate::gc_common::{entry})"),
            };
            out.push_str(&format!("    {val},\n"));
        }
        out.push_str("];\n");
    };
    emit(&mut out, "scavtab", "ScavFn", &text, "scavtab[256]", 256);
    emit(&mut out, "scav_ptr", "ScavFn", &text, "scav_ptr[4]", 4);
    emit(&mut out, "transother", "TransFn", &text, "transother[64]", 64);
    emit(&mut out, "sizetab", "SizeFn", &text, "sizetab[256]", 256);
    out.push_str("#[unsafe(no_mangle)]\n#[allow(non_upper_case_globals, dead_code)]\npub static sized_widetag: [bool; 256] = [\n");
    for entry in gc_table_entries(&text, "sizetab[256]", 256) {
        out.push_str(if entry == "size_lose" { "    false,\n" } else { "    true,\n" });
    }
    out.push_str("];\n");
    let wt_start = text
        .find("unsigned char widetag_lowtag[256]")
        .expect("widetag_lowtag table");
    let wt_brace = text[wt_start..].find('{').unwrap() + wt_start;
    let wt_end = text[wt_brace..].find("};").unwrap() + wt_brace;
    let wt: Vec<u8> = text[wt_brace + 1..wt_end]
        .split(',')
        .filter_map(|v| {
            let v = v.trim();
            if let Some(hex) = v.strip_prefix("0x") {
                u8::from_str_radix(hex, 16).ok()
            } else {
                v.parse().ok()
            }
        })
        .collect();
    assert_eq!(wt.len(), 256, "widetag_lowtag entry count");
    out.push_str("#[unsafe(no_mangle)]\npub static widetag_lowtag: [u8; 256] = [\n");
    for v in wt {
        out.push_str(&format!("    {v},\n"));
    }
    out.push_str("];\n");
    fs::write(
        Path::new(&env::var("OUT_DIR").unwrap()).join("gc_tables.rs"),
        out,
    )
    .unwrap();
}

fn offsets_module(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        // rs-offsets.c also renders the genesis string tables, which are not
        // #defines: those lines are already Rust and pass through.
        if line.starts_with("pub const ") {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let mut it = line.split_whitespace();
        if it.next() != Some("#define") {
            continue;
        }
        let Some(name) = it.next() else { continue };
        let Some(tok) = it.next() else { continue };
        if !name.starts_with("RUST_") {
            continue;
        }
        let tok = tok.trim_end_matches(['/', '*']);
        let tok = tok.trim_end_matches(['u', 'U', 'l', 'L']);
        // RUST_OFFSET_thread__field -> OFFSET_THREAD__FIELD
        let const_name = name.trim_start_matches("RUST_").to_uppercase();
        let value = match tok.strip_prefix("0x") {
            Some(hex) => i64::from_str_radix(hex, 16),
            None => tok.parse::<i64>(),
        }
        .unwrap_or_else(|_| panic!("bad offset {name}: {tok}"));
        // Layout ids are naturally signed (PACKAGE_LAYOUT_ID is -126);
        // everything else here is an offset, a size or a bit mask.
        if value < 0 {
            out.push_str(&format!("pub const {}: i32 = {};\n", const_name, value));
        } else {
            out.push_str(&format!("pub const {}: usize = {};\n", const_name, value));
        }
    }
    if out.is_empty() {
        panic!("no RUST_* definitions in {OFFSETS}");
    }
    out
}

fn has_feature(text: &str, name: &str) -> bool {
    text.lines()
        .any(|l| l.split_whitespace().collect::<Vec<_>>() == ["#define", name])
}

fn main() {
    println!("cargo:rerun-if-changed={}", HEADER);
    // The C build picks its backtrace implementation with this make
    // variable, which the runtime's cargo invocations pass through.
    println!("cargo:rerun-if-env-changed=HAVE_LIBUNWIND");
    if std::env::var_os("HAVE_LIBUNWIND").is_some_and(|v| !v.is_empty()) {
        println!("cargo:rustc-cfg=lisp_feature_libunwind");
    }
    let text = fs::read_to_string(HEADER).unwrap_or_else(|e| {
        panic!(
            "cannot read {} ({}); the SBCL genesis step must run \
             before building the Rust runtime",
            HEADER, e
        )
    });

    let mut out = String::new();
    for name in [
        "N_LOWTAG_BITS",
        "GENCGC_CARD_SHIFT",
        "N_FIXNUM_TAG_BITS",
        "WIDETAG_MASK",
        "SYMBOL_WIDETAG",
        "CODE_HEADER_WIDETAG",
        "CONS_SIZE",
        "LOWTAG_MASK",
        "INSTANCE_POINTER_LOWTAG",
        "INSTANCE_LENGTH_SHIFT",
        "INSTANCE_LENGTH_MASK",
        "N_WIDETAG_BITS",
        "OTHER_POINTER_LOWTAG",
        "BIGNUM_WIDETAG",
        "COMPLEX_DOUBLE_FLOAT_WIDETAG",
        "SIMPLE_ARRAY_WIDETAG",
        "SIMPLE_BASE_STRING_WIDETAG",
        "SIMPLE_VECTOR_WIDETAG",
        "INSTANCE_WIDETAG",
        "LIST_POINTER_LOWTAG",
        "SIMPLE_ARRAY_SIGNED_BYTE_8_WIDETAG",
        "SIMPLE_ARRAY_UNSIGNED_BYTE_8_WIDETAG",
        "SIMPLE_ARRAY_UNSIGNED_BYTE_32_WIDETAG",
        "UNBOUND_MARKER_WIDETAG",
        "MAX_INTERRUPTS",
        "STATIC_SPACE_OBJECTS_OFFSET",
        "RATIO_WIDETAG",
        "COMPLEX_RATIONAL_WIDETAG",
        "SINGLE_FLOAT_WIDETAG",
        "DOUBLE_FLOAT_WIDETAG",
        "COMPLEX_SINGLE_FLOAT_WIDETAG",
        "FUNCALLABLE_INSTANCE_WIDETAG",
        "VECTOR_SHAREABLE",
        "VECTOR_SHAREABLE_NONSTD",
        "ARRAY_FLAGS_POSITION",
        "CHARACTER_WIDETAG",
        "SHORT_HEADER_MAX_WORDS",
        "READ_ONLY_CORE_SPACE_ID",
        "STATIC_CORE_SPACE_ID",
        "GC_STRATEGY_ID",
        "PSEUDO_STATIC_GENERATION",
        "HIGHEST_NORMAL_GENERATION",
        "GENCGC_PAGE_SHIFT",
        "PERMGEN_CORE_SPACE_ID",
        "DYNAMIC_CORE_SPACE_ID",
        "IMMOBILE_TEXT_CORE_SPACE_ID",
        "IMMOBILE_FIXEDOBJ_CORE_SPACE_ID",
        "THREAD_STRUCT_CORE_SPACE_ID",
        "DEFAULT_DYNAMIC_SPACE_SIZE",
        "GENCGC_CARD_BYTES",
        "GENCGC_PAGE_BYTES",
        "FIXEDOBJ_SPACE_SIZE",
        "BACKEND_PAGE_BYTES",
        "STATIC_SPACE_SIZE",
        "TEXT_SPACE_SIZE",
        "SAP_SIZE",
        "SAP_WIDETAG",
        "INSTANCE_DATA_START",
        "IMMOBILE_CARD_BYTES",
        "FILLER_WIDETAG",
        "COMPLEX_BASE_STRING_WIDETAG",
        "SIMPLE_ARRAY_NIL_WIDETAG",
        "flag_VectorAddrHashing",
        "FDEFN_WIDETAG",
        "FUN_POINTER_LOWTAG",
        "SIMPLE_BIT_VECTOR_WIDETAG",
        "SIMPLE_FUN_WIDETAG",
        "CLOSURE_WIDETAG",
        "VALUE_CELL_WIDETAG",
        "WEAK_POINTER_WIDETAG",
        "DSD_INDEX_SHIFT",
        "OTHER_IMMEDIATE_0_LOWTAG",
        "SIMPLE_ARRAY_UNSIGNED_BYTE_64_WIDETAG",
        "COMPLEX_BIT_VECTOR_WIDETAG",
        "COMPLEX_VECTOR_WIDETAG",
        "COMPLEX_ARRAY_WIDETAG",
        "flag_VectorWeak",
        "flag_VectorHashing",
        "END_CORE_ENTRY_TYPE_CODE",
        "BUILD_ID_CORE_ENTRY_TYPE_CODE",
        "DIRECTORY_CORE_ENTRY_TYPE_CODE",
        "INITIAL_FUN_CORE_ENTRY_TYPE_CODE",
        "PAGE_TABLE_CORE_ENTRY_TYPE_CODE",
        "LISP_LINKAGE_SPACE_CORE_ENTRY_TYPE_CODE",
        "STATIC_CONSTANTS_CORE_ENTRY_TYPE_CODE",
        "PACKAGE_ID_NONE",
        "PACKAGE_ID_KEYWORD",
        "PACKAGE_ID_LISP",
        "PACKAGE_ID_USER",
        "PACKAGE_ID_KERNEL",
        "PACKAGE_ID_SYS",
        "PACKED_DEBUG_FUN_VARIABLES_BIT",
        "PACKED_DEBUG_FUN_BLOCKS_BIT",
        "PACKED_DEBUG_FUN_PREVIOUS_NAME",
        "PACKED_DEBUG_FUN_TLF_NUMBER_BIT",
        "PACKED_DEBUG_FUN_NON_MINIMAL_ARGUMENTS_BIT",
        "PACKED_DEBUG_FUN_KEY_ARG_PACKAGED",
        "PACKED_DEBUG_FUN_KEY_ARG_KEYWORD",
        "PACKED_DEBUG_FUN_KEY_ARG_UNINTERNED",
        "PACKED_DEBUG_FUN_RETURNS_BYTE_MASK",
        "PACKED_DEBUG_FUN_RETURNS_BYTE_POSITION",
        "PACKED_DEBUG_FUN_RETURNS_STANDARD",
        "PACKED_DEBUG_FUN_RETURNS_FIXED",
        "PACKED_DEBUG_FUN_RETURNS_SPECIFIED",
        "PACKED_DEBUG_FUN_CLOSURE_SAVE_LOC_BIT",
        "PACKED_DEBUG_FUN_BSP_SAVE_LOC_BIT",
        "trap_Halt",
        "trap_PendingInterrupt",
        "trap_Cerror",
        "trap_Breakpoint",
        "trap_FunEndBreakpoint",
        "trap_SingleStepAround",
        "trap_SingleStepBefore",
        "trap_InvalidArgCount",
        "trap_UninitializedLoad",
        "trap_Error",
        "ALIEN_LINKAGE_TABLE_ENTRY_SIZE",
        "HAVE_GC_STW_SIGNAL",
        "DSD_RAW_TYPE_MASK",
        "STRICTLY_BOXED_FLAG",
        "flag_HashSlotPresent",
        "FDEFN_SIZE",
        "SYMBOL_SIZE",
        "WEAK_POINTER_SIZE",
        "VECTOR_ALLOC_MIXED_REGION_BIT",
        "ARRAY_RANK_POSITION",
        "MAXIMUM_BIGNUM_LENGTH",
    ] {
        let val = find_define(&text, name)
            .unwrap_or_else(|| panic!("{} not found in {}", name, HEADER));
        out.push_str(&format!("pub const {}: u32 = {};\n", name, val));
    }
    // The runtime's own version string, for print_version and the banner.
    let version = find_string_define(&text, "SBCL_VERSION_STRING")
        .unwrap_or_else(|| panic!("SBCL_VERSION_STRING not found in {}", HEADER));
    assert!(!version.contains(['"', '\\']), "unexpected version string {version}");
    out.push_str(&format!(
        "pub const SBCL_VERSION_STRING: &str = \"{}\";\n",
        version
    ));

    // sc-offset.c's two encoding tables.
    println!("cargo:rerun-if-changed={}", SC_OFFSET_HEADER);
    let sc_offset = fs::read_to_string(SC_OFFSET_HEADER).unwrap_or_else(|e| {
        panic!(
            "cannot read {} ({}); the SBCL genesis step must run \
             before building the Rust runtime",
            SC_OFFSET_HEADER, e
        )
    });
    for (name, rust_name) in [
        ("sc_and_offset_sc_number_bytes", "SC_AND_OFFSET_SCN_BYTES"),
        ("sc_and_offset_offset_bytes", "SC_AND_OFFSET_OFFSET_BYTES"),
    ] {
        let pairs = sc_offset_bytes(&sc_offset, name);
        out.push_str(&format!(
            "pub const {}: &[(u32, u32)] = &[{}];\n",
            rust_name,
            render_pairs(&pairs)
        ));
    }

    // regnames.c's array of register names.
    println!("cargo:rerun-if-changed={}", REGNAMES_HEADER);
    let regnames = fs::read_to_string(REGNAMES_HEADER).unwrap_or_else(|e| {
        panic!(
            "cannot read {} ({}); the SBCL genesis step must run \
             before building the Rust runtime",
            REGNAMES_HEADER, e
        )
    });
    let names = register_names(&regnames);
    out.push_str(&format!(
        "pub const REGNAMES: [&core::ffi::CStr; {}] = [{}];\n",
        names.len(),
        names
            .iter()
            .map(|name| format!("c\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ")
    ));

    // Present only in builds with full Unicode support.
    if let Some(val) = find_define(&text, "SIMPLE_CHARACTER_STRING_WIDETAG") {
        out.push_str(&format!(
            "pub const SIMPLE_CHARACTER_STRING_WIDETAG: u32 = {};\n",
            val
        ));
        println!("cargo:rustc-cfg=has_character_strings");
    }
    if let Some(val) = find_define(&text, "COMPLEX_CHARACTER_STRING_WIDETAG") {
        out.push_str(&format!(
            "pub const COMPLEX_CHARACTER_STRING_WIDETAG: u32 = {};\n",
            val
        ));
    }
    fs::write(Path::new(&env::var("OUT_DIR").unwrap()).join("genesis.rs"), out)
        .unwrap();

    println!("cargo:rerun-if-changed={}", OFFSETS);
    let offsets = fs::read_to_string(OFFSETS).unwrap_or_else(|e| {
        panic!(
            "cannot read {} ({}); src/runtime/GNUmakefile builds it with \
             tools-for-build/rs-offsets.c before cargo runs",
            OFFSETS, e
        )
    });
    fs::write(
        Path::new(&env::var("OUT_DIR").unwrap()).join("offsets.rs"),
        offsets_module(&offsets),
    )
    .unwrap();

    emit_gc_tables();

    for feature in [
        "LISP_FEATURE_GENERATIONAL",
        "LISP_FEATURE_SB_SAFEPOINT",
        "LISP_FEATURE_LITTLE_ENDIAN",
        "LISP_FEATURE_MARK_REGION_GC",
        "LISP_FEATURE_BACKTRACE_ON_SIGNAL",
        "LISP_FEATURE_LINUX",
        "LISP_FEATURE_BSD",
        "LISP_FEATURE_WIN32",
        "LISP_FEATURE_SB_THREAD",
        "LISP_FEATURE_SB_CORE_COMPRESSION",
        "LISP_FEATURE_IMMOBILE_SPACE",
        "LISP_FEATURE_SB_UNICODE",
        "LISP_FEATURE_X86",
        "LISP_FEATURE_OS_PROVIDES_POSIX_SPAWN",
        "LISP_FEATURE_OS_PROVIDES_CLOSE_RANGE_WRAPPER",
        "LISP_FEATURE_OPENBSD",
        "LISP_FEATURE_NETBSD",
        "LISP_FEATURE_FREEBSD",
        "LISP_FEATURE_DRAGONFLY",
        "LISP_FEATURE_DARWIN",
        "LISP_FEATURE_SUNOS",
        "LISP_FEATURE_ANDROID",
        "LISP_FEATURE_HAIKU",
        "LISP_FEATURE_SVR4",
        "LISP_FEATURE_TLS_LOAD_INDIRECT",
        "LISP_FEATURE_SB_LDB",
        "LISP_FEATURE_X86_64",
        "LISP_FEATURE_DARWIN_JIT",
        "LISP_FEATURE_SOFT_CARD_MARKS",
        "LISP_FEATURE_CHENEYGC",
        "LISP_FEATURE_GCC_TLS",
        "LISP_FEATURE_PERMGEN",
        "LISP_FEATURE_RELOCATABLE_STATIC_SPACE",
        "LISP_FEATURE_C_STACK_IS_CONTROL_STACK",
        "LISP_FEATURE_SYSTEM_TLABS",
        "LISP_FEATURE_SB_FUTEX",
        "LISP_FEATURE_UD2_BREAKPOINTS",
        "LISP_FEATURE_INT4_BREAKPOINTS",
        "LISP_FEATURE_STACK_GROWS_DOWNWARD_NOT_UPWARD",
        "LISP_FEATURE_COMPACT_SYMBOL",
        "LISP_FEATURE_LINKAGE_SPACE",
        "LISP_FEATURE_TLS_BASED_MV_RETURN",
        "LISP_FEATURE_USE_SYS_MMAP",
        "LISP_FEATURE_ULTRAFUTEX",
        "LISP_FEATURE_OS_THREAD_STACK",
        "LISP_FEATURE_NONSTOP_FOREIGN_CALL",
        "LISP_FEATURE_ANSI_COMPLIANT_LOAD_TRUENAME",
        "LISP_FEATURE_ARM64",
        "LISP_FEATURE_LARGEFILE",
        "LISP_FEATURE_ARM",
    ] {
        if has_feature(&text, feature) {
            // LISP_FEATURE_OS_PROVIDES_POSIX_SPAWN -> lisp_feature_posix_spawn
            let cfg = feature
                .trim_start_matches("LISP_FEATURE_")
                .to_lowercase()
                .replace("os_provides_posix_spawn", "posix_spawn")
                .replace("os_provides_close_range_wrapper", "close_range_wrapper");
            println!("cargo:rustc-cfg=lisp_feature_{}", cfg);
        }
    }
}
