//! Extract the few build-generated constants and feature flags that
//! the Rust runtime code needs from genesis/sbcl.h (produced by the
//! SBCL build's genesis step, present by the time the runtime is
//! compiled).  This is deliberately a minimal line parser, not a C
//! preprocessor.

use std::env;
use std::fs;
use std::path::Path;

const HEADER: &str = "../genesis/sbcl.h";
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

fn offsets_module(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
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
        "UNBOUND_MARKER_WIDETAG",
        "MAX_INTERRUPTS",
        "STATIC_SPACE_OBJECTS_OFFSET",
        "GENCGC_PAGE_BYTES",
        "RATIO_WIDETAG",
        "COMPLEX_RATIONAL_WIDETAG",
        "SINGLE_FLOAT_WIDETAG",
        "DOUBLE_FLOAT_WIDETAG",
        "COMPLEX_SINGLE_FLOAT_WIDETAG",
        "FUNCALLABLE_INSTANCE_WIDETAG",
        "VECTOR_SHAREABLE",
        "VECTOR_SHAREABLE_NONSTD",
        "ARRAY_FLAGS_POSITION",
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

    // Present only in builds with full Unicode support.
    if let Some(val) = find_define(&text, "SIMPLE_CHARACTER_STRING_WIDETAG") {
        out.push_str(&format!(
            "pub const SIMPLE_CHARACTER_STRING_WIDETAG: u32 = {};\n",
            val
        ));
        println!("cargo:rustc-cfg=has_character_strings");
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

    for feature in [
        "LISP_FEATURE_GENERATIONAL",
        "LISP_FEATURE_SB_SAFEPOINT",
        "LISP_FEATURE_LITTLE_ENDIAN",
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
        "LISP_FEATURE_C_STACK_IS_CONTROL_STACK",
        "LISP_FEATURE_ARM64",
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
