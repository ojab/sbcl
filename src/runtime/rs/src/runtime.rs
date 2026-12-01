//! Port of runtime.c's command line handling: parse_size_arg,
//! is_memsize_arg and parse_argv, which decide what becomes of each
//! runtime option before initialize_lisp maps the core.
//!
//! The chattiness (print_help, print_version, print_banner and
//! print_environment) comes along, since the option parser is what makes
//! it print, and so does the search for the core file and for the
//! runtime's own path: dir_name, search_for_core and
//! search_for_executable.  initialize_lisp, which calls all of them and
//! then maps the core, stays in C.

// The win32 variant of parse_argv has to call CommandLineToArgvW and
// keep wchar_t arguments, so it stays in C.
#![cfg(not(lisp_feature_win32))]

use core::ffi::{CStr, c_char, c_int, c_uint, c_void};
use core::ptr;

use crate::genesis::SBCL_VERSION_STRING;
use crate::offsets::{
    OFFSET_CMDLINE_OPTIONS__ARGV, OFFSET_CMDLINE_OPTIONS__CORE,
    OFFSET_CMDLINE_OPTIONS__DISABLE_LOSSAGE_HANDLER_P, OFFSET_CMDLINE_OPTIONS__MERGE_CORE_PAGES,
    OFFSET_MEMSIZE_OPTIONS__DYNAMIC_SPACE_SIZE, OFFSET_MEMSIZE_OPTIONS__PRESENT_IN_CORE,
    OFFSET_MEMSIZE_OPTIONS__THREAD_CONTROL_STACK_SIZE, OFFSET_MEMSIZE_OPTIONS__THREAD_TLS_BYTES,
    PATH_MAX, SIZEOF_CMDLINE_OPTIONS, SIZEOF_LISP_STARTUP_OPTIONS, SIZEOF_MEMSIZE_OPTIONS,
};
use crate::support::{N_WORD_BYTES, format_int, lose, lose_str, lose_str2};

/// Must match `struct cmdline_options` in runtime.h.
#[repr(C)]
pub struct CmdlineOptions {
    pub core: *mut c_char,
    pub argv: *mut *mut c_char,
    pub disable_lossage_handler_p: bool,
    pub merge_core_pages: c_int,
}

/// Must match `struct memsize_options` in core.h.  This is the size
/// information baked into an embedded core, which the application may
/// still want to override.
#[repr(C)]
pub struct MemSizeOptions {
    pub dynamic_space_size: usize,
    pub thread_control_stack_size: usize,
    pub thread_tls_bytes: usize,
    pub present_in_core: c_int,
}

/// Must match `struct lisp_startup_options` in globals.h.  The C runtime used
/// to define the one instance; save.c and the core reader refer to it by name.
#[repr(C)]
pub struct LispStartupOptions {
    pub noinform: c_char,
}

/// `lisp_startup_options`: whether the banner is suppressed, which an embedded
/// core asks for.
#[unsafe(no_mangle)]
pub static mut lisp_startup_options: LispStartupOptions = LispStartupOptions { noinform: 0 };

// Make sure the mirrors above still agree with the C definitions, whose
// offsets rs-offsets.c emits from the actual headers.
const _: () = {
    use core::mem::offset_of;
    use core::mem::size_of;
    assert!(size_of::<CmdlineOptions>() == SIZEOF_CMDLINE_OPTIONS);
    assert!(offset_of!(CmdlineOptions, core) == OFFSET_CMDLINE_OPTIONS__CORE);
    assert!(offset_of!(CmdlineOptions, argv) == OFFSET_CMDLINE_OPTIONS__ARGV);
    assert!(
        offset_of!(CmdlineOptions, disable_lossage_handler_p)
            == OFFSET_CMDLINE_OPTIONS__DISABLE_LOSSAGE_HANDLER_P
    );
    assert!(offset_of!(CmdlineOptions, merge_core_pages) == OFFSET_CMDLINE_OPTIONS__MERGE_CORE_PAGES);
    assert!(size_of::<MemSizeOptions>() == SIZEOF_MEMSIZE_OPTIONS);
    assert!(offset_of!(MemSizeOptions, dynamic_space_size) == OFFSET_MEMSIZE_OPTIONS__DYNAMIC_SPACE_SIZE);
    assert!(
        offset_of!(MemSizeOptions, thread_control_stack_size)
            == OFFSET_MEMSIZE_OPTIONS__THREAD_CONTROL_STACK_SIZE
    );
    assert!(offset_of!(MemSizeOptions, thread_tls_bytes) == OFFSET_MEMSIZE_OPTIONS__THREAD_TLS_BYTES);
    assert!(offset_of!(MemSizeOptions, present_in_core) == OFFSET_MEMSIZE_OPTIONS__PRESENT_IN_CORE);
    assert!(size_of::<LispStartupOptions>() == SIZEOF_LISP_STARTUP_OPTIONS);
};

/// bytes_per_tls_symbol: one word per symbol, or two with indirect TLS
/// loads (x86-64), where the symbol's value cell is addressed through
/// the thread's TLS block.
#[cfg(lisp_feature_tls_load_indirect)]
const BYTES_PER_TLS_SYMBOL: c_int = (N_WORD_BYTES * 2) as c_int;
#[cfg(not(lisp_feature_tls_load_indirect))]
const BYTES_PER_TLS_SYMBOL: c_int = N_WORD_BYTES as c_int;

unsafe extern "C" {
    // globals.h, and the values the option parser sets.
    static mut dynamic_space_size: usize;
    static mut thread_control_stack_size: c_uint;
    
    // thread.h
    static mut dynamic_values_bytes: c_int;
    // interr.h
    static mut lose_on_corruption_p: c_int;
    // runtime.c
    fn sb_stdout() -> *mut libc::FILE;
    // runtime.h / os-common.c
    fn checked_malloc(size: usize) -> *mut c_void;
    fn copied_string(string: *mut c_char) -> *mut c_char;
}

// ------------------------------------------------------------------
// Chattiness: the banner, --help, --version and --debug-environment.
// The texts are those of runtime.c, byte for byte.

/// Write BYTES to standard output, the way printf("%s") would.  The
/// stream is the C library's own (see sb_stdout in runtime.c) so that
/// this output shares its buffer and therefore its ordering with
/// whatever C code prints.
fn fwrite_bytes(stream: *mut libc::FILE, bytes: &[u8]) {
    // SAFETY: BYTES is valid for its length, and STREAM is an open
    // stream for the life of the process.  A write error has nowhere to
    // be reported, as with the printf calls this replaces.
    // SAFETY: per the enclosing function's contract.
    unsafe { libc::fwrite(bytes.as_ptr().cast(), 1, bytes.len(), stream) };
}

/// The C library's stdout, so that printing here goes through the same
/// stream as the C code's.
fn stdout() -> *mut libc::FILE {
    // SAFETY: runtime.c returns its own stdout, which is open for the
    // life of the process.
    unsafe { sb_stdout() }
}

/// N's decimal digits, padded to a width of two with spaces, as printf's
/// "%2d" renders a non-negative number.
fn format_field2(n: c_int) -> ([u8; 12], usize) {
    let mut buffer = [0u8; 12];
    let length = format_int(n, &mut buffer).len();
    let start = buffer.len() - length;
    // "%2d" wants a minimum width of two.
    if length < 2 {
        buffer[start - 1] = b' ';
        return (buffer, start - 1);
    }
    (buffer, start)
}

/// print_help(): the usage message, printed by --help.  The text is
/// runtime.c's, with the newline that puts() appended.
fn print_help() {
    let stream = stdout();
    fwrite_bytes(stream, HELP_TEXT.as_bytes());
}

const HELP_TEXT: &str = "Usage: sbcl [runtime-options] [toplevel-options] [user-options]
Common runtime options:
  --help                     Print this message and exit.
  --version                  Print version information and exit.
  --core <filename>          Use the specified core file instead of the default.
  --dynamic-space-size <MiB> Size of reserved dynamic space in megabytes.
  --control-stack-size <MiB> Size of reserved control stack in megabytes.
  --tls-limit                Maximum number of thread-local symbols.

Common toplevel options:
  --sysinit <filename>       System-wide init-file to use instead of default.
  --userinit <filename>      Per-user init-file to use instead of default.
  --no-sysinit               Inhibit processing of any system-wide init-file.
  --no-userinit              Inhibit processing of any per-user init-file.
  --disable-debugger         Invoke sb-ext:disable-debugger.
  --noprint                  Run a Read-Eval Loop without printing results.
  --script [<filename>]      Skip #! line, disable debugger, avoid verbosity.
  --quit                     Exit with code 0 after option processing.
  --non-interactive          Sets both --quit and --disable-debugger.
Common toplevel options that are processed in order:
  --eval <form>              Form to eval when processing this option.
  --load <filename>          File to load when processing this option.

User options are not processed by SBCL. All runtime options must
appear before toplevel options, and all toplevel options must
appear before user options.

For more information please refer to the SBCL User Manual, which
should be installed along with SBCL, and is also available from the
website <http://www.sbcl.org/>.

";

/// print_version(): the version message, printed by --version.
fn print_version() {
    let stream = stdout();
    fwrite_bytes(stream, b"SBCL ");
    fwrite_bytes(stream, SBCL_VERSION_STRING.as_bytes());
    fwrite_bytes(stream, b"\n");
}

/// print_banner(): the greeting of an interactive start, called by
/// initialize_lisp.  The version takes the place of the "%s" in
/// runtime.c's format.
#[unsafe(no_mangle)]
pub extern "C" fn print_banner() {
    let stream = stdout();
    fwrite_bytes(stream, BANNER_BEFORE_VERSION.as_bytes());
    fwrite_bytes(stream, SBCL_VERSION_STRING.as_bytes());
    fwrite_bytes(stream, BANNER_AFTER_VERSION.as_bytes());
}

const BANNER_BEFORE_VERSION: &str = "This is SBCL ";
const BANNER_AFTER_VERSION: &str = ", an implementation of ANSI Common Lisp.
More information about SBCL is available at <http://www.sbcl.org/>.

SBCL is free software, provided as is, with absolutely no warranty.
It is mostly in the public domain; some portions are provided under
BSD-style licenses.  See the CREDITS and COPYING files in the
distribution for more information.
";

/// One line of print_environment()'s dump: ";  %2d: \"%s\"\n".
///
/// # Safety
///
/// STRING must be NUL-terminated.
unsafe fn print_environment_entry(stream: *mut libc::FILE, n: c_int, string: *const c_char) {
    let (field, start) = format_field2(n);
    fwrite_bytes(stream, b";  ");
    fwrite_bytes(stream, &field[start..]);
    fwrite_bytes(stream, b": \"");
    // SAFETY: STRING is NUL-terminated, per the contract.  Its bytes are
    // printed as-is: an environment variable need not be UTF-8.
    fwrite_bytes(stream, unsafe { CStr::from_ptr(string) }.to_bytes());
    fwrite_bytes(stream, b"\"\n");
}

/// print_environment(): the --debug-environment dump of the argument
/// vector and the environment.
///
/// # Safety
///
/// ARGV must hold ARGC NUL-terminated strings, and ENVP must be a
/// NULL-terminated array of them.
unsafe fn print_environment(
    argc: c_int,
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
) {
    let stream = stdout();
    fwrite_bytes(stream, b"; Commandline arguments:\n");
    for n in 0..argc {
        // SAFETY: per the contract: each of the ARGC entries is a string.
        unsafe { print_environment_entry(stream, n, *argv.add(n as usize)) };
    }
    fwrite_bytes(stream, b";\n; Environment:\n");
    let mut n = 0;
    // SAFETY: per the contract: ENVP ends at the first NULL.
    unsafe {
        while !(*envp.add(n)).is_null() {
            print_environment_entry(stream, n as c_int, *envp.add(n));
            n += 1;
        }
    }
}

/// The bytes of the NUL-terminated string at S, for comparing with a
/// literal or handing to strtoul.
///
/// # Safety
///
/// S must be a NUL-terminated string.
unsafe fn cstr(s: *const c_char) -> &'static [u8] {
    // SAFETY: per the contract.
    unsafe { CStr::from_ptr(s) }.to_bytes()
}

// The globals the option parser writes.  They are `static mut`, so these
// setters keep the unsafety in one place; the option parser runs before
// any other thread exists, so there is no race to reason about.

/// Record that the banner should be suppressed.
fn suppress_banner() {
    // SAFETY: a plain global.
    unsafe { lisp_startup_options.noinform = 1 };
}

/// Record that corruption should be fatal.
fn lose_on_corruption() {
    // SAFETY: a plain global.
    unsafe { lose_on_corruption_p = 1 };
}

/// Set the reserved size of dynamic space, in bytes.
fn set_dynamic_space_size(bytes: usize) {
    // SAFETY: a plain global.
    unsafe { dynamic_space_size = bytes };
}

/// Set the reserved size of a thread's control stack, in bytes.
fn set_control_stack_size(bytes: usize) {
    // SAFETY: a plain global.
    unsafe { thread_control_stack_size = bytes as c_uint };
}

/// Set the size of a thread's TLS area, in bytes.
fn set_dynamic_values_bytes(bytes: c_int) {
    // SAFETY: a plain global.
    unsafe { dynamic_values_bytes = bytes };
}

/// strtoul(s, &tail, 0): the value and how many bytes were consumed.
///
/// The base is 16 with a 0x prefix, 8 with a leading 0, and 10
/// otherwise.  As with strtoul, leading whitespace is skipped, a sign is
/// honoured (a negative value wraps), and a value too large for the
/// return type saturates at its maximum.
fn strtoul_base0(s: &[u8]) -> (usize, usize) {
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut negative = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        negative = s[i] == b'-';
        i += 1;
    }
    // A "0x" prefix selects base 16 only if a hex digit follows it;
    // otherwise strtoul parses the "0" and leaves the tail at the "x".
    let (base, mut i) = if s[i..].starts_with(b"0x") || s[i..].starts_with(b"0X") {
        (16, i + 2)
    } else if s[i..].starts_with(b"0") {
        (8, i + 1)
    } else {
        (10, i)
    };
    let mut value: usize = 0;
    let mut overflowed = false;
    let digits_start = i;
    while let Some(&c) = s.get(i) {
        let digit = match c {
            b'0'..=b'9' => (c - b'0') as usize,
            b'a'..=b'f' => (c - b'a' + 10) as usize,
            b'A'..=b'F' => (c - b'A' + 10) as usize,
            _ => break,
        };
        if digit >= base {
            break;
        }
        match value.checked_mul(base).and_then(|v| v.checked_add(digit)) {
            Some(v) => value = v,
            None => overflowed = true,
        }
        i += 1;
    }
    if i == digits_start && base == 16 {
        // "0x" with no hex digits: the tail stops at the "x".
        i -= 1;
    }
    let value = if overflowed {
        usize::MAX
    } else if negative {
        value.wrapping_neg()
    } else {
        value
    };
    (value, i)
}

/// atoi(): the integer at the start of S, or 0 if there is none.
fn atoi(s: &[u8]) -> c_int {
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut negative = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        negative = s[i] == b'-';
        i += 1;
    }
    let mut value: c_int = 0;
    while let Some(&c) = s.get(i) {
        if !c.is_ascii_digit() {
            break;
        }
        value = value
            .wrapping_mul(10)
            .wrapping_add((c - b'0') as c_int);
        i += 1;
    }
    if negative { value.wrapping_neg() } else { value }
}

/// parse_size_arg(): ARG, scaled by an optional KB/MB/GB/TB (or KiB and
/// friends) suffix, which the caller names ARG_NAME in error messages.
///
/// # Safety
///
/// ARG and ARG_NAME must be NUL-terminated strings.
unsafe fn parse_size_arg(arg: *const c_char, arg_name: *const c_char) -> usize {
    // SAFETY: per the contract.
    let text = unsafe { cstr(arg) };
    let (mut res, consumed) = strtoul_base0(text);
    if consumed == 0 {
        lose_str2(b"%s argument is not a number: %s\0", arg_name, arg);
    }
    let tail = &text[consumed..];
    let mut power = 20;
    if !tail.is_empty() {
        let suffix_is = |want: &[u8]| tail.len() == want.len() && tail.eq_ignore_ascii_case(want);
        if suffix_is(b"KB") || suffix_is(b"KIB") {
            power = 10;
        } else if suffix_is(b"MB") || suffix_is(b"MIB") {
            power = 20;
        } else if suffix_is(b"GB") || suffix_is(b"GIB") {
            power = 30;
        } else if suffix_is(b"TB") || suffix_is(b"TIB") {
            power = 40;
        } else {
            lose_str2(
                b"%s argument has an unknown suffix: %s\0",
                arg_name,
                tail.as_ptr().cast(),
            );
        }
    }
    if res == 0 || res >= (usize::MAX >> power) {
        lose_str2(b"%s argument is out of range: %s\0", arg_name, arg);
    }
    res <<= power;
    res
}

/// is_memsize_arg(): if the argument at ARGV[ARGI] sets one of the memory
/// sizes, set it and return how many argv entries it consumed.  Zero
/// means the argument was not one of ours.
///
/// # Safety
///
/// ARGV must hold ARGC NUL-terminated strings.
unsafe fn is_memsize_arg(
    argv: *mut *mut c_char,
    argi: c_int,
    argc: c_int,
    merge_core_pages: &mut c_int,
) -> c_int {
    // SAFETY: per the contract, and ARGI < ARGC.
    let arg = unsafe { cstr(*argv.add(argi as usize)) };
    // The value of an option that takes one.
    //
    // SAFETY: the caller checked that ARGI + 1 < ARGC.
    let value = |argi: c_int| unsafe { *argv.add(argi as usize + 1) };
    if arg == b"--dynamic-space-size" {
        if argi + 1 >= argc {
            lose(b"missing argument for --dynamic-space-size\0");
        }
        // SAFETY: both are NUL-terminated strings.
        let bytes = unsafe { parse_size_arg(value(argi), c"--dynamic-space-size".as_ptr()) };
        set_dynamic_space_size(bytes);
        return 2; // the number of argv entries consumed
    }
    if arg == b"--control-stack-size" {
        if argi + 1 >= argc {
            lose(b"missing argument for --control-stack-size\0");
        }
        // SAFETY: as above.
        let bytes = unsafe { parse_size_arg(value(argi), c"--control-stack-size".as_ptr()) };
        set_control_stack_size(bytes);
        return 2;
    }
    // Not named "tls-size" because "size" is not the best measure of how
    // many symbols are allowed.
    if arg == b"--tls-limit" {
        if argi + 1 >= argc {
            lose(b"missing argument for --tls-limit\0");
        }
        // SAFETY: the value is a NUL-terminated string.
        let limit = unsafe { cstr(value(argi)) };
        set_dynamic_values_bytes(BYTES_PER_TLS_SYMBOL.wrapping_mul(atoi(limit)));
        return 2;
    }
    if arg == b"--merge-core-pages" {
        *merge_core_pages = 1;
        return 1;
    }
    if arg == b"--no-merge-core-pages" {
        *merge_core_pages = 0;
        return 1;
    }
    0
}

/// parse_argv(): interpret the runtime options, returning what
/// initialize_lisp needs to find and start the core.
///
/// MEMSIZE_OPTIONS describes the sizes baked into an embedded core.  When
/// they are present, only the options that can override them are parsed
/// and everything else is left for the application (see the comment in
/// the present_in_core branch below); otherwise parsing stops at the
/// first option that is not a runtime option, and that option and the
/// rest are passed through to Lisp.
///
/// # Safety
///
/// ARGV must hold ARGC NUL-terminated strings, ENVP likewise, and CORE
/// (when non-null) a NUL-terminated filename.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn parse_argv(
    memsize_options: MemSizeOptions,
    argc: c_int,
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
    core: *mut c_char,
) -> CmdlineOptions {
    debug_assert!(!argv.is_null(), "argv must be non-null");
    debug_assert!(!envp.is_null(), "envp must be non-null");
    // Assigned on every path below.
    let sbcl_argv: *mut *mut c_char;
    // Without LDB there is no lossage handler to enable.
    let mut disable_lossage_handler_p = !cfg!(lisp_feature_sb_ldb);
    let mut debug_environment_p = false;
    let mut merge_core_pages: c_int = -1;
    let mut core = core;
    let mut argi: c_int = 1;

    if memsize_options.present_in_core != 0 {
        // Our argument parsing is not (and cannot be) integrated with the
        // application's, but users still want to override the heap size.
        // So parse the memory size and core page merging options wherever
        // they occur, and strip them out; everything else is the
        // application's.  The conventional "--" stops the stripping, and
        // is itself passed through to be as uninvasive as possible.
        set_dynamic_space_size(memsize_options.dynamic_space_size);
        set_control_stack_size(memsize_options.thread_control_stack_size);
        set_dynamic_values_bytes(memsize_options.thread_tls_bytes as c_int);
        if memsize_options.present_in_core == 2 {
            let mut stop_parsing = false;
            let mut output_index: usize = 1;
            // SAFETY: one pointer per argument plus the binary and NULL.
            unsafe {
                sbcl_argv = checked_malloc((argc as usize + 1) * size_of::<*mut c_char>())
                    .cast::<*mut c_char>();
                *sbcl_argv = *argv;
            }
            while argi < argc {
                // SAFETY: ARGI < ARGC, and OUTPUT_INDEX stays within the
                // allocation because at most one entry is written per
                // input entry.
                // SAFETY: per the enclosing function's contract.
                unsafe {
                    if stop_parsing {
                        *sbcl_argv.add(output_index) = *argv.add(argi as usize);
                        output_index += 1;
                        argi += 1;
                    } else if cstr(*argv.add(argi as usize)) == b"--" {
                        // Keep the "--" itself, but parse nothing after it.
                        *sbcl_argv.add(output_index) = *argv.add(argi as usize);
                        output_index += 1;
                        argi += 1;
                        stop_parsing = true;
                    } else {
                        let n_consumed = is_memsize_arg(argv, argi, argc, &mut merge_core_pages);
                        if n_consumed != 0 {
                            argi += n_consumed; // eat it
                        } else {
                            *sbcl_argv.add(output_index) = *argv.add(argi as usize);
                            output_index += 1;
                            argi += 1;
                        }
                    }
                }
            }
            // SAFETY: OUTPUT_INDEX is the entry just past the last one.
            unsafe { *sbcl_argv.add(output_index) = ptr::null_mut() };
        } else {
            sbcl_argv = argv;
        }
    } else {
        let mut end_runtime_options = false;
        // Parse the options that we handle from C, stopping at the first
        // one that we do not, which is where the toplevel's begin.
        while argi < argc {
            // SAFETY: ARGI < ARGC, so this is one of the strings the
            // caller's argument vector holds.
            let arg = unsafe { cstr(*argv.add(argi as usize)) };
            if arg == b"--script" {
                // Both a runtime and a toplevel option: as a runtime
                // option it stands for --noinform.  This exits without
                // incrementing ARGI so that TOPLEVEL-INIT sees it.
                suppress_banner();
                lose_on_corruption();
                disable_lossage_handler_p = true;
                end_runtime_options = true;
                break;
            } else if arg == b"--noinform" {
                suppress_banner();
                argi += 1;
            } else if arg == b"--core" {
                if !core.is_null() {
                    lose(b"more than one core file specified\0");
                }
                argi += 1;
                if argi >= argc {
                    lose(b"missing filename for --core argument\0");
                }
                // SAFETY: ARGI < ARGC; COPIED_STRING keeps the name.
                core = unsafe { copied_string(*argv.add(argi as usize)) };
                argi += 1;
            } else if arg == b"--help" {
                // The usual convention: print the help and exit, ignoring
                // everything else.
                print_help();
                // SAFETY: exit() is always safe to call, and flushes.
                unsafe { libc::exit(0) };
            } else if arg == b"--version" {
                print_version();
                // SAFETY: as above.
                unsafe { libc::exit(0) };
            } else {
                // SAFETY: ARGV holds ARGC strings, per the contract.
                let n_consumed = unsafe { is_memsize_arg(argv, argi, argc, &mut merge_core_pages) };
                if n_consumed != 0 {
                    argi += n_consumed;
                } else if arg == b"--debug-environment" {
                    debug_environment_p = true;
                    argi += 1;
                } else if arg == b"--disable-ldb" {
                    disable_lossage_handler_p = true;
                    argi += 1;
                } else if arg == b"--lose-on-corruption" {
                    lose_on_corruption();
                    argi += 1;
                } else if arg == b"--end-runtime-options" {
                    end_runtime_options = true;
                    argi += 1;
                    break;
                } else {
                    // Not a runtime option, so this is where the
                    // toplevel's options (or the user's) begin.
                    break;
                }
            }
        }
        // Strip the options we handled, and make sure an out-of-place
        // --end-runtime-options is not silently passed on.
        // SAFETY: ARGV is NUL-terminated, so ARGV[ARGI] is readable even
        // when ARGI == ARGC.
        unsafe {
            let argi0 = *argv.add(argi as usize);
            let mut argj: usize = 1;
            // The arguments left, plus the binary and the terminating NULL.
            sbcl_argv = checked_malloc((2 + (argc - argi) as usize) * size_of::<*mut c_char>())
                .cast::<*mut c_char>();
            *sbcl_argv = *argv;
            while argi < argc {
                let arg = *argv.add(argi as usize);
                argi += 1;
                // Encountering --end-runtime-options for the first time
                // after we had to give up on runtime options means the
                // place where we gave up was a user error.
                if !end_runtime_options && cstr(arg) == b"--end-runtime-options" {
                    lose_str(b"bad runtime option \"%s\"\0", argi0);
                }
                *sbcl_argv.add(argj) = arg;
                argj += 1;
            }
            *sbcl_argv.add(argj) = ptr::null_mut();
        }
    }

    if debug_environment_p {
        // SAFETY: the original argument vector.
        unsafe { print_environment(argc, argv, envp) };
    }

    CmdlineOptions {
        core,
        argv: sbcl_argv,
        disable_lossage_handler_p,
        merge_core_pages,
    }
}

// ------------------------------------------------------------------
// Finding the runtime's own path and the core file.
//
// initialize_lisp (C) calls these in this order: search_for_executable to
// see whether argv[0] names an executable with an embedded core, dir_name
// to get the directory to look for contribs and the core relative to, and
// search_for_core to find sbcl.core when the command line did not name one.

unsafe extern "C" {
    /// The directory the core and contribs are looked for relative to;
    /// set by initialize_lisp before the search.
    static mut sbcl_runtime_home: *mut c_char;
    /// "../lib/sbcl", the contrib directory's place relative to the
    /// executable.  Its address is the string; read it with CStr.
    static libpath: c_char;
}

/// A malloced NUL-terminated string made of the concatenation of PARTS.
///
/// # Safety
///
/// The caller must free the result (with free(3), as the C code does).
unsafe fn concatenate(parts: &[&[u8]]) -> *mut c_char {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    // SAFETY: checked_malloc has no preconditions and does not return
    // null (it gives up on failure).
    let buffer = unsafe { checked_malloc(length + 1) }.cast::<c_char>();
    let mut offset = 0;
    for part in parts {
        // SAFETY: BUFFER has room for LENGTH + 1 bytes, and the parts add
        // up to at most LENGTH.
        unsafe {
            ptr::copy_nonoverlapping(part.as_ptr().cast::<c_char>(), buffer.add(offset), part.len());
            offset += part.len();
        }
    }
    // SAFETY: the last byte is the terminator's.
    unsafe { *buffer.add(length) = 0 };
    buffer
}

/// The bytes of a C string, without its terminator.  A null pointer is the
/// empty string, which is how the C code treats the environment variables
/// it reads.
///
/// # Safety
///
/// STRING must be null or NUL-terminated, and must not be modified or
/// freed while the result is still in use.
unsafe fn bytes_of<'a>(string: *const c_char) -> &'a [u8] {
    if string.is_null() {
        return b"";
    }
    // SAFETY: the caller's contract; the borrow lives as long as the C
    // string does, which is at least as long as any use here.
    unsafe { CStr::from_ptr(string).to_bytes() }
}

/// Does PATH exist?  This is access(2) with F_OK, which is what
/// search_for_executable asks; it does not care what kind of file it is.
///
/// # Safety
///
/// PATH must be a NUL-terminated string.
unsafe fn exists(path: *const c_char) -> bool {
    // SAFETY: per the contract.
    unsafe { libc::access(path, libc::F_OK) == 0 }
}

/// Does PATH exist, according to stat(2)?  This is the test
/// copied_existing_filename_or_null makes, and it differs from EXISTS in
/// that it fails for a path whose directory is not searchable.
///
/// # Safety
///
/// PATH must be a NUL-terminated string.
unsafe fn stat_succeeds(path: *const c_char) -> bool {
    let mut status = core::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: per the contract; stat fills in the buffer on success.
    unsafe { libc::stat(path, status.as_mut_ptr()) == 0 }
}

/// copied_existing_filename_or_null(): a malloced copy of FILENAME if it
/// exists, else null.
///
/// # Safety
///
/// FILENAME must be a NUL-terminated string.
unsafe fn copied_existing_filename_or_null(filename: *const c_char) -> *mut c_char {
    if unsafe { stat_succeeds(filename) } { // SAFETY: per the enclosing function's contract.
        // SAFETY: per the contract.
        unsafe { concatenate(&[bytes_of(filename)]) }
    } else {
        ptr::null_mut()
    }
}

/// copied_realpath(): an absolute, malloced copy of PATHNAME, with
/// symlinks resolved in builds that say so.
///
/// # Safety
///
/// PATHNAME must be a NUL-terminated string.
unsafe fn copied_realpath(pathname: *const c_char) -> *mut c_char {
    let mut buffer = [0u8; PATH_MAX + 1];
    let source = unsafe { // SAFETY: per the enclosing function's contract.
        if *pathname.cast::<u8>() != b'/' {
            // realpath() is not counted on to return an absolute path, so
            // the current directory is put in front of a relative one.
            if libc::getcwd(buffer.as_mut_ptr().cast(), PATH_MAX + 1).is_null() {
                return ptr::null_mut();
            }
            let length = buffer.iter().position(|&b| b == 0).unwrap_or(PATH_MAX);
            // snprintf(buffer + length, ... - length, "/%s", pathname):
            // truncates rather than overflowing, as the C code does.
            let name = bytes_of(pathname);
            let room = PATH_MAX.saturating_sub(length + 1);
            let copied = name.len().min(room);
            buffer[length] = b'/';
            buffer[length + 1..length + 1 + copied].copy_from_slice(&name[..copied]);
            buffer[length + 1 + copied] = 0;
            buffer.as_ptr().cast::<c_char>()
        } else {
            pathname
        }
    };
    // SAFETY: checked_malloc returns PATH_MAX + 1 usable bytes.
    let tidy = unsafe { checked_malloc(PATH_MAX + 1) }.cast::<c_char>();
    if cfg!(lisp_feature_ansi_compliant_load_truename) {
        // SAFETY: SOURCE is a NUL-terminated path and TIDY has room for
        // PATH_MAX bytes; realpath reports failure by returning null.
        if unsafe { libc::realpath(source, tidy) }.is_null() {
            // SAFETY: per the enclosing function's contract.
            unsafe { libc::free(tidy.cast()) };
            return ptr::null_mut();
        }
    } else {
        // LISP_FEATURE_ANSI_COMPLIANT_LOAD_TRUENAME is what makes SBCL
        // resolve the path at all; without it the name is only made
        // absolute.
        let name = unsafe { bytes_of(source) }; // SAFETY: per the enclosing function's contract.
        debug_assert!(name.len() < PATH_MAX, "the name cannot overflow TIDY");
        // SAFETY: per the enclosing function's contract.
        unsafe {
            ptr::copy_nonoverlapping(name.as_ptr().cast::<c_char>(), tidy, name.len());
            *tidy.add(name.len()) = 0;
        }
    }
    tidy
}

/// dir_name(): the directory part of PATH, including its trailing slash,
/// as a malloced string; null if PATH has no directory part at all.  This
/// is what turns argv[0] into the place where contribs and the core are
/// looked for.
///
/// # Safety
///
/// PATH must be null or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dir_name(path: *mut c_char) -> *mut c_char {
    // A null path is not a mistake: dir_name answers null for it, and the
    // test suite asks.
    if path.is_null() {
        return ptr::null_mut();
    }
    // The win32 runtime splits on backslashes instead.
    let separator = if cfg!(lisp_feature_win32) { b'\\' } else { b'/' };
    let bytes = unsafe { bytes_of(path) }; // SAFETY: per the enclosing function's contract.
    match bytes.iter().rposition(|&b| b == separator) {
        // The slash stays in the result: "/a/b/c" has the directory "/a/b/".
        // SAFETY: per the enclosing function's contract.
        Some(slash) => unsafe { concatenate(&[&bytes[..=slash]]) },
        None => ptr::null_mut(),
    }
}

/// The PATH entry at INDEX, split as search_for_executable splits it: on
/// ':', where an empty entry is a real (empty) entry - the C code turns it
/// into "/<name>" - but the one after a trailing ':' is not seen at all.
fn path_entry(path: &[u8], index: usize) -> Option<&[u8]> {
    let mut entries = path.split(|&b| b == b':');
    let mut position = 0;
    loop {
        let entry = entries.next()?;
        let last = entries.clone().next().is_none();
        if position == index {
            // A trailing ':' leaves an empty final entry that the C loop,
            // which looks for the next ':' with strchr(), never sees.  An
            // empty entry anywhere else is a real one.
            return if last && entry.is_empty() {
                None
            } else {
                Some(entry)
            };
        }
        position += 1;
    }
}

/// The first "<PATH entry>/<argv0>" that exists, resolved with
/// copied_realpath, or null.  The existence test is a parameter so that
/// the way PATH is split can be tested without a filesystem.
///
/// # Safety
///
/// ARGV0 must be a NUL-terminated string.
unsafe fn search_path(
    argv0: *const c_char,
    path: &[u8],
    mut exists: impl FnMut(&[u8]) -> bool,
) -> *mut c_char {
    let mut buffer = [0u8; PATH_MAX + 1];
    let name = unsafe { bytes_of(argv0) }; // SAFETY: per the enclosing function's contract.
    for index in 0.. {
        let Some(entry) = path_entry(path, index) else {
            break;
        };
        // snprintf(buffer, ..., "%s/%s", entry, argv0), truncating rather
        // than overflowing when PATH is nearly a page of characters.
        let room = PATH_MAX.saturating_sub(entry.len() + 1);
        let copied = name.len().min(room);
        buffer[..entry.len()].copy_from_slice(entry);
        buffer[entry.len()] = b'/';
        buffer[entry.len() + 1..entry.len() + 1 + copied].copy_from_slice(&name[..copied]);
        let length = entry.len() + 1 + copied;
        if exists(&buffer[..length]) {
            buffer[length] = 0;
            // SAFETY: the buffer is a NUL-terminated path now.
            return unsafe { copied_realpath(buffer.as_ptr().cast()) };
        }
    }
    ptr::null_mut()
}

/// search_for_executable(): where argv[0] names an executable, its
/// absolute path.  This is only used when os_get_runtime_executable_path()
/// comes up empty (it reads /proc/self/exe on Linux, which is why the
/// usual path does not come through here).
///
/// # Safety
///
/// ARGV0 must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn search_for_executable(argv0: *const c_char) -> *mut c_char {
    debug_assert!(!argv0.is_null(), "argv0 must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let name = bytes_of(argv0);
        // A slash means it is a path already; if it exists it is the one.
        if name.contains(&b'/') && exists(argv0) {
            return copied_realpath(argv0);
        }
        // An absolute path that does not exist is not worth searching for.
        if name.first() == Some(&b'/') {
            return ptr::null_mut();
        }
        // Otherwise look for it under each directory in PATH.
        let path = libc::getenv(c"PATH".as_ptr());
        if path.is_null() {
            return ptr::null_mut();
        }
        search_path(argv0, bytes_of(path), |candidate| {
            let mut terminated = [0u8; PATH_MAX + 1];
            terminated[..candidate.len()].copy_from_slice(candidate);
            // SAFETY: TERMINATED is NUL-terminated by its zeroed tail.
            exists(terminated.as_ptr().cast())
        })
    }
}

/// search_for_core(): the core file to load, as a malloced string, when
/// the command line did not name one.  See SB-MANUAL:@FINDING-PARTS-OF-SBCL
/// for the order, which is $SBCL_HOME, then the installed location
/// relative to the runtime, then next to the runtime, then the current
/// directory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn search_for_core() -> *mut c_char {
    const STEM: &[u8] = b"/sbcl.core";
    // SAFETY: the globals are set by initialize_lisp before it calls this,
    // and the environment strings are the C library's.
    unsafe {
        // $SBCL_HOME has to name an existing directory; note that it is the
        // value that is checked, not the variable's name.
        let home_value = libc::getenv(c"SBCL_HOME".as_ptr());
        let home = bytes_of(home_value);
        if !home.is_empty() && stat_succeeds(home_value) {
            let core = copied_existing_filename_or_null(
                concatenate(&[home, STEM]).cast_const(),
            );
            if !core.is_null() {
                return core;
            }
        }
        let runtime_home = sbcl_runtime_home;
        debug_assert!(
            !runtime_home.is_null(),
            "initialize_lisp sets sbcl_runtime_home before searching"
        );
        if !runtime_home.is_null() {
            let runtime_home = bytes_of(runtime_home);
            // <sbcl-bin-dir>/../lib/sbcl/sbcl.core
            let installed = concatenate(&[runtime_home, bytes_of(&raw const libpath), STEM]);
            let core = copied_existing_filename_or_null(installed.cast_const());
            if !core.is_null() {
                return core;
            }
            // <sbcl-bin-dir>/sbcl.core
            let beside = concatenate(&[runtime_home, STEM]);
            let core = copied_existing_filename_or_null(beside.cast_const());
            if !core.is_null() {
                return core;
            }
        }
        // ./sbcl.core
        copied_existing_filename_or_null(c"sbcl.core".as_ptr())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strtoul_is_base_zero() {
        assert_eq!(strtoul_base0(b"16"), (16, 2));
        assert_eq!(strtoul_base0(b"0x10"), (16, 4));
        assert_eq!(strtoul_base0(b"0X10"), (16, 4));
        assert_eq!(strtoul_base0(b"010"), (8, 3));
        assert_eq!(strtoul_base0(b"0"), (0, 1));
        // "0x" with no digits is just a "0" to strtoul.
        assert_eq!(strtoul_base0(b"0x"), (0, 1));
        assert_eq!(strtoul_base0(b" 12x"), (12, 3));
        assert_eq!(strtoul_base0(b"+7"), (7, 2));
        assert_eq!(strtoul_base0(b"-1"), (usize::MAX, 2));
        assert_eq!(strtoul_base0(b"1"), (1, 1));
        assert_eq!(strtoul_base0(b""), (0, 0));
        assert_eq!(strtoul_base0(b"xyz"), (0, 0));
        assert_eq!(strtoul_base0(b"18446744073709551616"), (usize::MAX, 20));
    }

    #[test]
    fn field2_renders_like_printf() {
        fn assert_field(n: c_int, want: &[u8]) {
            let (buffer, start) = format_field2(n);
            assert_eq!(&buffer[start..], want);
        }
        assert_field(0, b" 0");
        assert_field(7, b" 7");
        assert_field(12, b"12");
        assert_field(123, b"123");
        assert_field(4242, b"4242");
    }

    #[test]
    fn atoi_stops_at_the_first_non_digit() {
        assert_eq!(atoi(b"1024"), 1024);
        assert_eq!(atoi(b" 12km"), 12);
        assert_eq!(atoi(b"-3"), -3);
        assert_eq!(atoi(b""), 0);
        assert_eq!(atoi(b"no digits"), 0);
    }

    #[test]
    fn sizes_take_suffixes() {
        // SAFETY: the arguments are all NUL-terminated literals.
        unsafe {
            let name = c"--size".as_ptr();
            assert_eq!(parse_size_arg(c"8".as_ptr(), name), 8 << 20);
            assert_eq!(parse_size_arg(c"8MB".as_ptr(), name), 8 << 20);
            assert_eq!(parse_size_arg(c"8mib".as_ptr(), name), 8 << 20);
            assert_eq!(parse_size_arg(c"8KB".as_ptr(), name), 8 << 10);
            assert_eq!(parse_size_arg(c"2gb".as_ptr(), name), 2 << 30);
            assert_eq!(parse_size_arg(c"1TB".as_ptr(), name), 1 << 40);
            // 0x prefix and a sign, as strtoul accepts.
            assert_eq!(parse_size_arg(c"0x10".as_ptr(), name), 0x10 << 20);
            assert_eq!(parse_size_arg(c"+4".as_ptr(), name), 4 << 20);
        }
    }

    #[test]
    #[should_panic]
    fn a_bare_number_is_not_a_size() {
        // SAFETY: as above.
        unsafe { parse_size_arg(c"8XB".as_ptr(), c"--size".as_ptr()) };
    }

    /// A malloced C string, read back as bytes, and freed.
    fn c_string_of(bytes: &[u8]) -> *mut c_char {
        // SAFETY: checked_malloc has no preconditions.
        let string = unsafe { concatenate(&[bytes]) };
        assert_eq!(
            // SAFETY: the pointer is NUL-terminated, as its producer guarantees.
            unsafe { CStr::from_ptr(string) }.to_bytes(),
            bytes,
            "the copy is not the string"
        );
        string
    }

    #[test]
    fn path_entries_split_on_colons() {
        assert_eq!(path_entry(b"/a:/b", 0), Some(&b"/a"[..]));
        assert_eq!(path_entry(b"/a:/b", 1), Some(&b"/b"[..]));
        assert_eq!(path_entry(b"/a:/b", 2), None);
        // A trailing colon ends the list: the C loop that splits on
        // strchr() never reaches the empty entry after it.
        assert_eq!(path_entry(b"/a:", 0), Some(&b"/a"[..]));
        assert_eq!(path_entry(b"/a:", 1), None);
        // An empty entry in the middle is a real one; the C code builds
        // "/<name>" from it rather than treating it as the current
        // directory.
        assert_eq!(path_entry(b"/a::/c", 1), Some(&b""[..]));
        // An unset or empty PATH has no entries at all.
        assert_eq!(path_entry(b"", 0), None);
    }

    #[test]
    fn dir_name_keeps_the_trailing_slash() {
        // "/a/b/c" has the directory "/a/b/"; a name with no slash has
        // none, and dir_name says so with null rather than "".
        let cases: &[(&[u8], Option<&[u8]>)] = &[
            (b"/a/b/c", Some(b"/a/b/")),
            (b"/a", Some(b"/")),
            (b"/", Some(b"/")),
            (b"/a/b/", Some(b"/a/b/")),
            (b"a/b", Some(b"a/")),
            (b"abc", None),
            (b"", None),
        ];
        for (path, expected) in cases {
            let path = c_string_of(path);
            // SAFETY: PATH is a C string.
            let result = unsafe { dir_name(path) };
            match expected {
                None => assert!(result.is_null(), "expected null for {path:?}"),
                Some(expected) => {
                    // SAFETY: dir_name returns a NUL-terminated string.
                    let got = unsafe { CStr::from_ptr(result) }.to_bytes();
                    assert_eq!(got, *expected, "dir_name of the case above");
                    // SAFETY: both are malloced by checked_malloc.
                    unsafe { libc::free(result.cast()) };
                }
            }
            // SAFETY: malloced by checked_malloc.
            unsafe { libc::free(path.cast()) };
        }
    }

    #[test]
    fn dir_name_of_null_is_null() {
        // SAFETY: dir_name accepts null.
        assert!(unsafe { dir_name(ptr::null_mut()) }.is_null());
    }

    #[test]
    #[should_panic]
    fn zero_is_out_of_range() {
        // SAFETY: as above.
        unsafe { parse_size_arg(c"0".as_ptr(), c"--size".as_ptr()) };
    }
}

/// `lisp_gc_strategy_id()`: which GC the core was built for, so that a core
/// and a runtime that disagree say so instead of misbehaving.
#[unsafe(no_mangle)]
pub extern "C" fn lisp_gc_strategy_id() -> c_int {
    crate::genesis::GC_STRATEGY_ID as c_int
}

/// `utf8_into_simple_character_string()`: decode UTF-8 into a Lisp string's
/// storage, assuming the output is long enough and the input well-formed.
///
/// # Safety
///
/// INPUT must be readable for IN_LEN bytes, and OUTPUT writable for as many
/// `u32` characters as the input has.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn utf8_into_simple_character_string(
    input: *const u8,
    in_len: usize,
    output: *mut u32,
) -> usize {
    debug_assert!(!input.is_null(), "input must be non-null");
    debug_assert!(!output.is_null(), "output must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let mut in_ = input;
        let end = input.add(in_len);
        let out_start = output;
        let mut out = output;
        while in_ < end {
            let first = *in_;
            in_ = in_.add(1);
            let c: u32;
            if first < 0x80 {
                // 1-byte sequence (0xxxxxxx)
                c = first as u32;
            } else if first < 0xE0 {
                // 2-byte sequence (110xxxxx 10xxxxxx)
                c = ((first as u32 & 0x1F) << 6) | (*in_ as u32 & 0x3F);
                in_ = in_.add(1);
            } else if first < 0xF0 {
                // 3-byte sequence (1110xxxx 10xxxxxx 10xxxxxx)
                c = ((first as u32 & 0x0F) << 12)
                    | ((*in_ as u32 & 0x3F) << 6)
                    | (*in_.add(1) as u32 & 0x3F);
                in_ = in_.add(2);
            } else {
                // 4-byte sequence (11110xxx 10xxxxxx 10xxxxxx 10xxxxxx)
                c = ((first as u32 & 0x07) << 18)
                    | ((*in_ as u32 & 0x3F) << 12)
                    | ((*in_.add(1) as u32 & 0x3F) << 6)
                    | (*in_.add(2) as u32 & 0x3F);
                in_ = in_.add(3);
            }
            *out = c;
            out = out.add(1);
        }
        out.offset_from(out_start) as usize
    }
}

// ------------------------------------------------------------------
// initialize_lisp: the startup driver.

/// `sbcl_runtime`: the path this executable was started from, if it can be
/// found.  os-common.c and the core reader refer to it by name.
#[unsafe(no_mangle)]
pub static mut sbcl_runtime: *mut c_char = core::ptr::null_mut();

/// `core_string`: the core file the image was started from, which Lisp reads
/// back through an alien.
#[unsafe(no_mangle)]
pub static mut core_string: *mut c_char = core::ptr::null_mut();

/// `posix_argv`: the argv Lisp sees, after the runtime's own options are
/// removed from it.
#[unsafe(no_mangle)]
pub static mut posix_argv: *mut *mut c_char = core::ptr::null_mut();

/// `lisp_init_time`: when the runtime started, which Lisp subtracts to get an
/// uptime (src/code/unix.lisp reads it as a struct timespec).
#[unsafe(no_mangle)]
pub static mut lisp_init_time: Timespec = Timespec { tv_sec: 0, tv_nsec: 0 };

/// `struct timespec`, as the C library and `(struct timespec)` in Lisp see it.
#[repr(C)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// `struct initfunctions`: what load_core_file hands back - the initial
/// function and the linkage vector the alien runtime is built from.
#[repr(C)]
pub struct InitFunctions {
    pub c_linkage_count: crate::support::Lispobj,
    pub c_linkage_vector: crate::support::Lispobj,
    pub tls_map_starting_offset: crate::support::Lispobj,
    pub lispfun: crate::support::Lispobj,
}

const _: () = assert!(
    core::mem::size_of::<InitFunctions>() == crate::offsets::SIZEOF_INITFUNCTIONS,
    "InitFunctions does not match struct initfunctions"
);
const _: () = assert!(
    core::mem::size_of::<Timespec>() == crate::offsets::SIZEOF_TIMESPEC,
    "Timespec does not match struct timespec"
);

unsafe extern "C" {
    fn clock_gettime(clock_id: c_int, tp: *mut Timespec) -> c_int;
    fn os_preinit(argv: *mut *mut c_char, envp: *mut *mut c_char) -> c_int;
    fn interrupt_init();
    fn pthread_sigmask(how: c_int, set: *const SigSet, old: *mut SigSet) -> c_int;
    static blockable_sigset: SigSet;
    fn os_get_runtime_executable_path() -> *mut c_char;
    fn search_for_embedded_core(
        filename: *mut c_char,
        memsize_options: *mut MemSizeOptions,
    ) -> i64;
    fn os_init();
    fn allocate_hardwired_spaces(soft: bool) -> bool;
    fn gc_init();
    fn load_core_file(file: *mut c_char, file_offset: i64, merge_core_pages: c_int) -> InitFunctions;
    fn tzset();
    fn enable_lossage_handler();
    static mut undefined_alien_address: *mut c_void;
    static os_reported_page_size: c_int;
    fn os_link_runtime(vector: crate::support::Lispobj, count: crate::support::Lispobj);
    fn write_protect_immobile_space();
    #[cfg(lisp_feature_sb_safepoint)]
    fn safepoint_init();
    fn arch_install_interrupt_handlers();
    fn os_install_interrupt_handlers();
    fn ll_install_handler(
        signal: c_int,
        handler: Option<unsafe extern "C" fn(c_int, *mut c_void, *mut c_void)>,
    );
    fn create_main_lisp_thread(lispfun: crate::support::Lispobj);
    fn free(ptr: *mut c_void);
    fn strcmp(a: *const c_char, b: *const c_char) -> c_int;
    fn fflush(stream: *mut c_void) -> c_int;
    fn os_alloc_gc_space(
        space_id: c_int,
        attributes: c_int,
        addr: *mut u8,
        length: usize,
    ) -> *mut u8;
    fn sb_query_os_page_size();
    #[cfg(lisp_feature_sb_safepoint)]
    fn thruption_handler(signal: c_int, info: *mut c_void, context: *mut c_void);
    #[cfg(all(not(lisp_feature_sb_safepoint), lisp_feature_sb_thread))]
    fn sig_stop_for_gc_handler(signal: c_int, info: *mut c_void, context: *mut c_void);
}

/// `sigset_t`, as glibc declares it (1024 bits).
#[repr(C)]
pub struct SigSet([u64; 16]);

const SIG_SETMASK: c_int = 2;

const SIG_STOP_FOR_GC: c_int = crate::offsets::SIG_STOP_FOR_GC as c_int;
const CLOCK_MONOTONIC_COARSE: c_int = 6;
const MOVABLE: c_int = 2;
const IS_GUARD_PAGE: c_int = 8;
const BACKEND_PAGE_BYTES: usize = 4096;
const CONTROL_STACK_ALIGNMENT_BYTES: usize = 16;

/// `initialize_lisp`: from argc to Lisp.  Everything the port has built is
/// started here, in the C order, because the order is what the runtime's
/// initial state depends on.
///
/// # Safety
///
/// The process's entry point, called once.
///
/// Not part of the standalone debugger's library: ldb has its own main, and
/// the pieces this drives are not linked into it.
#[cfg(not(feature = "ldb"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn initialize_lisp(
    argc: c_int,
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
) -> c_int {
    debug_assert!(!argv.is_null(), "argv must be non-null");
    // SAFETY: per the contract.
    unsafe {
        clock_gettime(CLOCK_MONOTONIC_COARSE, &raw mut lisp_init_time);

        let mut core: *mut c_char = core::ptr::null_mut();
        let mut embedded_core_offset: i64 = 0;

        // Only the flag says whether a core's own sizes were found; the
        // sizes themselves live in the runtime's globals.
        let mut memsize_options: MemSizeOptions = core::mem::zeroed();
        memsize_options.present_in_core = 0;
        sb_query_os_page_size();

        let have_hardwired_spaces = os_preinit(argv, envp) != 0;

        interrupt_init();
        // SETMASK rather than BLOCK, to clear the inherited sigmask.
        pthread_sigmask(SIG_SETMASK, &raw const blockable_sigset, core::ptr::null_mut());

        // Does this executable have an embedded core?  That also populates the
        // runtime options the core carries.
        sbcl_runtime = os_get_runtime_executable_path();
        if !sbcl_runtime.is_null() {
            let offset = search_for_embedded_core(sbcl_runtime, &mut memsize_options);
            if offset != -1 {
                core = sbcl_runtime;
                embedded_core_offset = offset;
            }
        }

        if core.is_null() {
            let exe_path = search_for_executable(*argv);
            let same = !exe_path.is_null()
                && !sbcl_runtime.is_null()
                && strcmp(sbcl_runtime, exe_path) == 0;
            if !exe_path.is_null() && !same {
                let offset = search_for_embedded_core(exe_path, &mut memsize_options);
                if offset != -1 {
                    free(core as *mut c_void);
                    sbcl_runtime = exe_path;
                    core = exe_path;
                    embedded_core_offset = offset;
                } else {
                    if sbcl_runtime.is_null() {
                        sbcl_runtime = exe_path;
                    } else {
                        free(exe_path as *mut c_void);
                    }
                }
            } else {
                free(exe_path as *mut c_void);
            }
        }

        // Where the runtime's own files live: the directory of argv[0], else
        // of the executable, else the configured library path.
        sbcl_runtime_home = dir_name(*argv);
        if sbcl_runtime_home.is_null() {
            sbcl_runtime_home = dir_name(sbcl_runtime);
            if sbcl_runtime_home.is_null() {
                sbcl_runtime_home = &libpath as *const c_char as *mut c_char;
            }
        }

        let options = parse_argv(memsize_options, argc, argv, envp, core);

        // Align down to a multiple of the page size, and of the stack
        // alignment.
        let space = &raw mut dynamic_space_size;
        *space &= !(BACKEND_PAGE_BYTES - 1);
        *space &= !(crate::genesis::GENCGC_PAGE_BYTES as usize - 1);
        let stack = &raw mut thread_control_stack_size;
        *stack &= !(CONTROL_STACK_ALIGNMENT_BYTES as u32 - 1);

        os_init();
        crate::print::dyndebug_init();
        // FIXME: if 'have' is 0 and disabling ASLR is disabled we haven't
        // exec'd nor unmapped the mappings already obtained, so it is
        // unhelpful to try again here.
        if !have_hardwired_spaces {
            allocate_hardwired_spaces(true);
        }
        gc_init();

        // If no core was specified, look for one.
        core = options.core;
        if core.is_null() {
            core = search_for_core();
            if core.is_null() {
                // Try resolving symlinks.
                if !sbcl_runtime.is_null() {
                    if !core::ptr::eq(sbcl_runtime_home, &raw const libpath) {
                        free(sbcl_runtime_home as *mut c_void);
                    }
                    let real = crate::wrap::sb_realpath(sbcl_runtime);
                    if real.is_null() {
                        lose(b"Can't find sbcl.core\n");
                    }
                    sbcl_runtime_home = dir_name(real);
                    free(real as *mut c_void);
                    if sbcl_runtime_home.is_null() {
                        lose(b"Can't find sbcl.core\n");
                    }
                    core = search_for_core();
                    if core.is_null() {
                        lose(b"Can't find sbcl.core\n");
                    }
                } else {
                    lose(b"Can't find sbcl.core\n");
                }
            }
        }

        if embedded_core_offset != 0 {
            lisp_startup_options.noinform = 1;
        }

        if lisp_startup_options.noinform == 0 {
            print_banner();
            fflush(stdout() as *mut c_void);
        }

        if embedded_core_offset == 0 {
            // A last attempt at recognizing an embedded core, so that a file
            // with an embedded core is a valid --core argument.
            let offset = search_for_embedded_core(core, core::ptr::null_mut());
            if offset != -1 {
                embedded_core_offset = offset;
            }
        }

        crate::globals::globals_init();

        // Doing this right after the core is located, and before any random
        // malloc, improves the chance of mapping dynamic space at the
        // preferred address when it is movable.
        let initfun = load_core_file(core, embedded_core_offset, options.merge_core_pages);
        if initfun.lispfun == 0 {
            lose(b"couldn't find initial function\n");
        }

        tzset();

        if !options.disable_lossage_handler_p {
            enable_lossage_handler();
        }

        // The address of undefined_alien is unimportant, so leave it until
        // last to allocate.
        undefined_alien_address = os_alloc_gc_space(
            0,
            MOVABLE | IS_GUARD_PAGE,
            core::ptr::null_mut(),
            os_reported_page_size as usize,
        )
        .cast();
        if undefined_alien_address.is_null() {
            lose(b"could not allocate guard page for undefined alien\n");
        }
        os_link_runtime(initfun.c_linkage_vector, initfun.c_linkage_count);

        write_protect_immobile_space();

        #[cfg(lisp_feature_sb_safepoint)]
        safepoint_init();

        arch_install_interrupt_handlers();
        os_install_interrupt_handlers();
        #[cfg(lisp_feature_sb_safepoint)]
        ll_install_handler(SIGURG, Some(thruption_handler));
        #[cfg(all(not(lisp_feature_sb_safepoint), lisp_feature_sb_thread))]
        ll_install_handler(SIG_STOP_FOR_GC, Some(sig_stop_for_gc_handler));

        // Pass the core filename and the processed argv into Lisp; they are
        // processed further there.
        core_string = core;
        posix_argv = options.argv;

        create_main_lisp_thread(initfun.lispfun);
        0
    }
}
