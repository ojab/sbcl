//! Port of runtime.c's command line handling: parse_size_arg,
//! is_memsize_arg and parse_argv, which decide what becomes of each
//! runtime option before initialize_lisp maps the core.
//!
//! The chattiness (print_help, print_version, print_banner and
//! print_environment) comes along, since the option parser is what makes
//! it print.  initialize_lisp and the core search (search_for_core,
//! search_for_executable) stay in C: they are about finding and starting
//! an image rather than about reading the command line.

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
    SIZEOF_CMDLINE_OPTIONS, SIZEOF_LISP_STARTUP_OPTIONS, SIZEOF_MEMSIZE_OPTIONS,
};
use crate::support::{N_WORD_BYTES, lose, lose_str, lose_str2};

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
    dynamic_space_size: usize,
    thread_control_stack_size: usize,
    thread_tls_bytes: usize,
    present_in_core: c_int,
}

/// Must match `struct lisp_startup_options` in globals.h.
#[repr(C)]
struct LispStartupOptions {
    noinform: c_char,
}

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
    static mut lisp_startup_options: LispStartupOptions;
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
fn format_field2(n: c_int) -> ([u8; 10], usize) {
    let mut buffer = [0u8; 10];
    let mut start = buffer.len();
    let mut value = n as u32;
    loop {
        start -= 1;
        buffer[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    if buffer.len() - start < 2 {
        start -= 1;
        buffer[start] = b' ';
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

    #[test]
    #[should_panic]
    fn zero_is_out_of_range() {
        // SAFETY: as above.
        unsafe { parse_size_arg(c"0".as_ptr(), c"--size".as_ptr()) };
    }
}
