//! Port of the unix half of wrap.c: thin wrappers around low-level
//! operations that Lisp calls directly.
//!
//! The win32 half (sb_select, the trig wrappers) stays in C, as does
//! the whole file for `USE_RUST_RUNTIME=no`; see GNUmakefile.
//!
//! `struct stat_wrapper` is SBCL's own OS-independent view of stat(2),
//! so mirroring it is safe - unlike mirroring a libc struct.  The C
//! definition lives in wrap.h.

use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;

use libc::{DIR, FILE, gid_t, mode_t, off_t, uid_t};

/// Must match `struct stat_wrapper` in wrap.h.
#[repr(C)]
pub struct StatWrapper {
    pub wrapped_st_dev: usize,      // uword_t
    pub wrapped_st_ino: libc::ino_t, // wst_ino_t
    pub wrapped_st_mode: mode_t,
    pub wrapped_st_nlink: libc::nlink_t, // wst_nlink_t
    pub wrapped_st_uid: uid_t,
    pub wrapped_st_gid: gid_t,
    pub wrapped_st_rdev: usize,     // uword_t
    pub wrapped_st_size: off_t,     // wst_off_t
    pub wrapped_st_blksize: usize,  // uword_t
    pub wrapped_st_blocks: usize,   // uword_t
    pub wrapped_st_atime: libc::time_t,
    pub wrapped_st_mtime: libc::time_t,
    pub wrapped_st_ctime: libc::time_t,
}

// A wrong StatWrapper layout would silently corrupt every value Lisp
// decodes from stat(2), so the C side carries a _Static_assert on the
// struct's size (see wrap.h) and the test suite compares the decoded
// values against independently known ones.

fn copy_to_stat_wrapper(to: &mut StatWrapper, from: &libc::stat) {
    to.wrapped_st_dev = from.st_dev as usize;
    to.wrapped_st_ino = from.st_ino;
    to.wrapped_st_mode = from.st_mode;
    to.wrapped_st_nlink = from.st_nlink;
    to.wrapped_st_uid = from.st_uid;
    to.wrapped_st_gid = from.st_gid;
    to.wrapped_st_rdev = from.st_rdev as usize;
    to.wrapped_st_size = from.st_size as off_t;
    to.wrapped_st_blksize = from.st_blksize as usize;
    to.wrapped_st_blocks = from.st_blocks as usize;
    to.wrapped_st_atime = from.st_atime;
    to.wrapped_st_mtime = from.st_mtime;
    to.wrapped_st_ctime = from.st_ctime;
}

/// A wrapped version of readlink(2): if PATH is a symlink, return a
/// newly allocated string holding its target; otherwise (or for a
/// broken link) return NULL with errno set.
///
/// # Safety
///
/// PATH must point to a NUL-terminated string.  The result, if
/// non-null, must be released with free().
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wrapped_readlink(path: *mut c_char) -> *mut c_char {
    debug_assert!(!path.is_null(), "path must be non-null");
    // SAFETY: per the contract.
    unsafe {
        let mut bufsiz = libc::strlen(path) + 16;
        loop {
            let result = libc::malloc(bufsiz) as *mut c_char;
            if result.is_null() {
                return null_mut();
            }
            let n_read = libc::readlink(path, result, bufsiz);
            if n_read < 0 {
                libc::free(result as *mut c_void);
                return null_mut();
            }
            if (n_read as usize) < bufsiz {
                *result.add(n_read as usize) = 0;
                return result;
            }
            libc::free(result as *mut c_void);
            bufsiz *= 2;
        }
    }
}

/// # Safety
///
/// PATH must point to a NUL-terminated string.  The result, if
/// non-null, must be released with free().
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_realpath(path: *mut c_char) -> *mut c_char {
    debug_assert!(!path.is_null(), "path must be non-null");
    // SAFETY: per the contract; PATH_MAX buffer as in the C version.
    unsafe {
        let ret = libc::calloc(libc::PATH_MAX as usize, 1) as *mut c_char;
        if ret.is_null() {
            return null_mut();
        }
        if libc::realpath(path, ret).is_null() {
            let errnum = errno();
            libc::free(ret as *mut c_void);
            set_errno(errnum);
            return null_mut();
        }
        ret
    }
}

fn errno() -> c_int {
    // SAFETY: __errno_location always returns a valid thread-local pointer.
    unsafe { *libc::__errno_location() }
}

fn set_errno(v: c_int) {
    // SAFETY: as above.
    unsafe { *libc::__errno_location() = v };
}

/// # Safety
///
/// NAME must point to a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_opendir(name: *mut c_char) -> *mut DIR {
    debug_assert!(!name.is_null(), "name must be non-null");
    // SAFETY: per the contract.
    unsafe { libc::opendir(name) }
}

/// A NULL return means end-of-directory (errno unchanged) or an error
/// (errno set); the C version clears errno first so callers can tell.
///
/// # Safety
///
/// DIRP must be a handle returned by sb_opendir.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_readdir(dirp: *mut DIR) -> *mut libc::dirent {
    debug_assert!(!dirp.is_null(), "dirp must be non-null");
    set_errno(0);
    // SAFETY: per the contract.
    unsafe { libc::readdir(dirp) }
}

/// # Safety
///
/// DIRP must be a handle returned by sb_opendir.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_closedir(dirp: *mut DIR) -> c_int {
    debug_assert!(!dirp.is_null(), "dirp must be non-null");
    // SAFETY: per the contract.
    unsafe { libc::closedir(dirp) }
}

/// # Safety
///
/// ENT must be a dirent returned by sb_readdir.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_dirent_name(ent: *mut libc::dirent) -> *mut c_char {
    debug_assert!(!ent.is_null(), "ent must be non-null");
    match unsafe { ent.as_mut() } { // SAFETY: per the enclosing function's contract.
        // d_name is an array inside the struct, so this pointer is
        // valid for as long as the dirent is.
        Some(ent) => ent.d_name.as_mut_ptr(),
        None => null_mut(),
    }
}

/// # Safety
///
/// FILE_NAME must be a NUL-terminated string; BUF must be a writable
/// struct stat_wrapper.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stat_wrapper(
    file_name: *const c_char,
    buf: *mut StatWrapper,
) -> c_int {
    debug_assert!(!file_name.is_null(), "file_name must be non-null");
    debug_assert!(!buf.is_null(), "buf must be non-null");
    // SAFETY: a zeroed libc::stat is a valid out-parameter for the
    // syscall, which fills it on success only.
    let (real_buf, ret) = unsafe {
        let mut real_buf: libc::stat = core::mem::zeroed();
        let ret = libc::stat(file_name, &mut real_buf);
        (real_buf, ret)
    };
    if ret >= 0 {
        match unsafe { buf.as_mut() } { // SAFETY: per the enclosing function's contract.
            Some(buf) => copy_to_stat_wrapper(buf, &real_buf),
            None => crate::support::lose(b"stat_wrapper: null buf\0"),
        }
    }
    ret
}

/// # Safety
///
/// As for stat_wrapper.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lstat_wrapper(
    file_name: *const c_char,
    buf: *mut StatWrapper,
) -> c_int {
    debug_assert!(!file_name.is_null(), "file_name must be non-null");
    debug_assert!(!buf.is_null(), "buf must be non-null");
    // SAFETY: a zeroed libc::stat is a valid out-parameter for the
    // syscall, which fills it on success only.
    let (real_buf, ret) = unsafe {
        let mut real_buf: libc::stat = core::mem::zeroed();
        let ret = libc::lstat(file_name, &mut real_buf);
        (real_buf, ret)
    };
    if ret >= 0 {
        match unsafe { buf.as_mut() } { // SAFETY: per the enclosing function's contract.
            Some(buf) => copy_to_stat_wrapper(buf, &real_buf),
            None => crate::support::lose(b"lstat_wrapper: null buf\0"),
        }
    }
    ret
}

/// # Safety
///
/// BUF must be a writable struct stat_wrapper.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fstat_wrapper(filedes: c_int, buf: *mut StatWrapper) -> c_int {
    debug_assert!(filedes >= 0, "filedes must be a valid descriptor");
    debug_assert!(!buf.is_null(), "buf must be non-null");
    // SAFETY: a zeroed libc::stat is a valid out-parameter for the
    // syscall, which fills it on success only.
    let (real_buf, ret) = unsafe {
        let mut real_buf: libc::stat = core::mem::zeroed();
        let ret = libc::fstat(filedes, &mut real_buf);
        (real_buf, ret)
    };
    if ret >= 0 {
        match unsafe { buf.as_mut() } { // SAFETY: per the enclosing function's contract.
            Some(buf) => copy_to_stat_wrapper(buf, &real_buf),
            None => crate::support::lose(b"fstat_wrapper: null buf\0"),
        }
    }
    ret
}

/// A wrapper for mkstemp(3) that also applies MODE, which needs no
/// binding to chmod in Lisp and sidesteps umask issues.
///
/// # Safety
///
/// TEMPLATE must point to a writable NUL-terminated string ending in
/// at least six 'X' characters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_mkstemp(template: *mut c_char, mode: mode_t) -> c_int {
    debug_assert!(!template.is_null(), "template must be non-null");
    debug_assert!(template.is_aligned(), "template must be aligned");
    // It makes no sense to reimplement mkstemp() with logic susceptible
    // to the exploit that mkstemp() was designed to avoid.  open() ANDs
    // the mode with the process umask while fchmod() does not; since
    // RUN-PROGRAM is the only user and asks for #o600 (mkstemp's own
    // default), that difference is harmless.
    // SAFETY: per the contract.
    unsafe {
        let fd = libc::mkstemp(template);
        if fd != -1 && libc::fchmod(fd, mode) == -1 {
            libc::close(fd);
            return -1;
        }
        fd
    }
}

/// Return a newly allocated copy of UID's login name, or NULL.
///
/// # Safety
///
/// The result, if non-null, must be released with free().
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uid_username(uid: c_int) -> *mut c_char {
    // SAFETY: getpwuid returns a static struct we only read.
    unsafe {
        let p = libc::getpwuid(uid as uid_t);
        if p.is_null() {
            return null_mut();
        }
        // The object *p is static and overwritten by the next call, so
        // the name must be copied.
        strdup((*p).pw_name)
    }
}

/// Return a newly allocated copy of P's home directory with a trailing
/// separator, or NULL.
///
/// # Safety
///
/// P must be null or a passwd entry; the result, if non-null, must be
/// released with free().
#[unsafe(no_mangle)]
pub unsafe extern "C" fn passwd_homedir(p: *mut libc::passwd) -> *mut c_char {
    if p.is_null() {
        return null_mut();
    }
    // SAFETY: per the contract; the entry outlives this call.
    let Some(p) = (unsafe { p.as_ref() }) else {
        return null_mut();
    };
    debug_assert!(!p.pw_dir.is_null(), "pw_dir must be non-null");
    // SAFETY: per the enclosing function's contract.
    unsafe {
        let dir = p.pw_dir;
        let len = libc::strlen(dir);
        if *dir.add(len - 1) == b'/' as c_char {
            return strdup(dir);
        }
        let result = libc::malloc(len + 2) as *mut c_char;
        if result.is_null() {
            return null_mut();
        }
        let nchars = libc::sprintf(result, c"%s/".as_ptr(), dir);
        if nchars as usize == len + 1 {
            result
        } else {
            libc::free(result as *mut c_void);
            null_mut()
        }
    }
}

/// # Safety
///
/// NAME must be a NUL-terminated string; the result, if non-null, must
/// be released with free().
#[unsafe(no_mangle)]
pub unsafe extern "C" fn user_homedir(name: *mut c_char) -> *mut c_char {
    debug_assert!(!name.is_null(), "name must be non-null");
    // SAFETY: per the contract.
    unsafe { passwd_homedir(libc::getpwnam(name)) }
}

/// # Safety
///
/// The result, if non-null, must be released with free().
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uid_homedir(uid: uid_t) -> *mut c_char {
    // SAFETY: per the contract.
    unsafe { passwd_homedir(libc::getpwuid(uid)) }
}

unsafe extern "C" {
    /// glibc exposes the h_errno macro only through this accessor.
    fn __h_errno_location() -> *mut c_int;
}

#[unsafe(no_mangle)]
pub extern "C" fn get_h_errno() -> c_int {
    // SAFETY: the accessor always returns a valid thread-local pointer.
    unsafe { *__h_errno_location() }
}

fn strdup(s: *const c_char) -> *mut c_char {
    // SAFETY: S is NUL-terminated per the callers.
    unsafe {
        let len = libc::strlen(s);
        let out = libc::malloc(len + 1) as *mut c_char;
        if !out.is_null() {
            core::ptr::copy_nonoverlapping(s, out, len + 1);
        }
        out
    }
}

// ------------------------------------------------------------------
// Status and mode macros.  These are macros in C, hence wrappers here.
// The WIF* helpers are `const fn`s in the libc crate, so they are called
// directly rather than through a function path.

macro_rules! status_pred {
    ($name:ident, $body:expr) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn $name(status: c_int) -> c_int {
            ($body)(status) as c_int
        }
    };
}

status_pred!(wifexited, libc::WIFEXITED);
status_pred!(wexitstatus, libc::WEXITSTATUS);
status_pred!(wifsignaled, libc::WIFSIGNALED);
status_pred!(wtermsig, libc::WTERMSIG);
status_pred!(wifstopped, libc::WIFSTOPPED);
status_pred!(wstopsig, libc::WSTOPSIG);

#[unsafe(no_mangle)]
pub extern "C" fn wifcontinued(status: c_int) -> c_int {
    libc::WIFCONTINUED(status) as c_int
}

/// The S_IS* macros, which the libc crate does not export as items.
macro_rules! mode_pred {
    ($name:ident, $ifmt:expr) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn $name(mode: mode_t) -> c_int {
            ((mode & libc::S_IFMT) == $ifmt) as c_int
        }
    };
}

mode_pred!(s_isreg, libc::S_IFREG);
mode_pred!(s_isdir, libc::S_IFDIR);
mode_pred!(s_ischr, libc::S_IFCHR);
mode_pred!(s_isblk, libc::S_IFBLK);
mode_pred!(s_isfifo, libc::S_IFIFO);
mode_pred!(s_islnk, libc::S_IFLNK);
mode_pred!(s_issock, libc::S_IFSOCK);

// ------------------------------------------------------------------
// Sleeping.

/// Sleep for SEC + NSEC, retrying if interrupted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_nanosleep(sec: libc::time_t, nsec: c_int) {
    // No validity check here: callers are allowed to pass bad values to
    // observe the resulting EINVAL (tests/signals.impure.lisp does
    // exactly that), and the C version forwards them to nanosleep(2).
    // SAFETY: local timespecs only.
    unsafe {
        let mut rqtp = libc::timespec {
            tv_sec: sec as libc::time_t,
            tv_nsec: nsec as _,
        };
        let mut rmtp: libc::timespec = core::mem::zeroed();
        while libc::nanosleep(&rqtp, &mut rmtp) != 0 && errno() == libc::EINTR {
            rqtp = rmtp;
        }
    }
}

/// Some platforms can't sleep more than 100 million seconds at a time.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_nanosleep_double(mut seconds: libc::c_double) {
    while seconds > 0.0 {
        // The loop only runs for positive SECONDS, where a C-style cast
        // truncates toward zero exactly as truncl() did in the C
        // version (no libm dependency here).
        let sec = seconds as libc::c_long;
        let nsec = ((seconds - sec as libc::c_double) * 1e9) as c_int;
        // These are values we compute ourselves, unlike sb_nanosleep's
        // arguments; they are always in range.
        debug_assert!((0..1_000_000_000).contains(&nsec), "computed nsec out of range");
        // SAFETY: forwarding.
        unsafe { sb_nanosleep(sec as libc::time_t, nsec) };
        seconds -= 100_000_000.0;
    }
}

/// # Safety
///
/// As for sb_nanosleep_double.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_nanosleep_float(seconds: libc::c_float) {
    // SAFETY: forwarding.
    unsafe { sb_nanosleep_double(seconds as libc::c_double) }
}

/// # Safety
///
/// F must be a FILE*.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_fileno(f: *mut FILE) -> c_int {
    debug_assert!(!f.is_null(), "stream must be non-null");
    // SAFETY: per the contract; fileno may be a macro in C.
    unsafe { libc::fileno(f) }
}

// The thin 32-bit/fd_set forwarding wrappers (sb_getrusage,
// sb_gettimeofday, sb_select, sb_getitimer, sb_setitimer, sb_utimes,
// sb_clock_gettime, sb_sigprocmask) are only compiled by the C file on
// 32-bit targets and NetBSD; see wrap.c.  They remain C.
