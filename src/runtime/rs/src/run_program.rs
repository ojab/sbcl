//! Port of run-program.c: Unix support for the Lisp function
//! RUN-PROGRAM and friends.
//!
//! Two things make this code delicate, and the port keeps both
//! exactly as they were:
//!
//!  * `spawn` runs between fork() and exec(): only async-signal-safe
//!    calls are permitted there, so no Rust allocation, formatting or
//!    panicking may happen on that path.  Everything below the fork
//!    is written as plain libc calls for that reason.
//!  * `closefds_from` interprets a Lisp simple-array of tagged
//!    fixnums handed down from Lisp (`preserve-fds`).

use core::ffi::{c_char, c_int, c_uint, c_void};
use core::ptr::null_mut;

use libc::{c_short, pid_t, size_t};

use crate::genesis::N_FIXNUM_TAG_BITS;

const FD_CLOEXEC: c_int = 1;

/// The thread's errno, the way the C code reads it directly.
fn errno() -> c_int {
    // SAFETY: __errno_location always returns a valid thread-local pointer.
    unsafe { *libc::__errno_location() }
}

fn set_errno(value: c_int) {
    // SAFETY: as above.
    unsafe { *libc::__errno_location() = value };
}
#[cfg(lisp_feature_openbsd)]
const STDIN_FILENO: c_int = 0;
const VERASE: usize = 2;
const TCSANOW: c_int = 0;
const TIOCNOTTY: libc::c_ulong = 0x5409; // as in the C headers on the
                                         // platforms that use it

// ------------------------------------------------------------------
// Terminal setup

/// Borrowed from detachtty's detachtty.c, in turn borrowed from APUE
/// example code.
///
/// # Safety
///
/// FD must be an open terminal descriptor.
unsafe fn set_noecho(fd: c_int) -> c_int {
    debug_assert!(fd >= 0, "fd must be a valid descriptor");
    // SAFETY: zeroed termios is a valid out-parameter.
    let mut stermios: libc::termios = unsafe { core::mem::zeroed() };
    // SAFETY: fd is open per the contract.
    if unsafe { libc::tcgetattr(fd, &mut stermios) } < 0 {
        return 0;
    }
    stermios.c_lflag &= !(libc::ECHO | libc::ECHONL);
    stermios.c_oflag |= libc::ONLCR;
    stermios.c_iflag &= !libc::BRKINT;
    stermios.c_iflag |= libc::ICANON | libc::ICRNL;
    stermios.c_cc[VERASE] = 0o177;
    // SAFETY: as above.
    if unsafe { libc::tcsetattr(fd, TCSANOW, &stermios) } < 0 {
        return 0;
    }
    1
}

/// # Safety
///
/// PTY_NAME must point to a NUL-terminated path.
unsafe fn set_pty(pty_name: *mut c_char) -> c_int {
    debug_assert!(!pty_name.is_null(), "pty_name must be non-null");
    #[cfg(lisp_feature_openbsd)]
    {
        // SAFETY: as documented below.
        unsafe {
            let fd = libc::open(pty_name, libc::O_RDWR);
            if fd == -1 || libc::login_tty(fd) == -1 {
                return 0;
            }
            return set_noecho(STDIN_FILENO);
        }
    }
    #[cfg(not(lisp_feature_openbsd))]
    {
        let mut fd: c_int;
        #[cfg(not(any(lisp_feature_svr4, lisp_feature_haiku)))]
        {
            // SAFETY: literal path, valid fd handling.
            unsafe {
                fd = libc::open(c"/dev/tty".as_ptr(), libc::O_RDWR);
                if fd >= 0 {
                    libc::ioctl(fd, TIOCNOTTY as _, 0);
                    libc::close(fd);
                }
            }
        }
        // SAFETY: callers guarantee readable NUL-terminated path.
        unsafe {
            fd = libc::open(pty_name, libc::O_RDWR);
            if fd == -1 {
                return -1;
            }
            libc::dup2(fd, 0);
            set_noecho(0);
            libc::dup2(fd, 1);
            libc::dup2(fd, 2);
            libc::close(fd);
        }
        0
    }
}

// ------------------------------------------------------------------
// Closing file descriptors

/// Close every descriptor in DIR whose number is >= LOWFD.
///
/// # Safety
///
/// DIR must point to a NUL-terminated directory path.
#[allow(dead_code)] // no callers: the readdir-based close was left out
unsafe fn closefrom_fddir(dir: *mut c_char, lowfd: c_int) -> c_int {
    debug_assert!(!dir.is_null(), "dir must be non-null");
    debug_assert!(lowfd >= 0, "lowfd must not be negative");
    // This may fail if e.g. the program is running in a chroot that
    // does not include /proc, or potentially on old kernel versions.
    // SAFETY: DIR is NUL-terminated per the contract.
    let d = unsafe { libc::opendir(dir) };
    if d.is_null() {
        return -1;
    }
    loop {
        // SAFETY: d is a live DIR*; readdir returns NULL at the end.
        let ent = unsafe { libc::readdir(d) };
        if ent.is_null() {
            break;
        }
        // SAFETY: d_name is NUL-terminated within the dirent.
        let fd = unsafe { libc::atoi((*ent).d_name.as_ptr()) };
        // atoi will return bogus values for certain inputs, but lowfd
        // will prevent us from closing anything we care about.
        if fd >= 0 && fd >= lowfd {
            // SAFETY: close never takes ownership of anything else.
            unsafe { libc::close(fd) };
        }
    }
    // SAFETY: d was returned by opendir.
    unsafe { libc::closedir(d) };
    0
}

/// # Safety
///
/// None: this only closes descriptors.
unsafe fn closefds_range(first: c_uint, last: c_uint) {
    // Try using close_range syscall first.
    #[cfg(lisp_feature_close_range_wrapper)]
    // Prefer the libc wrapper, if it exists at build time.
    // SAFETY: plain syscall wrapper.
    let fds_closed = unsafe { libc::close_range(first, last, 0) == 0 };
    #[cfg(not(lisp_feature_close_range_wrapper))]
    let fds_closed = false;
    // Otherwise fall back to close() in a for loop.
    if !fds_closed {
        // SAFETY: closing descriptors is always sound.
        unsafe {
            let last = if last == c_uint::MAX {
                #[cfg(not(any(lisp_feature_svr4, lisp_feature_android)))]
                {
                    libc::getdtablesize() - 1
                }
                #[cfg(any(lisp_feature_svr4, lisp_feature_android))]
                {
                    (libc::sysconf(libc::_SC_OPEN_MAX) - 1) as c_int
                }
            } else {
                last as c_int
            };
            let mut close_fd = first as c_int;
            while close_fd <= last {
                libc::close(close_fd);
                close_fd += 1;
            }
        }
    }
}

/// Close all descriptors from LOWFD up, except those in DONT_CLOSE.
///
/// # Safety
///
/// DONT_CLOSE, when non-null, must point to the data of a Lisp
/// simple-array of tagged fixnums (the `preserve-fds` argument), which
/// the caller must have pinned.
unsafe fn closefds_from(lowfd: c_int, dont_close: *mut c_int) {
    let mut lowfd = lowfd;
    if !dont_close.is_null() {
        // dont_close is a sorted simple-array of tagged ints; the word
        // before the data is its length as a fixnum.
        // SAFETY: per the contract.
        let length = unsafe { *((dont_close as *const usize).offset(-1)) } >> N_FIXNUM_TAG_BITS;
        for i in 0..length {
            // SAFETY: i is within the array.
            let fd = unsafe { *dont_close.add(i) };
            // SAFETY: forwarding.
            unsafe { closefds_range(lowfd as c_uint, (fd - 1) as c_uint) };
            lowfd = fd + 1;
        }
    }

    #[cfg(any(
        lisp_feature_openbsd,
        lisp_feature_netbsd,
        lisp_feature_dragonfly,
        lisp_feature_freebsd,
        lisp_feature_sunos
    ))]
    // SAFETY: BSD closefrom(3) takes a low fd.
    unsafe {
        libc::closefrom(lowfd);
    }
    #[cfg(not(any(
        lisp_feature_openbsd,
        lisp_feature_netbsd,
        lisp_feature_dragonfly,
        lisp_feature_freebsd,
        lisp_feature_sunos
    )))]
    // SAFETY: forwarding.
    unsafe {
        closefds_range(lowfd as c_uint, c_uint::MAX);
    }
}

// ------------------------------------------------------------------
// Waiting for the exec to succeed

/// Read the child's errno from CHANNEL, converting it into a negative
/// exit status as the convention used by Lisp expects.
///
/// # Safety
///
/// CHANNEL must point to a 2-element int array as created by Lisp.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wait_for_exec(mut pid: c_int, channel: *mut c_int) -> c_int {
    debug_assert!(!channel.is_null(), "channel must be non-null");
    // SAFETY: per the contract; channel is always a 2-int array.
    let (ch0, ch1) = unsafe { (*channel, *channel.add(1)) };
    if pid != -1 && ch1 != -1 {
        let mut child_errno: c_int = 0;
        let mut bytes = core::mem::size_of::<c_int>() as isize;
        // SAFETY: reading into a local.
        let mut p = &mut child_errno as *mut c_int as *mut c_char;
        // SAFETY: ch0 is an open descriptor.
        unsafe { libc::close(ch1) };
        // Try to read child errno from channel.
        while bytes > 0 {
            // SAFETY: p/bytes describe the local buffer.
            let n = unsafe { libc::read(ch0, p as *mut c_void, bytes as size_t) };
            if n == 0 {
                break;
            }
            if n == -1 {
                // SAFETY: errno access is always sound.
                if errno() == libc::EINTR {
                    continue;
                } else {
                    break;
                }
            }
            bytes -= n;
            // SAFETY: within the local buffer.
            p = unsafe { p.offset(n) };
        }
        // SAFETY: ch0 is an open descriptor.
        unsafe { libc::close(ch0) };
        if child_errno != 0 {
            let mut status: c_int = 0;
            // SAFETY: pid is the child; status is a local.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            // Our convention to tell Lisp that it was the exec or
            // chdir that failed, not the fork.
            // FIXME: there are other values waitpid(2) can return.
            if libc::WIFEXITED(status) {
                pid = -libc::WEXITSTATUS(status);
            }
            // SAFETY: errno access is always sound.
            set_errno(child_errno);
        }
    }
    pid
}

// ------------------------------------------------------------------
// posix_spawn

/// # Safety
///
/// All pointer arguments follow the C prototype's contract.
#[cfg(lisp_feature_posix_spawn)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pspawn(
    program: *mut c_char,
    argv: *mut *mut c_char,
    sin: c_int,
    sout: c_int,
    serr: c_int,
    search: c_int,
    envp: *mut *mut c_char,
    _pty_name: *mut c_char,
    _pwd: *mut c_char,
    _dont_close: *mut c_int,
) -> c_int {
    debug_assert!(!program.is_null(), "program must be non-null");
    debug_assert!(!argv.is_null(), "argv must be non-null");
    let mut pid: pid_t = 0;
    // SAFETY: opaque pthread-ish structs; zeroed init is what
    // posix_spawn_file_actions_init/posix_spawnattr_init replace.
    let mut actions: libc::posix_spawn_file_actions_t = unsafe { core::mem::zeroed() };
    // SAFETY: all-zero bits are a valid value of this C type.
    let mut attr: libc::posix_spawnattr_t = unsafe { core::mem::zeroed() };
    let mut flags: c_short = libc::POSIX_SPAWN_SETSIGMASK as c_short;
    // SAFETY: all-zero bits are a valid value of this C type.
    let mut sset: libc::sigset_t = unsafe { core::mem::zeroed() };

    // SAFETY: all objects are live locals.
    unsafe {
        libc::posix_spawn_file_actions_init(&mut actions);
        libc::posix_spawnattr_init(&mut attr);
        libc::sigemptyset(&mut sset);
        libc::posix_spawnattr_setsigmask(&mut attr, &sset);

        if sin >= 0 {
            libc::posix_spawn_file_actions_adddup2(&mut actions, sin, 0);
            flags |= libc::POSIX_SPAWN_SETPGROUP as c_short;
        } else {
            #[cfg(lisp_feature_darwin)]
            posix_spawn_file_actions_addinherit_np(&mut actions, 0);
        }
        if sout >= 0 {
            libc::posix_spawn_file_actions_adddup2(&mut actions, sout, 1);
        } else {
            #[cfg(lisp_feature_darwin)]
            posix_spawn_file_actions_addinherit_np(&mut actions, 1);
        }
        if serr >= 0 {
            libc::posix_spawn_file_actions_adddup2(&mut actions, serr, 2);
        } else {
            #[cfg(lisp_feature_darwin)]
            posix_spawn_file_actions_addinherit_np(&mut actions, 2);
        }

        #[cfg(lisp_feature_darwin)]
        {
            flags |= libc::POSIX_SPAWN_CLOEXEC_DEFAULT as c_short;
        }
        #[cfg(lisp_feature_linux)]
        {
            libc::posix_spawn_file_actions_addclosefrom_np(&mut actions, 3);
        }

        libc::posix_spawnattr_setflags(&mut attr, flags);

        let ret = if search != 0 {
            libc::posix_spawnp(&mut pid, program, &actions, &attr, argv, envp)
        } else {
            libc::posix_spawn(&mut pid, program, &actions, &attr, argv, envp)
        };

        libc::posix_spawn_file_actions_destroy(&mut actions);
        libc::posix_spawnattr_destroy(&mut attr);

        if ret != 0 {
            set_errno(ret);
            return -2;
        }
    }
    pid
}

#[cfg(all(lisp_feature_darwin, lisp_feature_posix_spawn))]
unsafe extern "C" {
    fn posix_spawn_file_actions_addinherit_np(
        actions: *mut libc::posix_spawn_file_actions_t,
        fd: c_int,
    ) -> c_int;
}

// ------------------------------------------------------------------
// fork + exec

// The fallback to plain fork()/exec() for platforms without
// posix_spawn (and for Lisp's non-posix-spawn code path).
unsafe extern "C" {
    static mut environ: *mut *mut c_char;
    fn execv(path: *const c_char, argv: *const *const c_char) -> c_int;
    fn execvp(file: *const c_char, argv: *const *const c_char) -> c_int;
}

/// # Safety
///
/// All pointer arguments follow the C prototype's contract.  CHANNEL
/// must point to a 2-element int array.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn spawn(
    program: *mut c_char,
    argv: *mut *mut c_char,
    sin: c_int,
    sout: c_int,
    serr: c_int,
    search: c_int,
    envp: *mut *mut c_char,
    pty_name: *mut c_char,
    channel: *mut c_int,
    pwd: *mut c_char,
    dont_close: *mut c_int,
) -> c_int {
    // Checked before the fork: after it, the child must stay minimal.
    debug_assert!(!program.is_null(), "program must be non-null");
    debug_assert!(!argv.is_null(), "argv must be non-null");
    debug_assert!(!channel.is_null(), "channel must be non-null");
    // SAFETY: fork is async-signal-safe; the child immediately uses
    // only async-signal-safe calls below.
    let pid = unsafe { libc::fork() };
    if pid != 0 {
        return pid; // parent (and the failure case)
    }
    // Everything from here on runs in the child, after fork: no
    // allocation, no formatting, no panics.
    let failure_code: c_int = 2;
    // SAFETY: per the contract, channel is a 2-int array.
    unsafe {
        libc::close(*channel);

        // Put us in our own process group, but only if we need not
        // share stdin with our parent.  In the latter case we claim
        // control of the terminal.
        if sin >= 0 {
            #[cfg(lisp_feature_openbsd)]
            {
                libc::setsid();
            }
            #[cfg(all(not(lisp_feature_openbsd), lisp_feature_darwin))]
            {
                libc::setpgid(0, libc::getpid());
            }
            #[cfg(not(any(lisp_feature_openbsd, lisp_feature_darwin)))]
            {
                // setpgrp(2) is not in the libc crate; glibc defines it
                // as setpgid(0, 0).
                libc::setpgid(0, 0);
            }
        } else {
            libc::tcsetpgrp(0, libc::getpgrp());
        }

        // Unblock signals.
        let mut sset: libc::sigset_t = core::mem::zeroed();
        libc::sigemptyset(&mut sset);
        libc::sigprocmask(libc::SIG_SETMASK, &sset, null_mut());

        // If we are supposed to be part of some other pty, go for it.
        if !pty_name.is_null() {
            set_pty(pty_name);
        } else {
            // Set up stdin, stdout, and stderr.
            if sin >= 0 {
                libc::dup2(sin, 0);
            }
            if sout >= 0 {
                libc::dup2(sout, 1);
            }
            if serr >= 0 {
                libc::dup2(serr, 2);
            }
        }
        // Close all other fds.  First arrange for the pipe fd to be
        // the lowest free fd, then close every open fd above that.
        *channel.add(1) = libc::dup2(*channel.add(1), 3);
        closefds_from(4, dont_close);

        let ch1 = *channel.add(1);
        if ch1 != -1 && libc::fcntl(ch1, libc::F_SETFD, FD_CLOEXEC) == -1 {
            libc::close(ch1);
            *channel.add(1) = -1;
        }

        if !pwd.is_null() && libc::chdir(pwd) < 0 {
            // fall through to the failure report
        } else {
            if !envp.is_null() {
                environ = envp;
            }
            // Exec the program.
            if search != 0 {
                execvp(program, argv as *const *const c_char);
            } else {
                execv(program, argv as *const *const c_char);
            }
        }

        // When exec or chdir fails and channel is available, send the
        // errno value.
        let ch1 = *channel.add(1);
        if ch1 != -1 {
            let mut our_errno = errno();
            let mut bytes = core::mem::size_of::<c_int>() as isize;
            let mut p = &mut our_errno as *mut c_int as *mut c_char;
            while bytes > 0 {
                let n = libc::write(ch1, p as *mut c_void, bytes as size_t);
                if n == 0 {
                    break;
                }
                if n == -1 {
                    if errno() == libc::EINTR {
                        continue;
                    } else {
                        break;
                    }
                }
                bytes -= n;
                p = p.offset(n);
            }
            libc::close(ch1);
        }
        libc::_exit(failure_code);
    }
}
