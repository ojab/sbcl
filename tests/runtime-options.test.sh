#!/bin/sh

# tests related to miscellaneous runtime option behavior.

# This software is part of the SBCL system. See the README file for
# more information.
#
# While most of SBCL is derived from the CMU CL system, the test
# files (like this one) were written from scratch after the fork
# from CMU CL.
#
# This software is in the public domain and is provided with
# absolutely no warranty. See the COPYING and CREDITS files for
# more information.

. ./subr.sh

use_test_subdirectory

tmpout=$TEST_FILESTEM.lisp-out
tmperr=$TEST_FILESTEM.lisp-err

# Test that under --lose-on-corruption and --disable-ldb, in case of
# corruption, (a) the process exits non-zero, (b) all
# lose-on-corruption diagnostics go to stderr, and (c) not stdout.
run_sbcl --noinform --lose-on-corruption --disable-ldb --eval '(labels ((foo () (list (foo)))) (foo))' >$tmpout 2>$tmperr
# default_lossage_handler() calls exit(1).
check_status_maybe_lose "--script exit after corruption" $? 1 "(ok)"
[ -s $tmperr ]
check_status_maybe_lose "--script corruption lossage to stderr" $? 0 "(ok)"
[ -s $tmpout ]
check_status_maybe_lose "--script corruption lossage not to stdout" $? 1 "(ok)"

rm -f $tmpout $tmperr

# The argument parsing itself lives in the runtime (runtime.c, or the Rust
# port in rs/src/runtime.rs), so test it through the executable: what the
# size options do to the image, and what the runtime says about bad input.

# --dynamic-space-size is in MiB, with an optional KB/MB/GB/TB (or KiB...)
# suffix, so all three of these ask for 100 MiB.
for size_arg in 100 100MB 100mib; do
    run_sbcl_with_args --dynamic-space-size $size_arg --noinform --non-interactive \
        --eval '(progn (princ (sb-ext:dynamic-space-size)) (terpri))' \
        >$tmpout 2>$tmperr
    check_status_maybe_lose "--dynamic-space-size $size_arg" $? 0 "(ok)"
    [ "$(cat $tmpout)" = 104857600 ] \
        || (echo "bad size for $size_arg: $(cat $tmpout)"; exit 1)
done

# Bad sizes lose with a message naming the option.
expect_runtime_error () {
    expected=$1; shift
    run_sbcl_with_args "$@" >$tmpout 2>$tmperr
    check_status_maybe_lose "lose: $*" $? 1 "(ok)"
    grep -q "$expected" $tmperr \
        || (echo "expected \"$expected\" for $*, got:"; cat $tmperr; exit 1)
}
expect_runtime_error "argument is not a number" --dynamic-space-size foo
expect_runtime_error "argument has an unknown suffix" --dynamic-space-size 8XY
expect_runtime_error "argument is out of range" --dynamic-space-size 0
expect_runtime_error "more than one core file specified" \
    --core /nonexistent --core /nonexistent
expect_runtime_error "missing filename for --core argument" --core
# An option we did not recognize, followed by the separator that says there
# are no more runtime options, is a user error rather than something to
# pass through to Lisp.
expect_runtime_error 'bad runtime option "--foo"' \
    --noinform --foo --end-runtime-options

# The dyndebug flags (print.c's dyndebug_init, or the Rust port in
# rs/src/print.c): SBCL_DYNDEBUG is a list of flag names, and anything else
# in it is an error that lists what is accepted.
SBCL_DYNDEBUG="bogus safepoints" run_sbcl_with_args --noinform --non-interactive \
    --eval '(exit)' >$tmpout 2>$tmperr
check_status_maybe_lose "dyndebug: bad flag is not fatal" $? 0 "(ok)"
grep -q "No such dyndebug flag: .bogus." $tmperr
check_status_maybe_lose "dyndebug: bad flag is reported" $? 0 "(ok)"
grep -q "Valid flags are:" $tmperr
check_status_maybe_lose "dyndebug: the valid flags are listed" $? 0 "(ok)"
grep -q "all  ;enables all of the following:" $tmperr
check_status_maybe_lose "dyndebug: 'all' is explained" $? 0 "(ok)"
grep -q "Additional options:" $tmperr
check_status_maybe_lose "dyndebug: the output flags come first" $? 0 "(ok)"
grep -q "^  sleep_when_lost" $tmperr
check_status_maybe_lose "dyndebug: every flag is listed" $? 0 "(ok)"

# "all" and a per-flag variable are both accepted silently.
SBCL_DYNDEBUG=all run_sbcl_with_args --noinform --non-interactive \
    --eval '(exit)' >$tmpout 2>$tmperr
check_status_maybe_lose "dyndebug: all is accepted" $? 0 "(ok)"
grep -q "No such dyndebug flag" $tmperr
check_status_maybe_lose "dyndebug: all says nothing" $? 1 "(ok)"
SBCL_DYNDEBUG__SAFEPOINTS=1 run_sbcl_with_args --noinform --non-interactive \
    --eval '(exit)' >$tmpout 2>$tmperr
grep -q "No such dyndebug flag" $tmperr
check_status_maybe_lose "dyndebug: a per-flag variable says nothing" $? 1 "(ok)"

rm -f $tmpout $tmperr

exit $EXIT_TEST_WIN
