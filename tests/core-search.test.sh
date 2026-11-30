#!/bin/sh

# Where the runtime looks for sbcl.core, when no --core is given
# (runtime.c's search_for_core, or the Rust port in rs/src/runtime.rs).
# The order is:
#
#   $SBCL_HOME/sbcl.core
#   <runtime dir>/../lib/sbcl/sbcl.core
#   <runtime dir>/sbcl.core
#   ./sbcl.core
#
# and here each of those is set up in a scratch tree, one at a time.  Which
# one was found is visible as SB-EXT:*CORE-PATHNAME*, which the core sets from
# the name the runtime hands it.
#
# This software is part of the SBCL system. See the README file for
# more information.
#
# This software is in the public domain and is provided with
# absolutely no warranty. See the COPYING and CREDITS files for
# more information.

. ./subr.sh

use_test_subdirectory

assert_equal ()
{
    if [ "$1" != "$2" ]; then
        echo "expected '$1', got '$2'"
        exit $EXIT_LOSE
    fi
}

# A copy of the runtime, since what is under test is where the core is
# relative to it.  The core itself is only ever linked, being large.
mkdir -p bin lib/sbcl home cwd elsewhere
cp "$SBCL_RUNTIME" bin/sbcl
cp "$SBCL_RUNTIME" elsewhere/sbcl
chmod +x bin/sbcl elsewhere/sbcl

core_path ()
{
    # $1 is the runtime's name as argv[0], $2 the directory to run in; the
    # environment is the caller's.
    ( cd "$2" &&
      "$1" --noinform --no-sysinit --no-userinit --disable-debugger \
           --non-interactive \
           --eval '(progn (princ (namestring sb-ext:*core-pathname*)) (terpri) (exit))' \
           </dev/null 2>/dev/null )
}

found=
status=0
check_search ()
{
    # $1 description, $2 expected core path, $3 directory to run in,
    # $4 runtime name; the caller sets up the environment
    found=`core_path "$4" "$3"`
    status=$?
    assert_equal "$2" "$found"
    check_status_maybe_lose "$1" $status 0 "(ok)"
}

# 1. $SBCL_HOME/sbcl.core
ln -s "$SBCL_CORE" home/sbcl.core
export SBCL_HOME="$TEST_DIRECTORY/home"
check_search "core in SBCL_HOME" "$TEST_DIRECTORY/home/sbcl.core" \
             "$TEST_DIRECTORY/cwd" "$TEST_DIRECTORY/bin/sbcl"
unset SBCL_HOME

# 2. <runtime dir>/../lib/sbcl/sbcl.core.  The name is the one the runtime
# built, not a resolved one: it only resolves symlinks if the search fails.
ln -s "$SBCL_CORE" lib/sbcl/sbcl.core
check_search "core in ../lib/sbcl" "$TEST_DIRECTORY/bin/../lib/sbcl/sbcl.core" \
             "$TEST_DIRECTORY/cwd" "$TEST_DIRECTORY/bin/sbcl"

# 3. <runtime dir>/sbcl.core
rm lib/sbcl/sbcl.core
ln -s "$SBCL_CORE" bin/sbcl.core
check_search "core next to the runtime" "$TEST_DIRECTORY/bin/sbcl.core" \
             "$TEST_DIRECTORY/cwd" "$TEST_DIRECTORY/bin/sbcl"
rm bin/sbcl.core

# 4. ./sbcl.core.  argv[0] has no directory part here, so the runtime has to
# fall back to where the executable really is (which has no core), and then
# to the current directory.
ln -s "$SBCL_CORE" cwd/sbcl.core
PATH="$TEST_DIRECTORY/elsewhere:$PATH"
export PATH
check_search "core in the current directory" "$TEST_DIRECTORY/cwd/sbcl.core" \
             "$TEST_DIRECTORY/cwd" "sbcl"
rm cwd/sbcl.core

# $SBCL_HOME naming a directory without a core is not an error: the search
# goes on to the next place.
mkdir empty-home
ln -s "$SBCL_CORE" empty-home/../bin/sbcl.core
export SBCL_HOME="$TEST_DIRECTORY/empty-home"
check_search "SBCL_HOME without a core falls through" \
             "$TEST_DIRECTORY/bin/sbcl.core" \
             "$TEST_DIRECTORY/cwd" "$TEST_DIRECTORY/bin/sbcl"
rm bin/sbcl.core
unset SBCL_HOME

# 5. Nowhere at all: the runtime says what it could not find, and gives up.
( cd cwd &&
  "$TEST_DIRECTORY/elsewhere/sbcl" --noinform --no-sysinit --no-userinit \
      --disable-debugger --non-interactive --eval '(exit)' \
      </dev/null > out 2> err )
check_status_maybe_lose "no core anywhere is fatal" $? 1 "(fatal)"
grep -q "Can't find sbcl.core" cwd/err
check_status_maybe_lose "and says which" $? 0 "(ok)"

exit $EXIT_TEST_WIN
