#!/bin/sh

# Tests for the runtime's coalescing of equal constant vectors at save
# time (coalesce.c, or the Rust port in rs/src/coalesce.rs).
#
# Saving walks every space of the heap and shares equal vectors that the
# compiler marked as shareable.  A saved image therefore holds one copy
# of two literals that were compiled separately, which is what this test
# checks: NI the literals are in different code components, so nothing
# but the coalescing pass can make them EQ.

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

tmpcore=$TEST_FILESTEM.core

# Two components, each with its own copy of the same literal array.  The
# compiler shares literals within one component, so they must be
# separate files for the test to mean anything.
cat > "$TEST_FILESTEM-a.lisp" <<'EOF'
(defun coalesce-test-literal-a ()
  #.(make-array 5 :element-type '(signed-byte 8) :initial-contents '(90 100 5 -2 3)))
EOF
cat > "$TEST_FILESTEM-b.lisp" <<'EOF'
(defun coalesce-test-literal-b ()
  #.(make-array 5 :element-type '(signed-byte 8) :initial-contents '(90 100 5 -2 3)))
EOF

run_sbcl <<EOF
  (load (compile-file "$TEST_FILESTEM-a.lisp"))
  (load (compile-file "$TEST_FILESTEM-b.lisp"))
  (assert (not (eq (coalesce-test-literal-a) (coalesce-test-literal-b))))
  (save-lisp-and-die "$tmpcore" :toplevel (lambda () 42))
EOF
check_status_maybe_lose "coalesce: save" $? 0 "(saved)"

# In the saved image the two literals must be one object.
run_sbcl_with_core "$tmpcore" --noinform --no-userinit --no-sysinit \
    --noinform --non-interactive \
    --eval '(if (eq (coalesce-test-literal-a) (coalesce-test-literal-b))
              (exit 0)
              (exit 1))'
check_status_maybe_lose "coalesce: equal literals share storage" $? 0 "(shared)"

rm -f "$tmpcore"

exit $EXIT_TEST_WIN
