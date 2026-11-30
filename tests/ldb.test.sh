#!/bin/sh

# Tests for the standalone low-level debugger, src/runtime/ldb: loading a
# crash dump written by a running Lisp image, running the monitor's commands
# against it, and what print.c renders for each kind of object.
#
# The dump is produced by entering the monitor inside a fresh image and
# telling it to `save`, which is the same command a user would type: it is
# what stops the other threads first, which save_gc_crashdump requires.
#
# The monitor writes a "ldb> " prompt before it reads each command and prints
# that command's output after it, and nothing else writes to the same stream
# while it runs (the core reader's own progress messages go to stdout), so
# the output splits on the prompt into exactly one chunk per command.  Every
# assertion below names the command it is about and is made against that
# command's chunk alone: it is not enough for a string to appear somewhere in
# the session.
#
# Two things make this scriptable.  The monitor reads /dev/tty in preference
# to standard input, so both runs go through setsid when it is available;
# without it the test would wait on the terminal it was started from.  And
# plain numbers given to the monitor are decimal - addresses want 0x.
#
# This software is part of the SBCL system. See the README file for
# more information.
#
# This software is in the public domain and is provided with
# absolutely no warranty. See the COPYING and CREDITS files for
# more information.

. ./subr.sh

use_test_subdirectory

LDB=`dirname "$SBCL_RUNTIME"`/ldb
if [ ! -x "$LDB" ] ; then
    # Not every build has one (safepoint builds do not).
    echo "no ldb binary, skipping"
    exit $EXIT_TEST_WIN
fi

# setsid detaches the process from the controlling terminal, so that the
# monitor's attempt to use /dev/tty fails and it reads standard input.
if command -v setsid > /dev/null ; then
    SETSID=setsid
elif [ -t 0 ] ; then
    echo "no setsid: the monitor would read from /dev/tty, skipping"
    exit $EXIT_TEST_WIN
else
    SETSID=
fi

dump="$TEST_DIRECTORY"/sbcl.dump
addresses="$TEST_DIRECTORY"/objects.addresses

# The image records the address of one object of each kind the printer and
# the monitor have a case for, then enters the monitor.  Each object is
# pinned, so that recording an address and taking the dump cannot be
# separated by a moving GC.
cat > "$TEST_DIRECTORY"/ldb-dump.lisp <<'EOF'
;;;; The image the debugger is pointed at.  It records the address of one
;;;; object of each kind the printer and the monitor have a case for, then
;;;; enters the monitor: the shell decides what the monitor is told to do
;;;; (write a crash dump, or nothing).
(defstruct ldb-probe a b)
(defgeneric ldb-generic (x))
(defmethod ldb-generic ((x t)) x)
;; Called with no arguments by the "call" command, which needs one of each
;; arity to be exercised.
(defun zoo-zero () :zero)

(defvar *table* (let ((table (make-hash-table))) (setf (gethash :one table) 1) table))
(defvar *table-equal* (let ((table (make-hash-table :test 'equal)))
                        (dotimes (i 5) (setf (gethash (list i) table) i))
                        table))
(defvar *shared-cons* (list :shared 7))
(defvar *shared* (list *shared-cons* *shared-cons*))
(defvar *circular* (let ((list (list 1 2 3))) (setf (cddr list) list) list))

;; One list: the label, the object, and nothing repeated.  Pinning is what the
;; WITH-PINNED-OBJECTS macro does underneath - it pushes the objects onto
;; *PINNED-OBJECTS* for the dynamic extent of its body - so the same thing is
;; done here with the list in hand rather than with each object written out
;; three times.
(let ((objects
        (list (cons "cons" (cons :ldb-test 42))
              (cons "string" (concatenate 'string "a simple string"))
              (cons "vector" (vector 1 2 3))
              (cons "symbol" 'ldb-symbol)
              ;; A symbol in static space: its address is the same in every
              ;; run of this script, and in both implementations, which is what
              ;; makes it a stable target for the in-image "findpath".
              (cons "static-symbol" 'car)
              (cons "function" (lambda (x) (* x 2)))
              (cons "zoo-zero-function" (symbol-function 'zoo-zero))
              (cons "instance" (make-ldb-probe :a 1 :b "two"))
              (cons "bignum" (expt 2 100))
              (cons "fixnum" 42)
              (cons "character" (code-char 65))
              (cons "keyword" :zoo-keyword)
              (cons "table" *table*)
              ;; A hash table seen briefly, which is where the printer prints an
              ;; instance's layout address - and that address has hex letters in
              ;; it, so the case of that rendering is pinned too.
              (cons "table-brief" (list *table*))
              (cons "table-equal" *table-equal*)
              (cons "shared" *shared*)
              (cons "circular" *circular*)
              ;; What the printer does with the rest is the point, not what
              ;; they are.
              (cons "bit-vector" (make-array 12 :element-type 'bit :initial-element 1))
              (cons "ub32" (make-array 3 :element-type '(unsigned-byte 32)
                                       :initial-contents '(1 2 4294967295)))
              (cons "ub8" (make-array 4 :element-type '(unsigned-byte 8)
                                      :initial-contents '(1 2 3 4)))
              (cons "array2d" (make-array '(2 3) :initial-element 0))
              (cons "code" (sb-kernel:fun-code-header #'car))
              (cons "closure" (let ((k *table*)) (lambda (x) (gethash x k))))
              (cons "funinstance" #'ldb-generic)
              (cons "weak" (sb-ext:make-weak-pointer (list 1)))
              (cons "sap" (sb-sys:int-sap 42))
              (cons "ratio" 1/3)
              (cons "cplx-single" (complex 1.5 2.5))
              (cons "cplx-double" (complex 1.5d0 2.5d0))
              (cons "cplx-rational" (complex 1/2 3/4))
              (cons "double" 1.5d0)
              (cons "nasty" (concatenate 'string "quote\" backslash\\ tab:"
                                         (string #\Tab) " nl:" (string #\Newline)))
              (cons "empty-string" "")
              (cons "wide" (string (code-char #x1234)))
              (cons "zero-length-vector" (vector))
              ;; Long enough that the printer stops to ask for more.
              (cons "long-vector" (apply #'vector (loop for i below 30 collect i))))))
  (let ((sb-vm::*pinned-objects* (append (mapcar #'cdr objects)
                                 sb-vm::*pinned-objects*)))
    ;; GET-LISP-OBJ-ADDRESS is the lispobj itself: for a heap object it is the
    ;; tagged word, and for an immediate it is the immediate.
    (with-open-file (stream (sb-ext:posix-getenv "LDB_ADDRESS_FILE")
                            :direction :output :if-exists :supersede)
      (loop for (label . object) in objects
            do (format stream "~A ~X~%" label
                       (sb-kernel:get-lisp-obj-address object))))
    ;; The catch gives `catchers` something to print.
    (catch :zoo-catch
      (sb-alien:alien-funcall
       (sb-alien:extern-alien "ldb_monitor" (function sb-alien:void))))))
EOF

LDB_ADDRESS_FILE="$addresses"
export LDB_ADDRESS_FILE
# "exit" returns to the caller rather than ending the process the way "quit"
# does, so that the image can finish normally afterwards.
printf 'save %s\nexit\n' "$dump" \
    | $SETSID "$SBCL_RUNTIME" --core "$SBCL_CORE" $SBCL_ARGS \
              --load "$TEST_DIRECTORY"/ldb-dump.lisp \
              > "$TEST_DIRECTORY"/dump.out 2>&1
check_status_maybe_lose "the dump was written" $? 0 "(ok)"
if [ ! -s "$dump" ] ; then
    echo "no crash dump was written"
    cat "$TEST_DIRECTORY"/dump.out
    exit $EXIT_LOSE
fi
unset LDB_ADDRESS_FILE

# ldb prints addresses in lower case and the dump's writer used ~X.
address_of ()
{
    awk -v name="$1" '$1 == name { print tolower($2) }' "$addresses"
}

cons=`address_of cons`
long=`address_of long-vector`

# The commands, each with a label used by the assertions below, and the
# answers that some of them read from the same input.  A line that a command
# itself reads (the "More?" and "quit" answers) is not a command, and so does
# not produce a prompt or a chunk.
commands="$TEST_DIRECTORY"/commands
labels="$TEST_DIRECTORY"/labels
: > "$commands"
: > "$labels"
command ()
{
    printf '%s\n' "$2" >> "$commands"
    printf '%s\n' "$1" >> "$labels"
}
answer ()
{
    printf '%s\n' "$1" >> "$commands"
}

command verify "verify"
command threads "threads"
command threads-report "threads -r"
for name in cons string vector symbol function instance bignum fixnum character \
            keyword table table-brief shared circular bit-vector ub32 ub8 array2d \
            code closure funinstance weak sap ratio cplx-single cplx-double \
            cplx-rational double nasty empty-string wide zero-length-vector; do
    command print-$name "print 0x`address_of $name`"
done
command print-register 'print $R0'
command backtrace "backtrace 8"
command catchers "catchers"
command call "call car 0x$cons"
command context "context 0"
command set-context "set_context 0"
command regs "regs"
command pte "pte 0x$cons"
command search "search 0x$cons"
command layouts "layouts"
command hashtable "hashtable 0x`address_of table`"
command findpath "findpath 0x$cons"
command code-command "code 0x`address_of function`"
# The printer asks after 20 lines: answer yes once, and no once, after which
# the session has to go on as if nothing had happened.
command print-long-yes "print 0x$long"
answer y
command print-long-no "print 0x$long"
answer n
command threads-after-more "threads"
command flush "flush"
command help "help"
command quit "quit"
answer n
command gc "gc 0"
command bad-address "dump 0x1 1"
command backtrace-default "backtrace"
command context-default "context"
command context-negative "context -1"
command btthread-all "btthread all"
command btthread-no-address "btthread 0x0"
command search-free-page "search 0x1203fff000"
command dump-decode-cons "dump -d 0x`address_of cons` 3"
# From the untagged start of a cons, so that the decode has to walk a non-header
# word and step over a cons.
command dump-decode-cons-start "dump -d 0x`printf '%x' $((0x\`address_of cons\` & ~7))` 2"
# A PC that is not in any code object: the command finds nothing to print.
command code-not-code "code 0x1200100000"
command call-function-object "call 0x`address_of zoo-zero-function`"
command call-three-arguments "call boole 0x2 0x54 0x54"
# This one saves a core, or tries to: either way it must not take the session
# with it.
command gc-and-save-no-filename "gc_and_save"
command gc-and-save "gc_and_save $TEST_DIRECTORY/saved.core"
command threads-after-gc-and-save "threads"
command exit "exit"

# The monitor's output is stderr (stdout, where the core reader reports its
# progress, is the other file).
$SETSID "$LDB" "$dump" < "$commands" \
    > "$TEST_DIRECTORY"/stdout 2> "$TEST_DIRECTORY"/stderr
check_status_maybe_lose "ldb exits cleanly" $? 0 "(ok)"

stdout="$TEST_DIRECTORY"/stdout
stderr="$TEST_DIRECTORY"/stderr

# The output of command number N is what the monitor printed after the Nth
# prompt.  With the prompt as the record separator, record N+1 is that
# command's output, and record 1 is whatever was printed before the monitor
# started (the core reader reports each section it reads on the same stream).
command_output ()
{
    awk -v n="$1" 'BEGIN { RS = "ldb> " } NR == n + 1 { print }' "$stderr"
}

# Reading the dump: the reader reports each section it reads.
assert_load ()
{
    command_output 0 | grep -q -- "$1"
    check_status_maybe_lose "$2" $? 0 "(ok)"
}
assert_load "preamble:" "the preamble was read"
assert_load "^dynamic:" "dynamic space was read"
assert_load "^PTE:" "the page table was read"

assert_stdout ()
{
    grep -q -- "$1" "$stdout"
    check_status_maybe_lose "$2" $? 0 "(ok)"
}
assert_stdout "Welcome to LDB" "the monitor started"
index_of ()
{
    grep -n "^$1$" "$labels" | head -1 | cut -d: -f1
}
# Fail with the chunk in front of you if a label does not line up.
chunk_of ()
{
    index=`index_of "$1"`
    if [ -z "$index" ] ; then
        echo "no command labelled $1"
        exit $EXIT_LOSE
    fi
    command_output "$index"
}
assert_command ()
{
    chunk_of "$1" > "$TEST_DIRECTORY"/chunk
    if [ ! -s "$TEST_DIRECTORY"/chunk ] ; then
        echo "command $1 printed nothing"
        exit $EXIT_LOSE
    fi
    grep -q -- "$2" "$TEST_DIRECTORY"/chunk
    check_status_maybe_lose "$3" $? 0 "(ok)"
}
assert_command_matches ()
{
    chunk_of "$1" > "$TEST_DIRECTORY"/chunk
    grep -Eq -- "$2" "$TEST_DIRECTORY"/chunk
    check_status_maybe_lose "$3" $? 0 "(ok)"
}
assert_command_fixed ()
{
    chunk_of "$1" > "$TEST_DIRECTORY"/chunk
    grep -Fq -- "$2" "$TEST_DIRECTORY"/chunk
    check_status_maybe_lose "$3" $? 0 "(ok)"
}
# The patterns have to appear in this order within the command's own output -
# in this order as characters, so patterns on one line are ordered too - which
# is what pins the printer's output order rather than just which strings it
# printed somewhere.  The patterns are literal, not regular expressions.
assert_order ()
{
    label=$1 description=$2
    shift 2
    chunk_of "$label" > "$TEST_DIRECTORY"/chunk
    for pattern in "$@" ; do printf '%s\n' "$pattern" ; done \
        > "$TEST_DIRECTORY"/patterns
    if ! awk '
        NR == FNR { patterns[++n] = $0; next }
        { text = text $0 "\n" }
        END {
            offset = 0
            for (i = 1; i <= n; i++) {
                position = index(substr(text, offset + 1), patterns[i])
                if (position == 0) {
                    printf "command printed no \"%s\"\n", patterns[i] > "/dev/stderr"
                    exit 1
                }
                offset += position
            }
        }' "$TEST_DIRECTORY"/patterns "$TEST_DIRECTORY"/chunk ; then
        echo "$label did not print its output in the expected order"
        cat "$TEST_DIRECTORY"/chunk
        exit $EXIT_LOSE
    fi
    check_status_maybe_lose "$description" 0 0 "(ok)"
}

assert_command_lacks ()
{
    chunk_of "$1" > "$TEST_DIRECTORY"/chunk
    grep -q -- "$2" "$TEST_DIRECTORY"/chunk
    check_status_maybe_lose "$3" $? 1 "(ok)"
}

# Every command produces exactly one prompt, so that a chunk cannot be
# silently empty or misaligned.
check_prompts ()
{
    prompts=`grep -o "ldb> " "$stderr" | wc -l`
    expected=`grep -c "" "$labels"`
    if [ "$prompts" -ne "$expected" ] ; then
        echo "session $1: expected $expected prompts, got $prompts"
        exit $EXIT_LOSE
    fi
}
check_prompts first

# --- the monitor's commands
assert_command verify "Heap check .*passed" "verify passes on the dump"
assert_command threads '"main thread"' "threads lists the main thread"
assert_order threads "threads are listed in order" \
    "(thread*, pthread" '"main thread"' '"finalizer"' 
assert_command threads-report "usr cons" "threads -r reports regions"
assert_command print-register "even fixnum" "a register"
assert_command backtrace "Backtrace:" "backtrace"
assert_command catchers "no active catchers" "catchers"
assert_command call "LDB-TEST" "call returns the car"
assert_command context "There are 1 interrupt contexts" "context 0"
assert_command context "RAX:" "context 0 prints registers"
assert_command regs "CSP" "regs"
assert_command_matches pte "page [0-9]+ base" "pte"
assert_command search "#x$cons" "search finds the object"
assert_command layouts "Dup, Layout, Hash" "layouts header"
assert_command layouts "LDB-PROBE" "layouts lists the structure's layout"
assert_command hashtable "Count=1" "hashtable"
assert_command findpath "Liveness tracking" "findpath"
# A command that gives up says why and returns to the prompt.
assert_command code-command "Can.t search" "a command that cannot work says so"
assert_command help "Print object at ADDRESS" "help lists print"
assert_command help "Check heap invariants" "help lists verify"
assert_order help "help lists the commands in order" \
    "Display this help information" "Backtrace up to N frames" \
    "Print object at ADDRESS" "Check heap invariants"
assert_command quit "Really quit" "quit asks first"
assert_command gc "Verify after GC" "gc verifies the heap it collected"
assert_command bad-address "invalid Lisp-level address: " "a bad address is refused"

# --- print.c's cases, one per kind of object.  Each is what the C printer
# renders for that object, checked in that object's own chunk.
assert_command print-cons "0x$cons: list pointer" "a cons's type"
assert_command print-cons "car: .*LDB-TEST" "a cons's car"
assert_command print-cons "cdr: .*: 42" "a cons's cdr"
assert_order print-cons "a cons's order" "list pointer" "car: " "cdr: "
assert_command print-string 'u"a simple string"' "a string"
assert_order print-string "a string's order" "header: " "simple-char-str" 'u"a simple string"' 

assert_command print-vector "length = 3" "a vector's length"
assert_order print-vector "a vector's order" "length = 3" "0: " "1: " "2: "
assert_command print-symbol '"LDB-SYMBOL"' "a symbol's name"
assert_command print-symbol "header: .*: symbol" "a symbol's widetag"
assert_order print-symbol "a symbol's order" \
    "symbol" "hash: " "value: " "fdefn: " "info: " "name: " "fun: " "index: "
assert_command print-function "0x`address_of function`: fun pointer" "a function's type"
assert_command print-function "#<ptr to codeblob>" "a function's code"
assert_command print-instance "0x`address_of instance`: instance pointer" \
    "an instance's type"
assert_command print-instance "LAYOUT instance" "an instance's layout"
assert_order print-instance "an instance's order" \
    "instance pointer" "type: " "slot 0: " "slot 1: "
assert_command print-table "slot 3: 0xffffffffffffffff \[raw\]" "a raw slot"
assert_command print-bignum "bignum" "a bignum"
assert_order print-bignum "a bignum's order" "header: " "bignum" "0x0000"
assert_command print-bignum \
    "0x0000000000000000_0000001000000000_0000000000000000" "a bignum's digits"
assert_command_matches print-fixnum "0x0*54: " "a fixnum"
assert_command print-character "char: #\\\\A" "a character"
assert_command print-keyword "value: 0x`address_of keyword`: ZOO-KEYWORD" \
    "a symbol named from its own value slot"
# A structure printed briefly is named by its classoid, with its layout's
# address in hex, in lower case.
assert_command_matches print-table-brief "#<ptr to [0-9a-f]+ HASH-TABLE instance>" \
    "an instance named by its layout, in lower case"
# Shared structure is printed as a reference the second time it appears, and a
# cycle stops at the length limit rather than running for ever.
assert_command_matches print-shared \
    "cdr: 0x[0-9a-f]+: \(\\\$[0-9]+\)$" "a shared cons by reference"
assert_command print-circular "(2 1 2 1 ...)" "a circular list stops"
assert_command print-bit-vector "length = 12 : 11111111_1111" "a bit vector"
assert_command print-ub32 "#(1 2 -1)" "an unsigned-byte-32 vector is signed"
assert_command print-ub8 "UB8-vec" "an unsigned-byte-8 vector's widetag"
assert_command print-array2d "Unknown header object?" "an array with no special case"
assert_command print-code "f\[0\]: .*#<ptr to simplefun>" "a code object's fun table"
assert_order print-code "a code object's order" \
    "header: " "f[0]: " "boxed_size: " "fixups: " "debug_info: "
assert_command print-code "debug_info: " "a code object's debug info"
assert_command print-closure "closure" "a closure's widetag"
assert_command print-funinstance "funinstance" "a funcallable instance's widetag"
assert_order print-funinstance "a funcallable instance's order" \
    "funinstance" "trampoline: " "instword1: " "instword2: " "function: "
assert_command print-weak "weakptr" "a weak pointer's widetag"
assert_command print-sap "0x2a" "a SAP"
assert_command print-ratio "numerator: 0x00000002: 1" "a ratio's numerator"
assert_command print-ratio "denominator: 0x00000006: 3" "a ratio's denominator"
assert_order print-ratio "a ratio's order" "header: " "numerator: " "denominator: "
assert_command print-cplx-single "cplx-sfloat" "a complex single float's widetag"
assert_order print-cplx-single "a complex single float's order" "1.5" "2.5"
assert_command print-cplx-double "cplx-dfloat" "a complex double float's widetag"
assert_order print-cplx-double "a complex double float's order" "1.5" "2.5"
assert_command print-cplx-rational "cplxnum" "a complex rational's widetag"
assert_order print-cplx-rational "a complex rational's order" "real: " "imag: "
assert_command print-double "dfloat" "a double float's widetag"
assert_command print-double "1.5" "a float's value"
assert_command_fixed print-nasty 'u"quote\" backslash\\ tab:\x09 nl:\x0A"' \
    "a string's escapes"
assert_command_fixed print-empty-string 'u""' "an empty string"
assert_command_fixed print-wide 'u"\u1234"' "a wide character's escape"
assert_command print-zero-length-vector "length = 0" "a zero-length vector"

# --- the "More?" prompt: answered yes, printing goes on; answered no, the
# rest of that object is abandoned, and the session continues.
assert_command print-long-yes "More? \[y\] " "the printer asks for more"
assert_command print-long-yes "29: 0x0000003a: 29" "answering yes prints the rest"
assert_order print-long-yes "the elements are printed in order" \
    "0: 0x00000000" "10: 0x00000014" "20: 0x00000028" "29: 0x0000003a"
assert_command_lacks print-long-no "29: 0x0000003a: 29" "answering no stops early"
assert_command print-long-no "More? \[y\] " "the prompt came before stopping"
assert_command threads-after-more '"main thread"' "the session survived answering no"

# --- dump, on the start of dynamic space.  Where that is depends on the
# build, so the address comes from what the load reported, in a second run
# (all of the commands are written before any of the output is read).
heap_start=`sed -n 's/^heap_start=\([0-9a-f]*\) .*/\1/p' "$stdout" | head -1`
if [ -z "$heap_start" ] ; then
    echo "no heap_start in the load output"
    exit $EXIT_LOSE
fi
printf 'dump 0x%s 4\ndump -d 0x%s 4\nexit\n' "$heap_start" "$heap_start" \
    | $SETSID "$LDB" "$dump" > /dev/null 2> "$TEST_DIRECTORY"/dump2.err
check_status_maybe_lose "ldb can be run again" $? 0 "(ok)"
grep -q "0x$heap_start: 0x" "$TEST_DIRECTORY"/dump2.err
check_status_maybe_lose "dump shows memory" $? 0 "(ok)"
grep -q "instance" "$TEST_DIRECTORY"/dump2.err
check_status_maybe_lose "dump -d decodes" $? 0 "(ok)"

# --- the monitor's refusals: what it says when a command is incomplete,
# impossible, or names something that is not there.  A second session, so that
# the first one's chunks stay as they are.
commands="$TEST_DIRECTORY"/commands2
labels="$TEST_DIRECTORY"/labels2
: > "$commands"
: > "$labels"
command save-no-filename "save"
command print-no-argument "print"
command dump-no-argument "dump"
command search-unmanaged "search 0x8"
command dump-decode-unaligned "dump -d 0x`address_of cons` 2"
command context-out-of-range "context 5"
command set-context-out-of-range "set_context 99"
command call-fixnum "call 0x54"
command call-unknown-symbol "call nosuch-symbol"
command call-zero-arguments "call zoo-zero"
# With linkage space a symbol whose linkage cell was never filled in has 0 in
# its function slot rather than NIL; calling through that used to crash in
# call_into_lisp, so this pins the refusal.
command call-empty-function-cell "call identity"
# Two arguments, with a function that neither allocates nor needs a full
# thread state: on a dump, funcalling some functions (those that allocate, or
# that need a working control stack) does not work, which is a property of the
# standalone debugger rather than of the printer.
command call-two-arguments "call ash 0x54 0x54"
command unknown-command "nosuchcommand"
command ambiguous-command "c"
command quiet-line ""
command help-alias "?"
command pte-first-page "pte 0x1200000000"
command dump-zero-count "dump 0x$heap_start 0"
command dump-bad-count "dump 0x$heap_start xyz"
command call-too-many-arguments "call ash 0x54 0x54 0x54 0x54"
command hashtable-equal "hashtable 0x`address_of table-equal`"
command search-inside-object "search 0x1200000004"
command backtrace-default "backtrace"
command context-default "context"
command context-negative "context -1"
command btthread-all "btthread all"
command btthread-no-address "btthread 0x0"
command search-free-page "search 0x1203fff000"
command dump-decode-cons "dump -d 0x`address_of cons` 3"
# From the untagged start of a cons, so that the decode has to walk a non-header
# word and step over a cons.
command dump-decode-cons-start "dump -d 0x`printf '%x' $((0x\`address_of cons\` & ~7))` 2"
# A PC that is not in any code object: the command finds nothing to print.
command code-not-code "code 0x1200100000"
command call-function-object "call 0x`address_of zoo-zero-function`"
command call-three-arguments "call boole 0x2 0x54 0x54"
# This one saves a core, or tries to: either way it must not take the session
# with it.
command gc-and-save-no-filename "gc_and_save"
command gc-and-save "gc_and_save $TEST_DIRECTORY/saved.core"
command threads-after-gc-and-save "threads"
command exit "exit"
$SETSID "$LDB" "$dump" < "$commands" > /dev/null 2> "$TEST_DIRECTORY"/stderr2
check_status_maybe_lose "the second session exits cleanly" $? 0 "(ok)"
stderr="$TEST_DIRECTORY"/stderr2
check_prompts second
assert_command save-no-filename "Need filename" "save without a file name"
assert_command print-no-argument "expected an object" "print without an object"
assert_command dump-no-argument "invalid Lisp-level address" "dump without an address"
assert_command search-unmanaged "invalid Lisp-level address: 0x8" \
    "search refuses an unmanaged address"
assert_command dump-decode-unaligned \
    "Sorry, can only decode if aligned and stepping forward" \
    "dump -d complains about an unaligned address"
assert_command call-fixnum "is not a function pointer, symbol, or fdefn object" \
    "call refuses a fixnum"
assert_command call-unknown-symbol "invalid Lisp object" \
    "call of an unknown name"
assert_command call-zero-arguments "ZERO" "call with no arguments"
assert_command call-empty-function-cell "is undefined" \
    "call of a symbol with an empty function cell"
assert_command unknown-command "unknown command" "an unknown command"
assert_command ambiguous-command "is ambiguous" "an ambiguous abbreviation"
assert_command dump-no-argument "invalid Lisp-level address" "dump without an address"
assert_command backtrace-default "Backtrace:" "backtrace with no argument"
assert_command context-default "printing context 0" "context with no argument"
assert_command context-negative "invalid number" "context with a negative index"
# An index the thread does not have must be refused rather than left in the
# TLS index for the next command to run off the end of the context array.
assert_command set-context-out-of-range "There are 1 interrupt contexts" \
    "set_context refuses an index out of range"
assert_command btthread-all "Unsupported" "btthread all"
assert_command btthread-no-address "invalid Lisp-level address" \
    "btthread with an address that is not one"
assert_command gc-and-save-no-filename "Need filename" \
    "gc_and_save without a file name"
assert_command search-free-page "Not found" "search in a page with no object"
assert_command dump-decode-cons "Sorry, can only decode if aligned" \
    "dump -d from the middle of a cons"
assert_command dump-decode-cons-start "0x" "dump -d from a cons's start"
assert_command call-function-object "ZERO" "call of a function object"
assert_command call-three-arguments "0x" "call with three arguments"
assert_command threads-after-gc-and-save '"main thread"' \
    "the session survives gc_and_save"
assert_command help-alias "Display this help information" "the ? alias"
assert_command pte-first-page "page 0 base" "pte of the first page"
assert_command search-inside-object "#x1200000003" \
    "search of an address inside an object finds it"
assert_command dump-zero-count "COUNT must be non-zero" "dump with a zero count"
assert_command dump-bad-count "invalid number" "dump with a count that is not one"
assert_command call-too-many-arguments "too many arguments" \
    "call with more arguments than it takes"
assert_command hashtable-equal "Count=5" "hashtable of an EQUAL table"

# --- starting ldb itself: without a dump, with one that does not exist, and
# with one that is not a dump.
$SETSID "$LDB" > /dev/null 2> "$TEST_DIRECTORY"/usage.err
check_status_maybe_lose "ldb without an argument fails" $? 1 "(ok)"
grep -q "Usage: ldb crashdump" "$TEST_DIRECTORY"/usage.err
check_status_maybe_lose "ldb without an argument says how to use it" $? 0 "(ok)"

$SETSID "$LDB" "$TEST_DIRECTORY"/nonexistent > /dev/null 2> "$TEST_DIRECTORY"/missing.err
check_status_maybe_lose "ldb with a missing dump fails" $? 1 "(ok)"
grep -q "can't open" "$TEST_DIRECTORY"/missing.err
check_status_maybe_lose "ldb with a missing dump says why" $? 0 "(ok)"

$SETSID "$LDB" /dev/null > /dev/null 2> "$TEST_DIRECTORY"/notadump.err
check_status_maybe_lose "ldb with something that is not a dump fails" $? 1 "(ok)"
grep -q "was called while loading the crashdump" "$TEST_DIRECTORY"/notadump.err
check_status_maybe_lose "ldb says the load was abandoned" $? 0 "(ok)"

# A dump that stops in the middle: the reader has to notice the section it
# expected is not the one it found.
head -c 4000000 "$dump" > "$TEST_DIRECTORY"/truncated
$SETSID "$LDB" "$TEST_DIRECTORY"/truncated > /dev/null 2> "$TEST_DIRECTORY"/trunc.err
check_status_maybe_lose "ldb with a truncated dump fails" $? 1 "(ok)"
# Whether the reader notices a section it did not expect or a short read
# depends on where the file stops; either way it has to say so.
grep -Eq "section messup|read failed" "$TEST_DIRECTORY"/trunc.err
check_status_maybe_lose "ldb says what it could not read" $? 0 "(ok)"

# Input that ends without "exit": the monitor reads end of file, and says so by
# failing, which is what it does when the reader goes away.
printf 'threads\n' | $SETSID "$LDB" "$dump" > /dev/null 2>&1
check_status_maybe_lose "end of input stops the monitor" $? 1 "(ok)"

# "quit" with nothing to read the answer from assumes yes.
printf 'quit\n' | $SETSID "$LDB" "$dump" > /dev/null 2> "$TEST_DIRECTORY"/quit-eof.err
check_status_maybe_lose "quit with no answer stops the process" $? 1 "(ok)"
grep -q "Unable to read response" "$TEST_DIRECTORY"/quit-eof.err
check_status_maybe_lose "quit says it assumed yes" $? 0 "(ok)"

# A dump whose preamble signature is wrong: the first word of the preamble is
# a size pair, which the loader checks before anything else.
cp "$dump" "$TEST_DIRECTORY"/badsig
printf '\000\000\000\000\000\000\000\000' \
    | dd of="$TEST_DIRECTORY"/badsig bs=1 seek=8 conv=notrunc 2>/dev/null
$SETSID "$LDB" "$TEST_DIRECTORY"/badsig > /dev/null 2> "$TEST_DIRECTORY"/badsig.err
check_status_maybe_lose "ldb with a bad preamble fails" $? 1 "(ok)"
grep -q "bad header" "$TEST_DIRECTORY"/badsig.err
check_status_maybe_lose "ldb says the header is bad" $? 0 "(ok)"

# A dump whose card size is not this build's: the loader checks that before it
# maps anything.
cp "$dump" "$TEST_DIRECTORY"/badcard
python3 - "$TEST_DIRECTORY"/badcard <<'PYEOF'
import struct, sys
path = sys.argv[1]
data = bytearray(open(path, 'rb').read())
# The preamble records the card size it was written with, in the low half of
# the word next to the card table's bit count.  Change the card size and the
# loader must refuse the dump.
for off in range(8, 8 + 0xf0, 8):
    word = struct.unpack_from('<Q', data, off)[0]
    if (word & 0xFFFFFFFF) == 1024 and (word >> 32) != 0:
        struct.pack_into('<I', data, off, 512)
        break
open(path, 'wb').write(data)
PYEOF
$SETSID "$LDB" "$TEST_DIRECTORY"/badcard > /dev/null 2> "$TEST_DIRECTORY"/badcard.err
check_status_maybe_lose "ldb with a different card size fails" $? 1 "(ok)"
# Either the card size check or a later one, depending on how the preamble's
# fields line up; either way the load has to be abandoned with a reason.
grep -Eq "memory parameters differ|crashdump" "$TEST_DIRECTORY"/badcard.err
check_status_maybe_lose "ldb says why it refused the dump" $? 0 "(ok)"

# "quit" answered yes ends the process with a failure status, which is its
# contract: the process was killed, not finished.
printf 'quit\ny\n' | $SETSID "$LDB" "$dump" > /dev/null 2>&1
check_status_maybe_lose "quit answered yes stops the process" $? 1 "(ok)"

# --- the monitor inside the image itself, rather than on a dump.  Some things
# only a live heap can answer: the catch blocks a thread has, the path to an
# object, the code containing a program counter, and a thread that has no
# interrupt context.  The same image script is used, and simply is not asked to
# write a dump; it records the addresses it will be asked about either way.
LDB_ADDRESS_FILE="$TEST_DIRECTORY"/inproc.addresses
export LDB_ADDRESS_FILE
$SETSID "$SBCL_RUNTIME" --core "$SBCL_CORE" $SBCL_ARGS \
        --load "$TEST_DIRECTORY"/ldb-dump.lisp < /dev/null > /dev/null 2>&1
inproc_object=`awk '$1 == "static-symbol" { print tolower($2) }' "$TEST_DIRECTORY"/inproc.addresses`
inproc_function=`awk '$1 == "function" { print tolower($2) }' "$TEST_DIRECTORY"/inproc.addresses`

commands="$TEST_DIRECTORY"/commands3
labels="$TEST_DIRECTORY"/labels3
: > "$commands"
: > "$labels"
command threads-inproc "threads"
command catchers-inproc "catchers"
command findpath-live "findpath 0x$inproc_object"
command code-live "code 0x$inproc_function"
command regs-inproc "regs"
command context-inproc "context"
command backtrace-inproc "backtrace 4"
command layouts-inproc "layouts"
command exit "exit"
$SETSID "$SBCL_RUNTIME" --core "$SBCL_CORE" $SBCL_ARGS \
        --load "$TEST_DIRECTORY"/ldb-dump.lisp \
        < "$commands" > "$TEST_DIRECTORY"/inproc.out 2> "$TEST_DIRECTORY"/stderr3
unset LDB_ADDRESS_FILE
check_status_maybe_lose "the in-image session exits cleanly" $? 0 "(ok)"
stderr="$TEST_DIRECTORY"/stderr3
check_prompts third
assert_command_matches catchers-inproc "uwp  : 0x" "catchers on a live image"
assert_command catchers-inproc "tag: " "catchers names the tag"
assert_command findpath-live "Liveness tracking" "findpath on a live image"
assert_command findpath-live "Answer:" "findpath finds a path"
assert_command code-live "codeblob" "code of a live program counter"
assert_command code-live "f\[0\]: " "code of a live program counter, fun table"
assert_command regs-inproc "CSP" "regs on a live image"
assert_command context-inproc "There are no interrupt contexts" \
    "context of a thread with none"
assert_command backtrace-inproc "ldb_monitor" "backtrace of a live image"
assert_command layouts-inproc "Dup, Layout, Hash" "layouts on a live image"

exit $EXIT_TEST_WIN
