;;; Tests for the Granlund-Montgomery division-by-constant magic
;;; number computation in src/runtime/math.c, callable because the
;;; runtime is linked with --export-dynamic.
;;;
;;; Two kinds of checks:
;;;  - property checks: the computed <m,a,s> / <m,s> must actually
;;;    compute truncating quotients when used the way the compiler
;;;    backends use them (see e.g. UDIV32-VIA-MULTIPLY in
;;;    src/compiler/x86-64/arith.lisp for the unsigned case, and
;;;    "Division by Invariant Integers using Multiplication" by
;;;    Granlund & Montgomery for the signed case);
;;;  - golden values anchoring a few divisors to the published
;;;    Hacker's Delight numbers (d=3: M=#x55555556 S=0; d=7:
;;;    M=#x92492493 S=2 signed; M=#xAAAAAAAB A=0 S=1 unsigned).

;;; The runtime symbols are not dynamically visible on win32.
#+win32
(invoke-restart 'run-tests::skip-file)

(sb-alien:define-alien-type nil
    (sb-alien:struct magics (m sb-alien:int) (s sb-alien:int)))
(sb-alien:define-alien-type nil
    (sb-alien:struct magicu (m sb-alien:unsigned-int)
                            (a sb-alien:int)
                            (s sb-alien:int)))

(defun sdiv-magic (d)
  (sb-alien:with-alien ((mag (sb-alien:struct magics)))
    (sb-alien:alien-funcall
     (sb-alien:extern-alien "compute_sdiv_magic32"
       (function sb-alien:void sb-alien:int (* (sb-alien:struct magics))))
     d (sb-alien:addr mag))
    (values (sb-alien:slot mag 'm) (sb-alien:slot mag 's))))

(defun udiv-magic (d)
  (sb-alien:with-alien ((mag (sb-alien:struct magicu)))
    (sb-alien:alien-funcall
     (sb-alien:extern-alien "compute_udiv_magic32"
       (function sb-alien:void sb-alien:unsigned-int
                 (* (sb-alien:struct magicu))))
     d (sb-alien:addr mag))
    (values (sb-alien:slot mag 'm) (sb-alien:slot mag 'a)
            (sb-alien:slot mag 's))))

(defconstant +2^31+ (expt 2 31))
(defconstant +2^32+ (expt 2 32))

;;; Quotient computation as done by UDIV32-VIA-MULTIPLY /
;;; UREM32-VIA-MULTIPLY given N and the <m,a,s> triple.
(defun udiv-via-magic (n m a s)
  (if (zerop a)
      (ash (* n m) (- (+ 32 s)))
      (let ((q (ash (* n m) -32)))
        (ash (+ (ash (- n q) -1) q) (- (1- s))))))

;;; Quotient computation as done by the backends for signed division
;;; by constant, given N (signed), the divisor D, and the <m,s> pair
;;; (M as a signed value; a negative M encodes the "add" case).
(defun sdiv-via-magic (n d m s)
  (let ((q (ash (* m n) -32)))          ; = mulhs(m, n)
    (cond ((and (minusp m) (plusp d)) (incf q n))
          ((and (plusp m) (minusp d)) (decf q n)))
    (setq q (ash q (- s)))              ; arithmetic shift
    (when (minusp q) (incf q))          ; round toward zero
    q))

;;; Deterministic pseudo-random numbers, so failures are reproducible.
(defvar *rand-state* 42)
(defun next-rand (limit)
  (setf *rand-state* (mod (+ (* 1103515245 *rand-state*) 12345) (expt 2 31)))
  ;; LCG low bits are poor; use higher bits
  (mod (ash *rand-state* -8) limit))

(defun dividend-grid (d limit)
  (remove-duplicates
   (remove-if-not
    (lambda (n) (<= 0 n limit))
    (append '(0 1 2 3)
            (loop for k in (list 1 2 3 5 100 65536)
                  append (list (1- (* k d)) (* k d) (1+ (* k d))))
            (list (1- (expt 2 31)) (expt 2 31) (1+ (expt 2 31))
                  (1- limit) limit)
            (loop repeat 20 collect (next-rand limit))))))

(with-test (:name udiv-magic.property)
  (let ((*rand-state* 42))
    ;; NB: d=1 produces the degenerate <0,1,0> which does not fit the
    ;; VOP formula; the compiler folds division by 1 away before this
    ;; code can be reached, so start at 2.
    (dolist (d (append (loop for i from 2 to 128 collect i)
                       '(1000 65535 65536 65537 1000003
                         305419896 ; #x12345678
                         2147483647 2147483648 2147483649
                         4294967294 4294967295)))
      (multiple-value-bind (m a s) (udiv-magic d)
        ;; The algorithm can yield S=32 (e.g. for d=2^31+1).  The
        ;; (currently unused) UDIV32-VIA-MULTIPLY vop declares its
        ;; shift as (INTEGER 0 31), so whoever wires up that path
        ;; will have to exclude such divisors; the formula itself
        ;; still holds, so test them anyway.
        (assert (and (<= 0 m (1- +2^32+)) (member a '(0 1)) (<= 0 s 32)))
        (dolist (n (dividend-grid d (1- +2^32+)))
          (assert (eql (udiv-via-magic n m a s) (floor n d))
                  (d n m a s)
                  "udiv magic wrong: d=~D n=~D <m,a,s>=~S" d n (list m a s)))))))

(with-test (:name sdiv-magic.property)
  (let ((*rand-state* 43))
    (dolist (d (append (loop for i from 2 to 128 collect i)
                       (loop for i from 2 to 128 collect (- i))
                       '(1000 -1000 1000003 -1000003
                         2147483647 -2147483648)))
      (multiple-value-bind (m s) (sdiv-magic d)
        (assert (<= 0 s 31))
        (dolist (n (append (mapcar #'- (dividend-grid (abs d) +2^31+))
                           (dividend-grid (abs d) (1- +2^31+))))
          (let ((n (max (min n (1- +2^31+)) (- +2^31+))))
            (assert (eql (sdiv-via-magic n d m s) (truncate n d))
                    (d n m s)
                    "sdiv magic wrong: d=~D n=~D <m,s>=~S" d n (list m s))))))))

(with-test (:name div-magic.golden)
  ;; Published Hacker's Delight values.
  (assert (equal (multiple-value-list (sdiv-magic 3))
                 (list #x55555556 0)))
  (assert (equal (multiple-value-list (sdiv-magic 7))
                 (list (- #x92492493 +2^32+) 2))) ; M is negative as int
  (assert (equal (multiple-value-list (udiv-magic 3))
                 (list #xAAAAAAAB 0 1)))
  (assert (equal (multiple-value-list (udiv-magic 7))
                 (list #x24924925 1 3)))
  (assert (equal (multiple-value-list (udiv-magic 10))
                 (list #xCCCCCCCD 0 3))))
