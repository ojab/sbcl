;;; Tests for the hopscotch table in src/runtime/hopscotch.c (or its
;;; Rust port in src/runtime/rs/src/hopscotch.rs), driven through the
;;; C ABI via SB-ALIEN.  The table struct is treated as an opaque
;;; blob of memory; only the functional interface is exercised.

;;; The runtime symbols are not dynamically visible on win32.
#+win32
(invoke-restart 'run-tests::skip-file)

(sb-alien:define-alien-routine ("hopscotch_create" %hh-create) sb-alien:void
  (ht sb-sys:system-area-pointer)
  (hashfun sb-alien:int)
  (bytes-per-value sb-alien:int)
  (size sb-alien:int)
  (hop-range sb-alien:char))

(sb-alien:define-alien-routine ("hopscotch_destroy" %hh-destroy) sb-alien:void
  (ht sb-sys:system-area-pointer))

(sb-alien:define-alien-routine ("hopscotch_insert" %hh-insert) sb-alien:int
  (ht sb-sys:system-area-pointer)
  (key sb-alien:word)
  (val sb-alien:signed-word))

(sb-alien:define-alien-routine ("hopscotch_put" %hh-put) sb-alien:int
  (ht sb-sys:system-area-pointer)
  (key sb-alien:word)
  (val sb-alien:signed-word))

(sb-alien:define-alien-routine ("hopscotch_get" %hh-get) sb-alien:signed-word
  (ht sb-sys:system-area-pointer)
  (key sb-alien:word)
  (notfound sb-alien:signed-word))

(sb-alien:define-alien-routine ("hopscotch_get_ref" %hh-get-ref)
    sb-sys:system-area-pointer
  (ht sb-sys:system-area-pointer)
  (key sb-alien:word))

(sb-alien:define-alien-routine ("hopscotch_containsp" %hh-containsp) sb-alien:int
  (ht sb-sys:system-area-pointer)
  (key sb-alien:word))

(sb-alien:define-alien-routine ("hopscotch_delete" %hh-delete) sb-alien:int
  (ht sb-sys:system-area-pointer)
  (key sb-alien:word))

(sb-alien:define-alien-routine ("hopscotch_reset" %hh-reset) sb-alien:void
  (ht sb-sys:system-area-pointer))

(defconstant +hh-default+ 1)
(defconstant +hh-mix+ 2)
(defconstant +hh-string-hash+ 3)
(defconstant +hh-vector-hash+ 4)

(defmacro with-hh-table ((ht &key (hashfun '+hh-default+)
                                  (value-size 'sb-vm:n-word-bytes)
                                  (size 8)
                                  (hop-range 0))
                         &body body)
  "Evaluate BODY with HT bound to a SAP of a fresh zeroed table
   created with the given parameters, destroyed afterwards."
  (let ((buf (gensym)) (size* (gensym)))
    `(let ((,buf (make-array 16 :element-type '(unsigned-byte 64)
                                :initial-element 0))
           (,size* ,size))
       (sb-sys:with-pinned-objects (,buf)
         (let ((,ht (sb-sys:vector-sap ,buf)))
           (%hh-create ,ht ,hashfun ,value-size ,size* ,hop-range)
           (unwind-protect (progn ,@body)
             (%hh-destroy ,ht)))))))

;;; Object base address (pointing at the header word) of a heap
;;; object, as the C code expects it: the tagged address with the
;;; lowtag bits removed.
(defun object-base (object)
  (logandc2 (sb-kernel:get-lisp-obj-address object) sb-vm:lowtag-mask))

(with-test (:name hopscotch.basic)
  (with-hh-table (ht)
    ;; Insert enough keys to force several resizes; with > 16384
    ;; logical bins the default hash also switches to hopscotch_hmix.
    (let ((n 40000))
      (loop for i from 1 to n
            ;; keys must be nonzero; count is returned
            do (assert (eql (%hh-insert ht (1+ (* 2 i)) i) i)))
      (loop for i from 1 to n
            do (assert (eql (%hh-get ht (1+ (* 2 i)) -1) i))
               (assert (eql (%hh-containsp ht (1+ (* 2 i))) 1)))
      ;; Absent keys (even numbers were never inserted)
      (assert (eql (%hh-get ht 2 -1) -1))
      (assert (zerop (%hh-containsp ht 2)))
      ;; PUT updates in place and returns 0
      (assert (zerop (%hh-put ht 3 111)))
      (assert (eql (%hh-get ht 3 -1) 111))
      ;; ... or inserts, returning the new count
      (assert (eql (%hh-put ht 2 222) (1+ n)))
      (assert (eql (%hh-get ht 2 -1) 222))
      ;; DELETE
      (assert (eql (%hh-delete ht 3) 1))
      (assert (zerop (%hh-delete ht 3)))
      (assert (eql (%hh-get ht 3 -1) -1))
      (assert (zerop (%hh-containsp ht 3))))))

(with-test (:name hopscotch.get-ref)
  (with-hh-table (ht)
    (%hh-insert ht 10 5)
    ;; Existing key: ref points at the value cell.
    (let ((ref (%hh-get-ref ht 10)))
      (assert (eql (sb-sys:sap-ref-word ref 0) 5))
      (setf (sb-sys:sap-ref-word ref 0) 77)
      (assert (eql (%hh-get ht 10 -1) 77)))
    ;; Absent key: inserted with value 0.
    (let ((ref (%hh-get-ref ht 12)))
      (assert (eql (sb-sys:sap-ref-word ref 0) 0))
      (setf (sb-sys:sap-ref-word ref 0) 99)
      (assert (eql (%hh-get ht 12 -1) 99))
      (assert (eql (%hh-containsp ht 12) 1)))))

(with-test (:name hopscotch.mix-hash)
  (with-hh-table (ht :hashfun +hh-mix+ :size 16 :hop-range 4)
    (loop for i from 1 to 1000
          do (%hh-insert ht (* i 4096) (* 3 i)))
    (loop for i from 1 to 1000
          do (assert (eql (%hh-get ht (* i 4096) -1) (* 3 i))))))

(with-test (:name hopscotch.small-values)
  ;; Values are stored in the smallest signed integer of the given
  ;; size, and read back sign-extended.
  (with-hh-table (ht :value-size 1 :size 16)
    (%hh-insert ht 5 200) ; 200 as int8 = -56
    (assert (eql (%hh-get ht 5 0) -56)))
  (with-hh-table (ht :value-size 2 :size 16)
    (%hh-insert ht 5 70000) ; 70000 mod 2^16 = 4464
    (assert (eql (%hh-get ht 5 0) 4464)))
  ;; A hashset (value-size 0): GET returns index+1, so nonzero when found.
  (with-hh-table (ht :value-size 0 :size 16)
    (%hh-insert ht 7 0)
    (assert (plusp (%hh-get ht 7 0)))
    (assert (eql (%hh-get ht 9 0) 0))))

(with-test (:name hopscotch.reset)
  (with-hh-table (ht :size 8)
    (loop for i from 1 to 100 do (%hh-insert ht i i))
    (%hh-reset ht)
    (assert (eql (%hh-get ht 50 -1) -1))
    (assert (zerop (%hh-containsp ht 50)))
    ;; The first insert after reset reports count 1 again.
    (assert (eql (%hh-insert ht 50 5050) 1))
    (assert (eql (%hh-get ht 50 -1) 5050))))

(with-test (:name hopscotch.string-hash)
  (let ((foo (copy-seq "foo"))
        (bar (copy-seq "bar"))
        (foo2 (copy-seq "foo")) ; distinct object, same contents
        (baz (copy-seq "baz")))
    (sb-sys:with-pinned-objects (foo bar foo2 baz)
      (with-hh-table (ht :hashfun +hh-string-hash+)
        (%hh-insert ht (object-base foo) 1)
        (%hh-insert ht (object-base bar) 2)
        ;; Lookup by contents, not identity.
        (assert (eql (%hh-get ht (object-base foo2) -1) 1))
        (assert (eql (%hh-get ht (object-base foo) -1) 1))
        (assert (eql (%hh-get ht (object-base bar) -1) 2))
        (assert (eql (%hh-get ht (object-base baz) -1) -1))
        (assert (eql (%hh-containsp ht (object-base foo2)) 1))))))

(with-test (:name hopscotch.vector-hash)
  (flet ((ub8vec (list) (make-array (length list)
                                    :element-type '(unsigned-byte 8)
                                    :initial-contents list)))
    (let ((v1 (ub8vec '(1 2 3)))
          (v2 (ub8vec '(4 5 6 7)))
          (v1-copy (ub8vec '(1 2 3)))
          (v9 (ub8vec '(9))))
      (sb-sys:with-pinned-objects (v1 v2 v1-copy v9)
        (with-hh-table (ht :hashfun +hh-vector-hash+)
          (%hh-insert ht (object-base v1) 10)
          (%hh-insert ht (object-base v2) 20)
          (assert (eql (%hh-get ht (object-base v1-copy) -1) 10))
          (assert (eql (%hh-get ht (object-base v2) -1) 20))
          (assert (eql (%hh-get ht (object-base v9) -1) -1)))))))
