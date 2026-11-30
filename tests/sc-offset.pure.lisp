;;;; Tests for the decoding of SC+OFFSET values (sc-offset.c, or its Rust
;;;; port in rs/src/sc_offset.rs).  The runtime decodes them when it
;;;; reports an internal error, so a wrong decoding shows up as a wrong
;;;; register in a crash report rather than as a wrong answer.
;;;;
;;;; The encoding itself is defined on the Lisp side, by
;;;; +SC+OFFSET-SCN-BYTES+ and +SC+OFFSET-OFFSET-BYTES+ and the encoders
;;;; and decoders in src/code/sc-offset.lisp, so the two decoders can be
;;;; compared directly.

(defun runtime-sc-number (sc-and-offset)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "sc_and_offset_sc_number"
                          (function sb-alien:int sb-alien:int))
   sc-and-offset))

(defun runtime-sc-offset (sc-and-offset)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "sc_and_offset_offset"
                          (function sb-alien:int sb-alien:int))
   sc-and-offset))

(with-test (:name (sc-and-offset-sc-number :agrees-with-the-lisp-decoder))
  ;; Every low value, then a sparse sample of the whole encoding width.
  (dotimes (value 256)
    (assert (= (runtime-sc-number value) (sb-c::sc+offset-scn value)))
    (assert (= (runtime-sc-offset value) (sb-c::sc+offset-offset value))))
  (loop for value from 0 below (ash 1 25) by 4093
        do (assert (= (runtime-sc-number value) (sb-c::sc+offset-scn value)))
           (assert (= (runtime-sc-offset value) (sb-c::sc+offset-offset value)))))

(with-test (:name (make-sc+offset :round-trips-through-the-runtime))
  ;; The other direction: a value built by the compiler's encoder decodes
  ;; back to the storage class and offset it was built from.
  (dolist (sc-number (loop for i below 16 collect i))
    (dolist (offset (list 0 1 2 3 255 1023 (1- (ash 1 20))))
      (let ((encoded (sb-c::make-sc+offset sc-number offset)))
        (assert (= (runtime-sc-number encoded) (sb-c::sc+offset-scn encoded)))
        (assert (= (runtime-sc-offset encoded) offset))))))
