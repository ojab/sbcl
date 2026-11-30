;;;; The runtime's register-name array (regnames.c, or its Rust port in
;;;; rs/src/regnames.rs).  The monitor prints a thread's registers by these
;;;; names and the address parser accepts them, so they are part of the
;;;; machine's ABI; the Lisp list they come from is only around at build
;;;; time (genesis writes it into genesis/regnames.h), so this pins the
;;;; names rather than comparing against a Lisp variable.

(defun runtime-register-name (index)
  (let ((array (sb-alien:extern-alien "lisp_register_names"
                                      (sb-alien:array sb-alien:c-string 16))))
    (sb-alien:deref array index)))

#+x86-64
(with-test (:name (lisp-register-names :x86-64))
  (loop for index from 0
        for expected in '("RAX" "RCX" "RDX" "RBX" "RSP" "RBP" "RSI" "RDI"
                          "R8" "R9" "R10" "R11" "R12" "R13" "R14" "R15")
        do (assert (string= (runtime-register-name index) expected))))

#+x86-64
(with-test (:name (lisp-register-names :case-insensitive-lookup-is-possible))
  ;; The monitor's address parser compares a name case-insensitively, so
  ;; the names have to be plain ASCII with no padding.
  (dotimes (index 16)
    (let ((name (runtime-register-name index)))
      (assert (plusp (length name)))
      (assert (every (lambda (char) (<= (char-code char) 127)) name))
      (assert (string= name (string-upcase name))))))
