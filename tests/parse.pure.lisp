;;; Tests for the LDB parser in src/runtime/parse.c (or its Rust port
;;; in src/runtime/rs/src/parse.rs), driven through the C ABI.
;;;
;;; The parser works on a mutable character buffer by advancing a
;;; char**, so the tests build a NUL-terminated buffer in a pinned
;;; vector, keep a char* pointing into it, and pass a char** to that.

;;; Symbols are not dynamically visible on win32.
#+win32
(invoke-restart 'run-tests::skip-file)

(sb-alien:define-alien-routine ("more_p" %more-p) (sb-alien:boolean 8)
  (ptr sb-sys:system-area-pointer))

(sb-alien:define-alien-routine ("parse_token" %parse-token)
    sb-sys:system-area-pointer
  (ptr sb-sys:system-area-pointer))

(sb-alien:define-alien-routine ("parse_number" %parse-number) sb-alien:int
  (ptr sb-sys:system-area-pointer)
  (output sb-sys:system-area-pointer)
  (errstream sb-sys:system-area-pointer))

(sb-alien:define-alien-routine ("parse_lispobj" %parse-lispobj) sb-alien:int
  (ptr sb-sys:system-area-pointer)
  (output sb-sys:system-area-pointer)
  (errstream sb-sys:system-area-pointer))

(sb-alien:define-alien-routine ("parse_addr" %parse-addr) sb-alien:int
  (ptr sb-sys:system-area-pointer)
  (safely (sb-alien:boolean 8))
  (output sb-sys:system-area-pointer)
  (errstream sb-sys:system-area-pointer))

;;; FILE* plumbing, for checking the error messages.
(sb-alien:define-alien-routine ("fdopen" %fdopen) sb-sys:system-area-pointer
  (fd sb-alien:int)
  (mode sb-alien:c-string))
(sb-alien:define-alien-routine ("fclose" %fclose) sb-alien:int
  (stream sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("fflush" %fflush) sb-alien:int
  (stream sb-sys:system-area-pointer))

;;; The char* cell the parser advances; kept at lisp level (and pinned
;;; for the duration of each use) so that no SAP aliasing games are
;;; needed.
(defvar *sap-cell* (make-array 1 :element-type '(unsigned-byte 64)
                                 :initial-element 0))

(defmacro with-buffer ((buf-var ptr-var string) &body body)
  "Bind BUF-VAR to a pinned vector holding STRING (NUL terminated),
   and PTR-VAR to the SAP of *SAP-CELL*, whose single element points
   at the buffer's first byte.  Note that the parse functions modify
   the buffer in place."
  `(let ((,buf-var (make-array 128 :element-type '(unsigned-byte 8)
                                  :initial-element 0)))
     (replace ,buf-var (map '(vector (unsigned-byte 8)) #'char-code ,string))
     (sb-sys:with-pinned-objects (,buf-var *sap-cell*)
       (setf (aref *sap-cell* 0)
             (sb-sys:sap-int (sb-sys:vector-sap ,buf-var)))
       (let ((,ptr-var (sb-sys:vector-sap *sap-cell*)))
         ,@body))))

(defun current-string (ptr)
  "The string currently pointed at by the char* in PTR."
  (declare (ignore ptr))
  (let ((start (aref *sap-cell* 0)))
    (with-output-to-string (s)
      (loop for i from 0
            for code = (sb-sys:sap-ref-8 (sb-sys:int-sap start) i)
            until (zerop code)
            do (write-char (code-char code) s)))))

(defun current-string-values (sap)
  (with-output-to-string (s)
    (loop for i from 0
          for code = (sb-sys:sap-ref-8 sap i)
          until (zerop code)
          do (write-char (code-char code) s))))

(defun offset-of (ptr base)
  (declare (ignore ptr))
  (- (aref *sap-cell* 0) base))

(with-test (:name parse.more-p)
  (with-buffer (buf ptr "   abc")
    (assert (eq (%more-p ptr) t))
    (assert (string= (current-string ptr) "abc") () "whitespace was skipped"))
  (with-buffer (buf ptr "   ")
    (assert (eq (%more-p ptr) nil)))
  (with-buffer (buf ptr "")
    (assert (eq (%more-p ptr) nil))))

(with-test (:name parse.token)
  (with-buffer (buf ptr "  alpha beta")
    (let ((base (sb-sys:sap-int (sb-sys:vector-sap buf))))
      ;; First token.
      (let ((token (%parse-token ptr)))
        (assert (string= (current-string-values token) "alpha"))
        (assert (string= (current-string ptr) "beta"))
        (assert (eql (offset-of ptr base) 8))) ; past "alpha" and its NUL
      ;; Second token; no trailing separator, so the pointer stops at NUL.
      (assert (string= (current-string-values (%parse-token ptr)) "beta"))
      (assert (string= (current-string ptr) ""))
      ;; Nothing left.
      (assert (zerop (sb-sys:sap-int (%parse-token ptr)))))))

(with-test (:name parse.number)
  (flet ((parse-number (string)
           (with-buffer (buf ptr string)
             (declare (ignore buf))
             (let ((outbuf (make-array 1 :element-type '(unsigned-byte 64)
                                         :initial-element 0)))
               (sb-sys:with-pinned-objects (outbuf)
                 (values (%parse-number ptr (sb-sys:vector-sap outbuf)
                                        (sb-sys:int-sap 0))
                         (sb-sys:sap-ref-32 (sb-sys:vector-sap outbuf) 0)))))))
    ;; Decimal, hex and octal forms, all accepted by string_to_long.
    (assert (equal (multiple-value-list (parse-number "42")) '(1 42)))
    (assert (equal (multiple-value-list (parse-number "0x2A")) '(1 42)))
    (assert (equal (multiple-value-list (parse-number "0X2a")) '(1 42)))
    (assert (equal (multiple-value-list (parse-number "#x2A")) '(1 42)))
    (assert (equal (multiple-value-list (parse-number "052")) '(1 42)))
    (assert (equal (multiple-value-list (parse-number "#o52")) '(1 42)))
    (assert (equal (multiple-value-list (parse-number "0")) '(1 0)))
    (assert (equal (multiple-value-list (parse-number "#X2a")) '(1 42)))))

(defmacro with-error-stream ((stream-var) &body body)
  "Run BODY with STREAM-VAR bound to a FILE* whose output is captured;
   return (values BODY-VALUE CAPTURED-OUTPUT)."
  `(multiple-value-bind (read-fd write-fd) (sb-unix:unix-pipe)
     (assert read-fd)
     (let ((,stream-var (%fdopen write-fd "w")))
       (assert ,stream-var)
       (let ((results (multiple-value-list (progn ,@body))))
         (%fflush ,stream-var)
         (%fclose ,stream-var)
         (let ((out (make-string-output-stream))
               (buf (make-array 256 :element-type '(unsigned-byte 8))))
           (loop
             (multiple-value-bind (n errno)
                 (sb-unix:unix-read read-fd (sb-sys:vector-sap buf) 256)
               (declare (ignore errno))
               (when (or (null n) (zerop n)) (return))
               (write-string (map 'string #'code-char (subseq buf 0 n)) out)))
           (sb-unix:unix-close read-fd)
           (values (first results) (get-output-stream-string out)))))))

(with-test (:name parse.number-errors)
  ;; Trailing junk makes string_to_long fail.
  (multiple-value-bind (ok output)
      (with-buffer (buf ptr "0x2AL")
        (with-error-stream (stream)
          (%parse-number ptr (sb-sys:int-sap 0) stream)))
    (assert (eql ok 0))
    (assert (search "invalid number" output)))
  (multiple-value-bind (ok output)
      (with-buffer (buf ptr "zzz")
        (with-error-stream (stream)
          (%parse-number ptr (sb-sys:int-sap 0) stream)))
    (assert (eql ok 0))
    (assert (search "invalid number" output))
    (assert (search "zzz" output)))
  (multiple-value-bind (ok output)
      (with-buffer (buf ptr "")
        (with-error-stream (stream)
          (%parse-number ptr (sb-sys:int-sap 0) stream)))
    (assert (eql ok 0))
    (assert (search "expected a number" output))))

(with-test (:name parse.addr)
  (flet ((parse-addr (string &key safely)
           (with-buffer (buf ptr string)
                  (let ((buf2 (make-array 1 :element-type '(unsigned-byte 64)
                                       :initial-element 0)))
               (sb-sys:with-pinned-objects (buf2)
                 (let ((ok (%parse-addr ptr safely
                                        (sb-sys:vector-sap buf2)
                                        (sb-sys:int-sap 0))))
                   (values ok (sb-sys:sap-ref-word
                               (sb-sys:vector-sap buf2) 0))))))))
    ;; Plain numbers are word-aligned (rounded down).
    (assert (equal (multiple-value-list (parse-addr "4096")) '(1 4096)))
    (assert (equal (multiple-value-list (parse-addr "4097")) '(1 4096)))
    (assert (equal (multiple-value-list (parse-addr "4098")) '(1 4096)))
    (assert (equal (multiple-value-list (parse-addr "4099")) '(1 4096)))
    (assert (equal (multiple-value-list (parse-addr "4100")) '(1 4100)))
    (assert (equal (multiple-value-list (parse-addr "0x1000")) '(1 4096)))))

(with-test (:name parse.addr-safely)
  ;; With SAFELY, a non-heap address is rejected (and reported).
  (multiple-value-bind (ok output)
      (with-buffer (buf ptr "4096")
        (declare (ignore buf))
        (with-error-stream (stream)
          (%parse-addr ptr t (sb-sys:int-sap 0) stream)))
    (assert (eql ok 0))
    (assert (search "invalid Lisp-level address" output))))

(with-test (:name parse.addr-errors)
  (multiple-value-bind (ok output)
      (with-buffer (buf ptr "$nosuchvariable")
        (with-error-stream (stream)
          (%parse-addr ptr nil (sb-sys:int-sap 0) stream)))
    (assert (eql ok 0))
    (assert (search "unknown variable" output)))
  (multiple-value-bind (ok output)
      (with-buffer (buf ptr "notanumber")
        (with-error-stream (stream)
          (%parse-addr ptr nil (sb-sys:int-sap 0) stream)))
    (assert (eql ok 0))
    (assert (search "invalid number" output)))
  (multiple-value-bind (ok output)
      (with-buffer (buf ptr "")
        (with-error-stream (stream)
          (%parse-addr ptr nil (sb-sys:int-sap 0) stream)))
    (assert (eql ok 0))
    (assert (search "expected an address" output))))

;;;; parse_lispobj: numbers, symbols, registers and addresses.

(defun parse-lispobj (string)
  "Parse STRING with the monitor's object syntax; return (values OK VALUE)."
  (with-buffer (buf ptr string)
    (declare (ignore buf))
    (let ((out (make-array 1 :element-type '(unsigned-byte 64)
                             :initial-element 0)))
      (sb-sys:with-pinned-objects (out)
        (values (%parse-lispobj ptr (sb-sys:vector-sap out)
                               (sb-sys:int-sap 0))
                (sb-sys:sap-ref-word (sb-sys:vector-sap out) 0))))))

(with-test (:name parse.lispobj-numbers)
  (assert (equal (multiple-value-list (parse-lispobj "42")) '(1 42)))
  (assert (equal (multiple-value-list (parse-lispobj "0x2a")) '(1 42)))
  (assert (equal (multiple-value-list (parse-lispobj "#o52")) '(1 42)))
  ;; Fixnums are usable as lispobjs directly, so a small number is
  ;; returned tagged: 42 is #.(ash 42 1) on 64-bit... but the monitor
  ;; returns the raw word, which callers tag as needed.
  (assert (equal (multiple-value-list (parse-lispobj "0")) '(1 0))))

(with-test (:name parse.lispobj-symbols)
  ;; A symbol is found by name in the GC-managed spaces and returned as
  ;; a tagged pointer to the symbol object.
  (let ((car-address (sb-kernel:get-lisp-obj-address 'car)))
    (multiple-value-bind (ok value) (parse-lispobj "car")
      (assert (eql ok 1))
      (assert (= value car-address)))
    ;; Case-insensitively on the second pass.
    (multiple-value-bind (ok value) (parse-lispobj "CAR")
      (assert (eql ok 1))
      (assert (= value car-address))))
  ;; An unknown name is reported.
  (multiple-value-bind (ok output)
      (with-buffer (buf ptr "no-such-symbol-here")
        (declare (ignore buf))
        (with-error-stream (stream)
          (%parse-lispobj ptr (sb-sys:int-sap 0) stream)))
    (declare (ignore ok))
    (assert (search "invalid Lisp object" output))))

(with-test (:name parse.lispobj-address)
  ;; @ADDRESS reads the first word at a GC-managed address.
  (let* ((cons (cons :the-car :the-cdr))
         (address (logandc2 (sb-kernel:get-lisp-obj-address cons)
                            sb-vm:lowtag-mask)))
    (multiple-value-bind (ok value)
        (parse-lispobj (format nil "@~D" address)) ; decimal, per string_to_long
      (assert (eql ok 1))
      ;; The first word of a cons is its car.
      (assert (= value (sb-kernel:get-lisp-obj-address :the-car)))))
  ;; An address the GC does not manage is rejected.
  (multiple-value-bind (ok output)
      (with-buffer (buf ptr "@1000")
        (declare (ignore buf))
        (with-error-stream (stream)
          (%parse-lispobj ptr (sb-sys:int-sap 0) stream)))
    (declare (ignore ok))
    (assert (search "invalid Lisp-level address" output))))

(with-test (:name parse.lispobj-registers)
  ;; Without a current interrupt context the register syntax must be
  ;; rejected rather than read from a stale context array.
  (multiple-value-bind (ok output)
      (with-buffer (buf ptr "$rax")
        (declare (ignore buf))
        (with-error-stream (stream)
          (%parse-lispobj ptr (sb-sys:int-sap 0) stream)))
    (declare (ignore ok))
    (assert (search "no current interrupt context" output)))
  ;; $ followed by a non-letter is a variable reference, not a register.
  (multiple-value-bind (ok output)
      (with-buffer (buf ptr "$1nosuchvariable")
        (declare (ignore buf))
        (with-error-stream (stream)
          (%parse-lispobj ptr (sb-sys:int-sap 0) stream)))
    (declare (ignore ok))
    (assert (search "unknown variable" output))))
