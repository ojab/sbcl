;;; Tests for the varint codec in src/runtime/var-io.c (or its Rust
;;; port in src/runtime/rs/src/var_io.rs), driven through the C ABI.
;;;
;;; The encodings are shared with Lisp (READ-VAR-INTEGER /
;;; WRITE-VAR-INTEGER in src/code/debug-var-io.lisp), so the Lisp
;;; functions are used as the cross-check for the C side.

;;; The runtime symbols are not dynamically visible on win32.
#+win32
(invoke-restart 'run-tests::skip-file)

(sb-alien:define-alien-routine ("read_var_integer" %read-var-integer) sb-alien:int
  (source sb-sys:system-area-pointer)
  (offset sb-sys:system-area-pointer))

(sb-alien:define-alien-routine ("skip_var_string" %skip-var-string) sb-alien:void
  (source sb-sys:system-area-pointer)
  (offset sb-sys:system-area-pointer))

(sb-alien:define-alien-routine ("varint_unpacker_init" %unpacker-init) sb-alien:void
  (unpacker sb-sys:system-area-pointer)
  (integer sb-alien:word)) ; lispobj

(sb-alien:define-alien-routine ("varint_unpack" %varint-unpack) sb-alien:int
  (unpacker sb-sys:system-area-pointer)
  (result sb-sys:system-area-pointer))

(sb-alien:define-alien-routine ("skip_data_stream" %skip-data-stream) sb-alien:void
  (unpacker sb-sys:system-area-pointer))

;; Only compiled with sb-core-compression.
(sb-alien:define-alien-routine ("pack_varint" %pack-varint) sb-alien:int
  (input sb-alien:unsigned-int)
  (output sb-sys:system-area-pointer))

(defmacro with-bytes ((sap bytes) &body body)
  "Bind SAP to a pinned, pointer-aligned buffer holding BYTES.
   The buffer is larger than BYTES so that over-reads are harmless
   to the test process."
  (let ((vec (gensym)))
    `(let ((,vec (make-array 64 :element-type '(unsigned-byte 8)
                                :initial-element 0)))
       (replace ,vec (coerce ,bytes '(vector (unsigned-byte 8))))
       (sb-sys:with-pinned-objects (,vec)
         (let ((,sap (sb-sys:vector-sap ,vec)))
           ,@body)))))

(defmacro with-unpacker ((sap object) &body body)
  "Bind SAP to a buffer holding the 32-byte struct varint_unpacker."
  (let ((vec (gensym)))
    `(let ((,vec (make-array 4 :element-type '(unsigned-byte 64) :initial-element 0)))
       (sb-sys:with-pinned-objects (,vec)
         (let ((,sap (sb-sys:vector-sap ,vec)))
           (%unpacker-init ,sap ,object)
           ,@body)))))

;;; VARINT_UNPACKER-INIT takes a *lispobj*: for a fixnum source the
;;; bytes decoded are those of FIXNUM-VALUE(obj), i.e. the word
;;; shifted right by N-FIXNUM-TAG-BITS.  So to get a word W, pass
;;; the tagged fixnum (ash w n-fixnum-tag-bits).
(defun fixnum-object (word)
  (ash word sb-vm:n-fixnum-tag-bits))

(defun read-var-int (bytes &optional (offset 0))
  "Read one varint from BYTES at OFFSET; return (values VALUE NEW-OFFSET)."
  (with-bytes (sap bytes)
    (sb-sys:with-pinned-objects (bytes)
      (sb-alien:with-alien ((off sb-alien:int offset))
        (let ((v (%read-var-integer sap (sb-alien:alien-sap (sb-alien:addr off)))))
          (values v off))))))

(defun write-var-int (value)
  "Canonical varint bytes for VALUE, via the Lisp implementation."
  (let ((vec (make-array 5 :element-type '(unsigned-byte 8)
                           :adjustable t :fill-pointer 0)))
    (sb-c::write-var-integer value vec)
    (coerce vec 'list)))

(with-test (:name var-int.encoding-vectors)
  ;; Single-byte values, including the 7-bit boundary.
  (loop for v from 0 to 127
        do (multiple-value-bind (got new-offset)
               (read-var-int (list v))
             (assert (eql got v))
             (assert (eql new-offset 1))))
  ;; 128 needs two bytes: LEB128 with continuation bit.
  (assert (equal (multiple-value-list (read-var-int '(#x80 #x01))) '(128 2)))
  ;; Largest 32-bit value in five bytes.  Note that the C
  ;; function's result type is a signed int, so values with the top
  ;; bit set come back negative; the bit pattern is what matters.
  (multiple-value-bind (got new-offset)
      (read-var-int '(#xFF #xFF #xFF #xFF #x0F))
    (assert (eql (ldb (byte 32 0) got) (1- (expt 2 32))))
    (assert (eql got -1)) ; signed result
    (assert (eql new-offset 5))))

(with-test (:name var-int.matches-lisp)
  ;; Every value the Lisp encoder produces must decode identically.
  (dolist (v (append (loop for i from 0 to 300 collect i)
                     (loop for i from 0 to 31 collect (1- (expt 2 i)))
                     (loop for i from 0 to 31 collect (expt 2 i))
                     (list (1- (expt 2 32)) #xDEADBEEF #x7FFFFFFF)))
    (multiple-value-bind (got new-offset)
        (read-var-int (write-var-int v))
      ;; The C result type is a signed int; compare bit patterns.
      (assert (eql (ldb (byte 32 0) got) v))
      (assert (eql new-offset (length (write-var-int v)))))))

(with-test (:name var-int.offset)
  ;; With a NULL offset the read starts at the given address.
  (with-bytes (sap '(42 #x80 #x01))
    (assert (eql (%read-var-integer sap (sb-sys:int-sap 0)) 42))
    (assert (eql (%read-var-integer (sb-sys:sap+ sap 1) (sb-sys:int-sap 0)) 128)))
  ;; With an offset, the read starts there and the offset advances.
  (with-bytes (sap '(42 #x80 #x01 7))
    (sb-alien:with-alien ((off sb-alien:int 1))
      (assert (eql (%read-var-integer sap (sb-alien:alien-sap (sb-alien:addr off))) 128))
      (assert (eql off 3))
      (assert (eql (%read-var-integer sap (sb-alien:alien-sap (sb-alien:addr off))) 7))
      (assert (eql off 4)))))

(with-test (:name var-int.skip-var-string)
  ;; A var-string is a length followed by that many varints.
  (with-bytes (sap '(3 10 20 30 99))
    (sb-alien:with-alien ((off sb-alien:int 0))
      (%skip-var-string sap (sb-alien:alien-sap (sb-alien:addr off)))
      (assert (eql off 4))
      (assert (eql (%read-var-integer sap (sb-alien:alien-sap (sb-alien:addr off))) 99))))
  ;; Empty string.
  (with-bytes (sap '(0 5))
    (sb-alien:with-alien ((off sb-alien:int 0))
      (%skip-var-string sap (sb-alien:alien-sap (sb-alien:addr off)))
      (assert (eql off 1)))))

(with-test (:name var-int.unpacker-fixnum)
  ;; A fixnum source is exactly one machine word of data, so decoding
  ;; runs into the limit rather than off the end.
  ;; Word #x0180 has bytes #x80 #x01, which encode 128.
  (with-unpacker (sap (fixnum-object #x0180))
      (sb-alien:with-alien ((result sb-alien:int 0))
        (assert (eql (%varint-unpack sap (sb-alien:alien-sap (sb-alien:addr result))) 1))
        (assert (eql result 128))
        ;; The remaining bytes are zero: varint 0, not EOF.
        (assert (eql (%varint-unpack sap (sb-alien:alien-sap (sb-alien:addr result))) 1))
        (assert (eql result 0)))))

(with-test (:name var-int.unpacker-eof)
  ;; Feed N_WORD_BYTES of 0x80 (continuation bit set, value 0 each):
  ;; the C code asserts index < limit, so instead check that a full
  ;; word of zeros yields zeros and then EOF.
  (with-unpacker (sap 0)
    (sb-alien:with-alien ((result sb-alien:int -1))
      (let ((seen 0))
        (loop while (eql (%varint-unpack sap (sb-alien:alien-sap (sb-alien:addr result))) 1)
              do (assert (eql result 0))
                 (incf seen))
        ;; One zero byte per loop iteration, until the word is consumed.
        (assert (eql seen sb-vm:n-word-bytes))))))

(with-test (:name var-int.unpacker-bignum)
  ;; Bignums let the stream exceed one word.  The argument is the
  ;; tagged object address, not the numeric value.
  (let ((bignum (ash 1 300)))
    (sb-sys:with-pinned-objects (bignum)
     (with-unpacker (sap (sb-kernel:get-lisp-obj-address bignum))
      (sb-alien:with-alien ((result sb-alien:int -1))
        (let ((total 0))
          (loop while (eql (%varint-unpack sap (sb-alien:alien-sap (sb-alien:addr result))) 1)
                do (incf total))
          ;; We only care that the stream covers the whole bignum
          ;; (several words) and terminates with EOF rather than
          ;; running off the end.
          (assert (>= total (* 2 sb-vm:n-word-bytes)))))))))

(with-test (:name var-int.skip-data-stream)
  ;; Elements up to and including the first zero are consumed.
  (with-unpacker (sap (fixnum-object (logior 5 (ash 6 8) (ash 7 16))))
    (sb-alien:with-alien ((result sb-alien:int -1))
      ;; Skip 3 nonzero varints and the terminating zero.
      (%skip-data-stream sap)
      ;; Everything nonzero was skipped, so only zeros remain.
      (assert (eql (%varint-unpack sap (sb-alien:alien-sap (sb-alien:addr result))) 1))
      (assert (eql result 0)))))

(with-test (:name var-int.unpacker-init.zeroes-index)
  ;; Initializing must reset the index, whatever the previous state.
  (with-unpacker (sap (fixnum-object 42))
    (sb-alien:with-alien ((result sb-alien:int -1))
      (assert (eql (%varint-unpack sap (sb-alien:alien-sap (sb-alien:addr result))) 1))
      (assert (eql result 42))
      (%unpacker-init sap (fixnum-object 42)) ; re-init
      (assert (eql (%varint-unpack sap (sb-alien:alien-sap (sb-alien:addr result))) 1))
      (assert (eql result 42)))))

#+sb-core-compression
(with-test (:name var-int.pack-varint)
  ;; The same 7-bits-per-byte encoding as write-var-integer, packed into
  ;; at most five bytes; values come from the C implementation.
  (let ((buf (make-array 1 :element-type '(unsigned-byte 64) :initial-element 0)))
    (sb-sys:with-pinned-objects (buf)
      (destructuring-bind (input len bytes)
          '(0 1 (0))
        (declare (ignore input len bytes)))
      (loop for (input expected-len expected-bytes) in
            '((0 1 (0)) (1 1 (1)) (127 1 (127)) (128 2 (128 1))
              (300 2 (172 2)) (16383 2 (255 127)) (16384 3 (128 128 1))
              (#xFFFFFFFF 5 (255 255 255 255 15)))
            do (let* ((out (make-array 1 :element-type '(unsigned-byte 64)
                                        :initial-element 0))
                      (sap (sb-sys:vector-sap out)))
                 (sb-sys:with-pinned-objects (out)
                   (let ((n (%pack-varint input sap)))
                     (assert (= n expected-len) () "length for ~D" input)
                     (dotimes (i expected-len)
                       (assert (= (sb-sys:sap-ref-8 sap i) (nth i expected-bytes))
                               () "byte ~D for ~D" i input)))))))))
