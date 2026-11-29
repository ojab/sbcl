;;; Golden-vector tests for the MurmurHash3 implementation in
;;;; src/runtime/murmur_hash.c.  These exist so that the C code can be
;;;; reimplemented (e.g. in another language) without regressions: the
;;;; runtime is linked with --export-dynamic, so the functions are
;;;; callable directly via SB-ALIEN.


;;; On win32 the runtime symbols are not dynamically visible in the
;;; same way; skip there.
#+win32
(invoke-restart 'run-tests::skip-file)

(sb-alien:define-alien-routine ("gpr_murmur_hash3" %murmur-hash3) (unsigned 32)
  (key sb-sys:system-area-pointer)
  (len sb-alien:size-t)
  (seed (unsigned 32)))

(sb-alien:define-alien-routine ("murmur3_fmix32" %murmur3-fmix32) (unsigned 32)
  (k (unsigned 32)))

;;; Only defined on 64-bit targets (LISP_FEATURE_64_BIT)
#+64-bit
(sb-alien:define-alien-routine ("murmur3_fmix64" %murmur3-fmix64) (unsigned 64)
  (k (unsigned 64)))

(defun murmur-hash3 (bytes seed &key (offset 0))
  "Hash BYTES (a sequence of octets) starting at OFFSET within a
freshly allocated buffer, so that unaligned keys can be tested too."
  (let ((vec (make-array (+ offset (length bytes))
                         :element-type '(unsigned-byte 8)
                         :initial-element 0)))
    (replace vec bytes :start1 offset)
    (sb-sys:with-pinned-objects (vec)
      (%murmur-hash3 (sb-sys:sap+ (sb-sys:vector-sap vec) offset)
                     (length bytes)
                     seed))))

(defun string-octets (string)
  (map '(vector (unsigned-byte 8)) #'char-code string))

;;; The empty string and "foo"/"hello" results are well-known published
;;; MurmurHash3 x86_32 vectors; the rest were produced by the reference
;;; C implementation.
(with-test (:name murmur-hash3.golden-vectors)
  (assert (eql #x00000000 (murmur-hash3 "" 0)))
  (assert (eql #xF6A5C420 (murmur-hash3 (string-octets "foo") 0)))
  (assert (eql #x248BFA47 (murmur-hash3 (string-octets "hello") 0))))

;;; Exercise every tail length (len & 3) around the 4-byte block size,
;;; with zero and nonzero seeds.  Keys are the octets 1..8.
(with-test (:name murmur-hash3.block-and-tail)
  (let ((bytes (make-array 8 :element-type '(unsigned-byte 8)
                             :initial-contents '(1 2 3 4 5 6 7 8))))
    (flet ((hash (len seed)
             (murmur-hash3 (subseq bytes 0 len) seed)))
      (assert (eql #x00000000 (hash 0 0)))
      (assert (eql #x087FCD5C (hash 0 42)))
      (assert (eql #xE45AD1AB (hash 1 0)))
      (assert (eql #x5AC2A8A6 (hash 1 42)))
      (assert (eql #x64C7667E (hash 2 0)))
      (assert (eql #x631B8B84 (hash 2 42)))
      (assert (eql #x80D1D204 (hash 3 0)))
      (assert (eql #x2BE824DF (hash 3 42)))
      (assert (eql #x3E349DA5 (hash 4 0)))
      (assert (eql #xFFDA2176 (hash 4 42)))
      (assert (eql #xA291B9C8 (hash 5 0)))
      (assert (eql #x687D6842 (hash 5 42)))
      (assert (eql #xD7BFB23E (hash 6 0)))
      (assert (eql #x0FC78DC9 (hash 6 42)))
      (assert (eql #xFC5897B5 (hash 7 0)))
      (assert (eql #xE7831CF2 (hash 7 42)))
      (assert (eql #x0D4B1FBB (hash 8 0)))
      (assert (eql #x469C56C9 (hash 8 42))))))

;;; The C code reads the key via memcpy, so it must not care about
;;; alignment (hopscotch.c hashes unaligned payload pointers).
(with-test (:name murmur-hash3.unaligned)
  (let ((bytes (string-octets "foo")))
    (assert (eql #xF6A5C420 (murmur-hash3 bytes 0 :offset 1)))
    (assert (eql #xF6A5C420 (murmur-hash3 bytes 0 :offset 3)))))

(with-test (:name murmur3-fmix32.golden-vectors)
  (assert (eql #x00000000 (%murmur3-fmix32 0)))
  (assert (eql #x514E28B7 (%murmur3-fmix32 1)))
  (assert (eql #x0DE5C6A9 (%murmur3-fmix32 #xDEADBEEF))))

#+64-bit
(with-test (:name murmur3-fmix64.golden-vectors)
  (assert (eql #x0000000000000000 (%murmur3-fmix64 0)))
  (assert (eql #xB456BCFC34C2CB2C (%murmur3-fmix64 1)))
  (assert (eql #x7082995008F0C48C (%murmur3-fmix64 #xDEADBEEFCAFEBABE))))
