;;; Golden-vector tests for the MurmurHash3 implementation in
;;;; src/runtime/murmur_hash.c.  These exist so that the C code can be
;;;; reimplemented (e.g. in another language) without regressions: the
;;;; runtime is linked with --export-dynamic, so the functions are
;;;; callable directly via SB-ALIEN.


;;; On win32 the runtime symbols are not dynamically visible in the
;;; same way; skip there.
#+win32
(invoke-restart 'run-tests::skip-file)

(sb-alien:define-alien-routine ("murmur3_fmix32" %murmur3-fmix32) (unsigned 32)
  (k (unsigned 32)))

;;; Only defined on 64-bit targets (LISP_FEATURE_64_BIT)
#+64-bit
(sb-alien:define-alien-routine ("murmur3_fmix64" %murmur3-fmix64) (unsigned 64)
  (k (unsigned 64)))

(with-test (:name murmur3-fmix32.golden-vectors)
  (assert (eql #x00000000 (%murmur3-fmix32 0)))
  (assert (eql #x514E28B7 (%murmur3-fmix32 1)))
  (assert (eql #x0DE5C6A9 (%murmur3-fmix32 #xDEADBEEF))))

#+64-bit
(with-test (:name murmur3-fmix64.golden-vectors)
  (assert (eql #x0000000000000000 (%murmur3-fmix64 0)))
  (assert (eql #xB456BCFC34C2CB2C (%murmur3-fmix64 1)))
  (assert (eql #x7082995008F0C48C (%murmur3-fmix64 #xDEADBEEFCAFEBABE))))
