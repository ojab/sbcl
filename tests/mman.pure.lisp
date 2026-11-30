;;;; Tests for os_alloc_gc_space (linux-mman.c, or its Rust port in
;;;; rs/src/linux_mman.rs): the runtime's way of getting whole spaces from
;;;; the OS.
;;;;
;;;; It is exercised on every startup and every new thread, but only for
;;;; the spaces the runtime needs; these check the flags directly through
;;;; the ABI.

;;; Attributes, from os.h: these are discrete bits.
(defconstant +not-movable+ 0)
(defconstant +movable+ 1)
(defconstant +allocate-low+ 2)
(defconstant +is-guard-page+ 8)

(defun alloc-gc-space (space-id attributes address length)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "os_alloc_gc_space"
                          (function sb-sys:system-area-pointer
                                    sb-alien:int sb-alien:int
                                    sb-sys:system-area-pointer
                                    sb-alien:unsigned))
   space-id attributes address length))

(defun dealloc-gc-space (address length)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "os_deallocate"
                          (function sb-alien:void sb-sys:system-area-pointer
                                    sb-alien:unsigned))
   address length))

(defun null-sap () (sb-sys:int-sap 0))

(with-test (:name (os-alloc-gc-space :movable))
  ;; A movable allocation lands wherever the OS likes and is writable.
  (let ((address (alloc-gc-space 0 +movable+ (null-sap) 8192)))
    (assert (not (sb-sys:sap= address (null-sap))))
    (setf (sb-sys:sap-ref-32 address 0) #xdeadbeef)
    (setf (sb-sys:sap-ref-32 address 8188) #xcafebabe)
    (assert (= (sb-sys:sap-ref-32 address 0) #xdeadbeef))
    (assert (= (sb-sys:sap-ref-32 address 8188) #xcafebabe))
    (dealloc-gc-space address 8192)))

#+x86-64
(with-test (:name (os-alloc-gc-space :allocate-low))
  ;; ALLOCATE_LOW asks for an address below 4GB (MAP_32BIT), which only
  ;; exists on x86-64 among the platforms SBCL supports here.
  (let ((address (alloc-gc-space 0 (logior +movable+ +allocate-low+) (null-sap) 4096)))
    (assert (not (sb-sys:sap= address (null-sap))))
    (assert (< (sb-sys:sap-int address) (ash 1 32)))
    (dealloc-gc-space address 4096)))

(with-test (:name (os-alloc-gc-space :not-movable))
  ;; A non-movable request must get exactly the address it asked for, or
  ;; nothing at all.
  (let* ((first (alloc-gc-space 0 +movable+ (null-sap) 4096))
         (wanted (sb-sys:sap-int first)))
    (assert (not (sb-sys:sap= first (null-sap))))
    (dealloc-gc-space first 4096)
    (let ((again (alloc-gc-space 0 +not-movable+ (sb-sys:int-sap wanted) 4096)))
      (assert (= (sb-sys:sap-int again) wanted))
      (dealloc-gc-space again 4096))))

(with-test (:name (os-alloc-gc-space :guard-page))
  ;; A guard page is allocated but not accessible; that it can be
  ;; allocated and released is all this checks, since touching it would
  ;; be a fault rather than a test failure.
  (let ((address (alloc-gc-space 0 (logior +movable+ +is-guard-page+) (null-sap) 4096)))
    (assert (not (sb-sys:sap= address (null-sap))))
    (dealloc-gc-space address 4096)))
