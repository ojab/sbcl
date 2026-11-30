;;;; The portable half of os-common.c (or its Rust port in
;;;; rs/src/os_common.rs): the sizes the runtime publishes and the
;;;; predicates that say what memory the runtime manages.

(with-test (:name (os-reported-page-size :is-the-kernels))
  ;; The runtime asks the OS at startup; the answer has to be a plausible
  ;; page size, and the runtime's own page size must be a multiple of it.
  (let ((reported (sb-alien:extern-alien "os_reported_page_size" sb-alien:int))
        (vm (sb-alien:extern-alien "os_vm_page_size" sb-alien:unsigned)))
    (assert (>= reported 4096))
    (assert (zerop (logand reported (1- reported)))) ; a power of two
    (assert (zerop (mod vm reported)))))

(with-test (:name (thread-stack-sizes :are-the-control-stack-defaults))
  ;; These start at the C macros and may be changed at runtime; the
  ;; defaults are what a fresh image has.
  (let ((control (sb-alien:extern-alien "thread_control_stack_size" sb-alien:unsigned-int))
        (binding (sb-alien:extern-alien "thread_binding_stack_size" sb-alien:unsigned-int))
        (alien (sb-alien:extern-alien "thread_alien_stack_size" sb-alien:unsigned-int)))
    (assert (>= control 1024))
    (assert (zerop (mod control 4096)))
    (assert (>= binding 1024))
    (assert (>= alien 1024))))

(defun gc-managed-heap-space-p (address)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "gc_managed_heap_space_p"
                          (function (sb-alien:boolean 8) sb-alien:unsigned))
   address))

(defun gc-managed-addr-p (address)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "gc_managed_addr_p"
                          (function (sb-alien:boolean 8) sb-alien:unsigned))
   address))

(with-test (:name (gc-managed-heap-space-p :knows-the-heap))
  ;; A cons is in dynamic space; a page the runtime mapped for itself is
  ;; not part of any GC space.  (Whether a *stack* address is accepted is
  ;; checked by the GC's own heap verification, not from here: Lisp has no
  ;; way to take the address of a stack-allocated word.)
  (let ((object (list 1 2 3))
        (page (sb-alien:alien-funcall
               (sb-alien:extern-alien "os_allocate"
                                      (function sb-sys:system-area-pointer sb-alien:unsigned))
               4096)))
    (assert (gc-managed-heap-space-p (sb-kernel:get-lisp-obj-address object)))
    (assert (not (gc-managed-heap-space-p (sb-sys:sap-int page))))
    ;; The wider predicate includes the stacks on top of the spaces, so it
    ;; must accept everything the narrower one does.
    (assert (gc-managed-addr-p (sb-kernel:get-lisp-obj-address object)))
    (sb-alien:alien-funcall
     (sb-alien:extern-alien "os_deallocate"
                            (function sb-alien:void sb-sys:system-area-pointer
                                      sb-alien:unsigned))
     page 4096)))
