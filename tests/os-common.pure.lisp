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

;;;; The guard pages.
;;;;
;;;; Every thread's stacks have protected pages at each end, and these
;;;; functions are what protects them.  The addresses are computed from
;;;; struct thread's fields, so they are worth checking against the numbers
;;;; the stack bounds themselves give.
;;;;
;;;; The check is to deprotect one of them, write a pattern into it, and
;;;; protect it again: a page that is really protected comes back either
;;;; non-writable (mprotect) or with its contents discarded (madvise).  A
;;;; page the function did not actually touch stays writable and keeps the
;;;; pattern, which is the failure.  It is done on a new thread, because the
;;;; main thread's control stack guard has already grown once by the time
;;;; any test runs, and on a page below the stacks' current use, inside the
;;;; reservation the OS gave the thread.

(defun current-thread-address ()
  ;; The thread's own sap, which every build has: sb_current_thread is a
  ;; Rust-build accessor, because current_thread is __thread.
  (sb-sys:sap-int (sb-thread::current-thread-sap)))

(defmacro define-guard-page-function (lisp-name c-name)
  `(defun ,lisp-name (protect-p thread)
     (sb-alien:alien-funcall
      (sb-alien:extern-alien ,c-name
                             (function sb-alien:void sb-alien:int system-area-pointer))
      protect-p (sb-sys:int-sap thread))))

(define-guard-page-function protect-control-stack-hard-guard-page
    "protect_control_stack_hard_guard_page")
(define-guard-page-function protect-control-stack-guard-page
    "protect_control_stack_guard_page")
(define-guard-page-function protect-control-stack-return-guard-page
    "protect_control_stack_return_guard_page")
(define-guard-page-function protect-binding-stack-hard-guard-page
    "protect_binding_stack_hard_guard_page")
(define-guard-page-function protect-binding-stack-guard-page
    "protect_binding_stack_guard_page")
(define-guard-page-function protect-binding-stack-return-guard-page
    "protect_binding_stack_return_guard_page")

;;; SB-VM:*CONTROL-STACK-START* and friends are struct thread slots exposed
;;; as raw pointers: they are not SAPs, so SAP-INT does not accept them, but
;;; their object address is the pointer.
(defun stack-start (slot)
  (sb-kernel:get-lisp-obj-address slot))

(defun os-reported-page-size ()
  (sb-alien:extern-alien "os_reported_page_size" sb-alien:int))

(defun os-vm-page-size ()
  (sb-alien:extern-alien "os_vm_page_size" sb-alien:unsigned))

;;; What a page's permissions are, according to /proc/self/maps.  A page
;;; protected with MADV_GUARD_INSTALL is still "rwx" there - the guard is a
;;; marker on a non-present page - but its contents are discarded, which is
;;; the other half of the check in CHECK-GUARD-PAGE.
(defun page-permissions (address)
  (with-open-file (stream "/proc/self/maps")
    (loop for line = (read-line stream nil)
          while line
          do (let ((dash (position #\- line))
                   (space (position #\Space line)))
               (when (and dash space
                          (<= (parse-integer line :end dash :radix 16) address)
                          (< address (parse-integer line :start (1+ dash) :end space :radix 16)))
                 (return (subseq line (1+ space) (+ space 4))))))))

;;; A guard page is either non-present (madvise, contents gone) or has its
;;; write permission taken away (mprotect, contents kept); in either case it
;;; is not writable after being protected.  If the page named here is not the
;;; page the runtime protected, it is still writable and still holds what was
;;; written - which is what this checks for.
(defun check-guard-page (protect-fn thread address)
  (let ((sap (sb-sys:int-sap address))
        (pattern #x5a5a5a5a5a5a5a5a))
    ;; Deprotect, make the page resident, protect it again.
    (funcall protect-fn 0 thread)
    (unwind-protect
         (progn
           (setf (sb-sys:sap-ref-word sap 0) pattern)
           (funcall protect-fn 1 thread)
           (let ((permissions (page-permissions address)))
             ;; Deprotected again, so this read cannot fault.
             (funcall protect-fn 0 thread)
             (assert (or (not (find #\w permissions))
                         (= (sb-sys:sap-ref-word sap 0) 0)))))
      (funcall protect-fn 1 thread))))

;;; A new thread has all its guard pages in their initial state, unlike the
;;; main thread, whose control stack guard has long since grown.  It reports
;;; its own stack bounds and then waits, so nothing is running on the stacks
;;; that the guard pages are checked on.
(with-test (:name (protect-control-stack-guard-page :protects-the-page-the-header-says))
  (let* ((ready (sb-thread:make-semaphore))
         (done (sb-thread:make-semaphore))
         (info nil)
         (thread (sb-thread:make-thread
                  (lambda ()
                    (setf info (list (current-thread-address)
                                     (stack-start sb-vm:*control-stack-start*)
                                     (stack-start sb-vm:*binding-stack-start*)))
                    (sb-thread:signal-semaphore ready)
                    (sb-thread:wait-on-semaphore done)))))
    (sb-thread:wait-on-semaphore ready)
    (unwind-protect
         (destructuring-bind (thread-address start binding-start) info
           (let ((reported (os-reported-page-size))
                 (vm (os-vm-page-size)))
             ;; thread.h, for a downward-growing control stack: the hard
             ;; guard is the low end of the stack, the soft guard one OS
             ;; page above it, and the return guard one runtime page above
             ;; the soft guard.
             (check-guard-page #'protect-control-stack-hard-guard-page
                               thread-address start)
             (check-guard-page #'protect-control-stack-guard-page
                               thread-address (+ start reported))
             (check-guard-page #'protect-control-stack-return-guard-page
                               thread-address (+ start reported vm))
             ;; The binding stack grows upward, so its guards are the top
             ;; three pages of the region and everything below them is
             ;; where live bindings are.
             (let* ((size (sb-alien:extern-alien "thread_binding_stack_size"
                                                 sb-alien:unsigned-int))
                    (hard (- (+ binding-start size) reported)))
               (check-guard-page #'protect-binding-stack-hard-guard-page
                                 thread-address hard)
               (check-guard-page #'protect-binding-stack-guard-page
                                 thread-address (- hard reported))
               (check-guard-page #'protect-binding-stack-return-guard-page
                                 thread-address (- hard (* 2 reported))))))
      (sb-thread:signal-semaphore done)
      (sb-thread:join-thread thread))))
