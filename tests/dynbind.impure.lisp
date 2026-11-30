;;; Tests for dynbind.c (or its Rust port in src/runtime/rs/src/dynbind.rs).
;;;
;;; These functions are not called from Lisp compiled code (special
;;; binding there is done by the VOPs); the C side binds specials
;;; around interrupt handling and safepoints, and unbind_to_here resets
;;; the stack at core save time.  So the observable contract is:
;;; interrupts and non-local exits must leave the binding stack balanced
;;; and the specials' values intact.

#+win32 (invoke-restart 'run-tests::skip-file)
#-sb-thread (invoke-restart 'run-tests::skip-file)

(defun binding-stack-depth () (sb-kernel::binding-stack-usage))

(defvar *probe-var* :unbound-marker)

(with-test (:name (dynbind :balanced-lets))
  (let ((base (binding-stack-depth)))
    (labels ((bind-some (n)
             ;; N nested special bindings.
             (if (zerop n)
                 (assert (> (binding-stack-depth) base))
                 (let ((*print-base* 10)) (bind-some (1- n))))))
      (bind-some 10))
    (assert (= base (binding-stack-depth)))))

(with-test (:name (dynbind :balanced-through-throw))
  (let ((base (binding-stack-depth)))
    (catch 'out
      (let ((*print-base* 2)
            (*print-radix* t))
        (let ((*print-case* :downcase))
          (throw 'out nil))))
    (assert (= base (binding-stack-depth)))
    ;; And the values themselves are restored.
    (assert (= *print-base* 10))))

(with-test (:name (dynbind :interrupts-preserve-bindings))
  ;; Every interrupt binds FREE-INTERRUPT-CONTEXT-INDEX through
  ;; bind_tls_cell and unbinds it again, so a burst of interrupts inside
  ;; a special binding is the direct exercise of these functions.
  (let ((base (binding-stack-depth))
        (irqs 0)
        (bad nil))
    (let ((*probe-var* :bound))
      (let ((timer (sb-ext:make-timer
                    (lambda ()
                      (incf irqs)
                      ;; The handler runs with our binding still in
                      ;; effect; if the binding stack were corrupted by
                      ;; the interrupt's own bind/unbind this would not
                      ;; hold.
                      (unless (eq *probe-var* :bound)
                        (setq bad *probe-var*))))))
        (unwind-protect
             (progn
               (sb-ext:schedule-timer timer 0.01 :repeat-interval 0.01)
               ;; Sleep without using a special-binding-heavy path.
               (loop repeat 20 do (sb-unix::nanosleep 0 10000000)))
          (sb-ext:unschedule-timer timer))))
    (assert (plusp irqs) () "no interrupts were delivered")
    (assert (null bad) () "handler saw ~S instead of the binding" bad)
    (assert (eq *probe-var* :unbound-marker) () "special leaked")
    (assert (= base (binding-stack-depth)))))

(with-test (:name (dynbind :deep-recursion-balanced))
  ;; A deeper stack than the interrupt test, to catch off-by-one errors
  ;; in the pointer arithmetic that steps by sizeof(struct binding).
  (let ((base (binding-stack-depth)))
    (labels ((recur (n)
               (let ((*probe-var* n))
                 (cond ((zerop n) (assert (eql 0 *probe-var*)))
                       (t (recur (1- n))
                          (assert (eql n *probe-var*)))))))
      (recur 200))
    (assert (= base (binding-stack-depth)))))
