;;;; The runtime's global variables (globals.c, or its threaded variant in
;;;; rs/src/globals.rs).  Most are checked simply by the runtime working,
;;;; but a few are also visible from Lisp, and those can be compared: if a
;;;; definition moved languages and changed type, this is where it show
;;;; (silently otherwise, since C reads them by name).

(with-test (:name (read-only-space-free-pointer :agrees-with-the-lisp-value))
  ;; Lisp keeps its own SAP of where read-only space ends; it is the same
  ;; address the runtime's variable holds.
  (let ((runtime (sb-alien:extern-alien "read_only_space_free_pointer"
                                        sb-sys:system-area-pointer)))
    (assert (= (sb-sys:sap-int runtime)
               (sb-sys:sap-int sb-vm:*read-only-space-free-pointer*)))))

(with-test (:name (lisp-package-vector :is-the-storage-lisp-reads))
  ;; *id->package* is a symbol macro over the C variable, so both have to
  ;; name the same object.
  (let ((through-symbol (sb-sys:sap-ref-lispobj
                         (sb-sys:foreign-symbol-sap "lisp_package_vector" t) 0)))
    (assert (eq through-symbol sb-impl::*id->package*))
    (assert (simple-vector-p through-symbol))))

(with-test (:name (dynamic-values-bytes :is-a-page-of-tls-cells))
  ;; 4096 TLS cells, each one or two words: the runtime uses this size to
  ;; find a thread's TLS block, so it has to be a whole number of cells.
  (let ((bytes (sb-alien:extern-alien "dynamic_values_bytes" sb-alien:int)))
    (assert (plusp bytes))
    (assert (zerop (mod bytes (* 4096 sb-vm:n-word-bytes))))))
