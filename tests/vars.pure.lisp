;;;; Tests for the runtime's variable table (vars.c, or its Rust port in
;;;; rs/src/vars.rs): the `$name` labels the monitor and the printer use
;;;; to refer to previously seen objects.
;;;;
;;;; The table is only reachable from C, so this goes through the ABI
;;;; (the runtime is linked with --export-dynamic).

(defun define-var (name obj permanent)
  (if name
      (sb-alien:alien-funcall
       (sb-alien:extern-alien "define_var"
                              (function sb-alien:unsigned sb-alien:c-string
                                        sb-alien:unsigned (sb-alien:boolean 8)))
       name obj permanent)
      (sb-alien:alien-funcall
       (sb-alien:extern-alien "define_var"
                              (function sb-alien:unsigned
                                        sb-sys:system-area-pointer
                                        sb-alien:unsigned
                                        (sb-alien:boolean 8)))
       (sb-sys:int-sap 0) obj permanent)))

(defun lookup-by-name (name)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "lookup_by_name" (function sb-alien:unsigned sb-alien:c-string))
   name))

(defun lookup-by-obj (obj)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "lookup_by_obj" (function sb-alien:unsigned sb-alien:unsigned))
   obj))

(defun var-name (var)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "var_name" (function sb-alien:c-string sb-alien:unsigned))
   var))

(defun var-value (var)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "var_value" (function sb-alien:unsigned sb-alien:unsigned))
   var))

(defun var-clock (var)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "var_clock" (function sb-alien:long sb-alien:unsigned))
   var))

(defun (setf var-clock) (clock var)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "var_setclock"
                          (function sb-alien:void sb-alien:unsigned sb-alien:long))
   var clock)
  clock)

(defun flush-vars ()
  (sb-alien:alien-funcall (sb-alien:extern-alien "flush_vars" (function sb-alien:void))))

(with-test (:name (define_var :named))
  (let* ((object (list 1 2 3)) ; kept live so its address stays valid
         (address (sb-kernel:get-lisp-obj-address object))
         (var (define-var "pi/test-var" address nil)))
    (assert var)
    ;; Found by name, and by the object it was defined for.
    (assert (= (lookup-by-name "pi/test-var") var))
    (assert (= (lookup-by-obj address) var))
    ;; A name that is not there is NULL, not a wrong match.
    (assert (zerop (lookup-by-name "pi/no-such-var")))
    (assert (string= (var-name var) "pi/test-var"))
    (assert (= (var-value var) address))
    ;; The clock is whatever was last stored.
    (assert (= (var-clock var) 0))
    (assert (= (setf (var-clock var) 42) 42))
    (assert (= (var-clock var) 42))))

(with-test (:name (define_var :unnamed-gets-a-number))
  ;; print.c calls define_var with a null name for objects it prints
  ;; without a label; each such variable is named after a counter.
  (flush-vars)
  (let* ((object (list 4 5 6))
         (address (sb-kernel:get-lisp-obj-address object))
         (first (define-var nil address nil))
         (second (define-var nil (sb-kernel:get-lisp-obj-address (list 7 8 9)) nil)))
    (assert (string= (var-name first) "1"))
    (assert (string= (var-name second) "2"))
    (assert (= (lookup-by-name "1") first))
    (assert (= (lookup-by-name "2") second))))

(with-test (:name (define_var :object-maps-to-the-first))
  ;; An object keeps the variable it was first defined with; defining a
  ;; second one for the same object does not displace it in the object
  ;; table.
  (flush-vars)
  (let* ((object (list :shared))
         (address (sb-kernel:get-lisp-obj-address object))
         (first (define-var "pi/first" address nil))
         (second (define-var "pi/second" address nil)))
    (assert (= (lookup-by-name "pi/first") first))
    (assert (= (lookup-by-name "pi/second") second))
    (assert (= (lookup-by-obj address) first))))

(with-test (:name (flush_vars :keeps-permanent-vars))
  ;; Permanent variables (the monitor's own, defined with perm = true)
  ;; survive a flush; ordinary ones do not.
  (flush-vars)
  (let* ((object (list :permanent))
         (address (sb-kernel:get-lisp-obj-address object))
         (permanent (define-var "pi/permanent" address t))
         (temporary (define-var "pi/temporary" address nil)))
    (assert (= (lookup-by-name "pi/permanent") permanent))
    (assert (= (lookup-by-name "pi/temporary") temporary))
    (flush-vars)
    (assert (= (lookup-by-name "pi/permanent") permanent))
    (assert (zerop (lookup-by-name "pi/temporary")))
    ;; The permanent one is still reachable by its object.
    (assert (= (lookup-by-obj address) permanent))
    (assert (string= (var-name permanent) "pi/permanent"))
    (flush-vars)))
