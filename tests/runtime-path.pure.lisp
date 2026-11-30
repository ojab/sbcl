;;;; The runtime's path helpers (runtime.c, or the Rust port in
;;;; rs/src/runtime.rs): dir_name is what turns argv[0] into the directory
;;;; the core and contribs are looked for in.

;;; dir_name returns a malloced C string, or NULL when the path has no
;;; directory part at all.
(defun dir-name (path)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "dir_name" (function system-area-pointer sb-alien:c-string))
   path))

(defun free-pointer (sap)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "free" (function sb-alien:void system-area-pointer))
   sap))

(defun alien-string (sap)
  (let* ((length (loop for i from 0
                       when (zerop (sb-sys:sap-ref-8 sap i)) return i))
         (result (make-string length)))
    (loop for i below length
          do (setf (char result i) (code-char (sb-sys:sap-ref-8 sap i))))
    result))

(defun alien-string-or-null (sap)
  (unless (zerop (sb-sys:sap-int sap))
    (unwind-protect (alien-string sap)
      (free-pointer sap))))

(defun dir-name-string (path)
  "DIR-NAME of PATH as a Lisp string, or NIL if it has no directory part."
  (alien-string-or-null (dir-name path)))

(with-test (:name (dir-name :keeps-the-slash))
  (assert (string= (dir-name-string "/a/b/c") "/a/b/"))
  (assert (string= (dir-name-string "/a") "/"))
  (assert (string= (dir-name-string "/") "/"))
  (assert (string= (dir-name-string "a/b") "a/"))
  ;; A trailing slash is the directory itself.
  (assert (string= (dir-name-string "/a/b/") "/a/b/"))
  (assert (string= (dir-name-string "//") "//")))

(with-test (:name (dir-name :is-nil-without-a-slash))
  (assert (null (dir-name-string "abc")))
  (assert (null (dir-name-string "")))
  ;; The runtime also hands it argv[0], which need not be a path at all.
  (assert (null (dir-name-string "sbcl"))))

(with-test (:name (dir-name :of-null))
  ;; initialize_lisp calls it with os_get_runtime_executable_path(), which
  ;; is allowed to fail.  (The declared argument above is a C string, which
  ;; cannot be null, so this takes the pointer as a pointer.)
  (assert (null (alien-string-or-null
                 (sb-alien:alien-funcall
                  (sb-alien:extern-alien "dir_name"
                                         (function system-area-pointer system-area-pointer))
                  (sb-sys:int-sap 0))))))
