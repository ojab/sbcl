;;; Coverage for parts of src/runtime/run-program.c (or its Rust port
;;; in src/runtime/rs/src/run_program.rs) that the main
;;; run-program.impure.lisp does not reach: the posix_spawn code path
;;; (selected with :USE-POSIX-SPAWN) and fd preservation, which
;;; exercises closefds_from/closefds_range.
;;;
;;; Note two documented limitations of the posix_spawn path, which
;;; the C implementation has as well (its pspawn() marks both
;;; arguments unused): :DIRECTORY is ignored (no chdir), and
;;; :PRESERVE-FDS is ignored because posix_spawn closes everything
;;; from fd 3 up.  Those are exercised on the fork path only.

#+win32 (invoke-restart 'run-tests::skip-file)
#-unix (invoke-restart 'run-tests::skip-file)

(defun shell-output (command &rest args)
  (multiple-value-bind (out err code)
      (let ((out (make-string-output-stream))
            (err (make-string-output-stream)))
        (let ((proc (apply #'sb-ext:run-program "/bin/sh"
                           (list "-c" command)
                           :search t :output out :error err args)))
          (sb-ext:process-wait proc)
          (values (get-output-stream-string out)
                  (get-output-stream-string err)
                  (sb-ext:process-exit-code proc))))
    (declare (ignore err))
    (values out code)))

(defmacro with-each-spawn-mode ((var) &body body)
  "Run BODY once per available spawn implementation."
  `(progn
     (let ((,var nil)) ,@body)   ; fork + exec
     #+os-provides-posix-spawn
     (let ((,var t)) ,@body)))   ; posix_spawn

(with-test (:name (run-program :all-spawn-modes))
  (with-each-spawn-mode (posix)
    (multiple-value-bind (out code)
        (shell-output "echo hi" :use-posix-spawn posix)
      (assert (string= out (format nil "hi~%")))
      (assert (eql code 0)))))

(with-test (:name (run-program :exit-status-all-spawn-modes))
  (with-each-spawn-mode (posix)
    (multiple-value-bind (out code)
        (shell-output "exit 42" :use-posix-spawn posix)
      (declare (ignore out))
      (assert (eql code 42)))))

(with-test (:name (run-program :directory-arg-fork-spawn))
  ;; The posix_spawn path ignores :DIRECTORY; see the file header.
  (multiple-value-bind (out code)
      (shell-output "pwd" :directory (sb-ext:parse-native-namestring "/tmp/"))
    (assert (eql code 0))
    (assert (search "/tmp" out))))

(with-test (:name (run-program :preserve-fds-fork-spawn))
  ;; A pipe end passed via :PRESERVE-FDS must survive the child's
  ;; closing of all other descriptors; the child writes into it and
  ;; the parent reads the data back.
  (multiple-value-bind (read-fd write-fd) (sb-unix:unix-pipe)
    (assert read-fd)
    (unwind-protect
         (progn
           (let ((proc (sb-ext:run-program
                        "/bin/sh"
                        (list "-c" (format nil "echo ok >&~D" write-fd))
                        :search t :wait t
                        :preserve-fds (list write-fd))))
             (assert (eql 0 (sb-ext:process-exit-code proc))))
           (let ((buf (make-array 8 :element-type '(unsigned-byte 8))))
             (multiple-value-bind (n errno)
                 (sb-unix:unix-read read-fd (sb-sys:vector-sap buf) 8)
               (assert n () "unix-read failed: ~S" errno)
               (assert (string= (map 'string #'code-char (subseq buf 0 n))
                                (format nil "ok~%"))))))
      (sb-unix:unix-close read-fd)
      (sb-unix:unix-close write-fd))))

(with-test (:name (run-program :preserve-fds-not-leaked-all-spawn-modes))
  ;; Without :PRESERVE-FDS the same descriptor must be closed in the
  ;; child, so the write fails and we get a nonzero status.  (This is
  ;; the only fd-control case that also holds for posix_spawn.)
  (with-each-spawn-mode (posix)
    (multiple-value-bind (read-fd write-fd) (sb-unix:unix-pipe)
      (declare (ignore read-fd))
      (unwind-protect
           (let ((proc (sb-ext:run-program
                        "/bin/sh"
                        (list "-c" (format nil "echo ok >&~D" write-fd))
                        :search t :wait t
                        :use-posix-spawn posix)))
             (assert (not (eql 0 (sb-ext:process-exit-code proc)))))
        (sb-unix:unix-close write-fd)))))

(with-test (:name (run-program :exec-failure-reported-all-spawn-modes))
  ;; A missing program must be reported as an error from
  ;; run-program, on both spawn paths (this is what wait_for_exec's
  ;; errno channel does on the fork path).
  (with-each-spawn-mode (posix)
    (multiple-value-bind (condition errorp)
        (ignore-errors
          (sb-ext:run-program "/nonexistent/program" nil
                              :search nil :wait t
                              :use-posix-spawn posix))
      (declare (ignore condition))
      (assert errorp))))
