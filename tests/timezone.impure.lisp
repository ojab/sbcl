;;; Tests for get_timezone in src/runtime/time.c (or its Rust port
;;; in src/runtime/rs/src/time.rs), driven through the C ABI.  The
;;; Lisp side (DECODE-UNIVERSAL-TIME) is itself a client of this
;;; function, so the expected values here are computed from the TZ
;;; rules directly, not via the Lisp timezone code.

;;; Uses POSIX TZ rule strings, so no tzdata files are needed; the
;;; win32 C runtime parses TZ differently.
#+win32
(invoke-restart 'run-tests::skip-file)

(sb-alien:define-alien-routine ("get_timezone" %get-timezone) sb-alien:int
  (when sb-alien:long) ; time_t
  (dst (boolean 32) :out))

(sb-alien:define-alien-routine ("setenv" %setenv) sb-alien:int
  (name sb-alien:c-string)
  (value sb-alien:c-string)
  (overwrite sb-alien:int))

(sb-alien:define-alien-routine ("tzset" %tzset) sb-alien:void)

(sb-alien:define-alien-routine ("unsetenv" %unsetenv) sb-alien:int
  (name sb-alien:c-string))

(defun unix-time (year month day hour minute second)
  "Unix timestamp for the given UTC date/time."
  (- (encode-universal-time second minute hour day month year 0)
     2208988800))

(defun call-with-tz (tz fn)
  (let ((old (sb-ext:posix-getenv "TZ")))
    (unwind-protect
         (progn (%setenv "TZ" tz 1) (%tzset) (funcall fn))
      (if old (%setenv "TZ" old 1) (%unsetenv "TZ"))
      (%tzset))))

(defmacro with-tz (tz &body body)
  `(call-with-tz ,tz (lambda () ,@body)))

(with-test (:name get-timezone.utc)
  (with-tz "UTC0"
    (multiple-value-bind (offset dst) (%get-timezone 0)
      (assert (eql offset 0))
      (assert (eq dst nil)))
    (multiple-value-bind (offset dst) (%get-timezone 1000000000)
      (assert (eql offset 0))
      (assert (eq dst nil)))))

(with-test (:name get-timezone.east-of-utc)
  (with-tz "CET-1" ; POSIX offsets are west-positive: CET is -1
    (multiple-value-bind (offset dst) (%get-timezone (unix-time 2020 1 15 12 0 0))
      (assert (eql offset -3600))
      (assert (eq dst nil)))))

(with-test (:name get-timezone.us-eastern)
  ;; EST5EDT with the US DST rules in effect since 2007.
  (with-tz "EST5EDT,M3.2.0/2,M11.1.0/2"
    ;; Winter: EST, 5 hours west of UTC, no DST.
    (multiple-value-bind (offset dst) (%get-timezone (unix-time 2020 1 15 12 0 0))
      (assert (eql offset 18000))
      (assert (eq dst nil)))
    ;; Summer: EDT, 4 hours west, DST.
    (multiple-value-bind (offset dst) (%get-timezone (unix-time 2020 7 15 12 0 0))
      (assert (eql offset 14400))
      (assert (eq dst t)))
    ;; Spring-forward transition: 2020-03-08 07:00 UTC.
    (multiple-value-bind (offset dst) (%get-timezone (unix-time 2020 3 8 6 59 59))
      (assert (eql offset 18000))
      (assert (eq dst nil)))
    (multiple-value-bind (offset dst) (%get-timezone (unix-time 2020 3 8 7 0 1))
      (assert (eql offset 14400))
      (assert (eq dst t)))
    ;; Fall-back transition: 2020-11-01 06:00 UTC.
    (multiple-value-bind (offset dst) (%get-timezone (unix-time 2020 11 1 5 59 59))
      (assert (eql offset 14400))
      (assert (eq dst t)))
    (multiple-value-bind (offset dst) (%get-timezone (unix-time 2020 11 1 6 0 1))
      (assert (eql offset 18000))
      (assert (eq dst nil)))
    ;; Negative time_t (before the epoch): 1969-01-01 00:00 UTC.
    (multiple-value-bind (offset dst) (%get-timezone (unix-time 1969 1 1 0 0 0))
      (assert (eql offset 18000))
      (assert (eq dst nil)))))
