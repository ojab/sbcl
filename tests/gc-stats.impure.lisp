;;;; GC pause statistics: every stop-the-world collection is counted.

;;;; This software is part of the SBCL system. See the README file for
;;;; more information.
;;;;
;;;; This software is in the public domain and is provided with
;;;; absolutely no warranty. See the COPYING and CREDITS files for
;;;; more information.

(in-package :cl-user)

(with-test (:name :gc-stats-count-collections
            :skipped-on (not (and :linux :sb-thread :64-bit (not :sb-safepoint))))
  (let ((before (sb-alien:extern-alien "n_gcs_done" sb-alien:int)))
    (sb-ext:gc :full t)
    (let ((after (sb-alien:extern-alien "n_gcs_done" sb-alien:int)))
      ;; A full GC stops the world, which counts the collection.  Reading
      ;; the count before and after leaves room for GCs the runtime may
      ;; perform on its own in between.
      (assert (> after before)
              ()
              "n_gcs_done did not advance: ~D then ~D" before after))))
