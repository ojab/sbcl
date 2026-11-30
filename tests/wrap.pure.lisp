;;; Tests for wrap.c (or its Rust port in src/runtime/rs/src/wrap.rs).
;;;
;;; These go through the existing SB-UNIX wrappers where they exist
;;; (they decode struct stat_wrapper, so a wrong field layout would show
;;; up as nonsense) and call the remaining functions directly.

#+win32 (invoke-restart 'run-tests::skip-file)
#-unix (invoke-restart 'run-tests::skip-file)

;;; The pieces of wrap.c that have no SB-UNIX wrapper.
(sb-alien:define-alien-routine ("wifexited" %wifexited) sb-alien:int
  (status sb-alien:int))
(sb-alien:define-alien-routine ("wexitstatus" %wexitstatus) sb-alien:int
  (status sb-alien:int))
(sb-alien:define-alien-routine ("wifsignaled" %wifsignaled) sb-alien:int
  (status sb-alien:int))
(sb-alien:define-alien-routine ("wtermsig" %wtermsig) sb-alien:int
  (status sb-alien:int))
(sb-alien:define-alien-routine ("wifstopped" %wifstopped) sb-alien:int
  (status sb-alien:int))
(sb-alien:define-alien-routine ("wstopsig" %wstopsig) sb-alien:int
  (status sb-alien:int))
(sb-alien:define-alien-routine ("s_isreg" %s-isreg) sb-alien:int
  (mode sb-alien:unsigned-int))
(sb-alien:define-alien-routine ("s_isdir" %s-isdir) sb-alien:int
  (mode sb-alien:unsigned-int))
(sb-alien:define-alien-routine ("s_islnk" %s-islnk) sb-alien:int
  (mode sb-alien:unsigned-int))
(sb-alien:define-alien-routine ("sb_fileno" %sb-fileno) sb-alien:int
  (stream sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("fdopen" %fdopen) sb-sys:system-area-pointer
  (fd sb-alien:int)
  (mode sb-alien:c-string))
(sb-alien:define-alien-routine ("fclose" %fclose) sb-alien:int
  (stream sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("mkdtemp" %mkdtemp) sb-alien:c-string
  (template sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("sb_opendir" %sb-opendir)
    sb-sys:system-area-pointer
  (name sb-alien:c-string))
(sb-alien:define-alien-routine ("sb_readdir" %sb-readdir)
    sb-sys:system-area-pointer
  (dir sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("sb_closedir" %sb-closedir) sb-alien:int
  (dir sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("sb_dirent_name" %sb-dirent-name)
    sb-alien:c-string
  (ent sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("rmdir" %rmdir) sb-alien:int
  (path sb-alien:c-string))
(sb-alien:define-alien-routine ("symlink" %symlink) sb-alien:int
  (oldpath sb-alien:c-string)
  (newpath sb-alien:c-string))

(defvar *dir* nil)

(defun path (name) (concatenate 'string *dir* "/" name))

(defun make-file (name &optional (mode #o644))
  (let ((fd (sb-unix:unix-open (path name)
                               (logior sb-unix:o_creat sb-unix:o_wronly)
                               mode)))
    (assert fd)
    (sb-unix:unix-close fd)
    (path name)))

(defmacro with-temp-dir (() &body body)
  "Run BODY with *DIR* bound to a fresh temporary directory."
  `(let ((buf (make-array 64 :element-type '(unsigned-byte 8)
                             :initial-element 0)))
     (replace buf (map '(vector (unsigned-byte 8)) #'char-code
                       "/tmp/sbcl-wrap-test-XXXXXX"))
     (sb-sys:with-pinned-objects (buf)
       (setf *dir* (%mkdtemp (sb-sys:vector-sap buf))))
     (unwind-protect (progn ,@body)
       (dolist (name '("regular" "link" "a" "b" "c"))
         (ignore-errors (sb-unix:unix-unlink (path name))))
       (when *dir* (ignore-errors (%rmdir *dir*)))
       (setf *dir* nil))))

(with-test (:name (wrap :realpath))
  (with-temp-dir ()
    (let ((canonical (sb-unix:unix-realpath *dir*)))
      (assert (stringp canonical))
      ;; The canonical name has no trailing slash and is stable.
      (assert (not (char= #\/ (char canonical (1- (length canonical))))))
      (assert (string= canonical (sb-unix:unix-realpath canonical))))
    ;; Nonexistent paths fail with ENOENT.
    (multiple-value-bind (path errno) (sb-unix:unix-realpath "/nonexistent/xyzzy")
      (assert (null path))
      (assert (eql errno sb-unix:enoent)))))

(with-test (:name (wrap :readlink))
  (with-temp-dir ()
    (make-file "regular")
    ;; A plain file is not a symlink: readlink(2) fails with EINVAL and
    ;; the wrapper reports it.
    (multiple-value-bind (target errno) (sb-unix:unix-readlink (path "regular"))
      (assert (null target))
      ;; EINVAL, on every unix we build for.
      (assert (eql errno 22)))
    ;; A symlink yields its target string.
    (assert (eql 0 (%symlink "somewhere/else" (path "link"))))
    (multiple-value-bind (target errno) (sb-unix:unix-readlink (path "link"))
      (assert (not errno))
      (assert (string= target "somewhere/else")))))

(with-test (:name (wrap :directory))
  (with-temp-dir ()
    (dolist (name '("a" "b" "c")) (make-file name))
    (let ((dir (%sb-opendir *dir*))
          (seen '()))
      (assert (plusp (sb-sys:sap-int dir)))
      (unwind-protect
           (loop for ent = (%sb-readdir dir)
                 while (plusp (sb-sys:sap-int ent))
                 do (push (%sb-dirent-name ent) seen))
        (assert (eql 0 (%sb-closedir dir))))
      (assert (equal (sort seen #'string<) '("." ".." "a" "b" "c")))
      ;; Opening a nonexistent directory yields a null pointer.
      (assert (zerop (sb-sys:sap-int (%sb-opendir (path "nope"))))))))

(with-test (:name (wrap :stat))
  (with-temp-dir ()
    (let ((fd (sb-unix:unix-open (path "regular")
                                 (logior sb-unix:o_creat sb-unix:o_wronly)
                                 #o644)))
      (assert fd)
      (unwind-protect
           (progn
             (let ((data (make-array 10 :element-type '(unsigned-byte 8)
                                        :initial-contents '(48 49 50 51 52
                                                            53 54 55 56 57))))
               (multiple-value-bind (n errno) (sb-unix:unix-write fd data 0 10)
                 (assert (eql n 10) () "unix-write failed: ~S" errno)))
             ;; fstat on the open descriptor.
             (multiple-value-bind (ok dev ino mode nlink uid gid rdev size
                                   atime mtime ctime blksize blocks)
                 (sb-unix:unix-fstat fd)
               (assert ok)
               (assert (eql size 10))
               (assert (eql mode (logior sb-unix:s-ifreg #o644)))
               (assert (eql uid (sb-unix:unix-getuid)))
               (assert (plusp nlink))
               (assert (plusp blksize))
               (assert (>= blocks 0))
               (dolist (v (list dev ino rdev))
                 (assert (integerp v)))
               (dolist (v (list atime mtime ctime))
                 (assert (or (null v) (realp v))))
               ;; stat of the same path agrees.
               (multiple-value-bind (ok2 dev2 ino2 mode2)
                   (sb-unix:unix-stat (path "regular"))
                 (assert ok2)
                 (assert (eql mode2 mode))
                 (assert (eql ino2 ino))
                 (assert (eql dev2 dev))))
             ;; lstat on a symlink describes the link itself.
             (assert (eql 0 (%symlink (path "regular") (path "link"))))
             (multiple-value-bind (ok dev ino mode nlink uid gid rdev size)
                 (sb-unix:unix-lstat (path "link"))
               (assert ok)
               (assert (eql (logand mode sb-unix:s-ifmt) sb-unix:s-iflnk))
               ;; A symlink's size is the length of its target string.
               (assert (eql size (length (path "regular"))))))
        (sb-unix:unix-close fd)))
    ;; stat on a nonexistent file fails with ENOENT.
    (multiple-value-bind (ok &rest rest) (sb-unix:unix-stat (path "nope"))
      (declare (ignore rest))
      (assert (not ok)))))

(with-test (:name (wrap :mkstemp))
  (with-temp-dir ()
    (multiple-value-bind (fd name)
        (sb-unix::sb-mkstemp (path "tmpXXXXXX") #o600)
      (assert fd)
      ;; The template was filled in and a file exists there with the
      ;; requested permissions.
      (assert (string/= name (path "tmpXXXXXX")))
      (multiple-value-bind (ok dev ino mode) (sb-unix:unix-stat name)
        (declare (ignore dev ino))
        (assert ok)
        (assert (eql (logand #o777 mode) #o600)))
      (sb-unix:unix-close fd)
      (sb-unix:unix-unlink name))))

(with-test (:name (wrap :users))
  (let* ((uid (sb-unix:unix-getuid))
         (name (sb-unix:uid-username uid)))
    (assert (stringp name))
    (assert (plusp (length name)))
    ;; The home directory comes back with a trailing separator.
    (let ((home (sb-unix:uid-homedir uid)))
      (assert (stringp home))
      (assert (char= #\/ (char home (1- (length home))))))
    ;; Lookup by name agrees with lookup by uid.
    (assert (string= (sb-unix:user-homedir name)
                     (sb-unix:uid-homedir uid)))
    ;; An unknown uid has no entry.
    (assert (null (ignore-errors (sb-unix:uid-username most-positive-fixnum))))))

(with-test (:name (wrap :wait-status-macros))
  (flet ((exited (code) (ash code 8))
         (stopped (sig) (logior (ash sig 8) #x7f))
         (signaled (sig) sig))
    (assert (not (zerop (%wifexited (exited 42)))))
    (assert (eql 42 (%wexitstatus (exited 42))))
    (assert (zerop (%wifexited (signaled 9))))
    (assert (not (zerop (%wifsignaled (signaled 9)))))
    (assert (eql 9 (%wtermsig (signaled 9))))
    (assert (not (zerop (%wifstopped (stopped 19)))))
    (assert (eql 19 (%wstopsig (stopped 19))))
    (assert (zerop (%wifstopped (exited 0))))))

(with-test (:name (wrap :file-mode-macros))
  (with-temp-dir ()
    (make-file "regular")
    (flet ((mode-of (namestring &key link)
             (multiple-value-bind (ok dev ino mode)
                 (if link
                     (sb-unix:unix-lstat namestring)
                     (sb-unix:unix-stat namestring))
               (declare (ignore dev ino))
               (assert ok)
               mode)))
      (let ((file-mode (mode-of (path "regular")))
            (dir-mode (mode-of *dir*)))
        (assert (not (zerop (%s-isreg file-mode))))
        (assert (zerop (%s-isdir file-mode)))
        (assert (zerop (%s-islnk file-mode)))
        (assert (not (zerop (%s-isdir dir-mode))))
        (assert (zerop (%s-isreg dir-mode)))
        (assert (eql 0 (%symlink "target" (path "link"))))
        (let ((link-mode (mode-of (path "link") :link t)))
          (assert (not (zerop (%s-islnk link-mode))))
          (assert (zerop (%s-isreg link-mode))))))))

(with-test (:name (wrap :nanosleep))
  ;; nanosleep must sleep at least the requested time.
  (let ((start (get-internal-real-time)))
    (sb-unix::nanosleep 0 20000000) ; 20 ms
    (let ((elapsed (/ (- (get-internal-real-time) start)
                      internal-time-units-per-second)))
      (assert (>= elapsed 0.015)))))

(with-test (:name (wrap :fileno))
  ;; sb_fileno forwards to fileno(3); check it against a known fd.
  (multiple-value-bind (read-fd write-fd) (sb-unix:unix-pipe)
    (declare (ignore read-fd))
    (let ((stream (%fdopen write-fd "w")))
      (assert stream)
      (unwind-protect
           (assert (eql write-fd (%sb-fileno stream)))
        (%fclose stream)))))
