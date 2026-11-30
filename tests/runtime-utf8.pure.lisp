;;;; The runtime's UTF-8 decoder: it fills a Lisp string's storage from an
;;;; octet buffer and returns how many characters it wrote, and the Lisp
;;;; caller trusts that count.

(with-test (:name :utf8-into-simple-character-string)
  (labels ((decode (string)
             (let* ((octets (sb-ext:string-to-octets string :external-format :utf-8))
                    (capacity (max 1 (length octets)))
                    (out (make-array capacity :element-type '(unsigned-byte 32))))
               (sb-sys:with-pinned-objects (octets out)
                 (let ((n (sb-alien:alien-funcall
                           (sb-alien:extern-alien
                            "utf8_into_simple_character_string"
                            (function sb-alien:size-t
                                      sb-sys:system-area-pointer
                                      sb-alien:size-t
                                      sb-sys:system-area-pointer))
                           (sb-sys:vector-sap octets)
                           (length octets)
                           (sb-sys:vector-sap out))))
                   (values n (coerce (subseq out 0 n) 'list))))))
           (check (string)
             (multiple-value-bind (n codes) (decode string)
               (assert (= n (length string)))
               (assert (equal codes (map 'list #'char-code string)))))
           (check-code (code)
             (check (string (code-char code)))))
    ;; One character of each encoded length, and a string built from them.
    (check "a")
    (check "é")                 ; 2 octets
    (check "€")                 ; 3 octets
    (check "😀")                ; 4 octets
    (check "aé€😀")
    (check "")
    ;; The edges of each multi-byte class, which is where a decoder that
    ;; masks wrongly goes wrong.
    (check-code 0)
    (check-code 127)
    (check-code 128)
    (check-code 2047)
    (check-code 2048)
    (check-code 65535)
    (check-code 65536)
    (check-code 1114111)))
