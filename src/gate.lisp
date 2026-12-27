;;;; middleware-token-gate: a one-time bootstrap token exchanged for a session
;;;; cookie, as a middleware-protocol mixin (moved out of rpc-backend-htmx 0.6.1,
;;;; rpc-backend-htmx#20; the rules are its 0.3.0 token gate, #4).
;;;;
;;;; TOKEN-GATE-HANDLER (a mixin, subclass of HANDLER)
;;;;   Initargs:
;;;;   :TOKEN-GATE-TOKEN — the BOOTSTRAP token, required: a string, or an
;;;;     HTTP-PROTOCOL:SECRET wrapping one, of 32 to 512 characters of
;;;;     [A-Za-z0-9_-] (base64url or hex: safe unencoded in a URL), else
;;;;     TYPE-ERROR. The caller makes it from a CSPRNG once per run (e.g.
;;;;     SECRETS-PROTOCOL:TOKEN-URLSAFE 32). Kept as a SECRET (prints redacted);
;;;;     TOKEN-GATE-TOKEN returns it.
;;;;   :TOKEN-GATE-NAME — the cookie's name and the one-time URL's query field,
;;;;     default +DEFAULT-TOKEN-GATE-NAME+ ("token-gate"): a non-empty string of
;;;;     [A-Za-z0-9_-], else TYPE-ERROR. Cookies are not isolated by port (RFC
;;;;     6265 §8.5): two gates on one host need distinct names.
;;;;   :TOKEN-GATE-LIFETIME — NIL (default: the token waits for its exchange as
;;;;     long as the handler lives) or a positive number of seconds from
;;;;     MAKE-INSTANCE, else TYPE-ERROR. After it the token is refused. Give one
;;;;     when others may read the one-time URL before the browser uses it: a
;;;;     program's arguments are in the process list. It also turns on rule 1c.
;;;;   Each instance makes its own SESSION secret at MAKE-INSTANCE:
;;;;   (SECRETS-PROTOCOL:TOKEN-URLSAFE 32), 256 bits from the stack's CSPRNG,
;;;;   so a missing secrets backend signals SECRETS-PROTOCOL:SECRETS-ERROR there,
;;;;   never at a login. It is the only value the cookie ever carries: never in
;;;;   a URL, never derived from the bootstrap token. Each instance also has its
;;;;   own bootstrap use. Build one handler per run (or per app).
;;;;
;;;; (TOKEN-GATE-URL url token &key name) → URL plus "<name>=<token>" ("?" first
;;;;   when URL has no "?", else "&"): the one-time URL to open in a browser.
;;;;
;;;; Per request, HANDLE :AROUND on (TOKEN-GATE-HANDLER T) returns
;;;; (TOKEN-GATE-ANSWER handler request) when that is not NIL (the request is
;;;; answered, nothing inside runs), else (CALL-NEXT-METHOD). The method of
;;;; TOKEN-GATE-ANSWER is on CLACK-REQUEST; another request class has no
;;;; applicable method, so the gate signals an ERROR and fails closed instead of
;;;; passing it through. Reading the request (ENV = CLACK-REQUEST-ENV):
;;;;   query fields — ENV :QUERY-STRING split raw by quri
;;;;     (URL-DECODE-PARAMS :lenient t :percent-decode nil);
;;;;   cookies — the "cookie" header (ENV :HEADERS) split the same way with
;;;;     :delimiter #\;, names trimmed of spaces and tabs;
;;;;   values compared raw (no percent-decoding) and in constant time:
;;;;     SECRETS-PROTOCOL:CONSTANT-TIME-EQUAL on the UTF-8 octets of both. A
;;;;     value that does not encode is not the secret.
;;;;   The cookie is VALID when some cookie named NAME has the SESSION secret as
;;;;   its value. A cookie holding the bootstrap token is not valid.
;;;; 1. The query has a field named NAME (exactly, raw) — the exchange:
;;;;    a. exactly one such field, its value is the token, the Location below
;;;;       is safe, its lifetime is not over, and it is unused → mark it used
;;;;       (under a lock: of concurrent valid exchanges exactly one wins) and
;;;;       answer 303, no body, headers in this order:
;;;;         :location L   :set-cookie C   :cache-control "no-store"
;;;;       C is exactly <NAME>=<SESSION>; Path=/; HttpOnly; SameSite=Strict
;;;;       then "; Secure" when ENV :URL-SCHEME is "https" (any case). No
;;;;       Domain, no Max-Age / Expires: a session cookie, host-only.
;;;;    b. anything else → (TOKEN-GATE-FORBIDDEN handler request decision): a
;;;;       used bootstrap token, a wrong one, the session secret presented as
;;;;       one, the field twice, even with a valid cookie. A request that fails
;;;;       here does not use the bootstrap token.
;;;;    c. with :TOKEN-GATE-LIFETIME, a request that passes (a) but for the used
;;;;       token, and has no valid cookie, is a REPLAY: two parties hold the
;;;;       URL, and which of them came first is unknown. The session ends: no
;;;;       cookie is valid from then on. (TOKEN-GATE-REPLAYED handler request)
;;;;       is called once, then rule b. As RFC 6749 4.1.2 for a code used twice.
;;;;    L is the path of ENV :REQUEST-URI (all before "?") and, when other
;;;;    fields remain, "?" and those fields raw, in order, joined by "&". The
;;;;    path must start with "/", not with "//" or "/\", and hold no space and
;;;;    no control character (neither may L), else rule b: the redirect never
;;;;    leaves the origin, and the token never reaches the address bar.
;;;; 2. Otherwise: the cookie is valid → NIL (the request goes on); else →
;;;;    (TOKEN-GATE-FORBIDDEN handler request decision).
;;;; Rules 1 and 2 are the policy-protocol policy TOKEN-GATE-POLICY; its
;;;; decision names the rule ("exchange", "session-cookie", "bad-exchange",
;;;; the default "no-session"). A permitted exchange carries the obligation
;;;; "use-bootstrap": the locked use is the last step, outside the policy, as is
;;;; the constant-time comparison.
;;;;
;;;; (TOKEN-GATE-DECISION handler request) → (values decision location): the
;;;;   policy decision for REQUEST and the exchange's Location (or NIL). It does
;;;;   not use the bootstrap token.
;;;; TOKEN-GATE-ANSWER handler request → NIL or a response. Generic: a
;;;;   subclass may wrap it (an :AROUND turning a condition into an error
;;;;   response keeps the gate closed). A condition it signals propagates; the
;;;;   inner handler never runs.
;;;; TOKEN-GATE-FORBIDDEN handler request decision → the refusal. Default:
;;;;   (403 (:content-type "text/plain; charset=utf-8") ("Forbidden")). It never
;;;;   echoes a value the request sent.
;;;;
;;;; TOKEN-GATE-REPLAYED handler request → ignored. Default: nothing. For what the
;;;;   gate cannot reach: an answer that is still being streamed. The session is
;;;;   over when it runs; a condition it signals propagates, the gate stays shut.
;;;;
;;;; Threat model: a leaked one-time URL is worthless once used, and it was
;;;; never the cookie; a leaked unused one gives one session, so open it at
;;;; once. With a lifetime, a thief who is faster than the browser loses the
;;;; session when the browser arrives, and the person sees the refusal; a thief
;;;; who is slower ends the session and gets nothing. Until the browser arrives
;;;; the faster thief has it. The cookie is SameSite=Strict: no other site's page sends it. A page on
;;;; another port of the same host, or on a sibling subdomain, is the same site
;;;; and does send it: put middleware-cross-origin's CROSS-ORIGIN-HANDLER behind
;;;; the gate (#2).

(in-package #:middleware-token-gate)

(defparameter +default-token-gate-name+ "token-gate"
  "Default cookie name and one-time URL field of TOKEN-GATE-HANDLER.")

;;; Option checks. ASCII ranges on purpose: ALPHANUMERICP is true for "é".

(defun %token-char-p (char)
  (or (char<= #\a char #\z) (char<= #\A char #\Z) (char<= #\0 char #\9)
      (char= char #\_) (char= char #\-)))

(defun %control-char-p (char)
  (let ((code (char-code char)))
    (or (< code 32) (= code 127))))

(defun %token-string-p (object)
  "True for a string, or an HTTP-PROTOCOL:SECRET wrapping one, of 32 to 512
characters of [A-Za-z0-9_-]."
  (let ((value (http-protocol:reveal object)))
    (and (stringp value) (<= 32 (length value) 512)
         (every #'%token-char-p value))))

(defun %token-name-p (object)
  "True for a non-empty string of [A-Za-z0-9_-]."
  (and (stringp object) (plusp (length object))
       (every #'%token-char-p object)))

(defclass token-gate-handler (handler)
  ((%token-gate-token :initarg :token-gate-token
                      :initform (error "TOKEN-GATE-HANDLER needs :TOKEN-GATE-TOKEN")
                      :reader token-gate-token)
   (%token-gate-name :initarg :token-gate-name :initform +default-token-gate-name+
                     :reader token-gate-name)
   (%token-gate-lifetime :initarg :token-gate-lifetime :initform nil
                         :reader token-gate-lifetime)
   (%token-gate-made :initform (get-internal-real-time) :reader %token-gate-made)
   (%token-gate-session :initform nil :reader %token-gate-session)
   ;; NIL, :USED, or :ENDED (the token was replayed), under the lock.
   (%token-gate-state :initform nil :accessor %token-gate-state)
   (%token-gate-lock :initform (bt:make-lock "middleware-token-gate")
                     :reader %token-gate-lock))
  (:documentation "Token gate mixin for Clack requests (file header)."))

(defmethod initialize-instance :after ((handler token-gate-handler) &key)
  (with-slots ((token %token-gate-token) (name %token-gate-name)
               (lifetime %token-gate-lifetime) (session %token-gate-session))
      handler
    ;; The datum of the TYPE-ERROR is what the caller passed: a SECRET prints redacted.
    (check-type token (satisfies %token-string-p)
                "a string or SECRET of 32 to 512 characters of [A-Za-z0-9_-]")
    (check-type name (satisfies %token-name-p) "a non-empty string of [A-Za-z0-9_-]")
    (check-type lifetime (or null (real (0))) "NIL or a positive number of seconds")
    (setf token (http-protocol:make-secret token)
          session (http-protocol:make-secret (secrets-protocol:token-urlsafe 32)))))

(defmethod print-object ((handler token-gate-handler) stream)
  (print-unreadable-object (handler stream :type t :identity t)
    (format stream "~S" (token-gate-name handler))))

(defun %no-fragment-p (string)
  (not (find #\# string)))

(defun token-gate-url (url token &key (name +default-token-gate-name+))
  "URL with \"<name>=<token>\" appended: the one-time URL (file header)."
  (check-type url (and string (satisfies %no-fragment-p)) "a URL string with no #")
  (check-type token (satisfies %token-string-p)
              "a string or SECRET of 32 to 512 characters of [A-Za-z0-9_-]")
  (check-type name (satisfies %token-name-p) "a non-empty string of [A-Za-z0-9_-]")
  (concatenate 'string url (if (find #\? url) "&" "?")
               name "=" (http-protocol:reveal token)))

;;; Reading the request

(defun %utf8-octets (string)
  (coerce (stack-encoding:encode-to-octets string :encoding :utf-8)
          '(simple-array (unsigned-byte 8) (*))))

(defun %token= (presented secret)
  "True when the string PRESENTED is SECRET (a string), compared in constant time."
  (and (stringp presented)
       (stringp secret)
       (handler-case (secrets-protocol:constant-time-equal (%utf8-octets presented)
                                                           (%utf8-octets secret))
         ;; Translate only: a value that does not encode is not the secret.
         (stack-encoding:encoding-error () nil))))

(defun %raw-fields (string delimiter)
  "STRING split by quri into ((name . value) …), raw; () for NIL or \"\"."
  (if (and (stringp string) (plusp (length string)))
      (quri:url-decode-params string :delimiter delimiter :lenient t :percent-decode nil)
      '()))

(defun %header (env name)
  (let ((headers (getf env :headers)))
    (and (hash-table-p headers) (values (gethash name headers)))))

(defun %location-path-p (path)
  (and (plusp (length path))
       (char= #\/ (char path 0))
       (not (and (> (length path) 1) (find (char path 1) "/\\")))
       (notany (lambda (char) (or (char= char #\Space) (%control-char-p char))) path)))

(defun %clean-location (env name fields)
  "The exchange's Location, or NIL when it could leave the origin (file header)."
  (let* ((uri (getf env :request-uri))
         (path (if (stringp uri) (subseq uri 0 (or (position #\? uri) (length uri))) ""))
         (rest (loop for (field . value) in fields
                     unless (string= field name)
                       collect (if value (concatenate 'string field "=" value) field)))
         (location (format nil "~A~@[?~{~A~^&~}~]" path rest)))
    (and (%location-path-p path)
         (notany #'%control-char-p location)
         location)))

(defun %valid-cookie-p (handler env)
  (let ((name (token-gate-name handler))
        (session (http-protocol:reveal (%token-gate-session handler))))
    (and (not (eq :ended (bt:with-lock-held ((%token-gate-lock handler))
                           (%token-gate-state handler))))
         (loop for (field . value) in (%raw-fields (%header env "cookie") #\;)
                 thereis (and (string= name (string-trim '(#\Space #\Tab) field))
                              (%token= value session))))))

(defun %session-cookie (handler env)
  (let ((scheme (getf env :url-scheme)))
    (format nil "~A=~A; Path=/; HttpOnly; SameSite=Strict~:[~;; Secure~]"
            (token-gate-name handler) (http-protocol:reveal (%token-gate-session handler))
            (and scheme (typep scheme '(or string symbol)) (string-equal scheme "https")))))

(defun %use-bootstrap (handler env)
  "Use the bootstrap token, under the lock. → :FIRST for the one call that did,
:REPLAY for the one call that ended the session (file header, rule 1c), else NIL."
  (let ((holder (%valid-cookie-p handler env)))
    (bt:with-lock-held ((%token-gate-lock handler))
      (case (%token-gate-state handler)
        ((nil) (setf (%token-gate-state handler) :used) :first)
        (:used (when (and (token-gate-lifetime handler) (not holder))
                 (setf (%token-gate-state handler) :ended)
                 :replay))))))

(defun %token-live-p (handler)
  "True until the bootstrap token's lifetime is over."
  (let ((lifetime (token-gate-lifetime handler)))
    (or (null lifetime)
        (< (- (get-internal-real-time) (%token-gate-made handler))
           (* lifetime internal-time-units-per-second)))))

;;; The policy

(stack-policy:defpolicy token-gate-policy
    (:default (forbid :id "no-session"
                      :feedback "no token exchange and no valid session cookie"))
  ;; 1. The exchange outranks the cookie: a failed one is refused, whatever
  ;; the cookie. A passing one is permitted on the bootstrap's last use.
  (forbid :id "bad-exchange" :when (and (exchange) (not (exchange-valid)))
          :feedback "the exchange needs one token field with the token, in its lifetime, and a safe Location")
  (permit :id "exchange" :when (exchange-valid) :obligation (:use-bootstrap))
  ;; 2. Otherwise the session cookie.
  (permit :id "session-cookie" :when (and (not (exchange)) (valid-cookie))))

(defun token-gate-decision (handler request)
  "→ (values decision location): TOKEN-GATE-POLICY's decision for REQUEST and the
exchange's Location or NIL (file header). Uses nothing up."
  (check-type handler token-gate-handler)
  (check-type request clack-request)
  (let* ((env (clack-request-env request))
         (name (token-gate-name handler))
         (fields (%raw-fields (getf env :query-string) #\&))
         (count (count name fields :key #'car :test #'string=))
         (location (and (plusp count) (%clean-location env name fields))))
    (values
     (stack-policy:evaluate-policy
      'token-gate-policy
      (list :action "request"
            :context (cond ((zerop count)
                            (when (%valid-cookie-p handler env)
                              (list '(valid-cookie))))
                           ((and (= count 1)
                                 (%token= (cdr (assoc name fields :test #'string=))
                                          (http-protocol:reveal (token-gate-token handler)))
                                 (%token-live-p handler)
                                 location)
                            (list '(exchange) '(exchange-valid)))
                           (t (list '(exchange)))))
      :obligations '("use-bootstrap"))
     location)))

;;; The protocol

(defgeneric token-gate-answer (handler request)
  (:documentation "NIL when REQUEST may go on, else the gate's response (file header)."))

(defgeneric token-gate-forbidden (handler request decision)
  (:documentation "The gate's refusal of REQUEST (file header)."))

(defgeneric token-gate-replayed (handler request)
  (:documentation "Called once, after a replayed token ended the session (file header, rule 1c).")
  (:method ((handler token-gate-handler) request)
    (declare (ignore request))
    nil))

(defmethod token-gate-forbidden ((handler token-gate-handler) request decision)
  (declare (ignore request decision))
  (list 403 (list :content-type "text/plain; charset=utf-8") (list "Forbidden")))

(defmethod token-gate-answer ((handler token-gate-handler) (request clack-request))
  (multiple-value-bind (decision location) (token-gate-decision handler request)
    (cond ((not (eq :permit (stack-policy:decision-effect decision)))
           (token-gate-forbidden handler request decision))
          ((null (stack-policy:decision-obligations decision)) nil)
          ;; The exchange: only one that passed everything else uses the token.
          (t
           (ecase (%use-bootstrap handler (clack-request-env request))
             (:first
              (list 303
                    (list :location location
                          :set-cookie (%session-cookie handler (clack-request-env request))
                          :cache-control "no-store")
                    '()))
             (:replay
              (token-gate-replayed handler request)
              (token-gate-forbidden handler request decision))
             ((nil) (token-gate-forbidden handler request decision)))))))

(defmethod handle :around ((handler token-gate-handler) request)
  "The gate's answer, else the inner layers (file header)."
  (or (token-gate-answer handler request)
      (call-next-method)))
