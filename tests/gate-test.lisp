;;;; The gate's rules (file header of src/gate.lisp).

(in-package #:middleware-token-gate/tests)

(defun forbidden-p (response)
  (and (= 403 (status response)) (equal '("Forbidden") (third response))))

(deftest options
  (ok (typep (gate) 'token-gate-handler))
  (ok (equal "token-gate" (token-gate-name (gate))))
  (ok (http-protocol:secret-p (token-gate-token (gate))) "kept as a SECRET")
  (ok (not (search +token+ (prin1-to-string (gate)))) "prints redacted")
  (ok (typep (gate :token-gate-token (http-protocol:make-secret +token+)) 'token-gate-handler))
  (ok (typep (gate :token-gate-token (make-string 512 :initial-element #\Z)) 'token-gate-handler))
  (dolist (bad (list (make-string 31 :initial-element #\a)
                     (make-string 513 :initial-element #\a)
                     (concatenate 'string (make-string 31 :initial-element #\a) ";")
                     (concatenate 'string (make-string 31 :initial-element #\a) "é")
                     (http-protocol:make-secret "short") 42 nil))
    (ok (signals (gate :token-gate-token bad) 'type-error) (format nil "token ~S" bad))
    (ok (signals (token-gate-url "/a" bad) 'type-error)))
  (dolist (bad (list "" "a;b" "a b" "a=b" "é" 7 nil))
    (ok (signals (gate :token-gate-name bad) 'type-error) (format nil "name ~S" bad))
    (ok (signals (token-gate-url "/a" +token+ :name bad) 'type-error)))
  (ok (signals (make-handler '(token-gate-handler clack-handler) :app #'inner-app)) "token required")
  (ok (signals (token-gate-url "/a#top" +token+) 'type-error) "a URL with a fragment")
  (ok (equal (concatenate 'string "/a?token-gate=" +token+) (token-gate-url "/a" +token+)))
  (ok (equal (concatenate 'string "/a?x=1&run=" +token+)
             (token-gate-url "/a?x=1" +token+ :name "run"))))

(deftest refuses-without-a-cookie
  (setf *inner-calls* 0)
  (let ((g (gate)))
    (ok (forbidden-p (call g)))
    (ok (forbidden-p (call g :method :post :uri "/x?y=1")))
    (ok (forbidden-p (call g :cookie (concatenate 'string "token-gate=" +token+)))
        "the bootstrap token is not a cookie")
    (ok (= 0 *inner-calls*))))

(deftest exchange-then-cookie
  (setf *inner-calls* 0)
  (let* ((g (gate))
         (r (call g :uri (token-gate-url "/page?q=%C3%A9" +token+)))
         (session (session-of r)))
    (ok (= 303 (status r)))
    (ok (stringp session))
    (ok (string/= session +token+))
    (ok (= 43 (length session)))
    (ok (equal (list :location "/page?q=%C3%A9"
                     :set-cookie (concatenate 'string "token-gate=" session
                                              "; Path=/; HttpOnly; SameSite=Strict")
                     :cache-control "no-store")
               (second r))
        "headers in order")
    (ok (null (third r)) "no body")
    (ok (= 0 *inner-calls*) "the exchange calls nothing")
    (flet ((with-cookie (value) (call g :cookie value)))
      (ok (= 200 (status (with-cookie (concatenate 'string "token-gate=" session)))))
      (ok (= 200 (status (with-cookie (format nil "a=1;~C token-gate=~A; b=2" #\Tab session))))
          "among others, names trimmed")
      (ok (= 200 (status (with-cookie (concatenate 'string "token-gate=x; token-gate=" session)))))
      (dolist (bad (list "" (subseq session 0 42) (concatenate 'string session "x")
                         (string-upcase session)
                         ;; has no UTF-8 form
                         (concatenate 'string (string (code-char #xD800)) (subseq session 1))))
        (ok (forbidden-p (with-cookie (concatenate 'string "token-gate=" bad)))))
      (ok (forbidden-p (with-cookie (concatenate 'string "token-gates=" session))) "another name"))
    (ok (= 3 *inner-calls*))))

(deftest bootstrap-is-single-use
  (let ((g (gate)))
    (ok (forbidden-p (call g :uri (token-gate-url "/" (make-string 43 :initial-element #\x))))
        "a wrong token")
    (ok (stringp (login g)) "a failed attempt did not use the token")
    (ok (forbidden-p (call g :uri (token-gate-url "/" +token+))) "used")
    (let ((session (session-of (call (gate) :uri (token-gate-url "/" +token+)))))
      (ok (forbidden-p (call g :uri (token-gate-url "/" session)))
          "a session secret is not a bootstrap token"))))

(defclass counting-gate (token-gate-handler)
  ((replays :initform 0 :accessor replays)))

(defmethod token-gate-replayed ((handler counting-gate) request)
  (declare (ignore request))
  (incf (replays handler)))

(defun counting-gate (lifetime)
  (make-handler '(counting-gate clack-handler) :app #'inner-app
                                               :token-gate-token +token+ :token-gate-lifetime lifetime))

(deftest lifetime
  (ok (null (token-gate-lifetime (gate))) "none by default")
  (ok (eql 5 (token-gate-lifetime (gate :token-gate-lifetime 5))))
  (dolist (bad '(0 -1 "5" t))
    (ok (signals (gate :token-gate-lifetime bad) 'type-error) (format nil "lifetime ~S" bad)))
  (testing "in time"
    (let ((g (counting-gate 60)))
      (ok (= 200 (status (call g :cookie (format nil "token-gate=~A" (login g))))))))
  (testing "too late: refused, and no replay"
    (let ((g (counting-gate 1/20)))
      (sleep 0.1)
      (ok (forbidden-p (call g :uri (token-gate-url "/" +token+))))
      (ok (= 0 (replays g)))))
  (testing "the session outlives the token; a late second use changes nothing"
    (let* ((g (counting-gate 1/5))
           (cookie (format nil "token-gate=~A" (login g))))
      (sleep 0.3)
      (ok (forbidden-p (call g :uri (token-gate-url "/" +token+))))
      (ok (= 200 (status (call g :cookie cookie))))
      (ok (= 0 (replays g))))))

(deftest replay-ends-the-session
  (testing "whoever came first is out"
    (let* ((g (counting-gate 60))
           (cookie (format nil "token-gate=~A" (login g))))
      (ok (= 200 (status (call g :cookie cookie))))
      (ok (forbidden-p (call g :uri (token-gate-url "/" +token+))) "the second gets nothing")
      (ok (forbidden-p (call g :cookie cookie)) "the first has no session any more")
      (ok (= 1 (replays g)))
      (ok (forbidden-p (call g :uri (token-gate-url "/" +token+))) "and it stays so")
      (ok (= 1 (replays g)) "called once")))
  (testing "the same browser twice is no replay"
    (let* ((g (counting-gate 60))
           (cookie (format nil "token-gate=~A" (login g))))
      (ok (forbidden-p (call g :uri (token-gate-url "/" +token+) :cookie cookie)))
      (ok (= 200 (status (call g :cookie cookie))))
      (ok (= 0 (replays g)))))
  (testing "a wrong token is no replay"
    (let* ((g (counting-gate 60))
           (cookie (format nil "token-gate=~A" (login g))))
      (ok (forbidden-p (call g :uri (token-gate-url "/" (make-string 43 :initial-element #\x)))))
      (ok (= 200 (status (call g :cookie cookie))))))
  (testing "without a lifetime a second use is refused and that is all"
    (let* ((g (counting-gate nil))
           (cookie (format nil "token-gate=~A" (login g))))
      (ok (forbidden-p (call g :uri (token-gate-url "/" +token+))))
      (ok (= 200 (status (call g :cookie cookie))))
      (ok (= 0 (replays g))))))

(deftest failed-exchange-beats-a-valid-cookie
  (let* ((g (gate))
         (session (login g))
         (cookie (concatenate 'string "token-gate=" session)))
    (ok (forbidden-p (call g :uri "/?token-gate=nope" :cookie cookie)))
    (ok (forbidden-p (call g :uri (concatenate 'string "/?token-gate=" +token+ "&token-gate=" +token+)
                           :cookie cookie))
        "the field twice")))

(deftest unsafe-locations-are-refused
  (dolist (uri '("//evil.example/" "/\\evil.example" "/a b" "evil" ""))
    (let ((g (gate)))
      (ok (forbidden-p (call g :uri (token-gate-url uri +token+))) (format nil "~S" uri))
      (ok (stringp (login g)) "not used up"))))

(deftest secure-over-https
  (let ((r (call (gate) :uri (token-gate-url "/" +token+) :scheme "HTTPS")))
    (ok (search "; SameSite=Strict; Secure" (header r :set-cookie)))))

(deftest state-is-per-handler
  (let* ((a (gate)) (b (gate))
         (session (login a)))
    (ok (stringp (login b)) "each has its own bootstrap use")
    (ok (forbidden-p (call b :cookie (concatenate 'string "token-gate=" session)))
        "a cookie from one gate is not valid on another")))

(deftest concurrent-exchanges-one-wins
  (let* ((g (gate))
         (results '())
         (lock (bt:make-lock))
         (threads (loop repeat 8
                        collect (bt:make-thread
                                 (lambda ()
                                   (let ((s (status (call g :uri (token-gate-url "/" +token+)))))
                                     (bt:with-lock-held (lock) (push s results))))))))
    (mapc #'bt:join-thread threads)
    (ok (= 1 (count 303 results)))
    (ok (= 7 (count 403 results)))))

(defclass custom-gate (token-gate-handler) ())

(defmethod token-gate-forbidden ((handler custom-gate) request decision)
  (declare (ignore request))
  (list 401 '() (list (stack-policy:policy-rule-id (stack-policy:decision-rule decision)))))

(deftest forbidden-is-a-protocol
  (let ((h (make-handler '(custom-gate clack-handler) :app #'inner-app :token-gate-token +token+)))
    (ok (equal '(401 () ("no-session")) (call h)))
    (ok (equal '(401 () ("bad-exchange")) (call h :uri "/?token-gate=x")))))

(deftest streamed-responses-pass-through
  (let* ((streaming (lambda (responder) (funcall responder '(200 (:a "1") ("x")))))
         (h (make-handler '(token-gate-handler clack-handler)
                          :app (lambda (env) (declare (ignore env)) streaming)
                          :token-gate-token +token+))
         (session (session-of (funcall (clack-app h) (env :uri (token-gate-url "/" +token+)))))
         (r (funcall (clack-app h) (env :cookie (concatenate 'string "token-gate=" session))))
         (head nil))
    (ok (functionp r))
    (funcall r (lambda (list) (setf head list)))
    (ok (equal '(200 (:a "1") ("x")) head))))

(deftest other-requests-fail-closed
  (setf *inner-calls* 0)
  (ok (signals (handle (gate) :not-a-clack-request)))
  (ok (= 0 *inner-calls*)))
