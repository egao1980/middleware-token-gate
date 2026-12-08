;;;; Test support: Clack envs and a gated app.

(in-package #:middleware-token-gate/tests)

(defparameter +token+ "Tk_0123456789abcdefghijklmnopqrstuvwxyz-ABC"
  "43 characters of [A-Za-z0-9_-].")

(defvar *inner-calls* 0)

(defun inner-app (env)
  (declare (ignore env))
  (incf *inner-calls*)
  (list 200 (list :content-type "text/plain") (list "inner")))

(defun env (&key (uri "/page") cookie (scheme "http") (method :get))
  "A Clack env for URI (path and query), with an optional cookie header."
  (let ((headers (make-hash-table :test #'equal))
        (q (position #\? uri)))
    (when cookie (setf (gethash "cookie" headers) cookie))
    (list :request-method method
          :request-uri uri
          :path-info (subseq uri 0 (or q (length uri)))
          :query-string (and q (subseq uri (1+ q)))
          :url-scheme scheme
          :headers headers)))

(defun gate (&rest keys)
  "A token gate handler in front of INNER-APP."
  ;; KEYS first: the leftmost initarg wins.
  (apply #'make-handler '(token-gate-handler clack-handler)
         (append keys (list :app #'inner-app :token-gate-token +token+))))

(defun call (handler &rest env-keys)
  (funcall (clack-app handler) (apply #'env env-keys)))

(defun status (response) (first response))

(defun header (response name) (getf (second response) name))

(defun session-of (response &optional (name +default-token-gate-name+))
  "The session secret the Set-Cookie of RESPONSE gives NAME, or NIL."
  (let ((cookie (header response :set-cookie))
        (prefix (concatenate 'string name "=")))
    (when (and cookie (eql 0 (search prefix cookie)))
      (subseq cookie (length prefix) (position #\; cookie)))))

(defun login (handler &key (uri "/page") (name +default-token-gate-name+))
  (session-of (call handler :uri (token-gate-url uri +token+ :name name)) name))
