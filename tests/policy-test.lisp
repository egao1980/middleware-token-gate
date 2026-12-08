;;;; TOKEN-GATE-POLICY against rpc-backend-htmx 0.6.0's COND (the 48-case table
;;;; of rpc-backend-htmx 0.6.1, tests/policy-test.lisp).

(in-package #:middleware-token-gate/tests)

(defun %old-gate (count token-ok location cookie unused)
  "rpc-backend-htmx 0.6.0's %TOKEN-GATE COND over its facts → :303 :pass or :403."
  (cond ((plusp count)
         (if (and (= count 1) token-ok location unused) :303 :403))
        (cookie :pass)
        (t :403)))

(defun %new-gate (count token-ok location cookie unused)
  "The same facts through TOKEN-GATE-POLICY, then the bootstrap use, as
TOKEN-GATE-ANSWER does."
  (let ((decision (stack-policy:evaluate-policy
                   'token-gate-policy
                   (list :action "request"
                         :context (cond ((zerop count) (when cookie (list '(valid-cookie))))
                                        ((and (= count 1) token-ok location)
                                         (list '(exchange) '(exchange-valid)))
                                        (t (list '(exchange)))))
                   :obligations '("use-bootstrap"))))
    (values (cond ((not (eq :permit (stack-policy:decision-effect decision))) :403)
                  ((null (stack-policy:decision-obligations decision)) :pass)
                  (unused :303)
                  (t :403))
            decision)))

(deftest token-gate-policy-matches-the-old-cond
  (let ((cases 0) (mismatches '()))
    (dolist (count '(0 1 2))
      (dolist (token-ok '(nil t))
        (dolist (location '(nil "/"))
          (dolist (cookie '(nil t))
            (dolist (unused '(nil t))
              (incf cases)
              (let ((old (%old-gate count token-ok location cookie unused))
                    (new (%new-gate count token-ok location cookie unused)))
                (unless (eq old new)
                  (push (list count token-ok location cookie unused old new)
                        mismatches))))))))
    (ok (= 48 cases))
    (ok (null mismatches) (format nil "mismatches: ~s" mismatches))))

(deftest decision-explains-itself
  (flet ((rule (decision) (stack-policy:policy-rule-id (stack-policy:decision-rule decision))))
    (let* ((g (gate)))
      (ok (equal "no-session" (rule (token-gate-decision g (make-instance 'clack-request :env (env))))))
      (ok (equal "bad-exchange"
                 (rule (token-gate-decision g (make-instance 'clack-request
                                                             :env (env :uri "/?token-gate=x"))))))
      (multiple-value-bind (decision location)
          (token-gate-decision g (make-instance 'clack-request
                                                :env (env :uri (token-gate-url "/p?a=1" +token+))))
        (ok (equal "exchange" (rule decision)))
        (ok (equal "/p?a=1" location))
        (ok (stringp (login g)) "deciding used nothing up")))))
