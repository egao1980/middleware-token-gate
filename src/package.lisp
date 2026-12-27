(defpackage #:middleware-token-gate
  (:use #:cl #:middleware-protocol #:middleware-backend-clack)
  (:nicknames #:stack-middleware-token-gate)
  (:documentation "TOKEN-GATE-HANDLER, the token gate mixin of middleware-protocol for Clack
requests, on policy-protocol (file header of gate.lisp).")
  (:export #:token-gate-handler
           #:token-gate-token
           #:token-gate-name
           #:+default-token-gate-name+
           #:token-gate-url
           ;; the policy and the decision
           #:token-gate-policy
           #:token-gate-decision
           ;; extension points
           #:token-gate-answer
           #:token-gate-forbidden
           #:token-gate-lifetime
           #:token-gate-replayed))
