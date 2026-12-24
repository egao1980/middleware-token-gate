(defsystem "middleware-token-gate"
  :version "0.1.0"
  :description "middleware-protocol mixin TOKEN-GATE-HANDLER: a one-time bootstrap token exchanged for an HttpOnly session cookie, decided on policy-protocol"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "middleware-protocol" "0.4.0")
               (:version "middleware-backend-clack" "0.2.0")
               (:version "policy-protocol" "0.4.1")
               (:version "logic-protocol" "0.5.0")
               (:version "logic-backend-datalog" "0.5.0")
               (:version "secrets-protocol" "0.1.3")
               (:version "http-protocol" "0.4.1")
               (:version "encoding-protocol" "0.3.0")
               "quri"
               "bordeaux-threads")
  :pathname "src"
  :serial t
  :components ((:file "package")
               (:file "gate"))
  :in-order-to ((test-op (test-op "middleware-token-gate/tests"))))

(defsystem "middleware-token-gate/tests"
  :depends-on ("middleware-token-gate"
               (:version "crypto-backend-ironclad" "0.2.2")
               "bordeaux-threads"
               (:version "rove" "0.15.1")
               (:version "rove-fixtures" "0.1.2"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "support")
               (:file "gate-test")
               (:file "policy-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
